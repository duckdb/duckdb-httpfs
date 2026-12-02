#include "catch.hpp"

#include "s3/mock_s3_server.hpp"

#include "http/httpfs.hpp"
#include "httpfs_extension.hpp"

#include "duckdb.hpp"
#include "duckdb/common/error_data.hpp"
#include "duckdb/common/file_system.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/multi_file/multi_file_list.hpp"
#include "duckdb/main/extension/extension_loader.hpp"

#include <atomic>
#include <thread>

namespace duckdb {

namespace {

static void LoadHTTPFSExtension(DuckDB &db) {
	if (db.ExtensionIsLoaded("httpfs")) {
		return;
	}
	ExtensionInfo extension_info;
	ExtensionActiveLoad load_info(*db.instance, extension_info, "httpfs", "");
	ExtensionLoader loader(load_info);
	HttpfsExtension extension;
	extension.Load(loader);
}

static void RequireQueryOk(Connection &con, const string &query) {
	auto result = con.Query(query);
	REQUIRE(result);
	INFO((result->HasError() ? result->GetError() : string()));
	REQUIRE_FALSE(result->HasError());
}

static void ConfigureHTTPReadTest(DuckDB &db, Connection &con, const string &client_implementation, idx_t retries = 0) {
	LoadHTTPFSExtension(db);
	RequireQueryOk(con, "SET httpfs_client_implementation='" + client_implementation + "'");
	RequireQueryOk(con, "SET httpfs_connection_caching=false");
	RequireQueryOk(con, "SET enable_external_file_cache=false");
	RequireQueryOk(con, "SET http_retries=" + to_string(retries));
	RequireQueryOk(con, "SET http_retry_wait_ms=1");
	RequireQueryOk(con, "SET http_retry_backoff=1");
}

static void ConfigureS3ReadTest(DuckDB &db, Connection &con, MockS3Server &server, const string &client_implementation,
                                idx_t retries = 0) {
	ConfigureHTTPReadTest(db, con, client_implementation, retries);
	RequireQueryOk(con, StringUtil::Format(R"(
CREATE SECRET positional_read_s3 (
	TYPE S3,
	PROVIDER CONFIG,
	SCOPE 's3://refresh-bucket/',
	KEY_ID 'POSITIONAL_KEY',
	SECRET 'POSITIONAL_SECRET',
	REGION 'us-east-1',
	ENDPOINT '%s',
	USE_SSL false,
	URL_STYLE 'path'
))",
	                                       server.Endpoint()));
}

struct ReadOutcome {
	bool failed = false;
	bool internal_error = false;
	string error;
	string data;
};

static ReadOutcome TryReadHandle(Connection &con, FileHandle &handle, idx_t offset, idx_t length) {
	ReadOutcome result;
	try {
		result.data.resize(length, '?');
		handle.Read(QueryContext(*con.context), result.data.data(), length, offset);
	} catch (std::exception &ex) {
		result.failed = true;
		result.error = ex.what();
		ErrorData error(ex);
		result.internal_error = error.Type() == ExceptionType::INTERNAL || error.Type() == ExceptionType::FATAL;
	}
	return result;
}

static string ReadSequential(Connection &con, FileHandle &handle, idx_t length) {
	string result(length, '?');
	auto read_count = handle.Read(QueryContext(*con.context), result.data(), length);
	result.resize(NumericCast<idx_t>(read_count));
	return result;
}

static vector<MockS3RequestObservation> RangeObservations(const MockS3Server &server) {
	vector<MockS3RequestObservation> result;
	for (auto &observation : server.Observations()) {
		if (observation.method == "GET" && !observation.range.empty()) {
			result.push_back(observation);
		}
	}
	return result;
}

static void RunConcurrentPositionalRead(const string &client_implementation, bool s3, bool parallel_access) {
	static constexpr idx_t READ_SIZE = 64 * 1024;
	static constexpr idx_t SECOND_OFFSET = READ_SIZE / 2;
	MockS3ServerConfig config;
	config.object.data.resize(READ_SIZE * 2);
	for (idx_t i = 0; i < config.object.data.size(); i++) {
		config.object.data[i] = NumericCast<char>('a' + (i % 26));
	}
	config.range.blocked = StringUtil::Format("bytes=0-%llu", static_cast<unsigned long long>(READ_SIZE - 1));
	config.range.release = StringUtil::Format("bytes=%llu-%llu", static_cast<unsigned long long>(SECOND_OFFSET),
	                                          static_cast<unsigned long long>(SECOND_OFFSET + READ_SIZE - 1));
	config.metadata.version_id = "version-concurrent";
	config.metadata.version_on_head = s3;
	auto expected_data = config.object.data;
	auto blocked_range = config.range.blocked;
	auto release_range = config.range.release;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	if (s3) {
		ConfigureS3ReadTest(db, con, server, client_implementation);
		RequireQueryOk(con, "SET s3_version_id_pinning=true");
	} else {
		ConfigureHTTPReadTest(db, con, client_implementation);
	}
	RequireQueryOk(con, "BEGIN TRANSACTION");

	auto &fs = FileSystem::GetFileSystem(*con.context);
	auto flags = FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO;
	if (parallel_access) {
		flags |= FileFlags::FILE_FLAGS_PARALLEL_ACCESS;
	}
	auto handle = fs.OpenFile(s3 ? server.S3Path() : server.HTTPPath(), flags);
	handle->Seek(17);

	std::atomic<bool> start {false};
	ReadOutcome first;
	ReadOutcome second;
	std::thread first_reader([&]() {
		while (!start.load()) {
			std::this_thread::yield();
		}
		first = TryReadHandle(con, *handle, 0, READ_SIZE);
	});
	std::thread second_reader([&]() {
		while (!start.load()) {
			std::this_thread::yield();
		}
		second = TryReadHandle(con, *handle, SECOND_OFFSET, READ_SIZE);
	});
	start = true;
	first_reader.join();
	second_reader.join();

	INFO(first.error);
	INFO(second.error);
	REQUIRE_FALSE(first.failed);
	REQUIRE_FALSE(second.failed);
	REQUIRE(first.data == expected_data.substr(0, READ_SIZE));
	REQUIRE(second.data == expected_data.substr(SECOND_OFFSET, READ_SIZE));
	REQUIRE(handle->SeekPosition() == 17);

	auto observations = RangeObservations(server);
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(observations.size() == 2);
	for (auto &observation : observations) {
		REQUIRE((observation.range == blocked_range || observation.range == release_range));
		if (s3) {
			REQUIRE(observation.version_id == "version-concurrent");
			REQUIRE(observation.if_match.empty());
		} else {
			REQUIRE(observation.if_match == "\"httpfs-refresh-test-etag\"");
			REQUIRE(observation.version_id.empty());
		}
	}

	NetworkThroughputEstimate estimate;
	REQUIRE(handle->TryGetNetworkThroughput(estimate));
	REQUIRE(estimate.latency_seconds > 0);
	REQUIRE(estimate.bandwidth_bytes_per_s > 0);
	RequireQueryOk(con, "COMMIT");
}

static void RunSequentialPositionalSeparation(const string &client_implementation) {
	MockS3ServerConfig config;
	config.object.data = "abcdefghijklmnopqrstuvwxyz0123456789";
	auto expected_data = config.object.data;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	ConfigureHTTPReadTest(db, con, client_implementation);
	RequireQueryOk(con, "BEGIN TRANSACTION");

	auto &fs = FileSystem::GetFileSystem(*con.context);
	auto handle = fs.OpenFile(server.HTTPPath(), FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO);
	REQUIRE(ReadSequential(con, *handle, 5) == expected_data.substr(0, 5));
	REQUIRE(TryReadHandle(con, *handle, 20, 4).data == expected_data.substr(20, 4));
	REQUIRE(handle->SeekPosition() == 5);
	REQUIRE(ReadSequential(con, *handle, 5) == expected_data.substr(5, 5));
	REQUIRE(handle->SeekPosition() == 10);
	RequireQueryOk(con, "COMMIT");
}

static void RunETagConditionCase(const string &etag, const string &expected_if_match, bool disable_checks = false) {
	MockS3ServerConfig config;
	config.metadata.etag = etag;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	ConfigureHTTPReadTest(db, con, "curl");
	if (disable_checks) {
		RequireQueryOk(con, "SET unsafe_disable_etag_checks=true");
	}
	RequireQueryOk(con, "BEGIN TRANSACTION");

	auto &fs = FileSystem::GetFileSystem(*con.context);
	auto handle = fs.OpenFile(server.HTTPPath(), FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO);
	auto outcome = TryReadHandle(con, *handle, 2, 5);
	INFO(outcome.error);
	REQUIRE_FALSE(outcome.failed);

	auto observations = RangeObservations(server);
	REQUIRE(observations.size() == 1);
	REQUIRE(observations[0].if_match == expected_if_match);
	RequireQueryOk(con, "COMMIT");
}

static void RunConfiguredReadHeaderCollision() {
	MockS3ServerConfig config;
	config.object.data = "abcdefghijklmnopqrstuvwxyz";
	auto expected_data = config.object.data;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	ConfigureHTTPReadTest(db, con, "curl");
	RequireQueryOk(con, StringUtil::Format(R"(
CREATE SECRET positional_read_headers (
	TYPE HTTP,
	SCOPE '%s',
	EXTRA_HTTP_HEADERS MAP {
		'Range': 'bytes=10-14'
	}
))",
	                                       server.HTTPPath()));
	RequireQueryOk(con, "BEGIN TRANSACTION");

	auto &fs = FileSystem::GetFileSystem(*con.context);
	auto handle = fs.OpenFile(server.HTTPPath(), FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO);
	auto outcome = TryReadHandle(con, *handle, 2, 5);
	INFO(outcome.error);
	CHECK_FALSE(outcome.failed);
	if (!outcome.failed) {
		CHECK(outcome.data == expected_data.substr(2, 5));
	}

	auto observations = RangeObservations(server);
	INFO(MockS3DescribeObservations(observations));
	CHECK(observations.size() == 1);
	for (auto &observation : observations) {
		CHECK(observation.range == "bytes=2-6");
	}
	RequireQueryOk(con, "COMMIT");
}

static void RunConfiguredIfMatchCollision() {
	MockS3ServerConfig config;
	config.metadata.enforce_if_match = true;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	ConfigureHTTPReadTest(db, con, "curl");
	RequireQueryOk(con, StringUtil::Format(R"(
CREATE SECRET positional_read_headers (
	TYPE HTTP,
	SCOPE '%s',
	EXTRA_HTTP_HEADERS MAP {
		'If-Match': '"configured-etag"'
	}
))",
	                                       server.HTTPPath()));
	RequireQueryOk(con, "BEGIN TRANSACTION");

	auto &fs = FileSystem::GetFileSystem(*con.context);
	auto handle = fs.OpenFile(server.HTTPPath(), FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO);
	auto outcome = TryReadHandle(con, *handle, 2, 5);
	INFO(outcome.error);
	CHECK_FALSE(outcome.failed);

	auto observations = RangeObservations(server);
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(observations.size() == 1);
	CHECK(observations[0].if_match == "\"httpfs-refresh-test-etag\"");
	RequireQueryOk(con, "COMMIT");
}

static vector<MockS3RequestObservation> FullGetObservations(const MockS3Server &server) {
	vector<MockS3RequestObservation> result;
	for (const MockS3RequestObservation &observation : server.Observations()) {
		if (observation.method == "GET" && observation.range.empty()) {
			result.push_back(observation);
		}
	}
	return result;
}

static void RunPreconditionFailure(const string &client_implementation, bool data_read) {
	MockS3ServerConfig config;
	config.metadata.etag = "\"opened-etag\"";
	config.metadata.enforce_if_match = true;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	ConfigureHTTPReadTest(db, con, client_implementation, 3);
	if (!data_read) {
		// Without the fallback, a rejected If-Match on the first read cannot switch to the new version
		RequireQueryOk(con, "SET auto_fallback_to_full_download=false");
	}
	RequireQueryOk(con, "BEGIN TRANSACTION");

	auto &fs = FileSystem::GetFileSystem(*con.context);
	auto handle = fs.OpenFile(server.HTTPPath(), FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO);
	if (data_read) {
		ReadOutcome first = TryReadHandle(con, *handle, 20, 5);
		REQUIRE_FALSE(first.failed);
	}
	server.SetGetETag("\"changed-etag\"");
	handle->Seek(9);
	auto outcome = TryReadHandle(con, *handle, 2, 5);
	INFO(outcome.error);
	REQUIRE(outcome.failed);
	REQUIRE_FALSE(outcome.internal_error);
	REQUIRE(outcome.error.find("changed after it was opened") != string::npos);
	REQUIRE(handle->SeekPosition() == 9);

	auto observations = RangeObservations(server);
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(observations.size() == (data_read ? 2 : 1));
	REQUIRE(observations.back().status == 412);
	REQUIRE(observations.back().if_match == "\"opened-etag\"");
	CHECK(FullGetObservations(server).empty());
	RequireQueryOk(con, "COMMIT");
}

// A CDN can answer the HEAD and the first range GET from caches holding different ETags of the same content, and
// either ignore If-Match or reject it with a 412 (https://blobs.duckdb.org, extensions.duckdb.org behind Cloudflare)
static constexpr const char *OPENED_CDN_ETAG = "\"fe808df546815a343902df625a1f7932-4\"";
static constexpr const char *CHANGED_CDN_ETAG = "\"493a33498735a3446e0b8fff7ca43452-4\"";

static void RunFirstRangeReadETagChange(const string &client_implementation, bool enforce_if_match) {
	MockS3ServerConfig config;
	config.metadata.etag = OPENED_CDN_ETAG;
	config.metadata.get_etag = CHANGED_CDN_ETAG;
	config.metadata.enforce_if_match = enforce_if_match;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	ConfigureHTTPReadTest(db, con, client_implementation);
	RequireQueryOk(con, "BEGIN TRANSACTION");

	FileSystem &fs = FileSystem::GetFileSystem(*con.context);
	unique_ptr<FileHandle> handle =
	    fs.OpenFile(server.HTTPPath(), FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO);
	ReadOutcome outcome = TryReadHandle(con, *handle, 2, 5);
	INFO(outcome.error);
	INFO(MockS3DescribeObservations(server.Observations()));
	REQUIRE_FALSE(outcome.failed);
	CHECK(outcome.data == "cdefg");
	// Later reads are served from the download of the new version
	outcome = TryReadHandle(con, *handle, 30, 6);
	REQUIRE_FALSE(outcome.failed);
	CHECK(outcome.data == "456789");

	vector<MockS3RequestObservation> range_gets = RangeObservations(server);
	REQUIRE(range_gets.size() == 1);
	CHECK(range_gets[0].status == (enforce_if_match ? 412 : 206));
	CHECK(range_gets[0].if_match == OPENED_CDN_ETAG);
	vector<MockS3RequestObservation> full_gets = FullGetObservations(server);
	REQUIRE(full_gets.size() == 1);
	CHECK(full_gets[0].status == 200);
	CHECK(full_gets[0].if_match.empty());
	RequireQueryOk(con, "COMMIT");

	unique_ptr<QueryResult> result =
	    con.Query(StringUtil::Format("SELECT * FROM read_csv('%s', header=false)", server.HTTPPath()));
	INFO((result->HasError() ? result->GetError() : string()));
	REQUIRE_FALSE(result->HasError());
	CHECK(result->Collection().GetValue(0, 0).ToString() == server.ObjectData());
}

static void RunETagChangeAfterRead(const string &client_implementation) {
	MockS3ServerConfig config;
	config.metadata.etag = OPENED_CDN_ETAG;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	ConfigureHTTPReadTest(db, con, client_implementation);
	RequireQueryOk(con, "BEGIN TRANSACTION");

	FileSystem &fs = FileSystem::GetFileSystem(*con.context);
	unique_ptr<FileHandle> handle =
	    fs.OpenFile(server.HTTPPath(), FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO);
	ReadOutcome outcome = TryReadHandle(con, *handle, 2, 5);
	REQUIRE_FALSE(outcome.failed);
	CHECK(outcome.data == "cdefg");

	// Data was returned under the opened ETag: switching versions now would mix them
	server.SetGetETag(CHANGED_CDN_ETAG);
	outcome = TryReadHandle(con, *handle, 30, 6);
	INFO(MockS3DescribeObservations(server.Observations()));
	REQUIRE(outcome.failed);
	CHECK(outcome.error.find("was initially") != string::npos);
	CHECK(FullGetObservations(server).empty());
	RequireQueryOk(con, "COMMIT");
}

static void RunFirstRangeReadETagChangeWithoutFallback(const string &client_implementation) {
	MockS3ServerConfig config;
	config.metadata.etag = OPENED_CDN_ETAG;
	config.metadata.get_etag = CHANGED_CDN_ETAG;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	ConfigureHTTPReadTest(db, con, client_implementation);
	RequireQueryOk(con, "SET auto_fallback_to_full_download=false");
	RequireQueryOk(con, "BEGIN TRANSACTION");

	FileSystem &fs = FileSystem::GetFileSystem(*con.context);
	unique_ptr<FileHandle> handle =
	    fs.OpenFile(server.HTTPPath(), FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO);
	ReadOutcome outcome = TryReadHandle(con, *handle, 2, 5);
	INFO(MockS3DescribeObservations(server.Observations()));
	REQUIRE(outcome.failed);
	CHECK(outcome.error.find("was initially") != string::npos);
	CHECK(FullGetObservations(server).empty());
	RequireQueryOk(con, "COMMIT");
}

static void RunFirstRangeReadETagChangeWithResize(const string &client_implementation) {
	MockS3ServerConfig config;
	config.metadata.etag = OPENED_CDN_ETAG;
	config.metadata.get_etag = CHANGED_CDN_ETAG;
	config.metadata.head_content_length = 40;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	ConfigureHTTPReadTest(db, con, client_implementation);
	RequireQueryOk(con, "BEGIN TRANSACTION");

	FileSystem &fs = FileSystem::GetFileSystem(*con.context);
	unique_ptr<FileHandle> handle =
	    fs.OpenFile(server.HTTPPath(), FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO);
	ReadOutcome outcome = TryReadHandle(con, *handle, 2, 5);
	INFO(MockS3DescribeObservations(server.Observations()));
	// The size the reader was given at open no longer holds for the new version
	REQUIRE(outcome.failed);
	CHECK(outcome.error.find("The size reported by HEAD") != string::npos);
	RequireQueryOk(con, "COMMIT");
}

static void RunImmutableS3ReadCondition(const string &client_implementation, bool disable_etag_checks) {
	MockS3ServerConfig config;
	config.metadata.version_id = "version-from-get";
	config.metadata.version_on_get = true;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	ConfigureS3ReadTest(db, con, server, client_implementation);
	RequireQueryOk(con, "SET s3_version_id_pinning=true");
	if (disable_etag_checks) {
		RequireQueryOk(con, "SET unsafe_disable_etag_checks=true");
	}
	RequireQueryOk(con, "BEGIN TRANSACTION");

	auto &fs = FileSystem::GetFileSystem(*con.context);
	auto handle = fs.OpenFile(server.S3Path(), FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO);
	REQUIRE_FALSE(TryReadHandle(con, *handle, 0, 5).failed);
	REQUIRE_FALSE(TryReadHandle(con, *handle, 5, 5).failed);

	auto observations = RangeObservations(server);
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(observations.size() == 2);
	REQUIRE(observations[0].version_id.empty());
	REQUIRE(observations[1].version_id.empty());
	if (disable_etag_checks) {
		REQUIRE(observations[0].if_match.empty());
		REQUIRE(observations[1].if_match.empty());
	} else {
		REQUIRE(observations[0].if_match == "\"httpfs-refresh-test-etag\"");
		REQUIRE(observations[1].if_match == "\"httpfs-refresh-test-etag\"");
	}
	RequireQueryOk(con, "COMMIT");
}

static void RunUserSpecifiedVersionRead(const string &client_implementation, bool pinning_enabled, bool full_download) {
	MockS3ServerConfig config;
	config.metadata.version_id = "response-version";
	config.metadata.version_on_get = true;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	ConfigureS3ReadTest(db, con, server, client_implementation);
	RequireQueryOk(con, "SET s3_enable_deprecated_url_parameters=true");
	RequireQueryOk(con, string("SET s3_version_id_pinning=") + (pinning_enabled ? "true" : "false"));
	RequireQueryOk(con, string("SET force_download=") + (full_download ? "true" : "false"));
	RequireQueryOk(con, "BEGIN TRANSACTION");

	auto &fs = FileSystem::GetFileSystem(*con.context);
	auto handle = fs.OpenFile(server.S3Path() + "?s3_version_id=user%2Fversion%2B%3D%26%3F",
	                          full_download ? FileFlags::FILE_FLAGS_READ
	                                        : FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO);
	auto outcome = TryReadHandle(con, *handle, 0, 5);
	INFO(outcome.error);
	REQUIRE_FALSE(outcome.failed);
	REQUIRE(outcome.data == server.ObjectData().substr(0, 5));
	auto second = TryReadHandle(con, *handle, 5, 5);
	INFO(second.error);
	REQUIRE_FALSE(second.failed);
	REQUIRE(second.data == server.ObjectData().substr(5, 5));

	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(observations.size() == (full_download ? 1 : 3));
	for (auto &observation : observations) {
		REQUIRE(observation.version_id == "user/version+=&?");
		REQUIRE(observation.if_match.empty());
	}
	REQUIRE(observations.front().method == (full_download ? "GET" : "HEAD"));
	RequireQueryOk(con, "COMMIT");
}

static void RunConditionalFullDownload(const string &client_implementation) {
	MockS3ServerConfig config;
	config.range.behavior = MockS3RangeBehavior::IGNORE_RANGE;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	ConfigureHTTPReadTest(db, con, client_implementation);
	RequireQueryOk(con, "BEGIN TRANSACTION");

	auto &fs = FileSystem::GetFileSystem(*con.context);
	auto handle = fs.OpenFile(server.HTTPPath(), FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO);
	handle->Seek(11);
	auto outcome = TryReadHandle(con, *handle, 2, 5);
	INFO(outcome.error);
	REQUIRE_FALSE(outcome.failed);
	REQUIRE(handle->SeekPosition() == 11);

	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	idx_t conditional_gets = 0;
	for (auto &observation : observations) {
		if (observation.method == "GET") {
			REQUIRE(observation.if_match == "\"httpfs-refresh-test-etag\"");
			conditional_gets++;
		}
	}
	REQUIRE(conditional_gets == 2);
	RequireQueryOk(con, "COMMIT");
}

static void RunConditionSurvivesRetry(const string &client_implementation, bool s3) {
	MockS3ServerConfig config;
	config.failures.transient_get_failures = 1;
	config.metadata.version_id = "version-retry";
	config.metadata.version_on_head = s3;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	if (s3) {
		ConfigureS3ReadTest(db, con, server, client_implementation, 1);
		RequireQueryOk(con, "SET s3_version_id_pinning=true");
	} else {
		ConfigureHTTPReadTest(db, con, client_implementation, 1);
	}
	RequireQueryOk(con, "BEGIN TRANSACTION");

	auto &fs = FileSystem::GetFileSystem(*con.context);
	auto handle = fs.OpenFile(s3 ? server.S3Path() : server.HTTPPath(),
	                          FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO);
	auto outcome = TryReadHandle(con, *handle, 2, 5);
	INFO(outcome.error);
	REQUIRE_FALSE(outcome.failed);

	auto observations = RangeObservations(server);
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(observations.size() == 2);
	REQUIRE(observations[0].status == 400);
	REQUIRE(observations[1].status == 206);
	for (auto &observation : observations) {
		if (s3) {
			REQUIRE(observation.version_id == "version-retry");
			REQUIRE(observation.if_match.empty());
		} else {
			REQUIRE(observation.version_id.empty());
			REQUIRE(observation.if_match == "\"httpfs-refresh-test-etag\"");
		}
	}
	RequireQueryOk(con, "COMMIT");
}

static void RunS3ThresholdFullDownload(const string &client_implementation) {
	MockS3ServerConfig config;
	config.metadata.version_id = "version-threshold";
	config.metadata.version_on_head = true;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	ConfigureS3ReadTest(db, con, server, client_implementation);
	RequireQueryOk(con, "SET s3_version_id_pinning=true");
	RequireQueryOk(con, "SET force_download_threshold=1024");
	RequireQueryOk(con, "BEGIN TRANSACTION");

	auto &fs = FileSystem::GetFileSystem(*con.context);
	auto handle = fs.OpenFile(server.S3Path(), FileFlags::FILE_FLAGS_READ);
	REQUIRE(handle);

	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	idx_t full_gets = 0;
	for (auto &observation : observations) {
		if (observation.method == "GET" && observation.range.empty()) {
			REQUIRE(observation.version_id == "version-threshold");
			REQUIRE(observation.if_match.empty());
			full_gets++;
		}
	}
	REQUIRE(full_gets == 1);
	RequireQueryOk(con, "COMMIT");
}

} // namespace

TEST_CASE("HTTP positional reads are independent on one handle", "[httpfs][positional-read]") {
	for (auto &client : {"curl", "httplib"}) {
		DYNAMIC_SECTION(client << " generic default flags") {
			RunConcurrentPositionalRead(client, false, false);
		}
		DYNAMIC_SECTION(client << " generic parallel-access flag") {
			RunConcurrentPositionalRead(client, false, true);
		}
		DYNAMIC_SECTION(client << " S3 default flags") {
			RunConcurrentPositionalRead(client, true, false);
		}
		DYNAMIC_SECTION(client << " S3 parallel-access flag") {
			RunConcurrentPositionalRead(client, true, true);
		}
	}
}

TEST_CASE("HTTP positional reads do not move the sequential cursor", "[httpfs][positional-read]") {
	RunSequentialPositionalSeparation("curl");
	RunSequentialPositionalSeparation("httplib");
}

TEST_CASE("HTTP reads select only usable ETag conditions", "[httpfs][positional-read][etag]") {
	RunETagConditionCase("\"strong\"", "\"strong\"");
	RunETagConditionCase("W/\"weak\"", "");
	RunETagConditionCase("malformed", "");
	RunETagConditionCase("", "");
	RunETagConditionCase("\"strong\"", "", true);
}

TEST_CASE("HTTP HEAD removes Range but preserves other repeated headers", "[httpfs][positional-read][headers]") {
	MockS3Server server {MockS3ServerConfig()};
	DuckDB db(nullptr);
	Connection con(db);
	ConfigureHTTPReadTest(db, con, "curl");
	RequireQueryOk(con, "BEGIN TRANSACTION");
	auto &fs = FileSystem::GetFileSystem(*con.context);
	auto url = server.HTTPPath();
	auto handle = fs.OpenFile(url, FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO);

	HTTPHeaders headers;
	headers.Append("Range", "bytes=0-1");
	headers.Append("range", "bytes=2-3");
	headers.Append("X-Repeated", "first");
	headers.Append("x-repeated", "second");
	auto response = handle->file_system.Cast<HTTPFileSystem>().HeadRequest(*handle, url, std::move(headers));
	REQUIRE(response->Success());
	auto observations = server.Observations();
	REQUIRE_FALSE(observations.empty());
	REQUIRE(observations.back().method == "HEAD");
	REQUIRE(MockS3HeaderValues(observations.back(), "Range").empty());
	REQUIRE(MockS3HeaderValues(observations.back(), "X-Repeated") == vector<string> {"first", "second"});
	RequireQueryOk(con, "COMMIT");
}

TEST_CASE("configured headers do not override positional read headers", "[httpfs][positional-read][headers]") {
	RunConfiguredReadHeaderCollision();
	RunConfiguredIfMatchCollision();
}

TEST_CASE("HTTP ETag precondition failures are terminal", "[httpfs][positional-read][etag]") {
	for (const char *client : {"curl", "httplib"}) {
		DYNAMIC_SECTION(client << " after a read") {
			RunPreconditionFailure(client, true);
		}
		DYNAMIC_SECTION(client << " without fallback") {
			RunPreconditionFailure(client, false);
		}
	}
}

TEST_CASE("HTTP ETag change before any data was read switches to a full download",
          "[httpfs][positional-read][etag][full-download]") {
	for (const char *client : {"curl", "httplib"}) {
		DYNAMIC_SECTION(client << " switches") {
			RunFirstRangeReadETagChange(client, false);
		}
		DYNAMIC_SECTION(client << " switches on a rejected If-Match") {
			RunFirstRangeReadETagChange(client, true);
		}
		DYNAMIC_SECTION(client << " after a read") {
			RunETagChangeAfterRead(client);
		}
		DYNAMIC_SECTION(client << " without fallback") {
			RunFirstRangeReadETagChangeWithoutFallback(client);
		}
		DYNAMIC_SECTION(client << " with a different size") {
			RunFirstRangeReadETagChangeWithResize(client);
		}
	}
}

TEST_CASE("HTTP read conditions survive transport retries", "[httpfs][positional-read][retry]") {
	for (auto &client : {"curl", "httplib"}) {
		DYNAMIC_SECTION(client << " generic HTTP") {
			RunConditionSurvivesRetry(client, false);
		}
		DYNAMIC_SECTION(client << " S3") {
			RunConditionSurvivesRetry(client, true);
		}
	}
}

TEST_CASE("S3 GET responses do not change the handle's read condition", "[httpfs][positional-read][s3-version]") {
	RunImmutableS3ReadCondition("curl", false);
	RunImmutableS3ReadCondition("httplib", false);
	RunImmutableS3ReadCondition("curl", true);
	RunImmutableS3ReadCondition("httplib", true);
}

TEST_CASE("explicit s3_version_id is carried by every request when reading", "[httpfs][positional-read][s3-version]") {
	for (const auto &client : {"curl", "httplib"}) {
		for (bool pinning : {false, true}) {
			for (bool full_download : {false, true}) {
				DYNAMIC_SECTION(client << " pinning=" << pinning << " full_download=" << full_download) {
					RunUserSpecifiedVersionRead(client, pinning, full_download);
				}
			}
		}
	}
}

TEST_CASE("explicit S3 versions reject writes deletes and wildcard globs before dispatch", "[httpfs][s3-version]") {
	MockS3Server server {MockS3ServerConfig()};
	DuckDB db(nullptr);
	Connection con(db);
	ConfigureS3ReadTest(db, con, server, "httplib");
	RequireQueryOk(con, "SET s3_enable_deprecated_url_parameters=true");
	auto &fs = FileSystem::GetFileSystem(*con.context);
	const auto path = server.S3Path() + "?s3_version_id=user-version";
	RequireQueryOk(con, "BEGIN TRANSACTION");
	REQUIRE_THROWS_WITH(fs.OpenFile(path, FileFlags::FILE_FLAGS_WRITE | FileFlags::FILE_FLAGS_FILE_CREATE_NEW),
	                    Catch::Contains("s3_version_id is only supported for reading"));
	REQUIRE_THROWS_WITH(fs.RemoveFile(path), Catch::Contains("s3_version_id is only supported for reading"));
	REQUIRE_THROWS_WITH(fs.RemoveFiles({server.S3Path(), path}),
	                    Catch::Contains("s3_version_id is only supported for reading"));
	REQUIRE_THROWS_WITH(fs.Glob("s3://refresh-bucket/*.bin?s3_version_id=user-version", FileGlobOptions::ALLOW_EMPTY),
	                    Catch::Contains("s3_version_id parameter cannot be used with glob patterns"));
	REQUIRE(server.Observations().empty());
	auto files = fs.Glob(path, FileGlobOptions::ALLOW_EMPTY)->GetAllFiles();
	REQUIRE(files.size() == 1);
	REQUIRE(files[0].path == path);
	REQUIRE(server.Observations().empty());
	RequireQueryOk(con, "COMMIT");
}

TEST_CASE("Explicit S3 versions survive region redirects and cached metadata", "[httpfs][s3-version]") {
	for (const auto &client : {"curl", "httplib"}) {
		DYNAMIC_SECTION(client) {
			MockS3ServerConfig config;
			config.auth.required_region = "eu-west-1";
			MockS3Server server(std::move(config));
			DuckDB db(nullptr);
			Connection con(db);
			ConfigureS3ReadTest(db, con, server, client);
			RequireQueryOk(con, "SET s3_enable_deprecated_url_parameters=true");
			RequireQueryOk(con, "SET enable_http_metadata_cache=true");
			RequireQueryOk(con, "SET s3_version_id_pinning=false");
			auto &fs = FileSystem::GetFileSystem(*con.context);
			for (idx_t i = 0; i < 2; i++) {
				RequireQueryOk(con, "BEGIN TRANSACTION");
				auto handle = fs.OpenFile(server.S3Path() + "?s3_version_id=chosen-version",
				                          FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO);
				auto outcome = TryReadHandle(con, *handle, 0, 5);
				INFO(outcome.error);
				REQUIRE_FALSE(outcome.failed);
				REQUIRE(outcome.data == server.ObjectData().substr(0, 5));
				RequireQueryOk(con, "COMMIT");
			}
			auto observations = server.Observations();
			INFO(MockS3DescribeObservations(observations));
			REQUIRE(observations.size() == 4);
			REQUIRE(observations[0].status == 301);
			REQUIRE(observations[1].method == "HEAD");
			REQUIRE(observations[2].method == "GET");
			REQUIRE(observations[3].method == "GET");
			for (idx_t i = 0; i < observations.size(); i++) {
				REQUIRE(observations[i].version_id == "chosen-version");
				REQUIRE(observations[i].region == (i == 0 ? "us-east-1" : "eu-west-1"));
			}
		}
	}
}

TEST_CASE("HTTP full downloads retain their read condition", "[httpfs][positional-read][full-download]") {
	RunConditionalFullDownload("curl");
	RunConditionalFullDownload("httplib");
	RunS3ThresholdFullDownload("curl");
	RunS3ThresholdFullDownload("httplib");
}

TEST_CASE("Provider version metadata stays out of generic HTTP reads", "[httpfs][s3-version][positional-read]") {
	for (const string client : {"curl", "httplib"}) {
		for (const bool pinning : {false, true}) {
			CAPTURE(client, pinning);
			MockS3ServerConfig config;
			config.metadata.version_id = "captured-version";
			config.metadata.version_on_head = true;
			MockS3Server server(std::move(config));
			DuckDB db(nullptr);
			Connection con(db);
			ConfigureS3ReadTest(db, con, server, client);
			RequireQueryOk(con, string("SET s3_version_id_pinning=") + (pinning ? "true" : "false"));
			RequireQueryOk(con, "SET enable_http_metadata_cache=true");
			RequireQueryOk(con, "BEGIN");
			auto &fs = FileSystem::GetFileSystem(*con.context);
			for (idx_t i = 0; i < 2; i++) {
				auto http =
				    fs.OpenFile(server.HTTPPath(), FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO);
				REQUIRE_FALSE(http->Cast<HTTPFileHandle>().GetObjectVersion().IsSet());
				auto s3 = fs.OpenFile(server.S3Path(), FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO);
				auto &version = s3->Cast<HTTPFileHandle>().GetObjectVersion();
				REQUIRE(version.IsSet() == pinning);
				if (pinning) {
					REQUIRE(version.GetType() == HTTPObjectVersionType::S3_VERSION_ID);
					REQUIRE(version.GetValue() == "captured-version");
				}
			}
			REQUIRE(server.Observations().size() == 2);
			RequireQueryOk(con, "COMMIT");
		}
	}
}

} // namespace duckdb
