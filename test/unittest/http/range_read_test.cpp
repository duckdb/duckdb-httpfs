#include "catch.hpp"
#include "test_exception_matcher.hpp"

#include "hffs.hpp"
#include "http/http_test_helper.hpp"
#include "http/httpfs.hpp"
#include "s3/s3_test_helper.hpp"
#include "duckdb/common/error_data.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/file_lookup_info.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/http/http_retry_budget.hpp"
#include "duckdb/main/secret/secret_manager.hpp"

#include <atomic>
#include <thread>

namespace duckdb {

TEST_CASE("HTTP secret selection preserves captured file options", "[httpfs][file_credentials][request-session]") {
	MockS3Server server {MockS3ServerConfig()};
	DuckDB db(nullptr);
	Connection con(db);
	HTTPTestHelper::Configure(db, con, 0);
	HTTPTestHelper::RequireQueryOk(con, "SET force_download_threshold=4242");
	HTTPTestHelper::RequireQueryOk(con, "SET auto_fallback_to_full_download=false");
	HTTPTestHelper::RequireQueryOk(con, "SET unsafe_disable_etag_checks=true");
	HTTPTestHelper::RequireQueryOk(con, "CREATE SECRET by_path (TYPE http, SCOPE '" + server.HTTPPath() +
	                                        "', BEARER_TOKEN 'path-token')");
	HTTPTestHelper::RequireQueryOk(
	    con, "CREATE SECRET selected (TYPE http, SCOPE 'http://', BEARER_TOKEN 'selected-token')");
	HTTPTestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	auto &manager = SecretManager::Get(*con.context);
	SecretType bearer_type;
	bearer_type.name = "bearer";
	bearer_type.deserializer = KeyValueSecret::Deserialize<KeyValueSecret>;
	bearer_type.default_provider = "config";
	manager.RegisterSecretType(bearer_type);
	auto legacy_secret =
	    make_uniq<KeyValueSecret>(vector<string> {server.HTTPPath()}, "bearer", "config", "legacy_bearer");
	legacy_secret->secret_map["token"] = Value("legacy-token");
	manager.RegisterSecret(CatalogTransaction::GetSystemCatalogTransaction(*con.context), std::move(legacy_secret),
	                       OnCreateConflict::ERROR_ON_CONFLICT, SecretPersistType::TRANSACTION);
	OpenFileInfo file(server.HTTPPath());
	string expected_token;
	SECTION("A named secret takes precedence over path and bearer secrets") {
		file.extended_info = make_shared_ptr<ExtendedOpenFileInfo>();
		file.extended_info->options[ExtendedOpenFileInfo::SECRET_OPTION] = Value("selected");
		expected_token = "selected-token";
	}
	SECTION("A legacy bearer secret replaces the path-scoped token") {
		expected_token = "legacy-token";
	}
	auto &fs = FileSystem::GetFileSystem(*con.context);
	auto handle = fs.OpenFile(file, FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO);
	REQUIRE(handle);
	auto snapshot = handle->Cast<HTTPFileHandle>().request_session->Capture().snapshot;
	CHECK(snapshot->Params().bearer_token == expected_token);
	CHECK(snapshot->FileOptions().force_download_threshold == 4242);
	CHECK_FALSE(snapshot->FileOptions().auto_fallback_to_full_download);
	CHECK(snapshot->FileOptions().unsafe_disable_etag_checks);
	auto outcome = HTTPTestHelper::TryReadHandle(con, *handle, 0, 1);
	INFO(outcome.error);
	REQUIRE_FALSE(outcome.failed);
	auto observations = server.Observations();
	REQUIRE_FALSE(observations.empty());
	for (auto &observation : observations) {
		REQUIRE(MockS3HeaderValues(observation, "Authorization") == vector<string> {"Bearer " + expected_token});
	}
}

TEST_CASE("HTTP request results retain their request snapshot", "[httpfs][request-session]") {
	class DisplayPathHTTPFileSystem : public HTTPFileSystem {
		HTTPRequestTarget ResolveRequestTarget(FileHandle &, const string &url) override {
			return {url, "http://redacted.invalid/file"};
		}
	};
	const auto target =
	    GENERATE(MockS3RefreshTarget::HEAD, MockS3RefreshTarget::FULL_GET, MockS3RefreshTarget::RANGE_GET);
	CAPTURE(target);
	MockS3Server server {MockS3ServerConfig()};
	DuckDB db(nullptr);
	Connection con(db);
	HTTPTestHelper::Configure(db, con, 0, "curl", false);
	HTTPTestHelper::RequireQueryOk(con, "SET force_download_threshold=0");
	HTTPTestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	auto &fs = FileSystem::GetFileSystem(*con.context);
	auto handle = fs.OpenFile(server.HTTPPath(), FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO);
	auto &hfh = handle->Cast<HTTPFileHandle>();
	DisplayPathHTTPFileSystem httpfs;
	auto captured = hfh.request_session->Capture();
	HTTPRequestResult result;
	if (target == MockS3RefreshTarget::HEAD) {
		result = httpfs.HeadRequest(hfh, server.HTTPPath(), {});
	} else if (target == MockS3RefreshTarget::FULL_GET) {
		auto download = make_shared_ptr<CachedFile>()->StartDownload(*hfh.buffer_allocator);
		REQUIRE(download);
		result = httpfs.GetRequest(hfh, server.HTTPPath(), {}, hfh.GetReadConfig(), *download);
	} else {
		char buffer = '\0';
		result = httpfs.GetRangeRequest(hfh, server.HTTPPath(), {}, hfh.GetReadConfig(), 0, data_ptr_cast(&buffer), 1);
		CHECK(buffer == 'a');
	}
	REQUIRE(result.response);
	CHECK(result.response->status ==
	      (target == MockS3RefreshTarget::RANGE_GET ? HTTPStatusCode::PartialContent_206 : HTTPStatusCode::OK_200));
	CHECK(result.display_url == "http://redacted.invalid/file");

	auto params = captured.snapshot->Params();
	params.user_agent = "new-session-agent";
	auto publication = hfh.request_session->TryPublish(
	    captured.snapshot, make_shared_ptr<HTTPRequestSnapshot>(params, captured.snapshot->FileOptions()));
	REQUIRE(publication.published);
	REQUIRE(result.captured.snapshot);
	CHECK(result.captured.snapshot.get() == captured.snapshot.get());
	CHECK(result.captured.snapshot.get() != publication.current.snapshot.get());
	HTTPTestHelper::RequireQueryOk(con, "ROLLBACK");
}

namespace {

static void RunPersistentShortRead(bool metadata_probe) {
	static constexpr idx_t READ_OFFSET = 113;
	static constexpr idx_t READ_LENGTH = 1024;
	const string expected_range = "bytes=113-1136";

	MockS3ServerConfig config;
	config.object.data = string(8192, 'x');
	config.range.behavior = MockS3RangeBehavior::TRUNCATE_TRANSFER;
	config.range.behavior_requests = 4;
	config.range.truncated_bytes = 17;
	if (metadata_probe) {
		config.failures.transient_head_failures = 1;
		config.failures.failure_is_request_timeout = false;
	}
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	HTTPTestHelper::Configure(db, con, 3);

	HTTPTestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	ErrorData error;
	try {
		HTTPTestHelper::ReadRange(con, server.HTTPPath(), READ_OFFSET, READ_LENGTH);
	} catch (std::exception &ex) {
		error = ErrorData(ex);
	}
	HTTPTestHelper::RequireQueryOk(con, "ROLLBACK");
	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(error.HasError());
	INFO(error.Message());
	CHECK(error.Type() == ExceptionType::IO);
	CHECK(StringUtil::Contains(error.RawMessage(), "error for HTTP GET to '" + server.HTTPPath() + "'"));
	CHECK(StringUtil::StartsWith(error.RawMessage(), "TRANSPORT: "));
	CHECK(HTTPTestHelper::CountRequests(observations, "GET", 206, metadata_probe ? "bytes=0-1" : expected_range) == 4);
}

static void RunTransientShortRead() {
	static constexpr idx_t READ_OFFSET = 113;
	static constexpr idx_t READ_LENGTH = 1024;
	const string expected_range = "bytes=113-1136";

	MockS3ServerConfig config;
	config.object.data = string(8192, 'x');
	config.range.behavior = MockS3RangeBehavior::TRUNCATE_TRANSFER;
	config.range.behavior_requests = 1;
	config.range.truncated_bytes = 17;
	auto expected = config.object.data.substr(READ_OFFSET, READ_LENGTH);
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	HTTPTestHelper::Configure(db, con, 1);

	HTTPTestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	auto actual = HTTPTestHelper::ReadRange(con, server.HTTPPath(), READ_OFFSET, READ_LENGTH);
	HTTPTestHelper::RequireQueryOk(con, "COMMIT");
	REQUIRE(actual == expected);
	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(HTTPTestHelper::CountRequests(observations, "GET", 206, expected_range) == 2);
}

static void RunSuccessfulShortResponse(const string &scheme) {
	static constexpr idx_t READ_OFFSET = 113;
	static constexpr idx_t READ_LENGTH = 1024;
	const string expected_range = "bytes=113-1136";

	MockS3ServerConfig config;
	config.object.data = string(8192, 'x');
	config.range.behavior = MockS3RangeBehavior::SHORT_SUCCESS;
	config.range.behavior_requests = 1;
	config.range.truncated_bytes = 17;
	if (scheme == "hf") {
		config.object.bucket = "datasets";
		config.object.key = "test/repo/resolve/main/file.bin";
	}
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	HTTPTestHelper::Configure(db, con, 2);
	if (scheme == "s3") {
		HTTPTestHelper::RequireQueryOk(con,
		                               "CREATE SECRET short_read (TYPE S3, KEY_ID 'test-key', SECRET 'test-secret', "
		                               "REGION 'us-east-1', ENDPOINT '" +
		                                   server.Endpoint() + "', URL_STYLE 'path', USE_SSL false)");
		HTTPTestHelper::RequireQueryOk(con, "SET s3_enable_deprecated_url_parameters=true");
	}

	HTTPTestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	string display_url;
	HTTPReadOutcome outcome;
	if (scheme == "hf") {
		display_url = "hf://datasets/test/repo/file.bin";
		ParsedHFUrl url;
		url.endpoint = "http://" + server.Endpoint();
		url.repository = "test/repo";
		url.path = "/file.bin";
		auto &context = con.context->GetContext();
		FileLookupInfo info = {display_url};
		auto session = HTTPRequestSession::Create(context, &info);
		HuggingFaceFileSystem fs;
		HFFileHandle handle(fs, std::move(url), info.file, FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO,
		                    std::move(session));
		handle.Initialize(info.file, context);
		outcome = HTTPTestHelper::TryReadHandle(con, handle, READ_OFFSET, READ_LENGTH);
	} else {
		display_url = scheme == "s3" ? server.S3Path() : server.HTTPPath();
		auto path = display_url;
		if (scheme == "s3") {
			path += "?s3_secret_access_key=private-parameter";
		}
		outcome = HTTPTestHelper::TryReadRange(con, path, READ_OFFSET, READ_LENGTH);
	}
	HTTPTestHelper::RequireQueryOk(con, "ROLLBACK");
	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	INFO(outcome.error);
	REQUIRE(outcome.failed);
	const ErrorData error(outcome.error);
	CHECK(error.Type() == ExceptionType::IO);
	CHECK(StringUtil::Contains(error.RawMessage(), "Short read for HTTP GET to '" + display_url + "'"));
	CHECK(StringUtil::Contains(error.RawMessage(),
	                           "requested range bytes=113-1136 (1024 bytes), but received 1007 bytes"));
	if (scheme != "http") {
		CHECK_FALSE(StringUtil::Contains(error.RawMessage(), server.Endpoint()));
	}
	CHECK_FALSE(StringUtil::Contains(error.RawMessage(), "private-parameter"));
	REQUIRE(observations.size() == 2);
	REQUIRE(HTTPTestHelper::CountRequests(observations, "HEAD", 200) == 1);
	REQUIRE(HTTPTestHelper::CountRequests(observations, "GET", 206, expected_range) == 1);
}

static void RunParallelRangeHeaderRelease(const string &client_implementation) {
	MockS3ServerConfig config;
	config.object.data = string(8192, 'x');
	config.range.advertise = false;
	config.range.block_first_body_until_second = true;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	HTTPTestHelper::Configure(db, con, 0, client_implementation);
	HTTPTestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");

	auto &fs = FileSystem::GetFileSystem(*con.context);
	auto first_handle = fs.OpenFile(server.HTTPPath(), FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO);
	auto second_handle = fs.OpenFile(server.HTTPPath(), FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO);

	std::atomic<bool> start {false};
	HTTPReadOutcome first_outcome;
	HTTPReadOutcome second_outcome;
	std::thread first_reader([&]() {
		while (!start.load()) {
			std::this_thread::yield();
		}
		first_outcome = HTTPTestHelper::TryReadHandle(con, *first_handle, 0, 1024);
	});
	std::thread second_reader([&]() {
		while (!start.load()) {
			std::this_thread::yield();
		}
		second_outcome = HTTPTestHelper::TryReadHandle(con, *second_handle, 1024, 1024);
	});
	start = true;
	first_reader.join();
	second_reader.join();

	auto observations = server.Observations();
	INFO(first_outcome.error);
	INFO(second_outcome.error);
	INFO(MockS3DescribeObservations(observations));
	REQUIRE_FALSE(first_outcome.failed);
	REQUIRE_FALSE(second_outcome.failed);
	REQUIRE(HTTPTestHelper::CountRequests(observations, "GET", 206, "bytes=0-1023") == 1);
	REQUIRE(HTTPTestHelper::CountRequests(observations, "GET", 206, "bytes=1024-2047") == 1);
	HTTPTestHelper::RequireQueryOk(con, "COMMIT");
}

static void RunFullDownloadSingleFlight(const string &client_implementation, bool shared_handle) {
	static constexpr idx_t READ_LENGTH = 1024;
	const vector<idx_t> offsets {0, 2048, 4096, 6144};

	MockS3ServerConfig config;
	config.object.data.resize(8192);
	for (idx_t i = 0; i < config.object.data.size(); i++) {
		config.object.data[i] = NumericCast<char>('a' + (i % 26));
	}
	const auto expected_data = config.object.data;
	config.range.advertise = false;
	config.range.behavior = MockS3RangeBehavior::IGNORE_RANGE;
	config.full_get.block_until_released = true;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	HTTPTestHelper::Configure(db, con, 0, client_implementation);
	HTTPTestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");

	auto &fs = FileSystem::GetFileSystem(*con.context);
	const auto flags =
	    FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO | FileFlags::FILE_FLAGS_PARALLEL_ACCESS;
	vector<unique_ptr<FileHandle>> handles;
	const auto handle_count = shared_handle ? 1 : offsets.size();
	for (idx_t i = 0; i < handle_count; i++) {
		handles.push_back(fs.OpenFile(server.HTTPPath(), flags));
	}

	std::atomic<bool> start {false};
	vector<HTTPReadOutcome> outcomes(offsets.size());
	vector<std::thread> readers;
	for (idx_t i = 0; i < offsets.size(); i++) {
		readers.emplace_back([&, i]() {
			while (!start.load()) {
				std::this_thread::yield();
			}
			auto &handle = shared_handle ? *handles[0] : *handles[i];
			outcomes[i] = HTTPTestHelper::TryReadHandle(con, handle, offsets[i], READ_LENGTH);
		});
	}
	start = true;
	const auto full_get_started = server.WaitForFullGet();
	server.ReleaseFullGet();
	for (auto &reader : readers) {
		reader.join();
	}

	REQUIRE(full_get_started);
	for (idx_t i = 0; i < outcomes.size(); i++) {
		INFO(outcomes[i].error);
		REQUIRE_FALSE(outcomes[i].failed);
		REQUIRE(outcomes[i].data == expected_data.substr(offsets[i], READ_LENGTH));
	}
	auto &hfh = handles[0]->Cast<HTTPFileHandle>();
	auto &httpfs = hfh.file_system.Cast<HTTPFileSystem>();
	auto cached_result = httpfs.GetRangeRequest(hfh, server.HTTPPath(), {}, hfh.GetReadConfig(), 0, nullptr, 1);
	CHECK(cached_result.range_not_supported);
	CHECK_FALSE(cached_result.response);
	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(HTTPTestHelper::CountRangeRequests(observations, 200) == 1);
	REQUIRE(HTTPTestHelper::CountRequests(observations, "GET", 200) == 1);
	HTTPTestHelper::RequireQueryOk(con, "COMMIT");
}

} // namespace

TEST_CASE("HTTP HEAD failures use the HTTP formatter without probing", "[httpfs][head][range-probe]") {
	const auto status = GENERATE(503, 700);
	CAPTURE(status);
	MockS3ServerConfig config;
	config.auth.stale_authorization = "Bearer head-test";
	config.auth.stale_status = status;
	MockS3Server server(std::move(config));
	DuckDB db(nullptr);
	Connection con(db);
	HTTPTestHelper::Configure(db, con, 1, "curl", false);
	HTTPTestHelper::RequireQueryOk(con, "SET force_download_threshold=0");
	HTTPTestHelper::RequireQueryOk(con, "SET extra_http_headers=MAP {'Authorization': 'Bearer head-test'}");
	con.BeginTransaction();
	auto &fs = FileSystem::GetFileSystem(*con.context);
	auto expected_error = "HTTP HEAD error on '" + server.HTTPPath() + "'";
	expected_error += status == 700 ? ": no HTTP response" : " (HTTP 503";
	REQUIRE_THROWS_MATCHES(fs.OpenFile(server.HTTPPath(), FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO),
	                       std::exception, ExceptionMatches(ExceptionType::HTTP, Catch::Contains(expected_error)));
	con.Rollback();
	const auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	const auto expected_attempts = status == 503 ? 2 + HTTPRetryBudget::THROTTLE_EXTRA_RETRIES : 1;
	CHECK(observations.size() == expected_attempts);
	CHECK(HTTPTestHelper::CountRequests(observations, "HEAD", status) == expected_attempts);
}

TEST_CASE("HTTP metadata requests reject failed HEAD outcomes before using their status", "[httpfs][errors][head]") {
	class FailedHeadHTTPUtil : public HTTPFSCurlUtil {
	public:
		explicit FailedHeadHTTPUtil(DatabaseInstance &db) : HTTPFSCurlUtil(false, &db) {
		}

		unique_ptr<HTTPResponse> SendRequest(BaseRequest &request, unique_ptr<HTTPClient> &) override {
			if (request.type == RequestType::HEAD_REQUEST) {
				head_requests++;
				if (probe_first && head_requests == 1) {
					return make_uniq<HTTPResponse>(HTTPStatusCode::MethodNotAllowed_405);
				}
				auto response = make_uniq<HTTPResponse>(failed_status);
				response->headers.Set("Content-Length", "1234");
				response->request_error = {HTTPRequestErrorType::UNKNOWN, "incomplete HEAD response"};
				return response;
			}
			REQUIRE(request.type == RequestType::GET_REQUEST);
			get_requests++;
			// Missing Content-Range requires a follow-up HEAD for the object's size.
			auto response = make_uniq<HTTPResponse>(HTTPStatusCode::PartialContent_206);
			response->headers.Set("Content-Length", "2");
			return response;
		}

		HTTPStatusCode failed_status = HTTPStatusCode::OK_200;
		bool probe_first = false;
		idx_t head_requests = 0;
		idx_t get_requests = 0;
	};

	DuckDB db(nullptr);
	Connection con(db);
	HTTPTestHelper::Configure(db, con, 0, "curl", false);
	auto provider = make_shared_ptr<FailedHeadHTTPUtil>(*db.instance);
	SECTION("a retained 200 does not supply metadata") {
	}
	SECTION("a retained 404 is not a missing file") {
		provider->failed_status = HTTPStatusCode::NotFound_404;
	}
	SECTION("the follow-up HEAD also rejects request errors") {
		provider->probe_first = true;
	}
	db.instance->config.SetHTTPUtil(provider);
	con.BeginTransaction();
	auto &fs = FileSystem::GetFileSystem(*con.context);
	REQUIRE_THROWS_MATCHES(
	    fs.OpenFile("http://127.0.0.1:1/metadata",
	                FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_NULL_IF_NOT_EXISTS),
	    std::exception,
	    ExceptionMatches(ExceptionType::IO, Catch::Equals("UNKNOWN: incomplete HEAD response error for HTTP HEAD "
	                                                      "to 'http://127.0.0.1:1/metadata'")));
	CHECK(provider->head_requests == (provider->probe_first ? 2 : 1));
	CHECK(provider->get_requests == (provider->probe_first ? 1 : 0));
	con.Rollback();
}

TEST_CASE("HTTP range fallback completes metadata discovery", "[httpfs][head][range-probe][full-download]") {
	const string client = GENERATE("curl", "httplib");
	CAPTURE(client);
	MockS3ServerConfig config;
	config.range.advertise = false;
	config.range.behavior = MockS3RangeBehavior::IGNORE_RANGE;
	config.failures.transient_head_failures = 2;
	config.failures.failure_is_request_timeout = false;
	bool missing_file = false;
	timestamp_t expected_last_modified;
	SECTION("missing files honor null-if-not-exists") {
		missing_file = true;
		config.auth.refresh_target = MockS3RefreshTarget::FULL_GET;
		config.auth.stale_authorization = "Bearer missing-file";
		config.auth.stale_status = 404;
		config.auth.stale_error_code = "NoSuchKey";
	}
	SECTION("metadata comes from the completed download") {
		config.metadata.get_response_headers = {{"Last-Modified", "Wed, 01 Jan 2020 00:00:00 GMT"}};
		const string last_modified = "Thu, 02 Jan 2020 00:00:00 GMT";
		config.full_get.response_headers = {{"ETag", "\"download-etag\""}, {"Last-Modified", last_modified}};
		REQUIRE(HTTPFileSystem::TryParseLastModifiedTime(last_modified, expected_last_modified));
	}
	MockS3Server server(std::move(config));
	DuckDB db(nullptr);
	Connection con(db);
	HTTPTestHelper::Configure(db, con, 0, client);
	HTTPTestHelper::RequireQueryOk(con, "SET force_download_threshold=0");
	if (missing_file) {
		HTTPTestHelper::RequireQueryOk(con, "CREATE SECRET missing_file (TYPE http, SCOPE '" + server.HTTPPath() +
		                                        "', BEARER_TOKEN 'missing-file')");
	}
	con.BeginTransaction();
	auto &fs = FileSystem::GetFileSystem(*con.context);
	const auto flags =
	    FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO | FileFlags::FILE_FLAGS_NULL_IF_NOT_EXISTS;
	for (idx_t open_idx = 0; open_idx < 2; open_idx++) {
		CAPTURE(open_idx);
		unique_ptr<FileHandle> handle;
		CHECK_NOTHROW(handle = fs.OpenFile(server.HTTPPath(), flags));
		if (missing_file) {
			CHECK_FALSE(handle);
		} else {
			REQUIRE(handle);
			auto &hfh = handle->Cast<HTTPFileHandle>();
			CHECK(hfh.initialized);
			CHECK(handle->GetFileSize() == server.ObjectData().size());
			CHECK(hfh.etag == "\"download-etag\"");
			CHECK(hfh.last_modified == expected_last_modified);
			// Keep the range probe, but make the next open discover metadata and download again.
			hfh.file_state->InvalidateCachedFile();
		}
	}
	auto observations = server.Observations();
	CHECK(HTTPTestHelper::CountRequests(observations, "HEAD", 400) == 2);
	CHECK(HTTPTestHelper::CountRangeRequests(observations, 200) == 1);
	CHECK(HTTPTestHelper::CountRequests(observations, "GET", missing_file ? 404 : 200) == 2);
	con.Rollback();
}

TEST_CASE("HTTP metadata probes only follow eligible HEAD responses", "[httpfs][head][range-probe]") {
	class MetadataHTTPUtil : public HTTPFSCurlUtil {
	public:
		explicit MetadataHTTPUtil(DatabaseInstance &db) : HTTPFSCurlUtil(false, &db) {
		}

		unique_ptr<HTTPResponse> SendRequest(BaseRequest &request, unique_ptr<HTTPClient> &) override {
			if (request.type == RequestType::HEAD_REQUEST) {
				head_requests++;
				auto response = make_uniq<HTTPResponse>(
				    follow_up && head_requests == 1 ? HTTPStatusCode::MethodNotAllowed_405 : head_status);
				response->reason = "HEAD rejected";
				response->headers.Set("X-Request-Id", "head-response");
				return response;
			}
			REQUIRE(request.type == RequestType::GET_REQUEST);
			get_requests++;
			auto response = make_uniq<HTTPResponse>(HTTPStatusCode::PartialContent_206);
			response->headers.Set("Content-Length", "2");
			if (!follow_up) {
				response->headers.Set("Content-Range", "bytes 0-1/1234");
			}
			return response;
		}

		HTTPStatusCode head_status = HTTPStatusCode::OK_200;
		bool follow_up = false;
		idx_t head_requests = 0;
		idx_t get_requests = 0;
	};

	DuckDB db(nullptr);
	Connection con(db);
	HTTPTestHelper::Configure(db, con, 0, "curl", false);
	HTTPTestHelper::RequireQueryOk(con, "SET force_download_threshold=0");
	auto provider = make_shared_ptr<MetadataHTTPUtil>(*db.instance);
	bool expect_probe_success = false;
	SECTION("method and authorization failures allow a range probe") {
		provider->head_status =
		    GENERATE(HTTPStatusCode::BadRequest_400, HTTPStatusCode::Unauthorized_401, HTTPStatusCode::Forbidden_403,
		             HTTPStatusCode::MethodNotAllowed_405, HTTPStatusCode::NotImplemented_501);
		expect_probe_success = true;
	}
	SECTION("other statuses do not start a range probe") {
		provider->head_status = GENERATE(HTTPStatusCode::MovedPermanently_301, HTTPStatusCode::NotFound_404,
		                                 HTTPStatusCode::Conflict_409, HTTPStatusCode::Gone_410,
		                                 HTTPStatusCode::TooManyRequests_429, HTTPStatusCode::InternalServerError_500);
	}
	SECTION("a rejected follow-up HEAD retains its HTTP error and explains the missing size") {
		provider->follow_up = true;
		provider->head_status = GENERATE(HTTPStatusCode::Forbidden_403, HTTPStatusCode::InternalServerError_500);
	}
	CAPTURE(provider->head_status, provider->follow_up);
	db.instance->config.SetHTTPUtil(provider);
	con.BeginTransaction();
	auto &fs = FileSystem::GetFileSystem(*con.context);
	ErrorData error;
	unique_ptr<FileHandle> handle;
	try {
		handle =
		    fs.OpenFile("http://127.0.0.1:1/metadata", FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO);
	} catch (const std::exception &ex) {
		error = ErrorData(ex);
	}
	INFO(error.Message());
	if (expect_probe_success) {
		REQUIRE_FALSE(error.HasError());
		REQUIRE(handle);
		CHECK(handle->GetFileSize() == 1234);
	} else {
		REQUIRE(error.HasError());
		REQUIRE(error.Type() == ExceptionType::HTTP);
		CHECK(error.ExtraInfo().at("status_code") == to_string(static_cast<int>(provider->head_status)));
		CHECK(error.ExtraInfo().at("reason") == "HEAD rejected");
		CHECK(error.ExtraInfo().at("header_X-Request-Id") == "head-response");
		CHECK(StringUtil::Contains(error.RawMessage(), "http://127.0.0.1:1/metadata"));
		if (provider->follow_up) {
			CHECK(StringUtil::Contains(error.RawMessage(), "did not expose Content-Range"));
		}
	}
	CHECK(provider->head_requests == (provider->follow_up ? 2 : 1));
	CHECK(provider->get_requests == (expect_probe_success || provider->follow_up ? 1 : 0));
	con.Rollback();
}

TEST_CASE("HTTP request errors preserve diagnostics and request context", "[httpfs][errors]") {
	HTTPResponse response(HTTPStatusCode::OK_200);
	const string display_url = "s3://bucket/object";

	SECTION("HTTP statuses are not request errors") {
		response.status = GENERATE(HTTPStatusCode::OK_200, HTTPStatusCode::ServiceUnavailable_503);
		REQUIRE_NOTHROW(HTTPFSUtil::ThrowIfRequestError(response, RequestType::GET_REQUEST, display_url));
	}
	SECTION("plain request errors take precedence over a successful status") {
		response.url = "https://endpoint.invalid/object?private-parameter";
		response.reason = "OK";
		response.retry_note = GENERATE("", " (retry limit reached)");
		response.request_error = {HTTPRequestErrorType::UNKNOWN, "connection closed"};
		REQUIRE_THROWS_MATCHES(
		    HTTPFSUtil::ThrowIfRequestError(response, RequestType::DELETE_REQUEST, display_url), std::exception,
		    ExceptionMatches(ExceptionType::IO, Catch::Equals("UNKNOWN: connection closed" + response.retry_note +
		                                                      " error for HTTP DELETE to 's3://bucket/object'")));
		CHECK(response.reason == "OK");
		CHECK(response.GetRequestError().GetMessage() == "connection closed");
	}
	SECTION("empty request diagnostics retain their error category") {
		response.reason = "OK";
		response.retry_note = GENERATE("", " (retry limit reached)");
		response.request_error = {HTTPRequestErrorType::TRANSPORT, ""};
		REQUIRE_THROWS_MATCHES(
		    HTTPFSUtil::ThrowIfRequestError(response, RequestType::GET_REQUEST, display_url), std::exception,
		    ExceptionMatches(ExceptionType::IO, Catch::Equals("TRANSPORT" + response.retry_note +
		                                                      " error for HTTP GET to 's3://bucket/object'")));
		CHECK(response.GetRequestError().GetMessage().empty());
	}
	SECTION("exception-shaped request errors are reported as plain text") {
		const auto type = GENERATE(ExceptionType::IO, ExceptionType::HTTP, ExceptionType::INVALID_INPUT);
		const unordered_map<string, string> extra_info = {
		    {"status_code", "503"}, {"response_body", "response details"}, {"header_x-request-id", "request-42"}};
		const Exception original(extra_info, type, "callback failed");
		response.request_error = {HTTPRequestErrorType::UNKNOWN, original.what()};
		const string expected_message =
		    "UNKNOWN: " + string(original.what()) + " error for HTTP GET to 's3://bucket/object'";
		auto report_error = [&]() {
			try {
				HTTPFSUtil::ThrowIfRequestError(response, RequestType::GET_REQUEST, display_url);
			} catch (const std::exception &ex) {
				CHECK(ErrorData(ex).ExtraInfo().empty());
				throw;
			}
		};
		REQUIRE_THROWS_MATCHES(report_error(), std::exception,
		                       ExceptionMatches(ExceptionType::IO, Catch::Equals(expected_message)));
	}
}

TEST_CASE("HTTP GET failures retain their responses and leave output buffers untouched", "[httpfs][errors][retry]") {
	const string client = GENERATE("curl", "httplib");
	const bool full_download = GENERATE(false, true);
	CAPTURE(client, full_download);
	MockS3ServerConfig config;
	config.auth.refresh_target = full_download ? MockS3RefreshTarget::FULL_GET : MockS3RefreshTarget::RANGE_GET;
	config.auth.stale_authorization = "Bearer rejected";
	config.auth.stale_status = 503;
	config.auth.stale_error_code = string(65536, 'x');
	config.auth.response_headers = {
	    {"X-Request-Id", "first"}, {"X-Request-Id", "second"}, {"ETag", "\"not-the-object\""}};
	auto expected_body = "<Error><Code>" + config.auth.stale_error_code;
	expected_body.resize(65536);
	MockS3Server server(std::move(config));
	DuckDB db(nullptr);
	Connection con(db);
	HTTPTestHelper::Configure(db, con, 0, client);
	HTTPTestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	auto &fs = FileSystem::GetFileSystem(*con.context);
	auto handle = fs.OpenFile(server.HTTPPath(), FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO);
	auto &hfh = handle->Cast<HTTPFileHandle>();
	auto &httpfs = handle->file_system.Cast<HTTPFileSystem>();
	auto read_config = hfh.GetReadConfig();
	read_config.auto_fallback_to_full_download = false;
	HTTPHeaders headers;
	headers.Set("Authorization", "Bearer rejected");
	unique_ptr<HTTPResponse> response;
	try {
		if (full_download) {
			auto download = make_shared_ptr<CachedFile>()->StartDownload(*hfh.buffer_allocator);
			REQUIRE(download);
			response = httpfs.GetRequest(hfh, server.HTTPPath(), headers, read_config, *download).response;
			// Finalize the isolated download only to inspect its buffered bytes.
			CHECK(download->Finalize(HTTPMetadataCacheEntry())->GetSize() == 0);
		} else {
			string buffer(4, '?');
			response = httpfs
			               .GetRangeRequest(hfh, server.HTTPPath(), headers, read_config, 0,
			                                data_ptr_cast(buffer.data()), buffer.size())
			               .response;
			CHECK(buffer == "????");
		}
	} catch (std::exception &ex) {
		FAIL(ErrorData(ex).RawMessage());
	}
	REQUIRE(response);
	REQUIRE_FALSE(response->HasRequestError());
	CHECK(response->status == HTTPStatusCode::ServiceUnavailable_503);
	CHECK_FALSE(response->Success());
	CHECK(response->body == expected_body);
	CHECK(response->headers.GetHeaderValues("X-Request-Id") == vector<string> {"first", "second"});
	HTTPTestHelper::RequireQueryOk(con, "ROLLBACK");
}

TEST_CASE("HTTP GET request errors take precedence over precondition failures", "[httpfs][errors][etag]") {
	class PreconditionHTTPUtil : public HTTPFSCurlUtil {
	public:
		PreconditionHTTPUtil(DatabaseInstance &db, bool request_error_p, bool serialized_p)
		    : HTTPFSCurlUtil(false, &db), request_error(request_error_p), serialized(serialized_p) {
		}

		unique_ptr<HTTPResponse> SendRequest(BaseRequest &request, unique_ptr<HTTPClient> &client) override {
			if (request.type != RequestType::GET_REQUEST) {
				return HTTPFSCurlUtil::SendRequest(request, client);
			}
			auto response = make_uniq<HTTPResponse>(HTTPStatusCode::PreconditionFailed_412);
			if (request_error) {
				response->request_error = {HTTPRequestErrorType::UNKNOWN,
				                           serialized ? IOException("incomplete response").what()
				                                      : "incomplete response"};
			}
			return response;
		}

	private:
		bool request_error;
		bool serialized;
	};
	const bool full_download = GENERATE(false, true);
	const bool request_error = GENERATE(false, true);
	const bool serialized = GENERATE(false, true);
	CAPTURE(full_download, request_error, serialized);
	MockS3Server server {MockS3ServerConfig()};
	DuckDB db(nullptr);
	Connection con(db);
	HTTPTestHelper::Configure(db, con, 0, "curl", false);
	db.instance->config.SetHTTPUtil(make_shared_ptr<PreconditionHTTPUtil>(*db.instance, request_error, serialized));
	HTTPTestHelper::RequireQueryOk(con, "SET force_download_threshold=0");
	HTTPTestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	auto &fs = FileSystem::GetFileSystem(*con.context);
	auto handle = fs.OpenFile(server.HTTPPath(), FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO);
	auto &hfh = handle->Cast<HTTPFileHandle>();
	REQUIRE(hfh.GetReadConfig().condition.type == HTTPReadConditionType::ETAG);
	auto read = [&]() {
		if (full_download) {
			bool write_cache;
			handle->file_system.Cast<HTTPFileSystem>().FullDownload(hfh, hfh.GetReadConfig(), write_cache);
		} else {
			char buffer;
			handle->Read(*con.context, &buffer, 1, 0);
		}
	};
	auto type = request_error ? ExceptionType::IO : ExceptionType::HTTP;
	auto message = request_error ? "incomplete response" : "changed after it was opened";
	REQUIRE_THROWS_MATCHES(read(), std::exception, ExceptionMatches(type, Catch::Contains(message)));
	HTTPTestHelper::RequireQueryOk(con, "ROLLBACK");
}

TEST_CASE("HTTP range reads reject truncated response bodies", "[httpfs][short-read]") {
	SECTION("persistent transfer truncation exhausts retries") {
		const bool metadata_probe = GENERATE(false, true);
		CAPTURE(metadata_probe);
		RunPersistentShortRead(metadata_probe);
	}
	SECTION("transient transfer truncation is replaced by a complete retry") {
		RunTransientShortRead();
	}
	SECTION("a cleanly terminated short response is rejected") {
		const auto scheme = GENERATE("http", "s3", "hf");
		CAPTURE(scheme);
		RunSuccessfulShortResponse(scheme);
	}
}

TEST_CASE("HTTP range readers resume after the first response headers", "[httpfs][range-probe]") {
	SECTION("curl") {
		RunParallelRangeHeaderRelease("curl");
	}
	SECTION("httplib") {
		RunParallelRangeHeaderRelease("httplib");
	}
}

TEST_CASE("HTTP full-download fallback is single-flight", "[httpfs][full-download][range-probe]") {
	SECTION("curl with separate handles") {
		RunFullDownloadSingleFlight("curl", false);
	}
	SECTION("curl with a shared handle") {
		RunFullDownloadSingleFlight("curl", true);
	}
	SECTION("httplib with separate handles") {
		RunFullDownloadSingleFlight("httplib", false);
	}
	SECTION("httplib with a shared handle") {
		RunFullDownloadSingleFlight("httplib", true);
	}
}

TEST_CASE("HTTP cached downloads retain an existing handle's ETag condition", "[httpfs][full-download][etag]") {
	for (const string client : {"curl", "httplib"}) {
		MockS3ServerConfig config;
		config.metadata.response_headers = {{"Cache-Control", "no-store"}};
		MockS3Server server(std::move(config));
		DuckDB db(nullptr);
		Connection con(db);
		HTTPTestHelper::Configure(db, con, 0, client);
		HTTPTestHelper::RequireQueryOk(con, "BEGIN");
		auto &fs = FileSystem::GetFileSystem(*con.context);
		const auto flags = FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO;
		auto new_handle = fs.OpenFile(server.HTTPPath(), flags);
		OpenFileInfo info(server.HTTPPath());
		info.extended_info = make_shared_ptr<ExtendedOpenFileInfo>();
		info.extended_info->options["last_modified"] = Value::TIMESTAMP(timestamp_t(0));
		info.extended_info->options["file_size"] = Value::UBIGINT(server.ObjectData().size());
		info.extended_info->options["etag"] = "\"older-etag\"";
		auto old_handle = fs.OpenFile(info, flags);
		auto &new_http = new_handle->Cast<HTTPFileHandle>();
		bool write_cache = false;
		new_handle->file_system.Cast<HTTPFileSystem>().FullDownload(new_http, new_http.GetReadConfig(), write_cache);
		string data(5, '?');
		REQUIRE_THROWS_WITH(old_handle->Read(*con.context, &data[0], data.size(), 0),
		                    Catch::Contains("do not match the version"));
		REQUIRE(data == "?????");
		REQUIRE(old_handle->Cast<HTTPFileHandle>().etag == "\"older-etag\"");
		new_handle->Read(*con.context, &data[0], data.size(), 0);
		REQUIRE(data == server.ObjectData().substr(0, data.size()));
		HTTPTestHelper::RequireQueryOk(con, "COMMIT");
	}
}

TEST_CASE("HTTP cached downloads accept absent GET ETags", "[httpfs][full-download][etag]") {
	for (const string client : {"curl", "httplib"}) {
		for (const auto behavior : {MockS3ETagBehavior::OMIT, MockS3ETagBehavior::EMPTY}) {
			CAPTURE(client, behavior);
			MockS3ServerConfig config;
			config.object.data = "old bytes";
			config.metadata.etag = "W/\"same\"";
			config.metadata.get_etag_behavior = behavior;
			MockS3Server server(std::move(config));
			DuckDB db(nullptr);
			Connection con(db);
			HTTPTestHelper::Configure(db, con, 0, client);
			HTTPTestHelper::RequireQueryOk(con, "SET force_download_threshold=1024");
			HTTPTestHelper::RequireQueryOk(con, "BEGIN");
			auto &fs = FileSystem::GetFileSystem(*con.context);
			auto handle = fs.OpenFile(server.HTTPPath(), FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO);
			auto &hfh = handle->Cast<HTTPFileHandle>();
			REQUIRE(hfh.etag == "W/\"same\"");
			REQUIRE(hfh.GetReadConfig().condition.type == HTTPReadConditionType::NONE);
			auto outcome = HTTPTestHelper::TryReadHandle(con, *handle, 0, server.ObjectData().size());
			INFO(outcome.error);
			REQUIRE_FALSE(outcome.failed);
			REQUIRE(outcome.data == server.ObjectData());
			bool write_cache = false;
			auto cached =
			    handle->file_system.Cast<HTTPFileSystem>().FullDownload(hfh, hfh.GetReadConfig(), write_cache);
			REQUIRE(cached->GetMetadata().etag.empty());
			REQUIRE(hfh.etag == "W/\"same\"");
			auto observations = server.Observations();
			REQUIRE(HTTPTestHelper::CountRequests(observations, "HEAD", 200) == 1);
			REQUIRE(HTTPTestHelper::CountRequests(observations, "GET", 200) == 1);
			HTTPTestHelper::RequireQueryOk(con, "COMMIT");
		}
	}
}

TEST_CASE("HTTP CSV auto-detection reads data when HEAD reports zero bytes", "[httpfs][full-download][issue-5924]") {
	for (const string client : {"curl", "httplib"}) {
		for (const bool chunked : {false, true}) {
			CAPTURE(client, chunked);
			MockS3ServerConfig config;
			config.object.key = "stock-exchanges";
			config.object.data = "csvbase_row_id,Continent,Country,Name,MIC,Last changed\n"
			                     "1,Africa,Lesotho,HYBSE,,2019-03-25\n"
			                     "2,Asia,Kazakhstan,Astana International Financial Centre,AIXK,2018-11-18\n"
			                     "3,Western Europe,Germany,Börse Berlin,XBER,2017-08-16\n"
			                     "4,Asia,\"Korea, Republic of\",Korea Exchange,XKRX,2017-08-16\n";
			// Regression for duckdb/duckdb#5924: sniff the downloaded CSV even when HEAD reports no data.
			config.metadata.head_content_length = 0;
			config.range.advertise = false;
			config.range.behavior = MockS3RangeBehavior::IGNORE_RANGE;
			config.full_get.chunked = chunked;
			MockS3Server server(std::move(config));

			DuckDB db(nullptr);
			Connection con(db);
			HTTPTestHelper::Configure(db, con, 0, client);
			HTTPTestHelper::RequireQueryOk(con, "SET force_download_threshold=0");
			auto result = con.Query("SELECT * FROM read_csv_auto('" + server.HTTPPath() + "')");
			REQUIRE(result);
			INFO((result->HasError() ? result->GetError() : string()));
			REQUIRE_FALSE(result->HasError());
			auto expected = con.Query(
			    "SELECT * FROM (VALUES "
			    "(1::BIGINT, 'Africa', 'Lesotho', 'HYBSE', NULL, DATE '2019-03-25'), "
			    "(2, 'Asia', 'Kazakhstan', 'Astana International Financial Centre', 'AIXK', DATE '2018-11-18'), "
			    "(3, 'Western Europe', 'Germany', 'Börse Berlin', 'XBER', DATE '2017-08-16'), "
			    "(4, 'Asia', 'Korea, Republic of', 'Korea Exchange', 'XKRX', DATE '2017-08-16')"
			    ") AS expected(csvbase_row_id, Continent, Country, Name, MIC, \"Last changed\")");
			REQUIRE(expected);
			REQUIRE_FALSE(expected->HasError());
			REQUIRE(result->Equals(*expected));

			const auto observations = server.Observations();
			INFO(MockS3DescribeObservations(observations));
			REQUIRE(HTTPTestHelper::CountRequests(observations, "HEAD", 200) == 1);
			REQUIRE(HTTPTestHelper::CountRequests(observations, "GET", 200) == 1);
		}
	}
}

TEST_CASE("HTTP full-download fallback rejects HEAD and GET length mismatches", "[httpfs][full-download][issue-354]") {
	MockS3ServerConfig config;
	config.object.data = "AB";
	config.metadata.head_content_length = 3;
	config.range.behavior = MockS3RangeBehavior::IGNORE_RANGE;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	HTTPTestHelper::Configure(db, con, 0);
	HTTPTestHelper::RequireQueryOk(con, "SET enable_http_metadata_cache=true");

	HTTPTestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	auto initial_outcome = HTTPTestHelper::TryReadRange(con, server.HTTPPath(), 0, 1);
	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	INFO(initial_outcome.error);
	REQUIRE(initial_outcome.failed);
	REQUIRE_FALSE(initial_outcome.internal_error);
	REQUIRE(initial_outcome.error.find("size reported by HEAD") != string::npos);
	REQUIRE(initial_outcome.error.find("full GET downloaded") != string::npos);
	REQUIRE(HTTPTestHelper::CountRequests(observations, "HEAD", 200) == 1);
	REQUIRE(HTTPTestHelper::CountRequests(observations, "GET", 200, "bytes=0-0") == 1);
	REQUIRE(HTTPTestHelper::CountRequests(observations, "GET", 200) == 1);

	auto &fs = FileSystem::GetFileSystem(*con.context);
	auto reopened = fs.OpenFile(server.HTTPPath(), FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO);
	REQUIRE(reopened->Cast<HTTPFileHandle>().etag == "\"httpfs-refresh-test-etag\"");
	auto reopened_outcome = HTTPTestHelper::TryReadHandle(con, *reopened, 0, 1);
	INFO(reopened_outcome.error);
	REQUIRE(reopened_outcome.failed);
	REQUIRE_FALSE(reopened_outcome.internal_error);

	observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(HTTPTestHelper::CountRequests(observations, "HEAD", 200) == 1);
	REQUIRE(HTTPTestHelper::CountRequests(observations, "GET", 200, "bytes=0-0") == 2);
	REQUIRE(HTTPTestHelper::CountRequests(observations, "GET", 200) == 2);
	HTTPTestHelper::RequireQueryOk(con, "SELECT 42");

	HTTPTestHelper::RequireQueryOk(con, "SET force_download=true");
	REQUIRE(HTTPTestHelper::ReadRange(con, server.HTTPPath(), 0, 2) == "AB");
	HTTPTestHelper::RequireQueryOk(con, "COMMIT");
}

struct RangeRetryRead {
	HTTPReadOutcome outcome;
	//! Statuses of the range GETs in order; a dropped transfer counts as 206
	vector<int> range_statuses;
	idx_t full_gets = 0;
	idx_t bytes_received = 0;
	vector<MockS3RequestObservation> observations;
};

static void ConfigureRangeRetry(const MockS3Server &server, DuckDB &db, Connection &con, const string &client,
                                idx_t retries) {
	HTTPTestHelper::Configure(db, con, retries, client);
	HTTPTestHelper::RequireQueryOk(con, "CREATE SECRET range_retry (TYPE S3, KEY_ID 'test-key', SECRET 'test-secret', "
	                                    "REGION 'us-east-1', ENDPOINT '" +
	                                        server.Endpoint() + "', URL_STYLE 'path', USE_SSL false)");
}

//! An object large enough to retry an ignored range before a full download
static MockS3ServerConfig RangeRetryConfig() {
	static const string LARGE_OBJECT = HTTPTestHelper::CreateObjectData(17ULL * 1024 * 1024);
	MockS3ServerConfig config;
	config.object.data = LARGE_OBJECT;
	return config;
}

//! Reads one range of an object from a new server, and checks the data of a successful read
static RangeRetryRead ReadWithRangeRetries(MockS3ServerConfig config, const string &client, idx_t retries,
                                           bool s3 = false, bool auto_fallback = true) {
	MockS3Server server(std::move(config));
	DuckDB db(nullptr);
	Connection con(db);
	ConfigureRangeRetry(server, db, con, client, retries);
	HTTPTestHelper::RequireQueryOk(
	    con, StringUtil::Format("SET auto_fallback_to_full_download=%s", auto_fallback ? "true" : "false"));

	RangeRetryRead result;
	HTTPTestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	result.outcome = HTTPTestHelper::TryReadRange(con, s3 ? server.S3Path() : server.HTTPPath(), 3, 16);
	result.bytes_received = HTTPState::TryGetState(*con.context)->GetCounters().total_bytes_received;
	HTTPTestHelper::RequireQueryOk(con, "ROLLBACK");
	REQUIRE_FALSE(result.outcome.internal_error);
	if (!result.outcome.failed) {
		REQUIRE(result.outcome.data == server.ObjectData().substr(3, 16));
	}
	result.observations = server.Observations();
	for (const auto &observation : result.observations) {
		if (observation.method != "GET") {
			continue;
		}
		if (observation.range.empty()) {
			result.full_gets++;
		} else {
			result.range_statuses.push_back(observation.status);
		}
	}
	return result;
}

TEST_CASE("Range requests answered with the full body are retried", "[httpfs][range-retry]") {
	const string client = GENERATE("curl", "httplib");
	const bool s3 = GENERATE(false, true);
	const bool advertise = GENERATE(false, true);
	CAPTURE(client, s3, advertise);
	auto config = RangeRetryConfig();
	config.range.advertise = advertise;
	config.range.script = {200};
	auto read = ReadWithRangeRetries(std::move(config), client, 1, s3);
	INFO(read.outcome.error);
	REQUIRE_FALSE(read.outcome.failed);
	REQUIRE(read.range_statuses == vector<int> {200, 206});
	REQUIRE(read.full_gets == 0);
}

TEST_CASE("HTTP falls back to a full download once range retries are exhausted", "[httpfs][range-retry]") {
	const string client = GENERATE("curl", "httplib");
	const bool advertise = GENERATE(false, true);
	const idx_t retries = GENERATE(0, 3);
	CAPTURE(client, advertise, retries);
	auto config = RangeRetryConfig();
	config.range.advertise = advertise;
	config.range.behavior = MockS3RangeBehavior::IGNORE_RANGE;
	auto read = ReadWithRangeRetries(std::move(config), client, retries);
	INFO(read.outcome.error);
	REQUIRE_FALSE(read.outcome.failed);
	// One retry while range support is unknown, http_retries once the server advertised it
	REQUIRE(read.range_statuses == vector<int>(1 + (advertise ? retries : MinValue<idx_t>(retries, 1)), 200));
	REQUIRE(read.full_gets == 1);
}

TEST_CASE("Ignored ranges are not retried when the full download is small", "[httpfs][range-retry]") {
	const string client = GENERATE("curl", "httplib");
	const bool auto_fallback = GENERATE(false, true);
	const bool at_threshold = GENERATE(false, true);
	CAPTURE(client, auto_fallback, at_threshold);
	MockS3ServerConfig config;
	// The read asks for 16 bytes
	config.object.data = HTTPTestHelper::CreateObjectData(16 + 16ULL * 1024 * 1024 - (at_threshold ? 0 : 1));
	config.range.script = {200};
	auto read = ReadWithRangeRetries(std::move(config), client, 3, false, auto_fallback);
	INFO(read.outcome.error);
	REQUIRE_FALSE(read.outcome.failed);
	const bool retried = !auto_fallback || at_threshold;
	REQUIRE(read.range_statuses == (retried ? vector<int> {200, 206} : vector<int> {200}));
	REQUIRE(read.full_gets == (retried ? 0 : 1));
}

TEST_CASE("A full body shorter than the requested range is not retried", "[httpfs][range-retry]") {
	const string client = GENERATE("curl", "httplib");
	CAPTURE(client);
	MockS3ServerConfig config;
	// The read asks for 16 bytes
	config.object.data = HTTPTestHelper::CreateObjectData(8);
	config.range.behavior = MockS3RangeBehavior::IGNORE_RANGE;
	auto read = ReadWithRangeRetries(std::move(config), client, 3);
	INFO(read.outcome.error);
	REQUIRE(read.range_statuses == vector<int> {200});
	REQUIRE(read.full_gets == 1);
}

TEST_CASE("The single retry of an ignored range does not use up the retry quota of the host", "[httpfs][range-retry]") {
	static constexpr idx_t READS = 5;
	const string client = GENERATE("curl", "httplib");
	CAPTURE(client);
	auto config = RangeRetryConfig();
	config.range.advertise = false;
	config.range.behavior = MockS3RangeBehavior::IGNORE_RANGE;
	MockS3Server server(std::move(config));
	DuckDB db(nullptr);
	Connection con(db);
	HTTPTestHelper::Configure(db, con, 3, client);
	for (idx_t i = 0; i < READS; i++) {
		HTTPTestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
		auto outcome = HTTPTestHelper::TryReadRange(con, server.HTTPPath(), 3, 16);
		HTTPTestHelper::RequireQueryOk(con, "ROLLBACK");
		INFO(outcome.error);
		REQUIRE_FALSE(outcome.failed);
	}
	REQUIRE(HTTPTestHelper::CountRangeRequests(server.Observations(), 200) == 2 * READS);
	auto quota = db.instance->config.GetHTTPUtil().GetRetryQuota("http://" + server.Endpoint());
	REQUIRE(quota->Available() == HTTPRetryQuota::INITIAL_CAPACITY);
}

TEST_CASE("Ignored ranges leave the host's retries to real failures", "[httpfs][range-retry]") {
	const string client = GENERATE("curl", "httplib");
	const bool large = GENERATE(false, true);
	CAPTURE(client, large);
	auto config = RangeRetryConfig();
	if (!large) {
		config.object.data = HTTPTestHelper::CreateObjectData(8192);
	}
	config.range.advertise = false;
	// Ranges are ignored, then one request fails, then they are honoured
	config.range.script = vector<int>(200, 200);
	config.range.script.push_back(500);
	MockS3Server server(std::move(config));
	DuckDB db(nullptr);
	Connection con(db);
	HTTPTestHelper::Configure(db, con, 3, client);
	while (HTTPTestHelper::CountRangeRequests(server.Observations(), 206) == 0) {
		HTTPTestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
		auto outcome = HTTPTestHelper::TryReadRange(con, server.HTTPPath(), 113, 1024);
		HTTPTestHelper::RequireQueryOk(con, "ROLLBACK");
		INFO(outcome.error);
		REQUIRE_FALSE(outcome.failed);
	}
	REQUIRE(HTTPTestHelper::CountRangeRequests(server.Observations(), 500) == 1);
}

TEST_CASE("S3 reports the status of a retried range request", "[httpfs][range-retry]") {
	const string client = GENERATE("curl", "httplib");
	CAPTURE(client);
	MockS3ServerConfig config;
	config.object.data = HTTPTestHelper::CreateObjectData(8192);
	config.range.script = vector<int>(101, 403);
	config.range.script[0] = 200;
	MockS3Server server(std::move(config));
	DuckDB db(nullptr);
	Connection con(db);
	ConfigureRangeRetry(server, db, con, client, 2);
	HTTPTestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	auto outcome = HTTPTestHelper::TryReadRange(con, server.S3Path(), 113, 1024);
	HTTPTestHelper::RequireQueryOk(con, "ROLLBACK");
	INFO(outcome.error);
	REQUIRE(StringUtil::Contains(outcome.error, "403"));
}

TEST_CASE("Ignored ranges are not retried once the retry quota of the host is used up", "[httpfs][range-retry]") {
	const string client = GENERATE("curl", "httplib");
	CAPTURE(client);
	auto config = RangeRetryConfig();
	config.range.script = {200};
	MockS3Server server(std::move(config));
	DuckDB db(nullptr);
	Connection con(db);
	HTTPTestHelper::Configure(db, con, 3, client);
	auto quota = db.instance->config.GetHTTPUtil().GetRetryQuota("http://" + server.Endpoint());
	quota->AcquireUpTo(HTTPRetryQuota::INITIAL_CAPACITY);
	HTTPTestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	auto outcome = HTTPTestHelper::TryReadRange(con, server.HTTPPath(), 3, 16);
	HTTPTestHelper::RequireQueryOk(con, "ROLLBACK");
	INFO(outcome.error);
	REQUIRE_FALSE(outcome.failed);
	REQUIRE(HTTPTestHelper::CountRangeRequests(server.Observations(), 200) == 1);
	REQUIRE(HTTPTestHelper::CountRangeRequests(server.Observations(), 206) == 0);
}

TEST_CASE("Failed requests do not use up the retry of an ignored range", "[httpfs][range-retry]") {
	const string client = GENERATE("curl", "httplib");
	const int failure = GENERATE(503, 0);
	CAPTURE(client, failure);
	auto config = RangeRetryConfig();
	config.range.advertise = false;
	config.range.script = {failure, 200};
	auto read = ReadWithRangeRetries(std::move(config), client, 3);
	INFO(read.outcome.error);
	REQUIRE_FALSE(read.outcome.failed);
	REQUIRE(read.range_statuses == vector<int> {failure == 0 ? 206 : failure, 200, 206});
	REQUIRE(read.full_gets == 0);
}

TEST_CASE("An honoured range allows more retries of ignored ranges", "[httpfs][range-retry]") {
	const string client = GENERATE("curl", "httplib");
	const bool s3 = GENERATE(false, true);
	CAPTURE(client, s3);
	auto config = RangeRetryConfig();
	config.range.advertise = false;
	// The dropped 206 shows that the server supports ranges
	config.range.script = {0, 200, 200};
	auto read = ReadWithRangeRetries(std::move(config), client, 3, s3);
	INFO(read.outcome.error);
	REQUIRE_FALSE(read.outcome.failed);
	REQUIRE(read.range_statuses == vector<int> {206, 200, 200, 206});
	REQUIRE(read.full_gets == 0);
}

TEST_CASE("A range request in flight learns range support from another one", "[httpfs][range-retry]") {
	RangeRequestState state;
	// Without a fallback, requests do not wait for each other
	auto in_flight = state.BeginRequest(false);
	REQUIRE(in_flight.Support() == RangeRequestSupport::UNKNOWN);
	state.BeginRequest(false).MarkSupported();
	REQUIRE(in_flight.Support() == RangeRequestSupport::SUPPORTED);
	// The other request can also give up on ranges
	auto supported = state.BeginRequest();
	state.BeginRequest().MarkNotSupported();
	REQUIRE(supported.Support() == RangeRequestSupport::NOT_SUPPORTED);
}

TEST_CASE("HTTP falls back to a full download when the retry of an ignored range fails", "[httpfs][range-retry]") {
	const string client = GENERATE("curl", "httplib");
	const bool advertise = GENERATE(false, true);
	const int failure = GENERATE(500, 0);
	CAPTURE(client, advertise, failure);
	auto config = RangeRetryConfig();
	config.range.advertise = advertise;
	config.range.script = {200, failure, failure, failure};
	auto read = ReadWithRangeRetries(std::move(config), client, 3);
	INFO(read.outcome.error);
	REQUIRE_FALSE(read.outcome.failed);
	const int status = failure == 0 ? 206 : failure;
	REQUIRE(read.range_statuses == vector<int> {200, status, status, status});
	REQUIRE(read.full_gets == 1);
}

TEST_CASE("Ignored ranges without a Content-Length are retried", "[httpfs][range-retry]") {
	const string client = GENERATE("curl", "httplib");
	const bool s3 = GENERATE(false, true);
	const bool first_has_length = GENERATE(false, true);
	CAPTURE(client, s3, first_has_length);
	auto config = RangeRetryConfig();
	if (first_has_length) {
		config.range.script = {200};
	}
	config.range.behavior = MockS3RangeBehavior::IGNORE_RANGE;
	config.full_get.chunked = true;
	auto read = ReadWithRangeRetries(std::move(config), client, 2, s3);
	INFO(read.outcome.error);
	REQUIRE(read.outcome.failed == s3);
	REQUIRE(StringUtil::Contains(read.outcome.error, "may not support range requests") == s3);
	REQUIRE(read.range_statuses == vector<int>(3, 200));
	REQUIRE(read.full_gets == (s3 ? 0 : 1));
}

TEST_CASE("A retry without a body does not return the data of the ignored range", "[httpfs][range-retry]") {
	const string client = GENERATE("curl", "httplib");
	CAPTURE(client);
	MockS3ServerConfig config;
	// The first chunk has the length of the range
	config.object.data = HTTPTestHelper::CreateObjectData(64 * 16);
	config.range.script = {-200, 304};
	auto read = ReadWithRangeRetries(std::move(config), client, 3);
	INFO(read.outcome.error);
	REQUIRE_FALSE(read.outcome.failed);
	REQUIRE(read.range_statuses == vector<int> {200, 304});
	REQUIRE(read.full_gets == 1);
}

TEST_CASE("HTTP falls back to a full download when the retry of an ignored range is short", "[httpfs][range-retry]") {
	const string client = GENERATE("curl", "httplib");
	CAPTURE(client);
	auto config = RangeRetryConfig();
	config.range.script = {200};
	config.range.behavior = MockS3RangeBehavior::SHORT_SUCCESS;
	config.range.behavior_requests = 1;
	auto read = ReadWithRangeRetries(std::move(config), client, 3);
	INFO(read.outcome.error);
	REQUIRE_FALSE(read.outcome.failed);
	REQUIRE(read.range_statuses == vector<int> {200, 206});
	REQUIRE(read.full_gets == 1);
}

TEST_CASE("A partial response of another length is not retried", "[httpfs][range-retry]") {
	const string client = GENERATE("curl", "httplib");
	const bool s3 = GENERATE(false, true);
	CAPTURE(client, s3);
	MockS3ServerConfig config;
	config.object.data = "x";
	// HEAD fails without being retried, so the open asks for bytes=0-1 of the one byte
	config.failures.transient_head_failures = 1;
	config.failures.failure_is_request_timeout = false;
	MockS3Server server(std::move(config));
	DuckDB db(nullptr);
	Connection con(db);
	ConfigureRangeRetry(server, db, con, client, 3);
	HTTPTestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	if (s3) {
		// Without a fallback the open fails
		REQUIRE_THROWS(HTTPTestHelper::TryReadRange(con, server.S3Path(), 0, 1));
	} else {
		auto outcome = HTTPTestHelper::TryReadRange(con, server.HTTPPath(), 0, 1);
		INFO(outcome.error);
		REQUIRE_FALSE(outcome.failed);
	}
	HTTPTestHelper::RequireQueryOk(con, "ROLLBACK");
	INFO(MockS3DescribeObservations(server.Observations()));
	REQUIRE(HTTPTestHelper::CountRequests(server.Observations(), "GET", 206, "bytes=0-1") == 1);
}

TEST_CASE("HTTP reports a changed file when the retry of an ignored range is rejected", "[httpfs][range-retry][etag]") {
	const string client = GENERATE("curl", "httplib");
	CAPTURE(client);
	auto config = RangeRetryConfig();
	config.range.script = {200, 412};
	config.full_get.status = 412;
	auto read = ReadWithRangeRetries(std::move(config), client, 3);
	INFO(read.outcome.error);
	REQUIRE(read.outcome.failed);
	REQUIRE(StringUtil::Contains(read.outcome.error, "changed after it was opened"));
	REQUIRE(read.range_statuses == vector<int> {200, 412});
	REQUIRE(read.full_gets == 1);
	REQUIRE_FALSE(read.observations.back().if_match.empty());
}

TEST_CASE("Range reads without a fallback report why the retry of an ignored range failed", "[httpfs][range-retry]") {
	const string client = GENERATE("curl", "httplib");
	const bool s3 = GENERATE(false, true);
	const int failure = GENERATE(403, 404, 500);
	CAPTURE(client, s3, failure);
	auto config = RangeRetryConfig();
	config.range.script = {200, failure, failure, failure};
	auto read = ReadWithRangeRetries(std::move(config), client, 2, s3, false);
	INFO(read.outcome.error);
	REQUIRE(read.outcome.failed);
	REQUIRE(StringUtil::Contains(read.outcome.error, StringUtil::Format("(HTTP %d", failure)));
	REQUIRE_FALSE(StringUtil::Contains(read.outcome.error, "force_download"));
	// Ignored ranges and failed requests share http_retries
	REQUIRE(read.range_statuses == (failure == 500 ? vector<int> {200, 500, 500} : vector<int> {200, failure}));
	REQUIRE(read.full_gets == 0);
}

TEST_CASE("Range reads without a fallback fail once range retries are exhausted", "[httpfs][range-retry]") {
	const string client = GENERATE("curl", "httplib");
	const bool s3 = GENERATE(false, true);
	const bool advertise = GENERATE(false, true);
	CAPTURE(client, s3, advertise);
	auto config = RangeRetryConfig();
	config.range.advertise = advertise;
	config.range.behavior = MockS3RangeBehavior::IGNORE_RANGE;
	auto read = ReadWithRangeRetries(std::move(config), client, 2, s3, false);
	INFO(read.outcome.error);
	REQUIRE(read.outcome.failed);
	REQUIRE(StringUtil::Contains(read.outcome.error, "may not support range requests"));
	REQUIRE(read.range_statuses == vector<int>(advertise ? 3 : 2, 200));
	REQUIRE(read.full_gets == 0);
}

TEST_CASE("S3 refreshes credentials rejected by the retry of an ignored range", "[httpfs][range-retry][refresh]") {
	const string client = GENERATE("curl", "httplib");
	CAPTURE(client);
	MockS3ServerConfig config;
	config.object.bucket = S3TestHelper::BUCKET;
	config.object.key = S3TestHelper::OBJECT_KEY;
	// The script rejects the credentials, not the key
	config.auth.stale_key_id = "unused";
	config.range.script = {200, 403};
	MockS3Server server(std::move(config));
	DuckDB db(nullptr);
	Connection con(db);
	auto test_id = S3TestHelper::ConfigureRefresh(db, con, server, client, false);
	HTTPTestHelper::RequireQueryOk(con, "SET http_retry_wait_ms=1");
	HTTPTestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	auto outcome = HTTPTestHelper::TryReadRange(con, S3TestHelper::S3_PATH, 3, 16);
	HTTPTestHelper::RequireQueryOk(con, "ROLLBACK");
	INFO(outcome.error);
	INFO(MockS3DescribeObservations(server.Observations()));
	REQUIRE_FALSE(outcome.failed);
	REQUIRE(outcome.data == server.ObjectData().substr(3, 16));
	S3TestHelper::AssertSingleRefresh(test_id);
	REQUIRE(MockS3HasObservation(server.Observations(), "GET", S3TestHelper::FRESH_KEY_ID, 206, "bytes=3-18"));
}

TEST_CASE("HTTP retries the size probe the server answered with the full body", "[httpfs][range-retry]") {
	const string client = GENERATE("curl", "httplib");
	CAPTURE(client);
	auto config = RangeRetryConfig();
	// HEAD fails without being retried, so the open learns the size from a bytes=0-1 GET
	config.failures.transient_head_failures = 1;
	config.failures.failure_is_request_timeout = false;
	// Also without a Content-Length
	config.range.script = {GENERATE(200, -200)};
	auto read = ReadWithRangeRetries(std::move(config), client, 1);
	INFO(read.outcome.error);
	REQUIRE_FALSE(read.outcome.failed);
	REQUIRE(HTTPTestHelper::CountRequests(read.observations, "GET", 200, "bytes=0-1") == 1);
	REQUIRE(HTTPTestHelper::CountRequests(read.observations, "GET", 206, "bytes=0-1") == 1);
	REQUIRE(read.range_statuses == vector<int> {200, 206, 206});
	REQUIRE(read.full_gets == 0);
}

TEST_CASE("A size probe always answered with the full body without its length downloads the file once",
          "[httpfs][range-retry]") {
	const string client = GENERATE("curl", "httplib");
	const bool s3 = GENERATE(false, true);
	const bool auto_fallback = GENERATE(false, true);
	CAPTURE(client, s3, auto_fallback);
	auto config = RangeRetryConfig();
	const auto object_size = config.object.data.size();
	config.range.advertise = false;
	config.failures.transient_head_failures = 1;
	config.failures.failure_is_request_timeout = false;
	config.range.behavior = MockS3RangeBehavior::IGNORE_RANGE;
	config.full_get.chunked = true;
	auto read = ReadWithRangeRetries(std::move(config), client, 3, s3, auto_fallback);
	INFO(read.outcome.error);
	REQUIRE_FALSE(read.outcome.failed);
	// Without a fallback, the ignored range is not noticed
	REQUIRE(read.range_statuses == vector<int>(!s3 && auto_fallback ? 2 : 1, 200));
	REQUIRE(read.full_gets == 1);
	// Retrying the size probe does not read the file once more
	REQUIRE(read.bytes_received >= object_size);
	REQUIRE(read.bytes_received <= 2 * object_size);
}

TEST_CASE("The size probe of a small file without a Content-Length is not retried", "[httpfs][range-retry]") {
	const string client = GENERATE("curl", "httplib");
	CAPTURE(client);
	MockS3ServerConfig config;
	config.object.data = HTTPTestHelper::CreateObjectData(8192);
	config.failures.transient_head_failures = 1;
	config.failures.failure_is_request_timeout = false;
	config.range.behavior = MockS3RangeBehavior::IGNORE_RANGE;
	config.full_get.chunked = true;
	auto read = ReadWithRangeRetries(std::move(config), client, 3);
	INFO(read.outcome.error);
	REQUIRE_FALSE(read.outcome.failed);
	REQUIRE(read.range_statuses == vector<int> {200});
	REQUIRE(read.full_gets == 1);
}

TEST_CASE("HTTP falls back to a full download when the retry of the size probe has no body", "[httpfs][range-retry]") {
	const string client = GENERATE("curl", "httplib");
	const int retry_status = GENERATE(204, 304);
	CAPTURE(client, retry_status);
	auto config = RangeRetryConfig();
	config.failures.transient_head_failures = 1;
	config.failures.failure_is_request_timeout = false;
	config.range.script = {200, retry_status};
	auto read = ReadWithRangeRetries(std::move(config), client, 3);
	INFO(read.outcome.error);
	REQUIRE_FALSE(read.outcome.failed);
	REQUIRE(read.range_statuses == vector<int> {200, retry_status});
	REQUIRE(read.full_gets == 1);
}

TEST_CASE("HTTP readers waiting on a range probe that failed after an ignored range fall back without retrying",
          "[httpfs][range-retry][range-probe]") {
	static constexpr idx_t READ_LENGTH = 1024;
	const vector<idx_t> offsets {0, 2048, 4096, 6144};
	const string client = GENERATE("curl", "httplib");
	CAPTURE(client);

	auto config = RangeRetryConfig();
	config.range.advertise = false;
	config.range.script = {200, 500, 500};
	config.full_get.block_until_released = true;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	HTTPTestHelper::Configure(db, con, 2, client);
	HTTPTestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");

	auto &fs = FileSystem::GetFileSystem(*con.context);
	const auto flags =
	    FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO | FileFlags::FILE_FLAGS_PARALLEL_ACCESS;
	vector<unique_ptr<FileHandle>> handles;
	for (idx_t i = 0; i < offsets.size(); i++) {
		handles.push_back(fs.OpenFile(server.HTTPPath(), flags));
	}

	std::atomic<bool> start {false};
	vector<HTTPReadOutcome> outcomes(offsets.size());
	vector<std::thread> readers;
	for (idx_t i = 0; i < offsets.size(); i++) {
		readers.emplace_back([&, i]() {
			while (!start.load()) {
				std::this_thread::yield();
			}
			outcomes[i] = HTTPTestHelper::TryReadHandle(con, *handles[i], offsets[i], READ_LENGTH);
		});
	}
	start = true;
	const auto full_get_started = server.WaitForFullGet();
	server.ReleaseFullGet();
	for (auto &reader : readers) {
		reader.join();
	}

	REQUIRE(full_get_started);
	for (idx_t i = 0; i < outcomes.size(); i++) {
		INFO(outcomes[i].error);
		REQUIRE_FALSE(outcomes[i].failed);
		REQUIRE(outcomes[i].data == server.ObjectData().substr(offsets[i], READ_LENGTH));
	}
	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	// Only the probe owner spends http_retries=2: one ignored range, then two failed sends
	REQUIRE(HTTPTestHelper::CountRangeRequests(observations, 200) == 1);
	REQUIRE(HTTPTestHelper::CountRangeRequests(observations, 500) == 2);
	REQUIRE(HTTPTestHelper::CountRangeRequests(observations, 206) == 0);
	REQUIRE(HTTPTestHelper::CountRequests(observations, "GET", 200) == 1);
	HTTPTestHelper::RequireQueryOk(con, "COMMIT");
}

} // namespace duckdb
