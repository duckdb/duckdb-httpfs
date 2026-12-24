#include "catch.hpp"

#include "http/http_request_metrics.hpp"
#include "http/http_state.hpp"
#include "http/httpfs.hpp"
#include "s3/mock_s3_server.hpp"
#include "s3/s3_test_helper.hpp"

#include "duckdb.hpp"
#include "duckdb/common/file_system.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/main/extension_helper.hpp"

namespace duckdb {

static constexpr idx_t KIB = 1024;
static constexpr idx_t MIB = 1024 * KIB;

//! The profile is read as JSON, and a new database does not load the json extension by itself
static void SetUpDatabase(DuckDB &db) {
	S3TestHelper::LoadExtension(db);
	if (!db.ExtensionIsLoaded("json")) {
		ExtensionHelper::LoadExtension(db, "json");
	}
}

static void ConfigureMetricsTest(Connection &con, MockS3Server &server, const string &client) {
	S3TestHelper::RequireQueryOk(con, "SET httpfs_client_implementation='" + client + "'");
	S3TestHelper::RequireQueryOk(con, "SET http_retries=3");
	S3TestHelper::RequireQueryOk(con, "SET http_retry_wait_ms=1");
	S3TestHelper::RequireQueryOk(con, StringUtil::Format(R"(
CREATE OR REPLACE SECRET metrics_s3 (
	TYPE S3,
	PROVIDER CONFIG,
	SCOPE 's3://refresh-bucket/',
	KEY_ID 'FRESH_KEY',
	SECRET '%s',
	REGION 'us-east-1',
	ENDPOINT '%s',
	USE_SSL false,
	URL_STYLE 'path'
))",
	                                                     S3TestHelper::FRESH_SECRET, server.Endpoint()));
	S3TestHelper::RequireQueryOk(con, "SET enable_profiling='no_output'");
}

//! The profile of the query that ran last. Reading a metric runs a query itself, so the profile is taken only once.
struct QueryProfile {
	explicit QueryProfile(Connection &con_p)
	    : con(con_p), json(con_p.GetProfilingInformation(ProfilerPrintFormat::JSON())) {
	}

	//! The JSON path of a metric such as httpfs.get_size.0_le_4kib. Every part is quoted, because the names of the
	//! buckets start with a digit.
	static string Path(const string &metric) {
		string path = "$";
		for (auto &part : StringUtil::Split(metric, ".")) {
			path += ".\"" + part + "\"";
		}
		return path;
	}

	Value Query(const string &expression) {
		auto result = con.Query("SELECT " + expression);
		REQUIRE(result);
		INFO((result->HasError() ? result->GetError() : string()));
		REQUIRE_FALSE(result->HasError());
		return result->Collection().GetValue(0, 0);
	}

	//! Whether the profile has the metric, which it does not when no request was counted for it
	bool Has(const string &metric) {
		return Query("json_extract($profile$" + json + "$profile$::JSON, '" + Path(metric) + "') IS NOT NULL")
		    .GetValue<bool>();
	}

	idx_t Count(const string &metric) {
		return Query("coalesce(json_extract_string($profile$" + json + "$profile$::JSON, '" + Path(metric) +
		             "'), '0')::UBIGINT")
		    .GetValue<idx_t>();
	}

	vector<idx_t> SizeCounts() {
		vector<idx_t> counts;
		for (idx_t i = 0; i < HTTPRequestMetrics::SIZE_BUCKET_COUNT; i++) {
			counts.push_back(Count(HTTPRequestMetrics::SizeBucketName(i)));
		}
		return counts;
	}

	vector<idx_t> TimeCounts() {
		vector<idx_t> counts;
		for (idx_t i = 0; i < HTTPRequestMetrics::TIME_BUCKET_COUNT; i++) {
			counts.push_back(Count(HTTPRequestMetrics::TimeBucketName(i)));
		}
		return counts;
	}

	bool HasAnyBucket() {
		for (idx_t i = 0; i < HTTPRequestMetrics::SIZE_BUCKET_COUNT; i++) {
			if (Has(HTTPRequestMetrics::SizeBucketName(i))) {
				return true;
			}
		}
		for (idx_t i = 0; i < HTTPRequestMetrics::TIME_BUCKET_COUNT; i++) {
			if (Has(HTTPRequestMetrics::TimeBucketName(i))) {
				return true;
			}
		}
		return false;
	}

	Connection &con;
	string json;
};

static idx_t Sum(const vector<idx_t> &counts) {
	idx_t total = 0;
	for (auto count : counts) {
		total += count;
	}
	return total;
}

static bool IsListRequest(const MockS3RequestObservation &observation) {
	return observation.target.find("list-type=2") != string::npos;
}

static bool IsSuccessfulGet(const MockS3RequestObservation &observation) {
	return observation.method == "GET" && (observation.status == 200 || observation.status == 206);
}

//! The bytes a GET of the object asked for, which the mock server answers with the same number of bytes
static idx_t RequestedBytes(const MockS3RequestObservation &observation, idx_t object_size) {
	if (observation.range.empty()) {
		return object_size;
	}
	auto equals = observation.range.find('=');
	auto dash = observation.range.find('-');
	REQUIRE(equals != string::npos);
	REQUIRE(dash != string::npos);
	auto first = std::stoull(observation.range.substr(equals + 1, dash - equals - 1));
	auto last = std::stoull(observation.range.substr(dash + 1));
	return MinValue<idx_t>(last, object_size - 1) - first + 1;
}

static idx_t ExpectedSizeBucket(idx_t bytes) {
	const idx_t bounds[] = {4 * KIB, 16 * KIB, 64 * KIB, 256 * KIB, MIB, 4 * MIB, 16 * MIB, 64 * MIB};
	for (idx_t i = 0; i < HTTPRequestMetrics::SIZE_BUCKET_COUNT - 1; i++) {
		if (bytes <= bounds[i]) {
			return i;
		}
	}
	return HTTPRequestMetrics::SIZE_BUCKET_COUNT - 1;
}

//! The size buckets the GETs of the object that the server saw belong in
static vector<idx_t> ExpectedSizeCounts(const vector<MockS3RequestObservation> &observations, idx_t object_size) {
	vector<idx_t> counts(HTTPRequestMetrics::SIZE_BUCKET_COUNT, 0);
	for (auto &observation : observations) {
		if (IsSuccessfulGet(observation) && !IsListRequest(observation)) {
			counts[ExpectedSizeBucket(RequestedBytes(observation, object_size))]++;
		}
	}
	return counts;
}

static idx_t CountSuccessfulGets(const vector<MockS3RequestObservation> &observations) {
	idx_t count = 0;
	for (auto &observation : observations) {
		if (IsSuccessfulGet(observation)) {
			count++;
		}
	}
	return count;
}

static void ReadObject(Connection &con) {
	auto result = con.Query("SELECT length(content) FROM read_text('s3://refresh-bucket/object.bin')");
	REQUIRE(result);
	INFO((result->HasError() ? result->GetError() : string()));
	REQUIRE_FALSE(result->HasError());
}

TEST_CASE("Profile metrics put each GET in a bucket by its size", "[httpfs][s3][profiling]") {
	const idx_t sizes[] = {3000, 100000, 5 * MIB};
	for (const string client : {"curl", "httplib"}) {
		for (auto size : sizes) {
			for (const bool force_download : {false, true}) {
				DYNAMIC_SECTION(client << " " << size << " bytes, force_download " << force_download) {
					MockS3ServerConfig config;
					config.object.data = string(size, 'x');
					MockS3Server server(config);
					DuckDB db(nullptr);
					Connection con(db);
					SetUpDatabase(db);
					ConfigureMetricsTest(con, server, client);
					S3TestHelper::RequireQueryOk(con,
					                             string("SET force_download=") + (force_download ? "true" : "false"));

					ReadObject(con);
					QueryProfile profile(con);
					auto observations = server.Observations();
					INFO(MockS3DescribeObservations(observations));

					// each GET of the object is in the bucket of the bytes it asked for, and in one time bucket
					auto expected = ExpectedSizeCounts(observations, size);
					REQUIRE(Sum(expected) > 0);
					REQUIRE(profile.SizeCounts() == expected);
					REQUIRE(Sum(profile.TimeCounts()) == Sum(expected));
					REQUIRE_FALSE(profile.Has(HTTPRequestMetrics::RETRIES));
				}
			}
		}
	}
}

TEST_CASE("Profile metrics count a request that was sent again once, and the retry", "[httpfs][s3][profiling]") {
	for (const string client : {"curl", "httplib"}) {
		DYNAMIC_SECTION(client) {
			MockS3ServerConfig config;
			config.object.data = string(3000, 'x');
			config.failures.transient_get_failures = 1;
			MockS3Server server(config);
			DuckDB db(nullptr);
			Connection con(db);
			SetUpDatabase(db);
			ConfigureMetricsTest(con, server, client);

			ReadObject(con);
			QueryProfile profile(con);
			auto observations = server.Observations();
			INFO(MockS3DescribeObservations(observations));

			// the failed attempt is not a GET of the object, only the attempt that succeeded is
			REQUIRE(CountSuccessfulGets(observations) == 1);
			REQUIRE(profile.Count(HTTPRequestMetrics::SizeBucketName(0)) == 1);
			REQUIRE(Sum(profile.SizeCounts()) == 1);
			REQUIRE(Sum(profile.TimeCounts()) == 1);
			REQUIRE(profile.Count(HTTPRequestMetrics::RETRIES) == 1);
		}
	}
}

TEST_CASE("Profile metrics count a page of an S3 listing as a GET, in the bucket of its time",
          "[httpfs][s3][profiling]") {
	for (const string client : {"curl", "httplib"}) {
		DYNAMIC_SECTION(client) {
			MockS3ServerConfig config;
			// the page takes more than 256 ms and less than a second
			config.failures.list_delay_ms = 300;
			MockS3Server server(config);
			DuckDB db(nullptr);
			Connection con(db);
			SetUpDatabase(db);
			ConfigureMetricsTest(con, server, client);

			S3TestHelper::RequireQueryOk(con, "SELECT file FROM glob('s3://refresh-bucket/*.bin')");
			QueryProfile profile(con);
			auto observations = server.Observations();
			INFO(MockS3DescribeObservations(observations));

			REQUIRE(CountSuccessfulGets(observations) == 1);
			REQUIRE(Sum(profile.SizeCounts()) == 1);
			auto times = profile.TimeCounts();
			// the page takes at least 300 ms, so it is in the bucket of up to 1 second, or in the next one on a slow
			// machine
			for (idx_t i = 0; i < times.size(); i++) {
				REQUIRE(times[i] == ((i == 5 || i == 6) ? times[i] : 0));
			}
			REQUIRE(times[5] + times[6] == 1);
		}
	}
}

TEST_CASE("Profile metrics do not count the requests of a write", "[httpfs][s3][profiling]") {
	for (const string client : {"curl", "httplib"}) {
		DYNAMIC_SECTION(client) {
			MockS3ServerConfig config;
			MockS3Server server(config);
			DuckDB db(nullptr);
			Connection con(db);
			SetUpDatabase(db);
			ConfigureMetricsTest(con, server, client);

			S3TestHelper::RequireQueryOk(con,
			                             "COPY (SELECT 42 AS value) TO 's3://refresh-bucket/object.bin' (FORMAT CSV)");
			QueryProfile profile(con);
			auto observations = server.Observations();
			INFO(MockS3DescribeObservations(observations));

			idx_t puts = 0;
			for (auto &observation : observations) {
				puts += observation.method == "PUT" && observation.status == 200 ? 1 : 0;
			}
			REQUIRE(puts > 0);
			// the PUT requests are not GETs, and a GET that the write makes is counted like any other
			REQUIRE(Sum(profile.SizeCounts()) == CountSuccessfulGets(observations));
			REQUIRE(Sum(profile.TimeCounts()) == CountSuccessfulGets(observations));
		}
	}
}

TEST_CASE("Profile metrics follow tracked_metrics", "[httpfs][s3][profiling]") {
	MockS3ServerConfig config;
	config.object.data = string(3000, 'x');
	config.failures.transient_get_failures = 1;
	MockS3Server server(config);
	DuckDB db(nullptr);
	Connection con(db);
	SetUpDatabase(db);
	ConfigureMetricsTest(con, server, "curl");
	S3TestHelper::RequireQueryOk(con, "SET tracked_metrics=['httpfs.get_size.*']");

	ReadObject(con);
	QueryProfile profile(con);
	REQUIRE(profile.Count(HTTPRequestMetrics::SizeBucketName(0)) == 1);
	// the metrics that are not tracked are left out, also the one of the retry that happened
	REQUIRE_FALSE(profile.Has(HTTPRequestMetrics::TimeBucketName(0)));
	REQUIRE_FALSE(profile.Has(HTTPRequestMetrics::RETRIES));
}

TEST_CASE("Profile metrics of a query do not reach the next query", "[httpfs][s3][profiling]") {
	MockS3ServerConfig config;
	config.object.data = string(3000, 'x');
	MockS3Server server(config);
	DuckDB db(nullptr);
	Connection con(db);
	SetUpDatabase(db);
	ConfigureMetricsTest(con, server, "curl");

	ReadObject(con);
	{
		QueryProfile profile(con);
		REQUIRE(Sum(profile.SizeCounts()) == 1);
	}
	// a query that makes no request reports no request, and the counts of the first one are gone
	S3TestHelper::RequireQueryOk(con, "SELECT 42");
	QueryProfile profile(con);
	REQUIRE_FALSE(profile.HasAnyBucket());
}

TEST_CASE("Profile metrics do not count a GET that the extension stopped reading", "[httpfs][s3][profiling]") {
	for (const string client : {"curl", "httplib"}) {
		DYNAMIC_SECTION(client) {
			MockS3ServerConfig config;
			config.object.data = string(3000, 'x');
			// the server answers a range request with the whole object, and the extension stops reading it
			config.range.behavior = MockS3RangeBehavior::IGNORE_RANGE;
			MockS3Server server(config);
			DuckDB db(nullptr);
			Connection con(db);
			SetUpDatabase(db);
			ConfigureMetricsTest(con, server, client);
			S3TestHelper::RequireQueryOk(con, "SET http_retries=0");
			S3TestHelper::RequireQueryOk(con, "SET auto_fallback_to_full_download=false");
			S3TestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");

			auto &fs = FileSystem::GetFileSystem(*con.context);
			auto handle =
			    fs.OpenFile(S3TestHelper::S3_PATH, FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO);
			auto &hfh = handle->Cast<HTTPFileHandle>();
			auto &httpfs = handle->file_system.Cast<HTTPFileSystem>();
			char buffer = '\0';
			auto result = httpfs.GetRangeRequest(hfh, S3TestHelper::S3_PATH, {}, hfh.GetReadConfig(), 0,
			                                     data_ptr_cast(&buffer), 1);
			REQUIRE(result.range_not_supported);

			// the server answered with a 200, which is not counted because its body was not read
			auto observations = server.Observations();
			INFO(MockS3DescribeObservations(observations));
			bool answered = false;
			for (auto &observation : observations) {
				answered = answered ||
				           (observation.method == "GET" && observation.status == 200 && !observation.range.empty());
			}
			REQUIRE(answered);
			auto state = HTTPState::TryGetState(*con.context);
			REQUIRE(state);
			for (idx_t i = 0; i < HTTPRequestMetrics::SIZE_BUCKET_COUNT; i++) {
				REQUIRE(state->GetRequestMetrics().GetSizeCount(i) == 0);
			}
			for (idx_t i = 0; i < HTTPRequestMetrics::TIME_BUCKET_COUNT; i++) {
				REQUIRE(state->GetRequestMetrics().GetTimeCount(i) == 0);
			}
			S3TestHelper::RequireQueryOk(con, "ROLLBACK");
		}
	}
}

TEST_CASE("A query that makes no request has no buckets in its profile", "[httpfs][s3][profiling]") {
	MockS3ServerConfig config;
	MockS3Server server(config);
	DuckDB db(nullptr);
	Connection con(db);
	SetUpDatabase(db);
	ConfigureMetricsTest(con, server, "curl");

	S3TestHelper::RequireQueryOk(con, "SELECT 42");
	QueryProfile profile(con);
	REQUIRE_FALSE(profile.HasAnyBucket());
	REQUIRE_FALSE(profile.Has(HTTPRequestMetrics::RETRIES));
}

TEST_CASE("The profile metrics of the GET sizes and times are registered", "[httpfs][s3][profiling]") {
	DuckDB db(nullptr);
	Connection con(db);
	SetUpDatabase(db);
	auto result =
	    con.Query("SELECT count(*), count(*) FILTER (WHERE metric_type = 'uint64') FROM duckdb_available_metrics() "
	              "WHERE metric_name LIKE 'httpfs.%'");
	REQUIRE(result);
	REQUIRE_FALSE(result->HasError());
	// the size buckets, the time buckets and the retries
	auto expected = HTTPRequestMetrics::SIZE_BUCKET_COUNT + HTTPRequestMetrics::TIME_BUCKET_COUNT + 1;
	REQUIRE(result->Collection().GetValue(0, 0).GetValue<idx_t>() == expected);
	REQUIRE(result->Collection().GetValue(1, 0).GetValue<idx_t>() == expected);
}

} // namespace duckdb
