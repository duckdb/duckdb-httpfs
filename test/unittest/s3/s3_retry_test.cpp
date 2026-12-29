#include "catch.hpp"
#include "test_exception_matcher.hpp"

#include "s3/mock_s3_server.hpp"
#include "s3/s3_test_helper.hpp"

#include "crypto.hpp"
#include "s3/s3_list.hpp"
#include "s3/s3fs.hpp"

#include "duckdb.hpp"
#include "duckdb/common/exception/http_exception.hpp"
#include "duckdb/common/file_system.hpp"
#include "duckdb/common/multi_file/multi_file_list.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/http/http_retry_budget.hpp"

#include <atomic>

namespace duckdb {

TEST_CASE("HTTP retry driver owns admission and callback execution", "[httpfs][retry][shared_retry]") {
	HTTPFSUtil http_util;
	HTTPFSParams params(http_util);
	params.retries = 2;
	params.retry_wait_ms = 0;
	HTTPRetryBudget budget(params);
	idx_t attempts = 0;

	SECTION("Finish does not consume retries") {
		budget.Run([&]() {
			attempts++;
			return HTTPRetryDecision::Finish();
		});
		REQUIRE(attempts == 1);
		attempts = 0;
		budget.Run([&]() {
			attempts++;
			return HTTPRetryDecision::Retry();
		});
		REQUIRE(attempts == 3);
	}
	SECTION("Nested drivers share admission") {
		idx_t inner_attempts = 0;
		budget.Run([&]() {
			attempts++;
			budget.Run([&]() {
				inner_attempts++;
				return HTTPRetryDecision::Retry();
			});
			return HTTPRetryDecision::Retry();
		});
		REQUIRE(attempts == 1);
		REQUIRE(inner_attempts == 3);
	}
	SECTION("Attempt exceptions propagate without another retry") {
		REQUIRE_THROWS_WITH(budget.Run([&]() -> HTTPRetryDecision {
			attempts++;
			if (attempts == 1) {
				return HTTPRetryDecision::Retry();
			}
			throw IOException("attempt failure");
		}),
		                    Catch::Contains("attempt failure"));
		REQUIRE(attempts == 2);
		attempts = 0;
		budget.Run([&]() {
			attempts++;
			return HTTPRetryDecision::Retry();
		});
		REQUIRE(attempts == 2);
	}
#ifndef DUCKDB_CRASH_ON_ASSERT
	SECTION("Missing callback is a contract error") {
		REQUIRE_THROWS_WITH(budget.Run({}), Catch::Contains("requires an attempt callback"));
	}
#endif
}

namespace {

static void RunTransientPutRetryScenario(const string &client_implementation) {
	MockS3ServerConfig config;
	config.object.bucket = S3TestHelper::BUCKET;
	config.object.key = S3TestHelper::OBJECT_KEY;
	config.auth.stale_key_id = S3TestHelper::STALE_KEY_ID;
	// Use a refresh target that writes never exercise, so credential refresh never triggers here.
	config.auth.refresh_target = MockS3RefreshTarget::DELETE_OBJECT;
	config.failures.transient_put_failures = 2;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	S3TestHelper::ConfigureRefresh(db, con, server, client_implementation, false);

	S3TestHelper::RequireQueryOk(con, "SET http_retries=3");
	S3TestHelper::RequireQueryOk(con, "SET http_retry_wait_ms=1");
	S3TestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	S3TestHelper::WriteMultipartPayload(con);
	S3TestHelper::RequireQueryOk(con, "COMMIT");

	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	// The transient RequestTimeout 400s were surfaced, retried, and the same part eventually succeeded.
	REQUIRE(MockS3HasObservation(observations, "PUT", S3TestHelper::STALE_KEY_ID, 400, string(), "partNumber"));
	REQUIRE(MockS3HasObservation(observations, "PUT", S3TestHelper::STALE_KEY_ID, 200, string(), "partNumber"));
	// The multipart upload completed successfully.
	REQUIRE(MockS3HasObservation(observations, "POST", S3TestHelper::STALE_KEY_ID, 200, string(), "uploadId"));
}

static idx_t CountObservationsTarget(const vector<MockS3RequestObservation> &observations, const string &method,
                                     int status, const string &target_contains) {
	idx_t result = 0;
	for (auto &observation : observations) {
		if (observation.method == method && observation.status == status &&
		    (target_contains.empty() || observation.target.find(target_contains) != string::npos)) {
			result++;
		}
	}
	return result;
}

template <class CALLBACK>
static string RequireError(CALLBACK callback, optional_ptr<ErrorData> error_data = nullptr) {
	try {
		callback();
	} catch (std::exception &ex) {
		if (error_data) {
			*error_data = ErrorData(ex);
		}
		return ex.what();
	}
	FAIL("Expected operation to throw");
	return string();
}

static unique_ptr<FileHandle> OpenWriter(Connection &con) {
	auto &fs = FileSystem::GetFileSystem(*con.context);
	return fs.OpenFile(S3TestHelper::S3_PATH, FileFlags::FILE_FLAGS_WRITE | FileFlags::FILE_FLAGS_FILE_CREATE_NEW);
}

static string MultipartPayload() {
	return string(10ULL * 1024ULL * 1024ULL + 1, 'x');
}

static string ConfigureUploadTest(DuckDB &db, Connection &con, MockS3Server &server,
                                  const string &client_implementation, idx_t retries) {
	auto test_id = S3TestHelper::ConfigureRefresh(db, con, server, client_implementation, false);
	S3TestHelper::RequireQueryOk(con, "SET s3_uploader_max_filesize='50GB'");
	S3TestHelper::RequireQueryOk(con, "SET http_retries=" + to_string(retries));
	S3TestHelper::RequireQueryOk(con, "SET http_retry_wait_ms=1");
	return test_id;
}

static void RunRecoveringCompletionFaultScenario(const string &client_implementation,
                                                 MockS3CompletionFaultConfig completion_fault, idx_t retries) {
	MockS3ServerConfig config;
	config.object.bucket = S3TestHelper::BUCKET;
	config.object.key = S3TestHelper::OBJECT_KEY;
	config.auth.refresh_target = MockS3RefreshTarget::DELETE_OBJECT;
	config.upload.initial_published_object = "existing object";
	auto expected_attempts = completion_fault.count + 1;
	auto expected_fault_status = completion_fault.status;
	config.failures.completion_fault = std::move(completion_fault);
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	ConfigureUploadTest(db, con, server, client_implementation, retries);
	S3TestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	auto handle = OpenWriter(con);
	auto payload = MultipartPayload();
	handle->Write(*con.context, data_ptr_cast(payload.data()), payload.size());
	handle->Close();
	handle.reset();
	S3TestHelper::RequireQueryOk(con, "COMMIT");

	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	S3TestHelper::RequireCompletionIdentity(observations, expected_attempts);
	auto completions = S3TestHelper::CompletionObservations(observations);
	for (idx_t attempt = 0; attempt < completions.size() - 1; attempt++) {
		REQUIRE(completions[attempt].status == expected_fault_status);
		REQUIRE_FALSE(completions[attempt].multipart_upload_published);
	}
	REQUIRE(completions.back().status == 200);
	REQUIRE(completions.back().multipart_upload_published);
	REQUIRE(CountObservationsTarget(observations, "DELETE", 204, "uploadId") == 0);
	REQUIRE(server.UploadedObject() == payload);
}

static void RunFailedCompletionFaultScenario(const string &client_implementation,
                                             MockS3CompletionFaultConfig completion_fault, idx_t retries,
                                             idx_t expected_attempts) {
	MockS3ServerConfig config;
	config.object.bucket = S3TestHelper::BUCKET;
	config.object.key = S3TestHelper::OBJECT_KEY;
	config.auth.refresh_target = MockS3RefreshTarget::DELETE_OBJECT;
	config.upload.initial_published_object = "existing object";
	auto expected_status = completion_fault.status;
	auto expected_code = completion_fault.code;
	config.failures.completion_fault = std::move(completion_fault);
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	ConfigureUploadTest(db, con, server, client_implementation, retries);
	S3TestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	auto handle = OpenWriter(con);
	auto payload = MultipartPayload();
	handle->Write(*con.context, data_ptr_cast(payload.data()), payload.size());
	ErrorData error;
	auto first_error = RequireError([&]() { handle->Sync(); }, error);
	auto second_error = RequireError([&]() { handle->Close(); });
	REQUIRE(second_error == first_error);
	handle.reset();
	S3TestHelper::RequireQueryOk(con, "ROLLBACK");

	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	S3TestHelper::RequireCompletionIdentity(observations, expected_attempts);
	for (const auto &completion : S3TestHelper::CompletionObservations(observations)) {
		REQUIRE(completion.status == expected_status);
		REQUIRE_FALSE(completion.multipart_upload_published);
	}
	REQUIRE(error.Type() == ExceptionType::HTTP);
	REQUIRE(error.ExtraInfo().at("status_code") == to_string(expected_status));
	REQUIRE(StringUtil::Contains(error.ExtraInfo().at("response_body"), expected_code));
	REQUIRE(CountObservationsTarget(observations, "DELETE", 204, "uploadId") == 1);
	REQUIRE(server.UploadedObject() == "existing object");
}

// A generic (non-RequestTimeout) 400 must fail on the first try. Uses a single-shot PUT so exactly one
// request is expected, distinguishing "not retried" from "retried N times and still failed".
static void RunGenericErrorNotRetriedScenario(const string &client_implementation) {
	MockS3ServerConfig config;
	config.object.bucket = S3TestHelper::BUCKET;
	config.object.key = S3TestHelper::OBJECT_KEY;
	config.auth.stale_key_id = S3TestHelper::STALE_KEY_ID;
	config.auth.refresh_target = MockS3RefreshTarget::DELETE_OBJECT;
	config.failures.transient_put_failures = 1000;
	config.failures.failure_is_request_timeout = false;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	S3TestHelper::ConfigureRefresh(db, con, server, client_implementation, false);

	S3TestHelper::RequireQueryOk(con, "SET http_retries=3");
	S3TestHelper::RequireQueryOk(con, "SET http_retry_wait_ms=1");
	S3TestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	REQUIRE_THROWS(S3TestHelper::WriteSinglePutPayload(con));
	S3TestHelper::RequireQueryOk(con, "ROLLBACK");

	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(S3TestHelper::CountObservations(observations, "PUT", S3TestHelper::STALE_KEY_ID, 400) == 1);
}

// A truncated error body (an open <Code> with no closing tag) must degrade to a plain HTTP error:
// not classified as transient (no retry) and never escalated to a DB-invalidating InternalException.
static void RunTruncatedErrorBodyScenario(const string &client_implementation) {
	MockS3ServerConfig config;
	config.object.bucket = S3TestHelper::BUCKET;
	config.object.key = S3TestHelper::OBJECT_KEY;
	config.auth.stale_key_id = S3TestHelper::STALE_KEY_ID;
	config.auth.refresh_target = MockS3RefreshTarget::DELETE_OBJECT;
	config.failures.transient_put_failures = 1000;
	config.failures.truncated_failure_body = true;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	S3TestHelper::ConfigureRefresh(db, con, server, client_implementation, false);

	S3TestHelper::RequireQueryOk(con, "SET http_retries=3");
	S3TestHelper::RequireQueryOk(con, "SET http_retry_wait_ms=1");
	S3TestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	bool threw = false;
	bool threw_internal = false;
	try {
		S3TestHelper::WriteSinglePutPayload(con);
	} catch (std::exception &ex) {
		threw = true;
		ErrorData error(ex);
		threw_internal = error.Type() == ExceptionType::INTERNAL || error.Type() == ExceptionType::FATAL;
	}
	REQUIRE(threw);
	REQUIRE_FALSE(threw_internal);
	// The database must still be usable (an InternalException would have invalidated it).
	S3TestHelper::RequireQueryOk(con, "ROLLBACK");

	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(S3TestHelper::CountObservations(observations, "PUT", S3TestHelper::STALE_KEY_ID, 400) == 1);
}

// Even a retryable RequestTimeout must NOT replay a multipart-init POST (it would orphan an upload id).
static void RunMultipartInitNotRetriedScenario(const string &client_implementation) {
	MockS3ServerConfig config;
	config.object.bucket = S3TestHelper::BUCKET;
	config.object.key = S3TestHelper::OBJECT_KEY;
	config.auth.stale_key_id = S3TestHelper::STALE_KEY_ID;
	config.auth.refresh_target = MockS3RefreshTarget::DELETE_OBJECT;
	config.failures.transient_post_failures = 1000;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	S3TestHelper::ConfigureRefresh(db, con, server, client_implementation, false);

	S3TestHelper::RequireQueryOk(con, "SET http_retries=3");
	S3TestHelper::RequireQueryOk(con, "SET http_retry_wait_ms=1");
	S3TestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	REQUIRE_THROWS(S3TestHelper::WriteMultipartPayload(con));
	S3TestHelper::RequireQueryOk(con, "ROLLBACK");

	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(CountObservationsTarget(observations, "POST", 400, "uploads") == 1);
}

// A RequestTimeout retry must run on a fresh connection instead of the stalled one.
static void RunFreshConnectionRetryScenario(const string &client_implementation, bool connection_caching,
                                            idx_t retries) {
	MockS3ServerConfig config;
	config.object.bucket = S3TestHelper::BUCKET;
	config.object.key = S3TestHelper::OBJECT_KEY;
	config.auth.stale_key_id = S3TestHelper::STALE_KEY_ID;
	config.auth.refresh_target = MockS3RefreshTarget::DELETE_OBJECT;
	config.failures.transient_put_failures = 1;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	S3TestHelper::ConfigureRefresh(db, con, server, client_implementation, connection_caching);

	S3TestHelper::RequireQueryOk(con, "SET http_retries=" + to_string(retries));
	S3TestHelper::RequireQueryOk(con, "SET http_retry_wait_ms=1");
	S3TestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	auto &context = con.context->GetContext();
	FileLookupInfo info {S3TestHelper::S3_PATH};
	auto session = S3RequestExecutor::CreateSession(context, info.file, S3AuthResolver::Resolve(context, info));
	::AESStateSSLFactory encryption_util;
	const string payload = "single PUT payload";
	const string content_type = "application/octet-stream";
	S3RequestSpec spec {
	    S3TestHelper::S3_PATH,
	    S3RequestOperation::PUT_OBJECT,
	    {},
	    S3RequestUtil::GetPayloadHash(encryption_util, const_data_ptr_cast(payload.data()), payload.size()),
	    content_type,
	    ""};
	idx_t operation_attempts = 0;
	auto request = [&](S3RequestData &request_data) {
		operation_attempts++;
		PutRequestInfo put(request_data.target.http_url, request_data.headers, *request_data.http_params,
		                   const_data_ptr_cast(payload.data()), payload.size(), content_type);
		return HTTPResultBase {S3RequestExecutor::SendSessionRequest(*session, request_data, put)};
	};
	auto result = S3RequestExecutor::RunSession(encryption_util, *session, spec, request);
	REQUIRE(result.response);
	CHECK_FALSE(result.response->HasRequestError());
	CHECK(result.response->status == (retries ? HTTPStatusCode::OK_200 : HTTPStatusCode::BadRequest_400));
	CHECK(result.response->retry_stop_reason == HTTPRetryStopReason::NONE);
	CHECK(result.context.retry_stop_reason == (retries ? HTTPRetryStopReason::NONE : HTTPRetryStopReason::RETRY_LIMIT));
	// Each RequestTimeout must return to the coordinator before another send.
	CHECK(operation_attempts == (retries ? 2 : 1));
	REQUIRE(server.Observations().size() == operation_attempts);
	if (!retries) {
		// A refused retry must still discard the connection before the next operation.
		auto followup = S3RequestExecutor::RunSession(encryption_util, *session, spec, request);
		REQUIRE(followup.response);
		REQUIRE(followup.response->Success());
	}
	S3TestHelper::RequireQueryOk(con, "COMMIT");

	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(observations.size() == 2);
	REQUIRE(server.UploadedObject() == payload);
	int failed_port = 0;
	int success_port = 0;
	for (auto &observation : observations) {
		if (observation.method != "PUT") {
			continue;
		}
		if (observation.status == 400) {
			failed_port = observation.remote_port;
		} else if (observation.status == 200) {
			success_port = observation.remote_port;
		}
	}
	REQUIRE(failed_port != 0);
	REQUIRE(success_port != 0);
	REQUIRE(failed_port != success_port);
}

// A RequestTimeout that never clears exhausts exactly http_retries retries (one initial + http_retries).
static void RunRetryBudgetScenario(const string &client_implementation) {
	MockS3ServerConfig config;
	config.object.bucket = S3TestHelper::BUCKET;
	config.object.key = S3TestHelper::OBJECT_KEY;
	config.auth.stale_key_id = S3TestHelper::STALE_KEY_ID;
	config.auth.refresh_target = MockS3RefreshTarget::DELETE_OBJECT;
	config.failures.transient_put_failures = 1000;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	S3TestHelper::ConfigureRefresh(db, con, server, client_implementation, false);

	S3TestHelper::RequireQueryOk(con, "SET http_retries=2");
	S3TestHelper::RequireQueryOk(con, "SET http_retry_wait_ms=1");
	S3TestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	REQUIRE_THROWS(S3TestHelper::WriteSinglePutPayload(con));
	S3TestHelper::RequireQueryOk(con, "ROLLBACK");

	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	// One initial attempt plus http_retries (2) retries.
	REQUIRE(S3TestHelper::CountObservations(observations, "PUT", S3TestHelper::STALE_KEY_ID, 400) == 3);
}

static void RunTransientGetRetryScenario(const string &client_implementation) {
	MockS3ServerConfig config;
	config.object.bucket = S3TestHelper::BUCKET;
	config.object.key = S3TestHelper::OBJECT_KEY;
	config.auth.stale_key_id = S3TestHelper::STALE_KEY_ID;
	config.auth.refresh_target = MockS3RefreshTarget::DELETE_OBJECT;
	config.failures.transient_get_failures = 2;
	// The successful object's contents are data, even when they look like an S3 error.
	config.object.data = "<Error><Code>RequestTimeout</Code></Error>";
	auto object_data = config.object.data;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	S3TestHelper::ConfigureRefresh(db, con, server, client_implementation, false);

	S3TestHelper::RequireQueryOk(con, "SET http_retries=3");
	S3TestHelper::RequireQueryOk(con, "SET http_retry_wait_ms=1");
	S3TestHelper::RequireQueryOk(con, "SET force_download=true");
	S3TestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	auto &fs = FileSystem::GetFileSystem(*con.context);
	auto handle = fs.OpenFile(S3TestHelper::S3_PATH, FileFlags::FILE_FLAGS_READ);
	string buffer(object_data.size(), '\0');
	handle->Read(*con.context, &buffer[0], buffer.size(), 0);
	REQUIRE(buffer == object_data);
	S3TestHelper::RequireQueryOk(con, "COMMIT");

	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	// Only the failed responses are retried, not the successful XML-shaped object.
	REQUIRE(S3TestHelper::CountObservations(observations, "GET", S3TestHelper::STALE_KEY_ID, 400) == 2);
	REQUIRE(S3TestHelper::CountObservations(observations, "GET", S3TestHelper::STALE_KEY_ID, 200) == 1);
}

static void RunSharedReadBudgetScenario(const string &client, bool range, bool caching, idx_t retries, idx_t failures,
                                        int auth_status = 0) {
	MockS3ServerConfig config;
	config.auth.refresh_target = auth_status ? (range ? MockS3RefreshTarget::RANGE_GET : MockS3RefreshTarget::FULL_GET)
	                                         : MockS3RefreshTarget::DELETE_OBJECT;
	if (auth_status) {
		config.auth.stale_status = auth_status;
	}
	config.failures.transient_get_failures = failures;
	auto data = config.object.data;
	MockS3Server server(std::move(config));
	DuckDB db(nullptr);
	Connection con(db);
	auto test_id = S3TestHelper::ConfigureRefresh(db, con, server, client, caching);
	S3TestHelper::RequireQueryOk(con, "SET http_retries=" + to_string(retries));
	S3TestHelper::RequireQueryOk(con, "SET http_retry_wait_ms=0");
	S3TestHelper::RequireQueryOk(con, "SET force_download=" + string(range ? "false" : "true"));
	S3TestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	auto read = [&]() {
		auto &fs = FileSystem::GetFileSystem(*con.context);
		auto flags = range ? FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO : FileFlags::FILE_FLAGS_READ;
		auto handle = fs.OpenFile(S3TestHelper::S3_PATH, flags);
		string buffer(8, '\0');
		handle->Read(*con.context, &buffer[0], buffer.size(), 7);
		REQUIRE(buffer == data.substr(7, buffer.size()));
	};
	if (failures > retries) {
		auto error = RequireError(read);
		REQUIRE(StringUtil::Contains(error, "RequestTimeout"));
	} else {
		read();
	}
	S3TestHelper::RequireQueryOk(con, "ROLLBACK");
	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	vector<MockS3RequestObservation> gets;
	for (const auto &observation : observations) {
		if (observation.method == "GET") {
			gets.push_back(observation);
		}
	}
	if (auth_status) {
		// The corrected re-send after the refresh does not spend a retry.
		S3TestHelper::AssertSingleRefresh(test_id);
		REQUIRE(gets.size() == MinValue(failures, retries) + 2);
		REQUIRE(S3TestHelper::CountObservations(gets, "GET", S3TestHelper::STALE_KEY_ID, auth_status) == 1);
		REQUIRE(S3TestHelper::CountObservations(gets, "GET", S3TestHelper::FRESH_KEY_ID, 400) ==
		        MinValue(failures, retries + 1));
	} else {
		REQUIRE(gets.size() == MinValue(failures, retries) + 1);
	}
	for (idx_t i = 1; i < gets.size(); i++) {
		REQUIRE(gets[i].target == gets[0].target);
		REQUIRE(gets[i].range == gets[0].range);
		REQUIRE(gets[i].remote_port != gets[i - 1].remote_port);
	}
}

static void RunReadQuotaDiagnosticScenario(const string &client, bool caching, bool range) {
	MockS3ServerConfig config;
	config.auth.refresh_target = MockS3RefreshTarget::DELETE_OBJECT;
	config.failures.transient_get_failures = 1000;
	MockS3Server server(std::move(config));
	DuckDB db(nullptr);
	Connection con(db);
	S3TestHelper::ConfigureRefresh(db, con, server, client, caching);
	S3TestHelper::RequireQueryOk(con, "SET http_retries=3");
	S3TestHelper::RequireQueryOk(con, "SET http_retry_wait_ms=0");
	S3TestHelper::RequireQueryOk(con, "SET force_download=" + string(range ? "false" : "true"));
	S3TestHelper::RequireQueryOk(con, "SET force_download_threshold=0");
	con.BeginTransaction();
	auto &fs = FileSystem::GetFileSystem(*con.context);
	unique_ptr<FileHandle> handle;
	if (range) {
		// Open before draining the quota, a successful HEAD would otherwise refill it.
		handle = fs.OpenFile(S3TestHelper::S3_PATH, FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO);
	}
	const auto host = "http://" + server.Endpoint();
	auto quota = HTTPUtil::Get(*db.instance).GetRetryQuota(host);
	REQUIRE(quota->TryAcquire(HTTPRetryQuota::INITIAL_CAPACITY));
	ErrorData error;
	RequireError(
	    [&]() {
		    if (!handle) {
			    handle = fs.OpenFile(S3TestHelper::S3_PATH, FileFlags::FILE_FLAGS_READ);
		    }
		    string buffer(8, '\0');
		    handle->Read(*con.context, &buffer[0], buffer.size(), 7);
	    },
	    error);
	CHECK(error.Type() == ExceptionType::HTTP);
	const auto &message = error.RawMessage();
	INFO(message);
	CHECK(StringUtil::Contains(message, "RequestTimeout"));
	CHECK(StringUtil::Contains(message, "HTTP GET error reading '" + string(S3TestHelper::S3_PATH) + "'"));
	const auto note = "retry quota for '" + host + "' exhausted: requests to this host keep failing";
	CHECK(StringUtil::Contains(message, note));
	CHECK(message.find("retry quota") == message.rfind("retry quota"));
	CHECK(error.ExtraInfo().at("status_code") == "400");
	CHECK(error.ExtraInfo().at("reason") == "Bad Request");
	CHECK(StringUtil::Contains(error.ExtraInfo().at("response_body"), "<Code>RequestTimeout</Code>"));
	con.Rollback();
	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	CHECK(observations.size() == (range ? 2 : 1));
	CHECK(S3TestHelper::CountObservations(observations, "HEAD", S3TestHelper::STALE_KEY_ID, 200) == (range ? 1 : 0));
	CHECK(S3TestHelper::CountObservations(observations, "GET", S3TestHelper::STALE_KEY_ID, 400) == 1);
	REQUIRE_FALSE(observations.empty());
	CHECK(observations.back().range.empty() == !range);
}

static void RunTransientDeleteRetryScenario(const string &client_implementation) {
	MockS3ServerConfig config;
	config.object.bucket = S3TestHelper::BUCKET;
	config.object.key = S3TestHelper::OBJECT_KEY;
	config.auth.stale_key_id = S3TestHelper::STALE_KEY_ID;
	// Use a refresh target that deletes never exercise, so credential refresh never triggers here.
	config.auth.refresh_target = MockS3RefreshTarget::PUT;
	config.failures.transient_delete_failures = 2;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	S3TestHelper::ConfigureRefresh(db, con, server, client_implementation, false);

	S3TestHelper::RequireQueryOk(con, "SET http_retries=3");
	S3TestHelper::RequireQueryOk(con, "SET http_retry_wait_ms=1");
	S3TestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	auto &fs = FileSystem::GetFileSystem(*con.context);
	fs.RemoveFile(S3TestHelper::S3_PATH);
	S3TestHelper::RequireQueryOk(con, "COMMIT");

	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(S3TestHelper::CountObservations(observations, "DELETE", S3TestHelper::STALE_KEY_ID, 400) == 2);
	REQUIRE(S3TestHelper::CountObservations(observations, "DELETE", S3TestHelper::STALE_KEY_ID, 204) == 1);
	REQUIRE(observations.size() == 3);
}

static void RunDisconnectedDeleteRetryScenario(const string &client_implementation) {
	MockS3ServerConfig config;
	config.object.bucket = S3TestHelper::BUCKET;
	config.object.key = S3TestHelper::OBJECT_KEY;
	config.auth.stale_key_id = S3TestHelper::STALE_KEY_ID;
	config.auth.refresh_target = MockS3RefreshTarget::PUT;
	config.failures.transient_delete_disconnects = 2;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	S3TestHelper::ConfigureRefresh(db, con, server, client_implementation, false);

	S3TestHelper::RequireQueryOk(con, "SET http_retries=2");
	S3TestHelper::RequireQueryOk(con, "SET http_retry_wait_ms=1");
	S3TestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	auto &fs = FileSystem::GetFileSystem(*con.context);
	fs.RemoveFile(S3TestHelper::S3_PATH);
	S3TestHelper::RequireQueryOk(con, "COMMIT");

	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(observations.size() == 3);
	REQUIRE(S3TestHelper::CountObservations(observations, "DELETE", S3TestHelper::STALE_KEY_ID, 200) == 2);
	REQUIRE(S3TestHelper::CountObservations(observations, "DELETE", S3TestHelper::STALE_KEY_ID, 204) == 1);
}

// HEAD responses carry no body, so a RequestTimeout 400 cannot be classified as transient:
// the HEAD is not retried and the open recovers through httpfs's range-GET fallback instead.
static void RunHeadNotRetriedScenario(const string &client_implementation) {
	MockS3ServerConfig config;
	config.object.bucket = S3TestHelper::BUCKET;
	config.object.key = S3TestHelper::OBJECT_KEY;
	config.auth.stale_key_id = S3TestHelper::STALE_KEY_ID;
	config.auth.refresh_target = MockS3RefreshTarget::DELETE_OBJECT;
	config.failures.transient_head_failures = 1000;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	S3TestHelper::ConfigureRefresh(db, con, server, client_implementation, false);

	S3TestHelper::RequireQueryOk(con, "SET http_retries=3");
	S3TestHelper::RequireQueryOk(con, "SET http_retry_wait_ms=1");
	S3TestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	auto &fs = FileSystem::GetFileSystem(*con.context);
	auto handle = fs.OpenFile(S3TestHelper::S3_PATH, FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO);
	REQUIRE(handle);
	S3TestHelper::RequireQueryOk(con, "COMMIT");

	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(S3TestHelper::CountObservations(observations, "HEAD", S3TestHelper::STALE_KEY_ID, 400) == 1);
	REQUIRE(MockS3HasObservation(observations, "GET", S3TestHelper::STALE_KEY_ID, 206, "bytes=0-1"));
}

// A received RequestTimeout response permits multipart completion to use its explicit S3 retry budget.
static void RunMultipartCompleteRequestTimeoutRetryScenario(const string &client_implementation) {
	RunFailedCompletionFaultScenario(client_implementation,
	                                 {1000, 400, "RequestTimeout", "Injected completion timeout"}, 3, 4);
}

static void RunCompletionErrorCodeRecoveryScenarios(const string &client_implementation) {
	for (const auto &code :
	     {"InternalError", "OperationAborted", "SlowDown", "ServiceUnavailable", "TooManyRequests", "RequestTimeout"}) {
		INFO("S3 error code: " << code);
		RunRecoveringCompletionFaultScenario(client_implementation,
		                                     {2, 200, code, "Injected retryable multipart completion error"}, 3);
	}
}

static void RunCompletionStatusRecoveryScenarios(const string &client_implementation) {
	for (const auto status : {429, 500, 502, 503}) {
		INFO("HTTP status: " << status);
		RunRecoveringCompletionFaultScenario(
		    client_implementation, {1, status, "PermanentError", "Injected status-classified completion error"}, 1);
	}
}

static void RunPermanentCompletionFailureScenarios(const string &client_implementation) {
	RunFailedCompletionFaultScenario(client_implementation,
	                                 {1000, 400, "InvalidRequest", "Injected permanent completion error"}, 3, 1);
	RunFailedCompletionFaultScenario(client_implementation,
	                                 {1000, 200, "internalerror", "Retry codes are case-sensitive"}, 3, 1);
}

static void RunCompletionWithoutRetriesScenario(const string &client_implementation) {
	RunFailedCompletionFaultScenario(client_implementation, {1000, 503, "SlowDown", "No completion retries configured"},
	                                 0, 1);
}

static MockS3ServerConfig MultipartInitializationFailureConfig(idx_t failures, int status, const string &code,
                                                               const string &body = string()) {
	MockS3ServerConfig config;
	config.object.bucket = S3TestHelper::BUCKET;
	config.object.key = S3TestHelper::OBJECT_KEY;
	config.auth.refresh_target = MockS3RefreshTarget::DELETE_OBJECT;
	config.failures.transient_post_failures = failures;
	config.failures.transient_post_status = status;
	config.failures.transient_post_code = code;
	config.failures.transient_post_body = body;
	return config;
}

// S3's error document says it throttled the multipart initialization, so it refused it: the initialization is sent
// again, with core's throttled retries, and the upload completes. There was no upload id to abort.
static void RunMultipartInitializationThrottleScenario(const string &client_implementation, int status,
                                                       const string &code) {
	MockS3Server server(MultipartInitializationFailureConfig(2, status, code));

	DuckDB db(nullptr);
	Connection con(db);
	ConfigureUploadTest(db, con, server, client_implementation, 3);
	S3TestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	auto handle = OpenWriter(con);
	auto payload = MultipartPayload();
	handle->Write(*con.context, data_ptr_cast(payload.data()), payload.size());
	handle->Close();
	handle.reset();
	S3TestHelper::RequireQueryOk(con, "COMMIT");

	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(CountObservationsTarget(observations, "POST", status, "uploads") == 2);
	REQUIRE(CountObservationsTarget(observations, "POST", 200, "uploads") == 1);
	REQUIRE(CountObservationsTarget(observations, "POST", 200, "uploadId") == 1);
	REQUIRE(CountObservationsTarget(observations, "DELETE", 204, "uploadId") == 0);
	REQUIRE(server.UploadedObject() == payload);
}

// A multipart initialization that stays throttled gets the throttled budget, http_retries and the throttle extras,
// and then fails with S3's answer.
static void RunMultipartInitializationThrottleExhaustedScenario(const string &client_implementation) {
	MockS3Server server(MultipartInitializationFailureConfig(1000, 503, "SlowDown"));

	DuckDB db(nullptr);
	Connection con(db);
	// One retry keeps the throttled back-off of the seven attempts near a second
	ConfigureUploadTest(db, con, server, client_implementation, 1);
	S3TestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	auto handle = OpenWriter(con);
	auto payload = MultipartPayload();
	auto first_error =
	    RequireError([&]() { handle->Write(*con.context, data_ptr_cast(payload.data()), payload.size()); });
	auto second_error = RequireError([&]() { handle->Close(); });
	REQUIRE(second_error == first_error);
	handle.reset();
	S3TestHelper::RequireQueryOk(con, "ROLLBACK");

	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(CountObservationsTarget(observations, "POST", 503, "uploads") ==
	        1 + 1 + HTTPRetryBudget::THROTTLE_EXTRA_RETRIES);
	REQUIRE(CountObservationsTarget(observations, "POST", 200, "uploadId") == 0);
	REQUIRE(CountObservationsTarget(observations, "DELETE", 204, "uploadId") == 0);
}

// A multipart initialization is not sent again unless S3's error document says it was throttled: a 500, a 429 or 503
// without an S3 error document, or with another error code, does not show that the request was refused.
static void RunMultipartInitFailureNotRetriedScenario(const string &client_implementation, int status,
                                                      const string &code, const string &body = string()) {
	MockS3Server server(MultipartInitializationFailureConfig(1000, status, code, body));

	DuckDB db(nullptr);
	Connection con(db);
	ConfigureUploadTest(db, con, server, client_implementation, 3);
	S3TestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	auto handle = OpenWriter(con);
	auto payload = MultipartPayload();
	RequireError([&]() { handle->Write(*con.context, data_ptr_cast(payload.data()), payload.size()); });
	handle.reset();
	S3TestHelper::RequireQueryOk(con, "ROLLBACK");

	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(CountObservationsTarget(observations, "POST", status, "uploads") == 1);
	REQUIRE(CountObservationsTarget(observations, "DELETE", 204, "uploadId") == 0);
}

static MockS3ServerConfig BulkDeleteFailureConfig(idx_t failures, int status, const string &code) {
	MockS3ServerConfig config;
	config.object.bucket = S3TestHelper::BUCKET;
	config.object.key = S3TestHelper::OBJECT_KEY;
	// A refresh target that bulk deletes never exercise, so credential refresh never triggers here
	config.auth.refresh_target = MockS3RefreshTarget::PUT;
	config.bulk_delete.transient_failures = failures;
	config.bulk_delete.transient_failure_status = status;
	config.bulk_delete.transient_failure_code = code;
	return config;
}

// A bulk delete is safe to send again, and a throttled one is: throttled three times with http_retries=1, it completes
// only with the throttle extras.
static void RunBulkDeleteThrottleScenario(const string &client_implementation) {
	MockS3Server server(BulkDeleteFailureConfig(3, 503, "SlowDown"));

	DuckDB db(nullptr);
	Connection con(db);
	S3TestHelper::ConfigureRefresh(db, con, server, client_implementation, false);
	S3TestHelper::RequireQueryOk(con, "SET http_retries=1");
	S3TestHelper::RequireQueryOk(con, "SET http_retry_wait_ms=1");
	S3TestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	auto &fs = FileSystem::GetFileSystem(*con.context);
	fs.RemoveFiles(S3TestHelper::CreateBulkDeletePaths("s3", 3));
	S3TestHelper::RequireQueryOk(con, "COMMIT");

	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(CountObservationsTarget(observations, "POST", 503, "delete") == 3);
	REQUIRE(CountObservationsTarget(observations, "POST", 200, "delete") == 1);
	REQUIRE(observations.size() == 4);
	const auto &first = observations.front();
	auto content_md5 = MockS3HeaderValues(first, "Content-MD5");
	REQUIRE(content_md5.size() == 1);
	REQUIRE_FALSE(content_md5.front().empty());
	REQUIRE_FALSE(first.body_digest.empty());
	for (const auto &observation : observations) {
		REQUIRE(observation.target == first.target);
		REQUIRE(observation.delete_key_count == 3);
		REQUIRE(observation.body_digest == first.body_digest);
		REQUIRE(MockS3HeaderValues(observation, "Content-MD5") == content_md5);
	}
}

// Only throttling permits replaying the original key-only DeleteObjects request.
static void RunBulkDeleteErrorNotRetriedScenario(const string &client_implementation, int status, const string &code) {
	MockS3Server server(BulkDeleteFailureConfig(1000, status, code));

	DuckDB db(nullptr);
	Connection con(db);
	S3TestHelper::ConfigureRefresh(db, con, server, client_implementation, false);
	S3TestHelper::RequireQueryOk(con, "SET http_retries=3");
	S3TestHelper::RequireQueryOk(con, "SET http_retry_wait_ms=1");
	S3TestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	auto &fs = FileSystem::GetFileSystem(*con.context);
	RequireError([&]() { fs.RemoveFiles(S3TestHelper::CreateBulkDeletePaths("s3", 3)); });
	S3TestHelper::RequireQueryOk(con, "ROLLBACK");

	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(observations.size() == 1);
	REQUIRE(CountObservationsTarget(observations, "POST", status, "delete") == 1);
}

// A completion that stays throttled gets the throttled budget too, then is aborted.
static void RunCompletionThrottleExhaustedScenario(const string &client_implementation) {
	RunFailedCompletionFaultScenario(client_implementation, {1000, 503, "SlowDown", "Please reduce your request rate."},
	                                 1, 1 + 1 + HTTPRetryBudget::THROTTLE_EXTRA_RETRIES);
}

static void RunCompletionRefreshThenRetryScenario(const string &client_implementation) {
	MockS3ServerConfig config;
	config.object.bucket = S3TestHelper::BUCKET;
	config.object.key = S3TestHelper::OBJECT_KEY;
	config.auth.refresh_target = MockS3RefreshTarget::MULTIPART_COMPLETE_POST;
	config.upload.initial_published_object = "existing object";
	config.failures.completion_fault = {1, 503, "SlowDown", "Retry after refreshing credentials"};
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	auto test_id = ConfigureUploadTest(db, con, server, client_implementation, 1);
	S3TestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	auto handle = OpenWriter(con);
	auto payload = MultipartPayload();
	handle->Write(*con.context, data_ptr_cast(payload.data()), payload.size());
	handle->Close();
	handle.reset();
	S3TestHelper::RequireQueryOk(con, "COMMIT");

	S3TestHelper::AssertSingleRefresh(test_id);
	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	S3TestHelper::RequireCompletionIdentity(observations, 3);
	auto completions = S3TestHelper::CompletionObservations(observations);
	REQUIRE(completions[0].status == 403);
	REQUIRE(completions[0].key_id == S3TestHelper::STALE_KEY_ID);
	REQUIRE_FALSE(completions[0].multipart_upload_published);
	REQUIRE(completions[1].status == 503);
	REQUIRE(completions[1].key_id == S3TestHelper::FRESH_KEY_ID);
	REQUIRE_FALSE(completions[1].multipart_upload_published);
	REQUIRE(completions[2].status == 200);
	REQUIRE(completions[2].key_id == S3TestHelper::FRESH_KEY_ID);
	REQUIRE(completions[2].multipart_upload_published);
	REQUIRE(CountObservationsTarget(observations, "DELETE", 204, "uploadId") == 0);
	REQUIRE(server.UploadedObject() == payload);
}

static void RunAllTransientRetryScenarios(const string &client_implementation) {
	SECTION("multipart part upload retries and completes") {
		RunTransientPutRetryScenario(client_implementation);
	}
	SECTION("object read retries and completes") {
		RunTransientGetRetryScenario(client_implementation);
	}
	SECTION("object delete retries and completes") {
		RunTransientDeleteRetryScenario(client_implementation);
	}
	SECTION("a generic 400 is not retried") {
		RunGenericErrorNotRetriedScenario(client_implementation);
	}
	SECTION("a truncated error body is not retried and does not invalidate the database") {
		RunTruncatedErrorBodyScenario(client_implementation);
	}
	SECTION("multipart initialization does not retry a received RequestTimeout") {
		RunMultipartInitNotRetriedScenario(client_implementation);
	}
	SECTION("multipart initialization retries a throttled 429 TooManyRequests and completes") {
		RunMultipartInitializationThrottleScenario(client_implementation, 429, "TooManyRequests");
	}
	SECTION("multipart initialization retries a throttled 503 SlowDown and completes") {
		RunMultipartInitializationThrottleScenario(client_implementation, 503, "SlowDown");
	}
	SECTION("multipart initialization that stays throttled gets the throttled retry budget") {
		RunMultipartInitializationThrottleExhaustedScenario(client_implementation);
	}
	SECTION("multipart initialization does not retry a received 500") {
		RunMultipartInitFailureNotRetriedScenario(client_implementation, 500, "InternalError");
	}
	SECTION("multipart initialization does not retry a 503 without an S3 error document") {
		RunMultipartInitFailureNotRetriedScenario(client_implementation, 503, string());
	}
	SECTION("multipart initialization does not retry a 429 without an S3 error document") {
		RunMultipartInitFailureNotRetriedScenario(client_implementation, 429, string());
	}
	SECTION("multipart initialization does not retry a 503 with an error code other than throttling") {
		RunMultipartInitFailureNotRetriedScenario(client_implementation, 503, "InternalError");
	}
	SECTION("multipart initialization does not retry a proxy's 503 page") {
		RunMultipartInitFailureNotRetriedScenario(client_implementation, 503, string(),
		                                          "<html><body><h1>503 Service Unavailable</h1></body></html>");
	}
	SECTION("multipart completion retries a received RequestTimeout within the configured budget") {
		RunMultipartCompleteRequestTimeoutRetryScenario(client_implementation);
	}
	SECTION("multipart completion retries every configured S3 error code") {
		RunCompletionErrorCodeRecoveryScenarios(client_implementation);
	}
	SECTION("multipart completion retries HTTP throttle and server-error statuses") {
		RunCompletionStatusRecoveryScenarios(client_implementation);
	}
	SECTION("multipart completion does not retry permanent errors") {
		RunPermanentCompletionFailureScenarios(client_implementation);
	}
	SECTION("multipart completion honors http_retries=0") {
		RunCompletionWithoutRetriesScenario(client_implementation);
	}
	SECTION("multipart completion that stays throttled gets the throttled retry budget") {
		RunCompletionThrottleExhaustedScenario(client_implementation);
	}
	SECTION("credential refresh preserves the multipart completion retry budget") {
		RunCompletionRefreshThenRetryScenario(client_implementation);
	}
	SECTION("bulk delete retries a throttled 503 SlowDown with the throttled retry budget") {
		RunBulkDeleteThrottleScenario(client_implementation);
	}
	SECTION("bulk delete does not retry a received 500") {
		RunBulkDeleteErrorNotRetriedScenario(client_implementation, 500, "InternalError");
	}
	SECTION("bulk delete does not retry a received RequestTimeout") {
		RunBulkDeleteErrorNotRetriedScenario(client_implementation, 400, "RequestTimeout");
	}
	SECTION("a HEAD 400 is not retried because HEAD responses carry no error body") {
		RunHeadNotRetriedScenario(client_implementation);
	}
	SECTION("retries are bounded by http_retries") {
		RunRetryBudgetScenario(client_implementation);
	}
}

static void ConfigureListRetryTest(DuckDB &db, Connection &con, MockS3Server &server,
                                   const string &client_implementation, idx_t retries,
                                   bool connection_caching = false) {
	S3TestHelper::LoadExtension(db);

	S3TestHelper::RequireQueryOk(con,
	                             StringUtil::Format("SET httpfs_client_implementation='%s'", client_implementation));
	S3TestHelper::RequireQueryOk(
	    con, StringUtil::Format("SET httpfs_connection_caching=%s", connection_caching ? "true" : "false"));
	S3TestHelper::RequireQueryOk(con, "SET http_retries=" + to_string(retries));
	S3TestHelper::RequireQueryOk(con, "SET http_retry_wait_ms=1");
	S3TestHelper::RequireQueryOk(con, "SET http_retry_backoff=2");
	S3TestHelper::RequireQueryOk(con, StringUtil::Format(R"(
CREATE SECRET list_retry_s3 (
	TYPE S3,
	PROVIDER CONFIG,
	SCOPE 's3://refresh-bucket/',
	KEY_ID 'FRESH_KEY',
	SECRET 'S3TestHelper::FRESH_SECRET',
	REGION 'us-east-1',
	ENDPOINT '%s',
	USE_SSL false,
	URL_STYLE 'path'
))",
	                                                     server.Endpoint()));
}

static idx_t CountListObservations(const vector<MockS3RequestObservation> &observations, int status) {
	idx_t result = 0;
	for (auto &observation : observations) {
		if (observation.method == "GET" && observation.target.find("list-type=2") != string::npos &&
		    observation.status == status) {
			result++;
		}
	}
	return result;
}

static vector<MockS3RequestObservation> GetListObservations(const vector<MockS3RequestObservation> &observations) {
	vector<MockS3RequestObservation> result;
	for (auto &observation : observations) {
		if (observation.method == "GET" && observation.target.find("list-type=2") != string::npos) {
			result.push_back(observation);
		}
	}
	return result;
}

static void RequireIdenticalFreshListAttempts(const vector<MockS3RequestObservation> &observations,
                                              idx_t expected_attempts) {
	auto lists = GetListObservations(observations);
	REQUIRE(lists.size() == expected_attempts);
	for (idx_t i = 0; i < lists.size(); i++) {
		REQUIRE(lists[i].target == lists[0].target);
		REQUIRE(lists[i].remote_port != 0);
		if (i > 0) {
			REQUIRE(lists[i].remote_port != lists[i - 1].remote_port);
		}
	}
}

static void RunMalformedListRecoveryTest(const string &client_implementation, bool connection_caching) {
	MockS3ServerConfig config;
	config.failures.malformed_success_lists = 2;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	ConfigureListRetryTest(db, con, server, client_implementation, 2, connection_caching);

	auto result = con.Query("SELECT file FROM glob('s3://refresh-bucket/*.bin') ORDER BY file");
	REQUIRE(result);
	auto observations = server.Observations();
	INFO((result->HasError() ? result->GetError() : string()));
	INFO(MockS3DescribeObservations(observations));
	REQUIRE_FALSE(result->HasError());
	REQUIRE(result->RowCount() == 1);
	REQUIRE(result->Collection().GetValue(0, 0).ToString() == "s3://refresh-bucket/object.bin");
	RequireIdenticalFreshListAttempts(observations, 3);
}

static void RunNamespaceMismatchListRecoveryTest(const string &client_implementation) {
	MockS3ServerConfig config;
	config.failures.malformed_success_lists = 1;
	config.failures.malformed_list_behavior = MockS3MalformedListBehavior::FOREIGN_NAMESPACE_KEY;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	ConfigureListRetryTest(db, con, server, client_implementation, 1);

	auto result = con.Query("SELECT file FROM glob('s3://refresh-bucket/*.bin') ORDER BY file");
	REQUIRE(result);
	auto observations = server.Observations();
	INFO((result->HasError() ? result->GetError() : string()));
	INFO(MockS3DescribeObservations(observations));
	REQUIRE_FALSE(result->HasError());
	REQUIRE(result->RowCount() == 1);
	REQUIRE(result->Collection().GetValue(0, 0).ToString() == "s3://refresh-bucket/object.bin");
	RequireIdenticalFreshListAttempts(observations, 2);
}

static void RunMalformedPaginatedListRecoveryTest() {
	MockS3ServerConfig config;
	config.failures.malformed_success_lists = 2;
	config.list.paginate = true;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	ConfigureListRetryTest(db, con, server, "httplib", 2);

	auto result = con.Query("SELECT file FROM glob('s3://refresh-bucket/*.bin') ORDER BY file");
	REQUIRE(result);
	auto observations = server.Observations();
	INFO((result->HasError() ? result->GetError() : string()));
	INFO(MockS3DescribeObservations(observations));
	REQUIRE_FALSE(result->HasError());
	REQUIRE(result->RowCount() == 2);
	REQUIRE(result->Collection().GetValue(0, 0).ToString() == "s3://refresh-bucket/first-page.bin");
	REQUIRE(result->Collection().GetValue(0, 1).ToString() == "s3://refresh-bucket/object.bin");

	auto lists = GetListObservations(observations);
	REQUIRE(lists.size() == 4);
	REQUIRE(lists[0].target.find("continuation-token=") == string::npos);
	vector<MockS3RequestObservation> second_page_attempts(lists.begin() + 1, lists.end());
	REQUIRE(second_page_attempts[0].target.find("continuation-token=") != string::npos);
	RequireIdenticalFreshListAttempts(second_page_attempts, 3);
}

static void RunMalformedListExhaustionTest(const string &client_implementation) {
	MockS3ServerConfig config;
	config.failures.malformed_success_lists = 1000;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	ConfigureListRetryTest(db, con, server, client_implementation, 2);

	auto result = con.Query("SELECT file FROM glob('s3://refresh-bucket/*.bin')");
	REQUIRE(result);
	REQUIRE(result->HasError());
	REQUIRE(StringUtil::Contains(result->GetError(), "Malformed S3 list response"));

	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	RequireIdenticalFreshListAttempts(observations, 3);
}

static void RunMalformedListWithoutRetriesTest(const string &client_implementation) {
	MockS3ServerConfig config;
	config.failures.malformed_success_lists = 1;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	ConfigureListRetryTest(db, con, server, client_implementation, 0);

	auto result = con.Query("SELECT file FROM glob('s3://refresh-bucket/*.bin')");
	REQUIRE(result);
	REQUIRE(result->HasError());
	REQUIRE(StringUtil::Contains(result->GetError(), "Malformed S3 list response"));

	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(GetListObservations(observations).size() == 1);
}

static void RunMixedListRetryBudgetTest(const string &client_implementation, bool core_failure = false) {
	MockS3ServerConfig config;
	config.failures.transient_503_lists = core_failure ? 1 : 0;
	config.failures.transient_400_lists = core_failure ? 0 : 1;
	config.failures.malformed_success_lists = 1;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	ConfigureListRetryTest(db, con, server, client_implementation, 1);

	auto result = con.Query("SELECT file FROM glob('s3://refresh-bucket/*.bin')");
	REQUIRE(result);
	REQUIRE(result->HasError());
	REQUIRE(StringUtil::Contains(result->GetError(), "Malformed S3 list response"));

	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	auto lists = GetListObservations(observations);
	REQUIRE(lists.size() == 2);
	REQUIRE(lists[0].status == (core_failure ? 503 : 400));
	REQUIRE(lists[1].status == 200);
	REQUIRE(lists[0].target == lists[1].target);
}

static void RunRecoveringListRetryTest(const string &client_implementation, int status) {
	MockS3ServerConfig config;
	if (status == 503) {
		config.failures.transient_503_lists = 1;
	} else {
		D_ASSERT(status == 400);
		config.failures.transient_400_lists = 1;
	}
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	ConfigureListRetryTest(db, con, server, client_implementation, 2);

	auto result = con.Query("SELECT file FROM glob('s3://refresh-bucket/*.bin') ORDER BY file");
	REQUIRE(result);
	auto observations = server.Observations();
	INFO((result->HasError() ? result->GetError() : string()));
	INFO(MockS3DescribeObservations(observations));
	REQUIRE_FALSE(result->HasError());
	REQUIRE(result->RowCount() == 1);
	REQUIRE(result->Collection().GetValue(0, 0).ToString() == "s3://refresh-bucket/object.bin");

	REQUIRE(CountListObservations(observations, status) == 1);
	REQUIRE(CountListObservations(observations, 200) >= 1);
}

static void RunExhaustedListRetryTest(const string &client_implementation, int status) {
	MockS3ServerConfig config;
	if (status == 503) {
		config.failures.transient_503_lists = 1000;
	} else {
		D_ASSERT(status == 400);
		config.failures.transient_400_lists = 1000;
	}
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	ConfigureListRetryTest(db, con, server, client_implementation, 2);

	auto result = con.Query("SELECT file FROM glob('s3://refresh-bucket/*.bin')");
	REQUIRE(result);
	REQUIRE(result->HasError());
	REQUIRE(StringUtil::Contains(result->GetError(), to_string(status)));
	auto &error = result->GetErrorObject();
	const string error_code = status == 503 ? "SlowDown" : "RequestTimeout";
	INFO(error.RawMessage());
	CHECK(error.Type() == ExceptionType::HTTP);
	CHECK(StringUtil::Contains(error.RawMessage(), "HTTP GET error listing 's3://refresh-bucket/'"));
	CHECK(StringUtil::Contains(error.RawMessage(), error_code));
	CHECK(error.ExtraInfo().at("status_code") == to_string(status));
	CHECK(StringUtil::Contains(error.ExtraInfo().at("response_body"), "<Code>" + error_code + "</Code>"));

	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	// Core grants five extra retries to 503 throttling responses.
	const idx_t expected_attempts = status == 503 ? 8 : 3;
	REQUIRE(CountListObservations(observations, status) == expected_attempts);
	REQUIRE(CountListObservations(observations, 200) == 0);
}

static void RunThrottledListSignalTest(const string &client_implementation, idx_t transient_503_lists,
                                       idx_t transient_400_lists) {
	MockS3ServerConfig config;
	config.failures.transient_503_lists = transient_503_lists;
	config.failures.transient_400_lists = transient_400_lists;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	ConfigureListRetryTest(db, con, server, client_implementation, 2);

	S3TestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	Context &context = con.context->GetContext();
	FileLookupInfo info = {S3TestHelper::S3_PATH};
	auto auth_params = S3AuthResolver::Resolve(context, info);
	auto session = S3RequestExecutor::CreateSession(context, info.file, auth_params);
	::AESStateSSLFactory encryption_util;
	auto result = AWSListObjectV2::Request(encryption_util, *session, "s3://refresh-bucket/", "", S3ListMode::FLAT);

	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE_FALSE(result.objects.empty());
	REQUIRE(CountListObservations(observations, 503) == transient_503_lists);
	REQUIRE(CountListObservations(observations, 400) == transient_400_lists);
	REQUIRE(CountListObservations(observations, 200) == 1);
	REQUIRE(result.throttled_retries == transient_503_lists);

	auto next_result =
	    AWSListObjectV2::Request(encryption_util, *session, "s3://refresh-bucket/", "", S3ListMode::FLAT);
	REQUIRE_FALSE(next_result.objects.empty());
	REQUIRE(next_result.throttled_retries == 0);
}

static void RunGeneric400ListTest(const string &client_implementation) {
	MockS3ServerConfig config;
	config.failures.transient_400_lists = 1000;
	config.failures.failure_is_request_timeout = false;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	ConfigureListRetryTest(db, con, server, client_implementation, 2);

	auto result = con.Query("SELECT file FROM glob('s3://refresh-bucket/*.bin')");
	REQUIRE(result);
	REQUIRE(result->HasError());
	REQUIRE(StringUtil::Contains(result->GetError(), "InvalidRequest"));

	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(CountListObservations(observations, 400) == 1);
	REQUIRE(CountListObservations(observations, 200) == 0);
}

} // namespace

TEST_CASE("S3 exhausted HEAD status failures do not gain a GET fallback", "[httpfs][s3][retry][head]") {
	MockS3ServerConfig config;
	config.auth.refresh_target = MockS3RefreshTarget::HEAD;
	config.auth.stale_status = 500;
	MockS3Server server(std::move(config));
	DuckDB db(nullptr);
	Connection con(db);
	S3TestHelper::ConfigureRefresh(db, con, server, "curl", false, false);
	S3TestHelper::RequireQueryOk(con, "SET http_retries=2");
	S3TestHelper::RequireQueryOk(con, "SET http_retry_wait_ms=0");
	con.BeginTransaction();
	auto &fs = FileSystem::GetFileSystem(*con.context);
	REQUIRE_THROWS_MATCHES(fs.OpenFile(S3TestHelper::S3_PATH, FileFlags::FILE_FLAGS_READ), std::exception,
	                       ExceptionMatches(ExceptionType::HTTP, Catch::Contains("500")));
	con.Rollback();
	auto observations = server.Observations();
	REQUIRE(observations.size() == 3);
	for (const auto &observation : observations) {
		CHECK(observation.method == "HEAD");
		CHECK(observation.status == 500);
	}
}

TEST_CASE("S3 file reads explain exhausted host retry quota", "[httpfs][s3][retry]") {
	const bool range = GENERATE(false, true);
	CAPTURE(range);
	SECTION("httplib") {
		RunReadQuotaDiagnosticScenario("httplib", false, range);
	}
	SECTION("session-local curl") {
		RunReadQuotaDiagnosticScenario("curl", false, range);
	}
	SECTION("shared curl") {
		RunReadQuotaDiagnosticScenario("curl", true, range);
	}
}

TEST_CASE("HTTPFS retries transient S3 RequestTimeout across request types", "[httpfs][s3][upload]") {
	SECTION("httplib") {
		RunAllTransientRetryScenarios("httplib");
	}
	SECTION("curl") {
		RunAllTransientRetryScenarios("curl");
	}
	SECTION("httplib retries RequestTimeout on a fresh connection") {
		RunFreshConnectionRetryScenario("httplib", false, GENERATE(0, 3));
	}
	SECTION("session-local curl retries RequestTimeout on a fresh connection") {
		RunFreshConnectionRetryScenario("curl", false, GENERATE(0, 3));
	}
	SECTION("shared curl retries RequestTimeout on a fresh connection") {
		RunFreshConnectionRetryScenario("curl", true, GENERATE(0, 3));
	}
}

TEST_CASE("HTTPFS retries disconnected S3 DELETE responses", "[httpfs][s3][delete][retry]") {
	SECTION("httplib") {
		RunDisconnectedDeleteRetryScenario("httplib");
	}
	SECTION("curl") {
		RunDisconnectedDeleteRetryScenario("curl");
	}
}

TEST_CASE("S3 glob recovers from transient ListObjectsV2 errors", "[httpfs][s3][retry]") {
	SECTION("httplib retries 503") {
		RunRecoveringListRetryTest("httplib", 503);
	}
	SECTION("curl retries 503") {
		RunRecoveringListRetryTest("curl", 503);
	}
	SECTION("httplib retries 400 RequestTimeout") {
		RunRecoveringListRetryTest("httplib", 400);
	}
	SECTION("curl retries 400 RequestTimeout") {
		RunRecoveringListRetryTest("curl", 400);
	}
}

TEST_CASE("S3 glob exhausts retries for persistent transient ListObjectsV2 errors", "[httpfs][s3][retry]") {
	SECTION("httplib exhausts 503 retries") {
		RunExhaustedListRetryTest("httplib", 503);
	}
	SECTION("curl exhausts 503 retries") {
		RunExhaustedListRetryTest("curl", 503);
	}
	SECTION("httplib exhausts 400 RequestTimeout retries") {
		RunExhaustedListRetryTest("httplib", 400);
	}
	SECTION("curl exhausts 400 RequestTimeout retries") {
		RunExhaustedListRetryTest("curl", 400);
	}
}

TEST_CASE("S3 ListObjectsV2 reports throttled retries", "[httpfs][s3][retry]") {
	for (const auto &client : {"httplib", "curl"}) {
		DYNAMIC_SECTION(client) {
			SECTION("counts a 503 SlowDown retry") {
				RunThrottledListSignalTest(client, 1, 0);
			}
			SECTION("counts every 503 SlowDown retry") {
				RunThrottledListSignalTest(client, 2, 0);
			}
			SECTION("reports no throttling for a clean listing") {
				RunThrottledListSignalTest(client, 0, 0);
			}
			SECTION("does not count a 400 RequestTimeout retry") {
				RunThrottledListSignalTest(client, 0, 1);
			}
			SECTION("counts only throttling in mixed retries") {
				RunThrottledListSignalTest(client, 1, 1);
			}
		}
	}
}

TEST_CASE("S3 glob does not retry a generic ListObjectsV2 400", "[httpfs][s3][retry]") {
	SECTION("httplib") {
		RunGeneric400ListTest("httplib");
	}
	SECTION("curl") {
		RunGeneric400ListTest("curl");
	}
}

TEST_CASE("S3 glob retries malformed successful ListObjectsV2 responses", "[httpfs][s3][retry]") {
	SECTION("httplib uses fresh session-local connections") {
		RunMalformedListRecoveryTest("httplib", false);
	}
	SECTION("curl uses fresh session-local connections") {
		RunMalformedListRecoveryTest("curl", false);
	}
	SECTION("curl clears shared cached connections") {
		RunMalformedListRecoveryTest("curl", true);
	}
	SECTION("replays the exact paginated request") {
		RunMalformedPaginatedListRecoveryTest();
	}
	SECTION("httplib rejects required fields from a foreign namespace") {
		RunNamespaceMismatchListRecoveryTest("httplib");
	}
	SECTION("curl rejects required fields from a foreign namespace") {
		RunNamespaceMismatchListRecoveryTest("curl");
	}
}

TEST_CASE("S3 glob exhausts malformed successful ListObjectsV2 retries", "[httpfs][s3][retry]") {
	SECTION("httplib") {
		RunMalformedListExhaustionTest("httplib");
	}
	SECTION("curl") {
		RunMalformedListExhaustionTest("curl");
	}
}

TEST_CASE("S3 glob honors zero retries for malformed successful ListObjectsV2 responses", "[httpfs][s3][retry]") {
	SECTION("httplib") {
		RunMalformedListWithoutRetriesTest("httplib");
	}
	SECTION("curl") {
		RunMalformedListWithoutRetriesTest("curl");
	}
}

TEST_CASE("S3 ListObjectsV2 response failures share one retry budget", "[httpfs][s3][retry]") {
	SECTION("httplib") {
		RunMixedListRetryBudgetTest("httplib");
	}
	SECTION("curl") {
		RunMixedListRetryBudgetTest("curl");
	}
	SECTION("httplib core throttle then malformed response") {
		RunMixedListRetryBudgetTest("httplib", true);
	}
	SECTION("curl core throttle then malformed response") {
		RunMixedListRetryBudgetTest("curl", true);
	}
}

TEST_CASE("S3 reads share core's retry budget", "[httpfs][s3][retry][shared_retry]") {
	for (const auto &client : {"httplib", "curl"}) {
		for (bool range : {false, true}) {
			for (bool caching : {false, true}) {
				CAPTURE(client, range, caching);
				RunSharedReadBudgetScenario(client, range, caching, 2, 1000);
				RunSharedReadBudgetScenario(client, range, caching, 2, 2);
				RunSharedReadBudgetScenario(client, range, caching, 0, 1);
			}
		}
	}
}

TEST_CASE("S3 credential correction does not spend GET retries", "[httpfs][s3][retry][shared_retry]") {
	for (const auto &client : {"httplib", "curl"}) {
		for (bool range : {false, true}) {
			for (int status : {401, 403}) {
				CAPTURE(client, range, status);
				RunSharedReadBudgetScenario(client, range, true, 2, 1, status);
				RunSharedReadBudgetScenario(client, range, true, 2, 3, status);
			}
		}
	}
}

TEST_CASE("S3 response and transport failures share a DELETE budget", "[httpfs][s3][retry][shared_retry]") {
	for (const auto &client : {"httplib", "curl"}) {
		for (idx_t retries : {1, 2}) {
			CAPTURE(client, retries);
			MockS3ServerConfig config;
			config.auth.refresh_target = MockS3RefreshTarget::PUT;
			config.failures.transient_delete_failures = 1;
			config.failures.transient_delete_disconnects = 1;
			MockS3Server server(std::move(config));
			DuckDB db(nullptr);
			Connection con(db);
			S3TestHelper::ConfigureRefresh(db, con, server, client, true);
			S3TestHelper::RequireQueryOk(con, "SET http_retries=" + to_string(retries));
			S3TestHelper::RequireQueryOk(con, "SET http_retry_wait_ms=0");
			S3TestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
			auto &fs = FileSystem::GetFileSystem(*con.context);
			if (retries == 1) {
				REQUIRE_THROWS(fs.RemoveFile(S3TestHelper::S3_PATH));
			} else {
				fs.RemoveFile(S3TestHelper::S3_PATH);
			}
			S3TestHelper::RequireQueryOk(con, "ROLLBACK");
			auto observations = server.Observations();
			INFO(MockS3DescribeObservations(observations));
			REQUIRE(observations.size() == retries + 1);
			REQUIRE(observations[0].status == 400);
			REQUIRE(observations[1].status == 200);
			if (retries == 2) {
				REQUIRE(observations[2].status == 204);
			}
			for (idx_t i = 1; i < observations.size(); i++) {
				REQUIRE(observations[i].remote_port != observations[i - 1].remote_port);
			}
		}
	}
}

//===--------------------------------------------------------------------===//
// Parallel glob throttling
//===--------------------------------------------------------------------===//

static constexpr idx_t TREE_DIRECTORIES = 32;
static constexpr idx_t TREE_FILES_PER_DIRECTORY = 200;

static MockS3ServerConfig MakeTreeListConfig() {
	MockS3ServerConfig config;
	config.list.tree_prefix = "tree/";
	config.list.tree_directories = TREE_DIRECTORIES;
	config.list.tree_files_per_directory = TREE_FILES_PER_DIRECTORY;
	return config;
}

static void ConfigureParallelGlobTest(DuckDB &db, Connection &con, MockS3Server &server,
                                      const string &client_implementation, idx_t retry_wait_ms,
                                      idx_t list_concurrency = 16, idx_t async_threads = 16) {
	ConfigureListRetryTest(db, con, server, client_implementation, 2);
	S3TestHelper::RequireQueryOk(con, "SET http_retry_wait_ms=" + to_string(retry_wait_ms));
	S3TestHelper::RequireQueryOk(con, "SET async_threads=" + to_string(async_threads));
	S3TestHelper::RequireQueryOk(con, "SET s3_list_concurrency=" + to_string(list_concurrency));
	S3TestHelper::RequireQueryOk(con, "CALL enable_logging()");
}

static vector<MockS3RequestObservation> GetPrefixListObservations(const vector<MockS3RequestObservation> &observations,
                                                                  const string &prefix) {
	vector<MockS3RequestObservation> result;
	for (auto &observation : GetListObservations(observations)) {
		// The curl client percent-encodes the prefix, httplib sends it verbatim.
		auto target = StringUtil::Replace(observation.target, "%2F", "/");
		if (target.find("prefix=" + prefix) != string::npos) {
			result.push_back(observation);
		}
	}
	return result;
}

static idx_t MaxInFlightLists(const vector<MockS3RequestObservation> &lists, idx_t skip) {
	idx_t result = 0;
	for (idx_t i = skip; i < lists.size(); i++) {
		result = MaxValue<idx_t>(result, lists[i].in_flight_lists);
	}
	return result;
}

static vector<string> GetShrinkWarnings(Connection &con) {
	auto result = con.Query("SELECT message FROM duckdb_logs WHERE message LIKE '%reducing concurrent list requests%' "
	                        "ORDER BY timestamp");
	REQUIRE(result);
	REQUIRE_FALSE(result->HasError());
	vector<string> messages;
	auto rows = result->Collection().GetRows();
	for (idx_t i = 0; i < result->RowCount(); i++) {
		messages.push_back(rows.GetValue(0, i).ToString());
	}
	return messages;
}

static idx_t CountShrinkWarnings(Connection &con) {
	return GetShrinkWarnings(con).size();
}

static void RunParallelGlobConcurrencyTest(const string &client_implementation, idx_t list_concurrency = 16,
                                           idx_t async_threads = 16) {
	auto config = MakeTreeListConfig();
	config.failures.list_delay_ms = 10;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	ConfigureParallelGlobTest(db, con, server, client_implementation, 1, list_concurrency, async_threads);

	auto result = con.Query("SELECT count(*) FROM glob('s3://refresh-bucket/tree/*/*.bin')");
	REQUIRE(result);
	auto observations = server.Observations();
	INFO((result->HasError() ? result->GetError() : string()));
	INFO(MockS3DescribeObservations(observations));
	REQUIRE_FALSE(result->HasError());
	REQUIRE(result->Collection().GetValue(0, 0).GetValue<idx_t>() == TREE_DIRECTORIES * TREE_FILES_PER_DIRECTORY);

	auto lists = GetListObservations(observations);
	// One flat page, one hierarchical top-level page, then one page per directory.
	REQUIRE(lists.size() == 2 + TREE_DIRECTORIES);
	REQUIRE(CountListObservations(observations, 503) == 0);
	auto concurrency = MinValue<idx_t>(list_concurrency, async_threads + 1);
	auto max_in_flight = MaxInFlightLists(lists, 0);
	if (concurrency == 1) {
		REQUIRE(max_in_flight == 1);
	} else {
		REQUIRE(max_in_flight > 1);
		REQUIRE(max_in_flight <= concurrency);
	}
	REQUIRE(CountShrinkWarnings(con) == 0);
}

static void RunParallelGlobAdaptsToThrottlingTest(const string &client_implementation) {
	auto config = MakeTreeListConfig();
	config.failures.max_concurrent_lists = 2;
	config.failures.list_delay_ms = 10;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	ConfigureParallelGlobTest(db, con, server, client_implementation, 20);

	auto result = con.Query("SELECT count(*) FROM glob('s3://refresh-bucket/tree/*/*.bin')");
	REQUIRE(result);
	auto observations = server.Observations();
	INFO((result->HasError() ? result->GetError() : string()));
	INFO(MockS3DescribeObservations(observations));
	REQUIRE_FALSE(result->HasError());
	REQUIRE(result->Collection().GetValue(0, 0).GetValue<idx_t>() == TREE_DIRECTORIES * TREE_FILES_PER_DIRECTORY);

	REQUIRE(CountListObservations(observations, 503) > 0);
	REQUIRE(CountListObservations(observations, 200) == 2 + TREE_DIRECTORIES);
	// The first wave opens at full width and is throttled; the window then halves until the server stops throttling.
	auto shrinks = GetShrinkWarnings(con);
	REQUIRE(shrinks.size() >= 2);
	REQUIRE(StringUtil::Contains(shrinks[0], "from 16 to 8"));
	REQUIRE(StringUtil::Contains(shrinks[1], "from 8 to 4"));
}

static void RunParallelGlobReissuesThrottledPrefixTest(const string &client_implementation,
                                                       idx_t list_concurrency = 16) {
	auto config = MakeTreeListConfig();
	config.failures.transient_503_list_prefix = "tree/d05/";
	// Two retries plus core's five extra throttle retries: eight attempts exhaust one request's budget.
	config.failures.transient_503_prefix_lists = 8;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	ConfigureParallelGlobTest(db, con, server, client_implementation, 1, list_concurrency);

	auto result = con.Query("SELECT count(*) FROM glob('s3://refresh-bucket/tree/*/*.bin')");
	REQUIRE(result);
	auto observations = server.Observations();
	INFO((result->HasError() ? result->GetError() : string()));
	INFO(MockS3DescribeObservations(observations));
	if (list_concurrency == 1) {
		REQUIRE(result->HasError());
		CHECK(StringUtil::Contains(result->GetError(), "503"));
		CHECK(GetPrefixListObservations(observations, "tree/d05/").size() == 8);
		CHECK(CountShrinkWarnings(con) == 0);
		return;
	}
	REQUIRE_FALSE(result->HasError());
	REQUIRE(result->Collection().GetValue(0, 0).GetValue<idx_t>() == TREE_DIRECTORIES * TREE_FILES_PER_DIRECTORY);

	REQUIRE(CountListObservations(observations, 503) == 8);
	REQUIRE(CountListObservations(observations, 200) == 2 + TREE_DIRECTORIES);
	auto throttled_lists = GetPrefixListObservations(observations, "tree/d05/");
	REQUIRE(throttled_lists.size() == 9);
	REQUIRE(throttled_lists.back().status == 200);
	// The re-issued request runs alone.
	REQUIRE(throttled_lists.back().in_flight_lists == 1);
	REQUIRE(CountShrinkWarnings(con) >= 1);
}

static void RunParallelGlobListsFailedPrefixAgainTest(const string &client_implementation) {
	auto config = MakeTreeListConfig();
	config.failures.internal_error_list_prefix = "tree/d05/";
	config.failures.internal_error_prefix_lists = 1;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	ConfigureParallelGlobTest(db, con, server, client_implementation, 1);
	// a 500 must not be retried by the client
	S3TestHelper::RequireQueryOk(con, "SET http_retries=0");

	con.BeginTransaction();
	auto files = FileSystem::GetFileSystem(*con.context).GlobFileList("s3://refresh-bucket/tree/*/*.bin");
	REQUIRE_THROWS_WITH(files->GetAllFiles(), Catch::Matchers::Contains("500"));
	// the same glob read again requests the prefix again
	REQUIRE(files->GetAllFiles().size() == TREE_DIRECTORIES * TREE_FILES_PER_DIRECTORY);
	con.Rollback();

	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	auto failed_lists = GetPrefixListObservations(observations, "tree/d05/");
	REQUIRE(failed_lists.size() == 2);
	REQUIRE(failed_lists.front().status == 500);
	REQUIRE(failed_lists.back().status == 200);
	// only the failed prefix is listed again
	REQUIRE(CountListObservations(observations, 500) == 1);
	REQUIRE(CountListObservations(observations, 200) == 2 + TREE_DIRECTORIES);
}

static void RunParallelGlobExhaustedThrottlingTest(const string &client_implementation) {
	auto config = MakeTreeListConfig();
	config.failures.transient_503_list_prefix = "tree/d";
	config.failures.transient_503_prefix_lists = 100000;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	ConfigureParallelGlobTest(db, con, server, client_implementation, 1);

	auto result = con.Query("SELECT count(*) FROM glob('s3://refresh-bucket/tree/*/*.bin')");
	REQUIRE(result);
	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(result->HasError());
	REQUIRE(result->GetErrorType() == ExceptionType::HTTP);
	const auto &message = result->GetError();
	INFO(message);
	REQUIRE(StringUtil::Contains(message, "503"));
	REQUIRE(StringUtil::Contains(message, "SlowDown"));
	const auto host = "http://" + server.Endpoint();
	REQUIRE(
	    StringUtil::Contains(message, "retry quota for '" + host + "' exhausted: requests to this host keep failing"));
	REQUIRE(message.find("retry quota") == message.rfind("retry quota"));

	// Sixteen parallel requests and one sequential re-issue, cut short by the host's retry quota.
	REQUIRE(CountListObservations(observations, 200) == 2);
	auto quota_retries = HTTPRetryQuota::INITIAL_CAPACITY / HTTPRetryQuota::RETRY_COST;
	REQUIRE(CountListObservations(observations, 503) == idx_t(16 + 1 + quota_retries));
	REQUIRE(CountShrinkWarnings(con) >= 1);
}

TEST_CASE("S3 parallel glob lists prefixes concurrently", "[httpfs][s3][retry]") {
	for (const auto &client : {"httplib", "curl"}) {
		DYNAMIC_SECTION(client) {
			RunParallelGlobConcurrencyTest(client);
		}
	}
}

TEST_CASE("S3 glob validates and resets s3_list_concurrency", "[httpfs][s3][retry]") {
	DuckDB db(nullptr);
	Connection con(db);
	S3TestHelper::LoadExtension(db);

	for (const auto &value : {"0", "NULL"}) {
		CAPTURE(value);
		auto invalid = con.Query(string("SET s3_list_concurrency=") + value);
		REQUIRE(invalid->HasError());
		REQUIRE(StringUtil::Contains(invalid->GetError(), "s3_list_concurrency must be at least 1"));
	}
	REQUIRE(con.Query("SET s3_list_concurrency=-1")->HasError());
	S3TestHelper::RequireQueryOk(con, "SET s3_list_concurrency=1");
	S3TestHelper::RequireQueryOk(con, "RESET s3_list_concurrency");
	auto result = con.Query("SELECT value::UBIGINT FROM duckdb_settings() WHERE name = 's3_list_concurrency'");
	INFO((result->HasError() ? result->GetError() : string()));
	REQUIRE_FALSE(result->HasError());
	REQUIRE(result->Collection().GetValue(0, 0).GetValue<idx_t>() == 256);
}

TEST_CASE("S3 parallel glob respects s3_list_concurrency", "[httpfs][s3][retry]") {
	for (const auto &client : {"httplib", "curl"}) {
		DYNAMIC_SECTION(client) {
			SECTION("serial listing") {
				RunParallelGlobConcurrencyTest(client, 1);
			}
			SECTION("setting limits parallel listing") {
				RunParallelGlobConcurrencyTest(client, 4);
			}
			SECTION("scheduler limits parallel listing") {
				RunParallelGlobConcurrencyTest(client, 16, 1);
			}
			SECTION("no async threads") {
				RunParallelGlobConcurrencyTest(client, 16, 0);
			}
		}
	}
}

TEST_CASE("S3 parallel glob adapts list concurrency to throttling", "[httpfs][s3][retry]") {
	for (const auto &client : {"httplib", "curl"}) {
		DYNAMIC_SECTION(client) {
			RunParallelGlobAdaptsToThrottlingTest(client);
		}
	}
}

TEST_CASE("S3 parallel glob re-issues a throttled prefix listing before failing", "[httpfs][s3][retry]") {
	for (const auto &client : {"httplib", "curl"}) {
		DYNAMIC_SECTION(client) {
			RunParallelGlobReissuesThrottledPrefixTest(client);
		}
	}
	SECTION("curl serial listings do not reissue") {
		RunParallelGlobReissuesThrottledPrefixTest("curl", 1);
	}
}

TEST_CASE("S3 parallel glob does not reissue thrown throttling errors", "[httpfs][s3][retry]") {
	class ThrowingListHTTPUtil : public HTTPFSCurlUtil {
	public:
		explicit ThrowingListHTTPUtil(DatabaseInstance &db) : HTTPFSCurlUtil(false, &db) {
		}

		unique_ptr<HTTPResponse> SendRequest(BaseRequest &request, unique_ptr<HTTPClient> &client) override {
			if (StringUtil::Contains(request.url, "d05") && prefix_attempts.fetch_add(1) == 0) {
				HTTPResponse response(HTTPStatusCode::ServiceUnavailable_503);
				throw HTTPException(response, "injected listing failure");
			}
			return HTTPFSCurlUtil::SendRequest(request, client);
		}

		std::atomic<idx_t> prefix_attempts {0};
	};

	MockS3Server server(MakeTreeListConfig());
	DuckDB db(nullptr);
	Connection con(db);
	ConfigureParallelGlobTest(db, con, server, "curl", 1);
	auto provider = make_shared_ptr<ThrowingListHTTPUtil>(*db.instance);
	db.instance->config.SetHTTPUtil(provider);

	con.BeginTransaction();
	auto files = FileSystem::GetFileSystem(*con.context).GlobFileList("s3://refresh-bucket/tree/*/*.bin");
	REQUIRE_THROWS_WITH(files->GetAllFiles(), Catch::Contains("injected listing failure"));
	CHECK(provider->prefix_attempts.load() == 1);
	CHECK(GetPrefixListObservations(server.Observations(), "tree/d05/").empty());

	// A later expansion can retry the failed prefix.
	REQUIRE(files->GetAllFiles().size() == TREE_DIRECTORIES * TREE_FILES_PER_DIRECTORY);
	CHECK(provider->prefix_attempts.load() == 2);
	con.Rollback();
	CHECK(CountShrinkWarnings(con) == 0);
}

TEST_CASE("S3 parallel glob reports request-error text without extra listing retries", "[httpfs][s3][retry]") {
	class FailingListHTTPUtil : public HTTPFSCurlUtil {
	public:
		explicit FailingListHTTPUtil(DatabaseInstance &db) : HTTPFSCurlUtil(false, &db) {
		}

		unique_ptr<HTTPResponse> SendRequest(BaseRequest &request, unique_ptr<HTTPClient> &client) override {
			if (StringUtil::Contains(request.url, "d05")) {
				// Each injected attempt goes through core's transport retries.
				prefix_attempts++;
				auto response = make_uniq<HTTPResponse>(HTTPStatusCode::ServiceUnavailable_503);
				response->request_error = {HTTPRequestErrorType::UNKNOWN, request_error};
				return response;
			}
			return HTTPFSCurlUtil::SendRequest(request, client);
		}

		string request_error;
		std::atomic<idx_t> prefix_attempts {0};
	};

	const Exception original({{"status_code", "503"}, {"header_x-request-id", "listing-42"}}, ExceptionType::HTTP,
	                         "injected listing failure");
	MockS3Server server(MakeTreeListConfig());
	DuckDB db(nullptr);
	Connection con(db);
	ConfigureParallelGlobTest(db, con, server, "curl", 1);
	auto provider = make_shared_ptr<FailingListHTTPUtil>(*db.instance);
	provider->request_error = original.what();
	db.instance->config.SetHTTPUtil(provider);

	con.BeginTransaction();
	auto files = FileSystem::GetFileSystem(*con.context).GlobFileList("s3://refresh-bucket/tree/*/*.bin");
	auto list = [&]() {
		try {
			files->GetAllFiles();
		} catch (const std::exception &ex) {
			CHECK(ErrorData(ex).ExtraInfo().empty());
			throw;
		}
	};
	const auto expected_message =
	    "UNKNOWN: " + provider->request_error + " (retry limit reached) error for HTTP GET to '";
	REQUIRE_THROWS_MATCHES(list(), std::exception,
	                       ExceptionMatches(ExceptionType::IO, Catch::StartsWith(expected_message)));
	// One initial send and two core retries, with no additional listing-level reissue.
	CHECK(provider->prefix_attempts.load() == 3);
	con.Rollback();
	CHECK(CountShrinkWarnings(con) == 0);
}

TEST_CASE("S3 parallel glob lists a failed prefix again when it is read again", "[httpfs][s3][retry]") {
	for (const auto &client : {"httplib", "curl"}) {
		DYNAMIC_SECTION(client) {
			RunParallelGlobListsFailedPrefixAgainTest(client);
		}
	}
}

TEST_CASE("S3 parallel glob fails in bounded time when listing stays throttled", "[httpfs][s3][retry]") {
	for (const auto &client : {"httplib", "curl"}) {
		DYNAMIC_SECTION(client) {
			RunParallelGlobExhaustedThrottlingTest(client);
		}
	}
}

//===--------------------------------------------------------------------===//
// A listing page that cannot be converted
//===--------------------------------------------------------------------===//

//! The files of one file list, expanded a second time after its first expansion failed on a page that cannot be
//! converted, as a caller does that catches the error and reads the list again
static vector<string> ExpandAgainAfterUnconvertiblePage(Connection &con, const string &glob) {
	S3TestHelper::RequireQueryOk(con, "BEGIN");
	auto &fs = FileSystem::GetFileSystem(*con.context);
	auto list = fs.GlobFileList(glob, FileGlobOptions::ALLOW_EMPTY);
	REQUIRE_THROWS_WITH(list->GetAllFiles(), Catch::Contains("Malformed S3 list response"));
	vector<string> paths;
	for (auto &file : list->GetAllFiles()) {
		paths.push_back(file.path);
	}
	S3TestHelper::RequireQueryOk(con, "COMMIT");
	return paths;
}

//! Every file of the generated tree, in listing order
static vector<string> TreeFiles(idx_t directories, idx_t files_per_directory) {
	vector<string> paths;
	for (idx_t directory = 0; directory < directories; directory++) {
		for (idx_t file = 0; file < files_per_directory; file++) {
			paths.push_back(StringUtil::Format("s3://refresh-bucket/tree/d%02llu/f%03llu.bin",
			                                   static_cast<unsigned long long>(directory),
			                                   static_cast<unsigned long long>(file)));
		}
	}
	return paths;
}

static idx_t CountListRequestsWithToken(MockS3Server &server, const string &continuation_token) {
	idx_t count = 0;
	for (auto &observation : GetListObservations(server.Observations())) {
		if (observation.target.find("continuation-token=" + continuation_token) != string::npos) {
			count++;
		}
	}
	return count;
}

static MockS3ServerConfig MakeUnconvertibleTreeConfig(idx_t directories, idx_t files_per_directory, idx_t page_size) {
	MockS3ServerConfig config;
	config.list.tree_prefix = "tree/";
	config.list.tree_directories = directories;
	config.list.tree_files_per_directory = files_per_directory;
	config.list.tree_page_size = page_size;
	config.list.tree_unconvertible_later_pages = 1;
	return config;
}

TEST_CASE("S3 glob requests a listing page that it failed to convert again", "[httpfs][s3][retry]") {
	SECTION("a page of a flat listing before its last: not skipped") {
		MockS3Server server(MakeUnconvertibleTreeConfig(1, 10, 4));
		DuckDB db(nullptr);
		Connection con(db);
		ConfigureListRetryTest(db, con, server, "httplib", 0);
		// a first page of one directory, listed flat
		S3TestHelper::RequireQueryOk(con, "SET async_threads=4");
		REQUIRE(ExpandAgainAfterUnconvertiblePage(con, "s3://refresh-bucket/tree/**") == TreeFiles(1, 10));
		REQUIRE(CountListRequestsWithToken(server, "offset-4") == 2);
	}
	SECTION("the last page of a flat listing: the listing does not start over") {
		MockS3Server server(MakeUnconvertibleTreeConfig(1, 6, 4));
		DuckDB db(nullptr);
		Connection con(db);
		ConfigureListRetryTest(db, con, server, "httplib", 0);
		S3TestHelper::RequireQueryOk(con, "SET async_threads=4");
		REQUIRE(ExpandAgainAfterUnconvertiblePage(con, "s3://refresh-bucket/tree/**") == TreeFiles(1, 6));
		REQUIRE(CountListRequestsWithToken(server, "offset-4") == 2);
	}
	SECTION("a page of a directory listed as a prefix of its own: not skipped") {
		// the first page's 1,000 keys are all in one directory, so each directory is listed as a prefix of its own
		MockS3Server server(MakeUnconvertibleTreeConfig(2, 1500, 1000));
		DuckDB db(nullptr);
		Connection con(db);
		ConfigureListRetryTest(db, con, server, "httplib", 0);
		REQUIRE(ExpandAgainAfterUnconvertiblePage(con, "s3://refresh-bucket/tree/**") == TreeFiles(2, 1500));
		// d00/'s second page twice, d01/'s once
		REQUIRE(CountListRequestsWithToken(server, "offset-1000") == 3);
	}
}

} // namespace duckdb
