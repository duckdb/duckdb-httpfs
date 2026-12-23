#include "catch.hpp"

#include "http/http_test_helper.hpp"
#include "http/httpfs_client.hpp"

#include "duckdb/common/string_util.hpp"

#define CPPHTTPLIB_OPENSSL_SUPPORT
#include "httplib.hpp"

#include <thread>

namespace duckdb {

namespace {

struct PatchServer {
	PatchServer() {
		server.Patch("/resource",
		             [&](const duckdb_httplib_openssl::Request &request, duckdb_httplib_openssl::Response &response) {
			             method = request.method;
			             body = request.body;
			             content_type = request.get_header_value("Content-Type");
			             test_header = request.get_header_value("X-Test-Header");
			             response.set_content("patched", "text/plain");
		             });
		port = server.bind_to_any_port("127.0.0.1");
		REQUIRE(port > 0);
		listener = std::thread([&]() { server.listen_after_bind(); });
		server.wait_until_ready();
	}
	~PatchServer() {
		server.stop();
		listener.join();
	}

	duckdb_httplib_openssl::Server server;
	std::thread listener;
	int port = 0;
	string method;
	string body;
	string content_type;
	string test_header;
};

//! Answers 503 to the first request of each verb and 200 afterwards, counting the attempts.
struct FlakyServer {
	FlakyServer() {
		auto handler = [&](const duckdb_httplib_openssl::Request &request, duckdb_httplib_openssl::Response &response) {
			auto &hits = request.method == "PATCH" ? patch_hits : put_hits;
			if (++hits == 1) {
				response.status = 503;
				response.set_content("throttled", "text/plain");
				return;
			}
			response.set_content("accepted", "text/plain");
		};
		server.Patch("/resource", handler);
		server.Put("/resource", handler);
		port = server.bind_to_any_port("127.0.0.1");
		REQUIRE(port > 0);
		listener = std::thread([&]() { server.listen_after_bind(); });
		server.wait_until_ready();
	}
	~FlakyServer() {
		server.stop();
		listener.join();
	}

	duckdb_httplib_openssl::Server server;
	std::thread listener;
	int port = 0;
	idx_t patch_hits = 0;
	idx_t put_hits = 0;
};

} // namespace

TEST_CASE("HTTP clients send PATCH with body and content type", "[httpfs][patch]") {
	for (const auto &client : {"curl", "httplib"}) {
		INFO(client);
		PatchServer server;
		DuckDB db(nullptr);
		Connection con(db);
		HTTPTestHelper::Configure(db, con, 0, client);

		auto &http_util = HTTPUtil::Get(*db.instance);
		const auto url = StringUtil::Format("http://127.0.0.1:%d/resource", server.port);
		HTTPTestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
		auto params = http_util.InitializeParameters(*con.context, url);
		HTTPTestHelper::RequireQueryOk(con, "ROLLBACK");

		const string request_body = "{\"op\": \"replace\", \"path\": \"/a\", \"value\": 42}";
		const string content_type = "application/json-patch+json";
		HTTPHeaders headers;
		headers.Insert("X-Test-Header", "patch-test");
		PatchRequestInfo request(url, headers, *params, const_data_ptr_cast(request_body.data()), request_body.size(),
		                         content_type);
		auto response = http_util.Request(request);
		REQUIRE(response);
		REQUIRE(response->Success());
		REQUIRE(response->status == HTTPStatusCode::OK_200);
		REQUIRE(response->body == "patched");
		REQUIRE(server.method == "PATCH");
		REQUIRE(server.body == request_body);
		REQUIRE(server.content_type == content_type);
		REQUIRE(server.test_header == "patch-test");
	}
}

TEST_CASE("A retryable status is not retried for PATCH but is for PUT", "[httpfs][patch]") {
	for (const auto &client : {"curl", "httplib"}) {
		INFO(client);
		FlakyServer server;
		DuckDB db(nullptr);
		Connection con(db);
		HTTPTestHelper::Configure(db, con, 2, client);
		HTTPTestHelper::RequireQueryOk(con, "SET http_retry_throttled_wait_ms=1");

		auto &http_util = HTTPUtil::Get(*db.instance);
		const auto url = StringUtil::Format("http://127.0.0.1:%d/resource", server.port);
		HTTPTestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
		auto params = http_util.InitializeParameters(*con.context, url);
		HTTPTestHelper::RequireQueryOk(con, "ROLLBACK");

		const string request_body = "body";
		HTTPHeaders patch_headers;
		PatchRequestInfo patch_request(url, patch_headers, *params, const_data_ptr_cast(request_body.data()),
		                               request_body.size(), "text/plain");
		patch_request.try_request = true;
		auto patch_response = http_util.Request(patch_request);
		REQUIRE(patch_response);
		// PATCH is not idempotent: the 503 surfaces after a single attempt.
		REQUIRE(!patch_response->Success());
		REQUIRE(patch_response->status == HTTPStatusCode::ServiceUnavailable_503);
		REQUIRE(server.patch_hits == 1);

		HTTPHeaders put_headers;
		PutRequestInfo put_request(url, put_headers, *params, const_data_ptr_cast(request_body.data()),
		                           request_body.size(), "text/plain");
		auto put_response = http_util.Request(put_request);
		REQUIRE(put_response);
		// The same budget does retry the idempotent PUT past its first 503.
		REQUIRE(put_response->Success());
		REQUIRE(server.put_hits == 2);
	}
}

TEST_CASE("PATCH requests are recorded in the HTTP log", "[httpfs][patch]") {
	for (const auto &client : {"curl", "httplib"}) {
		INFO(client);
		PatchServer server;
		DuckDB db(nullptr);
		Connection con(db);
		HTTPTestHelper::Configure(db, con, 0, client);
		HTTPTestHelper::RequireQueryOk(con, "CALL enable_logging('HTTP')");

		auto &http_util = HTTPUtil::Get(*db.instance);
		const auto url = StringUtil::Format("http://127.0.0.1:%d/resource", server.port);
		HTTPTestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
		auto params = http_util.InitializeParameters(*con.context, url);
		HTTPTestHelper::RequireQueryOk(con, "ROLLBACK");

		const string request_body = "{\"op\": \"test\"}";
		HTTPHeaders headers;
		PatchRequestInfo request(url, headers, *params, const_data_ptr_cast(request_body.data()), request_body.size(),
		                         "application/json-patch+json");
		auto response = http_util.Request(request);
		REQUIRE(response);
		REQUIRE(response->Success());

		auto result = con.Query("SELECT request.type, request.request_body_length "
		                        "FROM duckdb_logs_parsed('HTTP') WHERE request.type = 'PATCH'");
		REQUIRE(!result->HasError());
		auto &collection = result->Collection();
		REQUIRE(collection.Count() == 1);
		REQUIRE(collection.GetValue(0, 0).ToString() == "PATCH");
		REQUIRE(collection.GetValue(1, 0).GetValue<int64_t>() == NumericCast<int64_t>(request_body.size()));
	}
}

} // namespace duckdb
