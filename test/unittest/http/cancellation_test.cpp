#include "catch.hpp"
#include "test_exception_matcher.hpp"

#include "http/http_test_helper.hpp"
#include "http/httpfs_client.hpp"
#include "duckdb/common/limits.hpp"
#include "duckdb/main/client_context.hpp"

#include <chrono>
#include <future>

namespace duckdb {

TEST_CASE("HTTP POST deadlines retain the interrupt error on both transports", "[httpfs][cancellation]") {
	for (const bool use_curl : {false, true}) {
		for (const bool try_request : {false, true}) {
			INFO("curl=" << use_curl << ", try_request=" << try_request);
			MockS3ServerConfig config;
			config.upload.block_initialization = true;
			MockS3Server server(std::move(config));
			unique_ptr<HTTPFSUtil> http = use_curl ? make_uniq<HTTPFSCurlUtil>() : make_uniq<HTTPFSUtil>();
			HTTPFSParams params(*http);
			params.timeout = 30;
			auto client = http->InitializeClient(params, "http://" + server.Endpoint());
			auto result = std::async(std::launch::async, [&]() {
				PostRequestInfo request(server.HTTPPath() + "?uploads", HTTPHeaders(), params, nullptr, 0);
				request.deadline = NumericCast<idx_t>(TimePoint::GetTickMs()) + 500;
				request.try_request = try_request;
				return http->Request(request, client);
			});
			const auto started = server.WaitForMultipartInitialization();
			const auto completed = result.wait_for(std::chrono::seconds(3));
			server.ReleaseMultipartInitialization();
			CHECK_THROWS_MATCHES(result.get(), std::exception,
			                     ExceptionMatches(ExceptionType::INTERRUPT, Catch::Matchers::Contains("")));
			CHECK(started);
			CHECK(completed == std::future_status::ready);
		}
	}
}

TEST_CASE("Curl cancels stalled transfers without retaining the caller", "[httpfs][cancellation]") {
	bool before_headers = true;
	bool deadline = false;
	bool independent = false;
	SECTION("interruption before response headers") {
	}
	SECTION("interruption during response body") {
		before_headers = false;
	}
	SECTION("deadline before response headers") {
		deadline = true;
	}
	SECTION("request deadline without a caller") {
		deadline = true;
		independent = true;
	}
	MockS3ServerConfig config;
	config.upload.block_initialization = before_headers;
	config.full_get.block_until_released = !before_headers;
	MockS3Server server(std::move(config));
	DuckDB db(nullptr);
	Connection con(db);
	HTTPFSCurlUtil http;
	HTTPFSParams params(http);
	params.retries = 3;
	params.retry_wait_ms = 0;
	params.timeout = 30;
	auto client = http.InitializeClient(params, "http://" + server.Endpoint());
	auto original_client = client.get();
	auto result = std::async(std::launch::async, [&]() {
		if (deadline) {
			con.context->query_deadline = NumericCast<idx_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
			                                                     std::chrono::steady_clock::now().time_since_epoch())
			                                                     .count() +
			                                                 1000);
		}
		if (before_headers) {
			PostRequestInfo request(server.HTTPPath() + "?uploads", HTTPHeaders(), params, nullptr, 0);
			request.interrupt_context = independent ? nullptr : con.context.get();
			if (independent) {
				request.deadline = con.context->query_deadline;
			}
			return http.Request(request, client);
		}
		GetRequestInfo request(server.HTTPPath(), HTTPHeaders(), params, nullptr, nullptr);
		request.interrupt_context = con.context.get();
		return http.Request(request, client);
	});
	auto started = before_headers ? server.WaitForMultipartInitialization() : server.WaitForFullGet();
	if (!deadline) {
		con.Interrupt();
	}
	auto completed = result.wait_for(std::chrono::seconds(3));
	// Always unblock the server and join the client before assertions can unwind the fixture.
	server.ReleaseMultipartInitialization();
	server.ReleaseFullGet();
	CHECK_THROWS_MATCHES(result.get(), std::exception,
	                     ExceptionMatches(ExceptionType::INTERRUPT, Catch::Matchers::Contains("")));
	CHECK(started);
	CHECK(completed == std::future_status::ready);
	CHECK(client.get() == original_client);

	// Keep the first caller interrupted/expired. The same client must still serve an unrelated request.
	GetRequestInfo followup(server.HTTPPath(), HTTPHeaders(), params, nullptr, nullptr);
	auto response = http.Request(followup, client);
	REQUIRE(response);
	CHECK(response->Success());
	CHECK(response->body == server.ObjectData());
	CHECK(client.get() == original_client);
	CHECK(server.WaitForObservations(2));
	CHECK(server.Observations().size() == 2);
}

TEST_CASE("An independent deadline does not extend the HTTP transport timeout", "[httpfs][cancellation]") {
	for (const auto use_curl : {false, true}) {
		for (const auto before_headers : {false, true}) {
			INFO("curl=" << use_curl << ", before_headers=" << before_headers);
			MockS3ServerConfig config;
			config.upload.block_initialization = before_headers;
			config.full_get.block_until_released = !before_headers;
			MockS3Server server(std::move(config));
			unique_ptr<HTTPFSUtil> http = use_curl ? make_uniq<HTTPFSCurlUtil>() : make_uniq<HTTPFSUtil>();
			HTTPFSParams params(*http);
			params.timeout = 1;
			auto client = http->InitializeClient(params, "http://" + server.Endpoint());
			auto result = std::async(std::launch::async, [&]() {
				const auto deadline = NumericCast<idx_t>(TimePoint::GetTickMs()) + 60000;
				if (before_headers) {
					PostRequestInfo request(server.HTTPPath() + "?uploads", HTTPHeaders(), params, nullptr, 0);
					request.deadline = deadline;
					return client->Post(request);
				}
				GetRequestInfo request(server.HTTPPath(), HTTPHeaders(), params, nullptr, nullptr);
				request.deadline = deadline;
				return client->Get(request);
			});
			const auto started = before_headers ? server.WaitForMultipartInitialization() : server.WaitForFullGet();
			const auto completed = result.wait_for(std::chrono::seconds(3));
			server.ReleaseMultipartInitialization();
			server.ReleaseFullGet();
			auto response = result.get();
			CHECK(started);
			CHECK(completed == std::future_status::ready);
			REQUIRE(response);
			CHECK(response->HasRequestError());
		}
	}
}

TEST_CASE("A distant independent deadline remains valid for httplib", "[httpfs][cancellation]") {
	MockS3Server server {MockS3ServerConfig()};
	HTTPFSUtil http;
	HTTPFSParams params(http);
	params.timeout = 1;
	auto client = http.InitializeClient(params, "http://" + server.Endpoint());
	GetRequestInfo request(server.HTTPPath(), HTTPHeaders(), params, nullptr, nullptr);
	request.deadline = NumericLimits<idx_t>::Maximum() - 1;
	auto response = client->Get(request);
	REQUIRE(response);
	CHECK_FALSE(response->HasRequestError());
	CHECK(response->body == server.ObjectData());
}

} // namespace duckdb
