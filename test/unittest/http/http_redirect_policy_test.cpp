#include "catch.hpp"

#include "http/http_test_helper.hpp"
#include "http/httpfs_client.hpp"
#include "http/httpfs_curl_client.hpp"

#include "duckdb/common/string_util.hpp"

#define CPPHTTPLIB_OPENSSL_SUPPORT
#include "httplib.hpp"

#include <thread>

namespace duckdb {

namespace {

struct CapturedRequest {
	bool hit = false;
	string method;
	string body;
	bool has_content_length = false;
	string content_type;
	string content_md5;
	string checksum;
	string test_header;
	string authorization;
	string proxy_authorization;
	string cookie;
};

//! Serves /redirect/<i>, answering with redirect_statuses[i] towards the next hop (the last hop
//! points at /target, prefixed with final_target_base so the chain can leave this origin), and
//! captures the request that finally arrives at /target.
struct RedirectServer {
	explicit RedirectServer(vector<int> redirect_statuses_p, string final_target_base_p = string())
	    : redirect_statuses(std::move(redirect_statuses_p)), final_target_base(std::move(final_target_base_p)) {
		auto redirect_handler = [&](const duckdb_httplib_openssl::Request &request,
		                            duckdb_httplib_openssl::Response &response) {
			redirect_hits++;
			const auto hop = NumericCast<idx_t>(std::stoi(request.matches.groups.at(1).text));
			REQUIRE(hop < redirect_statuses.size());
			const auto next = hop + 1 < redirect_statuses.size()
			                      ? StringUtil::Format("/redirect/%llu", static_cast<unsigned long long>(hop + 1))
			                      : final_target_base + "/target";
			response.set_redirect(next, redirect_statuses[hop]);
		};
		server.Put(R"(/redirect/(\d+))", redirect_handler);
		server.Patch(R"(/redirect/(\d+))", redirect_handler);

		auto capture = [&](const duckdb_httplib_openssl::Request &request, duckdb_httplib_openssl::Response &response) {
			target.hit = true;
			target.method = request.method;
			target.body = request.body;
			target.has_content_length = request.has_header("Content-Length");
			target.content_type = request.get_header_value("Content-Type");
			target.content_md5 = request.get_header_value("Content-MD5");
			target.checksum = request.get_header_value("x-amz-checksum-crc32");
			target.test_header = request.get_header_value("X-Test-Header");
			target.authorization = request.get_header_value("Authorization");
			target.proxy_authorization = request.get_header_value("Proxy-Authorization");
			target.cookie = request.get_header_value("Cookie");
			response.set_content("arrived", "text/plain");
		};
		server.Put("/target", capture);
		server.Patch("/target", capture);
		server.Get("/target", capture);

		port = server.bind_to_any_port("127.0.0.1");
		REQUIRE(port > 0);
		listener = std::thread([&]() { server.listen_after_bind(); });
		server.wait_until_ready();
	}
	~RedirectServer() {
		server.stop();
		listener.join();
	}

	duckdb_httplib_openssl::Server server;
	std::thread listener;
	vector<int> redirect_statuses;
	string final_target_base;
	int port = 0;
	idx_t redirect_hits = 0;
	CapturedRequest target;
};

struct ClientMode {
	const char *implementation;
	bool force_explicit_redirects;
	const char *description;
};

//! curl-explicit is the loop used when libcurl predates CURLFOLLOW_OBEYCODE (8.13).
static constexpr ClientMode CLIENT_MODES[] = {
    {"curl", false, "curl-native"}, {"curl", true, "curl-explicit"}, {"httplib", false, "httplib"}};

//! Restores the curl testing hook even when an assertion fails.
struct ExplicitRedirectOverride {
	explicit ExplicitRedirectOverride(bool force) {
		SetCurlForceExplicitBodyRedirectsForTesting(force);
	}
	~ExplicitRedirectOverride() {
		SetCurlForceExplicitBodyRedirectsForTesting(false);
	}
};

static constexpr const char *REQUEST_BODY = "{\"op\": \"replace\", \"path\": \"/a\", \"value\": 42}";
static constexpr const char *CONTENT_TYPE = "application/json-patch+json";
static constexpr const char *AUTHORIZATION_VALUE = "AWS4-HMAC-SHA256 Credential=minio/eu-west-1/s3/aws4_request";
static constexpr const char *PROXY_AUTHORIZATION_VALUE = "Basic cHJveHktc2VjcmV0";
static constexpr const char *COOKIE_VALUE = "session=top-secret";
static constexpr const char *BEARER_TOKEN = "bearer-top-secret";

static bool IsCurlNative(const ClientMode &mode) {
	return string(mode.implementation) == "curl" && !mode.force_explicit_redirects;
}

static HTTPHeaders CredentialHeaders() {
	HTTPHeaders headers;
	headers.Insert("Authorization", AUTHORIZATION_VALUE);
	headers.Insert("Proxy-Authorization", PROXY_AUTHORIZATION_VALUE);
	headers.Insert("Cookie", COOKIE_VALUE);
	return headers;
}

static unique_ptr<HTTPResponse> SendThroughRedirect(const ClientMode &mode, const RedirectServer &server,
                                                    bool use_patch, const HTTPHeaders *extra_headers = nullptr,
                                                    const string &bearer_token = string()) {
	ExplicitRedirectOverride override_explicit(mode.force_explicit_redirects);
	DuckDB db(nullptr);
	Connection con(db);
	HTTPTestHelper::Configure(db, con, 0, mode.implementation);

	auto &http_util = HTTPUtil::Get(*db.instance);
	const auto url = StringUtil::Format("http://127.0.0.1:%d/redirect/0", server.port);
	HTTPTestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	auto params = http_util.InitializeParameters(*con.context, url);
	HTTPTestHelper::RequireQueryOk(con, "ROLLBACK");
	if (!bearer_token.empty()) {
		params->Cast<HTTPFSParams>().bearer_token = bearer_token;
	}

	HTTPHeaders headers;
	headers.Insert("X-Test-Header", "survives-redirects");
	headers.Insert("Content-MD5", "md5-of-the-body");
	headers.Insert("x-amz-checksum-crc32", "crc-of-the-body");
	if (extra_headers) {
		for (auto &entry : *extra_headers) {
			headers.Insert(entry.first, entry.second);
		}
	}

	const string body = REQUEST_BODY;
	if (use_patch) {
		PatchRequestInfo request(url, headers, *params, const_data_ptr_cast(body.data()), body.size(), CONTENT_TYPE);
		return http_util.Request(request);
	}
	PutRequestInfo request(url, headers, *params, const_data_ptr_cast(body.data()), body.size(), CONTENT_TYPE);
	return http_util.Request(request);
}

} // namespace

TEST_CASE("PUT and PATCH preserve method and body on 301, 302, 307 and 308 redirects", "[httpfs][redirect]") {
	for (const auto &mode : CLIENT_MODES) {
		for (const int status : {301, 302, 307, 308}) {
			for (const bool use_patch : {false, true}) {
				INFO(StringUtil::Format("%s %d %s", mode.description, status, use_patch ? "PATCH" : "PUT"));
				RedirectServer server({status});
				auto response = SendThroughRedirect(mode, server, use_patch);
				REQUIRE(response);
				REQUIRE(response->Success());
				REQUIRE(response->status == HTTPStatusCode::OK_200);
				REQUIRE(response->body == "arrived");
				REQUIRE(server.redirect_hits == 1);
				REQUIRE(server.target.hit);
				REQUIRE(server.target.method == (use_patch ? "PATCH" : "PUT"));
				REQUIRE(server.target.body == REQUEST_BODY);
				REQUIRE(server.target.content_type == CONTENT_TYPE);
				REQUIRE(server.target.content_md5 == "md5-of-the-body");
				REQUIRE(server.target.checksum == "crc-of-the-body");
				REQUIRE(server.target.test_header == "survives-redirects");
			}
		}
	}
}

TEST_CASE("A 303 redirect turns PUT and PATCH into a bodyless GET", "[httpfs][redirect]") {
	for (const auto &mode : CLIENT_MODES) {
		for (const bool use_patch : {false, true}) {
			INFO(StringUtil::Format("%s %s", mode.description, use_patch ? "PATCH" : "PUT"));
			RedirectServer server({303});
			auto response = SendThroughRedirect(mode, server, use_patch);
			REQUIRE(response);
			REQUIRE(response->Success());
			REQUIRE(response->status == HTTPStatusCode::OK_200);
			REQUIRE(response->body == "arrived");
			REQUIRE(server.redirect_hits == 1);
			REQUIRE(server.target.hit);
			REQUIRE(server.target.method == "GET");
			REQUIRE(server.target.body.empty());
			REQUIRE(!server.target.has_content_length);
			// The three modes send different header sets with the 303's follow-up GET; IsBodyHeader
			// in httpfs_curl_client.cpp defines the policy, and these assertions pin each mode.
			if (IsCurlNative(mode)) {
				// native curl replays the caller's header list verbatim: no per-hop editing
				REQUIRE(server.target.content_type == CONTENT_TYPE);
				REQUIRE(server.target.content_md5 == "md5-of-the-body");
				REQUIRE(server.target.checksum == "crc-of-the-body");
				REQUIRE(server.target.test_header == "survives-redirects");
			} else if (string(mode.implementation) == "httplib") {
				// the vendored cpp-httplib clears ALL request headers on a 303
				REQUIRE(server.target.content_type.empty());
				REQUIRE(server.target.content_md5.empty());
				REQUIRE(server.target.checksum.empty());
				REQUIRE(server.target.test_header.empty());
			} else {
				// the explicit loop strips exactly the body-describing headers
				REQUIRE(server.target.content_type.empty());
				REQUIRE(server.target.content_md5.empty());
				REQUIRE(server.target.checksum.empty());
				REQUIRE(server.target.test_header == "survives-redirects");
			}
		}
	}
}

TEST_CASE("A cross-origin redirect drops credential headers from replayed PUT and PATCH requests",
          "[httpfs][redirect]") {
	for (const auto &mode : CLIENT_MODES) {
		for (const int status : {301, 307}) {
			for (const bool use_patch : {false, true}) {
				INFO(StringUtil::Format("%s %d %s", mode.description, status, use_patch ? "PATCH" : "PUT"));
				// a second server instance: same host, another port, hence another origin
				RedirectServer other_origin({});
				RedirectServer server({status}, StringUtil::Format("http://127.0.0.1:%d", other_origin.port));
				const auto credentials = CredentialHeaders();
				auto response = SendThroughRedirect(mode, server, use_patch, &credentials);
				REQUIRE(response);
				REQUIRE(response->Success());
				REQUIRE(server.redirect_hits == 1);
				REQUIRE(!server.target.hit);
				REQUIRE(other_origin.target.hit);
				REQUIRE(other_origin.target.method == (use_patch ? "PATCH" : "PUT"));
				REQUIRE(other_origin.target.body == REQUEST_BODY);
				// only the credentials are dropped: the request still describes itself
				REQUIRE(other_origin.target.content_type == CONTENT_TYPE);
				REQUIRE(other_origin.target.content_md5 == "md5-of-the-body");
				REQUIRE(other_origin.target.test_header == "survives-redirects");
				REQUIRE(other_origin.target.authorization.empty());
				REQUIRE(other_origin.target.cookie.empty());
				if (!IsCurlNative(mode)) {
					// native curl only withholds Authorization and Cookie from other origins
					REQUIRE(other_origin.target.proxy_authorization.empty());
				}
			}
		}
	}
}

TEST_CASE("A same-origin redirect keeps credential headers on replayed PUT and PATCH requests", "[httpfs][redirect]") {
	for (const auto &mode : CLIENT_MODES) {
		for (const bool use_patch : {false, true}) {
			INFO(StringUtil::Format("%s %s", mode.description, use_patch ? "PATCH" : "PUT"));
			RedirectServer server({307});
			const auto credentials = CredentialHeaders();
			auto response = SendThroughRedirect(mode, server, use_patch, &credentials);
			REQUIRE(response);
			REQUIRE(response->Success());
			REQUIRE(server.target.hit);
			REQUIRE(server.target.method == (use_patch ? "PATCH" : "PUT"));
			REQUIRE(server.target.authorization == AUTHORIZATION_VALUE);
			REQUIRE(server.target.proxy_authorization == PROXY_AUTHORIZATION_VALUE);
			REQUIRE(server.target.cookie == COOKIE_VALUE);
		}
	}
}

TEST_CASE("A redirect only carries the bearer token to the same origin", "[httpfs][redirect]") {
	for (const auto &mode : CLIENT_MODES) {
		INFO(mode.description);
		{
			RedirectServer other_origin({});
			RedirectServer server({307}, StringUtil::Format("http://127.0.0.1:%d", other_origin.port));
			auto response = SendThroughRedirect(mode, server, false, nullptr, BEARER_TOKEN);
			REQUIRE(response);
			REQUIRE(response->Success());
			REQUIRE(other_origin.target.hit);
			REQUIRE(other_origin.target.authorization.empty());
		}
		{
			RedirectServer server({307});
			auto response = SendThroughRedirect(mode, server, false, nullptr, BEARER_TOKEN);
			REQUIRE(response);
			REQUIRE(response->Success());
			REQUIRE(server.target.hit);
			REQUIRE(server.target.authorization == string("Bearer ") + BEARER_TOKEN);
		}
	}
}

TEST_CASE("A redirect chain keeps the body until a 303 switches to GET", "[httpfs][redirect]") {
	for (const auto &mode : CLIENT_MODES) {
		for (const bool use_patch : {false, true}) {
			INFO(StringUtil::Format("%s %s", mode.description, use_patch ? "PATCH" : "PUT"));
			RedirectServer server({302, 303});
			auto response = SendThroughRedirect(mode, server, use_patch);
			REQUIRE(response);
			REQUIRE(response->Success());
			REQUIRE(response->body == "arrived");
			REQUIRE(server.redirect_hits == 2);
			REQUIRE(server.target.hit);
			REQUIRE(server.target.method == "GET");
			REQUIRE(server.target.body.empty());
			REQUIRE(!server.target.has_content_length);
		}
	}
}

} // namespace duckdb
