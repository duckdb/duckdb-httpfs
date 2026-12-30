#include "catch.hpp"
#include "duckdb.hpp"
#include "duckdb/common/file_system.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/main/client_context_file_opener.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/http/http_transport_manager.hpp"
#include "duckdb/main/http/http_util.hpp"
#include "s3/mock_s3_server.hpp"
#include "s3/s3_auth.hpp"
#include "s3/s3_url.hpp"
#include "s3/s3_test_helper.hpp"

using namespace duckdb;

namespace {

struct SignHttpUrlsFixture {
	SignHttpUrlsFixture() : SignHttpUrlsFixture(MakeConfig()) {
	}

	explicit SignHttpUrlsFixture(MockS3ServerConfig config) : server(std::move(config)), db(nullptr), con(db) {
		S3TestHelper::LoadExtension(db);
		S3TestHelper::RequireQueryOk(con, "SET httpfs_connection_caching=false");
		S3TestHelper::RequireQueryOk(con, "SET enable_global_s3_configuration=false");
	}

	static MockS3ServerConfig MakeConfig() {
		MockS3ServerConfig config;
		config.auth.stale_key_id = "NEVER_STALE";
		return config;
	}

	string HttpObjectUrl() const {
		return "http://" + server.Endpoint() + "/" + S3TestHelper::BUCKET + "/" + S3TestHelper::OBJECT_KEY;
	}

	void CreateSecret(const string &name, const string &scope) {
		S3TestHelper::RequireQueryOk(con, StringUtil::Format(R"(
CREATE SECRET %s (
	TYPE S3,
	SCOPE '%s',
	KEY_ID '%s',
	SECRET '%s',
	REGION 'us-east-1',
	ENDPOINT '%s',
	USE_SSL false,
	URL_STYLE 'path'
))",
		                                                     name, scope, S3TestHelper::FRESH_KEY_ID,
		                                                     S3TestHelper::FRESH_SECRET, server.Endpoint()));
	}

	string ReadFirstByte(const string &url) {
		auto &fs = FileSystem::GetFileSystem(*con.context);
		auto handle = fs.OpenFile(url, FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO);
		char result;
		handle->Read(QueryContext(*con.context), &result, 1, 0);
		return string(1, result);
	}

	MockS3Server server;
	DuckDB db;
	Connection con;
};

} // namespace

TEST_CASE("An http url inside an s3 secret's http scope is signed as an S3 request", "[httpfs][s3][sign_http_urls]") {
	SignHttpUrlsFixture f;
	f.CreateSecret("signer", "http://" + f.server.Endpoint() + "/");

	S3TestHelper::RequireQueryOk(f.con, "BEGIN TRANSACTION");
	REQUIRE(f.ReadFirstByte(f.HttpObjectUrl()) == f.server.ObjectData().substr(0, 1));
	S3TestHelper::RequireQueryOk(f.con, "COMMIT");

	auto observations = f.server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(!observations.empty());
	bool saw_head = false;
	bool saw_range_get = false;
	for (auto &observation : observations) {
		// the host is the one in the url, the path is bucket and key, and the request is signed with the secret's key
		REQUIRE(MockS3HeaderValues(observation, "Host") == vector<string> {f.server.Endpoint()});
		REQUIRE(StringUtil::StartsWith(observation.path, string("/") + S3TestHelper::BUCKET));
		REQUIRE(StringUtil::Contains(observation.authorization, "Credential=" + string(S3TestHelper::FRESH_KEY_ID)));
		REQUIRE(StringUtil::Contains(observation.authorization, "SignedHeaders="));
		REQUIRE(!MockS3HeaderValues(observation, "x-amz-date").empty());
		saw_head |= observation.method == "HEAD";
		saw_range_get |= observation.method == "GET" && !observation.range.empty();
	}
	REQUIRE(saw_head);
	REQUIRE(saw_range_get);
}

TEST_CASE("A default-scoped s3 secret never touches http urls", "[httpfs][s3][sign_http_urls]") {
	SignHttpUrlsFixture f;
	// no SCOPE: the default s3://-style scopes apply, so the http url stays a plain unsigned request
	S3TestHelper::RequireQueryOk(f.con, StringUtil::Format(R"(
CREATE SECRET default_scoped (
	TYPE S3,
	KEY_ID '%s',
	SECRET '%s',
	REGION 'us-east-1',
	ENDPOINT '%s',
	USE_SSL false,
	URL_STYLE 'path'
))",
	                                                       S3TestHelper::FRESH_KEY_ID, S3TestHelper::FRESH_SECRET,
	                                                       f.server.Endpoint()));
	S3TestHelper::RequireQueryOk(f.con, "BEGIN TRANSACTION");
	REQUIRE(f.ReadFirstByte(f.HttpObjectUrl()) == f.server.ObjectData().substr(0, 1));
	S3TestHelper::RequireQueryOk(f.con, "COMMIT");
	auto observations = f.server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(!observations.empty());
	for (auto &observation : observations) {
		REQUIRE(observation.authorization.empty());
	}
}

TEST_CASE("A secret scoped to another http prefix does not sign", "[httpfs][s3][sign_http_urls]") {
	SignHttpUrlsFixture f;
	f.CreateSecret("other_host", "http://other.example/");
	f.CreateSecret("other_bucket", "http://" + f.server.Endpoint() + "/another-bucket/");

	S3TestHelper::RequireQueryOk(f.con, "BEGIN TRANSACTION");
	REQUIRE(f.ReadFirstByte(f.HttpObjectUrl()) == f.server.ObjectData().substr(0, 1));
	S3TestHelper::RequireQueryOk(f.con, "COMMIT");
	auto observations = f.server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(!observations.empty());
	for (auto &observation : observations) {
		REQUIRE(observation.authorization.empty());
	}
}

TEST_CASE("A raw transport-manager session to a scoped http url is signed", "[httpfs][s3][sign_http_urls]") {
	// core's extension installer fetches http:// paths and repositories over
	// GetHTTPTransportManager().CreateSession(context, url); https:// installs go through the file system,
	// whose reads the same hook signs. Both make INSTALL from a private repository work
	SignHttpUrlsFixture f;
	f.CreateSecret("signer", "http://" + f.server.Endpoint() + "/");

	f.con.BeginTransaction();
	{
		auto &transport_manager = f.db.instance->config.GetHTTPTransportManager();
		auto session = transport_manager.CreateSession(*f.con.context, f.HttpObjectUrl());
		GetRequestInfo get_request(f.HttpObjectUrl(), HTTPHeaders(), session.Parameters(), nullptr, nullptr);
		auto response = session.Request(get_request);
		REQUIRE(response);
		REQUIRE(response->Success());
		REQUIRE(response->body == f.server.ObjectData());
	}
	f.con.Rollback();

	auto observations = f.server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(observations.size() == 1);
	REQUIRE(observations[0].method == "GET");
	REQUIRE(StringUtil::Contains(observations[0].authorization, "Credential=" + string(S3TestHelper::FRESH_KEY_ID)));
	REQUIRE(!MockS3HeaderValues(observations[0], "x-amz-date").empty());
}

TEST_CASE("Every attempt of a retried request is signed", "[httpfs][s3][sign_http_urls]") {
	auto config = SignHttpUrlsFixture::MakeConfig();
	config.failures.transient_get_failures = 1;
	config.failures.failure_is_request_timeout = true;
	SignHttpUrlsFixture f(std::move(config));
	f.CreateSecret("signer", "http://" + f.server.Endpoint() + "/");

	S3TestHelper::RequireQueryOk(f.con, "BEGIN TRANSACTION");
	REQUIRE(f.ReadFirstByte(f.HttpObjectUrl()) == f.server.ObjectData().substr(0, 1));
	S3TestHelper::RequireQueryOk(f.con, "COMMIT");

	auto observations = f.server.Observations();
	INFO(MockS3DescribeObservations(observations));
	idx_t get_attempts = 0;
	for (auto &observation : observations) {
		if (observation.method != "GET") {
			continue;
		}
		get_attempts++;
		REQUIRE(StringUtil::Contains(observation.authorization, "Credential=" + string(S3TestHelper::FRESH_KEY_ID)));
		REQUIRE(!MockS3HeaderValues(observation, "x-amz-date").empty());
	}
	REQUIRE(get_attempts >= 2);
}

TEST_CASE("A bearer-only GCS secret scoped to an http url sends its bearer token", "[httpfs][s3][sign_http_urls]") {
	SignHttpUrlsFixture f;
	S3TestHelper::RequireQueryOk(f.con, StringUtil::Format(R"(
CREATE SECRET gcs_bearer (
	TYPE GCS,
	SCOPE 'http://%s/',
	BEARER_TOKEN 'gcs-bearer-token',
	USER_PROJECT 'bearer-billing',
	ENDPOINT '%s',
	USE_SSL false,
	URL_STYLE 'path'
))",
	                                                       f.server.Endpoint(), f.server.Endpoint()));
	f.con.BeginTransaction();
	{
		ClientContextFileOpener opener(*f.con.context);
		FileOpenerInfo info;
		info.file.path = f.HttpObjectUrl();
		auto params = S3AuthResolver::Resolve(&opener, info);
		REQUIRE(params.GetProvider().GetType() == S3ProviderType::GCS);
	}
	REQUIRE(f.ReadFirstByte(f.HttpObjectUrl()) == f.server.ObjectData().substr(0, 1));
	f.con.Rollback();
	auto observations = f.server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(!observations.empty());
	for (auto &observation : observations) {
		REQUIRE(observation.authorization == "Bearer gcs-bearer-token");
		REQUIRE(MockS3HeaderValues(observation, "x-goog-user-project") == vector<string> {"bearer-billing"});
	}
}

TEST_CASE("An https amazonaws url resolves its region from its host", "[httpfs][s3][sign_http_urls]") {
	SignHttpUrlsFixture f;
	// the secret names no ENDPOINT and a different REGION; the AWS host is fully determined and wins
	S3TestHelper::RequireQueryOk(f.con, R"(
CREATE SECRET aws_regional (
	TYPE S3,
	SCOPE 'https://my-bucket.s3.eu-west-1.amazonaws.com/',
	KEY_ID 'AWS_KEY',
	SECRET 'AWS_SECRET',
	REGION 'us-east-1'
))");
	auto url = string("https://my-bucket.s3.eu-west-1.amazonaws.com/some/key.parquet");
	f.con.BeginTransaction();
	ClientContextFileOpener opener(*f.con.context);
	FileOpenerInfo info;
	info.file.path = url;
	auto params = S3AuthResolver::Resolve(&opener, info);
	f.con.Rollback();
	REQUIRE(params.GetCredentials().region == "eu-west-1");
	REQUIRE(params.GetURLParams().endpoint_mode == S3EndpointMode::AUTOMATIC);
	REQUIRE(params.GetURLParams().endpoint.GetHost() == "s3.eu-west-1.amazonaws.com");
	auto parsed = S3Url::Parse(url, params);
	REQUIRE(parsed.GetHost() == "my-bucket.s3.eu-west-1.amazonaws.com");
	REQUIRE(parsed.GetEncodedPath() == "/some/key.parquet");
	REQUIRE(f.server.Observations().empty());
}

TEST_CASE("A path-style amazonaws url reads its region off the host", "[httpfs][s3][sign_http_urls]") {
	SignHttpUrlsFixture f;
	S3TestHelper::RequireQueryOk(f.con, R"(
CREATE SECRET aws_path (
	TYPE S3,
	SCOPE 'https://s3.eu-central-1.amazonaws.com/',
	KEY_ID 'AWS_KEY',
	SECRET 'AWS_SECRET'
))");
	auto url = string("https://s3.eu-central-1.amazonaws.com/my-bucket/dir/file.csv");
	f.con.BeginTransaction();
	ClientContextFileOpener opener(*f.con.context);
	FileOpenerInfo info;
	info.file.path = url;
	auto params = S3AuthResolver::Resolve(&opener, info);
	f.con.Rollback();
	REQUIRE(params.GetCredentials().region == "eu-central-1");
	auto parsed = S3Url::Parse(url, params);
	REQUIRE(parsed.GetHost() == "s3.eu-central-1.amazonaws.com");
	REQUIRE(parsed.GetEncodedPath() == "/my-bucket/dir/file.csv");
}

TEST_CASE("The legacy global amazonaws endpoint takes the region from the secret", "[httpfs][s3][sign_http_urls]") {
	SignHttpUrlsFixture f;
	S3TestHelper::RequireQueryOk(f.con, R"(
CREATE SECRET aws_legacy (
	TYPE S3,
	SCOPE 'https://s3.amazonaws.com/',
	KEY_ID 'AWS_KEY',
	SECRET 'AWS_SECRET',
	REGION 'ap-southeast-2'
))");
	auto url = string("https://s3.amazonaws.com/my-bucket/key.csv");
	f.con.BeginTransaction();
	ClientContextFileOpener opener(*f.con.context);
	FileOpenerInfo info;
	info.file.path = url;
	auto params = S3AuthResolver::Resolve(&opener, info);
	f.con.Rollback();
	REQUIRE(params.GetCredentials().region == "ap-southeast-2");
	auto parsed = S3Url::Parse(url, params);
	REQUIRE(parsed.GetHost() == "s3.amazonaws.com");
	REQUIRE(parsed.GetEncodedPath() == "/my-bucket/key.csv");
}

TEST_CASE("A non-AWS host that is not the secret's endpoint is not refused", "[httpfs][s3][sign_http_urls]") {
	SignHttpUrlsFixture f;
	// the user named the host in the scope, so it is signed like any other
	S3TestHelper::RequireQueryOk(f.con, R"(
CREATE SECRET own_host (
	TYPE S3,
	SCOPE 'https://storage.example.org/',
	KEY_ID 'OWN_KEY',
	SECRET 'OWN_SECRET',
	REGION 'auto'
))");
	auto url = string("https://storage.example.org/my-bucket/a/b.parquet");
	f.con.BeginTransaction();
	ClientContextFileOpener opener(*f.con.context);
	FileOpenerInfo info;
	info.file.path = url;
	auto params = S3AuthResolver::Resolve(&opener, info);
	f.con.Rollback();
	// the url's own host becomes the endpoint
	REQUIRE(params.GetURLParams().endpoint.GetHost() == "storage.example.org");
	auto parsed = S3Url::Parse(url, params);
	REQUIRE(parsed.GetHost() == "storage.example.org");
	REQUIRE(parsed.GetEncodedPath() == "/my-bucket/a/b.parquet");
}

TEST_CASE("A virtual-hosted bucket below the secret's endpoint signs the url's own path",
          "[httpfs][s3][sign_http_urls]") {
	SignHttpUrlsFixture f;
	S3TestHelper::RequireQueryOk(f.con, R"(
CREATE SECRET vhost_endpoint (
	TYPE S3,
	SCOPE 'https://my-bucket.storage.example.org/',
	KEY_ID 'OWN_KEY',
	SECRET 'OWN_SECRET',
	REGION 'auto',
	ENDPOINT 'storage.example.org'
))");
	auto url = string("https://my-bucket.storage.example.org/a/b.parquet");
	f.con.BeginTransaction();
	ClientContextFileOpener opener(*f.con.context);
	FileOpenerInfo info;
	info.file.path = url;
	auto params = S3AuthResolver::Resolve(&opener, info);
	f.con.Rollback();
	auto parsed = S3Url::Parse(url, params);
	// the signed path is the url's own path, whatever the host names
	REQUIRE(parsed.GetEncodedPath() == "/a/b.parquet");
	REQUIRE(parsed.GetHost() == "my-bucket.storage.example.org");
}

TEST_CASE("A scope entry signs only urls on its own host", "[httpfs][s3][sign_http_urls]") {
	// a broad entry ('' or 'https:') makes core match the secret for every url; the http entry must then
	// match the url's whole host, or a lookalike host ('https://my-host.com.other.example/...' below the
	// entry 'https://my-host.com') would receive a signed request
	SignHttpUrlsFixture f;
	auto endpoint = f.server.Endpoint();
	// the entry is a strict prefix of the server's host:port, so a prefix check alone accepts it
	auto truncated = endpoint.substr(0, endpoint.size() - 1);
	S3TestHelper::RequireQueryOk(f.con, StringUtil::Format(R"(
CREATE SECRET lookalike (
	TYPE S3,
	SCOPE ['', 'http://%s'],
	KEY_ID '%s',
	SECRET '%s',
	REGION 'us-east-1',
	ENDPOINT '%s',
	USE_SSL false,
	URL_STYLE 'path'
))",
	                                                       truncated, S3TestHelper::FRESH_KEY_ID,
	                                                       S3TestHelper::FRESH_SECRET, endpoint));
	S3TestHelper::RequireQueryOk(f.con, "BEGIN TRANSACTION");
	REQUIRE(f.ReadFirstByte(f.HttpObjectUrl()) == f.server.ObjectData().substr(0, 1));
	S3TestHelper::RequireQueryOk(f.con, "COMMIT");
	auto observations = f.server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(!observations.empty());
	for (auto &observation : observations) {
		REQUIRE(observation.authorization.empty());
	}
}

TEST_CASE("A presigned url below a signing scope is sent unchanged", "[httpfs][s3][sign_http_urls]") {
	// the query already carries the url's one authentication mechanism; an Authorization header would
	// add a second one, which S3 refuses
	SignHttpUrlsFixture f;
	f.CreateSecret("signer", "http://" + f.server.Endpoint() + "/");
	auto url = f.HttpObjectUrl() + "?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Expires=60&X-Amz-Signature=0";
	S3TestHelper::RequireQueryOk(f.con, "BEGIN TRANSACTION");
	REQUIRE(f.ReadFirstByte(url) == f.server.ObjectData().substr(0, 1));
	S3TestHelper::RequireQueryOk(f.con, "COMMIT");
	auto observations = f.server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(!observations.empty());
	for (auto &observation : observations) {
		REQUIRE(observation.authorization.empty());
	}
}

TEST_CASE("A signing secret wins over an http secret's bearer token on the same url", "[httpfs][s3][sign_http_urls]") {
	// the signature owns the Authorization header: the http secret's bearer token must not ride along
	// as a second one
	SignHttpUrlsFixture f;
	S3TestHelper::RequireQueryOk(
	    f.con, StringUtil::Format("CREATE SECRET http_bearer (TYPE HTTP, BEARER_TOKEN 'http-bearer-token', "
	                              "SCOPE 'http://%s')",
	                              f.server.Endpoint()));
	f.CreateSecret("signer", "http://" + f.server.Endpoint() + "/");
	S3TestHelper::RequireQueryOk(f.con, "BEGIN TRANSACTION");
	REQUIRE(f.ReadFirstByte(f.HttpObjectUrl()) == f.server.ObjectData().substr(0, 1));
	S3TestHelper::RequireQueryOk(f.con, "COMMIT");
	auto observations = f.server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(!observations.empty());
	for (auto &observation : observations) {
		REQUIRE(MockS3HeaderValues(observation, "Authorization").size() == 1);
		REQUIRE(StringUtil::StartsWith(observation.authorization, "AWS4-HMAC-SHA256"));
	}
}

TEST_CASE("A gcs secret's USER_PROJECT reaches signed http urls", "[httpfs][s3][sign_http_urls]") {
	// requester-pays buckets need x-goog-user-project on every request, over gcs:// and http(s) alike
	SignHttpUrlsFixture f;
	S3TestHelper::RequireQueryOk(f.con, StringUtil::Format(R"(
CREATE SECRET gcs_hmac (
	TYPE GCS,
	SCOPE 'http://%s/',
	KEY_ID '%s',
	SECRET '%s',
	USER_PROJECT 'billing-project',
	ENDPOINT '%s',
	USE_SSL false,
	URL_STYLE 'path'
))",
	                                                       f.server.Endpoint(), S3TestHelper::FRESH_KEY_ID,
	                                                       S3TestHelper::FRESH_SECRET, f.server.Endpoint()));
	S3TestHelper::RequireQueryOk(f.con, "BEGIN TRANSACTION");
	REQUIRE(f.ReadFirstByte(f.HttpObjectUrl()) == f.server.ObjectData().substr(0, 1));
	S3TestHelper::RequireQueryOk(f.con, "COMMIT");
	auto observations = f.server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(!observations.empty());
	for (auto &observation : observations) {
		REQUIRE(MockS3HeaderValues(observation, "x-goog-user-project") == vector<string> {"billing-project"});
		REQUIRE(StringUtil::Contains(observation.authorization, "AWS4-HMAC-SHA256"));
	}
}

TEST_CASE("Deprecated s3 url parameters do not apply to signed http urls", "[httpfs][s3][sign_http_urls]") {
	// an http(s) url's query belongs to the server; reading it as S3 configuration refused ordinary
	// parameters and let s3_access_key_id replace the secret's key
	SignHttpUrlsFixture f;
	f.CreateSecret("signer", "http://" + f.server.Endpoint() + "/");
	S3TestHelper::RequireQueryOk(f.con, "SET s3_enable_deprecated_url_parameters=true");
	S3TestHelper::RequireQueryOk(f.con, "BEGIN TRANSACTION");
	REQUIRE(f.ReadFirstByte(f.HttpObjectUrl() + "?response-content-type=text%2Fcsv") ==
	        f.server.ObjectData().substr(0, 1));
	REQUIRE(f.ReadFirstByte(f.HttpObjectUrl() + "?s3_access_key_id=EVIL_KEY&s3_secret_access_key=EVIL_SECRET") ==
	        f.server.ObjectData().substr(0, 1));
	S3TestHelper::RequireQueryOk(f.con, "COMMIT");
	auto observations = f.server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(!observations.empty());
	for (auto &observation : observations) {
		REQUIRE(observation.key_id == S3TestHelper::FRESH_KEY_ID);
	}
}

TEST_CASE("A virtual-hosted gcs url reaches a top-level object without an ENDPOINT", "[httpfs][s3][sign_http_urls]") {
	// signing needs only the url's host, encoded path and query; a bucket/key split mistook the
	// filename of a virtual-hosted bucket's top-level object for the bucket
	SignHttpUrlsFixture f;
	S3TestHelper::RequireQueryOk(f.con, R"(
CREATE SECRET gcs_vhost (
	TYPE GCS,
	KEY_ID 'id',
	SECRET 'secret',
	SCOPE 'https://my-bucket.storage.googleapis.com'
))");
	f.con.BeginTransaction();
	ClientContextFileOpener opener(*f.con.context);
	FileOpenerInfo info;
	info.file.path = "https://my-bucket.storage.googleapis.com/data.csv";
	auto params = S3AuthResolver::Resolve(&opener, info);
	f.con.Rollback();
	auto parsed = S3Url::Parse(info.file.path, params);
	REQUIRE(parsed.GetHost() == "my-bucket.storage.googleapis.com");
	REQUIRE(parsed.GetEncodedPath() == "/data.csv");
	REQUIRE(parsed.GetQueryString().empty());

	// a bucket listing's path is the root, which needs no key either
	auto listing = S3Url::Parse("https://my-bucket.storage.googleapis.com/?list-type=2", params);
	REQUIRE(listing.GetHost() == "my-bucket.storage.googleapis.com");
	REQUIRE(listing.GetEncodedPath() == "/");
	REQUIRE(listing.GetQueryString() == "list-type=2");
}

TEST_CASE("An http url below a signing scope refuses the customer encryption key", "[httpfs][s3][sign_http_urls]") {
	// the ENDPOINT resolves to https and would pass an endpoint-only check, while the request itself
	// goes to the url's plain http host, which would carry the key unencrypted
	SignHttpUrlsFixture f;
	S3TestHelper::RequireQueryOk(f.con, StringUtil::Format(R"(
CREATE SECRET sse_signer (
	TYPE S3,
	SCOPE 'http://%s/',
	KEY_ID '%s',
	SECRET '%s',
	REGION 'us-east-1',
	ENDPOINT 'https://%s',
	URL_STYLE 'path',
	SSE_C_KEY 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='
))",
	                                                       f.server.Endpoint(), S3TestHelper::FRESH_KEY_ID,
	                                                       S3TestHelper::FRESH_SECRET, f.server.Endpoint()));
	f.con.BeginTransaction();
	string error;
	try {
		f.ReadFirstByte(f.HttpObjectUrl());
	} catch (std::exception &ex) {
		error = ex.what();
	}
	f.con.Rollback();
	auto observations = f.server.Observations();
	INFO(MockS3DescribeObservations(observations));
	for (auto &observation : observations) {
		REQUIRE_FALSE(observation.has_sse_customer_key);
	}
	INFO(error);
	REQUIRE(StringUtil::Contains(error, "SSE_C_KEY"));
	REQUIRE(observations.empty());
}

TEST_CASE("A signed http read does not follow a redirect", "[httpfs][s3][sign_http_urls]") {
	// a followed redirect would carry the session token (and a customer encryption key) to a host the
	// secret's scope never covered, and a same-host redirect would carry the old path's signature
	MockS3Server other_server(SignHttpUrlsFixture::MakeConfig());
	auto config = SignHttpUrlsFixture::MakeConfig();
	config.metadata.redirect_head = true;
	config.metadata.redirect_location =
	    "http://" + other_server.Endpoint() + "/" + S3TestHelper::BUCKET + "/" + S3TestHelper::OBJECT_KEY;
	SignHttpUrlsFixture f(std::move(config));
	S3TestHelper::RequireQueryOk(f.con, StringUtil::Format(R"(
CREATE SECRET signer (
	TYPE S3,
	SCOPE 'http://%s/',
	KEY_ID '%s',
	SECRET '%s',
	SESSION_TOKEN 'session-token-for-this-host-only',
	REGION 'us-east-1',
	ENDPOINT '%s',
	USE_SSL false,
	URL_STYLE 'path'
))",
	                                                       f.server.Endpoint(), S3TestHelper::FRESH_KEY_ID,
	                                                       S3TestHelper::FRESH_SECRET, f.server.Endpoint()));
	for (const auto client : {"curl", "httplib"}) {
		S3TestHelper::RequireQueryOk(f.con, StringUtil::Format("SET httpfs_client_implementation='%s'", client));
		S3TestHelper::RequireQueryOk(f.con, "BEGIN TRANSACTION");
		REQUIRE(f.ReadFirstByte(f.HttpObjectUrl()) == f.server.ObjectData().substr(0, 1));
		S3TestHelper::RequireQueryOk(f.con, "COMMIT");
	}
	auto redirected = other_server.Observations();
	INFO(MockS3DescribeObservations(redirected));
	for (auto &observation : redirected) {
		REQUIRE(MockS3HeaderValues(observation, "x-amz-security-token").empty());
		REQUIRE(observation.authorization.empty());
	}
	REQUIRE(redirected.empty());
	auto observations = f.server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(!observations.empty());
	for (auto &observation : observations) {
		REQUIRE(StringUtil::Contains(observation.authorization, "Credential=" + string(S3TestHelper::FRESH_KEY_ID)));
	}
}

TEST_CASE("The signed canonical path is the request path re-encoded the S3 way", "[httpfs][s3][sign_http_urls]") {
	SignHttpUrlsFixture f;
	S3TestHelper::RequireQueryOk(f.con, R"(
CREATE SECRET encoder (
	TYPE S3,
	SCOPE 'https://s3.eu-west-1.amazonaws.com/',
	KEY_ID 'AWS_KEY',
	SECRET 'AWS_SECRET'
))");
	f.con.BeginTransaction();
	ClientContextFileOpener opener(*f.con.context);
	FileOpenerInfo info;
	info.file.path = "https://s3.eu-west-1.amazonaws.com/b/with space/a%2Bb.csv";
	auto params = S3AuthResolver::Resolve(&opener, info);
	f.con.Rollback();
	auto parsed = S3Url::Parse(info.file.path, params);
	// '+' in a path is a literal plus, not an encoded space, and spaces encode as %20
	REQUIRE(parsed.GetEncodedPath() == "/b/with%20space/a%2Bb.csv");
}
