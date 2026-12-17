#include "catch.hpp"
#include "duckdb.hpp"
#include "duckdb/common/file_system.hpp"
#include "duckdb/common/multi_file/multi_file_list.hpp"
#include "duckdb/common/open_file_info.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/main/client_context_file_opener.hpp"
#include "mock_s3_server.hpp"
#include "s3/s3_auth.hpp"
#include "s3/s3_url.hpp"
#include "s3_test_helper.hpp"

using namespace duckdb;

namespace {

struct SignHttpUrlsFixture {
	SignHttpUrlsFixture() : server(MakeConfig()), db(nullptr), con(db) {
		S3TestHelper::LoadExtension(db);
		S3TestHelper::RequireQueryOk(con, "SET httpfs_connection_caching=false");
		S3TestHelper::RequireQueryOk(con, "SET enable_global_s3_configuration=false");
	}

	static MockS3ServerConfig MakeConfig() {
		MockS3ServerConfig config;
		config.auth.stale_key_id = "NEVER_STALE";
		config.list.paginate = true;
		return config;
	}

	string HttpObjectUrl() const {
		return "http://" + server.Endpoint() + "/" + S3TestHelper::BUCKET + "/" + S3TestHelper::OBJECT_KEY;
	}

	void CreateSecret(const string &name, const string &extra_options) {
		S3TestHelper::RequireQueryOk(con,
		                             StringUtil::Format(R"(
CREATE SECRET %s (
	TYPE S3,
	SCOPE 'http://%s/',
	KEY_ID '%s',
	SECRET '%s',
	REGION 'us-east-1',
	ENDPOINT '%s',
	USE_SSL false,
	URL_STYLE 'path'%s
))",
		                                                name, server.Endpoint(), S3TestHelper::FRESH_KEY_ID,
		                                                S3TestHelper::FRESH_SECRET, server.Endpoint(), extra_options));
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

TEST_CASE("An http url inside an S3 secret's scope is plain http unless the secret opted in", "[s3][sign_http_urls]") {
	SignHttpUrlsFixture f;
	// the scope covers the url, but without SIGN 'always' the secret does not apply to it: the request is the HTTP
	// file system's, and carries no signature
	f.CreateSecret("plain", "");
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

TEST_CASE("An http url inside an opted-in S3 secret's scope is signed as an S3 request", "[s3][sign_http_urls]") {
	SignHttpUrlsFixture f;
	f.CreateSecret("signed", ",\n\tSIGN 'always'");

	S3TestHelper::RequireQueryOk(f.con, "BEGIN TRANSACTION");
	REQUIRE(f.ReadFirstByte(f.HttpObjectUrl()) == f.server.ObjectData().substr(0, 1));
	// a glob lists the bucket through the same signed path
	auto &fs = FileSystem::GetFileSystem(*f.con.context);
	auto glob = fs.Glob("http://" + f.server.Endpoint() + "/" + S3TestHelper::BUCKET + "/*.bin",
	                    FileGlobOptions::ALLOW_EMPTY, nullptr);
	REQUIRE(glob->GetAllFiles().size() == 2);
	S3TestHelper::RequireQueryOk(f.con, "COMMIT");

	auto observations = f.server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(!observations.empty());
	bool saw_get = false;
	bool saw_list = false;
	for (auto &observation : observations) {
		// the host is the one in the url, the path is bucket and key, and the request is signed with the secret's key
		REQUIRE(MockS3HeaderValues(observation, "Host") == vector<string> {f.server.Endpoint()});
		REQUIRE(StringUtil::StartsWith(observation.path, string("/") + S3TestHelper::BUCKET));
		REQUIRE(StringUtil::Contains(observation.authorization, "Credential=" + string(S3TestHelper::FRESH_KEY_ID)));
		REQUIRE(StringUtil::Contains(observation.authorization, "SignedHeaders="));
		saw_get |= observation.method == "GET" && !StringUtil::Contains(observation.target, "list-type=2");
		saw_list |= observation.method == "GET" && StringUtil::Contains(observation.target, "list-type=2");
	}
	REQUIRE(saw_get);
	REQUIRE(saw_list);
}

TEST_CASE("An opted-in secret only signs urls on its endpoint or a bucket below it", "[s3][sign_http_urls]") {
	SignHttpUrlsFixture f;
	// a scope wide enough to cover another host: the url is routed to S3, which refuses to sign for a host it cannot
	// read a bucket off
	S3TestHelper::RequireQueryOk(f.con, StringUtil::Format(R"(
CREATE SECRET wide (
	TYPE S3,
	SCOPE 'http://',
	KEY_ID '%s',
	SECRET '%s',
	REGION 'us-east-1',
	ENDPOINT '%s',
	USE_SSL false,
	URL_STYLE 'path',
	SIGN 'always'
))",
	                                                       S3TestHelper::FRESH_KEY_ID, S3TestHelper::FRESH_SECRET,
	                                                       f.server.Endpoint()));
	S3TestHelper::RequireQueryOk(f.con, "BEGIN TRANSACTION");
	string error;
	try {
		f.ReadFirstByte("http://other.example/bucket/key");
	} catch (std::exception &ex) {
		error = ex.what();
	}
	S3TestHelper::RequireQueryOk(f.con, "ROLLBACK");
	INFO(error);
	REQUIRE(StringUtil::Contains(error, "neither the endpoint of the secret that covers it"));
	REQUIRE(f.server.Observations().empty());
}

TEST_CASE("Overlapping scopes follow the auth reader's precedence: the url's secret says 'auto', so plain http",
          "[s3][sign_http_urls]") {
	SignHttpUrlsFixture f;
	// the s3 secret is the one the auth reader selects for the url (first type with a match); it says 'auto'
	f.CreateSecret("s3_auto", "");
	// an r2 secret with SIGN 'always' also covers the url, but a lower-precedence type must not claim it
	S3TestHelper::RequireQueryOk(f.con, R"(
CREATE SECRET r2_always (
	TYPE R2,
	SCOPE 'http://',
	ACCOUNT_ID 'overlap-account',
	KEY_ID 'R2_KEY',
	SECRET 'R2_SECRET',
	SIGN 'always'
))");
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

TEST_CASE("Overlapping scopes follow the auth reader's precedence: the url's secret says 'always', so it signs",
          "[s3][sign_http_urls]") {
	SignHttpUrlsFixture f;
	f.CreateSecret("s3_always", ",\n\tSIGN 'always'");
	// the r2 secret's 'auto' must not downgrade the s3 secret that owns the url
	S3TestHelper::RequireQueryOk(f.con, R"(
CREATE SECRET r2_auto (
	TYPE R2,
	SCOPE 'http://',
	ACCOUNT_ID 'overlap-account',
	KEY_ID 'R2_KEY',
	SECRET 'R2_SECRET'
))");
	S3TestHelper::RequireQueryOk(f.con, "BEGIN TRANSACTION");
	REQUIRE(f.ReadFirstByte(f.HttpObjectUrl()) == f.server.ObjectData().substr(0, 1));
	S3TestHelper::RequireQueryOk(f.con, "COMMIT");
	auto observations = f.server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(!observations.empty());
	for (auto &observation : observations) {
		REQUIRE(StringUtil::Contains(observation.authorization, "Credential=" + string(S3TestHelper::FRESH_KEY_ID)));
	}
}

TEST_CASE("A bearer-only GCS secret with SIGN 'always' sends its bearer token on an http url", "[s3][sign_http_urls]") {
	SignHttpUrlsFixture f;
	S3TestHelper::RequireQueryOk(f.con, StringUtil::Format(R"(
CREATE SECRET gcs_bearer (
	TYPE GCS,
	SCOPE 'http://%s/',
	BEARER_TOKEN 'gcs-bearer-token',
	ENDPOINT '%s',
	USE_SSL false,
	URL_STYLE 'path',
	SIGN 'always'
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
	}
}

TEST_CASE("An https amazonaws url signed by an endpoint-less S3 secret resolves the regional endpoint",
          "[s3][sign_http_urls]") {
	SignHttpUrlsFixture f;
	S3TestHelper::RequireQueryOk(f.con, R"(
CREATE SECRET aws_regional (
	TYPE S3,
	SCOPE 'https://my-bucket.s3.eu-west-1.amazonaws.com/',
	KEY_ID 'AWS_KEY',
	SECRET 'AWS_SECRET',
	REGION 'eu-west-1',
	SIGN 'always'
))");
	auto url = string("https://my-bucket.s3.eu-west-1.amazonaws.com/some/key.parquet");
	f.con.BeginTransaction();
	ClientContextFileOpener opener(*f.con.context);
	FileOpenerInfo info;
	info.file.path = url;
	auto params = S3AuthResolver::Resolve(&opener, info);
	f.con.Rollback();
	REQUIRE(params.GetURLParams().endpoint_mode == S3EndpointMode::AUTOMATIC);
	REQUIRE(params.GetURLParams().endpoint.GetHost() == "s3.eu-west-1.amazonaws.com");
	auto parsed = S3Url::Parse(url, params);
	REQUIRE(parsed.GetBucket() == "my-bucket");
	REQUIRE(parsed.GetKey() == "some/key.parquet");
	REQUIRE(f.server.Observations().empty());
}

TEST_CASE("A secret the file names must itself say SIGN 'always' before an http url is signed",
          "[s3][sign_http_urls]") {
	SignHttpUrlsFixture f;
	// this secret routes the url to S3
	f.CreateSecret("signer", ",\n\tSIGN 'always'");
	// the file then names a secret whose policy is the default 'auto'
	S3TestHelper::RequireQueryOk(f.con, StringUtil::Format(R"(
CREATE SECRET named_auto (
	TYPE S3,
	SCOPE 'http://',
	KEY_ID 'NAMED_KEY',
	SECRET 'NAMED_SECRET',
	ENDPOINT '%s',
	USE_SSL false,
	URL_STYLE 'path'
))",
	                                                       f.server.Endpoint()));
	f.con.BeginTransaction();
	ClientContextFileOpener opener(*f.con.context);
	FileOpenerInfo info;
	info.file.path = f.HttpObjectUrl();
	info.file.extended_info = make_shared_ptr<ExtendedOpenFileInfo>();
	info.file.extended_info->options[ExtendedOpenFileInfo::SECRET_OPTION] = Value("named_auto");
	string error;
	try {
		S3AuthResolver::Resolve(&opener, info);
	} catch (std::exception &ex) {
		error = ex.what();
	}
	f.con.Rollback();
	INFO(error);
	REQUIRE(StringUtil::Contains(error, "routed to S3 by a secret with SIGN 'always'"));
	REQUIRE(StringUtil::Contains(error, "'named_auto'"));
	REQUIRE(StringUtil::Contains(error, "SIGN 'auto'"));
	REQUIRE(f.server.Observations().empty());
}
