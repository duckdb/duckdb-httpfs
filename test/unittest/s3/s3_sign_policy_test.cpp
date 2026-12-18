#include "catch.hpp"
#include "duckdb.hpp"
#include "duckdb/common/file_system.hpp"
#include "duckdb/common/string_util.hpp"
#include "mock_s3_server.hpp"
#include "s3_test_helper.hpp"

using namespace duckdb;

namespace {

constexpr const char *GLOBAL_KEY_ID = "GLOBAL_KEY";
constexpr const char *GLOBAL_SECRET = "GLOBAL_SECRET";

struct SignPolicyFixture {
	SignPolicyFixture() : server(MakeConfig()), db(nullptr), con(db) {
		S3TestHelper::LoadExtension(db);
		S3TestHelper::RequireQueryOk(con, "SET httpfs_connection_caching=false");
	}

	static MockS3ServerConfig MakeConfig() {
		MockS3ServerConfig config;
		config.auth.stale_key_id = "NEVER_STALE";
		return config;
	}

	//! Global credentials, the way the environment variables seed them when the extension loads
	void SetGlobalCredentials() {
		S3TestHelper::RequireQueryOk(con, StringUtil::Format("SET s3_access_key_id='%s'", GLOBAL_KEY_ID));
		S3TestHelper::RequireQueryOk(con, StringUtil::Format("SET s3_secret_access_key='%s'", GLOBAL_SECRET));
	}

	void CreateSecret(const string &name, const string &extra_options) {
		S3TestHelper::RequireQueryOk(con,
		                             StringUtil::Format(R"(
CREATE SECRET %s (
	TYPE S3,
	SCOPE 's3://%s',
	ENDPOINT '%s',
	USE_SSL false,
	URL_STYLE 'path'%s
))",
		                                                name, S3TestHelper::BUCKET, server.Endpoint(), extra_options));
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

TEST_CASE("SIGN 'never' keeps the scope anonymous even when global credentials are set", "[s3][sign_policy]") {
	SignPolicyFixture f;
	f.SetGlobalCredentials();

	// a credential-less secret with SIGN 'never': the global credentials do not leak into the request
	f.CreateSecret("never_policy", ",\n\tSIGN 'never'");
	S3TestHelper::RequireQueryOk(f.con, "BEGIN TRANSACTION");
	REQUIRE(f.ReadFirstByte(S3TestHelper::S3_PATH) == f.server.ObjectData().substr(0, 1));
	S3TestHelper::RequireQueryOk(f.con, "COMMIT");
	auto anonymous_observations = f.server.Observations();
	INFO(MockS3DescribeObservations(anonymous_observations));
	REQUIRE(!anonymous_observations.empty());
	for (auto &observation : anonymous_observations) {
		REQUIRE(observation.authorization.empty());
	}

	// the same secret with SIGN 'auto' (the default): the empty fields fill from the globals and the request is signed
	S3TestHelper::RequireQueryOk(f.con, "DROP SECRET never_policy");
	f.CreateSecret("auto_policy", ",\n\tSIGN 'auto'");
	S3TestHelper::RequireQueryOk(f.con, "BEGIN TRANSACTION");
	REQUIRE(f.ReadFirstByte(S3TestHelper::S3_PATH) == f.server.ObjectData().substr(0, 1));
	S3TestHelper::RequireQueryOk(f.con, "COMMIT");
	auto observations = f.server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(observations.size() > anonymous_observations.size());
	for (idx_t i = anonymous_observations.size(); i < observations.size(); i++) {
		REQUIRE(StringUtil::Contains(observations[i].authorization, "Credential=" + string(GLOBAL_KEY_ID)));
	}
}

TEST_CASE("SIGN 'always' without credentials errors before any request", "[s3][sign_policy]") {
	SignPolicyFixture f;
	// no secret fields and no global fallback: nothing resolves
	S3TestHelper::RequireQueryOk(f.con, "SET enable_global_s3_configuration=false");
	f.CreateSecret("always_policy", ",\n\tSIGN 'always'");

	S3TestHelper::RequireQueryOk(f.con, "BEGIN TRANSACTION");
	string error;
	try {
		f.ReadFirstByte(S3TestHelper::S3_PATH);
	} catch (std::exception &ex) {
		error = ex.what();
	}
	S3TestHelper::RequireQueryOk(f.con, "ROLLBACK");
	INFO(error);
	REQUIRE(StringUtil::Contains(error, "always_policy"));
	REQUIRE(StringUtil::Contains(error, "SIGN 'always'"));
	REQUIRE(StringUtil::Contains(error, "no credentials resolve"));
	REQUIRE(f.server.Observations().empty());
}
