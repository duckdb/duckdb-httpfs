#include "catch.hpp"

#include "duckdb/common/error_data.hpp"

#include "create_secret_functions.hpp"
#include "s3/mock_s3_server.hpp"
#include "s3/s3_test_helper.hpp"

#include "duckdb.hpp"
#include "duckdb/common/file_system.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/secret/secret.hpp"
#include "duckdb/main/secret/secret_manager.hpp"

namespace duckdb {

namespace {

static void ConfigureBogusGlobalCredentials(Connection &con, const MockS3Server &server) {
	S3TestHelper::RequireQueryOk(con, "SET s3_access_key_id='BOGUS_KEY'");
	S3TestHelper::RequireQueryOk(con, "SET s3_secret_access_key='BOGUS_SECRET'");
	S3TestHelper::RequireQueryOk(con, StringUtil::Format("SET s3_endpoint='%s'", server.Endpoint()));
	S3TestHelper::RequireQueryOk(con, "SET s3_region='us-east-1'");
	S3TestHelper::RequireQueryOk(con, "SET s3_use_ssl=false");
	S3TestHelper::RequireQueryOk(con, "SET s3_url_style='path'");
}

static string ReadObject(Connection &con, const string &path, idx_t size) {
	auto &fs = FileSystem::GetFileSystem(*con.context);
	auto handle = fs.OpenFile(path, FileFlags::FILE_FLAGS_READ);
	string result(size, '\0');
	handle->Read(*con.context, &result[0], result.size(), 0);
	return result;
}

//! What RegisterCreateSecretFunction will do once duckdb-aws no longer registers 'none' itself
static void RegisterHttpfsNoneProviders(DuckDB &db) {
	for (const char *type : {"s3", "r2", "gcs"}) {
		CreateS3SecretFunctions::RegisterNoneProvider(*db.instance, type);
	}
}

//! What duckdb-aws's 'none' provider registers: a secret that stores no keys at all
static CreateSecretFunction KeylessNoneFunction(const string &type) {
	return {type, "none", [](ClientContext &, CreateSecretInput &input) {
		        auto secret = make_uniq<KeyValueSecret>(input.scope, input.type, input.provider, input.name);
		        return unique_ptr<BaseSecret>(std::move(secret));
	        }};
}

} // namespace

TEST_CASE("a 'none' secret that stores no credentials still sends unsigned requests",
          "[httpfs][s3][provider_none]") {
	MockS3ServerConfig config;
	config.object.bucket = "public-bucket";
	config.object.key = "object.bin";
	auto object_data = config.object.data;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	S3TestHelper::LoadExtension(db);
	ConfigureBogusGlobalCredentials(con, server);

	// duckdb-aws answers CREATE SECRET (TYPE s3, PROVIDER none) in a fresh session (the autoload tables
	// point s3/none at it) and stores no keys, so the credential lookups may not fall through to the
	// s3_* settings that stray AWS_* environment variables fill at load
	auto &secret_manager = db.instance->GetSecretManager();
	secret_manager.RegisterSecretFunction(KeylessNoneFunction("s3"), OnCreateConflict::REPLACE_ON_CONFLICT);

	S3TestHelper::RequireQueryOk(con, "CREATE SECRET pub (TYPE s3, PROVIDER none, SCOPE 's3://public-bucket')");
	S3TestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	REQUIRE(ReadObject(con, "s3://public-bucket/object.bin", object_data.size()) == object_data);
	S3TestHelper::RequireQueryOk(con, "ROLLBACK");

	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(!observations.empty());
	for (auto &observation : observations) {
		REQUIRE(observation.authorization.empty());
		REQUIRE(observation.status < 400);
	}
}

TEST_CASE("PROVIDER none sends unsigned requests despite configured credentials", "[httpfs][s3][provider_none]") {
	MockS3ServerConfig config;
	config.object.bucket = "public-bucket";
	config.object.key = "object.bin";
	auto object_data = config.object.data;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	S3TestHelper::LoadExtension(db);
	RegisterHttpfsNoneProviders(db);
	ConfigureBogusGlobalCredentials(con, server);

	S3TestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");

	// without a secret the bogus global credentials sign the request
	REQUIRE(ReadObject(con, "s3://public-bucket/object.bin", object_data.size()) == object_data);
	for (auto &observation : server.Observations()) {
		REQUIRE(observation.key_id == "BOGUS_KEY");
	}
	auto signed_requests = server.Observations().size();
	REQUIRE(signed_requests > 0);

	// a PROVIDER none secret stops the fall-through: the same read goes out with no Authorization at all
	S3TestHelper::RequireQueryOk(con, "CREATE SECRET pub (TYPE s3, PROVIDER none, SCOPE 's3://public-bucket')");
	REQUIRE(ReadObject(con, "s3://public-bucket/object.bin", object_data.size()) == object_data);

	S3TestHelper::RequireQueryOk(con, "ROLLBACK");

	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(observations.size() > signed_requests);
	for (idx_t i = signed_requests; i < observations.size(); i++) {
		REQUIRE(observations[i].authorization.empty());
		REQUIRE(observations[i].status < 400);
	}
}

TEST_CASE("gcs and r2 PROVIDER none secrets reach a custom endpoint unsigned", "[httpfs][s3][provider_none]") {
	MockS3ServerConfig config;
	config.object.bucket = "public-bucket";
	config.object.key = "object.bin";
	auto object_data = config.object.data;
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	S3TestHelper::LoadExtension(db);
	RegisterHttpfsNoneProviders(db);

	// stray credentials in the global configuration must not reach these requests either
	S3TestHelper::RequireQueryOk(con, "SET s3_access_key_id='BOGUS_KEY'");
	S3TestHelper::RequireQueryOk(con, "SET s3_secret_access_key='BOGUS_SECRET'");
	// and neither must the global billing project: it only works on signed requests
	S3TestHelper::RequireQueryOk(con, "SET gcs_user_project='billing-project'");

	S3TestHelper::RequireQueryOk(
	    con, StringUtil::Format(
	             "CREATE SECRET pub_gcs (TYPE gcs, PROVIDER none, ENDPOINT '%s', USE_SSL false, "
	             "SCOPE 'gcs://public-bucket')",
	             server.Endpoint()));
	S3TestHelper::RequireQueryOk(
	    con, StringUtil::Format(
	             "CREATE SECRET pub_r2 (TYPE r2, PROVIDER none, ENDPOINT '%s', URL_STYLE 'path', USE_SSL false, "
	             "REGION 'us-east-1', SCOPE 'r2://public-bucket')",
	             server.Endpoint()));

	S3TestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	REQUIRE(ReadObject(con, "gcs://public-bucket/object.bin", object_data.size()) == object_data);
	REQUIRE(ReadObject(con, "r2://public-bucket/object.bin", object_data.size()) == object_data);
	S3TestHelper::RequireQueryOk(con, "ROLLBACK");

	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	REQUIRE(!observations.empty());
	for (auto &observation : observations) {
		REQUIRE(observation.authorization.empty());
		REQUIRE(observation.status < 400);
		for (auto &header : observation.headers) {
			REQUIRE(StringUtil::CIEquals(header.first, "x-goog-user-project") == false);
		}
	}
}

TEST_CASE("a 403 under a PROVIDER none secret names the secret", "[httpfs][s3][provider_none]") {
	MockS3ServerConfig config;
	config.object.bucket = "private-bucket";
	config.object.key = "object.bin";
	// the bucket answers only signed requests with this key: anonymous requests get the auth failure
	config.auth.bucket_key_ids["private-bucket"] = {"REAL_KEY"};
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	S3TestHelper::LoadExtension(db);
	RegisterHttpfsNoneProviders(db);
	ConfigureBogusGlobalCredentials(con, server);

	S3TestHelper::RequireQueryOk(con, "CREATE SECRET priv (TYPE s3, PROVIDER none, SCOPE 's3://private-bucket')");
	S3TestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");

	string error;
	try {
		ReadObject(con, "s3://private-bucket/object.bin", 1);
	} catch (std::exception &ex) {
		error = ex.what();
	}
	S3TestHelper::RequireQueryOk(con, "ROLLBACK");

	INFO(error);
	REQUIRE(error.find("sent unsigned because secret 'priv' is PROVIDER none") != string::npos);
}

TEST_CASE("an extension registering 'none' with ERROR_ON_CONFLICT still loads after httpfs",
          "[httpfs][s3][provider_none]") {
	DuckDB db(nullptr);
	S3TestHelper::LoadExtension(db);
	auto &secret_manager = db.instance->GetSecretManager();

	// what LOAD aws does after httpfs: duckdb-aws registers 'none' for these types with ERROR_ON_CONFLICT,
	// so httpfs may not hold the provider at load
	for (const char *type : {"s3", "r2", "gcs"}) {
		REQUIRE_NOTHROW(secret_manager.RegisterSecretFunction(KeylessNoneFunction(type),
		                                                      OnCreateConflict::ERROR_ON_CONFLICT));
	}

	// and that registration is the one that answers CREATE SECRET
	Connection con(db);
	S3TestHelper::RequireQueryOk(con, "CREATE SECRET pub (TYPE s3, PROVIDER none, SCOPE 's3://somewhere')");
	auto result = con.Query("SELECT contains(secret_string, ';key_id=;') FROM duckdb_secrets()");
	REQUIRE_FALSE(result->HasError());
	REQUIRE_FALSE(result->Collection().GetValue(0, 0).GetValue<bool>());
}

TEST_CASE("the 'none' registration replaces a provider registered before it", "[httpfs][s3][provider_none]") {
	DuckDB db(nullptr);
	S3TestHelper::LoadExtension(db);
	auto &secret_manager = db.instance->GetSecretManager();

	CreateSecretFunction duplicate = {"s3", "none", [](ClientContext &, CreateSecretInput &input) {
		                                  auto secret = make_uniq<KeyValueSecret>(input.scope, input.type,
		                                                                          input.provider, input.name);
		                                  secret->secret_map["key_id"] = Value("DUPLICATE_PROVIDER");
		                                  return unique_ptr<BaseSecret>(std::move(secret));
	                                  }};
	secret_manager.RegisterSecretFunction(std::move(duplicate), OnCreateConflict::ERROR_ON_CONFLICT);

	CreateS3SecretFunctions::RegisterNoneProvider(*db.instance, "s3");

	Connection con(db);
	S3TestHelper::RequireQueryOk(con, "CREATE SECRET dup (TYPE s3, PROVIDER none, SCOPE 's3://somewhere')");
	auto result = con.Query(
	    "SELECT contains(secret_string, 'DUPLICATE_PROVIDER'), contains(secret_string, ';key_id=;') "
	    "FROM duckdb_secrets()");
	REQUIRE_FALSE(result->HasError());
	REQUIRE_FALSE(result->Collection().GetValue(0, 0).GetValue<bool>());
	REQUIRE(result->Collection().GetValue(1, 0).GetValue<bool>());
}

TEST_CASE("PROVIDER none validates its options and stores explicit empty credentials",
          "[httpfs][s3][provider_none]") {
	DuckDB db(nullptr);
	Connection con(db);
	S3TestHelper::LoadExtension(db);
	RegisterHttpfsNoneProviders(db);

	auto QueryValue = [&](const string &query) {
		auto result = con.Query(query);
		REQUIRE_FALSE(result->HasError());
		return result->Collection().GetValue(0, 0);
	};
	auto RequireError = [&](const string &query, const string &message) {
		auto result = con.Query(query);
		REQUIRE(result->HasError());
		REQUIRE_THAT(result->GetError(), Catch::Contains(message));
	};

	// bogus global configuration, like stray AWS_* environment variables produce at load
	S3TestHelper::RequireQueryOk(con, "SET s3_access_key_id='BOGUS_KEY'");
	S3TestHelper::RequireQueryOk(con, "SET s3_secret_access_key='BOGUS_SECRET'");

	// PROVIDER none registers for the s3, r2 and gcs types
	S3TestHelper::RequireQueryOk(con, "CREATE SECRET s3_none (TYPE s3, PROVIDER none, SCOPE 's3://public-bucket')");
	S3TestHelper::RequireQueryOk(
	    con, "CREATE SECRET r2_none (TYPE r2, PROVIDER none, ACCOUNT_ID 'some_account', SCOPE 'r2://public-bucket')");
	S3TestHelper::RequireQueryOk(con, "CREATE SECRET gcs_none (TYPE gcs, PROVIDER none, SCOPE 'gcs://public-bucket')");
	REQUIRE(QueryValue("SELECT string_agg(name || '/' || type || '/' || provider, ' ' ORDER BY name) "
	                   "FROM duckdb_secrets()")
	            .ToString() == "gcs_none/gcs/none r2_none/r2/none s3_none/s3/none");

	// the credentials are stored as explicit empty strings: a matched secret that lacked the key would fall
	// through to the bogus settings above
	// ';key_id=;' and not 'key_id=': the latter also matches kms_key_id, so it passes with no key_id at all
	REQUIRE(QueryValue("SELECT contains(secret_string, ';key_id=;') AND NOT contains(secret_string, 'BOGUS') "
	                   "AND contains(secret_string, 'requester_pays=false') "
	                   "FROM duckdb_secrets() WHERE name = 's3_none'")
	            .GetValue<bool>());

	// the gcs secret pins the signed-request options too; the last map entry has no trailing ';'
	REQUIRE(QueryValue("SELECT regexp_matches(secret_string, ';bearer_token=(;|$)') "
	                   "AND regexp_matches(secret_string, ';user_project=(;|$)') "
	                   "FROM duckdb_secrets() WHERE name = 'gcs_none'")
	            .GetValue<bool>());

	// ACCOUNT_ID keeps its config-provider meaning: it is the bucket address, not a credential
	REQUIRE(QueryValue("SELECT contains(secret_string, 'endpoint=some_account.r2.cloudflarestorage.com') "
	                   "FROM duckdb_secrets() WHERE name = 'r2_none'")
	            .GetValue<bool>());

	// the consumer-side options of the config provider are accepted
	S3TestHelper::RequireQueryOk(con, "CREATE SECRET s3_none_endpoint (TYPE s3, PROVIDER none, "
	                                  "ENDPOINT 'localhost:9000', URL_STYLE 'path', USE_SSL false, "
	                                  "REGION 'eu-west-1', URL_COMPATIBILITY_MODE true, "
	                                  "SCOPE 's3://local-public-bucket')");
	REQUIRE(QueryValue("SELECT contains(secret_string, 'endpoint=localhost:9000') "
	                   "AND contains(secret_string, 'url_style=path') "
	                   "AND contains(secret_string, 'region=eu-west-1') "
	                   "FROM duckdb_secrets() WHERE name = 's3_none_endpoint'")
	            .GetValue<bool>());

	// default scopes apply when no SCOPE is given
	S3TestHelper::RequireQueryOk(con, "CREATE SECRET s3_none_default_scope (TYPE s3, PROVIDER none)");
	REQUIRE(QueryValue("SELECT array_to_string(scope, ' ') FROM duckdb_secrets() "
	                   "WHERE name = 's3_none_default_scope'")
	            .ToString() == "s3:// s3n:// s3a://");
	S3TestHelper::RequireQueryOk(con, "DROP SECRET s3_none_default_scope");

	// credential options are an error
	RequireError("CREATE SECRET bad (TYPE s3, PROVIDER none, KEY_ID 'k')", "PROVIDER none takes no credentials");
	RequireError("CREATE SECRET bad (TYPE s3, PROVIDER none, SECRET 's')", "PROVIDER none takes no credentials");
	RequireError("CREATE SECRET bad (TYPE s3, PROVIDER none, SESSION_TOKEN 't')",
	             "PROVIDER none takes no credentials");
	RequireError("CREATE SECRET bad (TYPE gcs, PROVIDER none, BEARER_TOKEN 'b')",
	             "PROVIDER none takes no credentials");

	// options that only work on signed requests are an error
	RequireError("CREATE SECRET bad (TYPE s3, PROVIDER none, REQUESTER_PAYS true)", "requires signed requests");
	RequireError("CREATE SECRET bad (TYPE s3, PROVIDER none, KMS_KEY_ID 'kms')", "requires signed requests");
	RequireError("CREATE SECRET bad (TYPE s3, PROVIDER none, SSE_C_KEY 'whatever')", "requires signed requests");
	RequireError("CREATE SECRET bad (TYPE gcs, PROVIDER none, USER_PROJECT 'proj')", "requires signed requests");

	// there is nothing to refresh in a secret without credentials
	RequireError("CREATE SECRET bad (TYPE s3, PROVIDER none, REFRESH 'auto')", "Unknown parameter");

	// bearer_token/sse_c_key keep their per-type registration
	RequireError("CREATE SECRET bad (TYPE s3, PROVIDER none, BEARER_TOKEN 'b')", "Unknown parameter");
	RequireError("CREATE SECRET bad (TYPE gcs, PROVIDER none, SSE_C_KEY 'whatever')", "Unknown parameter");

	// the scoped secret matches like any other secret
	REQUIRE(QueryValue("SELECT name FROM which_secret('s3://public-bucket/some/file.parquet', 's3')").ToString() ==
	        "s3_none");
}

} // namespace duckdb
