#include "catch.hpp"

#include "duckdb/common/error_data.hpp"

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

TEST_CASE("a second 'none' registration replaces instead of throwing", "[httpfs][s3][provider_none]") {
	DuckDB db(nullptr);
	S3TestHelper::LoadExtension(db);
	auto &secret_manager = db.instance->GetSecretManager();

	CreateSecretFunction duplicate = {"s3", "none", [](ClientContext &, CreateSecretInput &input) {
		                                  auto secret = make_uniq<KeyValueSecret>(input.scope, input.type,
		                                                                          input.provider, input.name);
		                                  secret->secret_map["key_id"] = Value("DUPLICATE_PROVIDER");
		                                  return unique_ptr<BaseSecret>(std::move(secret));
	                                  }};

	// what duckdb-aws does today: registering with ERROR_ON_CONFLICT throws once httpfs holds the provider
	bool threw = false;
	try {
		secret_manager.RegisterSecretFunction(duplicate, OnCreateConflict::ERROR_ON_CONFLICT);
	} catch (std::exception &ex) {
		threw = true;
		ErrorData error(ex);
		REQUIRE(error.Type() == ExceptionType::INTERNAL);
		REQUIRE_THAT(error.RawMessage(), Catch::Contains("Attempted to override"));
	}
	REQUIRE(threw);

	// REPLACE_ON_CONFLICT is what httpfs registers with: the second registration wins silently
	REQUIRE_NOTHROW(secret_manager.RegisterSecretFunction(duplicate, OnCreateConflict::REPLACE_ON_CONFLICT));

	Connection con(db);
	S3TestHelper::RequireQueryOk(con, "CREATE SECRET dup (TYPE s3, PROVIDER none, SCOPE 's3://somewhere')");
	auto result = con.Query("SELECT contains(secret_string, 'DUPLICATE_PROVIDER') FROM duckdb_secrets()");
	REQUIRE_FALSE(result->HasError());
	REQUIRE(result->Collection().GetValue(0, 0).GetValue<bool>());
}

} // namespace duckdb
