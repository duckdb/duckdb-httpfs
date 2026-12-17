#pragma once

#include "s3/s3_endpoint.hpp"
#include "s3/s3_provider.hpp"

#include "duckdb/common/file_opener.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/secret/secret_manager.hpp"

namespace duckdb {

enum class S3EndpointMode : uint8_t { AUTOMATIC, EXPLICIT };

class S3SSECustomerKey {
public:
	static S3SSECustomerKey Create(const string &key);

public:
	const string &GetKey() const {
		return key;
	}
	const string &GetKeyMD5() const {
		return key_md5;
	}
	bool operator==(const S3SSECustomerKey &other) const;

private:
	S3SSECustomerKey(string key_p, string key_md5_p);

private:
	string key;
	string key_md5;
};

struct S3AuthCredentials {
	string region;
	string access_key_id;
	string secret_access_key;
	string session_token;
	string oauth2_bearer_token;

	bool operator==(const S3AuthCredentials &other) const;
};

struct S3AuthURLParams {
	static S3URLStyle ParseStyle(const string &url_style);

	NormalizedS3Endpoint endpoint;
	S3EndpointMode endpoint_mode = S3EndpointMode::AUTOMATIC;
	S3URLStyle style = S3URLStyle::VIRTUAL_HOSTED;
	bool compatibility_mode = false;
	//! The URL's s3_endpoint parameter chose the host, instead of the configuration
	bool endpoint_from_url = false;
	bool enable_deprecated_url_parameters = false;
	//! A signed request for a bucket of unknown region goes to the global endpoint, which routes to the bucket's
	//! region, instead of us-east-1's (s3_use_global_endpoint)
	bool use_global_endpoint = false;

	bool ParseURLParameters() const {
		return enable_deprecated_url_parameters && !compatibility_mode;
	}

	bool operator==(const S3AuthURLParams &other) const;
};

struct S3AuthRequestOptions {
	//! Server-side encryption
	string kms_key_id;
	optional<S3SSECustomerKey> sse_customer_key;

	//! Request billing
	bool requester_pays = false;
	string user_project;

	bool operator==(const S3AuthRequestOptions &other) const;
};

struct S3AuthRefreshIdentity {
	bool use_ssl = true;

	bool operator==(const S3AuthRefreshIdentity &other) const {
		return use_ssl == other.use_ssl;
	}
};

struct S3AuthConfig {
	//! Provider and URL routing
	S3ProviderMatch route {S3ProviderType::S3, "s3://"};

	//! Authentication
	S3AuthCredentials credentials;
	//! The matched secret's signing policy; 'never' keeps the scope anonymous, 'always' requires credentials
	S3SignPolicy sign = S3SignPolicy::AUTO;
	//! The name of the secret the policy came from, for error messages
	string sign_secret_name;

	//! Endpoint and URL behavior
	string endpoint;
	S3EndpointMode endpoint_mode = S3EndpointMode::AUTOMATIC;
	string url_style;
	bool use_ssl = true;
	//! A browser reads a regional endpoint's redirect to another region as a blocked response; the global
	//! endpoint's answer it can read, so the wasm build uses it by default
#ifdef __EMSCRIPTEN__
	static constexpr bool USE_GLOBAL_ENDPOINT_DEFAULT = true;
#else
	static constexpr bool USE_GLOBAL_ENDPOINT_DEFAULT = false;
#endif
	bool use_global_endpoint = USE_GLOBAL_ENDPOINT_DEFAULT;
	bool compatibility_mode = false;
	bool endpoint_from_url = false;
	bool enable_deprecated_url_parameters = false;

	//! Request headers
	S3AuthRequestOptions request_options;
};

//! Exposes the name of the secret the core reader matched, for error messages
class S3NamedSecretReader : public KeyValueSecretReader {
public:
	using KeyValueSecretReader::KeyValueSecretReader;
	explicit S3NamedSecretReader(const KeyValueSecretReader &reader) : KeyValueSecretReader(reader) {
	}

	string GetSecretName() const {
		return secret ? secret->GetName().GetIdentifierName() : string();
	}

	string GetSecretType() const {
		return secret ? secret->GetType().GetIdentifierName() : string();
	}
};

class S3KeyValueReader {
public:
	S3KeyValueReader(FileOpener &opener_p, optional_ptr<FileOpenerInfo> info, const char **secret_types,
	                 idx_t secret_types_len);
	explicit S3KeyValueReader(const KeyValueSecretReader &reader);

public:
	template <class TYPE>
	SettingLookupResult TryGetSecretKeyOrSetting(const Identifier &secret_key, const Identifier &setting_name,
	                                             TYPE &result) {
		Value temp_result;
		auto setting_scope = reader.TryGetSecretKeyOrSetting(secret_key, setting_name, temp_result);
		if (!temp_result.IsNull() && !(setting_scope && setting_scope.GetScope() == SettingScope::GLOBAL &&
		                               !use_env_variables_for_secret_settings)) {
			result = temp_result.GetValue<TYPE>();
		}
		return setting_scope;
	}

	template <class TYPE>
	SettingLookupResult TryGetSecretKey(const Identifier &secret_key, TYPE &value_out) {
		return reader.TryGetSecretKey(secret_key, value_out);
	}

	//! The name of the secret the path matched; empty when no secret matched
	string GetSecretName() const {
		return reader.GetSecretName();
	}

	//! The type of the secret the path matched; empty when no secret matched
	string GetSecretType() const {
		return reader.GetSecretType();
	}

	template <class TYPE>
	SettingLookupResult TryGetSecretKeysOrSetting(const Identifier &secret_key, const Identifier &legacy_secret_key,
	                                              const Identifier &setting_name, TYPE &result) {
		Value temp_result;
		auto setting_scope = reader.TryGetSecretKey(secret_key, temp_result);
		if (!setting_scope) {
			setting_scope = reader.TryGetSecretKey(legacy_secret_key, temp_result);
		}
		if (!setting_scope) {
			setting_scope = reader.TryGetSecretKeyOrSetting(secret_key, setting_name, temp_result);
		}
		if (!temp_result.IsNull() && !(setting_scope && setting_scope.GetScope() == SettingScope::GLOBAL &&
		                               !use_env_variables_for_secret_settings)) {
			result = temp_result.GetValue<TYPE>();
		}
		return setting_scope;
	}

private:
	bool use_env_variables_for_secret_settings;
	S3NamedSecretReader reader;
};

class S3AuthParams {
public:
	const S3Provider &GetProvider() const {
		return provider;
	}
	const S3AuthCredentials &GetCredentials() const {
		return credentials;
	}
	const S3AuthURLParams &GetURLParams() const {
		return url;
	}
	const S3AuthRequestOptions &GetRequestOptions() const {
		return request_options;
	}
	const S3AuthRefreshIdentity &GetRefreshIdentity() const {
		return refresh_identity;
	}
	S3SignPolicy GetSignPolicy() const {
		return sign_policy;
	}
	S3AuthParams WithRegion(string region) const;
	bool operator==(const S3AuthParams &other) const;

private:
	friend struct S3AuthResolver;
	S3AuthParams();

	S3Provider provider;
	S3AuthCredentials credentials;
	S3AuthURLParams url;
	S3AuthRequestOptions request_options;
	S3AuthRefreshIdentity refresh_identity;
	S3SignPolicy sign_policy = S3SignPolicy::AUTO;
};

struct S3AuthResolveOptions {
	//! The database policy captured at operation start. Standalone readers default to disabled.
	bool enable_deprecated_url_parameters = false;
	//! Absent: resolve compatibility mode from the per-path configuration.
	optional<bool> compatibility_mode;

	static S3AuthResolveOptions ForOperation(optional_ptr<FileOpener> opener);
	static S3AuthResolveOptions ForRefresh(const S3AuthURLParams &previous_url);
	void ApplyTo(S3AuthConfig &config) const;
};

struct S3AuthResolver {
	static S3AuthParams Resolve(optional_ptr<FileOpener> opener, FileOpenerInfo &info);
	static S3AuthParams Resolve(optional_ptr<FileOpener> opener, FileOpenerInfo &info,
	                            const S3AuthResolveOptions &options);
	static S3AuthParams Resolve(S3KeyValueReader &secret_reader, const string &file_path,
	                            const S3AuthResolveOptions &options = {});
	static S3AuthParams Resolve(S3AuthConfig config, const string &file_path);

private:
	static S3AuthConfig ReadConfig(S3KeyValueReader &secret_reader, const string &file_path);
};

struct AWSEnvironmentCredentialsProvider {
public:
	explicit AWSEnvironmentCredentialsProvider(DBConfig &config) : config(config) {
	}

public:
	void SetExtensionOptionValue(const Identifier &key, const char *env_var);
	void SetAll();

public:
	static constexpr const char *REGION_ENV_VAR = "AWS_REGION";
	static constexpr const char *DEFAULT_REGION_ENV_VAR = "AWS_DEFAULT_REGION";
	static constexpr const char *ACCESS_KEY_ENV_VAR = "AWS_ACCESS_KEY_ID";
	static constexpr const char *SECRET_KEY_ENV_VAR = "AWS_SECRET_ACCESS_KEY";
	static constexpr const char *SESSION_TOKEN_ENV_VAR = "AWS_SESSION_TOKEN";
	static constexpr const char *DUCKDB_ENDPOINT_ENV_VAR = "DUCKDB_S3_ENDPOINT";
	static constexpr const char *DUCKDB_USE_SSL_ENV_VAR = "DUCKDB_S3_USE_SSL";
	static constexpr const char *DUCKDB_KMS_KEY_ID_ENV_VAR = "DUCKDB_S3_KMS_KEY_ID";
	static constexpr const char *DUCKDB_REQUESTER_PAYS_ENV_VAR = "DUCKDB_S3_REQUESTER_PAYS";

	DBConfig &config;
};

} // namespace duckdb
