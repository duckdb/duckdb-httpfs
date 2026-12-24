#pragma once

#include "duckdb/common/array.hpp"
#include "duckdb/common/common.hpp"
#include "duckdb/common/optional.hpp"
#include "duckdb/common/optional_idx.hpp"
#include "duckdb/common/unordered_map.hpp"
#include "http/http_object_version.hpp"

namespace duckdb {

class CreateSecretFunction;
class DatabaseInstance;
struct DBConfig;
class KeyValueSecret;
class NormalizedS3Endpoint;
class Value;
struct CreateSecretInput;
class S3AuthParams;
class S3KeyValueReader;
struct HTTPHeaders;
struct ExtendedOpenFileInfo;
struct HTTPReadCondition;

enum class S3ProviderType : uint8_t { S3, GCS, R2 };

enum class S3CompatibilityProfile : uint8_t { S3, GCS, R2 };

//! Where a url's route came from: a built-in scheme, an s3_url_scheme_aliases entry, or a plain http(s) url a
//! secret with SIGN 'always' claims (the url keeps its scheme; the provider comes from the secret's type)
enum class S3UrlSchemeOrigin : uint8_t { BUILTIN, ALIAS, HTTP };

enum class S3AuthType : uint8_t { ANONYMOUS, SIGV4, BEARER };

//! A secret's signing policy (the SIGN option): 'auto' signs when credentials resolve, 'never' keeps the whole
//! scope anonymous, 'always' requires credentials and extends signing to plain http(s) urls inside the scope
enum class S3SignPolicy : uint8_t { AUTO, NEVER, ALWAYS };

enum class S3URLStyle : uint8_t { VIRTUAL_HOSTED, PATH };

enum class S3MultipartPartSizeStrategy : uint8_t { ADAPTIVE, FIXED };

struct S3MultipartUploadPolicy {
	bool operator==(const S3MultipartUploadPolicy &other) const;

	S3MultipartPartSizeStrategy part_size_strategy;
	idx_t minimum_part_size;
	idx_t maximum_part_size;
	idx_t maximum_part_count;
	optional_idx maximum_object_size;
};

struct S3ProviderMatch {
	S3ProviderType type;
	string prefix;
	S3UrlSchemeOrigin origin = S3UrlSchemeOrigin::BUILTIN;

	bool IsAlias() const {
		return origin == S3UrlSchemeOrigin::ALIAS;
	}
};

struct S3UrlScheme {
	//! Whether the url is a plain http:// or https:// url. Such a url is an S3 url only when the secret the auth
	//! reader's precedence selects for it says SIGN 'always' (S3SecretConfig::SignsHttpUrls); the request is then
	//! routed to the provider of the selected secret's type and signed like any S3 request
	static bool IsHttpUrl(const string &url);
	static optional<S3ProviderMatch> TryMatch(const string &url);
	static optional<S3ProviderMatch> TryMatch(const string &url, const vector<string> &scheme_alias_prefixes);
	static S3ProviderMatch Match(const string &url);
	static S3ProviderMatch MatchRoutedUrl(const string &url);

	//! Validate and normalize bare URL scheme aliases
	static Value NormalizeAliases(const Value &aliases);
	//! The configured aliases as '<scheme>://' prefixes
	static vector<string> GetAliasPrefixes(const DBConfig &config);
};

struct S3SecretConfig {
	static constexpr const char *S3_SECRET_TYPE = "s3";
	static constexpr const char *R2_SECRET_TYPE = "r2";
	static constexpr const char *GCS_SECRET_TYPE = "gcs";
	static constexpr const char *AWS_SECRET_TYPE = "aws";

	//! The secret's signing policy: SIGN 'auto' (default) | 'never' | 'always'. Only 'always' extends the secret to
	//! plain http(s) urls inside its scope: a scope alone never attaches credentials to a host
	static constexpr const char *SIGN = "sign";

	static const array<const char *, 4> &SecretTypes();
	static const array<const char *, 14> &CredentialMaterialKeys();
	//! Parse a SIGN option value; throws naming the three accepted values
	static S3SignPolicy ParseSignPolicy(const string &value);
	//! Whether the secret the auth reader's precedence selects for this http(s) url says SIGN 'always'
	static bool SignsHttpUrls(DatabaseInstance &db, const string &url);
	//! The provider a secret type authenticates for: s3 and aws sign as S3, r2 as R2, gcs as GCS
	static S3ProviderType ProviderTypeOf(const string &secret_type);

	static vector<string> DefaultSecretScope(const string &secret_type);
	static void SetSecretNamedParameters(const string &secret_type, CreateSecretFunction &function);
	static void ApplySecretDefaults(const CreateSecretInput &input, KeyValueSecret &secret);
	static bool TryApplySecretOption(const CreateSecretInput &input, const string &name, const Value &value,
	                                 KeyValueSecret &secret);
};

class S3Provider {
public:
	static S3Provider Resolve(S3ProviderMatch route, const NormalizedS3Endpoint &endpoint);

	const S3ProviderMatch &GetRoute() const {
		return route;
	}
	S3ProviderType GetType() const {
		return route.type;
	}
	S3CompatibilityProfile GetCompatibilityProfile() const {
		return profile;
	}

	//! Authentication and operation policy
	S3AuthType GetAuthType(const S3AuthParams &auth_params) const;
	S3MultipartUploadPolicy GetMultipartUploadPolicy() const;
	idx_t GetBulkDeleteMaxBatchSize() const;
	bool SupportsSSECustomerKey() const;
	string GetBadRequestError(const S3AuthParams &auth_params, const string &correct_region = "") const;
	string GetAuthError(const S3AuthParams &auth_params) const;

	//! Object version selection and response metadata
	static HTTPObjectVersion ParseObjectVersion(S3ProviderType provider, unordered_map<string, string> &query_params);
	static const char *GetVersionParameterName(HTTPObjectVersionType type);
	const char *GetVersionQueryParameter(const HTTPObjectVersion &version) const;
	HTTPObjectVersion ReadObjectVersion(const HTTPHeaders &headers) const;
	HTTPObjectVersion ReadObjectVersion(const ExtendedOpenFileInfo &info) const;
	void ApplyReadCondition(const HTTPReadCondition &condition, HTTPHeaders &headers) const;
	string GetVersionTag(const HTTPObjectVersion &version, const string &etag) const;

	bool operator==(const S3Provider &other) const;

private:
	friend class S3AuthParams;
	S3Provider();
	S3Provider(S3ProviderMatch route_p, S3CompatibilityProfile profile_p);

private:
	static HTTPObjectVersion ParseVersionValue(HTTPObjectVersionType type, const string &value);

private:
	//! Finalized route and compatibility policy
	S3ProviderMatch route;
	S3CompatibilityProfile profile;
};

} // namespace duckdb
