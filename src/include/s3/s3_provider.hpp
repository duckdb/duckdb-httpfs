#pragma once

#include "duckdb/common/array.hpp"
#include "duckdb/common/common.hpp"
#include "duckdb/common/optional.hpp"
#include "duckdb/common/optional_idx.hpp"
#include "duckdb/common/unordered_map.hpp"
#include "http/http_object_version.hpp"

namespace duckdb {

class CreateSecretFunction;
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

//! Where a url's route came from: a built-in scheme, an s3_url_scheme_aliases entry, or a plain http(s) url an
//! s3-type secret's scope covers (the url keeps its scheme; the provider comes from the secret's type)
enum class S3UrlSchemeOrigin : uint8_t { BUILTIN, ALIAS, HTTP };

enum class S3AuthType : uint8_t { ANONYMOUS, SIGV4, BEARER };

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
	//! Whether the url is a plain http:// or https:// url. Such a url is signed as an S3 request only when an
	//! s3-type secret's scope covers it (see S3SecretConfig::HttpSigningSecretTypes)
	static bool IsHttpUrl(const string &url);
	//! The host of a plain http(s) url or prefix: what sits between the scheme and the first '/', '?' or '#'.
	//! Empty when the url names no host ("https://", "https:///path")
	static string HttpUrlHost(const string &url);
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

	static const array<const char *, 4> &SecretTypes();
	//! The secret types whose scope opts an http(s) url into S3 signing: s3, r2 and gcs. The aws type is excluded
	//! because its default scope is the empty prefix, which would cover every url without the user asking for it
	static const array<const char *, 3> &HttpSigningSecretTypes();
	static const array<const char *, 14> &CredentialMaterialKeys();
	//! The provider a secret type authenticates for: s3 and aws sign as S3, r2 as R2, gcs as GCS
	static S3ProviderType ProviderTypeOf(const string &secret_type);

	static vector<string> DefaultSecretScope(const string &secret_type);
	//! Refuse an http(s) scope entry without a host: "https://" would opt every http(s) url into signing with this
	//! secret's credentials, which no user means. Only the http-signing secret types carry such scopes
	static void ValidateScope(const string &secret_type, const vector<string> &scope);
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
