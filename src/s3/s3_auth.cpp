#include "s3/s3_auth.hpp"

#include "s3/s3_url.hpp"
#include "s3/s3_settings.hpp"

#include "duckdb/common/crypto/md5.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/types/blob.hpp"

#include <cstdlib>

namespace duckdb {

S3SSECustomerKey::S3SSECustomerKey(string key_p, string key_md5_p)
    : key(std::move(key_p)), key_md5(std::move(key_md5_p)) {
}

S3SSECustomerKey S3SSECustomerKey::Create(const string &key) {
	string decoded_key;
	try {
		decoded_key = Blob::FromBase64(key);
	} catch (std::exception &) {
		throw InvalidInputException("SSE_C_KEY must be a valid base64-encoded 256-bit key");
	}
	if (decoded_key.size() != 32 || Blob::ToBase64(decoded_key) != key) {
		throw InvalidInputException("SSE_C_KEY must be a valid base64-encoded 256-bit key");
	}

	MD5Context md5_context;
	md5_context.Add(decoded_key);
	data_t md5_hash[MD5Context::MD5_HASH_LENGTH_BINARY];
	md5_context.Finish(md5_hash);
	string_t md5_blob(const_char_ptr_cast(md5_hash), MD5Context::MD5_HASH_LENGTH_BINARY);
	return S3SSECustomerKey(key, Blob::ToBase64(md5_blob));
}

bool S3SSECustomerKey::operator==(const S3SSECustomerKey &other) const {
	return key == other.key && key_md5 == other.key_md5;
}

void AWSEnvironmentCredentialsProvider::SetExtensionOptionValue(const Identifier &key, const char *env_var_name) {
	const auto env_value = std::getenv(env_var_name);
	if (env_value) {
		if (StringUtil::Lower(env_value) == "false") {
			this->config.SetOption(key, Value(false));
		} else if (StringUtil::Lower(env_value) == "true") {
			this->config.SetOption(key, Value(true));
		} else {
			this->config.SetOption(key, Value(env_value));
		}
	}
}

void AWSEnvironmentCredentialsProvider::SetAll() {
	this->SetExtensionOptionValue("s3_region", DEFAULT_REGION_ENV_VAR);
	this->SetExtensionOptionValue("s3_region", REGION_ENV_VAR);
	this->SetExtensionOptionValue("s3_access_key_id", ACCESS_KEY_ENV_VAR);
	this->SetExtensionOptionValue("s3_secret_access_key", SECRET_KEY_ENV_VAR);
	this->SetExtensionOptionValue("s3_session_token", SESSION_TOKEN_ENV_VAR);
	this->SetExtensionOptionValue("s3_endpoint", DUCKDB_ENDPOINT_ENV_VAR);
	this->SetExtensionOptionValue("s3_use_ssl", DUCKDB_USE_SSL_ENV_VAR);
	this->SetExtensionOptionValue("s3_kms_key_id", DUCKDB_KMS_KEY_ID_ENV_VAR);
	this->SetExtensionOptionValue("s3_requester_pays", DUCKDB_REQUESTER_PAYS_ENV_VAR);
}

S3AuthParams::S3AuthParams() = default;

bool S3AuthCredentials::operator==(const S3AuthCredentials &other) const {
	return region == other.region && access_key_id == other.access_key_id &&
	       secret_access_key == other.secret_access_key && session_token == other.session_token &&
	       oauth2_bearer_token == other.oauth2_bearer_token;
}

bool S3AuthURLParams::operator==(const S3AuthURLParams &other) const {
	return endpoint == other.endpoint && endpoint_mode == other.endpoint_mode && style == other.style &&
	       compatibility_mode == other.compatibility_mode && endpoint_from_url == other.endpoint_from_url &&
	       enable_deprecated_url_parameters == other.enable_deprecated_url_parameters &&
	       use_global_endpoint == other.use_global_endpoint;
}

bool S3AuthRequestOptions::operator==(const S3AuthRequestOptions &other) const {
	return kms_key_id == other.kms_key_id && sse_customer_key == other.sse_customer_key &&
	       requester_pays == other.requester_pays && user_project == other.user_project;
}

S3AuthResolveOptions S3AuthResolveOptions::ForOperation(optional_ptr<FileOpener> opener) {
	S3AuthResolveOptions options;
	options.enable_deprecated_url_parameters = S3Settings::URLParametersEnabled(opener);
	return options;
}

S3AuthResolveOptions S3AuthResolveOptions::ForRefresh(const S3AuthURLParams &previous_url) {
	S3AuthResolveOptions options;
	options.enable_deprecated_url_parameters = previous_url.enable_deprecated_url_parameters;
	options.compatibility_mode = previous_url.compatibility_mode;
	return options;
}

void S3AuthResolveOptions::ApplyTo(S3AuthConfig &config) const {
	config.enable_deprecated_url_parameters = enable_deprecated_url_parameters;
	if (compatibility_mode.has_value()) {
		config.compatibility_mode = *compatibility_mode;
	}
}

bool S3NamedSecretReader::HasHostedHttpScopeFor(const string &url) const {
	if (!secret) {
		return false;
	}
	for (const auto &entry : secret->GetScope()) {
		if (!S3UrlScheme::IsHttpUrl(entry) || !StringUtil::CIStartsWith(url, entry)) {
			continue;
		}
		// the prefix check alone would accept a lookalike host below a pathless entry
		// ('https://my-host.com.other.example/...' starts with 'https://my-host.com'), so the entry
		// must also name the url's whole host
		auto entry_host = S3UrlScheme::HttpUrlHost(entry);
		if (!entry_host.empty() && StringUtil::CIEquals(entry_host, S3UrlScheme::HttpUrlHost(url))) {
			return true;
		}
	}
	return false;
}

S3AuthParams S3AuthResolver::Resolve(optional_ptr<FileOpener> opener, FileOpenerInfo &info) {
	// Capture the database policy before looking up per-path configuration.
	return Resolve(opener, info, S3AuthResolveOptions::ForOperation(opener));
}

S3AuthParams S3AuthResolver::Resolve(optional_ptr<FileOpener> opener, FileOpenerInfo &info,
                                     const S3AuthResolveOptions &options) {
	// Without a FileOpener we cannot access settings or secrets.
	if (!opener) {
		string secret_name;
		if (info.file.extended_info && info.file.extended_info->TryGetSecretName(secret_name)) {
			// rather than signing with whatever credentials the environment has
			throw InvalidConfigurationException("The named secret for '%s' cannot be used without a file opener",
			                                    info.file.path);
		}
		S3AuthConfig config;
		config.route = S3UrlScheme::MatchRoutedUrl(info.file.path);
		options.ApplyTo(config);
		return Resolve(std::move(config), info.file.path);
	}

	auto secret_types = S3SecretConfig::SecretTypes();
	S3KeyValueReader secret_reader(*opener, info, secret_types.data(), secret_types.size());
	return Resolve(secret_reader, info.file.path, options);
}

S3AuthParams S3AuthResolver::Resolve(S3KeyValueReader &secret_reader, const string &file_path,
                                     const S3AuthResolveOptions &options) {
	auto config = ReadConfig(secret_reader, file_path);
	options.ApplyTo(config);
	return Resolve(std::move(config), file_path);
}

static void SetEndpoint(S3AuthConfig &config, string endpoint) {
	config.endpoint = std::move(endpoint);
	auto trimmed_endpoint = config.endpoint;
	StringUtil::Trim(trimmed_endpoint);
	config.endpoint_mode = trimmed_endpoint.empty() ? S3EndpointMode::AUTOMATIC : S3EndpointMode::EXPLICIT;
}

S3AuthConfig S3AuthResolver::ReadConfig(S3KeyValueReader &secret_reader, const string &file_path) {
	S3AuthConfig config;
	config.route = S3UrlScheme::MatchRoutedUrl(file_path);
	if (S3UrlScheme::IsHttpUrl(file_path)) {
		// a plain http(s) url keeps its scheme for transport; the provider comes from the matched secret's type
		auto scheme = StringUtil::Lower(file_path.substr(0, file_path.find("://") + 3));
		config.route = {S3SecretConfig::ProviderTypeOf(secret_reader.GetSecretType()), std::move(scheme),
		                S3UrlSchemeOrigin::HTTP};
	}
	auto &credentials = config.credentials;
	auto &request_options = config.request_options;
	secret_reader.TryGetSecretKeyOrSetting("region", "s3_region", credentials.region);
	secret_reader.TryGetSecretKeyOrSetting("key_id", "s3_access_key_id", credentials.access_key_id);
	secret_reader.TryGetSecretKeyOrSetting("secret", "s3_secret_access_key", credentials.secret_access_key);
	secret_reader.TryGetSecretKeyOrSetting("session_token", "s3_session_token", credentials.session_token);
	secret_reader.TryGetSecretKeyOrSetting("use_ssl", "s3_use_ssl", config.use_ssl);
	// a setting only, like enable_global_s3_configuration: it chooses an endpoint, it is not part of a credential
	secret_reader.TryGetSecretKeyOrSetting("s3_use_global_endpoint", "s3_use_global_endpoint",
	                                       config.use_global_endpoint);
	secret_reader.TryGetSecretKeyOrSetting("kms_key_id", "s3_kms_key_id", request_options.kms_key_id);
	string sse_c_key;
	if (secret_reader.TryGetSecretKey("sse_c_key", sse_c_key)) {
		request_options.sse_customer_key = S3SSECustomerKey::Create(sse_c_key);
	}
	secret_reader.TryGetSecretKeysOrSetting("url_compatibility_mode", "s3_url_compatibility_mode",
	                                        "s3_url_compatibility_mode", config.compatibility_mode);
	secret_reader.TryGetSecretKeyOrSetting("requester_pays", "s3_requester_pays", request_options.requester_pays);

	string endpoint;
	auto endpoint_result = secret_reader.TryGetSecretKeyOrSetting("endpoint", "s3_endpoint", endpoint);
	auto url_style_result = secret_reader.TryGetSecretKeyOrSetting("url_style", "s3_url_style", config.url_style);
	if (config.route.type == S3ProviderType::GCS) {
		if (endpoint_result && endpoint_result.GetScope() == SettingScope::SECRET) {
			SetEndpoint(config, std::move(endpoint));
		}
		if (config.url_style.empty() || !url_style_result || url_style_result.GetScope() != SettingScope::SECRET) {
			config.url_style = "path";
		}
		secret_reader.TryGetSecretKeyOrSetting("user_project", "gcs_user_project", request_options.user_project);
		secret_reader.TryGetSecretKey("bearer_token", credentials.oauth2_bearer_token);
	} else {
		SetEndpoint(config, std::move(endpoint));
	}
	return config;
}

static bool EndpointIsAWS(const NormalizedS3Endpoint &endpoint) {
	if (endpoint.IsEmpty()) {
		return true;
	}
	return StringUtil::StartsWith(endpoint.GetHost(), "s3.") &&
	       StringUtil::EndsWith(endpoint.GetHost(), ".amazonaws.com");
}

static bool EndpointIsUnresolved(const string &endpoint) {
	auto trimmed_endpoint = endpoint;
	StringUtil::Trim(trimmed_endpoint);
	return trimmed_endpoint.empty();
}

S3URLStyle S3AuthURLParams::ParseStyle(const string &url_style) {
	if (url_style.empty() || url_style == "vhost" || url_style == "virtual") {
		return S3URLStyle::VIRTUAL_HOSTED;
	}
	if (url_style == "path") {
		return S3URLStyle::PATH;
	}
	throw InvalidInputException("Invalid S3 URL style '%s': expected 'vhost', 'virtual', 'path', or an empty string",
	                            url_style);
}

static string GetLegacyURLParameterHint(const S3AuthConfig &config, const string &file_path) {
	if (!config.enable_deprecated_url_parameters && !config.compatibility_mode && file_path.find('?') != string::npos) {
		return S3Settings::LegacyURLBehaviorHint();
	}
	return string();
}

S3AuthParams S3AuthResolver::Resolve(S3AuthConfig config, const string &file_path) {
	if (!S3UrlScheme::IsHttpUrl(file_path)) {
		// an http(s) url's query belongs to the server it names, it is not S3 configuration
		S3Url::ApplyAuthQueryParameters(file_path, config);
	}
	auto &credentials = config.credentials;
	auto &request_options = config.request_options;

	if (config.route.origin == S3UrlSchemeOrigin::HTTP) {
		auto host_info = S3Url::ParseHttpHost(file_path);
		if (host_info.is_aws) {
			// an AWS host fully determines bucket and region; a configured region cannot redirect the url
			if (!host_info.region.empty()) {
				credentials.region = host_info.region;
			}
		} else if (EndpointIsUnresolved(config.endpoint)) {
			// the url names its own host; without an ENDPOINT in the secret that host is the endpoint
			SetEndpoint(config, config.route.prefix + host_info.host);
		}
		if (config.url_style.empty()) {
			// on a non-endpoint host the first path segment is the bucket unless URL_STYLE says otherwise
			config.url_style = "path";
		}
	}

	if (config.route.type == S3ProviderType::GCS) {
		if (EndpointIsUnresolved(config.endpoint)) {
			config.endpoint = "storage.googleapis.com";
			config.endpoint_mode = S3EndpointMode::AUTOMATIC;
		}
		if (config.url_style.empty()) {
			config.url_style = "path";
		}
		if (credentials.region.empty() && credentials.oauth2_bearer_token.empty() &&
		    (!credentials.secret_access_key.empty() || !credentials.access_key_id.empty())) {
			credentials.region = "auto";
		}
	}

	auto style = S3AuthURLParams::ParseStyle(config.url_style);
	if (config.route.type == S3ProviderType::GCS && request_options.requester_pays &&
	    request_options.user_project.empty()) {
		throw InvalidInputException(
		    "GCS Requester Pays requires a billing project; set USER_PROJECT in the GCS secret, "
		    "or set gcs_user_project.%s",
		    GetLegacyURLParameterHint(config, file_path));
	}
	if ((config.route.IsAlias() || config.route.type == S3ProviderType::R2) && EndpointIsUnresolved(config.endpoint)) {
		if (config.route.type == S3ProviderType::R2) {
			throw IOException("R2 requires an endpoint; set ACCOUNT_ID or ENDPOINT in the R2 secret%s",
			                  GetLegacyURLParameterHint(config, file_path));
		}
		throw IOException("An aliased URL scheme requires an endpoint; provide ENDPOINT in the secret, set "
		                  "s3_endpoint%s",
		                  GetLegacyURLParameterHint(config, file_path));
	}

	auto endpoint = NormalizedS3Endpoint::Parse(config.endpoint, config.use_ssl);
	if (config.route.type == S3ProviderType::S3 && !config.route.IsAlias() &&
	    endpoint.GetHost() == "s3.amazonaws.com" && endpoint.GetBasePath().empty() && endpoint.IsDefaultPort()) {
		config.endpoint_mode = S3EndpointMode::AUTOMATIC;
	}
	if (config.route.type == S3ProviderType::S3 &&
	    (config.endpoint_mode == S3EndpointMode::AUTOMATIC || EndpointIsAWS(endpoint))) {
		bool region_defaulted = false;
		if (credentials.region.empty()) {
			if (credentials.access_key_id.empty()) {
				if (config.endpoint_mode == S3EndpointMode::AUTOMATIC) {
					endpoint.SetHost("s3.amazonaws.com");
				}
			} else {
				credentials.region = "us-east-1";
				region_defaulted = true;
			}
		}
		if (config.endpoint_mode == S3EndpointMode::AUTOMATIC && !credentials.region.empty()) {
			// With no region configured, the global endpoint routes a virtual-hosted request to the bucket's region,
			// and answers a wrong signature region with a 400 that carries the bucket's region and its CORS headers,
			// where the regional endpoint's 301 carries no CORS headers and a browser cannot read it
			if (region_defaulted && config.use_global_endpoint && style == S3URLStyle::VIRTUAL_HOSTED) {
				endpoint.SetHost("s3.amazonaws.com");
			} else {
				endpoint.SetHost(StringUtil::Format("s3.%s.amazonaws.com", credentials.region));
			}
		}
	}

	S3AuthParams result;
	result.provider = S3Provider::Resolve(std::move(config.route), endpoint);
	result.credentials = std::move(credentials);
	result.url = {std::move(endpoint),       config.endpoint_mode,     style,
	              config.compatibility_mode, config.endpoint_from_url, config.enable_deprecated_url_parameters,
	              config.use_global_endpoint};
	result.request_options = std::move(request_options);
	result.refresh_identity = {config.use_ssl};
	if (result.request_options.sse_customer_key) {
		if (!result.request_options.kms_key_id.empty()) {
			throw InvalidInputException("SSE_C_KEY and KMS_KEY_ID cannot be configured together");
		}
		if (!result.provider.SupportsSSECustomerKey()) {
			throw InvalidInputException("SSE_C_KEY is only supported for S3-compatible endpoints");
		}
		if (result.provider.GetRoute().origin == S3UrlSchemeOrigin::HTTP) {
			// the request goes to the url's own host as written, not to the endpoint, so the url's scheme
			// decides whether the key would travel encrypted
			if (!StringUtil::CIEquals(result.provider.GetRoute().prefix, "https://")) {
				throw InvalidInputException("SSE_C_KEY requires an https:// url");
			}
		} else if (!result.url.endpoint.UsesSSL()) {
			throw InvalidInputException("SSE_C_KEY requires an HTTPS endpoint");
		}
		if (result.credentials.access_key_id.empty() || result.credentials.secret_access_key.empty()) {
			throw InvalidInputException("SSE_C_KEY requires both KEY_ID and SECRET for signed S3 requests");
		}
	}
	return result;
}

S3AuthParams S3AuthParams::WithRegion(string region) const {
	auto result = *this;
	result.credentials.region = std::move(region);
	if (result.provider.GetType() == S3ProviderType::S3 && result.url.endpoint_mode == S3EndpointMode::AUTOMATIC) {
		result.url.endpoint.SetHost(StringUtil::Format("s3.%s.amazonaws.com", result.credentials.region));
	}
	result.provider = S3Provider::Resolve(result.provider.GetRoute(), result.url.endpoint);
	return result;
}

bool S3AuthParams::operator==(const S3AuthParams &other) const {
	return provider == other.provider && credentials == other.credentials && url == other.url &&
	       request_options == other.request_options;
}

S3KeyValueReader::S3KeyValueReader(FileOpener &opener_p, optional_ptr<FileOpenerInfo> info, const char **secret_types,
                                   const idx_t secret_types_len)
    : S3KeyValueReader(KeyValueSecretReader {opener_p, info, secret_types, secret_types_len}) {
}

S3KeyValueReader::S3KeyValueReader(const KeyValueSecretReader &_reader) : reader(_reader) {
	Value use_env_vars_for_secret_info_setting;
	reader.TryGetSecretKeyOrSetting("enable_global_s3_configuration", "enable_global_s3_configuration",
	                                use_env_vars_for_secret_info_setting);
	use_env_variables_for_secret_settings =
	    !use_env_vars_for_secret_info_setting.IsNull() && use_env_vars_for_secret_info_setting.GetValue<bool>();
}

} // namespace duckdb
