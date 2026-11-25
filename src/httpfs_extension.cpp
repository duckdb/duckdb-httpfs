#include "httpfs_extension.hpp"

#include "httpfs_client.hpp"
#include "create_secret_functions.hpp"
#include "duckdb.hpp"
#include "s3fs.hpp"
#include "hffs.hpp"
#include "duckdb/common/local_file_system.hpp"
#include "duckdb/logging/log_manager.hpp"
#include "duckdb/main/client_context_file_opener.hpp"
#ifdef OVERRIDE_ENCRYPTION_UTILS
#include "crypto.hpp"
#endif // OVERRIDE_ENCRYPTION_UTILS

#ifndef EMSCRIPTEN
#include "httpfs_curl_client.hpp"
#endif

namespace duckdb {

static void ClearHTTPFSConnectionCacheFunction(ClientContext &context, TableFunctionInput &, DataChunk &) {
	auto &config = DBConfig::GetConfig(context);
	auto &httpfs_util = static_cast<HTTPFSUtil &>(config.GetHTTPUtil());
	httpfs_util.ClearCachedConnections();
}

static unique_ptr<FunctionData> ClearHTTPFSConnectionCacheBind(ClientContext &, TableFunctionBindInput &,
                                                               vector<LogicalType> &return_types,
                                                               vector<string> &names) {
	return_types.emplace_back(LogicalType::BOOLEAN);
	names.emplace_back("success");
	return nullptr;
}

static void LoadInternal(ExtensionLoader &loader) {
	auto &instance = loader.GetDatabaseInstance();
	auto &fs = instance.GetFileSystem();

	fs.RegisterSubSystem(make_uniq<HTTPFileSystem>());
	fs.RegisterSubSystem(make_uniq<HuggingFaceFileSystem>());
	fs.RegisterSubSystem(make_uniq<S3FileSystem>(BufferManager::GetBufferManager(instance)));

	instance.GetLogManager().RegisterLogType(make_uniq<HTTPFSInfoLogType>());

	auto &config = DBConfig::GetConfig(instance);

	// Global HTTP config
	// Single timeout value is used for all 4 types of timeouts, we could split it into 4 if users need that
	config.AddExtensionOption("http_timeout", "HTTP timeout read/write/connection/retry (in seconds)",
	                          LogicalType::UBIGINT, Value::UBIGINT(HTTPParams::DEFAULT_TIMEOUT_SECONDS));
	config.AddExtensionOption("http_retries", "HTTP retries on I/O error", LogicalType::UBIGINT, Value(3));
	config.AddExtensionOption("http_retry_wait_ms", "Time between retries", LogicalType::UBIGINT, Value(100));
	config.AddExtensionOption("force_download", "Forces upfront download of file", LogicalType::BOOLEAN, Value(false));
	config.AddExtensionOption("force_download_threshold",
	                          "Forces upfront download of files smaller than the given size in bytes",
	                          LogicalType::UBIGINT, Value::UBIGINT(0));
	config.AddExtensionOption("auto_fallback_to_full_download",
	                          "Allows automatically falling back to full file downloads when possible.",
	                          LogicalType::BOOLEAN, Value(true));
	// Reduces the number of requests made while waiting, for example retry_wait_ms of 50 and backoff factor of 2 will
	// result in wait times of  0 50 100 200 400...etc.
	config.AddExtensionOption("http_retry_backoff", "Backoff factor for exponentially increasing retry wait time",
	                          LogicalType::FLOAT, Value(4));
	config.AddExtensionOption(
	    "http_keep_alive",
	    "Keep alive connections. Setting this to false can help when running into connection failures",
	    LogicalType::BOOLEAN, Value(true));
	config.AddExtensionOption("allow_asterisks_in_http_paths", "Allow '*' character in URLs users can query",
	                          LogicalType::BOOLEAN, Value(false));
	config.AddExtensionOption("enable_curl_server_cert_verification",
	                          "Enable server side certificate verification for CURL backend.", LogicalType::BOOLEAN,
	                          Value(true));
	config.AddExtensionOption("enable_server_cert_verification", "Enable server side certificate verification.",
	                          LogicalType::BOOLEAN, Value(false));
	auto callback_ca_cert_file = [](ClientContext &context, SetScope scope, Value &parameter) {
		if (parameter.IsNull()) {
			throw InvalidInputException("NULL it's not a valid option for ca_cert_file");
		}
		string value = StringValue::Get(parameter);
		if (value.empty()) {
			parameter = Value("");
			return;
		}
		LocalFileSystem fs;
		ClientContextFileOpener opener(context);
		// Normalize ca_cert_file to absolute path
		parameter = Value(fs.CanonicalizePath(value, opener));
	};
	config.AddExtensionOption("ca_cert_file", "Path to a custom certificate file for self-signed certificates.",
	                          LogicalType::VARCHAR, Value(""), callback_ca_cert_file);
	// Global S3 config
	config.AddExtensionOption("s3_region", "S3 Region", LogicalType::VARCHAR);
	config.AddExtensionOption("s3_access_key_id", "S3 Access Key ID", LogicalType::VARCHAR);
	config.AddExtensionOption("s3_secret_access_key", "S3 Access Key", LogicalType::VARCHAR);
	config.AddExtensionOption("s3_session_token", "S3 Session Token", LogicalType::VARCHAR);
	config.AddExtensionOption("s3_endpoint", "S3 Endpoint", LogicalType::VARCHAR);
	config.AddExtensionOption("s3_url_style", "S3 URL style", LogicalType::VARCHAR, Value("vhost"));
	config.AddExtensionOption("s3_use_ssl", "S3 use SSL", LogicalType::BOOLEAN, Value(true));
	config.AddExtensionOption("s3_kms_key_id", "S3 KMS Key ID", LogicalType::VARCHAR);
	config.AddExtensionOption("s3_url_compatibility_mode", "Disable Globs and Query Parameters on S3 URLs",
	                          LogicalType::BOOLEAN, Value(false));
	config.AddExtensionOption("s3_requester_pays", "S3 use requester pays mode", LogicalType::BOOLEAN, Value(false));
	if (!config.HasExtensionOption(S3FileSystem::URL_PARAMETERS_SETTING)) {
		const bool set_at_startup = config.options.unrecognized_options.find(S3FileSystem::URL_PARAMETERS_SETTING) !=
		                            config.options.unrecognized_options.end();
		config.AddExtensionOption(S3FileSystem::URL_PARAMETERS_SETTING,
		                          "Enable deprecated S3 URL parameters. NULL disables them by default; "
		                          "false permanently disables them for this database instance.",
		                          LogicalType::BOOLEAN, Value(LogicalType::BOOLEAN),
		                          S3FileSystem::SetURLParametersSetting, SetScope::GLOBAL);
		if (!set_at_startup) {
			// NULL defaults are not stored by AddExtensionOption, but must be readable through current_setting().
			config.SetOption(S3FileSystem::URL_PARAMETERS_SETTING, Value(LogicalType::BOOLEAN));
		}
	}
	config.AddExtensionOption(
	    "s3_allow_recursive_globbing",
	    "Whether globs on S3-like storage are optimized with recursive strategy (alterative is listing)",
	    LogicalType::BOOLEAN, Value(true));

	// S3 Uploader config
	config.AddExtensionOption("s3_uploader_max_filesize", "S3 Uploader max filesize (between 50GB and 5TB)",
	                          LogicalType::VARCHAR, "800GB");
	config.AddExtensionOption("s3_uploader_max_parts_per_file", "S3 Uploader max parts per file (between 1 and 10000)",
	                          LogicalType::UBIGINT, Value(10000));
	config.AddExtensionOption("s3_uploader_thread_limit", "S3 Uploader global thread limit", LogicalType::UBIGINT,
	                          Value(50));
	config.AddExtensionOption("unsafe_disable_etag_checks", "Disable checks on ETag consistency", LogicalType::BOOLEAN,
	                          Value(false));
	config.AddExtensionOption("s3_version_id_pinning", "Pin S3 reads to a specific object version for consistency",
	                          LogicalType::BOOLEAN, Value(false));

	// HuggingFace options
	config.AddExtensionOption("hf_max_per_page", "Debug option to limit number of items returned in list requests",
	                          LogicalType::UBIGINT, Value::UBIGINT(0));

	config.AddExtensionOption("merge_http_secret_into_s3_request", "Merges http secret params into S3 requests",
	                          LogicalType::BOOLEAN, Value(true));
	config.AddExtensionOption("httpfs_enable_credential_refresh", "Enable credential refresh for HTTPFS S3 secrets",
	                          LogicalType::BOOLEAN, Value(true));

	auto callback_httpfs_client_implementation = [](ClientContext &context, SetScope scope, Value &parameter) {
		auto &config = DBConfig::GetConfig(context);
		string value = StringValue::Get(parameter);
		auto &http_util = config.GetHTTPUtil();
		if (http_util.GetName() == "WasmHTTPUtils") {
			if (value == "wasm" || value == "default") {
				return;
			}
			throw InvalidInputException("Unsupported option for httpfs_client_implementation, only `wasm` and "
			                            "`default` are currently supported for duckdb-wasm");
		}
#ifndef EMSCRIPTEN
		// HTTP util classes are supposed to be cheap, which provides acces to the HTTP client, and generally don't
		// store resources (i.e., connection pool).
		if (value == "curl" || value == "default") {
			config.SetHTTPUtil(make_shared_ptr<HTTPFSCurlUtil>());
			return;
		}
		if (value == "httplib") {
			config.SetHTTPUtil(make_shared_ptr<HTTPFSUtil>());
			return;
		}
#endif
		throw InvalidInputException("Unsupported option for httpfs_client_implementation, only `curl`, `httplib` "
		                            "and `default` are currently supported");
	};
	config.AddExtensionOption("httpfs_client_implementation", "Select which is the HTTPUtil implementation to be used",
	                          LogicalType::VARCHAR, "default", callback_httpfs_client_implementation);

	auto callback_httpfs_connection_caching = [](ClientContext &context, SetScope scope, Value &parameter) {
		auto &config = DBConfig::GetConfig(context);
		auto &http_util = config.GetHTTPUtil();
#ifndef EMSCRIPTEN
		if (http_util.GetName() == "HTTPFS-Curl") {
			auto *curl_util = static_cast<HTTPFSCurlUtil *>(&http_util);
			curl_util->connection_caching_enabled = BooleanValue::Get(parameter);
		}
#endif
	};
	config.AddExtensionOption("httpfs_connection_caching", "Enable connection caching for HTTP requests",
	                          LogicalType::BOOLEAN, Value::BOOLEAN(false), callback_httpfs_connection_caching);

	config.AddExtensionOption("enable_global_s3_configuration",
	                          "Automatically fetch AWS credentials from environment variables.", LogicalType::BOOLEAN,
	                          Value::BOOLEAN(true));

	auto &http_util = config.GetHTTPUtil();
	if (http_util.GetName() == "WasmHTTPUtils") {
		// Already handled, do not override
	} else {
#ifndef EMSCRIPTEN
		config.SetHTTPUtil(make_shared_ptr<HTTPFSCurlUtil>());
#else
		config.SetHTTPUtil(make_shared_ptr<HTTPFSUtil>());
#endif
	}

	auto provider = make_uniq<AWSEnvironmentCredentialsProvider>(config);
	provider->SetAll();

	auto clear_httpfs_connection_cache = TableFunction(
	    "clear_httpfs_connection_cache", {}, ClearHTTPFSConnectionCacheFunction, ClearHTTPFSConnectionCacheBind);
	// No registration (for now), due to issues with loading httpfs with partially intialized duckdb
	// loader.RegisterFunction(clear_httpfs_connection_cache);

	CreateS3SecretFunctions::Register(loader);
	CreateBearerTokenFunctions::Register(loader);

#ifdef OVERRIDE_ENCRYPTION_UTILS
	// set pointer to OpenSSL encryption state
	config.encryption_util = make_shared_ptr<AESStateSSLFactory>();
#endif // OVERRIDE_ENCRYPTION_UTILS
}
void HttpfsExtension::Load(ExtensionLoader &loader) {
	LoadInternal(loader);
}
std::string HttpfsExtension::Name() {
	return "httpfs";
}

std::string HttpfsExtension::Version() const {
#ifdef EXT_VERSION_HTTPFS
	return EXT_VERSION_HTTPFS;
#else
	return "";
#endif
}

} // namespace duckdb

extern "C" {

DUCKDB_CPP_EXTENSION_ENTRY(httpfs, loader) {
	duckdb::LoadInternal(loader);
}
}
