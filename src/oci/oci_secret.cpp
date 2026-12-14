#include "oci/oci_secret.hpp"

#include "duckdb/common/string_util.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/main/secret/secret.hpp"
#include "duckdb/main/secret/secret_manager.hpp"
#include "oci/ocifs.hpp"

#include <cstdlib>

namespace duckdb {

static const char *OCI_TYPE = "oci";
// The values a secret holds, and the option of the same name (case-insensitive) that sets each
static const char *const SECRET_FIELDS[] = {"tenancy", "user",   "fingerprint", "key_file",
                                            "security_token_file", "region", "namespace", "endpoint"};

static string Option(CreateSecretInput &input, const string &name) {
	for (auto &option : input.options) {
		if (StringUtil::Lower(option.first) == name) {
			return option.second.ToString();
		}
	}
	return "";
}

static unique_ptr<BaseSecret> CreateSecret(CreateSecretInput &input, OCICredentials &credentials) {
	credentials.key_file = OCIAuth::ExpandHome(credentials.key_file);
	credentials.security_token_file = OCIAuth::ExpandHome(credentials.security_token_file);
	auto missing = OCIFileSystem::MissingCredentials(credentials);
	if (!missing.empty()) {
		throw InvalidInputException("OCI secret: missing %s", missing);
	}

	auto scope = input.scope;
	if (scope.empty()) {
		scope.push_back("oci://");
	}
	auto result = make_uniq<KeyValueSecret>(scope, input.type, input.provider, input.name);
	result->secret_map["tenancy"] = credentials.tenancy;
	result->secret_map["user"] = credentials.user;
	result->secret_map["fingerprint"] = credentials.fingerprint;
	result->secret_map["key_file"] = credentials.key_file;
	result->secret_map["security_token_file"] = credentials.security_token_file;
	result->secret_map["region"] = credentials.region;
	result->secret_map["namespace"] = credentials.ns;
	result->secret_map["endpoint"] = credentials.endpoint;
	return std::move(result);
}

unique_ptr<BaseSecret> CreateOCISecretFunctions::CreateFromConfig(ClientContext &context, CreateSecretInput &input) {
	OCICredentials credentials;
	credentials.tenancy = Option(input, "tenancy");
	credentials.user = Option(input, "user");
	credentials.fingerprint = Option(input, "fingerprint");
	credentials.key_file = Option(input, "key_file");
	credentials.security_token_file = Option(input, "security_token_file");
	credentials.region = Option(input, "region");
	credentials.ns = Option(input, "namespace");
	credentials.endpoint = Option(input, "endpoint");
	return CreateSecret(input, credentials);
}

unique_ptr<BaseSecret> CreateOCISecretFunctions::CreateFromCredentialChain(ClientContext &context,
                                                                          CreateSecretInput &input) {
	auto config_file = Option(input, "config_file");
	if (config_file.empty()) {
		const char *from_env = std::getenv("OCI_CONFIG_FILE");
		config_file = from_env && *from_env ? from_env : "~/.oci/config";
	}
	auto profile = Option(input, "profile");
	if (profile.empty()) {
		const char *from_env = std::getenv("OCI_CLI_PROFILE");
		profile = from_env && *from_env ? from_env : "DEFAULT";
	}

	OCICredentials credentials;
	if (!OCIFileSystem::LoadProfile(config_file, profile, credentials)) {
		throw InvalidInputException("OCI secret: no profile [%s] in '%s'", profile, config_file);
	}
	// The profile's region is where the CLI works by default, which need not be where the bucket is
	auto region = Option(input, "region");
	if (!region.empty()) {
		credentials.region = region;
	}
	credentials.ns = Option(input, "namespace");
	if (credentials.ns.empty()) {
		const char *from_env = std::getenv("OCI_NAMESPACE");
		credentials.ns = from_env ? from_env : "";
	}
	credentials.endpoint = Option(input, "endpoint");
	return CreateSecret(input, credentials);
}

void CreateOCISecretFunctions::Register(ExtensionLoader &loader) {
	SecretType secret_type;
	secret_type.name = Identifier(OCI_TYPE);
	secret_type.deserializer = KeyValueSecret::Deserialize<KeyValueSecret>;
	secret_type.default_provider = "credential_chain";
	secret_type.extension = "httpfs";
	loader.RegisterSecretType(secret_type);

	CreateSecretFunction config_function = {OCI_TYPE, "config", CreateFromConfig};
	for (auto field : SECRET_FIELDS) {
		config_function.named_parameters[field] = LogicalType::VARCHAR;
	}
	loader.RegisterFunction(config_function);

	CreateSecretFunction chain_function = {OCI_TYPE, "credential_chain", CreateFromCredentialChain};
	for (auto field : {"profile", "config_file", "region", "namespace", "endpoint"}) {
		chain_function.named_parameters[field] = LogicalType::VARCHAR;
	}
	loader.RegisterFunction(chain_function);
}

} // namespace duckdb
