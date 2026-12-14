#pragma once

#include "duckdb.hpp"

namespace duckdb {
struct CreateSecretInput;
class BaseSecret;
class ExtensionLoader;

//! `CREATE SECRET (TYPE oci, ...)`, the credentials of the oci:// filesystem.
//!
//!   PROVIDER credential_chain  (the default): a profile of an OCI config file (~/.oci/config), the API key or session
//!                               token it names; optional PROFILE, CONFIG_FILE, REGION, NAMESPACE, ENDPOINT
//!   PROVIDER config:            the same values given directly: TENANCY, USER, FINGERPRINT, KEY_FILE (or
//!                               SECURITY_TOKEN_FILE), REGION, NAMESPACE, ENDPOINT
//!
//! A secret holds paths, not key material, so there is nothing in it to redact, and a rotated token file or a
//! replaced key is picked up without recreating it.
struct CreateOCISecretFunctions {
public:
	static void Register(ExtensionLoader &loader);

protected:
	static unique_ptr<BaseSecret> CreateFromConfig(ClientContext &context, CreateSecretInput &input);
	static unique_ptr<BaseSecret> CreateFromCredentialChain(ClientContext &context, CreateSecretInput &input);
};

} // namespace duckdb
