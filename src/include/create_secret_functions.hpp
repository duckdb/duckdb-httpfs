#pragma once

#include "duckdb.hpp"

namespace duckdb {
struct CreateSecretInput;
class S3AuthParams;
class CreateSecretFunction;
class BaseSecret;
struct SecretEntry;
class ExtensionLoader;

struct CreateS3SecretFunctions {
public:
	//! Register all CreateSecretFunctions
	static void Register(ExtensionLoader &loader);
	//! Register the "none" provider for a type. Not called at load yet: duckdb-aws still registers 'none'
	//! for the same types with ERROR_ON_CONFLICT, and a LOAD aws after httpfs would then throw
	static void RegisterNoneProvider(DatabaseInstance &db, string type);

	//! Secret refreshing mechanisms
	static CreateSecretInput GenerateRefreshSecretInfo(const SecretEntry &secret_entry, Value &refresh_info);
	static bool TryRefreshS3Secret(ClientContext &context, const SecretEntry &secret_to_refresh);

protected:
	//! Internal function to create BaseSecret from S3AuthParams
	static unique_ptr<BaseSecret> CreateSecretFunctionInternal(ClientContext &context, CreateSecretInput &input);

	//! Function for the "settings" provider: creates secret from current duckdb settings
	static unique_ptr<BaseSecret> CreateS3SecretFromSettings(ClientContext &context, CreateSecretInput &input);
	//! Function for the "config" provider: creates secret from parameters passed by user
	static unique_ptr<BaseSecret> CreateS3SecretFromConfig(ClientContext &context, CreateSecretInput &input);
	//! Function for the "none" provider: creates a secret whose scope is read anonymously (unsigned requests)
	static unique_ptr<BaseSecret> CreateS3SecretFromNone(ClientContext &context, CreateSecretInput &input);

	//! Helper function to set named params of secret function
	static void SetBaseNamedParams(CreateSecretFunction &function, string &type);
	//! Helper function to set named params of the "none" provider
	static void SetNoneProviderNamedParams(CreateSecretFunction &function, const string &type);
	//! Helper function to create secret types s3/r2/gcs
	static void RegisterCreateSecretFunction(ExtensionLoader &loader, string type);
};

struct CreateBearerTokenFunctions {
public:
	//! Register all CreateSecretFunctions
	static void Register(ExtensionLoader &loader);

protected:
	//! Internal function to create bearer token
	static unique_ptr<BaseSecret> CreateSecretFunctionInternal(ClientContext &context, CreateSecretInput &input,
	                                                           const string &token);
	//! Function for the "config" provider: creates secret from parameters passed by user
	static unique_ptr<BaseSecret> CreateBearerSecretFromConfig(ClientContext &context, CreateSecretInput &input);
	//! Function for the "config" provider: creates secret from parameters passed by user
	static unique_ptr<BaseSecret> CreateHuggingFaceSecretFromCredentialChain(ClientContext &context,
	                                                                         CreateSecretInput &input);

public:
	static constexpr const char *HUGGINGFACE_TYPE = "huggingface";
};

} // namespace duckdb
