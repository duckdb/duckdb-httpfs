#pragma once

#include "http/httpfs.hpp"
#include "s3/s3_url.hpp"

#include "duckdb/common/encryption_state.hpp"

#include <functional>
#include <initializer_list>
#include <unordered_map>

namespace duckdb {

class ClientContext;
class DatabaseInstance;
class HTTPRetryBudget;
class HTTPRetryDecision;
class S3FileHandle;

struct S3RefreshableHTTPParams {
public:
	S3RefreshableHTTPParams() = default;
	explicit S3RefreshableHTTPParams(const HTTPFSParams &params);

public:
	void Apply(HTTPFSParams &target) const;
	bool operator==(const S3RefreshableHTTPParams &other) const;

public:
	string http_proxy;
	idx_t http_proxy_port = 0;
	string http_proxy_username;
	string http_proxy_password;
	unordered_map<string, string> extra_headers;
	bool override_verify_ssl = false;
	bool verify_ssl = true;
	string bearer_token;
};

enum class S3RequestTarget : uint8_t { OBJECT, BUCKET };
enum class S3RequestOperation : uint8_t {
	HEAD_OBJECT,
	GET_OBJECT,
	PUT_OBJECT,
	DELETE_OBJECT,
	LIST_OBJECTS,
	DELETE_OBJECTS,
	CREATE_MULTIPART_UPLOAD,
	UPLOAD_PART,
	COMPLETE_MULTIPART_UPLOAD,
	ABORT_MULTIPART_UPLOAD
};
enum class S3ReceivedResponseAction : uint8_t { ACCEPT, RETRY_FRESH_CONNECTION };
//! Which responses show that S3 throttled a request, which is then sent again with core's throttled retries
enum class S3ThrottleRetry : uint8_t {
	//! HTTP 429 or 503, or a SlowDown or TooManyRequests error document: for an operation that is safe to send again
	BY_STATUS,
	//! Only a SlowDown or TooManyRequests error document, S3's own answer that it throttled the request and so refused
	//! it: for an operation that is otherwise not sent again (CreateMultipartUpload). A bare 503, another error code or
	//! a body that is not an S3 error document does not show that the request was refused, so it is not sent again.
	BY_ERROR_CODE
};

struct S3RequestOperationInfo {
	RequestType request_type;
	S3RequestTarget target;
	const char *description;
	bool retry_timeout;
	//! Which throttled responses the operation is sent again after, with core's throttled retries
	S3ThrottleRetry retry_throttled;
	bool retry_received_response;
	bool uses_kms_headers;
	bool uses_sse_customer_headers;
	//! S3 accepts x-amz-acl only on the requests that create the object
	bool uses_acl_header;
};

struct S3RequestQuery {
	S3RequestQuery() = default;
	S3RequestQuery(std::initializer_list<pair<string, string>> parameters);
	explicit S3RequestQuery(vector<pair<string, string>> parameters);

public:
	const string &WireQuery() const;
	const string &CanonicalQuery() const;
	bool HasParameter(const string &name) const;

private:
	vector<pair<string, string>> parameters;
	string wire_query;
	string canonical_query;
};

struct S3RequestSnapshot : public HTTPRequestSnapshot {
public:
	S3RequestSnapshot(const HTTPFSParams &http_params, const HTTPFileOptions &file_options,
	                  const S3AuthParams &auth_params_p, OpenFileInfo file_p,
	                  weak_ptr<ClientContext> client_context_p = {}, bool credential_refresh_enabled_p = true,
	                  bool region_redirected_p = false, idx_t credential_generation_p = 0,
	                  optional<S3MultipartUploadPolicy> multipart_upload_policy_p = {});

public:
	//! A copy of this snapshot, carrying every field over. A caller that has to change a field
	//! assigns to it on the copy, so that no site restates the constructor's argument list and no
	//! field is dropped by being left out of a call.
	shared_ptr<S3RequestSnapshot> Copy() const;
	//! A copy of this snapshot with different HTTP parameters, carrying every other field over
	shared_ptr<S3RequestSnapshot> Copy(const HTTPFSParams &http_params) const;
	//! A copy with the file options finalized during handle initialization.
	shared_ptr<S3RequestSnapshot> Copy(const HTTPFSParams &http_params, const HTTPFileOptions &file_options) const;

public:
	static constexpr HTTPRequestSnapshotType TYPE = HTTPRequestSnapshotType::S3;
	S3AuthParams auth_params;
	//! The original file and all its options, including the secret selected for credential refresh.
	OpenFileInfo file;
	weak_ptr<ClientContext> client_context;
	bool credential_refresh_enabled;
	bool region_redirected;
	idx_t credential_generation;
	optional<S3MultipartUploadPolicy> multipart_upload_policy;
};

struct S3RequestContext {
	S3RequestOperation operation;
	CapturedHTTPRequestSnapshot captured;
	string display_url;
	//! Retries admitted for HTTP 429 or 503 responses.
	idx_t throttled_retries = 0;
	//! Outer S3 loop's stop reason, separate from the request loop's reason on HTTPResponse.
	HTTPRetryStopReason retry_stop_reason = HTTPRetryStopReason::NONE;
	//! Host whose quota was bound to the final request.
	string proto_host_port;

	const S3AuthParams &GetAuthParams() const {
		D_ASSERT(captured.snapshot);
		return captured.snapshot->Cast<S3RequestSnapshot>().auth_params;
	}
};

struct S3RequestResult : public HTTPResultBase {
	S3RequestContext context;
};

struct S3RequestSpec {
	using CreateQueryCallback = std::function<S3RequestQuery(const ParsedS3Url &)>;

	string url;
	S3RequestOperation operation;
	CreateQueryCallback create_query;
	string payload_hash;
	string content_type;
	string content_md5;
	HTTPObjectVersion object_version;
	HTTPReadCondition read_condition;
};

struct S3RequestData {
	friend struct S3RequestExecutor;

private:
	S3RequestData(S3RequestOperation operation_p, S3AuthParams auth_params_p, HTTPRetryBudget &retry_budget_p)
	    : operation(operation_p), auth_params(std::move(auth_params_p)), retry_budget(retry_budget_p) {
	}
	S3RequestData(S3RequestData &&) = default;

public:
	S3RequestOperation operation;
	S3AuthParams auth_params;
	unique_ptr<HTTPParams> http_params;
	CapturedHTTPRequestSnapshot captured;
	HTTPRequestTarget target;
	HTTPHeaders headers;

private:
	//! Borrowed from the executor for this operation, including all reconstructed requests.
	HTTPRetryBudget &retry_budget;
	//! Captured from the request, not the diagnostic URL.
	string proto_host_port;
};

struct S3RequestUtil {
	static const S3RequestOperationInfo &GetOperationInfo(S3RequestOperation operation);
	static HTTPHeaders CreateHeaders(EncryptionUtil &encryption_util, const ParsedS3Url &parsed_url,
	                                 S3RequestOperation operation, const S3RequestQuery &query,
	                                 const S3AuthParams &auth_params, string date_now = "", string datetime_now = "",
	                                 string payload_hash = "", string content_type = "", string content_md5 = "",
	                                 const HTTPConfiguredHeaders &configured_headers = {},
	                                 const HTTPReadCondition &read_condition = {},
	                                 optional_ptr<DatabaseInstance> database = nullptr);
	static string GetPayloadHash(EncryptionUtil &encryption_util, const_data_ptr_t buffer, idx_t buffer_len);
	static bool IsRequestTimeout(const HTTPResponse &response);
	static bool IsRetryableReceivedResponse(const HTTPResponse &response);

	static string ParseError(const string &error);
	static HTTPException GetError(const S3AuthParams &s3_auth_params, const HTTPResponse &response,
	                              RequestType request_type, const string &operation, const string &display_url);
	static HTTPException GetRequestError(const S3RequestContext &request_context, const HTTPResponse &response);
	static HTTPException GetRequestError(const S3RequestData &request_data, const HTTPResponse &response);
};

struct S3RequestExecutor {
	//! Callbacks run synchronously and must not retain request data.
	using RequestCallback = std::function<HTTPResultBase(S3RequestData &)>;
	using RegionRedirectCallback = std::function<void(const S3RequestData &, const string &, const string &)>;
	using ReceivedResponseCallback =
	    std::function<S3ReceivedResponseAction(const S3RequestData &, const HTTPResponse &)>;

	static S3RequestResult RunSession(EncryptionUtil &encryption_util, HTTPRequestSession &session,
	                                  const S3RequestSpec &spec, const RequestCallback &request,
	                                  const RegionRedirectCallback &region_redirect = {},
	                                  const ReceivedResponseCallback &response_callback = {});
	static S3RequestResult RunHandle(EncryptionUtil &encryption_util, S3FileHandle &handle, const S3RequestSpec &spec,
	                                 const RequestCallback &request);

	static bool SetSessionRegion(HTTPRequestSession &session, const string &correct_region, string &previous_region);
	static bool CredentialRefreshEnabled(Context &context);
	static S3RefreshableHTTPParams ReadRefreshableHTTPParams(HTTPFSUtil &http_util, Context &context,
	                                                         const OpenFileInfo &file);
	static shared_ptr<HTTPRequestSession> CreateSession(Context &context, const OpenFileInfo &file,
	                                                    const S3AuthParams &auth_params);
	static unique_ptr<HTTPResponse> SendSessionRequest(HTTPRequestSession &session, S3RequestData &request_data,
	                                                   BaseRequest &request);
	static unique_ptr<HTTPResponse> SendHandleRequest(S3FileHandle &handle, S3RequestData &request_data,
	                                                  BaseRequest &request);

private:
	using FreshConnectionCallback = std::function<void(const S3RequestData &)>;
	using RefreshCallback = std::function<bool(const S3RequestData &)>;
	using SetRegionCallback = std::function<void(const S3RequestData &, const string &)>;

	static HTTPRetryDecision ProcessResponse(const S3RequestData &request_data, const HTTPResponse &response,
	                                         const FreshConnectionCallback &fresh_connection,
	                                         const ReceivedResponseCallback &response_callback);
	static S3RequestResult Run(EncryptionUtil &encryption_util, HTTPRequestSession &session, const S3RequestSpec &spec,
	                           const RequestCallback &request, const RefreshCallback &refresh_auth_params,
	                           const SetRegionCallback &set_region, const FreshConnectionCallback &fresh_connection,
	                           const ReceivedResponseCallback &response_callback = {});
	static bool TryRefreshSession(HTTPRequestSession &session, const S3RequestData &request_data);
	static void InvalidateSessionConnections(HTTPRequestSession &session);
	static S3RequestData CreateRequestData(EncryptionUtil &encryption_util, const CapturedHTTPRequestSnapshot &captured,
	                                       const S3RequestSpec &spec, HTTPRetryBudget &retry_budget);
};

} // namespace duckdb
