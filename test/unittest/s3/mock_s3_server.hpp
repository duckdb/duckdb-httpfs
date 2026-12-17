#pragma once

#include "duckdb/common/common.hpp"
#include "duckdb/common/optional_idx.hpp"
#include "duckdb/common/pair.hpp"
#include "duckdb/common/unordered_map.hpp"

#include <functional>
#include <map>

namespace duckdb {

enum class MockS3RefreshTarget : uint8_t {
	HEAD,
	FULL_GET,
	RANGE_GET,
	PUT,
	MULTIPART_INITIATE_POST,
	MULTIPART_COMPLETE_POST,
	BULK_DELETE_POST,
	DELETE_OBJECT,
	LIST_OBJECTS_GET
};

enum class MockS3RangeBehavior : uint8_t { NORMAL, IGNORE_RANGE, TRUNCATE_TRANSFER, SHORT_SUCCESS };

enum class MockS3MalformedListBehavior : uint8_t { TRUNCATED_XML, FOREIGN_NAMESPACE_KEY };

enum class MockS3MultipartInitializationBehavior : uint8_t {
	SUCCESS,
	NAMESPACED_ESCAPED_SUCCESS,
	MALFORMED_SUCCESS,
	CREATE_THEN_DISCONNECT
};

enum class MockS3MultipartCompletionBehavior : uint8_t {
	SUCCESS,
	EMBEDDED_ERROR,
	EMPTY_SUCCESS,
	UNKNOWN_SUCCESS,
	MALFORMED_SUCCESS,
	COMMIT_THEN_DISCONNECT
};

enum class MockS3MultipartAbortBehavior : uint8_t { SUCCESS, ERROR };

enum class MockS3MultipartGeometry : uint8_t { FLEXIBLE, FIXED_EQUAL };

enum class MockS3ETagBehavior : uint8_t { VALUE, EMPTY, OMIT };

struct MockS3ObjectConfig {
	string bucket = "refresh-bucket";
	string key = "object.bin";
	string data = "abcdefghijklmnopqrstuvwxyz0123456789";
	//! Historical GCS object bodies, selected by the generation query parameter
	unordered_map<string, string> generations;
	//! Initial live generation; empty uses the unversioned data above
	string generation;
};

//! How a region redirect names the bucket's region: the x-amz-bucket-region header on a 301, or the Region in
//! the body of a 400 (AuthorizationHeaderMalformed), which is all a browser can read
enum class MockS3RegionRedirectForm : uint8_t { HEADER, BODY_REGION };

struct MockS3AuthConfig {
	string stale_key_id = "STALE_KEY";
	string stale_authorization;
	int stale_status = 403;
	string stale_error_code = "AccessDenied";
	//! Extra headers on rejected credentials, including repeated fields
	vector<pair<string, string>> response_headers;
	string required_region;
	MockS3RegionRedirectForm region_redirect_form = MockS3RegionRedirectForm::HEADER;
	MockS3RefreshTarget refresh_target = MockS3RefreshTarget::HEAD;
	//! Buckets that answer only requests signed with one of the listed key ids; any other key gets
	//! the auth failure above, on every request to that bucket
	unordered_map<string, vector<string>> bucket_key_ids;
};

struct MockS3MetadataConfig {
	string etag = "\"httpfs-refresh-test-etag\"";
	//! ETag returned by GET; use etag when empty
	string get_etag;
	MockS3ETagBehavior get_etag_behavior = MockS3ETagBehavior::VALUE;
	//! S3 version ID returned by selected metadata/data responses
	string version_id;
	bool version_on_head = false;
	bool version_on_get = false;
	//! Reject GETs whose If-Match does not equal the GET ETag
	bool enforce_if_match = false;
	//! Override the Content-Length reported by HEAD while keeping the GET body unchanged
	optional_idx head_content_length;
	//! Extra HEAD response headers, including repeated field lines
	vector<pair<string, string>> response_headers;
	vector<pair<string, string>> get_response_headers;
	bool enforce_generation_match = true;
	//! Write empty response fields without optional whitespace after the colon
	bool exact_empty_response_headers = false;
	//! Emit one HTTP redirect before the successful HEAD response
	bool redirect_head = false;
	string redirect_location;
	vector<pair<string, string>> redirect_response_headers;
};

struct MockS3CompletionFaultConfig {
	//! Number of leading multipart-completion responses to replace
	idx_t count = 0;
	int status = 200;
	string code = "InternalError";
	string message = "Injected multipart completion failure";
};

struct MockS3FailureConfig {
	//! Answer this many leading ListObjectsV2 requests with HTTP 503 SlowDown
	idx_t transient_503_lists = 0;
	//! Answer this many leading ListObjectsV2 requests whose prefix starts with the given value with HTTP 503 SlowDown
	idx_t transient_503_prefix_lists = 0;
	string transient_503_list_prefix;
	//! Answer this many leading ListObjectsV2 requests whose prefix starts with the given value with HTTP 500
	idx_t internal_error_prefix_lists = 0;
	string internal_error_list_prefix;
	//! Answer ListObjectsV2 requests with HTTP 503 SlowDown while more than this many are in flight (0 = unlimited)
	idx_t max_concurrent_lists = 0;
	//! Hold each successful ListObjectsV2 response this long so that concurrent requests overlap
	idx_t list_delay_ms = 0;
	//! Answer this many leading ListObjectsV2 requests with HTTP 400
	idx_t transient_400_lists = 0;
	//! Answer this many leading ListObjectsV2 requests with malformed HTTP 200 bodies
	idx_t malformed_success_lists = 0;
	MockS3MalformedListBehavior malformed_list_behavior = MockS3MalformedListBehavior::TRUNCATED_XML;
	//! Number of object PUTs to fail with a 400 before succeeding
	idx_t transient_put_failures = 0;
	//! Number of object GETs to fail with a 400 before succeeding
	idx_t transient_get_failures = 0;
	//! Number of object HEADs to fail with a 400 before succeeding
	idx_t transient_head_failures = 0;
	//! Number of object HEADs to answer with 404 before succeeding
	idx_t head_not_found_requests = 0;
	//! Number of object DELETEs to fail with a 400 before succeeding
	idx_t transient_delete_failures = 0;
	//! Number of object DELETE responses to disconnect before succeeding
	idx_t transient_delete_disconnects = 0;
	//! Number of multipart-init POSTs (uploads=) to fail before succeeding
	idx_t transient_post_failures = 0;
	//! HTTP status used for injected multipart-init failures
	int transient_post_status = 400;
	//! S3 error code in the body of an injected multipart-init failure whose status is not 400; empty for no error
	//! document
	string transient_post_code = "TooManyRequests";
	//! Body of an injected multipart-init failure whose status is not 400 and that has no error code, as a proxy might
	//! send; empty for no body
	string transient_post_body;
	//! Leading multipart-completion response fault
	MockS3CompletionFaultConfig completion_fault;
	//! Whether injected 400s carry S3's retryable RequestTimeout code or a generic (non-retryable) code
	bool failure_is_request_timeout = true;
	//! Whether injected 400 bodies are truncated mid-XML (an open <Code> with no closing tag)
	bool truncated_failure_body = false;
};

struct MockS3ListConfig {
	vector<string> keys;
	//! Return a truncated first page before the final object page
	bool paginate = false;
	//! Serve a generated tree of "<tree_prefix>d<NN>/f<NNN>.bin" keys instead of the single configured object
	string tree_prefix;
	idx_t tree_directories = 0;
	idx_t tree_files_per_directory = 0;
	//! Keys (objects plus common prefixes) per generated tree page
	idx_t tree_page_size = 1000;
	//! Give the first object of this many leading generated tree pages that carry a continuation token a Size that is
	//! not a number, which the client cannot convert
	idx_t tree_unconvertible_later_pages = 0;
};

struct MockS3BulkDeleteConfig {
	//! Reject DeleteObjects requests containing more than this many keys
	optional_idx maximum_key_count;
	//! Number of leading DeleteObjects requests to fail before answering normally
	idx_t transient_failures = 0;
	//! HTTP status and S3 error code of the injected DeleteObjects failures
	int transient_failure_status = 503;
	string transient_failure_code = "SlowDown";
};

struct MockS3RangeConfig {
	MockS3RangeBehavior behavior = MockS3RangeBehavior::NORMAL;
	//! Number of leading range GETs affected by transient range behaviors
	idx_t behavior_requests = 0;
	//! Number of bytes to omit from an injected truncated range response
	idx_t truncated_bytes = 1;
	//! Advertise byte-range support on HEAD responses
	bool advertise = true;
	//! Leave Content-Range out of range responses, as a browser does when CORS does not expose it
	bool hide_content_range = false;
	//! Hold the first range response body until a second range request arrives
	bool block_first_body_until_second = false;
	//! Hold this exact range response body until release_range has emitted its body
	string blocked;
	string release;
};

struct MockS3FullGetConfig {
	//! Replace these response headers on full GETs
	vector<pair<string, string>> response_headers;
	//! Send successful responses with chunked transfer encoding and no Content-Length
	bool chunked = false;
	//! Hold the response body until ReleaseFullGet is called
	bool block_until_released = false;
};

struct MockS3PutResponseConfig {
	int status = 200;
	MockS3ETagBehavior etag = MockS3ETagBehavior::VALUE;
};

struct MockS3HTTPResponseConfig {
	string object_put_body;
	string object_delete_body;
	//! Zero retains the default 204/200 selection based on whether a body is configured
	int object_delete_status = 0;
	string options_body;
};

struct MockS3UploadConfig {
	//! PUT response behavior
	MockS3PutResponseConfig object_put;
	MockS3PutResponseConfig multipart_part_put;

	//! Existing object preserved when an upload is abandoned
	string initial_published_object;
	//! Multipart upload ID returned by the mock server
	string upload_id = "refresh-test-upload-id";
	//! Hold these one-based part numbers until ReleasePartUploads is called
	vector<idx_t> blocked_part_numbers;
	//! Fail these one-based part numbers with a non-retryable HTTP 400
	vector<idx_t> failed_part_numbers;
	//! Hold multipart initialization until ReleaseMultipartInitialization is called
	bool block_initialization = false;
	MockS3MultipartInitializationBehavior initialization_behavior = MockS3MultipartInitializationBehavior::SUCCESS;
	MockS3MultipartCompletionBehavior completion_behavior = MockS3MultipartCompletionBehavior::SUCCESS;
	//! HTTP status sent before disconnecting a multipart-completion response body
	int completion_disconnect_status = 200;
	MockS3MultipartAbortBehavior abort_behavior = MockS3MultipartAbortBehavior::SUCCESS;
	MockS3MultipartGeometry geometry = MockS3MultipartGeometry::FLEXIBLE;
};

struct MockS3SSECustomerConfig {
	//! Raw keys accepted by the mock; request observations never retain them
	vector<string> accepted_keys;
};

//! A scripted answer to a publish (PutObject or CompleteMultipartUpload) of the conditional store
struct MockS3PublishAnswer {
	//! Publish first, if the condition (If-None-Match) allows it
	bool publish = false;
	//! The status to answer; -1 drops the connection after the status line
	int status = 200;
	//! The S3 error code of the error document to answer with; empty for no body
	string code;
};

//! The object of the conditional store, and the faults it injects. Tests read and change it with
//! MockS3Server::ConditionalState and UpdateConditional while the server runs.
struct MockS3ConditionalState {
	bool exists = false;
	string body;
	//! The object's user metadata: x-amz-meta-* request headers, by lower-cased name; HEAD answers with them
	std::map<string, string> metadata;
	//! Store the object of this many successful PUTs, then drop the connection instead of answering
	idx_t drop_put_answers = 0;
	//! With a dropped PUT answer: another writer's object (body "theirs", other metadata) replaces the one stored
	bool overwrite_after_drop = false;
	//! Answer this many publishes with 409 ConditionalRequestConflict, publishing nothing
	idx_t conflict_answers = 0;
	//! Answer this many publishes with 500 InternalError, after publishing what the condition allows
	idx_t publish_500_answers = 0;
	//! Publish this many CompleteMultipartUploads, then answer 500 InternalError
	idx_t fail_completion_answers = 0;
	//! Answers for the next publishes, in order, before the counters above
	vector<MockS3PublishAnswer> publish_script;
	//! Answers for the next HEADs, in order: a status, or 0 for the real answer
	vector<int> head_statuses;
};

//! A store with conditional writes for `object.bucket`/`object.key`, instead of the fixed object: the object exists
//! only once written (or per `initial`); a PutObject or CompleteMultipartUpload with If-None-Match: * on an existing
//! object answers 412; user metadata is kept; and multipart uploads get their own ids, so several run at once.
//! Credentials, regions and the other failure settings do not apply to it.
struct MockS3ConditionalConfig {
	bool enabled = false;
	MockS3ConditionalState initial;
};

struct MockS3ServerConfig {
	//! Path prefix configured as part of the endpoint, without a trailing slash
	string endpoint_base_path;
	bool use_ssl = false;
	MockS3ObjectConfig object;
	//! Objects served beside `object`, so that a test can express a second location and a bucket
	//! holding more than one key. They answer HEAD, GET and ListObjectsV2 with the same credential
	//! and region checks as `object`, and with none of the injected failures. Their bucket must
	//! differ from `object.bucket`, because the routes of the two would otherwise collide.
	vector<MockS3ObjectConfig> extra_objects;
	MockS3AuthConfig auth;
	MockS3MetadataConfig metadata;
	MockS3FailureConfig failures;
	MockS3ListConfig list;
	MockS3BulkDeleteConfig bulk_delete;
	MockS3RangeConfig range;
	MockS3FullGetConfig full_get;
	MockS3UploadConfig upload;
	MockS3SSECustomerConfig sse_customer;
	MockS3HTTPResponseConfig http_response;
	MockS3ConditionalConfig conditional;
};

struct MockS3RequestObservation {
	vector<pair<string, string>> headers;
	string method;
	string path;
	string target;
	string range;
	string if_match;
	string version_id;
	string authorization;
	string key_id;
	string region;
	string user_agent;
	string session_header;
	string upload_id;
	string server_side_encryption;
	string kms_key_id;
	string sse_customer_algorithm;
	string sse_customer_key_md5;
	string body_digest;
	optional_idx part_number;
	idx_t body_size = 0;
	idx_t delete_key_count = 0;
	idx_t user_agent_count = 0;
	idx_t session_header_count = 0;
	int status = 0;
	bool multipart_upload_published = false;
	bool has_sse_customer_key = false;
	bool sse_customer_key_matches = false;
	//! Client's ephemeral source port; a new connection shows a new port
	int remote_port = 0;
	//! ListObjectsV2 requests in flight when this request arrived, including itself
	idx_t in_flight_lists = 0;
};

class MockS3Server {
public:
	explicit MockS3Server(MockS3ServerConfig config);
	~MockS3Server();

	MockS3Server(const MockS3Server &) = delete;
	MockS3Server &operator=(const MockS3Server &) = delete;

public:
	string Endpoint() const;
	string HTTPPath() const;
	string S3Path() const;
	const string &ObjectData() const;
	void SetObjectGeneration(const string &generation);
	string UploadedObject() const;
	string CompletionBody() const;
	vector<MockS3RequestObservation> Observations() const;
	idx_t MaximumConcurrentPartUploads() const;
	bool WaitForPartUpload(idx_t part_number);
	void ReleasePartUpload(idx_t part_number);
	void ReleasePartUploads();
	bool WaitForMultipartInitialization();
	void ReleaseMultipartInitialization();
	bool WaitForFullGet();
	void ReleaseFullGet();
	//! The conditional store (config.conditional.enabled)
	MockS3ConditionalState ConditionalState() const;
	void UpdateConditional(const std::function<void(MockS3ConditionalState &)> &update);
	idx_t OpenConditionalUploads() const;

private:
	struct Impl;
	unique_ptr<Impl> impl;
};

string MockS3DigestBody(const string &body);
string MockS3RefreshTargetName(MockS3RefreshTarget target);

bool MockS3HasObservation(const vector<MockS3RequestObservation> &observations, const string &method,
                          const string &key_id, int status, const string &range = string(),
                          const string &target_contains = string());
vector<string> MockS3HeaderValues(const MockS3RequestObservation &observation, const string &name);
string MockS3DescribeObservations(const vector<MockS3RequestObservation> &observations);

} // namespace duckdb
