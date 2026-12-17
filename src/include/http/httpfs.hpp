#pragma once

#include "duckdb/common/case_insensitive_map.hpp"
#include "duckdb/common/file_system.hpp"
#include "duckdb/common/optional.hpp"
#include "http/http_state.hpp"
#include "duckdb/common/pair.hpp"
#include "duckdb/common/unordered_map.hpp"
#include "duckdb/common/exception/http_exception.hpp"
#include "duckdb/main/client_data.hpp"
#include "http/http_metadata_cache.hpp"
#include "http/httpfs_client.hpp"
#include "http/http_request_session.hpp"

#include <functional>

namespace duckdb {

enum class HTTPReadConditionType : uint8_t { NONE, ETAG, GCS_GENERATION_MATCH };

struct HTTPReadCondition {
	HTTPReadConditionType type = HTTPReadConditionType::NONE;
	string value;
};

struct HTTPReadConfig {
	//! Selected object version, independent of live-object preconditions
	HTTPObjectVersion object_version;
	HTTPReadCondition condition;
	string etag;
	bool validate_etag = false;
	bool auto_fallback_to_full_download = false;
};

struct HTTPRequestTarget {
	string http_url;
	string display_url;
};

struct HTTPResultBase {
	//! Null when a previous probe already ruled out range requests.
	unique_ptr<HTTPResponse> response;
	//! Range validation failed without a request error, or a previous probe already ruled out ranges.
	bool range_not_supported = false;
};

struct HTTPRequestResult : public HTTPResultBase {
	//! Snapshot selected for the final request attempt.
	CapturedHTTPRequestSnapshot captured;
	//! Provider-selected path for diagnostics.
	string display_url;
};

class RangeRequestNotSupportedException {
public:
	//! Use Throw because DuckDB cannot catch this type when it is thrown directly
	explicit RangeRequestNotSupportedException() = delete;

public:
	[[noreturn]] static void Throw(const string &display_url);

public:
	static constexpr const char *MESSAGE =
	    "Content-Length from server mismatches requested range, server may not support range requests. You can try to "
	    "resolve this by enabling `SET force_download=true`";
};

class HTTPFileSystem;
class S3FileSystem;

class HTTPFileHandle : public FileHandle {
	friend class HTTPFileSystem;
	friend class S3FileSystem;

public:
	HTTPFileHandle(BaseFileSystem &fs, const OpenFileInfo &file, FileOpenFlags flags,
	               shared_ptr<HTTPRequestSession> request_session, HTTPObjectVersion object_version = {});
	~HTTPFileHandle() override;

public:
	//! Two-phase construction allows subclasses to customize setup
	virtual void Initialize(const OpenFileInfo &file, optional_ptr<FileOpener> opener);
	enum class ExclusiveCreateCheck : uint8_t { MISSING, EXISTS };
	//! Opening with FILE_FLAGS_EXCLUSIVE_CREATE: instead of Initialize, whether the file exists now (throws if that
	//! cannot be checked)
	virtual ExclusiveCreateCheck InitializeExclusiveCreate(const OpenFileInfo &file, optional_ptr<FileOpener> opener);
	//! The path as error messages show it (without credentials in the URL)
	virtual string GetDisplayPath() const;
	const HTTPReadConfig &GetReadConfig() const;
	const HTTPObjectVersion &GetObjectVersion() const;

	//! Record a completed range request in the network throughput estimate
	void RecordNetworkSample(double total_seconds, idx_t bytes, bool sample_has_ttfb, double ttfb_seconds)
	    DUCKDB_EXCLUDES(network_estimator_lock);
	//! Expose the network estimate to the prefetch cost model
	bool GetNetworkThroughputEstimate(NetworkThroughputEstimate &result) DUCKDB_EXCLUDES(network_estimator_lock);
	void ApplyCachePolicy(const HTTPResponse &response, timestamp_t request_time, timestamp_t response_time)
	    DUCKDB_EXCLUDES(cache_policy_lock);
	optional<timestamp_t> GetCacheValidUntil() const DUCKDB_EXCLUDES(cache_policy_lock);
	bool CanReuseCachedData() const DUCKDB_EXCLUDES(cache_policy_lock);
	void Close() override;

protected:
	virtual shared_ptr<const HTTPRequestSnapshot> CreateRequestSnapshot(const HTTPFSParams &params) const;
	virtual HTTPReadConfig BuildReadConfig() const;
	virtual HTTPObjectVersion ReadObjectVersion(const HTTPHeaders &headers) const;
	//! Discover file metadata, retaining the request outcome if a full download is needed.
	HTTPRequestResult LoadFileInfo();
	void InitializeLogger(FileOpener &opener);

	virtual void InitializeFromCacheEntry(const HTTPMetadataCacheEntry &cache_entry) DUCKDB_EXCLUDES(cache_policy_lock);
	virtual HTTPMetadataCacheEntry GetCacheEntry() const;

private:
	void FinalizeReadConfig();
	bool TryLoadFileInfoWithoutRequest();
	HTTPRequestResult RequestFileInfo(HTTPFileSystem &file_system, timestamp_t &request_time,
	                                  timestamp_t &response_time);
	HTTPRequestResult RetryFileInfoWithRange(HTTPFileSystem &file_system, timestamp_t &request_time,
	                                         timestamp_t &response_time);
	HTTPMetadataCacheEntry ReadFileInfo(const HTTPResponse &response, timestamp_t request_time,
	                                    timestamp_t response_time);
	void InitializeRequestState(const OpenFileInfo &file, optional_ptr<FileOpener> opener);
	bool TryInitializeRead(HTTPFileSystem &file_system, optional_ptr<HTTPMetadataCache> cache,
	                       bool &should_write_cache);
	void InitializeFileInfo(HTTPFileSystem &file_system, optional_ptr<HTTPMetadataCache> cache,
	                        bool should_write_cache);

	mutable annotated_mutex cache_policy_lock;
	//! Freshness deadline (exclusive) derived from HTTP caching headers (Cache-Control/Expires).
	//! Unset means no freshness information; positive/negative infinity mean always valid/invalid.
	//! Used to bound how long cached file data may be served.
	optional<timestamp_t> cache_valid_until DUCKDB_GUARDED_BY(cache_policy_lock);

public:
	shared_ptr<HTTPRequestSession> request_session;

	//! File metadata
	FileOpenFlags flags;
	idx_t length;
	timestamp_t last_modified;
	string etag;
	bool force_full_download;
	bool initialized = false;
	bool auto_fallback_to_full_file_download = true;
	bool write_overwrite_mode = false;
	//! Set when opened with FILE_FLAGS_NULL_IF_NOT_EXISTS and the server answered 404
	bool file_not_found = false;

	//! Per-path state shared by all handles in this query
	shared_ptr<HTTPFileState> file_state;
	optional_ptr<Allocator> buffer_allocator;

private:
	//! Sequential read/write position
	mutable annotated_mutex cursor_mutex;
	idx_t file_offset DUCKDB_GUARDED_BY(cursor_mutex);

	//! Captured metadata and finalized read state
	HTTPObjectVersion object_version;
	HTTPReadConfig read_config;
	bool read_config_initialized = false;

	//! Network throughput estimate
	mutable annotated_mutex network_estimator_lock;
	double tp_latency_seconds DUCKDB_GUARDED_BY(network_estimator_lock) = 0;
	double tp_bandwidth_bps DUCKDB_GUARDED_BY(network_estimator_lock) = 0;
	idx_t tp_sample_count DUCKDB_GUARDED_BY(network_estimator_lock) = 0;
	static constexpr idx_t MIN_BANDWIDTH_SAMPLE_BYTES = 1 << 16;
};

class HTTPFileSystem : public BaseFileSystem {
public:
	static bool TryParseLastModifiedTime(const string &timestamp, timestamp_t &result);
	//! Compute the freshness deadline (exclusive) from HTTP caching headers (RFC 9111): Cache-Control max-age,
	//! falling back to Expires relative to Date (or receipt time when Date is absent), adjusted by the response's age.
	//! Unset if no freshness lifetime is provided.
	static optional<timestamp_t> ComputeCacheValidUntil(const HTTPHeaders &headers, timestamp_t request_time,
	                                                    timestamp_t response_time);

	//! FileSystem overrides.
	vector<OpenFileInfo> Glob(const string &path, FileOpener *opener) override;

	void Read(FileHandle &handle, void *buffer, int64_t nr_bytes, idx_t location) override;
	int64_t Read(FileHandle &handle, void *buffer, int64_t nr_bytes) override;
	void Write(FileHandle &handle, void *buffer, int64_t nr_bytes, idx_t location) override;
	int64_t Write(FileHandle &handle, void *buffer, int64_t nr_bytes) override;
	void FileSync(FileHandle &handle) override;
	int64_t GetFileSize(FileHandle &handle) override;
	timestamp_t GetLastModifiedTime(FileHandle &handle) override;
	string GetVersionTag(FileHandle &handle) override;
	optional<timestamp_t> GetCacheValidUntil(FileHandle &handle) override;
	FileMetadata Stats(FileHandle &handle) override;
	bool FileExists(const string &filename, optional_ptr<FileOpener> opener) override;
	void Seek(FileHandle &handle, idx_t location) override;
	idx_t SeekPosition(FileHandle &handle) override;
	bool CanHandleFile(const string &fpath) override;
	bool CanSeek() override;
	bool OnDiskFile(FileHandle &handle) override;
	bool TryGetNetworkThroughput(FileHandle &handle, NetworkThroughputEstimate &result) override;
	bool IsPipe(const string &filename, optional_ptr<FileOpener> opener) override;
	string GetName() const override;
	string PathSeparator(const string &path) override;

	optional_ptr<HTTPMetadataCache> GetGlobalCache();
	//! Format a HEAD or GET failure using its retained request context.
	virtual HTTPException GetHTTPError(const HTTPRequestResult &result, RequestType request_type);
	//! Report a response the caller has already rejected.
	[[noreturn]] void ThrowRequestError(const HTTPRequestResult &result, RequestType request_type);
	//! The error when the HEAD of an exclusive create answers neither 200 nor 404
	virtual HTTPException GetExclusiveCreateCheckError(const HTTPRequestResult &result);

	//! HTTP request overrides
	virtual HTTPRequestResult HeadRequest(FileHandle &handle, const string &url, HTTPHeaders header_map);
	//! GET exactly buffer_out_len bytes from the URL
	virtual HTTPRequestResult GetRangeRequest(FileHandle &handle, string url, HTTPHeaders header_map,
	                                          const HTTPReadConfig &read_config, idx_t file_offset,
	                                          data_ptr_t buffer_out, idx_t buffer_out_len);
	//! GET the complete file without a range
	virtual HTTPRequestResult GetRequest(FileHandle &handle, string url, HTTPHeaders header_map,
	                                     const HTTPReadConfig &read_config, CachedFileDownload &download);
	virtual unique_ptr<HTTPResponse> DeleteRequest(FileHandle &handle, const string &url, HTTPHeaders header_map);
	//! Fully download a file, or wait for an in-progress download of the same path
	unique_ptr<CachedFileHandle> FullDownload(HTTPFileHandle &handle, const HTTPReadConfig &read_config,
	                                          bool &should_write_cache);

protected:
	using HTTPSendCallback = std::function<unique_ptr<HTTPResponse>(BaseRequest &)>;

	//! FileSystem extension points used by HTTP handle setup.
	unique_ptr<FileHandle> OpenFileExtended(const OpenFileInfo &file, FileOpenFlags flags,
	                                        optional_ptr<FileOpener> opener) override;
	bool SupportsOpenFileExtended() const override;
	virtual unique_ptr<HTTPFileHandle> CreateHandle(const OpenFileInfo &file, FileOpenFlags flags,
	                                                optional_ptr<FileOpener> opener);

	//! Internal read helpers.
	bool TryRangeRequest(FileHandle &handle, const string &url, const HTTPHeaders &header_map,
	                     const HTTPReadConfig &read_config, idx_t file_offset, data_ptr_t buffer_out,
	                     idx_t buffer_out_len);
	bool ReadAt(FileHandle &handle, data_ptr_t buffer, idx_t read_size, idx_t location,
	            const HTTPReadConfig &read_config);
	void ReadAtWithFallback(FileHandle &handle, data_ptr_t buffer, idx_t read_size, idx_t location,
	                        const HTTPReadConfig &read_config);

	//! Resolve the transport URL and diagnostic path before sending a request.
	virtual HTTPRequestTarget ResolveRequestTarget(FileHandle &handle, const string &url);

	//! Shared request runners used by subclasses with custom request setup
	static unique_ptr<HTTPResponse> RunHeadRequest(const HTTPRequestTarget &target, const HTTPHeaders &header_map,
	                                               HTTPFSParams &http_params, const HTTPSendCallback &send_request);
	static unique_ptr<HTTPResponse> RunDeleteRequest(const HTTPRequestTarget &target, const HTTPHeaders &header_map,
	                                                 HTTPFSParams &http_params, const HTTPSendCallback &send_request);
	static unique_ptr<HTTPResponse> RunPostRequest(const HTTPRequestTarget &target, const HTTPHeaders &header_map,
	                                               HTTPFSParams &http_params, string &result,
	                                               const_data_ptr_t buffer_in, idx_t buffer_in_len,
	                                               const HTTPSendCallback &send_request);
	static unique_ptr<HTTPResponse> RunPutRequest(const HTTPRequestTarget &target, const HTTPHeaders &header_map,
	                                              HTTPFSParams &http_params, const_data_ptr_t buffer_in,
	                                              idx_t buffer_in_len, const string &content_type,
	                                              const HTTPSendCallback &send_request);
	unique_ptr<HTTPResponse> RunGetRequest(HTTPFileHandle &handle, const HTTPRequestTarget &target,
	                                       const HTTPHeaders &header_map, HTTPFSParams &http_params,
	                                       const HTTPReadConfig &read_config, CachedFileDownload &download,
	                                       const HTTPSendCallback &send_request);
	HTTPResultBase RunGetRangeRequest(HTTPFileHandle &handle, const HTTPRequestTarget &target,
	                                  const HTTPHeaders &header_map, HTTPFSParams &http_params,
	                                  const HTTPReadConfig &read_config, idx_t file_offset, data_ptr_t buffer_out,
	                                  idx_t buffer_out_len, const HTTPSendCallback &send_request);

	//! Read consistency validation and stale metadata invalidation
	virtual void ValidateResponseVersion(HTTPFileHandle &handle, const HTTPRequestTarget &target,
	                                     const HTTPReadConfig &read_config, const HTTPResponse &response);
	void EraseGlobalCacheEntry(const string &path) DUCKDB_EXCLUDES(global_cache_lock);

private:
	void ValidateCachedFile(HTTPFileHandle &handle, const HTTPReadConfig &read_config, const CachedFileHandle &cached);
	void ThrowIfReadConditionFailed(HTTPFileHandle &handle, const HTTPReadConfig &read_config,
	                                const HTTPRequestResult &result);

private:
	//! Global metadata cache
	mutable annotated_mutex global_cache_lock;
	unique_ptr<HTTPMetadataCache> global_metadata_cache DUCKDB_GUARDED_BY(global_cache_lock);
};

} // namespace duckdb
