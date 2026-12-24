#pragma once

#include "duckdb/common/atomic.hpp"
#include "duckdb/common/common.hpp"
#include "duckdb/common/optional_ptr.hpp"

namespace duckdb {

class ClientContext;
class ExtensionLoader;
struct HTTPResponse;
struct BaseRequest;

//! Counts the GET requests of a query by size and by time, and the requests sent again, for the query profile
class HTTPRequestMetrics {
public:
	static constexpr idx_t SIZE_BUCKET_COUNT = 9;
	static constexpr idx_t TIME_BUCKET_COUNT = 8;
	static constexpr const char *RETRIES = "httpfs.retries";

	static void Register(ExtensionLoader &loader);
	static const char *SizeBucketName(idx_t index);
	static const char *TimeBucketName(idx_t index);
	//! Records one attempt of a request; a GET that completed with a 200 or 206 goes in a size and a time bucket
	static void RecordAttempt(BaseRequest &request, optional_ptr<HTTPResponse> response);
	//! Records that an attempt of a request is sent again
	static void RecordRetry(BaseRequest &request);

	idx_t GetSizeCount(idx_t bucket) const;
	idx_t GetTimeCount(idx_t bucket) const;
	//! Adds the counts to the profile of the statement that ends
	void Flush(ClientContext &context);
	void Reset();

private:
	struct Bucket {
		const char *name;
		const char *description;
		//! Zero for the last bucket
		idx_t upper_bound;
	};

	static idx_t FindBucket(const Bucket *buckets, idx_t count, idx_t value);
	static optional_ptr<HTTPRequestMetrics> GetMetrics(BaseRequest &request);
	void RecordGet(idx_t bytes, idx_t elapsed_ns);

	static const Bucket SIZE_BUCKETS[SIZE_BUCKET_COUNT];
	static const Bucket TIME_BUCKETS[TIME_BUCKET_COUNT];

	atomic<idx_t> size_counts[SIZE_BUCKET_COUNT] = {};
	atomic<idx_t> time_counts[TIME_BUCKET_COUNT] = {};
	atomic<idx_t> retry_count {0};
};

} // namespace duckdb
