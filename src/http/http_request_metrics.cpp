#include "http/http_request_metrics.hpp"

#include "http/http_state.hpp"
#include "http/httpfs_client.hpp"

#include "duckdb/main/http/http_util.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/main/profiler/metric_info.hpp"
#include "duckdb/main/query_profiler.hpp"

namespace duckdb {

static constexpr idx_t KIB = 1024;
static constexpr idx_t MIB = 1024 * KIB;
static constexpr idx_t MILLISECOND = 1000000;
static constexpr idx_t SECOND = 1000 * MILLISECOND;

// The bucket names start with the position of the bucket, so that the profile lists them in order
const HTTPRequestMetrics::Bucket HTTPRequestMetrics::SIZE_BUCKETS[SIZE_BUCKET_COUNT] = {
    {"httpfs.get_size.0_le_4kib", "GET requests that received up to 4 KiB", 4 * KIB},
    {"httpfs.get_size.1_le_16kib", "GET requests that received more than 4 KiB and up to 16 KiB", 16 * KIB},
    {"httpfs.get_size.2_le_64kib", "GET requests that received more than 16 KiB and up to 64 KiB", 64 * KIB},
    {"httpfs.get_size.3_le_256kib", "GET requests that received more than 64 KiB and up to 256 KiB", 256 * KIB},
    {"httpfs.get_size.4_le_1mib", "GET requests that received more than 256 KiB and up to 1 MiB", MIB},
    {"httpfs.get_size.5_le_4mib", "GET requests that received more than 1 MiB and up to 4 MiB", 4 * MIB},
    {"httpfs.get_size.6_le_16mib", "GET requests that received more than 4 MiB and up to 16 MiB", 16 * MIB},
    {"httpfs.get_size.7_le_64mib", "GET requests that received more than 16 MiB and up to 64 MiB", 64 * MIB},
    {"httpfs.get_size.8_gt_64mib", "GET requests that received more than 64 MiB", 0}};

const HTTPRequestMetrics::Bucket HTTPRequestMetrics::TIME_BUCKETS[TIME_BUCKET_COUNT] = {
    {"httpfs.get_time.0_le_1ms", "GET requests that took up to 1 millisecond", MILLISECOND},
    {"httpfs.get_time.1_le_4ms", "GET requests that took more than 1 and up to 4 milliseconds", 4 * MILLISECOND},
    {"httpfs.get_time.2_le_16ms", "GET requests that took more than 4 and up to 16 milliseconds", 16 * MILLISECOND},
    {"httpfs.get_time.3_le_64ms", "GET requests that took more than 16 and up to 64 milliseconds", 64 * MILLISECOND},
    {"httpfs.get_time.4_le_256ms", "GET requests that took more than 64 and up to 256 milliseconds", 256 * MILLISECOND},
    {"httpfs.get_time.5_le_1s", "GET requests that took more than 256 milliseconds and up to 1 second", SECOND},
    {"httpfs.get_time.6_le_4s", "GET requests that took more than 1 and up to 4 seconds", 4 * SECOND},
    {"httpfs.get_time.7_gt_4s", "GET requests that took more than 4 seconds", 0}};

void HTTPRequestMetrics::Register(ExtensionLoader &loader) {
	for (auto &bucket : SIZE_BUCKETS) {
		loader.RegisterMetric({bucket.name, "uint64", bucket.description, "requests"});
	}
	for (auto &bucket : TIME_BUCKETS) {
		loader.RegisterMetric({bucket.name, "uint64", bucket.description, "requests"});
	}
	loader.RegisterMetric(
	    {RETRIES, "uint64", "Requests of any method sent again after an earlier attempt", "requests"});
}

const char *HTTPRequestMetrics::SizeBucketName(idx_t index) {
	return SIZE_BUCKETS[index].name;
}

const char *HTTPRequestMetrics::TimeBucketName(idx_t index) {
	return TIME_BUCKETS[index].name;
}

idx_t HTTPRequestMetrics::FindBucket(const Bucket *buckets, idx_t count, idx_t value) {
	for (idx_t i = 0; i + 1 < count; i++) {
		if (value <= buckets[i].upper_bound) {
			return i;
		}
	}
	return count - 1;
}

optional_ptr<HTTPRequestMetrics> HTTPRequestMetrics::GetMetrics(BaseRequest &request) {
	auto params = dynamic_cast<HTTPFSParams *>(&request.params);
	if (!params || !params->state) {
		return nullptr;
	}
	return params->state->GetRequestMetrics();
}

void HTTPRequestMetrics::RecordGet(idx_t bytes, idx_t elapsed_ns) {
	size_counts[FindBucket(SIZE_BUCKETS, SIZE_BUCKET_COUNT, bytes)].fetch_add(1, std::memory_order_relaxed);
	time_counts[FindBucket(TIME_BUCKETS, TIME_BUCKET_COUNT, elapsed_ns)].fetch_add(1, std::memory_order_relaxed);
}

void HTTPRequestMetrics::RecordAttempt(BaseRequest &request, optional_ptr<HTTPResponse> response) {
	if (request.type != RequestType::GET_REQUEST || !response || response->HasRequestError()) {
		return;
	}
	if (response->status != HTTPStatusCode::OK_200 && response->status != HTTPStatusCode::PartialContent_206) {
		return;
	}
	auto metrics = GetMetrics(request);
	if (!metrics) {
		return;
	}
	// the httplib client does not count the bytes of a body it reads as a whole
	auto bytes = request.bytes_received;
	if (bytes == 0) {
		bytes = response->body.size();
	}
	if (response->HasHeader("Content-Length")) {
		try {
			// a transfer that a handler stopped early, as for a server that ignores the Range header, is not a GET
			if (bytes < NumericCast<idx_t>(std::stoull(response->GetHeaderValue("Content-Length")))) {
				return;
			}
		} catch (const std::exception &) {
			// a Content-Length that is not a number says nothing about the transfer
		}
	}
	auto elapsed_ns = TimePoint::ElapsedNanos(request.request_monotonic_start, request.request_monotonic_end);
	metrics->RecordGet(bytes, NumericCast<idx_t>(MaxValue<int64_t>(elapsed_ns, 0)));
}

void HTTPRequestMetrics::RecordRetry(BaseRequest &request) {
	auto metrics = GetMetrics(request);
	if (metrics) {
		metrics->retry_count.fetch_add(1, std::memory_order_relaxed);
	}
}

idx_t HTTPRequestMetrics::GetSizeCount(idx_t bucket) const {
	return size_counts[bucket].load(std::memory_order_relaxed);
}

idx_t HTTPRequestMetrics::GetTimeCount(idx_t bucket) const {
	return time_counts[bucket].load(std::memory_order_relaxed);
}

void HTTPRequestMetrics::Flush(ClientContext &context) {
	auto &profiler = QueryProfiler::Get(context);
	for (idx_t i = 0; i < SIZE_BUCKET_COUNT; i++) {
		auto count = size_counts[i].exchange(0, std::memory_order_relaxed);
		if (count > 0 && profiler.MetricIsTracked(SIZE_BUCKETS[i].name)) {
			profiler.AddToMetricCounter(SIZE_BUCKETS[i].name, count);
		}
	}
	for (idx_t i = 0; i < TIME_BUCKET_COUNT; i++) {
		auto count = time_counts[i].exchange(0, std::memory_order_relaxed);
		if (count > 0 && profiler.MetricIsTracked(TIME_BUCKETS[i].name)) {
			profiler.AddToMetricCounter(TIME_BUCKETS[i].name, count);
		}
	}
	auto retries = retry_count.exchange(0, std::memory_order_relaxed);
	if (retries > 0 && profiler.MetricIsTracked(RETRIES)) {
		profiler.AddToMetricCounter(RETRIES, retries);
	}
}

void HTTPRequestMetrics::Reset() {
	for (auto &count : size_counts) {
		count.store(0, std::memory_order_relaxed);
	}
	for (auto &count : time_counts) {
		count.store(0, std::memory_order_relaxed);
	}
	retry_count.store(0, std::memory_order_relaxed);
}

} // namespace duckdb
