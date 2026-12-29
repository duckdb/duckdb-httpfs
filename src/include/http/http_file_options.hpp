#pragma once

#include "duckdb/common/common.hpp"

namespace duckdb {

class Context;

struct HTTPFileOptions {
	void Initialize(Context &context);

	static constexpr uint64_t DEFAULT_HF_MAX_PER_PAGE = 0;
	static constexpr bool DEFAULT_FORCE_DOWNLOAD = false;
	static constexpr bool AUTO_FALLBACK_TO_FULL_DOWNLOAD = true;

	bool force_download = DEFAULT_FORCE_DOWNLOAD;
	idx_t force_download_threshold = 0;
	bool auto_fallback_to_full_download = AUTO_FALLBACK_TO_FULL_DOWNLOAD;
	idx_t hf_max_per_page = DEFAULT_HF_MAX_PER_PAGE;
	bool unsafe_disable_etag_checks {false};
	bool s3_version_id_pinning {false};
	//! Ignore response freshness when validation is disabled or legacy cache reuse is requested.
	bool override_response_cache_policy {false};
};

} // namespace duckdb
