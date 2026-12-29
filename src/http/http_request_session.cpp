#include "http/http_request_session.hpp"

#include "duckdb/common/file_lookup_info.hpp"
#include "duckdb/main/context.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/settings.hpp"
#include "http/http_state.hpp"

namespace duckdb {

void HTTPFileOptions::Initialize(Context &context) {
	context.TryGetCurrentSetting("force_download", force_download);
	context.TryGetCurrentSetting("force_download_threshold", force_download_threshold);
	context.TryGetCurrentSetting("auto_fallback_to_full_download", auto_fallback_to_full_download);
	context.TryGetCurrentSetting("hf_max_per_page", hf_max_per_page);
	context.TryGetCurrentSetting("unsafe_disable_etag_checks", unsafe_disable_etag_checks);
	context.TryGetCurrentSetting("s3_version_id_pinning", s3_version_id_pinning);
	Value external_cache_enabled;
	if (context.IsClient() &&
	    context.TryGetCurrentUserSetting(EnableExternalFileCacheSetting::SettingIndex, external_cache_enabled) &&
	    external_cache_enabled.GetValue<bool>()) {
		override_response_cache_policy = true;
	}
}

static HTTPFSParams FinalizeSnapshotParams(const HTTPFSParams &params) {
	auto result = params;
	result.RefreshTransportReuseDomain();
	return result;
}

HTTPRequestSnapshot::HTTPRequestSnapshot(const HTTPFSParams &params, const HTTPFileOptions &file_options_p,
                                         HTTPRequestSnapshotType type_p)
    : type(type_p), params(FinalizeSnapshotParams(params)), file_options(file_options_p) {
}

HTTPRequestSnapshot::~HTTPRequestSnapshot() = default;

HTTPSessionRequest HTTPRequestSnapshot::CreateRequest(HTTPHeaders headers) const {
	auto request_params = make_uniq<HTTPFSParams>(params);
	HTTPConfiguredHeaders configured_headers {std::move(request_params->user_agent),
	                                          std::move(request_params->extra_headers)};
	request_params->user_agent.clear();
	request_params->extra_headers.clear();
	if (!configured_headers.user_agent.empty()) {
		// Use the configured User-Agent only if the request has none.
		// An entry in extra_headers takes precedence over both.
		headers.InsertIfAbsent("User-Agent", configured_headers.user_agent);
	}
	for (const auto &header : configured_headers.extra_headers) {
		headers.Set(header.first, header.second);
	}
	return {std::move(headers), std::move(request_params), std::move(configured_headers)};
}

HTTPRequestSession::HTTPRequestSession(shared_ptr<const HTTPRequestSnapshot> snapshot_p)
    : current_snapshot(std::move(snapshot_p)) {
	D_ASSERT(current_snapshot);
}

HTTPRequestSession::HTTPRequestSession(HTTPTransportManager::Session transport_session_p,
                                       shared_ptr<const HTTPRequestSnapshot> snapshot_p)
    : current_snapshot(std::move(snapshot_p)),
      transport_session(make_uniq<HTTPTransportManager::Session>(std::move(transport_session_p))) {
	D_ASSERT(current_snapshot);
}

shared_ptr<HTTPRequestSession> HTTPRequestSession::Create(Context &context, optional_ptr<FileLookupInfo> info) {
	auto transport_session =
	    DBConfig::GetConfig(context.GetDatabase()).GetHTTPTransportManager().CreateSession(context, info);
	HTTPFileOptions file_options;
	file_options.Initialize(context);
	auto snapshot =
	    make_shared_ptr<HTTPRequestSnapshot>(transport_session.Parameters().Cast<HTTPFSParams>(), file_options);
	return make_shared_ptr<HTTPRequestSession>(std::move(transport_session), std::move(snapshot));
}

CapturedHTTPRequestSnapshot HTTPRequestSession::Capture() const {
	annotated_lock_guard<annotated_mutex> guard(lock);
	return {current_snapshot};
}

HTTPRequestSnapshotPublication HTTPRequestSession::TryPublish(const shared_ptr<const HTTPRequestSnapshot> &expected,
                                                              shared_ptr<const HTTPRequestSnapshot> replacement) {
	D_ASSERT(replacement);
	annotated_lock_guard<annotated_mutex> guard(lock);
	if (current_snapshot != expected) {
		return {{current_snapshot}, false};
	}
	current_snapshot = std::move(replacement);
	return {{current_snapshot}, true};
}

unique_ptr<HTTPResponse> HTTPRequestSession::Request(BaseRequest &request) {
	if (transport_session) {
		return transport_session->Request(request);
	}
	return request.params.http_util.Request(request);
}

void HTTPRequestSession::InvalidateConnections() noexcept {
	if (transport_session) {
		transport_session->Invalidate();
	}
}

} // namespace duckdb
