#include "http/httpfs.hpp"

#include "duckdb/common/error_data.hpp"
#include "duckdb/common/exception/http_exception.hpp"
#include "duckdb/common/helper.hpp"
#include "duckdb/common/types/time.hpp"
#include "duckdb/logging/logger.hpp"
#include "duckdb/main/http/http_retry_budget.hpp"

namespace duckdb {

static string StripETagQuotes(const string &etag) {
	if (etag.size() >= 2 && etag.front() == '"' && etag.back() == '"') {
		return etag.substr(1, etag.size() - 2);
	}
	return etag;
}

static void ApplyReadCondition(HTTPHeaders &headers, const HTTPReadConfig &read_config) {
	if (read_config.condition.type == HTTPReadConditionType::ETAG) {
		headers.Set("If-Match", read_config.condition.value);
	}
}

static HTTPHeaders RemoveRangeHeader(const HTTPHeaders &headers) {
	auto result = headers;
	result.RemoveAll("Range");
	return result;
}

static HTTPHeaders PrepareFullGetHeaders(const HTTPHeaders &headers, const HTTPReadConfig &read_config) {
	auto result = RemoveRangeHeader(headers);
	ApplyReadCondition(result, read_config);
	return result;
}

unique_ptr<HTTPResponse> HTTPFileSystem::RunHeadRequest(const HTTPRequestTarget &target, const HTTPHeaders &header_map,
                                                        HTTPFSParams &http_params,
                                                        const HTTPSendCallback &send_request) {
	auto request_headers = RemoveRangeHeader(header_map);
	http_params.extra_headers.erase("Range");
	HeadRequestInfo head_request(target.http_url, request_headers, http_params);
	head_request.try_request = true;
	return send_request(head_request);
}

unique_ptr<HTTPResponse> HTTPFileSystem::RunDeleteRequest(const HTTPRequestTarget &target,
                                                          const HTTPHeaders &header_map, HTTPFSParams &http_params,
                                                          const HTTPSendCallback &send_request) {
	DeleteRequestInfo delete_request(target.http_url, header_map, http_params);
	return send_request(delete_request);
}

unique_ptr<HTTPResponse> HTTPFileSystem::RunPostRequest(const HTTPRequestTarget &target, const HTTPHeaders &header_map,
                                                        HTTPFSParams &http_params, string &buffer_out,
                                                        const_data_ptr_t buffer_in, idx_t buffer_in_len,
                                                        const HTTPSendCallback &send_request) {
	PostRequestInfo post_request(target.http_url, header_map, http_params, buffer_in, buffer_in_len);
	auto result = send_request(post_request);
	buffer_out = std::move(post_request.buffer_out);
	return result;
}

unique_ptr<HTTPResponse> HTTPFileSystem::RunPutRequest(const HTTPRequestTarget &target, const HTTPHeaders &header_map,
                                                       HTTPFSParams &http_params, const_data_ptr_t buffer_in,
                                                       idx_t buffer_in_len, const string &content_type,
                                                       const HTTPSendCallback &send_request) {
	PutRequestInfo put_request(target.http_url, header_map, http_params, buffer_in, buffer_in_len, content_type);
	return send_request(put_request);
}

unique_ptr<HTTPResponse> HTTPFileSystem::RunGetRequest(HTTPFileHandle &hfh, const HTTPRequestTarget &target,
                                                       const HTTPHeaders &header_map, HTTPFSParams &http_params,
                                                       const HTTPReadConfig &read_config, CachedFileDownload &download,
                                                       const HTTPSendCallback &send_request) {
	auto request_headers = PrepareFullGetHeaders(header_map, read_config);
	http_params.extra_headers.erase("Range");
	const auto request_time = Timestamp::GetCurrentTimestamp();
	GetRequestInfo get_request(
	    target.http_url, request_headers, http_params,
	    [&](const HTTPResponse &response) {
		    if (static_cast<int>(response.status) >= 400) {
			    return true;
		    }
		    if (static_cast<int>(response.status) < 300) {
			    ValidateResponseVersion(hfh, target, read_config, response);
			    hfh.ApplyCachePolicy(response, request_time, Timestamp::GetCurrentTimestamp());
		    }
		    download.Reset();
		    optional_idx content_length;
		    if (response.HasHeader("Content-Length")) {
			    try {
				    content_length = std::stoull(response.GetHeaderValue("Content-Length"));
			    } catch (const std::exception &) {
				    // Grow the buffer incrementally when Content-Length is not numeric.
			    }
		    }
		    if (content_length.IsValid() && content_length.GetIndex() > 0) {
			    download.Reserve(content_length.GetIndex());
		    }
		    return true;
	    },
	    [&](const_data_ptr_t data, idx_t data_length) {
		    download.Append(data, data_length);
		    return true;
	    });

	// Return failed responses so callers can handle repairs and report errors.
	get_request.try_request = true;
	return send_request(get_request);
}

struct HTTPRangeRequestContext {
public:
	HTTPRangeRequestContext(HTTPFileHandle &handle_p, string display_url_p, string range_expression_p,
	                        data_ptr_t buffer_out_p, idx_t buffer_out_len_p, RangeRequestState::Guard &range_request_p,
	                        std::function<void(const HTTPResponse &)> validate_response_p)
	    : handle(handle_p), display_url(std::move(display_url_p)), range_expression(std::move(range_expression_p)),
	      buffer_out(buffer_out_p), buffer_out_len(buffer_out_len_p), range_request(range_request_p),
	      validate_response(std::move(validate_response_p)) {
	}

public:
	bool HandleResponse(const HTTPResponse &response) {
		if (static_cast<int>(response.status) >= 300) {
			return true;
		}

		out_offset = 0;
		validate_response(response);
		if (!ValidateContentLength(response)) {
			return false;
		}
		if (response.status == HTTPStatusCode::PartialContent_206) {
			range_request.MarkSupported();
		}
		return true;
	}

	bool HandleContent(const_data_ptr_t data, idx_t data_length) {
		if (!buffer_out) {
			return true;
		}
		if (out_offset > buffer_out_len || data_length > buffer_out_len - out_offset) {
			throw HTTPException("Server sent back more data than expected, `SET force_download=true` might "
			                    "help in this case");
		}
		memcpy(buffer_out + out_offset, data, data_length);
		out_offset += data_length;
		return true;
	}

	//! The same request is sent again: forget what the previous response said about the range
	void BeginAttempt() {
		attempt_range_ignored = false;
	}
	//! Whether the server answered this attempt's range with a different length, e.g. 200 and the full body
	bool AttemptRangeIgnored() const {
		return attempt_range_ignored;
	}
	idx_t ReceivedContentLength() const {
		return received_content_length;
	}

	HTTPResultBase Finalize(unique_ptr<HTTPResponse> response_p, const GetRequestInfo &request) {
		HTTPResultBase result {std::move(response_p)};
		auto &response = result.response;
		// An earlier attempt had the range ignored: unless the last one succeeded, fall back
		if (attempt_range_ignored || (any_attempt_range_ignored && !IsSuccessfulResponse(response))) {
			range_request.MarkNotSupported();
			result.range_not_supported = true;
			return result;
		}
		if (response && response->HasRequestError()) {
			return result;
		}
		ValidateReadLength(response);
		if (IsSuccessfulResponse(response)) {
			range_request.MarkSupported();
			RecordNetworkSample(request);
		}
		return result;
	}

private:
	bool ValidateContentLength(const HTTPResponse &response) {
		if (!response.HasHeader("Content-Length")) {
			return true;
		}
		try {
			auto content_length = NumericCast<idx_t>(stoull(response.GetHeaderValue("Content-Length")));
			if (content_length == buffer_out_len) {
				return true;
			}
			attempt_range_ignored = true;
			any_attempt_range_ignored = true;
			received_content_length = content_length;
			return false;
		} catch (const std::exception &) {
			// A malformed Content-Length cannot be used to validate range support.
			return true;
		}
	}

	void ValidateReadLength(const unique_ptr<HTTPResponse> &response) const {
		if (!response || response->HasRequestError() || !response->Success() || !buffer_out ||
		    out_offset == buffer_out_len) {
			return;
		}
		throw IOException("Short read for HTTP GET to '%s': requested range %s (%llu bytes), but received %llu bytes",
		                  display_url, range_expression, static_cast<uint64_t>(buffer_out_len),
		                  static_cast<uint64_t>(out_offset));
	}

	static bool IsSuccessfulResponse(const unique_ptr<HTTPResponse> &response) {
		return response && !response->HasRequestError() &&
		       (response->Success() || response->status == HTTPStatusCode::PartialContent_206 ||
		        response->status == HTTPStatusCode::Accepted_202);
	}

	void RecordNetworkSample(const GetRequestInfo &request) {
		const auto elapsed_nanos =
		    TimePoint::ElapsedNanos(request.request_monotonic_start, request.request_monotonic_end);
		const double total_seconds = elapsed_nanos > 0 ? static_cast<double>(elapsed_nanos) / 1e9 : 0;
		const idx_t bytes = request.bytes_received != 0 ? request.bytes_received : buffer_out_len;
		handle.RecordNetworkSample(total_seconds, bytes, request.have_time_to_fst_byte, request.time_to_fst_byte_sec);
	}

private:
	HTTPFileHandle &handle;
	const string display_url;
	const string range_expression;
	data_ptr_t buffer_out;
	const idx_t buffer_out_len;
	RangeRequestState::Guard &range_request;
	std::function<void(const HTTPResponse &)> validate_response;
	idx_t out_offset = 0;
	bool attempt_range_ignored = false;
	//! Whether any attempt of this read had the range ignored
	bool any_attempt_range_ignored = false;
	idx_t received_content_length = 0;
};

HTTPResultBase HTTPFileSystem::RunGetRangeRequest(HTTPFileHandle &hfh, const HTTPRequestTarget &target,
                                                  const HTTPHeaders &header_map, HTTPFSParams &http_params,
                                                  const HTTPReadConfig &read_config, idx_t file_offset,
                                                  data_ptr_t buffer_out, idx_t buffer_out_len,
                                                  const HTTPSendCallback &send_request,
                                                  optional_ptr<HTTPRetryBudget> retry_budget) {
	auto range_expr = "bytes=" + to_string(file_offset) + "-" + to_string(file_offset + buffer_out_len - 1);
	auto request_headers = header_map;
	request_headers.Set("Range", range_expr);
	ApplyReadCondition(request_headers, read_config);

	D_ASSERT(hfh.file_state);
	auto range_request = hfh.file_state->BeginRangeRequest(read_config.auto_fallback_to_full_download);
	if (range_request.Support() == RangeRequestSupport::NOT_SUPPORTED && read_config.auto_fallback_to_full_download) {
		HTTPResultBase result;
		result.range_not_supported = true;
		return result;
	}

	// Some servers (e.g. CDNs) ignore Range intermittently: retry before treating the file as not supporting it
	HTTPRetryBudget local_retry_budget(http_params);
	if (!retry_budget) {
		retry_budget = local_retry_budget;
	}
	auto request_time = Timestamp::GetCurrentTimestamp();
	HTTPRangeRequestContext context(hfh, target.display_url, range_expr, buffer_out, buffer_out_len, range_request,
	                                [&](const HTTPResponse &response) {
		                                ValidateResponseVersion(hfh, target, read_config, response);
		                                hfh.ApplyCachePolicy(response, request_time, Timestamp::GetCurrentTimestamp());
	                                });
	GetRequestInfo get_request(
	    target.http_url, request_headers, http_params,
	    [&](const HTTPResponse &response) { return context.HandleResponse(response); },
	    [&](const_data_ptr_t data, idx_t data_length) { return context.HandleContent(data, data_length); });
	get_request.try_request = true;
	get_request.retry_budget = retry_budget;
	unique_ptr<HTTPResponse> response;
	retry_budget->Run([&]() {
		request_time = Timestamp::GetCurrentTimestamp();
		context.BeginAttempt();
		response = send_request(get_request);
		if (!context.AttemptRangeIgnored()) {
			return HTTPRetryDecision::Finish();
		}
		if (hfh.logger) {
			DUCKDB_LOG_DEBUG(hfh.logger,
			                 "HTTP range request %s for file '%s' returned %llu bytes instead of %llu (HTTP %d)",
			                 range_expr, target.display_url, static_cast<uint64_t>(context.ReceivedContentLength()),
			                 static_cast<uint64_t>(buffer_out_len), static_cast<int>(response->status));
		}
		return HTTPRetryDecision::Retry();
	});
	return context.Finalize(std::move(response), get_request);
}

HTTPRequestTarget HTTPFileSystem::ResolveRequestTarget(FileHandle &, const string &url) {
	return {url, url};
}

HTTPRequestResult HTTPFileSystem::HeadRequest(FileHandle &handle, const string &url, HTTPHeaders header_map) {
	auto &hfh = handle.Cast<HTTPFileHandle>();
	auto target = ResolveRequestTarget(handle, url);
	auto captured = hfh.request_session->Capture();
	auto session_request = captured.snapshot->CreateRequest(std::move(header_map));
	auto response = RunHeadRequest(target, session_request.headers, *session_request.params,
	                               [&](BaseRequest &request) { return hfh.request_session->Request(request); });
	return {{std::move(response)}, std::move(captured), std::move(target.display_url)};
}

unique_ptr<HTTPResponse> HTTPFileSystem::DeleteRequest(FileHandle &handle, const string &url, HTTPHeaders header_map) {
	auto &hfh = handle.Cast<HTTPFileHandle>();
	auto target = ResolveRequestTarget(handle, url);
	auto captured = hfh.request_session->Capture();
	auto session_request = captured.snapshot->CreateRequest(std::move(header_map));
	return RunDeleteRequest(target, session_request.headers, *session_request.params,
	                        [&](BaseRequest &request) { return hfh.request_session->Request(request); });
}

const char *HTTPFSUtil::GetRequestMethod(RequestType request_type) {
	switch (request_type) {
	case RequestType::GET_REQUEST:
		return "GET";
	case RequestType::PUT_REQUEST:
		return "PUT";
	case RequestType::HEAD_REQUEST:
		return "HEAD";
	case RequestType::DELETE_REQUEST:
		return "DELETE";
	case RequestType::POST_REQUEST:
		return "POST";
	case RequestType::OPTIONS_REQUEST:
		return "OPTIONS";
	}
	throw InternalException("Unsupported HTTP request type");
}

void HTTPFSUtil::ThrowIfRequestError(const HTTPResponse &response, RequestType request_type,
                                     const string &display_url) {
	if (!response.HasRequestError()) {
		return;
	}
	auto &request_error = response.GetRequestError();
	// Core may return a serialized exception instead of a transport error.
	const ErrorData error(request_error);
	if (error.Type() != ExceptionType::INVALID) {
		error.Throw();
	}
	throw IOException("%s error for HTTP %s to '%s'", request_error, GetRequestMethod(request_type), display_url);
}

HTTPException HTTPFSUtil::GetHTTPStatusError(const HTTPResponse &response, RequestType request_type,
                                             const string &operation, const string &display_url,
                                             const string &details) {
	D_ASSERT(!response.HasRequestError());
	// An out-of-range status can become INVALID without a request error.
	if (response.status == HTTPStatusCode::INVALID) {
		return HTTPException(response,
		                     "HTTP %s error %s '%s': no HTTP response (transport failure: the request ended before a "
		                     "response arrived)%s",
		                     GetRequestMethod(request_type), operation, display_url, details);
	}
	const auto reason = response.reason.empty() ? GetStatusMessage(response.status) : response.reason;
	return HTTPException(response, "HTTP %s error %s '%s' (HTTP %d %s)%s", GetRequestMethod(request_type), operation,
	                     display_url, response.status, reason, details);
}

HTTPException HTTPFileSystem::GetHTTPError(const HTTPRequestResult &result, RequestType request_type) {
	string details;
	if (result.response->status == HTTPStatusCode::RangeNotSatisfiable_416) {
		details = " This could mean the file was changed. Try disabling the duckdb http metadata cache "
		          "if enabled, and confirm the server supports range requests.";
	}
	return HTTPFSUtil::GetHTTPStatusError(*result.response, request_type, "on", result.display_url, details);
}

void HTTPFileSystem::ValidateResponseVersion(HTTPFileHandle &hfh, const HTTPRequestTarget &target,
                                             const HTTPReadConfig &read_config, const HTTPResponse &response) {
	if (!read_config.validate_etag || read_config.etag.empty() || !response.HasHeader("ETag")) {
		return;
	}
	auto response_etag = response.GetHeaderValue("ETag");
	if (response_etag.empty() || StripETagQuotes(response_etag) == StripETagQuotes(read_config.etag)) {
		return;
	}
	EraseGlobalCacheEntry(hfh.path);
	throw HTTPException(
	    response,
	    "ETag on reading file \"%s\" was initially %s and now it returned %s, this likely means "
	    "the remote file has changed.\nFor parquet or similar single table sources, consider "
	    "retrying the query, for persistent FileHandles such as databases consider `DETACH` and re-`ATTACH` "
	    "\nYou can disable checking etags via `SET unsafe_disable_etag_checks = true;`",
	    target.display_url, read_config.etag, response_etag);
}

void HTTPFileSystem::ValidateCachedFile(HTTPFileHandle &hfh, const HTTPReadConfig &read_config,
                                        const CachedFileHandle &cached) {
	const auto &metadata = cached.GetMetadata();
	const auto &actual = metadata.object_version;
	const auto &selected = read_config.object_version;
	bool version_matches = true;
	if (selected.GetType() == HTTPObjectVersionType::GCS_GENERATION && actual.IsSet()) {
		version_matches = actual.GetType() == selected.GetType() && selected.GetValue() == actual.GetValue();
	} else if (read_config.condition.type == HTTPReadConditionType::GCS_GENERATION_MATCH) {
		version_matches = actual.GetType() == HTTPObjectVersionType::GCS_GENERATION &&
		                  actual.GetValue() == read_config.condition.value;
	}
	const auto etag_matches = !read_config.validate_etag || read_config.etag.empty() || metadata.etag.empty() ||
	                          metadata.etag == read_config.etag ||
	                          StripETagQuotes(metadata.etag) == StripETagQuotes(read_config.etag);
	if (!version_matches || !etag_matches) {
		EraseGlobalCacheEntry(hfh.path);
		throw HTTPException(Exception::ConstructMessage(
		    "Cached contents of file \"%s\" do not match the version captured when it was opened", hfh.path));
	}
}

void HTTPFileSystem::ThrowIfReadConditionFailed(HTTPFileHandle &hfh, const HTTPReadConfig &read_config,
                                                const HTTPRequestResult &result) {
	auto &response = *result.response;
	if (response.status != HTTPStatusCode::PreconditionFailed_412 ||
	    read_config.condition.type == HTTPReadConditionType::NONE) {
		return;
	}
	EraseGlobalCacheEntry(hfh.path);
	auto kind = read_config.condition.type == HTTPReadConditionType::ETAG ? "ETag" : "Object version";
	throw HTTPException(response, "%s on reading file \"%s\" changed after it was opened: the server rejected %s", kind,
	                    result.display_url, read_config.condition.value);
}

HTTPRequestResult HTTPFileSystem::GetRequest(FileHandle &handle, string url, HTTPHeaders header_map,
                                             const HTTPReadConfig &read_config, CachedFileDownload &download) {
	auto &hfh = handle.Cast<HTTPFileHandle>();
	auto target = ResolveRequestTarget(handle, url);
	auto captured = hfh.request_session->Capture();
	auto session_request = captured.snapshot->CreateRequest(std::move(header_map));
	auto response = RunGetRequest(hfh, target, session_request.headers, *session_request.params, read_config, download,
	                              [&](BaseRequest &request) { return hfh.request_session->Request(request); });
	return {{std::move(response)}, std::move(captured), std::move(target.display_url)};
}

HTTPRequestResult HTTPFileSystem::GetRangeRequest(FileHandle &handle, string url, HTTPHeaders header_map,
                                                  const HTTPReadConfig &read_config, idx_t file_offset,
                                                  data_ptr_t buffer_out, idx_t buffer_out_len) {
	auto &hfh = handle.Cast<HTTPFileHandle>();
	auto target = ResolveRequestTarget(handle, url);
	auto captured = hfh.request_session->Capture();
	auto session_request = captured.snapshot->CreateRequest(std::move(header_map));
	auto result = RunGetRangeRequest(hfh, target, session_request.headers, *session_request.params, read_config,
	                                 file_offset, buffer_out, buffer_out_len,
	                                 [&](BaseRequest &request) { return hfh.request_session->Request(request); });
	return {std::move(result), std::move(captured), std::move(target.display_url)};
}

} // namespace duckdb
