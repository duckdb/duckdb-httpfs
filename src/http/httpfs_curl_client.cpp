#include "http/httpfs_client.hpp"
#include "http/http_state.hpp"
#include "duckdb/common/thread_annotation/thread_annotation.hpp"
#include "duckdb/logging/logger.hpp"

#define CPPHTTPLIB_OPENSSL_SUPPORT

#include <curl/curl.h>
#include <mutex>
#include "duckdb/common/exception/http_exception.hpp"

#ifndef __EMSCRIPTEN__
#include "http/httpfs_curl_client.hpp"
#endif

namespace duckdb {

static size_t RequestWriteCallback(void *contents, size_t size, size_t nmemb, void *userp) {
	auto total_size = size * nmemb;
	auto &result = *static_cast<string *>(userp);
	result.append(char_ptr_cast(contents), total_size);
	return total_size;
}

struct CURLResponseHeaders {
	HTTPHeaders headers;
	HTTPHeaders trailers;

public:
	void AddHeader(string name, string value) {
		auto &fields = past_initial_header_block ? trailers : headers;
		fields.Append(std::move(name), std::move(value));
	}

	void EndInitialHeaders() {
		past_initial_header_block = true;
	}

private:
	//! The closing blank line of the initial header block has been received.
	bool past_initial_header_block = false;
};

static size_t RequestHeaderCallback(void *contents, size_t size, size_t nmemb, void *userp) {
	auto total_size = size * nmemb;
	string header(char_ptr_cast(contents), total_size);
	auto &header_collection = *static_cast<vector<CURLResponseHeaders> *>(userp);

	// Trim trailing \r\n
	if (!header.empty() && header.back() == '\n') {
		header.pop_back();
		if (!header.empty() && header.back() == '\r') {
			header.pop_back();
		}
	}

	// Each status line starts a separate response, including redirects and informational responses.
	if (header.rfind("HTTP/", 0) == 0) {
		header_collection.emplace_back();
		header_collection.back().AddHeader("__RESPONSE_STATUS__", std::move(header));
		return total_size;
	}
	if (header.empty()) {
		if (!header_collection.empty()) {
			header_collection.back().EndInitialHeaders();
		}
		return total_size;
	}

	idx_t colon_pos = header.find(':');

	if (colon_pos != string::npos) {
		if (header_collection.empty()) {
			header_collection.emplace_back();
		}
		auto name = header.substr(0, colon_pos);
		auto value = header.substr(colon_pos + 1);
		if (!value.empty() && value.front() == ' ') {
			value.erase(0, 1);
		}
		header_collection.back().AddHeader(std::move(name), std::move(value));
	}
	// TODO: log headers that don't follow the header format

	return total_size;
}

// How long a shared DNS entry may be reused. Object stores such as S3 answer with a rotating set of
// front-end addresses, and every client and every retry reuses whichever address the shared cache holds.
// Curl's default of 60 seconds keeps a stalled request on the same address for the whole minute, while a
// burst of parallel requests still resolves a host only once at this bound.
static constexpr long SHARED_DNS_CACHE_TIMEOUT_SECONDS = 5;

static std::mutex &GetCurlShareLock(curl_lock_data data) {
	static std::mutex share_locks[CURL_LOCK_DATA_LAST];
	return share_locks[data];
}

// curl acquires and releases share locks in separate callbacks.
static void CurlShareLock(CURL *, curl_lock_data data, curl_lock_access, void *) DUCKDB_NO_THREAD_SAFETY_ANALYSIS {
	GetCurlShareLock(data).lock();
}

static void CurlShareUnlock(CURL *, curl_lock_data data, void *) DUCKDB_NO_THREAD_SAFETY_ANALYSIS {
	GetCurlShareLock(data).unlock();
}

// Share DNS entries across curl clients.
static CURLSH *GetCurlDNSShare() {
	static CURLSH *share = [] {
		auto sh = curl_share_init();
		if (!sh) {
			throw OutOfMemoryException("Failed to initialize curl DNS sharing");
		}
		auto check_result = [sh](CURLSHcode result) {
			if (result != CURLSHE_OK) {
				curl_share_setopt(sh, CURLSHOPT_LOCKFUNC, nullptr);
				curl_share_setopt(sh, CURLSHOPT_UNLOCKFUNC, nullptr);
				curl_share_cleanup(sh);
				throw IOException("Failed to configure curl DNS sharing (%s)", curl_share_strerror(result));
			}
		};
		check_result(curl_share_setopt(sh, CURLSHOPT_SHARE, CURL_LOCK_DATA_DNS));
		check_result(curl_share_setopt(sh, CURLSHOPT_LOCKFUNC, CurlShareLock));
		check_result(curl_share_setopt(sh, CURLSHOPT_UNLOCKFUNC, CurlShareUnlock));
		return sh;
	}();
	return share;
}

long GetCurlMinTLSVersion() {       // NOLINT(google-runtime-int): curl option values are long
#if LIBCURL_VERSION_NUM >= 0x073600 // 7.54.0: CURL_SSLVERSION_MAX_DEFAULT available
	return CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT;
#else
	return CURL_SSLVERSION_TLSv1_2;
#endif
}

CURLHandle::CURLHandle() {
	curl = curl_easy_init();
	if (!curl) {
		throw InternalException("Failed to initialize curl");
	}
	// Avoid changing signal handlers during concurrent requests.
	SetOption(CURLOPT_NOSIGNAL, 1L);
}

CURLHandle::CURLHandle(bool use_native_ca) : CURLHandle() {
	SetOption(CURLOPT_SHARE, GetCurlDNSShare());
	SetOption(CURLOPT_DNS_CACHE_TIMEOUT, SHARED_DNS_CACHE_TIMEOUT_SECONDS);
	SetOption(CURLOPT_MAXCONNECTS, 1L);
	long ssl_options = CURLSSLOPT_AUTO_CLIENT_CERT;
	if (use_native_ca) {
		ssl_options |= CURLSSLOPT_NATIVE_CA;
	}
	SetOption(CURLOPT_SSL_OPTIONS, ssl_options);
	SetOption(CURLOPT_PATH_AS_IS, 1L);
	// The default curl/OpenSSL floor still permits TLS 1.0/1.1, so pin a 1.2 minimum.
	SetOption(CURLOPT_SSLVERSION, GetCurlMinTLSVersion());
#if LIBCURL_VERSION_NUM >= 0x073400 // 7.52.0: CURLOPT_PROXY_SSLVERSION available
	SetOption(CURLOPT_PROXY_SSLVERSION, GetCurlMinTLSVersion());
#endif
	// only the protocols httpfs speaks, whatever the library was built with
#if LIBCURL_VERSION_NUM >= 0x075500 // 7.85.0: string protocol options available
	SetOption(CURLOPT_PROTOCOLS_STR, "http,https");
	SetOption(CURLOPT_REDIR_PROTOCOLS_STR, "http,https");
#else
	SetOption(CURLOPT_PROTOCOLS, long(CURLPROTO_HTTP | CURLPROTO_HTTPS));
	SetOption(CURLOPT_REDIR_PROTOCOLS, long(CURLPROTO_HTTP | CURLPROTO_HTTPS));
#endif
}

CURLHandle::~CURLHandle() {
	curl_easy_cleanup(curl);
}

uint16_t CURLHandle::GetResponseCode() {
	long response_code = 0; // NOLINT(google-runtime-int): required by curl_easy_getinfo
	auto result = curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &response_code);
	if (result != CURLE_OK) {
		throw IOException("Failed to read curl response status: %s", curl_easy_strerror(result));
	}
	return NumericCast<uint16_t>(response_code);
}

CURLURLHandle::CURLURLHandle() : CURLURLHandle(curl_url()) {
}

CURLURLHandle::CURLURLHandle(CURLU *handle_p) : handle(handle_p) {
	if (!handle) {
		throw InternalException("Failed to initialize CURL URL");
	}
}

CURLURLHandle::CURLURLHandle(const CURLURLHandle &other) : CURLURLHandle(curl_url_dup(other.handle)) {
}

CURLURLHandle::~CURLURLHandle() {
	curl_url_cleanup(handle);
}

struct RequestInfo {
	string url = "";
	string body = "";
	uint16_t response_code = 0;
	vector<CURLResponseHeaders> header_collection;
};

static bool curl_force_explicit_body_redirects = false;

void SetCurlForceExplicitBodyRedirectsForTesting(bool force) {
	curl_force_explicit_body_redirects = force;
}

// Whether libcurl itself can implement the PUT/PATCH redirect policy: CURLFOLLOW_OBEYCODE (8.13)
// makes a 303 drop a custom verb and become a true GET instead of replaying the verb without a body.
static bool CurlObeysRedirectCodes() {
#ifdef CURLFOLLOW_OBEYCODE
	static const bool obeys_redirect_codes = [] {
		auto version = curl_version_info(CURLVERSION_NOW);
		return version && version->version_num >= CURL_VERSION_BITS(8, 13, 0);
	}();
	return obeys_redirect_codes && !curl_force_explicit_body_redirects;
#else
	return false;
#endif
}

// Body headers removed when the explicit redirect loop turns a 303 into a GET.
// Native curl following replays caller headers without per-hop filtering.
static bool IsBodyHeader(const string &name) {
	return StringUtil::CIEquals(name, "Content-Length") || StringUtil::CIEquals(name, "Content-Type") ||
	       StringUtil::CIEquals(name, "Content-MD5") || StringUtil::CIEquals(name, "x-amz-content-sha256") ||
	       StringUtil::CIStartsWith(name, "x-amz-checksum-");
}

// Headers that carry credentials; a redirect to another origin must not receive them.
static bool IsCredentialHeader(const string &name) {
	return StringUtil::CIEquals(name, "Authorization") || StringUtil::CIEquals(name, "Proxy-Authorization") ||
	       StringUtil::CIEquals(name, "Cookie");
}

static string GetURLPart(CURLURLHandle &url, CURLUPart part, unsigned int flags = 0) {
	char *value = nullptr;
	if (curl_url_get(url.Get(), part, &value, flags) != CURLUE_OK || !value) {
		return string();
	}
	string result(value);
	curl_free(value);
	return result;
}

// The scheme, host and port name the origin a credential may be sent to.
static bool SameOrigin(CURLURLHandle &lhs, CURLURLHandle &rhs) {
	return StringUtil::CIEquals(GetURLPart(lhs, CURLUPART_SCHEME), GetURLPart(rhs, CURLUPART_SCHEME)) &&
	       StringUtil::CIEquals(GetURLPart(lhs, CURLUPART_HOST), GetURLPart(rhs, CURLUPART_HOST)) &&
	       GetURLPart(lhs, CURLUPART_PORT, CURLU_DEFAULT_PORT) == GetURLPart(rhs, CURLUPART_PORT, CURLU_DEFAULT_PORT);
}

struct CURLGlobalState {
	annotated_mutex lock;
	idx_t client_count DUCKDB_GUARDED_BY(lock) = 0;
};

static CURLGlobalState &GetCURLGlobalState() {
	static CURLGlobalState state;
	return state;
}

class HTTPFSCurlClient : public HTTPClient {
private:
	struct ClientConfigurator {
		static void Configure(HTTPFSCurlClient &client, HTTPFSParams &params) {
			client.state = params.state;
			InitializeHandle(client, params);
			client.request_info = make_uniq<RequestInfo>();
			ConfigureCredentials(client, params);
			ConfigureConnection(client, params);
			ConfigureTimeoutsAndCallbacks(client, params);
			ConfigureProxy(client, params);
		}

	private:
		static void InitializeHandle(HTTPFSCurlClient &client, const HTTPFSParams &params) {
			const auto reuse_domain = params.GetTransportReuseDomain();
			if (client.curl && client.transport_reuse_domain.IsValid() &&
			    client.transport_reuse_domain.GetIndex() == reuse_domain) {
				return;
			}
			HTTPFSCurlClient::InitCurlGlobal();
			client.curl = make_uniq<CURLHandle>(params.ca_cert_file.empty());
			client.transport_reuse_domain = reuse_domain;
			client.ca_cert_bundle.reset();
			if (!params.VerifyServerCertificate()) {
				return;
			}
			auto &http_util = params.http_util.Cast<HTTPFSUtil>();
			if (HTTPFSUtil::IsSecureConnection(client.GetBaseUrl())) {
				client.ca_cert_bundle = http_util.GetCertificateBundle(params.ca_cert_file);
				return;
			}
			// an http request can be redirected to https, which needs the bundle - but a plain http request does not
			try {
				client.ca_cert_bundle = http_util.GetCertificateBundle(params.ca_cert_file);
			} catch (std::exception &) {
				client.ca_cert_bundle.reset();
			}
		}

		static void ConfigureCredentials(HTTPFSCurlClient &client, const HTTPFSParams &params) {
			if (params.bearer_token.empty()) {
				client.curl->SetOption(CURLOPT_XOAUTH2_BEARER, nullptr);
				client.curl->SetOption(CURLOPT_HTTPAUTH, CURLAUTH_NONE);
			} else {
				client.curl->SetOption(CURLOPT_XOAUTH2_BEARER, params.bearer_token.c_str());
				client.curl->SetOption(CURLOPT_HTTPAUTH, CURLAUTH_BEARER);
			}
			// the bundle is handed over as bytes: the library never opens a file itself
			client.curl->SetOption(CURLOPT_CAINFO, nullptr);
			if (client.ca_cert_bundle) {
				curl_blob blob;
				blob.data = reinterpret_cast<void *>(const_cast<char *>(client.ca_cert_bundle->data()));
				blob.len = client.ca_cert_bundle->size();
				blob.flags = CURL_BLOB_NOCOPY;
				client.curl->SetOption(CURLOPT_CAINFO_BLOB, &blob);
			} else {
				client.curl->SetOption(CURLOPT_CAINFO_BLOB, nullptr);
			}
		}

		static void ConfigureConnection(HTTPFSCurlClient &client, const HTTPFSParams &params) {
			client.curl->SetOption(CURLOPT_FORBID_REUSE, params.keep_alive ? 0L : 1L);
			const bool verify_ssl = params.VerifyServerCertificate();
			client.curl->SetOption(CURLOPT_SSL_VERIFYPEER, verify_ssl ? 1L : 0L);
			client.curl->SetOption(CURLOPT_SSL_VERIFYHOST, verify_ssl ? 2L : 0L);
		}

		static void ConfigureTimeoutsAndCallbacks(HTTPFSCurlClient &client, const HTTPFSParams &params) {
			client.curl->SetOption(CURLOPT_CONNECTTIMEOUT, params.timeout);
			client.curl->SetOption(CURLOPT_TIMEOUT, 0L);
			client.curl->SetOption(CURLOPT_LOW_SPEED_LIMIT, 1024L);
			client.curl->SetOption(CURLOPT_LOW_SPEED_TIME, params.timeout);
			client.curl->SetOption(CURLOPT_ACCEPT_ENCODING, nullptr);
			client.curl->SetOption(CURLOPT_FOLLOWLOCATION, params.follow_location ? 1L : 0L);
			client.curl->SetOption(CURLOPT_SUPPRESS_CONNECT_HEADERS, 1L);
			client.curl->SetOption(CURLOPT_HEADERFUNCTION, RequestHeaderCallback);
			client.curl->SetOption(CURLOPT_HEADERDATA, &client.request_info->header_collection);
			client.curl->SetOption(CURLOPT_WRITEFUNCTION, RequestWriteCallback);
			client.curl->SetOption(CURLOPT_WRITEDATA, &client.request_info->body);
		}

		static void ConfigureProxy(HTTPFSCurlClient &client, const HTTPFSParams &params) {
			client.curl->SetOption(CURLOPT_PROXY, nullptr);
			client.curl->SetOption(CURLOPT_PROXYUSERNAME, nullptr);
			client.curl->SetOption(CURLOPT_PROXYPASSWORD, nullptr);
			if (params.http_proxy.empty()) {
				return;
			}
			client.curl->SetOption(CURLOPT_PROXY,
			                       StringUtil::Format("%s:%d", params.http_proxy, params.http_proxy_port).c_str());
			if (!params.http_proxy_username.empty()) {
				client.curl->SetOption(CURLOPT_PROXYUSERNAME, params.http_proxy_username.c_str());
				client.curl->SetOption(CURLOPT_PROXYPASSWORD, params.http_proxy_password.c_str());
			}
		}
	};

	class GetTransferState {
	private:
		enum class DeliveryState : uint8_t { AWAITING_HEADERS, BODY, STOPPED };

	public:
		GetTransferState(HTTPFSCurlClient &client_p, GetRequestInfo &request_p) : client(client_p), request(request_p) {
			try {
				client.curl->SetOption(CURLOPT_HEADERFUNCTION, HeaderCallback);
				client.curl->SetOption(CURLOPT_HEADERDATA, this);
				client.curl->SetOption(CURLOPT_WRITEFUNCTION, WriteCallback);
				client.curl->SetOption(CURLOPT_WRITEDATA, this);
			} catch (...) {
				// Discard a handle that may retain callbacks to this incomplete transfer.
				client.curl.reset();
				throw;
			}
		}

		~GetTransferState() {
			try {
				client.curl->SetOption(CURLOPT_HEADERFUNCTION, RequestHeaderCallback);
				client.curl->SetOption(CURLOPT_HEADERDATA, &client.request_info->header_collection);
				client.curl->SetOption(CURLOPT_WRITEFUNCTION, RequestWriteCallback);
				client.curl->SetOption(CURLOPT_WRITEDATA, &client.request_info->body);
			} catch (...) {
				// Cleanup must not throw or leave callbacks pointing to this destroyed transfer.
				client.curl.reset();
			}
		}

	public:
		unique_ptr<HTTPResponse> Finish(CURLcode result) {
			client.request_info->response_code = client.curl->GetResponseCode();
			RecordMetrics();
			if (parsing_error) {
				std::rethrow_exception(parsing_error);
			}
			if (result == CURLE_OK && delivery_state == DeliveryState::AWAITING_HEADERS &&
			    client.request_info->response_code != 0) {
				// Preserve the existing final notification for responses excluded by the redirect filter.
				if (!client.request_info->header_collection.empty()) {
					selected_response = client.request_info->header_collection.size() - 1;
				}
				delivery_state = request.OnResponseHeaders(client.TransformResponseCurl(CURLE_OK, false))
				                     ? DeliveryState::BODY
				                     : DeliveryState::STOPPED;
			}
			// Normalize intentional STOP for core without treating an aborted native transfer as complete.
			const auto error_result =
			    delivery_state == DeliveryState::STOPPED && result == CURLE_WRITE_ERROR ? CURLE_OK : result;
			auto response = request.FinalizeResponse(client.GetRequestError(error_result));
			// A followed intermediate response must not contribute trailers to the returned response.
			if (result == CURLE_OK && selected_response.IsValid() &&
			    selected_response.GetIndex() + 1 == client.request_info->header_collection.size()) {
				client.AppendResponseTrailers(*response, selected_response.GetIndex());
			}
			if (delivery_state == DeliveryState::AWAITING_HEADERS) {
				// Preserve a received status even if the transfer failed before completing its headers.
				response->status = HTTPUtil::ToStatusCode(client.request_info->response_code);
			}
			return response;
		}

	private:
		static size_t HeaderCallback(void *contents, size_t size, size_t nmemb, void *userp) {
			auto &state = *static_cast<GetTransferState *>(userp);
			try {
				const auto total_size = RequestHeaderCallback(
				    contents, size, nmemb, static_cast<void *>(&state.client.request_info->header_collection));
				if (total_size != 0 && state.IsEndOfHeaders(contents, total_size) &&
				    state.delivery_state == DeliveryState::AWAITING_HEADERS) {
					state.StartResponse();
				}
				return state.delivery_state == DeliveryState::STOPPED ? 0 : total_size;
			} catch (...) {
				state.parsing_error = std::current_exception();
				return 0;
			}
		}

		static size_t WriteCallback(void *contents, size_t size, size_t nmemb, void *userp) {
			auto &state = *static_cast<GetTransferState *>(userp);
			const auto total_size = size * nmemb;
			try {
				return state.Write(contents, total_size);
			} catch (...) {
				state.parsing_error = std::current_exception();
				return 0;
			}
		}

		static bool IsEndOfHeaders(void *contents, idx_t size) {
			auto header = const_char_ptr_cast(contents);
			return (size == 2 && header[0] == '\r' && header[1] == '\n') || (size == 1 && header[0] == '\n');
		}

		size_t Write(void *contents, idx_t size) {
			if (delivery_state == DeliveryState::AWAITING_HEADERS) {
				StartResponse();
			}
			if (delivery_state != DeliveryState::BODY) {
				return delivery_state == DeliveryState::STOPPED ? 0 : size;
			}
			bytes_received += size;
			if (!request.OnResponseContent(const_data_ptr_cast(contents), size)) {
				delivery_state = DeliveryState::STOPPED;
			}
			return delivery_state == DeliveryState::STOPPED ? 0 : size;
		}

		void StartResponse() {
			auto response_code = client.curl->GetResponseCode();
			client.request_info->response_code = response_code;
			if (response_code < 200 || (response_code >= 300 && response_code < 400)) {
				return;
			}
			if (!client.request_info->header_collection.empty()) {
				selected_response = client.request_info->header_collection.size() - 1;
			}
			delivery_state = request.OnResponseHeaders(client.TransformResponseCurl(CURLE_OK, false))
			                     ? DeliveryState::BODY
			                     : DeliveryState::STOPPED;
		}

		void RecordMetrics() {
			request.bytes_received = bytes_received;
			double starttransfer_seconds = 0;
			if (curl_easy_getinfo(*client.curl, CURLINFO_STARTTRANSFER_TIME, &starttransfer_seconds) == CURLE_OK &&
			    starttransfer_seconds > 0) {
				request.have_time_to_fst_byte = true;
				request.time_to_fst_byte_sec = starttransfer_seconds;
			}

			if (client.state) {
				client.state->RecordBytesReceived(bytes_received);
			}
		}

	private:
		HTTPFSCurlClient &client;
		GetRequestInfo &request;
		//! Retain metadata parsing failures until curl unwinds, core owns consumer exceptions.
		std::exception_ptr parsing_error;
		idx_t bytes_received = 0;
		//! The header block delivered to core, not a later block from a followed response.
		optional_idx selected_response;
		DeliveryState delivery_state = DeliveryState::AWAITING_HEADERS;
	};

public:
	HTTPFSCurlClient(HTTPFSParams &http_params, const string &proto_host_port) : HTTPClient(proto_host_port) {
		auto result = curl_url_set(curl_base_url.Get(), CURLUPART_URL, proto_host_port.c_str(), 0);
		if (result != CURLUE_OK) {
			throw IOException("Failed to initialize curl URL: %s", curl_url_strerror(result));
		}
		Initialize(http_params);
	}
	~HTTPFSCurlClient() override {
		DestroyCurlGlobal();
	}

public:
	void Initialize(HTTPParams &http_p) override {
		auto &http_params = http_p.Cast<HTTPFSParams>();
		http_params.PrepareTransportReuseDomain();
		if (CanReuse(http_params) &&
		    http_params.http_util.GetTransportReusePolicy() == HTTPTransportReusePolicy::SHARED && http_params.logger &&
		    http_params.logger->ShouldLog(HTTPFSInfoLogType::NAME, HTTPFSInfoLogType::LEVEL)) {
			http_params.logger->WriteLog(HTTPFSInfoLogType::NAME, HTTPFSInfoLogType::LEVEL,
			                             HTTPFSInfoLogType::ConstructLogMessage("connection_cache_hit", GetBaseUrl()));
		}
		ClientConfigurator::Configure(*this, http_params);
	}

	bool CanReuse(const HTTPParams &http_p) const override {
		auto &http_params = http_p.Cast<HTTPFSParams>();
		return curl && http_params.CanReuseTransport() && transport_reuse_domain.IsValid() &&
		       transport_reuse_domain.GetIndex() == http_params.GetTransportReuseDomain();
	}
	static void AddUserAgentIfAvailable(HTTPFSParams &http_params, HTTPHeaders &header_map) {
		if (!http_params.user_agent.empty()) {
			header_map.InsertIfAbsent("User-Agent", http_params.user_agent);
		}
	}

	unique_ptr<HTTPResponse> Get(GetRequestInfo &info) override {
		AddUserAgentIfAvailable(info.params.Cast<HTTPFSParams>(), info.headers);
		ResetRequestInfo();
		if (state) {
			state->RecordRequest(RequestType::GET_REQUEST);
		}

		auto curl_headers = TransformHeadersCurl(info.headers);
		request_info->url = info.url;

		CURLcode res;
		{
			curl->SetOption(CURLOPT_NOBODY, 0L);
			curl->SetOption(CURLOPT_HTTPGET, 1L);
			CURLURLHandle url(curl_base_url);
			SetRequestURL(url, info.url, info.path);

			curl->SetOption(CURLOPT_URL, nullptr);
			curl->SetOption(CURLOPT_CURLU, url.Get());
			curl->SetOption(CURLOPT_HTTPHEADER, curl_headers.Get());
			GetTransferState transfer(*this, info);
			res = curl->Execute();
			return transfer.Finish(res);
		}
	}

	unique_ptr<HTTPResponse> Put(PutRequestInfo &info) override {
		return SendBodyRequest("PUT", info, info.buffer_in, info.buffer_in_len, info.content_type);
	}

	unique_ptr<HTTPResponse> Head(HeadRequestInfo &info) override {
		RejectUnsupportedResponseCallbacks(info);
		AddUserAgentIfAvailable(info.params.Cast<HTTPFSParams>(), info.headers);
		ResetRequestInfo();
		if (state) {
			state->RecordRequest(RequestType::HEAD_REQUEST);
		}

		auto curl_headers = TransformHeadersCurl(info.headers);
		request_info->url = info.url;
		// transform parameters

		CURLcode res;
		{
			// Perform HEAD request instead of GET
			curl->SetOption(CURLOPT_NOBODY, 1L);
			curl->SetOption(CURLOPT_HTTPGET, 0L);

			CURLURLHandle url(curl_base_url);
			SetRequestURL(url, info.url, info.path);

			curl->SetOption(CURLOPT_URL, nullptr);
			curl->SetOption(CURLOPT_CURLU, url.Get());

			// Add headers if any
			curl->SetOption(CURLOPT_HTTPHEADER, curl_headers.Get());

			// Execute HEAD request
			res = curl->Execute();
			curl->SetOption(CURLOPT_NOBODY, 0L);
			curl->SetOption(CURLOPT_HTTPGET, 1L);
		}

		request_info->response_code = curl->GetResponseCode();
		return TransformBufferedResponseCurl(res);
	}

	unique_ptr<HTTPResponse> Delete(DeleteRequestInfo &info) override {
		RejectUnsupportedResponseCallbacks(info);
		AddUserAgentIfAvailable(info.params.Cast<HTTPFSParams>(), info.headers);
		ResetRequestInfo();
		if (state) {
			state->RecordRequest(RequestType::DELETE_REQUEST);
		}
		auto curl_headers = TransformHeadersCurl(info.headers);
		// transform parameters
		request_info->url = info.url;

		CURLcode res;
		{
			CURLURLHandle url(curl_base_url);
			SetRequestURL(url, info.url, info.path);

			curl->SetOption(CURLOPT_URL, nullptr);
			curl->SetOption(CURLOPT_CURLU, url.Get());

			// Set DELETE request method
			curl->SetOption(CURLOPT_CUSTOMREQUEST, "DELETE");

			// Add headers if any
			curl->SetOption(CURLOPT_HTTPHEADER, curl_headers.Get());

			// Execute DELETE request
			res = curl->Execute();
			curl->SetOption(CURLOPT_CUSTOMREQUEST, nullptr);
		}

		// Get HTTP response status code
		request_info->response_code = curl->GetResponseCode();
		return TransformBufferedResponseCurl(res);
	}

	unique_ptr<HTTPResponse> Options(OptionsRequestInfo &info) override {
		RejectUnsupportedResponseCallbacks(info);
		ResetRequestInfo();
		if (state) {
			state->RecordRequest(RequestType::OPTIONS_REQUEST);
		}
		auto curl_headers = TransformHeadersCurl(info.headers);
		request_info->url = info.url;

		CURLcode res;
		{
			CURLURLHandle url(curl_base_url);
			SetRequestURL(url, info.url, info.path);

			curl->SetOption(CURLOPT_URL, nullptr);
			curl->SetOption(CURLOPT_CURLU, url.Get());

			curl->SetOption(CURLOPT_CUSTOMREQUEST, "OPTIONS");

			curl->SetOption(CURLOPT_HTTPHEADER, curl_headers.Get());

			res = curl->Execute();
			curl->SetOption(CURLOPT_CUSTOMREQUEST, nullptr);
		}

		request_info->response_code = curl->GetResponseCode();
		return TransformBufferedResponseCurl(res);
	}

	unique_ptr<HTTPResponse> Patch(PatchRequestInfo &info) override {
		// PatchRequestInfo borrows its body: buffer_in must stay alive until this synchronous request returns.
		return SendBodyRequest("PATCH", info, info.buffer_in, info.buffer_in_len, info.content_type);
	}

	unique_ptr<HTTPResponse> Post(PostRequestInfo &info) override {
		RejectUnsupportedResponseCallbacks(info);
		AddUserAgentIfAvailable(info.params.Cast<HTTPFSParams>(), info.headers);
		ResetRequestInfo();
		if (state) {
			state->RecordRequest(RequestType::POST_REQUEST);
			state->RecordBytesSent(info.buffer_in_len);
		}

		auto curl_headers = TransformHeadersCurl(info.headers);
		if (!info.headers.HasHeader("Content-Type")) {
			const string content_type = "Content-Type: application/octet-stream";
			curl_headers.Add(content_type.c_str());
		}
		// transform parameters
		request_info->url = info.url;

		CURLcode res;
		{
			CURLURLHandle url(curl_base_url);
			SetRequestURL(url, info.url, info.path);

			curl->SetOption(CURLOPT_URL, nullptr);
			curl->SetOption(CURLOPT_CURLU, url.Get());
			RequestOptionsGuard request_options(*this);
			if (info.send_post_as_get_request) {
				curl->SetOption(CURLOPT_CUSTOMREQUEST, "GET");
			} else {
				curl->SetOption(CURLOPT_POST, 1L);
			}
			// Set POST body
			curl->SetOption(CURLOPT_POSTFIELDS, const_char_ptr_cast(info.buffer_in));
			curl->SetOption(CURLOPT_POSTFIELDSIZE_LARGE, NumericCast<curl_off_t>(info.buffer_in_len));

			// Add headers if any
			curl->SetOption(CURLOPT_HTTPHEADER, curl_headers.Get());

			// Execute POST request
			res = curl->Execute();
		}

		request_info->response_code = curl->GetResponseCode();

		return TransformBufferedResponseCurl(res);
	}

	void Cleanup() override {
		state = nullptr;
		try {
			if (curl) {
				curl->SetOption(CURLOPT_CURLU, nullptr);
				curl->SetOption(CURLOPT_URL, nullptr);
				curl->SetOption(CURLOPT_HTTPHEADER, nullptr);
				curl->SetOption(CURLOPT_POSTFIELDS, nullptr);
				curl->SetOption(CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(0));
				curl->SetOption(CURLOPT_CUSTOMREQUEST, nullptr);
				curl->SetOption(CURLOPT_POSTREDIR, 0L);
				// Clearing POSTFIELDS selects POST, so restore a bodyless default before reuse.
				curl->SetOption(CURLOPT_HTTPGET, 1L);
				curl->SetOption(CURLOPT_HEADERFUNCTION, nullptr);
				curl->SetOption(CURLOPT_HEADERDATA, nullptr);
				curl->SetOption(CURLOPT_WRITEFUNCTION, nullptr);
				curl->SetOption(CURLOPT_WRITEDATA, nullptr);
				curl->SetOption(CURLOPT_XOAUTH2_BEARER, nullptr);
				curl->SetOption(CURLOPT_HTTPAUTH, CURLAUTH_NONE);
				curl->SetOption(CURLOPT_CAINFO, nullptr);
				curl->SetOption(CURLOPT_CAINFO_BLOB, nullptr);
				curl->SetOption(CURLOPT_PROXY, nullptr);
				curl->SetOption(CURLOPT_PROXYUSERNAME, nullptr);
				curl->SetOption(CURLOPT_PROXYPASSWORD, nullptr);
			}
		} catch (...) {
			curl.reset();
			request_info.reset();
			throw;
		}
		request_info.reset();
	}

private:
	static void RejectUnsupportedResponseCallbacks(const BaseRequest &info) {
		if (info.response_headers_handler || info.response_content_handler) {
			throw NotImplementedException("HTTPFS response callbacks are not supported for %s requests",
			                              HTTPFSUtil::GetRequestMethod(info.type));
		}
	}

	// Applies the PUT/PATCH redirect policy for the duration of one request: 301/302/307/308
	// preserve the verb and the body, a 303 is followed with a bodyless GET. Restores the handle's
	// pooled defaults on destruction so the policy never leaks into other requests.
	class BodyRedirectGuard {
	public:
		BodyRedirectGuard(HTTPFSCurlClient &client_p, bool follow_p) : client(client_p), follow(follow_p) {
			native = follow && CurlObeysRedirectCodes();
			try {
#ifdef CURLFOLLOW_OBEYCODE
				if (native) {
					// Without these bits a 301/302 drops the body (307/308 always keep it); 303 stays
					// excluded so OBEYCODE replaces the custom verb with a true bodyless GET.
					client.curl->SetOption(CURLOPT_POSTREDIR, CURL_REDIR_POST_301 | CURL_REDIR_POST_302);
					client.curl->SetOption(CURLOPT_FOLLOWLOCATION, CURLFOLLOW_OBEYCODE);
				}
#endif
				if (!native && follow) {
					// ExecuteBodyRequest follows redirects explicitly instead.
					client.curl->SetOption(CURLOPT_FOLLOWLOCATION, 0L);
				}
			} catch (...) {
				client.curl.reset();
				throw;
			}
		}
		~BodyRedirectGuard() {
			if (!client.curl) {
				return;
			}
			try {
				client.curl->SetOption(CURLOPT_POSTREDIR, 0L);
				client.curl->SetOption(CURLOPT_FOLLOWLOCATION, follow ? 1L : 0L);
			} catch (...) {
				// Cleanup must not throw; a handle with lingering options cannot be pooled.
				client.curl.reset();
			}
		}

		bool IsNative() const {
			return native;
		}

	private:
		HTTPFSCurlClient &client;
		bool follow;
		bool native = false;
	};

	// Clears the verb, body and header options a body-sending request pins on the pooled handle.
	// Runs on the unwind path too: a request that throws (e.g. on a malformed redirect Location)
	// must not hand back a handle that still points at the caller's buffer or replays its verb.
	class RequestOptionsGuard {
	public:
		explicit RequestOptionsGuard(HTTPFSCurlClient &client_p) : client(client_p) {
		}
		~RequestOptionsGuard() {
			if (!client.curl) {
				return;
			}
			try {
				client.curl->SetOption(CURLOPT_CUSTOMREQUEST, nullptr);
				client.curl->SetOption(CURLOPT_POSTFIELDS, nullptr);
				client.curl->SetOption(CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(0));
				client.curl->SetOption(CURLOPT_HTTPHEADER, nullptr);
				client.curl->SetOption(CURLOPT_POST, 0L);
				// Clearing POSTFIELDS selects POST, so restore a bodyless default before reuse.
				client.curl->SetOption(CURLOPT_HTTPGET, 1L);
			} catch (...) {
				// Cleanup must not throw; a handle with lingering options cannot be pooled.
				client.curl.reset();
			}
		}

	private:
		HTTPFSCurlClient &client;
	};

	// Shared PUT/PATCH mechanics; the verb-specific entry points stay explicit.
	unique_ptr<HTTPResponse> SendBodyRequest(const char *verb, BaseRequest &info, const_data_ptr_t buffer_in,
	                                         idx_t buffer_in_len, const string &content_type) {
		RejectUnsupportedResponseCallbacks(info);
		auto &params = info.params.Cast<HTTPFSParams>();
		AddUserAgentIfAvailable(params, info.headers);
		ResetRequestInfo();
		if (state) {
			state->RecordRequest(info.type);
			state->RecordBytesSent(buffer_in_len);
		}

		auto curl_headers = TransformHeadersCurl(info.headers);
		if (!info.headers.HasHeader("Content-Type")) {
			curl_headers.Add("Content-Type: " + content_type);
		}
		request_info->url = info.url;

		CURLcode res;
		{
			CURLURLHandle url(curl_base_url);
			SetRequestURL(url, info.url, info.path);

			curl->SetOption(CURLOPT_URL, nullptr);
			curl->SetOption(CURLOPT_CURLU, url.Get());
			RequestOptionsGuard request_options(*this);
			curl->SetOption(CURLOPT_CUSTOMREQUEST, verb);
			// The body is borrowed from the caller until the request returns.
			curl->SetOption(CURLOPT_POSTFIELDS, const_char_ptr_cast(buffer_in));
			curl->SetOption(CURLOPT_POSTFIELDSIZE_LARGE, NumericCast<curl_off_t>(buffer_in_len));
			curl->SetOption(CURLOPT_HTTPHEADER, curl_headers.Get());

			BodyRedirectGuard redirect_policy(*this, params.follow_location);
			if (redirect_policy.IsNative()) {
				res = curl->Execute();
			} else {
				res = ExecuteBodyRequest(info, params.follow_location, url, content_type);
			}
		}

		request_info->response_code = curl->GetResponseCode();
		return TransformBufferedResponseCurl(res);
	}

	// Explicit redirect loop for PUT/PATCH when libcurl cannot enforce the policy itself (pre-8.13):
	// 301/302/307/308 replay the verb and body at the redirect target, a 303 becomes a GET without
	// the body or the headers describing it. A hop to another origin loses the credentials — the
	// Authorization, Proxy-Authorization and Cookie headers and the handle's bearer configuration —
	// for all remaining hops, matching libcurl's native following and cpp-httplib.
	CURLcode ExecuteBodyRequest(const BaseRequest &info, bool follow, CURLURLHandle &origin_url,
	                            const string &content_type) {
		// Matches cpp-httplib's redirect limit so both backends give up at the same depth.
		static constexpr idx_t MAX_BODY_REQUEST_REDIRECTS = 20;
		unique_ptr<CURLURLHandle> hop_url;
		unique_ptr<CURLRequestHeaders> hop_headers;
		bool as_get = false;
		bool cross_origin = false;
		CURLcode res;
		for (idx_t hop = 0;; hop++) {
			res = curl->Execute();
			if (res != CURLE_OK || !follow || hop >= MAX_BODY_REQUEST_REDIRECTS) {
				break;
			}
			const auto response_code = curl->GetResponseCode();
			const bool switch_to_get = response_code == 303;
			if (!switch_to_get && response_code != 301 && response_code != 302 && response_code != 307 &&
			    response_code != 308) {
				break;
			}
			char *redirect_url = nullptr;
			if (curl_easy_getinfo(*curl, CURLINFO_REDIRECT_URL, &redirect_url) != CURLE_OK || !redirect_url) {
				break;
			}
			auto next_url = make_uniq<CURLURLHandle>();
			auto result =
			    curl_url_set(next_url->Get(), CURLUPART_URL, redirect_url, CURLU_PATH_AS_IS | CURLU_ALLOW_SPACE);
			if (result != CURLUE_OK) {
				throw IOException("Failed to construct curl redirect URL: %s", curl_url_strerror(result));
			}
			// once dropped, a later hop (even back to the origin) cannot bring the credentials back
			const bool next_cross_origin = cross_origin || !SameOrigin(origin_url, *next_url);
			const bool next_as_get = as_get || switch_to_get;
			if (next_cross_origin && !cross_origin) {
				// bearer auth is handle state, not a replayed header: silence it for the remaining hops
				curl->SetOption(CURLOPT_XOAUTH2_BEARER, nullptr);
				curl->SetOption(CURLOPT_HTTPAUTH, CURLAUTH_NONE);
			}
			if (next_as_get && !as_get) {
				curl->SetOption(CURLOPT_CUSTOMREQUEST, nullptr);
				curl->SetOption(CURLOPT_POSTFIELDS, nullptr);
				curl->SetOption(CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(0));
				// Clearing POSTFIELDS selects POST, so pick GET explicitly.
				curl->SetOption(CURLOPT_HTTPGET, 1L);
			}
			if (next_as_get != as_get || next_cross_origin != cross_origin) {
				auto next_headers = make_uniq<CURLRequestHeaders>();
				for (auto &entry : info.headers) {
					if (next_as_get && IsBodyHeader(entry.first)) {
						continue;
					}
					if (next_cross_origin && IsCredentialHeader(entry.first)) {
						continue;
					}
					next_headers->Add(entry.first, entry.second);
				}
				if (!next_as_get && !info.headers.HasHeader("Content-Type")) {
					next_headers->Add("Content-Type: " + content_type);
				}
				curl->SetOption(CURLOPT_HTTPHEADER, next_headers->Get());
				hop_headers = std::move(next_headers);
			}
			as_get = next_as_get;
			cross_origin = next_cross_origin;
			// install the next hop before the move below frees the previous hop's handle, which the
			// option still references until then
			curl->SetOption(CURLOPT_CURLU, next_url->Get());
			hop_url = std::move(next_url);
			// a redirect hop's body must not leak into the final response
			request_info->body.clear();
		}
		if (cross_origin) {
			RestoreCredentialOptions(info);
		}
		return res;
	}

	// A cross-origin hop cleared the handle's bearer configuration; restore the pooled default so
	// later requests on this client are authenticated again.
	void RestoreCredentialOptions(const BaseRequest &info) {
		auto &params = info.params.Cast<HTTPFSParams>();
		if (params.bearer_token.empty()) {
			return;
		}
		curl->SetOption(CURLOPT_XOAUTH2_BEARER, params.bearer_token.c_str());
		curl->SetOption(CURLOPT_HTTPAUTH, CURLAUTH_BEARER);
	}

	static void SetRequestURL(CURLURLHandle &url, const string &request_url, const string &request_path) {
		// A leading '//' is a network-path reference to the URL API, so set the complete URL in that case.
		const auto &url_part = StringUtil::StartsWith(request_path, "//") ? request_url : request_path;
		auto result = curl_url_set(url.Get(), CURLUPART_URL, url_part.c_str(), CURLU_PATH_AS_IS);
		if (result != CURLUE_OK) {
			throw IOException("Failed to construct curl request URL: %s", curl_url_strerror(result));
		}
	}

	static CURLRequestHeaders TransformHeadersCurl(const HTTPHeaders &header_map) {
		CURLRequestHeaders curl_headers;
		for (auto &entry : header_map) {
			curl_headers.Add(entry.first, entry.second);
		}
		return curl_headers;
	}

	void ResetRequestInfo() {
		if (!curl) {
			throw IOException("Curl client must be reinitialized after failed callback configuration");
		}
		// clear headers after transform
		request_info->header_collection.clear();
		// reset request info.
		request_info->body = "";
		request_info->url = "";
		request_info->response_code = 0;
	}

	static HTTPRequestErrorType ClassifyRequestError(CURLcode error) {
		switch (error) {
		case CURLE_OK:
			return HTTPRequestErrorType::NONE;
		case CURLE_OPERATION_TIMEDOUT:
			return HTTPRequestErrorType::TIMEOUT;
		case CURLE_COULDNT_RESOLVE_PROXY:
		case CURLE_COULDNT_RESOLVE_HOST:
		case CURLE_COULDNT_CONNECT:
			return HTTPRequestErrorType::CONNECT;
		case CURLE_SSL_CONNECT_ERROR:
		case CURLE_PEER_FAILED_VERIFICATION:
		case CURLE_SSL_ISSUER_ERROR:
		case CURLE_SSL_PINNEDPUBKEYNOTMATCH:
		case CURLE_SSL_INVALIDCERTSTATUS:
		case CURLE_SSL_CLIENTCERT:
			return HTTPRequestErrorType::TLS;
		case CURLE_SEND_ERROR:
		case CURLE_RECV_ERROR:
		case CURLE_GOT_NOTHING:
		case CURLE_PARTIAL_FILE:
			return HTTPRequestErrorType::TRANSPORT;
		default:
			return HTTPRequestErrorType::UNKNOWN;
		}
	}

	HTTPRequestError GetRequestError(CURLcode res) {
		if (res != CURLcode::CURLE_OK) {
			long os_errno = 0; // NOLINT(google-runtime-int): required by curl_easy_getinfo
			curl_easy_getinfo(*curl, CURLINFO_OS_ERRNO, &os_errno);
			if (os_errno == 0) {
				os_errno = curl->GetExecuteErrno();
			}
			return {ClassifyRequestError(res),
			        HTTPFSUtil::DescribeRequestError(curl_easy_strerror(res), static_cast<int>(os_errno))};
		}
		if (request_info->response_code == 0) {
			// curl reported success without a status line: the connection ended before a response arrived
			return {HTTPRequestErrorType::TRANSPORT,
			        HTTPFSUtil::DescribeRequestError("the connection ended before a response arrived")};
		}
		return {};
	}

	unique_ptr<HTTPResponse> TransformResponseCurl(CURLcode res, bool include_body = true) {
		auto status_code = HTTPUtil::ToStatusCode(request_info->response_code);
		auto response = make_uniq<HTTPResponse>(status_code);
		response->request_error = GetRequestError(res);
		if (response->HasRequestError()) {
			if (res == CURLE_OK) {
				response->url = request_info->url;
			}
			return response;
		}
		if (include_body) {
			response->body = request_info->body;
		}
		response->url = request_info->url;
		response->reason = HTTPUtil::GetStatusMessage(status_code);
		if (!request_info->header_collection.empty()) {
			response->headers = request_info->header_collection.back().headers;
			// We should not return __RESPONSE_STATUS__ to the user. It's only there for debugging.
			response->headers.RemoveAll("__RESPONSE_STATUS__");
		}
		// ResetRequestInfo();
		return response;
	}

	void AppendResponseTrailers(HTTPResponse &response, idx_t response_index) {
		// Keep trailers combined with headers for existing consumers.
		for (const auto &header : request_info->header_collection[response_index].trailers) {
			if (!StringUtil::CIEquals(header.first, "__RESPONSE_STATUS__")) {
				response.headers.Append(header.first, header.second);
			}
		}
	}

	unique_ptr<HTTPResponse> TransformBufferedResponseCurl(CURLcode res) {
		auto response = TransformResponseCurl(res);
		if (!response->HasRequestError() && !request_info->header_collection.empty()) {
			AppendResponseTrailers(*response, request_info->header_collection.size() - 1);
		}
		if (state) {
			state->RecordBytesReceived(request_info->body.size());
		}
		return response;
	}

	static void InitCurlGlobal() {
		auto &state = GetCURLGlobalState();
		annotated_lock_guard<annotated_mutex> lock(state.lock);
		if (state.client_count == 0) {
			auto result = curl_global_init(CURL_GLOBAL_DEFAULT);
			if (result != CURLE_OK) {
				throw IOException("Failed to initialize curl: %s", curl_easy_strerror(result));
			}
		}
		++state.client_count;
	}

	static void DestroyCurlGlobal() {
		// TODO: when to call curl_global_cleanup()
		// calling it on client destruction causes SSL errors when verification is on (due to many requests).
		// if (state.client_count == 0) {
		// 	throw InternalException("Destroying Httpfs client that did not initialize CURL");
		// }
		// --state.client_count;
		// if (state.client_count == 0) {
		// 	curl_global_cleanup();
		// }
	}

private:
	unique_ptr<CURLHandle> curl;
	optional_ptr<HTTPState> state;
	unique_ptr<RequestInfo> request_info;
	CURLURLHandle curl_base_url;
	//! Reuse domain used to configure the current connection.
	optional_idx transport_reuse_domain;
	//! Kept alive for as long as the handle refers to it
	shared_ptr<const string> ca_cert_bundle;
};

unique_ptr<HTTPClient> HTTPFSCurlUtil::InitializeClient(HTTPParams &http_params, const string &proto_host_port) {
	auto &httpfs_params = http_params.Cast<HTTPFSParams>();
	httpfs_params.PrepareTransportReuseDomain();
	if (connection_caching_enabled && http_params.logger &&
	    http_params.logger->ShouldLog(HTTPFSInfoLogType::NAME, HTTPFSInfoLogType::LEVEL)) {
		http_params.logger->WriteLog(HTTPFSInfoLogType::NAME, HTTPFSInfoLogType::LEVEL,
		                             HTTPFSInfoLogType::ConstructLogMessage("connection_cache_miss", proto_host_port));
	}
	auto client = make_uniq<HTTPFSCurlClient>(httpfs_params, proto_host_port);
	return std::move(client);
}

HTTPFSCurlUtil::HTTPFSCurlUtil(bool connection_caching_enabled_p, optional_ptr<DatabaseInstance> db_p)
    : HTTPFSUtil(db_p), connection_caching_enabled(connection_caching_enabled_p) {
}

bool HTTPFSCurlUtil::GetDefaultVerifySSL(const HTTPFSParams &params) const {
	return params.enable_curl_server_cert_verification;
}

HTTPTransportReusePolicy HTTPFSCurlUtil::GetTransportReusePolicy() const {
	return connection_caching_enabled ? HTTPTransportReusePolicy::SHARED : HTTPTransportReusePolicy::EPHEMERAL;
}

string HTTPFSCurlUtil::GetName() const {
	return "HTTPFS-Curl";
}

} // namespace duckdb
