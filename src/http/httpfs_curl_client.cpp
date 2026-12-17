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

static size_t RequestHeaderCallback(void *contents, size_t size, size_t nmemb, void *userp) {
	auto total_size = size * nmemb;
	string header(char_ptr_cast(contents), total_size);
	auto &header_collection = *static_cast<vector<HTTPHeaders> *>(userp);

	// Trim trailing \r\n
	if (!header.empty() && header.back() == '\n') {
		header.pop_back();
		if (!header.empty() && header.back() == '\r') {
			header.pop_back();
		}
	}

	// If header starts with HTTP/... curl has followed a redirect and we have a new Header,
	// so we push back a new header_collection and store headers from the redirect there.
	if (header.rfind("HTTP/", 0) == 0) {
		header_collection.emplace_back();
		header_collection.back().InsertIfAbsent("__RESPONSE_STATUS__", header);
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
		header_collection.back().Append(std::move(name), std::move(value));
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
	SetOption(CURLOPT_PROTOCOLS_STR, "http,https");
	SetOption(CURLOPT_REDIR_PROTOCOLS_STR, "http,https");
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
	vector<HTTPHeaders> header_collection;
};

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

	class RequestInterruptState {
	public:
		RequestInterruptState(HTTPFSCurlClient &client_p, BaseRequest &request_p)
		    : client(client_p), request(request_p),
		      enabled(bool(request_p.interrupt_context) || request_p.deadline.IsValid()) {
			request.InterruptCheck();
			if (!enabled) {
				return;
			}
			try {
				client.curl->SetOption(CURLOPT_XFERINFOFUNCTION, ProgressCallback);
				client.curl->SetOption(CURLOPT_XFERINFODATA, this);
				client.curl->SetOption(CURLOPT_NOPROGRESS, 0L);
			} catch (...) {
				client.curl.reset();
				throw;
			}
		}

		~RequestInterruptState() {
			if (!enabled || !client.curl) {
				return;
			}
			try {
				client.curl->SetOption(CURLOPT_NOPROGRESS, 1L);
				client.curl->SetOption(CURLOPT_XFERINFOFUNCTION, nullptr);
				client.curl->SetOption(CURLOPT_XFERINFODATA, nullptr);
			} catch (...) {
				// A reusable handle must not retain a callback to this request.
				client.curl.reset();
			}
		}

		void RethrowInterrupt() const {
			if (error) {
				std::rethrow_exception(error);
			}
		}

	private:
		static int ProgressCallback(void *userp, curl_off_t, curl_off_t, curl_off_t, curl_off_t) {
			auto &state = *static_cast<RequestInterruptState *>(userp);
			try {
				state.RethrowInterrupt();
				state.request.InterruptCheck();
				return 0;
			} catch (...) {
				// Do not unwind through curl's C stack. Raise the original error after the transfer returns.
				state.error = std::current_exception();
				return 1;
			}
		}

	private:
		HTTPFSCurlClient &client;
		BaseRequest &request;
		const bool enabled;
		std::exception_ptr error;
	};

	class GetTransferState {
	public:
		GetTransferState(HTTPFSCurlClient &client_p, GetRequestInfo &request_p)
		    : client(client_p), request(request_p), stream_content(bool(request.content_handler)) {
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
			const bool include_body = !stream_content || client.request_info->response_code >= 400;
			unique_ptr<HTTPResponse> response;
			try {
				if (error) {
					std::rethrow_exception(error);
				}
				if (stopped) {
					result = CURLE_OK;
				}

				if (result == CURLE_OK && !response_handler_called) {
					response_handler_called = true;
					response = client.TransformResponseCurl(result, include_body);
					// a response that never arrived carries a request error and is not handed to the handler
					if (request.response_handler && !response->HasRequestError()) {
						request.response_handler(*response);
					}
				}
			} catch (...) {
				RecordMetrics();
				throw;
			}
			RecordMetrics();
			if (!response) {
				response = client.TransformResponseCurl(result, include_body);
			}
			return response;
		}

	private:
		static size_t HeaderCallback(void *contents, size_t size, size_t nmemb, void *userp) {
			auto &state = *static_cast<GetTransferState *>(userp);
			const auto total_size = RequestHeaderCallback(
			    contents, size, nmemb, static_cast<void *>(&state.client.request_info->header_collection));
			if (total_size == 0 || !state.IsEndOfHeaders(contents, total_size)) {
				return total_size;
			}
			try {
				if (!state.response_started && !state.StartResponse()) {
					return state.stopped ? 0 : total_size;
				}
			} catch (...) {
				state.error = std::current_exception();
				return 0;
			}
			return total_size;
		}

		static size_t WriteCallback(void *contents, size_t size, size_t nmemb, void *userp) {
			auto &state = *static_cast<GetTransferState *>(userp);
			const auto total_size = size * nmemb;
			try {
				return state.Write(contents, total_size);
			} catch (...) {
				state.error = std::current_exception();
				return 0;
			}
		}

		static bool IsEndOfHeaders(void *contents, idx_t size) {
			auto header = const_char_ptr_cast(contents);
			return (size == 2 && header[0] == '\r' && header[1] == '\n') || (size == 1 && header[0] == '\n');
		}

		size_t Write(void *contents, idx_t size) {
			if (!response_started && !StartResponse()) {
				return stopped ? 0 : size;
			}
			if (!stream_content) {
				client.request_info->body.append(char_ptr_cast(contents), size);
			} else if (client.request_info->response_code >= 400) {
				// an error body is buffered for the message, not streamed: cap it, the content handler's own limit does
				// not apply to it
				auto &body = client.request_info->body;
				if (body.size() < HTTPFSParams::MAX_BUFFERED_ERROR_BODY) {
					body.append(char_ptr_cast(contents),
					            MinValue<idx_t>(size, HTTPFSParams::MAX_BUFFERED_ERROR_BODY - body.size()));
				}
			} else if (!request.content_handler(const_data_ptr_cast(contents), size)) {
				stopped = true;
				return 0;
			}
			bytes_received += size;
			return size;
		}

		bool StartResponse() {
			auto response_code = client.curl->GetResponseCode();
			client.request_info->response_code = response_code;
			if (response_code < 200 || (response_code >= 300 && response_code < 400)) {
				return false;
			}
			response_started = true;
			if (!stream_content || response_code >= 400) {
				return true;
			}
			response_handler_called = true;
			if (request.response_handler) {
				auto response = client.TransformResponseCurl(CURLE_OK, false);
				if (!request.response_handler(*response)) {
					stopped = true;
					return false;
				}
			}
			return true;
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
		const bool stream_content;
		std::exception_ptr error;
		idx_t bytes_received = 0;
		bool response_started = false;
		bool response_handler_called = false;
		bool stopped = false;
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
		RequestInterruptState interrupt(*this, info);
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
			interrupt.RethrowInterrupt();
			return transfer.Finish(res);
		}
	}

	unique_ptr<HTTPResponse> Put(PutRequestInfo &info) override {
		AddUserAgentIfAvailable(info.params.Cast<HTTPFSParams>(), info.headers);
		ResetRequestInfo();
		RequestInterruptState interrupt(*this, info);
		if (state) {
			state->RecordRequest(RequestType::PUT_REQUEST);
			state->RecordBytesSent(info.buffer_in_len);
		}

		auto curl_headers = TransformHeadersCurl(info.headers);
		if (!info.headers.HasHeader("Content-Type")) {
			curl_headers.Add("Content-Type: " + info.content_type);
		}
		// transform parameters
		request_info->url = info.url;

		CURLcode res;
		{
			CURLURLHandle url(curl_base_url);
			SetRequestURL(url, info.url, info.path);

			curl->SetOption(CURLOPT_URL, nullptr);
			curl->SetOption(CURLOPT_CURLU, url.Get());

			// Perform PUT
			curl->SetOption(CURLOPT_CUSTOMREQUEST, "PUT");
			// Include PUT body
			curl->SetOption(CURLOPT_POSTFIELDS, const_char_ptr_cast(info.buffer_in));
			curl->SetOption(CURLOPT_POSTFIELDSIZE_LARGE, NumericCast<curl_off_t>(info.buffer_in_len));

			// Apply headers
			curl->SetOption(CURLOPT_HTTPHEADER, curl_headers.Get());

			res = curl->Execute();
			curl->SetOption(CURLOPT_CUSTOMREQUEST, nullptr);
			curl->SetOption(CURLOPT_POSTFIELDS, nullptr);
			curl->SetOption(CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(0));
		}

		interrupt.RethrowInterrupt();
		request_info->response_code = curl->GetResponseCode();

		return TransformBufferedResponseCurl(res);
	}

	unique_ptr<HTTPResponse> Head(HeadRequestInfo &info) override {
		AddUserAgentIfAvailable(info.params.Cast<HTTPFSParams>(), info.headers);
		ResetRequestInfo();
		RequestInterruptState interrupt(*this, info);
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

		interrupt.RethrowInterrupt();
		request_info->response_code = curl->GetResponseCode();
		return TransformBufferedResponseCurl(res);
	}

	unique_ptr<HTTPResponse> Delete(DeleteRequestInfo &info) override {
		AddUserAgentIfAvailable(info.params.Cast<HTTPFSParams>(), info.headers);
		ResetRequestInfo();
		RequestInterruptState interrupt(*this, info);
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
		interrupt.RethrowInterrupt();
		request_info->response_code = curl->GetResponseCode();
		return TransformBufferedResponseCurl(res);
	}

	unique_ptr<HTTPResponse> Options(OptionsRequestInfo &info) override {
		ResetRequestInfo();
		RequestInterruptState interrupt(*this, info);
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

		interrupt.RethrowInterrupt();
		request_info->response_code = curl->GetResponseCode();
		return TransformBufferedResponseCurl(res);
	}

	unique_ptr<HTTPResponse> Post(PostRequestInfo &info) override {
		AddUserAgentIfAvailable(info.params.Cast<HTTPFSParams>(), info.headers);
		ResetRequestInfo();
		RequestInterruptState interrupt(*this, info);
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
			curl->SetOption(CURLOPT_CUSTOMREQUEST, nullptr);
			curl->SetOption(CURLOPT_POSTFIELDS, nullptr);
			curl->SetOption(CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(0));
			curl->SetOption(CURLOPT_POST, 0L);
		}

		interrupt.RethrowInterrupt();
		request_info->response_code = curl->GetResponseCode();
		info.buffer_out = request_info->body;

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

	unique_ptr<HTTPResponse> TransformResponseCurl(CURLcode res, bool include_body = true) {
		auto status_code = HTTPUtil::ToStatusCode(request_info->response_code);
		auto response = make_uniq<HTTPResponse>(status_code);
		if (res != CURLcode::CURLE_OK) {
			long os_errno = 0; // NOLINT(google-runtime-int): required by curl_easy_getinfo
			curl_easy_getinfo(*curl, CURLINFO_OS_ERRNO, &os_errno);
			if (os_errno == 0) {
				os_errno = curl->GetExecuteErrno();
			}
			response->request_error =
			    HTTPFSUtil::DescribeRequestError(curl_easy_strerror(res), static_cast<int>(os_errno));
			return response;
		}
		if (request_info->response_code == 0) {
			// curl reported success without a status line: the connection ended before a response arrived
			response->url = request_info->url;
			response->request_error =
			    HTTPFSUtil::DescribeRequestError("the connection ended before a response arrived");
			return response;
		}
		if (include_body) {
			response->body = request_info->body;
		}
		response->url = request_info->url;
		response->reason = HTTPUtil::GetStatusMessage(status_code);
		if (!request_info->header_collection.empty()) {
			response->headers = request_info->header_collection.back();
			// We should not return __RESPONSE_STATUS__ to the user. It's only there for debugging.
			response->headers.RemoveAll("__RESPONSE_STATUS__");
		}
		// ResetRequestInfo();
		return response;
	}

	unique_ptr<HTTPResponse> TransformBufferedResponseCurl(CURLcode res) {
		auto response = TransformResponseCurl(res);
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
