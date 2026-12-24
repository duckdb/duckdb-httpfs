#include "http/httpfs_client.hpp"
#include "http/http_state.hpp"
#define CPPHTTPLIB_OPENSSL_SUPPORT
#include "httplib.hpp"

#include <cerrno>

namespace duckdb {

class HTTPFSClient : public HTTPClient {
private:
	class GetTransferState {
	public:
		GetTransferState(HTTPFSClient &client_p, GetRequestInfo &request_p)
		    : client(client_p), request(request_p), request_monotonic_start(TimePoint::Tick()) {
		}

	public:
		bool HandleResponse(const duckdb_httplib_openssl::Response &response) {
			auto http_response = client.TransformResponse(response);
			if (static_cast<int>(http_response->status) >= 400) {
				deferred_response = std::move(http_response);
				return true;
			}
			if (request.response_handler && !request.response_handler(*http_response)) {
				stopped_response = std::move(http_response);
				return false;
			}
			return true;
		}

		bool HandleContent(const char *data, size_t data_length) {
			RecordFirstByte();
			auto chunk_size = NumericCast<idx_t>(data_length);
			total_bytes += chunk_size;
			if (client.state) {
				client.state->RecordBytesReceived(chunk_size);
			}
			if (deferred_response) {
				// an error body is buffered for the message, not streamed: cap it, the content handler's own limit does
				// not apply to it
				auto &body = deferred_response->body;
				if (body.size() < HTTPFSParams::MAX_BUFFERED_ERROR_BODY) {
					body.append(data, MinValue<idx_t>(chunk_size, HTTPFSParams::MAX_BUFFERED_ERROR_BODY - body.size()));
				}
				return true;
			}
			return !request.content_handler || request.content_handler(const_data_ptr_cast(data), chunk_size);
		}

		unique_ptr<HTTPResponse> Finish(duckdb_httplib_openssl::Result result) {
			request.bytes_received = total_bytes;
			if (stopped_response) {
				return std::move(stopped_response);
			}
			// Error headers can arrive before the body transfer fails.
			if (result.error() != duckdb_httplib_openssl::Error::Success) {
				return client.TransformResult(result, std::move(deferred_response));
			}
			if (deferred_response) {
				if (request.response_handler) {
					request.response_handler(*deferred_response);
				}
				return std::move(deferred_response);
			}
			return client.TransformResult(result);
		}

	private:
		void RecordFirstByte() {
			if (!first_chunk) {
				return;
			}
			first_chunk = false;
			request.have_time_to_fst_byte = true;
			const auto elapsed_nanos = TimePoint::ElapsedNanos(request_monotonic_start, TimePoint::Tick());
			request.time_to_fst_byte_sec = elapsed_nanos > 0 ? static_cast<double>(elapsed_nanos) / 1e9 : 0;
		}

	private:
		HTTPFSClient &client;
		GetRequestInfo &request;
		const TimePoint request_monotonic_start;
		idx_t total_bytes = 0;
		bool first_chunk = true;
		unique_ptr<HTTPResponse> deferred_response;
		unique_ptr<HTTPResponse> stopped_response;
	};

public:
	HTTPFSClient(HTTPFSParams &http_params, const string &proto_host_port) : HTTPClient(proto_host_port) {
		client = make_uniq<duckdb_httplib_openssl::Client>(proto_host_port);
		Initialize(http_params);
	}

public:
	void Initialize(HTTPParams &http_p) override {
		auto &http_params = http_p.Cast<HTTPFSParams>();
		http_params.PrepareTransportReuseDomain();
		const auto new_reuse_domain = http_params.GetTransportReuseDomain();
		const bool connection_changed =
		    !transport_reuse_domain.IsValid() || transport_reuse_domain.GetIndex() != new_reuse_domain;
		if (transport_reuse_domain.IsValid() && connection_changed) {
			client = make_uniq<duckdb_httplib_openssl::Client>(GetBaseUrl());
		}
		client->set_follow_location(http_params.follow_location);
		client->set_keep_alive(http_params.keep_alive);
		// Reinstalling unchanged trust would invalidate the pooled TLS connection.
		if (connection_changed) {
			// the bundle is read through the database's file system and handed over in memory
			shared_ptr<const string> bundle;
			if (http_params.VerifyServerCertificate() && HTTPFSUtil::IsSecureConnection(GetBaseUrl())) {
				bundle = http_params.http_util.Cast<HTTPFSUtil>().GetCertificateBundle(http_params.ca_cert_file);
			}
			if (bundle) {
				client->set_ca_cert_store(duckdb_httplib_openssl::tls::create_ca_store(bundle->data(), bundle->size()));
			} else {
				client->set_ca_cert_path("");
			}
		}
		client->enable_server_certificate_verification(http_params.VerifyServerCertificate());
		client->set_write_timeout(NumericCast<time_t>(http_params.timeout),
		                          NumericCast<time_t>(http_params.timeout_usec));
		client->set_read_timeout(NumericCast<time_t>(http_params.timeout),
		                         NumericCast<time_t>(http_params.timeout_usec));
		client->set_connection_timeout(NumericCast<time_t>(http_params.timeout),
		                               NumericCast<time_t>(http_params.timeout_usec));
		client->set_decompress(false);
		if (!http_params.bearer_token.empty()) {
			client->set_bearer_token_auth(http_params.bearer_token.c_str());
		} else {
			client->set_bearer_token_auth("");
		}

		if (connection_changed && !http_params.http_proxy.empty()) {
			client->set_proxy(http_params.http_proxy, NumericCast<int>(http_params.http_proxy_port));
		} else if (connection_changed) {
			client->set_proxy("", -1);
		}
		if (!http_params.http_proxy_username.empty()) {
			client->set_proxy_basic_auth(http_params.http_proxy_username, http_params.http_proxy_password);
		} else {
			client->set_proxy_basic_auth("", "");
		}
		state = http_params.state;
		transport_reuse_domain = new_reuse_domain;
	}

	bool CanReuse(const HTTPParams &http_p) const override {
		auto &http_params = http_p.Cast<HTTPFSParams>();
		return http_params.CanReuseTransport() && transport_reuse_domain.IsValid() &&
		       transport_reuse_domain.GetIndex() == http_params.GetTransportReuseDomain();
	}

	void Cleanup() override {
		state = nullptr;
		client->set_bearer_token_auth("");
		client->set_proxy_basic_auth("", "");
		client->set_ca_cert_path("");
	}

	static void AddUserAgentIfAvailable(HTTPFSParams &http_params, HTTPHeaders &header_map) {
		if (!http_params.user_agent.empty()) {
			header_map.InsertIfAbsent("User-Agent", http_params.user_agent);
		}
	}

	unique_ptr<HTTPResponse> Get(GetRequestInfo &info) override {
		AddUserAgentIfAvailable(info.params.Cast<HTTPFSParams>(), info.headers);
		if (state) {
			state->RecordRequest(RequestType::GET_REQUEST);
		}
		auto headers = TransformHeaders(info.headers);
		if (!info.response_handler && !info.content_handler) {
			return TransformBufferedResult(client->Get(info.path, headers));
		}
		GetTransferState transfer(*this, info);
		auto result = client->Get(
		    info.path.c_str(), headers,
		    [&](const duckdb_httplib_openssl::Response &response) { return transfer.HandleResponse(response); },
		    [&](const char *data, size_t data_length) { return transfer.HandleContent(data, data_length); });
		return transfer.Finish(std::move(result));
	}
	unique_ptr<HTTPResponse> Put(PutRequestInfo &info) override {
		return SendBodyRequest(info, info.buffer_in, info.buffer_in_len, info.content_type, false);
	}

	unique_ptr<HTTPResponse> Head(HeadRequestInfo &info) override {
		AddUserAgentIfAvailable(info.params.Cast<HTTPFSParams>(), info.headers);
		if (state) {
			state->RecordRequest(RequestType::HEAD_REQUEST);
		}
		auto headers = TransformHeaders(info.headers);
		return TransformBufferedResult(client->Head(info.path, headers));
	}

	unique_ptr<HTTPResponse> Delete(DeleteRequestInfo &info) override {
		AddUserAgentIfAvailable(info.params.Cast<HTTPFSParams>(), info.headers);
		if (state) {
			state->RecordRequest(RequestType::DELETE_REQUEST);
		}
		auto headers = TransformHeaders(info.headers);
		return TransformBufferedResult(client->Delete(info.path, headers));
	}

	unique_ptr<HTTPResponse> Options(OptionsRequestInfo &info) override {
		if (state) {
			state->RecordRequest(RequestType::OPTIONS_REQUEST);
		}
		auto headers = TransformHeaders(info.headers);
		return TransformBufferedResult(client->Options(info.path, headers));
	}

	unique_ptr<HTTPResponse> Patch(PatchRequestInfo &info) override {
		// PatchRequestInfo borrows its body: buffer_in must stay alive until this synchronous request returns.
		return SendBodyRequest(info, info.buffer_in, info.buffer_in_len, info.content_type, true);
	}

	unique_ptr<HTTPResponse> Post(PostRequestInfo &info) override {
		AddUserAgentIfAvailable(info.params.Cast<HTTPFSParams>(), info.headers);
		if (state) {
			state->RecordRequest(RequestType::POST_REQUEST);
			state->RecordBytesSent(info.buffer_in_len);
		}
		// We use a custom Request method here, because there is no Post call with a contentreceiver in httplib
		duckdb_httplib_openssl::Request req;
		if (info.send_post_as_get_request) {
			req.method = "GET";
		} else {
			req.method = "POST";
		}
		req.path = info.path;
		req.headers = TransformHeaders(info.headers);
		if (req.headers.find("Content-Type") == req.headers.end()) {
			req.headers.emplace("Content-Type", "application/octet-stream");
		}
		req.content_receiver = [&](const char *data, size_t data_length, uint64_t /*offset*/,
		                           uint64_t /*total_length*/) {
			info.buffer_out += string(data, data_length);
			return true;
		};
		// First assign body, this is the body that will be uploaded
		req.body.assign(const_char_ptr_cast(info.buffer_in), info.buffer_in_len);
		auto transformed_req = TransformResult(client->send(req));
		transformed_req->body = info.buffer_out;
		if (state) {
			state->RecordBytesReceived(info.buffer_out.size());
		}
		return transformed_req;
	}

private:
	// Shared PUT/PATCH mechanics. The body travels in the request instead of through a content
	// provider: httplib's redirect handling copies the request on 301/302/307/308 (replaying the
	// method and body) and clears only the body and headers on a 303 — a content provider would
	// still stream the body into the 303's follow-up GET. Two httplib deviations from the curl
	// clients, pinned by http_redirect_policy_test.cpp: the 303 header clear drops ALL request
	// headers, not just the body-describing set the explicit curl loop strips; and a redirect to
	// another origin goes through create_redirect_client, which erases the Authorization,
	// Proxy-Authorization and Cookie headers and does not carry auth settings over.
	unique_ptr<HTTPResponse> SendBodyRequest(BaseRequest &info, const_data_ptr_t buffer_in, idx_t buffer_in_len,
	                                         const string &request_content_type, bool is_patch) {
		AddUserAgentIfAvailable(info.params.Cast<HTTPFSParams>(), info.headers);
		if (state) {
			state->RecordRequest(info.type);
			state->RecordBytesSent(buffer_in_len);
		}
		auto headers = TransformHeaders(info.headers);
		auto body = const_char_ptr_cast(buffer_in);
		auto body_size = NumericCast<size_t>(buffer_in_len);
		// These overloads append Content-Type even when it is already in headers.
		auto content_type = info.headers.HasHeader("Content-Type") ? string() : request_content_type;
		auto result = is_patch ? client->Patch(info.path, headers, body, body_size, content_type)
		                       : client->Put(info.path, headers, body, body_size, content_type);
		return TransformBufferedResult(result);
	}

	static duckdb_httplib_openssl::Headers TransformHeaders(const HTTPHeaders &header_map) {
		duckdb_httplib_openssl::Headers headers;
		for (auto &entry : header_map) {
			headers.emplace(entry.first, HTTPFSHeaderValue::IsEmpty(entry.second) ? string() : entry.second);
		}
		// every request is sent right after its headers: a failed one then reads only its own errno
		errno = 0;
		return headers;
	}

	static unique_ptr<HTTPResponse> TransformResponse(const duckdb_httplib_openssl::Response &response) {
		auto status_code = HTTPUtil::ToStatusCode(response.status);
		auto result = make_uniq<HTTPResponse>(status_code);
		result->body = response.body;
		result->reason = response.reason;
		for (auto &entry : response.headers) {
			result->headers.Append(entry.first, entry.second);
		}
		return result;
	}

	static HTTPRequestErrorType ClassifyRequestError(duckdb_httplib_openssl::Error error) {
		switch (error) {
		case duckdb_httplib_openssl::Error::Success:
			return HTTPRequestErrorType::NONE;
		case duckdb_httplib_openssl::Error::ConnectionTimeout:
		case duckdb_httplib_openssl::Error::Timeout:
			return HTTPRequestErrorType::TIMEOUT;
		case duckdb_httplib_openssl::Error::Connection:
		case duckdb_httplib_openssl::Error::ProxyConnection:
			return HTTPRequestErrorType::CONNECT;
		case duckdb_httplib_openssl::Error::SSLConnection:
		case duckdb_httplib_openssl::Error::SSLServerVerification:
		case duckdb_httplib_openssl::Error::SSLServerHostnameVerification:
			return HTTPRequestErrorType::TLS;
		case duckdb_httplib_openssl::Error::ConnectionClosed:
			return HTTPRequestErrorType::TRANSPORT;
		default:
			// Read also covers malformed responses and client-side limits.
			return HTTPRequestErrorType::UNKNOWN;
		}
	}

	static unique_ptr<HTTPResponse> TransformResult(const duckdb_httplib_openssl::Result &res,
	                                                unique_ptr<HTTPResponse> response = nullptr) {
		const auto os_errno = errno;
		if (res.error() == duckdb_httplib_openssl::Error::Success) {
			D_ASSERT(!response);
			return TransformResponse(res.value());
		} else {
			if (!response) {
				response = make_uniq<HTTPResponse>(HTTPStatusCode::INVALID);
			}
			response->request_error = {ClassifyRequestError(res.error()),
			                           HTTPFSUtil::DescribeRequestError(to_string(res.error()), os_errno)};
			return response;
		}
	}

	unique_ptr<HTTPResponse> TransformBufferedResult(const duckdb_httplib_openssl::Result &res) {
		auto response = TransformResult(res);
		if (state) {
			state->RecordBytesReceived(response->body.size());
		}
		return response;
	}

private:
	unique_ptr<duckdb_httplib_openssl::Client> client;
	optional_ptr<HTTPState> state;
	//! Reuse domain used to configure the current connection.
	optional_idx transport_reuse_domain;
};

unique_ptr<HTTPClient> HTTPFSUtil::InitializeClient(HTTPParams &http_params, const string &proto_host_port) {
	auto &httpfs_params = http_params.Cast<HTTPFSParams>();
	httpfs_params.PrepareTransportReuseDomain();
	auto client = make_uniq<HTTPFSClient>(httpfs_params, proto_host_port);
	return std::move(client);
}

} // namespace duckdb
