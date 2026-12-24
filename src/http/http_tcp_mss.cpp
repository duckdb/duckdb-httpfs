#include "http/http_tcp_mss.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/numeric_utils.hpp"
#include "duckdb/logging/logger.hpp"
#include "http/httpfs_client.hpp"

#ifndef _WIN32
#include <cerrno>
#include <chrono>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace duckdb {

#ifndef _WIN32

//! A connect that is given more time than this is not worth waiting for, and keeps the milliseconds in an int
static constexpr idx_t MAX_CONNECT_TIMEOUT_SECONDS = 3600;
//! What curl uses when its connect timeout is 0
static constexpr idx_t DEFAULT_CONNECT_TIMEOUT_SECONDS = 300;

static long RedirectCount(CURL *curl) { // NOLINT(google-runtime-int): required by curl_easy_getinfo
	long redirects = 0;                 // NOLINT(google-runtime-int)
	curl_easy_getinfo(curl, CURLINFO_REDIRECT_COUNT, &redirects);
	return redirects;
}

//! Connects the socket to 'address' within 'timeout_ms'. Returns 0, or the errno that says why it failed.
static int ConnectWithTimeout(curl_socket_t fd, const curl_sockaddr &address, int timeout_ms) {
	const int flags = fcntl(fd, F_GETFL, 0);
	if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
		return errno;
	}
	int error = 0;
	if (connect(fd, reinterpret_cast<const sockaddr *>(&address.addr), address.addrlen) != 0) {
		error = errno;
		// an interrupted connect carries on in the background, like one that is still in progress
		if (error == EINPROGRESS || error == EINTR) {
			pollfd wait_for_connect {fd, POLLOUT, 0};
			int ready;
			do {
				ready = poll(&wait_for_connect, 1, timeout_ms);
			} while (ready < 0 && errno == EINTR);
			socklen_t length = sizeof(error);
			if (ready < 0) {
				error = errno;
			} else if (ready == 0) {
				error = ETIMEDOUT;
			} else if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length) != 0) {
				error = errno;
			}
		}
	}
	return error;
}

curl_socket_t CURLSocketFilter::OpenSocket(void *data, curlsocktype purpose, curl_sockaddr *address) {
	auto &filter = *static_cast<CURLSocketFilter *>(data);
	const auto fd = socket(address->family, address->socktype, address->protocol);
	filter.connected_fd = CURL_SOCKET_BAD;
	if (fd == CURL_SOCKET_BAD) {
		return fd;
	}
	// like curl's own sockets, a socket opened here must not leak into child processes
	fcntl(fd, F_SETFD, FD_CLOEXEC);
	if (purpose != CURLSOCKTYPE_IPCXN || filter.min_mss == NO_MINIMUM) {
		return fd;
	}
	// curl gives an address that is not the last one half of its connect timeout. We cannot tell which one is the
	// last, so every address gets half of it, within what is left of the timeout of the first request.
	const long redirects = RedirectCount(filter.curl); // NOLINT(google-runtime-int)
	auto timeout_ms = filter.connect_timeout_ms / 2;
	bool out_of_time = false;
	if (redirects == 0 && !filter.kept) {
		const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(filter.connect_deadline -
		                                                                        std::chrono::steady_clock::now());
		out_of_time = left.count() <= 0;
		timeout_ms = MinValue<int>(timeout_ms,
		                           NumericCast<int>(MinValue<int64_t>(MaxValue<int64_t>(left.count(), 0), INT32_MAX)));
	}
	const int error = out_of_time ? ETIMEDOUT : ConnectWithTimeout(fd, *address, timeout_ms);
	int mss = 0;
	socklen_t length = sizeof(mss);
	// a segment size that cannot be read does not make the address worse
	const bool too_small = error == 0 && getsockopt(fd, IPPROTO_TCP, TCP_MAXSEG, &mss, &length) == 0 && mss > 0 &&
	                       NumericCast<idx_t>(mss) < filter.min_mss;
	// once an address was kept, or after a redirect, the transfer cannot be started over, so it takes the first
	// address that connects
	const bool skip = too_small && !filter.kept && redirects == 0;
	if (error == 0 && too_small) {
		filter.Log(skip ? "min_tcp_mss_skipped" : "min_tcp_mss_kept_below_minimum", *address, mss);
	}
	if (error != 0 || skip) {
		if (error != 0) {
			filter.connect_errno = error;
			filter.timed_out += error == ETIMEDOUT ? 1 : 0;
		}
		filter.skipped += skip ? 1 : 0;
		close(fd);
		errno = error;
		return CURL_SOCKET_BAD;
	}
	filter.kept = true;
	filter.connected_fd = fd;
	return fd;
}

int CURLSocketFilter::SetSocketOptions(void *data, curl_socket_t fd, curlsocktype purpose) {
	auto &filter = *static_cast<CURLSocketFilter *>(data);
	return purpose == CURLSOCKTYPE_IPCXN && fd == filter.connected_fd ? CURL_SOCKOPT_ALREADY_CONNECTED
	                                                                  : CURL_SOCKOPT_OK;
}

void CURLSocketFilter::Log(const char *type, const curl_sockaddr &address, int mss) const {
	// called from C, so nothing may escape
	try {
		if (!logger || !logger->ShouldLog(HTTPFSInfoLogType::NAME, HTTPFSInfoLogType::LEVEL)) {
			return;
		}
		char host[NI_MAXHOST] = {};
		if (getnameinfo(reinterpret_cast<const sockaddr *>(&address.addr), address.addrlen, host, sizeof(host), nullptr,
		                0, NI_NUMERICHOST) != 0) {
			host[0] = '\0';
		}
		logger->WriteLog(HTTPFSInfoLogType::NAME, HTTPFSInfoLogType::LEVEL,
		                 HTTPFSInfoLogType::ConstructLogMessage(
		                     type, host, "mss=" + std::to_string(mss) + " min=" + std::to_string(min_mss)));
	} catch (...) { // NOLINT(bugprone-empty-catch): dropping a log line is better than failing the connection
	}
}

void CURLSocketFilter::Configure(CURL *curl_p, idx_t min_mss_p, idx_t connect_timeout_seconds,
                                 shared_ptr<Logger> logger_p) {
	curl = curl_p;
	if (!installed && min_mss_p != NO_MINIMUM) {
		auto result = curl_easy_setopt(curl, CURLOPT_OPENSOCKETFUNCTION, OpenSocket);
		if (result == CURLE_OK) {
			result = curl_easy_setopt(curl, CURLOPT_OPENSOCKETDATA, this);
		}
		if (result == CURLE_OK) {
			result = curl_easy_setopt(curl, CURLOPT_SOCKOPTFUNCTION, SetSocketOptions);
		}
		if (result == CURLE_OK) {
			result = curl_easy_setopt(curl, CURLOPT_SOCKOPTDATA, this);
		}
		if (result != CURLE_OK) {
			throw IOException("Failed to set the curl socket callbacks: %s", curl_easy_strerror(result));
		}
		installed = true;
	}
	min_mss = min_mss_p;
	// like curl's own connect timeout, 0 stands for its default
	const auto seconds = connect_timeout_seconds == 0 ? DEFAULT_CONNECT_TIMEOUT_SECONDS : connect_timeout_seconds;
	connect_timeout_ms = NumericCast<int>(MinValue<idx_t>(seconds, MAX_CONNECT_TIMEOUT_SECONDS) * 1000);
	logger = std::move(logger_p);
}

CURLcode CURLSocketFilter::Perform() {
	if (min_mss == NO_MINIMUM) {
		return curl_easy_perform(curl);
	}
	skipped = 0;
	timed_out = 0;
	kept = false;
	connect_errno = 0;
	connect_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(connect_timeout_ms);
	auto result = curl_easy_perform(curl);
	// a connection curl reused is not checked, so a request may have been sent on it before the skipped one, in
	// which case it must not be sent again
	long request_size = 0; // NOLINT(google-runtime-int): required by curl_easy_getinfo
	curl_off_t uploaded = 0;
	curl_easy_getinfo(curl, CURLINFO_REQUEST_SIZE, &request_size);
	curl_easy_getinfo(curl, CURLINFO_SIZE_UPLOAD_T, &uploaded);
	if (result != CURLE_OK && skipped > 0 && timed_out == 0 && !kept && request_size == 0 && uploaded == 0) {
		// Every address was skipped before anything was sent. A small segment size is better than no connection, so
		// go on with the first address that connects.
		kept = true;
		connect_errno = 0;
		result = curl_easy_perform(curl);
	}
	if (result == CURLE_COULDNT_CONNECT && connect_errno != 0) {
		// curl does not know why the sockets we opened failed to connect
		errno = connect_errno;
		result = connect_errno == ETIMEDOUT ? CURLE_OPERATION_TIMEDOUT : result;
	}
	return result;
}

#else

void CURLSocketFilter::Configure(CURL *curl_p, idx_t, idx_t, shared_ptr<Logger>) {
	curl = curl_p;
}

CURLcode CURLSocketFilter::Perform() {
	return curl_easy_perform(curl);
}

#endif

} // namespace duckdb
