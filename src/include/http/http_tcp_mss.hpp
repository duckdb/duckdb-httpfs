#pragma once

#include "duckdb/common/common.hpp"

#include <chrono>
#include <curl/curl.h>

namespace duckdb {
class Logger;

//! Makes a curl handle skip server addresses whose negotiated TCP maximum segment size (MSS) is below a minimum.
//!
//! The open socket callback connects each new socket itself, reads the MSS the two ends agreed on, and refuses a
//! socket whose MSS is too small, which has curl go on with the next address. This replaces curl's own connect for new
//! connections: it does not race IPv6 against IPv4 and the connect cannot be interrupted. Connections curl reuses are
//! not checked, and with a proxy the address is the proxy's. Only the first request of a transfer is checked, as a
//! request after a redirect cannot be started over once the one before it was sent. If every address was skipped, and
//! none timed out, the transfer is run once more and takes the first address that connects, so a request that fails for
//! another reason on one address can take twice as long. Not applied on Windows.
class CURLSocketFilter {
public:
	static constexpr idx_t NO_MINIMUM = 0;

	//! Installs the callbacks on 'curl' the first time and sets the minimum
	void Configure(CURL *curl_p, idx_t min_mss, idx_t connect_timeout_seconds, shared_ptr<Logger> logger_p);
	//! Runs the transfer. If every address of the first request was skipped nothing was sent, so it runs the transfer
	//! once more and keeps the first address that connects.
	CURLcode Perform();

private:
	static curl_socket_t OpenSocket(void *data, curlsocktype purpose, curl_sockaddr *address);
	static int SetSocketOptions(void *data, curl_socket_t fd, curlsocktype purpose);
	void Log(const char *type, const curl_sockaddr &address, int mss) const;

	CURL *curl = nullptr;
	idx_t min_mss = NO_MINIMUM;
	bool installed = false;
	int connect_timeout_ms = 0;
	shared_ptr<Logger> logger;
	//! When the connects of the first request must be done
	std::chrono::steady_clock::time_point connect_deadline;
	//! Per transfer: the addresses skipped, the connects that timed out, and whether one was kept, after which no
	//! address is skipped
	idx_t skipped = 0;
	idx_t timed_out = 0;
	bool kept = false;
	//! The socket the open callback connected, which the options callback tells curl is connected
	curl_socket_t connected_fd = CURL_SOCKET_BAD;
	//! Why the last connect failed
	int connect_errno = 0;
};

} // namespace duckdb
