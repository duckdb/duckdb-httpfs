#include "s3/mock_s3_server.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/mutex.hpp"
#include "duckdb/common/optional.hpp"
#include "duckdb/common/atomic.hpp"
#include "duckdb/common/string_util.hpp"

#define CPPHTTPLIB_OPENSSL_SUPPORT
#include "httplib.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <mutex>
#include <sstream>
#include <thread>

namespace httplib = duckdb_httplib_openssl;

namespace duckdb {

namespace {

static constexpr const char *MOCK_S3_CERTIFICATE = R"PEM(-----BEGIN CERTIFICATE-----
MIIDGjCCAgKgAwIBAgIUTWCWMe9mqyP+NK8dRswpg8l39ikwDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJMTI3LjAuMC4xMB4XDTI2MDkwNDExNTExNVoXDTM2MDkw
MTExNTExNVowFDESMBAGA1UEAwwJMTI3LjAuMC4xMIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAsdJ0J+1+qfChJ69UxVidlhNoKcTLIUh5J8NILk/2nV2n
OFSEFKB1Z2Xsf+6f/1WqRIr+w6Vx+D6/dDJ4fkcSVfjWbSuVM7Jvhw3riBlZMLPW
LBh0AGiqeQ84oAHdiZzrDDqS3NZH9/GFVPrwCqbhN7jigSeiNVykov/Zd3sHCmWL
qER+F7aJaSgr2aLiUJKa1dnATS2xLcaW8St6v0i3kuHZQhmpJm+OI9qOUB0JdgRp
9WT6r7jZJQINDIG13JdKv53XSRFKAMT8uPdIzK0MlXJd/QpnJ5oXqPN2Zgjq4SvP
H3y9Osk04PyvLwgNsw6scpvEeJSHkgmIO+yZIneUUwIDAQABo2QwYjAdBgNVHQ4E
FgQU2+5vFidU38L24c5zLZu//7xYTf0wHwYDVR0jBBgwFoAU2+5vFidU38L24c5z
LZu//7xYTf0wDwYDVR0TAQH/BAUwAwEB/zAPBgNVHREECDAGhwR/AAABMA0GCSqG
SIb3DQEBCwUAA4IBAQBXIKqqQccLkEuPDfTrJWXRjmk35LY9XxxlMubjeF8rtefJ
/fvP0PdVslLwtmYMOFD1e+gDs1Gk2rXEYUvL5te2TpfQ1QTPekCAIu7l42scR6Wc
JwKT0jkQENDXGOv5ERzan9YX3BLT086CX9q0EKQHbrCdiSyMqzEQ1tEc2yQq/Ci2
td+RzMrYLC8gYCYfLHrqgrMbTYJg9UMxY6co0YbnfvGVjfch4HWps6gu2CoTLP3Y
lFDLBg7vN8Q+bB/ky1IaUOD2s0NHL6uPuuB/xgHhMEhZqZ386KjtleXQhKzaHSpL
IQCRTdLYcFvfpO3Vvv+nCD8swRidMXTzwoGBxINq
-----END CERTIFICATE-----
)PEM";

static constexpr const char *MOCK_S3_PRIVATE_KEY = R"PEM(-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCx0nQn7X6p8KEn
r1TFWJ2WE2gpxMshSHknw0guT/adXac4VIQUoHVnZex/7p//VapEiv7DpXH4Pr90
Mnh+RxJV+NZtK5Uzsm+HDeuIGVkws9YsGHQAaKp5DzigAd2JnOsMOpLc1kf38YVU
+vAKpuE3uOKBJ6I1XKSi/9l3ewcKZYuoRH4XtolpKCvZouJQkprV2cBNLbEtxpbx
K3q/SLeS4dlCGakmb44j2o5QHQl2BGn1ZPqvuNklAg0MgbXcl0q/nddJEUoAxPy4
90jMrQyVcl39Cmcnmheo83ZmCOrhK88ffL06yTTg/K8vCA2zDqxym8R4lIeSCYg7
7Jkid5RTAgMBAAECggEAStb+0SEpCp/+S4QE4wwBQv0G/XFYZrkoWJ5dXjSEYEXe
z5vufPntf6eLimplh2LIBxIS2Efk+Cx8ioyFXuxNoMZahNbvdDMYslge9Yhpm9BM
hwGBrPxgJxRLajhuw3C6EksCrZQ39Pf+/D2i0nDa4AdduSrzn47OsdWJcrpiQ7K1
/I54L8q3L9FpW7NH1co0HUH3Knhed7BwCL8+bWI/8r5rCdlsq2auuzygGmhy7Ztx
Lnb2K+/9vCdthRAGm1tMGwikkNuHLB7N1FzEHFizsV9PeuAZE7TQdn3FD4ZVCl7e
G9HpeSBJVS4TAAc1/2aGGg1JU3j/haJ8p5TuApzLjQKBgQDoZDJXmssLkZDZIy2y
InUPDUebcyvl/fne1L/tX9Nxmtq7DQqPLv7RMCPpMwKIAHvzaRhtZMDYaay/us97
aV3Zu7U00uy9+Nx0A/98J6+uKk+Q61W60FRFzspDNZzg6X7Md8EgyTBYHS8POasY
veneZcQj+oh5Ta1LTAZTKNho1QKBgQDD4xKvt9MA0ZzyJkumT6qxBSwKqkcibN3U
7EVlOcUbhpkpErf9+wdpzCO5bOYJIvHxGAbhh8cp0FldmAihaabTcchPzq4rRvOQ
s3758ymq+DObKrQ9+Fq7w76b5u8hnT194p4W4bBgdO/KxZrATKWsy3T6STl5O2+x
iDopOd0chwKBgCQk2VOYxrXA6SdsekH3a/9wUE/UJOK7kq5epo8z1T4ZGKX5DEhi
xc0hUKSHg4BFmwGrudnhzsCaBv02/+gw5iDkOfXCTIHrf9YnfQgBYCiVehSPFaFd
n43P8NNtNj4g8tC4W3hO8k7yEwyqKntJpmMprsztvWYod6h7ZYxvkOEVAoGBAJ/9
W6rHMgBuM4iXfJwWX2x7s+/2CWl1j20zmK5Hk9Sah4fDcSFwoSppABiXd/6oWwE2
RZB4jFN7hzHpVcs39nimaxu7zAcuyQo7gI73auXoGIY4R8SBjuHiy1CcOl2zBqFF
sScxKBRwDdYItQ8wyvQprJ4rplR9FgnjINXBG/YLAoGBAI5RE5/d9aE5MWFica+4
R5PhVuehUuFW1r/Bk4wPNc3/kl3sithuZK4UDyYMB6vtWXrBujP0Ay2Q8uvyiwU2
/fnxG36kuDL67cFGDSJVTSmt3S9OuD49hzZtX4Kqk/ccPglD5YYQBrupVuy81TUJ
sQvWtXkxKsNfOUe42TX0hn78
-----END PRIVATE KEY-----
)PEM";

static ssize_t WriteMockResponseHeaders(httplib::Stream &stream, httplib::Headers &headers) {
	ssize_t total_size = 0;
	for (const auto &header : headers) {
		auto field = header.first + (header.second.empty() ? ":\r\n" : ": " + header.second + "\r\n");
		auto field_size = stream.write(field.data(), field.size());
		if (field_size < 0) {
			return field_size;
		}
		total_size += field_size;
	}
	auto end_size = stream.write("\r\n", 2);
	return end_size < 0 ? end_size : total_size + end_size;
}

static void SetChunkedResponse(httplib::Response &response, const string &data,
                               const vector<pair<string, string>> &response_trailers, bool truncate = false) {
	httplib::Headers trailers;
	string trailer_names;
	for (const auto &trailer : response_trailers) {
		if (trailers.count(trailer.first) == 0) {
			trailer_names += (trailer_names.empty() ? "" : ", ") + trailer.first;
		}
		trailers.emplace(trailer.first, trailer.second);
	}
	if (!trailer_names.empty()) {
		response.set_header("Trailer", trailer_names);
	}
	response.body.clear();
	response.set_chunked_content_provider("application/octet-stream",
	                                      [&data, trailers, truncate](size_t offset, httplib::DataSink &sink) {
		                                      if (offset >= data.size()) {
			                                      if (truncate) {
				                                      return false;
			                                      }
			                                      sink.done_with_trailer(trailers);
			                                      return true;
		                                      }
		                                      const auto length = MinValue<size_t>(7, data.size() - offset);
		                                      if (!sink.write(data.data() + offset, length)) {
			                                      return false;
		                                      }
		                                      if (offset + length == data.size() && !truncate) {
			                                      sink.done_with_trailer(trailers);
		                                      }
		                                      return true;
	                                      });
}

static string ExtractCredentialKey(const string &authorization) {
	auto credential_pos = authorization.find("Credential=");
	if (credential_pos == string::npos) {
		return string();
	}
	credential_pos += strlen("Credential=");
	auto end_pos = authorization.find('/', credential_pos);
	if (end_pos == string::npos) {
		return authorization.substr(credential_pos);
	}
	return authorization.substr(credential_pos, end_pos - credential_pos);
}

static string ExtractCredentialRegion(const string &authorization) {
	auto credential_pos = authorization.find("Credential=");
	if (credential_pos == string::npos) {
		return string();
	}
	credential_pos += strlen("Credential=");
	auto key_end = authorization.find('/', credential_pos);
	if (key_end == string::npos) {
		return string();
	}
	auto date_end = authorization.find('/', key_end + 1);
	if (date_end == string::npos) {
		return string();
	}
	auto region_end = authorization.find('/', date_end + 1);
	if (region_end == string::npos) {
		return string();
	}
	return authorization.substr(date_end + 1, region_end - date_end - 1);
}

static bool ParseRange(const string &range, idx_t object_size, idx_t &start, idx_t &end) {
	static constexpr const char *PREFIX = "bytes=";
	if (range.rfind(PREFIX, 0) != 0) {
		return false;
	}
	auto dash_pos = range.find('-', strlen(PREFIX));
	if (dash_pos == string::npos) {
		return false;
	}
	try {
		start = std::stoull(range.substr(strlen(PREFIX), dash_pos - strlen(PREFIX)));
		end = std::stoull(range.substr(dash_pos + 1));
	} catch (...) {
		return false;
	}
	return start <= end && end < object_size;
}

static bool ConsumeBehavior(atomic<idx_t> &remaining) {
	auto current = remaining.load();
	while (current > 0) {
		if (remaining.compare_exchange_weak(current, current - 1)) {
			return true;
		}
	}
	return false;
}

static string GetHeader(const httplib::Request &request, const string &header) {
	if (!request.has_header(header)) {
		return string();
	}
	return request.get_header_value(header);
}

static idx_t CountHeader(const httplib::Request &request, const string &header) {
	idx_t result = 0;
	for (const auto &entry : request.headers) {
		if (StringUtil::CIEquals(entry.first, header)) {
			result++;
		}
	}
	return result;
}

static idx_t CountDeleteKeys(const string &body) {
	idx_t result = 0;
	idx_t position = 0;
	while ((position = body.find("<Object>", position)) != string::npos) {
		result++;
		position += strlen("<Object>");
	}
	return result;
}

static void SetETagHeader(httplib::Response &response, MockS3ETagBehavior behavior, const string &value) {
	if (behavior == MockS3ETagBehavior::VALUE) {
		response.set_header("ETag", value);
	} else if (behavior == MockS3ETagBehavior::EMPTY) {
		response.set_header("ETag", "");
	}
}

static string GetParameter(const httplib::Request &request, const string &parameter) {
	if (!request.has_param(parameter)) {
		return string();
	}
	return request.get_param_value(parameter);
}

struct MockS3BodyDigest {
	static string Compute(const string &body) {
		uint64_t hash = 14695981039346656037ULL;
		for (const auto byte : body) {
			hash ^= static_cast<uint8_t>(byte);
			hash *= 1099511628211ULL;
		}
		return StringUtil::Format("%016llx", static_cast<unsigned long long>(hash));
	}
};

struct MockS3XMLText {
	static string Escape(const string &text) {
		std::stringstream result;
		for (const auto character : text) {
			switch (character) {
			case '&':
				result << "&amp;";
				break;
			case '<':
				result << "&lt;";
				break;
			case '>':
				result << "&gt;";
				break;
			default:
				result << character;
			}
		}
		return result.str();
	}
};

static optional_idx GetPartNumber(const httplib::Request &request) {
	auto part_number = GetParameter(request, "partNumber");
	if (part_number.empty()) {
		return {};
	}
	try {
		return {NumericCast<idx_t>(std::stoull(part_number))};
	} catch (...) {
		return {};
	}
}

struct MockS3ManifestPart {
	idx_t part_number;
	string etag;
};

struct MockS3CompletionManifest {
	static bool TryParse(const string &body, vector<MockS3ManifestPart> &parts) {
		idx_t position = 0;
		if (!Consume(body, position, "<CompleteMultipartUpload xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">")) {
			return false;
		}

		while (!Consume(body, position, "</CompleteMultipartUpload>")) {
			MockS3ManifestPart part;
			string part_number;
			if (!Consume(body, position, "<Part><ETag>") || !ReadUntil(body, position, "</ETag>", part.etag) ||
			    !Consume(body, position, "<PartNumber>") || !ReadUntil(body, position, "</PartNumber>", part_number) ||
			    !Consume(body, position, "</Part>") || !TryParsePartNumber(part_number, part.part_number)) {
				return false;
			}
			parts.push_back(std::move(part));
		}
		return !parts.empty() && position == body.size();
	}

private:
	static bool Consume(const string &body, idx_t &position, const string &value) {
		if (body.compare(position, value.size(), value) != 0) {
			return false;
		}
		position += value.size();
		return true;
	}

	static bool ReadUntil(const string &body, idx_t &position, const string &delimiter, string &result) {
		auto delimiter_position = body.find(delimiter, position);
		if (delimiter_position == string::npos) {
			return false;
		}
		result = body.substr(position, delimiter_position - position);
		position = delimiter_position + delimiter.size();
		return true;
	}

	static bool TryParsePartNumber(const string &value, idx_t &result) {
		if (value.empty()) {
			return false;
		}
		try {
			size_t parsed_length;
			result = NumericCast<idx_t>(std::stoull(value, &parsed_length));
			return parsed_length == value.size() && result > 0;
		} catch (...) {
			return false;
		}
	}
};

} // namespace

struct MockS3Server::Impl {
public:
	struct UploadedPart {
		string etag;
		string body;
	};

	struct ActivePartUpload {
		ActivePartUpload(Impl &server_p, idx_t part_number) : server(server_p) {
			server.get().BeginPartUpload(part_number);
		}

		~ActivePartUpload() {
			server.get().FinishPartUpload();
		}

	public:
		reference<Impl> server;
	};

public:
	static unique_ptr<httplib::Server> CreateServer(bool use_ssl) {
		if (!use_ssl) {
			return make_uniq<httplib::Server>();
		}
		httplib::SSLServer::PemMemory pem {MOCK_S3_CERTIFICATE,
		                                   strlen(MOCK_S3_CERTIFICATE),
		                                   MOCK_S3_PRIVATE_KEY,
		                                   strlen(MOCK_S3_PRIVATE_KEY),
		                                   nullptr,
		                                   0,
		                                   nullptr};
		auto result = make_uniq<httplib::SSLServer>(pem);
		if (!result->is_valid()) {
			throw IOException("Failed to initialize mock S3 TLS server");
		}
		return result;
	}

	explicit Impl(MockS3ServerConfig config_p)
	    : config(std::move(config_p)), live_generation(config.object.generation), live_version(config.object.version),
	      server_owner(CreateServer(config.use_ssl)), server(*server_owner) {
		uploaded_object = config.upload.initial_published_object;
		remaining_put_failures = config.failures.transient_put_failures;
		remaining_get_failures = config.failures.transient_get_failures;
		remaining_range_behavior_requests = config.range.behavior_requests;
		remaining_head_failures = config.failures.transient_head_failures;
		remaining_head_not_found = config.failures.head_not_found_requests;
		remaining_delete_failures = config.failures.transient_delete_failures;
		remaining_delete_disconnects = config.failures.transient_delete_disconnects;
		remaining_post_failures = config.failures.transient_post_failures;
		remaining_completion_faults = config.failures.completion_fault.count;
		remaining_bulk_delete_failures = config.bulk_delete.transient_failures;
		if (config.range.behavior == MockS3RangeBehavior::SHORT_SUCCESS && config.range.behavior_requests > 0) {
			server.set_keep_alive_max_count(1);
		}
		if (config.metadata.exact_empty_response_headers) {
			server.set_header_writer(WriteMockResponseHeaders);
		}
		// Keep-alive connections pin a worker until they close; size the pool above any client fan-out under test.
		server.new_task_queue = [] {
			return new httplib::ThreadPool(64);
		};
		RegisterRoutes();
		port = server.bind_to_any_port("127.0.0.1");
		if (port <= 0) {
			throw IOException("Failed to bind mock S3 server");
		}
		server_thread = std::thread([this]() { server.listen_after_bind(); });
		server.wait_until_ready();
	}

	~Impl() {
		ReleasePartUploads();
		ReleaseMultipartInitialization();
		server.stop();
		if (server_thread.joinable()) {
			server_thread.join();
		}
	}

public:
	string Endpoint() const {
		return StringUtil::Format("127.0.0.1:%d", port);
	}

	string S3Path() const {
		return StringUtil::Format("s3://%s/%s", config.object.bucket, config.object.key);
	}

	string HTTPPath() const {
		return StringUtil::Format("%s://%s%s/%s/%s", config.use_ssl ? "https" : "http", Endpoint(),
		                          config.endpoint_base_path, config.object.bucket, config.object.key);
	}

	vector<MockS3RequestObservation> Observations() const DUCKDB_EXCLUDES(observation_lock) {
		annotated_lock_guard<annotated_mutex> lock(observation_lock);
		return observations;
	}

	string UploadedObject() const DUCKDB_EXCLUDES(upload_lock) {
		annotated_lock_guard<annotated_mutex> lock(upload_lock);
		return uploaded_object;
	}

	string CompletionBody() const DUCKDB_EXCLUDES(upload_lock) {
		annotated_lock_guard<annotated_mutex> lock(upload_lock);
		return completion_body;
	}

	idx_t MaximumConcurrentPartUploads() const DUCKDB_EXCLUDES(upload_lock) {
		annotated_lock_guard<annotated_mutex> lock(upload_lock);
		return maximum_active_part_uploads;
	}

	bool WaitForPartUpload(idx_t part_number) DUCKDB_EXCLUDES(upload_lock) {
		annotated_unique_lock<annotated_mutex> lock(upload_lock);
		return part_upload_started.wait_for(lock, std::chrono::seconds(5),
		                                    [this, part_number]() DUCKDB_REQUIRES(upload_lock) {
			                                    return parts_seen.find(part_number) != parts_seen.end();
		                                    });
	}

	void ReleasePartUpload(idx_t part_number) DUCKDB_EXCLUDES(upload_lock) {
		{
			annotated_lock_guard<annotated_mutex> lock(upload_lock);
			released_part_numbers.insert(part_number);
		}
		part_upload_release.notify_all();
	}

	void ReleasePartUploads() DUCKDB_EXCLUDES(upload_lock) {
		{
			annotated_lock_guard<annotated_mutex> lock(upload_lock);
			part_uploads_released = true;
		}
		part_upload_release.notify_all();
	}

	bool WaitForMultipartInitialization() DUCKDB_EXCLUDES(initialization_lock) {
		annotated_unique_lock<annotated_mutex> lock(initialization_lock);
		return initialization_started.wait_for(
		    lock, std::chrono::seconds(5),
		    [this]() DUCKDB_REQUIRES(initialization_lock) { return initialization_seen; });
	}

	void ReleaseMultipartInitialization() DUCKDB_EXCLUDES(initialization_lock) {
		{
			annotated_lock_guard<annotated_mutex> lock(initialization_lock);
			initialization_released = true;
		}
		initialization_release.notify_all();
	}

	bool WaitForFullGet() DUCKDB_EXCLUDES(full_get_lock) {
		annotated_unique_lock<annotated_mutex> lock(full_get_lock);
		return full_get_started.wait_for(lock, std::chrono::seconds(5),
		                                 [this]() DUCKDB_REQUIRES(full_get_lock) { return full_get_seen; });
	}

	void ReleaseFullGet() DUCKDB_EXCLUDES(full_get_lock) {
		{
			annotated_lock_guard<annotated_mutex> lock(full_get_lock);
			full_get_released = true;
		}
		full_get_release.notify_all();
	}

	void HoldNextObjectGet(MockS3GetHold point) DUCKDB_EXCLUDES(held_get_lock) {
		annotated_lock_guard<annotated_mutex> lock(held_get_lock);
		held_get_point = point;
		held_get_seen = false;
		held_get_released = false;
	}

	//! Claims a hold armed by HoldNextObjectGet at this point
	bool TakeObjectGetHold(MockS3GetHold point) DUCKDB_EXCLUDES(held_get_lock) {
		annotated_lock_guard<annotated_mutex> lock(held_get_lock);
		if (!held_get_point || *held_get_point != point) {
			return false;
		}
		held_get_point.reset();
		return true;
	}

	//! Blocks a claimed GET until ReleaseObjectGet
	void HoldObjectGet() DUCKDB_EXCLUDES(held_get_lock) {
		annotated_unique_lock<annotated_mutex> lock(held_get_lock);
		held_get_seen = true;
		held_get_started.notify_all();
		held_get_release.wait_for(lock, std::chrono::seconds(5),
		                          [this]() DUCKDB_REQUIRES(held_get_lock) { return held_get_released; });
	}

	bool WaitForObjectGet() DUCKDB_EXCLUDES(held_get_lock) {
		annotated_unique_lock<annotated_mutex> lock(held_get_lock);
		return held_get_started.wait_for(lock, std::chrono::seconds(5),
		                                 [this]() DUCKDB_REQUIRES(held_get_lock) { return held_get_seen; });
	}

	void ReleaseObjectGet() DUCKDB_EXCLUDES(held_get_lock) {
		{
			annotated_lock_guard<annotated_mutex> lock(held_get_lock);
			held_get_released = true;
		}
		held_get_release.notify_all();
	}

	bool MatchesRefreshTarget(const httplib::Request &request) const {
		auto range = GetHeader(request, "Range");
		switch (config.auth.refresh_target) {
		case MockS3RefreshTarget::HEAD:
			return request.method == "HEAD";
		case MockS3RefreshTarget::FULL_GET:
			return request.method == "GET" && range.empty();
		case MockS3RefreshTarget::RANGE_GET:
			return request.method == "GET" && !range.empty();
		case MockS3RefreshTarget::PUT:
			return request.method == "PUT";
		case MockS3RefreshTarget::MULTIPART_INITIATE_POST:
			return request.method == "POST" && request.target.find("uploads") != string::npos;
		case MockS3RefreshTarget::MULTIPART_COMPLETE_POST:
			return request.method == "POST" && request.target.find("uploadId") != string::npos;
		case MockS3RefreshTarget::BULK_DELETE_POST:
			return request.method == "POST" && request.target.find("delete") != string::npos;
		case MockS3RefreshTarget::DELETE_OBJECT:
			return request.method == "DELETE";
		case MockS3RefreshTarget::LIST_OBJECTS_GET:
			return request.method == "GET" && request.target.find("list-type=2") != string::npos;
		default:
			throw InternalException("Unknown refresh target");
		}
	}

	//! The bucket a path-style request names: the first path segment after the endpoint's base path,
	//! or an empty string for a path outside the base path
	string RequestBucket(const httplib::Request &request) const {
		if (!StringUtil::StartsWith(request.path, config.endpoint_base_path + "/")) {
			return string();
		}
		auto path = request.path.substr(config.endpoint_base_path.size());
		auto bucket_end = path.find('/', 1);
		return path.substr(1, bucket_end == string::npos ? string::npos : bucket_end - 1);
	}

	//! Whether the request's bucket answers only some key ids (`bucket_key_ids`) and the request is
	//! signed with none of them
	bool IsKeyRefusedForBucket(const httplib::Request &request) const {
		auto entry = config.auth.bucket_key_ids.find(RequestBucket(request));
		if (entry == config.auth.bucket_key_ids.end()) {
			return false;
		}
		auto &allowed_keys = entry->second;
		auto key_id = ExtractCredentialKey(GetHeader(request, "Authorization"));
		return std::find(allowed_keys.begin(), allowed_keys.end(), key_id) == allowed_keys.end();
	}

	bool ShouldRejectStaleCredentials(const httplib::Request &request) const {
		if (IsKeyRefusedForBucket(request)) {
			return true;
		}
		auto authorization = GetHeader(request, "Authorization");
		if (!config.auth.stale_authorization.empty()) {
			return authorization == config.auth.stale_authorization && MatchesRefreshTarget(request);
		}
		return ExtractCredentialKey(authorization) == config.auth.stale_key_id && MatchesRefreshTarget(request);
	}

	bool ShouldRedirectRegion(const httplib::Request &request) const {
		return !config.auth.required_region.empty() &&
		       ExtractCredentialRegion(GetHeader(request, "Authorization")) != config.auth.required_region;
	}

	void Record(const httplib::Request &request, int status) const DUCKDB_EXCLUDES(observation_lock, upload_lock) {
		MockS3RequestObservation observation;
		for (const auto &header : request.headers) {
			auto value = StringUtil::CIEquals(header.first, "x-amz-server-side-encryption-customer-key")
			                 ? string("redacted")
			                 : header.second;
			observation.headers.emplace_back(header.first, std::move(value));
		}
		observation.method = request.method;
		observation.path = request.path;
		observation.target = request.target;
		observation.range = GetHeader(request, "Range");
		observation.if_match = GetHeader(request, "If-Match");
		observation.version_id = GetParameter(request, "versionId");
		observation.authorization = GetHeader(request, "Authorization");
		observation.key_id = ExtractCredentialKey(observation.authorization);
		observation.region = ExtractCredentialRegion(observation.authorization);
		observation.user_agent = GetHeader(request, "User-Agent");
		observation.session_header = GetHeader(request, "X-HTTPFS-Session");
		observation.upload_id = GetParameter(request, "uploadId");
		observation.server_side_encryption = GetHeader(request, "x-amz-server-side-encryption");
		observation.kms_key_id = GetHeader(request, "x-amz-server-side-encryption-aws-kms-key-id");
		observation.sse_customer_algorithm = GetHeader(request, "x-amz-server-side-encryption-customer-algorithm");
		observation.sse_customer_key_md5 = GetHeader(request, "x-amz-server-side-encryption-customer-key-md5");
		observation.has_sse_customer_key = request.has_header("x-amz-server-side-encryption-customer-key");
		if (observation.has_sse_customer_key) {
			auto raw_key = GetHeader(request, "x-amz-server-side-encryption-customer-key");
			observation.sse_customer_key_matches =
			    std::find(config.sse_customer.accepted_keys.begin(), config.sse_customer.accepted_keys.end(),
			              raw_key) != config.sse_customer.accepted_keys.end();
		}
		observation.part_number = GetPartNumber(request);
		observation.body_size = request.body.size();
		observation.body_digest = MockS3BodyDigest::Compute(request.body);
		observation.delete_key_count = CountDeleteKeys(request.body);
		observation.user_agent_count = CountHeader(request, "User-Agent");
		observation.session_header_count = CountHeader(request, "X-HTTPFS-Session");
		observation.status = status;
		observation.remote_port = request.remote_port;
		observation.in_flight_lists = in_flight_lists.load();
		{
			annotated_lock_guard<annotated_mutex> lock(upload_lock);
			observation.multipart_upload_published = multipart_upload_published;
		}

		annotated_lock_guard<annotated_mutex> lock(observation_lock);
		observations.push_back(std::move(observation));
	}

	string GetGeneration(const httplib::Request &request) const {
		if (request.has_param("generation")) {
			return GetParameter(request, "generation");
		}
		annotated_lock_guard<annotated_mutex> guard(generation_lock);
		return live_generation;
	}

	optional_ptr<const string> GetObjectData(const string &generation) const {
		if (generation.empty()) {
			return config.object.data;
		}
		auto entry = config.object.generations.find(generation);
		return entry == config.object.generations.end() ? nullptr : &entry->second;
	}

	void SetObjectHeaders(httplib::Response &response, const string &data, const string &generation) const {
		if (!generation.empty()) {
			response.set_header("x-goog-generation", generation);
		}
		if (config.range.advertise) {
			response.set_header("Accept-Ranges", "bytes");
		} else {
			response.set_header("Accept-Ranges", "none");
		}
		auto content_length = config.metadata.head_content_length.IsValid()
		                          ? config.metadata.head_content_length.GetIndex()
		                          : data.size();
		response.set_header("Content-Length", std::to_string(content_length));
		response.set_header("ETag", config.metadata.etag);
		if (config.metadata.version_on_head && !config.metadata.version_id.empty()) {
			response.set_header("x-amz-version-id", config.metadata.version_id);
		}
		for (const auto &header : config.metadata.response_headers) {
			response.set_header(header.first, header.second);
		}
	}

	bool IsVersioned() const {
		return !config.object.versions.empty();
	}

	//! The S3 version selected by versionId, or the live one
	string GetS3Version(const httplib::Request &request) const {
		if (request.has_param("versionId")) {
			return GetParameter(request, "versionId");
		}
		annotated_lock_guard<annotated_mutex> guard(generation_lock);
		return live_version;
	}

	void SetVersionHeaders(httplib::Response &response, const string &version_id,
	                       const MockS3ObjectVersion &version) const {
		response.set_header("Accept-Ranges", "bytes");
		response.set_header("ETag", version.etag);
		response.set_header("x-amz-version-id", version_id);
	}

	void HandleVersionedObject(const httplib::Request &request, httplib::Response &response) {
		auto version_id = GetS3Version(request);
		auto entry = config.object.versions.find(version_id);
		if (entry == config.object.versions.end()) {
			response.status = 404;
			Record(request, response.status);
			return;
		}
		const auto &version = entry->second;
		if (request.has_header("If-Match") && GetHeader(request, "If-Match") != version.etag) {
			response.status = 412;
			Record(request, response.status);
			return;
		}
		SetVersionHeaders(response, version_id, version);
		if (request.method == "HEAD") {
			response.status = 200;
			response.set_header("Content-Length", std::to_string(version.data.size()));
			Record(request, response.status);
			return;
		}
		auto range = GetHeader(request, "Range");
		if (range.empty()) {
			response.status = 200;
			response.set_content(version.data, "application/octet-stream");
			Record(request, response.status);
			return;
		}
		idx_t range_start;
		idx_t range_end;
		if (!ParseRange(range, version.data.size(), range_start, range_end)) {
			response.status = 416;
			Record(request, response.status);
			return;
		}
		// httplib applies the Range header to the full body
		response.status = 206;
		if (request.method == "GET" && TakeObjectGetHold(MockS3GetHold::AFTER_HEADERS)) {
			// Clients see the headers once body bytes arrive, so send one before holding the rest
			response.set_content_provider(version.data.size(), "application/octet-stream",
			                              [this, &version](size_t offset, size_t length, httplib::DataSink &sink) {
				                              if (!sink.write(version.data.data() + offset, 1)) {
					                              return false;
				                              }
				                              HoldObjectGet();
				                              return length == 1 ||
				                                     sink.write(version.data.data() + offset + 1, length - 1);
			                              });
		} else {
			response.set_content(version.data, "application/octet-stream");
		}
		Record(request, response.status);
	}

	void SendVersionedList(const httplib::Request &request, httplib::Response &response) const {
		string live;
		{
			annotated_lock_guard<annotated_mutex> guard(generation_lock);
			live = live_version;
		}
		const auto &live_object = config.object.versions.at(live);
		response.status = 200;
		response.set_content(StringUtil::Format("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
		                                        "<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">"
		                                        "<Name>%s</Name><IsTruncated>false</IsTruncated>"
		                                        "<Contents><Key>%s</Key>"
		                                        "<LastModified>2026-10-13T12:00:00.000Z</LastModified>"
		                                        "<ETag>%s</ETag><Size>%llu</Size></Contents>"
		                                        "</ListBucketResult>",
		                                        config.object.bucket, config.object.key,
		                                        StringUtil::Replace(live_object.etag, "\"", "&quot;"),
		                                        static_cast<unsigned long long>(live_object.data.size())),
		                     "application/xml");
		Record(request, response.status);
	}

	string GetResponseETag() const {
		return config.metadata.get_etag.empty() ? config.metadata.etag : config.metadata.get_etag;
	}

	void SetGetHeaders(httplib::Response &response, const string &generation) const {
		if (!generation.empty()) {
			response.set_header("x-goog-generation", generation);
		}
		for (auto &header : config.metadata.get_response_headers) {
			response.set_header(header.first, header.second);
		}
		SetETagHeader(response, config.metadata.get_etag_behavior, GetResponseETag());
		if (config.metadata.version_on_get && !config.metadata.version_id.empty()) {
			response.set_header("x-amz-version-id", config.metadata.version_id);
		}
	}

	void SendSlowDown(const httplib::Request &request, httplib::Response &response) const {
		response.status = 503;
		response.set_content("<Error><Code>SlowDown</Code><Message>Please reduce your request rate.</Message></Error>",
		                     "application/xml");
		Record(request, response.status);
	}

	void SendInternalError(const httplib::Request &request, httplib::Response &response) const {
		response.status = 500;
		response.set_content(
		    "<Error><Code>InternalError</Code><Message>We encountered an internal error.</Message></Error>",
		    "application/xml");
		Record(request, response.status);
	}

	void SendDisconnectedResponse(const httplib::Request &request, httplib::Response &response,
	                              int status = 200) const {
		response.status = status;
		response.set_content_provider(1, "application/xml", [](size_t, size_t, httplib::DataSink &) { return false; });
		Record(request, response.status);
	}

	void SendAuthFailure(const httplib::Request &request, httplib::Response &response) const {
		response.status = config.auth.stale_status;
		response.set_content(StringUtil::Format("<Error><Code>%s</Code><Message>stale credentials</Message></Error>",
		                                        config.auth.stale_error_code),
		                     "application/xml");
		for (const auto &header : config.auth.response_headers) {
			response.set_header(header.first, header.second);
		}
		Record(request, response.status);
	}

	void SendRegionRedirect(const httplib::Request &request, httplib::Response &response) const {
		auto &region = config.auth.required_region;
		switch (config.auth.region_redirect_form) {
		case MockS3RegionRedirectForm::HEADER:
			response.status = 301;
			response.set_header("x-amz-bucket-region", region);
			response.set_content("<Error><Code>PermanentRedirect</Code></Error>", "application/xml");
			break;
		case MockS3RegionRedirectForm::BODY_REGION:
			response.status = 400;
			response.set_content("<Error><Code>AuthorizationHeaderMalformed</Code><Message>The authorization header "
			                     "is malformed; the region is wrong; expecting '" +
			                         region + "'</Message><Region>" + region + "</Region></Error>",
			                     "application/xml");
			break;
		}
		Record(request, response.status);
	}

	void SendPutResponse(const httplib::Request &request, httplib::Response &response) {
		auto part_number = GetPartNumber(request);
		auto &response_config = part_number.IsValid() ? config.upload.multipart_part_put : config.upload.object_put;
		response.status = response_config.status;
		if (part_number.IsValid()) {
			auto part = part_number.GetIndex();
			auto etag = StringUtil::Format("\"mock-part-%llu\"", part);
			SetETagHeader(response, response_config.etag, etag);
			annotated_lock_guard<annotated_mutex> lock(upload_lock);
			uploaded_parts[part] = {std::move(etag), request.body};
		} else {
			SetETagHeader(response, response_config.etag, "\"httpfs-refresh-test-upload-etag\"");
			annotated_lock_guard<annotated_mutex> lock(upload_lock);
			uploaded_object = request.body;
			if (!config.http_response.object_put_body.empty()) {
				response.set_content(config.http_response.object_put_body, "application/octet-stream");
			}
		}
		Record(request, response.status);
	}

	void SendS3Error400(const httplib::Request &request, httplib::Response &response, bool request_timeout) const {
		response.status = 400;
		if (config.failures.truncated_failure_body) {
			response.set_content("<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>RequestTimeout",
			                     "application/xml");
		} else if (request_timeout) {
			response.set_content("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
			                     "<Error><Code>RequestTimeout</Code><Message>Your socket connection to the server "
			                     "was not read from or written to within the timeout period.</Message></Error>",
			                     "application/xml");
		} else {
			response.set_content("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
			                     "<Error><Code>InvalidRequest</Code><Message>malformed request</Message></Error>",
			                     "application/xml");
		}
		if (config.failures.truncate_failure_transfer) {
			response.set_content_provider(response.body.size(), "application/xml",
			                              [](size_t, size_t, httplib::DataSink &sink) {
				                              sink.write("<", 1);
				                              return false;
			                              });
			response.body.clear();
		}
		Record(request, response.status);
	}

	void SendCompletionFault(const httplib::Request &request, httplib::Response &response) const {
		auto &fault = config.failures.completion_fault;
		response.status = fault.status;
		response.set_content(StringUtil::Format("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
		                                        "<Error><Code>%s</Code><Message>%s</Message></Error>",
		                                        MockS3XMLText::Escape(fault.code),
		                                        MockS3XMLText::Escape(fault.message)),
		                     "application/xml");
		Record(request, response.status);
	}

	bool TryCompleteMultipartUpload(const httplib::Request &request) DUCKDB_EXCLUDES(upload_lock) {
		vector<MockS3ManifestPart> manifest;
		auto valid_manifest = MockS3CompletionManifest::TryParse(request.body, manifest);
		auto upload_id = GetParameter(request, "uploadId");

		annotated_lock_guard<annotated_mutex> lock(upload_lock);
		completion_body = request.body;
		if (!valid_manifest || upload_id != config.upload.upload_id || manifest.size() != uploaded_parts.size()) {
			return false;
		}

		idx_t completed_size = 0;
		for (const auto &uploaded_part : uploaded_parts) {
			if (uploaded_part.second.body.size() > NumericLimits<idx_t>::Maximum() - completed_size) {
				return false;
			}
			completed_size += uploaded_part.second.body.size();
		}
		string completed_object;
		completed_object.reserve(completed_size);
		idx_t previous_part_number = 0;
		idx_t fixed_part_size = 0;
		for (idx_t part_index = 0; part_index < manifest.size(); part_index++) {
			const auto &manifest_part = manifest[part_index];
			auto uploaded_part = uploaded_parts.find(manifest_part.part_number);
			if (manifest_part.part_number <= previous_part_number || uploaded_part == uploaded_parts.end() ||
			    manifest_part.etag != uploaded_part->second.etag) {
				return false;
			}
			if (config.upload.geometry == MockS3MultipartGeometry::FIXED_EQUAL) {
				auto part_size = uploaded_part->second.body.size();
				if (part_index == 0) {
					fixed_part_size = part_size;
				} else if ((part_index + 1 < manifest.size() && part_size != fixed_part_size) ||
				           (part_index + 1 == manifest.size() && part_size > fixed_part_size)) {
					return false;
				}
			}
			completed_object += uploaded_part->second.body;
			previous_part_number = manifest_part.part_number;
		}
		uploaded_object = std::move(completed_object);
		multipart_upload_published = true;
		return true;
	}

	void SendMultipartPost(const httplib::Request &request, httplib::Response &response) {
		if (request.target.find("uploads") != string::npos) {
			if (config.upload.block_initialization) {
				annotated_unique_lock<annotated_mutex> lock(initialization_lock);
				initialization_seen = true;
				initialization_started.notify_all();
				initialization_release.wait_for(
				    lock, std::chrono::seconds(30),
				    [this]() DUCKDB_REQUIRES(initialization_lock) { return initialization_released; });
			}
			switch (config.upload.initialization_behavior) {
			case MockS3MultipartInitializationBehavior::SUCCESS:
				response.status = 200;
				response.set_content(StringUtil::Format("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
				                                        "<InitiateMultipartUploadResult><UploadId>%s</UploadId></"
				                                        "InitiateMultipartUploadResult>",
				                                        config.upload.upload_id),
				                     "application/xml");
				Record(request, response.status);
				return;
			case MockS3MultipartInitializationBehavior::NAMESPACED_ESCAPED_SUCCESS:
				response.status = 200;
				response.set_content(
				    StringUtil::Format("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
				                       "<s3:InitiateMultipartUploadResult "
				                       "xmlns:s3=\"http://s3.amazonaws.com/doc/2006-03-01/\">"
				                       "<s3:UploadId>%s</s3:UploadId></s3:InitiateMultipartUploadResult>",
				                       MockS3XMLText::Escape(config.upload.upload_id)),
				    "application/xml");
				Record(request, response.status);
				return;
			case MockS3MultipartInitializationBehavior::MALFORMED_SUCCESS:
				response.status = 200;
				response.set_content("<InitiateMultipartUploadResult><UploadId>unknown", "application/xml");
				Record(request, response.status);
				return;
			case MockS3MultipartInitializationBehavior::CREATE_THEN_DISCONNECT:
				SendDisconnectedResponse(request, response);
				return;
			default:
				throw InternalException("Unknown multipart initialization behavior");
			}
		}

		if (config.upload.completion_behavior == MockS3MultipartCompletionBehavior::EMBEDDED_ERROR) {
			{
				annotated_lock_guard<annotated_mutex> lock(upload_lock);
				completion_body = request.body;
			}
			response.status = 200;
			response.set_content(
			    "<Error><Code>InternalError</Code><Message>Multipart completion failed.</Message></Error>",
			    "application/xml");
			Record(request, response.status);
			return;
		}
		if (!TryCompleteMultipartUpload(request)) {
			response.status = 400;
			response.set_content("<Error><Code>InvalidPart</Code><Message>Invalid multipart completion "
			                     "manifest.</Message></Error>",
			                     "application/xml");
			Record(request, response.status);
			return;
		}
		switch (config.upload.completion_behavior) {
		case MockS3MultipartCompletionBehavior::SUCCESS:
			response.status = 200;
			response.set_content("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
			                     "<CompleteMultipartUploadResult><ETag>\"httpfs-refresh-test-final-etag\"</ETag></"
			                     "CompleteMultipartUploadResult>",
			                     "application/xml");
			Record(request, response.status);
			return;
		case MockS3MultipartCompletionBehavior::UNKNOWN_SUCCESS:
			response.status = 200;
			response.set_content("<UnexpectedMultipartResponse/>", "application/xml");
			Record(request, response.status);
			return;
		case MockS3MultipartCompletionBehavior::EMPTY_SUCCESS:
			response.status = 200;
			response.set_content("", "application/xml");
			Record(request, response.status);
			return;
		case MockS3MultipartCompletionBehavior::MALFORMED_SUCCESS:
			response.status = 200;
			response.set_content("<CompleteMultipartUploadResult><ETag>incomplete", "application/xml");
			Record(request, response.status);
			return;
		case MockS3MultipartCompletionBehavior::COMMIT_THEN_DISCONNECT:
			SendDisconnectedResponse(request, response, config.upload.completion_disconnect_status);
			return;
		case MockS3MultipartCompletionBehavior::EMBEDDED_ERROR:
			throw InternalException("Embedded multipart errors must be handled before committing the upload");
		default:
			throw InternalException("Unknown multipart completion behavior");
		}
	}

	void BeginPartUpload(idx_t part_number) DUCKDB_EXCLUDES(upload_lock) {
		{
			annotated_lock_guard<annotated_mutex> lock(upload_lock);
			active_part_uploads++;
			maximum_active_part_uploads = MaxValue(maximum_active_part_uploads, active_part_uploads);
			parts_seen.insert(part_number);
		}
		part_upload_started.notify_all();
	}

	void WaitForPartRelease(idx_t part_number) DUCKDB_EXCLUDES(upload_lock) {
		if (std::find(config.upload.blocked_part_numbers.begin(), config.upload.blocked_part_numbers.end(),
		              part_number) == config.upload.blocked_part_numbers.end()) {
			return;
		}
		annotated_unique_lock<annotated_mutex> lock(upload_lock);
		part_upload_release.wait_for(
		    lock, std::chrono::seconds(30), [this, part_number]() DUCKDB_REQUIRES(upload_lock) {
			    return part_uploads_released || released_part_numbers.find(part_number) != released_part_numbers.end();
		    });
	}

	void FinishPartUpload() DUCKDB_EXCLUDES(upload_lock) {
		annotated_lock_guard<annotated_mutex> lock(upload_lock);
		D_ASSERT(active_part_uploads > 0);
		active_part_uploads--;
	}

	void SendBulkDeleteResponse(const httplib::Request &request, httplib::Response &response) const {
		if (remaining_bulk_delete_failures.load() > 0) {
			remaining_bulk_delete_failures--;
			response.status = config.bulk_delete.transient_failure_status;
			response.set_content("<Error><Code>" + config.bulk_delete.transient_failure_code +
			                         "</Code><Message>Injected bulk delete failure</Message></Error>",
			                     "application/xml");
			Record(request, response.status);
			return;
		}
		auto key_count = CountDeleteKeys(request.body);
		if (config.bulk_delete.maximum_key_count.IsValid() &&
		    key_count > config.bulk_delete.maximum_key_count.GetIndex()) {
			response.status = 500;
			response.set_content("<Error><Code>InternalError</Code><Message>DeleteObjects batch is too large</Message>"
			                     "</Error>",
			                     "application/xml");
			Record(request, response.status);
			return;
		}
		response.status = 200;
		response.set_content("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
		                     "<DeleteResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"></DeleteResult>",
		                     "application/xml");
		Record(request, response.status);
	}

	//! ListObjectsV2 over the generated key tree, honoring prefix, delimiter and offset-based continuation tokens.
	void SendTreeListObjectsSuccess(const httplib::Request &request, httplib::Response &response) const {
		const auto prefix = GetParameter(request, "prefix");
		const auto hierarchical = GetParameter(request, "delimiter") == "/";
		const auto continuation_token = GetParameter(request, "continuation-token");
		idx_t offset = 0;
		if (!continuation_token.empty()) {
			if (!StringUtil::StartsWith(continuation_token, "offset-")) {
				throw InternalException("Mock S3 tree listing received an unknown continuation token");
			}
			offset = std::stoull(continuation_token.substr(strlen("offset-")));
		}
		// Entries are generated in key order; a common prefix stands in for every key it covers.
		vector<pair<string, bool>> entries;
		for (idx_t directory = 0; directory < config.list.tree_directories; directory++) {
			auto directory_key =
			    StringUtil::Format("%sd%02llu/", config.list.tree_prefix, static_cast<unsigned long long>(directory));
			if (hierarchical && StringUtil::StartsWith(directory_key, prefix) && directory_key.size() > prefix.size()) {
				entries.emplace_back(directory_key, true);
				continue;
			}
			for (idx_t file = 0; file < config.list.tree_files_per_directory; file++) {
				auto key = StringUtil::Format("%sf%03llu.bin", directory_key, static_cast<unsigned long long>(file));
				if (StringUtil::StartsWith(key, prefix)) {
					entries.emplace_back(std::move(key), false);
				}
			}
		}
		const auto end = MinValue<idx_t>(offset + config.list.tree_page_size, entries.size());
		const bool truncated = end < entries.size();
		bool unconvertible = !continuation_token.empty() && config.list.tree_unconvertible_later_pages > 0 &&
		                     tree_unconvertible_pages_sent.fetch_add(1) < config.list.tree_unconvertible_later_pages;
		string body = StringUtil::Format(
		    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
		    "<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">"
		    "<Name>%s</Name><Prefix>%s</Prefix><KeyCount>%llu</KeyCount>"
		    "<MaxKeys>%llu</MaxKeys><IsTruncated>%s</IsTruncated>",
		    config.object.bucket, prefix, static_cast<unsigned long long>(end - MinValue<idx_t>(offset, end)),
		    static_cast<unsigned long long>(config.list.tree_page_size), truncated ? "true" : "false");
		if (truncated) {
			body += StringUtil::Format("<NextContinuationToken>offset-%llu</NextContinuationToken>",
			                           static_cast<unsigned long long>(end));
		}
		for (idx_t i = offset; i < end; i++) {
			if (entries[i].second) {
				body += StringUtil::Format("<CommonPrefixes><Prefix>%s</Prefix></CommonPrefixes>", entries[i].first);
			} else {
				body +=
				    StringUtil::Format("<Contents><Key>%s</Key><ETag>&quot;tree&quot;</ETag><Size>%s</Size></Contents>",
				                       entries[i].first, unconvertible ? "not-a-size" : "1");
				unconvertible = false;
			}
		}
		body += "</ListBucketResult>";
		response.status = 200;
		response.set_content(body, "application/xml");
		Record(request, response.status);
	}

	void SendListObjectsSuccess(const httplib::Request &request, httplib::Response &response) const {
		if (config.list.tree_directories > 0) {
			SendTreeListObjectsSuccess(request, response);
			return;
		}
		response.status = 200;
		auto unquoted_etag = StringUtil::Replace(config.metadata.etag, "\"", "");
		auto first_page = config.list.paginate && GetParameter(request, "continuation-token").empty();
		auto keys = config.list.keys;
		if (keys.empty()) {
			keys.push_back(first_page ? "first-page.bin" : config.object.key);
		}
		const auto prefix = GetParameter(request, "prefix");
		string contents;
		idx_t count = 0;
		for (auto key : keys) {
			if (!StringUtil::StartsWith(key, prefix)) {
				continue;
			}
			if (GetParameter(request, "encoding-type") == "url") {
				key = StringUtil::URLEncode(key, false);
			}
			contents +=
			    StringUtil::Format("<Contents><Key>%s</Key><ETag>&quot;%s&quot;</ETag>"
			                       "<Size>%llu</Size></Contents>",
			                       key, unquoted_etag, static_cast<unsigned long long>(config.object.data.size()));
			count++;
		}
		auto continuation = first_page ? "<NextContinuationToken>page two&amp;token</NextContinuationToken>" : "";
		response.set_content(StringUtil::Format("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
		                                        "<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">"
		                                        "<Name>%s</Name><Prefix></Prefix><KeyCount>%llu</KeyCount>"
		                                        "<MaxKeys>1000</MaxKeys><IsTruncated>%s</IsTruncated>%s%s"
		                                        "</ListBucketResult>",
		                                        config.object.bucket, static_cast<unsigned long long>(count),
		                                        first_page ? "true" : "false", continuation, contents),
		                     "application/xml");
		Record(request, response.status);
	}

	void SendMalformedListObjectsSuccess(const httplib::Request &request, httplib::Response &response) const {
		response.status = 200;
		if (config.failures.malformed_list_behavior == MockS3MalformedListBehavior::FOREIGN_NAMESPACE_KEY) {
			response.set_content("<native:ListBucketResult xmlns:native=\"urn:native\" xmlns:foreign=\"urn:foreign\">"
			                     "<native:Contents><foreign:Key>partial-fake-object.bin</foreign:Key>"
			                     "</native:Contents></native:ListBucketResult>",
			                     "application/xml");
		} else {
			response.set_content(
			    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
			    "<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">"
			    "<Name>refresh-bucket</Name>"
			    "<Contents><Key>partial-fake-object.bin</Key><ETag>&quot;fake&quot;</ETag><Size>1</Size>"
			    "</Contents>",
			    "application/xml");
		}
		Record(request, response.status);
	}

	void HandleObjectPut(const httplib::Request &request, httplib::Response &response) {
		auto part_number = GetPartNumber(request);
		unique_ptr<ActivePartUpload> active_upload;
		if (part_number.IsValid()) {
			active_upload = make_uniq<ActivePartUpload>(*this, part_number.GetIndex());
			WaitForPartRelease(part_number.GetIndex());
		}
		if (ShouldRejectStaleCredentials(request)) {
			SendAuthFailure(request, response);
			return;
		}
		if (part_number.IsValid() &&
		    std::find(config.upload.failed_part_numbers.begin(), config.upload.failed_part_numbers.end(),
		              part_number.GetIndex()) != config.upload.failed_part_numbers.end()) {
			SendS3Error400(request, response, false);
			return;
		}
		if (remaining_put_failures.load() > 0) {
			remaining_put_failures--;
			SendS3Error400(request, response, config.failures.failure_is_request_timeout);
			return;
		}
		SendPutResponse(request, response);
	}

	void HandleObjectPost(const httplib::Request &request, httplib::Response &response) {
		if (ShouldRejectStaleCredentials(request)) {
			SendAuthFailure(request, response);
			return;
		}
		if (request.target.find("uploads") != string::npos && remaining_post_failures.load() > 0) {
			remaining_post_failures--;
			if (config.failures.transient_post_status == 400) {
				SendS3Error400(request, response, config.failures.failure_is_request_timeout);
			} else {
				response.status = config.failures.transient_post_status;
				if (!config.failures.transient_post_code.empty()) {
					response.set_content("<Error><Code>" + config.failures.transient_post_code +
					                         "</Code><Message>Injected initialization failure</Message></Error>",
					                     "application/xml");
				} else if (!config.failures.transient_post_body.empty()) {
					response.set_content(config.failures.transient_post_body, "text/html");
				}
				Record(request, response.status);
			}
			return;
		}
		if (request.target.find("uploadId") != string::npos && remaining_completion_faults.load() > 0) {
			remaining_completion_faults--;
			SendCompletionFault(request, response);
			return;
		}
		SendMultipartPost(request, response);
	}

	void HandleObjectDelete(const httplib::Request &request, httplib::Response &response) {
		if (ShouldRejectStaleCredentials(request)) {
			SendAuthFailure(request, response);
			return;
		}
		auto upload_id = GetParameter(request, "uploadId");
		if (!upload_id.empty()) {
			if (config.upload.abort_behavior == MockS3MultipartAbortBehavior::ERROR) {
				SendS3Error400(request, response, false);
				return;
			}
			if (upload_id != config.upload.upload_id) {
				response.status = 404;
				response.set_content("<Error><Code>NoSuchUpload</Code></Error>", "application/xml");
				Record(request, response.status);
				return;
			}
			{
				annotated_lock_guard<annotated_mutex> lock(upload_lock);
				uploaded_parts.clear();
			}
			response.status = 204;
			Record(request, response.status);
			return;
		}
		if (remaining_delete_failures.load() > 0) {
			remaining_delete_failures--;
			SendS3Error400(request, response, config.failures.failure_is_request_timeout);
			return;
		}
		if (remaining_delete_disconnects.load() > 0) {
			remaining_delete_disconnects--;
			SendDisconnectedResponse(request, response);
			return;
		}
		if (config.http_response.object_delete_status != 0) {
			response.status = config.http_response.object_delete_status;
			if (!config.http_response.object_delete_body.empty()) {
				response.set_content(config.http_response.object_delete_body, "application/xml");
			}
		} else if (config.http_response.object_delete_body.empty()) {
			response.status = 204;
		} else {
			response.status = 200;
			response.set_content(config.http_response.object_delete_body, "application/octet-stream");
		}
		Record(request, response.status);
	}

	//! The extra object served at this request path, or nullptr when the path names none of them
	optional_ptr<const MockS3ObjectConfig> FindExtraObject(const string &request_path) const {
		for (auto &object : config.extra_objects) {
			if (request_path == ExtraObjectPath(object)) {
				return object;
			}
		}
		return nullptr;
	}

	string ExtraObjectPath(const MockS3ObjectConfig &object) const {
		return config.endpoint_base_path + StringUtil::Format("/%s/%s", object.bucket, object.key);
	}

	//! Send a region redirect or an auth failure when the request gets one, and return whether it did
	bool SendRegionRedirectOrAuthFailure(const httplib::Request &request, httplib::Response &response) const {
		if (ShouldRedirectRegion(request)) {
			SendRegionRedirect(request, response);
			return true;
		}
		if (ShouldRejectStaleCredentials(request)) {
			SendAuthFailure(request, response);
			return true;
		}
		return false;
	}

	//! Answer HEAD, GET and ListObjectsV2 for every extra object, with the credential and region
	//! checks of the configured object and none of its injected failures
	void RegisterExtraObjectRoutes() {
		set<string> extra_buckets;
		for (idx_t index = 0; index < config.extra_objects.size(); index++) {
			auto &object = config.extra_objects[index];
			if (object.bucket == config.object.bucket) {
				// the routes of the two would collide, and the release build these tests run in
				// compiles an assertion out
				throw InternalException("MockS3Server: extra object bucket \"%s\" is the configured object's bucket",
				                        object.bucket);
			}
			extra_buckets.insert(object.bucket);
			const auto object_path = ExtraObjectPath(object);
			auto get_object = [this, index](const httplib::Request &request, httplib::Response &response) {
				HandleExtraObjectGet(request, response, index);
			};
			server.Get(object_path, get_object);
			server.Get("https?://[^/]+" + object_path, get_object);
		}
		for (auto &bucket : extra_buckets) {
			auto list_extra_objects = [this, bucket](const httplib::Request &request, httplib::Response &response) {
				HandleExtraObjectList(request, response, bucket);
			};
			const auto bucket_path = config.endpoint_base_path + StringUtil::Format("/%s", bucket);
			server.Get(bucket_path, list_extra_objects);
			server.Get(bucket_path + "/", list_extra_objects);
		}
	}

	//! GET of the extra object at `index`: the whole object, or the requested range of it
	void HandleExtraObjectGet(const httplib::Request &request, httplib::Response &response, idx_t index) {
		if (SendRegionRedirectOrAuthFailure(request, response)) {
			return;
		}
		auto &data = config.extra_objects[index].data;
		auto range = GetHeader(request, "Range");
		if (range.empty()) {
			response.status = 200;
			SetGetHeaders(response, string());
			response.set_content(data, "application/octet-stream");
			Record(request, response.status);
			return;
		}
		idx_t range_start;
		idx_t range_end;
		if (!ParseRange(range, data.size(), range_start, range_end)) {
			response.status = 416;
			Record(request, response.status);
			return;
		}
		response.status = 206;
		response.set_header("Accept-Ranges", "bytes");
		SetGetHeaders(response, string());
		// the whole object: the HTTP server answers the request's range from it
		response.set_content(data, "application/octet-stream");
		Record(request, response.status);
	}

	//! ListObjectsV2 of a bucket that holds extra objects; any other GET of the bucket gets a 404
	void HandleExtraObjectList(const httplib::Request &request, httplib::Response &response, const string &bucket) {
		if (request.target.find("list-type=2") == string::npos) {
			response.status = 404;
			Record(request, response.status);
			return;
		}
		if (SendRegionRedirectOrAuthFailure(request, response)) {
			return;
		}
		SendExtraObjectListSuccess(request, response, bucket);
	}

	//! One <Contents> element of a ListObjectsV2 result
	static string ListObjectsContents(const string &key, const string &unquoted_etag, idx_t size) {
		return StringUtil::Format("<Contents><Key>%s</Key><ETag>&quot;%s&quot;</ETag><Size>%llu</Size></Contents>", key,
		                          unquoted_etag, static_cast<unsigned long long>(size));
	}

	//! A ListObjectsV2 result of one page that is not truncated, around `entries`, the page's <Contents> elements
	static string ListObjectsBody(const string &bucket, const string &prefix, idx_t key_count, const string &entries) {
		//! The MaxKeys S3 reports when the request sets none
		static constexpr idx_t DEFAULT_MAX_KEYS = 1000;
		return StringUtil::Format("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
		                          "<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">"
		                          "<Name>%s</Name><Prefix>%s</Prefix><KeyCount>%llu</KeyCount>"
		                          "<MaxKeys>%llu</MaxKeys><IsTruncated>false</IsTruncated>%s</ListBucketResult>",
		                          bucket, prefix, static_cast<unsigned long long>(key_count),
		                          static_cast<unsigned long long>(DEFAULT_MAX_KEYS), entries);
	}

	//! List every extra object of one bucket whose key starts with the requested prefix
	void SendExtraObjectListSuccess(const httplib::Request &request, httplib::Response &response,
	                                const string &bucket) const {
		auto prefix = GetParameter(request, "prefix");
		auto unquoted_etag = StringUtil::Replace(config.metadata.etag, "\"", "");
		string entries;
		idx_t key_count = 0;
		for (auto &object : config.extra_objects) {
			if (object.bucket != bucket || !StringUtil::StartsWith(object.key, prefix)) {
				continue;
			}
			key_count++;
			entries += ListObjectsContents(object.key, unquoted_etag, object.data.size());
		}
		response.status = 200;
		response.set_content(ListObjectsBody(bucket, prefix, key_count, entries), "application/xml");
		Record(request, response.status);
	}

	void RegisterRoutes() {
		D_ASSERT(config.endpoint_base_path.empty() ||
		         (config.endpoint_base_path[0] == '/' && config.endpoint_base_path.back() != '/'));
		const string path =
		    config.endpoint_base_path + StringUtil::Format("/%s/%s", config.object.bucket, config.object.key);
		string route_path;
		const string regex_characters = "\\.^$|()[]{}*+?";
		for (const auto character : path) {
			if (regex_characters.find(character) != string::npos) {
				route_path += '\\';
			}
			route_path += character;
		}
		const string proxy_path = "https?://[^/]+" + route_path;
		const string bucket_path = config.endpoint_base_path + StringUtil::Format("/%s", config.object.bucket);
		const string bucket_path_with_slash = bucket_path + "/";
		const string proxy_bucket_path = "https?://[^/]+" + bucket_path;
		const string proxy_bucket_path_with_slash = proxy_bucket_path + "/";
		server.set_post_routing_handler([this](const httplib::Request &, httplib::Response &response) {
			if (config.range.hide_content_range) {
				auto content_range = response.headers.equal_range("Content-Range");
				response.headers.erase(content_range.first, content_range.second);
			}
			if (!response.has_header("X-Mock-Successful-Short-Response")) {
				return;
			}
			auto omitted_bytes = MinValue<idx_t>(config.range.truncated_bytes, response.body.size());
			response.body.resize(response.body.size() - omitted_bytes);
			// Use chunked framing so httplib does not restore Content-Length.
			auto body = std::move(response.body);
			response.set_chunked_content_provider(
			    "application/octet-stream", [body](size_t offset, httplib::DataSink &sink) {
				    if (offset < body.size() && !sink.write(body.data() + offset, body.size() - offset)) {
					    return false;
				    }
				    sink.done();
				    return true;
			    });
			auto content_length = response.headers.equal_range("Content-Length");
			response.headers.erase(content_length.first, content_length.second);
			auto marker = response.headers.equal_range("X-Mock-Successful-Short-Response");
			response.headers.erase(marker.first, marker.second);
		});

		server.set_pre_routing_handler([this, path](const httplib::Request &request, httplib::Response &response) {
			if (request.method != "HEAD") {
				return httplib::Server::HandlerResponse::Unhandled;
			}
			if (request.path != path) {
				auto extra = FindExtraObject(request.path);
				if (!extra) {
					return httplib::Server::HandlerResponse::Unhandled;
				}
				if (SendRegionRedirectOrAuthFailure(request, response)) {
					return httplib::Server::HandlerResponse::Handled;
				}
				response.status = 200;
				SetObjectHeaders(response, extra->data, string());
				Record(request, response.status);
				return httplib::Server::HandlerResponse::Handled;
			}
			if (config.metadata.redirect_head && !request.has_param("redirected")) {
				response.set_redirect(config.metadata.redirect_location.empty() ? path + "?redirected=true"
				                                                                : config.metadata.redirect_location);
				for (const auto &header : config.metadata.redirect_response_headers) {
					response.set_header(header.first, header.second);
				}
				Record(request, response.status);
				return httplib::Server::HandlerResponse::Handled;
			}
			if (ShouldRedirectRegion(request)) {
				SendRegionRedirect(request, response);
				return httplib::Server::HandlerResponse::Handled;
			}
			if (ShouldRejectStaleCredentials(request)) {
				SendAuthFailure(request, response);
				return httplib::Server::HandlerResponse::Handled;
			}
			if (remaining_head_not_found.load() > 0) {
				remaining_head_not_found--;
				response.status = 404;
				Record(request, response.status);
				return httplib::Server::HandlerResponse::Handled;
			}
			if (remaining_head_failures.load() > 0) {
				remaining_head_failures--;
				SendS3Error400(request, response, config.failures.failure_is_request_timeout);
				return httplib::Server::HandlerResponse::Handled;
			}
			if (IsVersioned()) {
				HandleVersionedObject(request, response);
				return httplib::Server::HandlerResponse::Handled;
			}
			auto generation = GetGeneration(request);
			auto data = GetObjectData(generation);
			if (!data) {
				response.status = 404;
				Record(request, response.status);
				return httplib::Server::HandlerResponse::Handled;
			}
			response.status = 200;
			SetObjectHeaders(response, *data, generation);
			Record(request, response.status);
			return httplib::Server::HandlerResponse::Handled;
		});

		server.Get(route_path, [this](const httplib::Request &request, httplib::Response &response) {
			auto generation = GetGeneration(request);
			auto object_data = GetObjectData(generation);
			if (!object_data) {
				response.status = 404;
				Record(request, response.status);
				return;
			}
			const auto &data = *object_data;
			if (ShouldRedirectRegion(request)) {
				SendRegionRedirect(request, response);
				return;
			}
			if (ShouldRejectStaleCredentials(request)) {
				SendAuthFailure(request, response);
				return;
			}
			if (remaining_get_failures.load() > 0) {
				remaining_get_failures--;
				SendS3Error400(request, response, config.failures.failure_is_request_timeout);
				return;
			}
			if (IsVersioned()) {
				if (TakeObjectGetHold(MockS3GetHold::BEFORE_RESPONSE)) {
					HoldObjectGet();
				}
				HandleVersionedObject(request, response);
				return;
			}
			if (config.metadata.enforce_if_match && GetHeader(request, "If-Match") != GetResponseETag()) {
				response.status = 412;
				Record(request, response.status);
				return;
			}

			if (config.metadata.enforce_generation_match && request.has_header("x-goog-if-generation-match") &&
			    GetHeader(request, "x-goog-if-generation-match") != generation) {
				response.status = 412;
				Record(request, response.status);
				return;
			}

			auto range = GetHeader(request, "Range");
			if (range.empty()) {
				response.status = config.full_get.status;
				SetGetHeaders(response, generation);
				for (const auto &header : config.full_get.response_headers) {
					response.headers.erase(header.first);
					response.set_header(header.first, header.second);
				}
				if (config.full_get.block_until_released) {
					response.set_content_provider(
					    data.size(), "application/octet-stream",
					    [this, &data](size_t offset, size_t length, httplib::DataSink &sink) {
						    if (offset == 0) {
							    annotated_unique_lock<annotated_mutex> lock(full_get_lock);
							    full_get_seen = true;
							    full_get_started.notify_all();
							    if (!full_get_release.wait_for(
							            lock, std::chrono::seconds(5),
							            [this]() DUCKDB_REQUIRES(full_get_lock) { return full_get_released; })) {
								    return false;
							    }
						    }
						    return sink.write(data.data() + offset, length);
					    });
					Record(request, response.status);
					return;
				}
				if (config.full_get.chunked) {
					SetChunkedResponse(response, data, config.full_get.response_trailers,
					                   config.full_get.truncate_chunked);
					Record(request, response.status);
					return;
				}
				response.set_content(data, "application/octet-stream");
				Record(request, response.status);
				return;
			}
			if (config.range.behavior == MockS3RangeBehavior::IGNORE_RANGE) {
				response.status = 200;
				SetGetHeaders(response, generation);
				response.set_content(data, "application/octet-stream");
				Record(request, response.status);
				return;
			}

			idx_t range_start;
			idx_t range_end;
			if (!ParseRange(range, data.size(), range_start, range_end)) {
				response.status = 416;
				Record(request, response.status);
				return;
			}

			idx_t range_request_index;
			{
				annotated_lock_guard<annotated_mutex> lock(range_request_lock);
				range_request_index = ++range_requests_seen;
			}
			range_request_started.notify_all();
			response.status = 206;
			response.set_header("Accept-Ranges", "bytes");
			SetGetHeaders(response, generation);
			if (!config.range.blocked.empty() && range == config.range.blocked) {
				response.set_content_provider(data.size(), "application/octet-stream",
				                              [this, &data](size_t offset, size_t length, httplib::DataSink &sink) {
					                              annotated_unique_lock<annotated_mutex> lock(range_release_lock);
					                              if (!range_release.wait_for(lock, std::chrono::seconds(5),
					                                                          [this]()
					                                                              DUCKDB_REQUIRES(range_release_lock) {
						                                                              return release_range_completed;
					                                                              })) {
						                              return false;
					                              }
					                              return sink.write(data.data() + offset, length);
				                              });
				Record(request, response.status);
				return;
			}
			if (!config.range.release.empty() && range == config.range.release) {
				response.set_content_provider(data.size(), "application/octet-stream",
				                              [this, &data](size_t offset, size_t length, httplib::DataSink &sink) {
					                              const auto success = sink.write(data.data() + offset, length);
					                              if (success) {
						                              {
							                              annotated_lock_guard<annotated_mutex> lock(
							                                  range_release_lock);
							                              release_range_completed = true;
						                              }
						                              range_release.notify_all();
					                              }
					                              return success;
				                              });
				Record(request, response.status);
				return;
			}
			if (config.range.block_first_body_until_second && range_request_index == 1) {
				auto wait_for_second_request = make_shared_ptr<atomic<bool>>(true);
				response.set_content_provider(
				    data.size(), "application/octet-stream",
				    [this, &data, wait_for_second_request](size_t offset, size_t length, httplib::DataSink &sink) {
					    if (wait_for_second_request->exchange(false)) {
						    annotated_unique_lock<annotated_mutex> lock(range_request_lock);
						    if (!range_request_started.wait_for(lock, std::chrono::seconds(5),
						                                        [this]() DUCKDB_REQUIRES(range_request_lock) {
							                                        return range_requests_seen >= 2;
						                                        })) {
							    return false;
						    }
					    }
					    return sink.write(data.data() + offset, length);
				    });
				Record(request, response.status);
				return;
			}
			if (config.range.behavior == MockS3RangeBehavior::SHORT_SUCCESS &&
			    ConsumeBehavior(remaining_range_behavior_requests)) {
				response.set_header("X-Mock-Successful-Short-Response", "1");
				response.set_content(data, "application/octet-stream");
				Record(request, response.status);
				return;
			}
			if (config.range.behavior == MockS3RangeBehavior::TRUNCATE_TRANSFER &&
			    ConsumeBehavior(remaining_range_behavior_requests)) {
				response.set_content_provider(data.size(), "application/octet-stream",
				                              [this, &data](size_t offset, size_t length, httplib::DataSink &sink) {
					                              auto omitted_bytes =
					                                  MinValue<idx_t>(config.range.truncated_bytes, length);
					                              auto emitted_bytes = length - omitted_bytes;
					                              if (emitted_bytes > 0) {
						                              sink.write(data.data() + offset, emitted_bytes);
					                              }
					                              return false;
				                              });
				Record(request, response.status);
				return;
			}
			response.set_content(data, "application/octet-stream");
			Record(request, response.status);
		});

		auto list_objects = [this](const httplib::Request &request, httplib::Response &response) {
			if (request.target.find("list-type=2") == string::npos) {
				response.status = 404;
				Record(request, response.status);
				return;
			}
			InFlightList in_flight(*this);
			if (ShouldRedirectRegion(request)) {
				SendRegionRedirect(request, response);
				return;
			}
			if (ShouldRejectStaleCredentials(request)) {
				SendAuthFailure(request, response);
				return;
			}
			if (config.list.paginate && GetParameter(request, "continuation-token").empty()) {
				SendListObjectsSuccess(request, response);
				return;
			}
			if (config.failures.transient_503_lists > 0 &&
			    transient_503_lists_sent.fetch_add(1) < config.failures.transient_503_lists) {
				SendSlowDown(request, response);
				return;
			}
			if (config.failures.transient_503_prefix_lists > 0 &&
			    StringUtil::StartsWith(GetParameter(request, "prefix"), config.failures.transient_503_list_prefix) &&
			    transient_503_prefix_lists_sent.fetch_add(1) < config.failures.transient_503_prefix_lists) {
				SendSlowDown(request, response);
				return;
			}
			if (config.failures.internal_error_prefix_lists > 0 &&
			    StringUtil::StartsWith(GetParameter(request, "prefix"), config.failures.internal_error_list_prefix) &&
			    internal_error_prefix_lists_sent.fetch_add(1) < config.failures.internal_error_prefix_lists) {
				SendInternalError(request, response);
				return;
			}
			if (config.failures.max_concurrent_lists > 0 && in_flight.count > config.failures.max_concurrent_lists) {
				SendSlowDown(request, response);
				return;
			}
			if (config.failures.list_delay_ms > 0) {
				std::this_thread::sleep_for(std::chrono::milliseconds(config.failures.list_delay_ms));
			}
			if (config.failures.transient_400_lists > 0 &&
			    transient_400_lists_sent.fetch_add(1) < config.failures.transient_400_lists) {
				SendS3Error400(request, response, config.failures.failure_is_request_timeout);
				return;
			}
			if (config.failures.malformed_success_lists > 0 &&
			    malformed_success_lists_sent.fetch_add(1) < config.failures.malformed_success_lists) {
				SendMalformedListObjectsSuccess(request, response);
				return;
			}
			if (IsVersioned()) {
				SendVersionedList(request, response);
				return;
			}
			SendListObjectsSuccess(request, response);
		};
		server.Get(bucket_path, list_objects);
		server.Get(bucket_path_with_slash, list_objects);
		RegisterExtraObjectRoutes();

		server.Put(route_path, [this](const httplib::Request &request, httplib::Response &response) {
			HandleObjectPut(request, response);
		});
		server.Put(proxy_path, [this](const httplib::Request &request, httplib::Response &response) {
			HandleObjectPut(request, response);
		});

		server.Patch(route_path, [this](const httplib::Request &request, httplib::Response &response) {
			response.status = 200;
			response.set_content(request.body, "application/octet-stream");
			Record(request, response.status);
		});

		server.Post(route_path, [this](const httplib::Request &request, httplib::Response &response) {
			HandleObjectPost(request, response);
		});
		server.Post(proxy_path, [this](const httplib::Request &request, httplib::Response &response) {
			HandleObjectPost(request, response);
		});

		auto bulk_delete = [this](const httplib::Request &request, httplib::Response &response) {
			if (ShouldRejectStaleCredentials(request)) {
				SendAuthFailure(request, response);
				return;
			}
			SendBulkDeleteResponse(request, response);
		};
		server.Post(bucket_path, bulk_delete);
		server.Post(bucket_path_with_slash, bulk_delete);
		server.Post(proxy_bucket_path, bulk_delete);
		server.Post(proxy_bucket_path_with_slash, bulk_delete);

		server.Delete(route_path, [this](const httplib::Request &request, httplib::Response &response) {
			HandleObjectDelete(request, response);
		});
		server.Delete(proxy_path, [this](const httplib::Request &request, httplib::Response &response) {
			HandleObjectDelete(request, response);
		});

		if (!config.http_response.options_body.empty()) {
			server.Options(route_path, [this](const httplib::Request &request, httplib::Response &response) {
				response.status = 200;
				response.set_content(config.http_response.options_body, "application/octet-stream");
				if (!config.http_response.options_trailers.empty()) {
					SetChunkedResponse(response, config.http_response.options_body,
					                   config.http_response.options_trailers);
				}
				Record(request, response.status);
			});
		}
	}

public:
	//! Server configuration and lifetime
	MockS3ServerConfig config;
	mutable annotated_mutex generation_lock;
	string live_generation DUCKDB_GUARDED_BY(generation_lock);
	string live_version DUCKDB_GUARDED_BY(generation_lock);
	unique_ptr<httplib::Server> server_owner;
	httplib::Server &server;
	std::thread server_thread;
	int port = 0;

	//! Tracks ListObjectsV2 requests in flight for the concurrency throttle and observations
	struct InFlightList {
		explicit InFlightList(const Impl &impl_p) : impl(impl_p), count(++impl.in_flight_lists) {
		}
		~InFlightList() {
			--impl.in_flight_lists;
		}
		const Impl &impl;
		const idx_t count;
	};
	mutable atomic<idx_t> in_flight_lists {0};

	//! Injected request failures
	mutable atomic<idx_t> transient_503_lists_sent {0};
	mutable atomic<idx_t> transient_503_prefix_lists_sent {0};
	mutable atomic<idx_t> internal_error_prefix_lists_sent {0};
	mutable atomic<idx_t> transient_400_lists_sent {0};
	mutable atomic<idx_t> malformed_success_lists_sent {0};
	mutable atomic<idx_t> tree_unconvertible_pages_sent {0};
	mutable atomic<idx_t> remaining_put_failures {0};
	mutable atomic<idx_t> remaining_get_failures {0};
	mutable atomic<idx_t> remaining_range_behavior_requests {0};
	mutable atomic<idx_t> remaining_head_failures {0};
	mutable atomic<idx_t> remaining_head_not_found {0};
	mutable atomic<idx_t> remaining_delete_failures {0};
	mutable atomic<idx_t> remaining_delete_disconnects {0};
	mutable atomic<idx_t> remaining_post_failures {0};
	mutable atomic<idx_t> remaining_completion_faults {0};
	mutable atomic<idx_t> remaining_bulk_delete_failures {0};

	//! Request observations
	mutable annotated_mutex observation_lock;
	mutable vector<MockS3RequestObservation> observations DUCKDB_GUARDED_BY(observation_lock);

	//! Multipart upload state
	mutable annotated_mutex upload_lock;
	map<idx_t, UploadedPart> uploaded_parts DUCKDB_GUARDED_BY(upload_lock);
	set<idx_t> parts_seen DUCKDB_GUARDED_BY(upload_lock);
	set<idx_t> released_part_numbers DUCKDB_GUARDED_BY(upload_lock);
	string uploaded_object DUCKDB_GUARDED_BY(upload_lock);
	string completion_body DUCKDB_GUARDED_BY(upload_lock);
	bool multipart_upload_published DUCKDB_GUARDED_BY(upload_lock) = false;
	idx_t active_part_uploads DUCKDB_GUARDED_BY(upload_lock) = 0;
	idx_t maximum_active_part_uploads DUCKDB_GUARDED_BY(upload_lock) = 0;
	bool part_uploads_released DUCKDB_GUARDED_BY(upload_lock) = false;
	std::condition_variable part_upload_started;
	std::condition_variable part_upload_release;

	//! Multipart initialization coordination
	annotated_mutex initialization_lock;
	std::condition_variable initialization_started;
	std::condition_variable initialization_release;
	bool initialization_seen DUCKDB_GUARDED_BY(initialization_lock) = false;
	bool initialization_released DUCKDB_GUARDED_BY(initialization_lock) = false;

	//! Range request coordination
	annotated_mutex range_request_lock;
	std::condition_variable range_request_started;
	idx_t range_requests_seen DUCKDB_GUARDED_BY(range_request_lock) = 0;
	annotated_mutex range_release_lock;
	std::condition_variable range_release;
	bool release_range_completed DUCKDB_GUARDED_BY(range_release_lock) = false;

	//! Full GET coordination
	annotated_mutex full_get_lock;
	std::condition_variable full_get_started;
	std::condition_variable full_get_release;
	bool full_get_seen DUCKDB_GUARDED_BY(full_get_lock) = false;
	bool full_get_released DUCKDB_GUARDED_BY(full_get_lock) = false;

	//! Coordination for a GET held by HoldNextObjectGet
	annotated_mutex held_get_lock;
	std::condition_variable held_get_started;
	std::condition_variable held_get_release;
	optional<MockS3GetHold> held_get_point DUCKDB_GUARDED_BY(held_get_lock);
	bool held_get_seen DUCKDB_GUARDED_BY(held_get_lock) = false;
	bool held_get_released DUCKDB_GUARDED_BY(held_get_lock) = false;
};

MockS3Server::MockS3Server(MockS3ServerConfig config) : impl(make_uniq<Impl>(std::move(config))) {
}

MockS3Server::~MockS3Server() {
}

string MockS3Server::Endpoint() const {
	return impl->Endpoint();
}

string MockS3Server::S3Path() const {
	return impl->S3Path();
}

string MockS3Server::HTTPPath() const {
	return impl->HTTPPath();
}

const string &MockS3Server::ObjectData() const {
	return impl->config.object.data;
}

void MockS3Server::SetObjectGeneration(const string &generation) {
	D_ASSERT(impl->config.object.generations.count(generation));
	annotated_lock_guard<annotated_mutex> guard(impl->generation_lock);
	impl->live_generation = generation;
}

void MockS3Server::SetObjectVersion(const string &version_id) {
	D_ASSERT(impl->config.object.versions.count(version_id));
	annotated_lock_guard<annotated_mutex> guard(impl->generation_lock);
	impl->live_version = version_id;
}

string MockS3Server::UploadedObject() const {
	return impl->UploadedObject();
}

string MockS3Server::CompletionBody() const {
	return impl->CompletionBody();
}

vector<MockS3RequestObservation> MockS3Server::Observations() const {
	return impl->Observations();
}

idx_t MockS3Server::MaximumConcurrentPartUploads() const {
	return impl->MaximumConcurrentPartUploads();
}

bool MockS3Server::WaitForPartUpload(idx_t part_number) {
	return impl->WaitForPartUpload(part_number);
}

void MockS3Server::ReleasePartUpload(idx_t part_number) {
	impl->ReleasePartUpload(part_number);
}

void MockS3Server::ReleasePartUploads() {
	impl->ReleasePartUploads();
}

bool MockS3Server::WaitForMultipartInitialization() {
	return impl->WaitForMultipartInitialization();
}

void MockS3Server::ReleaseMultipartInitialization() {
	impl->ReleaseMultipartInitialization();
}

bool MockS3Server::WaitForFullGet() {
	return impl->WaitForFullGet();
}

void MockS3Server::ReleaseFullGet() {
	impl->ReleaseFullGet();
}

void MockS3Server::FailNextObjectGets(idx_t count) {
	impl->remaining_get_failures = count;
}

void MockS3Server::HoldNextObjectGet(MockS3GetHold point) {
	impl->HoldNextObjectGet(point);
}

bool MockS3Server::WaitForObjectGet() {
	return impl->WaitForObjectGet();
}

void MockS3Server::ReleaseObjectGet() {
	impl->ReleaseObjectGet();
}

string MockS3DigestBody(const string &body) {
	return MockS3BodyDigest::Compute(body);
}

string MockS3RefreshTargetName(MockS3RefreshTarget target) {
	switch (target) {
	case MockS3RefreshTarget::HEAD:
		return "HEAD";
	case MockS3RefreshTarget::FULL_GET:
		return "FULL_GET";
	case MockS3RefreshTarget::RANGE_GET:
		return "RANGE_GET";
	case MockS3RefreshTarget::PUT:
		return "PUT";
	case MockS3RefreshTarget::MULTIPART_INITIATE_POST:
		return "MULTIPART_INITIATE_POST";
	case MockS3RefreshTarget::MULTIPART_COMPLETE_POST:
		return "MULTIPART_COMPLETE_POST";
	case MockS3RefreshTarget::BULK_DELETE_POST:
		return "BULK_DELETE_POST";
	case MockS3RefreshTarget::DELETE_OBJECT:
		return "DELETE";
	case MockS3RefreshTarget::LIST_OBJECTS_GET:
		return "LIST_OBJECTS_GET";
	default:
		throw InternalException("Unknown refresh target");
	}
}

bool MockS3HasObservation(const vector<MockS3RequestObservation> &observations, const string &method,
                          const string &key_id, int status, const string &range, const string &target_contains) {
	for (auto &observation : observations) {
		if (observation.method == method && observation.key_id == key_id && observation.status == status &&
		    observation.range == range &&
		    (target_contains.empty() || observation.target.find(target_contains) != string::npos)) {
			return true;
		}
	}
	return false;
}

vector<string> MockS3HeaderValues(const MockS3RequestObservation &observation, const string &name) {
	vector<string> result;
	for (const auto &header : observation.headers) {
		if (StringUtil::CIEquals(header.first, name)) {
			result.push_back(header.second);
		}
	}
	return result;
}

string MockS3DescribeObservations(const vector<MockS3RequestObservation> &observations) {
	string result;
	for (auto &observation : observations) {
		if (!result.empty()) {
			result += "\n";
		}
		result += StringUtil::Format(
		    "%s %s status=%d key=%s region=%s range=%s if_match=%s version_id=%s target=%s upload_id=%s "
		    "part_number=%s body_size=%llu delete_key_count=%llu body_digest=%s published=%s sse=%s "
		    "kms_key_id=%s sse_customer_algorithm=%s sse_customer_key_md5=%s sse_customer_key=%s "
		    "sse_customer_key_matches=%s user_agent=%s "
		    "session_header=%s in_flight_lists=%llu",
		    observation.method, observation.path, observation.status, observation.key_id, observation.region,
		    observation.range, observation.if_match, observation.version_id, observation.target, observation.upload_id,
		    observation.part_number.IsValid() ? std::to_string(observation.part_number.GetIndex()) : string(),
		    observation.body_size, observation.delete_key_count, observation.body_digest,
		    observation.multipart_upload_published ? "true" : "false", observation.server_side_encryption,
		    observation.kms_key_id, observation.sse_customer_algorithm, observation.sse_customer_key_md5,
		    observation.has_sse_customer_key ? "redacted" : "absent",
		    observation.sse_customer_key_matches ? "true" : "false", observation.user_agent, observation.session_header,
		    static_cast<unsigned long long>(observation.in_flight_lists));
	}
	return result;
}

} // namespace duckdb
