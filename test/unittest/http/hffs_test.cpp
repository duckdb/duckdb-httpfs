#include "catch.hpp"
#include "test_exception_matcher.hpp"

#include "hffs.hpp"
#include "http/http_test_helper.hpp"
#include "http/httpfs_client.hpp"
#include "s3/mock_s3_server.hpp"

#include "duckdb.hpp"
#include "duckdb/common/error_data.hpp"
#include "duckdb/main/config.hpp"

#define CPPHTTPLIB_OPENSSL_SUPPORT
#include "httplib.hpp"

#include <atomic>
#include <thread>

namespace duckdb {

TEST_CASE("Hugging Face list results parse files and directories", "[httpfs][hffs]") {
	const string input = R"([
		{"type":"file","path":"folder/file.parquet","metadata":{"size":42}},
		{"type":"directory","path":"folder/nested"}
	])";
	vector<string> files;
	vector<string> directories;

	HuggingFaceFileSystem::ParseListResult(input, files, directories);

	REQUIRE(files == vector<string> {"/folder/file.parquet"});
	REQUIRE(directories == vector<string> {"/folder/nested"});
}

TEST_CASE("Hugging Face list results parse escaped path characters", "[httpfs][hffs]") {
	const string input = R"([{"type":"file","path":"folder/a\"b\\c.parquet"}])";
	vector<string> files;
	vector<string> directories;

	HuggingFaceFileSystem::ParseListResult(input, files, directories);

	REQUIRE(files == vector<string> {"/folder/a\"b\\c.parquet"});
	REQUIRE(directories.empty());
}

TEST_CASE("Hugging Face list results reject incomplete entries", "[httpfs][hffs]") {
	const string input = R"([{"path":"folder/file.parquet"}])";
	vector<string> files;
	vector<string> directories;

	REQUIRE_THROWS_WITH(HuggingFaceFileSystem::ParseListResult(input, files, directories),
	                    Catch::Contains("Failed to parse list result"));
}

namespace {

namespace httplib = duckdb_httplib_openssl;

struct TestHuggingFaceFileSystem : public HuggingFaceFileSystem {
	using HuggingFaceFileSystem::CreateHandle;
	using HuggingFaceFileSystem::ListHFRequest;
};

class HFListServer {
public:
	explicit HFListServer(httplib::Server::Handler handler) {
		server.Get("/listing", std::move(handler));
		const auto port = server.bind_to_any_port("127.0.0.1");
		if (port <= 0) {
			throw IOException("Failed to bind Hugging Face listing test server");
		}
		endpoint = StringUtil::Format("http://127.0.0.1:%d", port);
		server_thread = std::thread([this]() { server.listen_after_bind(); });
		server.wait_until_ready();
	}

	~HFListServer() {
		server.stop();
		server_thread.join();
	}

	const string &Endpoint() const {
		return endpoint;
	}

private:
	httplib::Server server;
	std::thread server_thread;
	string endpoint;
};

class HFListHTTPUtil : public HTTPFSCurlUtil {
public:
	HFListHTTPUtil() : HTTPFSCurlUtil(false) {
	}

	unique_ptr<HTTPResponse> SendRequest(BaseRequest &request, unique_ptr<HTTPClient> &client) override {
		auto response = HTTPFSCurlUtil::SendRequest(request, client);
		response_url = response->url;
		return response;
	}

	string response_url;
};

} // namespace

TEST_CASE("Hugging Face HEAD transport failures retain their logical path without probing", "[httpfs][hffs][head]") {
	class CountingHTTPUtil : public HTTPFSCurlUtil {
	public:
		void PrepareAttempt(BaseRequest &request, idx_t attempt, idx_t max_attempts) override {
			HTTPFSCurlUtil::PrepareAttempt(request, attempt, max_attempts);
			if (request.type == RequestType::HEAD_REQUEST) {
				head_attempts++;
			} else if (request.type == RequestType::GET_REQUEST) {
				get_attempts++;
			}
		}

		idx_t head_attempts = 0;
		idx_t get_attempts = 0;
	};
	CountingHTTPUtil http_util;
	DuckDB db(nullptr);
	auto params = http_util.InitializeParameters(db.instance->GetContext(), nullptr);
	auto &httpfs_params = params->Cast<HTTPFSParams>();
	httpfs_params.retries = 2;
	httpfs_params.retry_wait_ms = 0;
	httpfs_params.timeout = 1;
	auto session =
	    make_shared_ptr<HTTPRequestSession>(make_shared_ptr<HTTPRequestSnapshot>(httpfs_params, HTTPFileOptions()));
	ParsedHFUrl url;
	url.endpoint = "http://127.0.0.1:1";
	url.repository = "test/repo";
	url.path = "/file.bin";
	const OpenFileInfo file("hf://datasets/test/repo/file.bin");
	HuggingFaceFileSystem fs;
	HFFileHandle handle(fs, std::move(url), file, FileFlags::FILE_FLAGS_READ, std::move(session));
	REQUIRE_THROWS_MATCHES(
	    handle.Initialize(file, db.instance->GetContext()), std::exception,
	    ExceptionMatches(ExceptionType::IO,
	                     Catch::Contains("error for HTTP HEAD to 'hf://datasets/test/repo/file.bin'")));
	CHECK(http_util.head_attempts == 3);
	CHECK(http_util.get_attempts == 0);
}

TEST_CASE("Hugging Face list status errors preserve HTTP metadata", "[httpfs][hffs][error]") {
	MockS3ServerConfig config;
	config.failures.transient_get_failures = 1;
	MockS3Server server(std::move(config));
	HFListHTTPUtil http_util;
	DuckDB db(nullptr);
	auto params = http_util.InitializeParameters(db.instance->GetContext(), nullptr);
	auto &httpfs_params = params->Cast<HTTPFSParams>();
	httpfs_params.retries = 0;
	httpfs_params.user_agent = "hf-list-test";
	httpfs_params.extra_headers["X-HF-Test"] = "present";
	auto session =
	    make_shared_ptr<HTTPRequestSession>(make_shared_ptr<HTTPRequestSnapshot>(httpfs_params, HTTPFileOptions()));
	ParsedHFUrl url;
	url.endpoint = "http://" + server.Endpoint();
	string next_page_url = server.HTTPPath();

	try {
		TestHuggingFaceFileSystem::ListHFRequest(url, *session, next_page_url);
		FAIL("Expected the missing page to fail");
	} catch (std::exception &ex) {
		ErrorData error(ex);
		CHECK(error.Type() == ExceptionType::HTTP);
		CHECK(error.ExtraInfo().at("status_code") == "400");
		CHECK(StringUtil::Contains(error.RawMessage(), "HTTP GET error listing"));
	}
	// Observe the received response, not one reconstructed from an exception.
	CHECK(http_util.response_url == server.HTTPPath());
	auto observations = server.Observations();
	REQUIRE(observations.size() == 1);
	CHECK(MockS3HeaderValues(observations[0], "User-Agent") == vector<string> {"hf-list-test"});
	CHECK(MockS3HeaderValues(observations[0], "X-HF-Test") == vector<string> {"present"});
}

TEST_CASE("HTTP and Hugging Face do not retry S3 RequestTimeout bodies", "[httpfs][hffs][retry]") {
	const string client = GENERATE("curl", "httplib");
	CAPTURE(client);
	MockS3ServerConfig config;
	config.failures.transient_get_failures = 1;
	MockS3Server server(std::move(config));
	DuckDB db(nullptr);
	Connection con(db);
	HTTPTestHelper::Configure(db, con, 1, client);

	SECTION("HTTP object read") {
		HTTPTestHelper::RequireQueryOk(con, "SET force_download=true");
		auto result = con.Query("SELECT content FROM read_text('" + server.HTTPPath() + "')");
		REQUIRE(result->HasError());
		CHECK(result->GetErrorType() == ExceptionType::HTTP);
		CHECK(result->GetErrorObject().ExtraInfo().at("status_code") == "400");
	}
	SECTION("Hugging Face listing") {
		con.BeginTransaction();
		auto session = HTTPRequestSession::Create(con.context->GetContext(), nullptr);
		ParsedHFUrl url;
		url.endpoint = "http://" + server.Endpoint();
		auto next_page_url = server.HTTPPath();
		REQUIRE_THROWS_MATCHES(TestHuggingFaceFileSystem::ListHFRequest(url, *session, next_page_url), std::exception,
		                       ExceptionMatches(ExceptionType::HTTP, Catch::Contains("HTTP GET error listing")));
		con.Rollback();
	}

	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	CHECK(HTTPTestHelper::CountRequests(observations, "GET", 400) == 1);
	CHECK(HTTPTestHelper::CountRequests(observations, "GET", 200) == 0);
}

TEST_CASE("Hugging Face list reports exception-shaped request errors as text", "[httpfs][hffs][error]") {
	class FailingHTTPUtil : public HTTPFSCurlUtil {
	public:
		unique_ptr<HTTPResponse> SendRequest(BaseRequest &, unique_ptr<HTTPClient> &) override {
			auto response = make_uniq<HTTPResponse>(HTTPStatusCode::INVALID);
			response->request_error = {HTTPRequestErrorType::UNKNOWN, request_error};
			return response;
		}

		string request_error = InvalidInputException("listing failed").what();
	};
	FailingHTTPUtil http_util;
	HTTPFSParams params(http_util);
	params.retries = 0;
	HTTPRequestSession session(make_shared_ptr<HTTPRequestSnapshot>(params, HTTPFileOptions()));
	ParsedHFUrl url;
	url.endpoint = "http://127.0.0.1:1";
	auto next_page_url = url.endpoint + "/listing";

	const auto expected_message =
	    "UNKNOWN: " + http_util.request_error + " error for HTTP GET to '" + next_page_url + "'";
	REQUIRE_THROWS_MATCHES(TestHuggingFaceFileSystem::ListHFRequest(url, session, next_page_url), std::exception,
	                       ExceptionMatches(ExceptionType::IO, Catch::Equals(expected_message)));
}

TEST_CASE("Hugging Face list retries discard partial listing data and pagination", "[httpfs][hffs][retry]") {
	const string listing = "[]";
	std::atomic<idx_t> requests {0};
	HFListServer server([&](const httplib::Request &, httplib::Response &response) {
		if (++requests == 1) {
			response.set_header("Link", "</discarded>; rel=\"next\"");
			// Disconnect after a partial body, with the full length advertised.
			response.set_content_provider(listing.size(), "application/json",
			                              [](size_t, size_t, httplib::DataSink &sink) {
				                              sink.write("[", 1);
				                              return false;
			                              });
		} else {
			response.set_content(listing, "application/json");
		}
	});
	HTTPFSCurlUtil http_util;
	HTTPFSParams params(http_util);
	params.retries = 1;
	params.retry_wait_ms = 0;
	params.timeout = 5;
	HTTPRequestSession session(make_shared_ptr<HTTPRequestSnapshot>(params, HTTPFileOptions()));
	ParsedHFUrl url;
	url.endpoint = server.Endpoint();
	auto next_page_url = url.endpoint + "/listing";

	CHECK(TestHuggingFaceFileSystem::ListHFRequest(url, session, next_page_url) == listing);
	CHECK(next_page_url.empty());
	CHECK(requests.load() == 2);
}

TEST_CASE("Hugging Face secrets preserve captured file options", "[httpfs][hffs][request-session]") {
	DuckDB db(nullptr);
	Connection con(db);
	HTTPTestHelper::Configure(db, con, 0, "curl");
	HTTPTestHelper::RequireQueryOk(con, "SET force_download_threshold=4242");
	HTTPTestHelper::RequireQueryOk(con, "SET auto_fallback_to_full_download=false");
	HTTPTestHelper::RequireQueryOk(con, "SET unsafe_disable_etag_checks=true");
	HTTPTestHelper::RequireQueryOk(con, "SET hf_max_per_page=7");
	HTTPTestHelper::RequireQueryOk(con, "CREATE SECRET hf_options (TYPE HUGGINGFACE, TOKEN 'hf-token', "
	                                    "SCOPE 'hf://datasets/test/repo/')");
	con.BeginTransaction();
	TestHuggingFaceFileSystem fs;
	auto handle = fs.CreateHandle(OpenFileInfo("hf://datasets/test/repo/file.parquet"), FileFlags::FILE_FLAGS_READ,
	                              con.context->GetContext());
	REQUIRE(handle);
	auto snapshot = handle->request_session->Capture().snapshot;
	CHECK(snapshot->Params().bearer_token == "hf-token");
	CHECK(snapshot->FileOptions().force_download_threshold == 4242);
	CHECK_FALSE(snapshot->FileOptions().auto_fallback_to_full_download);
	CHECK(snapshot->FileOptions().unsafe_disable_etag_checks);
	CHECK(snapshot->FileOptions().hf_max_per_page == 7);
	con.Commit();
}

TEST_CASE("Hugging Face glob preserves the page size across pages and directories", "[httpfs][hffs][request-session]") {
	class HFGlobHTTPUtil : public HTTPFSUtil {
	public:
		unique_ptr<HTTPResponse> SendRequest(BaseRequest &request, unique_ptr<HTTPClient> &) override {
			REQUIRE(request.type == RequestType::GET_REQUEST);
			CHECK(request.params.Cast<HTTPFSParams>().bearer_token == "hf-token");
			urls.push_back(request.url);
			auto response = make_uniq<HTTPResponse>(HTTPStatusCode::OK_200);
			response->url = request.url;
			switch (urls.size()) {
			case 1:
				response->body = R"([{"type":"file","path":"first.parquet"},{"type":"directory","path":"nested"}])";
				response->headers.InsertIfAbsent(
				    "Link", "</api/datasets/test/repo/tree/main?limit=7&cursor=next>; rel=\"next\"");
				break;
			case 2:
				response->body = R"([{"type":"file","path":"second.parquet"}])";
				break;
			case 3:
				response->body = R"([{"type":"file","path":"nested/third.parquet"}])";
				break;
			default:
				FAIL("Unexpected Hugging Face listing request");
			}
			return response;
		}

		vector<string> urls;
	};
	DuckDB db(nullptr);
	Connection con(db);
	HTTPTestHelper::Configure(db, con, 0, "curl");
	HTTPTestHelper::RequireQueryOk(con, "SET hf_max_per_page=7");
	HTTPTestHelper::RequireQueryOk(con, "CREATE SECRET hf_listing (TYPE HUGGINGFACE, TOKEN 'hf-token', "
	                                    "SCOPE 'hf://datasets/test/repo/')");
	auto http_util = make_shared_ptr<HFGlobHTTPUtil>();
	db.instance->config.SetHTTPUtil(http_util);
	con.BeginTransaction();
	HuggingFaceFileSystem fs;
	auto files = fs.Glob(con.context->GetContext(), "hf://datasets/test/repo/**/*.parquet");
	REQUIRE(files.size() == 3);
	CHECK(files[0].path == "hf://datasets/test/repo/first.parquet");
	CHECK(files[1].path == "hf://datasets/test/repo/second.parquet");
	CHECK(files[2].path == "hf://datasets/test/repo/nested/third.parquet");
	const string tree_url = "https://huggingface.co/api/datasets/test/repo/tree/main";
	CHECK(http_util->urls ==
	      vector<string> {tree_url + "?limit=7", tree_url + "?limit=7&cursor=next", tree_url + "/nested?limit=7"});
	con.Commit();
}

} // namespace duckdb
