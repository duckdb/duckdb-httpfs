#include "oci/ocifs.hpp"

#include "duckdb/common/exception/http_exception.hpp"
#include "duckdb/common/file_opener.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/function/scalar/string_common.hpp"
#include "duckdb/main/secret/secret_manager.hpp"

#include <cstdlib>
#include <ctime>
#include <sstream>

namespace duckdb {

OCIFileSystem::~OCIFileSystem() = default;
OCIFileHandle::~OCIFileHandle() = default;

//===--------------------------------------------------------------------===//
// A small strict JSON reader for the listing answers
//===--------------------------------------------------------------------===//
namespace {

struct JsonNode {
	enum class Kind : uint8_t { NUL, BOOL, NUMBER, STRING, ARRAY, OBJECT };
	Kind kind = Kind::NUL;
	//! The text of a string, or the token of a number or boolean
	string text;
	//! The elements of an array, or the values of an object (with their names in `names`)
	vector<JsonNode> items;
	vector<string> names;

	const JsonNode *Find(const string &name) const {
		for (idx_t i = 0; i < names.size(); i++) {
			if (names[i] == name) {
				return &items[i];
			}
		}
		return nullptr;
	}
};

class JsonReader {
public:
	explicit JsonReader(const string &input_p) : input(input_p) {
	}

	JsonNode Parse() {
		SkipSpace();
		auto result = ReadValue(0);
		SkipSpace();
		if (position != input.size()) {
			Fail("unexpected text after the value");
		}
		return result;
	}

private:
	static constexpr idx_t MAX_DEPTH = 64;

	[[noreturn]] void Fail(const string &what) const {
		throw IOException("OCI: cannot read the answer as JSON (%s at byte %llu)", what, position);
	}

	void SkipSpace() {
		while (position < input.size() && (input[position] == ' ' || input[position] == '\n' ||
		                                   input[position] == '\r' || input[position] == '\t')) {
			position++;
		}
	}

	bool Consume(const char *token) {
		auto length = strlen(token);
		if (input.compare(position, length, token) != 0) {
			return false;
		}
		position += length;
		return true;
	}

	JsonNode ReadValue(idx_t depth) {
		if (depth > MAX_DEPTH) {
			Fail("nested too deeply");
		}
		if (position >= input.size()) {
			Fail("the answer ends early");
		}
		JsonNode node;
		char c = input[position];
		if (c == '{') {
			position++;
			node.kind = JsonNode::Kind::OBJECT;
			SkipSpace();
			if (Consume("}")) {
				return node;
			}
			while (true) {
				SkipSpace();
				if (position >= input.size() || input[position] != '"') {
					Fail("expected a name");
				}
				node.names.push_back(ReadString());
				SkipSpace();
				if (!Consume(":")) {
					Fail("expected ':'");
				}
				SkipSpace();
				node.items.push_back(ReadValue(depth + 1));
				SkipSpace();
				if (Consume(",")) {
					continue;
				}
				if (Consume("}")) {
					return node;
				}
				Fail("expected ',' or '}'");
			}
		}
		if (c == '[') {
			position++;
			node.kind = JsonNode::Kind::ARRAY;
			SkipSpace();
			if (Consume("]")) {
				return node;
			}
			while (true) {
				SkipSpace();
				node.items.push_back(ReadValue(depth + 1));
				SkipSpace();
				if (Consume(",")) {
					continue;
				}
				if (Consume("]")) {
					return node;
				}
				Fail("expected ',' or ']'");
			}
		}
		if (c == '"') {
			node.kind = JsonNode::Kind::STRING;
			node.text = ReadString();
			return node;
		}
		if (Consume("null")) {
			return node;
		}
		if (Consume("true") || Consume("false")) {
			node.kind = JsonNode::Kind::BOOL;
			return node;
		}
		if (c == '-' || (c >= '0' && c <= '9')) {
			auto start = position;
			while (position < input.size() && (input[position] == '-' || input[position] == '+' ||
			                                   input[position] == '.' || input[position] == 'e' ||
			                                   input[position] == 'E' || (input[position] >= '0' && input[position] <= '9'))) {
				position++;
			}
			node.kind = JsonNode::Kind::NUMBER;
			node.text = input.substr(start, position - start);
			return node;
		}
		Fail("unexpected character");
	}

	uint32_t ReadHex4() {
		if (position + 4 > input.size()) {
			Fail("a \\u escape ends early");
		}
		uint32_t value = 0;
		for (int i = 0; i < 4; i++) {
			char h = input[position++];
			value <<= 4;
			if (h >= '0' && h <= '9') {
				value |= static_cast<uint32_t>(h - '0');
			} else if (h >= 'a' && h <= 'f') {
				value |= static_cast<uint32_t>(h - 'a' + 10);
			} else if (h >= 'A' && h <= 'F') {
				value |= static_cast<uint32_t>(h - 'A' + 10);
			} else {
				Fail("bad hex digit in a \\u escape");
			}
		}
		return value;
	}

	static void AppendUtf8(string &out, uint32_t code) {
		if (code < 0x80) {
			out += static_cast<char>(code);
		} else if (code < 0x800) {
			out += static_cast<char>(0xC0 | (code >> 6));
			out += static_cast<char>(0x80 | (code & 0x3F));
		} else if (code < 0x10000) {
			out += static_cast<char>(0xE0 | (code >> 12));
			out += static_cast<char>(0x80 | ((code >> 6) & 0x3F));
			out += static_cast<char>(0x80 | (code & 0x3F));
		} else {
			out += static_cast<char>(0xF0 | (code >> 18));
			out += static_cast<char>(0x80 | ((code >> 12) & 0x3F));
			out += static_cast<char>(0x80 | ((code >> 6) & 0x3F));
			out += static_cast<char>(0x80 | (code & 0x3F));
		}
	}

	string ReadString() {
		position++; // the opening quote
		string result;
		while (position < input.size()) {
			char c = input[position++];
			if (c == '"') {
				return result;
			}
			if (c != '\\') {
				result += c;
				continue;
			}
			if (position >= input.size()) {
				break;
			}
			char escape = input[position++];
			switch (escape) {
			case '"':
			case '\\':
			case '/':
				result += escape;
				break;
			case 'b':
				result += '\b';
				break;
			case 'f':
				result += '\f';
				break;
			case 'n':
				result += '\n';
				break;
			case 'r':
				result += '\r';
				break;
			case 't':
				result += '\t';
				break;
			case 'u': {
				auto code = ReadHex4();
				if (code >= 0xD800 && code <= 0xDBFF) {
					if (!Consume("\\u")) {
						Fail("a high surrogate without its pair");
					}
					auto low = ReadHex4();
					if (low < 0xDC00 || low > 0xDFFF) {
						Fail("a high surrogate without its pair");
					}
					code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
				}
				AppendUtf8(result, code);
				break;
			}
			default:
				Fail("unknown escape");
			}
		}
		Fail("a string is not closed");
	}

	const string &input;
	idx_t position = 0;
};

//! Segment-wise glob: the same rules as the hf:// filesystem's, `**` crosses directories and `*` does not
bool MatchSegments(vector<string>::const_iterator key, vector<string>::const_iterator key_end,
                   vector<string>::const_iterator pattern, vector<string>::const_iterator pattern_end) {
	while (key != key_end && pattern != pattern_end) {
		if (*pattern == "**") {
			if (std::next(pattern) == pattern_end) {
				return true;
			}
			while (key != key_end) {
				if (MatchSegments(key, key_end, std::next(pattern), pattern_end)) {
					return true;
				}
				key++;
			}
			return false;
		}
		if (!Glob(key->data(), key->length(), pattern->data(), pattern->length())) {
			return false;
		}
		key++;
		pattern++;
	}
	return key == key_end && pattern == pattern_end;
}

string EnvOrEmpty(const char *name) {
	const char *value = std::getenv(name);
	return value ? string(value) : string();
}

} // namespace

//===--------------------------------------------------------------------===//
// Paths and URLs
//===--------------------------------------------------------------------===//
ParsedOCIUrl OCIFileSystem::ParseUrl(const string &url) {
	if (!StringUtil::StartsWith(url, "oci://")) {
		throw InternalException("Not an oci url");
	}
	auto rest = url.substr(6);
	auto slash = rest.find('/');
	ParsedOCIUrl result;
	result.bucket = rest.substr(0, slash);
	if (slash != string::npos) {
		result.key = rest.substr(slash + 1);
	}
	if (result.bucket.empty()) {
		throw IOException("Failed to parse '%s'. Please format the url like: 'oci://my-bucket/path/to/file.parquet'",
		                  url);
	}
	return result;
}

static string BucketPath(const OCICredentials &credentials, const string &bucket) {
	return credentials.Endpoint() + "/n/" + OCIAuth::UrlEncode(credentials.ns) + "/b/" + OCIAuth::UrlEncode(bucket) +
	       "/o";
}

string OCIFileSystem::ObjectUrl(const OCICredentials &credentials, const string &bucket, const string &key) {
	return BucketPath(credentials, bucket) + "/" + OCIAuth::UrlEncode(key);
}

string OCIFileSystem::ListUrl(const OCICredentials &credentials, const string &bucket, const string &prefix,
                              const string &start) {
	auto url = BucketPath(credentials, bucket) + "?fields=" + OCIAuth::UrlEncode("name,size,etag,timeModified") +
	           "&limit=1000";
	if (!prefix.empty()) {
		url += "&prefix=" + OCIAuth::UrlEncode(prefix);
	}
	if (!start.empty()) {
		url += "&start=" + OCIAuth::UrlEncode(start);
	}
	return url;
}

void OCIFileSystem::ParseListPage(const string &json, vector<string> &keys, string &next_start) {
	auto root = JsonReader(json).Parse();
	if (root.kind != JsonNode::Kind::OBJECT) {
		throw IOException("OCI: a listing answered something other than a JSON object");
	}
	if (auto objects = root.Find("objects")) {
		if (objects->kind == JsonNode::Kind::ARRAY) {
			for (auto &object : objects->items) {
				auto name = object.kind == JsonNode::Kind::OBJECT ? object.Find("name") : nullptr;
				if (!name || name->kind != JsonNode::Kind::STRING) {
					throw IOException("OCI: a listing entry has no name");
				}
				keys.push_back(name->text);
			}
		}
	}
	next_start.clear();
	if (auto next = root.Find("nextStartWith")) {
		if (next->kind == JsonNode::Kind::STRING) {
			next_start = next->text;
		}
	}
}

bool OCIFileSystem::MatchKey(const string &key, const string &pattern) {
	auto key_segments = StringUtil::Split(key, "/");
	auto pattern_segments = StringUtil::Split(pattern, "/");
	return MatchSegments(key_segments.begin(), key_segments.end(), pattern_segments.begin(), pattern_segments.end());
}

//===--------------------------------------------------------------------===//
// Credentials
//===--------------------------------------------------------------------===//
bool OCIFileSystem::LoadProfile(const string &config_file, const string &profile, OCICredentials &credentials) {
	string text;
	try {
		text = OCIAuth::ReadFile(config_file);
	} catch (IOException &) {
		return false;
	}
	auto values = OCIAuth::ParseProfile(text, profile);
	if (values.empty()) {
		return false;
	}
	auto take = [&](const char *name, string &target) {
		auto entry = values.find(name);
		if (entry != values.end()) {
			target = entry->second;
		}
	};
	take("tenancy", credentials.tenancy);
	take("user", credentials.user);
	take("fingerprint", credentials.fingerprint);
	take("key_file", credentials.key_file);
	take("security_token_file", credentials.security_token_file);
	take("region", credentials.region);
	return true;
}

string OCIFileSystem::MissingCredentials(const OCICredentials &credentials) {
	vector<string> missing;
	if (credentials.key_file.empty()) {
		missing.push_back("key_file");
	}
	if (credentials.security_token_file.empty()) {
		if (credentials.tenancy.empty()) {
			missing.push_back("tenancy");
		}
		if (credentials.user.empty()) {
			missing.push_back("user");
		}
		if (credentials.fingerprint.empty()) {
			missing.push_back("fingerprint");
		}
	}
	if (credentials.region.empty() && credentials.endpoint.empty()) {
		missing.push_back("region");
	}
	if (credentials.ns.empty()) {
		missing.push_back("namespace");
	}
	if (missing.empty()) {
		return "";
	}
	return StringUtil::Join(missing, ", ");
}

OCICredentials OCIFileSystem::ResolveCredentials(const string &path, optional_ptr<FileOpener> opener) {
	OCICredentials credentials;
	bool from_secret = false;

	auto secret_manager = FileOpener::TryGetSecretManager(opener);
	auto transaction = FileOpener::TryGetCatalogTransaction(opener);
	if (secret_manager && transaction) {
		auto secret_match = secret_manager->LookupSecret(*transaction, path, "oci");
		if (secret_match.HasMatch()) {
			const auto &secret = secret_match.secret_entry->secret->Cast<KeyValueSecret>();
			auto read = [&](const char *name, string &target) {
				auto value = secret.TryGetValue(name, false);
				if (!value.IsNull()) {
					target = value.ToString();
				}
			};
			read("tenancy", credentials.tenancy);
			read("user", credentials.user);
			read("fingerprint", credentials.fingerprint);
			read("key_file", credentials.key_file);
			read("security_token_file", credentials.security_token_file);
			read("region", credentials.region);
			read("namespace", credentials.ns);
			read("endpoint", credentials.endpoint);
			from_secret = true;
		}
	}

	if (!from_secret) {
		// No secret: the default profile, like the OCI CLI does
		auto config_file = EnvOrEmpty("OCI_CONFIG_FILE");
		if (config_file.empty()) {
			config_file = "~/.oci/config";
		}
		auto profile = EnvOrEmpty("OCI_CLI_PROFILE");
		if (profile.empty()) {
			profile = "DEFAULT";
		}
		LoadProfile(config_file, profile, credentials);
		auto region = EnvOrEmpty("OCI_REGION");
		if (!region.empty()) {
			credentials.region = region;
		}
		credentials.ns = EnvOrEmpty("OCI_NAMESPACE");
		credentials.endpoint = EnvOrEmpty("OCI_ENDPOINT_URL");
	}

	credentials.key_file = OCIAuth::ExpandHome(credentials.key_file);
	credentials.security_token_file = OCIAuth::ExpandHome(credentials.security_token_file);

	auto missing = MissingCredentials(credentials);
	if (!missing.empty()) {
		throw IOException(
		    "OCI: missing %s to read '%s'. Create a secret, for example: CREATE SECRET (TYPE oci, PROVIDER "
		    "credential_chain, PROFILE 'DEFAULT', REGION 'us-sanjose-1', NAMESPACE 'my-namespace')",
		    missing, path);
	}
	return credentials;
}

//===--------------------------------------------------------------------===//
// Requests
//===--------------------------------------------------------------------===//
unique_ptr<HTTPResponse> OCIFileSystem::HeadRequest(FileHandle &handle, const string &oci_url,
                                                    HTTPHeaders header_map) {
	auto &oci_handle = handle.Cast<OCIFileHandle>();
	auto url = ObjectUrl(oci_handle.credentials, oci_handle.parsed_url.bucket, oci_handle.parsed_url.key);
	OCIAuth::Sign(oci_handle.credentials, "HEAD", url, header_map, time(nullptr));
	return HTTPFileSystem::HeadRequest(handle, url, header_map);
}

unique_ptr<HTTPResponse> OCIFileSystem::GetRequest(FileHandle &handle, string oci_url, HTTPHeaders header_map,
                                                   const HTTPReadConfig &read_config, CachedFileDownload &download) {
	auto &oci_handle = handle.Cast<OCIFileHandle>();
	auto url = ObjectUrl(oci_handle.credentials, oci_handle.parsed_url.bucket, oci_handle.parsed_url.key);
	OCIAuth::Sign(oci_handle.credentials, "GET", url, header_map, time(nullptr));
	return HTTPFileSystem::GetRequest(handle, url, header_map, read_config, download);
}

unique_ptr<HTTPResponse> OCIFileSystem::GetRangeRequest(FileHandle &handle, string oci_url, HTTPHeaders header_map,
                                                        const HTTPReadConfig &read_config, idx_t file_offset,
                                                        data_ptr_t buffer_out, idx_t buffer_out_len) {
	auto &oci_handle = handle.Cast<OCIFileHandle>();
	auto url = ObjectUrl(oci_handle.credentials, oci_handle.parsed_url.bucket, oci_handle.parsed_url.key);
	// Range is sent but not signed, as the OCI SDKs do: the signature covers the request line, host and date
	OCIAuth::Sign(oci_handle.credentials, "GET", url, header_map, time(nullptr));
	return HTTPFileSystem::GetRangeRequest(handle, url, header_map, read_config, file_offset, buffer_out,
	                                       buffer_out_len);
}

string OCIFileSystem::ListPage(const OCICredentials &credentials, const string &url, HTTPRequestSession &session) {
	auto captured = session.Capture();
	auto session_request = captured.snapshot->CreateRequest();
	auto &http_params = *session_request.params;
	OCIAuth::Sign(credentials, "GET", url, session_request.headers, time(nullptr));

	std::stringstream response;
	GetRequestInfo get_request(
	    url, session_request.headers, http_params,
	    [&](const HTTPResponse &answer) {
		    if (static_cast<int>(answer.status) >= 400) {
			    throw HTTPFSUtil::GetHTTPStatusError(answer, RequestType::GET_REQUEST, "listing", url);
		    }
		    return true;
	    },
	    [&](const_data_ptr_t data, idx_t data_length) {
		    response << string(const_char_ptr_cast(data), data_length);
		    return true;
	    });
	auto res = session.Request(get_request);
	if (res->HasRequestError()) {
		throw IOException(res->GetRequestError() + " error for HTTP GET to '" + url + "'");
	}
	if (res->status != HTTPStatusCode::OK_200) {
		throw HTTPFSUtil::GetHTTPStatusError(*res, RequestType::GET_REQUEST, "listing", url);
	}
	return response.str();
}

void OCIFileSystem::SetParams(HTTPFSParams &params, const string &path) {
	// the file access settings apply to the oci path, not to the HTTP url it is sent to
	params.access_path = path;
}

vector<OpenFileInfo> OCIFileSystem::Glob(const string &path, FileOpener *opener) {
	auto parsed = ParseUrl(path);
	auto first_wildcard = parsed.key.find_first_of("*[\\");
	if (first_wildcard == string::npos) {
		return {path};
	}

	// Everything up to the last '/' before the first wildcard is a literal prefix; list that and match the rest
	string prefix;
	auto last_slash = parsed.key.rfind('/', first_wildcard);
	if (last_slash != string::npos) {
		prefix = parsed.key.substr(0, last_slash + 1);
	}

	auto credentials = ResolveCredentials(path, opener);

	FileOpenerInfo info;
	info.file.path = path;
	auto request_session = HTTPRequestSession::Create(opener, info);
	auto captured = request_session->Capture();
	auto http_params = captured.snapshot->Params();
	SetParams(http_params, path);
	request_session->TryPublish(captured.snapshot, make_shared_ptr<HTTPRequestSnapshot>(http_params));

	vector<OpenFileInfo> result;
	string start;
	while (true) {
		vector<string> keys;
		auto page = ListPage(credentials, ListUrl(credentials, parsed.bucket, prefix, start), *request_session);
		ParseListPage(page, keys, start);
		for (auto &key : keys) {
			if (MatchKey(key, parsed.key)) {
				result.push_back("oci://" + parsed.bucket + "/" + key);
			}
		}
		if (start.empty()) {
			break;
		}
	}
	return result;
}

unique_ptr<HTTPFileHandle> OCIFileSystem::CreateHandle(const OpenFileInfo &file, FileOpenFlags flags,
                                                       optional_ptr<FileOpener> opener) {
	D_ASSERT(flags.Compression() == FileCompressionType::UNCOMPRESSED);
	if (flags.OpenForWriting()) {
		throw NotImplementedException("The oci:// filesystem is read-only");
	}

	auto parsed = ParseUrl(file.path);
	if (parsed.key.empty()) {
		throw IOException("'%s' names a bucket, not an object", file.path);
	}
	auto credentials = ResolveCredentials(file.path, opener);

	FileOpenerInfo info;
	info.file.path = file.path;
	auto request_session = HTTPRequestSession::Create(opener, info);
	auto captured = request_session->Capture();
	auto params = captured.snapshot->Params();
	SetParams(params, file.path);
	request_session->TryPublish(captured.snapshot, make_shared_ptr<HTTPRequestSnapshot>(params));

	return make_uniq<OCIFileHandle>(*this, std::move(parsed), std::move(credentials), file, flags,
	                                std::move(request_session));
}

} // namespace duckdb
