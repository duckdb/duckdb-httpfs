#include "oci/oci_auth.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/types/blob.hpp"
#include "duckdb/common/types/string_type.hpp"

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include <cstdlib>
#include <fstream>
#include <sstream>

namespace duckdb {

string OCICredentials::Endpoint() const {
	if (!endpoint.empty()) {
		return endpoint;
	}
	return "https://objectstorage." + region + ".oraclecloud.com";
}

string OCICredentials::KeyId() const {
	if (!security_token_file.empty()) {
		auto token = OCIAuth::ReadFile(security_token_file);
		StringUtil::Trim(token);
		return "ST$" + token;
	}
	return tenancy + "/" + user + "/" + fingerprint;
}

string OCIAuth::UrlEncode(const string &value) {
	static const char *HEX = "0123456789ABCDEF";
	string result;
	result.reserve(value.size());
	for (unsigned char c : value) {
		if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' ||
		    c == '.' || c == '~') {
			result += static_cast<char>(c);
		} else {
			result += '%';
			result += HEX[c >> 4];
			result += HEX[c & 15];
		}
	}
	return result;
}

string OCIAuth::HTTPDate(time_t when) {
	static const char *DAYS[] = {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
	static const char *MONTHS[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
	                               "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
	struct tm parts;
#ifdef _WIN32
	gmtime_s(&parts, &when);
#else
	gmtime_r(&when, &parts);
#endif
	char buffer[40];
	snprintf(buffer, sizeof(buffer), "%s, %02d %s %04d %02d:%02d:%02d GMT", DAYS[parts.tm_wday], parts.tm_mday,
	         MONTHS[parts.tm_mon], parts.tm_year + 1900, parts.tm_hour, parts.tm_min, parts.tm_sec);
	return buffer;
}

//! Host and request target of a URL: `https://host[:port]/path?query` -> `host[:port]`, `/path?query`
static void SplitUrl(const string &url, string &host, string &target) {
	auto scheme_end = url.find("://");
	if (scheme_end == string::npos) {
		throw InternalException("Cannot sign a request to '%s': not an absolute URL", url);
	}
	auto host_start = scheme_end + 3;
	auto path_start = url.find('/', host_start);
	if (path_start == string::npos) {
		host = url.substr(host_start);
		target = "/";
	} else {
		host = url.substr(host_start, path_start - host_start);
		target = url.substr(path_start);
	}
}

string OCIAuth::SigningString(const string &method, const string &url, const string &date) {
	string host, target;
	SplitUrl(url, host, target);
	// The order is the one the OCI SDKs sign in, and the one `headers=` names below
	return "date: " + date + "\n(request-target): " + StringUtil::Lower(method) + " " + target + "\nhost: " + host;
}

string OCIAuth::Authorization(const string &key_id, const string &signature) {
	return "Signature algorithm=\"rsa-sha256\",headers=\"date (request-target) host\",keyId=\"" + key_id +
	       "\",signature=\"" + signature + "\",version=\"1\"";
}

string OCIAuth::SignData(const string &pem, const string &data) {
	BIO *bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
	if (!bio) {
		throw IOException("OCI: out of memory reading the private key");
	}
	EVP_PKEY *key = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
	BIO_free(bio);
	if (!key) {
		ERR_clear_error();
		throw IOException("OCI: the key file is not an unencrypted PEM private key");
	}
	EVP_MD_CTX *context = EVP_MD_CTX_new();
	size_t signature_length = 0;
	bool ok = context && EVP_DigestSignInit(context, nullptr, EVP_sha256(), nullptr, key) == 1 &&
	          EVP_DigestSign(context, nullptr, &signature_length, reinterpret_cast<const unsigned char *>(data.data()),
	                         data.size()) == 1;
	string signature(signature_length, '\0');
	if (ok) {
		ok = EVP_DigestSign(context, reinterpret_cast<unsigned char *>(&signature[0]), &signature_length,
		                    reinterpret_cast<const unsigned char *>(data.data()), data.size()) == 1;
	}
	EVP_MD_CTX_free(context);
	EVP_PKEY_free(key);
	if (!ok) {
		ERR_clear_error();
		throw IOException("OCI: signing the request failed");
	}
	signature.resize(signature_length);
	return Blob::ToBase64(string_t(signature));
}

void OCIAuth::Sign(const OCICredentials &credentials, const string &method, const string &url, HTTPHeaders &headers,
                   time_t now) {
	auto date = HTTPDate(now);
	auto pem = ReadFile(credentials.key_file);
	auto signature = SignData(pem, SigningString(method, url, date));
	headers.Insert("date", date);
	headers.Insert("authorization", Authorization(credentials.KeyId(), signature));
}

unordered_map<string, string> OCIAuth::ParseProfile(const string &config_text, const string &profile) {
	unordered_map<string, string> result;
	bool in_profile = false;
	std::istringstream lines(config_text);
	string line;
	while (std::getline(lines, line)) {
		StringUtil::Trim(line);
		if (line.empty() || line[0] == '#' || line[0] == ';') {
			continue;
		}
		if (line.front() == '[' && line.back() == ']') {
			auto name = line.substr(1, line.size() - 2);
			StringUtil::Trim(name);
			in_profile = name == profile;
			continue;
		}
		auto equals = line.find('=');
		if (!in_profile || equals == string::npos) {
			continue;
		}
		auto key = line.substr(0, equals);
		auto value = line.substr(equals + 1);
		StringUtil::Trim(key);
		StringUtil::Trim(value);
		result[key] = value;
	}
	return result;
}

string OCIAuth::ExpandHome(const string &path) {
	if (path == "~" || StringUtil::StartsWith(path, "~/")) {
		const char *home = std::getenv("HOME");
		if (home && *home) {
			return string(home) + path.substr(1);
		}
	}
	return path;
}

string OCIAuth::ReadFile(const string &path) {
	std::ifstream file(ExpandHome(path), std::ios::binary);
	if (!file) {
		throw IOException("OCI: cannot read '%s'", path);
	}
	std::ostringstream contents;
	contents << file.rdbuf();
	return contents.str();
}

} // namespace duckdb
