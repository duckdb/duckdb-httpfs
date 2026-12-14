#pragma once

#include "duckdb/common/string.hpp"
#include "duckdb/common/unordered_map.hpp"
#include "duckdb/main/http/http_util.hpp"

#include <ctime>

namespace duckdb {

//! What is needed to sign a request to Oracle Object Storage's native API.
//!
//! Two kinds of principal sign the same way, with a different keyId: an API key (tenancy, user and the key's
//! fingerprint), and a session token (`oci session authenticate`), whose token file is the keyId. The private key
//! and the token are read from their files on every request, so a refreshed token is picked up without
//! recreating the secret.
struct OCICredentials {
	//! API key principal
	string tenancy;
	string user;
	string fingerprint;
	//! PEM private key that signs the requests (both kinds of principal)
	string key_file;
	//! When set, the principal is the session token in this file and the three fields above are not used
	string security_token_file;

	//! Where the bucket lives
	string region;
	//! The tenancy's Object Storage namespace
	string ns;
	//! Optional override of https://objectstorage.<region>.oraclecloud.com (the fake server in the tests)
	string endpoint;

public:
	string Endpoint() const;
	//! The keyId of the Authorization header; reads the token file for a session token
	string KeyId() const;
};

class OCIAuth {
public:
	//! Percent-encode everything but unreserved characters (RFC 3986), `/` included, as OCI's SDKs do for a key
	static string UrlEncode(const string &value);
	//! IMF-fixdate, always GMT and English, whatever the locale: `Sun, 06 Nov 1994 08:49:37 GMT`
	static string HTTPDate(time_t when);

	//! Add `date` and `authorization` headers to a request (draft-cavage-http-signatures-12, rsa-sha256), signing
	//! the request line, the host and the date. `url` is exactly what is sent, query included.
	static void Sign(const OCICredentials &credentials, const string &method, const string &url, HTTPHeaders &headers,
	                 time_t now);

	//! The pieces of Sign, public so the tests can check them without a server
	static string SigningString(const string &method, const string &url, const string &date);
	static string Authorization(const string &key_id, const string &signature);
	//! Base64 of the RSA PKCS#1 v1.5 / SHA-256 signature of `data` with the PEM private key `pem`
	static string SignData(const string &pem, const string &data);

	//! `~/.oci/config` style INI: the key/value pairs of one profile. Empty when the profile does not exist.
	static unordered_map<string, string> ParseProfile(const string &config_text, const string &profile);
	//! `~` and `~/` at the start of a path
	static string ExpandHome(const string &path);
	static string ReadFile(const string &path);
};

} // namespace duckdb
