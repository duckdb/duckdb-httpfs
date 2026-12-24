#pragma once

#include "s3/s3_auth.hpp"
#include "http/http_object_version.hpp"

namespace duckdb {

class ParsedS3Url {
	friend struct S3Url;

private:
	ParsedS3Url() = default;

public:
	//! Logical S3 URL
	const string &GetPrefix() const;
	const string &GetBucket() const;
	const string &GetKey() const;
	const string &GetQueryString() const;
	const HTTPObjectVersion &GetObjectVersion() const;

	//! HTTP request target
	string GetHTTPUrl(const string &http_query_string = "") const;
	string GetBucketHTTPUrl(const string &http_query_string = "") const;
	const string &GetHost() const;
	const string &GetEncodedPath() const;
	const string &GetEncodedBucketPath() const;

private:
	string BuildHTTPUrl(const string &request_path, const string &http_query_string) const;

private:
	//! Logical S3 URL
	string prefix;
	string bucket;
	string key;
	string query_string;

	//! Explicit object version, independent of credentials and endpoint routing
	HTTPObjectVersion object_version;

	//! HTTP request target
	string host;
	string encoded_path;
	string encoded_bucket_path;
	bool use_ssl = true;
};

enum class S3URLEncodeMode : uint8_t { PATH, QUERY_COMPONENT };

//! The host a plain http(s) url names, and what its shape says when it is an AWS S3 endpoint
struct S3HttpHostInfo {
	//! The url's host (with port when present), verbatim
	string host;
	//! Whether the host is an AWS S3 endpoint: s3[.region].amazonaws.com, bare or with a bucket label in front
	bool is_aws = false;
	//! The region the AWS host names; empty for the legacy global endpoint
	string region;
	//! The bucket a virtual-hosted AWS host names; empty for path-style AWS hosts
	string bucket;
};

struct S3Url {
	static string Decode(const string &input);
	static string Encode(const string &input, S3URLEncodeMode mode);
	static void ApplyAuthQueryParameters(const string &url, S3AuthConfig &config);
	static ParsedS3Url Parse(const string &url, const S3AuthParams &params);
	static string GetDisplayUrl(const string &url, const S3AuthParams &params);
	//! Translate an unversioned S3 or GCS copy-source reference to a filesystem path
	static string GetCopySourcePath(string source, const S3AuthParams &params);
	//! Read the host off a plain http(s) url, and bucket and region off its shape when it is an AWS endpoint
	static S3HttpHostInfo ParseHttpHost(const string &url);

	static unordered_map<string, string> ParseQueryParameters(const string &url_query_param);

private:
	static ParsedS3Url ParseHttpUrl(const string &url, const S3AuthParams &params, const string &prefix);
	static void ReadQueryParams(const string &url_query_param, S3AuthConfig &config);
};

} // namespace duckdb
