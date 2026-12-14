#pragma once

#include "http/httpfs.hpp"
#include "oci/oci_auth.hpp"

namespace duckdb {

//! oci://<bucket>/<key>
struct ParsedOCIUrl {
	string bucket;
	string key;
};

//! Read-only access to Oracle Object Storage through its native API, signed with an OCI API key or a session token
//! (`oci session authenticate`), so a local `~/.oci/config` profile is enough and no S3 customer secret key is needed.
//!
//! Modelled on HuggingFaceFileSystem: the base HTTPFileSystem does the ranged reads, this class turns oci:// paths
//! into signed native-API requests and lists a bucket for globs.
class OCIFileSystem : public HTTPFileSystem {
public:
	~OCIFileSystem() override;

public:
	//! FileSystem overrides
	vector<OpenFileInfo> Glob(const string &path, FileOpener *opener = nullptr) override;
	bool CanHandleFile(const string &fpath) override {
		return fpath.rfind("oci://", 0) == 0;
	}
	string GetName() const override {
		return "OCIFileSystem";
	}

	//! HTTP request overrides: each signs the request it sends
	unique_ptr<HTTPResponse> HeadRequest(FileHandle &handle, const string &oci_url, HTTPHeaders header_map) override;
	unique_ptr<HTTPResponse> GetRequest(FileHandle &handle, string oci_url, HTTPHeaders header_map,
	                                    const HTTPReadConfig &read_config, CachedFileDownload &download) override;
	unique_ptr<HTTPResponse> GetRangeRequest(FileHandle &handle, string oci_url, HTTPHeaders header_map,
	                                         const HTTPReadConfig &read_config, idx_t file_offset,
	                                         data_ptr_t buffer_out, idx_t buffer_out_len) override;

	//! Pieces the tests reach without a server
	static ParsedOCIUrl ParseUrl(const string &url);
	static string ObjectUrl(const OCICredentials &credentials, const string &bucket, const string &key);
	static string ListUrl(const OCICredentials &credentials, const string &bucket, const string &prefix,
	                      const string &start);
	//! The objects of one page of a listing (JSON), and where the next page starts ("" when this was the last)
	static void ParseListPage(const string &json, vector<string> &keys, string &next_start);
	//! Segment-wise glob of a key against a pattern; `*` stays inside a segment and `**` crosses them
	static bool MatchKey(const string &key, const string &pattern);
	//! The credentials for a path: the `oci` secret that matches it, or else the default profile of
	//! ~/.oci/config (OCI_CONFIG_FILE, OCI_CLI_PROFILE, OCI_REGION and OCI_NAMESPACE override).
	static OCICredentials ResolveCredentials(const string &path, optional_ptr<FileOpener> opener);
	//! Fill in `credentials` from a profile of an OCI config file; false when the profile does not exist
	static bool LoadProfile(const string &config_file, const string &profile, OCICredentials &credentials);
	//! The error naming what is missing, or "" when the credentials can sign a request
	static string MissingCredentials(const OCICredentials &credentials);

protected:
	unique_ptr<HTTPFileHandle> CreateHandle(const OpenFileInfo &file, FileOpenFlags flags,
	                                        optional_ptr<FileOpener> opener) override;

	static string ListPage(const OCICredentials &credentials, const string &url, HTTPRequestSession &session);

private:
	static void SetParams(HTTPFSParams &params, const string &path);
};

class OCIFileHandle : public HTTPFileHandle {
	friend class OCIFileSystem;

public:
	OCIFileHandle(FileSystem &fs, ParsedOCIUrl url, OCICredentials credentials, const OpenFileInfo &file,
	              FileOpenFlags flags, shared_ptr<HTTPRequestSession> request_session)
	    : HTTPFileHandle(fs, file, flags, std::move(request_session)), parsed_url(std::move(url)),
	      credentials(std::move(credentials)) {
	}
	~OCIFileHandle() override;

private:
	ParsedOCIUrl parsed_url;
	OCICredentials credentials;
};

} // namespace duckdb
