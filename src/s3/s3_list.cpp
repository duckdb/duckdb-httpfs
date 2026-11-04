#include "s3/s3_list.hpp"

#include "s3/s3_settings.hpp"
#include "s3/s3fs.hpp"

#include "duckdb/common/algorithm.hpp"
#include "duckdb/common/exception/conversion_exception.hpp"
#include "duckdb/common/multi_file/multi_file_list.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/function/scalar/string_common.hpp"
#include "duckdb/logging/file_system_logger.hpp"
#include "duckdb/logging/logger.hpp"
#include "duckdb/parallel/task_executor.hpp"

#include <exception>
#include <iterator>

namespace duckdb {

enum class S3GlobMatchMode : uint8_t { PREFIX, COMPLETE };

static bool Match(vector<string>::const_iterator key, vector<string>::const_iterator key_end,
                  vector<string>::const_iterator pattern, vector<string>::const_iterator pattern_end,
                  S3GlobMatchMode mode) {
	if (key == key_end && mode == S3GlobMatchMode::PREFIX) {
		return true;
	}

	while (key != key_end && pattern != pattern_end) {
		if (*pattern == "**") {
			if (std::next(pattern) == pattern_end) {
				return true;
			}
			pattern++;
			while (key != key_end) {
				if (Match(key, key_end, pattern, pattern_end, mode)) {
					return true;
				}
				key++;
			}
			if (mode == S3GlobMatchMode::PREFIX) {
				return true;
			}
			return false;
		}
		if (!Glob(key->data(), key->length(), pattern->data(), pattern->length())) {
			return false;
		}
		key++;
		pattern++;
	}
	if (pattern != pattern_end && mode == S3GlobMatchMode::PREFIX) {
		return true;
	}
	return key == key_end && pattern == pattern_end;
}

enum GlobType { HIERARCHICAL, LISTING, UNKNOWN };

struct S3ListRequestResult {
	S3ListObjectsV2Result response;
	// Successful pages do not retain the raw HTTP response.
	optional<S3RequestResult> failure;

	bool IsThrottledFailure() const {
		if (!failure) {
			return false;
		}
		const auto &http_response = *failure->response;
		return !http_response.HasRequestError() && (http_response.status == HTTPStatusCode::TooManyRequests_429 ||
		                                            http_response.status == HTTPStatusCode::ServiceUnavailable_503);
	}

	void ThrowIfError() const {
		if (!failure) {
			return;
		}
		auto &http_response = *failure->response;
		HTTPFSUtil::ThrowIfRequestError(http_response, RequestType::GET_REQUEST, failure->context.display_url);
		throw S3RequestUtil::GetRequestError(failure->context, http_response);
	}
};

static S3ListRequestResult RequestS3List(EncryptionUtil &encryption_util, HTTPRequestSession &session,
                                         const string &path, const string &continuation_token, S3ListMode mode,
                                         optional_idx max_keys, optional_ptr<const string> prefix);

struct S3GlobResult : public LazyMultiFileList {
public:
	S3GlobResult(S3FileSystem &fs_p, const string &path, optional_ptr<FileOpener> opener,
	             const S3AuthResolveOptions &options);

	//! Hands each matching file to the callback as its page is listed, keeping none of them
	void ForEachFile(const std::function<void(OpenFileInfo &info)> &callback);

protected:
	bool ExpandNextPath() const override;

private:
	struct PrefixResult {
		S3ListRequestResult listing;
		std::exception_ptr error;
	};
	struct Prefix {
		string continuation_token;
		optional<PrefixResult> result;
		//! A throttled prefix is re-issued once, alone, before its failure is reported.
		bool reissued = false;
	};
	struct Entry {
		OpenFileInfo file;
		unique_ptr<Prefix> prefix;
	};
	class ListPrefixTask;

	idx_t GetConcurrency() const;
	void PrefetchPrefixes(idx_t limit) const;
	void AdaptListWindow(const vector<PrefixResult> &results) const;
	void ScanPrefix() const;
	S3ListRequestResult ListPrefix(const Entry &entry) const;
	S3ListRequestResult Request(const string &path, const string &continuation_token, S3ListMode mode,
	                            optional_ptr<const string> prefix = nullptr) const;
	vector<Entry> ConvertPage(const S3ListObjectsV2Result &response) const;
	void ScanTopLevel() const;
	bool ShouldInvestigateRecursiveGlob() const;
	void SelectGlobType(S3ListObjectsV2Result &response, string &continuation_token) const;
	bool ContainsDenseDirectories(const vector<OpenFileInfo> &s3_keys) const;
	void AppendMatchingFiles(idx_t count) const;

private:
	//! The client of the opener (if any): used to schedule the listing tasks and to log
	optional_ptr<ClientContext> context;
	S3FileSystem &fs;
	string glob_pattern;
	optional_ptr<FileOpener> opener;
	mutable bool finished = false;
	shared_ptr<HTTPRequestSession> request_session;
	string shared_path;
	optional<ParsedS3Url> parsed_s3_url;
	mutable string main_continuation_token;
	mutable vector<Entry> entries;
	mutable idx_t prefetched_count = 0;
	idx_t max_list_concurrency = S3Settings::DEFAULT_LIST_CONCURRENCY;
	//! Additive-increase/multiplicative-decrease bound on concurrent prefix listings, driven by throttling.
	mutable idx_t list_window = 0;
	mutable GlobType glob_type {UNKNOWN};
};

class S3GlobResult::ListPrefixTask : public BaseExecutorTask {
public:
	ListPrefixTask(TaskExecutor &executor, const S3GlobResult &glob_p, const Entry &entry_p, PrefixResult &result_p)
	    : BaseExecutorTask(executor), glob(glob_p), entry(entry_p), result(result_p) {
	}

	void ExecuteTask() override {
		try {
			result.listing = glob.ListPrefix(entry);
		} catch (...) {
			// Report prefetched failures when their prefix is consumed.
			result.error = std::current_exception();
		}
	}

private:
	const S3GlobResult &glob;
	const Entry &entry;
	PrefixResult &result;
};

S3GlobResult::S3GlobResult(S3FileSystem &fs_p, const string &glob_pattern_p, optional_ptr<FileOpener> opener,
                           const S3AuthResolveOptions &options)
    : LazyMultiFileList(FileOpener::TryGetContext(opener)),
      context(Context::TryGetClientContext(FileOpener::TryGetContext(opener))), fs(fs_p), glob_pattern(glob_pattern_p),
      opener(opener) {
	if (!opener) {
		throw InternalException("Cannot S3 Glob without FileOpener");
	}
	Value list_concurrency;
	if (FileOpener::TryGetCurrentSetting(opener, "s3_list_concurrency", list_concurrency)) {
		max_list_concurrency = MaxValue<idx_t>(list_concurrency.GetValue<idx_t>(), 1);
	}
	FileOpenerInfo info(glob_pattern);

	// Trim any query parameters from the string
	auto s3_auth_params = S3AuthResolver::Resolve(opener, info, options);

	// In url compatibility mode, we ignore globs allowing users to query files with the glob chars
	if (s3_auth_params.GetURLParams().compatibility_mode) {
		expanded_files.emplace_back(glob_pattern);
		finished = true;
		return;
	}

	parsed_s3_url = S3Url::Parse(glob_pattern, s3_auth_params);
	auto parsed_glob_url = S3Url::GetDisplayUrl(glob_pattern, s3_auth_params);

	// AWS matches on prefix, not glob pattern, so we take a substring until the first wildcard char for the aws calls
	auto first_wildcard_pos = parsed_glob_url.find_first_of("*[\\");
	if (first_wildcard_pos == string::npos) {
		expanded_files.emplace_back(glob_pattern);
		finished = true;
		return;
	}
	if (parsed_s3_url->GetObjectVersion().IsSet()) {
		throw NotImplementedException("The %s parameter cannot be used with glob patterns",
		                              S3Provider::GetVersionParameterName(parsed_s3_url->GetObjectVersion().GetType()));
	}

	shared_path = parsed_glob_url.substr(0, first_wildcard_pos);

	request_session = S3RequestExecutor::CreateSession(opener, info.file, s3_auth_params);
}

bool S3GlobResult::ExpandNextPath() const {
	if (finished) {
		return false;
	}

	if (entries.empty()) {
		ScanTopLevel();
	} else if (entries.back().prefix) {
		ScanPrefix();
	}

	// The files on top of the stack are taken off only once they are added, so a failure leaves them in place
	idx_t count = 0;
	while (count < entries.size() && !entries[entries.size() - 1 - count].prefix) {
		count++;
	}
	AppendMatchingFiles(count);
	entries.erase(entries.end() - NumericCast<int64_t>(count), entries.end());
	if (main_continuation_token.empty() && entries.empty()) {
		finished = true;
	}
	return true;
}

void S3GlobResult::ForEachFile(const std::function<void(OpenFileInfo &info)> &callback) {
	lock_guard<mutex> guard(lock);
	do {
		for (auto &file : expanded_files) {
			callback(file);
		}
		expanded_files.clear();
	} while (ExpandNextPath());
}

S3ListRequestResult S3GlobResult::Request(const string &path, const string &continuation_token, S3ListMode mode,
                                          optional_ptr<const string> prefix) const {
	if (context && context->IsInterrupted()) {
		throw InterruptException();
	}
	return RequestS3List(fs.GetEncryptionUtil(), *request_session, path, continuation_token, mode, {}, prefix);
}

S3ListRequestResult S3GlobResult::ListPrefix(const Entry &entry) const {
	auto path = parsed_s3_url->GetPrefix() + parsed_s3_url->GetBucket() + '/';
	return Request(path, entry.prefix->continuation_token, S3ListMode::HIERARCHICAL, &entry.file.path);
}

//! A page's files and the prefixes to descend into, in the order they are taken off the stack. It changes nothing of
//! the listing, so a page that cannot be converted leaves the listing at that page, to be requested again.
vector<S3GlobResult::Entry> S3GlobResult::ConvertPage(const S3ListObjectsV2Result &response) const {
	vector<OpenFileInfo> files;
	AWSListObjectV2::AppendFileList(response, files);
	vector<Entry> page;
	page.reserve(files.size() + response.common_prefixes.size());
	for (auto &file : files) {
		page.push_back({std::move(file), nullptr});
	}
	auto pattern_splits = StringUtil::Split(parsed_s3_url->GetKey(), "/");
	for (const auto &prefix : response.common_prefixes) {
		auto path = S3Url::Decode(prefix);
		auto key_splits = StringUtil::Split(path, "/");
		if (Match(key_splits.begin(), key_splits.end(), pattern_splits.begin(), pattern_splits.end(),
		          S3GlobMatchMode::PREFIX)) {
			page.push_back({OpenFileInfo(std::move(path)), make_uniq<Prefix>()});
		}
	}
	// Merge files and prefixes by decoded key before descending into subdirectories.
	std::sort(page.begin(), page.end(),
	          [](const Entry &left, const Entry &right) { return left.file.path > right.file.path; });
	return page;
}

idx_t S3GlobResult::GetConcurrency() const {
	auto client_context = context;
	const auto threads = client_context ? TaskScheduler::GetScheduler(*client_context).NumberOfAsyncThreads() + 1 : 1;
	return MinValue<idx_t>(threads, max_list_concurrency);
}

void S3GlobResult::AdaptListWindow(const vector<PrefixResult> &results) const {
	bool throttled = false;
	for (const auto &result : results) {
		if (!result.error) {
			throttled |= result.listing.IsThrottledFailure() || result.listing.response.throttled_retries > 0;
		}
	}
	const auto previous_window = list_window;
	if (throttled) {
		list_window = MaxValue<idx_t>(list_window / 2, 1);
	} else {
		list_window = MinValue<idx_t>(list_window + 1, GetConcurrency());
	}
	if (list_window < previous_window && context) {
		DUCKDB_LOG_WARNING(*context,
		                   "S3 throttled listing requests for glob \"%s\" - reducing concurrent list requests from "
		                   "%llu to %llu",
		                   glob_pattern, static_cast<unsigned long long>(previous_window),
		                   static_cast<unsigned long long>(list_window));
	}
}

void S3GlobResult::PrefetchPrefixes(idx_t limit) const {
	if (list_window == 0) {
		list_window = GetConcurrency();
	}
	const auto window = MinValue<idx_t>(list_window, limit);
	const auto available = window > prefetched_count ? window - prefetched_count : 1;
	vector<idx_t> pending;
	for (idx_t i = entries.size(); i > 0 && pending.size() < available; --i) {
		const auto &prefix = entries[i - 1].prefix;
		if (prefix && !prefix->result) {
			pending.push_back(i - 1);
		}
	}
	const auto count = pending.size();
	D_ASSERT(count > 0);
	vector<PrefixResult> results(count);
	if (count == 1) {
		results[0].listing = ListPrefix(entries[pending[0]]);
		// Serial failures do not get the extra reissue reserved for parallel requests.
		results[0].listing.ThrowIfError();
	} else {
		auto client_context = context;
		TaskExecutor executor(*client_context, TaskSchedulerType::ASYNC);
		for (idx_t i = 0; i < count; i++) {
			executor.ScheduleTask(make_uniq<ListPrefixTask>(executor, *this, entries[pending[i]], results[i]));
		}
		executor.WorkOnTasks();
	}
	AdaptListWindow(results);
	for (idx_t i = 0; i < count; i++) {
		entries[pending[i]].prefix->result = std::move(results[i]);
	}
	prefetched_count += count;
}

void S3GlobResult::ScanPrefix() const {
	auto &prefix = *entries.back().prefix;
	if (!prefix.result) {
		PrefetchPrefixes(GetConcurrency());
	}
	if (!prefix.result->error && !prefix.reissued && prefix.result->listing.IsThrottledFailure()) {
		// The request exhausted its retry budget while competing with the rest of its wave.
		// Reissue the listing sequentially with a fresh retry budget before failing the glob.
		prefix.reissued = true;
		prefix.result.reset();
		D_ASSERT(prefetched_count > 0);
		--prefetched_count;
		PrefetchPrefixes(1);
	}
	// The page is converted and on the stack, above the prefix, before the prefix moves on to its next page: a page
	// that cannot be converted is requested again.
	const auto prefix_index = entries.size() - 1;
	try {
		if (prefix.result->error) {
			std::rethrow_exception(prefix.result->error);
		}
		prefix.result->listing.ThrowIfError();
		auto page = ConvertPage(prefix.result->listing.response);
		entries.insert(entries.end(), std::make_move_iterator(page.begin()), std::make_move_iterator(page.end()));
	} catch (...) {
		// Forget the failure so that reading the glob again lists the prefix again.
		prefix.result.reset();
		D_ASSERT(prefetched_count > 0);
		--prefetched_count;
		throw;
	}
	D_ASSERT(prefetched_count > 0);
	--prefetched_count;
	auto &entry = entries[prefix_index];
	auto continuation_token = std::move(entry.prefix->result->listing.response.continuation_token);
	if (continuation_token.empty()) {
		entries.erase(entries.begin() + NumericCast<int64_t>(prefix_index));
	} else {
		entry.prefix->continuation_token = std::move(continuation_token);
		entry.prefix->result.reset();
	}
}

void S3GlobResult::ScanTopLevel() const {
	if (!entries.empty()) {
		throw InternalException("Cannot perform a top-level S3 list request with pending entries");
	}
	const auto list_mode = glob_type == GlobType::HIERARCHICAL ? S3ListMode::HIERARCHICAL : S3ListMode::FLAT;
	auto result = Request(shared_path, main_continuation_token, list_mode);
	result.ThrowIfError();
	auto &response = result.response;
	auto continuation_token = response.continuation_token;
	if (ShouldInvestigateRecursiveGlob() && !continuation_token.empty()) {
		SelectGlobType(response, continuation_token);
	}
	// The page is converted and on the stack before the listing moves past it: a page that cannot be converted is
	// requested again.
	auto page = ConvertPage(response);
	entries.insert(entries.end(), std::make_move_iterator(page.begin()), std::make_move_iterator(page.end()));
	main_continuation_token = std::move(continuation_token);
}

bool S3GlobResult::ShouldInvestigateRecursiveGlob() const {
	if (glob_type != GlobType::UNKNOWN) {
		return false;
	}
	Value value;
	if (!FileOpener::TryGetCurrentSetting(opener, "s3_allow_recursive_globbing", value)) {
		return true;
	}
	return value.GetValue<bool>();
}

void S3GlobResult::SelectGlobType(S3ListObjectsV2Result &response, string &continuation_token) const {
	vector<OpenFileInfo> s3_keys;
	AWSListObjectV2::AppendFileList(response, s3_keys);
	if (!ContainsDenseDirectories(s3_keys)) {
		glob_type = GlobType::LISTING;
		return;
	}
	auto result = Request(shared_path, main_continuation_token, S3ListMode::HIERARCHICAL);
	result.ThrowIfError();
	response = std::move(result.response);
	continuation_token = response.continuation_token;
	glob_type = GlobType::HIERARCHICAL;
}

bool S3GlobResult::ContainsDenseDirectories(const vector<OpenFileInfo> &s3_keys) const {
	unordered_set<string> directories;
	for (const auto &s3_key : s3_keys) {
		auto slash = s3_key.path.find_last_of('/');
		directories.insert(slash == string::npos ? "" : s3_key.path.substr(0, slash + 1));
	}
	if (directories.size() * 100 < s3_keys.size()) {
		return true;
	}
	return !s3_keys.empty() && directories.size() * 1000 <= s3_keys.size() * GetConcurrency();
}

//! Adds the files among the top `count` entries of the stack that match the glob, all at once, so that a failure adds
//! none of them
void S3GlobResult::AppendMatchingFiles(idx_t count) const {
	auto pattern_splits = StringUtil::Split(parsed_s3_url->GetKey(), "/");
	vector<OpenFileInfo> matched;
	for (idx_t i = 0; i < count; i++) {
		auto &s3_key = entries[entries.size() - 1 - i].file;
		auto key_splits = StringUtil::Split(s3_key.path, "/");
		if (Match(key_splits.begin(), key_splits.end(), pattern_splits.begin(), pattern_splits.end(),
		          S3GlobMatchMode::COMPLETE)) {
			auto result_full_url = parsed_s3_url->GetPrefix() + parsed_s3_url->GetBucket() + "/" + s3_key.path;
			if (!parsed_s3_url->GetQueryString().empty()) {
				result_full_url += '?' + parsed_s3_url->GetQueryString();
			}
			OpenFileInfo file(std::move(result_full_url));
			file.extended_info = s3_key.extended_info;
			auto captured = request_session->Capture();
			auto &snapshot = captured.snapshot->Cast<S3RequestSnapshot>();
			if (snapshot.region_redirected) {
				D_ASSERT(!snapshot.auth_params.GetCredentials().region.empty());
				file.extended_info->options["s3_region"] = snapshot.auth_params.GetCredentials().region;
			}
			matched.push_back(std::move(file));
		}
	}
	expanded_files.insert(expanded_files.end(), std::make_move_iterator(matched.begin()),
	                      std::make_move_iterator(matched.end()));
}

unique_ptr<MultiFileList> S3FileSystem::GlobFilesExtended(const string &path, const FileGlobInput &input,
                                                          optional_ptr<FileOpener> opener) {
	return make_uniq<S3GlobResult>(*this, path, opener, S3AuthResolveOptions::ForOperation(opener));
}

bool S3FileSystem::ListFilesExtended(const string &directory, const std::function<void(OpenFileInfo &info)> &callback,
                                     optional_ptr<FileOpener> opener) {
	return ListFilesExtended(directory, callback, opener, S3AuthResolveOptions::ForOperation(opener));
}

bool S3FileSystem::ListFilesExtended(const string &directory, const std::function<void(OpenFileInfo &info)> &callback,
                                     optional_ptr<FileOpener> opener, const S3AuthResolveOptions &options) {
	string trimmed_dir = directory;
	auto sep = PathSeparator(trimmed_dir);
	StringUtil::RTrim(trimmed_dir, sep);
	auto glob_path = JoinPath(trimmed_dir, "**");
	if (!options.enable_deprecated_url_parameters && glob_path != trimmed_dir + sep + "**") {
		auto hint = directory.find('?') != string::npos ? S3Settings::LegacyURLBehaviorHint() : string();
		throw IOException("S3 directory path cannot be represented literally by filesystem path joining; "
		                  "use a directory without '?' or path normalization%s",
		                  hint);
	}
	auto glob_res = make_uniq<S3GlobResult>(*this, glob_path, opener, options);

	if (glob_res->GetExpandResult() == FileExpandResult::NO_FILES) {
		return false;
	}
	auto base_path = trimmed_dir + sep;

	glob_res->ForEachFile([&](OpenFileInfo &file) {
		if (!StringUtil::StartsWith(file.path, base_path)) {
			throw InvalidInputException(
			    "Globbed directory \"%s\", but found file \"%s\" that does not start with base path \"%s\"", directory,
			    file.path, base_path);
		}
		auto relative_path = file.path.substr(base_path.size());
		if (JoinPath(directory, relative_path) != file.path) {
			throw IOException("S3 directory entry cannot be represented without changing its path; "
			                  "filesystem path normalization changes the listed object key");
		}
		file.path = std::move(relative_path);
		callback(file);
	});

	return true;
}

struct S3ListRequest {
	static S3ListRequestResult Finish(S3RequestResult request_result, optional<S3ListObjectsV2Result> result) {
		auto &response = *request_result.response;
		if (response.HasRequestError() || response.status != HTTPStatusCode::OK_200) {
			return {{}, std::move(request_result)};
		}
		if (!result) {
			throw IOException("Malformed S3 list response for \"%s\"", request_result.context.display_url);
		}
		result->throttled_retries = request_result.context.throttled_retries;
		return {std::move(*result), {}};
	}

	static S3RequestQuery BuildQuery(const string &prefix, const string &continuation_token, S3ListMode mode,
	                                 optional_idx max_keys) {
		vector<pair<string, string>> request_params;
		if (!continuation_token.empty()) {
			request_params.emplace_back("continuation-token", continuation_token);
		}
		if (mode == S3ListMode::HIERARCHICAL) {
			request_params.emplace_back("delimiter", "/");
		}
		request_params.emplace_back("encoding-type", "url");
		request_params.emplace_back("list-type", "2");
		if (max_keys.IsValid()) {
			request_params.emplace_back("max-keys", to_string(max_keys.GetIndex()));
		}
		request_params.emplace_back("prefix", prefix);
		return S3RequestQuery(std::move(request_params));
	}
};

static S3ListRequestResult RequestS3List(EncryptionUtil &encryption_util, HTTPRequestSession &session,
                                         const string &path, const string &continuation_token, S3ListMode mode,
                                         optional_idx max_keys, optional_ptr<const string> prefix) {
	optional<S3ListObjectsV2Result> parsed_result;
	auto request_result = S3RequestExecutor::RunSession(
	    encryption_util, session,
	    S3RequestSpec {path, S3RequestOperation::LIST_OBJECTS,
	                   [&](const ParsedS3Url &parsed_url) {
		                   return S3ListRequest::BuildQuery(prefix ? *prefix : parsed_url.GetKey(), continuation_token,
		                                                    mode, max_keys);
	                   },
	                   "", "", ""},
	    [&](S3RequestData &request_data) {
		    auto &params = request_data.http_params->Cast<HTTPFSParams>();
		    GetRequestInfo get_request(request_data.target.http_url, request_data.headers, params, nullptr, nullptr);
		    return HTTPResultBase {S3RequestExecutor::SendSessionRequest(session, request_data, get_request)};
	    },
	    [&](const S3RequestData &request_data, const string &previous_region, const string &correct_region) {
		    auto &params = request_data.http_params->Cast<HTTPFSParams>();
		    DUCKDB_LOG_WARNING(
		        params.logger,
		        "Ran S3 glob \"%s\" from incorrect region \"%s\" - retrying with updated region \"%s\".\n"
		        "Consider setting the S3 region to this explicitly to avoid extra round-trips.",
		        request_data.target.display_url, previous_region, correct_region);
	    },
	    [&](const S3RequestData &, const HTTPResponse &response) {
		    parsed_result.reset();
		    if (response.HasRequestError() || response.status != HTTPStatusCode::OK_200) {
			    return S3ReceivedResponseAction::ACCEPT;
		    }
		    S3ListObjectsV2Result attempt_result;
		    if (!S3XMLResponseParser::TryParseListObjectsV2(response.body, attempt_result)) {
			    return S3ReceivedResponseAction::RETRY_FRESH_CONNECTION;
		    }
		    parsed_result = std::move(attempt_result);
		    return S3ReceivedResponseAction::ACCEPT;
	    });
	return S3ListRequest::Finish(std::move(request_result), std::move(parsed_result));
}

S3ListObjectsV2Result AWSListObjectV2::Request(EncryptionUtil &encryption_util, HTTPRequestSession &session,
                                               const string &path, const string &continuation_token, S3ListMode mode,
                                               optional_idx max_keys, optional_ptr<const string> prefix) {
	auto result = RequestS3List(encryption_util, session, path, continuation_token, mode, max_keys, prefix);
	result.ThrowIfError();
	return std::move(result.response);
}

void AWSListObjectV2::AppendFileList(const S3ListObjectsV2Result &response, vector<OpenFileInfo> &result) {
	for (const auto &object : response.objects) {
		try {
			auto parsed_path = S3Url::Decode(object.key);
			if (parsed_path.back() == '/') {
				continue;
			}
			OpenFileInfo result_file(parsed_path);
			auto extra_info = make_shared_ptr<ExtendedOpenFileInfo>();
			if (!object.last_modified.empty()) {
				extra_info->options["last_modified"] =
				    Value(object.last_modified).DefaultCastAs(LogicalType::TIMESTAMP);
			}
			if (!object.etag.empty()) {
				extra_info->options["etag"] = Value(object.etag);
			}
			if (!object.size.empty()) {
				extra_info->options["file_size"] = Value(object.size).DefaultCastAs(LogicalType::UBIGINT);
			}
			result_file.extended_info = std::move(extra_info);
			result.push_back(std::move(result_file));
		} catch (const InvalidInputException &exception) {
			throw IOException("Malformed S3 list response for key \"%s\": %s", object.key, exception.what());
		} catch (const ConversionException &exception) {
			throw IOException("Malformed S3 list response for key \"%s\": %s", object.key, exception.what());
		}
	}
}

} // namespace duckdb
