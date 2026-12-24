#include "s3/s3_upload_session.hpp"

#include "s3/s3_provider.hpp"
#include "s3/s3_request.hpp"
#include "s3/s3_url.hpp"
#include "s3/s3_xml_response.hpp"
#include "s3/s3fs.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/limits.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/types/uuid.hpp"

#include <cerrno>
#include <cstring>

namespace duckdb {

namespace {

static bool IsSuccessfulStatus(HTTPStatusCode status) {
	auto status_code = static_cast<int>(status);
	return status_code >= 200 && status_code < 300;
}

static ErrorData AddFailureContext(const ErrorData &error, const string &context) {
	return ErrorData(Exception(error.ExtraInfo(), error.Type(), error.RawMessage() + "\n\n" + context));
}

} // namespace

S3UploadSession::WriteClaim::WriteClaim(S3UploadSession &session_p) : session(session_p) {
}

S3UploadSession::WriteClaim::WriteClaim(WriteClaim &&other) noexcept
    : session(other.session), finished(other.finished) {
	other.finished = true;
}

S3UploadSession::WriteClaim::~WriteClaim() {
	if (!finished) {
		session.get().ReleaseWriteNoThrow();
	}
}

void S3UploadSession::WriteClaim::Finish() {
	if (finished) {
		return;
	}
	finished = true;
	session.get().ReleaseWrite();
}

void S3UploadSession::WriteClaim::Fail(ErrorData error, FailureDisposition disposition) {
	D_ASSERT(!finished);
	finished = true;
	session.get().FailOperation(std::move(error), disposition);
}

S3UploadSession::S3UploadSession(S3FileSystem &s3fs_p, shared_ptr<HTTPRequestSession> request_session_p, string path_p,
                                 S3UploadConfig config_p, bool exclusive_create_p)
    : s3fs(s3fs_p), request_session(std::move(request_session_p)), path(std::move(path_p)), config(config_p),
      exclusive_create(exclusive_create_p),
      create_token(exclusive_create_p ? UUID::ToString(UUID::GenerateRandomUUID()) : string()) {
}

S3UploadSession::~S3UploadSession() noexcept = default;

S3UploadSession::FailureSnapshot S3UploadSession::CaptureFailure() const DUCKDB_REQUIRES(state_lock) {
	D_ASSERT(primary_failure.primary_error);
	return primary_failure;
}

void S3UploadSession::ThrowFailure(const FailureSnapshot &failure) {
	D_ASSERT(failure.primary_error);
	if (!failure.abort_error) {
		failure.primary_error->Throw();
	}
	throw Exception(failure.primary_error->ExtraInfo(), failure.primary_error->Type(),
	                failure.primary_error->RawMessage() + "\n\nAdditionally, " + failure.abort_error->RawMessage());
}

void S3UploadSession::BeginWriteOperation() DUCKDB_EXCLUDES(state_lock) {
	FailureSnapshot failure;
	const char *error_message = nullptr;
	{
		annotated_unique_lock<annotated_mutex> guard(state_lock);
		while (primary_failure.primary_error && cleanup_state != CleanupState::COMPLETE) {
			state_changed.wait(guard);
		}
		if (primary_failure.primary_error) {
			failure = CaptureFailure();
		} else if (lifecycle_state == LifecycleState::ABORTING || lifecycle_state == LifecycleState::ABORTED) {
			error_message = "Cannot write to an aborted S3 upload";
		} else if (lifecycle_state == LifecycleState::FINALIZING) {
			error_message = "Concurrent S3 upload operations are not supported";
		} else if (lifecycle_state == LifecycleState::FINALIZED) {
			error_message = "Cannot write to a finalized S3 upload";
		} else {
			D_ASSERT(lifecycle_state == LifecycleState::ACTIVE);
			active_operations++;
		}
	}
	if (failure.primary_error) {
		ThrowFailure(failure);
	}
	if (error_message) {
		throw IOException(error_message);
	}
}

unique_ptr<S3UploadSession::BufferedPart> S3UploadSession::BeginFinalize(bool &already_finalized)
    DUCKDB_EXCLUDES(state_lock) {
	const char *error_message = nullptr;
	FailureSnapshot failure;
	unique_ptr<BufferedPart> result;
	already_finalized = false;
	{
		annotated_unique_lock<annotated_mutex> guard(state_lock);
		while (primary_failure.primary_error && cleanup_state != CleanupState::COMPLETE) {
			state_changed.wait(guard);
		}
		if (primary_failure.primary_error) {
			failure = CaptureFailure();
		} else if (lifecycle_state == LifecycleState::ABORTING || lifecycle_state == LifecycleState::ABORTED) {
			error_message = "Cannot finalize an aborted S3 upload";
		} else if (lifecycle_state == LifecycleState::FINALIZING || active_operations > 0) {
			error_message = "Concurrent S3 upload operations are not supported";
		} else if (lifecycle_state == LifecycleState::FINALIZED) {
			already_finalized = true;
		} else {
			D_ASSERT(lifecycle_state == LifecycleState::ACTIVE);
			lifecycle_state = LifecycleState::FINALIZING;
			active_operations++;
			result = std::move(buffered_part);
		}
	}
	if (failure.primary_error) {
		ThrowFailure(failure);
	}
	if (error_message) {
		throw IOException(error_message);
	}
	return result;
}

void S3UploadSession::ReleaseWrite() DUCKDB_EXCLUDES(state_lock) {
	ReleaseOperation();
}

void S3UploadSession::ReleaseWriteNoThrow() noexcept DUCKDB_EXCLUDES(state_lock) {
	try {
		ReleaseOperation();
	} catch (...) {
	}
}

void S3UploadSession::FinishFinalize() DUCKDB_EXCLUDES(state_lock) {
	annotated_lock_guard<annotated_mutex> guard(state_lock);
	D_ASSERT(lifecycle_state == LifecycleState::FINALIZING);
	D_ASSERT(active_operations == 1);
	active_operations--;
	lifecycle_state = LifecycleState::FINALIZED;
	state_changed.notify_all();
}

void S3UploadSession::LatchFailureLocked(shared_ptr<const ErrorData> error, FailureDisposition disposition)
    DUCKDB_REQUIRES(state_lock) {
	if (!primary_failure.primary_error) {
		primary_failure.primary_error = std::move(error);
		failure_disposition = disposition;
	}
	if (disposition == FailureDisposition::AMBIGUOUS) {
		abort_suppressed = true;
	}
	if (lifecycle_state == LifecycleState::FINALIZING) {
		lifecycle_state = LifecycleState::ACTIVE;
	}
	state_changed.notify_all();
}

void S3UploadSession::LatchFailure(ErrorData error, FailureDisposition disposition) DUCKDB_EXCLUDES(state_lock) {
	auto stored_error = make_shared_ptr<const ErrorData>(std::move(error));
	{
		annotated_lock_guard<annotated_mutex> guard(state_lock);
		LatchFailureLocked(std::move(stored_error), disposition);
	}
}

void S3UploadSession::ReleaseOperation() DUCKDB_EXCLUDES(state_lock) {
	shared_ptr<const string> upload_id;
	bool cleanup_owner = false;
	FailureSnapshot failure;
	{
		annotated_unique_lock<annotated_mutex> guard(state_lock);
		D_ASSERT(active_operations > 0);
		active_operations--;
		state_changed.notify_all();
		if (!primary_failure.primary_error) {
			return;
		}

		if (active_operations == 0 && cleanup_state == CleanupState::NONE) {
			if (failure_disposition == FailureDisposition::DEFINITIVE && multipart_upload_id && !abort_suppressed) {
				cleanup_state = CleanupState::IN_PROGRESS;
				upload_id = multipart_upload_id;
				cleanup_owner = true;
			} else {
				cleanup_state = CleanupState::COMPLETE;
				state_changed.notify_all();
			}
		}
		while (!cleanup_owner && cleanup_state != CleanupState::COMPLETE) {
			state_changed.wait(guard);
		}
		if (!cleanup_owner) {
			failure = CaptureFailure();
		}
	}

	shared_ptr<const ErrorData> abort_error;
	if (cleanup_owner) {
		D_ASSERT(upload_id);
		abort_error = AbortMultipartUpload(*upload_id);
		{
			annotated_lock_guard<annotated_mutex> guard(state_lock);
			if (abort_error && !primary_failure.abort_error) {
				primary_failure.abort_error = std::move(abort_error);
			}
			cleanup_state = CleanupState::COMPLETE;
			failure = CaptureFailure();
			state_changed.notify_all();
		}
	}
	ThrowFailure(failure);
}

void S3UploadSession::FailOperation(ErrorData error, FailureDisposition disposition) DUCKDB_EXCLUDES(state_lock) {
	LatchFailure(std::move(error), disposition);
	ReleaseOperation();
	throw InternalException("Failed S3 operation did not rethrow its error");
}

shared_ptr<const ErrorData> S3UploadSession::AbortMultipartUpload(const string &upload_id) {
	S3RequestQuery query {{"uploadId", upload_id}};
	try {
		auto request_result =
		    s3fs.get().DeleteRequest(*request_session, S3RequestOperation::ABORT_MULTIPART_UPLOAD, path, query);
		auto &response = request_result.response;
		HTTPFSUtil::ThrowIfRequestError(*response, RequestType::DELETE_REQUEST, request_result.context.display_url);
		if (response->status == HTTPStatusCode::NoContent_204) {
			return nullptr;
		}
		auto status_error = ErrorData(GetStatusError(*response, request_result.context));
		auto contextual_error = Exception(status_error.ExtraInfo(), status_error.Type(),
		                                  "Failed to abort S3 multipart upload: " + status_error.RawMessage());
		return make_shared_ptr<const ErrorData>(contextual_error);
	} catch (std::exception &ex) {
		ErrorData error(ex);
		auto message = StringUtil::Format("Failed to abort S3 multipart upload for \"%s\": %s", GetDisplayPath(),
		                                  error.RawMessage());
		auto contextual_error = Exception(error.ExtraInfo(), error.Type(), message);
		return make_shared_ptr<const ErrorData>(contextual_error);
	}
}

unique_ptr<S3UploadSession::BufferedPart> S3UploadSession::AllocateBufferedPart(idx_t capacity) {
	auto buffer = s3fs.get().GetBufferManager().Allocate(MemoryTag::EXTENSION, capacity);
	return make_uniq<BufferedPart>(std::move(buffer), capacity);
}

idx_t S3UploadSession::AppendToBufferedPart(BufferedPart &buffered_part_p, const_data_ptr_t data, idx_t size) {
	D_ASSERT(buffered_part_p.size < buffered_part_p.capacity);
	auto copy_size = MinValue<idx_t>(size, buffered_part_p.capacity - buffered_part_p.size);
	memcpy(buffered_part_p.Ptr() + buffered_part_p.size, data, copy_size);
	buffered_part_p.size += copy_size;
	return copy_size;
}

void S3UploadSession::ReservePart(PreparedWrite &write, const_data_ptr_t data, idx_t size) DUCKDB_REQUIRES(state_lock) {
	if (!config.HasPartCapacity(part_etags.size())) {
		throw IOException("S3 upload exceeds the configured maximum of %llu multipart parts", config.max_parts);
	}
	auto part_number = part_etags.size() + 1;
	part_etags.emplace_back();
	write.parts.emplace_back(part_number, data, size);
}

void S3UploadSession::ReservePart(PreparedWrite &write, unique_ptr<BufferedPart> buffered_part_p)
    DUCKDB_REQUIRES(state_lock) {
	if (!config.HasPartCapacity(part_etags.size())) {
		throw IOException("S3 upload exceeds the configured maximum of %llu multipart parts", config.max_parts);
	}
	auto part_number = part_etags.size() + 1;
	part_etags.emplace_back();
	write.parts.emplace_back(part_number, std::move(buffered_part_p));
}

S3UploadSession::PreparedWrite S3UploadSession::PrepareWrite(const_data_ptr_t data, idx_t size, idx_t location)
    DUCKDB_EXCLUDES(state_lock) {
	FailureSnapshot failure;
	PreparedWrite result;
	{
		annotated_unique_lock<annotated_mutex> guard(state_lock);
		while (location > next_offset && !primary_failure.primary_error) {
			state_changed.wait(guard);
		}
		if (primary_failure.primary_error) {
			failure = CaptureFailure();
		} else if (location != next_offset) {
			throw IOException("S3 writes must be sequential: expected offset %llu, got %llu", next_offset, location);
		} else if (size > config.max_file_size - next_offset) {
			throw IOException("S3 upload exceeds the configured maximum file size of %llu bytes", config.max_file_size);
		} else {
			result.buffered_part = std::move(buffered_part);
			idx_t input_offset = 0;
			if (result.buffered_part && size > 0) {
				if (result.buffered_part->size == result.buffered_part->capacity) {
					ReservePart(result, std::move(result.buffered_part));
				} else {
					input_offset = AppendToBufferedPart(*result.buffered_part, data, size);
					if (result.buffered_part->size == result.buffered_part->capacity && input_offset < size) {
						ReservePart(result, std::move(result.buffered_part));
					}
				}
			}

			while (input_offset < size) {
				auto remaining = size - input_offset;
				auto part_size = config.TargetPartSize(part_etags.size());
				auto should_buffer = part_etags.empty() ? remaining <= part_size : remaining < part_size;
				if (should_buffer) {
					result.buffered_part = AllocateBufferedPart(part_size);
					auto copied = AppendToBufferedPart(*result.buffered_part, data + input_offset, remaining);
					D_ASSERT(copied == remaining);
					input_offset += copied;
					break;
				}
				auto direct_size = config.DirectPartSize(part_etags.size(), remaining);
				ReservePart(result, data + input_offset, direct_size);
				input_offset += direct_size;
			}

			buffered_part = std::move(result.buffered_part);
			next_offset += size;
			state_changed.notify_all();
		}
	}
	if (failure.primary_error) {
		ThrowFailure(failure);
	}
	return result;
}

string S3UploadSession::InitializeMultipartUpload(FailureDisposition &disposition) {
	string result;
	// An upload may be created even if its ID never reaches us.
	disposition = FailureDisposition::AMBIGUOUS;
	// The token goes with the upload's metadata into the object that CompleteMultipartUpload publishes
	auto request_result =
	    s3fs.get().PostRequest(*request_session, S3RequestOperation::CREATE_MULTIPART_UPLOAD, path, result, nullptr, 0,
	                           S3RequestQuery({{"uploads", ""}}), GetCreateCondition(CreateRequest::INITIATE));
	auto &response = request_result.response;
	auto &request_context = request_result.context;
	HTTPFSUtil::ThrowIfRequestError(*response, RequestType::POST_REQUEST, request_context.display_url);
	if (!IsSuccessfulStatus(response->status)) {
		disposition = FailureDisposition::DEFINITIVE;
		throw GetStatusError(*response, request_context);
	}

	S3XMLResponse parsed_response;
	if (!S3XMLResponseParser::TryParse(result, parsed_response)) {
		throw IOException("S3 multipart upload initialization for \"%s\" returned malformed XML.",
		                  request_context.display_url);
	}
	if (parsed_response.type != S3XMLResponseType::MULTIPART_INITIALIZATION) {
		throw IOException("S3 multipart upload initialization for \"%s\" returned an unrecognized response.",
		                  request_context.display_url);
	}
	return parsed_response.upload_id;
}

void S3UploadSession::PublishInitializationFailure(ErrorData error, FailureDisposition disposition)
    DUCKDB_EXCLUDES(state_lock) {
	if (disposition == FailureDisposition::AMBIGUOUS) {
		error = AddFailureContext(error, "The multipart upload may have been created, but cannot be aborted without an "
		                                 "upload ID");
	}
	auto stored_error = make_shared_ptr<const ErrorData>(std::move(error));
	annotated_lock_guard<annotated_mutex> guard(state_lock);
	D_ASSERT(initialization_state == InitializationState::IN_PROGRESS);
	initialization_state = InitializationState::FAILED;
	LatchFailureLocked(std::move(stored_error), disposition);
}

shared_ptr<const string> S3UploadSession::EnsureMultipartUpload() {
	bool initialize = false;
	FailureSnapshot failure;
	{
		annotated_unique_lock<annotated_mutex> guard(state_lock);
		while (initialization_state == InitializationState::IN_PROGRESS && !primary_failure.primary_error) {
			state_changed.wait(guard);
		}
		if (primary_failure.primary_error) {
			failure = CaptureFailure();
		} else if (initialization_state == InitializationState::SUCCEEDED) {
			return multipart_upload_id;
		} else if (initialization_state == InitializationState::FAILED) {
			failure = CaptureFailure();
		} else {
			D_ASSERT(initialization_state == InitializationState::NOT_STARTED);
			initialization_state = InitializationState::IN_PROGRESS;
			initialize = true;
		}
	}
	if (failure.primary_error) {
		ThrowFailure(failure);
	}
	D_ASSERT(initialize);

	shared_ptr<const string> upload_id;
	auto disposition = FailureDisposition::DEFINITIVE;
	try {
		upload_id = make_shared_ptr<const string>(InitializeMultipartUpload(disposition));
	} catch (std::exception &ex) {
		PublishInitializationFailure(ErrorData(ex), disposition);
		throw;
	}

	{
		annotated_lock_guard<annotated_mutex> guard(state_lock);
		D_ASSERT(initialization_state == InitializationState::IN_PROGRESS);
		D_ASSERT(!multipart_upload_id);
		multipart_upload_id = upload_id;
		initialization_state = InitializationState::SUCCEEDED;
		state_changed.notify_all();
		if (primary_failure.primary_error) {
			failure = CaptureFailure();
		}
	}
	if (failure.primary_error) {
		ThrowFailure(failure);
	}
	return upload_id;
}

void S3UploadSession::ThrowIfFailed() DUCKDB_EXCLUDES(state_lock) {
	FailureSnapshot failure;
	{
		annotated_lock_guard<annotated_mutex> guard(state_lock);
		if (primary_failure.primary_error) {
			failure = CaptureFailure();
		}
	}
	if (failure.primary_error) {
		ThrowFailure(failure);
	}
}

S3RequestResult S3UploadSession::RunUploadRequest(S3RequestOperation operation, const_data_ptr_t data, idx_t size,
                                                  const S3RequestQuery &query) {
	auto result = s3fs.get().PutRequest(*request_session, operation, path, data, size, query);
	HTTPFSUtil::ThrowIfRequestError(*result.response, RequestType::PUT_REQUEST, result.context.display_url);
	return result;
}

// The headers of an exclusive create: PutObject carries both the condition and the token; CreateMultipartUpload the
// token, which the upload's metadata takes into the published object; CompleteMultipartUpload the condition
S3CreateCondition S3UploadSession::GetCreateCondition(CreateRequest request) const {
	S3CreateCondition result;
	if (exclusive_create) {
		result.if_absent = request != CreateRequest::INITIATE;
		if (request != CreateRequest::COMPLETE) {
			result.token = create_token;
		}
	}
	return result;
}

// Whether the object at the path carries this session's token (see ResolveFailedPublish)
S3UploadSession::CreateOutcome S3UploadSession::CheckCreateOutcome() {
	D_ASSERT(exclusive_create);
	try {
		auto request_result = s3fs.get().HeadRequest(*request_session, path);
		auto &response = *request_result.response;
		if (response.HasRequestError()) {
			return CreateOutcome::UNKNOWN;
		}
		if (response.status == HTTPStatusCode::NotFound_404) {
			return CreateOutcome::MISSING;
		}
		if (response.status != HTTPStatusCode::OK_200) {
			return CreateOutcome::UNKNOWN;
		}
		return S3Provider::HasCreateToken(response.headers, create_token) ? CreateOutcome::OURS : CreateOutcome::OTHER;
	} catch (std::exception &) {
		return CreateOutcome::UNKNOWN;
	}
}

void S3UploadSession::ThrowAlreadyExists() {
	throw IOException({{"errno", std::to_string(EEXIST)}},
	                  "Unable to write URL \"%s\" for exclusive create: it already exists", GetDisplayPath());
}

void S3UploadSession::UploadObject(const_data_ptr_t data, idx_t size) {
	std::exception_ptr error;
	Refusal refusal = Refusal::NONE;
	try {
		auto request_result = s3fs.get().PutRequest(*request_session, S3RequestOperation::PUT_OBJECT, path, data, size,
		                                            S3RequestQuery(), GetCreateCondition(CreateRequest::PUT));
		auto &response = *request_result.response;
		HTTPFSUtil::ThrowIfRequestError(response, RequestType::PUT_REQUEST, request_result.context.display_url);
		if (response.status == HTTPStatusCode::OK_200 || response.status == HTTPStatusCode::Created_201) {
			return;
		}
		refusal = GetRefusal(response);
		error = std::make_exception_ptr(GetStatusError(response, request_result.context));
	} catch (std::exception &) {
		// No answer, or thrown during the request (a credential refresh, an interrupt in a back-off)
		error = std::current_exception();
	}
	// A single PUT leaves no upload to clean up, so its disposition does not matter
	FinishFailedPublish(refusal, error, nullptr);
}

S3UploadSession::Refusal S3UploadSession::GetRefusal(const HTTPResponse &response, const string &error_code) {
	if (response.HasRequestError()) {
		return Refusal::NONE;
	}
	if (response.status == HTTPStatusCode::PreconditionFailed_412 || error_code == "PreconditionFailed") {
		return Refusal::PRECONDITION_FAILED;
	}
	if (response.status == HTTPStatusCode::Conflict_409 || error_code == "ConditionalRequestConflict") {
		return Refusal::CONFLICT;
	}
	return Refusal::NONE;
}

// Whatever the last answer to an exclusive publish was, an earlier attempt may have published: core resends a
// PutObject after a dropped connection or a 5xx, and S3RequestExecutor resends a publish after throttling, a
// RequestTimeout or a 5xx (and a PutObject after a conditional-write conflict), so the last attempt can fail in its
// own way after an earlier one went through. The token in the object decides.
S3UploadSession::PublishResolution S3UploadSession::ResolveFailedPublish(Refusal refusal) {
	D_ASSERT(exclusive_create);
	switch (CheckCreateOutcome()) {
	case CreateOutcome::OURS:
		return PublishResolution::PUBLISHED;
	case CreateOutcome::OTHER:
		// A refusal (412, or 409 for overlapping conditional writes) with another writer's object is "exists";
		// another failure is reported as it came
		return refusal == Refusal::NONE ? PublishResolution::ORIGINAL_ERROR : PublishResolution::ALREADY_EXISTS;
	case CreateOutcome::MISSING:
		return PublishResolution::ORIGINAL_ERROR;
	case CreateOutcome::UNKNOWN:
		return PublishResolution::UNKNOWN_OUTCOME;
	}
	throw InternalException("Unknown S3 create outcome");
}

void S3UploadSession::FinishFailedPublish(Refusal refusal, std::exception_ptr error,
                                          optional_ptr<FailureDisposition> disposition) {
	D_ASSERT(error);
	if (!exclusive_create) {
		std::rethrow_exception(error);
	}
	switch (ResolveFailedPublish(refusal)) {
	case PublishResolution::PUBLISHED:
		return;
	case PublishResolution::ALREADY_EXISTS:
		if (disposition) {
			*disposition = FailureDisposition::DEFINITIVE;
		}
		ThrowAlreadyExists();
	case PublishResolution::ORIGINAL_ERROR:
		std::rethrow_exception(error);
	case PublishResolution::UNKNOWN_OUTCOME:
		// After a refusal (412 or 409) the server has answered that this request did not publish, and AWS asks for a
		// new multipart upload after a completion 409: a definitive failure, so the upload is aborted. An abort does
		// not remove an object that an earlier attempt published. Otherwise the outcome stays ambiguous.
		if (disposition) {
			*disposition = refusal == Refusal::NONE ? FailureDisposition::AMBIGUOUS : FailureDisposition::DEFINITIVE;
		}
		throw IOException("S3 exclusive create of \"%s\" has an unknown outcome: the publish was not confirmed, and "
		                  "whether the object is this upload's could not be checked",
		                  GetDisplayPath());
	}
	throw InternalException("Unknown S3 publish resolution");
}

void S3UploadSession::UploadPart(PreparedPart &part) {
	auto upload_id = EnsureMultipartUpload();
	ThrowIfFailed();
	D_ASSERT(upload_id);
	S3RequestQuery query {{"partNumber", to_string(part.part_number)}, {"uploadId", *upload_id}};
	auto request_result = RunUploadRequest(S3RequestOperation::UPLOAD_PART, part.data, part.size, query);
	auto &response = request_result.response;
	if (response->status != HTTPStatusCode::OK_200) {
		throw GetStatusError(*response, request_result.context);
	}
	if (!response->headers.HasHeader("ETag")) {
		throw IOException("Unexpected response when uploading to S3");
	}
	auto etag = response->headers.GetHeaderValue("ETag");
	if (etag.empty()) {
		throw IOException("Unexpected response when uploading to S3");
	}
	StorePartETag(part.part_number, std::move(etag));
}

void S3UploadSession::StorePartETag(idx_t part_number, string etag) DUCKDB_EXCLUDES(state_lock) {
	FailureSnapshot failure;
	{
		annotated_lock_guard<annotated_mutex> guard(state_lock);
		if (primary_failure.primary_error) {
			failure = CaptureFailure();
		} else {
			D_ASSERT(part_number > 0);
			D_ASSERT(part_number <= part_etags.size());
			D_ASSERT(part_etags[part_number - 1].empty());
			part_etags[part_number - 1] = std::move(etag);
		}
	}
	if (failure.primary_error) {
		ThrowFailure(failure);
	}
}

S3UploadSession::MultipartSnapshot S3UploadSession::GetMultipartSnapshot() DUCKDB_EXCLUDES(state_lock) {
	annotated_lock_guard<annotated_mutex> guard(state_lock);
	D_ASSERT(initialization_state == InitializationState::SUCCEEDED);
	for (auto &etag : part_etags) {
		if (etag.empty()) {
			throw IOException("S3 multipart upload is missing a completed part");
		}
	}
	return {multipart_upload_id, part_etags};
}

void S3UploadSession::CompleteMultipartUpload(FailureDisposition &disposition) {
	auto snapshot = GetMultipartSnapshot();
	D_ASSERT(snapshot.upload_id);
	auto completion_body = S3XMLWriter::WriteCompleteMultipartUploadRequest(snapshot.etags);

	S3RequestQuery query {{"uploadId", *snapshot.upload_id}};
	std::exception_ptr error;
	Refusal refusal = Refusal::NONE;
	// Completion may succeed even if receiving or processing its response fails.
	// Only a complete rejection permits abort.
	disposition = FailureDisposition::AMBIGUOUS;
	try {
		string result;
		auto request_result =
		    s3fs.get().PostRequest(*request_session, S3RequestOperation::COMPLETE_MULTIPART_UPLOAD, path, result,
		                           const_data_ptr_cast(completion_body.data()), completion_body.size(), query,
		                           GetCreateCondition(CreateRequest::COMPLETE));
		auto &response = *request_result.response;
		auto &request_context = request_result.context;
		HTTPFSUtil::ThrowIfRequestError(response, RequestType::POST_REQUEST, request_context.display_url);
		S3XMLResponse parsed_response;
		if (!IsSuccessfulStatus(response.status)) {
			disposition = FailureDisposition::DEFINITIVE;
			refusal = GetRefusal(response);
			error = std::make_exception_ptr(GetStatusError(response, request_context));
		} else if (!S3XMLResponseParser::TryParse(result, parsed_response)) {
			error = std::make_exception_ptr(IOException(
			    "S3 multipart upload completion for \"%s\" returned malformed XML.", request_context.display_url));
		} else if (parsed_response.type == S3XMLResponseType::ERROR) {
			// CompleteMultipartUpload can answer HTTP 200 with an error document (AWS S3 API reference), the
			// refusal of the condition included
			disposition = FailureDisposition::DEFINITIVE;
			refusal = GetRefusal(response, parsed_response.error_code);
			error = std::make_exception_ptr(HTTPException(
			    response, "S3 multipart upload completion for \"%s\" failed: %s%s%s", request_context.display_url,
			    parsed_response.error_code.empty() ? "S3 returned an embedded error" : parsed_response.error_code,
			    parsed_response.error_message.empty() ? "" : ": ", parsed_response.error_message));
		} else if (parsed_response.type != S3XMLResponseType::MULTIPART_COMPLETION) {
			error = std::make_exception_ptr(
			    IOException("S3 multipart upload completion for \"%s\" returned an unrecognized response.",
			                request_context.display_url));
		} else {
			return;
		}
	} catch (std::exception &) {
		// No answer, or thrown during the request (a credential refresh, an interrupt in a back-off)
		error = std::current_exception();
	}
	FinishFailedPublish(refusal, error, &disposition);
}

string S3UploadSession::GetDisplayPath() const {
	auto captured = request_session->Capture();
	auto &snapshot = captured.snapshot->Cast<S3RequestSnapshot>();
	return S3Url::GetDisplayUrl(path, snapshot.auth_params);
}

HTTPException S3UploadSession::GetStatusError(const HTTPResponse &response, const S3RequestContext &request_context) {
	return S3RequestUtil::GetRequestError(request_context, response);
}

S3UploadSession::WriteClaim S3UploadSession::Write(const_data_ptr_t data, idx_t size, idx_t location) {
	BeginWriteOperation();
	WriteClaim claim(*this);
	try {
		auto write = PrepareWrite(data, size, location);
		for (auto &part : write.parts) {
			ThrowIfFailed();
			UploadPart(part);
		}
		return claim;
	} catch (std::exception &ex) {
		claim.Fail(ErrorData(ex), FailureDisposition::DEFINITIVE);
	}
}

void S3UploadSession::Finalize() {
	bool already_finalized;
	auto local_buffered_part = BeginFinalize(already_finalized);
	if (already_finalized) {
		return;
	}

	auto disposition = FailureDisposition::DEFINITIVE;
	try {
		bool multipart_upload;
		{
			annotated_lock_guard<annotated_mutex> guard(state_lock);
			multipart_upload = !part_etags.empty();
		}
		if (!multipart_upload) {
			if (!local_buffered_part) {
				UploadObject(nullptr, 0);
			} else {
				UploadObject(local_buffered_part->Ptr(), local_buffered_part->size);
			}
		} else {
			if (local_buffered_part) {
				PreparedWrite final_write;
				{
					annotated_lock_guard<annotated_mutex> guard(state_lock);
					ReservePart(final_write, std::move(local_buffered_part));
				}
				D_ASSERT(final_write.parts.size() == 1);
				UploadPart(final_write.parts.front());
			}
			ThrowIfFailed();
			CompleteMultipartUpload(disposition);
		}
		FinishFinalize();
	} catch (std::exception &ex) {
		ErrorData error(ex);
		if (disposition == FailureDisposition::AMBIGUOUS) {
			error = AddFailureContext(error, "The multipart upload outcome is unknown. The object may have been "
			                                 "published. No further completion or abort request will be issued");
		}
		FailOperation(std::move(error), disposition);
	}
}

bool S3UploadSession::Abort() {
	shared_ptr<const string> upload_id;
	unique_ptr<BufferedPart> discarded_buffer;
	FailureSnapshot failure;
	bool cleanup_owner = false;
	{
		annotated_unique_lock<annotated_mutex> guard(state_lock);
		while (lifecycle_state == LifecycleState::FINALIZING || lifecycle_state == LifecycleState::ABORTING) {
			state_changed.wait(guard);
		}
		if (lifecycle_state == LifecycleState::FINALIZED) {
			return false;
		}
		if (lifecycle_state == LifecycleState::ABORTED) {
			return true;
		}

		D_ASSERT(lifecycle_state == LifecycleState::ACTIVE);
		lifecycle_state = LifecycleState::ABORTING;
		while (active_operations > 0) {
			state_changed.wait(guard);
		}
		discarded_buffer = std::move(buffered_part);

		if (primary_failure.primary_error) {
			while (cleanup_state != CleanupState::COMPLETE) {
				state_changed.wait(guard);
			}
			failure = CaptureFailure();
		} else if (multipart_upload_id && !abort_suppressed) {
			D_ASSERT(cleanup_state == CleanupState::NONE);
			cleanup_state = CleanupState::IN_PROGRESS;
			upload_id = multipart_upload_id;
			cleanup_owner = true;
		} else {
			cleanup_state = CleanupState::COMPLETE;
		}

		if (!cleanup_owner) {
			lifecycle_state = LifecycleState::ABORTED;
			state_changed.notify_all();
		}
	}
	discarded_buffer.reset();

	shared_ptr<const ErrorData> abort_error;
	if (cleanup_owner) {
		D_ASSERT(upload_id);
		abort_error = AbortMultipartUpload(*upload_id);
		{
			annotated_lock_guard<annotated_mutex> guard(state_lock);
			cleanup_state = CleanupState::COMPLETE;
			lifecycle_state = LifecycleState::ABORTED;
			state_changed.notify_all();
		}
	}
	if (failure.primary_error) {
		ThrowFailure(failure);
	}
	if (abort_error) {
		abort_error->Throw();
	}
	return true;
}

} // namespace duckdb
