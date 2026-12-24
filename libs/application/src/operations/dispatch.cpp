// SPDX-License-Identifier: BSD-2-Clause
#include <peelf/application/operations/dispatch.hpp>

#include <peelf/analysis/operations/disassembly.hpp>
#include <peelf/analysis/operations/function_resolver.hpp>
#include <peelf/analysis/operations/snapshot.hpp>

#include <algorithm>
#include <chrono>
#include <concepts>
#include <limits>
#include <utility>

namespace peelf::operations {
namespace {

[[noreturn]] void reject(ErrorCode code, std::string message) {
    throw OperationError{.code = code, .message = std::move(message)};
}

struct Checkpoint {
    const OperationLimits& limits;
    std::stop_token stop;
    std::chrono::steady_clock::time_point start{std::chrono::steady_clock::now()};

    void operator()() const {
        if (stop.stop_requested()) reject(ErrorCode::JobCancelled, "Operation cancelled");
        if (!limits.deadline && !limits.per_item_timeout) return;
        const auto now = std::chrono::steady_clock::now();
        if ((limits.deadline && now >= *limits.deadline) ||
            (limits.per_item_timeout &&
             std::chrono::duration_cast<std::chrono::milliseconds>(now - start) >= *limits.per_item_timeout))
            reject(ErrorCode::JobDeadlineExceeded, "Operation deadline exceeded");
    }
};

// Only for synchronous, non-publishing calls. The executor and exporter own
// their terminal transitions, including partial results and late cancellation.
template<class Op, class Work>
OperationResult<Op> compute(const OperationRequest<Op>& request, std::stop_token stop, Work work) {
    OperationResult<Op> result{.request_id = request.request_id};
    if (request.snapshot) result.snapshot = request.snapshot->id();
    try {
        if constexpr (!std::same_as<Op, ImageOpen>) {
            if (!request.snapshot) reject(ErrorCode::RequestInvalid, "Missing analysis snapshot");
        }
        const Checkpoint check{request.limits, stop};
        check();
        auto value = work(check);
        check();
        if constexpr (std::same_as<typename Op::Value, OpenedImage> ||
                      std::same_as<typename Op::Value, LoadedSymbols>)
            result.snapshot = value.snapshot->id();
        result.value.emplace(std::move(value));
        result.status = OutcomeStatus::Complete;
    } catch (OperationError& error) {
        if (error.code == ErrorCode::JobCancelled || error.code == ErrorCode::JobDeadlineExceeded) {
            result.status = OutcomeStatus::Cancelled;
            error.retryable = true;
        }
        error.stage = Op::id;
        result.error = std::move(error);
    } catch (...) {
        result.error = OperationError{.code = ErrorCode::Internal, .message = "Offline operation failed",
                                      .stage = std::string(Op::id)};
    }
    return result;
}

OpenedImage describe_image(Result<Snapshot> snapshot, const Checkpoint& check,
                           const ImageBinding& reader) {
    check();
    if (!snapshot && reader)
        throw OperationError{.code = ErrorCode::ProviderFailed, .message = snapshot.error().message,
                             .provider = reader->identity.id};
    if (!snapshot) reject(ErrorCode::InputUnsupportedFormat, snapshot.error().message);
    auto container = (*snapshot)->container_info();
    if (!container) reject(ErrorCode::InputUnsupportedFormat, container.error().message);
    const auto& image = (*snapshot)->image();
    return {*snapshot, std::move(*container), image.format(), image.architecture()};
}

LoadedSymbols load(const Snapshot& source, std::span<const std::filesystem::path> paths,
                   const Checkpoint& check, const SidecarReader* reader) {
    if (paths.empty()) reject(ErrorCode::RequestInvalid, "No symbol files specified");
    LoadedSymbols result;
    auto loaded = source->with_symbols(paths, check.stop, &result.files, reader);
    check();
    if (!loaded) {
        if (!result.files.empty() && result.files.back().error)
            throw std::move(*result.files.back().error);
        reject(ErrorCode::ProviderFailed, loaded.error().message);
    }
    result.snapshot = std::move(*loaded);
    for (const auto& file : result.files) result.symbols_added += file.symbols_added;
    return result;
}

template<class Row>
Page<Row> page(std::span<const Row> records, const ListQuery& query, const Checkpoint& check) {
    Page<Row> result;
    for (const auto& row : records) {
        check();
        if (!query.filter.empty() && !row.display_name().contains(query.filter) &&
            !row.raw_name.contains(query.filter) && !row.name.contains(query.filter)) continue;
        const auto index = result.total++;
        if (index >= query.offset && result.entries.size() < query.limit)
            result.entries.push_back(row);
    }
    return result;
}

} // namespace

OfflineDispatcher::OfflineDispatcher(OfflineServices services) : services_(std::move(services)) {}

const DecompileBinding* OfflineDispatcher::binding() const noexcept {
    return services_.provider ? &*services_.provider : nullptr;
}

OperationResult<ImageOpen> OfflineDispatcher::run(const OperationRequest<ImageOpen>& request,
                                                  std::stop_token stop) const {
    return compute(request, stop, [&](const Checkpoint& check) {
        auto bytes = storage::read_file(services_.reader.get(), request.input, storage::image_limit, stop);
        check();
        if (!bytes) reject(ErrorCode::InputUnreadable, storage::to_error(bytes.error()).message);
        auto reader = services_.readers.select(bytes->bytes(), stop);
        check();
        if (!reader) throw std::move(reader.error());
        return describe_image(AnalysisSnapshot::from_bytes(std::move(*bytes), request.options,
                                                           0, {}, stop, *reader), check, *reader);
    });
}

OperationResult<ImageSelectSlice> OfflineDispatcher::run(const OperationRequest<ImageSelectSlice>& request,
                                                         std::stop_token stop) const {
    return compute(request, stop, [&](const Checkpoint& check) {
        return describe_image(request.snapshot->select_slice(request.input, stop), check,
                              request.snapshot->image_reader());
    });
}

OperationResult<SymbolsLoad> OfflineDispatcher::run(const OperationRequest<SymbolsLoad>& request,
                                                    std::stop_token stop) const {
    return compute(request, stop, [&](const Checkpoint& check) {
        return load(request.snapshot, request.input, check, services_.readers.sidecar());
    });
}

OperationResult<SymbolsVerify> OfflineDispatcher::run(const OperationRequest<SymbolsVerify>& request,
                                                      std::stop_token stop) const {
    return compute(request, stop, [&](const Checkpoint& check) {
        auto file = request.snapshot->verify_symbols(request.input, services_.readers.sidecar(), stop);
        check();
        if (file.error) throw std::move(*file.error);
        return file;
    });
}

OperationResult<SymbolsDiscover> OfflineDispatcher::run(const OperationRequest<SymbolsDiscover>& request,
                                                        const std::filesystem::path& image_path,
                                                        std::stop_token stop) const {
    return compute(request, stop, [&](const Checkpoint& check) {
        const auto& options = request.options;
        if (options.search == SearchPolicy::Disabled) return LoadedSymbols{.snapshot = request.snapshot};
        const auto& image = request.snapshot->image();
        const auto* reader = services_.readers.sidecar();
        auto probe = [&](const std::filesystem::path& path) -> std::optional<std::filesystem::path> {
            check();
            if (!reader) return viewer::find_local_debug_symbols_file(image, path);
            if (!reader->find) return std::nullopt;
            try {
                return reader->find(image, path, stop);
            } catch (...) {
                throw OperationError{.code = ErrorCode::ProviderFailed,
                    .message = "Sidecar discovery failed", .provider = reader->identity.id};
            }
        };
        std::optional<std::filesystem::path> candidate;
        if (options.search == SearchPolicy::BesideImage) {
            if (image_path.empty()) reject(ErrorCode::RequestInvalid, "Discovery needs a local image path");
            candidate = probe(image_path);
        } else if (options.search == SearchPolicy::ListedDirectories) {
            if (options.directories.empty()) reject(ErrorCode::RequestInvalid, "No symbol directories supplied");
            const auto leaf = image_path.filename();
            if (leaf.empty() || leaf == "." || leaf == "..")
                reject(ErrorCode::RequestInvalid, "Discovery needs an image filename");
            for (const auto& directory : options.directories) {
                if (directory.empty()) reject(ErrorCode::RequestInvalid, "Empty symbol directory");
                // Rebase the filename so discovery never implicitly adds the image's original parent.
                candidate = probe(directory / leaf);
                if (candidate) break;
            }
        } else {
            reject(ErrorCode::RequestInvalid, "Unknown discovery policy");
        }
        check();
        if (!candidate) return LoadedSymbols{.snapshot = request.snapshot};
        return load(request.snapshot, std::span{&*candidate, 1}, check, reader);
    });
}

OperationResult<SymbolsList> OfflineDispatcher::run(const OperationRequest<SymbolsList>& request,
                                                    std::stop_token stop) const {
    return compute(request, stop, [&](const Checkpoint& check) {
        return page<viewer::SymbolRecord>(request.snapshot->symbol_index().records(), request.input, check);
    });
}

OperationResult<FunctionList> OfflineDispatcher::run(const OperationRequest<FunctionList>& request,
                                                     std::stop_token stop) const {
    return compute(request, stop, [&](const Checkpoint& check) {
        return page(request.snapshot->function_index().entries(), request.input, check);
    });
}

OperationResult<AddressConvert> OfflineDispatcher::run(const OperationRequest<AddressConvert>& request,
                                                       std::stop_token stop) const {
    return compute(request, stop, [&](const Checkpoint&) {
        auto converted = convert_address(*request.snapshot, request.input);
        if (!converted) reject(converted.error(), "Address conversion failed");
        return *converted;
    });
}

OperationResult<FunctionResolve> OfflineDispatcher::run(const OperationRequest<FunctionResolve>& request,
                                                        std::stop_token stop) const {
    return compute(request, stop, [&](const Checkpoint&) {
        auto resolved = resolve_function(request);
        if (!resolved.value) throw std::move(*resolved.error);
        return std::move(*resolved.value);
    });
}

OperationResult<FunctionDisassemble> OfflineDispatcher::run(const OperationRequest<FunctionDisassemble>& request,
                                                            std::stop_token stop) const {
    return disassemble_function(request, stop);
}

OperationResult<RangeDisassemble> OfflineDispatcher::run(const OperationRequest<RangeDisassemble>& request,
                                                         std::stop_token stop) const {
    return disassemble_range(request, stop);
}

OperationResult<FunctionDecompile> OfflineDispatcher::run(const OperationRequest<FunctionDecompile>& request,
                                                          std::stop_token stop) const {
    return decompile_function(request, stop, binding());
}

OperationResult<DecompilerList> OfflineDispatcher::run(const OperationRequest<DecompilerList>& request,
                                                       std::stop_token stop) const {
    return compute(request, stop, [&](const Checkpoint&) {
        const auto builtin = identify_decompiler({});
        std::vector<ProviderInfo> providers{{builtin->id, builtin->version, ProviderState::Usable, {}}};
        if (const auto* configured = binding(); configured && !configured->info.id.empty() &&
            configured->info.id != builtin->id) {
            auto info = configured->info;
            if (info.state == ProviderState::Usable && (!configured->implementation || info.version.empty())) {
                info.state = ProviderState::Unavailable;
                info.reason = "Provider implementation or version missing";
            }
            providers.push_back(std::move(info));
        }
        return providers;
    });
}

OperationResult<DecompilerConfigure> OfflineDispatcher::run(const OperationRequest<DecompilerConfigure>& request,
                                                            std::stop_token stop) const {
    return compute(request, stop, [&](const Checkpoint&) {
        auto identity = identify_decompiler(request.input, binding());
        if (!identity) throw std::move(identity.error());
        return std::move(*identity);
    });
}

execution::BatchResult OfflineDispatcher::run(const execution::BatchRequest& request,
                                               const execution::BatchControl& control) const {
    // Let T7 settle every ordinal even if the job was cancelled before admission.
    auto configured = run(OperationRequest<DecompilerConfigure>{
        .request_id = request.request_id, .snapshot = request.snapshot, .input = request.options});
    if (!configured.value) {
        return {.request_id = request.request_id, .snapshot = std::move(configured.snapshot),
                .status = configured.status, .error = std::move(configured.error)};
    }
    auto cost = services_.task_cost;
    if (configured.value->id != "structured" && binding() && binding()->needs_image_bytes) {
        const auto bytes = request.snapshot->raw_bytes().size();
        cost.memory_bytes += std::min<std::uint64_t>(
            bytes, std::numeric_limits<std::uint64_t>::max() - cost.memory_bytes);
    }
    // run() joins its callbacks before returning. T7 canonicalizes each unique
    // selector to its entry address and decode mode before invoking T6.
    const execution::BatchBackend backend{
        .snapshot = request.snapshot->id(),
        .provider = std::move(*configured.value),
        .resolve = [&](const FunctionSelector& selector) {
            return resolve_function({.request_id = request.request_id, .snapshot = request.snapshot,
                                     .input = selector, .limits = request.limits});
        },
        .cost = [cost](const FunctionRef&) { return cost; },
        .decompile = [this](const execution::DecompileRequest& item, const FunctionRef&,
                            std::stop_token stop) { return run(item, stop); }};
    return services_.executor.get().run(request, backend, control);
}

OperationResult<ResultExport> OfflineDispatcher::run(const OperationRequest<ResultExport>& request,
                                                     AnalysisReport report, std::stop_token stop) const {
    return export_result(request, report, stop, services_.output.get());
}

} // namespace peelf::operations
