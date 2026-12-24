// SPDX-License-Identifier: BSD-2-Clause
#include <peelf/analysis/operations/decompile.hpp>
#include <peelf/analysis/operations/disassembly.hpp>
#include <peelf/analysis/operations/snapshot.hpp>
#include <peelf/analysis/decompile/structured_decompiler.hpp>
#include <peelf/foundation/sha256.hpp>

#include "../graphs/decoded_cfg.hpp"
#include "selection_address.hpp"
#include "symbol_display.hpp"

#include <algorithm>
#include <chrono>
#include <exception>
#include <format>
#include <limits>
#include <set>
#include <utility>

namespace viewer {
namespace {

[[nodiscard]] std::optional<DecompilerFunctionOverride> build_debug_decompiler_override(
    std::uint64_t fn_va,
    std::span<const DebugFunctionVariableSet> debug_fn_vars) {
    const DebugFunctionVariableSet* matched = nullptr;
    for (const DebugFunctionVariableSet& fv : debug_fn_vars) {
        if (fv.virtual_address == fn_va) {
            matched = &fv;
            break;
        }
    }
    if (matched == nullptr) return std::nullopt;

    DecompilerOverrideStore store{};
    if (!matched->return_or_signature_type.empty() &&
        matched->return_or_signature_type.find('(') == std::string::npos) {
        if (const auto norm_ret = normalize_decompiler_c_type(matched->return_or_signature_type);
            norm_ret.has_value() && !norm_ret->empty()) {
            (void)store.set_function_prototype(fn_va, *norm_ret, {});
        }
    }

    // Build parameter list signature override if all parameter names/types validate cleanly
    if (!matched->parameters.empty()) {
        std::string sig_params = "(";
        bool all_valid = true;
        for (std::size_t i = 0u; i < matched->parameters.size(); ++i) {
            const DebugVariableRecord& p = matched->parameters[i];
            const auto norm_t = normalize_decompiler_c_type(p.type_name);
            if (!norm_t.has_value() || norm_t->empty() ||
                !is_valid_decompiler_c_identifier(p.name)) {
                all_valid = false;
                break;
            }
            if (i > 0u) sig_params += ", ";
            sig_params += *norm_t + " " + p.name;
        }
        sig_params += ")";
        if (all_valid) {
            const std::string ret_str =
                store.find(fn_va) != nullptr ? store.find(fn_va)->return_type : std::string{};
            (void)store.set_function_prototype(fn_va, ret_str, sig_params);
        }
    }

    // Map frame-offset locals onto StructuredPseudoC's stack_var_<HEX> / stack_slot_<HEX> names
    for (const DebugVariableRecord& lv : matched->locals) {
        if (!is_valid_decompiler_c_identifier(lv.name)) continue;
        const auto norm_t = normalize_decompiler_c_type(lv.type_name);
        if (!norm_t.has_value() || norm_t->empty()) continue;

        std::string orig_slot{};
        if (lv.frame_offset.has_value()) {
            const std::int64_t off = *lv.frame_offset;
            if (lv.location.starts_with("[fbreg-") && off < -16) {
                // On x86-64 System V, CFA = rbp + 16, so [rbp - K] == [fbreg - (K + 16)]
                const auto rbp_mag = static_cast<std::uint64_t>(-(off + 16));
                if (rbp_mag > 0u && rbp_mag <= 0x10000ULL) {
                    orig_slot = std::format("stack_var_{:X}", rbp_mag);
                }
            } else if (off < 0 && (lv.location.starts_with("[rbp-") ||
                                   lv.location.starts_with("[ebp-") ||
                                   lv.location.starts_with("[fp-"))) {
                const auto mag = 0ULL - static_cast<std::uint64_t>(off);
                if (mag > 0u && mag <= 0x10000ULL) {
                    orig_slot = std::format("stack_var_{:X}", mag);
                }
            } else if (off >= 0 && (lv.location.starts_with("[rsp") ||
                                    lv.location.starts_with("[esp") ||
                                    lv.location.starts_with("[sp"))) {
                const auto mag = static_cast<std::uint64_t>(off);
                if (mag <= 0x10000ULL) {
                    orig_slot = std::format("stack_slot_{:X}", mag);
                }
            }
        }
        if (orig_slot.empty()) {
            // Still declare the typed local in the function header for LLM context!
            (void)store.set_variable_override(fn_va, lv.name, {}, *norm_t);
        } else {
            (void)store.set_variable_override(fn_va, orig_slot, lv.name, *norm_t);
        }
    }

    if (const DecompilerFunctionOverride* ov = store.find(fn_va)) {
        return *ov;
    }
    return std::nullopt;
}

} // namespace

} // namespace viewer

namespace peelf::operations {
namespace {
using Request = OperationRequest<FunctionDecompile>;
using Clock = std::chrono::steady_clock;
using Size = std::uint64_t;

std::string options_digest(const DecompileOptions& options) {
    Sha256Hasher hash;
    hash.update(options.force_reanalyze ? "decompile.v1/fresh" : "decompile.v1/default");
    for (const auto& [key, value] : options.settings) {
        hash.update(std::format("{}:", key.size()));
        hash.update(key);
        hash.update(std::format("{}:", value.size()));
        hash.update(value);
    }
    return hash.finalize_hex();
}

void fail(DecompileItemResult& result, ErrorCode code, std::string message) {
    const bool cancelled = code == ErrorCode::JobCancelled || code == ErrorCode::JobDeadlineExceeded;
    auto& item = result.item;
    item.status = cancelled ? OutcomeStatus::Cancelled : OutcomeStatus::Failed;
    item.error = OperationError{.code = code, .message = std::move(message),
        .stage = std::string(FunctionDecompile::id), .retryable = cancelled || code == ErrorCode::ProviderTimeout,
        .provider = result.provider.id};
}

struct Budget {
    const OperationLimits& limits;
    std::stop_token stop;
    Clock::time_point start{Clock::now()};

    bool interrupted(DecompileItemResult& result) const {
        const auto now = Clock::now();
        if (stop.stop_requested()) {
            fail(result, ErrorCode::JobCancelled, "Decompilation cancelled");
        } else if ((limits.deadline && now >= *limits.deadline) ||
                   (limits.per_item_timeout &&
                    std::chrono::duration_cast<std::chrono::milliseconds>(now - start) >= *limits.per_item_timeout)) {
            fail(result, ErrorCode::JobDeadlineExceeded, "Decompilation deadline exceeded");
        } else {
            return false;
        }
        result.item.unit.reset();
        return true;
    }
};

ErrorCode provider_error(viewer::DecompileStatus status) {
    using enum viewer::DecompileStatus;
    switch (status) {
        case Unavailable: return ErrorCode::ProviderUnavailable;
        case Unsupported: return ErrorCode::ProviderUnsupported;
        case NoFunction: return ErrorCode::ProviderNoFunction;
        case Timeout: return ErrorCode::ProviderTimeout;
        case Cancelled: return ErrorCode::JobCancelled;
        case Failed: return ErrorCode::ProviderFailed;
        case Ready: break;
    }
    return ErrorCode::Internal;
}

// Bound provider payload independently of the host's object representation.
// Lines and types are atomic. Never split UTF-8 or discard a line's address ranges.
bool charge(Size& remaining, Size amount) {
    if (amount > remaining) return false;
    remaining -= amount;
    return true;
}

bool charge_type(Size& remaining, const viewer::DataTypeRecord& type) {
    if (!charge(remaining, sizeof(type.size) + 4u) || !charge(remaining, type.name.size()) ||
        !charge(remaining, type.underlying_type.size())) return false;
    for (const auto& member : type.members) {
        if (!charge(remaining, 18) || !charge(remaining, member.name.size()) ||
            !charge(remaining, member.type.size())) return false;
    }
    for (const auto& entry : type.enum_constants) {
        if (!charge(remaining, sizeof(entry.value)) || !charge(remaining, entry.name.size())) return false;
    }
    for (const auto& alias : type.aliases) if (!charge(remaining, alias.size())) return false;
    return true;
}

void trim_output(BatchItem& item, const OperationLimits& limits) {
    if (!limits.result_bytes && !limits.pseudo_c_bytes_per_item) return;
    auto& unit = *item.unit;
    constexpr Size unlimited = std::numeric_limits<Size>::max();
    Size text = limits.pseudo_c_bytes_per_item.value_or(unlimited);
    Size payload = limits.result_bytes.value_or(unlimited);
    auto line_end = unit.lines.begin();
    for (; line_end != unit.lines.end(); ++line_end) {
        const auto& line = *line_end;
        // A rejected line must leave the entire remaining payload available for types.
        Size remaining = payload;
        if (!charge(text, line.text.size()) || !charge(text, 1) ||
            !charge(remaining, line.text.size()) || !charge(remaining, 1) ||
            (line.address && !charge(remaining, sizeof(Size)))) break;
        constexpr Size range_size = 2 * sizeof(Size);
        if (line.ranges.size() > remaining / range_size) break;
        payload = remaining - line.ranges.size() * range_size;
    }
    auto type_end = unit.types.begin();
    for (; type_end != unit.types.end(); ++type_end) {
        if (!charge_type(payload, *type_end)) break;
    }
    if (line_end == unit.lines.end() && type_end == unit.types.end()) return;
    unit.lines.erase(line_end, unit.lines.end());
    unit.types.erase(type_end, unit.types.end());
    item.status = OutcomeStatus::Partial;
    item.diagnostics.push_back({.code = "limit.exceeded", .severity = Severity::Warning,
                                .message = "Decompiled output limited to complete lines and types"});
}

viewer::GraphByteReader image_reader(const AnalysisSnapshot& snapshot) {
    return [&snapshot](Size va, std::size_t count) {
        std::vector<std::uint8_t> bytes;
        const auto& image = snapshot.image();
        const auto raw = snapshot.raw_bytes();
        const auto offset = image.virtual_address_to_file_offset(va);
        if (!offset || !detail::in_slice(image, raw.size(), *offset) || count == 0 ||
            count > raw.size() - *offset || count - 1 > std::numeric_limits<Size>::max() - va)
            return bytes;
        const auto last = *offset + count - 1;
        if (!detail::in_slice(image, raw.size(), last) ||
            image.virtual_address_to_file_offset(va + (count - 1)) != last) return bytes;
        const auto block = raw.subspan(static_cast<std::size_t>(*offset), count);
        bytes.assign(block.begin(), block.end());
        return bytes;
    };
}

void prepare_graph(viewer::DecompileRequest& input, const Request& request,
                   const std::vector<viewer::Instruction>& instructions, const FunctionRef& function) {
    const auto& snapshot = *request.snapshot;
    const auto& image = snapshot.image();
    const auto raw = snapshot.raw_bytes();
    const auto& extent = function.extent;
    const auto& last = instructions.back();
    const auto length = last.address - extent.virtual_address + last.bytes.size();
    // T5 validates that these instructions form a contiguous file-backed prefix.
    const auto bytes = raw.subspan(static_cast<std::size_t>(extent.file_offset), static_cast<std::size_t>(length));
    input.address = extent.virtual_address;
    input.architecture = image.architecture();
    input.endianness = image.endianness();
    input.thumb = function.decode_mode == DecodeMode::Thumb;
    // A preview bounded by the next symbol or a decode limit is not an
    // authoritative function range for an external backend.
    if (!extent.truncated && extent.size == length &&
        (extent.source == viewer::FunctionExtentSource::Symbol ||
         extent.source == viewer::FunctionExtentSource::RuntimeMetadata)) {
        input.function_size = length;
    }
    input.binary_sha256 = snapshot.id().image_sha256;
    input.patch_revision = snapshot.id().edit_revision;
    input.force_reanalyze = request.options.force_reanalyze;
    input.fallback_graph = viewer::detail::decoded_cfg(
        {.id = "function_cfg", .label = function.name, .architecture = input.architecture,
         .endianness = input.endianness, .nodes = {}, .edges = {}},
        bytes, input.address, extent.file_offset,
        input.thumb, false, image_reader(snapshot), instructions);
}

void prepare_symbols(viewer::DecompileRequest& input, const AnalysisSnapshot& snapshot,
                     const std::vector<viewer::Instruction>& instructions, const FunctionRef& function) {
    const auto& image = snapshot.image();
    const auto& index = snapshot.symbol_index();
    const auto raw = snapshot.raw_bytes();
    const auto& extent = function.extent;
    input.symbols.assign(index.records().begin(), index.records().end());
    std::set<Size> targets;
    for (const auto& ins : instructions) {
        if (!ins.branch_target || !targets.insert(*ins.branch_target).second) continue;
        if (const auto* target = viewer::resolve_call_target_for_address(image, raw, index, *ins.branch_target)) {
            auto alias = viewer::detail::enrich_sym_display(*target);
            alias.virtual_address = *ins.branch_target;
            alias.function = true;
            input.symbols.push_back(std::move(alias));
        }
    }
    const auto& labels = snapshot.annotations().names;
    if (!labels.empty()) {
        for (auto& symbol : input.symbols) {
            if (!symbol.virtual_address) continue;
            auto name = labels.find(*symbol.virtual_address);
            if (name == labels.end() && input.architecture == Architecture::ARM)
                name = labels.find(*symbol.virtual_address | 1u);
            if (name != labels.end() && !name->second.empty()) {
                symbol.name = name->second;
                symbol.demangled_name = name->second;
            }
        }
    }
    // The resolver has already selected the canonical root, including any user label.
    std::erase_if(input.symbols, [&](const auto& symbol) {
        return symbol.virtual_address == input.address ||
            (input.thumb && symbol.virtual_address == (input.address | 1u));
    });
    input.symbols.push_back({.name = function.name, .raw_name = function.name,
        .virtual_address = input.address, .file_offset = extent.file_offset,
        .size = extent.size, .function = true, .thumb = input.thumb});
}

void prepare_types(viewer::DecompileRequest& input, const AnalysisSnapshot& snapshot) {
    const auto& user_types = snapshot.annotations().types;
    input.types = user_types;
    std::set<std::string_view> names;
    for (const auto& type : user_types) names.insert(type.name);
    for (const auto& type : snapshot.debug_types()) {
        if (!names.contains(type.name)) input.types.push_back(type);
    }
    const auto& overrides = snapshot.annotations().overrides;
    if (const auto it = overrides.find(input.address); it != overrides.end()) {
        input.function_override = it->second;
    } else {
        input.function_override = viewer::build_debug_decompiler_override(input.address, snapshot.function_variables());
    }
}

void execute(DecompileItemResult& result, const Request& request, const Budget& budget,
             const DecompileBinding* binding) {
    auto& item = result.item;
    auto& provider = result.provider;
    provider.id = request.options.provider.empty() ? "structured" : request.options.provider;
    if (!request.snapshot) return fail(result, ErrorCode::RequestInvalid, "Missing analysis snapshot");
    if (budget.interrupted(result)) return;
    if (!request.limits.instructions || !request.limits.function_bytes || !request.limits.unique_functions)
        return fail(result, ErrorCode::LimitExceeded, "No function or instruction budget");

    auto identity = identify_decompiler(request.options, binding);
    if (!identity) return fail(result, identity.error().code, std::move(identity.error().message));
    provider = std::move(*identity);
    viewer::StructuredPseudoCDecompiler structured;
    const bool builtin = provider.id == "structured";
    const viewer::IDecompiler* implementation = builtin ? &structured : binding->implementation;
    const bool needs_image = !builtin && binding->needs_image_bytes;

    auto limits = request.limits;
    // The decoder consumes scratch space. The result budget is charged on provider output.
    limits.result_bytes.reset();
    limits.function_bytes = std::min<Size>(limits.function_bytes, 65536u);
    auto decoded = disassemble_function({.request_id = request.request_id, .snapshot = request.snapshot,
                                        .input = request.input, .limits = limits}, budget.stop);
    item.diagnostics = std::move(decoded.diagnostics);
    if (budget.interrupted(result)) return;
    if (!decoded.value || decoded.status == OutcomeStatus::Cancelled) {
        item.status = decoded.status;
        item.error = std::move(decoded.error);
        return;
    }
    item.function = std::move(decoded.value->function);
    if (decoded.value->instructions.empty()) {
        const auto limited = !item.diagnostics.empty() && item.diagnostics.front().code == "limit.exceeded";
        return fail(result, limited ? ErrorCode::LimitExceeded : ErrorCode::ProviderNoFunction,
                    "No complete instruction in the selected function window");
    }
    viewer::DecompileRequest input;
    const auto& snapshot = *request.snapshot;
    const auto& instructions = decoded.value->instructions;
    prepare_graph(input, request, instructions, *item.function);
    if (budget.interrupted(result)) return;
    prepare_symbols(input, snapshot, instructions, *item.function);
    if (budget.interrupted(result)) return;
    prepare_types(input, snapshot);
    if (budget.interrupted(result)) return;
    if (needs_image) {
        input.layout = viewer::describe_image_layout(snapshot.image(), snapshot.symbol_index());
        for (auto& symbol : input.symbols) {
            if (!symbol.demangled_name.empty()) symbol.name = symbol.demangled_name;
        }
        const auto raw = snapshot.raw_bytes();
        input.image_bytes.assign(raw.begin(), raw.end());
        if (budget.interrupted(result)) return;
    }
    try {
        item.unit = implementation->decompile(input, budget.stop);
    } catch (const std::exception& ex) {
        if (!budget.interrupted(result)) fail(result, ErrorCode::ProviderFailed, ex.what());
        return;
    } catch (...) {
        if (!budget.interrupted(result)) fail(result, ErrorCode::ProviderFailed, "Decompiler threw an exception");
        return;
    }
    if (budget.interrupted(result)) return;
    if (item.unit->status != viewer::DecompileStatus::Ready) {
        fail(result, provider_error(item.unit->status),
             item.unit->diagnostic.empty() ? "No decompiled output" : item.unit->diagnostic);
        item.unit->lines.clear();
        item.unit->types.clear();
        return;
    }
    item.status = decoded.status;
    trim_output(item, request.limits);
    (void)budget.interrupted(result);
}
} // namespace

std::expected<ProviderIdentity, OperationError>
identify_decompiler(const DecompileOptions& options, const DecompileBinding* binding) {
    ProviderIdentity provider{.id = options.provider.empty() ? "structured" : options.provider};
    const auto reject = [&](ErrorCode code, std::string message) {
        return std::unexpected(OperationError{.code = code, .message = std::move(message),
            .stage = std::string(DecompilerConfigure::id), .provider = provider.id});
    };
    if (provider.id == "structured") {
        provider.version = "1";
        if (!options.settings.empty())
            return reject(ErrorCode::RequestInvalid, "Structured provider has no configurable settings");
    } else {
        if (!binding || binding->info.id != provider.id)
            return reject(ErrorCode::ProviderUnavailable, "Requested provider is not configured");
        provider.version = binding->info.version;
        if (binding->info.state == ProviderState::Unsupported)
            return reject(ErrorCode::ProviderUnsupported, binding->info.reason);
        if (binding->info.state != ProviderState::Usable || !binding->implementation)
            return reject(ErrorCode::ProviderUnavailable, binding->info.reason);
        if (provider.version.empty() || options.settings != binding->settings)
            return reject(ErrorCode::RequestInvalid, "Missing provider version or unmatched settings");
    }
    provider.options_sha256 = options_digest(options);
    return provider;
}

DecompileItemResult decompile_item(const Request& request, std::uint32_t ordinal,
                                   std::stop_token stop, const DecompileBinding* binding) {
    DecompileItemResult result;
    result.item.ordinal = ordinal;
    try {
        execute(result, request, Budget{request.limits, stop}, binding);
    } catch (const std::exception& ex) {
        result.item.unit.reset();
        fail(result, ErrorCode::Internal, ex.what());
    } catch (...) {
        result.item.unit.reset();
        fail(result, ErrorCode::Internal, "Unable to prepare decompilation");
    }
    return result;
}

OperationResult<FunctionDecompile> decompile_function(const Request& request, std::stop_token stop,
                                                      const DecompileBinding* binding) {
    OperationResult<FunctionDecompile> result;
    result.request_id = request.request_id;
    if (request.snapshot) result.snapshot = request.snapshot->id();
    auto [provider, item] = decompile_item(request, 0, stop, binding);
    result.status = item.status;
    result.error = std::move(item.error);
    result.diagnostics = std::move(item.diagnostics);
    if (item.status == OutcomeStatus::Complete || item.status == OutcomeStatus::Partial)
        result.value.emplace(std::move(*item.function), std::move(*item.unit), std::move(provider));
    return result;
}

} // namespace peelf::operations
