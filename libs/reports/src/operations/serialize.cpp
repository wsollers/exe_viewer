// SPDX-License-Identifier: BSD-2-Clause
#include "writer.hpp"

#include <peelf/foundation/json.hpp>

#include <algorithm>
#include <array>
#include <concepts>
#include <format>
#include <map>
#include <type_traits>
#include <utility>

namespace peelf::operations::report {
namespace {

[[noreturn]] void invalid(std::string message) { fail(ErrorCode::RequestInvalid, std::move(message)); }

std::string address(std::uint64_t value) { return std::format("0x{:X}", value); }

// Check untrusted symbol and provider text before passing it to the JSON escaper.
// Limit temporary escaping space even for a single multi-megabyte pseudo-C line.
void text(Writer& writer, std::string_view value, bool quoted = false) {
    if (quoted) writer.append("\"");
    std::string escaped;
    while (!value.empty()) {
        std::size_t n = 0;
        while (n < value.size() && n < 4096) {
            const auto lead = static_cast<unsigned char>(value[n++]);
            if (lead < 0x80) continue;
            if (lead < 0xC2 || lead > 0xF4) invalid("Invalid UTF-8 in result");
            const auto extra = lead < 0xE0 ? 1u : lead < 0xF0 ? 2u : 3u;
            if (extra > value.size() - n) invalid("Truncated UTF-8 in result");
            const auto second = static_cast<unsigned char>(value[n]);
            if ((lead == 0xE0 && second < 0xA0) || (lead == 0xED && second >= 0xA0) ||
                (lead == 0xF0 && second < 0x90) || (lead == 0xF4 && second >= 0x90))
                invalid("Invalid Unicode scalar in result");
            for (unsigned i = 0; i < extra; ++i)
                if ((static_cast<unsigned char>(value[n++]) & 0xC0u) != 0x80u)
                    invalid("Invalid UTF-8 continuation in result");
        }
        const auto part = value.substr(0, n);
        if (quoted) {
            escaped.clear();
            append_json_escaped(escaped, part);
            writer.append(std::string_view(escaped).substr(1, escaped.size() - 2));
        } else {
            writer.append(part);
        }
        value.remove_prefix(n);
    }
    if (quoted) writer.append("\"");
}

template<class Enum, std::size_t N>
std::string_view label(Enum value, const std::array<std::string_view, N>& names) {
    const auto i = static_cast<std::size_t>(value);
    if (i >= N) invalid("Unknown result enumeration");
    return names[i];
}

template<class T> void json(Writer& writer, const T& value);

// Only schema keys and validated status names are passed as keys.
class Object {
  public:
    explicit Object(Writer& writer) : writer_(writer) {}

    void key(std::string_view name) {
        writer_.append(std::exchange(first_, false) ? "\"" : ",\"");
        writer_.append(name);
        writer_.append("\":");
    }

    template<class T> void field(std::string_view name, const T& value) {
        key(name);
        json(writer_, value);
    }
    template<class T> void field(std::string_view name, const std::optional<T>& value) {
        if (value) field(name, *value);
    }
    void location(std::string_view name, const std::optional<std::uint64_t>& value) {
        if (value) field(name, address(*value));
    }
    template<class T> void array(std::string_view name, const std::vector<T>& items) {
        key(name);
        writer_.append("[");
        bool first = true;
        for (const auto& item : items) {
            if (!std::exchange(first, false)) writer_.append(",");
            json(writer_, item);
        }
        writer_.append("]");
    }

  private:
    Writer& writer_;
    bool first_{true};
};

void fields(Object& o, const SnapshotId& s) {
    o.field("image_sha256", s.image_sha256);
    o.field("slice_index", s.slice_index);
    o.field("edit_revision", s.edit_revision);
    o.field("symbols_sha256", s.symbols_sha256);
    o.field("annotations_sha256", s.annotations_sha256);
}

void fields(Object& o, const Evidence& e) {
    o.field("tag", peelf::to_string(e.tag));
    o.field("source", e.source);
    o.field("detail", e.detail);
    o.location("virtual_address", e.virtual_address);
    o.location("file_offset", e.file_offset);
}

void fields(Object& o, const FunctionRef& f) {
    o.field("name", f.name);
    o.array("aliases", f.aliases);
    o.field("entry_va", address(f.entry_va()));
    o.field("file_offset", address(f.extent.file_offset));
    o.field("size", f.extent.size);
    o.field("source", viewer::function_extent_source_name(f.extent.source));
    o.field("truncated", f.extent.truncated);
    o.field("decode_mode", label(f.decode_mode, std::to_array<std::string_view>({"default", "thumb"})));
}

void fields(Object& o, const OperationError& e) {
    if (to_string(e.code).empty()) invalid("Unknown error code");
    o.field("code", to_string(e.code));
    o.field("message", e.message);
    o.field("stage", e.stage);
    o.field("retryable", e.retryable);
    o.field("provider", e.provider);
    o.array("candidates", e.candidates);
    o.array("evidence", e.evidence);
    o.field("current_snapshot", e.current_snapshot);
}

void fields(Object& o, const Diagnostic& d) {
    o.field("code", d.code);
    o.field("severity", label(d.severity, std::to_array<std::string_view>({"info", "warning", "error"})));
    o.field("message", d.message);
    o.array("evidence", d.evidence);
}

void fields(Object& o, const viewer::AbsoluteJumpTableOperand& table) {
    o.field("address", address(table.address));
    o.field("index_register", table.index_register);
    o.field("entry_size", table.entry_size);
}

void fields(Object& o, const viewer::Instruction& i) {
    o.field("address", address(i.address));
    o.array("bytes", i.bytes);
    o.field("mnemonic", i.mnemonic);
    o.field("operands", i.operands);
    o.field("comment", i.comment);
    o.location("branch_target", i.branch_target);
    o.field("flow", label(i.flow, std::to_array<std::string_view>(
        {"normal", "call", "conditional_branch", "branch", "return", "conditional_return"})));
    o.field("delay_slot", i.delay_slot);
    o.field("annulled_delay_slot", i.annulled_delay_slot);
    o.field("jump_table", i.jump_table);
    o.field("compare_bound", i.compare_bound);
    o.field("compare_register", i.compare_register);
}

void fields(Object& o, const viewer::DataMember& m) {
    o.field("name", m.name);
    o.field("type", m.type);
    o.field("offset", m.offset);
    o.field("size", m.size);
    o.field("bit_width", m.bit_width);
    o.field("bit_offset", m.bit_offset);
}

void fields(Object& o, const viewer::DataEnumEnumerator& v) {
    o.field("name", v.name);
    o.field("value", v.value);
}

void fields(Object& o, const viewer::DataTypeRecord& t) {
    o.field("name", t.name);
    o.field("size", t.size);
    o.field("is_union", t.is_union);
    o.field("is_enum", t.is_enum);
    o.field("is_enum_signed", t.is_enum_signed);
    o.field("is_custom_c", t.is_custom_c);
    o.field("underlying_type", t.underlying_type);
    o.array("members", t.members);
    o.array("enum_constants", t.enum_constants);
    o.array("aliases", t.aliases);
}

void fields(Object& o, const viewer::CodeRange& range) {
    o.field("address", address(range.address));
    o.field("size", range.size);
}

void fields(Object& o, const viewer::DecompiledLine& line) {
    o.location("address", line.address);
    o.field("text", line.text);
    o.array("ranges", line.ranges);
}

void fields(Object& o, const viewer::DecompiledUnit& unit) {
    o.field("status", label(unit.status, std::to_array<std::string_view>(
        {"ready", "unavailable", "unsupported", "no_function", "timeout", "cancelled", "failed"})));
    o.field("provider", unit.provider);
    // Cache hits depend on scheduling. They are execution telemetry, not result identity.
    o.field("diagnostic", unit.diagnostic);
    o.array("lines", unit.lines);
    o.array("types", unit.types);
}

void fields(Object& o, const ProviderIdentity& provider) {
    o.field("id", provider.id);
    o.field("version", provider.version);
    o.field("options_sha256", provider.options_sha256);
}

void fields(Object& o, const BatchItem& item) {
    o.field("ordinal", item.ordinal);
    o.field("status", to_string(item.status));
    o.field("same_as_ordinal", item.same_as_ordinal);
    o.field("function", item.function);
    o.field("unit", item.unit);
    o.field("error", item.error);
    o.array("diagnostics", item.diagnostics);
}

using Counts = std::map<OutcomeStatus, std::size_t>;
void fields(Object& o, const Counts& counts) {
    for (const auto& [state, count] : counts) o.field(to_string(state), count);
}

void fields(Object& o, const DecompileBatch& batch) {
    Counts counts;
    for (const auto& item : batch.items) ++counts[item.status];
    o.field("provider", batch.provider);
    o.field("unique_work_items", batch.unique_work_items);
    o.field("counts", counts);
    o.array("items", batch.items);
}

void fields(Object& o, const DecompiledFunction& f) {
    o.field("provider", f.provider);
    o.field("function", f.function);
    o.field("unit", f.unit);
}

void fields(Object& o, const DisassembledFunction& f) {
    o.field("function", f.function);
    o.array("instructions", f.instructions);
}

void fields(Object& o, const DisassembledRange& range) {
    o.field("stop", label(range.stop, std::to_array<std::string_view>(
        {"completed", "unmapped", "invalid_instruction", "limit", "cancelled"})));
    o.array("instructions", range.instructions);
}

template<class Op>
void fields(Object& o, const OperationResult<Op>& result) {
    o.field("schema", "peelf_operation_result/1");
    o.field("operation", Op::id);
    o.field("version", Op::version);
    o.field("request_id", result.request_id);
    o.field("snapshot", result.snapshot);
    o.field("status", to_string(result.status));
    o.field("error", result.error);
    o.array("diagnostics", result.diagnostics);
    if (result.value) fields(o, *result.value);
}

template<class T> void json(Writer& writer, const T& value) {
    if constexpr (std::convertible_to<const T&, std::string_view>) {
        text(writer, value, true);
    } else if constexpr (std::same_as<T, bool>) {
        writer.append(value ? "true" : "false");
    } else if constexpr (std::integral<T>) {
        writer.append(std::to_string(value));
    } else {
        writer.append("{");
        Object object(writer);
        fields(object, value);
        writer.append("}");
    }
}

void listing(Writer& w, const FunctionRef& f) {
    w.append(address(f.entry_va()));
    w.append(" ");
    text(w, f.name);
    w.append("\n");
}

void listing(Writer& w, const viewer::DecompiledUnit& unit) {
    for (const auto& line : unit.lines) {
        text(w, line.text);
        w.append("\n");
    }
}

void listing(Writer& w, const OperationError& error) {
    w.append(to_string(error.code));
    w.append(" ");
    text(w, error.message);
    w.append("\n");
}

void listing(Writer& w, const auto& result, Format format) {
    const bool show = format == Format::Text;
    if (show) {
        w.append(to_string(result.status));
        w.append("\n");
        if (result.error) listing(w, *result.error);
    }
    if (!result.value) return;
    const auto& value = *result.value;
    using Value = std::remove_cvref_t<decltype(value)>;
    if constexpr (std::same_as<Value, DecompileBatch>) {
        for (const auto& item : value.items) {
            if (show) {
                w.append(std::format("[{}] {}\n", item.ordinal, to_string(item.status)));
                if (item.function) listing(w, *item.function);
                if (item.error) listing(w, *item.error);
            }
            if (item.unit) listing(w, *item.unit);
        }
    } else if constexpr (std::same_as<Value, DecompiledFunction>) {
        if (show) listing(w, value.function);
        listing(w, value.unit);
    } else {
        if constexpr (std::same_as<Value, DisassembledFunction>) listing(w, value.function);
        for (const auto& i : value.instructions) {
            w.append(address(i.address));
            w.append("  ");
            text(w, i.mnemonic);
            if (!i.operands.empty()) {
                w.append(" ");
                text(w, i.operands);
            }
            if (!i.comment.empty()) {
                w.append("  ; ");
                text(w, i.comment);
            }
            w.append("\n");
        }
    }
}

void validate_batch(const DecompileBatch& batch, OutcomeStatus status, const Writer& writer) {
    if (!batch.has_ordered_outcomes(batch.items.size())) invalid("Unordered batch or invalid duplicate ordinal");
    for (const auto& item : batch.items) {
        writer.check();
        const bool usable = item.status == OutcomeStatus::Complete || item.status == OutcomeStatus::Partial;
        if (to_string(item.status).empty() ||
            (status == OutcomeStatus::Complete && item.status != OutcomeStatus::Complete) ||
            (item.status == OutcomeStatus::Complete && item.error) ||
            (usable && (!item.function || !item.unit || item.unit->status != viewer::DecompileStatus::Ready)) ||
            (!usable && item.unit && (!item.unit->lines.empty() || !item.unit->types.empty())) ||
            (item.status == OutcomeStatus::Failed && !item.error))
            invalid("Inconsistent decompilation item");
    }
}

} // namespace

Format validate(AnalysisReport source, std::string_view format, const Writer& writer) {
    writer.check();
    return std::visit([&](auto ref) {
        const auto& result = ref.get();
        if (!result.valid_outcome()) invalid("Invalid result envelope");
        using Value = typename std::remove_cvref_t<decltype(result.value)>::value_type;
        if constexpr (std::same_as<Value, DecompileBatch>) {
            if (result.value) validate_batch(*result.value, result.status, writer);
        } else if constexpr (std::same_as<Value, DecompiledFunction>) {
            if (result.value && result.value->unit.status != viewer::DecompileStatus::Ready)
                invalid("Invalid decompilation result");
        }
        if (format == "json") return Format::Json;
        if (format == "text") return Format::Text;
        if constexpr (std::same_as<Value, DecompileBatch> || std::same_as<Value, DecompiledFunction>) {
            if (format == "c" && result.status == OutcomeStatus::Complete) return Format::C;
        }
        invalid("Unsupported format for this result or status");
    }, source);
}

void encode(Writer& writer, AnalysisReport source, Format format) {
    std::visit([&](auto ref) {
        if (format == Format::Json) {
            json(writer, ref.get());
            writer.append("\n");
        } else {
            listing(writer, ref.get(), format);
        }
    }, source);
}

} // namespace peelf::operations::report
