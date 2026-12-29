// SPDX-License-Identifier: BSD-2-Clause
#include "symbol_detail.hpp"
#include "code_provenance.hpp"
#include "export.hpp"

#include <algorithm>
#include <charconv>
#include <format>
#include <set>

namespace peelf::index {
std::uint64_t address_value(std::string_view text) {
    std::uint64_t value{};
    const auto end = text.data() + text.size();
    const auto parsed = std::from_chars(text.data(), end, value, 16);
    if (text.size() != 16 || parsed.ec != std::errc{} || parsed.ptr != end)
        throw std::invalid_argument("Expected a fixed-width hex RVA");
    return value;
}

namespace {
struct Locator {
    std::uint32_t stream{}, record{};
};

Locator locator(std::string_view text) {
    Locator result;
    const auto number = [&](std::string_view prefix, std::uint32_t& value) {
        if (!text.starts_with(prefix))
            return false;
        text.remove_prefix(prefix.size());
        const auto parsed = std::from_chars(text.data(), text.data() + text.size(), value);
        text.remove_prefix(static_cast<std::size_t>(parsed.ptr - text.data()));
        return parsed.ec == std::errc{};
    };
    std::uint32_t range{};
    if (!number("pdb:", result.stream) || !number(":", result.record) ||
        (!text.empty() && !number(":range:", range)) || !text.empty())
        throw std::invalid_argument("Invalid PDB evidence locator");
    return result;
}

template <class T> std::string number(std::optional<T> n) {
    return n ? std::to_string(*n) : "null";
}

void separate(std::string& json) {
    if (json.back() != '[')
        json += ',';
}

void append_range(std::string& json, VariableRange r) {
    separate(json);
    json += R"({"start":")" + hex(r.start) + R"(","end":")" + hex(r.end) + "\"}";
}

bool contains(VariableRange range, std::uint64_t pc) { return range.start <= pc && pc < range.end; }

std::string unknown(std::string_view needed) {
    return R"({"status":"unknown","needed":)" + quote(needed) + "}";
}

std::optional<std::uint16_t> x64_base(std::uint32_t encoded) {
    switch (encoded & 3u) {
    case 1:
        return 335; // CV_AMD64_RSP
    case 2:
        return 334; // CV_AMD64_RBP
    case 3:
        return 341; // CV_AMD64_R13
    default:
        return {};
    }
}

struct FrameLayout {
    const ProcedureFrame* frame{};
    const FrameCookie* cookie{};
};

FrameLayout append_protection(std::string& json, sqlite3* db, const MatchedPdb& inputs,
                              const VariableRecords* records, std::string_view missing = {}) {
    json += R"(,"protection":{"image":)";
    Statement image(db, R"sql(SELECT p.cfg_declared,p.cet_compat,p.evidence_id,e.locator
        FROM image_protection p JOIN evidence e ON e.id=p.evidence_id AND e.image_id=p.image_id
        WHERE p.image_id=?1)sql");
    image.bind(1, inputs.scope);
    if (image.next())
        json += std::format(
            R"({{"cfg_declared":{},"cet_compat":{},"evidence_id":{},"locator":{}}})",
            quote(image.text(0)), quote(image.text(1)), quote(image.text(2)), quote(image.text(3)));
    else
        json += unknown("Indexed PE image declarations");
    json += R"(,"site_checks":)" + unknown("Check records linked to specific instruction RVAs") +
            R"(,"runtime_enforcement":)" + unknown("Independent runtime observations");

    if (inputs.image->architecture() != Architecture::X86_64 || !inputs.image->is_64bit())
        missing = "Matched Windows x64 procedure";
    if (!records || !missing.empty()) {
        json += R"(,"frame":)" + unknown(missing) + R"(,"cookie":)" + unknown(missing) + "}";
        return {};
    }

    FrameLayout layout;
    const auto malformed = [&](std::string_view code) {
        return std::ranges::any_of(records->losses, [&](const auto& l) { return l.code == code; });
    };
    if (records->procedure_frames.size() == 1 && !malformed("malformed-frame"))
        layout.frame = &records->procedure_frames.front();
    if (records->frame_cookies.size() == 1 && !malformed("malformed-cookie"))
        layout.cookie = &records->frame_cookies.front();
    json += R"(,"frame":{"scope":"physical_procedure","source":"S_FRAMEPROC",)";
    json += layout.frame ? R"("status":"recorded")"
                         : R"("status":"unknown","needed":"One complete procedure S_FRAMEPROC")";
    json += R"(,"records":[)";
    for (const auto& f : records->procedure_frames) {
        separate(json);
        json += std::format(
            R"({{"record":{},"frame_bytes":{},"saved_register_bytes":{},"flags":{},)"
            R"("local_base_register_id":{},"parameter_base_register_id":{},"has_alloca":{},)"
            R"("security_checks":{},"gs_no_stack_ordering":{},"strict_gs_check":{},)"
            R"("safe_buffers":{},"guard_cf":{},"guard_cfw":{}}})",
            f.offset, f.bytes, f.saved_register_bytes, f.flags, number(x64_base(f.flags >> 14)),
            number(x64_base(f.flags >> 16)), (f.flags & 1u) != 0, (f.flags & 0x100u) != 0,
            (f.flags & 0x400u) != 0, (f.flags & 0x1000u) != 0, (f.flags & 0x2000u) != 0,
            (f.flags & 0x200000u) != 0, (f.flags & 0x400000u) != 0);
    }
    json += R"(]},"cookie":{"scope":"physical_procedure","source":"S_FRAMECOOKIE",)";
    json += layout.cookie ? R"("status":"recorded")"
                          : R"("status":"unknown","needed":"One complete procedure S_FRAMECOOKIE")";
    json += R"(,"records":[)";
    for (const auto& c : records->frame_cookies) {
        separate(json);
        json += std::format(R"({{"record":{},"register_id":{},"offset":{},"kind":{},"flags":{}}})",
                            c.offset, c.register_id, c.displacement, c.kind, c.flags);
    }
    json += "]}}";
    return layout;
}

std::string frame_association(FrameLayout layout, const VariableRecord& v,
                              const VariableLocation& loc, bool live, bool conflict, bool at_pc) {
    if (conflict || v.optimized_out)
        return unknown("Unambiguous variable storage");
    if (!loc.displacement)
        return unknown("A stack location, not register contents");
    if (!live && (v.flags || at_pc))
        return unknown("A recorded location range covering the selection, excluding gaps");
    if (!layout.frame)
        return unknown("A unique Windows x64 procedure frame");
    const auto& frame = *layout.frame;
    const auto local = x64_base(frame.flags >> 14);
    const auto parameter = x64_base(frame.flags >> 16);
    auto reg = loc.register_id;
    if (loc.kind == "frame_relative" || loc.kind == "frame_relative_full_scope")
        reg = v.kind == "parameter" ? parameter : local;
    if (!reg || (reg != local && reg != parameter))
        return unknown("Location using a recorded local or parameter frame base");

    // Only classify the starting offset, not the variable's size, contents or coverage.
    const bool fixed_rsp = *reg == 335 && !(frame.flags & 1u);
    const bool inside =
        *loc.displacement >= 0 && static_cast<std::uint32_t>(*loc.displacement) < frame.bytes;
    const auto* cookie = layout.cookie;
    return std::format(R"({{"status":"{}","frame_record":{},"base_register_id":{},)"
                       R"("offset_in_fixed_frame":{},"same_base_cookie_record":{}}})",
                       live ? "recorded" : "layout_only", frame.offset, *reg,
                       !fixed_rsp ? "null"
                       : inside   ? "true"
                                  : "false",
                       cookie && cookie->register_id == reg ? std::to_string(cookie->offset)
                                                            : "null");
}

void append_variable(std::string& json, const VariableRecord& v, std::optional<std::uint64_t> pc,
                     bool conflict, FrameLayout layout, const Ownership& declaration,
                     const Ownership& procedure) {
    separate(json);
    json +=
        std::format(R"({{"record":{},"record_kind":{},"scope":{},"name":{},"role":{},)"
                    R"("flags":{},"type_id":"tpi:{}","type_name":{},"pointer":{},)"
                    R"("optimized_out":{},"locations":[)",
                    v.offset, v.record_kind, v.scope, quote(v.name), quote(v.kind), number(v.flags),
                    v.type_id, v.type_name.empty() ? "null" : quote(v.type_name),
                    !v.pointer   ? "null"
                    : *v.pointer ? "true"
                                 : "false",
                    !v.flags          ? "null"
                    : v.optimized_out ? "true"
                                      : "false");
    bool gap = false, recorded = false;
    for (const auto& loc : v.locations) {
        separate(json);
        json += std::format(R"({{"record":{},"record_kind":{},"kind":{},"register_id":{},)"
                            R"("offset":{},"attributes":{},"subfield_offset":{},"ranges":)",
                            loc.offset, loc.record_kind, quote(loc.kind), number(loc.register_id),
                            number(loc.displacement), loc.attributes, number(loc.subfield_offset));
        bool live = false;
        if (loc.range) {
            json += '[';
            auto begin = loc.range->start;
            const auto emit = [&](std::uint64_t end) {
                if (begin < end) {
                    append_range(json, {begin, end});
                    live |= !pc || contains({begin, end}, *pc);
                }
            };
            for (const auto hole : loc.gaps) {
                emit(hole.start);
                gap |= pc && contains(hole, *pc);
                begin = hole.end;
            }
            emit(loc.range->end);
            json += ']';
        } else {
            json += "null";
        }
        json += R"(,"gaps":[)";
        for (const auto hole : loc.gaps)
            append_range(json, hole);
        recorded |= live;
        json += R"(],"frame_association":)" +
                frame_association(layout, v, loc, live, conflict, pc.has_value()) + "}";
    }
    const auto status = conflict          ? "conflicting"
                        : v.optimized_out ? "optimized_out"
                        : !v.flags        ? "legacy"
                        : recorded        ? "recorded"
                        : gap             ? "gap"
                                          : "unavailable";
    json += R"(],"code_provenance":)" + declaration.json() + R"(,"procedure_code_provenance":)" +
            procedure.json() + R"(,"location_status":)" + quote(status) +
            R"(,"protection_coverage":)" +
            unknown("Compiler evidence linking a check to this variable and storage range") + "}";
}

constexpr auto provenance =
    R"(,"origin_evidence":"debug_declarations_only","provenance":{)"
    R"("assignment":{"status":"unknown","needed":"Defining assignment or caller value linked to this declaration"},)"
    R"("uses":{"status":"unknown","needed":"Explicit use records linked to this declaration, not storage lifetimes"},)"
    R"("argument_mapping":{"status":"unknown","needed":"Call-site argument mapping at each hop; structural calls do not establish value flow"},)"
    R"("pointee":{"status":"unknown","needed":"Separate allocation, alias and object-use evidence; locations describe the variable only"}})";

} // namespace

Result<VariableRecords> procedure_variables(const MatchedPdb& inputs, std::string_view evidence,
                                            VariableRange range, std::string_view local) {
    const auto proc = locator(evidence);
    return read_pdb_variables(inputs.debug.bytes(), *inputs.image, proc.stream, proc.record, range,
                              local);
}

std::string_view append_symbol_detail(std::string& json, sqlite3* db, CodeProvenance& owners,
                                      const MatchedPdb& inputs, std::string_view instance,
                                      std::string_view local, std::string_view rva) {
    // Follow the indexed instance's actual parent links, never a nearest symbol or shared address.
    Statement owner(db, R"sql(
        WITH RECURSIVE owners(id) AS (
          SELECT ?1 UNION SELECT i.parent_id FROM owners o JOIN instance i ON i.id=o.id
          WHERE i.parent_id IS NOT NULL)
        SELECT i.id,i.start,i.end,e.locator,e.digest FROM owners o
        JOIN instance i ON i.id=o.id JOIN evidence e ON e.id=i.evidence_id
        WHERE e.image_id=?2 AND e.format='pdb' AND i.kind='standalone')sql");
    owner.bind(1, instance);
    owner.bind(2, inputs.scope);
    json += provenance;
    if (local.empty())
        json += R"(,"local":null)";
    else
        json += R"(,"local":)" + quote(local);
    if (!rva.empty())
        json += R"(,"rva":)" + quote(rva);
    const auto unavailable = [&](std::string_view reason) -> std::string_view {
        append_protection(json, db, inputs, nullptr, reason);
        json += R"(,"scopes":[],"variables":[],"detail_gaps":[{"code":"unavailable","needed":)" +
                quote(reason) + "}]";
        return "unknown";
    };
    if (!owner.next() || owner.text(4) != inputs.digest || owner.text(2).empty())
        return unavailable("Matched module procedure with a recorded extent");
    const auto proc = locator(owner.text(3));
    const auto procedure = owners.scope(owner.text(0));
    const auto start = address_value(owner.text(1)), end = address_value(owner.text(2));
    json += R"(,"procedure":)" + quote(owner.text(3));
    if (owner.next())
        return unavailable("Unambiguous module procedure parent");
    Statement selected(db, R"sql(SELECT e.locator,e.digest FROM instance i JOIN evidence e
        ON e.id=i.evidence_id WHERE i.id=?1 AND e.image_id=?2 AND e.format='pdb')sql");
    selected.bind(1, instance);
    selected.bind(2, inputs.scope);
    if (!selected.next() || selected.text(1) != inputs.digest)
        return unavailable("Matched debug record for selected instance");
    const auto target = locator(selected.text(0));
    if (target.stream != proc.stream)
        return unavailable("Procedure and selected instance in the same module stream");
    auto records = read_pdb_variables(inputs.debug.bytes(), *inputs.image, proc.stream, proc.record,
                                      {start, end}, local);
    if (!records)
        return unavailable(records.error().message);
    const auto layout = append_protection(json, db, inputs, &*records);
    // The graph producer validates the entire ordered x64 home-slot sequence
    // against LF_ARGLIST. Never promote a legacy home by spelling or type alone.
    if (records->rsp_frame) {
        Statement homes(db, R"sql(SELECT evidence_id FROM function_type WHERE instance_id=?1
            AND parameter_name_basis='S_REGREL32:x64_home')sql");
        homes.bind(1, instance);
        if (homes.next()) {
            json += R"(,"home_signature_evidence":)" + quote(homes.text(0));
            for (auto& variable : records->variables) {
                if (variable.scope != proc.record || variable.record_kind != 0x1111 ||
                    variable.locations.empty())
                    continue;
                const auto& home = variable.locations.front();
                if (home.register_id == 335 && home.displacement && *home.displacement > 0 &&
                    static_cast<std::uint32_t>(*home.displacement) > *records->rsp_frame)
                    variable.kind = "parameter";
            }
        }
    }
    std::optional<std::uint64_t> pc;
    if (!rva.empty())
        pc = address_value(rva);

    // Keep distinct records even for the same name, register, or lexical PC.
    std::set<std::uint32_t> scopes;
    std::map<std::uint32_t, Ownership> declarations;
    json += R"(,"scopes":[)";
    for (const auto& scope : records->scopes) {
        if (scope.kind == "inline")
            declarations[scope.offset] = owners.scope(
                std::format("{}:d:pdb:{}:{}", inputs.scope, proc.stream, scope.offset));
        else if (scope.offset == proc.record)
            declarations[scope.offset] = procedure;
        else if (scope.parent && declarations.contains(*scope.parent))
            declarations[scope.offset] = declarations.at(*scope.parent);
        if ((scope.offset == target.record || (scope.parent && scopes.contains(*scope.parent))) &&
            (!pc || !scope.range || contains(*scope.range, *pc)) &&
            (!pc || scope.extents.empty() ||
             std::ranges::any_of(scope.extents, [&](auto range) { return contains(range, *pc); })))
            scopes.insert(scope.offset);
        separate(json);
        json += std::format(R"({{"record":{},"parent":{},"kind":{},"name":{},"inlinee":{},)"
                            R"("ranges":[)",
                            scope.offset, number(scope.parent), quote(scope.kind),
                            quote(scope.name), number(scope.inlinee));
        if (scope.range)
            append_range(json, *scope.range);
        for (const auto range : scope.extents)
            append_range(json, range);
        json += "]}";
    }
    std::set<std::uint32_t> conflicts;
    json += R"(],"detail_gaps":[)";
    for (const auto& loss : records->losses) {
        if (loss.variable &&
            (loss.code == "conflicting-location" || loss.code == "overlapping-locations"))
            conflicts.insert(*loss.variable);
        separate(json);
        json += std::format(R"({{"record":{},"scope":{},"variable":{},"record_kind":{},)"
                            R"("code":{},"needed":{}}})",
                            loss.offset, loss.scope, number(loss.variable), loss.record_kind,
                            quote(loss.code), quote(loss.needed));
    }
    const auto matches = [&](const VariableRecord& v) {
        return scopes.contains(v.scope) && (local.empty() || local == v.name);
    };
    const bool found = std::ranges::any_of(records->variables, matches);
    if (!found) {
        separate(json);
        json +=
            R"({"code":"no_matching_variable","needed":"Recorded local or parameter in the selected lexical scope; omission does not prove optimization"})";
    }
    json += R"(],"variables":[)";
    for (const auto& variable : records->variables)
        if (matches(variable))
            append_variable(json, variable, pc, conflicts.contains(variable.offset), layout,
                            declarations[variable.scope], procedure);
    json += ']';
    return found ? "matched" : "unknown";
}
} // namespace peelf::index
