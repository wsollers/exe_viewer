// SPDX-License-Identifier: BSD-2-Clause
#include "call_description.hpp"
#include "export.hpp"
#include "symbol_detail.hpp"

#include <peelf/analysis/graphs/argument_flow.hpp>

#include <algorithm>
#include <format>
#include <map>
#include <ranges>

namespace peelf::index {
namespace {
using Origin = ArgumentValue::Origin;
using Address = std::uint64_t;

unsigned width(std::string_view type) {
    if (type.ends_with('*') || type == "uint64_t" || type == "int64_t")
        return 8;
    if (type == "uint32_t" || type == "int32_t" || type == "int" || type == "unsigned int")
        return 4;
    return 0;
}

struct Procedure {
    std::string body, instance, locator, signature, evidence, name, argument_evidence;
    Address start{}, end{};
    std::vector<std::string> types;
    std::vector<std::string> outgoing;
    CallPrefix call;
};

struct Hop {
    const Procedure* proc;
    const ArgumentValue* value;
    std::optional<unsigned> argument;
};
using Path = std::vector<Hop>;

std::optional<std::vector<std::string>>
scalar_parameters(std::string_view list, std::string_view count, std::string_view result) {
    if (result != "void" && !width(result))
        return {};
    const auto params = parse_json(list);
    if (!params || !params->as_array() || params->as_array()->size() > 4 ||
        std::to_string(params->as_array()->size()) != count)
        return {};
    std::vector<std::string> types;
    for (const auto& param : *params->as_array()) {
        if (!param.as_string() || !width(*param.as_string()))
            return {};
        types.push_back(*param.as_string());
    }
    return types;
}

void append(std::string& array, std::string item) {
    if (array.back() != '[')
        array += ',';
    array += item;
}

class Trace {
  public:
    Trace(sqlite3* db, CodeProvenance& owners, const MatchedPdb& pair, unsigned depth)
        : db_(db), pair_(pair), depth_(depth), owners_(owners), locations_(db) {}

    std::string_view run(std::string& json, std::string_view instance, std::string_view local) {
        json +=
            R"(,"local":)" + quote(local) +
            R"(,"basis":"static_x64_entry_prefix","runtime_proof":false,"pointee":"not_tracked","exhaustive":false,"depth":)" +
            std::to_string(depth_);
        Statement selected(db_, "SELECT body_id FROM instance WHERE id=? AND kind='standalone' AND "
                                "body_id IS NOT NULL");
        selected.bind(1, instance);
        if (pair_.image->architecture() != Architecture::X86_64 || !pair_.image->is_64bit())
            gap("", "Only Windows x64 PE is supported");
        else if (!selected.next())
            gap("", "A standalone PDB procedure is required");
        else if (const auto* root = load(selected.text(0))) {
            if (root->instance != instance)
                gap(root->body, "Ambiguous selected procedure");
            else
                select(json, *root, local);
        }
        json += R"(,"paths":)" + paths_ + R"(],"flow_gaps":)" + gaps_ + "]";
        return paths_.size() > 1 && gaps_.size() == 1 ? "matched" : "unknown";
    }

    void operand(std::string& json, std::string_view body, std::string_view site,
                 std::string_view kind) {
        if (kind != "indirect_call")
            gap(body, "Only indirect CALL operands are modeled", site);
        else if (body.empty())
            gap(body, "Unique caller body required", site);
        else if (const auto* proc = load(body, site))
            select(json, *proc, {});
        json += R"(,"paths":)" + paths_ + R"(],"flow_gaps":)" + gaps_ + "]";
    }

  private:
    sqlite3* db_;
    const MatchedPdb& pair_;
    unsigned depth_;
    CodeProvenance& owners_;
    ImageLocations locations_;
    std::map<std::string, Procedure, std::less<>> procedures_;
    std::string paths_ = "[", gaps_ = "[", type_;
    unsigned work_{};
    bool capped_{};

    void gap(std::string_view body, std::string_view needed, std::string_view site = {}) {
        append(gaps_, std::format(R"({{"body_id":{},"site":{},"needed":{}}})",
                                  body.empty() ? "null" : quote(body),
                                  site.empty() ? "null" : quote(site), quote(needed)));
    }

    bool budget() {
        if (++work_ <= 64)
            return true;
        if (!capped_)
            gap("", "64 context steps exhausted; select a narrower caller context");
        capped_ = true;
        return false;
    }

    const Procedure* load(std::string_view body, std::string_view required_site = {}) {
        if (const auto it = procedures_.find(body); it != procedures_.end())
            return &it->second;
        if (!budget())
            return nullptr;
        const auto fail = [&](std::string_view reason) -> const Procedure* {
            gap(body, reason);
            return nullptr;
        };
        Statement row(db_, R"sql(
          SELECT i.id,e.locator,e.digest,i.start,i.end,r.file_start,r.file_end,
                 f.evidence_id,f.parameters,f.parameter_count,f.return_type,n.spelling
          FROM instance i JOIN evidence e ON e.id=i.evidence_id
          JOIN body_range r ON r.body_id=i.body_id AND r.start=i.start AND r.end=i.end
          LEFT JOIN name n ON n.definition_id=i.definition_id AND n.kind='original'
          LEFT JOIN function_type f ON f.instance_id=i.id AND f.convention='__cdecl'
             AND NOT f.member AND NOT f.variadic AND NOT f.pointer
          WHERE i.body_id=? AND i.kind='standalone' AND e.image_id=? AND e.format='pdb'
          LIMIT 2)sql");
        row.bind(1, body);
        row.bind(2, pair_.scope);
        if (!row.next() || row.text(2) != pair_.digest || row.text(5).empty() ||
            row.text(6).empty())
            return fail("Matched PDB procedure with a single file-backed extent");
        if (row.text(7).empty())
            return fail("Nonmember, nonvariadic x64 scalar function signature");
        Procedure proc;
        proc.body = body;
        proc.instance = row.text(0);
        proc.locator = row.text(1);
        proc.signature = row.text(7);
        proc.name = row.text(11);
        proc.start = address_value(row.text(3));
        proc.end = address_value(row.text(4));
        const auto file = address_value(row.text(5)), limit = address_value(row.text(6));
        auto params = scalar_parameters(row.text(8), row.text(9), row.text(10));
        if (!params)
            return fail("At most four recorded x64 scalar arguments");
        proc.types = std::move(*params);
        std::vector<unsigned> widths;
        for (const auto& param : proc.types)
            widths.push_back(width(param));
        if (row.next())
            return fail("Competing procedures or signatures share this body");
        const auto base = pair_.image->image_base();
        if (proc.start >= proc.end || file >= limit || limit > pair_.binary.bytes().size() ||
            proc.end - proc.start != limit - file || proc.end > UINT64_MAX - base ||
            pair_.image->va_to_file_offset(base + proc.start) != file ||
            pair_.image->va_to_file_offset(base + proc.end - 1) != limit - 1)
            return fail("Consistent recorded procedure and file boundaries");
        const auto bytes = pair_.binary.bytes().subspan(static_cast<std::size_t>(file),
                                                        static_cast<std::size_t>(limit - file));
        auto call = x64_call_prefix(bytes, proc.start, widths);
        if (!call)
            return fail(call.error().message);
        if (!required_site.empty() && (call->direct || hex(call->site) != required_site))
            return fail("Selected site is not the first call in this procedure");
        proc.call = std::move(*call);
        Statement site(db_, R"sql(
           SELECT c.evidence_id,t.kind,t.target,t.next_pc,c.caller_body_id,c.first_thunk
           FROM call c JOIN transfer t USING(image_id,site)
           WHERE c.image_id=? AND c.site=?)sql");
        site.bind(1, pair_.scope);
        site.bind(2, hex(proc.call.site));
        if (!site.next() || site.text(4) != body || !site.text(5).empty() ||
            site.text(3) != hex(proc.call.next) ||
            (proc.call.direct
                 ? (site.text(1) != "direct_call" || site.text(2) != hex(*proc.call.direct))
                 : site.text(1) != "indirect_call"))
            return fail("Matching graph site, single caller and no intervening thunk");
        proc.evidence = site.text(0);
        // A volatile register may still contain an earlier value without being an
        // argument. Only consume positions in the actual callee or site signature.
        Statement signature(db_, proc.call.direct ? R"sql(
            SELECT f.parameters,f.parameter_count,f.return_type,f.evidence_id
            FROM body_entry b JOIN instance i USING(body_id)
            JOIN function_type f ON f.instance_id=i.id
            WHERE b.image_id=? AND b.entry=? AND i.kind='standalone'
            AND f.convention='__cdecl' AND NOT f.member AND NOT f.variadic AND NOT f.pointer
            LIMIT 2)sql"
                                                  : R"sql(
            SELECT parameters,parameter_count,return_type,evidence_id
            FROM site_type WHERE image_id=? AND site=? AND convention='__cdecl'
            AND NOT member AND NOT variadic LIMIT 2)sql");
        signature.bind(1, pair_.scope);
        signature.bind(2, hex(proc.call.direct.value_or(proc.call.site)));
        if (signature.next()) {
            auto args = scalar_parameters(signature.text(0), signature.text(1), signature.text(2));
            const std::string evidence(signature.text(3));
            if (args && !signature.next()) {
                proc.outgoing = std::move(*args);
                proc.argument_evidence = evidence;
            }
        }
        return &procedures_.emplace(std::string(body), std::move(proc)).first->second;
    }

    std::string target(Address rva) {
        Statement rows(db_, "SELECT body_id FROM body_entry WHERE image_id=? AND entry=? LIMIT 2");
        rows.bind(1, pair_.scope);
        rows.bind(2, hex(rva));
        if (!rows.next())
            return {};
        const std::string id(rows.text(0));
        return rows.next() ? std::string{} : id;
    }

    void select(std::string& json, const Procedure& proc, std::string_view local) {
        const bool operand_only = local.empty();
        const auto& steps = proc.call.operand.steps;
        if (operand_only && !std::ranges::any_of(steps, [](const CopyStep& step) {
                return step.operation == "reload" && step.entry_rsp_offset;
            })) {
            gap(proc.body, "No frame reload reaches the indirect operand", hex(proc.call.site));
            return;
        }
        auto records = procedure_variables(pair_, proc.locator, {proc.start, proc.end}, local);
        if (!records) {
            gap(proc.body, records.error().message);
            return;
        }
        if (operand_only) {
            // Start at the actual operand and walk its evidenced copies backwards. A
            // compiler spill may have no name. Never select by type or proximity in code.
            for (const auto& step : std::views::reverse(steps)) {
                if (step.operation != "reload" || !step.entry_rsp_offset)
                    continue;
                for (const auto& v : records->variables) {
                    if (v.record_kind != 0x1111 || v.locations.size() != 1 ||
                        v.locations[0].register_id != 335 || !v.locations[0].displacement ||
                        *v.locations[0].displacement !=
                            *step.entry_rsp_offset + static_cast<std::int64_t>(proc.call.frame))
                        continue;
                    if (!local.empty()) {
                        gap(proc.body, "Competing declarations at the operand home");
                        return;
                    }
                    local = v.name;
                }
                if (!local.empty())
                    break;
            }
            if (local.empty()) {
                gap(proc.body, "Named PDB home on the operand reload path");
                return;
            }
            json += R"(,"local":)" + quote(local);
        }
        const VariableRecord* found = nullptr;
        for (const auto& v : records->variables) {
            if (v.name != local)
                continue;
            if (found) {
                gap(proc.body, "Competing declarations; an unambiguous lexical home is required");
                return;
            }
            found = &v;
        }
        if (!found || records->scopes.empty() || found->scope != records->scopes.front().offset ||
            !width(found->type_name) || found->pointer != found->type_name.ends_with('*') ||
            (operand_only && found->pointer != true) || records->rsp_frame != proc.call.frame ||
            found->record_kind != 0x1111 || found->locations.size() != 1 ||
            found->locations.front().register_id != 335 || !found->locations.front().displacement) {
            gap(proc.body,
                "Unique typed procedure-scope S_REGREL32 home and fixed S_FRAMEPROC RSP");
            return;
        }
        const auto displacement = *found->locations.front().displacement;
        const auto offset = static_cast<std::int64_t>(displacement) - *records->rsp_frame;
        if (offset < -static_cast<std::int64_t>(proc.call.frame) ||
            offset + width(found->type_name) > 40 ||
            (offset < 8 && offset + width(found->type_name) > 0)) {
            gap(proc.body, "Recorded home within this procedure's frame or argument slots");
            return;
        }
        for (const auto& v : records->variables) {
            if (&v == found)
                continue;
            for (const auto& location : v.locations)
                if (location.register_id == 335 && location.displacement &&
                    *location.displacement <
                        static_cast<std::int64_t>(displacement) + width(found->type_name) &&
                    displacement < static_cast<std::int64_t>(*location.displacement) + 8) {
                    gap(proc.body, "Competing declarations occupy the selected frame slot");
                    return;
                }
        }
        type_ = found->type_name;
        json += std::format(R"(,"record":{},"type_name":{},"entry_rsp_offset":{})", found->offset,
                            quote(type_), offset);
        json += R"(,"declaration_code_provenance":)" + owners_.scope(proc.instance).json();
        const auto selected = [&](const ArgumentValue& v) {
            return v.width == width(type_) &&
                   std::ranges::any_of(v.steps, [&](const CopyStep& step) {
                       return step.operation == "reload" && step.entry_rsp_offset == offset;
                   });
        };
        bool seen = false;
        const auto start = [&](const ArgumentValue& v, std::optional<unsigned> argument) {
            if (!selected(v))
                return;
            seen = true;
            upstream({{&proc, &v, argument}});
        };
        if (!proc.call.direct)
            start(proc.call.operand, {});
        if (!operand_only)
            for (unsigned i = 0; i < proc.outgoing.size(); ++i)
                if (proc.outgoing[i] == type_)
                    start(proc.call.arguments[i], i);
        if (!seen)
            gap(proc.body,
                proc.argument_evidence.empty()
                    ? "Missing or competing first-call signature"
                    : "No supported reload of this home reaches the first call",
                hex(proc.call.site));
    }

    void upstream(Path path) {
        if (!budget())
            return;
        const auto& hop = path.front();
        const auto& proc = *hop.proc;
        const auto& v = *hop.value;
        if (v.origin != Origin::parameter) {
            downstream(std::move(path));
            return;
        }
        if (path.size() >= depth_ || proc.types.at(v.value) != type_ ||
            target(proc.start) != proc.body) {
            gap(proc.body,
                path.size() >= depth_ ? "Call depth exhausted"
                                      : "Ambiguous entry or incompatible input parameter",
                hex(proc.call.site));
            downstream(std::move(path));
            return;
        }
        Statement sites(db_, R"sql(
           SELECT c.site,p.body_id FROM call_site c INDEXED BY calls_by_target
           LEFT JOIN transfer_body p ON p.image_id=c.image_id AND p.site=c.site AND p.role='caller'
           WHERE c.image_id=? AND c.target=? ORDER BY c.site LIMIT 17)sql");
        sites.bind(1, pair_.scope);
        sites.bind(2, hex(proc.start));
        unsigned n = 0;
        bool forwarded = false;
        while (sites.next() && !capped_) {
            if (++n > 16) {
                gap(proc.body, "16 incoming contexts exhausted", sites.text(0));
                break;
            }
            const auto* prev = load(sites.text(1));
            if (!prev || prev->call.direct != proc.start || hex(prev->call.site) != sites.text(0) ||
                prev->argument_evidence != proc.signature ||
                prev->call.arguments.at(v.value).width != v.width) {
                gap(sites.text(1), "Exact first direct call and reaching argument required",
                    sites.text(0));
                continue;
            }
            Path branch = path;
            branch.insert(branch.begin(), Hop{prev, &prev->call.arguments.at(v.value),
                                              static_cast<unsigned>(v.value)});
            forwarded = true;
            upstream(std::move(branch));
        }
        if (!forwarded)
            downstream(std::move(path));
    }

    void downstream(Path path) {
        if (!budget())
            return;
        const auto& hop = path.back();
        const auto& proc = *hop.proc;
        if (!proc.call.direct) {
            emit(path);
            return;
        }
        const auto callee = target(*proc.call.direct);
        if (callee.empty()) {
            gap(proc.body, "Unique direct callee required", hex(proc.call.site));
            emit(path);
            return;
        }
        if (path.size() >= depth_) {
            gap(proc.body, "Call depth exhausted", hex(proc.call.site));
            emit(path);
            return;
        }
        const auto* next = load(callee);
        if (!next || next->signature != proc.argument_evidence) {
            gap(callee, "Cannot continue through this callee", hex(proc.call.site));
            emit(path);
            return;
        }
        bool followed = false;
        const auto follow = [&](const ArgumentValue& v, std::optional<unsigned> argument) {
            if (v.origin != Origin::parameter || v.value != *hop.argument ||
                v.width != hop.value->width)
                return;
            auto branch = path;
            branch.push_back({next, &v, argument});
            followed = true;
            downstream(std::move(branch));
        };
        if (!next->call.direct)
            follow(next->call.operand, {});
        for (unsigned i = 0; i < next->outgoing.size(); ++i)
            if (next->outgoing[i] == type_)
                follow(next->call.arguments[i], i);
        if (!followed) {
            gap(next->body, "No evidenced copy reaches this first call", hex(next->call.site));
            emit(path);
        }
    }

    void emit(const Path& path) {
        const auto& source = *path.front().value;
        const auto& last = path.back();
        const bool address = source.origin == Origin::address && type_.ends_with('*');
        const bool integer = source.origin == Origin::integer && !type_.ends_with('*');
        const auto body = !last.argument && address ? target(source.value) : std::string{};
        if (!address && !integer)
            gap(path.front().proc->body, "Runtime input or missing reaching definition",
                hex(path.front().proc->call.site));
        if (!last.argument && body.empty())
            gap(last.proc->body, "Function address with an unambiguous recorded body entry",
                hex(last.proc->call.site));
        std::string names = "[";
        if (!body.empty()) {
            Statement aliases(
                db_, R"sql(SELECT n.spelling FROM instance i JOIN name n USING(definition_id)
              WHERE i.body_id=? AND i.kind='standalone' AND n.kind='original'
              ORDER BY i.id,n.spelling LIMIT 17)sql");
            aliases.bind(1, body);
            unsigned count = 0;
            while (aliases.next()) {
                if (++count > 16) {
                    gap(body, "More than 16 destination names; use lookup-function");
                    break;
                }
                append(names, quote(aliases.text(0)));
            }
        }
        std::string row = std::format(
            R"({{"origin":{},"address_rva":{},"integer":{},"target_body_id":{},"target_names":{}],"target_status":{},"hops":[)",
            quote(address   ? "image_address"
                  : integer ? "integer"
                            : "unknown"),
            address ? quote(hex(source.value)) : "null",
            integer ? std::to_string(source.value) : "null", body.empty() ? "null" : quote(body),
            names,
            quote(last.argument  ? "not_traced"
                  : body.empty() ? "unknown"
                                 : "fixed_in_context"));
        for (const auto& h : path) {
            const auto& proc = *h.proc;
            std::string item = std::format(
                R"({{"body_id":{},"instance_id":{},"name":{},"signature_evidence":{},"entry":{},"site":{},"site_evidence":{},"direct_target":{},"use":{},"argument":{},"argument_evidence":{},"steps":[)",
                quote(proc.body), quote(proc.instance), quote(proc.name), quote(proc.signature),
                quote(hex(proc.start)), quote(hex(proc.call.site)), quote(proc.evidence),
                proc.call.direct ? quote(hex(*proc.call.direct)) : "null",
                quote(h.argument ? "argument" : "indirect_operand"),
                h.argument ? std::to_string(*h.argument + 1) : "null",
                h.argument ? quote(proc.argument_evidence) : "null");
            for (const auto& step : h.value->steps)
                append(item,
                       std::format(R"({{"site":{},"operation":{},"entry_rsp_offset":{}}})",
                                   quote(hex(step.site)), quote(step.operation),
                                   step.entry_rsp_offset ? std::to_string(*step.entry_rsp_offset)
                                                         : "null"));
            const auto callee = proc.call.direct ? target(*proc.call.direct) : body;
            const auto entry = proc.call.direct.value_or(source.value);
            item += R"(],"caller_code_provenance":)" +
                    owners_.caller(pair_.scope, hex(proc.call.site), proc.body).json() +
                    R"(,"source_location":)" +
                    locations_.location(pair_.scope, hex(proc.call.site)) + R"(,"dispatch_kind":)" +
                    quote(proc.call.direct ? "direct" : "pointer") +
                    R"(,"callee_code_provenance":)" + owners_.body(callee).json() +
                    R"(,"image_relation":)" + quote(callee.empty() ? "unknown" : "same_image") +
                    R"(,"destination_location":)" +
                    (callee.empty() ? "null" : locations_.location(pair_.scope, hex(entry)));
            append(row, item + "}");
        }
        append(paths_, row + "]}");
    }
};
} // namespace

std::string_view append_value_flow(std::string& json, sqlite3* db, CodeProvenance& owners,
                                   const MatchedPdb& pair, std::string_view instance,
                                   std::string_view local, unsigned depth) {
    return Trace(db, owners, pair, depth).run(json, instance, local);
}

void append_operand_flow(std::string& json, sqlite3* db, CodeProvenance& owners,
                         const MatchedPdb& pair, std::string_view body, std::string_view site,
                         std::string_view kind) {
    Trace(db, owners, pair, 4).operand(json, body, site, kind);
}
} // namespace peelf::index
