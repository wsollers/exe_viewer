// SPDX-License-Identifier: BSD-2-Clause
#include "call_description.hpp"
#include "index.hpp"
#include "symbol_detail.hpp"
#include "type_detail.hpp"

#include <peelf/foundation/json.hpp>
#include <peelf/foundation/sha256.hpp>

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <deque>
#include <format>
#include <istream>
#include <limits>
#include <memory>
#include <optional>
#include <ostream>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_set>
#include <utility>

namespace peelf::index {
namespace {

using Fields = JsonValue::Object;

// The foundation parser decodes \u escapes but passes through unescaped string bytes.
bool valid_utf8(std::string_view line) {
    while (!line.empty()) {
        const auto lead = static_cast<unsigned char>(line.front());
        line.remove_prefix(1);
        if (lead < 0x80) {
            continue;
        }
        if (lead < 0xc2 || lead > 0xf4) {
            return false;
        }
        const unsigned count = lead < 0xe0 ? 1U : lead < 0xf0 ? 2U : 3U;
        if (line.size() < count) {
            return false;
        }
        const auto second = static_cast<unsigned char>(line.front());
        if ((lead == 0xe0 && second < 0xa0) || (lead == 0xed && second >= 0xa0) ||
            (lead == 0xf0 && second < 0x90) || (lead == 0xf4 && second >= 0x90)) {
            return false;
        }
        for (unsigned i = 0; i < count; ++i) {
            if ((static_cast<unsigned char>(line[i]) & 0xc0U) != 0x80U) {
                return false;
            }
        }
        line.remove_prefix(count);
    }
    return true;
}

std::string_view text(const Fields& fields, std::string_view key) {
    const auto* value = find_field(fields, key);
    return value && value->as_string() ? std::string_view(*value->as_string()) : std::string_view{};
}

void member(std::string& json, std::string_view key) {
    if (json.back() != '{') {
        json += ',';
    }
    append_json_escaped(json, key);
    json += ':';
}

void put(std::string& json, std::string_view key, std::string_view value) {
    member(json, key);
    append_json_escaped(json, value);
}

void merge_status(std::string& status, std::string_view current) {
    // Presence is existential. A second, unattributed symbol cannot refute a verified instance.
    if (status.empty() || current == "mismatched" || current == "present") {
        status = current;
    } else if (status != current && status != "mismatched" && status != "present") {
        status = "unknown";
    }
}

// Signature lists are stored as JSON text. Re-encode the individual values so a
// malformed record cannot inject fields or new lines into the JSONL stream.
void append_parameters(std::string& json, std::string_view value) {
    const auto parsed = parse_json(value);
    if (!parsed || !parsed->as_array())
        throw std::runtime_error("Invalid function signature list");
    json += '[';
    for (const auto& parameter : *parsed->as_array()) {
        if (json.back() != '[')
            json += ',';
        if (const auto* str = parameter.as_string())
            append_json_escaped(json, *str);
        else if (parameter.is_null())
            json += "null";
        else
            throw std::runtime_error("Invalid function signature parameter");
    }
    json += ']';
}

class Statement {
  public:
    Statement(sqlite3* db, const std::string& sql) : Statement(db, sql.c_str()) {}

    Statement(sqlite3* db, const char* sql) : db_(db) {
        sqlite3_stmt* raw{};
        const int rc = sqlite3_prepare_v2(db, sql, -1, &raw, nullptr);
        stmt_.reset(raw);
        check(rc);
    }

    void bind(int index, std::string_view value) {
        check(sqlite3_bind_text64(stmt_.get(), index, value.data(), value.size(), SQLITE_TRANSIENT,
                                  SQLITE_UTF8));
    }

    void restart(std::string_view body) {
        check(sqlite3_reset(stmt_.get()));
        bind(1, body);
    }

    void bind(const Fields& fields) {
        for (int i = 1; i <= sqlite3_bind_parameter_count(stmt_.get()); ++i) {
            const auto& field = fields.at(sqlite3_bind_parameter_name(stmt_.get(), i) + 1);
            if (const auto* str = field.as_string()) {
                bind(i, *str);
            } else {
                check(sqlite3_bind_int64(stmt_.get(), i, field.as_i64().value()));
            }
        }
    }

    bool next() {
        const int rc = sqlite3_step(stmt_.get());
        if (rc != SQLITE_DONE && rc != SQLITE_ROW) {
            check(rc);
        }
        return rc == SQLITE_ROW;
    }

    std::string_view value(std::string_view name) const { return string_at(column(name)); }

    std::string_view optional_text(std::string_view name) const {
        return is_null(name) ? std::string_view{} : value(name);
    }

    bool is_null(std::string_view name) const {
        return sqlite3_column_type(stmt_.get(), column(name)) == SQLITE_NULL;
    }

    void append_fields(std::string& json, bool signature = false) const {
        auto* stmt = stmt_.get();
        for (int i = 0; i < sqlite3_column_count(stmt); ++i) {
            const std::string_view name = sqlite3_column_name(stmt, i);
            member(json, name);
            switch (sqlite3_column_type(stmt, i)) {
            case SQLITE_NULL:
                json += "null";
                break;
            case SQLITE_INTEGER:
                json += std::to_string(sqlite3_column_int64(stmt, i));
                break;
            case SQLITE_TEXT:
                if ((signature && (name == "parameters" || name == "parameter_names")) ||
                    name == "assumptions" || name == "target_names")
                    append_parameters(json, string_at(i));
                else
                    append_json_escaped(json, string_at(i));
                break;
            default:
                throw std::runtime_error("Unexpected index column type");
            }
        }
    }

    bool append_array(std::string& json, std::string_view key, std::string* status = nullptr,
                      CodeProvenance* owners = nullptr) {
        member(json, key);
        json += '[';
        while (next()) {
            if (status) {
                merge_status(*status, value("status"));
            }
            if (json.back() != '[') {
                json += ',';
            }
            json += '{';
            append_fields(json, key == "signatures");
            if (key == "instances" && value("kind") == "inline")
                append_inline_extent(json);
            if (owners) {
                Ownership owner;
                if (key == "contexts" || key == "innermost")
                    owner = owners->scope(value(key == "contexts" ? "context_id" : "instance_id"));
                else if (key == "context_destinations" || key == "pointer_paths" ||
                         key == "receiver_paths" || is_null("definition_id"))
                    owner = owners->body(optional_text("body_id"));
                else
                    owner = owners->definition(value("definition_id"));
                json += R"(,"code_provenance":)" + owner.json();
            }
            json += '}';
        }
        const bool found = json.back() != '[';
        json += ']';
        return found;
    }

    void bind_row(const Statement& row) {
        check(sqlite3_reset(stmt_.get()));
        for (int i = 1; i <= sqlite3_bind_parameter_count(stmt_.get()); ++i) {
            const int col = row.column(sqlite3_bind_parameter_name(stmt_.get(), i) + 1);
            check(sqlite3_bind_value(stmt_.get(), i, sqlite3_column_value(row.stmt_.get(), col)));
        }
    }

    // Reuse detail queries without turning names, ranges and decisions into a Cartesian product.
    bool append_related(std::string& json, std::string_view key, const Statement& row,
                        CodeProvenance* owners = nullptr) {
        bind_row(row);
        return append_array(json, key, nullptr, owners);
    }

  private:
    // Derive inline file offsets only inside a fully mapped parent interval.
    // Inline frames never become independent graph nodes.
    void append_inline_extent(std::string& json) const {
        const auto address = [this](std::string_view name) {
            const auto raw = value(name);
            std::uint64_t n{};
            const auto end = raw.data() + raw.size();
            const auto parsed = std::from_chars(raw.data(), end, n, 16);
            if (parsed.ec != std::errc{} || parsed.ptr != end || raw.size() != 16)
                throw std::runtime_error("Invalid function interval");
            return n;
        };
        if (is_null("start") || is_null("end")) {
            json += R"(,"size":null,"file_start":null,"file_end":null)";
            return;
        }
        const auto start = address("start"), end = address("end");
        if (end <= start)
            throw std::runtime_error("Invalid inline interval");
        put(json, "size", std::format("{:016x}", end - start));
        if (is_null("owner_file_start") || is_null("owner_file_end")) {
            json += R"(,"file_start":null,"file_end":null)";
            return;
        }
        const auto base = address("owner_start"), file = address("owner_file_start");
        const auto limit = address("owner_file_end");
        if (base > start || file > limit || end - base > limit - file)
            throw std::runtime_error("Inconsistent mapped inline interval");
        put(json, "file_start", std::format("{:016x}", file + (start - base)));
        put(json, "file_end", std::format("{:016x}", file + (end - base)));
    }

    void check(int rc) const {
        if (rc != SQLITE_OK) {
            throw std::runtime_error(sqlite3_errmsg(db_));
        }
    }

    int column(std::string_view name) const {
        for (int i = 0; i < sqlite3_column_count(stmt_.get()); ++i) {
            if (name == sqlite3_column_name(stmt_.get(), i)) {
                return i;
            }
        }
        throw std::runtime_error("Missing index result column");
    }

    std::string_view string_at(int index) const {
        const auto* data = sqlite3_column_text(stmt_.get(), index);
        if (!data) {
            throw std::runtime_error(sqlite3_errmsg(db_));
        }
        return {reinterpret_cast<const char*>(data),
                static_cast<std::size_t>(sqlite3_column_bytes(stmt_.get(), index))};
    }

    sqlite3* db_;
    std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)> stmt_{nullptr, sqlite3_finalize};
};

constexpr auto inventory = R"sql(
SELECT m.id AS image_id, m.build_id, b.variant, b.revision, b.manifest_sha256, b.version,
       b.commit_id, b.backend, b.options, m.format, m.machine, m.sha256, m.expected_sha256,
       m.identity, m.expected_identity, m.status AS image_status, m.evidence_id AS image_evidence_id,
       c.kind AS companion_kind, c.sha256 AS companion_sha256,
       c.expected_sha256 AS companion_expected_sha256, c.identity AS companion_identity,
       c.method AS companion_method, c.status AS companion_status,
       c.evidence_id AS companion_evidence_id,
       CASE WHEN m.status='mismatched' OR c.status='mismatched' THEN 'mismatched'
            WHEN m.status='matched' THEN coalesce(c.status,'unknown')
            ELSE coalesce(m.status,'unknown') END AS status
FROM image m JOIN build b ON m.build_id=b.id LEFT JOIN companion c ON c.image_id=m.id
WHERE :scope='build' OR m.id=:scope ORDER BY m.id
)sql";

// The families that can hide a target of a call.
constexpr auto call_families =
    "('remaining_records','image','identity','symbols','debug','transfers','call','indirect_call',"
    "'imports','delay_imports','exports','pdb.signature','pdb.tpi','pdb.class','pdb.thunk','rtti',"
    "'lines','inline','thunk','class','class_base','vtable','vtable_slot','data_slots',"
    "'exception_flow','pointer_paths','stub_probes')";

// The gaps that can hide a caller. The view belongs to the index, and one from an older version
// can hold pointer_paths or stub_probes gaps that its own view does not list.
constexpr std::string_view caller_gaps =
    "family IN ('pointer_paths','stub_probes') OR EXISTS(SELECT 1 FROM caller_gap c WHERE "
    "c.id=gap.id)";

// Elsewhere is a condition for the gaps to add from images outside the scope.
std::string gap_query(std::string_view question, bool grouped, bool site, bool caller_view,
                      std::string_view elsewhere) {
    std::string sql = grouped ? "SELECT image_id,scope,family,code,needed,count(*) AS occurrences,"
                                "min(id) AS example_gap_id "
                              : "SELECT * ";
    if (caller_view) {
        sql += std::format("FROM gap WHERE ({})", caller_gaps);
    } else {
        sql += "FROM gap WHERE (?1='build' OR image_id IS NULL OR image_id=?1";
        if (!elsewhere.empty())
            sql += std::format(" OR ({})", elsewhere);
        sql += ')';
        if (question == "dependencies")
            sql += " AND family IN ('remaining_records','image','identity','image_facts',"
                   "'dependencies','imports','delay_imports')";
        else if (question == "import-providers")
            sql += " AND family IN ('remaining_records','image','identity','image_facts',"
                   "'dependencies','imports','delay_imports','exports')";
        else if (question == "function-state")
            sql += R"sql( AND (
                family IN ('remaining_records','image','identity','symbols','debug','inventory',
                           'decisions','source_definitions','link_map','inline','pdb.module','pdb.proc','pdb.symbol','pdb.public',
                           'pdb.inline','pdb.inline_extent','pdb.ipi','pdb.fragment','pdb.address',
                           'imports','delay_imports','thunk')
                OR (family='lines' AND (code GLOB 'object_*'
                    OR code IN ('unsupported_object_format','malformed_object')))
            ))sql";
        else if (question == "roots")
            sql +=
                " AND family IN ('remaining_records','image','identity','root','entry','exports',"
                "'tls_callbacks','handlers','initializers','imports','delay_imports','symbols',"
                "'debug','pdb.proc','thunk','stub_probes','data_slots','transfers',"
                "'function_addresses')";
        else if (question == "call-targets" || question == "pointer-writes" ||
                 question == "virtual-paths" || question == "callback-invocations") {
            sql += std::format(" AND family IN {}", call_families);
            if (site)
                sql += " AND (start IS NULL OR (start<=?2 AND (end>?2 OR (end IS NULL AND "
                       "start=?2))))";
        }
    }
    sql += grouped ? " GROUP BY image_id,scope,family,code,needed "
                     "ORDER BY image_id,scope,family,code,needed"
                   : " ORDER BY id";
    return sql;
}

std::string_view needed_evidence(std::string_view entity, const Fields& fields) {
    if (entity == "function_state")
        return "A recorded definition, procedure, import, thunk or scoped removal certificate";
    if (entity == "caller_census")
        return "A physical body matching the requested function in this build";
    if (entity == "caller_inventory")
        return "Image and reader inventories for the requested scope";
    if (entity == "dependency")
        return "A recorded loader request; check dependencies coverage for an empty inventory";
    if (entity == "import_provider")
        return "A recorded import and declared loader context matching the selector";
    if (entity == "root")
        return "An image entry or registration matching this scope and selector";
    if (entity == "unresolved_site")
        return "A recorded unresolved or unresolved_thunk site in this functions image";
    if (entity == "value_flow")
        return "Matching x64 PDB procedure with an unambiguous recorded variable";
    if (entity == "symbol_detail")
        return "A matching PDB procedure or inline instance with an extent covering the requested "
               "PC";
    if (entity == "data_variable")
        return "A matching PDB DATA32 declaration; absence does not prove removal";
    if (entity == "function")
        return "A recorded function definition, entry alias or physical body matching the selector";
    if (entity == "call")
        return "A decoded call site with matching source, caller, target or candidate evidence";
    if (entity == "pointer_write")
        return "A recorded pointer source and value path at the selected call instruction";
    if (entity == "callback_invocation")
        return "A recorded registration or write linked to an indirect call in this build";
    if (entity == "virtual_path")
        return "A compatible receiver, table, slot and target body for the selected call";
    if (entity == "address_taken")
        return "A recorded address operand or data reference to an exact function entry";
    if (entity == "vtable_slot")
        return "Class descriptor, vtable and recorded slot for this image and class";
    if (entity == "image") {
        return "Build manifest entry with image and companion identities for this scope";
    }
    if (entity == "coverage") {
        return "Reader inventory and coverage counters for the requested scope and family";
    }
    if (text(fields, "question") == "explain-presence") {
        return "Verified instance attribution or authoritative exhaustive removal evidence for "
               "the requested source or definition";
    }
    if (entity == "definition") {
        return "Definition record with matching identity or spelling and compilation unit";
    }
    if (fields.contains("line")) {
        return "Line span or declaration at the requested position in the matching source and unit";
    }
    return "Source record matching the requested path, digest and compilation unit";
}

void write_gaps(std::ostream& output, Statement& losses, const Fields& fields,
                std::string_view missing_entity) {
    output << ",\"gaps\":[";
    std::string gap;
    while (losses.next()) {
        if (!gap.empty()) {
            output << ',';
        }
        gap = "{";
        losses.append_fields(gap);
        output << gap << '}';
        if (!output) {
            throw std::runtime_error("Failed to write index query gaps");
        }
    }
    if (!missing_entity.empty()) {
        if (!gap.empty()) {
            output << ',';
        }
        const auto scope = text(fields, "scope");
        gap = R"({"id":null,"evidence_id":null,"code":"no_matching_record","image_id":)";
        if (scope == "build") {
            gap += "null";
        } else {
            append_json_escaped(gap, scope);
        }
        put(gap, "scope", scope);
        put(gap, "family", missing_entity);
        put(gap, "needed", needed_evidence(missing_entity, fields));
        output << gap << '}';
    }
    output << ']';
}

constexpr auto coverage = R"sql(
SELECT id AS coverage_id, image_id, scope AS coverage_scope, family, units, basis, expected,
       read, emitted, coalesced, skipped, unsupported, malformed, processed AS complete, evidence_id,
       CASE WHEN processed=1 THEN 'complete' ELSE 'unknown' END AS status
FROM (SELECT c.*,c.complete AND NOT EXISTS(
          SELECT 1 FROM gap g WHERE g.image_id=c.image_id AND g.family=c.family
                              AND g.scope IN (c.image_id,c.scope)) AS processed
      FROM coverage c)
WHERE (:scope='build' OR image_id IS NULL OR image_id=:scope)
  AND (:scope='build' OR EXISTS (SELECT 1 FROM image WHERE id=:scope))
)sql";

constexpr auto associations = R"sql(
SELECT m.id AS image_id, m.status AS image_status, c.status AS companion_status,
       m.evidence_id AS image_evidence_id, c.evidence_id AS companion_evidence_id,
       u.id AS unit_id, u.context, u.object, u.library, s.id AS source_id, s.path, s.mapped_path,
       s.digest, s.evidence_id AS source_evidence_id,
       CASE WHEN s.compilation IN ('compiled','excluded') AND s.evidence_id IS NOT NULL
            THEN s.compilation ELSE 'unknown' END AS compilation,
       d.id AS definition_id, d.compiler_id, d.unit_id AS definition_unit_id,
       d.source_id AS definition_source_id, d.line AS definition_line, d.col AS definition_col,
       d.evidence_id AS definition_evidence_id, i.id AS instance_id, i.kind, i.parent_id,
       i.start AS instance_start, i.end AS instance_end, i.attribution AS instance_attribution,
       i.evidence_id AS instance_evidence_id, b.id AS body_id, b.origin, b.certainty,
       b.evidence_id AS body_evidence_id,
)sql";

constexpr auto source_rows = R"sql(
       CASE WHEN l.id IS NULL THEN 'source' ELSE 'line_span' END AS provenance,
       l.id AS line_id, l.line, l.col, l.end_line, l.end_col, l.discriminator, l.start, l.end,
       l.evidence_id AS line_evidence_id, coalesce(a.attribution,'unavailable') AS attribution,
       CASE WHEN a.attribution='exact' AND i.attribution='exact' AND l.evidence_id IS NOT NULL
                 AND s.compilation IS NOT 'excluded' AND b.image_id=m.id
                 AND i.evidence_id IS NOT NULL AND m.status='matched' AND c.status='matched'
            THEN 'present' ELSE 'unknown' END AS presence
FROM source s JOIN unit u ON u.id=s.unit_id
LEFT JOIN line_span l ON l.source_id=s.id
LEFT JOIN line_instance a ON a.line_id=l.id
LEFT JOIN instance i ON i.id=a.instance_id
LEFT JOIN definition d ON d.id=i.definition_id
)sql";

constexpr auto declaration_fields = R"sql(
       'declaration' AS provenance, NULL AS line_id, d.line, d.col, NULL AS end_line,
       NULL AS end_col, NULL AS discriminator, NULL AS start, NULL AS end, NULL AS line_evidence_id,
)sql";

constexpr auto definition_presence = R"sql(
       coalesce(i.attribution,'unavailable') AS attribution,
       CASE WHEN i.attribution='exact' AND i.evidence_id IS NOT NULL
                 AND s.compilation IS NOT 'excluded' AND b.image_id=m.id
                 AND m.status='matched' AND c.status='matched'
            THEN 'present'
)sql";
constexpr auto unproven = " ELSE 'unknown' END AS presence ";

bool proves_removal(sqlite3* db, const Fields& fields) {
    if (text(fields, "question") != "explain-presence" || !fields.contains("compiler_id") ||
        !fields.contains("digest") || !fields.contains("context"))
        return false;
    Statement available(db,
                        "SELECT 1 FROM sqlite_schema WHERE type='view' AND name='removal_proof'");
    if (!available.next())
        return false;
    // Require the same identity in every expected image, independently of pagination.
    Statement proof(db, R"sql(
        SELECT count(*) FROM image m WHERE (:scope='build' OR m.id=:scope)
        HAVING count(*)>0 AND min(m.id IN (SELECT image_id FROM removal_proof
              WHERE context=:context AND digest=:digest AND compiler_id=:compiler_id))
    )sql");
    proof.bind(fields);
    return proof.next();
}

constexpr auto definition_rows = R"sql(
FROM definition d JOIN unit u ON u.id=d.unit_id
LEFT JOIN source s ON s.id=d.source_id
LEFT JOIN instance i ON i.definition_id=d.id
)sql";

constexpr auto declaration_rows = R"sql(
FROM source s JOIN unit u ON u.id=s.unit_id
JOIN definition d ON d.source_id=s.id
LEFT JOIN instance i ON i.definition_id=d.id
)sql";

constexpr auto image_scope = R"sql(
JOIN image m ON m.id=u.image_id
LEFT JOIN companion c ON c.image_id=m.id
LEFT JOIN body b ON b.id=i.body_id
WHERE (:scope='build' OR u.image_id=:scope)
)sql";

struct Details {
    explicit Details(sqlite3* db)
        : names(db, R"sql(SELECT kind, spelling FROM name WHERE definition_id=:definition_id
                           ORDER BY kind, spelling)sql"),
          ranges(db, R"sql(SELECT section, start, end, size FROM body_range WHERE body_id=:body_id
                            ORDER BY start, end)sql"),
          peers(db, R"sql(SELECT id AS instance_id, definition_id, kind, parent_id, start, end,
                                attribution, evidence_id
                         FROM instance WHERE body_id=:body_id AND id<>:instance_id ORDER BY id)sql"),
          decisions(db, R"sql(SELECT * FROM build_decision WHERE image_id=:image_id
                               AND definition_id IN (
                                   SELECT :definition_id
                                   UNION SELECT id FROM definition
                                     WHERE unit_id=:definition_unit_id AND compiler_id=:compiler_id
                                       AND :compiler_id<>'' AND source_id=:definition_source_id
                                       AND EXISTS(SELECT 1 FROM source WHERE id=:definition_source_id
                                                  AND digest<>''))
                             ORDER BY id)sql") {}

    void append(std::string& json, const Statement& row, CodeProvenance& owners) {
        names.append_related(json, "names", row);
        ranges.append_related(json, "ranges", row);
        peers.append_related(json, "other_instances", row, &owners);
        decisions.append_related(json, "decisions", row);
    }

    Statement names, ranges, peers, decisions;
};

struct Plan {
    std::string sql;
    std::string_view entity;
    std::string_view order{};
};

// Inline instances reference their containing body, not an extent of their own.
// An extentless public, in contrast, can name several exact entry matches.
constexpr auto function_bodies = R"sql(
WITH bodies(body_id) AS (
    SELECT body_id FROM instance WHERE definition_id=:definition_id
      AND kind<>'inline' AND body_id IS NOT NULL
    UNION SELECT body_id FROM entry_alias WHERE definition_id=:definition_id
    UNION SELECT :body_id WHERE :body_id IS NOT NULL
)
)sql";

constexpr auto compiler_relations = R"sql(
SELECT * FROM compiler_relation
WHERE (owner_definition_id=:definition_id OR instance_id IN
       (SELECT id FROM instance WHERE definition_id=:definition_id))
  AND kind='{}' ORDER BY evidence_id
)sql";

bool exceptions_recorded(sqlite3* db) {
    return Statement(db, "SELECT 1 FROM sqlite_schema WHERE name='exception_transfer'").next();
}

struct FunctionDetails {
    explicit FunctionDetails(sqlite3* db)
        : names(db, "SELECT kind,spelling FROM name WHERE definition_id=:definition_id "
                    "ORDER BY kind,spelling"),
          instances(db, R"sql(
            SELECT i.id AS instance_id,i.definition_id,i.kind,i.body_id,i.start,i.end,i.parent_id,
                   p.definition_id AS parent_definition_id,i.attribution,i.evidence_id,
                   r.section,r.start AS owner_start,r.file_start AS owner_file_start,
                   r.file_end AS owner_file_end
            FROM instance i LEFT JOIN instance p ON p.id=i.parent_id
            LEFT JOIN body_range r ON r.body_id=i.body_id AND r.start<=i.start AND r.end>=i.end
            WHERE i.definition_id=:definition_id ORDER BY i.start,i.end,i.id)sql"),
          ranges(db, std::string(function_bodies) + R"sql(
            SELECT * FROM function_range WHERE body_id IN bodies
            ORDER BY start,end,body_id)sql"),
          aliases(db, std::string(function_bodies) + R"sql(
            SELECT * FROM entry_alias WHERE body_id IN bodies
            ORDER BY body_id,entry,instance_id,spelling)sql"),
          peers(db, std::string(function_bodies) + R"sql(
            SELECT i.body_id,i.id AS instance_id,i.definition_id,i.kind,i.start,i.end,i.parent_id,
                   i.attribution,i.evidence_id,n.kind AS name_kind,n.spelling
            FROM instance i LEFT JOIN name n ON n.definition_id=i.definition_id
            WHERE i.body_id IN bodies AND i.definition_id IS NOT :definition_id
            ORDER BY i.body_id,i.id,n.kind,n.spelling)sql"),
          signatures(db, R"sql(
            SELECT f.* FROM instance i CROSS JOIN function_type f ON f.instance_id=i.id
            WHERE i.definition_id=:definition_id ORDER BY i.id,f.evidence_id)sql"),
          callers(db, std::format(compiler_relations, "callers")),
          callees(db, std::format(compiler_relations, "callees")),
          graph(db, std::string(function_bodies) + R"sql(
            , candidates AS MATERIALIZED (
              SELECT DISTINCT body_id,image_id,site FROM call_candidate WHERE body_id IN bodies
            )
            SELECT b.body_id,b.entry,
              (SELECT count(*) FROM transfer_body p CROSS JOIN call_site c USING(image_id,site)
                 WHERE p.body_id=b.body_id AND p.role='caller') AS outgoing_sites,
              (SELECT count(*) FROM call_site c WHERE c.image_id=b.image_id
                 AND c.target=b.entry) AS incoming_address_sites,
              (SELECT count(*) FROM candidates c WHERE c.body_id=b.body_id) AS incoming_candidate_sites
            FROM body_entry b WHERE b.body_id IN bodies ORDER BY b.body_id,b.entry)sql"),
          protections(db, std::string(function_bodies) + R"sql(
            SELECT * FROM function_protection WHERE image_id=:image_id AND body_id IN bodies
            UNION ALL SELECT * FROM function_protection
              WHERE image_id=:image_id AND body_id IS NULL AND NOT EXISTS(SELECT 1 FROM bodies)
            ORDER BY body_id,entry_evidence_id)sql") {
        if (!exceptions_recorded(db))
            return;
        handlers.emplace(db, std::string(function_bodies) + R"sql(
            SELECT * FROM exception_transfer WHERE source_body_id IN bodies
            ORDER BY source_body_id,handler,kind,metadata)sql");
        protected_by.emplace(db, std::string(function_bodies) + R"sql(
            SELECT * FROM exception_transfer WHERE target_body_id IN bodies
            ORDER BY target_body_id,function,kind,metadata)sql");
        open_flow.emplace(db, std::string(function_bodies) + R"sql(
            SELECT r.body_id,o.start,o.end,o.reason,o.evidence_id
            FROM body_range r CROSS JOIN body b ON b.id=r.body_id
            CROSS JOIN open_flow o ON o.image_id=b.image_id AND o.start<r.end AND o.end>r.start
            WHERE r.body_id IN bodies ORDER BY r.body_id,o.start)sql");
    }

    void append(std::string& json, const Statement& row, CodeProvenance& owners) {
        names.append_related(json, "names", row);
        instances.append_related(json, "instances", row, &owners);
        ranges.append_related(json, "ranges", row);
        aliases.append_related(json, "entry_aliases", row, &owners);
        peers.append_related(json, "other_instances", row, &owners);
        signatures.append_related(json, "signatures", row);
        callers.append_related(json, "compiler_callers", row);
        callees.append_related(json, "compiler_callees", row);
        graph.append_related(json, "graph", row);
        protections.append_related(json, "protections", row);
        if (handlers) {
            handlers->append_related(json, "exception_handlers", row);
            protected_by->append_related(json, "exception_parents", row);
            open_flow->append_related(json, "open_flow", row);
        }
    }

    Statement names, instances, ranges, aliases, peers, signatures, callers, callees, graph,
        protections;
    std::optional<Statement> handlers, protected_by, open_flow;
};

Plan lookup_function(bool by_name) {
    constexpr auto named = R"sql(
        SELECT d.id,u.image_id,NULL FROM name n CROSS JOIN definition d ON d.id=n.definition_id
        CROSS JOIN unit u ON u.id=d.unit_id WHERE n.spelling=:name
        UNION SELECT i.definition_id,a.image_id,NULL FROM entry_alias a
        CROSS JOIN instance i USING(body_id) WHERE a.spelling=:name AND i.kind<>'inline'
    )sql";
    constexpr auto physical = R"sql(
        SELECT x.definition_id,b.image_id,b.id FROM body b LEFT JOIN (
            SELECT definition_id FROM instance WHERE body_id=:body_id AND kind<>'inline'
            UNION SELECT definition_id FROM entry_alias WHERE body_id=:body_id
        ) x ON true WHERE b.id=:body_id
    )sql";
    // Page logical definitions, not the Cartesian product of their names, signatures,
    // aliases and fragments. A body without a symbol is still a valid physical lookup.
    return {std::format(R"sql(
        WITH hits(definition_id,image_id,body_id) AS ({}),
        links AS (
            SELECT * FROM hits
            UNION ALL SELECT h.definition_id,h.image_id,i.body_id FROM hits h
              CROSS JOIN instance i USING(definition_id) WHERE i.kind<>'inline'
            UNION ALL SELECT h.definition_id,h.image_id,a.body_id FROM hits h
              CROSS JOIN entry_alias a USING(definition_id)
        ), matches AS (
            SELECT definition_id,image_id,
                   CASE WHEN count(DISTINCT body_id)=1 THEN min(body_id) END AS body_id,
                   CASE WHEN count(body_id)=0 THEN 'unknown' ELSE 'matched' END AS status
            FROM links WHERE :scope='build' OR image_id=:scope GROUP BY image_id,definition_id
        )
        SELECT x.image_id,x.body_id,x.definition_id,d.compiler_id,d.line AS definition_line,
               d.col AS definition_col,d.evidence_id AS definition_evidence_id,
               coalesce(d.evidence_id,b.evidence_id) AS evidence_id,
               u.id AS unit_id,u.context,u.object,u.library,s.id AS source_id,s.path,s.mapped_path,
               s.digest,s.compilation,s.evidence_id AS source_evidence_id,x.status
        FROM matches x LEFT JOIN definition d ON d.id=x.definition_id
        LEFT JOIN body b ON b.id=x.body_id
        LEFT JOIN unit u ON u.id=d.unit_id LEFT JOIN source s ON s.id=d.source_id
    )sql",
                        by_name ? named : physical),
            "function", " ORDER BY x.image_id,x.definition_id"};
}

// Count physical choices within one dispatch mechanism. Different signatures at
// folded code, different names and several witnesses for one cell are not arms.
// An endpoint is a recorded body or, without one, the imported function itself.
// Two arms are a choice only if one set of files can supply both. Listed files
// with the same name are alternatives for each other: their bodies for one
// import say that the provider is not known, not that the program selects one.
constexpr auto site_choices = R"sql(
    WITH imported AS MATERIALIZED ({}), rivals AS MATERIALIZED (
        SELECT x.image_id AS one,y.image_id AS other
        FROM module x JOIN module y ON y.name=x.name AND y.image_id<>x.image_id
    ), found AS (
        -- An argument behind a store belongs to a caller of the writer.
        SELECT t.source_id,t.origin_id,coalesce(t.object_id,CASE WHEN t.write_id IS NULL THEN t.argument_id END)
                 AS argument_id,t.body_id AS endpoint,b.image_id||':'||t.target AS target,
               b.image_id AS body_image,o.image_id AS origin_image,m.module_image,m.asked
        FROM pointer_target t JOIN body b ON b.id=t.body_id LEFT JOIN evidence o ON o.id=t.origin_id
        LEFT JOIN imported m ON m.source_id=t.source_id AND m.evidence_id=t.origin_id AND m.body_id=t.body_id
            AND m.write_id IS t.write_id AND m.argument_id IS t.argument_id
        WHERE t.image_id=:image_id AND t.site=:site
        UNION ALL
        SELECT source_id,evidence_id,CASE WHEN write_id IS NULL THEN argument_id END,asked,asked,NULL,NULL,NULL,asked
        FROM imported WHERE source_id IS NOT NULL AND body_id IS NULL
    ), paths AS MATERIALIZED (
        SELECT p.kind,p.evidence_id AS source_id,p.bound_site,x.cell_count,
               t.endpoint,t.target,u.site AS cell,a.image_id AS argument_image,a.site AS argument_site,
               a.kind AS argument_kind,t.body_image,t.origin_image,t.module_image,t.asked
        FROM pointer_fact p
        LEFT JOIN pointer_extent x ON x.source_id=p.evidence_id
        LEFT JOIN found t ON t.source_id=p.evidence_id
        LEFT JOIN address_use u ON u.evidence_id=t.origin_id
        LEFT JOIN pointer_fact a ON a.evidence_id=t.argument_id
        WHERE p.role='source' AND p.image_id=:image_id AND p.site=:site
          AND p.kind IN ('selection','table','parameter','field')
    ), inputs AS (
        -- A caller that can supply several destinations does not select one.
        -- Several bodies for the one import it passes are not several.
        SELECT p.* FROM paths p JOIN (
            SELECT source_id,argument_image,argument_site FROM paths
            WHERE kind IN ('parameter','field') AND argument_site IS NOT NULL AND endpoint IS NOT NULL
            GROUP BY source_id,argument_image,argument_site HAVING count(DISTINCT coalesce(asked,endpoint))=1
        ) USING(source_id,argument_image,argument_site)
        WHERE p.kind IN ('parameter','field') AND p.endpoint IS NOT NULL
    ), tables AS MATERIALIZED (
        SELECT v.type_evidence_id||'|'||v.operand_site AS source_id,v.table_evidence_id,v.body_id AS endpoint,
               b.image_id||':'||v.target AS target,b.image_id AS body_image,t.image_id AS table_image,
               m.module_image,m.asked
        FROM virtual_target v JOIN body b ON b.id=v.body_id JOIN vtable t ON t.evidence_id=v.table_evidence_id
        LEFT JOIN imported m ON m.table_evidence_id=v.table_evidence_id AND m.body_id=v.body_id
            AND m.type_evidence_id=v.type_evidence_id AND m.operand_site=v.operand_site
        WHERE v.image_id=:image_id AND v.site=:site
        UNION ALL
        SELECT m.type_evidence_id||'|'||m.operand_site,m.table_evidence_id,m.asked,m.asked,NULL,t.image_id,NULL,m.asked
        FROM imported m JOIN vtable t ON t.evidence_id=m.table_evidence_id WHERE m.body_id IS NULL
    ), arms(kind,source_id,endpoint,target,asked,file1,file2,file3,file4) AS MATERIALIZED (
        SELECT DISTINCT kind,CASE WHEN kind<>'selection' THEN source_id ELSE '' END,endpoint,target,asked,
               body_image,origin_image,module_image,argument_image
        FROM paths WHERE endpoint IS NOT NULL AND (kind IN ('selection','table') OR
                         (kind='parameter' AND argument_kind IN ('address','selection')))
        UNION ALL
        SELECT DISTINCT 'input',source_id,endpoint,target,asked,body_image,origin_image,module_image,argument_image
        FROM inputs
        UNION ALL
        SELECT DISTINCT 'virtual',source_id,endpoint,target,asked,body_image,table_image,module_image,NULL FROM tables
    ), pairs AS MATERIALIZED (
        SELECT DISTINCT x.kind,x.source_id FROM arms x WHERE EXISTS(
            SELECT 1 FROM arms y WHERE y.kind=x.kind AND y.source_id=x.source_id
              AND y.endpoint<>x.endpoint AND y.target<>x.target AND (x.asked=y.asked) IS NOT 1
              AND NOT EXISTS(SELECT 1 FROM rivals r WHERE r.one IN (x.file1,x.file2,x.file3,x.file4)
                             AND r.other IN (y.file1,y.file2,y.file3,y.file4)))
    ), choices(basis,missing) AS (
        SELECT 'address_selection',sum(endpoint IS NULL) FROM paths WHERE kind='selection'
        HAVING count(endpoint)>0 AND (count(endpoint)<count(*) OR EXISTS(SELECT 1 FROM pairs WHERE kind='selection'))
        UNION ALL
        SELECT 'indexed_table',cell_count-count(DISTINCT cell) FROM paths p
        WHERE kind='table' AND bound_site IS NOT NULL AND cell_count>1 AND cell IS NOT NULL
        GROUP BY source_id,cell_count
        HAVING count(DISTINCT cell)<cell_count OR (count(DISTINCT cell)>1 AND
               EXISTS(SELECT 1 FROM pairs x WHERE x.kind='table' AND x.source_id=p.source_id))
        UNION ALL
        SELECT 'caller_input',NULL FROM paths p WHERE kind='parameter' AND argument_kind IN ('address','selection')
        GROUP BY source_id HAVING (count(DISTINCT argument_image)>1 OR count(DISTINCT argument_site)>1 OR
                                   max(argument_kind='selection')) AND
            EXISTS(SELECT 1 FROM pairs x WHERE x.kind='parameter' AND x.source_id=p.source_id)
        UNION ALL
        SELECT 'caller_input',NULL FROM pairs WHERE kind='input'
        UNION ALL
        SELECT 'receiver_slot',NULL FROM tables t GROUP BY source_id
        HAVING count(DISTINCT table_evidence_id)>1 AND
            EXISTS(SELECT 1 FROM pairs x WHERE x.kind='virtual' AND x.source_id=t.source_id)
    )
    SELECT basis AS choice_basis,max(missing) AS unknown_arms FROM choices
    GROUP BY basis ORDER BY basis
)sql";

// Each import that a site can reach and the bodies its providers give it. Two
// slots that name the same function ask for the same thing. SQLite computes a view
// of several tables in full when it is the right side of a LEFT JOIN, so look up
// the bodies of this site's imports first.
constexpr auto imported_arms = R"sql(
    WITH targets AS MATERIALIZED (
        SELECT x.source_id,x.evidence_id,x.write_id,x.argument_id,x.type_evidence_id,x.operand_site,
               x.table_evidence_id,x.import_id,
               lower(coalesce(s.library,''))||'!'||coalesce(nullif(s.name,''),'#'||s.ordinal) AS asked
        FROM external_target x JOIN import_slot s ON s.evidence_id=x.import_id
        WHERE x.image_id=:image_id AND x.site=:site
    ), bound AS MATERIALIZED (
        SELECT b.import_id,b.body_id,b.module_image_id
        FROM (SELECT DISTINCT import_id FROM targets) t
        CROSS JOIN import_body b ON b.import_id=t.import_id
    )
    SELECT x.source_id,x.evidence_id,x.write_id,x.argument_id,x.type_evidence_id,x.operand_site,
           x.table_evidence_id,x.asked,b.body_id,b.module_image_id AS module_image
    FROM targets x LEFT JOIN bound b ON b.import_id=x.import_id
)sql";
constexpr auto no_imported_arms = R"sql(
    SELECT NULL AS source_id,NULL AS evidence_id,NULL AS write_id,NULL AS argument_id,NULL AS type_evidence_id,
           NULL AS operand_site,NULL AS table_evidence_id,NULL AS asked,NULL AS body_id,NULL AS module_image WHERE 0
)sql";

// Imported functions that no supplied module gives a body, once per function.
constexpr auto unbound_externals = R"sql(
    SELECT x.source_id,x.evidence_id,x.write_id,x.argument_id,x.type_evidence_id,x.operand_site,x.table_evidence_id,
           lower(coalesce(s.library,''))||'!'||coalesce(nullif(s.name,''),'#'||s.ordinal) AS endpoint
    FROM external_target x JOIN import_slot s ON s.evidence_id=x.import_id
    WHERE x.image_id=:image_id AND x.site=:site
      AND NOT EXISTS(SELECT 1 FROM import_body b WHERE b.import_id=x.import_id)
)sql";

bool externals_recorded(sqlite3* db) {
    return Statement(db, "SELECT 1 FROM sqlite_schema WHERE name='external_target'").next();
}

struct CallFlow {
    CallFlow(sqlite3* db, bool edge, bool answers, bool arms)
        : proof(db, std::format(R"sql(
            SELECT status AS proof_status,reason AS proof_reason,{1}
                   CASE WHEN status='exact' THEN 'exact'
                        WHEN EXISTS(SELECT 1 FROM call_destination
                                    WHERE image_id=:image_id AND site=:site) THEN 'inferred'
                        WHEN {0} THEN 'external'
                        ELSE 'unresolved' END AS flow_status
            FROM call_answer WHERE image_id=:image_id AND site=:site)sql",
                                externals_recorded(db) ? crosses_import : ":import_id IS NOT NULL",
                                answers ? "" : "proof_kind,assumptions,")),
          choices(db, std::format(site_choices,
                                  externals_recorded(db) ? imported_arms : no_imported_arms)),
          pointers(
              db, std::format(
                      R"sql(
            SELECT p.evidence_id AS source_id,p.kind AS source_kind,p.definition,p.value,
                   p.position,p.displacement,p.base,p.last,p.stride,p.bound_site,x.cell_count,
                   {} t.origin_id,t.write_id,t.argument_id,t.object_id,t.setter_id,
                   t.kind,t.raw_target,t.target,b.image_id AS target_image_id,t.body_id,
                   w.image_id AS write_image_id,w.entry AS write_entry,w.site AS write_site,
                   a.image_id AS argument_image_id,
                   a.site AS argument_site,a.position AS argument_position,
                   o.image_id AS object_image_id,o.site AS object_site,o.position AS object_position,
                   n.image_id AS setter_image_id,n.site AS setter_site,
                   u.image_id AS data_slot_image_id,u.site AS data_slot,
                   CASE WHEN p.kind='selection' AND p.value IS NULL THEN 'unknown_arm'{}
                        WHEN t.body_id IS NULL THEN 'target_not_identified' END AS path_gap
            FROM pointer_fact p
            LEFT JOIN pointer_extent x ON x.source_id=p.evidence_id
            {} LEFT JOIN pointer_target t ON t.image_id=p.image_id AND t.site=p.site AND t.source_id=p.evidence_id
            LEFT JOIN body b ON b.id=t.body_id
            LEFT JOIN pointer_fact w ON w.evidence_id=t.write_id
            LEFT JOIN pointer_fact a ON a.evidence_id=t.argument_id
            LEFT JOIN pointer_fact o ON o.evidence_id=t.object_id
            LEFT JOIN pointer_fact n ON n.evidence_id=t.setter_id
            LEFT JOIN address_use u ON u.evidence_id=t.origin_id
            WHERE p.role='source' AND p.image_id=:image_id AND p.site=:site
              AND (t.body_id IS NOT NULL OR p.kind='selection') {}
            ORDER BY p.evidence_id,t.origin_id,t.body_id,t.write_id,t.argument_id,t.object_id,t.setter_id)sql",
                      arms ? "s.selector_site,s.operation,s.taken,"
                           : "NULL AS selector_site,NULL AS operation,NULL AS taken,",
                      externals_recorded(db)
                          ? " WHEN t.body_id IS NULL AND EXISTS(SELECT 1 FROM external_candidate e "
                            "WHERE e.image_id=p.image_id AND e.site=p.site AND "
                            "e.source_id=p.evidence_id) THEN 'external_target'"
                          : "",
                      arms ? "LEFT JOIN pointer_arm s ON s.source_id=p.evidence_id" : "",
                      edge ? "AND (t.body_id=:target_body_id OR t.body_id IS NULL)" : "")),
          receivers(db, std::format(R"sql(
            SELECT v.*,d.instance_id AS type_instance_id,o.vfptr_load,o.slot_load,o.spill,
                   r.selector_site,CASE WHEN r.selector_site IS NOT NULL THEN r.taken END AS taken,
                   r.constructor_site,r.constructor_body,r.store_site
            FROM virtual_target v CROSS JOIN debug_signature d ON d.evidence_id=v.type_evidence_id
            CROSS JOIN call_operand o ON o.image_id=v.image_id AND o.site=v.operand_site
            LEFT JOIN receiver_store r USING(image_id,site,table_evidence_id)
            WHERE v.image_id=:image_id AND v.site=:site {}
            ORDER BY v.type_evidence_id,v.operand_site,v.table_evidence_id,v.slot_evidence_id,
                     v.body_id,v.receiver_offset,r.constructor_site,r.store_site)sql",
                                    edge ? "AND v.body_id=:target_body_id" : "")) {
        if (Statement(db, "SELECT 1 FROM sqlite_schema WHERE name='unlisted_vtable'").next())
            missing_table.emplace(db, R"sql(
                SELECT 1 FROM virtual_source s JOIN virtual_set g USING(set_id)
                WHERE s.image_id=:image_id AND s.site=:site AND g.missing_table
                  AND NOT EXISTS(SELECT 1 FROM receiver_store r WHERE r.image_id=s.image_id AND r.site=s.site)
                LIMIT 1)sql");
        if (Statement(db, "SELECT 1 FROM pragma_table_info('virtual_set') WHERE name='enclosing'")
                .next())
            limits.emplace(db, R"sql(
                SELECT s.type_evidence_id,g.identity AS declared_class,g.enclosing AS enclosing_class,
                       g.table_count,g.excluded_tables
                FROM virtual_source s JOIN virtual_set g USING(set_id)
                WHERE s.image_id=:image_id AND s.site=:site AND g.enclosing<>''
                ORDER BY s.type_evidence_id)sql");
        if (externals_recorded(db))
            pure_slot.emplace(db, R"sql(
                SELECT 1 FROM virtual_source s JOIN virtual_import v USING(set_id)
                WHERE s.image_id=:image_id AND s.site=:site AND v.pure_virtual
                  AND NOT EXISTS(SELECT 1 FROM receiver_store r WHERE r.image_id=s.image_id AND r.site=s.site)
                LIMIT 1)sql");
        // A walk asks once per edge, so classify only the providers that it keeps.
        if (externals_recorded(db))
            externals.emplace(db, std::format(R"sql(
                WITH targets AS MATERIALIZED (
                    SELECT x.kind,x.import_id,s.image_id AS import_image_id,s.library,s.name AS import_name,
                           s.ordinal,s.delay_load,s.slot AS iat_slot,x.stub,x.evidence_id,x.source_id,
                           x.write_id,x.argument_id,x.type_evidence_id,x.operand_site,x.table_image_id,
                           x.class_rva,x.receiver_offset,x.address_point,x.table_evidence_id
                    FROM external_target x JOIN import_slot s ON s.evidence_id=x.import_id
                    WHERE x.image_id=:image_id AND x.site=:site
                ), bound AS MATERIALIZED (
                    SELECT b.import_id,b.body_id,b.target_image_id,b.target,b.export_id
                    FROM (SELECT DISTINCT import_id FROM targets) t
                    CROSS JOIN import_body b ON b.import_id=t.import_id
                )
                SELECT x.kind,x.import_id,x.import_image_id,x.library,x.import_name,
                       x.ordinal,x.delay_load,x.iat_slot,x.stub,x.evidence_id,x.source_id,
                       x.write_id,x.argument_id,x.type_evidence_id,x.operand_site,x.table_image_id,
                       x.class_rva,x.receiver_offset,x.address_point,x.table_evidence_id,
                       (SELECT p.status FROM import_provider p WHERE p.import_id=x.import_id) AS provider_status,
                       b.body_id,b.target_image_id,b.target,b.export_id
                FROM targets x LEFT JOIN bound b ON b.import_id=x.import_id
                {}
                ORDER BY x.library,x.import_name,x.ordinal,x.import_id,x.kind,x.evidence_id,x.source_id,
                         x.type_evidence_id,x.operand_site,x.table_evidence_id,x.receiver_offset,
                         x.write_id,x.argument_id,b.export_id,b.body_id)sql",
                                              edge ? R"sql(WHERE b.body_id=:target_body_id OR
                  EXISTS(SELECT 1 FROM import_slot e WHERE e.evidence_id=:external_import_id
                         AND e.library IS x.library COLLATE NOCASE AND e.name IS x.import_name
                         AND e.ordinal IS x.ordinal))sql"
                                                   : ""));
        if (externals)
            boundary.emplace(db, std::format(R"sql(
                SELECT (SELECT count(DISTINCT endpoint) FROM ({})) AS functions,
                       EXISTS(SELECT 1 FROM external_target WHERE image_id=:image_id AND site=:site) AS crossed)sql",
                                             unbound_externals));
        if (Statement(db, "SELECT 1 FROM sqlite_schema WHERE name='unresolved_receiver'").next()) {
            open_slots.emplace(db, R"sql(
                SELECT count(DISTINCT CASE WHEN table_evidence_id IS NOT NULL
                                      THEN coalesce(slot_evidence_id,table_evidence_id) END) AS unresolved_slot_count,
                       count(DISTINCT CASE WHEN table_evidence_id IS NULL THEN class_name END)
                         AS unrecorded_class_count
                FROM unresolved_receiver WHERE image_id=:image_id AND site=:site)sql");
            if (!edge)
                unresolved.emplace(db, R"sql(
                    SELECT x.reason,x.class_name,x.table_image_id,x.class_rva,x.receiver_offset,x.address_point,
                           x.byte_offset,x.type_evidence_id,x.operand_site,x.table_evidence_id,x.slot_evidence_id,
                           s.slot,s.raw_value,s.symbol,x.target,x.final_target,x.thunk_id,
                           (SELECT json_group_array(spelling) FROM (
                              SELECT DISTINCT n.spelling FROM instance p JOIN definition d ON d.id=p.definition_id
                              JOIN unit u ON u.id=d.unit_id AND u.image_id=x.table_image_id
                              JOIN name n ON n.definition_id=p.definition_id AND n.kind='linkage'
                              WHERE p.kind='public' AND p.body_id IS NULL
                                AND p.start=coalesce(x.final_target,x.target) ORDER BY 1)) AS target_names,
                           x.import_id,i.library,i.name AS import_name,i.ordinal
                    FROM unresolved_receiver x LEFT JOIN slot_record s ON s.evidence_id=x.slot_evidence_id
                    LEFT JOIN import_slot i ON i.evidence_id=x.import_id
                    WHERE x.image_id=:image_id AND x.site=:site
                    ORDER BY x.table_evidence_id IS NULL,x.table_image_id,x.class_name,x.receiver_offset,
                             x.table_evidence_id,x.slot_evidence_id,x.type_evidence_id,x.operand_site,
                             x.reason,x.import_id)sql");
        }
        if (exceptions_recorded(db))
            open_flow.emplace(db, "SELECT start,end,reason,evidence_id FROM open_flow WHERE "
                                  "image_id=:image_id AND start<=:site AND end>:site");
    }

    void append(std::string& json, const Statement& row, CodeProvenance& owners) {
        // Edges for one site are consecutive. Make the same choice visible
        // on every page, but enumerate the fanout only once for the summary.
        if (image != row.value("image_id") || site != row.value("site")) {
            image = row.value("image_id");
            site = row.value("site");
            proof.bind_row(row);
            if (!proof.next())
                throw std::runtime_error("Missing site proof");
            summary = "{";
            proof.append_fields(summary);
            bool crossed = false;
            if (boundary) {
                boundary->bind_row(row);
                boundary->next();
                crossed = boundary->value("crossed") == "1";
                summary += R"(,"external_target_count":)";
                summary += boundary->value("functions");
            }
            summary += !row.is_null("import_id") || crossed ? R"(,"external_boundary":true)"
                                                            : R"(,"external_boundary":false)";
            bool choice = false;
            if (row.value("resolution") == "candidates" || crossed)
                choice = choices.append_related(summary, "choices", row);
            else
                summary += R"(,"choices":[])";
            summary += choice ? R"(,"runtime_choice":true)" : R"(,"runtime_choice":false)";
            if (missing_table) {
                missing_table->bind_row(row);
                summary += missing_table->next() ? R"(,"receiver_table_missing":true)"
                                                 : R"(,"receiver_table_missing":false)";
            }
            if (limits)
                limits->append_related(summary, "receiver_limits", row);
            if (pure_slot) {
                pure_slot->bind_row(row);
                summary += pure_slot->next() ? R"(,"pure_virtual_slot":true)"
                                             : R"(,"pure_virtual_slot":false)";
            }
            if (open_slots) {
                open_slots->bind_row(row);
                open_slots->next();
                open_slots->append_fields(summary);
            }
            if (open_flow)
                open_flow->append_related(summary, "open_flow", row);
        }
        json += ',';
        json.append(summary, 1);
        pointers.append_related(json, "pointer_paths", row, &owners);
        receivers.append_related(json, "receiver_paths", row, &owners);
        if (externals)
            externals->append_related(json, "external_targets", row);
        if (unresolved)
            unresolved->append_related(json, "unresolved_receivers", row);
    }

    static constexpr auto crosses_import = R"sql((
        EXISTS(SELECT 1 FROM call_site WHERE image_id=:image_id AND site=:site AND import_id IS NOT NULL)
        OR EXISTS(SELECT 1 FROM external_target WHERE image_id=:image_id AND site=:site)))sql";
    Statement proof, choices, pointers, receivers;
    std::optional<Statement> missing_table, limits, pure_slot, open_slots, open_flow, externals,
        unresolved, boundary;
    std::string image, site, summary;
};

bool loader_contexts(sqlite3* db) {
    return Statement(db, "SELECT 1 FROM sqlite_schema WHERE name='loader_context'").next() &&
           Statement(db, "SELECT 1 FROM loader_context").next();
}

struct ProviderDetails {
    explicit ProviderDetails(sqlite3* db)
        : candidates(db, R"sql(
            SELECT * FROM loader_candidate WHERE import_id=:import_id
              AND (context_id IS NULL OR context_id=:context_id)
            ORDER BY context_id,stage,position,image_id)sql"),
          hops(db, "SELECT * FROM loader_hop WHERE context_id=:context_id AND "
                   "import_id=:import_id ORDER BY hop") {}

    void append(std::string& json, const Statement& row) {
        json += R"(,"runtime_proof":false,"exhaustive":false)";
        candidates.append_related(json, "candidates", row);
        hops.append_related(json, "hops", row);
    }

    Statement candidates, hops;
};

struct CallDetails {
    explicit CallDetails(sqlite3* db, bool edge = false, bool answers = false)
        : callers(db, std::format(R"sql(
            SELECT t.body_id,i.id AS instance_id,i.definition_id,n.spelling,n.kind,i.evidence_id
            FROM transfer_body t LEFT JOIN instance i ON i.body_id=t.body_id AND i.kind<>'inline'
            LEFT JOIN name n ON n.definition_id=i.definition_id
            WHERE t.image_id=:image_id AND t.site=:site AND t.role='caller' {}
            ORDER BY 1,2,4,5)sql",
                                  edge ? "AND t.body_id=:source_body_id" : "")),
          targets(db, std::format(R"sql(
            SELECT a.body_id,a.kind AS evidence_kind,a.evidence_id,a.type_evidence_id,i.definition_id,
                   n.kind AS name_kind,n.spelling,b.image_id AS target_image_id
            FROM call_target a JOIN body b ON b.id=a.body_id
            LEFT JOIN instance i ON i.body_id=a.body_id AND i.kind<>'inline'
            LEFT JOIN name n ON n.definition_id=i.definition_id
            WHERE a.image_id=:image_id AND a.site=:site {} ORDER BY 1,2,3,4,5,6,7)sql",
                                  edge ? "AND a.body_id=:target_body_id" : "")),
          aliases(db, std::format(
                          R"sql(
            WITH owners(role,body_id) AS ({})
            SELECT o.role,a.* FROM owners o CROSS JOIN entry_alias a USING(body_id)
            ORDER BY o.role,a.body_id,a.instance_id,a.spelling)sql",
                          edge ? "VALUES ('caller',:source_body_id),('target',:target_body_id)"
                               : R"sql(
                SELECT 'caller',body_id FROM transfer_body
                WHERE image_id=:image_id AND site=:site AND role='caller'
                UNION SELECT 'target',body_id FROM call_target
                WHERE image_id=:image_id AND site=:site)sql")),
          types(db, "SELECT * FROM site_type WHERE image_id=:image_id AND site=:site ORDER BY "
                    "evidence_id"),
          source(
              db,
              "SELECT * FROM call_source WHERE image_id=:image_id AND site=:site ORDER BY line_id"),
          frames(db, "SELECT * FROM call_inline WHERE image_id=:image_id AND site=:site ORDER BY "
                     "instance_id"),
          hop(db, "SELECT * FROM thunk WHERE start=?1 AND image_id=?2") {
        Statement available(db, "SELECT 1 FROM sqlite_schema WHERE name='pointer_fact'");
        if (available.next()) {
            arguments.emplace(db, "SELECT * FROM call_argument WHERE image_id=:image_id AND "
                                  "site=:site ORDER BY position,evidence_id");
            if (Statement(db, "SELECT 1 FROM sqlite_schema WHERE name='stack_argument'").next())
                stack.emplace(db, "SELECT * FROM stack_argument WHERE image_id=:image_id AND "
                                  "site=:site ORDER BY location_index,evidence_id");
            sources.emplace(db, "SELECT * FROM pointer_source WHERE image_id=:image_id AND "
                                "site=:site ORDER BY evidence_id");
        }
        if (Statement(db, "SELECT 1 FROM sqlite_schema WHERE name='virtual_source'").next())
            flow.emplace(
                db, edge, answers,
                Statement(db, "SELECT 1 FROM sqlite_schema WHERE name='pointer_arm'").next());
        if (exceptions_recorded(db))
            handled.emplace(db, std::format(R"sql(
                SELECT x.* FROM transfer_body t CROSS JOIN exception_transfer x
                  ON x.image_id=t.image_id AND x.target_body_id=t.body_id
                WHERE t.image_id=:image_id AND t.site=:site AND t.role='caller' {}
                ORDER BY x.target_body_id,x.function,x.kind,x.metadata)sql",
                                            edge ? "AND t.body_id=:source_body_id" : ""));
        if (answers) {
            if (loader_contexts(db))
                providers.emplace(db, R"sql(
                    SELECT * FROM loader_answer WHERE context_id IS NOT NULL AND import_id IN (
                      SELECT import_id FROM call_site WHERE image_id=:image_id AND site=:site
                      UNION SELECT import_id FROM external_target
                      WHERE image_id=:image_id AND site=:site)
                    ORDER BY import_id,context_id)sql");
            if (Statement(db, "SELECT 1 FROM sqlite_schema WHERE name='argument_signature'")
                    .next()) {
                const bool adjusted =
                    Statement(db, "SELECT 1 FROM pragma_table_info('debug_signature') "
                                  "WHERE name='receiver_adjustment'")
                        .next();
                signatures.emplace(db, std::format(R"sql(
                    SELECT a.signature_id,a.signature_basis,s.type_id,s.convention,s.parameter_count,
                           s.variadic,s.member,s.implicit_receiver{},s.return_type
                    FROM argument_signature a JOIN debug_signature s ON s.evidence_id=a.signature_id
                    WHERE a.image_id=:image_id AND a.site=:site ORDER BY a.signature_id)sql",
                                                   adjusted ? ",s.receiver_adjustment" : ""));
                inputs.emplace(db, "SELECT * FROM abi_input WHERE image_id=:image_id AND "
                                   "site=:site ORDER BY bank,location_index");
                actuals.emplace(db, "SELECT * FROM actual_argument WHERE image_id=:image_id AND "
                                    "site=:site ORDER BY signature_id,ordinal");
                escapes.emplace(
                    db, "SELECT * FROM argument_escape WHERE image_id=:image_id AND "
                        "site=:site ORDER BY position,argument_id,effect,via_id,witness_id");
            }
            contexts.emplace(db, "SELECT * FROM context_answer WHERE image_id=:image_id AND "
                                 "site=:site ORDER BY context_id,owner_id");
            destinations.emplace(db, "SELECT * FROM context_destination WHERE image_id=:image_id "
                                     "AND site=:site ORDER BY context_id,owner_id,body_id,kind,"
                                     "evidence_id,type_evidence_id");
            lines.emplace(db, "SELECT * FROM context_source WHERE image_id=:image_id AND "
                              "site=:site ORDER BY context_id,owner_id,line_id,object_id");
        }
    }

    void append_thunks(std::string& json, const Statement& row) {
        member(json, "thunks");
        json += '[';
        if (!row.is_null("first_thunk")) {
            // The (image_id,start) key has at most one successor. Emit in traversal
            // order, not the order in which SQLite happens to return a recursive set.
            std::unordered_set<std::string> seen;
            std::string start(row.value("first_thunk"));
            while (seen.insert(start).second) {
                hop.restart(start);
                hop.bind(2, row.value("image_id"));
                if (!hop.next())
                    break;
                if (json.back() != '[')
                    json += ',';
                json += '{';
                hop.append_fields(json);
                json += '}';
                if (hop.is_null("next_target"))
                    break;
                start = hop.value("next_target");
            }
        }
        json += ']';
    }

    void append(std::string& json, const Statement& row, CodeProvenance& owners) {
        callers.append_related(json, "callers", row, &owners);
        targets.append_related(json, "targets", row, &owners);
        aliases.append_related(json, "entry_aliases", row, &owners);
        types.append_related(json, "site_types", row);
        source.append_related(json, "source", row);
        frames.append_related(json, "innermost", row, &owners);
        append_thunks(json, row);
        if (handled)
            handled->append_related(json, "exception_parents", row);
        if (flow)
            flow->append(json, row, owners);
        if (arguments) {
            arguments->append_related(json, "argument_registers", row);
            if (stack)
                stack->append_related(json, "stack_argument_paths", row);
            sources->append_related(json, "pointer_sources", row);
        }
        if (signatures) {
            if (!signatures->append_related(json, "argument_signatures", row))
                put(json, "argument_gap", "missing_signature");
            inputs->append_related(json, "abi_inputs", row);
            actuals->append_related(json, "actual_arguments", row);
            escapes->append_related(json, "argument_escapes", row);
        }
        if (contexts) {
            contexts->append_related(json, "contexts", row, &owners);
            destinations->append_related(json, "context_destinations", row, &owners);
            lines->append_related(json, "context_sources", row);
        }
        if (providers)
            providers->append_related(json, "loader_predictions", row);
    }

    Statement callers, targets, aliases, types, source, frames, hop;
    std::optional<CallFlow> flow;
    std::optional<Statement> arguments, stack, sources, contexts, destinations, lines;
    std::optional<Statement> signatures, inputs, actuals, escapes, handled, providers;
};

std::string selected_bodies(const Fields& fields) {
    std::string selected = "SELECT b.id,b.image_id FROM body b WHERE 1";
    if (text(fields, "scope") != "build")
        selected += " AND b.image_id=:scope";
    if (fields.contains("body_id"))
        selected += " AND b.id=:body_id";
    if (fields.contains("rva"))
        selected += " AND b.id IN (SELECT body_id FROM body_range WHERE start=:rva)";
    if (fields.contains("name"))
        selected +=
            " AND b.id IN (SELECT i.body_id FROM name n JOIN instance i USING(definition_id) "
            "WHERE n.spelling=:name AND i.kind<>'inline' "
            "UNION SELECT body_id FROM entry_alias WHERE spelling=:name)";
    return selected;
}

bool valid_rva(std::string_view value) {
    return value.size() == 16 && value.find_first_not_of("0123456789abcdef") == value.npos;
}

Plan path_plan(sqlite3* db, const Fields& fields, bool callbacks) {
    const bool registration = fields.contains("registration_site");
    if ((registration && !callbacks) || registration == fields.contains("site") ||
        !valid_rva(text(fields, registration ? "registration_site" : "site")))
        throw std::invalid_argument(callbacks ? "Expected a hex16 site or registration_site"
                                              : "Expected a hex16 site");
    for (const auto& [key, value] : fields) {
        if (key == "limit" && value.as_i64().value_or(0) > 0)
            continue;
        if (!value.as_string() || value.as_string()->empty())
            throw std::invalid_argument("Expected a nonempty string: " + key);
        if (key != "request" && key != "question" && key != "scope" && key != "site" &&
            key != "registration_site" && key != "continuation" &&
            !(key == "gap_detail" && *value.as_string() == "grouped"))
            throw std::invalid_argument("Unsupported selector: " + key);
    }
    const auto view = callbacks ? "callback_invocation" : "virtual_target";
    if (!Statement(db, std::format("SELECT 1 FROM sqlite_schema WHERE name='{}'", view)).next())
        throw std::invalid_argument("Path evidence unavailable in this index; re-export it");
    auto sql = std::format("SELECT *,'matched' AS status FROM {} WHERE ", view);
    sql += registration ? "registration_site=:registration_site" : "site=:site";
    if (text(fields, "scope") != "build")
        sql += registration ? " AND registration_image_id=:scope" : " AND image_id=:scope";
    if (callbacks)
        return {
            sql, "callback_invocation",
            " ORDER BY "
            "image_id,site,source_id,origin_id,body_id,write_id,argument_id,object_id,setter_id"};
    return {sql, "virtual_path",
            " ORDER BY image_id,site,type_evidence_id,operand_site,table_evidence_id,"
            "slot_evidence_id,body_id,receiver_offset"};
}

Plan call_plan(const Fields& fields, std::string_view question, bool extents = false) {
    const bool slots = question == "slots-of-class";
    const bool uses = question == "address-uses-of";
    const bool writes = question == "pointer-writes";
    const bool answers = question == "call-targets";
    const bool sites = question == "candidates-for-site" || answers || writes;
    const bool incoming = question == "callers-of";
    std::string sql = slots  ? "SELECT a.*,'matched' AS status FROM vtable_slot a "
                      : uses ? "SELECT a.*,'matched' AS status FROM address_taken a "
                             : R"sql(SELECT a.*,t.base_register,t.index_register,t.displacement,
                                     t.loaded_slot,t.resolution AS operand,
                                     CASE WHEN a.resolution IN ('unresolved','unresolved_thunk','ambiguous_import')
                                     THEN 'unknown' ELSE 'matched' END AS status FROM )sql";
    if (answers) {
        sql = R"sql(SELECT a.*,t.base_register,t.index_register,t.displacement,
                           t.loaded_slot,t.resolution AS operand,s.status,s.reason,s.assumptions,s.proof_kind
                    FROM call a JOIN transfer t USING(image_id,site)
                    JOIN call_answer s USING(image_id,site) )sql";
    } else if (writes) {
        sql = std::format(
            R"sql(SELECT a.*,t.raw_target,t.target,t.body_id,t.origin_id,t.write_id,t.argument_id,
                          t.object_id,t.setter_id,w.image_id AS write_image_id,
                          w.site AS write_site,w.kind AS write_kind,
                          w.source_position AS written_parameter,
                          r.image_id AS argument_image_id,r.site AS argument_site,
                          r.position AS argument_position,u.image_id AS data_slot_image_id,
                          u.site AS data_slot,{}
                          CASE WHEN t.body_id IS NULL THEN 'unknown' ELSE 'matched' END AS status,
                          CASE WHEN t.body_id IS NULL THEN 'no_supported_value_path'
                               {}
                               ELSE 'other_writes_not_excluded' END AS reason
                   FROM pointer_source a LEFT JOIN pointer_target t
                     ON t.image_id=a.image_id AND t.site=a.site AND t.source_id=a.evidence_id
                   LEFT JOIN pointer_fact w ON w.evidence_id=t.write_id
                   LEFT JOIN pointer_fact r ON r.evidence_id=t.argument_id
                   LEFT JOIN address_use u ON u.evidence_id=t.origin_id {} )sql",
            extents ? "x.section,x.file_start,x.cell_count,x.reason AS extent_reason," : "",
            extents ? "WHEN s.status IN ('exact','closed') THEN NULL" : "",
            extents ? "JOIN call_answer s ON s.image_id=a.image_id AND s.site=a.site "
                      "LEFT JOIN pointer_extent x ON x.source_id=a.evidence_id"
                    : "");
    } else if (!slots && !uses) {
        if (incoming)
            sql += "incoming x CROSS JOIN call a USING(image_id,site) ";
        else
            sql += "call a ";
        sql += "JOIN transfer t USING(image_id,site) ";
    }
    // For callers-of the scope selects the callee, not the image of its callers.
    sql += incoming || text(fields, "scope") == "build" ? "WHERE 1" : "WHERE a.image_id=:scope";
    for (const auto& [key, value] : fields) {
        if (key == "line" || key == "limit") {
            if (value.as_i64().value_or(0) < 1 || (key == "line" && !sites))
                throw std::invalid_argument("Invalid numeric selector: " + key);
            continue;
        }
        if (!value.as_string() || value.as_string()->empty())
            throw std::invalid_argument("Expected a nonempty string: " + key);
        if (key == "request" || key == "question" || key == "scope" || key == "continuation" ||
            (key == "gap_detail" && *value.as_string() == "grouped"))
            continue;
        if (slots && key == "class_rva" && valid_rva(*value.as_string()))
            sql += " AND a.class_rva=:class_rva";
        else if (slots && key == "class_name")
            sql += " AND a.raw_name IN "
                   "(:class_name,'.?AV'||:class_name||'@@','.?AU'||:class_name||'@@')";
        else if (sites && key == "site" && valid_rva(*value.as_string()))
            sql += " AND a.site=:site";
        else if (sites && (key == "path" || key == "digest"))
            continue;
        else if (!sites && !slots &&
                 (key == "body_id" || key == "name" ||
                  (key == "rva" && valid_rva(*value.as_string()))))
            continue;
        else
            throw std::invalid_argument("Unsupported selector: " + key);
    }
    if (sites) {
        const bool by_source = fields.contains("path") || fields.contains("digest");
        if ((!fields.contains("site") && !by_source) || by_source != fields.contains("line"))
            throw std::invalid_argument("Expected site or source path/digest and line");
        if (by_source) {
            sql += " AND (a.image_id,a.site) IN (SELECT image_id,site FROM call_source "
                   "WHERE line<=:line AND end_line>=:line";
            if (fields.contains("path"))
                sql += " AND (path=:path OR mapped_path=:path)";
            if (fields.contains("digest"))
                sql += " AND digest=:digest";
            sql += ")";
        }
    } else if (slots) {
        if (!fields.contains("class_name") && !fields.contains("class_rva"))
            throw std::invalid_argument("Expected class_name or class_rva");
    } else {
        if (!fields.contains("name") && !fields.contains("body_id") && !fields.contains("rva"))
            throw std::invalid_argument("Expected name, body_id or rva");
        auto selected = "WITH selected AS MATERIALIZED (" + selected_bodies(fields);
        if (incoming)
            selected += R"sql(), incoming AS MATERIALIZED (
                SELECT c.image_id,c.site FROM selected b CROSS JOIN body_range r ON r.body_id=b.id
                CROSS JOIN call_site c INDEXED BY calls_by_target
                    ON c.image_id=b.image_id AND c.target=r.start
                UNION SELECT image_id,site FROM call_candidate WHERE body_id IN (SELECT id FROM selected))sql";
        sql = selected + ") " + sql;
        if (uses)
            sql += R"sql( AND a.body_id IN (SELECT id FROM selected)
                AND (a.image_id,a.target) IN (SELECT b.image_id,r.start FROM selected b
                    CROSS JOIN body_range r ON r.body_id=b.id))sql";
        else if (!incoming)
            sql += " AND (a.image_id,a.site) IN (SELECT image_id,site FROM transfer_body WHERE "
                   "role='caller' AND body_id IN (SELECT id FROM selected))";
    }
    if (slots)
        return {sql, "vtable_slot",
                " ORDER BY a.image_id,a.address_point,a.slot_index,a.evidence_id,a.body_id"};
    if (uses)
        return {sql, "address_taken", " ORDER BY a.image_id,a.site,a.evidence_id,a.body_id"};
    if (writes)
        return {sql, "pointer_write",
                " ORDER BY a.image_id,a.site,a.evidence_id,t.origin_id,"
                "t.body_id,t.write_id,t.argument_id,t.object_id,t.setter_id"};
    return {sql, "call", " ORDER BY a.image_id,a.site"};
}

Plan evidence_plan(const Fields& fields, std::string_view question) {
    const bool roots = question == "roots";
    const bool census = question == "no-other-callers";
    std::string sql = roots    ? "SELECT a.*,'matched' AS status FROM function_root a"
                      : census ? "SELECT a.*,CASE WHEN a.no_other_callers THEN 'matched' ELSE "
                                 "'unknown' END AS status FROM caller_census a"
                               : "SELECT a.*,CASE WHEN a.state='no_body_found' THEN 'unknown' "
                                 "ELSE 'matched' END AS status FROM function_state a";
    sql += " WHERE (:scope='build' OR a.image_id=:scope)";
    bool selected = false;
    for (const auto& [key, value] : fields) {
        if (key == "limit" && value.as_i64().value_or(0) > 0)
            continue;
        if (!value.as_string() || value.as_string()->empty())
            throw std::invalid_argument("Expected a nonempty string: " + key);
        if (key == "request" || key == "question" || key == "scope" || key == "continuation" ||
            (key == "gap_detail" && *value.as_string() == "grouped"))
            continue;
        if (key == "body_id")
            sql += " AND a.body_id=:body_id";
        else if (roots && key == "kind")
            sql += " AND a.kind=:kind";
        else if (!roots && !census && key == "definition_id")
            sql += " AND a.definition_id=:definition_id";
        else if (key == "name" && !roots && !census)
            sql +=
                R"sql( AND (a.definition_id IN (SELECT definition_id FROM name WHERE spelling=:name)
                        OR (a.state='import' AND a.evidence_id IN (
                            SELECT evidence_id FROM import_slot WHERE name=:name))
                        OR (a.state='thunk' AND a.evidence_id IN (
                            SELECT evidence_id FROM debug_thunk WHERE name=:name))))sql";
        else if (key == "name" || (census && key == "rva" && valid_rva(*value.as_string())))
            continue;
        else
            throw std::invalid_argument("Unsupported selector: " + key);
        selected = true;
    }
    if (census || (roots && fields.contains("name"))) {
        if (!fields.contains("name") && !fields.contains("body_id") && !fields.contains("rva"))
            throw std::invalid_argument("Expected name, body_id or rva");
        const auto bodies = "SELECT id FROM (" + selected_bodies(fields) + ")";
        sql += roots ? " AND (a.name=:name OR a.body_id IN (" + bodies + "))"
                     : " AND a.body_id IN (" + bodies + ")";
    } else if (!roots && !selected) {
        throw std::invalid_argument("Expected name, body_id or definition_id");
    }
    if (roots)
        return {sql, "root", " ORDER BY a.image_id,a.kind,a.target,a.site,a.body_id,a.evidence_id"};
    if (census)
        return {sql, "caller_census", " ORDER BY a.image_id,a.body_id"};
    return {sql, "function_state",
            " ORDER BY a.image_id,a.definition_id,a.body_id,a.state,a.evidence_id"};
}

Plan function_plan(const Fields& fields, bool walk) {
    for (const auto& [key, value] : fields) {
        if (key == "limit" || (walk && key == "depth")) {
            if (value.as_i64().value_or(0) <= 0)
                throw std::invalid_argument("Expected a positive integer: " + key);
        } else if (!value.as_string() || value.as_string()->empty()) {
            throw std::invalid_argument("Expected a nonempty string: " + key);
        } else if (key != "request" && key != "question" && key != "scope" && key != "name" &&
                   key != "body_id" && key != "continuation" && !(walk && key == "direction") &&
                   !(key == "gap_detail" && *value.as_string() == "grouped")) {
            throw std::invalid_argument("Unsupported selector: " + key);
        }
    }
    if (fields.contains("name") == fields.contains("body_id"))
        throw std::invalid_argument("Expected exactly one of name or body_id");
    if (!walk)
        return lookup_function(fields.contains("name"));
    const auto direction = text(fields, "direction");
    if (!fields.contains("depth") || (direction != "callers" && direction != "callees"))
        throw std::invalid_argument("Expected direction callers or callees and a positive depth");
    return {selected_bodies(fields), "call", " ORDER BY b.image_id,b.id"};
}

Plan symbol_plan(sqlite3* db, const Fields& fields) {
    const bool types = text(fields, "question") == "type-detail";
    const bool flow = text(fields, "question") == "value-flow";
    const bool census = text(fields, "question") == "unresolved-sites";
    if (text(fields, "scope") == "build")
        throw std::invalid_argument("PDB queries require one image scope");
    if (flow && text(fields, "local").empty())
        throw std::invalid_argument("value-flow requires a local or parameter name");
    std::string hits;
    for (const auto& [key, value] : fields) {
        if (flow && key == "depth") {
            const auto depth = value.as_i64().value_or(0);
            if (depth < 1 || depth > 8)
                throw std::invalid_argument("Expected depth from 1 to 8 calls");
            continue;
        }
        if (key == "limit" && value.as_i64().value_or(0) > 0)
            continue;
        if (!value.as_string() || value.as_string()->empty())
            throw std::invalid_argument("Expected a nonempty string: " + key);
        if (key == "request" || key == "scope" || key == "question" || key == "continuation" ||
            (key == "gap_detail" && *value.as_string() == "grouped"))
            continue;
        if (census)
            throw std::invalid_argument("Unsupported unresolved-sites field: " + key);
        if (!types && key == "local")
            continue;
        if (!flow && key == (types ? "site" : "rva")) {
            const auto& pc = *value.as_string();
            if (pc.size() != 16 || pc.find_first_not_of("0123456789abcdef") != pc.npos)
                throw std::invalid_argument("Expected a fixed-width lower-case hex RVA");
            continue;
        }
        if (types) {
            if (key != "name" && key != "type_id")
                throw std::invalid_argument("Unsupported type-detail field: " + key);
            continue;
        }
        if (!hits.empty())
            throw std::invalid_argument("Expected exactly one function selector");
        if (key == "name")
            hits = R"sql(SELECT i.id FROM name n CROSS JOIN instance i USING(definition_id)
                WHERE n.spelling=:name UNION SELECT i.id FROM entry_alias a
                CROSS JOIN instance i USING(body_id) WHERE a.spelling=:name AND i.kind='standalone')sql";
        else if (key == "body_id")
            hits = "SELECT id FROM instance WHERE body_id=:body_id AND kind='standalone'";
        else if (key == "definition_id")
            hits = "SELECT id FROM instance WHERE definition_id=:definition_id";
        else if (key == "instance_id")
            hits = "SELECT :instance_id";
        else
            throw std::invalid_argument("Unsupported PDB query field: " + key);
    }
    if (census)
        return {std::string(R"sql(
            SELECT c.image_id,c.site,c.resolution,c.transfer_kind,c.evidence_id,c.caller_body_id,
                   t.resolution AS operand)sql") +
                    (externals_recorded(db)
                         ? ",(SELECT count(DISTINCT import_id) FROM external_target x "
                           "WHERE x.image_id=c.image_id AND x.site=c.site) AS external_targets"
                         : "") +
                    R"sql(
            FROM call c CROSS JOIN transfer t USING(image_id,site)
            WHERE c.image_id=:scope AND c.resolution IN ('unresolved','unresolved_thunk')
        )sql",
                "unresolved_site", " ORDER BY c.site"};
    if (types) {
        if (fields.contains("name") == fields.contains("type_id"))
            throw std::invalid_argument("Expected exactly one of name or type_id");
        return {"SELECT id AS image_id FROM image WHERE id=:scope", "type_detail"};
    }
    if (hits.empty())
        throw std::invalid_argument("Expected name, body_id, definition_id or instance_id");
    auto sql = "WITH hits(id) AS (" + hits + R"sql()
        SELECT e.image_id,i.id AS instance_id,i.definition_id,i.body_id,i.kind,i.parent_id,
               i.start,i.end,i.evidence_id,e.locator,d.source_id,d.line AS definition_line
        FROM hits h CROSS JOIN instance i ON i.id=h.id
        CROSS JOIN evidence e ON e.id=i.evidence_id CROSS JOIN definition d ON d.id=i.definition_id
        WHERE e.image_id=:scope AND e.format='pdb' AND i.kind IN ('standalone','inline'))sql";
    if (fields.contains("rva"))
        sql += " AND i.start<=:rva AND :rva<i.end";
    return {sql, flow ? "value_flow" : "symbol_detail", " ORDER BY i.id"};
}

// Seek only sites for the current body. UNION collapses competing evidence for a
// physical edge, not different targets. CallDetails retains each evidence record.
// An imported function without a recorded body has an edge of its own: its body
// is NULL and external_import_id names one slot that requests it.
constexpr auto outgoing_edges = R"sql(
WITH sites AS MATERIALIZED (
    SELECT c.image_id,c.site,c.target FROM transfer_body p
    CROSS JOIN call_site c USING(image_id,site)
    WHERE p.body_id=?1 AND p.role='caller'
), externals AS MATERIALIZED (
    {}
), edges(image_id,site,source_body_id,target_body_id,external_import_id) AS (
    SELECT s.image_id,s.site,?1,b.body_id,NULL FROM sites s
      CROSS JOIN body_entry b ON b.image_id=s.image_id AND b.entry=s.target
    UNION SELECT image_id,site,?1,body_id,NULL FROM call_candidate
      WHERE (image_id,site) IN (SELECT image_id,site FROM sites)
    UNION SELECT image_id,site,?1,NULL,import_id FROM externals
    UNION SELECT s.image_id,s.site,?1,NULL,NULL FROM sites s
      WHERE NOT EXISTS(SELECT 1 FROM body_entry b WHERE b.image_id=s.image_id AND b.entry=s.target)
        AND NOT EXISTS(SELECT 1 FROM call_candidate c WHERE c.image_id=s.image_id AND c.site=s.site)
        AND NOT EXISTS(SELECT 1 FROM externals x WHERE x.image_id=s.image_id AND x.site=s.site)
)
)sql";
constexpr auto external_edges = R"sql(
    SELECT s.image_id,s.site,min(x.import_id) AS import_id
    FROM sites s CROSS JOIN external_target x ON x.image_id=s.image_id AND x.site=s.site
    CROSS JOIN import_slot i ON i.evidence_id=x.import_id
    WHERE NOT EXISTS(SELECT 1 FROM import_body b WHERE b.import_id=x.import_id)
    GROUP BY s.image_id,s.site,lower(i.library),i.name,i.ordinal
)sql";

constexpr auto incoming_edges = R"sql(
WITH incoming AS (
    SELECT c.image_id,c.site FROM body b CROSS JOIN body_range r ON r.body_id=b.id
    CROSS JOIN call_site c INDEXED BY calls_by_target ON c.image_id=b.image_id AND c.target=r.start
    WHERE b.id=?1
    UNION SELECT image_id,site FROM call_candidate WHERE body_id=?1
), edges(image_id,site,source_body_id,target_body_id,external_import_id) AS (
    SELECT i.image_id,i.site,p.body_id,?1,NULL FROM incoming i LEFT JOIN transfer_body p
      ON p.image_id=i.image_id AND p.site=i.site AND p.role='caller'
)
)sql";

constexpr auto edge_details = R"sql(
SELECT e.image_id,e.site,e.source_body_id,e.target_body_id,a.file_offset,a.kind,a.target,a.slot,
       a.first_thunk,coalesce(a.import_id,e.external_import_id) AS import_id,a.resolution,a.evidence_id,
       a.transfer_kind,a.raw_target,coalesce(a.library,x.library) AS library,
       coalesce(a.import_name,x.name) AS import_name,coalesce(a.ordinal,x.ordinal) AS ordinal,
       a.caller_body_id,e.external_import_id,
       a.target_body_id AS recorded_target_body_id,
       t.base_register,t.index_register,t.displacement,t.loaded_slot,t.resolution AS operand,
       CASE WHEN e.external_import_id IS NOT NULL AND e.source_body_id IS NOT NULL THEN 'candidate'
            WHEN e.source_body_id IS NULL OR (e.target_body_id IS NULL AND a.import_id IS NULL)
                  OR a.resolution IN ('unresolved','unresolved_thunk','ambiguous_import')
            THEN 'unknown'
            WHEN a.transfer_kind IN ('tail_candidate','indirect_tail_candidate')
                  OR a.caller_body_id IS NULL OR a.resolution='candidates'
                  OR e.target_body_id IS NOT a.target_body_id THEN 'candidate'
            ELSE 'definite' END AS confidence
FROM edges e CROSS JOIN call a USING(image_id,site) CROSS JOIN transfer t USING(image_id,site)
LEFT JOIN import_slot x ON x.evidence_id=e.external_import_id
ORDER BY e.image_id,e.site,e.source_body_id,e.target_body_id,lower(x.library),x.name,x.ordinal
)sql";

std::string outgoing(sqlite3* db) {
    return std::format(outgoing_edges,
                       externals_recorded(db)
                           ? external_edges
                           : "SELECT image_id,site,NULL AS import_id FROM sites WHERE 0") +
           edge_details;
}

class FunctionWalk {
  public:
    FunctionWalk(sqlite3* db, const Fields& fields, Statement& roots)
        : direction_(text(fields, "direction")), limit_(*fields.at("depth").as_i64()),
          peer_(direction_ == "callers" ? "source_body_id" : "target_body_id"),
          edges_(db, direction_ == "callers" ? std::string(incoming_edges) + edge_details
                                             : outgoing(db)),
          image_(db, "SELECT image_id FROM body WHERE id=?1") {
        if (exceptions_recorded(db))
            exceptions_.emplace(db,
                                direction_ == "callers"
                                    ? "SELECT * FROM exception_transfer WHERE target_body_id=?1 "
                                      "ORDER BY image_id,function,kind,metadata"
                                    : "SELECT * FROM exception_transfer WHERE source_body_id=?1 "
                                      "ORDER BY image_id,handler,kind,metadata");
        while (roots.next())
            enqueue(roots.value("id"));
    }

    bool next() {
        // The calls of one body come first, then its exception transfers.
        while (depth_ == 0 || !row().next()) {
            if (depth_ != 0 && exceptions_ && !exception_) {
                exception_ = true;
                exceptions_->restart(*body_);
                continue;
            }
            if (frontier_.empty())
                return false;
            std::tie(body_, depth_) = frontier_.front();
            frontier_.pop_front();
            exception_ = false;
            edges_.restart(*body_);
            image_.restart(*body_);
            if (image_.next())
                images_.emplace(image_.value("image_id"));
        }
        if (!row().is_null(peer_))
            enqueue(row().value(peer_));
        return true;
    }

    Statement& row() { return exception_ ? *exceptions_ : edges_; }
    // The row is a transfer by the exception runtime, not a call.
    bool exception() const { return exception_; }
    // Where the calls of a body were looked up so far, including a body that has none.
    const std::set<std::string>& images() const { return images_; }

    void append(std::string& json, bool summary, bool complete = true) const {
        put(json, "direction", direction_);
        member(json, "depth");
        json += std::to_string(summary ? limit_ : depth_);
        if (summary) {
            member(json, "depth_limit_reached");
            json += stopped_ ? "true" : complete ? "false" : "null";
        }
    }

  private:
    void enqueue(std::string_view body) {
        if (depth_ == limit_) {
            if (!stopped_ && !seen_.contains(std::string(body)))
                stopped_ = true;
            return;
        }
        // Only bodies, never paths or edges, are retained. References to set
        // elements remain valid across rehashes. FIFO gives shortest hop depth.
        const auto [it, inserted] = seen_.emplace(body);
        if (inserted)
            frontier_.emplace_back(&*it, depth_ + 1);
    }

    std::string_view direction_;
    std::int64_t limit_;
    std::string_view peer_;
    Statement edges_;
    std::optional<Statement> exceptions_;
    Statement image_;
    std::set<std::string> images_;
    const std::string* body_{};
    bool exception_{};
    std::int64_t depth_{};
    bool stopped_{};
    std::unordered_set<std::string> seen_;
    std::deque<std::pair<const std::string*, std::int64_t>> frontier_;
};

// An unknown end column is not an open-ended range. Reuse the same boundaries when
// deciding whether an existing line association already represents a declaration.
constexpr auto covers_column = R"sql(
    ({1}>0 AND (l.line<{0} OR (l.col>0 AND l.col<={1}))
     AND (l.end_line>{0} OR l.end_col>={1} OR
          (coalesce(l.end_col,0)=0 AND l.line={0} AND l.col={1})))
)sql";

Plan source_plan(const Fields& fields, const std::string& filters) {
    // Keep the selective source predicates in both branches so each can seek directly
    // into the source/line and source/definition indexes, even with pagination.
    auto lines = std::string(associations) + source_rows + image_scope + filters;
    if (fields.contains("line")) {
        lines += " AND l.line<=:line AND coalesce(l.end_line,l.line)>=:line";
        if (fields.contains("col")) {
            lines += " AND " + std::format(covers_column, ":line", ":col");
        }
    } else {
        lines += R"sql( AND (l.id IS NOT NULL OR NOT EXISTS (
            SELECT 1 FROM definition decl WHERE decl.source_id=s.id)))sql";
    }
    if (fields.contains("discriminator")) {
        return {lines + " AND l.discriminator=:discriminator", "source",
                " ORDER BY s.id,l.id,i.id"};
    }

    auto declarations = std::string(associations) + declaration_fields + definition_presence +
                        unproven + declaration_rows + image_scope + filters;
    if (fields.contains("line")) {
        declarations += " AND d.line=:line";
        if (fields.contains("col")) {
            declarations += " AND d.col=:col AND d.col>0";
        }
    }
    declarations += std::format(R"sql(
        AND (i.id IS NULL OR NOT EXISTS (
            SELECT 1 FROM line_instance a JOIN line_span l ON l.id=a.line_id
            WHERE a.instance_id=i.id AND l.source_id=s.id
              AND (coalesce(d.line,0)=0 OR
                   (l.line<=d.line AND coalesce(l.end_line,l.line)>=d.line
                    AND (coalesce(d.col,0)=0 OR {})))
        ))
    )sql",
                                std::format(covers_column, "d.line", "d.col"));
    return {lines + " UNION ALL " + declarations, "source",
            " ORDER BY source_id,line_id,instance_id,definition_id"};
}

Plan plan(sqlite3* db, const Fields& fields, bool functions) {
    const auto question = text(fields, "question");
    const bool by_definition = fields.contains("definition_id") || fields.contains("name") ||
                               fields.contains("compiler_id") || fields.contains("id");
    const bool source =
        question == "lookup-source" || (question == "explain-presence" && !by_definition);
    const bool definition =
        question == "lookup-definition" || (question == "explain-presence" && by_definition);
    if (text(fields, "request").empty() || question.empty() || text(fields, "scope").empty()) {
        throw std::invalid_argument("Expected nonempty request, question and scope strings");
    }
    if (question == "callback-invocations" || question == "virtual-paths")
        return path_plan(db, fields, question == "callback-invocations");
    if (question == "import-providers") {
        if (!Statement(db, "SELECT 1 FROM sqlite_schema WHERE name='loader_answer'").next())
            throw std::invalid_argument("Loader model unavailable in this index; re-export it");
        std::string filters;
        for (const auto& [key, value] : fields) {
            if ((key == "limit" && value.as_i64().value_or(0) > 0) || key == "continuation")
                continue;
            if (key == "ordinal" && value.as_i64().value_or(-1) >= 0) {
                filters += " AND ordinal=:ordinal";
                continue;
            }
            if (!value.as_string() || value.as_string()->empty())
                throw std::invalid_argument("Invalid import selector: " + key);
            if (key == "request" || key == "question" || key == "scope" ||
                (key == "gap_detail" && *value.as_string() == "grouped"))
                continue;
            if (key == "library")
                filters += " AND library=:library COLLATE NOCASE";
            else if (key == "name")
                filters += " AND name=:name";
            else if (key == "import_id")
                filters += " AND import_id=:import_id";
            else if (key == "context")
                filters += " AND context_id=:context";
            else
                throw std::invalid_argument("Unsupported field: " + key);
        }
        return {"SELECT * FROM loader_answer WHERE (:scope='build' OR image_id=:scope)" + filters,
                "import_provider", " ORDER BY image_id,import_id,context_id"};
    }
    if (question == "lookup-variable") {
        if (!Statement(db, "SELECT 1 FROM sqlite_schema WHERE name='data_variable'").next())
            throw std::invalid_argument("Data variables unavailable in this index; re-export it");
        if (fields.contains("name") == fields.contains("rva"))
            throw std::invalid_argument("Expected a variable name or hex16 rva");
        for (const auto& [key, value] : fields) {
            if (key == "limit" && value.as_i64().value_or(0) > 0)
                continue;
            if (!value.as_string() || value.as_string()->empty() ||
                (key != "request" && key != "question" && key != "scope" && key != "name" &&
                 key != "continuation" &&
                 !(key == "gap_detail" && *value.as_string() == "grouped") &&
                 !(key == "rva" && valid_rva(*value.as_string()))))
                throw std::invalid_argument("Invalid variable selector: " + key);
        }
        return {std::string(R"sql(
            SELECT u.image_id,v.unit_id,v.name,v.role,'tpi:'||v.type_id AS type_id,v.rva,v.scope_id,
                   v.procedure_id,v.evidence_id,e.locator,'matched' AS status
            FROM data_variable v JOIN unit u ON u.id=v.unit_id JOIN evidence e ON e.id=v.evidence_id
            WHERE (:scope='build' OR u.image_id=:scope) AND )sql") +
                    (fields.contains("name") ? "v.name=:name" : "v.rva=:rva"),
                "data_variable", " ORDER BY u.image_id,v.rva,v.evidence_id"};
    }
    const bool pdb_query = question == "symbol-detail" || question == "value-flow" ||
                           question == "type-detail" || question == "unresolved-sites";
    if (question == "lookup-function" || question == "walk-functions" || pdb_query) {
        if (!functions)
            throw std::invalid_argument("This question requires a functions index");
        if (pdb_query)
            return symbol_plan(db, fields);
        return function_plan(fields, question == "walk-functions");
    }
    if (functions && (question == "address-uses-of" || question == "roots") &&
        !Statement(db, "SELECT 1 FROM coverage WHERE family='function_addresses' UNION ALL "
                       "SELECT 1 FROM gap WHERE family='function_addresses'")
             .next())
        throw std::invalid_argument("Roots and address uses unavailable in this functions index; "
                                    "re-export it");
    if (functions &&
        (question == "slots-of-class" || question == "lookup-source" ||
         question == "explain-presence" ||
         ((question == "candidates-for-site" || question == "pointer-writes" ||
           question == "call-targets") &&
          (fields.contains("line") || fields.contains("path") || fields.contains("digest")))))
        throw std::invalid_argument("This question or selector is unavailable in functions mode");
    if (question == "call-targets" || question == "roots" || question == "function-state" ||
        question == "no-other-callers") {
        Statement available(db, "SELECT 1 FROM sqlite_schema WHERE name='call_answer'");
        if (!available.next())
            throw std::invalid_argument("Build answers unavailable in this index; re-export it");
        return question == "call-targets" ? call_plan(fields, question)
                                          : evidence_plan(fields, question);
    }
    if (question == "callers-of" || question == "callees-of" || question == "candidates-for-site" ||
        question == "pointer-writes" || question == "address-uses-of" ||
        question == "slots-of-class") {
        Statement available(
            db, question == "pointer-writes"
                    ? "SELECT 1 FROM sqlite_schema WHERE name='pointer_target'"
                    : "SELECT 1 FROM sqlite_schema WHERE type='view' AND name='entry_alias'");
        if (!available.next())
            throw std::invalid_argument("Call evidence unavailable in this index; re-export it");
        return call_plan(
            fields, question,
            question == "pointer-writes" &&
                Statement(db, "SELECT 1 FROM sqlite_schema WHERE name='pointer_extent'").next());
    }
    const bool callers = question == "caller-inventory";
    const bool dependencies = question == "dependencies";
    if (!source && !definition && !callers && !dependencies && question != "verify-build" &&
        question != "explain-coverage") {
        throw std::invalid_argument("Unsupported question");
    }
    std::string filters;
    for (const auto& [key, value] : fields) {
        if (key == "line" || key == "col" || key == "discriminator" || key == "limit") {
            const auto n = value.as_i64();
            if (!n || *n < 0 || (*n == 0 && (key == "line" || key == "limit"))) {
                throw std::invalid_argument("Invalid numeric field: " + key);
            }
        } else if (!value.as_string() || value.as_string()->empty()) {
            throw std::invalid_argument("Expected a nonempty string: " + key);
        }
        if (key == "request" || key == "question" || key == "scope" || key == "continuation" ||
            key == "limit" || (key == "gap_detail" && text(fields, key) == "grouped")) {
            continue;
        }
        if (key == "family" && question == "explain-coverage") {
            filters += " AND family=:family";
        } else if (!source && !definition) {
            throw std::invalid_argument("Unsupported field: " + key);
        } else if (key == "path") {
            filters += " AND (s.path=:path OR s.mapped_path=:path)";
        } else if (key == "mapped_path") {
            filters += " AND s.mapped_path=:mapped_path";
        } else if (key == "digest") {
            filters += " AND s.digest=:digest";
        } else if (key == "source_id") {
            filters += " AND s.id=:source_id";
        } else if (key == "unit_id") {
            filters += " AND u.id=:unit_id";
        } else if (key == "unit") {
            filters += " AND u.id=:unit";
        } else if (key == "context") {
            filters += " AND u.context=:context";
        } else if (key == "unit_context") {
            filters += " AND u.context=:unit_context";
        } else if (key == "line") {
            if (definition) {
                filters += " AND d.line=:line";
            }
        } else if (key == "col" && fields.contains("line")) {
            if (definition) {
                filters += " AND d.col=:col";
            }
        } else if (key == "discriminator" && source) {
            continue;
        } else if (key == "id") {
            filters += source ? " AND s.id=:id" : " AND d.id=:id";
        } else if (key == "definition_id" && definition) {
            filters += " AND d.id=:definition_id";
        } else if (key == "compiler_id" && definition) {
            filters += " AND d.compiler_id=:compiler_id";
        } else if (key == "name" && definition) {
            filters += " AND d.id IN (SELECT definition_id FROM name WHERE spelling=:name";
            filters += fields.contains("name_kind") ? " AND kind=:name_kind)" : ")";
        } else if (!(key == "name_kind" && definition && fields.contains("name"))) {
            throw std::invalid_argument("Unsupported field: " + key);
        }
    }
    if (question == "verify-build") {
        return {inventory, "image"};
    }
    if (callers || dependencies) {
        if (!Statement(db, "SELECT 1 FROM sqlite_schema WHERE name='caller_inventory'").next())
            throw std::invalid_argument("Caller inventory unavailable in this index; re-export it");
        if (callers)
            return {"SELECT *,CASE WHEN reason IS NULL THEN 'matched' ELSE 'unknown' END AS status "
                    "FROM caller_inventory WHERE :scope='build' OR image_id=:scope",
                    "caller_inventory", " ORDER BY image_id"};
        return {"SELECT *,'unknown' AS status FROM dependency_provider "
                "WHERE :scope='build' OR image_id=:scope",
                "dependency", " ORDER BY image_id,file_offset,evidence_id,provider_image_id"};
    }
    if (question == "explain-coverage") {
        return {coverage + filters + " ORDER BY id", "coverage"};
    }
    if (source) {
        return source_plan(fields, filters);
    }
    const auto fallback =
        proves_removal(db, fields) ? " ELSE 'absent_in_scope' END AS presence " : unproven;
    return {std::string(associations) + definition_presence + fallback + definition_rows +
                image_scope + filters,
            "definition", " ORDER BY d.id,i.id"};
}

std::string cursor(const Fields& fields, std::string_view digest, std::int64_t offset) {
    std::string canonical{"{"};
    put(canonical, "logical_digest", digest);
    for (const auto& [key, value] : fields) {
        if (key == "request" || key == "continuation") {
            continue;
        }
        if (const auto* str = value.as_string()) {
            put(canonical, key, *str);
        } else {
            member(canonical, key);
            canonical += std::to_string(value.as_i64().value());
        }
    }
    const auto number = std::to_string(offset);
    return number + ":" + sha256_hex(canonical + "}\n" + number);
}

std::int64_t resume(const Fields& fields, std::string_view digest) {
    const auto token = text(fields, "continuation");
    if (token.empty()) {
        return 0;
    }
    std::int64_t offset{};
    const auto parsed = std::from_chars(token.data(), token.data() + token.size(), offset);
    if (parsed.ec != std::errc{} || offset <= 0 ||
        (!fields.contains("limit") && text(fields, "question") != "value-flow") ||
        cursor(fields, digest, offset) != token) {
        throw std::invalid_argument("Invalid continuation for this query and index");
    }
    return offset;
}

// Avoid preparing the forwarder search for every site in a normal index.
bool has_probe_limits(sqlite3* db) {
    return externals_recorded(db) &&
           Statement(db, "SELECT 1 FROM sqlite_schema WHERE name='export_forward'").next() &&
           Statement(db, R"sql(SELECT 1 FROM image i CROSS JOIN gap g
                          ON g.image_id=i.id AND g.family='stub_probes'
                          WHERE g.code='provider_probe_limit' LIMIT 1)sql")
               .next();
}

// Unlike import_body, this follows a requested export even if its last jump
// stub was not inspected. Match bind_exports' machine, name/ordinal and hop bound.
std::string probe_gaps(std::string_view requesters, bool site) {
    const std::string imports = site ? R"sql(s.evidence_id IN (
        SELECT import_id FROM call_site WHERE image_id=?1 AND site=?2
        UNION SELECT import_id FROM external_target WHERE image_id=?1 AND site=?2))sql"
                                     : std::format("s.image_id IN ({})", requesters);
    return std::format(R"sql(family='stub_probes' AND code='provider_probe_limit' AND image_id IN (
        WITH RECURSIVE chain(provider,machine,name,ordinal,depth) AS (
          SELECT m.image_id,i.machine,s.name,s.ordinal,0
          FROM import_slot s CROSS JOIN image i ON i.id=s.image_id
          CROSS JOIN module m ON m.name=s.library
          CROSS JOIN image p ON p.id=m.image_id AND p.machine=i.machine
          WHERE {} AND i.format='PE' AND p.format='PE' AND p.status='matched'
          UNION
          SELECT m.image_id,c.machine,f.target_name,f.target_ordinal,c.depth+1
          FROM chain c CROSS JOIN export_forward f
            ON (c.ordinal IS NULL AND f.image_id=c.provider AND f.name=c.name)
            OR (f.image_id=c.provider AND f.ordinal=c.ordinal)
          CROSS JOIN module m ON m.name=f.library
          CROSS JOIN image p ON p.id=m.image_id AND p.machine=c.machine
          WHERE c.depth<32 AND p.format='PE' AND p.status='matched'
        )
        SELECT provider FROM chain
    ))sql",
                       imports);
}

struct QueryInputs {
    const Options& options;
    bool probe_limits;
    std::optional<MatchedPdb> symbols;
    std::optional<PdbTypeReader> types;
};

// A popular function can have millions of edges. Bound the embedded preview,
// then continue with the same ordered physical-edge query used by the graph.
void append_edges(std::string& json, Statement& edges, const Statement& row, bool incoming,
                  std::string_view digest, CallDescription& description) {
    constexpr std::int64_t page = 64;
    const auto key = incoming ? "incoming" : "outgoing";
    const auto body = row.value("body_id");
    edges.restart(body);
    member(json, key);
    json += '[';
    std::int64_t count = 0;
    while (count < page && edges.next()) {
        if (count++)
            json += ',';
        json += '{';
        edges.append_fields(json);
        description.append(json, edges.value("image_id"), edges.value("site"),
                           edges.optional_text("source_body_id"),
                           edges.optional_text("target_body_id"), {}, {},
                           edges.optional_text("external_import_id"));
        json += '}';
    }
    json += ']';
    if (count != page || !edges.next())
        return;
    Fields next{{"question", JsonValue{std::string("walk-functions")}},
                {"scope", JsonValue{std::string(row.value("image_id"))}},
                {"body_id", JsonValue{std::string(body)}},
                {"direction", JsonValue{std::string(incoming ? "callers" : "callees")}},
                {"depth", JsonValue{std::int64_t{1}}},
                {"limit", JsonValue{page}},
                {"gap_detail", JsonValue{std::string("grouped")}}};
    member(json, std::string(key) + "_next");
    json += '{';
    put(json, "request", key);
    for (const auto& [name, value] : next) {
        if (const auto* str = value.as_string())
            put(json, name, *str);
        else {
            member(json, name);
            json += std::to_string(*value.as_i64());
        }
    }
    put(json, "continuation", cursor(next, digest, page));
    json += '}';
}

void run(sqlite3* db, bool functions, QueryInputs& inputs, const Fields& fields,
         std::string_view digest, std::ostream& output, const char* input_error = nullptr) {
    std::string base{"{"};
    for (const auto* key : {"request", "question", "scope"}) {
        const auto value = text(fields, key);
        if (value.empty()) {
            member(base, key);
            base += "null";
        } else {
            put(base, key, value);
        }
    }
    put(base, "logical_digest", digest);
    std::string summary = base;
    put(summary, "type", "summary");
    std::string status;
    std::string_view missing_entity;
    std::int64_t count{};
    bool complete = false;
    std::set<std::string> walked;
    try {
        if (input_error) {
            throw std::invalid_argument(input_error);
        }
        const auto selection = plan(db, fields, functions);
        const bool walking = text(fields, "question") == "walk-functions";
        const bool symbols = selection.entity == "symbol_detail";
        const bool flow = selection.entity == "value_flow";
        const bool types = selection.entity == "type_detail";
        const bool census = selection.entity == "unresolved_site";
        auto sql = selection.sql;
        sql += selection.order;
        const auto offset = resume(fields, digest);
        const auto* limit_field = find_field(fields, "limit");
        auto limit =
            limit_field ? limit_field->as_i64().value() : std::numeric_limits<std::int64_t>::max();
        if (flow)
            limit = std::min<std::int64_t>(limit, 16);
        if (!walking && !types && limit < std::numeric_limits<std::int64_t>::max()) {
            sql += " LIMIT " + std::to_string(limit + 1) + " OFFSET " + std::to_string(offset);
        }
        Statement selection_rows(db, sql);
        selection_rows.bind(fields);
        std::optional<Details> details;
        std::optional<FunctionDetails> function_details;
        std::optional<CallDetails> call_details;
        std::optional<ProviderDetails> provider_details;
        std::optional<FunctionWalk> walk;
        std::optional<Statement> incoming, outgoing;
        std::optional<Statement> provider_scope;
        std::string scope_image;
        std::string_view evidence_scope = "audited_image";
        if (functions && (selection.entity == "root" || selection.entity == "address_taken"))
            provider_scope.emplace(db,
                                   "SELECT 1 FROM gap WHERE image_id=?1 AND "
                                   "family='function_addresses' AND code='provider_metadata_only'");
        CodeProvenance owners(db);
        using CallSelection = CallDescription::Selection;
        const bool virtual_path = selection.entity == "virtual_path";
        const bool pointer_path =
            selection.entity == "callback_invocation" || selection.entity == "pointer_write";
        std::optional<CallDescription> description;
        if (symbols || census || virtual_path || pointer_path || selection.entity == "call")
            description.emplace(db, owners,
                                virtual_path         ? CallSelection::virtual_path
                                : pointer_path       ? CallSelection::pointer_path
                                : walking || symbols ? CallSelection::edge
                                                     : CallSelection::site);
        if (symbols || flow || types || census) {
            const auto scope = text(fields, "scope");
            if (!inputs.symbols || inputs.symbols->scope != scope) {
                inputs.types.reset();
                inputs.symbols = match_pdb(db, scope, inputs.options);
            }
            if (census && (inputs.symbols->image->architecture() != Architecture::X86_64 ||
                           !inputs.symbols->image->is_64bit()))
                throw std::invalid_argument("unresolved-sites requires a Windows x64 PE");
            if ((types || census) && !inputs.types) {
                auto reader = PdbTypeReader::open(inputs.symbols->debug.bytes());
                if (!reader)
                    throw std::invalid_argument(reader.error().message);
                inputs.types = std::move(*reader);
            }
            if (symbols) {
                incoming.emplace(db, std::string(incoming_edges) + edge_details);
                outgoing.emplace(db, index::outgoing(db));
            }
        } else if (selection.entity == "source" || selection.entity == "definition") {
            details.emplace(db);
        } else if (selection.entity == "function") {
            function_details.emplace(db);
        } else if (selection.entity == "import_provider") {
            provider_details.emplace(db);
        } else if (selection.entity == "call") {
            call_details.emplace(db, walking, text(fields, "question") == "call-targets");
            if (walking)
                walk.emplace(db, fields, selection_rows);
        }
        complete = true;
        auto skip = walking ? offset : 0;
        while (walk ? walk->next() : selection_rows.next()) {
            if (skip > 0) {
                --skip;
                continue;
            }
            if (count == limit) {
                complete = false;
                put(summary, "continuation", cursor(fields, digest, offset + count));
                break;
            }
            std::string result = base;
            put(result, "type", "result");
            const bool exception = walk && walk->exception();
            put(result, "entity", exception ? "exception_transfer" : selection.entity);
            const auto& rows = walk ? walk->row() : selection_rows;
            rows.append_fields(result);
            if (exception) {
                for (const auto* side : {"source", "target"})
                    result += std::format(
                        R"(,"{}_code_provenance":{})", side,
                        owners.body(rows.optional_text(std::string(side) + "_body_id")).json());
            }
            if (symbols || flow || details || function_details ||
                selection.entity == "function_state") {
                const auto body = rows.optional_text("body_id");
                const auto definition = rows.optional_text("definition_id");
                const auto physical = owners.body(body);
                result += R"(,"code_provenance":)" +
                          (definition.empty() ? physical : owners.definition(definition)).json();
                result += R"(,"body_code_provenance":)" + physical.json();
            } else if (selection.entity == "root" || selection.entity == "caller_census" ||
                       selection.entity == "vtable_slot" || selection.entity == "address_taken") {
                result +=
                    R"(,"code_provenance":)" + owners.body(rows.optional_text("body_id")).json();
                if (selection.entity == "root" || selection.entity == "address_taken") {
                    // Both result orders group by image, even at build scope.
                    if (provider_scope && scope_image != rows.value("image_id")) {
                        scope_image = rows.value("image_id");
                        provider_scope->restart(scope_image);
                        evidence_scope =
                            provider_scope->next() ? "provider_metadata" : "recorded_functions";
                    }
                    put(result, "evidence_scope", evidence_scope);
                }
            } else if (selection.entity == "data_variable") {
                const auto proc = rows.optional_text("procedure_id");
                const auto owner = proc.empty() ? owners.unit(rows.value("unit_id"))
                                                : owners.scope(rows.optional_text("scope_id"));
                result += R"(,"code_provenance":)" + owner.json();
                result += R"(,"procedure_code_provenance":)" + owners.scope(proc).json();
            }
            if (description && !symbols && !exception) {
                const auto caller =
                    walk ? rows.optional_text("source_body_id") : std::string_view{};
                const auto callee = walk ? rows.optional_text("target_body_id")
                                    : virtual_path || pointer_path ? rows.optional_text("body_id")
                                                                   : std::string_view{};
                const auto witness = virtual_path   ? rows.value("slot_evidence_id")
                                     : pointer_path ? rows.optional_text("origin_id")
                                                    : std::string_view{};
                description->append(
                    result, rows.value("image_id"), rows.value("site"), caller, callee, witness,
                    virtual_path ? rows.value("target") : std::string_view{},
                    walk ? rows.optional_text("external_import_id") : std::string_view{});
            }
            std::string_view current;
            if (census) {
                const auto site = rows.value("site");
                const auto body = rows.is_null("caller_body_id") ? std::string_view{}
                                                                 : rows.value("caller_body_id");
                result += R"(,"runtime_proof":false,"exhaustive":false,"depth":4)";
                append_operand_flow(result, db, owners, *inputs.symbols, body, site,
                                    rows.value("transfer_kind"));
                result += R"(,"dispatch":)" +
                          type_dispatch(db, owners, *inputs.symbols, *inputs.types, site);
                // Evidence in a specific context never promotes the base graph's status.
                current = "unknown";
                put(result, "status", current);
                if (!valid_utf8(result))
                    throw std::invalid_argument("Invalid UTF-8 in unresolved site evidence");
            } else if (types) {
                const auto page = append_type_detail(
                    result, db, owners, *inputs.symbols, *inputs.types, text(fields, "name"),
                    text(fields, "type_id"), text(fields, "site"), offset, limit);
                current = page.matched && page.complete ? "matched" : "unknown";
                put(result, "status", current);
                if (!valid_utf8(result))
                    throw std::invalid_argument("Invalid UTF-8 in selected type records");
                if (page.next) {
                    complete = false;
                    put(summary, "continuation", cursor(fields, digest, *page.next));
                }
            } else if (flow) {
                const auto* depth = find_field(fields, "depth");
                current = append_value_flow(result, db, owners, *inputs.symbols,
                                            rows.value("instance_id"), text(fields, "local"),
                                            depth ? static_cast<unsigned>(*depth->as_i64()) : 4u);
                put(result, "status", current);
                if (!valid_utf8(result))
                    throw std::invalid_argument("Invalid UTF-8 in flow evidence");
            } else if (symbols) {
                current = append_symbol_detail(result, db, owners, *inputs.symbols,
                                               rows.value("instance_id"), text(fields, "local"),
                                               text(fields, "rva"));
                put(result, "status", current);
                result += R"(,"structural_calls":{"scope":"physical_body","value_flow":false)";
                if (!rows.is_null("body_id")) {
                    append_edges(result, *incoming, rows, true, digest, *description);
                    append_edges(result, *outgoing, rows, false, digest, *description);
                } else {
                    result += R"(,"incoming":null,"outgoing":null)";
                }
                result += '}';
                if (!valid_utf8(result))
                    throw std::invalid_argument("Invalid UTF-8 in selected PDB records");
            } else if (details) {
                current = text(fields, "question") == "explain-presence" ? rows.value("presence")
                                                                         : "matched";
                put(result, "status", current);
                details->append(result, rows, owners);
            } else {
                if (walk) {
                    walk->append(result, false);
                    current =
                        !exception && rows.value("confidence") == "unknown" ? "unknown" : "matched";
                    put(result, "status", current);
                } else {
                    current = rows.value("status");
                }
                if (function_details)
                    function_details->append(result, rows, owners);
                if (provider_details)
                    provider_details->append(result, rows);
                if (call_details && !exception)
                    call_details->append(result, rows, owners);
            }
            merge_status(status, current);
            output << result << "}\n";
            if (!output) {
                throw std::runtime_error("Failed to write index query output");
            }
            ++count;
        }
        if (walk) {
            walk->append(summary, true, complete);
            if (text(fields, "direction") != "callers")
                walked = walk->images();
        }
        if (count == 0) {
            missing_entity = selection.entity;
        } else if (text(fields, "question") == "explain-presence" && status != "present" &&
                   (!complete || offset > 0)) {
            // The witness may be on a different page. Avoid sorting or fetching its details.
            const auto witness_sql =
                "SELECT 1 FROM (" + selection.sql + ") WHERE presence='present' LIMIT 1";
            Statement witness(db, witness_sql.c_str());
            witness.bind(fields);
            if (witness.next()) {
                status = "present";
            }
        }
    } catch (const std::invalid_argument& error) {
        put(summary, "error", error.what());
        complete = false;
        status = "error";
    }

    const auto scope = text(fields, "scope");
    member(summary, "limit");
    const auto* limit = find_field(fields, "limit");
    summary += limit && limit->as_u64() ? std::to_string(*limit->as_u64()) : "null";
    Statement images(db, inventory);
    images.bind(1, scope.empty() ? "build" : scope);
    const bool verify = text(fields, "question") == "verify-build" && count != 0;
    images.append_array(summary, "inventory", verify ? &status : nullptr);
    const auto question = text(fields, "question");
    const bool site = (question == "call-targets" || question == "pointer-writes") &&
                      !text(fields, "site").empty();
    // The selector scopes the destination; missing callers can be in any image.
    const bool incoming = question == "no-other-callers" || question == "callers-of" ||
                          question == "caller-inventory";
    const bool viewed = Statement(db, "SELECT 1 FROM sqlite_schema WHERE name='caller_gap'").next();
    const bool caller_view = incoming && viewed;
    // The same holds for the callers in a walk or beside a symbol. A walk along the calls misses
    // only what is lost in the images that it reached.
    std::string elsewhere, requesters;
    bool probe_site = false;
    if (question == "symbol-detail" ||
        (question == "walk-functions" && text(fields, "direction") == "callers")) {
        elsewhere = "family='exception_flow' OR ";
        elsewhere += viewed ? std::string(caller_gaps) : std::format("family IN {}", call_families);
    } else if (!walked.empty()) {
        for (std::size_t i = 0; i != walked.size(); ++i)
            requesters += std::format("{}?{}", i == 0 ? "" : ",", i + 3);
        elsewhere = std::format("family IN {} AND image_id IN ({})", call_families, requesters);
    } else if (question == "call-targets" || question == "candidates-for-site" ||
               question == "pointer-writes" || question == "callees-of") {
        requesters = "?1";
    }
    if (inputs.probe_limits && scope != "build" && !requesters.empty()) {
        probe_site = !text(fields, "site").empty();
        if (!elsewhere.empty())
            elsewhere += " OR ";
        elsewhere += probe_gaps(requesters, probe_site);
    }
    Statement losses(db, gap_query(question, text(fields, "gap_detail") == "grouped", site,
                                   caller_view, elsewhere));
    if (!caller_view)
        losses.bind(1, incoming || scope.empty() || question == "callback-invocations" ||
                               question == "virtual-paths"
                           ? "build"
                           : scope);
    if (site || probe_site)
        losses.bind(2, text(fields, "site"));
    for (int at = 3; const auto& image : walked)
        losses.bind(at++, image);
    put(summary, "status", status.empty() ? "unknown" : status);
    member(summary, "count");
    summary += std::to_string(count);
    member(summary, "query_complete");
    summary += complete ? "true" : "false";
    output << summary;
    write_gaps(output, losses, fields, missing_entity);
    output << "}\n" << std::flush;
    if (!output) {
        throw std::runtime_error("Failed to write index query output");
    }
}

} // namespace

void query(sqlite3* db, std::string_view logical_digest, bool functions, const Options& options,
           std::istream& input, std::ostream& output) {
    QueryInputs inputs{options, functions && has_probe_limits(db), {}, {}};
    constexpr std::streamsize max_request = 1024 * 1024;
    std::string buffer(max_request + 1, '\0');
    while (input) {
        input.getline(buffer.data(), max_request + 1);
        if (input.bad() || (input.fail() && input.eof())) {
            break;
        }
        if (input.fail()) {
            input.clear();
            input.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
            run(db, functions, inputs, {}, logical_digest, output, "Request exceeds 1 MiB");
            continue;
        }
        const auto length = input.gcount() - (input.eof() ? 0 : 1);
        const std::string_view line(buffer.data(), static_cast<std::size_t>(length));
        if (valid_utf8(line)) {
            const auto parsed = parse_json(line);
            if (parsed && parsed->as_object()) {
                run(db, functions, inputs, *parsed->as_object(), logical_digest, output);
                continue;
            }
        }
        run(db, functions, inputs, {}, logical_digest, output, "Expected a UTF-8 JSON object");
    }
    if (input.bad() || !input.eof()) {
        throw std::runtime_error("Failed to read index query input");
    }
}

} // namespace peelf::index
