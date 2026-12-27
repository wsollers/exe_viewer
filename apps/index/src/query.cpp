// SPDX-License-Identifier: BSD-2-Clause
#include "index.hpp"

#include <peelf/foundation/json.hpp>
#include <peelf/foundation/sha256.hpp>

#include <charconv>
#include <cstdint>
#include <format>
#include <istream>
#include <limits>
#include <memory>
#include <optional>
#include <ostream>
#include <stdexcept>
#include <string>
#include <string_view>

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

class Statement {
  public:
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

    void append_fields(std::string& json) const {
        auto* stmt = stmt_.get();
        for (int i = 0; i < sqlite3_column_count(stmt); ++i) {
            member(json, sqlite3_column_name(stmt, i));
            switch (sqlite3_column_type(stmt, i)) {
            case SQLITE_NULL:
                json += "null";
                break;
            case SQLITE_INTEGER:
                json += std::to_string(sqlite3_column_int64(stmt, i));
                break;
            case SQLITE_TEXT:
                append_json_escaped(json, string_at(i));
                break;
            default:
                throw std::runtime_error("Unexpected index column type");
            }
        }
    }

    void append_array(std::string& json, std::string_view key, std::string* status = nullptr) {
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
            append_fields(json);
            json += '}';
        }
        json += ']';
    }

    // Reuse detail queries without turning names, ranges and decisions into a Cartesian product.
    void append_related(std::string& json, std::string_view key, const Statement& row) {
        check(sqlite3_reset(stmt_.get()));
        for (int i = 1; i <= sqlite3_bind_parameter_count(stmt_.get()); ++i) {
            const int col = row.column(sqlite3_bind_parameter_name(stmt_.get(), i) + 1);
            check(sqlite3_bind_value(stmt_.get(), i, sqlite3_column_value(row.stmt_.get(), col)));
        }
        append_array(json, key);
    }

  private:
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

constexpr auto gaps = R"sql(
SELECT * FROM gap WHERE :scope='build' OR image_id IS NULL OR image_id=:scope ORDER BY id
)sql";

std::string_view needed_evidence(std::string_view entity, const Fields& fields) {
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
       read, emitted, coalesced, skipped, unsupported, malformed, complete, evidence_id,
       CASE WHEN complete=1 THEN 'complete' ELSE 'unknown' END AS status
FROM coverage WHERE (:scope='build' OR image_id IS NULL OR image_id=:scope)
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

// v1 decisions are evidence, not a certificate of exhaustive removal. Neither a missing
// instance nor a complete reader inventory proves that a definition is absent.
constexpr auto definition_presence = R"sql(
       coalesce(i.attribution,'unavailable') AS attribution,
       CASE WHEN i.attribution='exact' AND i.evidence_id IS NOT NULL
                 AND s.compilation IS NOT 'excluded' AND b.image_id=m.id
                 AND m.status='matched' AND c.status='matched'
            THEN 'present' ELSE 'unknown' END AS presence
)sql";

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
          decisions(db, R"sql(SELECT * FROM build_decision
                             WHERE (image_id IS NULL OR image_id=:image_id)
                               AND (unit_id IS NULL OR unit_id=:unit_id OR unit_id=:definition_unit_id)
                               AND (definition_id IS NULL OR definition_id=:definition_id)
                             ORDER BY id)sql") {}

    void append(std::string& json, const Statement& row) {
        names.append_related(json, "names", row);
        ranges.append_related(json, "ranges", row);
        peers.append_related(json, "other_instances", row);
        decisions.append_related(json, "decisions", row);
    }

    Statement names, ranges, peers, decisions;
};

struct Plan {
    std::string sql;
    std::string_view entity;
    std::string_view order{};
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
                        declaration_rows + image_scope + filters;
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

Plan plan(const Fields& fields) {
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
    if (!source && !definition && question != "verify-build" && question != "explain-coverage") {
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
            key == "limit") {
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
    if (question == "explain-coverage") {
        return {coverage + filters + " ORDER BY id", "coverage"};
    }
    if (source) {
        return source_plan(fields, filters);
    }
    return {std::string(associations) + definition_presence + definition_rows + image_scope +
                filters,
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
    if (parsed.ec != std::errc{} || offset <= 0 || !fields.contains("limit") ||
        cursor(fields, digest, offset) != token) {
        throw std::invalid_argument("Invalid continuation for this query and index");
    }
    return offset;
}

void run(sqlite3* db, const Fields& fields, std::string_view digest, std::ostream& output,
         const char* input_error = nullptr) {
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
    try {
        if (input_error) {
            throw std::invalid_argument(input_error);
        }
        const auto selection = plan(fields);
        auto sql = selection.sql;
        sql += selection.order;
        const auto offset = resume(fields, digest);
        const auto* limit_field = find_field(fields, "limit");
        const auto limit =
            limit_field ? limit_field->as_i64().value() : std::numeric_limits<std::int64_t>::max();
        if (limit < std::numeric_limits<std::int64_t>::max()) {
            sql += " LIMIT " + std::to_string(limit + 1) + " OFFSET " + std::to_string(offset);
        }
        Statement rows(db, sql.c_str());
        rows.bind(fields);
        std::optional<Details> details;
        if (selection.entity == "source" || selection.entity == "definition") {
            details.emplace(db);
        }
        complete = true;
        while (rows.next()) {
            if (count == limit) {
                complete = false;
                put(summary, "continuation", cursor(fields, digest, offset + count));
                break;
            }
            std::string result = base;
            put(result, "type", "result");
            put(result, "entity", selection.entity);
            rows.append_fields(result);
            std::string_view current;
            if (details) {
                current = text(fields, "question") == "explain-presence" ? rows.value("presence")
                                                                         : "matched";
                put(result, "status", current);
                details->append(result, rows);
            } else {
                current = rows.value("status");
            }
            merge_status(status, current);
            output << result << "}\n";
            if (!output) {
                throw std::runtime_error("Failed to write index query output");
            }
            ++count;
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
    Statement losses(db, gaps);
    losses.bind(1, scope.empty() ? "build" : scope);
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

void query(sqlite3* db, std::string_view logical_digest, std::istream& input,
           std::ostream& output) {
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
            run(db, {}, logical_digest, output, "Request exceeds 1 MiB");
            continue;
        }
        const auto length = input.gcount() - (input.eof() ? 0 : 1);
        const std::string_view line(buffer.data(), static_cast<std::size_t>(length));
        if (valid_utf8(line)) {
            const auto parsed = parse_json(line);
            if (parsed && parsed->as_object()) {
                run(db, *parsed->as_object(), logical_digest, output);
                continue;
            }
        }
        run(db, {}, logical_digest, output, "Expected a UTF-8 JSON object");
    }
    if (input.bad() || !input.eof()) {
        throw std::runtime_error("Failed to read index query input");
    }
}

} // namespace peelf::index
