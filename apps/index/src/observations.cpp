// SPDX-License-Identifier: BSD-2-Clause
#include "database.hpp"
#include "index.hpp"

#include <peelf/storage/bytes.hpp>

#include <array>
#include <format>
#include <map>
#include <memory>

namespace peelf::index {
namespace {
using Fields = JsonValue::Object;

bool flag(const Fields& fields, std::string_view name) {
    const auto* value = find_field(fields, name);
    const auto* result = value ? std::get_if<bool>(&value->data) : nullptr;
    if (!result)
        throw std::runtime_error("expected boolean: " + std::string(name));
    return *result;
}

void verify_image(sqlite3* db, std::string_view scope, std::string_view build,
                  std::string_view variant, std::string_view image_hash) {
    Statement image(db,
                    R"(SELECT b.id,b.variant,i.sha256 FROM image i JOIN build b ON b.id=i.build_id
                           WHERE i.id=? AND i.status='matched')");
    image.bind(1, scope);
    if (!image.next() || image.text(0) != build || image.text(1) != variant ||
        image.text(2) != image_hash || image_hash.empty())
        throw std::runtime_error("observation build, variant or image mismatch");
}

// Hash the typed, ordered facts, not page layout. A report digest alone cannot detect
// an edit to a normalized counter after import.
std::string checksum(Database& data, std::string_view version) {
    Sha256Hasher hash;
    const auto append = [&](std::string_view sql) {
        Statement row(data.get(), sql);
        while (row.next()) {
            hash.update(";");
            for (int i = 0; i < sqlite3_column_count(row.get()); ++i) {
                const auto type = sqlite3_column_type(row.get(), i);
                if (version == "3" && type == SQLITE_NULL) {
                    hash.update("null:");
                    continue;
                }
                if (type != SQLITE_TEXT && type != SQLITE_INTEGER)
                    throw std::runtime_error("invalid observation column");
                const auto value = row.text(i);
                hash.update(std::format("{}:{}:", type, value.size()));
                hash.update(value);
            }
        }
    };
    append("SELECT * FROM run ORDER BY logical_digest");
    if (version == "3")
        hash.update("scoped:");
    append("SELECT * FROM probe ORDER BY body_id");
    if (version != "1") {
        if (data.scalar("SELECT EXISTS(SELECT 1 FROM probe JOIN omission USING(body_id))") != "0")
            throw std::runtime_error("body both measured and omitted");
        hash.update("omission:");
        append("SELECT * FROM omission ORDER BY body_id");
    }
    return hash.finalize_hex();
}

std::string_view dataset_version(const Fields& report) {
    const auto* probes = find_field(report, "probes");
    if (!probes || !probes->as_array() || probes->as_array()->size() > 100000)
        throw std::runtime_error("expected at most 100000 probes");
    for (const auto& item : *probes->as_array()) {
        if (object(item).contains("collection"))
            return "3";
    }
    return report.contains("exclusions") || report.contains("uninstrumented") ? "2" : "1";
}

void insert_counter(Database& dataset, std::string_view id, const Fields& probe, bool scoped,
                    bool event_loss) {
    const auto* count = find_field(probe, "hits");
    const bool independent = probe.contains("collection");
    if (!count || probe.size() != (independent ? 4u : 2u))
        throw std::runtime_error("expected body_id, hits and optional collection with evidence");
    const auto collection = independent ? field(probe, "collection", true) : "run";
    const auto evidence = independent ? field(probe, "collection_evidence", true) : std::string{};
    if (independent && collection != "complete" && collection != "loss")
        throw std::runtime_error("invalid probe collection status");
    if (collection == "loss") {
        if (!event_loss || !count->is_null())
            throw std::runtime_error("a lost probe requires event_loss and null hits");
    } else if (count->as_i64().value_or(-1) < 0) {
        throw std::runtime_error("expected a nonnegative 64-bit hit count");
    }
    if (scoped)
        dataset.run("INSERT INTO probe VALUES(?,?,?,?)", id, count->as_u64(), collection, evidence);
    else
        dataset.run("INSERT INTO probe VALUES(?,?)", id, *count->as_u64());
}

void insert_probes(Database& dataset, sqlite3* db, std::string_view scope, const Fields& report,
                   bool scoped) {
    Statement body(db, "SELECT 1 FROM body WHERE image_id=? AND id=?");
    body.bind(1, scope);
    const bool event_loss = flag(report, "event_loss");
    std::size_t remaining = 100000;
    for (const std::string_view name : {"probes", "exclusions", "uninstrumented"}) {
        const auto* entry = find_field(report, name);
        if (!entry && name != "probes")
            continue;
        const auto* items = entry ? entry->as_array() : nullptr;
        if (!items || items->size() > remaining)
            throw std::runtime_error("expected arrays totaling at most 100000 bodies");
        remaining -= items->size();
        for (const auto& item : *items) {
            const auto& probe = object(item);
            const auto id = field(probe, "body_id", true);
            body.bind(2, id);
            if (!body.next())
                throw std::runtime_error("probe body outside the reported image");
            if (sqlite3_reset(body.get()) != SQLITE_OK)
                throw std::runtime_error(sqlite3_errmsg(db));
            if (name == "probes") {
                insert_counter(dataset, id, probe, scoped, event_loss);
            } else {
                if (probe.size() != 2)
                    throw std::runtime_error("expected body_id and reason");
                dataset.run("INSERT INTO omission VALUES(?,?,?)", id,
                            name == "exclusions" ? "excluded" : "uninstrumented",
                            field(probe, "reason", true));
            }
        }
    }
}

struct Answer {
    std::string status{"unknown"};
    std::string fields;
    std::map<std::string, std::string> gaps;

    void gap(std::string code, std::string_view needed) {
        gaps.try_emplace(std::move(code), needed);
    }

    std::string losses() const {
        std::string codes, evidence;
        for (const auto& [code, needed] : gaps) {
            if (!codes.empty()) {
                codes += ',';
                evidence += ',';
            }
            codes += quote(code);
            evidence += std::format(R"({{"code":{},"needed":{}}})", quote(code), quote(needed));
        }
        return std::format(R"("gaps":[{}],"missing_evidence":[{}])", codes, evidence);
    }
};

std::string_view text(const Fields& fields, std::string_view key) {
    const auto* value = find_field(fields, key);
    return value && value->as_string() ? std::string_view(*value->as_string()) : std::string_view{};
}

template <class Query>
void serve(std::istream& input, std::ostream& output, std::string_view question,
           std::string_view digest, Query query) {
    std::array<char, 65537> line{};
    while (input.getline(line.data(), static_cast<std::streamsize>(line.size()))) {
        const auto size = static_cast<std::size_t>(input.gcount()) - (input.eof() ? 0u : 1u);
        const auto parsed = parse_json(std::string_view(line.data(), size));
        const Fields empty;
        const auto& fields = parsed && parsed->as_object() ? *parsed->as_object() : empty;
        std::string base = "{";
        for (const auto* key : {"request", "scope", "question"}) {
            const auto value = text(fields, key);
            base += quote(key) + ":" + (value.empty() ? "null" : quote(value)) + ",";
        }
        if (!digest.empty())
            base += R"("logical_digest":)" + quote(digest) + ",";
        Answer answer;
        try {
            for (const auto& [key, value] : fields) {
                if (!value.as_string() || value.as_string()->empty() ||
                    value.as_string()->contains('\0'))
                    throw std::invalid_argument("expected a nonempty string: " + key);
            }
            if (!fields.contains("request") || !fields.contains("scope") ||
                text(fields, "question") != question)
                throw std::invalid_argument("invalid request, scope or question");
            answer = query(fields);
            output << base << R"("type":"result","status":)" << quote(answer.status) << ','
                   << answer.fields << "}\n";
        } catch (const std::invalid_argument& error) {
            answer.status = "error";
            base += R"("error":)" + quote(error.what()) + ",";
        }
        const bool ok = answer.status != "error";
        output << base << R"("type":"summary","status":)" << quote(answer.status) << R"(,"count":)"
               << (ok ? 1 : 0) << R"(,"query_complete":)" << (ok ? "true" : "false") << ','
               << answer.losses() << "}\n"
               << std::flush;
        if (!output)
            throw std::runtime_error("observation/comparison output failed");
    }
    if (input.bad() || !input.eof())
        throw std::runtime_error("input error or JSONL request too long");
}

struct Measurement {
    std::optional<sqlite3_int64> hits;
    std::string kind{"unlisted"}, reason, collection, evidence;
};

struct Run {
    Database data;
    Statement row;
    Statement probe;

    Run(sqlite3* db, std::string_view digest, const fs::path& path)
        : data(path), row(data.get(), "SELECT * FROM run"), probe(data.get(), probe_query(data)) {
        if (!row.next() || row.text(0) != digest)
            throw std::runtime_error("dataset pinned to a different index");
        verify_image(db, row.text(3), row.text(1), row.text(2), row.text(4));
    }

    static std::string_view probe_query(Database& dataset) {
        dataset.exec("BEGIN");
        const auto version = dataset.scalar("PRAGMA user_version");
        if ((version != "1" && version != "2" && version != "3") ||
            dataset.scalar("SELECT count(*) FROM run") != "1" ||
            dataset.scalar("SELECT count(*) FROM seal") != "1" ||
            dataset.scalar("SELECT sha256 FROM seal") != checksum(dataset, version))
            throw std::runtime_error("invalid observation dataset or checksum mismatch");
        if (version == "1")
            return "SELECT hits,'measured',NULL,'run',NULL FROM probe WHERE body_id=?1";
        if (version == "2")
            return "SELECT hits,'measured',NULL,'run',NULL FROM probe WHERE body_id=?1 UNION ALL "
                   "SELECT NULL,kind,reason,NULL,NULL FROM omission WHERE body_id=?1";
        return "SELECT hits,CASE collection WHEN 'loss' THEN 'lost' ELSE 'measured' END,"
               "NULL,collection,collection_evidence FROM probe WHERE body_id=?1 UNION ALL "
               "SELECT NULL,kind,reason,NULL,NULL FROM omission WHERE body_id=?1";
    }

    std::string metadata() const {
        return std::format(
            R"("build_id":{},"variant":{},"image_sha256":{},"test_id":{},)"
            R"("method":{},"granularity":{},"completed":{},"event_loss":{},"report_sha256":{})",
            quote(row.text(1)), quote(row.text(2)), quote(row.text(4)), quote(row.text(5)),
            quote(row.text(6)), quote(row.text(7)), row.text(8) == "1", row.text(9) == "1",
            quote(row.text(10)));
    }

    bool precise(Answer& answer, const std::string& prefix, bool independent = false) const {
        const bool counter = row.text(6) == "counter";
        const bool exact = row.text(7) == "body";
        const bool completed = independent || row.text(8) == "1";
        const bool lossless = independent || row.text(9) == "0";
        if (!counter)
            answer.gap(prefix + "sampling", "A deterministic counter, not samples");
        if (!exact)
            answer.gap(prefix + "coarse_probe", "A probe measuring this physical body alone");
        if (!completed)
            answer.gap(prefix + "incomplete_run", "A completed run with finalized counters");
        if (!lossless)
            answer.gap(prefix + "event_loss", "A run without dropped measurement events");
        return counter && exact && completed && lossless;
    }

    Measurement measure(std::string_view id, Answer& answer, const std::string& prefix) {
        Measurement result;
        probe.bind(1, id);
        if (probe.next()) {
            result.kind = probe.text(1);
            result.reason = probe.text(2);
            result.collection = probe.text(3);
            result.evidence = probe.text(4);
            if (result.collection == "complete" && result.evidence.empty())
                throw std::runtime_error("missing independent counter evidence");
            if (result.kind == "measured") {
                if (sqlite3_column_type(probe.get(), 0) != SQLITE_INTEGER ||
                    sqlite3_column_int64(probe.get(), 0) < 0)
                    throw std::runtime_error("invalid observation hit count");
                result.hits = sqlite3_column_int64(probe.get(), 0);
            }
        }
        if (sqlite3_reset(probe.get()) != SQLITE_OK)
            throw std::runtime_error(sqlite3_errmsg(data.get()));
        if (result.kind == "lost")
            answer.gap(prefix + "event_loss", "A finalized counter without loss for this body");
        else if (result.kind == "excluded")
            answer.gap(prefix + "measurement_excluded",
                       "A run including this body in its probe scope");
        else if (result.kind == "uninstrumented")
            answer.gap(prefix + "not_instrumented", "Instrumentation and a counter for this body");
        else if (!result.hits)
            answer.gap(prefix + "not_instrumented", "An explicit probe record, even for zero hits");
        return result;
    }
};

constexpr auto shared_evidence = "A probe distinguishing definitions that share a body";

Answer observe_body(sqlite3* db, Run& run, const Fields& fields) {
    const auto scope = text(fields, "scope");
    const auto id = text(fields, "body_id");
    if (scope != run.row.text(3) || id.empty() || fields.size() != 4)
        throw std::invalid_argument("expected the dataset image scope and one body_id");
    Statement body(db, R"(SELECT b.evidence_id,
                          (SELECT count(DISTINCT definition_id) FROM instance WHERE body_id=b.id)
                          FROM body b WHERE b.image_id=? AND b.id=?)");
    body.bind(1, scope);
    body.bind(2, id);
    Answer answer;
    const bool known = body.next();
    const auto measurement = known ? run.measure(id, answer, {}) : Measurement{};
    const bool precise = run.precise(answer, {}, measurement.collection == "complete");
    if (!known)
        answer.gap("unknown_body", "A recorded body ID in the selected image");
    else if (precise && measurement.hits)
        answer.status = *measurement.hits == 0 ? "not_observed_in_run" : "observed";
    if (known && sqlite3_column_int64(body.get(), 1) > 1) {
        answer.gap("shared_body", shared_evidence);
        answer.gap("shared_body_attribution", shared_evidence);
    }
    answer.fields = std::format(
        R"("entity":"body",{},"measurement":{},"reason":{},)"
        R"("collection":{},"collection_evidence":{},)"
        R"("body_id":{},"body_evidence_id":{},"reported_hits":{},"function_status":"unknown")",
        run.metadata(), quote(measurement.kind),
        measurement.reason.empty() ? "null" : quote(measurement.reason),
        measurement.collection.empty() ? "null" : quote(measurement.collection),
        measurement.evidence.empty() ? "null" : quote(measurement.evidence), quote(id),
        known && !body.text(0).empty() ? quote(body.text(0)) : "null",
        measurement.hits ? std::to_string(*measurement.hits) : "null");
    return answer;
}

constexpr auto source_links = R"sql(
WITH sources AS (
 SELECT s.id,s.compilation,s.evidence_id FROM source s JOIN unit u ON s.unit_id=u.id
 WHERE u.image_id=?1 AND s.digest=?2
), definitions AS (
 SELECT d.id,s.compilation FROM definition d JOIN sources s ON d.source_id=s.id
 WHERE d.evidence_id IS NOT NULL
), lines AS (
 SELECT l.id,s.compilation FROM line_span l JOIN sources s ON l.source_id=s.id
 WHERE l.evidence_id IS NOT NULL
), exact_links AS (
 SELECT i.body_id,i.id AS instance_id,NULL AS line_id
 FROM instance i JOIN definitions d ON d.id=i.definition_id
 WHERE d.compilation IS NOT 'excluded' AND i.attribution='exact' AND i.evidence_id IS NOT NULL
 UNION ALL
 SELECT i.body_id,i.id,l.id FROM lines l JOIN line_instance a ON a.line_id=l.id
 JOIN instance i ON i.id=a.instance_id
 WHERE l.compilation IS NOT 'excluded' AND a.attribution='exact'
   AND i.attribution='exact' AND i.evidence_id IS NOT NULL
), attributed AS (
 SELECT i.* FROM exact_links i JOIN body b ON i.body_id=b.id
 WHERE b.image_id=?1 AND b.evidence_id IS NOT NULL
), bodies AS (
 SELECT DISTINCT body_id AS id FROM attributed
)
)sql";

const auto comparison = std::string(source_links) + R"sql(
SELECT b.id,b.variant,m.sha256,m.status,c.status,
 (SELECT count(*) FROM sources),
 (SELECT CASE WHEN count(*)=count(evidence_id) AND count(*)=count(compilation)
               AND min(compilation)=max(compilation) AND min(compilation) IN ('compiled','excluded')
              THEN min(compilation) ELSE 'unknown' END FROM sources),
 (SELECT min(id) FROM sources),(SELECT evidence_id FROM sources ORDER BY id LIMIT 1),
 (SELECT count(*) FROM definitions),(SELECT count(*) FROM lines),
 (SELECT count(*) FROM bodies),(SELECT min(id) FROM bodies),
 (SELECT count(*) FROM gap WHERE image_id=?1 OR image_id IS NULL),
 (SELECT min(id) FROM gap WHERE image_id=?1 OR image_id IS NULL),
 (SELECT count(DISTINCT instance_id) FROM attributed),
 (SELECT count(DISTINCT line_id) FROM attributed), c.evidence_id
FROM image m JOIN build b ON b.id=m.build_id LEFT JOIN companion c ON c.image_id=m.id
WHERE m.id=?1
)sql";

struct Snapshot {
    std::string evidence, compilation{"unknown"};
    std::string availability{"unknown"}, observation{"unknown"};
    sqlite3_int64 definitions{}, lines{}, bodies{}, instances{}, attributed_lines{};
    bool matched{};
};

fs::path native_path(std::string_view value) {
    return fs::path(
        std::u8string_view(reinterpret_cast<const char8_t*>(value.data()), value.size()));
}

// compare receives only open database handles. Recover the verified publication pin once
// per side and only when the caller asks for a run comparison.
std::string_view index_pin(sqlite3* db, std::string& cached) {
    if (cached.empty()) {
        const auto* name = sqlite3_db_filename(db, "main");
        if (!name || !*name)
            throw std::runtime_error("run comparison requires a published build index");
        const auto path = native_path(name);
        if (path.filename() != "index.sqlite")
            throw std::runtime_error("unexpected build index filename");
        cached = Published(path.parent_path()).digest;
    }
    return cached;
}

std::string run_evidence(sqlite3* db, Run& run, std::string_view scope, std::string_view digest,
                         Snapshot& result, Answer& answer, const std::string& prefix) {
    if (run.row.text(3) != scope)
        throw std::runtime_error("dataset pinned to a different image scope");
    bool measurable = run.precise(answer, prefix);
    sqlite3_int64 measured{}, positive{}, shared{}, excluded{}, uninstrumented{}, unlisted{},
        lost{};
    if (result.matched && result.bodies > 0) {
        Statement bodies(db, std::string(source_links) + R"sql(
            SELECT b.id,(SELECT count(DISTINCT definition_id) FROM instance WHERE body_id=b.id)
            FROM bodies b ORDER BY b.id)sql");
        bodies.bind(1, scope);
        bodies.bind(2, digest);
        while (bodies.next()) {
            const auto probe = run.measure(bodies.text(0), answer, prefix);
            if (sqlite3_column_int64(bodies.get(), 1) > 1) {
                ++shared;
                answer.gap(prefix + "shared_body_attribution", shared_evidence);
            }
            if (probe.hits) {
                ++measured;
                if (*probe.hits > 0)
                    ++positive;
            } else if (probe.kind == "excluded")
                ++excluded;
            else if (probe.kind == "lost")
                ++lost;
            else if (probe.kind == "uninstrumented")
                ++uninstrumented;
            else
                ++unlisted;
        }
        measurable = measurable && measured == result.bodies && !shared;
    } else {
        measurable = false;
        answer.gap(prefix + "no_attributed_bodies",
                   "Verified exact source-to-body links for this digest");
    }
    if (measurable)
        result.observation = positive ? "observed" : "not_observed_in_run";
    return std::format(R"({{"logical_digest":{},{},"reported_bodies":{},"positive_bodies":{},)"
                       R"("excluded_bodies":{},"uninstrumented_bodies":{},"unlisted_bodies":{},)"
                       R"("lost_bodies":{},"shared_bodies":{},"status":{}}})",
                       quote(run.row.text(0)), run.metadata(), measured, positive, excluded,
                       uninstrumented, unlisted, lost, shared, quote(result.observation));
}

Snapshot snapshot(sqlite3* db, std::string_view scope, std::string_view digest, Answer& answer,
                  const std::string& side, std::string_view dataset, std::string& pin) {
    Statement row(db, comparison);
    row.bind(1, scope);
    row.bind(2, digest);
    if (!row.next())
        throw std::invalid_argument("unknown " + side + " image scope");
    Snapshot result;
    result.matched = row.text(3) == "matched" && row.text(4) == "matched";
    const auto prefix = side + ":";
    if (row.text(3) == "matched")
        result.compilation = row.text(6);
    if (row.text(5) == "0")
        answer.gap(prefix + "source_not_indexed",
                   "A source inventory entry for this content digest");
    if (row.text(3) == "matched" && row.text(4) == "stripped" && !row.text(17).empty()) {
        result.availability = "stripped";
        answer.gap(prefix + "stripped", "An unstripped, identity-matched debug companion");
    } else if (!result.matched)
        answer.gap(prefix + "unverified_pair", "A verified image and matching debug companion");
    if (row.text(13) != "0")
        answer.gap(prefix + "index_gaps", "Resolve the recorded build or image gaps by ID");
    result.definitions = sqlite3_column_int64(row.get(), 9);
    result.lines = sqlite3_column_int64(row.get(), 10);
    result.bodies = sqlite3_column_int64(row.get(), 11);
    result.instances = sqlite3_column_int64(row.get(), 15);
    result.attributed_lines = sqlite3_column_int64(row.get(), 16);
    if (result.matched && (result.definitions || result.lines))
        result.availability = "recorded";
    std::string run_json = "null";
    if (!dataset.empty()) {
        Run run(db, index_pin(db, pin), native_path(dataset));
        run_json = run_evidence(db, run, scope, digest, result, answer, prefix);
    }
    const auto nullable = [&](int index) {
        return row.text(index).empty() ? std::string("null") : quote(row.text(index));
    };
    result.evidence = std::format(
        R"({{"scope":{},"build_id":{},"variant":{},"image_sha256":{},"image_status":{},)"
        R"("companion_status":{},"source_count":{},"compilation":{},"example_source_id":{},)"
        R"("example_source_evidence_id":{},"definitions":{},"line_spans":{},"exact_bodies":{},)"
        R"("example_body_id":{},"gap_count":{},"example_gap_id":{},"exact_instances":{},)"
        R"("attributed_lines":{},"companion_evidence_id":{},"metadata_availability":{},"run":{}}})",
        quote(scope), quote(row.text(0)), quote(row.text(1)), nullable(2), nullable(3), nullable(4),
        row.text(5), quote(result.compilation), nullable(7), nullable(8), result.definitions,
        result.lines, result.bodies, nullable(12), row.text(13), nullable(14), result.instances,
        result.attributed_lines, nullable(17), quote(result.availability), run_json);
    return result;
}
} // namespace

void import_run(sqlite3* db, std::string_view digest, const fs::path& report,
                const fs::path& dataset) {
    const auto bytes = storage::load_file(report, storage::ReadPolicy{8ULL << 20});
    if (!bytes)
        throw std::runtime_error(bytes.error().message);
    const auto parsed = parse_json(bytes->text());
    if (!parsed)
        throw std::runtime_error(parsed.error().message);
    const auto& fields = object(*parsed);
    const auto expected = 11u + fields.contains("exclusions") + fields.contains("uninstrumented");
    if (fields.size() != expected || !fields.contains("variant") ||
        field(fields, "logical_digest", true) != digest)
        throw std::runtime_error("wrong index or invalid report fields");
    const auto build = field(fields, "build_id", true);
    const auto variant = field(fields, "variant");
    const auto scope = field(fields, "scope", true);
    const auto image = field(fields, "image_sha256", true);
    const auto test = field(fields, "test_id", true);
    const auto method = field(fields, "method", true);
    const auto granularity = field(fields, "granularity", true);
    if ((method != "counter" && method != "sample") ||
        (granularity != "body" && granularity != "coarse"))
        throw std::runtime_error("unsupported measurement method or probe granularity");
    verify_image(db, scope, build, variant, image);
    const auto version = dataset_version(fields);
    Database data(":memory:", Database::Open::create);
    data.exec(R"(BEGIN;
        CREATE TABLE run(logical_digest TEXT PRIMARY KEY,build_id TEXT,variant TEXT,scope TEXT,
                         image_sha256 TEXT,test_id TEXT,method TEXT,granularity TEXT,
                         completed INTEGER,event_loss INTEGER,report_sha256 TEXT) WITHOUT ROWID;
        CREATE TABLE seal(sha256 TEXT PRIMARY KEY) WITHOUT ROWID;)");
    data.exec(std::format("PRAGMA user_version={}", version));
    if (version == "3")
        data.exec(R"(CREATE TABLE probe(body_id TEXT PRIMARY KEY,hits INTEGER,
            collection TEXT NOT NULL,collection_evidence TEXT NOT NULL,
            CHECK((collection='loss' AND hits IS NULL) OR
                  (collection IN ('run','complete') AND hits IS NOT NULL AND hits>=0))) WITHOUT ROWID;)");
    else
        data.exec(
            R"(CREATE TABLE probe(body_id TEXT PRIMARY KEY,hits INTEGER NOT NULL CHECK(hits>=0))
            WITHOUT ROWID;)");
    if (version != "1")
        data.exec(R"(CREATE TABLE omission(body_id TEXT PRIMARY KEY,kind TEXT NOT NULL,
            reason TEXT NOT NULL) WITHOUT ROWID;)");
    data.run("INSERT INTO run VALUES(?,?,?,?,?,?,?,?,?,?,?)", digest, build, variant, scope, image,
             test, method, granularity, flag(fields, "completed"), flag(fields, "event_loss"),
             sha256_hex(bytes->bytes()));
    insert_probes(data, db, scope, fields, version == "3");
    data.run("INSERT INTO seal VALUES(?)", checksum(data, version));
    data.commit();
    data.integrity_check();
    sqlite3_int64 size{};
    std::unique_ptr<unsigned char, decltype(&sqlite3_free)> serialized(
        sqlite3_serialize(data.get(), "main", &size, 0), sqlite3_free);
    if (!serialized || size <= 0)
        throw std::runtime_error("failed to serialize observation dataset");
    publish(dataset,
            {reinterpret_cast<const char*>(serialized.get()), static_cast<std::size_t>(size)});
}

void observation(sqlite3* db, std::string_view digest, const fs::path& dataset, std::istream& input,
                 std::ostream& output) {
    Run run(db, digest, dataset);
    serve(input, output, "test-observation", digest,
          [&](const Fields& fields) { return observe_body(db, run, fields); });
}

void compare(sqlite3* db, sqlite3* other, std::istream& input, std::ostream& output) {
    std::string left_pin, right_pin;
    serve(input, output, "compare", {}, [&](const Fields& fields) {
        const auto scope = text(fields, "scope");
        const auto digest = text(fields, "digest");
        const auto right_scope =
            fields.contains("other_scope") ? text(fields, "other_scope") : scope;
        const bool paired = fields.contains("left_dataset");
        if (paired != fields.contains("right_dataset") || digest.empty() ||
            fields.size() != 4u + fields.contains("other_scope") + (paired ? 2u : 0u))
            throw std::invalid_argument(
                "expected source digest, optional other_scope and optional dataset pair");
        Answer answer;
        const auto left =
            snapshot(db, scope, digest, answer, "left", text(fields, "left_dataset"), left_pin);
        const auto right = snapshot(other, right_scope, digest, answer, "right",
                                    text(fields, "right_dataset"), right_pin);
        const bool matched = left.matched && right.matched;
        const auto dimension = [&](bool known, bool equal, std::string_view key,
                                   std::string_view needed) {
            if (!known) {
                answer.gap(std::string(key), needed);
                return "unknown";
            }
            return equal ? "same" : "changed";
        };
        const auto compilation =
            dimension(left.compilation != "unknown" && right.compilation != "unknown",
                      left.compilation == right.compilation, "compilation_unknown",
                      "Unanimous compilation inventory with evidence on both sides");
        const auto emission = dimension(
            matched && left.bodies && right.bodies, left.bodies == right.bodies, "emission_unknown",
            "Verified emitted bodies linked to this source on each side");
        const auto metadata =
            dimension(left.availability == "recorded" && right.availability == "recorded",
                      left.definitions == right.definitions && left.lines == right.lines,
                      "metadata_unknown", "Verified definition or line records on each side");
        const auto availability =
            dimension(left.availability != "unknown" && right.availability != "unknown",
                      left.availability == right.availability, "metadata_availability_unknown",
                      "Recorded metadata or an explicit stripped companion status");
        const auto attribution = dimension(
            matched && left.instances && right.instances,
            left.instances == right.instances && left.attributed_lines == right.attributed_lines,
            "attribution_unknown", "Exact instance or line associations on both sides");
        const auto run_status =
            paired
                ? dimension(
                      left.observation != "unknown" && right.observation != "unknown",
                      left.observation == right.observation, "observation_unknown",
                      "Completed lossless counters for every unambiguous linked body on both sides")
                : "unknown";
        answer.fields = std::format(
            R"("digest":{},"compilation":"{}","emission":"{}","metadata":"{}",)"
            R"("metadata_availability":"{}","attribution":"{}","observation":"{}","left":{},"right":{})",
            quote(digest), compilation, emission, metadata, availability, attribution, run_status,
            left.evidence, right.evidence);
        if (answer.gaps.empty())
            answer.status = "compared";
        return answer;
    });
}
} // namespace peelf::index
