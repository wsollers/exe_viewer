// SPDX-License-Identifier: BSD-2-Clause
#include "export.hpp"
#include "code_provenance.hpp"
#include "schema.hpp"

#include <peelf/storage/bytes.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cwctype>
#include <format>
#include <iostream>
#include <set>

namespace peelf::index {
namespace {
constexpr std::array tables{"build",
                            "image",
                            "module",
                            "image_layout",
                            "image_section",
                            "code_owner",
                            "code_compiland",
                            "data_variable",
                            "companion",
                            "unit",
                            "source",
                            "remap",
                            "definition",
                            "name",
                            "instance",
                            "line_span",
                            "line_instance",
                            "object_input",
                            "object_line",
                            "object_entry",
                            "object_procedure",
                            "link_map",
                            "map_function",
                            "body",
                            "body_range",
                            "build_decision",
                            "transfer",
                            "call_operand",
                            "abi_input",
                            "abi_formal",
                            "pointer_fact",
                            "pointer_arm",
                            "pointer_extent",
                            "pointer_flow",
                            "parameter_summary",
                            "pointer_target",
                            "transfer_body",
                            "evidence",
                            "gap",
                            "coverage",
                            "decoded_range",
                            "open_flow",
                            "exception_flow",
                            "root",
                            "import_slot",
                            "export_forward",
                            "dependency",
                            "guard_table",
                            "guard_target",
                            "image_protection",
                            "relocation",
                            "address_use",
                            "image_family",
                            "class_descriptor",
                            "class_base",
                            "pdb_class",
                            "pdb_base",
                            "pdb_vftable",
                            "unlisted_vtable",
                            "vtable",
                            "vbtable",
                            "virtual_base",
                            "receiver_store",
                            "receiver_proof",
                            "slot_record",
                            "debug_signature",
                            "compiler_relation",
                            "debug_thunk",
                            "thunk",
                            "call_site",
                            "dynamic_lookup",
                            "call_line",
                            "call_inline",
                            "call_signature",
                            "candidate_record",
                            "caller_totals",
                            "caller_scan",
                            "export_binding",
                            "virtual_set",
                            "virtual_source",
                            "virtual_option",
                            "virtual_import",
                            "external_candidate",
                            "virtual_unresolved",
                            "image_load_policy",
                            "loader_context",
                            "loader_location",
                            "loader_file",
                            "loader_hop",
                            "loader_prediction"};

fs::path relative_to(const fs::path& file, const std::string& path) {
    if (path.empty())
        return {};
    return file.parent_path() /
           fs::path(std::u8string_view(reinterpret_cast<const char8_t*>(path.data()), path.size()));
}

std::string input_hash(const fs::path& path) {
    if (path.empty() || !fs::exists(path))
        return {};
    if (!fs::is_regular_file(path))
        throw std::runtime_error("expected regular input file");
    return file_digest(path);
}

fs::path sidecar(const fs::path& path) { return fs::path(path) += ".json"; }
fs::path stage(const fs::path& path) { return fs::path(path) += ".stage"; }

void begin_output(const fs::path& path) {
    fs::create_directories(fs::absolute(path).parent_path());
    if (fs::exists(path) || !fs::create_directory(stage(path)))
        throw std::runtime_error("output or staging directory exists; use a fresh destination");
}

void install(const fs::path& path) {
    const auto temp = stage(path) / "data.sqlite";
    // Link creation fails rather than replacing an existing destination.
    fs::create_hard_link(temp, path);
    fs::remove(temp);
    fs::remove(stage(path));
}

Plan make_plan(const Options& opts) {
    Plan plan;
    if (opts.manifest.empty()) {
        Input image;
        image.id = "image-1";
        image.path = opts.image;
        image.debug = opts.debug;
        plan.images.push_back(std::move(image));
    } else {
        const auto bytes = storage::load_file(opts.manifest, storage::text_limit);
        if (!bytes)
            throw std::runtime_error(bytes.error().message);
        plan.manifest_digest = sha256_hex(bytes->bytes());
        const auto parsed = parse_json(bytes->text());
        if (!parsed)
            throw std::runtime_error(parsed.error().message);
        const auto& manifest = object(*parsed);
        plan.id = field(manifest, "id", true);
        plan.variant = field(manifest, "variant", true);
        plan.revision = field(manifest, "revision", true);
        if (const auto* map = find_field(manifest, "remap")) {
            for (const auto& [from, to] : object(*map)) {
                if (!to.as_string() || from.empty())
                    throw std::runtime_error("invalid source remap");
                plan.remaps.emplace(from, *to.as_string());
            }
        }
        const auto* images = find_field(manifest, "images");
        if (!images || !images->as_array() || images->as_array()->empty())
            throw std::runtime_error("a build needs an explicit image inventory");
        std::set<std::string> ids;
        for (const auto& entry : *images->as_array()) {
            const auto& row = object(entry);
            Input image;
            image.id = field(row, "id", true);
            if (image.id == "build" || image.id.contains(':') || !ids.insert(image.id).second)
                throw std::runtime_error("invalid or duplicate image id");
            image.path = relative_to(opts.manifest, field(row, "path", true));
            image.debug = relative_to(opts.manifest, field(row, "debug"));
            image.expected = field(row, "sha256");
            image.expected_debug = field(row, "debug_sha256");
            image.identity = field(row, "identity");
            if (find_field(row, "extraction")) {
                const auto extraction = field(row, "extraction", true);
                if (extraction != "full" && extraction != "metadata")
                    throw std::runtime_error("expected image extraction full or metadata");
                image.metadata = extraction == "metadata";
                if (image.metadata && !opts.functions)
                    throw std::runtime_error("metadata extraction requires --mode functions");
            }
            image.records = row;
            validate_owners(row);
            plan.images.push_back(std::move(image));
        }
        plan.loaders = read_loader_contexts(manifest, ids);
    }
    Sha256Hasher hash;
    hash.update(std::format("v{}:{}:{}:{}:{}:{}", schema_version, commit, version, opts.shards,
                            opts.max_records, plan.manifest_digest));
    hash.update(sha256_hex(schema));
    if (opts.functions)
        hash.update("mode=functions:1");
    for (auto& image : plan.images) {
        image.digest = input_hash(image.path);
        image.debug_digest = input_hash(image.debug);
        hash.update(std::format("|{}:{}:{}:{}", image.id, image.digest, !image.debug.empty(),
                                image.debug_digest));
        const auto pinned = [&](const JsonValue& item, std::string_view kind) {
            const auto& row = object(item);
            auto path = relative_to(opts.manifest, field(row, "path", true));
            auto expected = field(row, "sha256", true);
            if (expected.size() != 64 ||
                expected.find_first_not_of("0123456789abcdef") != std::string::npos)
                throw std::runtime_error(std::format("invalid {} SHA-256", kind));
            auto digest = input_hash(path);
            hash.update(std::format("|{}:{}", kind, digest));
            return PinnedInput{std::move(path), std::move(expected), std::move(digest)};
        };
        if (const auto* map = find_field(image.records, "link_map"))
            image.link_map = pinned(*map, "link_map");
        if (const auto* objects = find_field(image.records, "objects")) {
            if (!objects->as_array())
                throw std::runtime_error("objects must be an array of pinned files");
            std::set<fs::path> paths;
            for (const auto& item : *objects->as_array()) {
                auto input = pinned(item, "object");
                if (!paths.insert(fs::weakly_canonical(input.path)).second)
                    throw std::runtime_error("duplicate object");
                image.objects.push_back(std::move(input));
            }
        }
        if (const auto* decisions = find_field(image.records, "decisions");
            !opts.functions && decisions && decisions->as_array()) {
            for (const auto& d : *decisions->as_array()) {
                const auto path = field(object(d), "artifact", true);
                if (!image.artifacts.contains(path)) {
                    auto digest = input_hash(relative_to(opts.manifest, path));
                    hash.update("|artifact:");
                    hash.update(digest);
                    image.artifacts.emplace(path, std::move(digest));
                }
            }
        }
    }
    plan.fingerprint = hash.finalize_hex();
    if (plan.id.empty())
        plan.id = plan.images.front().digest.empty() ? "missing" : plan.images.front().digest;
    const auto map = opts.map.empty() ? JsonValue{} : read_json(opts.map);
    if (!opts.map.empty() && object(map).size() != opts.shards)
        throw std::runtime_error("output map must cover each shard exactly once");
    std::set<fs::path> used;
    auto reserve = [&used](const fs::path& path) {
        auto key = fs::weakly_canonical(fs::absolute(path));
#ifdef _WIN32
        auto name = key.native();
        std::ranges::transform(name, name.begin(),
                               [](wchar_t ch) { return static_cast<wchar_t>(std::towlower(ch)); });
        key = name;
#endif
        if (!used.insert(key).second)
            throw std::runtime_error("duplicate output destination");
    };
    reserve(opts.output / "manifest.json");
    reserve(opts.output / "index.sqlite");
    reserve(stage(opts.output / "index.sqlite"));
    for (unsigned i = 0; i < opts.shards; ++i) {
        auto path = opts.map.empty()
                        ? opts.output / std::format("shard-{}.sqlite", i)
                        : relative_to(opts.map, field(object(map), std::to_string(i), true));
        reserve(path);
        reserve(sidecar(path));
        reserve(stage(path));
        if (!opts.merge && (!opts.single || *opts.single == i) &&
            (fs::exists(path) || fs::exists(sidecar(path)) || fs::exists(stage(path))))
            throw std::runtime_error("shard destination is not fresh");
        plan.paths.push_back(std::move(path));
    }
    for (const auto& path : used) {
        for (auto parent = path.parent_path(); parent != parent.root_path();
             parent = parent.parent_path())
            if (used.contains(parent))
                throw std::runtime_error("an output destination contains another output");
    }
    return plan;
}

std::string counts(Database& db, bool published = false) {
    std::string result = "{";
    for (const auto* table : tables) {
        if (result.size() != 1)
            result += ',';
        result += quote(table) + ":" + db.scalar(std::string("SELECT count(*) FROM ") + table);
    }
    if (published) {
        // Preserve the public relation counts without enumerating the fanout.
        result += "," + db.scalar(R"sql(
            WITH sites AS (
              SELECT set_id,count(*) AS n FROM virtual_source WHERE shared=1 GROUP BY set_id
            ), options AS (
              SELECT set_id,count(*) AS paths,sum(representative) AS candidates
              FROM virtual_option GROUP BY set_id
            )
            SELECT trim(json_object(
              'call_candidate',(SELECT count(*) FROM candidate_record)+coalesce(sum(n*candidates),0),
              'virtual_target',(SELECT count(*) FROM virtual_path WHERE shared=0)+coalesce(sum(n*paths),0)
            ),'{}') FROM sites JOIN options USING(set_id)
        )sql");
    }
    return result + "}";
}

std::string family_summary(Database& db) {
    Statement rows(db.get(), R"sql(
        SELECT json_object('image',image_id,'family',family,'units',units,
                           'expected',expected,'read',read,'emitted',emitted,
                           'coalesced',coalesced,'skipped',skipped,'unsupported',unsupported,
                           'malformed',malformed,'gaps',gaps,
                           'complete',json(CASE WHEN complete THEN 'true' ELSE 'false' END))
        FROM family_status ORDER BY image_id,family,units
    )sql");
    std::string result = "[";
    while (rows.next()) {
        if (result.size() > 1)
            result += ',';
        result += rows.text(0);
    }
    rows.finish();
    return result + ']';
}

void verify_ownership(Database& shard, const Plan& plan, unsigned id, unsigned count) {
    Statement units(shard.get(), "SELECT id FROM unit");
    while (units.next())
        if (owner(units.text(0), count) != id)
            throw std::runtime_error("wrong compilation unit owner");
    units.finish();
    if (!id) {
        if (shard.scalar("SELECT count(*) FROM build") != "1" ||
            shard.scalar("SELECT id FROM build") != plan.id ||
            shard.scalar("SELECT count(*) FROM image") != std::to_string(plan.images.size()))
            throw std::runtime_error("wrong build or image inventory");
        Statement image(shard.get(), "SELECT sha256 FROM image WHERE id=?");
        for (const auto& input : plan.images) {
            image.bind(1, input.id);
            if (!image.next() || image.text(0) != input.digest)
                throw std::runtime_error("wrong image owner or digest");
            if (sqlite3_reset(image.get()) != SQLITE_OK)
                throw std::runtime_error(sqlite3_errmsg(shard.get()));
        }
        image.finish();
    } else {
        for (const auto* table : {"build",
                                  "image",
                                  "image_layout",
                                  "image_section",
                                  "code_owner",
                                  "companion",
                                  "remap",
                                  "body",
                                  "body_range",
                                  "coverage",
                                  "gap",
                                  "decoded_range",
                                  "open_flow",
                                  "exception_flow",
                                  "root",
                                  "import_slot",
                                  "export_forward",
                                  "dependency",
                                  "guard_table",
                                  "guard_target",
                                  "relocation",
                                  "image_family",
                                  "image_protection",
                                  "image_load_policy",
                                  "class_descriptor",
                                  "class_base",
                                  "pdb_class",
                                  "pdb_base",
                                  "pdb_vftable",
                                  "unlisted_vtable",
                                  "vtable",
                                  "vbtable",
                                  "slot_record"})
            if (Statement(shard.get(), std::format("SELECT 1 FROM {} LIMIT 1", table)).next())
                throw std::runtime_error("misplaced image metadata");
    }
    // These references are local even before the cross-shard body and evidence joins.
    if (Statement(shard.get(), R"sql(
            SELECT 1 FROM source s WHERE NOT EXISTS(SELECT 1 FROM unit WHERE id=s.unit_id)
            UNION ALL SELECT 1 FROM code_compiland c WHERE NOT EXISTS(SELECT 1 FROM unit WHERE id=c.unit_id)
            UNION ALL SELECT 1 FROM data_variable v WHERE NOT EXISTS(SELECT 1 FROM unit WHERE id=v.unit_id)
            UNION ALL SELECT 1 FROM definition d WHERE NOT EXISTS(SELECT 1 FROM unit WHERE id=d.unit_id)
            UNION ALL SELECT 1 FROM build_decision d WHERE NOT EXISTS(SELECT 1 FROM unit WHERE id=d.unit_id)
            UNION ALL SELECT 1 FROM line_span l WHERE NOT EXISTS(SELECT 1 FROM source WHERE id=l.source_id)
            UNION ALL SELECT 1 FROM name n WHERE NOT EXISTS(SELECT 1 FROM definition WHERE id=n.definition_id)
            UNION ALL SELECT 1 FROM instance i WHERE i.kind<>'fragment'
                AND NOT EXISTS(SELECT 1 FROM definition WHERE id=i.definition_id)
            LIMIT 1
        )sql")
            .next())
        throw std::runtime_error("detached compilation unit data");
}

std::string merge(const Options& opts, const Plan& plan, Database& db) {
    std::string shards = "[";
    for (unsigned i = 0; i < opts.shards; ++i) {
        const auto& path = plan.paths.at(i);
        const auto receipt = read_json(sidecar(path));
        const auto& values = object(receipt);
        const auto digest = file_digest(path);
        if (field(values, "plan", true) != plan.fingerprint ||
            field(values, "id", true) != std::to_string(i) ||
            field(values, "sha256", true) != digest)
            throw std::runtime_error("missing, stale, duplicated or mixed shard");
        Database shard(path);
        shard.read_committed(
            opts.validation_io, "verify_shard",
            [&] {
                if (shard.scalar("SELECT count(*) FROM shard") != "1" ||
                    shard.scalar("SELECT plan FROM shard") != plan.fingerprint ||
                    shard.scalar("SELECT id FROM shard") != std::to_string(i) ||
                    shard.scalar("PRAGMA user_version") != std::to_string(schema_version) ||
                    field(values, "totals", true) != sha256_hex(counts(shard)))
                    throw std::runtime_error("shard inventory does not match plan");
                verify_ownership(shard, plan, i, opts.shards);
                if (!i &&
                    opts.functions !=
                        shard.scalar("SELECT options FROM build").starts_with("mode=functions;"))
                    throw std::runtime_error("mixed index modes");
            },
            opts.timings);
        if (i)
            shards += ',';
        shards += std::format(R"({{"id":{},"sha256":"{}"}})", i, digest);
        db.run("ATTACH DATABASE ? AS part", utf8(path));
        db.exec("BEGIN");
        for (const auto* table : tables)
            db.exec(std::format("INSERT INTO main.{} SELECT * FROM part.{}", table, table));
        db.exec("COMMIT; DETACH DATABASE part");
        if (file_digest(path) != digest)
            throw std::runtime_error("shard changed during merge");
    }
    return shards + "]";
}
} // namespace

unsigned owner(std::string_view key, unsigned shards) {
    std::uint32_t hash = 2166136261u;
    for (char c : key)
        hash = (hash ^ static_cast<unsigned char>(c)) * 16777619u;
    return hash % shards;
}

void Writers::Lane::flush() {
    if (active.valid())
        active.get();
    if (!pending.empty())
        active = std::async(std::launch::async, [jobs = std::exchange(pending, {})] {
            for (const auto& job : jobs)
                job();
        });
}

Writers::Writers(const Options& opts, const Plan& plan)
    : opts_(opts), plan_(plan), databases_(opts.shards),
      lanes_(std::min({opts.threads / 3, opts.single ? 1u : opts.shards, 8u})) {
    for (unsigned i = 0; i < count(); ++i) {
        if (!enabled(i))
            continue;
        const auto& path = plan.paths[i];
        begin_output(path);
        auto& db = databases_[i];
        db = std::make_unique<Database>(stage(path) / "data.sqlite", Database::Open::create);
        db->exec(schema.substr(0, schema_split));
        db->exec("CREATE TABLE shard(id INTEGER PRIMARY KEY,plan TEXT); BEGIN");
        db->run("INSERT INTO shard VALUES(?,?)", i, plan.fingerprint);
    }
}

void Writers::add(unsigned shard, std::function<void(Database&)> write) {
    if (!enabled(shard))
        return;
    auto* db = databases_.at(shard).get();
    if (failure_)
        std::rethrow_exception(failure_);
    if (lanes_.empty()) {
        try {
            write(*db);
        } catch (...) {
            failure_ = std::current_exception();
            throw;
        }
        return;
    }
    auto& lane = lanes_[shard % lanes_.size()];
    lane.pending.emplace_back([db, write = std::move(write)] { write(*db); });
    if (lane.pending.size() >= 2048)
        lane.flush();
}

void Writers::finish() {
    if (failure_)
        std::rethrow_exception(failure_);
    for (auto& lane : lanes_)
        lane.flush();
    for (auto& lane : lanes_)
        lane.flush();
    for (unsigned i = 0; i < count(); ++i) {
        auto& db = databases_[i];
        if (!db)
            continue;
        db->commit();
        std::string totals;
        db->read_committed(
            opts_.validation_io, "finish_shard",
            [&] {
                db->integrity_check();
                totals = sha256_hex(counts(*db));
            },
            opts_.timings);
        db.reset();
        const auto& path = plan_.paths[i];
        install(path);
        publish(sidecar(path),
                std::format(R"({{"id":"{}","plan":"{}","sha256":"{}","totals":"{}"}})", i,
                            plan_.fingerprint, file_digest(path), totals));
    }
}

int export_index(const Options& opts) {
    using Clock = std::chrono::steady_clock;
    auto phase = [&opts, start = Clock::now()](std::string_view name) mutable {
        if (opts.timings) {
            const auto end = Clock::now();
            const auto us = std::chrono::duration_cast<std::chrono::microseconds>(end - start);
            std::cerr << std::format(R"({{"phase":"{}","elapsed_us":{}}})", name, us.count())
                      << '\n';
            start = Clock::now();
        }
    };
    const auto index = opts.output / "index.sqlite";
    const auto manifest = opts.output / "manifest.json";
    if (fs::exists(manifest) || fs::exists(index) || fs::exists(stage(index)))
        throw std::runtime_error("use a fresh output directory");
    const auto plan = make_plan(opts);
    phase("plan");
    if (!opts.merge) {
        Writers writers(opts, plan);
        extract(opts, plan, writers);
        phase("extract");
        writers.finish();
        phase("finish_shards");
        if (opts.single)
            return 3;
    }
    begin_output(index);
    std::string shards, logical, totals, losses, coverage;
    bool complete{};
    {
        Database db(stage(index) / "data.sqlite", Database::Open::create);
        db.exec(schema.substr(0, schema_split));
        shards = merge(opts, plan, db);
        phase("merge");
        db.exec("BEGIN");
        db.exec(schema.substr(schema_split, schema_queries - schema_split));
        db.exec(R"sql(
            UPDATE companion AS c SET status=CASE g.code WHEN 'stripped-pdb' THEN 'stripped'
                                                          ELSE 'minimal' END
            FROM gap g WHERE c.image_id=g.image_id AND c.kind='pdb' AND c.status='matched'
              AND g.family='pdb.module' AND g.code IN ('stripped-pdb','minimal-pdb');
        )sql");
        associate(db, opts.functions);
        db.exec(schema.substr(schema_queries, schema_function_indexes - schema_queries));
        if (opts.functions)
            db.exec(schema.substr(schema_function_indexes));
        phase("associate");
        resolve_calls(db, plan);
        phase("resolve_calls");
        if (!opts.functions)
            db.exec(R"sql(
                INSERT INTO gap
                SELECT i.instance_id||':invocation',i.image_id,i.instance_id,'inline',
                       CASE WHEN count(a.line_id)=0 THEN 'missing_inline_invocation'
                            ELSE 'ambiguous_inline_invocation' END,
                       'Unique call line in the immediate parent',i.start,i.end,i.evidence_id
                FROM inlined_at i LEFT JOIN inline_invocation a ON a.instance_id=i.instance_id
                GROUP BY i.instance_id HAVING count(a.line_id)<>1;
                INSERT INTO gap
                SELECT a.line_id||':owner',u.image_id,a.line_id,'lines',
                       'ambiguous_line_owner','Unique compiler contribution for this line',
                       l.start,l.end,l.evidence_id
                FROM line_instance a JOIN line_span l ON l.id=a.line_id
                JOIN source s ON s.id=l.source_id JOIN unit u ON u.id=s.unit_id
                WHERE a.attribution='ambiguous' GROUP BY a.line_id;
            )sql");
        db.commit();
        db.read_committed(
            opts.validation_io, "merged",
            [&] {
                if (!opts.defer_validation)
                    db.validate();
                totals = counts(db, true);
                losses = db.scalar("SELECT count(*) FROM gap");
                coverage = family_summary(db);
                complete = losses == "0" &&
                           db.scalar("SELECT count(*) FROM coverage WHERE NOT complete") == "0";
                phase("validate");
                logical = db.digest();
            },
            opts.timings);
        phase("digest");
    }
    std::string inputs = "[";
    for (const auto& input : plan.images) {
        if (inputs.size() > 1)
            inputs += ',';
        inputs += std::format(R"({{"id":{},"sha256":"{}","debug_sha256":"{}"{}}})", quote(input.id),
                              input.digest, input.debug_digest,
                              input.metadata ? R"(,"extraction":"metadata")" : "");
    }
    install(index);
    const auto scope =
        opts.functions
            ? R"("mode":"functions","function_graph_version":1,"families":["identity","symbols","inline","function_bytes","function_ranges","function_protection","transfers","call","indirect_call","function_type","compiler_relation","thunk","address_taken","root","function_addresses","guard_cf","guard_target","unscanned","dependencies","caller_inventory","code_provenance","call_endpoints","data_variable","exception_flow","external_targets","pointer_paths"],)"
              R"("caller_evidence_requires":["complete_function_inventory","no_unscanned_ranges","call","indirect_call","dependencies","providers","audit_address_provenance"],)"
            : R"("mode":"audit","families":["identity","symbols","lines","inline","transfers","inventory","decisions","call","indirect_call","address_taken","guard_cf","guard_target","vtable","vtable_slot","class_base","function_type","thunk","root","unscanned","dependencies","caller_inventory","caller_partition","code_addresses","code_provenance","call_endpoints","data_variable","exception_flow","external_targets","pointer_paths"],)"
              R"("caller_evidence_requires":["no_unscanned_ranges","call","indirect_call","dependencies","providers","caller_partition","code_addresses","address_taken","root"],)";
    publish(manifest,
            std::format(
                R"({{"schema_version":{},"version":"{}","commit":"{}","plan":"{}","inputs":{}],)"
                R"("manifest_sha256":"{}","backend":"builtin:1","sqlite_version":"{}",)"
                R"("capstone_version":"5.0.6","address":"image-relative-byte-rva-hex16",)"
                "{}"
                R"("coverage":{},"caller_evidence_complete":false,)"
                R"("threads":{},"max_records":{},"shards":{},"counts":{},"gaps":{},"sha256":"{}",)"
                R"("logical_digest":"{}","validation":"{}","finished":true,"complete":{}}})",
                schema_version, version, commit, plan.fingerprint, inputs, plan.manifest_digest,
                sqlite3_libversion(), scope, coverage, opts.threads, opts.max_records, shards,
                totals, losses, file_digest(index), logical,
                opts.defer_validation ? "deferred" : "passed", complete));
    phase("publish");
    return complete ? 0 : 3;
}
} // namespace peelf::index
