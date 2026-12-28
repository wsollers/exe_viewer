// SPDX-License-Identifier: BSD-2-Clause
#include "export.hpp"
#include "facts.hpp"
#include "schema.hpp"
#include "symbol_detail.hpp"

#include <peelf/analysis/graphs/transfers.hpp>
#include <peelf/foundation/endian_reader.hpp>
#include <peelf/images/common/shared_image.hpp>
#include <peelf/storage/bytes.hpp>
#include <peelf/symbols/dwarf/dwarf.hpp>
#include <peelf/symbols/index/records.hpp>
#include <peelf/symbols/pdb/pdb.hpp>

#include <algorithm>
#include <charconv>
#include <format>
#include <set>
#include <unordered_set>

namespace peelf::index {
std::string hex(std::uint64_t n) { return std::format("{:016x}", n); }
std::optional<std::string> address(std::optional<std::uint64_t> n) {
    return n ? std::optional(hex(*n)) : std::nullopt;
}

namespace {
using Number = std::uint64_t;
using Text = std::optional<std::string>;

std::string match(IdentityVerdict verdict) {
    if (verdict == IdentityVerdict::Verified)
        return "matched";
    return verdict == IdentityVerdict::Mismatched ? "mismatched" : "unknown";
}

storage::ByteLease mapped(const fs::path& path, std::string_view expected) {
    auto input = storage::map_file(path);
    if (!input)
        throw std::invalid_argument(input.error().message);
    if (sha256_hex(input->bytes()) != expected)
        throw std::invalid_argument("input changed after work plan was frozen (SHA-256 mismatch)");
    return std::move(*input);
}

Result<std::unique_ptr<IBinaryImage>> parse_mapping(const storage::ByteLease& data) {
    return parse_shared_image({std::make_shared<storage::ByteLease>(data), data.data()},
                              data.size());
}

struct BudgetStop {};

struct Body {
    Extent extent;
    std::string evidence, origin;
};

// An overlap, virtual-only suffix or split across sections does not identify
// a single file interval. The prefix maximum also catches nested sections.
class CodeMap {
    struct Mapping {
        Number start, end, file, backed, previous_end;
        std::string section;
    };
    std::vector<Mapping> sections_;

  public:
    CodeMap(const IBinaryImage& image, Number length) {
        for (const auto& s : image.sections()) {
            const auto size = s.virtual_size ? s.virtual_size : s.file_size;
            if (!size || s.virtual_address < image.image_base() ||
                !checked_add_u64(s.virtual_address, size))
                continue;
            const auto start = s.virtual_address - image.image_base();
            const auto available = s.file_offset < length ? length - s.file_offset : 0;
            sections_.push_back({start, start + size, s.file_offset,
                                 s.executable ? std::min(s.file_size, available) : 0, 0, s.name});
        }
        std::ranges::sort(sections_, {}, &Mapping::start);
        Number previous{};
        for (auto& s : sections_) {
            s.previous_end = previous;
            previous = std::max(previous, s.end);
        }
    }

    std::optional<Number> offset(Number begin, Number end, std::string* name = nullptr) const {
        const auto next = std::ranges::upper_bound(sections_, begin, {}, &Mapping::start);
        if (next == sections_.begin() || begin >= end ||
            (next != sections_.end() && next->start < end))
            return {};
        const auto& s = *std::prev(next);
        if (s.previous_end > begin || end > s.end)
            return {};
        if (name)
            *name = s.section;
        if (end - s.start > s.backed)
            return {};
        return s.file + (begin - s.start);
    }
};

struct Companion {
    std::string kind, digest, identity, method, status;
    storage::ByteLease data;
    std::unique_ptr<IBinaryImage> image;
};

Companion verify_debug(const Input& in, const IBinaryImage& image) {
    Companion result;
    const bool pe = image.format() == Format::PE;
    result.kind = pe ? "pdb" : "split";
    result.method = pe ? "rsds_guid_age" : "elf_build_id";
    if (in.debug.empty()) {
        if (!pe && has_embedded_dwarf(image)) {
            result.kind = "embedded";
            result.method = "embedded";
            result.digest = in.digest;
            result.identity = extract_image_identity(image).primary_identifier();
            result.status = "matched";
        } else {
            result.status =
                (pe ? !image.pe_debug_directories().empty() : image.gnu_debuglink() != nullptr)
                    ? "missing"
                    : "stripped";
        }
    } else if (in.debug_digest.empty()) {
        result.status = "missing";
    } else {
        result.digest = in.debug_digest;
        result.data = mapped(in.debug, in.debug_digest);
        result.status = "malformed";
        if (pe) {
            if (const auto id = read_pdb_identity(result.data.bytes())) {
                result.identity = "rsds:";
                for (auto byte : id->guid)
                    result.identity += std::format("{:02x}", byte);
                result.identity += ":" + std::to_string(id->info_age);
                if (id->dbi_age && id->dbi_age != id->info_age)
                    result.identity += ":dbi:" + std::to_string(*id->dbi_age);
                result.status = match(compare_pdb_identity(*id, image));
            } else if (id.error().message.starts_with("MSF resource limit:")) {
                result.status = "resource_limit";
            }
        } else if (auto debug = parse_mapping(result.data)) {
            result.image = std::move(*debug);
            const auto identity = extract_image_identity(*result.image);
            result.identity = identity.primary_identifier();
            if (identity.elf_build_id_hex.empty() ||
                extract_image_identity(image).elf_build_id_hex.empty())
                result.method = "debuglink_crc";
            result.status =
                match(compare_debug_identity(*result.image, result.data.bytes(), image).verdict);
            if (result.image->format() != Format::ELF ||
                result.image->architecture() != image.architecture())
                result.status = "mismatched";
            else if (result.status == "matched" && !has_embedded_dwarf(*result.image))
                result.status = "stripped";
        }
    }
    if (!in.expected_debug.empty() && !result.digest.empty() && result.digest != in.expected_debug)
        result.status = "mismatched";
    return result;
}

class Collector final : public Sink {
  public:
    Collector(const Plan& plan, const Input& input, Writers& writers, Number& remaining,
              Number limit)
        : plan_(plan), input_(input), out_(writers), remaining_(remaining), limit_(limit),
          id_(input.id), digest_(input.digest), facts_(
                                                    out_, id_, *this,
                                                    [this](std::string locator, unsigned shard) {
                                                        return evidence(std::move(locator), shard);
                                                    },
                                                    [this] { consume(); }) {}

    void run();
    CallRecordSink* calls() noexcept override { return &facts_; }
    bool wants_line_spans() const noexcept override { return !out_.functions(); }
    bool wants_vtable_points() const noexcept override { return out_.functions(); }
    void vtable_point(Number rva) override { vtable_points_.push_back(rva); }
    void function(const Function&) override;
    void line(const Line&) override;
    void counts(const Counts&) override;
    void gap(const Loss&) override;

  private:
    const Plan& plan_;
    const Input& input_;
    Writers& out_;
    Number& remaining_;
    Number limit_;
    std::string id_, digest_, provider_{"image"};
    Number serial_{};
    std::vector<Body> bodies_;
    std::vector<Number> vtable_points_;
    std::unordered_set<std::string> units_, populated_;
    std::map<std::string, std::string> inventory_;
    std::string last_source_, last_key_;
    FactWriter facts_;
    std::optional<CodeMap> code_;

    void consume() {
        if (limit_) {
            if (!remaining_)
                throw BudgetStop{};
            --remaining_;
        }
    }
    std::string unit(const std::string& context, std::string object = {}, std::string library = {});
    Text source(const std::string& unit_id, const std::string& path, const std::string& digest,
                const std::string& evidence, std::string compiled = "unknown");
    std::string evidence(std::string locator, unsigned shard = 0);
    void inventory();
    void scan(const IBinaryImage&, std::span<const std::uint8_t>);
    void record_bodies(const IBinaryImage&);
    void missing(std::string family, std::string code, std::string needed) {
        gap({family, {}, family, code, needed, {}, {}});
        Counts empty;
        empty.family = family;
        empty.basis = "unavailable";
        counts(empty);
    }
};

std::string Collector::evidence(std::string locator, unsigned shard) {
    auto key = id_ + ":e:" + std::to_string(++serial_);
    out_.add(shard, [key, image = id_, digest = digest_, provider = provider_,
                     locator = std::move(locator)](Database& db) {
        db.run("INSERT INTO evidence VALUES(?,?,?,?,?,?)", key, image, digest, provider, locator,
               "builtin");
    });
    return key;
}

std::string Collector::unit(const std::string& context, std::string object, std::string library) {
    const auto key = id_ + ":u:" + context;
    const bool has_object = !object.empty() || !library.empty();
    if (units_.insert(key).second) {
        if (has_object)
            populated_.insert(key);
        out_.add(owner(key, out_.count()), [key, id = id_, context, object, library](Database& db) {
            db.run("INSERT INTO unit VALUES(?,?,?,?,?)", key, id, context, object, library);
        });
    } else if (has_object && populated_.insert(key).second) {
        out_.add(owner(key, out_.count()), [key, object, library](Database& db) {
            db.run("UPDATE unit SET "
                   "object=coalesce(nullif(object,''),?),library=coalesce(nullif(library,''),?) "
                   "WHERE id=? AND (object='' OR library='')",
                   object, library, key);
        });
    }
    return key;
}

Text Collector::source(const std::string& unit_id, const std::string& path,
                       const std::string& digest, const std::string& ev, std::string compiled) {
    if (path.empty() && digest.empty())
        return {};
    const auto key = unit_id + '\0' + path + '\0' + digest;
    if (key == last_key_ && compiled == "unknown")
        return last_source_;
    auto mapped_path = path;
    std::size_t longest{};
    for (const auto& [from, to] : plan_.remaps) {
        if (from.size() > longest && path.starts_with(from)) {
            mapped_path = to + path.substr(from.size());
            longest = from.size();
        }
    }
    auto source_id = id_ + ":s:" + sha256_hex(key);
    if (const auto it = inventory_.find(key); it != inventory_.end()) {
        if (compiled != "unknown" && compiled != it->second)
            throw std::runtime_error("conflicting compilation inventory");
    } else {
        if (compiled != "unknown")
            inventory_.emplace(key, compiled);
        out_.add(owner(unit_id, out_.count()), [=](Database& db) {
            db.run("INSERT INTO source VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING", source_id,
                   unit_id, path, mapped_path, digest, compiled, ev);
        });
    }
    last_key_ = key;
    last_source_ = source_id;
    return source_id;
}

void Collector::function(const Function& f) {
    consume();
    const auto uid = unit(f.unit, f.object, f.library);
    const auto shard = owner(uid, out_.count());
    const auto ev = evidence(f.locator, shard);
    const auto sid = source(uid, f.source, f.source_digest, ev);
    const auto key = id_ + ":d:" + f.locator;
    const auto parent = f.parent.empty() ? Text{} : Text(id_ + ":d:" + f.parent);
    // A DIE or IPI identity can have several disjoint physical instances. A public
    // name or a shared address, by contrast, is not a logical identity.
    const auto definition = f.kind == "fragment" && parent ? *parent
                            : f.compiler_id.empty()        ? key
                                                           : uid + ":compiler:" + f.compiler_id;
    if (f.size > UINT64_MAX - f.start) {
        gap({"symbols", f.unit, f.locator, "range_overflow", "valid record extent", {}, {}});
        return;
    }
    Text body;
    if (f.size && f.kind != "inline") {
        bodies_.push_back({{f.start, f.start + f.size}, ev, provider_});
        body = id_ + ":" + hex(f.start) + ":" + hex(f.start + f.size);
    }
    out_.add(shard, [=](Database& db) {
        if (f.kind != "fragment") {
            db.run("INSERT INTO definition VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING",
                   definition, uid, sid, f.line, f.column, f.compiler_id, ev);
            if (!f.name.empty())
                db.run("INSERT INTO name VALUES(?,?,?) ON CONFLICT DO NOTHING", definition,
                       "original", f.name);
            if (!f.linkage.empty())
                db.run("INSERT INTO name VALUES(?,?,?) ON CONFLICT DO NOTHING", definition,
                       "linkage", f.linkage);
        }
        if (f.size || f.kind != "declaration")
            db.run("INSERT INTO instance VALUES(?,?,?,?,?,?,?,?,?)", key, definition, body,
                   hex(f.start), f.size ? Text(hex(f.start + f.size)) : Text{}, f.kind, parent,
                   f.size ? "exact" : "unavailable", ev);
    });
}

void Collector::line(const Line& line) {
    consume();
    const auto uid = unit(line.unit);
    const auto shard = owner(uid, out_.count());
    const auto ev = evidence(line.locator, shard);
    const auto sid = source(uid, line.source, line.source_digest, ev);
    if (!sid || !line.line || (line.end && *line.end <= line.start)) {
        gap({"lines", line.unit, line.locator, "invalid_line_span", "valid source and range",
             line.start, line.end});
        return;
    }
    const auto key = id_ + ":l:" + line.locator;
    const auto parent = id_ + ":d:" + line.function;
    out_.add(shard, [=](Database& db) {
        db.run("INSERT INTO line_span VALUES(?,?,?,?,?,?,?,?,?,?)", key, sid, hex(line.start),
               address(line.end), line.line, line.column, line.end_line ? line.end_line : line.line,
               line.end_column, line.discriminator, ev);
        if (!line.function.empty())
            db.run("INSERT INTO line_instance VALUES(?,?,?)", key, parent, "exact");
    });
}

void Collector::counts(const Counts& c) {
    const auto ev = evidence(c.family + ":" + c.unit);
    const auto scope = c.unit.empty() ? id_ : id_ + ":u:" + c.unit;
    const bool complete = !(c.skipped || c.unsupported || c.malformed) &&
                          (!c.expected || c.read == *c.expected) && c.basis != "unavailable";
    out_.add(0, [=, image = id_](Database& db) {
        db.run("INSERT INTO coverage VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", ev, image, scope,
               c.family,
               c.family == "executable_bytes" || c.family == "function_bytes" ? "bytes" : "records",
               c.basis, c.expected, c.read, c.emitted, c.coalesced, c.skipped, c.unsupported,
               c.malformed, complete, ev);
    });
}

void Collector::gap(const Loss& g) {
    const auto ev = evidence(g.locator);
    const auto scope = g.unit.empty() ? id_ : id_ + ":u:" + g.unit;
    out_.add(0, [=, image = id_](Database& db) {
        db.run("INSERT INTO gap VALUES(?,?,?,?,?,?,?,?,?)", ev, image, scope, g.family, g.code,
               g.needed, address(g.start), address(g.end), ev);
    });
}

void Collector::inventory() {
    provider_ = "manifest";
    digest_ = plan_.manifest_digest;
    const auto* entries = find_field(input_.records, "units");
    if (!entries && !out_.functions()) {
        missing("inventory", "missing_inventory",
                "authoritative compilation inventory and source digests");
    } else if (entries) {
        if (!entries->as_array())
            throw std::runtime_error("units must be an array");
        Number n{};
        for (const auto& entry : *entries->as_array()) {
            const auto& row = object(entry);
            const auto uid =
                unit(field(row, "id", true), field(row, "object"), field(row, "library"));
            const auto ev = evidence("units:" + std::to_string(n++));
            const auto digest = field(row, "digest");
            auto status = field(row, "compilation", true);
            if (status != "compiled" && status != "excluded")
                throw std::runtime_error("invalid compilation decision");
            if (digest.empty()) {
                status = "unknown";
                gap({"inventory",
                     field(row, "id"),
                     "units",
                     "missing_source_identity",
                     "source content digest",
                     {},
                     {}});
            }
            source(uid, field(row, "path", true), digest, ev, status);
        }
        counts({"inventory", {}, "manifest units", n, n, n});
    }
    if (out_.functions())
        return;
    const auto* decisions = find_field(input_.records, "decisions");
    if (!decisions) {
        missing("decisions", "missing_link_decisions", "compiler and linker disposition records");
        return;
    }
    if (!decisions->as_array())
        throw std::runtime_error("decisions must be an array");
    Number n{};
    for (const auto& entry : *decisions->as_array()) {
        const auto& row = object(entry);
        const auto context = field(row, "unit", true);
        const auto uid = unit(context);
        const auto name = field(row, "definition", true);
        const auto reason = field(row, "reason", true);
        const auto decision = field(row, "decision", true);
        const auto compiler = field(row, "compiler_id");
        const auto extent = field(row, "extent");
        const auto digest = field(row, "digest");
        if (!extent.empty() &&
            (extent != "all_instances_in_image" || compiler.empty() ||
             (decision != "linker_discarded" && decision != "not_emitted") ||
             field(row, "source", true).empty() || !digest.starts_with("sha256:") ||
             digest.size() != 71 || digest.find_first_not_of("0123456789abcdef", 7) != digest.npos))
            throw std::runtime_error("invalid exhaustive disposition identity or scope");
        const auto locator = field(row, "locator", true);
        const auto artifact = field(row, "artifact", true);
        const auto found = input_.artifacts.find(artifact);
        if (found == input_.artifacts.end() || found->second != field(row, "sha256", true)) {
            gap({"decisions",
                 context,
                 locator,
                 "missing_link_decisions",
                 "matching disposition artifact",
                 {},
                 {}});
            continue;
        }
        digest_ = found->second;
        provider_ = "link_record";
        const auto ev = evidence(locator);
        const auto key = id_ + ":decision:" + std::to_string(n++);
        const auto sid = source(uid, field(row, "source"), digest, ev);
        out_.add(owner(uid, out_.count()), [=, image = id_](Database& db) {
            db.run("INSERT INTO definition VALUES(?,?,?,0,0,?,?)", key, uid, sid, compiler, ev);
            db.run("INSERT INTO name VALUES(?,?,?)", key, "original", name);
            db.run("INSERT INTO build_decision VALUES(?,?,?,?,?,?,?,?)", key, image, uid, key,
                   decision, reason, ev, extent);
        });
    }
    digest_ = plan_.manifest_digest;
    provider_ = "manifest";
    const Number expected = decisions->as_array()->size();
    counts({"decisions", {}, "manifest decisions", expected, expected, n, 0, expected - n});
}

void Collector::record_bodies(const IBinaryImage& image) {
    std::stable_sort(bodies_.begin(), bodies_.end(), [](const Body& a, const Body& b) {
        return std::tie(a.extent.start, a.extent.end) < std::tie(b.extent.start, b.extent.end);
    });
    bodies_.erase(std::unique(bodies_.begin(), bodies_.end(),
                              [](const Body& a, const Body& b) {
                                  return a.extent.start == b.extent.start &&
                                         a.extent.end == b.extent.end;
                              }),
                  bodies_.end());
    for (const auto& b : bodies_) {
        const auto start = hex(b.extent.start);
        const auto end = hex(b.extent.end);
        const auto body = id_ + ":" + start + ":" + end;
        std::string section;
        std::optional<Number> file;
        if (code_) {
            file = code_->offset(b.extent.start, b.extent.end, &section);
            if (!file)
                gap({"function_ranges",
                     {},
                     "section table",
                     "unavailable_file_interval",
                     "One unambiguous file-backed executable section",
                     b.extent.start,
                     b.extent.end});
        } else
            for (const auto& s : image.sections()) {
                if (s.virtual_address < image.image_base())
                    continue;
                const Number base = s.virtual_address - image.image_base();
                if (b.extent.start >= base &&
                    b.extent.end - base <= std::max(s.virtual_size, s.file_size)) {
                    section = s.name;
                    break;
                }
            }
        out_.add(0, [=, image_id = id_](Database& db) {
            db.run("INSERT INTO body VALUES(?,?,?,?,?)", body, image_id, b.origin, "recorded",
                   b.evidence);
            const auto length = b.extent.end - b.extent.start;
            db.run("INSERT INTO body_range VALUES(?,?,?,?,?,?,?)", body, section, start, end,
                   hex(length), address(file), file ? Text(hex(*file + length)) : Text{});
        });
    }
    if (code_)
        counts({"function_ranges",
                {},
                "distinct recorded physical extents",
                {},
                bodies_.size(),
                bodies_.size()});
}

void Collector::scan(const IBinaryImage& image, std::span<const std::uint8_t> bytes) {
    std::vector<Extent> extents;
    std::vector<Extent> covered;
    extents.reserve(bodies_.size());
    for (const auto& body : bodies_) {
        extents.push_back(body.extent);
        if (code_) {
            if (covered.empty() || body.extent.start > covered.back().end)
                covered.push_back(body.extent);
            else
                covered.back().end = std::max(covered.back().end, body.extent.end);
        }
    }
    std::vector<Number> slots;
    std::set<Number> pending, inspected;
    const auto ev = evidence(code_ ? "recorded functions:capstone-5.0.6"
                                   : "executable sections:capstone-5.0.6");
    const auto store = [&](const Transfer& t, const std::string& witness) {
        consume();
        const auto next = t.site + t.instruction_size;
        const auto file = code_ ? code_->offset(t.site, next) : std::nullopt;
        if (code_) {
            if (const auto slot = t.slot ? t.slot : t.loaded_slot)
                slots.push_back(*slot);
            if (t.target && !inspected.contains(*t.target)) {
                const auto it = std::ranges::upper_bound(covered, *t.target, {}, &Extent::start);
                if (it == covered.begin() || std::prev(it)->end <= *t.target)
                    pending.insert(*t.target);
            }
        }
        const auto shard = static_cast<unsigned>((t.site >> 16) % out_.count());
        out_.add(shard, [=, image_id = id_](Database& db) {
            db.run("INSERT INTO transfer VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", image_id,
                   hex(t.site), address(t.target), t.kind, t.resolution, t.mnemonic, witness,
                   t.displacement, t.base_register, t.index_register, address(t.slot),
                   address(t.loaded_slot), hex(next), address(file));
        });
    };
    Number sites{};
    const auto scan_regions = code_ ? scan_function_transfers : scan_transfers;
    auto result = scan_regions(
        image, bytes, extents,
        [&](const Transfer& t) {
            store(t, ev);
            ++sites;
        },
        [&](Number start, Number end, std::string_view reason) {
            gap({"transfers",
                 {},
                 code_ ? "recorded functions" : "executable sections",
                 std::string(reason),
                 "decodable executable bytes and instruction boundaries",
                 start,
                 end});
        },
        [&](Number start, Number end) {
            out_.add(0, [=, image_id = id_](Database& db) {
                db.run("INSERT INTO decoded_range VALUES(?,?,?,?)", image_id, hex(start), hex(end),
                       ev);
            });
        },
        [&](const CodeAddressUse& use) { facts_.code_use(use.site, use.target, use.kind); });
    if (!result) {
        missing("transfers", "unsupported_decoder", result.error().message);
        if (!code_)
            return;
        missing("function_bytes", "unsupported_decoder", result.error().message);
    }
    if (code_) {
        if (result && extents.empty())
            missing("function_bytes", "no_function_extents",
                    "Verified debug records or image functions with explicit boundaries");
        else if (result)
            counts({"function_bytes",
                    {},
                    "union of recorded function ranges only",
                    result->processed + result->unread,
                    result->processed,
                    result->processed,
                    0,
                    result->unread});
        Number stubs{};
        const auto stub_ev = evidence("referenced unowned jump entries:capstone-5.0.6");
        while (!pending.empty()) {
            const auto rva = *pending.begin();
            pending.erase(pending.begin());
            inspected.insert(rva);
            const auto row = decode_jump_stub(image, bytes, rva);
            if (!row)
                missing("thunk", "stub_decoder_failure", row.error().message);
            else if (*row) {
                store(**row, stub_ev);
                ++stubs;
            }
        }
        counts({"stub_probes",
                {},
                "distinct referenced destinations outside recorded ranges",
                {},
                inspected.size(),
                stubs,
                inspected.size() - stubs});
        std::ranges::sort(slots);
        slots.erase(std::unique(slots.begin(), slots.end()), slots.end());
        if (const auto visited = visit_image_facts(image, bytes, facts_, std::span(slots));
            !visited)
            missing("image_facts", "image_facts_unavailable", visited.error().message);
        if (facts_.needs_classes()) {
            if (const auto visited =
                    visit_class_facts(image, bytes, facts_, std::span(vtable_points_));
                !visited)
                missing("rtti", "class_facts_unavailable", visited.error().message);
        }
        if (!result)
            return;
    } else
        counts({"executable_bytes",
                {},
                "union of executable section and file-backed executable ELF load bytes",
                result->processed + result->unread,
                result->processed,
                result->processed,
                0,
                result->unread});
    counts({"transfers",
            {},
            code_ ? "recorded function instructions; edge and stub candidates only"
                  : "decoded instruction stream",
            {},
            result->instructions,
            sites,
            result->instructions - sites,
            result->unread ? 1u : 0u});
}

void Collector::run() {
    const auto& in = input_;
    std::string format, machine, identity, status = "missing";
    storage::ByteLease data;
    std::unique_ptr<IBinaryImage> image;
    Companion debug;
    if (!in.digest.empty()) {
        data = mapped(in.path, in.digest);
        if (auto parsed = parse_mapping(data)) {
            image = std::move(*parsed);
            format = to_string(image->format());
            machine = to_string(image->architecture());
            identity = extract_image_identity(*image).primary_identifier();
            status = (image->format() == Format::PE || image->format() == Format::ELF)
                         ? "matched"
                         : "unsupported";
            if ((!in.expected.empty() && in.expected != in.digest) ||
                (!in.identity.empty() && in.identity != identity))
                status = "mismatched";
            if (status == "matched")
                debug = verify_debug(in, *image);
        } else {
            status = detect_format(data.bytes()) == Format::MachO ? "unsupported" : "malformed";
        }
    }
    const auto ev = evidence("image headers");
    out_.add(0, [=, build_id = plan_.id, &in](Database& db) {
        db.run("INSERT INTO image VALUES(?,?,?,?,?,?,?,?,?,?)", in.id, build_id, format, machine,
               in.digest, in.expected, identity, in.identity, status, ev);
    });
    counts({"identity", {}, "manifest image", 1, image ? 1u : 0u, 1});
    if (status != "matched") {
        missing("image", status + "_image", "expected image with matching digest and identity");
        if (out_.functions()) {
            for (const auto* family : {"symbols", "inline", "transfers", "function_bytes",
                                       "function_ranges", "function_protection"})
                missing(family, "unavailable_image", "verified image for this scope");
            return;
        }
        for (const auto* family : {"symbols", "lines", "inline", "transfers", "executable_bytes",
                                   "inventory", "decisions"})
            missing(family, "unavailable_image", "verified image for this scope");
        return;
    }
    provider_ = debug.kind;
    digest_ = debug.digest;
    const auto debug_ev = evidence("companion identity");
    out_.add(0, [id = id_, kind = debug.kind, digest = debug.digest, expected = in.expected_debug,
                 actual = debug.identity, method = debug.method, state = debug.status,
                 debug_ev](Database& db) {
        db.run("INSERT INTO companion VALUES(?,?,?,?,?,?,?,?)", id, kind, digest, expected, actual,
               method, state, debug_ev);
    });
    inventory();
    if (out_.functions())
        code_.emplace(*image, data.bytes().size());
    provider_ = debug.kind;
    digest_ = debug.digest;
    bool recorded = false;
    try {
        if (debug.status == "matched") {
            auto parsed = debug.kind == "pdb" ? visit_pdb(debug.data.bytes(), *image, *this)
                          : debug.image
                              ? visit_dwarf(debug.data.bytes(), *debug.image, *image, *this)
                              : visit_dwarf(data.bytes(), *image, *image, *this);
            if (!parsed)
                missing("debug",
                        parsed.error().message.starts_with("MSF resource limit:")
                            ? "resource_limit"
                            : "malformed_debug_stream",
                        parsed.error().message);
        } else {
            missing("debug",
                    debug.status == "resource_limit" ? debug.status : debug.status + "_companion",
                    debug.status == "resource_limit"
                        ? "MSF resource limit; larger stream directory budget"
                        : "matching explicit companion or embedded debug records");
            for (const auto* family : {"symbols", "lines", "inline"})
                if (!out_.functions() || std::string_view(family) != "lines")
                    missing(family, "unavailable_debug", "verified debug records");
        }
        digest_ = in.digest;
        provider_ = "image";
        if (out_.functions())
            facts_.protection(*image, data.bytes());
        for (const auto& warning : image->parse_warnings())
            gap({"image",
                 {},
                 "image headers",
                 "image_reader_warning",
                 std::string(warning),
                 {},
                 {}});
        for (const auto& fn : image->pe_runtime_functions()) {
            if (fn.end_address_rva > fn.begin_address_rva) {
                consume();
                bodies_.push_back({{fn.begin_address_rva, fn.end_address_rva},
                                   evidence("runtime:" + hex(fn.file_offset)),
                                   "unwind"});
            }
        }
        Number index{};
        for (const auto& s : image->symbols()) {
            ++index;
            if (s.type != 2 || !s.section_index || s.virtual_address < image->image_base())
                continue;
            Function symbol;
            symbol.locator = "symbol:" + std::to_string(index);
            symbol.unit = "image";
            symbol.name = s.name;
            symbol.start = s.virtual_address - image->image_base();
            symbol.size = s.size;
            function(symbol);
        }
        record_bodies(*image);
        recorded = true;
        if (!out_.functions()) {
            if (const auto result = visit_image_facts(*image, data.bytes(), facts_); !result)
                missing("image_facts", "image_facts_unavailable", result.error().message);
            if (const auto result = visit_class_facts(*image, data.bytes(), facts_); !result)
                missing("rtti", "class_facts_unavailable", result.error().message);
        }
        scan(*image, data.bytes());
    } catch (const BudgetStop&) {
        if (!recorded)
            record_bodies(*image);
        missing("remaining_records", "budget_stop",
                std::format(
                    "max_records={}; observed={}; raise limit to process remaining image families",
                    limit_, limit_ - remaining_));
        missing("transfers", "budget_stop", "Complete instruction scan and address operands");
    }
}
} // namespace

MatchedPdb match_pdb(sqlite3* db, std::string_view scope, const Options& opts) {
    if (opts.image.empty() || opts.debug.empty())
        throw std::invalid_argument("PDB queries require explicit --image PE and --debug PDB");
    Statement row(db, R"sql(
        SELECT i.sha256,i.identity,c.sha256,c.identity FROM image i
        JOIN companion c ON i.id=c.image_id WHERE i.id=?1 AND i.format='PE'
        AND i.status='matched' AND c.status='matched' AND c.kind='pdb'
        AND c.method='rsds_guid_age')sql");
    row.bind(1, scope);
    if (!row.next())
        throw std::invalid_argument("Expected a PE image scope with a matched indexed PDB");
    Input input;
    input.debug = opts.debug;
    input.debug_digest = row.text(2);
    const auto data = mapped(opts.image, row.text(0));
    auto image = parse_mapping(data);
    if (!image || (*image)->format() != Format::PE ||
        extract_image_identity(**image).primary_identifier() != row.text(1))
        throw std::invalid_argument("Image identity differs from the indexed PE");
    auto debug = verify_debug(input, **image);
    if (debug.status != "matched" || debug.identity != row.text(3))
        throw std::invalid_argument("PDB identity differs from selected image or companion");
    return {std::string(scope), std::move(input.debug_digest), std::move(*image),
            std::move(debug.data), data};
}

void extract(const Options& opts, const Plan& plan, Writers& out) {
    out.add(0, [&plan, max = opts.max_records, functions = opts.functions](Database& db) {
        db.run("INSERT INTO build VALUES(?,?,?,?,?,?,?,?)", plan.id, plan.variant, plan.revision,
               plan.manifest_digest, version, commit, "builtin:1;capstone:5.0.6",
               std::format("{}max_records={}", functions ? "mode=functions;" : "", max));
        for (const auto& [from, to] : plan.remaps)
            db.run("INSERT INTO remap VALUES(?,?)", from, to);
    });
    auto remaining = opts.max_records;
    for (const auto& in : plan.images)
        Collector(plan, in, out, remaining, opts.max_records).run();
}

namespace {
struct Range {
    std::string id, unit, end;
};

// Sweep sorted addresses instead of doing an unbounded range join for each site.
void sweep(Database& db, std::string_view intervals, std::string_view points, auto emit) {
    Statement ranges(db.get(), intervals);
    Statement rows(db.get(), points);
    bool more = ranges.next();
    std::vector<Range> active;
    std::string image;
    while (rows.next()) {
        const auto current = rows.text(0);
        const auto point = rows.text(1);
        if (image != current) {
            active.clear();
            image = current;
        }
        std::erase_if(active, [&](const auto& r) { return r.end <= point; });
        while (more && (ranges.text(0) < current ||
                        (ranges.text(0) == current && ranges.text(1) <= point))) {
            if (ranges.text(0) == current && ranges.text(2) > point)
                active.push_back({std::string(ranges.text(3)), std::string(ranges.text(4)),
                                  std::string(ranges.text(2))});
            more = ranges.next();
        }
        emit(rows, active);
    }
}
} // namespace

void associate_calls(Database& db) {
    constexpr auto points = "SELECT image_id,site FROM call_site ORDER BY image_id,site";
    if (Statement(db.get(), "SELECT 1 FROM line_span LIMIT 1").next())
        sweep(db,
              "SELECT u.image_id,l.start,l.end,l.id,'' FROM line_span l JOIN source s ON "
              "s.id=l.source_id JOIN unit u ON u.id=s.unit_id WHERE l.end IS NOT NULL ORDER BY "
              "1,2,3,4",
              points, [&](const Statement& row, const std::vector<Range>& active) {
                  for (const auto& line : active)
                      db.run("INSERT INTO call_line VALUES(?,?,?)", row.text(0), row.text(1),
                             line.id);
              });
    sweep(db,
          "SELECT u.image_id,i.start,i.end,i.id,coalesce(i.parent_id,'') FROM instance i "
          "JOIN definition d ON d.id=i.definition_id JOIN unit u ON u.id=d.unit_id "
          "WHERE i.kind='inline' AND i.end IS NOT NULL ORDER BY 1,2,3,4",
          points, [&](const Statement& row, const std::vector<Range>& active) {
              for (const auto& frame : active)
                  if (std::ranges::none_of(
                          active, [&](const Range& child) { return child.unit == frame.id; }))
                      db.run("INSERT INTO call_inline VALUES(?,?,?)", row.text(0), row.text(1),
                             frame.id);
          });
}

void associate(Database& db, bool functions) {
    // Keep missing parentage visible, including a parser or budget stop partway through a unit.
    db.exec(R"sql(
        UPDATE instance AS i SET definition_id=p.definition_id
          FROM instance p WHERE i.kind='fragment' AND i.parent_id=p.id;
        INSERT INTO gap
          SELECT i.id,u.image_id,u.id,'inline','missing_parent','valid parent instance',
                 i.start,i.end,i.evidence_id
          FROM instance i JOIN definition d ON d.id=i.definition_id JOIN unit u ON u.id=d.unit_id
          WHERE i.parent_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM instance p WHERE p.id=i.parent_id);
        UPDATE instance SET parent_id=NULL,attribution='unavailable'
          WHERE parent_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM instance p WHERE p.id=instance.parent_id);
        INSERT INTO gap
          SELECT l.id,u.image_id,u.id,'lines','missing_line_owner','valid function extent',l.start,l.end,l.evidence_id
          FROM line_instance a JOIN line_span l ON a.line_id=l.id JOIN source s ON l.source_id=s.id
          JOIN unit u ON u.id=s.unit_id WHERE NOT EXISTS(SELECT 1 FROM instance i WHERE i.id=a.instance_id);
        DELETE FROM line_instance WHERE NOT EXISTS(SELECT 1 FROM instance i WHERE i.id=line_instance.instance_id);
        WITH RECURSIVE children(id,body_id) AS (
            SELECT i.id,p.body_id FROM instance i JOIN instance p ON p.id=i.parent_id
              WHERE i.kind='inline' AND p.body_id IS NOT NULL
            UNION ALL
            SELECT i.id,c.body_id FROM children c CROSS JOIN instance i INDEXED BY inst_parent
              WHERE c.id=i.parent_id AND i.kind='inline' AND i.body_id IS NULL)
        UPDATE instance AS i SET body_id=c.body_id FROM children c WHERE c.id=i.id;
    )sql");
    constexpr auto physical = "SELECT b.image_id,r.start,r.end,b.id,'' FROM body_range r "
                              "JOIN body b ON b.id=r.body_id ORDER BY 1,2,3,4";
    const auto link = [&](const Statement& row, const std::vector<Range>& active) {
        for (const auto& r : active)
            db.run("INSERT INTO transfer_body VALUES(?,?,?,?)", row.text(0), row.text(2),
                   row.text(3), r.id);
    };
    sweep(db, physical, "SELECT image_id,site,site,'caller' FROM transfer ORDER BY image_id,site",
          link);
    if (functions)
        return;
    sweep(db, physical,
          "SELECT image_id,target,site,'target' FROM transfer WHERE target IS NOT NULL ORDER BY "
          "1,2,3",
          link);
    sweep(db,
          "SELECT u.image_id,i.start,i.end,i.id,u.id FROM instance i JOIN definition d ON "
          "d.id=i.definition_id "
          "JOIN unit u ON u.id=d.unit_id WHERE i.end IS NOT NULL ORDER BY 1,2,3,4",
          "SELECT u.image_id,l.start,l.id,u.id FROM line_span l JOIN source s ON s.id=l.source_id "
          "JOIN unit u ON u.id=s.unit_id WHERE NOT EXISTS(SELECT 1 FROM line_instance a WHERE "
          "a.line_id=l.id) "
          "ORDER BY 1,2,3",
          [&](const Statement& row, const std::vector<Range>& active) {
              const auto matching = std::ranges::count_if(
                  active, [&](const Range& r) { return r.unit == row.text(3); });
              for (const auto& r : active) {
                  if (matching && r.unit != row.text(3))
                      continue;
                  const auto status = matching == 1                   ? "exact"
                                      : matching || active.size() > 1 ? "ambiguous"
                                                                      : "inferred";
                  db.run("INSERT INTO line_instance VALUES(?,?,?)", row.text(2), r.id, status);
              }
          });
}
} // namespace peelf::index
