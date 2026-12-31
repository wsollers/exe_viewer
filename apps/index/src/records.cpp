// SPDX-License-Identifier: BSD-2-Clause
#include "code_provenance.hpp"
#include "export.hpp"
#include "facts.hpp"
#include "schema.hpp"
#include "symbol_detail.hpp"

#include <peelf/analysis/graphs/ordered_stream.hpp>
#include <peelf/analysis/graphs/pe_exceptions.hpp>
#include <peelf/analysis/graphs/transfers.hpp>
#include <peelf/foundation/endian_reader.hpp>
#include <peelf/images/common/shared_image.hpp>
#include <peelf/images/pe/pe_characteristics.hpp>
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

using Number = std::uint64_t;
using Text = std::optional<std::string>;

bool source_sha256(std::string_view digest) {
    return digest.size() == 71 && digest.starts_with("sha256:") &&
           digest.find_first_not_of("0123456789abcdef", 7) == digest.npos;
}

std::string match(IdentityVerdict verdict) {
    if (verdict == IdentityVerdict::Verified)
        return "matched";
    return verdict == IdentityVerdict::Mismatched ? "mismatched" : "unknown";
}

struct BudgetStop {};

struct Body {
    Extent extent;
    std::string evidence, origin;
};

std::string image_kind(const IBinaryImage& image) {
    if (const auto* pe = image.pe_header()) {
        if (pe->characteristics & pe::characteristics::DLL)
            return "pe_dll";
        if (pe->characteristics & pe::characteristics::EXECUTABLE_IMAGE)
            return "pe_exe";
    }
    if (const auto* elf = image.elf_header()) {
        if (elf->type == 2)
            return "elf_executable";
        if (elf->type == 3) {
            const auto& entries = image.elf_dynamic_entries();
            if (std::ranges::any_of(entries, [](const auto& e) {
                    return e.tag == 0x6ffffffb && (e.value & 0x08000000); // DT_FLAGS_1: DF_1_PIE
                }))
                return "elf_pie";
            if (image.elf_interpreter().empty() && std::ranges::any_of(entries, [](const auto& e) {
                    return e.tag == 14;
                })) // DT_SONAME
                return "elf_shared_object";
            return "elf_dynamic";
        }
    }
    return "unknown";
}

// An overlap, virtual-only suffix or split across sections does not identify
// a single file interval. The prefix maximum also catches nested sections.
class SectionMap {
    struct Mapping {
        Number start, end, file, backed, previous_end;
        std::string section;
    };
    std::vector<Mapping> sections_;

  public:
    enum class Use { code, immutable_data, layout };

    SectionMap(const IBinaryImage& image, Number length, Use use = Use::code) {
        for (const auto& s : image.sections()) {
            // The ELF parser maps SHF_ALLOC to readable. Debug sections at
            // address zero do not overlap the loaded bytes of a PIE.
            if (image.format() == Format::ELF && !s.readable)
                continue;
            const auto size =
                s.virtual_size || image.format() == Format::PE ? s.virtual_size : s.file_size;
            if (!size || s.virtual_address < image.image_base() ||
                !checked_add_u64(s.virtual_address, size))
                continue;
            const auto start = s.virtual_address - image.image_base();
            const auto available = s.file_offset < length ? length - s.file_offset : 0;
            const bool eligible =
                use == Use::layout ||
                (use == Use::code ? s.executable : s.readable && !s.writable && !s.executable);
            sections_.push_back({start, start + size, s.file_offset,
                                 eligible ? std::min(s.file_size, available) : 0, 0, s.name});
        }
        std::ranges::stable_sort(sections_, {}, &Mapping::start);
        Number previous{};
        for (auto& s : sections_) {
            s.previous_end = previous;
            previous = std::max(previous, s.end);
        }
    }

    void record(Database& db, std::string_view image) const {
        Number ordinal{};
        for (const auto& s : sections_)
            db.run("INSERT INTO image_section VALUES(?,?,?,?,?,?,?,?)", image, hex(s.start),
                   ordinal++, hex(s.end), hex(s.previous_end), hex(s.file), hex(s.backed),
                   s.section);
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

// A lookup name must terminate in the same unambiguous, file-backed read-only
// section. Non-ASCII loader names need an encoding or code-page witness.
Text literal(const IBinaryImage& image, std::span<const std::uint8_t> bytes, Number rva,
             bool wide) {
    const auto va = checked_add_u64(image.image_base(), rva);
    if (!va)
        return {};
    const Section* owner = nullptr;
    Number length{};
    for (const auto& s : image.sections()) {
        if (*va < s.virtual_address || *va - s.virtual_address >= s.virtual_size)
            continue;
        if (owner || !s.readable || s.writable || s.executable || s.file_offset > bytes.size())
            return {};
        const auto backed = std::min({s.virtual_size, s.file_size, bytes.size() - s.file_offset});
        const auto delta = *va - s.virtual_address;
        if (delta >= backed)
            return {};
        owner = &s;
        length = backed - delta;
    }
    if (!owner)
        return {};
    for (const auto& s : image.sections())
        if (s.virtual_address > *va)
            length = std::min(length, s.virtual_address - *va);
    const auto offset = owner->file_offset + (*va - owner->virtual_address);
    std::string name;
    const Number width = wide ? 2 : 1;
    for (Number n = 0; n + width <= length; n += width) {
        const auto c = bytes[offset + n];
        if (wide && bytes[offset + n + 1])
            return {};
        if (!c)
            return name.empty() ? Text{} : Text(std::move(name));
        if (c < 32 || c > 126)
            return {};
        name.push_back(static_cast<char>(c));
    }
    return {};
}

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
    Collector(const Plan& plan, const Input& input, ImageWriter& writers, Number& remaining,
              Number limit)
        : plan_(plan), input_(input), out_(writers), remaining_(remaining), limit_(limit),
          id_(input.id), digest_(input.digest), facts_(
                                                    out_, id_, *this, input.metadata,
                                                    [this](std::string locator, unsigned shard) {
                                                        return evidence(std::move(locator), shard);
                                                    },
                                                    [this] { consume(); }) {}

    void run();
    CallRecordSink* calls() noexcept override { return &facts_; }
    bool wants_line_spans() const noexcept override { return !out_.functions(); }
    bool wants_vtable_points() const noexcept override { return true; }
    bool wants_data_variables() const noexcept override { return true; }
    void data_variable(const PdbData& variable) override {
        consume();
        const auto uid = unit(variable.unit, variable.object, variable.library);
        const auto shard = owner(uid, out_.count());
        const auto ev = evidence(variable.locator, shard);
        const auto scope = variable.scope.empty() ? Text{} : Text(id_ + ":d:" + variable.scope);
        const auto proc =
            variable.procedure.empty() ? Text{} : Text(id_ + ":d:" + variable.procedure);
        out_.add(shard, [=](Database& db) {
            db.run("INSERT INTO data_variable VALUES(?,?,?,?,?,?,?,?)", uid, variable.name,
                   variable.global ? "global" : "static", variable.type, address(variable.rva),
                   scope, proc, ev);
        });
    }
    void vtable_point(Number rva, std::string name, std::string locator) override {
        consume();
        vtable_points_.push_back(rva);
        const auto ev = evidence(std::move(locator));
        out_.add(0, [=, image = id_](Database& db) {
            db.run("INSERT INTO pdb_vftable VALUES(?,?,?,?)", image, hex(rva), name, ev);
        });
    }
    void pdb_class(const PdbClassLayout& cls, std::string locator) override {
        facts_.pdb_class(cls, std::move(locator));
    }
    void vbtable(Number rva, std::string name, std::string locator) override {
        consume();
        const auto ev = evidence(std::move(locator));
        out_.add(0, [=, image = id_](Database& db) {
            db.run("INSERT INTO vbtable VALUES(?,?,?,?)", image, hex(rva), name, ev);
        });
    }
    void function(const Function&) override;
    void line(const Line&) override;
    void counts(const Counts&) override;
    void gap(const Loss&) override;

  private:
    const Plan& plan_;
    const Input& input_;
    ImageWriter& out_;
    Number& remaining_;
    Number limit_;
    std::string id_, digest_, provider_{"image"};
    Number serial_{};
    std::vector<Body> bodies_;
    std::vector<Number> vtable_points_;
    std::unordered_set<std::string> units_, populated_, compilands_;
    std::map<std::string, std::string> inventory_;
    std::map<std::string, std::string> declared_objects_;
    std::string last_source_, last_key_;
    FactWriter facts_;
    std::optional<SectionMap> code_;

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
    void provider_counts(bool stopped);
    void unwind(const IBinaryImage&, Number length);
    ControlHints control_flow(const IBinaryImage&, std::span<const std::uint8_t>);
    void record_bodies(const IBinaryImage&, Number length);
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
    if (provider_ == "pdb" && has_object && compilands_.insert(key).second) {
        out_.add(owner(key, out_.count()), [key, object, library](Database& db) {
            db.run("INSERT INTO code_compiland VALUES(?,?,?)", key, object, library);
        });
    }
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
    if (provider_ == "pdb" && !declared_objects_.empty()) {
        if (auto declared = declared_objects_.extract(uid)) {
            const auto& name = declared.mapped();
            const auto leaf = std::string_view(f.object).substr(f.object.find_last_of("\\/") + 1);
            if (name != f.object && name != leaf)
                gap({"lines",
                     f.unit,
                     f.locator,
                     "object_unit_conflict",
                     "Manifest object agreeing with the PDB module",
                     {},
                     {}});
        }
    }
    const auto shard = owner(uid, out_.count());
    const auto ev = evidence(f.locator, shard);
    const auto sid = source(uid, f.source, f.source_digest, ev);
    const auto key = id_ + ":d:" + f.locator;
    const auto parent = f.parent.empty() ? Text{} : Text(id_ + ":d:" + f.parent);
    const auto copy = f.inline_copy.empty() ? Text{} : Text(id_ + ":d:" + f.inline_copy);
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
    if (provider_ == "pdb" && f.kind == "standalone")
        facts_.procedure(f.start);
    if (f.size && f.kind != "inline") {
        bodies_.push_back({{f.start, f.start + f.size}, ev, provider_});
        body = id_ + ":" + hex(f.start) + ":" + hex(f.start + f.size);
    }
    out_.add(shard, [=](Database& db) {
        if (f.kind != "fragment") {
            db.run(
                "INSERT INTO definition VALUES(?,?,?,?,nullif(?,0),?,?) ON CONFLICT(id) DO NOTHING",
                definition, uid, sid, f.line, f.column, f.compiler_id, ev);
            if (!f.name.empty())
                db.run("INSERT INTO name VALUES(?,?,?) ON CONFLICT DO NOTHING", definition,
                       "original", f.name);
            if (!f.linkage.empty())
                db.run("INSERT INTO name VALUES(?,?,?) ON CONFLICT DO NOTHING", definition,
                       "linkage", f.linkage);
        }
        if (f.size || f.kind != "declaration")
            db.run("INSERT INTO instance VALUES(?,?,?,?,?,?,?,?,?,?)", key, definition, body,
                   hex(f.start), f.size ? Text(hex(f.start + f.size)) : Text{}, f.kind, parent,
                   f.size ? "exact" : "unavailable", ev, copy);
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
        db.run("INSERT INTO line_span VALUES(?,?,?,?,?,nullif(?,0),?,nullif(?,0),?,?)", key, sid,
               hex(line.start), address(line.end), line.line, line.column,
               line.end_line ? line.end_line : line.line, line.end_column, line.discriminator, ev);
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
    struct Declaration {
        std::string id, source, name;
    };
    std::map<std::pair<std::string, std::string>, Declaration> declarations;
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
            const auto object_name = field(row, "object");
            const auto* definitions = out_.functions() ? nullptr : find_field(row, "definitions");
            const auto uid = unit(field(row, "id", true), object_name, field(row, "library"));
            if ((!input_.objects.empty() || definitions) && !object_name.empty()) {
                const auto [it, added] = declared_objects_.emplace(uid, object_name);
                if (!added && it->second != object_name)
                    throw std::runtime_error("conflicting unit object inventory");
            }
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
            const auto sid = source(uid, field(row, "path", true), digest, ev, status);
            if (!definitions)
                continue;
            if (!definitions->as_array() || !source_sha256(digest))
                throw std::runtime_error(
                    "definitions require an array and a SHA-256 source identity");
            Number position{};
            for (const auto& item : *definitions->as_array()) {
                const auto& decl = object(item);
                const auto name = field(decl, "definition", true);
                const auto compiler = field(decl, "compiler_id", true);
                const auto* start = find_field(decl, "line");
                const auto* column = find_field(decl, "column");
                const auto line = start ? start->as_i64().value_or(0) : 0;
                const auto col = column ? column->as_i64().value_or(0) : 0;
                if (line <= 0 || line > UINT32_MAX || (column && (col <= 0 || col > UINT32_MAX)))
                    throw std::runtime_error("invalid source definition position");
                const auto id = std::format("{}:inventory:{}", id_, declarations.size());
                if (!declarations.emplace(std::pair{uid, compiler}, Declaration{id, *sid, name})
                         .second)
                    throw std::runtime_error("duplicate compiler identity in unit inventory");
                const auto witness =
                    evidence(std::format("units:{}:definitions:{}", n - 1, position++));
                out_.add(owner(uid, out_.count()), [=](Database& db) {
                    db.run("INSERT INTO definition VALUES(?,?,?,?,nullif(?,0),?,?)", id, uid, sid,
                           static_cast<Number>(line), static_cast<Number>(col), compiler, witness);
                    db.run("INSERT INTO name VALUES(?,'original',?)", id, name);
                });
            }
        }
        counts({"inventory", {}, "manifest units", n, n, n});
        if (!declarations.empty()) {
            const auto count = declarations.size();
            counts({"source_definitions", {}, "manifest definitions", count, count, count});
        }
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
        if (!extent.empty() && (extent != "all_instances_in_image" || compiler.empty() ||
                                (decision != "linker_discarded" && decision != "not_emitted") ||
                                field(row, "source", true).empty() || !source_sha256(digest)))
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
        const auto it = declarations.find({uid, compiler});
        const auto definition =
            it != declarations.end() && it->second.source == sid && it->second.name == name
                ? it->second.id
                : key;
        out_.add(owner(uid, out_.count()), [=, image = id_](Database& db) {
            if (definition == key) {
                db.run("INSERT INTO definition VALUES(?,?,?,0,0,?,?)", key, uid, sid, compiler, ev);
                db.run("INSERT INTO name VALUES(?,?,?)", key, "original", name);
            }
            db.run("INSERT INTO build_decision VALUES(?,?,?,?,?,?,?,?)", key, image, uid,
                   definition, decision, reason, ev, extent);
        });
    }
    digest_ = plan_.manifest_digest;
    provider_ = "manifest";
    const Number expected = decisions->as_array()->size();
    counts({"decisions", {}, "manifest decisions", expected, expected, n, 0, expected - n});
}

void Collector::unwind(const IBinaryImage& image, Number length) {
    const auto& functions = image.pe_runtime_functions();
    if (functions.empty())
        return;
    std::vector<Extent> coverage;
    if (image.format() == Format::PE && image.architecture() == Architecture::X86_64 &&
        !bodies_.empty()) {
        const SectionMap sections(image, length);
        coverage.reserve(bodies_.size());
        for (const auto& body : bodies_)
            if (body.origin == "pdb" && sections.offset(body.extent.start, body.extent.end))
                coverage.push_back(body.extent);
        // A prefix maximum proves containment by one recorded procedure or separated
        // extent, even with nested ranges. Never bridge adjacent or overlapping owners.
        std::ranges::sort(coverage, {}, &Extent::start);
        Number end{};
        for (auto& range : coverage) {
            end = std::max(end, range.end);
            range.end = end;
        }
    }
    for (const auto& fn : functions) {
        const Extent range{fn.begin_address_rva, fn.end_address_rva};
        if (range.start >= range.end)
            continue;
        consume();
        const auto next = std::ranges::upper_bound(coverage, range.start, {}, &Extent::start);
        auto locator = "runtime:" + hex(fn.file_offset);
        if (next != coverage.begin() && std::prev(next)->end >= range.end) {
            // Retain the original unwind interval without assigning it to an arbitrary
            // procedure when several PDB extents contain the same bytes.
            evidence(locator + ":pdb-covered:" + hex(range.start) + ":" + hex(range.end));
        } else {
            bodies_.push_back({range, evidence(std::move(locator)), "unwind"});
        }
    }
}

void Collector::record_bodies(const IBinaryImage& image, Number length) {
    std::optional<SectionMap> audit;
    if (!code_ && image.format() == Format::PE)
        audit.emplace(image, length);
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
        } else if (audit)
            file = audit->offset(b.extent.start, b.extent.end, &section);
        else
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

// Exception handlers and separated parts run in the middle of a function,
// although no instruction shows how they are entered.
ControlHints Collector::control_flow(const IBinaryImage& image,
                                     std::span<const std::uint8_t> bytes) {
    if (image.format() == Format::ELF) {
        ControlHints hints;
        for (const auto& s : image.symbols()) {
            const auto cold = s.name.find(".cold");
            if (s.type == 2 && s.virtual_address > image.image_base() && cold != s.name.npos &&
                (cold + 5 == s.name.size() || s.name[cold + 5] == '.')) {
                const auto rva = s.virtual_address - image.image_base();
                hints.fragments.try_emplace(rva, rva);
            }
        }
        return hints;
    }
    auto flow = pe_exceptions(image, bytes);
    if (!flow.functions && flow.losses.empty())
        return std::move(flow.hints);
    const auto ev = evidence("x64 unwind and language handler data");
    for (const auto& edge : flow.edges) {
        consume();
        out_.add(0, [=, image_id = id_](Database& db) {
            db.run("INSERT INTO exception_flow VALUES(?,?,?,?,?,?,?,?,?,?,?)", image_id,
                   hex(edge.function), hex(edge.handler), edge.kind, edge.provider,
                   hex(edge.metadata), address(edge.type), address(edge.start), address(edge.end),
                   edge.ranges, ev);
        });
    }
    std::set<Number> lost, handled;
    for (const auto& loss : flow.losses) {
        lost.insert(loss.function);
        if (loss.handled)
            handled.insert(loss.function);
        gap({"exception_flow",
             {},
             loss.handled ? "language handler data" : "unwind data",
             std::string(loss.reason),
             loss.handled ? "C++ FH3 or FH4 function info, a C scope table or a stack cookie record"
                          : "unwind data of version 1 or 2 and a readable chain to its function",
             loss.function,
             loss.function});
    }
    // Unwind data that cannot be read may name a handler, so the total is then unknown.
    const auto total =
        handled.size() == lost.size() ? std::optional<Number>(flow.functions) : std::nullopt;
    counts({"exception_flow",
            {},
            "x64 runtime functions with a language handler",
            total,
            flow.functions,
            flow.functions - std::min<Number>(flow.functions, handled.size()),
            0,
            lost.size()});
    return std::move(flow.hints);
}

void Collector::provider_counts(bool stopped) {
    const auto& probes = facts_.probes();
    if (stopped) {
        constexpr auto needed = "Raise max_records to finish provider probes";
        gap({"stub_probes", {}, "provider scope", "budget_stop", needed, {}, {}});
        gap({"transfers", {}, "provider scope", "budget_stop", needed, {}, {}});
    }
    counts({"transfers", {}, "unavailable", {}, 0, probes.emitted});
    // Decoder errors and jumps interrupted before storage have no recorded outcome.
    const auto read = probes.inspected.size();
    counts({"stub_probes",
            {},
            stopped ? "unavailable"
                    : "distinct unowned export, virtual slot, thunk and direct jump destinations",
            {},
            read,
            probes.emitted,
            probes.rejected,
            read - probes.emitted - probes.rejected});
}

void Collector::scan(const IBinaryImage& image, std::span<const std::uint8_t> bytes) {
    std::vector<Extent> extents;
    auto& probes = facts_.probes();
    auto& covered = probes.covered;
    const auto thunks = facts_.thunk_ranges();
    extents.reserve(bodies_.size() + thunks.size());
    for (const auto& body : bodies_)
        extents.push_back(body.extent);
    if (!thunks.empty()) {
        extents.insert(extents.end(), thunks.begin(), thunks.end());
        std::ranges::sort(extents, {}, &Extent::start);
    }
    if (code_) {
        for (const auto& extent : extents) {
            if (covered.empty() || extent.start > covered.back().end)
                covered.push_back(extent);
            else
                covered.back().end = std::max(covered.back().end, extent.end);
        }
    }
    std::vector<Number> slots;
    auto& inspected = probes.inspected;
    const auto stub_ev =
        code_ ? evidence("referenced unowned jump entries:capstone-5.0.6") : std::string{};
    const auto hints = control_flow(image, bytes);
    const auto abi = x64_abi(image) == X64Abi::windows ? "windows_x64" : "sysv_x64";
    const auto store = [&](const Transfer& t, const std::string& witness) {
        consume();
        const auto next = t.site + t.instruction_size;
        const auto file = code_ ? code_->offset(t.site, next) : std::nullopt;
        if (code_ && !input_.metadata) {
            if (const auto slot = t.slot ? t.slot : t.loaded_slot)
                slots.push_back(*slot);
            if (t.operand && t.operand->storage)
                slots.push_back(*t.operand->storage);
        }
        if (code_ && t.target)
            probes.offer(*t.target);
        const auto shard = static_cast<unsigned>((t.site >> 16) % out_.count());
        for (std::size_t i = 0; i < t.inputs.size(); ++i)
            consume();
        out_.add(shard, [=, image_id = id_](Database& db) {
            db.run("INSERT INTO transfer VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", image_id,
                   hex(t.site), address(t.target), t.kind, t.resolution, t.mnemonic, witness,
                   t.displacement, t.base_register, t.index_register, address(t.slot),
                   address(t.loaded_slot), hex(next), address(file));
            if (t.operand) {
                const auto& op = *t.operand;
                db.run("INSERT INTO call_operand VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", image_id,
                       hex(t.site), address(op.guard_slot), address(op.address),
                       address(op.storage), address(op.vfptr_load), address(op.slot_load),
                       op.slot_offset, address(op.spill), address(op.definition),
                       address(op.receiver_entry), witness);
            }
            for (const auto& a : t.inputs)
                db.run("INSERT INTO abi_input VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", image_id,
                       hex(t.site), abi, a.bank, a.index, a.stack_offset, a.kind, a.width,
                       hex(a.definition), a.source_bank.empty() ? Text{} : Text(a.source_bank),
                       a.source_position, address(a.value), a.displacement, address(a.spill));
        });
    };
    const auto stub = [&](Number rva) {
        // Mark before following the jump. Cycles, shared suffixes and rejected
        // addresses all stop here, including probes made during a full scan.
        const auto [seen, fresh] = inspected.try_emplace(rva, false);
        if (!fresh)
            return seen->second;
        const auto row = decode_jump_stub(image, bytes, rva);
        if (!row) {
            missing("thunk", "stub_decoder_failure", row.error().message);
            if (input_.metadata)
                gap({"stub_probes",
                     {},
                     "jump entry",
                     "stub_decoder_failure",
                     row.error().message,
                     rva,
                     rva});
        } else if (*row) {
            store(**row, stub_ev);
            ++probes.emitted;
            seen->second = true;
        } else {
            ++probes.rejected;
        }
        return seen->second;
    };
    const auto drain = [&] {
        while (!probes.pending.empty()) {
            const auto rva = *probes.pending.begin();
            probes.pending.erase(probes.pending.begin());
            stub(rva);
        }
    };
    const auto recorded_entry = [&](Number target) {
        return std::ranges::binary_search(extents, target, {}, &Extent::start);
    };
    if (input_.metadata) {
        constexpr auto reason = "provider_metadata_only";
        constexpr auto needed = "Full extraction to scan provider instructions";
        Number omitted{};
        for (const auto& range : covered)
            omitted += range.end - range.start;
        gap({"function_bytes", {}, "provider scope", reason, needed, {}, {}});
        counts({"function_bytes",
                {},
                omitted ? "recorded provider ranges" : "unavailable",
                omitted,
                0,
                0,
                0,
                omitted});
        gap({"transfers", {}, "provider scope", reason, needed, {}, {}});
        missing("function_addresses", reason, needed);
        // PDB thunk hints arrive before the covered ranges are known.
        std::erase_if(probes.pending, [&](Number target) { return probes.owned(target); });
        if (const auto visited =
                visit_image_facts(image, bytes, facts_, std::span<const Number>{}, recorded_entry);
            !visited)
            missing("image_facts", "image_facts_unavailable", visited.error().message);
        if (const auto visited =
                visit_class_facts(image, bytes, facts_, std::nullopt, vtable_points_);
            !visited)
            missing("rtti", "class_facts_unavailable", visited.error().message);
        if (image.architecture() != Architecture::X86_64 &&
            image.architecture() != Architecture::X86) {
            missing("stub_probes", "unsupported_isa", "x86 or x64 static jump decoder");
            counts({"transfers", {}, "unavailable", {}});
            return;
        }
        // Probe only selected entry points and their direct jump chains, never
        // every code pointer in the relocation directory or a recorded body.
        drain();
        provider_counts(false);
        return;
    }
    const auto ev = evidence(code_ ? "recorded functions:capstone-5.0.6"
                                   : "executable sections:capstone-5.0.6");
    // In functions mode only an address that names a recorded entry, or a jump
    // stub outside every recorded range, is evidence about a function.
    const SectionMap executable(image, bytes.size());
    const auto function_entry = [&](Number target) {
        if (recorded_entry(target))
            return true;
        if (probes.owned(target) || !executable.offset(target, target + 1))
            return false;
        return stub(target);
    };
    // Tables that do not overlap have fewer cells than the image has words.
    constexpr Number max_table_cells = 65536;
    Number table_cells = max_table_cells + bytes.size() / 8;
    std::set<std::tuple<Number, Number, Number>> tables;
    Number sites{}, code_uses{};
    auto partition = extents.begin();
    bool exact_partition = !extents.empty();
    const SectionMap readonly_data(image, bytes.size(), SectionMap::Use::immutable_data);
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
            if (!code_ && exact_partition) {
                // Require a disjoint tiling of the actual decoded intervals,
                // not equal byte sums which could hide a hole and an overlap.
                auto cursor = start;
                while (partition != extents.end() && partition->start == cursor &&
                       partition->end <= end)
                    cursor = (partition++)->end;
                exact_partition = cursor == end;
            }
            out_.add(0, [=, image_id = id_](Database& db) {
                db.run("INSERT INTO decoded_range VALUES(?,?,?,?)", image_id, hex(start), hex(end),
                       ev);
            });
        },
        [&](const CodeAddressUse& use) {
            if (code_ && !function_entry(use.target))
                return;
            facts_.code_use(use.site, use.target, use.kind);
            ++code_uses;
        },
        [&](const PointerFact& fact) {
            consume();
            const auto shard = static_cast<unsigned>((fact.site >> 16) % out_.count());
            const auto proof =
                evidence(std::format("pointer:{}:{}", fact.role, hex(fact.site)), shard);
            if (fact.role == "source" && fact.kind == "table") {
                if (!fact.base || !fact.last || !fact.stride || *fact.stride == 0 ||
                    *fact.last < *fact.base || (*fact.last - *fact.base) % *fact.stride != 0)
                    throw std::runtime_error("inconsistent table source bounds");
                const auto end = checked_add_u64(*fact.last, 8);
                const auto cells = 1 + (*fact.last - *fact.base) / *fact.stride;
                // Read the initial words like those of a plain operand slot.
                const bool fresh =
                    code_ && tables.emplace(*fact.base, *fact.last, *fact.stride).second;
                if (fresh && end && cells <= std::min(max_table_cells, table_cells)) {
                    table_cells -= cells;
                    for (Number i = 0; i < cells; ++i)
                        slots.push_back(*fact.base + i * *fact.stride);
                } else if (fresh)
                    gap({"data_slots",
                         {},
                         "indexed table",
                         "table_cell_limit",
                         std::format("Initial words of at most {} cells, and of no more "
                                     "than the image can hold in all",
                                     max_table_cells),
                         *fact.base,
                         end});
                std::string section;
                const auto file =
                    end ? readonly_data.offset(*fact.base, *end, &section) : std::nullopt;
                out_.add(shard, [=](Database& db) {
                    db.run("INSERT INTO pointer_extent VALUES(?,?,?,?,?)", proof, section,
                           address(file), cells,
                           file ? Text{} : Text("readonly_extent_not_verified"));
                });
            }
            out_.add(shard, [=, image_id = id_](Database& db) {
                db.run("INSERT INTO pointer_fact VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,"
                       "?,?,?,?,?)",
                       image_id, hex(fact.site), fact.role, fact.kind, address(fact.entry),
                       address(fact.definition), fact.position, address(fact.base),
                       address(fact.last), address(fact.value), fact.source_position, fact.offset,
                       fact.stride, address(fact.bound_site), address(fact.step_site),
                       address(fact.backedge), fact.entry ? "decoder_entry" : "unknown_owner",
                       proof, fact.loaded_kind.empty() ? Text{} : Text(fact.loaded_kind),
                       address(fact.loaded_base), fact.loaded_parameter, fact.loaded_offset,
                       fact.next);
                if (fact.selector)
                    db.run("INSERT INTO pointer_arm VALUES(?,?,?,?)", proof,
                           hex(fact.selector->site), fact.selector->operation,
                           fact.selector->taken);
            });
        },
        [&](Number entry, Number site, std::optional<Number> target) {
            return facts_.call_bounds(image, bytes, entry, site, target);
        },
        hints, out_.threads);
    if (!result) {
        missing("transfers", "unsupported_decoder", result.error().message);
        if (!code_)
            return;
        missing("function_bytes", "unsupported_decoder", result.error().message);
    } else {
        for (const auto& open : result->open) {
            consume();
            out_.add(0, [=, image_id = id_](Database& db) {
                db.run("INSERT INTO open_flow VALUES(?,?,?,?,?)", image_id, hex(open.start),
                       hex(open.end), open.reason, ev);
            });
        }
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
        if (facts_.needs_classes() || !vtable_points_.empty()) {
            if (const auto visited =
                    visit_class_facts(image, bytes, facts_, std::span(vtable_points_));
                !visited)
                missing("rtti", "class_facts_unavailable", visited.error().message);
        }
        for (auto target : facts_.stub_targets())
            probes.offer(target);
        drain();
        std::ranges::sort(slots);
        slots.erase(std::unique(slots.begin(), slots.end()), slots.end());
        // Stubs found below can add an operand slot. Import slots, the only ones
        // which give such a stub a meaning, are read from the import tables.
        const auto listed = std::exchange(slots, {});
        if (const auto visited =
                visit_image_facts(image, bytes, facts_, std::span(listed), function_entry);
            !visited)
            missing("image_facts", "image_facts_unavailable", visited.error().message);
        for (const auto target : facts_.root_targets())
            function_entry(target);
        drain();
        counts({"stub_probes",
                {},
                "distinct referenced destinations outside recorded ranges",
                {},
                inspected.size(),
                probes.emitted,
                inspected.size() - probes.emitted});
        if (image.architecture() == Architecture::X86_64 ||
            image.architecture() == Architecture::X86)
            counts({"function_addresses",
                    {},
                    "static LEA and pointer-sized MOV operands in recorded functions which name a "
                    "recorded entry or jump stub",
                    result ? result->instructions : 0,
                    result ? result->instructions : 0,
                    code_uses,
                    0,
                    !result || result->unread ? 1u : 0u});
        else
            missing("function_addresses", "unsupported_address_operands",
                    "Instruction address materialization for this architecture");
        if (!result)
            return;
    } else {
        counts({"executable_bytes",
                {},
                "union of executable section and file-backed executable ELF load bytes",
                result->processed + result->unread,
                result->processed,
                result->processed,
                0,
                result->unread});
        const bool tiled = exact_partition && partition == extents.end() && !result->unread;
        counts({"caller_partition",
                {},
                "disjoint physical bodies tiling decoded executable intervals",
                1,
                tiled ? 1u : 0u,
                tiled ? 1u : 0u,
                0,
                tiled ? 0u : 1u});
        if (!tiled)
            gap({"caller_partition",
                 {},
                 "decoded ranges",
                 "incomplete_body_partition",
                 "Unique physical owner for every executable byte",
                 {},
                 {}});
        if (image.architecture() == Architecture::X86_64 ||
            image.architecture() == Architecture::X86)
            counts({"code_addresses",
                    {},
                    "static LEA and pointer-sized MOV operands",
                    result->instructions,
                    result->instructions,
                    code_uses,
                    0,
                    result->unread ? 1u : 0u});
        else
            missing("code_addresses", "unsupported_address_operands",
                    "Instruction address materialization for this architecture");
    }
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
            if (in.metadata && image->format() != Format::PE)
                throw std::runtime_error("metadata extraction requires a PE provider");
            format = to_string(image->format());
            machine = to_string(image->architecture());
            identity = extract_image_identity(*image).primary_identifier();
            status = (image->format() == Format::PE || image->format() == Format::ELF)
                         ? "matched"
                         : "unsupported";
            if (!in.matches(identity))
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
        record_owners(db, in.id, in.records);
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
    out_.add(0, [id = id_, name = utf8(in.path.filename()), kind = image_kind(*image),
                 layout = SectionMap(*image, data.size(), SectionMap::Use::layout)](Database& db) {
        db.run("INSERT INTO image_layout VALUES(?,?,?)", id, name, kind);
        layout.record(db, id);
    });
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
    facts_.set_abi(x64_abi(*image));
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
        if (!plan_.loaders.empty())
            facts_.load_policy(*image);
        for (const auto& warning : image->parse_warnings())
            gap({"image",
                 {},
                 "image headers",
                 "image_reader_warning",
                 std::string(warning),
                 {},
                 {}});
        unwind(*image, data.bytes().size());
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
        record_bodies(*image, data.bytes().size());
        recorded = true;
        if (!out_.functions()) {
            if (const auto result = visit_image_facts(*image, data.bytes(), facts_); !result)
                missing("image_facts", "image_facts_unavailable", result.error().message);
            if (const auto result =
                    visit_class_facts(*image, data.bytes(), facts_, std::nullopt, vtable_points_);
                !result)
                missing("rtti", "class_facts_unavailable", result.error().message);
        }
        scan(*image, data.bytes());
    } catch (const BudgetStop&) {
        if (!recorded)
            record_bodies(*image, data.bytes().size());
        missing("remaining_records", "budget_stop",
                std::format(
                    "max_records={}; observed={}; raise limit to process remaining image families",
                    limit_, limit_ - remaining_));
        if (in.metadata)
            provider_counts(true);
        else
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

namespace {
void associate_declarations(Database& db) {
    if (!Statement(db.get(), "SELECT 1 FROM coverage WHERE family='source_definitions' LIMIT 1")
             .next())
        return;
    // Preserve instance IDs, parentage and the native evidence on each instance.
    // Only a compiler ID or a positively bound COFF symbol can join a declaration.
    db.exec(R"sql(
        CREATE TEMP TABLE identity_match AS
        SELECT a.id AS inventory_id,min(d.id) AS native_id
        FROM definition a JOIN evidence e ON e.id=a.evidence_id AND e.format='manifest'
        JOIN source s ON s.id=a.source_id AND s.compilation='compiled'
        JOIN name n ON n.definition_id=a.id AND n.kind='original'
        JOIN name k ON k.spelling=n.spelling AND k.kind='original'
        JOIN definition d ON d.id=k.definition_id AND d.source_id=s.id AND d.unit_id=a.unit_id
        WHERE a.id<>d.id AND a.line=d.line AND (a.col IS NULL OR d.col IS NULL OR a.col=d.col)
          AND NOT EXISTS(SELECT 1 FROM gap g WHERE g.scope=a.unit_id AND g.code='object_unit_conflict')
          AND ((d.compiler_id=a.compiler_id AND EXISTS(
                 SELECT 1 FROM object_procedure p WHERE p.definition_id=d.id))
            OR (d.compiler_id=a.compiler_id AND EXISTS(
                 SELECT 1 FROM instance i WHERE i.definition_id=d.id AND i.attribution='exact'))
            OR (d.compiler_id='' AND EXISTS(
                 SELECT 1 FROM instance i JOIN object_attribution o ON o.instance_id=i.id
                 JOIN line_span l ON l.id=o.line_id JOIN name link ON link.definition_id=i.definition_id
                 WHERE i.definition_id=d.id AND i.kind='standalone' AND i.attribution='exact'
                   AND link.kind='linkage' AND link.spelling=o.linkage AND o.linkage=a.compiler_id
                   AND l.source_id=s.id AND l.start=i.start AND l.line=a.line)))
        GROUP BY a.id HAVING count(*)=1;
        UPDATE object_procedure AS p SET inventory_evidence_id=a.evidence_id
          FROM identity_match x JOIN definition a ON a.id=x.inventory_id WHERE p.definition_id=x.native_id;
        UPDATE definition AS d SET compiler_id=a.compiler_id,col=coalesce(a.col,d.col),
          evidence_id=CASE WHEN EXISTS(SELECT 1 FROM object_procedure p WHERE p.definition_id=d.id)
                           THEN d.evidence_id ELSE a.evidence_id END
          FROM identity_match x JOIN definition a ON a.id=x.inventory_id WHERE d.id=x.native_id;
        UPDATE build_decision AS b SET definition_id=x.native_id
          FROM identity_match x WHERE b.definition_id=x.inventory_id;
        DELETE FROM name WHERE definition_id IN (SELECT inventory_id FROM identity_match);
        DELETE FROM definition WHERE id IN (SELECT inventory_id FROM identity_match);
        DROP TABLE identity_match;
    )sql");
}
} // namespace

void record_lookups(Database& db, const Plan& plan) {
    for (const auto& in : plan.images) {
        if (!in.records.empty())
            db.run("INSERT INTO module VALUES(?,?,?,?)", in.id, utf8(in.path.filename()),
                   field(in.records, "path"), field(in.records, "debug"));
        Statement sites(db.get(), R"sql(
            SELECT c.site,s.name,c.import_id,a.evidence_id,a.value,h.evidence_id,h.definition
            FROM import_slot s CROSS JOIN call_site c ON c.import_id=s.evidence_id
            JOIN image i ON i.id=c.image_id AND i.format='PE' AND i.machine='x86-64'
            LEFT JOIN pointer_fact a ON a.image_id=c.image_id AND a.site=c.site AND a.role='argument'
                AND a.position=(s.name='GetProcAddress') AND a.kind='address'
            LEFT JOIN pointer_fact h ON h.image_id=c.image_id AND h.site=c.site AND h.role='argument'
                AND s.name='GetProcAddress' AND h.position=0 AND h.kind='return_value'
                AND EXISTS(SELECT 1 FROM call_site r WHERE r.image_id=h.image_id AND r.site=h.definition)
            WHERE s.image_id=? AND lower(s.library) IN ('kernel32.dll','kernelbase.dll',
                'api-ms-win-core-libraryloader-l1-1-0.dll','api-ms-win-core-libraryloader-l1-2-0.dll')
              AND s.name IN ('GetProcAddress','GetModuleHandleA','GetModuleHandleW',
                              'LoadLibraryA','LoadLibraryW','LoadLibraryExA','LoadLibraryExW')
        )sql");
        sites.bind(1, in.id);
        const bool has_lookup = sites.next();
        const bool map_bound = in.link_map && !in.digest.empty() && in.digest == in.expected;
        if (in.link_map && !map_bound)
            record_link_map(db, in, nullptr);
        if (!has_lookup && !map_bound)
            continue;
        const auto data = mapped(in.path, in.digest);
        const auto image = parse_mapping(data);
        if (map_bound)
            record_link_map(db, in, image ? image->get() : nullptr);
        if (!has_lookup)
            continue;
        if (!image)
            throw std::runtime_error(image.error().message);
        do {
            const auto api = sites.text(1);
            const auto optional = [&](int column) {
                return sites.text(column).empty() ? Text{} : Text(sites.text(column));
            };
            const auto arg = optional(4);
            const auto name =
                arg ? literal(**image, data.bytes(), address_value(*arg), api.ends_with('W'))
                    : Text{};
            const auto module_site = optional(6);
            const Text reason = !arg    ? Text("name_argument_not_identified")
                                : !name ? Text("constant_name_not_verified")
                                : api == "GetProcAddress" && !module_site
                                    ? Text("module_handle_not_identified")
                                    : Text{};
            db.run("INSERT INTO dynamic_lookup VALUES(?,?,?,?,?,?,?,?,?)", in.id, sites.text(0),
                   api, name, optional(3), optional(5), module_site, reason, sites.text(2));
        } while (sites.next());
    }
    associate_object_lines(db, plan);
    associate_declarations(db);
}

void ImageWriter::add(unsigned shard, std::function<void(Database&)> write) {
    if (writers.enabled(shard))
        stream.send([&out = writers, shard, write = std::move(write)]() mutable {
            out.add(shard, std::move(write));
        });
}

void extract(const Options& opts, const Plan& plan, Writers& out) {
    out.add(0, [&plan, max = opts.max_records, functions = opts.functions](Database& db) {
        db.run("INSERT INTO build VALUES(?,?,?,?,?,?,?,?)", plan.id, plan.variant, plan.revision,
               plan.manifest_digest, version, commit, "builtin:1;capstone:5.0.6",
               std::format("{}max_records={}", functions ? "mode=functions;" : "", max));
        for (const auto& [from, to] : plan.remaps)
            db.run("INSERT INTO remap VALUES(?,?)", from, to);
    });
    // A capped build spends one record allowance in manifest order. Otherwise
    // admit only a small window of mapped inputs, isolating oversized pairs.
    constexpr std::uintmax_t window = 512u << 20;
    const auto workers = opts.max_records ? 1u : std::min(out.producers(), 16u);
    const auto width = std::min(workers, 4u);
    auto remaining = opts.max_records;
    std::span images(plan.images);
    while (!images.empty()) {
        unsigned count{}, largest{};
        std::uintmax_t total{}, biggest{};
        for (const auto& in : images.first(std::min<std::size_t>(width, images.size()))) {
            const auto size = (in.digest.empty() ? 0 : fs::file_size(in.path)) +
                              (in.debug_digest.empty() ? 0 : fs::file_size(in.debug));
            if (count && (total >= window || size > window - total))
                break;
            if (!in.metadata && size > biggest) {
                biggest = size;
                largest = count;
            }
            total += size;
            ++count;
        }
        OrderedStream::run(count, count, [&](std::size_t index, OrderedStream& stream) {
            ImageWriter writer{out, stream, index == largest ? workers - count + 1 : 1};
            Number unlimited{};
            const auto& in = images[index];
            Collector(plan, in, writer, opts.max_records ? remaining : unlimited, opts.max_records)
                .run();
        });
        images = images.subspan(count);
    }
}

namespace {
struct Range {
    std::string id, context, end;

    explicit Range(const Statement& row)
        : id(row.text(3)), context(row.text(4)), end(row.text(2)) {}
};

// Sweep sorted addresses instead of doing an unbounded range join for each site.
void sweep(Database& db, std::string_view intervals, std::string_view points, auto emit) {
    Statement ranges(db.get(), intervals);
    Statement rows(db.get(), points);
    if (!rows.next())
        return;
    bool more = ranges.next();
    std::vector<Range> active;
    std::string image;
    do {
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
                active.emplace_back(ranges);
            more = ranges.next();
        }
        emit(rows, active);
    } while (rows.next());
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
                          active, [&](const Range& child) { return child.context == frame.id; }))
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
    constexpr auto physical = "SELECT b.image_id,r.start,r.end,b.id,r.start FROM body_range r "
                              "JOIN body b ON b.id=r.body_id ORDER BY 1,2,3,4";
    const auto link = [&](const Statement& row, const std::vector<Range>& active) {
        for (const auto& r : active)
            db.run("INSERT INTO transfer_body VALUES(?,?,?,?)", row.text(0), row.text(2),
                   row.text(3), r.id);
    };
    sweep(db, physical, "SELECT image_id,site,site,'caller' FROM transfer ORDER BY image_id,site",
          link);
    // A join can discard the incoming register state inside a known procedure.
    // Recover just the containing range; never restore the lost value or frame.
    sweep(db, physical,
          "SELECT image_id,site,evidence_id FROM pointer_fact WHERE entry IS NULL "
          "ORDER BY image_id,site,evidence_id",
          [&](const Statement& row, const std::vector<Range>& active) {
              if (active.size() == 1)
                  db.run("UPDATE pointer_fact SET entry=?,entry_basis='containing_range' "
                         "WHERE evidence_id=?",
                         active.front().context, row.text(2));
              else if (!active.empty())
                  db.run(
                      "UPDATE pointer_fact SET entry_basis='ambiguous_owner' WHERE evidence_id=?",
                      row.text(2));
          });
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
          "SELECT u.image_id,l.start,l.id,u.id,l.end FROM line_span l "
          "JOIN source s ON s.id=l.source_id JOIN unit u ON u.id=s.unit_id "
          "WHERE NOT EXISTS(SELECT 1 FROM line_instance a WHERE a.line_id=l.id) ORDER BY 1,2,3",
          [&](const Statement& row, const std::vector<Range>& active) {
              const auto unit = row.text(3);
              const auto end = row.text(4);
              const auto matching = std::ranges::count_if(
                  active, [&](const Range& r) { return r.context == unit && r.end >= end; });
              for (const auto& r : active) {
                  if (r.end < end || (matching && r.context != unit))
                      continue;
                  const auto status = matching == 1                   ? "exact"
                                      : matching || active.size() > 1 ? "ambiguous"
                                                                      : "inferred";
                  db.run("INSERT INTO line_instance VALUES(?,?,?)", row.text(2), r.id, status);
              }
          });
}
} // namespace peelf::index
