// SPDX-License-Identifier: BSD-2-Clause
#include "export.hpp"

#include <algorithm>
#include <map>
#include <set>
#include <utility>
#include <vector>

namespace peelf::index {
namespace {
// Beyond either limit a class counts as unknown, which excludes nothing.
constexpr std::int64_t max_parts = 4096;
constexpr std::size_t max_places = 256;
constexpr std::size_t max_kept = std::size_t{1} << 22;

using Offset = std::optional<std::int64_t>;

// Classes compare without the struct or class key, which a declaration may
// spell differently from the definition.
std::string_view plain(std::string_view name) {
    return name.starts_with(".?AU") || name.starts_with(".?AV") ? name.substr(4)
                                                                : std::string_view{};
}

Offset number(const Statement& row, int column) {
    if (sqlite3_column_type(row.get(), column) == SQLITE_NULL)
        return {};
    return sqlite3_column_int64(row.get(), column);
}

// Every class inside a complete object, with its place in that object. A place
// that depends on an unread virtual base table is unknown, never assumed.
class Layouts {
  public:
    struct Part {
        std::string name;
        Offset offset;
        // The innermost virtual base around this part, itself included, and
        // the place within it. Without one, the complete object.
        std::int32_t root{-1};
        Offset inner;
    };
    using Parts = std::vector<Part>;

    explicit Layouts(sqlite3* db)
        : descriptor_(db, "SELECT raw_name,declared_bases FROM class_descriptor "
                          "WHERE image_id=?1 AND descriptor=?2"),
          bases_(db, "SELECT base_rva,virtual,object_offset,evidence_id FROM class_base "
                     "WHERE image_id=?1 AND class_rva=?2 ORDER BY evidence_id"),
          virtual_(db, "SELECT object_offset FROM virtual_base "
                       "WHERE image_id=?1 AND class_rva=?2 AND base_id=?3") {}

    // Null unless the hierarchy accounts for every base the image declares.
    const Parts* of(const std::string& image, const std::string& descriptor) {
        const auto [it, fresh] = parts_.try_emplace({image, descriptor});
        if (fresh) {
            it->second = expand(image, descriptor);
            if (it->second && (kept_ += it->second->size()) > max_kept)
                it->second.reset();
        }
        return it->second ? &*it->second : nullptr;
    }

  private:
    struct Base {
        std::string descriptor, evidence;
        bool shared{};
        Offset offset;
    };
    struct Class {
        std::string name;
        std::int64_t declared{};
        std::vector<Base> bases;
    };

    static void select(Statement& row, std::string_view image, std::string_view descriptor) {
        sqlite3_reset(row.get());
        row.bind(1, image);
        row.bind(2, descriptor);
    }

    const Class& describe(const std::string& image, const std::string& descriptor) {
        const auto [it, fresh] = classes_.try_emplace({image, descriptor});
        auto& c = it->second;
        if (!fresh)
            return c;
        select(descriptor_, image, descriptor);
        if (!descriptor_.next())
            return c;
        c.name = plain(descriptor_.text(0));
        c.declared = number(descriptor_, 1).value_or(0);
        if (descriptor_.next() || c.name.empty())
            c.declared = 0;
        select(bases_, image, descriptor);
        while (bases_.next())
            c.bases.push_back({std::string(bases_.text(0)), std::string(bases_.text(3)),
                               number(bases_, 1) != 0, number(bases_, 2)});
        return c;
    }

    // A virtual base has one place for each complete class, and only the
    // tables of that class give it.
    Offset shared_place(const std::string& image, const std::string& complete, const Base& base) {
        select(virtual_, image, complete);
        virtual_.bind(3, base.evidence);
        Offset place;
        while (virtual_.next()) {
            const auto next = number(virtual_, 0);
            if (!next || (place && place != next))
                return {};
            place = next;
        }
        return place;
    }

    std::optional<Parts> expand(const std::string& image, const std::string& complete) {
        struct Step {
            std::string descriptor;
            Offset offset;
            std::int32_t root{-1};
            Offset inner;
            bool shared{};
        };
        Parts out;
        std::vector<Step> pending{{complete, 0, -1, 0}};
        while (!pending.empty()) {
            const auto step = std::move(pending.back());
            pending.pop_back();
            const auto& c = describe(image, step.descriptor);
            if (c.declared < 1 || c.declared > max_parts)
                return {};
            // The counts strictly decrease toward the bases, so this ends.
            std::int64_t declared = 1;
            const auto root = step.shared ? static_cast<std::int32_t>(out.size()) : step.root;
            for (const auto& base : c.bases) {
                const auto count = describe(image, base.descriptor).declared;
                if (count < 1 || count > max_parts)
                    return {};
                declared += count;
                Step next{base.descriptor, {}, root, {}, base.shared};
                if (base.shared) {
                    next.offset = shared_place(image, complete, base);
                    next.inner = 0;
                } else if (base.offset && *base.offset >= 0) {
                    if (step.offset)
                        next.offset = *step.offset + *base.offset;
                    if (step.inner)
                        next.inner = *step.inner + *base.offset;
                }
                pending.push_back(std::move(next));
            }
            if (declared != c.declared)
                return {};
            out.push_back({c.name, step.offset, root, step.inner});
        }
        return out;
    }

    using Key = std::pair<std::string, std::string>;
    Statement descriptor_, bases_, virtual_;
    std::map<Key, Class> classes_;
    std::map<Key, std::optional<Parts>> parts_;
    std::size_t kept_{};
};

struct Table {
    std::int64_t row{}, place{};
    std::string image, descriptor;
};

// Whether an object with this table can be the enclosing class's own `this`.
bool possible(Layouts& layouts, const Table& table, std::string_view enclosing,
              const Layouts::Parts& own) {
    const auto* parts =
        table.descriptor.empty() ? nullptr : layouts.of(table.image, table.descriptor);
    if (!parts)
        return true;
    for (const auto& part : *parts)
        if (part.name == enclosing && (!part.offset || *part.offset == table.place))
            return true;
    // While a base of the enclosing class is under construction or being
    // destroyed, the same address still has the table of that base.
    for (const auto& part : own)
        if (part.name == parts->front().name && (!part.offset || *part.offset + table.place == 0))
            return true;
    return false;
}

struct Descriptor {
    std::string image, rva, name;
    auto operator<=>(const Descriptor&) const = default;
};

// A subobject by its place in the innermost virtual base around it, or in the
// class itself where the name is empty.
struct Subobject {
    std::string root;
    std::int64_t inner{};
    auto operator<=>(const Subobject&) const = default;
};

// Every subobject that the class can have at this place. None unless the
// complete layout is known.
std::vector<Subobject> subobjects(const Layouts::Parts& parts, std::int64_t place) {
    std::vector<Subobject> out;
    for (const auto& part : parts) {
        if (part.offset && *part.offset != place)
            continue;
        if (!part.offset || !part.inner)
            return {};
        Subobject found{{}, *part.inner};
        if (part.root >= 0) {
            const auto root = static_cast<std::size_t>(part.root);
            if (root >= parts.size())
                return {};
            found.root = parts[root].name;
        }
        out.push_back(std::move(found));
    }
    std::ranges::sort(out);
    out.erase(std::ranges::unique(out).begin(), out.end());
    return out;
}

// Where a class derived from `declared` has that subobject. A class that
// repeats the declared one has several places. A virtual base has one, which
// can differ from its place in the declared class.
std::optional<std::vector<std::int64_t>>
places(const Layouts::Parts& parts, std::string_view declared, const Subobject& subobject) {
    std::vector<std::int64_t> out;
    for (std::size_t i = 0; i < parts.size(); ++i) {
        const auto& part = parts[i];
        const bool shared = !subobject.root.empty();
        if (shared ? !std::cmp_equal(part.root, i) || part.name != subobject.root
                   : part.name != declared)
            continue;
        if (!part.offset)
            return {};
        out.push_back(*part.offset + subobject.inner);
        if (shared && out.back() != out.front())
            return {};
    }
    std::ranges::sort(out);
    out.erase(std::ranges::unique(out).begin(), out.end());
    if (out.empty())
        return {};
    return out;
}

// Classes of an image as its PDB lays them out, without the virtual bases,
// which have no place there. The records name a base, and nothing guarantees
// that they describe a hierarchy, so every step is checked and none repeats.
class RecordedLayouts {
  public:
    struct Holder {
        std::int64_t type_id{};
        bool certain{};
        std::set<std::int64_t> offsets; // Of the declared class in this one.
    };
    // By class name, the declared one included.
    using Holders = std::map<std::string, Holder>;

    // Needs temp.pdb_parent, which finds the classes that name a base.
    explicit RecordedLayouts(sqlite3* db)
        : named_(db, "SELECT type_id,byte_size FROM pdb_class INDEXED BY pdb_class_name "
                     "WHERE image_id=?1 AND unique_name=?2 ORDER BY type_id LIMIT 2"),
          bases_(db, "SELECT base_name,object_offset FROM pdb_base "
                     "WHERE image_id=?1 AND type_id=?2 ORDER BY field_offset"),
          derived_(db, "SELECT DISTINCT c.unique_name,b.object_offset FROM temp.pdb_parent b "
                       "CROSS JOIN pdb_class c ON c.image_id=b.image_id AND c.type_id=b.type_id "
                       "WHERE b.image_id=?1 AND b.base_name=?2 ORDER BY 1,2"),
          denied_(db, "SELECT 1 FROM class_descriptor d CROSS JOIN class_base e "
                      "ON e.image_id=d.image_id AND e.class_rva=d.descriptor "
                      "CROSS JOIN class_descriptor t ON t.image_id=e.image_id "
                      "AND t.descriptor=e.base_rva WHERE d.image_id=?1 AND d.raw_name=?2 "
                      "AND t.raw_name=?3 AND (e.virtual OR e.object_offset IS NOT ?4) LIMIT 1") {}

    // Whether a fixed part of the class starts at this place, and nothing
    // around it contradicts that.
    bool part(const std::string& image, const std::string& name, std::int64_t place) {
        const auto* whole = describe(image, name);
        if (!whole || !whole->sole || place < 0 || place > whole->size - 8)
            return false;
        bool found = false;
        std::set<std::pair<std::string, std::int64_t>> seen{{name, place}};
        std::vector<std::pair<std::string, std::int64_t>> pending(seen.begin(), seen.end());
        while (!pending.empty()) {
            const auto [current, remaining] = std::move(pending.back());
            pending.pop_back();
            found |= remaining == 0;
            const auto type_id = describe(image, current)->type_id;
            std::vector<std::pair<std::string, Offset>> bases;
            sqlite3_reset(bases_.get());
            bases_.bind(1, image);
            bases_.bind(2, Offset(type_id));
            while (bases_.next())
                bases.emplace_back(bases_.text(0), number(bases_, 1));
            for (const auto& [base, offset] : bases) {
                const auto* type = describe(image, base);
                if (!type) // Only classes with a virtual table have a record.
                    continue;
                if (!fits(image, current, base, offset))
                    return false;
                if (*offset > remaining || remaining - *offset >= type->size)
                    continue;
                // One place cannot hold two objects of a class.
                if (seen.size() >= std::size_t{max_parts} ||
                    !seen.emplace(base, remaining - *offset).second)
                    return false;
                pending.emplace_back(base, remaining - *offset);
            }
        }
        return found;
    }

    // Every class that has the declared one as a fixed part.
    const Holders& holders(const std::string& image, const std::string& name) {
        const auto [it, fresh] = holders_.try_emplace({image, name});
        auto& out = it->second;
        const auto* declared = describe(image, name);
        if (!fresh || !declared)
            return out;
        struct Edge {
            std::string holder;
            Offset offset;
            bool usable{};
        };
        std::map<std::string, std::vector<Edge>> edges;
        std::map<std::string, std::size_t> waiting{{name, 0}};
        out[name] = {declared->type_id, declared->sole, {0}};
        for (std::vector<std::string> pending{name}; !pending.empty();) {
            const auto base = std::move(pending.back());
            pending.pop_back();
            auto& found = edges[base];
            sqlite3_reset(derived_.get());
            derived_.bind(1, image);
            derived_.bind(2, base);
            while (derived_.next())
                found.push_back({std::string(derived_.text(0)), number(derived_, 1), false});
            for (auto& edge : found) {
                edge.usable = fits(image, edge.holder, base, edge.offset);
                ++waiting[edge.holder];
                const auto* type = describe(image, edge.holder);
                if (out.try_emplace(edge.holder, Holder{type->type_id, type->sole, {}}).second)
                    pending.push_back(edge.holder);
            }
        }
        // A class is ready once all its bases are. One in or behind a cycle
        // never is.
        std::vector<std::string> ready;
        if (!waiting[name])
            ready.push_back(name);
        std::set<std::string> done;
        while (!ready.empty()) {
            const auto base = std::move(ready.back());
            ready.pop_back();
            done.insert(base);
            const auto& from = out.at(base);
            for (const auto& edge : edges[base]) {
                auto& to = out.at(edge.holder);
                to.certain &= edge.usable && from.certain;
                for (const auto offset : from.offsets)
                    if (to.certain)
                        to.certain = to.offsets.size() < max_places &&
                                     to.offsets.insert(*edge.offset + offset).second;
                if (!--waiting[edge.holder])
                    ready.push_back(edge.holder);
            }
        }
        for (auto& [holder, h] : out)
            h.certain &= done.contains(holder);
        return out;
    }

  private:
    struct Class {
        std::int64_t type_id{}, size{};
        bool sole{};
    };

    const Class* describe(const std::string& image, const std::string& name) {
        const auto [it, fresh] = classes_.try_emplace({image, name});
        if (fresh) {
            sqlite3_reset(named_.get());
            named_.bind(1, image);
            named_.bind(2, name);
            if (named_.next()) {
                it->second = {number(named_, 0).value_or(0), number(named_, 1).value_or(0), true};
                it->second->sole = it->second->size >= 8 && !named_.next();
            }
        }
        return it->second ? &*it->second : nullptr;
    }

    // Both classes have one description, the base lies inside the other class,
    // and no run-time type information puts it elsewhere.
    bool fits(const std::string& image, const std::string& holder, const std::string& base,
              const Offset& offset) {
        const auto *outer = describe(image, holder), *inner = describe(image, base);
        if (!outer || !inner || !outer->sole || !inner->sole || !offset || *offset < 0 ||
            inner->size > outer->size || *offset > outer->size - inner->size)
            return false;
        sqlite3_reset(denied_.get());
        denied_.bind(1, image);
        denied_.bind(2, holder);
        denied_.bind(3, base);
        denied_.bind(4, offset);
        return !denied_.next();
    }

    using Key = std::pair<std::string, std::string>;
    Statement named_, bases_, derived_, denied_;
    std::map<Key, std::optional<Class>> classes_;
    std::map<Key, Holders> holders_;
};

// Tables without run-time type information have an owner in the PDB only.
// Such a table belongs to a set if the PDB gives its class one certain layout.
// A class that has one and no such layout stays unresolved.
void place_recorded(Database& db) {
    db.exec(R"sql(
        CREATE TEMP TABLE pdb_image AS
        SELECT i.id,i.status FROM image i WHERE i.format='PE' AND i.machine='x86-64'
          AND i.id IN (SELECT image_id FROM vtable WHERE class_rva IS NULL AND locator IS NULL);
        CREATE TEMP TABLE pdb_parent AS
        SELECT image_id,base_name,type_id,object_offset FROM pdb_base
        WHERE image_id IN (SELECT id FROM temp.pdb_image);
        CREATE INDEX temp.pdb_parents ON pdb_parent(image_id,base_name);
    )sql");
    {
        Statement sets(db.get(), R"sql(
            SELECT DISTINCT m.id,g.identity,g.adjustment,g.image_id FROM virtual_set g
            CROSS JOIN image i ON i.id=g.image_id AND i.format='PE' AND i.machine='x86-64'
            CROSS JOIN temp.pdb_image m
            WHERE g.adjustment>0 AND (m.id=g.image_id OR (instr(g.identity,'?A0x')=0
              AND i.status='matched' AND m.status='matched'))
            ORDER BY 1,2,3,4)sql");
        // The public name leaves out whether the class is a struct.
        Statement table(db.get(), R"sql(
            SELECT 1 FROM (VALUES('??_7'),('??_S')) p CROSS JOIN pdb_vftable s
              ON s.image_id=?1 AND s.name>=p.column1||substr(?2,5)||'6B'
                AND s.name<p.column1||substr(?2,5)||'6C'
            CROSS JOIN vtable v ON v.image_id=s.image_id AND v.address_point=s.address_point
            WHERE v.class_rva IS NULL AND v.locator IS NULL LIMIT 1)sql");
        RecordedLayouts layouts(db.get());
        while (sets.next()) {
            const std::string image(sets.text(0)), identity(sets.text(1)), site(sets.text(3));
            const auto adjustment = number(sets, 2).value_or(0);
            const bool known = layouts.part(image, identity, adjustment);
            for (const auto& [name, holder] : layouts.holders(image, identity)) {
                if (known && holder.certain) {
                    for (const auto offset : holder.offsets)
                        db.run("INSERT INTO temp.pdb_object SELECT set_id,?,?,? FROM virtual_set "
                               "WHERE image_id=? AND identity=? AND adjustment=?",
                               image, Offset(holder.type_id), Offset(offset + adjustment), site,
                               identity, Offset(adjustment));
                    continue;
                }
                sqlite3_reset(table.get());
                table.bind(1, image);
                table.bind(2, name);
                if (table.next())
                    db.run("INSERT INTO temp.receiver_unplaced SELECT set_id,?,?,NULL "
                           "FROM virtual_set WHERE image_id=? AND identity=? AND adjustment=?",
                           name, image, site, identity, Offset(adjustment));
            }
        }
    }
    db.exec("DROP TABLE temp.pdb_parent; DROP TABLE temp.pdb_image;");
}
} // namespace

// A method that overrides a virtual of a secondary base receives a pointer to
// that base, and its slot belongs to the table there. The recorded adjustment
// holds for the declaring class only, so find the same subobject in each
// derived class. A class without one certain place stays unresolved. It never
// falls back to its primary table.
void place_receivers(Database& db) {
    db.exec(R"sql(
        CREATE TEMP TABLE receiver_unplaced(set_id INTEGER, raw_name TEXT, image_id TEXT, class_rva TEXT);
        CREATE TEMP TABLE pdb_object(set_id INTEGER, image_id TEXT, type_id INTEGER, subobject INTEGER);
    )sql");
    if (!Statement(db.get(), "SELECT 1 FROM virtual_set WHERE adjustment<>0 LIMIT 1").next())
        return;
    Statement sets(db.get(), "SELECT DISTINCT image_id,identity,adjustment FROM virtual_set "
                             "WHERE adjustment<>0 ORDER BY 1,2,3");
    Statement declared(db.get(), R"sql(
        SELECT d.image_id,d.descriptor FROM image i CROSS JOIN class_descriptor d ON d.raw_name=?2
        CROSS JOIN image m ON m.id=d.image_id AND m.format=i.format AND m.machine=i.machine
        WHERE i.id=?1 AND (d.image_id=i.id OR (i.format='PE' AND instr(?2,'?A0x')=0
              AND i.status='matched' AND m.status='matched'))
        ORDER BY d.image_id,d.descriptor)sql");
    Statement derived(db.get(), R"sql(
        WITH RECURSIVE above(rva) AS (
          SELECT ?2 UNION
          SELECT b.class_rva FROM above a CROSS JOIN class_base b ON b.image_id=?1 AND b.base_rva=a.rva)
        SELECT DISTINCT d.descriptor,d.raw_name FROM above a
        CROSS JOIN class_descriptor d ON d.image_id=?1 AND d.descriptor=a.rva
        WHERE a.rva<>?2 ORDER BY 1,2)sql");
    constexpr std::string_view place_sql =
        "INSERT INTO temp.receiver_objects SELECT set_id,?,?,byte_offset,? "
        "FROM virtual_set WHERE image_id=? AND identity=? AND adjustment=?";
    constexpr std::string_view open_sql =
        "INSERT INTO temp.receiver_unplaced SELECT set_id,?,?,? "
        "FROM virtual_set WHERE image_id=? AND identity=? AND adjustment=?";
    Layouts layouts(db.get());
    while (sets.next()) {
        const std::string image(sets.text(0)), identity(sets.text(1));
        const auto adjustment = number(sets, 2).value_or(0);
        std::map<Descriptor, std::vector<std::int64_t>> placed;
        std::vector<Descriptor> open, owners;
        sqlite3_reset(declared.get());
        declared.bind(1, image);
        declared.bind(2, identity);
        while (declared.next())
            owners.push_back(
                {std::string(declared.text(0)), std::string(declared.text(1)), identity});
        std::vector<Subobject> keys;
        for (const auto& owner : owners) {
            const auto* parts = layouts.of(owner.image, owner.rva);
            const auto found = parts ? subobjects(*parts, adjustment) : std::vector<Subobject>{};
            const bool absent = parts && std::ranges::none_of(*parts, [&](const auto& part) {
                                    return !part.offset || *part.offset == adjustment;
                                });
            // The record gives this place itself, unless the layout denies it.
            if (absent || adjustment < 0)
                open.push_back(owner);
            else
                placed[owner].push_back(adjustment);
            keys.insert(keys.end(), found.begin(), found.end());
        }
        std::ranges::sort(keys);
        keys.erase(std::ranges::unique(keys).begin(), keys.end());
        for (const auto& owner : owners) {
            sqlite3_reset(derived.get());
            derived.bind(1, owner.image);
            derived.bind(2, owner.rva);
            while (derived.next()) {
                const Descriptor type{owner.image, std::string(derived.text(0)),
                                      std::string(derived.text(1))};
                if (placed.contains(type))
                    continue;
                const auto* parts = keys.size() == 1 ? layouts.of(type.image, type.rva) : nullptr;
                const auto found =
                    parts ? places(*parts, plain(identity), keys.front()) : std::nullopt;
                if (found)
                    placed[type] = *found;
                else
                    open.push_back(type);
            }
        }
        for (const auto& [type, offsets] : placed)
            for (const auto offset : offsets)
                db.run(place_sql, type.image, type.rva, Offset(offset), image, identity,
                       Offset(adjustment));
        for (const auto& type : open)
            db.run(open_sql, type.name, type.image, type.rva, image, identity, Offset(adjustment));
    }

    place_recorded(db);
}

// A site type names the class that declares the method, and so admits every
// class derived from it. When the receiver is still the caller's own incoming
// pointer, the caller's class is a second, independent bound. Only a table
// whose complete layout contradicts that class is left out.
void limit_receivers(Database& db) {
    db.exec(R"sql(
        CREATE TEMP TABLE receiver_limit AS
        WITH typed AS MATERIALIZED (
          SELECT r.image_id,r.site,r.operand_site,r.type_id,r.identity,r.offset,o.receiver_entry AS entry,
                 CASE WHEN f.member THEN f.class_unique_name ELSE f.first_pointee_unique_name END AS enclosing
          FROM temp.receiver_inputs r
          CROSS JOIN image m ON m.id=r.image_id AND m.format='PE' AND m.machine='x86-64' AND m.status='matched'
          CROSS JOIN debug_signature d ON d.evidence_id=r.type_id AND d.kind='site' AND d.member
          CROSS JOIN call_operand o ON o.image_id=r.image_id AND o.site=r.operand_site AND r.adjustment=0
          CROSS JOIN instance i ON i.id=d.instance_id AND i.kind='standalone' AND i.start=o.receiver_entry
          CROSS JOIN function_type f ON f.instance_id=i.id AND f.image_id=r.image_id
          WHERE r.operand_site=r.site
            AND ((f.member AND f.implicit_receiver)
              OR (NOT f.member AND EXISTS(
                  -- A hidden result pointer would come first instead.
                  SELECT 1 FROM abi_formal a WHERE a.signature_id=f.evidence_id AND a.formal_position=0
                    AND a.bank='gpr' AND a.location_index=0 AND a.reason IS NULL)))
            AND NOT EXISTS(SELECT 1 FROM function_type x WHERE x.instance_id=i.id AND x.evidence_id<>f.evidence_id)
            AND NOT EXISTS(SELECT 1 FROM receiver_store x WHERE x.image_id=r.image_id AND x.site=r.site)
        ), owned AS (
          -- A folded body has several owners. Each must have typed this call,
          -- and no other linkage name may lead to it.
          SELECT t.image_id,t.site FROM (SELECT DISTINCT image_id,site,entry FROM typed) t
          CROSS JOIN transfer_body b ON b.image_id=t.image_id AND b.site=t.site AND b.role='caller'
          CROSS JOIN instance i ON i.body_id=b.body_id AND i.kind='standalone' AND i.start=t.entry
          GROUP BY t.image_id,t.site
          HAVING count(DISTINCT b.body_id)=1
             AND min(EXISTS(SELECT 1 FROM site_type s WHERE s.image_id=t.image_id AND s.site=t.site
                            AND s.instance_id=i.id))
             AND count(DISTINCT i.id)>=(SELECT count(DISTINCT n.spelling) FROM instance p
               JOIN definition d ON d.id=p.definition_id JOIN unit u ON u.id=d.unit_id AND u.image_id=t.image_id
               JOIN name n ON n.definition_id=p.definition_id AND n.kind='linkage'
               WHERE p.kind='public' AND p.body_id IS NULL AND p.start=t.entry)
        )
        SELECT t.image_id,t.site,t.operand_site,t.type_id,g.set_id,t.enclosing,t.identity,g.byte_offset
        FROM typed t JOIN owned USING(image_id,site)
        CROSS JOIN virtual_set g ON g.image_id=t.image_id AND g.identity=t.identity AND g.byte_offset=t.offset
          AND g.adjustment=0
        WHERE t.enclosing IS NOT NULL AND substr(t.enclosing,5)<>substr(t.identity,5);
        CREATE TEMP TABLE receiver_kept(set_id INTEGER, source INTEGER);
        CREATE TEMP TABLE absent_kept(set_id INTEGER, source INTEGER);
        CREATE INDEX temp.receiver_sets ON receiver_table(set_id);
    )sql");
    Statement pairs(db.get(), "SELECT DISTINCT set_id,image_id,identity,byte_offset,enclosing "
                              "FROM temp.receiver_limit ORDER BY set_id,enclosing");
    Statement named(db.get(), "SELECT descriptor FROM class_descriptor WHERE image_id=?1 "
                              "AND raw_name IN ('.?AU'||?2,'.?AV'||?2)");
    Statement rows(db.get(),
                   "SELECT rowid,image_id,class_rva,subobject FROM temp.receiver_table "
                   "WHERE set_id=?1 ORDER BY image_id,class_rva,subobject,address_point,table_id");
    Statement missing(db.get(),
                      "SELECT rowid,image_id,class_rva,subobject FROM temp.receiver_absent "
                      "WHERE set_id=?1 ORDER BY rowid");
    Layouts layouts(db.get());
    // Classes without a table do not narrow a set. They only follow the same rule.
    std::vector<Table> tables, absent;
    std::string loaded;
    while (pairs.next()) {
        const std::string set(pairs.text(0)), image(pairs.text(1)), enclosing(pairs.text(4));
        const auto name = plain(enclosing), declared = plain(pairs.text(2));
        if (name.empty() || declared.empty())
            continue;
        sqlite3_reset(named.get());
        named.bind(1, image);
        named.bind(2, name);
        if (!named.next())
            continue;
        const std::string descriptor(named.text(0));
        if (named.next())
            continue;
        const auto* own = layouts.of(image, descriptor);
        // The receiver is at offset 0 of the enclosing object. If the declared
        // class is not there, the two types disagree and neither is a bound.
        if (!own || std::ranges::none_of(*own, [&](const auto& part) {
                return part.name == declared && part.offset == 0;
            }))
            continue;
        if (loaded != set) {
            loaded = set;
            for (auto [query, out] : {std::pair{&rows, &tables}, std::pair{&missing, &absent}}) {
                out->clear();
                sqlite3_reset(query->get());
                query->bind(1, set);
                while (query->next())
                    out->push_back({*number(*query, 0), *number(*query, 3),
                                    std::string(query->text(1)), std::string(query->text(2))});
            }
        }
        std::vector<std::int64_t> kept;
        for (const auto& table : tables)
            if (possible(layouts, table, name, *own))
                kept.push_back(table.row);
        if (kept.size() == tables.size())
            continue;
        db.run(
            "INSERT INTO virtual_set(image_id,identity,byte_offset,enclosing,missing_table) "
            "SELECT image_id,identity,byte_offset,?,missing_table FROM virtual_set WHERE set_id=?",
            enclosing, set);
        const auto limited = sqlite3_last_insert_rowid(db.get());
        for (const auto row : kept)
            db.run("INSERT INTO temp.receiver_kept VALUES(?,?)", Offset(limited), Offset(row));
        for (const auto& table : absent)
            if (possible(layouts, table, name, *own))
                db.run("INSERT INTO temp.absent_kept VALUES(?,?)", Offset(limited),
                       Offset(table.row));
    }
    db.exec(R"sql(
        INSERT INTO temp.receiver_table
        SELECT k.set_id,t.image_id,t.class_rva,t.subobject,t.address_point,t.table_id,t.offset
        FROM temp.receiver_kept k CROSS JOIN temp.receiver_table t ON t.rowid=k.source;
        DROP TABLE temp.receiver_kept;
        INSERT INTO temp.receiver_absent
        SELECT k.set_id,a.raw_name,a.image_id,a.class_rva,a.subobject,a.address_point
        FROM temp.absent_kept k CROSS JOIN temp.receiver_absent a ON a.rowid=k.source;
        DROP TABLE temp.absent_kept;
    )sql");
}
} // namespace peelf::index