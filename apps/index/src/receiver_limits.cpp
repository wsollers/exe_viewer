// SPDX-License-Identifier: BSD-2-Clause
#include "export.hpp"

#include <algorithm>
#include <map>
#include <vector>

namespace peelf::index {
namespace {
// Beyond either limit a class counts as unknown, which excludes nothing.
constexpr std::int64_t max_parts = 4096;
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
        };
        Parts out;
        std::vector<Step> pending{{complete, 0}};
        while (!pending.empty()) {
            const auto step = std::move(pending.back());
            pending.pop_back();
            const auto& c = describe(image, step.descriptor);
            if (c.declared < 1 || c.declared > max_parts)
                return {};
            // The counts strictly decrease toward the bases, so this ends.
            std::int64_t declared = 1;
            for (const auto& base : c.bases) {
                const auto count = describe(image, base.descriptor).declared;
                if (count < 1 || count > max_parts)
                    return {};
                declared += count;
                Offset place;
                if (base.shared)
                    place = shared_place(image, complete, base);
                else if (step.offset && base.offset && *base.offset >= 0)
                    place = *step.offset + *base.offset;
                pending.push_back({base.descriptor, place});
            }
            if (declared != c.declared)
                return {};
            out.push_back({c.name, step.offset});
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
} // namespace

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
          CROSS JOIN call_operand o ON o.image_id=r.image_id AND o.site=r.operand_site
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