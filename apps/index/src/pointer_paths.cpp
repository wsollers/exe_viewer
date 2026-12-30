// SPDX-License-Identifier: BSD-2-Clause
#include "export.hpp"
#include "symbol_detail.hpp"

#include <algorithm>
#include <array>
#include <compare>
#include <deque>
#include <set>
#include <tuple>
#include <vector>

namespace peelf::index {
namespace {
using Number = std::uint64_t;
using Offset = std::int64_t;
// Zero means none in every one of these.
using Id = std::uint32_t;

constexpr std::size_t max_nodes = 16384, max_context = 8, max_loads = 4, max_reach = 4096,
                      max_cached = std::size_t{1} << 20;
constexpr Number object_window = 4096;
constexpr Number any_site = UINT64_MAX;

class Names {
  public:
    Id of(std::string_view text) {
        if (text.empty())
            return 0;
        if (const auto it = ids_.find(text); it != ids_.end())
            return it->second;
        const auto& kept = names_.emplace_back(text);
        return ids_.emplace(kept, static_cast<Id>(names_.size())).first->second;
    }
    const std::string& at(Id id) const { return names_.at(id - 1); }
    std::optional<std::string> maybe(Id id) const {
        return id ? std::optional{at(id)} : std::nullopt;
    }

  private:
    std::deque<std::string> names_;
    std::unordered_map<std::string_view, Id> ids_;
};

enum class Kind : std::uint8_t {
    none,
    address,       // The RVA place.
    parameter,     // Register position in the function at place.
    result,        // What the call at place returns.
    slot,          // The word at the image address place.
    table,         // A word of the pointer table at place.
    frame_address, // Stack offset in the coordinate system named by place.
    frame_word,    // The word there, as a use at site finds it.
    fields         // Stores the function at place makes through a parameter.
};

// Where a value is defined. A site orders uses within one function only.
struct Place {
    Kind kind{};
    Id image{};
    Number at{};
    Offset offset{};
    Number site{};
    auto operator<=>(const Place&) const = default;
};

// Offsets still to be loaded from the place, the innermost one first.
struct Loads {
    std::array<Offset, max_loads> offsets{};
    std::uint8_t count{};
    auto operator<=>(const Loads&) const = default;
    bool prepend(Offset value) {
        if (count == max_loads)
            return false;
        std::shift_right(offsets.begin(), offsets.end(), 1);
        offsets[0] = value;
        ++count;
        return true;
    }
    void pop() {
        std::shift_left(offsets.begin(), offsets.end(), 1);
        offsets[max_loads - 1] = 0;
        --count;
    }
};

struct Node {
    Place place;
    Loads loads;
    // The calls entered from a caller that is already known.
    Id context{};
    Id origin{}, write{}, argument{}, object{}, setter{};
    auto operator<=>(const Node&) const = default;
};

// One recorded value: a place, the loads that lead from it to the value, and
// for an interior pointer the distance from the place.
struct Value {
    Place place;
    std::array<Offset, 2> loads{};
    unsigned count{};
    std::optional<Offset> interior;
    Id evidence{};
};

struct Function {
    Id image{};
    Number entry{};
    auto operator<=>(const Function&) const = default;
};
struct Site {
    Id image{};
    Number at{};
    auto operator<=>(const Site&) const = default;
};
struct Passed {
    Number site{};
    Offset position{}, distance{};
};
struct Body {
    std::string target, id;
};
using Key = std::array<Number, 4>;

Offset integer(const Statement& row, int column) { return sqlite3_column_int64(row.get(), column); }
bool absent(const Statement& row, int column) {
    return sqlite3_column_type(row.get(), column) == SQLITE_NULL;
}
Number rva(const Statement& row, int column) {
    return absent(row, column) ? 0 : address_value(row.text(column));
}

// Callers hold on to the result, so a cache is only trimmed between searches.
template <class T> const T& cached(std::map<Key, T>& cache, const Key& key, auto&& make) {
    if (const auto it = cache.find(key); it != cache.end())
        return it->second;
    return cache.emplace(key, make()).first->second;
}

// The columns that describe a recorded value, in the order parse() reads them.
constexpr std::string_view columns = "f.kind,f.value,f.source_position,f.definition,f.base,"
                                     "f.displacement,f.position,f.next_offset,f.loaded_kind,"
                                     "f.loaded_base,f.loaded_parameter,f.loaded_offset,"
                                     "f.site,f.entry,f.entry_basis,f.evidence_id";

std::string facts(std::string_view rest) {
    return std::format("SELECT {} FROM pointer_fact f {}", columns, rest);
}

// Follow each unresolved operand back to the addresses it can hold. A register,
// a stack word, an object passed by address and a word of the image are places;
// calls and stores connect them. Every recorded alternative is kept, and none
// of this says that all writers were found.
class Paths {
  public:
    explicit Paths(Database& db) : db_(db) {}

    void run() {
        db_.exec(R"sql(
            -- Values are possible targets, so an unpinned provider or forwarder will do.
            CREATE TEMP TABLE import_call AS
            SELECT b.image_id,b.site,b.target_image_id,b.target FROM import_binding b
            WHERE b.body_id IS NOT NULL;
            CREATE INDEX temp.import_call_site ON import_call(image_id,site);
            CREATE INDEX temp.import_call_target ON import_call(target_image_id,target);

            -- The class an object parameter has in every function at the entry.
            CREATE TEMP TABLE object_parameter AS
            SELECT b.image_id,b.entry,f.location_index AS position,
                   CASE WHEN f.role='object' THEN s.class_unique_name
                        ELSE s.first_pointee_unique_name END AS identity
            FROM body_entry b CROSS JOIN instance i ON i.body_id=b.body_id AND i.kind='standalone'
              AND i.start=b.entry
            CROSS JOIN function_type s ON s.instance_id=i.id AND s.image_id=b.image_id
            CROSS JOIN abi_formal f ON f.signature_id=s.evidence_id
            WHERE f.bank='gpr' AND f.width=8 AND (f.role='object' OR
                  (f.role='formal' AND f.formal_position=0 AND NOT s.member))
            GROUP BY b.image_id,b.entry,f.location_index
            HAVING count(CASE WHEN f.role='object' THEN s.class_unique_name
                              ELSE s.first_pointee_unique_name END)=
                   (SELECT count(*) FROM instance o WHERE o.body_id=b.body_id
                    AND o.kind='standalone' AND o.start=b.entry)
               AND count(DISTINCT CASE WHEN f.role='object' THEN s.class_unique_name
                                       ELSE s.first_pointee_unique_name END)=1;
            DELETE FROM temp.object_parameter
            WHERE instr(identity,'<unnamed')<>0 OR instr(identity,'?A0x')<>0;
            CREATE INDEX temp.object_types ON object_parameter(image_id,identity);
            CREATE INDEX temp.object_entries ON object_parameter(image_id,entry,position);
        )sql");
        struct Source {
            Id image{}, kind{};
            std::string site;
            Node node;
        };
        std::vector<Source> sources;
        {
            Statement rows(db_.get(),
                           std::format("SELECT {},f.image_id,f.last,f.stride FROM pointer_fact f "
                                       "JOIN call_site c USING(image_id,site) "
                                       "WHERE f.role='source' AND c.resolution='unresolved' "
                                       "ORDER BY f.evidence_id",
                                       columns));
            while (rows.next()) {
                const auto image = names_.of(rows.text(16));
                const auto kind = rows.text(0);
                auto& source =
                    sources.emplace_back(image, names_.of(kind), std::string(rows.text(12)));
                if (kind == "table") {
                    source.node.place = {Kind::table, image, rva(rows, 4), integer(rows, 18),
                                         rva(rows, 17)};
                } else {
                    Node root;
                    const auto value = parse(rows, image, kind);
                    if (value.place.kind == Kind::none)
                        continue;
                    if (const auto next = follow(value, root))
                        source.node = *next;
                }
                source.node.origin = names_.of(rows.text(15));
            }
        }
        for (const auto& source : sources)
            if (source.node.place.kind != Kind::none)
                solve(source.image, source.site, source.node, names_.at(source.kind));
        statements_.clear();
        db_.exec("DROP TABLE temp.import_call; DROP TABLE temp.object_parameter;");
    }

  private:
    struct Frame {
        Id parent{};
        Site call;
        bool setter{};
        std::size_t depth{};
    };
    struct Synthetic {
        Site site;
        Offset position{};
        std::string kind;
        std::optional<std::string> definition, base;
        std::optional<Offset> parameter, displacement;
        std::optional<std::string> entry;
    };

    Database& db_;
    Names names_;
    std::vector<Frame> frames_;
    std::map<std::tuple<Id, Site, bool>, Id> contexts_;
    std::map<Key, std::vector<Value>> arguments_, stores_, results_, words_;
    std::map<Id, std::optional<Number>> table_spans_;
    std::map<Key, std::vector<Site>> callers_;
    std::map<Key, std::vector<Function>> callees_;
    std::map<Key, std::vector<Passed>> passes_, objects_;
    std::map<Key, std::vector<Body>> bodies_;
    std::map<Key, bool> writers_;
    std::map<Id, Synthetic> synthetic_;
    std::unordered_map<std::string, Statement> statements_;

    std::set<Node> seen_;
    std::deque<const Node*> work_;
    std::set<std::tuple<Id, Id, Id, Id, Id, std::string, std::string>> emitted_;
    bool limited_{};
    Id image_{};
    std::string site_, kind_;
    Id source_{};

    template <class... Args> Statement& query(std::string_view sql, const Args&... values) {
        auto it = statements_.find(std::string(sql));
        if (it == statements_.end())
            it = statements_.try_emplace(std::string(sql), db_.get(), sql).first;
        auto& row = it->second;
        sqlite3_reset(row.get());
        int i = 1;
        (row.bind(i++, values), ...);
        return row;
    }
    const std::string& image(Id id) const { return names_.at(id); }

    static Value parse(const Statement& row, Id image, std::string_view kind,
                       bool argument = false) {
        Value out;
        const auto site = rva(row, 12);
        // A range that merely contains the site has no register parameters.
        const bool entry = row.text(14) == "decoder_entry" && !absent(row, 13);
        const auto parameter = [&](Offset position) {
            if (entry)
                out.place = {Kind::parameter, image, rva(row, 13), position, site};
        };
        const auto place = [&](std::string_view from, int base, int position, int offset,
                               int next) {
            if (from == "return_value") {
                out.place = {Kind::result, image, rva(row, 3), 0, site};
                return;
            }
            if (from == "global") {
                out.place = {Kind::slot, image, rva(row, base), 0, 0};
                return;
            }
            if (from == "frame" || from == "frame_address") {
                out.place = {from == "frame" ? Kind::frame_word : Kind::frame_address, image,
                             rva(row, base), integer(row, offset), site};
                return;
            }
            if (from == "field")
                parameter(integer(row, position));
            else if (from == "pointee")
                out.place = {Kind::slot, image, rva(row, base), 0, 0};
            else if (from == "result_field")
                out.place = {Kind::result, image, rva(row, base), 0, site};
            else
                return;
            out.loads[out.count++] = integer(row, offset);
            if (!absent(row, next))
                out.loads[out.count++] = integer(row, next);
        };
        if (!absent(row, 1))
            out.place = {Kind::address, image, rva(row, 1), 0, 0};
        else if (!absent(row, 2))
            parameter(integer(row, 2));
        else if (kind == "parameter")
            parameter(integer(row, 6));
        else if (kind == "loaded")
            place(row.text(8), 9, 10, 11, 7);
        else if (argument) {
            // The position of an argument is where it is passed.
            place(kind == "frame" ? "frame_address" : kind, 4, 10, 5, 7);
            if (kind == "interior" && !absent(row, 10)) {
                parameter(integer(row, 10));
                out.interior = integer(row, 5);
            }
        } else
            place(kind, 4, 6, 5, 7);
        return out;
    }

    std::vector<Value> collect(Statement& rows, Id image, std::string_view role,
                               std::optional<Number> table_word = {}) {
        std::vector<Value> out;
        while (rows.next()) {
            if (table_word) {
                const auto stride = integer(rows, 16);
                if (stride <= 0 || (*table_word - rva(rows, 4)) % static_cast<Number>(stride))
                    continue;
            }
            auto value =
                parse(rows, image, role == "write" ? "loaded" : rows.text(0), role == "argument");
            if (value.place.kind == Kind::none)
                continue;
            // An address kept in memory can be used after later stores too.
            if (role == "write" && value.place.kind == Kind::frame_address)
                value.place.site = any_site;
            value.evidence = names_.of(rows.text(15));
            out.push_back(value);
        }
        return out;
    }

    // The place a value names, seen from a node that needs that value.
    std::optional<Node> follow(const Value& value, Node node) {
        for (auto i = value.count; i-- > 0;)
            if (!node.loads.prepend(value.loads[i])) {
                limited_ = true;
                return {};
            }
        if (value.interior) {
            // The address of a member is not the address of a function.
            if (!node.loads.count)
                return {};
            node.loads.offsets[0] += *value.interior;
        }
        node.place = value.place;
        if (value.evidence)
            node.origin = value.evidence;
        if (!node.loads.count &&
            (node.place.kind == Kind::parameter || node.place.kind == Kind::result))
            node.place.site = 0;
        return node;
    }

    void add(const Node& node) {
        if (seen_.size() >= max_nodes) {
            limited_ |= !seen_.contains(node);
            return;
        }
        if (const auto [it, fresh] = seen_.insert(node); fresh)
            work_.push_back(&*it);
    }
    void add(const Value& value, const Node& node) {
        if (const auto next = follow(value, node))
            add(*next);
    }
    void stored(const Value& value, Node node) {
        if (!node.write)
            node.write = value.evidence;
        add(value, node);
    }

    Id enter(Id parent, Site call, bool setter) {
        // Past the limit the oldest call is forgotten. Its callers then all
        // count, so no path is lost.
        if (parent && frames_[parent - 1].depth == max_context) {
            std::vector<Id> chain;
            for (auto id = parent; id; id = frames_[id - 1].parent)
                chain.push_back(id);
            Id shorter = 0;
            for (auto it = chain.rbegin() + 1; it != chain.rend(); ++it) {
                const auto frame = frames_[*it - 1];
                shorter = enter(shorter, frame.call, frame.setter);
            }
            parent = shorter;
        }
        const auto [it, fresh] = contexts_.try_emplace({parent, call, setter}, 0);
        if (fresh) {
            frames_.push_back(
                {parent, call, setter, parent ? frames_[parent - 1].depth + 1 : std::size_t{1}});
            it->second = static_cast<Id>(frames_.size());
        }
        return it->second;
    }

    const std::vector<Function>& callees(Site call) {
        return cached(callees_, {call.image, call.at}, [&] {
            std::vector<Function> out;
            auto& local = query("SELECT target FROM call_site WHERE image_id=? AND site=? AND "
                                "import_id IS NULL AND target IS NOT NULL",
                                image(call.image), hex(call.at));
            while (local.next())
                out.push_back({call.image, rva(local, 0)});
            auto& other = query("SELECT target_image_id,target FROM temp.import_call WHERE "
                                "image_id=? AND site=? ORDER BY target_image_id,target",
                                image(call.image), hex(call.at));
            while (other.next())
                out.push_back({names_.of(other.text(0)), rva(other, 1)});
            return out;
        });
    }

    const std::vector<Site>& callers(Function f) {
        return cached(callers_, {f.image, f.entry}, [&] {
            std::vector<Site> out;
            auto& local = query("SELECT site FROM call_site INDEXED BY calls_by_target WHERE "
                                "image_id=? AND target=? AND import_id IS NULL ORDER BY site",
                                image(f.image), hex(f.entry));
            while (local.next())
                out.push_back({f.image, rva(local, 0)});
            auto& other = query("SELECT image_id,site FROM temp.import_call WHERE "
                                "target_image_id=? AND target=? ORDER BY image_id,site",
                                image(f.image), hex(f.entry));
            while (other.next())
                out.push_back({names_.of(other.text(0)), rva(other, 1)});
            return out;
        });
    }

    // Most register values at a call need no pointer row of their own. One is
    // published only if a path uses it.
    const std::vector<Value>& arguments(Site call, Offset position) {
        return cached(arguments_, {call.image, call.at, static_cast<Number>(position)}, [&] {
            const auto& name = image(call.image);
            const auto site = hex(call.at);
            static const auto recorded = facts("INDEXED BY pointer_sites WHERE f.image_id=? AND "
                                               "f.site=? AND f.role='argument' AND f.position=?");
            auto out = collect(query(recorded, name, site, std::optional{position}), call.image,
                               "argument");
            if (!out.empty())
                return out;
            auto& row = query(R"sql(
                SELECT a.kind,a.source_bank,a.source_position,a.value,a.displacement,a.definition,
                       (SELECT CASE WHEN count(*)=1 THEN min(b.entry) END
                        FROM transfer_body p CROSS JOIN body_entry b USING(body_id)
                        WHERE p.image_id=a.image_id AND p.site=a.site AND p.role='caller'
                          AND b.entry<=a.site AND a.site<b.end)
                FROM abi_input a WHERE a.image_id=? AND a.site=? AND a.bank='gpr'
                  AND a.location_index=? AND a.width=8)sql",
                              name, site, std::optional{position});
            if (!row.next())
                return out;
            const auto kind = row.text(0);
            Value value;
            Synthetic fact{{call.image, call.at}, position, {}, {}, {}, {}, {}, {}};
            if (!absent(row, 5))
                fact.definition = std::string(row.text(5));
            if (!absent(row, 6))
                fact.entry = std::string(row.text(6));
            if (kind == "global_load" && !absent(row, 3)) {
                fact.kind = "global";
                fact.base = std::string(row.text(3));
                value.place = {Kind::slot, call.image, rva(row, 3), 0, 0};
            } else if (row.text(1) == "gpr" && !absent(row, 2) && !absent(row, 6) &&
                       (kind == "incoming" || kind == "memory_load" || kind == "derived_address")) {
                fact.parameter = integer(row, 2);
                value.place = {Kind::parameter, call.image, rva(row, 6), *fact.parameter, call.at};
                if (kind == "incoming") {
                    fact.kind = "parameter";
                } else {
                    fact.displacement = integer(row, 4);
                    fact.kind = kind == "memory_load" ? "field" : "interior";
                    if (kind == "memory_load")
                        value.loads[value.count++] = *fact.displacement;
                    else
                        value.interior = fact.displacement;
                }
            } else {
                return out;
            }
            value.evidence = names_.of(std::format("{}:e:forward:{}:{}", name, site, position));
            synthetic_.emplace(value.evidence, std::move(fact));
            out.push_back(value);
            return out;
        });
    }

    // Stores through a register parameter, or through its interior.
    const std::vector<Value>& stores(Function f, Offset position, Offset offset) {
        return cached(
            stores_, {f.image, f.entry, static_cast<Number>(position), static_cast<Number>(offset)},
            [&] {
                static const auto sql =
                    facts("INDEXED BY pointer_fields WHERE f.image_id=? AND f.entry=? "
                          "AND f.position=? AND f.displacement=? AND f.role='write' "
                          "AND f.kind='field' AND f.entry_basis='decoder_entry' "
                          "ORDER BY f.evidence_id");
                return collect(query(sql, image(f.image), hex(f.entry), std::optional{position},
                                     std::optional{offset}),
                               f.image, "write");
            });
    }

    // Calls that receive a parameter of this function, or a part of its object.
    const std::vector<Passed>& passes(Function f, Offset position) {
        return cached(passes_, {f.image, f.entry, static_cast<Number>(position)}, [&] {
            std::vector<Passed> out;
            auto& rows = query(R"sql(
                SELECT DISTINCT a.site,a.location_index,
                       CASE a.kind WHEN 'derived_address' THEN a.displacement ELSE 0 END
                FROM body_entry b CROSS JOIN transfer_body t INDEXED BY body_sites
                  ON t.body_id=b.body_id AND t.role='caller'
                CROSS JOIN abi_input a ON a.image_id=t.image_id AND a.site=t.site
                WHERE b.image_id=? AND b.entry=? AND a.bank='gpr' AND a.source_bank='gpr'
                  AND a.source_position=? AND a.width=8 AND a.kind IN ('incoming','derived_address')
                  AND b.entry<=a.site AND a.site<b.end
                ORDER BY 1,2)sql",
                               image(f.image), hex(f.entry), std::optional{position});
            while (rows.next())
                out.push_back({rva(rows, 0), integer(rows, 1), integer(rows, 2)});
            return out;
        });
    }

    // Whether any function this object reaches stores a pointer at that offset.
    // Most objects passed on never lead to one, so check before following the
    // calls one context at a time.
    bool writes(Function f, Offset position, Offset offset) {
        const auto key = [](Function g, Offset p, Offset d) {
            return Key{g.image, g.entry, static_cast<Number>(p), static_cast<Number>(d)};
        };
        const auto root = key(f, position, offset);
        if (const auto it = writers_.find(root); it != writers_.end())
            return it->second;
        std::set<Key> seen{root};
        std::deque<Key> work{root};
        while (!work.empty()) {
            const auto at = work.front();
            work.pop_front();
            const Function g{static_cast<Id>(at[0]), at[1]};
            const auto p = static_cast<Offset>(at[2]), d = static_cast<Offset>(at[3]);
            const auto known = writers_.find(at);
            if (known != writers_.end() && !known->second)
                continue;
            if (known != writers_.end() || !stores(g, p, d).empty() || seen.size() > max_reach)
                return writers_[root] = true;
            for (const auto& pass : passes(g, p))
                for (const auto& callee : callees({g.image, pass.site}))
                    if (const auto next = key(callee, pass.position, d - pass.distance);
                        seen.insert(next).second)
                        work.push_back(next);
        }
        for (const auto& at : seen)
            writers_[at] = false;
        return false;
    }

    // An earlier call received the object at a known distance from the word.
    void setter(Node node, Site call, Offset position, Offset distance, Id witness) {
        for (const auto& callee : callees(call)) {
            if (!writes(callee, position, distance))
                continue;
            auto next = node;
            next.place = {Kind::fields, callee.image, callee.entry, position, 0};
            next.loads.offsets[0] = distance;
            next.context = enter(node.context, call, true);
            if (!next.setter)
                next.setter = witness;
            add(next);
        }
    }

    void fields(const Node& node) {
        const Function f{node.place.image, node.place.at};
        const auto offset = node.loads.offsets[0];
        auto rest = node;
        rest.loads.pop();
        for (const auto& value : stores(f, node.place.offset, offset))
            stored(value, rest);
        for (const auto& pass : passes(f, node.place.offset))
            setter(node, {f.image, pass.site}, pass.position, offset - pass.distance, 0);
    }

    void parameter(const Node& node) {
        const Function f{node.place.image, node.place.at};
        const auto position = node.place.offset;
        if (node.loads.count) {
            const auto offset = node.loads.offsets[0];
            auto rest = node;
            rest.loads.pop();
            for (const auto& value : stores(f, position, offset))
                if (precedes(value, node.place.site))
                    stored(value, rest);
            for (const auto& pass : passes(f, position))
                if (pass.site < node.place.site && writes_at({f.image, pass.site}, pass, offset))
                    for (const auto& passed : arguments({f.image, pass.site}, pass.position))
                        setter(node, {f.image, pass.site}, pass.position, offset - pass.distance,
                               passed.evidence);
        }
        const auto from = [&](Site call, bool result, Id context) {
            for (const auto& value : arguments(call, position)) {
                auto next = node;
                next.context = context;
                // An object names the caller of this operand. Behind a store it
                // would only name a caller of the writer.
                if (node.loads.count && !node.write)
                    next.object = value.evidence;
                else if (!result && (!node.loads.count || !node.argument))
                    next.argument = value.evidence;
                add(value, next);
            }
        };
        if (node.context) {
            const auto frame = frames_[node.context - 1];
            from(frame.call, !frame.setter, frame.parent);
            return;
        }
        for (const auto& call : callers(f))
            from(call, false, 0);
    }

    bool writes_at(Site call, const Passed& pass, Offset offset) {
        return std::ranges::any_of(callees(call), [&](const Function& f) {
            return writes(f, pass.position, offset - pass.distance);
        });
    }

    // Whether the store of this value comes before the use.
    bool precedes(const Value& value, Number site) {
        auto& row =
            query("SELECT site FROM pointer_fact WHERE evidence_id=?", names_.at(value.evidence));
        return row.next() && rva(row, 0) < site;
    }

    void result(const Node& node) {
        const Site call{node.place.image, node.place.at};
        for (const auto& f : callees(call)) {
            const auto& values = cached(results_, {f.image, f.entry}, [&] {
                static const auto sql =
                    std::format("SELECT {} FROM pointer_return f WHERE f.image_id=? AND f.entry=? "
                                "AND f.pointer_result IS NOT 0 ORDER BY f.evidence_id",
                                columns);
                auto out = collect(query(sql, image(f.image), hex(f.entry)), f.image, "return");
                // A tail call returns to our caller in place of this function.
                auto& tails = query(R"sql(
                    SELECT DISTINCT c.site FROM body_entry b CROSS JOIN transfer_body t
                      INDEXED BY body_sites ON t.body_id=b.body_id AND t.role='caller'
                    CROSS JOIN transfer c ON c.image_id=t.image_id AND c.site=t.site
                    WHERE b.image_id=? AND b.entry=?
                      AND c.kind IN ('tail_candidate','indirect_tail_candidate')
                      AND b.entry<=c.site AND c.site<b.end ORDER BY 1)sql",
                                    image(f.image), hex(f.entry));
                while (tails.next()) {
                    Value value;
                    value.place = {Kind::result, f.image, rva(tails, 0), 0, any_site};
                    out.push_back(value);
                }
                return out;
            });
            for (const auto& value : values) {
                auto next = node;
                next.context = enter(node.context, call, false);
                add(value, next);
            }
        }
        if (!node.loads.count)
            return;
        // The object is known only by the call that produced it.
        const auto offset = node.loads.offsets[0];
        auto rest = node;
        rest.loads.pop();
        for (const auto& value : object_stores("result_field", call, offset))
            stored(value, rest);
        static const std::string_view uses =
            "SELECT site,position,evidence_id FROM pointer_fact INDEXED BY pointer_results "
            "WHERE image_id=? AND definition=? AND role='argument' AND kind='return_value' "
            "ORDER BY site,position";
        struct Use {
            Passed pass;
            Id evidence{};
        };
        std::vector<Use> found;
        auto& rows = query(uses, image(call.image), hex(call.at));
        while (rows.next())
            if (rva(rows, 0) < node.place.site)
                found.push_back({{rva(rows, 0), integer(rows, 1), 0}, names_.of(rows.text(2))});
        for (const auto& use : found)
            setter(node, {call.image, use.pass.site}, use.pass.position, offset, use.evidence);
    }

    // Stores through a pointer kept in an image word, or returned by a call.
    const std::vector<Value>& object_stores(std::string_view kind, Site base, Offset offset) {
        const bool returned = kind == "result_field";
        return cached(words_,
                      {base.image, base.at, static_cast<Number>(offset), returned ? 2u : 1u}, [&] {
                          static const auto sql =
                              facts("INDEXED BY pointer_locations WHERE f.role='write' AND "
                                    "f.image_id=? AND f.kind=? AND f.base=? AND f.displacement=? "
                                    "ORDER BY f.evidence_id");
                          return collect(query(sql, image(base.image), kind, hex(base.at),
                                               std::optional{offset}),
                                         base.image, "write");
                      });
    }

    // Table writes are fixed before the search. A table covering a word cannot
    // start farther back than the widest span in that image.
    std::optional<Number> table_span(Id id) {
        auto [it, fresh] = table_spans_.try_emplace(id);
        if (fresh) {
            auto& rows = query("SELECT base,last FROM pointer_fact INDEXED BY pointer_locations "
                               "WHERE image_id=? AND role='write' AND kind='table'",
                               image(id));
            while (rows.next()) {
                const auto base = rva(rows, 0), last = rva(rows, 1);
                if (last >= base)
                    it->second = std::max(it->second.value_or(0), last - base);
            }
        }
        return it->second;
    }

    void slot(const Node& node, bool initial) {
        const Site at{node.place.image, node.place.at};
        const auto& name = image(at.image);
        const auto word = hex(at.at);
        // A word of the image is shared, so no caller is known any more.
        auto base = node;
        base.context = 0;
        if (initial) {
            if (!node.loads.count && import(node, word))
                return;
            const auto& values = cached(words_, {at.image, at.at}, [&] {
                std::vector<Value> out;
                const auto read = [&](Statement& rows) {
                    while (rows.next())
                        out.push_back({{Kind::address, at.image, rva(rows, 0), 0, 0},
                                       {},
                                       0,
                                       {},
                                       names_.of(rows.text(1))});
                };
                read(query("SELECT target,evidence_id FROM address_use WHERE image_id=? AND site=? "
                           "AND kind IN ('relocation','data_slot') ORDER BY kind DESC LIMIT 1",
                           name, word));
                if (out.empty())
                    read(query("SELECT target,evidence_id FROM relocation WHERE image_id=? AND "
                               "site=? AND target IS NOT NULL ORDER BY evidence_id LIMIT 1",
                               name, word));
                return out;
            });
            for (const auto& value : values)
                add(value, base);
        }
        for (const auto& value : cached(words_, {at.image, at.at, 0, 3}, [&] {
                 static const auto single =
                     facts("INDEXED BY pointer_locations WHERE f.role='write' AND f.image_id=? "
                           "AND f.kind='global' AND f.base=? ORDER BY f.evidence_id");
                 auto out = collect(query(single, name, word), at.image, "write");
                 const auto span = table_span(at.image);
                 if (!span)
                     return out;
                 static const auto indexed = std::format(
                     "SELECT {},f.stride FROM pointer_fact f INDEXED BY pointer_locations "
                     "WHERE f.role='write' AND f.image_id=?1 AND f.kind='table' "
                     "AND f.base BETWEEN ?3 AND ?2 AND f.last>=?2 ORDER BY f.evidence_id",
                     columns);
                 auto& rows = query(indexed, name, word, hex(at.at - std::min(at.at, *span)));
                 auto cells = collect(rows, at.image, "write", at.at);
                 out.insert(out.end(), cells.begin(), cells.end());
                 return out;
             }))
            stored(value, base);
        // An object in the image can be filled in through its address.
        const auto& objects = cached(objects_, {at.image, at.at}, [&] {
            std::vector<Passed> out;
            auto& rows = query(
                "SELECT site,position,value FROM pointer_fact INDEXED BY "
                "pointer_value WHERE image_id=? AND value BETWEEN ? AND ? AND "
                "value IS NOT NULL AND kind='address' AND role='argument' ORDER BY site,position",
                name, hex(at.at < object_window ? 0 : at.at - object_window + 1), word);
            while (rows.next())
                out.push_back(
                    {rva(rows, 0), integer(rows, 1), static_cast<Offset>(at.at - rva(rows, 2))});
            std::erase_if(out, [&](const Passed& p) {
                return std::ranges::none_of(callees({at.image, p.site}), [&](const Function& f) {
                    return writes(f, p.position, p.distance);
                });
            });
            return out;
        });
        auto whole = base;
        if (whole.loads.prepend(0))
            for (const auto& object : objects)
                for (const auto& passed : arguments({at.image, object.site}, object.position))
                    setter(whole, {at.image, object.site}, object.position, object.distance,
                           passed.evidence);
        else if (!objects.empty())
            limited_ = true;
        if (!node.loads.count)
            return;
        // The word can point to an object of its own.
        const auto offset = node.loads.offsets[0];
        auto rest = base;
        rest.loads.pop();
        for (const auto& value : object_stores("pointee", at, offset))
            stored(value, rest);
        for (const auto& object : cached(objects_, {at.image, at.at, 0, 1}, [&] {
                 std::vector<Passed> out;
                 auto& rows = query("SELECT site,location_index FROM abi_input INDEXED BY "
                                    "global_inputs WHERE image_id=? AND value=? AND "
                                    "kind='global_load' AND bank='gpr' AND width=8 "
                                    "ORDER BY site,location_index",
                                    name, word);
                 while (rows.next())
                     out.push_back({rva(rows, 0), integer(rows, 1), 0});
                 return out;
             }))
            if (writes_at({at.image, object.site}, object, offset))
                for (const auto& passed : arguments({at.image, object.site}, object.position))
                    setter(base, {at.image, object.site}, object.position, offset, passed.evidence);
    }

    void table(const Node& node) {
        const auto& place = node.place;
        const auto& name = image(place.image);
        static const auto same =
            facts("INDEXED BY pointer_locations WHERE f.role='write' AND f.image_id=? AND "
                  "f.kind='table' AND f.base=? AND f.last=? AND f.stride=? ORDER BY f.evidence_id");
        for (const auto& value :
             collect(query(same, name, hex(place.at), hex(place.site), std::optional{place.offset}),
                     place.image, "write"))
            stored(value, node);
        static const auto cell =
            facts("INDEXED BY pointer_locations WHERE f.role='write' AND f.image_id=? AND "
                  "f.kind='global' AND f.base BETWEEN ? AND ? ORDER BY f.evidence_id");
        const auto cells =
            collect(query(cell, name, hex(place.at), hex(place.site)), place.image, "write");
        for (const auto& value : cells) {
            auto& row = query("SELECT base FROM pointer_fact WHERE evidence_id=?",
                              names_.at(value.evidence));
            if (row.next() && place.offset > 0 &&
                (rva(row, 0) - place.at) % static_cast<Number>(place.offset) == 0)
                stored(value, node);
        }
    }

    void frame_word(const Node& node) {
        const auto& place = node.place;
        const auto& name = image(place.image);
        const auto base = hex(place.at);
        static const auto all =
            facts("INDEXED BY pointer_homes WHERE f.image_id=? AND f.kind='frame' AND f.base=? "
                  "AND f.displacement=? AND f.role='write' AND f.site<? ORDER BY f.evidence_id");
        const auto end = hex(place.site);
        const auto at = std::optional{place.offset};
        // What the word holds where its object is passed replaces all before it.
        std::vector<std::string> current;
        auto& contents = query("SELECT DISTINCT definition FROM pointer_fact INDEXED BY "
                               "pointer_homes WHERE image_id=? AND kind='frame' AND base=? AND "
                               "displacement=? AND site=? AND role='content'",
                               name, base, at, end);
        while (contents.next())
            current.emplace_back(contents.text(0));
        for (const auto& value : collect(query(all, name, base, at, end), place.image, "write")) {
            if (!current.empty()) {
                auto& row = query("SELECT site FROM pointer_fact WHERE evidence_id=?",
                                  names_.at(value.evidence));
                if (!row.next() || std::ranges::find(current, row.text(0)) == current.end())
                    continue;
            }
            stored(value, node);
        }
        if (!current.empty())
            return;
        struct Use {
            Passed pass;
            Id evidence{};
        };
        std::vector<Use> uses;
        auto& rows =
            query("SELECT site,position,displacement,evidence_id FROM pointer_fact "
                  "INDEXED BY pointer_homes WHERE image_id=? AND kind='frame' AND base=? "
                  "AND displacement BETWEEN ? AND ? AND role='argument' AND site<? "
                  "ORDER BY site,position",
                  name, base, std::optional{place.offset - static_cast<Offset>(object_window) + 1},
                  at, end);
        while (rows.next())
            // A local object does not reach the words above the return address.
            if (integer(rows, 2) >= 0 || place.offset < 0)
                uses.push_back({{rva(rows, 0), integer(rows, 1), place.offset - integer(rows, 2)},
                                names_.of(rows.text(3))});
        auto whole = node;
        if (!whole.loads.prepend(0)) {
            limited_ |= !uses.empty();
            return;
        }
        for (const auto& use : uses)
            setter(whole, {place.image, use.pass.site}, use.pass.position, use.pass.distance,
                   use.evidence);
    }

    void expand(const Node& node) {
        const auto& place = node.place;
        switch (place.kind) {
        case Kind::address:
            if (!node.loads.count) {
                emit(node);
                return;
            }
            word(node, {Kind::slot, place.image, 0, 0, 0}, place.at);
            return;
        case Kind::frame_address:
            if (node.loads.count)
                word(node, {Kind::frame_word, place.image, place.at, 0, place.site}, {});
            return;
        case Kind::parameter:
            parameter(node);
            return;
        case Kind::result:
            result(node);
            return;
        case Kind::slot:
            // Words the operand reads directly are listed before the search.
            slot(node, node.loads.count || node.origin != source_);
            return;
        case Kind::table:
            table(node);
            return;
        case Kind::frame_word:
            frame_word(node);
            return;
        case Kind::fields:
            fields(node);
            return;
        case Kind::none:
            return;
        }
    }

    void word(Node node, Place place, std::optional<Number> start) {
        const auto offset = node.loads.offsets[0];
        if (start) {
            if (offset < 0 && *start < static_cast<Number>(-offset))
                return;
            place.at = *start + static_cast<Number>(offset);
        } else {
            place.offset = node.place.offset + offset;
        }
        node.place = place;
        node.loads.pop();
        add(node);
    }

    void publish(Id witness) {
        const auto it = synthetic_.find(witness);
        if (it == synthetic_.end())
            return;
        const auto& fact = it->second;
        const auto& name = image(fact.site.image);
        const auto site = hex(fact.site.at);
        const auto& id = names_.at(witness);
        db_.run("INSERT INTO evidence SELECT ?,e.image_id,e.digest,e.format,"
                "'pointer:argument:'||t.site,'abi_input' FROM transfer t JOIN evidence e "
                "ON e.id=t.evidence_id WHERE t.image_id=? AND t.site=?",
                id, name, site);
        const bool forwarded = fact.kind == "parameter";
        db_.run("INSERT INTO pointer_fact(image_id,site,role,kind,entry,definition,position,base,"
                "source_position,displacement,entry_basis,evidence_id,loaded_parameter) "
                "VALUES(?,?,'argument',?,?,?,?,?,?,?,?,?,?)",
                name, site, fact.kind, fact.entry, fact.definition, std::optional{fact.position},
                fact.base, forwarded ? fact.parameter : std::nullopt, fact.displacement,
                std::string_view(fact.entry ? "decoder_entry" : "unknown_owner"), id,
                forwarded ? std::nullopt : fact.parameter);
        synthetic_.erase(it);
    }

    void witnesses(const Node& node) {
        for (const auto id : {node.origin, node.argument, node.object, node.setter})
            publish(id);
    }

    std::string_view kind(const Node& node) const {
        return node.place.image == image_ || kind_ == "field_writer" ? std::string_view(kind_)
                                                                     : "callback";
    }

    bool fresh(const Node& node, std::string_view what, std::string_view target) {
        return emitted_
            .emplace(node.origin, node.write, node.argument, node.object, node.setter, what, target)
            .second;
    }

    void external(const Node& node, const std::string& import_id) {
        if (!fresh(node, import_id, {}))
            return;
        witnesses(node);
        db_.run("INSERT INTO external_candidate "
                "SELECT ?1,?2,?3,?4,?5,?6,?7,?8 WHERE NOT EXISTS(SELECT 1 FROM external_candidate "
                "WHERE image_id=?1 AND site=?2 AND import_id=?3 AND source_id=?5 AND "
                "evidence_id=?6 AND write_id IS ?7 AND argument_id IS ?8)",
                image(image_), site_, import_id, kind(node), names_.at(source_),
                names_.at(node.origin), names_.maybe(node.write), names_.maybe(node.argument));
    }

    // The contents of an import slot are the imported function.
    bool import(const Node& node, const std::string& word) {
        std::vector<std::string> found;
        auto& rows = query("SELECT evidence_id FROM import_slot WHERE image_id=? AND slot=? "
                           "ORDER BY evidence_id",
                           image(node.place.image), word);
        while (rows.next())
            found.emplace_back(rows.text(0));
        if (found.size() == 1)
            external(node, found.front());
        return !found.empty();
    }

    void emit(const Node& node) {
        const auto& name = image(node.place.image);
        const auto raw = hex(node.place.at);
        const auto& bodies = cached(bodies_, {node.place.image, node.place.at}, [&] {
            std::vector<Body> out;
            auto& stub =
                query("SELECT import_id FROM import_stub WHERE image_id=? AND start=?", name, raw);
            while (stub.next())
                out.push_back({{}, std::string(stub.text(0))});
            if (!out.empty())
                return out;
            auto& rows = query(R"sql(
                SELECT b.entry,b.body_id FROM (SELECT ?1 AS image_id,?2 AS start) v
                LEFT JOIN thunk h ON h.image_id=v.image_id AND h.start=v.start
                CROSS JOIN body_entry b ON b.image_id=v.image_id AND b.entry=
                    CASE WHEN h.start IS NULL THEN v.start ELSE h.target END
                ORDER BY 2)sql",
                               name, raw);
            while (rows.next())
                out.push_back({std::string(rows.text(0)), std::string(rows.text(1))});
            return out;
        });
        for (const auto& body : bodies) {
            if (body.target.empty()) {
                external(node, body.id);
                continue;
            }
            if (!fresh(node, body.id, raw))
                continue;
            witnesses(node);
            db_.run("INSERT INTO pointer_target VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", image(image_),
                    site_, names_.at(source_), names_.at(node.origin), names_.maybe(node.write),
                    names_.maybe(node.argument), names_.maybe(node.object),
                    names_.maybe(node.setter), raw, body.target, body.id, kind(node));
        }
    }

    void search() {
        while (!work_.empty()) {
            const auto* node = work_.front();
            work_.pop_front();
            expand(*node);
        }
    }

    // Nothing identifies the object. List what the image stores in the same
    // member of the same class, under a kind that says so.
    void typed(const Node& root) {
        if (root.place.kind != Kind::parameter || !root.loads.count)
            return;
        static const auto sql =
            facts("INDEXED BY pointer_fields JOIN temp.object_parameter w ON "
                  "w.image_id=f.image_id AND w.entry=f.entry AND w.position=f.position "
                  "WHERE f.image_id=?1 AND f.role='write' AND f.kind='field' AND "
                  "f.entry_basis='decoder_entry' AND f.displacement=?4 AND w.identity="
                  "(SELECT identity FROM temp.object_parameter WHERE image_id=?1 AND entry=?2 "
                  "AND position=?3) ORDER BY f.evidence_id");
        auto rest = root;
        rest.context = 0;
        rest.loads.pop();
        kind_ = "field_writer";
        for (const auto& value :
             collect(query(sql, image(root.place.image), hex(root.place.at),
                           std::optional{root.place.offset}, std::optional{root.loads.offsets[0]}),
                     root.place.image, "write"))
            stored(value, rest);
        search();
    }

    void solve(Id image_id, const std::string& site, const Node& root, std::string_view kind) {
        const auto trim = [](auto&... caches) {
            ((caches.size() > max_cached ? caches.clear() : void()), ...);
        };
        trim(arguments_, stores_, results_, words_, callers_, callees_, passes_, objects_, bodies_,
             writers_);
        seen_.clear();
        work_.clear();
        emitted_.clear();
        frames_.clear();
        contexts_.clear();
        limited_ = false;
        image_ = image_id;
        site_ = site;
        source_ = root.origin;
        kind_ = kind;
        add(root);
        search();
        if (emitted_.empty() && !limited_)
            typed(root);
        if (limited_)
            db_.run(
                "INSERT INTO gap SELECT ?1||':paths',?2,?3,'pointer_paths','pointer_path_limit',"
                "'All recorded value paths into the call',?3,NULL,?1",
                names_.at(source_), image(image_), site_);
    }
};
} // namespace

void follow_pointers(Database& db) { Paths(db).run(); }
} // namespace peelf::index
