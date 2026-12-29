// SPDX-License-Identifier: BSD-2-Clause
#include "export.hpp"

#include <peelf/foundation/endian_reader.hpp>
#include <peelf/storage/bytes.hpp>

#include <algorithm>
#include <charconv>
#include <format>
#include <map>

namespace peelf::index {
namespace {
using Bytes = std::span<const std::uint8_t>;
struct InvalidObject {};

Bytes part(Bytes data, std::size_t start, std::size_t size) {
    if (start > data.size() || size > data.size() - start)
        throw InvalidObject{};
    return data.subspan(start, size);
}

std::uint16_t word(Bytes data, std::size_t at) {
    return *EndianReader(part(data, at, 2), Endianness::Little).read_u16(0);
}

std::uint32_t dword(Bytes data, std::size_t at) {
    return *EndianReader(part(data, at, 4), Endianness::Little).read_u32(0);
}

std::string_view text(Bytes data) {
    return {reinterpret_cast<const char*>(data.data()), data.size()};
}

std::string_view terminated(Bytes data, std::size_t offset) {
    if (offset >= data.size())
        throw InvalidObject{};
    const auto tail = text(data.subspan(offset));
    const auto end = tail.find('\0');
    if (end == tail.npos)
        throw InvalidObject{};
    return tail.substr(0, end);
}

struct ObjectLine {
    std::string_view name, linkage, path;
    std::string digest;
    std::uint32_t symbol, length, delta, line;
    std::uint16_t column;
    std::size_t procedure, record;
    bool local;
};

// Only paired AMD64 SECREL/SECTION relocations identify a specific pre-link
// function. Neither the order of the PDB contributions nor a shared RVA does.
struct DebugSection {
    Bytes bytes, relocations;
    std::size_t offset;

    std::optional<std::uint32_t> symbol(std::size_t at) const {
        if (dword(bytes, at) || word(bytes, at + 4))
            return {};
        std::optional<std::uint32_t> relative, section;
        for (std::size_t i = 0; i < relocations.size(); i += 10) {
            const auto pos = dword(relocations, i);
            if (pos != at && pos != at + 4)
                continue;
            auto& target = pos == at ? relative : section;
            if (target || word(relocations, i + 8) != (pos == at ? 11 : 10))
                return {};
            target = dword(relocations, i + 4);
        }
        return relative == section ? relative : std::nullopt;
    }
};

std::vector<ObjectLine> contributions(Bytes file) {
    const auto section_count = word(file, 2);
    const std::size_t pointer = dword(file, 8);
    const std::size_t count = dword(file, 12);
    if (word(file, 16) || !pointer || count > file.size() / 18)
        throw InvalidObject{};
    const auto symbols = part(file, pointer, count * 18);
    const auto strings_at = pointer + symbols.size();
    const auto strings = part(file, strings_at, dword(file, strings_at));
    const auto sections = part(file, 20, 40u * section_count);
    Bytes checksums, filenames;
    std::vector<DebugSection> debug;
    for (std::size_t i = 0; i < sections.size(); i += 40) {
        if (text(sections.subspan(i, 8)) != ".debug$S")
            continue;
        const auto offset = dword(sections, i + 20);
        const auto bytes = part(file, offset, dword(sections, i + 16));
        const auto entries = word(sections, i + 32);
        if (dword(bytes, 0) != 4 || entries == 0xffff)
            continue;
        debug.push_back({bytes, part(file, dword(sections, i + 24), 10u * entries), offset});
        for (std::size_t pos = 4; pos < bytes.size();) {
            const auto block = part(bytes, pos + 8, dword(bytes, pos + 4));
            if (dword(bytes, pos) == 0xf4) {
                if (!checksums.empty())
                    throw InvalidObject{};
                checksums = block;
            } else if (dword(bytes, pos) == 0xf3) {
                if (!filenames.empty())
                    throw InvalidObject{};
                filenames = block;
            }
            pos += 8 + ((block.size() + 3) & ~std::size_t{3});
        }
    }
    std::map<std::size_t, std::string> digests;
    for (std::size_t pos = 0; pos < checksums.size();) {
        const auto header = part(checksums, pos, 6);
        const auto value = part(checksums, pos + 6, header[4]);
        if (header[5] == 3 && value.size() == 32) {
            Sha256Digest bytes;
            std::ranges::copy(value, bytes.begin());
            digests.emplace(pos, "sha256:" + sha256_to_hex(bytes));
        }
        pos += (value.size() + 9) & ~std::size_t{3};
    }
    std::vector<ObjectLine> result;
    for (const auto& section : debug) {
        const auto bytes = section.bytes;
        if (dword(bytes, 4) != 0xf1)
            continue;
        const auto records = part(bytes, 12, dword(bytes, 8));
        if (records.size() < 40)
            continue;
        const auto kind = word(records, 2);
        const bool local = kind == 0x1146 || kind == 0x110f; // S_LPROC32_ID or S_LPROC32
        if (!local && kind != 0x1147 && kind != 0x1110)
            continue;
        const auto proc = part(records, 0, 2u + word(records, 0));
        const auto name = terminated(proc, 39);
        const auto size = dword(proc, 16);
        const auto index = section.symbol(12 + 32);
        if (!index || *index >= count || name.empty() || !size)
            continue;
        const auto sym = symbols.subspan(18ULL * *index, 18);
        const auto number = word(sym, 12);
        if (sym[16] != (local ? 3 : 2) || word(sym, 14) != 0x20 || !number ||
            number > section_count || dword(sym, 8))
            continue;
        const auto code = sections.subspan(40u * (number - 1u), 40);
        if (!(dword(code, 36) & 0x20) || !dword(code, 20) || size > dword(code, 16))
            continue;
        part(file, dword(code, 20), size);
        const auto short_name = text(sym.first(8));
        const auto linkage = dword(sym, 0) ? short_name.substr(0, short_name.find('\0'))
                                           : terminated(strings, dword(sym, 4));
        if (linkage.empty())
            continue;
        const auto pos = 12 + ((records.size() + 3) & ~std::size_t{3});
        if (pos >= bytes.size() || dword(bytes, pos) != 0xf2 || section.symbol(pos + 8) != index)
            continue;
        const auto lines = part(bytes, pos + 8, dword(bytes, pos + 4));
        if (dword(lines, 8) != size || word(lines, 6) > 1)
            continue;
        for (std::size_t block = 12; block < lines.size();) {
            const auto rows = part(lines, block, dword(lines, block + 8));
            const auto n = dword(rows, 4);
            if (rows.size() < 12 || n > (rows.size() - 12) / (word(lines, 6) ? 12 : 8))
                throw InvalidObject{};
            if (const auto digest = digests.find(dword(rows, 0)); digest != digests.end()) {
                const auto path = filenames.empty()
                                      ? std::string_view{}
                                      : terminated(filenames, dword(checksums, digest->first));
                for (std::size_t j = 12; j < 12 + 8ULL * n; j += 8) {
                    const auto delta = dword(rows, j);
                    const auto line = dword(rows, j + 4) & 0x00ffffffu;
                    const auto column =
                        word(lines, 6) ? word(rows, 12 + 8ULL * n + (j - 12) / 2) : std::uint16_t{};
                    if (delta < size && !path.empty() && line && line != 0xfeefee &&
                        line != 0xf00f00)
                        result.push_back({name, linkage, path, digest->second, *index, size, delta,
                                          line, column, section.offset + 12,
                                          section.offset + pos + 8 + block + j, local});
                }
            }
            block += rows.size();
        }
    }
    return result;
}

std::string_view basename(std::string_view name) {
    return name.substr(name.find_last_of("\\/") + 1);
}

struct Anchor {
    std::string unit, source, instance, line, linkage;
    std::uint32_t symbol, line_number;
    std::size_t offset;
};

void record_prelink(Database& db, const Input& input, std::string_view key, const ObjectLine& row,
                    const Anchor& anchor) {
    Statement present(db.get(), R"sql(
        SELECT 1 FROM name n JOIN definition d ON d.id=n.definition_id JOIN unit u ON u.id=d.unit_id
        WHERE n.spelling IN (?1,?2) AND u.image_id=?3
          AND NOT (d.compiler_id=?2 AND d.source_id IS ?4 AND d.line=?5
                   AND (d.col IS NULL OR ?6=0 OR d.col=?6) AND n.spelling=?1
                   AND EXISTS(SELECT 1 FROM evidence e WHERE e.id=d.evidence_id AND e.format='manifest')
                   AND NOT EXISTS(SELECT 1 FROM build_decision b WHERE b.definition_id=d.id))
          AND NOT EXISTS(SELECT 1 FROM object_procedure p WHERE p.definition_id=d.id) LIMIT 1
    )sql");
    present.bind(1, row.name);
    present.bind(2, row.linkage);
    present.bind(3, input.id);
    present.bind(4, anchor.source);
    present.bind(5, row.line);
    present.bind(6, row.column);
    if (present.next())
        return;
    const auto id = std::format("{}:procedure:{}", key, row.symbol);
    db.run("INSERT INTO evidence SELECT ?,image_id,digest,format,?,'coff_procedure' "
           "FROM evidence WHERE id=?",
           id,
           std::format("{}:symbol:{}:proc:{}:line:{}:size:{}:anchor:{}:{}", key, row.symbol,
                       hex(row.procedure), hex(row.record), row.length, anchor.symbol,
                       hex(anchor.offset)),
           key);
    db.run("INSERT INTO definition VALUES(?,?,?,?,nullif(?,0),?,?)", id, anchor.unit, anchor.source,
           row.line, row.column, row.linkage, id);
    db.run("INSERT INTO name VALUES(?,'original',?),(?,'linkage',?)", id, row.name, id,
           row.linkage);
    db.run("INSERT INTO object_procedure VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,NULL)", id, key,
           row.symbol, hex(row.procedure), hex(row.record), row.length, anchor.symbol,
           hex(anchor.offset), anchor.line, anchor.instance, anchor.linkage, anchor.line_number,
           row.digest, row.path, row.line, row.name);
}

std::size_t match_lines(Database& db, const Input& input, const PinnedInput& object,
                        std::string_view key, const std::vector<ObjectLine>& lines) {
    Statement matches(db.get(), R"sql(
        SELECT i.id,i.start,i.end,l.id,l.start,u.object,a.attribution,u.id,s.id,
               CASE WHEN ?6 THEN (
                 SELECT min(m.line) FROM map_function m JOIN link_map x USING(image_id)
                 WHERE m.image_id=u.image_id AND x.status='matched' AND m.is_static
                   AND m.spelling=?5 AND m.object=?7
                 HAVING count(*)=1 AND min(m.entry)=i.start
               ) END AS map_line
        FROM name n JOIN definition d ON d.id=n.definition_id JOIN unit u ON u.id=d.unit_id
        JOIN instance i ON i.definition_id=d.id JOIN line_instance a ON a.instance_id=i.id
        JOIN line_span l ON l.id=a.line_id JOIN source s ON s.id=l.source_id AND s.unit_id=u.id
        WHERE n.kind='original' AND n.spelling=?1 AND i.kind='standalone' AND u.image_id=?2
          AND s.digest=?3 AND s.path=?8 AND s.compilation<>'excluded'
          AND l.line=?4 AND coalesce(l.col,0)=?9 AND a.attribution IN ('exact','ambiguous')
          AND NOT EXISTS(SELECT 1 FROM gap g WHERE g.image_id=u.image_id AND g.scope=u.id
                         AND g.family='lines' AND g.code='object_unit_conflict')
          AND (?6 OR EXISTS(SELECT 1 FROM entry_alias p WHERE p.image_id=u.image_id AND p.entry=i.start
                            AND p.body_id=i.body_id AND p.spelling=?5))
    )sql");
    const auto filename = utf8(object.path.filename());
    using Source = std::pair<std::string_view, std::string_view>;
    std::map<Source, Anchor> anchors;
    std::map<std::uint32_t, const ObjectLine*> entries;
    std::size_t count{};
    for (const auto& row : lines) {
        if (!row.local && !row.delta) {
            auto [it, unique] = entries.emplace(row.symbol, &row);
            if (!unique)
                it->second = nullptr;
        }
        matches.bind(1, row.name);
        matches.bind(2, input.id);
        matches.bind(3, row.digest);
        matches.bind(4, row.line);
        matches.bind(5, row.linkage);
        matches.bind(6, row.local);
        matches.bind(7, filename);
        matches.bind(8, row.path);
        matches.bind(9, row.column);
        Anchor match{};
        std::optional<std::int64_t> map_line;
        bool exact{};
        while (matches.next()) {
            if (basename(matches.text(5)) != filename || (row.local && matches.text(9).empty()))
                continue;
            const auto start = matches.text(1);
            std::uint64_t address{};
            const auto parsed =
                std::from_chars(start.data(), start.data() + start.size(), address, 16);
            if (parsed.ec != std::errc{} || parsed.ptr != start.data() + start.size() ||
                !checked_add_u64(address, row.length) ||
                hex(address + row.length) != matches.text(2) ||
                hex(address + row.delta) != matches.text(4))
                continue;
            if (!match.instance.empty()) {
                match.instance.clear();
                break;
            }
            match = {std::string(matches.text(7)),
                     std::string(matches.text(8)),
                     std::string(matches.text(0)),
                     std::string(matches.text(3)),
                     std::string(row.linkage),
                     row.symbol,
                     row.line,
                     row.procedure};
            exact = matches.text(6) == "exact";
            if (row.local)
                map_line = sqlite3_column_int64(matches.get(), 9);
        }
        if (sqlite3_reset(matches.get()) != SQLITE_OK)
            throw std::runtime_error(sqlite3_errmsg(db.get()));
        if (match.instance.empty() || (exact && row.delta))
            continue;
        if (exact && !row.local) {
            auto [it, inserted] = anchors.emplace(Source{row.path, row.digest}, match);
            if (!inserted && it->second.source != match.source)
                it->second.source.clear();
        }
        db.run("INSERT INTO object_line VALUES(?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING", match.line,
               match.instance, key, row.linkage, row.symbol, hex(row.procedure), hex(row.record),
               map_line);
        ++count;
    }
    for (const auto& [symbol, row] : entries) {
        if (!row)
            continue;
        // Members may survive under another ABI name (e.g. deleting destructors).
        // Only ordinary global functions have an unambiguous identity here.
        if (row->name.find_first_not_of(
                "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") !=
                std::string_view::npos ||
            (row->linkage != row->name &&
             !row->linkage.starts_with(std::format("?{}@@Y", row->name))))
            continue;
        const auto anchor = anchors.find({row->path, row->digest});
        if (anchor != anchors.end() && !anchor->second.source.empty() &&
            anchor->second.symbol != symbol)
            record_prelink(db, input, key, *row, anchor->second);
    }
    return count;
}
} // namespace

void associate_object_lines(Database& db, const Plan& plan) {
    bool any = false;
    for (const auto& input : plan.images) {
        if (input.objects.empty())
            continue;
        Statement pair(db.get(), R"sql(
            SELECT 1 FROM image i JOIN companion c ON c.image_id=i.id WHERE i.id=?
              AND i.status='matched' AND c.status='matched' AND c.method='rsds_guid_age'
              AND i.machine='x86-64' AND i.format='PE'
        )sql");
        pair.bind(1, input.id);
        const bool bound = pair.next();
        std::size_t ordinal{};
        for (const auto& object : input.objects) {
            const auto key = std::format("{}:object:{}", input.id, ++ordinal);
            const auto name = utf8(object.path.filename());
            db.run("INSERT INTO evidence VALUES(?,?,?,'coff',?,'object_sha256')", key, input.id,
                   object.digest, std::format("objects[{}]", ordinal - 1));
            std::string_view status = object.digest.empty()              ? "object_missing"
                                      : object.digest != object.expected ? "object_mismatch"
                                      : !bound                           ? "object_unbound"
                                                                         : "verified";
            if (status == "verified") {
                const auto file = storage::map_file(object.path);
                if (!file || sha256_hex(file->bytes()) != object.digest)
                    throw std::runtime_error("object changed after the work plan was frozen");
                try {
                    if (word(file->bytes(), 0) != 0x8664)
                        status = "unsupported_object_format";
                    else {
                        const auto rows = contributions(file->bytes());
                        if (rows.empty())
                            status = "object_lines_unavailable";
                        else if (match_lines(db, input, object, key, rows))
                            any = true;
                    }
                } catch (const InvalidObject&) {
                    status = "malformed_object";
                }
            }
            db.run("INSERT INTO object_input VALUES(?,?,?,?,?,?)", input.id, name, object.digest,
                   object.expected, status, key);
            if (status != "verified")
                db.run("INSERT INTO gap VALUES(?,?,?,'lines',?,?,NULL,NULL,?)", key, input.id, key,
                       status, "Pinned AMD64 COFF object with correlated CodeView contributions",
                       key);
        }
    }
    if (!any)
        return;
    db.exec(R"sql(
        DELETE FROM object_line WHERE map_line IS NOT NULL AND object_id IN (
            SELECT o.evidence_id FROM (SELECT DISTINCT object_id FROM object_line WHERE map_line IS NOT NULL) a
            CROSS JOIN object_input o ON o.evidence_id=a.object_id WHERE
                (SELECT count(*) FROM object_input x WHERE x.image_id=o.image_id
                 AND x.name=o.name COLLATE NOCASE)<>1 OR
                (SELECT count(*) FROM unit u WHERE u.image_id=o.image_id
                 AND (u.object=o.name COLLATE NOCASE OR substr(replace(u.object,char(92),'/'),
                      -length(o.name)-1)='/'||o.name COLLATE NOCASE))<>1);
        DELETE FROM object_line WHERE line_id IN (
            SELECT line_id FROM object_line GROUP BY line_id HAVING count(*)>1);
        INSERT INTO object_entry
            SELECT o.* FROM object_line o JOIN line_instance a USING(line_id,instance_id)
            WHERE a.attribution='exact';
        DELETE FROM object_line WHERE line_id IN (SELECT line_id FROM object_entry);
        DELETE FROM line_instance AS a WHERE a.attribution='ambiguous' AND EXISTS (
            SELECT 1 FROM object_line o WHERE o.line_id=a.line_id AND o.instance_id<>a.instance_id);
        UPDATE line_instance SET attribution='exact'
            WHERE (line_id,instance_id) IN (SELECT line_id,instance_id FROM object_line);
        WITH identified AS (
            SELECT i.definition_id,l.source_id,l.line,l.col,o.linkage
            FROM object_attribution o JOIN instance i ON i.id=o.instance_id
            JOIN line_span l ON l.id=o.line_id WHERE i.start=l.start
            GROUP BY i.definition_id HAVING count(*)=1
        )
        UPDATE definition AS d SET source_id=p.source_id,line=p.line,col=p.col
            FROM identified p WHERE d.id=p.definition_id AND d.source_id IS NULL AND NOT d.line;
        INSERT INTO name
            SELECT i.definition_id,'linkage',min(o.linkage) FROM object_attribution o
            JOIN instance i ON i.id=o.instance_id GROUP BY i.definition_id
            HAVING count(DISTINCT o.linkage)=1 ON CONFLICT DO NOTHING;
    )sql");
}
} // namespace peelf::index
