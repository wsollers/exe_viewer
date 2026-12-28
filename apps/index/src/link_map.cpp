// SPDX-License-Identifier: BSD-2-Clause
#include "export.hpp"

#include <peelf/images/common/binary_image.hpp>
#include <peelf/storage/bytes.hpp>

#include <charconv>

namespace peelf::index {
namespace {
using Text = std::string_view;

struct InvalidMap {
    Text reason;
};

Text trim(Text s) {
    constexpr Text spaces = " \r\t";
    const auto start = s.find_first_not_of(spaces);
    return start == Text::npos ? Text{} : s.substr(start, s.find_last_not_of(spaces) - start + 1);
}

Text token(Text& line) {
    const auto result = line.substr(0, line.find_first_of(" \t"));
    line = trim(line.substr(result.size()));
    return result;
}

std::uint64_t number(Text s) {
    std::uint64_t result{};
    if (s.empty())
        throw InvalidMap{"malformed_link_map"};
    const auto end = s.data() + s.size();
    const auto parsed = std::from_chars(s.data(), end, result, 16);
    if (parsed.ec != std::errc{} || parsed.ptr != end)
        throw InvalidMap{"malformed_link_map"};
    return result;
}

struct Position {
    std::uint64_t section, offset, rva;
};

Position position(const IBinaryImage& image, Text value) {
    if (value.size() != 13 || value[4] != ':')
        throw InvalidMap{"malformed_link_map"};
    const auto section = number(value.substr(0, 4));
    const auto offset = number(value.substr(5));
    if (!section || section > image.sections().size())
        throw InvalidMap{"map_section_mismatch"};
    const auto& s = image.sections()[section - 1];
    if (!s.executable || offset >= s.virtual_size || offset >= s.file_size ||
        s.virtual_address < image.image_base() || s.virtual_address > UINT64_MAX - offset)
        throw InvalidMap{"map_section_mismatch"};
    return {section, offset, s.virtual_address + offset - image.image_base()};
}

void read_functions(Database& db, const Input& input, const IBinaryImage& image, Text data) {
    const auto* pe = image.pe_header();
    if (!pe || pe->machine != 0x8664)
        throw InvalidMap{"unsupported_link_map"};
    const auto stem = utf8(input.path.stem());
    std::uint64_t line_number{};
    const auto line = [&] {
        while (!data.empty()) {
            ++line_number;
            const auto end = data.find('\n');
            const auto result = trim(data.substr(0, end));
            data.remove_prefix(end == Text::npos ? data.size() : end + 1);
            if (!result.empty())
                return result;
        }
        return Text{};
    };
    if (line() != stem)
        throw InvalidMap{"map_image_mismatch"};
    auto header = line();
    if (!header.starts_with("Timestamp is "))
        throw InvalidMap{"unsupported_link_map"};
    header.remove_prefix(Text("Timestamp is ").size());
    if (number(token(header)) != pe->time_date_stamp)
        throw InvalidMap{"map_timestamp_mismatch"};
    header = line();
    if (!header.starts_with("Preferred load address is ") ||
        number(header.substr(Text("Preferred load address is ").size())) != image.image_base())
        throw InvalidMap{"map_base_mismatch"};
    do {
        header = line();
        if (header.empty())
            throw InvalidMap{"map_publics_missing"};
    } while (!header.starts_with("Address ") || !header.contains("Publics by Value") ||
             !header.contains("Rva+Base") || !header.contains("Lib:Object"));

    bool statics{};
    for (auto row = line(); !row.empty(); row = line()) {
        if (row.starts_with("entry point at ")) {
            row = trim(row.substr(Text("entry point at ").size()));
            if (statics || (pe->entry_point_rva ? position(image, row).rva != pe->entry_point_rva
                                                : row != "0000:00000000"))
                throw InvalidMap{"map_entry_mismatch"};
            if (line() != "Static symbols")
                throw InvalidMap{"map_statics_missing"};
            statics = true;
            continue;
        }
        const auto address = token(row);
        const auto name = token(row);
        const auto va = token(row);
        if (address.size() != 13 || address[4] != ':' || name.empty() || va.size() != 16)
            throw InvalidMap{"malformed_link_map"};
        if (!row.starts_with("f ") && !row.starts_with("f\t"))
            continue;
        token(row);
        if (row.starts_with("i ") || row.starts_with("i\t"))
            token(row);
        const auto pc = position(image, address);
        if (number(va) != image.image_base() + pc.rva || row.empty())
            throw InvalidMap{"map_section_mismatch"};
        db.run("INSERT INTO map_function VALUES(?,?,?,?,?,?,?,?)", input.id, line_number,
               hex(pc.rva), name, row, statics, pc.section, hex(pc.offset));
    }
    if (!statics)
        throw InvalidMap{"map_entry_missing"};

    // MSVC maps have no end-of-file count. Check both directions against
    // the pinned public symbols; never certify the static inventory by EOF.
    Statement conflict(db.get(), R"sql(
        WITH listed AS (
          SELECT spelling,entry FROM map_function WHERE image_id=?1 AND NOT is_static
        ), recorded AS (
          SELECT n.spelling,i.start FROM instance i JOIN name n USING(definition_id)
          JOIN definition d ON d.id=i.definition_id JOIN unit u ON u.id=d.unit_id
          WHERE u.image_id=?1 AND i.kind='public' AND n.kind='linkage'
        )
        SELECT 1 WHERE NOT EXISTS(SELECT 1 FROM listed)
          OR EXISTS(SELECT * FROM listed EXCEPT SELECT * FROM recorded)
          OR EXISTS(SELECT * FROM recorded EXCEPT SELECT * FROM listed)
    )sql");
    conflict.bind(1, input.id);
    if (conflict.next())
        throw InvalidMap{"map_publics_mismatch"};
}
} // namespace

void record_link_map(Database& db, const Input& input, const IBinaryImage* image) {
    const auto& map = *input.link_map;
    const auto id = input.id + ":link_map";
    db.run("INSERT INTO evidence VALUES(?,?,?,'msvc_map','link_map','map_sha256')", id, input.id,
           map.digest);
    Text status = "matched";
    Statement bound(db.get(), R"sql(
        SELECT 1 FROM image i JOIN companion c ON c.image_id=i.id WHERE i.id=? AND i.status='matched'
          AND c.status='matched' AND c.kind='pdb' AND c.sha256=c.expected_sha256
    )sql");
    bound.bind(1, input.id);
    if (map.digest.empty())
        status = "map_missing";
    else if (map.digest != map.expected)
        status = "map_hash_mismatch";
    else if (!image || !bound.next())
        status = "map_unbound";
    else {
        const auto file = storage::map_file(map.path);
        if (!file || sha256_hex(file->bytes()) != map.digest)
            throw std::runtime_error("linker map changed after the work plan was frozen");
        db.exec("SAVEPOINT map_rows");
        try {
            read_functions(db, input, *image,
                           {reinterpret_cast<const char*>(file->data()), file->size()});
        } catch (const InvalidMap& error) {
            db.exec("ROLLBACK TO map_rows");
            status = error.reason;
        }
        db.exec("RELEASE map_rows");
    }
    db.run("INSERT INTO link_map VALUES(?,?,?,?,?,?)", input.id, utf8(map.path.filename()),
           map.digest, map.expected, status, id);
    if (status != "matched")
        db.run("INSERT INTO gap VALUES(?,?,?,'link_map',?,?,NULL,NULL,?)", id, input.id, id, status,
               "Pinned MSVC x64 map agreeing with PE headers and PDB publics", id);
}
} // namespace peelf::index
