// SPDX-License-Identifier: BSD-2-Clause
#include "database.hpp"

#include <peelf/storage/bytes.hpp>
#include <peelf/storage/output.hpp>

#include <array>
#include <fstream>
#include <limits>

namespace peelf::index {
namespace {
void check(int result, sqlite3* db) {
    if (result != SQLITE_OK)
        throw std::runtime_error(db ? sqlite3_errmsg(db) : sqlite3_errstr(result));
}
} // namespace

std::string utf8(const fs::path& path) {
    const auto value = path.u8string();
    return {reinterpret_cast<const char*>(value.data()), value.size()};
}

std::string quote(std::string_view text) {
    std::string value;
    append_json_escaped(value, text);
    return value;
}

std::string file_digest(const fs::path& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file)
        throw std::runtime_error("cannot open input for hashing");
    Sha256Hasher hash;
    std::array<char, 65536> buffer;
    while (file.read(buffer.data(), buffer.size()) || file.gcount())
        hash.update(std::string_view(buffer.data(), static_cast<std::size_t>(file.gcount())));
    if (file.bad() || !file.eof())
        throw std::runtime_error("input read error while hashing");
    return hash.finalize_hex();
}

JsonValue read_json(const fs::path& path) {
    const auto bytes = storage::load_file(path, storage::text_limit);
    if (!bytes)
        throw std::runtime_error(bytes.error().message);
    auto parsed = parse_json(bytes->text());
    if (!parsed)
        throw std::runtime_error(parsed.error().message);
    return std::move(*parsed);
}

const JsonValue::Object& object(const JsonValue& value) {
    if (!value.as_object())
        throw std::runtime_error("expected JSON object");
    return *value.as_object();
}

std::string field(const JsonValue::Object& value, std::string_view key, bool required) {
    const auto* entry = find_field(value, key);
    if (!entry && !required)
        return {};
    if (!entry || !entry->as_string() || (required && entry->as_string()->empty()) ||
        entry->as_string()->contains('\0'))
        throw std::runtime_error("invalid string field: " + std::string(key));
    return *entry->as_string();
}

void publish(const fs::path& path, std::string_view bytes) {
    using namespace storage;
    auto result =
        save_file(path, bytes, {Publish::create_new, Durability::durable, Parents::must_exist});
    if (!result)
        throw std::runtime_error(result.error().message);
}

Statement::Statement(sqlite3* db, std::string_view sql) {
    sqlite3_stmt* stmt{};
    if (sql.size() > INT_MAX)
        throw std::length_error("SQL statement is too large");
    check(sqlite3_prepare_v2(db, sql.data(), static_cast<int>(sql.size()), &stmt, nullptr), db);
    stmt_.reset(stmt);
}

void Statement::bind(int index, std::string_view value) {
    check(sqlite3_bind_text64(get(), index, value.empty() ? "" : value.data(), value.size(),
                              SQLITE_TRANSIENT, SQLITE_UTF8),
          sqlite3_db_handle(get()));
}

void Statement::bind(int index, std::uint64_t value) {
    if (value > INT64_MAX)
        throw std::overflow_error("record count exceeds SQLite integer range");
    check(sqlite3_bind_int64(get(), index, static_cast<sqlite3_int64>(value)),
          sqlite3_db_handle(get()));
}

void Statement::bind(int index, const std::optional<std::int64_t>& value) {
    if (value)
        check(sqlite3_bind_int64(get(), index, *value), sqlite3_db_handle(get()));
    else
        bind(index, nullptr);
}

void Statement::bind(int index, std::nullptr_t) {
    check(sqlite3_bind_null(get(), index), sqlite3_db_handle(get()));
}

bool Statement::next() {
    const int rc = sqlite3_step(get());
    if (rc == SQLITE_ROW)
        return true;
    if (rc != SQLITE_DONE)
        check(rc, sqlite3_db_handle(get()));
    return false;
}

void Statement::restart(std::string_view key) {
    check(sqlite3_reset(get()), sqlite3_db_handle(get()));
    bind(1, key);
}

std::string_view Statement::text(int column) const {
    auto* value = sqlite3_column_text(get(), column);
    if (!value)
        return {};
    return {reinterpret_cast<const char*>(value),
            static_cast<std::size_t>(sqlite3_column_bytes(get(), column))};
}

Database::Database(const fs::path& path, bool create) {
    sqlite3* db{};
    const auto flags = create ? SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE : SQLITE_OPEN_READONLY;
    const auto rc = sqlite3_open_v2(utf8(path).c_str(), &db, flags | SQLITE_OPEN_NOFOLLOW, nullptr);
    db_.reset(db);
    check(rc, db);
    exec("PRAGMA trusted_schema=OFF; PRAGMA temp_store=FILE; PRAGMA cache_size=-16384;");
    if (create)
        exec("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA foreign_keys=OFF;");
    else
        exec("PRAGMA query_only=ON;");
}

void Database::exec(std::string_view sql) {
    check(sqlite3_exec(get(), std::string(sql).c_str(), nullptr, nullptr, nullptr), get());
}

std::string Database::scalar(std::string_view sql) {
    Statement stmt(get(), sql);
    if (!stmt.next())
        throw std::runtime_error("expected SQLite result");
    return std::string(stmt.text(0));
}

void Database::finish() {
    prepared_.clear();
    exec("COMMIT");
    if (scalar("PRAGMA integrity_check") != "ok")
        throw std::runtime_error("SQLite integrity check failed");
}

std::string Database::digest() {
    Sha256Hasher hash;
    Statement tables(get(), "SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name");
    while (tables.next()) {
        const std::string name(tables.text(0));
        hash.update(name);
        const auto keys = scalar("SELECT group_concat(name,',') FROM (SELECT name FROM "
                                 "pragma_table_info('" +
                                 name + "') WHERE pk>0 ORDER BY pk)");
        Statement rows(get(), "SELECT * FROM \"" + name + "\" ORDER BY " + keys);
        while (rows.next()) {
            hash.update(";");
            for (int i = 0; i < sqlite3_column_count(rows.get()); ++i) {
                if (sqlite3_column_type(rows.get(), i) == SQLITE_NULL) {
                    hash.update("-");
                } else {
                    const auto value = rows.text(i);
                    hash.update(std::to_string(value.size()));
                    hash.update(":");
                    hash.update(value);
                }
            }
        }
    }
    return hash.finalize_hex();
}

Published::Published(const fs::path& output) : db(output / "index.sqlite") {
    const auto manifest = read_json(output / "manifest.json");
    const auto& obj = object(manifest);
    const auto* finished = find_field(obj, "finished");
    const auto* declared = find_field(obj, "schema_version");
    const auto revision = declared ? declared->as_u64().value_or(0) : 0;
    if (!finished || std::get_if<bool>(&finished->data) == nullptr ||
        !std::get<bool>(finished->data) || revision < 1 || revision > schema_version ||
        db.scalar("PRAGMA user_version") != std::to_string(revision) ||
        field(obj, "sha256", true) != file_digest(output / "index.sqlite"))
        throw std::runtime_error("unpublished or inconsistent build index");
    const auto mode = field(obj, "mode");
    const auto* graph = find_field(obj, "function_graph_version");
    functions = db.scalar("SELECT options FROM build").starts_with("mode=functions;");
    if (functions ? revision < 2 || mode != "functions" || !graph || graph->as_u64() != 1
                  : mode != (revision == 1 ? "" : "audit") || graph)
        throw std::runtime_error("inconsistent or unsupported index mode");
    digest = field(obj, "logical_digest", true);
}
} // namespace peelf::index
