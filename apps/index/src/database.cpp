// SPDX-License-Identifier: BSD-2-Clause
#include "database.hpp"

#include <peelf/storage/bytes.hpp>
#include <peelf/storage/output.hpp>

#include <array>
#include <fstream>
#include <iostream>
#include <limits>

namespace peelf::index {
namespace {
void check(int result, sqlite3* db) {
    if (result != SQLITE_OK)
        throw std::runtime_error(db ? sqlite3_errmsg(db) : sqlite3_errstr(result));
}

// Refuse recovery or a separate WAL snapshot before SQLite opens a published file.
void require_offline(const fs::path& path) {
    if (!fs::is_regular_file(fs::symlink_status(path)))
        throw std::runtime_error("validation requires a regular index.sqlite file");
    for (const auto* suffix : {"-journal", "-wal", "-shm"}) {
        auto sidecar = path;
        sidecar += suffix;
        if (fs::exists(fs::symlink_status(sidecar)))
            throw std::runtime_error("validation requires an offline index without sidecars");
    }
    std::array<char, 20> header{};
    std::ifstream input(path, std::ios::binary);
    if (!input.read(header.data(), static_cast<std::streamsize>(header.size())) ||
        std::string_view(header.data(), 16) != std::string_view("SQLite format 3\0", 16) ||
        header[18] != 1 || header[19] != 1)
        throw std::runtime_error("expected an offline rollback-journal SQLite index");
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

void Statement::finish() {
    auto* db = sqlite3_db_handle(get());
    check(sqlite3_finalize(stmt_.release()), db);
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

Database::Database(const fs::path& path, Open mode) {
    sqlite3* db{};
    if (mode == Open::postmortem || mode == Open::diagnostic)
        require_offline(path);
    const bool reading = mode == Open::read || mode == Open::diagnostic;
    int flags = reading ? SQLITE_OPEN_READONLY : SQLITE_OPEN_READWRITE;
    if (mode == Open::create)
        flags |= SQLITE_OPEN_CREATE;
    const auto rc = sqlite3_open_v2(utf8(path).c_str(), &db, flags | SQLITE_OPEN_NOFOLLOW, nullptr);
    db_.reset(db);
    check(rc, db);
    if (mode == Open::postmortem) {
        // SQLite 3.50.4 discards CHECK expressions when parsing a read-only schema.
        // A silent read-only fallback would make this weaker than writer validation.
        exec("PRAGMA query_only=ON;");
        if (sqlite3_db_readonly(db, "main") != 0 || scalar("PRAGMA query_only") != "1" ||
            scalar("PRAGMA ignore_check_constraints") != "0")
            throw std::runtime_error(
                "full validation requires write access with query_only enabled");
    }
    exec("PRAGMA trusted_schema=OFF; PRAGMA temp_store=FILE; PRAGMA cache_size=-16384;");
    if (mode == Open::create)
        exec("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA foreign_keys=OFF;");
    else if (reading)
        exec("PRAGMA query_only=ON;");
}

void Database::exec(std::string_view sql) {
    check(sqlite3_exec(get(), std::string(sql).c_str(), nullptr, nullptr, nullptr), get());
}

std::string Database::scalar(std::string_view sql) {
    Statement stmt(get(), sql);
    if (!stmt.next())
        throw std::runtime_error("expected SQLite result");
    std::string value(stmt.text(0));
    stmt.finish();
    return value;
}

void Database::commit() {
    prepared_.clear();
    exec("COMMIT");
}

#ifndef _WIN64
void Database::read_committed(ValidationIo mode, std::string_view,
                              const std::function<void()>& work, bool) {
    if (mode != ValidationIo::normal)
        throw std::runtime_error("--validation-io requires 64-bit Windows");
    work();
}
#endif

void Database::integrity_check() {
    Statement result(get(), "PRAGMA integrity_check");
    if (!result.next() || result.text(0) != "ok" || result.next())
        throw std::runtime_error("SQLite integrity check failed");
    result.finish();
}

void Database::validate() {
    integrity_check();
    foreign_key_check();
}

void Database::foreign_key_check() {
    Statement violations(get(), "PRAGMA foreign_key_check");
    if (violations.next())
        throw std::runtime_error(
            "SQLite foreign key check failed: unresolved references after merge");
    violations.finish();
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
        rows.finish();
    }
    tables.finish();
    return hash.finalize_hex();
}

Published::Published(const fs::path& output, Use use, ValidationIo io)
    : db(output / "index.sqlite",
         use == Use::validate ? Database::Open::postmortem : Database::Open::read) {
    const auto path = output / "index.sqlite";
    const auto manifest = read_json(output / "manifest.json");
    const auto& obj = object(manifest);
    const auto* finished = find_field(obj, "finished");
    const auto* declared = find_field(obj, "schema_version");
    const auto revision = declared ? declared->as_u64().value_or(0) : 0;
    sha256 = field(obj, "sha256", true);
    if (!finished || std::get_if<bool>(&finished->data) == nullptr ||
        !std::get<bool>(finished->data) || revision < 1 || revision > schema_version ||
        db.scalar("PRAGMA user_version") != std::to_string(revision) || sha256 != file_digest(path))
        throw std::runtime_error("unpublished or inconsistent build index");
    const auto validation = field(obj, "validation");
    if (find_field(obj, "validation") && validation != "passed" && validation != "deferred")
        throw std::runtime_error("unsupported index validation state");
    if (use == Use::validate)
        db.exec("BEGIN");
    const auto mode = field(obj, "mode");
    const auto* graph = find_field(obj, "function_graph_version");
    functions = db.scalar("SELECT options FROM build").starts_with("mode=functions;");
    if (functions ? revision < 2 || mode != "functions" || !graph || graph->as_u64() != 1
                  : mode != (revision == 1 ? "" : "audit") || graph)
        throw std::runtime_error("inconsistent or unsupported index mode");
    digest = field(obj, "logical_digest", true);
    if (use == Use::validate) {
        db.read_committed(io, "validate", [&] {
            db.validate();
            db.exec("ROLLBACK");
        });
        // On POSIX a path can be replaced despite the open SQLite handle.
        // Check the path only after releasing SQLite's process-wide read locks.
        require_offline(path);
        if (file_digest(path) != sha256)
            throw std::runtime_error("index changed during validation");
        int moved{};
        const auto rc = sqlite3_file_control(db.get(), "main", SQLITE_FCNTL_HAS_MOVED, &moved);
        if (rc != SQLITE_NOTFOUND)
            check(rc, db.get());
        if (moved)
            throw std::runtime_error("index changed during validation");
    } else if (validation == "deferred") {
        std::cerr << "peelf-index: provisional index " << sha256
                  << ": integrity and foreign key checks deferred at publication; "
                     "run peelf-index validate --output DIR\n";
    }
}
} // namespace peelf::index
