// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include "index.hpp"

#include <functional>
#include <memory>
#include <unordered_map>

namespace peelf::index {
std::string utf8(const fs::path&);
std::string quote(std::string_view);
std::string file_digest(const fs::path&);
JsonValue read_json(const fs::path&);
const JsonValue::Object& object(const JsonValue&);
std::string field(const JsonValue::Object&, std::string_view, bool required = false);
void publish(const fs::path&, std::string_view);

class Statement {
  public:
    Statement(sqlite3*, std::string_view sql);
    void bind(int index, std::string_view value);
    void bind(int index, std::uint64_t value);
    void bind(int index, const std::optional<std::int64_t>& value);
    void bind(int index, std::nullptr_t);
    template <class T> void bind(int index, const std::optional<T>& value) {
        if (value)
            bind(index, *value);
        else
            bind(index, nullptr);
    }
    bool next();
    void finish();
    void restart(std::string_view key);
    std::string_view text(int column) const;
    sqlite3_stmt* get() const { return stmt_.get(); }

  private:
    std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)> stmt_{nullptr, sqlite3_finalize};
};

class Database {
  public:
    enum class Open { read, create, postmortem, diagnostic };
    explicit Database(const fs::path&, Open = Open::read);
    void exec(std::string_view);
    std::string scalar(std::string_view);
    template <class... Args> void run(std::string_view sql, const Args&... values) {
        // Only literal SQL from the producer is cached. Values are always bound.
        auto& stmt = prepared_.try_emplace(sql, get(), sql).first->second;
        int i = 1;
        (stmt.bind(i++, values), ...);
        if (i - 1 != sqlite3_bind_parameter_count(stmt.get()) || stmt.next())
            throw std::logic_error("invalid index writer statement");
        sqlite3_reset(stmt.get());
    }
    sqlite3* get() const { return db_.get(); }
    void commit();
    void read_committed(ValidationIo, std::string_view stage, const std::function<void()>&,
                        bool timings = false);
    void integrity_check();
    void foreign_key_check();
    void validate();
    std::string digest();

  private:
    std::unique_ptr<sqlite3, decltype(&sqlite3_close_v2)> db_{nullptr, sqlite3_close_v2};
    std::unordered_map<std::string_view, Statement> prepared_;
};

struct Published {
    enum class Use { consume, validate };
    explicit Published(const fs::path& output, Use = Use::consume,
                       ValidationIo = ValidationIo::normal);
    Database db;
    std::string digest, sha256;
    bool functions{};
};
} // namespace peelf::index
