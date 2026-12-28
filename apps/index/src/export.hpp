// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include "database.hpp"

#include <functional>
#include <future>
#include <map>

namespace peelf::index {
std::string hex(std::uint64_t);
std::optional<std::string> address(std::optional<std::uint64_t>);

struct Input {
    std::string id, expected, expected_debug, identity, digest, debug_digest;
    fs::path path, debug;
    JsonValue::Object records;
    std::map<std::string, std::string> artifacts;
};

struct Plan {
    std::vector<Input> images;
    std::string id, variant, revision, manifest_digest, fingerprint;
    std::map<std::string, std::string> remaps;
    std::vector<fs::path> paths;
};

unsigned owner(std::string_view key, unsigned shards);

// A producer supplies batches in source order. Each SQLite connection belongs
// to one lane; only its worker ever executes queued statements.
class Writers {
  public:
    Writers(const Options&, const Plan&);
    void add(unsigned shard, std::function<void(Database&)> write);
    void finish();
    unsigned count() const { return opts_.shards; }
    bool functions() const { return opts_.functions; }
    bool enabled(unsigned shard) const { return !opts_.single || *opts_.single == shard; }

  private:
    struct Lane {
        std::vector<std::function<void()>> pending;
        std::future<void> active;
        void flush();
    };
    const Options& opts_;
    const Plan& plan_;
    std::vector<std::unique_ptr<Database>> databases_;
    std::vector<Lane> lanes_;
};

void extract(const Options&, const Plan&, Writers&);
void associate(Database&, bool functions);
void resolve_calls(Database&);
void associate_calls(Database&);
} // namespace peelf::index
