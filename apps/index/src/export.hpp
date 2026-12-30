// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include "loader.hpp"

#include <peelf/foundation/error.hpp>
#include <peelf/storage/bytes.hpp>

#include <exception>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <string_view>

namespace peelf {
class IBinaryImage;
}

namespace peelf::index {
struct ExportRequests;

std::string hex(std::uint64_t);
std::optional<std::string> address(std::optional<std::uint64_t>);

// Map a planned input. Throws if it cannot be read or no longer has the digest
// that the plan recorded.
storage::ByteLease mapped(const fs::path&, std::string_view expected);
Result<std::unique_ptr<IBinaryImage>> parse_mapping(const storage::ByteLease&);

struct PinnedInput {
    fs::path path;
    std::string expected, digest;
};

struct Input {
    std::string id, expected, expected_debug, identity, digest, debug_digest;
    fs::path path, debug;
    JsonValue::Object records;
    std::map<std::string, std::string> artifacts;
    std::vector<PinnedInput> objects;
    std::optional<PinnedInput> link_map;
    bool metadata{};

    // Whether the file agrees with the pins that the manifest gives.
    bool matches(std::string_view actual) const {
        return (expected.empty() || expected == digest) && (identity.empty() || identity == actual);
    }
};

struct Plan {
    std::vector<Input> images;
    std::string id, variant, revision, manifest_digest, fingerprint;
    std::map<std::string, std::string> remaps;
    std::vector<fs::path> paths;
    std::vector<LoaderContext> loaders;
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
    unsigned producers() const { return opts_.threads - static_cast<unsigned>(lanes_.size()); }
    bool functions() const { return opts_.functions; }
    bool enabled(unsigned shard) const { return !opts_.single || *opts_.single == shard; }

  private:
    struct Lane {
        std::vector<std::function<void()>> pending;
        std::shared_future<void> active;
        void flush();
    };
    const Options& opts_;
    const Plan& plan_;
    std::vector<std::unique_ptr<Database>> databases_;
    std::vector<Lane> lanes_;
    // A failed write must stop the export even if a reader reports it as a loss.
    std::exception_ptr failure_;
};

class OrderedStream;

struct ImageWriter {
    Writers& writers;
    OrderedStream& stream;
    unsigned threads;

    unsigned count() const { return writers.count(); }
    bool functions() const { return writers.functions(); }
    void add(unsigned shard, std::function<void(Database&)> write);
};

// One entry per image of the plan, empty for an image that is extracted in full.
// The result depends only on the supplied files and their settings, not on their
// order, so each shard process selects the same probes.
std::vector<std::shared_ptr<const ExportRequests>> export_requests(const Plan&);
void extract(const Options&, const Plan&, Writers&);
void associate(Database&, bool functions);
void associate_object_lines(Database&, const Plan&);
void record_link_map(Database&, const Input&, const IBinaryImage*);
void record_lookups(Database&, const Plan&);
void follow_pointers(Database&);
void place_receivers(Database&);
void limit_receivers(Database&);
void resolve_calls(Database&, const Plan&);
void associate_calls(Database&);
} // namespace peelf::index
