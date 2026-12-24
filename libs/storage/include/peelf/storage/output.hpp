#pragma once

#include <memory>
#include <peelf/storage/source.hpp>
#include <span>
#include <stop_token>

namespace peelf::storage {

enum class Publish : std::uint8_t { create_new, replace_existing };
enum class Durability : std::uint8_t { visible, durable };
enum class Parents : std::uint8_t { must_exist, create };

class OutputPolicy {
  public:
    constexpr OutputPolicy(Publish publish, Durability durability, Parents parents) noexcept
        : publish_(publish), durability_(durability), parents_(parents) {}
    [[nodiscard]] constexpr Publish publish() const noexcept { return publish_; }
    [[nodiscard]] constexpr Durability durability() const noexcept { return durability_; }
    [[nodiscard]] constexpr Parents parents() const noexcept { return parents_; }

  private:
    Publish publish_;
    Durability durability_;
    Parents parents_;
};

struct CommitReceipt {
    bool replaced; // false: the file is new
    std::uint64_t bytes;
    Durability achieved;         // can be less than what was asked for
    std::error_code folder_sync; // why `durable` was not reached
    std::vector<std::string> residue;
};

class IOutputTransaction {
  public:
    virtual ~IOutputTransaction() = default;
    virtual StorageResult<void> write(std::span<const std::uint8_t>, std::stop_token) = 0;
    virtual StorageResult<void> prepare() = 0;
    virtual StorageResult<CommitReceipt> publish() = 0;
    virtual StorageResult<void> discard() = 0;
};

class PreparedOutput { // complete, flushed and closed, not yet visible
  public:
    PreparedOutput(const PreparedOutput&) = delete;
    PreparedOutput& operator=(const PreparedOutput&) = delete;
    PreparedOutput(PreparedOutput&&) noexcept;
    PreparedOutput& operator=(PreparedOutput&&) noexcept;
    ~PreparedOutput(); // discards if not committed
    [[nodiscard]] StorageResult<CommitReceipt> commit(std::stop_token stop) &&;
    [[nodiscard]] StorageResult<void> discard() &&;

  private:
    friend class StagedOutput;
    explicit PreparedOutput(std::unique_ptr<IOutputTransaction> state) noexcept
        : state_(std::move(state)) {}
    std::unique_ptr<IOutputTransaction> state_;
};

class StagedOutput {
  public:
    explicit StagedOutput(std::unique_ptr<IOutputTransaction> state) noexcept
        : state_(std::move(state)) {}
    StagedOutput(const StagedOutput&) = delete;
    StagedOutput& operator=(const StagedOutput&) = delete;
    StagedOutput(StagedOutput&&) noexcept;
    StagedOutput& operator=(StagedOutput&&) noexcept;
    ~StagedOutput(); // discards
    [[nodiscard]] StorageResult<void> write(std::span<const std::uint8_t> bytes,
                                            std::stop_token stop);
    [[nodiscard]] StorageResult<PreparedOutput> prepare(std::stop_token stop) &&;
    [[nodiscard]] StorageResult<void> discard() &&;

  private:
    std::unique_ptr<IOutputTransaction> state_;
};

class IOutputStore {
  public:
    virtual ~IOutputStore() = default;
    [[nodiscard]] virtual StorageResult<StagedOutput> stage(const NativeSource& destination,
                                                            OutputPolicy policy) const = 0;
};

// Stage, write, prepare, commit. This is what a report or project save calls.
[[nodiscard]] StorageResult<CommitReceipt>
save_file(const IOutputStore& store, const NativeSource& destination, OutputPolicy policy,
          std::span<const std::uint8_t> bytes, std::stop_token stop);

class NativeOutputStore final : public IOutputStore {
  public:
    [[nodiscard]] StorageResult<StagedOutput> stage(const NativeSource&,
                                                    OutputPolicy) const override;
};

inline constexpr OutputPolicy report_output{Publish::replace_existing, Durability::visible,
                                            Parents::create};
inline constexpr OutputPolicy project_output{Publish::replace_existing, Durability::durable,
                                             Parents::create};

[[nodiscard]] Result<void> save_file(const std::filesystem::path&, std::span<const std::uint8_t>,
                                     OutputPolicy, std::stop_token = {},
                                     const IOutputStore& = NativeOutputStore{});
[[nodiscard]] Result<void> save_file(const std::filesystem::path&, std::string_view, OutputPolicy,
                                     std::stop_token = {},
                                     const IOutputStore& = NativeOutputStore{});

} // namespace peelf::storage
