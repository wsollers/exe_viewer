#pragma once

#include <peelf/storage/bytes.hpp>

namespace peelf::storage {

class ICleanupLog { // receives failures from destructors, called from any thread
  public:
    virtual ~ICleanupLog() = default;
    virtual void left_behind(const std::filesystem::path& object, std::error_code why) noexcept = 0;
};

class ScratchFile {
  public:
    ScratchFile(const ScratchFile&) = delete;
    ScratchFile& operator=(const ScratchFile&) = delete;
    ScratchFile(ScratchFile&&) noexcept;
    ScratchFile& operator=(ScratchFile&&) noexcept;
    ~ScratchFile();
    [[nodiscard]] std::uint64_t bytes_written() const noexcept;
    [[nodiscard]] const std::filesystem::path& directory() const& noexcept;
    [[nodiscard]] StorageResult<std::uint64_t>
    append(std::span<const std::uint8_t> bytes); // offset
    [[nodiscard]] StorageResult<void> read_at(std::uint64_t offset,
                                              std::span<std::uint8_t> out) const;

  private:
    friend class TempWorkspace;
    struct State;
    explicit ScratchFile(std::unique_ptr<State> state) noexcept;
    std::unique_ptr<State> state_;
};

class TempWorkspace {
  public:
    TempWorkspace(const TempWorkspace&) = delete;
    TempWorkspace& operator=(const TempWorkspace&) = delete;
    TempWorkspace(TempWorkspace&&) noexcept;
    TempWorkspace& operator=(TempWorkspace&&) noexcept;
    ~TempWorkspace(); // removes the folder, reports failure to ICleanupLog
    [[nodiscard]] const std::filesystem::path& folder() const& noexcept; // for a child process
    [[nodiscard]] StorageResult<std::filesystem::path> child(std::string_view leaf) const;
    [[nodiscard]] StorageResult<NativeSource> source(std::string_view leaf) const; // stays inside
    [[nodiscard]] StorageResult<ByteLease> read(std::string_view leaf, ReadPolicy limit,
                                                std::stop_token stop = {}) const;
    [[nodiscard]] StorageResult<ScratchFile> scratch();
    [[nodiscard]] StorageResult<void> close() &&; // removes the folder and returns the failure

  private:
    friend class NativeWorkspaceFactory;
    friend class ScratchFile;
    struct State;
    explicit TempWorkspace(std::shared_ptr<State> state) noexcept;
    std::shared_ptr<State> state_;
};

class IWorkspaceFactory {
  public:
    virtual ~IWorkspaceFactory() = default;
    [[nodiscard]] virtual StorageResult<TempWorkspace> create() const = 0;
};

class NativeWorkspaceFactory final : public IWorkspaceFactory {
  public:
    explicit NativeWorkspaceFactory(std::shared_ptr<ICleanupLog> log = {}) : log_(std::move(log)) {}
    [[nodiscard]] StorageResult<TempWorkspace> create() const override;

  private:
    std::shared_ptr<ICleanupLog> log_;
};

} // namespace peelf::storage
