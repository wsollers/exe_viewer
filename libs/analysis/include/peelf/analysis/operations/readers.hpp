// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/analysis/operations/contract.hpp>
#include <peelf/images/common/binary_image.hpp>
#include <peelf/symbols/discovery/debug_symbols.hpp>

#include <expected>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <stop_token>
#include <string>
#include <vector>

namespace peelf::operations {

struct ReaderIdentity {
    std::string id;
    unsigned version{1};
    unsigned contract{1};
};

struct ImageRead {
    std::unique_ptr<IBinaryImage> image;
    BinaryContainerInfo container;
};

// Trusted in-process readers. Callbacks must be safe for simultaneous callers.
// A probe gets at most 4096 bytes. Open receives the immutable file layout.
struct ImageReader {
    ReaderIdentity identity;
    std::function<bool(std::span<const std::uint8_t>)> probe;
    std::function<Result<ImageRead>(std::span<const std::uint8_t>, const BinaryOpenOptions&,
                                    std::stop_token)> open;
};

struct SidecarReader {
    ReaderIdentity identity;
    std::function<viewer::DebugSymbolLoadResult(const std::filesystem::path&, const IBinaryImage&,
                                               std::stop_token)> load;
    // Without a finder this reader only handles explicitly named files.
    std::function<std::optional<std::filesystem::path>(const IBinaryImage&,
        const std::filesystem::path&, std::stop_token)> find{};
};

using ImageBinding = std::shared_ptr<const ImageReader>;

class ReaderCatalog final {
  public:
    // An empty catalog uses the built-in readers. A pin requires an exact match.
    ReaderCatalog() = default;
    [[nodiscard]] static Result<ReaderCatalog> create(std::vector<ImageReader> images,
        std::optional<SidecarReader> sidecar = {}, std::string pin = {});
    // A successful empty binding delegates to the existing file parser.
    [[nodiscard]] std::expected<ImageBinding, OperationError>
    select(std::span<const std::uint8_t> file, std::stop_token stop = {}) const;
    [[nodiscard]] const SidecarReader* sidecar() const & noexcept { return sidecar_.get(); }
    const SidecarReader* sidecar() const && = delete;

  private:
    std::vector<ImageBinding> images_;
    std::shared_ptr<const SidecarReader> sidecar_;
    std::string pin_;
};

} // namespace peelf::operations
