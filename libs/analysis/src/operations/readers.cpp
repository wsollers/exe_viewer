// SPDX-License-Identifier: BSD-2-Clause
#include <peelf/analysis/operations/readers.hpp>

#include <algorithm>
#include <set>
#include <utility>

namespace peelf::operations {

Result<ReaderCatalog> ReaderCatalog::create(std::vector<ImageReader> images,
        std::optional<SidecarReader> sidecar, std::string pin) {
    if (images.size() > 32) return make_error("Too many offline image readers");
    std::set<std::string> ids;
    const auto valid = [&ids](const ReaderIdentity& info) {
        return info.contract == 1 && info.version != 0 && !info.id.empty() && info.id.size() <= 96 &&
               info.id.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")
                   == std::string::npos && ids.insert(info.id).second;
    };
    ReaderCatalog catalog;
    for (auto& image : images) {
        if (!valid(image.identity) || !image.probe || !image.open)
            return make_error("Invalid or duplicate offline image reader");
        catalog.images_.push_back(std::make_shared<const ImageReader>(std::move(image)));
    }
    if (!pin.empty() && !ids.contains(pin)) return make_error("Requested image reader is unavailable");
    catalog.pin_ = std::move(pin);
    if (sidecar) {
        if (!valid(sidecar->identity) || !sidecar->load)
            return make_error("Invalid or duplicate offline sidecar reader");
        catalog.sidecar_ = std::make_shared<const SidecarReader>(std::move(*sidecar));
    }
    return catalog;
}

std::expected<ImageBinding, OperationError>
ReaderCatalog::select(std::span<const std::uint8_t> file, std::stop_token stop) const {
    const auto cancelled = [] {
        return std::unexpected(OperationError{.code = ErrorCode::JobCancelled, .message = "Probe cancelled"});
    };
    if (stop.stop_requested()) return cancelled();
    // Recognized built-in formats keep their parser, including on malformed input.
    if (pin_.empty() && (images_.empty() || detect_format(file) != Format::Unknown)) return ImageBinding{};
    const auto prefix = file.first(std::min<std::size_t>(file.size(), 4096));
    ImageBinding match;
    for (const auto& reader : images_) {
        if (!pin_.empty() && reader->identity.id != pin_) continue;
        bool accepts{};
        try {
            accepts = reader->probe(prefix);
        } catch (...) {
            return std::unexpected(OperationError{.code = ErrorCode::ProviderFailed,
                .message = "Image probe failed", .provider = reader->identity.id});
        }
        if (stop.stop_requested()) return cancelled();
        if (!accepts) continue;
        if (match) {
            return std::unexpected(OperationError{.code = ErrorCode::RequestInvalid,
                .message = "Ambiguous image readers: " + match->identity.id + ", " + reader->identity.id});
        }
        match = reader;
    }
    if (!match) {
        return std::unexpected(OperationError{
            .code = pin_.empty() ? ErrorCode::InputUnsupportedFormat : ErrorCode::ProviderUnsupported,
            .message = "No compatible image reader", .provider = pin_});
    }
    return match;
}

} // namespace peelf::operations
