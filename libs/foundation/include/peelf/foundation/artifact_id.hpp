#pragma once

#include <peelf/foundation/error.hpp>
#include <string_view>

namespace peelf {

class ArtifactId { // opaque: consumers compare and store it, nothing more
  public:
    [[nodiscard]] static Result<ArtifactId> parse(std::string_view text) {
        constexpr std::string_view prefix = "artifact:";
        if (!text.starts_with(prefix) || text.size() == prefix.size() ||
            text.find_first_not_of(
                "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-",
                prefix.size()) != std::string_view::npos) {
            return make_error("Invalid artifact identifier");
        }
        return ArtifactId{std::string{text}};
    }
    [[nodiscard]] std::string_view text() const& noexcept { return text_; }
    std::string_view text() const&& = delete;
    auto operator<=>(const ArtifactId&) const = default;

  private:
    explicit ArtifactId(std::string text) noexcept : text_(std::move(text)) {}
    std::string text_;
};

} // namespace peelf
