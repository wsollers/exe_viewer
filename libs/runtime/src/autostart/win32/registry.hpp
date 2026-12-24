#pragma once
#ifdef _WIN32

#include "win32_text.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace peelf::autostart {

struct RegistryValue {
    std::string name{};
    std::vector<std::string> texts{}; ///< One, or all of a list. Empty for other types.
    std::uint32_t number{};
    std::vector<std::uint8_t> bytes{};

    [[nodiscard]] std::string text() const { return texts.empty() ? std::string{} : texts.front(); }
};

/// A key that is open for reading.
class RegistryKey {
  public:
    /// `view` is KEY_WOW64_64KEY or KEY_WOW64_32KEY.
    RegistryKey(HKEY root, const std::string& path, REGSAM view = KEY_WOW64_64KEY);
    ~RegistryKey();
    RegistryKey(const RegistryKey&) = delete;
    RegistryKey& operator=(const RegistryKey&) = delete;
    RegistryKey(RegistryKey&&) = delete;
    RegistryKey& operator=(RegistryKey&&) = delete;

    [[nodiscard]] explicit operator bool() const noexcept { return key_ != nullptr; }
    [[nodiscard]] bool denied() const noexcept { return status_ == ERROR_ACCESS_DENIED; }
    [[nodiscard]] std::vector<RegistryValue> values() const;
    [[nodiscard]] std::vector<std::string> subkeys() const;
    [[nodiscard]] std::optional<RegistryValue> value(const std::string& name) const;

  private:
    HKEY key_{};
    LSTATUS status_{};
};

} // namespace peelf::autostart
#endif
