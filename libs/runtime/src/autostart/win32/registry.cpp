#ifdef _WIN32
#include "registry.hpp"

#include <cstring>
#include <utility>

namespace peelf::autostart {
namespace {

constexpr std::size_t kLongestName = 16'384;

[[nodiscard]] RegistryValue decode(std::string name, DWORD type, std::vector<std::uint8_t> bytes) {
    RegistryValue out{.name = std::move(name)};
    if (type == REG_SZ || type == REG_EXPAND_SZ || type == REG_MULTI_SZ) {
        // The stored text need not end with a zero.
        std::wstring text(bytes.size() / sizeof(wchar_t), L'\0');
        std::memcpy(text.data(), bytes.data(), text.size() * sizeof(wchar_t));
        for (std::size_t at = 0; at < text.size();) {
            const auto end = std::min(text.find(L'\0', at), text.size());
            if (end > at) {
                out.texts.push_back(utf8(std::wstring_view{text}.substr(at, end - at)));
            }
            if (type != REG_MULTI_SZ) {
                break;
            }
            at = end + 1;
        }
    } else if (type == REG_DWORD && bytes.size() >= sizeof(out.number)) {
        std::memcpy(&out.number, bytes.data(), sizeof(out.number));
    }
    out.bytes = std::move(bytes);
    return out;
}

}  // namespace

RegistryKey::RegistryKey(HKEY root, const std::string& path, REGSAM view)
    : status_(::RegOpenKeyExW(root, wide(path).c_str(), 0, KEY_READ | view, &key_)) {
    if (status_ != ERROR_SUCCESS) {
        key_ = nullptr;
    }
}

RegistryKey::~RegistryKey() {
    if (key_ != nullptr) {
        ::RegCloseKey(key_);
    }
}

std::vector<RegistryValue> RegistryKey::values() const {
    std::vector<RegistryValue> out;
    std::vector<wchar_t> name(kLongestName);
    std::vector<std::uint8_t> data(4096);
    for (DWORD index = 0; key_ != nullptr;) {
        auto name_size = static_cast<DWORD>(name.size());
        auto size = static_cast<DWORD>(data.size());
        DWORD type = 0;
        const auto status = ::RegEnumValueW(key_, index, name.data(), &name_size, nullptr, &type,
                                            data.data(), &size);
        if (status == ERROR_MORE_DATA && size > data.size()) {
            data.resize(size);
            continue;
        }
        if (status != ERROR_SUCCESS) {
            break;
        }
        out.push_back(decode(utf8({name.data(), name_size}), type,
                             {data.begin(), data.begin() + static_cast<std::ptrdiff_t>(size)}));
        ++index;
    }
    return out;
}

std::vector<std::string> RegistryKey::subkeys() const {
    std::vector<std::string> out;
    std::vector<wchar_t> name(256);
    for (DWORD index = 0; key_ != nullptr; ++index) {
        auto size = static_cast<DWORD>(name.size());
        if (::RegEnumKeyExW(key_, index, name.data(), &size, nullptr, nullptr, nullptr, nullptr) !=
            ERROR_SUCCESS) {
            break;
        }
        out.push_back(utf8({name.data(), size}));
    }
    return out;
}

std::optional<RegistryValue> RegistryKey::value(const std::string& name) const {
    if (key_ == nullptr) {
        return std::nullopt;
    }
    std::vector<std::uint8_t> data(1024);
    for (;;) {
        auto size = static_cast<DWORD>(data.size());
        DWORD type = 0;
        const auto status = ::RegQueryValueExW(key_, wide(name).c_str(), nullptr, &type,
                                               data.data(), &size);
        if (status == ERROR_MORE_DATA && size > data.size()) {
            data.resize(size);
            continue;
        }
        if (status != ERROR_SUCCESS) {
            return std::nullopt;
        }
        data.resize(size);
        return decode(name, type, std::move(data));
    }
}

}  // namespace peelf::autostart
#endif
