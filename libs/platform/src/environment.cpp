#include <peelf/platform/environment.hpp>

#include <cstdlib>
#include <memory>

namespace peelf {

std::filesystem::path environment_path(const char* name) {
#ifdef _WIN32
    const std::wstring wide_name = std::filesystem::path(name).wstring();
    wchar_t* value = nullptr;
    std::size_t length = 0;
    if (::_wdupenv_s(&value, &length, wide_name.c_str()) != 0 || value == nullptr) {
        return {};
    }
    const std::unique_ptr<wchar_t, decltype(&std::free)> storage(value, &std::free);
    return std::filesystem::path(storage.get());
#else
    const char* value = std::getenv(name);
    return value != nullptr ? std::filesystem::path(value) : std::filesystem::path{};
#endif
}

} // namespace peelf
