#include <peelf/images/common/file_summary.hpp>

#include <string_view>

namespace peelf {



std::string_view to_string(FileKind k) noexcept {
    switch (k) {
        case FileKind::ELF: return "ELF";
        case FileKind::PE: return "PE";
        default: return "Unknown";
    }
}

} // namespace peelf
