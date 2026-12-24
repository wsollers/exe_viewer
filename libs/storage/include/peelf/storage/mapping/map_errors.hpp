#pragma once
#include <peelf/storage/mapping/file_mapping.hpp>

namespace peelf {
    const std::error_category& map_error_category() noexcept;
} // namespace peelf
