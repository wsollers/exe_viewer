#pragma once

#include <cstdint>
#include <peelf/foundation/error.hpp>
#include <system_error>
#include <vector>

namespace peelf::storage {

enum class StorageErrc : std::uint8_t {
    // text and authority
    empty_path,
    embedded_nul,
    invalid_utf8,
    not_representable,
    foreign_path,
    relative_without_base,
    outside_authority,
    link_loop,
    invalid_leaf,
    // reading
    not_found,
    access_denied,
    not_a_regular_file,
    unknown_artifact,
    unsupported_source,
    too_large,
    out_of_range,
    incomplete,
    source_changed,
    read_failed,
    // saving
    already_exists,
    write_failed,
    flush_failed,
    replace_failed,
    stage_closed,
    cancelled,
};

struct StorageError {
    StorageErrc code;
    std::error_code os{};               // original errno or GetLastError value, if any
    std::string subject{};              // display label, never reopened
    std::vector<std::string> residue{}; // labels of temporary objects that remain
};

template <class T> using StorageResult = std::expected<T, StorageError>;

// The only conversion to the repository-wide error. Domain functions call it at their boundary.
[[nodiscard]] Error
to_error(const StorageError& error,
         const std::source_location& location = std::source_location::current());

} // namespace peelf::storage
