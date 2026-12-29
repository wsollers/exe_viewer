// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/images/common/binary_image.hpp>
#include <peelf/symbols/index/call_records.hpp>

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace peelf::index {

// Stable record locators are unique within a debug input. Addresses are RVAs.
struct Function {
    std::string locator, unit, object, library, name, linkage;
    std::uint64_t start{}, size{};
    std::string kind{"standalone"}, parent, source, source_digest;
    std::uint32_t line{}, column{};
    std::string compiler_id;
    std::string inline_copy{};
};

struct Line {
    std::string locator, unit, source, source_digest;
    std::uint64_t start{};
    std::optional<std::uint64_t> end;
    std::uint32_t line{}, column{}, end_line{}, end_column{}, discriminator{};
    std::string function;
};

struct Counts {
    std::string family, unit, basis;
    std::optional<std::uint64_t> expected;
    std::uint64_t read{}, emitted{}, coalesced{}, skipped{}, unsupported{}, malformed{};
};

struct Loss {
    std::string family, unit, locator, code, needed;
    std::optional<std::uint64_t> start, end;
};

// Complete, named CodeView class with a primary vfptr shape. Offsets below
// describe fixed direct bases, never vbtable indices or complete-object PMDs.
struct PdbClassLayout {
    struct Base {
        std::uint32_t type_id{}, field_offset{}, object_offset{};
        std::string unique_name;
    };
    std::uint32_t type_id{}, field_list{}, shape{}, byte_size{};
    std::uint16_t slots{};
    std::string unique_name;
    std::vector<Base> bases;
};

struct PdbData {
    std::string locator, unit, object, library, name, scope, procedure;
    std::optional<std::uint64_t> rva;
    std::uint32_t type{};
    bool global{};
};

class Sink {
  public:
    virtual ~Sink() = default;
    virtual CallRecordSink* calls() noexcept { return nullptr; }
    virtual bool wants_line_spans() const noexcept { return true; }
    virtual bool wants_vtable_points() const noexcept { return false; }
    virtual bool wants_data_variables() const noexcept { return false; }
    virtual void data_variable(const PdbData&) {}
    virtual void vtable_point(std::uint64_t, std::string, std::string) {}
    virtual void pdb_class(const PdbClassLayout&, std::string) {}
    virtual void vbtable(std::uint64_t, std::string, std::string) {}
    virtual void function(const Function&) = 0;
    virtual void line(const Line&) = 0;
    virtual void counts(const Counts&) = 0;
    virtual void gap(const Loss&) = 0;
};

// Inputs are already matched. Do not search for or substitute companions.
Result<void> visit_pdb(std::span<const std::uint8_t> bytes, const IBinaryImage& image, Sink& sink);
Result<void> visit_dwarf(std::span<const std::uint8_t> bytes, const IBinaryImage& debug_image,
                         const IBinaryImage& image, Sink& sink);

} // namespace peelf::index
