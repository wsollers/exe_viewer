#pragma once

#include <peelf/images/common/binary_image.hpp>

#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string_view>

namespace peelf::index {

enum class ImageFamily : std::uint8_t {
    Entry,
    Exports,
    TlsCallbacks,
    Initializers,
    ExceptionHandlers,
    Imports,
    DelayImports,
    GuardCf,
    Relocations,
    DataSlots,
    Dependencies
};
enum class ImageStatus : std::uint8_t { Missing, Empty, Complete, Unsupported, Malformed, Budget };
enum class ImageRootKind : std::uint8_t {
    Entry,
    Export,
    TlsCallback,
    Initializer,
    ExceptionHandler
};
enum class ImageUseKind : std::uint8_t { Export, ExceptionTable, Relocation, DataSlot };

// Input record, not output order. Detail distinguishes records sharing a file
// offset (e.g. RELR bitmap bits or thunks shared by multiple descriptors).
struct ImageSource {
    ImageFamily family{};
    std::uint64_t file_offset{};
    std::uint64_t detail{};
};

struct ImageRoot {
    ImageSource source;
    ImageRootKind kind{};
    std::uint64_t target_rva{};
    std::string_view name{};
    std::optional<std::uint32_t> ordinal{};
};

struct ImageImport {
    ImageSource source;
    std::optional<std::uint64_t> slot_rva{}; // absent for an ELF symbol declaration
    std::string_view library{};
    std::string_view name{};
    std::optional<std::uint16_t> ordinal{};
    bool delay_load{};
};

// A loader request is distinct from a symbol binding, even for an empty IAT.
struct ImageDependency {
    ImageSource source;
    std::string_view library;
    std::string_view kind;
};

// An export that names another module's export instead of an address here.
struct ImageForward {
    ImageSource source;
    std::string_view name; // empty for an export by ordinal only
    std::uint32_t ordinal{};
    std::string_view library; // as the loader requests it, with an extension
    std::string_view target_name{};
    std::optional<std::uint32_t> target_ordinal{};
};

struct ImageGuardTable {
    ImageSource source;
    std::optional<bool> present{}; // unknown if unreadable or not applicable
    std::optional<std::uint64_t> table_rva{};
    std::optional<std::uint64_t> declared_count{};
    std::optional<std::uint32_t> guard_flags{};
};

struct ImageGuardTarget {
    ImageSource source;
    std::uint64_t entry_rva{};
    std::uint64_t target_rva{};
    std::span<const std::uint8_t> flags{}; // all extra bytes, including suppression flags
};

struct ImageRelocation {
    ImageSource source;
    std::uint64_t site_rva{};
    std::uint32_t type{};
    std::optional<std::uint64_t> symbol_index{};
    std::string_view symbol_name{};
    std::optional<std::int64_t> addend{};
    std::optional<std::uint64_t> target_rva{}; // only when supported and locally determined
    bool packed_relative{};                    // ELF RELR has no explicit relocation type
    bool locator_candidate{}; // DIR64 target with a revision-1 MSVC locator signature and self RVA
};

// A recorded address, not a call or a function classification. Join target_rva
// to an exact function start before promoting a use to function address_taken.
struct ImageAddressUse {
    ImageSource source;
    ImageUseKind kind{};
    std::uint64_t site_rva{};
    std::uint64_t target_rva{};
};

struct ImageLoss {
    ImageSource source;
    ImageStatus status{};
    std::string_view reason{};
    std::string_view needed{};
    std::optional<std::uint64_t> begin_rva{};
    std::optional<std::uint64_t> end_rva{}; // exclusive
    std::optional<std::uint64_t> affected_records{};
    std::optional<std::uint64_t> limit{};
    std::optional<std::uint64_t> observed{}; // attempted, including refused work
    std::string_view budget_unit{};
};

struct ImageCoverage {
    ImageFamily family{};
    ImageStatus status{};
    std::uint64_t raw_records{}; // input records examined, before filtering
    std::uint64_t emitted{};     // facts, excluding losses and table presence
    std::uint64_t losses{};      // diagnostic events, not records
    std::optional<std::uint64_t> expected_records{};
    std::optional<std::uint64_t> affected_records{}; // null if not quantifiable
    std::string_view unit{};
    std::string_view derivation{};
};

// All views are borrowed for one callback. A sink error stops the visit
// immediately. Input losses are nonfatal and summarized once per family.
struct ImageFactSink {
    virtual ~ImageFactSink() = default;
    virtual Result<void> root(const ImageRoot&) = 0;
    virtual Result<void> import(const ImageImport&) = 0;
    virtual Result<void> dependency(const ImageDependency&) = 0;
    virtual Result<void> export_forward(const ImageForward&) = 0;
    virtual Result<void> guard_table(const ImageGuardTable&) = 0;
    virtual Result<void> guard_target(const ImageGuardTarget&) = 0;
    virtual Result<void> relocation(const ImageRelocation&) = 0;
    virtual Result<void> address_use(const ImageAddressUse&) = 0;
    virtual Result<void> loss(const ImageLoss&) = 0;
    virtual Result<void> coverage(const ImageCoverage&) = 0;
};

// Pass the original offline file bytes matching image. RVAs are byte offsets
// from image.image_base(); a zero RVA is distinct from missing evidence. When
// function_slots is supplied, do not scan general data: read loader tables, Guard CF
// and the sorted, unique pointer slots referenced by function instructions. Report
// a relocated code address at another site only if function_entry accepts it, and
// each exception handler once instead of once per function.
[[nodiscard]] Result<void>
visit_image_facts(const IBinaryImage& image, std::span<const std::uint8_t> bytes,
                  ImageFactSink& sink,
                  std::optional<std::span<const std::uint64_t>> function_slots = std::nullopt,
                  std::function<bool(std::uint64_t)> function_entry = {});

// Read only the imports, delay imports and export forwarders of a PE file, with
// the order and limits of visit_image_facts. This does not report input losses,
// so it cannot show that the links are complete.
[[nodiscard]] Result<void>
visit_pe_links(const IBinaryImage& image, std::span<const std::uint8_t> bytes,
               const std::function<void(const ImageImport&)>& on_import,
               const std::function<void(const ImageForward&)>& on_forward);

} // namespace peelf::index
