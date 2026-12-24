// SPDX-License-Identifier: BSD-2-Clause
#include <peelf/analysis/operations/snapshot.hpp>
#include <peelf/analysis/operations/offline.hpp>

#include <peelf/foundation/sha256.hpp>
#include <peelf/symbols/dwarf/dwarf.hpp>

#include <algorithm>
#include <array>
#include <format>
#include <iterator>
#include <tuple>
#include <unordered_set>
#include <utility>

namespace peelf::operations {
namespace {

// Explicit little-endian integers and counted strings avoid native padding,
// locale and ambiguous concatenation across worker hosts.
class Fingerprint {
  public:
    explicit Fingerprint(std::string_view domain) { text(domain); }

    void number(std::uint64_t value) {
        std::array<std::uint8_t, 8> bytes{};
        for (auto& byte : bytes) {
            byte = static_cast<std::uint8_t>(value);
            value >>= 8;
        }
        hash_.update(bytes);
    }

    void text(std::string_view value) {
        number(value.size());
        hash_.update(value);
    }

    std::string finish() { return hash_.finalize_hex(); }

  private:
    Sha256Hasher hash_;
};

std::string fingerprint(const SnapshotAnnotations& annotations) {
    Fingerprint hash("peelf.annotations.v1");
    hash.number(annotations.names.size());
    for (const auto& [va, name] : annotations.names) {
        hash.number(va);
        hash.text(name);
    }
    hash.number(annotations.types.size());
    for (const auto& type : annotations.types) {
        hash.text(type.name);
        hash.number(type.size);
        hash.number(type.is_union);
        hash.number(type.is_enum);
        hash.number(type.is_enum_signed);
        hash.number(type.is_custom_c);
        hash.text(type.underlying_type);
        hash.number(type.members.size());
        for (const auto& member : type.members) {
            hash.text(member.name);
            hash.text(member.type);
            hash.number(member.offset);
            hash.number(member.size);
            hash.number(member.bit_width);
            hash.number(member.bit_offset);
        }
        hash.number(type.enum_constants.size());
        for (const auto& item : type.enum_constants) {
            hash.text(item.name);
            hash.number(static_cast<std::uint64_t>(item.value));
        }
        hash.number(type.aliases.size());
        for (const auto& alias : type.aliases) hash.text(alias);
    }
    hash.number(annotations.overrides.size());
    for (const auto& [va, replacement] : annotations.overrides) {
        hash.number(va);
        hash.number(replacement.function_address);
        hash.text(replacement.return_type);
        hash.text(replacement.signature_override);
        hash.number(replacement.variables.size());
        for (const auto& variable : replacement.variables) {
            hash.text(variable.original_name);
            hash.text(variable.renamed_to);
            hash.text(variable.c_type);
        }
    }
    return hash.finish();
}

viewer::DebugSymbolLoadResult read_sidecar(const std::filesystem::path& path,
        const IBinaryImage& image, const SidecarReader* reader, std::stop_token stop) {
    if (!reader) return viewer::load_debug_symbols_file(path, image);
    viewer::DebugSymbolLoadResult debug;
    using enum viewer::DebugSymbolLoadStatus;
    try {
        debug = reader->load(path, image, stop);
    } catch (...) {
        debug.status = BackendError;
        debug.diagnostic = "Sidecar reader failed";
    }
    debug.provider = reader->identity.id;
    debug.provider_version = reader->identity.version;
    if (debug.identity == IdentityVerdict::Mismatched) {
        debug.status = IdentityMismatch;
        if (debug.diagnostic.empty()) debug.diagnostic = "Symbol identity mismatch";
    } else if (debug.status == Loaded && (debug.source_sha256.size() != 64 ||
               debug.source_sha256.find_first_not_of("0123456789abcdef") != std::string::npos)) {
        debug.status = BackendError;
        debug.diagnostic = "Missing or invalid symbol source digest";
    }
    return debug;
}

Result<ImageRead> read_image(const ImageReader& reader, std::span<const std::uint8_t> bytes,
                             const BinaryOpenOptions& options, std::stop_token stop) {
    try {
        auto result = reader.open(bytes, options, stop);
        if (!result) return result;
        const auto& img = result->image;
        const auto& info = result->container;
        if (!img || img->format() != info.format || info.slices.empty() || info.slices.size() > 4096)
            return make_error("Invalid reader image or container");
        const auto selected = img->container_slice_index();
        if (selected >= info.slices.size() ||
            (options.selected_slice_index && selected != *options.selected_slice_index) ||
            (options.preferred_architecture && img->architecture() != *options.preferred_architecture))
            return make_error("Reader returned an incompatible slice");
        for (std::size_t i = 0; i < info.slices.size(); ++i) {
            const auto& slice = info.slices[i];
            if (slice.slice_index != i || slice.container_offset > bytes.size() ||
                slice.slice_size > bytes.size() - slice.container_offset ||
                (i == selected && slice.arch != img->architecture()))
                return make_error("Invalid reader slice metadata");
        }
        return result;
    } catch (...) {
        return make_error("Image reader failed");
    }
}

SymbolFile describe_file(const std::filesystem::path& path, const viewer::DebugSymbolLoadResult& debug) {
    SymbolFile file{.path = path, .identity_basis = debug.diagnostic,
                    .provider = debug.provider, .provider_version = debug.provider_version};
    switch (debug.identity) {
        case IdentityVerdict::Verified: file.identity = SymbolIdentity::Verified; break;
        case IdentityVerdict::Mismatched: file.identity = SymbolIdentity::Mismatched; break;
        case IdentityVerdict::Unproven: break;
    }
    if (file.identity_basis.empty()) file.identity_basis = debug.provider;
    using enum viewer::DebugSymbolLoadStatus;
    auto code = ErrorCode::ProviderFailed;
    switch (debug.status) {
        case Loaded: return file;
        case FileNotFound: code = ErrorCode::SymbolsNotFound; break;
        case UnsupportedFormat: code = ErrorCode::SymbolsUnsupportedFormat; break;
        case BackendUnavailable: code = ErrorCode::ProviderUnavailable; break;
        case IdentityMismatch: code = ErrorCode::SymbolsIdentityMismatch; break;
        case BackendError: break;
    }
    file.error = OperationError{.code = code, .message = debug.diagnostic,
        .stage = std::string(SymbolsLoad::id), .provider = debug.provider};
    file.error->evidence.push_back({.tag = ProvenanceTag::DebugSymbols,
        .source = storage::path_label(path).text, .detail = file.identity_basis});
    return file;
}

} // namespace

SymbolFile AnalysisSnapshot::verify_symbols(const std::filesystem::path& path,
        const SidecarReader* reader, std::stop_token stop) const {
    return describe_file(path, read_sidecar(path, image(), reader, stop));
}

Result<BinaryContainerInfo> AnalysisSnapshot::container_info() const {
    if (container_) return *container_;
    return inspect_binary_container(raw_bytes());
}

Result<Snapshot> AnalysisSnapshot::open(const storage::IByteReader& reader,
                                        const storage::SourceRef& source,
                                        const BinaryOpenOptions& options, std::stop_token stop) {
    if (stop.stop_requested()) return make_error("Snapshot cancelled");
    auto file = storage::read_file(reader, source, storage::image_limit, stop);
    if (!file) return std::unexpected(storage::to_error(file.error()));
    return from_bytes(std::move(*file), options, 0, {}, stop);
}

Result<Snapshot> AnalysisSnapshot::from_bytes(storage::ByteLease file, const BinaryOpenOptions& options,
                                               std::uint64_t revision, SnapshotAnnotations annotations,
                                               std::stop_token stop, ImageBinding reader) {
    auto draft = std::make_shared<AnalysisSnapshot>(ConstructionKey{});
    draft->reader_ = std::move(reader);
    if (auto result = draft->initialize(std::move(file), options, revision, std::move(annotations), stop);
        !result) return std::unexpected(result.error());
    draft->finish();
    if (stop.stop_requested()) return make_error("Snapshot cancelled");
    return draft;
}

Result<Snapshot> AnalysisSnapshot::open_local(const std::filesystem::path& path,
        const BinaryOpenOptions& options, std::span<const std::filesystem::path> explicit_files) {
    auto file = storage::load_file(path, storage::image_limit);
    if (!file) return std::unexpected(file.error());
    auto draft = std::make_shared<AnalysisSnapshot>(ConstructionKey{});
    if (auto result = draft->initialize(std::move(*file), options, 0, {}, {}); !result)
        return make_error(std::format("Failed to parse '{}': {}", storage::path_label(path).text,
                                      result.error().message));
    if (explicit_files.empty()) {
        draft->discover(path);
    } else if (auto result = draft->load(explicit_files, {}); !result) {
        return std::unexpected(result.error());
    }
    draft->finish();
    return draft;
}

Result<void> AnalysisSnapshot::initialize(storage::ByteLease file, const BinaryOpenOptions& options,
        std::uint64_t revision, SnapshotAnnotations annotations, std::stop_token stop) {
    if (stop.stop_requested()) return make_error("Snapshot cancelled");
    if (file.size() > storage::image_limit.max_bytes()) return make_error("Image exceeds snapshot limit");
    bytes_ = std::move(file);
    if (reader_) {
        auto parsed = read_image(*reader_, raw_bytes(), options, stop);
        if (!parsed) return std::unexpected(parsed.error());
        image_ = std::move(parsed->image);
        container_ = std::make_shared<const BinaryContainerInfo>(std::move(parsed->container));
    } else {
        auto parsed = open_binary_image(raw_bytes(), options);
        if (!parsed) return std::unexpected(parsed.error());
        image_ = std::move(*parsed);
    }
    if (stop.stop_requested()) return make_error("Snapshot cancelled");
    const auto slice = image_->container_slice_index();
    if (!std::in_range<std::uint32_t>(slice)) return make_error("Slice index exceeds snapshot limit");
    id_.slice_index = static_cast<std::uint32_t>(slice);
    id_.image_sha256 = sha256_hex(raw_bytes());
    id_.edit_revision = revision;
    annotations_ = std::move(annotations);
    id_.annotations_sha256 = fingerprint(annotations_);
    if (reader_) {
        // Image readers supply the initial symbol index. Keep the raw file digest portable.
        Fingerprint hash("peelf.image-reader.v1");
        hash.text(reader_->identity.id);
        hash.number(reader_->identity.version);
        id_.symbols_sha256 = hash.finish();
    } else {
        id_.symbols_sha256 = sha256_hex("peelf.symbols.v1");
    }
    if (stop.stop_requested()) return make_error("Snapshot cancelled");
    symbols_ = viewer::SymbolIndex::build(image());
    if (has_embedded_dwarf(image())) {
        auto debug = viewer::load_dwarf_debug_symbols_from_image(image(), raw_bytes(), image());
        if (debug.status == viewer::DebugSymbolLoadStatus::Loaded) {
            embedded_ = true;
            debug.source_sha256 = id_.image_sha256;
            absorb(std::move(debug));
        }
    }
    if (stop.stop_requested()) return make_error("Snapshot cancelled");
    return {};
}

void AnalysisSnapshot::absorb(viewer::DebugSymbolLoadResult debug) {
    Fingerprint hash("peelf.symbol-source.v1");
    hash.text(id_.symbols_sha256);
    hash.text(debug.provider);
    hash.number(debug.provider_version);
    hash.text(debug.source_sha256);
    id_.symbols_sha256 = hash.finish();
    symbols_.add_debug_symbols(image(), debug.symbols);
    // Preserve first-definition precedence, including duplicate names in one source.
    std::unordered_set<std::string> names;
    for (const auto& type : types_) names.insert(type.name);
    for (auto& type : debug.types) {
        if (names.insert(type.name).second) types_.push_back(std::move(type));
    }
    std::ranges::move(debug.lines, std::back_inserter(lines_));
    std::ranges::move(debug.function_variables, std::back_inserter(variables_));
}

Result<void> AnalysisSnapshot::load(std::span<const std::filesystem::path> paths, std::stop_token stop,
                                    std::vector<SymbolFile>* attempts, const SidecarReader* reader) {
    for (const auto& path : paths) {
        if (stop.stop_requested()) return make_error("Snapshot cancelled");
        auto debug = read_sidecar(path, image(), reader, stop);
        if (stop.stop_requested()) return make_error("Snapshot cancelled");
        const auto before = symbols_.size();
        if (attempts) attempts->push_back(describe_file(path, debug));
        if (debug.status != viewer::DebugSymbolLoadStatus::Loaded) {
            return make_error(std::format("Failed to load --debug-file '{}': {} ({})",
                storage::path_label(path).text, viewer::to_string(debug.status), debug.diagnostic));
        }
        absorb(std::move(debug));
        if (attempts) attempts->back().symbols_added = symbols_.size() - before;
        files_.push_back(path);
    }
    if (stop.stop_requested()) return make_error("Snapshot cancelled");
    return {};
}

void AnalysisSnapshot::discover(const std::filesystem::path& local_image) {
    if (embedded_) return;
    auto candidate = viewer::find_local_debug_symbols_file(image(), local_image);
    if (!candidate && image().format() == Format::MachO) {
        candidate = local_image;
        *candidate += ".dSYM";
    }
    if (!candidate || std::ranges::find(files_, *candidate) != files_.end()) return;
    auto debug = viewer::load_debug_symbols_file(*candidate, image());
    if (debug.status == viewer::DebugSymbolLoadStatus::Loaded) {
        absorb(std::move(debug));
        files_.push_back(std::move(*candidate));
    }
}

std::shared_ptr<AnalysisSnapshot> AnalysisSnapshot::fork_inputs() const {
    auto draft = std::make_shared<AnalysisSnapshot>(ConstructionKey{});
    draft->id_ = id_;
    draft->annotations_ = annotations_;
    draft->bytes_ = bytes_;
    draft->reader_ = reader_;
    draft->container_ = container_;
    draft->image_ = image_;
    draft->embedded_ = embedded_;
    draft->files_ = files_;
    draft->types_ = types_;
    draft->lines_ = lines_;
    draft->variables_ = variables_;
    // A new debug source may supersede a synthetic name or change a function extent.
    draft->symbols_ = symbols_.copy_prefix(accepted_records_);
    return draft;
}

Result<Snapshot> AnalysisSnapshot::with_symbols(std::span<const std::filesystem::path> paths,
                                                 std::stop_token stop, std::vector<SymbolFile>* attempts,
                                                 const SidecarReader* reader) const {
    if (attempts) attempts->clear();
    if (paths.empty()) return make_error("No symbol files specified");
    if (stop.stop_requested()) return make_error("Snapshot cancelled");
    auto draft = fork_inputs();
    if (auto result = draft->load(paths, stop, attempts, reader); !result) return std::unexpected(result.error());
    draft->finish();
    if (stop.stop_requested()) return make_error("Snapshot cancelled");
    return draft;
}

Result<Snapshot> AnalysisSnapshot::discover_symbols(const std::filesystem::path& path,
                                                     std::stop_token stop) const {
    if (path.empty()) return make_error("No local image specified");
    if (stop.stop_requested()) return make_error("Snapshot cancelled");
    auto draft = fork_inputs();
    draft->discover(path);
    if (stop.stop_requested()) return make_error("Snapshot cancelled");
    draft->finish();
    if (stop.stop_requested()) return make_error("Snapshot cancelled");
    return draft;
}

Result<Snapshot> AnalysisSnapshot::select_slice(const BinaryOpenOptions& options,
                                                std::stop_token stop) const {
    // Sidecars and address annotations belong to the old slice.
    return from_bytes(bytes_, options, id_.edit_revision, {}, stop, reader_);
}

void AnalysisSnapshot::finish() {
    accepted_records_ = symbols_.size();
    const auto key = [](const viewer::SourceLineMapping& line) {
        return std::tie(line.virtual_address, line.line, line.file_path, line.column,
                        line.relative_virtual_address, line.is_stmt, line.file_name);
    };
    std::ranges::sort(lines_, {}, key);
    const auto duplicates = std::ranges::unique(lines_, {}, key);
    lines_.erase(duplicates.begin(), duplicates.end());

    rtti_ = peelf::recover_rtti_and_vtables(*image_);
    const std::uint32_t ptr_size = image_->is_64bit() ? 8u : 4u;
    for (peelf::RecoveredClassRecord& cls : rtti_.classes) {
        for (std::size_t vi = 0u; vi < cls.vtables.size(); ++vi) {
            peelf::RecoveredVtable& vt = cls.vtables[vi];
            const std::string vt_name =
                (vi == 0u && vt.subobject_offset == 0)
                    ? std::format("{}::vftable", cls.demangled_name)
                    : std::format("{}::vftable_{}", cls.demangled_name, vi);
            if (vt.vtable_va != 0u) {
                symbols_.add_discovered_symbol(viewer::SymbolRecord{
                    .name = vt_name,
                    .raw_name = vt_name,
                    .demangled_name = vt_name,
                    .source = viewer::SymbolSource::DebugSymbol,
                    .virtual_address = vt.vtable_va,
                    .file_offset = vt.vtable_file_offset,
                    .size = static_cast<std::uint64_t>(vt.slots.size()) * ptr_size,
                    .heuristic_discovered = true,
                    .function = false,
                });
            }
            for (peelf::VtableMethodSlot& slot : vt.slots) {
                if (slot.is_pure_virtual || slot.target_va == 0u) continue;
                if (slot.resolved_symbol_name.empty()) {
                    if (const viewer::SymbolRecord* exact = symbols_.find_exact_address(slot.target_va)) {
                        slot.resolved_symbol_name = exact->display_name(true);
                    }
                }
                if (slot.resolved_symbol_name.empty() && !slot.synthesized_name.empty()) {
                    symbols_.add_discovered_symbol(viewer::SymbolRecord{
                        .name = slot.synthesized_name,
                        .raw_name = slot.synthesized_name,
                        .demangled_name = slot.synthesized_name,
                        .source = viewer::SymbolSource::DebugSymbol,
                        .virtual_address = slot.target_va,
                        .file_offset = image_->virtual_address_to_file_offset(slot.target_va),
                        .heuristic_discovered = true,
                        .function = true,
                    });
                }
            }
        }
    }

    functions_ = viewer::FunctionIndex::discover(
        *image_, symbols_, raw_bytes(), false);
    symbols_.prepare_for_readers();
}

} // namespace peelf::operations
