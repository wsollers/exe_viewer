#include <peelf/application/operations/batch.hpp>
#include <peelf/storage/transactions/atomic_file_writer.hpp>
#include <peelf/projects/project.hpp>
#include <peelf/foundation/text.hpp>
#include <peelf/reports/json.hpp>
#include <peelf/analysis/dissection/binary_dissection.hpp>
#include <peelf/foundation/format_hex.hpp>
#include <peelf/symbols/discovery/debug_symbols.hpp>
#include <peelf/symbols/index/symbol_index.hpp>

#include <peelf/images/common/binary_image.hpp>
#include <peelf/symbols/demangle/demangle.hpp>
#include <peelf/platform/subprocess.hpp>
#include <peelf/runtime/dumps/crash_dump.hpp>
#include <peelf/editing/patches/patching.hpp>
#include <peelf/runtime/contracts/process.hpp>
#include <peelf/foundation/sha256.hpp>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <deque>
#include <filesystem>
#include <format>
#include <fstream>
#include <iostream>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace viewer {
using peelf::append_json_escaped;
using peelf::lower_ascii;

namespace {

[[nodiscard]] peelf::Result<std::vector<std::uint8_t>> read_binary_file(
    const std::filesystem::path& path,
    std::optional<std::size_t> max_bytes = std::nullopt,
    std::string_view max_bytes_message = "File exceeds maximum allowed size") {
    if (max_bytes.has_value()) {
        std::error_code fs_ec{};
        if (!std::filesystem::is_regular_file(path, fs_ec) || fs_ec) {
            return peelf::make_error(std::format("Failed to open file '{}'", path.string()));
        }
        const std::uintmax_t disk_size = std::filesystem::file_size(path, fs_ec);
        if (fs_ec) {
            return peelf::make_error(
                std::format("Failed to determine file size of '{}'", path.string()));
        }
        if (disk_size > static_cast<std::uintmax_t>(*max_bytes)) {
            return peelf::make_error(std::string(max_bytes_message));
        }
    }

    std::ifstream ifs(path, std::ios::binary | std::ios::ate);
    if (!ifs) {
        return peelf::make_error(std::format("Failed to open file '{}'", path.string()));
    }
    const auto end_pos = ifs.tellg();
    if (end_pos < 0) {
        return peelf::make_error(
            std::format("Failed to determine file size of '{}'", path.string()));
    }
    const auto uend_pos = static_cast<std::uintmax_t>(end_pos);
    if (max_bytes.has_value() && uend_pos > static_cast<std::uintmax_t>(*max_bytes)) {
        return peelf::make_error(std::string(max_bytes_message));
    }
    if (uend_pos > static_cast<std::uintmax_t>(std::numeric_limits<std::size_t>::max())) {
        return peelf::make_error(
            std::format("File '{}' is too large to fit in memory", path.string()));
    }
    std::vector<std::uint8_t> data(static_cast<std::size_t>(uend_pos));
    ifs.seekg(0, std::ios::beg);
    if (!data.empty() &&
        !ifs.read(reinterpret_cast<char*>(data.data()),
                  static_cast<std::streamsize>(data.size()))) {
        return peelf::make_error(std::format("Failed while reading '{}'", path.string()));
    }
    return data;
}

[[nodiscard]] peelf::Result<peelf::BinaryOpenOptions> parse_slice_selector_options(
    const std::optional<std::string>& slice_selector) {
    peelf::BinaryOpenOptions open_opts{};
    if (!slice_selector.has_value()) {
        return open_opts;
    }
    const std::string_view sel = *slice_selector;
    if (sel.empty()) {
        return peelf::make_error("--slice selector must not be empty");
    }
    bool all_digits = true;
    for (const char ch : sel) {
        if (ch < '0' || ch > '9') {
            all_digits = false;
            break;
        }
    }
    if (all_digits) {
        std::size_t idx = 0u;
        const auto [ptr, ec] = std::from_chars(sel.data(), sel.data() + sel.size(), idx);
        if (ec != std::errc{} || ptr != sel.data() + sel.size()) {
            return peelf::make_error(std::format("Invalid numeric --slice index '{}'", sel));
        }
        open_opts.selected_slice_index = idx;
    } else {
        open_opts.preferred_arch_name = std::string(sel);
    }
    return open_opts;
}

[[nodiscard]] peelf::Result<AnalysisProject> load_script_project(
    const std::filesystem::path& peproj_path,
    std::span<const std::uint8_t> target_binary_bytes,
    bool allow_modified_binary) {
    auto text = read_project_file(peproj_path);
    if (!text) return std::unexpected(text.error());
    auto project = decode_project(*text);
    if (!project) return std::unexpected(project.error());

    const auto expected_source_size = static_cast<std::uint64_t>(target_binary_bytes.size());
    if (!allow_modified_binary) {
        if (project->source_size != expected_source_size) {
            return peelf::make_error(std::format(
                "Project '{}' source size ({}) does not match target binary size ({})",
                peproj_path.string(),
                project->source_size,
                expected_source_size));
        }
        if (!project->source_sha256.empty()) {
            const std::string actual_sha256 = peelf::sha256_hex(target_binary_bytes);
            if (actual_sha256 != project->source_sha256) {
                return peelf::make_error(std::format(
                    "Project '{}' source SHA-256 ({}) does not match target binary SHA-256 ({})",
                    peproj_path.string(),
                    project->source_sha256,
                    actual_sha256));
            }
        }
        if (project->fingerprint != 0u && binary_fingerprint(target_binary_bytes) != project->fingerprint) {
            return peelf::make_error(std::format(
                "Project '{}' source fingerprint does not match target binary",
                peproj_path.string()));
        }
    }

    // The codec validates ranges against the recorded size. Even with an explicit
    // mismatch override, all intervals must still fit the binary opened for this run.
    for (const auto& iv : project->patches) {
        if (iv.offset > expected_source_size ||
            iv.patched.size() > expected_source_size - iv.offset) {
            return peelf::make_error(std::format(
                "Project '{}' patch interval at offset 0x{:x} exceeds target binary bounds",
                peproj_path.string(),
                iv.offset));
        }
        if (!allow_modified_binary &&
            !std::ranges::equal(
                iv.original,
                target_binary_bytes.subspan(static_cast<std::size_t>(iv.offset),
                                            iv.original.size()))) {
            return peelf::make_error(std::format(
                "Project '{}' saved patch original bytes at offset 0x{:x} do not match target binary",
                peproj_path.string(),
                iv.offset));
        }
    }
    return project;
}

[[nodiscard]] peelf::ProjectWorkspace workspace_for_script(const AnalysisProject& project) {
    peelf::ProjectWorkspace workspace;
    for (const auto& [address, note] : project.annotations) {
        if (!note.name.empty()) workspace.set_label(address, note.name);
        if (!note.comment.empty()) workspace.set_comment(address, note.comment);
    }
    for (const Bookmark& bookmark : project.bookmarks) {
        if (!bookmark.is_file_offset) workspace.add_bookmark(bookmark.address, bookmark.label);
    }
    return workspace;
}

void update_script_project(AnalysisProject& project,
                           const peelf::ProjectWorkspace& workspace,
                           const std::filesystem::path& binary_path,
                           const std::filesystem::path& project_path,
                           std::span<const std::uint8_t> source) {
    std::error_code ec;
    const auto absolute = std::filesystem::absolute(binary_path, ec);
    project.source = (!ec && !absolute.empty()) ? absolute.string() : binary_path.string();
    project.relative_source.clear();
    if (!ec && !absolute.empty()) {
        const auto base = std::filesystem::absolute(project_path, ec).parent_path();
        if (!ec && !base.empty()) {
            const auto relative = std::filesystem::proximate(absolute, base, ec);
            if (!ec) project.relative_source = relative.generic_string();
        }
    }
    project.source_size = source.size();
    project.fingerprint = binary_fingerprint(source);
    project.source_sha256 = peelf::sha256_hex(source);
    project.saved_unix_ms = next_project_timestamp_ms();

    project.annotations.clear();
    for (const auto& [address, name] : workspace.labels()) {
        if (!name.empty()) project.annotations[address].name = name;
    }
    for (const auto& [address, comment] : workspace.comments()) {
        if (!comment.empty()) project.annotations[address].comment = comment;
    }

    // Scripts can change VA labels. File offsets and analyst metadata are project-owned.
    std::map<std::uint64_t, std::size_t> by_va;
    for (std::size_t i = 0; i < project.bookmarks.size(); ++i) {
        const auto& bookmark = project.bookmarks[i];
        if (!bookmark.is_file_offset) by_va[bookmark.address] = i;
    }
    for (const auto& bookmark : workspace.bookmarks()) {
        const auto existing = by_va.find(bookmark.virtual_address);
        if (existing != by_va.end()) {
            project.bookmarks[existing->second].label = bookmark.label;
        } else {
            project.bookmarks.push_back(Bookmark{
                .address = bookmark.virtual_address,
                .is_file_offset = false,
                .label = bookmark.label,
                .category = "Script",
                .note = {},
            });
        }
    }
}

} // namespace

peelf::Result<HeadlessScriptRunReport> run_headless_script(
    const HeadlessScriptCliOptions& options, peelf::ScriptExecutor& execute) {
    if (options.binary_path.empty()) {
        return peelf::make_error("No input binary path specified for --script");
    }
    if (options.script_path.empty()) {
        return peelf::make_error("No Lua script path specified for --script");
    }
    if (options.limits.wall_clock_timeout <= std::chrono::milliseconds::zero()) {
        return peelf::make_error("Lua script wall-clock timeout must be positive");
    }

    auto script_bytes = read_binary_file(options.script_path);
    if (!script_bytes.has_value()) {
        return peelf::make_error(
            std::format("Failed to open Lua script '{}': {}",
                        options.script_path.string(),
                        script_bytes.error().message));
    }
    const std::string script_source(
        reinterpret_cast<const char*>(script_bytes->data()), script_bytes->size());
    const std::string chunk_name = "@" + options.script_path.filename().string();

    auto raw_bytes = read_binary_file(options.binary_path);
    if (!raw_bytes.has_value()) {
        return std::unexpected(raw_bytes.error());
    }

    HeadlessScriptRunReport report{};
    report.binary_path = options.binary_path;
    report.script_path = options.script_path;
    report.allow_mutations = options.allow_mutations;

    // Offline crash dump support (strictly read-only).
    if (peelf::is_crash_dump_bytes(*raw_bytes)) {
        if (options.output_binary_path.has_value() || options.project_path.has_value()) {
            return peelf::make_error(
                "--output-binary and --project are only supported for static binary images");
        }
        auto dump = peelf::open_crash_dump_bytes(std::move(*raw_bytes), options.binary_path);
        if (!dump.has_value()) {
            return std::unexpected(dump.error());
        }
        std::unique_ptr<peelf::IBinaryImage> hydrated{};
        const auto regs = (*dump)->memory_regions();
        const auto mods = (*dump)->modules();
        if (regs.has_value() && mods.has_value() && !mods->empty()) {
            if (auto mod_img = peelf::load_live_module_image(**dump, (*mods)[0], *regs);
                mod_img.has_value()) {
                hydrated = std::move(*mod_img);
            }
        }
        peelf::ScriptContext ctx{};
        ctx.image = hydrated.get();
        ctx.live_session = dump->get();
        ctx.crash_dump = dump->get();
        ctx.allow_mutations = false;
        ctx.is_read_only = true;
        report.execution = execute(
            script_source, ctx, options.limits, {}, chunk_name);
        return report;
    }

    auto open_opts = parse_slice_selector_options(options.slice_selector);
    if (!open_opts.has_value()) {
        return std::unexpected(open_opts.error());
    }

    AnalysisProject project{};
    std::error_code fs_ec{};
    if (options.project_path.has_value() &&
        std::filesystem::exists(*options.project_path, fs_ec) && !fs_ec) {
        auto loaded_proj = load_script_project(
            *options.project_path, *raw_bytes, options.allow_modified_binary);
        if (!loaded_proj.has_value()) {
            return std::unexpected(loaded_proj.error());
        }
        project = std::move(*loaded_proj);
    }

    std::vector<std::uint8_t> effective_initial_bytes = *raw_bytes;
    for (const peelf::PatchInterval& iv : project.patches) {
        if (iv.offset <= effective_initial_bytes.size() &&
            iv.patched.size() <= effective_initial_bytes.size() - iv.offset) {
            std::copy(iv.patched.begin(),
                      iv.patched.end(),
                      effective_initial_bytes.begin() + static_cast<std::ptrdiff_t>(iv.offset));
        }
    }

    peelf::BinaryContainerInfo cinfo{};
    if (auto inspected = peelf::inspect_binary_container(effective_initial_bytes);
        inspected.has_value()) {
        cinfo = std::move(*inspected);
    }

    auto parsed_image = peelf::open_binary_image(effective_initial_bytes, *open_opts);
    if (!parsed_image.has_value()) {
        return peelf::make_error(std::format(
            "Failed to parse '{}': {}",
            options.binary_path.string(),
            parsed_image.error().message));
    }

    report.selected_slice_index = (*parsed_image)->container_slice_index();
    if (report.selected_slice_index < cinfo.slices.size()) {
        report.selected_slice_arch = cinfo.slices[report.selected_slice_index].arch_name;
    } else {
        report.selected_slice_arch =
            std::string(peelf::to_string((*parsed_image)->architecture()));
    }

    std::optional<peelf::PagedBinaryImage> paged_img{};
    if (options.allow_mutations || !project.patches.empty()) {
        auto opened_paged = peelf::PagedBinaryImage::open(options.binary_path);
        if (!opened_paged.has_value()) {
            return peelf::make_error(std::format(
                "Failed to open paged image for '{}': {}",
                options.binary_path.string(),
                opened_paged.error().message));
        }
        if (opened_paged->size() != raw_bytes->size()) {
            return peelf::make_error(std::format(
                "Target binary '{}' changed size on disk before script execution",
                options.binary_path.string()));
        }
        if (!project.patches.empty()) {
            auto seed_tx = opened_paged->begin_transaction("Seed project patches");
            for (const peelf::PatchInterval& iv : project.patches) {
                if (!options.allow_modified_binary) {
                    auto orig_disk = opened_paged->read_original(iv.offset, iv.original.size());
                    if (!orig_disk.has_value()) {
                        return std::unexpected(orig_disk.error());
                    }
                    if (!std::ranges::equal(*orig_disk, iv.original)) {
                        return peelf::make_error(std::format(
                            "Saved patch original bytes at offset 0x{:x} do not match target binary",
                            iv.offset));
                    }
                }
                if (auto wr = seed_tx.write(iv.offset, iv.patched); !wr.has_value()) {
                    return std::unexpected(wr.error());
                }
            }
            if (auto cm = seed_tx.commit(); !cm.has_value()) {
                return std::unexpected(cm.error());
            }
        }
        paged_img = std::move(*opened_paged);
    }

    auto workspace = workspace_for_script(project);
    peelf::ScriptContext ctx{};
    ctx.image = parsed_image->get();
    ctx.raw_bytes = effective_initial_bytes;
    ctx.paged_image = (options.allow_mutations && paged_img.has_value())
                          ? &*paged_img
                          : nullptr;
    ctx.workspace = &workspace;
    ctx.allow_mutations = options.allow_mutations;
    ctx.is_read_only = !options.allow_mutations;

    report.execution = execute(
        script_source, ctx, options.limits, {}, chunk_name);

    if (options.allow_mutations && report.execution.ok && report.execution.committed) {
        if (options.output_binary_path.has_value()) {
            if (!paged_img.has_value()) {
                return peelf::make_error("Internal error: missing editable image for --output-binary");
            }
            if (auto wr = paged_img->write_effective_to(*options.output_binary_path, true);
                !wr.has_value()) {
                return peelf::make_error(std::format(
                    "Failed to write patched binary '{}': {}",
                    options.output_binary_path->string(),
                    wr.error().message));
            }
            report.output_binary_written = true;
        }
        if (options.project_path.has_value()) {
            if (paged_img.has_value()) {
                project.patches = paged_img->changed_intervals();
            }
            update_script_project(project, workspace, options.binary_path, *options.project_path, *raw_bytes);
            auto encoded = encode_project_for_save(project);
            if (!encoded) return std::unexpected(encoded.error());
            if (auto wr = write_analysis_file(*options.project_path, encoded->text);
                !wr.has_value()) {
                return std::unexpected(wr.error());
            }
            report.project_written = true;
        }
    }

    return report;
}

// ---------------------------------------------------------------------------
// Headless Code-Flow Graph Export (--graph entry|fanout|cfg)
// ---------------------------------------------------------------------------

namespace {

[[nodiscard]] std::string_view strip_elf_symbol_version(std::string_view sym) noexcept {
    if (sym.empty() || sym.front() == '?') {
        return sym;
    }
    const std::size_t at = sym.find('@');
    if (at != std::string_view::npos && at > 0u) {
        return sym.substr(0u, at);
    }
    return sym;
}

struct DemangledNameParts {
    std::string qualified{};
    std::string unqualified{};
};

[[nodiscard]] DemangledNameParts split_demangled_function_parts(std::string_view text) {
    std::string_view work = strip_elf_symbol_version(text);
    int angle_depth = 0;
    std::size_t paren_pos = std::string_view::npos;
    for (std::size_t i = 0u; i < work.size(); ++i) {
        const char ch = work[i];
        if (ch == '<') {
            ++angle_depth;
        } else if (ch == '>' && angle_depth > 0) {
            --angle_depth;
        } else if (ch == '(' && angle_depth == 0) {
            paren_pos = i;
            break;
        }
    }
    if (paren_pos != std::string_view::npos) {
        work = work.substr(0u, paren_pos);
    }
    while (!work.empty() && std::isspace(static_cast<unsigned char>(work.back())) != 0) {
        work.remove_suffix(1u);
    }
    angle_depth = 0;
    std::size_t last_space = std::string_view::npos;
    for (std::size_t i = 0u; i < work.size(); ++i) {
        const char ch = work[i];
        if (ch == '<') {
            ++angle_depth;
        } else if (ch == '>' && angle_depth > 0) {
            --angle_depth;
        } else if ((std::isspace(static_cast<unsigned char>(ch)) != 0 || ch == '*' || ch == '&') &&
                   angle_depth == 0) {
            if (work.substr(0u, i).ends_with("operator")) {
                continue;
            }
            last_space = i;
        }
    }
    if (last_space != std::string_view::npos && (last_space + 1u) < work.size()) {
        work = work.substr(last_space + 1u);
    }

    std::string qualified(work);
    angle_depth = 0;
    std::size_t tmpl_pos = std::string::npos;
    for (std::size_t i = 0u; i < qualified.size(); ++i) {
        if (qualified[i] == '<') {
            if (angle_depth == 0) tmpl_pos = i;
            ++angle_depth;
        } else if (qualified[i] == '>' && angle_depth > 0) {
            --angle_depth;
        }
    }
    std::string qualified_no_tmpl =
        (tmpl_pos != std::string::npos && tmpl_pos > 0u) ? qualified.substr(0u, tmpl_pos) : qualified;

    std::string unqualified = qualified_no_tmpl;
    if (const std::size_t sep = unqualified.rfind("::"); sep != std::string::npos) {
        unqualified = unqualified.substr(sep + 2u);
    }
    return DemangledNameParts{
        .qualified = std::move(qualified_no_tmpl),
        .unqualified = std::move(unqualified),
    };
}

[[nodiscard]] int score_symbol_record(
    const peelf::IBinaryImage& image,
    const SymbolRecord& rec) noexcept {
    int score = 0;
    if (rec.virtual_address.has_value() && *rec.virtual_address != 0u) score += 80;
    if (symbol_has_code(image, rec)) score += 100;
    if (!rec.external && rec.source != SymbolSource::Import) score += 40;
    if (rec.function.value_or(false)) score += 20;
    if (rec.size > 0u) score += 15;
    if (!rec.demangled_name.empty()) score += 5;
    if (!rec.dynamic) score += 3;
    return score;
}

[[nodiscard]] SymbolRecord enrich_symbol_display(const SymbolRecord& rec) {
    SymbolRecord copy = rec;
    if (copy.demangled_name.empty() && !copy.raw_name.empty()) {
        copy.demangled_name = peelf::demangle_symbol(copy.raw_name).demangled;
    } else if (copy.demangled_name.empty() && !copy.name.empty()) {
        copy.demangled_name = peelf::demangle_symbol(copy.name).demangled;
    }
    if (!copy.demangled_name.empty()) {
        copy.name = copy.demangled_name;
    }
    return copy;
}

[[nodiscard]] std::vector<SymbolRecord> deduplicate_candidates_by_va(
    const peelf::IBinaryImage& image,
    const std::vector<const SymbolRecord*>& matches) {
    std::vector<SymbolRecord> out{};
    std::map<std::string, std::size_t> key_to_idx{};
    for (const SymbolRecord* ptr : matches) {
        if (ptr == nullptr) continue;
        const std::string key =
            (ptr->virtual_address.has_value() && *ptr->virtual_address != 0u)
                ? std::format("va:{:X}", *ptr->virtual_address)
                : std::format("sym:{}", !ptr->raw_name.empty() ? ptr->raw_name : ptr->name);
        const auto it = key_to_idx.find(key);
        if (it == key_to_idx.end()) {
            key_to_idx.emplace(key, out.size());
            out.push_back(enrich_symbol_display(*ptr));
        } else {
            SymbolRecord& existing = out[it->second];
            if (score_symbol_record(image, *ptr) > score_symbol_record(image, existing)) {
                SymbolRecord best = enrich_symbol_display(*ptr);
                if (best.size == 0u && existing.size > 0u) best.size = existing.size;
                existing = std::move(best);
            } else if (existing.size == 0u && ptr->size > 0u) {
                existing.size = ptr->size;
            }
        }
    }
    return out;
}

[[nodiscard]] bool address_in_executable_region(
    const peelf::IBinaryImage& image,
    std::uint64_t file_offset) noexcept {
    for (const auto& sec : image.sections()) {
        if (sec.executable && file_offset >= sec.file_offset &&
            (file_offset - sec.file_offset) < sec.file_size) {
            return true;
        }
    }
    for (const auto& seg : image.segments()) {
        if (seg.executable && file_offset >= seg.file_offset &&
            (file_offset - seg.file_offset) < seg.file_size) {
            return true;
        }
    }
    return false;
}

[[nodiscard]] std::string format_ambiguous_candidates(
    std::string_view query,
    const std::vector<SymbolRecord>& candidates) {
    std::string msg = std::format("Ambiguous --symbol '{}' matches {} functions: ",
                                  query,
                                  candidates.size());
    const std::size_t limit = std::min<std::size_t>(candidates.size(), 6u);
    for (std::size_t i = 0u; i < limit; ++i) {
        if (i > 0u) msg += ", ";
        const SymbolRecord& c = candidates[i];
        if (c.virtual_address.has_value()) {
            msg += std::format("'{}' (0x{:X})", c.display_name(true), *c.virtual_address);
        } else {
            msg += std::format("'{}'", c.display_name(true));
        }
    }
    if (candidates.size() > limit) {
        msg += ", ...";
    }
    return msg;
}
[[nodiscard]] peelf::Result<SymbolRecord> resolve_headless_graph_symbol(
    const peelf::IBinaryImage& image,
    const SymbolIndex& symbol_index,
    std::string_view query,
    bool require_code,
    const std::filesystem::path& binary_path) {
    if (query.empty()) {
        return peelf::make_error("--symbol must not be empty");
    }

    if (query.starts_with("0x") || query.starts_with("0X")) {
        const std::string_view hex_digits = query.substr(2u);
        std::uint64_t va = 0u;
        const auto [ptr, ec] =
            std::from_chars(hex_digits.data(), hex_digits.data() + hex_digits.size(), va, 16);
        if (hex_digits.empty() || ec != std::errc{} || ptr != hex_digits.data() + hex_digits.size()) {
            return peelf::make_error(std::format("Invalid hex address for --symbol: '{}'", query));
        }
        std::vector<const SymbolRecord*> exact_va{};
        for (const SymbolRecord& rec : symbol_index.records()) {
            if (rec.virtual_address.has_value() && *rec.virtual_address == va) {
                exact_va.push_back(&rec);
            }
        }
        if (!exact_va.empty()) {
            auto dedup = deduplicate_candidates_by_va(image, exact_va);
            return dedup.front();
        }
        if (const SymbolRecord* containing = symbol_index.find_containing_address(va)) {
            if (containing->virtual_address.has_value() && *containing->virtual_address == va) {
                return enrich_symbol_display(*containing);
            }
        }
        if (const auto mapped = image.virtual_address_to_file_offset(va);
            mapped.has_value() && address_in_executable_region(image, *mapped)) {
            const std::string synth_name = std::format("sub_{:X}", va);
            return SymbolRecord{
                .name = synth_name,
                .raw_name = synth_name,
                .demangled_name = {},
                .source = SymbolSource::ImageSymbol,
                .source_index = 0u,
                .virtual_address = va,
                .file_offset = *mapped,
                .size = 0u,
                .function = true,
            };
        }
        if (const SymbolRecord* containing = symbol_index.find_containing_address(va)) {
            return enrich_symbol_display(*containing);
        }
        return peelf::make_error(std::format(
            "Address 0x{:X} does not map to a symbol or executable region in '{}'",
            va,
            binary_path.string()));
    }

    const auto filter_preferred = [&](const std::vector<const SymbolRecord*>& raw) {
        std::vector<const SymbolRecord*> code_only{};
        for (const SymbolRecord* r : raw) {
            if (r != nullptr && symbol_has_code(image, *r)) {
                code_only.push_back(r);
            }
        }
        if (!code_only.empty()) {
            return deduplicate_candidates_by_va(image, code_only);
        }
        if (require_code) {
            return std::vector<SymbolRecord>{};
        }
        return deduplicate_candidates_by_va(image, raw);
    };

    {
        std::vector<const SymbolRecord*> exact{};
        for (const SymbolRecord& rec : symbol_index.records()) {
            const std::string_view raw = !rec.raw_name.empty() ? std::string_view{rec.raw_name}
                                                               : std::string_view{rec.name};
            const std::string demangled = !rec.demangled_name.empty()
                                              ? rec.demangled_name
                                              : peelf::demangle_symbol(raw).demangled;
            if (rec.name == query || rec.raw_name == query ||
                strip_elf_symbol_version(rec.name) == query ||
                strip_elf_symbol_version(raw) == query ||
                (!demangled.empty() && demangled == query)) {
                exact.push_back(&rec);
            }
        }
        auto preferred = filter_preferred(exact);
        if (preferred.size() == 1u) {
            return preferred.front();
        }
        if (preferred.size() > 1u) {
            std::ranges::sort(preferred, [&](const SymbolRecord& a, const SymbolRecord& b) {
                return score_symbol_record(image, a) > score_symbol_record(image, b);
            });
            return preferred.front();
        }
        if (!exact.empty() && require_code) {
            return peelf::make_error(std::format(
                "Symbol '{}' in '{}' is an external/non-code symbol without a function body",
                query,
                binary_path.string()));
        }
    }

    {
        std::vector<const SymbolRecord*> base_matches{};
        for (const SymbolRecord& rec : symbol_index.records()) {
            const std::string_view raw = !rec.raw_name.empty() ? std::string_view{rec.raw_name}
                                                               : std::string_view{rec.name};
            const std::string demangled = !rec.demangled_name.empty()
                                              ? rec.demangled_name
                                              : peelf::demangle_symbol(raw).demangled;
            const std::string_view target_str =
                !demangled.empty() ? std::string_view{demangled} : std::string_view{rec.name};
            const DemangledNameParts parts = split_demangled_function_parts(target_str);
            if (parts.qualified == query || parts.unqualified == query) {
                base_matches.push_back(&rec);
            }
        }
        auto preferred = filter_preferred(base_matches);
        if (preferred.size() == 1u) {
            return preferred.front();
        }
        if (preferred.size() > 1u) {
            return peelf::make_error(format_ambiguous_candidates(query, preferred));
        }
    }

    {
        std::vector<const SymbolRecord*> sub_matches{};
        for (const SymbolRecord& rec : symbol_index.records()) {
            const std::string_view raw = !rec.raw_name.empty() ? std::string_view{rec.raw_name}
                                                               : std::string_view{rec.name};
            const std::string demangled = !rec.demangled_name.empty()
                                              ? rec.demangled_name
                                              : peelf::demangle_symbol(raw).demangled;
            if (symbol_name_matches(rec.name, query) ||
                (!rec.raw_name.empty() && symbol_name_matches(rec.raw_name, query)) ||
                (!demangled.empty() && symbol_name_matches(demangled, query))) {
                sub_matches.push_back(&rec);
            }
        }
        auto preferred = filter_preferred(sub_matches);
        if (preferred.size() == 1u) {
            return preferred.front();
        }
        if (preferred.size() > 1u) {
            return peelf::make_error(format_ambiguous_candidates(query, preferred));
        }
    }

    return peelf::make_error(std::format(
        "Symbol '{}' not found in '{}'", query, binary_path.string()));
}



[[nodiscard]] std::string canonical_node_key(const CallGraphNode& node) {
    if (node.symbol.has_value() && !node.symbol->name.empty() &&
        (node.kind == CallGraphNodeKind::External || node.kind == CallGraphNodeKind::Import)) {
        return "ext:" + std::string(strip_elf_symbol_version(node.symbol->name));
    }
    if (node.bytes.start.virtual_address.has_value() && *node.bytes.start.virtual_address != 0u) {
        return std::format("va:{:X}", *node.bytes.start.virtual_address);
    }
    if (node.symbol.has_value() && !node.symbol->name.empty()) {
        return "sym:" + node.symbol->name;
    }
    return "lbl:" + node.label;
}

[[nodiscard]] CallGraphNode make_symbol_graph_node(
    const SymbolRecord& sym,
    std::string id) {
    const SymbolRecord enriched = enrich_symbol_display(sym);
    const bool external = enriched.external || enriched.source == SymbolSource::Import;
    return CallGraphNode{
        .id = std::move(id),
        .label = enriched.display_name(true),
        .kind = external ? CallGraphNodeKind::Import : CallGraphNodeKind::Function,
        .bytes = GraphByteRange{
            .start = GraphAddress{
                .virtual_address = enriched.virtual_address,
                .file_offset = enriched.file_offset,
            },
            .size = enriched.size,
        },
        .symbol = GraphSymbolRef{
            .name = !enriched.raw_name.empty() ? enriched.raw_name : enriched.name,
            .demangled_name = enriched.demangled_name,
            .symbol_index = enriched.source_index,
            .dynamic = enriched.dynamic,
        },
    };
}

void add_unique_edge(CallGraph& graph, CallGraphEdge edge) {
    const bool exists = std::ranges::any_of(graph.edges, [&](const CallGraphEdge& e) {
        return e.from_node_id == edge.from_node_id &&
               e.to_node_id == edge.to_node_id &&
               e.kind == edge.kind &&
               e.label == edge.label;
    });
    if (!exists) {
        graph.edges.push_back(std::move(edge));
    }
}

void trim_graph_to_max_nodes(CallGraph& graph, std::size_t max_nodes) {
    if (graph.nodes.size() <= max_nodes) {
        return;
    }
    graph.nodes.resize(max_nodes);
    std::set<std::string> keep{};
    for (const CallGraphNode& n : graph.nodes) {
        keep.insert(n.id);
    }
    std::erase_if(graph.edges, [&](const CallGraphEdge& e) {
        return !keep.contains(e.from_node_id) || !keep.contains(e.to_node_id);
    });
}
void expand_callees_bfs(
    const peelf::IBinaryImage& image,
    std::span<const std::uint8_t> raw_bytes,
    const SymbolIndex& symbol_index,
    CallGraph& graph,
    std::map<std::string, std::string>& key_to_node_id,
    std::deque<std::tuple<std::string, SymbolRecord, std::size_t>>& queue,
    std::size_t max_depth,
    std::size_t max_nodes) {
    std::set<std::string> expanded_node_ids{};
    std::size_t next_id = 0u;

    while (!queue.empty()) {
        auto [from_id, cur_sym, cur_depth] = std::move(queue.front());
        queue.pop_front();
        if (cur_depth >= max_depth || !expanded_node_ids.insert(from_id).second) {
            continue;
        }
        if (!symbol_has_code(image, cur_sym)) {
            continue;
        }

        const CallGraph step =
            build_symbol_fanout_call_graph(image, raw_bytes, symbol_index, cur_sym);
        std::map<std::string, const CallGraphNode*> step_nodes{};
        for (const CallGraphNode& n : step.nodes) {
            step_nodes.emplace(n.id, &n);
        }

        for (const CallGraphEdge& e : step.edges) {
            if (e.from_node_id != "root" || e.to_node_id == "no_calls") {
                continue;
            }
            const auto nit = step_nodes.find(e.to_node_id);
            if (nit == step_nodes.end()) {
                continue;
            }
            CallGraphNode cand = *nit->second;
            if (cand.symbol.has_value() && !cand.symbol->demangled_name.empty()) {
                cand.label = cand.symbol->demangled_name;
            } else if (cand.symbol.has_value() && !cand.symbol->name.empty()) {
                const std::string dem = peelf::demangle_symbol(cand.symbol->name).demangled;
                if (!dem.empty()) {
                    cand.symbol->demangled_name = dem;
                    cand.label = dem;
                }
            }

            const std::string key = canonical_node_key(cand);
            std::string target_id{};
            if (const auto kit = key_to_node_id.find(key); kit != key_to_node_id.end()) {
                target_id = kit->second;
            } else {
                if (graph.nodes.size() >= max_nodes) {
                    continue;
                }
                target_id = std::format("fn_{}", next_id++);
                cand.id = target_id;
                key_to_node_id.emplace(key, target_id);
                graph.nodes.push_back(std::move(cand));
            }

            add_unique_edge(graph, CallGraphEdge{
                .from_node_id = from_id,
                .to_node_id = target_id,
                .kind = e.kind,
                .label = e.label,
            });

            if ((cur_depth + 1u) < max_depth) {
                const CallGraphNode& placed = *std::ranges::find_if(
                    graph.nodes, [&](const CallGraphNode& n) { return n.id == target_id; });
                if (placed.bytes.start.virtual_address.has_value()) {
                    const std::uint64_t callee_va = *placed.bytes.start.virtual_address;
                    std::vector<const SymbolRecord*> va_recs{};
                    for (const SymbolRecord& r : symbol_index.records()) {
                        if (r.virtual_address.has_value() && *r.virtual_address == callee_va &&
                            symbol_has_code(image, r)) {
                            va_recs.push_back(&r);
                        }
                    }
                    auto best = deduplicate_candidates_by_va(image, va_recs);
                    if (!best.empty()) {
                        queue.emplace_back(target_id, std::move(best.front()), cur_depth + 1u);
                    }
                }
            }
        }
    }
}

[[nodiscard]] std::string read_env_var(const char* name) {
#ifdef _WIN32
    char* value = nullptr;
    std::size_t len = 0u;
    if (_dupenv_s(&value, &len, name) != 0 || value == nullptr) {
        return {};
    }
    std::string out(value);
    std::free(value);
    return out;
#else
    const char* value = std::getenv(name);
    return value != nullptr ? std::string(value) : std::string{};
#endif
}

[[nodiscard]] std::optional<std::filesystem::path> find_executable_in_path(
    std::string_view exe_name) {
    if (exe_name.empty()) {
        return std::nullopt;
    }
    std::filesystem::path direct(exe_name);
    std::error_code ec{};
    if (direct.has_parent_path() || direct.is_absolute()) {
        if (std::filesystem::is_regular_file(direct, ec) && !ec) {
            return direct;
        }
        return std::nullopt;
    }

    const std::string raw_path = read_env_var("PATH");
    if (!raw_path.empty()) {
#ifdef _WIN32
        constexpr char kPathSep = ';';
#else
        constexpr char kPathSep = ':';
#endif
        std::string_view rem(raw_path);
        while (!rem.empty()) {
            const std::size_t pos = rem.find(kPathSep);
            const std::string_view dir =
                (pos == std::string_view::npos) ? rem : rem.substr(0u, pos);
            if (!dir.empty()) {
                std::filesystem::path cand = std::filesystem::path(dir) / direct;
                if (std::filesystem::is_regular_file(cand, ec) && !ec) {
                    return cand;
                }
#ifdef _WIN32
                if (!cand.has_extension()) {
                    std::filesystem::path cand_exe = cand;
                    cand_exe += ".exe";
                    if (std::filesystem::is_regular_file(cand_exe, ec) && !ec) {
                        return cand_exe;
                    }
                }
#endif
            }
            if (pos == std::string_view::npos) {
                break;
            }
            rem.remove_prefix(pos + 1u);
        }
    }

#if defined(PEELF_GRAPHVIZ_DOT_AVAILABLE) && PEELF_GRAPHVIZ_DOT_AVAILABLE
    std::filesystem::path baked(PEELF_GRAPHVIZ_DOT_EXECUTABLE);
    if (std::filesystem::is_regular_file(baked, ec) && !ec) {
        return baked;
    }
#endif
    return std::nullopt;
}

class HeadlessDotProcessRunner final : public IProcessRunner {
public:
    explicit HeadlessDotProcessRunner(std::filesystem::path resolved_dot)
        : resolved_dot_(std::move(resolved_dot)) {}

    [[nodiscard]] GraphRenderResult run(
        std::string_view /*executable*/,
        std::span<const std::string> arguments) const override {
        peelf::SubprocessOptions opts{};
        opts.timeout = std::chrono::milliseconds{30000};
        opts.search_path = false;
        const peelf::SubprocessResult sub =
            peelf::run_subprocess_bounded(resolved_dot_, arguments, opts);
        if (sub.timed_out) {
            return GraphRenderResult{
                .success = false,
                .exit_code = -1,
                .diagnostic = "Graphviz 'dot' timed out",
            };
        }
        if (!sub.launched) {
            return GraphRenderResult{
                .success = false,
                .exit_code = -1,
                .diagnostic = sub.launch_error.empty()
                                  ? "Failed to launch Graphviz 'dot'"
                                  : sub.launch_error,
            };
        }
        if (sub.exit_code != 0) {
            std::string diag = sub.stderr_text;
            while (!diag.empty() && (diag.back() == '\n' || diag.back() == '\r')) {
                diag.pop_back();
            }
            return GraphRenderResult{
                .success = false,
                .exit_code = static_cast<std::int32_t>(sub.exit_code),
                .diagnostic = diag.empty() ? "Graphviz 'dot' exited with error" : std::move(diag),
            };
        }
        return GraphRenderResult{.success = true, .exit_code = 0, .diagnostic = {}};
    }

private:
    std::filesystem::path resolved_dot_{};
};

} // namespace

HeadlessGraphFormat resolve_headless_graph_format(const HeadlessOptions& options) noexcept {
    if (options.graph_format.has_value()) {
        return *options.graph_format;
    }
    if (options.output_path.has_value()) {
        std::string ext = lower_ascii(options.output_path->extension().string());
        if (ext == ".dot" || ext == ".gv") return HeadlessGraphFormat::Dot;
        if (ext == ".svg") return HeadlessGraphFormat::Svg;
        if (ext == ".png") return HeadlessGraphFormat::Png;
        if (ext == ".json") return HeadlessGraphFormat::Json;
        return HeadlessGraphFormat::Svg;
    }
    return HeadlessGraphFormat::Dot;
}
namespace {

[[nodiscard]] peelf::Result<HeadlessGraphRunReport> build_single_graph_on_session(
    const BinaryDissectionSession& session,
    HeadlessGraphKind graph_kind,
    const std::optional<std::string>& symbol_query,
    std::size_t graph_depth,
    std::size_t graph_max_nodes) {
    if ((graph_kind == HeadlessGraphKind::Fanout || graph_kind == HeadlessGraphKind::Cfg) &&
        (!symbol_query.has_value() || symbol_query->empty())) {
        return peelf::make_error(std::format(
            "--symbol <name-or-va> is required for --graph {}", to_string(graph_kind)));
    }

    const peelf::IBinaryImage& image = session.image();
    const std::span<const std::uint8_t> raw_bytes = session.raw_bytes();
    const SymbolIndex& symbol_index = session.symbol_index();
    const std::filesystem::path& binary_path = session.binary_path();

    HeadlessGraphRunReport report{};
    report.kind = graph_kind;

    if (graph_kind == HeadlessGraphKind::Entry) {
        CallGraph graph = build_entry_call_graph(image, symbol_index);
        report.root = peelf::format_hex(image.entry_point());
        for (const CallGraphNode& n : graph.nodes) {
            if (n.id == "user_entry" || n.id == "entry_symbol") {
                report.root = n.label.empty() ? n.id : n.label;
                if (n.id == "user_entry") break;
            }
        }

        if (graph_depth > 1u && graph.nodes.size() < graph_max_nodes) {
            std::map<std::string, std::string> key_to_id{};
            std::deque<std::tuple<std::string, SymbolRecord, std::size_t>> queue{};
            for (const CallGraphNode& n : graph.nodes) {
                key_to_id.emplace(canonical_node_key(n), n.id);
            }
            for (const CallGraphNode& n : graph.nodes) {
                if ((n.id == "user_entry" || n.id == "entry_symbol") &&
                    n.bytes.start.virtual_address.has_value()) {
                    const std::uint64_t va = *n.bytes.start.virtual_address;
                    std::vector<const SymbolRecord*> recs{};
                    for (const SymbolRecord& r : symbol_index.records()) {
                        if (r.virtual_address.has_value() && *r.virtual_address == va &&
                            symbol_has_code(image, r)) {
                            recs.push_back(&r);
                        }
                    }
                    auto best = deduplicate_candidates_by_va(image, recs);
                    if (!best.empty()) {
                        queue.emplace_back(n.id, std::move(best.front()), 0u);
                    }
                }
            }
            expand_callees_bfs(
                image, raw_bytes, symbol_index, graph, key_to_id, queue, graph_depth, graph_max_nodes);
        }
        trim_graph_to_max_nodes(graph, graph_max_nodes);
        session.hydrate_call_graph_source_lines(graph);
        report.graph = std::move(graph);
        return report;
    }

    if (graph_kind == HeadlessGraphKind::Fanout) {
        auto root_sym = resolve_headless_graph_symbol(
            image, symbol_index, *symbol_query, false, binary_path);
        if (!root_sym.has_value()) return std::unexpected(root_sym.error());
        const std::string root_label = root_sym->display_name(true);
        report.root = root_label;

        CallGraph graph{};
        graph.id = "symbol_fanout";
        graph.label = root_label + " fan-out";
        graph.architecture = image.architecture();
        graph.endianness = image.endianness();

        CallGraphNode root_node = make_symbol_graph_node(*root_sym, "root");
        std::map<std::string, std::string> key_to_id{};
        key_to_id.emplace(canonical_node_key(root_node), "root");
        graph.nodes.push_back(std::move(root_node));

        if (root_sym->virtual_address.has_value() && graph.nodes.size() < graph_max_nodes) {
            const std::uint64_t target_va = *root_sym->virtual_address;
            std::vector<const SymbolRecord*> code_ptrs{};
            code_ptrs.reserve(symbol_index.records().size());
            for (const SymbolRecord& r : symbol_index.records()) {
                if (r.virtual_address.has_value() && *r.virtual_address != target_va &&
                    symbol_has_code(image, r) && r.size <= 32768u) {
                    code_ptrs.push_back(&r);
                }
            }
            auto candidates = deduplicate_candidates_by_va(image, code_ptrs);
            std::ranges::sort(candidates, [&](const SymbolRecord& a, const SymbolRecord& b) {
                const std::uint64_t va_a = a.virtual_address.value_or(0u);
                const std::uint64_t va_b = b.virtual_address.value_or(0u);
                const std::uint64_t da = (va_a > target_va) ? (va_a - target_va) : (target_va - va_a);
                const std::uint64_t db = (va_b > target_va) ? (va_b - target_va) : (target_va - va_b);
                return da < db;
            });
            const std::size_t max_scan = std::min<std::size_t>(candidates.size(), 256u);
            std::size_t caller_idx = 0u;
            for (std::size_t i = 0u; i < max_scan && graph.nodes.size() < graph_max_nodes; ++i) {
                const SymbolRecord& cand = candidates[i];
                const CallGraph cand_fanout =
                    build_symbol_fanout_call_graph(image, raw_bytes, symbol_index, cand);
                bool calls_root = false;
                for (const CallGraphNode& n : cand_fanout.nodes) {
                    if (n.id != "root" && n.bytes.start.virtual_address.has_value() &&
                        *n.bytes.start.virtual_address == target_va) {
                        calls_root = true;
                        break;
                    }
                }
                if (calls_root) {
                    CallGraphNode caller_node =
                        make_symbol_graph_node(cand, std::format("caller_{}", caller_idx++));
                    const std::string ckey = canonical_node_key(caller_node);
                    std::string cid{};
                    if (const auto it = key_to_id.find(ckey); it != key_to_id.end()) {
                        cid = it->second;
                    } else {
                        cid = caller_node.id;
                        key_to_id.emplace(ckey, cid);
                        graph.nodes.push_back(std::move(caller_node));
                    }
                    add_unique_edge(graph, CallGraphEdge{
                        .from_node_id = cid,
                        .to_node_id = "root",
                        .kind = CallGraphEdgeKind::Call,
                        .label = "caller",
                    });
                }
            }
        }

        std::deque<std::tuple<std::string, SymbolRecord, std::size_t>> queue{};
        queue.emplace_back("root", *root_sym, 0u);
        expand_callees_bfs(
            image, raw_bytes, symbol_index, graph, key_to_id, queue, graph_depth, graph_max_nodes);

        trim_graph_to_max_nodes(graph, graph_max_nodes);
        session.hydrate_call_graph_source_lines(graph);
        report.graph = std::move(graph);
        return report;
    }

    auto root_sym = resolve_headless_graph_symbol(
        image, symbol_index, *symbol_query, true, binary_path);
    if (!root_sym.has_value()) return std::unexpected(root_sym.error());
    const std::string root_label = root_sym->display_name(true);
    report.root = root_label;

    const auto extent =
        discover_function_extent(image, symbol_index, *root_sym, raw_bytes.size(), 65536u);
    if (!extent.has_value() || extent->size == 0u || extent->file_offset >= raw_bytes.size()) {
        return peelf::make_error(std::format(
            "Unable to discover mapped executable bytes for symbol '{}' in '{}'",
            root_label, binary_path.string()));
    }

    const std::size_t slice_len = std::min<std::size_t>(
        static_cast<std::size_t>(extent->size),
        raw_bytes.size() - static_cast<std::size_t>(extent->file_offset));
    const std::span<const std::uint8_t> fn_bytes(
        raw_bytes.data() + static_cast<std::ptrdiff_t>(extent->file_offset), slice_len);

    const GraphByteReader va_reader = [&](std::uint64_t va, std::size_t size) {
        const auto off = image.virtual_address_to_file_offset(va);
        if (!off.has_value() || *off >= raw_bytes.size() || size == 0u) {
            return std::vector<std::uint8_t>{};
        }
        const std::size_t avail = std::min<std::size_t>(
            size, raw_bytes.size() - static_cast<std::size_t>(*off));
        return std::vector<std::uint8_t>(
            raw_bytes.begin() + static_cast<std::ptrdiff_t>(*off),
            raw_bytes.begin() + static_cast<std::ptrdiff_t>(*off + avail));
    };

    const bool thumb = image.architecture() == peelf::Architecture::ARM &&
                       root_sym->virtual_address.has_value() &&
                       ((*root_sym->virtual_address & 1ULL) != 0ULL);

    CallGraph cfg = build_function_cfg_call_graph(
        fn_bytes,
        extent->virtual_address,
        image.architecture(),
        image.endianness(),
        extent->file_offset,
        root_label,
        thumb,
        false,
        va_reader);

    trim_graph_to_max_nodes(cfg, graph_max_nodes);

    std::map<std::string, std::string> callee_key_to_id{};
    std::vector<CallGraphNode> extra_callees{};
    std::size_t callee_counter = 0u;

    for (CallGraphNode& bb : cfg.nodes) {
        if (bb.kind != CallGraphNodeKind::BasicBlock) continue;
        for (GraphInstruction& ins : bb.instructions) {
            const bool is_call =
                ins.mnemonic == "call" || ins.mnemonic == "bl" ||
                ins.mnemonic == "blx" || ins.mnemonic == "jal" || ins.mnemonic == "bal";
            if (!is_call || !ins.branch_target.has_value()) continue;
            const SymbolRecord* target_sym = resolve_call_target_for_address(
                image, raw_bytes, symbol_index, *ins.branch_target);
            if (target_sym == nullptr) continue;
            const SymbolRecord enriched = enrich_symbol_display(*target_sym);
            const std::string& sym_disp = enriched.display_name(true);
            if (!sym_disp.empty()) ins.operands += " ; " + sym_disp;
            CallGraphNode callee_node =
                make_symbol_graph_node(enriched, std::format("call_{}", callee_counter));
            const std::string ckey = canonical_node_key(callee_node);
            std::string cid{};
            if (const auto it = callee_key_to_id.find(ckey); it != callee_key_to_id.end()) {
                cid = it->second;
            } else if ((cfg.nodes.size() + extra_callees.size()) < graph_max_nodes) {
                cid = std::format("call_{}", callee_counter++);
                callee_node.id = cid;
                callee_key_to_id.emplace(ckey, cid);
                extra_callees.push_back(std::move(callee_node));
            }
            if (!cid.empty()) {
                add_unique_edge(cfg, CallGraphEdge{
                    .from_node_id = bb.id,
                    .to_node_id = cid,
                    .kind = CallGraphEdgeKind::Call,
                    .label = "call",
                });
            }
        }
    }
    for (CallGraphNode& c : extra_callees) cfg.nodes.push_back(std::move(c));
    session.hydrate_call_graph_source_lines(cfg);
    report.graph = std::move(cfg);
    return report;
}

} // namespace

peelf::Result<HeadlessGraphRunReport> build_headless_graph(const HeadlessOptions& options) {
    if (options.binary_path.empty()) {
        return peelf::make_error("No input binary path specified for --graph");
    }
    if (options.graph_depth == 0u) {
        return peelf::make_error("--graph-depth must be at least 1");
    }
    if (options.graph_max_nodes == 0u) {
        return peelf::make_error("--graph-max-nodes must be at least 1");
    }
    const HeadlessGraphKind eff_kind =
        !options.graph_kinds.empty() ? options.graph_kinds.front() : options.graph_kind;
    const std::optional<std::string> eff_sym =
        !options.symbols.empty() ? std::optional<std::string>(options.symbols.front()) : options.symbol;
    if ((eff_kind == HeadlessGraphKind::Fanout || eff_kind == HeadlessGraphKind::Cfg) &&
        (!eff_sym.has_value() || eff_sym->empty())) {
        return peelf::make_error(std::format(
            "--symbol <name-or-va> is required for --graph {}", to_string(eff_kind)));
    }

    auto session = BinaryDissectionSession::open(
        options.binary_path, options.slice_selector, options.debug_file_paths);
    if (!session.has_value()) {
        return std::unexpected(session.error());
    }
    return build_single_graph_on_session(
        *session, eff_kind, eff_sym, options.graph_depth, options.graph_max_nodes);
}

peelf::Result<void> export_headless_graph(
    const HeadlessOptions& options,
    std::ostream& stdout_stream,
    const IProcessRunner* runner_override) {
    std::vector<HeadlessGraphKind> eff_kinds = options.graph_kinds;
    if (eff_kinds.empty()) {
        eff_kinds.push_back(options.graph_kind);
    }

    std::vector<std::string> eff_symbols = options.symbols;
    if (eff_symbols.empty() && options.symbol.has_value() && !options.symbol->empty()) {
        eff_symbols.push_back(*options.symbol);
    }
    if (options.symbols_file.has_value()) {
        auto file_syms = parse_symbols_list_file(*options.symbols_file);
        if (!file_syms.has_value()) {
            return std::unexpected(file_syms.error());
        }
        for (std::string& s : *file_syms) {
            eff_symbols.push_back(std::move(s));
        }
    }

    const bool is_batch =
        eff_kinds.size() > 1u || eff_symbols.size() > 1u || options.symbols_file.has_value();

    if (is_batch) {
        if (options.binary_path.empty()) {
            return peelf::make_error("No input binary path specified for --graph");
        }
        if (options.graph_depth == 0u) {
            return peelf::make_error("--graph-depth must be at least 1");
        }
        if (options.graph_max_nodes == 0u) {
            return peelf::make_error("--graph-max-nodes must be at least 1");
        }

        HeadlessGraphFormat batch_fmt = HeadlessGraphFormat::Json;
        if (options.graph_format.has_value()) {
            batch_fmt = *options.graph_format;
        } else if (options.output_path.has_value()) {
            const std::string ext = lower_ascii(options.output_path->extension().string());
            if (ext == ".dot" || ext == ".gv") batch_fmt = HeadlessGraphFormat::Dot;
        }
        if (batch_fmt != HeadlessGraphFormat::Json && batch_fmt != HeadlessGraphFormat::Dot) {
            return peelf::make_error(
                "Batch --graph mode (multiple --graph kinds, multiple --symbol values, or --symbols-file) requires --graph-format json or dot");
        }

        auto session = BinaryDissectionSession::open(
            options.binary_path, options.slice_selector, options.debug_file_paths);
        if (!session.has_value()) {
            return std::unexpected(session.error());
        }

        struct BatchErr {
            HeadlessGraphKind kind{HeadlessGraphKind::Entry};
            std::string symbol{};
            std::string error{};
        };
        std::vector<HeadlessGraphRunReport> built_graphs{};
        std::vector<BatchErr> errors{};

        for (const HeadlessGraphKind k : eff_kinds) {
            if (k == HeadlessGraphKind::Entry) {
                auto g = build_single_graph_on_session(
                    *session, k, std::nullopt, options.graph_depth, options.graph_max_nodes);
                if (g.has_value()) {
                    built_graphs.push_back(std::move(*g));
                } else {
                    errors.push_back(BatchErr{k, {}, g.error().message});
                }
            } else {
                if (eff_symbols.empty()) {
                    errors.push_back(BatchErr{
                        k, {}, std::format("--symbol or --symbols-file is required for --graph {}", to_string(k))});
                    continue;
                }
                for (const std::string& sym_q : eff_symbols) {
                    auto g = build_single_graph_on_session(
                        *session, k, sym_q, options.graph_depth, options.graph_max_nodes);
                    if (g.has_value()) {
                        built_graphs.push_back(std::move(*g));
                    } else {
                        errors.push_back(BatchErr{k, sym_q, g.error().message});
                    }
                }
            }
        }

        std::string payload{};
        if (batch_fmt == HeadlessGraphFormat::Dot) {
            for (std::size_t i = 0u; i < built_graphs.size(); ++i) {
                if (i > 0u) payload += "\n";
                payload += to_dot(built_graphs[i].graph);
            }
        } else {
            payload.reserve(1024u + built_graphs.size() * 1024u);
            payload += "{\n  \"schema\": \"peelf_graph_batch/1\",\n  \"binary\": ";
            append_json_escaped(payload, options.binary_path.generic_string());
            payload += ",\n  \"architecture\": ";
            append_json_escaped(payload, peelf::to_string(session->image().architecture()));
            payload += ",\n  \"graphs\": [";
            for (std::size_t i = 0u; i < built_graphs.size(); ++i) {
                payload += (i == 0u) ? "\n    " : ",\n    ";
                append_headless_graph_json_object(
                    payload, built_graphs[i].kind, built_graphs[i].root, built_graphs[i].graph, "    ");
            }
            if (!built_graphs.empty()) payload += "\n  ";
            payload += "],\n  \"errors\": [";
            for (std::size_t i = 0u; i < errors.size(); ++i) {
                payload += (i == 0u) ? "\n    " : ",\n    ";
                payload += "{ \"kind\": ";
                append_json_escaped(payload, to_string(errors[i].kind));
                payload += ", \"symbol\": ";
                if (!errors[i].symbol.empty()) append_json_escaped(payload, errors[i].symbol);
                else payload += "null";
                payload += ", \"error\": ";
                append_json_escaped(payload, errors[i].error);
                payload += " }";
            }
            if (!errors.empty()) payload += "\n  ";
            payload += "]\n}\n";
        }

        if (options.output_path.has_value()) {
            return peelf::detail::write_text_atomically(*options.output_path, payload, true, true);
        }
        stdout_stream << payload;
        stdout_stream.flush();
        return {};
    }

    const HeadlessGraphFormat fmt = resolve_headless_graph_format(options);

    std::optional<HeadlessDotProcessRunner> default_dot_runner{};
    const IProcessRunner* active_runner = runner_override;
    if ((fmt == HeadlessGraphFormat::Svg || fmt == HeadlessGraphFormat::Png) &&
        active_runner == nullptr) {
        const std::string env_dot = read_env_var("PEELF_DOT_EXECUTABLE");
        const std::string_view dot_query =
            !env_dot.empty() ? std::string_view{env_dot} : std::string_view{"dot"};
        auto resolved_dot = find_executable_in_path(dot_query);
        if (!resolved_dot.has_value()) {
            return peelf::make_error(std::format(
                "Graphviz 'dot' executable ('{}') is not available; install Graphviz or use --graph-format dot|json",
                dot_query));
        }
        default_dot_runner.emplace(std::move(*resolved_dot));
        active_runner = &*default_dot_runner;
    }

    auto built = build_headless_graph(options);
    if (!built.has_value()) {
        return std::unexpected(built.error());
    }

    if (fmt == HeadlessGraphFormat::Dot || fmt == HeadlessGraphFormat::Json) {
        const std::string payload =
            (fmt == HeadlessGraphFormat::Dot)
                ? to_dot(built->graph)
                : format_headless_graph_json(built->kind, built->root, built->graph);
        if (options.output_path.has_value()) {
            return peelf::detail::write_text_atomically(*options.output_path, payload, true, true);
        }
        stdout_stream << payload;
        stdout_stream.flush();
        return {};
    }

    const GraphRenderFormat gv_fmt =
        (fmt == HeadlessGraphFormat::Png) ? GraphRenderFormat::Png : GraphRenderFormat::Svg;

    std::error_code fs_ec{};
    const bool stream_to_stdout = !options.output_path.has_value();
    std::filesystem::path target_path{};
    if (options.output_path.has_value()) {
        target_path = *options.output_path;
        const std::filesystem::path parent = target_path.parent_path();
        if (!parent.empty()) {
            std::filesystem::create_directories(parent, fs_ec);
            if (fs_ec) {
                return peelf::make_error(std::format(
                    "Failed to create parent directory '{}': {}", parent.string(), fs_ec.message()));
            }
        }
    } else {
        static std::atomic<std::uint64_t> seq{0u};
        const std::filesystem::path cwd = std::filesystem::current_path(fs_ec);
        if (fs_ec) {
            return peelf::make_error("Failed to determine working directory for Graphviz output");
        }
        target_path = cwd / std::format(
            ".peelf_graph_{}_{}.{}",
            std::chrono::steady_clock::now().time_since_epoch().count(),
            seq.fetch_add(1u, std::memory_order_relaxed) + 1u,
            to_string(fmt));
    }

    const std::filesystem::path sidecar_dot = target_path.string() + ".dot";
    const GraphRenderResult rendered =
        render_graph_with_graphviz(built->graph, target_path, gv_fmt, *active_runner);
    std::filesystem::remove(sidecar_dot, fs_ec);

    if (!rendered.success) {
        if (stream_to_stdout) std::filesystem::remove(target_path, fs_ec);
        return peelf::make_error(std::format(
            "Graphviz '{}' rendering failed: {}",
            to_string(fmt),
            rendered.diagnostic.empty() ? "unknown error" : rendered.diagnostic));
    }

    if (stream_to_stdout) {
        auto rendered_bytes = read_binary_file(target_path);
        std::filesystem::remove(target_path, fs_ec);
        if (!rendered_bytes.has_value()) return std::unexpected(rendered_bytes.error());
        stdout_stream.write(
            reinterpret_cast<const char*>(rendered_bytes->data()),
            static_cast<std::streamsize>(rendered_bytes->size()));
        stdout_stream.flush();
    }
    return {};
}

} // namespace viewer
