// SPDX-License-Identifier: BSD-2-Clause
#include <peelf/analysis/dissection/binary_dissection.hpp>

#include <peelf/analysis/decompile/structured_decompiler.hpp>

#include <peelf/symbols/demangle/demangle.hpp>
#include <peelf/symbols/dwarf/dwarf.hpp>
#include <peelf/foundation/sha256.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <deque>
#include <format>
#include <fstream>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace viewer {
namespace {

[[nodiscard]] std::string_view trim_ascii_sv(std::string_view sv) noexcept {
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front())) != 0) {
        sv.remove_prefix(1u);
    }
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back())) != 0) {
        sv.remove_suffix(1u);
    }
    return sv;
}

[[nodiscard]] std::string lower_ascii_str(std::string_view sv) {
    std::string out(sv);
    std::ranges::transform(out, out.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return out;
}

[[nodiscard]] bool icontains_sv(std::string_view haystack, std::string_view needle) noexcept {
    if (needle.empty()) return true;
    if (haystack.size() < needle.size()) return false;
    const auto it = std::search(
        haystack.begin(), haystack.end(), needle.begin(), needle.end(),
        [](char a, char b) noexcept {
            return std::tolower(static_cast<unsigned char>(a)) ==
                   std::tolower(static_cast<unsigned char>(b));
        });
    return it != haystack.end();
}

void append_json_str(std::string& out, std::string_view text) {
    out.push_back('"');
    for (const char raw_ch : text) {
        const auto c = static_cast<unsigned char>(raw_ch);
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20u) out += std::format("\\u{:04x}", static_cast<unsigned int>(c));
                else out.push_back(static_cast<char>(c));
                break;
        }
    }
    out.push_back('"');
}

[[nodiscard]] std::string_view strip_lib_and_version(std::string_view sym) noexcept {
    if (const std::size_t bang = sym.find('!'); bang != std::string_view::npos) {
        sym.remove_prefix(bang + 1u);
    }
    if (!sym.empty() && sym.front() != '?') {
        if (const std::size_t at = sym.find('@'); at != std::string_view::npos && at > 0u) {
            sym = sym.substr(0u, at);
        }
    }
    while (sym.ends_with("@plt") || sym.ends_with(".plt")) {
        sym.remove_suffix(4u);
    }
    return sym;
}

[[nodiscard]] bool is_dangerous_callee_name(std::string_view raw_name) noexcept {
    std::string_view base = strip_lib_and_version(raw_name);
    if (base.starts_with("__imp_")) base.remove_prefix(6u);
    if (base.starts_with("__isoc99_")) base.remove_prefix(9u);
    if (base.starts_with("__isoc23_")) base.remove_prefix(9u);
    if (base.size() > 1u && base.front() == '_') {
        const std::string_view unp = base.substr(1u);
        if (unp == "popen" || unp == "wpopen" || unp == "system" ||
            unp == "alloca" || unp == "snprintf" || unp == "vsnprintf") {
            base = unp;
        }
    }
    const std::string low = lower_ascii_str(base);
    static constexpr std::array<std::string_view, 48> kSensitiveSinks = {
        "strcpy", "strcat", "wcscpy", "wcscat", "lstrcpya", "lstrcpyw", "lstrcata", "lstrcatw",
        "sprintf", "vsprintf", "swprintf", "wsprintfa", "wsprintfw", "gets",
        "scanf", "sscanf", "fscanf", "vscanf", "vsscanf", "vfscanf",
        "memcpy", "memmove", "bcopy", "rtlmovememory", "rtlcopymemory",
        "strncpy", "strncat", "snprintf", "vsnprintf",
        "system", "popen", "wpopen", "execl", "execle", "execlp", "execv", "execve", "execvp",
        "winexec", "shellexecutea", "shellexecutew", "shellexecuteexa", "shellexecuteexw",
        "createprocessa", "createprocessw", "virtualalloc", "virtualprotect", "writeprocessmemory",
    };
    return std::ranges::find(kSensitiveSinks, std::string_view(low)) != kSensitiveSinks.end();
}

struct DemangledFuncParts {
    std::string qualified{};
    std::string unqualified{};
};

[[nodiscard]] DemangledFuncParts split_demangled_parts(std::string_view text) {
    std::string_view work = strip_lib_and_version(text);
    int angle_depth = 0;
    std::size_t paren_pos = std::string_view::npos;
    for (std::size_t i = 0u; i < work.size(); ++i) {
        const char ch = work[i];
        if (ch == '<') ++angle_depth;
        else if (ch == '>' && angle_depth > 0) --angle_depth;
        else if (ch == '(' && angle_depth == 0) { paren_pos = i; break; }
    }
    if (paren_pos != std::string_view::npos) work = work.substr(0u, paren_pos);
    work = trim_ascii_sv(work);
    angle_depth = 0;
    std::size_t last_space = std::string_view::npos;
    for (std::size_t i = 0u; i < work.size(); ++i) {
        const char ch = work[i];
        if (ch == '<') ++angle_depth;
        else if (ch == '>' && angle_depth > 0) --angle_depth;
        else if ((std::isspace(static_cast<unsigned char>(ch)) != 0 || ch == '*' || ch == '&') &&
                 angle_depth == 0) {
            if (work.substr(0u, i).ends_with("operator")) continue;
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
    std::string qual_no_tmpl =
        (tmpl_pos != std::string::npos && tmpl_pos > 0u) ? qualified.substr(0u, tmpl_pos) : qualified;
    std::string unqual = qual_no_tmpl;
    if (const std::size_t sep = unqual.rfind("::"); sep != std::string::npos) {
        unqual = unqual.substr(sep + 2u);
    }
    return DemangledFuncParts{.qualified = std::move(qual_no_tmpl), .unqualified = std::move(unqual)};
}

[[nodiscard]] int score_sym_record(const peelf::IBinaryImage& image, const SymbolRecord& rec) noexcept {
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

[[nodiscard]] SymbolRecord enrich_sym_display(const SymbolRecord& rec) {
    SymbolRecord copy = rec;
    if (copy.demangled_name.empty() && !copy.raw_name.empty()) {
        copy.demangled_name = peelf::demangle_symbol(copy.raw_name).demangled;
    } else if (copy.demangled_name.empty() && !copy.name.empty()) {
        copy.demangled_name = peelf::demangle_symbol(copy.name).demangled;
    }
    if (!copy.demangled_name.empty()) copy.name = copy.demangled_name;
    return copy;
}

[[nodiscard]] std::vector<SymbolRecord> dedup_syms_by_va(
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
            out.push_back(enrich_sym_display(*ptr));
        } else {
            SymbolRecord& existing = out[it->second];
            if (score_sym_record(image, *ptr) > score_sym_record(image, existing)) {
                SymbolRecord best = enrich_sym_display(*ptr);
                if (best.size == 0u && existing.size > 0u) best.size = existing.size;
                existing = std::move(best);
            } else if (existing.size == 0u && ptr->size > 0u) {
                existing.size = ptr->size;
            }
        }
    }
    return out;
}

[[nodiscard]] bool offset_in_exec_region(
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

[[nodiscard]] std::string pick_source_path_display(const SourceLineMapping& entry) {
    return !entry.file_path.empty() ? entry.file_path : entry.file_name;
}

[[nodiscard]] peelf::Result<peelf::BinaryOpenOptions> parse_slice_opts(
    const std::optional<std::string>& slice_selector) {
    peelf::BinaryOpenOptions open_opts{};
    if (!slice_selector.has_value()) return open_opts;
    const std::string_view sel = *slice_selector;
    if (sel.empty()) return peelf::make_error("--slice selector must not be empty");
    bool all_digits = true;
    for (const char ch : sel) {
        if (ch < '0' || ch > '9') { all_digits = false; break; }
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

} // namespace

peelf::Result<std::vector<std::string>> parse_symbols_list_file(
    const std::filesystem::path& path) {
    if (path.empty()) return peelf::make_error("--symbols-file path must not be empty");
    std::error_code ec{};
    if (!std::filesystem::is_regular_file(path, ec) || ec) {
        return peelf::make_error(std::format("Failed to open --symbols-file '{}'", path.string()));
    }
    const auto fsize = std::filesystem::file_size(path, ec);
    if (ec || fsize > 16ull * 1024ull * 1024ull) {
        return peelf::make_error(std::format("Invalid or oversized --symbols-file '{}'", path.string()));
    }
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) return peelf::make_error(std::format("Failed to read --symbols-file '{}'", path.string()));
    std::vector<std::string> symbols{};
    std::string line{};
    constexpr std::size_t kMaxSymbolsFromFile = 4096u;
    bool first_line = true;
    while (std::getline(ifs, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (first_line) {
            first_line = false;
            if (line.size() >= 3u &&
                static_cast<unsigned char>(line[0]) == 0xEFu &&
                static_cast<unsigned char>(line[1]) == 0xBBu &&
                static_cast<unsigned char>(line[2]) == 0xBFu) {
                line.erase(0u, 3u);
            }
        }
        const std::string_view trimmed = trim_ascii_sv(line);
        if (trimmed.empty() || trimmed.front() == '#') continue;
        if (symbols.size() >= kMaxSymbolsFromFile) {
            return peelf::make_error(std::format(
                "--symbols-file '{}' exceeds {} symbol entries limit", path.string(), kMaxSymbolsFromFile));
        }
        symbols.emplace_back(trimmed);
    }
    return symbols;
}

peelf::Result<BinaryDissectionSession> BinaryDissectionSession::open(
    const std::filesystem::path& binary_path,
    const std::optional<std::string>& slice_selector,
    std::span<const std::filesystem::path> explicit_debug_files) {
    if (binary_path.empty()) return peelf::make_error("No input binary path specified");

    std::ifstream ifs(binary_path, std::ios::binary | std::ios::ate);
    if (!ifs) return peelf::make_error(std::format("Failed to open file '{}'", binary_path.string()));
    const auto end_pos = ifs.tellg();
    if (end_pos < 0) {
        return peelf::make_error(std::format("Failed to determine file size of '{}'", binary_path.string()));
    }
    const auto uend = static_cast<std::uintmax_t>(end_pos);
    if (uend > static_cast<std::uintmax_t>(std::numeric_limits<std::size_t>::max())) {
        return peelf::make_error(std::format("File '{}' is too large to fit in memory", binary_path.string()));
    }

    BinaryDissectionSession session{};
    session.binary_path_ = binary_path;
    session.raw_bytes_.resize(static_cast<std::size_t>(uend));
    ifs.seekg(0, std::ios::beg);
    if (!session.raw_bytes_.empty() &&
        !ifs.read(reinterpret_cast<char*>(session.raw_bytes_.data()),
                  static_cast<std::streamsize>(session.raw_bytes_.size()))) {
        return peelf::make_error(std::format("Failed while reading '{}'", binary_path.string()));
    }

    auto open_opts = parse_slice_opts(slice_selector);
    if (!open_opts.has_value()) return std::unexpected(open_opts.error());
    auto parsed_img = peelf::open_binary_image(session.raw_bytes_, *open_opts);
    if (!parsed_img.has_value()) {
        return peelf::make_error(std::format(
            "Failed to parse '{}': {}", binary_path.string(), parsed_img.error().message));
    }
    session.image_ = std::move(*parsed_img);
    session.symbol_index_ = SymbolIndex::build(*session.image_);

    auto absorb_debug_result = [&](DebugSymbolLoadResult dbg,
                                   std::optional<std::filesystem::path> src_path) {
        if (dbg.status != DebugSymbolLoadStatus::Loaded) return;
        if (!dbg.symbols.empty()) {
            session.symbol_index_.add_debug_symbols(*session.image_, dbg.symbols);
        }
        for (DataTypeRecord& dt : dbg.types) {
            const bool exists = std::ranges::any_of(session.debug_types_, [&](const DataTypeRecord& e) {
                return e.name == dt.name;
            });
            if (!exists) session.debug_types_.push_back(std::move(dt));
        }
        for (SourceLineMapping& ln : dbg.lines) session.source_lines_.push_back(std::move(ln));
        for (DebugFunctionVariableSet& fv : dbg.function_variables) {
            session.debug_function_vars_.push_back(std::move(fv));
        }
        if (src_path.has_value()) session.loaded_debug_files_.push_back(std::move(*src_path));
    };

    bool loaded_embedded = false;
    if (peelf::has_embedded_dwarf(*session.image_)) {
        DebugSymbolLoadResult embedded = load_dwarf_debug_symbols_from_image(
            *session.image_, session.raw_bytes_, *session.image_, binary_path.string());
        if (embedded.status == DebugSymbolLoadStatus::Loaded) {
            loaded_embedded = true;
            absorb_debug_result(std::move(embedded), std::nullopt);
        }
    }

    if (!explicit_debug_files.empty()) {
        for (const std::filesystem::path& dbg_path : explicit_debug_files) {
            DebugSymbolLoadResult explicit_res = load_debug_symbols_file(dbg_path, *session.image_);
            if (explicit_res.status != DebugSymbolLoadStatus::Loaded) {
                return peelf::make_error(std::format(
                    "Failed to load --debug-file '{}': {} ({})",
                    dbg_path.string(),
                    to_string(explicit_res.status),
                    explicit_res.diagnostic));
            }
            absorb_debug_result(std::move(explicit_res), dbg_path);
        }
    } else if (!loaded_embedded) {
        if (const auto auto_dbg = find_local_debug_symbols_file(*session.image_, binary_path)) {
            DebugSymbolLoadResult auto_res = load_debug_symbols_file(*auto_dbg, *session.image_);
            if (auto_res.status == DebugSymbolLoadStatus::Loaded) {
                absorb_debug_result(std::move(auto_res), *auto_dbg);
            }
        } else if (session.image_->format() == peelf::Format::MachO) {
            std::filesystem::path dsym_cand = binary_path;
            dsym_cand += ".dSYM";
            std::error_code ec{};
            if (std::filesystem::exists(dsym_cand, ec) && !ec) {
                DebugSymbolLoadResult dsym_res = load_debug_symbols_file(dsym_cand, *session.image_);
                if (dsym_res.status == DebugSymbolLoadStatus::Loaded) {
                    absorb_debug_result(std::move(dsym_res), dsym_cand);
                }
            }
        }
    }

    std::ranges::sort(session.source_lines_, [](const SourceLineMapping& a, const SourceLineMapping& b) {
        if (a.virtual_address != b.virtual_address) return a.virtual_address < b.virtual_address;
        return a.line < b.line;
    });
    const auto dup_lines = std::ranges::unique(
        session.source_lines_, [](const SourceLineMapping& a, const SourceLineMapping& b) {
            return a.virtual_address == b.virtual_address && a.line == b.line &&
                   a.file_path == b.file_path;
        });
    session.source_lines_.erase(dup_lines.begin(), dup_lines.end());

    session.rtti_report_ = peelf::recover_rtti_and_vtables(*session.image_);
    const std::uint32_t ptr_size = session.image_->is_64bit() ? 8u : 4u;
    for (peelf::RecoveredClassRecord& cls : session.rtti_report_.classes) {
        for (std::size_t vi = 0u; vi < cls.vtables.size(); ++vi) {
            peelf::RecoveredVtable& vt = cls.vtables[vi];
            const std::string vt_name =
                (vi == 0u && vt.subobject_offset == 0)
                    ? std::format("{}::vftable", cls.demangled_name)
                    : std::format("{}::vftable_{}", cls.demangled_name, vi);
            if (vt.vtable_va != 0u) {
                session.symbol_index_.add_discovered_symbol(SymbolRecord{
                    .name = vt_name,
                    .raw_name = vt_name,
                    .demangled_name = vt_name,
                    .source = SymbolSource::DebugSymbol,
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
                    if (const SymbolRecord* exact = session.symbol_index_.find_exact_address(slot.target_va)) {
                        slot.resolved_symbol_name = exact->display_name(true);
                    }
                }
                if (slot.resolved_symbol_name.empty() && !slot.synthesized_name.empty()) {
                    session.symbol_index_.add_discovered_symbol(SymbolRecord{
                        .name = slot.synthesized_name,
                        .raw_name = slot.synthesized_name,
                        .demangled_name = slot.synthesized_name,
                        .source = SymbolSource::DebugSymbol,
                        .virtual_address = slot.target_va,
                        .file_offset = session.image_->virtual_address_to_file_offset(slot.target_va),
                        .heuristic_discovered = true,
                        .function = true,
                    });
                }
            }
        }
    }

    session.function_index_ = FunctionIndex::discover(
        *session.image_, session.symbol_index_, session.raw_bytes_, false);
    return session;
}

peelf::Result<SymbolRecord> BinaryDissectionSession::resolve_symbol(
    std::string_view query,
    bool require_code) const {
    query = trim_ascii_sv(query);
    if (query.empty()) return peelf::make_error("Symbol query must not be empty");

    if (query.starts_with("0x") || query.starts_with("0X")) {
        const std::string_view hex_digits = query.substr(2u);
        std::uint64_t va = 0u;
        const auto [ptr, ec] =
            std::from_chars(hex_digits.data(), hex_digits.data() + hex_digits.size(), va, 16);
        if (hex_digits.empty() || ec != std::errc{} || ptr != hex_digits.data() + hex_digits.size()) {
            return peelf::make_error(std::format("Invalid hex address '{}'", query));
        }
        std::vector<const SymbolRecord*> exact_va{};
        for (const SymbolRecord& rec : symbol_index_.records()) {
            if (rec.virtual_address.has_value() && *rec.virtual_address == va) {
                exact_va.push_back(&rec);
            }
        }
        if (!exact_va.empty()) {
            auto dedup = dedup_syms_by_va(*image_, exact_va);
            if (!require_code || symbol_has_code(*image_, dedup.front())) return dedup.front();
        }
        if (const FunctionEntry* fn = function_index_.find_exact(va)) {
            return SymbolRecord{
                .name = fn->display_name(true),
                .raw_name = !fn->raw_name.empty() ? fn->raw_name : fn->name,
                .demangled_name = fn->demangled_name,
                .source = SymbolSource::ImageSymbol,
                .virtual_address = fn->virtual_address,
                .file_offset = fn->file_offset,
                .size = fn->size,
                .function = true,
            };
        }
        if (const auto mapped = image_->virtual_address_to_file_offset(va);
            mapped.has_value() && offset_in_exec_region(*image_, *mapped)) {
            const std::string synth = std::format("sub_{:X}", va);
            return SymbolRecord{
                .name = synth, .raw_name = synth, .source = SymbolSource::ImageSymbol,
                .virtual_address = va, .file_offset = *mapped, .size = 0u, .function = true,
            };
        }
        if (!require_code) {
            if (const auto mapped = image_->virtual_address_to_file_offset(va); mapped.has_value()) {
                const std::string synth = std::format("addr_{:X}", va);
                return SymbolRecord{
                    .name = synth, .raw_name = synth, .source = SymbolSource::ImageSymbol,
                    .virtual_address = va, .file_offset = *mapped, .size = 0u, .function = false,
                };
            }
        }
        if (const SymbolRecord* containing = symbol_index_.find_containing_address(va)) {
            if (!require_code || symbol_has_code(*image_, *containing)) {
                return enrich_sym_display(*containing);
            }
        }
        return peelf::make_error(std::format(
            "Address 0x{:X} does not map to a symbol or executable region in '{}'",
            va, binary_path_.string()));
    }

    const auto filter_pref = [&](const std::vector<const SymbolRecord*>& raw) {
        std::vector<const SymbolRecord*> code_only{};
        for (const SymbolRecord* r : raw) {
            if (r != nullptr && symbol_has_code(*image_, *r)) code_only.push_back(r);
        }
        if (!code_only.empty()) return dedup_syms_by_va(*image_, code_only);
        if (require_code) return std::vector<SymbolRecord>{};
        return dedup_syms_by_va(*image_, raw);
    };

    auto format_ambiguous = [&](const std::vector<SymbolRecord>& cands) {
        std::string msg = std::format("Ambiguous symbol '{}' matches {} candidates: ", query, cands.size());
        const std::size_t lim = std::min<std::size_t>(cands.size(), 6u);
        for (std::size_t i = 0u; i < lim; ++i) {
            if (i > 0u) msg += ", ";
            if (cands[i].virtual_address.has_value()) {
                msg += std::format("'{}' (0x{:X})", cands[i].display_name(true), *cands[i].virtual_address);
            } else {
                msg += std::format("'{}'", cands[i].display_name(true));
            }
        }
        if (cands.size() > lim) msg += ", ...";
        return msg;
    };

    {
        std::vector<const SymbolRecord*> exact{};
        for (const SymbolRecord& rec : symbol_index_.records()) {
            const std::string_view raw = !rec.raw_name.empty() ? std::string_view{rec.raw_name}
                                                               : std::string_view{rec.name};
            const std::string dem = !rec.demangled_name.empty()
                                        ? rec.demangled_name
                                        : peelf::demangle_symbol(raw).demangled;
            if (rec.name == query || rec.raw_name == query ||
                strip_lib_and_version(rec.name) == query ||
                strip_lib_and_version(raw) == query ||
                (!dem.empty() && dem == query)) {
                exact.push_back(&rec);
            }
        }
        auto pref = filter_pref(exact);
        if (pref.size() == 1u) return pref.front();
        if (pref.size() > 1u) {
            std::ranges::sort(pref, [&](const SymbolRecord& a, const SymbolRecord& b) {
                return score_sym_record(*image_, a) > score_sym_record(*image_, b);
            });
            return pref.front();
        }
        if (!exact.empty() && require_code) {
            return peelf::make_error(std::format(
                "Symbol '{}' in '{}' is an external/non-code symbol without a function body",
                query, binary_path_.string()));
        }
    }

    {
        std::vector<const SymbolRecord*> base_matches{};
        for (const SymbolRecord& rec : symbol_index_.records()) {
            const std::string_view raw = !rec.raw_name.empty() ? std::string_view{rec.raw_name}
                                                               : std::string_view{rec.name};
            const std::string dem = !rec.demangled_name.empty()
                                        ? rec.demangled_name
                                        : peelf::demangle_symbol(raw).demangled;
            const std::string_view target = !dem.empty() ? std::string_view{dem} : std::string_view{rec.name};
            const DemangledFuncParts parts = split_demangled_parts(target);
            if (parts.qualified == query || parts.unqualified == query) base_matches.push_back(&rec);
        }
        auto pref = filter_pref(base_matches);
        if (pref.size() == 1u) return pref.front();
        if (pref.size() > 1u) return peelf::make_error(format_ambiguous(pref));
    }

    {
        std::vector<const SymbolRecord*> sub_matches{};
        for (const SymbolRecord& rec : symbol_index_.records()) {
            const std::string_view raw = !rec.raw_name.empty() ? std::string_view{rec.raw_name}
                                                               : std::string_view{rec.name};
            const std::string dem = !rec.demangled_name.empty()
                                        ? rec.demangled_name
                                        : peelf::demangle_symbol(raw).demangled;
            if (symbol_name_matches(rec.name, query) ||
                (!rec.raw_name.empty() && symbol_name_matches(rec.raw_name, query)) ||
                (!dem.empty() && symbol_name_matches(dem, query))) {
                sub_matches.push_back(&rec);
            }
        }
        auto pref = filter_pref(sub_matches);
        if (pref.size() == 1u) return pref.front();
        if (pref.size() > 1u) return peelf::make_error(format_ambiguous(pref));
    }

    return peelf::make_error(
        std::format("Symbol '{}' not found in '{}'", query, binary_path_.string()));
}

ResolvedSourceSpan BinaryDissectionSession::resolve_function_source_span(
    std::uint64_t fn_va,
    std::uint64_t fn_size) const noexcept {
    if (source_lines_.empty() || fn_va == 0u) return {};
    const std::uint64_t probe_len = std::max<std::uint64_t>(fn_size, 32u);
    const std::uint64_t fn_end =
        (fn_va <= std::numeric_limits<std::uint64_t>::max() - probe_len)
            ? (fn_va + probe_len)
            : std::numeric_limits<std::uint64_t>::max();

    auto it = std::ranges::lower_bound(
        source_lines_, fn_va, {}, &SourceLineMapping::virtual_address);
    if (it != source_lines_.end() && it->virtual_address < fn_end && it->line > 0u) {
        ResolvedSourceSpan span{
            .source_file = pick_source_path_display(*it),
            .line_start = it->line,
            .line_end = it->line,
        };
        const std::uint64_t strict_end =
            (fn_size > 0u && fn_va <= std::numeric_limits<std::uint64_t>::max() - fn_size)
                ? (fn_va + fn_size)
                : (fn_va + 1u);
        for (auto cur = it; cur != source_lines_.end() && cur->virtual_address < strict_end; ++cur) {
            if (cur->line > 0u && pick_source_path_display(*cur) == span.source_file) {
                span.line_start = std::min(span.line_start, cur->line);
                span.line_end = std::max(span.line_end, cur->line);
            }
        }
        return span;
    }

    if (it != source_lines_.begin()) {
        const SourceLineMapping& prev = *std::prev(it);
        if (fn_va - prev.virtual_address <= 16u && prev.line > 0u) {
            const FunctionEntry* prev_fn = function_index_.find_containing(prev.virtual_address);
            if (prev_fn == nullptr || prev_fn->virtual_address == fn_va) {
                return ResolvedSourceSpan{
                    .source_file = pick_source_path_display(prev),
                    .line_start = prev.line,
                    .line_end = prev.line,
                };
            }
        }
    }
    return {};
}

const SourceLineMapping* BinaryDissectionSession::resolve_instruction_source_line(
    std::uint64_t insn_va,
    std::uint64_t fn_start_va,
    std::uint64_t max_delta) const noexcept {
    if (source_lines_.empty() || insn_va == 0u) return nullptr;
    const auto upper = std::upper_bound(
        source_lines_.begin(),
        source_lines_.end(),
        insn_va,
        [](std::uint64_t addr, const SourceLineMapping& entry) {
            return addr < entry.virtual_address;
        });
    if (upper != source_lines_.begin()) {
        const SourceLineMapping& cand = *std::prev(upper);
        if (cand.line > 0u && cand.virtual_address >= fn_start_va &&
            (insn_va - cand.virtual_address) <= max_delta) {
            return &cand;
        }
    }
    if (fn_start_va != 0u && insn_va >= fn_start_va && (insn_va - fn_start_va) < 32u &&
        upper != source_lines_.end() && (upper->virtual_address - insn_va) <= 24u &&
        upper->line > 0u) {
        return &*upper;
    }
    return nullptr;
}

void BinaryDissectionSession::hydrate_call_graph_source_lines(CallGraph& graph) const {
    if (source_lines_.empty()) return;
    std::uint64_t cfg_fn_start = 0u;
    for (const CallGraphNode& n : graph.nodes) {
        if (n.kind == CallGraphNodeKind::BasicBlock && n.bytes.start.virtual_address.has_value()) {
            if (cfg_fn_start == 0u || *n.bytes.start.virtual_address < cfg_fn_start) {
                cfg_fn_start = *n.bytes.start.virtual_address;
            }
        }
    }

    for (CallGraphNode& node : graph.nodes) {
        if (node.kind == CallGraphNodeKind::Import || node.kind == CallGraphNodeKind::External) {
            continue;
        }
        const std::uint64_t fn_bound =
            (node.kind == CallGraphNodeKind::BasicBlock)
                ? cfg_fn_start
                : node.bytes.start.virtual_address.value_or(0u);
        for (GraphInstruction& ins : node.instructions) {
            if (const SourceLineMapping* sl =
                    resolve_instruction_source_line(ins.address, fn_bound, 64u)) {
                ins.source_file = pick_source_path_display(*sl);
                ins.source_line = sl->line;
            }
        }
        if (!node.instructions.empty() && node.instructions.front().source_line > 0u) {
            node.source_file = node.instructions.front().source_file;
            node.source_line = node.instructions.front().source_line;
        } else if (node.bytes.start.virtual_address.has_value()) {
            if (node.kind == CallGraphNodeKind::Function) {
                const ResolvedSourceSpan span =
                    resolve_function_source_span(*node.bytes.start.virtual_address, node.bytes.size);
                node.source_file = span.source_file;
                node.source_line = span.line_start;
            } else if (const SourceLineMapping* sl = resolve_instruction_source_line(
                           *node.bytes.start.virtual_address, fn_bound, 64u)) {
                node.source_file = pick_source_path_display(*sl);
                node.source_line = sl->line;
            }
        }
    }
}

void BinaryDissectionSession::ensure_xrefs_and_strings() {
    if (indices_built_) return;
    indices_built_ = true;

    constexpr std::size_t kHeadlessXrefByteBudget = 16u * 1024u * 1024u;
    reference_index_ = ReferenceIndex::build(
        *image_, raw_bytes_, false, kHeadlessXrefByteBudget, &symbol_index_);

    StringScanOptions str_opts{};
    str_opts.min_length = 4u;
    str_opts.byte_budget = 16u * 1024u * 1024u;
    strings_index_ = StringsIndex::extract(*image_, raw_bytes_, str_opts);
    (void)strings_index_.refresh_xrefs(reference_index_, &function_index_, &symbol_index_, 1u);

    // Map PLT / IAT / jump-stub thunks to their underlying SymbolSource::Import slots
    std::unordered_set<std::uint64_t> import_slot_vas{};
    for (const SymbolRecord& rec : symbol_index_.records()) {
        if (rec.source == SymbolSource::Import && rec.virtual_address.has_value() &&
            *rec.virtual_address != 0u) {
            import_slot_vas.insert(*rec.virtual_address);
        }
    }
    for (const peelf::ImportEntry& imp : image_->imports()) {
        if (imp.address != 0u) import_slot_vas.insert(imp.address);
    }

    for (const FunctionEntry& fn : function_index_.entries()) {
        if (!fn.is_thunk && fn.size > 32u) continue;
        const std::uint64_t span_sz = std::max<std::uint64_t>(fn.size, 16u);
        for (const Reference* ref : reference_index_.outgoing(fn.virtual_address, span_sz)) {
            if (ref == nullptr) continue;
            if (import_slot_vas.contains(ref->target)) {
                thunk_to_import_va_[fn.virtual_address] = ref->target;
                import_to_thunk_vas_[ref->target].push_back(fn.virtual_address);
                break;
            }
        }
    }
    // Also detect PLT instructions directly referencing import_slot_vas even if not in function_index_
    for (const Reference& ref : reference_index_.records()) {
        if (ref.kind == ReferenceKind::Branch &&
            ref.confidence == ReferenceConfidence::IndirectPointerSlot &&
            import_slot_vas.contains(ref.target)) {
            const FunctionEntry* owner = function_index_.find_containing(ref.source);
            const std::uint64_t stub_va =
                (owner != nullptr && (owner->is_thunk || owner->size <= 32u))
                    ? owner->virtual_address
                    : ref.source;
            thunk_to_import_va_.try_emplace(stub_va, ref.target);
            auto& vec = import_to_thunk_vas_[ref.target];
            if (std::ranges::find(vec, stub_va) == vec.end()) {
                vec.push_back(stub_va);
            }
        }
    }
}

const CallGraph& BinaryDissectionSession::cached_function_cfg(const SymbolRecord& sym) {
    const std::uint64_t key_va = sym.virtual_address.value_or(0u);
    if (const auto it = cfg_cache_.find(key_va); it != cfg_cache_.end()) {
        return it->second;
    }

    CallGraph empty{};
    const auto extent =
        discover_function_extent(*image_, symbol_index_, sym, raw_bytes_.size(), 65536u);
    if (!extent.has_value() || extent->size == 0u || extent->file_offset >= raw_bytes_.size()) {
        return cfg_cache_.emplace(key_va, std::move(empty)).first->second;
    }

    const std::size_t slice_len = std::min<std::size_t>(
        static_cast<std::size_t>(extent->size),
        raw_bytes_.size() - static_cast<std::size_t>(extent->file_offset));
    const std::span<const std::uint8_t> fn_bytes(
        raw_bytes_.data() + static_cast<std::ptrdiff_t>(extent->file_offset), slice_len);

    const GraphByteReader va_reader = [this](std::uint64_t va, std::size_t size) {
        const auto off = image_->virtual_address_to_file_offset(va);
        if (!off.has_value() || *off >= raw_bytes_.size() || size == 0u) {
            return std::vector<std::uint8_t>{};
        }
        const std::size_t avail = std::min<std::size_t>(
            size, raw_bytes_.size() - static_cast<std::size_t>(*off));
        return std::vector<std::uint8_t>(
            raw_bytes_.begin() + static_cast<std::ptrdiff_t>(*off),
            raw_bytes_.begin() + static_cast<std::ptrdiff_t>(*off + avail));
    };

    const bool thumb = image_->architecture() == peelf::Architecture::ARM &&
                       sym.virtual_address.has_value() &&
                       ((*sym.virtual_address & 1ULL) != 0ULL);

    CallGraph cfg = build_function_cfg_call_graph(
        fn_bytes,
        extent->virtual_address,
        image_->architecture(),
        image_->endianness(),
        extent->file_offset,
        sym.display_name(true),
        thumb,
        false,
        va_reader);
    hydrate_call_graph_source_lines(cfg);
    return cfg_cache_.emplace(key_va, std::move(cfg)).first->second;
}

namespace {

[[nodiscard]] std::optional<DecompilerFunctionOverride> build_debug_decompiler_override(
    std::uint64_t fn_va,
    std::span<const DebugFunctionVariableSet> debug_fn_vars) {
    const DebugFunctionVariableSet* matched = nullptr;
    for (const DebugFunctionVariableSet& fv : debug_fn_vars) {
        if (fv.virtual_address == fn_va) {
            matched = &fv;
            break;
        }
    }
    if (matched == nullptr) return std::nullopt;

    DecompilerOverrideStore store{};
    if (!matched->return_or_signature_type.empty() &&
        matched->return_or_signature_type.find('(') == std::string::npos) {
        if (const auto norm_ret = normalize_decompiler_c_type(matched->return_or_signature_type);
            norm_ret.has_value() && !norm_ret->empty()) {
            (void)store.set_function_prototype(fn_va, *norm_ret, {});
        }
    }

    // Build parameter list signature override if all parameter names/types validate cleanly
    if (!matched->parameters.empty()) {
        std::string sig_params = "(";
        bool all_valid = true;
        for (std::size_t i = 0u; i < matched->parameters.size(); ++i) {
            const DebugVariableRecord& p = matched->parameters[i];
            const auto norm_t = normalize_decompiler_c_type(p.type_name);
            if (!norm_t.has_value() || norm_t->empty() ||
                !is_valid_decompiler_c_identifier(p.name)) {
                all_valid = false;
                break;
            }
            if (i > 0u) sig_params += ", ";
            sig_params += *norm_t + " " + p.name;
        }
        sig_params += ")";
        if (all_valid) {
            const std::string ret_str =
                store.find(fn_va) != nullptr ? store.find(fn_va)->return_type : std::string{};
            (void)store.set_function_prototype(fn_va, ret_str, sig_params);
        }
    }

    // Map frame-offset locals onto StructuredPseudoC's stack_var_<HEX> / stack_slot_<HEX> names
    for (const DebugVariableRecord& lv : matched->locals) {
        if (!is_valid_decompiler_c_identifier(lv.name)) continue;
        const auto norm_t = normalize_decompiler_c_type(lv.type_name);
        if (!norm_t.has_value() || norm_t->empty()) continue;

        std::string orig_slot{};
        if (lv.frame_offset.has_value()) {
            const std::int64_t off = *lv.frame_offset;
            if (lv.location.starts_with("[fbreg-") && off < -16) {
                // On x86-64 System V, CFA = rbp + 16, so [rbp - K] == [fbreg - (K + 16)]
                const auto rbp_mag = static_cast<std::uint64_t>(-(off + 16));
                if (rbp_mag > 0u && rbp_mag <= 0x10000ULL) {
                    orig_slot = std::format("stack_var_{:X}", rbp_mag);
                }
            } else if (off < 0 && (lv.location.starts_with("[rbp-") ||
                                   lv.location.starts_with("[ebp-") ||
                                   lv.location.starts_with("[fp-"))) {
                const auto mag = static_cast<std::uint64_t>(-off);
                if (mag > 0u && mag <= 0x10000ULL) {
                    orig_slot = std::format("stack_var_{:X}", mag);
                }
            } else if (off >= 0 && (lv.location.starts_with("[rsp") ||
                                    lv.location.starts_with("[esp") ||
                                    lv.location.starts_with("[sp"))) {
                const auto mag = static_cast<std::uint64_t>(off);
                if (mag <= 0x10000ULL) {
                    orig_slot = std::format("stack_slot_{:X}", mag);
                }
            }
        }
        if (orig_slot.empty()) {
            // Still declare the typed local in the function header for LLM context!
            (void)store.set_variable_override(fn_va, lv.name, {}, *norm_t);
        } else {
            (void)store.set_variable_override(fn_va, orig_slot, lv.name, *norm_t);
        }
    }

    if (const DecompilerFunctionOverride* ov = store.find(fn_va)) {
        return *ov;
    }
    return std::nullopt;
}

} // namespace

peelf::Result<DecompiledFunctionItem> BinaryDissectionSession::decompile_function(
    std::string_view query) const {
    auto sym_res = resolve_symbol(query, true);
    if (!sym_res.has_value()) return std::unexpected(sym_res.error());
    const SymbolRecord& sym = *sym_res;

    const auto extent =
        discover_function_extent(*image_, symbol_index_, sym, raw_bytes_.size(), 65536u);
    if (!extent.has_value() || extent->size == 0u || extent->file_offset >= raw_bytes_.size()) {
        return peelf::make_error(std::format(
            "Unable to discover executable bytes for '{}' in '{}'",
            sym.display_name(true),
            binary_path_.string()));
    }

    const std::size_t slice_len = std::min<std::size_t>(
        static_cast<std::size_t>(extent->size),
        raw_bytes_.size() - static_cast<std::size_t>(extent->file_offset));
    const std::span<const std::uint8_t> fn_bytes(
        raw_bytes_.data() + static_cast<std::ptrdiff_t>(extent->file_offset), slice_len);

    const GraphByteReader va_reader = [this](std::uint64_t va, std::size_t size) {
        const auto off = image_->virtual_address_to_file_offset(va);
        if (!off.has_value() || *off >= raw_bytes_.size() || size == 0u) {
            return std::vector<std::uint8_t>{};
        }
        const std::size_t avail = std::min<std::size_t>(
            size, raw_bytes_.size() - static_cast<std::size_t>(*off));
        return std::vector<std::uint8_t>(
            raw_bytes_.begin() + static_cast<std::ptrdiff_t>(*off),
            raw_bytes_.begin() + static_cast<std::ptrdiff_t>(*off + avail));
    };

    const bool thumb = image_->architecture() == peelf::Architecture::ARM &&
                       sym.virtual_address.has_value() &&
                       ((*sym.virtual_address & 1ULL) != 0ULL);

    CallGraph cfg = build_function_cfg_call_graph(
        fn_bytes,
        extent->virtual_address,
        image_->architecture(),
        image_->endianness(),
        extent->file_offset,
        sym.display_name(true),
        thumb,
        false,
        va_reader);

    // Enrich symbol records with PLT/import targets resolved along CFG call instructions
    std::vector<SymbolRecord> decomp_syms(
        symbol_index_.records().begin(), symbol_index_.records().end());
    for (const CallGraphNode& bb : cfg.nodes) {
        if (bb.kind != CallGraphNodeKind::BasicBlock) continue;
        for (const GraphInstruction& ins : bb.instructions) {
            if (!ins.branch_target.has_value()) continue;
            if (const SymbolRecord* target_sym = resolve_call_target_for_address(
                    *image_, raw_bytes_, symbol_index_, *ins.branch_target)) {
                SymbolRecord alias = enrich_sym_display(*target_sym);
                alias.virtual_address = *ins.branch_target;
                alias.function = true;
                decomp_syms.push_back(std::move(alias));
            }
        }
    }

    DecompileRequest req{};
    req.address = extent->virtual_address;
    req.architecture = image_->architecture();
    req.endianness = image_->endianness();
    req.thumb = thumb;
    req.function_size = extent->size;
    req.fallback_graph = std::move(cfg);
    req.symbols = std::move(decomp_syms);
    req.types = debug_types_;
    req.function_override = build_debug_decompiler_override(
        extent->virtual_address, debug_function_vars_);

    StructuredPseudoCDecompiler decompiler{};
    const DecompiledUnit unit = decompiler.decompile(req);
    if (unit.status != DecompileStatus::Ready) {
        return peelf::make_error(std::format(
            "Decompilation failed for '{}': {}",
            sym.display_name(true),
            unit.diagnostic.empty() ? "no structured output" : unit.diagnostic));
    }

    std::string pseudo_c{};
    for (const DecompiledLine& ln : unit.lines) {
        pseudo_c += ln.text;
        pseudo_c.push_back('\n');
    }

    const ResolvedSourceSpan src_span =
        resolve_function_source_span(extent->virtual_address, extent->size);

    return DecompiledFunctionItem{
        .query = std::string(query),
        .symbol = sym.display_name(true),
        .raw_symbol = !sym.raw_name.empty() ? sym.raw_name : sym.name,
        .virtual_address = extent->virtual_address,
        .file_offset = extent->file_offset,
        .size = extent->size,
        .source_file = src_span.source_file,
        .source_line = src_span.line_start,
        .provider = unit.provider,
        .pseudo_c = std::move(pseudo_c),
    };
}

namespace {

[[nodiscard]] std::string_view ref_kind_json_label(ReferenceKind kind) noexcept {
    switch (kind) {
        case ReferenceKind::Call:            return "call";
        case ReferenceKind::Branch:          return "jump";
        case ReferenceKind::Data:            return "data_ref";
        case ReferenceKind::AddressConstant: return "data_ref";
    }
    return "data_ref";
}

[[nodiscard]] std::string_view ref_conf_json_label(ReferenceConfidence conf) noexcept {
    switch (conf) {
        case ReferenceConfidence::Direct:              return "direct";
        case ReferenceConfidence::IndirectTable:       return "indirect_table";
        case ReferenceConfidence::IndirectPointerSlot: return "pointer_slot";
        case ReferenceConfidence::HeuristicConstant:   return "heuristic_constant";
    }
    return "direct";
}

[[nodiscard]] std::string find_section_name_for_va(
    const peelf::IBinaryImage& image,
    std::uint64_t va) {
    for (const auto& sec : image.sections()) {
        const std::uint64_t span = std::max(sec.virtual_size, sec.file_size);
        if (span > 0u && va >= sec.virtual_address && (va - sec.virtual_address) < span) {
            return sec.name;
        }
    }
    return {};
}

[[nodiscard]] std::optional<std::int64_t> parse_asm_signed_int(std::string_view text) noexcept {
    text = trim_ascii_sv(text);
    if (text.starts_with('#')) text = trim_ascii_sv(text.substr(1u));
    if (text.empty()) return std::nullopt;
    bool neg = false;
    if (text.front() == '-') { neg = true; text = trim_ascii_sv(text.substr(1u)); }
    else if (text.front() == '+') { text = trim_ascii_sv(text.substr(1u)); }
    int base = 10;
    if (text.starts_with("0x") || text.starts_with("0X")) { base = 16; text.remove_prefix(2u); }
    if (text.empty()) return std::nullopt;
    std::uint64_t mag = 0u;
    const auto [ptr, ec] = std::from_chars(text.data(), text.data() + text.size(), mag, base);
    if (ec != std::errc{} || ptr != text.data() + text.size()) return std::nullopt;
    if (mag > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) return std::nullopt;
    return neg ? -static_cast<std::int64_t>(mag) : static_cast<std::int64_t>(mag);
}

struct AnalyzedStackAccess {
    std::string base_reg{};
    std::int64_t offset = 0;
    bool address_taken = false; // e.g. lea reg, [rbp - 0x290]
};

void inspect_function_posture_and_stack(
    const CallGraph& cfg,
    peelf::Architecture arch,
    std::uint64_t fn_va,
    std::span<const DebugFunctionVariableSet> debug_fn_vars,
    const OutgoingXrefsBundle& xrefs_from,
    FunctionPostureSummary& out_posture,
    std::vector<DissectedVariable>& out_params,
    std::vector<DissectedVariable>& out_locals) {
    out_posture = {};
    out_params.clear();
    out_locals.clear();

    // Collect dangerous callees from outgoing calls & imports
    std::set<std::string> dangerous_set{};
    auto check_callee = [&](std::string_view sym_name) {
        if (sym_name.empty()) return;
        if (is_dangerous_callee_name(sym_name)) {
            dangerous_set.emplace(strip_lib_and_version(sym_name));
        }
        const std::string low = lower_ascii_str(sym_name);
        if (low.find("__stack_chk_fail") != std::string::npos ||
            low.find("security_check_cookie") != std::string::npos) {
            out_posture.has_stack_canary = true;
        }
    };
    for (const OutgoingCallXref& c : xrefs_from.calls) check_callee(c.symbol);
    for (const OutgoingCallXref& c : xrefs_from.imports) check_callee(c.symbol);

    std::map<std::int64_t, AnalyzedStackAccess> rbp_slots{};
    std::map<std::int64_t, AnalyzedStackAccess> rsp_slots{};
    std::uint64_t max_sub_sp = 0u;
    std::uint64_t prologue_pushes = 0u;
    bool checked_entry_ibt = false;

    for (const CallGraphNode& node : cfg.nodes) {
        if (node.kind != CallGraphNodeKind::BasicBlock) continue;
        const bool is_entry_block =
            node.bytes.start.virtual_address.has_value() &&
            *node.bytes.start.virtual_address == fn_va;

        for (std::size_t idx = 0u; idx < node.instructions.size(); ++idx) {
            const GraphInstruction& ins = node.instructions[idx];
            const std::string mnem = lower_ascii_str(ins.mnemonic);
            const std::string ops_low = lower_ascii_str(ins.operands);

            if (!checked_entry_ibt && ins.address == fn_va) {
                checked_entry_ibt = true;
                if (mnem == "endbr64" || mnem == "endbr32" || mnem == "bti" ||
                    mnem == "paciasp" || mnem == "pacibsp") {
                    out_posture.has_indirect_branch_tracking = true;
                }
            }

            if (ops_low.find("fs:[0x28]") != std::string::npos ||
                ops_low.find("fs:[40]") != std::string::npos ||
                ops_low.find("gs:[0x14]") != std::string::npos ||
                ops_low.find("stack_chk_fail") != std::string::npos ||
                ops_low.find("stack_chk_guard") != std::string::npos ||
                ops_low.find("security_cookie") != std::string::npos ||
                ops_low.find("security_check_cookie") != std::string::npos) {
                out_posture.has_stack_canary = true;
            }

            if (is_entry_block && idx < 12u) {
                if (mnem == "push") {
                    prologue_pushes += (arch == peelf::Architecture::X86_64) ? 8u : 4u;
                } else if (mnem == "sub") {
                    const std::size_t comma = ops_low.find(',');
                    if (comma != std::string::npos) {
                        const std::string_view dst = trim_ascii_sv(std::string_view(ops_low).substr(0u, comma));
                        std::string_view rest = trim_ascii_sv(std::string_view(ops_low).substr(comma + 1u));
                        // ARM64: sub sp, sp, #0x40
                        if (const std::size_t c2 = rest.find(','); c2 != std::string_view::npos) {
                            rest = trim_ascii_sv(rest.substr(c2 + 1u));
                        }
                        if (dst == "rsp" || dst == "esp" || dst == "sp") {
                            if (const auto imm = parse_asm_signed_int(rest); imm.has_value() && *imm > 0) {
                                max_sub_sp = std::max(max_sub_sp, static_cast<std::uint64_t>(*imm));
                            }
                        }
                    }
                } else if ((mnem == "stp" || mnem == "str") && ops_low.ends_with('!')) {
                    // ARM64 pre-indexed frame allocation: stp x29, x30, [sp, #-0x30]!
                    const std::size_t lb = ops_low.find("[sp,");
                    const std::size_t rb = ops_low.find(']', lb == std::string::npos ? 0u : lb);
                    if (lb != std::string::npos && rb != std::string::npos) {
                        const std::string_view disp_s =
                            trim_ascii_sv(std::string_view(ops_low).substr(lb + 4u, rb - (lb + 4u)));
                        if (const auto imm = parse_asm_signed_int(disp_s); imm.has_value() && *imm < 0) {
                            max_sub_sp += static_cast<std::uint64_t>(-*imm);
                        }
                    }
                } else if ((mnem == "addi" || mnem == "addiu" || mnem == "daddiu") &&
                           (ops_low.starts_with("sp,") || ops_low.starts_with("$sp,"))) {
                    const std::size_t last_c = ops_low.rfind(',');
                    if (last_c != std::string::npos) {
                        if (const auto imm = parse_asm_signed_int(
                                std::string_view(ops_low).substr(last_c + 1u));
                            imm.has_value() && *imm < 0) {
                            max_sub_sp = std::max(max_sub_sp, static_cast<std::uint64_t>(-*imm));
                        }
                    }
                }
            }

            // Scan [rbp - disp] / [rsp + disp] / [x29, #-disp] accesses for fallback local buffer layout
            const std::size_t lb = ops_low.find('[');
            const std::size_t rb = ops_low.find(']', lb == std::string::npos ? 0u : lb);
            if (lb != std::string::npos && rb != std::string::npos && rb > lb + 1u) {
                const std::string_view inside =
                    trim_ascii_sv(std::string_view(ops_low).substr(lb + 1u, rb - lb - 1u));
                const bool is_lea = (mnem == "lea");
                if (inside.find('*') == std::string_view::npos) {
                    auto record_slot = [&](std::string_view breg, std::int64_t disp) {
                        if (std::abs(disp) > 0x100000LL) return;
                        if (breg == "rbp" || breg == "ebp" || breg == "x29" || breg == "fp") {
                            if (disp < 0) {
                                auto& slot = rbp_slots[disp];
                                slot.base_reg = std::string(breg);
                                slot.offset = disp;
                                slot.address_taken = slot.address_taken || is_lea;
                            }
                        } else if (breg == "rsp" || breg == "esp" || breg == "sp") {
                            if (disp >= 0) {
                                auto& slot = rsp_slots[disp];
                                slot.base_reg = std::string(breg);
                                slot.offset = disp;
                                slot.address_taken = slot.address_taken || is_lea;
                            }
                        }
                    };
                    if (const std::size_t cm = inside.find(','); cm != std::string_view::npos) {
                        const std::string_view b = trim_ascii_sv(inside.substr(0u, cm));
                        if (const auto d = parse_asm_signed_int(inside.substr(cm + 1u))) {
                            record_slot(b, *d);
                        }
                    } else {
                        std::size_t op_p = inside.find('+');
                        bool is_neg = false;
                        if (op_p == std::string_view::npos) {
                            op_p = inside.find('-');
                            is_neg = (op_p != std::string_view::npos);
                        }
                        if (op_p != std::string_view::npos && op_p > 0u) {
                            const std::string_view b = trim_ascii_sv(inside.substr(0u, op_p));
                            if (const auto d = parse_asm_signed_int(inside.substr(op_p + 1u))) {
                                record_slot(b, is_neg ? -*d : *d);
                            }
                        }
                    }
                }
            }
        }
    }

    out_posture.stack_frame_bytes = max_sub_sp > 0u ? max_sub_sp : prologue_pushes;
    out_posture.dangerous_callees.assign(dangerous_set.begin(), dangerous_set.end());

    // Populate parameters & locals from DWARF / PDB if available
    const DebugFunctionVariableSet* dbg_vars = nullptr;
    for (const DebugFunctionVariableSet& fv : debug_fn_vars) {
        if (fv.virtual_address == fn_va) {
            dbg_vars = &fv;
            break;
        }
    }
    if (dbg_vars != nullptr && (!dbg_vars->parameters.empty() || !dbg_vars->locals.empty())) {
        for (const DebugVariableRecord& pv : dbg_vars->parameters) {
            out_params.push_back(DissectedVariable{
                .name = pv.name,
                .type = pv.type_name,
                .byte_size = pv.byte_size,
                .location_or_offset = pv.location,
                .is_buffer = pv.is_buffer,
                .source = dbg_vars->source_kind,
            });
        }
        for (const DebugVariableRecord& lv : dbg_vars->locals) {
            out_locals.push_back(DissectedVariable{
                .name = lv.name,
                .type = lv.type_name,
                .byte_size = lv.byte_size,
                .location_or_offset = lv.location,
                .is_buffer = lv.is_buffer,
                .source = dbg_vars->source_kind,
            });
        }
        return;
    }

    // Fallback when DWARF/PDB variable DIEs are absent: infer stack slots & buffers from frame layout!
    if (!rbp_slots.empty()) {
        std::vector<AnalyzedStackAccess> ordered{};
        ordered.reserve(rbp_slots.size());
        for (const auto& [_, acc] : rbp_slots) ordered.push_back(acc);
        for (std::size_t i = 0u; i < ordered.size() && out_locals.size() < 64u; ++i) {
            const std::int64_t cur_off = ordered[i].offset; // negative, sorted most-negative first
            const std::int64_t next_off = (i + 1u < ordered.size()) ? ordered[i + 1u].offset : 0;
            const auto span_bytes = static_cast<std::uint64_t>(next_off - cur_off);
            const auto mag = static_cast<std::uint64_t>(-cur_off);
            const bool is_buf = ordered[i].address_taken && span_bytes >= 16u;
            out_locals.push_back(DissectedVariable{
                .name = std::format("stack_var_{:X}", mag),
                .type = is_buf ? std::format("uint8_t[{}]", span_bytes) : std::string("scalar"),
                .byte_size = span_bytes,
                .location_or_offset = std::format("[{}-0x{:X}]", ordered[i].base_reg, mag),
                .is_buffer = is_buf,
                .source = "stack_analysis",
            });
        }
    } else if (!rsp_slots.empty()) {
        std::vector<AnalyzedStackAccess> ordered{};
        ordered.reserve(rsp_slots.size());
        for (const auto& [_, acc] : rsp_slots) ordered.push_back(acc);
        for (std::size_t i = 0u; i < ordered.size() && out_locals.size() < 64u; ++i) {
            const std::int64_t cur_off = ordered[i].offset;
            const std::int64_t next_off =
                (i + 1u < ordered.size())
                    ? ordered[i + 1u].offset
                    : static_cast<std::int64_t>(std::max<std::uint64_t>(max_sub_sp, static_cast<std::uint64_t>(cur_off) + 8u));
            const auto span_bytes =
                next_off > cur_off ? static_cast<std::uint64_t>(next_off - cur_off) : 8u;
            const bool is_buf = ordered[i].address_taken && span_bytes >= 16u;
            out_locals.push_back(DissectedVariable{
                .name = std::format("stack_slot_{:X}", static_cast<std::uint64_t>(cur_off)),
                .type = is_buf ? std::format("uint8_t[{}]", span_bytes) : std::string("scalar"),
                .byte_size = span_bytes,
                .location_or_offset = std::format("[{}+0x{:X}]",
                                                  ordered[i].base_reg,
                                                  static_cast<std::uint64_t>(cur_off)),
                .is_buffer = is_buf,
                .source = "stack_analysis",
            });
        }
    }
}

} // namespace

peelf::Result<XrefsTargetResult> BinaryDissectionSession::harvest_xrefs(
    std::string_view query,
    std::size_t max_xrefs) {
    ensure_xrefs_and_strings();
    query = trim_ascii_sv(query);
    if (query.empty()) return peelf::make_error("--xrefs query must not be empty");
    if (max_xrefs == 0u) max_xrefs = 1u;

    XrefsTargetResult res{};
    res.query = std::string(query);

    std::vector<std::pair<std::uint64_t, std::uint64_t>> target_ranges{}; // (start_va, size)
    std::unordered_set<std::uint64_t> suppressed_thunk_sources{};
    std::optional<SymbolRecord> resolved_sym{};

    if (auto sym = resolve_symbol(query, false); sym.has_value() && sym->virtual_address.has_value()) {
        resolved_sym = *sym;
        const std::uint64_t va = *sym->virtual_address;
        res.virtual_address = va;
        res.file_offset = sym->file_offset;
        res.size = sym->size;
        res.symbol = sym->display_name(true);
        if (sym->source == SymbolSource::Import || sym->external) {
            res.target_kind = "import";
        } else if (symbol_has_code(*image_, *sym)) {
            res.target_kind = "function";
        } else if (res.symbol.find("vftable") != std::string::npos) {
            res.target_kind = "vtable";
        } else {
            res.target_kind = "symbol";
        }

        target_ranges.emplace_back(va, 1u);
        // Include PLT/IAT thunk aliases for imports (and vice versa!)
        if (const auto it = import_to_thunk_vas_.find(va); it != import_to_thunk_vas_.end()) {
            for (const std::uint64_t thunk_va : it->second) {
                target_ranges.emplace_back(thunk_va, 1u);
                suppressed_thunk_sources.insert(thunk_va);
            }
        }
        if (const auto it = thunk_to_import_va_.find(va); it != thunk_to_import_va_.end()) {
            target_ranges.emplace_back(it->second, 1u);
        }
        // Also match any other import slots sharing the same bare function name (e.g. PLT + GOT)
        const std::string_view bare = strip_lib_and_version(
            !sym->raw_name.empty() ? std::string_view{sym->raw_name} : std::string_view{sym->name});
        if (!bare.empty() && res.target_kind == "import") {
            for (const SymbolRecord& other : symbol_index_.records()) {
                if (!other.virtual_address.has_value() || *other.virtual_address == va) continue;
                const std::string_view ob = strip_lib_and_version(
                    !other.raw_name.empty() ? std::string_view{other.raw_name}
                                            : std::string_view{other.name});
                if (ob == bare) {
                    target_ranges.emplace_back(*other.virtual_address, 1u);
                    if (const auto tit = import_to_thunk_vas_.find(*other.virtual_address);
                        tit != import_to_thunk_vas_.end()) {
                        for (const std::uint64_t tva : tit->second) {
                            target_ranges.emplace_back(tva, 1u);
                            suppressed_thunk_sources.insert(tva);
                        }
                    }
                }
            }
        }
    } else {
        // Fallback: search extracted string literals for case-insensitive substring `query`
        std::vector<const ExtractedString*> str_matches{};
        for (const ExtractedString& s : strings_index_.entries()) {
            if (icontains_sv(s.preview, query)) {
                str_matches.push_back(&s);
                if (str_matches.size() >= 16u) break;
            }
        }
        if (str_matches.empty()) {
            return peelf::make_error(std::format(
                "No symbol, import, hex address, or string literal matching '{}' in '{}'",
                query, binary_path_.string()));
        }
        const ExtractedString& primary = *str_matches.front();
        res.target_kind = "string";
        res.matched_string = primary.preview;
        res.symbol = std::format("str_{:X}", primary.virtual_address);
        res.virtual_address = primary.virtual_address;
        res.file_offset = primary.file_offset;
        res.size = primary.byte_length;
        for (const ExtractedString* sm : str_matches) {
            target_ranges.emplace_back(sm->virtual_address, std::max<std::size_t>(1u, sm->byte_length));
        }
    }

    if (res.target_kind == "function" && res.virtual_address != 0u) {
        const ResolvedSourceSpan span = resolve_function_source_span(res.virtual_address, res.size);
        res.source_file = span.source_file;
        res.source_line = span.line_start;
    }

    // Gather incoming xrefs_to across all target_ranges + vtable slots
    std::set<std::pair<std::uint64_t, std::string>> seen_sites{};
    std::vector<IncomingXrefItem> all_incoming{};

    for (const auto& [r_va, r_sz] : target_ranges) {
        for (const Reference* ref : reference_index_.incoming(r_va, r_sz)) {
            if (ref == nullptr) continue;
            const FunctionEntry* caller_fn = function_index_.find_containing(ref->source);
            if (caller_fn != nullptr && suppressed_thunk_sources.contains(caller_fn->virtual_address) &&
                ref->kind == ReferenceKind::Branch) {
                continue;
            }
            if (suppressed_thunk_sources.contains(ref->source) && ref->kind == ReferenceKind::Branch) {
                continue;
            }
            const std::string kind_s(ref_kind_json_label(ref->kind));
            if (!seen_sites.emplace(ref->source, kind_s).second) continue;

            IncomingXrefItem item{};
            item.site_va = ref->source;
            item.target_va = ref->target;
            item.kind = kind_s;
            item.confidence = std::string(ref_conf_json_label(ref->confidence));
            item.instruction = ref->instruction;
            std::uint64_t caller_bound = 0u;
            if (caller_fn != nullptr) {
                item.caller_symbol = caller_fn->display_name(true);
                item.caller_va = caller_fn->virtual_address;
                caller_bound = caller_fn->virtual_address;
            } else if (const SymbolRecord* csym = symbol_index_.find_containing_address(ref->source)) {
                item.caller_symbol = csym->display_name(true);
                item.caller_va = csym->virtual_address;
                caller_bound = csym->virtual_address.value_or(0u);
            }
            if (const SourceLineMapping* sl =
                    resolve_instruction_source_line(ref->source, caller_bound, 64u)) {
                item.source_file = pick_source_path_display(*sl);
                item.source_line = sl->line;
            }
            all_incoming.push_back(std::move(item));
        }
    }

    // Also check C++ RTTI / orphan vtable slots referencing `res.virtual_address`
    if (res.virtual_address != 0u) {
        auto check_vt = [&](std::string_view owner_label, const peelf::RecoveredVtable& vt) {
            for (const peelf::VtableMethodSlot& sl : vt.slots) {
                if (sl.target_va == res.virtual_address &&
                    seen_sites.emplace(sl.slot_va, "data_ref").second) {
                    all_incoming.push_back(IncomingXrefItem{
                        .site_va = sl.slot_va,
                        .target_va = sl.target_va,
                        .kind = "data_ref",
                        .confidence = "vtable_slot",
                        .instruction = std::format("vtable_slot[{}] -> 0x{:X}", sl.slot_index, sl.target_va),
                        .caller_symbol = std::string(owner_label),
                        .caller_va = vt.vtable_va,
                    });
                }
            }
        };
        for (const peelf::RecoveredClassRecord& cls : rtti_report_.classes) {
            const std::string vt_lbl = cls.demangled_name + "::vftable";
            for (const peelf::RecoveredVtable& vt : cls.vtables) check_vt(vt_lbl, vt);
        }
        for (const peelf::RecoveredVtable& vt : rtti_report_.orphan_vtables) {
            check_vt(std::format("Orphan_0x{:X}::vftable", vt.vtable_va), vt);
        }
    }

    std::ranges::sort(all_incoming, [](const IncomingXrefItem& a, const IncomingXrefItem& b) {
        if (a.site_va != b.site_va) return a.site_va < b.site_va;
        return a.kind < b.kind;
    });
    res.xrefs_to_total = all_incoming.size();
    if (all_incoming.size() > max_xrefs) {
        res.xrefs_to_truncated = true;
        all_incoming.resize(max_xrefs);
    }
    res.xrefs_to = std::move(all_incoming);

    // Outgoing xrefs_from when target is a code function
    if (resolved_sym.has_value() && symbol_has_code(*image_, *resolved_sym)) {
        const auto extent =
            discover_function_extent(*image_, symbol_index_, *resolved_sym, raw_bytes_.size(), 65536u);
        if (extent.has_value() && extent->size > 0u) {
            res.size = extent->size;
            res.has_xrefs_from = true;
            const std::uint64_t fn_start = extent->virtual_address;
            std::set<std::pair<std::uint64_t, std::uint64_t>> seen_out{};

            for (const Reference* ref : reference_index_.outgoing(extent->virtual_address, extent->size)) {
                if (ref == nullptr) continue;
                // Skip intra-function branches (local basic-block jumps)
                if (ref->kind == ReferenceKind::Branch &&
                    ref->target >= extent->virtual_address &&
                    (ref->target - extent->virtual_address) < extent->size) {
                    continue;
                }
                if (!seen_out.emplace(ref->source, ref->target).second) continue;

                std::string sfile{};
                std::uint32_t sline = 0u;
                if (const SourceLineMapping* sl =
                        resolve_instruction_source_line(ref->source, fn_start, 64u)) {
                    sfile = pick_source_path_display(*sl);
                    sline = sl->line;
                }

                if (ref->kind == ReferenceKind::Call || ref->kind == ReferenceKind::Branch) {
                    std::uint64_t eff_target = ref->target;
                    if (const auto tit = thunk_to_import_va_.find(eff_target);
                        tit != thunk_to_import_va_.end()) {
                        eff_target = tit->second;
                    }
                    const SymbolRecord* tsym = resolve_call_target_for_address(
                        *image_, raw_bytes_, symbol_index_, eff_target);
                    if (tsym == nullptr) {
                        tsym = symbol_index_.find_exact_address(eff_target);
                    }
                    const bool is_imp =
                        (tsym != nullptr && (tsym->source == SymbolSource::Import || tsym->external));
                    std::string sym_label =
                        tsym != nullptr ? enrich_sym_display(*tsym).display_name(true)
                                        : std::format("sub_{:X}", eff_target);
                    OutgoingCallXref call_item{
                        .site_va = ref->source,
                        .target_va = eff_target,
                        .symbol = std::move(sym_label),
                        .library = tsym != nullptr ? tsym->library : std::string{},
                        .instruction = ref->instruction,
                        .source_file = std::move(sfile),
                        .source_line = sline,
                    };
                    auto& bucket = is_imp ? res.xrefs_from.imports : res.xrefs_from.calls;
                    if (bucket.size() < max_xrefs) bucket.push_back(std::move(call_item));
                    continue;
                }

                // Data / AddressConstant reference: check StringsIndex first, then RTTI/vtables/globals
                if (const ExtractedString* estr = strings_index_.find_containing(ref->target)) {
                    if (res.xrefs_from.strings.size() < max_xrefs) {
                        res.xrefs_from.strings.push_back(OutgoingStringXref{
                            .site_va = ref->source,
                            .target_va = ref->target,
                            .value = estr->preview,
                            .encoding = std::string(to_string(estr->encoding)),
                            .section = estr->section_or_region_name,
                            .instruction = ref->instruction,
                            .source_file = std::move(sfile),
                            .source_line = sline,
                        });
                    }
                    continue;
                }

                if (res.xrefs_from.globals.size() < max_xrefs) {
                    const SymbolRecord* gsym = symbol_index_.find_exact_address(ref->target);
                    if (gsym == nullptr) gsym = symbol_index_.find_containing_address(ref->target);
                    std::string gname =
                        gsym != nullptr ? enrich_sym_display(*gsym).display_name(true)
                                        : std::format("dat_{:X}", ref->target);
                    std::string gkind = "global";
                    if (gname.find("vftable") != std::string::npos || gname.starts_with("vtable for ")) {
                        gkind = "vtable";
                    } else if (gname.starts_with("typeinfo ")) {
                        gkind = "rtti";
                    }
                    res.xrefs_from.globals.push_back(OutgoingGlobalXref{
                        .site_va = ref->source,
                        .target_va = ref->target,
                        .symbol = std::move(gname),
                        .section = find_section_name_for_va(*image_, ref->target),
                        .kind = std::move(gkind),
                        .instruction = ref->instruction,
                        .source_file = std::move(sfile),
                        .source_line = sline,
                    });
                }
            }
        }
    }

    return res;
}

namespace {

[[nodiscard]] bool is_comparison_mnemonic(std::string_view m) noexcept {
    return m == "cmp" || m == "test" || m == "tst" || m == "cmn" ||
           m == "cmpw" || m == "cmpd" || m == "cmpl" || m == "cmpwi" ||
           m == "cmpdi" || m == "cmplwi" || m == "cmpldi" ||
           m == "ucmp" || m == "fcmp" || m == "ucomisd" || m == "ucomiss" ||
           m == "comisd" || m == "comiss" || m == "slt" || m == "sltu" ||
           m == "slti" || m == "sltiu";
}

struct AnalyzedCfgDominators {
    std::vector<const CallGraphNode*> blocks{};
    std::unordered_map<std::string, std::size_t> id_to_idx{};
    std::vector<std::vector<std::size_t>> succs{};
    std::vector<std::optional<GuardBranchSummary>> block_guard{};
    std::vector<std::optional<std::size_t>> taken_succ{};
    std::vector<std::optional<std::size_t>> fall_succ{};
    std::vector<std::vector<bool>> dom{}; // dom[b][d] == true iff d dominates b
    CfgSummaryInfo summary{};
};

[[nodiscard]] AnalyzedCfgDominators analyze_cfg_and_dominators(const CallGraph& cfg) {
    AnalyzedCfgDominators out{};
    for (const CallGraphNode& n : cfg.nodes) {
        if (n.kind == CallGraphNodeKind::BasicBlock && !n.instructions.empty()) {
            out.id_to_idx.emplace(n.id, out.blocks.size());
            out.blocks.push_back(&n);
        }
    }
    const std::size_t num_b = out.blocks.size();
    out.summary.block_count = num_b;
    if (num_b == 0u) return out;

    out.succs.resize(num_b);
    out.block_guard.resize(num_b);
    out.taken_succ.resize(num_b);
    out.fall_succ.resize(num_b);
    std::vector<std::vector<std::size_t>> preds(num_b);

    std::size_t intra_edges = 0u;
    std::set<std::uint64_t> loop_hdr_set{};

    for (const CallGraphEdge& e : cfg.edges) {
        const auto fit = out.id_to_idx.find(e.from_node_id);
        const auto tit = out.id_to_idx.find(e.to_node_id);
        if (fit == out.id_to_idx.end() || tit == out.id_to_idx.end()) continue;
        const std::size_t u = fit->second;
        const std::size_t v = tit->second;
        ++intra_edges;
        if (std::ranges::find(out.succs[u], v) == out.succs[u].end()) {
            out.succs[u].push_back(v);
            preds[v].push_back(u);
        }
        const std::uint64_t u_va = out.blocks[u]->instructions.front().address;
        const std::uint64_t v_va = out.blocks[v]->instructions.front().address;
        if (v_va <= u_va) {
            loop_hdr_set.insert(v_va);
        }
        if (e.kind == CallGraphEdgeKind::ConditionalBranch || e.label == "taken" || e.label == "true") {
            out.taken_succ[u] = v;
        } else if (e.kind == CallGraphEdgeKind::Fallthrough || e.label == "fallthrough" || e.label == "false") {
            out.fall_succ[u] = v;
        }
    }

    out.summary.edge_count = intra_edges;
    out.summary.cyclomatic_complexity =
        (intra_edges + 2u > num_b) ? (intra_edges + 2u - num_b) : 1u;
    out.summary.loop_headers.assign(loop_hdr_set.begin(), loop_hdr_set.end());

    for (std::size_t b = 0u; b < num_b; ++b) {
        if (!out.taken_succ[b].has_value() && !out.fall_succ[b].has_value()) continue;
        // Require an actual conditional branch edge from block b
        const bool has_cond = out.taken_succ[b].has_value() ||
                              std::ranges::any_of(cfg.edges, [&](const CallGraphEdge& e) {
                                  return e.from_node_id == out.blocks[b]->id &&
                                         e.kind == CallGraphEdgeKind::ConditionalBranch;
                              });
        if (!has_cond) continue;

        const auto& insns = out.blocks[b]->instructions;
        const GraphInstruction& term = insns.back();
        std::string cmp_str{};
        if (insns.size() >= 2u) {
            for (std::size_t rev = insns.size() - 1u; rev > 0u && (insns.size() - rev) <= 4u; --rev) {
                const GraphInstruction& cand = insns[rev - 1u];
                const std::string cm = lower_ascii_str(cand.mnemonic);
                if (is_comparison_mnemonic(cm)) {
                    cmp_str = cand.operands.empty()
                                  ? cand.mnemonic
                                  : (cand.mnemonic + " " + cand.operands);
                    break;
                }
            }
        }

        GuardBranchSummary gb{};
        gb.address = term.address;
        gb.comparison = std::move(cmp_str);
        gb.branch = term.operands.empty() ? term.mnemonic : (term.mnemonic + " " + term.operands);
        if (out.taken_succ[b].has_value()) {
            gb.taken_target = out.blocks[*out.taken_succ[b]]->instructions.front().address;
        } else if (term.branch_target.has_value()) {
            gb.taken_target = term.branch_target;
        }
        if (out.fall_succ[b].has_value()) {
            gb.fallthrough_target = out.blocks[*out.fall_succ[b]]->instructions.front().address;
        }
        gb.source_file = term.source_file;
        gb.source_line = term.source_line;

        out.block_guard[b] = gb;
        if (out.summary.guard_branches.size() < 64u) {
            out.summary.guard_branches.push_back(gb);
        }
    }

    // Iterative dominator computation (capped at 512 blocks for O(B^2) bounded speed)
    if (num_b <= 512u) {
        out.dom.assign(num_b, std::vector<bool>(num_b, true));
        out.dom[0].assign(num_b, false);
        out.dom[0][0] = true;
        for (std::size_t b = 1u; b < num_b; ++b) {
            if (preds[b].empty()) {
                out.dom[b].assign(num_b, false);
                out.dom[b][b] = true;
            }
        }

        bool changed = true;
        std::size_t iter = 0u;
        while (changed && iter++ < 64u) {
            changed = false;
            for (std::size_t b = 1u; b < num_b; ++b) {
                if (preds[b].empty()) continue;
                std::vector<bool> next(num_b, true);
                bool any_pred = false;
                for (const std::size_t p : preds[b]) {
                    any_pred = true;
                    for (std::size_t d = 0u; d < num_b; ++d) {
                        next[d] = next[d] && out.dom[p][d];
                    }
                }
                if (!any_pred) next.assign(num_b, false);
                next[b] = true;
                if (next != out.dom[b]) {
                    out.dom[b] = std::move(next);
                    changed = true;
                }
            }
        }
    }
    return out;
}

[[nodiscard]] bool cfg_can_reach_without_block(
    const AnalyzedCfgDominators& info,
    std::size_t start_idx,
    std::size_t goal_idx,
    std::size_t forbidden_idx) {
    if (start_idx == goal_idx) return true;
    if (start_idx == forbidden_idx) return false;
    std::vector<bool> vis(info.blocks.size(), false);
    std::deque<std::size_t> q{start_idx};
    vis[start_idx] = true;
    while (!q.empty()) {
        const std::size_t u = q.front();
        q.pop_front();
        for (const std::size_t v : info.succs[u]) {
            if (v == goal_idx) return true;
            if (v != forbidden_idx && !vis[v]) {
                vis[v] = true;
                q.push_back(v);
            }
        }
    }
    return false;
}

[[nodiscard]] std::vector<GuardBranchSummary> collect_dominating_guards_for_site(
    const AnalyzedCfgDominators& info,
    std::uint64_t call_site_va) {
    std::vector<GuardBranchSummary> guards{};
    if (info.blocks.empty() || info.dom.empty()) return guards;

    std::optional<std::size_t> site_blk{};
    for (std::size_t b = 0u; b < info.blocks.size(); ++b) {
        const CallGraphNode& node = *info.blocks[b];
        for (const GraphInstruction& ins : node.instructions) {
            if (ins.address == call_site_va) {
                site_blk = b;
                break;
            }
        }
        if (site_blk.has_value()) break;
    }
    if (!site_blk.has_value()) return guards;

    const std::size_t target_b = *site_blk;
    for (std::size_t d = 0u; d < info.blocks.size() && guards.size() < 16u; ++d) {
        if (d == target_b || !info.dom[target_b][d] || !info.block_guard[d].has_value()) {
            continue;
        }
        GuardBranchSummary gb = *info.block_guard[d];
        const bool via_taken =
            info.taken_succ[d].has_value() &&
            cfg_can_reach_without_block(info, *info.taken_succ[d], target_b, d);
        const bool via_fall =
            info.fall_succ[d].has_value() &&
            cfg_can_reach_without_block(info, *info.fall_succ[d], target_b, d);
        if (via_taken && !via_fall) gb.arm_toward_target = "taken";
        else if (via_fall && !via_taken) gb.arm_toward_target = "fallthrough";
        guards.push_back(std::move(gb));
    }
    return guards;
}

} // namespace

HeadlessTraceReport BinaryDissectionSession::trace_to_sinks(
    std::span<const std::string> sink_queries,
    std::span<const std::string> from_queries,
    std::size_t max_depth,
    std::size_t max_paths_per_sink) {
    ensure_xrefs_and_strings();
    max_depth = std::clamp<std::size_t>(max_depth, 1u, 16u);
    max_paths_per_sink = std::clamp<std::size_t>(max_paths_per_sink, 1u, 128u);

    HeadlessTraceReport report{};
    report.binary_path = binary_path_;
    report.architecture = image_->architecture();
    report.max_depth = max_depth;

    // Build canonical node table across functions and imports
    struct CallNodeMeta {
        std::uint64_t va = 0;
        std::string label{};
        bool is_import = false;
        std::optional<SymbolRecord> sym{};
    };
    std::map<std::uint64_t, CallNodeMeta> node_meta{};
    for (const FunctionEntry& fn : function_index_.entries()) {
        if (thunk_to_import_va_.contains(fn.virtual_address)) continue;
        node_meta.try_emplace(fn.virtual_address, CallNodeMeta{
            .va = fn.virtual_address,
            .label = fn.display_name(true),
            .is_import = false,
            .sym = SymbolRecord{
                .name = fn.display_name(true),
                .raw_name = !fn.raw_name.empty() ? fn.raw_name : fn.name,
                .demangled_name = fn.demangled_name,
                .source = SymbolSource::ImageSymbol,
                .virtual_address = fn.virtual_address,
                .file_offset = fn.file_offset,
                .size = fn.size,
                .function = true,
            },
        });
    }
    for (const SymbolRecord& sr : symbol_index_.records()) {
        if (!sr.virtual_address.has_value() || *sr.virtual_address == 0u) continue;
        const std::uint64_t va = *sr.virtual_address;
        if (thunk_to_import_va_.contains(va)) continue;
        const bool is_imp = (sr.source == SymbolSource::Import || sr.external);
        const SymbolRecord enr = enrich_sym_display(sr);
        auto [it, inserted] = node_meta.try_emplace(va, CallNodeMeta{
            .va = va,
            .label = enr.display_name(true),
            .is_import = is_imp,
            .sym = enr,
        });
        if (!inserted && is_imp) {
            it->second.is_import = true;
        }
    }

    // Build directed call edges: caller_va -> vector<(callee_va, call_site_va)>
    struct OutEdge {
        std::uint64_t callee_va = 0;
        std::uint64_t site_va = 0;
    };
    std::unordered_map<std::uint64_t, std::vector<OutEdge>> adj{};
    std::unordered_map<std::uint64_t, std::set<std::uint64_t>> direct_callers_of{};

    for (const Reference& ref : reference_index_.records()) {
        if (ref.kind != ReferenceKind::Call && ref.kind != ReferenceKind::Branch) continue;
        const FunctionEntry* caller_fn = function_index_.find_containing(ref.source);
        if (caller_fn == nullptr) continue;
        const std::uint64_t caller_va = caller_fn->virtual_address;
        if (thunk_to_import_va_.contains(caller_va)) continue;

        // Ignore intra-function branches; only treat inter-function branches as tail-calls
        if (ref.kind == ReferenceKind::Branch) {
            if (ref.target >= caller_va &&
                (ref.target - caller_va) < std::max<std::uint64_t>(caller_fn->size, 1u)) {
                continue;
            }
            const bool target_is_fn_or_thunk =
                thunk_to_import_va_.contains(ref.target) ||
                function_index_.find_exact(ref.target) != nullptr ||
                node_meta.contains(ref.target);
            if (!target_is_fn_or_thunk) continue;
        }

        std::uint64_t callee_va = ref.target;
        if (const auto tit = thunk_to_import_va_.find(callee_va); tit != thunk_to_import_va_.end()) {
            callee_va = tit->second;
        } else if (const SymbolRecord* csym =
                       resolve_call_target_for_address(*image_, raw_bytes_, symbol_index_, callee_va);
                   csym != nullptr && csym->virtual_address.has_value() && *csym->virtual_address != 0u) {
            callee_va = *csym->virtual_address;
        }
        if (callee_va == caller_va) continue;

        if (!node_meta.contains(callee_va)) {
            const SymbolRecord* s = symbol_index_.find_exact_address(callee_va);
            const std::string lbl =
                s != nullptr ? enrich_sym_display(*s).display_name(true)
                             : std::format("sub_{:X}", callee_va);
            node_meta.emplace(callee_va, CallNodeMeta{
                .va = callee_va,
                .label = lbl,
                .is_import = (s != nullptr && (s->source == SymbolSource::Import || s->external)),
                .sym = s != nullptr ? std::optional<SymbolRecord>(enrich_sym_display(*s)) : std::nullopt,
            });
        }

        auto& edges = adj[caller_va];
        const bool dup = std::ranges::any_of(edges, [&](const OutEdge& e) {
            return e.callee_va == callee_va && e.site_va == ref.source;
        });
        if (!dup) {
            edges.push_back(OutEdge{.callee_va = callee_va, .site_va = ref.source});
            direct_callers_of[callee_va].insert(caller_va);
        }
    }
    for (auto& [_, edges] : adj) {
        std::ranges::sort(edges, [](const OutEdge& a, const OutEdge& b) {
            if (a.site_va != b.site_va) return a.site_va < b.site_va;
            return a.callee_va < b.callee_va;
        });
    }

    // Determine ordered entry root VAs
    std::vector<std::uint64_t> entry_vas{};
    std::unordered_set<std::uint64_t> seen_roots{};
    auto push_root = [&](std::uint64_t va) {
        if (va == 0u || thunk_to_import_va_.contains(va)) return;
        if (seen_roots.insert(va).second) {
            entry_vas.push_back(va);
            const auto it = node_meta.find(va);
            report.entry_roots.push_back(
                it != node_meta.end() ? it->second.label : std::format("0x{:X}", va));
        }
    };

    if (!from_queries.empty()) {
        for (const std::string& fq : from_queries) {
            auto sym = resolve_symbol(fq, true);
            if (!sym.has_value() || !sym->virtual_address.has_value()) {
                report.errors.push_back(XrefsQueryError{
                    .query = fq,
                    .error = sym.has_value() ? "--from resolved to symbol without VA"
                                             : sym.error().message,
                });
                continue;
            }
            push_root(*sym->virtual_address);
        }
    } else {
        // 1. User entry (`main`, `wmain`, `WinMain`, `wWinMain`, `DllMain`) & `build_entry_call_graph`
        for (const char* main_name : {"main", "wmain", "WinMain", "wWinMain", "DllMain"}) {
            if (auto m = resolve_symbol(main_name, true);
                m.has_value() && m->virtual_address.has_value()) {
                push_root(*m->virtual_address);
            }
        }
        const CallGraph entry_cg = build_entry_call_graph(*image_, symbol_index_);
        for (const CallGraphNode& n : entry_cg.nodes) {
            if ((n.id == "user_entry" || n.id == "entry_symbol") &&
                n.bytes.start.virtual_address.has_value()) {
                push_root(*n.bytes.start.virtual_address);
            }
        }
        if (image_->entry_point() != 0u) {
            push_root(image_->entry_point());
        }
        // 2. Exported functions & Init/Fini/TLS callbacks
        for (const FunctionEntry& fn : function_index_.entries()) {
            if (fn.origin == FunctionOrigin::ExportedEntry ||
                fn.origin == FunctionOrigin::InitFiniOrTlsCallback ||
                fn.origin == FunctionOrigin::EntryPoint) {
                push_root(fn.virtual_address);
            }
        }
        // 3. C++ RTTI / vtable virtual method entry points
        for (const peelf::RecoveredClassRecord& cls : rtti_report_.classes) {
            for (const peelf::RecoveredVtable& vt : cls.vtables) {
                for (const peelf::VtableMethodSlot& sl : vt.slots) {
                    if (!sl.is_pure_virtual && sl.target_va != 0u) push_root(sl.target_va);
                }
            }
        }
    }

    if (!from_queries.empty() && entry_vas.empty()) {
        return report;
    }

    std::map<std::uint64_t, AnalyzedCfgDominators> dom_cache{};
    auto get_dom_info = [&](std::uint64_t fn_va) -> const AnalyzedCfgDominators* {
        if (const auto it = dom_cache.find(fn_va); it != dom_cache.end()) {
            return &it->second;
        }
        const auto mit = node_meta.find(fn_va);
        if (mit == node_meta.end() || !mit->second.sym.has_value()) return nullptr;
        const CallGraph& cfg = cached_function_cfg(*mit->second.sym);
        auto [ins_it, _] = dom_cache.emplace(fn_va, analyze_cfg_and_dominators(cfg));
        return &ins_it->second;
    };

    for (const std::string& sq : sink_queries) {
        auto sink_sym = resolve_symbol(sq, false);
        if (!sink_sym.has_value() || !sink_sym->virtual_address.has_value()) {
            report.errors.push_back(XrefsQueryError{
                .query = sq,
                .error = sink_sym.has_value() ? "Sink symbol has no virtual address"
                                              : sink_sym.error().message,
            });
            continue;
        }

        std::uint64_t primary_sink_va = *sink_sym->virtual_address;
        if (const auto tit = thunk_to_import_va_.find(primary_sink_va);
            tit != thunk_to_import_va_.end()) {
            primary_sink_va = tit->second;
        }
        std::unordered_set<std::uint64_t> sink_vas{primary_sink_va};
        const bool sink_is_imp =
            (sink_sym->source == SymbolSource::Import || sink_sym->external ||
             (node_meta.contains(primary_sink_va) && node_meta.at(primary_sink_va).is_import));
        if (sink_is_imp) {
            const std::string_view bare = strip_lib_and_version(
                !sink_sym->raw_name.empty() ? std::string_view{sink_sym->raw_name}
                                            : std::string_view{sink_sym->name});
            if (!bare.empty()) {
                for (const SymbolRecord& sr : symbol_index_.records()) {
                    if (!sr.virtual_address.has_value()) continue;
                    const std::string_view ob = strip_lib_and_version(
                        !sr.raw_name.empty() ? std::string_view{sr.raw_name}
                                             : std::string_view{sr.name});
                    if (ob == bare) {
                        std::uint64_t cva = *sr.virtual_address;
                        if (const auto tit = thunk_to_import_va_.find(cva);
                            tit != thunk_to_import_va_.end()) {
                            cva = tit->second;
                        }
                        sink_vas.insert(cva);
                    }
                }
            }
        }

        SinkTraceResult sres{};
        sres.sink_query = sq;
        sres.sink_symbol = sink_sym->display_name(true);
        sres.sink_va = primary_sink_va;
        sres.is_import = sink_is_imp;
        sres.entry_roots_considered = entry_vas.size();
        for (const std::uint64_t sva : sink_vas) {
            if (const auto dit = direct_callers_of.find(sva); dit != direct_callers_of.end()) {
                sres.direct_caller_count += dit->second.size();
            }
        }

        // Bounded shortest-path BFS from `entry_vas` to `sink_vas`
        struct PathStep {
            std::uint64_t caller_va = 0;
            std::uint64_t site_va = 0;
            std::uint64_t callee_va = 0;
        };
        struct BfsState {
            std::uint64_t entry_va = 0;
            std::uint64_t current_va = 0;
            std::vector<PathStep> steps{};
        };

        std::deque<BfsState> queue{};
        for (const std::uint64_t rva : entry_vas) {
            if (!sink_vas.contains(rva)) {
                queue.push_back(BfsState{.entry_va = rva, .current_va = rva, .steps = {}});
            }
        }

        constexpr std::size_t kMaxExpandedStates = 16384u;
        std::size_t expanded = 0u;

        while (!queue.empty() && sres.paths.size() < max_paths_per_sink) {
            if (expanded >= kMaxExpandedStates) {
                sres.paths_truncated = true;
                break;
            }
            BfsState cur = std::move(queue.front());
            queue.pop_front();
            ++expanded;

            const auto ait = adj.find(cur.current_va);
            if (ait == adj.end()) continue;

            // Deduplicate multi-callsites between the same pair (u -> v) during path search
            // to keep distinct call chains diverse while picking the earliest call site.
            std::unordered_set<std::uint64_t> seen_callee_in_node{};
            for (const OutEdge& edge : ait->second) {
                if (!seen_callee_in_node.insert(edge.callee_va).second) continue;

                // Cycle check on simple path
                if (edge.callee_va == cur.entry_va) continue;
                const bool in_path = std::ranges::any_of(cur.steps, [&](const PathStep& ps) {
                    return ps.callee_va == edge.callee_va;
                });
                if (in_path) continue;

                std::vector<PathStep> next_steps = cur.steps;
                next_steps.push_back(PathStep{
                    .caller_va = cur.current_va,
                    .site_va = edge.site_va,
                    .callee_va = edge.callee_va,
                });

                if (sink_vas.contains(edge.callee_va)) {
                    if (sres.paths.size() >= max_paths_per_sink) {
                        sres.paths_truncated = true;
                        break;
                    }
                    TraceCallPath tpath{};
                    tpath.entry_va = cur.entry_va;
                    tpath.entry_symbol = node_meta.contains(cur.entry_va)
                                             ? node_meta.at(cur.entry_va).label
                                             : std::format("sub_{:X}", cur.entry_va);
                    tpath.sink_va = edge.callee_va;
                    tpath.sink_symbol = sres.sink_symbol;

                    for (const PathStep& ps : next_steps) {
                        TraceCallHop hop{};
                        hop.caller_va = ps.caller_va;
                        hop.caller = node_meta.contains(ps.caller_va)
                                         ? node_meta.at(ps.caller_va).label
                                         : std::format("sub_{:X}", ps.caller_va);
                        hop.call_site_va = ps.site_va;
                        hop.callee_va = ps.callee_va;
                        hop.callee = sink_vas.contains(ps.callee_va)
                                         ? sres.sink_symbol
                                         : (node_meta.contains(ps.callee_va)
                                                ? node_meta.at(ps.callee_va).label
                                                : std::format("sub_{:X}", ps.callee_va));
                        if (const SourceLineMapping* sl =
                                resolve_instruction_source_line(ps.site_va, ps.caller_va, 64u)) {
                            hop.source_file = pick_source_path_display(*sl);
                            hop.source_line = sl->line;
                        }
                        if (const AnalyzedCfgDominators* dom_info = get_dom_info(ps.caller_va)) {
                            hop.dominating_guards =
                                collect_dominating_guards_for_site(*dom_info, ps.site_va);
                        }
                        tpath.hops.push_back(std::move(hop));
                    }
                    sres.paths.push_back(std::move(tpath));
                } else if (next_steps.size() < max_depth && !node_meta.at(edge.callee_va).is_import) {
                    queue.push_back(BfsState{
                        .entry_va = cur.entry_va,
                        .current_va = edge.callee_va,
                        .steps = std::move(next_steps),
                    });
                }
            }
        }

        report.traces.push_back(std::move(sres));
    }

    return report;
}

peelf::Result<FunctionDissectionRecord> BinaryDissectionSession::dissect_function(
    std::string_view query,
    std::size_t max_instructions,
    std::size_t max_xrefs) {
    ensure_xrefs_and_strings();
    max_instructions = std::clamp<std::size_t>(max_instructions, 1u, 4096u);
    max_xrefs = std::clamp<std::size_t>(max_xrefs, 1u, 512u);

    auto sym_res = resolve_symbol(query, true);
    if (!sym_res.has_value()) return std::unexpected(sym_res.error());
    const SymbolRecord& sym = *sym_res;

    const auto extent =
        discover_function_extent(*image_, symbol_index_, sym, raw_bytes_.size(), 65536u);
    if (!extent.has_value() || extent->size == 0u || extent->file_offset >= raw_bytes_.size()) {
        return peelf::make_error(std::format(
            "Unable to discover executable bytes for '{}' in '{}'",
            sym.display_name(true),
            binary_path_.string()));
    }

    FunctionDissectionRecord rec{};
    rec.query = std::string(query);
    rec.symbol = sym.display_name(true);
    rec.raw_symbol = !sym.raw_name.empty() ? sym.raw_name : sym.name;
    rec.demangled_symbol = !sym.demangled_name.empty() ? sym.demangled_name : rec.symbol;
    rec.virtual_address = extent->virtual_address;
    rec.file_offset = extent->file_offset;
    rec.size = extent->size;

    const ResolvedSourceSpan src_span =
        resolve_function_source_span(extent->virtual_address, extent->size);
    rec.source_file = src_span.source_file;
    rec.source_line_start = src_span.line_start;
    rec.source_line_end = src_span.line_end;

    // 1. Xrefs (incoming + outgoing)
    const std::string exact_hex = std::format("0x{:X}", extent->virtual_address);
    if (auto xr = harvest_xrefs(exact_hex, max_xrefs); xr.has_value()) {
        rec.xrefs_to_total = xr->xrefs_to_total;
        rec.xrefs_to_truncated = xr->xrefs_to_truncated;
        rec.xrefs_to = std::move(xr->xrefs_to);
        rec.xrefs_from = std::move(xr->xrefs_from);
    }

    // 2. CFG + Posture + Parameters & Locals
    SymbolRecord extent_sym = sym;
    extent_sym.virtual_address = extent->virtual_address;
    extent_sym.file_offset = extent->file_offset;
    extent_sym.size = extent->size;
    const CallGraph& cfg = cached_function_cfg(extent_sym);

    inspect_function_posture_and_stack(
        cfg,
        image_->architecture(),
        extent->virtual_address,
        debug_function_vars_,
        rec.xrefs_from,
        rec.posture,
        rec.parameters,
        rec.locals);

    const AnalyzedCfgDominators cfg_dom = analyze_cfg_and_dominators(cfg);
    rec.cfg_summary = cfg_dom.summary;

    // 3. StructuredPseudoC Decompilation
    if (auto dec = decompile_function(exact_hex); dec.has_value()) {
        constexpr std::size_t kMaxPseudoCBytes = 32768u;
        if (dec->pseudo_c.size() > kMaxPseudoCBytes) {
            rec.pseudo_c = dec->pseudo_c.substr(0u, kMaxPseudoCBytes) + "\n/* ... truncated ... */\n";
        } else {
            rec.pseudo_c = std::move(dec->pseudo_c);
        }
    }

    // 4. Annotated Disassembly (linearized across CFG basic blocks in address order)
    std::unordered_map<std::uint64_t, std::string> site_to_call_sym{};
    for (const OutgoingCallXref& c : rec.xrefs_from.calls) {
        site_to_call_sym.emplace(c.site_va, c.symbol);
    }
    for (const OutgoingCallXref& c : rec.xrefs_from.imports) {
        site_to_call_sym.emplace(c.site_va, c.symbol);
    }
    std::unordered_map<std::uint64_t, std::string> site_to_str_preview{};
    for (const OutgoingStringXref& s : rec.xrefs_from.strings) {
        site_to_str_preview.emplace(s.site_va, s.value);
    }

    std::vector<const GraphInstruction*> all_insns{};
    for (const CallGraphNode* bb : cfg_dom.blocks) {
        for (const GraphInstruction& gi : bb->instructions) {
            all_insns.push_back(&gi);
        }
    }
    std::ranges::sort(all_insns, [](const GraphInstruction* a, const GraphInstruction* b) {
        return a->address < b->address;
    });
    const auto u_end = std::ranges::unique(
        all_insns, [](const GraphInstruction* a, const GraphInstruction* b) {
            return a->address == b->address;
        });
    all_insns.erase(u_end.begin(), u_end.end());

    rec.instruction_total = all_insns.size();
    if (all_insns.size() > max_instructions) {
        rec.disassembly_truncated = true;
        all_insns.resize(max_instructions);
    }
    rec.annotated_disassembly.reserve(all_insns.size());
    for (const GraphInstruction* gi : all_insns) {
        AnnotatedDisasmLine dl{};
        dl.address = gi->address;
        dl.mnemonic = gi->mnemonic;
        dl.operands = gi->operands;
        dl.source_file = gi->source_file;
        dl.source_line = gi->source_line;
        if (const auto cit = site_to_call_sym.find(gi->address); cit != site_to_call_sym.end()) {
            dl.target_symbol = cit->second;
        }
        if (const auto sit = site_to_str_preview.find(gi->address); sit != site_to_str_preview.end()) {
            dl.string_preview = sit->second;
        }
        rec.annotated_disassembly.push_back(std::move(dl));
    }

    return rec;
}

namespace {

void append_json_source_loc_fields(
    std::string& out,
    std::string_view source_file,
    std::uint32_t source_line,
    bool leading_comma = true) {
    if (source_file.empty() || source_line == 0u) return;
    if (leading_comma) out += ", ";
    out += "\"source_file\": ";
    append_json_str(out, source_file);
    out += std::format(", \"source_line\": {}", source_line);
}

void append_xrefs_to_json_array(
    std::string& out,
    std::span<const IncomingXrefItem> items,
    std::string_view indent) {
    out.push_back('[');
    for (std::size_t i = 0u; i < items.size(); ++i) {
        const IncomingXrefItem& x = items[i];
        out += (i == 0u) ? "\n" : ",\n";
        out += indent;
        out += std::format(
            "  {{ \"site_va\": \"0x{:X}\", \"target_va\": \"0x{:X}\", \"kind\": ",
            x.site_va, x.target_va);
        append_json_str(out, x.kind);
        out += ", \"confidence\": ";
        append_json_str(out, x.confidence);
        out += ", \"caller_symbol\": ";
        if (!x.caller_symbol.empty()) append_json_str(out, x.caller_symbol);
        else out += "null";
        out += ", \"caller_va\": ";
        if (x.caller_va.has_value()) out += std::format("\"0x{:X}\"", *x.caller_va);
        else out += "null";
        out += ", \"instruction\": ";
        append_json_str(out, x.instruction);
        append_json_source_loc_fields(out, x.source_file, x.source_line, true);
        out += " }";
    }
    if (!items.empty()) {
        out.push_back('\n');
        out += indent;
    }
    out.push_back(']');
}

void append_xrefs_from_json_obj(
    std::string& out,
    const OutgoingXrefsBundle& xf,
    std::string_view indent) {
    out += "{\n";
    auto emit_calls = [&](std::string_view field, std::span<const OutgoingCallXref> vec, bool comma_after) {
        out += indent;
        out += std::format("  \"{}\": [", field);
        for (std::size_t i = 0u; i < vec.size(); ++i) {
            const OutgoingCallXref& c = vec[i];
            out += (i == 0u) ? "\n" : ",\n";
            out += indent;
            out += std::format("    {{ \"site_va\": \"0x{:X}\", \"target_va\": \"0x{:X}\", \"symbol\": ",
                               c.site_va, c.target_va);
            append_json_str(out, c.symbol);
            if (!c.library.empty()) {
                out += ", \"library\": ";
                append_json_str(out, c.library);
            }
            out += ", \"instruction\": ";
            append_json_str(out, c.instruction);
            append_json_source_loc_fields(out, c.source_file, c.source_line, true);
            out += " }";
        }
        if (!vec.empty()) { out.push_back('\n'); out += indent; out += "  "; }
        out += comma_after ? "],\n" : "]\n";
    };

    emit_calls("calls", xf.calls, true);
    emit_calls("imports", xf.imports, true);

    out += indent;
    out += "  \"strings\": [";
    for (std::size_t i = 0u; i < xf.strings.size(); ++i) {
        const OutgoingStringXref& s = xf.strings[i];
        out += (i == 0u) ? "\n" : ",\n";
        out += indent;
        out += std::format("    {{ \"site_va\": \"0x{:X}\", \"target_va\": \"0x{:X}\", \"value\": ",
                           s.site_va, s.target_va);
        append_json_str(out, s.value);
        out += ", \"encoding\": ";
        append_json_str(out, s.encoding);
        out += ", \"section\": ";
        append_json_str(out, s.section);
        out += ", \"instruction\": ";
        append_json_str(out, s.instruction);
        append_json_source_loc_fields(out, s.source_file, s.source_line, true);
        out += " }";
    }
    if (!xf.strings.empty()) { out.push_back('\n'); out += indent; out += "  "; }
    out += "],\n";

    out += indent;
    out += "  \"globals\": [";
    for (std::size_t i = 0u; i < xf.globals.size(); ++i) {
        const OutgoingGlobalXref& g = xf.globals[i];
        out += (i == 0u) ? "\n" : ",\n";
        out += indent;
        out += std::format("    {{ \"site_va\": \"0x{:X}\", \"target_va\": \"0x{:X}\", \"symbol\": ",
                           g.site_va, g.target_va);
        append_json_str(out, g.symbol);
        out += ", \"kind\": ";
        append_json_str(out, g.kind);
        out += ", \"section\": ";
        append_json_str(out, g.section);
        out += ", \"instruction\": ";
        append_json_str(out, g.instruction);
        append_json_source_loc_fields(out, g.source_file, g.source_line, true);
        out += " }";
    }
    if (!xf.globals.empty()) { out.push_back('\n'); out += indent; out += "  "; }
    out += "]\n";
    out += indent;
    out.push_back('}');
}

void append_guard_json(std::string& out, const GuardBranchSummary& gb) {
    out += std::format("{{ \"address\": \"0x{:X}\", \"comparison\": ", gb.address);
    append_json_str(out, gb.comparison);
    out += ", \"branch\": ";
    append_json_str(out, gb.branch);
    if (!gb.arm_toward_target.empty()) {
        out += ", \"arm_toward_call\": ";
        append_json_str(out, gb.arm_toward_target);
    }
    if (gb.taken_target.has_value()) {
        out += std::format(", \"taken_target\": \"0x{:X}\"", *gb.taken_target);
    }
    if (gb.fallthrough_target.has_value()) {
        out += std::format(", \"fallthrough_target\": \"0x{:X}\"", *gb.fallthrough_target);
    }
    append_json_source_loc_fields(out, gb.source_file, gb.source_line, true);
    out += " }";
}

void append_errors_json_array(std::string& out, std::span<const XrefsQueryError> errors) {
    out += "  \"errors\": [";
    for (std::size_t i = 0u; i < errors.size(); ++i) {
        out += (i == 0u) ? "\n" : ",\n";
        out += "    { \"query\": ";
        append_json_str(out, errors[i].query);
        out += ", \"error\": ";
        append_json_str(out, errors[i].error);
        out += " }";
    }
    if (!errors.empty()) out += "\n  ";
    out += "]\n";
}

} // namespace

std::string format_decompile_report_text(const HeadlessDecompileReport& report) {
    std::string out{};
    for (std::size_t i = 0u; i < report.functions.size(); ++i) {
        const DecompiledFunctionItem& fn = report.functions[i];
        if (i > 0u) out += "\n";
        out += std::format("/* Function: {} @ 0x{:X} (size={} bytes",
                           fn.symbol, fn.virtual_address, fn.size);
        if (!fn.source_file.empty() && fn.source_line > 0u) {
            out += std::format(", source={}:{}", fn.source_file, fn.source_line);
        }
        out += std::format(", provider={}) */\n", fn.provider);
        out += fn.pseudo_c;
        if (!out.empty() && out.back() != '\n') out.push_back('\n');
    }
    for (const XrefsQueryError& err : report.errors) {
        out += std::format("/* Error decompiling '{}': {} */\n", err.query, err.error);
    }
    return out;
}

std::string format_decompile_report_json(const HeadlessDecompileReport& report) {
    std::string out{};
    out.reserve(1024u + report.functions.size() * 1024u);
    out += "{\n  \"schema\": \"peelf_decompile/1\",\n  \"binary\": ";
    append_json_str(out, report.binary_path.generic_string());
    out += ",\n  \"architecture\": ";
    append_json_str(out, peelf::to_string(report.architecture));
    out += ",\n  \"functions\": [";
    for (std::size_t i = 0u; i < report.functions.size(); ++i) {
        const DecompiledFunctionItem& fn = report.functions[i];
        out += (i == 0u) ? "\n" : ",\n";
        out += "    {\n      \"query\": ";
        append_json_str(out, fn.query);
        out += ",\n      \"symbol\": ";
        append_json_str(out, fn.symbol);
        out += ",\n      \"raw_symbol\": ";
        append_json_str(out, fn.raw_symbol);
        out += std::format(",\n      \"virtual_address\": \"0x{:X}\",\n      \"file_offset\": ",
                           fn.virtual_address);
        if (fn.file_offset.has_value()) out += std::format("\"0x{:X}\"", *fn.file_offset);
        else out += "null";
        out += std::format(",\n      \"size\": {},\n      \"source_file\": ", fn.size);
        if (!fn.source_file.empty()) append_json_str(out, fn.source_file);
        else out += "null";
        out += ",\n      \"source_line\": ";
        if (fn.source_line > 0u) out += std::to_string(fn.source_line);
        else out += "null";
        out += ",\n      \"provider\": ";
        append_json_str(out, fn.provider);
        out += ",\n      \"pseudo_c\": ";
        append_json_str(out, fn.pseudo_c);
        out += "\n    }";
    }
    if (!report.functions.empty()) out += "\n  ";
    out += "],\n";
    append_errors_json_array(out, report.errors);
    out += "}\n";
    return out;
}

std::string format_xrefs_report_text(const HeadlessXrefsReport& report) {
    std::string out{};
    for (const XrefsTargetResult& t : report.targets) {
        out += std::format("[Xrefs: {} ({}) @ 0x{:X}]\n", t.symbol, t.target_kind, t.virtual_address);
        if (!t.matched_string.empty()) {
            out += std::format("  Matched String: \"{}\"\n", t.matched_string);
        }
        if (!t.source_file.empty() && t.source_line > 0u) {
            out += std::format("  Source: {}:{}\n", t.source_file, t.source_line);
        }
        out += std::format("  Incoming (xrefs_to): {} shown (total={})\n",
                           t.xrefs_to.size(), t.xrefs_to_total);
        for (const IncomingXrefItem& x : t.xrefs_to) {
            out += std::format("    [{}] 0x{:X} in {} ({})",
                               x.kind, x.site_va,
                               x.caller_symbol.empty() ? "<unknown>" : x.caller_symbol,
                               x.instruction);
            if (!x.source_file.empty() && x.source_line > 0u) {
                out += std::format(" [{}:{}]", x.source_file, x.source_line);
            }
            out.push_back('\n');
        }
        if (t.has_xrefs_from) {
            out += std::format("  Outgoing (xrefs_from): calls={} imports={} strings={} globals={}\n",
                               t.xrefs_from.calls.size(),
                               t.xrefs_from.imports.size(),
                               t.xrefs_from.strings.size(),
                               t.xrefs_from.globals.size());
            for (const OutgoingCallXref& c : t.xrefs_from.calls) {
                out += std::format("    call   0x{:X} -> 0x{:X} {}\n", c.site_va, c.target_va, c.symbol);
            }
            for (const OutgoingCallXref& c : t.xrefs_from.imports) {
                out += std::format("    import 0x{:X} -> 0x{:X} {}\n", c.site_va, c.target_va, c.symbol);
            }
            for (const OutgoingStringXref& s : t.xrefs_from.strings) {
                out += std::format("    string 0x{:X} -> 0x{:X} \"{}\"\n", s.site_va, s.target_va, s.value);
            }
            for (const OutgoingGlobalXref& g : t.xrefs_from.globals) {
                out += std::format("    {} 0x{:X} -> 0x{:X} {}\n", g.kind, g.site_va, g.target_va, g.symbol);
            }
        }
    }
    for (const XrefsQueryError& err : report.errors) {
        out += std::format("[Xrefs Error] {}: {}\n", err.query, err.error);
    }
    return out;
}

std::string format_xrefs_report_json(const HeadlessXrefsReport& report) {
    std::string out{};
    out.reserve(1024u + report.targets.size() * 1024u);
    out += "{\n  \"schema\": \"peelf_xrefs/1\",\n  \"binary\": ";
    append_json_str(out, report.binary_path.generic_string());
    out += ",\n  \"architecture\": ";
    append_json_str(out, peelf::to_string(report.architecture));
    out += ",\n  \"targets\": [";
    for (std::size_t i = 0u; i < report.targets.size(); ++i) {
        const XrefsTargetResult& t = report.targets[i];
        out += (i == 0u) ? "\n" : ",\n";
        out += "    {\n      \"query\": ";
        append_json_str(out, t.query);
        out += ",\n      \"target_kind\": ";
        append_json_str(out, t.target_kind);
        out += ",\n      \"symbol\": ";
        append_json_str(out, t.symbol);
        if (!t.matched_string.empty()) {
            out += ",\n      \"matched_string\": ";
            append_json_str(out, t.matched_string);
        }
        out += std::format(",\n      \"virtual_address\": \"0x{:X}\",\n      \"file_offset\": ",
                           t.virtual_address);
        if (t.file_offset.has_value()) out += std::format("\"0x{:X}\"", *t.file_offset);
        else out += "null";
        out += std::format(",\n      \"size\": {}", t.size);
        if (!t.source_file.empty() && t.source_line > 0u) {
            out += ",\n      \"source_file\": ";
            append_json_str(out, t.source_file);
            out += std::format(",\n      \"source_line\": {}", t.source_line);
        }
        out += std::format(",\n      \"xrefs_to_total\": {},\n      \"xrefs_to_truncated\": {},\n      \"xrefs_to\": ",
                           t.xrefs_to_total, t.xrefs_to_truncated ? "true" : "false");
        append_xrefs_to_json_array(out, t.xrefs_to, "      ");
        if (t.has_xrefs_from) {
            out += ",\n      \"xrefs_from\": ";
            append_xrefs_from_json_obj(out, t.xrefs_from, "      ");
        }
        out += "\n    }";
    }
    if (!report.targets.empty()) out += "\n  ";
    out += "],\n";
    append_errors_json_array(out, report.errors);
    out += "}\n";
    return out;
}

std::string format_trace_report_text(const HeadlessTraceReport& report) {
    std::string out{};
    out += std::format("[Call-Chain Trace: max_depth={} | entry_roots={}]\n",
                       report.max_depth, report.entry_roots.size());
    for (const SinkTraceResult& tr : report.traces) {
        out += std::format("  Sink: {} @ 0x{:X} ({} paths, {} direct callers)\n",
                           tr.sink_symbol, tr.sink_va, tr.paths.size(), tr.direct_caller_count);
        for (std::size_t pi = 0u; pi < tr.paths.size(); ++pi) {
            const TraceCallPath& p = tr.paths[pi];
            out += std::format("    Path [{}]: {} -> {} ({} hops)\n",
                               pi, p.entry_symbol, p.sink_symbol, p.hops.size());
            for (const TraceCallHop& h : p.hops) {
                out += std::format("      {} @ 0x{:X} -> {}", h.caller, h.call_site_va, h.callee);
                if (!h.source_file.empty() && h.source_line > 0u) {
                    out += std::format(" [{}:{}]", h.source_file, h.source_line);
                }
                out.push_back('\n');
                for (const GuardBranchSummary& g : h.dominating_guards) {
                    out += std::format("        guard @ 0x{:X}: {} ; {}{}\n",
                                       g.address,
                                       g.comparison.empty() ? "<cond>" : g.comparison,
                                       g.branch,
                                       g.arm_toward_target.empty() ? "" : (" [" + g.arm_toward_target + "]"));
                }
            }
        }
    }
    for (const XrefsQueryError& err : report.errors) {
        out += std::format("[Trace Error] {}: {}\n", err.query, err.error);
    }
    return out;
}

std::string format_trace_report_json(const HeadlessTraceReport& report) {
    std::string out{};
    out.reserve(1024u + report.traces.size() * 1024u);
    out += "{\n  \"schema\": \"peelf_trace/1\",\n  \"binary\": ";
    append_json_str(out, report.binary_path.generic_string());
    out += ",\n  \"architecture\": ";
    append_json_str(out, peelf::to_string(report.architecture));
    out += std::format(",\n  \"max_depth\": {},\n  \"entry_roots\": [", report.max_depth);
    for (std::size_t i = 0u; i < report.entry_roots.size(); ++i) {
        out += (i == 0u) ? "\n    " : ",\n    ";
        append_json_str(out, report.entry_roots[i]);
    }
    if (!report.entry_roots.empty()) out += "\n  ";
    out += "],\n  \"traces\": [";
    for (std::size_t ti = 0u; ti < report.traces.size(); ++ti) {
        const SinkTraceResult& tr = report.traces[ti];
        out += (ti == 0u) ? "\n" : ",\n";
        out += "    {\n      \"sink_query\": ";
        append_json_str(out, tr.sink_query);
        out += ",\n      \"sink_symbol\": ";
        append_json_str(out, tr.sink_symbol);
        out += std::format(",\n      \"sink_va\": \"0x{:X}\",\n      \"is_import\": {},\n"
                           "      \"entry_roots_considered\": {},\n      \"direct_caller_count\": {},\n"
                           "      \"paths_truncated\": {},\n      \"paths\": [",
                           tr.sink_va,
                           tr.is_import ? "true" : "false",
                           tr.entry_roots_considered,
                           tr.direct_caller_count,
                           tr.paths_truncated ? "true" : "false");
        for (std::size_t pi = 0u; pi < tr.paths.size(); ++pi) {
            const TraceCallPath& p = tr.paths[pi];
            out += (pi == 0u) ? "\n" : ",\n";
            out += "        {\n          \"entry_symbol\": ";
            append_json_str(out, p.entry_symbol);
            out += std::format(",\n          \"entry_va\": \"0x{:X}\",\n          \"sink_symbol\": ", p.entry_va);
            append_json_str(out, p.sink_symbol);
            out += std::format(",\n          \"sink_va\": \"0x{:X}\",\n          \"hops\": [", p.sink_va);
            for (std::size_t hi = 0u; hi < p.hops.size(); ++hi) {
                const TraceCallHop& h = p.hops[hi];
                out += (hi == 0u) ? "\n" : ",\n";
                out += "            { \"caller\": ";
                append_json_str(out, h.caller);
                out += std::format(", \"caller_va\": \"0x{:X}\", \"call_site_va\": \"0x{:X}\", \"callee\": ",
                                   h.caller_va, h.call_site_va);
                append_json_str(out, h.callee);
                out += std::format(", \"callee_va\": \"0x{:X}\"", h.callee_va);
                append_json_source_loc_fields(out, h.source_file, h.source_line, true);
                out += ", \"dominating_guards\": [";
                for (std::size_t gi = 0u; gi < h.dominating_guards.size(); ++gi) {
                    if (gi > 0u) out += ", ";
                    append_guard_json(out, h.dominating_guards[gi]);
                }
                out += "] }";
            }
            if (!p.hops.empty()) out += "\n          ";
            out += "]\n        }";
        }
        if (!tr.paths.empty()) out += "\n      ";
        out += "]\n    }";
    }
    if (!report.traces.empty()) out += "\n  ";
    out += "],\n";
    append_errors_json_array(out, report.errors);
    out += "}\n";
    return out;
}

std::string format_dissection_report_text(const HeadlessDissectionReport& report) {
    std::string out{};
    for (std::size_t fi = 0u; fi < report.functions.size(); ++fi) {
        const FunctionDissectionRecord& f = report.functions[fi];
        if (fi > 0u) out += "\n";
        out += std::format("=== Function Dissection: {} @ 0x{:X} ({} bytes) ===\n",
                           f.symbol, f.virtual_address, f.size);
        if (!f.source_file.empty() && f.source_line_start > 0u) {
            out += std::format("  Source: {}:{}-{}\n",
                               f.source_file, f.source_line_start, f.source_line_end);
        }
        out += std::format("  Posture: stack_frame={}B | canary={} | ibt={} | dangerous_callees={}\n",
                           f.posture.stack_frame_bytes,
                           f.posture.has_stack_canary ? "yes" : "no",
                           f.posture.has_indirect_branch_tracking ? "yes" : "no",
                           f.posture.dangerous_callees.size());
        for (const DissectedVariable& p : f.parameters) {
            out += std::format("  Param: {} : {} ({}B, {})\n",
                               p.name, p.type, p.byte_size, p.location_or_offset);
        }
        for (const DissectedVariable& l : f.locals) {
            out += std::format("  Local: {} : {} ({}B, {}{})\n",
                               l.name, l.type, l.byte_size, l.location_or_offset,
                               l.is_buffer ? ", BUFFER" : "");
        }
        out += std::format("  CFG: {} blocks, {} edges, {} loop headers, {} guards\n",
                           f.cfg_summary.block_count,
                           f.cfg_summary.edge_count,
                           f.cfg_summary.loop_headers.size(),
                           f.cfg_summary.guard_branches.size());
        if (!f.pseudo_c.empty()) {
            out += "  [Pseudo-C]\n";
            out += f.pseudo_c;
        }
    }
    for (const XrefsQueryError& err : report.errors) {
        out += std::format("[Dissection Error] {}: {}\n", err.query, err.error);
    }
    return out;
}

std::string format_dissection_report_json(const HeadlessDissectionReport& report) {
    std::string out{};
    out.reserve(2048u + report.functions.size() * 4096u);
    out += "{\n  \"schema\": \"peelf_dissection/1\",\n  \"binary\": ";
    append_json_str(out, report.binary_path.generic_string());
    out += ",\n  \"architecture\": ";
    append_json_str(out, peelf::to_string(report.architecture));
    out += ",\n  \"functions\": [";

    auto append_vars_array = [&](std::span<const DissectedVariable> vars) {
        out.push_back('[');
        for (std::size_t i = 0u; i < vars.size(); ++i) {
            const DissectedVariable& v = vars[i];
            out += (i == 0u) ? "\n        " : ",\n        ";
            out += "{ \"name\": ";
            append_json_str(out, v.name);
            out += ", \"type\": ";
            append_json_str(out, v.type);
            out += std::format(", \"byte_size\": {}, \"location_or_offset\": ", v.byte_size);
            append_json_str(out, v.location_or_offset);
            out += std::format(", \"is_buffer\": {}, \"source\": ", v.is_buffer ? "true" : "false");
            append_json_str(out, v.source);
            out += " }";
        }
        if (!vars.empty()) out += "\n      ";
        out.push_back(']');
    };

    for (std::size_t fi = 0u; fi < report.functions.size(); ++fi) {
        const FunctionDissectionRecord& f = report.functions[fi];
        out += (fi == 0u) ? "\n" : ",\n";
        out += "    {\n      \"query\": ";
        append_json_str(out, f.query);
        out += ",\n      \"symbol\": ";
        append_json_str(out, f.symbol);
        out += ",\n      \"raw_symbol\": ";
        append_json_str(out, f.raw_symbol);
        out += ",\n      \"demangled_symbol\": ";
        append_json_str(out, f.demangled_symbol);
        out += std::format(",\n      \"virtual_address\": \"0x{:X}\",\n      \"file_offset\": ",
                           f.virtual_address);
        if (f.file_offset.has_value()) out += std::format("\"0x{:X}\"", *f.file_offset);
        else out += "null";
        out += std::format(",\n      \"size\": {},\n      \"source_file\": ", f.size);
        if (!f.source_file.empty()) append_json_str(out, f.source_file);
        else out += "null";
        out += ",\n      \"source_line_start\": ";
        if (f.source_line_start > 0u) out += std::to_string(f.source_line_start);
        else out += "null";
        out += ",\n      \"source_line_end\": ";
        if (f.source_line_end > 0u) out += std::to_string(f.source_line_end);
        else out += "null";

        // Posture
        out += std::format(",\n      \"posture\": {{\n"
                           "        \"stack_frame_bytes\": {},\n"
                           "        \"has_stack_canary\": {},\n"
                           "        \"has_indirect_branch_tracking\": {},\n"
                           "        \"dangerous_callees\": [",
                           f.posture.stack_frame_bytes,
                           f.posture.has_stack_canary ? "true" : "false",
                           f.posture.has_indirect_branch_tracking ? "true" : "false");
        for (std::size_t di = 0u; di < f.posture.dangerous_callees.size(); ++di) {
            if (di > 0u) out += ", ";
            append_json_str(out, f.posture.dangerous_callees[di]);
        }
        out += "]\n      },\n      \"parameters\": ";
        append_vars_array(f.parameters);
        out += ",\n      \"locals\": ";
        append_vars_array(f.locals);

        // Xrefs
        out += std::format(",\n      \"xrefs_to_total\": {},\n      \"xrefs_to_truncated\": {},\n      \"xrefs_to\": ",
                           f.xrefs_to_total, f.xrefs_to_truncated ? "true" : "false");
        append_xrefs_to_json_array(out, f.xrefs_to, "      ");
        out += ",\n      \"xrefs_from\": ";
        append_xrefs_from_json_obj(out, f.xrefs_from, "      ");

        // CFG summary
        out += std::format(",\n      \"cfg_summary\": {{\n"
                           "        \"block_count\": {},\n"
                           "        \"edge_count\": {},\n"
                           "        \"cyclomatic_complexity\": {},\n"
                           "        \"loop_headers\": [",
                           f.cfg_summary.block_count,
                           f.cfg_summary.edge_count,
                           f.cfg_summary.cyclomatic_complexity);
        for (std::size_t li = 0u; li < f.cfg_summary.loop_headers.size(); ++li) {
            if (li > 0u) out += ", ";
            out += std::format("\"0x{:X}\"", f.cfg_summary.loop_headers[li]);
        }
        out += "],\n        \"guard_branches\": [";
        for (std::size_t gi = 0u; gi < f.cfg_summary.guard_branches.size(); ++gi) {
            out += (gi == 0u) ? "\n          " : ",\n          ";
            append_guard_json(out, f.cfg_summary.guard_branches[gi]);
        }
        if (!f.cfg_summary.guard_branches.empty()) out += "\n        ";
        out += "]\n      },\n      \"pseudo_c\": ";
        append_json_str(out, f.pseudo_c);

        // Annotated Disassembly
        out += std::format(",\n      \"instruction_total\": {},\n      \"disassembly_truncated\": {},\n"
                           "      \"annotated_disassembly\": [",
                           f.instruction_total, f.disassembly_truncated ? "true" : "false");
        for (std::size_t ai = 0u; ai < f.annotated_disassembly.size(); ++ai) {
            const AnnotatedDisasmLine& al = f.annotated_disassembly[ai];
            out += (ai == 0u) ? "\n        " : ",\n        ";
            out += std::format("{{ \"address\": \"0x{:X}\", \"mnemonic\": ", al.address);
            append_json_str(out, al.mnemonic);
            out += ", \"operands\": ";
            append_json_str(out, al.operands);
            if (!al.target_symbol.empty()) {
                out += ", \"target_symbol\": ";
                append_json_str(out, al.target_symbol);
            }
            if (!al.string_preview.empty()) {
                out += ", \"string_preview\": ";
                append_json_str(out, al.string_preview);
            }
            append_json_source_loc_fields(out, al.source_file, al.source_line, true);
            out += " }";
        }
        if (!f.annotated_disassembly.empty()) out += "\n      ";
        out += "]\n    }";
    }
    if (!report.functions.empty()) out += "\n  ";
    out += "],\n";
    append_errors_json_array(out, report.errors);
    out += "}\n";
    return out;
}

} // namespace viewer
