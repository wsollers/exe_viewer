#include <peelf/images/dependencies/dependency_tree.hpp>
#include <peelf/images/macho/macho_image.hpp>


#include <algorithm>
#include <cctype>
#include <format>
#include <queue>
#include <ranges>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace peelf {

namespace {

[[nodiscard]] std::string to_lower_ascii(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (const char ch : s) {
        out.push_back(ch>='A'&&ch<='Z'?static_cast<char>(ch-'A'+'a'):ch);
    }
    return out;
}

[[nodiscard]] std::string_view strip_elf_sym_version(std::string_view name) noexcept {
    const std::size_t at = name.find('@');
    return at == std::string_view::npos ? name : name.substr(0, at);
}

[[nodiscard]] std::string default_elf_lib_token(const IBinaryImage& img) {
    return img.is_64bit() ? "lib64" : "lib";
}

[[nodiscard]] std::string default_elf_platform_token(const IBinaryImage& img) {
    switch (img.architecture()) {
        case Architecture::X86_64:    return "x86_64";
        case Architecture::X86:       return "i686";
        case Architecture::ARM64:     return "aarch64";
        case Architecture::ARM:       return "v7l";
        case Architecture::RISCV64:   return "riscv64";
        case Architecture::RISCV32:   return "riscv32";
        case Architecture::PowerPC64: return img.endianness() == Endianness::Little ? "ppc64le" : "ppc64";
        case Architecture::PowerPC:   return "ppc";
        case Architecture::MIPS64:    return img.endianness() == Endianness::Little ? "mips64el" : "mips64";
        case Architecture::MIPS32:    return img.endianness() == Endianness::Little ? "mipsel" : "mips";
        case Architecture::Unknown:   break;
    }
    return "unknown";
}

[[nodiscard]] std::vector<std::string> elf_multiarch_tuples(const IBinaryImage& img) {
    switch (img.architecture()) {
        case Architecture::X86_64:
            return {"x86_64-linux-gnu"};
        case Architecture::X86:
            return {"i386-linux-gnu", "i686-linux-gnu"};
        case Architecture::ARM64:
            return {"aarch64-linux-gnu"};
        case Architecture::ARM:
            return {"arm-linux-gnueabihf", "arm-linux-gnueabi"};
        case Architecture::RISCV64:
            return {"riscv64-linux-gnu"};
        case Architecture::PowerPC64:
            return img.endianness() == Endianness::Little
                       ? std::vector<std::string>{"powerpc64le-linux-gnu"}
                       : std::vector<std::string>{"powerpc64-linux-gnu"};
        case Architecture::PowerPC:
            return {"powerpc-linux-gnu"};
        case Architecture::MIPS64:
            return img.endianness() == Endianness::Little
                       ? std::vector<std::string>{"mips64el-linux-gnuabi64"}
                       : std::vector<std::string>{"mips64-linux-gnuabi64"};
        case Architecture::MIPS32:
            return img.endianness() == Endianness::Little
                       ? std::vector<std::string>{"mipsel-linux-gnu"}
                       : std::vector<std::string>{"mips-linux-gnu"};
        default:
            return {};
    }
}

void push_unique_string(std::vector<std::string>& vec, std::string val) {
    if (val.empty()) {
        return;
    }
    if (std::ranges::find(vec, val) == vec.end()) {
        vec.push_back(std::move(val));
    }
}

[[nodiscard]] std::vector<std::string> split_colon_list(std::string_view text) {
    std::vector<std::string> parts;
    std::size_t start = 0;
    while (start <= text.size()) {
        const std::size_t sep = text.find(':', start);
        const std::string_view token = sep == std::string_view::npos
                                           ? text.substr(start)
                                           : text.substr(start, sep - start);
        if (!token.empty()) {
            parts.emplace_back(token);
        }
        if (sep == std::string_view::npos) {
            break;
        }
        start = sep + 1;
    }
    return parts;
}

[[nodiscard]] std::string format_image_arch_desc(const IBinaryImage& img) {
    return std::format("{} {}-bit {} {}",
                       to_string(img.format()),
                       img.is_64bit() ? 64 : 32,
                       to_string(img.architecture()),
                       img.endianness() == Endianness::Big ? "BE" : "LE");
}

[[nodiscard]] bool images_compatible(const IBinaryImage& parent, const IBinaryImage& child) noexcept {
    return parent.format() == child.format() &&
           parent.is_64bit() == child.is_64bit() &&
           parent.architecture() == child.architecture() &&
           parent.endianness() == child.endianness();
}

void extract_elf_dynamic_metadata(const IBinaryImage& img,
                                  std::string& soname_out,
                                  std::vector<std::string>& rpaths_out,
                                  std::vector<std::string>& runpaths_out,
                                  std::string& interp_out) {
    interp_out = std::string(img.elf_interpreter());
    for (const ElfDynamicEntry& de : img.elf_dynamic_entries()) {
        if (de.tag == 14 && !de.string_value.empty()) {  // DT_SONAME
            soname_out = de.string_value;
        } else if (de.tag == 15 && !de.string_value.empty()) {  // DT_RPATH
            for (auto& seg : split_colon_list(de.string_value)) {
                push_unique_string(rpaths_out, std::move(seg));
            }
        } else if (de.tag == 29 && !de.string_value.empty()) {  // DT_RUNPATH
            for (auto& seg : split_colon_list(de.string_value)) {
                push_unique_string(runpaths_out, std::move(seg));
            }
        }
    }
}

void extract_macho_dynamic_metadata(const IBinaryImage& img,
                                    std::string& install_name_out,
                                    std::vector<std::string>& rpaths_out,
                                    std::string& dylinker_out) {
    if (img.format() != Format::MachO) {
        return;
    }
    dylinker_out = std::string(img.macho_dylinker());
    for (const MachODylibDependency& dy : img.macho_dylibs()) {
        if (dy.ordinal == 0u && !dy.name.empty()) {
            install_name_out = dy.name;
        }
    }
    for (const MachORpathEntry& rp : img.macho_rpaths()) {
        push_unique_string(rpaths_out, rp.path);
    }
}

[[nodiscard]] std::string macho_parent_slice_arch_hint(const IBinaryImage& img) {
    const MachOHeader* hdr = img.macho_header();
    if (hdr == nullptr) {
        return {};
    }
    if (hdr->cpu_type == macho::kCpuTypeArm64) {
        return hdr->is_arm64e ? "arm64e" : "arm64";
    }
    if (hdr->cpu_type == macho::kCpuTypeX86_64) {
        const std::uint32_t sub = hdr->cpu_subtype & ~macho::kCpuSubtypeMask;
        return sub == macho::kCpuSubtypeX86_64H ? "x86_64h" : "x86_64";
    }
    if (hdr->cpu_type == macho::kCpuTypeX86) {
        return "i386";
    }
    if (hdr->cpu_type == macho::kCpuTypeArm) {
        return "armv7";
    }
    return {};
}

struct RequestedSymbolRef {
    std::string name{};
    std::uint32_t ordinal{0};
    bool import_by_ordinal{false};
    bool delay_load{false};
    bool weak_symbol{false};
    std::uint64_t call_site_va{0};
    std::string note{};
};

struct RequestedDependency {
    std::string requested_name{};
    DependencyEdgeKind kind{DependencyEdgeKind::StandardImport};
    std::vector<RequestedSymbolRef> symbols{};
};

[[nodiscard]] std::optional<std::pair<std::string, RequestedSymbolRef>>
parse_pe_forwarder_target(const ExportEntry& exp) {
    if (exp.forwarder.empty()) {
        return std::nullopt;
    }
    const std::size_t dot = exp.forwarder.rfind('.');
    if (dot == std::string::npos || dot == 0 || dot + 1 >= exp.forwarder.size()) {
        return std::nullopt;
    }
    std::string dll = exp.forwarder.substr(0, dot);
    const std::string target = exp.forwarder.substr(dot + 1);
    const std::string lower_dll = to_lower_ascii(dll);
    if (!lower_dll.ends_with(".dll") && !lower_dll.ends_with(".exe") &&
        !lower_dll.ends_with(".drv") && !lower_dll.ends_with(".sys")) {
        dll += ".dll";
    }

    RequestedSymbolRef sym;
    sym.call_site_va = exp.virtual_address;
    sym.note = exp.name.empty()
                   ? std::format("Forwarded from export ordinal #{}", exp.ordinal)
                   : std::format("Forwarded from export {}", exp.name);
    if (target.starts_with('#') && target.size() > 1) {
        char* end_ptr = nullptr;
        const unsigned long ord = std::strtoul(target.c_str() + 1, &end_ptr, 10);
        if (end_ptr != nullptr && *end_ptr == '\0') {
            sym.import_by_ordinal = true;
            sym.ordinal = static_cast<std::uint32_t>(ord);
            sym.name = target;
            return std::make_pair(std::move(dll), std::move(sym));
        }
    }
    sym.name = target;
    return std::make_pair(std::move(dll), std::move(sym));
}

[[nodiscard]] std::vector<RequestedDependency> collect_direct_requests(const IBinaryImage& img) {
    std::vector<RequestedDependency> requests;
    if (img.format() == Format::PE) {
        std::unordered_map<std::string, std::size_t> by_key;
        struct GroupFlags {
            bool any_standard{false};
            bool any_delay{false};
        };
        std::unordered_map<std::size_t, GroupFlags> flags;

        for (const ImportEntry& imp : img.imports()) {
            if (imp.library.empty()) {
                continue;
            }
            const std::string key = "imp:" + to_lower_ascii(imp.library);
            auto [it, inserted] = by_key.emplace(key, requests.size());
            if (inserted) {
                RequestedDependency req;
                req.requested_name = imp.library;
                req.kind = imp.delay_load ? DependencyEdgeKind::DelayLoadImport
                                          : DependencyEdgeKind::StandardImport;
                requests.push_back(std::move(req));
            }
            const std::size_t idx = it->second;
            if (imp.delay_load) {
                flags[idx].any_delay = true;
            } else {
                flags[idx].any_standard = true;
            }

            RequestedSymbolRef sym;
            sym.name = imp.import_by_ordinal && imp.name.empty()
                           ? std::format("#{}", imp.ordinal)
                           : imp.name;
            sym.ordinal = imp.ordinal;
            sym.import_by_ordinal = imp.import_by_ordinal;
            sym.delay_load = imp.delay_load;
            sym.call_site_va = imp.address;
            if (!sym.name.empty() || sym.import_by_ordinal) {
                requests[idx].symbols.push_back(std::move(sym));
            }
        }

        for (const auto& [idx, fl] : flags) {
            requests[idx].kind = (fl.any_delay && !fl.any_standard)
                                     ? DependencyEdgeKind::DelayLoadImport
                                     : DependencyEdgeKind::StandardImport;
        }

        for (const ExportEntry& exp : img.exports()) {
            auto fwd = parse_pe_forwarder_target(exp);
            if (!fwd.has_value()) {
                continue;
            }
            const std::string key = "fwd:" + to_lower_ascii(fwd->first);
            auto [it, inserted] = by_key.emplace(key, requests.size());
            if (inserted) {
                RequestedDependency req;
                req.requested_name = fwd->first;
                req.kind = DependencyEdgeKind::ForwardedExport;
                requests.push_back(std::move(req));
            }
            requests[it->second].symbols.push_back(std::move(fwd->second));
        }
    } else if (img.format() == Format::ELF) {
        std::unordered_set<std::string> seen;
        const std::string_view interp = img.elf_interpreter();
        if (!interp.empty()) {
            seen.emplace(interp);
            RequestedDependency req;
            req.requested_name = std::string(interp);
            req.kind = DependencyEdgeKind::DynamicLinkerInterp;
            requests.push_back(std::move(req));
        }

        for (const ElfDynamicEntry& de : img.elf_dynamic_entries()) {
            if (de.tag != 1) {  // DT_NEEDED
                continue;
            }
            const std::string& lib = !de.needed_library.empty() ? de.needed_library : de.string_value;
            if (!lib.empty() && seen.emplace(lib).second) {
                RequestedDependency req;
                req.requested_name = lib;
                req.kind = DependencyEdgeKind::StandardImport;
                requests.push_back(std::move(req));
            }
        }
        // Fallback if imports() was populated without dynamic_entries_
        for (const ImportEntry& imp : img.imports()) {
            if (!imp.library.empty() && seen.emplace(imp.library).second) {
                RequestedDependency req;
                req.requested_name = imp.library;
                req.kind = DependencyEdgeKind::StandardImport;
                requests.push_back(std::move(req));
            }
        }
    } else if (img.format() == Format::MachO) {
        std::unordered_map<std::string, std::size_t> by_name;
        std::unordered_map<std::uint16_t, std::size_t> by_ordinal;

        for (const MachODylibDependency& dy : img.macho_dylibs()) {
            if (dy.ordinal == 0u || dy.name.empty()) {
                continue; // LC_ID_DYLIB is the module's own identity, not an import edge
            }
            DependencyEdgeKind kind = DependencyEdgeKind::StandardImport;
            if (dy.weak) {
                kind = DependencyEdgeKind::WeakDylib;
            } else if (dy.reexport) {
                kind = DependencyEdgeKind::ReexportDylib;
            } else if (dy.lazy) {
                kind = DependencyEdgeKind::LazyDylib;
            } else if (dy.upward) {
                kind = DependencyEdgeKind::UpwardDylib;
            }

            auto [it, inserted] = by_name.emplace(dy.name, requests.size());
            if (inserted) {
                RequestedDependency req;
                req.requested_name = dy.name;
                req.kind = kind;
                requests.push_back(std::move(req));
            }
            by_ordinal.emplace(dy.ordinal, it->second);
        }

        // Attribute two-level namespace undefined symbols to their target dylib ordinal/name.
        std::unordered_set<std::string> attributed_keys;
        for (const MachOSymbol& ms : img.macho_symbols()) {
            if (!ms.is_external || !ms.is_undefined || ms.is_stab || ms.name.empty()) {
                continue;
            }
            std::optional<std::size_t> req_idx;
            if (ms.library_ordinal > 0u) {
                if (auto ord_it = by_ordinal.find(ms.library_ordinal); ord_it != by_ordinal.end()) {
                    req_idx = ord_it->second;
                }
            }
            if (!req_idx.has_value() && !ms.library_name.empty()) {
                if (auto nm_it = by_name.find(ms.library_name); nm_it != by_name.end()) {
                    req_idx = nm_it->second;
                }
            }
            if (req_idx.has_value()) {
                const std::string dedup = std::format("{}:{}", *req_idx, ms.name);
                if (attributed_keys.insert(dedup).second) {
                    RequestedSymbolRef sym;
                    sym.name = ms.name;
                    sym.weak_symbol = ms.is_weak_ref || ms.is_weak_def;
                    requests[*req_idx].symbols.push_back(std::move(sym));
                }
            }
        }

        // Fallback if a mock IBinaryImage populates imports() without macho_dylibs()/macho_symbols().
        for (const ImportEntry& imp : img.imports()) {
            if (imp.library.empty()) {
                continue;
            }
            auto [it, inserted] = by_name.emplace(imp.library, requests.size());
            if (inserted) {
                RequestedDependency req;
                req.requested_name = imp.library;
                req.kind = imp.delay_load ? DependencyEdgeKind::LazyDylib
                                          : DependencyEdgeKind::StandardImport;
                requests.push_back(std::move(req));
            }
            if (!imp.name.empty()) {
                const std::string dedup = std::format("{}:{}", it->second, imp.name);
                if (attributed_keys.insert(dedup).second) {
                    RequestedSymbolRef sym;
                    sym.name = imp.name;
                    sym.call_site_va = imp.address;
                    requests[it->second].symbols.push_back(std::move(sym));
                }
            }
        }
    }
    return requests;
}

[[nodiscard]] std::vector<RequestedSymbolRef> collect_elf_undefined_symbols(const IBinaryImage& img) {
    std::unordered_map<std::string, std::uint64_t> reloc_va_by_sym;
    for (const ElfRelocation& rel : img.elf_relocations()) {
        if (!rel.symbol_name.empty() && rel.offset != 0) {
            const std::string base(strip_elf_sym_version(rel.symbol_name));
            reloc_va_by_sym.try_emplace(base, rel.offset);
        }
    }

    std::vector<RequestedSymbolRef> undefs;
    std::unordered_set<std::string> seen;
    for (const ElfSymbol& es : img.elf_symbols()) {
        if (!es.dynamic || es.section_index != 0 || es.name.empty()) {
            continue;
        }
        // STB_GLOBAL (1) or STB_WEAK (2)
        if (es.binding != 1 && es.binding != 2) {
            continue;
        }
        const std::string base(strip_elf_sym_version(es.name));
        if (base.empty() || !seen.emplace(base).second) {
            continue;
        }
        RequestedSymbolRef sym;
        sym.name = base;
        sym.weak_symbol = (es.binding == 2);
        if (auto it = reloc_va_by_sym.find(base); it != reloc_va_by_sym.end()) {
            sym.call_site_va = it->second;
        }
        undefs.push_back(std::move(sym));
    }
    return undefs;
}

[[nodiscard]] std::unordered_map<std::string, std::uint64_t>
build_elf_export_map(const IBinaryImage& child) {
    std::unordered_map<std::string, std::uint64_t> out;
    for (const ElfSymbol& es : child.elf_symbols()) {
        if (!es.dynamic || es.section_index == 0 || es.name.empty()) {
            continue;
        }
        // STB_GLOBAL (1), STB_WEAK (2), STB_GNU_UNIQUE (10)
        if (es.binding != 1 && es.binding != 2 && es.binding != 10) {
            continue;
        }
        const std::string base(strip_elf_sym_version(es.name));
        if (!base.empty()) {
            out.try_emplace(base, es.value);
        }
    }
    for (const ExportEntry& exp : child.exports()) {
        if (!exp.name.empty()) {
            const std::string base(strip_elf_sym_version(exp.name));
            out.try_emplace(base, exp.virtual_address);
        }
    }
    return out;
}

class GraphBuilder {
public:
  GraphBuilder(const IBinaryImage& root, const DependencyPlan& plan, const TargetView& view,
               IArtifactProbe& probe, std::stop_token stop)
      : root_image_(root), opts_(plan), view_(view), probe_(probe), stop_(stop) {}

  [[nodiscard]] Result<DependencyGraph> build() {
      if (opts_.max_depth > 64 || opts_.search_roots.size() > 1024 || stop_.stop_requested())
          return make_error("Invalid or cancelled dependency request");
      DependencyNode root;
      root.id = 0;
      root.status = DependencyResolutionStatus::RootModule;
      root.format = root_image_.format();
      root.architecture = root_image_.architecture();
      root.endianness = root_image_.endianness();
      root.is_64bit = root_image_.is_64bit();
      root.export_count = root_image_.exports().size();
      root.resolved_path = opts_.root_path;
      root.requested_name = !opts_.root_path.empty()
                                ? target_leaf(opts_.root_path)
                                : std::format("<root {} image>", to_string(root_image_.format()));
      root.display_name = root.requested_name;
      root.resolution_reason = "Target image";
      if (!opts_.observed.empty() && root_image_.image_base() != 0) {
          root.live_base_va = root_image_.image_base();
      }
      extract_elf_dynamic_metadata(root_image_, root.soname, root.elf_rpaths, root.elf_runpaths,
                                   root.elf_interpreter);
      extract_macho_dynamic_metadata(root_image_, root.macho_install_name, root.macho_rpaths,
                                     root.macho_dylinker);
      if (!root.soname.empty() && opts_.root_path.empty()) {
          root.display_name = root.soname;
      } else if (!root.macho_install_name.empty() && opts_.root_path.empty()) {
          root.display_name = root.macho_install_name;
      }
      graph_.nodes.push_back(std::move(root));
      if (!opts_.root_path.empty()) {
          const auto key = "path:" + target_key(opts_.root_path, view_.flavor);
          node_id_by_key_.emplace(key, 0);
      }

      graph_.root_tree.node_id = 0;
      graph_.root_tree.requested_name = graph_.nodes[0].display_name;
      graph_.root_tree.status = DependencyResolutionStatus::RootModule;
      graph_.root_tree.depth = 0;

      std::vector<std::pair<std::string, std::string>> inherited_rpaths;
      root_origin_ = target_folder(opts_.root_path);
      if (root_image_.format() == Format::ELF && graph_.nodes[0].elf_runpaths.empty()) {
          for (const std::string& rp : graph_.nodes[0].elf_rpaths) {
              inherited_rpaths.emplace_back(rp, root_origin_);
          }
      } else if (root_image_.format() == Format::MachO) {
          for (const std::string& rp : graph_.nodes[0].macho_rpaths) {
              inherited_rpaths.emplace_back(rp, root_origin_);
          }
      }

      expand_graph_bfs(inherited_rpaths);
      if (stop_.stop_requested())
          return make_error("Dependency resolution cancelled");
      if (exhausted_)
          return make_error("Dependency resolution budget exhausted");
      std::vector<std::size_t> tree_ancestors{0};
      seen_in_tree_.insert(0);
      build_tree_children(0, 0u, tree_ancestors, graph_.root_tree);
      compute_summary();
      return std::move(graph_);
  }

private:
    struct CandidateResult {
        DependencyResolutionStatus status{DependencyResolutionStatus::Unresolved};
        std::string path{};
        std::string reason{};
        std::vector<std::string> searched_paths{};
        std::vector<std::string> origin_assumptions{};
        const IBinaryImage* parsed_image{nullptr};
        std::optional<std::uint64_t> live_base_va{};
        std::vector<CandidateTrace> trace{};
        const ArtifactFacts* facts{};
        std::string observation{"not_observed"};
    };
    CandidateResult resolve_dependency(
        const IBinaryImage& parent, const DependencyNode& node, const std::string& origin,
        const std::vector<std::pair<std::string, std::string>>& inherited, std::string name) {
        using O = CandidateOutcome;
        using S = DependencyResolutionStatus;
        CandidateResult result;
        result.reason = "Not found in target view";
        const auto format = parent.format();
        auto& notes = result.origin_assumptions;
        std::unordered_set<std::string> tried;
        const auto key = target_key(name, view_.flavor);
        for (const auto& mod : opts_.observed) {
            if (target_leaf(target_key(mod.recorded_path.bytes, view_.flavor)) ==
                target_leaf(key)) {
                result.live_base_va = mod.load_base;
                result.observation = "unproven";
                break;
            }
        }
        auto attempt = [&](std::string step, const std::string& path) {
            if (stop_.stop_requested() || exhausted_)
                return true;
            if (path.size() > 32768 || budget_ < path.size() + 256) {
                exhausted_ = true;
                return true;
            }
            budget_ -= path.size() + 256;
            result.searched_paths.push_back(path);
            auto& trace =
                result.trace.emplace_back(step, RecordedPath{view_.flavor, path}, O::Absent);
            const auto found = view_.lookup(path);
            trace.outcome = found.outcome;
            trace.artifact = found.artifact;
            if (found.outcome == O::Limit) {
                exhausted_ = true;
                return true;
            }
            if (found.outcome == O::Ambiguous) {
                result.status = S::Unresolved;
                result.reason = "Ambiguous target path: " + path;
                return true;
            }
            if (!found.artifact)
                return false;
            const std::string id{found.artifact->text()};
            if (!tried.insert(id).second) {
                trace.outcome = O::Duplicate;
                return false;
            }
            auto it = parsed_cache_.find(id);
            if (it == parsed_cache_.end()) {
                BinaryOpenOptions options;
                if (format == Format::MachO) {
                    options.preferred_architecture = parent.architecture();
                    options.preferred_arch_name = macho_parent_slice_arch_hint(parent);
                }
                auto facts = probe_.probe(*found.artifact, options, stop_);
                if (!facts || !facts->image || facts->id != *found.artifact) {
                    trace.outcome = O::Unreadable;
                    return false;
                }
                it = parsed_cache_.emplace(id, std::move(*facts)).first;
            }
            const auto& img = *it->second.image;
            const auto a = describe_image(parent), b = describe_image(img);
            if (!images_compatible(parent, img) ||
                (a.os != OsKind::Unknown && b.os != OsKind::Unknown && a.os != b.os) ||
                (a.abi_basis == FactBasis::Declared && b.abi_basis == FactBasis::Declared &&
                 a.abi != b.abi)) {
                trace.outcome = O::RejectedArchitecture;
                result.status = S::ArchitectureMismatch;
                result.path = path;
                result.reason = "Architecture mismatch: " + format_image_arch_desc(img);
                return false;
            }
            result.path = (view_.flavor == PathFlavor::Windows ? "c:" : "") + found.path;
            result.status = S::ResolvedOnDisk;
            result.parsed_image = &img;
            result.reason = step;
            result.facts = &it->second;
            if (result.live_base_va) {
                for (const auto& mod : opts_.observed)
                    if (mod.load_base == *result.live_base_va) {
                        auto cmp = compare_image_identity(result.facts->identity, mod.identity);
                        result.observation = cmp.verified()     ? "agrees"
                                             : cmp.mismatched() ? "differs"
                                                                : "unproven";
                        trace.evidence = std::move(cmp.evidence);
                        break;
                    }
            }
            return true;
        };
        auto folder = [&](std::string step, const std::string& base) {
            return attempt(std::move(step), base + (base.ends_with('/') ? "" : "/") + name);
        };
        auto virtual_result = [&](S status, std::string reason) {
            result.status = status;
            result.reason = reason;
            result.trace.push_back({std::move(reason), {view_.flavor, name}, O::VirtualContract});
        };
        if (format == Format::PE) {
            if (is_windows_api_set_dll(name)) {
                auto mapped = opts_.api_sets.find(key);
                if (mapped == opts_.api_sets.end()) {
                    virtual_result(S::VirtualApiSet, "Virtual API-Set contract");
                    return result;
                }
                result.trace.push_back({"API set", {view_.flavor, name}, O::VirtualContract});
                name = mapped->second;
            }
            if (name.find_first_of("/\\:") != name.npos) {
                attempt("PE path", name);
                return result;
            }
            if (!root_origin_.empty() && folder("Application folder", root_origin_))
                return result;
            for (const auto& base : opts_.search_roots)
                if (folder("Search root", base))
                    return result;
            if (!opts_.system_folder.empty() && !folder("System folder", opts_.system_folder))
                folder("Windows folder", target_folder(opts_.system_folder));
        } else if (format == Format::ELF) {
            auto expand = [&](const auto& path, const auto& base) {
                return expand_elf_dynamic_tokens(path, base, default_elf_lib_token(parent),
                                                 default_elf_platform_token(parent), &notes);
            };
            if (name.contains('/')) {
                attempt("ELF path", expand(name, origin));
                return result;
            }
            if (node.elf_runpaths.empty())
                for (const auto& [path, base] : inherited)
                    if (folder("RPATH", expand(path, base)))
                        return result;
            for (const auto& base : opts_.search_roots)
                if (folder("Search root", base))
                    return result;
            for (const auto& base : opts_.ld_library_paths)
                if (folder("Target LD_LIBRARY_PATH", base))
                    return result;
            for (const auto& path : node.elf_runpaths)
                if (folder("RUNPATH", expand(path, origin)))
                    return result;
            if (opts_.loader == LoaderProfile::Glibc) {
                for (const auto& tuple : elf_multiarch_tuples(parent))
                    if (folder("glibc", "/lib/" + tuple) || folder("glibc", "/usr/lib/" + tuple))
                        return result;
                if (parent.is_64bit() &&
                    (folder("glibc", "/lib64") || folder("glibc", "/usr/lib64")))
                    return result;
                if (!folder("glibc", "/lib"))
                    folder("glibc", "/usr/lib");
            }
        } else if (format == Format::MachO) {
            auto macho = [&](std::string candidate) {
                if (is_macos_dyld_shared_cache_path(candidate)) {
                    virtual_result(S::SystemSharedCache, "dyld shared cache");
                    return true;
                }
                return attempt("Mach-O install name", candidate);
            };
            if (name.starts_with("@rpath/")) {
                name.erase(0, 7);
                for (const auto& [path, base] : inherited)
                    if (macho(expand_macho_loader_tokens(path, root_origin_, base, &notes) + "/" +
                              name))
                        return result;
            } else if (macho(expand_macho_loader_tokens(name, root_origin_, origin, &notes)))
                return result;
            if (!name.starts_with('/') && !name.starts_with('@'))
                for (const auto& base : opts_.search_roots)
                    if (folder("Search root", base))
                        return result;
        }
        return result;
    }

    [[nodiscard]] std::unordered_map<std::string, std::pair<std::uint64_t, std::string>>
    collect_macho_exports_for_node(std::size_t node_id, bool& has_shared_cache_reexport) const {
        std::unordered_map<std::string, std::pair<std::uint64_t, std::string>> out;
        std::unordered_set<std::size_t> visited;
        std::vector<std::size_t> queue{node_id};
        visited.insert(node_id);

        for (std::size_t qi = 0u; qi < queue.size(); ++qi) {
            const std::size_t cur = queue[qi];
            const IBinaryImage* img = nullptr;
            if (auto it = image_by_node_id_.find(cur); it != image_by_node_id_.end()) {
                img = it->second;
            } else if (cur == 0u) {
                img = &root_image_;
            }
            if (img != nullptr) {
                const std::string src_label =
                    (cur == node_id) ? std::string{} : graph_.nodes[cur].display_name;
                for (const ExportEntry& exp : img->exports()) {
                    if (!exp.name.empty()) {
                        out.try_emplace(exp.name, std::make_pair(exp.virtual_address, src_label));
                    }
                }
            }
            for (const DependencyEdge& e : graph_.edges) {
                if (e.parent_node_id != cur || e.kind != DependencyEdgeKind::ReexportDylib) {
                    continue;
                }
                const DependencyResolutionStatus st = graph_.nodes[e.child_node_id].status;
                if (st == DependencyResolutionStatus::SystemSharedCache) {
                    has_shared_cache_reexport = true;
                } else if ((st == DependencyResolutionStatus::ResolvedOnDisk ||
                            st == DependencyResolutionStatus::ResolvedInLiveProcess) &&
                           visited.insert(e.child_node_id).second) {
                    queue.push_back(e.child_node_id);
                }
            }
        }
        return out;
    }

    [[nodiscard]] std::vector<ImportedSymbolBinding> bind_macho_symbols(
        const std::vector<RequestedSymbolRef>& req_syms,
        DependencyEdgeKind edge_kind,
        DependencyResolutionStatus child_status,
        std::size_t child_node_id) const {
        std::vector<ImportedSymbolBinding> out;
        out.reserve(req_syms.size());

        bool has_shared_cache_reexport = false;
        std::unordered_map<std::string, std::pair<std::uint64_t, std::string>> exp_by_name;
        const bool child_resolved =
            (child_status == DependencyResolutionStatus::ResolvedOnDisk ||
             child_status == DependencyResolutionStatus::ResolvedInLiveProcess);
        if (child_resolved) {
            exp_by_name = collect_macho_exports_for_node(child_node_id, has_shared_cache_reexport);
        }

        for (const RequestedSymbolRef& req : req_syms) {
            ImportedSymbolBinding b;
            b.name = req.name;
            b.weak_symbol = req.weak_symbol || (edge_kind == DependencyEdgeKind::WeakDylib);
            b.delay_load = (edge_kind == DependencyEdgeKind::LazyDylib);
            b.call_site_va = req.call_site_va;
            b.note = req.note;

            if (child_status == DependencyResolutionStatus::SystemSharedCache) {
                b.status = ImportedSymbolStatus::UncheckedSystemSharedCache;
                if (b.note.empty()) {
                    b.note = "Target dylib resides in macOS dyld shared cache";
                }
            } else if (!child_resolved) {
                if (b.weak_symbol) {
                    b.status = ImportedSymbolStatus::BoundWeakOptional;
                    if (b.note.empty()) {
                        b.note = "Optional weak Mach-O dylib/symbol";
                    }
                } else {
                    b.status = ImportedSymbolStatus::UncheckedTargetUnavailable;
                }
            } else if (auto it = exp_by_name.find(req.name); it != exp_by_name.end()) {
                b.resolved_export_va = it->second.first;
                if (!it->second.second.empty()) {
                    b.status = ImportedSymbolStatus::BoundForwardedExport;
                    b.forwarded_to = it->second.second;
                    b.note = std::format("Re-exported via {}", it->second.second);
                } else {
                    b.status = ImportedSymbolStatus::BoundExport;
                }
            } else if (has_shared_cache_reexport) {
                b.status = ImportedSymbolStatus::UncheckedSystemSharedCache;
                b.note = "Re-export chain delegates to macOS dyld shared cache";
            } else if (b.weak_symbol) {
                b.status = ImportedSymbolStatus::BoundWeakOptional;
            } else {
                b.status = ImportedSymbolStatus::UnboundMissingExport;
            }
            out.push_back(std::move(b));
        }
        return out;
    }

    [[nodiscard]] std::vector<ImportedSymbolBinding> bind_pe_symbols(
        const std::vector<RequestedSymbolRef>& req_syms,
        DependencyResolutionStatus child_status,
        const IBinaryImage* child_img) const {
        std::vector<ImportedSymbolBinding> out;
        out.reserve(req_syms.size());

        std::unordered_map<std::string, const ExportEntry*> exp_by_name;
        std::unordered_map<std::uint32_t, const ExportEntry*> exp_by_ord;
        if (child_img != nullptr) {
            for (const ExportEntry& exp : child_img->exports()) {
                if (!exp.name.empty()) {
                    exp_by_name.try_emplace(exp.name, &exp);
                }
                if (exp.ordinal != 0) {
                    exp_by_ord.try_emplace(exp.ordinal, &exp);
                }
            }
        }

        for (const RequestedSymbolRef& req : req_syms) {
            ImportedSymbolBinding b;
            b.name = req.name;
            b.ordinal = req.ordinal;
            b.import_by_ordinal = req.import_by_ordinal;
            b.delay_load = req.delay_load;
            b.weak_symbol = req.weak_symbol;
            b.call_site_va = req.call_site_va;
            b.note = req.note;

            if (child_status == DependencyResolutionStatus::VirtualApiSet) {
                b.status = ImportedSymbolStatus::UncheckedVirtualApiSet;
            } else if (child_img == nullptr ||
                       (child_status != DependencyResolutionStatus::ResolvedOnDisk &&
                        child_status != DependencyResolutionStatus::ResolvedInLiveProcess)) {
                b.status = ImportedSymbolStatus::UncheckedTargetUnavailable;
            } else {
                const ExportEntry* matched = nullptr;
                if (req.import_by_ordinal) {
                    if (auto it = exp_by_ord.find(req.ordinal); it != exp_by_ord.end()) {
                        matched = it->second;
                    }
                } else {
                    if (auto it = exp_by_name.find(req.name); it != exp_by_name.end()) {
                        matched = it->second;
                    }
                }

                if (matched != nullptr) {
                    b.resolved_export_va = matched->virtual_address;
                    if (!matched->forwarder.empty()) {
                        b.status = ImportedSymbolStatus::BoundForwardedExport;
                        b.forwarded_to = matched->forwarder;
                    } else {
                        b.status = ImportedSymbolStatus::BoundExport;
                    }
                } else {
                    b.status = ImportedSymbolStatus::UnboundMissingExport;
                }
            }
            out.push_back(std::move(b));
        }
        return out;
    }

    std::size_t get_or_create_node(std::string_view requested_name,
                                   const CandidateResult& cand,
                                   const IBinaryImage*& child_img_out) {
        child_img_out = cand.parsed_image;
        std::string node_key;
        if ((cand.status == DependencyResolutionStatus::ResolvedOnDisk ||
             cand.status == DependencyResolutionStatus::ResolvedInLiveProcess) &&
            !cand.path.empty()) {
            node_key="path:"+cand.path;
        } else if (cand.status == DependencyResolutionStatus::ResolvedInLiveProcess &&
                   cand.live_base_va.has_value()) {
            node_key = std::format("live:{:#x}", *cand.live_base_va);
        } else if (cand.status == DependencyResolutionStatus::ArchitectureMismatch &&
                   !cand.path.empty()) {
            node_key="mismatch:"+cand.path;
        } else if (cand.status == DependencyResolutionStatus::VirtualApiSet) {
            node_key = "apiset:" + to_lower_ascii(requested_name);
        } else if (cand.status == DependencyResolutionStatus::SystemSharedCache) {
            node_key = "dyldcache:" + std::string(requested_name);
        } else {
            node_key = "missing:" + std::string(requested_name);
        }

        if (auto it = node_id_by_key_.find(node_key); it != node_id_by_key_.end()) {
            const std::size_t existing_id = it->second;
            if (child_img_out == nullptr) {
                if (auto img_it = image_by_node_id_.find(existing_id); img_it != image_by_node_id_.end()) {
                    child_img_out = img_it->second;
                }
            }
            return existing_id;
        }

        const std::size_t new_id = graph_.nodes.size();
        DependencyNode node;
        node.id = new_id;
        node.requested_name = std::string(requested_name);
        node.display_name=cand.path.empty()?std::string(requested_name):target_leaf(cand.path);
        node.resolved_path = cand.path;
        node.status = cand.status;
        node.resolution_reason = cand.reason;
        node.searched_paths = cand.searched_paths;
        node.origin_assumptions = cand.origin_assumptions;
        node.live_base_va = cand.live_base_va;

        if (cand.parsed_image != nullptr) {
            node.format = cand.parsed_image->format();
            node.architecture = cand.parsed_image->architecture();
            node.endianness = cand.parsed_image->endianness();
            node.is_64bit = cand.parsed_image->is_64bit();
            node.export_count = cand.parsed_image->exports().size();
            extract_elf_dynamic_metadata(*cand.parsed_image,
                                         node.soname,
                                         node.elf_rpaths,
                                         node.elf_runpaths,
                                         node.elf_interpreter);
            extract_macho_dynamic_metadata(*cand.parsed_image,
                                           node.macho_install_name,
                                           node.macho_rpaths,
                                           node.macho_dylinker);
            image_by_node_id_[new_id] = cand.parsed_image;
        }

        graph_.nodes.push_back(std::move(node));
        node_id_by_key_.emplace(node_key, new_id);
        return new_id;
    }

    struct PendingChild {
        std::size_t edge_idx{0};
        std::size_t child_id{0};
        const IBinaryImage* child_img{nullptr};
        DependencyEdgeKind kind{DependencyEdgeKind::StandardImport};
        DependencyResolutionStatus status{DependencyResolutionStatus::Unresolved};
        bool is_bfs_cycle{false};
    };

    struct ExpandedNodeRecord {
        std::size_t node_id{0};
        const IBinaryImage* parent_img{nullptr};
        std::vector<RequestedDependency> requests{};
        std::vector<PendingChild> pending{};
    };

    struct BfsExpandTask {
        std::size_t node_id{0};
        const IBinaryImage* img{nullptr};
        std::string origin{};
        std::vector<std::pair<std::string, std::string>> inherited_rpaths{};
        std::uint32_t bfs_depth{0};
        std::vector<std::size_t> bfs_ancestors{};
    };

    void expand_graph_bfs(
        const std::vector<std::pair<std::string, std::string>>& root_inherited_rpaths) {
        std::queue<BfsExpandTask> bfs_queue;
        std::unordered_set<std::size_t> enqueued_nodes{0};
        min_bfs_depth_[0] = 0u;
        bfs_queue.push(BfsExpandTask{
            .node_id = 0,
            .img = &root_image_,
            .origin = root_origin_,
            .inherited_rpaths = root_inherited_rpaths,
            .bfs_depth = 0u,
            .bfs_ancestors = {0},
        });

        std::vector<ExpandedNodeRecord> expanded_order;
        while (!bfs_queue.empty() && !exhausted_ && !stop_.stop_requested()) {
            BfsExpandTask task = std::move(bfs_queue.front());
            bfs_queue.pop();
            if (task.img == nullptr) {
                continue;
            }

            std::vector<RequestedDependency> requests = collect_direct_requests(*task.img);
            has_direct_requests_[task.node_id] = !requests.empty();

            if (requests.empty()) {
                expanded_nodes_.insert(task.node_id);
                if (task.img->format() == Format::ELF) {
                    for (const RequestedSymbolRef& u : collect_elf_undefined_symbols(*task.img)) {
                        if (!u.weak_symbol) {
                            ImportedSymbolBinding b;
                            b.name = u.name;
                            b.call_site_va = u.call_site_va;
                            b.status = ImportedSymbolStatus::UnboundMissingExport;
                            b.note = "No DT_NEEDED libraries declared to satisfy strong undefined symbol";
                            graph_.nodes[task.node_id].unresolved_symbols.push_back(std::move(b));
                        }
                    }
                }
                direct_children_by_node_.try_emplace(task.node_id);
                continue;
            }

            if (task.bfs_depth >= opts_.max_depth) {
                continue;
            }

            expanded_nodes_.insert(task.node_id);
            ExpandedNodeRecord rec;
            rec.node_id = task.node_id;
            rec.parent_img = task.img;
            rec.requests = std::move(requests);
            rec.pending.reserve(rec.requests.size());

            for (const RequestedDependency& req : rec.requests) {
                if (graph_.edges.size() >= 65536 || stop_.stop_requested()) {
                    exhausted_ = true;
                    return;
                }
                auto cand = resolve_dependency(*task.img, graph_.nodes[task.node_id], task.origin,
                                               task.inherited_rpaths, req.requested_name);
                if (exhausted_)
                    return;

                const IBinaryImage* child_img = nullptr;
                const std::size_t child_id = get_or_create_node(req.requested_name, cand, child_img);
                const bool is_cycle =
                    std::ranges::find(task.bfs_ancestors, child_id) != task.bfs_ancestors.end();

                DependencyEdge edge;
                edge.parent_node_id = task.node_id;
                edge.child_node_id = child_id;
                edge.requested_name = req.requested_name;
                edge.kind = req.kind;
                edge.resolution_status = is_cycle ? DependencyResolutionStatus::CycleSkipped : cand.status;
                edge.resolved_path = cand.path;
                edge.resolution_reason = is_cycle
                                             ? std::format("Cyclic dependency skipped ({} -> {})",
                                                           graph_.nodes[task.node_id].display_name,
                                                           graph_.nodes[child_id].display_name)
                                             : cand.reason;
                edge.searched_paths = std::move(cand.searched_paths);
                edge.origin_assumptions = std::move(cand.origin_assumptions);
                edge.trace = std::move(cand.trace);
                edge.observation = std::move(cand.observation);
                if (cand.facts) {
                    edge.artifact = cand.facts->id;
                    edge.content_sha256 = cand.facts->identity.file_sha256;
                    if (child_img && child_img->is_universal_slice())
                        edge.slice_index = child_img->container_slice_index();
                }

                if (task.img->format() == Format::PE) {
                    edge.symbol_bindings = bind_pe_symbols(req.symbols, cand.status, child_img);
                }

                const std::size_t edge_idx = graph_.edges.size();
                graph_.edges.push_back(std::move(edge));

                rec.pending.push_back(PendingChild{
                    .edge_idx = edge_idx,
                    .child_id = child_id,
                    .child_img = child_img,
                    .kind = req.kind,
                    .status = cand.status,
                    .is_bfs_cycle = is_cycle,
                });

                if (!is_cycle && child_img != nullptr &&
                    (cand.status == DependencyResolutionStatus::ResolvedOnDisk ||
                     cand.status == DependencyResolutionStatus::ResolvedInLiveProcess) &&
                    enqueued_nodes.insert(child_id).second) {
                    const std::uint32_t next_depth = task.bfs_depth + 1u;
                    min_bfs_depth_[child_id] = next_depth;
                    const std::string child_origin =
                        !graph_.nodes[child_id].resolved_path.empty()
                            ? target_folder(graph_.nodes[child_id].resolved_path)
                            : task.origin;
                    std::vector<std::pair<std::string, std::string>> child_rpaths;
                    const auto& child = graph_.nodes[child_id];
                    if (child_img->format() == Format::MachO || child.elf_runpaths.empty()) {
                        for (const auto& path : child_img->format() == Format::MachO
                                                    ? child.macho_rpaths
                                                    : child.elf_rpaths)
                            child_rpaths.emplace_back(path, child_origin);
                    }
                    child_rpaths.insert(child_rpaths.end(), task.inherited_rpaths.begin(),
                                        task.inherited_rpaths.end());
                    std::vector<std::size_t> next_ancestors = task.bfs_ancestors;
                    next_ancestors.push_back(child_id);
                    bfs_queue.push(BfsExpandTask{
                        .node_id = child_id,
                        .img = child_img,
                        .origin = child_origin,
                        .inherited_rpaths = std::move(child_rpaths),
                        .bfs_depth = next_depth,
                        .bfs_ancestors = std::move(next_ancestors),
                    });
                }
            }

            direct_children_by_node_[task.node_id] = rec.pending;
            expanded_order.push_back(std::move(rec));
        }

        // Bind ELF undefined dynamic symbols or Mach-O two-level/re-export symbols
        // in reverse BFS order so deeper descendants & re-exports are bound first.
        for (const ExpandedNodeRecord& rec : expanded_order | std::views::reverse) {
            if (rec.parent_img == nullptr) {
                continue;
            }
            if (rec.parent_img->format() == Format::ELF) {
                bind_elf_symbols_for_parent(rec.node_id, *rec.parent_img, rec.pending);
            } else if (rec.parent_img->format() == Format::MachO) {
                for (std::size_t idx = 0u; idx < rec.requests.size() && idx < rec.pending.size(); ++idx) {
                    if (!rec.requests[idx].symbols.empty()) {
                        const DependencyResolutionStatus bind_st =
                            rec.pending[idx].is_bfs_cycle
                                ? DependencyResolutionStatus::CycleSkipped
                                : rec.pending[idx].status;
                        graph_.edges[rec.pending[idx].edge_idx].symbol_bindings = bind_macho_symbols(
                            rec.requests[idx].symbols,
                            rec.pending[idx].kind,
                            bind_st,
                            rec.pending[idx].child_id);
                    }
                }
            }
        }
    }

    void build_tree_children(std::size_t parent_id,
                             std::uint32_t parent_depth,
                             std::vector<std::size_t>& tree_ancestors,
                             DependencyTreeItem& tree_out) {
        if (parent_depth >= opts_.max_depth) {
            if (const auto req_it = has_direct_requests_.find(parent_id);
                req_it != has_direct_requests_.end() && req_it->second) {
                tree_out.truncated_by_depth = true;
            }
            return;
        }
        const auto children_it = direct_children_by_node_.find(parent_id);
        if (children_it == direct_children_by_node_.end()) {
            return;
        }
        const std::uint32_t child_depth = parent_depth + 1u;
        for (const PendingChild& pc : children_it->second) {
            const bool is_cycle =
                std::ranges::find(tree_ancestors, pc.child_id) != tree_ancestors.end();
            const bool is_diamond = !is_cycle && !seen_in_tree_.insert(pc.child_id).second;

            DependencyTreeItem item;
            item.node_id = pc.child_id;
            item.edge_index = pc.edge_idx;
            item.requested_name = graph_.edges[pc.edge_idx].requested_name;
            item.edge_kind = pc.kind;
            item.status = is_cycle ? DependencyResolutionStatus::CycleSkipped : pc.status;
            item.depth = child_depth;
            item.is_cycle = is_cycle;
            item.is_diamond_ref = is_diamond;

            if (!is_cycle && pc.child_img != nullptr &&
                (pc.status == DependencyResolutionStatus::ResolvedOnDisk ||
                 pc.status == DependencyResolutionStatus::ResolvedInLiveProcess)) {
                // Expand each node once. Doing it at the shallowest position keeps everything
                // that is within `max_depth` in the tree.
                const std::uint32_t shallowest = min_bfs_depth_.at(pc.child_id);
                if (child_depth == shallowest && expanded_in_tree_.insert(pc.child_id).second) {
                    tree_ancestors.push_back(pc.child_id);
                    build_tree_children(pc.child_id, child_depth, tree_ancestors, item);
                    tree_ancestors.pop_back();
                } else if (has_direct_requests_.at(pc.child_id)) {
                    item.expanded_elsewhere = shallowest < opts_.max_depth;
                    item.truncated_by_depth = child_depth >= opts_.max_depth;
                }
            }

            tree_out.children.push_back(std::move(item));
        }
    }

    /// Counts edges back to a node on the current path of a depth-first walk that visits each
    /// node once. The tree cannot supply this, because it does not repeat shared subtrees.
    [[nodiscard]] std::size_t count_cycle_edges() const {
        struct Frame {
            std::size_t node_id{0};
            std::size_t next_child{0};
        };
        std::size_t count = 0;
        std::vector<bool> visited(graph_.nodes.size(), false);
        std::vector<bool> on_path(graph_.nodes.size(), false);
        std::vector<Frame> stack{Frame{}};
        visited[0] = true;
        on_path[0] = true;
        while (!stack.empty()) {
            Frame& frame = stack.back();
            const auto children_it = direct_children_by_node_.find(frame.node_id);
            if (children_it == direct_children_by_node_.end() ||
                frame.next_child >= children_it->second.size()) {
                on_path[frame.node_id] = false;
                stack.pop_back();
                continue;
            }
            const std::size_t child_id = children_it->second[frame.next_child++].child_id;
            if (on_path[child_id]) {
                ++count;
            } else if (!visited[child_id]) {
                visited[child_id] = true;
                on_path[child_id] = true;
                stack.push_back(Frame{.node_id = child_id});
            }
        }
        return count;
    }

    template <typename PendingVec>
    void bind_elf_symbols_for_parent(std::size_t parent_id,
                                     const IBinaryImage& parent_img,
                                     const PendingVec& pending) {
        const auto undefs = collect_elf_undefined_symbols(parent_img);
        if (undefs.empty()) {
            return;
        }

        // Collect export maps for each direct child and any reachable resolved descendants
        struct ChildExports {
            std::size_t edge_idx{0};
            std::size_t child_id{0};
            DependencyEdgeKind kind{DependencyEdgeKind::StandardImport};
            bool resolved{false};
            std::unordered_map<std::string, std::uint64_t> exports{};
        };
        std::vector<ChildExports> child_maps;
        bool all_needed_resolved = true;
        std::optional<std::size_t> first_needed_edge_idx;

        for (const auto& pc : pending) {
            ChildExports ce;
            ce.edge_idx = pc.edge_idx;
            ce.child_id = pc.child_id;
            ce.kind = pc.kind;
            const auto st = graph_.nodes[pc.child_id].status;
            ce.resolved = (st == DependencyResolutionStatus::ResolvedOnDisk ||
                           st == DependencyResolutionStatus::ResolvedInLiveProcess ||
                           st == DependencyResolutionStatus::RootModule);
            if (pc.kind == DependencyEdgeKind::StandardImport) {
                if (!first_needed_edge_idx.has_value()) {
                    first_needed_edge_idx = pc.edge_idx;
                }
                if (!ce.resolved) {
                    all_needed_resolved = false;
                }
            }
            if (ce.resolved) {
                if (auto it = image_by_node_id_.find(pc.child_id); it != image_by_node_id_.end() && it->second != nullptr) {
                    ce.exports = build_elf_export_map(*it->second);
                } else if (pc.child_id == 0) {
                    ce.exports = build_elf_export_map(root_image_);
                }
            }
            child_maps.push_back(std::move(ce));
        }

        // Also gather transitive exports in BFS order from resolved descendants (ld.so global scope)
        std::unordered_map<std::string, std::pair<std::uint64_t, std::string>> transitive_exports;
        {
            std::unordered_set<std::size_t> visited{parent_id};
            std::vector<std::size_t> queue;
            for (const auto& ce : child_maps) {
                if (ce.resolved && visited.insert(ce.child_id).second) {
                    queue.push_back(ce.child_id);
                }
            }
            for (std::size_t qi = 0; qi < queue.size(); ++qi) {
                const std::size_t cur = queue[qi];
                for (const DependencyEdge& e : graph_.edges) {
                    if (e.parent_node_id != cur) {
                        continue;
                    }
                    const std::size_t desc = e.child_node_id;
                    const auto st = graph_.nodes[desc].status;
                    if (st != DependencyResolutionStatus::ResolvedOnDisk &&
                        st != DependencyResolutionStatus::ResolvedInLiveProcess) {
                        continue;
                    }
                    if (visited.insert(desc).second) {
                        queue.push_back(desc);
                    }
                    if (auto img_it = image_by_node_id_.find(desc);
                        img_it != image_by_node_id_.end() && img_it->second != nullptr) {
                        for (const auto& [sym_name, sym_va] : build_elf_export_map(*img_it->second)) {
                            transitive_exports.try_emplace(
                                sym_name, std::make_pair(sym_va, graph_.nodes[desc].display_name));
                        }
                    }
                }
            }
        }

        for (const RequestedSymbolRef& u : undefs) {
            bool matched_direct = false;
            for (const auto& ce : child_maps) {
                if (!ce.resolved) {
                    continue;
                }
                if (auto it = ce.exports.find(u.name); it != ce.exports.end()) {
                    ImportedSymbolBinding b;
                    b.name = u.name;
                    b.weak_symbol = u.weak_symbol;
                    b.call_site_va = u.call_site_va;
                    b.resolved_export_va = it->second;
                    b.status = ImportedSymbolStatus::BoundExport;
                    graph_.edges[ce.edge_idx].symbol_bindings.push_back(std::move(b));
                    matched_direct = true;
                    break;
                }
            }
            if (matched_direct) {
                continue;
            }

            if (auto tr_it = transitive_exports.find(u.name); tr_it != transitive_exports.end()) {
                if (first_needed_edge_idx.has_value()) {
                    ImportedSymbolBinding b;
                    b.name = u.name;
                    b.weak_symbol = u.weak_symbol;
                    b.call_site_va = u.call_site_va;
                    b.resolved_export_va = tr_it->second.first;
                    b.status = ImportedSymbolStatus::BoundExport;
                    b.note = std::format("Satisfied transitively by {}", tr_it->second.second);
                    graph_.edges[*first_needed_edge_idx].symbol_bindings.push_back(std::move(b));
                }
                continue;
            }

            if (u.weak_symbol) {
                if (first_needed_edge_idx.has_value()) {
                    ImportedSymbolBinding b;
                    b.name = u.name;
                    b.weak_symbol = true;
                    b.call_site_va = u.call_site_va;
                    b.status = ImportedSymbolStatus::BoundWeakOptional;
                    graph_.edges[*first_needed_edge_idx].symbol_bindings.push_back(std::move(b));
                }
                continue;
            }

            if (all_needed_resolved) {
                ImportedSymbolBinding b;
                b.name = u.name;
                b.call_site_va = u.call_site_va;
                b.status = ImportedSymbolStatus::UnboundMissingExport;
                b.note = "Not exported by any resolved DT_NEEDED library";
                graph_.nodes[parent_id].unresolved_symbols.push_back(b);
                if (first_needed_edge_idx.has_value()) {
                    graph_.edges[*first_needed_edge_idx].symbol_bindings.push_back(std::move(b));
                }
            } else if (first_needed_edge_idx.has_value()) {
                ImportedSymbolBinding b;
                b.name = u.name;
                b.call_site_va = u.call_site_va;
                b.status = ImportedSymbolStatus::UncheckedTargetUnavailable;
                b.note = "Cannot verify while one or more DT_NEEDED libraries are unresolved";
                graph_.edges[*first_needed_edge_idx].symbol_bindings.push_back(std::move(b));
            }
        }
    }

    void compute_summary() {
        DependencySummary s{};
        std::unordered_set<std::size_t> direct_nodes;
        for (const DependencyEdge& e : graph_.edges) {
            if (e.parent_node_id == 0 && e.child_node_id != 0) {
                direct_nodes.insert(e.child_node_id);
            }
        }
        s.direct_dependencies = direct_nodes.size();
        const std::size_t non_root_nodes = graph_.nodes.size() > 1 ? (graph_.nodes.size() - 1) : 0;
        s.transitive_dependencies = non_root_nodes >= s.direct_dependencies
                                        ? (non_root_nodes - s.direct_dependencies)
                                        : 0;

        for (std::size_t i = 1; i < graph_.nodes.size(); ++i) {
            switch (graph_.nodes[i].status) {
                case DependencyResolutionStatus::ResolvedOnDisk:
                    ++s.resolved_count;
                    break;
                case DependencyResolutionStatus::ResolvedInLiveProcess:
                    ++s.resolved_count;
                    ++s.resolved_live_count;
                    break;
                case DependencyResolutionStatus::VirtualApiSet:
                    ++s.virtual_api_sets;
                    break;
                case DependencyResolutionStatus::SystemSharedCache:
                    ++s.system_shared_cache;
                    break;
                case DependencyResolutionStatus::Unresolved:
                    ++s.missing_libraries;
                    break;
                case DependencyResolutionStatus::ArchitectureMismatch:
                    ++s.architecture_mismatches;
                    break;
                case DependencyResolutionStatus::RootModule:
                case DependencyResolutionStatus::CycleSkipped:
                    break;
            }
        }
        s.cycle_edges = count_cycle_edges();

        std::unordered_set<std::string> unique_missing_syms;
        for (const DependencyEdge& e : graph_.edges) {
            for (const ImportedSymbolBinding& b : e.symbol_bindings) {
                if (b.status == ImportedSymbolStatus::UnboundMissingExport) {
                    unique_missing_syms.insert(
                        std::format("{}->{}", e.parent_node_id, b.name));
                }
            }
        }
        for (const DependencyNode& n : graph_.nodes) {
            for (const ImportedSymbolBinding& b : n.unresolved_symbols) {
                if (b.status == ImportedSymbolStatus::UnboundMissingExport) {
                    unique_missing_syms.insert(std::format("{}->{}", n.id, b.name));
                }
            }
        }
        s.unresolved_symbols = unique_missing_syms.size();
        graph_.summary = s;
    }

    const IBinaryImage& root_image_;
    const DependencyPlan& opts_;
    const TargetView& view_;
    IArtifactProbe& probe_;
    std::stop_token stop_;
    std::size_t budget_{32u << 20};
    bool exhausted_{};
    std::string root_origin_;

    DependencyGraph graph_{};
    std::unordered_map<std::string,ArtifactFacts> parsed_cache_;
    std::unordered_map<std::string, std::size_t> node_id_by_key_{};
    std::unordered_map<std::size_t, const IBinaryImage*> image_by_node_id_{};
    std::unordered_set<std::size_t> expanded_nodes_{};
    std::unordered_map<std::size_t, std::uint32_t> min_bfs_depth_{};
    std::unordered_map<std::size_t, bool> has_direct_requests_{};
    std::unordered_map<std::size_t, std::vector<PendingChild>> direct_children_by_node_{};
    std::unordered_set<std::size_t> seen_in_tree_{};
    std::unordered_set<std::size_t> expanded_in_tree_{};
};

} // namespace

bool is_windows_api_set_dll(std::string_view dll_name) noexcept {
    const auto lower_ch = [](char c) noexcept -> char {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
    };
    const auto istarts_with = [&](std::string_view sv, std::string_view prefix) noexcept -> bool {
        if (sv.size() < prefix.size()) return false;
        for (std::size_t i = 0; i < prefix.size(); ++i) {
            if (lower_ch(sv[i]) != prefix[i]) return false;
        }
        return true;
    };
    const auto iends_with = [&](std::string_view sv, std::string_view suffix) noexcept -> bool {
        if (sv.size() < suffix.size()) return false;
        const std::size_t base = sv.size() - suffix.size();
        for (std::size_t i = 0; i < suffix.size(); ++i) {
            if (lower_ch(sv[base + i]) != suffix[i]) return false;
        }
        return true;
    };

    const std::size_t sep = dll_name.find_last_of("/\\");
    std::string_view stem = (sep == std::string_view::npos) ? dll_name : dll_name.substr(sep + 1u);
    if (iends_with(stem, ".dll")) {
        stem.remove_suffix(4u);
    }
    return istarts_with(stem,"api-ms-") || istarts_with(stem,"ext-ms-");
}

bool is_macos_dyld_shared_cache_path(std::string_view install_name) noexcept {
    constexpr std::array<std::string_view, 6> kSharedCachePrefixes = {
        "/usr/lib/",
        "/System/Library/",
        "/System/iOSSupport/",
        "/System/Cryptexes/OS/",
        "/Library/Apple/usr/lib/",
        "/Library/Apple/System/Library/",
    };
    for (const std::string_view pfx : kSharedCachePrefixes) {
        if (install_name.starts_with(pfx) && install_name.size() > pfx.size()) {
            return true;
        }
    }
    return false;
}

std::string expand_macho_loader_tokens(std::string_view raw_path, const std::string& executable_dir,
                                       const std::string& loader_dir,
                                       std::vector<std::string>* assumptions_out) {
    constexpr std::string_view kExecTok = "@executable_path";
    constexpr std::string_view kLoadTok = "@loader_path";

    if (raw_path == kExecTok ||
        (raw_path.starts_with(kExecTok) && raw_path[kExecTok.size()] == '/')) {
        const std::string exec_str =
            executable_dir.empty() ? "." : executable_dir;
        if (assumptions_out != nullptr) {
            push_unique_string(*assumptions_out, "@executable_path = " + exec_str);
        }
        return exec_str + std::string(raw_path.substr(kExecTok.size()));
    }

    if (raw_path == kLoadTok ||
        (raw_path.starts_with(kLoadTok) && raw_path[kLoadTok.size()] == '/')) {
        const std::string& eff_dir =
            !loader_dir.empty() ? loader_dir : executable_dir;
        const std::string load_str =
            eff_dir.empty() ? "." : eff_dir;
        if (assumptions_out != nullptr) {
            push_unique_string(*assumptions_out, "@loader_path = " + load_str);
        }
        return load_str + std::string(raw_path.substr(kLoadTok.size()));
    }

    return std::string(raw_path);
}

std::string expand_elf_dynamic_tokens(
    std::string_view raw_path,
    const std::string& origin_dir,
    std::string_view lib_token,
    std::string_view platform_token,
    std::vector<std::string>* assumptions_out) {
    const std::string origin_str = origin_dir.empty() ? "." : origin_dir;
    const std::string lib_str = lib_token.empty() ? "lib" : std::string(lib_token);
    const std::string plat_str = platform_token.empty() ? "unknown" : std::string(platform_token);

    std::string out;
    out.reserve(raw_path.size() + origin_str.size());

    auto match_token = [&](std::size_t pos, std::string_view tok_name, std::size_t& consumed) -> bool {
        if (raw_path.substr(pos).starts_with("${" + std::string(tok_name) + "}")) {
            consumed = tok_name.size() + 3;
            return true;
        }
        if (raw_path.substr(pos).starts_with("$" + std::string(tok_name))) {
            const std::size_t after = pos + 1 + tok_name.size();
            if (after >= raw_path.size() ||
                (!std::isalnum(static_cast<unsigned char>(raw_path[after])) && raw_path[after] != '_')) {
                consumed = 1 + tok_name.size();
                return true;
            }
        }
        return false;
    };

    std::size_t i = 0;
    while (i < raw_path.size()) {
        if (raw_path[i] == '$') {
            std::size_t consumed = 0;
            if (match_token(i, "ORIGIN", consumed)) {
                out += origin_str;
                if (assumptions_out != nullptr) {
                    push_unique_string(*assumptions_out, "$ORIGIN = " + origin_str);
                }
                i += consumed;
                continue;
            }
            if (match_token(i, "LIB", consumed)) {
                out += lib_str;
                if (assumptions_out != nullptr) {
                    push_unique_string(*assumptions_out, "$LIB = " + lib_str);
                }
                i += consumed;
                continue;
            }
            if (match_token(i, "PLATFORM", consumed)) {
                out += plat_str;
                if (assumptions_out != nullptr) {
                    push_unique_string(*assumptions_out, "$PLATFORM = " + plat_str);
                }
                i += consumed;
                continue;
            }
        }
        out.push_back(raw_path[i]);
        ++i;
    }
    return out;
}

Result<DependencyGraph> build_dependency_graph(const IBinaryImage& image,
                                               const DependencyPlan& plan, const TargetView& view,
                                               IArtifactProbe& probe, std::stop_token stop) {
    return GraphBuilder(image, plan, view, probe, stop).build();
}
} // namespace peelf
