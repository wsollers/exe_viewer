#include <algorithm>
#include <cctype>
#include <format>
#include <peelf/analysis/dependencies/catalog_analysis.hpp>
#include <peelf/storage/catalog.hpp>
namespace peelf {
namespace fs = std::filesystem;
namespace {
class CatalogProbe final : public IArtifactProbe {
    const storage::ArtifactCatalog& catalog_;
    std::uint64_t budget_{1ull << 30};
    std::optional<std::uint64_t> base_;

  public:
    explicit CatalogProbe(const storage::ArtifactCatalog& catalog,
                          std::optional<std::uint64_t> base = {})
        : catalog_(catalog), base_(base) {}
    Result<ArtifactFacts> probe(const ArtifactId& id, const BinaryOpenOptions& options,
                                std::stop_token stop) override {
        auto bytes = storage::read_file(catalog_, id, storage::ReadPolicy{budget_}, stop);
        if (!bytes)
            return std::unexpected(storage::to_error(bytes.error()));
        budget_ -= bytes->size();
        auto img = base_ ? parse_rebased_image(bytes->bytes(), *base_, options)
                         : open_binary_image(bytes->bytes(), options);
        if (!img)
            return std::unexpected(img.error());
        auto identity = extract_image_identity(**img, bytes->bytes());
        return ArtifactFacts{id, std::move(identity), std::move(*img), bytes->size()};
    }
};
std::string virtual_path(const fs::path& p) {
    auto path = storage::record_path(p).bytes;
#ifdef _WIN32
    std::ranges::replace(path, '\\', '/');
#endif
    return path;
}
void push_unique_path(std::vector<std::filesystem::path>& vec, const std::filesystem::path& p) {
    if (p.empty()) {
        return;
    }
    if (std::ranges::find(vec, p) == vec.end()) {
        vec.push_back(p);
    }
}

} // namespace
std::vector<std::filesystem::path> parse_search_roots_list(std::string_view text) {
    std::vector<std::filesystem::path> roots;
    std::size_t i = 0;
    while (i < text.size()) {
        while (i < text.size() && std::isspace(static_cast<unsigned char>(text[i]))) {
            ++i;
        }
        if (i >= text.size()) {
            break;
        }
        // On Windows paths like C:\foo;D:\bar, avoid splitting on drive-letter colon "C:\"
        std::size_t sep = std::string_view::npos;
        for (std::size_t pos = i; pos < text.size(); ++pos) {
            if (text[pos] == ';') {
                sep = pos;
                break;
            }
            if (text[pos] == ':') {
                const bool win_drive =
                    (pos == i + 1) && std::isalpha(static_cast<unsigned char>(text[i])) &&
                    (pos + 1 < text.size()) && (text[pos + 1] == '\\' || text[pos + 1] == '/');
                if (!win_drive) {
                    sep = pos;
                    break;
                }
            }
        }
        std::string_view seg =
            sep == std::string_view::npos ? text.substr(i) : text.substr(i, sep - i);
        while (!seg.empty() && std::isspace(static_cast<unsigned char>(seg.front()))) {
            seg.remove_prefix(1);
        }
        while (!seg.empty() && std::isspace(static_cast<unsigned char>(seg.back()))) {
            seg.remove_suffix(1);
        }
        if (!seg.empty()) {
            push_unique_path(roots, peelf::storage::selected_path(seg));
        }
        if (sep == std::string_view::npos) {
            break;
        }
        i = sep + 1;
    }
    return roots;
}

Result<Resolution> resolve_module_files(const ObservedModule& module, const fs::path& sysroot,
                                        std::span<const fs::path> folders, std::stop_token stop) {
    const auto flavor = module.recorded_path.flavor;
    storage::ArtifactCatalog catalog(flavor);
    TargetView view{flavor, &catalog};
    view.drives["c:"] = "";
    if (!sysroot.empty()) {
        auto mounted = catalog.mount("/", sysroot);
        if (!mounted)
            return std::unexpected(storage::to_error(mounted.error()));
    }
    std::vector<std::string> alternatives;
    const auto leaf = target_leaf(target_key(module.recorded_path.bytes, flavor));
    for (const auto& folder : folders) {
        auto prefix = "/@modules" + std::to_string(alternatives.size());
        auto mounted = catalog.mount(prefix, folder);
        if (!mounted)
            return std::unexpected(storage::to_error(mounted.error()));
        alternatives.push_back((flavor == PathFlavor::Windows ? "c:" : "") + prefix + "/" + leaf);
    }
    CatalogProbe probe(catalog, module.load_base);
    return resolve_observed(module, view, probe, alternatives, stop);
}
void record_modules(DependencyInputs& inputs, std::span<const ModuleInfo> modules) {
    inputs.recorded_root = true;
    for (const auto& module : modules) {
        const auto flavor = module.format == Format::PE ? PathFlavor::Windows : PathFlavor::Posix;
        inputs.observed.push_back(
            {{flavor, module.path.empty() ? module.name : storage::record_path(module.path).bytes},
             module.recorded_identity,
             module.base_address,
             module.size});
    }
}
Result<DependencyGraph> analyze_dependencies(const IBinaryImage& image, const DependencyInputs& in,
                                             std::stop_token stop) {
    const bool win = image.format() == Format::PE;
    const std::string drive = win ? "c:" : "";
    const auto flavor = win ? PathFlavor::Windows : PathFlavor::Posix;
    storage::ArtifactCatalog catalog(flavor);
    TargetView view{flavor, &catalog};
    if (win)
        view.drives["c:"] = "";
    view.cwd = in.cwd;
    DependencyPlan plan;
    plan.observed = in.observed;
    plan.max_depth = in.max_depth;
    plan.loader = in.loader;
    plan.ld_library_paths = in.ld_library_paths;
    plan.system_folder = in.system_folder;
    if (!in.sysroot.empty()) {
        auto mounted = catalog.mount("/", in.sysroot);
        if (!mounted)
            return std::unexpected(storage::to_error(mounted.error()));
    }
    if (in.recorded_root)
        plan.root_path = target_key(storage::record_path(in.root_path).bytes, flavor);
    else if (!in.root_path.empty()) {
        auto local = storage::NativeSource::local(in.root_path);
        if (!local)
            return std::unexpected(storage::to_error(local.error()));
        if (!in.sysroot.empty()) {
            std::error_code ec;
            auto relative = fs::relative(local->path(), in.sysroot, ec);
            if (!ec && !relative.empty() && *relative.begin() != "..")
                plan.root_path = drive + "/" + virtual_path(relative);
        }
        if (plan.root_path.empty()) {
            auto mounted = catalog.mount("/@image", local->path().parent_path());
            if (!mounted)
                return std::unexpected(storage::to_error(mounted.error()));
            plan.root_path = drive + "/@image/" + virtual_path(local->path().filename());
        }
    }
    for (const auto& folder : in.search_roots) {
        auto prefix = "/@search" + std::to_string(plan.search_roots.size());
        auto mounted = catalog.mount(prefix, folder);
        if (!mounted)
            return std::unexpected(storage::to_error(mounted.error()));
        plan.search_roots.push_back(drive + prefix);
    }
    CatalogProbe probe(catalog);
    return build_dependency_graph(image, plan, view, probe, stop);
}
Result<DependencyGraph> analyze_dependencies_from_file(const fs::path& binary_path,
                                                       DependencyInputs inputs,
                                                       std::stop_token stop) {
    auto bytes = storage::load_file(binary_path, storage::image_limit, stop);
    if (!bytes)
        return std::unexpected(bytes.error());
    auto image = parse_image(bytes->bytes());
    if (!image)
        return std::unexpected(image.error());
    inputs.root_path = binary_path;
    return analyze_dependencies(**image, inputs, stop);
}
} // namespace peelf
