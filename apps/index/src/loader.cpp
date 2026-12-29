// SPDX-License-Identifier: BSD-2-Clause
// A static model of the documented Windows DLL search:
// https://learn.microsoft.com/windows/win32/dlls/dynamic-link-library-search-order
// It reads the declared target context and the merged index only. It never loads
// a module or looks at the file system, PATH or loader state of this machine.
#include "loader.hpp"

#include <algorithm>
#include <array>
#include <compare>
#include <initializer_list>
#include <limits>
#include <tuple>
#include <utility>

namespace peelf::index {
namespace {
using Images = std::set<std::string>;

constexpr std::array single_stages{
    "dll_redirection",  "api_sets",           "sxs",
    "loaded_modules",   "known_dlls",         "application_directory",
    "system_directory", "system16_directory", "windows_directory",
    "current_directory"};
constexpr std::array ordered_stages{"package_graph", "path"};

[[noreturn]] void invalid(const std::string& what) {
    throw std::runtime_error("invalid loader context: " + what);
}

const JsonValue::Object& declared(const JsonValue& value, std::string_view what,
                                  std::initializer_list<std::string_view> allowed) {
    const auto* row = value.as_object();
    if (!row)
        invalid("expected an object for " + std::string(what));
    for (const auto& [key, ignored] : *row)
        if (std::ranges::find(allowed, key) == allowed.end())
            invalid("unknown field " + std::string(what) + "." + key);
    return *row;
}

std::optional<bool> flag(const JsonValue::Object& row, std::string_view key) {
    const auto* value = find_field(row, key);
    if (!value)
        return std::nullopt;
    const auto* state = std::get_if<bool>(&value->data);
    if (!state)
        invalid("expected a boolean for " + std::string(key));
    return *state;
}

struct ModuleName {
    std::string name, reason;
};

// The loader compares base names without case and adds .dll to a name without
// an extension. Only ASCII folding is the same on every target.
ModuleName module_name(std::string_view library) {
    if (library.empty())
        return {{}, "library_not_recorded"};
    if (library.find_first_of("\\/:") != library.npos)
        return {{}, "library_name_has_path"};
    if (library.back() == '.' || library.back() == ' ' ||
        std::ranges::any_of(library, [](char c) { return c < 0x20 || c > 0x7e; }))
        return {{}, "library_name_unsupported"};
    std::string name(library);
    for (auto& c : name)
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c + ('a' - 'A'));
    if (!name.contains('.'))
        name += ".dll";
    return {std::move(name), {}};
}

LoaderListing::Files read_files(const JsonValue& value, const Images& images) {
    const auto* rows = value.as_object();
    if (!rows)
        invalid("files must map a module name to an image id or null");
    LoaderListing::Files files;
    for (const auto& [name, image] : *rows) {
        auto module = module_name(name);
        if (!module.reason.empty())
            invalid("unsupported module name " + name);
        const auto* id = image.as_string();
        if (!image.is_null() && (!id || !images.contains(*id)))
            invalid("unknown image for " + name);
        if (!files.emplace(std::move(module.name), id ? *id : std::string{}).second)
            invalid("duplicate module name " + name);
    }
    return files;
}

LoaderListing read_listing(const JsonValue& value, std::string_view stage, const Images& images) {
    const auto& row = declared(value, stage, {"path", "complete", "files", "requesters"});
    LoaderListing listing;
    listing.path = field(row, "path");
    listing.complete = flag(row, "complete").value_or(false);
    if (const auto* files = find_field(row, "files"))
        listing.files = read_files(*files, images);
    if (const auto* requesters = find_field(row, "requesters")) {
        // Only an activation context and an API set host can depend on the importer.
        if ((stage != "sxs" && stage != "api_sets") || !requesters->as_object())
            invalid("requesters are not supported for " + std::string(stage));
        for (const auto& [image, files] : *requesters->as_object()) {
            if (!images.contains(image))
                invalid("unknown requesting image " + image);
            listing.requesters.emplace(image, read_files(files, images));
        }
    }
    return listing;
}

std::vector<LoaderListing> read_listings(const JsonValue& value, std::string_view stage,
                                         const Images& images) {
    if (!value.as_array())
        invalid("expected an ordered array for " + std::string(stage));
    std::vector<LoaderListing> result;
    for (const auto& row : *value.as_array())
        result.push_back(read_listing(row, stage, images));
    return result;
}

LoaderContext read_context(const JsonValue& value, const Images& images) {
    const auto& row =
        declared(value, "context",
                 {"id", "application", "app_type", "windows_build", "safe_search", "dll_directory",
                  "delay_load", "dll_redirection", "api_sets", "sxs", "loaded_modules",
                  "known_dlls", "package_graph", "application_directory", "system_directory",
                  "system16_directory", "windows_directory", "current_directory", "path"});
    LoaderContext context;
    context.id = field(row, "id", true);
    context.application = field(row, "application", true);
    context.app_type = field(row, "app_type", true);
    if (!images.contains(context.application))
        invalid("unknown application image " + context.application);
    if (context.app_type != "unpackaged" && context.app_type != "packaged_desktop" &&
        context.app_type != "uwp")
        invalid("unsupported app_type " + context.app_type);
    if (context.app_type != "unpackaged")
        for (const auto* key : {"safe_search", "dll_directory", "system16_directory",
                                "windows_directory", "current_directory", "path"})
            if (find_field(row, key))
                invalid(std::string(key) + " does not apply to a packaged application");
    if (context.app_type == "uwp" && find_field(row, "sxs"))
        invalid("sxs does not apply to a UWP application");
    if (const auto* build = find_field(row, "windows_build")) {
        context.windows_build = build->as_u64();
        if (!context.windows_build || !*context.windows_build ||
            *context.windows_build > std::numeric_limits<std::uint32_t>::max())
            invalid("windows_build must be a Windows build number");
    }
    context.safe_search = flag(row, "safe_search");
    for (const auto* stage : single_stages)
        if (const auto* listing = find_field(row, stage))
            context.stages[stage].push_back(read_listing(*listing, stage, images));
    for (const auto* stage : ordered_stages)
        if (const auto* listings = find_field(row, stage))
            context.stages[stage] = read_listings(*listings, stage, images);
    if (const auto* directory = find_field(row, "dll_directory")) {
        if (directory->is_null()) {
            context.dll_directory = "default";
        } else if (directory->as_string() && directory->as_string()->empty()) {
            context.dll_directory = "removed";
        } else {
            context.dll_directory = "listed";
            context.stages["dll_directory"].push_back(
                read_listing(*directory, "dll_directory", images));
        }
    }
    if (const auto* delay = find_field(row, "delay_load")) {
        const auto& settings =
            declared(*delay, "delay_load", {"standard_helper", "search_changes", "loaded_modules"});
        context.delay_helper = flag(settings, "standard_helper");
        context.delay_search_changes = flag(settings, "search_changes");
        if (const auto* listing = find_field(settings, "loaded_modules"))
            context.stages["delay_loaded_modules"].push_back(
                read_listing(*listing, "delay_loaded_modules", images));
    }
    return context;
}

struct ImageFacts {
    std::string module, machine, flags;
    bool pe{}, matched{}, pinned{};
    std::set<std::string, std::less<>> complete;
    std::set<std::string> libraries, delayed_libraries;
    std::vector<std::size_t> imports;
};

struct Import {
    std::string id, image, library, name, ordinal;
    bool delayed{};
};

// target is empty for a forwarder.
struct Export {
    std::string id, target, library, name, ordinal;
};

class Inventory {
  public:
    explicit Inventory(Database& db)
        : exports_(db.get(), R"sql(
            SELECT evidence_id,target,NULL,NULL,NULL,name,ordinal FROM root
            WHERE image_id=?1 AND kind='export'
            UNION ALL
            SELECT evidence_id,NULL,library,target_name,target_ordinal,name,ordinal
            FROM export_forward WHERE image_id=?1 ORDER BY 1)sql") {
        Statement rows(db.get(), R"sql(
            SELECT i.id,m.name,i.machine,p.dependent_load_flags,i.format='PE',i.status='matched',
                   i.status='matched' AND length(i.sha256)=64 AND i.sha256 IS i.expected_sha256
            FROM image i LEFT JOIN module m ON m.image_id=i.id
            LEFT JOIN image_load_policy p ON p.image_id=i.id)sql");
        while (rows.next()) {
            auto& image = images[std::string(rows.text(0))];
            image.module = module_name(rows.text(1)).name;
            image.machine = rows.text(2);
            image.flags = rows.text(3);
            image.pe = rows.text(4) == "1";
            image.matched = rows.text(5) == "1";
            image.pinned = rows.text(6) == "1";
        }
        Statement families(db.get(), R"sql(
            SELECT image_id,family FROM image_family f WHERE status='complete' AND NOT EXISTS(
              SELECT 1 FROM gap g WHERE g.image_id=f.image_id AND g.family='remaining_records'))sql");
        while (families.next())
            images.at(std::string(families.text(0))).complete.emplace(families.text(1));
        Statement slots(db.get(), R"sql(
            SELECT s.evidence_id,s.image_id,s.library,s.name,s.ordinal,s.delay_load
            FROM import_slot s JOIN image i ON i.id=s.image_id AND i.format='PE'
            ORDER BY s.evidence_id)sql");
        while (slots.next()) {
            Import row{std::string(slots.text(0)), std::string(slots.text(1)),
                       std::string(slots.text(2)), std::string(slots.text(3)),
                       std::string(slots.text(4)), slots.text(5) == "1"};
            auto& image = images.at(row.image);
            image.imports.push_back(imports.size());
            (row.delayed ? image.delayed_libraries : image.libraries).insert(row.library);
            imports.push_back(std::move(row));
        }
        Statement needed(db.get(), "SELECT image_id,library,kind FROM dependency "
                                   "WHERE kind IN ('import','delay_import')");
        while (needed.next()) {
            auto& image = images.at(std::string(needed.text(0)));
            (needed.text(2) == "import" ? image.libraries : image.delayed_libraries)
                .emplace(needed.text(1));
        }
    }

    // An ordinal takes priority: such a request has no name to compare.
    const std::vector<Export>& find(const std::string& image, const std::string& name,
                                    const std::string& ordinal) {
        const auto [entry, added] = exported_.try_emplace(image);
        if (added) {
            exports_.restart(image);
            while (exports_.next()) {
                const Export row{std::string(exports_.text(0)), std::string(exports_.text(1)),
                                 std::string(exports_.text(2)), std::string(exports_.text(3)),
                                 std::string(exports_.text(4))};
                if (!exports_.text(5).empty())
                    entry->second["n:" + std::string(exports_.text(5))].push_back(row);
                if (!exports_.text(6).empty())
                    entry->second["o:" + std::string(exports_.text(6))].push_back(row);
            }
        }
        static const std::vector<Export> none;
        const auto found = entry->second.find(ordinal.empty() ? "n:" + name : "o:" + ordinal);
        return found == entry->second.end() ? none : found->second;
    }

    std::map<std::string, ImageFacts, std::less<>> images;
    std::vector<Import> imports;

  private:
    Statement exports_;
    std::map<std::string, std::map<std::string, std::vector<Export>, std::less<>>> exported_;
};

enum class Kind { load, delay, forward };

struct Request {
    std::string image, module;
    Kind kind{};
    auto operator<=>(const Request&) const = default;
};

// reason is empty only if a supplied image was selected. The loader stops at
// the first match, so a selected file that is unusable is not replaced.
struct Choice {
    std::string stage, path, image, reason;
    std::uint64_t position{};

    bool same(const Choice& other) const {
        if (!image.empty() || !other.image.empty())
            return image == other.image;
        return std::tie(stage, position, reason) ==
               std::tie(other.stage, other.position, other.reason);
    }
    // The declared facts name one file or none. Other gaps are only unknown.
    bool definite() const {
        return !image.empty() || reason == "selected_image_not_supplied" ||
               reason == "module_not_found";
    }
    // These choices do not consult the list of loaded modules, or come from it.
    bool ignores_load_order() const {
        return stage == "dll_redirection" || stage == "api_sets" || stage == "sxs" ||
               stage == "loaded_modules" || stage == "delay_loaded_modules";
    }
};

Choice gap(std::string_view stage, std::string reason) {
    return {std::string(stage), {}, {}, std::move(reason), 0};
}

struct Hop {
    Request request;
    std::string library, name, ordinal, export_id;
    Choice choice;
};

struct Trace {
    std::vector<Hop> hops;
    std::string reason, image, export_id, target;
};

// What can happen at startup, or later through delay loading. possible includes
// images that only an uncertain path reaches; loaded does not.
struct Phase {
    struct Entry {
        Choice choice;
        Request request;
    };
    std::map<Request, Choice> requests;
    std::map<std::string, std::vector<Entry>, std::less<>> modules;
    Images possible, loaded;

    // Why the first module loaded under this name can differ from the choice.
    std::string_view conflict(const Request& request, const Choice& choice) const {
        std::string_view reason;
        const auto found = modules.find(request.module);
        if (choice.ignores_load_order() || found == modules.end())
            return reason;
        for (const auto& [other, from] : found->second) {
            if (other.same(choice))
                continue;
            if (other.definite() && choice.definite())
                return "load_order_dependent";
            reason = "loaded_module_state_uncertain";
        }
        return reason;
    }
};

class Loader {
  public:
    Loader(const LoaderContext& context, Inventory& inventory)
        : context_(context), inventory_(inventory),
          application_(inventory.images.at(context.application)) {
        if (const auto known = context.stages.find("known_dlls"); known != context.stages.end())
            for (const auto& [name, image] : known->second.front().files)
                if (!image.empty())
                    known_.insert(image);
        explore(startup_, {context.application}, {context.application});
        explore(delay_, startup_.possible, startup_.loaded);
    }

    std::pair<Trace, std::string> predict(const Import& row) {
        const auto& importer = inventory_.images.at(row.image);
        const bool at_startup = startup_.loaded.contains(row.image);
        const bool reached = at_startup || delay_.loaded.contains(row.image);
        std::string phase;
        if (reached)
            phase = at_startup && !row.delayed ? "startup" : "delay";
        std::string reason;
        if (!usable(application_).empty())
            reason = "application_unverified";
        else if (!usable(importer).empty())
            reason = "importing_image_unverified";
        else if (!importer.complete.contains(row.delayed ? "delay_imports" : "imports"))
            reason = "import_inventory_incomplete";
        else if (!reached)
            reason = "importing_image_load_not_established";
        if (reason.empty())
            return {trace(row, phase == "startup" ? startup_ : delay_), phase};
        Trace result;
        result.reason = reason;
        result.hops.push_back({{row.image, module_name(row.library).name, Kind::load},
                               row.library,
                               row.name,
                               row.ordinal,
                               {},
                               gap("", reason)});
        return {std::move(result), phase};
    }

  private:
    std::string usable(const ImageFacts& image) const {
        if (!image.matched)
            return "selected_image_unverified";
        if (!image.pe || image.machine != application_.machine)
            return "selected_image_incompatible";
        return image.pinned ? "" : "selected_image_unverified";
    }

    static Choice selected(std::string_view stage, const LoaderListing& listing,
                           const std::string& image, std::uint64_t position = 0) {
        return {std::string(stage), listing.path, image,
                image.empty() ? "selected_image_not_supplied" : "", position};
    }

    static const std::string* file(const LoaderListing& listing, const Request& request) {
        if (const auto own = listing.requesters.find(request.image);
            own != listing.requesters.end())
            if (const auto found = own->second.find(request.module); found != own->second.end())
                return &found->second;
        const auto found = listing.files.find(request.module);
        return found == listing.files.end() ? nullptr : &found->second;
    }

    // No value means that the stage is known not to have this name.
    std::optional<Choice> scan(std::string_view stage, const Request& request) const {
        const auto listings = context_.stages.find(stage);
        if (listings == context_.stages.end())
            return gap(stage, std::string(stage) + "_not_declared");
        for (std::uint64_t i = 0; i < listings->second.size(); ++i) {
            const auto& listing = listings->second[i];
            if (const auto* image = file(listing, request))
                return selected(stage, listing, *image, i);
            if (!listing.complete)
                return Choice{
                    std::string(stage), listing.path, {}, std::string(stage) + "_incomplete", i};
        }
        return std::nullopt;
    }

    std::optional<Choice> redirection(const Request& request) const {
        auto choice = scan("dll_redirection", request);
        if (!choice || choice->reason.ends_with("_not_declared") ||
            choice->reason.ends_with("_incomplete"))
            return choice;
        // Windows does not redirect a known DLL.
        if (const auto known = scan("known_dlls", request))
            return gap("dll_redirection", known->reason.ends_with("_not_declared") ||
                                                  known->reason.ends_with("_incomplete")
                                              ? known->reason
                                              : "redirection_of_known_dll");
        return choice;
    }

    std::optional<Choice> api_set(const Request& request) const {
        if (!request.module.starts_with("api-") && !request.module.starts_with("ext-"))
            return std::nullopt;
        const auto listings = context_.stages.find("api_sets");
        if (listings != context_.stages.end()) {
            const auto& listing = listings->second.front();
            if (const auto* image = file(listing, request))
                return selected("api_sets", listing, *image);
            // A target can satisfy a contract through another minor version.
            const auto contract = request.module.substr(0, request.module.rfind('-') + 1);
            const auto next = listing.files.lower_bound(contract);
            if (next != listing.files.end() && next->first.starts_with(contract))
                return gap("api_sets", "api_set_version_not_listed");
        }
        return scan("api_sets", request);
    }

    // A module that a declared startup load placed in the process before a delay
    // load. The flag is false if that state is not certain.
    std::pair<std::optional<Choice>, bool> loaded_at_startup(const Request& request) const {
        const auto found = startup_.modules.find(request.module);
        if (found == startup_.modules.end())
            return {std::nullopt, true};
        auto choice = found->second.front().choice;
        const bool certain =
            std::ranges::all_of(found->second,
                                [&](const auto& entry) { return entry.choice.same(choice); }) &&
            std::ranges::any_of(found->second, [&](const auto& entry) {
                return startup_.loaded.contains(entry.request.image);
            });
        choice.stage = "loaded_modules";
        return {std::move(choice), certain};
    }

    std::optional<Choice> loaded(const Request& request, bool delayed) const {
        const auto directory = context_.stages.find("application_directory");
        if (directory != context_.stages.end())
            if (const auto* image = file(directory->second.front(), request);
                image && *image == context_.application)
                return selected("loaded_modules", directory->second.front(), *image);
        if (auto choice = scan("loaded_modules", request))
            return choice;
        return delayed ? scan("delay_loaded_modules", request) : std::nullopt;
    }

    std::optional<Choice> package(const Request& request) const {
        if (context_.app_type == "unpackaged") {
            if (context_.windows_build && *context_.windows_build < 22000)
                return std::nullopt;
            if (!context_.windows_build &&
                (!context_.stages.contains("package_graph") || scan("package_graph", request)))
                return gap("package_graph", "windows_build_not_declared");
        }
        return scan("package_graph", request);
    }

    // The directories after the package graph, or the reason they are unknown.
    std::pair<std::vector<std::string_view>, Choice> directories(const Request& request) const {
        const auto& flags = inventory_.images.at(request.image).flags;
        std::vector<std::string_view> order;
        if (flags.empty())
            return {order, gap("dependent_load_flags", "dependent_load_flags_not_recorded")};
        if (flags != "0") {
            const auto value = std::stoul(flags);
            constexpr unsigned long application = 0x200, system = 0x800;
            if (request.kind != Kind::load || context_.app_type != "unpackaged" ||
                (value & ~(application | system)))
                return {order, gap("dependent_load_flags", "dependent_load_flags_unsupported")};
            if (value & application)
                order.push_back("application_directory");
            if (value & system)
                order.push_back("system_directory");
            return {order, {}};
        }
        order.push_back("application_directory");
        if (context_.app_type != "unpackaged") {
            order.push_back("system_directory");
            return {order, {}};
        }
        if (context_.dll_directory.empty())
            return {order, gap("dll_directory", "dll_directory_not_declared")};
        const bool current = context_.dll_directory == "default";
        if (current && !context_.safe_search)
            return {order, gap("current_directory", "safe_search_not_declared")};
        if (context_.dll_directory == "listed")
            order.push_back("dll_directory");
        if (current && !*context_.safe_search)
            order.push_back("current_directory");
        order.insert(order.end(), {"system_directory", "system16_directory", "windows_directory"});
        if (current && *context_.safe_search)
            order.push_back("current_directory");
        order.push_back("path");
        return {order, {}};
    }

    Choice search_files(const Request& request, bool delayed) const {
        if (auto choice = loaded(request, delayed))
            return *choice;
        if (auto choice = scan("known_dlls", request))
            return *choice;
        // Windows takes the dependencies of a known DLL from its own copies.
        if (known_.contains(request.image))
            return gap("known_dlls", "known_dll_dependency_not_listed");
        if (auto choice = package(request))
            return *choice;
        const auto [order, unknown] = directories(request);
        for (const auto stage : order)
            if (auto choice = scan(stage, request))
                return *choice;
        return unknown.reason.empty() ? gap("", "module_not_found") : unknown;
    }

    Choice search(const Request& request, bool delayed) const {
        if (request.kind == Kind::delay) {
            if (!context_.delay_helper || !context_.delay_search_changes)
                return gap("delay_load", "delay_load_not_declared");
            if (!*context_.delay_helper)
                return gap("delay_load", "delay_helper_not_standard");
            if (*context_.delay_search_changes)
                return gap("delay_load", "delay_search_state_changes");
        }
        if (auto choice = redirection(request))
            return *choice;
        if (auto choice = api_set(request))
            return *choice;
        if (context_.app_type != "uwp")
            if (auto choice = scan("sxs", request))
                return *choice;
        if (!delayed)
            return search_files(request, false);
        const auto [present, certain] = loaded_at_startup(request);
        if (present && certain &&
            (present->reason.empty() || present->reason == "selected_image_not_supplied"))
            return *present;
        auto choice = search_files(request, true);
        if (present && (present->image.empty() || !present->same(choice)))
            return gap("loaded_modules", "loaded_module_state_uncertain");
        return choice;
    }

    Choice resolve(Phase& phase, const Request& request) {
        const auto [entry, added] = phase.requests.try_emplace(request);
        if (!added)
            return entry->second;
        entry->second = search(request, &phase == &delay_);
        const auto choice = entry->second;
        phase.modules[request.module].push_back({choice, request});
        if (choice.stage == "api_sets" && !choice.image.empty()) {
            // The host joins the loaded modules under its own name.
            const auto& host = inventory_.images.at(choice.image).module;
            if (!host.empty() && host != request.module)
                phase.modules[host].push_back({choice, request});
        }
        return choice;
    }

    // Static imports are bound when the module loads. A delay phase therefore
    // follows them only for a module that startup did not load.
    bool relevant(const Phase& phase, const std::string& image, bool delayed) const {
        if (&phase == &startup_)
            return !delayed;
        return delayed || !startup_.loaded.contains(image);
    }

    void request_libraries(Phase& phase, const std::string& image, Images& found) {
        const auto& facts = inventory_.images.at(image);
        for (const bool delayed : {false, true}) {
            if (!relevant(phase, image, delayed))
                continue;
            for (const auto& library : delayed ? facts.delayed_libraries : facts.libraries) {
                const auto module = module_name(library);
                if (module.reason.empty())
                    found.insert(
                        resolve(phase, {image, module.name, delayed ? Kind::delay : Kind::load})
                            .image);
            }
        }
    }

    // Collect every request that some order of loading can make, including all
    // forwarders with a matching name, before judging any of them.
    void collect(Phase& phase, Images pending) {
        std::set<std::tuple<std::string, std::string, std::string>> seen;
        while (!pending.empty()) {
            const auto image = pending.extract(pending.begin()).value();
            const auto& facts = inventory_.images.at(image);
            if (!facts.pe || facts.machine != application_.machine ||
                !phase.possible.insert(image).second)
                continue;
            Images found;
            request_libraries(phase, image, found);
            std::vector<std::tuple<Request, std::string, std::string>> links;
            const auto link = [&](const std::string& library, Kind kind, const std::string& name,
                                  const std::string& ordinal, const std::string& from) {
                const auto module = module_name(library);
                if (module.reason.empty() && (!name.empty() || !ordinal.empty()))
                    links.emplace_back(Request{from, module.name, kind}, name, ordinal);
            };
            for (const auto index : facts.imports) {
                const auto& row = inventory_.imports[index];
                if (relevant(phase, image, row.delayed))
                    link(row.library, row.delayed ? Kind::delay : Kind::load, row.name, row.ordinal,
                         image);
            }
            while (!links.empty()) {
                const auto [request, name, ordinal] = std::move(links.back());
                links.pop_back();
                const auto provider = resolve(phase, request).image;
                found.insert(provider);
                if (provider.empty() || !seen.emplace(provider, name, ordinal).second)
                    continue;
                for (const auto& row : inventory_.find(provider, name, ordinal))
                    if (row.target.empty())
                        link(row.library, Kind::forward, row.name, row.ordinal, provider);
            }
            found.erase("");
            pending.merge(found);
        }
    }

    Choice settle(Phase& phase, const Request& request) {
        const auto choice = resolve(phase, request);
        const auto reason = phase.conflict(request, choice);
        // A choice that is already open keeps its own, more specific gap.
        return reason.empty() || !choice.definite() ? choice
                                                    : gap("loaded_modules", std::string(reason));
    }

    void explore(Phase& phase, const Images& possible, const Images& certain) {
        collect(phase, possible);
        auto pending = certain;
        while (!pending.empty()) {
            const auto image = pending.extract(pending.begin()).value();
            const auto& facts = inventory_.images.at(image);
            if (!usable(facts).empty() || !phase.loaded.insert(image).second)
                continue;
            const auto add = [&](const Choice& choice) {
                if (!choice.image.empty())
                    pending.insert(choice.image);
            };
            for (const bool delayed : {false, true}) {
                if (!relevant(phase, image, delayed))
                    continue;
                for (const auto& library : delayed ? facts.delayed_libraries : facts.libraries) {
                    const auto module = module_name(library);
                    if (module.reason.empty())
                        add(settle(phase,
                                   {image, module.name, delayed ? Kind::delay : Kind::load}));
                }
            }
            for (const auto index : facts.imports) {
                const auto& row = inventory_.imports[index];
                if (relevant(phase, image, row.delayed))
                    for (const auto& hop : trace(row, phase).hops)
                        add(hop.choice);
            }
        }
    }

    Trace trace(const Import& row, Phase& phase) {
        Trace result;
        Hop hop{{row.image, {}, row.delayed ? Kind::delay : Kind::load},
                row.library,
                row.name,
                row.ordinal,
                {},
                {}};
        std::set<std::string> forwarders;
        while (true) {
            auto module = module_name(hop.library);
            hop.request.module = module.name;
            if (!module.reason.empty())
                hop.choice.reason = module.reason;
            else if (hop.name.empty() && hop.ordinal.empty())
                hop.choice.reason = "import_not_identified";
            else
                hop.choice = settle(phase, hop.request);
            result.reason = hop.choice.reason;
            const Export* found{};
            if (result.reason.empty()) {
                const auto& image = inventory_.images.at(hop.choice.image);
                result.reason = usable(image);
                if (result.reason.empty() && !image.complete.contains("exports"))
                    result.reason = "export_inventory_incomplete";
            }
            if (result.reason.empty()) {
                const auto& exports = inventory_.find(hop.choice.image, hop.name, hop.ordinal);
                if (exports.empty())
                    // Data exports are not recorded, so this is not proof of absence.
                    result.reason = "export_not_recorded";
                else if (!std::ranges::all_of(exports, [&](const Export& other) {
                             const auto& first = exports.front();
                             return std::tie(other.target, other.library, other.name,
                                             other.ordinal) == std::tie(first.target, first.library,
                                                                        first.name, first.ordinal);
                         }))
                    result.reason = "ambiguous_export";
                else
                    found = &exports.front();
            }
            if (found)
                hop.export_id = found->id;
            const auto provider = hop.choice.image;
            result.hops.push_back(hop);
            if (!found)
                return result;
            if (!found->target.empty()) {
                result.image = provider;
                result.export_id = found->id;
                result.target = found->target;
                return result;
            }
            if (!forwarders.insert(found->id).second || forwarders.size() > 32) {
                result.reason = forwarders.size() > 32 ? "forwarder_limit" : "forwarder_cycle";
                return result;
            }
            hop = {
                {provider, {}, Kind::forward}, found->library, found->name, found->ordinal, {}, {}};
        }
    }

    const LoaderContext& context_;
    Inventory& inventory_;
    const ImageFacts& application_;
    Images known_;
    Phase startup_, delay_;
};

std::optional<std::string_view> known(const std::string& value) {
    return value.empty() ? std::nullopt : std::optional<std::string_view>(value);
}

void record_context(Database& db, const LoaderContext& context) {
    db.run("INSERT INTO loader_context VALUES(?,?,?,?,?,?,?,?)", context.id, context.application,
           context.app_type, context.windows_build, context.safe_search,
           known(context.dll_directory), context.delay_helper, context.delay_search_changes);
    for (const auto& [stage, listings] : context.stages) {
        for (std::uint64_t i = 0; i < listings.size(); ++i) {
            const auto& listing = listings[i];
            db.run("INSERT INTO loader_location VALUES(?,?,?,?,?)", context.id, stage, i,
                   known(listing.path), std::uint64_t{listing.complete});
            const auto record = [&](const std::string& requester,
                                    const LoaderListing::Files& files) {
                for (const auto& [name, image] : files)
                    db.run("INSERT INTO loader_file VALUES(?,?,?,?,?,?)", context.id, name, stage,
                           i, requester, known(image));
            };
            record("", listing.files);
            for (const auto& [requester, files] : listing.requesters)
                record(requester, files);
        }
    }
}
} // namespace

std::vector<LoaderContext> read_loader_contexts(const JsonValue::Object& manifest,
                                                const Images& images) {
    const auto* rows = find_field(manifest, "loader_contexts");
    if (!rows)
        return {};
    if (!rows->as_array())
        invalid("loader_contexts must be an array");
    std::vector<LoaderContext> result;
    std::set<std::string> ids;
    for (const auto& row : *rows->as_array()) {
        result.push_back(read_context(row, images));
        if (!ids.insert(result.back().id).second)
            invalid("duplicate id " + result.back().id);
    }
    return result;
}

void predict_providers(Database& db, const std::vector<LoaderContext>& contexts) {
    if (contexts.empty())
        return;
    Inventory inventory(db);
    for (const auto& context : contexts) {
        record_context(db, context);
        Loader loader(context, inventory);
        for (const auto& row : inventory.imports) {
            const auto [trace, phase] = loader.predict(row);
            for (std::uint64_t i = 0; i < trace.hops.size(); ++i) {
                const auto& hop = trace.hops[i];
                const bool last = i + 1 == trace.hops.size();
                db.run("INSERT INTO loader_hop VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", context.id,
                       row.id, i, hop.request.image, known(hop.library), known(hop.request.module),
                       known(hop.name), known(hop.ordinal), known(hop.choice.stage),
                       hop.choice.stage.empty() ? std::nullopt
                                                : std::optional<std::uint64_t>(hop.choice.position),
                       known(hop.choice.path), known(hop.choice.image), known(hop.export_id),
                       last ? known(trace.reason) : std::nullopt);
            }
            db.run("INSERT INTO loader_prediction VALUES(?,?,?,?,?,?,?,?,?)", context.id, row.id,
                   known(phase), trace.reason.empty() ? "predicted" : "open", known(trace.reason),
                   known(trace.hops.front().choice.image), known(trace.image),
                   known(trace.export_id), known(trace.target));
        }
    }
    // A unique file name in the build is not the provider if the declared
    // target selects something else for any module of the chain, also if a later
    // forwarder stays open. A stage that is not declared contradicts nothing.
    db.exec(R"sql(
        UPDATE call_site AS c SET target_reason='loader_context_conflict'
        WHERE target_proof='import_binding' AND target_reason IS NULL AND EXISTS(
          SELECT 1 FROM loader_prediction p WHERE p.import_id=c.import_id AND (
            (p.status='predicted' AND NOT EXISTS(
              SELECT 1 FROM import_binding b WHERE b.image_id=c.image_id AND b.site=c.site
                AND b.export_id=p.export_id))
            OR p.reason IN ('selected_image_not_supplied','selected_image_unverified',
                            'selected_image_incompatible','module_not_found',
                            'export_not_recorded','load_order_dependent')
            OR EXISTS(SELECT 1 FROM loader_hop h
                      WHERE h.context_id=p.context_id AND h.import_id=p.import_id
                        AND h.image_id IS NOT NULL AND NOT EXISTS(
                          SELECT 1 FROM module m WHERE m.name=h.library
                            AND m.image_id=h.image_id))));
    )sql");
}
} // namespace peelf::index
