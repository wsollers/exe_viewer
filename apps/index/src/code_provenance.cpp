// SPDX-License-Identifier: BSD-2-Clause
#include "code_provenance.hpp"

#include <peelf/foundation/text.hpp>
#include <peelf/images/dependencies/dependency_tree.hpp>

#include <algorithm>
#include <format>

namespace peelf::index {
namespace {
void owners(const JsonValue::Object& image, auto emit) {
    const auto add = [&](std::string_view selector, std::string_view pattern, std::string owner) {
        if (owner != "application" && owner != "windows_os" && owner != "microsoft_runtime" &&
            owner != "third_party" && owner != "unknown")
            throw std::invalid_argument("Invalid code owner: " + owner);
        emit(selector, pattern, owner);
    };
    if (find_field(image, "code_owner"))
        add("image", "", field(image, "code_owner", true));
    if (const auto* rules = find_field(image, "code_owners")) {
        if (!rules->as_array())
            throw std::invalid_argument("code_owners must be an array");
        for (const auto& value : *rules->as_array()) {
            const auto& rule = object(value);
            const auto selector = field(rule, "selector", true);
            if (rule.size() != 3 || (selector != "unit" && selector != "source_prefix" &&
                                     selector != "object" && selector != "library"))
                throw std::invalid_argument("Expected a code owner selector, pattern and owner");
            add(selector, field(rule, "pattern", true), field(rule, "owner", true));
        }
    }
}

std::string normalized(std::string_view value, bool pe) {
    if (!pe)
        return std::string(value);
    auto path = lower_ascii(value);
    std::ranges::replace(path, '\\', '/');
    return path;
}

std::string_view leaf(std::string_view path) { return path.substr(path.find_last_of("\\/") + 1); }

bool matches(std::string_view path, std::string_view pattern) {
    return path == pattern || leaf(path) == pattern;
}

bool runtime_library(std::string_view name) {
    constexpr std::string_view libraries[]{
        "libcmt.lib",    "libcmtd.lib",    "libcpmt.lib",      "libcpmtd.lib",
        "libucrt.lib",   "libucrtd.lib",   "libvcruntime.lib", "libvcruntimed.lib",
        "msvcrt.lib",    "msvcrtd.lib",    "msvcprt.lib",      "msvcprtd.lib",
        "vcruntime.lib", "vcruntimed.lib", "ucrt.lib",         "ucrtd.lib"};
    return std::ranges::find(libraries, name) != std::end(libraries);
}
} // namespace

void validate_owners(const JsonValue::Object& row) {
    owners(row, [](auto, auto, auto) {});
}

void record_owners(Database& db, std::string_view image, const JsonValue::Object& row) {
    owners(row, [&](auto selector, auto pattern, const auto& owner) {
        db.run("INSERT INTO code_owner VALUES(?,?,?,?) ON CONFLICT DO NOTHING", image, selector,
               pattern, owner);
    });
}

std::string Ownership::json() const {
    return std::format(R"({{"category":{},"certainty":{},"basis":{},"witness":{}}})",
                       quote(category), quote(certainty), quote(basis),
                       witness.empty() ? "null" : quote(witness));
}

void Ownership::combine(const Ownership& other) {
    if (category != other.category || certainty == "conflicting" ||
        other.certainty == "conflicting")
        *this = {"unknown", "conflicting", "competing_owners", {}};
    else if (basis == "runtime_source" && other.basis == "pdb_runtime_library")
        *this = {category, "inferred", "runtime_source_and_library", other.witness};
    else if (basis != other.basis || witness != other.witness || certainty != other.certainty)
        *this = {category, category == "unknown" ? "unknown" : "inferred", "consistent_owners", {}};
}

Ownership import_hint(std::string_view library) {
    const auto name = lower_ascii(library);
    if (is_windows_api_set_dll(name))
        return {name.starts_with("api-ms-win-crt-") ? "microsoft_runtime" : "windows_os", "hint",
                "api_set_contract", name};
    constexpr std::string_view os[]{"kernel32.dll", "kernelbase.dll", "ntdll.dll",  "user32.dll",
                                    "gdi32.dll",    "advapi32.dll",   "ole32.dll",  "combase.dll",
                                    "shell32.dll",  "ws2_32.dll",     "bcrypt.dll", "win32u.dll"};
    constexpr std::string_view crt[]{
        "msvcrt.dll",         "ucrtbase.dll",      "ucrtbased.dll",
        "msvcp140.dll",       "msvcp140d.dll",     "vcruntime140.dll",
        "vcruntime140_1.dll", "vcruntime140d.dll", "vcruntime140_1d.dll"};
    if (std::ranges::find(os, name) != std::end(os))
        return {"windows_os", "hint", "import_name", name};
    if (std::ranges::find(crt, name) != std::end(crt))
        return {"microsoft_runtime", "hint", "import_name", name};
    return {};
}

CodeProvenance::CodeProvenance(sqlite3* db)
    : definitions(db, R"sql(
        SELECT d.unit_id,s.path,(SELECT kind FROM instance i WHERE i.definition_id=d.id
                                 AND i.kind IN ('inline','public') LIMIT 1)
        FROM definition d LEFT JOIN source s ON s.id=d.source_id WHERE d.id=?1)sql"),
      instances(db, Statement(db, "SELECT 1 FROM sqlite_schema WHERE name='inline_copy'").next()
                        ? "SELECT definition_id FROM instance WHERE id=?1 OR inline_copy_id=?1"
                        : "SELECT definition_id FROM instance WHERE id=?1"),
      bodies(db, "SELECT b.image_id,i.definition_id FROM body b LEFT JOIN instance i "
                 "ON i.body_id=b.id AND i.kind NOT IN ('inline','public') WHERE b.id=?1"),
      units(db,
            Statement(db, "SELECT 1 FROM sqlite_schema WHERE name='code_compiland'").next()
                ? R"sql(SELECT u.image_id,u.context,m.format,c.object,c.library,u.object,u.library
                          FROM unit u JOIN image m ON m.id=u.image_id
                          LEFT JOIN code_compiland c ON c.unit_id=u.id WHERE u.id=?1)sql"
                : "SELECT u.image_id,u.context,m.format,NULL,NULL,u.object,u.library "
                  "FROM unit u JOIN image m ON m.id=u.image_id WHERE u.id=?1") {
    if (Statement(db, "SELECT 1 FROM sqlite_schema WHERE name='entry_alias'").next())
        aliases_.emplace(db, "SELECT DISTINCT body_id FROM entry_alias WHERE definition_id=?1");
    if (Statement(db, "SELECT 1 FROM sqlite_schema WHERE name='call_context'").next())
        contexts_.emplace(db, "SELECT body_id,definition_id FROM call_context "
                              "WHERE image_id=?1 AND site=?2");
    else if (Statement(db, "SELECT 1 FROM sqlite_schema WHERE name='transfer_body'").next())
        contexts_.emplace(db, "SELECT body_id,NULL FROM transfer_body "
                              "WHERE image_id=?1 AND site=?2 AND role='caller'");
    if (Statement(db, "SELECT 1 FROM sqlite_schema WHERE name='code_owner'").next()) {
        Statement rules(db, "SELECT image_id,selector,pattern,owner FROM code_owner "
                            "ORDER BY image_id,selector,pattern,owner");
        while (rules.next())
            rules_[std::string(rules.text(0))].push_back({std::string(rules.text(1)),
                                                          std::string(rules.text(2)),
                                                          std::string(rules.text(3))});
    }
}

Ownership CodeProvenance::image(std::string_view id) {
    if (auto it = rules_.find(id); it != rules_.end())
        for (const auto& rule : it->second)
            if (rule.selector == "image")
                return {rule.owner, "declared", "manifest_image", std::string(id)};
    return {};
}

Ownership CodeProvenance::contribution(std::string_view id, std::string_view source, bool inlined) {
    units.restart(id);
    if (!units.next())
        return {};
    const auto module = units.text(0);
    const bool pe = units.text(2) == "PE";
    const auto path = normalized(source, pe);
    const auto obj = normalized(units.text(3), pe), lib = normalized(units.text(4), pe);
    const auto inventory_obj = normalized(units.text(5), pe);
    const auto inventory_lib = normalized(units.text(6), pe);
    std::optional<Ownership> found;
    const auto add = [&](Ownership candidate) {
        if (found)
            found->combine(candidate);
        else
            found = std::move(candidate);
    };
    // An inlinee's DBI module belongs to its containing procedure. Only its
    // own declaration path can identify a contribution within that module.
    if (pe && !path.contains("/../") &&
        ((path.contains("/vc/tools/msvc/") &&
          (path.contains("/include/") || path.contains("/crt/src/"))) ||
         path.contains("/src/vctools/crt/") || path.contains("/src/vctools/vcruntime/") ||
         path.contains("/src/vctools/stl/") || path.contains("/minkernel/crts/ucrt/")))
        add({"microsoft_runtime", "inferred", "runtime_source", std::string(source)});
    if (!inlined && pe && !obj.empty() && runtime_library(leaf(lib)))
        add({"microsoft_runtime", "inferred", "pdb_runtime_library", lib});
    if (!inlined && !obj.empty() &&
        ((!inventory_obj.empty() && !matches(obj, inventory_obj)) ||
         (!inventory_lib.empty() && !matches(lib, inventory_lib))))
        return {"unknown", "conflicting", "compiland_inventory_mismatch", std::string(id)};
    if (auto it = rules_.find(module); it != rules_.end()) {
        for (const auto& rule : it->second) {
            const auto pattern = normalized(rule.pattern, pe);
            const bool prefix = rule.selector == "source_prefix" && path.starts_with(pattern) &&
                                (pattern.ends_with('/') || path.size() == pattern.size() ||
                                 path[pattern.size()] == '/') &&
                                !path.contains("/../");
            if (prefix ||
                (!inlined && ((rule.selector == "unit" && units.text(1) == rule.pattern) ||
                              (rule.selector == "object" &&
                               matches(obj.empty() ? inventory_obj : obj, pattern)) ||
                              (rule.selector == "library" &&
                               matches(lib.empty() ? inventory_lib : lib, pattern)))))
                add({rule.owner, "declared", "manifest_" + rule.selector, rule.pattern});
        }
    }
    if (found)
        return *found;
    if (inlined && path.empty())
        return {"unknown", "unknown", "inline_source_missing", {}};
    return image(module);
}

Ownership CodeProvenance::unit(std::string_view id) { return contribution(id, {}, false); }

Ownership CodeProvenance::definition(std::string_view id) {
    if (id.empty())
        return {};
    std::string key(id);
    if (auto it = definitions_.find(key); it != definitions_.end())
        return it->second;
    definitions.restart(id);
    if (!definitions.next())
        return {};
    auto result =
        contribution(definitions.text(0), definitions.text(1), definitions.text(2) == "inline");
    if (definitions.text(2) == "public" && aliases_) {
        aliases_->restart(id);
        if (aliases_->next()) {
            result = body(aliases_->text(0));
            while (aliases_->next())
                result.combine(body(aliases_->text(0)));
        }
    }
    if (definitions_.size() >= 4096)
        definitions_.clear();
    definitions_.emplace(std::move(key), result);
    return result;
}

Ownership CodeProvenance::scope(std::string_view instance) {
    if (instance.empty())
        return {};
    instances.restart(instance);
    if (!instances.next())
        return {};
    auto result = definition(instances.text(0));
    while (instances.next())
        result.combine(definition(instances.text(0)));
    return result;
}

Ownership CodeProvenance::caller(std::string_view module, std::string_view site,
                                 std::string_view caller_body) {
    std::optional<Ownership> source;
    if (contexts_) {
        contexts_->restart(module);
        contexts_->bind(2, site);
        while (contexts_->next()) {
            const auto id = contexts_->text(0);
            if (!caller_body.empty() && caller_body != id)
                continue;
            const auto decl = contexts_->text(1);
            const auto owner = decl.empty() ? body(id) : definition(decl);
            if (source)
                source->combine(owner);
            else
                source = owner;
        }
    }
    if (source)
        return *source;
    return caller_body.empty() ? image(module) : body(caller_body);
}

Ownership CodeProvenance::body(std::string_view id) {
    if (id.empty())
        return {};
    if (auto it = bodies_.find(id); it != bodies_.end())
        return it->second;
    bodies.restart(id);
    if (!bodies.next())
        return {};
    if (bodies.text(1).empty())
        return image(bodies.text(0));
    auto result = definition(bodies.text(1));
    while (bodies.next())
        result.combine(definition(bodies.text(1)));
    if (bodies_.size() >= 4096)
        bodies_.clear();
    bodies_.emplace(id, result);
    return result;
}
} // namespace peelf::index
