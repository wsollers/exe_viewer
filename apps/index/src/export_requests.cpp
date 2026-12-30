// SPDX-License-Identifier: BSD-2-Clause
#include "export_requests.hpp"

#include "export.hpp"

#include <peelf/analysis/graphs/image_facts.hpp>
#include <peelf/images/common/image_identity.hpp>

#include <algorithm>
#include <map>
#include <stdexcept>
#include <utility>

namespace peelf::index {
namespace {
// Match module.name, which SQLite compares without case in ASCII only.
std::string module_key(std::string_view name) {
    std::string key(name);
    for (auto& c : key)
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c + ('a' - 'A'));
    return key;
}

using Module = std::pair<std::string, Architecture>;
using Requests = std::map<Module, std::set<ExportKey>>;

struct Link {
    std::string module;
    ExportKey key;
};

struct LinkedImage {
    std::optional<Architecture> machine; // set only for a PE that matches its pins
    std::map<ExportKey, std::vector<Link>> forwards;
};

ExportKey export_key(std::string_view name, std::optional<std::uint32_t> ordinal) {
    return {ordinal ? std::string{} : std::string(name), ordinal};
}

// Keep only links to supplied modules, and each imported export once for all
// images.
LinkedImage read_links(const Input& in, const std::set<std::string>& supplied, Requests& imports) {
    LinkedImage result;
    if (in.digest.empty())
        return result;
    const auto data = mapped(in.path, in.digest);
    if (detect_format(data.bytes()) != Format::PE)
        return result;
    const auto image = parse_mapping(data);
    if (!image || !in.matches(extract_image_identity(**image).primary_identifier()))
        return result; // extraction reports the reason
    const auto machine = (*image)->architecture();
    result.machine = machine;
    const auto on_import = [&](const ImageImport& row) {
        auto module = module_key(row.library);
        if (supplied.contains(module))
            imports[{std::move(module), machine}].insert(export_key(row.name, row.ordinal));
    };
    const auto on_forward = [&](const ImageForward& row) {
        const Link target{module_key(row.library), export_key(row.target_name, row.target_ordinal)};
        if (!supplied.contains(target.module))
            return;
        result.forwards[ExportKey{{}, row.ordinal}].push_back(target);
        if (!row.name.empty())
            result.forwards[ExportKey{std::string(row.name), {}}].push_back(target);
    };
    // Malformed tables only end early. An error here is an internal failure, and
    // part of the requests would silently select other probes.
    if (const auto read = visit_pe_links(**image, data.bytes(), on_import, on_forward); !read)
        throw std::runtime_error(read.error().message);
    return result;
}
} // namespace

std::optional<std::size_t> ExportRequests::rank(std::string_view name,
                                                std::optional<std::uint32_t> ordinal) const {
    const ExportKey by_name{std::string(name), {}}, by_ordinal{{}, ordinal};
    for (std::size_t i = 0; i < ranks.size(); ++i)
        if ((!name.empty() && ranks[i].contains(by_name)) ||
            (ordinal && ranks[i].contains(by_ordinal)))
            return i;
    return std::nullopt;
}

std::vector<ExportRequests> export_requests(const Plan& plan) {
    std::vector<ExportRequests> result(plan.images.size());
    if (std::ranges::none_of(plan.images, &Input::metadata))
        return result;
    // Only a manifest image is recorded as a module that can provide an export.
    const auto file_name = [](const Input& in) { return module_key(utf8(in.path.filename())); };
    std::set<std::string> supplied;
    for (const auto& in : plan.images)
        if (!in.records.empty())
            supplied.insert(file_name(in));
    std::array<Requests, 2> imports;
    std::vector<LinkedImage> images;
    std::map<Module, std::vector<std::size_t>> modules;
    for (const auto& in : plan.images) {
        images.push_back(read_links(in, supplied, imports[in.metadata ? 1 : 0]));
        if (const auto machine = images.back().machine; machine && !in.records.empty())
            modules[{file_name(in), *machine}].push_back(images.size() - 1);
    }
    // Follow requests as bind_exports does: by file name and machine, through at
    // most 32 forwarders. Each rank visits an export once, at its lowest depth,
    // which also ends a cycle.
    constexpr unsigned max_forwarders = 32;
    for (std::size_t rank = 0; rank < imports.size(); ++rank) {
        std::vector<std::set<ExportKey>> seen(images.size());
        std::vector<std::pair<std::size_t, ExportKey>> found;
        const auto request = [&](const Module& module, const ExportKey& key) {
            const auto providers = modules.find(module);
            if (providers == modules.end())
                return;
            for (const auto provider : providers->second)
                if (seen[provider].insert(key).second)
                    found.emplace_back(provider, key);
        };
        for (const auto& [module, keys] : imports[rank])
            for (const auto& key : keys)
                request(module, key);
        for (unsigned hop = 0; hop < max_forwarders && !found.empty(); ++hop)
            for (const auto& [provider, key] : std::exchange(found, {})) {
                const auto& from = images[provider];
                if (const auto links = from.forwards.find(key); links != from.forwards.end())
                    for (const auto& link : links->second)
                        request({link.module, *from.machine}, link.key);
            }
        for (std::size_t i = 0; i < images.size(); ++i)
            if (plan.images[i].metadata)
                result[i].ranks[rank] = std::move(seen[i]);
    }
    return result;
}
} // namespace peelf::index
