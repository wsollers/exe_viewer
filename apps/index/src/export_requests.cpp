// SPDX-License-Identifier: BSD-2-Clause
#include "export.hpp"

#include <peelf/analysis/graphs/export_requests.hpp>
#include <peelf/analysis/graphs/image_facts.hpp>
#include <peelf/images/common/binary_image.hpp>
#include <peelf/images/common/image_identity.hpp>

#include <algorithm>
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

std::string file_key(const Input& in) { return module_key(utf8(in.path.filename())); }

// Only a manifest image is recorded as a module that can provide an export.
bool provides(const Input& in) { return !in.records.empty(); }

ExportKey export_key(std::string_view name, std::optional<std::uint32_t> ordinal) {
    return {ordinal ? std::string{} : std::string(name), ordinal};
}

// Add the links of one image to the supplied modules. Return the module that the
// image provides, if it is a PE that matches its pins.
std::optional<ExportModule> read_links(const Input& in, const std::set<std::string>& supplied,
                                       ExportLinks& links) {
    if (in.digest.empty())
        return std::nullopt;
    const auto data = mapped(in.path, in.digest);
    if (detect_format(data.bytes()) != Format::PE)
        return std::nullopt;
    const auto image = parse_mapping(data);
    if (!image || !in.matches(extract_image_identity(**image).primary_identifier()))
        return std::nullopt; // extraction reports the reason
    const ExportModule self{file_key(in), (*image)->architecture()};
    auto* const forwards = provides(in) ? &links.modules[self] : nullptr;
    auto& imports = links.imports[in.metadata ? 1 : 0];
    const auto on_import = [&](const ImageImport& row) {
        auto module = module_key(row.library);
        if (supplied.contains(module))
            imports[{std::move(module), self.machine}].insert(export_key(row.name, row.ordinal));
    };
    const auto on_forward = [&](const ImageForward& row) {
        const ExportLink target{module_key(row.library),
                                export_key(row.target_name, row.target_ordinal)};
        if (!forwards || !supplied.contains(target.module))
            return;
        (*forwards)[ExportKey{{}, row.ordinal}].insert(target);
        if (!row.name.empty())
            (*forwards)[ExportKey{std::string(row.name), {}}].insert(target);
    };
    // Malformed tables only end early. An error here is an internal failure, and
    // part of the requests would silently select other probes.
    if (const auto read = visit_pe_links(**image, data.bytes(), on_import, on_forward); !read)
        throw std::runtime_error(read.error().message);
    return forwards ? std::optional(self) : std::nullopt;
}
} // namespace

std::vector<std::shared_ptr<const ExportRequests>> export_requests(const Plan& plan) {
    std::vector<std::shared_ptr<const ExportRequests>> result(plan.images.size(),
                                                              std::make_shared<ExportRequests>());
    if (std::ranges::none_of(plan.images, &Input::metadata))
        return result;
    std::set<std::string> supplied;
    for (const auto& in : plan.images)
        if (provides(in))
            supplied.insert(file_key(in));
    ExportLinks links;
    std::vector<std::optional<ExportModule>> modules;
    for (const auto& in : plan.images)
        modules.push_back(read_links(in, supplied, links));
    // Images of one module share its requests.
    const auto requests =
        std::make_shared<std::map<ExportModule, ExportRequests>>(follow_export_requests(links));
    for (std::size_t i = 0; i < modules.size(); ++i)
        if (modules[i] && plan.images[i].metadata)
            result[i] = std::shared_ptr<const ExportRequests>(requests, &requests->at(*modules[i]));
    return result;
}
} // namespace peelf::index
