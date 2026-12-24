#include <algorithm>
#include <deque>
#include <peelf/foundation/target_view.hpp>
namespace peelf {
std::string_view to_string(CandidateOutcome outcome) noexcept {
    switch (outcome) {
    case CandidateOutcome::Selected:
        return "Selected";
    case CandidateOutcome::Duplicate:
        return "Duplicate";
    case CandidateOutcome::Ambiguous:
        return "Ambiguous";
    case CandidateOutcome::RejectedArchitecture:
        return "RejectedArchitecture";
    case CandidateOutcome::RejectedIdentity:
        return "RejectedIdentity";
    case CandidateOutcome::Unproven:
        return "Unproven";
    case CandidateOutcome::Absent:
        return "Absent";
    case CandidateOutcome::Unmapped:
        return "Unmapped";
    case CandidateOutcome::NeedsBase:
        return "NeedsBase";
    case CandidateOutcome::OutsideRoot:
        return "OutsideRoot";
    case CandidateOutcome::LinkCycle:
        return "LinkCycle";
    case CandidateOutcome::Unreadable:
        return "Unreadable";
    case CandidateOutcome::VirtualContract:
        return "VirtualContract";
    case CandidateOutcome::Directory:
        return "Directory";
    case CandidateOutcome::Link:
        return "Link";
    case CandidateOutcome::Limit:
        return "Limit";
    }
    return "Unknown";
}
std::string target_key(std::string_view s, PathFlavor flavor) {
    std::string result{s};
    if (flavor == PathFlavor::Windows) {
        for (auto& c : result) {
            if (c == '\\')
                c = '/';
            if (c >= 'A' && c <= 'Z')
                c = static_cast<char>(c - 'A' + 'a');
        }
    }
    return result;
}
std::string target_folder(std::string_view path) {
    auto sep = path.rfind('/');
    return sep == path.npos ? std::string{} : std::string(path.substr(0, sep == 0 ? 1 : sep));
}
std::string target_leaf(std::string_view path) {
    return std::string(path.substr(path.rfind('/') + 1));
}
void TargetView::add(std::string_view path, TargetEntry item) {
    auto key = target_key(path, flavor);
    auto [it, ok] = manifest.try_emplace(key, std::move(item));
    if (!ok)
        it->second = {CandidateOutcome::Ambiguous};
    for (auto p = target_folder(key); p.size() > 1; p = target_folder(p))
        manifest.try_emplace(p, TargetEntry{CandidateOutcome::Directory});
}
TargetLookup TargetView::lookup(std::string_view recorded) const {
    using O = CandidateOutcome;
    auto fail = [](O reason) { return TargetLookup{{reason}, {}}; };
    if (recorded.empty() || recorded.contains('\0'))
        return fail(O::Absent);
    if (recorded.size() > 32768)
        return fail(O::Limit);
    const bool win = flavor == PathFlavor::Windows;
    std::deque<std::string> remaining;
    std::string current;
    auto prepend = [&](std::string path, bool link) -> O {
        if (win) {
            if (path.starts_with("//?/unc/"))
                path = "//" + path.substr(8);
            else if (path.starts_with("//?/"))
                path.erase(0, 4);
            if (path.starts_with("/device/") || path.starts_with("//./") ||
                path.starts_with("/?"
                                 "?/"))
                return O::Unmapped;
            if (path.starts_with("//") || (path.size() > 1 && path[1] == ':')) {
                std::size_t end = 2;
                if (path.starts_with("//")) {
                    const auto server = path.find('/', 2);
                    if (server == path.npos)
                        return O::Unmapped;
                    end = path.find('/', server + 1);
                } else if (path.size() < 3 || path[2] != '/')
                    return O::NeedsBase;
                auto root = drives.find(path.substr(0, end));
                if (root == drives.end())
                    return O::Unmapped;
                path = root->second + (end == path.npos ? "" : path.substr(end));
            } else if (path.starts_with('/') && !link)
                return O::NeedsBase;
        }
        if (path.starts_with('/'))
            current.clear();
        else if (!link) {
            if (cwd.empty() || cwd.front() != '/')
                return O::NeedsBase;
            path = cwd + "/" + path;
        }
        if (path.size() > 32768)
            return O::Limit;
        std::vector<std::string> parts;
        for (std::size_t pos = 0; pos < path.size();) {
            auto next = path.find('/', pos);
            auto part = path.substr(pos, next - pos);
            if (win && part != "." && part != "..") {
                while (!part.empty() && (part.back() == '.' || part.back() == ' '))
                    part.pop_back();
                if (part.contains(':'))
                    return O::Unmapped;
            }
            if (!part.empty() && part != ".") {
                if (win && part == ".." && !parts.empty() && parts.back() != "..")
                    parts.pop_back();
                else
                    parts.push_back(std::move(part));
            }
            if (parts.size() + remaining.size() > 512)
                return O::Limit;
            if (next == path.npos)
                break;
            pos = next + 1;
        }
        for (auto it = parts.rbegin(); it != parts.rend(); ++it)
            remaining.push_front(std::move(*it));
        return O::Selected;
    };
    if (auto status = prepend(target_key(recorded, flavor), false); status != O::Selected)
        return fail(status);
    unsigned links = 0;
    while (!remaining.empty()) {
        auto part = std::move(remaining.front());
        remaining.pop_front();
        if (part == "..") {
            if (current.empty())
                return fail(O::OutsideRoot);
            current.resize(current.rfind('/'));
            continue;
        }
        auto key = current + "/" + part;
        if (key.size() > 32768)
            return fail(O::Limit);
        auto it = manifest.find(key);
        auto item = it != manifest.end() ? it->second
                    : directory          ? directory->entry(key)
                                         : TargetEntry{};
        if (item.outcome == O::Link) {
            if (++links > 40)
                return fail(O::LinkCycle);
            if (auto status = prepend(target_key(item.link, flavor), true); status != O::Selected)
                return fail(status);
            continue;
        }
        if (remaining.empty() || item.outcome != O::Directory) {
            if (!remaining.empty() && item.outcome == O::Selected)
                return fail(O::Absent);
            return {std::move(item), std::move(key)};
        }
        current = std::move(key);
    }
    return fail(O::Absent);
}
} // namespace peelf
