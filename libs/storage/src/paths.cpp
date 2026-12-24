#include "internal.hpp"
#include <format>
#include <peelf/storage/source.hpp>
#include <random>

namespace peelf::storage {
namespace fs = std::filesystem;
namespace {
// Decode exactly one scalar. WTF-8 also preserves isolated UTF-16 surrogates.
std::optional<unsigned> decode(std::string_view& bytes, bool wtf = false) {
    const auto first = static_cast<unsigned char>(bytes.front());
    const unsigned n = first < 128   ? 1
                       : first < 194 ? 0
                       : first < 224 ? 2
                       : first < 240 ? 3
                       : first < 245 ? 4
                                     : 0;
    if (!n || n > bytes.size())
        return {};
    unsigned cp = first & (0x7fu >> (n == 1 ? 0 : n));
    for (unsigned i = 1; i < n; ++i) {
        const auto next = static_cast<unsigned char>(bytes[i]);
        if ((next & 192u) != 128u)
            return {};
        cp = (cp << 6) | (next & 63u);
    }
    if ((n == 3 && cp < 2048) || (n == 4 && cp < 65536) || cp > 0x10ffff ||
        (!wtf && cp >= 0xd800 && cp <= 0xdfff))
        return {};
    bytes.remove_prefix(n);
    return cp;
}
bool valid(std::string_view bytes) {
    while (!bytes.empty())
        if (!decode(bytes))
            return false;
    return true;
}
#ifdef _WIN32
constexpr auto flavor = PathFlavor::Windows;
void encode(std::string& out, unsigned cp) {
    if (cp < 128) {
        out += static_cast<char>(cp);
        return;
    }
    const unsigned shift = cp < 2048 ? 6 : cp < 65536 ? 12 : 18;
    out += static_cast<char>((shift == 6 ? 192u : shift == 12 ? 224u : 240u) | (cp >> shift));
    for (auto bits = shift; bits; bits -= 6)
        out += static_cast<char>(128u | ((cp >> (bits - 6)) & 63u));
}
#else
constexpr auto flavor = PathFlavor::Posix;
#endif
StorageResult<void> check(const fs::path& p) {
    if (p.empty())
        return fail(StorageErrc::empty_path);
    if (p.native().find(fs::path::value_type{}) != fs::path::string_type::npos)
        return fail(StorageErrc::embedded_nul);
    return {};
}
} // namespace

RecordedPath record_path(const fs::path& p) {
#ifdef _WIN32
    std::string bytes;
    std::wstring_view units{p.native()};
    while (!units.empty()) {
        unsigned cp = units.front();
        units.remove_prefix(1);
        if (cp >= 0xd800 && cp <= 0xdbff && !units.empty() && units.front() >= 0xdc00 &&
            units.front() <= 0xdfff) {
            cp = 65536u + ((cp - 0xd800u) << 10) + (units.front() - 0xdc00u);
            units.remove_prefix(1);
        }
        encode(bytes, cp);
    }
    return {flavor, std::move(bytes)};
#else
    return {flavor, p.native()};
#endif
}
StorageResult<fs::path> restore_path(const RecordedPath& r) {
    if (r.flavor != flavor)
        return fail(StorageErrc::foreign_path);
    if (r.bytes.empty())
        return fail(StorageErrc::empty_path);
    if (r.bytes.contains('\0'))
        return fail(StorageErrc::embedded_nul);
#ifdef _WIN32
    std::wstring units;
    std::string_view bytes = r.bytes;
    while (!bytes.empty()) {
        auto cp = decode(bytes, true);
        if (!cp)
            return fail(StorageErrc::invalid_utf8);
        if (*cp >= 65536) {
            *cp -= 65536;
            units += static_cast<wchar_t>(0xd800u + (*cp >> 10));
            *cp = 0xdc00u + (*cp & 1023u);
        }
        units += static_cast<wchar_t>(*cp);
    }
    fs::path path{std::move(units)};
    if (record_path(path) != r)
        return fail(StorageErrc::not_representable);
    return path;
#else
    return fs::path{r.bytes};
#endif
}
StorageResult<fs::path> native_path_from_utf8(std::string_view text) {
    if (!valid(text))
        return fail(StorageErrc::invalid_utf8);
    return restore_path({flavor, std::string(text)});
}
StorageResult<std::string> native_path_to_utf8(const fs::path& path) {
    if (auto ok = check(path); !ok)
        return std::unexpected(ok.error());
    auto record = record_path(path);
    if (!valid(record.bytes))
        return fail(StorageErrc::not_representable);
    return std::move(record.bytes);
}
StorageResult<std::string> project_path_text(const fs::path& path) {
    auto text = native_path_to_utf8(path);
#ifdef _WIN32
    if (text)
        for (auto& c : *text)
            if (c == '\\')
                c = '/';
#endif
    return text;
}
PathLabel path_label(const fs::path& p) {
    auto record = record_path(p);
    std::string_view bytes = record.bytes;
    std::string escaped;
    bool exact = true;
    while (!bytes.empty()) {
        const auto before = bytes;
        const auto cp = decode(bytes, flavor == PathFlavor::Windows);
        if (!cp)
            bytes.remove_prefix(1);
        if (!cp || *cp < 32 || (*cp >= 127 && *cp <= 159)) {
            exact = false;
            escaped +=
                std::format("\\x{:02X}", cp.value_or(static_cast<unsigned char>(before.front())));
        } else if (*cp >= 0xd800 && *cp <= 0xdfff) {
            exact = false;
            escaped += std::format("\\u{:04X}", *cp);
        } else if (*cp == '\\')
            escaped += "\\\\";
        else
            escaped += before.substr(0, before.size() - bytes.size());
    }
    return {exact ? std::move(record.bytes) : std::move(escaped), exact};
}

StorageResult<ApprovedRoot> ApprovedRoot::approve(const fs::path& folder) {
    if (auto ok = check(folder); !ok)
        return std::unexpected(ok.error());
    if (!folder.is_absolute())
        return fail(StorageErrc::relative_without_base, folder);
    std::error_code ec;
    auto root = fs::canonical(folder, ec);
    if (ec || !fs::is_directory(root, ec))
        return fail(StorageErrc::outside_authority, folder, ec);
    return ApprovedRoot{std::move(root)};
}
StorageResult<NativeSource> NativeSource::explicit_file(const fs::path& path,
                                                        const fs::path& base) {
    if (auto ok = check(path); !ok)
        return std::unexpected(ok.error());
    if (path.is_absolute())
        return NativeSource{path, {}};
    if (!base.is_absolute() || path.has_root_path())
        return fail(StorageErrc::relative_without_base, path);
    if (auto ok = check(base); !ok)
        return std::unexpected(ok.error());
    return NativeSource{base / path, {}};
}
StorageResult<NativeSource> NativeSource::local(const fs::path& path) {
    std::error_code ec;
    auto base = path.is_absolute() ? fs::path{} : fs::current_path(ec);
    if (ec)
        return fail(StorageErrc::relative_without_base, path, ec);
    return explicit_file(path, base);
}
StorageResult<NativeSource> NativeSource::within(ApprovedRoot root, const fs::path& relative) {
    if (auto ok = check(relative); !ok)
        return std::unexpected(ok.error());
    const auto normalized = relative.lexically_normal();
    if (relative.has_root_path() || normalized.empty() || *normalized.begin() == "..")
        return fail(StorageErrc::outside_authority, relative);
    auto path = root.folder() / relative;
    return NativeSource{std::move(path), std::move(root)};
}

std::string unique_name() {
    std::random_device random;
    return std::format("peelf-{:08x}{:08x}{:08x}{:08x}", random(), random(), random(), random());
}

Error to_error(const StorageError& e, const std::source_location& where) {
    static constexpr std::string_view messages[]{"empty path",
                                                 "embedded NUL",
                                                 "invalid UTF-8",
                                                 "path not representable",
                                                 "foreign path",
                                                 "relative path without base",
                                                 "outside approved folder",
                                                 "link loop",
                                                 "invalid leaf",
                                                 "file not found",
                                                 "access denied",
                                                 "not a regular file",
                                                 "unknown artifact",
                                                 "unsupported source",
                                                 "file too large",
                                                 "out of range",
                                                 "incomplete data",
                                                 "source changed",
                                                 "read failed",
                                                 "file already exists",
                                                 "write failed",
                                                 "flush failed",
                                                 "replace failed",
                                                 "stage closed",
                                                 "cancelled"};
    std::string msg{messages[std::to_underlying(e.code)]};
    if (!e.subject.empty())
        msg += ": " + e.subject;
    if (e.os)
        msg += " (" + e.os.message() + ")";
    for (const auto& item : e.residue)
        msg += "; cleanup failed: " + item;
    return {std::move(msg), where};
}
} // namespace peelf::storage
