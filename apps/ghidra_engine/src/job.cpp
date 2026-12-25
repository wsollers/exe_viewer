#include "job.hpp"

#include <algorithm>
#include <charconv>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <utility>

namespace ghidra_engine {
namespace {

constexpr std::uint64_t maximum_regions = 65536;
constexpr std::uint64_t maximum_symbols = 4'000'000;
constexpr std::uint64_t maximum_type_names = 4'000'000;
constexpr std::uint64_t maximum_prototypes = 4'000'000;
constexpr std::uint64_t maximum_parameters = 1024;
constexpr std::uint64_t maximum_types = 200'000;
constexpr std::uint64_t maximum_members = 65536;

[[nodiscard]] std::string read_file(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file)
        throw std::runtime_error("Cannot open an input file");
    std::string text{std::istreambuf_iterator<char>(file), {}};
    if (file.bad())
        throw std::runtime_error("Cannot read an input file");
    return text;
}

class Reader {
  public:
    explicit Reader(std::string_view text) : text_(text) {}

    std::string_view word() {
        const auto begin = text_.find_first_not_of(" \r\n");
        if (begin == std::string_view::npos)
            throw std::runtime_error("Truncated decompiler job");
        text_.remove_prefix(begin);
        const auto end = std::min(text_.find_first_of(" \r\n"), text_.size());
        const auto result = text_.substr(0, end);
        text_.remove_prefix(end);
        return result;
    }

    std::uint64_t number() {
        const auto token = word();
        std::uint64_t value{};
        const auto [end, error] = std::from_chars(token.data(), token.data() + token.size(), value);
        if (error != std::errc{} || end != token.data() + token.size())
            throw std::runtime_error("Invalid number in decompiler job");
        return value;
    }

    std::uint64_t count(std::string_view keyword, std::uint64_t maximum) {
        if (word() != keyword)
            throw std::runtime_error("Unexpected section in decompiler job");
        const auto value = number();
        if (value > maximum)
            throw std::runtime_error("Too many entries in decompiler job");
        return value;
    }

    // Text travels as hexadecimal, so names need no quoting. "-" is the empty string.
    std::string text() {
        const auto token = word();
        if (token == "-")
            return {};
        if (token.size() % 2 != 0)
            throw std::runtime_error("Invalid text in decompiler job");
        std::string result;
        result.reserve(token.size() / 2);
        for (std::size_t i = 0; i < token.size(); i += 2) {
            unsigned value{};
            const auto [end, error] =
                std::from_chars(token.data() + i, token.data() + i + 2, value, 16);
            if (error != std::errc{} || end != token.data() + i + 2)
                throw std::runtime_error("Invalid text in decompiler job");
            result.push_back(static_cast<char>(value));
        }
        return result;
    }

  private:
    std::string_view text_;
};

} // namespace

Job read_job(const std::string& job_path, const std::string& image_path) {
    const auto text = read_file(job_path);
    Reader in(text);
    if (in.count("PEELF_ENGINE", 1) != 1)
        throw std::runtime_error("Unsupported decompiler job version");

    Job job;
    job.language = in.text();
    job.address = in.number();
    job.size = in.number();
    job.thumb = in.number() != 0;
    job.return_type = in.text();
    job.parameters = in.text();

    job.image = read_file(image_path);
    const auto image_size = static_cast<std::uint64_t>(job.image.size());
    for (auto left = in.count("regions", maximum_regions); left != 0; --left) {
        Region region;
        region.address = in.number();
        region.memory_size = in.number();
        region.file_offset = in.number();
        region.file_size = in.number();
        region.writable = in.number() != 0;
        region.executable = in.number() != 0;
        if (region.memory_size == 0)
            continue;
        region.memory_size = std::min(region.memory_size, UINT64_MAX - region.address);
        region.file_offset = std::min(region.file_offset, image_size);
        region.file_size =
            std::min({region.file_size, region.memory_size, image_size - region.file_offset});
        job.regions.push_back(region);
    }
    std::ranges::stable_sort(job.regions, {}, &Region::address);

    const auto symbols = in.count("symbols", maximum_symbols);
    job.symbols.reserve(static_cast<std::size_t>(symbols));
    for (auto left = symbols; left != 0; --left) {
        Symbol symbol;
        symbol.address = in.number();
        symbol.size = in.number();
        const auto kind = in.number();
        if (kind > static_cast<std::uint64_t>(SymbolKind::ImportedDataSlot))
            throw std::runtime_error("Invalid symbol kind in decompiler job");
        symbol.kind = static_cast<SymbolKind>(kind);
        symbol.thumb = in.number() != 0;
        symbol.name = in.text();
        job.symbols.push_back(std::move(symbol));
    }

    for (auto left = in.count("type_names", maximum_type_names); left != 0; --left)
        job.type_names.push_back(in.text());
    const auto declaration = [&](std::string name) {
        const auto type = in.number();
        const auto storage_type = in.number();
        if (type >= job.type_names.size() || storage_type >= job.type_names.size())
            throw std::runtime_error("Invalid type number in decompiler job");
        return Declaration{.name = std::move(name),
                           .type = job.type_names[static_cast<std::size_t>(type)],
                           .storage_type = job.type_names[static_cast<std::size_t>(storage_type)]};
    };
    for (auto left = in.count("prototypes", maximum_prototypes); left != 0; --left) {
        Prototype prototype;
        prototype.address = in.number();
        prototype.variadic = in.number() != 0;
        prototype.calling_convention = in.text();
        prototype.result = declaration({});
        for (auto count = in.count("parameters", maximum_parameters); count != 0; --count)
            prototype.parameters.push_back(declaration(in.text()));
        job.prototypes.push_back(std::move(prototype));
    }

    for (auto left = in.count("types", maximum_types); left != 0; --left) {
        Type type;
        type.name = in.text();
        type.size = in.number();
        type.is_union = in.number() != 0;
        for (auto members = in.count("members", maximum_members); members != 0; --members) {
            Member member;
            member.offset = in.number();
            member.size = in.number();
            member.name = in.text();
            member.type = in.text();
            type.members.push_back(std::move(member));
        }
        job.types.push_back(std::move(type));
    }
    return job;
}

} // namespace ghidra_engine
