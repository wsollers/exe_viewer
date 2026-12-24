#include <peelf/analysis/decompile/decompiler.hpp>
#include <peelf/foundation/sha256.hpp>
#include <map>
#include <format>
#include <sstream>

namespace viewer {
std::string encode_decompiler_symbols(const DecompileRequest& request) {
    const auto hex=[](std::string_view text) {
        std::string encoded;
        for (const char ch : text) {
            encoded += std::format("{:02x}", static_cast<unsigned char>(ch));
        }
        return encoded.empty() ? "-" : encoded;
    };
    std::ostringstream out;
    out << "PEELF_SYMBOLS 1\n" << request.address << ' ' << request.function_size << '\n';
    std::map<std::uint64_t,const SymbolRecord*> unique;
    for (const auto& symbol : request.symbols) {
        if (!symbol.virtual_address || symbol.name.empty() || symbol.external) continue;
        auto [it,inserted]=unique.emplace(*symbol.virtual_address,&symbol);
        if (!inserted && (symbol.source == SymbolSource::DebugSymbol || it->second->source == SymbolSource::EntryPoint)) it->second=&symbol;
    }
    out << unique.size() << '\n';
    for (const auto& [address,symbol] : unique)
        out << address << ' ' << symbol->size << ' ' << symbol->function.value_or(false) << ' ' << hex(symbol->name) << '\n';
    out << request.types.size() << '\n';
    for (const auto& type : request.types) {
        out << hex(type.name) << ' ' << type.size << ' ' << type.is_union << ' ' << type.members.size() << '\n';
        for (const auto& member : type.members)
            out << member.offset << ' ' << member.size << ' ' << hex(member.name) << ' ' << hex(member.type) << '\n';
    }
    return out.str();
}

std::string compute_decompiler_symbols_digest(std::span<const SymbolRecord> symbols,
                                              std::span<const DataTypeRecord> types) {
    std::map<std::uint64_t, const SymbolRecord*> unique;
    for (const auto& symbol : symbols) {
        if (!symbol.virtual_address || symbol.name.empty() || symbol.external) continue;
        auto [it, inserted] = unique.emplace(*symbol.virtual_address, &symbol);
        if (!inserted && (symbol.source == SymbolSource::DebugSymbol ||
                          it->second->source == SymbolSource::EntryPoint)) {
            it->second = &symbol;
        }
    }

    peelf::Sha256Hasher hasher;
    const auto feed_str = [&hasher](std::string_view sv) {
        const auto len = static_cast<std::uint64_t>(sv.size());
        hasher.update(std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(&len), sizeof(len)));
        hasher.update(sv);
    };
    const auto feed_u64 = [&hasher](std::uint64_t val) {
        hasher.update(std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(&val), sizeof(val)));
    };

    feed_u64(unique.size());
    for (const auto& [address, symbol] : unique) {
        feed_u64(address);
        feed_u64(symbol->size);
        feed_u64(symbol->function.value_or(false) ? 1u : 0u);
        feed_str(symbol->name);
    }

    feed_u64(types.size());
    for (const auto& type : types) {
        feed_str(type.name);
        feed_u64(type.size);
        feed_u64(type.is_union ? 1u : 0u);
        feed_u64(type.members.size());
        for (const auto& member : type.members) {
            feed_u64(member.offset);
            feed_u64(member.size);
            feed_str(member.name);
            feed_str(member.type);
        }
    }
    return hasher.finalize_hex();
}
}
