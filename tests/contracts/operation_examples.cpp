// SPDX-License-Identifier: BSD-2-Clause
// Test adapter for the partial records in docs/architecture/operations/examples.json.
// The fixture uses symbolic snapshot handles and omits payloads such as pseudo-C.
// No operation executes here. Production report formatting belongs to T9.
#include <peelf/analysis/operations/offline.hpp>
#include <peelf/foundation/json.hpp>

#include <cstdint>
#include <filesystem>
#include <format>
#include <iostream>
#include <map>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

namespace {
namespace op = peelf::operations;
using Open = op::ImageOpen;
using Poll = op::JobResult<op::FunctionDecompileBatch>;
using Fields = std::map<std::string, std::string>;

std::string quote(std::string_view text) {
    std::string out;
    peelf::append_json_escaped(out, text);
    return out;
}

op::OutcomeStatus status(std::string_view name) {
    using enum op::OutcomeStatus;
    for (const auto value : {Complete, Partial, Failed, Cancelled, Stale}) {
        if (op::to_string(value) == name) return value;
    }
    throw std::invalid_argument("unknown status");
}

op::FunctionSelector selector(const Fields& in, const std::string& key) {
    const auto& by = in.at(key + "by");
    const auto& value = in.at(key + "value");
    if (by == "name") return op::NameSelector{value};
    if (by != "address" || in.at(key + "space") != "va" || in.at(key + "match") != "entry") {
        throw std::invalid_argument("unrecognized selector projection");
    }
    return op::AddressSelector{op::AddressSpace::VirtualAddress, std::stoull(value, nullptr, 16)};
}

void write_selector(Fields& out, const std::string& key, const op::FunctionSelector& value) {
    if (const auto* name = std::get_if<op::NameSelector>(&value)) {
        out[key + "by"] = quote("name");
        out[key + "value"] = quote(name->name);
    } else {
        const auto& address = std::get<op::AddressSelector>(value);
        out[key + "by"] = quote("address");
        out[key + "space"] = quote(address.space == op::AddressSpace::VirtualAddress ? "va" : "other");
        out[key + "value"] = quote(std::format("0x{:X}", address.value));
        out[key + "match"] = quote(address.match == op::AddressMatch::Entry ? "entry" : "containing");
    }
}

template<class Op>
Fields request(const Fields& in) {
    auto call = [&] {
        using Request = op::OperationRequest<Op, std::string>;
        if constexpr (std::is_same_v<Op, Open>) {
            const auto path = peelf::storage::native_path_from_utf8(in.at("input.path")).value();
            return Request{.input = peelf::storage::NativeSource::local(path).value()};
        } else {
            return Request{};
        }
    }();
    call.request_id = in.at("request_id");
    Fields out{{"request_id", quote(call.request_id)}, {"operation", quote(call.operation)},
               {"version", std::to_string(call.version)}};
    if (in.contains("snapshot")) {
        call.snapshot = in.at("snapshot");
        out["snapshot"] = quote(call.snapshot);
    }
    if constexpr (std::is_same_v<Op, Open>) {
        const auto& file = std::get<peelf::storage::NativeSource>(call.input);
        const auto relative = file.path().lexically_relative(std::filesystem::current_path());
        out["input.path"] = quote(peelf::storage::project_path_text(relative).value());
    } else if constexpr (std::is_same_v<Op, op::SymbolsLoad>) {
        call.input.emplace_back(in.at("input.path"));
        out["input.path"] = quote(call.input.front().generic_string());
    } else if constexpr (std::is_same_v<Op, op::SymbolsDiscover>) {
        if (in.at("options.search") == "none") call.options.search = op::SearchPolicy::Disabled;
        out["options.search"] = quote(call.options.search == op::SearchPolicy::Disabled ? "none" : "beside");
    } else if constexpr (std::is_same_v<Op, op::FunctionDecompileBatch>) {
        for (std::size_t i = 0; ; ++i) {
            const auto key = std::format("input.functions.{}.", i);
            if (!in.contains(key + "by")) break;
            call.input.push_back(selector(in, key));
        }
        for (std::size_t i = 0; i < call.input.size(); ++i) {
            write_selector(out, std::format("input.functions.{}.", i), call.input[i]);
        }
    } else if constexpr (std::is_same_v<Op, op::FunctionDisassemble> ||
                         std::is_same_v<Op, op::FunctionDecompile>) {
        call.input = selector(in, "input.function.");
        write_selector(out, "input.function.", call.input);
    } else if constexpr (std::is_same_v<Op, op::JobCancel> || std::is_same_v<Op, Poll>) {
        call.input.value = in.at("input.job");
        out["input.job"] = quote(call.input.value);
    } else if constexpr (std::is_same_v<Op, op::ResultExport>) {
        call.input = {in.at("input.result"), in.at("input.path"), in.at("input.format")};
        call.options.overwrite = in.at("options.overwrite") == "true";
        out["input.result"] = quote(call.input.result_id);
        out["input.path"] = quote(call.input.path.generic_string());
        out["input.format"] = quote(call.input.format);
        out["options.overwrite"] = std::format("{}", call.options.overwrite);
    }
    if constexpr (std::is_same_v<typename Op::Options, op::DecompileOptions>) {
        call.options.provider = in.at("options.provider");
        out["options.provider"] = quote(call.options.provider);
    }
    return out;
}

void error_projection(const Fields& in, Fields& out, const std::string& key, op::OperationError& error) {
    error.code = op::parse_error_code(in.at(key + "code")).value();
    error.retryable = in.at(key + "retryable") == "true";
    out[key + "code"] = quote(op::to_string(error.code));
    out[key + "retryable"] = std::format("{}", error.retryable);
    if (in.contains(key + "provider")) {
        error.provider = in.at(key + "provider");
        out[key + "provider"] = quote(error.provider);
    }
    if (error.code == op::ErrorCode::SymbolsIdentityMismatch) {
        for (const auto& [name, detail] : in) {
            if (name.starts_with(key + "image.") || name.starts_with(key + "debug_file.") ||
                name.starts_with(key + "mismatches.")) {
                auto& field = error.evidence.emplace_back();
                field.source = name.substr(key.size());
                field.detail = detail;
            }
        }
        for (const auto& field : error.evidence) out[key + field.source] = quote(field.detail);
    }
}

op::FunctionRef read_function(const Fields& in, const std::string& key) {
    op::FunctionRef ref;
    ref.name = in.at(key + "name");
    ref.extent.virtual_address = std::stoull(in.at(key + "entry_va"), nullptr, 16);
    ref.extent.size = std::stoull(in.at(key + "size"));
    if (in.at(key + "decode_mode") == "thumb") ref.decode_mode = op::DecodeMode::Thumb;
    return ref;
}

void write_function(Fields& out, const std::string& key, const op::FunctionRef& ref) {
    out[key + "name"] = quote(ref.name);
    out[key + "entry_va"] = quote(std::format("0x{:X}", ref.entry_va()));
    out[key + "size"] = std::to_string(ref.extent.size);
    out[key + "decode_mode"] = quote(ref.decode_mode == op::DecodeMode::Default ? "default" : "thumb");
}

void batch_projection(const Fields& in, Fields& out, op::DecompileBatch& batch) {
    for (std::uint32_t i = 0; ; ++i) {
        const auto key = std::format("items.{}.", i);
        if (!in.contains(key + "ordinal")) break;
        auto& item = batch.items.emplace_back();
        item.ordinal = i;
        item.status = status(in.at(key + "status"));
        if (in.contains(key + "function.name")) item.function = read_function(in, key + "function.");
        if (in.contains(key + "same_as_ordinal")) {
            item.same_as_ordinal = static_cast<std::uint32_t>(std::stoul(in.at(key + "same_as_ordinal")));
        }
        if (in.contains(key + "error.code")) error_projection(in, out, key + "error.", item.error.emplace());
    }
    std::map<op::OutcomeStatus, std::size_t> counts;
    for (const auto& item : batch.items) {
        const auto key = std::format("items.{}.", item.ordinal);
        ++counts[item.status];
        out[key + "ordinal"] = std::to_string(item.ordinal);
        out[key + "status"] = quote(op::to_string(item.status));
        if (item.function) write_function(out, key + "function.", *item.function);
        if (item.same_as_ordinal) {
            out[key + "same_as_ordinal"] = std::to_string(*item.same_as_ordinal);
        } else if (item.function) {
            ++batch.unique_work_items;
        }
    }
    if (in.contains("unique_work_items")) out["unique_work_items"] = std::to_string(batch.unique_work_items);
    if (in.contains("counts.complete")) {
        for (const auto& [state, count] : counts) {
            out[std::format("counts.{}", op::to_string(state))] = std::to_string(count);
        }
    }
}

template<class Op>
Fields result(const Fields& in) {
    op::OperationResult<Op> reply;
    reply.request_id = in.at("request_id");
    reply.status = status(in.at("status"));
    Fields out{{"request_id", quote(reply.request_id)}, {"status", quote(op::to_string(reply.status))}};
    if (in.contains("error.code")) {
        error_projection(in, out, "error.", reply.error.emplace());
        if (reply.status == op::OutcomeStatus::Stale) {
            // Synthetic image IDs stand in for full hashes in this fixture.
            reply.snapshot.image_sha256 = in.at("error.snapshot");
            reply.error->current_snapshot.emplace().image_sha256 = in.at("error.current");
            out["error.snapshot"] = quote(reply.snapshot.image_sha256);
            out["error.current"] = quote(reply.error->current_snapshot->image_sha256);
        }
    } else {
        [[maybe_unused]] auto& value = reply.value.emplace();
        if constexpr (std::is_same_v<typename Op::Value, op::DecompileBatch>) {
            batch_projection(in, out, value);
        } else if constexpr (std::is_same_v<Op, Poll>) {
            batch_projection(in, out, value.template emplace<op::DecompileBatch>());
        } else if constexpr (std::is_same_v<Op, op::FunctionDecompile> ||
                             std::is_same_v<Op, op::FunctionDisassemble>) {
            value.function = read_function(in, "function.");
            write_function(out, "function.", value.function);
            if constexpr (std::is_same_v<Op, op::FunctionDecompile>) {
                value.provider.id = in.at("provider");
                out["provider"] = quote(value.provider.id);
            }
        } else if constexpr (std::is_same_v<Op, op::SymbolsLoad>) {
            auto& file = value.files.emplace_back();
            if (in.at("identity") == "verified") file.identity = op::SymbolIdentity::Verified;
            file.identity_basis = in.at("identity_basis");
            out["identity"] = quote(file.identity == op::SymbolIdentity::Verified ? "verified" : "unproven");
            out["identity_basis"] = quote(file.identity_basis);
        } else if constexpr (std::is_same_v<Op, op::SymbolsDiscover>) {
            value.symbols_added = std::stoull(in.at("symbols_added"));
            out["symbols_added"] = std::to_string(value.symbols_added);
        } else if constexpr (std::is_same_v<Op, op::DecompilerList>) {
            for (const auto& [name, state] : in) {
                if (!name.starts_with("providers.")) continue;
                auto& provider = value.emplace_back();
                provider.id = name.substr(std::string_view{"providers."}.size());
                if (state == "usable") provider.state = op::ProviderState::Usable;
                if (state == "unsupported") provider.state = op::ProviderState::Unsupported;
                const auto label = provider.state == op::ProviderState::Usable ? "usable" :
                                  provider.state == op::ProviderState::Unsupported ? "unsupported" : "unavailable";
                out["providers." + provider.id] = quote(label);
            }
        }
    }
    if (!reply.valid_outcome()) throw std::invalid_argument("invalid outcome");
    return out;
}

template<class... Ops>
Fields project(std::string_view kind, std::string_view id, const Fields& in) {
    Fields out;
    const auto try_one = [&]<class Op>() {
        if (id != Op::id) return false;
        out = kind == "request" ? request<Op>(in) : result<Op>(in);
        return true;
    };
    if (!(try_one.template operator()<Ops>() || ...)) throw std::invalid_argument("unknown example operation");
    return out;
}
} // namespace

int main(int argc, char** argv) try {
    if (argc < 3 || argc % 2 != 1) return 2;
    Fields in;
    for (int i = 3; i < argc; i += 2) in.emplace(argv[i], argv[i + 1]);
    const auto out = project<Open, op::SymbolsLoad, op::SymbolsDiscover, op::FunctionDisassemble,
                             op::FunctionDecompile, op::FunctionDecompileBatch, op::DecompilerList,
                             op::JobCancel, Poll, op::ResultExport>(argv[1], argv[2], in);
    std::cout << '{';
    std::string_view separator;
    for (const auto& [key, value] : out) {
        std::cout << separator << quote(key) << ':' << value;
        separator = ",";
    }
    std::cout << "}\n";
    return 0;
} catch (const std::exception& failure) {
    std::cerr << failure.what() << '\n';
    return 1;
}
