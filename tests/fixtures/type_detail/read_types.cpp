// SPDX-License-Identifier: BSD-2-Clause
// Standalone host tool; no executable image is opened or mapped.
#include <windows.h>

#include <cvconst.h>
#include <dia2.h>
#include <diacreate.h>
#include <wrl/client.h>

#include <cstdio>
#include <cstdlib>
#include <string>

using Microsoft::WRL::ComPtr;
using Symbol = ComPtr<IDiaSymbol>;

static void check(HRESULT hr) {
    if (hr != S_OK) {
        std::fprintf(stderr, "DIA error 0x%08lx\n", static_cast<unsigned long>(hr));
        std::exit(1);
    }
}

static std::wstring name(const Symbol& symbol) {
    BSTR text{};
    check(symbol->get_name(&text));
    std::wstring result(text);
    SysFreeString(text);
    return result;
}

static Symbol type(const Symbol& symbol) {
    Symbol result;
    check(symbol->get_type(&result));
    return result;
}

static std::wstring spelling(const Symbol& symbol) {
    DWORD tag{};
    check(symbol->get_symTag(&tag));
    if (tag == SymTagPointerType) {
        return spelling(type(symbol)) + L"*";
    }
    if (tag == SymTagBaseType) {
        DWORD base{};
        ULONGLONG size{};
        check(symbol->get_baseType(&base));
        check(symbol->get_length(&size));
        return base == btUInt && size == 4 ? L"unsigned int" : L"unsupported";
    }
    return name(symbol);
}

template <typename Visit>
static void children(const Symbol& owner, enum SymTagEnum tag, Visit visit) {
    ComPtr<IDiaEnumSymbols> results;
    check(owner->findChildren(tag, nullptr, nsNone, &results));
    for (;;) {
        Symbol child;
        ULONG fetched{};
        const auto hr = results->Next(1, &child, &fetched);
        if (hr == S_FALSE) {
            return;
        }
        check(hr);
        visit(child);
    }
}

static void describe(const Symbol& udt) {
    const auto owner = name(udt);
    if (!owner.starts_with(L"Packet<") && owner != L"Node" && owner != L"Opaque" &&
        owner != L"Primary" && owner != L"Secondary" && owner != L"Combined" &&
        owner != L"Alternative" && owner != L"Anchor" && owner != L"VirtualChild") {
        return;
    }
    ULONGLONG size{};
    check(udt->get_length(&size));
    std::wprintf(L"type\t%ls\t%llu\n", owner.c_str(), size);
    children(udt, SymTagData, [&](const Symbol& field) {
        LONG offset{};
        check(field->get_offset(&offset));
        std::wprintf(L"field\t%ls\t%ls\t%ld\t%ls\n", owner.c_str(), name(field).c_str(), offset,
                     spelling(type(field)).c_str());
    });
    children(udt, SymTagBaseClass, [&](const Symbol& base) {
        BOOL isVirtual{};
        check(base->get_virtualBaseClass(&isVirtual));
        LONG offset{};
        if (isVirtual) {
            DWORD index{};
            check(base->get_virtualBasePointerOffset(&offset));
            check(base->get_virtualBaseDispIndex(&index));
            std::wprintf(L"vbase\t%ls\t%ls\t%ld\t%lu\n", owner.c_str(), name(base).c_str(), offset,
                         index);
        } else {
            check(base->get_offset(&offset));
            std::wprintf(L"base\t%ls\t%ls\t%ld\n", owner.c_str(), name(base).c_str(), offset);
        }
    });
    children(udt, SymTagFunction, [&](const Symbol& method) {
        BOOL isVirtual{};
        if (method->get_virtual(&isVirtual) != S_OK || !isVirtual) {
            return;
        }
        const auto signature = type(method);
        std::wstring args;
        children(signature, SymTagFunctionArgType,
                 [&](const Symbol& arg) { args += spelling(type(arg)); });
        std::wprintf(L"method\t%ls\t%ls\t%ls(%ls)\n", owner.c_str(), name(method).c_str(),
                     spelling(type(signature)).c_str(), args.c_str());
    });
}

int wmain(int argc, wchar_t** argv) {
    if (argc != 3) {
        return 2;
    }
    ComPtr<IDiaDataSource> source;
    check(NoRegCoCreate(argv[1], __uuidof(DiaSource), IID_PPV_ARGS(&source)));
    check(source->loadDataFromPdb(argv[2]));
    ComPtr<IDiaSession> session;
    check(source->openSession(&session));
    Symbol global;
    check(session->get_globalScope(&global));
    children(global, SymTagUDT, describe);
    children(global, SymTagFunction, [](const Symbol& function) {
        const auto owner = name(function);
        if (owner != L"inspect_node" && owner != L"known_dispatch" &&
            owner != L"selected_dispatch") {
            return;
        }
        DWORD rva{};
        check(function->get_relativeVirtualAddress(&rva));
        children(function, SymTagData, [&](const Symbol& data) {
            DWORD kind{}, tag{};
            check(data->get_dataKind(&kind));
            const auto value = type(data);
            check(value->get_symTag(&tag));
            if (tag == SymTagPointerType && (kind == DataIsLocal || kind == DataIsParam)) {
                std::wprintf(L"symbol\t%ls\t%lu\t%ls\t%ls\t%ls\n", owner.c_str(), rva,
                             name(data).c_str(), kind == DataIsLocal ? L"local" : L"parameter",
                             spelling(value).c_str());
            }
        });
    });
}
