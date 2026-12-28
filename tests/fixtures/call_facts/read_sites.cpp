// SPDX-License-Identifier: BSD-2-Clause
// Host-side DIA reader. Only the PDB is opened; the fixture is never loaded.
#include <windows.h>

#include <cvconst.h>
#include <dia2.h>
#include <diacreate.h>
#include <wrl/client.h>

#include <cstdio>
#include <cstdlib>
#include <cwchar>

using Microsoft::WRL::ComPtr;

static void check(HRESULT result) {
    if (result != S_OK) {
        std::fprintf(stderr, "DIA query failed: 0x%08lx\n", static_cast<unsigned long>(result));
        std::exit(1);
    }
}

static DWORD tag(IDiaSymbol* symbol) {
    DWORD value{};
    check(symbol->get_symTag(&value));
    return value;
}

static bool isUnsigned32(IDiaSymbol* owner) {
    ComPtr<IDiaSymbol> type;
    const HRESULT result = owner->get_type(&type);
    if (result == S_FALSE) {
        return false;
    }
    check(result);
    DWORD base{};
    ULONGLONG size{};
    return tag(type.Get()) == SymTagBaseType && type->get_baseType(&base) == S_OK &&
           base == btUInt && type->get_length(&size) == S_OK && size == 4;
}

static bool hasSignature(IDiaSymbol* type) {
    ComPtr<IDiaEnumSymbols> args;
    check(type->findChildren(SymTagFunctionArgType, nullptr, nsNone, &args));
    LONG count{};
    check(args->get_Count(&count));
    if (count != 1 || !isUnsigned32(type)) {
        return false;
    }
    ComPtr<IDiaSymbol> arg;
    check(args->Item(0, &arg));
    return isUnsigned32(arg.Get());
}

static void reportFunction(IDiaSymbol* owner, DWORD start) {
    ULONGLONG length{};
    check(owner->get_length(&length));
    std::printf("range %lu %llu\n", start, length);

    ComPtr<IDiaSymbol> type;
    if (owner->get_type(&type) != S_OK || tag(type.Get()) != SymTagFunctionType ||
        !hasSignature(type.Get())) {
        return;
    }
    DWORD convention{};
    if (type->get_callingConvention(&convention) != S_OK) {
        return;
    }
    ComPtr<IDiaEnumSymbols> data;
    const HRESULT result = owner->findChildren(SymTagData, nullptr, nsNone, &data);
    if (result == S_FALSE) {
        return;
    }
    check(result);
    LONG count{};
    check(data->get_Count(&count));
    for (LONG i = 0; i < count; ++i) {
        ComPtr<IDiaSymbol> symbol;
        check(data->Item(i, &symbol));
        DWORD kind{};
        if (symbol->get_dataKind(&kind) != S_OK || kind != DataIsParam ||
            !isUnsigned32(symbol.Get())) {
            continue;
        }
        BSTR name{};
        if (symbol->get_name(&name) == S_OK && name != nullptr) {
            std::printf("parameter %lu %lu %ls u32\n", start, convention, name);
        }
        SysFreeString(name);
    }
}

static void report(IDiaSession* session, DWORD function) {
    ComPtr<IDiaSymbol> owner;
    check(session->findSymbolByRVA(function, SymTagFunction, &owner));
    DWORD start{};
    check(owner->get_relativeVirtualAddress(&start));
    if (start != function) {
        std::fprintf(stderr, "DIA did not find the exact owner at %lu\n", function);
        std::exit(1);
    }
    reportFunction(owner.Get(), start);
    ComPtr<IDiaEnumSymbols> sites;
    check(owner->findChildren(SymTagCallSite, nullptr, nsNone, &sites));
    for (;;) {
        ComPtr<IDiaSymbol> site;
        ULONG fetched{};
        HRESULT next = sites->Next(1, &site, &fetched);
        if (next == S_FALSE) {
            break;
        }
        check(next);
        DWORD rva{};
        check(site->get_relativeVirtualAddress(&rva));
        ComPtr<IDiaSymbol> type;
        HRESULT result = site->get_type(&type);
        if (result == S_FALSE) {
            std::printf("%lu %lu untyped\n", start, rva);
            continue;
        }
        check(result);
        const bool pointer = tag(type.Get()) == SymTagPointerType;
        if (pointer) {
            ComPtr<IDiaSymbol> pointee;
            check(type->get_type(&pointee));
            type = pointee;
        }
        if (tag(type.Get()) != SymTagFunctionType) {
            std::printf("%lu %lu other\n", start, rva);
            continue;
        }
        DWORD count{}, convention{};
        check(type->get_count(&count));
        check(type->get_callingConvention(&convention));
        ComPtr<IDiaSymbol> parent;
        result = type->get_classParent(&parent);
        if (FAILED(result)) {
            check(result);
        }
        std::printf("%lu %lu %s %lu %lu %s %s\n", start, rva, pointer ? "pointer" : "function",
                    count, convention, parent ? "member" : "free",
                    hasSignature(type.Get()) ? "u32(u32)" : "other");
    }
}

int wmain(int argc, wchar_t** argv) {
    if (argc < 4) {
        return 2;
    }
    ComPtr<IDiaDataSource> source;
    check(NoRegCoCreate(argv[1], __uuidof(DiaSource), IID_PPV_ARGS(&source)));
    check(source->loadDataFromPdb(argv[2]));
    ComPtr<IDiaSession> session;
    check(source->openSession(&session));
    for (int i = 3; i < argc; ++i) {
        report(session.Get(), std::wcstoul(argv[i], nullptr, 10));
    }
    return 0;
}
