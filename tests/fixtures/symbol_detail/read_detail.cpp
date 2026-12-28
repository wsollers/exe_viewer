// SPDX-License-Identifier: BSD-2-Clause
// Independent host tool. DIA opens only the PDB, matched to the supplied RSDS identity.
#include <windows.h>

#include <cvconst.h>
#include <dia2.h>
#include <diacreate.h>
#include <wrl/client.h>

#include <cstdio>
#include <cstdlib>
#include <cwchar>

using Microsoft::WRL::ComPtr;

static void check(HRESULT hr) {
    if (hr != S_OK) {
        std::fprintf(stderr, "Unexpected DIA result: 0x%08lx\n", hr);
        std::exit(1);
    }
}

static DWORD tag(IDiaSymbol* symbol) {
    DWORD value{};
    check(symbol->get_symTag(&value));
    return value;
}

static const char* describe(IDiaSymbol* data) {
    ComPtr<IDiaSymbol> type;
    check(data->get_type(&type));
    ULONGLONG length{};
    check(type->get_length(&length));
    if (tag(type.Get()) == SymTagBaseType && length == 4) {
        DWORD base{};
        check(type->get_baseType(&base));
        if (base == btUInt) {
            return "u32";
        }
    } else if (tag(type.Get()) == SymTagPointerType && length == 8) {
        ComPtr<IDiaSymbol> target;
        check(type->get_type(&target));
        if (tag(target.Get()) == SymTagUDT) {
            BSTR name{};
            check(target->get_name(&name));
            const bool header = std::wcscmp(name, L"MessageHeader") == 0;
            SysFreeString(name);
            if (header) {
                return "MessageHeader*";
            }
        }
    }
    return "other";
}

static void reportData(IDiaSymbol* data, const wchar_t* function, const char* scope) {
    DWORD kind{}, location{}, reg{};
    check(data->get_dataKind(&kind));
    check(data->get_locationType(&location));
    check(data->get_registerId(&reg));
    BSTR name{};
    check(data->get_name(&name));
    std::printf("data %ls %s %ls %lu %s %lu %lu", function, scope, name, kind, describe(data),
                location, reg);
    SysFreeString(name);
    DWORD count{}, start{};
    const auto ranges = data->get_countLiveRanges(&count);
    if (location == LocIsRegRel) {
        LONG offset{};
        check(data->get_offset(&offset));
        std::printf(" %ld", offset);
        if (ranges == S_FALSE || (ranges == S_OK && !count)) {
            std::printf(" - - -\n");
            return;
        }
    } else {
        std::printf(" -");
    }
    ULONGLONG length{};
    check(ranges);
    check(data->get_liveRangeStartRelativeVirtualAddress(&start));
    check(data->get_liveRangeLength(&length));
    std::printf(" %lu %llu %lu\n", start, length, count);
}

static void reportScope(IDiaSymbol* owner, const wchar_t* function, bool block) {
    DWORD id{}, start{};
    ULONGLONG length{};
    check(owner->get_symIndexId(&id));
    check(owner->get_relativeVirtualAddress(&start));
    check(owner->get_length(&length));
    const char* scope = block ? "block" : "function";
    std::printf("%s %ls %lu %llu\n", scope, function, start, length);
    if (!block) {
        BOOL checks{};
        DWORD local{}, parameter{};
        check(owner->get_hasSecurityChecks(&checks));
        check(owner->get_localBasePointerRegisterId(&local));
        check(owner->get_paramBasePointerRegisterId(&parameter));
        std::printf("frame %ls %d %lu %lu\n", function, checks, local, parameter);
    }
    if (std::wcscmp(function, L"main") == 0) {
        return;
    }
    ComPtr<IDiaEnumSymbols> rows;
    check(owner->findChildrenEx(SymTagNull, nullptr, nsNone, &rows));
    LONG count{};
    check(rows->get_Count(&count));
    for (LONG i = 0; i < count; ++i) {
        ComPtr<IDiaSymbol> child;
        check(rows->Item(i, &child));
        const DWORD kind = tag(child.Get());
        if (kind != SymTagData && kind != SymTagBlock) {
            continue;
        }
        DWORD parent{};
        check(child->get_lexicalParentId(&parent));
        if (parent != id) {
            check(E_UNEXPECTED);
        }
        if (kind == SymTagBlock) {
            reportScope(child.Get(), function, true);
        } else {
            reportData(child.Get(), function, scope);
        }
    }
}

int wmain(int argc, wchar_t** argv) {
    if (argc != 9) {
        return 2;
    }
    GUID guid{};
    check(CLSIDFromString(argv[3], &guid));
    ComPtr<IDiaDataSource> source;
    check(NoRegCoCreate(argv[1], __uuidof(DiaSource), IID_PPV_ARGS(&source)));
    check(
        source->loadAndValidateDataFromPdb(argv[2], &guid, 0, std::wcstoul(argv[4], nullptr, 10)));
    ComPtr<IDiaSession> session;
    check(source->openSession(&session));
    for (int i = 5; i < argc; ++i) {
        ComPtr<IDiaSymbol> owner;
        check(session->findSymbolByRVA(std::wcstoul(argv[i], nullptr, 10), SymTagFunction, &owner));
        BSTR name{};
        check(owner->get_name(&name));
        reportScope(owner.Get(), name, false);
        SysFreeString(name);
    }
}
