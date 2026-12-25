#include "prototypes.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <format>
#include <utility>

namespace ghidra_engine {
namespace {

constexpr std::uint64_t maximum_composite_size = 1u << 24;

[[nodiscard]] std::string_view trim(std::string_view text) {
    while (!text.empty() && std::isspace(static_cast<unsigned char>(text.front())))
        text.remove_prefix(1);
    while (!text.empty() && std::isspace(static_cast<unsigned char>(text.back())))
        text.remove_suffix(1);
    return text;
}

[[nodiscard]] bool is_word(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_';
}

[[nodiscard]] std::string without_qualifiers(std::string_view text) {
    static constexpr auto dropped =
        std::to_array<std::string_view>({"const", "volatile", "restrict", "__restrict", "struct",
                                         "class", "union", "enum", "signed"});
    std::string result;
    for (text = trim(text); !text.empty(); text = trim(text)) {
        std::size_t length = 1;
        if (is_word(text.front())) {
            while (length < text.size() && is_word(text[length]))
                ++length;
        }
        const auto token = text.substr(0, length);
        text.remove_prefix(length);
        if (std::ranges::find(dropped, token) != dropped.end() &&
            !(token == "signed" && trim(text).empty()))
            continue;
        if (!result.empty() && is_word(result.back()) && is_word(token.front()))
            result += ' ';
        result += token;
    }
    return result;
}

struct ParsedParameter {
    std::string_view type;
    std::string_view name;
};

[[nodiscard]] ParsedParameter split_declaration(std::string_view text) {
    text = trim(text);
    std::size_t begin = text.size();
    while (begin > 0 && is_word(text[begin - 1]))
        --begin;
    const auto type = trim(text.substr(0, begin));
    // "unsigned int" and "char" are types without a name.
    static constexpr auto type_words = std::to_array<std::string_view>(
        {"int", "char", "long", "short", "unsigned", "signed", "float", "double", "void", "bool"});
    const auto name = text.substr(begin);
    if (type.empty() || std::ranges::find(type_words, name) != type_words.end())
        return {text, {}};
    return {type, name};
}

enum class Kind : std::uint8_t {
    Void,
    Bool,
    Char,
    Signed,
    Unsigned,
    Float,
    Long,
    UnsignedLong,
    PointerSigned,
    PointerUnsigned,
    WideChar
};
struct BaseName {
    std::string_view name;
    Kind kind;
    int size;
};
constexpr auto base_names = std::to_array<BaseName>({
    {"void", Kind::Void, 0},
    {"bool", Kind::Bool, 1},
    {"_Bool", Kind::Bool, 1},
    {"BOOL", Kind::Signed, 4},
    {"BOOLEAN", Kind::Unsigned, 1},
    {"char", Kind::Char, 1},
    {"CHAR", Kind::Char, 1},
    {"signed", Kind::Signed, 4},
    {"unsigned char", Kind::Unsigned, 1},
    {"uchar", Kind::Unsigned, 1},
    {"byte", Kind::Unsigned, 1},
    {"BYTE", Kind::Unsigned, 1},
    {"uint8_t", Kind::Unsigned, 1},
    {"u8", Kind::Unsigned, 1},
    {"int8_t", Kind::Signed, 1},
    {"i8", Kind::Signed, 1},
    {"short", Kind::Signed, 2},
    {"short int", Kind::Signed, 2},
    {"int16_t", Kind::Signed, 2},
    {"i16", Kind::Signed, 2},
    {"unsigned short", Kind::Unsigned, 2},
    {"short unsigned int", Kind::Unsigned, 2},
    {"ushort", Kind::Unsigned, 2},
    {"unsigned short int", Kind::Unsigned, 2},
    {"uint16_t", Kind::Unsigned, 2},
    {"WORD", Kind::Unsigned, 2},
    {"u16", Kind::Unsigned, 2},
    {"int", Kind::Signed, 4},
    {"int32_t", Kind::Signed, 4},
    {"INT", Kind::Signed, 4},
    {"LONG", Kind::Signed, 4},
    {"HRESULT", Kind::Signed, 4},
    {"NTSTATUS", Kind::Signed, 4},
    {"i32", Kind::Signed, 4},
    {"unsigned", Kind::Unsigned, 4},
    {"unsigned int", Kind::Unsigned, 4},
    {"uint", Kind::Unsigned, 4},
    {"uint32_t", Kind::Unsigned, 4},
    {"UINT", Kind::Unsigned, 4},
    {"DWORD", Kind::Unsigned, 4},
    {"ULONG", Kind::Unsigned, 4},
    {"u32", Kind::Unsigned, 4},
    {"long", Kind::Long, 0},
    {"long int", Kind::Long, 0},
    {"unsigned long", Kind::UnsignedLong, 0},
    {"long unsigned int", Kind::UnsignedLong, 0},
    {"unsigned long int", Kind::UnsignedLong, 0},
    {"ulong", Kind::UnsignedLong, 0},
    {"long long", Kind::Signed, 8},
    {"long long int", Kind::Signed, 8},
    {"int64_t", Kind::Signed, 8},
    {"__int64", Kind::Signed, 8},
    {"LONGLONG", Kind::Signed, 8},
    {"i64", Kind::Signed, 8},
    {"unsigned long long", Kind::Unsigned, 8},
    {"long long unsigned int", Kind::Unsigned, 8},
    {"unsigned long long int", Kind::Unsigned, 8},
    {"uint64_t", Kind::Unsigned, 8},
    {"unsigned __int64", Kind::Unsigned, 8},
    {"ULONGLONG", Kind::Unsigned, 8},
    {"u64", Kind::Unsigned, 8},
    {"size_t", Kind::PointerUnsigned, 0},
    {"uintptr_t", Kind::PointerUnsigned, 0},
    {"SIZE_T", Kind::PointerUnsigned, 0},
    {"ULONG_PTR", Kind::PointerUnsigned, 0},
    {"usize", Kind::PointerUnsigned, 0},
    {"ssize_t", Kind::PointerSigned, 0},
    {"ptrdiff_t", Kind::PointerSigned, 0},
    {"intptr_t", Kind::PointerSigned, 0},
    {"isize", Kind::PointerSigned, 0},
    {"float", Kind::Float, 4},
    {"FLOAT", Kind::Float, 4},
    {"double", Kind::Float, 8},
    {"wchar_t", Kind::WideChar, 0},
    {"WCHAR", Kind::WideChar, 2},
    {"char8_t", Kind::Unsigned, 1},
    {"char16_t", Kind::WideChar, 2},
    {"char32_t", Kind::WideChar, 4},
});

struct LibraryFunction {
    std::string_view name;
    std::string_view return_type;
    std::string_view parameters;
};
// FILE and HANDLE objects are opaque here, so they are void pointers.
constexpr auto library_functions = std::to_array<LibraryFunction>({
    {"abort", "void", "()"},
    {"atoi", "int", "(char *str)"},
    {"atol", "long", "(char *str)"},
    {"calloc", "void *", "(size_t count, size_t size)"},
    {"close", "int", "(int fd)"},
    {"dlsym", "void *", "(void *handle, char *name)"},
    {"dlopen", "void *", "(char *file, int mode)"},
    {"execve", "int", "(char *path, char **argv, char **envp)"},
    {"exit", "void", "(int status)"},
    {"_exit", "void", "(int status)"},
    {"fclose", "int", "(void *stream)"},
    {"fflush", "int", "(void *stream)"},
    {"fgets", "char *", "(char *s, int n, void *stream)"},
    {"fopen", "void *", "(char *path, char *mode)"},
    {"fputc", "int", "(int c, void *stream)"},
    {"fputs", "int", "(char *s, void *stream)"},
    {"fread", "size_t", "(void *ptr, size_t size, size_t n, void *stream)"},
    {"free", "void", "(void *ptr)"},
    {"fprintf", "int", "(void *stream, char *format, ...)"},
    {"fscanf", "int", "(void *stream, char *format, ...)"},
    {"fseek", "int", "(void *stream, long offset, int whence)"},
    {"ftell", "long", "(void *stream)"},
    {"fwrite", "size_t", "(void *ptr, size_t size, size_t n, void *stream)"},
    {"getenv", "char *", "(char *name)"},
    {"gettext", "char *", "(char *msgid)"},
    {"dcgettext", "char *", "(char *domain, char *msgid, int category)"},
    {"main", "int", "(int argc, char **argv, char **envp)"},
    {"malloc", "void *", "(size_t size)"},
    {"memchr", "void *", "(void *s, int c, size_t n)"},
    {"memcmp", "int", "(void *a, void *b, size_t n)"},
    {"memcpy", "void *", "(void *dest, void *src, size_t n)"},
    {"memmove", "void *", "(void *dest, void *src, size_t n)"},
    {"memset", "void *", "(void *s, int c, size_t n)"},
    {"perror", "void", "(char *s)"},
    {"printf", "int", "(char *format, ...)"},
    {"putchar", "int", "(int c)"},
    {"puts", "int", "(char *s)"},
    {"read", "ssize_t", "(int fd, void *buf, size_t count)"},
    {"realloc", "void *", "(void *ptr, size_t size)"},
    {"scanf", "int", "(char *format, ...)"},
    {"setlocale", "char *", "(int category, char *locale)"},
    {"snprintf", "int", "(char *s, size_t n, char *format, ...)"},
    {"sprintf", "int", "(char *s, char *format, ...)"},
    {"sscanf", "int", "(char *s, char *format, ...)"},
    {"strcat", "char *", "(char *dest, char *src)"},
    {"strchr", "char *", "(char *s, int c)"},
    {"strcmp", "int", "(char *a, char *b)"},
    {"strcpy", "char *", "(char *dest, char *src)"},
    {"strdup", "char *", "(char *s)"},
    {"strerror", "char *", "(int errnum)"},
    {"strlen", "size_t", "(char *s)"},
    {"strncmp", "int", "(char *a, char *b, size_t n)"},
    {"strncpy", "char *", "(char *dest, char *src, size_t n)"},
    {"strrchr", "char *", "(char *s, int c)"},
    {"strstr", "char *", "(char *haystack, char *needle)"},
    {"strtol", "long", "(char *s, char **end, int base)"},
    {"strtoul", "unsigned long", "(char *s, char **end, int base)"},
    {"system", "int", "(char *command)"},
    {"write", "ssize_t", "(int fd, void *buf, size_t count)"},
    {"__stack_chk_fail", "void", "()"},
    {"__cxa_atexit", "int", "(void *f, void *arg, void *dso)"},
    {"__assert_fail", "void", "(char *assertion, char *file, unsigned int line, char *function)"},
    {"__printf_chk", "int", "(int flag, char *format, ...)"},
    {"__fprintf_chk", "int", "(void *stream, int flag, char *format, ...)"},
    {"__sprintf_chk", "int", "(char *s, int flag, size_t size, char *format, ...)"},
    {"__snprintf_chk", "int", "(char *s, size_t n, int flag, size_t size, char *format, ...)"},
    {"CloseHandle", "BOOL", "(void *handle)"},
    {"CreateFileA", "void *",
     "(char *name, DWORD access, DWORD share, void *security, DWORD disposition, DWORD flags, void "
     "*template_file)"},
    {"CreateFileW", "void *",
     "(WCHAR *name, DWORD access, DWORD share, void *security, DWORD disposition, DWORD flags, "
     "void *template_file)"},
    {"ExitProcess", "void", "(UINT code)"},
    {"GetLastError", "DWORD", "()"},
    {"GetModuleHandleA", "void *", "(char *name)"},
    {"GetModuleHandleW", "void *", "(WCHAR *name)"},
    {"GetProcAddress", "void *", "(void *module, char *name)"},
    {"GetProcessHeap", "void *", "()"},
    {"HeapAlloc", "void *", "(void *heap, DWORD flags, SIZE_T size)"},
    {"HeapFree", "BOOL", "(void *heap, DWORD flags, void *memory)"},
    {"LoadLibraryA", "void *", "(char *name)"},
    {"LoadLibraryW", "void *", "(WCHAR *name)"},
    {"OutputDebugStringA", "void", "(char *text)"},
    {"OutputDebugStringW", "void", "(WCHAR *text)"},
    {"ReadFile", "BOOL", "(void *file, void *buffer, DWORD size, DWORD *done, void *overlapped)"},
    {"WriteFile", "BOOL", "(void *file, void *buffer, DWORD size, DWORD *done, void *overlapped)"},
    {"Sleep", "void", "(DWORD milliseconds)"},
    {"VirtualAlloc", "void *", "(void *address, SIZE_T size, DWORD type, DWORD protect)"},
    {"VirtualFree", "BOOL", "(void *address, SIZE_T size, DWORD type)"},
    {"VirtualProtect", "BOOL", "(void *address, SIZE_T size, DWORD protect, DWORD *old)"},
});

} // namespace

void create_core_types(ghidra::TypeFactory& types) {
    using namespace ghidra;
    types.setCoreType("void", 1, TYPE_VOID, false);
    types.setCoreType("bool", 1, TYPE_BOOL, false);
    types.setCoreType("byte", 1, TYPE_UINT, false);
    types.setCoreType("ushort", 2, TYPE_UINT, false);
    types.setCoreType("uint", 4, TYPE_UINT, false);
    types.setCoreType("ulong", 8, TYPE_UINT, false);
    types.setCoreType("sbyte", 1, TYPE_INT, false);
    types.setCoreType("short", 2, TYPE_INT, false);
    types.setCoreType("int", 4, TYPE_INT, false);
    types.setCoreType("long", 8, TYPE_INT, false);
    types.setCoreType("float", 4, TYPE_FLOAT, false);
    types.setCoreType("double", 8, TYPE_FLOAT, false);
    types.setCoreType("float10", 10, TYPE_FLOAT, false);
    types.setCoreType("float16", 16, TYPE_FLOAT, false);
    types.setCoreType("undefined", 1, TYPE_UNKNOWN, false);
    types.setCoreType("undefined2", 2, TYPE_UNKNOWN, false);
    types.setCoreType("undefined4", 4, TYPE_UNKNOWN, false);
    types.setCoreType("undefined8", 8, TYPE_UNKNOWN, false);
    types.setCoreType("code", 1, TYPE_CODE, false);
    types.setCoreType("char", 1, TYPE_INT, true);
    types.setCoreType("wchar16", 2, TYPE_INT, true);
    types.setCoreType("wchar32", 4, TYPE_INT, true);
    types.cacheCoreTypes();
}

TypeResolver::TypeResolver(ghidra::Architecture& architecture, bool windows,
                           const std::vector<Type>& types)
    : architecture_(architecture), windows_(windows) {
    for (const auto& type : types) {
        if (type.size != 0 && type.size <= maximum_composite_size && !type.members.empty())
            declared_.try_emplace(type.name, &type);
    }
}

ghidra::Datatype* TypeResolver::bytes(std::uint64_t size) {
    auto& factory = *architecture_.types;
    auto* byte = factory.getBase(1, ghidra::TYPE_UNKNOWN);
    if (size <= 1)
        return byte;
    return factory.getTypeArray(static_cast<ghidra::int4>(std::min(size, maximum_composite_size)),
                                byte);
}

ghidra::Datatype* TypeResolver::undefined(std::uint64_t size) {
    if (size == 2 || size == 4 || size == 8)
        return architecture_.types->getBase(static_cast<ghidra::int4>(size), ghidra::TYPE_UNKNOWN);
    return bytes(size);
}

ghidra::Datatype* TypeResolver::base_type(std::string_view name) {
    const auto found = std::ranges::find(base_names, name, &BaseName::name);
    if (found == base_names.end())
        return nullptr;
    auto& factory = *architecture_.types;
    const auto pointer = static_cast<int>(architecture_.getDefaultCodeSpace()->getAddrSize());
    // Windows keeps long at four bytes in 64-bit programs.
    const int long_size = windows_ ? 4 : pointer;
    switch (found->kind) {
    case Kind::Void:
        return factory.getTypeVoid();
    case Kind::Bool:
        return factory.getBase(1, ghidra::TYPE_BOOL);
    case Kind::Char:
        return factory.getTypeChar(1);
    case Kind::Signed:
        return factory.getBase(found->size, ghidra::TYPE_INT);
    case Kind::Unsigned:
        return factory.getBase(found->size, ghidra::TYPE_UINT);
    case Kind::Float:
        return factory.getBase(found->size, ghidra::TYPE_FLOAT);
    case Kind::Long:
        return factory.getBase(long_size, ghidra::TYPE_INT);
    case Kind::UnsignedLong:
        return factory.getBase(long_size, ghidra::TYPE_UINT);
    case Kind::PointerSigned:
        return factory.getBase(pointer, ghidra::TYPE_INT);
    case Kind::PointerUnsigned:
        return factory.getBase(pointer, ghidra::TYPE_UINT);
    case Kind::WideChar:
        return factory.getTypeChar(found->size != 0 ? found->size : windows_ ? 2 : 4);
    }
    return nullptr;
}

ghidra::Datatype* TypeResolver::composite(const Type& type) {
    if (const auto found = composites_.find(&type); found != composites_.end())
        return found->second;
    auto& factory = *architecture_.types;
    if (type.is_union) {
        // The engine has to guess which member an access uses, so show the bytes instead.
        return composites_[&type] = undefined(type.size);
    }
    auto* structure = factory.getTypeStruct(type.name);
    composites_[&type] = structure; // Members can point back to this structure.
    std::vector<ghidra::TypeField> fields;
    // The factory lays fields out by itself. Unnamed bytes in the gaps keep every offset.
    const auto pad = [&](std::uint64_t from, std::uint64_t to) {
        if (from < to)
            fields.emplace_back(-1, -1, std::format("field_0x{:x}", from), bytes(to - from));
    };
    auto members = type.members;
    std::ranges::stable_sort(members, {}, &Member::offset);
    std::uint64_t end = 0;
    for (const auto& member : members) {
        // Overlapping members come from bit fields and anonymous unions. Keep the first.
        if (member.size == 0 || member.offset < end || member.offset > type.size ||
            member.size > type.size - member.offset)
            continue;
        auto* member_type = resolve(member.type);
        if (member_type == nullptr || member_type->isIncomplete() ||
            static_cast<std::uint64_t>(member_type->getSize()) != member.size)
            member_type = undefined(member.size);
        const auto alignment = static_cast<std::uint64_t>(std::max(member_type->getAlignment(), 1));
        if (member.offset % alignment != 0 || type.size % alignment != 0 ||
            member_type->getAlignSize() != member_type->getSize())
            member_type = bytes(member.size);
        pad(end, member.offset);
        fields.emplace_back(
            -1, -1, member.name.empty() ? std::format("field_0x{:x}", member.offset) : member.name,
            member_type);
        end = member.offset + member.size;
    }
    if (end == 0)
        return composites_[&type] = undefined(type.size);
    pad(end, type.size);
    std::vector<ghidra::TypeBitField> bit_fields;
    factory.assignRawFields(structure, fields, bit_fields);
    return structure;
}

ghidra::Datatype* TypeResolver::resolve(std::string_view text) { return resolve(text, true); }

ghidra::Datatype* TypeResolver::resolve(std::string_view text, bool accept_unknown_targets) {
    text = trim(text);
    if (text.empty() || text.size() > 512)
        return nullptr;
    auto& factory = *architecture_.types;
    if (text.back() == ']') {
        const auto open = text.rfind('[');
        if (open == std::string_view::npos)
            return nullptr;
        const auto digits = trim(text.substr(open + 1, text.size() - open - 2));
        std::uint32_t count{};
        const auto [end, error] =
            std::from_chars(digits.data(), digits.data() + digits.size(), count);
        auto* element = resolve(text.substr(0, open), accept_unknown_targets);
        if (error != std::errc{} || end != digits.data() + digits.size() || count == 0 ||
            element == nullptr || element->getSize() <= 0 || element->isIncomplete() ||
            count > maximum_composite_size / static_cast<std::uint64_t>(element->getSize()))
            return nullptr;
        return factory.getTypeArray(static_cast<ghidra::int4>(count), element);
    }
    const auto clean = without_qualifiers(text);
    std::string_view name = clean;
    int pointers = 0;
    while (!name.empty() && (name.back() == '*' || name.back() == '&')) {
        name = trim(name.substr(0, name.size() - 1));
        ++pointers;
    }
    auto* type = base_type(name);
    if (type == nullptr) {
        if (const auto found = declared_.find(name); found != declared_.end())
            type = composite(*found->second);
    }
    // A pointer is still a pointer when nothing is known about its target.
    if (type == nullptr && pointers != 0 && accept_unknown_targets)
        type = factory.getTypeVoid();
    if (type == nullptr)
        return nullptr;
    const auto* space = architecture_.getDefaultDataSpace();
    for (; pointers != 0; --pointers)
        type = factory.getTypePointer(static_cast<ghidra::int4>(space->getAddrSize()), type,
                                      space->getWordSize());
    return type;
}

std::optional<ghidra::PrototypePieces> TypeResolver::prototype(const std::string& name,
                                                               std::string_view return_type,
                                                               std::string_view parameters) {
    ghidra::PrototypePieces pieces;
    pieces.model = architecture_.defaultfp;
    pieces.name = name;
    pieces.outtype = return_type.empty() ? nullptr : resolve(return_type);
    pieces.firstVarArgSlot = -1;
    parameters = trim(parameters);
    if (!parameters.starts_with('(') || !parameters.ends_with(')'))
        return std::nullopt;
    parameters = trim(parameters.substr(1, parameters.size() - 2));
    if (parameters == "void")
        parameters = {};
    while (!parameters.empty()) {
        std::size_t end = 0;
        for (int depth = 0; end < parameters.size(); ++end) {
            const char c = parameters[end];
            if (c == '(' || c == '<' || c == '[')
                ++depth;
            else if (c == ')' || c == '>' || c == ']')
                --depth;
            else if (c == ',' && depth == 0)
                break;
        }
        const auto parameter = trim(parameters.substr(0, end));
        parameters =
            end < parameters.size() ? trim(parameters.substr(end + 1)) : std::string_view{};
        if (parameter == "...") {
            pieces.firstVarArgSlot = static_cast<ghidra::int4>(pieces.intypes.size());
            break;
        }
        const auto declaration = split_declaration(parameter);
        auto* type = resolve(declaration.type);
        if (type == nullptr || type->isIncomplete() || type->getSize() <= 0 ||
            type->getMetatype() == ghidra::TYPE_VOID)
            return std::nullopt;
        if (type->getMetatype() == ghidra::TYPE_ARRAY) {
            const auto* space = architecture_.getDefaultDataSpace();
            type = architecture_.types->getTypePointer(
                static_cast<ghidra::int4>(space->getAddrSize()),
                static_cast<ghidra::TypeArray*>(type)->getBase(), space->getWordSize());
        }
        pieces.intypes.push_back(type);
        pieces.innames.emplace_back(declaration.name);
    }
    return pieces;
}

bool TypeResolver::is_composite(std::string_view text) const {
    const auto name = without_qualifiers(trim(text));
    return declared_.contains(std::string_view(name));
}

// The type that a parameter or a return value has in its register or stack slot.
ghidra::Datatype* TypeResolver::passed_type(const Declaration& declaration) {
    // C++ passes some structures by address and returns some through a hidden parameter. The
    // debug information that reaches us does not say which.
    if (is_composite(declaration.type) || is_composite(declaration.storage_type))
        return nullptr;
    auto* named = resolve(declaration.type, false);
    auto* stored = resolve(declaration.storage_type, false);
    if (named == nullptr || (stored != nullptr && stored->getSize() != named->getSize()))
        named = stored != nullptr ? stored : resolve(declaration.type);
    if (named == nullptr || named->isIncomplete() || named->getMetatype() == ghidra::TYPE_ARRAY ||
        named->getMetatype() == ghidra::TYPE_STRUCT)
        return nullptr;
    return named;
}

std::optional<ghidra::PrototypePieces> TypeResolver::prototype(const std::string& name,
                                                               const Prototype& declared) {
    ghidra::PrototypePieces pieces;
    pieces.model = architecture_.defaultfp;
    if (architecture_.getDefaultCodeSpace()->getAddrSize() == 4 &&
        !declared.calling_convention.empty()) {
        // Only 32-bit x86 has several conventions, and only its description knows their names.
        if (auto* model = architecture_.getModel(declared.calling_convention))
            pieces.model = model;
    }
    pieces.name = name;
    pieces.outtype = passed_type(declared.result);
    if (pieces.outtype == nullptr)
        return std::nullopt;
    for (const auto& parameter : declared.parameters) {
        auto* type = passed_type(parameter);
        if (type == nullptr || type->getSize() <= 0 || type->getMetatype() == ghidra::TYPE_VOID)
            return std::nullopt;
        pieces.intypes.push_back(type);
        pieces.innames.push_back(parameter.name);
    }
    pieces.firstVarArgSlot =
        declared.variadic ? static_cast<ghidra::int4>(pieces.intypes.size()) : -1;
    return pieces;
}

std::optional<ghidra::PrototypePieces> TypeResolver::library_prototype(const std::string& name) {
    const auto found =
        std::ranges::find(library_functions, std::string_view(name), &LibraryFunction::name);
    if (found == library_functions.end())
        return std::nullopt;
    return prototype(name, found->return_type, found->parameters);
}

} // namespace ghidra_engine
