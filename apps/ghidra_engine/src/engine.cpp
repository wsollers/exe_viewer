#include "engine.hpp"

#include "flow_analysis.hpp"
#include "prototypes.hpp"

#include <libdecomp.hh>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <format>
#include <map>
#include <memory>
#include <set>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace ghidra_engine {
namespace {

[[nodiscard]] const Region* find_region(const Job& job, std::uint64_t address) {
    const auto found =
        std::ranges::find_if(job.regions, [&](const Region& r) { return r.contains(address); });
    return found == job.regions.end() ? nullptr : &*found;
}

// The bytes the program sees at an address. Memory beyond the file contents is zero.
[[nodiscard]] bool read_memory(const Job& job, std::uint64_t address,
                               std::span<std::uint8_t> output) {
    std::ranges::fill(output, std::uint8_t{});
    bool mapped = false;
    for (const auto& region : job.regions) {
        const auto last = region.address + region.memory_size; // Clamped by read_job.
        if (region.address >= address + output.size() || last <= address)
            continue;
        mapped = true;
        const auto begin = std::max(region.address, address);
        const auto end = std::min(region.address + region.file_size, address + output.size());
        if (begin >= end)
            continue;
        std::memcpy(output.data() + (begin - address),
                    job.image.data() + region.file_offset + (begin - region.address),
                    static_cast<std::size_t>(end - begin));
    }
    return mapped;
}

class ProgramMemory final : public ghidra::LoadImage {
  public:
    explicit ProgramMemory(const Job& job) : LoadImage("program"), job_(job) {}

    void set_space(ghidra::AddrSpace* space) { space_ = space; }

    void loadFill(ghidra::uint1* output, ghidra::int4 size,
                  const ghidra::Address& address) override {
        if (!read_memory(job_, address.getOffset(), {output, static_cast<std::size_t>(size)}))
            throw ghidra::DataUnavailError("No memory at " +
                                           std::format("0x{:x}", address.getOffset()));
    }
    void getReadonly(ghidra::RangeList& ranges) const override {
        for (const auto& region : job_.regions) {
            if (!region.writable)
                ranges.insertRange(space_, region.address, region.address + region.memory_size - 1);
        }
    }
    std::string getArchType() const override { return job_.language; }
    void adjustVma(long) override {}

  private:
    const Job& job_;
    ghidra::AddrSpace* space_{};
};

class ProgramArchitecture final : public ghidra::SleighArchitecture {
  public:
    ProgramArchitecture(const Job& job, std::ostream& messages)
        : SleighArchitecture("program", job.language, &messages), job_(job) {}

  private:
    void buildLoader(ghidra::DocumentStorage&) override {
        collectSpecFiles(*errorstream);
        auto memory = std::make_unique<ProgramMemory>(job_);
        memory_ = memory.get();
        loader = memory.release(); // The base class deletes it.
    }
    void resolveArchitecture() override {
        archid = getTarget();
        SleighArchitecture::resolveArchitecture();
    }
    void buildCoreTypes(ghidra::DocumentStorage&) override { create_core_types(*types); }
    void postSpecFile() override {
        Architecture::postSpecFile();
        memory_->set_space(getDefaultCodeSpace());
    }

    const Job& job_;
    ProgramMemory* memory_{};
};

// Writes plain text and remembers which instructions each line of it came from.
class LineRecorder final : public ghidra::EmitNoMarkup {
  public:
    explicit LineRecorder(const ghidra::Translate& translate) : translate_(translate) {
        ghidra::EmitNoMarkup::setOutputStream(&text_);
    }

    void tagLine() override { tagLine(indentlevel); }
    void tagLine(ghidra::int4 indent) override {
        finish_line();
        text_ << std::string(static_cast<std::size_t>(std::max(indent, 0)), ' ');
    }
    void tagVariable(const std::string& name, syntax_highlight color, const ghidra::Varnode* node,
                     const ghidra::PcodeOp* operation) override {
        note(operation);
        EmitNoMarkup::tagVariable(name, color, node, operation);
    }
    void tagOp(const std::string& name, syntax_highlight color,
               const ghidra::PcodeOp* operation) override {
        note(operation);
        EmitNoMarkup::tagOp(name, color, operation);
    }
    void tagFuncName(const std::string& name, syntax_highlight color,
                     const ghidra::Funcdata* function, const ghidra::PcodeOp* operation) override {
        note(operation);
        EmitNoMarkup::tagFuncName(name, color, function, operation);
    }
    void tagField(const std::string& name, syntax_highlight color, const ghidra::Datatype* type,
                  ghidra::int4 offset, const ghidra::PcodeOp* operation) override {
        note(operation);
        EmitNoMarkup::tagField(name, color, type, offset, operation);
    }
    void setOutputStream(std::ostream*) override {}

    [[nodiscard]] std::vector<Line> take_lines() {
        finish_line();
        while (!lines_.empty() && lines_.back().text.empty())
            lines_.pop_back();
        const auto first =
            std::ranges::find_if(lines_, [](const Line& line) { return !line.text.empty(); });
        lines_.erase(lines_.begin(), first);
        // Every position-independent 32-bit function would start with this note.
        std::erase_if(lines_, [](const Line& line) {
            return line.text.starts_with("/* WARNING: Function: ") &&
                   line.text.contains("get_pc_thunk");
        });
        return std::exchange(lines_, {});
    }

  private:
    void note(const ghidra::PcodeOp* operation) {
        if (operation != nullptr)
            addresses_.insert(operation->getAddr().getOffset());
    }
    void finish_line() {
        Line line{.text = std::exchange(text_, std::ostringstream{}).str(), .ranges = {}};
        ghidra::EmitNoMarkup::setOutputStream(&text_);
        line.text.resize(line.text.find_last_not_of(' ') + 1);
        for (const auto address : std::exchange(addresses_, {})) {
            try {
                const auto length = translate_.instructionLength(
                    ghidra::Address(translate_.getDefaultCodeSpace(), address));
                if (length > 0)
                    line.ranges.push_back({address, static_cast<std::uint64_t>(length)});
            } catch (const ghidra::LowlevelError&) {
                continue; // Operations the engine invented have no instruction.
            }
        }
        lines_.push_back(std::move(line));
    }

    const ghidra::Translate& translate_;
    std::ostringstream text_;
    std::set<std::uint64_t> addresses_;
    std::vector<Line> lines_;
};

// The engine wraps long lines in EmitPrettyPrint, which passes finished text on to a second
// emitter. Upstream can only swap that one for its own XML writer. Explicit instantiation
// may name a private member, so this reaches it without a patched copy of Ghidra.
ghidra::Emit*& final_emitter(ghidra::EmitPrettyPrint& printer);
template <auto Member> struct FinalEmitterAccess {
    friend ghidra::Emit*& final_emitter(ghidra::EmitPrettyPrint& printer) {
        return printer.*Member;
    }
};
template struct FinalEmitterAccess<&ghidra::EmitPrettyPrint::lowlevel>;

struct PrinterAccess : ghidra::PrintLanguage {
    static ghidra::Emit* emitter(ghidra::PrintLanguage& printer) {
        return printer.*&PrinterAccess::emit;
    }
};

[[nodiscard]] LineRecorder& record_lines(ghidra::Architecture& architecture) {
    auto* pretty =
        dynamic_cast<ghidra::EmitPrettyPrint*>(PrinterAccess::emitter(*architecture.print));
    if (pretty == nullptr)
        throw std::runtime_error("Unexpected Ghidra output class");
    auto recorder = std::make_unique<LineRecorder>(*architecture.translate);
    auto& result = *recorder;
    auto*& slot = final_emitter(*pretty);
    delete slot; // NOLINT(cppcoreguidelines-owning-memory): owned by EmitPrettyPrint
    slot = recorder.release();
    return result;
}

// "KERNEL32.dll!ExitProcess" and "strlen@GLIBC_2.2.5" are how the viewer lists imports.
[[nodiscard]] std::string import_name(std::string_view name) {
    if (const auto library = name.rfind('!'); library != std::string_view::npos)
        name.remove_prefix(library + 1);
    if (const auto version = name.find('@'); version != std::string_view::npos && version != 0)
        name = name.substr(0, version);
    return std::string(name);
}

// Demangled names carry their parameter list, and those from Microsoft's compiler also start
// with "public: int __cdecl". The call already shows the arguments.
[[nodiscard]] std::string function_name(std::string_view name) {
    static constexpr auto conventions = std::to_array<std::string_view>(
        {"__cdecl ", "__stdcall ", "__fastcall ", "__thiscall ", "__vectorcall "});
    int depth = 0;
    for (std::size_t i = 0; i < name.size(); ++i) {
        const auto convention = std::ranges::find_if(conventions, [&](std::string_view word) {
            return depth == 0 && name.substr(i).starts_with(word);
        });
        if (convention != conventions.end()) {
            name.remove_prefix(i + convention->size());
            i = 0;
        }
        if (name.substr(i).starts_with("operator")) {
            i += std::string_view("operator").size();
            while (i < name.size() && !std::isalnum(static_cast<unsigned char>(name[i])) &&
                   name[i] != '(')
                ++i;
            if (name.substr(i).starts_with("()"))
                ++i;
            else
                --i;
            continue;
        }
        if (name[i] == '<')
            ++depth;
        else if (name[i] == '>')
            --depth;
        else if (name[i] == '(' && depth <= 0 && i != 0 &&
                 !name.substr(i).starts_with("(anonymous")) {
            name = name.substr(0, i);
            break;
        }
    }
    std::string result = import_name(name);
    std::ranges::replace_if(result, [](unsigned char c) { return std::isspace(c) != 0; }, '_');
    return result;
}

// The viewer uses the same form for functions without a symbol.
[[nodiscard]] std::string generated_name(std::uint64_t address) {
    return std::format("sub_{:X}", address);
}

class Decompilation {
  public:
    explicit Decompilation(const Job& job);
    [[nodiscard]] std::vector<Line> run();

  private:
    [[nodiscard]] ghidra::Address at(std::uint64_t address) const { return {space_, address}; }
    [[nodiscard]] ghidra::Scope& globals() { return *architecture_.symboltab->getGlobalScope(); }
    [[nodiscard]] bool is_big_endian() const { return architecture_.translate->isBigEndian(); }
    [[nodiscard]] std::uint64_t read_pointer(std::uint64_t address) const;
    void resolve_function_descriptor(std::uint64_t& address,
                                     std::uint64_t* table_of_contents) const;
    void set_thumb(std::uint64_t address, std::uint64_t size);
    void set_entry_register(const char* name, std::uint64_t value);
    void prepare_context();
    void add_symbols();
    void add_import_slot(std::uint64_t address, const std::string& name);
    ghidra::Funcdata& add_function(std::uint64_t address, const std::string& name);
    void apply_call_fixup(ghidra::Funcdata& function, const std::string& name);
    void apply_prototype(ghidra::Funcdata& function, const ghidra::PrototypePieces& pieces);
    bool apply_debug_prototype(ghidra::Funcdata& function);
    bool apply_debug_prototype(ghidra::Funcdata& function, const Prototype& declared);
    void analyze_flow();
    bool add_callee(std::uint64_t address);
    [[nodiscard]] bool learn_from_result();
    bool name_data(std::uint64_t address, std::uint64_t size);
    [[nodiscard]] std::string string_literal(std::uint64_t address, std::size_t& size) const;
    void decompile_once();

    const Job& job_;
    std::ostringstream messages_;
    ProgramArchitecture architecture_;
    ghidra::AddrSpace* space_{};
    std::unique_ptr<TypeResolver> types_;
    std::unique_ptr<FlowAnalysis> flow_;
    std::map<std::uint64_t, std::string> function_names_;
    std::map<std::uint64_t, std::string> import_slots_;
    std::map<std::uint64_t, const Prototype*> declared_;
    std::map<std::string, const Prototype*, std::less<>> declared_names_;
    std::set<std::uint64_t> named_data_;
    std::uint64_t entry_{};
    std::uint64_t external_address_{};
    ghidra::Funcdata* function_{};
};

Decompilation::Decompilation(const Job& job)
    : job_(job), architecture_(job, messages_), entry_(job.address) {
    ghidra::DocumentStorage storage;
    architecture_.init(storage);
    architecture_.readonlypropagate = true;
    space_ = architecture_.getDefaultCodeSpace();
    types_ = std::make_unique<TypeResolver>(architecture_, job.language.ends_with(":windows"),
                                            job.types);
}

std::uint64_t Decompilation::read_pointer(std::uint64_t address) const {
    std::array<std::uint8_t, 8> bytes{};
    const auto size = std::min<std::size_t>(space_->getAddrSize(), bytes.size());
    if (!read_memory(job_, address, std::span(bytes).first(size)))
        return 0;
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < size; ++i)
        value = (value << 8u) | bytes[is_big_endian() ? i : size - 1 - i];
    return value;
}

// On 64-bit big-endian PowerPC a function symbol names a record that holds the address of
// the code and the value of the table-of-contents register.
void Decompilation::resolve_function_descriptor(std::uint64_t& address,
                                                std::uint64_t* table_of_contents) const {
    if (!job_.language.starts_with("PowerPC:BE:64"))
        return;
    const auto* region = find_region(job_, address);
    if (region == nullptr || region->executable)
        return;
    const auto code = read_pointer(address);
    const auto* target = find_region(job_, code);
    if (target == nullptr || !target->executable)
        return;
    if (table_of_contents != nullptr)
        *table_of_contents = read_pointer(address + 8);
    address = code;
}

void Decompilation::set_thumb(std::uint64_t address, std::uint64_t size) {
    architecture_.context->setVariableRegion("TMode", at(address),
                                             at(address + std::max<std::uint64_t>(size, 2)), 1);
}

void Decompilation::set_entry_register(const char* name, std::uint64_t value) {
    auto& context = *architecture_.context;
    const auto inherited = context.getTrackedSet(at(entry_));
    auto& tracked = context.createSet(at(entry_), at(entry_ + 1));
    tracked = inherited;
    ghidra::TrackedContext entry;
    entry.loc = architecture_.translate->getRegister(name);
    entry.val = value;
    tracked.push_back(entry);
}

void Decompilation::prepare_context() {
    if (job_.language.starts_with("ARM:")) {
        for (const auto& symbol : job_.symbols) {
            if (symbol.thumb && symbol.kind == SymbolKind::Function)
                set_thumb(symbol.address & ~1ull, symbol.size);
        }
        if (job_.thumb) {
            entry_ &= ~1ull;
            set_thumb(entry_, job_.size != 0 ? job_.size : 0x10000);
        }
    }
    std::uint64_t table_of_contents = 0;
    resolve_function_descriptor(entry_, &table_of_contents);
    // These calling conventions guarantee a register value on entry, and compiled code
    // derives the addresses of its global data from it.
    if (job_.language.starts_with("MIPS:"))
        set_entry_register("t9", entry_);
    if (job_.language.starts_with("PowerPC:LE:64"))
        set_entry_register("r12", entry_);
    if (table_of_contents != 0)
        set_entry_register("r2", table_of_contents);
}

void Decompilation::apply_prototype(ghidra::Funcdata& function,
                                    const ghidra::PrototypePieces& pieces) {
    auto complete = pieces;
    // 32-bit x86 returns every floating-point type at full precision in the same register. The
    // engine sees that by itself, but only when it is not told about a smaller type.
    const bool known_return =
        pieces.outtype != nullptr && !(job_.language.starts_with("x86:LE:32") &&
                                       pieces.outtype->getMetatype() == ghidra::TYPE_FLOAT);
    if (!known_return)
        complete.outtype = types_->undefined(space_->getAddrSize());
    try {
        function.getFuncProto().setPieces(complete);
        if (!known_return)
            function.getFuncProto().setOutputLock(false);
    } catch (const ghidra::LowlevelError&) {
        // Some types cannot be passed in this calling convention. Let the engine infer them.
        function.getFuncProto().clearInput();
        function.getFuncProto().setInputLock(false);
        function.getFuncProto().setOutputLock(false);
    }
}

// Returns whether the debug information changed what is known about the function. A program
// can declare many thousands of functions, so this happens only for the ones in use.
bool Decompilation::apply_debug_prototype(ghidra::Funcdata& function) {
    const auto declared = declared_.extract(function.getAddress().getOffset());
    return !declared.empty() && apply_debug_prototype(function, *declared.mapped());
}

bool Decompilation::apply_debug_prototype(ghidra::Funcdata& function, const Prototype& declared) {
    const auto pieces = types_->prototype(function.getName(), declared);
    if (!pieces)
        return false;
    apply_prototype(function, *pieces);
    return true;
}

// Compiler support routines with their own calling convention. The processor description
// replaces a call to one of them with its effect.
void Decompilation::apply_call_fixup(ghidra::Funcdata& function, const std::string& name) {
    static constexpr std::string_view thunk = "get_pc_thunk.";
    static const std::map<std::string_view, std::string> fixups{
        {"_alloca_probe", "alloca_probe"},
        {"_alloca_probe2", "alloca_probe"},
        {"__chkstk", "alloca_probe"},
        {"__chkstk2", "alloca_probe"},
        {"___chkstk_ms", "alloca_probe"},
        {"_chkstk", "alloca_probe"},
        {"_guard_dispatch_icall", "guard_dispatch_icall"},
        {"__security_check_cookie", "security_check_cookie"},
        {"@__security_check_cookie@4", "security_check_cookie"}};
    std::vector<std::string> candidates;
    if (const auto position = name.find(thunk); position != std::string::npos) {
        const auto register_name = name.substr(position + thunk.size());
        candidates = {"get_pc_thunk." + register_name, "get_pc_thunk_" + register_name};
    } else if (const auto found = fixups.find(name); found != fixups.end()) {
        candidates = {found->second};
    }
    for (const auto& candidate : candidates) {
        const auto id = architecture_.pcodeinjectlib->getPayloadId(
            ghidra::InjectPayload::CALLFIXUP_TYPE, candidate);
        if (id >= 0)
            return function.getFuncProto().setInjectId(id);
    }
}

ghidra::Funcdata& Decompilation::add_function(std::uint64_t address, const std::string& name) {
    if (auto* existing = globals().findFunction(at(address)))
        return *existing;
    auto& function = *globals().addFunction(at(address), name)->getFunction();
    // A shared library can call its own functions the way it calls those of others.
    const auto declared = declared_names_.find(name);
    const bool own = !declared_.contains(address) && declared != declared_names_.end() &&
                     declared->second != nullptr &&
                     apply_debug_prototype(function, *declared->second);
    if (const auto pieces = own ? std::nullopt : types_->library_prototype(name))
        apply_prototype(function, *pieces);
    if (is_known_never_returning(name))
        function.getFuncProto().setNoReturn(true);
    apply_call_fixup(function, name);
    return function;
}

void Decompilation::add_import_slot(std::uint64_t address, const std::string& name) {
    if (!import_slots_.emplace(address, name).second)
        return;
    // The external function has no address in this file, so give it one that nothing uses.
    if (external_address_ == 0) {
        std::uint64_t end = 0;
        for (const auto& region : job_.regions)
            end = std::max(end, region.address + region.memory_size);
        external_address_ = (end + 0x1fffff) & ~0xfffffull;
    }
    if (external_address_ >= space_->getHighest() - 16)
        return;
    (void)add_function(external_address_, name);
    globals().addExternalRef(at(address), at(external_address_), name);
    external_address_ += 16;
}

void Decompilation::add_symbols() {
    for (const auto& prototype : job_.prototypes)
        declared_.try_emplace(prototype.address, &prototype);
    std::string entry_name;
    std::map<std::uint64_t, const Symbol*> data;
    for (const auto& symbol : job_.symbols) {
        auto address = symbol.address;
        if (symbol.kind == SymbolKind::Function) {
            if (symbol.thumb)
                address &= ~1ull;
            resolve_function_descriptor(address, nullptr);
            const bool inside = job_.size != 0 && address > entry_ && address - entry_ < job_.size;
            if (inside || find_region(job_, address) == nullptr)
                continue;
            auto name = function_name(symbol.name);
            if (const auto declared = declared_.find(address); declared != declared_.end())
                // Overloads share a name here, which then says nothing.
                if (const auto [entry, added] = declared_names_.try_emplace(name, declared->second);
                    !added)
                    entry->second = nullptr;
            function_names_.try_emplace(address, std::move(name));
        } else if (symbol.kind == SymbolKind::Data) {
            data.try_emplace(address, &symbol);
        }
    }
    if (const auto found = function_names_.find(entry_); found != function_names_.end())
        entry_name = found->second;
    else
        entry_name = generated_name(entry_);
    function_names_.try_emplace(entry_, entry_name);
    function_ = &add_function(entry_, entry_name);
    // The file's own code decides how the selected function behaves, not its name.
    function_->getFuncProto().setNoReturn(false);
    (void)apply_debug_prototype(*function_);
    if (auto pieces = types_->prototype(entry_name, job_.return_type, job_.parameters))
        apply_prototype(*function_, *pieces);
    // A generated name says nothing. add_callee may find a better one.
    for (const auto& [address, name] : function_names_) {
        if (!name.empty() && name != generated_name(address))
            (void)add_function(address, name);
    }
    for (const auto& symbol : job_.symbols) {
        if (symbol.kind == SymbolKind::ImportedFunctionSlot)
            add_import_slot(symbol.address, import_name(symbol.name));
        else if (symbol.kind == SymbolKind::ImportedDataSlot &&
                 named_data_.insert(symbol.address).second)
            globals().addSymbol("PTR_" + import_name(symbol.name),
                                types_->undefined(space_->getAddrSize()), at(symbol.address), {});
    }
    std::uint64_t end = 0;
    for (const auto& [address, symbol] : data) {
        const auto* region = find_region(job_, address);
        if (symbol->size == 0 || symbol->name.empty() || address < end ||
            import_slots_.contains(address) || region == nullptr ||
            symbol->size > region->memory_size - (address - region->address))
            continue;
        if (!named_data_.insert(address).second)
            continue;
        end = address + symbol->size;
        globals().addSymbol(import_name(symbol->name), types_->undefined(symbol->size), at(address),
                            {});
    }
}

void Decompilation::analyze_flow() {
    const auto lookup = [](const std::map<std::uint64_t, std::string>& names,
                           std::uint64_t address) {
        const auto found = names.find(address);
        return found == names.end() ? nullptr : &found->second;
    };
    flow_ = std::make_unique<FlowAnalysis>(
        *architecture_.translate, architecture_.inst, space_, entry_, job_.size,
        FlowAnalysis::Names{
            .function =
                [this, lookup](std::uint64_t address) { return lookup(function_names_, address); },
            .import_slot =
                [this, lookup](std::uint64_t address) { return lookup(import_slots_, address); },
            .trap =
                [this](std::uint64_t address) {
                    std::array<std::uint8_t, 1> code{};
                    constexpr std::uint8_t int3 = 0xcc;
                    return job_.language.starts_with("x86:") && read_memory(job_, address, code) &&
                           code[0] == int3;
                }});
    for (const auto address : flow_->direct_callees())
        (void)add_callee(address);
    for (const auto address : flow_->final_calls())
        function_->getOverride().insertFlowOverride(at(address), ghidra::Override::CALL_RETURN);
}

// Names a function that the code uses. Returns false when it was known already.
bool Decompilation::add_callee(std::uint64_t address) {
    const auto* region = find_region(job_, address);
    if (region == nullptr || !region->executable)
        return false;
    if (auto* known = globals().findFunction(at(address)); known != nullptr) {
        const bool declared = apply_debug_prototype(*known);
        if (known == function_ || known->getFuncProto().isNoReturn() ||
            !flow_->never_returns(address))
            return declared;
        known->getFuncProto().setNoReturn(true);
        return true;
    }
    const auto* import = flow_->import_behind(address);
    auto& callee = add_function(address, import != nullptr ? *import : generated_name(address));
    (void)apply_debug_prototype(callee);
    if (flow_->never_returns(address))
        callee.getFuncProto().setNoReturn(true);
    // "mov ebx, [esp]; ret" is how 32-bit x86 code learns its own address, also when stripped.
    std::array<std::uint8_t, 4> code{};
    if (job_.language.starts_with("x86:LE:32") && read_memory(job_, address, code) &&
        code[0] == 0x8b && (code[1] & 0xc7u) == 0x04 && code[2] == 0x24 && code[3] == 0xc3) {
        static constexpr std::array<std::string_view, 8> registers{"ax", "cx", "dx", "bx",
                                                                   "",   "bp", "si", "di"};
        const auto index = static_cast<std::size_t>((code[1] >> 3u) & 7u);
        if (!registers[index].empty())
            apply_call_fixup(callee, "__x86.get_pc_thunk." + std::string(registers[index]));
    }
    return true;
}

std::string Decompilation::string_literal(std::uint64_t address, std::size_t& size) const {
    constexpr std::size_t maximum = 2048;
    constexpr std::size_t shown = 200;
    constexpr std::size_t minimum = 3;
    const auto* region = find_region(job_, address);
    if (region == nullptr || region->writable || address - region->address >= region->file_size)
        return {};
    const auto available =
        std::min<std::uint64_t>(region->file_size - (address - region->address), maximum);
    const auto bytes =
        std::string_view(job_.image)
            .substr(static_cast<std::size_t>(region->file_offset + (address - region->address)),
                    static_cast<std::size_t>(available));
    const auto end = bytes.find('\0');
    if (end == std::string_view::npos || end < minimum)
        return {};
    std::string literal = "\"";
    for (const char c : bytes.substr(0, end)) {
        switch (c) {
        case '\n':
            literal += "\\n";
            break;
        case '\t':
            literal += "\\t";
            break;
        case '\r':
            literal += "\\r";
            break;
        case '\x1b':
            literal += "\\x1b";
            break;
        case '"':
            literal += "\\\"";
            break;
        case '\\':
            literal += "\\\\";
            break;
        default:
            if (static_cast<unsigned char>(c) < 0x20 || static_cast<unsigned char>(c) >= 0x7f)
                return {};
            literal += c;
        }
        if (literal.size() > shown) {
            literal += "...";
            break;
        }
    }
    size = end + 1;
    return literal + '"';
}

// Gives a global variable without a symbol the name that Ghidra's own interface uses.
bool Decompilation::name_data(std::uint64_t address, std::uint64_t size) {
    const auto* region = find_region(job_, address);
    if (region == nullptr || !region->writable || import_slots_.contains(address) ||
        named_data_.contains(address) || size > region->memory_size - (address - region->address) ||
        globals().queryContainer(at(address), 1, ghidra::Address()) != nullptr)
        return false;
    const auto next = named_data_.upper_bound(address);
    if (next != named_data_.end())
        size = std::min(size, *next - address);
    globals().addSymbol(std::format("DAT_{:X}", address), types_->undefined(size), at(address), {});
    named_data_.insert(address);
    return true;
}

// A finished pass shows calls behind jump tables, and which constants the code uses. Those
// that point at text in read-only memory become symbols named after the text, so that the
// next pass prints it. Returns whether another pass would give a better result.
bool Decompilation::learn_from_result() {
    bool learned = false;
    for (int i = 0; i < function_->numCalls(); ++i) {
        const auto& target = function_->getCallSpecs(i)->getEntryAddress();
        if (!target.isInvalid() && target.getSpace() == space_ && add_callee(target.getOffset()))
            learned = true;
    }
    for (auto node = function_->beginLoc(space_); node != function_->endLoc(space_); ++node) {
        if (name_data((*node)->getOffset(), static_cast<std::uint64_t>((*node)->getSize())))
            learned = true;
    }
    std::set<std::uint64_t> candidates;
    auto* constants = architecture_.getConstantSpace();
    const auto pointer_size = static_cast<ghidra::int4>(space_->getAddrSize());
    for (auto node = function_->beginLoc(constants); node != function_->endLoc(constants); ++node) {
        if ((*node)->getSize() == pointer_size && !(*node)->hasNoDescend())
            candidates.insert((*node)->getOffset());
    }
    std::uint64_t end = 0;
    for (const auto address : candidates) {
        if (function_names_.contains(address)) {
            if (add_callee(address))
                learned = true;
            continue;
        }
        std::size_t size = 0;
        if (address < end || named_data_.contains(address) ||
            globals().queryContainer(at(address), 1, ghidra::Address()) != nullptr)
            continue;
        const auto literal = string_literal(address, size);
        if (literal.empty()) {
            // Lower values are more often plain numbers than addresses.
            constexpr std::uint64_t lowest_likely_address = 0x10000;
            if (address >= lowest_likely_address && name_data(address, 1))
                learned = true;
            continue;
        }
        // The end of a longer string can be a constant too. The two symbols may not overlap.
        const auto next = candidates.upper_bound(address);
        if (next != candidates.end() && *next < address + size)
            size = static_cast<std::size_t>(*next - address);
        globals().addSymbol(literal,
                            architecture_.types->getTypeArray(static_cast<ghidra::int4>(size),
                                                              architecture_.types->getTypeChar(1)),
                            at(address), {});
        named_data_.insert(address);
        end = address + size;
        learned = true;
    }
    return learned;
}

void Decompilation::decompile_once() {
    constexpr std::uint64_t unknown_size_limit = 100'000;
    constexpr std::uint64_t instruction_margin = 8192;
    architecture_.max_instructions = static_cast<ghidra::uint4>(std::min<std::uint64_t>(
        job_.size != 0 ? job_.size + instruction_margin : unknown_size_limit, UINT32_MAX));
    const auto start = [&](bool bounded) {
        architecture_.clearAnalysis(function_);
        auto& action = *architecture_.allacts.getCurrent();
        action.reset(*function_);
        if (bounded)
            function_->followFlow(at(entry_), at(entry_ + job_.size - 1));
        if (action.perform(*function_) < 0)
            throw std::runtime_error("The engine stopped before it finished");
    };
    if (job_.size == 0)
        return start(false);
    try {
        start(true);
    } catch (const ghidra::LowlevelError&) {
        // Compilers move rarely used parts of a function outside its symbol range.
        start(false);
    }
}

std::vector<Line> Decompilation::run() {
    prepare_context();
    const auto* region = find_region(job_, entry_);
    if (region == nullptr || !region->executable)
        throw std::runtime_error("The address is not in executable memory");
    add_symbols();
    analyze_flow();
    decompile_once();
    constexpr int maximum_extra_passes = 3;
    for (int pass = 0; pass < maximum_extra_passes && learn_from_result(); ++pass)
        decompile_once();
    auto& recorder = record_lines(architecture_);
    architecture_.print->setIndentIncrement(4);
    architecture_.print->setMaxLineSize(110);
    architecture_.print->docFunction(function_);
    return recorder.take_lines();
}

} // namespace

std::vector<Line> decompile(const Job& job, const std::string& language_directory) {
    try {
        // The architecture needs the library's printers and languages when it is constructed.
        ghidra::startDecompilerLibrary(nullptr, {language_directory});
        return Decompilation(job).run();
    } catch (const ghidra::LowlevelError& error) {
        throw std::runtime_error(error.explain);
    } catch (const ghidra::DecoderError& error) {
        throw std::runtime_error(error.explain);
    }
}

} // namespace ghidra_engine
