#include <peelf/application/sessions/binary_model.hpp>
#include <peelf/foundation/format_hex.hpp>
#include <peelf/storage/paths.hpp>
#include <peelf/symbols/discovery/debug_symbols.hpp>
#include <peelf/symbols/demangle/demangle.hpp>
#include <peelf/symbols/dwarf/dwarf.hpp>

#include <algorithm>
#include <format>
#include <iterator>
#include <unordered_set>
#include <utility>

namespace viewer {

    std::string BinaryModel::current_debug_symbol_key() const {
        if (is_live_process()) {
            if (const peelf::ModuleInfo* mod = active_module()) {
                if (!mod->path.empty()) {
                    return peelf::storage::record_path(mod->path).bytes;
                }
                if (!mod->name.empty()) {
                    return mod->name;
                }
                return peelf::format_hex(mod->base_address);
            }
        }
        if (container_info_.is_universal_container && !file_info_.path.empty()) {
            return std::format("{}#slice{}", file_info_.path, active_slice_index_);
        }
        return file_info_.path;
    }

    void BinaryModel::store_debug_symbol_result_for_key(const std::string& key,
                                                        const DebugSymbolLoadResult& result) {
        if (key.empty() || result.status != DebugSymbolLoadStatus::Loaded) {
            return;
        }
        if (!result.symbols.empty()) {
            const std::vector<DebugSymbol> rebased =
                (image_ != nullptr && image_->image_base() != 0)
                    ? rebase_debug_symbols(result.symbols, image_->image_base())
                    : result.symbols;
            auto& stored = debug_symbols_by_key_[key];
            stored.insert(stored.end(), rebased.begin(), rebased.end());
        }
        if (!result.types.empty()) {
            auto& stored_types = debug_types_by_key_[key];
            stored_types.insert(stored_types.end(), result.types.begin(), result.types.end());
            std::ranges::sort(stored_types, [](const DataTypeRecord& a, const DataTypeRecord& b) {
                if (a.name != b.name) return a.name < b.name;
                return a.members.size() > b.members.size();
            });
            stored_types.erase(
                std::ranges::unique(stored_types, [](const DataTypeRecord& a, const DataTypeRecord& b) {
                    return a.name == b.name && a.size == b.size;
                }).begin(),
                stored_types.end());
        }
        if (!result.function_variables.empty()) {
            auto& stored_functions = debug_functions_by_key_[key];
            stored_functions.insert(stored_functions.end(), result.function_variables.begin(),
                                    result.function_variables.end());
        }
        if (!result.lines.empty()) {
            const std::vector<SourceLineMapping> rebased_lines =
                (image_ != nullptr && image_->image_base() != 0)
                    ? rebase_source_lines(result.lines, image_->image_base())
                    : result.lines;
            auto& stored_lines = source_lines_by_key_[key];
            stored_lines.insert(stored_lines.end(), rebased_lines.begin(), rebased_lines.end());
        }
    }

    bool BinaryModel::auto_load_debug_info_for_current_image(const std::filesystem::path& image_path) {
        if (!image_) {
            return false;
        }
        const std::string key = current_debug_symbol_key();
        if (key.empty() || auto_loaded_debug_keys_.contains(key)) {
            return false;
        }
        auto_loaded_debug_keys_.insert(key);

        bool loaded_any = false;
        const auto absorb = [&](const DebugSymbolLoadResult& res) {
            if (res.status == DebugSymbolLoadStatus::Loaded &&
                res.identity == peelf::IdentityVerdict::Verified &&
                (!res.symbols.empty() || !res.types.empty() || !res.lines.empty())) {
                store_debug_symbol_result_for_key(key, res);
                loaded_any = true;
            }
        };

        if (is_live_process()) {
            // Live mapped modules do not map non-SHF_ALLOC `.debug_*` or `.gnu_debuglink` sections into RAM,
            // so inspect the backing on-disk ELF/PE image when available and rebase onto `image_->image_base()`.
            std::unique_ptr<peelf::IBinaryImage> disk_image;
            if (!live_backing_file_bytes_.empty()) {
                peelf::BinaryOpenOptions open_opts{};
                if (image_->architecture() != peelf::Architecture::Unknown) {
                    open_opts.preferred_architecture = image_->architecture();
                }
                auto parsed_disk = peelf::parse_image(live_backing_file_bytes_, open_opts);
                if (!parsed_disk && open_opts.preferred_architecture.has_value()) {
                    parsed_disk = peelf::parse_image(live_backing_file_bytes_);
                }
                if (parsed_disk) {
                    disk_image = std::move(*parsed_disk);
                }
            }
            const peelf::IBinaryImage& metadata_source = disk_image ? *disk_image : *image_;
            if (disk_image && peelf::has_embedded_dwarf(*disk_image)) {
                absorb(load_dwarf_debug_symbols_from_image(
                    *disk_image, live_backing_file_bytes_, *image_,
                    peelf::storage::path_label(image_path).text));
            }
            if (!image_path.empty()) {
                if (const auto sidecar = find_local_elf_debug_file(metadata_source, image_path)) {
                    absorb(load_dwarf_debug_symbols(*sidecar, *image_));
                }
                if (const auto pdb = find_local_codeview_pdb(*image_, image_path)) {
                    absorb(load_pdb_debug_symbols(*pdb, *image_));
                }
            }
        } else {
            if (peelf::has_embedded_dwarf(*image_) && !bytes_.empty()) {
                absorb(load_dwarf_debug_symbols_from_image(
                    *image_, bytes_, *image_, peelf::storage::path_label(image_path).text));
            }
            if (!image_path.empty()) {
                if (const auto pdb = find_local_codeview_pdb(*image_, image_path))
                    absorb(load_pdb_debug_symbols(*pdb, *image_));
                if (const auto sidecar = find_local_elf_debug_file(*image_, image_path)) {
                    absorb(load_dwarf_debug_symbols(*sidecar, *image_));
                }
            }
        }

        return loaded_any;
    }

    void BinaryModel::rebuild_symbol_index() {
        active_debug_types_.clear();
        active_source_lines_.clear();
        rtti_report_ = {};
        if (!image_) {
            symbol_index_ = {};
            function_index_ = {};
            refresh_runtime_and_handlers();
            return;
        }
        symbol_index_ = SymbolIndex::build(*image_);
        const std::string key = current_debug_symbol_key();
        if (!key.empty()) {
            const auto it = debug_symbols_by_key_.find(key);
            if (it != debug_symbols_by_key_.end() && !it->second.empty()) {
                const std::vector<DebugSymbol> rebased =
                    image_->image_base() != 0
                        ? rebase_debug_symbols(it->second, image_->image_base())
                        : it->second;
                symbol_index_.add_debug_symbols(*image_, rebased);
            }
            if (const auto tit = debug_types_by_key_.find(key); tit != debug_types_by_key_.end()) {
                active_debug_types_ = tit->second;
            }
            if (const auto functions = debug_functions_by_key_.find(key);
                functions != debug_functions_by_key_.end() && image_->image_base() != 0) {
                rebase_debug_functions(functions->second, image_->image_base());
            }
            if (const auto lit = source_lines_by_key_.find(key); lit != source_lines_by_key_.end()) {
                active_source_lines_ =
                    image_->image_base() != 0
                        ? rebase_source_lines(lit->second, image_->image_base())
                        : lit->second;
                std::ranges::sort(active_source_lines_, [](const SourceLineMapping& a, const SourceLineMapping& b) {
                    if (a.virtual_address != b.virtual_address) {
                        return a.virtual_address < b.virtual_address;
                    }
                    return a.line < b.line;
                });
            }
        }

        // Recover C++ RTTI hierarchies and virtual method tables, enriching unnamed
        // virtual method slots, SymbolIndex discovery, and synthesized vftable structs.
        rtti_report_ = peelf::recover_rtti_and_vtables(*image_);
        const std::uint32_t ptr_size = image_->is_64bit() ? 8u : 4u;
        std::unordered_set<std::string> known_type_names;
        known_type_names.reserve(active_debug_types_.size() + custom_types_.size() + rtti_report_.classes.size());
        for (const DataTypeRecord& dt : active_debug_types_) known_type_names.insert(dt.name);
        for (const DataTypeRecord& dt : custom_types_) known_type_names.insert(dt.name);
        const auto type_name_exists = [&known_type_names](const std::string& candidate) -> bool {
            return !known_type_names.insert(candidate).second;
        };
        const auto make_vtable_struct_name =
            [](std::string_view class_name, const peelf::RecoveredVtable& vt, std::size_t vt_idx) -> std::string {
            if (vt_idx == 0u && vt.subobject_offset == 0) {
                return std::format("{}::vftable", class_name);
            }
            if (vt.subobject_offset > 0) {
                return std::format("{}::sub_{:X}_vftable",
                                   class_name,
                                   static_cast<std::uint64_t>(vt.subobject_offset));
            }
            if (vt.subobject_offset < 0) {
                const std::uint64_t mag =
                    static_cast<std::uint64_t>(-(vt.subobject_offset + 1)) + 1u;
                return std::format("{}::sub_neg_{:X}_vftable", class_name, mag);
            }
            return std::format("{}::vftable_{}", class_name, vt_idx);
        };
        const auto synthesize_vtable_struct =
            [&](std::string struct_name, const peelf::RecoveredVtable& vt) {
                if (struct_name.empty() || vt.slots.empty() || type_name_exists(struct_name)) {
                    return;
                }
                DataTypeRecord rec;
                rec.is_union = false;
                rec.name = std::move(struct_name);
                rec.size = static_cast<std::uint64_t>(vt.slots.size()) * ptr_size;
                rec.members.reserve(vt.slots.size());
                for (const peelf::VtableMethodSlot& slot : vt.slots) {
                    DataMember member;
                    member.name = std::format("vfunc_{}", slot.slot_index);
                    member.type = "void*";
                    member.offset = static_cast<std::uint64_t>(slot.slot_index) * ptr_size;
                    member.size = ptr_size;
                    rec.members.push_back(std::move(member));
                }
                active_debug_types_.push_back(std::move(rec));
            };

        for (peelf::RecoveredClassRecord& cls : rtti_report_.classes) {
            for (std::size_t vt_idx = 0; vt_idx < cls.vtables.size(); ++vt_idx) {
                peelf::RecoveredVtable& vt = cls.vtables[vt_idx];
                const std::string vt_name =
                    make_vtable_struct_name(cls.demangled_name, vt, vt_idx);

                if (vt.vtable_va != 0u) {
                    SymbolRecord vt_sym;
                    vt_sym.name = vt_name;
                    vt_sym.demangled_name = vt_name;
                    vt_sym.virtual_address = vt.vtable_va;
                    vt_sym.file_offset = vt.vtable_file_offset;
                    vt_sym.size = static_cast<std::uint64_t>(vt.slots.size()) * ptr_size;
                    vt_sym.source = SymbolSource::DebugSymbol;
                    vt_sym.function = false;
                    vt_sym.heuristic_discovered = true;
                    symbol_index_.add_discovered_symbol(std::move(vt_sym));
                }

                for (peelf::VtableMethodSlot& slot : vt.slots) {
                    if (slot.is_pure_virtual || slot.target_va == 0u) {
                        continue;
                    }
                    if (slot.resolved_symbol_name.empty()) {
                        if (const SymbolRecord* exact =
                                symbol_index_.find_exact_address(slot.target_va);
                            exact != nullptr) {
                            slot.resolved_symbol_name = exact->display_name(true);
                        }
                    }
                    if (slot.resolved_symbol_name.empty() && !slot.synthesized_name.empty()) {
                        SymbolRecord fn_sym;
                        fn_sym.name = slot.synthesized_name;
                        fn_sym.demangled_name = slot.synthesized_name;
                        fn_sym.virtual_address = slot.target_va;
                        fn_sym.file_offset =
                            image_->virtual_address_to_file_offset(slot.target_va);
                        fn_sym.source = SymbolSource::DebugSymbol;
                        fn_sym.function = true;
                        fn_sym.heuristic_discovered = true;
                        symbol_index_.add_discovered_symbol(std::move(fn_sym));
                    }
                }

                synthesize_vtable_struct(vt_name, vt);
            }
        }

        for (peelf::RecoveredVtable& vt : rtti_report_.orphan_vtables) {
            const std::string orphan_name = std::format("Orphan_0x{:X}::vftable", vt.vtable_va);
            if (vt.vtable_va != 0u) {
                SymbolRecord vt_sym;
                vt_sym.name = orphan_name;
                vt_sym.demangled_name = orphan_name;
                vt_sym.virtual_address = vt.vtable_va;
                vt_sym.file_offset = vt.vtable_file_offset;
                vt_sym.size = static_cast<std::uint64_t>(vt.slots.size()) * ptr_size;
                vt_sym.source = SymbolSource::DebugSymbol;
                vt_sym.function = false;
                vt_sym.heuristic_discovered = true;
                symbol_index_.add_discovered_symbol(std::move(vt_sym));
            }
            for (peelf::VtableMethodSlot& slot : vt.slots) {
                if (slot.is_pure_virtual || slot.target_va == 0u) {
                    continue;
                }
                if (slot.resolved_symbol_name.empty()) {
                    if (const SymbolRecord* exact =
                            symbol_index_.find_exact_address(slot.target_va);
                        exact != nullptr) {
                        slot.resolved_symbol_name = exact->display_name(true);
                    }
                }
                if (slot.resolved_symbol_name.empty() && !slot.synthesized_name.empty()) {
                    SymbolRecord fn_sym;
                    fn_sym.name = slot.synthesized_name;
                    fn_sym.demangled_name = slot.synthesized_name;
                    fn_sym.virtual_address = slot.target_va;
                    fn_sym.file_offset =
                        image_->virtual_address_to_file_offset(slot.target_va);
                    fn_sym.source = SymbolSource::DebugSymbol;
                    fn_sym.function = true;
                    fn_sym.heuristic_discovered = true;
                    symbol_index_.add_discovered_symbol(std::move(fn_sym));
                }
            }
            synthesize_vtable_struct(orphan_name, vt);
        }

        function_index_ = FunctionIndex::discover(
            *image_,
            symbol_index_,
            analysis_image_bytes(),
            analysis_thumb_mode_);

        for (const FunctionEntry& fn : function_index_.entries()) {
            if (fn.virtual_address == 0) {
                continue;
            }
            const SymbolRecord* existing = symbol_index_.find_containing_address(fn.virtual_address);
            if (existing != nullptr && existing->virtual_address == fn.virtual_address) {
                continue;
            }
            SymbolRecord rec;
            rec.name = fn.name;
            rec.virtual_address = fn.virtual_address;
            rec.file_offset = fn.file_offset
                ? fn.file_offset
                : image_->virtual_address_to_file_offset(fn.virtual_address);
            rec.size = fn.size;
            rec.source = SymbolSource::DebugSymbol;
            rec.function = true;
            rec.heuristic_discovered = true;
            symbol_index_.add_discovered_symbol(std::move(rec));
        }

        refresh_runtime_and_handlers();
    }

    void BinaryModel::set_analysis_thumb_mode(bool thumb_mode) {
        if (analysis_thumb_mode_ == thumb_mode) {
            return;
        }
        analysis_thumb_mode_ = thumb_mode;
        if (image_ != nullptr) {
            rebuild_symbol_index();
        }
    }

    std::string BinaryModel::resolve_address_symbol(std::uint64_t virtual_address) const {
        if (virtual_address == 0) {
            return {};
        }

        std::string module_prefix;
        if (is_live_process()) {
            if (const peelf::ModuleInfo* act = active_module()) {
                if (virtual_address >= act->base_address &&
                    virtual_address < act->base_address + std::max<std::uint64_t>(act->size, live_window_size_)) {
                    module_prefix = !act->name.empty() ? act->name : act->path.filename().string();
                }
            }
        }

        if (const SymbolRecord* sym = symbol_index_.find_containing_address(virtual_address);
            sym != nullptr && sym->virtual_address.has_value()) {
            const std::uint64_t delta = virtual_address - *sym->virtual_address;
            const std::uint64_t limit = sym->size != 0 ? sym->size : 0x4000u;
            if (delta == 0 || delta < limit) {
                const std::string& sname = sym->display_name(demangle_symbols_);
                std::string label = module_prefix.empty() ? sname : (module_prefix + "!" + sname);
                if (delta != 0) {
                    label += "+" + peelf::format_hex(delta);
                }
                return label;
            }
        }

        if (const auto match = find_module_symbol(module_symbols_, virtual_address)) {
            return match->label(demangle_symbols_);
        }

        if (is_live_process()) {
            for (const peelf::ModuleInfo& mod : modules_) {
                if (virtual_address >= mod.base_address &&
                    virtual_address < mod.base_address + std::max<std::uint64_t>(mod.size, 1u)) {
                    const std::string mname = !mod.name.empty()
                        ? mod.name
                        : (!mod.path.empty() ? mod.path.filename().string() : "module");
                    const std::uint64_t rva = virtual_address - mod.base_address;
                    return rva == 0 ? mname : (mname + "+" + peelf::format_hex(rva));
                }
            }
        }

        return {};
    }

    peelf::Observed<ResolvedSymbolInfo> BinaryModel::resolve_symbol_with_provenance(
        std::uint64_t virtual_address) const {
        const peelf::CaptureStamp& base_stamp =
            is_live_process() ? memory_map_stamp_ : static_image_stamp_;
        const peelf::ProvenanceTag base_tag =
            is_crash_dump() ? peelf::ProvenanceTag::CrashDump
                            : (is_live_process() ? peelf::ProvenanceTag::LiveMemory
                                                 : peelf::ProvenanceTag::DiskFile);
        if (virtual_address == 0) {
            return peelf::Observed<ResolvedSymbolInfo>::unavailable(
                base_tag,
                "Virtual address 0x0 does not correspond to a resolved symbol",
                base_stamp);
        }

        std::string module_prefix;
        if (is_live_process()) {
            if (const peelf::ModuleInfo* act = active_module()) {
                if (virtual_address >= act->base_address &&
                    virtual_address < act->base_address + std::max<std::uint64_t>(act->size, live_window_size_)) {
                    module_prefix = !act->name.empty() ? act->name : act->path.filename().string();
                }
            }
        }

        const peelf::ProvenanceTag live_tag =
            is_crash_dump() ? peelf::ProvenanceTag::CrashDump : peelf::ProvenanceTag::LiveMemory;

        if (const SymbolRecord* sym = symbol_index_.find_containing_address(virtual_address);
            sym != nullptr && sym->virtual_address.has_value()) {
            const std::uint64_t delta = virtual_address - *sym->virtual_address;
            const std::uint64_t limit = sym->size != 0 ? sym->size : 0x4000u;
            if (delta == 0 || delta < limit) {
                const std::string& sname = sym->display_name(demangle_symbols_);
                std::string label = module_prefix.empty() ? sname : (module_prefix + "!" + sname);
                if (delta != 0) {
                    label += "+" + peelf::format_hex(delta);
                }

                ResolvedSymbolInfo info;
                info.display_label = std::move(label);
                info.symbol_name = sname;
                info.module_name = module_prefix;
                info.source = sym->source;
                info.symbol_va = *sym->virtual_address;
                info.offset = delta;
                info.heuristic_discovered = sym->heuristic_discovered;
                info.backing_identity_verified = backing_identity_status_.verified();

                peelf::ProvenanceTag primary_tag = peelf::ProvenanceTag::DiskFile;
                std::vector<peelf::Evidence> evidence;
                if (sym->heuristic_discovered) {
                    primary_tag = peelf::ProvenanceTag::HeuristicInference;
                    evidence.push_back(peelf::Evidence{
                        .tag = peelf::ProvenanceTag::HeuristicInference,
                        .source = "symbol_index_heuristic",
                        .detail = "Heuristically discovered function boundary (prologue/call-target scan)",
                        .virtual_address = *sym->virtual_address,
                    });
                } else if (sym->source == SymbolSource::DebugSymbol) {
                    primary_tag = peelf::ProvenanceTag::DebugSymbols;
                    evidence.push_back(peelf::Evidence{
                        .tag = peelf::ProvenanceTag::DebugSymbols,
                        .source = "dwarf_pdb_symbols",
                        .detail = "Resolved from DWARF/PDB debug symbol table",
                        .virtual_address = *sym->virtual_address,
                    });
                } else {
                    const bool from_disk = !is_live_process() || !live_backing_file_bytes_.empty();
                    primary_tag = from_disk ? peelf::ProvenanceTag::DiskFile : live_tag;
                    evidence.push_back(peelf::Evidence{
                        .tag = primary_tag,
                        .source = from_disk ? "disk_symbol_table" : "mapped_symbol_table",
                        .detail = from_disk
                                      ? "Resolved from on-disk PE/ELF symbol/export table"
                                      : "Resolved from mapped module symbol/export table",
                        .virtual_address = *sym->virtual_address,
                    });
                }

                if (is_live_process()) {
                    evidence.push_back(peelf::Evidence{
                        .tag = live_tag,
                        .source = "live_module_rebase",
                        .detail = "Rebased to live module load address",
                        .virtual_address = virtual_address,
                    });
                }

                if (backing_identity_status_.mismatched()) {
                    return peelf::Observed<ResolvedSymbolInfo>::partial(
                        std::move(info),
                        primary_tag,
                        backing_identity_status_.summary,
                        base_stamp,
                        std::move(evidence));
                }

                peelf::Observed<ResolvedSymbolInfo> out;
                out.value = std::move(info);
                out.provenance = primary_tag;
                out.availability = base_stamp.availability;
                out.stamp = base_stamp;
                out.evidence = std::move(evidence);
                if (base_stamp.availability == peelf::CaptureAvailability::Stale) {
                    out.note = "Underlying module map capture is stale relative to newer process activity";
                }
                return out;
            }
        }

        if (const FunctionEntry* fn = function_index_.find_containing(virtual_address);
            fn != nullptr && fn->virtual_address != 0u) {
            const std::uint64_t delta = virtual_address - fn->virtual_address;
            const std::string& sname = fn->display_name(demangle_symbols_);
            std::string label = module_prefix.empty() ? sname : (module_prefix + "!" + sname);
            if (delta != 0u) {
                label += "+" + peelf::format_hex(delta);
            }

            const bool is_heuristic = (fn->origin == FunctionOrigin::CallTargetDiscovery);
            ResolvedSymbolInfo info;
            info.display_label = std::move(label);
            info.symbol_name = sname;
            info.module_name = module_prefix;
            info.source = SymbolSource::ImageSymbol;
            info.symbol_va = fn->virtual_address;
            info.offset = delta;
            info.heuristic_discovered = is_heuristic;
            info.backing_identity_verified = backing_identity_status_.verified();

            const peelf::ProvenanceTag primary_tag = is_heuristic
                ? peelf::ProvenanceTag::HeuristicInference
                : (!is_live_process() || !live_backing_file_bytes_.empty()
                       ? peelf::ProvenanceTag::DiskFile
                       : live_tag);
            std::vector<peelf::Evidence> evidence;
            evidence.push_back(peelf::Evidence{
                .tag = primary_tag,
                .source = is_heuristic ? "function_index_call_target" : "function_index",
                .detail = std::string(to_string(fn->origin)),
                .virtual_address = fn->virtual_address,
            });
            if (is_live_process()) {
                evidence.push_back(peelf::Evidence{
                    .tag = live_tag,
                    .source = "live_module_rebase",
                    .detail = "Rebased to live module load address",
                    .virtual_address = virtual_address,
                });
            }
            if (backing_identity_status_.mismatched()) {
                return peelf::Observed<ResolvedSymbolInfo>::partial(
                    std::move(info),
                    primary_tag,
                    backing_identity_status_.summary,
                    base_stamp,
                    std::move(evidence));
            }
            peelf::Observed<ResolvedSymbolInfo> out;
            out.value = std::move(info);
            out.provenance = primary_tag;
            out.availability = base_stamp.availability;
            out.stamp = base_stamp;
            out.evidence = std::move(evidence);
            if (base_stamp.availability == peelf::CaptureAvailability::Stale) {
                out.note = "Underlying module map capture is stale relative to newer process activity";
            }
            return out;
        }

        if (const auto match = find_module_symbol(module_symbols_, virtual_address)) {
            peelf::Observed<ResolvedSymbolInfo> out;
            out.value = ResolvedSymbolInfo{
                .display_label = match->label(demangle_symbols_),
                .symbol_name = demangle_symbols_ ? peelf::demangle_or_raw(match->symbol->name)
                                                 : match->symbol->name,
                .module_name = match->module->name,
                .source = SymbolSource::DebugSymbol,
                .symbol_va = match->symbol->virtual_address,
                .offset = match->offset,
            };
            out.provenance = peelf::ProvenanceTag::DebugSymbols;
            out.availability = base_stamp.availability;
            out.stamp = base_stamp;
            out.evidence = {peelf::Evidence{
                .tag = peelf::ProvenanceTag::DebugSymbols,
                .source = "symbol_server",
                .detail = "Resolved from a debug file whose identity matches this module",
                .virtual_address = match->symbol->virtual_address,
            }};
            return out;
        }

        if (is_live_process()) {
            for (const peelf::ModuleInfo& mod : modules_) {
                if (virtual_address >= mod.base_address &&
                    virtual_address < mod.base_address + std::max<std::uint64_t>(mod.size, 1u)) {
                    const std::string mname = !mod.name.empty()
                        ? mod.name
                        : (!mod.path.empty() ? mod.path.filename().string() : "module");
                    const std::uint64_t rva = virtual_address - mod.base_address;
                    ResolvedSymbolInfo info;
                    info.display_label = rva == 0 ? mname : (mname + "+" + peelf::format_hex(rva));
                    info.symbol_name = {};
                    info.module_name = mname;
                    info.symbol_va = mod.base_address;
                    info.offset = rva;
                    info.backing_identity_verified = backing_identity_status_.verified();

                    const peelf::ProvenanceTag mod_tag = is_crash_dump()
                        ? peelf::ProvenanceTag::CrashDump
                        : peelf::ProvenanceTag::ProcOrOsApi;
                    return peelf::Observed<ResolvedSymbolInfo>::partial(
                        std::move(info),
                        mod_tag,
                        "No symbol table entry covers this virtual address",
                        base_stamp,
                        {peelf::Evidence{
                            .tag = mod_tag,
                            .source = "module_map",
                            .detail = "Module base offset only (no matching symbol record)",
                            .virtual_address = virtual_address,
                        }});
                }
            }
        }

        return peelf::Observed<ResolvedSymbolInfo>::unavailable(
            base_tag,
            "No symbol or mapped module covers this virtual address",
            base_stamp);
    }

    std::span<const DebugFunctionVariableSet> BinaryModel::debug_functions() const {
        const auto found = debug_functions_by_key_.find(current_debug_symbol_key());
        return image_ == nullptr || found == debug_functions_by_key_.end()
                   ? std::span<const DebugFunctionVariableSet>{}
                   : found->second;
    }

    void BinaryModel::add_debug_symbols(std::span<const DebugSymbol> symbols) {
        if (!image_ || symbols.empty()) {
            return;
        }
        const std::vector<DebugSymbol> rebased =
            image_->image_base() != 0
                ? rebase_debug_symbols(symbols, image_->image_base())
                : std::vector<DebugSymbol>(symbols.begin(), symbols.end());

        const std::string key = current_debug_symbol_key();
        if (!key.empty()) {
            auto& stored = debug_symbols_by_key_[key];
            stored.insert(stored.end(), rebased.begin(), rebased.end());
        }
        rebuild_symbol_index();
    }

    void BinaryModel::apply_debug_symbol_result(const DebugSymbolLoadResult& result) {
        if (!image_ || result.status != DebugSymbolLoadStatus::Loaded) {
            return;
        }
        const std::string key = current_debug_symbol_key();
        if (!key.empty()) {
            store_debug_symbol_result_for_key(key, result);
        }
        rebuild_symbol_index();
    }

    std::vector<ModuleSymbolTarget> BinaryModel::symbol_download_targets(SymbolScope scope) {
        if (is_live_process()) {
            auto targets = symbol_targets(*session_, modules_, regions_, threads_, scope);
            // The module on screen is always wanted, also when no thread is running in it.
            const auto* shown = active_module();
            if (shown != nullptr && !std::ranges::contains(targets, shown->base_address,
                                                           &ModuleSymbolTarget::base_address)) {
                targets.push_back(
                    {.name = shown->name,
                     .identity = peelf::captured_module_identity(*session_, *shown, regions_),
                     .base_address = shown->base_address,
                     .size = shown->size});
            }
            return targets;
        }
        if (!image_) {
            return {};
        }
        std::uint64_t size = 0;
        for (const peelf::Section& section : image_->sections()) {
            if (section.virtual_address >= image_->image_base()) {
                size = std::max(size, section.virtual_address - image_->image_base() +
                                          section.virtual_size);
            }
        }
        return {{.name = peelf::storage::path_label(
                             peelf::storage::selected_path(file_info_.path).filename())
                             .text,
                 .identity = peelf::extract_image_identity(*image_),
                 .base_address = image_->image_base(),
                 .size = size}};
    }

    void BinaryModel::apply_module_symbols(std::vector<ModuleSymbols> found) {
        // The user may have opened something else since the download began, and another program
        // is often loaded at the same address.
        const auto is_current = [this](const ModuleSymbols& module) {
            if (!is_live_process()) {
                return image_ != nullptr && module.base_address == image_->image_base() &&
                       module.identity == peelf::extract_image_identity(*image_);
            }
            const auto known = std::ranges::find_if(modules_, [&](const peelf::ModuleInfo& m) {
                return m.base_address == module.base_address && m.name == module.name;
            });
            return known != modules_.end() &&
                   module.identity ==
                       peelf::captured_module_identity(*session_, *known, regions_);
        };
        for (ModuleSymbols& module : found) {
            if (!module.fetch.available() || !is_current(module)) {
                continue;
            }
            std::erase_if(module_symbols_, [&](const ModuleSymbols& known) {
                return known.base_address == module.base_address;
            });
            module_symbols_.push_back(std::move(module));
        }
        load_fetched_symbols_for_current_image();
        rebuild_symbol_index();
        if (selected_tid_) {
            refresh_selected_thread_inspection();
        }
    }

    void BinaryModel::load_fetched_symbols_for_current_image() {
        if (!image_) {
            return;
        }
        const std::uint64_t base =
            is_live_process() && active_module() != nullptr ? active_module()->base_address
                                                            : image_->image_base();
        const auto module =
            std::ranges::find(module_symbols_, base, &ModuleSymbols::base_address);
        const std::string key = current_debug_symbol_key();
        if (module == module_symbols_.end() || key.empty() || fetched_debug_keys_.contains(key)) {
            return;
        }
        const auto result = load_debug_symbols_file(module->fetch.path, *image_);
        if (result.status == DebugSymbolLoadStatus::Loaded) {
            store_debug_symbol_result_for_key(key, result);
            fetched_debug_keys_.insert(key);
        }
    }

    void BinaryModel::forget_symbols_of_unloaded_modules() {
        if (!is_live_process()) {
            return;
        }
        std::erase_if(module_symbols_, [this](const ModuleSymbols& known) {
            return std::ranges::none_of(modules_, [&](const peelf::ModuleInfo& module) {
                return module.base_address == known.base_address && module.name == known.name;
            });
        });
    }

    const SourceLineMapping* BinaryModel::find_source_line(std::uint64_t virtual_address,
                                                           std::uint64_t max_distance) const noexcept {
        if (active_source_lines_.empty() || virtual_address == 0) {
            return nullptr;
        }
        const auto upper = std::upper_bound(
            active_source_lines_.begin(),
            active_source_lines_.end(),
            virtual_address,
            [](std::uint64_t addr, const SourceLineMapping& entry) {
                return addr < entry.virtual_address;
            });
        if (upper == active_source_lines_.begin()) {
            return nullptr;
        }
        const SourceLineMapping& candidate = *std::prev(upper);
        const std::uint64_t delta = virtual_address - candidate.virtual_address;
        if (delta > max_distance) {
            return nullptr;
        }
        return &candidate;
    }

} // namespace viewer
