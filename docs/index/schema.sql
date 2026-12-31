-- PEELF build index v3. All addresses are fixed-width, lower-case hexadecimal
-- image-relative byte offsets. An end address is exclusive; NULL means unknown.
PRAGMA user_version=3;
CREATE TABLE build(id TEXT PRIMARY KEY, variant TEXT, revision TEXT, manifest_sha256 TEXT,
                   version TEXT, commit_id TEXT, backend TEXT, options TEXT) WITHOUT ROWID;
CREATE TABLE image(id TEXT PRIMARY KEY, build_id TEXT REFERENCES build, format TEXT, machine TEXT,
                   sha256 TEXT, expected_sha256 TEXT, identity TEXT, expected_identity TEXT,
                   status TEXT, evidence_id TEXT REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE module(image_id TEXT PRIMARY KEY REFERENCES image, name TEXT COLLATE NOCASE,
                    path TEXT, debug_path TEXT) WITHOUT ROWID;
-- Presentation only: the standalone filename is not a loader binding.
CREATE TABLE image_layout(image_id TEXT PRIMARY KEY REFERENCES image, name TEXT, kind TEXT) WITHOUT ROWID;
CREATE TABLE image_section(image_id TEXT REFERENCES image, start TEXT, ordinal INTEGER, end TEXT,
                           previous_end TEXT, file_start TEXT, backed TEXT, section TEXT,
                           PRIMARY KEY(image_id,start,ordinal)) WITHOUT ROWID;
-- Image defaults are declarations, not provider verification. Keep DBI contributions
-- separate from unit inventory (which can supply its own object/library spelling).
CREATE TABLE code_owner(image_id TEXT REFERENCES image, selector TEXT, pattern TEXT, owner TEXT,
                        PRIMARY KEY(image_id,selector,pattern,owner)) WITHOUT ROWID;
CREATE TABLE code_compiland(unit_id TEXT PRIMARY KEY REFERENCES unit, object TEXT, library TEXT) WITHOUT ROWID;
CREATE TABLE data_variable(unit_id TEXT REFERENCES unit, name TEXT, role TEXT, type_id INTEGER,
                           rva TEXT, scope_id TEXT, procedure_id TEXT,
                           evidence_id TEXT PRIMARY KEY REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE companion(image_id TEXT PRIMARY KEY REFERENCES image, kind TEXT, sha256 TEXT,
                       expected_sha256 TEXT, identity TEXT, method TEXT, status TEXT,
                       evidence_id TEXT REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE evidence(id TEXT PRIMARY KEY, image_id TEXT REFERENCES image, digest TEXT,
                      format TEXT, locator TEXT, method TEXT) WITHOUT ROWID;
CREATE TABLE unit(id TEXT PRIMARY KEY, image_id TEXT REFERENCES image, context TEXT,
                  object TEXT, library TEXT) WITHOUT ROWID;
CREATE TABLE source(id TEXT PRIMARY KEY, unit_id TEXT REFERENCES unit, path TEXT, mapped_path TEXT,
                    digest TEXT, compilation TEXT, evidence_id TEXT REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE remap(original TEXT PRIMARY KEY, replacement TEXT) WITHOUT ROWID;
-- Audit units[].definitions[]: definition (original spelling), compiler_id
-- (unique in the unit), line and optional column, on a sha256: source. The
-- manifest identifies a construct, not an emission or removal. A matching
-- decision keeps its own artifact evidence even when sharing this definition.
CREATE TABLE definition(id TEXT PRIMARY KEY, unit_id TEXT REFERENCES unit, source_id TEXT REFERENCES source,
                        line INTEGER, col INTEGER, compiler_id TEXT, evidence_id TEXT REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE name(definition_id TEXT REFERENCES definition, kind TEXT, spelling TEXT,
                  PRIMARY KEY(definition_id,kind,spelling)) WITHOUT ROWID;
CREATE TABLE body(id TEXT PRIMARY KEY, image_id TEXT REFERENCES image, origin TEXT,
                  certainty TEXT, evidence_id TEXT REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE body_range(body_id TEXT REFERENCES body, section TEXT, start TEXT, end TEXT, size TEXT,
                        file_start TEXT, file_end TEXT,
                        PRIMARY KEY(body_id,start,end)) WITHOUT ROWID;
CREATE TABLE instance(id TEXT PRIMARY KEY, definition_id TEXT REFERENCES definition, body_id TEXT REFERENCES body,
                      start TEXT, end TEXT, kind TEXT, parent_id TEXT REFERENCES instance,
                      attribution TEXT, evidence_id TEXT REFERENCES evidence, inline_copy_id TEXT) WITHOUT ROWID;
CREATE TABLE line_span(id TEXT PRIMARY KEY, source_id TEXT REFERENCES source, start TEXT, end TEXT,
                       line INTEGER, col INTEGER, end_line INTEGER, end_col INTEGER, discriminator INTEGER,
                       evidence_id TEXT REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE line_instance(line_id TEXT REFERENCES line_span, instance_id TEXT REFERENCES instance,
                          attribution TEXT, PRIMARY KEY(line_id,instance_id)) WITHOUT ROWID;
CREATE TABLE object_input(image_id TEXT REFERENCES image, name TEXT, sha256 TEXT,
                          expected_sha256 TEXT, status TEXT,
                          evidence_id TEXT PRIMARY KEY REFERENCES evidence) WITHOUT ROWID;
-- Local symbols need an exact positive static map row, addressed by
-- (object_input.image_id, map_line). A missing static does not prove removal.
CREATE TABLE object_line(line_id TEXT REFERENCES line_span, instance_id TEXT REFERENCES instance,
                         object_id TEXT REFERENCES object_input, linkage TEXT, symbol_index INTEGER,
                         procedure_offset TEXT, line_offset TEXT, map_line INTEGER,
                         PRIMARY KEY(line_id,instance_id,object_id,line_offset)) WITHOUT ROWID;
-- Corroborating an already-exact entry is not a new line disambiguation.
CREATE TABLE object_entry(line_id TEXT PRIMARY KEY REFERENCES line_span, instance_id TEXT REFERENCES instance,
                          object_id TEXT REFERENCES object_input, linkage TEXT, symbol_index INTEGER,
                          procedure_offset TEXT, line_offset TEXT, map_line INTEGER) WITHOUT ROWID;
CREATE TABLE object_procedure(definition_id TEXT PRIMARY KEY REFERENCES definition,
                              object_id TEXT REFERENCES object_input, symbol_index INTEGER,
                              procedure_offset TEXT, line_offset TEXT, code_size INTEGER,
                              anchor_symbol INTEGER, anchor_offset TEXT,
                              anchor_line TEXT, anchor_instance TEXT REFERENCES instance,
                              anchor_linkage TEXT, anchor_line_number INTEGER, source_digest TEXT,
                              source_path TEXT, source_line INTEGER, procedure_name TEXT,
                              inventory_evidence_id TEXT REFERENCES evidence,
                              FOREIGN KEY(anchor_line,anchor_instance) REFERENCES line_instance) WITHOUT ROWID;
CREATE TABLE link_map(image_id TEXT PRIMARY KEY REFERENCES image, name TEXT, sha256 TEXT,
                      expected_sha256 TEXT, status TEXT, evidence_id TEXT REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE map_function(image_id TEXT REFERENCES link_map, line INTEGER, entry TEXT, spelling TEXT,
                          object TEXT, is_static INTEGER, section INTEGER, section_offset TEXT,
                          PRIMARY KEY(image_id,line)) WITHOUT ROWID;
CREATE TABLE build_decision(id TEXT PRIMARY KEY, image_id TEXT REFERENCES image, unit_id TEXT REFERENCES unit,
                           definition_id TEXT REFERENCES definition, decision TEXT, reason TEXT,
                           evidence_id TEXT REFERENCES evidence, extent TEXT) WITHOUT ROWID;
CREATE TABLE coverage(id TEXT PRIMARY KEY, image_id TEXT REFERENCES image, scope TEXT, family TEXT,
                      units TEXT, basis TEXT, expected INTEGER, read INTEGER, emitted INTEGER, coalesced INTEGER,
                      skipped INTEGER, unsupported INTEGER, malformed INTEGER, complete INTEGER,
                      evidence_id TEXT REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE gap(id TEXT PRIMARY KEY, image_id TEXT REFERENCES image, scope TEXT, family TEXT, code TEXT,
                 needed TEXT, start TEXT, end TEXT, evidence_id TEXT REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE transfer(image_id TEXT REFERENCES image, site TEXT, target TEXT, kind TEXT, resolution TEXT,
                      mnemonic TEXT, evidence_id TEXT REFERENCES evidence, displacement INTEGER,
                      base_register TEXT, index_register TEXT, slot TEXT, loaded_slot TEXT, next_pc TEXT,
                      file_offset TEXT,
                      PRIMARY KEY(image_id,site)) WITHOUT ROWID;
CREATE TABLE transfer_body(image_id TEXT, site TEXT, role TEXT, body_id TEXT REFERENCES body,
                           PRIMARY KEY(image_id,site,role,body_id), FOREIGN KEY(image_id,site) REFERENCES transfer) WITHOUT ROWID;
-- Instruction provenance. slot_offset is a byte displacement, never a stack home.
CREATE TABLE call_operand(image_id TEXT, site TEXT, guard_slot TEXT, address TEXT, storage TEXT,
                          vfptr_load TEXT, slot_load TEXT, slot_offset INTEGER, spill TEXT,
                          definition TEXT, receiver_entry TEXT, evidence_id TEXT REFERENCES evidence,
                          PRIMARY KEY(image_id,site), FOREIGN KEY(image_id,site) REFERENCES transfer) WITHOUT ROWID;
-- Raw register/stack observations; a spill can also be a local. Indexes are
-- zero-based within a bank, stack_offset is in bytes from RSP at the transfer.
CREATE TABLE abi_input(image_id TEXT, site TEXT, abi TEXT, bank TEXT, location_index INTEGER,
                       stack_offset INTEGER, kind TEXT, width INTEGER, definition TEXT,
                       source_bank TEXT, source_position INTEGER, value TEXT, displacement INTEGER,
                       spill TEXT, PRIMARY KEY(image_id,site,bank,location_index),
                       FOREIGN KEY(image_id,site) REFERENCES transfer) WITHOUT ROWID;
CREATE TABLE pointer_fact(image_id TEXT REFERENCES image, site TEXT, role TEXT, kind TEXT, entry TEXT,
                          definition TEXT, position INTEGER, base TEXT, last TEXT, value TEXT,
                          source_position INTEGER, displacement INTEGER, stride INTEGER,
                          bound_site TEXT, step_site TEXT, backedge TEXT, entry_basis TEXT,
                          evidence_id TEXT PRIMARY KEY REFERENCES evidence,
                          loaded_kind TEXT, loaded_base TEXT, loaded_parameter INTEGER,
                          loaded_offset INTEGER, next_offset INTEGER) WITHOUT ROWID;
-- A selection source with a NULL value is an explicit unknown arm, not an
-- address of zero. The selector is the conditional, not a jump to the join.
CREATE TABLE pointer_arm(source_id TEXT PRIMARY KEY REFERENCES pointer_fact, selector_site TEXT NOT NULL,
                         operation TEXT NOT NULL, taken INTEGER NOT NULL CHECK(taken IN (0,1))) WITHOUT ROWID;
CREATE TABLE pointer_extent(source_id TEXT PRIMARY KEY REFERENCES pointer_fact, section TEXT,
                            file_start TEXT, cell_count INTEGER, reason TEXT) WITHOUT ROWID;
CREATE TABLE decoded_range(image_id TEXT REFERENCES image, start TEXT, end TEXT, evidence_id TEXT REFERENCES evidence,
                           PRIMARY KEY(image_id,start)) WITHOUT ROWID;
-- Code with an incoming path that is not known. A register value found here is
-- a possibility, never the only one.
CREATE TABLE open_flow(image_id TEXT REFERENCES image, start TEXT, end TEXT, reason TEXT,
                       evidence_id TEXT REFERENCES evidence, PRIMARY KEY(image_id,start)) WITHOUT ROWID;
-- Transfers the exception runtime can make. These are not call instructions,
-- and the interval can hold several protected ranges with gaps between them.
CREATE TABLE exception_flow(image_id TEXT REFERENCES image, function TEXT, handler TEXT, kind TEXT,
                            provider TEXT, metadata TEXT, type_descriptor TEXT, start TEXT, end TEXT,
                            range_count INTEGER, evidence_id TEXT REFERENCES evidence,
                            PRIMARY KEY(image_id,function,handler,kind,metadata)) WITHOUT ROWID;
CREATE TABLE root(image_id TEXT REFERENCES image, kind TEXT, target TEXT, name TEXT, ordinal INTEGER,
                  evidence_id TEXT PRIMARY KEY REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE import_slot(image_id TEXT REFERENCES image, slot TEXT, library TEXT, name TEXT,
                         ordinal INTEGER, delay_load INTEGER, evidence_id TEXT PRIMARY KEY REFERENCES evidence) WITHOUT ROWID;
-- An export that names another module's export instead of an address. An
-- export by ordinal only has an empty name.
CREATE TABLE export_forward(image_id TEXT REFERENCES image, name TEXT, ordinal INTEGER, library TEXT,
                            target_name TEXT, target_ordinal INTEGER,
                            evidence_id TEXT PRIMARY KEY REFERENCES evidence) WITHOUT ROWID;
-- The bodies a supplied PE module's exports lead to, through any forwarders.
-- source_id is the export in the named module and export_id the last one
-- reached. verified=0 marks a forwarder hop without a pinned, unique provider.
CREATE TABLE export_binding(module_image_id TEXT NOT NULL REFERENCES image, source_id TEXT NOT NULL REFERENCES evidence,
                            name TEXT, ordinal INTEGER, target_image_id TEXT NOT NULL REFERENCES image,
                            export_id TEXT NOT NULL REFERENCES root, raw_target TEXT NOT NULL,
                            thunk_id TEXT REFERENCES evidence, target TEXT NOT NULL, body_id TEXT NOT NULL REFERENCES body,
                            verified INTEGER NOT NULL, PRIMARY KEY(source_id,export_id,body_id)) WITHOUT ROWID;
CREATE TABLE dependency(image_id TEXT REFERENCES image, kind TEXT, library TEXT, file_offset TEXT,
                        evidence_id TEXT PRIMARY KEY REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE guard_table(image_id TEXT PRIMARY KEY REFERENCES image, present INTEGER, start TEXT,
                         declared_count TEXT, flags INTEGER, evidence_id TEXT REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE guard_target(image_id TEXT REFERENCES image, entry TEXT, target TEXT, flags TEXT,
                          evidence_id TEXT PRIMARY KEY REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE image_protection(image_id TEXT PRIMARY KEY REFERENCES image, cfg_declared TEXT,
                              cet_compat TEXT, shstk TEXT, ibt TEXT,
                              evidence_id TEXT REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE relocation(image_id TEXT REFERENCES image, site TEXT, kind INTEGER, symbol_index TEXT,
                        symbol_name TEXT, addend INTEGER, target TEXT, packed INTEGER,
                        locator_candidate INTEGER NOT NULL,
                        evidence_id TEXT PRIMARY KEY REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE address_use(image_id TEXT REFERENCES image, site TEXT, target TEXT, kind TEXT,
                         evidence_id TEXT PRIMARY KEY REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE image_family(image_id TEXT REFERENCES image, family TEXT, status TEXT, units TEXT,
                          expected INTEGER, raw_records INTEGER, emitted INTEGER, affected INTEGER,
                          losses INTEGER, derivation TEXT, evidence_id TEXT REFERENCES evidence,
                          PRIMARY KEY(image_id,family)) WITHOUT ROWID;
CREATE TABLE class_descriptor(image_id TEXT REFERENCES image, descriptor TEXT, end TEXT, abi TEXT,
                              name_rva TEXT, raw_name TEXT, hierarchy TEXT, declared_bases INTEGER,
                              evidence_id TEXT PRIMARY KEY REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE class_base(image_id TEXT REFERENCES image, class_rva TEXT, base_rva TEXT, record TEXT,
                        entry TEXT, entry_index INTEGER, abi_offset INTEGER, object_offset INTEGER,
                        pdisp INTEGER, vdisp INTEGER, attributes INTEGER, virtual INTEGER, origin TEXT,
                        evidence_id TEXT PRIMARY KEY REFERENCES evidence) WITHOUT ROWID;
-- TPI indices and field-list offsets belong to the matched companion, not to
-- the image's RVA space. These witnesses are not part of the RTTI inventory.
CREATE TABLE pdb_class(image_id TEXT REFERENCES image, type_id INTEGER, unique_name TEXT, byte_size INTEGER,
                       field_list INTEGER, shape INTEGER, slots INTEGER, evidence_id TEXT REFERENCES evidence,
                       PRIMARY KEY(image_id,type_id)) WITHOUT ROWID;
CREATE TABLE pdb_base(image_id TEXT, type_id INTEGER, field_offset INTEGER, base_type_id INTEGER,
                      base_name TEXT, object_offset INTEGER, PRIMARY KEY(image_id,type_id,field_offset),
                      FOREIGN KEY(image_id,type_id) REFERENCES pdb_class) WITHOUT ROWID;
CREATE TABLE pdb_vftable(image_id TEXT REFERENCES image, address_point TEXT, name TEXT,
                         evidence_id TEXT PRIMARY KEY REFERENCES evidence) WITHOUT ROWID;
-- Relocated, self-identifying MSVC headers omitted by symbol selection.
-- These are inventory witnesses only, never sources of slot or target rows.
CREATE TABLE unlisted_vtable(image_id TEXT REFERENCES image, address_point TEXT NOT NULL,
                             class_rva TEXT NOT NULL, object_offset INTEGER NOT NULL, locator TEXT NOT NULL,
                             evidence_id TEXT PRIMARY KEY REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE vtable(image_id TEXT REFERENCES image, address_point TEXT, class_rva TEXT, abi TEXT,
                    header TEXT, locator TEXT, symbol TEXT, offset_to_top INTEGER, object_offset INTEGER,
                    cd_offset INTEGER, evidence_id TEXT PRIMARY KEY REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE vbtable(image_id TEXT REFERENCES image, address TEXT, name TEXT,
                     evidence_id TEXT PRIMARY KEY REFERENCES evidence) WITHOUT ROWID;
-- Unlike class_base, each of these offsets is specific to one complete object.
CREATE TABLE virtual_base(image_id TEXT REFERENCES image, class_rva TEXT, base_rva TEXT,
                          object_offset INTEGER, entry TEXT, displacement INTEGER,
                          vbtable_id TEXT REFERENCES vbtable, base_id TEXT REFERENCES class_base,
                          PRIMARY KEY(image_id,class_rva,base_id,vbtable_id)) WITHOUT ROWID;
CREATE TABLE slot_record(image_id TEXT REFERENCES image, address_point TEXT, slot_index INTEGER,
                         slot TEXT, byte_offset INTEGER, raw_value TEXT, target TEXT, relocation_type TEXT,
                         addend INTEGER, symbol TEXT, evidence_id TEXT PRIMARY KEY REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE debug_signature(image_id TEXT REFERENCES image, instance_id TEXT, kind TEXT, site TEXT,
                             return_site TEXT, origin TEXT, tail INTEGER, type_id TEXT, convention TEXT,
                             return_type TEXT, class_name TEXT, parameter_count INTEGER, parameters TEXT,
                             member INTEGER, pointer INTEGER, variadic INTEGER, parameter_names TEXT,
                             object_name TEXT, parameter_name_basis TEXT, class_unique_name TEXT, class_type_id TEXT,
                             first_pointee_unique_name TEXT, first_pointee_name TEXT, first_pointee_type_id TEXT,
                             implicit_receiver INTEGER,
                             -- Where in an object of the class the first ABI input points, if recorded.
                             receiver_adjustment INTEGER,
                             evidence_id TEXT PRIMARY KEY REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE abi_formal(signature_id TEXT REFERENCES debug_signature, ordinal INTEGER, abi TEXT,
                        role TEXT, formal_position INTEGER, abi_position INTEGER, bank TEXT,
                        location_index INTEGER, width INTEGER, reason TEXT,
                        PRIMARY KEY(signature_id,ordinal)) WITHOUT ROWID;
CREATE TABLE compiler_relation(image_id TEXT REFERENCES image, instance_id TEXT REFERENCES instance,
                               owner_definition_id TEXT REFERENCES definition, kind TEXT, type_id TEXT,
                               name TEXT, invocations INTEGER, evidence_id TEXT PRIMARY KEY REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE debug_thunk(image_id TEXT REFERENCES image, start TEXT, size TEXT, kind TEXT,
                         name TEXT, target TEXT, end TEXT, evidence_id TEXT PRIMARY KEY REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE thunk(image_id TEXT REFERENCES image, start TEXT, kind TEXT, next_target TEXT, target TEXT,
                   slot TEXT, resolution TEXT, evidence_id TEXT REFERENCES evidence,
                   PRIMARY KEY(image_id,start)) WITHOUT ROWID;
CREATE TABLE call_site(image_id TEXT, site TEXT, kind TEXT, target TEXT, slot TEXT, first_thunk TEXT,
                       import_id TEXT REFERENCES import_slot, resolution TEXT, evidence_id TEXT REFERENCES evidence,
                       target_proof TEXT, target_reason TEXT,
                       PRIMARY KEY(image_id,site), FOREIGN KEY(image_id,site) REFERENCES transfer) WITHOUT ROWID;
CREATE TABLE dynamic_lookup(image_id TEXT, site TEXT, api TEXT, name TEXT, name_id TEXT REFERENCES pointer_fact,
                            handle_id TEXT REFERENCES pointer_fact, module_site TEXT, reason TEXT,
                            import_id TEXT REFERENCES import_slot,
                            PRIMARY KEY(image_id,site), FOREIGN KEY(image_id,site) REFERENCES call_site,
                            FOREIGN KEY(image_id,module_site) REFERENCES call_site) WITHOUT ROWID;
CREATE TABLE call_line(image_id TEXT, site TEXT, line_id TEXT REFERENCES line_span,
                       PRIMARY KEY(image_id,site,line_id), FOREIGN KEY(image_id,site) REFERENCES call_site) WITHOUT ROWID;
CREATE TABLE call_inline(image_id TEXT, site TEXT, instance_id TEXT REFERENCES instance,
                         PRIMARY KEY(image_id,site,instance_id), FOREIGN KEY(image_id,site) REFERENCES call_site) WITHOUT ROWID;
CREATE TABLE call_signature(image_id TEXT, site TEXT, evidence_id TEXT REFERENCES debug_signature,
                            PRIMARY KEY(image_id,site,evidence_id), FOREIGN KEY(image_id,site) REFERENCES call_site) WITHOUT ROWID;
CREATE TABLE candidate_record(image_id TEXT, site TEXT, target TEXT, body_id TEXT REFERENCES body,
                            kind TEXT, evidence_id TEXT REFERENCES evidence, type_evidence_id TEXT REFERENCES evidence,
                            PRIMARY KEY(image_id,site,body_id,evidence_id),
                            FOREIGN KEY(image_id,site) REFERENCES call_site) WITHOUT ROWID;
-- A value that leads to an imported function instead of a recorded body.
CREATE TABLE external_candidate(image_id TEXT, site TEXT, import_id TEXT REFERENCES import_slot, kind TEXT,
                                source_id TEXT REFERENCES pointer_fact, evidence_id TEXT REFERENCES evidence,
                                write_id TEXT REFERENCES pointer_fact, argument_id TEXT REFERENCES pointer_fact,
                                PRIMARY KEY(image_id,site,import_id,source_id,evidence_id,write_id,argument_id),
                                FOREIGN KEY(image_id,site) REFERENCES call_site);
CREATE TABLE caller_totals(body_id TEXT PRIMARY KEY REFERENCES body, reference_count INTEGER,
                           unknown_owner_count INTEGER) WITHOUT ROWID;
-- One physical pass, independent of logical owners and shared candidate fanout.
CREATE TABLE caller_scan(image_id TEXT PRIMARY KEY REFERENCES image, transfers INTEGER,
                         call_sites INTEGER, indirect_sites INTEGER, open_sites INTEGER,
                         other_paths INTEGER, address_records INTEGER, roots INTEGER,
                         unbounded_bodies INTEGER, evidence_id TEXT REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE receiver_store(image_id TEXT, site TEXT, selector_site TEXT, taken INTEGER,
                            constructor_site TEXT, constructor_body TEXT REFERENCES body,
                            store_site TEXT, table_evidence_id TEXT REFERENCES vtable,
                            PRIMARY KEY(image_id,site,constructor_site,store_site),
                            FOREIGN KEY(image_id,site) REFERENCES call_site) WITHOUT ROWID;
CREATE TABLE receiver_proof(image_id TEXT, site TEXT, context_id TEXT REFERENCES instance,
                            type_evidence_id TEXT REFERENCES debug_signature,
                            parameter_id TEXT REFERENCES debug_signature, table_count INTEGER NOT NULL CHECK(table_count>0),
                            PRIMARY KEY(image_id,site,context_id),
                            FOREIGN KEY(image_id,site) REFERENCES call_site) WITHOUT ROWID;
-- The calling image determines which providers can participate. An option is
-- a layout witness, not evidence that a particular site can use that table.
CREATE TABLE virtual_set(set_id INTEGER PRIMARY KEY, image_id TEXT NOT NULL REFERENCES image,
                         identity TEXT NOT NULL, byte_offset INTEGER NOT NULL,
                         missing_table INTEGER NOT NULL DEFAULT 0 CHECK(missing_table IN (0,1)),
                         table_count INTEGER NOT NULL DEFAULT 0,
                         -- The class of the calling function, when its layout rules out some tables.
                         enclosing TEXT NOT NULL DEFAULT '',
                         excluded_tables INTEGER NOT NULL DEFAULT 0,
                         -- The receiver's place in an object of the identity. Not 0 for the table of
                         -- a secondary base, whose slots repeat the offsets of the primary table.
                         adjustment INTEGER NOT NULL DEFAULT 0,
                         UNIQUE(image_id,identity,byte_offset,adjustment,enclosing));
CREATE TABLE virtual_source(image_id TEXT, site TEXT, type_evidence_id TEXT REFERENCES debug_signature,
                            operand_site TEXT, set_id INTEGER NOT NULL REFERENCES virtual_set,
                            shared INTEGER NOT NULL CHECK(shared IN (0,1)),
                            PRIMARY KEY(image_id,site,type_evidence_id,operand_site),
                            FOREIGN KEY(image_id,site) REFERENCES call_site,
                            FOREIGN KEY(image_id,operand_site) REFERENCES call_operand) WITHOUT ROWID;
-- class_rva and address_point belong to table_image_id, target and body_id to
-- target_image_id. The two differ when the slot's import is bound.
CREATE TABLE virtual_option(set_id INTEGER REFERENCES virtual_set, table_image_id TEXT REFERENCES image,
                            class_rva TEXT, receiver_offset INTEGER, address_point TEXT,
                            target_image_id TEXT REFERENCES image, target TEXT,
                            body_id TEXT REFERENCES body, table_evidence_id TEXT REFERENCES vtable,
                            slot_evidence_id TEXT REFERENCES slot_record,
                            representative INTEGER NOT NULL CHECK(representative IN (0,1)),
                            -- Set when the slot's import leads to the body of another image.
                            import_id TEXT REFERENCES import_slot,
                            -- A folded public can describe different subobject displacements.
                            PRIMARY KEY(set_id,table_evidence_id,slot_evidence_id,body_id,receiver_offset)) WITHOUT ROWID;
-- A slot that jumps through an import. stub is the jump in table_image_id.
-- pure_virtual marks the runtime's trap in an abstract class's own table. It
-- is kept as evidence but is not a target.
CREATE TABLE virtual_import(set_id INTEGER REFERENCES virtual_set, table_image_id TEXT REFERENCES image,
                            class_rva TEXT, receiver_offset INTEGER, address_point TEXT, stub TEXT,
                            import_id TEXT REFERENCES import_slot, table_evidence_id TEXT REFERENCES vtable,
                            slot_evidence_id TEXT REFERENCES slot_record,
                            pure_virtual INTEGER NOT NULL CHECK(pure_virtual IN (0,1)),
                            PRIMARY KEY(set_id,table_evidence_id,slot_evidence_id,receiver_offset)) WITHOUT ROWID;
-- What a set could not account for. A row with a table names a slot that is
-- neither a body, an import nor the runtime's trap. A row without one names a
-- class at receiver_offset whose table is not in this build. That class can be
-- abstract, so the row does not say that an object of it exists. A row that has
-- no receiver_offset either names a class in which the receiver has no single
-- known place. class_rva and address_point belong to table_image_id. import_id
-- is one of several imports of the slot or, for a class, a member it takes from
-- a module that is not here.
-- The import belongs to the calling image or to a matched image of its format
-- and machine. It is a lead, not proof that the module has a table.
CREATE TABLE virtual_unresolved(id INTEGER PRIMARY KEY, set_id INTEGER REFERENCES virtual_set, reason TEXT NOT NULL,
                                class_name TEXT,
                                table_image_id TEXT REFERENCES image, class_rva TEXT, receiver_offset INTEGER,
                                address_point TEXT, table_evidence_id TEXT REFERENCES vtable,
                                slot_evidence_id TEXT REFERENCES slot_record, target TEXT, final_target TEXT,
                                thunk_id TEXT REFERENCES evidence, import_id TEXT REFERENCES import_slot);
CREATE TABLE pointer_target(image_id TEXT, site TEXT, source_id TEXT REFERENCES pointer_fact,
                            origin_id TEXT REFERENCES evidence, write_id TEXT REFERENCES pointer_fact,
                            argument_id TEXT REFERENCES pointer_fact, object_id TEXT REFERENCES pointer_fact,
                            setter_id TEXT REFERENCES pointer_fact, raw_target TEXT, target TEXT,
                            body_id TEXT REFERENCES body, kind TEXT,
                            PRIMARY KEY(image_id,site,source_id,origin_id,body_id,write_id,argument_id,object_id,setter_id),
                            FOREIGN KEY(image_id,site) REFERENCES call_site);
-- Immediate copies, not enumerated paths. A result is substituted at the
-- producing call only; witness_id names the return or the parameter use.
CREATE TABLE pointer_flow(use_id TEXT REFERENCES pointer_fact, input_id TEXT REFERENCES pointer_fact,
                          kind TEXT, witness_id TEXT REFERENCES pointer_fact,
                          PRIMARY KEY(use_id,input_id,kind,witness_id)) WITHOUT ROWID;
-- Positive effects at one physical entry and ABI register position. via_id
-- identifies the local use; witness_id identifies the terminal instruction.
CREATE TABLE parameter_summary(image_id TEXT REFERENCES image, entry TEXT, position INTEGER, effect TEXT,
                               witness_id TEXT REFERENCES pointer_fact, via_id TEXT REFERENCES pointer_fact,
                               PRIMARY KEY(image_id,entry,position,effect,witness_id,via_id)) WITHOUT ROWID;
-- Loader model. These rows exist only for a manifest with loader_contexts. They
-- are deductions from declared target facts, never observed loader behavior.
-- DependentLoadFlags in the load config directory restrict where the loader
-- looks for an image's own imports. NULL means that the field was not readable.
CREATE TABLE image_load_policy(image_id TEXT PRIMARY KEY REFERENCES image, dependent_load_flags INTEGER,
                               evidence_id TEXT REFERENCES evidence) WITHOUT ROWID;
-- One declared process on a target. NULL means that the manifest does not say.
-- dll_directory is default, removed or listed (SetDllDirectory).
CREATE TABLE loader_context(id TEXT PRIMARY KEY, application_image_id TEXT NOT NULL REFERENCES image,
                            app_type TEXT NOT NULL, windows_build INTEGER, safe_search INTEGER,
                            dll_directory TEXT, delay_helper INTEGER, delay_search_changes INTEGER) WITHOUT ROWID;
-- One place in the search. complete=1 states that a name without a loader_file
-- row is absent there. path is a label and is never opened.
CREATE TABLE loader_location(context_id TEXT REFERENCES loader_context, stage TEXT, position INTEGER,
                             path TEXT, complete INTEGER NOT NULL CHECK(complete IN (0,1)),
                             PRIMARY KEY(context_id,stage,position)) WITHOUT ROWID;
-- requester_image_id is empty for any importing image. A NULL image_id is a file
-- that the target has and this build does not supply.
CREATE TABLE loader_file(context_id TEXT, name TEXT, stage TEXT, position INTEGER,
                         requester_image_id TEXT NOT NULL, image_id TEXT REFERENCES image,
                         PRIMARY KEY(context_id,name,stage,position,requester_image_id),
                         FOREIGN KEY(context_id,stage,position) REFERENCES loader_location) WITHOUT ROWID;
-- The search for one import, one row for each module on a forwarder chain. stage,
-- position, path and image_id describe the file that the search selects. reason
-- is on the last hop and says why the search stops without an entry.
CREATE TABLE loader_hop(context_id TEXT REFERENCES loader_context, import_id TEXT REFERENCES import_slot,
                        hop INTEGER, requester_image_id TEXT NOT NULL REFERENCES image, library TEXT,
                        module_name TEXT, name TEXT, ordinal INTEGER, stage TEXT, position INTEGER, path TEXT,
                        image_id TEXT REFERENCES image, export_id TEXT REFERENCES evidence, reason TEXT,
                        PRIMARY KEY(context_id,import_id,hop)) WITHOUT ROWID;
-- provider_image_id is the module that satisfies the import by name.
-- target_image_id has the final entry after any forwarders. phase is startup,
-- delay, or NULL when no load of the importing image was established.
CREATE TABLE loader_prediction(context_id TEXT REFERENCES loader_context, import_id TEXT REFERENCES import_slot,
                               phase TEXT, status TEXT NOT NULL CHECK(status IN ('predicted','open')),
                               reason TEXT, provider_image_id TEXT REFERENCES image,
                               target_image_id TEXT REFERENCES image, export_id TEXT REFERENCES evidence,
                               raw_target TEXT, PRIMARY KEY(context_id,import_id)) WITHOUT ROWID;
-- Secondary indexes are installed after merging the shards.
CREATE INDEX inst_parent ON instance(parent_id) WHERE parent_id IS NOT NULL;
CREATE INDEX inline_copy ON instance(inline_copy_id) WHERE inline_copy_id IS NOT NULL;
CREATE INDEX variable_name ON data_variable(name,unit_id);
CREATE INDEX variable_rva ON data_variable(rva,unit_id);
-- Query indexes are built in bulk after associating sites and lines.
CREATE INDEX image_identity ON image(identity,sha256);
CREATE INDEX source_digest ON source(digest,unit_id);
CREATE INDEX source_unit ON source(unit_id);
CREATE INDEX source_path ON source(path);
CREATE INDEX source_mapped ON source(mapped_path);
CREATE INDEX line_source ON line_span(source_id,line,end_line);
CREATE INDEX def_source ON definition(source_id,line);
CREATE INDEX def_unit ON definition(unit_id,compiler_id);
CREATE INDEX unit_context ON unit(image_id,context);
CREATE INDEX decisions_by_definition ON build_decision(definition_id);
CREATE INDEX spelling ON name(spelling,definition_id);
CREATE INDEX extent ON body_range(start,end);
CREATE INDEX inst_body ON instance(body_id) WHERE body_id IS NOT NULL;
CREATE INDEX inst_definition ON instance(definition_id);
CREATE INDEX public_entry ON instance(start) WHERE kind='public' AND body_id IS NULL;
CREATE INDEX lines_by_instance ON line_instance(instance_id);
CREATE INDEX by_scope ON coverage(image_id,family,scope);
CREATE INDEX losses ON gap(image_id,family,scope);
CREATE INDEX normalized ON evidence(image_id,locator) WHERE method='normalized';
CREATE INDEX transfer_target ON transfer(image_id,target) WHERE target IS NOT NULL;
CREATE INDEX transfer_return ON transfer(image_id,next_pc) WHERE kind IN ('direct_call','indirect_call');
CREATE INDEX body_sites ON transfer_body(body_id,role);
CREATE INDEX imports_by_name ON import_slot(name) WHERE name IS NOT NULL;
CREATE INDEX imports_by_slot ON import_slot(image_id,slot) WHERE slot IS NOT NULL;
CREATE INDEX address_site ON address_use(image_id,site);
CREATE INDEX pointer_sites ON pointer_fact(image_id,site,position) WHERE role='argument';
CREATE INDEX pointer_stack_sites ON pointer_fact(image_id,site,position) WHERE role='stack_argument';
CREATE INDEX pointer_locations ON pointer_fact(image_id,kind,base) WHERE role='write';
CREATE INDEX pointer_homes ON pointer_fact(image_id,base,displacement,site) WHERE kind='frame';
CREATE INDEX pointer_fields ON pointer_fact(image_id,entry,position,displacement) WHERE role='write' AND kind='field';
CREATE INDEX pointer_sources ON pointer_fact(image_id,site,kind) WHERE role='source';
CREATE INDEX pointer_returns ON pointer_fact(image_id,entry) WHERE role='return';
CREATE INDEX pointer_results ON pointer_fact(image_id,definition) WHERE role='argument' AND kind='return_value';
CREATE INDEX global_inputs ON abi_input(image_id,value) WHERE kind='global_load';
CREATE INDEX flow_inputs ON pointer_flow(input_id,kind);
CREATE INDEX module_name ON module(name);
CREATE INDEX export_names ON root(image_id,name) WHERE kind='export';
CREATE INDEX export_ordinals ON root(image_id,ordinal) WHERE kind='export';
CREATE INDEX forward_names ON export_forward(image_id,name);
CREATE INDEX forward_ordinals ON export_forward(image_id,ordinal);
CREATE INDEX binding_names ON export_binding(module_image_id,name);
CREATE INDEX binding_ordinals ON export_binding(module_image_id,ordinal);
CREATE INDEX import_calls ON call_site(import_id) WHERE import_id IS NOT NULL;
CREATE INDEX predictions_by_import ON loader_prediction(import_id);
CREATE INDEX hops_by_import ON loader_hop(import_id,hop);
CREATE INDEX address_target ON address_use(image_id,target);
CREATE INDEX exception_handlers ON exception_flow(image_id,handler);
CREATE INDEX root_target ON root(image_id,target);
CREATE INDEX thunk_target ON thunk(image_id,target) WHERE target IS NOT NULL;
CREATE INDEX pointer_value ON pointer_fact(image_id,value) WHERE kind='address' AND value IS NOT NULL;
CREATE INDEX guard_by_target ON guard_target(image_id,target);
CREATE INDEX relocation_site ON relocation(image_id,site);
CREATE INDEX locator_headers ON relocation(image_id,site,target) WHERE locator_candidate=1;
CREATE INDEX descriptors ON class_descriptor(image_id,descriptor);
CREATE INDEX class_names ON class_descriptor(image_id,raw_name);
CREATE INDEX build_classes ON class_descriptor(raw_name,image_id);
CREATE INDEX hierarchy ON class_base(image_id,class_rva);
CREATE INDEX derived_classes ON class_base(image_id,base_rva);
CREATE INDEX pdb_class_name ON pdb_class(image_id,unique_name);
CREATE INDEX pdb_public_name ON pdb_vftable(image_id,name);
CREATE INDEX debug_stub_entry ON debug_thunk(image_id,start);
CREATE INDEX debug_stub_target ON debug_thunk(image_id,target) WHERE target IS NOT NULL;
CREATE INDEX vtables ON vtable(image_id,address_point);
CREATE INDEX class_vtables ON vtable(image_id,class_rva);
CREATE INDEX vbtable_names ON vbtable(image_id,name);
CREATE INDEX virtual_bases ON virtual_base(image_id,base_rva);
CREATE INDEX virtual_layout ON virtual_base(image_id,class_rva,base_id);
CREATE INDEX table_entries ON slot_record(image_id,address_point,byte_offset);
CREATE INDEX slot_target ON slot_record(image_id,target);
CREATE INDEX function_signature ON debug_signature(instance_id) WHERE kind='function';
CREATE INDEX site_signature ON debug_signature(image_id,site) WHERE kind='site';
CREATE INDEX linked_signature ON call_signature(evidence_id);
CREATE INDEX calls_by_target ON call_site(image_id,target) WHERE target IS NOT NULL;
CREATE INDEX calls_by_line ON call_line(line_id);
CREATE INDEX candidates_by_body ON candidate_record(body_id);
CREATE INDEX virtual_by_body ON virtual_option(body_id,set_id);
CREATE INDEX virtual_gaps ON virtual_unresolved(set_id,reason);
CREATE INDEX virtual_by_type ON virtual_set(identity,image_id,byte_offset);
CREATE INDEX virtual_sites ON virtual_source(set_id,shared);
CREATE INDEX source_origins ON pointer_target(source_id);
CREATE INDEX map_spelling ON map_function(image_id,spelling,entry);
CREATE INDEX object_instance ON object_line(instance_id,linkage);
CREATE INDEX object_entry_instance ON object_entry(instance_id,linkage);
CREATE VIEW object_attribution AS
 SELECT * FROM object_line UNION ALL SELECT * FROM object_entry;
-- A complete record census requires an independently framed globals stream
-- and all DBI modules. A missing count is not the same as a count of zero.
CREATE VIEW checked_pdb_procedures AS
 WITH records AS MATERIALIZED (
    SELECT f.* FROM coverage f
    JOIN companion c ON c.image_id=f.image_id
    JOIN evidence e ON e.id=f.evidence_id AND e.image_id=f.image_id AND e.digest=c.sha256
    WHERE f.family IN ('pdb.module','pdb.ipi','pdb.proc','pdb.public','pdb.symbol',
                       'pdb.inline','pdb.inline_extent','pdb.fragment')
      AND e.format='pdb' AND e.method='builtin' AND f.units='records'
      AND f.scope=f.image_id||':u:'||substr(e.locator,length(f.family)+2)
      AND substr(e.locator,1,length(f.family)+1)=f.family||':'
      AND f.complete=1 AND f.malformed=0 AND f.skipped=0 AND f.unsupported=0
      AND f.read>=f.emitted AND f.emitted>=0 AND f.coalesced>=0
      AND (f.expected IS NULL OR f.expected=f.read)
      AND (f.family='pdb.public' OR f.coalesced=0)
      AND (f.family='pdb.symbol' OR f.emitted+f.coalesced=f.read)
 ), modules AS (
    SELECT image_id,emitted FROM records WHERE family='pdb.module' AND scope=image_id||':u:pdb:3'
    GROUP BY image_id HAVING count(*)=1 AND emitted=read AND emitted>0
 ), observed AS MATERIALIZED (
    SELECT e.image_id,d.unit_id AS scope,sum(i.kind='standalone') AS procedures,
           sum(i.kind='public') AS publics,sum(i.kind='fragment') AS fragments,
           sum(i.kind='inline') AS extents,count(DISTINCT i.inline_copy_id) AS copies,
           min(coalesce(i.id=e.image_id||':d:'||e.locator AND e.digest=c.sha256 AND e.method='builtin'
               AND d.unit_id=e.image_id||':u:'||u.context AND u.image_id=e.image_id
               AND substr(e.locator,1,length(u.context)+1)=u.context||':'
               AND i.kind IN ('standalone','public','fragment','inline')
               AND (i.kind<>'inline' OR (i.end>i.start AND d.compiler_id LIKE 'ipi:%'
                 AND d.id=d.unit_id||':compiler:'||d.compiler_id
                 AND i.inline_copy_id=CASE WHEN instr(i.id,':range:')>0
                     THEN substr(i.id,1,instr(i.id,':range:')-1) ELSE i.id END)),0)) AS consistent
    FROM instance i JOIN definition d ON d.id=i.definition_id JOIN evidence e ON e.id=i.evidence_id
    JOIN companion c ON c.image_id=e.image_id JOIN unit u ON u.id=d.unit_id
    WHERE e.format='pdb'
    GROUP BY e.image_id,d.unit_id
 ), streams AS MATERIALIZED (
    SELECT f.image_id,f.scope FROM records f
    LEFT JOIN observed o USING(image_id,scope)
    WHERE f.family NOT IN ('pdb.module','pdb.ipi')
    GROUP BY f.image_id,f.scope HAVING count(*)=6 AND count(DISTINCT f.family)=6
      AND sum(CASE WHEN f.family='pdb.symbol' THEN f.emitted
                   WHEN f.family<>'pdb.inline_extent' THEN -f.emitted ELSE 0 END)>=0
      AND sum(CASE WHEN f.family='pdb.symbol' THEN f.read
                   WHEN f.family<>'pdb.inline_extent' THEN -f.read ELSE 0 END)>=0
      AND min(coalesce(o.consistent,1) IS 1 AND f.emitted IS coalesce(CASE f.family
        WHEN 'pdb.proc' THEN o.procedures WHEN 'pdb.public' THEN o.publics WHEN 'pdb.fragment' THEN o.fragments
        WHEN 'pdb.inline' THEN o.copies WHEN 'pdb.inline_extent' THEN o.extents ELSE f.emitted END,0))
 )
 SELECT c.image_id,c.evidence_id FROM companion c JOIN modules m USING(image_id)
 JOIN image i ON i.id=c.image_id
 JOIN evidence im ON im.id=i.evidence_id AND im.image_id=i.id AND im.digest=i.sha256
 JOIN evidence pdb ON pdb.id=c.evidence_id AND pdb.image_id=i.id AND pdb.digest=c.sha256
 WHERE c.kind='pdb' AND c.status='matched' AND c.method='rsds_guid_age'
   AND i.status='matched' AND i.format='PE' AND i.identity=c.identity AND i.identity LIKE 'rsds:%'
   AND im.format='image' AND im.method='builtin' AND im.locator='image headers'
   AND pdb.format='pdb' AND pdb.method='builtin' AND pdb.locator='companion identity'
   AND (SELECT count(*) FROM records r WHERE r.image_id=c.image_id AND r.family='pdb.ipi'
        AND r.scope=c.image_id||':u:pdb:4' AND r.expected=r.emitted AND r.expected>0)=1
   AND (SELECT count(*) FROM streams s WHERE s.image_id=c.image_id)=m.emitted+1
   AND NOT EXISTS(SELECT 1 FROM observed o WHERE o.image_id=c.image_id
                  AND NOT EXISTS(SELECT 1 FROM streams s WHERE s.image_id=o.image_id AND s.scope=o.scope))
   AND EXISTS(SELECT 1 FROM records f WHERE f.image_id=c.image_id AND f.family='pdb.public' AND f.emitted>0)
   AND NOT EXISTS(SELECT 1 FROM gap g WHERE (g.image_id=c.image_id OR g.image_id IS NULL) AND g.family IN
       ('remaining_records','symbols','debug','image','pdb.address','pdb.module','pdb.symbol',
        'pdb.public','pdb.proc','pdb.fragment','pdb.inline','pdb.inline_extent','pdb.ipi'));
-- The pinned build names the linked object. A surviving external procedure in
-- the same unit and source file binds its CodeView contribution to the PDB.
CREATE VIEW object_removal AS
 WITH anchor_lines AS MATERIALIZED (
   SELECT s.unit_id,count(*) AS lines FROM (SELECT DISTINCT d.unit_id FROM object_procedure p
     CROSS JOIN definition d ON d.id=p.definition_id) a
   CROSS JOIN source s ON s.unit_id=a.unit_id CROSS JOIN line_span l ON l.source_id=s.id
   JOIN evidence e ON e.id=l.evidence_id JOIN unit u ON u.id=s.unit_id
   JOIN companion c ON c.image_id=u.image_id
   WHERE e.image_id=u.image_id AND e.format='pdb' AND e.method='builtin' AND e.digest=c.sha256
     AND l.id=u.image_id||':l:'||e.locator AND substr(e.locator,1,length(u.context)+1)=u.context||':'
     AND instr(e.locator,':line:')=0
   GROUP BY s.unit_id
 )
 SELECT m.id AS image_id,u.context,d.compiler_id,s.digest,d.id AS definition_id,d.evidence_id
 FROM object_procedure p JOIN object_input o ON o.evidence_id=p.object_id
 JOIN definition d ON d.id=p.definition_id JOIN source s ON s.id=d.source_id AND s.unit_id=d.unit_id
 JOIN unit u ON u.id=d.unit_id AND u.image_id=o.image_id
 JOIN image m ON m.id=u.image_id JOIN companion c ON c.image_id=m.id
 JOIN checked_pdb_procedures f ON f.image_id=m.id
 JOIN anchor_lines counts ON counts.unit_id=u.id
 JOIN evidence obj ON obj.id=p.object_id AND obj.image_id=m.id AND obj.digest=o.sha256 AND obj.method='object_sha256'
 JOIN evidence e ON e.id=d.evidence_id AND e.image_id=m.id AND e.digest=o.sha256 AND e.method='coff_procedure'
 JOIN line_instance a ON a.line_id=p.anchor_line AND a.instance_id=p.anchor_instance
 JOIN line_span l ON l.id=a.line_id AND l.source_id=s.id
 JOIN instance i ON i.id=a.instance_id AND i.kind='standalone' AND i.start=l.start
 JOIN body_range b ON b.body_id=i.body_id AND b.start=i.start AND b.end=i.end
 JOIN definition anchor ON anchor.id=i.definition_id AND anchor.unit_id=d.unit_id
 JOIN evidence fn ON fn.id=i.evidence_id AND fn.image_id=m.id AND fn.digest=c.sha256 AND fn.format='pdb'
 JOIN evidence le ON le.id=l.evidence_id AND le.image_id=m.id AND le.digest=c.sha256 AND le.format='pdb'
 JOIN name n ON n.definition_id=d.id AND n.kind='original'
 JOIN name link ON link.definition_id=d.id AND link.kind='linkage'
 WHERE m.sha256=m.expected_sha256 AND c.sha256=c.expected_sha256 AND m.machine='x86-64'
   AND obj.format='coff' AND e.format='coff' AND d.evidence_id=d.id
   AND d.id=p.object_id||':procedure:'||p.symbol_index
   AND s.digest=p.source_digest AND length(s.digest)=71 AND substr(s.digest,1,7)='sha256:'
   AND s.path=p.source_path AND d.line=p.source_line AND n.spelling=p.procedure_name
   AND (link.spelling=n.spelling OR substr(link.spelling,1,length(n.spelling)+4)='?'||n.spelling||'@@Y')
   AND NOT EXISTS(SELECT 1 FROM name x WHERE x.definition_id=d.id AND
                  ((x.kind='original' AND x.spelling<>n.spelling) OR
                   (x.kind='linkage' AND x.spelling<>link.spelling)))
   AND (u.object=o.name OR substr(replace(u.object,char(92),'/'),-length(o.name)-1)='/'||o.name)
   AND e.locator=p.object_id||':symbol:'||p.symbol_index||':proc:'||p.procedure_offset||
                 ':line:'||p.line_offset||':size:'||p.code_size||':anchor:'||p.anchor_symbol||':'||p.anchor_offset
   AND d.compiler_id=link.spelling AND u.id=m.id||':u:'||u.context
   AND p.anchor_instance=m.id||':d:'||fn.locator AND p.anchor_line=m.id||':l:'||le.locator
   AND substr(fn.locator,1,length(u.context)+1)=u.context||':'
   AND substr(le.locator,1,length(u.context)+1)=u.context||':'
   AND i.end>i.start AND l.line=p.anchor_line_number AND l.end>l.start AND l.end<=i.end
   AND i.attribution='exact' AND instr(le.locator,':line:')=0 AND le.method='builtin'
   AND EXISTS(SELECT 1 FROM coverage t JOIN evidence te ON te.id=t.evidence_id
              WHERE t.image_id=m.id AND t.scope=u.id AND t.family='pdb.line'
                AND t.expected=t.read AND t.read=t.emitted AND t.emitted=counts.lines
                AND t.units='records' AND t.coalesced=0 AND te.format='pdb' AND te.method='builtin'
                AND t.complete=1 AND t.skipped=0 AND t.malformed=0 AND t.unsupported=0
                AND te.image_id=m.id AND te.digest=c.sha256 AND te.locator='pdb.line:'||u.context)
   AND NOT EXISTS(SELECT 1 FROM line_span x WHERE x.source_id=s.id AND x.line<=d.line AND x.end_line>=d.line)
   AND EXISTS(SELECT 1 FROM entry_alias b WHERE b.image_id=m.id AND b.entry=i.start
              AND b.body_id=i.body_id AND b.spelling=p.anchor_linkage)
   AND o.status='verified' AND o.sha256=o.expected_sha256 AND s.compilation IN ('compiled','unknown')
   AND a.attribution='exact' AND p.anchor_symbol<>p.symbol_index AND p.code_size>0
   AND NOT EXISTS(SELECT 1 FROM object_input x WHERE x.image_id=m.id AND x.evidence_id<>p.object_id
                  AND (x.status<>'verified' OR x.name=o.name COLLATE NOCASE))
   AND NOT EXISTS(SELECT 1 FROM gap g WHERE g.image_id=m.id AND g.family='link_map')
   AND NOT EXISTS(SELECT 1 FROM link_map x WHERE x.image_id=m.id AND
                  (x.status IS NOT 'matched' OR x.sha256 IS NOT x.expected_sha256))
   AND NOT EXISTS(SELECT 1 FROM map_function x WHERE x.image_id=m.id AND x.spelling IN (n.spelling,link.spelling))
   AND NOT EXISTS(SELECT 1 FROM definition other WHERE other.unit_id=u.id
                  AND other.compiler_id=d.compiler_id AND other.id<>d.id)
   AND NOT EXISTS(SELECT 1 FROM name x JOIN definition other ON other.id=x.definition_id
                  JOIN unit owner ON owner.id=other.unit_id
                  WHERE x.spelling IN (n.spelling,link.spelling) AND owner.image_id=m.id AND other.id<>d.id)
   AND NOT EXISTS(SELECT 1 FROM instance x WHERE x.definition_id=d.id);
-- This is an affirmative, externally supplied certificate for one exact construct.
-- An absent symbol, an individual removal or a complete scan is never a certificate.
CREATE VIEW removal_proof AS
 SELECT m.id AS image_id,u.context,d.compiler_id,s.digest,d.id AS definition_id,x.evidence_id
 FROM build_decision x JOIN definition d ON d.id=x.definition_id
 JOIN source s ON s.id=d.source_id AND s.unit_id=x.unit_id
 JOIN unit u ON u.id=x.unit_id AND u.id=d.unit_id
 JOIN image m ON m.id=x.image_id AND m.id=u.image_id
 JOIN companion c ON c.image_id=m.id
 JOIN evidence e ON e.id=x.evidence_id AND e.image_id=m.id
 JOIN evidence decl ON decl.id=d.evidence_id AND decl.image_id=m.id
 JOIN evidence src ON src.id=s.evidence_id AND src.image_id=m.id
 JOIN build b ON b.id=m.build_id AND b.manifest_sha256=src.digest
 JOIN name n ON n.definition_id=d.id AND n.kind='original'
 WHERE x.extent='all_instances_in_image' AND x.decision IN ('linker_discarded','not_emitted')
   AND e.format='link_record' AND e.method='builtin' AND e.locator<>'' AND length(e.digest)=64
   AND (e.id=d.evidence_id OR (decl.format='manifest' AND decl.method='builtin'
        AND decl.digest=b.manifest_sha256 AND decl.locator GLOB 'units:*:definitions:*'
        AND d.line>0 AND EXISTS(SELECT 1 FROM coverage f WHERE f.image_id=m.id AND f.scope=m.id
          AND f.family='source_definitions' AND f.complete=1 AND f.expected=f.read
          AND f.read=f.emitted AND f.emitted>0)))
   AND NOT EXISTS(SELECT 1 FROM build_decision z WHERE z.definition_id=d.id AND z.id<>x.id)
   AND src.format='manifest' AND src.method='builtin' AND s.path<>'' AND s.compilation='compiled'
   AND d.compiler_id<>'' AND length(s.digest)=71 AND substr(s.digest,1,7)='sha256:'
   AND (SELECT count(DISTINCT f.family) FROM coverage f WHERE f.image_id=m.id AND f.scope=m.id
        AND f.family IN ('inventory','decisions') AND f.complete=1
        AND f.expected=f.read AND f.read=f.emitted AND f.emitted>0)=2
   AND m.status='matched' AND m.sha256=m.expected_sha256 AND c.status='matched'
   AND NOT EXISTS(SELECT 1 FROM instance i WHERE i.definition_id=d.id)
   AND NOT EXISTS(SELECT 1 FROM gap g WHERE (g.image_id=m.id OR g.image_id IS NULL)
                  AND (g.family IN ('decisions','inventory','remaining_records','link_map','source_definitions')
                       OR (g.scope=d.unit_id AND g.code='object_unit_conflict')))
   AND NOT EXISTS(SELECT 1 FROM map_function x WHERE x.image_id=m.id AND x.spelling IN (n.spelling,d.compiler_id))
   AND NOT EXISTS(SELECT 1 FROM definition other WHERE other.unit_id=u.id
                  AND other.compiler_id=d.compiler_id AND other.id<>d.id)
   AND NOT EXISTS(SELECT 1 FROM name a JOIN definition other ON other.id=a.definition_id
                  JOIN unit owner ON owner.id=other.unit_id
                  WHERE a.spelling=n.spelling AND owner.image_id=m.id AND other.id<>d.id)
 UNION ALL SELECT * FROM object_removal;
CREATE VIEW function_type AS SELECT * FROM debug_signature WHERE kind='function';
CREATE VIEW site_type AS
 SELECT c.image_id,c.site,s.instance_id,s.type_id,s.convention,s.return_type,s.class_name,
        s.parameter_count,s.parameters,s.member,s.pointer,s.variadic,s.origin,s.tail,
        s.return_site,s.evidence_id,s.class_unique_name,s.class_type_id,s.receiver_adjustment
 FROM call_signature c JOIN debug_signature s USING(evidence_id);
CREATE VIEW pointer_source AS
 SELECT f.* FROM pointer_fact f JOIN call_site c USING(image_id,site) WHERE f.role='source';
CREATE VIEW pointer_write AS SELECT * FROM pointer_fact WHERE role='write';
CREATE VIEW call_argument AS
 SELECT f.*,c.target AS callee,c.import_id,'register' AS basis,
        coalesce((SELECT CASE s.effect WHEN 'return_register' THEN 'returned' ELSE s.effect END
                  FROM parameter_summary s WHERE s.image_id=c.image_id AND s.entry=c.target
                    AND s.position=f.position AND c.kind IN ('direct','indirect') AND c.import_id IS NULL
                    AND s.effect IN ('stored_in_image','written_through_parameter','return_register')
                  ORDER BY CASE s.effect WHEN 'stored_in_image' THEN 1 WHEN 'written_through_parameter' THEN 2
                                         ELSE 3 END LIMIT 1),'unknown') AS escape_status,
        a.selector_site,a.operation,a.taken
 FROM pointer_fact f
 LEFT JOIN pointer_arm a ON a.source_id=f.evidence_id
 JOIN call_site c USING(image_id,site) WHERE f.role='argument';
-- A selected address copied to an outgoing stack location may be a local.
-- Keep it separate from register forwarding and parameter escape summaries.
CREATE VIEW stack_argument AS
 SELECT f.image_id,f.site,f.position AS location_index,f.definition,f.value,f.evidence_id,
        a.selector_site,a.operation,a.taken
 FROM pointer_fact f JOIN call_site c USING(image_id,site)
 LEFT JOIN pointer_arm a ON a.source_id=f.evidence_id WHERE f.role='stack_argument';
-- escape_status on call_argument is a single display label. Keep every
-- witness here, including forwarding alone and calls without a summary.
-- An image store is evidence of retention at that store, not lifetime proof.
CREATE VIEW argument_escape AS
 SELECT a.image_id,a.site,a.position,a.evidence_id AS argument_id,a.callee,a.escape_status,
        coalesce(s.effect,'unknown') AS effect,s.via_id,s.witness_id,w.entry AS witness_entry,
        w.site AS witness_site,w.position AS destination_position,w.displacement,w.base,w.last,w.stride
 FROM call_argument a JOIN call_site c USING(image_id,site)
 LEFT JOIN parameter_summary s ON s.image_id=a.image_id AND s.entry=a.callee AND s.position=a.position
      AND c.kind IN ('direct','indirect') AND c.import_id IS NULL
 LEFT JOIN pointer_fact w ON w.evidence_id=s.witness_id;
CREATE VIEW parameter_flow AS
 SELECT f.*,CASE WHEN role='return' THEN 'return_register'
                 WHEN role='argument' THEN 'passed_register'
                 WHEN role='write' AND kind='field' THEN 'written_through_parameter'
                 WHEN role='write' AND kind IN ('global','table') THEN 'stored_in_image'
                 ELSE 'unknown' END AS use_kind
 FROM pointer_fact f WHERE source_position IS NOT NULL;
CREATE VIEW body_entry AS
 SELECT b.image_id,r.start AS entry,b.id AS body_id,r.end,b.evidence_id
 FROM body b JOIN body_range r ON b.id=r.body_id;
-- An __except block is a label inside its function, so it has no body of its own.
CREATE VIEW exception_transfer AS
 SELECT x.*,s.body_id AS source_body_id,t.body_id AS target_body_id
 FROM exception_flow x
 LEFT JOIN body_entry s ON s.image_id=x.image_id AND s.entry=x.function
 LEFT JOIN body_entry t ON t.image_id=x.image_id AND t.entry=x.handler;
-- At RET, even a void procedure may leave a copy in RAX. All standalone
-- owners must agree on one recorded pointer type. A non-pointer defeats
-- the candidate; missing or competing pointer types leave it unproved.
CREATE VIEW pointer_return AS
 SELECT f.*,(SELECT CASE WHEN max(nullif(t.return_type,'') NOT LIKE '%*') THEN 0
                         WHEN count(nullif(t.return_type,''))=count(*)
                          AND min(t.return_type)=max(t.return_type) THEN 1 END
             FROM body_entry b LEFT JOIN instance i ON i.body_id=b.body_id AND i.kind='standalone'
             LEFT JOIN function_type t ON t.instance_id=i.id AND t.image_id=b.image_id
             WHERE b.image_id=f.image_id AND b.entry=f.entry AND f.site<b.end) AS pointer_result
 FROM pointer_fact f WHERE f.role='return' AND f.entry_basis='decoder_entry';
-- Prefer exact site evidence. In its absence use only a direct, unthunked
-- standalone entry. Keep competing signatures separate, never infer arity
-- from occupied registers or promote a local stack store without a type.
-- Drive the fallback from sites: starting at signatures can rescan every
-- call in the image per signature when aggregating actual_argument.
CREATE VIEW argument_signature AS
   SELECT c.image_id,c.site,c.evidence_id AS signature_id,'site' AS signature_basis
   FROM call_signature c
   UNION ALL
   SELECT c.image_id,c.site,s.evidence_id,'callee'
   FROM call_site c CROSS JOIN transfer t USING(image_id,site)
   CROSS JOIN body_entry b ON b.image_id=c.image_id AND b.entry=c.target
   CROSS JOIN instance i ON i.body_id=b.body_id AND i.start=b.entry AND i.kind='standalone'
   CROSS JOIN function_type s ON s.image_id=c.image_id AND s.instance_id=i.id
   WHERE t.kind IN ('direct_call','tail_candidate') AND c.first_thunk IS NULL
     AND c.target=t.target AND NOT s.pointer AND NOT EXISTS (
       SELECT 1 FROM call_signature x WHERE x.image_id=c.image_id AND x.site=c.site);
CREATE VIEW actual_argument AS
 SELECT c.image_id,c.site,c.signature_id,c.signature_basis,f.abi,f.ordinal,f.role,
        f.formal_position,f.abi_position,f.bank,f.location_index,
        CASE WHEN f.bank='stack' THEN 8*f.location_index + CASE f.abi WHEN 'windows_x64' THEN 32 ELSE 0 END
             + CASE WHEN t.kind IN ('tail_candidate','indirect_tail_candidate') THEN 8 ELSE 0 END END AS stack_offset,
        CASE WHEN f.role='object' THEN s.class_name
             WHEN f.role='formal' THEN json_extract(s.parameters,'$['||f.formal_position||']') END AS type_name,
        CASE WHEN f.role='object' THEN s.object_name
             WHEN f.role='formal' THEN json_extract(s.parameter_names,'$['||f.formal_position||']') END AS parameter_name,
        f.width AS type_width,a.width AS input_width,coalesce(a.kind,'unknown') AS kind,
        a.definition,a.source_bank,a.source_position,
        CASE WHEN a.kind='constant' AND f.width<a.width
             THEN substr('0000000000000000'||substr(a.value,-2*f.width),-16)
             ELSE a.value END AS value,a.displacement,a.spill,
        coalesce(f.reason,CASE WHEN a.kind IS NULL THEN 'missing_reaching_value' END) AS reason,
        t.evidence_id
 FROM argument_signature c JOIN debug_signature s ON s.evidence_id=c.signature_id
 JOIN abi_formal f USING(signature_id) JOIN transfer t ON t.image_id=c.image_id AND t.site=c.site
 LEFT JOIN abi_input a ON a.image_id=c.image_id AND a.site=c.site AND a.abi=f.abi
      AND a.bank=f.bank AND a.location_index=f.location_index
      -- A 32-bit GPR write zero-extends a known constant, unlike an 8/16-bit write.
      AND (a.width>=f.width OR (a.bank='gpr' AND a.width=4 AND a.kind='constant'));
CREATE VIEW linked_export AS
 SELECT b.target_image_id AS image_id,m.name AS module_name,i.machine,b.name,b.ordinal,b.raw_target,
        b.thunk_id,b.target,b.body_id,b.export_id,b.module_image_id,b.source_id,b.verified
 FROM module m JOIN image i ON i.id=m.image_id JOIN export_binding b ON b.module_image_id=m.image_id;
-- SQLite picks an index for each arm of an OR from that arm's terms alone. Here
-- and in the views below, repeat every indexed term in each arm and leave none
-- outside. Otherwise each import reads all exports of its module. CROSS JOIN
-- keeps the exports from driving the join.
CREATE VIEW import_body AS
 SELECT s.image_id,s.evidence_id AS import_id,e.target_image_id,e.export_id,e.raw_target,
        e.thunk_id,e.target,e.body_id,e.module_image_id,e.source_id,e.verified
 FROM import_slot s JOIN image i ON i.id=s.image_id AND i.format='PE' AND i.status='matched'
 JOIN module m ON m.name=s.library JOIN image p ON p.id=m.image_id AND p.machine=i.machine
 CROSS JOIN export_binding e
   ON (e.module_image_id=m.image_id AND s.ordinal IS NULL AND s.name<>'' AND e.name=s.name)
   OR (e.module_image_id=m.image_id AND e.ordinal=s.ordinal);
CREATE VIEW import_binding AS
 SELECT c.image_id,c.site,c.import_id,b.target_image_id,b.export_id,b.raw_target,b.thunk_id,b.target,
        b.body_id,b.module_image_id,b.source_id,b.verified
 FROM import_body b JOIN call_site c ON c.import_id=b.import_id;
-- An address that only jumps through one import slot stands for that import.
CREATE VIEW import_stub AS
 SELECT t.image_id,t.start,s.evidence_id AS import_id,t.evidence_id
 FROM thunk t JOIN import_slot s ON s.image_id=t.image_id AND s.slot=t.slot
 WHERE t.resolution='slot' AND NOT EXISTS(SELECT 1 FROM import_slot x WHERE x.image_id=s.image_id
                                          AND x.slot=s.slot AND x.evidence_id<>s.evidence_id);
-- What this build says about the module an import names. A listed file is a
-- possible provider and not evidence of what the loader selects.
CREATE VIEW import_provider AS
 SELECT s.evidence_id AS import_id,s.image_id,
        CASE WHEN s.library IS NULL OR i.format<>'PE' THEN 'library_not_recorded'
          WHEN NOT EXISTS(SELECT 1 FROM module m WHERE m.name=s.library) THEN 'not_supplied'
          WHEN (SELECT count(*) FROM module m WHERE m.name=s.library)>1
            OR (SELECT count(DISTINCT b.body_id) FROM import_body b WHERE b.import_id=s.evidence_id)>1 THEN 'ambiguous'
          WHEN EXISTS(SELECT 1 FROM import_body b JOIN image p ON p.id IN (b.module_image_id,b.target_image_id)
                      WHERE b.import_id=s.evidence_id AND b.verified=1
                      GROUP BY b.export_id HAVING min(p.sha256 IS p.expected_sha256)) THEN 'bound'
          WHEN EXISTS(SELECT 1 FROM import_body b WHERE b.import_id=s.evidence_id) THEN 'candidate'
          WHEN NOT EXISTS(SELECT 1 FROM module m JOIN image p ON p.id=m.image_id WHERE m.name=s.library
                          AND p.status='matched' AND p.format=i.format AND p.machine=i.machine) THEN 'unverified'
          WHEN EXISTS(SELECT 1 FROM module m CROSS JOIN export_forward f
                        ON (f.image_id=m.image_id AND s.ordinal IS NULL AND f.name=s.name)
                        OR (f.image_id=m.image_id AND f.ordinal=s.ordinal)
                      WHERE m.name=s.library) THEN 'forwarder_not_resolved'
          WHEN EXISTS(SELECT 1 FROM module m CROSS JOIN root r
                        ON (r.image_id=m.image_id AND r.kind='export' AND s.ordinal IS NULL AND r.name=s.name)
                        OR (r.image_id=m.image_id AND r.kind='export' AND r.ordinal=s.ordinal)
                      WHERE m.name=s.library)
            THEN 'export_body_not_identified'
          ELSE 'export_not_found' END AS status
 FROM import_slot s JOIN image i ON i.id=s.image_id;
-- One row for each import and declared context, or one open row without a
-- context. A prediction is inferred from the declared target and the supplied
-- files. It is not an observed load, and it says nothing about program dispatch.
CREATE VIEW loader_answer AS
 SELECT s.evidence_id AS import_id,s.image_id,s.library,s.name,s.ordinal,s.delay_load,
        p.context_id,c.application_image_id,p.phase,coalesce(p.status,'open') AS status,
        CASE WHEN p.context_id IS NOT NULL THEN p.reason
             WHEN i.format<>'PE' THEN 'unsupported_image_format'
             ELSE 'loader_context_not_declared' END AS reason,
        h.module_name,h.stage,h.position,h.path,p.provider_image_id,p.target_image_id,p.export_id,
        p.raw_target,b.target,b.body_id,
        CASE WHEN p.status='predicted' THEN 'inferred' END AS confidence,
        CASE WHEN p.context_id IS NOT NULL THEN 'declared_loader_context' END AS basis,
        CASE WHEN p.status IS NOT 'predicted' THEN '[]'
             WHEN p.phase='delay' THEN '["declared_context_matches_target","no_other_same_name_module_loaded_first","default_image_load_policy","supplied_images_unmodified","exports_unmodified","imported_module_loads","delay_helper_not_hooked","search_state_unchanged_until_delay_load"]'
             ELSE '["declared_context_matches_target","no_other_same_name_module_loaded_first","default_image_load_policy","supplied_images_unmodified","exports_unmodified","imported_module_loads"]'
        END AS assumptions
 FROM import_slot s JOIN image i ON i.id=s.image_id
 LEFT JOIN loader_prediction p ON p.import_id=s.evidence_id
 LEFT JOIN loader_context c ON c.id=p.context_id
 LEFT JOIN loader_hop h ON h.context_id=p.context_id AND h.import_id=p.import_id AND h.hop=0
 LEFT JOIN export_binding b ON b.source_id=p.export_id AND
      (SELECT count(*) FROM export_binding x WHERE x.source_id=p.export_id)=1;
-- Every file that could satisfy an import: supplied files with the requested
-- name (context_id is NULL), and files that a context lists under that name.
-- Separate name and ordinal lookups also use their indexes in an aggregate query,
-- where an OR falls back to a scan.
CREATE VIEW loader_candidate AS
 WITH files AS (
   SELECT s.evidence_id AS import_id,s.name,s.ordinal,NULL AS context_id,'module_name' AS basis,
          NULL AS stage,NULL AS position,m.path,m.image_id
   FROM import_slot s JOIN image i ON i.id=s.image_id AND i.format='PE' JOIN module m ON m.name=s.library
   UNION ALL
   SELECT s.evidence_id,s.name,s.ordinal,f.context_id,'declared_location',f.stage,f.position,l.path,f.image_id
   FROM import_slot s JOIN loader_hop h ON h.import_id=s.evidence_id AND h.hop=0
   JOIN loader_file f ON f.context_id=h.context_id AND f.name=h.module_name
    AND f.requester_image_id IN ('',s.image_id)
   JOIN loader_location l ON l.context_id=f.context_id AND l.stage=f.stage AND l.position=f.position
 )
 SELECT f.import_id,f.context_id,f.image_id,f.basis,f.stage,f.position,f.path,i.machine,
        coalesce(i.status,'not_supplied') AS image_status,
        CASE WHEN i.id IS NOT NULL THEN i.status='matched' AND length(i.sha256)=64
             AND i.sha256 IS i.expected_sha256 END AS image_pinned,
        CASE WHEN i.id IS NOT NULL THEN
          EXISTS(SELECT 1 FROM root r
                 WHERE r.image_id=f.image_id AND r.kind='export' AND f.ordinal IS NULL AND r.name=f.name
                 UNION ALL
                 SELECT 1 FROM root r WHERE r.image_id=f.image_id AND r.kind='export' AND r.ordinal=f.ordinal)
          OR EXISTS(SELECT 1 FROM export_forward x
                    WHERE x.image_id=f.image_id AND f.ordinal IS NULL AND x.name=f.name
                    UNION ALL
                    SELECT 1 FROM export_forward x WHERE x.image_id=f.image_id AND x.ordinal=f.ordinal)
        END AS export_recorded
 FROM files f LEFT JOIN image i ON i.id=f.image_id;
CREATE VIEW dynamic_binding AS
 SELECT p.image_id,p.site,p.evidence_id AS source_id,d.site AS lookup_site,d.name_id,
        d.handle_id,d.module_site,m.name_id AS module_name_id,e.image_id AS target_image_id,
        e.export_id,e.raw_target,e.thunk_id,e.target,e.body_id,e.module_image_id,
        e.source_id AS provider_export_id,e.verified
 FROM pointer_source p JOIN dynamic_lookup d ON d.image_id=p.image_id AND d.site=p.definition
 JOIN dynamic_lookup m ON m.image_id=d.image_id AND m.site=d.module_site
 JOIN image i ON i.id=p.image_id
 JOIN linked_export e ON e.module_name=m.name AND e.name=d.name AND e.machine=i.machine
 WHERE p.kind='return_value' AND d.api='GetProcAddress' AND m.api<>'GetProcAddress';
CREATE VIEW callback_argument AS
 SELECT a.image_id,a.site,a.position,a.evidence_id AS argument_id,a.import_id,
        c.target AS callee,c.body_id AS callee_body_id,c.target_image_id AS callee_image_id,
        a.value AS raw_target,t.evidence_id AS thunk_id,b.entry AS target,b.body_id,
        c.basis,c.source_id
 FROM call_argument a JOIN (
    SELECT i.image_id,i.site,p.position,i.target,i.body_id,i.target_image_id,
           'parameter_call' AS basis,p.evidence_id AS source_id
    FROM import_binding i JOIN pointer_source p ON p.image_id=i.target_image_id AND p.entry=i.target
    WHERE p.kind='parameter'
    UNION ALL
    SELECT c.image_id,c.site,3,c.target,b.body_id,c.image_id,'qsort',n.evidence_id
    FROM call_site c JOIN body_entry b ON b.image_id=c.image_id AND b.entry=c.target
    JOIN instance n ON n.body_id=b.body_id AND n.kind='standalone'
    JOIN name s ON s.definition_id=n.definition_id AND s.kind='original' AND s.spelling='qsort'
    UNION ALL
    SELECT c.image_id,c.site,CASE WHEN s.name='CreateThread' THEN 2 ELSE 3 END,
           NULL,NULL,NULL,s.name,s.evidence_id
    FROM call_site c JOIN import_slot s ON s.evidence_id=c.import_id
    WHERE (s.name='CreateThread' AND lower(s.library) IN ('kernel32.dll','kernelbase.dll'))
       OR (s.name='qsort' AND lower(s.library) IN ('msvcrt.dll','ucrtbase.dll','api-ms-win-crt-utility-l1-1-0.dll'))
 ) c ON c.image_id=a.image_id AND c.site=a.site AND c.position=a.position
 LEFT JOIN thunk t ON t.image_id=a.image_id AND t.start=a.value
 JOIN body_entry b ON b.image_id=a.image_id AND b.entry=CASE WHEN t.start IS NULL THEN a.value ELSE t.target END
 WHERE a.kind='address';
-- A registration by itself is not an invocation. This relation requires a
-- decoded indirect call, a bound function value and a passing or store site.
-- Across entries the storage match gives no order or last-writer guarantee.
CREATE VIEW callback_invocation AS
 SELECT t.image_id,t.site,t.source_id,t.origin_id,t.body_id,t.raw_target,t.target,t.kind,
        t.argument_id,t.write_id,t.object_id,t.setter_id,
        coalesce(a.image_id,w.image_id) AS registration_image_id,
        coalesce(a.site,w.site) AS registration_site,a.position,w.image_id AS write_image_id,
        w.site AS write_site,p.definition AS definition,'candidate' AS confidence,
        CASE WHEN w.evidence_id IS NULL THEN 'parameter_call'
             WHEN w.image_id=p.image_id AND w.entry=p.entry THEN 'prior_store' ELSE 'shared_storage' END AS basis
 FROM pointer_target t JOIN pointer_fact p ON p.evidence_id=t.source_id
 JOIN transfer i ON i.image_id=t.image_id AND i.site=t.site AND i.kind='indirect_call'
 LEFT JOIN pointer_fact a ON a.evidence_id=t.argument_id
 LEFT JOIN pointer_fact w ON w.evidence_id=t.write_id
 WHERE t.kind<>'field_writer' AND (
       (p.kind IN ('parameter','return_value','field','pointee','result_field','frame')
        AND a.role='argument' AND t.kind<>'dynamic_lookup')
    OR (w.role='write' AND (w.image_id<>p.image_id OR w.entry IS NOT p.entry
                            OR w.site<coalesce(p.definition,p.site))));
CREATE VIEW function_range AS
 SELECT r.body_id,b.image_id,r.section,r.start,r.end,r.size,r.file_start,r.file_end,
        b.evidence_id,b.origin,b.certainty
 FROM body b JOIN body_range r ON b.id=r.body_id;
-- These are image declarations and exact entry matches, not site instrumentation or
-- runtime enforcement. A negative lookup requires a complete, present function table.
CREATE VIEW function_protection AS
 WITH entries AS (
   SELECT image_id,body_id,entry FROM body_entry
   UNION ALL SELECT image_id,NULL,NULL FROM image_protection
 )
 SELECT b.body_id,b.image_id,p.cfg_declared,
   CASE WHEN p.cfg_declared='not_applicable' THEN 'not_applicable'
        WHEN g.flags IS NULL THEN 'unknown'
        WHEN g.flags & 256 THEN 'set' ELSE 'clear' END AS cfg_instrumented,
   CASE WHEN p.cfg_declared='not_applicable' THEN 'not_applicable'
        WHEN g.present IS NULL THEN 'unknown' WHEN g.present THEN 'present'
        ELSE 'absent' END AS guard_table_present,
   CASE WHEN p.cfg_declared='not_applicable' OR g.present=0 THEN 'not_applicable'
        WHEN g.present IS NULL THEN 'unknown'
        WHEN t.evidence_id IS NOT NULL THEN 'recorded'
        WHEN b.entry IS NOT NULL AND g.present=1 AND c.status IN ('complete','empty')
             AND c.losses=0 AND c.expected=c.raw_records THEN 'not_listed'
        ELSE 'unknown' END AS guard_membership,
   p.cet_compat,p.shstk,p.ibt,'unknown' AS runtime_enforcement,'image' AS scope,
   p.evidence_id,g.evidence_id AS guard_evidence_id,t.evidence_id AS entry_evidence_id,
   b.entry,g.flags AS guard_flags,t.flags AS entry_flags
 FROM entries b JOIN image_protection p USING(image_id)
 LEFT JOIN guard_table g USING(image_id)
 LEFT JOIN image_family c ON c.image_id=b.image_id AND c.family='guard_cf'
 LEFT JOIN guard_target t ON t.image_id=b.image_id AND t.target=b.entry;
-- A public has no extent. Keep all exact entry matches without inventing
-- a source definition or counting each linkage spelling as a measured owner.
CREATE VIEW entry_alias AS
 SELECT b.image_id,b.body_id,b.entry,p.id AS instance_id,p.definition_id,n.spelling,
        p.evidence_id,b.evidence_id AS body_evidence_id
 FROM instance p JOIN name n ON n.definition_id=p.definition_id AND n.kind='linkage'
 JOIN definition d ON d.id=p.definition_id JOIN unit u ON u.id=d.unit_id
 JOIN body_entry b ON b.image_id=u.image_id AND b.entry=p.start
 WHERE p.kind='public' AND p.body_id IS NULL;
CREATE VIEW vtable_slot AS
 SELECT s.*,v.class_rva,v.object_offset,c.raw_name,t.start AS thunk,
        CASE WHEN t.start IS NULL THEN s.target ELSE t.target END AS final_target,
        b.body_id,t.evidence_id AS thunk_evidence_id,v.evidence_id AS table_evidence_id
 FROM slot_record s LEFT JOIN vtable v USING(image_id,address_point)
 LEFT JOIN class_descriptor c ON c.image_id=s.image_id AND c.descriptor=v.class_rva
 LEFT JOIN thunk t ON t.image_id=s.image_id AND t.start=s.target
 LEFT JOIN body_entry b ON b.image_id=s.image_id AND b.entry=
   CASE WHEN t.start IS NULL THEN s.target ELSE t.target END;
CREATE VIEW address_taken AS
 SELECT a.image_id,a.site,b.entry AS target,a.kind,a.evidence_id,b.body_id,b.evidence_id AS body_evidence_id,
        a.target AS raw_target,t.evidence_id AS thunk_evidence_id
 FROM address_use a LEFT JOIN thunk t ON t.image_id=a.image_id AND t.start=a.target
 JOIN body_entry b ON b.image_id=a.image_id AND b.entry=CASE WHEN t.start IS NULL THEN a.target ELSE t.target END
 UNION ALL
 SELECT s.image_id,s.slot,s.final_target,'vtable',s.evidence_id,s.body_id,b.evidence_id,s.target,s.thunk_evidence_id
 -- Resolve the optional thunk before probing bodies, not all slots per body.
 FROM vtable_slot s CROSS JOIN body b ON b.id=s.body_id;
CREATE VIEW call AS
 SELECT c.*,t.kind AS transfer_kind,t.target AS raw_target,i.library,i.name AS import_name,i.ordinal,
        (SELECT CASE WHEN count(*)=1 THEN min(body_id) END FROM transfer_body b
         WHERE b.image_id=c.image_id AND b.site=c.site AND b.role='caller') AS caller_body_id,
        (SELECT CASE WHEN count(*)=1 THEN min(body_id) END FROM body_entry b
         WHERE b.image_id=c.image_id AND b.entry=c.target) AS target_body_id,t.file_offset
 FROM call_site c JOIN transfer t USING(image_id,site) LEFT JOIN import_slot i ON i.evidence_id=c.import_id;
CREATE VIEW indirect_call AS
 SELECT c.*,t.base_register,t.index_register,t.displacement,t.loaded_slot,t.resolution AS operand
 FROM call c JOIN transfer t USING(image_id,site)
 WHERE t.kind IN ('indirect_call','indirect_tail_candidate');
CREATE VIEW virtual_path AS
 SELECT s.image_id,s.site,s.type_evidence_id,s.operand_site,o.target_image_id,o.class_rva,
        o.receiver_offset,o.address_point,g.byte_offset,o.target,o.body_id,o.table_evidence_id,
        o.slot_evidence_id,s.shared,o.import_id,o.table_image_id
 FROM virtual_source s JOIN virtual_set g USING(set_id,image_id) JOIN virtual_option o USING(set_id)
 WHERE s.shared OR NOT EXISTS(SELECT 1 FROM receiver_store x WHERE x.image_id=s.image_id AND x.site=s.site)
    OR EXISTS(SELECT 1 FROM receiver_store x WHERE x.image_id=s.image_id AND x.site=s.site
              AND x.table_evidence_id=o.table_evidence_id);
CREATE VIEW virtual_target AS
 SELECT image_id,site,type_evidence_id,operand_site,target_image_id,class_rva,
        receiver_offset,address_point,byte_offset,target,body_id,table_evidence_id,slot_evidence_id,
        import_id,table_image_id
 FROM virtual_path;
-- Imported functions a site may reach. evidence_id is the table slot or the
-- origin of the pointer. image_id is the calling image, while the import
-- belongs to the image of the class or the value.
CREATE VIEW external_target AS
 SELECT s.image_id,s.site,o.import_id,CAST('virtual_slot' AS TEXT) AS kind,o.slot_evidence_id AS evidence_id,
        s.type_evidence_id,s.operand_site,o.table_image_id,o.class_rva,o.receiver_offset,
        o.address_point,o.stub,o.table_evidence_id,CAST(NULL AS TEXT) AS source_id,
        CAST(NULL AS TEXT) AS write_id,CAST(NULL AS TEXT) AS argument_id
 FROM virtual_source s JOIN virtual_import o ON o.set_id=s.set_id AND NOT o.pure_virtual
 WHERE s.shared OR NOT EXISTS(SELECT 1 FROM receiver_store x WHERE x.image_id=s.image_id AND x.site=s.site)
    OR EXISTS(SELECT 1 FROM receiver_store x WHERE x.image_id=s.image_id AND x.site=s.site
              AND x.table_evidence_id=o.table_evidence_id)
 UNION ALL
 SELECT image_id,site,import_id,kind,evidence_id,CAST(NULL AS TEXT),CAST(NULL AS TEXT),CAST(NULL AS TEXT),
        CAST(NULL AS TEXT),CAST(NULL AS INTEGER),CAST(NULL AS TEXT),CAST(NULL AS TEXT),CAST(NULL AS TEXT),
        source_id,write_id,argument_id
 FROM external_candidate;
-- Alternatives of a virtual call without a known destination. A site whose
-- constructor names the table keeps only the rows of that table.
CREATE VIEW unresolved_receiver AS
 SELECT s.image_id,s.site,s.type_evidence_id,s.operand_site,g.byte_offset,o.reason,o.class_name,
        o.table_image_id,o.class_rva,o.receiver_offset,o.address_point,o.table_evidence_id,
        o.slot_evidence_id,o.target,o.final_target,o.thunk_id,o.import_id
 FROM virtual_source s JOIN virtual_set g USING(set_id) JOIN virtual_unresolved o USING(set_id)
 WHERE s.shared OR NOT EXISTS(SELECT 1 FROM receiver_store x WHERE x.image_id=s.image_id AND x.site=s.site)
    OR EXISTS(SELECT 1 FROM receiver_store x WHERE x.image_id=s.image_id AND x.site=s.site
              AND x.table_evidence_id=o.table_evidence_id);
-- Match TEXT affinity in both arms so SQLite can push correlated site probes
-- into the indexes instead of building the full union for each lookup.
CREATE VIEW call_candidate AS
 SELECT * FROM candidate_record
 UNION ALL
 SELECT s.image_id,s.site,o.target,o.body_id,CAST('virtual_slot' AS TEXT),o.slot_evidence_id,s.type_evidence_id
 FROM virtual_source s JOIN virtual_option o USING(set_id)
 WHERE s.shared=1 AND o.representative=1;
CREATE VIEW call_target AS
 SELECT image_id,site,body_id,kind,evidence_id,type_evidence_id FROM call_destination;
-- This denominator covers only relocatable MSVC x64 tables with revision-1
-- RTTI. It is independent of how many slots the RTTI walk happened to emit.
CREATE VIEW receiver_inventory AS
 WITH counts AS (
   SELECT i.id AS image_id,i.evidence_id,
          (SELECT count(*) FROM relocation r WHERE r.image_id=i.id AND r.locator_candidate=1) AS headers,
          (SELECT count(*) FROM vtable v WHERE v.image_id=i.id) AS tables,
          i.format='PE' AND i.machine='x86-64' AND i.status='matched' AND i.sha256=i.expected_sha256
          AND p.status='matched' AND p.method='rsds_guid_age' AND p.sha256=p.expected_sha256 AS pinned
   FROM image i LEFT JOIN companion p ON p.image_id=i.id
 )
 SELECT c.*,
        CASE WHEN pinned IS NOT 1 THEN 'unverified_receiver_image'
          WHEN NOT EXISTS(SELECT 1 FROM image_family f WHERE f.image_id=c.image_id
                    AND f.family='relocations' AND f.status='complete' AND f.losses=0
                    AND f.raw_records=f.expected)
            OR EXISTS(SELECT 1 FROM relocation r WHERE r.image_id=c.image_id
                      AND (r.kind<>10 OR r.target IS NULL)) THEN 'incomplete_receiver_fixups'
          WHEN (SELECT count(DISTINCT family) FROM coverage f WHERE f.image_id=c.image_id
                 AND f.family IN ('class','class_base','vtable','vtable_slot','pdb.module','pdb.proc',
                                  'pdb.symbol','pdb.public') AND f.complete=1)<>8
            OR EXISTS(SELECT 1 FROM gap g WHERE g.image_id=c.image_id AND
                (g.family IN ('remaining_records','image','debug','symbols','image_facts','rtti',
                              'pdb.module','pdb.proc','pdb.symbol','pdb.public')
                 OR (g.family IN ('class','class_base','vtable','vtable_slot')
                     AND g.code NOT IN ('unknown_rtti_denominator','dynamic virtual base displacement',
                                        'MSVC vftable extent supported only by a native relocation prefix'))))
            THEN 'incomplete_receiver_metadata'
          WHEN headers<>tables OR EXISTS(SELECT 1 FROM unlisted_vtable u WHERE u.image_id=c.image_id)
            OR EXISTS(
            SELECT 1 FROM vtable v WHERE v.image_id=c.image_id AND
              (v.abi<>'MSVC' OR v.class_rva IS NULL OR v.object_offset IS NULL OR v.cd_offset<>0
               OR (SELECT count(*) FROM relocation r WHERE r.image_id=v.image_id
                   AND r.site=v.header AND r.target=v.locator AND r.locator_candidate=1)<>1
               OR (SELECT count(*) FROM vtable t WHERE t.image_id=v.image_id
                   AND t.address_point=v.address_point)<>1))
            THEN 'unmatched_receiver_header'
          WHEN EXISTS(
            SELECT 1 FROM class_descriptor d WHERE d.image_id=c.image_id AND
              (d.hierarchy IS NULL OR d.declared_bases IS NULL OR d.declared_bases<1
               OR (SELECT count(*) FROM class_descriptor x WHERE x.image_id=d.image_id
                   AND x.descriptor=d.descriptor)<>1
               OR d.declared_bases<>1+coalesce((
                 SELECT sum(x.declared_bases) FROM class_base b JOIN class_descriptor x
                 ON x.image_id=b.image_id AND x.descriptor=b.base_rva
                 WHERE b.image_id=d.image_id AND b.class_rva=d.descriptor),0)))
            THEN 'incomplete_receiver_hierarchy' END AS reason
 FROM counts c;
-- Expand complete objects toward their bases, independently of the site's
-- candidate walk in the other direction. Subtree sizes must strictly decrease.
CREATE VIEW receiver_layout AS
 WITH RECURSIVE layout(image_id,complete_rva,descriptor,displacement,subtree) AS (
   SELECT d.image_id,d.descriptor,d.descriptor,0,d.declared_bases FROM class_descriptor d
   WHERE EXISTS(SELECT 1 FROM vtable v WHERE v.image_id=d.image_id AND v.class_rva=d.descriptor)
   UNION
   SELECT l.image_id,l.complete_rva,b.base_rva,
          CASE WHEN b.virtual THEN x.object_offset ELSE l.displacement+b.object_offset END,d.declared_bases
   FROM layout l CROSS JOIN class_base b ON b.image_id=l.image_id AND b.class_rva=l.descriptor
   CROSS JOIN class_descriptor d ON d.image_id=b.image_id AND d.descriptor=b.base_rva
   LEFT JOIN virtual_base x ON x.image_id=l.image_id AND x.class_rva=l.complete_rva AND x.base_id=b.evidence_id
   WHERE d.declared_bases<l.subtree
 )
 SELECT l.image_id,l.complete_rva,l.descriptor,d.raw_name,l.displacement,v.evidence_id AS table_evidence_id
 FROM layout l JOIN class_descriptor d ON d.image_id=l.image_id AND d.descriptor=l.descriptor
 LEFT JOIN vtable v ON v.image_id=l.image_id AND v.class_rva=l.complete_rva AND v.object_offset=l.displacement;
-- Independent open-set witnesses. A public without a locator must name the
-- entire decorated owner and, for a secondary table, its precise base.
CREATE VIEW pdb_receiver_layout AS
 WITH RECURSIVE classes AS MATERIALIZED (
   SELECT p.* FROM pdb_class p WHERE p.byte_size>=8 AND NOT EXISTS(
     SELECT 1 FROM pdb_class x WHERE x.image_id=p.image_id AND x.unique_name=p.unique_name
       AND x.type_id<>p.type_id)
 ), prefixes(prefix) AS (VALUES ('??_7'),('??_S')),
 publics(image_id,owner,displacement,table_id,public_id) AS (
   SELECT p.image_id,p.type_id,0,v.evidence_id,s.evidence_id
   FROM classes p CROSS JOIN prefixes CROSS JOIN pdb_vftable s
     ON s.image_id=p.image_id AND s.name=prefix||substr(p.unique_name,5)||'6B@'
   JOIN vtable v USING(image_id,address_point)
   WHERE v.class_rva IS NULL AND v.locator IS NULL
   UNION ALL
   SELECT p.image_id,p.type_id,b.object_offset,v.evidence_id,s.evidence_id
   FROM classes p JOIN pdb_base b USING(image_id,type_id)
   CROSS JOIN prefixes CROSS JOIN pdb_vftable s ON s.image_id=p.image_id AND
      s.name=prefix||substr(p.unique_name,5)||'6B'||substr(b.base_name,5)||'@'
   JOIN vtable v USING(image_id,address_point)
   WHERE v.class_rva IS NULL AND v.locator IS NULL AND b.object_offset+8<=p.byte_size
 ), anchors(image_id,owner,displacement,table_id,public_id) AS (
   SELECT v.image_id,p.type_id,v.object_offset,v.evidence_id,NULL
   FROM vtable v JOIN class_descriptor d ON d.image_id=v.image_id AND d.descriptor=v.class_rva
   JOIN classes p ON p.image_id=d.image_id AND p.unique_name=d.raw_name
   WHERE v.object_offset>=0 AND v.object_offset+8<=p.byte_size
   UNION ALL
   -- The public omits class/struct tags; do not pick one of two owners.
   SELECT image_id,owner,displacement,table_id,public_id FROM publics
   GROUP BY image_id,table_id,public_id HAVING count(*)=1
 ), walk(image_id,owner,displacement,table_id,public_id,type_id,remaining) AS (
   SELECT a.*,a.owner,a.displacement FROM anchors a JOIN image i ON i.id=a.image_id
   WHERE i.format='PE' AND i.machine='x86-64' AND i.status='matched'
   UNION
   SELECT w.image_id,w.owner,w.displacement,w.table_id,w.public_id,c.type_id,w.remaining-b.object_offset
   FROM walk w JOIN pdb_base b USING(image_id,type_id) JOIN classes p USING(image_id,type_id)
   JOIN classes c ON c.image_id=b.image_id AND c.unique_name=b.base_name
   WHERE b.object_offset<=w.remaining AND b.object_offset+c.byte_size<=p.byte_size
     AND NOT EXISTS (
       SELECT 1 FROM class_descriptor d JOIN class_base e ON e.image_id=d.image_id AND e.class_rva=d.descriptor
       JOIN class_descriptor t ON t.image_id=e.image_id AND t.descriptor=e.base_rva
       WHERE d.image_id=b.image_id AND d.raw_name=p.unique_name AND t.raw_name=b.base_name
         AND (e.virtual OR e.object_offset IS NOT b.object_offset))
 )
 SELECT w.image_id,w.owner AS complete_type_id,w.type_id,p.unique_name,w.displacement,
        w.table_id AS table_evidence_id,w.public_id,p.slots
 FROM walk w JOIN classes p USING(image_id,type_id) WHERE w.remaining=0;
CREATE VIEW receiver_assumptions AS
 SELECT '["build_complete","types_respected","abi_respected","msvc_x64_relocatable_rtti","readonly_data_unmodified","normal_entry","no_unrecorded_control_flow"]' AS assumptions;
-- Status is about destinations, not whether a tail candidate executes, which
-- source line owns it, or which of several names at an entry was intended.
CREATE VIEW call_answer AS
 WITH classified AS (
   SELECT image_id,site,target_proof,target_reason,evidence_id,
          CASE WHEN target_proof IN ('direct_operand','address_operand','thunk_chain','import_binding')
                 THEN 'exact'
               WHEN target_proof IN ('address_selection','constant_lookup','readonly_table','receiver_tables')
                 THEN 'closed' END AS supported
   FROM call_site
 )
 SELECT image_id,site,
        CASE WHEN target_reason IS NULL AND supported IS NOT NULL THEN supported ELSE 'open' END AS status,
        CASE WHEN target_proof IS NULL THEN coalesce(target_reason,'missing_target_evidence')
             WHEN supported IS NULL THEN 'unsupported_target_proof'
             ELSE target_reason END AS reason,
        CASE (CASE WHEN target_reason IS NULL THEN target_proof END)
          WHEN 'address_selection' THEN '["normal_entry","abi_respected","no_unrecorded_control_flow"]'
          WHEN 'readonly_table' THEN '["normal_entry","abi_respected","no_unrecorded_control_flow","readonly_data_unmodified"]'
          WHEN 'receiver_tables' THEN (SELECT assumptions FROM receiver_assumptions)
          WHEN 'constant_lookup' THEN '["build_complete","loader_uses_listed_module","exports_unmodified"]'
          WHEN 'import_binding' THEN '["loader_uses_listed_module","exports_unmodified"]'
          WHEN 'address_operand' THEN '["normal_entry","abi_respected","no_unrecorded_control_flow"]'
          ELSE '[]' END AS assumptions,
        CASE WHEN supported IS NOT NULL AND target_reason IS NULL THEN target_proof END AS proof_kind,evidence_id
 FROM classified;
CREATE VIEW call_destination AS
 SELECT c.image_id,c.site,c.image_id AS target_image_id,c.target,b.body_id,
        'recorded' AS kind,c.evidence_id,NULL AS type_evidence_id
 FROM call_site c CROSS JOIN body_entry b ON b.image_id=c.image_id AND b.entry=c.target
 UNION ALL
 SELECT c.image_id,c.site,b.image_id,c.target,c.body_id,c.kind,c.evidence_id,c.type_evidence_id
 FROM call_candidate c JOIN body b ON b.id=c.body_id;
CREATE VIEW call_source AS
 SELECT a.image_id,a.site,l.id AS line_id,s.id AS source_id,s.path,s.mapped_path,s.digest,
        l.line,l.end_line,l.col,l.end_col,l.discriminator,l.evidence_id,
        CASE WHEN l.col IS NULL THEN 'no_columns_in_symbols' END AS column_reason
 FROM call_line a JOIN line_span l ON l.id=a.line_id JOIN source s ON s.id=l.source_id;
-- A physical interval can have many distinct lexical owners. A line overlap alone
-- is not evidence that any particular one is responsible for a source construct.
-- Correlate the walk to the selected frame, not every inline site in the build.
CREATE VIEW call_inline_owner AS
 SELECT f.image_id,f.site,f.instance_id,i.id AS owner_id
 FROM call_inline f CROSS JOIN instance i
 WHERE i.kind<>'inline' AND i.id IN (
   WITH RECURSIVE parents(id) AS (
     SELECT f.instance_id
     UNION
     SELECT p.parent_id FROM parents a JOIN instance p ON p.id=a.id WHERE p.parent_id IS NOT NULL
   )
   SELECT id FROM parents
 );
CREATE VIEW call_context AS
 WITH owners AS (
   SELECT image_id,site,instance_id,owner_id FROM call_inline_owner
   UNION ALL
   SELECT c.image_id,c.site,i.id,i.id FROM call_site c
   JOIN transfer_body b USING(image_id,site) JOIN instance i ON i.body_id=b.body_id
   WHERE b.role='caller' AND i.kind<>'inline' AND NOT EXISTS (
      SELECT 1 FROM call_inline_owner f WHERE f.image_id=c.image_id AND f.site=c.site AND f.owner_id=i.id)
 )
 SELECT o.image_id,o.site,o.instance_id AS context_id,o.owner_id,i.definition_id,i.body_id,
        i.inline_copy_id,i.evidence_id
 FROM owners o JOIN instance i ON i.id=o.instance_id;
-- Do not fan the physical site's alternatives back out to every folded owner.
CREATE VIEW context_virtual_target AS
 SELECT v.image_id,v.site,c.context_id,c.owner_id,v.type_evidence_id,v.operand_site,
        v.target_image_id,v.class_rva,v.receiver_offset,v.address_point,v.byte_offset,
        v.target,v.body_id,v.table_evidence_id,v.slot_evidence_id,v.table_image_id
 FROM virtual_target v JOIN debug_signature d ON d.evidence_id=v.type_evidence_id
       AND d.image_id=v.image_id
 JOIN call_context c ON c.image_id=v.image_id AND c.site=v.site AND c.context_id=d.instance_id;
CREATE VIEW context_source AS
 SELECT c.image_id,c.site,c.context_id,c.owner_id,s.line_id,s.source_id,s.line,s.end_line,
        s.col,s.end_col,s.column_reason,s.evidence_id,a.attribution,o.object_id
 FROM call_context c JOIN call_source s USING(image_id,site)
 JOIN line_instance a ON a.line_id=s.line_id AND a.instance_id=c.context_id
 LEFT JOIN object_line o USING(line_id,instance_id);
CREATE VIEW context_partition AS
 SELECT c.*,EXISTS(SELECT 1 FROM call_context x WHERE x.image_id=c.image_id AND x.site=c.site
                    AND x.context_id<>c.context_id) AS shared
 FROM call_context c;
CREATE VIEW context_destination AS
 SELECT c.image_id,c.site,c.context_id,c.owner_id,d.target_image_id,d.target,d.body_id,
        d.kind,d.evidence_id,d.type_evidence_id
 FROM context_partition c JOIN call_destination d USING(image_id,site)
 WHERE d.kind<>'virtual_slot' AND (d.kind IN ('recorded','import') OR NOT c.shared)
 UNION ALL
 SELECT image_id,site,context_id,owner_id,target_image_id,target,body_id,
        'virtual_slot',slot_evidence_id,type_evidence_id FROM context_virtual_target;
CREATE VIEW context_answer AS
 WITH answers AS (
   SELECT c.*,a.status,a.reason,a.assumptions,a.proof_kind,
          a.proof_kind IS 'receiver_tables'
            OR coalesce(a.reason,'') IN ('receiver_set_incomplete','receiver_slot_not_resolved') AS receiver,
          p.context_id IS NOT NULL AS certified,
          c.shared AND EXISTS(SELECT 1 FROM candidate_record p WHERE p.image_id=c.image_id AND p.site=c.site
                              AND p.kind NOT IN ('virtual_slot','import')) AS unassigned
   FROM context_partition c JOIN call_answer a USING(image_id,site)
   LEFT JOIN receiver_proof p USING(image_id,site,context_id)
 )
 SELECT c.image_id,c.site,c.context_id,c.owner_id,
        CASE WHEN unassigned THEN 'open' WHEN receiver THEN
               CASE WHEN certified THEN 'closed' ELSE 'open' END ELSE c.status END AS status,
        CASE WHEN unassigned THEN 'ambiguous_context_destination'
             WHEN receiver AND certified THEN NULL
             WHEN receiver AND NOT EXISTS(
               SELECT 1 FROM virtual_target v JOIN debug_signature d ON d.evidence_id=v.type_evidence_id
               WHERE v.image_id=c.image_id AND v.site=c.site AND d.instance_id=c.context_id)
              AND NOT EXISTS(
               SELECT 1 FROM external_target v JOIN debug_signature d ON d.evidence_id=v.type_evidence_id
               WHERE v.image_id=c.image_id AND v.site=c.site AND d.instance_id=c.context_id)
             THEN CASE WHEN EXISTS(
               SELECT 1 FROM unresolved_receiver v JOIN debug_signature d ON d.evidence_id=v.type_evidence_id
               WHERE v.image_id=c.image_id AND v.site=c.site AND d.instance_id=c.context_id
                 AND v.table_evidence_id IS NOT NULL)
               THEN 'receiver_slot_not_resolved' ELSE 'receiver_table_not_identified' END
             WHEN receiver THEN 'receiver_set_incomplete' ELSE c.reason END AS reason,
        CASE WHEN unassigned THEN '[]' WHEN receiver THEN
               CASE WHEN certified THEN (SELECT assumptions FROM receiver_assumptions) ELSE '[]' END
             ELSE c.assumptions END AS assumptions,
        CASE WHEN NOT unassigned THEN CASE WHEN receiver THEN
               CASE WHEN certified THEN 'receiver_tables' END ELSE c.proof_kind END END AS proof_kind,c.evidence_id,
        CASE WHEN NOT EXISTS(SELECT 1 FROM call_line l JOIN line_instance i USING(line_id)
                             WHERE l.image_id=c.image_id AND l.site=c.site AND i.instance_id=c.context_id)
                  THEN 'missing_context_source'
             WHEN EXISTS(SELECT 1 FROM call_line l JOIN line_instance i USING(line_id)
                         WHERE l.image_id=c.image_id AND l.site=c.site AND i.instance_id=c.context_id
                           AND i.attribution<>'exact') THEN 'ambiguous_context_source' END AS source_reason
 FROM answers c;
CREATE VIEW inlined_at AS
 SELECT u.image_id,i.inline_copy_id,i.id AS instance_id,i.definition_id,d.compiler_id,i.parent_id,
        i.body_id AS host_body_id,i.start,i.end,d.source_id,d.line,d.col,
        CASE WHEN d.col IS NULL THEN 'no_columns_in_symbols' END AS column_reason,i.evidence_id
 FROM instance i JOIN definition d ON d.id=i.definition_id JOIN unit u ON u.id=d.unit_id
 WHERE i.kind='inline';
-- Line of the invocation in the immediate parent, not the inlinee declaration.
-- Each disjoint extent retains its own evidence; never pick the first line of a group.
CREATE VIEW inline_invocation AS
 WITH positions AS (
   SELECT i.image_id,i.inline_copy_id,i.instance_id,i.parent_id,l.id AS line_id,l.source_id,
          l.line AS call_line,l.col AS call_col,
          CASE WHEN l.col IS NULL THEN 'no_columns_in_symbols' END AS column_reason,
          l.evidence_id
   FROM inlined_at i JOIN line_instance a ON a.instance_id=i.parent_id AND a.attribution='exact'
   JOIN line_span l ON l.id=a.line_id AND l.start<=i.start AND l.end>i.start
 )
 SELECT p.*,CASE WHEN count(*) OVER (PARTITION BY p.instance_id)=1
                 THEN 'exact' ELSE 'ambiguous' END AS attribution
 FROM positions p;
CREATE VIEW unscanned AS
 SELECT image_id,start,end,code AS reason,evidence_id FROM gap WHERE family='transfers';
CREATE VIEW family_status AS
 WITH totals AS (
   SELECT image_id,family,units,
          CASE WHEN count(expected)=count(*) THEN sum(expected) END AS expected,
          sum(read) AS read,sum(emitted) AS emitted,sum(coalesced) AS coalesced,
          sum(skipped) AS skipped,sum(unsupported) AS unsupported,sum(malformed) AS malformed,
          min(complete) AS processed
   FROM coverage GROUP BY image_id,family,units
 ), losses AS (
   SELECT image_id,family,count(*) AS gaps FROM gap GROUP BY image_id,family
 )
 SELECT image_id,family,units,expected,read,emitted,coalesced,skipped,unsupported,malformed,
        coalesce(gaps,0) AS gaps,coalesce(processed,0) AND gaps IS NULL AS complete
 FROM totals FULL OUTER JOIN losses USING(image_id,family);
-- A state belongs to a particular recorded identity. An inline host is not
-- an out-of-line body of its inlinee. A sized image symbol records a body
-- but, like a public, is not an independent compiler definition.
-- is_shared and is_split are independent positive record flags for physical
-- owners. A zero is not a completeness claim. NULL means no such owner.
CREATE VIEW function_state AS
 WITH recorded AS NOT MATERIALIZED (
   SELECT i.definition_id,i.body_id,CASE WHEN e.format='image' THEN 'symbol' ELSE i.kind END AS kind
   FROM instance i JOIN evidence e ON e.id=i.evidence_id
   WHERE i.kind IN ('standalone','fragment') AND i.body_id IS NOT NULL
 ), physical AS (
   SELECT DISTINCT definition_id,body_id,kind FROM recorded
   UNION ALL SELECT DISTINCT definition_id,body_id,'public' FROM entry_alias
 ), states AS (
   SELECT u.image_id,d.id AS definition_id,p.body_id,p.kind,
          CASE WHEN p.kind='fragment' THEN 'code_part'
               WHEN p.kind='standalone' AND EXISTS(
                 SELECT 1 FROM recorded i WHERE i.body_id=p.body_id AND i.kind='standalone'
                   AND i.definition_id<>d.id) THEN 'folded'
               WHEN p.body_id IS NOT NULL THEN 'body'
               WHEN EXISTS(SELECT 1 FROM instance i WHERE i.definition_id=d.id AND i.kind='inline') THEN
                 CASE WHEN d.compiler_id<>'' AND u.image_id IN (SELECT image_id FROM checked_pdb_procedures)
                       AND NOT EXISTS(
                         SELECT 1 FROM instance i LEFT JOIN instance host ON host.id=i.parent_id
                         WHERE i.definition_id=d.id AND i.kind='inline'
                           AND (i.attribution IS NOT 'exact' OR i.body_id IS NULL OR host.attribution IS NOT 'exact'
                                OR host.start IS NULL OR host.end IS NULL
                                OR host.body_id IS NOT i.body_id OR host.start>i.start OR host.end<i.end))
                       AND NOT EXISTS(
                       SELECT 1 FROM name n JOIN name other ON other.spelling=n.spelling
                       JOIN instance i ON i.definition_id=other.definition_id
                       JOIN body b ON b.id=i.body_id
                       WHERE n.definition_id=d.id AND n.kind='original' AND i.kind='standalone'
                         AND b.image_id=u.image_id)
                      THEN 'inlined_only' ELSE 'no_body_found' END
               WHEN d.id IN (SELECT definition_id FROM removal_proof) THEN 'not_in_binary'
               ELSE 'no_body_found' END AS state,
          d.evidence_id
   FROM definition d JOIN unit u ON u.id=d.unit_id LEFT JOIN physical p ON p.definition_id=d.id
 )
 SELECT image_id,definition_id,body_id,state,
        CASE WHEN state='no_body_found' THEN
          CASE WHEN EXISTS(SELECT 1 FROM object_procedure o WHERE o.definition_id=states.definition_id)
               THEN 'unverified_object_removal'
               WHEN EXISTS(SELECT 1 FROM instance i WHERE i.definition_id=states.definition_id AND i.kind='inline')
               THEN 'unverified_standalone_absence' ELSE 'missing_body_or_removal_proof' END
        END AS reason,
        CASE WHEN state='not_in_binary' THEN coalesce(
            (SELECT x.evidence_id FROM build_decision x WHERE x.definition_id=states.definition_id),
            evidence_id) ELSE evidence_id END AS evidence_id,
        CASE WHEN kind IN ('standalone','fragment') THEN EXISTS(
          SELECT 1 FROM recorded i WHERE i.body_id=states.body_id AND i.kind IN ('standalone','fragment')
            AND i.definition_id<>states.definition_id) END AS is_shared,
        CASE WHEN kind IN ('standalone','fragment') THEN EXISTS(
          SELECT 1 FROM instance f JOIN instance p ON p.id=f.parent_id AND p.kind='standalone'
          WHERE f.kind='fragment' AND f.definition_id=states.definition_id AND f.definition_id=p.definition_id
            AND f.attribution='exact' AND p.attribution='exact'
            AND states.body_id IN (p.body_id,f.body_id) AND p.body_id IS NOT NULL AND f.body_id IS NOT NULL
            AND (p.end<=f.start OR f.end<=p.start)) END AS is_split
 FROM states
 UNION ALL SELECT image_id,NULL,NULL,'import',NULL,evidence_id,NULL,NULL FROM import_slot
 UNION ALL SELECT image_id,NULL,NULL,'thunk',NULL,evidence_id,NULL,NULL FROM debug_thunk;
-- Count physical call references once per destination, not once per name,
-- alternative path or logical caller. NULL owner includes competing owners.
CREATE VIEW individual_reference AS
 WITH refs(body_id,image_id,site) AS (
   SELECT b.id,c.image_id,c.site FROM body b CROSS JOIN body_range r ON r.body_id=b.id
   CROSS JOIN call_site c INDEXED BY calls_by_target ON c.image_id=b.image_id AND c.target=r.start
   UNION SELECT body_id,image_id,site FROM candidate_record
 )
 SELECT d.body_id,d.image_id,d.site,
        (SELECT CASE WHEN count(*)=1 THEN min(o.body_id) END FROM transfer_body o
         WHERE o.image_id=d.image_id AND o.site=d.site AND o.role='caller') AS owner_id,
        c.evidence_id
 FROM refs d CROSS JOIN call_site c USING(image_id,site);
CREATE VIEW shared_reference_site AS
 SELECT s.set_id,s.image_id,s.site,
       (SELECT CASE WHEN count(*)=1 THEN min(o.body_id) END FROM transfer_body o
        WHERE o.image_id=s.image_id AND o.site=s.site AND o.role='caller') AS owner_id,
       c.evidence_id
 FROM virtual_source s JOIN call_site c USING(image_id,site) WHERE s.shared=1;
CREATE VIEW virtual_body AS SELECT DISTINCT set_id,body_id FROM virtual_option;
CREATE VIEW caller_reference AS
 SELECT * FROM individual_reference
 UNION ALL
 SELECT b.body_id,s.image_id,s.site,s.owner_id,s.evidence_id
 FROM shared_reference_site s JOIN virtual_body b USING(set_id);
-- A filename match is a possible provider, not evidence of loader selection.
-- Do not fold ELF names or assign its undefined symbols to a DT_NEEDED row.
CREATE VIEW dependency_provider AS
 WITH matches AS (
   SELECT d.image_id,d.kind,d.library,d.file_offset,d.evidence_id,m.image_id AS provider_image_id,
          count(m.image_id) OVER (PARTITION BY d.evidence_id) AS provider_count,
          p.status,p.sha256,p.expected_sha256,p.format,p.machine,i.format AS requester_format,
          i.machine AS requester_machine
   FROM dependency d JOIN image i ON i.id=d.image_id
   LEFT JOIN module m ON (i.format='PE' AND m.name=d.library)
                      OR (i.format='ELF' AND m.name COLLATE BINARY=d.library)
   LEFT JOIN image p ON p.id=m.image_id
 )
 SELECT image_id,kind,library,file_offset,evidence_id,provider_image_id,provider_count,
        CASE WHEN provider_count=0 THEN 'provider_not_listed'
             WHEN provider_count>1 THEN 'ambiguous_provider'
             WHEN status IS NOT 'matched' OR format IS NOT requester_format
               OR machine IS NOT requester_machine THEN 'incompatible_provider'
             WHEN length(sha256) IS NOT 64 OR sha256 IS NOT expected_sha256 THEN 'unpinned_provider'
             ELSE 'provider_candidate_only' END AS reason
 FROM matches;
-- Keep original evidence (including duplicates, interior addresses and
-- addresses with no known body). Neither metadata nor a write is a call.
CREATE VIEW caller_address(image_id,target,site,kind,evidence_id) AS
 SELECT image_id,target,site,kind,evidence_id FROM address_use
 UNION ALL SELECT image_id,target,NULL,'root:'||kind,evidence_id FROM root
 UNION ALL SELECT image_id,target,entry,'guard_cf',evidence_id FROM guard_target
 UNION ALL SELECT image_id,target,slot,'vtable',evidence_id FROM slot_record WHERE target IS NOT NULL
 UNION ALL SELECT image_id,target,start,'thunk',evidence_id FROM thunk WHERE target IS NOT NULL
 UNION ALL SELECT image_id,value,site,'pointer:'||role,evidence_id FROM pointer_fact
           WHERE kind='address' AND value IS NOT NULL;
CREATE VIEW caller_gap AS
 SELECT * FROM gap WHERE family IN ('remaining_records','symbols','debug','transfers','function_bytes',
   'executable_bytes','call','indirect_call','address_taken','thunk','imports','exports','root',
   'inventory','vtable','vtable_slot','class','class_base','pdb.proc','pdb.symbol','pdb.module',
   'delay_imports','identity','image','image_facts','entry','tls_callbacks','initializers','handlers',
   'relocations','data_slots','guard_cf','guard_target','dependencies','caller_inventory',
   'code_addresses','caller_partition','function_ranges','rtti','unscanned','pointer_paths','stub_probes');
-- The narrow closed case is about static entries in the pinned images, not
-- runtime reachability or an exhaustive set of source-level names. Positive
-- denominators are mandatory even when all the corresponding tables are empty.
CREATE VIEW caller_inventory AS
 WITH required(family) AS (VALUES ('dependencies'),('imports'),('delay_imports'),('exports'),
    ('entry'),('handlers'),('initializers'),('tls_callbacks'),('data_slots'),('relocations')),
 facts AS (
   SELECT i.id AS image_id,i.status AS image_status,i.format,i.machine,
          length(i.sha256)=64 AND i.sha256=i.expected_sha256 AS pinned,
          CASE WHEN b.options LIKE 'mode=functions;%' THEN 'functions'
               WHEN b.options LIKE 'max_records=%' THEN 'audit' END AS mode,
          (SELECT count(*) FROM dependency d WHERE d.image_id=i.id) AS dependencies,
          (SELECT count(*) FROM import_slot s WHERE s.image_id=i.id) AS imports,
          s.transfers,s.call_sites,s.indirect_sites,s.open_sites,s.other_paths,
          s.address_records,CASE WHEN b.options NOT LIKE 'mode=functions;%' THEN s.roots END AS roots,
          s.unbounded_bodies,i.evidence_id
   FROM image i JOIN build b ON b.id=i.build_id LEFT JOIN caller_scan s ON s.image_id=i.id
 )
 SELECT f.*,
   CASE WHEN image_status IS NOT 'matched' THEN 'unverified_image'
        WHEN EXISTS(SELECT 1 FROM gap g WHERE g.image_id=f.image_id
          AND g.family IN ('remaining_records','image','identity','image_facts')) THEN 'incomplete_image'
        WHEN NOT EXISTS(SELECT 1 FROM image_family d JOIN coverage c USING(image_id,family,evidence_id)
          WHERE d.image_id=f.image_id AND d.family='dependencies' AND c.scope=d.image_id
            AND d.status IN ('complete','empty') AND d.losses=0 AND d.expected=d.raw_records
            AND d.raw_records=f.dependencies AND c.complete=1 AND c.emitted=f.dependencies)
          THEN 'dependency_inventory_incomplete'
        WHEN mode='functions' THEN 'function_scope_only'
        WHEN mode IS NOT 'audit' THEN 'unsupported_caller_model'
        WHEN pinned IS NOT 1 THEN 'unpinned_image'
        WHEN format IS NOT 'PE' OR machine IS NOT 'x86-64' THEN 'unsupported_caller_model'
        WHEN dependencies>0 OR imports>0 OR EXISTS(SELECT 1 FROM dynamic_lookup l
          WHERE l.image_id=f.image_id) THEN 'provider_boundary'
        WHEN NOT EXISTS(SELECT 1 FROM coverage c WHERE c.image_id=f.image_id
          AND c.family='executable_bytes' AND c.scope=f.image_id AND c.complete=1
          AND c.expected=c.read AND c.read>0 AND c.skipped=0) THEN 'code_not_decoded'
        WHEN NOT EXISTS(SELECT 1 FROM coverage c WHERE c.image_id=f.image_id
          AND c.family='caller_partition' AND c.scope=f.image_id AND c.complete=1
          AND c.expected=1 AND c.read=1) THEN 'incomplete_body_partition'
        WHEN EXISTS(SELECT 1 FROM required r WHERE NOT EXISTS(
          SELECT 1 FROM image_family d JOIN coverage c USING(image_id,family,evidence_id)
          WHERE d.image_id=f.image_id AND d.family=r.family AND c.scope=d.image_id
            AND d.status IN ('complete','empty') AND d.losses=0 AND d.expected=d.raw_records
            AND c.complete=1 AND c.read=d.raw_records AND c.emitted=d.emitted
            AND c.expected=d.expected AND c.skipped=0 AND c.malformed=0 AND c.unsupported=0))
          OR NOT EXISTS(SELECT 1 FROM guard_table t JOIN image_family d USING(image_id)
            JOIN coverage c ON c.image_id=d.image_id AND c.evidence_id=d.evidence_id
              AND c.family=d.family AND c.scope=d.image_id
            WHERE t.image_id=f.image_id AND d.family='guard_cf' AND d.losses=0
              AND ((t.present=0 AND d.status='missing') OR (t.present=1 AND c.complete=1
                AND d.status IN ('complete','empty')
                AND d.expected=d.raw_records AND d.emitted=d.raw_records)))
          THEN 'address_inventory_incomplete'
        WHEN open_sites>0 THEN 'open_call_targets'
        WHEN indirect_sites>0 THEN 'indirect_paths'
        WHEN other_paths>0 THEN 'unclassified_paths'
        WHEN call_sites IS NOT (SELECT count(*) FROM transfer t WHERE t.image_id=f.image_id
              AND t.kind IN ('direct_call','tail_candidate')) THEN 'missing_caller_coverage'
        WHEN (SELECT count(DISTINCT c.family) FROM coverage c WHERE c.image_id=f.image_id
          AND c.scope=f.image_id AND c.family IN ('identity','transfers','call','indirect_call',
              'code_addresses','unscanned') AND c.complete=1 AND coalesce(c.skipped,0)=0
          AND coalesce(c.unsupported,0)=0 AND coalesce(c.malformed,0)=0
          AND CASE c.family WHEN 'transfers' THEN c.emitted=f.transfers
                            WHEN 'call' THEN c.emitted=f.call_sites
                            WHEN 'indirect_call' THEN c.emitted=f.indirect_sites
                            WHEN 'code_addresses' THEN c.expected=c.read AND c.read>0
                            WHEN 'unscanned' THEN c.emitted=0 ELSE c.read=1 END)<>6
          OR EXISTS(SELECT 1 FROM gap g WHERE g.image_id=f.image_id AND g.family IN
            ('transfers','executable_bytes','caller_partition','call','indirect_call','code_addresses',
             'entry','initializers','exports','handlers','tls_callbacks','data_slots','relocations',
             'imports','delay_imports','dependencies')) THEN 'missing_caller_coverage'
        WHEN unbounded_bodies IS NOT 0 THEN 'possible_fallthrough'
        WHEN EXISTS(SELECT 1 FROM thunk t WHERE t.image_id=f.image_id) THEN 'thunk_boundary'
   END AS reason
 FROM facts f;
CREATE VIEW caller_census AS
 WITH inventory AS MATERIALIZED (
   SELECT i.image_id,coalesce(i.reason,CASE WHEN NOT EXISTS(SELECT 1 FROM coverage c
           WHERE c.image_id=i.image_id AND c.family='caller_inventory' AND c.scope=i.image_id
             AND c.complete=1 AND c.expected=1 AND c.read=1 AND c.emitted=1)
           THEN 'missing_caller_coverage' END) AS reason FROM caller_inventory i
 ),
 blocker AS MATERIALIZED (
   SELECT image_id,reason FROM inventory WHERE reason IS NOT NULL ORDER BY image_id LIMIT 1
 ), census AS (
   SELECT b.image_id,b.id AS body_id,coalesce(r.reference_count,0) AS reference_count,
          coalesce(r.unknown_owner_count,0) AS unknown_owner_count,
          CASE WHEN r.unknown_owner_count>0 THEN 'unknown_reference_owner'
               WHEN x.reason IS NOT NULL THEN x.reason
               WHEN NOT EXISTS(SELECT 1 FROM body_range p WHERE p.body_id=b.id
                               AND p.file_start IS NOT NULL) THEN 'unverified_body'
               -- In the closed model every reference must be direct. Check the
               -- indexed entry count before interpreting a missing total as zero.
               WHEN coalesce(r.reference_count,0)<>(SELECT count(*) FROM body_range p
                 CROSS JOIN call_site c INDEXED BY calls_by_target
                   ON c.image_id=b.image_id AND c.target=p.start WHERE p.body_id=b.id)
                 THEN 'missing_caller_coverage'
               -- Keep the range terms inside each arm: joining a correlated
               -- caller_address UNION can rescan every image for every body.
               WHEN EXISTS(SELECT 1 FROM body_range p WHERE p.body_id=b.id AND EXISTS(
                 SELECT 1 FROM address_use WHERE image_id=b.image_id AND target>=p.start AND target<p.end
                 UNION ALL SELECT 1 FROM root WHERE image_id=b.image_id AND target>=p.start AND target<p.end
                 UNION ALL SELECT 1 FROM guard_target WHERE image_id=b.image_id AND target>=p.start AND target<p.end
                 UNION ALL SELECT 1 FROM slot_record WHERE image_id=b.image_id AND target>=p.start AND target<p.end
                 UNION ALL SELECT 1 FROM pointer_fact WHERE image_id=b.image_id AND kind='address'
                   AND value>=p.start AND value<p.end))
                 THEN 'address_or_root_exposure' END AS reason,
          x.image_id AS blocking_image_id,b.evidence_id
   FROM body b LEFT JOIN caller_totals r ON r.body_id=b.id LEFT JOIN blocker x ON 1
 )
 SELECT *,reason IS NULL AS no_other_callers,'pinned_static_body_entries' AS proof_scope,
        '["fixed_images","linear_instruction_boundaries","ordinary_returns","no_external_entry"]'
          AS assumptions
 FROM census;
CREATE VIEW function_root AS
 SELECT r.image_id,r.kind,CASE WHEN t.start IS NULL THEN r.target ELSE t.target END AS target,
        b.body_id,NULL AS site,r.evidence_id,r.name,r.ordinal,r.target AS raw_target,
        t.evidence_id AS thunk_id,'image_record' AS basis
 FROM root r LEFT JOIN thunk t ON t.image_id=r.image_id AND t.start=r.target
 LEFT JOIN body_entry b ON b.image_id=r.image_id AND b.entry=CASE WHEN t.start IS NULL THEN r.target ELSE t.target END
 UNION ALL
 SELECT b.image_id,'main',i.start,i.body_id,NULL,i.evidence_id,n.spelling,NULL,i.start,NULL,'procedure'
 FROM name n JOIN instance i USING(definition_id) JOIN body b ON b.id=i.body_id
 WHERE n.kind='original' AND n.spelling IN ('main','wmain','WinMain','wWinMain') AND i.kind='standalone'
 UNION ALL
 SELECT image_id,'thread_start',target,body_id,site,argument_id,NULL,NULL,raw_target,thunk_id,'CreateThread'
 FROM callback_argument WHERE basis='CreateThread'
 UNION ALL
 SELECT a.image_id,'initializer',a.target,a.body_id,a.site,a.evidence_id,n.spelling,NULL,
        a.raw_target,a.thunk_evidence_id,'initializer_pointer'
 FROM address_taken a JOIN instance i ON i.body_id=a.body_id JOIN name n USING(definition_id)
 WHERE i.kind='standalone' AND a.kind IN ('data_slot','relocation') AND n.kind='original'
       AND n.spelling LIKE '`dynamic initializer for %'
       -- The audit reads the same pointer twice, functions mode only its relocation.
       AND (a.kind='data_slot' OR NOT EXISTS(SELECT 1 FROM address_use u
            WHERE u.image_id=a.image_id AND u.site=a.site AND u.kind='data_slot'))
 UNION ALL
 SELECT b.image_id,'exception_filter',i.start,i.body_id,NULL,i.evidence_id,n.spelling,NULL,
        i.start,NULL,'compiler_funclet'
 FROM name n JOIN instance i USING(definition_id) JOIN body b ON b.id=i.body_id
 WHERE n.kind='original' AND n.spelling GLOB '*::filt$[0-9]*' AND i.kind='standalone' AND b.origin='pdb';
CREATE VIEW source_instance AS
 SELECT s.id AS source_id, l.id AS line_id, l.line, l.end_line, l.col, l.end_col, l.discriminator,
        a.attribution, i.id AS instance_id, i.definition_id, i.body_id, i.kind, i.parent_id,
        i.start, i.end, l.evidence_id, i.evidence_id AS instance_evidence_id
 FROM source s JOIN line_span l ON l.source_id=s.id
 LEFT JOIN line_instance a ON a.line_id=l.id LEFT JOIN instance i ON i.id=a.instance_id;
-- Function indexes are not needed for the audit producer.
CREATE INDEX relation_instance ON compiler_relation(instance_id) WHERE instance_id IS NOT NULL;
CREATE INDEX relation_definition ON compiler_relation(owner_definition_id) WHERE owner_definition_id IS NOT NULL;
