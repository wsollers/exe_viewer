peelf_module(peelf_analysis
  SOURCES
    src/audit/security_audit.cpp
    src/dependencies/catalog_analysis.cpp
    src/dependencies/capture_ranges.cpp
    src/bytes/byte_viz.cpp
    src/comparison/binary_diff.cpp
    src/debuginfo/process_symbols.cpp
    src/decompile/debug_signatures.cpp
    src/decompile/decompiler.cpp
    src/decompile/decompiler_symbols.cpp
    src/decompile/ghidra_decompiler.cpp
    src/decompile/ghidra_engine_decompiler.cpp
    src/decompile/structured_decompiler.cpp
    src/disassembly/linear_disassembly.cpp
    src/dissection/binary_dissection.cpp
    src/functions/function_index.cpp
    src/graphs/call_graph_build.cpp
    src/graphs/call_neighborhood.cpp
    src/graphs/call_graph_cfg.cpp
    src/graphs/transfers.cpp
    src/graphs/argument_flow.cpp
    src/graphs/receiver_flow.cpp
    src/graphs/image_facts.cpp
    src/graphs/export_requests.cpp
    src/graphs/pe_exceptions.cpp
    src/graphs/class_facts.cpp
    src/languages/clr_metadata.cpp
    src/operations/decompile.cpp
    src/operations/disassembly.cpp
    src/operations/function_resolver.cpp
    src/operations/readers.cpp
    src/operations/snapshot.cpp
    src/references/reference_index.cpp
    src/signatures/signatures.cpp
    src/strings/strings_index.cpp
    src/types/c_type_parser.cpp
    src/types/rtti.cpp
    src/types/structure_interpreter.cpp
  PUBLIC peelf_symbols peelf_runtime peelf_heatmap peelf_editing peelf_storage peelf_dependencies peelf_project_io capstone
)

peelf_module(peelf_step_decoder
  SOURCES
    src/decode/step_over.cpp
  PUBLIC peelf_foundation
  PRIVATE capstone
)

if(WIN32)
  target_link_libraries(peelf_analysis PRIVATE wintrust crypt32)
endif()
