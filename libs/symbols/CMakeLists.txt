peelf_module(peelf_symbols
  SOURCES
    src/demangle/demangle.cpp
    src/discovery/debug_symbols.cpp
    src/discovery/module_symbols.cpp
    src/discovery/source_lookup.cpp
    src/dwarf/dwarf.cpp
    src/dwarf/section_bytes.cpp
    src/index/symbol_index.cpp
    src/pdb/pdb.cpp
    src/pdb/type_detail.cpp
    src/pdb/variable_records.cpp
    src/servers/symbol_server.cpp
  PUBLIC peelf_images peelf_platform
  PRIVATE peelf_storage peelf_debug_compression
)

include(Dia)
if(WIN32)
  target_link_libraries(peelf_symbols PRIVATE dbghelp)
endif()
