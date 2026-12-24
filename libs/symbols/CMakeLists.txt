peelf_module(peelf_symbols
  SOURCES
    src/demangle/demangle.cpp
    src/discovery/debug_symbols.cpp
    src/discovery/source_lookup.cpp
    src/dwarf/dwarf.cpp
    src/index/symbol_index.cpp
    src/pdb/pdb.cpp
  PUBLIC peelf_images peelf_platform
  PRIVATE peelf_storage
)

include(Dia)
if(WIN32)
  target_link_libraries(peelf_symbols PRIVATE dbghelp)
endif()
