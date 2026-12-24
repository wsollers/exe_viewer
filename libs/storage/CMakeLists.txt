peelf_module(peelf_storage
  SOURCES
    src/paths.cpp
    src/catalog.cpp
    src/bytes.cpp
    src/output.cpp
    src/workspace.cpp
  PUBLIC peelf_foundation
)
if(WIN32)
  target_link_libraries(peelf_storage PRIVATE advapi32)
endif()
