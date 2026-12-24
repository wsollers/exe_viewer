peelf_module(peelf_foundation
  SOURCES
    src/endian_reader.cpp
    src/json.cpp
    src/sha256.cpp
    src/target_layout.cpp
    src/target_view.cpp
)

target_compile_definitions(peelf_foundation PUBLIC PEELF_VERSION_STRING="${PROJECT_VERSION}")
