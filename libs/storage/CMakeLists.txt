peelf_module(peelf_storage
  SOURCES
    src/mapping/file_mapping_posix.cpp
    src/mapping/file_mapping_win32.cpp
    src/mapping/map_errors.cpp
    src/transactions/atomic_file_writer.cpp
  PUBLIC peelf_foundation
)
