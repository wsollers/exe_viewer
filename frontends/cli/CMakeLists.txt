peelf_module(peelf_cli
  SOURCES
    src/headless_cli.cpp
    src/process_cli.cpp
    src/inspection_cli.cpp
  PRIVATE peelf_batch peelf_lua peelf_monitoring peelf_reports peelf_storage
)
