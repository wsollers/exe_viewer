peelf_module(peelf_cli
  SOURCES
    src/headless_cli.cpp
    src/process_cli.cpp
    src/inspection_cli.cpp
    src/monitor_cli.cpp
    src/symbol_download_arguments.cpp
  PRIVATE peelf_tui peelf_batch peelf_lua peelf_monitoring peelf_reports peelf_storage
)
