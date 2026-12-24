peelf_module(peelf_cli
  SOURCES
    src/headless_cli.cpp
    src/inspection_cli.cpp
  PRIVATE peelf_batch peelf_lua
)
