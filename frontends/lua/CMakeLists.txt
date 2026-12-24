peelf_module(peelf_lua
  SOURCES
    src/scripting.cpp
  PUBLIC peelf_script_transactions
  PRIVATE peelf_analysis lua54_static capstone
)
