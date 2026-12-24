peelf_module(peelf_lua
  SOURCES
    src/scripting.cpp
    src/lua_interruptible_lib.cpp
  PUBLIC peelf_script_transactions peelf_monitoring
  PRIVATE peelf_analysis lua54_static capstone
)
