peelf_module(peelf_execution
  SOURCES
    src/jobs/async_binary_diff.cpp
    src/jobs/decompile_controller.cpp
  PUBLIC peelf_analysis
)

peelf_module(peelf_script_transactions
  SOURCES
    src/scripts/script_transaction.cpp
  PUBLIC peelf_editing peelf_runtime
)
