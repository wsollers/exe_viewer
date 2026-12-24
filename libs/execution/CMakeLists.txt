peelf_module(peelf_execution
  SOURCES
    src/jobs/async_binary_diff.cpp
    src/jobs/decompile_controller.cpp
    src/scheduler/batch_collector.cpp
    src/scheduler/batch_run.cpp
    src/scheduler/serial_executor.cpp
    src/scheduler/thread_pool_executor.cpp
  PUBLIC peelf_analysis
)

peelf_module(peelf_script_transactions
  SOURCES
    src/scripts/script_transaction.cpp
  PUBLIC peelf_editing peelf_runtime
)
