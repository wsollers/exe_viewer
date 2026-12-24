peelf_module(peelf_monitoring
  SOURCES
    src/process_sampler.cpp
    src/recording.cpp
    src/sample_table.cpp
  PUBLIC peelf_runtime
  PRIVATE peelf_storage
)
