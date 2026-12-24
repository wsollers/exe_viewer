peelf_module(peelf_monitoring
  SOURCES
    src/history/history.cpp
    src/process_sampler.cpp
    src/query/fields.cpp
    src/query/format.cpp
    src/query/query.cpp
    src/recording.cpp
    src/sample_table.cpp
    src/sources/replay.cpp
    src/sources/stream.cpp
  PUBLIC peelf_runtime
  PRIVATE peelf_storage
)
