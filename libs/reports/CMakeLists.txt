peelf_module(peelf_reports
  SOURCES
    src/graphs/call_graph_dot.cpp
    src/json.cpp
    src/batch.cpp
    src/inspection.cpp
  PUBLIC peelf_script_transactions peelf_analysis peelf_platform peelf::graphviz
)
