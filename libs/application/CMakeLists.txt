peelf_module(peelf_monitor
  SOURCES
    src/operations/monitor/autostart_list.cpp
    src/operations/monitor/catalog.cpp
    src/operations/monitor/detail_fetcher.cpp
    src/operations/monitor/detail_table.cpp
    src/operations/monitor/inventory.cpp
    src/operations/monitor/problem.cpp
    src/operations/monitor/recorder.cpp
    src/operations/monitor/resource_search.cpp
    src/operations/monitor/run.cpp
    src/operations/monitor/session.cpp
  PUBLIC peelf_monitoring peelf_storage
)

peelf_module(peelf_batch
  SOURCES
    src/operations/batch.cpp
    src/operations/dispatch.cpp
    src/operations/offline_catalog.cpp
  PUBLIC peelf_reports peelf_dependencies peelf_storage peelf_execution
  PRIVATE peelf_projects
)

peelf_module(peelf_application
  SOURCES
    src/navigation/viewer_navigation.cpp
    src/operations/disassembly_session.cpp
    src/operations/patch_session.cpp
    src/operations/project_session.cpp
    src/operations/structure_source.cpp
    src/operations/symbol_download.cpp
    src/sessions/binary_model.cpp
    src/sessions/binary_model_live.cpp
    src/sessions/session_patches.cpp
    src/sessions/session_signatures.cpp
    src/sessions/session_symbols.cpp
    src/sessions/session_workspace.cpp
  PUBLIC peelf_monitoring peelf_analysis peelf_reports peelf_execution peelf_projects peelf_preview peelf_script_transactions peelf_dependencies
)

if(WIN32)
  target_link_libraries(peelf_application PRIVATE dbghelp)
endif()
