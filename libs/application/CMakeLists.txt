peelf_module(peelf_batch
  SOURCES
    src/operations/batch.cpp
  PUBLIC peelf_reports peelf_dependencies peelf_storage
  PRIVATE peelf_projects
)

peelf_module(peelf_application
  SOURCES
    src/navigation/viewer_navigation.cpp
    src/operations/disassembly_session.cpp
    src/operations/patch_session.cpp
    src/operations/project_session.cpp
    src/operations/structure_source.cpp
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
