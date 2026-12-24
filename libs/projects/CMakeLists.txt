peelf_module(peelf_projects
  SOURCES
    src/project.cpp
  PUBLIC peelf_project_io peelf_analysis peelf_editing
)

peelf_module(peelf_project_io
  SOURCES
    src/project_io.cpp
  PUBLIC peelf_foundation peelf_storage
)
