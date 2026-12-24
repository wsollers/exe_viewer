peelf_module(peelf_platform
  SOURCES
    src/environment.cpp
    src/http_client.cpp
    src/llvm_mc.cpp
    src/runtime_paths.cpp
    src/subprocess.cpp
  PUBLIC peelf_foundation
  PRIVATE peelf_storage
)

target_compile_definitions(peelf_platform PRIVATE
  PEELF_INSTALL_LIBDIR="${CMAKE_INSTALL_LIBDIR}" PEELF_INSTALL_DATADIR="${CMAKE_INSTALL_DATADIR}")
