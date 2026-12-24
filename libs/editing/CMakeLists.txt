peelf_module(peelf_editing
  SOURCES
    src/assembly/assembler.cpp
    src/patches/patch_bundle.cpp
    src/patches/patching.cpp
  PUBLIC peelf_runtime peelf_storage peelf_platform
  PRIVATE peelf::asmtk
)

peelf_module(peelf_preview
  SOURCES
    src/assembly/shellcode_converter.cpp
    src/preview/patch_preview.cpp
  PUBLIC peelf_editing peelf_analysis
)
