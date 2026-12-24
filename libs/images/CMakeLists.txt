peelf_module(peelf_images
  SOURCES
    src/common/binary_image.cpp
    src/common/image_identity.cpp
    src/common/file_summary.cpp
    src/elf/elf_image.cpp
    src/elf/elf_parser.cpp
    src/macho/macho_image.cpp
    src/mapping/image_mapping.cpp
    src/pe/pe_image.cpp
    src/pe/pe_parser.cpp
  PUBLIC peelf_foundation
)

if(NOT PEELF_BUILD_ANALYSIS)
  return()
endif()

peelf_module(peelf_dependencies
  SOURCES
    src/dependencies/dependency_tree.cpp
    src/dependencies/resolution.cpp
  PUBLIC peelf_images
)
