set(PEELF_FUZZ_TARGETS
  fuzz_binary_image
  fuzz_debug_formats
  fuzz_crash_dumps
  fuzz_parsers_dsl
)

foreach(fuzz_target IN LISTS PEELF_FUZZ_TARGETS)
  add_executable(${fuzz_target}
    ${fuzz_target}.cpp
  )
  target_compile_definitions(${fuzz_target} PRIVATE PEELF_LIBFUZZER_HARNESS=1)
  target_include_directories(${fuzz_target} PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}"
  )
  target_link_libraries(${fuzz_target} PRIVATE peelf_analysis peelf_dependencies peelf_editing)
  peelf_configure_fuzzer_target(${fuzz_target})
endforeach()
