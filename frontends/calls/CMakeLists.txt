add_executable(peelf_calls src/main.cpp)
target_compile_features(peelf_calls PRIVATE cxx_std_23)
peelf_apply_project_warnings(peelf_calls)
target_link_libraries(peelf_calls PRIVATE peelf_analysis peelf_lua peelf_reports peelf_storage)
if(UNIX AND NOT APPLE)
  set_target_properties(peelf_calls PROPERTIES INSTALL_RPATH "$ORIGIN/../${CMAKE_INSTALL_LIBDIR}")
endif()
install(TARGETS peelf_calls RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR} COMPONENT runtime)

if(PEELF_BUILD_TESTS)
  find_package(Python3 QUIET COMPONENTS Interpreter)
  if(Python3_Interpreter_FOUND)
    add_test(NAME CallNeighborhood.TerminalParity
      COMMAND "${Python3_EXECUTABLE}" "${PROJECT_SOURCE_DIR}/tests/integration/call_neighborhood.py"
              "$<TARGET_FILE:peelf_calls>" "${PROJECT_SOURCE_DIR}/bin-matrix/elf-linux-x86_64-64-le-callgraph.elf")
  endif()
endif()
