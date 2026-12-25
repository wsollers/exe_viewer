# Runs Ghidra's native decompiler on one function. It is a separate program so that a
# crash, a memory limit or a timeout in the engine never affects the viewer.
add_executable(peelf_ghidra_engine
  src/engine.cpp
  src/flow_analysis.cpp
  src/job.cpp
  src/main.cpp
  src/prototypes.cpp
)
target_compile_features(peelf_ghidra_engine PRIVATE cxx_std_23)
target_compile_definitions(peelf_ghidra_engine PRIVATE PEELF_GHIDRA_VERSION="${PEELF_GHIDRA_VERSION}")
# Ghidra's library is not instrumented, and ASan reports false container overflows when
# instrumented and plain code share vectors. So the engine takes the warnings only.
peelf_apply_warning_options(peelf_ghidra_engine)
# Parts of the library only register themselves, such as the C printer. A linker leaves
# those out of the program unless it takes the whole library.
target_link_libraries(peelf_ghidra_engine PRIVATE $<LINK_LIBRARY:WHOLE_ARCHIVE,ghidra_decompiler>)
if(MSVC)
  target_sources(peelf_ghidra_engine PRIVATE src/utf8.manifest)
  target_link_options(peelf_ghidra_engine PRIVATE /STACK:16777216)
endif()

# Beside the viewer in the build tree, so that it is found without an install step.
if(PEELF_BUILD_VIEWER)
  set_target_properties(peelf_ghidra_engine PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/apps/viewer")
endif()
add_dependencies(peelf_ghidra_engine ghidra_languages)
add_custom_command(TARGET peelf_ghidra_engine POST_BUILD
  COMMAND ${CMAKE_COMMAND} -E copy_directory
    "${PEELF_GHIDRA_LANGUAGES_DIR}" "$<TARGET_FILE_DIR:peelf_ghidra_engine>/resources/ghidra"
  VERBATIM)

install(TARGETS peelf_ghidra_engine
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR} COMPONENT runtime)
if(WIN32)
  set(_ghidra_install_dir "${CMAKE_INSTALL_BINDIR}/resources/ghidra")
else()
  set(_ghidra_install_dir "${CMAKE_INSTALL_DATADIR}/peelf_explorer/resources/ghidra")
endif()
install(DIRECTORY "${PEELF_GHIDRA_LANGUAGES_DIR}/"
  DESTINATION "${_ghidra_install_dir}" COMPONENT runtime)
