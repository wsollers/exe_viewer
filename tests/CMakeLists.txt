# Unit tests for peelf_explorer (GoogleTest).
#
# Build is gated by the top-level PEELF_BUILD_TESTS option (ON by default).
# Run from a configured build directory with:
#     ctest --output-on-failure
#
# Per project policy (see ToDo.md), every feature -- current and new -- must be
# covered by tests here, and a green `ctest` run is required before a change is
# considered complete.

include(FetchContent)

FetchContent_Declare(
  googletest
  GIT_REPOSITORY https://github.com/google/googletest.git
  GIT_TAG        v1.15.2
  GIT_SHALLOW    TRUE
)

# Keep MSVC from mismatching the C runtime against the rest of the project,
# and prevent GoogleTest from polluting cmake --install / CPack archives.
set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)

FetchContent_MakeAvailable(googletest)

include(GoogleTest)

add_executable(peelf_dissection_fixture
  fixtures/dissection_fixture.cpp
)
target_compile_features(peelf_dissection_fixture PRIVATE cxx_std_23)
if(MSVC)
  target_compile_options(peelf_dissection_fixture PRIVATE /Od /Ob0 /Zi /GS /FS)
  target_link_options(peelf_dissection_fixture PRIVATE /DEBUG /INCREMENTAL:NO)
else()
  target_compile_options(peelf_dissection_fixture PRIVATE -O0 -g -fno-inline -fstack-protector-all)
  if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64")
    target_compile_options(peelf_dissection_fixture PRIVATE -fcf-protection=branch)
  endif()
endif()

add_executable(peelf_callgraph_fixture
  fixtures/callgraph_debug_fixture.cpp
)
target_compile_features(peelf_callgraph_fixture PRIVATE cxx_std_23)
if(MSVC)
  target_compile_options(peelf_callgraph_fixture PRIVATE /Od /Ob0 /Zi /FS)
  target_link_options(peelf_callgraph_fixture PRIVATE /DEBUG /INCREMENTAL:NO)
  set(PEELF_CALLGRAPH_FIXTURE_PDB_PATH "$<TARGET_PDB_FILE:peelf_callgraph_fixture>")
else()
  target_compile_options(peelf_callgraph_fixture PRIVATE -O0 -g -fno-inline)
  set(PEELF_CALLGRAPH_FIXTURE_PDB_PATH "")
endif()

add_executable(peelf_tests
  unit/theme_resource_test.cpp
  unit/smoke_test.cpp
  unit/storage_test.cpp
  unit/file_summary_test.cpp
  unit/sha256_test.cpp
  unit/parsers_test.cpp
  unit/binary_image_test.cpp
  unit/macho_image_test.cpp
  integration/macho_audit_integration_test.cpp
  unit/disassembler_test.cpp
  unit/viewer_navigation_test.cpp
  unit/patch_navigation_test.cpp
  unit/call_graph_test.cpp
  unit/symbol_index_test.cpp
  unit/pdb_parser_test.cpp
  unit/index_pdb_test.cpp
  unit/index_type_detail_test.cpp
  unit/index_variable_records_test.cpp
  unit/index_dwarf_test.cpp
  unit/index_transfers_test.cpp
  unit/index_argument_flow_test.cpp
  unit/index_receiver_flow_test.cpp
  unit/index_image_facts_test.cpp
  unit/index_class_facts_test.cpp
  unit/symbol_server_test.cpp
  unit/reference_index_test.cpp
  unit/strings_index_test.cpp
  unit/demangle_dwarf_test.cpp
  unit/structure_interpreter_test.cpp
  unit/vmmap_explorer_test.cpp
  integration/process_internals_test.cpp
  unit/process_sample_test.cpp
  unit/process_sampler_test.cpp
  unit/json_test.cpp
  unit/monitor_operations_test.cpp
  integration/monitor_interfaces_test.cpp
  integration/autostart_test.cpp
  integration/resource_search_test.cpp
  unit/linux_host_test.cpp
  unit/monitoring_history_test.cpp
  unit/monitoring_query_test.cpp
  unit/monitoring_recording_test.cpp
  unit/operation_contract_test.cpp
  unit/batch_scheduler_test.cpp
  integration/analysis_project_test.cpp
  unit/dependency_tree_test.cpp
  unit/binary_diff_test.cpp
  system/security_headless_test.cpp
  integration/crash_dump_test.cpp
  system/debugger_test.cpp
  unit/decompiler_test.cpp
  integration/debug_signatures_test.cpp
  integration/ghidra_engine_test.cpp
  unit/recent_binaries_test.cpp
  unit/shellcode_converter_test.cpp
  system/subprocess_test.cpp
  unit/assembler_dependency_test.cpp
  unit/assembler_patch_bundle_test.cpp
  unit/patching_test.cpp
  integration/binary_model_patch_test.cpp
  integration/process_memmap_test.cpp
  system/live_process_self_test.cpp
  unit/multiarch_subsystems_test.cpp
  system/live_child_inspection_test.cpp
  integration/review_bugs_regression_test.cpp
  system/malformed_inputs_matrix_test.cpp
  unit/capability_provenance_test.cpp
  unit/executable_settings_test.cpp
  integration/process_snapshot_test.cpp
  unit/execution_timeline_test.cpp
  integration/gdb_remote_rsp_test.cpp
  integration/gdb_remote_debug_test.cpp
  integration/workspace_context_actions_test.cpp
  unit/scripting_test.cpp
  unit/ui_panel_helpers_test.cpp
  unit/vulkan_viewport_test.cpp
  unit/memory_heatmap_test.cpp
  unit/byte_viz_test.cpp
  unit/timeline_viewport_test.cpp
  unit/call_graph_galaxy_test.cpp
  integration/linear_disassembly_test.cpp
  unit/command_palette_test.cpp
  unit/c_type_parser_test.cpp
  unit/signatures_and_crypto_test.cpp
  unit/clr_metadata_test.cpp
  unit/rtti_test.cpp
  system/headless_dissection_test.cpp
  unit/macho_core_and_dsym_test.cpp
  contracts/decompiler_contract_test.cpp
  unit/decompiler_overrides_test.cpp
  integration/golden_summary_and_debug_test.cpp
  system/runtime_paths_and_version_test.cpp
  integration/fuzz_corpus_regression_test.cpp
  fuzz/fuzz_binary_image.cpp
  fuzz/fuzz_debug_formats.cpp
  fuzz/fuzz_crash_dumps.cpp
  fuzz/fuzz_parsers_dsl.cpp
)

target_compile_features(peelf_tests PRIVATE cxx_std_23)
peelf_apply_project_warnings(peelf_tests)

target_link_libraries(peelf_tests PRIVATE
  peelf_monitoring peelf_monitor peelf_tui peelf_lua peelf_batch peelf_cli peelf_workspace peelf_execution peelf_projects peelf_reports peelf_dependencies
  capstone
  peelf::graphviz
  peelf::asmtk
  GTest::gtest_main
)

target_include_directories(peelf_tests PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}
  ${CMAKE_CURRENT_SOURCE_DIR}/fuzz
)

if(MSVC)
  # Keep function pointers equal to PDB function RVAs in the live ASLR self-test.
  # Incremental linking otherwise routes pointers through ILT jump thunks.
  target_link_options(peelf_tests PRIVATE /INCREMENTAL:NO)

  if(PEELF_DIA_INCLUDE_DIR AND PEELF_DIA_GUIDS_LIBRARY)
    target_compile_definitions(peelf_tests PRIVATE PEELF_HAS_DIA=1)
    if(PEELF_DIA_DLL)
      file(TO_CMAKE_PATH "${PEELF_DIA_DLL}" _dia_path)
      target_compile_definitions(peelf_tests PRIVATE PEELF_DIA_DLL_PATH="${_dia_path}")
      set_property(SOURCE unit/symbol_index_test.cpp APPEND PROPERTY COMPILE_DEFINITIONS
        PEELF_TESTS_PDB="$<TARGET_PDB_FILE:peelf_tests>"
        PEELF_TESTS_EXE="$<TARGET_FILE:peelf_tests>")
    endif()
  endif()
endif()

# Absolute path to the test fixtures directory, available to the test code.
target_compile_definitions(peelf_tests PRIVATE
  PEELF_VERSION_STRING="${PROJECT_VERSION}"
  PEELF_INSTALL_LIBDIR="${CMAKE_INSTALL_LIBDIR}"
  PEELF_INSTALL_DATADIR="${CMAKE_INSTALL_DATADIR}"
  PEELF_TEST_FIXTURES_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures"
  PEELF_BIN_MATRIX_DIR="${CMAKE_SOURCE_DIR}/bin-matrix"
  PEELF_VIEWER_RESOURCES_DIR="${CMAKE_SOURCE_DIR}/apps/viewer/resources"
  PEELF_CALLGRAPH_FIXTURE_EXE="$<TARGET_FILE:peelf_callgraph_fixture>"
  PEELF_CALLGRAPH_FIXTURE_PDB="${PEELF_CALLGRAPH_FIXTURE_PDB_PATH}"
  PEELF_DISSECTION_FIXTURE_EXE="$<TARGET_FILE:peelf_dissection_fixture>"
)
if(TARGET peelf_gui)
  target_compile_definitions(peelf_tests PRIVATE
    PEELF_VIEWER_DEBUG_EXE="$<TARGET_FILE:peelf_gui>"
  )
endif()
if(TARGET peelf_gui AND MSVC)
  target_compile_definitions(peelf_tests PRIVATE
    PEELF_VIEWER_DEBUG_PDB="$<TARGET_PDB_FILE:peelf_gui>"
  )
endif()
add_dependencies(peelf_tests peelf_callgraph_fixture peelf_dissection_fixture)
add_executable(peelf_backend_fixture fixtures/backend_process_fixture.cpp)
target_compile_features(peelf_backend_fixture PRIVATE cxx_std_23)
add_dependencies(peelf_tests peelf_backend_fixture)
target_compile_definitions(peelf_tests PRIVATE PEELF_BACKEND_FIXTURE="$<TARGET_FILE:peelf_backend_fixture>")

if(TARGET peelf_ghidra_engine)
  target_compile_definitions(peelf_tests PRIVATE PEELF_GHIDRA_ENGINE_EXECUTABLE="$<TARGET_FILE:peelf_ghidra_engine>")
  add_dependencies(peelf_tests peelf_ghidra_engine)
endif()

# Register every TEST() with CTest so `ctest` discovers and runs them.
gtest_discover_tests(peelf_tests)
if(TARGET peelf_index_database AND WIN32 AND CMAKE_SIZEOF_VOID_P EQUAL 8)
  # Exercise process-wide working-set limits in a dedicated test process.
  add_executable(peelf_index_read_tests unit/index_read_phase_win32_test.cpp)
  target_include_directories(peelf_index_read_tests PRIVATE "${PROJECT_SOURCE_DIR}/apps/index/src")
  target_link_libraries(peelf_index_read_tests PRIVATE peelf_index_database GTest::gtest_main)
  peelf_apply_project_warnings(peelf_index_read_tests)
  gtest_discover_tests(peelf_index_read_tests)
  add_dependencies(peelf_tests peelf_index_read_tests)
endif()
add_subdirectory(remote_demo)
find_package(Python3 QUIET COMPONENTS Interpreter)
if(Python3_Interpreter_FOUND)
  if(TARGET peelf_index)
    add_dependencies(peelf_tests peelf_index)
    add_test(NAME BuildIndex.Publication
      COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/integration/build_index.py
              $<TARGET_FILE:peelf_index> $<TARGET_FILE:peelf_callgraph_fixture>
              "${PEELF_CALLGRAPH_FIXTURE_PDB_PATH}")
    add_test(NAME BuildIndex.ImportBinding
      COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/integration/index_import_binding.py)
    if(TARGET peelf_read_probe)
      add_dependencies(peelf_tests peelf_read_probe)
      add_test(NAME BuildIndex.ReadProbe
        COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/integration/index_read_probe.py
                $<TARGET_FILE:peelf_read_probe>)
    endif()
  endif()
  add_executable(peelf_operation_examples contracts/operation_examples.cpp)
  target_compile_features(peelf_operation_examples PRIVATE cxx_std_23)
  peelf_apply_project_warnings(peelf_operation_examples)
  target_link_libraries(peelf_operation_examples PRIVATE peelf_analysis peelf_reports)
  add_dependencies(peelf_tests peelf_operation_examples)
  add_test(NAME Architecture.OperationExamples
    COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/contracts/operation_examples.py
            $<TARGET_FILE:peelf_operation_examples>)
  add_test(NAME Architecture.ModuleBoundaries
    COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/contracts/module_boundaries.py)
  file(TO_CMAKE_PATH "${Python3_EXECUTABLE}" PEELF_PYTHON3_NORMALIZED)
  target_compile_definitions(peelf_tests PRIVATE PEELF_PYTHON3_EXECUTABLE="${PEELF_PYTHON3_NORMALIZED}")
  add_test(NAME Decompiler.PythonBridge
    COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/bn_bridge_test.py)
endif()

if(PEELF_ENABLE_BINARY_NINJA_TESTS)
  add_executable(peelf_binary_ninja_tests
    integration/binary_ninja_integration_test.cpp
  )
  target_compile_features(peelf_binary_ninja_tests PRIVATE cxx_std_23)
  peelf_apply_project_warnings(peelf_binary_ninja_tests)
  target_link_libraries(peelf_binary_ninja_tests PRIVATE
    peelf_analysis
    GTest::gtest_main
  )
  target_compile_definitions(peelf_binary_ninja_tests PRIVATE
    PEELF_TEST_FIXTURES_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures"
    PEELF_BIN_MATRIX_DIR="${CMAKE_SOURCE_DIR}/bin-matrix"
    PEELF_VIEWER_RESOURCES_DIR="${CMAKE_SOURCE_DIR}/apps/viewer/resources"
  )
  if(Python3_Interpreter_FOUND)
    target_compile_definitions(peelf_binary_ninja_tests PRIVATE
      PEELF_PYTHON3_EXECUTABLE="${PEELF_PYTHON3_NORMALIZED}"
    )
  endif()
  gtest_discover_tests(peelf_binary_ninja_tests PROPERTIES LABELS "binary_ninja_opt_in")
endif()
if(TARGET peelf_viewer)
  target_compile_definitions(peelf_tests PRIVATE
    PEELF_VIEWER_EXECUTABLE_PATH="$<TARGET_FILE:peelf_viewer>"
    PEELF_VIEWER_EXE="$<TARGET_FILE:peelf_viewer>"
  )
  add_dependencies(peelf_tests peelf_viewer)
  add_test(NAME Startup.Headless COMMAND $<TARGET_FILE:peelf_viewer> --headless)
  add_test(NAME Startup.Help COMMAND $<TARGET_FILE:peelf_viewer> --help)
  add_test(NAME Startup.Version COMMAND $<TARGET_FILE:peelf_viewer> --version)
  add_test(NAME Headless.FixtureJson
    COMMAND $<TARGET_FILE:peelf_viewer> --headless $<TARGET_FILE:peelf_callgraph_fixture> --format json --output ${CMAKE_CURRENT_BINARY_DIR}/headless_fixture_$<CONFIG>.json)
  add_test(NAME Headless.FixtureSarif
    COMMAND $<TARGET_FILE:peelf_viewer> --headless $<TARGET_FILE:peelf_callgraph_fixture> --format sarif --output ${CMAKE_CURRENT_BINARY_DIR}/headless_fixture_$<CONFIG>.sarif)
  add_test(NAME Startup.WithoutGuiModule COMMAND ${CMAKE_COMMAND}
    -DLAUNCHER=$<TARGET_FILE:peelf_viewer>
    -DSHARED_MODULES=$<BOOL:${PEELF_BUILD_SHARED}>
    -DTEST_DIR=${CMAKE_CURRENT_BINARY_DIR}/launcher-isolated-$<CONFIG>
    -P ${CMAKE_CURRENT_SOURCE_DIR}/startup_without_gui.cmake)
  add_test(NAME InstallLayout.Smoke COMMAND ${CMAKE_COMMAND}
    -DBUILD_DIR=${CMAKE_BINARY_DIR}
    -DBUILD_CONFIG=$<CONFIG>
    -DSTAGE_DIR=${CMAKE_CURRENT_BINARY_DIR}/install-smoke-$<CONFIG>
    -DFIXTURE_BIN=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/hello.elf
    -DENGINE_FIXTURE_BIN=${CMAKE_SOURCE_DIR}/bin-matrix/elf-linux-x86_64-64-le-callgraph.so
    -DEXPECT_VERSION=${PROJECT_VERSION}
    -DEXPECT_GUI=$<BOOL:${PEELF_BUILD_GUI}>
    -DEXPECT_SHARED_MODULES=$<BOOL:${PEELF_BUILD_SHARED}>
    -DEXPECT_GHIDRA_ENGINE=$<TARGET_EXISTS:peelf_ghidra_engine>
    -DINSTALL_LIBDIR=${CMAKE_INSTALL_LIBDIR}
    -DINSTALL_DATADIR=${CMAKE_INSTALL_DATADIR}
    -DINSTALL_DOCDIR=${CMAKE_INSTALL_DOCDIR}
    -P ${CMAKE_CURRENT_SOURCE_DIR}/install_layout_smoke.cmake)
endif()
