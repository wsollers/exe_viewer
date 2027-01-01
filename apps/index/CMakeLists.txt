set(PEELF_INDEX_VERSION "${PROJECT_VERSION}" CACHE STRING "Build index package version")
set(PEELF_INDEX_COMMIT "" CACHE STRING "Required build index Git commit")
find_package(Git QUIET)
if(Git_FOUND)
  execute_process(COMMAND "${GIT_EXECUTABLE}" rev-parse HEAD
    WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}" OUTPUT_VARIABLE index_commit
    OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
endif()
if(PEELF_INDEX_COMMIT AND NOT PEELF_INDEX_COMMIT STREQUAL index_commit)
  message(FATAL_ERROR "PEELF_INDEX_COMMIT must equal the full checked-out Git revision")
endif()
if(NOT index_commit)
  set(index_commit "unknown")
endif()
if(NOT PEELF_INDEX_VERSION MATCHES "^[0-9]+\\.[0-9]+\\.[0-9]+([-+][A-Za-z0-9.-]+)?$")
  message(FATAL_ERROR "Invalid PEELF_INDEX_VERSION")
endif()
set(schema "${PROJECT_SOURCE_DIR}/docs/index/schema.sql")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${schema}")
file(READ "${schema}" index_schema)
# Match C++ source newline normalization. Adjacent literals still exceed compiler
# limits, and finding the last marker at compile time can exhaust constexpr steps.
string(REPLACE "\r\n" "\n" index_schema "${index_schema}")
string(FIND "${index_schema}" "-- Secondary" schema_split)
string(FIND "${index_schema}" "-- Query indexes" schema_queries)
string(FIND "${index_schema}" "-- Function indexes" schema_function_indexes)
string(HEX "${index_schema}" index_schema)
string(REGEX REPLACE "(..)" "'\\\\x\\1'," index_schema "${index_schema}")
string(REPLACE "'\\x0a'," "'\\x0a',\n" index_schema "${index_schema}")
configure_file(schema.hpp.in schema.hpp @ONLY)
add_library(peelf_index_database STATIC src/database.cpp)
target_link_libraries(peelf_index_database PUBLIC peelf_storage peelf_sqlite)
peelf_apply_project_warnings(peelf_index_database)
add_executable(peelf_index
  src/main.cpp
  src/export.cpp
  src/records.cpp
  src/object_lines.cpp
  src/link_map.cpp
  src/facts.cpp
  src/resolution.cpp
  src/loader.cpp
  src/pointer_paths.cpp
  src/receiver_limits.cpp
  src/code_provenance.cpp
  src/call_description.cpp
  src/query.cpp
  src/symbol_detail.cpp
  src/type_query.cpp
  src/type_image.cpp
  src/value_flow.cpp
  src/observations.cpp)
target_include_directories(peelf_index PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
target_link_libraries(peelf_index PRIVATE peelf_analysis peelf_index_database)
set_target_properties(peelf_index PROPERTIES OUTPUT_NAME peelf-index)
peelf_apply_project_warnings(peelf_index)
install(TARGETS peelf_index RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR} COMPONENT index EXCLUDE_FROM_ALL)

if(WIN32 AND CMAKE_SIZEOF_VOID_P EQUAL 8)
  target_sources(peelf_index_database PRIVATE src/read_phase_win32.cpp)
  option(PEELF_BUILD_READ_PROBE "Build the offline, read-only SQLite mapping diagnostic" OFF)
  if(PEELF_BUILD_READ_PROBE)
    add_executable(peelf_read_probe src/read_probe_win32.cpp)
    target_link_libraries(peelf_read_probe PRIVATE peelf_index_database psapi)
    set_target_properties(peelf_read_probe PROPERTIES OUTPUT_NAME peelf-read-probe)
    peelf_apply_project_warnings(peelf_read_probe)
  endif()
endif()
