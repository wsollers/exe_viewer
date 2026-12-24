# Ghidra's native decompiler (Apache License 2.0), built from pinned upstream sources.
#
#   ghidra_decompiler        static library, linked only by apps/ghidra_engine
#   ghidra_sleigh_compiler   build tool that turns processor descriptions into .sla files
#   ghidra_languages         the generated and copied files the engine reads at run time
#
# To build from an existing checkout, set FETCHCONTENT_SOURCE_DIR_GHIDRA_SRC to it.
include(FetchContent)

set(PEELF_GHIDRA_VERSION "12.1.4")
set(PEELF_GHIDRA_COMMIT "8b6bbb857accdfa20dc5b2f5dea471178c2e9fbc" CACHE STRING
  "Pinned Ghidra commit (tag Ghidra_${PEELF_GHIDRA_VERSION}_build)")
find_package(Git REQUIRED)
FetchContent_Declare(
  ghidra_src
  DOWNLOAD_COMMAND ${CMAKE_COMMAND}
    -D GIT=${GIT_EXECUTABLE}
    -D REPOSITORY=https://github.com/NationalSecurityAgency/ghidra.git
    -D COMMIT=${PEELF_GHIDRA_COMMIT}
    -D DESTINATION=<SOURCE_DIR>
    -P ${CMAKE_CURRENT_LIST_DIR}/fetch_ghidra_sources.cmake
)
# Ghidra has no CMakeLists.txt, so this only downloads it.
FetchContent_MakeAvailable(ghidra_src)

set(_ghidra_cpp "${ghidra_src_SOURCE_DIR}/Ghidra/Features/Decompiler/src/decompile/cpp")
set(_ghidra_zlib "${ghidra_src_SOURCE_DIR}/Ghidra/Features/Decompiler/src/decompile/zlib")

function(_ghidra_sources output)
  set(_files "")
  foreach(_name IN LISTS ARGN)
    list(APPEND _files "${_ghidra_cpp}/${_name}.cc")
  endforeach()
  set(${output} "${_files}" PARENT_SCOPE)
endfunction()

# The CORE, SLEIGH and DECCORE groups of the upstream Makefile.
_ghidra_sources(_ghidra_sleigh_sources
  xml marshal space float address pcoderaw translate opcodes globalcontext
  sleigh pcodeparse pcodecompile sleighbase slghsymbol slghpatexpress slghpattern
  semantics context slaformat compression filemanage)
_ghidra_sources(_ghidra_decompiler_sources
  capability architecture options graph cover block cast typeop database cpool
  comment stringmanage modelrules fspec action loadimage grammar varnode op type
  variable varmap jumptable emulate emulateutil flow userop expression multiprecision
  funcdata funcdata_block funcdata_op funcdata_varnode unionresolve pcodeinject
  heritage prefersplit rangeutil ruleaction subflow blockaction merge double
  transform constseq bitfield coreaction condexe override dynamic crc32 prettyprint
  printlanguage printc printjava memstate opbehavior paramid signature
  inject_sleigh sleigh_arch libdecomp)
_ghidra_sources(_ghidra_compiler_sources slgh_compile slghparse slghscan)
set(_ghidra_zlib_sources "")
foreach(_name IN ITEMS adler32 deflate inffast inflate inftrees trees zutil)
  list(APPEND _ghidra_zlib_sources "${_ghidra_zlib}/${_name}.c")
endforeach()

function(_ghidra_target target)
  # Upstream is C++11. Newer language modes remove library features it uses.
  set_target_properties(${target} PROPERTIES CXX_STANDARD 17 CXX_EXTENSIONS OFF)
  target_include_directories(${target} SYSTEM PUBLIC "${_ghidra_cpp}" "${_ghidra_zlib}")
  target_compile_definitions(${target} PUBLIC LOCAL_ZLIB NO_GZIP)
  if(WIN32)
    target_compile_definitions(${target} PUBLIC WINDOWS _WINDOWS NOMINMAX)
  endif()
  if(MSVC)
    target_compile_definitions(${target} PRIVATE
      _CRT_SECURE_NO_WARNINGS _CRT_NONSTDC_NO_DEPRECATE _SCL_SECURE_NO_WARNINGS)
    target_compile_options(${target} PRIVATE /W0 /bigobj $<$<COMPILE_LANGUAGE:CXX>:/EHsc>)
  else()
    target_compile_options(${target} PRIVATE -w)
    # An unoptimized engine is roughly ten times slower, also in debug builds of the viewer.
    target_compile_options(${target} PRIVATE $<$<CONFIG:Debug>:-O2>)
  endif()
endfunction()

add_library(ghidra_sleigh STATIC EXCLUDE_FROM_ALL ${_ghidra_sleigh_sources} ${_ghidra_zlib_sources})
_ghidra_target(ghidra_sleigh)
add_library(ghidra_decompiler STATIC EXCLUDE_FROM_ALL ${_ghidra_decompiler_sources})
_ghidra_target(ghidra_decompiler)
target_link_libraries(ghidra_decompiler PUBLIC ghidra_sleigh)
add_executable(ghidra_sleigh_compiler EXCLUDE_FROM_ALL ${_ghidra_compiler_sources})
_ghidra_target(ghidra_sleigh_compiler)
target_link_libraries(ghidra_sleigh_compiler PRIVATE ghidra_sleigh)

# One flat directory: the engine accepts it, and no two of these files share a name.
set(PEELF_GHIDRA_LANGUAGES_DIR "${CMAKE_BINARY_DIR}/ghidra_languages")
file(MAKE_DIRECTORY "${PEELF_GHIDRA_LANGUAGES_DIR}")
set(_ghidra_language_files "")
function(_ghidra_language processor)
  set(_dir "${ghidra_src_SOURCE_DIR}/Ghidra/Processors/${processor}/data/languages")
  file(GLOB _includes "${_dir}/*.sinc" "${_dir}/*.slaspec")
  foreach(_name IN LISTS ARGN)
    set(_sla "${PEELF_GHIDRA_LANGUAGES_DIR}/${_name}.sla")
    add_custom_command(OUTPUT "${_sla}"
      COMMAND ghidra_sleigh_compiler "${_dir}/${_name}.slaspec" "${_sla}"
      DEPENDS ghidra_sleigh_compiler ${_includes}
      COMMENT "Compiling Ghidra processor description ${_name}"
      VERBATIM)
    list(APPEND _ghidra_language_files "${_sla}")
  endforeach()
  file(GLOB _specs "${_dir}/*.ldefs" "${_dir}/*.pspec" "${_dir}/*.cspec")
  file(COPY ${_specs} DESTINATION "${PEELF_GHIDRA_LANGUAGES_DIR}")
  set(_ghidra_language_files "${_ghidra_language_files}" PARENT_SCOPE)
endfunction()
_ghidra_language(x86 x86 x86-64)
_ghidra_language(ARM ARM8_le ARM8_be)
_ghidra_language(AARCH64 AARCH64 AARCH64BE)
_ghidra_language(MIPS mips32be mips32le mips64be mips64le)
_ghidra_language(PowerPC ppc_32_be ppc_32_le ppc_64_be ppc_64_le)
_ghidra_language(RISCV riscv.ilp32d riscv.lp64d)
# Apache 2.0 section 4 asks for the license and the notices beside every copy.
configure_file("${ghidra_src_SOURCE_DIR}/LICENSE" "${PEELF_GHIDRA_LANGUAGES_DIR}/LICENSE" COPYONLY)
configure_file("${ghidra_src_SOURCE_DIR}/NOTICE" "${PEELF_GHIDRA_LANGUAGES_DIR}/NOTICE" COPYONLY)
add_custom_target(ghidra_languages DEPENDS ${_ghidra_language_files})
