# Fetch only the parts of the Ghidra repository that the bundled engine needs.
# A full clone is several hundred megabytes. This one is under 20.
#
# Usage: cmake -D GIT=<git> -D REPOSITORY=<url> -D COMMIT=<sha> -D DESTINATION=<dir> -P <this file>
foreach(_required IN ITEMS GIT REPOSITORY COMMIT DESTINATION)
  if(NOT ${_required})
    message(FATAL_ERROR "fetch_ghidra_sources.cmake needs -D ${_required}=")
  endif()
endforeach()

set(_paths
  Ghidra/Features/Decompiler/src/decompile/cpp
  Ghidra/Features/Decompiler/src/decompile/zlib
)
foreach(_processor IN ITEMS x86 ARM AARCH64 MIPS PowerPC RISCV)
  list(APPEND _paths "Ghidra/Processors/${_processor}/data/languages")
endforeach()

function(_ghidra_git)
  execute_process(COMMAND "${GIT}" -C "${DESTINATION}" ${ARGN} RESULT_VARIABLE _rc)
  if(NOT _rc EQUAL 0)
    message(FATAL_ERROR "git ${ARGN} failed (${_rc}) while fetching the Ghidra sources")
  endif()
endfunction()

file(REMOVE_RECURSE "${DESTINATION}")
file(MAKE_DIRECTORY "${DESTINATION}")
_ghidra_git(init --quiet)
# Partial clones need a named remote to fetch the missing files from on checkout.
_ghidra_git(remote add origin "${REPOSITORY}")
_ghidra_git(config core.autocrlf false)
_ghidra_git(sparse-checkout set --cone ${_paths})
_ghidra_git(fetch --quiet --depth 1 --filter=blob:none origin "${COMMIT}")
_ghidra_git(-c advice.detachedHead=false checkout --quiet FETCH_HEAD)
