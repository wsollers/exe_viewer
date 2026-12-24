set(families foundation storage platform images symbols)
if(PEELF_BUILD_ANALYSIS)
  list(APPEND families runtime monitoring remote_contracts remote_client editing analysis projects execution)
endif()
if(PEELF_BUILD_VIEWER OR PEELF_BUILD_TESTS)
  list(APPEND families reports application)
endif()

foreach(family IN LISTS families)
  add_subdirectory(${family})
  install(DIRECTORY "${family}/include/" DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
    COMPONENT development EXCLUDE_FROM_ALL FILES_MATCHING PATTERN "*.hpp" PATTERN "*.h")
endforeach()
