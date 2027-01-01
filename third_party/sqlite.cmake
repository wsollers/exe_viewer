FetchContent_Declare(sqlite_amalgamation
  URL https://www.sqlite.org/2025/sqlite-amalgamation-3500400.zip
  URL_HASH SHA256=1d3049dd0f830a025a53105fc79fd2ab9431aea99e137809d064d8ee8356b032
  DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
FetchContent_MakeAvailable(sqlite_amalgamation)
add_library(peelf_sqlite STATIC "${sqlite_amalgamation_SOURCE_DIR}/sqlite3.c")
target_include_directories(peelf_sqlite SYSTEM PUBLIC "${sqlite_amalgamation_SOURCE_DIR}")
target_compile_definitions(peelf_sqlite PRIVATE SQLITE_OMIT_LOAD_EXTENSION SQLITE_DQS=0)
if(WIN32 AND CMAKE_SIZEOF_VOID_P EQUAL 8)
  target_compile_definitions(peelf_sqlite PRIVATE SQLITE_MAX_MMAP_SIZE=1099511627776 SQLITE_DEFAULT_MMAP_SIZE=0)
endif()
if(UNIX)
  find_package(Threads REQUIRED)
  target_link_libraries(peelf_sqlite PUBLIC Threads::Threads)
endif()
