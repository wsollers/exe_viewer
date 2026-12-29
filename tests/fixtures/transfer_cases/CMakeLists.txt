# SPDX-License-Identifier: BSD-2-Clause
cmake_minimum_required(VERSION 3.25)
project(transfer_cases LANGUAGES C CXX)

set(CMAKE_MSVC_DEBUG_INFORMATION_FORMAT ProgramDatabase)
add_library(relay SHARED relay.c)
target_compile_definitions(relay PRIVATE BUILD_RELAY)
add_executable(transfers pointers.c dispatch.cpp)
target_compile_features(transfers PRIVATE c_std_17 cxx_std_23)
target_link_libraries(transfers PRIVATE relay)

foreach(target relay transfers)
    target_compile_options(${target} PRIVATE /W4 /WX /FAcs /Zo)
    target_link_options(${target} PRIVATE /WX /DEBUG:FULL /INCREMENTAL:NO /OPT:NOICF
                        "/MAP:$<TARGET_FILE_DIR:${target}>/${target}.map")
endforeach()
