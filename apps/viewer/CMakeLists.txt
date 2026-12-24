if(PEELF_BUILD_TESTS)
  enable_testing()
endif()
add_subdirectory("${PROJECT_SOURCE_DIR}/frontends/calls" "${PROJECT_BINARY_DIR}/frontends/calls")
add_executable(peelf_viewer src/launcher.cpp)
if(WIN32)
  enable_language(RC)
  target_sources(peelf_viewer PRIVATE resources/branding.rc)
  target_include_directories(peelf_viewer PRIVATE resources ${PROJECT_SOURCE_DIR}/frontends/gui/resources)
endif()
target_compile_features(peelf_viewer PRIVATE cxx_std_23)
target_compile_definitions(peelf_viewer PRIVATE
  PEELF_VERSION_STRING="${PROJECT_VERSION}"
  PEELF_INSTALL_LIBDIR="${CMAKE_INSTALL_LIBDIR}"
  PEELF_INSTALL_DATADIR="${CMAKE_INSTALL_DATADIR}"
)
peelf_apply_project_warnings(peelf_viewer)
target_link_libraries(peelf_viewer PRIVATE
  peelf_cli peelf_platform peelf_storage
  ${CMAKE_DL_LIBS}
)
if(MSVC)
  target_link_libraries(peelf_viewer PRIVATE Dbghelp)
endif()
if(UNIX AND NOT APPLE)
  set(_peelf_viewer_rpaths
    "$ORIGIN"
    "$ORIGIN/../${CMAKE_INSTALL_LIBDIR}"
    "$ORIGIN/../lib"
    "$ORIGIN/../lib64"
  )
  list(REMOVE_DUPLICATES _peelf_viewer_rpaths)
  set_target_properties(peelf_viewer PROPERTIES
    INSTALL_RPATH "${_peelf_viewer_rpaths}"
    BUILD_WITH_INSTALL_RPATH OFF
  )
endif()
if(UNIX AND NOT APPLE AND NOT PEELF_BUILD_GUI)
  target_link_options(peelf_viewer PRIVATE $<$<CONFIG:Release>:-Wl,-s>)
endif()
install(TARGETS peelf_viewer
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR} COMPONENT runtime
)
if(WIN32)
  set(_peelf_viewer_resources_install_dir "${CMAKE_INSTALL_BINDIR}/resources")
else()
  set(_peelf_viewer_resources_install_dir "${CMAKE_INSTALL_DATADIR}/peelf_explorer/resources")
endif()
install(FILES
  ${PROJECT_SOURCE_DIR}/frontends/gui/resources/theme.ini
  resources/PeelfDecompile.java
  resources/viewer.ico
  ${PROJECT_SOURCE_DIR}/frontends/gui/resources/splash.png
  DESTINATION ${_peelf_viewer_resources_install_dir}
  COMPONENT runtime
)
install(PROGRAMS
  resources/bn_decompile.py
  DESTINATION ${_peelf_viewer_resources_install_dir}
  COMPONENT runtime
)

add_custom_target(peelf_viewer_resources ALL
  COMMAND ${CMAKE_COMMAND} -E copy_directory
    "${CMAKE_CURRENT_SOURCE_DIR}/resources" "$<TARGET_FILE_DIR:peelf_viewer>/resources"
  COMMAND ${CMAKE_COMMAND} -E copy_directory
    "${PROJECT_SOURCE_DIR}/frontends/gui/resources" "$<TARGET_FILE_DIR:peelf_viewer>/resources")
add_dependencies(peelf_viewer peelf_viewer_resources)
if(TARGET peelf_gui)
  add_dependencies(peelf_viewer peelf_gui)
endif()
