# Each translation unit belongs to one target. Only the public include
# directory is visible to consumers, including the test executables.
function(peelf_module target)
  cmake_parse_arguments(MOD "" "" "SOURCES;PUBLIC;PRIVATE" ${ARGN})
  if(PEELF_BUILD_SHARED)
    add_library(${target} SHARED ${MOD_SOURCES})
    set_target_properties(${target} PROPERTIES WINDOWS_EXPORT_ALL_SYMBOLS ON INSTALL_RPATH "$ORIGIN")
    install(TARGETS ${target}
      RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR} COMPONENT runtime
      LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR} COMPONENT runtime
      ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR} COMPONENT development EXCLUDE_FROM_ALL)
  else()
    add_library(${target} STATIC ${MOD_SOURCES})
  endif()
  set_property(GLOBAL APPEND PROPERTY PEELF_MODULES ${target})
  if(IS_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/include")
    target_include_directories(${target} PUBLIC
      "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
      "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>")
  endif()
  target_compile_features(${target} PUBLIC cxx_std_23)
  target_link_libraries(${target} PUBLIC ${MOD_PUBLIC} PRIVATE ${MOD_PRIVATE})
  if(MSVC)
    target_compile_definitions(${target} PRIVATE _CRT_SECURE_NO_WARNINGS)
  endif()
  peelf_apply_project_warnings(${target})
endfunction()

# CMake permits cycles between static archives. Enforce the same dependency
# order in static and shared configurations, including optional frontends.
function(peelf_check_dependencies)
  set(ordered_targets
    peelf_foundation
    peelf_storage peelf_platform peelf_images peelf_step_decoder
    peelf_runtime peelf_monitoring peelf_symbols peelf_project_io
    peelf_remote_contracts peelf_remote_client
    peelf_dependencies peelf_editing
    peelf_monitor peelf_tui
    peelf_heatmap peelf_script_transactions
    peelf_analysis
    peelf_execution peelf_reports peelf_projects peelf_preview peelf_lua
    peelf_application peelf_batch
    peelf_workspace peelf_cli
    peelf_viewer peelf_gui)
  get_property(modules GLOBAL PROPERTY PEELF_MODULES)
  foreach(module IN LISTS modules)
    if(NOT module IN_LIST ordered_targets)
      message(FATAL_ERROR "Declare the dependency order of ${module} in Modules.cmake")
    endif()
  endforeach()
  set(available "")
  foreach(module IN LISTS ordered_targets)
    if(TARGET ${module})
      get_target_property(deps ${module} LINK_LIBRARIES)
      foreach(dep IN LISTS deps)
        if(dep IN_LIST ordered_targets AND NOT dep IN_LIST available)
          message(FATAL_ERROR "${module} cannot depend on ${dep}. Check the module dependency order.")
        endif()
      endforeach()
      list(APPEND available ${module})
    endif()
  endforeach()
endfunction()
