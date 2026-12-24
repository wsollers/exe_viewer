peelf_module(peelf_workspace
  SOURCES
    src/rendering/call_graph_galaxy.cpp
    src/rendering/viewport_camera_2d.cpp
    src/workspace/command_palette.cpp
    src/workspace/context_actions.cpp
    src/workspace/logger.cpp
    src/workspace/panel_helpers.cpp
    src/workspace/workspace_layout.cpp
  PUBLIC peelf_application peelf_monitor
)

if(NOT PEELF_BUILD_VIEWER OR NOT PEELF_BUILD_GUI)
  return()
endif()

add_library(peelf_gui SHARED
    src/application.cpp
    src/crash_handler.cpp
    src/gui_entry.cpp
    src/panels/ui_panels_autostart.cpp
    src/panels/ui_panels_symbol_download.cpp
    src/panels/ui_panels_byte_viz.cpp
    src/panels/ui_panels_capabilities.cpp
    src/panels/ui_panels_clr.cpp
    src/panels/ui_panels_debugger.cpp
    src/panels/ui_panels_dependencies.cpp
    src/panels/ui_panels_diff.cpp
    src/panels/ui_panels_disasm.cpp
    src/panels/ui_panels_exports.cpp
    src/panels/ui_panels_file.cpp
    src/panels/ui_panels_functions.cpp
    src/panels/ui_panels_handlers.cpp
    src/panels/ui_panels_hex.cpp
    src/panels/ui_panels_imports.cpp
    src/panels/ui_panels_log.cpp
    src/panels/ui_panels_memmap.cpp
    src/panels/ui_panels_memory_heatmap.cpp
    src/panels/ui_panels_monitor.cpp
    src/panels/ui_panels_patch_set.cpp
    src/panels/ui_panels_pe_exports.cpp
    src/panels/ui_panels_pe_headers.cpp
    src/panels/ui_panels_pe_imports.cpp
    src/panels/ui_panels_process_internals.cpp
    src/panels/ui_panels_references.cpp
    src/panels/ui_panels_rtti.cpp
    src/panels/ui_panels_runtime.cpp
    src/panels/ui_panels_scripting.cpp
    src/panels/ui_panels_search.cpp
    src/panels/ui_panels_sections.cpp
    src/panels/ui_panels_settings_overview.cpp
    src/panels/ui_panels_shellcode.cpp
    src/panels/ui_panels_signatures.cpp
    src/panels/ui_panels_strings.cpp
    src/panels/ui_panels_struct_view.cpp
    src/panels/ui_panels_structure.cpp
    src/panels/ui_panels_symbols.cpp
    src/panels/ui_panels_threads.cpp
    src/panels/ui_panels_timeline.cpp
    src/rendering/vulkan/gpu_offscreen_canvas.cpp
    src/rendering/vulkan/vulkan_manager.cpp
    src/workspace/startup_branding.cpp
    src/workspace/ui_app.cpp
    src/workspace/ui_app_graph.cpp
    src/workspace/ui_app_menus_docking.cpp
    src/workspace/ui_app_navigation.cpp
    src/workspace/ui_app_process.cpp
    src/workspace/process_samples.cpp
    src/workspace/ui_app_project.cpp
    src/workspace/ui_context_menu.cpp
    src/workspace/ui_decompile.cpp
)
target_link_libraries(peelf_gui PRIVATE
  peelf_workspace peelf_lua peelf::asmtk glfw imgui Vulkan::Vulkan nfd
)
peelf_apply_project_warnings(peelf_gui)
set_target_properties(peelf_gui PROPERTIES
  INSTALL_RPATH "$ORIGIN"
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/apps/viewer"
  LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/apps/viewer")
if(WIN32)
  target_link_libraries(peelf_gui PRIVATE gdiplus ole32 dbghelp)
endif()
install(TARGETS peelf_gui
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR} COMPONENT runtime
  LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR} COMPONENT runtime
  ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR} COMPONENT development EXCLUDE_FROM_ALL)
