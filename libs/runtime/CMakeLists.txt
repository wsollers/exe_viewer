set(peelf_capabilities_source src/contracts/capability_matrix.cpp)
peelf_module(peelf_runtime
  SOURCES
    ${peelf_capabilities_source}
    src/autostart/common/autostart.cpp
    src/autostart/common/command_text.cpp
    src/autostart/common/linux_text.cpp
    src/autostart/linux/autostart_linux.cpp
    src/autostart/linux/linux_files.cpp
    src/autostart/linux/linux_packages.cpp
    src/autostart/linux/systemd_units.cpp
    src/autostart/win32/autostart_win32.cpp
    src/autostart/win32/registry.cpp
    src/autostart/win32/scheduled_tasks.cpp
    src/autostart/win32/signature_win32.cpp
    src/contracts/provenance.cpp
    src/debugger/debugger_common.cpp
    src/debugger/linux/debugger_linux.cpp
    src/debugger/win32/debugger_win32.cpp
    src/dumps/crash_dump_elf_core.cpp
    src/dumps/crash_dump_macho.cpp
    src/dumps/crash_dump_minidump.cpp
    src/gdb/gdb_remote_debug.cpp
    src/gdb/gdb_remote_rsp.cpp
    src/gdb/gdb_remote_session.cpp
    src/internals/executable_settings.cpp
    src/internals/handlers.cpp
    src/internals/runtime_structures.cpp
    src/memory/memory_search.cpp
    src/processes/common/linux_host.cpp
    src/processes/common/process_common.cpp
    src/processes/common/process_internals_common.cpp
    src/processes/common/process_sample.cpp
    src/processes/common/process_observer.cpp
    src/processes/common/resource_match.cpp
    src/processes/linux/host_linux.cpp
    src/processes/linux/observer_linux.cpp
    src/processes/linux/process_internals_linux.cpp
    src/processes/linux/process_linux.cpp
    src/processes/linux/resource_use_linux.cpp
    src/processes/win32/handle_table.cpp
    src/processes/win32/host_win32.cpp
    src/processes/win32/process_internals_win32.cpp
    src/processes/win32/process_win32.cpp
    src/processes/win32/resource_use_win32.cpp
    src/snapshots/process_snapshot.cpp
    src/stacks/stack_tls.cpp
    src/timeline/execution_timeline.cpp
    src/timeline/timeline_viewport.cpp
  PUBLIC peelf_images peelf_platform peelf_step_decoder
  PRIVATE peelf_storage
)

peelf_module(peelf_heatmap
  SOURCES
    src/memory/memory_heatmap.cpp
  PUBLIC peelf_runtime peelf_editing
)

if(WIN32 AND PEELF_DIA_INCLUDE_DIR AND PEELF_DIA_GUIDS_LIBRARY)
  set_property(SOURCE ${peelf_capabilities_source} APPEND PROPERTY COMPILE_DEFINITIONS PEELF_HAS_DIA=1)
endif()

if(WIN32)
  target_link_libraries(peelf_runtime PRIVATE ws2_32 iphlpapi advapi32 psapi
    wintrust crypt32 taskschd ole32 oleaut32 shell32 uuid)
endif()
