# For the backends whose polling threads count their useful time (default.nix), after libevent-mux.cmake.
foreach(target event_core_static event_static)
  target_compile_definitions(${target} PRIVATE STACKBENCH_USEFUL_CPU)
  target_include_directories(${target} PRIVATE "${USEFUL_CPU_DIR}")
endforeach()
# The adapter's files are shared with other backends and stay as they are: useful_app.h, after the
# stack's own header, puts the counting around its calls.
if(LIBEVENT_MUX_BACKEND STREQUAL "tas")
  set_source_files_properties(lem/native_event.c lem/transport.c PROPERTIES
    COMPILE_FLAGS "-include tas_sockets.h -include useful_app.h")
elseif(LIBEVENT_MUX_BACKEND STREQUAL "vpp")
  set_source_files_properties(lem/native_event.c lem/vpp.c PROPERTIES
    COMPILE_FLAGS "-include stdint.h -include vcl/vppcom.h -include useful_app.h")
endif()
