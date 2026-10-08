
# Share the consumer's single mux runtime and worker safety requirements.
find_package(SocketMux CONFIG REQUIRED
  PATHS "${LIBEVENT_MUX_SOCKET_PREFIX}/lib/socketmux" NO_DEFAULT_PATH)
foreach(target event_core_static event_static)
  # libevent uses the plain target_link_libraries signature.
  target_link_libraries(${target} socket_mux_workers)
endforeach()

install(FILES include/libevent_mux.h DESTINATION include)
configure_file(cmake/LibeventMuxConfig.cmake.in LibeventMuxConfig.cmake @ONLY)
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/LibeventMuxConfig.cmake"
  DESTINATION lib/cmake/LibeventMux)
