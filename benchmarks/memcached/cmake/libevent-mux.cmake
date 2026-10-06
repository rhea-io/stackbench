
# The private static dependency shares the executable's mux runtime. No DSO
# duplicate runtime, POSIX interposition, or backend-specific libevent code.
find_package(SocketMux CONFIG REQUIRED)
foreach(target event_core_static event_static)
  # libevent uses the plain target_link_libraries signature.
  target_link_libraries(${target} socket_mux_workers)
endforeach()
