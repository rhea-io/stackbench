# Owner core of the TensorFlow Serving EventEngine. Socket-mux headers, the
# USE_<BACKEND> definition and worker-only compile options (socket-mux's usage
# requirements) apply to these C sources only; consumers see tfs_owner.h.
cmake_minimum_required(VERSION 3.24)
project(tfs_owner LANGUAGES C)

set(TFS_SANITIZE "" CACHE STRING "-fsanitize= list for the owner core, empty for none")
set(TFS_LDFLAGS "${CMAKE_BINARY_DIR}/ldflags" CACHE FILEPATH "Recorded link arguments")
# No build-tree dependency file in the recorded link line.
set(CMAKE_LINK_DEPENDS_USE_LINKER OFF)

find_package(SocketMux CONFIG REQUIRED)
if(NOT BACKEND STREQUAL TFS_BACKEND)
  message(FATAL_ERROR "SocketMux backend ${BACKEND} does not match the requested ${TFS_BACKEND}")
endif()
find_program(BASH_PROGRAM bash REQUIRED)

add_library(tfs_owner STATIC owner.c backend.c config.c)
set_target_properties(tfs_owner PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS ON)
# Optimisation and debug info: CMAKE_BUILD_TYPE (engine.nix).
target_compile_options(tfs_owner PRIVATE -Wall -Wextra -Werror)
socket_mux_configure_workers(tfs_owner)
if(TFS_SANITIZE)
  target_compile_options(tfs_owner PRIVATE -fsanitize=${TFS_SANITIZE} -fno-sanitize-recover=all -fno-omit-frame-pointer)
  target_link_options(tfs_owner INTERFACE -fsanitize=${TFS_SANITIZE})
endif()

# F-Stack's renamed RAND_bytes reference (fstack_rand.c), a plain object the
# final link always includes; the link probe leaves it out.
if(TFS_BACKEND STREQUAL "fstack")
  add_library(tfs_fstack_rand OBJECT fstack_rand.c)
  set_target_properties(tfs_fstack_rand PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS ON)
  target_compile_options(tfs_fstack_rand PRIVATE -Wall -Wextra -Werror)
endif()

# A consumer linked against tfs_owner alone; its link line, minus the
# compiler, output, objects and libtfs_owner.a, is what a final link appends.
add_executable(tfs_owner_link_probe link_probe.c)
target_link_libraries(tfs_owner_link_probe PRIVATE tfs_owner)
# A C++ executor (Seastar's) makes CMake link the probe as C++.
foreach(language C CXX)
  set_property(TARGET tfs_owner_link_probe PROPERTY ${language}_LINKER_LAUNCHER
    "${BASH_PROGRAM};${CMAKE_CURRENT_SOURCE_DIR}/record-link.sh;${TFS_LDFLAGS}")
endforeach()
