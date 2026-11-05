# gRPC's EventEngine conformance suite against the socket-mux engine. Added
# to gRPC's own top-level CMakeLists.txt with add_subdirectory, so the gRPC,
# abseil, gtest and test-utility targets of gRPC_BUILD_TESTS=ON are in scope.

set(TFS_ENGINE_SOURCES "" CACHE PATH "Engine C++ sources (engine.nix cxxSources)")
set(TFS_OWNER_CORE "" CACHE PATH "Owner core prefix (engine.nix ownerCore)")
if(NOT EXISTS "${TFS_ENGINE_SOURCES}/tfs_engine.h" OR NOT EXISTS "${TFS_OWNER_CORE}/lib/libtfs_owner.a")
  message(FATAL_ERROR "TFS_ENGINE_SOURCES and TFS_OWNER_CORE must name the engine sources and owner core")
endif()
file(READ "${TFS_OWNER_CORE}/share/tfs-owner/ldflags" tfs_owner_ldflags)
string(STRIP "${tfs_owner_ldflags}" tfs_owner_ldflags)
separate_arguments(tfs_owner_ldflags UNIX_COMMAND "${tfs_owner_ldflags}")

# The engine as any host compiles it: its own sources with public gRPC
# headers (include/), abseil and tfs_owner.h; no gRPC internals, no backend
# definitions. The owner core and its link arguments follow it.
file(GLOB tfs_engine_cxx "${TFS_ENGINE_SOURCES}/*.cc")
add_library(tfs_engine STATIC ${tfs_engine_cxx})
target_compile_features(tfs_engine PUBLIC cxx_std_17)
target_compile_options(tfs_engine PRIVATE -Wall -Wextra -Werror)
target_include_directories(tfs_engine
  PUBLIC "${TFS_ENGINE_SOURCES}"
  PRIVATE "${TFS_OWNER_CORE}/include")
target_link_libraries(tfs_engine PUBLIC
  grpc
  absl::any_invocable
  absl::status
  absl::statusor
  absl::strings
  "${TFS_OWNER_CORE}/lib/libtfs_owner.a"
  ${tfs_owner_ldflags})

# As posix_event_engine_test, with the timer, client and server groups only.
add_executable(tfs-engine-conformance
  main.cc
  ${CMAKE_SOURCE_DIR}/test/core/event_engine/event_engine_test_utils.cc
  ${CMAKE_SOURCE_DIR}/test/core/event_engine/test_suite/event_engine_test_framework.cc
  ${CMAKE_SOURCE_DIR}/test/core/event_engine/test_suite/posix/oracle_event_engine_posix.cc
  ${CMAKE_SOURCE_DIR}/test/core/event_engine/test_suite/tests/client_test.cc
  ${CMAKE_SOURCE_DIR}/test/core/event_engine/test_suite/tests/server_test.cc
  ${CMAKE_SOURCE_DIR}/test/core/event_engine/test_suite/tests/timer_test.cc
)
target_compile_features(tfs-engine-conformance PUBLIC cxx_std_17)
target_include_directories(tfs-engine-conformance
  PRIVATE
    ${CMAKE_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/include
    ${_gRPC_ADDRESS_SORTING_INCLUDE_DIR}
    ${_gRPC_RE2_INCLUDE_DIR}
    ${_gRPC_SSL_INCLUDE_DIR}
    ${_gRPC_UPB_GENERATED_DIR}
    ${_gRPC_UPB_GRPC_GENERATED_DIR}
    ${_gRPC_UPB_INCLUDE_DIR}
    ${_gRPC_XXHASH_INCLUDE_DIR}
    ${_gRPC_ZLIB_INCLUDE_DIR}
    ${CMAKE_SOURCE_DIR}/third_party/googletest/googletest/include
    ${CMAKE_SOURCE_DIR}/third_party/googletest/googletest
    ${CMAKE_SOURCE_DIR}/third_party/googletest/googlemock/include
    ${CMAKE_SOURCE_DIR}/third_party/googletest/googlemock
)
target_link_libraries(tfs-engine-conformance
  tfs_engine
  ${_gRPC_ALLTARGETS_LIBRARIES}
  gtest
  grpc_test_util
)
