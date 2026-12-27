# Hardware-free simulation tests: in-memory queues and stubbed kernel/NIC
# interfaces stand in for the TAS daemon, fast path and NIC. No DPDK EAL,
# hugepages, NIC or running TAS is needed.

# Compile the test sources and the TAS sources they compile directly with the
# configuration's profiling and sanitizer flags, as the package's own targets
# are. This directory is only added with TAS_TESTS=ON, so the package build
# is unaffected.
add_compile_options(${PROFILING_FLAGS} ${SANITIZER_FLAGS})
add_link_options(${SANITIZER_FLAGS})

# libtas against the harness's simulated slow/fast-path queues.
add_executable(tas_ll_test
    libtas/tas_ll.c
    libtas/harness.c
    testutils.c
    ../lib/tas/conn.c
    ../lib/tas/init.c
)
target_include_directories(tas_ll_test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../include
    ${CMAKE_CURRENT_SOURCE_DIR}/../lib/tas/include
)
target_compile_options(tas_ll_test PRIVATE -UNDEBUG)
target_link_libraries(tas_ll_test PRIVATE tas_utils)
add_test(NAME tas_ll COMMAND tas_ll_test)
