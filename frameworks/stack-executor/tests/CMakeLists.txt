cmake_minimum_required(VERSION 3.19)
project(stack_executor_checks LANGUAGES C)
find_package(StackExecutor CONFIG REQUIRED)
if(STACK_EXECUTOR_BACKEND STREQUAL "fstack" OR STACK_EXECUTOR_BACKEND STREQUAL "iip" OR STACK_EXECUTOR_BACKEND STREQUAL "demikernel")
    enable_testing()
    # Use CPUs from the caller's actual affinity, never host-global settings.
    find_package(Python3 REQUIRED COMPONENTS Interpreter)
    execute_process(COMMAND "${Python3_EXECUTABLE}" -c
        "import os; print(min(os.sched_getaffinity(0)))"
        OUTPUT_VARIABLE cpu OUTPUT_STRIP_TRAILING_WHITESPACE COMMAND_ERROR_IS_FATAL ANY)
    set(eal --no-huge --no-pci --no-shconf --no-telemetry)
    list(JOIN eal " " eal_line)
    # EAL reads host CPU topology, unavailable in the Nix build sandbox: run-tests
    # runs the same cases from the binaries' directory, on its caller's CPU.
    set(runner "${CMAKE_CURRENT_BINARY_DIR}/run-tests")
    file(WRITE "${runner}" "#!/bin/sh\nset -eu\nbin=$(dirname \"$0\")\n"
        "cpu=$(\"${Python3_EXECUTABLE}\" -c 'import os; print(min(os.sched_getaffinity(0)))')\n")
    add_executable(getopt_handoff getopt_handoff.c)
    target_compile_options(getopt_handoff PRIVATE -Wall -Wextra -Werror -UNDEBUG)
    target_link_libraries(getopt_handoff PRIVATE StackExecutor::executor PkgConfig::DPDK)
    foreach(entry controller single)
        foreach(state complete cluster)
            add_test(NAME getopt_${entry}_${state} COMMAND getopt_handoff ${entry} ${state}
                --lcores "0@${cpu}" ${eal})
            set_tests_properties(getopt_${entry}_${state} PROPERTIES TIMEOUT 30 RUN_SERIAL TRUE)
            file(APPEND "${runner}"
                "\"$bin/getopt_handoff\" ${entry} ${state} --lcores \"0@$cpu\" ${eal_line}\n")
        endforeach()
    endforeach()
endif()
if(STACK_EXECUTOR_BACKEND STREQUAL "fstack" OR STACK_EXECUTOR_BACKEND STREQUAL "demikernel")
    add_executable(${STACK_EXECUTOR_BACKEND}_lifecycle fstack_lifecycle.c)
    target_compile_options(${STACK_EXECUTOR_BACKEND}_lifecycle PRIVATE -Wall -Wextra -Werror -UNDEBUG)
    target_link_libraries(${STACK_EXECUTOR_BACKEND}_lifecycle PRIVATE StackExecutor::executor PkgConfig::DPDK)
    # Spawn flag checks only, EAL never initialised: label no_eal runs in the sandbox.
    add_test(NAME ${STACK_EXECUTOR_BACKEND}_flags COMMAND ${STACK_EXECUTOR_BACKEND}_lifecycle flags)
    set_tests_properties(${STACK_EXECUTOR_BACKEND}_flags PROPERTIES TIMEOUT 30 LABELS no_eal)
    file(APPEND "${runner}" "\"$bin/${STACK_EXECUTOR_BACKEND}_lifecycle\" flags\n")
    foreach(mode normal nativetls single initfail threadfail partialfinifail wrongmain finifail globalfail entryfail early listenfail multi)
        set(lcores 0)
        if(mode STREQUAL "multi")
            set(lcores "(0-1)")
        endif()
        add_test(NAME ${STACK_EXECUTOR_BACKEND}_${mode} COMMAND ${STACK_EXECUTOR_BACKEND}_lifecycle ${mode} --
            --lcores "${lcores}@${cpu}" ${eal})
        set_tests_properties(${STACK_EXECUTOR_BACKEND}_${mode} PROPERTIES TIMEOUT 30 RUN_SERIAL TRUE)
        file(APPEND "${runner}" "\"$bin/${STACK_EXECUTOR_BACKEND}_lifecycle\" ${mode} -- "
            "--lcores \"${lcores}@$cpu\" ${eal_line}\n")
    endforeach()
endif()
if(STACK_EXECUTOR_BACKEND STREQUAL "linux" OR STACK_EXECUTOR_BACKEND STREQUAL "mtcp")
    enable_testing()
    # The native-thread executor with a provider stub: worker flags and TLS.
    add_executable(native_flags native_flags.c)
    target_compile_options(native_flags PRIVATE -Wall -Wextra -Werror -UNDEBUG)
    target_link_libraries(native_flags PRIVATE StackExecutor::executor)
    add_test(NAME native_flags COMMAND native_flags)
    set_tests_properties(native_flags PROPERTIES TIMEOUT 30)
endif()
if(STACK_EXECUTOR_BACKEND STREQUAL "caladan")
    enable_testing()
    enable_language(CXX) # the executor's libc wrappers
    # SIMULATED: the donor module on native pthreads, without Caladan.
    add_executable(worker_tls_simulated worker_tls_simulated.c ../src/worker_tls.c)
    target_include_directories(worker_tls_simulated PRIVATE ../src)
    target_compile_options(worker_tls_simulated PRIVATE -mfsgsbase -Wall -Wextra -Werror -UNDEBUG)
    target_link_libraries(worker_tls_simulated PRIVATE Threads::Threads)
    add_test(NAME worker_tls_simulated COMMAND worker_tls_simulated)
    set_tests_properties(worker_tls_simulated PROPERTIES TIMEOUT 60)
    # The real executor archive and socket-mux provider; the runtime never starts.
    find_package(SocketMux CONFIG REQUIRED)
    add_executable(worker_tls_contract worker_tls_contract.c)
    target_compile_options(worker_tls_contract PRIVATE -Wall -Wextra -Werror -UNDEBUG)
    target_link_libraries(worker_tls_contract PRIVATE socket_mux)
    add_test(NAME worker_tls_contract COMMAND worker_tls_contract)
    set_tests_properties(worker_tls_contract PROPERTIES TIMEOUT 30)
    # The live probe needs iokerneld, ksched and a runtime config: built, never run here.
    add_executable(worker_tls_probe worker_tls_probe.c)
    target_compile_options(worker_tls_probe PRIVATE -Wall -Wextra -Werror -UNDEBUG)
    socket_mux_configure_workers(worker_tls_probe)
endif()
