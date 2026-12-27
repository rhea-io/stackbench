# Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
# Included after lib/Makefile. Each test calls the native code with simulated
# inputs. Section GC discards the rest of the stack, including device setup.
fault_sources := $(wildcard ../tests/faults/*.c)
fault_tests := $(patsubst ../tests/faults/%.c,fault-%,$(fault_sources))
fault_flags := -ffunction-sections -fdata-sections
ifeq ($(COMPILER_TYPE),clang)
# argv.c, scatter.c, tx_pool.c: parameters without a name
fault_flags += -Wno-error=c23-extensions
endif

fault-host.o: ff_host_interface.c
	$(CC) $(HOST_CFLAGS) $(WERROR) $(fault_flags) -c $< -o $@

# Keep the pointer read visible to Memcheck even if optimization removes it.
fault-recvmsg.kernel.o: CFLAGS += -O0 -g
fault-recvmsg.kernel.o: INCLUDES += -I./machine_include/machine -I$(VALGRIND_INCLUDE)

fault-%.kernel.o: ../tests/faults/%.kernel.c ff_syscall_wrapper.c
	$(NORMAL_C) $(fault_flags)

$(filter %.kernel,$(fault_tests)): %: %.o fault-host.o
	$(CC) -Wl,--gc-sections $^ -o $@

$(filter-out %.kernel,$(fault_tests)): fault-%: ../tests/faults/%.c ff_config.c ff_epoll.c ff_dpdk_if.c
	$(CC) $(HOST_CFLAGS) $(WERROR) $(HOST_INCLUDES) $(fault_flags) -Wl,--gc-sections $< -o $@

.PHONY: check-faults
check-faults: $(fault_tests)
	@set -eu; for src in $(fault_sources); do \
		name=$$(basename "$$src" .c); \
		expected=$$(sed -n 's/^#define FAULT "\(.*\)"$$/\1/p' "$$src"); \
		test -n "$$expected"; \
		set -- ./fault-"$$name"; \
		if test "$$name" = recvmsg.kernel; then set -- valgrind --quiet --log-file=recvmsg.log "$$@"; fi; \
		status=0; output=$$(timeout 15 "$$@") || status=$$?; \
		echo "$$output"; \
		if test -n '$(findstring -DNETSTACKBENCH_FIXED,$(CONF_CFLAGS))'; then \
			test "$$status" = 0 && test "$$output" != "$$expected" || exit 1; \
		elif test "$$status" != 1 || test "$$output" != "$$expected"; then \
			echo "ORIGINAL no longer shows the expected fault: $$expected" >&2; exit 1; \
		elif test "$$name" = recvmsg.kernel; then grep -q linux2freebsd_msghdr recvmsg.log; \
		fi; \
	done
