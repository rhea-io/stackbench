# Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
# Included after lib/Makefile, once the package has built libfstack.a. Each test
# runs that archive's TCP with the flags it was built with. ff_dpdk_if.c comes in
# through the test, so that the card can be simulated.
fault_sources := $(wildcard ../tests/faults/*.c)
fault_tests := $(patsubst ../tests/faults/%.c,fault-%,$(fault_sources))
ifeq ($(COMPILER_TYPE),clang)
# loss.h: parameters without a name
fault_flags := -Wno-error=c23-extensions
endif

# The archive isn't a prerequisite: lib/Makefile would build it again.
$(fault_tests): fault-%: ../tests/faults/%.c $(wildcard ../tests/faults/*.h) ff_dpdk_if.c
	$(CC) $(HOST_CFLAGS) $(WERROR) $(HOST_INCLUDES) $(fault_flags) $< libfstack.a $(shell $(PKGCONF) --libs libdpdk) \
		-lrte_net_bond -lcrypto -lz -lrt -lm -ldl -pthread -lnuma -o $@

# A repair's test (FAULT) must fail on the original with this very text and pass
# with the repairs. The text of BOTH is what both versions print.
.PHONY: check-faults
check-faults: $(fault_tests)
	@set -eu; for src in $(fault_sources); do \
		name=$$(basename "$$src" .c); \
		expected=$$(sed -nE 's/^#define (FAULT|BOTH) "(.*)"$$/\2/p' "$$src"); \
		test -n "$$expected"; \
		status=0; output=$$(timeout 60 ./fault-"$$name") || status=$$?; \
		echo "$$output"; \
		if grep -q '^#define BOTH ' "$$src"; then \
			test "$$status" = 0 && test "$$output" = "$$expected" || exit 1; \
		elif test -n '$(findstring -DNETSTACKBENCH_FIXED,$(CONF_CFLAGS))'; then \
			test "$$status" = 0 && test "$$output" != "$$expected" || exit 1; \
		elif test "$$status" != 1 || test "$$output" != "$$expected"; then \
			echo "ORIGINAL no longer shows the expected fault: $$expected" >&2; exit 1; \
		fi; \
	done
