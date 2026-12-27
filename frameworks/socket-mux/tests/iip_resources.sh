#!/bin/sh
set -eu
# EAL reads host CPU topology, unavailable in the Nix build sandbox.
cpu=$(python3 -c 'import os; print(min(os.sched_getaffinity(0)))')
# The original and the repaired version.
for fixed in false true; do
  out=$(nix-build "$(dirname "$0")/iip_resources.nix" --arg fixed $fixed --cores 4 --max-jobs 1 --no-out-link)
  "$out/bin/iip_resources" --lcores "0@$cpu" --no-huge --no-pci --no-shconf --no-telemetry
  # LeakSanitizer needs ptrace, which a container may refuse.
  for test in iip_receive iip_receive_sanitized; do
    ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 \
      "$out/bin/$test" --lcores "0@$cpu" -m 256 --no-huge --no-pci --no-shconf --no-telemetry
  done
done
