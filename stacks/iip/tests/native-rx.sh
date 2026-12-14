#!/bin/sh
set -eu
out=$(timeout 900 nix-build "$(dirname "$0")/native-rx.nix" --cores 4 --max-jobs 1 --no-out-link)
for state in 0 1 2 3 4; do
  timeout 30 "$out/bin/native-args" "$state"
done
# DPDK needs host sysfs CPU topology, unavailable inside the Nix build sandbox.
cpu=$(python3 -c 'import os; print(min(os.sched_getaffinity(0)))')
for test in native-rx native-abort native-checksum native-loss native-sack native-window; do
  timeout 30 "$out/bin/$test" --lcores "0@$cpu" --no-huge --no-pci --no-shconf --no-telemetry
done
