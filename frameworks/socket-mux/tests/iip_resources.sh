#!/bin/sh
set -eu
out=$(nix-build "$(dirname "$0")/iip_resources.nix" --cores 4 --max-jobs 1 --no-out-link)
# EAL reads host CPU topology, unavailable in the Nix build sandbox.
cpu=$(python3 -c 'import os; print(min(os.sched_getaffinity(0)))')
exec "$out/bin/iip_resources" --lcores "0@$cpu" --no-huge --no-pci --no-shconf --no-telemetry
