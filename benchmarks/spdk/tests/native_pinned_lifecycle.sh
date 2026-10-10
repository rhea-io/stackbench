#!/usr/bin/env bash
set -euo pipefail
# Select three distinct allowed host CPUs; EAL logical cores remain 0,1,2.
cores=$(python3 - <<'PY'
import os
cpus = sorted(os.sched_getaffinity(0))
if len(cpus) < 3:
    raise SystemExit("Need at least three allowed CPUs for two secondary launches")
print(",".join(f"{i}@{cpu}" for i, cpu in enumerate(cpus[:3])))
PY
)
out=${1:-}
if [[ -z "$out" ]]; then
    out=$(timeout 900 nix-build "$(dirname "$0")/native_pinned_lifecycle.nix" \
        --cores 4 --max-jobs 1 --no-out-link)
fi
printf 'Real SPDK/EAL lifecycle: --lcores %s, no PCI, no huge pages, timeout 30s/case\n' "$cores"
# EAL must run outside the Nix build sandbox to read host CPU topology.
for mode in fail success; do
    timeout --kill-after=5 30 "$out/bin/native_pinned_lifecycle" "$cores" "$mode"
done
