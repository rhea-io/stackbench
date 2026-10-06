#!/usr/bin/env bash
# Run in the Masstree Caladan derivation's nix develop environment.
# No root, NIC or /dev/ksched. Reuses the native runtime syscall fixture.
set -euo pipefail
src=$(cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cmake -S "$src" -B "$work/build" -G Ninja -DCMAKE_BUILD_TYPE="${BUILD_TYPE:-RelWithDebInfo}" \
    -DMASSTREE_CALADAN_NATIVE_TEST=ON
cmake --build "$work/build" --target mtd -j "${JOBS:-4}"
cat > "$work/config" <<'CFG'
host_addr 192.0.2.2
host_netmask 255.255.255.0
host_gateway 192.0.2.1
runtime_kthreads 2
runtime_guaranteed_kthreads 2
runtime_spinning_kthreads 2
runtime_priority lc
log_level 3
CFG
python3 - "$work/build/mtd" "$work/config" <<'PY'
import subprocess, sys
binary, config = sys.argv[1:]
for options in ([], ['--pin'], ['--no-pin'], ['--cores=0'], ['--test=rw1'],
                ['--checkpoint'], ['--no-checkpoint'], ['--no-run'],
                ['--logdir=.'], ['--ckpdir=.'], ['--threads=0']):
    args = ([binary] if not options else [binary, '-n', *options])
    r = subprocess.run(args + ['--', '--config', config], capture_output=True, timeout=5)
    assert r.returncode != 0, (args, r.stdout, r.stderr)
    assert b'Caladan' in r.stderr, r.stderr
print('Caladan unsupported options: PASS')
PY
timeout 30 "$work/build/mtd" -n -j 64 --epoch-interval=1 -- --config "$work/config"
