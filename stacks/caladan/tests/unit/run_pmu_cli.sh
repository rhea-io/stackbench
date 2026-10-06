#!/bin/sh
# Hardware-free CLI regression. getuid reports root only to the parser;
# uname terminates the process before barriers or any subsystem initialization.
# No privileges are acquired. Usage: sh run_pmu_cli.sh OFF_BINARY [ON_BINARY]
set -eu
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
cat > "$work/boundary.c" <<'C'
#include <sys/types.h>
#include <sys/utsname.h>
#include <unistd.h>
uid_t getuid(void) { return 0; }
int uname(struct utsname *buf) { (void)buf; _exit(99); }
C
${CC:-cc} -shared -fPIC "$work/boundary.c" -o "$work/boundary.so"
check() {
    expected=$1
    shift
    status=0
    LD_PRELOAD="$work/boundary.so" "$@" > "$work/out" 2>&1 || status=$?
    if [ "$status" -ne "$expected" ]; then
        cat "$work/out"
        echo "expected exit $expected, got $status: $*" >&2
        exit 1
    fi
}
# Linux ENOTSUP=95, returned as -95 from main (exit status 161).
check 161 "$1" ias bwlimit 100
grep -q 'bwlimit requires IAS bandwidth control; rebuild with CONFIG_PMU=ON' "$work/out"
check 161 "$1" ias bwlimit
grep -q 'bwlimit requires IAS bandwidth control' "$work/out"
check 99 "$1"
check 99 "$1" ias nobw noht
if [ "$#" -ge 2 ]; then
    check 99 "$2" ias bwlimit 100
    check 234 "$2" ias bwlimit # -EINVAL
    grep -q 'missing bwlimit argument' "$work/out"
fi
echo 'PMU CLI regression passed (stopped before subsystem initialization)'
