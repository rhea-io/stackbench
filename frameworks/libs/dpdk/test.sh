#!/usr/bin/env bash

# Test script for DPDK build with different combinations
# Tests: build_type, sanitizer, compiler, and profiling options

set -e

SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" &> /dev/null && pwd )"
LOG_DIR="${SCRIPT_DIR}/test-logs"
mkdir -p "${LOG_DIR}"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Counter for tests
TOTAL_TESTS=0
PASSED_TESTS=0
FAILED_TESTS=0

log_test() {
    echo -e "${YELLOW}[TEST ${TOTAL_TESTS}]${NC} $1"
}

log_success() {
    echo -e "${GREEN}[PASS]${NC} $1"
    PASSED_TESTS=$((PASSED_TESTS + 1))
}

log_failure() {
    echo -e "${RED}[FAIL]${NC} $1"
    FAILED_TESTS=$((FAILED_TESTS + 1))
}

run_test() {
    local test_name=$1
    local build_type=$2
    local compiler=$3
    local profiling=$4
    local sanitizer=$5

    TOTAL_TESTS=$((TOTAL_TESTS + 1))

    log_test "Testing: ${test_name}"
    echo "  build_type=${build_type}, compiler=${compiler}, profiling=${profiling}, sanitizer=${sanitizer}"

    local log_file="${LOG_DIR}/${test_name}.log"

    # Build the nix expression
    local nix_expr="with import <nixpkgs> {}; (import ${SCRIPT_DIR}/default.nix { pkgs = pkgs; }) { "
    nix_expr+="build_type = \"${build_type}\"; "
    nix_expr+="compiler = \"${compiler}\"; "
    nix_expr+="profiling = ${profiling}; "
    if [[ -n "${sanitizer}" ]]; then
        nix_expr+="sanitizer = \"${sanitizer}\"; "
    fi
    nix_expr+="}"

    # Run the build
    if nix-build --no-out-link -E "${nix_expr}" > "${log_file}" 2>&1; then
        log_success "${test_name}"
        return 0
    else
        log_failure "${test_name} (see ${log_file})"
        return 1
    fi
}

echo "======================================"
echo "DPDK Build Configuration Test Suite"
echo "======================================"
echo ""
echo "Testing combinations:"
echo "  - 2 profiling options: true, false"
echo "  - 3 build types: Release, Debug, RelWithDebInfo (without sanitizer)"
echo "  - 2 sanitizers: address, thread (Debug only, as recommended by DPDK docs)"
echo "  - 2 compilers: gcc, clang"
echo ""

PROFILING_OPTIONS=("false" "true")
BUILD_TYPES=("Release" "Debug" "RelWithDebInfo")
SANITIZERS=("address" "thread")
COMPILERS=("gcc" "clang")

# Test 1: All build types without sanitizers (2 profiling * 3 build_types * 2 compilers = 12)
echo "=== Testing build types without sanitizers ==="
for profiling in "${PROFILING_OPTIONS[@]}"; do
    for build_type in "${BUILD_TYPES[@]}"; do
        for compiler in "${COMPILERS[@]}"; do
            prof_str="noprof"
            if [[ "${profiling}" == "true" ]]; then
                prof_str="prof"
            fi
            build_str=$(echo "${build_type}" | tr '[:upper:]' '[:lower:]')
            test_name="${compiler}-${build_str}-${prof_str}"
            run_test "${test_name}" "${build_type}" "${compiler}" "${profiling}" ""
        done
    done
done

# Test 2: Sanitizers with Debug build only (2 profiling * 2 sanitizers * 2 compilers = 8)
# Sanitizers require debug builds per DPDK documentation
echo ""
echo "=== Testing sanitizers (Debug build only) ==="
for profiling in "${PROFILING_OPTIONS[@]}"; do
    for sanitizer in "${SANITIZERS[@]}"; do
        for compiler in "${COMPILERS[@]}"; do
            prof_str="noprof"
            if [[ "${profiling}" == "true" ]]; then
                prof_str="prof"
            fi
            san_str="${sanitizer:0:4}"
            test_name="${compiler}-debug-${san_str}-${prof_str}"

            run_test "${test_name}" "Debug" "${compiler}" "${profiling}" "${sanitizer}"
        done
    done
done

# Summary
echo ""
echo "======================================"
echo "Test Summary"
echo "======================================"
echo "Total tests: ${TOTAL_TESTS}"
echo -e "${GREEN}Passed: ${PASSED_TESTS}${NC}"
echo -e "${RED}Failed: ${FAILED_TESTS}${NC}"
echo ""
echo "Logs saved in: ${LOG_DIR}"

if [[ ${FAILED_TESTS} -eq 0 ]]; then
    echo -e "${GREEN}All tests passed!${NC}"
    exit 0
else
    echo -e "${RED}Some tests failed. Check logs for details.${NC}"
    exit 1
fi
