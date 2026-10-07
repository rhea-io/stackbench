#!/usr/bin/env bash

SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" &> /dev/null && pwd )"

MESON_BINARY=$1
SRC_DIR=$2
BUILD_DIR=$3
INSTALL_DIR=$4
TMP_DIR=${5:-""}
BUILD_TYPE=$6
PROFILING=${7:-"OFF"}
DPDK_OPTIONS=$8
NO_PATCH=${9:-"OFF"}
SANITIZER=${10:-""}
COMPILER=${11:-"gcc"}

if [[ ${TMP_DIR} != "" ]]; then
    rsync -azr "${SRC_DIR}/" "${TMP_DIR}/src-patched"
    SRC_DIR="${TMP_DIR}/src-patched"
fi

if [[ ${NO_PATCH} == "OFF" ]]; then
    patch -p1 -d "${SRC_DIR}" < "${SCRIPT_DIR}/patches/rpath.patch"
fi

if [[ ${PROFILING} == "ON" ]]; then
    echo "patch DPDK for profiling"
    if [[ ${COMPILER} == "clang" ]]; then
        # Clang: use simplified profiling flags (some GCC flags may not be fully supported)
        DPDK_CFLAGS="-g -fPIC -fno-omit-frame-pointer"
    else
        # GCC: use full profiling flags
        DPDK_CFLAGS="-g -gdwarf -fPIC -fno-omit-frame-pointer -fno-optimize-sibling-calls -fno-shrink-wrap"
    fi
else
    DPDK_CFLAGS=""
fi

if [[ ${SANITIZER} != "" ]]; then
    echo "enabling sanitizer: ${SANITIZER}"
    DPDK_CFLAGS="${DPDK_CFLAGS} -fsanitize=${SANITIZER} -fno-omit-frame-pointer"
    DPDK_LDFLAGS="-fsanitize=${SANITIZER}"
fi

echo "use DPDK source directory ${SRC_DIR}"
echo "extra DPDK options ${DPDK_OPTIONS}"
echo "compiler: ${COMPILER}"
echo "profiling mode: ${PROFILING}, add flags ${DPDK_CFLAGS}"
echo "sanitizer mode: ${SANITIZER}"

DPDK_LDFLAGS="${DPDK_LDFLAGS}"
read -ra DPDK_OPTS <<<"-Denable_docs=false -Dtests=false ${DPDK_OPTIONS}"

if [[ ${SANITIZER} != "" ]]; then
    DPDK_OPTS+=("-Db_sanitize=${SANITIZER}")
    if [[ ${COMPILER} == "clang" ]]; then
        DPDK_OPTS+=("-Db_lundef=false")
    fi
fi

DPDK_DRIVERS="bus bus/pci bus/vdev bus/auxiliary mempool/ring mempool/stack common/mlx5 net/mlx5 net/intel/i40e net/intel/ice net/intel/iavf net/intel/idpf net/intel/ixgbe net/intel/e1000 net/intel/fm10k net/ena net/pcap net/tap net/virtio crypto/ipsec_mb"
DPDK_ENABLED_DRIVERS=$(echo "${DPDK_DRIVERS}" | sed -E "s/ +/,/g")

DPDK_ALL_APPS=$(find "$SRC_DIR/app" -mindepth 1 -maxdepth 1 -type d | sort | tr "\n" " ")
DPDK_ALL_APPS=${DPDK_ALL_APPS//${SRC_DIR}\/app\//}
DPDK_DISABLED_APPS=$(echo "${DPDK_ALL_APPS}" | sed -E "s/ +/,/g")

case ${BUILD_TYPE,,} in
    relwithdebinfo)
        BUILD_TYPE="debugoptimized";
        ;;
    release)
        BUILD_TYPE="release";
        ;;
    *)
        BUILD_TYPE="debug";
        ;;
esac

$MESON_BINARY setup --prefix="$INSTALL_DIR" \
-Dc_args="$DPDK_CFLAGS" -Dc_link_args="$DPDK_LDFLAGS" "${DPDK_OPTS[@]}" \
-Denable_drivers="$DPDK_ENABLED_DRIVERS" \
-Ddisable_apps="$DPDK_DISABLED_APPS" \
-Dbuildtype="$BUILD_TYPE" \
"$SRC_DIR" "$BUILD_DIR"
