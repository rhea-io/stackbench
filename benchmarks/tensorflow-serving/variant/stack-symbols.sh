# stack-symbols.sh LDFLAGS
#
# Prints the dynamic symbols defined by the shared libraries a backend's link
# brings in (sorted, unique, without versions): every shared library LDFLAGS
# (an owner core's share/tfs-owner/ldflags) names, the DPDK drivers EAL loads
# from a pmds-* directory next to one of them, and what all of these need,
# found through their run paths. The C library and the GCC runtime are left
# out: TF Serving shares them with every library on purpose.
set -euo pipefail

ldflags=$1
queue=()
for arg in $(tr ',' ' ' < "$ldflags"); do
  case $arg in
    /*.so | /*.so.*) queue+=("$arg") ;;
    -Wl,-rpath,*) for pmd in "${arg#-Wl,-rpath,}"/dpdk/pmds-*/*.so; do
        [[ -e $pmd ]] && queue+=("$pmd")
      done ;;
  esac
done

declare -A seen=()
libraries=()
while ((${#queue[@]})); do
  library=$(readlink -f "${queue[0]}")
  queue=("${queue[@]:1}")
  [[ -z ${seen[$library]:-} ]] || continue
  seen[$library]=1
  case ${library##*/} in
    ld-linux*.so* | libc.so* | libm.so* | libmvec.so* | libdl.so* | libpthread.so* | librt.so* | \
    libutil.so* | libresolv.so* | libstdc++.so* | libgcc_s.so*) continue ;;
  esac
  libraries+=("$library")
  IFS=: read -ra runpath <<< "$(patchelf --print-rpath "$library")"
  for needed in $(patchelf --print-needed "$library"); do
    [[ $needed != /* ]] || { queue+=("$needed"); continue; }
    for dir in "${runpath[@]}" "$(dirname "$library")"; do
      [[ -e $dir/$needed ]] && { queue+=("$dir/$needed"); break; }
    done
  done
done

for library in "${libraries[@]}"; do
  echo "stack-symbols: $library" >&2
  nm -D --defined-only "$library" | awk 'NF == 3 { sub(/@.*/, "", $3); print $3 }'
done | LC_ALL=C sort -u
