# Linker launcher of tfs_owner_link_probe: record-link.sh <ldflags> <compiler> <args...>
# Writes the link arguments other than the compiler, -o <file>, objects and
# libtfs_owner.a to <ldflags>, one per line, then performs the link.
set -euo pipefail
out=$1
shift
recorded=()
skip=0
for arg in "${@:2}"; do
  if ((skip)); then
    skip=0
    continue
  fi
  case $arg in
    -o) skip=1 ;;
    *.o | libtfs_owner.a | */libtfs_owner.a) ;;
    *) recorded+=("$arg") ;;
  esac
done
printf '%s\n' "${recorded[@]}" > "$out"
exec "$@"
