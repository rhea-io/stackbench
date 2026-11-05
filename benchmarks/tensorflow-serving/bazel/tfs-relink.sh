#!@shell@
# tfs-relink OUTPUT [PRE...] [-- POST...]
#
# Replays Bazel's final link of tensorflow_model_server from the copies in this
# kit and writes OUTPUT. PRE arguments go right before the recorded inputs,
# POST arguments after them (at the end of the command). Relative paths in PRE
# and POST are taken from the caller's directory.
#
# The link runs in the environment Bazel's link action had (share/link-env),
# not the caller's: the Nix compiler and linker wrappers read NIX_LDFLAGS,
# NIX_HARDENING_ENABLE and similar variables. Only the temporary directory is
# taken from the caller.
set -euo pipefail

kit=@kit@

if [ $# -lt 1 ] || [ "$1" = -- ]; then
  echo "usage: tfs-relink OUTPUT [PRE...] [-- POST...]" >&2
  exit 2
fi

absolute() {
  case "$1" in
    /*) printf '%s\n' "$1" ;;
    *) printf '%s/%s\n' "$PWD" "$1" ;;
  esac
}

# Make an argument absolute when it names an existing file relative to the
# caller, so that the link can run from the kit's root.
rebase() {
  if [ "${1#-}" = "$1" ] && [ -e "$1" ]; then
    absolute "$1"
  else
    printf '%s\n' "$1"
  fi
}

output=$(absolute "$1")
shift
pre=()
post=()
while [ $# -gt 0 ]; do
  if [ "$1" = -- ]; then
    shift
    for arg in "$@"; do post+=("$(rebase "$arg")"); done
    break
  fi
  pre+=("$(rebase "$1")")
  shift
done

mapfile -d '' head < "$kit/share/link-head"
mapfile -d '' tail < "$kit/share/link-tail"
mapfile -d '' env < "$kit/share/link-env"
cc=$(< "$kit/share/link-cc")
for var in TMPDIR TMP TEMP TEMPDIR; do
  if [ -n "${!var:-}" ]; then env+=("$var=${!var}"); fi
done

cd "$kit/root"
exec @env@ -i "${env[@]}" "$cc" "${head[@]}" -o "$output" "${pre[@]}" "${tail[@]}" "${post[@]}"
