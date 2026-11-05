#!@shell@
# tfs-cxx ARGS...
#
# Runs the C++ compiler that built tensorflow_model_server with the flags
# that keep objects ABI-compatible with it (language standard, libstdc++ ABI,
# target ISA and every define of a gRPC/abseil/protobuf consumer) and the
# headers of the gRPC, abseil and protobuf it links. It runs in the
# environment Bazel's compile actions had (share/compile-env), not the
# caller's; only the temporary directory is taken from the caller.
set -euo pipefail

kit=@kit@
mapfile -t flags < "$kit/cxxflags"
mapfile -d '' env < "$kit/share/compile-env"
for var in TMPDIR TMP TEMP TEMPDIR; do
  if [ -n "${!var:-}" ]; then env+=("$var=${!var}"); fi
done
exec @env@ -i "${env[@]}" @cxx@ "${flags[@]}" -fPIC -I"$kit/include" "$@"
