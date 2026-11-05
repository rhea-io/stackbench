#!@shell@
# tfs-cxx ARGS...
#
# Runs the C++ compiler that built tensorflow_model_server with the flags
# that keep objects ABI-compatible with it (language standard, libstdc++ ABI,
# target ISA and every define of a gRPC/abseil/protobuf consumer) and the
# headers of the gRPC, abseil and protobuf it links.
set -euo pipefail

kit=@kit@
mapfile -t flags < "$kit/cxxflags"
exec @cxx@ "${flags[@]}" -fPIC -I"$kit/include" "$@"
