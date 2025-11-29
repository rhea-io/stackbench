{ pkgs }:

# Centralized stdenv selection logic for all libraries in the framework.
# This function selects the appropriate stdenv based on compiler, profiling,
# sanitizer, and build_type parameters that are passed down through the build system.
#
# Usage:
#   let
#     selectStdenv = import ../select-stdenv { inherit pkgs; };
#     selectedStdenv = selectStdenv {
#       compiler = "gcc";      # "gcc" or "clang"
#       profiling = false;     # true or false
#       sanitizer = "";        # "", "address", "thread", "memory", "leak", etc.
#       build_type = "Release"; # "Debug", "Release", "RelWithDebInfo"
#     };
#   in
#   selectedStdenv.mkDerivation { ... }

{ compiler ? "gcc"
, profiling ? false
, sanitizer ? ""
, build_type ? "Release"
}:

let
  # Import profile-specific stdenvs
  profileStdenv = import ../profile-stdenv { inherit pkgs; };
  profileClangStdenv = import ../profile-clang-stdenv { inherit pkgs; };

in
# Selection logic:
  # - Profiling builds use specialized profile stdenvs (with profiling-optimized glibc)
  # - All other builds use standard compiler stdenvs

if profiling then
  if compiler == "clang" then profileClangStdenv else profileStdenv
else
  if compiler == "clang" then pkgs.clangStdenv else pkgs.stdenv
