#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

BUILD_ROOT="$SCRIPT_DIR/build"

usage() {
    echo "Usage: $0 <attribute> [nix-build-args...]"
    echo ""
    echo "Builds package with local_dev=true, exports build artifacts and compile_commands.json"
    echo "Cleans previous build directory before building."
    echo ""
    echo "Examples:"
    echo "  $0 '#benchmarks.masstree.ix'"
    echo "  $0 '#frameworks.socket-mux.ix'"
    echo "  $0 '#benchmarks.masstree.make { backend = \"ix\"; profiling = true; }'"
    exit 1
}

if [ $# -lt 1 ]; then
    usage
fi

ATTR="$1"
shift
EXTRA_ARGS=("$@")

# Extract project path from attribute (e.g., #benchmarks.masstree.ix -> benchmarks/masstree)
ATTR_CLEAN="${ATTR#\#}"
ATTR_PATH="${ATTR_CLEAN%% *}"
IFS='.' read -ra PARTS <<< "$ATTR_PATH"

if [ "${#PARTS[@]}" -ge 2 ]; then
    PROJECT_REL="${PARTS[0]}/${PARTS[1]}"
    PROJECT_PATH="$SCRIPT_DIR/$PROJECT_REL"
else
    echo "Error: Cannot determine project path from attribute '$ATTR'"
    exit 1
fi

if [ ! -d "$PROJECT_PATH" ]; then
    echo "Error: Project directory not found: $PROJECT_PATH"
    exit 1
fi

# Clean old build directory and compile_commands.json
echo "Cleaning old build artifacts..."
rm -rf "$BUILD_ROOT"
rm -f "$SCRIPT_DIR/compile_commands.json"

echo "Building: .${ATTR}"
echo "Project path: $PROJECT_PATH"
echo "Build output: $BUILD_ROOT/"

# Convert to function call with local_dev = true
if [[ "$ATTR_CLEAN" == *"{"* ]]; then
    ATTR_EXPR="${ATTR_CLEAN/\{/{ local_dev = true; }"
else
    if [ "${#PARTS[@]}" -ge 3 ]; then
        BACKEND="${PARTS[2]}"
        MAKE_PATH="${PARTS[0]}.${PARTS[1]}.make"
        ATTR_EXPR="${MAKE_PATH} { backend = \"${BACKEND}\"; local_dev = true; }"
    else
        MAKE_PATH="${PARTS[0]}.${PARTS[1]}.make"
        ATTR_EXPR="${MAKE_PATH} { local_dev = true; }"
    fi
fi

echo "Nix expression: $ATTR_EXPR"
nix build --impure --expr "(builtins.getFlake \"path:$SCRIPT_DIR\").legacyPackages.x86_64-linux.${ATTR_EXPR}" "${EXTRA_ARGS[@]}"

# Copy all build directories from result/share to central build directory (dereference symlinks)
mkdir -p "$BUILD_ROOT"
cp -rL result/share/* "$BUILD_ROOT/"
chmod -R u+w "$BUILD_ROOT"
echo "Synced build artifacts to: $BUILD_ROOT/"

# Find all compile_commands.json and rewrite paths
COMPILE_DBS=$(find "$BUILD_ROOT" -name 'compile_commands.json' 2>/dev/null)

if [ -z "$COMPILE_DBS" ]; then
    echo "Warning: No compile_commands.json found in build directory"
    exit 1
fi

echo "Found compile_commands.json files:"
for db in $COMPILE_DBS; do
    echo "  $db"
    # Determine the project path for this compile_commands.json
    # e.g., build/masstree/build -> benchmarks/masstree
    #       build/socket-mux/build -> frameworks/socket-mux
    REL_PATH=$(dirname "$db" | sed "s|$BUILD_ROOT/||")
    PKG_NAME=$(echo "$REL_PATH" | cut -d'/' -f1)
    BUILD_SUBDIR=$(dirname "$db")

    # Map package name to source directory
    case "$PKG_NAME" in
        masstree) SRC_PATH="$SCRIPT_DIR/benchmarks/masstree" ;;
        socket-mux) SRC_PATH="$SCRIPT_DIR/frameworks/socket-mux" ;;
        iperf) SRC_PATH="$SCRIPT_DIR/benchmarks/iperf" ;;
        h2o) SRC_PATH="$SCRIPT_DIR/benchmarks/h2o" ;;
        spdk) SRC_PATH="$SCRIPT_DIR/benchmarks/spdk" ;;
        redis) SRC_PATH="$SCRIPT_DIR/benchmarks/redis" ;;
        memtier) SRC_PATH="$SCRIPT_DIR/benchmarks/memtier_benchmark" ;;
        ix) SRC_PATH="$SCRIPT_DIR/stacks/ix" ;;
        mtcp) SRC_PATH="$SCRIPT_DIR/stacks/mtcp" ;;
        tas) SRC_PATH="$SCRIPT_DIR/stacks/tas" ;;
        *) SRC_PATH="$SCRIPT_DIR" ;;
    esac

    # Rewrite paths in compile_commands.json
    sed -i \
        -e "s|/build/source/build|$BUILD_SUBDIR|g" \
        -e "s|/build/source|$SRC_PATH|g" \
        "$db"

    # Rewrite paths in PCH header files (cmake_pch.hxx)
    find "$BUILD_SUBDIR" -name 'cmake_pch.hxx' -exec sed -i \
        -e "s|/build/source/build|$BUILD_SUBDIR|g" \
        -e "s|/build/source|$SRC_PATH|g" \
        {} \;
done

# Merge all compile_commands.json into one at repo root
# shellcheck disable=SC2086
jq -s 'add' $COMPILE_DBS > "$SCRIPT_DIR/compile_commands.json"

echo ""
echo "Merged into: $SCRIPT_DIR/compile_commands.json"
