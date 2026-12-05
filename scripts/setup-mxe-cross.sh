#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: scripts/setup-mxe-cross.sh [--skip-mxe-build]

Environment:
  MXE_DIR       MXE checkout/install root (default: $HOME/mxe)
  MXE_TARGET    MXE target triplet (default: x86_64-w64-mingw32.static)
  MXE_JOBS      Parallel MXE build jobs (default: nproc)
  BUILD_DIR     CMake build directory (default: <repo>/build/mxe-cross)
  WINE_BIN      Wine executable (default: wine64, then wine)
  WINEPREFIX    Isolated Wine prefix (default: $HOME/.wine-9ns-mxe)

The MXE dependency build includes qt6-qtbase, qt6-qtsvg, qt6-qttools, openssl, libsodium and
nlohmann-json. Run once normally; --skip-mxe-build reuses an already built MXE tree.
EOF
}

skip_mxe_build=false
while (($#)); do
    case "$1" in
        --skip-mxe-build) skip_mxe_build=true ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
    shift
done

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MXE_DIR="${MXE_DIR:-$HOME/mxe}"
MXE_TARGET="${MXE_TARGET:-x86_64-w64-mingw32.static}"
MXE_JOBS="${MXE_JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)}"
BUILD_DIR="${BUILD_DIR:-$repo_root/build/mxe-cross}"
WINEPREFIX="${WINEPREFIX:-$HOME/.wine-9ns-mxe}"
export WINEPREFIX

for command in git make cmake; do
    if ! command -v "$command" >/dev/null 2>&1; then
        echo "Required host command not found: $command" >&2
        echo "Install MXE's Linux host prerequisites (see https://mxe.cc/#requirements)." >&2
        exit 1
    fi
done

if [[ ! -d "$MXE_DIR/.git" ]]; then
    if $skip_mxe_build; then
        echo "MXE checkout not found at $MXE_DIR (cannot use --skip-mxe-build)." >&2
        exit 1
    fi
    echo "Cloning MXE into $MXE_DIR ..."
    git clone https://github.com/mxe/mxe.git "$MXE_DIR"
fi

if ! $skip_mxe_build; then
    echo "Building MXE Qt 6 and project dependencies for $MXE_TARGET."
    echo "This initial build is heavyweight; MXE caches the packages for later runs."
    make -C "$MXE_DIR" -j"$MXE_JOBS" MXE_TARGETS="$MXE_TARGET" \
        qt6-qtbase qt6-qtsvg qt6-qttools openssl libsodium nlohmann-json
fi

cmake_wrapper="$MXE_DIR/usr/bin/$MXE_TARGET-cmake"
if [[ ! -x "$cmake_wrapper" ]]; then
    echo "MXE CMake wrapper not found: $cmake_wrapper" >&2
    echo "Build the MXE packages first or set MXE_DIR to a populated MXE tree." >&2
    exit 1
fi

if [[ -n "${WINE_BIN:-}" ]]; then
    WINE_BIN="$(command -v "$WINE_BIN" || true)"
else
    WINE_BIN="$(command -v wine64 || command -v wine || true)"
fi
if [[ -z "$WINE_BIN" || ! -x "$WINE_BIN" ]]; then
    echo "Wine not found. Install wine64 (or set WINE_BIN) to run the Windows test executables." >&2
    exit 1
fi

prefix="$MXE_DIR/usr/$MXE_TARGET"
mkdir -p "$BUILD_DIR"
"$cmake_wrapper" -S "$repo_root" -B "$BUILD_DIR" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH="$prefix" \
    -DCMAKE_CROSSCOMPILING_EMULATOR="$WINE_BIN" \
    -DBUILD_TESTING=ON

cmake --build "$BUILD_DIR" --parallel "$MXE_JOBS"
ctest --test-dir "$BUILD_DIR" --output-on-failure --no-tests=error
