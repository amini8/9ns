#!/usr/bin/env bash
# Install the native MSYS2 UCRT64 development dependencies used by 9NS.
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: scripts/setup-msys2.sh [--help]

Run this script from an up-to-date MSYS2 UCRT64 shell at the repository root.
It installs the compiler, CMake/Ninja, Qt 6 (including LinguistTools), OpenSSL,
libsodium, nlohmann-json, and Python for translation validation.

If MSYS2 reports a partial-upgrade error, run `pacman -Syu`, close all MSYS2
terminals if prompted, reopen the UCRT64 shell, and run this script again.
EOF
}

case "${1:-}" in
    "") ;;
    -h|--help)
        usage
        exit 0
        ;;
    *)
        echo "Unknown option: $1" >&2
        usage >&2
        exit 2
        ;;
esac

if [[ "${MSYSTEM:-}" != "UCRT64" ]]; then
    echo "Run this script from the MSYS2 UCRT64 shell (MSYSTEM=UCRT64)." >&2
    exit 1
fi

if ! command -v pacman >/dev/null 2>&1; then
    echo "pacman was not found; this script requires MSYS2." >&2
    exit 1
fi

packages=(
    mingw-w64-ucrt-x86_64-gcc
    mingw-w64-ucrt-x86_64-cmake
    mingw-w64-ucrt-x86_64-ninja
    mingw-w64-ucrt-x86_64-qt6-base
    mingw-w64-ucrt-x86_64-qt6-svg
    mingw-w64-ucrt-x86_64-qt6-tools
    mingw-w64-ucrt-x86_64-qt6-declarative
    mingw-w64-ucrt-x86_64-openssl
    mingw-w64-ucrt-x86_64-libsodium
    mingw-w64-ucrt-x86_64-nlohmann-json
    python
)

printf 'Installing 9NS development dependencies in %s...\n' "$MSYSTEM"
pacman -S --needed "${packages[@]}"
