#!/usr/bin/env bash
# One-shot build for meru on Linux (and CI parity with the GitHub
# Actions workflow): installs missing toolchain dependencies, then compiles the
# full Rust workspace and cross-compiles the C++ J2534 shim DLL for Windows
# with mingw-w64.
#
# Idempotent: dependencies are probed first and only installed when missing.
#
# Artifacts:
#   target/release/meru         unified host CLI
#   target/release/meru-gui                 capture-loading lib (GUI binary is
#                                         Windows-only; on Linux it just prints
#                                         an unsupported message)
#   build-cpp/j2534_proxy/j2534_proxy.dll Windows shim (mingw cross-build)
#
# Usage:
#   scripts/build.sh            # install deps (if needed) + build
#   scripts/build.sh --skip-deps
set -euo pipefail

SKIP_DEPS=0
[[ "${1:-}" == "--skip-deps" ]] && SKIP_DEPS=1

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"
echo "==> Repo root: $repo_root"

have() { command -v "$1" >/dev/null 2>&1; }

if [[ "$SKIP_DEPS" -eq 0 ]]; then
    echo "==> Checking toolchain dependencies"
    pkgs=()
    have cmake                  || pkgs+=(cmake)
    have ninja                  || pkgs+=(ninja-build)
    have x86_64-w64-mingw32-g++ || pkgs+=(g++-mingw-w64-x86-64 binutils-mingw-w64-x86-64)
    have cc                     || pkgs+=(build-essential)

    if [[ "${#pkgs[@]}" -gt 0 ]]; then
        echo "    installing: ${pkgs[*]}"
        if have apt-get; then
            sudo apt-get update
            sudo apt-get install -y "${pkgs[@]}"
        else
            echo "!! apt-get not found; install these manually: ${pkgs[*]}" >&2
            exit 1
        fi
    fi

    if ! have cargo; then
        echo "    installing Rust (rustup)"
        curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
        # shellcheck disable=SC1091
        source "$HOME/.cargo/env"
    fi
    rustup component add rustfmt clippy >/dev/null 2>&1 || true
fi

echo "==> Building Rust workspace (release, all targets)"
cargo build --workspace --release --all-targets

echo "==> Cross-building C++ J2534 shim (mingw-w64)"
# Clean configure so a stale CMake generator/cache never blocks a rebuild.
rm -rf build-cpp
cmake -S cpp -B build-cpp -DCMAKE_TOOLCHAIN_FILE="$repo_root/cpp/toolchain-mingw64.cmake"
cmake --build build-cpp

echo
echo "==> Build complete. Artifacts:"
for f in \
    target/release/meru \
    build-cpp/j2534_proxy/j2534_proxy.dll; do
    [[ -e "$f" ]] && echo "    $repo_root/$f"
done
