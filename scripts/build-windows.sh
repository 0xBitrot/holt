#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$REPO_ROOT/target}"

XWIN_ROOT="${XWIN_ROOT:-${XDG_DATA_HOME:-$HOME/.local/share}/xwin}"
OUT_DIR="${OUT_DIR:-$CARGO_TARGET_DIR/dist}"

usage() {
  cat <<'EOF'
Usage: build-windows.sh [--out <dir>]

Cross-compiles Windows user-mode release binaries (holt-svc.exe, holt.exe,
holt-torture.exe, and holt_shim.dll) using xwin + lld-link.

Environment:
  XWIN_ROOT         Windows SDK/CRT root   (default: $XDG_DATA_HOME/xwin)
  CARGO_TARGET_DIR  Cargo target directory (default: <repo>/target)
  OUT_DIR           Output directory       (default: $CARGO_TARGET_DIR/dist)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out)
      [[ $# -ge 2 ]] || { echo "error: --out requires a directory" >&2; exit 2; }
      OUT_DIR="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

for tool in cargo lld-link; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "error: missing required tool '$tool'" >&2
    exit 1
  }
done

for libdir in \
  "$XWIN_ROOT/crt/lib/x86_64" \
  "$XWIN_ROOT/sdk/lib/um/x86_64" \
  "$XWIN_ROOT/sdk/lib/ucrt/x86_64" \
  "$XWIN_ROOT/crt/lib/x86" \
  "$XWIN_ROOT/sdk/lib/um/x86" \
  "$XWIN_ROOT/sdk/lib/ucrt/x86"; do
  [[ -d "$libdir" ]] || {
    echo "error: xwin library directory not found: $libdir" >&2
    exit 1
  }
done

mkdir -p "$OUT_DIR"

PACKAGES=(-p holt-svc -p holt-cli -p holt-shim -p holt-torture)
ARTIFACTS=(holt-svc.exe holt.exe holt-torture.exe holt_shim.dll holt_shim32.dll)

echo "==> Building Windows x86_64 release binaries"
(
  cd "$REPO_ROOT"
  export CARGO_PROFILE_RELEASE_DEBUG=0
  export CARGO_PROFILE_RELEASE_STRIP=symbols
  export CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER=lld-link
  export RUSTFLAGS="-C target-feature=+crt-static -Lnative=$XWIN_ROOT/crt/lib/x86_64 -Lnative=$XWIN_ROOT/sdk/lib/um/x86_64 -Lnative=$XWIN_ROOT/sdk/lib/ucrt/x86_64"
  cargo build --release --target x86_64-pc-windows-msvc "${PACKAGES[@]}"
)

echo "==> Building Windows x86 (WoW64) installer shim (holt_shim32.dll)"
(
  cd "$REPO_ROOT"
  export CARGO_PROFILE_RELEASE_DEBUG=0
  export CARGO_PROFILE_RELEASE_STRIP=symbols
  export CARGO_TARGET_I686_PC_WINDOWS_MSVC_LINKER=lld-link
  export RUSTFLAGS="-C target-feature=+crt-static -Lnative=$XWIN_ROOT/crt/lib/x86 -Lnative=$XWIN_ROOT/sdk/lib/um/x86 -Lnative=$XWIN_ROOT/sdk/lib/ucrt/x86"
  cargo build --release --target i686-pc-windows-msvc -p holt-shim
)

REL_DIR="$CARGO_TARGET_DIR/x86_64-pc-windows-msvc/release"
for bin in holt-svc.exe holt.exe holt-torture.exe holt_shim.dll; do
  cp -f "$REL_DIR/$bin" "$OUT_DIR/$bin"
done
cp -f "$CARGO_TARGET_DIR/i686-pc-windows-msvc/release/holt_shim.dll" "$OUT_DIR/holt_shim32.dll"

(
  cd "$OUT_DIR"
  ls -lh "${ARTIFACTS[@]}"
)
