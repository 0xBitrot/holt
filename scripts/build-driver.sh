#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$REPO_ROOT/target}"

WDK_ROOT="${WDK_ROOT:-${XDG_DATA_HOME:-$HOME/.local/share}/wdk-x64}"
XWIN_ROOT="${XWIN_ROOT:-${XDG_DATA_HOME:-$HOME/.local/share}/xwin}"
TESTSIGN_DIR="${TESTSIGN_DIR:-$CARGO_TARGET_DIR/testsign}"
OUT_DIR="${OUT_DIR:-$CARGO_TARGET_DIR/dist}"
DO_SIGN=0
SIGN_DIR=""

usage() {
  cat <<'EOF'
Usage: build-driver.sh [--out <dir>] [--sign [dir]]

Builds holt.sys (+nightly staticlib + lld-link), checks verify_abi.c against WDK
headers, runs an automated PE security/import audit, and optionally signs holt.sys
with a self-signed certificate for Windows test-signing mode.

Environment:
  WDK_ROOT          Windows Driver Kit root (default: $XDG_DATA_HOME/wdk-x64)
  XWIN_ROOT         Windows SDK/CRT root    (default: $XDG_DATA_HOME/xwin)
  WDK_VER           WDK version override    (default: latest under $WDK_ROOT/Lib)
  CARGO_TARGET_DIR  Cargo target directory  (default: <repo>/target)
  OUT_DIR           Output directory        (default: $CARGO_TARGET_DIR/dist)
  TESTSIGN_DIR      Dev cert cache dir      (default: $CARGO_TARGET_DIR/testsign)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out)
      [[ $# -ge 2 ]] || { echo "error: --out requires a directory" >&2; exit 2; }
      OUT_DIR="$2"
      shift 2
      ;;
    --sign)
      DO_SIGN=1
      if [[ $# -ge 2 && "$2" != -* ]]; then
        SIGN_DIR="$2"
        shift 2
      else
        shift
      fi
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

[[ -n "$SIGN_DIR" ]] || SIGN_DIR="$OUT_DIR"

for tool in cargo rustup clang lld-link llvm-readobj python3; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "error: missing required tool '$tool'" >&2
    exit 1
  }
done

if [[ -z "${WDK_VER:-}" ]]; then
  WDK_VER="$(basename "$(find "$WDK_ROOT/Lib" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1)")"
fi

WDK_LIB="$WDK_ROOT/Lib/$WDK_VER/km/x64"
WDK_INC="$WDK_ROOT/Include/$WDK_VER"
for p in "$WDK_LIB/ntoskrnl.lib" "$WDK_LIB/fltMgr.lib" "$WDK_INC/km/fltKernel.h" "$XWIN_ROOT/sdk/include/shared/ntdef.h"; do
  [[ -f "$p" ]] || {
    echo "error: expected SDK/WDK artifact not found: $p" >&2
    exit 1
  }
done

mkdir -p "$OUT_DIR" "$CARGO_TARGET_DIR"
OUT_SYS="$OUT_DIR/holt.sys"
SEH_OBJ="$CARGO_TARGET_DIR/seh_probe.obj"

WDK_CFLAGS=(
  --target=x86_64-pc-windows-msvc
  -fms-extensions
  -fms-compatibility
  -Wno-gnu-folding-constant
  -Werror=implicit-function-declaration
  -D_AMD64_
  -D_WIN64
  -DWINNT=1
  -DNTDDI_VERSION=0x0A000010
  -D_KERNEL_MODE
  -isystem "$WDK_INC/km"
  -isystem "$WDK_INC/km/crt"
  -isystem "$WDK_INC/shared"
  -isystem "$XWIN_ROOT/sdk/include/shared"
  -isystem "$XWIN_ROOT/sdk/include/ucrt"
  -isystem "$XWIN_ROOT/crt/include"
)

echo "==> Checking verify_abi.c against WDK $WDK_VER"
clang "${WDK_CFLAGS[@]}" -fsyntax-only "$REPO_ROOT/crates/holt-drv/verify_abi.c"

echo "==> Compiling seh_probe.c -> $SEH_OBJ"
clang "${WDK_CFLAGS[@]}" -O2 -fno-stack-protector -mno-red-zone -c \
  "$REPO_ROOT/crates/holt-drv/seh_probe.c" -o "$SEH_OBJ"

echo "==> Compiling holt-drv (nightly staticlib, panic=abort)"
(
  cd "$REPO_ROOT"
  RUSTFLAGS="" \
  CARGO_PROFILE_RELEASE_DEBUG=0 \
  CARGO_PROFILE_RELEASE_STRIP=symbols \
  CARGO_PROFILE_RELEASE_PANIC=abort \
  cargo +nightly rustc -p holt-drv --release --target x86_64-pc-windows-msvc \
    -Z build-std=core,alloc -Z build-std-features=compiler-builtins-mem \
    --crate-type staticlib -- -C panic=abort
)

STATIC_LIB="$CARGO_TARGET_DIR/x86_64-pc-windows-msvc/release/holt_drv.lib"
[[ -f "$STATIC_LIB" ]] || {
  echo "error: expected staticlib not found: $STATIC_LIB" >&2
  exit 1
}

echo "==> Linking $OUT_SYS"
lld-link /NOLOGO /MACHINE:X64 /DRIVER /SUBSYSTEM:NATIVE \
  /INTEGRITYCHECK /NXCOMPAT /DYNAMICBASE /HIGHENTROPYVA /TSAWARE:NO \
  /ENTRY:GsDriverEntry /NODEFAULTLIB /MANIFEST:NO /OPT:REF,ICF \
  /OUT:"$OUT_SYS" \
  "$STATIC_LIB" \
  "$SEH_OBJ" \
  "$WDK_LIB/ntoskrnl.lib" \
  "$WDK_LIB/fltMgr.lib" \
  "$WDK_LIB/fwpkclnt.lib" \
  "$WDK_LIB/netio.lib" \
  "$WDK_LIB/wdmsec.lib" \
  "$WDK_LIB/bufferoverflowfastfailk.lib"

cp -f "$REPO_ROOT/crates/holt-drv/holt.inf" "$OUT_DIR/holt.inf"

echo "==> Auditing PE headers, sections, and imports"
llvm-readobj --file-headers --sections --coff-imports "$OUT_SYS" | python3 -c '
import re, sys

text = sys.stdin.read()
errors = []

if "Machine: IMAGE_FILE_MACHINE_AMD64" not in text:
    errors.append("machine is not AMD64")
if "Subsystem: IMAGE_SUBSYSTEM_NATIVE" not in text:
    errors.append("subsystem is not IMAGE_SUBSYSTEM_NATIVE")
if "IMAGE_FILE_DLL" in text:
    errors.append("IMAGE_FILE_DLL flag must not be set on .sys driver")

for flag in (
    "IMAGE_DLL_CHARACTERISTICS_DYNAMIC_BASE",
    "IMAGE_DLL_CHARACTERISTICS_FORCE_INTEGRITY",
    "IMAGE_DLL_CHARACTERISTICS_HIGH_ENTROPY_VA",
    "IMAGE_DLL_CHARACTERISTICS_NX_COMPAT",
):
    if flag not in text:
        errors.append(f"missing DLL characteristic {flag}")

for sec in re.findall(r"Section \{(.*?)\n  \}", text, re.S):
    name_m = re.search(r"Name:\s+([^\s(]+)", sec)
    sec_name = name_m.group(1) if name_m else "<unknown>"
    if "IMAGE_SCN_MEM_WRITE" in sec and "IMAGE_SCN_MEM_EXECUTE" in sec:
        errors.append(f"W+X section detected: {sec_name}")

allowed_imports = {
    "ntoskrnl.exe",
    "fltmgr.sys",
    "fwpkclnt.sys",
    "netio.sys",
    "wdmsec.sys",
    "hal.dll",
}
imports = re.findall(r"Import \{\s*Name:\s*([^\s]+)", text)
if not imports:
    errors.append("no imports parsed from PE")
for imp in imports:
    if imp.lower() not in allowed_imports:
        errors.append(f"unexpected non-kernel import: {imp}")

if errors:
    for err in errors:
        print(f"PE AUDIT FAIL: {err}", file=sys.stderr)
    sys.exit(1)

print("PE audit passed: imports=" + ", ".join(imports))
'

if [[ "$DO_SIGN" -eq 1 ]]; then
  for tool in openssl osslsigncode; do
    command -v "$tool" >/dev/null 2>&1 || {
      echo "error: --sign requires '$tool'" >&2
      exit 1
    }
  done

  mkdir -p "$TESTSIGN_DIR" "$SIGN_DIR"
  chmod 700 "$TESTSIGN_DIR"

  KEY="$TESTSIGN_DIR/holt-test.key"
  CER="$TESTSIGN_DIR/holt-test.cer"
  PFX="$TESTSIGN_DIR/holt-test.pfx"

  if [[ ! -f "$KEY" || ! -f "$CER" || ! -f "$PFX" ]]; then
    echo "==> Generating dev test-signing certificate in $TESTSIGN_DIR"
    openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 3650 \
      -keyout "$KEY" -out "$CER" -subj "/CN=Holt Dev Test Driver" \
      -addext "basicConstraints=critical,CA:FALSE" \
      -addext "keyUsage=critical,digitalSignature" \
      -addext "extendedKeyUsage=codeSigning" >/dev/null 2>&1
    openssl pkcs12 -export -out "$PFX" -inkey "$KEY" -in "$CER" -passout pass: >/dev/null 2>&1
    chmod 600 "$KEY" "$PFX"
  fi

  SIGNED_TMP="${OUT_SYS}.signed"
  rm -f "$SIGNED_TMP"
  echo "==> Test-signing $OUT_SYS with osslsigncode"
  osslsigncode sign -pkcs12 "$PFX" -pass "" -n "Holt Dev Test Driver" \
    -h sha256 -ph -in "$OUT_SYS" -out "$SIGNED_TMP" >/dev/null
  mv -f "$SIGNED_TMP" "$OUT_SYS"
  osslsigncode verify -CAfile "$CER" -in "$OUT_SYS" >/dev/null
  cp -f "$CER" "$SIGN_DIR/holt-test.cer"
fi

ls -lh "$OUT_SYS" "$OUT_DIR/holt.inf"
