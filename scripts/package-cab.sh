#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$REPO_ROOT/target}"
DIST_DIR="${DIST_DIR:-$CARGO_TARGET_DIR/dist}"
CAB_OUT="${CAB_OUT:-$CARGO_TARGET_DIR/cab}"
CAB_NAME="holt.cab"

usage() {
  cat <<'EOF'
Usage: package-cab.sh [--dist <dir>] [--out <dir>] [--name <file.cab>]

Stages holt.sys, holt.inf, and optional holt.pdb under a <40-char subfolder
(holt/) and generates holt.ddf + holt.cab for Partner Center Attestation Signing.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dist)
      [[ $# -ge 2 ]] || { echo "error: --dist requires a directory" >&2; exit 2; }
      DIST_DIR="$2"
      shift 2
      ;;
    --out)
      [[ $# -ge 2 ]] || { echo "error: --out requires a directory" >&2; exit 2; }
      CAB_OUT="$2"
      shift 2
      ;;
    --name)
      [[ $# -ge 2 ]] || { echo "error: --name requires a filename" >&2; exit 2; }
      CAB_NAME="$2"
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

SYS_FILE="$DIST_DIR/holt.sys"
INF_FILE="$DIST_DIR/holt.inf"
[[ -f "$INF_FILE" ]] || INF_FILE="$REPO_ROOT/crates/holt-drv/holt.inf"

[[ -f "$SYS_FILE" ]] || { echo "error: holt.sys not found in $DIST_DIR" >&2; exit 1; }
[[ -f "$INF_FILE" ]] || { echo "error: holt.inf not found" >&2; exit 1; }

STAGE_SUB="holt"
if [[ ${#STAGE_SUB} -ge 40 ]]; then
  echo "error: subfolder name '$STAGE_SUB' exceeds 39 chars" >&2
  exit 1
fi

rm -rf "$CAB_OUT"
mkdir -p "$CAB_OUT/$STAGE_SUB"

cp -f "$SYS_FILE" "$CAB_OUT/$STAGE_SUB/holt.sys"
cp -f "$INF_FILE" "$CAB_OUT/$STAGE_SUB/holt.inf"
HAS_PDB=0
if [[ -f "$DIST_DIR/holt.pdb" ]]; then
  cp -f "$DIST_DIR/holt.pdb" "$CAB_OUT/$STAGE_SUB/holt.pdb"
  HAS_PDB=1
fi

DDF_FILE="$CAB_OUT/holt.ddf"
{
  printf '.OPTION EXPLICIT\r\n'
  printf '.Set CabinetNameTemplate=%s\r\n' "$CAB_NAME"
  printf '.Set DiskDirectoryTemplate=.\r\n'
  printf '.Set CompressionType=MSZIP\r\n'
  printf '.Set Cabinet=on\r\n'
  printf '.Set Compress=on\r\n'
  printf '.Set DestinationDir=%s\r\n' "$STAGE_SUB"
  printf '"%s\\holt.sys"\r\n' "$STAGE_SUB"
  printf '"%s\\holt.inf"\r\n' "$STAGE_SUB"
  if [[ "$HAS_PDB" -eq 1 ]]; then
    printf '"%s\\holt.pdb"\r\n' "$STAGE_SUB"
  fi
} > "$DDF_FILE"

MAKECAB_BIN=""
if command -v makecab.exe >/dev/null 2>&1; then
  MAKECAB_BIN="$(command -v makecab.exe)"
elif command -v makecab >/dev/null 2>&1; then
  MAKECAB_BIN="$(command -v makecab)"
fi

if [[ -n "$MAKECAB_BIN" ]]; then
  echo "==> Building $CAB_OUT/$CAB_NAME via $MAKECAB_BIN"
  (
    cd "$CAB_OUT"
    "$MAKECAB_BIN" /V1 /F "holt.ddf" < /dev/null
    rm -f setup.inf setup.rpt
  )
  ls -lh "$CAB_OUT/$CAB_NAME" "$DDF_FILE"
elif command -v gcab >/dev/null 2>&1; then
  echo "==> Building $CAB_OUT/$CAB_NAME via gcab"
  PDB_ARG=()
  if [[ "$HAS_PDB" -eq 1 ]]; then
    PDB_ARG=("$STAGE_SUB/holt.pdb")
  fi
  (
    cd "$CAB_OUT"
    gcab -c -z "$CAB_NAME" "$STAGE_SUB/holt.sys" "$STAGE_SUB/holt.inf" ${PDB_ARG[@]+"${PDB_ARG[@]}"}
  )
  ls -lh "$CAB_OUT/$CAB_NAME" "$DDF_FILE"
else
  echo "==> Staged $CAB_OUT/$STAGE_SUB and wrote $DDF_FILE (install gcab or run makecab /F holt.ddf on Windows to emit $CAB_NAME)"
fi
