#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_HOME="$(mktemp -d -t aurscan-smoke.XXXXXXXX)"
trap 'rm -rf -- "$TMP_HOME"' EXIT

AURSCAN_HOME="$TMP_HOME/data" \
AURSCAN_BIN_DIR="$TMP_HOME/bin" \
AURSCAN_PYTHON="${AURSCAN_PYTHON:-python3}" \
  "$ROOT/install.sh"

"$TMP_HOME/bin/aurscan" version
audit_output="$("$TMP_HOME/bin/aurscan" doctor)"
printf '%s\n' "$audit_output"
grep -q '^OK: aurscan ' <<<"$audit_output"
grep -q '^OK: static scanner is ready$' <<<"$audit_output"

printf 'installer smoke test passed\n'
