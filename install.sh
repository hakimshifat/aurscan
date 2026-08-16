#!/usr/bin/env bash
set -Eeuo pipefail

# Install aurscan into an isolated virtual environment without requiring root.
# The script is safe to rerun and supports local checkouts or a remote archive.

AURSCAN_REPOSITORY="${AURSCAN_REPOSITORY:-hakimshifat/aurscan}"
AURSCAN_SOURCE_URL="${AURSCAN_SOURCE_URL:-}"
INSTALL_HOME="${AURSCAN_HOME:-${XDG_DATA_HOME:-$HOME/.local/share}/aurscan}"
BIN_DIR="${AURSCAN_BIN_DIR:-${XDG_BIN_HOME:-$HOME/.local/bin}}"
VENV_DIR="$INSTALL_HOME/venv"
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
TEMP_DIR=""
SOURCE_DIR="$SCRIPT_DIR"

cleanup() {
  if [[ -n "$TEMP_DIR" && -d "$TEMP_DIR" ]]; then
    rm -rf -- "$TEMP_DIR"
  fi
}
trap cleanup EXIT

fail() {
  printf 'aurscan installer: %s\n' "$*" >&2
  exit 1
}

need_command() {
  command -v "$1" >/dev/null 2>&1 || fail "required command not found: $1"
}

if [[ ! -f "$SOURCE_DIR/pyproject.toml" ]]; then
  TEMP_DIR="$(mktemp -d -t aurscan-install.XXXXXXXX)"
  if [[ -n "$AURSCAN_SOURCE_URL" ]]; then
    need_command curl
    need_command tar
    ARCHIVE="$TEMP_DIR/aurscan.tar.gz"
    printf 'Downloading aurscan source from %s\n' "$AURSCAN_SOURCE_URL"
    curl --fail --location --retry 3 --connect-timeout 10 --max-time 120 --output "$ARCHIVE" "$AURSCAN_SOURCE_URL"
    tar --extract --gzip --file "$ARCHIVE" --directory "$TEMP_DIR"
    SOURCE_DIR="$(find "$TEMP_DIR" -mindepth 1 -maxdepth 1 -type d -print -quit)"
  elif command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
    printf 'Cloning %s with the authenticated GitHub CLI\n' "$AURSCAN_REPOSITORY"
    gh repo clone "$AURSCAN_REPOSITORY" "$TEMP_DIR/aurscan" -- --depth=1
    SOURCE_DIR="$TEMP_DIR/aurscan"
  else
    fail "this repository is private; clone it with 'gh repo clone $AURSCAN_REPOSITORY' or set AURSCAN_SOURCE_URL to a public source archive"
  fi
  [[ -n "$SOURCE_DIR" && -f "$SOURCE_DIR/pyproject.toml" ]] || fail "source did not contain a valid aurscan project"
fi

PYTHON="${AURSCAN_PYTHON:-}"
if [[ -z "$PYTHON" ]]; then
  for candidate in python3.12 python3 python; do
    if command -v "$candidate" >/dev/null 2>&1; then
      PYTHON="$candidate"
      break
    fi
  done
fi
[[ -n "$PYTHON" ]] || fail "Python 3.12 or newer is required; set AURSCAN_PYTHON to its executable"

PY_VERSION="$($PYTHON -c 'import sys; print(f"{sys.version_info[0]}.{sys.version_info[1]}")')"
if ! "$PYTHON" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)'; then
  fail "found Python $PY_VERSION, but aurscan requires Python 3.12 or newer"
fi

need_command "$PYTHON"
mkdir -p "$INSTALL_HOME" "$BIN_DIR"
chmod 700 "$INSTALL_HOME"

if [[ -x "$VENV_DIR/bin/python" ]] && ! "$VENV_DIR/bin/python" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)'; then
  rm -rf -- "$VENV_DIR"
fi
if [[ ! -x "$VENV_DIR/bin/python" ]]; then
  rm -rf -- "$VENV_DIR"
  "$PYTHON" -m venv "$VENV_DIR"
fi

"$VENV_DIR/bin/python" -m pip install --disable-pip-version-check --upgrade "$SOURCE_DIR"

LAUNCHER="$BIN_DIR/aurscan"
if [[ -e "$LAUNCHER" && ! -L "$LAUNCHER" ]]; then
  fail "$LAUNCHER already exists and is not a symlink; remove it or set AURSCAN_BIN_DIR"
fi
ln -sfn "$VENV_DIR/bin/aurscan" "$LAUNCHER"

printf '\nInstalled aurscan into %s\n' "$VENV_DIR"
printf 'Launcher: %s\n' "$LAUNCHER"
printf 'Try: %s version\n' "$LAUNCHER"

case ":${PATH}:" in
  *:"$BIN_DIR":*) ;;
  *)
    printf '\n%s is not currently on PATH. Add this line to your shell profile:\n  export PATH="%s:$PATH"\n' "$BIN_DIR" "$BIN_DIR"
    ;;
esac
