#!/usr/bin/env bash
# KrakenSeal one-command installer for macOS and Linux (zero external runtime deps).
# Usage:
#   bash ./install.sh             # Standalone install (safe to delete ZIP folder afterward)
#   bash ./install.sh --editable  # Developer editable install from a local git clone
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_CMD="krakenseal"
EDITABLE=0

for arg in "$@"; do
  case "$arg" in
    --editable|-e) EDITABLE=1 ;;
    *)
      echo "Unknown argument: $arg (supported: --editable)" >&2
      exit 2
      ;;
  esac
done

echo "==> Installing KrakenSeal for $(uname -s)..."

if command -v uv >/dev/null 2>&1; then
  if [ "$EDITABLE" -eq 1 ]; then
    echo "==> Found uv; installing editable CLI tool (developer mode)..."
    uv tool install --force --editable "$SCRIPT_DIR"
  else
    echo "==> Found uv; installing standalone CLI tool..."
    uv tool install --force "$SCRIPT_DIR"
  fi
elif command -v pipx >/dev/null 2>&1; then
  if [ "$EDITABLE" -eq 1 ]; then
    echo "==> Found pipx; installing editable CLI tool (developer mode)..."
    pipx install --force --editable "$SCRIPT_DIR"
  else
    echo "==> Found pipx; installing standalone CLI tool..."
    pipx install --force "$SCRIPT_DIR"
  fi
elif command -v python3 >/dev/null 2>&1; then
  PY_OK="$(python3 -c 'import sys; print(int(sys.version_info >= (3, 10)))')"
  if [ "$PY_OK" != "1" ]; then
    echo "ERROR: Python 3.10+ is required. Found: $(python3 --version)" >&2
    exit 1
  fi
  if [ "$EDITABLE" -eq 1 ]; then
    echo "==> Installing editable package with python3 -m pip --user (developer mode)..."
    python3 -m pip install --user --no-build-isolation --editable "$SCRIPT_DIR" \
      || python3 -m pip install --user --break-system-packages --editable "$SCRIPT_DIR"
  else
    echo "==> Installing standalone package with python3 -m pip --user..."
    python3 -m pip install --user --no-build-isolation "$SCRIPT_DIR" \
      || python3 -m pip install --user --break-system-packages "$SCRIPT_DIR"
  fi
else
  echo "ERROR: Python 3.10+, pipx, or uv is required on macOS/Linux." >&2
  echo "       Install uv: curl -LsSf https://astral.sh/uv/install.sh | sh" >&2
  exit 1
fi

echo "==> Running KrakenSeal Doctor..."
if command -v "$APP_CMD" >/dev/null 2>&1; then
  "$APP_CMD" doctor
elif [ -x "$HOME/.local/bin/$APP_CMD" ]; then
  "$HOME/.local/bin/$APP_CMD" doctor
  echo "TIP: Add ~/.local/bin to your PATH so '$APP_CMD' works from any folder."
else
  echo "NOTE: '$APP_CMD' was installed; make sure ~/.local/bin is in your PATH."
  echo "      You can also run it via: python3 -m krakenseal.cli doctor"
fi

echo "==> Done! Inside any project folder, run: $APP_CMD init"
