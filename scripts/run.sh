#!/usr/bin/env bash
# Build (if needed) and run Lockscope from this checkout.
#
#   scripts/run.sh              release build, then run
#   scripts/run.sh --debug      debug build (faster to compile, slow to run)
#   scripts/run.sh --build-only build and print the binary path, do not start it
#   scripts/run.sh -- <args>    everything after -- is passed to the app
#
# Uses `cargo` from PATH, or the one named in $CARGO (for example CARGO=/opt/cargo/bin/cargo).
# Open files of other users are hidden unless the app runs as root; see README.md.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
PROFILE=release
BUILD_ONLY=0
APP_ARGS=()

while [ $# -gt 0 ]; do
  case "$1" in
    --debug) PROFILE=debug ;;
    --build-only) BUILD_ONLY=1 ;;
    -h|--help) sed -n '2,10p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    --) shift; APP_ARGS=("$@"); break ;;
    *) echo "run.sh: unknown option '$1' (try --help)" >&2; exit 2 ;;
  esac
  shift
done

CARGO_BIN=${CARGO:-cargo}
if ! command -v "$CARGO_BIN" >/dev/null 2>&1; then
  echo "run.sh: cargo not found." >&2
  echo "  Fedora: sudo dnf install cargo" >&2
  echo "  or point CARGO at it: CARGO=/path/to/cargo scripts/run.sh" >&2
  exit 1
fi

if [ "$BUILD_ONLY" -eq 0 ] && [ -z "${WAYLAND_DISPLAY:-}" ] && [ -z "${DISPLAY:-}" ]; then
  echo "run.sh: no WAYLAND_DISPLAY or DISPLAY set; there is no desktop session to open a window on." >&2
  exit 1
fi

cd "$ROOT"
if [ "$PROFILE" = release ]; then
  "$CARGO_BIN" build --release
  BIN="$ROOT/target/release/lockscope"
else
  "$CARGO_BIN" build
  BIN="$ROOT/target/debug/lockscope"
fi

if [ "$BUILD_ONLY" -eq 1 ]; then
  echo "$BIN"
  exit 0
fi
exec "$BIN" "${APP_ARGS[@]}"
