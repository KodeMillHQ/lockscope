#!/usr/bin/env bash
# Build a .deb of Lockscope with plain dpkg-deb. Writes under dist/deb. Never uses sudo and never installs anything.
#
#   scripts/build-deb.sh              cargo build --release --locked, then package
#   scripts/build-deb.sh --offline    same, crates from the local cargo cache only (no network)
#   scripts/build-deb.sh --bin PATH   package an existing binary instead of building
#
# Build host needs: cargo (rust 1.85+), gcc, dpkg-dev (dpkg-deb). The .deb is built against the host's glibc, so build on
# the oldest distro you want to support (the release workflow uses Ubuntu 22.04).
# The desktop entry is taken from scripts/prepare-rpm.sh so the RPM and the DEB cannot drift apart.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
NAME=lockscope
OFFLINE=""
BIN=""
while [ $# -gt 0 ]; do
  case "$1" in
    --offline) OFFLINE="--offline" ;;
    --bin) shift; BIN=${1:?--bin needs a path} ;;
    -h|--help) sed -n '2,11p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "build-deb.sh: unknown option '$1' (try --help)" >&2; exit 2 ;;
  esac
  shift
done

need() { command -v "$1" >/dev/null 2>&1 || { echo "build-deb.sh: '$1' not found. $2" >&2; exit 1; }; }
need dpkg-deb "Install dpkg-dev (Debian/Ubuntu) or dpkg (Fedora)."
VERSION=$(sed -n 's/^version *= *"\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -1)
[ -n "$VERSION" ] || { echo "build-deb.sh: could not read version from Cargo.toml" >&2; exit 1; }
case "$(uname -m)" in
  x86_64) ARCH=amd64 ;;
  aarch64) ARCH=arm64 ;;
  *) echo "build-deb.sh: unsupported machine $(uname -m)" >&2; exit 1 ;;
esac

if [ -z "$BIN" ]; then
  need cargo "Install rust: https://rustup.rs"
  echo "==> cargo build --release --locked $OFFLINE"
  # shellcheck disable=SC2086
  ( cd "$ROOT" && cargo build --release --locked $OFFLINE )
  BIN=$ROOT/target/release/$NAME
fi
[ -x "$BIN" ] || { echo "build-deb.sh: no executable at $BIN" >&2; exit 1; }

PKG=${NAME}_${VERSION}_${ARCH}
STAGE=$ROOT/dist/deb/$PKG
mkdir -p "$ROOT/dist/deb"
rm -rf "${STAGE:?}"
install -Dm755 "$BIN" "$STAGE/usr/bin/$NAME"
install -Dm644 "$ROOT/assets/lockscope.svg" "$STAGE/usr/share/icons/hicolor/scalable/apps/$NAME.svg"
install -Dm644 "$ROOT/assets/lockscope-256.png" "$STAGE/usr/share/icons/hicolor/256x256/apps/$NAME.png"
install -Dm644 "$ROOT/LICENSE" "$STAGE/usr/share/doc/$NAME/copyright"
install -Dm644 "$ROOT/README.md" "$STAGE/usr/share/doc/$NAME/README.md"

# Desktop entry: the heredoc in prepare-rpm.sh is the single source.
mkdir -p "$STAGE/usr/share/applications"
sed -n "/<<'DESKTOP_END'/,/^DESKTOP_END\$/p" "$ROOT/scripts/prepare-rpm.sh" | sed '1d;$d' > "$STAGE/usr/share/applications/$NAME.desktop"
grep -q '^Exec=lockscope$' "$STAGE/usr/share/applications/$NAME.desktop" || { echo "build-deb.sh: could not read the desktop entry from prepare-rpm.sh" >&2; exit 1; }

SIZE=$(du -sk "$STAGE" | cut -f1)
mkdir -p "$STAGE/DEBIAN"
cat > "$STAGE/DEBIAN/control" <<CONTROL_END
Package: $NAME
Version: $VERSION-1
Section: admin
Priority: optional
Architecture: $ARCH
Installed-Size: $SIZE
Maintainer: KodeMill
Depends: libc6, libgcc-s1
Recommends: libxkbcommon0, libegl1 | libgl1, hicolor-icon-theme, libwayland-client0, libx11-6, libxcursor1, libxi6
Replaces: process-viewer (<< 0.6.0)
Conflicts: process-viewer (<< 0.6.0)
Description: See who runs what, and who is holding a file
 Lockscope shows who is running, who owns each process, which files and kernel
 locks they hold, and who is keeping a file from being changed or removed.
 The commands 'lockscope who', 'port', 'locks' and 'deleted' answer in a
 terminal without a desktop.
 A Performance view draws live CPU, memory, GPU, disk and network graphs.
 It reads local /proc only. End process sends SIGTERM to your own processes
 after a confirm click.
CONTROL_END

OUT=$ROOT/dist/deb/$PKG.deb
dpkg-deb --root-owner-group --build "$STAGE" "$OUT" >/dev/null
rm -rf "${STAGE:?}"
echo "==> built: $OUT ($(du -h "$OUT" | cut -f1))"
