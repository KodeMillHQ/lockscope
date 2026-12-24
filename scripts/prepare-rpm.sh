#!/usr/bin/env bash
# Prepare (and optionally build) an RPM of Lockscope. Writes under dist/ and regenerates assets/licenses.txt. Never uses sudo
# and never installs anything.
#
#   scripts/prepare-rpm.sh             stage sources + spec in dist/rpmbuild, print the build command
#   scripts/prepare-rpm.sh --build     also run rpmbuild -ba and list the resulting RPMs
#   scripts/prepare-rpm.sh --offline   vendor crates from the local cargo cache only (no network)
#
# Environment:
#   CARGO          path to cargo if it is not on PATH
#   RPM_TOPDIR     rpmbuild tree (default: dist/rpmbuild)
#   PV_PACKAGER    changelog identity, "Name <email>" (default is a placeholder you should edit)
#   RPMBUILD_ARGS  extra arguments for rpmbuild, e.g. --nodeps
#
# The RPM builds from vendored crates (cargo build --offline), so the build host needs no network.
# Build host needs: cargo rust gcc desktop-file-utils rpm-build
#   sudo dnf install rpm-build cargo rust gcc desktop-file-utils
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
NAME=lockscope
BUILD=0
OFFLINE=""

while [ $# -gt 0 ]; do
  case "$1" in
    --build) BUILD=1 ;;
    --offline) OFFLINE="--offline" ;;
    -h|--help) sed -n '2,15p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "prepare-rpm.sh: unknown option '$1' (try --help)" >&2; exit 2 ;;
  esac
  shift
done

need() { command -v "$1" >/dev/null 2>&1 || { echo "prepare-rpm.sh: '$1' not found. $2" >&2; exit 1; }; }
CARGO_BIN=${CARGO:-cargo}
need "$CARGO_BIN" "Install it: sudo dnf install cargo (or set CARGO=/path/to/cargo)"
need tar "Install it: sudo dnf install tar"
need gzip "Install it: sudo dnf install gzip"
if [ "$BUILD" -eq 1 ]; then
  need rpmbuild "Install it: sudo dnf install rpm-build"
fi

VERSION=$(sed -n 's/^version *= *"\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -1)
[ -n "$VERSION" ] || { echo "prepare-rpm.sh: could not read version from Cargo.toml" >&2; exit 1; }
TOP=${RPM_TOPDIR:-$ROOT/dist/rpmbuild}
PACKAGER=${PV_PACKAGER:-"Your Name <you@example.com>"}
CHANGELOG_DATE=$(LC_ALL=C date +"%a %b %d %Y")

echo "==> Lockscope $VERSION -> $TOP"
mkdir -p "$TOP"/{SOURCES,SPECS,BUILD,RPMS,SRPMS,BUILDROOT}

# 0. The Open Source License page is generated from the real dependency list, so it cannot
#    drift from what is shipped. Needs the crates in the local cargo cache.
echo "==> licence list (scripts/gen-licenses.py)"
if command -v python3 >/dev/null 2>&1 && ( cd "$ROOT" && CARGO="$CARGO_BIN" python3 scripts/gen-licenses.py ); then :
elif [ -f "$ROOT/assets/licenses.txt" ]; then
  echo "prepare-rpm.sh: WARNING: could not regenerate the licence list (needs python3 and the crates in the cargo cache); using the committed assets/licenses.txt" >&2
else
  echo "prepare-rpm.sh: no licence list and gen-licenses.py failed" >&2; exit 1
fi

# 1. Source tarball: only what the build needs.
SRC_FILES=(Cargo.toml Cargo.lock README.md src assets)
[ -f "$ROOT/LICENSE" ] && SRC_FILES+=(LICENSE)
tar -C "$ROOT" --sort=name --owner=0 --group=0 --numeric-owner \
    --transform "s,^,$NAME-$VERSION/," \
    -czf "$TOP/SOURCES/$NAME-$VERSION.tar.gz" "${SRC_FILES[@]}"
echo "==> source tarball: $(du -h "$TOP/SOURCES/$NAME-$VERSION.tar.gz" | cut -f1)"

# 2. Vendored crates, so the RPM build needs no network. Made in dist/.work.*, removed on exit.
mkdir -p "$ROOT/dist"
WORK=$(mktemp -d "$ROOT/dist/.work.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
echo "==> vendoring crates (cargo vendor $OFFLINE --locked)"
# shellcheck disable=SC2086
if ! ( cd "$ROOT" && "$CARGO_BIN" vendor $OFFLINE --locked "$WORK/vendor" >"$WORK/vendor.log" 2>&1 ); then
  cat "$WORK/vendor.log" >&2
  echo "prepare-rpm.sh: cargo vendor failed (use --offline only if the crates are already in ~/.cargo)" >&2
  exit 1
fi
tar -C "$WORK" --sort=name --owner=0 --group=0 --numeric-owner \
    -czf "$TOP/SOURCES/$NAME-$VERSION-vendor.tar.gz" vendor
echo "==> vendor tarball: $(du -h "$TOP/SOURCES/$NAME-$VERSION-vendor.tar.gz" | cut -f1)"

# 3. Icons (kept in assets/, also embedded in the binary) and the desktop entry.
cp "$ROOT/assets/lockscope.svg" "$ROOT/assets/lockscope-256.png" "$TOP/SOURCES/"
cat > "$TOP/SOURCES/$NAME.desktop" <<'DESKTOP_END'
[Desktop Entry]
Type=Application
Name=Lockscope
GenericName=System Monitor
Comment=Processes, owners, open files and locks, plus live CPU, memory, GPU, disk and network graphs
Exec=lockscope
Terminal=false
Categories=System;Monitor;
Keywords=process;task;lock;file;cpu;memory;gpu;disk;network;
StartupWMClass=lockscope
Icon=lockscope
DESKTOP_END
if command -v desktop-file-validate >/dev/null 2>&1; then
  desktop-file-validate "$TOP/SOURCES/$NAME.desktop" && echo "==> desktop file valid"
else
  echo "==> desktop-file-validate not installed; skipped"
fi

# 4. Spec. The delimiter is unusual on purpose: the spec itself contains a here-document.
sed -e "s/@@VERSION@@/$VERSION/g" -e "s/@@DATE@@/$CHANGELOG_DATE/" -e "s|@@PACKAGER@@|$PACKAGER|" \
  > "$TOP/SPECS/$NAME.spec" <<'SPEC_END'
%global debug_package %{nil}

Name:           lockscope
Version:        @@VERSION@@
Release:        1%{?dist}
Summary:        See who runs what, and who is holding a file
License:        MIT
Source0:        %{name}-%{version}.tar.gz
Source1:        %{name}-%{version}-vendor.tar.gz
Source2:        %{name}.desktop
Source3:        %{name}.svg
Source4:        %{name}-256.png

BuildRequires:  cargo
BuildRequires:  rust
BuildRequires:  gcc
BuildRequires:  desktop-file-utils
Requires:       hicolor-icon-theme
# Lockscope was called process-viewer before 0.6.0; installing it replaces that package.
Obsoletes:      process-viewer < 0.6.0

%description
Lockscope shows who is running, who owns each process, which files and kernel locks
they hold, and who is keeping a file you drop on the window from being changed or removed.
A Deleted view lists deleted files that still take up space, and the commands
'lockscope who', 'port', 'locks' and 'deleted' answer in a terminal without a desktop.
A Performance view draws live CPU, memory, GPU, disk and network graphs. It reads local
/proc only. End process sends SIGTERM to your own processes after a confirm click.

%prep
%setup -q
tar -xzf %{SOURCE1}
mkdir -p .cargo
cat > .cargo/config.toml <<'EOF'
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "vendor"
EOF

%build
cargo build --release --offline --locked

%install
install -Dpm 0755 target/release/%{name} %{buildroot}%{_bindir}/%{name}
install -Dpm 0644 %{SOURCE2} %{buildroot}%{_datadir}/applications/%{name}.desktop
install -Dpm 0644 %{SOURCE3} %{buildroot}%{_datadir}/icons/hicolor/scalable/apps/%{name}.svg
install -Dpm 0644 %{SOURCE4} %{buildroot}%{_datadir}/icons/hicolor/256x256/apps/%{name}.png

%check
desktop-file-validate %{buildroot}%{_datadir}/applications/%{name}.desktop

%files
%license LICENSE
%doc README.md
%{_bindir}/%{name}
%{_datadir}/applications/%{name}.desktop
%{_datadir}/icons/hicolor/scalable/apps/%{name}.svg
%{_datadir}/icons/hicolor/256x256/apps/%{name}.png

%changelog
* @@DATE@@ @@PACKAGER@@ - @@VERSION@@-1
- Initial package
SPEC_END
echo "==> spec: $TOP/SPECS/$NAME.spec"

if [ "$BUILD" -eq 1 ]; then
  echo "==> rpmbuild -ba"
  # shellcheck disable=SC2086
  rpmbuild --define "_topdir $TOP" ${RPMBUILD_ARGS:-} -ba "$TOP/SPECS/$NAME.spec"
  echo "==> built:"
  find "$TOP/RPMS" "$TOP/SRPMS" -name '*.rpm' -print
else
  cat <<NEXT_END

Next:
  sudo dnf install rpm-build cargo rust gcc desktop-file-utils     # once, on the build host
  rpmbuild --define "_topdir $TOP" -ba $TOP/SPECS/$NAME.spec
  # or just: scripts/prepare-rpm.sh --build
Install the result with: sudo dnf install $TOP/RPMS/*/$NAME-$VERSION-1*.rpm
NEXT_END
fi
