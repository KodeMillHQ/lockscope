#!/bin/bash
# Real-window smoke test: runs the app in a throwaway copy with a screenshot hook, over a list of
# scenes (views, settings pages, themes, text sizes, window sizes), and checks each picture.
#
#   scripts/capture-check.sh [OUTDIR]      default OUTDIR is dist/captures
#
# Needs an unlocked desktop session (a locked screen gives no frames) and an offline-built toolchain
# (same as run.sh). It checks, per scene: the app wrote a picture, the picture has the size the scene
# asked for, it is not blank, and the app printed nothing on stderr (a panic would). It does NOT compare
# against reference pictures: the process list and lock list change from run to run, so pixel
# comparison would fail on live data. Look at the pictures when a check fails.
#
# Reads only this repository; writes only under OUTDIR and ~/.cache/pv-capture (never /tmp).
set -euo pipefail

HERE=$(cd "$(dirname "$0")/.." && pwd)
OUT=${1:-$HERE/dist/captures}
W=${PV_CAPTURE_DIR:-$HOME/.cache/pv-capture}
mkdir -p "$OUT" "$W/src/ui"

if command -v loginctl >/dev/null && [ -n "${XDG_SESSION_ID:-}" ] && \
   [ "$(loginctl show-session "$XDG_SESSION_ID" -p LockedHint --value 2>/dev/null)" = "yes" ]; then
  echo "capture-check: the screen is locked; unlock it and run again (a locked session draws no frames)." >&2
  exit 2
fi
if [ -z "${WAYLAND_DISPLAY:-}${DISPLAY:-}" ]; then
  echo "capture-check: no WAYLAND_DISPLAY or DISPLAY; there is no desktop session to open a window on." >&2
  exit 2
fi
for tool in python3 cargo; do
  command -v $tool >/dev/null || { echo "capture-check: $tool not found" >&2; exit 2; }
done

# A throwaway copy with the hook appended: the real sources stay untouched.
cp "$HERE/Cargo.toml" "$HERE/Cargo.lock" "$HERE/LICENSE" "$W/"
cp "$HERE"/src/*.rs "$W/src/"
cp "$HERE"/src/ui/*.rs "$W/src/ui/"
rm -rf "$W/assets" && cp -r "$HERE/assets" "$W/assets"
python3 - "$W/src/ui.rs" "$HERE/scripts/capture-hook.rs.in" <<'PY'
import sys
path, hook = sys.argv[1], sys.argv[2]
s = open(path).read()
old = "    fn logic(&mut self, ctx: &Context) {\n"
if s.count(old) != 1:
    sys.exit("capture-check: src/ui.rs no longer has the expected logic() opening; update the script")
s = s.replace(old, old + "        self.debug_capture(ctx);\n", 1)
s += "\n" + open(hook).read()
open(path, "w").write(s)
PY
# The alerts demo scene pins a demonstration list: stop the real alert logic from replacing it (copy only).
sed -i 's|    pub(super) fn update_alerts(&mut self) {|&\n        if std::env::var("PV_DEMO").as_deref() == Ok("alerts") { return; }|' "$W/src/ui/alerts_view.rs"
(cd "$W" && cargo build --release --offline 2>&1 | grep -E "^error" -A8) && { echo "capture-check: build failed" >&2; exit 1; } || true

# name | window WxH | environment (space separated PV_* settings)
SCENES=(
  "processes-dark|1280x760|PV_THEME=dark"
  "processes-light|1280x760|PV_THEME=light"
  "processes-small|960x600|PV_THEME=dark"
  "users-overview|1280x760|PV_VIEW=users"
  "locks-dark|1280x760|PV_VIEW=locks"
  "locks-light-small|960x600|PV_VIEW=locks PV_THEME=light"
  "network-dark|1280x760|PV_VIEW=network PV_AT=6"
  "network-light-small|960x600|PV_VIEW=network PV_THEME=light PV_AT=6"
  "deleted-dark|1280x760|PV_VIEW=deleted PV_AT=6"
  "deleted-light-small|960x600|PV_VIEW=deleted PV_THEME=light PV_AT=6"
  "alerts-list|1280x760|PV_DEMO=alerts PV_AT=6"
  "recent-checks|1280x760|PV_VIEW=locks PV_DEMO=recent PV_AT=6"
  "changed-note|1280x760|PV_VIEW=locks PV_DEMO=changed PV_AT=7"
  "users-limits|1280x760|PV_VIEW=users PV_SYSTEM=1 PV_AT=6"
  "palette|1280x760|PV_VIEW=processes PV_DEMO=palette PV_PQUERY=fire PV_AT=6"
  "help-light-small|960x600|PV_VIEW=processes PV_DEMO=help PV_THEME=light PV_AT=6"
  "performance|1280x760|PV_VIEW=perf PV_AT=6"
  "settings-appearance|1280x760|PV_SETTINGS=appearance"
  "settings-about-light|1280x760|PV_SETTINGS=about PV_THEME=light"
  "settings-licences|1280x760|PV_SETTINGS=licenses"
  "settings-licences-small|960x600|PV_SETTINGS=licenses"
  "path-check-missing|1280x760|PV_PATH=/nonexistent/file.txt PV_AT=5"
  "text-150|1280x760|PV_ZOOM=150"
  "pane-process|1280x760|PV_SELECT=self PV_AT=5"
  "pane-open-files|1280x760|PV_SELECT=self PV_FILETAB=open PV_AT=5"
  "pane-locks-small|960x600|PV_SELECT=self PV_FILETAB=locks PV_THEME=light PV_AT=5"
  "pane-mapped|1280x760|PV_SELECT=self PV_FILETAB=mapped PV_AT=5"
  "marked-list|1280x760|PV_MARK=3 PV_AT=5"
  "marked-confirm-light|1280x760|PV_MARK=3:confirm PV_THEME=light PV_AT=5"
  "marked-hidden-small|960x600|PV_MARK=3 PV_QUERY_AFTER=systemd PV_AT=5"
  "marked-result-dark|1280x760|PV_MARK=4:result PV_AT=5"
  "marked-tree|1280x760|PV_MARK=2 PV_TREE=1 PV_AT=5"
)

fail=0
for scene in "${SCENES[@]}"; do
  IFS='|' read -r name size vars <<<"$scene"
  png="$OUT/$name.png"
  rm -f "$png" "$png.err" "$png.ppm"
  rm -rf "$W/cfg"
  # The desktop sometimes does not deliver the frame the screenshot waits for (seen on an idle, healthy
  # session: about one run in ten). One retry for "no picture"; a crash still shows in the stderr check below.
  for attempt in 1 2; do
    # shellcheck disable=SC2086
    env XDG_CONFIG_HOME="$W/cfg" PV_SIZE="$size" PV_AT="${PV_AT:-4}" $vars PV_SHOT="$png.ppm" \
        timeout 60 "$W/target/release/lockscope" 2>"$png.err" || true
    [ -s "$png.ppm" ] && break
    [ "$attempt" = 1 ] && echo "retry $name: no picture the first time"
  done
  if [ ! -s "$png.ppm" ]; then
    echo "FAIL $name: no picture was written"; fail=1; continue
  fi
  verdict=$(python3 - "$png.ppm" "$png" "$size" "$vars" <<'PY'
import sys, re
ppm, png, size, vars_ = sys.argv[1:5]
data = open(ppm, "rb").read()
m = re.match(rb"P6\n(\d+) (\d+)\n255\n", data)
if not m:
    print("not a picture"); sys.exit()
w, h = int(m.group(1)), int(m.group(2))
body = data[m.end():]
want_w, want_h = map(int, size.split("x"))
zoom = 100
for v in vars_.split():
    if v.startswith("PV_ZOOM="):
        zoom = int(v.split("=")[1])
want_w, want_h = round(want_w * zoom / 100), round(want_h * zoom / 100)
if abs(w - want_w) > 2 or abs(h - want_h) > 2:
    print(f"size {w}x{h}, wanted about {want_w}x{want_h}"); sys.exit()
pixels = [body[i:i + 3] for i in range(0, len(body), 3 * 7)]  # every 7th pixel is plenty
from collections import Counter
counts = Counter(pixels)
top = counts.most_common(1)[0][1] / len(pixels)
if len(counts) < 8 or top > 0.97:
    print(f"looks blank ({len(counts)} colours, {top:.0%} one colour)"); sys.exit()
print("ok")
PY
)
  if [ "$verdict" != "ok" ]; then
    echo "FAIL $name: $verdict"; fail=1; continue
  fi
  if grep -qiE "panicked|thread '.*' panicked|error" "$png.err" 2>/dev/null; then
    echo "FAIL $name: the app printed an error:"; head -5 "$png.err"; fail=1; continue
  fi
  if command -v magick >/dev/null; then magick "$png.ppm" "$png" && rm -f "$png.ppm"; elif command -v convert >/dev/null; then convert "$png.ppm" "$png" && rm -f "$png.ppm"; else mv "$png.ppm" "${png%.png}.ppm"; fi
  rm -f "$png.err"
  echo "ok   $name"
done
[ "$fail" -eq 0 ] && echo "capture-check: all ${#SCENES[@]} scenes passed. Pictures are in $OUT" || { echo "capture-check: some scenes failed" >&2; exit 1; }
