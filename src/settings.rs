//! The few things the user can set: theme and text size. Plain text in
//! `~/.config/lockscope/settings`, next to the column choices and the window size (`window`). Nothing else is stored.

use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Theme {
    Dark,
    Light,
}

impl Theme {
    fn word(self) -> &'static str {
        match self {
            Self::Dark => "dark",
            Self::Light => "light",
        }
    }
}

/// Text size as a percentage of the default. It scales the whole window, like browser zoom.
pub const ZOOM_STEPS: [u32; 6] = [100, 115, 130, 150, 175, 200];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    pub theme: Theme,
    pub zoom: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Self { theme: Theme::Dark, zoom: 100 }
    }
}

/// The step nearest to any number read from the file (hand edits are allowed).
fn nearest_step(value: u32) -> u32 {
    ZOOM_STEPS.iter().copied().min_by_key(|s| s.abs_diff(value)).unwrap_or(100)
}

impl Settings {
    pub fn to_text(self) -> String {
        format!("theme={}\ntext_size={}\n", self.theme.word(), self.zoom)
    }

    /// Unknown lines and bad values are ignored; anything missing keeps its default.
    pub fn from_text(text: &str) -> Self {
        let mut out = Self::default();
        for line in text.lines() {
            let Some((key, value)) = line.split_once('=') else { continue };
            match (key.trim(), value.trim()) {
                ("theme", "light") => out.theme = Theme::Light,
                ("theme", "dark") => out.theme = Theme::Dark,
                ("text_size", v) => {
                    if let Ok(n) = v.trim_end_matches('%').parse::<u32>() {
                        out.zoom = nearest_step(n);
                    }
                }
                _ => {}
            }
        }
        out
    }

    pub fn bigger(self) -> Self {
        let next = ZOOM_STEPS.iter().copied().find(|s| *s > self.zoom).unwrap_or(self.zoom);
        Self { zoom: next, ..self }
    }

    pub fn smaller(self) -> Self {
        let prev = ZOOM_STEPS.iter().copied().rev().find(|s| *s < self.zoom).unwrap_or(self.zoom);
        Self { zoom: prev, ..self }
    }

    pub fn path() -> Option<PathBuf> {
        let base = match std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
            Some(dir) => PathBuf::from(dir),
            None => PathBuf::from(std::env::var_os("HOME")?).join(".config"),
        };
        Some(base.join("lockscope").join("settings"))
    }

    /// Before 0.6.0 the app was called process-viewer and kept its settings in that folder.
    fn legacy_path() -> Option<PathBuf> {
        Self::path().and_then(|p| Some(p.parent()?.parent()?.join("process-viewer").join("settings")))
    }

    /// The saved choices. A user who had them under the old name keeps them: they are read from there
    /// until the first save writes the new place (the old file is never changed or removed).
    pub fn load() -> Self {
        match Self::path() {
            Some(p) if p.exists() => Self::read(&p),
            Some(p) => Self::legacy_path().filter(|l| l.exists()).map(|l| Self::read(&l)).unwrap_or_else(|| Self::read(&p)),
            None => Self::default(),
        }
    }

    pub fn read(path: &Path) -> Self {
        std::fs::read_to_string(path).map(|t| Self::from_text(&t)).unwrap_or_default()
    }

    pub fn save(self) {
        if let Some(path) = Self::path() {
            let _ = self.write(&path);
        }
    }

    pub fn write(self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        // Write beside the file and rename, so a crash never leaves half a file.
        let temp = path.with_extension("tmp");
        std::fs::write(&temp, self.to_text())?;
        std::fs::rename(&temp, path)
    }
}

/// The window's size, kept between runs in `~/.config/lockscope/window` (three plain lines).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowState {
    pub width: u32,
    pub height: u32,
    pub maximized: bool,
}

/// Smallest and largest sizes taken from the file: a damaged or hand-edited file cannot open a window nobody can use.
pub const WINDOW_MIN: (u32, u32) = (960, 600);
const WINDOW_MAX: u32 = 16_000;

impl WindowState {
    pub fn path() -> Option<PathBuf> {
        Settings::path().map(|p| p.with_file_name("window"))
    }

    pub fn to_text(self) -> String {
        format!("width {}\nheight {}\nmaximized {}\n", self.width, self.height, if self.maximized { "yes" } else { "no" })
    }

    /// None when the text is not a usable size.
    pub fn from_text(text: &str) -> Option<Self> {
        let (mut width, mut height, mut maximized) = (None, None, false);
        for line in text.lines() {
            let mut parts = line.split_whitespace();
            match (parts.next(), parts.next()) {
                (Some("width"), Some(v)) => width = v.parse::<u32>().ok(),
                (Some("height"), Some(v)) => height = v.parse::<u32>().ok(),
                (Some("maximized"), Some(v)) => maximized = v == "yes",
                _ => {}
            }
        }
        Some(Self { width: width?.clamp(WINDOW_MIN.0, WINDOW_MAX), height: height?.clamp(WINDOW_MIN.1, WINDOW_MAX), maximized })
    }

    pub fn load() -> Option<Self> {
        Self::path().and_then(|p| std::fs::read_to_string(p).ok()).and_then(|t| Self::from_text(&t))
    }

    #[cfg_attr(test, allow(dead_code))]
    pub fn save(self) {
        if let Some(path) = Self::path() {
            if let Some(dir) = path.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            let temp = path.with_extension("tmp");
            if std::fs::write(&temp, self.to_text()).is_ok() {
                let _ = std::fs::rename(&temp, &path);
            }
        }
    }
}

/// Decides when a changed window size is worth writing: it must have stopped changing for a moment,
/// so dragging an edge writes once at the end, not on every frame.
pub struct WindowTracker {
    saved: Option<WindowState>,
    pending: Option<(WindowState, std::time::Instant)>,
}

const SETTLE: std::time::Duration = std::time::Duration::from_millis(600);

impl WindowTracker {
    pub fn new(saved: Option<WindowState>) -> Self {
        Self { saved, pending: None }
    }

    /// True while a changed size is waiting to be written.
    pub fn is_waiting(&self) -> bool {
        self.pending.is_some()
    }

    pub fn settle_time() -> std::time::Duration {
        SETTLE + std::time::Duration::from_millis(50)
    }

    /// `seen` is the size the window has now; `now` the time. Returns the state to write, if any.
    /// While maximized the unmaximized size is kept, so un-maximizing returns to it.
    pub fn observe(&mut self, seen: WindowState, now: std::time::Instant) -> Option<WindowState> {
        let seen = match (seen.maximized, self.saved) {
            (true, Some(saved)) => WindowState { maximized: true, ..saved },
            _ => seen,
        };
        if Some(seen) == self.saved {
            self.pending = None;
            return None;
        }
        match self.pending {
            Some((p, since)) if p == seen => {
                if now.duration_since(since) >= SETTLE {
                    self.saved = Some(seen);
                    self.pending = None;
                    return Some(seen);
                }
            }
            _ => self.pending = Some((seen, now)),
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_dark_at_100() {
        assert_eq!(Settings::default(), Settings { theme: Theme::Dark, zoom: 100 });
        assert_eq!(Settings::from_text(""), Settings::default());
    }

    #[test]
    fn text_round_trips() {
        for theme in [Theme::Dark, Theme::Light] {
            for zoom in ZOOM_STEPS {
                let s = Settings { theme, zoom };
                assert_eq!(Settings::from_text(&s.to_text()), s);
            }
        }
    }

    #[test]
    fn hand_edits_and_junk_are_forgiven() {
        assert_eq!(Settings::from_text("theme = light\ntext_size = 140%\n").zoom, 130, "snaps to the nearest step");
        assert_eq!(Settings::from_text("theme=purple\ntext_size=abc\nwhatever\n"), Settings::default());
        assert_eq!(Settings::from_text("text_size=9999").zoom, 200);
        assert_eq!(Settings::from_text("text_size=1").zoom, 100);
    }

    #[test]
    fn bigger_and_smaller_stop_at_the_ends() {
        let mut s = Settings::default();
        assert_eq!(s.smaller().zoom, 100);
        for expected in [115, 130, 150, 175, 200, 200] {
            s = s.bigger();
            assert_eq!(s.zoom, expected);
        }
        assert_eq!(s.smaller().zoom, 175);
    }

    #[test]
    fn the_old_process_viewer_folder_is_read_until_a_new_file_exists() {
        let dir = std::env::temp_dir().join(format!("pv-legacy-test-{}", std::process::id()));
        let old = dir.join("process-viewer").join("settings");
        let s = Settings { theme: Theme::Light, zoom: 175 };
        s.write(&old).unwrap();
        let new = dir.join("lockscope").join("settings");
        let legacy = new.parent().and_then(|p| p.parent()).map(|b| b.join("process-viewer").join("settings"));
        assert_eq!(legacy.as_deref(), Some(old.as_path()));
        assert!(!new.exists() && Settings::read(legacy.as_ref().unwrap()) == s);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn state(w: u32, h: u32, m: bool) -> WindowState {
        WindowState { width: w, height: h, maximized: m }
    }

    #[test]
    fn the_window_state_round_trips_and_bad_text_is_refused_or_clamped() {
        let s = state(1400, 800, true);
        assert_eq!(WindowState::from_text(&s.to_text()), Some(s));
        assert_eq!(WindowState::from_text(""), None);
        assert_eq!(WindowState::from_text("width abc\nheight 700\n"), None);
        assert_eq!(WindowState::from_text("width 10\nheight 99999\n"), Some(state(960, 16000, false)), "too small and too large are brought into range");
    }

    #[test]
    fn a_size_is_written_once_after_it_settles_and_not_while_it_is_still_changing() {
        let t0 = std::time::Instant::now();
        let at = |ms: u64| t0 + std::time::Duration::from_millis(ms);
        let mut tracker = WindowTracker::new(Some(state(1180, 760, false)));
        assert_eq!(tracker.observe(state(1180, 760, false), at(0)), None, "unchanged: nothing to write");
        assert_eq!(tracker.observe(state(1200, 760, false), at(100)), None);
        assert_eq!(tracker.observe(state(1250, 770, false), at(400)), None, "still being dragged: the wait starts over");
        assert_eq!(tracker.observe(state(1250, 770, false), at(800)), None, "not settled for long enough yet");
        assert_eq!(tracker.observe(state(1250, 770, false), at(1100)), Some(state(1250, 770, false)));
        assert_eq!(tracker.observe(state(1250, 770, false), at(2000)), None, "written once");
    }

    #[test]
    fn maximizing_keeps_the_normal_size_and_remembers_that_it_was_maximized() {
        let t0 = std::time::Instant::now();
        let mut tracker = WindowTracker::new(Some(state(1180, 760, false)));
        let big = state(2560, 1400, true);
        assert_eq!(tracker.observe(big, t0), None);
        let written = tracker.observe(big, t0 + std::time::Duration::from_secs(1));
        assert_eq!(written, Some(state(1180, 760, true)), "the size to come back to is kept");
    }

    #[test]
    fn writing_creates_the_folder_and_reads_back() {
        let dir = std::env::temp_dir().join(format!("pv-settings-test-{}", std::process::id()));
        let path = dir.join("lockscope").join("settings");
        let s = Settings { theme: Theme::Light, zoom: 150 };
        s.write(&path).unwrap();
        assert_eq!(Settings::read(&path), s);
        assert_eq!(Settings::read(&dir.join("missing")), Settings::default());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
