//! The Locks view and the "who holds this file?" box: find a locked file without dragging.
//! Read-only. The list comes from `/proc/locks` (see `scan::read_locks_report`); this file
//! only lays it out and turns what you type into a path to check.

use std::path::Path;

use super::*;
use crate::model::{LockKey, LockPath, LockRow};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum LockFilter {
    All,
    Mine,
    Waiting,
}

impl LockFilter {
    pub(super) const ALL: [LockFilter; 3] = [LockFilter::All, LockFilter::Mine, LockFilter::Waiting];

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::All => "All locks",
            Self::Mine => "Mine",
            Self::Waiting => "Waiting",
        }
    }
}

/// How often the list is read while the view is open.
const LOCKS_EVERY: Duration = Duration::from_secs(2);

/// What you typed or pasted, turned into a path: quotes and spaces trimmed, a `file://` link
/// decoded, `~` expanded. `Err` says what to fix.
pub(super) fn clean_path(input: &str, home: Option<&str>) -> Result<PathBuf, String> {
    let mut text = input.trim();
    if let Some(inner) = text.strip_prefix('"').and_then(|t| t.strip_suffix('"')).or_else(|| text.strip_prefix('\'').and_then(|t| t.strip_suffix('\''))) {
        text = inner.trim();
    }
    if text.is_empty() {
        return Err("Type or paste the path of a file or folder.".into());
    }
    let decoded;
    if let Some(rest) = text.strip_prefix("file://") {
        // file:///home/me/a%20b  or  file://localhost/home/me/a%20b
        let rest = rest.strip_prefix("localhost").unwrap_or(rest);
        decoded = percent_decode(rest);
        text = &decoded;
    }
    if text == "~" || text.starts_with("~/") {
        let Some(home) = home.filter(|h| !h.is_empty()) else {
            return Err("Cannot expand ~ here: type the full path.".into());
        };
        return Ok(PathBuf::from(format!("{}{}", home.trim_end_matches('/'), &text[1..])));
    }
    if !text.starts_with('/') {
        return Err("Type the full path, starting with / or ~.".into());
    }
    Ok(PathBuf::from(text))
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() && bytes.get(i + 1).is_some_and(u8::is_ascii_hexdigit) && bytes.get(i + 2).is_some_and(u8::is_ascii_hexdigit) {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("00");
            out.push(u8::from_str_radix(hex, 16).unwrap_or(b'%'));
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `/home/me/x` as `~/x` for the list.
pub(super) fn shorten(path: &str, home: Option<&str>) -> String {
    match home.filter(|h| !h.is_empty() && *h != "/") {
        Some(home) if path == home => "~".to_string(),
        Some(home) if path.starts_with(&format!("{}/", home.trim_end_matches('/'))) => format!("~{}", &path[home.trim_end_matches('/').len()..]),
        _ => path.to_string(),
    }
}

pub(super) fn home() -> Option<String> {
    std::env::var("HOME").ok().filter(|h| !h.is_empty())
}

impl ProcessApp {
    pub(super) fn request_locks(&mut self) {
        if self.locks_inflight {
            return;
        }
        if self.cmd.send(Request::Locks).is_ok() {
            self.locks_inflight = true;
            self.locks_at = Instant::now();
        }
    }

    /// Ask again when the list is two seconds old (and the app is live).
    pub(super) fn keep_locks_fresh(&mut self) {
        if self.view == View::Locks && self.live && !self.locks_inflight && self.locks_at.elapsed() >= LOCKS_EVERY {
            self.request_locks();
        }
    }

    /// The rows the list shows: the filter chip and the search applied.
    pub(super) fn visible_locks(&self) -> Vec<&LockRow> {
        let q = self.lock_query.trim().to_lowercase();
        self.locks
            .rows
            .iter()
            .filter(|r| match self.lock_filter {
                LockFilter::All => true,
                LockFilter::Mine => r.mine,
                LockFilter::Waiting => !r.waiters.is_empty(),
            })
            .filter(|r| {
                q.is_empty()
                    || r.process.to_lowercase().contains(&q)
                    || r.user.to_lowercase().contains(&q)
                    || r.pid.to_string() == q
                    || match &r.path {
                        LockPath::Known(p) => p.to_lowercase().contains(&q),
                        _ => r.device_label().contains(&q),
                    }
            })
            .collect()
    }

    /// The selected row, or the first one when nothing (or something that has gone) is selected.
    pub(super) fn selected_lock<'a>(&self, rows: &[&'a LockRow]) -> Option<&'a LockRow> {
        self.lock_sel.as_ref().and_then(|key| rows.iter().copied().find(|r| &r.key() == key)).or_else(|| rows.first().copied())
    }

    pub(super) fn move_lock(&mut self, delta: isize) {
        let rows = self.visible_locks();
        if rows.is_empty() {
            return;
        }
        let at = self.selected_lock(&rows).and_then(|sel| rows.iter().position(|r| r.key() == sel.key())).unwrap_or(0);
        let next = (at as isize + delta).clamp(0, rows.len() as isize - 1) as usize;
        self.lock_sel = Some(rows[next].key());
    }

    /// The Check button and Enter in the path box.
    pub(super) fn check_typed_path(&mut self) {
        match clean_path(&self.path_input, home().as_deref()) {
            Ok(path) => self.begin_check(vec![path]),
            Err(message) => {
                // This replaces whatever was shown, so an answer still on its way must not come back over it.
                self.check_id += 1;
                self.check_inflight = false;
                self.check_silent = false;
                self.checked_at = None;
                self.changed_note = None;
                self.drop = DropState::Failed(message);
                self.pane = Pane::File;
                // The reason shows in the File tab, which only Processes and Locks have.
                if self.view != View::Locks {
                    self.show_view(View::Processes);
                }
            }
        }
    }

    /// Starts the same read-only check for a dropped or typed path. The answer opens in the File tab.
    pub(super) fn begin_check(&mut self, paths: Vec<PathBuf>) {
        let names = paths.iter().map(|p| p.display().to_string()).collect();
        self.check_id += 1;
        if self.cmd.send(Request::Inspect(self.check_id, paths.clone())).is_ok() {
            self.check_inflight = true;
            self.check_silent = false;
            self.check_sent = Instant::now();
            self.check_paths = paths;
            self.changed_note = None;
            self.drop = DropState::Checking { names };
            self.pane = Pane::File;
            // The File tab lives in the Processes and Locks views; the others have no such pane.
            if self.view != View::Locks {
                self.show_view(View::Processes);
            }
        }
    }
}

/// A shown verdict is read again this often while Live is on.
const RECHECK_EVERY: Duration = Duration::from_secs(10);
/// How many checks the Recent list keeps.
const RECENT_MAX: usize = 8;

impl ProcessApp {
    /// Esc and Clear: forget the answer, and drop any that is still on its way.
    pub(super) fn clear_check(&mut self) {
        self.check_id += 1;
        self.check_inflight = false;
        self.check_silent = false;
        self.changed_note = None;
        self.checked_at = None;
        self.drop = DropState::Idle;
        self.pane = Pane::Process;
    }

    /// Reads the shown file again without changing what is on screen. Does nothing without a verdict.
    pub(super) fn recheck(&mut self) {
        if !matches!(self.drop, DropState::Ready { .. }) || self.check_paths.is_empty() || self.check_inflight {
            return;
        }
        self.check_id += 1;
        if self.cmd.send(Request::Inspect(self.check_id, self.check_paths.clone())).is_ok() {
            self.check_inflight = true;
            self.check_silent = true;
            self.check_sent = Instant::now();
        }
    }

    /// While Live, a verdict older than ten seconds is read again. Paused: left alone, with its age showing.
    pub(super) fn keep_check_fresh(&mut self) {
        if self.live && matches!(self.drop, DropState::Ready { .. }) && self.check_sent.elapsed() >= RECHECK_EVERY {
            self.recheck();
        }
    }

    /// Adds a finished check to the Recent list (newest first, one line per path).
    pub(super) fn remember_check(&mut self, report: &FileReport) {
        let path = report.target.display.clone();
        self.recent.retain(|r| r.path != path);
        self.recent.insert(0, RecentCheck { path, severity: report.verdict.severity, at: Instant::now() });
        self.recent.truncate(RECENT_MAX);
    }

    /// While the Recent list is open it owns the arrow keys and Enter, whether or not the path box
    /// has the focus (a mouse click opens it with the box unfocused). Runs before the view's own keys.
    pub(super) fn recent_keys(&mut self, ctx: &Context) {
        if !self.recent_open || self.recent.is_empty() {
            return;
        }
        let (down, up, enter) = ctx.input_mut(|i| (i.consume_key(Modifiers::NONE, Key::ArrowDown), i.consume_key(Modifiers::NONE, Key::ArrowUp), i.consume_key(Modifiers::NONE, Key::Enter)));
        if down {
            self.recent_sel = (self.recent_sel + 1).min(self.recent.len() - 1);
        }
        if up {
            self.recent_sel = self.recent_sel.saturating_sub(1);
        }
        if enter {
            if let Some(path) = self.recent.get(self.recent_sel).map(|r| r.path.clone()) {
                self.recent_open = false;
                self.path_input = path;
                self.check_typed_path();
            }
        }
    }

    /// Checks the file of the selected lock. A lock whose path is unknown has nothing to check.
    pub(super) fn check_selected_lock(&mut self) {
        let rows = self.visible_locks();
        let Some(row) = self.selected_lock(&rows) else { return };
        match row.checkable_path().map(str::to_string) {
            Some(path) => {
                self.path_input = path.clone();
                self.begin_check(vec![PathBuf::from(path)]);
            }
            None => self.notice = Some(("That file's path is not known, so it cannot be checked.".into(), Instant::now())),
        }
    }
}

/// "4 s ago", "2 min ago", "3 h ago".
pub(super) fn age_text(age: Duration) -> String {
    let secs = age.as_secs();
    match secs {
        0..=59 => format!("{secs} s ago"),
        60..=3599 => format!("{} min ago", secs / 60),
        _ => format!("{} h ago", secs / 3600),
    }
}

// ------------------------------------------------------------------ the toolbar and list

/// The filter chips of the Locks view.
pub(super) fn filter_chips(ui: &mut Ui, app: &mut ProcessApp, colors: &Palette) {
    for filter in LockFilter::ALL.into_iter().rev() {
        let mut on = app.lock_filter == filter;
        if chip(ui, filter.label(), &mut on, colors).clicked() {
            app.lock_filter = filter;
        }
    }
}

fn who_label(row: &LockRow) -> String {
    if row.pid > 0 { format!("{} {}", row.process, row.pid) } else { row.process.clone() }
}

pub(super) fn lock_table(ui: &mut Ui, app: &mut ProcessApp, colors: &Palette) {
    let rows = app.visible_locks();
    if rows.is_empty() {
        empty_state(ui, app, colors);
        return;
    }
    let selected = app.selected_lock(&rows).map(|r| r.key());
    let mut pick = None;
    let mut open: Option<LockKey> = None;
    let home = home();
    let room = ui.available_width();
    // Narrow windows drop the least important columns first: Waiting, then User.
    let mut widths = vec![("Held by", 190.0), ("User", 84.0), ("Lock", 130.0), ("Waiting", 78.0)];
    for drop in ["Waiting", "User"] {
        if widths.iter().map(|(_, w)| w + TABLE_GAP).sum::<f32>() + 220.0 > room {
            widths.retain(|(n, _)| *n != drop);
        }
    }
    let shown: Vec<&str> = widths.iter().map(|(n, _)| *n).collect();
    let mut table = TableBuilder::new(ui)
        .id_salt("locks")
        .striped(true)
        .sense(Sense::click())
        .cell_layout(Layout::left_to_right(Align::Center))
        .column(Column::remainder().at_least(140.0).resizable(false).clip(true));
    for (_, w) in widths {
        table = table.column(Column::exact(w).clip(true));
    }
    table
        .header(ROW_HEIGHT, |mut header| {
            header.col(|ui| {
                ui.label(RichText::new("File").strong().color(colors.accent));
            });
            for name in shown.iter().copied() {
                header.col(|ui| {
                    ui.label(RichText::new(name).strong());
                });
            }
        })
        .body(|body| {
            body.rows(ROW_HEIGHT, rows.len(), |mut row| {
                let r = rows[row.index()];
                row.set_selected(selected.as_ref() == Some(&r.key()));
                row.col(|ui| match &r.path {
                    LockPath::Known(path) => {
                        ui.add(egui::Label::new(RichText::new(shorten(path, home.as_deref())).monospace().size(12.5)).truncate()).on_hover_text(path);
                    }
                    LockPath::Hidden | LockPath::NotFound => {
                        let (note, why) = if r.path == LockPath::Hidden {
                            ("hidden", "The holder is another user's process: its open files, and so this file's path, cannot be read. Run as root to see it.")
                        } else {
                            ("unknown", "No readable open file of the holder matches this lock.")
                        };
                        ui.label(RichText::new(r.device_label()).monospace().size(12.5).color(colors.muted));
                        ui.label(RichText::new(note).size(11.0).color(colors.muted).background_color(colors.well)).on_hover_text(why);
                    }
                });
                row.col(|ui| {
                    ui.add(egui::Label::new(who_label(r)).truncate());
                });
                if shown.contains(&"User") {
                    row.col(|ui| {
                        ui.add(egui::Label::new(&r.user).truncate());
                    });
                }
                row.col(|ui| {
                    ui.add(egui::Label::new(r.lock_label()).truncate());
                });
                if shown.contains(&"Waiting") {
                    row.col(|ui| match r.waiters.len() {
                        0 => {
                            ui.label(RichText::new("—").color(colors.muted));
                        }
                        n => {
                            ui.label(RichText::new(format!("{n} waiting")).color(colors.warn));
                        }
                    });
                }
                let response = row.response();
                if response.clicked() {
                    pick = Some(r.key());
                }
                if response.double_clicked() {
                    open = Some(r.key());
                }
            });
        });
    if let Some(key) = pick.clone().or_else(|| open.clone()) {
        app.lock_sel = Some(key);
        app.pane = Pane::Process;
    }
    if open.is_some() {
        app.check_selected_lock();
    }
}

fn empty_state(ui: &mut Ui, app: &ProcessApp, colors: &Palette) {
    let total = app.locks.rows.len();
    ui.add_space(40.0);
    ui.vertical_centered(|ui| {
        ui.set_max_width(440.0);
        if let Some(err) = &app.locks.error {
            ui.label(RichText::new(err).color(colors.block));
        } else if !app.locks_ready {
            ui.label(RichText::new("Reading locks…").color(colors.muted));
        } else if total == 0 {
            ui.label(RichText::new("Nothing is locked right now.").strong().size(16.0));
            ui.add_space(4.0);
            ui.label(RichText::new("Programs take locks while they work on a file. Check one file by path with the box below.").color(colors.muted));
        } else {
            let q = app.lock_query.trim();
            let title = if q.is_empty() { "No locked file fits this filter".to_string() } else { format!("No locked file matches \"{q}\"") };
            ui.label(RichText::new(title).strong().size(16.0));
            ui.add_space(4.0);
            let noun = if total == 1 { "file is" } else { "files are" };
            ui.label(RichText::new(format!("{total} {noun} locked right now. Clear the search or filter, or check one file by path with the box below.")).color(colors.muted));
        }
    });
}

// ------------------------------------------------------------------ the pane

/// Right pane of the Locks view: the chosen lock, or the answer for a checked file.
pub(super) fn lock_pane(ui: &mut Ui, app: &mut ProcessApp, colors: &Palette) {
    let file_dot = match &app.drop {
        DropState::Idle => None,
        DropState::Ready { reports, index } => Some(severity_text(reports.get(*index).map(|r| r.verdict.severity).unwrap_or(Severity::Info), colors)),
        DropState::Failed(_) => Some(colors.block),
        DropState::Checking { .. } => Some(colors.info),
    };
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        if tab(ui, "Lock", app.pane == Pane::Process, None, colors).clicked() {
            app.pane = Pane::Process;
        }
        if tab(ui, "File", app.pane == Pane::File, file_dot, colors).clicked() {
            app.pane = Pane::File;
        }
    });
    ui.separator();
    if app.pane == Pane::File {
        file_pane(ui, app, colors);
        return;
    }
    let rows = app.visible_locks();
    let Some(row) = app.selected_lock(&rows).cloned() else {
        pane_message_plain(ui, colors, "Select a locked file to see who holds it.");
        return;
    };
    let home = home();
    let mut check: Option<String> = None;
    let mut show: Option<i32> = None;
    ScrollArea::vertical().id_salt("lock-pane").auto_shrink([false, false]).show(ui, |ui| {
        Frame::new().inner_margin(Margin::symmetric(14, 10)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            match &row.path {
                LockPath::Known(path) => {
                    let p = Path::new(path);
                    let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| path.clone());
                    ui.add(egui::Label::new(RichText::new(name).strong().size(18.0)).truncate());
                    if let Some(dir) = p.parent() {
                        ui.add(egui::Label::new(RichText::new(shorten(&dir.to_string_lossy(), home.as_deref())).monospace().size(12.0).color(colors.muted)).truncate()).on_hover_text(path);
                    }
                }
                LockPath::Hidden | LockPath::NotFound => {
                    ui.label(RichText::new("A file whose path is not known").strong().size(16.0));
                    ui.label(RichText::new(row.device_label()).monospace().size(12.0).color(colors.muted));
                }
            }
            ui.add_space(8.0);
            egui::Grid::new("lock-kv").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
                let kv = |ui: &mut Ui, label: &str, add: &mut dyn FnMut(&mut Ui)| {
                    ui.label(RichText::new(label).color(colors.muted));
                    ui.horizontal_wrapped(|ui| add(ui));
                    ui.end_row();
                };
                kv(ui, "Held by", &mut |ui| {
                    ui.label(&row.process);
                    if row.pid > 0 {
                        ui.label(RichText::new(format!("pid {}", row.pid)).monospace().color(colors.muted));
                    }
                });
                kv(ui, "User", &mut |ui| {
                    ui.label(&row.user);
                });
                kv(ui, "Lock", &mut |ui| {
                    let mode = match row.mode.as_str() {
                        "WRITE" => "Write lock".to_string(),
                        "READ" => "Read lock".to_string(),
                        other => capitalize(&other.to_lowercase()),
                    };
                    ui.label(format!("{mode}, {}", row.kind));
                    if row.mandatory {
                        ui.label(RichText::new("the kernel enforces it").color(colors.warn));
                    }
                });
                kv(ui, "Range", &mut |ui| {
                    ui.label(capitalize(&row.range));
                });
                kv(ui, "Waiting", &mut |ui| {
                    if row.waiters.is_empty() {
                        ui.label("Nobody");
                    } else {
                        let names: Vec<String> = row.waiters.iter().map(|(pid, name)| if *pid > 0 { format!("{name} ({pid})") } else { name.clone() }).collect();
                        ui.label(RichText::new(names.join(", ")).color(colors.warn));
                    }
                });
            });
            if matches!(row.path, LockPath::Hidden) {
                note(ui, colors, "This process belongs to another user, so its open files cannot be read and the file's path stays hidden. Run Lockscope as root to see it.");
            } else if matches!(row.path, LockPath::NotFound) {
                note(ui, colors, "No readable open file of the holder matches this lock: the file was closed since, the lock is held through a handle shared with another process, or the process is protected.");
            }
            if row.pid > 0 {
                note(ui, colors, "The kernel reports the process that took the lock. If it has since exited, its number can belong to a different program now.");
            }
            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                if row.pid > 0 && ui.button("Show process").clicked() {
                    show = Some(row.pid);
                }
                copy_text::copy_button(ui, app, || copy_text::lock_text(&row, copy_text::now_secs()));
                if let Some(path) = row.checkable_path() {
                    if ui.button("Who else holds this file?").clicked() {
                        check = Some(path.to_string());
                    }
                }
            });
            if row.mandatory {
                note(ui, colors, "The kernel enforces this lock: conflicting writes are rejected while it is held.");
            } else {
                note(ui, colors, "A lock only stops programs that check for it. It does not stop you or another program from changing or deleting the file.");
            }
        });
    });
    if let Some(path) = check {
        app.path_input = path.clone();
        app.begin_check(vec![PathBuf::from(path)]);
    }
    if let Some(pid) = show {
        if app.sample.processes.iter().any(|p| p.pid == pid) {
            app.show_view(View::Processes);
            app.scroll_to_pid = Some(pid);
            app.select(pid);
            app.file_tab = FileTab::Locks;
            app.pane = Pane::Files;
        } else {
            app.notice = Some(("That process has ended.".into(), Instant::now()));
        }
    }
}

fn capitalize(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map(|c| c.to_uppercase().collect::<String>() + chars.as_str()).unwrap_or_default()
}

pub(super) fn pane_message_plain(ui: &mut Ui, colors: &Palette, text: &str) {
    Frame::new().inner_margin(Margin::same(14)).show(ui, |ui| {
        ui.label(RichText::new(text).color(colors.muted));
    });
}

pub(super) fn note(ui: &mut Ui, colors: &Palette, text: &str) {
    ui.add_space(8.0);
    Frame::new()
        .fill(colors.well)
        .stroke(Stroke::new(1.0, colors.line))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(10, 7))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(text).size(12.5).color(colors.muted));
        });
}

/// The status line of the Locks view: how many are shown, how many are yours, how many have no readable path.
pub(super) fn status_text(app: &ProcessApp) -> (usize, usize, usize, usize) {
    let shown = app.visible_locks().len();
    let rows = &app.locks.rows;
    let mine = rows.iter().filter(|r| r.mine).count();
    let hidden = rows.iter().filter(|r| r.path == LockPath::Hidden).count();
    (shown, rows.len(), mine, hidden)
}

// ------------------------------------------------------------------ the path box

/// The strip at the bottom of every view: type or paste a path, see who holds it.
pub(super) fn check_strip(ui: &mut Ui, app: &mut ProcessApp, colors: &Palette) {
    let band = band_of(&app.drop);
    let (fill, border) = match &band {
        Band::Ready(severity, _) => (severity_fill(*severity, colors), severity_text(*severity, colors)),
        Band::Failed(_) => (severity_fill(Severity::Block, colors), colors.block),
        Band::Checking(_) => (severity_fill(Severity::Info, colors), colors.info),
        Band::Idle => (colors.panel, colors.line),
    };
    let wide = ui.available_width() >= 760.0;
    let mut check = false;
    let mut open_locks = false;
    let mut chosen: Option<usize> = None;
    let mut opened_now = false;
    let strip = Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(14, 0))
        .show(ui, |ui| {
            ui.set_min_size(Vec2::new(ui.available_width(), STRIP_H - 2.0));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.button(if wide { "Locked files…" } else { "Locks" }).on_hover_text("List every locked file and who holds it").clicked() {
                    open_locks = true;
                }
                let can_check = !app.path_input.trim().is_empty();
                let go = egui::Button::new(RichText::new("Check").color(if can_check { Color32::WHITE } else { colors.muted }))
                    .fill(if can_check { colors.sel } else { colors.btn })
                    .stroke(Stroke::new(1.0, if can_check { colors.accent } else { colors.line }));
                if ui.add_enabled(can_check, go).clicked() {
                    check = true;
                }
                if !app.recent.is_empty() {
                    let button = ui.add(egui::Button::new("Recent    ")).on_hover_text("The files you checked recently (kept in memory only)");
                    // A painted triangle: the bundled fonts have no arrow glyphs.
                    let c = Pos2::new(button.rect.right() - 14.0, button.rect.center().y);
                    ui.painter().add(egui::Shape::convex_polygon(vec![c + Vec2::new(-4.5, -2.5), c + Vec2::new(4.5, -2.5), c + Vec2::new(0.0, 3.5)], colors.muted, Stroke::NONE));
                    if button.clicked() {
                        app.recent_open = !app.recent_open;
                        app.recent_sel = 0;
                        opened_now = app.recent_open;
                    }
                }
                ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                    match &band {
                        Band::Idle => {
                            if wide {
                                ui.label(RichText::new("Who holds this file?").strong().size(15.0));
                            }
                        }
                        Band::Checking(_) => {
                            ui.label(RichText::new("Checking…").strong());
                        }
                        Band::Failed(err) => {
                            ui.label(RichText::new(failed_badge(err)).size(11.0).strong().color(colors.block));
                            if wide && err.len() < 60 {
                                ui.label(RichText::new(err).color(colors.block));
                            }
                        }
                        Band::Ready(severity, path) => {
                            ui.label(RichText::new(severity_label(*severity)).size(11.0).strong().color(severity_text(*severity, colors)));
                            let name = Path::new(path).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| path.clone());
                            ui.label(RichText::new(name).strong());
                            if wide {
                                if let Some(text) = held_by(&app.drop) {
                                    ui.label(RichText::new(text).color(colors.muted));
                                }
                            }
                            if let Some(at) = app.checked_at {
                                ui.label(RichText::new(format!("checked {}", age_text(at.elapsed()))).size(12.0).color(colors.muted));
                            }
                        }
                    }
                    let id = Id::unique("path-box");
                    let hint = if wide { "Paste or type a path, then press Enter" } else { "Path, then Enter" };
                    let edit = TextEdit::singleline(&mut app.path_input)
                        .id(id)
                        .hint_text(hint)
                        .font(TextStyle::Monospace)
                        .desired_width(ui.available_width());
                    let response = ui.add(edit);
                    if app.focus_path {
                        response.request_focus();
                        app.focus_path = false;
                        if let Some(mut state) = TextEdit::load_state(ui.ctx(), id) {
                            let end = app.path_input.chars().count();
                            state.cursor.set_char_range(Some(egui::text::CCursorRange::two(egui::text::CCursor::new(0), egui::text::CCursor::new(end))));
                            state.store(ui.ctx(), id);
                        }
                    }
                    // Esc is handled by `keys`: egui drops the focus on Esc before this line runs.
                    if response.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                        check = true;
                    }
                    // Typing a different path puts the list away, so Enter checks what was typed.
                    if response.changed() {
                        app.recent_open = false;
                    }
                    if response.has_focus() && !app.recent.is_empty() && !app.recent_open && ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowDown)) {
                        app.recent_open = true;
                        app.recent_sel = 0;
                        opened_now = true;
                    }
                });
            });
        });
    if app.recent_open {
        if app.recent.is_empty() {
            app.recent_open = false;
        } else if let Some(i) = recent_popup(ui.ctx(), strip.response.rect, app, colors, opened_now) {
            chosen = Some(i);
        }
    }
    if let Some(path) = chosen.and_then(|i| app.recent.get(i)).map(|r| r.path.clone()) {
        app.recent_open = false;
        app.path_input = path;
        check = true;
    }
    if open_locks {
        app.show_view(View::Locks);
    }
    if check && !app.path_input.trim().is_empty() {
        app.check_typed_path();
    }
}

/// The Recent list, drawn above the strip. Returns the row clicked, if any.
fn recent_popup(ctx: &Context, strip: Rect, app: &mut ProcessApp, colors: &Palette, opened_now: bool) -> Option<usize> {
    let mut chosen = None;
    let width = (strip.width() - 40.0).clamp(240.0, 560.0);
    let area = egui::Area::new(Id::unique("recent-checks"))
        .order(Order::Foreground)
        .pivot(Align2::LEFT_BOTTOM)
        .fixed_pos(Pos2::new(strip.left() + 20.0, strip.top() - 4.0))
        .show(ctx, |ui| {
            Frame::new()
                .fill(colors.panel)
                .stroke(Stroke::new(1.0, colors.line))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::same(6))
                .show(ui, |ui| {
                    ui.set_width(width);
                    ui.label(RichText::new("RECENT CHECKS").size(11.0).color(colors.muted));
                    for (i, recent) in app.recent.iter().enumerate() {
                        let on = i == app.recent_sel;
                        let (rect, response) = ui.allocate_exact_size(Vec2::new(width, 26.0), Sense::click());
                        if on || response.hovered() {
                            ui.painter().rect_filled(rect, CornerRadius::same(6), if on { colors.sel } else { colors.btn_hover });
                        }
                        let text_color = if on { Color32::WHITE } else { colors.text };
                        let word = format!("{} · {}", severity_label(recent.severity), age_text(recent.at.elapsed()));
                        let word_galley = ui.painter().layout_no_wrap(word, FontId::proportional(12.0), if on { Color32::WHITE } else { colors.muted });
                        let word_w = word_galley.size().x;
                        ui.painter().galley(Pos2::new(rect.right() - word_w - 8.0, rect.center().y - word_galley.size().y / 2.0), word_galley, text_color);
                        let mut path = ui.painter().layout_no_wrap(recent.path.clone(), FontId::monospace(12.5), text_color);
                        if path.size().x > width - word_w - 28.0 {
                            // Too long: keep the end of the path, which is the part that tells files apart.
                            let keep = ((width - word_w - 40.0) / 7.5).max(8.0) as usize;
                            let tail: String = recent.path.chars().rev().take(keep).collect::<Vec<_>>().into_iter().rev().collect();
                            path = ui.painter().layout_no_wrap(format!("…{tail}"), FontId::monospace(12.5), text_color);
                        }
                        ui.painter().galley(Pos2::new(rect.left() + 8.0, rect.center().y - path.size().y / 2.0), path, text_color);
                        if response.clicked() {
                            chosen = Some(i);
                        }
                    }
                });
        });
    if area.response.clicked_elsewhere() && !opened_now {
        app.recent_open = false;
    }
    chosen
}

/// The small red word in front of a failure.
fn failed_badge(err: &str) -> &'static str {
    if err.starts_with("No such file") { "NOT FOUND" } else { "CAN'T CHECK" }
}

/// "held by soffice.bin (pid 31877)" for the strip; None when nothing holds it.
fn held_by(state: &DropState) -> Option<String> {
    let DropState::Ready { reports, index } = state else { return None };
    let report = reports.get(*index)?;
    let first = report.holders.first()?;
    let more = report.holders.len() - 1;
    let tail = if more > 0 { format!(" and {more} more") } else { String::new() };
    Some(format!("held by {} (pid {}){tail}", first.process, first.pid))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_paths_are_cleaned_up() {
        let home = Some("/home/me");
        assert_eq!(clean_path("  /etc/hosts \n", home), Ok(PathBuf::from("/etc/hosts")));
        assert_eq!(clean_path("\"/home/me/My File.txt\"", home), Ok(PathBuf::from("/home/me/My File.txt")));
        assert_eq!(clean_path("'/tmp/a b'", home), Ok(PathBuf::from("/tmp/a b")));
        assert_eq!(clean_path("~/Documents/a.ods", home), Ok(PathBuf::from("/home/me/Documents/a.ods")));
        assert_eq!(clean_path("~", home), Ok(PathBuf::from("/home/me")));
        assert_eq!(clean_path("file:///home/me/My%20File%2B1.txt", home), Ok(PathBuf::from("/home/me/My File+1.txt")));
        assert_eq!(clean_path("file://localhost/etc/hosts", home), Ok(PathBuf::from("/etc/hosts")));
        assert_eq!(clean_path("file:///100%/x", home), Ok(PathBuf::from("/100%/x")), "a stray percent sign stays");
    }

    #[test]
    fn a_path_that_cannot_be_used_says_what_to_fix() {
        assert!(clean_path("", Some("/home/me")).unwrap_err().contains("Type or paste"));
        assert!(clean_path("   ", None).is_err());
        assert!(clean_path("notes.txt", Some("/home/me")).unwrap_err().contains("full path"));
        assert!(clean_path("../x", Some("/home/me")).is_err());
        assert!(clean_path("~/x", None).unwrap_err().contains("full path"));
        // ~user is not expanded: that would need the account database.
        assert!(clean_path("~root/x", Some("/home/me")).is_err());
    }

    #[test]
    fn paths_under_home_are_shown_short() {
        assert_eq!(shorten("/home/me/a/b", Some("/home/me")), "~/a/b");
        assert_eq!(shorten("/home/me", Some("/home/me")), "~");
        assert_eq!(shorten("/home/meow/a", Some("/home/me")), "/home/meow/a");
        assert_eq!(shorten("/etc/x", Some("/")), "/etc/x");
        assert_eq!(shorten("/etc/x", None), "/etc/x");
    }
}
