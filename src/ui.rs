//! Lockscope window.
//!
//! The list answers "who is running". The bottom band answers "who has this
//! file" the moment a path is dropped. Detail stays one click away.

use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender};
use std::time::{Duration, Instant};

use std::collections::{HashMap, HashSet, VecDeque};

use egui::{
    Align, Align2, CentralPanel, Color32, Context, CornerRadius, FontId, Frame, Id, Key, LayerId,
    Layout, Margin, Mesh, Modifiers, Order, Panel, Pos2, Rect, RichText, ScrollArea, Sense, Shape,
    Stroke, StrokeKind, TextEdit, TextStyle, Ui, UiBuilder, Vec2,
};
use egui::{Popup, PopupCloseBehavior, SetOpenCommand};
use egui_extras::{Column, TableBuilder};

use crate::metrics::{
    format_bytes_total, format_gib, format_rate, nice_scale, History, MetricSample, HISTORY_LEN,
    SAMPLE_EVERY_SECS,
};
use crate::model::{
    format_cpu, format_kib, FileReport, Holder, KernelLock, LockKey, LocksReport, NetReport, ProcessFiles, ProcessInfo, Sample,
    Severity, Verdict, REFRESH_EVERY_SECS,
};
use crate::history::{self, ProcHistory};
use crate::ports;
use crate::settings::{Settings, Theme, ZOOM_STEPS};
use crate::users::UsersReport;

mod alerts_view;
mod copy_text;
mod locks_view;
mod marks;
mod network_view;
mod space_view;
mod palette_view;
mod settings_view;
mod users_view;
use alerts_view::{Alert, AlertKey};
use locks_view::LockFilter;
use marks::{Batch, MarkClick};
use network_view::{NetFilter, NetTab};
use settings_view::SettingsPage;
use users_view::{Scope, UserTab};
use crate::licenses::Licenses;
use crate::scan::{self, Request, Update};
use crate::table::{self, Col, ColumnSet, TreeRow};

const ROW_HEIGHT: f32 = 28.0;
const TOOLBAR_H: f32 = 52.0;
const STATUS_H: f32 = 34.0;
const STRIP_H: f32 = 56.0;
/// Below this window width the right pane narrows and the list drops its State column.
/// All seven list columns need about 710 px next to a 400 px pane.
const NARROW_BELOW: f32 = 1120.0;

/// Graphite + teal dark look. Contrast: text, muted text and every severity title
/// are at least 4.5:1 on the surface they sit on (checked in design/redesign-mock.html).
struct Palette {
    accent: Color32,
    sel: Color32,
    ok: Color32,
    warn: Color32,
    block: Color32,
    danger: Color32,
    info: Color32,
    gpu: Color32,
    muted: Color32,
    text: Color32,
    bg: Color32,
    panel: Color32,
    well: Color32,
    line: Color32,
    faint: Color32,
    btn: Color32,
    btn_hover: Color32,
    paused_fill: Color32,
    paused_text: Color32,
    new_fill: Color32,
    gone_fill: Color32,
    /// Zombie state and the root badge.
    bad_fill: Color32,
    bad_text: Color32,
    wait_fill: Color32,
    wait_text: Color32,
    other_fill: Color32,
    other_text: Color32,
    sev_clear: Color32,
    sev_info: Color32,
    sev_warn: Color32,
    sev_block: Color32,
    drop_tint: Color32,
    /// Row and bar fill for processes marked to be ended together.
    mark_fill: Color32,
    /// Ink on the accent colour (the tick in a checked box).
    on_accent: Color32,
}

fn palette_dark() -> Palette {
    Palette {
        accent: Color32::from_rgb(52, 179, 168),
        sel: Color32::from_rgb(27, 94, 89),
        ok: Color32::from_rgb(76, 179, 125),
        warn: Color32::from_rgb(217, 162, 63),
        block: Color32::from_rgb(232, 120, 110),
        danger: Color32::from_rgb(176, 63, 55),
        info: Color32::from_rgb(95, 176, 214),
        gpu: Color32::from_rgb(169, 139, 240),
        muted: Color32::from_rgb(154, 167, 173),
        text: Color32::from_rgb(233, 238, 240),
        bg: Color32::from_rgb(25, 28, 31),
        panel: Color32::from_rgb(32, 37, 42),
        well: Color32::from_rgb(20, 23, 26),
        line: Color32::from_rgb(56, 65, 74),
        faint: Color32::from_rgb(29, 33, 37),
        btn: Color32::from_rgb(42, 49, 56),
        btn_hover: Color32::from_rgb(54, 63, 72),
        paused_fill: Color32::from_rgb(58, 47, 23),
        paused_text: Color32::from_rgb(240, 200, 120),
        new_fill: Color32::from_rgb(23, 51, 47),
        gone_fill: Color32::from_rgb(40, 28, 28),
        bad_fill: Color32::from_rgb(74, 35, 32),
        bad_text: Color32::from_rgb(241, 154, 146),
        wait_fill: Color32::from_rgb(58, 47, 23),
        wait_text: Color32::from_rgb(240, 200, 120),
        other_fill: Color32::from_rgb(42, 47, 74),
        other_text: Color32::from_rgb(169, 182, 240),
        sev_clear: Color32::from_rgb(27, 51, 39),
        sev_info: Color32::from_rgb(27, 47, 58),
        sev_warn: Color32::from_rgb(56, 45, 26),
        sev_block: Color32::from_rgb(57, 31, 31),
        drop_tint: Color32::from_rgba_unmultiplied(27, 94, 89, 70),
        mark_fill: Color32::from_rgb(22, 65, 63),
        on_accent: Color32::from_rgb(20, 23, 26),
    }
}

fn palette_light() -> Palette {
    Palette {
        accent: Color32::from_rgb(11, 118, 109),
        sel: Color32::from_rgb(27, 94, 89),
        ok: Color32::from_rgb(28, 112, 72),
        warn: Color32::from_rgb(128, 83, 10),
        block: Color32::from_rgb(179, 38, 30),
        danger: Color32::from_rgb(176, 63, 55),
        info: Color32::from_rgb(22, 96, 143),
        gpu: Color32::from_rgb(106, 63, 192),
        muted: Color32::from_rgb(86, 100, 107),
        text: Color32::from_rgb(28, 34, 38),
        bg: Color32::from_rgb(244, 246, 247),
        panel: Color32::from_rgb(255, 255, 255),
        well: Color32::from_rgb(230, 235, 237),
        line: Color32::from_rgb(205, 213, 218),
        faint: Color32::from_rgb(237, 241, 243),
        btn: Color32::from_rgb(225, 231, 234),
        btn_hover: Color32::from_rgb(211, 219, 224),
        paused_fill: Color32::from_rgb(246, 231, 196),
        paused_text: Color32::from_rgb(92, 61, 0),
        new_fill: Color32::from_rgb(224, 242, 239),
        gone_fill: Color32::from_rgb(247, 220, 218),
        bad_fill: Color32::from_rgb(246, 211, 207),
        bad_text: Color32::from_rgb(138, 31, 23),
        wait_fill: Color32::from_rgb(243, 226, 184),
        wait_text: Color32::from_rgb(107, 70, 0),
        other_fill: Color32::from_rgb(223, 227, 246),
        other_text: Color32::from_rgb(47, 63, 143),
        sev_clear: Color32::from_rgb(214, 239, 224),
        sev_info: Color32::from_rgb(211, 230, 244),
        sev_warn: Color32::from_rgb(244, 230, 195),
        sev_block: Color32::from_rgb(247, 217, 214),
        drop_tint: Color32::from_rgba_unmultiplied(11, 118, 109, 50),
        mark_fill: Color32::from_rgb(211, 235, 232),
        on_accent: Color32::WHITE,
    }
}

thread_local! {
    /// The theme the window is drawn in. The UI runs on one thread; tests each get their own.
    static THEME: std::cell::Cell<Theme> = const { std::cell::Cell::new(Theme::Dark) };
}

fn set_theme(theme: Theme) {
    THEME.with(|t| t.set(theme));
}

fn palette() -> Palette {
    palette_for(THEME.with(|t| t.get()))
}

fn palette_for(theme: Theme) -> Palette {
    match theme {
        Theme::Dark => palette_dark(),
        Theme::Light => palette_light(),
    }
}

/// Right-pane width and whether the list hides its State column.
fn layout_metrics(window_width: f32) -> (f32, bool) {
    if window_width < NARROW_BELOW {
        (360.0, true)
    } else {
        (400.0, false)
    }
}

struct Sort {
    col: Col,
    ascending: bool,
}

/// How long a new or exited process stays highlighted.
const FLASH_SECS: u64 = 3;
/// The paused Live chip, and the tints of a process that just appeared or exited.
/// Space egui leaves between table columns, and around the table inside the window.
const TABLE_GAP: f32 = 8.0;
const TABLE_MARGIN: f32 = 16.0;

#[derive(Clone, Copy, PartialEq, Eq)]
enum FileTab {
    Open,
    Locks,
    Mapped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum View {
    Processes,
    Users,
    Locks,
    Network,
    /// Deleted files that still take up space.
    Deleted,
    Performance,
}

/// What the right-hand pane shows. A drop switches it to `File`; clicking a row back to `Process`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Pane {
    Process,
    /// The selected process's file lists (open, locks, mapped): `file_tab` says which.
    Files,
    File,
    /// The processes marked to be ended together: the list, the confirm step, the result.
    Marked,
}

/// One line of the "Recent" list under the path box.
struct RecentCheck {
    path: String,
    severity: Severity,
    at: Instant,
}

enum DropState {
    Idle,
    Checking { names: Vec<String> },
    Ready { reports: Vec<FileReport>, index: usize },
    Failed(String),
}

pub struct ProcessApp {
    cmd: Sender<Request>,
    events: Receiver<Update>,
    sample: Sample,
    query: String,
    focus_search: bool,
    sort: Sort,
    show_kernel: bool,
    only_locks: bool,
    live: bool,
    last_refresh: Instant,
    refresh_inflight: bool,
    selected: Option<i32>,
    scroll_to_pid: Option<i32>,
    files: Option<ProcessFiles>,
    files_inflight: Option<i32>,
    /// What each process did over the last minute (the window's own memory).
    proc_history: ProcHistory,
    file_tab: FileTab,
    pane: Pane,
    view: View,
    metrics: MetricSample,
    history: History,
    metrics_inflight: bool,
    metrics_ready: bool,
    discard_metric: bool,
    last_metrics: Instant,
    drop: DropState,
    confirm_end: Option<(i32, Instant)>,
    /// Processes marked to be ended together: pid -> start time (ticks) when marked, so a reused pid is told apart.
    marks: HashMap<i32, Option<u64>>,
    mark_anchor: Option<i32>,
    batch: Batch,
    /// Said under the marked list, e.g. which processes of a branch were left out.
    mark_note: Option<String>,
    /// When the confirm or the result appeared (see `settled`).
    batch_at: Instant,
    /// Pids the table showed last frame (kept only while something is marked).
    visible_pids: Option<HashSet<i32>>,
    notice: Option<(String, Instant)>,
    cols: ColumnSet,
    tree: bool,
    collapsed: HashSet<i32>,
    /// Processes seen for the first time, and processes that just exited, with the time it happened.
    new_at: HashMap<i32, Instant>,
    gone_at: HashMap<i32, Instant>,
    last_snapshot: Option<Instant>,
    toggle_columns: bool,
    scroll_nearest: Option<i32>,
    /// The Users view: extra data from the scanner, the search, selection and tab.
    users: UsersReport,
    users_inflight: bool,
    users_at: Instant,
    user_query: String,
    show_system: bool,
    user_sel: Option<u32>,
    user_tab: UserTab,
    /// "Show their processes": the Processes view narrowed to one user or one login.
    scope: Option<Scope>,
    /// The Locks view, and the path box at the bottom of every view.
    locks: LocksReport,
    /// The command palette (Ctrl+K) and the shortcut help (?).
    palette_open: bool,
    palette_query: String,
    palette_sel: usize,
    palette_focus: bool,
    help_open: bool,
    /// Alerts: what needs attention now, when conditions were first seen, what was dismissed.
    alerts: Vec<Alert>,
    alert_users: Vec<Alert>,
    alert_users_stale: bool,
    alert_first: HashMap<AlertKey, Instant>,
    alert_dismissed: HashSet<AlertKey>,
    alerts_open: bool,
    alerts_opened_now: bool,
    alerts_anchor: Option<Rect>,
    /// The Network view.
    net: NetReport,
    net_inflight: bool,
    net_ready: bool,
    net_at: Instant,
    net_query: String,
    net_filter: NetFilter,
    net_sel: Option<u64>,
    net_tab: NetTab,
    /// The Deleted view.
    space: crate::space::SpaceReport,
    space_inflight: bool,
    space_ready: bool,
    space_at: Instant,
    space_query: String,
    space_sel: Option<crate::space::SpaceKey>,
    /// The command last copied from a "What you can do next" card.
    copied_command: Option<(String, Instant)>,
    locks_inflight: bool,
    locks_ready: bool,
    locks_at: Instant,
    lock_query: String,
    lock_filter: LockFilter,
    lock_sel: Option<LockKey>,
    path_input: String,
    focus_path: bool,
    /// File checks: the number of the check whose answer is wanted, whether one is out, when the
    /// shown answer was read, what was asked, and a note when a re-check changed the verdict.
    check_id: u64,
    check_inflight: bool,
    check_silent: bool,
    /// Watches the window size so it can be remembered between runs.
    window: crate::settings::WindowTracker,
    /// When the last check request went out: the 10 s re-check clock, so a failing re-check is not retried every frame.
    check_sent: Instant,
    checked_at: Option<Instant>,
    check_paths: Vec<PathBuf>,
    changed_note: Option<String>,
    /// The last few checks, kept in memory only.
    recent: Vec<RecentCheck>,
    recent_open: bool,
    recent_sel: usize,
    /// Theme and text size. `persist` is true only in the real app, so tests never write a file.
    settings: Settings,
    persist: bool,
    settings_open: bool,
    settings_page: SettingsPage,
    licenses: Option<Licenses>,
    lic_query: String,
    /// Index into the package list; None is the app itself.
    lic_sel: Option<usize>,
    copied_at: Option<Instant>,
}

impl ProcessApp {
    pub fn new(cc: &eframe::CreationContext<'_>, cmd: Sender<Request>, events: Receiver<Update>) -> Self {
        let settings = Settings::load();
        set_theme(settings.theme);
        apply_theme(&cc.egui_ctx);
        // Ctrl + plus / minus are handled here, so the size stays on the six steps and is saved.
        cc.egui_ctx.options_mut(|o| o.zoom_with_keyboard = false);
        cc.egui_ctx.set_zoom_factor(settings.zoom as f32 / 100.0);
        cc.egui_ctx.send_viewport_cmd(egui::ViewportCommand::MinInnerSize(settings_view::min_window_for(settings.zoom)));
        let _ = cmd.send(Request::Snapshot);
        let mut app = Self::with_channels(cmd, events);
        app.cols = ColumnSet::load();
        app.settings = settings;
        app.persist = true;
        app
    }

    fn with_channels(cmd: Sender<Request>, events: Receiver<Update>) -> Self {
        Self {
            cmd,
            events,
            sample: Sample {
                processes: Vec::new(),
                locks: Vec::new(),
                self_user: String::new(),
                is_root: false,
                error: None,
                unowned_listeners: Vec::new(),
            },
            query: String::new(),
            focus_search: false,
            sort: Sort { col: Col::Name, ascending: true },
            show_kernel: false,
            only_locks: false,
            live: true,
            last_refresh: Instant::now(),
            refresh_inflight: true,
            selected: None,
            scroll_to_pid: None,
            files: None,
            files_inflight: None,
            proc_history: ProcHistory::default(),
            file_tab: FileTab::Open,
            pane: Pane::Process,
            view: View::Processes,
            metrics: MetricSample::default(),
            history: History::default(),
            metrics_inflight: false,
            metrics_ready: false,
            discard_metric: false,
            last_metrics: Instant::now(),
            drop: DropState::Idle,
            confirm_end: None,
            marks: HashMap::new(),
            mark_anchor: None,
            batch: Batch::Idle,
            mark_note: None,
            visible_pids: None,
            batch_at: Instant::now(),
            notice: None,
            cols: ColumnSet::default(),
            tree: false,
            collapsed: HashSet::new(),
            new_at: HashMap::new(),
            gone_at: HashMap::new(),
            last_snapshot: None,
            toggle_columns: false,
            scroll_nearest: None,
            users: UsersReport::default(),
            users_inflight: false,
            users_at: Instant::now(),
            user_query: String::new(),
            show_system: false,
            user_sel: None,
            user_tab: UserTab::Overview,
            scope: None,
            locks: LocksReport::default(),
            palette_open: false,
            palette_query: String::new(),
            palette_sel: 0,
            palette_focus: false,
            help_open: false,
            alerts: Vec::new(),
            alert_users: Vec::new(),
            alert_users_stale: true,
            alert_first: HashMap::new(),
            alert_dismissed: HashSet::new(),
            alerts_open: false,
            alerts_opened_now: false,
            alerts_anchor: None,
            net: NetReport::default(),
            net_inflight: false,
            net_ready: false,
            net_at: Instant::now(),
            net_query: String::new(),
            net_filter: NetFilter::All,
            net_sel: None,
            net_tab: NetTab::Connection,
            space: Default::default(),
            space_inflight: false,
            space_ready: false,
            space_at: Instant::now(),
            space_query: String::new(),
            space_sel: None,
            copied_command: None,
            locks_inflight: false,
            locks_ready: false,
            locks_at: Instant::now(),
            lock_query: String::new(),
            lock_filter: LockFilter::All,
            lock_sel: None,
            path_input: String::new(),
            focus_path: false,
            check_id: 0,
            check_inflight: false,
            check_silent: false,
            window: crate::settings::WindowTracker::new(crate::settings::WindowState::load()),
            check_sent: Instant::now(),
            checked_at: None,
            check_paths: Vec::new(),
            changed_note: None,
            recent: Vec::new(),
            recent_open: false,
            recent_sel: 0,
            settings: Settings::default(),
            persist: false,
            settings_open: false,
            settings_page: SettingsPage::Appearance,
            licenses: None,
            lic_query: String::new(),
            lic_sel: None,
            copied_at: None,
        }
    }

    fn logic(&mut self, ctx: &Context) {
        self.remember_window(ctx);
        self.poll();
        if self.live && !self.refresh_inflight && self.last_refresh.elapsed() >= Duration::from_secs(REFRESH_EVERY_SECS) {
            self.request_refresh();
        }
        if self.view == View::Performance
            && self.live
            && !self.metrics_inflight
            && self.last_metrics.elapsed() >= Duration::from_secs(SAMPLE_EVERY_SECS)
        {
            self.request_metrics(true);
        }
        self.keep_users_fresh();
        self.keep_locks_fresh();
        self.keep_net_fresh();
        self.keep_space_fresh();
        self.keep_check_fresh();
        self.keep_alerts_fresh();
        self.update_alerts();
        self.expire_flashes();
        self.proc_history.expire(Instant::now());
        // Check often enough that a one second sample is not stretched to 1.3 s by the repaint timer.
        let flashing = !self.new_at.is_empty() || !self.gone_at.is_empty();
        let tick = if self.view == View::Performance || flashing { 100 } else { 300 };
        ctx.request_repaint_after(Duration::from_millis(tick));
    }

    fn poll(&mut self) {
        while let Ok(update) = self.events.try_recv() {
            match update {
                Update::Snapshot(mut sample) => {
                    self.refresh_inflight = false;
                    self.alert_users_stale = true;
                    let selected_alive = self.selected.is_some_and(|pid| sample.processes.iter().any(|p| p.pid == pid));
                    if !selected_alive {
                        self.selected = None;
                        self.files = None;
                    }
                    // The first snapshot has no CPU rates yet, so it is not history.
                    let first = self.last_snapshot.is_none();
                    self.flash_changes(&mut sample);
                    self.sample = sample;
                    self.prune_marks();
                    if !first {
                        let gone = &self.gone_at;
                        self.proc_history.record(Instant::now(), self.sample.processes.iter().filter(|p| !gone.contains_key(&p.pid)));
                    }
                    if let Some(pid) = self.selected {
                        self.request_files(pid);
                    }
                }
                Update::Users(report) => {
                    self.users_inflight = false;
                    self.users = *report;
                    self.alert_users_stale = true;
                }
                Update::Locks(report) => {
                    self.locks_inflight = false;
                    // Counted from the answer, so a slow scan is not followed at once by another.
                    self.locks_at = Instant::now();
                    self.locks_ready = true;
                    self.locks = *report;
                }
                Update::Network(report) => {
                    self.net_inflight = false;
                    self.net_at = Instant::now();
                    self.net_ready = true;
                    self.net = *report;
                    // Pinned once, so the pane (and the commands in it) does not follow whatever is on top.
                    if self.net_sel.is_none() {
                        self.net_sel = self.visible_net().first().map(|r| r.socket.inode);
                    }
                }
                Update::Space(report) => self.take_space(*report),
                Update::Metrics(sample) => {
                    self.metrics_inflight = false;
                    if self.discard_metric {
                        // The first answer after opening the view spans the time the view was closed.
                        self.discard_metric = false;
                    } else {
                        self.history.push(&sample);
                        self.metrics = sample;
                        self.metrics_ready = true;
                    }
                }
                Update::Files(files) => {
                    // Several requests can be in flight when the selection moves quickly: an answer for
                    // a row we left is dropped, but only the answer to the newest request frees the slot.
                    if self.files_inflight == Some(files.pid) {
                        self.files_inflight = None;
                    }
                    if self.selected == Some(files.pid) {
                        self.files = Some(files);
                    }
                }
                Update::Inspect(id, results) => {
                    // An answer to a check that was cleared or replaced is not shown.
                    if id != self.check_id {
                        continue;
                    }
                    self.check_inflight = false;
                    let mut reports = Vec::new();
                    let mut errors = Vec::new();
                    for result in results {
                        match result {
                            Ok(report) => reports.push(report),
                            Err(err) => errors.push(err),
                        }
                    }
                    let silent = std::mem::take(&mut self.check_silent);
                    let before = match &self.drop {
                        DropState::Ready { reports, index } => reports.get(*index).map(|r| (r.target.display.clone(), r.verdict.severity, r.verdict.title.clone())),
                        _ => None,
                    };
                    if silent && reports.is_empty() {
                        // A re-check that failed (the file went away, a drive hiccuped) keeps the last good
                        // answer on screen and says so; the next try is ten seconds later.
                        let why = errors.into_iter().next().unwrap_or_else(|| "no answer".into());
                        self.changed_note = Some(format!("Could not re-check: {why}"));
                        continue;
                    }
                    if !silent {
                        self.pane = Pane::File;
                        self.changed_note = None;
                    }
                    self.checked_at = Some(Instant::now());
                    if self.changed_note.as_deref().is_some_and(|n| n.starts_with("Could not re-check")) {
                        self.changed_note = None;
                    }
                    self.drop = if reports.is_empty() {
                        DropState::Failed(errors.into_iter().next().unwrap_or_else(|| "Nothing was dropped.".into()))
                    } else {
                        // Several files: the one on screen is found by its path, since an error on another
                        // path shifts the positions.
                        let index = match (&self.drop, &before) {
                            (DropState::Ready { .. }, Some((display, _, _))) if silent => reports.iter().position(|r| &r.target.display == display).unwrap_or(0),
                            _ => 0,
                        };
                        if let (true, Some((display, old_sev, old_title))) = (silent, before) {
                            let now = &reports[index].verdict;
                            if reports[index].target.display == display && (now.severity != old_sev || now.title != old_title) {
                                self.changed_note = Some(format!(
                                    "Changed since the last check: was {}, now {}. {}",
                                    severity_label(old_sev),
                                    severity_label(now.severity),
                                    now.title
                                ));
                            }
                        }
                        if !silent {
                            self.remember_check(&reports[index]);
                        }
                        DropState::Ready { reports, index }
                    };
                }
            }
        }
    }

    fn request_refresh(&mut self) {
        if self.cmd.send(Request::Snapshot).is_ok() {
            self.refresh_inflight = true;
            self.last_refresh = Instant::now();
        }
    }

    /// `auto` is the once-a-second sampling. If it resumes after a pause (Live was off), the
    /// answer would average the whole pause into one graph step, so it is dropped.
    fn request_metrics(&mut self, auto: bool) {
        if auto && self.last_metrics.elapsed() > Duration::from_secs(3 * SAMPLE_EVERY_SECS) {
            self.discard_metric = true;
        }
        if self.cmd.send(Request::Metrics).is_ok() {
            self.metrics_inflight = true;
            self.last_metrics = Instant::now();
        }
    }

    /// Refresh button and F5: ignored when a sample is already on its way or one was just taken,
    /// so holding the key cannot flood the graph with half-second steps.
    fn refresh_metrics(&mut self) {
        if !self.metrics_inflight && self.last_metrics.elapsed() >= Duration::from_millis(500) {
            self.request_metrics(false);
        }
    }

    fn show_view(&mut self, view: View) {
        if self.view == view {
            return;
        }
        self.view = view;
        if view == View::Users {
            self.request_users();
        }
        if view == View::Locks {
            self.request_locks();
        }
        if view == View::Network {
            self.request_network();
        }
        if view == View::Deleted {
            self.request_space();
        }
        if view == View::Performance {
            // Graphs cover the time the view is open, starting empty.
            self.history = History::default();
            self.metrics = MetricSample::default();
            self.metrics_ready = false;
            self.discard_metric = true;
            if !self.metrics_inflight {
                self.request_metrics(false);
            }
        }
    }

    fn request_files(&mut self, pid: i32) {
        if self.files_inflight == Some(pid) {
            return;
        }
        if self.cmd.send(Request::Files(pid)).is_ok() {
            self.files_inflight = Some(pid);
        }
    }

    fn select(&mut self, pid: i32) {
        if self.gone_at.contains_key(&pid) {
            // An exited process can no longer be inspected or ended; its pid may even be reused.
            return;
        }
        if self.selected != Some(pid) {
            self.files = None;
            self.file_tab = FileTab::Open;
            self.confirm_end = None;
        }
        self.selected = Some(pid);
        self.pane = Pane::Process;
        self.request_files(pid);
    }

    fn toggle_live(&mut self) {
        self.live = !self.live;
        if self.live {
            // The data from before the pause is old: waits are timed again from what is seen now.
            self.alert_first.clear();
        }
        if self.live && self.view != View::Performance {
            self.request_refresh();
        }
    }

    fn keys(&mut self, ctx: &Context) {
        self.settings_keys(ctx);
        if self.settings_open {
            // The window owns the keyboard: Esc is handled by it, and typing goes to its fields.
            return;
        }
        if self.overlay_keys(ctx) {
            return;
        }
        if self.recent_open && ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Escape)) {
            self.recent_open = false;
        }
        if self.alerts_open && ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Escape)) {
            self.alerts_open = false;
        }
        self.recent_keys(ctx);
        if ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::K)) {
            self.open_palette();
            return;
        }
        if ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::F)) {
            self.show_view(View::Processes);
            self.focus_search = true;
        }
        // Like a file manager's location bar: jump to the path box from anywhere.
        if ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::L)) {
            self.focus_path = true;
        }
        if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::F5)) {
            self.recheck();
            self.request_refresh();
            if self.view == View::Users {
                self.request_users();
            }
            if self.view == View::Locks {
                self.request_locks();
            }
            if self.view == View::Network {
                self.request_network();
            }
            if self.view == View::Deleted {
                self.request_space();
            }
            if self.view == View::Performance {
                self.refresh_metrics();
            }
        }
        // Not while typing in a field, and not while the column chooser is open: it owns the keys then.
        if ctx.text_edit_focused() || Popup::is_any_open(ctx) {
            return;
        }
        // Alt+L or Ctrl+T belong to the system or a later shortcut, not to the single-letter keys.
        let plain = ctx.input(|i| !i.modifiers.alt && !i.modifiers.ctrl && !i.modifiers.command);
        let pressed = |key: Key| plain && ctx.input_mut(|i| i.consume_key(Modifiers::NONE, key));
        if pressed(Key::Escape) {
            if self.batch == Batch::Confirming {
                // The first Esc only closes the confirm; the marks stay.
                self.batch = Batch::Idle;
            } else {
                self.clear_check();
                self.confirm_end = None;
                if self.view == View::Processes {
                    self.clear_marks();
                }
            }
        }
        if pressed(Key::Space) {
            self.toggle_live();
        }
        if pressed(Key::U) {
            self.show_view(View::Users);
        }
        if pressed(Key::L) {
            self.show_view(View::Locks);
        }
        if pressed(Key::N) {
            self.show_view(View::Network);
        }
        if pressed(Key::D) {
            self.show_view(View::Deleted);
        }
        if palette_view::question_mark_typed(ctx) {
            self.help_open = true;
        }
        if self.view == View::Users {
            if pressed(Key::Slash) {
                self.focus_search = true;
            }
            if pressed(Key::ArrowDown) {
                self.move_user(1);
            }
            if pressed(Key::ArrowUp) {
                self.move_user(-1);
            }
            return;
        }
        if self.view == View::Network {
            if pressed(Key::Slash) {
                self.focus_search = true;
            }
            if pressed(Key::ArrowDown) {
                self.move_net(1);
            }
            if pressed(Key::ArrowUp) {
                self.move_net(-1);
            }
            return;
        }
        if self.view == View::Deleted {
            if pressed(Key::Slash) {
                self.focus_search = true;
            }
            if pressed(Key::ArrowDown) {
                self.move_space(1);
            }
            if pressed(Key::ArrowUp) {
                self.move_space(-1);
            }
            return;
        }
        if self.view == View::Locks {
            if pressed(Key::Enter) {
                self.check_selected_lock();
            }
            if pressed(Key::Slash) {
                self.focus_search = true;
            }
            if pressed(Key::ArrowDown) {
                self.move_lock(1);
            }
            if pressed(Key::ArrowUp) {
                self.move_lock(-1);
            }
            return;
        }
        if self.view != View::Processes {
            return;
        }
        if pressed(Key::Slash) {
            self.focus_search = true;
        }
        if pressed(Key::T) {
            self.tree = !self.tree;
        }
        if pressed(Key::C) {
            self.toggle_columns = true;
        }
        // Shift+arrows mark as they move. They are consumed first: a plain arrow also matches with Shift held.
        if ctx.input_mut(|i| i.consume_key(Modifiers::SHIFT, Key::ArrowDown)) {
            self.extend_marks(1);
        }
        if ctx.input_mut(|i| i.consume_key(Modifiers::SHIFT, Key::ArrowUp)) {
            self.extend_marks(-1);
        }
        if ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::A)) {
            let rows = self.display_rows();
            self.mark_visible(&rows);
        }
        if pressed(Key::X) {
            self.mark_highlighted();
        }
        if pressed(Key::ArrowDown) {
            self.move_selection(1);
        }
        if pressed(Key::ArrowUp) {
            self.move_selection(-1);
        }
        if pressed(Key::ArrowRight) {
            self.fold_selected(true);
        }
        if pressed(Key::ArrowLeft) {
            self.fold_selected(false);
        }
    }

    /// Process ids in the order the table shows them, without rows that are only fading out.
    fn shown_pids(&self, rows: &[TreeRow]) -> Vec<i32> {
        rows.iter().map(|r| self.sample.processes[r.index].pid).filter(|pid| !self.gone_at.contains_key(pid)).collect()
    }

    fn move_selection(&mut self, delta: isize) {
        let rows = self.display_rows();
        let pids = self.shown_pids(&rows);
        if pids.is_empty() {
            return;
        }
        let last = pids.len() as isize - 1;
        let at = self.selected.and_then(|pid| pids.iter().position(|p| *p == pid));
        let next = match at {
            Some(i) => (i as isize + delta).clamp(0, last) as usize,
            None if delta > 0 => 0,
            None => last as usize,
        };
        let pid = pids[next];
        // Moving the highlight while the marked list is open does not close it.
        let keep_pane = self.pane == Pane::Marked;
        self.select(pid);
        if keep_pane {
            self.pane = Pane::Marked;
        }
        self.scroll_nearest = Some(pid);
    }

    /// Right expands a branch, or steps into it. Left collapses it, or steps out to the parent.
    fn fold_selected(&mut self, expand: bool) {
        let Some(pid) = self.selected else { return };
        if !self.tree {
            return;
        }
        let rows = self.display_rows();
        let Some(at) = rows.iter().position(|r| self.sample.processes[r.index].pid == pid) else { return };
        let row = rows[at].clone();
        if expand {
            if row.collapsed {
                self.collapsed.remove(&pid);
            } else if row.has_children {
                if let Some(child) = rows.get(at + 1).filter(|r| r.depth == row.depth + 1) {
                    let child_pid = self.sample.processes[child.index].pid;
                    self.select(child_pid);
                    self.scroll_nearest = Some(child_pid);
                }
            }
        } else if row.has_children && !row.collapsed {
            self.collapsed.insert(pid);
        } else {
            let ppid = self.sample.processes[row.index].ppid;
            if rows.iter().any(|r| self.sample.processes[r.index].pid == ppid) {
                self.select(ppid);
                self.scroll_nearest = Some(ppid);
            }
        }
    }

    /// Mark processes that appeared or exited since the last snapshot. A process that exited
    /// stays in the list, struck through, for a moment. Nothing is marked on the first snapshot
    /// or after a long pause, when "new" would just mean "since a while ago".
    fn flash_changes(&mut self, next: &mut Sample) {
        let now = Instant::now();
        let comparable = self.last_snapshot.is_some_and(|t| t.elapsed() < Duration::from_secs(10)) && !self.sample.processes.is_empty();
        self.last_snapshot = Some(now);
        let current: HashSet<i32> = next.processes.iter().map(|p| p.pid).collect();
        // Pids that were really running last time: ghosts do not count.
        let before: HashSet<i32> =
            self.sample.processes.iter().filter(|p| !self.gone_at.contains_key(&p.pid)).map(|p| p.pid).collect();
        // A pid that is back, reused by a new process, is no longer a ghost (and it is new).
        self.gone_at.retain(|pid, _| !current.contains(pid));
        if !comparable {
            return;
        }
        // Kernel threads come and go constantly and are hidden by default: no flashing for them,
        // or the list would repaint ten times a second for rows nobody sees.
        for p in &next.processes {
            if !p.kernel && !before.contains(&p.pid) {
                self.new_at.insert(p.pid, now);
            }
        }
        for old in &self.sample.processes {
            if current.contains(&old.pid) || old.kernel {
                continue;
            }
            self.gone_at.entry(old.pid).or_insert(now);
            let mut ghost = old.clone();
            ghost.cpu_pct = 0.0;
            ghost.disk_read_bps = None;
            ghost.disk_write_bps = None;
            ghost.gpu_pct = None;
            next.processes.push(ghost);
        }
    }

    fn expire_flashes(&mut self) {
        let ttl = Duration::from_secs(FLASH_SECS);
        self.new_at.retain(|_, at| at.elapsed() < ttl);
        let expired: Vec<i32> = self.gone_at.iter().filter(|(_, at)| at.elapsed() >= ttl).map(|(pid, _)| *pid).collect();
        if !expired.is_empty() {
            for pid in &expired {
                self.gone_at.remove(pid);
            }
            self.sample.processes.retain(|p| !expired.contains(&p.pid));
        }
    }

    fn take_drop(&mut self, ctx: &Context) {
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw.dropped_files.iter().map(|file| file.path().to_path_buf()).collect()
        });
        if dropped.is_empty() {
            return;
        }
        if let Some(first) = dropped.first() {
            self.path_input = first.display().to_string();
        }
        self.begin_check(dropped);
    }

    /// Passes the Kernel threads and Has a lock filters and the search box.
    fn matches(&self, p: &ProcessInfo, q: &str) -> bool {
        (self.show_kernel || !p.kernel)
            && self.in_scope(p)
            && (!self.only_locks || p.lock_count > 0)
            && (q.is_empty()
                || p.name.to_lowercase().contains(q)
                || p.user.to_lowercase().contains(q)
                || p.cmdline.to_lowercase().contains(q)
                || p.pid.to_string() == q
                || ports::port_query(q).is_some_and(|port| p.ports.as_ref().is_some_and(|l| ports::uses_port(l, port))))
    }

    /// "Who is on port N": the answer when the search box holds a port number.
    fn port_notice(&self) -> Option<String> {
        let port = ports::port_query(&self.query)?;
        let using: Vec<&ProcessInfo> = self
            .sample
            .processes
            .iter()
            .filter(|p| !self.gone_at.contains_key(&p.pid) && p.ports.as_ref().is_some_and(|l| ports::uses_port(l, port)))
            .collect();
        let hidden: Vec<&ports::Listener> = self.sample.unowned_listeners.iter().filter(|l| l.port == port).collect();
        if using.is_empty() && hidden.is_empty() {
            // A bare number is probably a pid: only an explicit ":8080" or "port 8080" gets "nobody".
            let outside = if self.sample.processes.iter().any(|p| p.other_netns) { " Processes in other network namespaces (containers) are not checked." } else { "" };
            return ports::is_explicit_port_query(&self.query).then(|| format!("Nothing is listening on port {port}.{outside}"));
        }
        let mut text = String::new();
        if !using.is_empty() {
            let names: Vec<String> = using.iter().take(3).map(|p| format!("{} (pid {})", p.name, p.pid)).collect();
            let more = if using.len() > 3 { format!(" and {} more", using.len() - 3) } else { String::new() };
            // The widest reach over every socket on this port, in every process: one local-only
            // IPv4 socket plus an IPv6 one open on all interfaces is open.
            let all: Vec<ports::Listener> =
                using.iter().flat_map(|p| p.ports.iter().flatten()).filter(|l| l.port == port).cloned().collect();
            let how = ports::port_lines(&all).iter().map(ports::PortLine::describe).collect::<Vec<_>>().join("; ");
            text = format!("Port {port} is used by {}{more}. {how}.", names.join(", "));
        }
        if let Some(listener) = hidden.first() {
            let owner = self
                .sample
                .processes
                .iter()
                .find(|p| p.ruid == listener.uid)
                .map(|p| p.user.clone())
                .unwrap_or_else(|| if listener.uid == 0 { "root".to_string() } else { format!("user {}", listener.uid) });
            let sentence = if using.is_empty() && self.sample.is_root {
                format!("Port {port} is listening, but no process we can look into holds the socket. It may belong to a kernel service.")
            } else if using.is_empty() {
                format!("Port {port} is in use by a socket created by {owner}, held by a process you cannot look into. Run as root to find out which.")
            } else {
                format!(" Another socket on this port was created by {owner} and is held by a process you cannot look into.")
            };
            text.push_str(&sentence);
        }
        Some(text)
    }

    /// The rows the table shows, in order: a flat sorted list, or the parent and child tree.
    fn display_rows(&self) -> Vec<TreeRow> {
        let q = self.query.trim().to_lowercase();
        let procs = &self.sample.processes;
        let matched: Vec<bool> = procs.iter().map(|p| self.matches(p, &q)).collect();
        if self.tree {
            return table::build_tree(procs, &matched, &self.collapsed, !q.is_empty(), &|a, b| self.cmp_proc(a, b));
        }
        let mut order: Vec<usize> = (0..procs.len()).filter(|&i| matched[i]).collect();
        order.sort_by(|&a, &b| self.cmp_proc(&procs[a], &procs[b]));
        order
            .into_iter()
            .map(|index| TreeRow { index, depth: 0, has_children: false, collapsed: false, subtree_cpu: procs[index].cpu_pct })
            .collect()
    }

    fn cmp_proc(&self, a: &ProcessInfo, b: &ProcessInfo) -> std::cmp::Ordering {
        let ordering = match self.sort.col {
            Col::Peak => table::opt_f64(self.proc_history.peak_cpu(a.pid).map(f64::from), self.proc_history.peak_cpu(b.pid).map(f64::from)),
            Col::Growth => table::opt_f64(self.proc_history.memory_change(a.pid).map(|c| c as f64), self.proc_history.memory_change(b.pid).map(|c| c as f64)),
            col => table::compare(col, a, b),
        };
        let ordering = if self.sort.ascending { ordering } else { ordering.reverse() };
        ordering.then(a.pid.cmp(&b.pid))
    }

    fn toggle_sort(&mut self, col: Col) {
        if self.sort.col == col {
            self.sort.ascending = !self.sort.ascending;
        } else {
            self.sort.col = col;
            self.sort.ascending = col.starts_ascending();
        }
    }
}

impl eframe::App for ProcessApp {
    fn logic(&mut self, ctx: &Context, _frame: &mut eframe::Frame) {
        self.logic(ctx);
    }

    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.keys(&ctx);
        self.settle_batch();
        self.take_drop(&ctx);
        self.paint_drop_hover(&ctx);

        let colors = palette();
        // The window comes last (see the end of this function); everything under it is drawn first.
        let (pane_w, narrow) = layout_metrics(ui.available_width());
        // Room for the table: the window minus the right pane and the central panel's margins.
        let shown = self.cols.fit(ui.available_width() - pane_w - TABLE_MARGIN - marks::MARK_COL_W - TABLE_GAP, TABLE_GAP);
        if !shown.contains(&self.sort.col) {
            // The column is hidden at this width; do not sort by something the user cannot see.
            self.sort = Sort { col: Col::Name, ascending: true };
        }
        Panel::top("toolbar")
            .exact_size(TOOLBAR_H)
            .frame(Frame::new().fill(colors.bg).inner_margin(Margin::symmetric(12, 8)))
            .show(ui, |ui| toolbar(ui, self, &colors, narrow, &shown));
        Panel::bottom("status")
            .exact_size(STATUS_H)
            .frame(Frame::new().fill(colors.well).inner_margin(Margin::symmetric(12, 0)))
            .show(ui, |ui| status_bar(ui, self, &colors));
        Panel::bottom("drop-strip")
            .exact_size(STRIP_H + 16.0)
            .show_separator_line(false)
            .frame(Frame::new().fill(colors.bg).inner_margin(Margin::symmetric(12, 8)))
            .show(ui, |ui| locks_view::check_strip(ui, self, &colors));
        match self.view {
            View::Processes => {
                Panel::right("pane")
                    .exact_size(pane_w)
                    .resizable(false)
                    .frame(Frame::new().fill(colors.panel))
                    .show(ui, |ui| detail_pane(ui, self, &colors));
                CentralPanel::default()
                    .frame(Frame::new().fill(colors.bg).inner_margin(Margin::symmetric(8, 0)))
                    .show(ui, |ui| {
                        scope_strip(ui, self, &colors);
                        port_notice(ui, self, &colors);
                        process_table(ui, self, &shown);
                    });
            }
            View::Users => {
                Panel::right("pane")
                    .exact_size(pane_w)
                    .resizable(false)
                    .frame(Frame::new().fill(colors.panel))
                    .show(ui, |ui| users_view::user_pane(ui, self, &colors));
                CentralPanel::default()
                    .frame(Frame::new().fill(colors.bg).inner_margin(Margin::symmetric(8, 0)))
                    .show(ui, |ui| users_view::user_table(ui, self, &colors));
            }
            View::Locks => {
                Panel::right("pane")
                    .exact_size(pane_w)
                    .resizable(false)
                    .frame(Frame::new().fill(colors.panel))
                    .show(ui, |ui| locks_view::lock_pane(ui, self, &colors));
                CentralPanel::default()
                    .frame(Frame::new().fill(colors.bg).inner_margin(Margin::symmetric(8, 0)))
                    .show(ui, |ui| locks_view::lock_table(ui, self, &colors));
            }
            View::Network => {
                Panel::right("pane")
                    .exact_size(pane_w)
                    .resizable(false)
                    .frame(Frame::new().fill(colors.panel))
                    .show(ui, |ui| network_view::net_pane(ui, self, &colors));
                CentralPanel::default()
                    .frame(Frame::new().fill(colors.bg).inner_margin(Margin::symmetric(8, 0)))
                    .show(ui, |ui| network_view::net_table(ui, self, &colors));
            }
            View::Deleted => {
                Panel::right("pane")
                    .exact_size(pane_w)
                    .resizable(false)
                    .frame(Frame::new().fill(colors.panel))
                    .show(ui, |ui| space_view::space_pane(ui, self, &colors));
                CentralPanel::default()
                    .frame(Frame::new().fill(colors.bg).inner_margin(Margin::symmetric(8, 0)))
                    .show(ui, |ui| space_view::space_table(ui, self, &colors));
            }
            View::Performance => {
                CentralPanel::default()
                    .frame(Frame::new().fill(colors.bg).inner_margin(Margin::same(12)))
                    .show(ui, |ui| performance_view(ui, self, &colors));
            }
        }
        alerts_view::alerts_popup(&ctx, self, &colors);
        palette_view::palette_window(&ctx, self, &colors);
        palette_view::help(&ctx, self, &colors);
        if self.settings_open {
            settings_view::show(&ctx, self, &colors);
        }
    }
}

fn apply_theme(ctx: &Context) {
    let colors = palette();
    let light = THEME.with(|t| t.get()) == Theme::Light;
    // Pin egui to our theme: otherwise it follows the desktop and swaps in stock visuals when that changes.
    ctx.set_theme(if light { egui::ThemePreference::Light } else { egui::ThemePreference::Dark });
    let mut visuals = if light { egui::Visuals::light() } else { egui::Visuals::dark() };
    visuals.window_fill = colors.bg;
    visuals.panel_fill = colors.bg;
    visuals.faint_bg_color = colors.faint;
    visuals.extreme_bg_color = colors.well;
    visuals.widgets.noninteractive.fg_stroke.color = colors.text;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, colors.line);
    visuals.widgets.inactive.bg_fill = colors.btn;
    visuals.widgets.inactive.weak_bg_fill = colors.btn;
    visuals.widgets.hovered.bg_fill = colors.btn_hover;
    visuals.widgets.hovered.weak_bg_fill = colors.btn_hover;
    visuals.widgets.active.bg_fill = colors.accent;
    // Selected text keeps its own colour, so the fill must stay readable under it in both themes.
    visuals.selection.bg_fill = if light { Color32::from_rgb(176, 217, 213) } else { colors.sel };
    visuals.selection.stroke.color = if light { colors.accent } else { Color32::WHITE };
    visuals.hyperlink_color = colors.accent;
    visuals.window_corner_radius = CornerRadius::same(10);
    for widget in [
        &mut visuals.widgets.noninteractive,
        &mut visuals.widgets.inactive,
        &mut visuals.widgets.hovered,
        &mut visuals.widgets.active,
        &mut visuals.widgets.open,
    ] {
        widget.corner_radius = CornerRadius::same(8);
    }
    ctx.set_visuals(visuals);
    ctx.all_styles_mut(|style| {
        style.spacing.item_spacing = Vec2::new(8.0, 6.0);
        style.spacing.button_padding = Vec2::new(10.0, 5.0);
        style.text_styles.insert(TextStyle::Body, FontId::proportional(14.5));
        style.text_styles.insert(TextStyle::Button, FontId::proportional(14.0));
        style.text_styles.insert(TextStyle::Small, FontId::proportional(12.0));
        style.text_styles.insert(TextStyle::Heading, FontId::proportional(22.0));
        style.text_styles.insert(TextStyle::Monospace, FontId::monospace(13.0));
    });
}

fn chip(ui: &mut Ui, label: &str, on: &mut bool, colors: &Palette) -> egui::Response {
    let (fill, stroke, text) = if *on {
        (colors.sel, colors.accent, Color32::WHITE)
    } else {
        (Color32::TRANSPARENT, colors.line, colors.muted)
    };
    let button = egui::Button::new(RichText::new(label).size(13.0).color(text))
        .fill(fill)
        .stroke(Stroke::new(1.0, stroke))
        .corner_radius(CornerRadius::same(13));
    let response = ui.add(button);
    if response.clicked() {
        *on = !*on;
    }
    response
}

fn view_switch(ui: &mut Ui, app: &mut ProcessApp, colors: &Palette, narrow: bool) {
    Frame::new()
        .stroke(Stroke::new(1.0, colors.line))
        .corner_radius(CornerRadius::same(9))
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            for (view, label) in [(View::Processes, "Processes"), (View::Users, "Users"), (View::Locks, "Locks"), (View::Network, "Network"), (View::Deleted, "Deleted"), (View::Performance, if narrow { "Perf" } else { "Performance" })] {
                let on = app.view == view;
                let text = RichText::new(label).color(if on { Color32::WHITE } else { colors.muted });
                let button = egui::Button::new(if on { text.strong() } else { text })
                    .fill(if on { colors.sel } else { Color32::TRANSPARENT })
                    .corner_radius(CornerRadius::same(8));
                if ui.add(button).clicked() {
                    app.show_view(view);
                }
            }
        });
}

/// The Live chip. Turning it off pauses the list (and the graphs); it turns amber so a frozen list is obvious.
fn live_chip(ui: &mut Ui, app: &mut ProcessApp, colors: &Palette) {
    let every = match app.view {
        View::Performance => SAMPLE_EVERY_SECS,
        View::Deleted => space_view::SPACE_EVERY.as_secs(),
        _ => REFRESH_EVERY_SECS,
    };
    let (label, fill, stroke, text) = if app.live {
        (format!("Live · {every} s"), colors.sel, colors.accent, Color32::WHITE)
    } else {
        ("Paused".to_string(), colors.paused_fill, colors.warn, colors.paused_text)
    };
    let button = egui::Button::new(RichText::new(label).size(13.0).color(text))
        .fill(fill)
        .stroke(Stroke::new(1.0, stroke))
        .corner_radius(CornerRadius::same(13));
    if ui.add(button).on_hover_text("Space pauses and resumes").clicked() {
        app.toggle_live();
    }
}

/// The column chooser. On a narrow window it also holds the Tree and Kernel threads switches.
fn columns_button(ui: &mut Ui, app: &mut ProcessApp, colors: &Palette, narrow: bool, shown: &[Col]) {
    let response = ui.button("Columns").on_hover_text("C");
    let toggle = std::mem::take(&mut app.toggle_columns);
    let command = (response.clicked() || toggle).then_some(SetOpenCommand::Toggle);
    Popup::menu(&response).close_behavior(PopupCloseBehavior::CloseOnClickOutside).open_memory(command).show(|ui| {
        ui.set_min_width(250.0);
        let heading = |ui: &mut Ui, text: &str| {
            ui.label(RichText::new(text.to_uppercase()).size(11.0).color(colors.muted));
        };
        let mut changed = false;
        if narrow {
            heading(ui, "View");
            ui.checkbox(&mut app.tree, "Tree view");
            ui.checkbox(&mut app.show_kernel, "Kernel threads");
            ui.separator();
        }
        heading(ui, "Columns");
        for col in Col::ALL {
            let (label, note) = col.menu_entry();
            let mut on = app.cols.contains(col);
            ui.horizontal(|ui| {
                let always = col == Col::Name;
                if ui.add_enabled(!always, egui::Checkbox::new(&mut on, label)).changed() {
                    app.cols.set(col, on);
                    changed = true;
                }
                if on && !shown.contains(&col) {
                    // Turned on but dropped for lack of room: say so, or the click looks like it did nothing.
                    ui.label(RichText::new("no room at this width").size(11.5).color(colors.warn));
                } else if let Some(note) = note {
                    ui.label(RichText::new(note).size(11.5).color(colors.muted));
                }
            });
        }
        ui.separator();
        if ui.button("Reset to default").clicked() {
            app.cols.reset();
            changed = true;
        }
        if changed {
            app.cols.save();
        }
    });
}

/// One row: name, view switch, then search and filters (Processes) or the sample note (Performance).
fn toolbar(ui: &mut Ui, app: &mut ProcessApp, colors: &Palette, narrow: bool, shown: &[Col]) {
    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
        if settings_view::gear_button(ui, colors).on_hover_text("Settings (Ctrl+,)").clicked() {
            app.open_settings();
        }
        let processes = app.view == View::Processes;
        let users = app.view == View::Users;
        let locks = app.view == View::Locks;
        let network = app.view == View::Network;
        let deleted = app.view == View::Deleted;
        if (processes || users || locks || network || deleted) && !app.live {
            if ui.button("Resume").on_hover_text("Space").clicked() {
                app.toggle_live();
            }
        } else if ui.button("Refresh").on_hover_text("F5").clicked() {
            if app.view == View::Performance {
                app.refresh_metrics();
            } else {
                app.request_refresh();
                if users {
                    app.request_users();
                }
                if locks {
                    app.request_locks();
                }
                if network {
                    app.request_network();
                }
                if deleted {
                    app.request_space();
                }
            }
        }
        live_chip(ui, app, colors);
        alerts_view::bell_chip(ui, app, colors);
        if processes {
            chip(ui, "Has a lock", &mut app.only_locks, colors);
            if !narrow {
                chip(ui, "Kernel threads", &mut app.show_kernel, colors);
            }
            columns_button(ui, app, colors, narrow, shown);
            if !narrow {
                chip(ui, "Tree", &mut app.tree, colors).on_hover_text("T");
            }
        } else if locks {
            locks_view::filter_chips(ui, app, colors);
        } else if network {
            network_view::filter_chips(ui, app, colors, narrow);
        } else if users {
            chip(ui, "System accounts", &mut app.show_system, colors).on_hover_text("Service accounts such as postgres or dbus. People and root are always shown.");
        } else if !deleted {
            ui.label(RichText::new(format!("Last {HISTORY_LEN} s · {SAMPLE_EVERY_SECS} s samples")).size(12.0).color(colors.muted));
        }
        ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
            // The window title already says it; on a narrow window the room goes to the search box.
            if !narrow {
                ui.label(RichText::new("Lockscope").strong().size(16.0).color(colors.text));
                brand_link(ui, app, colors);
            }
            view_switch(ui, app, colors, narrow);
            if users {
                let search = TextEdit::singleline(&mut app.user_query)
                    .id(Id::unique("user-search"))
                    .hint_text("Search user, uid or group")
                    .desired_width(ui.available_width());
                ui.add(search);
                if app.focus_search {
                    ui.memory_mut(|mem| mem.request_focus(Id::unique("user-search")));
                    app.focus_search = false;
                }
            }
            if network {
                let search = TextEdit::singleline(&mut app.net_query)
                    .id(Id::unique("net-search"))
                    .hint_text("Search program, address or port")
                    .desired_width(ui.available_width());
                ui.add(search);
                if app.focus_search {
                    ui.memory_mut(|mem| mem.request_focus(Id::unique("net-search")));
                    app.focus_search = false;
                }
            }
            if deleted {
                let search = TextEdit::singleline(&mut app.space_query)
                    .id(Id::unique("space-search"))
                    .hint_text("Search file, program or drive")
                    .desired_width(ui.available_width());
                ui.add(search);
                if app.focus_search {
                    ui.memory_mut(|mem| mem.request_focus(Id::unique("space-search")));
                    app.focus_search = false;
                }
            }
            if locks {
                let search = TextEdit::singleline(&mut app.lock_query)
                    .id(Id::unique("lock-search"))
                    .hint_text("Search file, program or user")
                    .desired_width(ui.available_width());
                ui.add(search);
                if app.focus_search {
                    ui.memory_mut(|mem| mem.request_focus(Id::unique("lock-search")));
                    app.focus_search = false;
                }
            }
            if processes {
                let search = TextEdit::singleline(&mut app.query)
                    .id(Id::unique("process-search"))
                    .hint_text("Search name, user, pid, port, or command")
                    .desired_width(ui.available_width());
                ui.add(search);
                if app.focus_search {
                    ui.memory_mut(|mem| mem.request_focus(Id::unique("process-search")));
                    app.focus_search = false;
                }
            }
        });
    });
}

/// The KodeMill website. The only address the app ever opens, and only when a link is clicked.
pub const WEBSITE: &str = "https://kodemill.com";

/// The command that opens the website in the default browser. A fixed address: nothing typed or read is put in it.
fn website_command() -> std::process::Command {
    let mut command = std::process::Command::new("xdg-open");
    command.arg(WEBSITE).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    command
}

impl ProcessApp {
    /// Writes the window size once it has stopped changing. A fullscreen or minimized window is left out.
    fn remember_window(&mut self, ctx: &Context) {
        let (inner, maximized, fullscreen, minimized) = ctx.input(|i| {
            let v = i.viewport();
            (v.inner_rect, v.maximized.unwrap_or(false), v.fullscreen.unwrap_or(false), v.minimized.unwrap_or(false))
        });
        // Some compositors (GNOME on Wayland) never report the window rectangle: the drawing area is the same size.
        let (width, height) = match inner {
            Some(r) => (r.width(), r.height()),
            None => {
                let area = ctx.content_rect();
                (area.width() * ctx.zoom_factor(), area.height() * ctx.zoom_factor())
            }
        };
        if fullscreen || minimized || width < 100.0 || height < 100.0 {
            return;
        }
        let seen = crate::settings::WindowState { width: width.round() as u32, height: height.round() as u32, maximized };
        let written = self.window.observe(seen, Instant::now());
        if self.window.is_waiting() {
            // An idle window draws nothing by itself: come back once the size has had time to settle.
            ctx.request_repaint_after(crate::settings::WindowTracker::settle_time());
        }
        if let Some(state) = written {
            // Tests drive the window code without a real window and must not write the user's settings.
            #[cfg(not(test))]
            state.save();
            #[cfg(test)]
            let _ = state;
        }
    }

    /// Opens kodemill.com in the browser. Lockscope itself makes no connection: the browser does.
    pub(super) fn open_website(&mut self) {
        #[cfg(not(test))]
        match website_command().spawn() {
            Ok(mut child) => {
                // Collect the helper's exit so it does not linger as a zombie.
                std::thread::spawn(move || {
                    let _ = child.wait();
                });
            }
            Err(_) => self.notice = Some(("Could not open the browser. The address is kodemill.com".into(), Instant::now())),
        }
        #[cfg(test)]
        {
            self.notice = Some(("test: website requested".into(), Instant::now()));
        }
    }
}

/// `kodemill.com` as a framed teal pill at the end of the status bar: seen at a glance, not mistaken for body text.
fn website_link(ui: &mut Ui, app: &mut ProcessApp, colors: &Palette) {
    let button = egui::Button::new(RichText::new("kodemill.com").strong().size(14.0).color(colors.accent))
        .fill(colors.well)
        .stroke(Stroke::new(1.0, colors.accent))
        .corner_radius(CornerRadius::same(255))
        .min_size(Vec2::new(0.0, 24.0));
    if ui.add(button).on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text(format!("Opens {WEBSITE} in your browser")).clicked() {
        app.open_website();
    }
}

/// `by KodeMill` beside the app name in the toolbar, in a window wide enough to spare the room.
fn brand_link(ui: &mut Ui, app: &mut ProcessApp, colors: &Palette) {
    let label = egui::Label::new(RichText::new("by KodeMill").size(12.5).color(colors.accent)).sense(Sense::click());
    if ui.add(label).on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text(format!("Opens {WEBSITE} in your browser")).clicked() {
        app.open_website();
    }
}

fn status_bar(ui: &mut Ui, app: &mut ProcessApp, colors: &Palette) {
    let (user_count, hidden_system) = users_view::status_text(app);
    let count = app.sample.processes.iter().filter(|p| (app.show_kernel || !p.kernel) && (app.view != View::Processes || app.in_scope(p)) && !app.gone_at.contains_key(&p.pid)).count();
    let locks = app.sample.locks.len();
    let you = if app.sample.self_user.is_empty() { "…".to_string() } else { app.sample.self_user.clone() };
    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
        website_link(ui, app, colors);
        if !app.sample.is_root {
            Frame::new()
                .stroke(Stroke::new(1.0, colors.line))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::symmetric(8, 0))
                .show(ui, |ui| {
                    ui.label(RichText::new("Other users' files, disk and GPU hidden · run as root to see them").size(14.0).color(colors.text));
                });
        }
        ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
            let small = |text: String| RichText::new(text).size(14.0).color(colors.text);
            if app.view == View::Network {
                let (shown, total, mine, hidden) = network_view::status_text(app);
                ui.label(RichText::new(shown.to_string()).size(14.0).strong().color(colors.text));
                ui.label(small(if shown == 1 { "socket shown".into() } else { "sockets shown".into() }));
                if shown != total {
                    ui.label(small(format!("· {total} in total")));
                }
                ui.label(small(format!("· {mine} are yours")));
                if hidden > 0 {
                    ui.label(small(if app.sample.is_root { format!("· {hidden} with no process found") } else { format!("· {hidden} with the owner hidden") }));
                }
                ui.label(small("·".into()));
            } else if app.view == View::Deleted {
                let shown = app.visible_space().len();
                if !app.space_ready {
                    ui.label(small("Reading deleted files…".into()));
                } else {
                    ui.label(RichText::new(shown.to_string()).size(14.0).strong().color(colors.text));
                    ui.label(small(if shown == 1 { "deleted file still open".into() } else { "deleted files still open".into() }));
                    ui.label(small(format!("· {} on disk", crate::model::format_kib(app.space.disk_bytes() / 1024))));
                }
                if app.space.unknown_sizes() > 0 {
                    ui.label(small(format!("· {} of unknown size", app.space.unknown_sizes())));
                }
                if app.space.memory_bytes() > 0 {
                    ui.label(small(format!("· {} in memory", crate::model::format_kib(app.space.memory_bytes() / 1024))));
                }
                ui.label(small("·".into()));
            } else if app.view == View::Locks {
                let (shown, total, mine, hidden) = locks_view::status_text(app);
                ui.label(RichText::new(shown.to_string()).size(14.0).strong().color(colors.text));
                ui.label(small(if shown == 1 { "locked file shown".into() } else { "locked files shown".into() }));
                if shown != total {
                    ui.label(small(format!("· {total} in total")));
                }
                ui.label(small(format!("· {mine} are yours")));
                if hidden > 0 {
                    ui.label(small(format!("· {hidden} paths hidden")));
                }
                ui.label(small("·".into()));
            } else {
            if app.view == View::Users {
                ui.label(RichText::new(user_count.to_string()).size(14.0).strong().color(colors.text));
                ui.label(small("users".into()));
                if hidden_system > 0 {
                    ui.label(small(format!("· {hidden_system} system accounts hidden")));
                }
                ui.label(small("·".into()));
            }
            ui.label(RichText::new(count.to_string()).size(14.0).strong().color(colors.text));
            ui.label(small("processes".into()));
            ui.label(small("·".into()));
            if app.view == View::Processes && !app.marks.is_empty() {
                ui.label(RichText::new(app.marks.len().to_string()).size(14.0).strong().color(colors.text));
                ui.label(small("marked".into()));
                ui.label(small("·".into()));
            }
            ui.label(RichText::new(locks.to_string()).size(14.0).strong().color(colors.text));
            ui.label(small("kernel locks".into()));
            ui.label(small("·".into()));
            }
            ui.label(small(format!("you are {you}")));
            if let Some(err) = &app.sample.error {
                ui.label(RichText::new(err).size(14.0).color(colors.block));
            }
            if let Some((text, at)) = &app.notice {
                if at.elapsed() < Duration::from_secs(6) {
                    ui.label(RichText::new(text).size(14.0).color(colors.warn));
                }
            }
        });
    });
}

fn process_table(ui: &mut Ui, app: &mut ProcessApp, shown: &[Col]) {
    let rows = app.display_rows();
    if app.marks.is_empty() {
        app.visible_pids = None;
    } else {
        app.visible_pids = Some(rows.iter().map(|r| app.sample.processes[r.index].pid).collect());
        // Docked under the table, so the rows do not jump down when the first one is marked.
        Panel::bottom("mark-bar").show_separator_line(false).frame(Frame::NONE).show(ui, |ui| marks::mark_bar(ui, app, &rows, &palette()));
    }
    if rows.is_empty() {
        let message = if app.refresh_inflight && app.sample.processes.is_empty() {
            "Reading processes…"
        } else if app.query.trim().is_empty() {
            "No processes match these filters."
        } else {
            "No process matches that search."
        };
        ui.label(message);
        return;
    }

    let row_of = |pid: i32| rows.iter().position(|r| app.sample.processes[r.index].pid == pid);
    let scroll_row = match (app.scroll_to_pid.take(), app.scroll_nearest.take()) {
        (Some(pid), _) => row_of(pid).map(|r| (r, Some(Align::Center))),
        (None, Some(pid)) => row_of(pid).map(|r| (r, None)),
        _ => None,
    };
    let mut table = TableBuilder::new(ui)
        .id_salt("processes")
        .striped(true)
        .resizable(true)
        .sense(Sense::click())
        .cell_layout(Layout::left_to_right(Align::Center))
        .column(Column::exact(marks::MARK_COL_W));
    for &col in shown {
        table = table.column(match col {
            Col::Name => Column::remainder().at_least(col.width()).resizable(false),
            Col::Command => Column::initial(col.width()).at_least(100.0),
            Col::User | Col::State | Col::Started => Column::initial(col.width()).at_least(col.width() * 0.7),
            _ => Column::exact(col.width()),
        });
    }
    if let Some((row, align)) = scroll_row {
        table = table.scroll_to_row(row, align);
    }

    let colors = palette();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let frame_now = Instant::now();
    let mut select: Option<i32> = None;
    let mut toggle: Option<i32> = None;
    let mut mark_click: Option<MarkClick> = None;
    let (header_state, header_enabled) = app.header_box(&rows);
    let state_shown = shown.contains(&Col::State);
    table
        .header(ROW_HEIGHT, |mut header| {
            header.col(|ui| {
                let response = marks::mark_box(ui, header_state, header_enabled, &colors);
                if header_enabled && response.on_hover_text("Mark every process shown that you may end").clicked() {
                    mark_click = Some(MarkClick::Header);
                }
            });
            for &col in shown {
                header_col(&mut header, app, col);
            }
        })
        .body(|body| {
            body.rows(ROW_HEIGHT, rows.len(), |mut row| {
                let tree_row = &rows[row.index()];
                let process = &app.sample.processes[tree_row.index];
                let pid = process.pid;
                let selected = app.selected == Some(pid);
                let ghost = app.gone_at.contains_key(&pid);
                let fresh = app.new_at.contains_key(&pid);
                let marked = app.is_marked(pid);
                let refusal = app.mark_refusal(process);
                row.set_selected(selected);
                row.col(|ui| {
                    if (ghost || fresh || marked) && !selected {
                        let (fill, edge) = if ghost { (colors.gone_fill, colors.danger) } else if marked { (colors.mark_fill, colors.accent) } else { (colors.new_fill, colors.accent) };
                        tint_cell(ui, fill, edge, true);
                    }
                    let response = marks::mark_box(ui, if marked { marks::BoxState::Checked } else { marks::BoxState::Empty }, refusal.is_none(), &colors);
                    if let Some(why) = refusal {
                        if !ghost {
                            response.on_hover_text(why);
                        }
                    } else if response.on_hover_text(if marked { "Unmark" } else { "Mark to end together with others" }).clicked() {
                        mark_click = Some(MarkClick::Toggle(pid));
                    }
                });
                for &col in shown {
                    row.col(|ui| {
                        if (ghost || fresh || marked) && !selected {
                            let (fill, edge) = if ghost { (colors.gone_fill, colors.danger) } else if marked { (colors.mark_fill, colors.accent) } else { (colors.new_fill, colors.accent) };
                            tint_cell(ui, fill, edge, false);
                        }
                        let (peak, change) = if matches!(col, Col::Peak | Col::Growth) { (app.proc_history.peak(pid, frame_now), app.proc_history.memory_change(pid)) } else { (None, None) };
                        let cell = Cell { col, process, tree_row, colors: &colors, now, ghost, tree: app.tree, badge: !state_shown, peak, change };
                        if cell.show(ui) {
                            toggle = Some(pid);
                        }
                    });
                }
                let response = row.response();
                if response.clicked() && !ghost {
                    let mods = response.ctx.input(|i| i.modifiers);
                    if mods.command && refusal.is_none() {
                        mark_click = Some(MarkClick::Toggle(pid));
                    } else if mods.shift && refusal.is_none() {
                        mark_click = Some(MarkClick::Range(pid));
                    } else {
                        select = Some(pid);
                    }
                }
            });
        });
    if let Some(click) = mark_click {
        // The checkbox sits inside the row: its click must not also highlight the row.
        app.click_mark(click, &rows);
    } else if let Some(pid) = toggle {
        if !app.collapsed.remove(&pid) {
            app.collapsed.insert(pid);
        }
    } else if let Some(pid) = select {
        app.select(pid);
    }
}

/// Fill a table cell, and the half gap on each side of it, so a tinted row has no stripes between columns.
fn tint_cell(ui: &Ui, fill: Color32, edge: Color32, first: bool) {
    let cell = ui.max_rect();
    let wide = cell.expand2(Vec2::new(TABLE_GAP / 2.0, 0.0));
    let painter = ui.painter().with_clip_rect(wide);
    painter.rect_filled(wide, 0.0, fill);
    if first {
        painter.rect_filled(Rect::from_min_size(wide.min, Vec2::new(3.0, wide.height())), 0.0, edge);
    }
}

/// One cell of one row.
struct Cell<'a> {
    col: Col,
    process: &'a ProcessInfo,
    tree_row: &'a TreeRow,
    colors: &'a Palette,
    now: u64,
    /// The process just exited and is fading out.
    ghost: bool,
    tree: bool,
    /// Show the zombie / stopped / disk wait badge next to the name (the State column is off).
    badge: bool,
    /// Busiest moment in the last minute, and how much memory changed over it.
    peak: Option<history::Peak>,
    change: Option<i64>,
}

impl Cell<'_> {
    /// Draws the cell. Returns true when the tree toggle was clicked.
    fn show(&self, ui: &mut Ui) -> bool {
        if self.col == Col::Name {
            return self.name_cell(ui);
        }
        if self.col.numeric() {
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| self.value(ui));
        } else {
            self.value(ui);
        }
        false
    }

    fn plain(&self, text: impl Into<String>) -> RichText {
        let text = RichText::new(text);
        if self.ghost { text.strikethrough().color(self.colors.muted) } else { text }
    }

    fn dash(&self, ui: &mut Ui, why: &str) {
        ui.label(RichText::new("—").color(self.colors.muted)).on_hover_text(why);
    }

    fn rate(&self, ui: &mut Ui, bps: Option<f64>) {
        match table::format_disk(bps) {
            Some(text) if bps.is_some_and(|b| b >= HEAVY_DISK_BPS) && !self.ghost => {
                ui.label(RichText::new(text).strong().color(self.colors.block));
            }
            Some(text) => {
                ui.label(self.plain(text));
            }
            None => self.dash(ui, "Not readable: another user's process, or not measured yet"),
        }
    }

    fn value(&self, ui: &mut Ui) {
        let p = self.process;
        match self.col {
            Col::Name => {}
            Col::Pid => {
                ui.label(self.plain(p.pid.to_string()).monospace());
            }
            Col::User => {
                ui.add(egui::Label::new(self.plain(&p.user)).truncate()).on_hover_text(&p.user);
            }
            Col::State => {
                ui.label(RichText::new(&p.state).color(state_color(p.state_code, self.colors)));
            }
            Col::Cpu => {
                ui.label(self.plain(format_cpu(p.cpu_pct)));
            }
            Col::Gpu => match table::format_gpu(p.gpu_pct) {
                Some(text) if !self.ghost => {
                    ui.label(RichText::new(text).color(self.colors.gpu));
                }
                Some(text) => {
                    ui.label(self.plain(text));
                }
                None => self.dash(ui, "No GPU use measured for this process"),
            },
            Col::Memory => {
                ui.label(self.plain(format_kib(p.rss_kib)));
            }
            Col::Virt => {
                ui.label(self.plain(format_kib(p.vsize_kib)));
            }
            Col::Shared => {
                ui.label(self.plain(format_kib(p.shared_kib)));
            }
            Col::Disk => self.rate(ui, p.disk_bps()),
            Col::DiskRead => self.rate(ui, p.disk_read_bps),
            Col::DiskWrite => self.rate(ui, p.disk_write_bps),
            Col::Ports => match &p.ports {
                Some(list) if !list.is_empty() => {
                    let lines: Vec<String> = ports::port_lines(list).iter().map(ports::PortLine::describe).collect();
                    ui.add(egui::Label::new(self.plain(ports::short_list(list))).truncate()).on_hover_text(lines.iter().take(8).cloned().collect::<Vec<_>>().join("\n"));
                }
                Some(_) => {}
                None if p.other_netns => self.dash(ui, "In another network namespace (a container): its ports are not visible from here"),
                None => self.dash(ui, "Not readable from this account (another user's or a protected process)"),
            },
            Col::Peak => match self.peak {
                Some(peak) if peak.cpu >= 50.0 && !self.ghost => {
                    ui.label(RichText::new(format_cpu(peak.cpu)).strong().color(self.colors.block))
                        .on_hover_text(format!("Busiest moment in the last minute: {}", history::format_ago(peak.ago)));
                }
                Some(peak) => {
                    ui.label(self.plain(format_cpu(peak.cpu)))
                        .on_hover_text(format!("Busiest moment in the last minute: {}", history::format_ago(peak.ago)));
                }
                None => self.dash(ui, "No history yet: the window only started watching this process a moment ago"),
            },
            Col::Growth => match self.change {
                Some(kib) if kib >= GROWTH_WARN_KIB && !self.ghost => {
                    ui.label(RichText::new(history::format_change(kib)).strong().color(self.colors.block))
                        .on_hover_text("Resident memory now, compared with the oldest sample in the last minute");
                }
                Some(kib) => {
                    ui.label(self.plain(history::format_change(kib)))
                        .on_hover_text("Resident memory now, compared with the oldest sample in the last minute");
                }
                None => self.dash(ui, "Needs two snapshots of this process"),
            },
            Col::Command => {
                let text = if p.cmdline.is_empty() { &p.name } else { &p.cmdline };
                ui.add(egui::Label::new(self.plain(text)).truncate()).on_hover_text(text);
            }
            Col::Started => match p.started {
                Some(at) => {
                    ui.label(self.plain(table::format_started(at, self.now)));
                }
                None => self.dash(ui, "Start time not available"),
            },
            Col::Threads => {
                ui.label(self.plain(p.threads.to_string()));
            }
            Col::Nice => match table::format_nice(p.nice) {
                Some(text) => {
                    ui.label(self.plain(text));
                }
                None => self.dash(ui, "Not available"),
            },
            Col::Locks => {
                if p.lock_count == 0 {
                    self.dash(ui, "No kernel locks");
                } else {
                    ui.label(self.plain(p.lock_count.to_string()).strong());
                }
            }
        }
    }

    fn name_cell(&self, ui: &mut Ui) -> bool {
        let p = self.process;
        let mut toggled = false;
        ui.spacing_mut().item_spacing.x = 4.0;
        if self.tree {
            ui.add_space(14.0 * self.tree_row.depth.min(12) as f32);
            let sense = if self.tree_row.has_children { Sense::click() } else { Sense::hover() };
            let (rect, response) = ui.allocate_exact_size(Vec2::splat(14.0), sense);
            if self.tree_row.has_children {
                let c = rect.center();
                let points = if self.tree_row.collapsed {
                    vec![Pos2::new(c.x - 2.5, c.y - 4.0), Pos2::new(c.x - 2.5, c.y + 4.0), Pos2::new(c.x + 3.5, c.y)]
                } else {
                    vec![Pos2::new(c.x - 4.0, c.y - 2.5), Pos2::new(c.x + 4.0, c.y - 2.5), Pos2::new(c.x, c.y + 3.5)]
                };
                ui.painter().add(Shape::convex_polygon(points, self.colors.muted, Stroke::NONE));
                toggled = response.on_hover_cursor(egui::CursorIcon::PointingHand).clicked();
            }
        }
        let tip = if p.cmdline.is_empty() { p.name.clone() } else { p.cmdline.clone() };
        ui.add(egui::Label::new(self.plain(&p.name)).truncate()).on_hover_text(tip);
        if self.badge {
            if let Some(badge) = table::state_badge(p.state_code) {
                let (fill, text) = badge_colors(p.state_code, self.colors);
                ui.label(RichText::new(badge).size(11.0).color(text).background_color(fill)).on_hover_text(table::state_hover(p.state_code));
            }
        }
        if self.tree && self.tree_row.collapsed {
            ui.label(RichText::new(format!("Σ {}", format_cpu(self.tree_row.subtree_cpu))).size(12.0).color(self.colors.muted))
                .on_hover_text("CPU of this process and everything below it");
        }
        toggled
    }
}

/// The most holder cards drawn for one dropped path.
const MAX_HOLDER_CARDS: usize = 60;

/// Memory that grew by this much in the last minute is drawn in the warning colour.
const GROWTH_WARN_KIB: i64 = 200 * 1024;

/// Disk traffic from this much per second is drawn in the warning colour.
const HEAVY_DISK_BPS: f64 = 40_000_000.0;

fn badge_colors(code: char, colors: &Palette) -> (Color32, Color32) {
    match code {
        'Z' => (colors.bad_fill, colors.bad_text),
        'D' => (colors.wait_fill, colors.wait_text),
        _ => (colors.other_fill, colors.other_text),
    }
}

fn header_col(header: &mut egui_extras::TableRow<'_, '_>, app: &mut ProcessApp, col: Col) {
    header.col(|ui| {
        let colors = palette();
        let active = app.sort.col == col;
        let color = if active { colors.accent } else { colors.text };
        let numeric = col.numeric();
        let label = |ui: &mut Ui| ui.add(egui::Label::new(RichText::new(col.label()).strong().color(color)).sense(Sense::click()));
        let response = if numeric { ui.with_layout(Layout::right_to_left(Align::Center), label).inner } else { label(ui) };
        if active {
            // Painted, not a text arrow: the bundled fonts have no glyph for it.
            let x = if numeric { response.rect.left() - 9.0 } else { response.rect.right() + 9.0 };
            let c = Pos2::new(x, response.rect.center().y);
            let points = if app.sort.ascending {
                vec![Pos2::new(c.x - 4.0, c.y + 2.5), Pos2::new(c.x + 4.0, c.y + 2.5), Pos2::new(c.x, c.y - 3.0)]
            } else {
                vec![Pos2::new(c.x - 4.0, c.y - 2.5), Pos2::new(c.x + 4.0, c.y - 2.5), Pos2::new(c.x, c.y + 3.0)]
            };
            ui.painter().add(egui::Shape::convex_polygon(points, color, Stroke::NONE));
        }
        if response.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
            app.toggle_sort(col);
        }
    });
}

fn state_color(code: char, colors: &Palette) -> Color32 {
    match code {
        'R' => colors.ok,
        'D' => colors.warn,
        'Z' | 'T' | 't' => colors.block,
        _ => colors.text,
    }
}

/// Right pane: a tab strip (Process | File) over the chosen view.
fn detail_pane(ui: &mut Ui, app: &mut ProcessApp, colors: &Palette) {
    let file_dot = match &app.drop {
        DropState::Idle => None,
        DropState::Ready { reports, index } => {
            Some(severity_text(reports.get(*index).map(|r| r.verdict.severity).unwrap_or(Severity::Info), colors))
        }
        DropState::Failed(_) => Some(colors.block),
        DropState::Checking { .. } => Some(colors.info),
    };
    let lock_count = app.selected.map_or(0, |pid| app.sample.locks.iter().filter(|lock| lock.pid == pid).count());
    let locks_label = if app.selected.is_some() { format!("Locks {lock_count}") } else { "Locks".to_string() };
    if app.pane == Pane::Marked {
        marks::marked_tabs(ui, app, colors);
        ui.separator();
        marks::marked_pane(ui, app, colors);
        return;
    }
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        if tab(ui, "Process", app.pane == Pane::Process, None, colors).clicked() {
            app.pane = Pane::Process;
        }
        let files = |app: &ProcessApp, which: FileTab| app.pane == Pane::Files && app.file_tab == which;
        if tab(ui, "Open", files(app, FileTab::Open), None, colors).on_hover_text("Open files of the selected process").clicked() {
            app.pane = Pane::Files;
            app.file_tab = FileTab::Open;
        }
        if tab(ui, &locks_label, files(app, FileTab::Locks), None, colors).on_hover_text("Kernel locks held by the selected process").clicked() {
            app.pane = Pane::Files;
            app.file_tab = FileTab::Locks;
        }
        if tab(ui, "Mapped", files(app, FileTab::Mapped), None, colors).on_hover_text("Mapped files of the selected process").clicked() {
            app.pane = Pane::Files;
            app.file_tab = FileTab::Mapped;
        }
        if tab(ui, "File", app.pane == Pane::File, file_dot, colors).on_hover_text("Check who holds a file").clicked() {
            app.pane = Pane::File;
        }
    });
    ui.separator();
    match app.pane {
        Pane::Process => process_pane(ui, app, colors),
        Pane::Files => files_pane(ui, app, colors),
        Pane::File => file_pane(ui, app, colors),
        Pane::Marked => {}
    }
}

fn tab(ui: &mut Ui, label: &str, selected: bool, dot: Option<Color32>, colors: &Palette) -> egui::Response {
    let color = if selected { colors.text } else { colors.muted };
    let galley = ui.painter().layout_no_wrap(label.to_string(), FontId::proportional(14.5), color);
    let dot_w = if dot.is_some() { 16.0 } else { 0.0 };
    let (rect, response) = ui.allocate_exact_size(Vec2::new(galley.size().x + 20.0 + dot_w, 34.0), Sense::click());
    let text_pos = Pos2::new(rect.left() + 10.0, rect.center().y - galley.size().y / 2.0);
    let text_right = text_pos.x + galley.size().x;
    ui.painter().galley(text_pos, galley, color);
    if let Some(dot) = dot {
        ui.painter().circle_filled(Pos2::new(text_right + 10.0, rect.center().y), 4.0, dot);
    }
    if selected {
        let underline = Rect::from_min_max(Pos2::new(rect.left() + 4.0, rect.bottom() - 2.0), Pos2::new(rect.right() - 4.0, rect.bottom()));
        ui.painter().rect_filled(underline, CornerRadius::ZERO, colors.accent);
    }
    response
}

fn process_pane(ui: &mut Ui, app: &mut ProcessApp, colors: &Palette) {
    let Some(pid) = app.selected else {
        pane_message(ui, colors, "Select a process to see who runs it and which files it holds.");
        return;
    };
    let Some(process) = app.sample.processes.iter().find(|p| p.pid == pid).cloned() else {
        pane_message(ui, colors, "That process ended.");
        return;
    };
    // The End action stays pinned to the bottom of the pane.
    Panel::bottom("pane-end")
        .show_separator_line(true)
        .frame(Frame::new().fill(colors.bg).inner_margin(Margin::same(12)))
        .show(ui, |ui| end_controls(ui, app, &process, colors));

    let parent = app.sample.processes.iter().find(|p| process.ppid != 0 && p.pid == process.ppid && !app.gone_at.contains_key(&p.pid)).map(|p| (p.name.clone(), p.pid));
    let service = app.files.as_ref().filter(|f| f.pid == pid).and_then(|f| f.service.clone());
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let mut go_to_parent = None;
    let series = app.proc_history.series(pid);
    let chain = table::ancestry(&app.sample.processes, pid);
    let unit_sentence = service.as_deref().map(|u| table::classify_unit(u).sentence());
    let port_lines: Vec<String> = process.ports.as_ref().map(|l| ports::port_lines(l).iter().map(ports::PortLine::describe).collect()).unwrap_or_default();
    let history_now = Instant::now();
    // The file lists have their own tabs now, so the facts may use the whole pane (they scroll when long).
    let facts_cap = ui.available_height().max(200.0);
    ScrollArea::vertical().id_salt("facts").max_height(facts_cap).auto_shrink([false, true]).show(ui, |ui| {
    Frame::new().inner_margin(Margin::symmetric(14, 10)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(RichText::new(&process.name).strong().size(18.0));
            ui.label(RichText::new(format!("pid {}", process.pid)).monospace().color(colors.muted));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| copy_text::copy_button(ui, app, || copy_text::process_text(&process, now)));
        });
        if process.ruid != process.euid {
            ui.label(RichText::new(format!("Effective user {}", process.effective_user)).color(colors.warn));
        }
        if !process.cmdline.is_empty() {
            ui.add_space(4.0);
            ScrollArea::vertical().id_salt("cmdline").max_height(64.0).auto_shrink([false, true]).show(ui, |ui| {
                ui.label(RichText::new(&process.cmdline).monospace().size(12.5));
            });
        }
        ui.add_space(4.0);
        let muted = |text: String| RichText::new(text).color(colors.muted);
        egui::Grid::new("process-facts").num_columns(2).spacing([12.0, 4.0]).show(ui, |ui| {
            ui.label(muted("User".into()));
            ui.label(format!("{} · {} · {} thread{}", process.user, process.state, process.threads, if process.threads == 1 { "" } else { "s" }));
            ui.end_row();
            if let Some(at) = process.started {
                ui.label(muted("Started".into()));
                ui.horizontal(|ui| {
                    ui.label(format!("{} ago", process.age));
                    ui.label(muted(format!("· {}", table::format_started(at, now))));
                });
                ui.end_row();
            }
            ui.label(muted("Parent".into()));
            ui.horizontal(|ui| match &parent {
                Some((name, ppid)) => {
                    ui.label(format!("{name} {ppid}"));
                    if ui.link("Show").clicked() {
                        go_to_parent = Some(*ppid);
                    }
                }
                None => {
                    ui.label(muted(if process.ppid == 0 { "none".into() } else { process.ppid.to_string() }));
                }
            });
            ui.end_row();
            if let Some(service) = &service {
                ui.label(muted("Service".into()));
                ui.add(egui::Label::new(service.as_str()).truncate()).on_hover_text(service);
                ui.end_row();
            }
            match &process.ports {
                None if process.other_netns => {
                    ui.label(muted("Listening".into()));
                    ui.label(muted("other network namespace".into())).on_hover_text("This process runs in a container's network: its ports are not visible from here");
                    ui.end_row();
                }
                None => {
                    ui.label(muted("Listening".into()));
                    ui.label(muted("not readable".into())).on_hover_text("Its sockets cannot be read from this account (another user's or a protected process)");
                    ui.end_row();
                }
                Some(list) if list.is_empty() => {
                    ui.label(muted("Listening".into()));
                    ui.label(muted("no ports".into()));
                    ui.end_row();
                }
                Some(_) => {
                    // One grid row per port, so the label stays level with the first line.
                    for (n, line) in port_lines.iter().take(6).enumerate() {
                        ui.label(muted(if n == 0 { "Listening".into() } else { String::new() }));
                        ui.label(line);
                        ui.end_row();
                    }
                    if port_lines.len() > 6 {
                        ui.label("");
                        ui.label(muted(format!("and {} more", port_lines.len() - 6)));
                        ui.end_row();
                    }
                }
            }
            ui.label(muted("CPU".into()));
            ui.horizontal(|ui| {
                ui.label(format_cpu(process.cpu_pct));
                if let Some(peak) = app.proc_history.peak(pid, history_now) {
                    ui.label(muted(format!("· peak {}", format_cpu(peak.cpu)))).on_hover_text(format!("Busiest moment in the last minute: {}", history::format_ago(peak.ago)));
                }
                if series.iter().filter(|p| p.cpu.is_some()).count() >= 2 {
                    let cpu: Vec<(f32, f32)> = series.iter().filter_map(|p| p.cpu.map(|c| (history_now.saturating_duration_since(p.at).as_secs_f32(), c))).collect();
                    let top = cpu.iter().map(|p| p.1).fold(0.0f32, f32::max);
                    sparkline(ui, &cpu, 0.0, top.max(5.0), colors.accent, colors);
                }
            });
            ui.end_row();
            ui.label(muted("Memory".into()));
            ui.horizontal(|ui| {
                ui.label(format_kib(process.rss_kib));
                if let Some(change) = app.proc_history.memory_change(pid) {
                    ui.label(muted(format!("· {}", history::format_change(change)))).on_hover_text("Change over the last minute (or since the window started watching)");
                }
                if series.len() >= 2 {
                    let mem: Vec<(f32, f32)> = series.iter().map(|p| (history_now.saturating_duration_since(p.at).as_secs_f32(), p.rss_kib as f32)).collect();
                    let low = mem.iter().map(|p| p.1).fold(f32::MAX, f32::min);
                    let high = mem.iter().map(|p| p.1).fold(0.0f32, f32::max);
                    sparkline(ui, &mem, low, high.max(low + 1.0), colors.info, colors);
                }
            });
            ui.end_row();
            ui.label(muted("GPU".into()));
            match table::format_gpu(process.gpu_pct) {
                Some(text) => ui.label(RichText::new(text).color(colors.gpu)),
                None => ui.label(muted("not measured".into())),
            };
            ui.end_row();
            ui.label(muted("Disk".into()));
            match (table::format_disk(process.disk_read_bps), table::format_disk(process.disk_write_bps)) {
                (Some(read), Some(write)) => {
                    ui.label(format!("read {read} · write {write}"));
                }
                _ => {
                    ui.label(muted("not readable".into())).on_hover_text("Another user's process (needs root), or not measured yet");
                }
            }
            ui.end_row();
        });
        ui.add_space(2.0);
        egui::CollapsingHeader::new(RichText::new("Why is this running").color(colors.muted)).default_open(false).show(ui, |ui| {
            if let Some(sentence) = &unit_sentence {
                ui.label(sentence);
            }
            if chain.is_empty() {
                ui.label(muted("Nothing above it: it is the first process, or its parent is hidden.".into()));
            } else {
                ui.label(muted(format!("Started {} ago by:", process.age)));
                ui.horizontal_wrapped(|ui| {
                    for (n, (ancestor, name)) in chain.iter().take(8).enumerate() {
                        if n > 0 {
                            ui.label(muted("<".into()));
                        }
                        if ui.link(format!("{name} {ancestor}")).clicked() {
                            go_to_parent = Some(*ancestor);
                        }
                    }
                });
            }
            if !process.cmdline.is_empty() {
                ui.label(muted("Command line is above; the first word is what was run.".into()));
            }
        });
    });
    });
    if let Some(ppid) = go_to_parent {
        app.select(ppid);
        app.scroll_to_pid = Some(ppid);
    }
}

/// A small line graph of the last minute. `points` are (seconds ago, value); the right edge is now.
fn sparkline(ui: &mut Ui, points: &[(f32, f32)], low: f32, high: f32, color: Color32, colors: &Palette) {
    let (rect, response) = ui.allocate_exact_size(Vec2::new(110.0, 20.0), Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, CornerRadius::same(4), colors.well);
    let window = history::WINDOW.as_secs_f32();
    let span = (high - low).max(f32::EPSILON);
    let inner = rect.shrink2(Vec2::new(3.0, 4.0));
    let line: Vec<Pos2> = points
        .iter()
        .map(|(ago, value)| {
            let x = inner.right() - (ago / window).clamp(0.0, 1.0) * inner.width();
            let y = inner.bottom() - ((value - low) / span).clamp(0.0, 1.0) * inner.height();
            Pos2::new(x, y)
        })
        .collect();
    if line.len() >= 2 {
        painter.add(Shape::line(line, Stroke::new(1.5, color)));
    }
    response.on_hover_text("The last minute, oldest on the left");
}

/// A line above the table when the search is a port number: who is on it, or that nobody is.
fn port_notice(ui: &mut Ui, app: &ProcessApp, colors: &Palette) {
    let Some(text) = app.port_notice() else { return };
    Frame::new()
        .fill(colors.well)
        .stroke(Stroke::new(1.0, colors.line))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(10, 6))
        .outer_margin(Margin::symmetric(0, 6))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(text).size(13.0).color(colors.text));
        });
}

/// "Showing: User devbox" with a way back to everything.
fn scope_strip(ui: &mut Ui, app: &mut ProcessApp, colors: &Palette) {
    let Some(scope) = app.scope.clone() else { return };
    let mut clear = false;
    Frame::new()
        .fill(colors.well)
        .stroke(Stroke::new(1.0, colors.accent))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(10, 6))
        .outer_margin(Margin::symmetric(0, 6))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("Showing only: {}", scope.label())).size(13.0).color(colors.text));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.link("Show all processes").clicked() {
                        clear = true;
                    }
                });
            });
        });
    if clear {
        app.scope = None;
    }
}

fn pane_message(ui: &mut Ui, colors: &Palette, text: &str) {
    Frame::new().inner_margin(Margin::same(14)).show(ui, |ui| {
        ui.label(text);
        ui.add_space(6.0);
        ui.label(RichText::new("Or check a file with the box below: paste its path and press Enter.").color(colors.muted));
    });
}

fn end_controls(ui: &mut Ui, app: &mut ProcessApp, process: &ProcessInfo, colors: &Palette) {
    let confirming = app.confirm_end.is_some_and(|(pid, at)| pid == process.pid && at.elapsed() < Duration::from_secs(5));
    if !confirming {
        let button = egui::Button::new(RichText::new("End process").color(Color32::WHITE)).fill(colors.danger);
        if ui.add(button).on_hover_text("Sends SIGTERM. The process is asked to quit.").clicked() {
            app.confirm_end = Some((process.pid, Instant::now()));
            ui.ctx().request_repaint();
        }
        return;
    }
    ui.label(format!("End {}? It will be asked to quit.", process.name));
    ui.horizontal(|ui| {
        let button = egui::Button::new(RichText::new("Confirm end").color(Color32::WHITE)).fill(colors.danger);
        if ui.add(button).clicked() {
            match scan::stop_process(process.pid, process.ruid) {
                Ok(()) => app.notice = Some((format!("Asked {} to quit.", process.name), Instant::now())),
                Err(err) => app.notice = Some((err, Instant::now())),
            }
            app.confirm_end = None;
            ui.ctx().request_repaint();
        }
        if ui.button("Cancel").clicked() {
            app.confirm_end = None;
            ui.ctx().request_repaint();
        }
    });
}

/// The Open / Locks / Mapped tabs of the selected process: one list, chosen by the tab strip above.
fn files_pane(ui: &mut Ui, app: &mut ProcessApp, colors: &Palette) {
    let Some(pid) = app.selected else {
        pane_message(ui, colors, "Select a process to see which files it holds.");
        return;
    };
    if !app.sample.processes.iter().any(|p| p.pid == pid) {
        pane_message(ui, colors, "That process ended.");
        return;
    }
    let locks: Vec<KernelLock> = app.sample.locks.iter().filter(|lock| lock.pid == pid).cloned().collect();
    let heading = match app.file_tab {
        FileTab::Open => "Open files",
        FileTab::Locks => "Kernel locks",
        FileTab::Mapped => "Mapped files",
    };
    let name = app.sample.processes.iter().find(|p| p.pid == pid).map(|p| p.name.clone()).unwrap_or_default();
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        ui.add_space(14.0);
        ui.label(RichText::new(heading).strong());
        ui.label(RichText::new(format!("of {name} {pid}")).color(colors.muted));
    });
    ScrollArea::vertical().id_salt("detail-scroll").auto_shrink([false, false]).show(ui, |ui| {
        Frame::new().inner_margin(Margin::symmetric(14, 4)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            match app.file_tab {
                FileTab::Open => open_files(ui, app, colors),
                FileTab::Locks => lock_list(ui, &locks, colors),
                FileTab::Mapped => mapped_files(ui, app, colors),
            }
        });
    });
}

fn open_files(ui: &mut Ui, app: &ProcessApp, colors: &Palette) {
    let Some(files) = &app.files else {
        ui.label(RichText::new("Reading open files…").color(colors.muted));
        return;
    };
    if let Some(err) = &files.error {
        ui.label(RichText::new(err).color(colors.warn));
    }
    if files.open.is_empty() && files.error.is_none() {
        ui.label("No regular files are open. Sockets and pipes are hidden.");
        return;
    }
    for file in &files.open {
        let gone = if file.deleted { "  ·  name deleted" } else { "" };
        ui.label(RichText::new(format!("fd {}   {}{gone}", file.fd, file.access.label())).color(colors.muted).size(12.0));
        ui.label(RichText::new(&file.path).monospace());
        ui.add_space(4.0);
    }
}

fn lock_list(ui: &mut Ui, locks: &[KernelLock], colors: &Palette) {
    if locks.is_empty() {
        ui.label("This process holds no kernel lock.");
        return;
    }
    ui.label(RichText::new("Advisory locks only affect programs that also use locks. They do not by themselves stop a delete.").color(colors.muted).size(12.0));
    ui.add_space(6.0);
    for lock in locks {
        ui.label(RichText::new(format!("{} {} {} · {}", lock.kind, lock.force_label(), lock.mode.to_lowercase(), lock.range_label())).strong());
        ui.label(RichText::new(format!("inode {} on device {:x}:{:x}", lock.inode, lock.major, lock.minor)).monospace().color(colors.muted).size(12.0));
        ui.add_space(4.0);
    }
}

fn mapped_files(ui: &mut Ui, app: &ProcessApp, colors: &Palette) {
    let Some(files) = &app.files else {
        ui.label(RichText::new("Reading mapped files…").color(colors.muted));
        return;
    };
    if files.mapped.is_empty() {
        ui.label("No files are mapped, or the map is not visible.");
        return;
    }
    ui.label(RichText::new(format!("{} files mapped into this process", files.mapped.len())).color(colors.muted));
    ui.add_space(4.0);
    for mapped in &files.mapped {
        ui.label(RichText::new(format!("{}   {}", mapped.perms, mapped.path)).monospace().size(12.0));
    }
}

enum Band {
    Idle,
    Checking(Vec<String>),
    Failed(String),
    Ready(Severity, String),
}

fn band_of(state: &DropState) -> Band {
    match state {
        DropState::Idle => Band::Idle,
        DropState::Checking { names } => Band::Checking(names.clone()),
        DropState::Failed(err) => Band::Failed(err.clone()),
        DropState::Ready { reports, index } => match reports.get(*index) {
            Some(report) => Band::Ready(report.verdict.severity, report.target.display.clone()),
            None => Band::Idle,
        },
    }
}

fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Clear => "CLEAR",
        Severity::Info => "INFO",
        Severity::Warn => "WARNING",
        Severity::Block => "BLOCKED",
    }
}

/// Full answer for the dropped path, shown in the right pane.
fn file_pane(ui: &mut Ui, app: &mut ProcessApp, colors: &Palette) {
    match band_of(&app.drop) {
        Band::Idle => pane_message(ui, colors, "Paste or type a path in the box below to see who has it open, who locked it, and whether you can change or delete it."),
        Band::Checking(names) => {
            Frame::new().inner_margin(Margin::same(14)).show(ui, |ui| {
                ui.label(RichText::new("Checking who holds this…").strong());
                ui.label(RichText::new(names.join(", ")).monospace().color(colors.muted));
            });
        }
        Band::Failed(err) => {
            Frame::new().inner_margin(Margin::same(14)).show(ui, |ui| {
                ui.label(RichText::new(err).color(colors.block));
            });
        }
        Band::Ready(..) => {
            ScrollArea::vertical().id_salt("file-pane").auto_shrink([false, false]).show(ui, |ui| {
                Frame::new().inner_margin(Margin::same(12)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    report_view(ui, app, colors);
                });
            });
        }
    }
}

fn report_view(ui: &mut Ui, app: &mut ProcessApp, colors: &Palette) {
    let Some(report) = chosen_report(ui, app) else { return };
    let mut clear = false;
    ui.allocate_ui_with_layout(Vec2::new(ui.available_width(), 24.0), Layout::right_to_left(Align::Center), |ui| {
        if ui.small_button("Clear").clicked() {
            clear = true;
        }
        if ui.small_button("Copy path").clicked() {
            ui.ctx().copy_text(report.target.display.clone());
        }
        copy_text::copy_button(ui, app, || copy_text::report_text(&report, copy_text::now_secs()));
        ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
            let kind = match (&report.target.mount, report.target.is_dir) {
                (Some(mount), _) => format!("Drive · {}", mount.fstype),
                (None, true) => "Folder".to_string(),
                (None, false) => "File".to_string(),
            };
            ui.label(RichText::new(kind).size(12.0).color(colors.muted));
            let name = std::path::Path::new(&report.target.display)
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| report.target.display.clone());
            ui.add(egui::Label::new(RichText::new(name).monospace()).truncate())
                .on_hover_text(&report.target.display);
        });
    });
    if clear {
        app.clear_check();
        return;
    }
    if let Some(at) = app.checked_at {
        ui.horizontal(|ui| {
            ui.label(RichText::new(format!("Checked {}", locks_view::age_text(at.elapsed()))).size(12.0).color(colors.muted));
            if ui.link("Re-check").clicked() {
                app.recheck();
            }
            ui.label(RichText::new("F5").size(12.0).color(colors.muted));
            if !app.live {
                ui.label(RichText::new("· paused: not re-checked automatically").size(12.0).color(colors.warn));
            }
        });
    }
    if let Some(note) = &app.changed_note {
        Frame::new()
            .fill(colors.sev_info)
            .stroke(Stroke::new(1.0, colors.info))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::symmetric(10, 6))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new(note).size(12.5));
            });
    }
    ui.add_space(4.0);
    verdict_card(ui, &report.verdict, colors);
    space_view::steps_card(ui, app, &report.steps, colors);
    ui.add_space(8.0);
    let noun = if report.holders.len() == 1 { "holder" } else { "holders" };
    ui.label(RichText::new(format!("{} {noun}", report.holders.len())).size(12.0).color(colors.muted));
    if report.hidden_processes > 0 && report.holders.is_empty() {
        ui.label(RichText::new("Run as root for a complete answer.").color(colors.warn));
    }

    let mut jump: Option<i32> = None;
    // Hundreds of cards on a busy drive would make every frame slow: show the first ones.
    for holder in report.holders.iter().take(MAX_HOLDER_CARDS) {
        if holder_card(ui, holder, colors, report.target.mount.is_some()) {
            jump = Some(holder.pid);
        }
    }
    if report.holders.len() > MAX_HOLDER_CARDS {
        ui.label(RichText::new(format!("and {} more holders not shown", report.holders.len() - MAX_HOLDER_CARDS)).color(colors.muted));
    }
    if let Some(pid) = jump {
        let locked = report.holders.iter().any(|h| h.pid == pid && matches!(h.kind, crate::model::HoldKind::KernelLock { .. }));
        app.show_view(View::Processes);
        app.scroll_to_pid = Some(pid);
        app.select(pid);
        app.file_tab = if locked { FileTab::Locks } else { FileTab::Open };
        app.pane = Pane::Files;
    }
}

fn verdict_card(ui: &mut Ui, verdict: &Verdict, colors: &Palette) {
    let accent = severity_text(verdict.severity, colors);
    let response = Frame::new()
        .fill(severity_fill(verdict.severity, colors))
        .stroke(Stroke::new(1.0, colors.line))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin { left: 18, right: 12, top: 10, bottom: 10 })
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(severity_label(verdict.severity)).size(11.0).strong().color(accent));
            ui.label(RichText::new(&verdict.title).size(16.0).strong().color(accent));
            for line in &verdict.lines {
                ui.label(RichText::new(line).size(13.0));
            }
        });
    let rect = response.response.rect;
    let bar = Rect::from_min_max(rect.left_top(), Pos2::new(rect.left() + 5.0, rect.bottom()));
    ui.painter().rect_filled(bar, CornerRadius { nw: 8, sw: 8, ne: 0, se: 0 }, accent);
}

/// One holder: who, how, and the effect. Returns true when "Show process" was clicked.
fn holder_card(ui: &mut Ui, holder: &Holder, colors: &Palette, drive: bool) -> bool {
    let mut jump = false;
    Frame::new()
        .fill(colors.bg)
        .stroke(Stroke::new(1.0, colors.line))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(11, 9))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.allocate_ui_with_layout(Vec2::new(ui.available_width(), 24.0), Layout::right_to_left(Align::Center), |ui| {
                if ui.small_button("Show process").clicked() {
                    jump = true;
                }
                ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                    ui.add(egui::Label::new(RichText::new(&holder.process).strong()).truncate());
                    ui.label(RichText::new(format!("pid {}", holder.pid)).monospace().color(colors.muted));
                    ui.label(RichText::new(format!("· {}", holder.user)).color(colors.muted));
                });
            });
            ui.label(holder.kind.summary());
            let effect = if drive && !matches!(holder.kind, crate::model::HoldKind::KernelLock { .. }) { "keeps the drive from unmounting" } else { holder.kind.effect() };
            ui.label(RichText::new(effect).size(12.0).color(colors.muted));
        });
    jump
}

fn chosen_report(ui: &mut Ui, app: &mut ProcessApp) -> Option<FileReport> {
    let DropState::Ready { reports, index } = &mut app.drop else { return None };
    if reports.len() > 1 {
        ui.horizontal_wrapped(|ui| {
            ui.label("Dropped");
            for (i, report) in reports.iter().enumerate() {
                let name = std::path::Path::new(&report.target.display)
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| report.target.display.clone());
                if ui.selectable_label(*index == i, name).clicked() {
                    *index = i;
                }
            }
        });
    }
    reports.get(*index).cloned()
}

fn severity_fill(severity: Severity, colors: &Palette) -> Color32 {
    match severity {
        Severity::Clear => colors.sev_clear,
        Severity::Info => colors.sev_info,
        Severity::Warn => colors.sev_warn,
        Severity::Block => colors.sev_block,
    }
}

fn severity_text(severity: Severity, colors: &Palette) -> Color32 {
    match severity {
        Severity::Clear => colors.ok,
        Severity::Info => colors.info,
        Severity::Warn => colors.warn,
        Severity::Block => colors.block,
    }
}

impl ProcessApp {
    fn paint_drop_hover(&self, ctx: &Context) {
        let hovering = ctx.input(|i| !i.raw.hovered_files.is_empty());
        if !hovering {
            return;
        }
        let painter = ctx.layer_painter(LayerId::new(Order::Foreground, Id::unique("drop-hover")));
        let rect = ctx.content_rect().shrink(10.0);
        let colors = palette();
        painter.rect_filled(rect, CornerRadius::same(12), colors.drop_tint);
        painter.rect_stroke(rect, CornerRadius::same(12), Stroke::new(2.0, colors.accent), StrokeKind::Inside);
        painter.text(
            rect.center(),
            Align2::CENTER_CENTER,
            "Drop to see who is holding this file",
            FontId::proportional(22.0),
            colors.text,
        );
    }
}

/// The window's application id. On Wayland the desktop shell finds the icon by matching this
/// to the desktop file (`lockscope.desktop`, `StartupWMClass`, `Icon`), so all four must agree.
pub const APP_ID: &str = "lockscope";

const ICON_PNG: &[u8] = include_bytes!("../assets/lockscope-256.png");

/// The icon as pixels, for platforms where the app sets it (X11). A broken image is not fatal.
fn window_icon() -> Option<egui::IconData> {
    eframe::icon_data::from_png_bytes(ICON_PNG).ok()
}

pub fn viewport() -> egui::ViewportBuilder {
    let builder = egui::ViewportBuilder::default().with_app_id(APP_ID);
    let builder = match window_icon() {
        Some(icon) => builder.with_icon(icon),
        None => builder,
    };
    // The size the window had when it was last used; the first run opens at the default.
    let (width, height, maximized) = match crate::settings::WindowState::load() {
        Some(w) => (w.width as f32, w.height as f32, w.maximized),
        None => (1180.0, 760.0, false),
    };
    let builder = builder.with_title("Lockscope").with_inner_size([width, height]).with_min_inner_size([960.0, 600.0]).with_drag_and_drop(true);
    // Only asked for when it was maximized: asking for "not maximized" is not the same as saying nothing.
    if maximized {
        builder.with_maximized(true)
    } else {
        builder
    }
}

// ------------------------------------------------------------------ Performance view

struct Series<'a> {
    name: &'a str,
    values: &'a VecDeque<Option<f32>>,
    color: Color32,
}

/// Five cards: CPU across the top, then Memory | GPU and Disk | Network. Geometry follows
/// design/performance-mock.html: rows 1.15 : 1 : 1, or a short CPU row in a small window.
fn performance_view(ui: &mut Ui, app: &ProcessApp, colors: &Palette) {
    let area = ui.available_rect_before_wrap();
    let gap = 10.0;
    let compact = area.height() < 520.0;
    let cpu_h = if compact { 124.0 } else { (area.height() - 2.0 * gap) * 1.15 / 3.15 };
    let row_h = (area.height() - cpu_h - 2.0 * gap) / 2.0;
    let half = (area.width() - gap) / 2.0;
    let rect_at = |col: usize, row: usize, w: f32, h: f32| {
        let x = area.left() + col as f32 * (half + gap);
        let y = area.top() + if row == 0 { 0.0 } else { cpu_h + gap + (row - 1) as f32 * (row_h + gap) };
        Rect::from_min_size(Pos2::new(x, y), Vec2::new(w, h))
    };
    ui.allocate_rect(area, Sense::hover());
    card(ui, rect_at(0, 0, area.width(), cpu_h), colors, |ui| cpu_card(ui, app, colors, !compact));
    card(ui, rect_at(0, 1, half, row_h), colors, |ui| memory_card(ui, app, colors));
    card(ui, rect_at(1, 1, half, row_h), colors, |ui| gpu_card(ui, app, colors));
    card(ui, rect_at(0, 2, half, row_h), colors, |ui| disk_card(ui, app, colors));
    card(ui, rect_at(1, 2, half, row_h), colors, |ui| network_card(ui, app, colors));
}

fn card(ui: &mut Ui, rect: Rect, colors: &Palette, add: impl FnOnce(&mut Ui)) {
    ui.painter().rect_filled(rect, CornerRadius::same(10), colors.panel);
    ui.painter().rect_stroke(rect, CornerRadius::same(10), Stroke::new(1.0, colors.line), StrokeKind::Inside);
    let inner = rect.shrink2(Vec2::new(14.0, 10.0));
    let mut child = ui.new_child(UiBuilder::new().max_rect(inner).layout(Layout::top_down(Align::Min)));
    child.set_clip_rect(inner.expand(2.0));
    child.spacing_mut().item_spacing.y = 2.0;
    add(&mut child);
}

/// Title on the left, legend entries on the right. A swatch is drawn only for entries with a colour.
fn card_header(ui: &mut Ui, title: &str, legend: &[(Option<Color32>, String)], colors: &Palette) {
    ui.allocate_ui_with_layout(Vec2::new(ui.available_width(), 18.0), Layout::right_to_left(Align::Center), |ui| {
        for (swatch, text) in legend.iter().rev() {
            ui.label(RichText::new(text).size(12.0).color(colors.muted));
            if let Some(color) = swatch {
                let (rect, _) = ui.allocate_exact_size(Vec2::new(14.0, 12.0), Sense::hover());
                ui.painter().rect_filled(Rect::from_center_size(rect.center(), Vec2::new(14.0, 3.0)), CornerRadius::same(2), *color);
            }
            ui.add_space(6.0);
        }
        ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
            ui.add(egui::Label::new(RichText::new(title).size(13.0).strong().color(colors.muted)).truncate());
        });
    });
}

fn big_line(ui: &mut Ui, big: &str, small: &str, colors: &Palette) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(big).size(26.0).strong());
        ui.add(egui::Label::new(RichText::new(small).size(13.0).color(colors.muted)).truncate());
    });
}

/// What an empty graph says: paused, still waiting for the first sample, or the source does not exist.
fn empty_message(samples_arrived: bool, source_exists: bool, paused: bool) -> &'static str {
    if samples_arrived && !source_exists {
        "Not available on this machine"
    } else if !samples_arrived && paused {
        "Paused. Turn Live on or press Refresh."
    } else {
        "Collecting…"
    }
}

fn nothing_yet(app: &ProcessApp, available: bool) -> &'static str {
    empty_message(app.metrics_ready, available, !app.live)
}

fn cpu_card(ui: &mut Ui, app: &ProcessApp, colors: &Palette, per_core: bool) {
    let cpu = app.metrics.cpu.as_ref();
    let cores = cpu.map(|c| c.per_core.len()).unwrap_or(0);
    let mut legend = Vec::new();
    if cores > 0 {
        legend.push((None, format!("{cores} cores")));
    }
    if let Some([a, b, c]) = app.metrics.load {
        legend.push((None, format!("Load {a:.2} · {b:.2} · {c:.2}")));
    }
    card_header(ui, "CPU", &legend, colors);
    let show_cores = per_core && ui.available_width() >= 760.0 && cores > 0;
    let height = ui.available_height();
    let graph_w = if show_cores { ui.available_width() - 316.0 } else { ui.available_width() };
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = 16.0;
        ui.allocate_ui_with_layout(Vec2::new(graph_w, height), Layout::top_down(Align::Min), |ui| {
            let (big, small) = match cpu {
                Some(c) => (
                    format!("{:.0}%", c.busy_pct),
                    format!("  user {:.0}% · system {:.0}% · iowait {:.0}%", c.user_pct, c.system_pct, c.iowait_pct),
                ),
                None => ("—".to_string(), String::new()),
            };
            big_line(ui, &big, &small, colors);
            let series = [Series { name: "CPU", values: &app.history.cpu, color: colors.accent }];
            graph(ui, &series, 100.0, "100%".into(), &|v| format!("{v:.0}%"), nothing_yet(app, cpu.is_some()), colors);
        });
        if show_cores {
            ui.allocate_ui_with_layout(Vec2::new(300.0, height), Layout::top_down(Align::Min), |ui| {
                ui.label(RichText::new("Per core, now").size(12.0).color(colors.muted));
                core_bars(ui, cpu.map(|c| c.per_core.as_slice()).unwrap_or(&[]), colors);
            });
        }
    });
}

fn core_bars(ui: &mut Ui, cores: &[f32], colors: &Palette) {
    let rect = ui.available_rect_before_wrap();
    let cols = ((cores.len() as f32 / 2.0).ceil() as usize).clamp(1, 16);
    let rows = cores.len().div_ceil(cols).max(1);
    let (gx, gy) = (6.0, 4.0);
    let cell_w = (rect.width() - gx * (cols as f32 - 1.0)) / cols as f32;
    let cell_h = ((rect.height() - 2.0 - gy * (rows as f32 - 1.0)) / rows as f32).clamp(4.0, 78.0);
    let total_h = cell_h * rows as f32 + gy * (rows as f32 - 1.0);
    // Never start above the area we were given, however many cores there are.
    let top = (rect.bottom() - total_h).max(rect.top());
    for (i, pct) in cores.iter().enumerate() {
        let (col, row) = (i % cols, i / cols);
        let min = Pos2::new(rect.left() + col as f32 * (cell_w + gx), top + row as f32 * (cell_h + gy));
        let cell = Rect::from_min_size(min, Vec2::new(cell_w, cell_h));
        ui.painter().rect_filled(cell, CornerRadius::same(5), colors.well);
        let fill_h = cell_h * (pct / 100.0).clamp(0.0, 1.0);
        let fill = Rect::from_min_max(Pos2::new(cell.left() + 1.0, cell.bottom() - fill_h), Pos2::new(cell.right() - 1.0, cell.bottom() - 1.0));
        ui.painter().rect_filled(fill, CornerRadius::same(4), colors.accent);
        ui.painter().rect_stroke(cell, CornerRadius::same(5), Stroke::new(1.0, colors.line), StrokeKind::Inside);
        if cell_h >= 22.0 && cell_w >= 14.0 {
            ui.painter().text(Pos2::new(cell.center().x, cell.top() + 2.0), Align2::CENTER_TOP, i.to_string(), FontId::proportional(10.0), colors.muted);
        }
    }
    ui.allocate_rect(rect, Sense::hover());
}

fn memory_card(ui: &mut Ui, app: &ProcessApp, colors: &Palette) {
    let mem = app.metrics.memory.as_ref();
    let mut legend = Vec::new();
    if let Some(m) = mem {
        legend.push((None, format!("Cached {}", format_gib(m.cached_kib))));
        if m.swap_total_kib > 0 {
            legend.push((None, format!("Swap {} / {}", format_gib(m.swap_used_kib()), format_gib(m.swap_total_kib))));
        }
    }
    card_header(ui, "Memory", &legend, colors);
    match mem {
        Some(m) => big_line(ui, &format_gib(m.used_kib()), &format!("of {} used · {:.0}%", format_gib(m.total_kib), m.used_pct()), colors),
        None => big_line(ui, "—", "", colors),
    }
    let series = [Series { name: "Memory used", values: &app.history.ram, color: colors.info }];
    graph(ui, &series, 100.0, "100%".into(), &|v| format!("{v:.0}%"), nothing_yet(app, mem.is_some()), colors);
}

fn capitalised(name: &str) -> String {
    let mut chars = name.chars();
    chars.next().map(|c| c.to_uppercase().collect::<String>() + chars.as_str()).unwrap_or_default()
}

fn gpu_card(ui: &mut Ui, app: &ProcessApp, colors: &Palette) {
    let gpu = app.metrics.gpu.as_ref();
    let title = match gpu {
        Some(g) if !g.driver.is_empty() => format!("GPU · {} {}", g.driver, g.pdev),
        _ => "GPU".to_string(),
    };
    let legend: Vec<(Option<Color32>, String)> = gpu
        .map(|g| g.engines.iter().filter(|e| e.1 >= 0.5).take(2).map(|(n, v)| (None, format!("{} {:.0}%", capitalised(n), v))).collect())
        .unwrap_or_default();
    card_header(ui, &title, &legend, colors);
    match gpu {
        Some(g) => big_line(ui, &format!("{:.0}%", g.busy_pct), "busy", colors),
        None => big_line(ui, "—", "", colors),
    }
    // A sample with no visible GPU client is a gap, not 0%: we cannot tell "idle" from "not reporting".
    let none_seen = app.metrics_ready && gpu.is_none();
    let empty = if none_seen { "No GPU use seen" } else { nothing_yet(app, true) };
    let note_h = 16.0;
    let series = [Series { name: "GPU busy", values: &app.history.gpu, color: colors.gpu }];
    let reserve = Vec2::new(ui.available_width(), (ui.available_height() - note_h).max(20.0));
    ui.allocate_ui_with_layout(reserve, Layout::top_down(Align::Min), |ui| {
        graph(ui, &series, 100.0, "100%".into(), &|v| format!("{v:.0}%"), empty, colors);
    });
    if app.metrics_ready {
        let partial = app.metrics.gpu_partial;
        let note = match (gpu.is_some(), partial) {
            (true, true) => Some(("Counts your processes only. Run as root to count every process.", colors.warn)),
            (false, true) => Some(("No GPU use in your processes. Run as root to check every process.", colors.warn)),
            (false, false) => Some(("No process we can read is using the GPU.", colors.muted)),
            (true, false) => None,
        };
        if let Some((text, color)) = note {
            ui.add(egui::Label::new(RichText::new(text).size(12.0).color(color)).truncate()).on_hover_text(text);
        }
    }
}

fn disk_card(ui: &mut Ui, app: &ProcessApp, colors: &Palette) {
    let disk = app.metrics.disk.as_ref();
    let title = disk.map(|d| format!("Disk · {}", d.names.join(", "))).unwrap_or_else(|| "Disk".into());
    let legend = disk
        .map(|d| vec![(Some(colors.accent), format!("Read {}", format_rate(d.read_bps))), (Some(colors.warn), format!("Write {}", format_rate(d.write_bps)))])
        .unwrap_or_default();
    card_header(ui, &title, &legend, colors);
    match disk {
        Some(d) => big_line(ui, &format_rate(d.read_bps + d.write_bps), &format!("total · busy {:.0}%", d.busy_pct), colors),
        None => big_line(ui, "—", "", colors),
    }
    let (r, w) = (&app.history.disk_read, &app.history.disk_write);
    rate_graph(ui, &[Series { name: "Read", values: r, color: colors.accent }, Series { name: "Write", values: w, color: colors.warn }], 1_000_000.0, nothing_yet(app, disk.is_some()), colors);
}

fn network_card(ui: &mut Ui, app: &ProcessApp, colors: &Palette) {
    let net = app.metrics.net.as_ref();
    let title = net.map(|n| format!("Network · {}", n.names.join(", "))).unwrap_or_else(|| "Network".into());
    let legend = net
        .map(|n| vec![(Some(colors.accent), format!("Down {}", format_rate(n.down_bps))), (Some(colors.warn), format!("Up {}", format_rate(n.up_bps)))])
        .unwrap_or_default();
    card_header(ui, &title, &legend, colors);
    match net {
        Some(n) => big_line(
            ui,
            &format_rate(n.down_bps + n.up_bps),
            &format!("total · since boot {} in, {} out", format_bytes_total(n.rx_total), format_bytes_total(n.tx_total)),
            colors,
        ),
        None => big_line(ui, "—", "", colors),
    }
    let (d, u) = (&app.history.net_down, &app.history.net_up);
    rate_graph(ui, &[Series { name: "Down", values: d, color: colors.accent }, Series { name: "Up", values: u, color: colors.warn }], 100_000.0, nothing_yet(app, net.is_some()), colors);
}

/// Graph of bytes per second. The top of the scale is the next round number above the
/// peak of the minute, so the picture does not rescale on every sample.
fn rate_graph(ui: &mut Ui, series: &[Series], floor: f64, empty: &str, colors: &Palette) {
    let peak = series.iter().flat_map(|s| s.values.iter()).flatten().copied().fold(0.0f32, f32::max) as f64;
    let max = nice_scale(peak, floor);
    graph(ui, series, max as f32, format_rate(max), &|v| format_rate(v as f64), empty, colors);
}

/// Line-and-area chart of the newest `HISTORY_LEN` samples, newest on the right. A `None`
/// sample is a gap in the line, never a drop to zero.
fn graph(ui: &mut Ui, series: &[Series], max: f32, max_label: String, fmt: &dyn Fn(f32) -> String, empty: &str, colors: &Palette) {
    let label_h = 16.0;
    let size = Vec2::new(ui.available_width(), (ui.available_height() - label_h).max(20.0));
    let (rect, response) = ui.allocate_exact_size(size, Sense::hover());
    let painter = ui.painter_at(rect.expand2(Vec2::new(0.0, label_h)));
    for f in [0.25, 0.5, 0.75] {
        painter.hline(rect.x_range(), rect.top() + rect.height() * f, Stroke::new(1.0, colors.line.gamma_multiply(0.7)));
    }
    painter.hline(rect.x_range(), rect.bottom(), Stroke::new(1.0, colors.line));
    painter.text(rect.right_top() + Vec2::new(-2.0, 1.0), Align2::RIGHT_TOP, max_label, FontId::proportional(11.0), colors.muted);
    painter.text(rect.left_bottom() + Vec2::new(0.0, 2.0), Align2::LEFT_TOP, "1 min ago", FontId::proportional(11.0), colors.muted);
    painter.text(rect.right_bottom() + Vec2::new(-2.0, 2.0), Align2::RIGHT_TOP, "now", FontId::proportional(11.0), colors.muted);
    ui.allocate_space(Vec2::new(0.0, label_h));

    let longest = series.iter().map(|s| s.values.len()).max().unwrap_or(0);
    if longest == 0 || !series.iter().any(|s| History::has_values(s.values)) {
        painter.text(rect.center(), Align2::CENTER_CENTER, empty, FontId::proportional(13.0), colors.muted);
        return;
    }
    let step = rect.width() / (HISTORY_LEN as f32 - 1.0);
    let y_of = |v: f32| rect.bottom() - (v / max).clamp(0.0, 1.0) * rect.height();
    for s in series {
        let n = s.values.len();
        // Split into runs of consecutive values; each run is drawn on its own.
        let mut run: Vec<Pos2> = Vec::new();
        let mut runs: Vec<Vec<Pos2>> = Vec::new();
        for (i, v) in s.values.iter().enumerate() {
            match v {
                Some(v) => run.push(Pos2::new(rect.right() - (n - 1 - i) as f32 * step, y_of(*v))),
                None => runs.push(std::mem::take(&mut run)),
            }
        }
        runs.push(run);
        for points in runs.into_iter().filter(|r| !r.is_empty()) {
            if points.len() == 1 {
                painter.circle_filled(points[0], 2.5, s.color);
                continue;
            }
            let mut mesh = Mesh::default();
            let fill = s.color.gamma_multiply(if series.len() > 1 { 0.14 } else { 0.22 });
            for pair in points.windows(2) {
                let base = mesh.vertices.len() as u32;
                for p in [pair[0], pair[1], Pos2::new(pair[1].x, rect.bottom()), Pos2::new(pair[0].x, rect.bottom())] {
                    mesh.colored_vertex(p, fill);
                }
                mesh.add_triangle(base, base + 1, base + 2);
                mesh.add_triangle(base, base + 2, base + 3);
            }
            painter.add(Shape::mesh(mesh));
            painter.add(Shape::line(points, Stroke::new(2.0, s.color)));
        }
    }
    if let Some(pos) = response.hover_pos() {
        let back = ((rect.right() - pos.x) / step).round().clamp(0.0, (longest - 1) as f32) as usize;
        let x = rect.right() - back as f32 * step;
        painter.vline(x, rect.y_range(), Stroke::new(1.0, colors.muted));
        let mut text = if back == 0 { "now".to_string() } else { format!("{back} samples ago") };
        for s in series {
            let value = s.values.len().checked_sub(1 + back).and_then(|i| s.values[i]);
            match value {
                Some(v) => text.push_str(&format!("\n{}  {}", s.name, fmt(v))),
                None => text.push_str(&format!("\n{}  no data", s.name)),
            }
        }
        response.on_hover_text(text);
    }
}

#[cfg(test)]
mod tests {
    use crate::model::LockPath;
    use super::*;
    use crate::model::{explain, FileTarget};

    fn luminance(c: Color32) -> f32 {
        let lin = |v: u8| {
            let v = v as f32 / 255.0;
            if v <= 0.03928 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) }
        };
        0.2126 * lin(c.r()) + 0.7152 * lin(c.g()) + 0.0722 * lin(c.b())
    }

    fn contrast(a: Color32, b: Color32) -> f32 {
        let (hi, lo) = (luminance(a).max(luminance(b)), luminance(a).min(luminance(b)));
        (hi + 0.05) / (lo + 0.05)
    }

    #[test]
    fn right_pane_narrows_below_threshold_only() {
        assert_eq!(layout_metrics(960.0), (360.0, true));
        assert_eq!(layout_metrics(NARROW_BELOW - 1.0), (360.0, true));
        assert_eq!(layout_metrics(NARROW_BELOW), (400.0, false));
        assert_eq!(layout_metrics(1180.0), (400.0, false));
    }

    #[test]
    fn severity_is_named_in_words_not_only_colour() {
        let labels = [Severity::Clear, Severity::Info, Severity::Warn, Severity::Block].map(severity_label);
        for (i, a) in labels.iter().enumerate() {
            assert!(!a.is_empty());
            for b in &labels[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }

    #[test]
    fn strip_follows_the_drop_state() {
        assert!(matches!(band_of(&DropState::Idle), Band::Idle));
        assert!(matches!(band_of(&DropState::Checking { names: vec!["a".into()] }), Band::Checking(_)));
        assert!(matches!(band_of(&DropState::Failed("x".into())), Band::Failed(_)));
        let report = FileReport {
            target: FileTarget { display: "/tmp/report.ods".into(), is_dir: false, mount: None },
            holders: Vec::new(),
            hidden_processes: 0,
            verdict: explain(false, &[], 0),
            steps: Vec::new(),
        };
        match band_of(&DropState::Ready { reports: vec![report], index: 0 }) {
            Band::Ready(severity, path) => {
                assert_eq!(severity, Severity::Clear);
                assert_eq!(path, "/tmp/report.ods");
            }
            _ => panic!("a ready drop must show its path and severity in the strip"),
        }
        assert!(matches!(band_of(&DropState::Ready { reports: Vec::new(), index: 0 }), Band::Idle));
    }

    #[test]
    fn text_keeps_aa_contrast_on_every_surface() {
        for theme in [Theme::Dark, Theme::Light] {
            let c = palette_for(theme);
            for surface in [c.bg, c.panel, c.well] {
                assert!(contrast(c.text, surface) >= 4.5, "{theme:?} text on {surface:?}");
                assert!(contrast(c.muted, surface) >= 4.5, "{theme:?} muted text on {surface:?}");
                for (name, color) in [("accent", c.accent), ("ok", c.ok), ("warn", c.warn), ("block", c.block), ("info", c.info), ("gpu", c.gpu)] {
                    assert!(contrast(color, surface) >= 4.5, "{theme:?} {name} text on {surface:?}: {:.2}", contrast(color, surface));
                }
            }
            for severity in [Severity::Clear, Severity::Info, Severity::Warn, Severity::Block] {
                let ratio = contrast(severity_text(severity, &c), severity_fill(severity, &c));
                assert!(ratio >= 4.5, "{theme:?} {} title on its fill is {ratio:.2}", severity_label(severity));
            }
            assert!(contrast(Color32::WHITE, c.danger) >= 4.5, "{theme:?} End process label");
            assert!(contrast(Color32::WHITE, c.sel) >= 4.5, "{theme:?} selected row and chip label");
            assert!(contrast(c.paused_text, c.paused_fill) >= 4.5, "{theme:?} paused chip");
            assert!(contrast(c.bad_text, c.bad_fill) >= 4.5, "{theme:?} zombie and root badges");
            assert!(contrast(c.wait_text, c.wait_fill) >= 4.5, "{theme:?} disk wait badge");
            assert!(contrast(c.other_text, c.other_fill) >= 4.5, "{theme:?} other badges");
            // Row tints sit behind ordinary text.
            for (name, fill) in [("new", c.new_fill), ("exited", c.gone_fill), ("marked", c.mark_fill)] {
                assert!(contrast(c.text, fill) >= 4.5, "{theme:?} text on the {name} tint");
                assert!(contrast(c.muted, fill) >= 4.5, "{theme:?} muted text on the {name} tint");
            }
            // The marked bar and the result list: warning text on the marked fill, the tick in a checked box,
            // and the result words on their fills.
            assert!(contrast(c.warn, c.mark_fill) >= 4.5, "{theme:?} hidden-marks text on the marked bar: {:.2}", contrast(c.warn, c.mark_fill));
            assert!(contrast(c.on_accent, c.accent) >= 4.5, "{theme:?} tick on a checked box");
            for (name, ink, fill) in [("asked", c.ok, c.sev_clear), ("gone", c.muted, c.btn), ("skipped", c.block, c.sev_block), ("hidden", c.wait_text, c.wait_fill)] {
                assert!(contrast(ink, fill) >= 4.5, "{theme:?} {name} word on its pill: {:.2}", contrast(ink, fill));
            }
        }
    }

    #[test]
    fn graph_lines_are_visible_against_their_card() {
        for theme in [Theme::Dark, Theme::Light] {
            let c = palette_for(theme);
            // Non-text graphics need 3:1 (WCAG 1.4.11).
            for (name, line) in [("cpu", c.accent), ("memory", c.info), ("gpu", c.gpu), ("write/up", c.warn)] {
                assert!(contrast(line, c.panel) >= 3.0, "{theme:?} {name} line on card: {:.2}", contrast(line, c.panel));
            }
            assert_ne!(c.accent, c.warn, "two series on one graph must differ");
        }
    }

    #[test]
    fn engine_names_read_as_words() {
        assert_eq!(capitalised("render"), "Render");
        assert_eq!(capitalised("video-enhance"), "Video-enhance");
        assert_eq!(capitalised(""), "");
    }

    #[test]
    fn window_icon_is_a_square_with_rounded_transparent_corners() {
        let icon = window_icon().expect("embedded PNG decodes");
        assert_eq!((icon.width, icon.height), (256, 256));
        let alpha = |x: usize, y: usize| icon.rgba[(y * 256 + x) * 4 + 3];
        assert_eq!(alpha(2, 2), 0, "corner is transparent");
        assert_eq!(alpha(128, 128), 255, "centre is opaque");
    }

    #[test]
    fn app_id_icon_and_desktop_file_agree() {
        // The RPM script writes the desktop file; a mismatch means no icon on GNOME Wayland.
        let script = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/scripts/prepare-rpm.sh")).unwrap();
        assert!(script.contains(&format!("StartupWMClass={APP_ID}\n")), "StartupWMClass");
        assert!(script.contains(&format!("Icon={APP_ID}\n")), "Icon");
        assert!(script.contains(&format!("{APP_ID}.svg")), "svg installed under the icon name");
        assert!(script.contains(&format!("Exec={APP_ID}\n")), "Exec");
    }

    #[test]
    fn empty_graph_says_why() {
        assert_eq!(empty_message(false, false, false), "Collecting…", "nothing has arrived yet");
        assert_eq!(empty_message(true, true, false), "Collecting…", "source exists, first rate still pending");
        assert_eq!(empty_message(true, false, false), "Not available on this machine");
        assert!(empty_message(false, false, true).starts_with("Paused"), "Live off and nothing sampled");
    }

    // ---------------------------------------------------------------- list behaviour

    use crate::table::sample_process as proc;
    use egui::{Event, RawInput};

    fn app_with(processes: Vec<ProcessInfo>) -> ProcessApp {
        let (cmd, _rx) = std::sync::mpsc::channel();
        let (_tx, events) = std::sync::mpsc::channel();
        let mut app = ProcessApp::with_channels(cmd, events);
        app.sample = Sample { processes, locks: Vec::new(), self_user: "me".into(), is_root: false, error: None, unowned_listeners: Vec::new() };
        app
    }

    fn sample_of(processes: Vec<ProcessInfo>) -> Sample {
        Sample { processes, locks: Vec::new(), self_user: "me".into(), is_root: false, error: None, unowned_listeners: Vec::new() }
    }

    fn pids(app: &ProcessApp) -> Vec<i32> {
        app.display_rows().iter().map(|r| app.sample.processes[r.index].pid).collect()
    }

    fn press(app: &mut ProcessApp, key: Key) {
        let ctx = Context::default();
        let event = Event::Key { key, physical_key: Some(key), pressed: true, repeat: false, modifiers: Modifiers::NONE };
        let input = RawInput { events: vec![event], ..Default::default() };
        let mut output = ctx.run_ui(input, |ui| app.keys(ui.ctx()));
        output.textures_delta.clear();
    }

    #[test]
    fn flat_list_sorts_by_the_chosen_column_and_unknown_sinks() {
        let mut a = proc(1, 0, "a", 1.0);
        let mut b = proc(2, 0, "b", 9.0);
        let c = proc(3, 0, "c", 5.0);
        a.disk_read_bps = Some(1.0);
        a.disk_write_bps = Some(1.0);
        b.disk_read_bps = Some(7.0);
        b.disk_write_bps = Some(7.0);
        let mut app = app_with(vec![a, b, c]);
        app.sort = Sort { col: Col::Cpu, ascending: false };
        assert_eq!(pids(&app), vec![2, 3, 1]);
        app.sort = Sort { col: Col::Disk, ascending: false };
        assert_eq!(pids(&app), vec![2, 1, 3], "the process we cannot measure is last");
        app.toggle_sort(Col::Name);
        assert!(app.sort.ascending, "text columns start A to Z");
        app.toggle_sort(Col::Cpu);
        assert!(!app.sort.ascending, "numbers start biggest first");
    }

    #[test]
    fn search_and_filters_apply_in_both_views() {
        let mut kernel = proc(2, 0, "kthreadd", 0.0);
        kernel.kernel = true;
        let mut app = app_with(vec![proc(1, 0, "systemd", 0.0), kernel, proc(10, 1, "firefox", 1.0), proc(11, 10, "web", 1.0)]);
        assert_eq!(pids(&app), vec![10, 1, 11], "kernel threads hidden, sorted by name");
        app.show_kernel = true;
        assert_eq!(pids(&app).len(), 4);
        app.show_kernel = false;
        app.query = "web".into();
        assert_eq!(pids(&app), vec![11]);
        app.tree = true;
        assert_eq!(pids(&app), vec![1, 10, 11], "tree: the hit keeps its ancestors");
    }

    #[test]
    fn arrow_keys_move_the_selection_and_stay_in_range() {
        let mut app = app_with(vec![proc(1, 0, "a", 0.0), proc(2, 0, "b", 0.0), proc(3, 0, "c", 0.0)]);
        app.move_selection(1);
        assert_eq!(app.selected, Some(1), "nothing selected: Down picks the first");
        app.move_selection(1);
        app.move_selection(1);
        app.move_selection(1);
        assert_eq!(app.selected, Some(3), "stops at the last row");
        app.move_selection(-1);
        assert_eq!(app.selected, Some(2));
        app.selected = None;
        app.move_selection(-1);
        assert_eq!(app.selected, Some(3), "nothing selected: Up picks the last");
        assert_eq!(app.scroll_nearest, Some(3), "the table is asked to scroll it into view");
    }

    #[test]
    fn rows_that_are_fading_out_cannot_be_selected_by_keyboard() {
        let mut app = app_with(vec![proc(1, 0, "a", 0.0), proc(2, 0, "b", 0.0), proc(3, 0, "c", 0.0)]);
        app.gone_at.insert(2, Instant::now());
        app.move_selection(1);
        app.move_selection(1);
        assert_eq!(app.selected, Some(3), "skips the exited process");
    }

    #[test]
    fn left_and_right_fold_the_tree() {
        let mut app = app_with(vec![proc(1, 0, "root", 0.0), proc(2, 1, "child", 0.0), proc(3, 2, "leaf", 0.0)]);
        app.tree = true;
        app.select(2);
        app.fold_selected(false);
        assert!(app.collapsed.contains(&2), "Left collapses an open branch");
        assert_eq!(pids(&app), vec![1, 2]);
        app.fold_selected(false);
        assert_eq!(app.selected, Some(1), "Left on a closed branch steps out to the parent");
        app.select(2);
        app.fold_selected(true);
        assert!(!app.collapsed.contains(&2), "Right opens a closed branch");
        app.fold_selected(true);
        assert_eq!(app.selected, Some(3), "Right on an open branch steps into it");
        app.tree = false;
        app.fold_selected(false);
        assert_eq!(app.selected, Some(3), "no folding in the flat list");
    }

    fn user_proc(pid: i32, uid: u32, user: &str, name: &str) -> ProcessInfo {
        let mut p = proc(pid, 0, name, 1.0);
        p.ruid = uid;
        p.euid = uid;
        p.user = user.into();
        p.effective_user = user.into();
        p
    }

    fn users_app() -> ProcessApp {
        app_with(vec![
            user_proc(1, 1000, "me", "firefox"),
            user_proc(2, 1000, "me", "bash"),
            user_proc(3, 0, "root", "sshd"),
            user_proc(4, 26, "postgres", "postgres"),
            user_proc(5, 1001, "alice", "vim"),
        ])
    }

    #[test]
    fn system_accounts_are_hidden_until_asked_for() {
        let mut app = users_app();
        app.view = View::Users;
        let names = |app: &ProcessApp| app.visible_user_rows().iter().map(|r| r.name.clone()).collect::<Vec<_>>();
        let shown = names(&app);
        assert!(shown.contains(&"me".to_string()) && shown.contains(&"root".to_string()) && shown.contains(&"alice".to_string()));
        assert!(!shown.contains(&"postgres".to_string()), "service accounts are off by default");
        assert_eq!(users_view::status_text(&app), (3, 1));
        app.show_system = true;
        assert!(names(&app).contains(&"postgres".to_string()));
        assert_eq!(users_view::status_text(&app).1, 0);
    }

    #[test]
    fn the_user_search_matches_name_uid_and_group() {
        let mut app = users_app();
        app.users.groups = Some(crate::users::parse_group("wheel:x:10:alice\nme:x:1000:\n"));
        app.user_query = "ali".into();
        assert_eq!(app.visible_user_rows().len(), 1);
        app.user_query = "1000".into();
        assert_eq!(app.visible_user_rows()[0].name, "me");
        app.user_query = "wheel".into();
        assert_eq!(app.visible_user_rows().iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), vec!["alice"], "found by group membership");
        app.user_query = "nobody-like-this".into();
        assert!(app.visible_user_rows().is_empty());
    }

    #[test]
    fn you_are_selected_first_and_the_arrows_move_through_the_list() {
        let mut app = users_app();
        let rows = app.visible_user_rows();
        assert_eq!(app.selected_user(&rows), Some(1000), "yourself, until you pick someone");
        app.view = View::Users;
        press(&mut app, Key::ArrowDown);
        let after = app.user_sel.unwrap();
        assert_ne!(after, 1000);
        press(&mut app, Key::ArrowUp);
        assert_eq!(app.user_sel, Some(1000));
        app.user_sel = Some(26);
        let rows = app.visible_user_rows();
        assert_eq!(app.selected_user(&rows), Some(1000), "a hidden user's selection falls back to you");
    }

    fn press_with(app: &mut ProcessApp, key: Key, modifiers: Modifiers) {
        let ctx = Context::default();
        let event = Event::Key { key, physical_key: Some(key), pressed: true, repeat: false, modifiers };
        // A real window reports the held modifiers on the input as well as on the key event.
        let input = RawInput { events: vec![Event::ModifiersChanged(modifiers), event], ..Default::default() };
        let mut output = ctx.run_ui(input, |ui| app.keys(ui.ctx()));
        output.textures_delta.clear();
    }

    #[test]
    fn ctrl_comma_opens_settings_and_the_size_keys_step_through_the_sizes() {
        let mut app = app_with(Vec::new());
        assert!(!app.settings_open);
        press_with(&mut app, Key::Comma, Modifiers::COMMAND);
        assert!(app.settings_open);
        app.settings_open = false;
        press_with(&mut app, Key::Plus, Modifiers::COMMAND);
        assert_eq!(app.settings.zoom, 115);
        press_with(&mut app, Key::Equals, Modifiers::COMMAND);
        assert_eq!(app.settings.zoom, 130);
        press_with(&mut app, Key::Minus, Modifiers::COMMAND);
        assert_eq!(app.settings.zoom, 115);
        press_with(&mut app, Key::Num0, Modifiers::COMMAND);
        assert_eq!(app.settings.zoom, 100);
        press_with(&mut app, Key::Minus, Modifiers::COMMAND);
        assert_eq!(app.settings.zoom, 100, "stops at the smallest size");
    }

    #[test]
    fn the_window_owns_the_keyboard_while_settings_is_open() {
        let mut app = users_app();
        app.settings_open = true;
        press(&mut app, Key::T);
        press(&mut app, Key::U);
        assert!(!app.tree, "T is not a shortcut while the window is open");
        assert_eq!(app.view, View::Processes, "nor is U");
    }

    #[test]
    fn choosing_a_theme_changes_the_palette_and_is_not_saved_in_tests() {
        let mut app = app_with(Vec::new());
        let ctx = Context::default();
        let dark_bg = palette().bg;
        app.apply_settings(&ctx, Settings { theme: Theme::Light, zoom: 150 });
        assert_ne!(palette().bg, dark_bg, "the palette follows the theme");
        assert_eq!(palette().bg, palette_for(Theme::Light).bg);
        let mut output = ctx.run_ui(RawInput::default(), |_| {});
        output.textures_delta.clear();
        assert!((ctx.zoom_factor() - 1.5).abs() < 0.001);
        assert!(!app.persist, "tests never write the real settings file");
        app.apply_settings(&ctx, Settings::default());
        assert_eq!(palette().bg, dark_bg);
        set_theme(Theme::Dark);
    }

    #[test]
    fn the_smallest_window_grows_with_the_text_size_but_stays_on_a_laptop_screen() {
        assert_eq!(settings_view::min_window_for(100), Vec2::new(960.0, 600.0));
        assert_eq!(settings_view::min_window_for(150), Vec2::new(1280.0, 800.0).min(Vec2::new(1440.0, 900.0)));
        assert_eq!(settings_view::min_window_for(200), Vec2::new(1280.0, 800.0), "capped");
    }

    #[test]
    fn every_settings_page_draws_in_both_themes_at_every_size() {
        for theme in [Theme::Dark, Theme::Light] {
            for zoom in [100, 200] {
                set_theme(theme);
                let mut app = app_with(Vec::new());
                app.settings = Settings { theme, zoom };
                app.settings_open = true;
                for page in [SettingsPage::Appearance, SettingsPage::About, SettingsPage::Licenses] {
                    app.settings_page = page;
                    let ctx = Context::default();
                    let colors = palette();
                    let mut clock = 0.0_f64; // egui animations expect time to move forward
                    // 640 x 400 points is the smallest window at 200 % (see `min_window_for`); the rest is stress.
                    for (width, height) in [(900.0, 560.0), (640.0, 400.0), (548.0, 400.0), (300.0, 400.0)] {
                        for _ in 0..2 {
                            let input = RawInput { screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(width, height))), time: Some(clock), ..Default::default() };
                            clock += 0.5;
                            let mut output = ctx.run_ui(input, |ui| settings_view::show(ui.ctx(), &mut app, &colors));
                            output.textures_delta.clear();
                            let used = ctx.globally_used_rect();
                            assert!(used.min.x >= -1.0 && used.max.x <= width + 1.0, "{page:?} {theme:?} {width}x{height}: window content spans {used:?}");
                        }
                    }
                }
                app.lic_sel = Some(3);
                app.lic_query = "zlib".into();
                let ctx = Context::default();
                let colors = palette();
                let mut output = ctx.run_ui(RawInput::default(), |ui| settings_view::show(ui.ctx(), &mut app, &colors));
                output.textures_delta.clear();
            }
        }
        set_theme(Theme::Dark);
    }

    fn lock_row(path: LockPath, pid: i32, process: &str, mine: bool, waiters: usize) -> crate::model::LockRow {
        crate::model::LockRow {
            path,
            major: 253,
            minor: 1,
            inode: 100 + pid as u64,
            pid,
            process: process.into(),
            user: if mine { "me".into() } else { "root".into() },
            mine,
            kind: "POSIX".into(),
            mandatory: false,
            mode: "WRITE".into(),
            range: "whole file".into(),
            waiters: (0..waiters).map(|n| (900 + n as i32, "waiter".to_string())).collect(),
            dup: 0,
        }
    }

    fn locks_app() -> (ProcessApp, Receiver<Request>) {
        let (cmd, requests) = std::sync::mpsc::channel();
        let (_tx, events) = std::sync::mpsc::channel();
        let mut app = ProcessApp::with_channels(cmd, events);
        app.locks_ready = true;
        app.locks = LocksReport {
            rows: vec![
                lock_row(LockPath::Known("/home/me/Documents/report.ods".into()), 10, "soffice.bin", true, 0),
                lock_row(LockPath::Known("/home/me/.config/dconf/user".into()), 11, "dconf-service", true, 1),
                lock_row(LockPath::Hidden, 20, "dnf5daemon", false, 0),
            ],
            error: None,
        };
        (app, requests)
    }

    #[test]
    fn the_path_box_sends_the_same_check_a_drop_used_to_and_opens_the_file_tab() {
        let (mut app, requests) = locks_app();
        app.view = View::Users;
        app.path_input = "  file:///tmp/a%20b.txt ".into();
        app.check_typed_path();
        match requests.try_recv() {
            Ok(Request::Inspect(_, paths)) => assert_eq!(paths, vec![PathBuf::from("/tmp/a b.txt")]),
            other => panic!("expected an Inspect request, got {other:?}"),
        }
        assert!(matches!(app.drop, DropState::Checking { .. }));
        assert_eq!(app.pane, Pane::File);
        assert_eq!(app.view, View::Processes, "the Users view has no File tab, so the answer opens in Processes");
    }

    #[test]
    fn checking_from_the_locks_view_stays_there() {
        let (mut app, requests) = locks_app();
        app.view = View::Locks;
        app.path_input = "/etc/hosts".into();
        app.check_typed_path();
        assert!(requests.try_recv().is_ok());
        assert_eq!(app.view, View::Locks);
        assert_eq!(app.pane, Pane::File);
    }

    #[test]
    fn a_path_that_is_not_a_path_is_explained_and_nothing_is_sent() {
        let (mut app, requests) = locks_app();
        app.path_input = "report.ods".into();
        app.check_typed_path();
        assert!(requests.try_recv().is_err());
        assert!(matches!(&app.drop, DropState::Failed(m) if m.contains("full path")));
    }

    #[test]
    fn dropping_a_file_where_the_system_allows_it_fills_the_box_and_checks() {
        let (mut app, requests) = locks_app();
        let ctx = Context::default();
        #[derive(Debug)]
        struct Dropped(PathBuf);
        impl egui::DroppedFile for Dropped {
            fn path(&self) -> &std::path::Path {
                &self.0
            }
            fn bytes(&self) -> Result<Vec<u8>, String> {
                Err("not needed".into())
            }
        }
        let file: egui::DroppedFileHandle = std::sync::Arc::new(Dropped(PathBuf::from("/etc/hosts")));
        let input = RawInput { dropped_files: vec![file], ..Default::default() };
        let mut output = ctx.run_ui(input, |ui| app.take_drop(ui.ctx()));
        output.textures_delta.clear();
        assert_eq!(app.path_input, "/etc/hosts");
        assert!(matches!(requests.try_recv(), Ok(Request::Inspect(_, _))));
    }

    #[test]
    fn ctrl_l_jumps_to_the_path_box_from_any_view() {
        let (mut app, _requests) = locks_app();
        for view in [View::Processes, View::Users, View::Locks, View::Network, View::Deleted, View::Performance] {
            app.view = view;
            app.focus_path = false;
            press_with(&mut app, Key::L, Modifiers::COMMAND);
            assert!(app.focus_path, "{view:?}");
        }
    }

    #[test]
    fn the_locks_view_filters_by_chip_and_search_and_keeps_the_selection_by_identity() {
        let (mut app, _requests) = locks_app();
        assert_eq!(app.visible_locks().len(), 3);
        app.lock_filter = LockFilter::Mine;
        assert_eq!(app.visible_locks().len(), 2);
        app.lock_filter = LockFilter::Waiting;
        let waiting = app.visible_locks();
        assert_eq!(waiting.len(), 1);
        assert_eq!(waiting[0].process, "dconf-service");
        app.lock_filter = LockFilter::All;
        app.lock_query = "DNF".into();
        assert_eq!(app.visible_locks().len(), 1, "search matches the program, any case");
        app.lock_query = "253:1".into();
        assert_eq!(app.visible_locks().len(), 1, "a file with no path is found by its device label");
        app.lock_query = "documents".into();
        assert_eq!(app.visible_locks()[0].pid, 10, "and a known one by its path");
        app.lock_query.clear();
        app.view = View::Locks;
        press(&mut app, Key::ArrowDown);
        let sel = app.lock_sel.clone().expect("moved");
        assert_eq!(sel.3, 11);
        // A refresh that reorders the list keeps the same lock selected.
        app.locks.rows.reverse();
        let rows = app.visible_locks();
        assert_eq!(app.selected_lock(&rows).map(|r| r.pid), Some(11));
    }

    #[test]
    fn every_locks_state_draws_in_both_themes_with_the_path_box() {
        for theme in [Theme::Dark, Theme::Light] {
            set_theme(theme);
            let colors = palette();
            let (mut app, _requests) = locks_app();
            app.view = View::Locks;
            let ctx = Context::default();
            let mut clock = 0.0_f64;
            let mut states: Vec<Box<dyn Fn(&mut ProcessApp)>> = Vec::new();
            states.push(Box::new(|_| {}));
            states.push(Box::new(|a| a.lock_query = "no such thing".into()));
            states.push(Box::new(|a| {
                a.lock_query.clear();
                a.locks.rows.clear();
            }));
            states.push(Box::new(|a| a.locks.error = Some("Could not read /proc/locks".into())));
            states.push(Box::new(|a| a.drop = DropState::Failed("No such file or folder: /x · did you mean y?".into())));
            states.push(Box::new(|a| a.drop = DropState::Checking { names: vec!["/x".into()] }));
            states.push(Box::new(|a| a.pane = Pane::File));
            for which in [FileTab::Open, FileTab::Locks, FileTab::Mapped] {
                states.push(Box::new(move |a| {
                    a.pane = Pane::Files;
                    a.file_tab = which;
                }));
            }
            states.push(Box::new(|a| {
                a.drop = DropState::Ready { reports: vec![report_of("/home/me/Documents/report.ods", Severity::Clear, "Nothing holds this file")], index: 0 };
                a.checked_at = Some(Instant::now());
                a.changed_note = Some("Changed since the last check: was WARNING, now CLEAR.".into());
                a.pane = Pane::File;
            }));
            states.push(Box::new(|a| {
                a.remember_check(&report_of("/home/me/Documents/a-very-long-folder-name/with/many/parts/report.ods", Severity::Warn, "x"));
                a.remember_check(&report_of("/run/media/me/USB", Severity::Block, "y"));
                a.recent_open = true;
            }));
            for state in &states {
                state(&mut app);
                for (width, height) in [(1280.0, 760.0), (960.0, 600.0), (640.0, 400.0)] {
                    let input = RawInput { screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(width, height))), time: Some(clock), ..Default::default() };
                    clock += 0.5;
                    let mut output = ctx.run_ui(input, |ui| {
                        Panel::bottom("t-strip").exact_size(STRIP_H + 16.0).show(ui, |ui| locks_view::check_strip(ui, &mut app, &colors));
                        Panel::right("t-pane").exact_size(360.0).show(ui, |ui| locks_view::lock_pane(ui, &mut app, &colors));
                        CentralPanel::default().show(ui, |ui| locks_view::lock_table(ui, &mut app, &colors));
                    });
                    output.textures_delta.clear();
                }
            }
        }
        set_theme(Theme::Dark);
    }

    #[test]
    fn every_network_state_draws_in_both_themes_at_three_sizes() {
        for theme in [Theme::Dark, Theme::Light] {
            set_theme(theme);
            let colors = palette();
            let (cmd, _requests) = std::sync::mpsc::channel();
            let (_tx, events) = std::sync::mpsc::channel();
            let mut app = ProcessApp::with_channels(cmd, events);
            app.view = View::Network;
            app.net.rows = (0..40)
                .map(|i| crate::model::NetRow {
                    socket: crate::ports::Socket {
                        proto: if i % 3 == 0 { crate::ports::Proto::Udp } else { crate::ports::Proto::Tcp },
                        local: if i % 2 == 0 { "192.168.1.20".parse().unwrap() } else { "::1".parse().unwrap() },
                        local_port: 40000 + i as u16,
                        remote: "2a00:1450:4001:81b::200e".parse().unwrap(),
                        remote_port: 443,
                        state: 1,
                        inode: 100 + i as u64,
                        uid: 1000,
                    },
                    owner: if i % 5 == 0 { None } else { Some((50 + i, "a-program-with-a-rather-long-name".into())) },
                    mine: i % 5 != 0,
                    steps: vec![crate::advice::Step { text: "Stop it:".into(), command: Some("kill 5".into()) }],
                })
                .collect();
            let ctx = Context::default();
            let mut clock = 0.0_f64;
            let mut states: Vec<Box<dyn Fn(&mut ProcessApp)>> = Vec::new();
            states.push(Box::new(|_| {}));
            states.push(Box::new(|a| a.net_sel = Some(100)));
            states.push(Box::new(|a| a.net_tab = NetTab::Process));
            states.push(Box::new(|a| {
                a.net_tab = NetTab::Connection;
                a.net_query = "nothing like this".into();
            }));
            states.push(Box::new(|a| {
                a.net_query.clear();
                a.net.rows.clear();
            }));
            states.push(Box::new(|a| a.net.error = Some("Could not read /proc/net".into())));
            states.push(Box::new(|a| {
                a.net.error = None;
                a.net_ready = false;
            }));
            for state in &states {
                state(&mut app);
                for (width, height) in [(1280.0, 760.0), (960.0, 600.0), (640.0, 400.0)] {
                    let input = RawInput { screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(width, height))), time: Some(clock), ..Default::default() };
                    clock += 0.5;
                    let mut output = ctx.run_ui(input, |ui| {
                        Panel::right("t-pane").exact_size(360.0).show(ui, |ui| network_view::net_pane(ui, &mut app, &colors));
                        CentralPanel::default().show(ui, |ui| network_view::net_table(ui, &mut app, &colors));
                    });
                    output.textures_delta.clear();
                }
            }
        }
        set_theme(Theme::Dark);
    }

    /// Timing probe for a very busy machine. Run: cargo test --release busy_machine -- --ignored --nocapture
    #[test]
    #[ignore]
    fn busy_machine_timing() {
        let (mut app, _requests) = locks_app();
        app.sample.processes = (0..5000).map(|i| user_proc(i + 1, 1000 + (i as u32 % 7), "someone", &format!("worker-{i}"))).collect();
        app.locks.rows = (0..10_000).map(|i| lock_row(LockPath::Known(format!("/home/me/data/file-{i}.db")), 10 + i, "worker", i % 2 == 0, 0)).collect();
        app.query = "work".into();
        app.lock_query = "file-99".into();
        let time = |label: &str, f: &mut dyn FnMut()| {
            let start = Instant::now();
            for _ in 0..20 {
                f();
            }
            eprintln!("{label}: {:?} per call", start.elapsed() / 20);
        };
        time("display_rows (search + sort)", &mut || {
            std::hint::black_box(app.display_rows());
        });
        time("visible_locks (search)", &mut || {
            std::hint::black_box(app.visible_locks());
        });
    }

    fn report_of(path: &str, severity: Severity, title: &str) -> FileReport {
        FileReport {
            target: FileTarget { display: path.into(), is_dir: false, mount: None },
            holders: Vec::new(),
            hidden_processes: 0,
            verdict: Verdict { severity, title: title.into(), lines: Vec::new() },
            steps: Vec::new(),
        }
    }

    fn checks_app() -> (ProcessApp, Receiver<Request>, Sender<Update>) {
        let (cmd, requests) = std::sync::mpsc::channel();
        let (tx, events) = std::sync::mpsc::channel();
        let mut app = ProcessApp::with_channels(cmd, events);
        app.locks_ready = true;
        (app, requests, tx)
    }

    fn id_of(request: Request) -> u64 {
        match request {
            Request::Inspect(id, _) => id,
            other => panic!("expected an Inspect request, got {other:?}"),
        }
    }

    #[test]
    fn an_answer_that_arrives_after_esc_is_not_shown() {
        let (mut app, requests, tx) = checks_app();
        app.begin_check(vec![PathBuf::from("/tmp/a")]);
        let id = id_of(requests.try_recv().unwrap());
        app.clear_check();
        tx.send(Update::Inspect(id, vec![Ok(report_of("/tmp/a", Severity::Block, "Held"))])).unwrap();
        app.poll();
        assert!(matches!(app.drop, DropState::Idle), "the cleared check stays cleared");
        assert!(app.recent.is_empty());
    }

    #[test]
    fn a_new_check_replaces_one_still_on_its_way() {
        let (mut app, requests, tx) = checks_app();
        app.begin_check(vec![PathBuf::from("/tmp/a")]);
        let first = id_of(requests.try_recv().unwrap());
        app.begin_check(vec![PathBuf::from("/tmp/b")]);
        let second = id_of(requests.try_recv().unwrap());
        tx.send(Update::Inspect(first, vec![Ok(report_of("/tmp/a", Severity::Clear, "A"))])).unwrap();
        tx.send(Update::Inspect(second, vec![Ok(report_of("/tmp/b", Severity::Warn, "B"))])).unwrap();
        app.poll();
        match &app.drop {
            DropState::Ready { reports, .. } => assert_eq!(reports[0].target.display, "/tmp/b"),
            _ => panic!("the newest check is shown"),
        }
        assert_eq!(app.recent.len(), 1);
    }

    #[test]
    fn a_re_check_keeps_the_screen_and_says_what_changed() {
        let (mut app, requests, tx) = checks_app();
        app.begin_check(vec![PathBuf::from("/tmp/a")]);
        let id = id_of(requests.try_recv().unwrap());
        tx.send(Update::Inspect(id, vec![Ok(report_of("/tmp/a", Severity::Warn, "One program has it"))])).unwrap();
        app.poll();
        assert!(app.checked_at.is_some() && app.changed_note.is_none());
        // Nothing changed: no note, and the stamp restarts.
        let Some(old_stamp) = Instant::now().checked_sub(Duration::from_secs(9)) else { return };
        app.checked_at = Some(old_stamp);
        app.recheck();
        let id = id_of(requests.try_recv().unwrap());
        assert!(matches!(app.drop, DropState::Ready { .. }), "the old answer stays up while the new one is read");
        tx.send(Update::Inspect(id, vec![Ok(report_of("/tmp/a", Severity::Warn, "One program has it"))])).unwrap();
        app.poll();
        assert!(app.changed_note.is_none());
        assert!(app.checked_at.is_some_and(|at| at.elapsed() < Duration::from_secs(5)), "the stamp restarted");
        // It got better.
        app.recheck();
        let id = id_of(requests.try_recv().unwrap());
        tx.send(Update::Inspect(id, vec![Ok(report_of("/tmp/a", Severity::Clear, "Nothing holds this file"))])).unwrap();
        app.poll();
        let note = app.changed_note.clone().expect("a note");
        assert!(note.contains("was WARNING, now CLEAR") && note.contains("Nothing holds this file"), "{note}");
        assert_eq!(app.recent.len(), 1, "a re-check is not a new entry in the Recent list");
        // Esc clears the note with the answer.
        app.clear_check();
        assert!(app.changed_note.is_none());
    }

    #[test]
    fn a_verdict_is_re_read_every_ten_seconds_while_live_and_not_while_paused() {
        let (mut app, requests, tx) = checks_app();
        app.begin_check(vec![PathBuf::from("/tmp/a")]);
        let id = id_of(requests.try_recv().unwrap());
        tx.send(Update::Inspect(id, vec![Ok(report_of("/tmp/a", Severity::Clear, "x"))])).unwrap();
        app.poll();
        app.keep_check_fresh();
        assert!(requests.try_recv().is_err(), "fresh: nothing to do");
        let Some(old) = Instant::now().checked_sub(Duration::from_secs(11)) else { return };
        app.check_sent = old;
        app.live = false;
        app.keep_check_fresh();
        assert!(requests.try_recv().is_err(), "paused: left alone");
        app.live = true;
        app.keep_check_fresh();
        assert!(requests.try_recv().is_ok(), "live and old: read again");
        app.keep_check_fresh();
        assert!(requests.try_recv().is_err(), "one at a time");
    }

    #[test]
    fn a_re_check_that_fails_keeps_the_last_good_answer_and_does_not_retry_every_frame() {
        let (mut app, requests, tx) = checks_app();
        app.begin_check(vec![PathBuf::from("/tmp/a")]);
        let id = id_of(requests.try_recv().unwrap());
        tx.send(Update::Inspect(id, vec![Ok(report_of("/tmp/a", Severity::Warn, "One program has it"))])).unwrap();
        app.poll();
        app.recheck();
        let id = id_of(requests.try_recv().unwrap());
        tx.send(Update::Inspect(id, vec![Err("No such file or folder: /tmp/a".into())])).unwrap();
        app.poll();
        assert!(matches!(app.drop, DropState::Ready { .. }), "the last good verdict stays on screen");
        let note = app.changed_note.clone().expect("it says why");
        assert!(note.starts_with("Could not re-check: No such file"), "{note}");
        app.keep_check_fresh();
        assert!(requests.try_recv().is_err(), "the next try is ten seconds after the last, not at once");
        // A later good answer removes the complaint.
        app.recheck();
        let id = id_of(requests.try_recv().unwrap());
        tx.send(Update::Inspect(id, vec![Ok(report_of("/tmp/a", Severity::Warn, "One program has it"))])).unwrap();
        app.poll();
        assert!(app.changed_note.is_none());
    }

    #[test]
    fn a_bad_typed_path_is_not_overwritten_by_a_re_check_still_on_its_way() {
        let (mut app, requests, tx) = checks_app();
        app.begin_check(vec![PathBuf::from("/tmp/a")]);
        let id = id_of(requests.try_recv().unwrap());
        tx.send(Update::Inspect(id, vec![Ok(report_of("/tmp/a", Severity::Clear, "x"))])).unwrap();
        app.poll();
        app.recheck();
        let late = id_of(requests.try_recv().unwrap());
        app.path_input = "relative/path".into();
        app.check_typed_path();
        assert!(matches!(app.drop, DropState::Failed(_)));
        tx.send(Update::Inspect(late, vec![Ok(report_of("/tmp/a", Severity::Clear, "x"))])).unwrap();
        app.poll();
        assert!(matches!(app.drop, DropState::Failed(_)), "the explanation stays");
    }

    #[test]
    fn with_several_files_a_re_check_follows_the_one_on_screen_by_its_path() {
        let (mut app, requests, tx) = checks_app();
        app.begin_check(vec![PathBuf::from("/tmp/a"), PathBuf::from("/tmp/b")]);
        let id = id_of(requests.try_recv().unwrap());
        tx.send(Update::Inspect(id, vec![Ok(report_of("/tmp/a", Severity::Clear, "A")), Ok(report_of("/tmp/b", Severity::Warn, "B"))])).unwrap();
        app.poll();
        if let DropState::Ready { index, .. } = &mut app.drop {
            *index = 1;
        }
        app.recheck();
        let id = id_of(requests.try_recv().unwrap());
        // /tmp/a vanished: only b answers, so b moves to position 0. Nothing changed about b.
        tx.send(Update::Inspect(id, vec![Err("gone".into()), Ok(report_of("/tmp/b", Severity::Warn, "B"))])).unwrap();
        app.poll();
        match &app.drop {
            DropState::Ready { reports, index } => assert_eq!(reports[*index].target.display, "/tmp/b"),
            _ => panic!("still a verdict"),
        }
        assert!(app.changed_note.is_none(), "no false change reported: {:?}", app.changed_note);
    }

    #[test]
    fn the_recent_list_owns_the_arrow_keys_and_enter_even_when_the_box_is_not_focused() {
        let (mut app, requests) = locks_app();
        app.view = View::Locks;
        app.remember_check(&report_of("/tmp/one", Severity::Clear, "x"));
        app.remember_check(&report_of("/tmp/two", Severity::Clear, "x"));
        app.recent_open = true;
        press(&mut app, Key::ArrowDown);
        assert_eq!(app.recent_sel, 1);
        assert_eq!(app.lock_sel, None, "the lock selection did not move");
        press(&mut app, Key::Enter);
        match requests.try_recv() {
            Ok(Request::Inspect(_, paths)) => assert_eq!(paths, vec![PathBuf::from("/tmp/one")], "the chosen recent path, not the selected lock"),
            other => panic!("{other:?}"),
        }
        assert!(!app.recent_open);
    }

    #[test]
    fn one_esc_closes_only_the_top_layer() {
        let (mut app, _requests) = locks_app();
        app.alerts_open = true;
        app.open_palette();
        assert!(!app.alerts_open, "opening the palette puts the alerts list away");
        press(&mut app, Key::Escape);
        assert!(!app.palette_open);
    }

    #[test]
    fn alt_and_ctrl_do_not_fire_the_single_letter_keys() {
        let (mut app, _requests) = locks_app();
        press_with(&mut app, Key::N, Modifiers::ALT);
        assert_eq!(app.view, View::Processes);
        press_with(&mut app, Key::U, Modifiers::ALT);
        assert_eq!(app.view, View::Processes);
        press(&mut app, Key::N);
        assert_eq!(app.view, View::Network);
    }

    #[test]
    fn resuming_restarts_the_alert_clocks_and_a_frozen_list_keeps_its_ages() {
        let (mut app, _requests) = locks_app();
        let Some(old) = long_ago(40) else { return };
        app.alert_first.insert(AlertKey::Lock(app.locks.rows[1].key()), old);
        app.update_alerts();
        assert!(app.alerts[0].title().contains("40 s") || app.alerts[0].title().contains("4"), "{}", app.alerts[0].title());
        let frozen = app.alerts[0].title();
        app.live = false;
        std::thread::sleep(Duration::from_millis(1100));
        app.update_alerts();
        assert_eq!(app.alerts[0].title(), frozen, "paused: the age does not keep counting");
        app.toggle_live();
        assert!(app.alert_first.is_empty(), "the clocks start again from what is seen after the pause");
        app.update_alerts();
        assert!(app.alerts.is_empty(), "a wait seen only now has not lasted 30 s");
    }

    #[test]
    fn a_failed_lock_read_does_not_restart_the_lock_timers() {
        let (mut app, _requests) = locks_app();
        let Some(old) = long_ago(40) else { return };
        let key = AlertKey::Lock(app.locks.rows[1].key());
        app.alert_first.insert(key.clone(), old);
        app.locks.rows.clear();
        app.locks.error = Some("Could not read /proc/locks".into());
        app.update_alerts();
        assert!(app.alert_first.contains_key(&key), "one bad read keeps the clock");
    }

    #[test]
    fn recent_checks_are_newest_first_without_repeats_and_capped() {
        let (mut app, _requests, _tx) = checks_app();
        for i in 0..12 {
            app.remember_check(&report_of(&format!("/tmp/f{i}"), Severity::Clear, "x"));
        }
        app.remember_check(&report_of("/tmp/f5", Severity::Warn, "x"));
        assert_eq!(app.recent.len(), 8);
        assert_eq!(app.recent[0].path, "/tmp/f5");
        assert_eq!(app.recent.iter().filter(|r| r.path == "/tmp/f5").count(), 1);
        assert_eq!(app.recent[1].path, "/tmp/f11");
    }

    #[test]
    fn enter_on_a_lock_checks_its_file_and_a_hidden_path_says_why_not() {
        let (mut app, requests) = locks_app();
        app.view = View::Locks;
        press(&mut app, Key::Enter);
        match requests.try_recv() {
            Ok(Request::Inspect(_, paths)) => assert_eq!(paths, vec![PathBuf::from("/home/me/Documents/report.ods")]),
            other => panic!("{other:?}"),
        }
        assert_eq!(app.path_input, "/home/me/Documents/report.ods");
        app.lock_filter = LockFilter::All;
        app.lock_query = "dnf".into();
        press(&mut app, Key::Enter);
        assert!(requests.try_recv().is_err());
        assert!(app.notice.as_ref().is_some_and(|(text, _)| text.contains("cannot be checked")));
    }

    #[test]
    fn ages_read_as_seconds_minutes_hours() {
        assert_eq!(locks_view::age_text(Duration::from_secs(4)), "4 s ago");
        assert_eq!(locks_view::age_text(Duration::from_secs(125)), "2 min ago");
        assert_eq!(locks_view::age_text(Duration::from_secs(7300)), "2 h ago");
    }

    fn long_ago(secs: u64) -> Option<Instant> {
        Instant::now().checked_sub(Duration::from_secs(secs))
    }

    #[test]
    fn a_process_in_disk_wait_alerts_after_fifteen_seconds_and_not_before() {
        let mut stuck = user_proc(7, 1000, "me", "firefox");
        stuck.state_code = 'D';
        let mut kernel = user_proc(8, 0, "root", "kworker");
        kernel.state_code = 'D';
        kernel.kernel = true;
        let mut app = app_with(vec![stuck, kernel, user_proc(9, 1000, "me", "bash")]);
        app.update_alerts();
        assert!(app.alerts.is_empty(), "just seen: nothing yet");
        let Some(old) = long_ago(16) else { return };
        let key = AlertKey::Disk(7, app.sample.processes[0].start_ticks);
        app.alert_first.insert(key.clone(), old);
        app.update_alerts();
        assert_eq!(app.alerts.len(), 1, "a kernel thread in D is normal and never alerts");
        let title = app.alerts[0].title();
        assert!(title.starts_with("firefox has been in disk wait (D) for 1"), "{title}");
        // It left disk wait: the timer is forgotten, so a later wait starts from zero.
        app.sample.processes[0].state_code = 'S';
        app.update_alerts();
        assert!(app.alerts.is_empty() && app.alert_first.is_empty());
    }

    #[test]
    fn a_lock_waiter_alerts_after_thirty_seconds() {
        let (mut app, _requests) = locks_app();
        app.update_alerts();
        assert!(app.alerts.is_empty());
        let Some(old) = long_ago(31) else { return };
        let waited = app.locks.rows[1].key();
        app.alert_first.insert(AlertKey::Lock(waited.clone()), old);
        app.update_alerts();
        assert_eq!(app.alerts.len(), 1);
        assert!(app.alerts[0].title().starts_with("A lock has had a waiter for 3"));
        assert!(app.alerts[0].detail.contains("held by dconf-service (11); 1 process waiting"), "{}", app.alerts[0].detail);
        assert!(app.alerts[0].detail.contains("~") || app.alerts[0].detail.contains(".config/dconf/user"));
        // The waiter went away: forgotten.
        app.locks.rows[1].waiters.clear();
        app.update_alerts();
        assert!(app.alerts.is_empty() && app.alert_first.is_empty());
    }

    #[test]
    fn a_user_near_or_at_a_limit_alerts_and_escalation_is_a_new_alert() {
        let mut app = app_with(vec![user_proc(1, 1000, "me", "firefox"), user_proc(2, 1001, "sam", "bash"), user_proc(3, 26, "rtkit", "rtkit-daemon")]);
        app.sample.processes[0].threads = 85;
        app.sample.processes[2].threads = 3;
        app.users.nproc_soft.insert(1000, 100);
        app.users.nproc_soft.insert(1001, 100);
        app.users.nproc_soft.insert(26, 3);
        app.update_alerts();
        assert_eq!(app.alerts.len(), 1, "a service account at its own tiny limit (rtkit: 3 of 3) is not an alert");
        assert_eq!(app.alerts[0].key, AlertKey::User(1000, false));
        assert_eq!(app.alerts[0].title(), "me is at 85% of a limit");
        assert_eq!(app.alerts[0].detail, "process limit: 85 of 100 · see Users, Limits");
        app.dismiss_alert(&AlertKey::User(1000, false));
        app.alert_users_stale = true;
        app.update_alerts();
        assert!(app.alerts.is_empty(), "dismissed stays dismissed while it applies");
        app.sample.processes[0].threads = 97;
        app.alert_users_stale = true;
        app.update_alerts();
        assert_eq!(app.alerts.len(), 1, "near became at: a new alert");
        assert_eq!(app.alerts[0].key, AlertKey::User(1000, true));
        assert_eq!(app.alerts[0].level, crate::users::Level::Red);
        // The condition clears, then comes back: the dismissal is forgotten in between.
        app.sample.processes[0].threads = 1;
        app.alert_users_stale = true;
        app.update_alerts();
        assert!(app.alerts.is_empty() && app.alert_dismissed.is_empty());
        app.sample.processes[0].threads = 85;
        app.alert_users_stale = true;
        app.update_alerts();
        assert_eq!(app.alerts.len(), 1, "back again, so shown again");
    }

    #[test]
    fn the_worst_alerts_come_first_and_paused_freezes_the_list() {
        let (mut app, _requests) = locks_app();
        app.sample.processes = vec![user_proc(1, 1000, "me", "firefox")];
        app.sample.processes[0].threads = 99;
        app.users.nproc_soft.insert(1000, 100);
        let Some(old) = long_ago(40) else { return };
        let waited = app.locks.rows[1].key();
        app.alert_first.insert(AlertKey::Lock(waited), old);
        app.update_alerts();
        assert_eq!(app.alerts.len(), 2);
        assert!(matches!(app.alerts[0].key, AlertKey::User(1000, true)), "at a limit before a long lock wait");
        app.live = false;
        app.locks.rows[1].waiters.clear();
        app.update_alerts();
        assert_eq!(app.alerts.len(), 2, "paused: the list is not updated");
        app.live = true;
        app.update_alerts();
        assert_eq!(app.alerts.len(), 1);
    }

    #[test]
    fn show_opens_the_lock_the_process_or_the_limits_tab() {
        let (mut app, _requests) = locks_app();
        app.sample.processes = vec![user_proc(7, 1000, "me", "firefox"), user_proc(4, 26, "postgres", "postgres")];
        app.query = "something".into();
        let waited = app.locks.rows[1].key();
        app.show_alert(&AlertKey::Lock(waited.clone()));
        assert_eq!((app.view, app.lock_sel.clone()), (View::Locks, Some(waited)));
        app.show_alert(&AlertKey::Disk(7, app.sample.processes[0].start_ticks));
        assert_eq!((app.view, app.selected), (View::Processes, Some(7)));
        assert!(app.query.is_empty(), "a search that would hide it is cleared");
        app.show_alert(&AlertKey::User(26, false));
        assert_eq!((app.view, app.user_sel, app.user_tab), (View::Users, Some(26), UserTab::Limits));
        assert!(app.show_system, "a service account is shown when an alert is about it");
    }

    #[test]
    fn the_background_reads_run_only_while_live_and_only_for_data_no_view_is_already_reading() {
        let (cmd, requests) = std::sync::mpsc::channel();
        let (_tx, events) = std::sync::mpsc::channel();
        let mut app = ProcessApp::with_channels(cmd, events);
        app.sample.processes = vec![user_proc(1, 1000, "me", "firefox")];
        let Some(old) = long_ago(30) else { return };
        app.locks_at = old;
        app.users_at = old;
        app.live = false;
        app.keep_alerts_fresh();
        assert!(requests.try_recv().is_err(), "paused: nothing is read");
        app.live = true;
        app.keep_alerts_fresh();
        let mut seen = Vec::new();
        while let Ok(r) = requests.try_recv() {
            seen.push(matches!(r, Request::Locks));
        }
        assert_eq!(seen.len(), 2, "locks and users");
        assert!(seen.contains(&true));
        app.locks_inflight = false;
        app.users_inflight = false;
        app.locks_at = old;
        app.users_at = old;
        app.view = View::Locks;
        app.keep_alerts_fresh();
        assert!(matches!(requests.try_recv(), Ok(Request::Users(_))), "in the Locks view the lock list is already being read");
        assert!(requests.try_recv().is_err());
    }

    #[test]
    fn the_alert_chip_and_list_draw_in_both_themes() {
        for theme in [Theme::Dark, Theme::Light] {
            set_theme(theme);
            let colors = palette();
            let mut app = app_with(vec![user_proc(1, 1000, "me", "firefox")]);
            app.sample.processes[0].threads = 99;
            app.users.nproc_soft.insert(1000, 100);
            app.update_alerts();
            assert_eq!(app.alerts.len(), 1);
            let ctx = Context::default();
            let mut clock = 0.0_f64;
            for open in [false, true] {
                app.alerts_open = open;
                for (width, height) in [(1280.0, 760.0), (640.0, 400.0)] {
                    let input = RawInput { screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(width, height))), time: Some(clock), ..Default::default() };
                    clock += 0.5;
                    let mut output = ctx.run_ui(input, |ui| {
                        ui.horizontal(|ui| alerts_view::bell_chip(ui, &mut app, &colors));
                        alerts_view::alerts_popup(ui.ctx(), &mut app, &colors);
                    });
                    output.textures_delta.clear();
                }
            }
        }
        set_theme(Theme::Dark);
    }

    #[test]
    fn the_website_link_opens_only_the_fixed_kodemill_address() {
        let command = website_command();
        assert_eq!(command.get_program(), "xdg-open");
        assert_eq!(command.get_args().collect::<Vec<_>>(), vec![std::ffi::OsStr::new("https://kodemill.com")]);
        assert_eq!(WEBSITE, "https://kodemill.com");
        // Clicking asks for the website and does nothing else (tests never start a browser).
        let mut app = app_with(Vec::new());
        app.open_website();
        assert!(app.notice.is_some());
    }

    #[test]
    fn the_network_view_asks_for_sockets_only_when_open_and_one_at_a_time() {
        let (cmd, requests) = std::sync::mpsc::channel();
        let (tx, events) = std::sync::mpsc::channel();
        let mut app = ProcessApp::with_channels(cmd, events);
        app.show_view(View::Network);
        assert!(matches!(requests.try_recv(), Ok(Request::Network)));
        app.request_network();
        assert!(requests.try_recv().is_err(), "one request at a time");
        tx.send(Update::Network(Box::new(NetReport::default()))).unwrap();
        app.poll();
        assert!(app.net_ready && !app.net_inflight);
        app.keep_net_fresh();
        assert!(requests.try_recv().is_err(), "not before it is due");
        let Some(old) = Instant::now().checked_sub(Duration::from_secs(3)) else { return };
        app.net_at = old;
        app.live = false;
        app.keep_net_fresh();
        assert!(requests.try_recv().is_err(), "paused: not read again");
        app.live = true;
        app.keep_net_fresh();
        assert!(matches!(requests.try_recv(), Ok(Request::Network)));
        app.show_view(View::Processes);
        app.net_at = old;
        app.net_inflight = false;
        app.keep_net_fresh();
        assert!(requests.try_recv().is_err(), "another view: not read");
    }

    #[test]
    fn show_process_in_the_locks_pane_goes_to_the_processes_view() {
        let mut app = app_with(vec![user_proc(10, 1000, "me", "soffice.bin")]);
        let (cmd, _requests) = std::sync::mpsc::channel();
        app.cmd = cmd;
        app.view = View::Locks;
        app.show_view(View::Processes);
        app.select(10);
        assert_eq!(app.view, View::Processes);
        assert_eq!(app.selected, Some(10));
    }

    #[test]
    fn the_u_key_opens_the_users_view_and_leaves_the_search_box_alone() {
        let mut app = users_app();
        press(&mut app, Key::U);
        assert_eq!(app.view, View::Users);
        app.view = View::Processes;
        let ctx = Context::default();
        let id = Id::unique("typing");
        let event = Event::Key { key: Key::U, physical_key: Some(Key::U), pressed: true, repeat: false, modifiers: Modifiers::NONE };
        let mut output = ctx.run_ui(RawInput { events: vec![event], ..Default::default() }, |ui| {
            ui.memory_mut(|m| m.request_focus(id));
            ui.add(TextEdit::singleline(&mut String::new()).id(id));
            app.keys(ui.ctx());
        });
        output.textures_delta.clear();
        assert_eq!(app.view, View::Processes, "typing a u in a text box does not switch views");
    }

    #[test]
    fn show_their_processes_narrows_the_list_and_can_be_cleared() {
        let mut app = users_app();
        app.view = View::Users;
        app.query = "leftover".into();
        app.show_scope(Scope::User { uid: 1000, name: "me".into() });
        assert_eq!(app.view, View::Processes);
        assert!(app.query.is_empty(), "an old search would hide the very rows the user asked for");
        assert_eq!(pids(&app), vec![2, 1], "only me, in name order");
        app.scope = None;
        assert_eq!(pids(&app).len(), 5);
    }

    #[test]
    fn a_session_scope_shows_only_that_logins_processes() {
        let mut app = users_app();
        app.users.session_of.insert(1, (1000, 2));
        app.users.session_of.insert(2, (1000, 7));
        app.show_scope(Scope::Session { uid: 1000, id: 7, name: "me".into() });
        assert_eq!(pids(&app), vec![2]);
    }

    #[test]
    fn a_session_scope_keeps_the_login_data_fresh_outside_the_users_view() {
        let (cmd, _rx) = std::sync::mpsc::channel();
        let (_tx, events) = std::sync::mpsc::channel();
        let mut app = ProcessApp::with_channels(cmd, events);
        let keep_alive = _rx;
        app.sample = sample_of(vec![user_proc(1, 1000, "me", "a")]);
        app.show_scope(Scope::Session { uid: 1000, id: 7, name: "me".into() });
        assert_eq!(app.view, View::Processes);
        assert!(app.users_inflight, "choosing the scope asks for the data at once");
        app.users_inflight = false;
        app.users_at = Instant::now() - Duration::from_secs(5);
        app.keep_users_fresh();
        assert!(app.users_inflight, "and again while the scope is on, so new processes appear");
        app.users_inflight = false;
        app.users_at = Instant::now() - Duration::from_secs(5);
        app.scope = Some(Scope::User { uid: 1000, name: "me".into() });
        app.keep_users_fresh();
        assert!(!app.users_inflight, "a user scope does not need session data");
        drop(keep_alive);
    }

    #[test]
    fn a_hidden_system_account_can_still_be_found_by_searching() {
        let mut app = users_app();
        app.user_query = "postgres".into();
        assert_eq!(app.visible_user_rows().len(), 1);
    }

    #[test]
    fn the_group_most_processes_run_with_is_the_primary_one() {
        let mut a = user_proc(1, 1000, "me", "a");
        a.rgid = 970;
        let mut b = user_proc(2, 1000, "me", "b");
        b.rgid = 1000;
        let mut c = user_proc(3, 1000, "me", "c");
        c.rgid = 1000;
        let app = app_with(vec![a, b, c]);
        assert_eq!(app.primary_gid(1000), Some(1000));
    }

    #[test]
    fn toggling_live_in_the_users_view_asks_for_fresh_data() {
        let mut app = users_app();
        app.view = View::Users;
        app.live = false;
        app.toggle_live();
        assert!(app.live && app.refresh_inflight, "Resume refreshes the list here too");
    }

    #[test]
    fn keys_toggle_tree_pause_and_chooser_and_leave_other_views_alone() {
        let mut app = app_with(vec![proc(1, 0, "a", 0.0)]);
        press(&mut app, Key::T);
        assert!(app.tree);
        press(&mut app, Key::Space);
        assert!(!app.live, "Space pauses");
        press(&mut app, Key::Space);
        assert!(app.live, "Space resumes");
        press(&mut app, Key::C);
        assert!(app.toggle_columns);
        press(&mut app, Key::Slash);
        assert!(app.focus_search);
        app.view = View::Performance;
        app.tree = false;
        press(&mut app, Key::T);
        assert!(!app.tree, "T does nothing on the Performance view");
        press(&mut app, Key::Space);
        assert!(!app.live, "but Space still pauses the graphs");
    }

    #[test]
    fn a_new_and_an_exited_process_are_flagged_and_the_exited_one_lingers() {
        let mut app = app_with(Vec::new());
        // First snapshot: nothing is "new".
        let mut first = sample_of(vec![proc(1, 0, "init", 0.0), proc(2, 1, "old", 0.0)]);
        app.flash_changes(&mut first);
        app.sample = first;
        assert!(app.new_at.is_empty() && app.gone_at.is_empty());
        // Second: 2 exited, 3 appeared.
        let mut second = sample_of(vec![proc(1, 0, "init", 0.0), proc(3, 1, "fresh", 0.0)]);
        app.flash_changes(&mut second);
        app.sample = second;
        assert!(app.new_at.contains_key(&3) && !app.new_at.contains_key(&1));
        assert!(app.gone_at.contains_key(&2));
        assert!(app.sample.processes.iter().any(|p| p.pid == 2), "the exited process stays listed for a moment");
        // Third snapshot, still inside the window: the ghost is carried along, not re-flagged as new.
        let mut third = sample_of(vec![proc(1, 0, "init", 0.0), proc(3, 1, "fresh", 0.0)]);
        app.flash_changes(&mut third);
        app.sample = third;
        assert!(app.sample.processes.iter().any(|p| p.pid == 2));
        // After the flash time both marks and the ghost row go away.
        let ago = Instant::now() - Duration::from_secs(FLASH_SECS + 1);
        app.gone_at.insert(2, ago);
        app.new_at.insert(3, ago);
        app.expire_flashes();
        assert!(app.gone_at.is_empty() && app.new_at.is_empty());
        assert!(!app.sample.processes.iter().any(|p| p.pid == 2));
    }

    #[test]
    fn nothing_is_flagged_after_a_long_pause_or_for_a_reused_pid_that_never_left() {
        let mut app = app_with(Vec::new());
        let mut first = sample_of(vec![proc(1, 0, "init", 0.0)]);
        app.flash_changes(&mut first);
        app.sample = first;
        app.last_snapshot = Some(Instant::now() - Duration::from_secs(60));
        let mut later = sample_of(vec![proc(1, 0, "init", 0.0), proc(9, 1, "since-then", 0.0)]);
        app.flash_changes(&mut later);
        assert!(app.new_at.is_empty(), "a minute later, everything would be 'new'");
        // A pid that exited and was reused: the ghost mark is dropped when the pid is back.
        app.gone_at.insert(9, Instant::now());
        let mut again = sample_of(vec![proc(1, 0, "init", 0.0), proc(9, 1, "reused", 0.0)]);
        app.flash_changes(&mut again);
        assert!(!app.gone_at.contains_key(&9));
    }

    #[test]
    fn a_selected_process_that_exits_is_deselected() {
        let (cmd, _rx) = std::sync::mpsc::channel();
        let (tx, events) = std::sync::mpsc::channel();
        let mut app = ProcessApp::with_channels(cmd, events);
        app.sample = sample_of(vec![proc(1, 0, "init", 0.0), proc(2, 1, "x", 0.0)]);
        app.last_snapshot = Some(Instant::now());
        app.selected = Some(2);
        tx.send(Update::Snapshot(sample_of(vec![proc(1, 0, "init", 0.0)]))).unwrap();
        app.poll();
        assert_eq!(app.selected, None);
        assert!(app.gone_at.contains_key(&2), "still shown, struck through, for a moment");
    }

    #[test]
    fn new_colours_keep_aa_contrast() {
        for theme in [Theme::Dark, Theme::Light] {
            let c = palette_for(theme);
            let pairs = [
                ("gpu on the list", c.gpu, c.bg),
                ("heavy disk on the list", c.block, c.bg),
                ("stopped badge", badge_colors('T', &c).1, badge_colors('T', &c).0),
                ("zombie badge", badge_colors('Z', &c).1, badge_colors('Z', &c).0),
                ("gpu on a new row", c.gpu, c.new_fill),
                ("accent on a new row", c.accent, c.new_fill),
            ];
            for (what, fg, bg) in pairs {
                assert!(contrast(fg, bg) >= 4.5, "{theme:?} {what}: {:.2}", contrast(fg, bg));
            }
        }
    }

    #[test]
    fn the_answer_for_the_newest_selection_is_kept_when_older_ones_arrive_first() {
        let (cmd, _rx) = std::sync::mpsc::channel();
        let (tx, events) = std::sync::mpsc::channel();
        let mut app = ProcessApp::with_channels(cmd, events);
        app.sample = sample_of(vec![proc(1, 0, "a", 0.0), proc(2, 0, "b", 0.0), proc(3, 0, "c", 0.0)]);
        app.request_files(1);
        app.request_files(2);
        app.request_files(3);
        app.select(3);
        for pid in [1, 2, 3] {
            tx.send(Update::Files(ProcessFiles { pid, open: Vec::new(), mapped: Vec::new(), error: None, service: None })).unwrap();
        }
        app.poll();
        assert_eq!(app.files.as_ref().map(|f| f.pid), Some(3), "not stuck on 'Reading open files'");
        assert_eq!(app.files_inflight, None);
    }

    #[test]
    fn an_exited_process_cannot_be_selected() {
        let mut app = app_with(vec![proc(1, 0, "a", 0.0), proc(2, 1, "b", 0.0)]);
        app.gone_at.insert(2, Instant::now());
        app.select(2);
        assert_eq!(app.selected, None);
    }

    #[test]
    fn a_pid_that_came_back_after_exiting_is_new_again() {
        let mut app = app_with(Vec::new());
        let mut first = sample_of(vec![proc(1, 0, "init", 0.0), proc(9, 1, "old", 0.0)]);
        app.flash_changes(&mut first);
        app.sample = first;
        let mut second = sample_of(vec![proc(1, 0, "init", 0.0)]);
        app.flash_changes(&mut second);
        app.sample = second;
        assert!(app.gone_at.contains_key(&9));
        let mut third = sample_of(vec![proc(1, 0, "init", 0.0), proc(9, 1, "reused", 0.0)]);
        app.flash_changes(&mut third);
        assert!(!app.gone_at.contains_key(&9) && app.new_at.contains_key(&9));
        assert_eq!(third.processes.iter().filter(|p| p.pid == 9).count(), 1);
    }

    #[test]
    fn kernel_threads_never_flash() {
        let mut app = app_with(Vec::new());
        let mut first = sample_of(vec![proc(1, 0, "init", 0.0)]);
        app.flash_changes(&mut first);
        app.sample = first;
        let mut worker = proc(50, 2, "kworker", 0.0);
        worker.kernel = true;
        let mut second = sample_of(vec![proc(1, 0, "init", 0.0), worker.clone()]);
        app.flash_changes(&mut second);
        app.sample = second;
        let mut third = sample_of(vec![proc(1, 0, "init", 0.0)]);
        app.flash_changes(&mut third);
        assert!(app.new_at.is_empty() && app.gone_at.is_empty());
        assert!(!third.processes.iter().any(|p| p.pid == 50), "no ghost either");
    }

    #[test]
    fn shortcuts_stay_quiet_while_the_column_chooser_is_open() {
        let mut app = app_with(vec![proc(1, 0, "a", 0.0)]);
        let ctx = Context::default();
        let key = |k| RawInput { events: vec![Event::Key { key: k, physical_key: Some(k), pressed: true, repeat: false, modifiers: Modifiers::NONE }], ..Default::default() };
        let mut out = ctx.run_ui(RawInput::default(), |ui| {
            Popup::open_id(ui.ctx(), Id::unique("columns-popup"));
        });
        out.textures_delta.clear();
        let mut out = ctx.run_ui(key(Key::T), |ui| app.keys(ui.ctx()));
        out.textures_delta.clear();
        assert!(!app.tree, "T is ignored while a popup is open");
    }

    // ---------------------------------------------------------------- ports, history, drives

    use crate::ports::{Listener, Proto};
    use std::net::{IpAddr, Ipv4Addr};

    fn listener(port: u16, addr: Ipv4Addr, uid: u32) -> Listener {
        Listener { proto: Proto::Tcp, addr: IpAddr::V4(addr), port, inode: u64::from(port), uid }
    }

    fn server(pid: i32, name: &str, ports: Vec<Listener>) -> ProcessInfo {
        let mut p = proc(pid, 1, name, 0.0);
        p.ports = Some(ports);
        p
    }

    #[test]
    fn searching_a_port_finds_the_process_that_listens_on_it() {
        let mut app = app_with(vec![server(10, "nginx", vec![listener(8080, Ipv4Addr::UNSPECIFIED, 1000)]), proc(11, 1, "idle", 0.0)]);
        app.query = ":8080".into();
        assert_eq!(pids(&app), vec![10]);
        app.query = "port 8080".into();
        assert_eq!(pids(&app), vec![10]);
        app.query = "8080".into();
        assert_eq!(pids(&app), vec![10], "a bare number finds the port too");
        app.query = "9999".into();
        assert!(pids(&app).is_empty());
    }

    #[test]
    fn who_is_on_port_n_names_the_process_and_how_far_it_reaches() {
        let mut app = app_with(vec![server(10, "nginx", vec![listener(8080, Ipv4Addr::UNSPECIFIED, 1000)])]);
        app.query = "port 8080".into();
        let note = app.port_notice().unwrap();
        assert!(note.contains("nginx (pid 10)") && note.contains("listening on all network interfaces"), "{note}");
        let mut local = app_with(vec![server(10, "dev", vec![listener(3000, Ipv4Addr::LOCALHOST, 1000)])]);
        local.query = ":3000".into();
        assert!(local.port_notice().unwrap().contains("this computer only"));
    }

    #[test]
    fn a_port_owned_by_someone_we_cannot_see_is_said_plainly() {
        let mut app = app_with(vec![proc(1, 0, "systemd", 0.0)]);
        app.sample.unowned_listeners = vec![listener(22, Ipv4Addr::UNSPECIFIED, 0)];
        app.query = ":22".into();
        let note = app.port_notice().unwrap();
        assert!(note.contains("created by root") && note.contains("cannot look into") && note.contains("Run as root"), "{note}");
        assert!(!note.contains("Nothing is listening"), "it is not 'nobody'");
        app.sample.is_root = true;
        let as_root = app.port_notice().unwrap();
        assert!(!as_root.contains("Run as root"), "as root the hint is not 'run as root': {as_root}");
    }

    #[test]
    fn one_local_only_socket_and_one_open_socket_on_a_port_read_as_open() {
        let mut v6: Listener = listener(5000, Ipv4Addr::UNSPECIFIED, 1000);
        v6.addr = "::".parse().unwrap();
        let mut app = app_with(vec![server(10, "dual", vec![listener(5000, Ipv4Addr::LOCALHOST, 1000), v6])]);
        app.query = ":5000".into();
        let note = app.port_notice().unwrap();
        assert!(note.contains("listening on all network interfaces") && !note.contains("this computer only"), "{note}");
    }

    #[test]
    fn a_container_process_is_not_reported_as_having_no_ports() {
        let mut boxed = proc(20, 1, "app-in-container", 0.0);
        boxed.other_netns = true;
        let mut app = app_with(vec![boxed]);
        app.query = ":8080".into();
        let note = app.port_notice().unwrap();
        assert!(note.contains("Nothing is listening") && note.contains("other network namespaces"), "{note}");
    }

    #[test]
    fn nobody_on_a_port_is_only_announced_when_the_question_was_explicit() {
        let mut app = app_with(vec![proc(1, 0, "systemd", 0.0)]);
        app.query = "port 9".into();
        assert_eq!(app.port_notice().as_deref(), Some("Nothing is listening on port 9."));
        app.query = "1234".into();
        assert_eq!(app.port_notice(), None, "a bare number may be a pid: stay quiet");
        app.query = "firefox".into();
        assert_eq!(app.port_notice(), None);
    }

    #[test]
    fn history_is_recorded_after_the_first_snapshot_only_and_skips_ghosts() {
        let (cmd, _rx) = std::sync::mpsc::channel();
        let (tx, events) = std::sync::mpsc::channel();
        let mut app = ProcessApp::with_channels(cmd, events);
        tx.send(Update::Snapshot(sample_of(vec![proc(1, 0, "init", 0.0), proc(2, 1, "x", 5.0)]))).unwrap();
        app.poll();
        assert_eq!(app.proc_history.series(2).len(), 0, "the first snapshot has no CPU rates: not history");
        tx.send(Update::Snapshot(sample_of(vec![proc(1, 0, "init", 0.0), proc(2, 1, "x", 40.0)]))).unwrap();
        app.poll();
        assert_eq!(app.proc_history.series(2).len(), 1);
        assert_eq!(app.proc_history.peak_cpu(2), Some(40.0));
        tx.send(Update::Snapshot(sample_of(vec![proc(1, 0, "init", 0.0)]))).unwrap();
        app.poll();
        assert!(app.gone_at.contains_key(&2), "pid 2 is now a ghost row");
        assert!(app.proc_history.series(2).is_empty(), "a ghost is not recorded and loses its past");
    }

    #[test]
    fn sorting_by_peak_puts_the_process_that_spiked_first_and_unknown_last() {
        let mut app = app_with(vec![proc(1, 0, "quiet", 0.0), proc(2, 0, "spiky", 0.0), proc(3, 0, "new", 0.0)]);
        let base = Instant::now();
        app.proc_history.record(base, [proc(1, 0, "quiet", 1.0), proc(2, 0, "spiky", 2.0)].iter());
        app.proc_history.record(base + Duration::from_secs(2), [proc(1, 0, "quiet", 1.0), proc(2, 0, "spiky", 90.0)].iter());
        app.proc_history.record(base + Duration::from_secs(4), [proc(1, 0, "quiet", 1.0), proc(2, 0, "spiky", 3.0)].iter());
        app.sort = Sort { col: Col::Peak, ascending: false };
        assert_eq!(pids(&app), vec![2, 1, 3], "even though spiky is idle now, it spiked; the unseen one is last");
        app.sort = Sort { col: Col::Growth, ascending: false };
        assert_eq!(pids(&app).last(), Some(&3));
    }

    #[test]
    fn the_column_chooser_offers_the_new_columns_with_their_notes() {
        for col in [Col::Ports, Col::Peak, Col::Growth] {
            let (label, note) = col.menu_entry();
            assert!(!label.is_empty() && note.is_some(), "{col:?}");
        }
    }
}
