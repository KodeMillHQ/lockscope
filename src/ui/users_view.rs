//! The Users view: who is on this machine, what they run, and whether anything is near a limit.
//! Read-only. The data comes from `crate::users`; this file only lays it out.

use super::*;
use crate::users::{self, Level, Session, Tag, UserRow, UsersQuery};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum UserTab {
    Overview,
    Sessions,
    Privileges,
    Limits,
}

impl UserTab {
    const ALL: [UserTab; 4] = [UserTab::Overview, UserTab::Sessions, UserTab::Privileges, UserTab::Limits];

    fn label(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Sessions => "Sessions",
            Self::Privileges => "Privileges",
            Self::Limits => "Limits",
        }
    }
}

/// "Show their processes" and a session's "Show": the Processes view narrowed to one user or one login.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(super) enum Scope {
    User { uid: u32, name: String },
    Session { uid: u32, id: u32, name: String },
}

impl Scope {
    pub(super) fn label(&self) -> String {
        match self {
            Self::User { name, .. } => format!("User {name}"),
            Self::Session { id, name, .. } => format!("Session {id} of {name}"),
        }
    }
}

/// How often the extra Users data is read while the view is open.
const USERS_EVERY: Duration = Duration::from_secs(2);

impl ProcessApp {
    /// Pids that are only fading out of the process list: not counted as running.
    fn fading(&self) -> HashSet<i32> {
        self.gone_at.keys().copied().collect()
    }

    pub(super) fn request_users(&mut self) {
        if self.users_inflight {
            return;
        }
        let procs = &self.sample.processes;
        let running: Vec<&ProcessInfo> = procs.iter().filter(|p| !p.kernel && !self.gone_at.contains_key(&p.pid)).collect();
        let mut probe: Vec<(u32, i32)> = Vec::new();
        for p in &running {
            if !probe.iter().any(|(uid, _)| *uid == p.ruid) {
                probe.push((p.ruid, p.pid));
            }
        }
        let query = UsersQuery {
            pids: running.iter().map(|p| p.pid).collect(),
            fd_pids: running.iter().filter(|p| p.fd_count.is_some()).map(|p| p.pid).collect(),
            uids: probe.iter().map(|(uid, _)| *uid).collect(),
            nproc_probe: probe,
        };
        if self.cmd.send(Request::Users(query)).is_ok() {
            self.users_inflight = true;
            self.users_at = Instant::now();
        }
    }

    /// Ask again when the data is two seconds old (and the app is live).
    pub(super) fn keep_users_fresh(&mut self) {
        let needed = self.view == View::Users || matches!(self.scope, Some(Scope::Session { .. }));
        if needed && self.live && !self.users_inflight && self.users_at.elapsed() >= USERS_EVERY {
            self.request_users();
        }
    }

    pub(super) fn all_user_rows(&self) -> Vec<UserRow> {
        let skip = self.fading();
        let sessions = users::build_sessions(&self.users, &self.sample.processes, &skip);
        let mut rows = users::user_rows(&self.sample.processes, &skip, &self.sample.self_user, &sessions, &self.users);
        rows.sort_by(|a, b| b.cpu.total_cmp(&a.cpu).then(a.uid.cmp(&b.uid)));
        rows
    }

    /// The rows the list shows: system accounts only when asked for, and the search applied.
    pub(super) fn visible_user_rows(&self) -> Vec<UserRow> {
        let q = self.user_query.trim().to_lowercase();
        let groups = self.users.groups.as_deref().unwrap_or(&[]);
        self.all_user_rows()
            .into_iter()
            .filter(|r| self.show_system || !q.is_empty() || r.tag != Tag::System)
            .filter(|r| {
                q.is_empty()
                    || r.name.to_lowercase().contains(&q)
                    || r.uid.to_string() == q
                    || users::groups_of(&r.name, self.primary_gid(r.uid), groups).iter().any(|g| g.to_lowercase().contains(&q))
            })
            .collect()
    }

    /// The group most of the user's processes run with (a service or `sg` may differ).
    pub(super) fn primary_gid(&self, uid: u32) -> Option<u32> {
        let mut counts: HashMap<u32, usize> = HashMap::new();
        for p in self.sample.processes.iter().filter(|p| p.ruid == uid && !p.kernel) {
            *counts.entry(p.rgid).or_default() += 1;
        }
        counts.into_iter().max_by_key(|(gid, n)| (*n, std::cmp::Reverse(*gid))).map(|(gid, _)| gid)
    }

    /// The selected user, or yourself when nothing is selected yet.
    pub(super) fn selected_user(&self, rows: &[UserRow]) -> Option<u32> {
        self.user_sel.filter(|uid| rows.iter().any(|r| r.uid == *uid)).or_else(|| rows.iter().find(|r| r.tag == Tag::You).or(rows.first()).map(|r| r.uid))
    }

    pub(super) fn move_user(&mut self, delta: isize) {
        let rows = self.visible_user_rows();
        if rows.is_empty() {
            return;
        }
        let at = self.selected_user(&rows).and_then(|uid| rows.iter().position(|r| r.uid == uid)).unwrap_or(0);
        let next = (at as isize + delta).clamp(0, rows.len() as isize - 1) as usize;
        self.user_sel = Some(rows[next].uid);
    }

    /// Whether the Processes view's scope lets this process through.
    pub(super) fn in_scope(&self, p: &ProcessInfo) -> bool {
        match &self.scope {
            None => true,
            Some(Scope::User { uid, .. }) => p.ruid == *uid,
            Some(Scope::Session { uid, id, .. }) => self.users.session_of.get(&p.pid) == Some(&(*uid, *id)),
        }
    }

    pub(super) fn show_scope(&mut self, scope: Scope) {
        self.scope = Some(scope);
        self.query.clear();
        self.only_locks = false;
        self.request_users();
        self.show_view(View::Processes);
    }
}

fn level_color(level: Level, colors: &Palette) -> Color32 {
    match level {
        Level::Ok => colors.accent,
        Level::Amber => colors.warn,
        Level::Red => colors.block,
    }
}

/// A small shape that says how close a limit is without colour: a circle for OK, a triangle for
/// near a limit, a diamond for at a limit. Always shown together with the words of `level_word`.
pub(super) fn level_mark(ui: &mut Ui, level: Level, colors: &Palette) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(12.0), Sense::hover());
    let c = rect.center();
    let color = level_color(level, colors);
    let painter = ui.painter();
    match level {
        Level::Ok => {
            painter.circle_stroke(c, 4.0, Stroke::new(1.5, color));
        }
        Level::Amber => {
            painter.add(egui::Shape::convex_polygon(vec![c + Vec2::new(0.0, -5.0), c + Vec2::new(5.5, 4.0), c + Vec2::new(-5.5, 4.0)], color, Stroke::NONE));
        }
        Level::Red => {
            painter.add(egui::Shape::convex_polygon(vec![c + Vec2::new(0.0, -5.5), c + Vec2::new(5.5, 0.0), c + Vec2::new(0.0, 5.5), c + Vec2::new(-5.5, 0.0)], color, Stroke::NONE));
        }
    }
    response
}

/// `At limit` with its shape, in the colour of the level, for a table cell or a heading line.
pub(super) fn level_label(ui: &mut Ui, level: Level, colors: &Palette) {
    level_mark(ui, level, colors);
    let text = RichText::new(users::level_word(level)).size(12.5);
    ui.label(if level == Level::Ok { text.color(colors.muted) } else { text.color(level_color(level, colors)).strong() });
}

/// A small horizontal bar, `ratio` of the way full.
fn bar(ui: &mut Ui, ratio: f32, color: Color32, colors: &Palette) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(110.0, 6.0), Sense::hover());
    ui.painter().rect_filled(rect, CornerRadius::same(3), colors.well);
    let mut filled = rect;
    filled.set_width((rect.width() * ratio.clamp(0.0, 1.0)).max(if ratio > 0.0 { 2.0 } else { 0.0 }));
    ui.painter().rect_filled(filled, CornerRadius::same(3), color);
}

pub(super) fn format_count(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// `unlimited` for the all-ones value `/proc/<pid>/limits` uses.
pub(super) fn format_big(n: u64) -> String {
    if n == u64::MAX {
        "unlimited".to_string()
    } else {
        format_count(n)
    }
}

// ------------------------------------------------------------------ the list

pub(super) fn user_table(ui: &mut Ui, app: &mut ProcessApp, colors: &Palette) {
    let rows = app.visible_user_rows();
    if rows.is_empty() {
        let text = if app.sample.processes.is_empty() { "Reading processes…" } else { "No user matches that search." };
        ui.label(text);
        return;
    }
    let selected = app.selected_user(&rows);
    let mut pick = None;
    // Narrow windows drop the least important columns first: Ports, GPU, Disk, Sessions.
    let mut widths = vec![("Sessions", 74.0), ("Procs", 58.0), ("CPU", 64.0), ("Memory", 78.0), ("Disk", 82.0), ("GPU", 48.0), ("Ports", 52.0), ("Elevated", 70.0), ("Limits", 104.0)];
    let room = ui.available_width() - 180.0;
    for drop in ["Ports", "GPU", "Disk", "Sessions"] {
        if widths.iter().map(|(_, w)| w + TABLE_GAP).sum::<f32>() > room {
            widths.retain(|(n, _)| *n != drop);
        }
    }
    let shown: Vec<&str> = widths.iter().map(|(n, _)| *n).collect();
    let mut table = TableBuilder::new(ui)
        .id_salt("users")
        .striped(true)
        .sense(Sense::click())
        .cell_layout(Layout::left_to_right(Align::Center))
        .column(Column::remainder().at_least(140.0).resizable(false));
    for (_, w) in widths {
        table = table.column(Column::exact(w));
    }
    table
        .header(ROW_HEIGHT, |mut header| {
            header.col(|ui| {
                ui.label(RichText::new("User").strong());
            });
            for name in shown.iter().copied() {
                header.col(|ui| {
                    // Every number is right-aligned; the words under Limits start at the left.
                    let direction = if name == "Limits" { Layout::left_to_right(Align::Center) } else { Layout::right_to_left(Align::Center) };
                    ui.with_layout(direction, |ui| {
                        // The list is ordered by CPU, so that is the column marked.
                        let color = if name == "CPU" { colors.accent } else { colors.text };
                        ui.label(RichText::new(name).strong().color(color));
                    });
                });
            }
        })
        .body(|body| {
            body.rows(ROW_HEIGHT, rows.len(), |mut row| {
                let r = &rows[row.index()];
                row.set_selected(selected == Some(r.uid));
                row.col(|ui| {
                    ui.add(egui::Label::new(RichText::new(&r.name)).truncate());
                    if r.name != r.uid.to_string() {
                        ui.label(RichText::new(r.uid.to_string()).monospace().size(12.0).color(colors.muted));
                    }
                    match r.tag {
                        Tag::You => badge(ui, "you", colors.sel, Color32::WHITE),
                        Tag::Root => badge(ui, "root", colors.bad_fill, colors.bad_text),
                        Tag::System => badge(ui, "system", colors.well, colors.muted),
                        Tag::Person => {}
                    }
                    if r.warn != Level::Ok && !shown.contains(&"Limits") {
                        level_mark(ui, r.warn, colors).on_hover_text(format!("{}: see the Limits tab", users::level_word(r.warn)));
                    }
                });
                let right = |ui: &mut Ui, text: RichText| {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| ui.label(text));
                };
                if shown.contains(&"Sessions") {
                    row.col(|ui| right(ui, if r.sessions == 0 { RichText::new("—").color(colors.muted) } else { RichText::new(r.sessions.to_string()) }));
                }
                row.col(|ui| right(ui, RichText::new(r.procs.to_string())));
                row.col(|ui| right(ui, RichText::new(format_cpu(r.cpu))));
                row.col(|ui| right(ui, RichText::new(format_kib(r.mem_kib))));
                if shown.contains(&"Disk") {
                    row.col(|ui| match table::format_disk(r.disk_bps) {
                    Some(text) => right(ui, RichText::new(text)),
                    None => {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(RichText::new("—").color(colors.muted)).on_hover_text("Not readable: other users' processes (needs root)");
                        });
                    }
                });
                }
                if shown.contains(&"GPU") {
                    row.col(|ui| match table::format_gpu(r.gpu_pct) {
                    Some(text) => right(ui, RichText::new(text).color(colors.gpu)),
                    None => {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(RichText::new("—").color(colors.muted)).on_hover_text("No GPU use measured, or not readable");
                        });
                    }
                });
                }
                if shown.contains(&"Ports") {
                    row.col(|ui| match r.ports {
                    Some(n) => right(ui, RichText::new(n.to_string())),
                    None => {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(RichText::new("—").color(colors.muted)).on_hover_text("Sockets are readable for your own processes only");
                        });
                    }
                });
                }
                row.col(|ui| {
                    let text = if r.elevated == 0 { RichText::new("—").color(colors.muted) } else if r.tag == Tag::Root { RichText::new(r.elevated.to_string()).color(colors.muted) } else { RichText::new(r.elevated.to_string()).color(colors.warn) };
                    right(ui, text);
                });
                if shown.contains(&"Limits") {
                    row.col(|ui| {
                        level_label(ui, r.warn, colors);
                        if let Some(w) = &r.worst {
                            ui.response().on_hover_text(format!("Closest: {} at {} of {} ({:.0}%)", w.what, format_count(w.used), format_big(w.limit), w.ratio * 100.0));
                        }
                    });
                }
                if row.response().clicked() {
                    pick = Some(r.uid);
                }
            });
        });
    if let Some(uid) = pick {
        app.user_sel = Some(uid);
    }
}

fn badge(ui: &mut Ui, text: &str, fill: Color32, color: Color32) {
    ui.label(RichText::new(text).size(11.0).color(color).background_color(fill));
}

// ------------------------------------------------------------------ the pane

pub(super) fn user_pane(ui: &mut Ui, app: &mut ProcessApp, colors: &Palette) {
    let rows = app.visible_user_rows();
    let Some(uid) = app.selected_user(&rows) else {
        ui.add_space(12.0);
        ui.label(RichText::new("No user to show yet.").color(colors.muted));
        return;
    };
    let Some(row) = rows.iter().find(|r| r.uid == uid).cloned() else { return };
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        for tab_kind in UserTab::ALL {
            if tab(ui, tab_kind.label(), app.user_tab == tab_kind, None, colors).clicked() {
                app.user_tab = tab_kind;
            }
        }
    });
    ui.separator();
    let skip = app.fading();
    let sessions: Vec<Session> = users::build_sessions(&app.users, &app.sample.processes, &skip).into_iter().filter(|s| s.uid == uid).collect();
    let mut action: Option<Scope> = None;
    let mut go_tab: Option<UserTab> = None;
    ScrollArea::vertical().id_salt("user-pane").auto_shrink([false, false]).show(ui, |ui| {
        Frame::new().inner_margin(Margin::symmetric(14, 10)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new(&row.name).strong().size(18.0));
                if row.name != row.uid.to_string() {
                    ui.label(RichText::new(format!("uid {}", row.uid)).monospace().color(colors.muted));
                } else {
                    ui.label(RichText::new("no name on record").color(colors.muted));
                }
                match row.tag {
                    Tag::You => badge(ui, "you", colors.sel, Color32::WHITE),
                    Tag::Root => badge(ui, "root", colors.bad_fill, colors.bad_text),
                    Tag::System => badge(ui, "system", colors.well, colors.muted),
                    Tag::Person => {}
                }
            });
            match app.user_tab {
                UserTab::Overview => overview(ui, app, colors, &row, &sessions, &mut action, &mut go_tab),
                UserTab::Sessions => sessions_tab(ui, app, colors, &row, &sessions, &mut action),
                UserTab::Privileges => privileges_tab(ui, app, colors, &row),
                UserTab::Limits => limits_tab(ui, app, colors, &row),
            }
        });
    });
    if let Some(tab_kind) = go_tab {
        app.user_tab = tab_kind;
    }
    if let Some(scope) = action {
        app.show_scope(scope);
    }
}

fn kv(ui: &mut Ui, colors: &Palette, label: &str, add: impl FnOnce(&mut Ui)) {
    ui.label(RichText::new(label).color(colors.muted));
    ui.horizontal_wrapped(add);
    ui.end_row();
}

fn note(ui: &mut Ui, colors: &Palette, text: &str) {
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

fn heading(ui: &mut Ui, colors: &Palette, text: &str) {
    ui.add_space(8.0);
    ui.label(RichText::new(text.to_uppercase()).size(11.5).color(colors.muted));
    ui.add_space(2.0);
}

fn overview(ui: &mut Ui, app: &ProcessApp, colors: &Palette, row: &UserRow, sessions: &[Session], action: &mut Option<Scope>, go_tab: &mut Option<UserTab>) {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let skip = app.fading();
    let mine: Vec<&ProcessInfo> = app.sample.processes.iter().filter(|p| p.ruid == row.uid && !p.kernel && !skip.contains(&p.pid)).collect();
    let groups = match &app.users.groups {
        Some(all) => {
            let list = users::groups_of(&row.name, app.primary_gid(row.uid), all);
            if list.is_empty() { "none listed".to_string() } else { list.join(", ") }
        }
        None => "not available (/etc/group cannot be read)".to_string(),
    };
    let last = match app.users.lastlog.get(&row.uid) {
        Some(users::Lastlog::Found(l)) => {
            let place = if l.line.is_empty() { String::new() } else { format!(" · {}", l.line) };
            Some(format!("{}{place}", table::format_started(l.time, now)))
        }
        _ => None,
    };
    let last_state = app.users.lastlog.get(&row.uid).cloned();
    let read: Vec<f64> = mine.iter().filter_map(|p| p.disk_read_bps).collect();
    let write: Vec<f64> = mine.iter().filter_map(|p| p.disk_write_bps).collect();
    let open_ports = privileges_for(app, row.uid).network.len();
    ui.add_space(6.0);
    egui::Grid::new("user-facts").num_columns(2).spacing([12.0, 5.0]).show(ui, |ui| {
        kv(ui, colors, "Groups", |ui| {
            ui.label(&groups);
        });
        kv(ui, colors, "Last login", |ui| match &last {
            Some(text) => {
                ui.label(text);
            }
            None if !users::LAYOUT_KNOWN || last_state == Some(users::Lastlog::Unreadable) => {
                ui.label(RichText::new("not readable").color(colors.muted));
            }
            None if !app.users.lastlog_present => {
                ui.label(RichText::new("not recorded").color(colors.muted));
                ui.label(RichText::new("(lastlog is empty on this system)").color(colors.muted).size(12.0));
            }
            None if last_state.is_none() => {
                ui.label(RichText::new("…").color(colors.muted));
            }
            None => {
                ui.label(RichText::new("never").color(colors.muted));
            }
        });
        kv(ui, colors, "Sessions", |ui| {
            ui.label(format!("{} active", sessions.len()));
            if !sessions.is_empty() && ui.link("see Sessions").clicked() {
                *go_tab = Some(UserTab::Sessions);
            }
        });
        kv(ui, colors, "Processes", |ui| {
            ui.label(row.procs.to_string());
            ui.label(RichText::new(format!("· {} threads", format_count(u64::from(row.threads)))).color(colors.muted));
        });
        kv(ui, colors, "CPU / GPU", |ui| {
            ui.label(format_cpu(row.cpu));
            match table::format_gpu(row.gpu_pct) {
                Some(g) => ui.label(RichText::new(format!("· {g} GPU")).color(colors.gpu)),
                None => ui.label(RichText::new("· GPU not measured").color(colors.muted)),
            };
        });
        kv(ui, colors, "Memory", |ui| {
            ui.label(format!("{} resident", format_kib(row.mem_kib)));
        });
        kv(ui, colors, "Disk", |ui| match (read.is_empty(), write.is_empty()) {
            (false, false) => {
                ui.label(format!(
                    "read {} · write {}",
                    table::format_disk(Some(read.iter().sum())).unwrap_or_default(),
                    table::format_disk(Some(write.iter().sum())).unwrap_or_default()
                ));
            }
            _ => {
                ui.label(RichText::new("not readable").color(colors.muted)).on_hover_text("Another user's processes: their I/O counters need root");
            }
        });
        kv(ui, colors, "Listening", |ui| match row.ports {
            Some(n) => {
                ui.label(format!("{n} port{}", if n == 1 { "" } else { "s" }));
                if open_ports > 0 {
                    ui.label(RichText::new(format!("· {open_ports} open to the network")).color(colors.warn));
                }
            }
            None => {
                ui.label(RichText::new("not readable").color(colors.muted)).on_hover_text("Sockets are readable for your own processes only");
            }
        });
    });
    heading(ui, colors, "Using the most right now");
    let mut top = mine.clone();
    top.sort_by(|a, b| b.cpu_pct.total_cmp(&a.cpu_pct).then(b.rss_kib.cmp(&a.rss_kib)));
    for p in top.iter().take(3) {
        ui.horizontal(|ui| {
            ui.add(egui::Label::new(&p.name).truncate());
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(RichText::new(format_kib(p.rss_kib)).color(colors.muted));
                ui.label(format_cpu(p.cpu_pct));
            });
        });
    }
    ui.add_space(10.0);
    if ui.button("Show their processes").clicked() {
        *action = Some(Scope::User { uid: row.uid, name: row.name.clone() });
    }
    note(ui, colors, "Read-only. Nothing here changes an account or ends anything.");
}

fn sessions_tab(ui: &mut Ui, app: &ProcessApp, colors: &Palette, row: &UserRow, sessions: &[Session], action: &mut Option<Scope>) {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    heading(ui, colors, &format!("{} active session{}", sessions.len(), if sessions.len() == 1 { "" } else { "s" }));
    if sessions.is_empty() {
        ui.label(RichText::new("No login sessions found for this user.").color(colors.muted));
    }
    for s in sessions {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(s.kind.label()).strong());
                    let place = match (&s.tty, &s.host) {
                        (Some(tty), Some(host)) => format!("· {tty} from {host}"),
                        (Some(tty), None) => format!("· {tty}"),
                        (None, _) => format!("· session {}", s.id),
                    };
                    ui.label(RichText::new(place).color(colors.muted));
                });
                let since = s.since.map(|t| format!("since {}", table::format_started(t, now))).unwrap_or_else(|| "start time unknown".into());
                ui.label(RichText::new(format!("{since} · {} processes · {} CPU", s.pids.len(), format_cpu(s.cpu))).size(12.5).color(colors.muted));
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.link("Show").clicked() {
                    *action = Some(Scope::Session { uid: row.uid, id: s.id, name: row.name.clone() });
                }
            });
        });
        ui.separator();
    }
    let source = match &app.users.utmp {
        Some(_) => "A session is the set of processes the kernel tagged with one login. The tty, remote host and login time come from /run/utmp. Graphical logins often have no utmp row, so they are found from the process tags alone and show no host.",
        None => "A session is the set of processes the kernel tagged with one login. /run/utmp cannot be read here, so there is no tty or host.",
    };
    note(ui, colors, source);
    note(ui, colors, "There is no \"end session\" here. To close one, end its processes with End process, as you do today (SIGTERM, with a confirm).");
}

fn privileges_for(app: &ProcessApp, uid: u32) -> users::Privileges {
    users::privileges(uid, &app.sample.processes, &app.fading())
}

fn priv_rows(ui: &mut Ui, colors: &Palette, items: &[users::PrivItem], detail_color: Color32) {
    for item in items {
        ui.horizontal(|ui| {
            ui.add(egui::Label::new(&item.name).truncate());
            ui.label(RichText::new(format!("pid {}", item.pid)).monospace().size(12.0).color(colors.muted));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(RichText::new(&item.detail).color(detail_color));
            });
        });
        ui.separator();
    }
}

fn privileges_tab(ui: &mut Ui, app: &ProcessApp, colors: &Palette, row: &UserRow) {
    let privs = privileges_for(app, row.uid);
    if row.tag == Tag::Root {
        heading(ui, colors, "Runs as root");
        ui.label(RichText::new(format!("All {} processes of this user run with full privileges.", row.procs)).color(colors.muted));
    } else {
        heading(ui, colors, &format!("Runs as a different user ({})", privs.different_user.len()));
        priv_rows(ui, colors, &privs.different_user, colors.block);
        if privs.different_user.is_empty() {
            ui.label(RichText::new("none").color(colors.muted));
        }
        heading(ui, colors, &format!("Extra capabilities ({})", privs.capabilities.len()));
        priv_rows(ui, colors, &privs.capabilities, colors.muted);
        if privs.capabilities.is_empty() {
            ui.label(RichText::new("none").color(colors.muted));
        }
    }
    heading(ui, colors, &format!("Open to the network ({})", privs.network.len()));
    priv_rows(ui, colors, &privs.network, colors.warn);
    match row.ports {
        None => {
            ui.label(RichText::new("Not readable: sockets are visible for your own processes only. Run as root to see these.").color(colors.muted));
        }
        Some(_) if privs.network.is_empty() => {
            ui.label(RichText::new("nothing listens beyond this computer").color(colors.muted));
        }
        Some(_) => {}
    }
    note(
        ui,
        colors,
        "Reads the effective user and capability sets the kernel shows in /proc/<pid>/status, which are readable for every process. \"net raw\" is CAP_NET_RAW. Open to the network lists TCP listeners on all interfaces or a specific address, not UDP and not loopback.",
    );
}

fn limits_tab(ui: &mut Ui, app: &ProcessApp, colors: &Palette, row: &UserRow) {
    let skip = app.fading();
    heading(ui, colors, "Tasks (processes and threads)");
    match app.users.nproc_soft.get(&row.uid) {
        Some(limit) => {
            let ratio = users::ratio(u64::from(row.threads), *limit);
            let level = users::level(ratio);
            ui.horizontal(|ui| {
                ui.label(format!("{} of {} allowed", format_count(u64::from(row.threads)), format_big(*limit)));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| bar(ui, ratio, level_color(level, colors), colors));
            });
            ui.horizontal(|ui| {
                level_label(ui, level, colors);
                if *limit != u64::MAX {
                    ui.label(RichText::new(format!("({:.0}%)", ratio * 100.0)).size(12.5).color(colors.muted));
                }
            });
        }
        None => {
            ui.label(format!("{}", format_count(u64::from(row.threads))));
            ui.label(RichText::new("limit not read yet").color(colors.muted));
        }
    }
    heading(ui, colors, "Open files, closest to the limit");
    let limit_rows = users::nofile_rows(row.uid, &app.sample.processes, &skip, &app.users, 5);
    for r in &limit_rows {
        let ratio = users::ratio(r.used, r.limit);
        let color = level_color(users::level(ratio), colors);
        ui.horizontal(|ui| {
            ui.add(egui::Label::new(&r.name).truncate());
            ui.label(RichText::new(format!("pid {}", r.pid)).monospace().size(12.0).color(colors.muted));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                bar(ui, ratio, color, colors);
                let text = RichText::new(format!("{} / {}", format_count(r.used), format_big(r.limit)));
                ui.label(if users::level(ratio) == Level::Ok { text } else { text.color(color).strong() });
                level_label(ui, users::level(ratio), colors);
            });
        });
        ui.separator();
    }
    let uncounted = users::uncounted(row.uid, &app.sample.processes, &skip);
    if limit_rows.is_empty() {
        ui.label(RichText::new("—").color(colors.muted)).on_hover_text("Descriptors can be counted for your own processes only");
        let reason = if row.tag == Tag::You || app.sample.is_root { "No open-file counts yet." } else { "Open files can be counted for your own processes only. Run as root to see everyone's." };
        ui.label(RichText::new(reason).color(colors.muted));
    } else if uncounted > 0 {
        ui.label(RichText::new(format!("{uncounted} of this user's processes could not be counted (protected or another user's).")).size(12.5).color(colors.muted));
    }
    heading(ui, colors, "Whole machine");
    if let Some((allocated, max)) = app.users.files_allocated {
        ui.horizontal(|ui| {
            ui.label("Open files");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if max >= 1_000_000_000_000_000 {
                    ui.label(format!("{} · no practical limit", format_count(allocated)));
                } else {
                    ui.label(format!("{} of {}", format_count(allocated), format_count(max)));
                }
            });
        });
    }
    if let Some(max) = app.users.pid_max {
        ui.horizontal(|ui| {
            ui.label("Process ids");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(format!("{} of {}", format_count(app.sample.processes.iter().filter(|p| !app.gone_at.contains_key(&p.pid)).map(|p| u64::from(p.threads.max(1))).sum::<u64>()), format_count(max)));
            });
        });
    }
    note(
        ui,
        colors,
        "The limit is each process's own soft limit from /proc/<pid>/limits, readable for every process. Counting open files needs a process's descriptors, so that part is yours only. Near a limit (a triangle, amber) from 80%, at a limit (a diamond, red) from 95%.",
    );
}

/// The status bar line for this view.
pub(super) fn status_text(app: &ProcessApp) -> (usize, usize) {
    if app.view != View::Users {
        return (0, 0);
    }
    let all = app.all_user_rows();
    let hidden = if app.show_system { 0 } else { all.iter().filter(|r| r.tag == Tag::System).count() };
    (all.len() - hidden, hidden)
}
