//! Alerts: a short list of things that need attention, behind a chip that exists only while
//! there is something to show. Three conditions, all from data this window already reads:
//! a lock with a waiter for 30 s or more, a process in disk wait (D) for 15 s or more, and a
//! user at 80% (near) or 95% (at) of a limit. The window shows them; it never sends a desktop
//! notification and never makes a sound. Times are measured from when this window first saw the
//! condition, so an alert never claims more than the window knows.

use std::collections::HashSet;

use super::users_view::{format_count, format_big, level_mark};
use super::*;
use crate::model::LockPath;
use crate::users::{self, Level};

pub(super) const LOCK_WAIT: Duration = Duration::from_secs(30);
pub(super) const DISK_WAIT: Duration = Duration::from_secs(15);
/// How often the lock and user data are read in the background while no view needs them.
const LOCKS_BACKGROUND: Duration = Duration::from_secs(5);
const USERS_BACKGROUND: Duration = Duration::from_secs(10);

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub(super) enum AlertKey {
    Lock(LockKey),
    /// A process in disk wait: pid and its start time, so a reused pid is a different alert.
    Disk(i32, Option<u64>),
    /// A user near (false) or at (true) a limit. Going from near to at is a new alert.
    User(u32, bool),
}

#[derive(Clone, Debug)]
pub(super) struct Alert {
    pub key: AlertKey,
    /// When this window first saw the condition (locks and disk wait); users have no timer.
    pub since: Option<Instant>,
    /// How long the condition had lasted when the list was last worked out; paused keeps it still.
    pub age: Duration,
    pub title: String,
    pub detail: String,
    /// The user's name, for the title of a limit alert.
    pub level: Level,
}

impl Alert {
    pub(super) fn title(&self) -> String {
        match (&self.key, self.since) {
            (AlertKey::Lock(_), Some(_)) => format!("A lock has had a waiter for {}", duration_text(self.age)),
            (AlertKey::Disk(..), Some(_)) => format!("{} has been in disk wait (D) for {}", self.title, duration_text(self.age)),
            _ => self.title.clone(),
        }
    }
}

/// `42 s`, `3 min`, `2 h`.
pub(super) fn duration_text(d: Duration) -> String {
    let s = d.as_secs();
    match s {
        0..=119 => format!("{s} s"),
        120..=7199 => format!("{} min", s / 60),
        _ => format!("{} h", s / 3600),
    }
}

impl ProcessApp {
    /// Reads the lock list and the limits in the background while Live is on, so a waiter or a
    /// full limit is noticed from any view. Nothing is read while paused.
    pub(super) fn keep_alerts_fresh(&mut self) {
        if !self.live {
            return;
        }
        if self.view != View::Locks && !self.locks_inflight && self.locks_at.elapsed() >= LOCKS_BACKGROUND {
            self.request_locks();
        }
        if self.view != View::Users && !self.users_inflight && self.users_at.elapsed() >= USERS_BACKGROUND && !self.sample.processes.is_empty() {
            self.request_users();
        }
    }

    /// Works out the current alerts. Called every frame while Live; paused keeps the list as it was.
    pub(super) fn update_alerts(&mut self) {
        if !self.live {
            return;
        }
        let now = Instant::now();
        let mut tracked: HashSet<AlertKey> = HashSet::new();
        let mut out: Vec<Alert> = Vec::new();
        let first = |map: &mut HashMap<AlertKey, Instant>, key: &AlertKey| *map.entry(key.clone()).or_insert(now);

        for p in self.sample.processes.iter().filter(|p| !p.kernel && p.state_code == 'D' && !self.gone_at.contains_key(&p.pid)) {
            let key = AlertKey::Disk(p.pid, p.start_ticks);
            let since = first(&mut self.alert_first, &key);
            tracked.insert(key.clone());
            if now.duration_since(since) >= DISK_WAIT {
                out.push(Alert { key, since: Some(since), age: now.duration_since(since), title: p.name.clone(), detail: format!("pid {} · usually a slow disk or network mount", p.pid), level: Level::Amber });
            }
        }
        for row in self.locks.rows.iter().filter(|r| !r.waiters.is_empty()) {
            let key = AlertKey::Lock(row.key());
            let since = first(&mut self.alert_first, &key);
            tracked.insert(key.clone());
            if now.duration_since(since) >= LOCK_WAIT {
                let file = match &row.path {
                    LockPath::Known(p) => locks_view::shorten(p, locks_view::home().as_deref()),
                    LockPath::Hidden => "a file whose path is hidden".to_string(),
                    LockPath::NotFound => "a file whose path is not known".to_string(),
                };
                let holder = if row.pid > 0 { format!("{} ({})", row.process, row.pid) } else { row.process.clone() };
                let n = row.waiters.len();
                out.push(Alert { key, since: Some(since), age: now.duration_since(since), title: String::new(), detail: format!("{file}, held by {holder}; {n} process{} waiting", if n == 1 { "" } else { "es" }), level: Level::Amber });
            }
        }
        // A failed read of the lock list leaves the lock timers alone: one bad read must not restart every 30 s clock.
        if self.locks.error.is_some() {
            tracked.extend(self.alert_first.keys().filter(|k| matches!(k, AlertKey::Lock(_))).cloned());
        }
        self.alert_first.retain(|k, _| tracked.contains(k));
        // The longest waits first.
        out.sort_by_key(|a| a.since);

        if self.alert_users_stale {
            self.alert_users = self.limit_alerts();
            self.alert_users_stale = false;
        }
        let mut limits = self.alert_users.clone();
        limits.sort_by_key(|a| std::cmp::Reverse(a.level == Level::Red));
        let reds = limits.iter().filter(|a| a.level == Level::Red).count();
        let mut all: Vec<Alert> = limits.drain(..reds).collect();
        all.extend(out);
        all.extend(limits);

        // A dismissed alert that no longer applies is forgotten, so it can come back later.
        let present: HashSet<&AlertKey> = all.iter().map(|a| &a.key).collect();
        self.alert_dismissed.retain(|k| present.contains(k));
        all.retain(|a| !self.alert_dismissed.contains(&a.key));
        self.alerts = all;
        if self.alerts.is_empty() {
            self.alerts_open = false;
        }
    }

    fn limit_alerts(&self) -> Vec<Alert> {
        self.all_user_rows()
            .into_iter()
            // Service accounts are left out: a hardened daemon often runs with a deliberately tiny limit (rtkit
            // allows itself 3 tasks), which would be an alert that never goes away. They still show in the Users view.
            .filter(|r| r.warn != Level::Ok && matches!(r.tag, users::Tag::You | users::Tag::Person))
            .filter_map(|r| {
                let w = r.worst.as_ref()?;
                Some(Alert {
                    key: AlertKey::User(r.uid, r.warn == Level::Red),
                    since: None,
                    age: Duration::ZERO,
                    title: format!("{} is at {:.0}% of a limit", r.name, (w.ratio * 100.0).floor()),
                    detail: format!("{}: {} of {} · see Users, Limits", w.what, format_count(w.used), format_big(w.limit)),
                    level: r.warn,
                })
            })
            .collect()
    }

    pub(super) fn dismiss_alert(&mut self, key: &AlertKey) {
        self.alert_dismissed.insert(key.clone());
        self.alerts.retain(|a| &a.key != key);
        if self.alerts.is_empty() {
            self.alerts_open = false;
        }
    }

    /// Opens what the alert is about: the lock, the process, or the user's Limits tab.
    pub(super) fn show_alert(&mut self, key: &AlertKey) {
        self.alerts_open = false;
        match key {
            AlertKey::Lock(lock) => {
                self.lock_filter = LockFilter::All;
                self.lock_query.clear();
                self.show_view(View::Locks);
                self.lock_sel = Some(lock.clone());
                self.pane = Pane::Process;
            }
            AlertKey::Disk(pid, _) => {
                self.query.clear();
                self.only_locks = false;
                self.scope = None;
                self.show_view(View::Processes);
                self.select(*pid);
                self.scroll_to_pid = Some(*pid);
            }
            AlertKey::User(uid, _) => {
                let system = self.all_user_rows().iter().any(|r| r.uid == *uid && r.tag == users::Tag::System);
                if system {
                    self.show_system = true;
                }
                self.user_query.clear();
                self.show_view(View::Users);
                self.user_sel = Some(*uid);
                self.user_tab = UserTab::Limits;
            }
        }
    }
}

/// The chip in the toolbar. Not drawn at all when there is nothing to show.
pub(super) fn bell_chip(ui: &mut Ui, app: &mut ProcessApp, colors: &Palette) {
    if app.alerts.is_empty() {
        return;
    }
    let red = app.alerts.iter().any(|a| a.level == Level::Red);
    let n = app.alerts.len();
    let (fill, text, stroke) = if red { (colors.bad_fill, colors.bad_text, colors.block) } else { (colors.paused_fill, colors.paused_text, colors.warn) };
    let label = format!("      {n} alert{}", if n == 1 { "" } else { "s" });
    let button = egui::Button::new(RichText::new(label).size(13.0).color(text)).fill(fill).stroke(Stroke::new(1.0, stroke)).corner_radius(CornerRadius::same(255));
    let response = ui.add(button).on_hover_text("Things that need attention");
    // A triangle (diamond when something is at a limit): shape as well as colour.
    let c = Pos2::new(response.rect.left() + 17.0, response.rect.center().y);
    let shape = if red {
        vec![c + Vec2::new(0.0, -5.5), c + Vec2::new(5.5, 0.0), c + Vec2::new(0.0, 5.5), c + Vec2::new(-5.5, 0.0)]
    } else {
        vec![c + Vec2::new(0.0, -5.0), c + Vec2::new(5.5, 4.0), c + Vec2::new(-5.5, 4.0)]
    };
    ui.painter().add(egui::Shape::convex_polygon(shape, text, Stroke::NONE));
    if response.clicked() {
        app.alerts_open = !app.alerts_open;
        app.alerts_opened_now = app.alerts_open;
    }
    app.alerts_anchor = Some(response.rect);
}

/// The list under the chip: what, since when, and Show / Dismiss.
pub(super) fn alerts_popup(ctx: &Context, app: &mut ProcessApp, colors: &Palette) {
    if !app.alerts_open {
        return;
    }
    let Some(anchor) = app.alerts_anchor else { return };
    let width = 380.0;
    let mut show: Option<AlertKey> = None;
    let mut dismiss: Option<AlertKey> = None;
    let alerts = app.alerts.clone();
    let paused = !app.live;
    let area = egui::Area::new(Id::unique("alerts-popup"))
        .order(Order::Foreground)
        .pivot(Align2::RIGHT_TOP)
        .fixed_pos(Pos2::new(anchor.right(), anchor.bottom() + 6.0))
        .show(ctx, |ui| {
            Frame::new().fill(colors.panel).stroke(Stroke::new(1.0, colors.line)).corner_radius(CornerRadius::same(10)).inner_margin(Margin::same(10)).show(ui, |ui| {
                ui.set_width(width);
                ui.label(RichText::new(format!("Needs attention · {}", alerts.len())).strong());
                for alert in &alerts {
                    ui.add_space(6.0);
                    Frame::new().fill(colors.well).corner_radius(CornerRadius::same(8)).inner_margin(Margin::symmetric(10, 8)).show(ui, |ui| {
                        ui.set_width(width - 20.0);
                        ui.horizontal(|ui| {
                            level_mark(ui, alert.level, colors);
                            ui.add(egui::Label::new(RichText::new(alert.title()).strong().size(13.5)).wrap());
                        });
                        ui.add(egui::Label::new(RichText::new(&alert.detail).size(12.5).color(colors.muted)).wrap());
                        ui.horizontal(|ui| {
                            if ui.link("Show").clicked() {
                                show = Some(alert.key.clone());
                            }
                            ui.label(RichText::new("·").color(colors.muted));
                            if ui.link("Dismiss").clicked() {
                                dismiss = Some(alert.key.clone());
                            }
                        });
                    });
                }
                ui.add_space(6.0);
                ui.label(RichText::new("Alerts appear only inside this window. A dismissed alert comes back if its condition clears and returns.").size(11.5).color(colors.muted));
                if paused {
                    ui.label(RichText::new("Paused: this list is not updated until you resume.").size(11.5).color(colors.warn));
                }
            });
        });
    if area.response.clicked_elsewhere() && !std::mem::take(&mut app.alerts_opened_now) {
        app.alerts_open = false;
    }
    app.alerts_opened_now = false;
    if let Some(key) = dismiss {
        app.dismiss_alert(&key);
    }
    if let Some(key) = show {
        app.show_alert(&key);
    }
}
