//! The shortcut help (`?`) and the command palette (Ctrl+K).
//!
//! The palette runs commands that already exist (go to a view, check a file, pause, settings,
//! tree) and jumps to a process by name, pid or port. It searches only the processes already in
//! memory, adds no read of its own, and cannot end a process: that stays behind the confirm
//! click in the process pane.

use super::*;

// ------------------------------------------------------------------ commands

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Command {
    Processes,
    Users,
    Locks,
    Network,
    Deleted,
    Performance,
    CheckFile,
    Pause,
    Settings,
    Help,
    Tree,
    Refresh,
    ClearCheck,
    MarkVisible,
    ClearMarks,
    EndMarked,
}

impl Command {
    const ALL: [Command; 16] = [
        Command::Processes,
        Command::Users,
        Command::Locks,
        Command::Network,
        Command::Deleted,
        Command::Performance,
        Command::CheckFile,
        Command::Pause,
        Command::Settings,
        Command::Help,
        Command::Tree,
        Command::Refresh,
        Command::ClearCheck,
        Command::MarkVisible,
        Command::ClearMarks,
        Command::EndMarked,
    ];

    fn label(self, live: bool) -> &'static str {
        match self {
            Self::Processes => "Go to Processes",
            Self::Users => "Go to Users",
            Self::Locks => "Go to Locks",
            Self::Network => "Go to Network",
            Self::Deleted => "Go to Deleted files",
            Self::Performance => "Go to Performance",
            Self::CheckFile => "Check a file…",
            Self::Pause if live => "Pause live updates",
            Self::Pause => "Resume live updates",
            Self::Settings => "Open Settings",
            Self::Help => "Show keyboard shortcuts",
            Self::Tree => "Toggle Tree view",
            Self::Refresh => "Refresh now",
            Self::ClearCheck => "Clear the file check",
            Self::MarkVisible => "Mark every process shown",
            Self::ClearMarks => "Clear marks",
            Self::EndMarked => "End marked processes…",
        }
    }

    fn key(self) -> &'static str {
        match self {
            Self::Processes | Self::Performance => "",
            Self::Users => "U",
            Self::Locks => "L",
            Self::Network => "N",
            Self::Deleted => "D",
            Self::CheckFile => "Ctrl L",
            Self::Pause => "Space",
            Self::Settings => "Ctrl ,",
            Self::Help => "?",
            Self::Tree => "T",
            Self::Refresh => "F5",
            Self::ClearCheck | Self::ClearMarks => "Esc",
            Self::MarkVisible => "Ctrl A",
            Self::EndMarked => "",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Item {
    Process(i32),
    Command(Command),
}

impl ProcessApp {
    pub(super) fn open_palette(&mut self) {
        self.palette_open = true;
        self.palette_query.clear();
        self.palette_sel = 0;
        self.palette_focus = true;
        self.help_open = false;
        // Other popups give way, so Esc closes the palette and nothing else.
        self.alerts_open = false;
        self.recent_open = false;
    }

    /// What the palette lists for the text typed so far: matching processes first, then commands.
    pub(super) fn palette_items(&self) -> Vec<Item> {
        let q = self.palette_query.trim().to_lowercase();
        let mut items = Vec::new();
        if !q.is_empty() {
            let port = ports::port_query(&q);
            let mut found: Vec<(&ProcessInfo, u8)> = self
                .sample
                .processes
                .iter()
                .filter(|p| !self.gone_at.contains_key(&p.pid))
                .filter_map(|p| {
                    let name = p.name.to_lowercase();
                    let rank = if p.pid.to_string() == q {
                        0
                    } else if name.starts_with(&q) {
                        1
                    } else if name.contains(&q) {
                        2
                    } else if port.is_some_and(|port| p.ports.as_ref().is_some_and(|l| ports::uses_port(l, port))) {
                        3
                    } else {
                        return None;
                    };
                    Some((p, rank))
                })
                .collect();
            found.sort_by(|a, b| a.1.cmp(&b.1).then(b.0.cpu_pct.total_cmp(&a.0.cpu_pct)).then(a.0.pid.cmp(&b.0.pid)));
            items.extend(found.into_iter().take(6).map(|(p, _)| Item::Process(p.pid)));
        }
        let has_check = !matches!(self.drop, DropState::Idle);
        items.extend(
            Command::ALL
                .into_iter()
                .filter(|c| *c != Command::ClearCheck || has_check)
                .filter(|c| !matches!(c, Command::ClearMarks | Command::EndMarked) || !self.marks.is_empty())
                .filter(|c| q.is_empty() || c.label(self.live).to_lowercase().contains(&q))
                .map(Item::Command),
        );
        items
    }

    pub(super) fn run_command(&mut self, command: Command, ctx: &Context) {
        match command {
            Command::Processes => self.show_view(View::Processes),
            Command::Users => self.show_view(View::Users),
            Command::Locks => self.show_view(View::Locks),
            Command::Network => self.show_view(View::Network),
            Command::Deleted => self.show_view(View::Deleted),
            Command::Performance => self.show_view(View::Performance),
            Command::CheckFile => self.focus_path = true,
            Command::Pause => self.toggle_live(),
            Command::Settings => self.open_settings(),
            Command::Help => self.help_open = true,
            Command::Tree => {
                self.show_view(View::Processes);
                self.tree = !self.tree;
            }
            Command::Refresh => {
                self.request_refresh();
                match self.view {
                    View::Users => self.request_users(),
                    View::Locks => self.request_locks(),
                    View::Network => self.request_network(),
                    View::Deleted => self.request_space(),
                    View::Performance => self.refresh_metrics(),
                    View::Processes => {}
                }
            }
            Command::ClearCheck => self.clear_check(),
            Command::MarkVisible => {
                self.show_view(View::Processes);
                let rows = self.display_rows();
                self.mark_visible(&rows);
            }
            Command::ClearMarks => self.clear_marks(),
            Command::EndMarked => self.begin_end_marked(),
        }
        let _ = ctx;
    }

    pub(super) fn run_item(&mut self, item: &Item, ctx: &Context) {
        self.palette_open = false;
        match item {
            Item::Command(c) => self.run_command(*c, ctx),
            Item::Process(pid) => {
                if !self.sample.processes.iter().any(|p| p.pid == *pid) {
                    self.notice = Some(("That process has ended.".into(), Instant::now()));
                    return;
                }
                self.query.clear();
                self.only_locks = false;
                self.scope = None;
                self.show_view(View::Processes);
                self.select(*pid);
                self.scroll_to_pid = Some(*pid);
            }
        }
    }

    /// Keys of the palette and the help. They own the keyboard while open. Returns true when one is open.
    pub(super) fn overlay_keys(&mut self, ctx: &Context) -> bool {
        if self.help_open {
            if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Escape)) {
                self.help_open = false;
            }
            return true;
        }
        if !self.palette_open {
            return false;
        }
        let (esc, down, up, enter) = ctx.input_mut(|i| {
            (
                i.consume_key(Modifiers::NONE, Key::Escape),
                i.consume_key(Modifiers::NONE, Key::ArrowDown),
                i.consume_key(Modifiers::NONE, Key::ArrowUp),
                i.consume_key(Modifiers::NONE, Key::Enter),
            )
        });
        if esc {
            self.palette_open = false;
            return true;
        }
        let items = self.palette_items();
        if down {
            self.palette_sel = (self.palette_sel + 1).min(items.len().saturating_sub(1));
        }
        if up {
            self.palette_sel = self.palette_sel.saturating_sub(1);
        }
        if enter {
            if let Some(item) = items.get(self.palette_sel).cloned() {
                self.run_item(&item, ctx);
            }
        }
        true
    }
}

/// True when the text `?` was typed this frame. On most layouts that is Shift+/, so the key is
/// consumed too: otherwise the plain `/` shortcut (focus the search box) would fire with it.
pub(super) fn question_mark_typed(ctx: &Context) -> bool {
    ctx.input_mut(|i| {
        let typed = i.events.iter().any(|e| matches!(e, egui::Event::Text(t) if t == "?"));
        if typed {
            i.consume_key(Modifiers::SHIFT, Key::Slash);
            i.consume_key(Modifiers::NONE, Key::Questionmark);
        }
        typed
    })
}

// ------------------------------------------------------------------ the palette window

pub(super) fn palette_window(ctx: &Context, app: &mut ProcessApp, colors: &Palette) {
    if !app.palette_open {
        return;
    }
    let width = (ctx.content_rect().width() - 40.0).clamp(280.0, 560.0);
    let before = app.palette_query.clone();
    let mut clicked: Option<Item> = None;
    let area = egui::Area::new(Id::unique("palette"))
        .order(Order::Foreground)
        .anchor(Align2::CENTER_TOP, Vec2::new(0.0, 70.0))
        .show(ctx, |ui| {
            Frame::new().fill(colors.panel).stroke(Stroke::new(1.0, colors.line)).corner_radius(CornerRadius::same(12)).inner_margin(Margin::same(8)).show(ui, |ui| {
                ui.set_width(width);
                let input = TextEdit::singleline(&mut app.palette_query)
                    .id(Id::unique("palette-input"))
                    .hint_text("Type a command, or a process name, pid or port")
                    .desired_width(width)
                    .margin(Margin::symmetric(10, 8));
                let response = ui.add(input);
                if app.palette_focus {
                    response.request_focus();
                    app.palette_focus = false;
                }
                ui.add_space(4.0);
                let items = app.palette_items();
                let mut section = "";
                if items.is_empty() {
                    ui.label(RichText::new("Nothing matches that.").color(colors.muted));
                }
                for (i, item) in items.iter().enumerate() {
                    let heading = if matches!(item, Item::Process(_)) { "PROCESSES" } else { "COMMANDS" };
                    if heading != section {
                        section = heading;
                        ui.label(RichText::new(heading).size(11.0).color(colors.muted));
                    }
                    let on = i == app.palette_sel.min(items.len() - 1);
                    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, 28.0), Sense::click());
                    if on || response.hovered() {
                        ui.painter().rect_filled(rect, CornerRadius::same(6), if on { colors.sel } else { colors.btn_hover });
                    }
                    let text_color = if on { Color32::WHITE } else { colors.text };
                    let muted = if on { Color32::from_white_alpha(200) } else { colors.muted };
                    let (label, hint, key) = match item {
                        Item::Command(c) => (c.label(app.live).to_string(), String::new(), c.key().to_string()),
                        Item::Process(pid) => match app.sample.processes.iter().find(|p| p.pid == *pid) {
                            Some(p) => (p.name.clone(), format!("pid {} · {}", p.pid, p.user), "Enter".to_string()),
                            None => continue,
                        },
                    };
                    let painter = ui.painter();
                    let main = painter.layout_no_wrap(label, FontId::proportional(14.0), text_color);
                    let main_w = main.size().x;
                    painter.galley(Pos2::new(rect.left() + 10.0, rect.center().y - main.size().y / 2.0), main, text_color);
                    if !hint.is_empty() {
                        let g = painter.layout_no_wrap(hint, FontId::proportional(12.0), muted);
                        painter.galley(Pos2::new(rect.left() + 10.0 + main_w + 10.0, rect.center().y - g.size().y / 2.0), g, muted);
                    }
                    if !key.is_empty() {
                        let g = painter.layout_no_wrap(key, FontId::monospace(11.5), muted);
                        painter.galley(Pos2::new(rect.right() - g.size().x - 10.0, rect.center().y - g.size().y / 2.0), g, muted);
                    }
                    if response.clicked() {
                        clicked = Some(item.clone());
                    }
                }
                ui.add_space(4.0);
                ui.label(RichText::new("Up and Down to choose · Enter to run · Esc to close").size(11.5).color(colors.muted));
            });
        });
    if app.palette_query != before {
        app.palette_sel = 0;
    }
    if let Some(item) = clicked {
        app.run_item(&item, ctx);
    } else if area.response.clicked_elsewhere() {
        app.palette_open = false;
    }
}

// ------------------------------------------------------------------ the help

const SHORTCUTS: [(&str, &[(&str, &[&str])]); 3] = [
    (
        "Anywhere",
        &[
            ("Command palette", &["Ctrl", "K"]),
            ("This help", &["?"]),
            ("Check a path", &["Ctrl", "L"]),
            ("Settings", &["Ctrl", ","]),
            ("Search processes", &["Ctrl", "F"]),
            ("Text size", &["Ctrl", "+", "Ctrl", "-", "Ctrl", "0"]),
            ("Refresh", &["F5"]),
            ("Pause or resume", &["Space"]),
        ],
    ),
    (
        "Processes",
        &[
            ("Tree view", &["T"]),
            ("Column chooser", &["C"]),
            ("Search", &["/"]),
            ("Move selection", &["Up", "Down"]),
            ("Mark or unmark the row", &["X"]),
            ("Mark rows as you move", &["Shift", "Up", "Down"]),
            ("Mark every process shown", &["Ctrl", "A"]),
        ],
    ),
    ("Views", &[("Users", &["U"]), ("Locks", &["L"]), ("Network", &["N"]), ("Deleted files", &["D"]), ("Clear a file check or the marks", &["Esc"])]),
];

fn key_chip(ui: &mut Ui, text: &str, colors: &Palette) {
    let galley = ui.painter().layout_no_wrap(text.to_string(), FontId::monospace(12.0), colors.text);
    let size = galley.size() + Vec2::new(12.0, 6.0);
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    ui.painter().rect(rect, CornerRadius::same(5), colors.well, Stroke::new(1.0, colors.line), egui::StrokeKind::Inside);
    ui.painter().galley(rect.center() - galley.size() / 2.0, galley, colors.text);
}

pub(super) fn help(ctx: &Context, app: &mut ProcessApp, colors: &Palette) {
    if !app.help_open {
        return;
    }
    let modal = egui::Modal::new(Id::unique("help-modal"))
        .backdrop_color(Color32::from_black_alpha(if THEME.with(|t| t.get()) == Theme::Light { 90 } else { 150 }))
        .frame(Frame::new().fill(colors.panel).stroke(Stroke::new(1.0, colors.line)).corner_radius(CornerRadius::same(14)).inner_margin(Margin::same(18)))
        .show(ctx, |ui| {
            ui.set_width((ctx.content_rect().width() - 80.0).clamp(280.0, 460.0));
            ui.horizontal(|ui| {
                ui.label(RichText::new("Keyboard shortcuts").size(17.0).strong().color(colors.text));
                ui.label(RichText::new("press Esc to close").size(12.0).color(colors.muted));
            });
            // A short window scrolls the list instead of cutting it off.
            ScrollArea::vertical().max_height((ctx.content_rect().height() - 150.0).max(120.0)).auto_shrink([false, true]).show(ui, |ui| {
                for (title, rows) in SHORTCUTS {
                    ui.add_space(8.0);
                    ui.label(RichText::new(title.to_uppercase()).size(11.0).color(colors.muted));
                    ui.separator();
                    for (what, keys) in rows {
                        ui.horizontal(|ui| {
                            ui.label(*what);
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                // Right to left: the last chip is drawn first, so walk the list backwards.
                                let mut i = keys.len();
                                while i > 0 {
                                    i -= 1;
                                    key_chip(ui, keys[i], colors);
                                }
                            });
                        });
                    }
                }

            });
            ui.add_space(10.0);
            ui.label(RichText::new("Single letters never act while you are typing in a box.").size(12.0).color(colors.muted));
        });
    if modal.should_close() {
        app.help_open = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::sample_process;
    use egui::{Pos2, RawInput, Rect};

    fn app_with_processes() -> ProcessApp {
        let (cmd, _requests) = std::sync::mpsc::channel();
        let (_tx, events) = std::sync::mpsc::channel();
        let mut app = ProcessApp::with_channels(cmd, events);
        let mut a = sample_process(12557, 1, "firefox", 3.0);
        a.user = "devbox".into();
        let b = sample_process(1042, 1, "firewalld", 0.1);
        let c = sample_process(77, 1, "bash", 0.0);
        app.sample.processes = vec![a, b, c];
        app
    }

    fn key_event(key: Key, modifiers: Modifiers) -> egui::Event {
        egui::Event::Key { key, physical_key: Some(key), pressed: true, repeat: false, modifiers }
    }

    fn send(app: &mut ProcessApp, events: Vec<egui::Event>) {
        let ctx = Context::default();
        let input = RawInput { events, ..Default::default() };
        let mut output = ctx.run_ui(input, |ui| app.keys(ui.ctx()));
        output.textures_delta.clear();
    }

    #[test]
    fn ctrl_k_opens_the_palette_and_esc_closes_it() {
        let mut app = app_with_processes();
        send(&mut app, vec![key_event(Key::K, Modifiers::COMMAND)]);
        assert!(app.palette_open && app.palette_query.is_empty());
        send(&mut app, vec![key_event(Key::Escape, Modifiers::NONE)]);
        assert!(!app.palette_open);
    }

    #[test]
    fn typing_names_processes_first_and_the_best_match_leads() {
        let mut app = app_with_processes();
        app.palette_query = "fire".into();
        let items = app.palette_items();
        assert_eq!(items[0], Item::Process(12557), "the busier of two matches first");
        assert_eq!(items[1], Item::Process(1042));
        app.palette_query = "77".into();
        assert_eq!(app.palette_items()[0], Item::Process(77), "an exact pid leads");
        app.palette_query = "lock".into();
        assert_eq!(app.palette_items(), vec![Item::Command(Command::Locks)]);
        app.palette_query.clear();
        let commands = app.palette_items();
        assert!(commands.iter().all(|i| matches!(i, Item::Command(_))), "no process list without a query");
        assert!(!commands.contains(&Item::Command(Command::ClearCheck)), "nothing to clear");
        app.drop = DropState::Failed("x".into());
        assert!(app.palette_items().contains(&Item::Command(Command::ClearCheck)));
    }

    #[test]
    fn arrows_and_enter_run_the_chosen_item() {
        let mut app = app_with_processes();
        app.open_palette();
        app.palette_query = "go to u".into();
        send(&mut app, vec![key_event(Key::Enter, Modifiers::NONE)]);
        assert!(!app.palette_open);
        assert_eq!(app.view, View::Users);
        // Down moves, and cannot pass the last row.
        app.open_palette();
        app.palette_query = "go to".into();
        for _ in 0..20 {
            send(&mut app, vec![key_event(Key::ArrowDown, Modifiers::NONE)]);
        }
        assert_eq!(app.palette_sel, app.palette_items().len() - 1);
        send(&mut app, vec![key_event(Key::ArrowUp, Modifiers::NONE)]);
        assert_eq!(app.palette_sel, app.palette_items().len() - 2);
    }

    #[test]
    fn a_process_chosen_in_the_palette_is_selected_and_shown_even_through_a_search() {
        let mut app = app_with_processes();
        app.view = View::Users;
        app.query = "something else".into();
        app.open_palette();
        app.palette_query = "firefox".into();
        send(&mut app, vec![key_event(Key::Enter, Modifiers::NONE)]);
        assert_eq!((app.view, app.selected, app.scroll_to_pid), (View::Processes, Some(12557), Some(12557)));
        assert!(app.query.is_empty());
    }

    #[test]
    fn the_palette_has_no_way_to_end_a_process_and_pause_follows_the_state() {
        let mut app = app_with_processes();
        app.palette_query = "end".into();
        assert!(app.palette_items().iter().all(|i| !matches!(i, Item::Command(_))), "no command ends anything");
        app.palette_query = "pause".into();
        assert_eq!(app.palette_items(), vec![Item::Command(Command::Pause)]);
        app.live = false;
        app.palette_query = "resume".into();
        assert_eq!(app.palette_items(), vec![Item::Command(Command::Pause)]);
    }

    #[test]
    fn single_letters_switch_views_and_the_question_mark_opens_the_help_without_touching_the_search() {
        let mut app = app_with_processes();
        send(&mut app, vec![key_event(Key::L, Modifiers::NONE)]);
        assert_eq!(app.view, View::Locks);
        send(&mut app, vec![key_event(Key::N, Modifiers::NONE)]);
        assert_eq!(app.view, View::Network);
        send(&mut app, vec![key_event(Key::U, Modifiers::NONE)]);
        assert_eq!(app.view, View::Users);
        app.show_view(View::Processes);
        app.focus_search = false;
        // Shift+/ arrives as the key and as the text "?".
        send(&mut app, vec![key_event(Key::Slash, Modifiers::SHIFT), egui::Event::Text("?".into())]);
        assert!(app.help_open);
        assert!(!app.focus_search, "the help key must not also focus the search box");
        // While the help is open, letters do nothing and Esc closes it.
        send(&mut app, vec![key_event(Key::N, Modifiers::NONE)]);
        assert_eq!(app.view, View::Processes);
        send(&mut app, vec![key_event(Key::Escape, Modifiers::NONE)]);
        assert!(!app.help_open);
        // Ctrl+L still goes to the path box, not to Locks.
        send(&mut app, vec![key_event(Key::L, Modifiers::COMMAND)]);
        assert!(app.focus_path);
        assert_eq!(app.view, View::Processes);
    }

    #[test]
    fn the_palette_and_the_help_draw_in_both_themes_at_small_sizes() {
        for theme in [Theme::Dark, Theme::Light] {
            set_theme(theme);
            let colors = palette();
            let mut app = app_with_processes();
            let ctx = Context::default();
            let mut clock = 0.0_f64;
            for (palette_open, help_open, query) in [(true, false, ""), (true, false, "fire"), (true, false, "zzzz"), (false, true, "")] {
                app.palette_open = palette_open;
                app.help_open = help_open;
                app.palette_query = query.into();
                for (width, height) in [(1280.0, 760.0), (640.0, 400.0), (320.0, 300.0)] {
                    let input = RawInput { screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(width, height))), time: Some(clock), ..Default::default() };
                    clock += 0.5;
                    let mut output = ctx.run_ui(input, |ui| {
                        palette_view::palette_window(ui.ctx(), &mut app, &colors);
                        palette_view::help(ui.ctx(), &mut app, &colors);
                    });
                    output.textures_delta.clear();
                }
            }
        }
        set_theme(Theme::Dark);
    }

    #[test]
    fn every_command_has_a_label_and_the_palette_cannot_end_a_process() {
        for c in Command::ALL {
            assert!(!c.label(true).is_empty());
            let words = c.label(true).to_lowercase();
            if c == Command::EndMarked {
                // The one command about ending: it only opens the confirm step (see the next test).
                continue;
            }
            assert!(!words.contains("end ") && !words.contains("kill") && !words.contains("stop") && !words.contains("terminate"), "{words}");
        }
    }

    #[test]
    fn end_marked_from_the_palette_only_opens_the_confirm() {
        let mut app = app_with_processes();
        let ctx = Context::default();
        assert!(!app.palette_items().contains(&Item::Command(Command::EndMarked)), "nothing marked: not offered");
        assert!(!app.palette_items().contains(&Item::Command(Command::ClearMarks)));
        app.sample.processes[0].ruid = unsafe { libc::geteuid() };
        let pid = app.sample.processes[0].pid;
        app.toggle_mark(pid);
        assert!(app.is_marked(pid), "a real mark, made the way a click makes it");
        app.pane = Pane::Process;
        assert!(app.palette_items().contains(&Item::Command(Command::EndMarked)));
        app.run_command(Command::EndMarked, &ctx);
        assert_eq!(app.batch, Batch::Confirming, "a confirm click is still needed");
        assert_eq!(app.pane, Pane::Marked);
        assert!(app.notice.is_none(), "nothing was sent: there is no result yet");
    }
}
