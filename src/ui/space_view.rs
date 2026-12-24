//! The Deleted view: files whose name is gone but whose space is not, because a process still has
//! them open. And the "What you can do next" card that this view, the file check and the Network
//! pane share. Lockscope shows the commands in it and copies them; it never runs one.

use super::locks_view::{note, pane_message_plain};
use super::*;
use crate::advice::Step;
use crate::model::format_kib;
use crate::space::{DeletedFile, SpaceKey};

/// How often the list is read while the view is open. It walks every open file, so not often.
pub(super) const SPACE_EVERY: Duration = Duration::from_secs(10);

fn size_text(file: &DeletedFile) -> String {
    file.bytes.map_or("—".to_string(), |b| format_kib(b / 1024))
}

fn held_by(file: &DeletedFile) -> String {
    let first = file.holders.first().map(|h| format!("{} {}", h.process, h.pid)).unwrap_or_default();
    if file.holders.len() > 1 { format!("{first} +{}", file.holders.len() - 1) } else { first }
}

impl ProcessApp {
    pub(super) fn request_space(&mut self) {
        if self.space_inflight {
            return;
        }
        if self.cmd.send(Request::Space).is_ok() {
            self.space_inflight = true;
            self.space_at = Instant::now();
        }
    }

    pub(super) fn keep_space_fresh(&mut self) {
        if self.view == View::Deleted && self.live && !self.space_inflight && self.space_at.elapsed() >= SPACE_EVERY {
            self.request_space();
        }
    }

    pub(super) fn visible_space(&self) -> Vec<&DeletedFile> {
        let q = self.space_query.trim().to_lowercase();
        self.space
            .files
            .iter()
            .filter(|f| {
                q.is_empty()
                    || f.path.to_lowercase().contains(&q)
                    || f.mount.to_lowercase().contains(&q)
                    || f.holders.iter().any(|h| h.process.to_lowercase().contains(&q) || h.user.to_lowercase().contains(&q) || h.pid.to_string() == q)
            })
            .collect()
    }

    pub(super) fn selected_space<'a>(&self, rows: &[&'a DeletedFile]) -> Option<&'a DeletedFile> {
        // Never a stand-in: the pane has commands to copy, and they must not change under the pointer.
        self.space_sel.and_then(|key| rows.iter().copied().find(|f| f.key == key))
    }

    pub(super) fn take_space(&mut self, report: crate::space::SpaceReport) {
        self.space_inflight = false;
        self.space_at = Instant::now();
        self.space_ready = true;
        self.space = report;
        if self.space_sel.is_none() {
            self.space_sel = self.space.files.first().map(|f| f.key);
        }
    }

    pub(super) fn move_space(&mut self, delta: isize) {
        let rows = self.visible_space();
        if rows.is_empty() {
            return;
        }
        let now = self.selected_space(&rows).and_then(|sel| rows.iter().position(|f| f.key == sel.key));
        let next = now.map_or(0, |now| (now as isize + delta).clamp(0, rows.len() as isize - 1) as usize);
        self.space_sel = Some(rows[next].key);
    }
}

pub(super) fn space_table(ui: &mut Ui, app: &mut ProcessApp, colors: &Palette) {
    let rows = app.visible_space();
    if rows.is_empty() {
        empty_state(ui, app, colors);
        return;
    }
    let selected = app.selected_space(&rows).map(|f| f.key);
    let mut pick: Option<SpaceKey> = None;
    let mut widths = vec![("Size", 80.0), ("Held by", 180.0), ("On", 130.0)];
    if widths.iter().map(|(_, w)| w + TABLE_GAP).sum::<f32>() + 200.0 > ui.available_width() {
        widths.retain(|(n, _)| *n != "On");
    }
    let mut table = TableBuilder::new(ui)
        .id_salt("deleted")
        .striped(true)
        .sense(Sense::click())
        .cell_layout(Layout::left_to_right(Align::Center))
        .column(Column::remainder().at_least(140.0).resizable(false).clip(true));
    for (_, w) in &widths {
        table = table.column(Column::exact(*w).clip(true));
    }
    table
        .header(ROW_HEIGHT, |mut header| {
            header.col(|ui| {
                ui.label(RichText::new("Deleted file").strong().color(colors.accent));
            });
            for (name, _) in &widths {
                header.col(|ui| {
                    ui.label(RichText::new(*name).strong());
                });
            }
        })
        .body(|body| {
            body.rows(ROW_HEIGHT, rows.len(), |mut row| {
                let f = rows[row.index()];
                row.set_selected(selected == Some(f.key));
                row.col(|ui| {
                    ui.add(egui::Label::new(&f.path).truncate()).on_hover_text(&f.path);
                });
                row.col(|ui| {
                    let label = ui.label(RichText::new(size_text(f)).monospace().size(12.5));
                    if f.bytes.is_none() {
                        label.on_hover_text(if f.remote { "On a network or FUSE drive: asking for the size could hang, so Lockscope does not" } else { "The size could not be read" });
                    }
                });
                row.col(|ui| {
                    ui.add(egui::Label::new(held_by(f)).truncate());
                });
                if widths.len() == 3 {
                    row.col(|ui| {
                        ui.add(egui::Label::new(RichText::new(&f.mount).color(colors.muted)).truncate());
                    });
                }
                if row.response().clicked() {
                    pick = Some(f.key);
                }
            });
        });
    if pick.is_some() {
        app.space_sel = pick;
    }
}

fn empty_state(ui: &mut Ui, app: &ProcessApp, colors: &Palette) {
    ui.add_space(40.0);
    ui.vertical_centered(|ui| {
        ui.set_max_width(440.0);
        if let Some(err) = &app.space.error {
            ui.label(RichText::new(err).color(colors.block));
        } else if !app.space_ready {
            ui.label(RichText::new("Looking for deleted files…").color(colors.muted));
        } else if !app.space.files.is_empty() {
            ui.label(RichText::new(format!("No deleted file matches \"{}\"", app.space_query.trim())).strong().size(16.0));
        } else if app.space.incomplete() {
            ui.label(RichText::new("None of the programs you can read holds a deleted file").strong().size(16.0));
            ui.add_space(4.0);
            ui.label(RichText::new(format!("{} processes of other users could not be read. Services often run as other users, so run as root for a complete answer.", app.space.hidden_processes)).color(colors.muted));
        } else {
            ui.label(RichText::new("No program holds a deleted file open").strong().size(16.0));
            ui.add_space(4.0);
            ui.label(RichText::new("Not counted: files kept only by a memory map, swap and loop files.").color(colors.muted));
        }
    });
}

pub(super) fn space_text(file: &DeletedFile, now: u64) -> String {
    let mut out = format!("{} (deleted)\nSize:     {}{}\nOn:       {}\n", file.path, size_text(file), if file.in_memory { ", in memory (tmpfs)" } else { "" }, file.mount);
    for h in &file.holders {
        out.push_str(&format!("Held by:  {} (pid {}, {})\n", h.process, h.pid, h.user));
    }
    out.push_str(&steps_as_text(&file.steps));
    out.push_str(&format!("Read by Lockscope {} on {}", env!("CARGO_PKG_VERSION"), crate::table::format_clock(now)));
    out
}

pub(super) fn space_pane(ui: &mut Ui, app: &mut ProcessApp, colors: &Palette) {
    let rows = app.visible_space();
    let Some(file) = app.selected_space(&rows).cloned() else {
        let gone = app.space_ready && app.space_sel.is_some_and(|key| !app.space.files.iter().any(|f| f.key == key));
        pane_message_plain(ui, colors, if gone { "The selected file is not held open any more. Select another one." } else { "A deleted file keeps its space until the last program closes it. Select one to see who that is." });
        return;
    };
    let mut show: Option<i32> = None;
    ScrollArea::vertical().id_salt("space-pane").auto_shrink([false, false]).show(ui, |ui| {
        Frame::new().inner_margin(Margin::symmetric(14, 10)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(match file.bytes {
                Some(_) => format!("{} still in use", size_text(&file)),
                None => "Size not known".to_string(),
            }).strong().size(18.0));
            ui.label(RichText::new(&file.path).monospace().size(12.5));
            ui.add_space(4.0);
            let place = if file.in_memory { format!("In memory (tmpfs), mounted at {}", file.mount) } else { format!("On the drive mounted at {}", file.mount) };
            ui.label(RichText::new(place).size(12.0).color(colors.muted));
            ui.add_space(8.0);
            let n = file.holders.len();
            ui.label(RichText::new(format!("{n} {}", if n == 1 { "holder" } else { "holders" })).size(12.0).color(colors.muted));
            for h in file.holders.iter().take(MAX_HOLDER_CARDS) {
                ui.allocate_ui_with_layout(Vec2::new(ui.available_width(), 24.0), Layout::right_to_left(Align::Center), |ui| {
                    if ui.small_button("Show process").clicked() {
                        show = Some(h.pid);
                    }
                    ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                        ui.add(egui::Label::new(RichText::new(&h.process).strong()).truncate());
                        ui.label(RichText::new(format!("pid {} · {}", h.pid, h.user)).color(colors.muted));
                    });
                });
            }
            if n > MAX_HOLDER_CARDS {
                ui.label(RichText::new(format!("and {} more holders not shown", n - MAX_HOLDER_CARDS)).color(colors.muted));
            }
            steps_card(ui, app, &file.steps, colors);
            ui.add_space(8.0);
            copy_text::copy_button(ui, app, || space_text(&file, copy_text::now_secs()));
            note(ui, colors, "Counted: files opened by a program. Not counted: old libraries that are only mapped in memory after an update, and swap or loop files.");
        });
    });
    if let Some(pid) = show {
        app.jump_to_process(pid);
    }
}

impl ProcessApp {
    fn jump_to_process(&mut self, pid: i32) {
        if self.sample.processes.iter().any(|p| p.pid == pid) {
            self.show_view(View::Processes);
            self.scroll_to_pid = Some(pid);
            self.select(pid);
        } else {
            self.notice = Some(("That process has ended.".into(), Instant::now()));
        }
    }
}

/// "What you can do next": each step, and its command with a Copy button. Nothing here runs anything.
pub(super) fn steps_card(ui: &mut Ui, app: &mut ProcessApp, steps: &[Step], colors: &Palette) {
    if steps.is_empty() {
        return;
    }
    ui.add_space(8.0);
    ui.label(RichText::new("What you can do next").strong().size(14.0));
    ui.label(RichText::new("Lockscope only shows these commands. You decide and run them.").size(12.0).color(colors.muted));
    for step in steps {
        ui.add_space(6.0);
        ui.label(RichText::new(&step.text).size(13.0));
        let Some(command) = &step.command else { continue };
        Frame::new().fill(colors.well).stroke(Stroke::new(1.0, colors.line)).corner_radius(CornerRadius::same(6)).inner_margin(Margin::symmetric(8, 5)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            let copied = app.copied_command.as_ref().is_some_and(|(text, at)| text == command && at.elapsed() < Duration::from_secs(2));
            ui.allocate_ui_with_layout(Vec2::new(ui.available_width(), 22.0), Layout::right_to_left(Align::Center), |ui| {
                if ui.small_button(if copied { "Copied" } else { "Copy" }).on_hover_text(command).clicked() {
                    ui.ctx().copy_text(command.clone());
                    app.copied_command = Some((command.clone(), Instant::now()));
                }
                ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                    ui.add(egui::Label::new(RichText::new(command).monospace().size(12.5)).truncate()).on_hover_text(command);
                });
            });
        });
    }
}

pub(super) fn steps_as_text(steps: &[Step]) -> String {
    if steps.is_empty() {
        return String::new();
    }
    let mut out = String::from("Next:\n");
    for step in steps {
        out.push_str(&format!("  - {}\n", step.text));
        if let Some(command) = &step.command {
            out.push_str(&format!("      {command}\n"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::RawInput;
    use crate::space::{SpaceHolder, SpaceReport};

    fn file(n: u64, name: &str, process: &str) -> DeletedFile {
        DeletedFile {
            key: (0, 1, n),
            path: format!("/var/log/{name}"),
            bytes: if n == 3 { None } else { Some(n * 1024 * 1024 * 700) },
            remote: n == 3,
            mount: "/var".into(),
            in_memory: n == 2,
            holders: vec![SpaceHolder { pid: 40 + n as i32, process: process.into(), user: "app".into(), fds: vec![3] }],
            steps: vec![Step { text: "Restart it:".into(), command: Some("sudo systemctl restart a-service-with-a-rather-long-name-that-does-not-fit.service".into()) }, Step { text: "Or wait.".into(), command: None }],
        }
    }

    fn space_app() -> (ProcessApp, Receiver<Request>, Sender<Update>) {
        let (cmd, requests) = std::sync::mpsc::channel();
        let (tx, events) = std::sync::mpsc::channel();
        let mut app = ProcessApp::with_channels(cmd, events);
        app.space_ready = true;
        app.space = SpaceReport { files: vec![file(1, "java.log", "java"), file(2, "cache", "redis"), file(3, "nfs.dat", "backup")], hidden_processes: 4, unplaced: 0, error: None };
        (app, requests, tx)
    }

    #[test]
    fn search_finds_by_file_program_and_pid_and_the_selection_follows_the_file() {
        let (mut app, _requests, _tx) = space_app();
        app.space_sel = Some((0, 1, 2));
        app.space_query = "REDIS".into();
        assert_eq!(app.selected_space(&app.visible_space()).unwrap().key, (0, 1, 2));
        app.space_query = "java.log".into();
        assert!(app.selected_space(&app.visible_space()).is_none(), "another file's commands never take its place");
        app.space_query = "43".into();
        assert_eq!(app.visible_space().len(), 1);
        app.space_query.clear();
        app.move_space(9);
        assert_eq!(app.space_sel, Some((0, 1, 3)));
        app.space_query = "nothing".into();
        app.move_space(1);
        assert_eq!(app.space_sel, Some((0, 1, 3)));
    }

    #[test]
    fn the_list_is_read_only_while_open_and_one_at_a_time() {
        let (mut app, requests, tx) = space_app();
        app.keep_space_fresh();
        assert!(requests.try_recv().is_err());
        app.show_view(View::Deleted);
        assert!(matches!(requests.try_recv(), Ok(Request::Space)));
        app.request_space();
        assert!(requests.try_recv().is_err(), "one at a time");
        tx.send(Update::Space(Box::default())).unwrap();
        app.poll();
        assert!(app.space_ready && !app.space_inflight && app.space.files.is_empty());
        app.keep_space_fresh();
        assert!(requests.try_recv().is_err(), "not again straight away");
        let list = |files| SpaceReport { files, ..Default::default() };
        app.take_space(list(vec![file(1, "a", "x")]));
        assert_eq!(app.space_sel, Some((0, 1, 1)), "the first answer picks the first file");
        app.take_space(list(vec![file(2, "b", "y"), file(1, "a", "x")]));
        assert_eq!(app.selected_space(&app.visible_space()).unwrap().key, (0, 1, 1), "a bigger file does not take over");
        app.take_space(list(vec![file(2, "b", "y")]));
        assert!(app.selected_space(&app.visible_space()).is_none());
    }

    #[test]
    fn the_copied_text_has_the_holder_and_the_steps() {
        let text = space_text(&file(2, "cache", "redis"), 0);
        assert!(text.starts_with("/var/log/cache (deleted)\nSize:     1.4 GB, in memory (tmpfs)\nOn:       /var\nHeld by:  redis (pid 42, app)\nNext:\n  - Restart it:\n      sudo systemctl"), "{text}");
    }

    #[test]
    fn every_state_draws_in_both_themes_at_three_sizes() {
        for theme in [Theme::Dark, Theme::Light] {
            set_theme(theme);
            let colors = palette();
            let (mut app, _requests, _tx) = space_app();
            app.view = View::Deleted;
            let ctx = Context::default();
            let mut clock = 0.0_f64;
            let states: [fn(&mut ProcessApp); 6] = [
                |_| {},
                |a| a.space_sel = Some((0, 1, 3)),
                |a| a.space_query = "nothing like this".into(),
                |a| { a.space_query.clear(); a.space.files.clear(); },
                |a| a.space.hidden_processes = 0,
                |a| a.space.error = Some("Could not read /proc".into()),
            ];
            for state in states {
                state(&mut app);
                for (width, height) in [(1280.0, 760.0), (960.0, 600.0), (640.0, 400.0)] {
                    let input = RawInput { screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(width, height))), time: Some(clock), ..Default::default() };
                    clock += 0.5;
                    let mut output = ctx.run_ui(input, |ui| {
                        Panel::right("t-pane").exact_size(360.0).show(ui, |ui| space_pane(ui, &mut app, &colors));
                        CentralPanel::default().show(ui, |ui| space_table(ui, &mut app, &colors));
                    });
                    output.textures_delta.clear();
                }
            }
        }
        set_theme(Theme::Dark);
    }
}
