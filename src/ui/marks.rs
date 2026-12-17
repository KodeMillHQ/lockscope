//! Marking several processes and ending them together (the Processes view).
//!
//! Marks are separate from the highlighted row (`selected`), which drives the right pane. A plain
//! click only highlights; marks change by the checkbox, Ctrl/Shift-click, or keys. Ending follows
//! the same rule as the single End button (SIGTERM only, one confirm click) with one confirm that
//! names every target, and a result for every process.

use super::*;
use scan::EndOutcome;

/// Width of the checkbox column.
pub(super) const MARK_COL_W: f32 = 34.0;
const BOX: f32 = 15.0;
const LIST_ROW_H: f32 = 28.0;
const SETTLE: Duration = Duration::from_millis(600);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum BoxState {
    Empty,
    Mixed,
    Checked,
}

/// One line of the result of ending several processes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct EndRow {
    pub pid: i32,
    pub name: String,
    pub outcome: EndOutcome,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) enum Batch {
    #[default]
    Idle,
    /// The confirm step is showing: it names every marked process.
    Confirming,
    /// The signals were sent; one result per process.
    Done(Vec<EndRow>),
}

/// What a click on a row, its checkbox or the header box asks for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum MarkClick {
    /// The row's checkbox, or Ctrl+click on the row.
    Toggle(i32),
    /// Shift+click: everything from the last mark to this row.
    Range(i32),
    /// The header box: every row shown that may be ended.
    Header,
}

/// Marked processes that the current rows do not show, split by why.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub(super) struct Hidden {
    /// Not shown because of the search or a filter.
    pub by_filter: usize,
    /// Inside a collapsed branch of the tree.
    pub in_branch: usize,
}

impl ProcessApp {
    /// Why this process cannot be marked, or None. Same rule as the End button.
    pub(super) fn mark_refusal(&self, p: &ProcessInfo) -> Option<&'static str> {
        if self.gone_at.contains_key(&p.pid) {
            return Some("This process has already exited.");
        }
        if p.start_ticks.is_none() {
            return Some("Its start time cannot be read, so it could not be told apart from a later process with the same pid.");
        }
        scan::end_refusal(p.pid, p.ruid, p.kernel)
    }

    pub(super) fn is_marked(&self, pid: i32) -> bool {
        self.marks.contains_key(&pid)
    }

    /// Every change to the marks goes through here: it closes a confirm that no longer matches the
    /// marks, drops the note about skipped processes, and keeps the right pane sensible.
    fn edit_marks(&mut self, change: impl FnOnce(&mut Self)) {
        let had = !self.marks.is_empty();
        let before = self.marks.clone();
        let (old_batch, old_note) = (std::mem::take(&mut self.batch), self.mark_note.take());
        change(self);
        if self.marks == before && self.mark_note.is_none() {
            // Nothing changed (a refused click, Ctrl+A with everything marked): keep the result and the note.
            self.batch = old_batch;
            self.mark_note = old_note;
            return;
        }
        if !had && !self.marks.is_empty() && self.view == View::Processes {
            self.pane = Pane::Marked;
        }
        self.fix_marked_pane();
    }

    fn fix_marked_pane(&mut self) {
        if self.pane == Pane::Marked && self.marks.is_empty() && !matches!(self.batch, Batch::Done(_)) {
            self.pane = Pane::Process;
        }
    }

    /// Mark or unmark one process. False when nothing changed (refused, or already in that state).
    fn set_mark(&mut self, pid: i32, on: bool) -> bool {
        if !on {
            return self.marks.remove(&pid).is_some();
        }
        let Some(p) = self.sample.processes.iter().find(|p| p.pid == pid) else { return false };
        if self.marks.contains_key(&pid) || self.mark_refusal(p).is_some() {
            return false;
        }
        self.marks.insert(pid, p.start_ticks);
        true
    }

    pub(super) fn toggle_mark(&mut self, pid: i32) {
        self.edit_marks(|app| {
            let on = !app.marks.contains_key(&pid);
            app.set_mark(pid, on);
            app.mark_anchor = Some(pid);
        });
    }

    /// Everything below `root` that the table would show if the branch were open, root first.
    fn branch_pids(&self, root: i32) -> Vec<i32> {
        let q = self.query.trim().to_lowercase();
        let mut out = vec![root];
        let mut seen: HashSet<i32> = HashSet::from([root]);
        let mut stack = vec![root];
        while let Some(parent) = stack.pop() {
            for p in self.sample.processes.iter().filter(|p| p.ppid == parent && !self.gone_at.contains_key(&p.pid)) {
                if seen.insert(p.pid) {
                    stack.push(p.pid);
                    if self.matches(p, &q) {
                        out.push(p.pid);
                    }
                }
            }
        }
        out
    }

    /// Ticking a closed branch marks the whole branch (its children cannot be seen to untick them);
    /// processes in it that may not be ended are left out, and said so.
    fn toggle_branch(&mut self, root: i32) {
        let branch = self.branch_pids(root);
        let on = !self.marks.contains_key(&root);
        self.edit_marks(|app| {
            let mut left_out = Vec::new();
            for pid in branch {
                if !on {
                    app.set_mark(pid, false);
                } else if !app.set_mark(pid, true) {
                    if let Some(p) = app.sample.processes.iter().find(|p| p.pid == pid) {
                        if app.mark_refusal(p).is_some() {
                            left_out.push(format!("{} (pid {}, {})", p.name, p.pid, p.user));
                        }
                    }
                }
            }
            app.mark_anchor = Some(root);
            app.mark_note = left_out_note(&left_out);
        });
        if self.mark_note.is_some() {
            // The note lives in the Marked pane: open it so the skipped processes are not silent.
            self.pane = Pane::Marked;
        }
    }

    fn mark_range(&mut self, to: i32, rows: &[TreeRow]) {
        let pids = self.shown_pids(rows);
        let anchor = self.mark_anchor.or(self.selected);
        let (Some(a), Some(b)) = (anchor.and_then(|p| pids.iter().position(|x| *x == p)), pids.iter().position(|x| *x == to)) else {
            self.toggle_mark(to);
            return;
        };
        let (lo, hi) = (a.min(b), a.max(b));
        self.edit_marks(|app| {
            for pid in &pids[lo..=hi] {
                app.set_mark(*pid, true);
            }
            app.mark_anchor = Some(anchor.unwrap_or(to));
        });
    }

    /// The processes the rows show that may be marked.
    fn endable_in<'a>(&'a self, rows: &'a [TreeRow]) -> impl Iterator<Item = &'a ProcessInfo> {
        rows.iter().map(|r| &self.sample.processes[r.index]).filter(|p| self.mark_refusal(p).is_none())
    }

    /// State and enabled-ness of the header box: it speaks for the rows shown that may be ended.
    pub(super) fn header_box(&self, rows: &[TreeRow]) -> (BoxState, bool) {
        let (mut total, mut marked) = (0usize, 0usize);
        for p in self.endable_in(rows) {
            total += 1;
            marked += usize::from(self.is_marked(p.pid));
        }
        let state = match (marked, total) {
            (0, _) => BoxState::Empty,
            (m, t) if m == t => BoxState::Checked,
            _ => BoxState::Mixed,
        };
        (state, total > 0)
    }

    /// Mark every row shown that may be ended (Ctrl+A, the header box, the palette).
    pub(super) fn mark_visible(&mut self, rows: &[TreeRow]) {
        let pids: Vec<i32> = self.endable_in(rows).map(|p| p.pid).collect();
        self.edit_marks(|app| {
            for pid in pids {
                app.set_mark(pid, true);
            }
        });
    }

    fn toggle_visible(&mut self, rows: &[TreeRow]) {
        let (state, _) = self.header_box(rows);
        if state == BoxState::Checked {
            let pids: Vec<i32> = self.endable_in(rows).map(|p| p.pid).collect();
            self.edit_marks(|app| {
                for pid in pids {
                    app.set_mark(pid, false);
                }
            });
        } else {
            self.mark_visible(rows);
        }
    }

    pub(super) fn clear_marks(&mut self) {
        if self.marks.is_empty() && matches!(self.batch, Batch::Idle) {
            return;
        }
        self.edit_marks(|app| {
            app.marks.clear();
            app.mark_anchor = None;
        });
    }

    pub(super) fn click_mark(&mut self, click: MarkClick, rows: &[TreeRow]) {
        match click {
            MarkClick::Toggle(pid) => {
                let closed_branch = self.tree && rows.iter().any(|r| r.collapsed && r.has_children && self.sample.processes[r.index].pid == pid);
                if closed_branch {
                    self.toggle_branch(pid);
                } else {
                    self.toggle_mark(pid);
                }
            }
            MarkClick::Range(pid) => self.mark_range(pid, rows),
            MarkClick::Header => self.toggle_visible(rows),
        }
    }

    /// The `X` key and Shift+Up/Down: the highlighted row, and the one the highlight moves to.
    pub(super) fn mark_highlighted(&mut self) {
        let Some(pid) = self.selected else { return };
        if let Some(why) = self.sample.processes.iter().find(|p| p.pid == pid).and_then(|p| self.mark_refusal(p)) {
            self.notice = Some((why.to_string(), Instant::now()));
            return;
        }
        // Like the checkbox: on a closed branch it marks the whole branch.
        let rows = self.display_rows();
        self.click_mark(MarkClick::Toggle(pid), &rows);
    }

    /// Shift+Up / Shift+Down: mark the row the highlight is on, move, and mark the one it lands on.
    pub(super) fn extend_marks(&mut self, delta: isize) {
        let keep_pane = self.pane == Pane::Marked;
        let before = self.selected;
        self.move_selection(delta);
        let after = self.selected;
        let pids: Vec<i32> = [before, after].into_iter().flatten().collect();
        self.edit_marks(|app| {
            for pid in pids {
                app.set_mark(pid, true);
            }
            app.mark_anchor = after.or(before);
        });
        if keep_pane && !self.marks.is_empty() {
            self.pane = Pane::Marked;
        }
    }

    /// Drop marks whose process exited or whose pid was handed to a newer process. A confirm that
    /// named a process which is gone closes, so it never lists something that no longer exists.
    pub(super) fn prune_marks(&mut self) {
        if self.marks.is_empty() {
            return;
        }
        let alive: HashMap<i32, Option<u64>> = self.sample.processes.iter().filter(|p| !self.gone_at.contains_key(&p.pid)).map(|p| (p.pid, p.start_ticks)).collect();
        if self.mark_anchor.is_some_and(|a| !alive.contains_key(&a)) {
            self.mark_anchor = None;
        }
        let before = self.marks.len();
        self.marks.retain(|pid, started| alive.get(pid).is_some_and(|now| started.is_none() || now.is_none() || now == started));
        if self.marks.len() != before {
            if self.batch == Batch::Confirming {
                self.batch = Batch::Idle;
            }
            self.fix_marked_pane();
        }
    }

    /// The marked processes, in the order the table is sorted.
    pub(super) fn marked_list(&self) -> Vec<&ProcessInfo> {
        let mut list: Vec<&ProcessInfo> = self.sample.processes.iter().filter(|p| self.marks.contains_key(&p.pid)).collect();
        list.sort_by(|a, b| self.cmp_proc(a, b));
        list
    }

    pub(super) fn hidden_marks(&self, rows: &[TreeRow]) -> Hidden {
        let shown: HashSet<i32> = rows.iter().map(|r| self.sample.processes[r.index].pid).collect();
        let q = self.query.trim().to_lowercase();
        let mut hidden = Hidden::default();
        for p in self.sample.processes.iter().filter(|p| self.marks.contains_key(&p.pid)) {
            if shown.contains(&p.pid) {
                continue;
            }
            if self.matches(p, &q) {
                hidden.in_branch += 1;
            } else {
                hidden.by_filter += 1;
            }
        }
        hidden
    }

    /// Open the confirm step. Nothing is sent yet.
    pub(super) fn begin_end_marked(&mut self) {
        if self.marks.is_empty() {
            return;
        }
        self.show_view(View::Processes);
        self.pane = Pane::Marked;
        self.batch = Batch::Confirming;
        self.batch_at = Instant::now();
        self.confirm_end = None;
    }

    /// A confirm that is not on screen is closed: leaving the Marked pane or the Processes view
    /// cancels it, so it can never be found armed later.
    pub(super) fn settle_batch(&mut self) {
        if self.batch == Batch::Confirming && (self.pane != Pane::Marked || self.view != View::Processes) {
            self.batch = Batch::Idle;
        }
    }

    /// The buttons of the confirm and of the result ignore a click this soon after they appeared, so
    /// the second click of a double-click on the button that was just there cannot land on them.
    fn settled(&self) -> bool {
        self.batch_at.elapsed() >= SETTLE
    }

    /// The confirm click: ask each marked process to quit, once, and keep a result per process.
    pub(super) fn end_marked(&mut self) {
        if self.batch != Batch::Confirming {
            return;
        }
        let targets: Vec<(i32, String, u32, bool, Option<u64>)> =
            self.marked_list().iter().map(|p| (p.pid, p.name.clone(), p.ruid, p.kernel, self.marks.get(&p.pid).copied().flatten())).collect();
        let mut rows = Vec::new();
        for (pid, name, owner, kernel, started) in targets {
            let outcome = scan::end_marked(pid, owner, kernel, started);
            // Only a process that was asked, or could not be asked and may still be running, stays marked.
            if matches!(outcome, EndOutcome::Gone | EndOutcome::Reused | EndOutcome::Refused(_)) {
                self.marks.remove(&pid);
            }
            rows.push(EndRow { pid, name, outcome });
        }
        self.notice = Some((summarize(&rows), Instant::now()));
        self.batch = Batch::Done(rows);
        self.batch_at = Instant::now();
        self.mark_note = None;
    }
}

fn left_out_note(left_out: &[String]) -> Option<String> {
    match left_out {
        [] => None,
        [one] => Some(format!("{one} is in this branch but you cannot end it. It was left out.")),
        many => {
            let shown = many.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
            let more = if many.len() > 3 { format!(" and {} more", many.len() - 3) } else { String::new() };
            Some(format!("{} processes in this branch cannot be ended by you and were left out: {shown}{more}.", many.len()))
        }
    }
}

/// "Asked 2 to quit · 1 already gone · 1 skipped (pid reused)".
pub(super) fn summarize(rows: &[EndRow]) -> String {
    let count = |f: fn(&EndOutcome) -> bool| rows.iter().filter(|r| f(&r.outcome)).count();
    let asked = count(|o| matches!(o, EndOutcome::Asked));
    let gone = count(|o| matches!(o, EndOutcome::Gone));
    let reused = count(|o| matches!(o, EndOutcome::Reused));
    let refused = count(|o| matches!(o, EndOutcome::Refused(_)));
    let failed = count(|o| matches!(o, EndOutcome::Failed(_)));
    let mut parts = vec![format!("Asked {asked} to quit")];
    if gone > 0 {
        parts.push(format!("{gone} already gone"));
    }
    if reused > 0 {
        parts.push(format!("{reused} skipped (pid reused)"));
    }
    if refused > 0 {
        parts.push(format!("{refused} not allowed"));
    }
    if failed > 0 {
        parts.push(format!("{failed} could not be ended"));
    }
    parts.join(" · ")
}

// ------------------------------------------------------------------ painting

/// A checkbox, drawn with solid shapes (the bundled fonts have no tick glyph). A box that cannot be
/// used is dashed and dim; hovering it says why.
pub(super) fn mark_box(ui: &mut Ui, state: BoxState, enabled: bool, colors: &Palette) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(BOX), if enabled { Sense::click() } else { Sense::hover() });
    response.widget_info(|| egui::WidgetInfo::selected(egui::Role::CheckBox, enabled, state == BoxState::Checked, "Mark this process to end with others"));
    let painter = ui.painter();
    let radius = CornerRadius::same(4);
    if !enabled {
        let faint = colors.muted.gamma_multiply(0.5);
        let corners = [rect.left_top(), rect.right_top(), rect.right_bottom(), rect.left_bottom(), rect.left_top()];
        painter.extend(egui::Shape::dashed_line(&corners, Stroke::new(1.5, faint), 3.0, 2.0));
        return response;
    }
    let hot = response.hovered();
    match state {
        BoxState::Checked => {
            painter.rect_filled(rect, radius, colors.accent);
            let ink = Stroke::new(2.0, colors.on_accent);
            let (a, b, c) = (rect.left_top() + Vec2::new(3.5, 7.5), rect.left_top() + Vec2::new(6.2, 10.2), rect.left_top() + Vec2::new(11.5, 4.6));
            painter.line_segment([a, b], ink);
            painter.line_segment([b, c], ink);
        }
        BoxState::Mixed => {
            painter.rect_stroke(rect, radius, Stroke::new(1.5, colors.accent), StrokeKind::Inside);
            painter.rect_filled(Rect::from_center_size(rect.center(), Vec2::new(8.0, 2.0)), CornerRadius::ZERO, colors.accent);
        }
        BoxState::Empty => {
            painter.rect_stroke(rect, radius, Stroke::new(1.5, if hot { colors.text } else { colors.muted }), StrokeKind::Inside);
        }
    }
    response
}

/// The strip above the table while anything is marked.
pub(super) fn mark_bar(ui: &mut Ui, app: &mut ProcessApp, rows: &[TreeRow], colors: &Palette) {
    if app.marks.is_empty() {
        return;
    }
    let count = app.marks.len();
    let hidden = app.hidden_marks(rows);
    let mut clear = false;
    let mut review = false;
    let mut end = false;
    Frame::new()
        .fill(colors.mark_fill)
        .stroke(Stroke::new(1.0, colors.accent))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(10, 5))
        .outer_margin(Margin::symmetric(0, 6))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                // As tall as the buttons, so the words and the buttons share one centre line.
                ui.set_min_height(28.0);
                ui.label(RichText::new(format!("{count} marked")).strong().color(colors.text));
                if hidden.by_filter > 0 {
                    ui.label(RichText::new(format!("· {} hidden by the search or filter", hidden.by_filter)).color(colors.warn));
                }
                if hidden.in_branch > 0 {
                    ui.label(RichText::new(format!("· {} inside closed branches", hidden.in_branch)).color(colors.warn));
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let label = format!("End {}", noun(count));
                    let button = egui::Button::new(RichText::new(label).color(Color32::WHITE).strong()).fill(colors.danger);
                    if ui.add(button).on_hover_text("Asks every marked process to quit (SIGTERM). You confirm first.").clicked() {
                        end = true;
                    }
                    if ui.button("Clear").on_hover_text("Unmark everything (Esc)").clicked() {
                        clear = true;
                    }
                    if app.pane != Pane::Marked && ui.button("Review").on_hover_text("List the marked processes").clicked() {
                        review = true;
                    }
                });
            });
        });
    if end {
        app.begin_end_marked();
    } else if clear {
        app.clear_marks();
    } else if review {
        app.pane = Pane::Marked;
    }
}

fn noun(n: usize) -> String {
    if n == 1 { "1 process".into() } else { format!("{n} processes") }
}

fn pill(ui: &mut Ui, text: &str, fill: Color32, ink: Color32) {
    Frame::new().fill(fill).corner_radius(CornerRadius::same(5)).inner_margin(Margin::symmetric(7, 1)).show(ui, |ui| {
        ui.label(RichText::new(text).size(11.5).strong().color(ink));
    });
}

/// The tab strip of the Marked pane: Marked | Process | File.
pub(super) fn marked_tabs(ui: &mut Ui, app: &mut ProcessApp, colors: &Palette) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        tab(ui, "Marked", true, None, colors);
        if tab(ui, "Process", false, None, colors).clicked() {
            app.pane = Pane::Process;
        }
        if tab(ui, "File", false, None, colors).on_hover_text("Check who holds a file").clicked() {
            app.pane = Pane::File;
        }
    });
}

/// The Marked pane: the list, the confirm step, or the result.
pub(super) fn marked_pane(ui: &mut Ui, app: &mut ProcessApp, colors: &Palette) {
    let mut act = None;
    #[derive(Clone, Copy)]
    enum Act {
        Confirm,
        Cancel,
        Begin,
        Clear,
        Back,
    }
    let count = app.marks.len();
    Panel::bottom("marked-end").show_separator_line(true).frame(Frame::new().fill(colors.bg).inner_margin(Margin::same(12))).show(ui, |ui| {
        let danger = |text: String| egui::Button::new(RichText::new(text).color(Color32::WHITE).strong()).fill(colors.danger);
        match &app.batch {
            Batch::Idle => {
                if ui.add_sized([ui.available_width(), 30.0], danger(format!("End {}", noun(count)))).clicked() {
                    act = Some(Act::Begin);
                }
                ui.label(RichText::new("Sends SIGTERM to each. Each marked process is asked to quit; nothing is forced.").size(12.5).color(colors.muted));
            }
            Batch::Confirming => {
                ui.horizontal(|ui| {
                    if ui.add(danger(format!("Confirm end {count}"))).clicked() {
                        act = Some(Act::Confirm);
                    }
                    if ui.button("Cancel").clicked() {
                        act = Some(Act::Cancel);
                    }
                });
                ui.label(RichText::new("A program that ignores the request keeps running and stays marked. Esc cancels.").size(12.5).color(colors.muted));
            }
            Batch::Done(_) => {
                ui.horizontal(|ui| {
                    if ui.button("Clear marks").clicked() {
                        act = Some(Act::Clear);
                    }
                    if !app.marks.is_empty() && ui.button("Back to marked list").clicked() {
                        act = Some(Act::Back);
                    }
                });
            }
        }
    });

    Frame::new().inner_margin(Margin::symmetric(14, 10)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        match &app.batch {
            Batch::Done(rows) => {
                ui.label(RichText::new(summarize(rows)).strong().size(16.0));
                ui.label(RichText::new("A program that exits fades out of the table. One that ignores the request stays marked.").size(12.5).color(colors.muted));
                for line in result_notes(rows).into_iter().take(4) {
                    ui.label(RichText::new(line).size(12.5).color(colors.muted));
                }
                ui.add_space(8.0);
                list_rows(ui, rows.len(), colors, |ui, i| {
                    let row = &rows[i];
                    ui.add(egui::Label::new(RichText::new(&row.name).color(colors.text)).truncate());
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.add_space(6.0);
                        let (word, fill, ink) = match &row.outcome {
                            EndOutcome::Asked => ("ASKED TO QUIT", colors.sev_clear, colors.ok),
                            EndOutcome::Gone => ("ALREADY GONE", colors.btn, colors.muted),
                            EndOutcome::Reused => ("SKIPPED", colors.sev_block, colors.block),
                            EndOutcome::Refused(_) => ("NOT ALLOWED", colors.sev_block, colors.block),
                            EndOutcome::Failed(_) => ("FAILED", colors.sev_block, colors.block),
                        };
                        pill(ui, word, fill, ink);
                        ui.label(RichText::new(row.pid.to_string()).monospace().size(12.0).color(colors.muted));
                    });
                });
            }
            batch => {
                if *batch == Batch::Confirming {
                    ui.label(RichText::new(format!("End {}?", if count == 1 { "this process".to_string() } else { format!("these {count} processes") })).strong().size(16.0));
                    ui.label(RichText::new("Each one is asked to quit (SIGTERM). Nothing is forced.").size(12.5).color(colors.muted));
                } else {
                    ui.label(RichText::new(format!("{} marked", noun(count))).strong().size(16.0));
                    ui.label(RichText::new("Click a row to inspect it. A plain click never changes the marks.").size(12.5).color(colors.muted));
                }
                if let Some(note) = &app.mark_note {
                    ui.add_space(8.0);
                    Frame::new().fill(colors.wait_fill).corner_radius(CornerRadius::same(8)).inner_margin(Margin::symmetric(10, 8)).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(RichText::new(note).size(13.0).color(colors.text));
                    });
                }
                ui.add_space(8.0);
                let list = app.marked_list();
                let visible = app.visible_pids.as_ref();
                list_rows(ui, list.len(), colors, |ui, i| {
                    let p = list[i];
                    ui.add(egui::Label::new(RichText::new(&p.name).color(colors.text)).truncate());
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.add_space(6.0);
                        if visible.is_some_and(|v| !v.contains(&p.pid)) {
                            pill(ui, "HIDDEN", colors.wait_fill, colors.wait_text);
                        }
                        ui.label(RichText::new(p.pid.to_string()).monospace().size(12.0).color(colors.muted));
                    });
                });
            }
        }
    });

    // The confirm and the result buttons ignore a click that comes right after they appeared.
    let act = act.filter(|a| !matches!(a, Act::Confirm | Act::Clear | Act::Back) || app.settled());
    match act {
        Some(Act::Begin) => app.begin_end_marked(),
        Some(Act::Confirm) => app.end_marked(),
        Some(Act::Cancel) => app.batch = Batch::Idle,
        Some(Act::Clear) => {
            app.batch = Batch::Idle;
            app.clear_marks();
            app.fix_marked_pane();
        }
        Some(Act::Back) => app.batch = Batch::Idle,
        None => {}
    }
    app.fix_marked_pane();
}

/// A framed list that only builds the rows in view (a long selection must not cost a frame each).
fn list_rows(ui: &mut Ui, count: usize, colors: &Palette, mut row: impl FnMut(&mut Ui, usize)) {
    Frame::new().fill(colors.well).stroke(Stroke::new(1.0, colors.line)).corner_radius(CornerRadius::same(8)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ScrollArea::vertical().id_salt("marked-list").auto_shrink([false, false]).show_rows(ui, LIST_ROW_H, count, |ui, range| {
            for i in range {
                ui.horizontal(|ui| {
                    ui.set_min_height(LIST_ROW_H);
                    ui.add_space(6.0);
                    row(ui, i);
                });
            }
        });
    });
}

/// What the outcomes need saying beyond their word.
fn result_notes(rows: &[EndRow]) -> Vec<String> {
    rows.iter()
        .filter_map(|row| match &row.outcome {
            EndOutcome::Reused => Some(format!("pid {} is now a different program than the one you marked, so nothing was sent to it.", row.pid)),
            EndOutcome::Refused(why) | EndOutcome::Failed(why) => Some(format!("{} (pid {}): {why}", row.name, row.pid)),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::sample_process as proc;
    use egui::{Event, PointerButton, Pos2, RawInput, Rect};

    fn euid() -> u32 {
        unsafe { libc::geteuid() }
    }

    /// A process the test user may end.
    fn mine(pid: i32, ppid: i32, name: &str) -> ProcessInfo {
        let mut p = proc(pid, ppid, name, 0.0);
        p.ruid = euid();
        p.euid = euid();
        p.start_ticks = Some(1000 + pid as u64);
        p
    }

    fn app_with(processes: Vec<ProcessInfo>) -> ProcessApp {
        let (cmd, _rx) = std::sync::mpsc::channel();
        let (_tx, events) = std::sync::mpsc::channel();
        let mut app = ProcessApp::with_channels(cmd, events);
        app.sample = Sample { processes, locks: Vec::new(), self_user: "me".into(), is_root: euid() == 0, error: None, unowned_listeners: Vec::new() };
        app
    }

    fn key(app: &mut ProcessApp, key: Key, modifiers: Modifiers) {
        let ctx = Context::default();
        let event = Event::Key { key, physical_key: Some(key), pressed: true, repeat: false, modifiers };
        let input = RawInput { events: vec![event], ..Default::default() };
        let mut output = ctx.run_ui(input, |ui| app.keys(ui.ctx()));
        output.textures_delta.clear();
    }

    fn marked(app: &ProcessApp) -> Vec<i32> {
        let mut pids: Vec<i32> = app.marks.keys().copied().collect();
        pids.sort();
        pids
    }

    fn rows(app: &ProcessApp) -> Vec<TreeRow> {
        app.display_rows()
    }

    #[test]
    fn a_plain_highlight_never_changes_the_marks_and_the_first_mark_opens_the_marked_pane() {
        let mut app = app_with(vec![mine(10, 1, "a"), mine(11, 1, "b"), mine(12, 1, "c")]);
        app.select(10);
        app.select(11);
        assert!(app.marks.is_empty());
        assert_eq!(app.pane, Pane::Process);
        app.toggle_mark(12);
        assert_eq!(marked(&app), vec![12]);
        assert_eq!(app.pane, Pane::Marked, "the first mark shows the list");
        assert_eq!(app.selected, Some(11), "the highlight did not move");
        app.select(10);
        assert_eq!(app.pane, Pane::Process, "a click on a row shows that process");
        assert_eq!(marked(&app), vec![12], "and keeps the marks");
        app.toggle_mark(12);
        assert!(app.marks.is_empty());
        assert_eq!(app.pane, Pane::Process);
    }

    #[test]
    fn what_may_not_be_ended_cannot_be_marked_and_says_why() {
        let mut kernel = mine(5, 2, "kworker");
        kernel.kernel = true;
        let mut other = mine(6, 1, "theirs");
        other.ruid = euid() + 1;
        let init = mine(1, 0, "systemd");
        let me = mine(std::process::id() as i32, 1, "lockscope");
        let mut app = app_with(vec![kernel, other, init, me, mine(7, 1, "ok")]);
        app.show_kernel = true;
        let rows = rows(&app);
        app.mark_visible(&rows);
        let expect: Vec<i32> = if euid() == 0 { vec![6, 7] } else { vec![7] };
        assert_eq!(marked(&app), expect, "pid 1, Lockscope itself and kernel threads never; other users' only as root");
        assert_eq!(app.mark_refusal(&app.sample.processes[0]), Some("Kernel threads cannot be ended."));
        assert_eq!(app.mark_refusal(&app.sample.processes[2]), Some("That process cannot be ended from here."));
        assert_eq!(app.mark_refusal(&app.sample.processes[3]), Some("Lockscope will not end itself."));
        if euid() != 0 {
            assert_eq!(app.mark_refusal(&app.sample.processes[1]), Some("You can only end processes you own."));
        }
        app.toggle_mark(5);
        assert!(!app.marks.contains_key(&5), "a refused toggle changes nothing");
    }

    #[test]
    fn shift_click_marks_the_run_between_the_last_mark_and_the_row() {
        let mut app = app_with(vec![mine(11, 0, "a"), mine(12, 0, "b"), mine(13, 0, "c"), mine(14, 0, "d")]);
        let r = rows(&app);
        app.click_mark(MarkClick::Toggle(12), &r);
        app.click_mark(MarkClick::Range(14), &r);
        assert_eq!(marked(&app), vec![12, 13, 14]);
        app.click_mark(MarkClick::Range(11), &r);
        assert_eq!(marked(&app), vec![11, 12, 13, 14], "the anchor stays on the first mark, so the run grows the other way");
    }

    #[test]
    fn the_header_box_speaks_for_the_rows_shown_only() {
        let mut app = app_with(vec![mine(11, 0, "chrome"), mine(12, 0, "chrome-gpu"), mine(13, 0, "firefox")]);
        app.query = "chrome".into();
        let r = rows(&app);
        assert_eq!(app.header_box(&r), (BoxState::Empty, true));
        app.click_mark(MarkClick::Header, &r);
        assert_eq!(marked(&app), vec![11, 12], "firefox is not shown, so it is not marked");
        assert_eq!(app.header_box(&r), (BoxState::Checked, true));
        app.toggle_mark(11);
        assert_eq!(app.header_box(&r).0, BoxState::Mixed);
        app.click_mark(MarkClick::Header, &r);
        assert_eq!(marked(&app), vec![11, 12], "a mixed box marks the rest");
        app.click_mark(MarkClick::Header, &r);
        assert!(app.marks.is_empty(), "a full box unmarks what is shown");
        app.query = "nothing".into();
        assert!(!app.header_box(&rows(&app)).1, "no row to speak for: disabled");
    }

    #[test]
    fn marks_hidden_by_the_search_stay_and_are_still_listed() {
        let mut app = app_with(vec![mine(1, 0, "chrome"), mine(2, 0, "node")]);
        let r = rows(&app);
        app.click_mark(MarkClick::Toggle(2), &r);
        app.query = "chrome".into();
        let r = rows(&app);
        assert_eq!(app.hidden_marks(&r), Hidden { by_filter: 1, in_branch: 0 });
        assert_eq!(app.marked_list().iter().map(|p| p.pid).collect::<Vec<_>>(), vec![2], "the pane and the confirm still name it");
        app.begin_end_marked();
        assert_eq!(app.batch, Batch::Confirming);
    }

    #[test]
    fn a_closed_branch_marks_its_whole_branch_and_the_children_show_marked_when_opened() {
        let mut theirs = mine(14, 11, "sudo");
        theirs.ruid = euid() + 1;
        let mut app = app_with(vec![mine(10, 1, "terminal"), mine(11, 10, "bash"), mine(12, 11, "python"), mine(13, 10, "bash2"), theirs, mine(20, 1, "other")]);
        app.tree = true;
        app.collapsed.insert(10);
        let r = rows(&app);
        assert!(r.iter().any(|row| row.collapsed && row.has_children));
        app.click_mark(MarkClick::Toggle(10), &r);
        let expect: Vec<i32> = if euid() == 0 { vec![10, 11, 12, 13, 14] } else { vec![10, 11, 12, 13] };
        assert_eq!(marked(&app), expect);
        assert!(!app.marks.contains_key(&20), "outside the branch");
        if euid() != 0 {
            let note = app.mark_note.clone().expect("said what was left out");
            assert!(note.contains("sudo") && note.contains("14"), "{note}");
        }
        app.collapsed.remove(&10);
        let r = rows(&app);
        let shown: Vec<i32> = r.iter().map(|row| app.sample.processes[row.index].pid).collect();
        assert!(shown.contains(&11) && shown.contains(&12) && shown.contains(&13));
        for pid in [11, 12, 13] {
            assert!(app.is_marked(pid), "pid {pid} shows as marked once the branch is open");
        }
        assert_eq!(app.hidden_marks(&r), Hidden::default());
        // An open branch: its box is just its own row.
        let mut app = app_with(vec![mine(10, 1, "terminal"), mine(11, 10, "bash")]);
        app.tree = true;
        let r = rows(&app);
        app.click_mark(MarkClick::Toggle(10), &r);
        assert_eq!(marked(&app), vec![10]);
        // Unticking a closed branch unmarks all of it.
        app.toggle_mark(10);
        app.collapsed.insert(10);
        let r = rows(&app);
        app.click_mark(MarkClick::Toggle(10), &r);
        assert_eq!(marked(&app), vec![10, 11]);
        let r = rows(&app);
        app.click_mark(MarkClick::Toggle(10), &r);
        assert!(app.marks.is_empty());
    }

    #[test]
    fn exited_processes_and_reused_pids_drop_out_of_the_marks() {
        let mut app = app_with(vec![mine(1, 0, "a"), mine(2, 0, "b"), mine(3, 0, "c")]);
        let r = rows(&app);
        app.mark_visible(&r);
        app.begin_end_marked();
        assert_eq!(app.batch, Batch::Confirming);
        // pid 1 exited; pid 2 now belongs to a newer process; pid 3 is unchanged.
        let mut newer = mine(2, 0, "b");
        newer.start_ticks = Some(999_999);
        app.sample.processes = vec![mine(3, 0, "c"), newer];
        app.prune_marks();
        assert_eq!(marked(&app), vec![3]);
        assert_eq!(app.batch, Batch::Idle, "a confirm that named a gone process closes");
        // A process that is fading out (exited a moment ago) is not markable and its mark goes.
        app.gone_at.insert(3, Instant::now());
        app.prune_marks();
        assert!(app.marks.is_empty());
        assert_ne!(app.pane, Pane::Marked);
    }

    #[test]
    fn any_change_to_the_marks_or_leaving_the_pane_closes_an_open_confirm() {
        let mut app = app_with(vec![mine(11, 0, "a"), mine(12, 0, "b"), mine(13, 0, "c")]);
        let r = rows(&app);
        app.mark_visible(&r);
        for edit in 0..4 {
            app.begin_end_marked();
            assert_eq!(app.batch, Batch::Confirming);
            match edit {
                0 => app.toggle_mark(11),
                1 => app.clear_marks(),
                2 => app.click_mark(MarkClick::Header, &r),
                _ => {
                    app.select(12);
                    app.settle_batch();
                }
            }
            assert_eq!(app.batch, Batch::Idle, "edit {edit} left the confirm armed");
            if app.marks.is_empty() {
                app.mark_visible(&r);
            }
        }
        // Switching view cancels it as well.
        app.begin_end_marked();
        app.view = View::Locks;
        app.settle_batch();
        assert_eq!(app.batch, Batch::Idle);
    }

    #[test]
    fn the_confirm_and_result_buttons_wait_a_moment_so_a_double_click_cannot_confirm() {
        let mut app = app_with(vec![mine(11, 0, "a")]);
        app.toggle_mark(11);
        app.begin_end_marked();
        assert!(!app.settled(), "just opened: its buttons ignore clicks");
        app.batch_at = Instant::now() - SETTLE - Duration::from_millis(1);
        assert!(app.settled());
    }

    #[test]
    fn a_change_that_changes_nothing_keeps_the_result_on_screen() {
        let mut app = app_with(vec![mine(11, 0, "a"), mine(12, 0, "b")]);
        let r = rows(&app);
        app.mark_visible(&r);
        app.batch = Batch::Done(vec![EndRow { pid: 11, name: "a".into(), outcome: scan::EndOutcome::Asked }]);
        app.mark_visible(&r);
        assert!(matches!(app.batch, Batch::Done(_)), "Ctrl+A with everything already marked");
        app.toggle_mark(11);
        assert_eq!(app.batch, Batch::Idle, "a real change dismisses it");
    }

    #[test]
    fn a_process_whose_start_time_is_unknown_cannot_be_marked() {
        let mut p = mine(11, 0, "a");
        p.start_ticks = None;
        let mut app = app_with(vec![p, mine(12, 0, "b")]);
        let r = rows(&app);
        app.mark_visible(&r);
        assert_eq!(marked(&app), vec![12]);
        assert!(app.mark_refusal(&app.sample.processes[0]).unwrap().contains("start time"));
    }

    #[test]
    fn x_on_a_closed_branch_marks_the_branch_and_a_refused_row_says_why() {
        let mut app = app_with(vec![mine(10, 1, "terminal"), mine(11, 10, "bash")]);
        app.tree = true;
        app.collapsed.insert(10);
        app.select(10);
        app.mark_highlighted();
        assert_eq!(marked(&app), vec![10, 11]);
        let mut app = app_with(vec![mine(1, 0, "systemd")]);
        app.select(1);
        app.mark_highlighted();
        assert!(app.marks.is_empty());
        assert_eq!(app.notice.as_ref().map(|n| n.0.as_str()), Some("That process cannot be ended from here."));
    }

    #[test]
    fn leaving_others_processes_out_of_a_branch_opens_the_note() {
        if euid() == 0 {
            return;
        }
        let mut theirs = mine(14, 11, "sudo");
        theirs.ruid = euid() + 1;
        let mut app = app_with(vec![mine(10, 1, "terminal"), mine(11, 10, "bash"), theirs, mine(20, 1, "other")]);
        app.toggle_mark(20);
        app.select(20);
        assert_eq!(app.pane, Pane::Process);
        app.tree = true;
        app.collapsed.insert(10);
        let r = rows(&app);
        app.click_mark(MarkClick::Toggle(10), &r);
        assert_eq!(app.pane, Pane::Marked, "the note about what was left out is on screen");
        assert!(app.mark_note.is_some());
    }

    fn live_child() -> std::process::Child {
        std::process::Command::new("sleep").arg("60").spawn().expect("sleep")
    }

    fn real(child: &std::process::Child, name: &str) -> ProcessInfo {
        let pid = child.id() as i32;
        let mut p = mine(pid, std::process::id() as i32, name);
        p.start_ticks = scan::process_start_ticks(pid);
        p
    }

    #[test]
    fn ending_the_marked_asks_each_to_quit_after_one_confirm_and_reports_each() {
        use std::os::unix::process::ExitStatusExt;
        let (mut a, mut b, mut gone) = (live_child(), live_child(), live_child());
        let (pa, pb, pg) = (a.id() as i32, b.id() as i32, gone.id() as i32);
        let mut reused = real(&b, "reused");
        reused.pid = pb;
        let mut app = app_with(vec![real(&a, "first"), reused.clone(), real(&gone, "gone")]);
        // Mark b as it looked at another start time: its pid "was reused".
        let r = rows(&app);
        app.mark_visible(&r);
        assert_eq!(marked(&app).len(), 3);
        *app.marks.get_mut(&pb).unwrap() = reused.start_ticks.map(|t| t + 7);
        gone.kill().unwrap();
        gone.wait().unwrap();

        // Opening the confirm sends nothing.
        app.begin_end_marked();
        assert_eq!(app.batch, Batch::Confirming);
        assert!(a.try_wait().unwrap().is_none() && b.try_wait().unwrap().is_none(), "nothing sent before the confirm click");

        app.end_marked();
        let Batch::Done(rows) = app.batch.clone() else { panic!("{:?}", app.batch) };
        let by_pid = |pid: i32| rows.iter().find(|r| r.pid == pid).unwrap().outcome.clone();
        assert_eq!(by_pid(pa), scan::EndOutcome::Asked);
        assert_eq!(by_pid(pb), scan::EndOutcome::Reused);
        assert_eq!(by_pid(pg), scan::EndOutcome::Gone);
        assert_eq!(a.wait().unwrap().signal(), Some(libc::SIGTERM), "SIGTERM, nothing stronger");
        assert!(b.try_wait().unwrap().is_none(), "the reused pid was not touched");
        assert_eq!(marked(&app), vec![pa], "only the one that was asked stays marked, until it exits");
        assert_eq!(app.notice.as_ref().map(|n| n.0.as_str()), Some("Asked 1 to quit · 1 already gone · 1 skipped (pid reused)"));
        assert_eq!(app.pane, Pane::Marked, "the result stays on screen");
        b.kill().unwrap();
        b.wait().unwrap();
        // Ending again does nothing without a new confirm.
        let before = app.batch.clone();
        app.end_marked();
        assert_eq!(app.batch, before);
    }

    #[test]
    fn the_summary_counts_every_outcome() {
        let row = |outcome| EndRow { pid: 1, name: "x".into(), outcome };
        use scan::EndOutcome::*;
        let rows = [row(Asked), row(Asked), row(Gone), row(Reused), row(Refused("no".into())), row(Failed("busy".into()))];
        assert_eq!(summarize(&rows), "Asked 2 to quit · 1 already gone · 1 skipped (pid reused) · 1 not allowed · 1 could not be ended");
        assert_eq!(summarize(&[row(Asked)]), "Asked 1 to quit");
    }

    #[test]
    fn esc_closes_the_confirm_first_then_clears_the_marks() {
        let mut app = app_with(vec![mine(11, 0, "a"), mine(12, 0, "b")]);
        let r = rows(&app);
        app.mark_visible(&r);
        app.begin_end_marked();
        key(&mut app, Key::Escape, Modifiers::NONE);
        assert_eq!(app.batch, Batch::Idle);
        assert_eq!(marked(&app), vec![11, 12], "the first Esc only closes the confirm");
        key(&mut app, Key::Escape, Modifiers::NONE);
        assert!(app.marks.is_empty());
        assert_eq!(app.pane, Pane::Process);
        // Esc elsewhere leaves the marks alone.
        app.toggle_mark(11);
        app.view = View::Locks;
        key(&mut app, Key::Escape, Modifiers::NONE);
        assert_eq!(marked(&app), vec![11]);
    }

    #[test]
    fn keys_mark_the_highlighted_row_a_run_and_all_shown_but_space_still_pauses() {
        let mut app = app_with(vec![mine(11, 0, "a"), mine(12, 0, "b"), mine(13, 0, "c"), mine(14, 0, "d")]);
        app.select(11);
        key(&mut app, Key::X, Modifiers::NONE);
        assert_eq!(marked(&app), vec![11]);
        key(&mut app, Key::ArrowDown, Modifiers::SHIFT);
        key(&mut app, Key::ArrowDown, Modifiers::SHIFT);
        assert_eq!(app.selected, Some(13));
        assert_eq!(marked(&app), vec![11, 12, 13], "Shift+Down marks the rows it passes");
        key(&mut app, Key::ArrowDown, Modifiers::NONE);
        assert_eq!(app.selected, Some(14));
        assert_eq!(marked(&app), vec![11, 12, 13], "a plain arrow only moves the highlight");
        assert_eq!(app.pane, Pane::Marked, "and does not close the marked list");
        key(&mut app, Key::X, Modifiers::NONE);
        assert_eq!(marked(&app), vec![11, 12, 13, 14]);
        app.clear_marks();
        key(&mut app, Key::A, Modifiers::COMMAND);
        assert_eq!(marked(&app), vec![11, 12, 13, 14]);
        let live = app.live;
        key(&mut app, Key::Space, Modifiers::NONE);
        assert_eq!(app.live, !live, "Space is still Pause");
        assert_eq!(marked(&app), vec![11, 12, 13, 14]);
    }

    #[test]
    fn marks_survive_a_refresh_that_reorders_the_list() {
        let mut app = app_with(vec![mine(11, 0, "a"), mine(12, 0, "b")]);
        app.toggle_mark(12);
        app.sample.processes = vec![mine(12, 0, "b"), mine(11, 0, "a")];
        app.prune_marks();
        assert_eq!(marked(&app), vec![12]);
    }

    // ---- drawing and clicking

    fn draw(app: &mut ProcessApp, width: f32, height: f32, events: Vec<Event>, clock: &mut f64) {
        draw_in(&egui::Context::default(), app, width, height, events, clock);
    }

    /// One frame in a context that remembers the last one (a click is tested against the last layout).
    fn draw_in(ctx: &egui::Context, app: &mut ProcessApp, width: f32, height: f32, events: Vec<Event>, clock: &mut f64) {
        let colors = palette();
        let shown = app.cols.fit(width - 380.0 - TABLE_MARGIN - MARK_COL_W - TABLE_GAP, TABLE_GAP);
        let input = RawInput { screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(width, height))), time: Some(*clock), events, ..Default::default() };
        *clock += 0.5;
        let mut output = ctx.run_ui(input, |ui| {
            Panel::right("pane").exact_size(380.0).resizable(false).frame(Frame::new().fill(colors.panel)).show(ui, |ui| detail_pane(ui, app, &colors));
            CentralPanel::default().frame(Frame::new().fill(colors.bg).inner_margin(Margin::symmetric(8, 0))).show(ui, |ui| process_table(ui, app, &shown));
        });
        output.textures_delta.clear();
    }

    #[test]
    fn every_marked_state_draws_in_both_themes_at_three_sizes() {
        for theme in [Theme::Dark, Theme::Light] {
            set_theme(theme);
            let mut clock = 0.0;
            let mut other = mine(9, 1, "theirs");
            other.ruid = euid() + 1;
            let mut app = app_with(vec![mine(1, 0, "chrome"), mine(2, 1, "chrome-gpu"), mine(3, 1, "node"), other]);
            for tree in [false, true] {
                app.tree = tree;
                for step in 0..6 {
                    match step {
                        0 => app.clear_marks(),
                        1 => {
                            let r = rows(&app);
                            app.mark_visible(&r);
                        }
                        2 => app.query = "chrome".into(),
                        3 => app.begin_end_marked(),
                        4 => app.end_marked_for_drawing_only(),
                        _ => {
                            app.query.clear();
                            app.clear_marks();
                        }
                    }
                    for (w, h) in [(1280.0, 760.0), (960.0, 600.0), (640.0, 400.0)] {
                        draw(&mut app, w, h, Vec::new(), &mut clock);
                    }
                }
            }
        }
        set_theme(Theme::Dark);
    }

    impl ProcessApp {
        /// A result with every kind of outcome, without signalling anything (drawing test only).
        fn end_marked_for_drawing_only(&mut self) {
            use scan::EndOutcome::*;
            let outcomes = [Asked, Gone, Reused, Refused("You can only end processes you own.".into()), Failed("busy".into())];
            let rows = outcomes.into_iter().enumerate().map(|(i, outcome)| EndRow { pid: 100 + i as i32, name: format!("process {i}"), outcome }).collect();
            self.batch = Batch::Done(rows);
            self.pane = Pane::Marked;
        }
    }

    fn click(at: Pos2, modifiers: Modifiers) -> Vec<Event> {
        vec![
            Event::ModifiersChanged(modifiers),
            Event::PointerMoved(at),
            Event::PointerButton { pos: at, button: PointerButton::Primary, pressed: true, modifiers },
            Event::PointerButton { pos: at, button: PointerButton::Primary, pressed: false, modifiers },
        ]
    }

    #[test]
    fn clicking_the_box_marks_without_highlighting_and_ctrl_click_marks_the_row() {
        set_theme(Theme::Dark);
        let processes = || vec![mine(11, 0, "alpha"), mine(12, 0, "bravo"), mine(13, 0, "charlie")];
        // One frame to lay out, one with the click, one to settle.
        let click_at = |at: Pos2, modifiers: Modifiers| {
            let mut app = app_with(processes());
            let ctx = egui::Context::default();
            let mut clock = 0.0;
            draw_in(&ctx, &mut app, 1280.0, 760.0, Vec::new(), &mut clock);
            draw_in(&ctx, &mut app, 1280.0, 760.0, click(at, modifiers), &mut clock);
            draw_in(&ctx, &mut app, 1280.0, 760.0, Vec::new(), &mut clock);
            app
        };
        // Find the first body row by clicking down the checkbox column.
        let mut first_row = None;
        for y in (10..120).step_by(2) {
            let app = click_at(Pos2::new(26.0, y as f32), Modifiers::NONE);
            if app.marks.len() == 3 {
                continue; // the header box: it marks every row shown
            }
            if !app.marks.is_empty() {
                assert_eq!(app.selected, None, "a click on the box does not also highlight the row (y={y})");
                assert_eq!(marked(&app), vec![11], "the first row's box");
                first_row = Some(y as f32);
                break;
            }
        }
        let y = first_row.expect("a click in the checkbox column marks a row");
        // Ctrl+click on the name of the second row marks it and does not highlight it.
        let app = click_at(Pos2::new(120.0, y + ROW_HEIGHT + 4.0), Modifiers::COMMAND);
        assert_eq!(marked(&app), vec![12], "Ctrl+click toggles the row's mark");
        assert_eq!(app.selected, None);
        // Box on row 1, then Shift+click on row 3: the whole run is marked.
        let mut app = app_with(processes());
        let ctx = egui::Context::default();
        let mut clock = 0.0;
        draw_in(&ctx, &mut app, 1280.0, 760.0, Vec::new(), &mut clock);
        draw_in(&ctx, &mut app, 1280.0, 760.0, click(Pos2::new(26.0, y), Modifiers::NONE), &mut clock);
        draw_in(&ctx, &mut app, 1280.0, 760.0, Vec::new(), &mut clock);
        draw_in(&ctx, &mut app, 1280.0, 760.0, click(Pos2::new(120.0, y + 2.0 * (ROW_HEIGHT + 4.0)), Modifiers::SHIFT), &mut clock);
        draw_in(&ctx, &mut app, 1280.0, 760.0, Vec::new(), &mut clock);
        assert_eq!(marked(&app), vec![11, 12, 13], "Shift+click marks the run");
        assert_eq!(app.selected, None);
        // A plain click highlights and marks nothing.
        let app = click_at(Pos2::new(120.0, y), Modifiers::NONE);
        assert_eq!(app.selected, Some(11));
        assert!(app.marks.is_empty());
    }
}
