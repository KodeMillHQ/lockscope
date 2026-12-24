//! The Network tab: every TCP and UDP socket on the machine and the process behind it.
//! Read-only. Sockets come from `/proc/net`, owners from the readable open-file records of your
//! own processes (see `scan::read_network_report`). Addresses stay numbers: nothing is looked up
//! and nothing is sent.

use std::net::IpAddr;

use super::locks_view::{note, pane_message_plain};
use super::*;
use crate::model::NetRow;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum NetFilter {
    All,
    Listening,
    Connected,
}

impl NetFilter {
    pub(super) const ALL: [NetFilter; 3] = [NetFilter::All, NetFilter::Listening, NetFilter::Connected];

    fn label(self, narrow: bool) -> &'static str {
        match (self, narrow) {
            (Self::All, _) => "All",
            (Self::Listening, false) => "Listening",
            (Self::Listening, true) => "Listen",
            (Self::Connected, false) => "Connected",
            (Self::Connected, true) => "Open",
        }
    }

    fn hint(self) -> &'static str {
        match self {
            Self::All => "Every TCP and UDP socket",
            Self::Listening => "Sockets waiting for others to connect",
            Self::Connected => "Sockets with a connection to another address",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum NetTab {
    Connection,
    Process,
}

/// How often the list is read while the tab is open.
const NET_EVERY: Duration = Duration::from_secs(2);

/// `192.168.1.20:48122`, `[::1]:631`; a v4-mapped IPv6 address is shown as the v4 address it is.
pub(super) fn endpoint(addr: IpAddr, port: u16) -> String {
    match addr.to_canonical() {
        IpAddr::V4(a) => format!("{a}:{port}"),
        IpAddr::V6(a) => format!("[{a}]:{port}"),
    }
}

fn remote_text(row: &NetRow) -> String {
    let s = &row.socket;
    if s.remote_port == 0 && s.remote.is_unspecified() { "—".to_string() } else { endpoint(s.remote, s.remote_port) }
}

fn who(row: &NetRow, root: bool) -> String {
    match &row.owner {
        Some((pid, name)) => format!("{name} {pid}"),
        None if root => "no process found".to_string(),
        None => "another user's process".to_string(),
    }
}

/// Why a socket has no owner. As root every process can be read, so the cause is different.
fn no_owner_note(root: bool) -> &'static str {
    if root {
        "No process holds this socket right now. It may belong to the kernel (NFS and RPC sockets do) or have just closed."
    } else {
        "No process you can read holds this socket: it belongs to another user's process (run Lockscope as root to see it), or to the kernel."
    }
}

impl ProcessApp {
    pub(super) fn request_network(&mut self) {
        if self.net_inflight {
            return;
        }
        if self.cmd.send(Request::Network).is_ok() {
            self.net_inflight = true;
            self.net_at = Instant::now();
        }
    }

    pub(super) fn keep_net_fresh(&mut self) {
        if self.view == View::Network && self.live && !self.net_inflight && self.net_at.elapsed() >= NET_EVERY {
            self.request_network();
        }
    }

    pub(super) fn visible_net(&self) -> Vec<&NetRow> {
        let q = self.net_query.trim().to_lowercase();
        self.net
            .rows
            .iter()
            .filter(|r| match self.net_filter {
                NetFilter::All => true,
                NetFilter::Listening => r.socket.is_listening(),
                NetFilter::Connected => !r.socket.is_listening(),
            })
            .filter(|r| {
                q.is_empty()
                    || r.owner.as_ref().is_some_and(|(pid, name)| name.to_lowercase().contains(&q) || pid.to_string() == q)
                    || endpoint(r.socket.local, r.socket.local_port).contains(&q)
                    || remote_text(r).contains(&q)
                    || r.socket.state_label().to_lowercase().contains(&q)
                    || ports::service_name(r.socket.remote_port).is_some_and(|s| s.contains(&q))
                    || ports::service_name(r.socket.local_port).is_some_and(|s| s.contains(&q))
            })
            .collect()
    }

    pub(super) fn selected_net<'a>(&self, rows: &[&'a NetRow]) -> Option<&'a NetRow> {
        self.net_sel.and_then(|inode| rows.iter().copied().find(|r| r.socket.inode == inode)).or_else(|| rows.first().copied())
    }

    pub(super) fn move_net(&mut self, delta: isize) {
        let rows = self.visible_net();
        if rows.is_empty() {
            return;
        }
        let at = self.selected_net(&rows).and_then(|sel| rows.iter().position(|r| r.socket.inode == sel.socket.inode)).unwrap_or(0);
        let next = (at as isize + delta).clamp(0, rows.len() as isize - 1) as usize;
        self.net_sel = Some(rows[next].socket.inode);
    }
}

pub(super) fn filter_chips(ui: &mut Ui, app: &mut ProcessApp, colors: &Palette, narrow: bool) {
    for filter in NetFilter::ALL.into_iter().rev() {
        let mut on = app.net_filter == filter;
        if chip(ui, filter.label(narrow), &mut on, colors).on_hover_text(filter.hint()).clicked() {
            app.net_filter = filter;
        }
    }
}

pub(super) fn net_table(ui: &mut Ui, app: &mut ProcessApp, colors: &Palette) {
    let rows = app.visible_net();
    if rows.is_empty() {
        empty_state(ui, app, colors);
        return;
    }
    let selected = app.selected_net(&rows).map(|r| r.socket.inode);
    let root = app.sample.is_root;
    let mut pick = None;
    let room = ui.available_width();
    let mut widths = vec![("Proto", 52.0), ("Local", 170.0), ("Remote", 190.0), ("State", 104.0)];
    for drop in ["State", "Proto"] {
        if widths.iter().map(|(_, w)| w + TABLE_GAP).sum::<f32>() + 150.0 > room {
            widths.retain(|(n, _)| *n != drop);
        }
    }
    let shown: Vec<&str> = widths.iter().map(|(n, _)| *n).collect();
    let mut table = TableBuilder::new(ui)
        .id_salt("network")
        .striped(true)
        .sense(Sense::click())
        .cell_layout(Layout::left_to_right(Align::Center))
        .column(Column::remainder().at_least(120.0).resizable(false).clip(true));
    for (_, w) in widths {
        table = table.column(Column::exact(w).clip(true));
    }
    table
        .header(ROW_HEIGHT, |mut header| {
            header.col(|ui| {
                ui.label(RichText::new("Process").strong().color(colors.accent));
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
                row.set_selected(selected == Some(r.socket.inode));
                row.col(|ui| {
                    let text = RichText::new(who(r, root));
                    ui.add(egui::Label::new(if r.owner.is_some() { text } else { text.color(colors.muted) }).truncate());
                });
                if shown.contains(&"Proto") {
                    row.col(|ui| {
                        ui.label(r.socket.proto.label());
                    });
                }
                row.col(|ui| {
                    ui.add(egui::Label::new(RichText::new(endpoint(r.socket.local, r.socket.local_port)).monospace().size(12.5)).truncate());
                });
                row.col(|ui| {
                    let text = remote_text(r);
                    let muted = text == "—";
                    let rich = RichText::new(text).monospace().size(12.5);
                    ui.add(egui::Label::new(if muted { rich.color(colors.muted) } else { rich }).truncate());
                });
                if shown.contains(&"State") {
                    row.col(|ui| {
                        ui.add(egui::Label::new(r.socket.state_label()).truncate());
                    });
                }
                if row.response().clicked() {
                    pick = Some(r.socket.inode);
                }
            });
        });
    if let Some(inode) = pick {
        app.net_sel = Some(inode);
        app.net_tab = NetTab::Connection;
    }
}

fn empty_state(ui: &mut Ui, app: &ProcessApp, colors: &Palette) {
    let total = app.net.rows.len();
    ui.add_space(40.0);
    ui.vertical_centered(|ui| {
        ui.set_max_width(440.0);
        if let Some(err) = &app.net.error {
            ui.label(RichText::new(err).color(colors.block));
        } else if !app.net_ready {
            ui.label(RichText::new("Reading sockets…").color(colors.muted));
        } else if total == 0 {
            ui.label(RichText::new("No sockets are open.").strong().size(16.0));
        } else {
            let q = app.net_query.trim();
            let title = if q.is_empty() { "No socket fits this filter".to_string() } else { format!("No socket matches \"{q}\"") };
            ui.label(RichText::new(title).strong().size(16.0));
            ui.add_space(4.0);
            ui.label(RichText::new(format!("{total} sockets are open right now. Clear the search or filter.")).color(colors.muted));
        }
    });
}

/// "2 connections, 1 listening" for the process behind a socket.
fn process_summary(app: &ProcessApp, pid: i32) -> String {
    let listening = app.net.rows.iter().filter(|r| r.owner.as_ref().is_some_and(|(p, _)| *p == pid) && r.socket.is_listening()).count();
    let connected = app.net.rows.iter().filter(|r| r.owner.as_ref().is_some_and(|(p, _)| *p == pid) && !r.socket.is_listening()).count();
    format!("{connected} connection{}, {listening} listening", if connected == 1 { "" } else { "s" })
}

pub(super) fn net_text(row: &NetRow, summary: &str, now: u64) -> String {
    let s = &row.socket;
    let family = if matches!(s.local.to_canonical(), IpAddr::V4(_)) { "IPv4" } else { "IPv6" };
    let owner = match &row.owner {
        Some((pid, name)) => format!("{name} (pid {pid})"),
        None => "another user's process (hidden)".to_string(),
    };
    format!(
        "{} {} socket\nProcess:  {owner}\nLocal:    {}\nRemote:   {}\nState:    {}\n{summary}\nRead by Lockscope {} on {}",
        s.proto.label(),
        family,
        endpoint(s.local, s.local_port),
        remote_text(row),
        s.state_label(),
        env!("CARGO_PKG_VERSION"),
        crate::table::format_clock(now)
    )
}

pub(super) fn net_pane(ui: &mut Ui, app: &mut ProcessApp, colors: &Palette) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        for (tab_kind, label) in [(NetTab::Connection, "Connection"), (NetTab::Process, "Process")] {
            if tab(ui, label, app.net_tab == tab_kind, None, colors).clicked() {
                app.net_tab = tab_kind;
            }
        }
    });
    ui.separator();
    let rows = app.visible_net();
    let Some(row) = app.selected_net(&rows).cloned() else {
        pane_message_plain(ui, colors, "Select a socket to see who is using it.");
        return;
    };
    if app.net_tab == NetTab::Process {
        match &row.owner {
            Some((pid, _)) if app.sample.processes.iter().any(|p| p.pid == *pid) && !app.gone_at.contains_key(pid) => {
                if app.selected != Some(*pid) {
                    app.select(*pid);
                }
                process_pane(ui, app, colors);
            }
            Some(_) => pane_message_plain(ui, colors, "That process has ended."),
            None => pane_message_plain(ui, colors, no_owner_note(app.sample.is_root)),
        }
        return;
    }
    let mut show: Option<i32> = None;
    let summary = row.owner.as_ref().map(|(pid, _)| process_summary(app, *pid));
    let s = row.socket.clone();
    ScrollArea::vertical().id_salt("net-pane").auto_shrink([false, false]).show(ui, |ui| {
        Frame::new().inner_margin(Margin::symmetric(14, 10)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            match &row.owner {
                Some((pid, name)) => {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(name).strong().size(18.0));
                        ui.label(RichText::new(format!("pid {pid}")).monospace().color(colors.muted));
                    });
                }
                None => {
                    ui.label(RichText::new("Another user's process").strong().size(16.0));
                }
            }
            ui.add_space(8.0);
            egui::Grid::new("net-kv").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
                let kv = |ui: &mut Ui, label: &str, add: &mut dyn FnMut(&mut Ui)| {
                    ui.label(RichText::new(label).color(colors.muted));
                    ui.horizontal_wrapped(|ui| add(ui));
                    ui.end_row();
                };
                let family = if matches!(s.local.to_canonical(), IpAddr::V4(_)) { "IPv4" } else { "IPv6" };
                kv(ui, "Protocol", &mut |ui| {
                    ui.label(format!("{}, {family}", s.proto.label()));
                });
                kv(ui, "Local", &mut |ui| {
                    ui.label(RichText::new(endpoint(s.local, s.local_port)).monospace());
                    if let Some(name) = ports::service_name(s.local_port).filter(|_| s.is_listening()) {
                        ui.label(RichText::new(format!("({name})")).color(colors.muted));
                    }
                });
                kv(ui, "Remote", &mut |ui| {
                    ui.label(RichText::new(remote_text(&row)).monospace());
                    if let Some(name) = ports::service_name(s.remote_port).filter(|_| !s.is_listening()) {
                        ui.label(RichText::new(format!("({name})")).color(colors.muted));
                    }
                });
                kv(ui, "State", &mut |ui| {
                    ui.label(s.state_label());
                });
                if s.is_listening() {
                    kv(ui, "Listening on", &mut |ui| {
                        // What the socket is bound to, not whether a firewall lets anyone in.
                        let addr = s.local.to_canonical();
                        ui.label(if addr.is_loopback() { "this computer only (loopback)" } else if addr.is_unspecified() { "every address of this computer" } else { "one address of this computer" });
                    });
                }
                if let Some(text) = &summary {
                    kv(ui, "Process has", &mut |ui| {
                        ui.label(text);
                    });
                }
            });
            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                if let Some((pid, _)) = &row.owner {
                    if ui.button("Show process").clicked() {
                        show = Some(*pid);
                    }
                }
                let text = || net_text(&row, summary.as_deref().unwrap_or("Owner not readable"), copy_text::now_secs());
                copy_text::copy_button(ui, app, text);
            });
            // Only for the socket that was picked, not for a stand-in after it closed.
            if app.net_sel == Some(row.socket.inode) {
                space_view::steps_card(ui, app, &row.steps, colors);
            }
            if row.owner.is_none() {
                note(ui, colors, no_owner_note(app.sample.is_root));
            }
            note(ui, colors, "Addresses are shown as numbers only. Lockscope never looks up names or contacts anything on the network.");
        });
    });
    if let Some(pid) = show {
        if app.sample.processes.iter().any(|p| p.pid == pid) {
            app.show_view(View::Processes);
            app.scroll_to_pid = Some(pid);
            app.select(pid);
        } else {
            app.notice = Some(("That process has ended.".into(), Instant::now()));
        }
    }
}

/// The status line of the Network tab: sockets shown, yours, and how many have no readable owner.
pub(super) fn status_text(app: &ProcessApp) -> (usize, usize, usize, usize) {
    let shown = app.visible_net().len();
    let rows = &app.net.rows;
    (shown, rows.len(), rows.iter().filter(|r| r.mine).count(), rows.iter().filter(|r| r.owner.is_none()).count())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ports::Proto;

    #[test]
    fn endpoints_are_numbers_and_v4_mapped_addresses_read_as_v4() {
        assert_eq!(endpoint("192.168.1.20".parse().unwrap(), 443), "192.168.1.20:443");
        assert_eq!(endpoint("::1".parse().unwrap(), 631), "[::1]:631");
        assert_eq!(endpoint("::ffff:10.0.0.5".parse().unwrap(), 22), "10.0.0.5:22");
    }

    fn socket(proto: Proto, state: u8, local_port: u16, remote: &str, remote_port: u16, inode: u64, uid: u32) -> crate::ports::Socket {
        crate::ports::Socket { proto, local: "192.168.1.20".parse().unwrap(), local_port, remote: remote.parse().unwrap(), remote_port, state, inode, uid }
    }

    fn net_app() -> ProcessApp {
        let (cmd, _requests) = std::sync::mpsc::channel();
        let (_tx, events) = std::sync::mpsc::channel();
        let mut app = ProcessApp::with_channels(cmd, events);
        app.net_ready = true;
        app.net.rows = vec![
            NetRow { socket: socket(Proto::Tcp, 0x01, 48122, "142.250.1.1", 443, 10, 1000), owner: Some((77, "firefox".into())), mine: true, steps: vec![] },
            NetRow { socket: socket(Proto::Tcp, 0x0A, 8080, "0.0.0.0", 0, 11, 1000), owner: Some((90, "node".into())), mine: true, steps: vec![] },
            NetRow { socket: socket(Proto::Tcp, 0x0A, 22, "0.0.0.0", 0, 12, 0), owner: None, mine: false, steps: vec![] },
        ];
        app
    }

    #[test]
    fn the_filter_chips_and_search_narrow_the_list() {
        let mut app = net_app();
        assert_eq!(app.visible_net().len(), 3);
        app.net_filter = NetFilter::Listening;
        assert_eq!(app.visible_net().len(), 2);
        app.net_filter = NetFilter::Connected;
        assert_eq!(app.visible_net().iter().map(|r| r.socket.inode).collect::<Vec<_>>(), vec![10]);
        app.net_filter = NetFilter::All;
        app.net_query = "FIREFOX".into();
        assert_eq!(app.visible_net().len(), 1);
        app.net_query = "77".into();
        assert_eq!(app.visible_net().len(), 1, "a pid finds its sockets");
        app.net_query = ":8080".into();
        assert_eq!(app.visible_net().len(), 1, "a port finds its sockets");
        app.net_query = "https".into();
        assert_eq!(app.visible_net().len(), 1, "a service name finds the connection to it");
        app.net_query = "zzz".into();
        assert!(app.visible_net().is_empty());
    }

    #[test]
    fn the_selection_follows_the_socket_not_the_row_position() {
        let mut app = net_app();
        app.net_sel = Some(11);
        app.net_filter = NetFilter::Listening;
        assert_eq!(app.selected_net(&app.visible_net()).map(|r| r.socket.inode), Some(11));
        app.net_filter = NetFilter::Connected;
        assert_eq!(app.selected_net(&app.visible_net()).map(|r| r.socket.inode), Some(10), "a hidden selection falls back to the first row");
        app.net_filter = NetFilter::All;
        app.net_sel = Some(10);
        app.move_net(1);
        assert_eq!(app.net_sel, Some(11));
        app.move_net(50);
        assert_eq!(app.net_sel, Some(12));
    }

    #[test]
    fn the_status_counts_yours_and_the_ones_without_a_readable_owner() {
        let app = net_app();
        assert_eq!(status_text(&app), (3, 3, 2, 1));
    }

    #[test]
    fn the_copy_text_names_the_owner_or_says_it_is_hidden() {
        let app = net_app();
        let text = net_text(&app.net.rows[0], "1 connection, 0 listening", 0);
        assert!(text.starts_with("TCP IPv4 socket\nProcess:  firefox (pid 77)\nLocal:    192.168.1.20:48122\nRemote:   142.250.1.1:443\nState:    ESTABLISHED\n"), "{text}");
        let hidden = net_text(&app.net.rows[2], "Owner not readable", 0);
        assert!(hidden.contains("another user's process (hidden)") && hidden.contains("Remote:   —"), "{hidden}");
    }
}
