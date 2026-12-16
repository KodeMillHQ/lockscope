//! What the process table shows, independent of how it is drawn: the columns, which of them fit,
//! the tree of parents and children, the saved column choice and the number formats.
//! Everything here is pure (except the small settings file) so it can be tested without a window.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;

use crate::metrics::format_rate;
use crate::model::ProcessInfo;

// ------------------------------------------------------------------ columns

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Col {
    Name,
    Pid,
    User,
    State,
    Cpu,
    Gpu,
    Memory,
    Virt,
    Shared,
    Disk,
    DiskRead,
    DiskWrite,
    Ports,
    Peak,
    Growth,
    Command,
    Started,
    Threads,
    Nice,
    Locks,
}

impl Col {
    /// Canonical left-to-right order.
    pub const ALL: [Col; 20] = [
        Col::Name,
        Col::Pid,
        Col::User,
        Col::State,
        Col::Cpu,
        Col::Gpu,
        Col::Memory,
        Col::Virt,
        Col::Shared,
        Col::Disk,
        Col::DiskRead,
        Col::DiskWrite,
        Col::Ports,
        Col::Peak,
        Col::Growth,
        Col::Command,
        Col::Started,
        Col::Threads,
        Col::Nice,
        Col::Locks,
    ];

    /// Header text.
    pub fn label(self) -> &'static str {
        match self {
            Col::Name => "Process",
            Col::Pid => "PID",
            Col::User => "User",
            Col::State => "State",
            Col::Cpu => "CPU",
            Col::Gpu => "GPU",
            Col::Memory => "Memory",
            Col::Virt => "Virtual",
            Col::Shared => "Shared",
            Col::Disk => "Disk",
            Col::DiskRead => "Disk read",
            Col::DiskWrite => "Disk write",
            Col::Ports => "Ports",
            Col::Peak => "CPU peak",
            Col::Growth => "Mem change",
            Col::Command => "Command",
            Col::Started => "Started",
            Col::Threads => "Threads",
            Col::Nice => "Nice",
            Col::Locks => "Locks",
        }
    }

    /// Wording in the column chooser, and an optional note beside it.
    pub fn menu_entry(self) -> (&'static str, Option<&'static str>) {
        match self {
            Col::Name => ("Process", Some("always")),
            Col::State => ("State", Some("badge shows only if not sleeping")),
            Col::Memory => ("Memory (resident)", None),
            Col::Virt => ("Memory (virtual)", None),
            Col::Shared => ("Memory (shared)", None),
            Col::Disk => ("Disk read + write", None),
            Col::DiskRead => ("Disk read", Some("separate")),
            Col::DiskWrite => ("Disk write", Some("separate")),
            Col::Nice => ("Nice", Some("read only")),
            Col::Ports => ("Listening ports", Some("yours only")),
            Col::Peak => ("CPU peak, last minute", Some("since the app opened")),
            Col::Growth => ("Memory change, last minute", Some("since the app opened")),
            other => (other.label(), None),
        }
    }

    /// Name used in the settings file. Never change these: they are saved on disk.
    pub fn key(self) -> &'static str {
        match self {
            Col::Name => "name",
            Col::Pid => "pid",
            Col::User => "user",
            Col::State => "state",
            Col::Cpu => "cpu",
            Col::Gpu => "gpu",
            Col::Memory => "memory",
            Col::Virt => "virtual",
            Col::Shared => "shared",
            Col::Disk => "disk",
            Col::DiskRead => "disk_read",
            Col::DiskWrite => "disk_write",
            Col::Ports => "ports",
            Col::Peak => "cpu_peak",
            Col::Growth => "mem_change",
            Col::Command => "command",
            Col::Started => "started",
            Col::Threads => "threads",
            Col::Nice => "nice",
            Col::Locks => "locks",
        }
    }

    pub fn from_key(key: &str) -> Option<Col> {
        Col::ALL.into_iter().find(|c| c.key() == key)
    }

    pub fn default_on(self) -> bool {
        matches!(self, Col::Name | Col::Pid | Col::User | Col::Cpu | Col::Gpu | Col::Memory | Col::Disk | Col::Locks)
    }

    /// Numbers are right-aligned.
    pub fn numeric(self) -> bool {
        matches!(
            self,
            Col::Cpu | Col::Gpu | Col::Memory | Col::Virt | Col::Shared | Col::Disk | Col::DiskRead | Col::DiskWrite | Col::Peak | Col::Growth | Col::Threads | Col::Nice | Col::Locks
        )
    }

    /// Text columns start at a sensible size; the Process column takes what is left.
    pub fn width(self) -> f32 {
        match self {
            Col::Name => 140.0,
            Col::Pid => 60.0,
            Col::User => 88.0,
            Col::State => 84.0,
            Col::Cpu => 54.0,
            Col::Gpu => 48.0,
            Col::Memory | Col::Virt | Col::Shared => 72.0,
            Col::Disk | Col::DiskRead | Col::DiskWrite => 80.0,
            Col::Ports => 110.0,
            Col::Peak => 74.0,
            Col::Growth => 84.0,
            Col::Command => 220.0,
            Col::Started => 92.0,
            Col::Threads => 64.0,
            Col::Nice => 52.0,
            Col::Locks => 52.0,
        }
    }

    /// When the window is too narrow, columns drop in this order (lowest first). `None` never drops.
    fn drop_rank(self) -> Option<u8> {
        Some(match self {
            // Columns chosen on purpose go first when room runs out, ahead of the approved order.
            Col::Ports | Col::Peak | Col::Growth => 0,
            Col::Command => 1,
            Col::Started => 2,
            Col::Threads => 3,
            Col::Nice => 4,
            Col::Virt => 5,
            Col::Shared => 6,
            Col::DiskRead => 7,
            Col::DiskWrite => 8,
            Col::Disk => 9,
            Col::State => 10,
            Col::User => 11,
            Col::Gpu => 12,
            Col::Name | Col::Pid | Col::Cpu | Col::Memory | Col::Locks => return None,
        })
    }

    /// Text columns sort A to Z first; numbers biggest first.
    pub fn starts_ascending(self) -> bool {
        matches!(self, Col::Name | Col::Pid | Col::User | Col::State | Col::Command)
    }
}

/// Which columns the user turned on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColumnSet {
    on: HashSet<Col>,
}

impl Default for ColumnSet {
    fn default() -> Self {
        Self { on: Col::ALL.into_iter().filter(|c| c.default_on()).collect() }
    }
}

impl ColumnSet {
    pub fn contains(&self, col: Col) -> bool {
        self.on.contains(&col)
    }

    /// Turn a column on or off. The Process column cannot be turned off.
    pub fn set(&mut self, col: Col, on: bool) {
        if col == Col::Name {
            return;
        }
        if on {
            self.on.insert(col);
        } else {
            self.on.remove(&col);
        }
    }

    pub fn reset(&mut self) {
        *self = Self::default();
    }

    /// The chosen columns, in canonical order, minus whatever does not fit in `width` pixels.
    /// `gap` is the space egui puts between columns. The Process column keeps its minimum width.
    pub fn fit(&self, width: f32, gap: f32) -> Vec<Col> {
        let mut shown: Vec<Col> = Col::ALL.into_iter().filter(|c| *c == Col::Name || self.on.contains(c)).collect();
        let needed = |cols: &[Col]| cols.iter().map(|c| c.width() + gap).sum::<f32>();
        while needed(&shown) > width {
            let victim = shown.iter().filter_map(|c| c.drop_rank().map(|r| (r, *c))).min_by_key(|(r, _)| *r);
            match victim {
                Some((_, col)) => shown.retain(|c| *c != col),
                None => break,
            }
        }
        shown
    }

    /// One `key` per line.
    pub fn to_text(&self) -> String {
        let mut out = String::from("# Lockscope columns, one per line\n");
        for col in Col::ALL.into_iter().filter(|c| self.on.contains(c)) {
            out.push_str(col.key());
            out.push('\n');
        }
        out
    }

    /// Unknown lines are ignored. A file with no known column gives the default set.
    pub fn from_text(text: &str) -> Self {
        let mut on: HashSet<Col> = text.lines().filter_map(|l| Col::from_key(l.trim())).collect();
        if on.is_empty() {
            return Self::default();
        }
        on.insert(Col::Name);
        Self { on }
    }

    pub fn path() -> Option<PathBuf> {
        let base = match std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
            Some(dir) => PathBuf::from(dir),
            None => PathBuf::from(std::env::var_os("HOME")?).join(".config"),
        };
        Some(base.join("lockscope").join("columns"))
    }

    /// Before 0.6.0 the app was called process-viewer and kept its column choice in that folder.
    fn legacy_path() -> Option<PathBuf> {
        Self::path().and_then(|p| Some(p.parent()?.parent()?.join("process-viewer").join("columns")))
    }

    /// The saved columns; the old folder is read until a new file exists (and never changed).
    pub fn load() -> Self {
        match Self::path() {
            Some(p) if p.exists() => Self::read(&p),
            Some(p) => Self::legacy_path().filter(|l| l.exists()).map(|l| Self::read(&l)).unwrap_or_else(|| Self::read(&p)),
            None => Self::default(),
        }
    }

    /// Best effort: a read-only home must not break the app.
    pub fn save(&self) {
        if let Some(path) = Self::path() {
            let _ = self.write(&path);
        }
    }

    /// A missing or unreadable file gives the default set.
    pub fn read(path: &std::path::Path) -> Self {
        fs::read_to_string(path).map(|t| Self::from_text(&t)).unwrap_or_default()
    }

    pub fn write(&self, path: &std::path::Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        fs::write(path, self.to_text())
    }
}

// ------------------------------------------------------------------ sorting

pub fn opt_f64(a: Option<f64>, b: Option<f64>) -> Ordering {
    // Unknown sorts below every number, so it ends up last when the biggest come first.
    match (a, b) {
        (Some(a), Some(b)) => a.total_cmp(&b),
        (Some(_), None) => Ordering::Greater,
        (None, Some(_)) => Ordering::Less,
        (None, None) => Ordering::Equal,
    }
}

fn port_key(p: &ProcessInfo) -> Option<f64> {
    p.ports.as_ref().and_then(|l| l.iter().map(|l| l.port).min()).map(|port| 65_536.0 - f64::from(port))
}

/// Ascending order of two processes for one column.
pub fn compare(col: Col, a: &ProcessInfo, b: &ProcessInfo) -> Ordering {
    match col {
        Col::Name => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
        Col::Pid => a.pid.cmp(&b.pid),
        Col::User => a.user.cmp(&b.user),
        Col::State => a.state.cmp(&b.state),
        Col::Cpu => a.cpu_pct.total_cmp(&b.cpu_pct),
        Col::Gpu => opt_f64(a.gpu_pct.map(f64::from), b.gpu_pct.map(f64::from)),
        Col::Memory => a.rss_kib.cmp(&b.rss_kib),
        Col::Virt => a.vsize_kib.cmp(&b.vsize_kib),
        Col::Shared => a.shared_kib.cmp(&b.shared_kib),
        Col::Disk => opt_f64(a.disk_bps(), b.disk_bps()),
        Col::DiskRead => opt_f64(a.disk_read_bps, b.disk_read_bps),
        Col::DiskWrite => opt_f64(a.disk_write_bps, b.disk_write_bps),
        Col::Command => a.cmdline.to_lowercase().cmp(&b.cmdline.to_lowercase()),
        Col::Started => a.started.cmp(&b.started),
        Col::Threads => a.threads.cmp(&b.threads),
        Col::Nice => a.nice.cmp(&b.nice),
        Col::Locks => a.lock_count.cmp(&b.lock_count),
        // Lowest listening port first when ascending is not what anyone wants from a numeric
        // sort, so the key is flipped: biggest key = lowest port, and no ports sorts last.
        Col::Ports => opt_f64(port_key(a), port_key(b)),
        // Peak and memory change come from the history the window keeps, not from the process.
        Col::Peak | Col::Growth => Ordering::Equal,
    }
}

// ------------------------------------------------------------------ tree

/// One visible row. `index` points into the process list.
#[derive(Debug, Clone, PartialEq)]
pub struct TreeRow {
    pub index: usize,
    pub depth: usize,
    /// Has at least one child that is shown when expanded.
    pub has_children: bool,
    pub collapsed: bool,
    /// CPU of this process plus everything below it.
    pub subtree_cpu: f32,
}

/// Arrange processes as parents and children.
///
/// * `matches[i]` says whether process `i` passes the filters and the search. A match is always
///   shown with all its ancestors, so a hit is never orphaned.
/// * Branches in `collapsed` hide their children, unless `ignore_collapse` (while searching).
/// * Siblings are ordered by `order`.
pub fn build_tree(
    procs: &[ProcessInfo],
    matches: &[bool],
    collapsed: &HashSet<i32>,
    ignore_collapse: bool,
    order: &dyn Fn(&ProcessInfo, &ProcessInfo) -> Ordering,
) -> Vec<TreeRow> {
    let by_pid: HashMap<i32, usize> = procs.iter().enumerate().map(|(i, p)| (p.pid, i)).collect();
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); procs.len()];
    let mut roots = Vec::new();
    for (i, p) in procs.iter().enumerate() {
        match by_pid.get(&p.ppid) {
            Some(&parent) if p.ppid != p.pid && p.ppid != 0 => children[parent].push(i),
            _ => roots.push(i),
        }
    }

    // keep[i]: i matches, or something below it does. subtree[i]: CPU of i and all below.
    let mut keep = vec![false; procs.len()];
    let mut subtree = vec![0.0f32; procs.len()];
    let mut seen = vec![false; procs.len()];
    fn mark(i: usize, procs: &[ProcessInfo], matches: &[bool], children: &[Vec<usize>], keep: &mut [bool], subtree: &mut [f32], seen: &mut [bool]) {
        if seen[i] {
            return;
        }
        seen[i] = true;
        let mut kept = matches.get(i).copied().unwrap_or(false);
        let mut cpu = procs[i].cpu_pct;
        for &c in &children[i] {
            mark(c, procs, matches, children, keep, subtree, seen);
            kept |= keep[c];
            cpu += subtree[c];
        }
        keep[i] = kept;
        subtree[i] = cpu;
    }
    for &r in &roots {
        mark(r, procs, matches, &children, &mut keep, &mut subtree, &mut seen);
    }
    // Processes in a parent loop (a stale ppid after pid reuse) are not reachable from any root:
    // show each such loop once, starting from its lowest pid, rather than hiding it.
    let mut loose: Vec<usize> = (0..procs.len()).filter(|&i| !seen[i]).collect();
    loose.sort_by_key(|&i| procs[i].pid);
    for i in loose {
        if !seen[i] {
            roots.push(i);
            mark(i, procs, matches, &children, &mut keep, &mut subtree, &mut seen);
        }
    }

    let mut rows = Vec::new();
    let mut emitted = vec![false; procs.len()];
    #[allow(clippy::too_many_arguments)]
    fn emit(
        i: usize,
        depth: usize,
        procs: &[ProcessInfo],
        children: &[Vec<usize>],
        keep: &[bool],
        subtree: &[f32],
        collapsed: &HashSet<i32>,
        ignore_collapse: bool,
        order: &dyn Fn(&ProcessInfo, &ProcessInfo) -> Ordering,
        emitted: &mut [bool],
        rows: &mut Vec<TreeRow>,
    ) {
        if emitted[i] || !keep[i] {
            return;
        }
        emitted[i] = true;
        let mut kids: Vec<usize> = children[i].iter().copied().filter(|&c| keep[c]).collect();
        kids.sort_by(|&a, &b| order(&procs[a], &procs[b]).then(procs[a].pid.cmp(&procs[b].pid)));
        let is_collapsed = !ignore_collapse && collapsed.contains(&procs[i].pid) && !kids.is_empty();
        rows.push(TreeRow { index: i, depth, has_children: !kids.is_empty(), collapsed: is_collapsed, subtree_cpu: subtree[i] });
        if !is_collapsed {
            for c in kids {
                emit(c, depth + 1, procs, children, keep, subtree, collapsed, ignore_collapse, order, emitted, rows);
            }
        }
    }
    roots.sort_by(|&a, &b| order(&procs[a], &procs[b]).then(procs[a].pid.cmp(&procs[b].pid)));
    for r in roots {
        emit(r, 0, procs, &children, &keep, &subtree, collapsed, ignore_collapse, order, &mut emitted, &mut rows);
    }
    rows
}

// ------------------------------------------------------------------ why is this running

/// The chain of parents above a process, nearest first, ending at the top (usually systemd).
/// Stops at a loop or a parent that is not in the list.
pub fn ancestry(procs: &[ProcessInfo], pid: i32) -> Vec<(i32, String)> {
    let by_pid: HashMap<i32, &ProcessInfo> = procs.iter().map(|p| (p.pid, p)).collect();
    let mut chain = Vec::new();
    let mut seen = HashSet::from([pid]);
    let mut at = by_pid.get(&pid).map(|p| p.ppid);
    while let Some(parent) = at {
        if parent <= 0 || !seen.insert(parent) {
            break;
        }
        let Some(p) = by_pid.get(&parent) else { break };
        chain.push((p.pid, p.name.clone()));
        at = Some(p.ppid);
    }
    chain
}

/// What kind of thing a cgroup unit name is, for the "why is this running" card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnitKind {
    /// A system or user service: `sshd.service`.
    Service(String),
    /// A desktop application: `app-gnome-org.mozilla.firefox-12557.scope`.
    App(String),
    /// A container runtime scope: `docker-<id>.scope`, `libpod-<id>.scope`.
    Container { runtime: &'static str, id: String },
    /// A terminal or login session: `session-3.scope`.
    Session,
    Other(String),
}

pub fn classify_unit(unit: &str) -> UnitKind {
    for (prefix, runtime) in [("docker-", "Docker"), ("libpod-", "Podman"), ("cri-containerd-", "containerd"), ("crio-", "CRI-O")] {
        if let Some(rest) = unit.strip_prefix(prefix).and_then(|r| r.strip_suffix(".scope")) {
            // Container ids are long hashes; twelve characters is what `docker ps` shows.
            return UnitKind::Container { runtime, id: rest.chars().take(12).collect() };
        }
    }
    if let Some(rest) = unit.strip_prefix("app-") {
        // app-<launcher>-<name>-<pid>.scope or app-<name>@<random>.service
        let name = rest.trim_end_matches(".scope").trim_end_matches(".service");
        let name = name.split('@').next().unwrap_or(name);
        let name = name.rsplit_once('-').filter(|(_, tail)| tail.chars().all(|c| c.is_ascii_digit())).map_or(name, |(head, _)| head);
        let name = name.strip_prefix("gnome-").or_else(|| name.strip_prefix("kde-")).unwrap_or(name);
        return UnitKind::App(name.to_string());
    }
    if unit.starts_with("session-") && unit.ends_with(".scope") {
        return UnitKind::Session;
    }
    if let Some(name) = unit.strip_suffix(".service") {
        return UnitKind::Service(name.to_string());
    }
    UnitKind::Other(unit.to_string())
}

impl UnitKind {
    /// One line, plain words.
    pub fn sentence(&self) -> String {
        match self {
            UnitKind::Service(name) => format!("Started by systemd as the {name} service."),
            UnitKind::App(name) => format!("Launched from the desktop as {name}."),
            UnitKind::Container { runtime, id } => format!("Runs inside a {runtime} container ({id})."),
            UnitKind::Session => "Started from a login or terminal session.".to_string(),
            UnitKind::Other(unit) => format!("Part of {unit}."),
        }
    }
}

// ------------------------------------------------------------------ formats

/// `None` is "cannot tell", shown as a dash by the caller.
pub fn format_disk(bps: Option<f64>) -> Option<String> {
    bps.map(format_rate)
}

pub fn format_gpu(pct: Option<f32>) -> Option<String> {
    pct.map(|p| if p < 0.5 { "0%".to_string() } else { format!("{p:.0}%") })
}

pub fn format_nice(nice: Option<i32>) -> Option<String> {
    nice.map(|n| n.to_string())
}

/// Local clock time of a Unix time: `14:18` for today, `Dec 14 14:18` for an earlier day.
pub fn format_started(started: u64, now: u64) -> String {
    let (y, mo, d, h, mi) = local_parts(started);
    let (ny, nmo, nd, _, _) = local_parts(now);
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    if (y, mo, d) == (ny, nmo, nd) {
        format!("{h:02}:{mi:02}")
    } else {
        format!("{} {d} {h:02}:{mi:02}", MONTHS[(mo as usize).min(12).saturating_sub(1)])
    }
}

/// `2026-12-16 14:32:07` in local time: a pasted summary says which day it was read.
pub fn format_clock(secs: u64) -> String {
    let t = secs as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: both pointers are valid for the call; localtime_r writes only into `tm`.
    if unsafe { libc::localtime_r(&t, &mut tm).is_null() } {
        return "unknown time".to_string();
    }
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec)
}

fn local_parts(secs: u64) -> (i32, u32, u32, u32, u32) {
    let t = secs as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: both pointers are valid for the call; localtime_r writes only into `tm`.
    let ok = unsafe { !libc::localtime_r(&t, &mut tm).is_null() };
    if !ok {
        return (1970, 1, 1, 0, 0);
    }
    (tm.tm_year + 1900, (tm.tm_mon + 1) as u32, tm.tm_mday as u32, tm.tm_hour as u32, tm.tm_min as u32)
}

/// What a state badge means, for its hover text.
pub fn state_hover(code: char) -> &'static str {
    match code {
        'Z' => "Zombie (Z): the process has ended but its parent has not collected its exit status yet",
        'T' | 't' => "Stopped (T): paused by a signal or a debugger",
        'D' => "Disk wait (D): waiting on storage or a network mount and cannot be interrupted until that answers",
        _ => "",
    }
}

/// A badge next to the name for states worth noticing. A sleeping or running process has none.
pub fn state_badge(code: char) -> Option<&'static str> {
    match code {
        'Z' => Some("zombie"),
        'T' | 't' => Some("stopped"),
        'D' => Some("disk wait"),
        _ => None,
    }
}

/// A process with every field filled, for tests here and in the window code.
#[cfg(test)]
pub(crate) fn sample_process(pid: i32, ppid: i32, name: &str, cpu: f32) -> ProcessInfo {
    ProcessInfo {
        pid,
        ppid,
        ruid: 1000,
        euid: 1000,
        user: "me".into(),
        effective_user: "me".into(),
        name: name.into(),
        cmdline: String::new(),
        state_code: 'S',
        state: "sleeping".into(),
        threads: 1,
        rss_kib: 0,
        cpu_pct: cpu,
        lock_count: 0,
        kernel: false,
        age: String::new(),
        vsize_kib: 0,
        shared_kib: 0,
        nice: Some(0),
        started: Some(0),
        disk_read_bps: None,
        disk_write_bps: None,
        gpu_pct: None,
        ports: None,
        other_netns: false,
        start_ticks: Some(0),
        rgid: 1000,
        cap_eff: 0,
        fd_count: None,
    }
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::sample_process as proc;
    use super::*;

    fn by_name(a: &ProcessInfo, b: &ProcessInfo) -> Ordering {
        a.name.cmp(&b.name)
    }

    fn sample_tree() -> Vec<ProcessInfo> {
        vec![
            proc(1, 0, "systemd", 0.1),
            proc(10, 1, "gnome-shell", 6.0),
            proc(20, 10, "firefox", 5.0),
            proc(21, 20, "web-content", 4.0),
            proc(22, 20, "rdd", 0.5),
            proc(30, 1, "sshd", 0.0),
        ]
    }

    #[test]
    fn default_columns_are_the_approved_set() {
        let set = ColumnSet::default();
        let on: Vec<Col> = Col::ALL.into_iter().filter(|c| set.contains(*c)).collect();
        assert_eq!(on, vec![Col::Name, Col::Pid, Col::User, Col::Cpu, Col::Gpu, Col::Memory, Col::Disk, Col::Locks]);
        assert!(!set.contains(Col::State), "state is a badge by default");
    }

    #[test]
    fn process_column_cannot_be_turned_off() {
        let mut set = ColumnSet::default();
        set.set(Col::Name, false);
        assert!(set.contains(Col::Name));
        set.set(Col::Threads, true);
        assert!(set.contains(Col::Threads));
        set.reset();
        assert_eq!(set, ColumnSet::default());
    }

    #[test]
    fn columns_round_trip_through_the_settings_text() {
        let mut set = ColumnSet::default();
        set.set(Col::Command, true);
        set.set(Col::Gpu, false);
        assert_eq!(ColumnSet::from_text(&set.to_text()), set);
        assert_eq!(ColumnSet::from_text(""), ColumnSet::default(), "empty file: defaults");
        assert_eq!(ColumnSet::from_text("# nothing\nbogus\n"), ColumnSet::default(), "no known column: defaults");
        let only = ColumnSet::from_text("pid\nbogus\n");
        assert!(only.contains(Col::Name) && only.contains(Col::Pid) && !only.contains(Col::Cpu));
    }

    #[test]
    fn the_settings_file_is_written_and_read_back() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join(format!("pv-columns-{}", std::process::id()));
        let file = dir.join("nested").join("columns");
        let mut set = ColumnSet::default();
        set.set(Col::Threads, true);
        set.set(Col::Locks, false);
        set.write(&file).expect("creates the folder and writes");
        assert_eq!(ColumnSet::read(&file), set);
        assert_eq!(ColumnSet::read(&dir.join("missing")), ColumnSet::default(), "no file: defaults");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_new_columns_are_off_by_default_and_drop_first() {
        let set = ColumnSet::default();
        for c in [Col::Ports, Col::Peak, Col::Growth] {
            assert!(!set.contains(c) && !c.default_on());
        }
        let mut with = set.clone();
        with.set(Col::Ports, true);
        with.set(Col::Peak, true);
        let shown = with.fit(1180.0 - 400.0 - 16.0, 8.0);
        assert!(shown.contains(&Col::Ports) || shown.contains(&Col::Peak), "{shown:?}");
        let tight = with.fit(960.0 - 360.0 - 16.0, 8.0);
        assert!(!tight.contains(&Col::Ports) && !tight.contains(&Col::Peak), "chosen extras go before anything approved: {tight:?}");
        assert!(tight.contains(&Col::User));
    }

    #[test]
    fn processes_with_ports_sort_first_and_unreadable_ones_last() {
        use crate::ports::{Listener, Proto};
        use std::net::{IpAddr, Ipv4Addr};
        let listener = |port| Listener { proto: Proto::Tcp, addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED), port, inode: 1, uid: 0 };
        let mut low = proc(1, 0, "low", 0.0);
        low.ports = Some(vec![listener(22)]);
        let mut high = proc(2, 0, "high", 0.0);
        high.ports = Some(vec![listener(8080), listener(9000)]);
        let mut none = proc(3, 0, "none", 0.0);
        none.ports = Some(vec![]);
        let hidden = proc(4, 0, "hidden", 0.0);
        // Biggest key first (the descending click): lowest port, then higher, then those without.
        let mut v = vec![&hidden, &none, &high, &low];
        v.sort_by(|a, b| compare(Col::Ports, b, a));
        let order: Vec<i32> = v.iter().map(|p| p.pid).collect();
        assert_eq!(&order[..2], &[1, 2], "lowest port first");
        assert!(!Col::Ports.starts_ascending());
    }

    #[test]
    fn the_chain_above_a_process_ends_at_the_top() {
        let procs = vec![proc(1, 0, "systemd", 0.0), proc(50, 1, "gnome-shell", 0.0), proc(90, 50, "firefox", 0.0)];
        let chain = ancestry(&procs, 90);
        assert_eq!(chain, vec![(50, "gnome-shell".to_string()), (1, "systemd".to_string())]);
        assert!(ancestry(&procs, 1).is_empty());
        assert!(ancestry(&procs, 999).is_empty());
    }

    #[test]
    fn the_chain_survives_loops_and_missing_parents() {
        let procs = vec![proc(1, 2, "a", 0.0), proc(2, 1, "b", 0.0), proc(5, 77, "orphan", 0.0)];
        assert_eq!(ancestry(&procs, 1), vec![(2, "b".to_string())], "stops before repeating");
        assert!(ancestry(&procs, 5).is_empty(), "parent 77 is not in the list");
    }

    #[test]
    fn unit_names_become_plain_sentences() {
        assert_eq!(classify_unit("sshd.service"), UnitKind::Service("sshd".into()));
        assert_eq!(classify_unit("app-gnome-org.mozilla.firefox-12557.scope"), UnitKind::App("org.mozilla.firefox".into()));
        assert_eq!(classify_unit("app-firefox@abc123.service"), UnitKind::App("firefox".into()));
        assert_eq!(classify_unit("session-3.scope"), UnitKind::Session);
        assert_eq!(
            classify_unit("docker-3f2a1b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708.scope"),
            UnitKind::Container { runtime: "Docker", id: "3f2a1b4c5d6e".into() }
        );
        assert_eq!(classify_unit("libpod-abcdef0123456789.scope"), UnitKind::Container { runtime: "Podman", id: "abcdef012345".into() });
        assert_eq!(classify_unit("weird.slice"), UnitKind::Other("weird.slice".into()));
        assert!(classify_unit("sshd.service").sentence().contains("sshd service"));
        assert!(classify_unit("docker-abc.scope").sentence().contains("Docker container (abc)"));
    }

    #[test]
    fn keys_are_unique_and_stable() {
        let keys: HashSet<&str> = Col::ALL.into_iter().map(|c| c.key()).collect();
        assert_eq!(keys.len(), Col::ALL.len());
        for c in Col::ALL {
            assert_eq!(Col::from_key(c.key()), Some(c));
        }
    }

    #[test]
    fn narrow_windows_drop_columns_in_the_approved_order() {
        let mut set = ColumnSet::default();
        for c in [Col::Command, Col::Started, Col::Threads, Col::Nice, Col::Virt, Col::Shared, Col::State] {
            set.set(c, true);
        }
        let wide = set.fit(10_000.0, 8.0);
        assert_eq!(wide.len(), 15, "everything chosen fits when there is room");
        // Shrink step by step: what disappears must follow the drop order.
        let mut gone = Vec::new();
        let mut previous = wide;
        let mut width = 10_000.0;
        while width > 200.0 {
            width -= 10.0;
            let now = set.fit(width, 8.0);
            for c in previous.iter().filter(|c| !now.contains(c)) {
                gone.push(*c);
            }
            previous = now;
        }
        assert_eq!(
            gone,
            vec![Col::Command, Col::Started, Col::Threads, Col::Nice, Col::Virt, Col::Shared, Col::Disk, Col::State, Col::User, Col::Gpu],
            "the approved drop order"
        );
        for never in [Col::Name, Col::Pid, Col::Cpu, Col::Memory, Col::Locks] {
            assert!(previous.contains(&never), "{never:?} never drops");
        }
    }

    #[test]
    fn the_default_set_fits_at_1180_and_loses_disk_before_user_at_960() {
        let set = ColumnSet::default();
        // Table width = window - right pane (400 / 360) - margins.
        assert_eq!(set.fit(1180.0 - 400.0 - 16.0, 8.0).len(), 8, "all default columns at 1180");
        let narrow = set.fit(960.0 - 360.0 - 16.0, 8.0);
        assert!(!narrow.contains(&Col::Disk) && narrow.contains(&Col::User), "disk goes first at 960: {narrow:?}");
    }

    #[test]
    fn sorting_puts_unknown_last_when_biggest_first() {
        let mut a = proc(1, 0, "a", 0.0);
        let mut b = proc(2, 0, "b", 0.0);
        a.disk_read_bps = Some(5.0);
        a.disk_write_bps = Some(5.0);
        assert_eq!(compare(Col::Disk, &a, &b), Ordering::Greater, "a known value beats unknown");
        b.disk_read_bps = Some(1.0);
        assert_eq!(compare(Col::Disk, &a, &b), Ordering::Greater, "one half unknown is unknown");
        b.disk_write_bps = Some(1.0);
        assert_eq!(compare(Col::Disk, &a, &b), Ordering::Greater);
        assert_eq!(compare(Col::Name, &a, &b), Ordering::Less);
    }

    #[test]
    fn tree_nests_children_and_sums_the_branch() {
        let procs = sample_tree();
        let all = vec![true; procs.len()];
        let rows = build_tree(&procs, &all, &HashSet::new(), false, &by_name);
        let shape: Vec<(i32, usize)> = rows.iter().map(|r| (procs[r.index].pid, r.depth)).collect();
        assert_eq!(shape, vec![(1, 0), (10, 1), (20, 2), (22, 3), (21, 3), (30, 1)], "siblings by name, children under parents");
        let firefox = rows.iter().find(|r| procs[r.index].pid == 20).unwrap();
        assert!(firefox.has_children && !firefox.collapsed);
        assert!((firefox.subtree_cpu - 9.5).abs() < 1e-4, "5.0 + 4.0 + 0.5");
    }

    #[test]
    fn collapsing_hides_children_but_keeps_the_total() {
        let procs = sample_tree();
        let all = vec![true; procs.len()];
        let rows = build_tree(&procs, &all, &HashSet::from([20]), false, &by_name);
        assert_eq!(rows.iter().map(|r| procs[r.index].pid).collect::<Vec<_>>(), vec![1, 10, 20, 30]);
        let firefox = rows.iter().find(|r| procs[r.index].pid == 20).unwrap();
        assert!(firefox.collapsed);
        assert!((firefox.subtree_cpu - 9.5).abs() < 1e-4, "a closed branch still reports what is inside");
        let searching = build_tree(&procs, &all, &HashSet::from([20]), true, &by_name);
        assert_eq!(searching.len(), 6, "while searching, collapsed state is ignored");
    }

    #[test]
    fn a_match_keeps_its_ancestors_and_nothing_else() {
        let procs = sample_tree();
        let mut matches = vec![false; procs.len()];
        matches[3] = true; // web-content
        let rows = build_tree(&procs, &matches, &HashSet::new(), true, &by_name);
        assert_eq!(rows.iter().map(|r| procs[r.index].pid).collect::<Vec<_>>(), vec![1, 10, 20, 21]);
        let none = build_tree(&procs, &vec![false; procs.len()], &HashSet::new(), false, &by_name);
        assert!(none.is_empty());
    }

    #[test]
    fn orphans_and_odd_parents_become_roots() {
        let procs = vec![proc(5, 999, "orphan", 1.0), proc(6, 6, "self-parent", 1.0), proc(7, 0, "init-like", 1.0)];
        let rows = build_tree(&procs, &vec![true; 3], &HashSet::new(), false, &by_name);
        assert_eq!(rows.len(), 3);
        assert!(rows.iter().all(|r| r.depth == 0));
    }

    #[test]
    fn a_parent_loop_does_not_hang_or_repeat() {
        let procs = vec![proc(1, 2, "a", 1.0), proc(2, 1, "b", 1.0), proc(3, 0, "c", 1.0)];
        let rows = build_tree(&procs, &vec![true; 3], &HashSet::new(), false, &by_name);
        let shown: Vec<i32> = rows.iter().map(|r| procs[r.index].pid).collect();
        assert_eq!(shown.iter().filter(|p| **p == 3).count(), 1);
        assert!(shown.contains(&1) && shown.contains(&2), "a loop is shown once, not hidden: {shown:?}");
        assert_eq!(shown.len(), 3, "and nothing repeats");
    }

    #[test]
    fn formats_never_invent_a_zero() {
        assert_eq!(format_disk(None), None);
        assert_eq!(format_disk(Some(0.0)).as_deref(), Some("0 B/s"));
        assert_eq!(format_gpu(None), None);
        assert_eq!(format_gpu(Some(0.2)).as_deref(), Some("0%"));
        assert_eq!(format_gpu(Some(9.4)).as_deref(), Some("9%"));
        assert_eq!(format_nice(Some(-5)).as_deref(), Some("-5"));
    }

    #[test]
    fn start_time_shows_the_clock_today_and_the_date_before() {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let today = format_started(now, now);
        assert_eq!(today.len(), 5, "HH:MM, got {today}");
        let old = format_started(now - 3 * 86_400, now);
        assert!(old.len() > 5 && old.contains(':'), "date and time, got {old}");
    }

    #[test]
    fn only_notable_states_get_a_badge() {
        assert_eq!(state_badge('Z'), Some("zombie"));
        assert_eq!(state_badge('T'), Some("stopped"));
        assert_eq!(state_badge('D'), Some("disk wait"));
        assert_eq!(state_badge('S'), None);
        assert_eq!(state_badge('R'), None);
    }
}
