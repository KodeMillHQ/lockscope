//! Pure descriptions of processes, locks, and what a held file means.
//!
//! The wording is the product: Linux advisory locks do not stop ordinary
//! writes or deletion, an open file does not stop unlinking the name, and a
//! running executable cannot be overwritten.

use crate::ports::Listener;
use std::fmt;

pub const REFRESH_EVERY_SECS: u64 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
    ReadWrite,
    Unknown,
}

impl Access {
    pub fn label(self) -> &'static str {
        match self {
            Self::Read => "reading",
            Self::Write => "writing",
            Self::ReadWrite => "reading and writing",
            Self::Unknown => "open",
        }
    }

    pub fn can_write(self) -> bool {
        matches!(self, Self::Write | Self::ReadWrite)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelLock {
    pub id: u64,
    pub kind: String,
    pub mandatory: bool,
    pub mode: String,
    pub pid: i32,
    pub major: u32,
    pub minor: u32,
    pub inode: u64,
    pub start: String,
    pub end: String,
    /// A `->` line in /proc/locks: a process waiting behind the lock with the same `id`.
    pub blocked: bool,
}

impl KernelLock {
    pub fn range_label(&self) -> String {
        format_range(&self.start, &self.end)
    }

    pub fn force_label(&self) -> &'static str {
        if self.mandatory { "mandatory" } else { "advisory" }
    }
}

/// Where a locked file is. /proc/locks names it by device and inode only; the path comes from
/// the holder's open files, which are readable for your own processes (and for root).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockPath {
    Known(String),
    /// The holder is another user's process: its open files cannot be read.
    Hidden,
    /// No readable open file of the holder matched (closed since, a lock held through a shared
    /// handle, or a protected process of your own).
    NotFound,
}

/// One held lock in the Locks view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockRow {
    pub path: LockPath,
    pub major: u32,
    pub minor: u32,
    pub inode: u64,
    /// 0 or below: the kernel does not name a process (open file description locks).
    pub pid: i32,
    pub process: String,
    pub user: String,
    pub mine: bool,
    pub kind: String,
    pub mandatory: bool,
    pub mode: String,
    pub range: String,
    /// Processes stuck behind this lock: pid and name.
    pub waiters: Vec<(i32, String)>,
    /// 0 for the first lock with this device, inode, holder, mode and range; 1 for a twin, and so on.
    pub dup: u32,
}

/// What identifies a row between refreshes. The kernel's own lock numbers are not stable.
pub type LockKey = (u32, u32, u64, i32, String, String, u32);

impl LockRow {
    pub fn key(&self) -> LockKey {
        (self.major, self.minor, self.inode, self.pid, self.mode.clone(), self.range.clone(), self.dup)
    }

    /// The path to hand to a check: none for a file that has been deleted (its name is gone).
    pub fn checkable_path(&self) -> Option<&str> {
        match &self.path {
            LockPath::Known(p) if !p.ends_with(" (deleted)") => Some(p),
            _ => None,
        }
    }

    /// `device 253:1 · inode 5130`, for a file whose path is not known.
    pub fn device_label(&self) -> String {
        format!("device {}:{} · inode {}", self.major, self.minor, self.inode)
    }

    /// `write · POSIX`, plus `· mandatory` when the kernel enforces it.
    pub fn lock_label(&self) -> String {
        let mut text = format!("{} · {}", self.mode.to_lowercase(), self.kind);
        if self.mandatory {
            text.push_str(" · mandatory");
        }
        text
    }
}

/// One socket in the Network view, with its owner where that can be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetRow {
    pub socket: crate::ports::Socket,
    /// The process holding the socket: its pid and name. `None`: another user's process, whose
    /// open files cannot be read.
    pub owner: Option<(i32, String)>,
    /// The socket was created by your user.
    pub mine: bool,
    /// What to do to free the port. Only for a listening socket with a known owner.
    pub steps: Vec<crate::advice::Step>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetReport {
    pub rows: Vec<NetRow>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocksReport {
    pub rows: Vec<LockRow>,
    pub error: Option<String>,
}

pub fn format_range(start: &str, end: &str) -> String {
    if start == "0" && end == "EOF" {
        "whole file".to_string()
    } else if end == "EOF" {
        format!("from byte {start} to the end")
    } else {
        format!("bytes {start}–{end}")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HoldKind {
    Open { fd: i32, access: Access, deleted: bool },
    KernelLock { kind: String, mandatory: bool, mode: String, range: String },
    Mapped { perms: String },
    WorkingDirectory,
    RunningExecutable,
}

impl HoldKind {
    pub fn summary(&self) -> String {
        match self {
            Self::Open { fd, access, deleted } => {
                let gone = if *deleted { ", name already deleted" } else { "" };
                format!("fd {fd} · {}{gone}", access.label())
            }
            Self::KernelLock { kind, mandatory, mode, range } => {
                let force = if *mandatory { "mandatory" } else { "advisory" };
                format!("{kind} {force} {} lock · {range}", mode.to_lowercase())
            }
            Self::Mapped { perms } => format!("mapped in memory ({perms})"),
            Self::WorkingDirectory => "working directory".to_string(),
            Self::RunningExecutable => "running this program".to_string(),
        }
    }

    pub fn effect(&self) -> &'static str {
        match self {
            Self::Open { access, .. } if access.can_write() => "can change the file",
            Self::Open { .. } => "reading; the name can still be deleted",
            Self::KernelLock { mandatory: true, mode, .. } if mode == "WRITE" => {
                "kernel rejects other writes"
            }
            Self::KernelLock { mandatory: true, .. } => "kernel enforces this lock",
            Self::KernelLock { mode, .. } if mode == "WRITE" => "blocks programs that honor locks",
            Self::KernelLock { .. } => "advisory read lock",
            Self::Mapped { perms } if perms.contains('x') => "replacing the file will fail",
            Self::Mapped { .. } => "mapped, not as a program",
            Self::WorkingDirectory => "folder cannot be removed",
            Self::RunningExecutable => "replacing the file will fail",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holder {
    pub pid: i32,
    pub user: String,
    pub process: String,
    pub kind: HoldKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Clear,
    Info,
    Warn,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub severity: Severity,
    pub title: String,
    pub lines: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct FileTarget {
    pub display: String,
    pub is_dir: bool,
    /// Set when the dropped folder is the mount point of a drive or other filesystem.
    pub mount: Option<MountInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountInfo {
    pub fstype: String,
    pub source: String,
    /// Other filesystems mounted somewhere below this one. They keep it busy too.
    pub submounts: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct FileReport {
    pub target: FileTarget,
    pub holders: Vec<Holder>,
    pub hidden_processes: u32,
    pub verdict: Verdict,
    /// What to do about it, in order. Lockscope only shows these; it never runs them.
    pub steps: Vec<crate::advice::Step>,
}

/// The verdict for a dropped mount point: can this drive be unmounted? A drive is busy while a
/// process has a file open on it, works inside it, runs a program from it, or maps one of its
/// files. `umount` then refuses with "target is busy".
pub fn explain_mount(holders: &[Holder], hidden_processes: u32, submounts: &[String]) -> Verdict {
    let mut procs: Vec<(i32, &str)> = holders.iter().map(|h| (h.pid, h.process.as_str())).collect();
    procs.sort();
    procs.dedup_by_key(|p| p.0);
    let open = holders.iter().filter(|h| matches!(h.kind, HoldKind::Open { .. })).count();
    let inside = holders.iter().filter(|h| matches!(h.kind, HoldKind::WorkingDirectory)).count();
    let programs = holders
        .iter()
        .filter(|h| matches!(h.kind, HoldKind::RunningExecutable | HoldKind::Mapped { .. }))
        .count();
    let mut lines = Vec::new();
    let (severity, title) = if procs.is_empty() && !submounts.is_empty() {
        let shown: Vec<&str> = submounts.iter().take(3).map(String::as_str).collect();
        let more = if submounts.len() > 3 { format!(" and {} more", submounts.len() - 3) } else { String::new() };
        lines.push(format!("Mounted inside it: {}{more}.", shown.join(", ")));
        lines.push("Unmount those first, then this one.".to_string());
        if hidden_processes > 0 {
            lines.push(format!("{hidden_processes} processes could not be checked (other users' or protected ones)."));
        }
        (Severity::Block, "Other drives are mounted inside this one.")
    } else if procs.is_empty() {
        if hidden_processes > 0 {
            lines.push(format!(
                "{hidden_processes} processes could not be checked (other users' or protected ones). Run as root to see every holder."
            ));
            (Severity::Warn, "No holder is visible to you.")
        } else {
            lines.push("No process in this session is holding it, so unmounting should work. Swap or loop files and other mount namespaces are not checked.".to_string());
            (Severity::Clear, "Nothing is using this drive.")
        }
    } else {
        let names: Vec<String> = procs.iter().take(4).map(|(_, n)| (*n).to_string()).collect();
        let more = if procs.len() > 4 { format!(" and {} more", procs.len() - 4) } else { String::new() };
        lines.push(format!("In use by {}{more}.", names.join(", ")));
        if open > 0 {
            lines.push(format!("{open} open file{} on it.", if open == 1 { "" } else { "s" }));
        }
        if inside > 0 {
            lines.push(format!(
                "{inside} process{} working inside it (a terminal sitting in one of its folders counts).",
                if inside == 1 { "" } else { "es" }
            ));
        }
        if programs > 0 {
            lines.push("A program is running from it, or has one of its files mapped in memory.".to_string());
        }
        lines.push("Close them, or move them out of the drive, then unmount again. Unmounting now would fail with \"target is busy\".".to_string());
        if !submounts.is_empty() {
            lines.push(format!("{} other drive{} mounted inside it must be unmounted first.", submounts.len(), if submounts.len() == 1 { " is" } else { "s are" }));
        }
        if hidden_processes > 0 {
            lines.push(format!("{hidden_processes} processes could not be checked (other users' or protected ones)."));
        }
        (Severity::Block, "This drive is busy and cannot be unmounted yet.")
    };
    Verdict { severity, title: title.to_string(), lines }
}

pub fn explain(is_dir: bool, holders: &[Holder], hidden_processes: u32) -> Verdict {
    let mandatory_write = holders.iter().any(|h| is_write_lock(&h.kind, true));
    let running = !is_dir && holders.iter().any(|h| blocks_replace(&h.kind));
    let cwd = is_dir && holders.iter().any(|h| matches!(h.kind, HoldKind::WorkingDirectory));
    let advisory_write = holders.iter().any(|h| is_write_lock(&h.kind, false));
    let open_write = holders.iter().any(|h| matches!(&h.kind, HoldKind::Open { access, .. } if access.can_write()));
    let any_open = holders.iter().any(|h| matches!(h.kind, HoldKind::Open { .. }));
    let any = !holders.is_empty();

    let (severity, title) = if mandatory_write {
        (Severity::Block, "The kernel is blocking writes to this file.")
    } else if running {
        (Severity::Block, "This program is running, so the file cannot be replaced.")
    } else if cwd {
        (Severity::Warn, "This folder cannot be removed while a process is working in it.")
    } else if advisory_write {
        (Severity::Warn, "An advisory write lock is held.")
    } else if open_write {
        (
            Severity::Warn,
            if is_dir {
                "A process has a file open for writing inside this folder."
            } else {
                "A process has this file open for writing."
            },
        )
    } else if is_dir && any {
        (Severity::Info, "Processes are using this folder.")
    } else if any_open || any {
        (
            Severity::Info,
            "A process has this file open, and nothing is blocking a change.",
        )
    } else if hidden_processes > 0 {
        (Severity::Warn, "No holder is visible to you.")
    } else if is_dir {
        (Severity::Clear, "Nothing is holding this folder.")
    } else {
        (Severity::Clear, "Nothing is holding this file.")
    };

    let mut lines = Vec::new();
    if mandatory_write {
        lines.push(
            "A mandatory write lock is active. Other programs cannot write until it is released."
                .to_string(),
        );
    }
    if running {
        lines.push(
            "Writing or saving over this file fails while it is a running program (text file busy)."
                .to_string(),
        );
        lines.push(
            "Deleting the name can still succeed. The process keeps running until it exits."
                .to_string(),
        );
    }
    if cwd {
        lines.push(
            "A process is using this folder as its working directory. Close it, or move it somewhere else, before removing the folder."
                .to_string(),
        );
    }
    if advisory_write {
        lines.push(
            "Programs that honor locks will not take a write lock. Programs that ignore locks can still write, and the name can still be deleted."
                .to_string(),
        );
    }
    if open_write && !is_dir {
        lines.push(
            "The process can change the contents. Deleting the name works; it keeps the data until it closes the file."
                .to_string(),
        );
    }
    if is_dir && any_open && !cwd {
        lines.push(
            "Open files inside can be deleted by name. The folder itself can be removed only when it is empty and no process is working in it."
                .to_string(),
        );
    }
    if !is_dir && any_open && !open_write && !running && !mandatory_write {
        lines.push(
            "You can edit or delete the name. The open process keeps the current data until it closes the file."
                .to_string(),
        );
    }
    if !any && hidden_processes == 0 {
        lines.push("No open file, kernel lock, or running program matches this path.".to_string());
    }
    if hidden_processes > 0 {
        lines.push(format!(
            "Open files of {hidden_processes} other processes could not be read. Kernel locks are still listed. Start Lockscope as root to see every open file. This is not proof the path is free."
        ));
    }

    Verdict {
        severity,
        title: title.to_string(),
        lines,
    }
}

fn is_write_lock(kind: &HoldKind, mandatory: bool) -> bool {
    matches!(kind, HoldKind::KernelLock { mandatory: is_mand, mode, .. } if *is_mand == mandatory && mode == "WRITE")
}

fn blocks_replace(kind: &HoldKind) -> bool {
    match kind {
        HoldKind::RunningExecutable => true,
        HoldKind::Mapped { perms } => perms.contains('x'),
        _ => false,
    }
}

#[derive(Debug, Clone)]
pub struct ProcessInfo {
    pub pid: i32,
    pub ppid: i32,
    pub ruid: u32,
    pub euid: u32,
    pub user: String,
    pub effective_user: String,
    pub name: String,
    pub cmdline: String,
    pub state_code: char,
    pub state: String,
    pub threads: u32,
    pub rss_kib: u64,
    pub cpu_pct: f32,
    pub lock_count: u32,
    pub kernel: bool,
    pub age: String,
    /// Virtual and shared (file + shmem) resident memory, from `/proc/<pid>/status`.
    pub vsize_kib: u64,
    pub shared_kib: u64,
    /// Scheduling niceness, read only.
    pub nice: Option<i32>,
    /// Start time, seconds since the Unix epoch.
    pub started: Option<u64>,
    /// Storage bytes per second from `/proc/<pid>/io`. `None` means we cannot tell: the
    /// process belongs to another user, is a kernel thread, or was not seen in the last sample.
    /// It is never a made-up zero.
    pub disk_read_bps: Option<f64>,
    pub disk_write_bps: Option<f64>,
    /// Share of the busiest GPU engine, from the process's DRM fdinfo. `None`: no GPU use we can see.
    pub gpu_pct: Option<f32>,
    /// Ports this process listens on. None when its descriptors cannot be read (another user's
    /// process, a kernel thread): that is "cannot tell", not "none".
    pub ports: Option<Vec<Listener>>,
    /// The process lives in another network namespace (a container): /proc/net here does not
    /// describe its sockets.
    pub other_netns: bool,
    /// Raw start time in clock ticks since boot. Unlike `started` it does not move when the
    /// system clock is stepped, so it is what tells a reused pid from the same process.
    pub start_ticks: Option<u64>,
    /// Real group id (the user's primary group, without reading the password file).
    pub rgid: u32,
    /// Effective capability set from /proc/<pid>/status; readable for every process.
    pub cap_eff: u64,
    /// Open descriptors. None when they cannot be counted (another user's process).
    pub fd_count: Option<u32>,
}

impl ProcessInfo {
    /// Read plus write. `None` unless both are known.
    pub fn disk_bps(&self) -> Option<f64> {
        Some(self.disk_read_bps? + self.disk_write_bps?)
    }
}

#[derive(Debug, Clone)]
pub struct OpenFile {
    pub fd: i32,
    pub access: Access,
    pub path: String,
    pub deleted: bool,
}

#[derive(Debug, Clone)]
pub struct MappedFile {
    pub path: String,
    pub perms: String,
}

#[derive(Debug, Clone)]
pub struct ProcessFiles {
    pub pid: i32,
    pub open: Vec<OpenFile>,
    pub mapped: Vec<MappedFile>,
    pub error: Option<String>,
    /// The systemd unit or scope the process runs in, e.g. `app-gnome-firefox-5120.scope`.
    pub service: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Sample {
    pub processes: Vec<ProcessInfo>,
    pub locks: Vec<KernelLock>,
    pub self_user: String,
    pub is_root: bool,
    pub error: Option<String>,
    /// Ports something is listening on whose owner we cannot see (another user's process).
    pub unowned_listeners: Vec<Listener>,
}

impl Sample {
    pub fn empty(error: impl Into<String>) -> Self {
        Self {
            processes: Vec::new(),
            locks: Vec::new(),
            self_user: String::new(),
            is_root: false,
            error: Some(error.into()),
            unowned_listeners: Vec::new(),
        }
    }
}

#[cfg(test)]
mod mount_tests {
    use super::*;

    fn held(pid: i32, name: &str, kind: HoldKind) -> Holder {
        Holder { pid, user: "me".into(), process: name.into(), kind }
    }

    #[test]
    fn a_drive_nobody_uses_can_be_unmounted() {
        let v = explain_mount(&[], 0, &[]);
        assert_eq!(v.severity, Severity::Clear);
        assert!(v.title.contains("Nothing is using this drive"));
    }

    #[test]
    fn a_drive_with_unreadable_processes_is_not_called_clear() {
        let v = explain_mount(&[], 3, &[]);
        assert_eq!(v.severity, Severity::Warn);
        assert!(v.lines.iter().any(|l| l.contains("3 processes")));
    }

    #[test]
    fn a_busy_drive_names_who_and_why() {
        let holders = vec![
            held(10, "bash", HoldKind::WorkingDirectory),
            held(11, "vlc", HoldKind::Open { fd: 5, access: Access::Read, deleted: false }),
            held(11, "vlc", HoldKind::Open { fd: 6, access: Access::Read, deleted: false }),
            held(12, "game", HoldKind::RunningExecutable),
            held(13, "x", HoldKind::Mapped { perms: "rw-s".into() }),
        ];
        let v = explain_mount(&holders, 0, &[]);
        assert_eq!(v.severity, Severity::Block);
        let text = v.lines.join(" | ");
        assert!(text.contains("bash, game, vlc") || text.contains("bash") && text.contains("vlc") && text.contains("game"), "{text}");
        assert!(text.contains("2 open files"), "{text}");
        assert!(text.contains("1 process working inside"), "{text}");
        assert!(text.contains("program is running from it"), "{text}");
    }

    #[test]
    fn a_drive_with_another_drive_inside_is_not_called_free() {
        let subs = vec!["/mnt/data/backup".to_string()];
        let v = explain_mount(&[], 0, &subs);
        assert_eq!(v.severity, Severity::Block);
        assert!(v.title.contains("mounted inside"));
        assert!(v.lines[0].contains("/mnt/data/backup"));
        let busy = explain_mount(&[held(1, "bash", HoldKind::WorkingDirectory)], 0, &subs);
        assert!(busy.lines.iter().any(|l| l.contains("must be unmounted first")));
    }

    #[test]
    fn many_holders_are_summarised() {
        let holders: Vec<Holder> = (1..=7).map(|i| held(i, &format!("p{i}"), HoldKind::WorkingDirectory)).collect();
        let v = explain_mount(&holders, 0, &[]);
        assert!(v.lines[0].contains("and 3 more"), "{}", v.lines[0]);
    }
}

pub fn format_kib(kib: u64) -> String {
    const MIB: u64 = 1024;
    const GIB: u64 = 1024 * 1024;
    if kib >= GIB {
        format!("{:.1} GB", kib as f64 / GIB as f64)
    } else if kib >= 10 * MIB {
        format!("{} MB", kib / MIB)
    } else if kib >= MIB {
        format!("{:.1} MB", kib as f64 / MIB as f64)
    } else {
        format!("{kib} KB")
    }
}

pub fn format_cpu(pct: f32) -> String {
    if pct < 0.05 {
        "0%".to_string()
    } else if pct < 10.0 {
        format!("{pct:.1}%")
    } else {
        format!("{pct:.0}%")
    }
}

pub fn format_age(secs: u64) -> String {
    if secs < 60 {
        return format!("{secs}s");
    }
    let minutes = secs / 60;
    if minutes < 60 {
        return format!("{minutes}m");
    }
    let hours = minutes / 60;
    if hours < 48 {
        return format!("{hours}h {}m", minutes % 60);
    }
    format!("{}d {}h", hours / 24, hours % 24)
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Clear => "clear",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Block => "block",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hold(kind: HoldKind) -> Holder {
        Holder { pid: 10, user: "dev".into(), process: "app".into(), kind }
    }

    fn open(access: Access) -> HoldKind {
        HoldKind::Open { fd: 4, access, deleted: false }
    }

    fn lock(mandatory: bool, mode: &str) -> HoldKind {
        HoldKind::KernelLock {
            kind: "POSIX".into(),
            mandatory,
            mode: mode.into(),
            range: "whole file".into(),
        }
    }

    #[test]
    fn free_file_says_nothing_is_holding_it() {
        let verdict = explain(false, &[], 0);
        assert_eq!(verdict.severity, Severity::Clear);
        assert!(verdict.title.contains("Nothing is holding"));
    }

    #[test]
    fn hidden_processes_are_not_called_free() {
        let verdict = explain(false, &[], 3);
        assert_eq!(verdict.severity, Severity::Warn);
        assert!(verdict.lines.iter().any(|l| l.contains("not proof")));
    }

    #[test]
    fn advisory_write_does_not_claim_the_kernel_blocks_writes() {
        let verdict = explain(false, &[hold(lock(false, "WRITE"))], 0);
        assert_eq!(verdict.severity, Severity::Warn);
        let text = verdict.lines.join(" ");
        assert!(text.contains("honor locks"));
        assert!(text.contains("can still write") || text.contains("ignore locks"));
        assert!(!verdict.title.contains("kernel"));
    }

    #[test]
    fn mandatory_write_is_a_hard_block() {
        let verdict = explain(false, &[hold(lock(true, "WRITE"))], 0);
        assert_eq!(verdict.severity, Severity::Block);
        assert!(verdict.title.contains("blocking writes"));
    }

    #[test]
    fn running_program_cannot_be_replaced() {
        let verdict = explain(false, &[hold(HoldKind::RunningExecutable)], 0);
        assert_eq!(verdict.severity, Severity::Block);
        assert!(verdict.lines.iter().any(|l| l.contains("text file busy")));
        assert!(verdict.lines.iter().any(|l| l.contains("Deleting the name can still succeed")));
    }

    #[test]
    fn read_open_does_not_block_a_change() {
        let verdict = explain(false, &[hold(open(Access::Read))], 0);
        assert_eq!(verdict.severity, Severity::Info);
        assert!(verdict.title.contains("nothing is blocking"));
    }

    #[test]
    fn working_directory_blocks_folder_removal() {
        let verdict = explain(true, &[hold(HoldKind::WorkingDirectory)], 0);
        assert_eq!(verdict.severity, Severity::Warn);
        assert!(verdict.title.contains("cannot be removed"));
    }

    #[test]
    fn whole_file_range_is_plain_language() {
        assert_eq!(format_range("0", "EOF"), "whole file");
        assert_eq!(format_range("10", "20"), "bytes 10–20");
    }

    #[test]
    fn memory_and_age_units() {
        assert_eq!(format_kib(512), "512 KB");
        assert_eq!(format_kib(2048), "2.0 MB");
        assert_eq!(format_age(45), "45s");
        assert_eq!(format_age(90), "1m");
        assert_eq!(format_age(3700), "1h 1m");
    }
}
