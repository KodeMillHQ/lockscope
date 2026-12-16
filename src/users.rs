//! The Users view, without the window: per-user totals, login sessions, privileges and limits.
//!
//! Sources (read-only): `/proc` (processes, status, limits, session ids), `/etc/group`,
//! `/run/utmp` and `/var/log/lastlog`. Never `/etc/passwd` (user names arrive with the process
//! list), never `/etc/shadow` or sudoers. Everything here is pure except the small readers at
//! the bottom, so it can be tested without a window.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{Read, Seek, SeekFrom};

use crate::model::ProcessInfo;
use crate::ports::Reach;

/// `/proc/<pid>/loginuid` of a process that was not started from a login.
pub const NO_LOGIN: u32 = u32::MAX;

/// Warning levels for a limit, as a share of it used.
pub const AMBER: f32 = 0.80;
pub const RED: f32 = 0.95;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Ok,
    Amber,
    Red,
}

pub fn level(ratio: f32) -> Level {
    if ratio >= RED {
        Level::Red
    } else if ratio >= AMBER {
        Level::Amber
    } else {
        Level::Ok
    }
}

/// The shape and the words that go with a level, so colour is never the only cue:
/// OK is a circle, near a limit a triangle, at a limit a diamond.
pub fn level_word(level: Level) -> &'static str {
    match level {
        Level::Ok => "OK",
        Level::Amber => "Near limit",
        Level::Red => "At limit",
    }
}

/// Used over limit. An unlimited limit never fills up.
pub fn ratio(used: u64, limit: u64) -> f32 {
    if limit == 0 || limit == u64::MAX {
        0.0
    } else {
        used as f32 / limit as f32
    }
}

// ------------------------------------------------------------------ capabilities

const CAPS: [&str; 41] = [
    "chown", "dac override", "dac read search", "fowner", "fsetid", "kill", "setgid", "setuid", "setpcap",
    "linux immutable", "net bind service", "net broadcast", "net admin", "net raw", "ipc lock", "ipc owner",
    "sys module", "sys rawio", "sys chroot", "sys ptrace", "sys pacct", "sys admin", "sys boot", "sys nice",
    "sys resource", "sys time", "sys tty config", "mknod", "lease", "audit write", "audit control", "setfcap",
    "mac override", "mac admin", "syslog", "wake alarm", "block suspend", "audit read", "perfmon", "bpf",
    "checkpoint restore",
];

/// Short names of the capabilities in a CapEff mask, in bit order. A bit this table does not
/// know (a newer kernel) is named by its number.
pub fn cap_names(mask: u64) -> Vec<String> {
    (0..64u32)
        .filter(|bit| mask & (1u64 << bit) != 0)
        .map(|bit| CAPS.get(bit as usize).map_or_else(|| format!("cap {bit}"), |n| (*n).to_string()))
        .collect()
}

/// `net raw`, or `sys nice, net raw +2`.
pub fn cap_summary(mask: u64) -> String {
    let names = cap_names(mask);
    match names.len() {
        0 => String::new(),
        1..=2 => names.join(", "),
        n => format!("{} +{}", names[..2].join(", "), n - 2),
    }
}

// ------------------------------------------------------------------ /etc/group

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    pub name: String,
    pub gid: u32,
    pub members: Vec<String>,
}

pub fn parse_group(text: &str) -> Vec<Group> {
    text.lines()
        .filter_map(|line| {
            let mut f = line.split(':');
            let name = f.next().filter(|n| !n.is_empty() && !n.starts_with('#'))?;
            let _password = f.next()?;
            let gid = f.next()?.trim().parse().ok()?;
            let members = f.next().unwrap_or("").split(',').filter(|m| !m.is_empty()).map(str::to_string).collect();
            Some(Group { name: name.to_string(), gid, members })
        })
        .collect()
}

/// Groups of a user: the primary one (its gid comes from the user's own processes, so the
/// password file is not needed) and every group that lists the user as a member.
pub fn groups_of(user: &str, primary_gid: Option<u32>, groups: &[Group]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if let Some(gid) = primary_gid {
        if let Some(g) = groups.iter().find(|g| g.gid == gid) {
            out.push(g.name.clone());
        }
    }
    for g in groups {
        if g.members.iter().any(|m| m == user) && !out.contains(&g.name) {
            out.push(g.name.clone());
        }
    }
    out
}

// ------------------------------------------------------------------ utmp and lastlog

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UtmpEntry {
    pub pid: i32,
    /// `tty2`, `pts/0`, `:0`.
    pub line: String,
    pub user: String,
    /// Remote host for a network login, or the display for a graphical one.
    pub host: String,
    pub time: u64,
}

const UTMP_SIZE: usize = 384;
const USER_PROCESS: i16 = 7;

fn c_string(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// Login records of `/run/utmp` (glibc, 64-bit layout, 384 bytes each). Only user logins are kept.
pub fn parse_utmp(bytes: &[u8]) -> Vec<UtmpEntry> {
    bytes
        .chunks_exact(UTMP_SIZE)
        .filter_map(|r| {
            let kind = i16::from_le_bytes([r[0], r[1]]);
            if kind != USER_PROCESS {
                return None;
            }
            let pid = i32::from_le_bytes([r[4], r[5], r[6], r[7]]);
            let secs = i32::from_le_bytes([r[340], r[341], r[342], r[343]]);
            Some(UtmpEntry {
                pid,
                line: c_string(&r[8..40]),
                user: c_string(&r[44..76]),
                host: c_string(&r[76..332]),
                time: u64::try_from(secs).unwrap_or(0),
            })
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastLogin {
    pub time: u64,
    pub line: String,
    pub host: String,
}

const LASTLOG_SIZE: usize = 292;

/// One `/var/log/lastlog` record (indexed by uid). A record with time 0 means "never".
pub fn parse_lastlog_record(r: &[u8]) -> Option<LastLogin> {
    if r.len() < LASTLOG_SIZE {
        return None;
    }
    let secs = u32::from_le_bytes([r[0], r[1], r[2], r[3]]);
    (secs != 0).then(|| LastLogin { time: u64::from(secs), line: c_string(&r[4..36]), host: c_string(&r[36..292]) })
}

/// What the last-login file says about one user. Never and unreadable are different answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lastlog {
    Found(LastLogin),
    /// The file is readable and has no login recorded for this user.
    Never,
    Unreadable,
}

/// The record layouts here are glibc's on x86_64 (32-bit times). Other architectures use wider
/// fields, so there the files are reported unreadable rather than decoded wrongly.
pub const LAYOUT_KNOWN: bool = cfg!(target_arch = "x86_64");

pub fn read_lastlog(uid: u32) -> Lastlog {
    if !LAYOUT_KNOWN {
        return Lastlog::Unreadable;
    }
    let Ok(mut file) = fs::File::open("/var/log/lastlog") else { return Lastlog::Unreadable };
    if file.seek(SeekFrom::Start(u64::from(uid) * LASTLOG_SIZE as u64)).is_err() {
        return Lastlog::Unreadable;
    }
    let mut record = [0u8; LASTLOG_SIZE];
    match file.read_exact(&mut record) {
        Ok(()) => parse_lastlog_record(&record).map_or(Lastlog::Never, Lastlog::Found),
        // The file ends before this user's slot: no login was ever recorded for them.
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Lastlog::Never,
        Err(_) => Lastlog::Unreadable,
    }
}

// ------------------------------------------------------------------ limits

/// The soft limit of one row of `/proc/<pid>/limits` (`Max open files  1024  524288  files`).
/// "unlimited" is `u64::MAX`.
pub fn parse_limit(text: &str, name: &str) -> Option<u64> {
    let rest = text.lines().find_map(|l| l.strip_prefix(name))?;
    let soft = rest.split_whitespace().next()?;
    if soft == "unlimited" {
        Some(u64::MAX)
    } else {
        soft.parse().ok()
    }
}

/// `/proc/sys/fs/file-nr`: allocated, unused, maximum.
pub fn parse_file_nr(text: &str) -> Option<(u64, u64)> {
    let mut f = text.split_whitespace();
    let allocated = f.next()?.parse().ok()?;
    let _unused = f.next()?;
    let max = f.next()?.parse().ok()?;
    Some((allocated, max))
}

// ------------------------------------------------------------------ what the scanner reads

/// Which processes the scanner should look into for the Users view.
#[derive(Debug, Clone, Default)]
pub struct UsersQuery {
    /// Every running (not kernel) process: its session id and login uid are read.
    pub pids: Vec<i32>,
    /// Processes whose open-file limit is wanted (the ones whose descriptors we could count).
    pub fd_pids: Vec<i32>,
    /// One process per user, to read that user's process limit from.
    pub nproc_probe: Vec<(u32, i32)>,
    /// Users whose last login is wanted.
    pub uids: Vec<u32>,
}

#[derive(Debug, Clone, Default)]
pub struct UsersReport {
    /// pid -> (login uid, session id), for processes that belong to a login.
    pub session_of: HashMap<i32, (u32, u32)>,
    pub utmp: Option<Vec<UtmpEntry>>,
    pub groups: Option<Vec<Group>>,
    pub lastlog: HashMap<u32, Lastlog>,
    /// False when the file is missing or has no record at all (it is empty on systems that no
    /// longer fill it), so "not recorded" can say why.
    pub lastlog_present: bool,
    pub nofile_soft: HashMap<i32, u64>,
    pub nproc_soft: HashMap<u32, u64>,
    pub files_allocated: Option<(u64, u64)>,
    pub pid_max: Option<u64>,
}

// ------------------------------------------------------------------ rows

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tag {
    You,
    Root,
    System,
    Person,
}

/// People and root; everything else (postgres, dbus, nobody) is a system account.
pub fn is_system(uid: u32) -> bool {
    // Below 1000: the distribution's services. 61184 up: systemd's dynamic users, `nobody`,
    // and the ids container runtimes map to nobody. Directory users (AD, LDAP) sit above
    // that range and are people.
    uid != 0 && (uid < 1000 || (61184..=65535).contains(&uid))
}

#[derive(Debug, Clone)]
pub struct UserRow {
    pub uid: u32,
    pub name: String,
    pub tag: Tag,
    pub sessions: usize,
    pub procs: usize,
    pub threads: u32,
    pub cpu: f32,
    pub mem_kib: u64,
    /// Sum over the processes we could read. None when none of them could be.
    pub disk_bps: Option<f64>,
    pub gpu_pct: Option<f32>,
    /// Distinct listening ports. None when none of the user's processes could be read.
    pub ports: Option<usize>,
    pub elevated: usize,
    /// The user is close to a limit (amber or worse).
    pub warn: Level,
    /// The limit this user is closest to, for the words next to the warning. None when no limit is known.
    pub worst: Option<Worst>,
}

/// The limit a user is closest to.
#[derive(Debug, Clone, PartialEq)]
pub struct Worst {
    pub ratio: f32,
    /// `process limit` or `open-file limit of firefox (pid 12557)`.
    pub what: String,
    pub used: u64,
    pub limit: u64,
}

fn running<'a>(procs: &'a [ProcessInfo], skip: &'a HashSet<i32>) -> impl Iterator<Item = &'a ProcessInfo> {
    procs.iter().filter(move |p| !p.kernel && !skip.contains(&p.pid))
}

/// The rows of the user list. `skip` are pids that are only fading out of the process list.
pub fn user_rows(procs: &[ProcessInfo], skip: &HashSet<i32>, you: &str, sessions: &[Session], report: &UsersReport) -> Vec<UserRow> {
    let mut by_uid: BTreeMap<u32, Vec<&ProcessInfo>> = BTreeMap::new();
    for p in running(procs, skip) {
        by_uid.entry(p.ruid).or_default().push(p);
    }
    by_uid
        .into_iter()
        .map(|(uid, list)| {
            let name = list[0].user.clone();
            let tag = if uid == 0 {
                Tag::Root
            } else if name == you {
                Tag::You
            } else if is_system(uid) {
                Tag::System
            } else {
                Tag::Person
            };
            let known_disk: Vec<f64> = list.iter().filter_map(|p| p.disk_bps()).collect();
            let known_gpu: Vec<f32> = list.iter().filter_map(|p| p.gpu_pct).collect();
            let ports = if list.iter().any(|p| p.ports.is_some()) {
                let mut seen: HashSet<(crate::ports::Proto, u16)> = HashSet::new();
                for l in list.iter().filter_map(|p| p.ports.as_ref()).flatten() {
                    seen.insert((l.proto, l.port));
                }
                Some(seen.len())
            } else {
                None
            };
            let threads: u32 = list.iter().map(|p| p.threads).sum();
            let elevated = if uid == 0 {
                list.len()
            } else {
                let privs = privileges(uid, procs, skip);
                privs.different_user.len() + privs.capabilities.len()
            };
            // root is not held to the process limit, so its number says nothing.
            let nproc = if uid == 0 { u64::MAX } else { report.nproc_soft.get(&uid).copied().unwrap_or(u64::MAX) };
            // The limit this user is closest to: the task limit, or one process's open-file limit.
            let mut closest: Option<Worst> = None;
            let mut consider = |used: u64, limit: u64, what: String| {
                if limit == 0 || limit == u64::MAX {
                    return;
                }
                let r = ratio(used, limit);
                if closest.as_ref().is_none_or(|c| r > c.ratio) {
                    closest = Some(Worst { ratio: r, what, used, limit });
                }
            };
            consider(u64::from(threads), nproc, "process limit".to_string());
            for p in &list {
                if let (Some(used), Some(limit)) = (p.fd_count, report.nofile_soft.get(&p.pid)) {
                    consider(u64::from(used), *limit, format!("open-file limit of {} (pid {})", p.name, p.pid));
                }
            }
            let worst = closest.as_ref().map_or(0.0, |c| c.ratio);
            UserRow {
                uid,
                name,
                tag,
                sessions: sessions.iter().filter(|s| s.uid == uid).count(),
                procs: list.len(),
                threads,
                cpu: list.iter().map(|p| p.cpu_pct).sum(),
                mem_kib: list.iter().map(|p| p.rss_kib).sum(),
                disk_bps: (!known_disk.is_empty()).then(|| known_disk.iter().sum()),
                gpu_pct: (!known_gpu.is_empty()).then(|| known_gpu.iter().sum::<f32>().min(100.0)),
                ports,
                elevated,
                warn: level(worst),
                worst: closest,
            }
        })
        .collect()
}

// ------------------------------------------------------------------ sessions

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionKind {
    Desktop,
    Terminal,
    Ssh,
    Console,
    /// The user's own service manager (`systemd --user`) and what it starts: apps on a modern
    /// desktop live here, and it has no tty.
    Services,
    /// A login whose kind cannot be told (no utmp row, no desktop program inside).
    Login,
}

impl SessionKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Desktop => "Desktop",
            Self::Terminal => "Terminal",
            Self::Ssh => "SSH",
            Self::Console => "Console",
            Self::Services => "User services",
            Self::Login => "Login",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Session {
    /// The user who logged in (not necessarily who runs each process: sudo changes that).
    pub uid: u32,
    pub id: u32,
    pub kind: SessionKind,
    pub tty: Option<String>,
    pub host: Option<String>,
    pub since: Option<u64>,
    pub pids: Vec<i32>,
    pub cpu: f32,
}

const DESKTOP_PROGRAMS: [&str; 12] = [
    "gnome-shell", "gnome-session-b", "gdm-wayland-ses", "gdm-x-session", "plasmashell", "kwin_wayland", "kwin_x11", "xfce4-session", "sway", "Hyprland", "cinnamon", "mate-session",
];

fn graphical_host(host: &str) -> bool {
    host == "local" || host.starts_with(':')
}

/// Group processes by the login that started them, and describe each login from utmp.
pub fn build_sessions(report: &UsersReport, procs: &[ProcessInfo], skip: &HashSet<i32>) -> Vec<Session> {
    let alive: HashMap<i32, &ProcessInfo> = running(procs, skip).map(|p| (p.pid, p)).collect();
    let mut groups: BTreeMap<(u32, u32), Vec<i32>> = BTreeMap::new();
    for (pid, (uid, id)) in &report.session_of {
        if *uid != NO_LOGIN && alive.contains_key(pid) {
            groups.entry((*uid, *id)).or_default().push(*pid);
        }
    }
    let utmp: &[UtmpEntry] = report.utmp.as_deref().unwrap_or(&[]);
    let mut out: Vec<Session> = groups
        .into_iter()
        .map(|((uid, id), mut pids)| {
            pids.sort_unstable();
            let manager = pids.iter().any(|pid| alive.get(pid).is_some_and(|p| p.name == "systemd" && p.ppid == 1));
            // The user manager holds nearly every app, so a utmp row of any app in it (xterm) says
            // nothing about the session itself.
            let entry = if manager { None } else { utmp.iter().find(|e| pids.contains(&e.pid)) };
            let desktop = pids.iter().any(|pid| alive.get(pid).is_some_and(|p| DESKTOP_PROGRAMS.iter().any(|d| p.name == *d)));
            // "local" and ":0" are what a local graphical login writes in the host field.
            let graphical = entry.is_some_and(|e| e.host == "local" || e.host.starts_with(':'));
            let remote = entry.is_some_and(|e| !e.host.is_empty() && !graphical_host(&e.host));
            let kind = match entry {
                Some(_) if remote => SessionKind::Ssh,
                Some(e) if e.line.starts_with("pts/") => SessionKind::Terminal,
                Some(_) if desktop || graphical => SessionKind::Desktop,
                Some(_) => SessionKind::Console,
                None if manager => SessionKind::Services,
                None if desktop => SessionKind::Desktop,
                None => SessionKind::Login,
            };
            let started = pids.iter().filter_map(|pid| alive.get(pid).and_then(|p| p.started)).min();
            Session {
                uid,
                id,
                kind,
                tty: entry.map(|e| e.line.clone()).filter(|l| !l.is_empty()),
                host: entry.filter(|_| remote).map(|e| e.host.clone()),
                since: entry.map(|e| e.time).filter(|t| *t > 0).or(started),
                cpu: pids.iter().filter_map(|pid| alive.get(pid)).map(|p| p.cpu_pct).sum(),
                pids,
            }
        })
        .collect();
    out.sort_by_key(|s| (s.uid, s.since.unwrap_or(u64::MAX), s.id));
    out
}

// ------------------------------------------------------------------ privileges

#[derive(Debug, Clone, PartialEq)]
pub struct PrivItem {
    pub pid: i32,
    pub name: String,
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Privileges {
    /// The user's process runs as someone else (sudo, pkexec, setuid programs).
    pub different_user: Vec<PrivItem>,
    /// Not root, but holds capabilities.
    pub capabilities: Vec<PrivItem>,
    /// Listening on TCP for the network, not just this computer. Own processes only: other
    /// users' sockets cannot be matched to them.
    pub network: Vec<PrivItem>,
}

pub fn privileges(uid: u32, procs: &[ProcessInfo], skip: &HashSet<i32>) -> Privileges {
    let mut out = Privileges::default();
    for p in running(procs, skip).filter(|p| p.ruid == uid) {
        if p.euid != p.ruid {
            out.different_user.push(PrivItem { pid: p.pid, name: p.name.clone(), detail: format!("runs as {}", p.effective_user) });
        } else if p.euid != 0 && p.cap_eff != 0 {
            out.capabilities.push(PrivItem { pid: p.pid, name: p.name.clone(), detail: cap_summary(p.cap_eff) });
        }
        if let Some(list) = &p.ports {
            let open: Vec<String> = crate::ports::port_lines(list)
                .into_iter()
                .filter(|l| l.proto == crate::ports::Proto::Tcp && l.reach != Reach::ThisComputer)
                .map(|l| format!("TCP {}", l.port))
                .collect();
            if !open.is_empty() {
                out.network.push(PrivItem { pid: p.pid, name: p.name.clone(), detail: open.join(", ") });
            }
        }
    }
    out
}

// ------------------------------------------------------------------ limits

#[derive(Debug, Clone, PartialEq)]
pub struct LimitRow {
    pub pid: i32,
    pub name: String,
    pub used: u64,
    pub limit: u64,
}

/// Processes of one user closest to their open-file limit. Needs descriptors we could count,
/// so it is the user's own processes only (or everyone's, as root).
pub fn nofile_rows(uid: u32, procs: &[ProcessInfo], skip: &HashSet<i32>, report: &UsersReport, top: usize) -> Vec<LimitRow> {
    let mut rows: Vec<LimitRow> = running(procs, skip)
        .filter(|p| p.ruid == uid)
        .filter_map(|p| {
            let used = u64::from(p.fd_count?);
            let limit = *report.nofile_soft.get(&p.pid)?;
            Some(LimitRow { pid: p.pid, name: p.name.clone(), used, limit })
        })
        .collect();
    rows.sort_by(|a, b| ratio(b.used, b.limit).total_cmp(&ratio(a.used, a.limit)).then(b.used.cmp(&a.used)));
    rows.truncate(top);
    rows
}

/// How many of a user's processes could not be counted, for the "needs root" note.
pub fn uncounted(uid: u32, procs: &[ProcessInfo], skip: &HashSet<i32>) -> usize {
    running(procs, skip).filter(|p| p.ruid == uid && p.fd_count.is_none()).count()
}

// ------------------------------------------------------------------ readers

/// The small files, read as they are. A missing file is `None`, never an error.
pub fn read_group_file() -> Option<Vec<Group>> {
    fs::read_to_string("/etc/group").ok().map(|t| parse_group(&t))
}

pub fn read_utmp_file() -> Option<Vec<UtmpEntry>> {
    if !LAYOUT_KNOWN {
        return None;
    }
    fs::read("/run/utmp").ok().map(|b| parse_utmp(&b))
}

pub fn lastlog_has_records() -> bool {
    fs::metadata("/var/log/lastlog").map(|m| m.len() > 0).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ports::{Listener, Proto};
    use crate::table::sample_process;
    use std::net::{IpAddr, Ipv4Addr};

    fn p(pid: i32, uid: u32, user: &str, name: &str) -> ProcessInfo {
        let mut x = sample_process(pid, 1, name, 1.0);
        x.ruid = uid;
        x.euid = uid;
        x.user = user.into();
        x.effective_user = user.into();
        x.threads = 3;
        x.rss_kib = 1000;
        x
    }

    fn none() -> HashSet<i32> {
        HashSet::new()
    }

    #[test]
    fn capability_bits_become_short_names() {
        assert_eq!(cap_names(1 << 13), vec!["net raw".to_string()]);
        assert_eq!(cap_names((1 << 13) | (1 << 23)), vec!["net raw".to_string(), "sys nice".to_string()]);
        assert_eq!(cap_names(0), Vec::<String>::new());
        assert_eq!(cap_names(1 << 45), vec!["cap 45".to_string()], "a newer kernel's capability is named by number");
        assert_eq!(cap_summary((1 << 13) | (1 << 23) | (1 << 21) | (1 << 12)), "net admin, net raw +2");
        assert_eq!(cap_summary(0), "");
    }

    #[test]
    fn the_group_file_gives_members_and_the_primary_group() {
        let groups = parse_group("root:x:0:\nwheel:x:10:devbox,alice\ndevbox:x:1000:\ndocker:x:970:devbox\n# comment\nbroken\n");
        assert_eq!(groups.len(), 4);
        assert_eq!(groups_of("devbox", Some(1000), &groups), vec!["devbox", "wheel", "docker"], "primary first, no repeats");
        assert_eq!(groups_of("alice", None, &groups), vec!["wheel"]);
        assert!(groups_of("ghost", None, &groups).is_empty());
    }

    fn utmp_record(kind: i16, pid: i32, line: &str, user: &str, host: &str, secs: i32) -> Vec<u8> {
        let mut r = vec![0u8; UTMP_SIZE];
        r[0..2].copy_from_slice(&kind.to_le_bytes());
        r[4..8].copy_from_slice(&pid.to_le_bytes());
        r[8..8 + line.len()].copy_from_slice(line.as_bytes());
        r[44..44 + user.len()].copy_from_slice(user.as_bytes());
        r[76..76 + host.len()].copy_from_slice(host.as_bytes());
        r[340..344].copy_from_slice(&secs.to_le_bytes());
        r
    }

    #[test]
    fn utmp_records_are_read_and_only_logins_kept() {
        let mut bytes = utmp_record(2, 0, "~", "reboot", "6.1", 100);
        bytes.extend(utmp_record(7, 4321, "pts/3", "devbox", "192.168.1.20", 1_700_000_000));
        bytes.extend(utmp_record(7, 2000, "tty2", "devbox", "", 1_700_000_500));
        bytes.extend(vec![0u8; 100]);
        let entries = parse_utmp(&bytes);
        assert_eq!(entries.len(), 2, "boot record and trailing junk are skipped");
        assert_eq!(entries[0], UtmpEntry { pid: 4321, line: "pts/3".into(), user: "devbox".into(), host: "192.168.1.20".into(), time: 1_700_000_000 });
        assert_eq!(entries[1].host, "");
    }

    #[test]
    fn the_real_utmp_parses_without_panic() {
        for e in read_utmp_file().unwrap_or_default() {
            assert!(!e.user.is_empty() || e.pid >= 0);
        }
    }

    #[test]
    fn lastlog_never_logged_in_is_none() {
        let mut r = vec![0u8; LASTLOG_SIZE];
        assert_eq!(parse_lastlog_record(&r), None);
        r[0..4].copy_from_slice(&1_700_000_000u32.to_le_bytes());
        r[4..8].copy_from_slice(b"tty2");
        let got = parse_lastlog_record(&r).unwrap();
        assert_eq!((got.time, got.line.as_str(), got.host.as_str()), (1_700_000_000, "tty2", ""));
        assert_eq!(parse_lastlog_record(&r[..10]), None, "a short record is not guessed at");
    }

    #[test]
    fn lastlog_for_a_uid_past_the_end_of_the_file_is_never_not_unreadable() {
        if !LAYOUT_KNOWN || !lastlog_has_records() && fs::File::open("/var/log/lastlog").is_err() {
            return;
        }
        assert_eq!(read_lastlog(4_000_000_000), Lastlog::Never);
    }

    #[test]
    fn limits_parse_soft_values_and_unlimited() {
        let text = "Limit                     Soft Limit           Hard Limit           Units\nMax processes             63402                63402                processes\nMax open files            1024                 524288               files\nMax locked memory         unlimited            unlimited            bytes\n";
        assert_eq!(parse_limit(text, "Max open files"), Some(1024));
        assert_eq!(parse_limit(text, "Max processes"), Some(63402));
        assert_eq!(parse_limit(text, "Max locked memory"), Some(u64::MAX));
        assert_eq!(parse_limit(text, "Max nothing"), None);
        assert_eq!(parse_file_nr("4812\t0\t9223372036854775807\n"), Some((4812, 9_223_372_036_854_775_807)));
        assert_eq!(parse_file_nr("x"), None);
    }

    #[test]
    fn warning_levels_use_the_approved_thresholds() {
        assert_eq!(level(0.79), Level::Ok);
        assert_eq!(level(0.80), Level::Amber);
        assert_eq!(level(0.949), Level::Amber);
        assert_eq!(level(0.95), Level::Red);
        assert_eq!(ratio(5, u64::MAX), 0.0, "unlimited never fills");
        assert_eq!(ratio(5, 0), 0.0);
        assert!((ratio(980, 1024) - 0.957).abs() < 0.01);
    }

    #[test]
    fn system_accounts_are_everything_but_people_and_root() {
        assert!(!is_system(0) && !is_system(1000) && !is_system(1501) && !is_system(60001), "homed users are people");
        assert!(is_system(26) && is_system(42) && is_system(999) && is_system(65534) && is_system(65532));
    }

    #[test]
    fn rows_total_each_user_and_tag_the_special_ones() {
        let mut a = p(1, 1000, "devbox", "firefox");
        a.cpu_pct = 5.0;
        a.disk_read_bps = Some(1000.0);
        a.disk_write_bps = Some(500.0);
        a.gpu_pct = Some(10.0);
        let mut b = p(2, 1000, "devbox", "code");
        b.cpu_pct = 2.0;
        let c = p(3, 0, "root", "sshd");
        let d = p(4, 26, "postgres", "postgres");
        let mut kernel = p(5, 0, "root", "kworker");
        kernel.kernel = true;
        let rows = user_rows(&[a, b, c, d, kernel], &none(), "devbox", &[], &UsersReport::default());
        assert_eq!(rows.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), vec!["root", "postgres", "devbox"], "sorted by uid");
        let me = rows.iter().find(|r| r.name == "devbox").unwrap();
        assert_eq!((me.tag, me.procs, me.threads, me.mem_kib), (Tag::You, 2, 6, 2000));
        assert!((me.cpu - 7.0).abs() < 0.01);
        assert_eq!(me.disk_bps, Some(1500.0), "sums the processes we could read");
        assert_eq!(me.gpu_pct, Some(10.0));
        let root = rows.iter().find(|r| r.name == "root").unwrap();
        assert_eq!((root.tag, root.procs), (Tag::Root, 1), "kernel threads are not counted as root's processes");
        assert_eq!(root.disk_bps, None, "nothing readable: a dash, not 0");
        assert_eq!(rows.iter().find(|r| r.name == "postgres").unwrap().tag, Tag::System);
    }

    #[test]
    fn ports_are_counted_once_and_unreadable_is_unknown() {
        let l = |port, proto| Listener { proto, addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED), port, inode: 1, uid: 1000 };
        let mut a = p(1, 1000, "devbox", "a");
        a.ports = Some(vec![l(80, Proto::Tcp), l(80, Proto::Tcp), l(53, Proto::Udp)]);
        let mut b = p(2, 1000, "devbox", "b");
        b.ports = Some(vec![l(80, Proto::Tcp)]);
        let other = p(3, 1001, "alice", "c");
        let rows = user_rows(&[a, b, other], &none(), "devbox", &[], &UsersReport::default());
        assert_eq!(rows[0].ports, Some(2), "TCP 80 and UDP 53");
        assert_eq!(rows[1].ports, None, "alice's sockets cannot be read");
    }

    #[test]
    fn fading_out_processes_are_not_counted() {
        let rows = user_rows(&[p(1, 1000, "devbox", "a"), p(2, 1000, "devbox", "gone")], &HashSet::from([2]), "devbox", &[], &UsersReport::default());
        assert_eq!(rows[0].procs, 1);
    }

    #[test]
    fn sessions_group_processes_by_login_and_use_utmp_for_the_details() {
        let mut shell = p(100, 1000, "devbox", "gnome-shell");
        shell.started = Some(1_700_000_100);
        shell.cpu_pct = 4.0;
        let mut app = p(101, 1000, "devbox", "firefox");
        app.started = Some(1_700_000_900);
        let sshd = p(200, 1000, "devbox", "sshd");
        let bash = p(201, 1000, "devbox", "bash");
        let daemon = p(300, 0, "root", "cron");
        let mut report = UsersReport::default();
        report.session_of = HashMap::from([(100, (1000, 2)), (101, (1000, 2)), (200, (1000, 7)), (201, (1000, 7)), (300, (NO_LOGIN, 1))]);
        report.utmp = Some(vec![UtmpEntry { pid: 200, line: "pts/3".into(), user: "devbox".into(), host: "192.168.1.20".into(), time: 1_700_001_000 }]);
        let sessions = build_sessions(&report, &[shell, app, sshd, bash, daemon], &none());
        assert_eq!(sessions.len(), 2, "the daemon has no login");
        let desktop = sessions.iter().find(|s| s.id == 2).unwrap();
        assert_eq!(desktop.kind, SessionKind::Desktop, "no utmp row, but gnome-shell runs in it");
        assert_eq!((desktop.pids.len(), desktop.since, desktop.tty.clone()), (2, Some(1_700_000_100), None));
        assert!((desktop.cpu - 5.0).abs() < 0.01);
        let ssh = sessions.iter().find(|s| s.id == 7).unwrap();
        assert_eq!(ssh.kind, SessionKind::Ssh);
        assert_eq!((ssh.tty.as_deref(), ssh.host.as_deref(), ssh.since), (Some("pts/3"), Some("192.168.1.20"), Some(1_700_001_000)));
    }

    #[test]
    fn an_app_with_a_utmp_row_does_not_turn_the_manager_session_into_a_terminal() {
        let mut manager = p(20, 1000, "devbox", "systemd");
        manager.ppid = 1;
        let xterm = p(21, 1000, "devbox", "xterm");
        let mut report = UsersReport::default();
        report.session_of = HashMap::from([(20, (1000, 3)), (21, (1000, 3))]);
        report.utmp = Some(vec![UtmpEntry { pid: 21, line: "pts/9".into(), user: "devbox".into(), host: "".into(), time: 5 }]);
        let s = build_sessions(&report, &[manager, xterm], &none());
        assert_eq!((s[0].kind, s[0].tty.clone()), (SessionKind::Services, None));
    }

    #[test]
    fn directory_users_with_big_uids_are_people() {
        assert!(!is_system(1_200_000) && !is_system(61183) && is_system(61184) && is_system(65535));
    }

    #[test]
    fn root_is_not_flagged_for_the_process_limit() {
        let mut busy = p(1, 0, "root", "x");
        busy.threads = 990;
        let mut report = UsersReport::default();
        report.nproc_soft = HashMap::from([(0, 1000)]);
        assert_eq!(user_rows(&[busy], &none(), "devbox", &[], &report)[0].warn, Level::Ok);
    }

    #[test]
    fn a_local_graphical_login_is_not_ssh_and_the_user_manager_is_named() {
        let mut gdm = p(10, 1000, "devbox", "gdm-wayland-ses");
        gdm.ppid = 5;
        let mut manager = p(20, 1000, "devbox", "systemd");
        manager.ppid = 1;
        let app = p(21, 1000, "devbox", "firefox");
        let mut report = UsersReport::default();
        report.session_of = HashMap::from([(10, (1000, 2)), (20, (1000, 3)), (21, (1000, 3))]);
        report.utmp = Some(vec![UtmpEntry { pid: 10, line: "tty2".into(), user: "devbox".into(), host: "local".into(), time: 1_700_000_000 }]);
        let sessions = build_sessions(&report, &[gdm, manager, app], &none());
        let login = sessions.iter().find(|s| s.id == 2).unwrap();
        assert_eq!(login.kind, SessionKind::Desktop, "host \"local\" is not a remote machine");
        let bare = p(30, 1000, "devbox", "bash");
        report.session_of.insert(30, (1000, 4));
        report.utmp.as_mut().unwrap().push(UtmpEntry { pid: 30, line: "tty3".into(), user: "devbox".into(), host: "".into(), time: 1 });
        assert_eq!(build_sessions(&report, &[bare], &none())[0].kind, SessionKind::Console, "a text login on a tty has no host");
        assert_eq!((login.tty.as_deref(), login.host.as_deref()), (Some("tty2"), None));
        let services = sessions.iter().find(|s| s.id == 3).unwrap();
        assert_eq!(services.kind, SessionKind::Services);
        assert_eq!(services.kind.label(), "User services");
    }

    #[test]
    fn a_login_we_cannot_classify_says_so() {
        let mut report = UsersReport::default();
        report.session_of = HashMap::from([(1, (1000, 9))]);
        let s = build_sessions(&report, &[p(1, 1000, "devbox", "bash")], &none());
        assert_eq!(s[0].kind, SessionKind::Login);
        let pts = UsersReport { utmp: Some(vec![UtmpEntry { pid: 1, line: "pts/0".into(), user: "devbox".into(), host: "".into(), time: 5 }]), ..report.clone() };
        assert_eq!(build_sessions(&pts, &[p(1, 1000, "devbox", "bash")], &none())[0].kind, SessionKind::Terminal);
        let tty = UsersReport { utmp: Some(vec![UtmpEntry { pid: 1, line: "tty3".into(), user: "devbox".into(), host: "".into(), time: 5 }]), ..report };
        assert_eq!(build_sessions(&tty, &[p(1, 1000, "devbox", "bash")], &none())[0].kind, SessionKind::Console);
    }

    #[test]
    fn a_session_whose_processes_all_exited_disappears() {
        let mut report = UsersReport::default();
        report.session_of = HashMap::from([(1, (1000, 9))]);
        assert!(build_sessions(&report, &[], &none()).is_empty());
        assert!(build_sessions(&report, &[p(1, 1000, "devbox", "bash")], &HashSet::from([1])).is_empty());
    }

    #[test]
    fn privileges_find_a_different_user_extra_caps_and_open_ports() {
        let mut sudo = p(10, 1000, "devbox", "sudo");
        sudo.euid = 0;
        sudo.effective_user = "root".into();
        sudo.cap_eff = u64::MAX >> 24;
        let mut ping = p(11, 1000, "devbox", "ping");
        ping.cap_eff = 1 << 13;
        let plain = p(12, 1000, "devbox", "bash");
        let mut web = p(13, 1000, "devbox", "python3");
        web.ports = Some(vec![
            Listener { proto: Proto::Tcp, addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED), port: 8000, inode: 1, uid: 1000 },
            Listener { proto: Proto::Tcp, addr: IpAddr::V4(Ipv4Addr::LOCALHOST), port: 9000, inode: 2, uid: 1000 },
            Listener { proto: Proto::Udp, addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED), port: 5353, inode: 3, uid: 1000 },
        ]);
        let others = p(14, 1001, "alice", "alice-proc");
        let out = privileges(1000, &[sudo, ping, plain, web, others], &none());
        assert_eq!(out.different_user, vec![PrivItem { pid: 10, name: "sudo".into(), detail: "runs as root".into() }]);
        assert_eq!(out.capabilities, vec![PrivItem { pid: 11, name: "ping".into(), detail: "net raw".into() }]);
        assert_eq!(out.network, vec![PrivItem { pid: 13, name: "python3".into(), detail: "TCP 8000".into() }], "loopback and UDP are not 'open to the network'");
    }

    #[test]
    fn the_closest_limit_is_named_and_unlimited_ones_are_ignored() {
        let mut busy = p(1, 1000, "devbox", "node");
        busy.threads = 10;
        busy.fd_count = Some(990);
        let mut report = UsersReport::default();
        report.nproc_soft.insert(1000, 100);
        report.nofile_soft.insert(1, 1000);
        let row = &user_rows(&[busy.clone()], &none(), "devbox", &[], &report)[0];
        let w = row.worst.as_ref().expect("a limit is known");
        assert_eq!((w.used, w.limit), (990, 1000));
        assert_eq!(w.what, "open-file limit of node (pid 1)");
        assert_eq!(row.warn, Level::Red);
        // Unlimited and unknown limits name nothing.
        report.nproc_soft.insert(1000, u64::MAX);
        report.nofile_soft.insert(1, u64::MAX);
        let row = &user_rows(&[busy.clone()], &none(), "devbox", &[], &report)[0];
        assert!(row.worst.is_none() && row.warn == Level::Ok);
        assert!(user_rows(&[busy], &none(), "devbox", &[], &UsersReport::default())[0].worst.is_none());
    }

    #[test]
    fn every_level_has_a_word_so_colour_is_never_the_only_cue() {
        assert_eq!(level_word(Level::Ok), "OK");
        assert_eq!(level_word(Level::Amber), "Near limit");
        assert_eq!(level_word(Level::Red), "At limit");
    }

    #[test]
    fn elevated_counts_the_first_two_lists_and_root_counts_everything() {
        let mut sudo = p(10, 1000, "devbox", "sudo");
        sudo.euid = 0;
        let mut ping = p(11, 1000, "devbox", "ping");
        ping.cap_eff = 1 << 13;
        let root1 = p(20, 0, "root", "a");
        let root2 = p(21, 0, "root", "b");
        let rows = user_rows(&[sudo, ping, root1, root2], &none(), "devbox", &[], &UsersReport::default());
        assert_eq!(rows.iter().find(|r| r.name == "devbox").unwrap().elevated, 2);
        assert_eq!(rows.iter().find(|r| r.name == "root").unwrap().elevated, 2);
    }

    #[test]
    fn open_file_rows_are_sorted_by_how_close_they_are_to_the_limit() {
        let mut a = p(1, 1000, "devbox", "node");
        a.fd_count = Some(980);
        let mut b = p(2, 1000, "devbox", "firefox");
        b.fd_count = Some(1204);
        let mut c = p(3, 1000, "devbox", "unreadable");
        c.fd_count = None;
        let mut report = UsersReport::default();
        report.nofile_soft = HashMap::from([(1, 1024), (2, 524_288), (3, 1024)]);
        let rows = nofile_rows(1000, &[a, b, c.clone()], &none(), &report, 5);
        assert_eq!(rows.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), vec!["node", "firefox"]);
        assert_eq!(level(ratio(rows[0].used, rows[0].limit)), Level::Red);
        assert_eq!(uncounted(1000, &[c], &none()), 1);
    }

    #[test]
    fn a_user_near_a_limit_is_flagged_in_the_list() {
        let mut a = p(1, 1000, "devbox", "node");
        a.fd_count = Some(1000);
        let mut report = UsersReport::default();
        report.nofile_soft = HashMap::from([(1, 1024)]);
        let rows = user_rows(&[a], &none(), "devbox", &[], &report);
        assert_eq!(rows[0].warn, Level::Red);
        let mut busy = p(2, 1001, "alice", "x");
        busy.threads = 850;
        let mut r2 = UsersReport::default();
        r2.nproc_soft = HashMap::from([(1001, 1000)]);
        assert_eq!(user_rows(&[busy], &none(), "devbox", &[], &r2)[0].warn, Level::Amber, "tasks near the process limit");
    }
}
