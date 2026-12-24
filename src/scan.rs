//! Read processes and file holders from `/proc`.
//!
//! Listing is cheap (status, command line, `/proc/locks`). Walking every open
//! file descriptor happens only for the selected process or for a dropped path.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::advice::{self, Asker, Owner};
use crate::metrics::{fd_survey, gpu_usage, ClientKey, DrmClient, MetricSample, Sampler};
use crate::ports::{self, Listener};
use crate::space::{self, SpaceReport};
use crate::users::{self, UsersQuery, UsersReport};
use crate::model::{
    explain, explain_mount, format_age, Access, FileReport, FileTarget, HoldKind, Holder, KernelLock, MappedFile, MountInfo,
    LockKey, LockPath, LockRow, LocksReport, NetReport, NetRow, OpenFile, ProcessFiles, ProcessInfo, Sample,
};

const DELETED_SUFFIX: &str = " (deleted)";

#[derive(Debug)]
pub enum Request {
    Snapshot,
    Metrics,
    Files(i32),
    /// A file check. The number says which check it is, so an answer to an old one can be dropped.
    Inspect(u64, Vec<PathBuf>),
    /// Sessions, limits and last logins for the Users view.
    Users(UsersQuery),
    /// Every held lock on the machine, with the file and the holder where they are readable.
    Locks,
    /// Every TCP and UDP socket, with the process behind each where it can be read.
    Network,
    /// Deleted files that a process still keeps open, and the space they take.
    Space,
}

#[derive(Debug)]
pub enum Update {
    Snapshot(Sample),
    Metrics(MetricSample),
    Files(ProcessFiles),
    Inspect(u64, Vec<Result<FileReport, String>>),
    Users(Box<UsersReport>),
    Locks(Box<LocksReport>),
    Network(Box<NetReport>),
    Space(Box<SpaceReport>),
}

/// What the previous snapshot saw, so the next one can turn counters into rates.
#[derive(Clone, Default)]
struct SampleBook {
    total: u64,
    per_pid: HashMap<i32, u64>,
    /// pid -> (start ticks, read bytes, written bytes). The start time tells a reused pid apart.
    io: HashMap<i32, (u64, u64, u64)>,
    /// pid -> the GPU clients that process held.
    drm: HashMap<i32, HashMap<ClientKey, DrmClient>>,
    at: Option<Instant>,
}

/// Per-process numbers that need the previous snapshot or a read of their own.
struct Extras {
    cpu_pct: f32,
    lock_count: u32,
    nice: Option<i32>,
    start_ticks: Option<u64>,
    disk: (Option<f64>, Option<f64>),
    gpu: Option<f32>,
    ports: Option<Vec<Listener>>,
    other_netns: bool,
    rgid: u32,
    cap_eff: u64,
    fd_count: Option<u32>,
}

pub fn serve(rx: Receiver<Request>, tx: Sender<Update>) {
    let mut cpu = SampleBook::default();
    let mut sampler = Sampler::new();
    let mut users = load_users();
    let mut users_at = Instant::now();
    while let Ok(request) = rx.recv() {
        if users_at.elapsed() > Duration::from_secs(60) {
            users = load_users();
            users_at = Instant::now();
        }
        let update = match request {
            Request::Snapshot => {
                let (sample, next) = take_sample(&cpu, &users);
                cpu = next;
                Update::Snapshot(sample)
            }
            Request::Metrics => Update::Metrics(sampler.sample()),
            Request::Files(pid) => Update::Files(read_process_files(pid)),
            Request::Users(query) => Update::Users(Box::new(read_users_report(&query))),
            Request::Locks => Update::Locks(Box::new(read_locks_report(&users))),
            Request::Network => Update::Network(Box::new(read_network_report())),
            Request::Space => {
                // Asking for sizes can wait on a slow disk, so it gets its own thread too. The window
                // asks again only after an answer, so at most one is running.
                let (names, answer) = (users.clone(), tx.clone());
                let spawned = std::thread::Builder::new().name("deleted-files".into()).spawn(move || {
                    let _ = answer.send(Update::Space(Box::new(read_space_report(&names))));
                });
                if spawned.is_ok() {
                    continue;
                }
                Update::Space(Box::new(SpaceReport { error: Some("The list could not be read.".into()), ..Default::default() }))
            }
            Request::Inspect(id, paths) => {
                // A file check stats paths that can sit on a dead network mount. It runs on its own
                // thread so a stuck drive cannot freeze the snapshot, users, locks and network reads.
                spawn_inspect(id, paths, users.clone(), tx.clone());
                continue;
            }
        };
        if tx.send(update).is_err() {
            break;
        }
    }
}

/// How many file checks may be waiting at once. A check stuck on a dead mount holds its thread
/// forever, so past this number new checks are refused with a plain message instead of piling up.
const MAX_CHECKS_WAITING: usize = 4;

static CHECKS_WAITING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn spawn_inspect(id: u64, paths: Vec<PathBuf>, users: HashMap<u32, String>, tx: Sender<Update>) {
    use std::sync::atomic::Ordering;
    if CHECKS_WAITING.fetch_add(1, Ordering::SeqCst) >= MAX_CHECKS_WAITING {
        CHECKS_WAITING.fetch_sub(1, Ordering::SeqCst);
        let _ = tx.send(Update::Inspect(id, vec![Err("Several file checks are still waiting on a drive that does not answer. Try again when it does, or check a file on another drive.".to_string())]));
        return;
    }
    let spawned = std::thread::Builder::new().name("file-check".into()).spawn({
        let tx = tx.clone();
        move || {
            let results = paths.iter().map(|path| inspect_path(path, &users)).collect();
            CHECKS_WAITING.fetch_sub(1, Ordering::SeqCst);
            let _ = tx.send(Update::Inspect(id, results));
        }
    });
    if spawned.is_err() {
        CHECKS_WAITING.fetch_sub(1, Ordering::SeqCst);
        let _ = tx.send(Update::Inspect(id, vec![Err("The check could not be started.".to_string())]));
    }
}

fn take_sample(prev: &SampleBook, users: &HashMap<u32, String>) -> (Sample, SampleBook) {
    let locks = read_locks_file().unwrap_or_default();
    let mut lock_counts: HashMap<i32, u32> = HashMap::new();
    for lock in &locks {
        *lock_counts.entry(lock.pid).or_default() += 1;
    }

    let total = read_cpu_total();
    let cores = read_cpu_cores().max(1);
    let clock = clock_ticks();
    let booted = boot_time();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let delta_total = total.saturating_sub(prev.total).max(1);
    let taken = Instant::now();
    // Seconds since the previous snapshot.
    // Under a quarter second there is too little to divide by: show dashes, not a rate that is far too small.
    let dt = prev.at.map(|at| taken.duration_since(at).as_secs_f64()).filter(|dt| *dt >= 0.25);

    let mut processes = Vec::new();
    let mut per_pid = HashMap::new();
    let mut io_next = HashMap::new();
    let mut drm_next = HashMap::new();
    // Listening sockets, and which of them a readable process owns.
    let listeners = ports::read_listeners();
    let listener_at = ports::by_inode(&listeners);
    let own_netns = fs::read_link("/proc/self/ns/net").ok();
    let mut claimed = vec![false; listeners.len()];

    let entries = match fs::read_dir("/proc") {
        Ok(entries) => entries,
        Err(err) => {
            return (
                Sample::empty(format!("Could not read /proc: {err}")),
                SampleBook { total, per_pid, ..SampleBook::default() },
            );
        }
    };

    for entry in entries.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else {
            continue;
        };
        let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) else {
            continue;
        };
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok();
        let times = stat.as_deref().and_then(parse_stat_times);
        let ticks = times.map(|(utime, stime, _)| utime.saturating_add(stime)).unwrap_or(0);
        let start_ticks = times.map(|(_, _, start)| start);
        per_pid.insert(pid, ticks);
        let kernel = field(&status, "Kthread").is_some_and(|v| v == "1");

        // Disk: `/proc/<pid>/io` is readable for our own processes only.
        let io = if kernel { None } else { fs::read_to_string(format!("/proc/{pid}/io")).ok().and_then(|t| parse_io(&t)) };
        let mut disk = (None, None);
        if let (Some((read, written)), Some(start)) = (io, start_ticks) {
            io_next.insert(pid, (start, read, written));
            if let (Some((start0, read0, written0)), Some(dt)) = (prev.io.get(&pid), dt) {
                if *start0 == start {
                    disk = (Some(read.saturating_sub(*read0) as f64 / dt), Some(written.saturating_sub(*written0) as f64 / dt));
                }
            }
        }

        // GPU: the DRM clients this process holds, as a share of the busiest engine.
        let mut gpu = None;
        let mut owned_ports = None;
        let mut fd_count = None;
        // /proc/net describes our network namespace only. A process in another one (a container)
        // has sockets we cannot match, so its ports are "cannot tell", not "none".
        let other_netns = !kernel
            && match (&own_netns, fs::read_link(format!("/proc/{pid}/ns/net")).ok()) {
                (Some(ours), Some(theirs)) => *ours != theirs,
                _ => false,
            };
        if !kernel {
            if let Ok(survey) = fd_survey(pid) {
                let mut mine = Vec::new();
                for inode in &survey.sockets {
                    for &i in listener_at.get(inode).into_iter().flatten() {
                        claimed[i] = true;
                        mine.push(listeners[i].clone());
                    }
                }
                mine.sort_by(|a, b| (a.port, a.proto).cmp(&(b.port, b.proto)).then(a.addr.cmp(&b.addr)));
                // SO_REUSEPORT gives several sockets (several inodes) for one address.
                mine.dedup_by(|a, b| a.proto == b.proto && a.port == b.port && a.addr == b.addr);
                owned_ports = if other_netns { None } else { Some(mine) };
                fd_count = Some(survey.total);
                let clients = survey.drm;
                if !clients.is_empty() {
                    let now_clients: HashMap<ClientKey, DrmClient> = clients.into_iter().collect();
                    if let (Some(before), Some(dt)) = (prev.drm.get(&pid), dt) {
                        let usage = gpu_usage(before, &now_clients, dt * 1e9);
                        gpu = (usage.clients > 0 && !usage.engines.is_empty()).then_some(usage.busy_pct);
                    }
                    drm_next.insert(pid, now_clients);
                }
            }
        }
        let cpu_pct = match prev.per_pid.get(&pid) {
            Some(before) if prev.total > 0 => {
                let delta = ticks.saturating_sub(*before) as f32;
                delta / delta_total as f32 * 100.0 * cores as f32
            }
            _ => 0.0,
        };
        let extras = Extras {
            cpu_pct,
            lock_count: lock_counts.get(&pid).copied().unwrap_or(0),
            nice: stat.as_deref().and_then(parse_stat_nice),
            start_ticks,
            disk,
            gpu,
            ports: owned_ports,
            other_netns,
            rgid: gid(&status),
            cap_eff: cap_eff(&status),
            fd_count,
        };
        processes.push(process_from_status(pid, &status, users, extras, clock, booted, now));
    }

    processes.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()).then(a.pid.cmp(&b.pid)));

    let mut unowned: Vec<Listener> =
        listeners.iter().zip(&claimed).filter(|(_, seen)| !**seen).map(|(l, _)| l.clone()).collect();
    unowned.sort_by(|a, b| (a.port, a.proto).cmp(&(b.port, b.proto)).then(a.addr.cmp(&b.addr)));
    unowned.dedup();

    let uid = current_euid();
    let sample = Sample {
        processes,
        locks,
        unowned_listeners: unowned,
        self_user: users.get(&uid).cloned().unwrap_or_else(|| uid.to_string()),
        is_root: uid == 0,
        error: None,
    };
    (sample, SampleBook { total, per_pid, io: io_next, drm: drm_next, at: Some(taken) })
}

fn process_from_status(
    pid: i32,
    status: &str,
    users: &HashMap<u32, String>,
    extras: Extras,
    clock: u64,
    booted: Option<u64>,
    now: u64,
) -> ProcessInfo {
    let Extras { cpu_pct, lock_count, nice, start_ticks, disk, gpu, ports, other_netns, rgid, cap_eff, fd_count } = extras;
    let name = field(status, "Name").unwrap_or("?").to_string();
    let state_raw = field(status, "State").unwrap_or("?").to_string();
    let ppid = field(status, "PPid").and_then(|s| s.parse().ok()).unwrap_or(0);
    let (ruid, euid) = uids(status);
    let threads = field(status, "Threads").and_then(|s| s.parse().ok()).unwrap_or(1);
    let rss = field(status, "VmRSS").and_then(first_number).unwrap_or(0);
    let kernel = field(status, "Kthread").is_some_and(|v| v == "1");
    let cmdline = read_cmdline(pid);
    let display = display_name(&name, &cmdline, kernel);
    let started = match (booted, start_ticks) {
        (Some(booted), Some(start)) => Some(booted.saturating_add(start / clock.max(1))),
        _ => None,
    };
    let age = started.map(|at| format_age(now.saturating_sub(at))).unwrap_or_default();
    let kib = |key: &str| field(status, key).and_then(first_number).unwrap_or(0);
    ProcessInfo {
        pid,
        ppid,
        ruid,
        euid,
        user: users.get(&ruid).cloned().unwrap_or_else(|| ruid.to_string()),
        effective_user: users.get(&euid).cloned().unwrap_or_else(|| euid.to_string()),
        name: display,
        cmdline,
        state_code: state_raw.chars().next().unwrap_or('?'),
        state: state_word(&state_raw),
        threads,
        rss_kib: rss,
        cpu_pct,
        lock_count,
        kernel,
        age,
        vsize_kib: kib("VmSize"),
        shared_kib: kib("RssFile") + kib("RssShmem"),
        nice,
        started,
        disk_read_bps: disk.0,
        disk_write_bps: disk.1,
        gpu_pct: gpu,
        ports,
        other_netns,
        start_ticks,
        rgid,
        cap_eff,
        fd_count,
    }
}

pub fn read_process_files(pid: i32) -> ProcessFiles {
    let mut open = Vec::new();
    let mut error = None;
    match fs::read_dir(format!("/proc/{pid}/fd")) {
        Ok(dir) => {
            for entry in dir.flatten() {
                let Some(fd) = entry.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else {
                    continue;
                };
                let link_path = format!("/proc/{pid}/fd/{fd}");
                let Ok(target) = fs::read_link(&link_path) else { continue };
                let raw = target.to_string_lossy().into_owned();
                if raw.starts_with("socket:") || raw.starts_with("pipe:") || raw.starts_with("anon_inode:") {
                    continue;
                }
                let deleted = raw.ends_with(DELETED_SUFFIX);
                open.push(OpenFile {
                    fd,
                    access: read_access(pid, fd),
                    path: raw,
                    deleted,
                });
            }
            open.sort_by_key(|f| f.fd);
        }
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            error = Some("Open files are hidden. They belong to another user, or this system restricts /proc.".to_string());
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            error = Some("This process ended.".to_string());
        }
        Err(err) => error = Some(err.to_string()),
    }

    let service = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok().and_then(|t| parse_cgroup_unit(&t));
    ProcessFiles { pid, open, mapped: read_maps(pid), error, service }
}

/// Who is asking, for the advice under an answer.
pub fn asker() -> Asker {
    Asker { uid: current_euid(), pid: own_pid() }
}

/// A process with the service, container or app it runs in.
fn read_owner(pid: i32, users: &HashMap<u32, String>) -> Owner {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    let (user, process) = pid_label(pid, users);
    let unit = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok().and_then(|t| advice::unit_from_cgroup(&t));
    // A process that is gone reads as nobody's, never as root's.
    let uid = if status.is_empty() { u32::MAX } else { uids(&status).0 };
    let prompt = advice::is_shell(&process) && has_terminal(pid) && waits_for_commands(&fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default());
    Owner { pid, process, user, uid, kernel: field(&status, "Kthread").is_some_and(|v| v == "1"), prompt, unit }
}

/// The process has a controlling terminal (field 7 of `/proc/<pid>/stat`).
fn has_terminal(pid: i32) -> bool {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    stat.rsplit_once(')').and_then(|(_, rest)| rest.split_whitespace().nth(4)?.parse::<i64>().ok()).is_some_and(|tty| tty != 0)
}

/// A shell started without a script or a `-c` command.
fn waits_for_commands(cmdline: &[u8]) -> bool {
    let mut args = cmdline.split(|b| *b == 0).skip(1).filter(|a| !a.is_empty());
    while let Some(arg) = args.next() {
        match arg {
            b"--init-file" | b"--rcfile" => {
                args.next();
            }
            [b'-', b'-', ..] => {}
            [b'-', flags @ ..] if !flags.contains(&b'c') => {}
            _ => return false,
        }
    }
    true
}

/// The device of the filesystem that `path` is on, by the mount table of one process: the longest
/// mount point above the path, and of several on one point the last.
fn device_at(mountinfo: &str, path: &Path) -> Option<(u32, u32)> {
    let mut best: Option<(usize, (u32, u32))> = None;
    for line in mountinfo.lines() {
        let f: Vec<&str> = line.split_whitespace().take(5).collect();
        let [_, _, dev, _, point] = f[..] else { continue };
        let point = unescape_mount(point);
        let Some((Ok(major), Ok(minor))) = dev.split_once(':').map(|(a, b)| (a.parse(), b.parse())) else { continue };
        if path.starts_with(&point) && best.is_none_or(|(len, _)| point.len() >= len) {
            best = Some((point.len(), (major, minor)));
        }
    }
    best.map(|(_, dev)| dev)
}

/// Whether a path printed by a process means the same place here. A container or sandbox has its own
/// mount table: its `/data` can be another disk than ours.
struct SamePlace {
    /// Our table and theirs, only when they differ.
    tables: Option<(String, String)>,
}

impl SamePlace {
    fn of(pid: i32) -> Self {
        let space = |who: &str| fs::read_link(format!("/proc/{who}/ns/mnt")).ok();
        let tables = match (space("self"), space(&pid.to_string())) {
            (Some(ours), Some(theirs)) if ours != theirs => {
                let read = |who: &str| fs::read_to_string(format!("/proc/{who}/mountinfo")).unwrap_or_default();
                Some((read("self"), read(&pid.to_string())))
            }
            _ => None,
        };
        Self { tables }
    }

    fn holds(&self, raw: &str) -> bool {
        let path = Path::new(raw.trim_end_matches(DELETED_SUFFIX));
        self.tables.as_ref().is_none_or(|(ours, theirs)| device_at(ours, path).is_some_and(|dev| device_at(theirs, path) == Some(dev)))
    }
}

pub fn read_space_report(users: &HashMap<u32, String>) -> SpaceReport {
    space::read_space_report(asker(), |pid| read_owner(pid, users))
}

pub fn inspect_path(path: &Path, users: &HashMap<u32, String>) -> Result<FileReport, String> {
    inspect_path_except(path, users, &[])
}

/// This process and the `sudo` that started it: they leave with the answer, so they hold nothing.
pub fn own_command_pids() -> Vec<i32> {
    let mut out = vec![own_pid()];
    let mut at = own_pid();
    while let Ok(status) = fs::read_to_string(format!("/proc/{at}/status")) {
        let Some(parent) = field(&status, "PPid").and_then(|s| s.parse::<i32>().ok()).filter(|p| *p > 1) else { break };
        let name = fs::read_to_string(format!("/proc/{parent}/comm")).unwrap_or_default();
        if !matches!(name.trim(), "sudo" | "doas" | "pkexec") {
            break;
        }
        out.push(parent);
        at = parent;
    }
    out
}

pub fn inspect_path_except(path: &Path, users: &HashMap<u32, String>, leave_out: &[i32]) -> Result<FileReport, String> {
    let meta = fs::metadata(path).map_err(|err| unreadable_text(path, &err))?;
    let display = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let dev = meta.dev();
    let ino = meta.ino();
    // /proc/locks and /proc/<pid>/maps name a file by its superblock's device, which is not
    // the number stat() returns on btrfs. Locks are matched on the kernel's number.
    let mounts = MountDevs::read();
    let (major, minor) = mounts.kernel_dev(path, dev);
    let is_dir = meta.is_dir();
    let mount = if is_dir { mount_entry(&fs::read_to_string("/proc/self/mountinfo").unwrap_or_default(), &display) } else { None };
    let mut holders = Vec::new();
    let mut hidden = 0u32;
    let mut inodes = HashMap::from([((major, minor, ino), ())]);

    let entries = fs::read_dir("/proc").map_err(|err| format!("Could not read /proc: {err}"))?;
    for entry in entries.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else {
            continue;
        };
        if leave_out.contains(&pid) {
            continue;
        }
        match holders_for_pid(pid, (dev, (major, minor)), ino, is_dir, mount.is_some(), &display, users, &mounts) {
            Ok(hit) => {
                holders.extend(hit.holders);
                for key in hit.inodes {
                    inodes.insert(key, ());
                }
            }
            Err(ScanSkip::Hidden) => hidden += 1,
            Err(ScanSkip::Gone) => {}
        }
    }

    if let Ok(locks) = read_locks_file() {
        for lock in locks.into_iter().filter(|lock| inodes.contains_key(&(lock.major, lock.minor, lock.inode))) {
            let (user, process) = pid_label(lock.pid, users);
            let range = lock.range_label();
            holders.push(Holder {
                pid: lock.pid,
                user,
                process,
                kind: HoldKind::KernelLock {
                    kind: lock.kind,
                    mandatory: lock.mandatory,
                    mode: lock.mode,
                    range,
                },
            });
        }
    }

    holders.sort_by(|a, b| a.process.cmp(&b.process).then(a.pid.cmp(&b.pid)));
    let verdict = if mount.is_some() { explain_mount(&holders, hidden, mount.as_ref().map(|m| m.submounts.as_slice()).unwrap_or(&[])) } else { explain(is_dir, &holders, hidden) };
    let display = display.display().to_string();
    let checked = advice::Checked { path: &display, is_dir, submounts: mount.as_ref().map(|m| m.submounts.as_slice()), hidden };
    let steps = advice::report_steps(&checked, &holders, asker(), |h| read_owner(h.pid, users));
    Ok(FileReport {
        target: FileTarget { display, is_dir, mount },
        holders,
        hidden_processes: hidden,
        verdict,
        steps,
    })
}

enum ScanSkip {
    Hidden,
    Gone,
}

struct PidHits {
    holders: Vec<Holder>,
    inodes: Vec<(u32, u32, u64)>,
}

/// `target_dev` is the target's stat() device and the kernel's (major, minor) for the same file.
fn holders_for_pid(
    pid: i32,
    target_dev: (u64, (u32, u32)),
    ino: u64,
    is_dir: bool,
    is_mount: bool,
    dir_path: &Path,
    users: &HashMap<u32, String>,
    mounts: &MountDevs,
) -> Result<PidHits, ScanSkip> {
    let (dev, kernel_dev) = target_dev;
    let status = fs::read_to_string(format!("/proc/{pid}/status")).map_err(|_| ScanSkip::Gone)?;
    let (ruid, _) = uids(&status);
    let user = users.get(&ruid).cloned().unwrap_or_else(|| ruid.to_string());
    let kernel = field(&status, "Kthread").is_some_and(|v| v == "1");
    let process = display_name(field(&status, "Name").unwrap_or("?"), &read_cmdline(pid), kernel);
    let mut found = Vec::new();
    let mut inodes = Vec::new();
    let place = if is_dir { SamePlace::of(pid) } else { SamePlace { tables: None } };

    if !is_mount {
        // (A drive is checked by link text below: stat() could hang on a stuck mount.)
        if let Ok(meta) = fs::metadata(format!("/proc/{pid}/cwd")) {
            if meta.dev() == dev && meta.ino() == ino {
                found.push(holder(pid, &user, &process, HoldKind::WorkingDirectory));
            }
        }
    }
    if is_mount {
        // Unmounting is refused for a process anywhere inside the drive, not only at its top.
        if let Ok(cwd) = fs::read_link(format!("/proc/{pid}/cwd")) {
            if at_or_inside(&cwd.to_string_lossy(), dir_path) && place.holds(&cwd.to_string_lossy()) {
                found.push(holder(pid, &user, &process, HoldKind::WorkingDirectory));
            }
        }
        if let Ok(exe) = fs::read_link(format!("/proc/{pid}/exe")) {
            if at_or_inside(&exe.to_string_lossy(), dir_path) && place.holds(&exe.to_string_lossy()) {
                found.push(holder(pid, &user, &process, HoldKind::RunningExecutable));
            }
        }
        let already_running = found.iter().any(|h| matches!(h.kind, HoldKind::RunningExecutable));
        if let Some(mapped) = read_map_entries(pid).into_iter().find(|m| path_is_inside(&m.path, dir_path) && place.holds(&m.path)) {
            if !(already_running && mapped.perms.contains('x')) {
                found.push(holder(pid, &user, &process, HoldKind::Mapped { perms: mapped.perms }));
            }
        }
    }
    if !is_dir {
        if let Ok(meta) = fs::metadata(format!("/proc/{pid}/exe")) {
            if meta.dev() == dev && meta.ino() == ino {
                found.push(holder(pid, &user, &process, HoldKind::RunningExecutable));
            }
        }
    }

    match fs::read_dir(format!("/proc/{pid}/fd")) {
        Ok(dir) => {
            for entry in dir.flatten() {
                let Some(fd) = entry.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else {
                    continue;
                };
                let link_path = entry.path();
                if is_mount {
                    // No stat() here: on a hung network or FUSE mount it would block the scanner
                    // thread, and a busy drive is exactly when that happens. The link text is enough.
                    let raw = fs::read_link(&link_path).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
                    if at_or_inside(&raw, dir_path) && place.holds(&raw) {
                        let deleted = raw.ends_with(DELETED_SUFFIX);
                        found.push(holder(pid, &user, &process, HoldKind::Open { fd, access: read_access(pid, fd), deleted }));
                    }
                    continue;
                }
                let Ok(meta) = fs::metadata(&link_path) else { continue };
                let inode_hit = meta.dev() == dev && meta.ino() == ino;
                let raw = fs::read_link(&link_path).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
                let inside = is_dir && path_is_inside(&raw, dir_path) && place.holds(&raw);
                if !inode_hit && !inside {
                    continue;
                }
                // The target itself already has its kernel device; a file inside a dropped
                // folder may live on another mount, so it is looked up on its own.
                let (fd_major, fd_minor) = if inode_hit { kernel_dev } else { mounts.kernel_dev(&link_path, meta.dev()) };
                inodes.push((fd_major, fd_minor, meta.ino()));
                let deleted = raw.ends_with(DELETED_SUFFIX);
                found.push(holder(
                    pid,
                    &user,
                    &process,
                    HoldKind::Open { fd, access: read_access(pid, fd), deleted },
                ));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            // Kernel threads often hide their file descriptors. They are not
            // "another user", and kernel locks are still read from /proc/locks.
            if found.is_empty() && !kernel {
                return Err(ScanSkip::Hidden);
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Err(ScanSkip::Gone),
        Err(_) => {}
    }

    if !is_dir {
        let already_running = found.iter().any(|h| matches!(h.kind, HoldKind::RunningExecutable));
        for mapped in read_map_entries(pid) {
            let same_file = mapped.inode == ino && (mapped.major, mapped.minor) == kernel_dev;
            if same_file && mapped.perms.contains('x') && !already_running {
                found.push(holder(pid, &user, &process, HoldKind::Mapped { perms: mapped.perms }));
                break;
            }
        }
    }

    Ok(PidHits { holders: found, inodes })
}

/// Device numbers as the kernel prints them in /proc/locks and /proc/<pid>/maps: the
/// superblock's device of the mount a file is on. For most filesystems that is also what
/// stat() reports. btrfs reports a different, per-subvolume number from stat(), so the two
/// cannot be compared; the mount table, keyed by mount id, gives the right one.
struct MountDevs(HashMap<u64, (u32, u32)>);

impl MountDevs {
    fn read() -> Self {
        Self(fs::read_to_string("/proc/self/mountinfo").map(|t| parse_mountinfo(&t)).unwrap_or_default())
    }

    /// The kernel's device for the file at `path`. Falls back to the stat() number when the
    /// mount cannot be found (an old kernel, or a mount outside this namespace).
    fn kernel_dev(&self, path: &Path, stat_dev: u64) -> (u32, u32) {
        mount_id(path).and_then(|id| self.0.get(&id).copied()).unwrap_or_else(|| dev_parts(stat_dev))
    }
}

/// `/proc/self/mountinfo`: `id parent major:minor root mount-point options ... - fstype source ...`
fn parse_mountinfo(text: &str) -> HashMap<u64, (u32, u32)> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let (Some(id), Some(_parent), Some(dev)) = (parts.next(), parts.next(), parts.next()) else { continue };
        let (Some((major, minor)), Ok(id)) = (dev.split_once(':'), id.parse::<u64>()) else { continue };
        if let (Ok(major), Ok(minor)) = (major.parse(), minor.parse()) {
            out.insert(id, (major, minor));
        }
    }
    out
}

/// The filesystem mounted exactly at `path`, from `/proc/self/mountinfo`. Where several are
/// stacked on one mount point the last one is on top.
fn mount_entry(text: &str, path: &Path) -> Option<MountInfo> {
    let mut found = None;
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let Some(dash) = fields.iter().position(|f| *f == "-") else { continue };
        if fields.len() < dash + 3 || fields.len() < 5 {
            continue;
        }
        if Path::new(&unescape_mount(fields[4])) == path {
            found = Some(MountInfo { fstype: fields[dash + 1].to_string(), source: unescape_mount(fields[dash + 2]), submounts: Vec::new() });
        }
    }
    if let Some(info) = found.as_mut() {
        info.submounts = submounts_of(text, path);
    }
    found
}

/// Mount points strictly below `path`, in mountinfo order, without repeats.
fn submounts_of(text: &str, path: &Path) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let Some(point) = line.split_whitespace().nth(4) else { continue };
        let point = unescape_mount(point);
        if Path::new(&point).starts_with(path) && Path::new(&point) != path && !out.contains(&point) {
            out.push(point);
        }
    }
    out
}

/// mountinfo writes a space as `\040`, a tab as `\011`, a newline as `\012` and a backslash as `\134`.
pub fn unescape_mount(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() && bytes[i + 1..i + 4].iter().all(|b| (b'0'..=b'7').contains(b)) {
            let code = u32::from(bytes[i + 1] - b'0') * 64 + u32::from(bytes[i + 2] - b'0') * 8 + u32::from(bytes[i + 3] - b'0');
            out.push(u8::try_from(code).unwrap_or(b'?'));
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Mount id of the mount a path is on, as numbered in /proc/self/mountinfo (statx, Linux 5.8+).
fn mount_id(path: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut out: libc::statx = unsafe { std::mem::zeroed() };
    // STATX_MNT_ID is the id mountinfo prints. STATX_MNT_ID_UNIQUE is a different number.
    let rc = unsafe { libc::statx(libc::AT_FDCWD, c_path.as_ptr(), 0, libc::STATX_MNT_ID, &mut out) };
    if rc == 0 && out.stx_mask & libc::STATX_MNT_ID != 0 {
        Some(out.stx_mnt_id)
    } else {
        None
    }
}

fn holder(pid: i32, user: &str, process: &str, kind: HoldKind) -> Holder {
    Holder { pid, user: user.to_string(), process: process.to_string(), kind }
}

/// The path is the folder itself or something below it (what keeps a drive busy).
fn at_or_inside(raw: &str, dir: &Path) -> bool {
    Path::new(raw.trim_end_matches(DELETED_SUFFIX)).starts_with(dir)
}

fn path_is_inside(raw: &str, dir: &Path) -> bool {
    let cleaned = raw.trim_end_matches(DELETED_SUFFIX);
    let path = Path::new(cleaned);
    path.starts_with(dir) && path != dir
}

fn pid_label(pid: i32, users: &HashMap<u32, String>) -> (String, String) {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    if status.is_empty() {
        return ("?".into(), format!("pid {pid}"));
    }
    let (ruid, _) = uids(&status);
    let kernel = field(&status, "Kthread").is_some_and(|v| v == "1");
    let process = display_name(field(&status, "Name").unwrap_or("?"), &read_cmdline(pid), kernel);
    let user = users.get(&ruid).cloned().unwrap_or_else(|| ruid.to_string());
    (user, process)
}

/// The locks that are held. Lines for processes waiting behind a lock are left out.
pub fn parse_locks(text: &str) -> Vec<KernelLock> {
    parse_locks_all(text).into_iter().filter(|lock| !lock.blocked).collect()
}

/// Held locks and waiters (`blocked`), in file order.
pub fn parse_locks_all(text: &str) -> Vec<KernelLock> {
    text.lines().filter_map(parse_lock_line).collect()
}

fn parse_lock_line(line: &str) -> Option<KernelLock> {
    let mut parts = line.split_whitespace().peekable();
    let id = parts.next()?.trim_end_matches(':').parse().ok()?;
    // A process waiting behind lock `id` is printed as `id: -> POSIX ...`.
    let blocked = parts.next_if(|token| *token == "->").is_some();
    let kind = parts.next()?.to_string();
    let advisory = parts.next()?;
    let mode = parts.next()?.to_string();
    let pid = parts.next()?.parse().ok()?;
    let (major, minor, inode) = parse_dev_inode(parts.next()?)?;
    let start = parts.next()?.to_string();
    let end = parts.next()?.to_string();
    Some(KernelLock {
        id,
        kind,
        mandatory: advisory.eq_ignore_ascii_case("MANDATORY"),
        mode,
        pid,
        major,
        minor,
        inode,
        start,
        end,
        blocked,
    })
}

fn parse_dev_inode(token: &str) -> Option<(u32, u32, u64)> {
    let mut parts = token.split(':');
    let major = u32::from_str_radix(parts.next()?, 16).ok()?;
    let minor = u32::from_str_radix(parts.next()?, 16).ok()?;
    let inode = parts.next()?.parse().ok()?;
    if parts.next().is_some() { return None; }
    Some((major, minor, inode))
}

fn read_locks_file() -> io::Result<Vec<KernelLock>> {
    Ok(parse_locks(&fs::read_to_string("/proc/locks")?))
}

/// Every socket with its owner. The owner comes from `/proc/<pid>/fd` (`socket:[inode]`), which
/// is readable for your own processes (and for any process when running as root). Nothing is
/// looked up on the network: addresses stay numbers.
pub fn read_network_report() -> NetReport {
    let Some(sockets) = ports::read_sockets() else {
        return NetReport { rows: Vec::new(), error: Some("Could not read /proc/net, so no sockets can be listed.".to_string()) };
    };
    // SAFETY: geteuid has no preconditions and cannot fail.
    let me = unsafe { libc::geteuid() };
    let own_netns = fs::read_link("/proc/self/ns/net").ok();
    let wanted: std::collections::HashSet<u64> = sockets.iter().map(|s| s.inode).collect();
    let mut owner_of: HashMap<u64, i32> = HashMap::new();
    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else { continue };
            // A container's sockets are not in this namespace's tables.
            if own_netns.is_some() && fs::read_link(format!("/proc/{pid}/ns/net")).ok() != own_netns {
                continue;
            }
            let Ok(fds) = fs::read_dir(format!("/proc/{pid}/fd")) else { continue };
            for fd in fds.flatten() {
                let Ok(target) = fs::read_link(fd.path()) else { continue };
                if let Some(inode) = ports::socket_inode(&target.to_string_lossy()) {
                    if wanted.contains(&inode) {
                        owner_of.entry(inode).or_insert(pid);
                    }
                }
            }
        }
    }
    let mut names: HashMap<i32, String> = HashMap::new();
    let mut rows: Vec<NetRow> = sockets
        .into_iter()
        .map(|socket| {
            let owner = owner_of.get(&socket.inode).map(|pid| {
                let name = names.entry(*pid).or_insert_with(|| pid_label(*pid, &HashMap::new()).1).clone();
                (*pid, name)
            });
            let mine = socket.uid == me;
            let steps = match &owner {
                Some((pid, _)) if socket.is_listening() => port_steps(*pid, socket.local_port),
                _ => Vec::new(),
            };
            NetRow { socket, owner, mine, steps }
        })
        .collect();
    rows.sort_by_cached_key(|r| (std::cmp::Reverse(r.mine), r.owner.as_ref().map(|(_, n)| n.to_lowercase()).unwrap_or_else(|| "~".into()), r.socket.proto, r.socket.local_port, r.socket.inode));
    NetReport { rows, error: None }
}

/// How to free a port. The owner's user is given as a number: this list does not name accounts.
fn port_steps(pid: i32, port: u16) -> Vec<advice::Step> {
    let mut owner = read_owner(pid, &HashMap::new());
    if owner.uid == 0 {
        owner.user = "root".into();
    } else {
        owner.user = format!("uid {}", owner.user);
    }
    advice::port_steps(&owner, port, asker())
}

/// Who a lock belongs to, as far as it can be read.
struct LockWho {
    process: String,
    user: String,
    mine: bool,
}

/// Every held lock with its file and holder. A path is only known for a holder whose open
/// files are readable: your own processes, or any process when running as root.
pub fn read_locks_report(users: &HashMap<u32, String>) -> LocksReport {
    let text = match fs::read_to_string("/proc/locks") {
        Ok(text) => text,
        Err(err) => return LocksReport { rows: Vec::new(), error: Some(format!("Could not read /proc/locks: {err}")) },
    };
    let mounts = MountDevs::read();
    // SAFETY: geteuid has no preconditions and cannot fail.
    let me = unsafe { libc::geteuid() };
    let rows = build_lock_rows(
        &parse_locks_all(&text),
        |pid| lock_who(pid, users, me),
        |pid, wanted| fd_paths(pid, wanted, &mounts),
    );
    LocksReport { rows, error: None }
}

fn lock_who(pid: i32, users: &HashMap<u32, String>, me: u32) -> LockWho {
    let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) else {
        return LockWho { process: format!("pid {pid}"), user: "?".into(), mine: false };
    };
    let (ruid, _) = uids(&status);
    let kernel = field(&status, "Kthread").is_some_and(|v| v == "1");
    LockWho {
        process: display_name(field(&status, "Name").unwrap_or("?"), &read_cmdline(pid), kernel),
        user: users.get(&ruid).cloned().unwrap_or_else(|| ruid.to_string()),
        mine: ruid == me,
    }
}

type DevIno = (u32, u32, u64);

/// Paths of the open files of `pid` that are one of `wanted`. `None` when its files cannot be read.
fn fd_paths(pid: i32, wanted: &[DevIno], mounts: &MountDevs) -> Option<HashMap<DevIno, String>> {
    let dir = match fs::read_dir(format!("/proc/{pid}/fd")) {
        Ok(dir) => dir,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => return None,
        // Gone since the list was read.
        Err(_) => return Some(HashMap::new()),
    };
    let mut found = HashMap::new();
    for entry in dir.flatten() {
        if found.len() >= wanted.len() {
            break;
        }
        let Ok(target) = fs::read_link(entry.path()) else { continue };
        let text = target.to_string_lossy().into_owned();
        // Sockets, pipes and anonymous inodes read `socket:[..]` and the like.
        if !text.starts_with('/') {
            continue;
        }
        // The file itself is never touched: stat() on a dead network or FUSE mount would hang the
        // scanner. fdinfo is the kernel's own record: the mount id and the inode of the open file.
        let Ok(info) = fs::read_to_string(format!("/proc/{pid}/fdinfo/{}", entry.file_name().to_string_lossy())) else { continue };
        let Some((mnt_id, ino)) = parse_fdinfo(&info) else { continue };
        let Some(&(major, minor)) = mounts.0.get(&mnt_id) else { continue };
        let key = (major, minor, ino);
        if wanted.contains(&key) {
            found.entry(key).or_insert(text);
        }
    }
    Some(found)
}

/// `/proc/<pid>/fdinfo/<fd>`: the mount id and inode of the open file (`mnt_id:` and `ino:`).
pub fn parse_fdinfo(text: &str) -> Option<(u64, u64)> {
    let value = |key: &str| text.lines().find_map(|line| line.strip_prefix(key)).and_then(|v| v.trim().parse::<u64>().ok());
    Some((value("mnt_id:")?, value("ino:")?))
}

/// Turns the kernel's lock list into rows. `who` names a pid; `paths` looks up the files of a
/// pid (`None` = unreadable). Held locks come first for your own processes, then by file.
fn build_lock_rows(
    locks: &[KernelLock],
    mut who: impl FnMut(i32) -> LockWho,
    mut paths: impl FnMut(i32, &[DevIno]) -> Option<HashMap<DevIno, String>>,
) -> Vec<LockRow> {
    let mut waiters: HashMap<u64, Vec<(i32, String)>> = HashMap::new();
    for lock in locks.iter().filter(|l| l.blocked) {
        let name = if lock.pid > 0 { who(lock.pid).process } else { "an open file handle".to_string() };
        waiters.entry(lock.id).or_default().push((lock.pid, name));
    }
    let held: Vec<&KernelLock> = locks.iter().filter(|l| !l.blocked).collect();
    // One look at each holder's files, however many locks it has.
    let mut by_pid: Vec<(i32, Vec<DevIno>)> = Vec::new();
    for lock in &held {
        let key = (lock.major, lock.minor, lock.inode);
        match by_pid.iter_mut().find(|(pid, _)| *pid == lock.pid) {
            Some((_, wanted)) if !wanted.contains(&key) => wanted.push(key),
            Some(_) => {}
            None => by_pid.push((lock.pid, vec![key])),
        }
    }
    let mut found: HashMap<i32, Option<HashMap<DevIno, String>>> = HashMap::new();
    let mut people: HashMap<i32, LockWho> = HashMap::new();
    for (pid, wanted) in &by_pid {
        if *pid > 0 {
            found.insert(*pid, paths(*pid, wanted));
            people.insert(*pid, who(*pid));
        }
    }
    let mut rows: Vec<LockRow> = held
        .iter()
        .map(|lock| {
            let key = (lock.major, lock.minor, lock.inode);
            let (process, user, mine) = match people.get(&lock.pid) {
                Some(w) => (w.process.clone(), w.user.clone(), w.mine),
                None => ("an open file handle".to_string(), "—".to_string(), false),
            };
            let path = match found.get(&lock.pid) {
                // Your own protected process (ssh-agent, a sandboxed helper) is not "another user".
                Some(None) if mine => LockPath::NotFound,
                Some(None) => LockPath::Hidden,
                Some(Some(map)) => map.get(&key).cloned().map_or(LockPath::NotFound, LockPath::Known),
                None => LockPath::NotFound,
            };
            LockRow {
                path,
                major: lock.major,
                minor: lock.minor,
                inode: lock.inode,
                pid: lock.pid,
                process,
                user,
                mine,
                kind: lock.kind.clone(),
                mandatory: lock.mandatory,
                mode: lock.mode.clone(),
                range: lock.range_label(),
                waiters: waiters.get(&lock.id).cloned().unwrap_or_default(),
                dup: 0,
            }
        })
        .collect();
    // Twins (two read locks on one file by one holder) must stay distinguishable for the selection.
    let mut seen: HashMap<LockKey, u32> = HashMap::new();
    for row in &mut rows {
        let count = seen.entry(row.key()).or_default();
        row.dup = *count;
        *count += 1;
    }
    rows.sort_by(|a, b| {
        let name = |r: &LockRow| match &r.path {
            LockPath::Known(p) => (0, p.to_lowercase()),
            _ => (1, String::new()),
        };
        b.mine.cmp(&a.mine).then_with(|| name(a).cmp(&name(b))).then((a.major, a.minor, a.inode, a.pid).cmp(&(b.major, b.minor, b.inode, b.pid)))
    });
    rows
}

/// Why a path could not be checked. A missing name gets a nearby file in the same folder when
/// there is exactly one that is close (a typo, or the wrong case).
fn unreadable_text(path: &Path, err: &io::Error) -> String {
    if err.kind() != io::ErrorKind::NotFound {
        return format!("Could not read {}: {err}", path.display());
    }
    match suggest_sibling(path) {
        Some(name) => format!("No such file or folder: {} · did you mean {name}?", path.display()),
        None => format!("No such file or folder: {}", path.display()),
    }
}

/// The single entry of `path`'s folder whose name differs from the last part of `path` only by
/// case or by one letter. `None` when there is no such entry, or more than one.
fn suggest_sibling(path: &Path) -> Option<String> {
    let wanted = path.file_name()?.to_str()?.to_string();
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let mut close = Vec::new();
    for (seen, entry) in fs::read_dir(dir).ok()?.flatten().enumerate() {
        // A huge folder: no guess rather than a guess from part of it.
        if seen >= 5000 {
            return None;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name != wanted && near_name(&wanted, &name) {
            close.push(name);
        }
    }
    if close.len() == 1 { close.pop() } else { None }
}

/// Same name ignoring case, or one letter added, removed, changed, or two neighbours swapped.
/// Short names are not guessed at.
fn near_name(a: &str, b: &str) -> bool {
    let (a, b): (Vec<char>, Vec<char>) = (a.to_lowercase().chars().collect(), b.to_lowercase().chars().collect());
    if a.len() < 4 || b.len() < 4 {
        return false;
    }
    if a == b {
        return true;
    }
    match a.len().cmp(&b.len()) {
        std::cmp::Ordering::Equal => {
            let diff: Vec<usize> = (0..a.len()).filter(|i| a[*i] != b[*i]).collect();
            // report1 and report2 are different files, not a typo of each other.
            (diff.len() == 1 && !(a[diff[0]].is_ascii_digit() && b[diff[0]].is_ascii_digit())) || (diff.len() == 2 && diff[1] == diff[0] + 1 && a[diff[0]] == b[diff[1]] && a[diff[1]] == b[diff[0]])
        }
        std::cmp::Ordering::Less => b.len() - a.len() == 1 && (0..b.len()).any(|skip| b.iter().enumerate().filter(|(i, _)| *i != skip).map(|(_, c)| c).eq(a.iter())),
        std::cmp::Ordering::Greater => a.len() - b.len() == 1 && (0..a.len()).any(|skip| a.iter().enumerate().filter(|(i, _)| *i != skip).map(|(_, c)| c).eq(b.iter())),
    }
}

pub fn dev_parts(dev: u64) -> (u32, u32) {
    (libc::major(dev), libc::minor(dev))
}

struct MapEntry {
    path: String,
    perms: String,
    major: u32,
    minor: u32,
    inode: u64,
}

fn read_maps(pid: i32) -> Vec<MappedFile> {
    let mut mapped: Vec<_> = read_map_entries(pid)
        .into_iter()
        .map(|entry| MappedFile { path: entry.path, perms: entry.perms })
        .collect();
    mapped.sort_by(|a, b| a.path.cmp(&b.path));
    mapped
}

fn read_map_entries(pid: i32) -> Vec<MapEntry> {
    let Ok(text) = fs::read_to_string(format!("/proc/{pid}/maps")) else {
        return Vec::new();
    };
    let mut seen: HashMap<String, MapEntry> = HashMap::new();
    for line in text.lines() {
        let Some(mapped) = parse_map_line(line) else { continue };
        seen.entry(mapped.path.clone())
            .and_modify(|current| {
                if mapped.perms.contains('x') {
                    current.perms = mapped.perms.clone();
                }
            })
            .or_insert(mapped);
    }
    seen.into_values().collect()
}

fn parse_map_line(line: &str) -> Option<MapEntry> {
    let mut parts = line.split_whitespace();
    let _range = parts.next()?;
    let perms = parts.next()?.to_string();
    let _offset = parts.next()?;
    let (major, minor) = parse_dev_inode_dev(parts.next()?)?;
    let inode: u64 = parts.next()?.parse().ok()?;
    if inode == 0 {
        return None;
    }
    let path = parts.collect::<Vec<_>>().join(" ");
    if path.is_empty() {
        return None;
    }
    Some(MapEntry { path, perms, major, minor, inode })
}

fn parse_dev_inode_dev(token: &str) -> Option<(u32, u32)> {
    let mut parts = token.split(':');
    let major = u32::from_str_radix(parts.next()?, 16).ok()?;
    let minor = u32::from_str_radix(parts.next()?, 16).ok()?;
    Some((major, minor))
}

fn read_access(pid: i32, fd: i32) -> Access {
    let Ok(text) = fs::read_to_string(format!("/proc/{pid}/fdinfo/{fd}")) else {
        return Access::Unknown;
    };
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("flags:") else { continue };
        let Ok(flags) = u64::from_str_radix(rest.trim(), 8) else { continue };
        return match flags & 0o3 {
            0 => Access::Read,
            1 => Access::Write,
            2 => Access::ReadWrite,
            _ => Access::Unknown,
        };
    }
    Access::Unknown
}

fn read_cmdline(pid: i32) -> String {
    let Ok(mut file) = File::open(format!("/proc/{pid}/cmdline")) else {
        return String::new();
    };
    let mut bytes = Vec::new();
    if file.read_to_end(&mut bytes).is_err() {
        return String::new();
    }
    bytes
        .split(|b| *b == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

fn display_name(status_name: &str, cmdline: &str, kernel: bool) -> String {
    if kernel || cmdline.is_empty() {
        return format!("[{status_name}]");
    }
    let argv0 = cmdline.split_whitespace().next().unwrap_or(status_name);
    Path::new(argv0)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| status_name.to_string())
}

fn field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let prefix = format!("{key}:");
    text.lines().find_map(|line| line.strip_prefix(&prefix).map(str::trim))
}

fn uids(status: &str) -> (u32, u32) {
    let Some(raw) = field(status, "Uid") else { return (0, 0) };
    let mut nums = raw.split_whitespace().filter_map(|s| s.parse().ok());
    let real = nums.next().unwrap_or(0);
    let effective = nums.next().unwrap_or(real);
    (real, effective)
}

fn gid(status: &str) -> u32 {
    field(status, "Gid").and_then(|v| v.split_whitespace().next()).and_then(|s| s.parse().ok()).unwrap_or(0)
}

/// CapEff is a hexadecimal mask; a line that is missing or unreadable gives no capabilities.
fn cap_eff(status: &str) -> u64 {
    field(status, "CapEff").and_then(|v| u64::from_str_radix(v.trim(), 16).ok()).unwrap_or(0)
}

/// What the Users view needs beyond the process list. Reads only /proc, /etc/group, /run/utmp
/// and /var/log/lastlog.
fn read_users_report(query: &UsersQuery) -> UsersReport {
    let mut report = UsersReport::default();
    for pid in &query.pids {
        let read = |name: &str| fs::read_to_string(format!("/proc/{pid}/{name}")).ok().and_then(|t| t.trim().parse::<u32>().ok());
        if let (Some(uid), Some(id)) = (read("loginuid"), read("sessionid")) {
            if uid != users::NO_LOGIN {
                report.session_of.insert(*pid, (uid, id));
            }
        }
    }
    report.utmp = users::read_utmp_file();
    report.groups = users::read_group_file();
    report.lastlog_present = users::lastlog_has_records();
    for uid in &query.uids {
        report.lastlog.insert(*uid, users::read_lastlog(*uid));
    }
    for pid in &query.fd_pids {
        if let Some(limit) = fs::read_to_string(format!("/proc/{pid}/limits")).ok().and_then(|t| users::parse_limit(&t, "Max open files")) {
            report.nofile_soft.insert(*pid, limit);
        }
    }
    for (uid, pid) in &query.nproc_probe {
        if let Some(limit) = fs::read_to_string(format!("/proc/{pid}/limits")).ok().and_then(|t| users::parse_limit(&t, "Max processes")) {
            report.nproc_soft.insert(*uid, limit);
        }
    }
    report.files_allocated = fs::read_to_string("/proc/sys/fs/file-nr").ok().and_then(|t| users::parse_file_nr(&t));
    report.pid_max = fs::read_to_string("/proc/sys/kernel/pid_max").ok().and_then(|t| t.trim().parse().ok());
    report
}

fn first_number(text: &str) -> Option<u64> {
    text.split_whitespace().next().and_then(|s| s.parse().ok())
}

fn state_word(raw: &str) -> String {
    raw.split_whitespace().nth(1).unwrap_or("unknown").trim_matches(|c| c == '(' || c == ')').to_string()
}

/// CPU and start ticks from `/proc/pid/stat`, ignoring spaces inside `(comm)`.
pub fn parse_stat_times(stat: &str) -> Option<(u64, u64, u64)> {
    let end = stat.rfind(')')?;
    let rest = stat.get(end + 1..)?.trim();
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // After "(comm)": utime, stime, and starttime are fields 11, 12, and 19.
    let utime = fields.get(11)?.parse().ok()?;
    let stime = fields.get(12)?.parse().ok()?;
    let start = fields.get(19)?.parse().ok()?;
    Some((utime, stime, start))
}

/// The innermost systemd unit in the cgroup path of a unified-hierarchy line
/// (`0::/user.slice/.../app-x.scope/1234`). Sub-groups some programs make inside their unit
/// (Firefox names them by pid) are skipped. None in the root cgroup or without cgroup v2.
pub fn parse_cgroup_unit(text: &str) -> Option<String> {
    const UNIT_SUFFIXES: [&str; 6] = [".service", ".scope", ".slice", ".socket", ".mount", ".timer"];
    let path = text.lines().find_map(|l| l.strip_prefix("0::"))?;
    let unit = path.trim().rsplit('/').find(|part| UNIT_SUFFIXES.iter().any(|s| part.ends_with(s)))?;
    Some(unit.to_string())
}

/// Niceness from `/proc/<pid>/stat` (field 19, after the `(comm)` part).
pub fn parse_stat_nice(stat: &str) -> Option<i32> {
    let end = stat.rfind(')')?;
    stat.get(end + 1..)?.split_whitespace().nth(16)?.parse().ok()
}

/// Bytes the process caused to be read from and written to storage (`read_bytes`, `write_bytes`
/// in `/proc/<pid>/io`). Page-cache hits are not counted, which is what a disk meter wants.
pub fn parse_io(text: &str) -> Option<(u64, u64)> {
    let mut read = None;
    let mut written = None;
    for line in text.lines() {
        match line.split_once(':') {
            Some(("read_bytes", v)) => read = v.trim().parse().ok(),
            Some(("write_bytes", v)) => written = v.trim().parse().ok(),
            _ => {}
        }
    }
    Some((read?, written?))
}

fn read_cpu_total() -> u64 {
    let Ok(text) = fs::read_to_string("/proc/stat") else { return 0 };
    let Some(line) = text.lines().find(|l| l.starts_with("cpu ")) else { return 0 };
    line.split_whitespace().skip(1).filter_map(|n| n.parse::<u64>().ok()).sum()
}

fn read_cpu_cores() -> u32 {
    let Ok(text) = fs::read_to_string("/proc/stat") else { return 1 };
    text.lines().filter(|l| l.starts_with("cpu") && l.as_bytes().get(3).is_some_and(|b| b.is_ascii_digit())).count() as u32
}

fn boot_time() -> Option<u64> {
    let text = fs::read_to_string("/proc/stat").ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("btime ") {
            return rest.trim().parse().ok();
        }
    }
    None
}

fn clock_ticks() -> u64 {
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if ticks > 0 { ticks as u64 } else { 100 }
}

fn current_euid() -> u32 {
    // Cached: the end rules are asked for every row of a long list on every frame.
    static EUID: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *EUID.get_or_init(|| unsafe { libc::geteuid() })
}

pub fn load_users() -> HashMap<u32, String> {
    let mut users = HashMap::new();
    let Ok(text) = fs::read_to_string("/etc/passwd") else { return users };
    for line in text.lines() {
        let mut parts = line.split(':');
        let Some(name) = parts.next() else { continue };
        let _password = parts.next();
        let Some(uid) = parts.next().and_then(|s| s.parse().ok()) else { continue };
        if !name.is_empty() {
            users.insert(uid, name.to_string());
        }
    }
    users
}

fn own_pid() -> i32 {
    static PID: std::sync::OnceLock<i32> = std::sync::OnceLock::new();
    *PID.get_or_init(|| std::process::id() as i32)
}

/// Why this process may not be ended from here, or None. One rule for the End button, for the
/// checkboxes and for ending several together, so they can never disagree.
pub fn end_refusal(pid: i32, owner: u32, kernel: bool) -> Option<&'static str> {
    if pid <= 1 {
        return Some("That process cannot be ended from here.");
    }
    if pid == own_pid() {
        return Some("Lockscope will not end itself.");
    }
    if kernel {
        return Some("Kernel threads cannot be ended.");
    }
    let euid = current_euid();
    if euid != 0 && owner != euid {
        return Some("You can only end processes you own.");
    }
    None
}

pub fn stop_process(pid: i32, owner: u32) -> Result<(), String> {
    // Kernel threads are filtered by the caller of the batch path; the single End never offered them.
    if let Some(why) = end_refusal(pid, owner, false) {
        return Err(why.into());
    }
    let rc = unsafe { libc::kill(pid, libc::SIGTERM) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error().to_string())
    }
}

/// What happened to one process of a batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EndOutcome {
    /// SIGTERM was sent: the process was asked to quit.
    Asked,
    /// The process had already exited.
    Gone,
    /// The pid now belongs to a different (later started) process than the one that was marked.
    /// Nothing was sent.
    Reused,
    /// The rules forbid ending it (not yours, kernel thread, Lockscope itself). Nothing was sent.
    Refused(String),
    /// The kernel refused the signal.
    Failed(String),
}

/// Start time of a process in clock ticks since boot; None when it no longer exists.
pub fn process_start_ticks(pid: i32) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_stat_times(&stat).map(|(_, _, start)| start)
}

/// Ask one marked process to quit (SIGTERM, never anything stronger). `started` is the start time seen
/// when the row was marked: if the pid has been handed to a newer process since, nothing is sent.
pub fn end_marked(pid: i32, owner: u32, kernel: bool, started: Option<u64>) -> EndOutcome {
    if let Some(why) = end_refusal(pid, owner, kernel) {
        return EndOutcome::Refused(why.into());
    }
    // Without the start time seen when it was marked, a reused pid could not be told apart.
    let Some(started) = started else {
        return EndOutcome::Refused("Its start time was not known, so it cannot be told apart from a later process with the same pid.".into());
    };
    match process_start_ticks(pid) {
        None => return EndOutcome::Gone,
        Some(now) if started != now => return EndOutcome::Reused,
        Some(_) => {}
    }
    if unsafe { libc::kill(pid, libc::SIGTERM) } == 0 {
        return EndOutcome::Asked;
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ESRCH) {
        EndOutcome::Gone
    } else {
        EndOutcome::Failed(err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::io::AsRawFd;

    use super::*;
    use crate::model::format_range;

    #[test]
    fn a_path_in_a_container_counts_only_when_it_is_the_same_disk() {
        let ours = "1 0 0:30 / / rw - btrfs /dev/a rw\n2 1 8:1 / /data rw - ext4 /dev/b rw\n";
        let same = "9 0 0:99 / / rw - overlay o rw\n8 9 8:1 / /data rw - ext4 /dev/b rw\n";
        let own = "9 0 0:99 / / rw - overlay o rw\n8 9 0:77 / /data rw - tmpfs t rw\n";
        let at = |theirs: &str| SamePlace { tables: Some((ours.into(), theirs.into())) };
        assert!(at(same).holds("/data/x (deleted)") && !at(own).holds("/data/x"));
        assert!(!at(same).holds("/etc/hosts") && !at("").holds("/data/x"));
        assert!(SamePlace { tables: None }.holds("/anything"));
        assert_eq!(device_at("1 0 8:1 / /data rw\n2 0 8:2 / /data rw\n", Path::new("/data/a")), Some((8, 2)), "the last mount is on top");
        assert_eq!(device_at(ours, Path::new("/database")), Some((0, 30)), "a longer name is not inside");
    }

    #[test]
    fn a_shell_with_a_script_or_a_command_is_not_waiting_for_input() {
        for yes in [&b"-bash\0"[..], b"bash\0--login\0-i\0", b"/bin/bash\0--init-file\0/x/shell.sh\0"] {
            assert!(waits_for_commands(yes));
        }
        for no in [&b"bash\0backup.sh\0"[..], b"sh\0-c\0make\0", b"bash\0-lc\0make\0"] {
            assert!(!waits_for_commands(no));
        }
    }

    #[test]
    fn a_process_waiting_behind_a_lock_is_marked_and_kept_out_of_the_held_list() {
        let text = "\
1: POSIX  ADVISORY  WRITE 31877 fd:01:5130 0 EOF
1: -> POSIX  ADVISORY  WRITE 4000 fd:01:5130 0 EOF
1:  -> FLOCK  ADVISORY  READ 4001 fd:01:5130 0 EOF
2: FLOCK  ADVISORY  WRITE 2144 00:19:77 0 EOF
";
        let all = parse_locks_all(text);
        assert_eq!(all.len(), 4);
        assert_eq!(all.iter().filter(|l| l.blocked).map(|l| l.pid).collect::<Vec<_>>(), vec![4000, 4001]);
        assert_eq!(all[1].kind, "POSIX", "the arrow is not the lock type");
        assert_eq!(all[1].mode, "WRITE");
        let held = parse_locks(text);
        assert_eq!(held.iter().map(|l| l.pid).collect::<Vec<_>>(), vec![31877, 2144], "counts and verdicts see held locks only");
    }

    fn who(pid: i32) -> LockWho {
        match pid {
            10 => LockWho { process: "soffice.bin".into(), user: "me".into(), mine: true },
            11 => LockWho { process: "firefox".into(), user: "me".into(), mine: true },
            20 => LockWho { process: "dnf5daemon".into(), user: "root".into(), mine: false },
            _ => LockWho { process: format!("pid {pid}"), user: "?".into(), mine: false },
        }
    }

    #[test]
    fn lock_rows_carry_the_path_the_holder_and_who_is_waiting() {
        let text = "\
1: POSIX  ADVISORY  WRITE 10 fd:01:100 0 EOF
1: -> POSIX  ADVISORY  WRITE 11 fd:01:100 0 EOF
2: FLOCK  ADVISORY  WRITE 20 fd:01:200 0 EOF
3: POSIX  ADVISORY  READ 11 fd:01:50 10 19
4: OFDLCK ADVISORY  WRITE -1 fd:01:300 0 EOF
";
        let mut asked: Vec<i32> = Vec::new();
        let rows = build_lock_rows(&parse_locks_all(text), who, |pid, wanted| {
            asked.push(pid);
            match pid {
                10 => Some(HashMap::from([((0xfd, 1, 100), "/home/me/Documents/report.ods".to_string())])),
                11 => Some(HashMap::from([((0xfd, 1, 50), "/home/me/.config/dconf/user".to_string())])),
                _ => {
                    assert_eq!(wanted.len(), 1);
                    None
                }
            }
        });
        assert_eq!(rows.len(), 4, "the waiter is not a row of its own");
        asked.sort();
        assert_eq!(asked, vec![10, 11, 20], "each holder's files are read once, and no pid is invented for -1");
        // Your own locks first, by file name; then the others.
        let order: Vec<i32> = rows.iter().map(|r| r.pid).collect();
        assert_eq!(order, vec![11, 10, 20, -1]);
        let report = &rows[1];
        assert_eq!(report.path, LockPath::Known("/home/me/Documents/report.ods".into()));
        assert_eq!(report.process, "soffice.bin");
        assert_eq!(report.waiters, vec![(11, "firefox".to_string())]);
        assert_eq!(rows[0].range, "bytes 10–19");
        assert_eq!(rows[2].path, LockPath::Hidden, "another user's process: unreadable");
        assert!(!rows[2].mine);
        assert_eq!(rows[3].path, LockPath::NotFound);
        assert_eq!(rows[3].user, "—");
        assert_eq!(rows[3].process, "an open file handle");
        assert_eq!(rows[2].device_label(), "device 253:1 · inode 200");
        assert_eq!(report.lock_label(), "write · POSIX");
    }

    #[test]
    fn a_readable_holder_with_no_matching_open_file_is_path_unknown_not_hidden() {
        let locks = parse_locks_all("1: FLOCK  ADVISORY  WRITE 10 fd:01:100 0 EOF\n");
        let rows = build_lock_rows(&locks, who, |_, _| Some(HashMap::new()));
        assert_eq!(rows[0].path, LockPath::NotFound);
    }

    #[test]
    fn a_file_check_is_answered_by_id_and_too_many_waiting_ones_are_refused_plainly() {
        use std::sync::atomic::Ordering;
        let (tx, rx) = std::sync::mpsc::channel();
        spawn_inspect(7, vec![PathBuf::from("/proc/self")], HashMap::new(), tx.clone());
        match rx.recv_timeout(Duration::from_secs(10)) {
            Ok(Update::Inspect(7, results)) => assert_eq!(results.len(), 1),
            other => panic!("{other:?}"),
        }
        // Pretend four checks are stuck on a dead drive: the fifth is refused at once, and the count stays honest.
        let was = CHECKS_WAITING.swap(MAX_CHECKS_WAITING, Ordering::SeqCst);
        spawn_inspect(8, vec![PathBuf::from("/proc/self")], HashMap::new(), tx);
        CHECKS_WAITING.store(was, Ordering::SeqCst);
        match rx.recv_timeout(Duration::from_secs(10)) {
            Ok(Update::Inspect(8, results)) => assert!(matches!(&results[0], Err(m) if m.contains("still waiting on a drive")), "{results:?}"),
            other => panic!("{other:?}"),
        }
    }

    /// Timing probe on the real machine. Run: cargo test --release scan_cost -- --ignored --nocapture
    #[test]
    #[ignore]
    fn scan_cost_of_the_locks_report_and_a_snapshot() {
        let users = load_users();
        let start = Instant::now();
        let report = read_locks_report(&users);
        eprintln!("locks report: {:?} for {} rows", start.elapsed(), report.rows.len());
        let start = Instant::now();
        let (sample, _) = take_sample(&SampleBook::default(), &users);
        eprintln!("snapshot: {:?} for {} processes", start.elapsed(), sample.processes.len());
        let start = Instant::now();
        let net = read_network_report();
        eprintln!("network report: {:?} for {} sockets", start.elapsed(), net.rows.len());
        let running: Vec<&ProcessInfo> = sample.processes.iter().filter(|p| !p.kernel).collect();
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
        let start = Instant::now();
        let users_report = read_users_report(&query);
        eprintln!("users report: {:?} for {} processes ({} limits read)", start.elapsed(), query.pids.len(), users_report.nofile_soft.len());
    }

    #[test]
    fn a_report_of_this_machine_lists_a_lock_taken_by_this_test() {
        // Once on tmpfs and once in the working folder, which is on btrfs on the development machine.
        for dir in [std::env::temp_dir(), std::env::current_dir().unwrap()] {
            report_lists_a_lock_in(&dir);
        }
    }

    fn report_lists_a_lock_in(dir: &Path) {
        let file = dir.join(format!(".pv-lock-report-{}", std::process::id()));
        let handle = File::create(&file).unwrap();
        assert_eq!(unsafe { libc::flock(handle.as_raw_fd(), libc::LOCK_EX) }, 0);
        let report = read_locks_report(&HashMap::new());
        let me = std::process::id() as i32;
        let row = report.rows.iter().find(|r| r.pid == me && r.kind == "FLOCK" && r.path == LockPath::Known(fs::canonicalize(&file).unwrap().to_string_lossy().into_owned()));
        let _ = fs::remove_file(&file);
        let row = row.expect("this process's lock is in the list with its path");
        assert!(row.mine);
        assert_eq!(row.mode, "WRITE");
    }

    #[test]
    fn a_missing_file_gets_a_hint_only_when_exactly_one_name_is_close() {
        let dir = std::env::temp_dir().join(format!("pv-suggest-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("report.ods"), "x").unwrap();
        fs::write(dir.join("budget.ods"), "x").unwrap();
        let err = |name: &str| inspect_path(&dir.join(name), &HashMap::new()).unwrap_err();
        assert!(err("reprot.ods").ends_with("· did you mean report.ods?"), "{}", err("reprot.ods"));
        assert!(err("Report.ods").contains("did you mean report.ods?"), "case only");
        assert!(err("report.od").contains("did you mean report.ods?"), "one letter short");
        assert!(!err("zzzzzzzz.ods").contains("did you mean"));
        assert!(err("zzzzzzzz.ods").starts_with("No such file or folder: "));
        // Two near names: no guess.
        fs::write(dir.join("report.odt"), "x").unwrap();
        assert!(!err("report.odx").contains("did you mean"), "{}", err("report.odx"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fdinfo_gives_the_mount_and_inode_without_touching_the_file() {
        let text = "pos:\t0\nflags:\t0100002\nmnt_id:\t42\nino:\t5130\nlock:\t1: FLOCK  ADVISORY  WRITE 31877 fd:01:5130 0 EOF\n";
        assert_eq!(parse_fdinfo(text), Some((42, 5130)));
        assert_eq!(parse_fdinfo("pos:\t0\nflags:\t0\n"), None, "an old kernel without ino: is skipped, not guessed");
        assert_eq!(parse_fdinfo("mnt_id:\tx\nino:\t1\n"), None);
    }

    #[test]
    fn twin_locks_and_odd_holders_stay_distinguishable_and_honestly_labelled() {
        let text = "\
1: POSIX  ADVISORY  READ 10 fd:01:100 0 EOF
2: POSIX  ADVISORY  READ 10 fd:01:100 0 EOF
3: OFDLCK ADVISORY  WRITE -1 fd:01:300 0 EOF
3: -> OFDLCK ADVISORY  WRITE -1 fd:01:300 0 EOF
4: FLOCK  ADVISORY  WRITE 30 fd:01:400 0 EOF
";
        let rows = build_lock_rows(&parse_locks_all(text), |pid| LockWho { process: format!("p{pid}"), user: "me".into(), mine: pid != 20 }, |pid, _| if pid == 30 { None } else { Some(HashMap::new()) });
        let keys: Vec<_> = rows.iter().map(|r| r.key()).collect();
        let mut unique = keys.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), keys.len(), "no two rows share a key");
        assert_eq!(rows.iter().filter(|r| r.pid == 10).map(|r| r.dup).collect::<Vec<_>>(), vec![0, 1]);
        let ofd = rows.iter().find(|r| r.pid == -1).unwrap();
        assert_eq!(ofd.waiters, vec![(-1, "an open file handle".to_string())], "no \"pid -1\" shown");
        let protected = rows.iter().find(|r| r.pid == 30).unwrap();
        assert_eq!(protected.path, LockPath::NotFound, "your own unreadable process is not another user's");
    }

    #[test]
    fn a_deleted_file_is_shown_but_not_offered_for_a_check() {
        let mut row = build_lock_rows(&parse_locks_all("1: FLOCK  ADVISORY  WRITE 10 fd:01:100 0 EOF\n"), who, |_, _| Some(HashMap::from([((0xfd, 1, 100), "/home/me/x (deleted)".to_string())])));
        let row = row.remove(0);
        assert_eq!(row.path, LockPath::Known("/home/me/x (deleted)".into()));
        assert_eq!(row.checkable_path(), None);
    }

    #[test]
    fn near_names_are_a_typo_apart_not_a_different_file() {
        assert!(!near_name("report1.ods", "report2.ods"), "numbered files are different files");
        assert!(!near_name("backup-01.tar", "backup-02.tar"));
        assert!(near_name("report.ods", "reprot.ods"));
        assert!(near_name("report.ods", "REPORT.ODS"));
        assert!(near_name("report.ods", "report.od"));
        assert!(near_name("report.ods", "reportt.ods"));
        assert!(near_name("report.ods", "report.odt"));
        assert!(!near_name("report.ods", "budget.ods"));
        assert!(!near_name("a.c", "b.c"), "short names are not guessed");
        assert!(!near_name("report.ods", "reports-2024.ods"));
    }

    #[test]
    fn parses_live_lock_lines() {
        let sample = "\
1: FLOCK  ADVISORY  WRITE 3313 00:26:9835993 0 EOF
3: POSIX  ADVISORY  WRITE 7996 00:26:16209468 1073741826 1073742335
8: POSIX  MANDATORY READ 12 08:01:99 0 EOF
";
        let locks = parse_locks(sample);
        assert_eq!(locks.len(), 3);
        assert_eq!(locks[0].kind, "FLOCK");
        assert!(!locks[0].mandatory);
        assert_eq!(locks[0].mode, "WRITE");
        assert_eq!(locks[0].pid, 3313);
        assert_eq!((locks[0].major, locks[0].minor, locks[0].inode), (0x00, 0x26, 9_835_993));
        assert_eq!(locks[0].range_label(), "whole file");
        assert!(locks[2].mandatory);
        assert_eq!(locks[2].mode, "READ");
        assert_eq!(format_range(&locks[1].start, &locks[1].end), "bytes 1073741826–1073742335");
    }

    #[test]
    fn live_lock_file_parses_every_line() {
        let text = fs::read_to_string("/proc/locks").unwrap();
        let lines = text.lines().filter(|l| !l.trim().is_empty()).count();
        assert_eq!(parse_locks(&text).len(), lines);
    }

    #[test]
    fn service_is_the_last_cgroup_component() {
        let v2 = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-firefox-5120.scope\n";
        assert_eq!(parse_cgroup_unit(v2).as_deref(), Some("app-gnome-firefox-5120.scope"));
        let nested = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-firefox-5120.scope/12557\n";
        assert_eq!(parse_cgroup_unit(nested).as_deref(), Some("app-gnome-firefox-5120.scope"), "a pid-named sub-group is skipped");
        assert_eq!(parse_cgroup_unit("0::/\n"), None, "root cgroup: nothing to show");
        assert_eq!(parse_cgroup_unit("12:cpu:/foo\n1:name=systemd:/bar\n"), None, "cgroup v1: not shown");
        assert_eq!(parse_cgroup_unit(""), None);
    }

    #[test]
    fn io_counters_come_from_the_storage_lines() {
        let io = "rchar: 99\nwchar: 98\nsyscr: 1\nsyscw: 2\nread_bytes: 4096\nwrite_bytes: 8192\ncancelled_write_bytes: 0\n";
        assert_eq!(parse_io(io), Some((4096, 8192)));
        assert_eq!(parse_io("rchar: 1\n"), None, "no storage lines, no value");
    }

    #[test]
    fn nice_is_read_after_a_comm_with_spaces() {
        let stat = "186066 (my proc) S 186060 186060 186060 0 -1 4194304 96 0 0 0 7 8 0 0 20 -5 1 0 482653 237281280 545";
        assert_eq!(parse_stat_nice(stat), Some(-5));
        assert_eq!(parse_stat_nice("1 (x) S"), None);
    }

    #[test]
    fn our_own_process_has_disk_gpu_and_start_data_after_two_snapshots() {
        let users = load_users();
        let (_, book) = take_sample(&SampleBook::default(), &users);
        std::thread::sleep(Duration::from_millis(300));
        let (sample, _) = take_sample(&book, &users);
        let me = sample.processes.iter().find(|p| p.pid == std::process::id() as i32).unwrap();
        assert!(me.disk_read_bps.is_some() && me.disk_write_bps.is_some(), "own process: disk is readable");
        assert!(me.started.is_some() && me.nice.is_some());
        assert!(me.vsize_kib > 0);
        // A kernel thread has no readable io file: unknown, not zero.
        if let Some(k) = sample.processes.iter().find(|p| p.kernel) {
            assert!(k.disk_bps().is_none());
        }
    }

    #[test]
    fn a_port_we_listen_on_is_shown_against_our_own_process() {
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        let users = load_users();
        let (sample, _) = take_sample(&SampleBook::default(), &users);
        let me = sample.processes.iter().find(|p| p.pid == std::process::id() as i32).unwrap();
        let mine = me.ports.as_ref().expect("our own descriptors are readable");
        let ours = mine.iter().find(|l| l.port == port).expect("the listener is found by its socket inode");
        assert_eq!(ours.reach(), ports::Reach::ThisComputer);
        assert!(!sample.unowned_listeners.iter().any(|l| l.port == port), "an owned port is not reported as ownerless");
        drop(socket);
    }

    #[test]
    fn a_kernel_thread_has_no_port_data_rather_than_an_empty_list() {
        let users = load_users();
        let (sample, _) = take_sample(&SampleBook::default(), &users);
        if let Some(k) = sample.processes.iter().find(|p| p.kernel) {
            assert!(k.ports.is_none());
        }
    }

    const MOUNTINFO: &str = "\
36 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw\n\
91 36 8:17 / /run/media/me/MY\\040USB rw,nosuid,nodev,relatime shared:50 - vfat /dev/sdb1 rw,fmask=0022\n\
92 36 0:50 / /mnt/data rw master:3 unbindable - btrfs /dev/mapper/vg-data rw\n\
93 92 0:51 / /mnt/data rw - tmpfs tmpfs rw\n";

    #[test]
    fn a_mount_point_is_recognised_and_described() {
        let usb = mount_entry(MOUNTINFO, Path::new("/run/media/me/MY USB")).unwrap();
        assert_eq!((usb.fstype.as_str(), usb.source.as_str()), ("vfat", "/dev/sdb1"), "escaped space, optional fields skipped");
        assert_eq!(mount_entry(MOUNTINFO, Path::new("/mnt/data")).unwrap().fstype, "tmpfs", "the mount on top wins");
        assert_eq!(mount_entry(MOUNTINFO, Path::new("/")).unwrap().fstype, "ext4");
        assert!(mount_entry(MOUNTINFO, Path::new("/mnt")).is_none(), "a plain folder is not a mount");
        assert!(mount_entry(MOUNTINFO, Path::new("/run/media/me")).is_none(), "nor is a parent of one");
    }

    #[test]
    fn submounts_below_a_drive_are_listed() {
        let subs = submounts_of(MOUNTINFO, Path::new("/mnt"));
        assert_eq!(subs, vec!["/mnt/data".to_string()], "listed once even though two mounts stack on it");
        assert!(submounts_of(MOUNTINFO, Path::new("/mnt/data")).is_empty());
        assert_eq!(mount_entry(MOUNTINFO, Path::new("/")).unwrap().submounts.len(), 2, "the USB stick and /mnt/data");
    }

    #[test]
    fn what_counts_as_inside_a_drive_is_by_whole_folder_names() {
        let drive = Path::new("/mnt/data");
        assert!(at_or_inside("/mnt/data", drive), "the mount root itself keeps it busy");
        assert!(at_or_inside("/mnt/data/sub/file.txt", drive));
        assert!(at_or_inside("/mnt/data/old.so (deleted)", drive), "a deleted file is still held");
        assert!(!at_or_inside("/mnt/data2/file", drive), "a sibling with the same prefix is not inside");
        assert!(!at_or_inside("/mnt", drive));
        assert!(!at_or_inside("socket:[123]", drive));
    }

    #[test]
    fn our_own_working_folder_on_a_drive_is_found_without_a_stat() {
        let users = load_users();
        let cwd = std::env::current_dir().unwrap();
        let mounts = MountDevs::read();
        let hits = holders_for_pid(std::process::id() as i32, (0, (0, 0)), 0, true, true, &cwd, &users, &mounts).ok().unwrap();
        assert!(hits.holders.iter().any(|h| matches!(h.kind, HoldKind::WorkingDirectory)), "we are working in the folder we asked about");
        let elsewhere = holders_for_pid(std::process::id() as i32, (0, (0, 0)), 0, true, true, Path::new("/definitely/not/here"), &users, &mounts).ok().unwrap();
        assert!(elsewhere.holders.is_empty());
    }

    #[test]
    fn a_process_in_our_network_namespace_is_not_marked_as_elsewhere() {
        let users = load_users();
        let (sample, _) = take_sample(&SampleBook::default(), &users);
        let me = sample.processes.iter().find(|p| p.pid == std::process::id() as i32).unwrap();
        assert!(!me.other_netns && me.ports.is_some());
        assert!(me.start_ticks.is_some(), "the raw start time is carried for pid-reuse checks");
    }

    #[test]
    fn mount_escapes_decode_and_never_panic() {
        assert_eq!(unescape_mount("a\\040b\\134c"), "a b\\c");
        assert_eq!(unescape_mount("trailing\\"), "trailing\\");
        assert_eq!(unescape_mount("bad\\777"), "bad?", "an out-of-range octal escape does not overflow");
        assert_eq!(unescape_mount("\\04"), "\\04");
    }

    #[test]
    fn dropping_a_mount_point_gives_a_drive_report() {
        let users = load_users();
        let report = inspect_path(Path::new("/proc"), &users).unwrap();
        let mount = report.target.mount.expect("/proc is a mount point");
        assert_eq!(mount.fstype, "proc");
        // Whether /proc is busy depends on the machine; only that the answer is the drive kind.
        let drive_titles = ["Nothing is using this drive.", "No holder is visible to you.", "This drive is busy and cannot be unmounted yet.", "Other drives are mounted inside this one."];
        assert!(drive_titles.contains(&report.verdict.title.as_str()), "{}", report.verdict.title);
    }

    #[test]
    fn a_plain_folder_is_not_reported_as_a_drive() {
        let users = load_users();
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        assert!(inspect_path(&dir, &users).unwrap().target.mount.is_none());
    }

    #[test]
    fn a_snapshot_is_cheap_enough_to_take_every_two_seconds() {
        let users = load_users();
        let (_, book) = take_sample(&SampleBook::default(), &users);
        std::thread::sleep(Duration::from_millis(300));
        let started = Instant::now();
        let (sample, _) = take_sample(&book, &users);
        let took = started.elapsed();
        eprintln!("one snapshot of {} processes took {took:?}", sample.processes.len());
        assert!(took < Duration::from_millis(600), "snapshot too slow: {took:?}");
    }

    #[test]
    fn first_snapshot_has_no_rates() {
        let (sample, _) = take_sample(&SampleBook::default(), &load_users());
        assert!(sample.processes.iter().all(|p| p.disk_read_bps.is_none() && p.gpu_pct.is_none()));
    }

    #[test]
    fn stat_times_ignore_spaces_inside_comm() {
        let stat = "186066 (my proc) R 186060 186060 186060 0 -1 4194304 96 0 0 0 7 8 0 0 20 0 1 0 482653 237281280 545";
        let (utime, stime, start) = parse_stat_times(stat).unwrap();
        assert_eq!((utime, stime, start), (7, 8, 482653));
    }

    /// A real btrfs mountinfo: two mounts of one superblock (0:38), none of them 0:53, the
    /// number stat() gives for a file under /home.
    const BTRFS_MOUNTINFO: &str = "\
46 1 0:38 /root / rw,relatime shared:1 - btrfs /dev/nvme0n1p3 rw,seclabel,subvolid=256,subvol=/root
62 46 0:38 /home /home rw,relatime shared:123 - btrfs /dev/nvme0n1p3 rw,seclabel,subvolid=257,subvol=/home
30 23 0:27 / /sys/kernel/security rw,nosuid,nodev,noexec,relatime shared:8 - securityfs securityfs rw
99 62 8:17 /my\\040disk /home/me/my\\040disk rw - ext4 /dev/sdb1 rw
bad line
";

    #[test]
    fn mountinfo_gives_the_superblock_device_per_mount_id() {
        let table = parse_mountinfo(BTRFS_MOUNTINFO);
        assert_eq!(table.get(&46), Some(&(0, 38)));
        assert_eq!(table.get(&62), Some(&(0, 38)), "/home is a subvolume of the same superblock");
        assert_eq!(table.get(&30), Some(&(0, 27)));
        assert_eq!(table.get(&99), Some(&(8, 17)), "a mount point with an escaped space still parses");
        assert_eq!(table.len(), 4, "malformed lines are skipped");
    }

    #[test]
    fn kernel_dev_matches_what_proc_maps_prints() {
        // The running binary is in maps with the kernel's device. stat() may differ (btrfs).
        let meta = fs::metadata("/proc/self/exe").unwrap();
        let maps = fs::read_to_string("/proc/self/maps").unwrap();
        let ino = meta.ino().to_string();
        let line = maps.lines().find(|l| l.split_whitespace().nth(4) == Some(ino.as_str())).expect("exe inode in maps");
        let (major, minor) = parse_dev_inode_dev(line.split_whitespace().nth(3).unwrap()).unwrap();
        let mounts = MountDevs::read();
        assert_eq!(mounts.kernel_dev(Path::new("/proc/self/exe"), meta.dev()), (major, minor));
    }

    #[test]
    fn kernel_dev_falls_back_to_stat_when_the_mount_is_unknown() {
        let nothing = MountDevs(HashMap::new());
        let meta = fs::metadata("/proc/self/exe").unwrap();
        assert_eq!(nothing.kernel_dev(Path::new("/proc/self/exe"), meta.dev()), dev_parts(meta.dev()));
        assert_eq!(nothing.kernel_dev(Path::new("/no/such/file"), 0x0801), dev_parts(0x0801));
    }

    #[test]
    fn current_process_is_listed() {
        let users = load_users();
        let (sample, _) = take_sample(&SampleBook::default(), &users);
        let me = std::process::id() as i32;
        assert!(sample.processes.iter().any(|p| p.pid == me));
        assert!(!sample.self_user.is_empty());
    }

    #[test]
    fn dropped_file_we_hold_open_and_lock_is_reported() {
        assert_hold_and_lock_found(&std::env::temp_dir());
    }

    /// The same check on the filesystem the project lives on, which is btrfs on some machines.
    /// There stat() and /proc/locks disagree about the device, which used to hide every lock.
    #[test]
    fn lock_is_found_on_the_filesystem_the_project_is_on() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        fs::create_dir_all(&dir).unwrap();
        assert_hold_and_lock_found(&dir);
    }

    #[test]
    fn lock_on_a_file_inside_a_dropped_folder_is_found() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join(format!("pv-folder-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("inside");
        let file = File::create(&path).unwrap();
        assert_eq!(unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0);

        let report = inspect_path(&dir, &load_users()).unwrap();
        let me = std::process::id() as i32;
        assert!(report.holders.iter().any(|h| h.pid == me && matches!(h.kind, HoldKind::Open { .. })));
        assert!(report.holders.iter().any(|h| h.pid == me && matches!(h.kind, HoldKind::KernelLock { .. })), "lock inside the folder");

        drop(file);
        let _ = fs::remove_dir_all(&dir);
    }

    // ---- ending several processes: tested on `sleep` children this test started itself, by pid.

    fn sleeper() -> std::process::Child {
        std::process::Command::new("sleep").arg("60").spawn().expect("sleep")
    }

    #[test]
    fn a_marked_process_is_asked_to_quit_with_sigterm_only() {
        use std::os::unix::process::ExitStatusExt;
        let mut child = sleeper();
        let pid = child.id() as i32;
        let started = process_start_ticks(pid);
        assert!(started.is_some(), "a live process has a start time");
        assert_eq!(end_marked(pid, current_euid(), false, started), EndOutcome::Asked);
        let status = child.wait().unwrap();
        assert_eq!(status.signal(), Some(libc::SIGTERM), "ended by SIGTERM, not SIGKILL");
    }

    #[test]
    fn a_reused_pid_is_not_touched() {
        let mut child = sleeper();
        let pid = child.id() as i32;
        let wrong = process_start_ticks(pid).map(|t| t + 5);
        assert_eq!(end_marked(pid, current_euid(), false, wrong), EndOutcome::Reused);
        // Still running: nothing was sent.
        assert!(child.try_wait().unwrap().is_none());
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn an_exited_process_is_reported_gone_not_failed() {
        let mut child = sleeper();
        let pid = child.id() as i32;
        let started = process_start_ticks(pid);
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(end_marked(pid, current_euid(), false, started), EndOutcome::Gone);
    }

    #[test]
    fn the_rules_refuse_before_any_signal_is_sent() {
        let me = std::process::id() as i32;
        let euid = current_euid();
        assert!(matches!(end_marked(1, euid, false, None), EndOutcome::Refused(_)), "pid 1");
        assert!(matches!(end_marked(4242, euid, false, None), EndOutcome::Refused(_)), "no start time recorded: cannot rule out a reused pid");
        assert!(matches!(end_marked(me, euid, false, None), EndOutcome::Refused(_)), "Lockscope itself");
        assert!(matches!(end_marked(4242, euid, true, None), EndOutcome::Refused(_)), "kernel thread");
        if euid != 0 {
            assert!(matches!(end_marked(4242, euid + 1, false, None), EndOutcome::Refused(_)), "someone else's");
            assert_eq!(end_refusal(4242, euid + 1, false), Some("You can only end processes you own."));
        }
        assert_eq!(end_refusal(4242, euid, false), None);
        assert!(stop_process(1, euid).is_err(), "the single End uses the same rule");
    }

    fn assert_hold_and_lock_found(dir: &Path) {
        let path = dir.join(format!("lockscope-{}-hold", std::process::id()));
        let file = File::create(&path).unwrap();
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(rc, 0, "{}", io::Error::last_os_error());

        let report = inspect_path(&path, &load_users()).unwrap();
        let me = std::process::id() as i32;
        assert!(report.holders.iter().any(|h| h.pid == me && matches!(h.kind, HoldKind::Open { .. })));
        assert!(report.holders.iter().any(|h| {
            h.pid == me && matches!(&h.kind, HoldKind::KernelLock { mandatory: false, mode, .. } if mode == "WRITE")
        }));
        assert!(report.verdict.title.contains("advisory") || report.verdict.lines.iter().any(|l| l.contains("honor locks")));

        drop(file);
        let _ = fs::remove_file(&path);
    }
}
