//! Live system numbers for the Performance view: CPU, memory, GPU, disk, network.
//!
//! Everything is read from `/proc` and is read-only. Rates come from counter deltas
//! between two samples, so the first sample has no rates. Parsers and delta maths are
//! pure functions so they can be tested against fixed text.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::time::Instant;

/// One sample per second, kept for a minute.
pub const HISTORY_LEN: usize = 60;
pub const SAMPLE_EVERY_SECS: u64 = 1;

// ---------------------------------------------------------------- CPU

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CpuTimes {
    pub user: u64,
    pub system: u64,
    pub idle: u64,
    pub iowait: u64,
    pub total: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CpuSnapshot {
    pub total: CpuTimes,
    pub cores: Vec<CpuTimes>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct CpuUsage {
    pub busy_pct: f32,
    pub user_pct: f32,
    pub system_pct: f32,
    pub iowait_pct: f32,
    pub per_core: Vec<f32>,
}

fn cpu_line(fields: &[&str]) -> Option<CpuTimes> {
    let n: Vec<u64> = fields.iter().take(8).map(|f| f.parse().ok()).collect::<Option<_>>()?;
    if n.len() < 8 {
        return None;
    }
    // user and nice are user time; guest time is already inside user, so it is not added again.
    Some(CpuTimes {
        user: n[0] + n[1],
        system: n[2] + n[5] + n[6],
        idle: n[3],
        iowait: n[4],
        total: n.iter().sum(),
    })
}

pub fn parse_cpu_stat(text: &str) -> Option<CpuSnapshot> {
    let mut total = None;
    let mut cores = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(label) = parts.next() else { continue };
        if !label.starts_with("cpu") {
            continue;
        }
        let rest: Vec<&str> = parts.collect();
        let Some(times) = cpu_line(&rest) else { continue };
        if label == "cpu" {
            total = Some(times);
        } else {
            cores.push(times);
        }
    }
    Some(CpuSnapshot { total: total?, cores })
}

fn pct(part: u64, whole: u64) -> f32 {
    if whole == 0 {
        0.0
    } else {
        (part as f64 / whole as f64 * 100.0).clamp(0.0, 100.0) as f32
    }
}

fn busy_pct(prev: &CpuTimes, cur: &CpuTimes) -> f32 {
    let total = cur.total.saturating_sub(prev.total);
    let idle = cur.idle.saturating_sub(prev.idle) + cur.iowait.saturating_sub(prev.iowait);
    pct(total.saturating_sub(idle), total)
}

pub fn cpu_usage(prev: &CpuSnapshot, cur: &CpuSnapshot) -> Option<CpuUsage> {
    let total = cur.total.total.saturating_sub(prev.total.total);
    if total == 0 {
        return None;
    }
    Some(CpuUsage {
        busy_pct: busy_pct(&prev.total, &cur.total),
        user_pct: pct(cur.total.user.saturating_sub(prev.total.user), total),
        system_pct: pct(cur.total.system.saturating_sub(prev.total.system), total),
        iowait_pct: pct(cur.total.iowait.saturating_sub(prev.total.iowait), total),
        per_core: prev.cores.iter().zip(&cur.cores).map(|(p, c)| busy_pct(p, c)).collect(),
    })
}

pub fn parse_loadavg(text: &str) -> Option<[f32; 3]> {
    let mut it = text.split_whitespace().map(|s| s.parse::<f32>().ok());
    Some([it.next()??, it.next()??, it.next()??])
}

// ---------------------------------------------------------------- memory

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Memory {
    pub total_kib: u64,
    pub available_kib: u64,
    pub cached_kib: u64,
    pub swap_total_kib: u64,
    pub swap_free_kib: u64,
}

impl Memory {
    pub fn used_kib(&self) -> u64 {
        self.total_kib.saturating_sub(self.available_kib)
    }
    pub fn used_pct(&self) -> f32 {
        pct(self.used_kib(), self.total_kib)
    }
    pub fn swap_used_kib(&self) -> u64 {
        self.swap_total_kib.saturating_sub(self.swap_free_kib)
    }
}

pub fn parse_meminfo(text: &str) -> Option<Memory> {
    let mut m = Memory::default();
    let mut have_total = false;
    let mut have_available = false;
    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else { continue };
        let value: u64 = rest.split_whitespace().next().and_then(|v| v.parse().ok()).unwrap_or(0);
        match key {
            "MemTotal" => {
                m.total_kib = value;
                have_total = true;
            }
            "MemAvailable" => {
                m.available_kib = value;
                have_available = true;
            }
            "Cached" => m.cached_kib = value,
            "SwapTotal" => m.swap_total_kib = value,
            "SwapFree" => m.swap_free_kib = value,
            _ => {}
        }
    }
    (have_total && have_available && m.total_kib > 0).then_some(m)
}

// ---------------------------------------------------------------- disk

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskCounters {
    pub name: String,
    pub sectors_read: u64,
    pub sectors_written: u64,
    pub io_ms: u64,
}

/// Whole physical disks only: partitions, loop, ram, dm, zram and optical drives are left out
/// so one read is not counted twice.
pub fn is_physical_disk(name: &str) -> bool {
    let letters_only = |rest: &str| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_lowercase());
    let digits_only = |rest: &str| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit());
    if let Some(rest) = name.strip_prefix("nvme") {
        // nvme0n1 yes, nvme0n1p2 no
        let mut parts = rest.split('n');
        return matches!((parts.next(), parts.next(), parts.next()),
            (Some(c), Some(ns), None) if digits_only(c) && digits_only(ns));
    }
    if let Some(rest) = name.strip_prefix("mmcblk") {
        return digits_only(rest);
    }
    ["sd", "vd", "xvd", "hd"].iter().any(|p| name.strip_prefix(p).is_some_and(letters_only))
}

pub fn parse_diskstats(text: &str) -> Vec<DiskCounters> {
    text.lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 13 || !is_physical_disk(f[2]) {
                return None;
            }
            Some(DiskCounters {
                name: f[2].to_string(),
                sectors_read: f[5].parse().ok()?,
                sectors_written: f[9].parse().ok()?,
                io_ms: f[12].parse().ok()?,
            })
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq)]
pub struct DiskRate {
    pub read_bps: f64,
    pub write_bps: f64,
    pub busy_pct: f32,
    pub names: Vec<String>,
}

const SECTOR_BYTES: f64 = 512.0;

pub fn disk_rate(prev: &[DiskCounters], cur: &[DiskCounters], dt_secs: f64) -> Option<DiskRate> {
    if dt_secs <= 0.0 {
        return None;
    }
    let before: HashMap<&str, &DiskCounters> = prev.iter().map(|d| (d.name.as_str(), d)).collect();
    let (mut read, mut write, mut busy, mut names) = (0u64, 0u64, 0f64, Vec::new());
    for disk in cur {
        let Some(old) = before.get(disk.name.as_str()) else { continue };
        read += disk.sectors_read.saturating_sub(old.sectors_read);
        write += disk.sectors_written.saturating_sub(old.sectors_written);
        busy = busy.max(disk.io_ms.saturating_sub(old.io_ms) as f64 / (dt_secs * 1000.0) * 100.0);
        names.push(disk.name.clone());
    }
    if names.is_empty() {
        return None;
    }
    Some(DiskRate {
        read_bps: read as f64 * SECTOR_BYTES / dt_secs,
        write_bps: write as f64 * SECTOR_BYTES / dt_secs,
        busy_pct: busy.clamp(0.0, 100.0) as f32,
        names,
    })
}

// ---------------------------------------------------------------- network

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetCounters {
    pub name: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// Real network cards by their predictable names (en*, eth*, wl*, ww*). Loopback and the
/// virtual interfaces of containers and VMs (docker0, br-*, veth*, virbr*, tun*) are left out,
/// otherwise traffic that stays on this machine would be counted as network use.
pub fn is_physical_nic(name: &str) -> bool {
    ["en", "eth", "wl", "ww"].iter().any(|p| name.starts_with(p))
}

pub fn parse_net_dev(text: &str) -> Vec<NetCounters> {
    text.lines()
        .skip(2)
        .filter_map(|line| {
            let (name, rest) = line.split_once(':')?;
            let name = name.trim();
            if !is_physical_nic(name) {
                return None;
            }
            let f: Vec<&str> = rest.split_whitespace().collect();
            Some(NetCounters {
                name: name.to_string(),
                rx_bytes: f.first()?.parse().ok()?,
                tx_bytes: f.get(8)?.parse().ok()?,
            })
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq)]
pub struct NetRate {
    pub down_bps: f64,
    pub up_bps: f64,
    pub rx_total: u64,
    pub tx_total: u64,
    pub names: Vec<String>,
}

pub fn net_rate(prev: &[NetCounters], cur: &[NetCounters], dt_secs: f64) -> Option<NetRate> {
    if dt_secs <= 0.0 || cur.is_empty() {
        return None;
    }
    let before: HashMap<&str, &NetCounters> = prev.iter().map(|d| (d.name.as_str(), d)).collect();
    let (mut rx, mut tx, mut matched) = (0u64, 0u64, 0usize);
    for nic in cur {
        if let Some(old) = before.get(nic.name.as_str()) {
            rx += nic.rx_bytes.saturating_sub(old.rx_bytes);
            tx += nic.tx_bytes.saturating_sub(old.tx_bytes);
            matched += 1;
        }
    }
    if matched == 0 {
        // A card that just appeared has no earlier counter: no rate, not a rate of zero.
        return None;
    }
    Some(NetRate {
        down_bps: rx as f64 / dt_secs,
        up_bps: tx as f64 / dt_secs,
        rx_total: cur.iter().map(|n| n.rx_bytes).sum(),
        tx_total: cur.iter().map(|n| n.tx_bytes).sum(),
        names: cur.iter().map(|n| n.name.clone()).collect(),
    })
}

// ---------------------------------------------------------------- GPU (DRM fdinfo)

/// One engine of one GPU client, as a process reports it in `/proc/<pid>/fdinfo/<fd>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineUse {
    /// `drm-engine-<name>: N ns` (i915, amdgpu, msm, ...)
    Nanos { ns: u64, capacity: u64 },
    /// `drm-cycles-<name>` with `drm-total-cycles-<name>` (xe)
    Cycles { used: u64, total: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrmClient {
    pub driver: String,
    pub pdev: String,
    /// None when the kernel did not print `drm-client-id`.
    pub client_id: Option<u64>,
    pub engines: Vec<(String, EngineUse)>,
}

/// Parse one fdinfo file. Returns None if it is not a DRM file.
pub fn parse_drm_fdinfo(text: &str) -> Option<DrmClient> {
    let (mut driver, mut pdev, mut client_id) = (None, String::new(), None);
    let mut ns: HashMap<String, u64> = HashMap::new();
    let mut capacity: HashMap<String, u64> = HashMap::new();
    let mut cycles: HashMap<String, u64> = HashMap::new();
    let mut total_cycles: HashMap<String, u64> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    let remember = |order: &mut Vec<String>, name: &str| {
        if !order.iter().any(|n| n == name) {
            order.push(name.to_string());
        }
    };
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else { continue };
        let value = value.trim();
        let number = || value.split_whitespace().next().and_then(|v| v.parse::<u64>().ok());
        match key {
            "drm-driver" => driver = Some(value.to_string()),
            "drm-pdev" => pdev = value.to_string(),
            "drm-client-id" => client_id = number(),
            _ => {
                if let Some(name) = key.strip_prefix("drm-engine-capacity-") {
                    capacity.insert(name.to_string(), number().unwrap_or(1).max(1));
                } else if let Some(name) = key.strip_prefix("drm-engine-") {
                    if let Some(v) = number() {
                        remember(&mut order, name);
                        ns.insert(name.to_string(), v);
                    }
                } else if let Some(name) = key.strip_prefix("drm-total-cycles-") {
                    if let Some(v) = number() {
                        total_cycles.insert(name.to_string(), v);
                    }
                } else if let Some(name) = key.strip_prefix("drm-cycles-") {
                    if let Some(v) = number() {
                        remember(&mut order, name);
                        cycles.insert(name.to_string(), v);
                    }
                }
            }
        }
    }
    let driver = driver?;
    let engines = order
        .into_iter()
        .filter_map(|name| {
            if let Some(&n) = ns.get(&name) {
                let cap = capacity.get(&name).copied().unwrap_or(1);
                Some((name, EngineUse::Nanos { ns: n, capacity: cap }))
            } else {
                let used = *cycles.get(&name)?;
                let total = *total_cycles.get(&name)?;
                Some((name, EngineUse::Cycles { used, total }))
            }
        })
        .collect();
    Some(DrmClient { driver, pdev, client_id, engines })
}

/// A GPU client is one open GPU context. The kernel numbers clients per device, so
/// (driver, device, client id) names one whatever number of file descriptors or processes
/// (a fork) share it, and it is counted once. A kernel that prints no client id gets a key
/// unique to that process and fd instead, so unrelated clients are never merged.
pub type ClientKey = (String, String, u64);

pub fn client_key(client: &DrmClient, pid: i32, fd: u32) -> ClientKey {
    let id = client.client_id.unwrap_or((1 << 63) | ((pid as u64) << 24) | fd as u64);
    (client.driver.clone(), client.pdev.clone(), id)
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct GpuUsage {
    /// Busiest engine, 0 to 100. This is what a "GPU busy" number means.
    pub busy_pct: f32,
    pub engines: Vec<(String, f32)>,
    /// Processes that were using the GPU in both samples.
    pub clients: usize,
    pub driver: String,
    pub pdev: String,
}

/// `dt_ns` is the wall time between the two samples. Clients that appear only in the second
/// sample add nothing: their counters hold everything they did before we were watching.
/// Engines are summed per device, never across devices; the busiest device is reported.
pub fn gpu_usage(
    prev: &HashMap<ClientKey, DrmClient>,
    cur: &HashMap<ClientKey, DrmClient>,
    dt_ns: f64,
) -> GpuUsage {
    struct Device {
        driver: String,
        pdev: String,
        clients: usize,
        sums: Vec<(String, f64)>,
    }
    let mut devices: Vec<Device> = Vec::new();
    for (key, now) in cur {
        let Some(before) = prev.get(key) else { continue };
        let at = match devices.iter().position(|d| d.driver == now.driver && d.pdev == now.pdev) {
            Some(i) => i,
            None => {
                devices.push(Device { driver: now.driver.clone(), pdev: now.pdev.clone(), clients: 0, sums: Vec::new() });
                devices.len() - 1
            }
        };
        let device = &mut devices[at];
        device.clients += 1;
        for (name, usage) in &now.engines {
            let Some((_, old)) = before.engines.iter().find(|(n, _)| n == name) else { continue };
            let share = match (usage, old) {
                (EngineUse::Nanos { ns, capacity }, EngineUse::Nanos { ns: ns0, .. }) if dt_ns > 0.0 => {
                    ns.saturating_sub(*ns0) as f64 / (dt_ns * *capacity as f64) * 100.0
                }
                (EngineUse::Cycles { used, total }, EngineUse::Cycles { used: u0, total: t0 }) => {
                    let span = total.saturating_sub(*t0);
                    if span == 0 { 0.0 } else { used.saturating_sub(*u0) as f64 / span as f64 * 100.0 }
                }
                _ => 0.0,
            };
            match device.sums.iter_mut().find(|(n, _)| n == name) {
                Some((_, sum)) => *sum += share,
                None => device.sums.push((name.clone(), share)),
            }
        }
    }
    let mut best: Option<GpuUsage> = None;
    for d in devices {
        let mut engines: Vec<(String, f32)> = d.sums.into_iter().map(|(n, v)| (n, v.clamp(0.0, 100.0) as f32)).collect();
        engines.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
        let usage = GpuUsage {
            busy_pct: engines.first().map(|e| e.1).unwrap_or(0.0),
            engines,
            clients: d.clients,
            driver: d.driver,
            pdev: d.pdev,
        };
        let better = best.as_ref().is_none_or(|b| {
            usage.busy_pct > b.busy_pct || (usage.busy_pct == b.busy_pct && usage.pdev < b.pdev)
        });
        if better {
            best = Some(usage);
        }
    }
    best.unwrap_or_default()
}

/// Walk every process we are allowed to read and collect its GPU clients.
/// Returns the clients and how many processes could not be read (other users, unless root).
/// The GPU clients one process holds, one per distinct (driver, device, client id).
/// `Err` when its file descriptors cannot be read (another user's process, or it exited).
pub fn drm_clients_of(pid: i32) -> std::io::Result<Vec<(ClientKey, DrmClient)>> {
    fd_survey(pid).map(|survey| survey.drm)
}

/// What one walk of a process's file descriptors finds: GPU clients and socket inodes. One
/// walk serves both, because reading every descriptor link is the expensive part.
#[derive(Debug, Default)]
pub struct FdSurvey {
    pub drm: Vec<(ClientKey, DrmClient)>,
    pub sockets: Vec<u64>,
    /// Every descriptor that could be listed.
    pub total: u32,
}

pub fn fd_survey(pid: i32) -> std::io::Result<FdSurvey> {
    let mut found = FdSurvey::default();
    for fd in fs::read_dir(format!("/proc/{pid}/fd"))?.flatten() {
        found.total += 1;
        let Ok(target) = fs::read_link(fd.path()) else { continue };
        let target = target.to_string_lossy();
        if let Some(inode) = crate::ports::socket_inode(&target) {
            found.sockets.push(inode);
            continue;
        }
        if !target.starts_with("/dev/dri/") {
            continue;
        }
        let Some(name) = fd.file_name().to_str().map(str::to_owned) else { continue };
        let Ok(text) = fs::read_to_string(format!("/proc/{pid}/fdinfo/{name}")) else { continue };
        if let Some(client) = parse_drm_fdinfo(&text) {
            let key = client_key(&client, pid, name.parse().unwrap_or(0));
            if !found.drm.iter().any(|(k, _)| *k == key) {
                found.drm.push((key, client));
            }
        }
    }
    Ok(found)
}

fn read_drm_clients() -> (HashMap<ClientKey, DrmClient>, usize) {
    let mut found = HashMap::new();
    let mut hidden = 0;
    let Ok(procs) = fs::read_dir("/proc") else { return (found, 0) };
    for entry in procs.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else { continue };
        match drm_clients_of(pid) {
            Ok(clients) => found.extend(clients),
            // A process that exited since the listing is not "hidden"; only a refused read is.
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => hidden += 1,
            Err(_) => {}
        }
    }
    (found, hidden)
}

// ---------------------------------------------------------------- sampler

#[derive(Debug, Clone, Default)]
pub struct MetricSample {
    pub cpu: Option<CpuUsage>,
    pub load: Option<[f32; 3]>,
    pub memory: Option<Memory>,
    pub gpu: Option<GpuUsage>,
    /// True when other users' processes could not be read, so GPU use can read low.
    pub gpu_partial: bool,
    pub disk: Option<DiskRate>,
    pub net: Option<NetRate>,
}

struct Previous {
    at: Instant,
    cpu: Option<CpuSnapshot>,
    disk: Vec<DiskCounters>,
    net: Vec<NetCounters>,
    drm: HashMap<ClientKey, DrmClient>,
}

#[derive(Default)]
pub struct Sampler {
    prev: Option<Previous>,
}

impl Sampler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn sample(&mut self) -> MetricSample {
        let now = Instant::now();
        let cpu = fs::read_to_string("/proc/stat").ok().and_then(|t| parse_cpu_stat(&t));
        let disk = fs::read_to_string("/proc/diskstats").map(|t| parse_diskstats(&t)).unwrap_or_default();
        let net = fs::read_to_string("/proc/net/dev").map(|t| parse_net_dev(&t)).unwrap_or_default();
        let (drm, hidden) = read_drm_clients();

        let mut out = MetricSample {
            load: fs::read_to_string("/proc/loadavg").ok().and_then(|t| parse_loadavg(&t)),
            memory: fs::read_to_string("/proc/meminfo").ok().and_then(|t| parse_meminfo(&t)),
            gpu_partial: hidden > 0,
            ..MetricSample::default()
        };
        if let Some(prev) = &self.prev {
            let dt = now.duration_since(prev.at).as_secs_f64();
            if let (Some(a), Some(b)) = (&prev.cpu, &cpu) {
                out.cpu = cpu_usage(a, b);
            }
            out.disk = disk_rate(&prev.disk, &disk, dt);
            out.net = net_rate(&prev.net, &net, dt);
            if dt > 0.0 {
                let usage = gpu_usage(&prev.drm, &drm, dt * 1e9);
                // No visible GPU client means we cannot see any GPU use: say so, do not draw 0%.
                out.gpu = (usage.clients > 0).then_some(usage);
            }
        }
        self.prev = Some(Previous { at: now, cpu, disk, net, drm });
        out
    }
}

// ---------------------------------------------------------------- history and formatting

/// One entry per accepted sample, `None` where that sample had no value. Every series gets an
/// entry every time, so they stay aligned in time and a gap is a real gap, never a zero.
pub type Series = VecDeque<Option<f32>>;

#[derive(Debug, Clone, Default)]
pub struct History {
    pub cpu: Series,
    pub ram: Series,
    pub gpu: Series,
    pub disk_read: Series,
    pub disk_write: Series,
    pub net_down: Series,
    pub net_up: Series,
}

fn push_capped(series: &mut Series, value: Option<f32>) {
    if series.len() == HISTORY_LEN {
        series.pop_front();
    }
    series.push_back(value);
}

impl History {
    pub fn push(&mut self, s: &MetricSample) {
        push_capped(&mut self.cpu, s.cpu.as_ref().map(|c| c.busy_pct));
        push_capped(&mut self.ram, s.memory.as_ref().map(|m| m.used_pct()));
        push_capped(&mut self.gpu, s.gpu.as_ref().map(|g| g.busy_pct));
        push_capped(&mut self.disk_read, s.disk.as_ref().map(|d| d.read_bps as f32));
        push_capped(&mut self.disk_write, s.disk.as_ref().map(|d| d.write_bps as f32));
        push_capped(&mut self.net_down, s.net.as_ref().map(|n| n.down_bps as f32));
        push_capped(&mut self.net_up, s.net.as_ref().map(|n| n.up_bps as f32));
    }

    /// True once at least one value is stored in the series.
    pub fn has_values(series: &Series) -> bool {
        series.iter().any(|v| v.is_some())
    }
}

/// Smallest 1, 2, 5 x 10^n at or above the peak, and never below `floor`.
/// Graphs of rates use this so the scale does not jump on every sample.
pub fn nice_scale(peak: f64, floor: f64) -> f64 {
    let target = peak.max(floor);
    let magnitude = 10f64.powf(target.log10().floor());
    for step in [1.0, 2.0, 5.0, 10.0] {
        if step * magnitude >= target * 0.9999 {
            return step * magnitude;
        }
    }
    10.0 * magnitude
}

pub fn format_rate(bytes_per_sec: f64) -> String {
    const K: f64 = 1000.0;
    let b = bytes_per_sec;
    // Pick the unit from the rounded value, so 999.96 MB/s reads "1.0 GB/s", not "1000.0 MB/s".
    if (b / (K * K) * 10.0).round() / 10.0 >= K {
        format!("{:.1} GB/s", b / (K * K * K))
    } else if (b / K).round() >= K {
        format!("{:.1} MB/s", b / (K * K))
    } else if b.round() >= K {
        format!("{:.0} KB/s", b / K)
    } else {
        format!("{:.0} B/s", b)
    }
}

pub fn format_gib(kib: u64) -> String {
    format!("{:.1} GB", kib as f64 / (1024.0 * 1024.0))
}

pub fn format_bytes_total(bytes: u64) -> String {
    const K: f64 = 1000.0;
    let b = bytes as f64;
    if b >= K * K * K * K {
        format!("{:.1} TB", b / (K * K * K * K))
    } else if b >= K * K * K {
        format!("{:.1} GB", b / (K * K * K))
    } else {
        format!("{:.0} MB", b / (K * K))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STAT_A: &str = "cpu  1000 100 500 8000 200 10 20 0 0 0\ncpu0 500 50 250 4000 100 5 10 0 0 0\ncpu1 500 50 250 4000 100 5 10 0 0 0\nintr 1 2 3\n";
    const STAT_B: &str = "cpu  1300 100 600 8400 300 10 40 0 0 0\ncpu0 800 50 300 4000 100 5 20 0 0 0\ncpu1 500 50 300 4400 200 5 20 0 0 0\nintr 1 2 3\n";

    #[test]
    fn cpu_usage_from_two_snapshots() {
        let a = parse_cpu_stat(STAT_A).unwrap();
        let b = parse_cpu_stat(STAT_B).unwrap();
        assert_eq!(a.cores.len(), 2);
        let u = cpu_usage(&a, &b).unwrap();
        // total delta = 300+0+100+400+100+0+20 = 920; idle+iowait delta = 500; busy = 420
        assert!((u.busy_pct - 420.0 / 920.0 * 100.0).abs() < 0.01, "{}", u.busy_pct);
        assert!((u.user_pct - 300.0 / 920.0 * 100.0).abs() < 0.01);
        assert!((u.system_pct - 120.0 / 920.0 * 100.0).abs() < 0.01);
        assert!((u.iowait_pct - 100.0 / 920.0 * 100.0).abs() < 0.01);
        assert_eq!(u.per_core.len(), 2);
        assert!(u.per_core[0] > u.per_core[1], "core 0 did all the new work");
    }

    #[test]
    fn cpu_usage_needs_time_to_have_passed() {
        let a = parse_cpu_stat(STAT_A).unwrap();
        assert!(cpu_usage(&a, &a).is_none());
        assert!(parse_cpu_stat("intr 1 2 3\n").is_none());
    }

    #[test]
    fn memory_used_is_total_minus_available() {
        let text = "MemTotal:       16000000 kB\nMemFree:  100 kB\nMemAvailable:    4000000 kB\nCached:   2000000 kB\nSwapTotal: 8000000 kB\nSwapFree: 7000000 kB\n";
        let m = parse_meminfo(text).unwrap();
        assert_eq!(m.used_kib(), 12_000_000);
        assert!((m.used_pct() - 75.0).abs() < 0.01);
        assert_eq!(m.swap_used_kib(), 1_000_000);
        assert!(parse_meminfo("MemTotal: 1 kB\n").is_none(), "no MemAvailable: do not guess");
    }

    #[test]
    fn loadavg_parses_three_numbers() {
        assert_eq!(parse_loadavg("1.21 0.94 0.70 2/1500 12345\n"), Some([1.21, 0.94, 0.70]));
        assert_eq!(parse_loadavg(""), None);
    }

    #[test]
    fn only_whole_physical_disks_count() {
        for yes in ["nvme0n1", "nvme12n3", "sda", "sdab", "vda", "xvda", "mmcblk0", "hda"] {
            assert!(is_physical_disk(yes), "{yes}");
        }
        for no in ["nvme0n1p1", "sda1", "vda2", "mmcblk0p1", "loop0", "ram0", "dm-0", "zram0", "sr0", "nvme0", "sd"] {
            assert!(!is_physical_disk(no), "{no}");
        }
    }

    #[test]
    fn disk_rate_uses_sectors_and_busy_time() {
        let text = |r: u64, w: u64, io: u64| {
            format!(
                "259 0 nvme0n1 10 0 {r} 5 10 0 {w} 5 0 {io} 9\n259 1 nvme0n1p1 10 0 999999 5 10 0 999999 5 0 999999 9\n  7 0 loop0 1 0 1 0 0 0 0 0 0 0 0\n"
            )
        };
        let a = parse_diskstats(&text(1000, 2000, 100));
        let b = parse_diskstats(&text(3048, 2512, 600));
        assert_eq!(a.len(), 1, "partition and loop device are left out");
        let r = disk_rate(&a, &b, 2.0).unwrap();
        assert_eq!(r.read_bps, 2048.0 * 512.0 / 2.0);
        assert_eq!(r.write_bps, 512.0 * 512.0 / 2.0);
        assert!((r.busy_pct - 25.0).abs() < 0.01, "500 ms busy in 2000 ms");
        assert!(disk_rate(&a, &[], 2.0).is_none());
    }

    const NET: &str = "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    lo: 999999 1 0 0 0 0 0 0 999999 1 0 0 0 0 0 0\nenp129s0: 5000 10 0 0 0 0 0 0 1000 5 0 0 0 0 0 0\ndocker0: 777777 1 0 0 0 0 0 0 777777 1 0 0 0 0 0 0\nveth1ca: 1 1 0 0 0 0 0 0 1 1 0 0 0 0 0 0\nwlp2s0: 100 1 0 0 0 0 0 0 50 1 0 0 0 0 0 0\n";

    #[test]
    fn network_skips_loopback_and_container_interfaces() {
        let nics = parse_net_dev(NET);
        let names: Vec<&str> = nics.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(names, ["enp129s0", "wlp2s0"]);
        assert_eq!((nics[0].rx_bytes, nics[0].tx_bytes), (5000, 1000));
    }

    #[test]
    fn network_rate_from_byte_deltas() {
        let a = parse_net_dev(NET);
        let mut b = a.clone();
        b[0].rx_bytes += 4000;
        b[0].tx_bytes += 1000;
        let r = net_rate(&a, &b, 2.0).unwrap();
        assert_eq!((r.down_bps, r.up_bps), (2000.0, 500.0));
        assert_eq!(r.rx_total, 5000 + 4000 + 100);
        // a counter that went backwards (interface reset) adds nothing instead of wrapping
        let mut c = a.clone();
        c[0].rx_bytes = 0;
        assert_eq!(net_rate(&a, &c, 1.0).unwrap().down_bps, 0.0);
    }

    // Real i915 fdinfo captured on this machine (firefox, 2026-12-16).
    const I915: &str = "pos:\t0\nflags:\t02100002\ndrm-driver:\ti915\ndrm-client-id:\t56\ndrm-pdev:\t0000:00:02.0\ndrm-total-system0:\t532792 KiB\ndrm-engine-render:\t81031887300 ns\ndrm-engine-copy:\t798980 ns\ndrm-engine-video:\t0 ns\ndrm-engine-capacity-video:\t2\ndrm-engine-video-enhance:\t0 ns\ndrm-engine-compute:\t4215588 ns\n";

    #[test]
    fn parses_real_i915_fdinfo() {
        let c = parse_drm_fdinfo(I915).unwrap();
        assert_eq!((c.driver.as_str(), c.pdev.as_str()), ("i915", "0000:00:02.0"));
        assert_eq!(c.client_id, Some(56));
        assert_eq!(c.engines.len(), 5);
        assert_eq!(c.engines[0], ("render".to_string(), EngineUse::Nanos { ns: 81_031_887_300, capacity: 1 }));
        assert_eq!(c.engines[2], ("video".to_string(), EngineUse::Nanos { ns: 0, capacity: 2 }));
        assert!(parse_drm_fdinfo("pos:\t0\nflags:\t02\n").is_none(), "ordinary file is not a GPU client");
    }

    // xe format as documented in the kernel's drm-usage-stats; not captured from hardware here.
    const XE: &str = "drm-driver:\txe\ndrm-client-id:\t7\ndrm-pdev:\t0000:00:02.0\ndrm-cycles-rcs:\t500\ndrm-total-cycles-rcs:\t1000\ndrm-cycles-ccs:\t0\ndrm-total-cycles-ccs:\t1000\n";

    #[test]
    fn parses_xe_cycle_counters() {
        let c = parse_drm_fdinfo(XE).unwrap();
        assert_eq!(c.engines[0], ("rcs".to_string(), EngineUse::Cycles { used: 500, total: 1000 }));
    }

    fn client(id: u64, render_ns: u64) -> (ClientKey, DrmClient) {
        let text = format!("drm-driver:\ti915\ndrm-client-id:\t{id}\ndrm-pdev:\tp\ndrm-engine-render:\t{render_ns} ns\n");
        let c = parse_drm_fdinfo(&text).unwrap();
        (client_key(&c, 100, 3), c)
    }

    #[test]
    fn gpu_busy_is_engine_time_over_wall_time() {
        let prev: HashMap<_, _> = [client(1, 1_000_000_000), client(2, 0)].into_iter().collect();
        let cur: HashMap<_, _> = [client(1, 1_300_000_000), client(2, 200_000_000)].into_iter().collect();
        let u = gpu_usage(&prev, &cur, 1e9);
        assert_eq!(u.clients, 2);
        assert!((u.busy_pct - 50.0).abs() < 0.01, "300 ms + 200 ms of render in 1 s: {}", u.busy_pct);
        assert_eq!(u.engines[0].0, "render");
    }

    #[test]
    fn gpu_ignores_clients_that_just_appeared_and_clamps() {
        let prev: HashMap<_, _> = [client(1, 0)].into_iter().collect();
        let cur: HashMap<_, _> = [client(1, 5_000_000_000), client(9, 90_000_000_000)].into_iter().collect();
        let u = gpu_usage(&prev, &cur, 1e9);
        assert_eq!(u.clients, 1, "client 9 has no earlier sample");
        assert_eq!(u.busy_pct, 100.0, "never above 100");
        assert_eq!(gpu_usage(&HashMap::new(), &cur, 1e9).busy_pct, 0.0);
    }

    #[test]
    fn xe_cycles_become_a_share_of_gpu_time() {
        let mk = |used: u64, total: u64| {
            let text = format!("drm-driver:\txe\ndrm-client-id:\t7\ndrm-pdev:\tp\ndrm-cycles-rcs:\t{used}\ndrm-total-cycles-rcs:\t{total}\n");
            let c = parse_drm_fdinfo(&text).unwrap();
            (client_key(&c, 1, 3), c)
        };
        let prev: HashMap<_, _> = [mk(100, 1000)].into_iter().collect();
        let cur: HashMap<_, _> = [mk(350, 2000)].into_iter().collect();
        assert!((gpu_usage(&prev, &cur, 1e9).busy_pct - 25.0).abs() < 0.01);
    }

    #[test]
    fn history_keeps_a_minute_and_marks_missing_values_as_gaps() {
        let mut h = History::default();
        let with_cpu = |v: f32| MetricSample { cpu: Some(CpuUsage { busy_pct: v, ..Default::default() }), ..Default::default() };
        for i in 0..(HISTORY_LEN + 10) {
            h.push(&with_cpu(i as f32));
        }
        assert_eq!(h.cpu.len(), HISTORY_LEN);
        assert_eq!(*h.cpu.front().unwrap(), Some(10.0));
        assert_eq!(*h.cpu.back().unwrap(), Some((HISTORY_LEN + 9) as f32));
        // Same length as CPU so the series stay aligned in time, but every entry is a gap, not 0.
        assert_eq!(h.gpu.len(), HISTORY_LEN);
        assert!(h.gpu.iter().chain(&h.disk_read).chain(&h.net_down).all(|v| v.is_none()));
        assert!(!History::has_values(&h.gpu) && History::has_values(&h.cpu));
    }

    #[test]
    fn one_gpu_client_on_many_fds_or_processes_counts_once() {
        let text = "drm-driver:\ti915\ndrm-client-id:\t56\ndrm-pdev:\tp\ndrm-engine-render:\t5 ns\n";
        let c = parse_drm_fdinfo(text).unwrap();
        assert_eq!(client_key(&c, 10, 23), client_key(&c, 10, 51), "two fds, one client");
        assert_eq!(client_key(&c, 10, 23), client_key(&c, 11, 23), "a forked process shares the client");
        let no_id = parse_drm_fdinfo("drm-driver:\ti915\ndrm-pdev:\tp\ndrm-engine-render:\t5 ns\n").unwrap();
        assert_eq!(no_id.client_id, None);
        assert_ne!(client_key(&no_id, 10, 23), client_key(&no_id, 10, 24), "no id: never merge unrelated clients");
    }

    #[test]
    fn two_gpus_are_not_added_together() {
        let mk = |pdev: &str, id: u64, ns: u64| {
            let text = format!("drm-driver:\ti915\ndrm-client-id:\t{id}\ndrm-pdev:\t{pdev}\ndrm-engine-render:\t{ns} ns\n");
            let c = parse_drm_fdinfo(&text).unwrap();
            (client_key(&c, 1, 3), c)
        };
        let prev: HashMap<_, _> = [mk("gpu-a", 1, 0), mk("gpu-b", 1, 0)].into_iter().collect();
        let cur: HashMap<_, _> = [mk("gpu-a", 1, 400_000_000), mk("gpu-b", 1, 300_000_000)].into_iter().collect();
        let u = gpu_usage(&prev, &cur, 1e9);
        assert_eq!(u.pdev, "gpu-a", "the busiest device is reported, deterministically");
        assert!((u.busy_pct - 40.0).abs() < 0.01, "not 70: {}", u.busy_pct);
        assert_eq!(u.clients, 1);
    }

    #[test]
    fn no_visible_gpu_client_is_not_a_zero_reading() {
        let u = gpu_usage(&HashMap::new(), &HashMap::new(), 1e9);
        assert_eq!(u.clients, 0, "the sampler turns clients == 0 into no value");
    }

    #[test]
    fn a_network_card_that_just_appeared_has_no_rate() {
        let a = parse_net_dev(NET);
        assert!(net_rate(&[], &a, 1.0).is_none(), "no earlier counter");
        let other = vec![NetCounters { name: "enx0".into(), rx_bytes: 1, tx_bytes: 1 }];
        assert!(net_rate(&a, &other, 1.0).is_none(), "no card in both samples");
    }

    #[test]
    fn scales_are_round_numbers_that_hold_the_peak() {
        assert_eq!(nice_scale(0.0, 1e6), 1e6);
        assert_eq!(nice_scale(1.2e6, 1e6), 2e6);
        assert_eq!(nice_scale(3.1e6, 1e6), 5e6);
        assert_eq!(nice_scale(5e6, 1e6), 5e6);
        assert_eq!(nice_scale(5.1e6, 1e6), 1e7);
        assert_eq!(nice_scale(48e6, 1e6), 5e7);
    }

    #[test]
    fn rates_read_in_plain_units() {
        assert_eq!(format_rate(512.0), "512 B/s");
        assert_eq!(format_rate(12_400.0), "12 KB/s");
        assert_eq!(format_rate(2_300_000.0), "2.3 MB/s");
        assert_eq!(format_rate(1_500_000_000.0), "1.5 GB/s");
        assert_eq!(format_rate(999_999.0), "1.0 MB/s", "never 1000 KB/s");
        assert_eq!(format_rate(999_960_000.0), "1.0 GB/s", "never 1000.0 MB/s");
        assert_eq!(format_rate(999.4), "999 B/s");
        assert_eq!(format_gib(15 * 1024 * 1024), "15.0 GB");
    }

    #[test]
    fn live_sampler_reads_this_machine() {
        let mut s = Sampler::new();
        let started = Instant::now();
        let first = s.sample();
        let took = started.elapsed();
        eprintln!("one sample took {took:?}");
        // Walking every process's file descriptors for GPU use is the costly part; it runs once a second.
        assert!(took < std::time::Duration::from_millis(500), "sampling is too slow: {took:?}");
        assert!(first.cpu.is_none() && first.net.is_none(), "no rates from a single sample");
        assert!(first.memory.is_some() && first.load.is_some());
        std::thread::sleep(std::time::Duration::from_millis(300));
        let second = s.sample();
        let cpu = second.cpu.expect("second sample has CPU usage");
        assert!((0.0..=100.0).contains(&cpu.busy_pct));
        assert!(!cpu.per_core.is_empty());
        assert!(second.gpu.is_some());
    }
}
