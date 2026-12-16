//! What each process did in the last minute, so "what just made my computer slow?" has an
//! answer after the fact. The window keeps one sample per snapshot (every two seconds, or at
//! each manual refresh) for each running process and drops anything older than a minute.
//!
//! This is the window's own memory: it starts empty when the app opens, and nothing is read from
//! disk or from the system's logs. A process that appeared a moment ago has a short history.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use crate::model::ProcessInfo;

pub const WINDOW: Duration = Duration::from_secs(60);
/// A manual-refresh burst must not grow the ring without bound.
const MAX_SAMPLES: usize = 90;
/// Snapshots closer than this replace the last sample instead of adding one: a held F5 must not
/// push the interesting past out of the ring.
const MIN_GAP: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Point {
    pub at: Instant,
    /// None for a process's first sample when it appeared after the window opened: its CPU rate
    /// needs a previous snapshot, and 0% there would be a made-up number.
    pub cpu: Option<f32>,
    pub rss_kib: u64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Peak {
    pub cpu: f32,
    pub ago: Duration,
}

#[derive(Debug, Clone)]
struct Track {
    /// Raw start ticks of the process. A different value under the same pid is a new process.
    started: Option<u64>,
    points: VecDeque<Point>,
}

#[derive(Debug, Default)]
pub struct ProcHistory {
    tracks: HashMap<i32, Track>,
    /// False until the first snapshot has been recorded. That one has valid CPU rates for every
    /// process; after it, a process seen for the first time has not had a rate yet.
    primed: bool,
}

impl ProcHistory {
    /// Add one snapshot. `running` is the processes that are really there (not ghosts of ones that
    /// just exited). Processes that are gone lose their history.
    pub fn record<'a>(&mut self, now: Instant, running: impl Iterator<Item = &'a ProcessInfo>) {
        let mut seen = Vec::new();
        let primed = self.primed;
        for p in running {
            seen.push(p.pid);
            let track = self.tracks.entry(p.pid).or_insert_with(|| Track { started: p.start_ticks, points: VecDeque::new() });
            if track.started != p.start_ticks {
                // The pid was reused by a different process: the old past is not this one's.
                *track = Track { started: p.start_ticks, points: VecDeque::new() };
            }
            let cpu = if track.points.is_empty() && primed { None } else { Some(p.cpu_pct) };
            let point = Point { at: now, cpu, rss_kib: p.rss_kib };
            match track.points.back_mut() {
                Some(last) if now.saturating_duration_since(last.at) < MIN_GAP => {
                    *last = Point { at: last.at, cpu: point.cpu.or(last.cpu), rss_kib: point.rss_kib };
                }
                _ => track.points.push_back(point),
            }
            while track.points.front().is_some_and(|f| now.saturating_duration_since(f.at) > WINDOW) || track.points.len() > MAX_SAMPLES {
                track.points.pop_front();
            }
        }
        seen.sort_unstable();
        self.tracks.retain(|pid, _| seen.binary_search(pid).is_ok());
        self.primed = true;
    }

    /// Forget samples older than the window. Called as time passes, so that a paused app does
    /// not claim a ten minute old spike happened "in the last minute".
    pub fn expire(&mut self, now: Instant) {
        for track in self.tracks.values_mut() {
            while track.points.front().is_some_and(|f| now.saturating_duration_since(f.at) > WINDOW) {
                track.points.pop_front();
            }
        }
        self.tracks.retain(|_, t| !t.points.is_empty());
    }

    /// All samples of one process, oldest first.
    pub fn series(&self, pid: i32) -> Vec<Point> {
        self.tracks.get(&pid).map(|t| t.points.iter().copied().collect()).unwrap_or_default()
    }

    /// The busiest moment in the window. None when nothing has been recorded.
    pub fn peak(&self, pid: i32, now: Instant) -> Option<Peak> {
        let track = self.tracks.get(&pid)?;
        track
            .points
            .iter()
            .filter_map(|p| p.cpu.map(|cpu| (cpu, p.at)))
            .max_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)))
            .map(|(cpu, at)| Peak { cpu, ago: now.saturating_duration_since(at) })
    }

    /// The busiest sample's CPU, for sorting.
    pub fn peak_cpu(&self, pid: i32) -> Option<f32> {
        self.tracks.get(&pid)?.points.iter().filter_map(|p| p.cpu).max_by(f32::total_cmp)
    }

    /// Resident memory now minus the oldest sample in the window, in KiB. Needs two samples.
    pub fn memory_change(&self, pid: i32) -> Option<i64> {
        let track = self.tracks.get(&pid)?;
        if track.points.len() < 2 {
            return None;
        }
        let first = track.points.front()?.rss_kib as i64;
        let last = track.points.back()?.rss_kib as i64;
        Some(last - first)
    }
}

/// `+312 MB`, `-4.0 MB`, `0 KB`.
pub fn format_change(kib: i64) -> String {
    let sign = match kib {
        k if k > 0 => "+",
        k if k < 0 => "-",
        _ => "",
    };
    format!("{sign}{}", crate::model::format_kib(kib.unsigned_abs()))
}

/// `just now`, `12 s ago`, `2 min ago`.
pub fn format_ago(ago: Duration) -> String {
    match ago.as_secs() {
        0..=2 => "just now".to_string(),
        s if s < 60 => format!("{s} s ago"),
        s => format!("{} min ago", s / 60),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::sample_process;

    fn at(base: Instant, secs: u64) -> Instant {
        base + Duration::from_secs(secs)
    }

    fn run(cpu: f32, rss: u64, pid: i32) -> ProcessInfo {
        let mut p = sample_process(pid, 1, "p", cpu);
        p.rss_kib = rss;
        p.start_ticks = Some(1);
        p
    }

    #[test]
    fn the_peak_is_the_busiest_sample_and_says_how_long_ago() {
        let base = Instant::now();
        let mut h = ProcHistory::default();
        for (s, cpu) in [(0, 3.0), (2, 88.0), (4, 5.0), (6, 7.0)] {
            h.record(at(base, s), [run(cpu, 100, 7)].iter());
        }
        let peak = h.peak(7, at(base, 6)).unwrap();
        assert_eq!(peak.cpu, 88.0);
        assert_eq!(peak.ago, Duration::from_secs(4));
        assert_eq!(h.peak(99, at(base, 6)), None, "never seen: no answer, not zero");
    }

    #[test]
    fn samples_older_than_a_minute_fall_out() {
        let base = Instant::now();
        let mut h = ProcHistory::default();
        h.record(base, [run(95.0, 100, 7)].iter());
        h.record(at(base, 30), [run(2.0, 100, 7)].iter());
        h.record(at(base, 70), [run(1.0, 100, 7)].iter());
        assert_eq!(h.peak(7, at(base, 70)).unwrap().cpu, 2.0, "the 95% spike is 70 s old");
        assert_eq!(h.series(7).len(), 2);
    }

    #[test]
    fn memory_change_needs_two_samples_and_can_be_negative() {
        let base = Instant::now();
        let mut h = ProcHistory::default();
        h.record(base, [run(0.0, 500, 7)].iter());
        assert_eq!(h.memory_change(7), None);
        h.record(at(base, 2), [run(0.0, 800, 7)].iter());
        assert_eq!(h.memory_change(7), Some(300));
        h.record(at(base, 4), [run(0.0, 200, 7)].iter());
        assert_eq!(h.memory_change(7), Some(-300));
    }

    #[test]
    fn a_reused_pid_does_not_inherit_the_old_process_history() {
        let base = Instant::now();
        let mut h = ProcHistory::default();
        let mut old = run(90.0, 100, 7);
        old.start_ticks = Some(1000);
        h.record(base, [old].iter());
        let mut new = run(1.0, 100, 7);
        new.start_ticks = Some(5000);
        h.record(at(base, 2), [new].iter());
        assert_eq!(h.series(7).len(), 1);
        assert_eq!(h.peak(7, at(base, 2)), None, "the new process has no CPU rate yet; the old one's 90% is not inherited");
    }

    #[test]
    fn processes_that_are_gone_are_forgotten() {
        let base = Instant::now();
        let mut h = ProcHistory::default();
        h.record(base, [run(1.0, 1, 7), run(1.0, 1, 8)].iter());
        h.record(at(base, 2), [run(1.0, 1, 8)].iter());
        assert!(h.series(7).is_empty());
        assert_eq!(h.series(8).len(), 2);
    }

    #[test]
    fn a_refresh_burst_cannot_grow_the_ring_without_bound() {
        let base = Instant::now();
        let mut h = ProcHistory::default();
        for i in 0..500u64 {
            h.record(base + Duration::from_millis(i * 10), [run(1.0, 1, 7)].iter());
        }
        assert!(h.series(7).len() <= MAX_SAMPLES);
    }

    #[test]
    fn a_held_refresh_key_does_not_push_the_past_out() {
        let base = Instant::now();
        let mut h = ProcHistory::default();
        h.record(base, [run(95.0, 100, 7)].iter());
        h.record(at(base, 3), [run(2.0, 100, 7)].iter());
        for i in 0..400u64 {
            h.record(at(base, 40) + Duration::from_millis(i * 30), [run(1.0, 100, 7)].iter());
        }
        assert_eq!(h.peak_cpu(7), Some(95.0), "the spike from 40 s earlier is still there");
        assert!(h.series(7).len() < 20, "a burst of 400 refreshes made {} samples", h.series(7).len());
    }

    #[test]
    fn old_samples_expire_even_when_nothing_new_arrives() {
        let base = Instant::now();
        let mut h = ProcHistory::default();
        h.record(base, [run(95.0, 100, 7)].iter());
        h.record(at(base, 2), [run(1.0, 200, 7)].iter());
        h.expire(at(base, 61));
        assert_eq!(h.series(7).len(), 1, "only the 2 s sample is within a minute of 61 s");
        assert_eq!(h.memory_change(7), None);
        h.expire(at(base, 600));
        assert!(h.series(7).is_empty(), "paused for ten minutes: nothing is claimed about the last minute");
    }

    #[test]
    fn a_process_that_appears_later_has_no_cpu_figure_for_its_first_sample() {
        let base = Instant::now();
        let mut h = ProcHistory::default();
        h.record(base, [run(3.0, 100, 7)].iter());
        h.record(at(base, 2), [run(3.0, 100, 7), run(0.0, 50, 8)].iter());
        assert_eq!(h.peak_cpu(8), None, "its 0% is 'no rate yet', not a measurement");
        assert_eq!(h.peak(8, at(base, 2)), None);
        h.record(at(base, 4), [run(3.0, 100, 7), run(60.0, 60, 8)].iter());
        assert_eq!(h.peak_cpu(8), Some(60.0));
        assert_eq!(h.peak_cpu(7), Some(3.0), "a process present from the start is measured from the start");
        assert_eq!(h.memory_change(8), Some(10), "memory has a baseline from the first sample");
    }

    #[test]
    fn wording() {
        assert_eq!(format_change(0), "0 KB");
        assert!(format_change(300 * 1024).starts_with('+'));
        assert!(format_change(-4096).starts_with('-'));
        assert_eq!(format_ago(Duration::from_secs(1)), "just now");
        assert_eq!(format_ago(Duration::from_secs(12)), "12 s ago");
        assert_eq!(format_ago(Duration::from_secs(130)), "2 min ago");
    }

    #[test]
    fn keeping_sixty_processes_for_a_minute_is_small() {
        // 540 processes x 30 samples: well under a megabyte, so no cap on process count is needed.
        assert!(std::mem::size_of::<Point>() * 540 * 30 < 1_000_000);
    }
}
