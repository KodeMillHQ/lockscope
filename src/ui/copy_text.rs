//! Plain-text summaries for the "Copy as text" buttons: what a pane shows, nothing more, ending
//! with who read it and when, so a pasted summary says how old it is.

use crate::model::{format_cpu, format_kib, FileReport, LockPath, LockRow, ProcessInfo};

pub(super) fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The small "Copy as text" button. It reads "Copied" for two seconds after a click.
pub(super) fn copy_button(ui: &mut super::Ui, app: &mut super::ProcessApp, text: impl FnOnce() -> String) {
    let copied = app.copied_at.is_some_and(|at| at.elapsed() < std::time::Duration::from_secs(2));
    if ui.small_button(if copied { "Copied" } else { "Copy as text" }).on_hover_text("Puts a plain-text summary of this pane on the clipboard").clicked() {
        ui.ctx().copy_text(text());
        app.copied_at = Some(std::time::Instant::now());
    }
}

fn footer(now: u64) -> String {
    format!("Read by Lockscope {} on {}", env!("CARGO_PKG_VERSION"), crate::table::format_clock(now))
}

fn label(severity: crate::model::Severity) -> &'static str {
    match severity {
        crate::model::Severity::Clear => "CLEAR",
        crate::model::Severity::Info => "INFO",
        crate::model::Severity::Warn => "WARNING",
        crate::model::Severity::Block => "BLOCKED",
    }
}

/// A file or folder check: the verdict and every holder.
pub(super) fn report_text(report: &FileReport, now: u64) -> String {
    let name = std::path::Path::new(&report.target.display).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| report.target.display.clone());
    let mut out = format!("{name}\nPath:    {}\nVerdict: {}: {}\n", report.target.display, label(report.verdict.severity), report.verdict.title);
    for line in &report.verdict.lines {
        out.push_str(&format!("         {line}\n"));
    }
    if report.holders.is_empty() {
        out.push_str("Holders: none found\n");
    } else {
        out.push_str(&format!("Holders: {}\n", report.holders.len()));
        for holder in report.holders.iter().take(50) {
            out.push_str(&format!("  - {} (pid {}, {}): {}\n", holder.process, holder.pid, holder.user, holder.kind.summary()));
        }
        if report.holders.len() > 50 {
            out.push_str(&format!("  and {} more\n", report.holders.len() - 50));
        }
    }
    if report.hidden_processes > 0 {
        out.push_str(&format!("Not readable: {} processes (other users); run as root for a complete answer\n", report.hidden_processes));
    }
    out.push_str(&super::space_view::steps_as_text(&report.steps));
    out.push_str(&footer(now));
    out
}

/// One held lock.
pub(super) fn lock_text(row: &LockRow, now: u64) -> String {
    let (name, path) = match &row.path {
        LockPath::Known(p) => (std::path::Path::new(p).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| p.clone()), format!("Path:     {p}\n")),
        LockPath::Hidden => ("a file whose path is hidden".to_string(), format!("Path:     hidden (another user's process); {}\n", row.device_label())),
        LockPath::NotFound => ("a file whose path is not known".to_string(), format!("Path:     not known; {}\n", row.device_label())),
    };
    let held = if row.pid > 0 { format!("{} (pid {}, {})", row.process, row.pid, row.user) } else { row.process.clone() };
    let waiting = if row.waiters.is_empty() {
        "nobody".to_string()
    } else {
        row.waiters.iter().map(|(pid, name)| if *pid > 0 { format!("{name} (pid {pid})") } else { name.clone() }).collect::<Vec<_>>().join(", ")
    };
    format!("{name}\n{path}Lock:     {}, {}\nHeld by:  {held}\nWaiting:  {waiting}\n{}", row.lock_label(), row.range, footer(now))
}

/// A process, as the facts grid shows it.
pub(super) fn process_text(p: &ProcessInfo, now: u64) -> String {
    let mut out = format!("{} (pid {})\nUser:     {}, {}, {} thread{}\n", p.name, p.pid, p.user, p.state, p.threads, if p.threads == 1 { "" } else { "s" });
    if !p.cmdline.is_empty() {
        out.push_str(&format!("Command:  {}\n", p.cmdline));
    }
    out.push_str(&format!("Started:  {} ago\nCPU:      {}\nMemory:   {}\n", p.age, format_cpu(p.cpu_pct), format_kib(p.rss_kib)));
    if p.lock_count > 0 {
        out.push_str(&format!("Locks:    {}\n", p.lock_count));
    }
    out.push_str(&footer(now));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Holder, HoldKind, Severity, Verdict, FileTarget};

    fn lock(path: LockPath, pid: i32) -> LockRow {
        LockRow { path, major: 253, minor: 1, inode: 5, pid, process: "soffice.bin".into(), user: "me".into(), mine: true, kind: "POSIX".into(), mandatory: false, mode: "WRITE".into(), range: "whole file".into(), waiters: vec![], dup: 0 }
    }

    #[test]
    fn a_lock_summary_holds_what_the_pane_shows_and_when_it_was_read() {
        let text = lock_text(&lock(LockPath::Known("/home/me/a.ods".into()), 7), 0);
        assert!(text.starts_with("a.ods\nPath:     /home/me/a.ods\n"));
        assert!(text.contains("Lock:     write · POSIX, whole file"));
        assert!(text.contains("Held by:  soffice.bin (pid 7, me)"));
        assert!(text.contains("Waiting:  nobody"));
        assert!(text.contains("Read by Lockscope ") && text.contains(" on "));
        let hidden = lock_text(&lock(LockPath::Hidden, 7), 0);
        assert!(hidden.contains("hidden (another user's process); device 253:1 · inode 5"));
    }

    #[test]
    fn a_file_check_summary_lists_the_verdict_and_every_holder() {
        let report = FileReport {
            target: FileTarget { display: "/home/me/a.ods".into(), is_dir: false, mount: None },
            holders: vec![Holder { pid: 7, user: "me".into(), process: "soffice.bin".into(), kind: HoldKind::WorkingDirectory }],
            hidden_processes: 2,
            verdict: Verdict { severity: Severity::Warn, title: "One program has it".into(), lines: vec!["You can still change it.".into()] },
            steps: vec![crate::advice::Step { text: "Quit it:".into(), command: Some("kill 7".into()) }],
        };
        let text = report_text(&report, 0);
        assert!(text.contains("Verdict: WARNING: One program has it\n         You can still change it."));
        assert!(text.contains("Holders: 1\n  - soffice.bin (pid 7, me): "));
        assert!(text.contains("Not readable: 2 processes"));
        assert!(text.contains("Next:\n  - Quit it:\n      kill 7\nRead by"), "{text}");
    }
}
