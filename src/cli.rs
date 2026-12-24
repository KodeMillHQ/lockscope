//! The command line: the same answers as the window, for a terminal, a script or a server without a
//! desktop. Read-only, like the scanner it uses: no command here ends or changes anything.
//!
//! Exit codes: 0 something was found, 1 nothing was found, 2 the question could not be answered,
//! 3 nothing was found but some processes could not be read, so it is not proof.

use std::ffi::OsString;
use std::io::Write;
use std::path::Path;

use crate::advice::{is_unsafe_char, Step};
use crate::model::{format_kib, FileReport, HoldKind, LockPath, LockRow, NetReport, NetRow, Severity};
use crate::scan;
use crate::space::SpaceReport;

const FOUND: i32 = 0;
const NOTHING: i32 = 1;
const ERROR: i32 = 2;
const INCOMPLETE: i32 = 3;

const HELP: &str = "\
Lockscope: who is holding that file, drive or port?

Usage:
  lockscope                     open the window
  lockscope who PATH            who holds a file, folder or mounted drive
  lockscope port N              who listens on a port (8080 or :8080)
  lockscope locks               every locked file, its holder and who waits
      --waiting                 only locks that something is waiting for
      --mine                    only locks held by your processes
  lockscope deleted             deleted files that still take up space

Options:
  --json                        print JSON, for scripts
  -h, --help                    show this help
  -V, --version                 show the version

Exit codes:
  0  found something
  1  found nothing
  2  could not answer (wrong command, no such file)
  3  found nothing, but some processes could not be read (try sudo)

It only reads and prints. The commands it suggests are never run for you.
";

#[derive(Debug, PartialEq, Eq)]
enum Ask {
    Who(OsString),
    Port(u16),
    Locks { waiting: bool, mine: bool },
    Deleted,
    Help,
    Version,
}

#[derive(Debug, PartialEq, Eq)]
struct Command {
    ask: Ask,
    json: bool,
}

fn parse(args: &[OsString]) -> Result<Command, String> {
    let (mut json, mut waiting, mut mine, mut only_words) = (false, false, false, false);
    let mut words: Vec<&OsString> = Vec::new();
    for arg in args {
        match arg.to_str() {
            _ if only_words => words.push(arg),
            Some("--") => only_words = true,
            Some("-h" | "--help") => return Ok(Command { ask: Ask::Help, json: false }),
            Some("-V" | "--version") => return Ok(Command { ask: Ask::Version, json: false }),
            Some("--json") => json = true,
            Some("--waiting") => waiting = true,
            Some("--mine") => mine = true,
            Some(flag) if flag.starts_with('-') && flag.len() > 1 => return Err(format!("unknown option {flag}")),
            _ => words.push(arg),
        }
    }
    let name = words.first().and_then(|w| w.to_str()).unwrap_or("");
    let ask = match (name, words.get(1), words.len()) {
        ("who", Some(path), 2) => Ask::Who((*path).clone()),
        ("who", None, _) => return Err("who needs a path, for example: lockscope who /mnt/usb".into()),
        ("who", _, _) => return Err("who takes one path; put quotes around a name with spaces".into()),
        ("port", Some(port), 2) => {
            let text = port.to_string_lossy();
            match text.strip_prefix(':').unwrap_or(&text).parse::<u16>() {
                Ok(n) if n > 0 => Ask::Port(n),
                _ => return Err(format!("{text} is not a port number (1 to 65535)")),
            }
        }
        ("port", _, _) => return Err("port needs one number, for example: lockscope port 8080".into()),
        ("locks", None, _) => Ask::Locks { waiting, mine },
        ("deleted", None, _) => Ask::Deleted,
        ("help", None, _) => Ask::Help,
        ("", _, _) => return Err("no command given".into()),
        ("locks" | "deleted" | "help", _, _) => return Err(format!("{name} takes no argument")),
        _ => return Err(format!("unknown command {}", words[0].to_string_lossy())),
    };
    if (waiting || mine) && !matches!(ask, Ask::Locks { .. }) {
        return Err("--waiting and --mine go with the locks command".into());
    }
    Ok(Command { ask, json })
}

/// To stderr. A full or closed stderr must not turn into a crash.
fn say(text: &str) {
    let _ = std::io::stderr().lock().write_all(text.as_bytes());
}

/// Answers a command, or returns None when there is none and the window should open.
pub fn run(args: &[OsString]) -> Option<i32> {
    if args.is_empty() {
        let set = |name: &str| std::env::var_os(name).is_some_and(|v| !v.is_empty());
        if set("WAYLAND_DISPLAY") || set("WAYLAND_SOCKET") || set("DISPLAY") {
            return None;
        }
        say("lockscope: there is no desktop session here, so the window cannot open.\nIt also answers in the terminal, for example: lockscope who /mnt/usb\nSee lockscope --help.\n");
        return Some(ERROR);
    }
    let command = match parse(args) {
        Ok(command) => command,
        Err(why) => {
            say(&format!("lockscope: {}\nSee lockscope --help.\n", clean(&why)));
            return Some(ERROR);
        }
    };
    let (text, code) = answer(&command);
    if code == ERROR {
        say(&text);
        return Some(code);
    }
    // One write, and a closed pipe (`| head`) is not a failure.
    match std::io::stdout().lock().write_all(text.as_bytes()) {
        Err(err) if err.kind() != std::io::ErrorKind::BrokenPipe => {
            say(&format!("lockscope: could not write the answer: {err}\n"));
            Some(ERROR)
        }
        _ => Some(code),
    }
}

fn answer(command: &Command) -> (String, i32) {
    let fail = |why: &str| (format!("lockscope: {}\n", clean(why)), ERROR);
    match &command.ask {
        Ask::Help => (HELP.to_string(), FOUND),
        Ask::Version => (format!("lockscope {}\n", env!("CARGO_PKG_VERSION")), FOUND),
        Ask::Who(path) => match scan::inspect_path_except(Path::new(path), &scan::load_users(), &scan::own_command_pids()) {
            Ok(report) => (if command.json { who_json(&report) } else { who_text(&report) }, code(report.holders.is_empty(), report.hidden_processes > 0)),
            Err(why) => fail(&why),
        },
        Ask::Port(port) => {
            let report = scan::read_network_report();
            if let Some(why) = &report.error {
                return fail(why);
            }
            (if command.json { port_json(&report, *port) } else { port_text(&report, *port) }, code(listeners(&report, *port).is_empty(), false))
        }
        Ask::Locks { waiting, mine } => {
            let report = scan::read_locks_report(&scan::load_users());
            if let Some(why) = &report.error {
                return fail(why);
            }
            let rows: Vec<&LockRow> = report.rows.iter().filter(|r| (!waiting || !r.waiters.is_empty()) && (!mine || r.mine)).collect();
            (if command.json { locks_json(&rows) } else { locks_text(&rows, *waiting) }, code(rows.is_empty(), false))
        }
        Ask::Deleted => {
            let report = scan::read_space_report(&scan::load_users());
            if let Some(why) = &report.error {
                return fail(why);
            }
            (if command.json { deleted_json(&report) } else { deleted_text(&report) }, code(report.files.is_empty(), report.incomplete()))
        }
    }
}

fn code(empty: bool, hidden: bool) -> i32 {
    match (empty, hidden) {
        (false, _) => FOUND,
        (true, true) => INCOMPLETE,
        (true, false) => NOTHING,
    }
}

// ------------------------------------------------------------------ text

/// File and process names are chosen by other people: control characters in them could rewrite the
/// terminal or fake a line, so they are shown as `?`.
fn clean(text: &str) -> String {
    text.chars().map(|c| if is_unsafe_char(c) { '?' } else { c }).collect()
}

/// Columns as wide as their longest cell; the last one is left as it is.
fn table(head: &[&str], rows: &[Vec<String>]) -> String {
    let rows: Vec<Vec<String>> = rows.iter().map(|r| r.iter().map(|c| clean(c)).collect()).collect();
    let widths: Vec<usize> = (0..head.len()).map(|i| rows.iter().map(|r| r[i].chars().count()).chain([head[i].len()]).max().unwrap_or(0)).collect();
    let line = |cells: Vec<&str>| {
        let mut out = String::from("  ");
        for (i, cell) in cells.iter().enumerate() {
            out.push_str(cell);
            if i + 1 < cells.len() {
                out.push_str(&" ".repeat(widths[i] - cell.chars().count() + 2));
            }
        }
        out.trim_end().to_string() + "\n"
    };
    let mut out = line(head.to_vec());
    for row in &rows {
        out.push_str(&line(row.iter().map(String::as_str).collect()));
    }
    out
}

fn steps_text(steps: &[Step]) -> String {
    if steps.is_empty() {
        return String::new();
    }
    let mut out = String::from("\nWhat you can do next:\n");
    for step in steps {
        out.push_str(&format!("  - {}\n", clean(&step.text)));
        if let Some(command) = &step.command {
            out.push_str(&format!("      {command}\n"));
        }
    }
    out
}

fn severity(s: Severity) -> &'static str {
    match s {
        Severity::Clear => "CLEAR",
        Severity::Info => "INFO",
        Severity::Warn => "WARNING",
        Severity::Block => "BLOCKED",
    }
}

fn kind_of(report: &FileReport) -> String {
    match &report.target.mount {
        Some(mount) => format!("drive, {}", mount.fstype),
        None if report.target.is_dir => "folder".into(),
        None => "file".into(),
    }
}

fn who_text(report: &FileReport) -> String {
    let mut out = format!("{} ({})\n{}: {}\n", clean(&report.target.display), clean(&kind_of(report)), severity(report.verdict.severity), clean(&report.verdict.title));
    for line in &report.verdict.lines {
        out.push_str(&format!("  {}\n", clean(line)));
    }
    if !report.holders.is_empty() {
        out.push_str(&format!("\nHolders ({}):\n", report.holders.len()));
        let rows: Vec<Vec<String>> = report.holders.iter().map(|h| vec![h.pid.to_string(), h.user.clone(), h.process.clone(), h.kind.summary()]).collect();
        out.push_str(&table(&["PID", "USER", "PROCESS", "HOW"], &rows));
    }
    out + &steps_text(&report.steps)
}

fn listeners(report: &NetReport, port: u16) -> Vec<&NetRow> {
    report.rows.iter().filter(|r| r.socket.local_port == port && r.socket.is_listening()).collect()
}

fn account(uid: u32) -> String {
    if uid == 0 { "root".into() } else { format!("uid {uid}") }
}

fn port_text(report: &NetReport, port: u16) -> String {
    let rows = listeners(report, port);
    let mut out = String::new();
    if rows.is_empty() {
        out.push_str(&format!("Nothing is listening on port {port}.\n"));
        let open = report.rows.iter().filter(|r| r.socket.local_port == port).count();
        if open > 0 {
            out.push_str(&format!("{open} open connection{} still use{} it on this side.\n", if open == 1 { "" } else { "s" }, if open == 1 { "s" } else { "" }));
        }
        out.push_str("Ports inside containers are not checked.\n");
        return out;
    }
    out.push_str(&format!("Port {port} is in use:\n"));
    let cells: Vec<Vec<String>> = rows
        .iter()
        .map(|r| {
            let (pid, name) = r.owner.as_ref().map_or(("-".into(), "(owner hidden)".into()), |(pid, name)| (pid.to_string(), name.clone()));
            vec![pid, name, account(r.socket.uid), r.socket.proto.label().into(), std::net::SocketAddr::new(r.socket.local.to_canonical(), port).to_string()]
        })
        .collect();
    out.push_str(&table(&["PID", "PROCESS", "ACCOUNT", "PROTO", "ADDRESS"], &cells));
    out + &steps_text(&port_steps(&rows, port))
}

/// Each step once: a service on IPv4 and IPv6 has two sockets and one answer.
fn port_steps(rows: &[&NetRow], port: u16) -> Vec<Step> {
    let mut steps: Vec<Step> = Vec::new();
    for step in rows.iter().flat_map(|r| &r.steps) {
        if !steps.contains(step) {
            steps.push(step.clone());
        }
    }
    if rows.iter().any(|r| r.owner.is_none()) && !scan::asker().is_root() {
        steps.push(Step { text: "To see the process behind it, ask again as root:".into(), command: Some(format!("sudo lockscope port {port}")) });
    }
    steps
}

fn lock_path(row: &LockRow) -> String {
    match &row.path {
        LockPath::Known(path) => path.clone(),
        LockPath::Hidden => format!("(hidden) {}", row.device_label()),
        LockPath::NotFound => format!("(not known) {}", row.device_label()),
    }
}

fn locks_text(rows: &[&LockRow], waiting: bool) -> String {
    if rows.is_empty() {
        return if waiting { "Nothing is waiting for a lock.\n".into() } else { "No locks to show.\n".into() };
    }
    let cells: Vec<Vec<String>> = rows
        .iter()
        .map(|r| {
            let waiters = if r.waiters.is_empty() { "-".into() } else { r.waiters.iter().map(|(pid, name)| if *pid > 0 { format!("{name} {pid}") } else { name.clone() }).collect::<Vec<_>>().join(", ") };
            vec![if r.pid > 0 { r.pid.to_string() } else { "-".into() }, r.user.clone(), r.process.clone(), r.lock_label(), waiters, lock_path(r)]
        })
        .collect();
    table(&["PID", "USER", "PROCESS", "LOCK", "WAITING", "FILE"], &cells)
}

fn deleted_text(report: &SpaceReport) -> String {
    let mut out = String::new();
    if report.files.is_empty() {
        out.push_str(if report.incomplete() { "No deleted file found among the programs that could be read.\n" } else { "No program holds a deleted file open.\n" });
    } else {
        let n = report.files.len();
        out.push_str(&format!("{n} deleted file{} still held open: {} on disk", if n == 1 { " is" } else { "s are" }, if report.unknown_sizes() == n { "an unknown amount".into() } else { format_kib(report.disk_bytes() / 1024) }));
        if report.memory_bytes() > 0 {
            out.push_str(&format!(", {} in memory (tmpfs)", format_kib(report.memory_bytes() / 1024)));
        }
        if report.unknown_sizes() > 0 && report.unknown_sizes() < n {
            out.push_str(&format!(", {} more of unknown size", report.unknown_sizes()));
        }
        out.push_str(".\nThe space comes back when the last program closes the file.\n\n");
        let rows: Vec<Vec<String>> = report
            .files
            .iter()
            .map(|f| {
                let mut by = f.holders.iter().take(2).map(|h| format!("{} {}", h.process, h.pid)).collect::<Vec<_>>().join(", ");
                if f.holders.len() > 2 {
                    by.push_str(&format!(" and {} more", f.holders.len() - 2));
                }
                vec![f.bytes.map_or("?".into(), |b| format_kib(b / 1024)), f.mount.clone(), by, f.path.clone()]
            })
            .collect();
        out.push_str(&table(&["SIZE", "ON", "HELD BY", "FILE"], &rows));
        // Steps for the biggest one only; the rest follow the same pattern.
        if let Some(file) = report.files.first() {
            out.push_str(&steps_text(&file.steps).replacen("What you can do next:", "What you can do next, for the first file:", 1));
        }
    }
    if report.unplaced > 0 {
        out.push_str(&format!("\n{} more on drives that were detached while in use are not listed.\n", report.unplaced));
    }
    out.push_str("\nNot counted: files kept only by a memory map (old libraries after an update), swap and loop files.\n");
    if report.hidden_processes > 0 {
        out.push_str(&format!("{} processes could not be read. For all of them: sudo lockscope deleted\n", report.hidden_processes));
    }
    out
}

// ------------------------------------------------------------------ JSON

enum Json {
    Null,
    Bool(bool),
    Num(u64),
    Str(String),
    List(Vec<Json>),
    Map(Vec<(&'static str, Json)>),
}

impl Json {
    fn str(text: impl Into<String>) -> Self {
        Self::Str(text.into())
    }

    fn write(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Self::Num(n) => out.push_str(&n.to_string()),
            Self::Str(text) => write_string(text, out),
            Self::List(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write(out);
                }
                out.push(']');
            }
            Self::Map(fields) => {
                out.push('{');
                for (i, (key, value)) in fields.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_string(key, out);
                    out.push(':');
                    value.write(out);
                }
                out.push('}');
            }
        }
    }

    fn line(&self) -> String {
        let mut out = String::new();
        self.write(&mut out);
        out + "\n"
    }
}

fn write_string(text: &str, out: &mut String) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            // Every character that is_unsafe_char names is in the basic plane, so four digits do.
            c if is_unsafe_char(c) => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn pid_json(pid: i32) -> Json {
    u64::try_from(pid).ok().filter(|p| *p > 0).map_or(Json::Null, Json::Num)
}

fn steps_json(steps: &[Step]) -> Json {
    Json::List(steps.iter().map(|s| Json::Map(vec![("text", Json::str(&s.text)), ("command", s.command.as_ref().map_or(Json::Null, Json::str))])).collect())
}

fn who_json(report: &FileReport) -> String {
    let holders = report.holders.iter().map(|h| {
        let kind = match &h.kind {
            HoldKind::Open { .. } => "open",
            HoldKind::KernelLock { .. } => "lock",
            HoldKind::Mapped { .. } => "mapped",
            HoldKind::WorkingDirectory => "working_directory",
            HoldKind::RunningExecutable => "running",
        };
        Json::Map(vec![("pid", pid_json(h.pid)), ("user", Json::str(&h.user)), ("process", Json::str(&h.process)), ("kind", Json::str(kind)), ("detail", Json::str(h.kind.summary()))])
    });
    Json::Map(vec![
        ("path", Json::str(&report.target.display)),
        ("type", Json::str(if report.target.mount.is_some() { "drive" } else if report.target.is_dir { "folder" } else { "file" })),
        ("verdict", Json::str(severity(report.verdict.severity).to_lowercase())),
        ("title", Json::str(&report.verdict.title)),
        ("holders", Json::List(holders.collect())),
        ("unreadable_processes", Json::Num(report.hidden_processes.into())),
        ("steps", steps_json(&report.steps)),
    ])
    .line()
}

fn port_json(report: &NetReport, port: u16) -> String {
    let rows = listeners(report, port);
    let list = rows.iter().map(|r| {
        Json::Map(vec![
            ("pid", r.owner.as_ref().map_or(Json::Null, |(pid, _)| pid_json(*pid))),
            ("process", r.owner.as_ref().map_or(Json::Null, |(_, name)| Json::str(name))),
            ("uid", Json::Num(r.socket.uid.into())),
            ("protocol", Json::str(r.socket.proto.label().to_lowercase())),
            ("address", Json::str(r.socket.local.to_canonical().to_string())),
        ])
    });
    Json::Map(vec![("port", Json::Num(port.into())), ("listeners", Json::List(list.collect())), ("containers_checked", Json::Bool(false)), ("steps", steps_json(&port_steps(&rows, port)))]).line()
}

fn locks_json(rows: &[&LockRow]) -> String {
    let list = rows.iter().map(|r| {
        let path = if let LockPath::Known(path) = &r.path { Json::str(path) } else { Json::Null };
        let waiters = r.waiters.iter().map(|(pid, name)| Json::Map(vec![("pid", pid_json(*pid)), ("process", Json::str(name))])).collect();
        Json::Map(vec![
            ("path", path),
            ("device", Json::str(format!("{}:{}", r.major, r.minor))),
            ("inode", Json::Num(r.inode)),
            ("pid", pid_json(r.pid)),
            ("user", Json::str(&r.user)),
            ("process", Json::str(&r.process)),
            ("kind", Json::str(&r.kind)),
            ("mode", Json::str(r.mode.to_lowercase())),
            ("mandatory", Json::Bool(r.mandatory)),
            ("range", Json::str(&r.range)),
            ("waiters", Json::List(waiters)),
        ])
    });
    Json::Map(vec![("locks", Json::List(list.collect()))]).line()
}

fn deleted_json(report: &SpaceReport) -> String {
    let files = report.files.iter().map(|f| {
        let holders = f.holders.iter().map(|h| {
            let fds = h.fds.iter().filter_map(|fd| u64::try_from(*fd).ok()).map(Json::Num).collect();
            Json::Map(vec![("pid", pid_json(h.pid)), ("user", Json::str(&h.user)), ("process", Json::str(&h.process)), ("fds", Json::List(fds))])
        });
        Json::Map(vec![
            ("path", Json::str(&f.path)),
            ("bytes", f.bytes.map_or(Json::Null, Json::Num)),
            ("mount", Json::str(&f.mount)),
            ("in_memory", Json::Bool(f.in_memory)),
            ("holders", Json::List(holders.collect())),
            ("steps", steps_json(&f.steps)),
        ])
    });
    Json::Map(vec![
        ("disk_bytes", Json::Num(report.disk_bytes())),
        ("memory_bytes", Json::Num(report.memory_bytes())),
        ("files_of_unknown_size", Json::Num(report.unknown_sizes() as u64)),
        ("files", Json::List(files.collect())),
        ("files_on_detached_drives", Json::Num(report.unplaced.into())),
        ("unreadable_processes", Json::Num(report.hidden_processes.into())),
    ])
    .line()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FileTarget, Holder, Verdict};
    use crate::ports::{Proto, Socket};

    fn read(args: &[&str]) -> Result<Command, String> {
        parse(&args.iter().map(OsString::from).collect::<Vec<_>>())
    }

    #[test]
    fn commands_and_options_are_read_in_any_order() {
        assert_eq!(read(&["who", "/mnt/a", "--json"]).unwrap(), Command { ask: Ask::Who("/mnt/a".into()), json: true });
        assert_eq!(read(&["--json", "port", ":8080"]).unwrap(), Command { ask: Ask::Port(8080), json: true });
        assert_eq!(read(&["port", "22"]).unwrap().ask, Ask::Port(22));
        assert_eq!(read(&["locks", "--waiting"]).unwrap().ask, Ask::Locks { waiting: true, mine: false });
        assert_eq!(read(&["deleted"]).unwrap().ask, Ask::Deleted);
        assert_eq!(read(&["who", "--", "--json"]).unwrap(), Command { ask: Ask::Who("--json".into()), json: false });
        assert_eq!(read(&["who", "--help"]).unwrap().ask, Ask::Help);
    }

    #[test]
    fn mistakes_are_named_and_never_open_the_window() {
        for bad in [&["who"][..], &["who", "a", "b"], &["port"], &["port", "0"], &["port", "70000"], &["port", "x"], &["lock"], &["--wat"], &["who", "/a", "--mine"], &["deleted", "x"], &["--json"]] {
            assert!(read(bad).is_err(), "{bad:?}");
        }
        assert_eq!(run(&["nonsense".into()]), Some(ERROR));
    }

    fn report(process: &str, hidden: u32) -> FileReport {
        FileReport {
            target: FileTarget { display: "/srv/a b".into(), is_dir: false, mount: None },
            holders: vec![Holder { pid: 7, user: "me".into(), process: process.into(), kind: HoldKind::RunningExecutable }],
            hidden_processes: hidden,
            verdict: Verdict { severity: Severity::Block, title: "Busy.".into(), lines: vec!["Why.".into()] },
            steps: vec![Step { text: "Stop it:".into(), command: Some("kill 7".into()) }],
        }
    }

    #[test]
    fn the_answer_has_the_verdict_the_holders_and_the_steps() {
        assert_eq!(
            who_text(&report("web", 0)),
            "/srv/a b (file)\nBLOCKED: Busy.\n  Why.\n\nHolders (1):\n  PID  USER  PROCESS  HOW\n  7    me    web      running this program\n\nWhat you can do next:\n  - Stop it:\n      kill 7\n"
        );
    }

    #[test]
    fn a_hostile_name_cannot_write_to_the_terminal_or_break_the_json() {
        let evil = "a\x1b]0;x\x07\nCLEAR \"q\" \\ \u{202e}";
        let text = who_text(&report(evil, 0));
        assert!(!text.contains('\x1b') && !text.contains('\u{202e}') && !text.contains("\nCLEAR"), "{text}");
        let json = who_json(&report(evil, 0));
        assert!(json.contains(r#""process":"a\u001b]0;x\u0007\u000aCLEAR \"q\" \\ \u202e""#), "{json}");
        assert_eq!(json.lines().count(), 1);
    }

    #[test]
    fn exit_codes_tell_nothing_found_from_not_allowed_to_look() {
        assert_eq!((code(false, true), code(true, false), code(true, true)), (0, 1, 3));
    }

    #[test]
    fn a_port_answer_lists_listeners_only_and_repeats_no_step() {
        let row = |state, addr: &str, inode| NetRow {
            socket: Socket { proto: Proto::Tcp, local: addr.parse().unwrap(), local_port: 8080, remote: "0.0.0.0".parse().unwrap(), remote_port: 0, state, inode, uid: 1000 },
            owner: Some((9, "node".into())),
            mine: true,
            steps: vec![Step { text: "Quit it:".into(), command: Some("kill 9".into()) }],
        };
        let report = NetReport { rows: vec![row(0x0A, "0.0.0.0", 1), row(0x0A, "::", 2), row(0x01, "127.0.0.1", 3)], error: None };
        let text = port_text(&report, 8080);
        assert_eq!(text.matches("node").count(), 2, "{text}");
        assert_eq!(text.matches("kill 9").count(), 1, "{text}");
        assert!(text.contains("[::]:8080") && text.contains("0.0.0.0:8080"), "{text}");
        assert!(port_text(&report, 81).starts_with("Nothing is listening on port 81."));
        let only_open = NetReport { rows: vec![row(0x01, "127.0.0.1", 3)], error: None };
        assert!(port_text(&only_open, 8080).contains("1 open connection still uses it"));
    }

    #[test]
    fn real_reads_answer_without_a_window() {
        let here = Command { ask: Ask::Who(env!("CARGO_MANIFEST_DIR").into()), json: true };
        let (text, code) = answer(&here);
        assert!(text.starts_with("{\"path\":") && code != ERROR, "{text}");
        assert_eq!(answer(&Command { ask: Ask::Who("/no/such/file".into()), json: false }).1, ERROR);
        assert_ne!(answer(&Command { ask: Ask::Locks { waiting: false, mine: false }, json: true }).1, ERROR);
        assert_ne!(answer(&Command { ask: Ask::Deleted, json: false }).1, ERROR);
    }
}
