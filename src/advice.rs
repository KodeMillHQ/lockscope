//! "What you can do next": plain steps for the thing that is in the way, some with a command to copy.
//!
//! Lockscope never runs any of these commands. They are text to read, copy and decide on. Names in
//! them (units, paths) can be chosen by other users on the machine, so every one is quoted for the
//! shell, and a name with control or direction-changing characters gives no command at all.

use crate::model::{HoldKind, Holder};
use crate::table::{classify_unit, UnitKind};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub text: String,
    pub command: Option<String>,
}

impl Step {
    fn text(text: impl Into<String>) -> Self {
        Self { text: text.into(), command: None }
    }

    fn run(text: impl Into<String>, command: Option<String>) -> Self {
        Self { text: text.into(), command }
    }
}

/// Which service manager a unit belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Manager {
    System,
    /// The per-login manager of this uid (`systemctl --user`).
    User(u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitRef {
    pub name: String,
    pub manager: Manager,
    /// Inside another system (LXC, nspawn, a virtual machine): `name` says where, and no service of
    /// this machine is meant.
    pub foreign: bool,
}

/// A process that is in the way, with what is needed to say how to stop it properly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    pub pid: i32,
    pub process: String,
    pub user: String,
    pub uid: u32,
    pub kernel: bool,
    /// A shell waiting for commands on a terminal, not one that runs a script.
    pub prompt: bool,
    pub unit: Option<UnitRef>,
}

/// Who is asking.
#[derive(Debug, Clone, Copy)]
pub struct Asker {
    pub uid: u32,
    pub pid: i32,
}

impl Asker {
    pub fn is_root(self) -> bool {
        self.uid == 0
    }

    fn sudo(self) -> &'static str {
        if self.is_root() { "" } else { "sudo " }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Goal {
    /// Make it let go: stop it.
    Release,
    /// Give back the space of deleted files: a restart is enough for a service.
    FreeSpace,
}

/// At most this many programs get their own steps; more would be a wall of commands.
const MAX_OWNERS: usize = 4;

/// Characters that move the cursor, end the line, or make text read in another order.
pub fn is_unsafe_char(c: char) -> bool {
    c.is_control() || matches!(c, '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// One word for a POSIX shell, or None when it holds characters that are not safe to paste.
pub fn shell_word(word: &str) -> Option<String> {
    if word.is_empty() || word.chars().any(is_unsafe_char) || word.contains('\u{fffd}') {
        return None;
    }
    let plain = word.chars().all(|c| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c));
    Some(if plain { word.to_string() } else { format!("'{}'", word.replace('\'', r"'\''")) })
}

/// The unit a process runs in, from `/proc/<pid>/cgroup`. A container wins over any unit inside it:
/// `nginx.service` in a container is not a service of this machine.
pub fn unit_from_cgroup(text: &str) -> Option<UnitRef> {
    let path = text
        .lines()
        .find_map(|l| l.strip_prefix("0::").filter(|p| p.trim().len() > 1))
        // Older systems keep the units in a hierarchy of their own.
        .or_else(|| text.lines().find_map(|l| l.split_once(":name=systemd:").map(|(_, p)| p)))?
        .trim();
    let mut manager = Manager::System;
    let mut unit = None;
    let mut inside: Option<&str> = None;
    let mut before = "";
    for part in path.split('/') {
        if let Some(uid) = part.strip_prefix("user@").and_then(|r| r.strip_suffix(".service")).and_then(|r| r.parse().ok()) {
            manager = Manager::User(uid);
        }
        // Without the systemd cgroup driver Docker uses plain folders: /docker/<id>.
        let bare = (before == "docker" && container_id(part)).then(|| format!("docker-{part}.scope"));
        if let Some(name) = bare.or_else(|| container_of(part).is_some().then(|| part.to_string())) {
            return Some(UnitRef { name, manager, foreign: false });
        }
        if is_foreign(part) {
            inside = Some(part);
        }
        if [".service", ".scope"].iter().any(|s| part.ends_with(s)) {
            unit = Some(part.to_string());
        }
        before = part;
    }
    match inside {
        Some(part) => Some(UnitRef { name: part.to_string(), manager, foreign: true }),
        None => unit.map(|name| UnitRef { name, manager, foreign: false }),
    }
}

/// Folders that hold containers or virtual machines this app cannot name a command for. Whatever unit
/// is written below them belongs to that other system, not to this one.
fn is_foreign(part: &str) -> bool {
    part == "lxc" || part == "machine.slice" || ["lxc.payload", "lxc.monitor", "systemd-nspawn@", "machine-", "kubepods", "incus", "lxd-"].iter().any(|p| part.starts_with(p))
}

fn container_id(id: &str) -> bool {
    id.len() >= 12 && id.chars().all(|c| c.is_ascii_hexdigit())
}

/// Runtime and short id, only when the id really is one.
fn container_of(unit: &str) -> Option<(&'static str, String)> {
    match classify_unit(unit) {
        UnitKind::Container { runtime, id } if container_id(&id) => Some((runtime, id)),
        _ => None,
    }
}

/// Services whose stop can end a session, cut off the network or a remote login. Not a complete list,
/// so every other stop comes with the name of the service and a look at its log.
fn is_core(unit: &str) -> bool {
    const CORE: [&str; 41] = [
        "systemd-", "dbus", "gdm", "sddm", "lightdm", "lxdm", "greetd", "ly.", "display-manager", "getty", "serial-getty", "console-getty", "user@", "user-runtime-dir", "polkit",
        "NetworkManager", "networking", "network.", "wpa_supplicant", "iwd", "connman", "tailscaled", "wg-quick", "openvpn", "cloudflared", "netbird", "zerotier", "firewalld", "nftables",
        "ssh.", "ssh@", "sshd", "dropbear",
        // The desktop, in a login's own manager.
        "org.gnome.", "gnome-", "plasma-", "xdg-", "pipewire", "wireplumber", "at-spi", "gvfs",
    ];
    CORE.iter().any(|p| unit.starts_with(p)) || is_session_program(unit.split(['.', '@']).next().unwrap_or(unit))
}

/// Programs that are a login: ending one logs its user out.
fn is_session_program(process: &str) -> bool {
    ["sshd", "gdm", "sddm", "lightdm", "gnome-session", "gnome-shell", "plasma", "startplasma", "kwin", "ksmserver", "cinnamon", "mate-session", "xfce4-session", "xfwm4"].iter().any(|p| process.starts_with(p))
        || matches!(process.trim_start_matches('-'), "systemd" | "(sd-pam)" | "login" | "agetty" | "mutter" | "sway" | "Hyprland" | "labwc" | "weston" | "river" | "niri" | "cosmic-comp" | "cosmic-session" | "i3" | "Xorg" | "X" | "Xwayland" | "tmux: server" | "screen" | "mosh-server")
}

/// Services that carry containers or virtual machines: stopping one can take all of them down.
fn is_machine_host(unit: &str) -> bool {
    ["docker.", "containerd.", "crio.", "k3s", "rke2-", "kubelet.", "libvirtd.", "virtqemud.", "incus", "lxd", "lxc", "podman.", "snap.docker.", "snap.lxd.", "snap.microk8s."].iter().any(|p| unit.starts_with(p))
}

/// systemd writes a dash inside a name as `\x2d`. For sentences only: commands keep the real name.
fn readable(name: &str) -> String {
    name.replace("\\x2d", "-")
}

/// The service name, when a stop belongs to the service manager. `app-server.service` of the system
/// is a service like any other; only in a login's manager does `app-` mean a desktop app.
fn service_name(unit: &UnitRef) -> Option<String> {
    if unit.foreign {
        return None;
    }
    match (unit.manager, classify_unit(&unit.name)) {
        (Manager::System, _) => unit.name.strip_suffix(".service").map(readable),
        (Manager::User(_), UnitKind::Service(name)) => Some(readable(&name)),
        _ => None,
    }
}

fn app_name(o: &Owner) -> Option<String> {
    match o.unit.as_ref().filter(|u| !u.foreign && matches!(u.manager, Manager::User(_))).map(|u| classify_unit(&u.name)) {
        Some(UnitKind::App(name)) => Some(readable(&name)),
        _ => None,
    }
}

pub fn is_shell(process: &str) -> bool {
    matches!(process.trim_start_matches('-'), "bash" | "zsh" | "fish" | "sh" | "dash" | "ksh" | "tcsh" | "nu")
}

/// How to make one program let go.
pub fn owner_steps(o: &Owner, ask: Asker, goal: Goal) -> Vec<Step> {
    let who = format!("{} (pid {})", o.process, o.pid);
    // Pid 1 is the system itself.
    if o.pid <= 1 || o.pid == ask.pid || o.kernel {
        return Vec::new();
    }
    let look = |text: String| vec![Step::run(text, Some(format!("ps -fp {}", o.pid)))];
    let verb = if goal == Goal::FreeSpace { "restart" } else { "stop" };
    if let Some(unit) = &o.unit {
        if unit.foreign {
            return look(format!("{who} runs inside a container or virtual machine ({}). Stop it from in there, or with the tool that started that container or machine. To see what it is:", unit.name));
        }
        if let Some((runtime, id)) = container_of(&unit.name) {
            let text = format!("{who} runs inside {runtime} container {id}. {} the container, not the process.", if goal == Goal::FreeSpace { "Restart" } else { "Stop" });
            return match (runtime, unit.manager) {
                ("Docker", Manager::System) => vec![Step::run(text, Some(format!("{}docker {verb} {id}", ask.sudo())))],
                ("Podman", Manager::System) => vec![Step::run(text, Some(format!("{}podman {verb} {id}", ask.sudo())))],
                // Rootless containers belong to the user who started them.
                ("Docker", Manager::User(uid)) if uid == ask.uid => vec![Step::run(text, Some(format!("docker {verb} {id}")))],
                ("Podman", Manager::User(uid)) if uid == ask.uid => vec![Step::run(text, Some(format!("podman {verb} {id}")))],
                (_, Manager::User(uid)) => vec![Step::text(format!("{text} It belongs to uid {uid}, so do it from that account."))],
                // Kubernetes starts a stopped container again: look first, then change the pod.
                _ => vec![Step::run(format!("{who} runs inside {runtime} container {id}. Kubernetes usually starts it again, so change its pod or deployment instead. To see which pod it is:"), Some(format!("{}crictl ps --id {id}", ask.sudo())))],
            };
        }
        if let Some(name) = service_name(unit) {
            let word = shell_word(&unit.name);
            let (yours, user) = match unit.manager {
                Manager::System => (true, ""),
                Manager::User(uid) => (uid == ask.uid, "--user "),
            };
            if !yours {
                return vec![Step::text(format!("{who} runs as {name}, a service of another login ({}). It can be stopped from that account.", o.user))];
            }
            let status = word.clone().map(|u| format!("systemctl {user}status {u}"));
            if is_core(&unit.name) || is_session_program(&o.process) {
                return vec![Step::run(format!("{who} is part of {name}, which the system or your session depends on. Stopping it can log you out or cut off the network, so look before you act."), status)];
            }
            if is_machine_host(&unit.name) {
                return vec![Step::run(format!("{who} is part of {name}, which runs containers or virtual machines. Stopping it can stop all of them, so look before you act."), status)];
            }
            let sudo = if user.is_empty() { ask.sudo() } else { "" };
            let mut steps = vec![Step::run(
                format!("{who} runs as the {name} service. {}", if goal == Goal::FreeSpace { "Restarting the service closes its old files." } else { "Stop the service, not just the process: systemd may start a process again." }),
                word.clone().map(|u| format!("{sudo}systemctl {user}{verb} {u}")),
            )];
            if goal == Goal::Release {
                steps.push(Step::run(format!("To see what {name} was doing:"), word.map(|u| format!("{sudo}journalctl {user}-u {u} -n 50"))));
            }
            return steps;
        }
    }
    if is_session_program(&o.process) || o.unit.as_ref().is_some_and(|u| u.name == "init.scope") {
        return look(format!("{who} is part of a login of {}. Ending it can log that user out, so log out normally instead. To see what it is:", o.user));
    }
    if o.uid != ask.uid && !ask.is_root() {
        return look(format!("{who} belongs to {}. Ask them, or an administrator, to close it. To see what it is:", o.user));
    }
    let kill = Some(format!("kill {}", o.pid));
    if let Some(app) = app_name(o) {
        // The app itself, or anything started inside it (a script in a terminal, an editor's helper).
        return vec![Step::run(format!("{who} runs inside the desktop app {app}. Save your work and close it there, or ask it to quit:"), kill)];
    }
    vec![Step::run(format!("{who} runs as {}. Save any work in it and close it, or ask it to quit:", o.user), kill)]
}

/// Steps for several programs: one entry per service, container or process, capped.
pub fn owners_steps(owners: &[Owner], ask: Asker, goal: Goal) -> Vec<Step> {
    let mut seen: Vec<&Owner> = Vec::new();
    for o in owners.iter().filter(|o| o.pid > 1 && o.pid != ask.pid && !o.kernel) {
        // The workers of a service or container share one answer. A desktop app also holds whatever was
        // started inside it, so there only processes of the same name count as one.
        let shares = |u: &UnitRef| u.foreign || container_of(&u.name).is_some() || service_name(u).is_some();
        let same = |a: &&Owner| a.pid == o.pid || (a.unit.is_some() && a.unit == o.unit && (a.process == o.process && app_name(o).is_some() || o.unit.as_ref().is_some_and(shares)));
        if !seen.iter().any(same) {
            seen.push(o);
        }
    }
    let mut steps: Vec<Step> = seen.iter().take(MAX_OWNERS).flat_map(|o| owner_steps(o, ask, goal)).collect();
    if seen.len() > MAX_OWNERS {
        let more = seen.len() - MAX_OWNERS;
        steps.push(Step::text(format!("{more} more program{} also in the way. Deal with these first, then check again.", if more == 1 { " is" } else { "s are" })));
    }
    steps
}

/// How to free a listening port.
pub fn port_steps(owner: &Owner, port: u16, ask: Asker) -> Vec<Step> {
    if owner.pid == 1 {
        return vec![Step::run("systemd itself listens here for a socket unit and starts the service on the first connection. To see which one:", Some("systemctl list-sockets".into()))];
    }
    if owner.process == "docker-proxy" {
        return vec![Step::run("Docker forwards this port into a container. Find that container, then stop it with docker stop:", Some(format!("{}docker ps --filter publish={port}", ask.sudo())))];
    }
    owners_steps(std::slice::from_ref(owner), ask, Goal::Release)
}

/// What was checked, as far as the advice needs to know.
pub struct Checked<'a> {
    pub path: &'a str,
    pub is_dir: bool,
    /// Set for a mount point: the drives mounted below it.
    pub submounts: Option<&'a [String]>,
    pub hidden: u32,
}

/// The holders that are really in the way. A reader of a file blocks nothing, so it gets no advice.
fn in_the_way<'a>(holders: &'a [Holder], checked: &Checked) -> Vec<&'a Holder> {
    let working = |h: &&Holder| matches!(h.kind, HoldKind::WorkingDirectory);
    if checked.submounts.is_some() {
        return holders.iter().filter(|h| !matches!(h.kind, HoldKind::KernelLock { .. })).collect();
    }
    if checked.is_dir && holders.iter().any(|h| working(&h)) {
        return holders.iter().filter(working).collect();
    }
    holders
        .iter()
        .filter(|h| match &h.kind {
            HoldKind::RunningExecutable | HoldKind::WorkingDirectory => true,
            HoldKind::Mapped { perms } => !checked.is_dir && perms.contains('x'),
            HoldKind::KernelLock { mode, .. } => mode == "WRITE",
            HoldKind::Open { access, .. } => access.can_write(),
        })
        .collect()
}

/// Mount points that belong to the running system. Emptying them to unmount them breaks it.
fn is_system_place(path: &str) -> bool {
    let below = |top: &str| path.strip_prefix(top).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
    matches!(path, "/" | "/usr" | "/var" | "/etc" | "/tmp" | "/home" | "/var/home" | "/sysroot" | "/nix/store")
        || ["/dev", "/proc", "/sys"].iter().any(|top| below(top))
        // Removable drives are mounted under /run/media.
        || (below("/run") && !below("/run/media") && !below("/run/mount"))
}

/// The steps under a file, folder or drive verdict.
pub fn report_steps(checked: &Checked, holders: &[Holder], ask: Asker, mut owner: impl FnMut(&Holder) -> Owner) -> Vec<Step> {
    let mut steps = Vec::new();
    let path = shell_word(checked.path);
    if checked.submounts.is_some() && is_system_place(checked.path) {
        return vec![Step::text("The running system or its logins use this place all the time, so do not stop programs to unmount it. If you must, do it from a rescue system.")];
    }
    let blocking: Vec<(&Holder, Owner)> = in_the_way(holders, checked).into_iter().map(|h| (h, owner(h))).collect();
    // A shell sitting in the folder only has to leave it.
    let (shells, others): (Vec<_>, Vec<_>) = blocking.into_iter().partition(|(h, o)| {
        o.prompt && !holders.iter().any(|x| x.pid == h.pid && !matches!(x.kind, HoldKind::WorkingDirectory))
    });
    if let Some((_, first)) = shells.first() {
        let mut pids: Vec<String> = shells.iter().map(|(h, _)| h.pid.to_string()).collect();
        pids.dedup();
        let more = if pids.len() > MAX_OWNERS { format!(" and {} more", pids.len() - MAX_OWNERS) } else { String::new() };
        pids.truncate(MAX_OWNERS);
        steps.push(Step::run(
            format!("A terminal of {} is sitting in this folder ({} pid {}{more}). Type this in that terminal, or close it:", first.user, first.process, pids.join(", ")),
            // Not `cd ~`: the home folder can be on the same drive.
            Some("cd /".into()),
        ));
    }
    if !checked.is_dir && others.iter().any(|(h, _)| matches!(h.kind, HoldKind::RunningExecutable | HoldKind::Mapped { .. })) {
        steps.push(Step::text("To update the file without stopping the program, write the new version next to it and rename it over this name (mv). The running program keeps the old copy until it restarts."));
    }
    let owners: Vec<Owner> = others.into_iter().map(|(_, o)| o).collect();
    steps.extend(owners_steps(&owners, ask, Goal::Release));
    if let Some(submounts) = checked.submounts {
        if !submounts.is_empty() {
            // The deepest first, or the outer ones are busy too.
            let mut inner: Vec<&String> = submounts.iter().collect();
            inner.sort_by_key(|p| std::cmp::Reverse(p.matches('/').count()));
            let words: Option<Vec<String>> = inner.iter().map(|p| shell_word(p)).collect();
            steps.push(Step::run("Unmount the drives inside it first:", words.filter(|w| w.len() <= 8).map(|w| format!("{}umount -- {}", ask.sudo(), w.join(" ")))));
        }
        if !steps.is_empty() {
            steps.push(Step::run("Then unmount this drive:", path.clone().map(|p| format!("{}umount -- {p}", ask.sudo()))));
        }
    }
    if checked.hidden > 0 && !ask.is_root() {
        steps.push(Step::run("To include other users' processes, check again as root in a terminal:", path.map(|p| format!("sudo lockscope who -- {p}"))));
    }
    steps
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Access;

    const ME: Asker = Asker { uid: 1000, pid: 999 };
    const ROOT: Asker = Asker { uid: 0, pid: 999 };

    fn owner(process: &str, uid: u32, cgroup: &str) -> Owner {
        Owner { pid: 42, process: process.into(), user: "someone".into(), uid, kernel: false, prompt: false, unit: unit_from_cgroup(cgroup) }
    }

    fn commands(steps: &[Step]) -> Vec<&str> {
        steps.iter().filter_map(|s| s.command.as_deref()).collect()
    }

    fn held(pid: i32, process: &str, kind: HoldKind) -> Holder {
        Holder { pid, user: "me".into(), process: process.into(), kind }
    }

    fn steps(checked: Checked, holders: &[Holder], ask: Asker) -> Vec<Step> {
        report_steps(&checked, holders, ask, |h| Owner { pid: h.pid, process: h.process.clone(), user: h.user.clone(), uid: 1000, kernel: false, prompt: is_shell(&h.process), unit: None })
    }

    #[test]
    fn a_system_service_is_stopped_through_systemd_with_sudo_only_when_needed() {
        let nginx = owner("nginx", 0, "0::/system.slice/nginx.service\n");
        assert_eq!(commands(&owner_steps(&nginx, ME, Goal::Release)), ["sudo systemctl stop nginx.service", "sudo journalctl -u nginx.service -n 50"]);
        assert_eq!(commands(&owner_steps(&nginx, ROOT, Goal::Release))[0], "systemctl stop nginx.service");
        assert_eq!(commands(&owner_steps(&nginx, ME, Goal::FreeSpace)), ["sudo systemctl restart nginx.service"]);
    }

    #[test]
    fn a_login_service_uses_the_user_manager_and_another_users_gets_no_command() {
        let cgroup = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/syncthing.service";
        assert_eq!(commands(&owner_steps(&owner("syncthing", 1000, cgroup), ME, Goal::Release)), ["systemctl --user stop syncthing.service", "journalctl --user -u syncthing.service -n 50"]);
        assert!(commands(&owner_steps(&owner("syncthing", 1000, cgroup), Asker { uid: 1001, pid: 1 }, Goal::Release)).is_empty());
        assert!(commands(&owner_steps(&owner("syncthing", 1000, cgroup), ROOT, Goal::Release)).is_empty(), "root's own user manager is a different one");
    }

    #[test]
    fn a_core_service_is_never_offered_a_stop() {
        for unit in ["dbus-broker.service", "systemd-logind.service", "gdm.service", "sshd.service", "ssh.service", "NetworkManager.service", "wpa_supplicant.service", "getty@tty1.service"] {
            let got = owner_steps(&owner("x", 0, &format!("0::/system.slice/{unit}")), ME, Goal::Release);
            assert_eq!(commands(&got), [format!("systemctl status {unit}")]);
        }
    }

    #[test]
    fn a_port_held_by_systemd_or_docker_points_at_the_real_owner() {
        let mut systemd = owner("systemd", 0, "0::/init.scope");
        systemd.pid = 1;
        assert_eq!(commands(&port_steps(&systemd, 22, ROOT)), ["systemctl list-sockets"]);
        assert!(owner_steps(&systemd, ROOT, Goal::Release).is_empty(), "never kill 1");
        let proxy = owner("docker-proxy", 0, "0::/system.slice/docker.service");
        assert_eq!(commands(&port_steps(&proxy, 8080, ME)), ["sudo docker ps --filter publish=8080"]);
        let host = owner("dockerd", 0, "0::/system.slice/docker.service");
        assert_eq!(commands(&owner_steps(&host, ROOT, Goal::Release)), ["systemctl status docker.service"]);
    }

    #[test]
    fn a_container_wins_over_the_service_inside_it() {
        let id = "3f2a1b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708";
        let inside = owner("nginx", 0, &format!("0::/system.slice/docker-{id}.scope/system.slice/nginx.service"));
        assert_eq!(commands(&owner_steps(&inside, ME, Goal::Release)), ["sudo docker stop 3f2a1b4c5d6e"]);
        let bare = owner("nginx", 0, &format!("0::/docker/{id}"));
        assert_eq!(commands(&owner_steps(&bare, ROOT, Goal::Release)), ["docker stop 3f2a1b4c5d6e"]);
        let rootless = owner("web", 1000, &format!("0::/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-{id}.scope/container"));
        assert_eq!(commands(&owner_steps(&rootless, ME, Goal::Release)), ["podman stop 3f2a1b4c5d6e"]);
        let k8s = owner("web", 0, &format!("0::/kubepods.slice/cri-containerd-{id}.scope"));
        assert_eq!(commands(&owner_steps(&k8s, ME, Goal::Release)), ["sudo crictl ps --id 3f2a1b4c5d6e"]);
    }

    #[test]
    fn a_made_up_container_or_unit_name_cannot_put_words_into_a_command() {
        let fake = owner("x", 1001, "0::/user.slice/docker-$(reboot)aaaaaaaa.scope");
        assert!(!commands(&owner_steps(&fake, ROOT, Goal::Release)).iter().any(|c| c.contains("reboot")));
        let odd = owner("x", 0, "0::/system.slice/a;reboot #'.service");
        assert_eq!(commands(&owner_steps(&odd, ROOT, Goal::FreeSpace)), [r"systemctl restart 'a;reboot #'\''.service'"]);
        let escaped = owner("x", 0, r"0::/system.slice/my\x2dapp.service");
        let got = owner_steps(&escaped, ROOT, Goal::FreeSpace);
        assert_eq!(commands(&got), [r"systemctl restart 'my\x2dapp.service'"]);
        assert!(got[0].text.contains("the my-app service"));
    }

    #[test]
    fn words_are_quoted_and_unsafe_ones_refused() {
        assert_eq!(shell_word("/mnt/data").as_deref(), Some("/mnt/data"));
        assert_eq!(shell_word("/mnt/my drive").as_deref(), Some("'/mnt/my drive'"));
        assert_eq!(shell_word("a'b").as_deref(), Some(r"'a'\''b'"));
        for bad in ["a\nb", "a\x1b[2J", "a\u{202e}b", "", "bad\u{fffd}name"] {
            assert_eq!(shell_word(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn plain_processes_get_kill_only_for_those_who_may_use_it() {
        let session = "0::/user.slice/user-1000.slice/session-3.scope";
        assert_eq!(commands(&owner_steps(&owner("vim", 1000, session), ME, Goal::Release)), ["kill 42"]);
        assert_eq!(commands(&owner_steps(&owner("vim", 1001, session), ME, Goal::Release)), ["ps -fp 42"]);
        assert_eq!(commands(&owner_steps(&owner("vim", 1001, session), ROOT, Goal::Release)), ["kill 42"]);
        let mut own = owner("lockscope", 1000, session);
        own.pid = ME.pid;
        assert!(owner_steps(&own, ME, Goal::Release).is_empty());
        let app = owner("gimp", 1000, "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-gimp-42.scope");
        let got = owner_steps(&app, ME, Goal::Release);
        assert!(got[0].text.contains("inside the desktop app gimp") && commands(&got) == ["kill 42"]);
        let script = Owner { pid: 43, ..owner("python3", 1000, "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-gimp-42.scope") };
        let helper = Owner { pid: 44, ..app.clone() };
        assert_eq!(commands(&owners_steps(&[app, helper, script], ME, Goal::Release)), ["kill 42", "kill 43"], "same name in one app is one answer, a script in it is not");
    }

    #[test]
    fn nothing_that_is_a_login_or_a_desktop_is_ever_offered_a_stop() {
        let login = "0::/user.slice/user-1000.slice/user@1000.service";
        let cases = [
            ("gnome-shell", format!("{login}/session.slice/org.gnome.Shell@user.service"), ME, "systemctl --user status org.gnome.Shell@user.service"),
            ("pipewire", format!("{login}/session.slice/pipewire.service"), ME, "systemctl --user status pipewire.service"),
            ("systemd", format!("{login}/init.scope"), ROOT, "ps -fp 42"),
            ("sshd-session", "0::/user.slice/user-1000.slice/session-3.scope".into(), ROOT, "ps -fp 42"),
            ("gnome-shell", format!("{login}/app.slice/app-x-1.scope"), ME, "ps -fp 42"),
        ];
        for (process, cgroup, ask, want) in cases {
            for goal in [Goal::Release, Goal::FreeSpace] {
                assert_eq!(commands(&owner_steps(&owner(process, 1000, &cgroup), ask, goal)), [want], "{process} in {cgroup}");
            }
        }
    }

    #[test]
    fn a_service_of_another_system_is_not_taken_for_one_of_this_machine() {
        for cgroup in [
            "0::/lxc.payload.web/system.slice/nginx.service",
            "0::/lxc/web/system.slice/nginx.service",
            "0::/machine.slice/systemd-nspawn@web.service/payload/system.slice/nginx.service",
            "0::/machine.slice/machine-qemu\\x2d1\\x2dvm.scope/libvirt/emulator",
            "0::/kubepods/burstable/pod1/3f2a1b4c5d6e7f80",
        ] {
            assert_eq!(commands(&owner_steps(&owner("nginx", 0, cgroup), ROOT, Goal::Release)), ["ps -fp 42"], "{cgroup}");
        }
        let podman = "0::/machine.slice/libpod-3f2a1b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708.scope";
        assert_eq!(commands(&owner_steps(&owner("web", 0, podman), ROOT, Goal::Release)), ["podman stop 3f2a1b4c5d6e"]);
    }

    #[test]
    fn a_system_service_called_app_something_is_a_service_also_on_older_systems() {
        for cgroup in ["0::/system.slice/app-server.service", "1:name=systemd:/system.slice/app-server.service\n0::/"] {
            assert_eq!(commands(&owner_steps(&owner("server", 0, cgroup), ROOT, Goal::FreeSpace)), ["systemctl restart app-server.service"]);
        }
    }

    #[test]
    fn places_the_system_lives_in_get_no_commands() {
        for path in ["/dev", "/dev/shm", "/run", "/run/user/1000", "/home", "/usr", "/sys/fs/cgroup"] {
            let got = steps(Checked { path, is_dir: true, submounts: Some(&["/x".to_string()]), hidden: 3 }, &[held(10, "vlc", HoldKind::WorkingDirectory)], ME);
            assert!(commands(&got).is_empty() && got.len() == 1, "{path}: {got:?}");
        }
        assert!(!is_system_place("/run/media/me/USB") && !is_system_place("/runner") && !is_system_place("/home/me/disk"));
    }

    #[test]
    fn a_reader_of_a_file_gets_no_advice() {
        let got = steps(Checked { path: "/a", is_dir: false, submounts: None, hidden: 0 }, &[held(5, "less", HoldKind::Open { fd: 3, access: Access::Read, deleted: false })], ME);
        assert!(got.is_empty(), "{got:?}");
    }

    #[test]
    fn a_terminal_in_a_drive_only_has_to_leave_and_the_drive_comes_last() {
        let holders = [held(10, "bash", HoldKind::WorkingDirectory), held(11, "vlc", HoldKind::Open { fd: 5, access: Access::Read, deleted: false })];
        let got = steps(Checked { path: "/mnt/usb", is_dir: true, submounts: Some(&[]), hidden: 2 }, &holders, ME);
        assert_eq!(commands(&got), ["cd /", "kill 11", "sudo umount -- /mnt/usb", "sudo lockscope who -- /mnt/usb"]);
    }

    #[test]
    fn a_shell_that_also_holds_a_file_is_not_told_that_cd_is_enough() {
        let holders = [held(10, "bash", HoldKind::WorkingDirectory), held(10, "bash", HoldKind::Open { fd: 5, access: Access::Write, deleted: false })];
        let got = steps(Checked { path: "/mnt/usb", is_dir: true, submounts: Some(&[]), hidden: 0 }, &holders, ME);
        assert_eq!(commands(&got), ["kill 10", "sudo umount -- /mnt/usb"]);
    }

    #[test]
    fn inner_drives_are_unmounted_deepest_first() {
        let inner = ["/mnt/a".to_string(), "/mnt/a/b c".to_string()];
        let got = steps(Checked { path: "/mnt", is_dir: true, submounts: Some(&inner), hidden: 0 }, &[], ROOT);
        assert_eq!(commands(&got), ["umount -- '/mnt/a/b c' /mnt/a", "umount -- /mnt"]);
    }

    #[test]
    fn the_system_drive_gets_a_plain_no() {
        let got = steps(Checked { path: "/", is_dir: true, submounts: Some(&[]), hidden: 9 }, &[held(1, "systemd", HoldKind::RunningExecutable)], ME);
        assert_eq!(got.len(), 1);
        assert!(got[0].command.is_none());
    }

    #[test]
    fn one_service_with_many_workers_is_one_entry_and_long_lists_are_capped() {
        let mut workers: Vec<Owner> = (11..16).map(|pid| Owner { pid, ..owner("nginx", 0, "0::/system.slice/nginx.service") }).collect();
        assert_eq!(owners_steps(&workers, ROOT, Goal::FreeSpace).len(), 1);
        for w in &mut workers {
            w.unit = None;
        }
        let got = owners_steps(&workers, ROOT, Goal::Release);
        assert_eq!(got.len(), 5);
        assert!(got[4].text.starts_with("1 more program is"));
    }
}
