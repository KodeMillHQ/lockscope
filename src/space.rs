//! Deleted files that still take up space: their name is gone, but a process keeps them open, so
//! the filesystem cannot free them. This is the usual reason `df` says full and `du` disagrees.
//!
//! Only `/proc/<pid>/fd` and `fdinfo` are walked. A file on a network or FUSE filesystem is listed
//! without its size: asking for the size could hang on a server that does not answer.

use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs;
use std::io;

use crate::advice::{owners_steps, Asker, Goal, Owner, Step};

const DELETED_SUFFIX: &str = " (deleted)";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceHolder {
    pub pid: i32,
    pub process: String,
    pub user: String,
    /// The descriptors it holds the file on.
    pub fds: Vec<i32>,
}

/// Device and inode: what tells one deleted file from another. The device is the one `stat` reports,
/// which on btrfs differs per subvolume, as inode numbers repeat between them. Only for a file that is
/// not asked for its size does it come from the mount table.
pub type SpaceKey = (u32, u32, u64);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletedFile {
    pub key: SpaceKey,
    /// The name it had.
    pub path: String,
    /// Bytes it takes up on the filesystem. None: not known.
    pub bytes: Option<u64>,
    /// On a network or FUSE filesystem, so its size was not asked for.
    pub remote: bool,
    /// Where its filesystem is mounted.
    pub mount: String,
    /// It sits on tmpfs: it takes memory, not disk.
    pub in_memory: bool,
    pub holders: Vec<SpaceHolder>,
    pub steps: Vec<Step>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpaceReport {
    /// Biggest first.
    pub files: Vec<DeletedFile>,
    /// Processes whose open files could not be read.
    pub hidden_processes: u32,
    /// Deleted files on a drive that is no longer in any mount table (detached while busy).
    pub unplaced: u32,
    pub error: Option<String>,
}

impl SpaceReport {
    pub fn unknown_sizes(&self) -> usize {
        self.files.iter().filter(|f| f.bytes.is_none()).count()
    }

    /// Something could not be read, so an empty list is not proof.
    pub fn incomplete(&self) -> bool {
        self.hidden_processes > 0 || self.unplaced > 0
    }

    pub fn disk_bytes(&self) -> u64 {
        self.files.iter().filter(|f| !f.in_memory).filter_map(|f| f.bytes).sum()
    }

    pub fn memory_bytes(&self) -> u64 {
        self.files.iter().filter(|f| f.in_memory).filter_map(|f| f.bytes).sum()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    dev: (u32, u32),
    point: String,
    fstype: String,
}

/// `/proc/<pid>/mountinfo`, by mount id.
fn parse_mounts(text: &str) -> HashMap<u64, Mount> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        let Some(dash) = f.iter().position(|x| *x == "-") else { continue };
        if dash < 5 || f.len() <= dash + 1 {
            continue;
        }
        let Some((major, minor)) = f[2].split_once(':') else { continue };
        let (Ok(id), Ok(major), Ok(minor)) = (f[0].parse(), major.parse(), minor.parse()) else { continue };
        out.insert(id, Mount { dev: (major, minor), point: crate::scan::unescape_mount(f[4]), fstype: f[dash + 1].to_string() });
    }
    out
}

/// Filesystems that can wait on something outside this machine (or on a helper program).
fn may_hang(fstype: &str) -> bool {
    fstype.starts_with("nfs") || fstype.starts_with("fuse") || matches!(fstype, "cifs" | "smb3" | "smbfs" | "9p" | "ceph" | "afs" | "glusterfs" | "lustre" | "beegfs" | "ocfs2" | "gfs2" | "autofs" | "virtiofs")
}

fn is_memory(fstype: &str) -> bool {
    matches!(fstype, "tmpfs" | "ramfs" | "devtmpfs" | "hugetlbfs")
}

/// What one look at an open descriptor gives.
struct Stat {
    key: SpaceKey,
    regular: bool,
    links: u32,
    bytes: u64,
}

/// Size of the file behind `/proc/<pid>/fd/<fd>`, without asking a server to refresh it.
fn stat_fd(link: &str) -> Option<Stat> {
    let path = CString::new(link).ok()?;
    let mut out: libc::statx = unsafe { std::mem::zeroed() };
    let want = libc::STATX_TYPE | libc::STATX_NLINK | libc::STATX_BLOCKS | libc::STATX_INO;
    // SAFETY: `path` is a valid C string and `out` a properly sized buffer, both alive for the call.
    let rc = unsafe { libc::statx(libc::AT_FDCWD, path.as_ptr(), libc::AT_STATX_DONT_SYNC, want, &mut out) };
    if rc != 0 || out.stx_mask & want != want {
        return None;
    }
    Some(Stat { key: (out.stx_dev_major, out.stx_dev_minor, out.stx_ino), regular: u32::from(out.stx_mode) & libc::S_IFMT == libc::S_IFREG, links: out.stx_nlink, bytes: out.stx_blocks * 512 })
}

/// Walks every readable process once. `owner` names a process and says which service it runs in.
pub fn read_space_report(ask: Asker, mut owner: impl FnMut(i32) -> Owner) -> SpaceReport {
    let mut mounts = parse_mounts(&fs::read_to_string("/proc/self/mountinfo").unwrap_or_default());
    let mut spaces: HashSet<String> = HashSet::new();
    let entries = match fs::read_dir("/proc") {
        Ok(entries) => entries,
        Err(err) => return SpaceReport { error: Some(format!("Could not read /proc: {err}")), ..Default::default() },
    };
    let mut hidden = 0;
    let mut files: HashMap<SpaceKey, (DeletedFile, Vec<Owner>)> = HashMap::new();
    let mut unplaced = 0;
    for entry in entries.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else { continue };
        let dir = match fs::read_dir(format!("/proc/{pid}/fd")) {
            Ok(dir) => dir,
            Err(err) => {
                let kernel = || fs::read_to_string(format!("/proc/{pid}/status")).is_ok_and(|s| s.lines().any(|l| l.starts_with("Kthread:") && l.ends_with('1')));
                if err.kind() == io::ErrorKind::PermissionDenied && !kernel() {
                    hidden += 1;
                }
                continue;
            }
        };
        let mut who: Option<Owner> = None;
        for fd in dir.flatten() {
            let Ok(target) = fs::read_link(fd.path()) else { continue };
            let raw = target.to_string_lossy();
            let Some(path) = raw.strip_suffix(DELETED_SUFFIX).filter(|p| p.starts_with('/')) else { continue };
            let Some(number) = fd.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else { continue };
            let Ok(info) = fs::read_to_string(format!("/proc/{pid}/fdinfo/{number}")) else { continue };
            let Some((mount_id, inode)) = crate::scan::parse_fdinfo(&info) else { continue };
            if !mounts.contains_key(&mount_id) {
                // A process in a container has its own mount table. Mount ids are unique on the machine.
                let space = fs::read_link(format!("/proc/{pid}/ns/mnt")).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
                if spaces.insert(space) {
                    for (id, mount) in parse_mounts(&fs::read_to_string(format!("/proc/{pid}/mountinfo")).unwrap_or_default()) {
                        mounts.entry(id).or_insert(mount);
                    }
                }
            }
            // Shared memory made without a file (memfd, SysV) is on no listed mount: not a deleted file.
            let Some(mount) = mounts.get(&mount_id) else {
                unplaced += u32::from(!is_kernel_made(path));
                continue;
            };
            let remote = may_hang(&mount.fstype);
            let stat = if remote { None } else { stat_fd(&format!("/proc/{pid}/fd/{number}")) };
            // Not a plain file, or it still has another name (a hard link): closing it frees nothing.
            if stat.as_ref().is_some_and(|s| !s.regular || s.links > 0) {
                continue;
            }
            let key = stat.as_ref().map_or((mount.dev.0, mount.dev.1, inode), |s| s.key);
            if !files.contains_key(&key) {
                let file = DeletedFile { key, path: path.to_string(), bytes: stat.map(|s| s.bytes), remote, mount: mount.point.clone(), in_memory: is_memory(&mount.fstype), holders: Vec::new(), steps: Vec::new() };
                files.insert(key, (file, Vec::new()));
            }
            let Some((file, owners)) = files.get_mut(&key) else { continue };
            let o = who.get_or_insert_with(|| owner(pid));
            match file.holders.iter_mut().find(|h| h.pid == pid) {
                Some(h) => h.fds.push(number),
                None => {
                    file.holders.push(SpaceHolder { pid, process: o.process.clone(), user: o.user.clone(), fds: vec![number] });
                    owners.push(o.clone());
                }
            }
        }
    }
    let mut out: Vec<DeletedFile> = files
        .into_values()
        .map(|(mut file, mut owners)| {
            file.holders.sort_by_key(|h| h.pid);
            for h in &mut file.holders {
                h.fds.sort_unstable();
            }
            owners.sort_by_key(|o| o.pid);
            file.steps = steps_for(&file, &owners, ask);
            file
        })
        .collect();
    out.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.path.cmp(&b.path)).then(a.key.cmp(&b.key)));
    SpaceReport { files: out, hidden_processes: hidden, unplaced, error: None }
}

/// Shared memory and graphics buffers look like deleted files but never had a name on a drive.
fn is_kernel_made(path: &str) -> bool {
    ["/memfd:", "/SYSV", "/dev/zero", "/dmabuf:"].iter().any(|p| path.starts_with(p)) || !path[1..].contains('/')
}

fn steps_for(file: &DeletedFile, owners: &[Owner], ask: Asker) -> Vec<Step> {
    let mut steps = Vec::new();
    if let Some((holder, fd)) = file.holders.first().and_then(|h| Some((h, h.fds.first()?))) {
        // Known to be readable: the descriptor was just read. For another user's file that took root.
        steps.push(Step { text: "Need what is in it? Closing it is final. Go to a folder on a drive with room, save a copy, and check the copy before you stop anything:".into(), command: Some(format!("cp -n /proc/{pid}/fd/{fd} ./recovered-{pid}-{fd}", pid = holder.pid)) });
    }
    steps.extend(owners_steps(owners, ask, Goal::FreeSpace));
    steps
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn me() -> Asker {
        Asker { uid: unsafe { libc::geteuid() }, pid: 0 }
    }

    fn named(pid: i32) -> Owner {
        Owner { pid, process: "test".into(), user: "me".into(), uid: me().uid, kernel: false, prompt: false, unit: None }
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        // The project's own filesystem, not tmpfs: sizes and devices differ between the two.
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        dir.join(format!("space-{}-{name}", std::process::id()))
    }

    #[test]
    fn a_deleted_file_that_is_still_open_is_listed_with_its_size_and_goes_when_closed() {
        let path = scratch("gone.log");
        let mut file = fs::File::create(&path).unwrap();
        file.write_all(&vec![7u8; 1024 * 1024]).unwrap();
        file.sync_all().unwrap();
        let shown = fs::canonicalize(&path).unwrap().display().to_string();
        assert!(!read_space_report(me(), named).files.iter().any(|f| f.path == shown), "it still has its name");
        fs::remove_file(&path).unwrap();
        let report = read_space_report(me(), named);
        let row = report.files.iter().find(|f| f.path == shown).expect("the deleted file is listed");
        assert!(row.bytes.unwrap() > 0 && !row.in_memory, "{row:?}");
        assert!(row.holders.iter().any(|h| h.pid == std::process::id() as i32 && h.fds.len() == 1), "{row:?}");
        assert!(row.steps[0].command.as_deref().unwrap().starts_with("cp -n /proc/"));
        drop(file);
        assert!(!read_space_report(me(), named).files.iter().any(|f| f.path == shown));
    }

    #[test]
    fn a_file_with_another_name_left_frees_nothing_and_is_not_listed() {
        let (a, b) = (scratch("link-a"), scratch("link-b"));
        let file = fs::File::create(&a).unwrap();
        fs::hard_link(&a, &b).unwrap();
        let shown = fs::canonicalize(&a).unwrap().display().to_string();
        fs::remove_file(&a).unwrap();
        let listed = read_space_report(me(), named).files.iter().any(|f| f.path == shown);
        fs::remove_file(&b).unwrap();
        drop(file);
        assert!(!listed);
    }

    #[test]
    fn mounts_are_read_with_their_type_and_unescaped_name() {
        let got = parse_mounts("36 35 98:0 /mnt1 /mnt/my\\040disk rw,noatime master:1 - ext3 /dev/root rw\nbroken line\n40 35 0:44 / /net rw - nfs4 srv:/x rw\n");
        assert_eq!(got[&36], Mount { dev: (98, 0), point: "/mnt/my disk".into(), fstype: "ext3".into() });
        assert!(may_hang(&got[&40].fstype) && !may_hang(&got[&36].fstype));
        assert!(may_hang("fuse.sshfs") && is_memory("tmpfs") && !is_memory("btrfs"));
    }

    #[test]
    fn totals_keep_disk_and_memory_apart_and_skip_unknown_sizes() {
        let file = |bytes, in_memory| DeletedFile { key: (0, 0, 0), path: "/x".into(), bytes, remote: bytes.is_none(), mount: "/".into(), in_memory, holders: vec![], steps: vec![] };
        let report = SpaceReport { files: vec![file(Some(10), false), file(Some(5), true), file(None, false)], ..Default::default() };
        assert_eq!((report.disk_bytes(), report.memory_bytes(), report.unknown_sizes()), (10, 5, 1));
        assert!(!report.incomplete() && SpaceReport { unplaced: 1, ..Default::default() }.incomplete());
        assert!(is_kernel_made("/memfd:a/b") && is_kernel_made("/drm mm object") && !is_kernel_made("/mnt/x"));
    }
}
