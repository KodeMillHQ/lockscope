# Lockscope

A Linux desktop app that shows who is running, which files those processes hold, and who is keeping a file you drop on the window from being changed or removed.

## Run

```bash
cargo run --release
```

Fedora package for the toolchain: `sudo dnf install cargo`.

Check who holds a file or folder with the box at the bottom of every view: paste or type a path (a plain path, `~/…`, a quoted path or a `file://` link) and press Enter, or press **Ctrl+L** to jump to the box. Dropping a file on the window still works where the system allows it (X11 sessions); GNOME on Wayland refuses drops for this toolkit, which is why the box exists. The strip shows the verdict at a glance, and the right-hand **File** tab explains what is actually blocked and lists every holder (click **Show process** to jump to it). A mistyped name gets a "did you mean" when exactly one name in that folder is close.

The **Locks** tab lists every locked file on the machine and who holds it, so you can find the answer without knowing the file first: filter by *Mine* or *Waiting* (processes stuck behind a lock), search by file, program or user, and select a row to see the lock and the processes waiting for it. The kernel names a lock by device and inode only; the path is shown when the holder's open files are readable (your own processes, or any process when you run as root); otherwise the row shows the device and inode with a "hidden" (another user's process) or "unknown" tag. Read-only: it reads `/proc/locks`, the holder's open-file records under `/proc` (never the files themselves, so a dead network mount cannot stall it) and the mount table. A typed path is checked with a stat of that path, and a missing name also lists its folder to find the near match.

A shown verdict stays fresh: while **Live** is on it is read again every 10 seconds, the pane says how old it is ("Checked 4 s ago", **Re-check**, F5), and a one-line note says what changed if the result got better or worse (it stays until Esc or another check). Paused means no automatic re-check. An answer that arrives after you pressed Esc is dropped. Double-click (or Enter on) a row in **Locks** to check that row's file without typing. **Recent** next to the path box lists the last 8 checks (newest first, in memory only: nothing about the files is written to disk; Down opens it from the box). **Copy as text** on a verdict, a lock, a process or a connection puts a plain summary on the clipboard, ending with the time it was read.

The **Network** tab (key `N`) lists every TCP and UDP socket with the process behind it (filter *All*, *Listening*, *Connected*, or search by program, address, port or service). It reads `/proc/net/tcp`, `tcp6`, `udp` and `udp6`, and finds the owner through the open-file records of your own processes, as the Ports column does: another user's sockets are listed without an owner unless you run as root. Addresses are numbers only: Lockscope itself looks nothing up and sends nothing, and the service name next to a port comes from a small fixed table inside the app.

**Alerts.** A chip in the toolbar ("2 alerts") appears only while something needs attention, and the list under it has **Show** and **Dismiss**: a lock that has had a waiter for 30 s or more, a process in disk wait (D) for 15 s or more, and a person or your own account at 80 % (a triangle, "Near limit") or 95 % (a diamond, "At limit") of a limit. Times count from when this window first saw the condition, and a pause starts them again. A long, steady copy to a slow drive can sit in disk wait the whole time and show up here; that is normal and you can dismiss it. Service accounts are left out of the limit alerts because hardened daemons often run with a deliberately tiny limit. Alerts appear only inside this window (no desktop notification, no sound); a dismissed alert comes back if its condition clears and returns. To notice a waiter or a full limit from any view, the window reads the lock list every 5 s and the limits every 10 s while Live is on; paused reads nothing and the list freezes.

**Keyboard.** `?` lists every shortcut (also in Settings, About). **Ctrl+K** opens a command palette: type a command (go to a view, check a file, pause, settings, tree) or a process name, pid or port to jump to it; it searches only what is already in memory and cannot end a process. Single letters (`U` Users, `L` Locks, `N` Network) never act while you type in a box.

What the verdicts mean:

- **Advisory lock** — only programs that use locks will wait. Others can still write, and the name can still be deleted.
- **Mandatory lock** — the kernel rejects conflicting writes. These are rare.
- **Open file** — the process can read or write it. Deleting the name works; the process keeps the data until it closes the file.
- **Running program** — saving over that file fails with “text file busy” until the process exits.
- **Working directory** — the folder cannot be removed while a process is using it.

The pane on the right of the process list has one tab strip: **Process** (the facts and the End button), **Open** (open files), **Locks** (kernel locks, with their count) and **Mapped** (mapped files) of the selected process, and **File** (check who holds a file). Hover a tab for its full name.

Open files that belong to other users are hidden unless you start the app as root. Kernel locks stay visible either way.

End process sends `SIGTERM` to a process you own, after a confirm click. It does not force-kill.

Search with the box at the top, or press Ctrl+F. F5 refreshes. Esc clears a dropped-file result. Clicking a process row switches the right pane back to **Process**, where End process stays pinned at the bottom.

## The process list

Columns: Process, PID, User, CPU, GPU, Memory, Disk and Locks are on by default. **Columns** (or `C`) opens a checklist for the rest: State, virtual and shared memory, separate disk read and write, Command, Started, Threads and Nice. Your choice is saved in `~/.config/lockscope/columns`. A column you turned on that does not fit the window is hidden, and the chooser says "no room at this width". When space runs out, columns drop in this order: Command, Started, Threads, Nice, Virtual, Shared, Disk, State, User, GPU. A zombie, stopped or disk-waiting process gets a badge next to its name instead of a State column.

- **Disk** is storage read plus write per second from `/proc/<pid>/io`. **GPU** is the share of the busiest engine from `/proc/<pid>/fdinfo`. Both are readable for your own processes only. Other users' processes, and values not measured yet, show a dash, never a zero. Run as root to see everyone's.
- **Tree** (button or `T`) shows parents and children. A collapsed branch shows the combined CPU of everything below it (Σ). A search keeps every match together with its ancestors.
- **New and exited processes** are tinted for 3 seconds (green and red); an exited one stays in the list, struck through, until the tint ends.
- **Pause** with Space or the Live chip (it turns amber). The list and the graphs stop until you resume.
- **Keys:** Up and Down move the selection, Right and Left open and close a branch (or step in and out), `/` or Ctrl+F searches, F5 refreshes, Esc clears.
- The right pane shows the full command, when it started, its parent (with a Show link), the systemd unit it runs in (from `/proc/<pid>/cgroup`), threads, CPU and GPU, and disk.

## Ports, drives and the last minute

These read local `/proc` only, like everything else.

- **Listening ports.** Turn on the **Ports** column (Columns menu), or select a process: the pane lists each port with how far it reaches ("listening on all network interfaces" for `0.0.0.0` / `::`, "this computer only" for loopback; whether a firewall lets traffic through is not something /proc can tell). Sockets come from `/proc/net/{tcp,tcp6,udp,udp6}` and are matched to a process through `/proc/<pid>/fd`, so only **your own processes** show ports. Another user's process shows a dash, never "no ports".
- **Who is on port N.** Type `:8080`, `port 8080` or just `8080` in the search box. Matching processes are listed, and a line above the table names them and says how far the port reaches. If the port is held by a process you cannot look into (for example root's `sshd`), it says so and suggests running as root; it never says "nothing" for a port that is in use. "Nothing is listening on port N" appears only for an explicit `:N` or `port N` question, because a bare number may be a PID.
- **Drop a mounted drive.** Drop a mount point (a USB stick, `/mnt/data`, a network share) on the window. The answer is whether it can be unmounted: which processes have files open on it, work inside it (a terminal sitting in one of its folders), run a program from it or map one of its files. The verdict is "busy" or "nothing is using this drive"; processes of other users are counted as "could not be checked" unless you are root. A normal folder is still reported as a folder.
- **Why is this running.** In the process pane, open "Why is this running": the systemd unit in plain words (service, desktop app, container, login session) and the chain of parents above it, each one a link.
- **What spiked.** The window keeps the last minute of CPU and memory for every running process, from the moment the app opens. The pane shows CPU (now, peak, small graph) and Memory (now, change, small graph). The **CPU peak** and **Mem change** columns (off by default) let you sort by who was busiest or grew most in the last minute, even if they are quiet now. A process seen for less than a few seconds has a dash. Nothing is saved to disk.

## Users view

Switch to **Users** (key `U`) to see who is on this machine and what they are doing. It is for one computer, and it only reads.

- **The list.** One row per user: sessions, processes, CPU, memory, disk, GPU, listening ports and an **Elevated** count. Service accounts (postgres, dbus, container ids) are hidden until you turn on **System accounts**; people and root are always shown. A **Limits** column shows how close each user is to a limit (in a narrow window, a small triangle or diamond next to the name appears only when one is near). Search by name, uid or group.
- **Overview.** Groups, last login, sessions, totals, the three busiest processes, and **Show their processes**, which narrows the Processes view to that user (a bar above the table brings everything back).
- **Sessions.** Each login the kernel knows about: Desktop, Terminal, SSH, Console, or **User services** (the user's own `systemd --user`, where most desktop apps live). Tty, remote host and login time come from `/run/utmp`; graphical logins often have no row there, so they show what the process tags alone can tell. There is no "end session": use the existing End process, which is unchanged.
- **Privileges.** Processes that run as a different user (sudo, setuid programs), non-root processes holding extra capabilities (from `CapEff` in `/proc/<pid>/status`, shown with short names such as "net raw"), and TCP listeners open beyond this computer. For root it says so and leads with what is open to the network.
- **Limits.** Tasks against the user's process limit, the open-file count of each process against its own soft limit (`/proc/<pid>/limits`), and the whole machine (`/proc/sys/fs/file-nr`, `pid_max`). Near a limit (a triangle, amber) from 80 %, at a limit (a diamond, red) from 95 %, always with the words "Near limit" / "At limit" so colour is never the only cue; the list has a **Limits** column for it.

What it reads, exactly: `/proc`, `/etc/group`, `/run/utmp` and `/var/log/lastlog`. It does **not** read `/etc/passwd` for any of this (user names come from the same lookup the process list always used), `/etc/shadow` or sudoers, and it changes nothing. Anything it cannot read shows a dash with the reason, never a zero: another user's open files, disk, GPU and sockets need root. If `/var/log/lastlog` is empty (it is on many current systems) the last login says "not recorded".

**Website.** The `kodemill.com` link at the right end of the status bar, and the same button under Settings, About, ask your browser to open https://kodemill.com (through `xdg-open`, a fixed address, only when you click). Lockscope makes no connection itself.

## Settings

The gear at the right end of the toolbar (or **Ctrl+,**) opens Settings. Esc closes it.

- **Appearance.** **Dark** (the default) or **Light**, and a **text size** of 100, 115, 130, 150, 175 or 200 %. The size scales the whole window like browser zoom, so rows, columns and graphs stay in proportion; at larger sizes the window behaves as if it were smaller, so the list drops its least important columns, and 175 % and 200 % want a large window. **Ctrl + plus**, **Ctrl + minus** and **Ctrl + 0** change the size from anywhere. Both themes keep WCAG AA contrast for text; a test checks it.
- **About.** Version, what the app reads and the one thing it can change, the settings file, and **Copy details** (version, kernel, session type, theme) for bug reports.
- **Open Source License.** Every package built into the binary (about 175), with its version, declared licence and the licence files it ships, searchable; plus the bundled fonts' licences and this app's own (MIT, see `LICENSE`). The list is generated by `scripts/gen-licenses.py` from the real dependency list into `assets/licenses.txt` and embedded in the program; `scripts/prepare-rpm.sh` regenerates it on every package build. Packages that ship no licence file get the standard text of the licence they declare, marked as such.

Your choices are saved as two plain lines in `~/.config/lockscope/settings` (next to the column choices and the window size in `window`, so the app opens as large as you left it); nothing else is stored. Before 0.6.0 the app was called Process Viewer and used `~/.config/process-viewer/`; those saved choices are still read until you change something (the old files are left as they are).

## Performance view

Switch to **Performance** in the toolbar for live graphs of the last 60 seconds (one sample per second, only while the view is open): CPU (total and per core, load average), memory, GPU, disk and network.

All numbers are read-only counter deltas from `/proc`:

- **CPU**: `/proc/stat`, `/proc/loadavg`. **Memory**: `/proc/meminfo` (used = total minus available).
- **GPU**: the engine time each process reports in `/proc/<pid>/fdinfo` (DRM usage; Intel i915 and AMD report nanoseconds, Intel xe reports cycles). Without root it only counts your own processes, so it can read low, and the card says so. A shared GPU context is counted once.
- **Disk**: `/proc/diskstats`, whole physical disks only (no partitions, loop, dm). **Network**: `/proc/net/dev`, physical interfaces only (`en*`, `eth*`, `wl*`, `ww*`); loopback, Docker bridges and veth pairs are left out.

A graph with no data yet says "Collecting…"; a source this machine does not have says "Not available on this machine". It never draws zeros for missing data. Dropping a file switches back to Processes.


## Run and package

- `scripts/run.sh` builds (release) and starts the app. `--debug`, `--build-only` and `-- <app args>` are supported.
- `scripts/prepare-rpm.sh` stages a source tarball, a vendored-crates tarball, a desktop entry and a spec under `dist/rpmbuild`. Add `--build` to run `rpmbuild -ba`. The RPM builds offline from the vendored crates. Nothing is installed and no sudo is used.

## App icon

The icon is `assets/lockscope.svg` (design: `design/icon-mock.html`, option C). `assets/lockscope-256.png` is the same image, embedded in the binary for the window icon. To regenerate it after editing the SVG: `magick -background none -density 768 assets/lockscope.svg -resize 256x256 -depth 8 assets/lockscope-256.png`.
On GNOME Wayland the title bar and dock take the icon from the desktop file, matched by the window's app id (`lockscope`). So the icon shows when the app is installed from the RPM; running from the checkout with `scripts/run.sh` shows a generic icon.
