# Lockscope

**Who is running, what are they holding, and who is stopping you from changing that file?**

A Linux desktop app for the moment you hit *text file busy*, *target is busy* or *address already in use*. Paste a path, a mount point or a port and it names the process, and says what that really blocks. It reads local `/proc` only and sends nothing anywhere.

![Processes, owners and locks in one window](docs/screenshots/processes.png)

*Screenshots show example data from a throwaway sandbox.*

## What it answers

| Question | How |
|---|---|
| Who holds this file or folder? | Paste the path in the box at the bottom (or drop the file, on X11) and press Enter. |
| Why won't this drive unmount? | Check its mount point: open files, working directories (a terminal in the folder counts), running programs and mapped files. |
| Who is on port 8080? | Type `:8080` in the search box. |
| Who is waiting on a lock? | **Locks** tab, filter **Waiting**. |
| Who is talking to what? | **Network** tab: every TCP and UDP socket with its process. |
| The disk is full, but where? | **Deleted** tab: files that were deleted but still take up space, and who holds them. |
| What should I do about it? | **What you can do next**, under the answer: the command to copy, such as `systemctl stop nginx.service`. |
| What just spiked? | The last minute of CPU and memory per process; sort by **CPU peak** or **Mem change**. |

![Who holds this file](docs/screenshots/who-holds-this-file.png)

## In a terminal

The same answers work over SSH and on servers without a desktop:

```bash
lockscope who /mnt/usb         # who holds a file, folder or drive
lockscope port 8080            # who listens on a port
lockscope locks --waiting      # locks that something is waiting for
lockscope deleted              # deleted files that still take up space
```

```
$ lockscope port 80
Port 80 is in use:
  PID   PROCESS  ACCOUNT  PROTO  ADDRESS
  1204  nginx    root     TCP    0.0.0.0:80

What you can do next:
  - nginx (pid 1204) runs as the nginx service. Stop the service, not just the process: systemd may start a process again.
      sudo systemctl stop nginx.service
  - To see what nginx was doing:
      sudo journalctl -u nginx.service -n 50
```

Use `sudo` to include other users' processes. Add `--json` for scripts. Exit codes: `0` found something, `1` found nothing, `2` could not answer, `3` found nothing but some processes could not be read. These commands only read; none of them ends or changes anything.

## Install

Download the `.rpm` or `.deb` from the [Releases](https://github.com/KodeMillHQ/lockscope/releases) page (x86_64 / amd64):

```bash
sudo dnf install ./lockscope-*.rpm      # Fedora
sudo apt install ./lockscope_*.deb      # Debian, Ubuntu
```

On a server you can leave out the graphics libraries; the terminal commands do not need them:

```bash
sudo apt install --no-install-recommends ./lockscope_*.deb
```

Or build from source (Rust 1.85+; Fedora: `sudo dnf install cargo`):

```bash
cargo run --release
```

## What a verdict means

- **Advisory lock**: only programs that use locks will wait. Others can still write, and the name can still be deleted.
- **Mandatory lock**: the kernel rejects conflicting writes. Rare.
- **Open file**: the process can read or write it. Deleting the name works; the process keeps the data until it closes the file.
- **Running program**: saving over that file fails with "text file busy" until the process exits.
- **Working directory**: the folder cannot be removed while a process is using it.

A mistyped path gets a "did you mean" when exactly one name in that folder is close. A verdict stays fresh while **Live** is on (re-read every 10 s, with a "Checked 4 s ago" stamp and a note on what changed).

![Waiting locks](docs/screenshots/waiting-locks.png)

## What you can do next

Under an answer, Lockscope lists the steps that fit what it found, with a **Copy** button for each command: stop the systemd service or the container instead of its process, leave the folder in that terminal, unmount inner drives first. It only shows commands and never runs them. For services your login, network or containers depend on it suggests a look (`systemctl status`), not a stop. Read a command before you run it.

## Views

- **Processes**: name, PID, user, CPU, GPU, memory, disk and locks. Flat or **Tree** (a collapsed branch shows the combined CPU below it). New and exited processes are tinted for 3 s. The right pane shows a process's full command, parent, systemd unit, listening ports, CPU and memory history, and its **Open** files, **Locks** and **Mapped** files. **Columns** adds State, virtual and shared memory, separate disk read/write, Command, Started, Threads, Nice, Ports, CPU peak and Mem change.
- **Ending several processes**: tick the box in front of each row (the box in the header ticks every row shown), or Ctrl+click a row, or Shift+click for a run. In Tree view, ticking a closed branch marks the processes inside it that you may end. The marked list opens in the right pane, then **End N processes** shows one confirm that names every process and ends with a result per process. Rows you may not end (other users', pid 1, Lockscope itself, kernel threads) have a dashed box and say why on hover. A plain click only inspects a row and never changes the marks.
- **Locks**: every locked file on the machine, who holds it and who waits. The kernel names a lock by device and inode; the path is shown when the holder's open files are readable, otherwise you see the device and inode.
- **Network**: sockets filtered by *All*, *Listening* or *Connected*, searchable by program, address, port or service. Addresses are numbers only; Lockscope looks nothing up.
- **Deleted**: files whose name is gone but whose space is not, because a program still has them open. Biggest first, with the total on disk. Not counted: files kept only by a memory map (old libraries after an update), swap and loop files. Files on network drives are listed without a size.

![Deleted files that still take up space](docs/screenshots/deleted-files.png)

- **Performance**: live graphs of the last 60 s for CPU (total and per core), memory, GPU, disk and network. Missing data says "Not available on this machine"; it never draws zeros.
- **Users**: one row per user with sessions, processes, resources and limits. Tabs for Overview, Sessions, Privileges (sudo and setuid processes, extra capabilities, listeners open beyond this computer) and Limits (process and open-file limits, amber from 80 %, red from 95 %). System accounts are hidden until you turn them on.

**Alerts.** A toolbar chip appears only when something needs attention: a lock with a waiter for 30 s or more, a process in disk wait for 15 s or more, or a user near a limit. They show inside the window only (no desktop notification), with **Show** and **Dismiss**.

## Keyboard

`?` lists every shortcut. The main ones:

| Key | Action |
|---|---|
| **Ctrl+K** | Command palette: jump to a view, a process, a pid or a port |
| **Ctrl+L** | Focus the path box |
| **Ctrl+F** or `/` | Search |
| `U` `L` `N` `D` | Users, Locks, Network, Deleted |
| `T` / `C` | Tree / Columns |
| `X` | Mark or unmark the highlighted row |
| **Shift+↑** / **Shift+↓** | Mark rows as the highlight moves |
| **Ctrl+A** | Mark every row shown that you may end |
| **Space** | Pause live updates |
| **F5** | Refresh and re-check |
| **Esc** | Close the confirm, then clear the marks and the current result |
| **Ctrl+,** | Settings |
| **Ctrl +** / **Ctrl -** / **Ctrl 0** | Text size |

Single letters never act while you type in a box.

## What it reads and changes

- **Reads**: `/proc`, plus `/etc/group`, `/run/utmp` and `/var/log/lastlog` for the Users view. It does not read `/etc/shadow` or sudoers. User names come from `/etc/passwd`.
- **Sends**: nothing. The `kodemill.com` link only asks your browser to open the address when you click it.
- **Changes**: one thing. **End process**, or **End N processes** for the ones you marked, sends `SIGTERM` to processes you own, after a confirm click (as root: to any user's). No force-kill, nothing else is sent. A pid that was handed to a newer process since you marked it is skipped, not signalled.
- **Visibility**: other users' open files, disk, GPU and sockets are hidden unless you run it as root. Anything it cannot read shows a dash with the reason, never a zero.
- **Saves**: your choices as plain lines in `~/.config/lockscope/` (settings, columns, window size). Nothing else is stored; history and verdicts live in memory only. Before 0.6.0 the app was called Process Viewer and used `~/.config/process-viewer/`; those settings are still read.

## Settings

The gear in the toolbar (or **Ctrl+,**): **Dark** or **Light** theme, text size from 100 % to 200 %, an About page with **Copy details** for bug reports, and the **Open Source License** page listing every package built into the binary.

## Build and package

```bash
scripts/run.sh                    # build (release) and start; --debug, --build-only
scripts/prepare-rpm.sh --build    # RPM under dist/rpmbuild, builds offline from vendored crates
scripts/build-deb.sh              # DEB under dist/deb
```

Pushing a `v*` tag builds both packages in GitHub Actions and attaches them to a release; the tag must match the version in `Cargo.toml`. The packages are x86_64 only. The licence list (`assets/licenses.txt`) is generated by `scripts/gen-licenses.py`. The icon is `assets/lockscope.svg`; `assets/lockscope-256.png` is the same image, embedded for the window icon. On GNOME Wayland the dock icon comes from the installed desktop file, so running from a checkout shows a generic one.

## License

MIT, see [LICENSE](LICENSE).
