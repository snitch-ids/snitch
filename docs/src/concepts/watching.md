# Watching files

## The hash database

snitch keeps the SHA-256 hash of every regular file below the configured
`directories` in a database at `<snitch_root>/db` (a [sled](https://sled.rs)
database). There are three ways to make it:

| How | When |
|---|---|
| `snitch --init` on the device | `snitch-init.service` at the first start, if there is no database yet |
| `snitch --init --root <rootfs>` at build time | meta-snitch's `snitch-baseline.bbclass`, for every image |
| `snitch --accept <paths>` | to add or update single files or directories later |

A database from the build is better: it holds what the build produced, not
what the device holds at its first boot, which may already be changed.
With a database from the build, `snitch-firstboot.service` accepts the few
files the first boot writes (`/etc/machine-id`, `/etc/ld.so.cache`) once.

Files on a [dm-verity](dm-verity.md) file system aren't hashed. The kernel
checks them already. snitch's own database directory is left out too.

snitch never updates the database by itself. A change stays a change
until you accept it.

## Watch modes

`snitch --watch` picks the best mode the machine supports:

| Mode | When | Reports |
|---|---|---|
| **BPF, protected** | the BPF programs were loaded at boot (pins in `/sys/fs/bpf/snitch`) | every change with the process behind it; self-protection; tamper attempts |
| **BPF, unprotected** | the kernel has the BPF LSM active, but nothing loaded the programs at boot | every change with the process behind it; snitch loads the programs itself |
| **inotify** | no BPF LSM (or a snitch built without the `ebpf` feature) | the same file changes, without the process; no self-protection |

`snitch --check` tells which mode snitch will use, and why. The mode is in
every heartbeat; the backend alerts when it changes.

You can also choose a mode: `--watch-ebpf` (BPF only, fails without it) or
`--watch-files` (inotify).

## What the BPF mode reports

The BPF LSM programs run in the kernel on every file operation. They
report operations on files from the database and on entries of the watched
directories. Each report names the process: name, pid and uid.

| Operation | Message |
|---|---|
| A file is written | "Hash mismatch": snitch hashes the file again when the writer closes it (and 5 s after the open, for writers that keep it open), and reports it if the hash differs from the database |
| A file is truncated | "Hash mismatch", the same way |
| A file is removed | "File removed" |
| A file is renamed | "File renamed" |
| A file is replaced by renaming another file over it | "File replaced" (and later "Hash mismatch" for the new content) |
| A hard link to a watched file is made | "Hard link created" |
| A new file, directory, device node or symlink appears in a watched directory | "File created" |
| Mode or owner changes | "Permissions changed", "Owner changed" |
| Something is mounted over a watched path, or over a directory above one | "Mount over watched files" |
| A watched file system is unmounted, and the path now shows something else | "File system unmounted" |
| A program or library runs from a file outside the database and dm-verity (with `report_unknown_code`) | "Unknown program run", "Unknown code loaded" |

The kernel identifies files by device and inode number. snitch fills the
programs' watch map with the (device, inode) pairs of the watched files
and directories. When the kernel frees an inode, its entry leaves the
map before the number can be reused. A file that replaces a watched file
by rename is watched at once.

On overlayfs without `xino=on`, files from different layers can have the
same inode number. snitch warns about such overlays at its start and in
`--check`. Mount them with `xino=on`.

## The startup check

At every start (in every watch mode), snitch hashes all files from the database in
the background and reports the ones that changed or disappeared "while
snitch wasn't watching": while the device was off, snitch was stopped, or
before the first boot. It reports them at every start until you accept
them. The log has a summary line:

```
startup check: 94214 files hashed in 40.1 s, 0 changed, 300 missing
```

The startup check doesn't look for new files. New files in watched
directories are reported live while snitch runs.

## Accepting changes

```sh
snitch --accept /etc/issue /etc/hostname     # files
snitch --accept /usr/share/myapp             # every file below a directory
```

`--accept` stores the current hash of each file. For a directory, it stores
every file below it, including new ones, and forgets the ones that are gone.
A path that doesn't exist is removed from the database, together with
everything below it.

A running `snitch --watch` keeps watching; the next start compares the
files against the new hashes.

## Unknown code

With `report_unknown_code: true`, snitch reports programs that run, and
libraries or other files mapped as executable, from files that are
neither in the hash database nor on dm-verity. Examples: a binary dropped
in `/tmp`, a script interpreter started from `/var/tmp`, `LD_PRELOAD` of a
copied library, code run from a memfd.

Each file is reported once. At most 10 messages go out in 10 minutes;
the rest are logged and summed up in an "Unknown code" message later.

It's on by default when `/usr` is on dm-verity, where everything else is
unusual. On a regular distribution, expect reports from software outside the
watched directories (containers, snaps, `/opt`).

## Self-test

In BPF modes, snitch tests itself every minute. It writes
`/run/snitch/canary` and expects the BPF programs to report the write.
With the programs loaded at boot, it also tries to remove a protected pin
and expects the kernel to refuse. "Self-test failed" is reported once per
distinct problem; "Self-test passed again" when it works again. The
result travels in every heartbeat.

This catches ways to disarm the programs that the self-protection doesn't
know about.

## inotify mode

inotify watches each directory below the configured ones. Like the BPF
mode, it compares written files from the database with their hash and
reports "Hash mismatch" once per distinct content. It reports created,
removed, renamed and replaced files, and changed permissions and owners
of the files that were there when snitch started.
The startup check is the same.

What it lacks:
- **The process.** inotify doesn't say who changed a file. All changes
  form one batch (see [Messages](messages.md#batching)).
- **Self-protection.** Root can stop snitch, and the backend notices only
  through [heartbeats](heartbeats.md).
- **Mounts and unknown code** aren't reported. A new hard link is
  reported as "File created".
- **New directories:** inotify watches a new directory only once its
  creation is reported. A file created in it right away can go unnoticed.
- If the kernel's inotify queue overflows, snitch reports "File events
  lost": run `snitch --scan` then.

Opening and reading files isn't reported. `touch` isn't either: only the
times change.
