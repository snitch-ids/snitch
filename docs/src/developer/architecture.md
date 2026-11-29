# Architecture

## Repositories

| Repository | Branch | What |
|---|---|---|
| [snitch](https://github.com/snitch-ids/snitch) | `main` | snitch, the BPF programs, the boot loader, distribution integration (`extra/`), this book (`docs/`) |
| [snitch-backend](https://github.com/snitch-ids/snitch-backend) | `main` | the backend: messages, heartbeats, alerts |
| meta-snitch | `main` | the Yocto layer. Its `AGENTS.md` keeps the current state, decisions and gotchas of the BPF work |

## The snitch workspace

| Crate | Path | What |
|---|---|---|
| `snitch` | `src/` | the program |
| `snitch-ebpf` | `snitch-ebpf/` | the BPF programs (`#![no_std]`, aya-ebpf). Not a workspace member: built with nightly for `bpfel-unknown-none` |
| `snitch-ebpf-common` | `snitch-ebpf-common/` | types shared by the BPF programs, the loader and snitch: map keys, event layout, constants, `ABI_VERSION` |
| `snitch-ebpf-loader` | `snitch-ebpf-loader/` | library to load, attach and pin the programs (used by snitch and the binary `snitch-ebpf-load`). Its `build.rs` builds `snitch-ebpf` and embeds the object |

### snitch's modules

| Module | What it does |
|---|---|
| `bin.rs`, `cli.rs` | command line, picks the action |
| `config/` | `config.yaml`, `--demo-config` |
| `check.rs` | `--check` |
| `hashing.rs` | `--init`, file hashing |
| `baseline.rs` | the hash database for the watch modes, the startup check |
| `inotify.rs` | inotify mode (`--watch-files`) |
| `persist.rs` | the sled database, `--scan`, `--accept` |
| `ebpf/mod.rs` | BPF mode: fills the watch map, reads events, messages |
| `ebpf/selftest.rs` | the self-test |
| `verity.rs` | dm-verity detection, corruption from `/dev/kmsg` |
| `heartbeat.rs` | signed heartbeats |
| `dispatcher.rs` | messages: logging, batching, the backend, chatterbox senders |
| `authentication_logs.rs` | `--watch-authentications` |

## BPF mode, step by step

1. **Load.** At boot, `snitch-ebpf-load` loads the object, sets the struct
   offsets (see below), attaches the programs and pins them in
   `/sys/fs/bpf/snitch`. Or, without pins, snitch loads the monitoring
   programs itself.
2. **Claim.** snitch opens the pinned maps, checks `CONTROL[CTL_ABI]`,
   writes its tgid to `CTL_DAEMON_TGID` and sets `CTL_LOCKED`. From then on
   the `bpf_map` hook refuses fds for snitch's maps to everyone. snitch
   passes the fds to systemd's fd store (`FDSTORE=1`, `FDPOLL=0`,
   `FDNAME=snitch-map-<NAME>`) and gets them back from there after a
   restart.
3. **Fill.** snitch walks the configured directories and the database,
   and puts each file's and directory's (device, inode) key into `WATCHED`:
   `WATCH_FILE` for files from the database, `WATCH_DIR` for directories,
   `WATCH_MOUNT` for directories above the configured ones and on
   dm-verity. Then it sets `CTL_CODE_REPORT` if unknown code is reported.
4. **Check.** A blocking task hashes every database file (the startup
   check) and sends the differences to the event loop.
5. **Watch.** The programs write events to the `EVENTS` ring buffer. The
   event loop turns them into messages, hashes files when the writer
   closes them, and updates `WATCHED` after renames and new entries.

### Keys

The kernel identifies an inode by `(i_sb->s_dev, i_ino)`. The key is the
kernel's `dev_t` (`MAJOR << 20 | MINOR`), not the `st_dev` encoding of
glibc; `kernel_dev()` in the loader converts. Where `stat` doesn't give
the superblock's device (overlayfs without `xino`, btrfs subvolumes),
snitch uses the device of the mount the path is on (`Keys` in
`ebpf/mod.rs`).

### Maps

| Map | Type | What |
|---|---|---|
| `WATCHED` | hash | watched inodes → `WATCH_FILE`, `WATCH_DIR`, `WATCH_MOUNT` flags |
| `EVENTS` | ring buffer | events to snitch |
| `CONTROL` | array | `CTL_ABI`, `CTL_LOCKED`, `CTL_DAEMON_TGID`, `CTL_ARMED`, `CTL_CODE_REPORT` |
| `PROTECTED` | hash | inodes of the pins and the pin directory |
| `PROTECTED_MAPS` | hash | ids of snitch's maps (including `.rodata`) |
| `TRUSTED_EXES` | hash | inodes the exec lock trusts |
| `CODE_SEEN` | LRU hash | unknown code already reported |
| `STATS` | per-CPU array | counters: events, events dropped (ring buffer full), kernel read errors, refused operations |

### Programs

**Monitoring** (never refuse anything; they pass on an earlier verdict):

| Program | LSM hook |
|---|---|
| `file_open` | `file_open` (writes) |
| `file_release` (6.9+) or `file_free` | `file_release` / `file_free_security` (the writer is done) |
| `path_truncate`, `path_chmod`, `path_chown`, `path_unlink`, `path_rename`, `path_link`, `path_mknod`, `path_mkdir`, `path_symlink` | the same names |
| `inode_free_security` | drops freed inodes from `WATCHED` and `TRUSTED_EXES` |
| `mount_watch`, `move_mount_watch`, `umount_watch` | `sb_mount`, `move_mount`, `sb_umount` |
| `code_exec`, `code_mmap`, `code_mprotect` | `bprm_check_security`, `mmap_file`, `file_mprotect` |

**Protection** (only when loaded at boot; refuse with `-EPERM` and emit
`EV_TAMPER`):

| Program | LSM hook | Refuses |
|---|---|---|
| `bpf` (`bpf_3args` on 6.8) | `bpf` | `BPF_LINK_DETACH`, `BPF_LINK_UPDATE` |
| `bpf_map` | `bpf_map` | fds for snitch's maps after the claim |
| `sb_umount`, `sb_mount`, `move_mount`, `sb_pivotroot` | the same | unmounting or moving bpffs, sysfs, `/` |
| `bprm_check_security` | the same | anything but the trusted programs in `snitch.service` |
| `task_kill` | the same | signals to snitch (except from pid 1, itself, signal 0) |
| `ptrace_access_check` | the same | attaching to snitch or init |
| `protect_mmap_file` | `mmap_file` | executable mappings in `snitch.service` from outside the database |
| `protect_file_open`, `protect_path_truncate` | `file_open`, `path_truncate` | writing the trusted programs |

Plus `sysctl_guard`, a cgroup/sysctl program on the root cgroup that
refuses writes to `kernel.ftrace_enabled`.

### No CO-RE

The BPF programs are written in Rust, which has no CO-RE relocations.
Kernel struct offsets are globals (`static OFF_*` in
`snitch-ebpf/src/main.rs`) that the loader fills from
`/sys/kernel/btf/vmlinux` before loading (`struct_offsets()` in
`snitch-ebpf-loader/src/lib.rs`). To read a new field:

1. add the global in `snitch-ebpf/src/main.rs`
2. add an entry to `struct_offsets()` with the expected size
3. read the field with `off(&OFF_...)`

A global without an entry makes loading fail.

### ABI version

`ABI_VERSION` in `snitch-ebpf-common` is stored in `CONTROL[CTL_ABI]`
by the loader. snitch refuses pinned maps from another version. Bump it
when maps, events or `CONTROL` change: the kernel image (with the
initramfs and its loader) and the root file system must match.

## Messages

All messages go through `SnitchDispatcher::dispatch` (`dispatcher.rs`):
it logs the message, then either sends it at once (to the chatterbox
senders and to the backend actor's queue) or hands it to the batcher. The
batcher groups messages about single files by the process named in the
body. See [Messages](../concepts/messages.md).
