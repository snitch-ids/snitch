# Command line

## snitch

```
snitch [OPTIONS]
```

Each call does one thing. If several actions are given, the first in this
list wins: `--demo-config`, `--check`, `--init`, `--accept`, `--scan`,
`--watch`, `--watch-files`, `--watch-ebpf`, `--watch-authentications`,
`--send-test-message`.

### Actions

| Option | What it does |
|---|---|
| `--demo-config` | Print a commented configuration to start from, with the default directories that exist on this machine. `snitch --demo-config > /etc/snitch/config.yaml` |
| `--check` | Check what works on this machine and what's missing: kernel support, protection at boot, configuration, dm-verity, hash database, backend, the running snitch, and the mode `--watch` will use. Prints the fix for each problem. Exit code 1 if something snitch needs is missing. |
| `-i`, `--init` | Hash the files below the configured directories into the database. Files on dm-verity are left out. |
| `--root DIR` | With `--init`: hash the files below `DIR` as if it were `/`, for an image's root file system. The database goes below `DIR` too, and its paths leave `DIR` out. Files on dm-verity aren't skipped here. |
| `--accept PATH...` | Store the current hash of these files. A directory: every file below it, new ones too, and forget the ones that are gone. A path that doesn't exist: remove it (and everything below it) from the database. Paths must be absolute. |
| `-s`, `--scan` | Compare every file in the database with its hash, once, and report the differences. |
| `--watch` | Watch the files the best way this machine supports: like `--watch-ebpf` if the BPF programs were loaded at boot or the kernel has the BPF LSM active, otherwise like `--watch-files`. Falls back to inotify if the BPF programs fail. This is what `snitch.service` runs. |
| `--watch-ebpf` | Watch with BPF LSM programs: writes, truncation, removal, renames, hard links, new entries, permission and owner changes, mounts, and (optionally) unknown code, each with the process that did it. Needs root, Linux with the BPF LSM active, and a build with the `ebpf` feature. Uses the programs loaded at boot if they're pinned. |
| `-w`, `--watch-files` | Watch with inotify: the same file changes as `--watch-ebpf`, without the process and without self-protection (see [inotify mode](../concepts/watching.md#inotify-mode)). |
| `--watch-authentications` | Watch `authentication_logs` for logins and users becoming root. |
| `--send-test-message` | Send a test message to the backend and the configured senders. |

### Options

| Option | What it does |
|---|---|
| `--config PATH` | Configuration file. Default: `/etc/snitch/config.yaml`. |
| `-v`, `--verbose` | Debug logging. |
| `-h`, `--help` | Help. |
| `-V`, `--version` | Version. |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | success; for `--check`: nothing snitch needs is missing (warnings are allowed); for the watch modes: stopped by SIGTERM or SIGINT, after sending the messages still held |
| 1 | `--check` found a problem; `--init`, `--scan` or the configuration failed |

### Logging

snitch logs to stderr (the journal, under systemd) at level `info`, or
`debug` with `--verbose`. Every message to the backend is also logged, as
`<title>: <body>`.

### Environment

| Variable | Used for |
|---|---|
| `NOTIFY_SOCKET` | set by systemd for `Type=notify`; snitch sends `READY=1` when it watches |
| `SNITCH_BPF_OBJ` | **build time only**: a prebuilt BPF object for `snitch-ebpf-loader/build.rs` instead of building `snitch-ebpf` with nightly (see [Building](../developer/building.md)) |
| `SNITCH_BPF_TOOLCHAIN` | **build time only**: the toolchain `build.rs` builds `snitch-ebpf` with, e.g. `nightly-2026-03-13`. Default: `nightly` |

## snitch-ebpf-load

Loads, attaches and pins snitch's BPF programs at boot. It runs in the
initramfs after the root file system is mounted and before `switch_root`.
The BPF programs are built into it.

```
snitch-ebpf-load --root DIR [--cgroup DIR] [--trusted-exe PATH]... [--pin-dir DIR] [--max-watched N]
```

| Option | Default | What it does |
|---|---|---|
| `--root DIR` | required | Where the root file system is mounted (e.g. `/sysroot`). It is protected from unmounting, and init executing from it arms the mount rules. |
| `--cgroup DIR` | `/sys/fs/cgroup` if it's cgroup2, otherwise a temporary mount at `/run/snitch-cgroup2` | A cgroup2 mount, to attach the `kernel.ftrace_enabled` guard to the root cgroup. |
| `--trusted-exe PATH` | those of `usr/bin/snitch`, `usr/local/bin/snitch`, `usr/lib/systemd/systemd-executor`, `lib/systemd/systemd-executor` that exist | A program `snitch.service` may run, relative to `--root`. Repeat for several. With at least one, the exec lock is on. |
| `--pin-dir DIR` | `/sys/fs/bpf/snitch` | Where to pin programs and maps. Its parent is mounted as bpffs if it isn't one. |
| `--max-watched N` | `262144` | Size of the watch map: the number of watched files and directories. |

It prints one line on success and fails with a message otherwise. The
initramfs hooks continue the boot either way.

On kernels before 6.9 (no `file_release` LSM hook), the loader uses
`file_free_security` instead.

## Initramfs hooks

All of them run `snitch-ebpf-load --root <root mount>`:

| Initramfs | File | Root mount |
|---|---|---|
| Yocto initramfs-framework | `/init.d/95-snitch` (package `initramfs-module-snitch`) | `$ROOTFS_DIR` |
| initramfs-tools (Debian, Ubuntu) | `extra/initramfs-tools/hooks/snitch`, `scripts/init-bottom/snitch` | `$rootmnt` |
| dracut (Fedora, RHEL) | `extra/dracut/95snitch/` (pre-pivot hook) | `$NEWROOT` |
