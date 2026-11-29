# Introduction

snitch is a file integrity monitor for Linux. It keeps a hash of every file
in the directories you choose, watches them, and reports changes: which file
changed, how, and which process did it. Reports go to the log, to the
[snitch.cool](https://snitch.cool) backend (or your own), and optionally to
Telegram, email or Slack.

On kernels with the BPF LSM, snitch watches through BPF LSM programs. They
can be loaded from the initramfs, before any program from the root file
system runs, and then protect themselves: not even root can detach them,
open their maps, or kill snitch. Where the BPF LSM isn't available, snitch
watches with inotify.

snitch works on its own. If the root file system (or `/usr`) is on
dm-verity, snitch builds on that: it doesn't hash what the kernel already
verifies and reports what dm-verity can't see.

## The parts

| Part | What it is |
|---|---|
| `snitch` | The program: hashing (`--init`), watching (`--watch`), accepting changes (`--accept`), and checking the setup (`--check`). |
| BPF programs (`snitch-ebpf/`) | BPF LSM programs that report file operations and protect snitch. They are built into `snitch` and `snitch-ebpf-load`. |
| `snitch-ebpf-load` | Loads, attaches and pins the BPF programs at boot, from the initramfs. |
| [meta-snitch](getting-started/yocto.md) | The Yocto layer: kernel configuration, the initramfs, snitch with a hash database from the build, optional dm-verity. |
| [snitch-backend](reference/backend.md) | The server behind snitch.cool: stores messages, alerts when heartbeats stop. |

## Where to start

- **Building a Yocto image:** [Getting started: Yocto image](getting-started/yocto.md).
- **Debian, Ubuntu, Fedora and others:** [Getting started: Linux distributions](getting-started/linux.md).
- **Every setting:** the [Reference](reference/config.md) chapters.
- **Working on snitch:** the [Developer guide](developer/architecture.md).

## Status

snitch's BPF mode is tested on:
- Yocto 6.0 "wrynose" (Linux 6.18) on qemux86-64. qemuarm64 passes the
  boot-loading and self-protection tests.
- Ubuntu 24.04 (Linux 6.8).
- Yocto on qemuarm (armv7), with inotify.

The BPF programs need a 64-bit kernel (x86-64 or aarch64) with BTF and
the BPF LSM. On 32-bit ARM, snitch uses inotify.
