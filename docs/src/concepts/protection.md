# Protection at boot

A monitor that root can switch off is of little use against an attacker
with root. So snitch's BPF programs can be loaded at boot, before any
program from the root file system runs, and then protect themselves and
snitch.

## Boot sequence

1. The kernel starts the initramfs (bundled into the kernel image by
   meta-snitch, or the distribution's initramfs with snitch's hook).
2. The initramfs mounts the root file system (on dm-verity, if configured).
3. `snitch-ebpf-load --root <root mount>` loads the BPF programs, attaches
   them, and pins them and their maps in `/sys/fs/bpf/snitch`.
4. The initramfs switches to the root file system; systemd starts.
5. `snitch.service` starts early (before `sysinit.target`) and **claims**
   the pinned maps: it checks the ABI version, records its own pid, and
   locks them. It hands the map fds to systemd's fd store, which gives them
   back after a restart.

If loading fails, the system still boots. `snitch --watch` then loads the
monitoring programs itself, without protection (or uses inotify). The
heartbeat reports the mode, and the backend alerts when it changes.

## What the protection refuses

Once the maps are claimed, even root can't:

- open snitch's maps (by pin or by id), or detach or replace its programs
- remove or rename the pins, or unmount bpffs, `/sys` or `/`, or move
  those mounts
- write `kernel.ftrace_enabled` (setting it to 0 silently disarms all BPF
  LSM programs)
- kill or ptrace snitch, or ptrace init (which holds the map fds in its fd
  store)

Signals from pid 1 are still allowed, so `systemctl stop snitch` works. The
programs stay attached and protected, but nobody reads their events. The
backend alerts "Heartbeat missing" (see [Heartbeats](heartbeats.md)).

Each refused attempt is reported as "Tamper attempt blocked", with the
process that tried.

## The exec lock

systemd hands the map fds to whatever `snitch.service` starts. A unit
drop-in could start another program there and get the fds. The exec lock
prevents that:

- Only the trusted programs may run in the `snitch.service` cgroup:
  snitch and `systemd-executor` as found at boot (`--trusted-exe` on the
  loader names others). A drop-in that changes `ExecStart=` or adds
  `ExecStartPre=` makes the unit fail.
- Nobody may open the trusted programs for writing.
- Once snitch has claimed its maps, executable mappings in the unit must
  come from files in the hash database (or on dm-verity). A library preloaded
  from `/tmp` can't be mapped.

The lock trusts the inode found at boot. A new snitch binary is a new
inode: **updating snitch needs a reboot**, and so does updating systemd
(its `systemd-executor`). Until then, the running snitch keeps watching,
but `snitch.service` can't start again.

## Lockdown

Root with kernel access can get around any BPF program. Lockdown in
integrity mode refuses unsigned kernel modules, `/dev/mem`, and kexec of
unsigned kernels. meta-snitch forces it at build time (with module
signing and yama). On distributions, boot with `lockdown=integrity`;
`snitch --check` warns without it.

Never use `lockdown=confidentiality`: it blocks the kernel reads that every
snitch program uses.

## What it can't protect against

- **Changes to files on disk.** snitch reports them, it doesn't refuse
  them. With dm-verity, the verified file system can't change at all.
- **Writes to the block device**, which bypass the file system hooks.
  dm-verity detects them on verified file systems.
- **A different kernel or command line at the next boot.** `lsm=` without
  `bpf`, or a kernel image without snitch's initramfs, undo the protection.
  A signed boot chain prevents that (see [dm-verity](dm-verity.md#signed-boot)).
  Without one, the backend sees the reboot and the mode change.
- **The window at boot.** Between `switch_root` and snitch claiming the
  maps, a root process could open them first. `snitch.service` starts
  before `sysinit.target` to keep this short. If it happens, snitch fails
  with "another process claimed snitch's maps first".
