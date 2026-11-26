# Troubleshooting and limits

Start with `snitch --check`. It covers most problems and prints the fix.

## Common problems

**"not loaded at boot: snitch --watch runs without self-protection"**
: The kernel started without snitch's initramfs, or the loader failed.
  Look for `snitch:` in the kernel log (`dmesg | grep snitch:`); the
  initramfs module logs the loader's output there. On Yocto, check that the
  boot loader uses the `-initramfs-` kernel image. On Ubuntu cloud images,
  see [Linux distributions](../getting-started/linux.md#5-load-the-bpf-programs-at-boot-recommended).

**"BPF LSM built in, but not active"**
: The kernel has `CONFIG_BPF_LSM` but `bpf` isn't in its LSM list. Add the
  `lsm=` parameter that `--check` prints. On Yocto, `snitch-kernel.bbclass`
  adds `bpf` to `CONFIG_LSM`; a BSP that sets `lsm=` on the command line
  overrides that.

**"another process claimed snitch's maps first"**
: Something opened the pinned maps between `switch_root` and
  `snitch.service`. snitch can't use them until the next boot. Find out
  what it was; nothing should touch `/sys/fs/bpf/snitch`.

**`snitch.service` fails with exit code 127 or 203 after an update**
: The exec lock trusts the snitch binary and `systemd-executor` as found at
  boot. A new binary is a new inode, so it can't run in `snitch.service`
  until the next boot. Reboot after updating snitch or systemd.

**The same changes are reported at every start**
: The startup check reports changes until you accept them:
  `snitch --accept <files or directories>`. On a read-only root whose
  `/var/lib` is a tmpfs overlay, accepts are lost at reboot; keep
  `/var/lib` on persistent storage (`VOLATILE_BINDS`).

**"overlayfs without xino"**
: An overlay below a watched directory doesn't give unique inode numbers.
  Mount it with `xino=on`.

**No messages at the backend**
: `snitch --check` tests the token (section "Backend"). An empty `token`
  turns the backend off. Single-file changes arrive about 2 seconds late,
  because they are [batched](../concepts/messages.md#batching).

**Build fails in `do_snitch_kernel_check`**
: The final kernel configuration lacks an option snitch needs, usually
  because a dependency isn't met. The error names the option. Check the
  BSP's kernel configuration for conflicts.

**Build fails with "rust-library-crates.inc is for Rust X"**
: oe-core's Rust version changed. See
  [Rust updates](building.md#rust-updates).

## Limits

These are known and accepted, or need measures outside snitch:

- **Root can stop snitch** with `systemctl stop` (signals from pid 1 are
  allowed), and the kernel's own signals (`cgroup.kill`, the OOM killer)
  aren't checked. The programs stay attached, but nobody reads their
  events. The backend alerts "Heartbeat missing". Without a backend, it goes
  unnoticed.
- **Files can still be changed.** snitch reports changes, it doesn't
  refuse them. A library that snitch loads can be changed in place (same
  inode); that's reported as "Hash mismatch". dm-verity closes this.
- **The hash database is writable by root.** Removing entries and
  restarting snitch makes it watch less. The `watched` count in the
  heartbeat shows it.
- **Raw writes to the block device** bypass every file system hook.
- **Without a signed boot chain**, a different kernel, initramfs or
  command line at the next boot undoes the protection. The backend sees
  the reboot and the mode change.
- **The boot window:** between `switch_root` and `snitch.service`, any root
  process could open the pinned maps first.
- **Mount reports** cover the initial mount namespace only.
- **The startup check** finds changed and missing files, not new ones.
- **32-bit kernels** have no BPF trampolines, so no BPF LSM: snitch uses
  inotify.
- **A token in the image** lets anyone with root on the device send
  messages and heartbeats for that host. New senders show up as "snitch
  restarted".
