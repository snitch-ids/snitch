# Getting started: Linux distributions

snitch runs on Debian, Ubuntu, Fedora and other distributions with
systemd. It is tested on Ubuntu 24.04 (Linux 6.8). The steps below
are run as root.

## 1. Build

The BPF programs are built with nightly Rust and `bpf-linker`; snitch
itself builds with stable Rust.

```sh
# Debian/Ubuntu: apt install build-essential pkg-config libssl-dev
rustup toolchain install nightly-2026-03-13 --component rust-src
cargo install bpf-linker@0.10.2 --locked
export SNITCH_BPF_TOOLCHAIN=nightly-2026-03-13
git clone https://github.com/snitch-ids/snitch
cd snitch
cargo build --release --features ebpf
cargo build --release -p snitch-ebpf-loader
```

This gives `target/release/snitch` and `target/release/snitch-ebpf-load`.
Without `--features ebpf`, snitch can only watch with inotify.

## 2. Install and configure

```sh
install -m 755 target/release/snitch /usr/bin/
install -m 755 target/release/snitch-ebpf-load /usr/sbin/
mkdir -p /etc/snitch
snitch --demo-config > /etc/snitch/config.yaml
chmod 600 /etc/snitch/config.yaml
```

`--demo-config` writes a commented configuration. It watches `/etc`,
`/usr`, `/boot` and `/root/.ssh`, and `/bin`, `/sbin` and `/lib` where they
aren't symlinks into `/usr`. Add your backend token there (see
[config.yaml](../reference/config.md)). Keep the file readable for root
only: with the token, anyone can send messages and heartbeats in this
host's name.

## 3. Check the machine

```sh
snitch --check
```

It prints what works and what's missing, with the fix for each. On
Ubuntu, for example, the kernel has the BPF LSM but doesn't enable it.
`--check` then prints the `lsm=` kernel parameter to add, with the
LSMs the kernel runs now plus `bpf`:

```sh
# /etc/default/grub: add to GRUB_CMDLINE_LINUX
lsm=lockdown,capability,landlock,yama,apparmor,bpf
update-grub && reboot
```

## 4. Start snitch

```sh
install -m 644 extra/systemd/snitch.service extra/systemd/snitch-init.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now snitch.service
```

The first start hashes the watched files (`snitch-init.service`). This can
take a minute or two: about 94,000 files took 40 to 100 s in a small test
VM. After that, `snitch --watch` uses the BPF LSM programs if the
kernel has them active, and inotify otherwise.

`snitch-init.service` only runs while `/etc/snitch/db` doesn't exist. If
you change `snitch_root`, change its `ConditionPathExists=` as well.

## 5. Load the BPF programs at boot (recommended)

Started by systemd, snitch loads its BPF programs itself, and root can
stop it. Loaded from the initramfs, they protect themselves and snitch (see
[Protection at boot](../concepts/protection.md)).

**Debian, Ubuntu (initramfs-tools):**

```sh
install -m 755 extra/initramfs-tools/hooks/snitch /etc/initramfs-tools/hooks/
install -m 755 extra/initramfs-tools/scripts/init-bottom/snitch /etc/initramfs-tools/scripts/init-bottom/
update-initramfs -u
```

Ubuntu cloud images first try to boot without an initramfs, so the hook
never runs. Turn that off:

```sh
rm /etc/default/grub.d/40-force-partuuid.cfg
update-grub
```

**Fedora, RHEL and others with dracut:**

```sh
mkdir -p /usr/lib/dracut/modules.d/95snitch
install -m 755 extra/dracut/95snitch/* /usr/lib/dracut/modules.d/95snitch/
dracut -f
```

Reboot. `snitch --check` now shows "BPF programs loaded at boot".

Also boot with `lockdown=integrity`. Without it, root can load unsigned
kernel modules and get around the protection.

> Distributions build the initramfs on the device and don't sign it. Root
> can build one without the loader and reboot. The backend then reports the
> reboot and the mode change (see [Heartbeats](../concepts/heartbeats.md)).
> A signed boot chain, for example a signed UKI, closes that gap.

## Daily use

- **See what snitch reports:** `journalctl -u snitch -f`
- **Accept a change** (otherwise it's reported again at every start):
  `snitch --accept /etc/ssh/sshd_config`
- **After a package update:** snitch sends one summary per process (see
  [Messages](../concepts/messages.md)). Accept the updated directories:
  `snitch --accept /usr/lib/x86_64-linux-gnu /usr/bin`
- **Update snitch itself:** install the new binaries (and update the
  initramfs), then reboot. Until the reboot, `snitch.service` can't start
  the new binary, and the running snitch keeps watching. The same
  holds after a systemd update (`systemd-executor`).

## What to expect on a regular distribution

- unattended upgrades change hundreds of files. Each upgrade run arrives as
  one "Many files changed" message per process.
- On Ubuntu, `grub-editenv` rewrites `/boot/grub/grubenv` at boot. The
  startup check reports it until you accept it.
- With `report_unknown_code: true`, software outside the watched directories
  is reported (containers, snaps, `/opt`, cloud-init's scripts in
  `/var/lib/cloud`). It's off by default unless `/usr` is on dm-verity.
