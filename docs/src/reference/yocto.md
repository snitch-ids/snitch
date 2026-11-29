# meta-snitch variables

All variables use `?=` (or `??=`), so set them in `local.conf`, your distro
configuration, or a bbappend.

## Includes

| File | What it does |
|---|---|
| `conf/distro/include/snitch.inc` | Everything for snitch: kernel configuration for every kernel recipe, the bundled initramfs, snitch in every core-image with a build-time hash database. `require` it once. |
| `conf/distro/include/snitch-verity.inc` | Optional, after `snitch.inc`: a dm-verity root file system for `DM_VERITY_IMAGE`. Needs meta-security. See [dm-verity](../concepts/dm-verity.md). |

`snitch.inc` sets:

```
KERNEL_CLASSES:append = " snitch-kernel"
INITRAMFS_IMAGE ?= "snitch-initramfs"        # on SNITCH_EBPF_ARCHES only
INITRAMFS_IMAGE_BUNDLE ?= "1"                # if INITRAMFS_IMAGE is set
CORE_IMAGE_EXTRA_INSTALL:append = " snitch"
IMAGE_CLASSES:append = " snitch-baseline"
```

## snitch's configuration

These end up in `/etc/snitch/config.yaml` and the systemd units (recipe
`snitch_git.bb`). See [config.yaml](config.md) for what each key does.

| Variable | Default | What it sets |
|---|---|---|
| `SNITCH_DIRECTORIES` | `/etc /usr` | `directories`: what snitch hashes and watches (space-separated) |
| `SNITCH_ROOT` | `${localstatedir}/lib/snitch` | `snitch_root`: where the hash database is (`<root>/db`); also used by the units and `snitch-baseline` |
| `SNITCH_BACKEND_URL` | `https://api.snitch.cool` | `url` |
| `SNITCH_BACKEND_TOKEN` | empty | `token`. Empty: messages are only logged, no heartbeats. The token ends up in the image and in bitbake's signature data (sstate). |
| `SNITCH_HEARTBEAT_INTERVAL` | `60` | `heartbeat_interval` (seconds, 0 = off) |
| `SNITCH_WATCH` | `--watch` | the mode option in `snitch.service`'s `ExecStart=`. `--watch` picks BPF or inotify at each start; `--watch-ebpf` would fail without the BPF LSM. |

## Architectures and packages

| Variable | Default | What it does |
|---|---|---|
| `SNITCH_EBPF_ARCHES` | `x86_64 aarch64` (in `layer.conf`) | `TARGET_ARCH` values that get the BPF programs (`PACKAGECONFIG` `ebpf`) and the bundled initramfs. Elsewhere, snitch uses inotify. |
| `PACKAGECONFIG` (snitch) | `ebpf` on `SNITCH_EBPF_ARCHES` | `ebpf`: build snitch with BPF support and `snitch-ebpf-load` |

Packages from `snitch_git.bb`:

| Package | Contents |
|---|---|
| `snitch` | `/usr/bin/snitch`, `/etc/snitch/config.yaml` (mode 0600), `snitch.service`, `snitch-init.service`, `snitch-firstboot.service` |
| `snitch-loader` | `/usr/sbin/snitch-ebpf-load`, for the initramfs |
| `snitch-native` | snitch for the build host, used by `snitch-baseline` |

## Kernel (`snitch-kernel.bbclass`)

| Variable | Default | What it does |
|---|---|---|
| `SNITCH_KERNEL_BPF` | `1` if `TARGET_ARCH` is in `SNITCH_EBPF_ARCHES`, else `0` | Add BPF, BTF and the BPF LSM for snitch's programs. Elsewhere snitch watches with inotify and doesn't need them. |
| `SNITCH_KERNEL_LOCKDOWN` | `SNITCH_KERNEL_BPF` | Force lockdown (integrity), turn on yama and module signing. `0`: none of these; root can then load a module that disarms snitch. Without BPF there's nothing for it to protect, so it's off by default; `1` turns it on anyway. |
| `SNITCH_LSMS` | `lockdown yama bpf`; `lockdown` and `yama` only with lockdown, `bpf` only with `SNITCH_KERNEL_BPF` | LSMs added to the kernel's `CONFIG_LSM`. The kernel's own entries stay (minus those that aren't built), so a BSP's SELinux or AppArmor stays on. Empty: `CONFIG_LSM` stays as it is. |
| `SNITCH_VERITY` | `1` if `IMAGE_CLASSES` contains `dm-verity-img` | Also add device-mapper, dm-verity and overlayfs. Set by `snitch-verity.inc`. |

What the class adds (on armv7 and other architectures outside
`SNITCH_EBPF_ARCHES`, by default only dm-verity):
- **Kernels with the yocto-kernel-cache** (`linux-yocto`): with BPF
  `features/bpf/bpf.scc`, `KERNEL_DEBUG = "True"` (BTF), `snitch-lsm.cfg`;
  with lockdown
  `features/module-signing/signing.scc` and `snitch-lockdown.cfg`; with
  dm-verity `features/device-mapper/dm-verity.scc` and
  `features/overlayfs/overlayfs.scc`.
- **Other kernels:** complete fragments: with BPF `snitch-bpf.cfg`,
  `snitch-lsm.cfg` and `pahole-native`; with lockdown `snitch-signing.cfg`,
  `snitch-lockdown.cfg` and `openssl-native`; with dm-verity
  `snitch-verity.cfg`. Recipes without `kernel-yocto` get them merged with
  the kernel's `merge_config.sh` after `do_configure`.

To apply the class to one kernel only, don't use `snitch.inc`'s
`KERNEL_CLASSES` line. Add `inherit snitch-kernel` in that kernel's
bbappend instead.

## Kernel check (`snitch-kernel-check.bbclass`)

Kernel fragments are applied best effort: an option whose dependencies
aren't met is dropped silently. This class fails the build instead.

| Variable | What it does |
|---|---|
| `SNITCH_KERNEL_REQUIRED` | Options the final `.config` must have: `CONFIG_BPF_SYSCALL CONFIG_BPF_JIT CONFIG_BPF_EVENTS CONFIG_CGROUP_BPF CONFIG_DEBUG_INFO_BTF CONFIG_SECURITY CONFIG_SECURITY_PATH CONFIG_BPF_LSM CONFIG_KPROBES` with BPF, plus `CONFIG_SECURITY_LOCKDOWN_LSM CONFIG_LOCK_DOWN_KERNEL_FORCE_INTEGRITY CONFIG_SECURITY_YAMA` with lockdown, plus `CONFIG_BLK_DEV_DM CONFIG_DM_VERITY CONFIG_OVERLAY_FS` with dm-verity. |
| `SNITCH_LSMS` | `CONFIG_LSM` entries that must be there and built. Unknown entries only warn (and only when `SNITCH_LSMS` isn't empty). |
| `SNITCH_LSM_OPTIONS` | Map from `CONFIG_LSM` entry to the option that builds it (`yama:CONFIG_SECURITY_YAMA`, ...). |

## Build-time hash database (`snitch-baseline.bbclass`)

In `IMAGE_CLASSES` through `snitch.inc`; a no-op for images without
snitch. It runs `snitch --init --root ${IMAGE_ROOTFS}` after all rootfs
post-processing.

| Variable | Default | What it does |
|---|---|---|
| `SNITCH_BASELINE_ACCEPT` | `${sysconfdir}/machine-id ${sysconfdir}/ld.so.cache` | Files the first boot rewrites. `snitch-firstboot.service` accepts their new content once, before `snitch.service` compares the files with the database. Add files that your first boot writes into watched directories. |

With the image feature `overlayfs-etc`, the class also makes the
`/etc` overlay mount with `xino=on` (see
[dm-verity](../concepts/dm-verity.md#keeping-etc-changes-across-reboots)).

## Initramfs (`snitch-initramfs`)

The image `snitch-initramfs` contains initramfs-framework, the rootfs
module and `initramfs-module-snitch` (`95-snitch`). With dm-verity it also
gets `initramfs-module-dmverity`, `cryptsetup` and the root hash.

| Variable | Default | What it does |
|---|---|---|
| `SNITCH_VERITY` | from `IMAGE_CLASSES` | Add dm-verity to the initramfs. Needs `DM_VERITY_IMAGE` and `DM_VERITY_IMAGE_TYPE`. |

For a BSP with its own initramfs, see
[Your BSP has its own initramfs](../getting-started/yocto.md#your-bsp-has-its-own-initramfs).

## dm-verity (`snitch-verity.inc`)

| Variable | Default | What it does |
|---|---|---|
| `DM_VERITY_IMAGE` | none, **required** | The image whose root file system gets the hash tree. It also gets `read-only-rootfs`. |
| `DM_VERITY_IMAGE_TYPE` | `ext4` | The file system type of the verified image. |
| `SKIP_META_SECURITY_SANITY_CHECK` | `1` | meta-security wants the `security` distro feature only to add kernel options to `linux-yocto`. `snitch-kernel.bbclass` adds them to any kernel. |

The include adds `dm-verity-img` (meta-security) and `snitch-verity` to
`IMAGE_CLASSES`. `snitch-verity.bbclass` deploys the root hash next to the
image (`<image>-<machine>.<type>.verity.env`), where `snitch-initramfs`
picks it up.

Related variables from oe-core, for a persistent `/etc`:
`IMAGE_FEATURES += "overlayfs-etc"`, `OVERLAYFS_ETC_MOUNT_POINT`,
`OVERLAYFS_ETC_DEVICE`, `OVERLAYFS_ETC_FSTYPE`,
`OVERLAYFS_ETC_CREATE_MOUNT_DIRS`, and `VOLATILE_BINDS` for `/var/lib`.
Example: `kas/verity-data.yml`.

## Building Rust BPF programs (`cargo-bpf.bbclass`)

For recipes that build BPF programs with aya (snitch does). Uses
`rust-native` with `-Z build-std=core` and `bpf-linker-native`.

| Variable | Default | What it does |
|---|---|---|
| `CARGO_BPF_PROGRAMS` | empty | Entries `manifest:binary:ENV_VAR`. Each program is built for `CARGO_BPF_TARGET`, and `ENV_VAR` gets the object's path for the userspace build. snitch: `snitch-ebpf/Cargo.toml:snitch-ebpf:SNITCH_BPF_OBJ`. |
| `CARGO_BPF_TARGET` | `bpfel-unknown-none` | The BPF target (little-endian only). |
| `CARGO_BPF_TARGET_DIR` | `${B}/bpf-target` | Cargo's target directory for the BPF build. |

The class fails if `recipes-devtools/rust/rust-library-crates.inc` doesn't
match `RUSTVERSION` (see [Building](../developer/building.md#rust-updates)).

## kas files

| File | What it is |
|---|---|
| `kas/base.yml` | poky, meta-oe, `snitch.inc`, systemd, ipk, `rm_work`, build limits |
| `kas/qemux86-64.yml`, `kas/qemuarm64.yml` | machines with BPF and the bundled initramfs |
| `kas/qemuarm.yml` | armv7: no BPF LSM; snitch uses inotify |
| `kas/snitch-src.yml` | build snitch from a local checkout (`SNITCH_SRC`, externalsrc) |
| `kas/verity.yml` | meta-security and dm-verity for `snitch-image-dev` |
| `kas/verity-data.yml` | with `verity.yml`: `/etc` and `/var/lib` on a second drive (QEMU `/dev/vdb`) |
| `kas/spike.yml` | Phase 0 feasibility spike (historical) |

The layer's own image `snitch-image-dev` is for development: ssh
(dropbear), passwordless root, bpftool, snitch. Don't ship it.
