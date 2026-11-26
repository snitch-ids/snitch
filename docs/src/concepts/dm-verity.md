# dm-verity

With dm-verity, the kernel checks every block of a file system against a
hash tree when it reads it. The tree's root hash comes from the build. A
changed block fails to read. snitch uses dm-verity when it's there, and
never requires it.

## What snitch does with it

snitch finds verified file systems by itself; there's no setting. It looks
at the device-mapper table of each mount below or above the watched
directories (as `dmsetup table` does, which needs root). A file system
counts as verified if all its targets are `verity`, without
`ignore_corruption`.

- **Files on verified file systems aren't hashed** (`--init`, the startup
  check, `--scan`). The kernel checks every block already.
- **Mounts below or over a verified path** (a writable `/var`, an overlay on
  `/etc`, a tmpfs) are hashed and watched as usual.
- **Heartbeats carry the root hash** of each verified file system. The
  backend alerts "Image changed" when a new session reports other root
  hashes, or none: someone booted another image.
- **dm-verity errors** that the kernel logs for a verified file system are
  reported ("dm-verity error"). At its start, snitch also reports the
  corruption the kernel found since boot.
- **`snitch --check`** lists the verified file systems and fails if dm-verity
  found corrupted blocks.
- **What dm-verity doesn't cover**, snitch reports: mounts over its
  directories, and code from files that are neither on dm-verity nor in the
  hash database (`report_unknown_code`, on by default when `/usr` is
  verified).

This works the same for a verified root, a verified `/usr` (as with
systemd's `usrhash=`), or any other verified mount below a watched
directory.

## dm-verity in a Yocto image

You need [meta-security](https://git.yoctoproject.org/meta-security)
(wrynose). Add it to your layers, then add this to `local.conf`, after
`snitch.inc`:

```
require conf/distro/include/snitch-verity.inc
DM_VERITY_IMAGE = "my-image"
```

The build then produces:

- **The image with the hash tree appended:**
  `my-image-<machine>.rootfs.ext4.verity`. It goes on the root partition
  (`root=` on the kernel command line). Its root hash is next to it
  (`.ext4.verity.env`).
- **snitch's initramfs with dm-verity:** meta-security's `80-dmverity`
  module, `cryptsetup` and the root hash. It opens the root file system
  with that hash and mounts it read-only. Then `95-snitch` loads the BPF
  programs. The initramfs is built again in every build, because every
  image build has a new root hash (random salt).
- **A kernel with device-mapper, dm-verity and overlayfs**, in any kernel
  recipe.
- **A read-only root file system** (`read-only-rootfs`). `/var/lib` becomes
  an overlay over the image's `/var/lib`. snitch's hash database from the
  build stays in place and is writable. By default the changes go to a
  tmpfs, so every boot starts with the database from the build.

For the layer's own test images there is a kas file:

```sh
kas build kas/qemux86-64.yml:kas/verity.yml
```

### Keeping /etc changes across reboots

With `overlayfs-etc`, `/etc` is an overlay with its upper layer on a data
partition. Then keep `/var/lib` on that partition too (`VOLATILE_BINDS`).
Otherwise snitch forgets after a reboot what you accepted with
`snitch --accept`, and reports it again. `kas/verity-data.yml` sets this up
for QEMU with a second drive:

```
IMAGE_FEATURES:append:pn-my-image = " overlayfs-etc"
OVERLAYFS_ETC_MOUNT_POINT = "/data"
OVERLAYFS_ETC_DEVICE = "/dev/vdb"
OVERLAYFS_ETC_FSTYPE = "ext4"
OVERLAYFS_ETC_CREATE_MOUNT_DIRS = "0"
VOLATILE_BINDS = "\
/data/var/lib /var/lib\n\
/var/volatile/cache /var/cache\n\
/var/volatile/spool /var/spool\n\
/var/volatile/srv /srv\n\
"
```

The mount point (`/data`) must exist in the read-only image; create it in
the image recipe (for example in a `ROOTFS_POSTPROCESS_COMMAND`).

meta-snitch makes `overlayfs-etc` mount `/etc` with `xino=on`.
Without it, files from the image and from the data partition can have the
same inode number, and snitch can't tell them apart.

## Signed boot

The root hash is inside the kernel image, because the initramfs is bundled
into it. So the root file system is only as trustworthy as the kernel image.
The same goes for the kernel command line: `lsm=` or `init=` there undo
snitch's protection. Sign the kernel image, with its command line inside
it. How depends on the boot method; meta-snitch doesn't set it up:

- **UEFI:** a unified kernel image (`inherit uki` in the image,
  `UKI_CMDLINE`), signed with `UKI_SB_KEY` and `UKI_SB_CERT`, with secure
  boot on. systemd-boot must be signed with the same key.
- **U-Boot:** a signed FIT image (`linux-yocto-fitimage`,
  `UBOOT_SIGN_ENABLE = "1"`, `UBOOT_SIGN_KEYDIR`, `UBOOT_SIGN_KEYNAME`).
  U-Boot must have the public key in its device tree and require it, and
  its environment must not be able to change the boot command.
- **Other boot loaders:** whatever lets them refuse an unsigned kernel and
  command line.

## dm-verity on other distributions

snitch detects any dm-verity device, however it was set up:
`veritysetup`, systemd's `usrhash=`/`roothash=`, or `dm-mod.create=` on the
kernel command line. Nothing to configure.
