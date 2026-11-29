# Getting started: Yocto image

This guide adds snitch to an existing Yocto build. At the end, your image:
- has a kernel configured for snitch (BPF LSM, BTF, lockdown, yama)
- boots through a small initramfs that loads snitch's BPF programs before
  the root file system starts
- contains snitch, with a hash database made when the image was built
- runs `snitch.service`, which reports every change to the watched files

You need about 30 minutes of your own time. The first build takes longer,
because it compiles Rust, LLVM and the BPF linker.

## Requirements

- **Yocto 6.0 "wrynose"**: openembedded-core and bitbake 2.18. meta-snitch
  declares `LAYERSERIES_COMPAT_snitch = "wrynose"`.
- **meta-openembedded/meta-oe**: for `pahole-native`, which the kernel
  needs to generate BTF.
- **systemd** as init manager.
- **A 64-bit target (x86-64 or aarch64)** for the BPF programs. On other
  architectures (32-bit ARM, for example), snitch watches with inotify:
  without the process behind a change, and without self-protection.
  Everything else works the same.

Nothing has to be installed on the build host beyond what Yocto needs.

## 1. Add the layers

Put meta-snitch next to your other layers, then add it and meta-oe:

```sh
cd poky-or-your-build-dir
source oe-init-build-env
bitbake-layers add-layer ../meta-openembedded/meta-oe
bitbake-layers add-layer ../meta-snitch
```

With [kas](https://kas.readthedocs.io), add both repositories to your kas
file instead:

```yaml
repos:
  meta-snitch:
    url: <where you keep meta-snitch>
    branch: main
  meta-openembedded:
    url: https://git.openembedded.org/meta-openembedded
    branch: wrynose
    layers:
      meta-oe:
```

## 2. Turn it on

Add this to `conf/local.conf`, or to your distro configuration:

```
INIT_MANAGER = "systemd"
require conf/distro/include/snitch.inc
```

With kas:

```yaml
local_conf_header:
  snitch: |
    INIT_MANAGER = "systemd"
    require conf/distro/include/snitch.inc
```

`snitch.inc` does four things:
- applies `snitch-kernel.bbclass` to **every kernel recipe**, not only
  `linux-yocto`. It adds the options snitch needs, and the build fails if
  the final kernel configuration lacks one.
- sets `INITRAMFS_IMAGE = "snitch-initramfs"` and bundles it into the kernel
  image (x86-64 and aarch64 only).
- adds `snitch` to every image based on `core-image`.
- hashes each image's watched files at build time (`snitch-baseline`).

Details for each: [meta-snitch variables](../reference/yocto.md).

## 3. Connect a backend (optional)

Without a backend, snitch only writes to the journal
(`journalctl -u snitch`). With one, you get its messages and an alert
when a device stops sending heartbeats. Get a token at
[snitch.cool](https://snitch.cool), or from your
[own backend](../reference/backend.md), and add it to `local.conf`:

```
SNITCH_BACKEND_URL = "https://api.snitch.cool"
SNITCH_BACKEND_TOKEN = "<your token>"
```

> **The token ends up in the image** (`/etc/snitch/config.yaml`) and in
> bitbake's signature data, which sstate keeps. Don't publish that sstate
> cache. For production, you may prefer to provision the token on the device
> instead (see [config.yaml](../reference/config.md)).

## 4. Choose what to watch (optional)

By default snitch watches `/etc` and `/usr`. With usrmerge, `/bin`, `/sbin`
and `/lib` are inside `/usr`. To change the directories:

```
SNITCH_DIRECTORIES = "/etc /usr /opt/myapp"
```

Don't add directories whose files change all the time (`/var/log`,
`/tmp`): every change is reported.

## 5. Build

Build your image as usual:

```sh
bitbake core-image-minimal
```

If your image isn't based on `core-image`, add snitch to it yourself:

```
IMAGE_INSTALL:append = " snitch"
```

The build hashes the watched files and puts the hash database
into the image (`/var/lib/snitch/db`).

The deploy directory gets two kernel images. Boot the one with the
initramfs bundled in:

| Architecture | Kernel image with snitch's initramfs |
|---|---|
| x86-64 | `bzImage-initramfs-<machine>.bin` |
| aarch64 | `Image-initramfs-<machine>.bin` |

How the boot loader finds it depends on your BSP. With `runqemu`, pass
the file on the command line:

```sh
D=tmp/deploy/images/qemux86-64
runqemu $D/core-image-minimal-qemux86-64.rootfs.qemuboot.conf \
  $D/bzImage-initramfs-qemux86-64.bin nographic
```

## 6. Check it on the device

Log in as root and run:

```sh
snitch --check
```

It checks kernel support, boot loading, configuration, the hash database
and the backend, and prints how to fix each problem. On a working image,
it ends like this:

```
Protection
  ok    BPF programs loaded at boot (36 pins in /sys/fs/bpf/snitch)
  ok    lockdown: integrity
...
Mode
  snitch --watch uses BPF LSM programs, protected: loaded at boot, so root can't stop snitch or detach them.

All checks passed.
```

If it says **"not loaded at boot"**, the kernel was started without
snitch's initramfs: check that the boot loader uses the `-initramfs-`
kernel image. snitch still watches, but without self-protection.

The service log shows that the files match the database from the build:

```sh
journalctl -u snitch | grep 'startup check'
```
```
startup check: 3566 files hashed in 9.6 s, 0 changed, 0 missing
```

## 7. See it work

Change a watched file:

```sh
echo "# test" >> /etc/issue
journalctl -u snitch -n 3
```
```
/etc/issue opened for writing by sh (pid 412, uid 0)
Hash mismatch: File was modified: /etc/issue
    last written by sh (pid 412, uid 0)
```

The backend gets the message too, about 2 seconds later. snitch waits that
long to group many changes into one message (see
[Messages](../concepts/messages.md)).

snitch reports the change again at every start until you accept it:

```sh
snitch --accept /etc/issue
```

After a software update, accept a whole directory:

```sh
snitch --accept /usr
```

## Next steps

- **dm-verity for the root file system:** [dm-verity](../concepts/dm-verity.md).
  It needs meta-security and one more `require` line.
- **Secure the boot chain.** The protection is only as strong as the kernel
  image and its command line. See [Protection at boot](../concepts/protection.md).
- **Updates:** a new snitch binary, or a new `systemd-executor`, takes
  effect after a reboot. Until then the running snitch keeps watching. See
  [Troubleshooting and limits](../developer/troubleshooting.md).

## Special cases

### Your BSP has its own initramfs

If your BSP sets `INITRAMFS_IMAGE` itself, keep it. If it uses
initramfs-framework, add the snitch module to it:

```
PACKAGE_INSTALL:append:pn-my-initramfs = " initramfs-module-snitch"
```

`95-snitch` runs after the root file system is mounted (`90-rootfs`) and
before `switch_root`. With another initramfs, run this after mounting the
root file system and before switching to it:

```sh
snitch-ebpf-load --root /path/where/root/is/mounted
```

It is in the package `snitch-loader`. See
[snitch-ebpf-load](../reference/cli.md#snitch-ebpf-load).

### Products that need /dev/mem, debugfs or unsigned modules

`snitch-kernel.bbclass` forces lockdown (integrity) and module signing. To
turn that off:

```
SNITCH_KERNEL_LOCKDOWN = "0"
```

The protection is weaker then: root can load a kernel module that disarms
the BPF programs. `snitch --check` warns about it.

### Machines without BPF LSM

On architectures outside `SNITCH_EBPF_ARCHES` (default `x86_64 aarch64`),
snitch is built without BPF support, there is no initramfs, and
`snitch --watch` uses inotify. It compares hashes and runs the startup
check like the BPF mode, but doesn't know which process changed a file,
and has no self-protection (see
[inotify mode](../concepts/watching.md#inotify-mode)). The kernel class
leaves the kernel's BPF, BTF and lockdown alone there; see
[meta-snitch variables](../reference/yocto.md).

### Your own configuration file

The recipe writes `/etc/snitch/config.yaml` from the `SNITCH_*` variables.
For settings without a variable (for example `report_unknown_code` or
`sender`), replace the file in a bbappend:

```
# recipes-security/snitch/snitch_%.bbappend
FILESEXTRAPATHS:prepend := "${THISDIR}/files:"
SRC_URI += "file://config.yaml"
do_install:append() {
    install -m 0600 ${UNPACKDIR}/config.yaml ${D}${sysconfdir}/snitch/config.yaml
}
```

Keep `snitch_root` the same as `SNITCH_ROOT`: the build-time hash database
and the units use it. All keys: [config.yaml](../reference/config.md).
