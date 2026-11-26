# Testing

## Unit tests

```sh
cargo test --features ebpf
cargo clippy --features ebpf --all-targets
```

The unit tests don't need root or a BPF kernel. Everything that does is
tested in VMs.

## Yocto VM tests

The test scripts are in meta-snitch's `scripts/`. Each one runs inside
`snitch-image-dev` (ssh as root on port 2222, no password) and prints what
it did and what snitch reported. Boot the image in snapshot mode, so the
tests' changes are thrown away with the VM:

```sh
D=$KAS_WORK_DIR/build/tmp/deploy/images/qemux86-64
zstd -d $D/snitch-image-dev-qemux86-64.rootfs.ext4.zst -o /tmp/img.ext4
kas shell kas/qemux86-64.yml -c "runqemu $D/snitch-image-dev-qemux86-64.rootfs.qemuboot.conf \
  $D/bzImage-initramfs-qemux86-64.bin /tmp/img.ext4 nographic slirp snapshot qemuparams='-m 1024'"
ssh -p 2222 root@127.0.0.1 sh -s < scripts/snitch-protect-vm-test.sh
```

For aarch64: `kas/qemuarm64.yml`, `images/qemuarm64` and
`Image-initramfs-qemuarm64.bin`. Without KVM, QEMU emulates the CPU: boot
and the first start take a few minutes.

| Script | Checks | Boot |
|---|---|---|
| `snitch-protect-vm-test.sh` | Every tamper attempt is refused (`ok (refused)`) and reported; monitoring works; restarts get the maps from the fd store; lockdown and yama | bundled initramfs |
| `snitch-hardening-vm-test.sh` | Hash database from the build, startup check, `--accept`, exec lock against drop-ins (`ExecStart=`, `ExecStartPre=`, a copy of snitch, `LD_PRELOAD`). With `SNITCH_URL` and `SNITCH_TOKEN`: restart with another config | bundled initramfs |
| `snitch-heartbeat-vm-test.sh` | Heartbeats and self-test; stopping snitch makes the backend alert. Needs a backend | bundled (protected) or plain `bzImage` (unprotected) |
| `snitch-service-vm-test.sh` | The service: first-boot hashing, `snitch --watch`, changes in the journal | any |
| `snitch-ebpf-vm-test.sh` | `--watch-ebpf` with a test configuration: every operation is reported with its process | any |
| `snitch-verity-vm-test.sh` | dm-verity root (`kas/verity.yml`): opened from the bundled root hash, files not hashed, unknown code and mounts reported; with `CORRUPT=<offset>`, a changed block is a read error and a "dm-verity error" | the `.ext4.verity` image, bundled initramfs |

Scripts that need a backend take its URL and token as the first lines of
their input:

```sh
{ echo SNITCH_URL=http://10.0.2.2:8081 SNITCH_TOKEN=<token>; \
  cat scripts/snitch-heartbeat-vm-test.sh; } | ssh -p 2222 root@127.0.0.1 sh -s
```

From inside QEMU's user network, the host is `10.0.2.2`.

A QEMU that is still running keeps port 2222. runqemu then forwards the new
VM's ssh to another port without failing, and `ssh -p 2222` reaches the old
VM. Stop every VM after a test.

## A local backend

For heartbeat tests, run Redis and the backend on the host (see
[Backend](../reference/backend.md)), create a user and a token, and put
the token into the VM's configuration. Redis in a test setup often runs
without persistence: after a restart, create the user and token again.

## Other distributions

snitch is tested on an Ubuntu 24.04 cloud image in QEMU: install the
binaries, set up the initramfs hook, reboot, then run the same kinds of
checks as the Yocto scripts. Things to know:

- Ubuntu cloud images boot without an initramfs first: remove
  `/etc/default/grub.d/40-force-partuuid.cfg` and run `update-grub`.
- unattended-upgrades runs after a pause. It may boot a newer kernel
  (`update-initramfs -u` only rebuilds the newest one's initramfs), and the
  hash database is then out of date.
- A package upgrade is a good test for batching: build a `.deb` with a few
  hundred files with `dpkg-deb --build`, install version 1, accept its
  directory, then install version 2.
