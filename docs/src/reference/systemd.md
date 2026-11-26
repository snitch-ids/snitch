# systemd units

Two sets of units, with the same structure: meta-snitch's
(`recipes-security/snitch/files/`, paths from `SNITCH_ROOT` and the
recipe) and the snitch repository's for other distributions
(`extra/systemd/`, database in `/etc/snitch/db`).

## snitch.service

Runs `snitch --watch` (meta-snitch: `SNITCH_WATCH`).

| Setting | Why |
|---|---|
| `DefaultDependencies=no`, `Before=sysinit.target` | Start early. With the BPF programs loaded at boot, the first process to open their maps owns them. |
| `Requires=snitch-init.service`, `After=snitch-init.service` | The database exists before watching starts. |
| `Wants=` / `After=snitch-firstboot.service` (meta-snitch) | Accept the files the first boot rewrites before the startup check. |
| `Type=notify` | snitch sends `READY=1` once it watches, in every mode. |
| `Restart=always`, `RestartSec=5` | Restart after a crash or a kill. |
| `OOMScoreAdjust=-1000` | The OOM killer's signal doesn't go through snitch's `task_kill` rule. |
| `FileDescriptorStoreMax=8`, `FileDescriptorStorePreserve=yes` | snitch keeps its BPF map fds in systemd's fd store. After the first start, nobody can open the maps again, so restarts get them from there. |
| `WantedBy=sysinit.target` | Enabled at boot. |

With the exec lock (BPF programs loaded at boot), only snitch and
`systemd-executor` may run in this unit. A drop-in that changes
`ExecStart=` or adds `ExecStartPre=` makes the unit fail, and snitch
reports the attempt when it starts again. To run snitch with another
configuration, use `ExecStart=/usr/bin/snitch --watch --config /path`:
that's still the snitch binary, but the backend alerts "Configuration
changed".

## snitch-init.service

`snitch --init`, once: `ConditionPathExists=!<snitch_root>/db`. It hashes
the watched files at the first start. On images with a database from the
build, it doesn't run. `TimeoutStartSec=infinity`, because hashing `/usr`
can take minutes. meta-snitch orders it after `ldconfig.service`, which
rewrites `/etc/ld.so.cache` at the first boot.

## snitch-firstboot.service (meta-snitch)

`snitch --accept $SNITCH_ACCEPT`, once:
`ConditionPathExists=<snitch_root>/accept-at-first-boot`. `snitch-baseline`
writes that file (with `SNITCH_ACCEPT=` from `SNITCH_BASELINE_ACCEPT`), and
the service removes it afterwards. It runs after `ldconfig.service` and
`systemd-machine-id-commit.service`.

On a read-only root with `/var/lib` on a tmpfs overlay (dm-verity without a
data partition), the file comes back at every boot, and so does the
database from the build. The accept runs at every boot then, which fits.

## Useful commands

```sh
systemctl status snitch            # running? since when?
journalctl -u snitch -f            # what snitch reports
journalctl -u snitch -b | grep 'startup check'
systemctl show -p NFileDescriptorStore snitch   # 4 with BPF loaded at boot
```
