# Message titles

The first line of a message body names the file; later lines name the
process (`by sh (pid 412, uid 0)`, not in inotify mode), or say "while
snitch wasn't watching" for what the startup check found.

## File changes (batched)

These are [batched per process](../concepts/messages.md#batching).

| Title | Mode | Meaning |
|---|---|---|
| Hash mismatch | BPF, inotify, `--scan` | The file's content differs from the database. |
| File created | BPF, inotify | A new file, directory, device node or symlink in a watched directory. |
| File removed | BPF, inotify | A watched file was removed (or, at the start, is missing). |
| File renamed | BPF, inotify | A watched file got another name. |
| File replaced | BPF, inotify | Another file was renamed over a watched file. |
| Hard link created | BPF | A new hard link to a watched file (inotify: "File created"). |
| Permissions changed | BPF, inotify | `chmod` on a watched file. |
| Owner changed | BPF, inotify | `chown` on a watched file. |
| File/directory removed | `--scan` | A file from the database doesn't exist. |
| **Many files changed** | all | The summary for more than 5 changes by one process. |

## Everything else (sent at once)

| Title | Mode | Meaning |
|---|---|---|
| Tamper attempt blocked | BPF, protected | The kernel refused an operation against snitch: opening its maps, detaching its programs, removing pins, unmounting, killing or tracing snitch, writing `kernel.ftrace_enabled`, or running something else in `snitch.service`. |
| Mount over watched files | BPF | Something was mounted over a watched path or a directory above one: it hides the files there. |
| File system unmounted | BPF | A watched file system was unmounted, and its path now shows something else. |
| Unknown program run | BPF, `report_unknown_code` | A program ran from a file outside the hash database and dm-verity. |
| Unknown code loaded | BPF, `report_unknown_code` | Such a file was mapped as code (a library, `LD_PRELOAD`, a memfd). |
| Unknown code | BPF | Summary of the unknown-code reports beyond 10 in 10 minutes. |
| eBPF events lost | BPF | The ring buffer was full: changes may have gone unnoticed. Run `snitch --scan`. |
| File events lost | inotify | The kernel's inotify queue overflowed: changes may have gone unnoticed. Run `snitch --scan`. |
| Self-test failed | BPF | The BPF programs didn't report the canary, or a protected pin could be removed. |
| Self-test passed again | BPF | After a failure. |
| dm-verity error | all | dm-verity found a corrupted block on a verified file system. |
| Login detected | `--watch-authentications` | A user logged in. |
| Root elevation | `--watch-authentications` | A user became root. |
| test | `--send-test-message` | A test message. |

## Backend alerts

The backend adds these to a host's messages (see
[Heartbeats](../concepts/heartbeats.md)): Heartbeats started, Heartbeat
missing, Heartbeats back, snitch restarted, Host rebooted, Monitoring mode
changed, Configuration changed, Image changed, Forged heartbeat, Replayed
heartbeat.

## Only in the log

Some events are logged but not sent:
- `<path> opened for writing by <process>`: the write is reported as "Hash
  mismatch" if the content changed.
- `startup check: N files hashed in T s, C changed, M missing`
- warnings about the setup, such as overlays without `xino=on`
