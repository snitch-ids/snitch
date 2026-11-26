# Heartbeats

A stopped monitor sends nothing, which looks the same as a quiet system.
So, with a backend token, `snitch --watch` sends a heartbeat every
`heartbeat_interval` seconds (default 60; 0 turns them off). The backend
alerts when they stop: a dead-man switch.

## What a heartbeat carries

- the host name and the boot id
- the monitoring mode: `protected`, `unprotected` or `files` (inotify)
- the self-test result
- the number of watched files
- the path and SHA-256 of the configuration file
- the root hash of each dm-verity file system below the watched directories

## What the backend alerts on

| Alert | When |
|---|---|
| Heartbeats started | the first heartbeat from a host |
| Heartbeat missing | no heartbeat for twice the interval plus 30 s |
| Heartbeats back | heartbeats arrive again after "missing" |
| snitch restarted | a new session with the same boot id |
| Host rebooted | a new boot id |
| Monitoring mode changed | for example from `protected` to `unprotected`: the BPF programs weren't loaded at this boot |
| Configuration changed | a new session runs with another configuration file (path or content) |
| Image changed | a new session reports other dm-verity root hashes, or none |
| Forged heartbeat | a heartbeat with a wrong signature for a known session (at most once an hour) |
| Replayed heartbeat | a heartbeat with an old sequence number (at most once an hour) |

Alerts are stored with the host's messages and go to the notification
channels set up in the backend.

## Sessions and signatures

Each snitch process is a session with a random 32-byte key. Its first
heartbeat registers the key; every later heartbeat is signed with it
(HMAC-SHA256) and numbered. The backend never replaces a registered key.

Whoever stops snitch can't keep its heartbeats going. Even with the token
from `/etc/snitch/config.yaml`, a new sender is a new session, and the
backend reports "snitch restarted".

## Without a backend

Without a token, there are no heartbeats, and a stopped snitch goes
unnoticed. The messages are still in the journal.
