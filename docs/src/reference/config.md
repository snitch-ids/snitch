# config.yaml

snitch reads its configuration from `/etc/snitch/config.yaml`, or from the
file given with `--config`. `snitch --demo-config` prints a commented
template. `snitch --check` validates the file and the settings.

Unknown keys are ignored, so check the spelling. The path and SHA-256 of
the file travel in every heartbeat; the backend alerts when snitch restarts
with another configuration.

## Example

```yaml
directories:
  - /etc
  - /usr
  - /root/.ssh
snitch_root: /var/lib/snitch
url: https://api.snitch.cool
token: "0123abcd..."
heartbeat_interval: 60
#report_unknown_code: true
sender: {}
```

## Keys

### `directories`

**Required.** List of directories. snitch hashes the regular files below
them (`--init`) and watches them.

- Directories that don't exist are skipped with a warning.
- Don't list directories whose files change all the time (`/var/log`,
  `/tmp`, home directories): every change is reported.
- On dm-verity file systems, files aren't hashed, but mounts there are
  watched (see [dm-verity](../concepts/dm-verity.md)).

meta-snitch: `SNITCH_DIRECTORIES` (default `/etc /usr`).
`--demo-config`: `/etc /usr /boot /bin /sbin /lib /root/.ssh`, without the
ones that don't exist or are symlinks.

### `snitch_root`

Directory for snitch's hash database, at `<snitch_root>/db`.
Default: `/etc/snitch/`.

meta-snitch: `SNITCH_ROOT` (default `/var/lib/snitch`). On a read-only root
file system, it must be writable (meta-snitch's `/var/lib` overlay is).
`snitch-init.service` in the snitch repository checks for
`/etc/snitch/db`; change its `ConditionPathExists=` with this setting.

### `url`

The backend's base URL. snitch posts messages to `<url>/messages` and
heartbeats to `<url>/heartbeat`. Default: `https://api.snitch.cool`.

meta-snitch: `SNITCH_BACKEND_URL`.

### `token`

The backend token (`Authorization: Bearer <token>`). Get one at
[snitch.cool](https://snitch.cool), or from your own backend.

- `''` (empty): no backend. Messages are only logged, and there are no
  heartbeats.
- If the key is missing, snitch uses the placeholder `PASTEYOURTOKENHERE`,
  which the backend refuses. `snitch --check` warns about placeholders.

meta-snitch: `SNITCH_BACKEND_TOKEN` (default empty).

Anyone who can read the file can send messages and heartbeats in this
host's name. Keep it readable for root only (`chmod 600`). meta-snitch
installs it that way; `snitch --check` warns if other users can read a
file with a token or a sender's password.

### `heartbeat_interval`

Seconds between heartbeats (with a token). Default: `60`. `0` turns
heartbeats off. The backend accepts 10 to 3600 and alerts after twice the
interval plus 30 s without a heartbeat.

meta-snitch: `SNITCH_HEARTBEAT_INTERVAL`.

### `report_unknown_code`

`true` or `false`. Report programs and libraries that run from files that
are neither in the hash database nor on dm-verity (BPF modes only).
Not set: on when `/usr` is on dm-verity, off otherwise. See
[Unknown code](../concepts/watching.md#unknown-code).

meta-snitch: no variable; see
[Your own configuration file](../getting-started/yocto.md#your-own-configuration-file).

### `sender`

**Required** (use `{}` for none). Notifications that snitch sends itself,
besides the backend. Each one is optional:

```yaml
sender:
  telegram:
    bot_token: "92349823049:EXAMPLE"
    chat_id: "1234567890"
  email:
    smtp_user: user
    smtp_password: secret
    smtp_server: smtp.example.com
    receiver_address: alerts@example.com
  slack:
    webhook_url: https://hooks.slack.com/services/XXX/YYY
    channel: "#security"
```

The backend can also forward messages to these channels, configured once
for all hosts (see [Backend](backend.md)).

### `authentication_logs`

Path of the authentication log for `snitch --watch-authentications`, for
example `/var/log/auth.log`. That mode reports logins and users becoming
root. Not set: `--watch-authentications` fails. It isn't used by `--watch`.

## The configuration meta-snitch installs

```yaml
directories:
  - /etc
  - /usr
sender: {}
snitch_root: /var/lib/snitch
url: https://api.snitch.cool
token: ""
heartbeat_interval: 60
```

The values come from `SNITCH_DIRECTORIES`, `SNITCH_ROOT`,
`SNITCH_BACKEND_URL`, `SNITCH_BACKEND_TOKEN` and
`SNITCH_HEARTBEAT_INTERVAL`. The file has mode 0600 and is a `CONFFILES`
entry of the `snitch` package.
