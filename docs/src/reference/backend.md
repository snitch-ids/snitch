# Backend

[snitch-backend](https://github.com/snitch-ids/snitch-backend) is the
server behind [snitch.cool](https://snitch.cool). It stores the messages of
each host, checks heartbeats, and pushes messages and alerts to each user's
notification channels (Telegram, Slack, email). You can use snitch.cool
or run your own.

## Running it

It's a single Rust binary (actix-web) that listens on port **8081** and
keeps its state in **Redis**. Settings come from the environment, or from
a dotenv file given as the first argument:

```sh
cd backend
cargo run --release -- production.env
```

`backend/docker/docker-compose.yml` runs it with Redis Stack.

The heartbeat deadline check assumes **a single backend instance**.

## Settings

All of these are required; the backend stops at startup (or, for SMTP, at
the first email) without them.

| Variable | What it is |
|---|---|
| `SNITCH_BACKEND_URL` | The backend's own public URL (CORS, links). |
| `SNITCH_FRONTEND_URL` | The web frontend's URL (CORS, links in emails). |
| `SNITCH_COOKIE_DOMAIN` | Domain of the session cookie for the frontend. |
| `SNITCH_REDIS_URL` | Redis, e.g. `redis://127.0.0.1:6379`. |
| `SNITCH_REDIS_PASSWORD` | Redis password. |
| `SNITCH_PASSWORD_SECRET` | Secret for hashing user passwords. Keep it stable: changing it invalidates every password. |
| `SNITCH_SMTP_URL`, `SNITCH_SMTP_USER`, `SNITCH_SMTP_PASSWORD` | SMTP server for the emails the backend sends. |

One more, which doesn't stop the backend:

| Variable | What it is |
|---|---|
| `SNITCH_FRONTEND_KEY` | The key the web frontend's server sends to the user endpoints, at least 32 characters (`openssl rand -hex 32`). The frontend server has the same value in `BACKEND_API_KEY`. Without it, the backend logs an error and refuses every request to those endpoints; snitch's endpoints keep working. |

Logging: `RUST_LOG` (default `info`).

## What snitch uses

snitch talks to three endpoints, each with `Authorization: Bearer <token>`.

### `POST /messages`

One message:

```json
{
  "hostname": "device-17",
  "title": "Hash mismatch",
  "body": "File was modified: /etc/issue\nlast written by sh (pid 412, uid 0)",
  "timestamp": "2026-11-26T20:24:52.123Z"
}
```

200 once the message is stored, 401 for an unknown token. snitch logs
failures and doesn't retry.

### `POST /heartbeat`

A heartbeat, signed with the session key (`X-Snitch-Signature`: hex
HMAC-SHA256 of the body). The body has `hostname`, `boot_id`, `session`,
`seq`, `interval`, `mode`, `selftest`, and optionally `config`,
`config_path`, `watched` and `verity`. The first heartbeat of a session
also carries `key`, the session key.

| Status | Meaning |
|---|---|
| 200 | accepted |
| 409 | unknown session (snitch registers again with the key), or a sequence number that isn't larger than the last |
| 401 | unknown token, or a bad signature for a registered session |
| 400 | malformed heartbeat |

### `GET /heartbeat`

Checks the token without registering anything: 204 if it's accepted, 401
if not. `snitch --check` uses it.

## Other endpoints

For the web frontend: users (`/user`), tokens (`/tokens`), notification
settings (`/notification_settings`), and reading messages (`/hostnames`,
`/messages/{user_id}/{hostname}`). The frontend's server signs users in and
passes their id. The endpoints that take a user id answer only requests
with `Authorization: Bearer <SNITCH_FRONTEND_KEY>`.

### A token without the frontend

On your own backend, make a token with the key:

```sh
KEY=...                                   # SNITCH_FRONTEND_KEY
URL=https://backend.example.com
USER_ID=$(uuidgen)                        # keep it: the messages are stored under it
curl -X POST -H "Authorization: Bearer $KEY" "$URL/tokens?user_id=$USER_ID"
```

It returns `{"token":"..."}`: snitch's `token`. The frontend also makes a
user record (`POST /user`, which needs Redis Stack's RedisJSON); snitch
doesn't need one.

## State in Redis

- the messages, per user and host
- tokens and users
- `heartbeat:{user_id}:{hostname}`: the last heartbeat state of a host (JSON)
- `heartbeat_deadlines`: a sorted set of deadlines. A task checks it every
  15 s. A deadline is twice the interval plus 30 s.
