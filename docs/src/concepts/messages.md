# Messages

Every report is a message with a title and a body. snitch logs each message
(`journalctl -u snitch`), sends it to the backend (with a token), and to the
configured senders (Telegram, email, Slack).

```
Hash mismatch: File was modified: /etc/issue
    last written by sh (pid 412, uid 0)
```

The backend stores the message with the host name and a timestamp. All
titles: [Message titles](../reference/messages.md).

## Batching

A software update changes hundreds of files at once. dpkg, for example,
creates `f.dpkg-new`, links `f.dpkg-tmp`, renames the new file over the old
one and removes the link: five messages per file. So messages about single
files are batched **per process** before they go out:

- A batch goes out when its process hasn't changed a watched file for
  **2 seconds**, or **30 seconds** after its first change.
- A batch of up to **5** messages goes out as it is, one message each.
- A larger batch becomes one summary, "Many files changed":

```
Many files changed: 1500 changes to watched files by dpkg (pid 1118) in 2 s (a software update?):
- File created: 300
- File removed: 300
- File replaced: 300
- Hard link created: 300
- Hash mismatch: 300
Where:
- /usr/share/myapp: 1500
First:
- File created: /usr/share/myapp/f1.dpkg-new
- Hard link created: /usr/share/myapp/f1
...
Each change is in snitch's log (journalctl -u snitch). If they are what you expect, accept them: snitch --accept with the files or their directory.
```

The summary counts the changes by kind, names the five directories with
the most changes, and lists the first five. Every single change is still
in the log, at the moment it happens.

Changes by other processes form their own batches. While dpkg updates
`/usr`, a shell that writes to `/etc/shadow` is still reported on its own,
about 2 seconds later.

The [startup check](watching.md#the-startup-check) holds its batch until it
is done. Everything it finds goes out together, as single messages or one
summary, however long the check takes.

In inotify mode, the messages don't name a process. All file changes form
one batch.

**What isn't batched:** everything that isn't about a single file. That
includes "Tamper attempt blocked", "Mount over watched files",
"Self-test failed", "dm-verity error" and "Unknown program run". They go out
at once.

## Other limits

| Message | Limit |
|---|---|
| "Unknown program run", "Unknown code loaded" | each file once; at most 10 messages in 10 minutes, then one "Unknown code" summary |
| "Tamper attempt blocked" | the same attempt (kind, target, process name) at most once a minute |
| "Self-test failed" | once per distinct problem |
| "dm-verity error" | at most one a minute per file system |

## When snitch stops

On SIGTERM (`systemctl stop`, or a restart after an update) or SIGINT,
snitch sends the batches it holds, waits up to 10 seconds for the backend
to take the queued messages, and exits with status 0. A change made just
before snitch is stopped still reaches the backend.
