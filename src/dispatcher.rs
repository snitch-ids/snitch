use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use chatterbox::message::{Dispatcher, Message, Notification};
use chrono::{DateTime, Utc};
use lazy_static::lazy_static;
use reqwest::header::{HeaderMap, AUTHORIZATION, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast::error::SendError as BroadcastSendError;
use tokio::sync::mpsc::{self, channel, Receiver, Sender};
use tokio::task::JoinHandle;
use tokio::time::Instant;

lazy_static! {
    pub(crate) static ref HOSTNAME: String = hostname::get()
        .expect("failed to get hostname")
        .to_str()
        .unwrap()
        .to_owned();
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct MessageBackend {
    pub hostname: String,
    pub title: String,
    pub body: String,
    pub timestamp: DateTime<Utc>,
}

impl Notification for MessageBackend {
    fn message(&self) -> Message {
        let title = self.title.clone();
        let body = format!("{}\n\n{}\n{}", self.body, *HOSTNAME, self.timestamp);
        Message { title, body }
    }
}

impl MessageBackend {
    pub fn new_now(title: String, body: String) -> Self {
        let timestamp = Utc::now();
        Self {
            hostname: HOSTNAME.clone(),
            title,
            body,
            timestamp,
        }
    }
}

#[derive(Debug, PartialEq, Serialize, Deserialize, Default)]
pub struct ConfigBackend {
    pub token: String,
    pub url: String,
}

/// Messages about single files. A software update changes hundreds of
/// files at once; these messages are batched per process (see [`Batches`]).
const FILE_CHANGES: &[&str] = &[
    // --watch-ebpf, and its startup check
    "File created",
    "File removed",
    "File renamed",
    "File replaced",
    "Hard link created",
    "Permissions changed",
    "Owner changed",
    "Hash mismatch",
    // --watch-files (inotify)
    "created",
    "modified",
    "removed",
    "accessed",
    "other",
    "unknown event",
    // --scan
    "File/directory removed",
];
/// A batch goes out when its process hasn't changed a file for this long...
const BATCH_QUIET: Duration = Duration::from_secs(2);
/// ... or this long after its first change, whichever comes first.
const BATCH_MAX: Duration = Duration::from_secs(30);
/// Batches up to this size go out as single messages, larger ones as a
/// summary.
const BATCH_SINGLE: usize = 5;
/// The "process" of the changes snitch's startup check finds.
pub(crate) const NOT_WATCHING: &str = "while snitch wasn't watching";
/// How long [`SnitchDispatcher::close`] waits for messages to go out.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(10);

/// Sends messages to the chatterbox senders and to the backend. Every
/// message is logged. Messages about single files are batched per process:
/// a software update makes one summary instead of a message per file, and
/// what another process changes in the meantime still goes out on its own.
pub struct SnitchDispatcher {
    out: Arc<Outlet>,
    batches: mpsc::UnboundedSender<Batching>,
    /// The batcher, then the backend actor.
    tasks: Vec<JoinHandle<()>>,
}

enum Batching {
    Message(MessageBackend),
    /// Keep this process's batch until it's released.
    Hold(String),
    Release(String),
}

/// Where messages go out.
struct Outlet {
    chatterbox: Dispatcher,
    backend: Sender<MessageBackend>,
}

impl Outlet {
    async fn send(&self, message: MessageBackend) -> Result<(), BroadcastSendError<String>> {
        self.chatterbox.dispatch(&message)?;
        // Fails only once the backend actor has ended.
        let _ = self.backend.send(message).await;
        Ok(())
    }
}

struct BackendActor<T> {
    receiver: Receiver<T>,
    config: ConfigBackend,
}

impl<T: Serialize> BackendActor<T> {
    async fn run(&mut self) {
        // An empty token disables the backend (e.g. a device that only logs
        // its messages, or uses the chatterbox senders).
        let enabled = !self.config.token.is_empty();
        if !enabled {
            info!("no backend token configured; messages are not sent to the backend");
        }
        let client = reqwest::Client::new();
        while let Some(message) = self.receiver.recv().await {
            if enabled {
                self.send_message(&client, message).await;
            }
        }
    }

    async fn send_message(&self, client: &reqwest::Client, message: T) {
        debug!("sending to backend.");
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            format!("Bearer {}", self.config.token).parse().unwrap(),
        );

        headers.insert(CONTENT_TYPE, "application/json".parse().unwrap());
        let url = self.config.url.clone() + "/messages";
        let response = match client
            .post(url)
            .json(&message)
            .headers(headers)
            .send()
            .await
        {
            Ok(response) => response,
            Err(err) => {
                error!("{err:?}");
                return;
            }
        };

        match response.error_for_status_ref() {
            Ok(response) => debug!("response: {:?}", response),
            Err(err) => {
                warn!("{err:?}");
            }
        }
    }
}

impl SnitchDispatcher {
    pub fn new(
        config_chatterbox: chatterbox::dispatcher::Sender,
        config_backend: ConfigBackend,
    ) -> Self {
        let (backend, receiver) = channel::<MessageBackend>(1000);
        let mut actor = BackendActor {
            receiver,
            config: config_backend,
        };
        let backend_task = tokio::spawn(async move { actor.run().await });
        let out = Arc::new(Outlet {
            chatterbox: Dispatcher::new(config_chatterbox),
            backend,
        });
        let (batches, rx) = mpsc::unbounded_channel();
        let batcher = tokio::spawn(batch(rx, out.clone()));
        Self {
            out,
            batches,
            tasks: vec![batcher, backend_task],
        }
    }

    pub async fn dispatch(
        &self,
        message: MessageBackend,
    ) -> Result<(), BroadcastSendError<String>> {
        info!("{}: {}", message.title, message.body);
        if FILE_CHANGES.contains(&message.title.as_str()) {
            // Fails only once the batcher has ended (never before close).
            let _ = self.batches.send(Batching::Message(message));
            return Ok(());
        }
        self.out.send(message).await
    }

    /// Keep the changes by `actor` in one batch until [`Self::release`]:
    /// for a check that takes longer than [`BATCH_MAX`].
    #[cfg_attr(not(feature = "ebpf"), allow(dead_code))]
    pub fn hold(&self, actor: &str) {
        let _ = self.batches.send(Batching::Hold(actor.into()));
    }

    #[cfg_attr(not(feature = "ebpf"), allow(dead_code))]
    pub fn release(&self, actor: &str) {
        let _ = self.batches.send(Batching::Release(actor.into()));
    }

    pub async fn send_test_message(&self) -> Result<(), BroadcastSendError<String>> {
        self.dispatch(MessageBackend::new_now(
            "test".to_string(),
            "test".to_string(),
        ))
        .await?;
        Ok(())
    }

    /// Send what is still batched or queued, then stop (before the process
    /// exits).
    pub async fn close(self) {
        let SnitchDispatcher {
            out,
            batches,
            tasks,
        } = self;
        // The batcher sends its batches and ends; with it goes the last
        // reference to the backend channel, and the backend actor ends
        // after sending what is queued.
        drop(batches);
        drop(out);
        let all = async {
            for task in tasks {
                let _ = task.await;
            }
        };
        if tokio::time::timeout(CLOSE_TIMEOUT, all).await.is_err() {
            warn!("gave up waiting for messages to go out");
        }
    }
}

/// The batcher: holds messages about single files per process, and sends a
/// batch when that process has been quiet for [`BATCH_QUIET`], or
/// [`BATCH_MAX`] after its first message.
async fn batch(mut rx: mpsc::UnboundedReceiver<Batching>, out: Arc<Outlet>) {
    let mut batches = Batches::default();
    loop {
        let next = batches.next_due();
        tokio::select! {
            item = rx.recv() => match item {
                Some(Batching::Message(message)) => batches.add(message, Instant::now()),
                Some(Batching::Hold(actor)) => {
                    batches.held.insert(actor);
                }
                Some(Batching::Release(actor)) => {
                    for message in batches.release(&actor) {
                        send(&out, message).await;
                    }
                }
                None => break,
            },
            _ = sleep_until(next) => {
                for message in batches.take_due(Instant::now()) {
                    send(&out, message).await;
                }
            }
        }
    }
    for message in batches.take_all() {
        send(&out, message).await;
    }
}

async fn sleep_until(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

async fn send(out: &Outlet, message: MessageBackend) {
    if let Err(err) = out.send(message).await {
        error!("failed to dispatch message: {err:?}");
    }
}

/// Messages about single files, per process.
#[derive(Default)]
struct Batches {
    by_actor: HashMap<String, Batch>,
    /// Processes whose batches wait for [`Batches::release`].
    held: HashSet<String>,
}

struct Batch {
    first: Instant,
    last: Instant,
    messages: Vec<MessageBackend>,
}

impl Batch {
    fn due(&self) -> Instant {
        (self.last + BATCH_QUIET).min(self.first + BATCH_MAX)
    }
}

impl Batches {
    fn add(&mut self, message: MessageBackend, now: Instant) {
        let batch = self
            .by_actor
            .entry(actor(&message.body))
            .or_insert_with(|| Batch {
                first: now,
                last: now,
                messages: Vec::new(),
            });
        batch.last = now;
        batch.messages.push(message);
    }

    fn next_due(&self) -> Option<Instant> {
        self.by_actor
            .iter()
            .filter(|(actor, _)| !self.held.contains(*actor))
            .map(|(_, batch)| batch.due())
            .min()
    }

    /// The messages to send for `actor`'s batch, which isn't held anymore.
    fn release(&mut self, actor: &str) -> Vec<MessageBackend> {
        self.held.remove(actor);
        self.by_actor
            .remove(actor)
            .map(|batch| messages_for(actor, batch))
            .unwrap_or_default()
    }

    /// The messages to send for the batches that are due.
    fn take_due(&mut self, now: Instant) -> Vec<MessageBackend> {
        let due: Vec<String> = self
            .by_actor
            .iter()
            .filter(|(actor, batch)| batch.due() <= now && !self.held.contains(*actor))
            .map(|(actor, _)| actor.clone())
            .collect();
        let mut out = Vec::new();
        for actor in due {
            if let Some(batch) = self.by_actor.remove(&actor) {
                out.extend(messages_for(&actor, batch));
            }
        }
        out
    }

    fn take_all(&mut self) -> Vec<MessageBackend> {
        self.by_actor
            .drain()
            .flat_map(|(actor, batch)| messages_for(&actor, batch))
            .collect()
    }
}

fn messages_for(actor: &str, batch: Batch) -> Vec<MessageBackend> {
    if batch.messages.len() <= BATCH_SINGLE {
        return batch.messages;
    }
    let summary = summary(actor, &batch.messages, batch.last - batch.first);
    info!("{}: {}", summary.title, summary.body);
    vec![summary]
}

/// Who changed the file, from a message body: "dpkg (pid 1234)" for a line
/// with "by dpkg (pid 1234, uid 0)", or the line about snitch not watching.
/// Empty if the body doesn't say (inotify).
fn actor(body: &str) -> String {
    for line in body.lines().skip(1) {
        if line.contains(NOT_WATCHING) {
            return NOT_WATCHING.into();
        }
        if let Some((_, rest)) = line.split_once("by ") {
            if let Some((name, rest)) = rest.split_once(" (pid ") {
                let pid: String = rest.chars().take_while(char::is_ascii_digit).collect();
                return format!("{name} (pid {pid})");
            }
        }
    }
    String::new()
}

/// The file a message is about: the path on its first line.
fn subject(body: &str) -> &str {
    let line = body.lines().next().unwrap_or_default();
    // A quoted file name before the path has no "/".
    let line = line.find('/').map_or(line, |i| &line[i..]);
    for cut in [" renamed to \"", " replaced by \""] {
        if let Some((path, _)) = line.split_once(cut) {
            return path;
        }
    }
    line
}

/// How many of `items` there are of each, most first, at most `n`.
fn top<'a>(items: impl Iterator<Item = &'a str>, n: usize) -> Vec<(&'a str, usize)> {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for item in items {
        *counts.entry(item).or_default() += 1;
    }
    let mut counts: Vec<_> = counts.into_iter().collect();
    counts.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    counts.truncate(n);
    counts
}

fn summary(actor: &str, messages: &[MessageBackend], took: Duration) -> MessageBackend {
    let n = messages.len();
    let who = match actor {
        "" => String::new(),
        NOT_WATCHING => format!(" {NOT_WATCHING}"),
        actor => format!(" by {actor}"),
    };
    let mut body = format!(
        "{n} changes to watched files{who} in {} s (a software update?):\n",
        took.as_secs().max(1)
    );
    let kinds = top(messages.iter().map(|m| m.title.as_str()), usize::MAX);
    for (title, count) in kinds {
        body += &format!("- {title}: {count}\n");
    }
    body += "Where:\n";
    let dirs = top(
        messages.iter().map(|m| {
            let path = subject(&m.body);
            path.rsplit_once('/')
                .map(|(dir, _)| if dir.is_empty() { "/" } else { dir })
                .unwrap_or(path)
        }),
        5,
    );
    let shown: usize = dirs.iter().map(|(_, count)| count).sum();
    for (dir, count) in dirs {
        body += &format!("- {dir}: {count}\n");
    }
    if shown < n {
        body += &format!("- elsewhere: {}\n", n - shown);
    }
    body += "First:\n";
    for m in messages.iter().take(BATCH_SINGLE) {
        body += &format!("- {}: {}\n", m.title, subject(&m.body));
    }
    body += "Each change is in snitch's log (journalctl -u snitch). If they are what you \
             expect, accept them: snitch --accept with the files or their directory.";
    MessageBackend::new_now("Many files changed".into(), body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(title: &str, body: &str) -> MessageBackend {
        MessageBackend::new_now(title.into(), body.into())
    }

    #[test]
    fn actors_and_subjects() {
        let replaced = "/usr/lib/libc.so.6 replaced by \"libc.so.6.dpkg-new\" (rename)\n\
                        by dpkg (pid 1234, uid 0)";
        assert_eq!(actor(replaced), "dpkg (pid 1234)");
        assert_eq!(subject(replaced), "/usr/lib/libc.so.6");
        let modified = "File was modified: /etc/issue\nlast written by sh (pid 7, uid 0)";
        assert_eq!(actor(modified), "sh (pid 7)");
        assert_eq!(subject(modified), "/etc/issue");
        let startup = "File was modified: /etc/issue\nlast written while snitch wasn't watching";
        assert_eq!(actor(startup), "while snitch wasn't watching");
        // inotify: paths only
        assert_eq!(actor("/etc/issue"), "");
        assert_eq!(subject("/etc/issue"), "/etc/issue");
        let link = "\"f1.dpkg-tmp\" now links to /usr/share/x/f1\nby dpkg (pid 9, uid 0)";
        assert_eq!(subject(link), "/usr/share/x/f1");
    }

    #[test]
    fn batches_per_process() {
        let t0 = Instant::now();
        let mut batches = Batches::default();
        for i in 0..100 {
            batches.add(
                message(
                    "File replaced",
                    &format!(
                        "/usr/lib/f{i} replaced by \"f{i}.new\" (rename)\nby dpkg (pid 9, uid 0)"
                    ),
                ),
                t0,
            );
        }
        batches.add(
            message(
                "Hash mismatch",
                "File was modified: /etc/shadow\nlast written by sh (pid 5, uid 0)",
            ),
            t0,
        );
        assert!(batches.take_due(t0).is_empty());
        let out = batches.take_due(t0 + BATCH_QUIET);
        assert_eq!(out.len(), 2);
        let summary = out
            .iter()
            .find(|m| m.title == "Many files changed")
            .unwrap();
        assert!(summary
            .body
            .starts_with("100 changes to watched files by dpkg (pid 9)"));
        assert!(summary.body.contains("- File replaced: 100\n"));
        assert!(summary.body.contains("- /usr/lib: 100\n"));
        assert!(summary.body.contains("- File replaced: /usr/lib/f0\n"));
        // The other process's change goes out on its own.
        assert!(out
            .iter()
            .any(|m| m.title == "Hash mismatch" && m.body.contains("/etc/shadow")));
        assert!(batches.next_due().is_none());
    }

    #[test]
    fn long_batches_go_out_after_batch_max() {
        let t0 = Instant::now();
        let mut batches = Batches::default();
        let mut t = t0;
        while t < t0 + BATCH_MAX {
            batches.add(message("File created", "/usr/x\nby dpkg (pid 9, uid 0)"), t);
            t += Duration::from_secs(1);
        }
        assert_eq!(batches.next_due(), Some(t0 + BATCH_MAX));
        assert_eq!(batches.take_due(t0 + BATCH_MAX).len(), 1);
    }

    #[test]
    fn held_batches_wait_for_release() {
        let t0 = Instant::now();
        let mut batches = Batches::default();
        batches.held.insert(NOT_WATCHING.into());
        for i in 0..20 {
            let body = format!("/usr/f{i}\n{NOT_WATCHING}");
            batches.add(
                message("File removed", &body),
                t0 + Duration::from_secs(10 * i),
            );
        }
        batches.add(message("File created", "/etc/x\nby sh (pid 3, uid 0)"), t0);
        assert_eq!(batches.next_due(), Some(t0 + BATCH_QUIET));
        let late = t0 + Duration::from_secs(1000);
        assert_eq!(batches.take_due(late).len(), 1);
        assert!(batches.take_due(late).is_empty());
        let out = batches.release(NOT_WATCHING);
        assert_eq!(out.len(), 1);
        assert!(out[0]
            .body
            .starts_with("20 changes to watched files while snitch wasn't watching"));
        assert!(batches.held.is_empty());
    }

    #[test]
    fn small_batches_go_out_as_they_are() {
        let t0 = Instant::now();
        let mut batches = Batches::default();
        for _ in 0..BATCH_SINGLE {
            batches.add(message("File created", "/etc/x\nby sh (pid 3, uid 0)"), t0);
        }
        let out = batches.take_all();
        assert_eq!(out.len(), BATCH_SINGLE);
        assert!(out.iter().all(|m| m.title == "File created"));
    }
}
