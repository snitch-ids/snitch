//! `snitch --watch-files`: watching with inotify, where snitch can't use BPF
//! LSM programs (other architectures, kernels without BPF LSM), and with the
//! platform's file events on macOS and Windows.
//!
//! notify watches every directory below the configured ones. The changes
//! are reported with the titles of the BPF mode, but without the process:
//! - files created, removed, renamed or replaced (also moved into or out of
//!   the watched directories)
//! - "Hash mismatch": a file from the hash database was written, and its
//!   content differs from the database (once per distinct content)
//! - "Permissions changed", "Owner changed" (Unix)
//!
//! Like in the BPF mode, writes to files that aren't in the database aren't
//! reported (their creation is). At every start, the startup check compares
//! the files with the database.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use notify::event::{AccessKind, AccessMode, ModifyKind, RenameMode};
use notify::{Event, EventKind, RecursiveMode, Watcher};
use tokio::sync::mpsc;
use walkdir::WalkDir;

use crate::baseline::{check_baseline, read_baseline, Found};
use crate::config::Config;
use crate::dispatcher::{MessageBackend, SnitchDispatcher, NOT_WATCHING};
use crate::hashing::{detect_verity, hash_file_sync};
use crate::heartbeat::{self, Mode};
use crate::verity::Verity;

/// Hash a written file again this long after the write, in case the writer
/// keeps it open (or the platform doesn't report closing it).
const WRITE_RECHECK: Duration = Duration::from_secs(5);
/// The two names of a rename arrive as separate events: report the rename
/// this much later, when both have arrived.
const RENAME_PAIRING: Duration = Duration::from_secs(1);

/// A message: title and body.
type Report = (&'static str, String);

enum Later {
    /// Hash the file and compare with the database.
    Hash(PathBuf),
    /// Report the rename with this tracker (inotify's cookie).
    Rename(usize),
    /// What the startup check found.
    Found(Found),
}

/// The names of one rename, as far as they are in the watched directories.
#[derive(Default)]
struct Rename {
    from: Option<PathBuf>,
    to: Option<PathBuf>,
}

/// Permissions and owner of a file.
#[cfg(unix)]
#[derive(Clone, Copy, PartialEq, Debug)]
struct Attrs {
    mode: u32,
    uid: u32,
    gid: u32,
}

#[cfg(unix)]
impl Attrs {
    fn of(md: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            mode: md.mode() & 0o7777,
            uid: md.uid(),
            gid: md.gid(),
        }
    }
}

/// Turns file events into messages.
struct Files {
    /// Path and hash of each file in the database.
    baseline: HashMap<PathBuf, String>,
    /// The database's own directory: its writes aren't changes.
    database: PathBuf,
    /// The configured directories.
    roots: Vec<PathBuf>,
    /// Last mismatching hash reported per file, to report each change once.
    reported: HashMap<PathBuf, String>,
    /// Files reported removed (or missing at the start), to report each
    /// removal once.
    removed: HashSet<PathBuf>,
    /// Files with a hash check scheduled.
    pending: HashSet<PathBuf>,
    /// Renames by tracker, until both names are there.
    renames: HashMap<usize, Rename>,
    /// Permissions and owner of the paths that existed when snitch started,
    /// as it last saw them. Paths created later aren't in it: their creation
    /// is reported, and programs often set the mode right after (`sed -i`,
    /// package managers).
    #[cfg(unix)]
    attrs: HashMap<PathBuf, Attrs>,
    /// What to do later, and when.
    scheduled: Vec<(Duration, Later)>,
}

impl Files {
    fn new(baseline: HashMap<PathBuf, String>, database: PathBuf, roots: Vec<PathBuf>) -> Self {
        Self {
            baseline,
            database,
            roots,
            reported: HashMap::new(),
            removed: HashSet::new(),
            pending: HashSet::new(),
            renames: HashMap::new(),
            #[cfg(unix)]
            attrs: HashMap::new(),
            scheduled: Vec::new(),
        }
    }

    /// Remember permissions and owner of everything below `directories`.
    /// Returns the files on dm-verity: they can't change, so the startup
    /// check leaves them out.
    fn look(&mut self, directories: &[&Path], verity: &Verity) -> HashSet<PathBuf> {
        let mut verified = HashSet::new();
        let database = self.database.clone();
        for dir in directories {
            let walker = WalkDir::new(dir)
                .into_iter()
                .filter_entry(|e| !e.path().starts_with(&database));
            for entry in walker.flatten() {
                let Ok(md) = entry.metadata() else { continue };
                if verity.verified(&md) {
                    if md.is_file() {
                        verified.insert(entry.into_path());
                    }
                    continue;
                }
                #[cfg(unix)]
                self.attrs.insert(entry.into_path(), Attrs::of(&md));
            }
        }
        verified
    }

    fn handle(&mut self, event: Event) -> Vec<Report> {
        debug!("processing event: {event:?}");
        let mut out = Vec::new();
        if event.need_rescan() {
            out.push((
                "File events lost",
                "The file event queue overflowed. Changes may have gone unnoticed; run \
                 snitch --scan."
                    .into(),
            ));
        }
        let Some(path) = event.paths.first().cloned() else {
            return out;
        };
        if path.starts_with(&self.database) {
            return out;
        }
        match event.kind {
            EventKind::Access(AccessKind::Close(AccessMode::Write)) => {
                self.check_hash(&path, false, &mut out)
            }
            // Opening and reading files isn't a change.
            EventKind::Access(_) => {}
            EventKind::Create(_) => {
                self.removed.remove(&path);
                out.push(("File created", path.display().to_string()));
            }
            EventKind::Remove(_) => {
                self.forget(&path);
                // A watched directory's removal arrives twice (from its
                // parent and from itself).
                if self.removed.insert(path.clone()) {
                    out.push(("File removed", path.display().to_string()));
                }
            }
            EventKind::Modify(ModifyKind::Name(mode)) => {
                self.rename_event(mode, path, event.tracker(), &mut out)
            }
            EventKind::Modify(ModifyKind::Metadata(_)) => self.attributes(&path, &mut out),
            EventKind::Modify(_) => {
                if self.baseline.contains_key(&path) && self.pending.insert(path.clone()) {
                    self.scheduled.push((WRITE_RECHECK, Later::Hash(path)));
                }
            }
            EventKind::Any | EventKind::Other => {}
        }
        out
    }

    fn handle_later(&mut self, later: Later) -> Vec<Report> {
        let mut out = Vec::new();
        match later {
            Later::Hash(path) => {
                self.pending.remove(&path);
                self.check_hash(&path, false, &mut out);
            }
            Later::Rename(tracker) => {
                if let Some(rename) = self.renames.remove(&tracker) {
                    self.renamed(rename, &mut out);
                }
            }
            Later::Found(Found::Changed(path)) => self.check_hash(&path, true, &mut out),
            Later::Found(Found::Missing(path)) => {
                if self.removed.insert(path.clone()) {
                    out.push((
                        "File removed",
                        format!("{}\n{NOT_WATCHING}", path.display()),
                    ));
                }
            }
            Later::Found(Found::Done) => {}
        }
        out
    }

    /// Report the file if its content differs from the database (once per
    /// distinct content).
    fn check_hash(&mut self, path: &Path, at_start: bool, out: &mut Vec<Report>) {
        let Some(expected) = self.baseline.get(path) else {
            return;
        };
        let hash = match hash_file_sync(path) {
            Ok(hash) => hash,
            // Removal and renames are reported by their own events.
            Err(err) => {
                debug!("hashing {}: {err}", path.display());
                return;
            }
        };
        if &hash == expected {
            debug!("{} unchanged", path.display());
            self.reported.remove(path);
            return;
        }
        if self.reported.get(path) == Some(&hash) {
            return;
        }
        self.reported.insert(path.to_owned(), hash);
        let mut body = format!("File was modified: {}", path.display());
        if at_start {
            body += &format!("\nlast written {NOT_WATCHING}");
        }
        out.push(("Hash mismatch", body));
    }

    /// One name of a rename. With inotify, both names arrive with the same
    /// tracker, unless the file came from or went to a directory that isn't
    /// watched.
    fn rename_event(
        &mut self,
        mode: RenameMode,
        path: PathBuf,
        tracker: Option<usize>,
        out: &mut Vec<Report>,
    ) {
        let Some(tracker) = tracker else {
            // On Linux, a watched directory was moved (IN_MOVE_SELF): its
            // parent's events report that, except for the configured
            // directories. Other platforms don't pair the names.
            if cfg!(target_os = "linux") && !self.roots.contains(&path) {
                return;
            }
            let rename = match path.exists() {
                true => Rename {
                    from: None,
                    to: Some(path),
                },
                false => Rename {
                    from: Some(path),
                    to: None,
                },
            };
            self.renamed(rename, out);
            return;
        };
        let rename = self.renames.entry(tracker).or_default();
        match mode {
            RenameMode::From => rename.from = Some(path),
            RenameMode::To => rename.to = Some(path),
            // notify's event with both names: they also come one by one.
            _ => return,
        }
        self.scheduled
            .push((RENAME_PAIRING, Later::Rename(tracker)));
    }

    fn renamed(&mut self, rename: Rename, out: &mut Vec<Report>) {
        if let Some(from) = &rename.from {
            self.forget(from);
            self.removed.insert(from.clone());
        }
        let Some(to) = &rename.to else {
            if let Some(from) = &rename.from {
                out.push((
                    "File renamed",
                    format!("{}\nrenamed or moved away", from.display()),
                ));
            }
            return;
        };
        // Whether a file from the database was there.
        let replaced = self.baseline.contains_key(to) && !self.removed.contains(to);
        self.removed.remove(to);
        self.refresh(to);
        out.push(match (&rename.from, replaced) {
            (Some(from), true) => (
                "File replaced",
                format!(
                    "{} replaced by \"{}\" (rename)",
                    to.display(),
                    from.display()
                ),
            ),
            (Some(from), false) => (
                "File renamed",
                format!("{} renamed to \"{}\"", from.display(), to.display()),
            ),
            (None, true) => (
                "File replaced",
                format!("{}\nreplaced by a renamed or moved file", to.display()),
            ),
            (None, false) => (
                "File created",
                format!("{}\nrenamed or moved here", to.display()),
            ),
        });
        self.check_hash(to, false, out);
    }

    /// Report changed permissions or owner. Attribute events also come for
    /// other changes (the times: touch), so compare.
    #[cfg(unix)]
    fn attributes(&mut self, path: &Path, out: &mut Vec<Report>) {
        let Some(before) = self.attrs.get(path).copied() else {
            return;
        };
        let Ok(md) = std::fs::symlink_metadata(path) else {
            return;
        };
        let now = Attrs::of(&md);
        self.attrs.insert(path.to_owned(), now);
        out.extend(attribute_changes(path, before, now));
    }

    #[cfg(not(unix))]
    fn attributes(&mut self, _path: &Path, _out: &mut Vec<Report>) {}

    /// The permissions and owner of a path that was replaced (rename).
    fn refresh(&mut self, _path: &Path) {
        #[cfg(unix)]
        if let Some(attrs) = self.attrs.get_mut(_path) {
            if let Ok(md) = std::fs::symlink_metadata(_path) {
                *attrs = Attrs::of(&md);
            }
        }
    }

    fn forget(&mut self, _path: &Path) {
        #[cfg(unix)]
        self.attrs.remove(_path);
    }
}

#[cfg(unix)]
fn attribute_changes(path: &Path, before: Attrs, now: Attrs) -> Vec<Report> {
    let mut out = Vec::new();
    if now.mode != before.mode {
        out.push((
            "Permissions changed",
            format!(
                "{}\nmode {:04o} (was {:04o})",
                path.display(),
                now.mode,
                before.mode
            ),
        ));
    }
    if (now.uid, now.gid) != (before.uid, before.gid) {
        out.push((
            "Owner changed",
            format!(
                "{}\nowner {}:{} (was {}:{})",
                path.display(),
                now.uid,
                now.gid,
                before.uid,
                before.gid
            ),
        ));
    }
    out
}

/// Tell systemd that the service is up (`Type=notify`): one datagram to
/// `$NOTIFY_SOCKET`.
fn notify_ready() {
    #[cfg(target_os = "linux")]
    {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::{SocketAddr, UnixDatagram};
        let Some(socket) = std::env::var_os("NOTIFY_SOCKET") else {
            return;
        };
        let bytes = socket.as_encoded_bytes();
        let addr = match bytes.strip_prefix(b"@") {
            Some(name) => SocketAddr::from_abstract_name(name),
            None => SocketAddr::from_pathname(Path::new(&socket)),
        };
        let sent = addr.and_then(|addr| UnixDatagram::unbound()?.send_to_addr(b"READY=1", &addr));
        if let Err(err) = sent {
            warn!("telling systemd that snitch is ready: {err}");
        }
    }
}

pub async fn watch_files(config: &Config, dispatcher: &SnitchDispatcher) {
    let directories = config.directories();
    let verity = detect_verity(&directories);
    let health = heartbeat::start(config, Mode::Files, verity.mounts.clone());
    let baseline = read_baseline(config).unwrap_or_else(|err| {
        warn!("can't read the hash database: {err}");
        HashMap::new()
    });
    if baseline.is_empty() {
        warn!(
            "the hash database is empty: written files aren't reported, only created, removed \
             and renamed ones. Run snitch --init."
        );
    }
    let mut files = Files::new(
        baseline,
        config.database_path(),
        directories.iter().map(|d| d.to_path_buf()).collect(),
    );
    let verified = files.look(&directories, &verity);

    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut watcher = notify::recommended_watcher(move |res| {
        let _ = tx.send(res);
    })
    .unwrap();
    // Recursive: a verified file system mounted below a watched directory
    // (not the default directories) is watched too.
    for directory in verity.roots(&directories) {
        info!("adding watcher for {:?}", directory);
        watcher.watch(&directory, RecursiveMode::Recursive).unwrap();
    }

    let (later_tx, mut later_rx) = mpsc::unbounded_channel();
    if !files.baseline.is_empty() {
        // What the check finds goes out in one batch, when it's done.
        dispatcher.hold(NOT_WATCHING);
        let later = later_tx.clone();
        check_baseline(
            files
                .baseline
                .iter()
                .filter(|(p, _)| !verified.contains(*p))
                .map(|(p, h)| (p.clone(), h.clone()))
                .collect(),
            move |found| {
                let _ = later.send(Later::Found(found));
            },
        );
    }
    notify_ready();

    let send = |title: &str, body: String| {
        dispatcher.dispatch(MessageBackend::new_now(title.to_string(), body))
    };
    for body in verity.corrupted_since_boot() {
        let _ = send(crate::verity::ERROR_TITLE, body).await;
    }
    let mut verity_errors = verity.watch_errors();
    loop {
        let reports = tokio::select! {
            res = rx.recv() => match res {
                None => break,
                Some(Err(err)) => {
                    error!("error while watching {:?}", err);
                    Vec::new()
                }
                Some(Ok(event)) => files.handle(event),
            },
            Some(later) = later_rx.recv() => {
                if matches!(later, Later::Found(Found::Done)) {
                    dispatcher.release(NOT_WATCHING);
                }
                files.handle_later(later)
            }
            Some(error) = async {
                match verity_errors.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                for m in health.lock().unwrap().verity.iter_mut() {
                    if m.mount == error.mount {
                        m.corrupted = true;
                    }
                }
                vec![(crate::verity::ERROR_TITLE, error.body())]
            }
        };
        for (delay, later) in files.scheduled.drain(..) {
            let tx = later_tx.clone();
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let _ = tx.send(later);
            });
        }
        for (title, body) in reports {
            if let Err(err) = send(title, body).await {
                error!("failed to dispatch message: {err:?}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hashing::hash_file_sync;
    use notify::event::{CreateKind, DataChange, MetadataKind, RemoveKind};

    /// A fresh directory for one test, removed at its end.
    struct Scratch(PathBuf);

    impl std::ops::Deref for Scratch {
        type Target = Path;
        fn deref(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn scratch(name: &str) -> Scratch {
        let dir =
            std::env::temp_dir().join(format!("snitch-inotify-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }

    /// `Files` with a database of `in_db` (as they are now) below `dir`.
    fn files(dir: &Path, in_db: &[&Path]) -> Files {
        let baseline = in_db
            .iter()
            .map(|p| (p.to_path_buf(), hash_file_sync(p).unwrap()))
            .collect();
        let mut files = Files::new(baseline, dir.join("db"), vec![dir.to_owned()]);
        files.look(&[dir], &Verity::default());
        files
    }

    fn event(kind: EventKind, path: &Path) -> Event {
        Event::new(kind).add_path(path.to_owned())
    }

    fn close_write(path: &Path) -> Event {
        event(
            EventKind::Access(AccessKind::Close(AccessMode::Write)),
            path,
        )
    }

    fn rename(mode: RenameMode, path: &Path, tracker: usize) -> Event {
        event(EventKind::Modify(ModifyKind::Name(mode)), path).set_tracker(tracker)
    }

    fn titles(reports: &[Report]) -> Vec<&str> {
        reports.iter().map(|r| r.0).collect()
    }

    /// Run what was scheduled (as if the time had passed).
    fn run_scheduled(files: &mut Files) -> Vec<Report> {
        let scheduled: Vec<_> = files.scheduled.drain(..).collect();
        scheduled
            .into_iter()
            .flat_map(|(_, later)| files.handle_later(later))
            .collect()
    }

    #[test]
    fn opening_and_reading_isnt_a_change() {
        let dir = scratch("read");
        let f = dir.join("f");
        std::fs::write(&f, "one").unwrap();
        let mut files = files(&dir, &[&f]);
        for kind in [
            AccessKind::Open(AccessMode::Any),
            AccessKind::Read,
            AccessKind::Close(AccessMode::Read),
        ] {
            assert!(files.handle(event(EventKind::Access(kind), &f)).is_empty());
        }
        assert!(files.scheduled.is_empty());
    }

    #[test]
    fn written_files_are_compared_with_the_database() {
        let dir = scratch("write");
        let f = dir.join("f");
        std::fs::write(&f, "one").unwrap();
        let mut files = files(&dir, &[&f]);

        // Written with the same content: nothing.
        assert!(files.handle(close_write(&f)).is_empty());

        std::fs::write(&f, "two").unwrap();
        let out = files.handle(close_write(&f));
        assert_eq!(titles(&out), ["Hash mismatch"]);
        assert_eq!(out[0].1, format!("File was modified: {}", f.display()));
        // The same content again: reported once.
        assert!(files.handle(close_write(&f)).is_empty());

        // Back to the database's content, then changed again.
        std::fs::write(&f, "one").unwrap();
        assert!(files.handle(close_write(&f)).is_empty());
        std::fs::write(&f, "two").unwrap();
        assert_eq!(titles(&files.handle(close_write(&f))), ["Hash mismatch"]);
    }

    #[test]
    fn writes_without_closing_are_checked_later() {
        let dir = scratch("modify");
        let f = dir.join("f");
        std::fs::write(&f, "one").unwrap();
        let mut files = files(&dir, &[&f]);
        std::fs::write(&f, "two").unwrap();
        let modify = EventKind::Modify(ModifyKind::Data(DataChange::Any));
        assert!(files.handle(event(modify, &f)).is_empty());
        assert!(files.handle(event(modify, &f)).is_empty());
        // One check for both writes.
        assert_eq!(files.scheduled.len(), 1);
        assert_eq!(titles(&run_scheduled(&mut files)), ["Hash mismatch"]);
    }

    #[test]
    fn files_outside_the_database() {
        let dir = scratch("other");
        let f = dir.join("new");
        let mut files = files(&dir, &[]);
        std::fs::write(&f, "x").unwrap();
        let out = files.handle(event(EventKind::Create(CreateKind::File), &f));
        assert_eq!(titles(&out), ["File created"]);
        // Writing to it isn't reported.
        assert!(files.handle(close_write(&f)).is_empty());
        let modify = EventKind::Modify(ModifyKind::Data(DataChange::Any));
        assert!(files.handle(event(modify, &f)).is_empty());
        assert!(files.scheduled.is_empty());

        std::fs::remove_file(&f).unwrap();
        let remove = EventKind::Remove(RemoveKind::File);
        assert_eq!(titles(&files.handle(event(remove, &f))), ["File removed"]);
        // A second event for the same removal (IN_DELETE_SELF).
        assert!(files.handle(event(remove, &f)).is_empty());
    }

    #[test]
    fn the_database_itself_isnt_watched() {
        let dir = scratch("db");
        let mut files = files(&dir, &[]);
        let f = dir.join("db").join("conf");
        let out = files.handle(event(EventKind::Create(CreateKind::File), &f));
        assert!(out.is_empty());
    }

    #[test]
    fn renames_are_paired() {
        let dir = scratch("rename");
        let (a, b) = (dir.join("a"), dir.join("b"));
        std::fs::write(&a, "a").unwrap();
        let mut files = files(&dir, &[&a]);
        std::fs::rename(&a, &b).unwrap();
        assert!(files.handle(rename(RenameMode::From, &a, 7)).is_empty());
        assert!(files.handle(rename(RenameMode::To, &b, 7)).is_empty());
        assert!(files.handle(rename(RenameMode::Both, &a, 7)).is_empty());
        let out = run_scheduled(&mut files);
        assert_eq!(titles(&out), ["File renamed"]);
        assert_eq!(
            out[0].1,
            format!("{} renamed to \"{}\"", a.display(), b.display())
        );
    }

    #[test]
    fn renames_over_files_from_the_database() {
        let dir = scratch("replace");
        let (f, tmp) = (dir.join("f"), dir.join("f.tmp"));
        std::fs::write(&f, "one").unwrap();
        let mut files = files(&dir, &[&f]);
        // sed -i, an editor's or a package manager's update.
        std::fs::write(&tmp, "two").unwrap();
        std::fs::rename(&tmp, &f).unwrap();
        files.handle(rename(RenameMode::From, &tmp, 8));
        files.handle(rename(RenameMode::To, &f, 8));
        let out = run_scheduled(&mut files);
        assert_eq!(titles(&out), ["File replaced", "Hash mismatch"]);
        assert_eq!(
            out[0].1,
            format!("{} replaced by \"{}\" (rename)", f.display(), tmp.display())
        );
    }

    #[test]
    fn moves_into_and_out_of_the_watched_directories() {
        let dir = scratch("move");
        let (f, g) = (dir.join("f"), dir.join("g"));
        std::fs::write(&f, "one").unwrap();
        let mut files = files(&dir, &[&f]);

        std::fs::remove_file(&f).unwrap();
        files.handle(rename(RenameMode::From, &f, 1));
        let out = run_scheduled(&mut files);
        assert_eq!(titles(&out), ["File renamed"]);
        assert!(out[0].1.ends_with("renamed or moved away"));

        // Back with other content: not "replaced", the file was gone.
        std::fs::write(&f, "two").unwrap();
        files.handle(rename(RenameMode::To, &f, 2));
        assert_eq!(
            titles(&run_scheduled(&mut files)),
            ["File created", "Hash mismatch"]
        );

        std::fs::write(&g, "g").unwrap();
        files.handle(rename(RenameMode::To, &g, 3));
        let out = run_scheduled(&mut files);
        assert_eq!(
            out,
            [(
                "File created",
                format!("{}\nrenamed or moved here", g.display())
            )]
        );
    }

    #[test]
    fn what_the_startup_check_found() {
        let dir = scratch("startup");
        let (f, gone, removed) = (dir.join("f"), dir.join("gone"), dir.join("removed"));
        for p in [&f, &gone, &removed] {
            std::fs::write(p, "one").unwrap();
        }
        let mut files = files(&dir, &[&f, &gone, &removed]);
        std::fs::write(&f, "two").unwrap();
        std::fs::remove_file(&gone).unwrap();
        std::fs::remove_file(&removed).unwrap();
        // Removed while the check runs: reported once.
        let remove = EventKind::Remove(RemoveKind::File);
        assert_eq!(
            titles(&files.handle(event(remove, &removed))),
            ["File removed"]
        );

        let mut out = Vec::new();
        for found in [
            Found::Changed(f.clone()),
            Found::Missing(gone.clone()),
            Found::Missing(removed.clone()),
            Found::Done,
        ] {
            out.extend(files.handle_later(Later::Found(found)));
        }
        assert_eq!(
            out,
            [
                (
                    "Hash mismatch",
                    format!(
                        "File was modified: {}\nlast written {NOT_WATCHING}",
                        f.display()
                    )
                ),
                (
                    "File removed",
                    format!("{}\n{NOT_WATCHING}", gone.display())
                ),
            ]
        );
        // The live write that follows: already reported.
        assert!(files.handle(close_write(&f)).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("chmod");
        let f = dir.join("f");
        std::fs::write(&f, "one").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        let mut files = files(&dir, &[&f]);
        let attrib = EventKind::Modify(ModifyKind::Metadata(MetadataKind::Any));
        // touch: only the times changed.
        assert!(files.handle(event(attrib, &f)).is_empty());
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o4755)).unwrap();
        let out = files.handle(event(attrib, &f));
        assert_eq!(
            out,
            [(
                "Permissions changed",
                format!("{}\nmode 4755 (was 0644)", f.display())
            )]
        );
        assert!(files.handle(event(attrib, &f)).is_empty());

        // A new file whose mode is set right after (sed -i's temporary
        // file): its creation is reported, not the mode.
        let new = dir.join("new");
        std::fs::write(&new, "x").unwrap();
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o600)).unwrap();
        let out = files.handle(event(EventKind::Create(CreateKind::File), &new));
        assert_eq!(titles(&out), ["File created"]);
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(files.handle(event(attrib, &new)).is_empty());

        // Replaced (rename) by a file with other permissions: compared
        // with the replacement from then on.
        std::fs::rename(&new, &f).unwrap();
        files.handle(rename(RenameMode::From, &new, 9));
        files.handle(rename(RenameMode::To, &f, 9));
        run_scheduled(&mut files);
        assert!(files.handle(event(attrib, &f)).is_empty());
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(
            titles(&files.handle(event(attrib, &f))),
            ["Permissions changed"]
        );
    }

    #[cfg(unix)]
    #[test]
    fn owner() {
        let f = Path::new("/etc/shadow");
        let before = Attrs {
            mode: 0o640,
            uid: 0,
            gid: 42,
        };
        let now = Attrs {
            uid: 1000,
            ..before
        };
        assert_eq!(
            attribute_changes(f, before, now),
            [(
                "Owner changed",
                "/etc/shadow\nowner 1000:42 (was 0:42)".into()
            )]
        );
        assert!(attribute_changes(f, before, before).is_empty());
    }
}
