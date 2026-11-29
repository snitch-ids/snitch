use data_encoding::HEXUPPER;
use notify::{Event, EventKind, RecursiveMode, Watcher};
use ring::digest::{Context, SHA256};
use sled::Db;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use thiserror::Error;
use walkdir::WalkDir;

extern crate notify;
use crate::config::Config;
use crate::dispatcher::{MessageBackend, SnitchDispatcher};
use crate::persist::{open_database, upsert_hashes, PersistError};
use crate::style::get_progressbar;
use crate::verity::Verity;

/// calculate the hash of a file located at `path`.
pub async fn hash_file(path: &Path) -> std::io::Result<String> {
    hash_file_sync(path)
}

/// SHA-256 of the file at `path` (upper-case hex), for blocking threads.
pub fn hash_file_sync(path: &Path) -> std::io::Result<String> {
    let mut input = File::open(path)?;
    let mut context = Context::new(&SHA256);
    let mut buffer = [0; 8192];
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        context.update(&buffer[..count]);
    }
    Ok(HEXUPPER.encode(context.finish().as_ref()))
}

#[derive(Debug, Error)]
pub enum HashDBError {
    #[error(transparent)]
    Sled(#[from] sled::Error),
    #[error(transparent)]
    IO(#[from] std::io::Error),
    #[error(transparent)]
    Persist(#[from] PersistError),
}

/// Initialize the file hash database (replacing an existing one).
///
/// With `root`, hash the files below that directory as if it were `/`, for
/// building images: the database goes below `root` too, and its paths leave
/// `root` out. Without, files on dm-verity file systems are left out.
pub async fn init_hash_db(
    config: &Config,
    dispatcher: &SnitchDispatcher,
    root: Option<&Path>,
) -> Result<(), HashDBError> {
    let under_root = |path: &Path| -> PathBuf {
        match root {
            Some(root) => root.join(path.strip_prefix("/").unwrap_or(path)),
            None => path.to_owned(),
        }
    };
    let database_path = under_root(&config.database_path());
    if database_path.exists() {
        info!("database already found at: {database_path:?}. Deleting.");
        std::fs::remove_dir_all(&database_path)?;
    }
    let mut directories: Vec<PathBuf> = config
        .directories
        .iter()
        .map(|dir| under_root(Path::new(dir)))
        .filter(|dir| {
            let exists = dir.exists();
            if !exists {
                warn!("no such directory: {dir:?}. Ignoring.");
            }
            exists
        })
        .collect();
    let verity = match root {
        Some(_) => Verity::default(),
        None => detect_verity(&directories),
    };
    directories = verity.roots(&directories.iter().map(PathBuf::as_path).collect::<Vec<_>>());

    let db = open_database(&database_path)?;
    let progressbar = get_progressbar(directories.len() as u64, 1);
    for directory in &directories {
        progressbar.inc(1);
        progressbar.set_message(format!("{}", directory.display()));
        upsert_hash_tree(&db, dispatcher, directory, &database_path, root, &verity).await?;
    }
    progressbar.finish_with_message(format!(
        "{} files, database checksum: {}",
        db.len(),
        db.checksum()?
    ));

    Ok(())
}

/// Returns `true` if `entry` is either a symbolic link or a directory
fn is_symlink_or_directory(entry: &Path) -> bool {
    entry.is_dir() || entry.is_symlink()
}

/// dm-verity file systems below `dirs`, logged.
pub fn detect_verity<P: AsRef<Path>>(dirs: &[P]) -> Verity {
    let dirs: Vec<&Path> = dirs.iter().map(AsRef::as_ref).collect();
    let verity = Verity::detect(&dirs);
    for line in verity.describe() {
        info!("{line}: its files aren't hashed");
    }
    for line in &verity.ignored {
        warn!("{line}: its files are hashed");
    }
    if let Some(err) = &verity.error {
        warn!("dm-verity: {err}");
    }
    verity
}

/// Starts walking a `start_path`, hashes all files and stores the hashes together with the
/// path in a database `db`. The database's own directory and files on
/// dm-verity file systems are left out. With `root`, the stored paths leave
/// it out.
async fn upsert_hash_tree(
    db: &Db,
    dispatcher: &SnitchDispatcher,
    start_path: &Path,
    database_path: &Path,
    root: Option<&Path>,
    verity: &Verity,
) -> std::io::Result<()> {
    let walker = WalkDir::new(start_path).into_iter().filter_entry(|e| {
        !e.path().starts_with(database_path) && !e.metadata().is_ok_and(|md| verity.verified(&md))
    });

    for entry in walker {
        match entry {
            Err(err) => {
                warn!("{err}");
                continue;
            }
            Ok(value) => {
                let path = value.path();
                let key = match root.and_then(|root| path.strip_prefix(root).ok()) {
                    Some(relative) => Path::new("/").join(relative),
                    None => path.to_owned(),
                };
                process_path(db, dispatcher, path, &key).await
            }
        };
    }

    db.flush_async().await?;
    Ok(())
}

/// Whether an inotify event is a change. notify also watches opening and
/// closing files: every program start would report the libraries it loads.
fn is_change(event: &Event) -> bool {
    !matches!(event.kind, EventKind::Access(_))
}

async fn process_event(event: Event, dispatcher: &SnitchDispatcher) {
    debug!("processing event: {:?}", event);
    if !is_change(&event) {
        return;
    }
    let _ = dispatcher
        .dispatch(event.into())
        .await
        .inspect_err(|e| error!("failed to dispatch message: {:?}", e));
}

impl From<Event> for MessageBackend {
    fn from(event: Event) -> Self {
        let title = match event.kind {
            EventKind::Any => "unknown event",
            EventKind::Access(_) => "accessed",
            EventKind::Create(_) => "created",
            EventKind::Modify(_) => "modified",
            EventKind::Remove(_) => "removed",
            EventKind::Other => "other",
        };
        Self::new_now(
            title.to_string(),
            event
                .paths
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<String>>()
                .join("\n"),
        )
    }
}

/// Hash the file at `path` and store it as `key`.
async fn process_path(db: &Db, dispatcher: &SnitchDispatcher, path: &Path, key: &Path) {
    debug!("processing path: {}", path.display());
    if is_symlink_or_directory(path) {
        debug!("skipping symlink/directory: {:?}", path);
        return;
    }
    let hash = hash_file(path).await.unwrap_or_else(|err| {
        warn!("{err} on {:?}. Skipping.", path);
        format!("{:?}", err)
    });
    match upsert_hashes(db, key, &hash) {
        Ok(_) => {}
        Err(e) => {
            dispatcher
                .dispatch(e.into())
                .await
                .expect("failed to dispatch error");
        }
    };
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
    let health =
        crate::heartbeat::start(config, crate::heartbeat::Mode::Files, verity.mounts.clone());
    // Create a channel to receive the events.
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();

    // Create a watcher object, delivering raw events.
    // The notification back-end is selected based on the platform.
    let mut watcher = notify::recommended_watcher(move |res| {
        let _ = tx.send(res);
    })
    .unwrap();

    // Add a path to be watched. All files and directories at that path and
    // below will be monitored for changes.
    // Recursive: a verified file system mounted below a watched directory
    // (not the default directories) is watched too.
    for directory in verity.roots(&directories) {
        info!("adding watcher for {:?}", directory);
        watcher.watch(&directory, RecursiveMode::Recursive).unwrap();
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
        tokio::select! {
            res = rx.recv() => match res {
                None => break,
                Some(Err(err)) => error!("error while watching {:?}", err),
                Some(Ok(event)) => process_event(event, dispatcher).await,
            },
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
                let _ = send(crate::verity::ERROR_TITLE, error.body()).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use notify::event::{AccessKind, AccessMode, CreateKind, DataChange, ModifyKind, RemoveKind};

    #[test]
    fn opening_and_reading_isnt_a_change() {
        for kind in [
            AccessKind::Open(AccessMode::Any),
            AccessKind::Read,
            AccessKind::Close(AccessMode::Read),
            AccessKind::Close(AccessMode::Write),
        ] {
            assert!(!is_change(&Event::new(EventKind::Access(kind))));
        }
        for kind in [
            EventKind::Create(CreateKind::File),
            EventKind::Modify(ModifyKind::Data(DataChange::Any)),
            EventKind::Remove(RemoveKind::File),
        ] {
            assert!(is_change(&Event::new(kind)));
        }
    }
}
