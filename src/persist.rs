use crate::config::Config;
use crate::hashing;
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::from_utf8;
use thiserror::Error;

use crate::dispatcher::{MessageBackend, SnitchDispatcher};
use crate::style::get_progressbar;
use sled::{self, Db};
use tokio::sync::broadcast::error::SendError;

#[allow(clippy::enum_variant_names)]
#[derive(Error, Debug)]
pub enum PersistError {
    #[error(transparent)]
    SledError(#[from] sled::Error),
    #[error(transparent)]
    Utf8Error(#[from] std::str::Utf8Error),
    #[error(transparent)]
    SendError(#[from] SendError<String>),
}

pub struct HashMismatch {
    pub file_path: String,
}

impl fmt::Display for HashMismatch {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "File was modified: {}", self.file_path)
    }
}

impl fmt::Debug for HashMismatch {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "File was modified: {}", self.file_path)
    }
}

impl From<HashMismatch> for MessageBackend {
    fn from(value: HashMismatch) -> Self {
        MessageBackend::new_now(
            "Hash mismatch".to_string(),
            format!("File was modified: {}", value.file_path),
        )
    }
}

pub fn open_database(path: &PathBuf) -> Result<Db, PersistError> {
    let db_config = sled::Config::default()
        .path(path)
        .cache_capacity(10_000_000)
        .flush_every_ms(Some(10000000));

    let db = db_config.open().inspect_err(|_| {
        println!("Cannot open {:?}", path);
    })?;

    Ok(db)
}

pub fn upsert_hashes(db: &sled::Db, fp: &Path, file_hash: &str) -> Result<(), HashMismatch> {
    debug!("upserting hash for {:?}", fp);
    let file_path = fp.to_str().unwrap();
    if let Some(v) = db
        .insert(file_path, file_hash)
        .expect("something went wrong persisting the hash")
    {
        if v != file_hash {
            debug!("hash mismatch on: {file_path}");
            return Err(HashMismatch {
                file_path: file_path.to_string(),
            });
        }
    }
    Ok(())
}

pub async fn validate_hashes(
    config: &Config,
    dispatcher: &SnitchDispatcher,
) -> Result<(), PersistError> {
    let db = open_database(&config.database_path())?;
    let progressbar = get_progressbar(db.len() as u64, 10);
    // Files on dm-verity can't change: not hashed again.
    let verity = crate::hashing::detect_verity(&config.directories());
    let mut verified = 0;

    for key in db.iter() {
        progressbar.inc(1);
        let vec = key?;
        let vec_str = from_utf8(&vec.0)?;
        let former_hash = from_utf8(&vec.1)?;

        let fp = Path::new(&vec_str);
        if verity.verified_path(fp) {
            verified += 1;
            continue;
        }
        if !fp.exists() {
            let message = MessageBackend::new_now(
                "File/directory removed".to_string(),
                fp.to_str().unwrap().to_string(),
            );
            dispatcher.dispatch(message).await?;
            continue;
        }

        match validate_hash(fp, former_hash).await {
            Ok(_) => {}
            Err(e) => {
                warn!("{:?}", e);
                dispatcher.dispatch(e.into()).await?;
            }
        }
    }
    progressbar.finish_with_message("done");
    if verified > 0 {
        info!("{verified} files on dm-verity not hashed");
    }
    info!("database checksum: {}", db.checksum()?);

    Ok(())
}

/// Store the current hashes of `paths` in the database; forget the ones that
/// don't exist.
pub async fn accept_files(config: &Config, paths: &[String]) -> eyre::Result<()> {
    let db = open_database(&config.database_path())?;
    let mut verity = None;
    for path in paths {
        if !Path::new(path).is_absolute() {
            eyre::bail!("{path}: needs an absolute path");
        }
        if Path::new(path).is_dir() {
            let verity =
                verity.get_or_insert_with(|| hashing::detect_verity(&config.directories()));
            accept_directory(&db, config, verity, Path::new(path)).await?;
            continue;
        }
        match hashing::hash_file(Path::new(path)).await {
            Ok(hash) => {
                db.insert(path.as_str(), hash.as_str())?;
                info!("{path}: accepted");
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                db.remove(path.as_str())?;
                let gone = forget_below(&db, Path::new(path))?;
                match gone {
                    0 => info!("{path}: doesn't exist, removed from the database"),
                    n => info!(
                        "{path}: doesn't exist, removed from the database with {n} files below it"
                    ),
                }
            }
            Err(err) => warn!("{path}: {err}, not accepted"),
        }
    }
    db.flush()?;
    Ok(())
}

/// Accept every file below `dir` (new ones too) and forget the ones that are
/// gone: after a software update, for example. Files on dm-verity and
/// snitch's own database are left out, as with --init.
async fn accept_directory(
    db: &Db,
    config: &Config,
    verity: &crate::verity::Verity,
    dir: &Path,
) -> eyre::Result<()> {
    let database_path = config.database_path();
    let walker = walkdir::WalkDir::new(dir).into_iter().filter_entry(|e| {
        !e.path().starts_with(&database_path) && !e.metadata().is_ok_and(|md| verity.verified(&md))
    });
    let mut accepted = 0;
    for entry in walker {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) => {
                warn!("{err}");
                continue;
            }
        };
        if !entry.file_type().is_file() {
            continue;
        }
        let Some(path) = entry.path().to_str() else {
            continue;
        };
        match hashing::hash_file(entry.path()).await {
            Ok(hash) => {
                db.insert(path, hash.as_str())?;
                accepted += 1;
            }
            Err(err) => warn!("{path}: {err}, not accepted"),
        }
    }
    let gone = forget_below(db, dir)?;
    info!(
        "{}: {accepted} files accepted, {gone} that are gone removed from the database",
        dir.display()
    );
    Ok(())
}

/// Remove the database entries below `dir` whose files don't exist.
fn forget_below(db: &Db, dir: &Path) -> eyre::Result<usize> {
    let prefix = format!("{}/", dir.to_string_lossy().trim_end_matches('/'));
    let gone: Vec<sled::IVec> = db
        .scan_prefix(prefix.as_bytes())
        .keys()
        .filter_map(|key| key.ok())
        .filter(|key| from_utf8(key).is_ok_and(|path| !Path::new(path).exists()))
        .collect();
    for key in &gone {
        db.remove(key)?;
    }
    Ok(gone.len())
}

async fn validate_hash(fp: &Path, former_hash: &str) -> Result<(), HashMismatch> {
    if !fp.exists() {
        warn!("the file does not exist anymore! {:?}", fp)
    }
    let hash = hashing::hash_file(fp).await.unwrap_or_else(|err| {
        warn!("{err} on {:?}. Skipping.", fp);
        format!("{:?}", err)
    });

    if hash != former_hash {
        return Err(HashMismatch {
            file_path: String::from(fp.to_str().unwrap()),
        });
    }

    Ok(())
}
