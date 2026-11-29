//! The hash database as both watch modes use it: its hashes, and the
//! startup check.

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Instant;

use eyre::Result;

use crate::config::Config;
use crate::hashing::hash_file_sync;
use crate::persist::open_database;

/// Path and hash of every file in the hash database.
pub(crate) fn read_baseline(config: &Config) -> Result<HashMap<PathBuf, String>> {
    let db = open_database(&config.database_path())?;
    let mut files = HashMap::new();
    for item in db.iter() {
        let (path, hash) = item?;
        files.insert(
            PathBuf::from(std::str::from_utf8(&path)?),
            std::str::from_utf8(&hash)?.to_owned(),
        );
    }
    Ok(files)
}

/// What the startup check finds.
pub(crate) enum Found {
    /// The file's content differs from the database.
    Changed(PathBuf),
    /// The file doesn't exist.
    Missing(PathBuf),
    /// The check is done.
    Done,
}

/// The startup check: hash every file of `baseline` (path, hash from the
/// database) in a blocking thread, and tell `found` about the ones that
/// differ or are gone, then that it's done.
pub(crate) fn check_baseline(
    baseline: Vec<(PathBuf, String)>,
    found: impl Fn(Found) + Send + 'static,
) {
    tokio::task::spawn_blocking(move || {
        let start = Instant::now();
        let (mut changed, mut missing) = (0, 0);
        let total = baseline.len();
        for (path, expected) in baseline {
            match hash_file_sync(&path) {
                Ok(hash) if hash == expected => {}
                Ok(_) => {
                    changed += 1;
                    found(Found::Changed(path));
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    missing += 1;
                    found(Found::Missing(path));
                }
                Err(err) => debug!("startup check: {}: {err}", path.display()),
            }
        }
        info!(
            "startup check: {total} files hashed in {:.1} s, {changed} changed, {missing} missing",
            start.elapsed().as_secs_f64()
        );
        found(Found::Done);
    });
}
