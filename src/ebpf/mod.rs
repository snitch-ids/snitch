//! `snitch --watch-ebpf`: file monitoring with BPF LSM programs (monitor
//! mode).
//!
//! The programs in `snitch-ebpf` run on the LSM hooks for writes,
//! truncation, unlink, rename, hard links, creation, chmod and chown. They
//! report operations on the files in the hash database and on entries of the
//! configured directories, identified by (device, inode). This module fills
//! their watch map and turns their events into messages. A file that was
//! opened for writing is hashed again when the writer closes it, and
//! reported if the hash differs from the database. Deleted inodes leave the
//! watch map when the kernel frees them, before their number can be reused.
//!
//! Two ways to get the programs:
//! - Pinned (meta-snitch): `snitch-ebpf-load` attached them from the
//!   initramfs, with self-protection, and pinned their maps. The daemon claims
//!   the maps; from then on nobody else can open them. It stores the map fds
//!   in systemd's fd store and gets them back from there after a restart.
//!   Refused tamper attempts are reported.
//! - Fallback (no pins): load and attach the monitoring programs here. They
//!   stay attached while this process runs.
//!
//! At every start, a background task hashes all files from the database and
//! reports the ones that changed or disappeared while snitch wasn't watching
//! (powered off, stopped, or before the first boot of an image whose
//! database was built with it).
//!
//! Beyond the files themselves: mounts over watched paths (and the
//! directories above them) and unmounts of watched file systems, and, with
//! `report_unknown_code`, programs and libraries from files that are neither
//! in the database nor on dm-verity.

mod selftest;

use std::collections::{BTreeSet, HashMap as StdHashMap, HashSet, VecDeque};
use std::os::fd::{AsFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use aya::maps::{Array, HashMap, Map, MapData, PerCpuArray, RingBuf};
use aya::Ebpf;
use eyre::{bail, ContextCompat, Result, WrapErr};
use snitch_ebpf_common::{
    Event, InodeKey, ABI_VERSION, CTL_ABI, CTL_CODE_REPORT, CTL_DAEMON_TGID, CTL_LOCKED, EV_CHMOD,
    EV_CHOWN, EV_CLOSE_WRITE, EV_CODE_EXEC, EV_CODE_MMAP, EV_CREATE, EV_INODE_FREED, EV_LINK,
    EV_MOUNT, EV_OPEN_WRITE, EV_RENAME_FROM, EV_RENAME_OVER, EV_TAMPER, EV_TRUNCATE, EV_UMOUNT,
    EV_UNLINK, STAT_DROPPED, STAT_READ_ERRORS, TAMPER_BPF_CMD, TAMPER_EXEC, TAMPER_EXEC_MMAP,
    TAMPER_EXE_WRITE, TAMPER_KILL, TAMPER_MAP_FD, TAMPER_MOVE_MOUNT, TAMPER_PIN_RENAME,
    TAMPER_PIN_UNLINK, TAMPER_PIVOT_ROOT, TAMPER_PTRACE, TAMPER_SYSCTL, TAMPER_UMOUNT, WATCH_DIR,
    WATCH_FILE, WATCH_MOUNT,
};
use snitch_ebpf_loader::{inode_key, LoadOptions, DAEMON_MAPS, PIN_DIR};
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc;
use walkdir::WalkDir;

use crate::config::Config;
use crate::dispatcher::{MessageBackend, SnitchDispatcher, NOT_WATCHING};
use crate::hashing::{hash_file, hash_file_sync};
use crate::heartbeat::{self, Mode, SharedHealth};
use crate::persist::open_database;

/// Hash a file again this long after it was opened for writing, in case the
/// writer keeps it open.
const OPEN_WRITE_RECHECK: Duration = Duration::from_secs(5);
/// LSM hooks run before the operation; look at the result this much later.
const AFTER_OPERATION: Duration = Duration::from_secs(1);
const STATS_INTERVAL: Duration = Duration::from_secs(30);
/// Report a repeated tamper attempt (same kind, detail and process name) at
/// most this often.
const TAMPER_REPEAT: Duration = Duration::from_secs(60);
/// Names of the map fds in systemd's fd store: prefix + map name.
const FDNAME_PREFIX: &str = "snitch-map-";
/// Look for the file of an unknown-code event in the process's mappings
/// this much later (exec and mmap are still under way when it arrives).
const CODE_LOOKUP: Duration = Duration::from_millis(300);
/// At most this many unknown-code messages per `CODE_WINDOW`; the rest are
/// logged and summed up.
const CODE_MESSAGES: usize = 10;
const CODE_WINDOW: Duration = Duration::from_secs(600);

/// Why `--watch` can't use BPF LSM programs here, or None if it can.
pub fn unavailable() -> Option<String> {
    if Path::new(PIN_DIR).join("map_CONTROL").exists() {
        return None;
    }
    if !Path::new("/sys/kernel/btf/vmlinux").exists() {
        return Some("the kernel has no BTF (CONFIG_DEBUG_INFO_BTF)".into());
    }
    match snitch_ebpf_loader::missing_lsm_hooks(false) {
        Ok(missing) if !missing.is_empty() => {
            return Some(format!(
                "the kernel lacks LSM hooks snitch needs: {}",
                missing.join(", ")
            ))
        }
        Err(err) => return Some(format!("{err:#}")),
        Ok(_) => {}
    }
    check_bpf_lsm_active().err().map(|err| err.to_string())
}

fn check_bpf_lsm_active() -> Result<()> {
    // securityfs may not be mounted; then attaching tells us.
    if let Ok(lsms) = std::fs::read_to_string("/sys/kernel/security/lsm") {
        if !lsms.trim().split(',').any(|l| l == "bpf") {
            bail!(
                "the BPF LSM is not active (active: {}). Add \"bpf\" to CONFIG_LSM or to the \
                 lsm= kernel parameter.",
                lsms.trim()
            );
        }
    }
    Ok(())
}

/// Path and hash of every file in the hash database.
fn read_baseline(config: &Config) -> Result<StdHashMap<PathBuf, String>> {
    let db = open_database(&config.database_path())?;
    let mut files = StdHashMap::new();
    for item in db.iter() {
        let (path, hash) = item?;
        files.insert(
            PathBuf::from(std::str::from_utf8(&path)?),
            std::str::from_utf8(&hash)?.to_owned(),
        );
    }
    Ok(files)
}

struct Watch {
    path: PathBuf,
    kind: u32,
}

enum Later {
    /// Hash the file and compare with the database.
    Hash { path: PathBuf, who: String },
    /// The path may point to another inode now: update the watch map.
    Resync(PathBuf),
    /// The startup check found the file missing.
    Missing(PathBuf),
    /// The startup check is done.
    CheckDone,
    /// Report code from outside the database and dm-verity.
    Code(Event),
    /// Report what is mounted over `path` (watched inode `key`) now.
    Mount {
        path: PathBuf,
        key: InodeKey,
        source: String,
        who: String,
    },
    /// Report the unmount if `path` isn't the watched inode `key` any more.
    Umount {
        path: PathBuf,
        key: InodeKey,
        who: String,
    },
}

/// Hash every file from the database in a blocking thread; send the ones
/// that differ (hashed again and reported by the monitor) or are gone.
fn check_baseline(baseline: Vec<(PathBuf, String)>, later: mpsc::UnboundedSender<Later>) {
    tokio::task::spawn_blocking(move || {
        let start = Instant::now();
        let (mut changed, mut missing) = (0, 0);
        let total = baseline.len();
        for (path, expected) in baseline {
            match hash_file_sync(&path) {
                Ok(hash) if hash == expected => {}
                Ok(_) => {
                    changed += 1;
                    let who = NOT_WATCHING.to_string();
                    let _ = later.send(Later::Hash { path, who });
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    missing += 1;
                    let _ = later.send(Later::Missing(path));
                }
                Err(err) => debug!("startup check: {}: {err}", path.display()),
            }
        }
        info!(
            "startup check: {total} files hashed in {:.1} s, {changed} changed, {missing} missing",
            start.elapsed().as_secs_f64()
        );
        let _ = later.send(Later::CheckDone);
    });
}

/// Inode keys as the BPF programs see them: the device of the inode's
/// super block (what `/proc/self/mountinfo` shows) and the inode number.
/// `st_dev` is usually that device, but not for files on overlayfs without
/// `xino` (a pseudo device per layer) or on btrfs subvolumes (one per
/// subvolume). Those devices aren't in the mount table; for them the key
/// takes the device of the mount the path is on.
pub(crate) struct Keys {
    mounts: Vec<crate::verity::Mount>,
    devs: HashSet<u64>,
    /// Overlay mounts with such files: without `xino`, files from different
    /// layers can have the same inode number, so their keys are the same.
    split: BTreeSet<PathBuf>,
}

impl Keys {
    pub(crate) fn new() -> Self {
        let mounts = crate::verity::mount_table().unwrap_or_default();
        let devs = mounts.iter().map(mount_dev).collect();
        Keys {
            mounts,
            devs,
            split: BTreeSet::new(),
        }
    }

    fn key(&mut self, path: &Path, md: &std::fs::Metadata) -> InodeKey {
        self.key_of(path, inode_key(md))
    }

    /// The BPF programs' key for `path`, whose `stat` gave `key`.
    fn key_of(&mut self, path: &Path, key: InodeKey) -> InodeKey {
        if self.devs.contains(&key.dev) {
            return key;
        }
        // The deepest mount point above the path; of several mounts there,
        // the last one.
        let Some(m) = self
            .mounts
            .iter()
            .filter(|m| path.starts_with(&m.mount_point))
            .max_by_key(|m| m.mount_point.components().count())
        else {
            return key;
        };
        if m.fs_type == "overlay" {
            self.split.insert(m.mount_point.clone());
        }
        InodeKey {
            dev: mount_dev(m),
            ino: key.ino,
        }
    }
}

fn mount_dev(m: &crate::verity::Mount) -> u64 {
    u64::from(m.major) << 20 | u64::from(m.minor)
}

fn split_overlay(mount: &Path) -> String {
    format!(
        "{}: overlayfs without xino: files from its layers can have the same inode \
         number, so snitch can miss changes there or report them for another file",
        mount.display()
    )
}

pub(crate) const SPLIT_OVERLAY_FIX: &str = "mount it with xino=on";

/// Overlay mounts in or above `dirs` that don't have unique inode numbers
/// (see [`Keys`]), from a look at up to 1000 entries of each.
pub(crate) fn split_overlays(dirs: &[&Path]) -> Vec<String> {
    let mut keys = Keys::new();
    let overlays: Vec<PathBuf> = keys
        .mounts
        .iter()
        .filter(|m| m.fs_type == "overlay")
        .map(|m| m.mount_point.clone())
        .collect();
    for overlay in &overlays {
        for dir in dirs {
            let start = match (overlay.starts_with(dir), dir.starts_with(overlay)) {
                (true, _) => overlay.as_path(),
                (_, true) => dir,
                _ => continue,
            };
            for entry in WalkDir::new(start).into_iter().flatten().take(1000) {
                if entry.file_type().is_file() {
                    if let Ok(md) = entry.metadata() {
                        keys.key(entry.path(), &md);
                    }
                }
                if keys.split.contains(overlay) {
                    break;
                }
            }
        }
    }
    keys.split.iter().map(|m| split_overlay(m)).collect()
}

struct Monitor<'a> {
    dispatcher: &'a SnitchDispatcher,
    /// Keys for paths (mount table as of the start or the last mount event).
    keys: Keys,
    map: HashMap<MapData, InodeKey, u32>,
    by_key: StdHashMap<InodeKey, Watch>,
    by_path: StdHashMap<PathBuf, InodeKey>,
    baseline: StdHashMap<PathBuf, String>,
    /// Last mismatching hash reported per file, to report each change once.
    reported: StdHashMap<PathBuf, String>,
    /// Files reported removed (an unlink while snitch was stopped is also
    /// found missing by the startup check).
    removed: HashSet<PathBuf>,
    /// When each kind of tamper attempt was last reported.
    tamper_reported: StdHashMap<(u64, u64, String), Instant>,
    later: mpsc::UnboundedSender<Later>,
    selftest: selftest::SelfTest,
    /// Reported in heartbeats.
    health: SharedHealth,
    /// When the last unknown-code messages were sent, and how many were only
    /// logged since.
    code_sent: VecDeque<Instant>,
    code_suppressed: u64,
}

/// The maps the daemon works with.
struct Maps {
    watched: MapData,
    events: MapData,
    stats: MapData,
    control: Array<MapData, u32>,
    /// Fallback mode: keeps the programs attached.
    _bpf: Option<Ebpf>,
}

/// Fallback: load and attach the monitoring programs in this process.
fn load_here(n_watch: usize) -> Result<Maps> {
    // Room for files that get a new inode while we run.
    let max_watched = (n_watch + n_watch / 4 + 1024) as u32;
    let mut bpf = snitch_ebpf_loader::load(&LoadOptions {
        max_watched,
        protect: None,
    })?;
    snitch_ebpf_loader::attach_monitor(&mut bpf)?;
    let mut take = |name: &str| -> Result<MapData> {
        match bpf
            .take_map(name)
            .wrap_err_with(|| format!("map {name} missing"))?
        {
            Map::HashMap(m) | Map::RingBuf(m) | Map::PerCpuArray(m) | Map::Array(m) => Ok(m),
            _ => bail!("map {name} has an unexpected type"),
        }
    };
    let watched = take("WATCHED")?;
    let events = take("EVENTS")?;
    let stats = take("STATS")?;
    let control = Array::try_from(Map::Array(take("CONTROL")?))?;
    Ok(Maps {
        watched,
        events,
        stats,
        control,
        _bpf: Some(bpf),
    })
}

/// Pinned: claim the maps the boot loader pinned. After a restart they come
/// from systemd's fd store (nobody can open the pins any more).
fn claim_pinned() -> Result<Maps> {
    let mut maps: StdHashMap<String, MapData> = StdHashMap::new();
    if let Ok(fds) = sd_notify::listen_fds_with_names() {
        for (fd, name) in fds {
            let fd = unsafe { OwnedFd::from_raw_fd(fd) };
            if let Some(map) = name.strip_prefix(FDNAME_PREFIX) {
                maps.insert(map.to_owned(), MapData::from_fd(fd)?);
            }
        }
    }
    let from_store = !maps.is_empty();
    for name in DAEMON_MAPS {
        if maps.contains_key(*name) {
            continue;
        }
        let pin = Path::new(PIN_DIR).join(format!("map_{name}"));
        let map = MapData::from_pin(&pin).wrap_err_with(|| {
            format!(
                "opening {}. If this is \"Operation not permitted\", another process \
                 claimed snitch's maps first.",
                pin.display()
            )
        })?;
        maps.insert(name.to_string(), map);
    }
    if from_store {
        info!("BPF maps from systemd's fd store");
    } else if std::env::var_os("NOTIFY_SOCKET").is_some() {
        for (name, map) in &maps {
            let fdname = format!("{FDNAME_PREFIX}{name}");
            // FDPOLL=0: systemd drops stored fds that poll with EPOLLERR,
            // which BPF maps other than ring buffers always do.
            sd_notify::notify_with_fds(
                &[
                    sd_notify::NotifyState::FdStore,
                    sd_notify::NotifyState::FdName(&fdname),
                    sd_notify::NotifyState::Custom("FDPOLL=0"),
                ],
                &[map.fd().as_fd()],
            )
            .wrap_err("storing map fds with systemd (FileDescriptorStoreMax)")?;
        }
    } else {
        warn!(
            "not started by systemd: snitch's BPF maps can't be opened again after this \
             process exits (until reboot)"
        );
    }

    let mut control: Array<MapData, u32> =
        Array::try_from(Map::Array(maps.remove("CONTROL").unwrap()))?;
    let abi = control.get(&CTL_ABI, 0)?;
    if abi != ABI_VERSION {
        bail!(
            "the BPF programs loaded at boot are ABI version {abi}, this snitch needs \
             {ABI_VERSION}. Kernel image (initramfs) and root file system don't match."
        );
    }
    // From now on nobody else gets an fd for snitch's maps, and this process
    // is protected from signals and ptrace.
    control.set(CTL_LOCKED, 1, 0)?;
    control.set(CTL_DAEMON_TGID, std::process::id(), 0)?;

    Ok(Maps {
        watched: maps.remove("WATCHED").unwrap(),
        events: maps.remove("EVENTS").unwrap(),
        stats: maps.remove("STATS").unwrap(),
        control,
        _bpf: None,
    })
}

pub async fn watch_ebpf(config: &Config, dispatcher: &SnitchDispatcher) -> Result<()> {
    if std::mem::size_of::<usize>() != 8 {
        bail!("--watch-ebpf supports 64-bit systems only");
    }
    check_bpf_lsm_active()?;

    let baseline = read_baseline(config)?;
    if baseline.is_empty() {
        bail!("the hash database is empty; run snitch --init first");
    }

    // Files on dm-verity can't change: not hashed at the start. They stay in
    // the watch map, where the exec lock looks up which code snitch.service
    // may map (its libraries may be on a verified /usr).
    let verity = crate::hashing::detect_verity(&config.directories());
    let mut verified = HashSet::new();
    let mut by_key = StdHashMap::new();
    let mut by_path = StdHashMap::new();
    let mut keys = Keys::new();
    let (mut n_files, mut n_verified, mut n_dirs) = (0, 0, 0);
    for path in baseline.keys() {
        match std::fs::symlink_metadata(path) {
            Ok(md) if md.file_type().is_file() => {
                let key = keys.key(path, &md);
                let on_verity = verity.verified(&md);
                if on_verity {
                    verified.insert(path.clone());
                }
                if let std::collections::hash_map::Entry::Vacant(e) = by_key.entry(key) {
                    e.insert(Watch {
                        path: path.clone(),
                        kind: WATCH_FILE,
                    });
                    match on_verity {
                        true => n_verified += 1,
                        false => n_files += 1,
                    }
                }
                by_path.insert(path.clone(), key);
            }
            Ok(_) => {}
            Err(err) => warn!("{}: {err}. Not watched.", path.display()),
        }
    }
    let db_path = config.database_path();
    for dir in config.directories() {
        let walker = WalkDir::new(dir)
            .into_iter()
            .filter_entry(|e| !e.path().starts_with(&db_path));
        for entry in walker.flatten() {
            let is_dir = entry.file_type().is_dir();
            if !is_dir && (verity.is_empty() || !entry.file_type().is_file()) {
                continue;
            }
            let Ok(md) = entry.metadata() else { continue };
            // Nothing is created, renamed or removed on a verified file
            // system: only mounts over its directories are reported.
            let kind = match (is_dir, verity.verified(&md)) {
                (true, false) => WATCH_DIR,
                (true, true) => WATCH_MOUNT,
                (false, true) => WATCH_FILE,
                (false, false) => continue,
            };
            let key = keys.key(entry.path(), &md);
            if by_key.contains_key(&key) {
                continue;
            }
            by_key.insert(
                key,
                Watch {
                    path: entry.path().to_owned(),
                    kind,
                },
            );
            match kind {
                WATCH_FILE => n_verified += 1,
                _ => n_dirs += 1,
            }
        }
    }
    // A mount over a directory above the configured ones hides them too.
    for dir in config.directories() {
        for parent in dir.ancestors().skip(1) {
            if let Ok(md) = std::fs::metadata(parent) {
                by_key.entry(keys.key(parent, &md)).or_insert(Watch {
                    path: parent.to_owned(),
                    kind: WATCH_MOUNT,
                });
            }
        }
    }

    for mount in &keys.split {
        warn!("{}. Fix: {SPLIT_OVERLAY_FIX}.", split_overlay(mount));
    }

    let pinned = Path::new(PIN_DIR).join("map_CONTROL").exists();
    let mut maps = if pinned {
        claim_pinned()?
    } else {
        load_here(by_key.len())?
    };
    // Off while the watch map is (re)filled: until then, every file is
    // unknown.
    maps.control.set(CTL_CODE_REPORT, 0, 0)?;
    let capacity = maps.watched.info()?.max_entries() as usize;
    let mut map: HashMap<MapData, InodeKey, u32> = HashMap::try_from(Map::HashMap(maps.watched))?;
    // After a restart the map still holds the previous run's entries.
    let stale: Vec<InodeKey> = map
        .keys()
        .filter_map(|k| k.ok())
        .filter(|k| !by_key.contains_key(k))
        .collect();
    for key in &stale {
        let _ = map.remove(key);
    }
    let mut not_watched = 0;
    for (key, watch) in &by_key {
        if map.insert(key, watch.kind, 0).is_err() {
            not_watched += 1;
        }
    }
    if not_watched > 0 {
        warn!(
            "the BPF watch map is full ({capacity} entries): {not_watched} files and \
             directories are not watched. Raise snitch-ebpf-load --max-watched."
        );
    }
    info!(
        "watching {n_files} files and {n_dirs} directories with BPF LSM programs ({})",
        if pinned {
            "loaded at boot"
        } else {
            "loaded by this process"
        }
    );
    if n_verified > 0 {
        info!("{n_verified} files on dm-verity: not hashed, trusted by the exec lock");
    }
    let report_code = config.report_unknown_code(&verity);
    maps.control.set(CTL_CODE_REPORT, report_code as u32, 0)?;
    if report_code {
        info!("reporting programs and libraries from outside the hash database and dm-verity");
    }
    let mut verity_errors = verity.watch_errors();

    let mut events = AsyncFd::new(RingBuf::try_from(Map::RingBuf(maps.events))?)?;
    let stats: PerCpuArray<MapData, u64> = PerCpuArray::try_from(Map::PerCpuArray(maps.stats))?;
    let _keep_attached = maps._bpf;
    let (later_tx, mut later_rx) = mpsc::unbounded_channel();
    let selftest = selftest::SelfTest::new(pinned);
    info!(
        "self-test every {} s: {}",
        selftest::INTERVAL.as_secs(),
        selftest.scope()
    );
    let mode = if pinned {
        Mode::Protected
    } else {
        Mode::Unprotected
    };
    // What the check finds goes out in one batch, when it's done.
    dispatcher.hold(NOT_WATCHING);
    check_baseline(
        baseline
            .iter()
            .filter(|(p, _)| !verified.contains(*p))
            .map(|(p, h)| (p.clone(), h.clone()))
            .collect(),
        later_tx.clone(),
    );
    let mut monitor = Monitor {
        dispatcher,
        keys,
        map,
        by_key,
        by_path,
        baseline,
        reported: StdHashMap::new(),
        removed: HashSet::new(),
        tamper_reported: StdHashMap::new(),
        later: later_tx,
        selftest,
        health: heartbeat::start(config, mode, verity.mounts.clone()),
        code_sent: VecDeque::new(),
        code_suppressed: 0,
    };
    monitor.health.lock().unwrap().watched = Some(n_files as u64);
    if std::env::var_os("NOTIFY_SOCKET").is_some() {
        let _ = sd_notify::notify(&[sd_notify::NotifyState::Ready]);
    }
    for body in verity.corrupted_since_boot() {
        monitor.send(crate::verity::ERROR_TITLE, body).await;
    }

    let mut stats_tick = tokio::time::interval(STATS_INTERVAL);
    let mut selftest_tick = tokio::time::interval(selftest::INTERVAL);
    // After a pause (SIGSTOP, suspend), no back-to-back rounds: the first
    // would be judged before its events arrive.
    selftest_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut dropped_reported = 0;
    let mut read_errors_logged = false;
    loop {
        tokio::select! {
            guard = events.readable_mut() => {
                let mut guard = guard?;
                let mut batch = Vec::new();
                while let Some(item) = guard.get_inner_mut().next() {
                    if item.len() < std::mem::size_of::<Event>() {
                        warn!("short BPF event ({} bytes)", item.len());
                        continue;
                    }
                    batch.push(unsafe { std::ptr::read_unaligned(item.as_ptr() as *const Event) });
                }
                guard.clear_ready();
                for event in batch {
                    monitor.handle(&event).await;
                }
            }
            Some(later) = later_rx.recv() => monitor.handle_later(later).await,
            Some(error) = recv_opt(&mut verity_errors) => monitor.verity_error(error).await,
            _ = selftest_tick.tick() => {
                let dropped = stat_total(&stats, STAT_DROPPED)?;
                if let Some(verdict) = monitor.selftest.start(&mut monitor.map, dropped) {
                    monitor.verdict(verdict).await;
                }
            }
            _ = stats_tick.tick() => {
                let dropped = stat_total(&stats, STAT_DROPPED)?;
                monitor.health.lock().unwrap().events_dropped = dropped;
                if dropped > dropped_reported {
                    monitor
                        .send(
                            "eBPF events lost",
                            format!(
                                "{} file events were dropped (ring buffer full). Changes may have gone unnoticed; run snitch --scan.",
                                dropped - dropped_reported
                            ),
                        )
                        .await;
                    dropped_reported = dropped;
                }
                monitor.code_summary().await;
                let read_errors = stat_total(&stats, STAT_READ_ERRORS)?;
                if read_errors > 0 && !read_errors_logged {
                    warn!("BPF programs failed {read_errors} kernel memory reads; some events may be missing");
                    read_errors_logged = true;
                }
            }
        }
    }
}

/// What a refused tamper attempt (`EV_TAMPER`) tried to do.
fn tamper_description(what: u64, detail: u64, name: &str) -> String {
    let fs = |magic: u64| match magic {
        0xcafe_4a11 => "snitch's bpffs",
        0x6265_6572 => "sysfs",
        _ => "the root file system",
    };
    match what {
        TAMPER_SYSCTL => {
            "write to kernel.ftrace_enabled (would disarm all BPF LSM programs)".into()
        }
        TAMPER_BPF_CMD => format!(
            "bpf() {} (would detach or replace a BPF program)",
            match detail {
                29 => "BPF_LINK_UPDATE",
                34 => "BPF_LINK_DETACH",
                _ => "command",
            }
        ),
        TAMPER_MAP_FD => format!("opening one of snitch's BPF maps (id {detail})"),
        TAMPER_PIN_UNLINK => format!("removing {PIN_DIR}/{name}"),
        TAMPER_PIN_RENAME => format!("renaming {PIN_DIR}/{name}"),
        TAMPER_UMOUNT => format!(
            "unmounting {} (would release snitch's BPF programs)",
            fs(detail)
        ),
        TAMPER_MOVE_MOUNT => "moving a mount (could release snitch's BPF programs)".into(),
        TAMPER_PIVOT_ROOT => "pivot_root".into(),
        TAMPER_KILL => format!("signal {detail} to snitch"),
        TAMPER_PTRACE => format!(
            "ptrace access to {}",
            if detail == 1 {
                "init (holds snitch's map fds)".to_string()
            } else {
                format!("snitch (pid {detail})")
            }
        ),
        TAMPER_EXEC => format!(
            "running {name} in snitch.service (would get snitch's BPF map fds; a unit drop-in?)"
        ),
        TAMPER_EXE_WRITE => format!(
            "{} {name}, which snitch.service may run",
            if detail == 1 {
                "truncating"
            } else {
                "opening for writing"
            }
        ),
        TAMPER_EXEC_MMAP => format!(
            "loading {name} as code into snitch.service: it isn't in the hash database \
             (LD_PRELOAD or the like?)"
        ),
        _ => format!("unknown kind {what}"),
    }
}

/// Receive from an optional channel; never ready without one.
async fn recv_opt<T>(rx: &mut Option<mpsc::UnboundedReceiver<T>>) -> Option<T> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

/// Path of the file `key` in the mappings of process `tgid`, if it still has
/// it mapped (the program it runs, or a library).
fn mapped_path(tgid: u32, key: InodeKey) -> Option<String> {
    let maps = std::fs::read_to_string(format!("/proc/{tgid}/maps")).ok()?;
    maps.lines().find_map(|line| {
        // address perms offset dev inode path
        let mut fields = line.splitn(6, ' ');
        let dev = fields.nth(3)?;
        let ino: u64 = fields.next()?.parse().ok()?;
        let (major, minor) = dev.split_once(':')?;
        let major = u64::from_str_radix(major, 16).ok()?;
        let minor = u64::from_str_radix(minor, 16).ok()?;
        let path = fields.next()?.trim_start();
        ((major << 20 | minor, ino) == (key.dev, key.ino) && path.starts_with('/'))
            .then(|| path.to_owned())
    })
}

/// Where a file on kernel device `dev` is: "tmpfs at /tmp".
fn file_system(dev: u64) -> Option<String> {
    let (major, minor) = ((dev >> 20) as u32, (dev & 0xf_ffff) as u32);
    let mounts = crate::verity::mount_table().ok()?;
    let m = mounts
        .iter()
        .find(|m| (m.major, m.minor) == (major, minor))?;
    Some(format!("{} at {}", m.fs_type, m.mount_point.display()))
}

fn stat_total(stats: &PerCpuArray<MapData, u64>, idx: u32) -> Result<u64> {
    Ok(stats.get(&idx, 0)?.iter().sum())
}

fn c_str(bytes: &[u8]) -> String {
    let len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..len]).into_owned()
}

impl Monitor<'_> {
    async fn send(&self, title: &str, body: String) {
        let message = MessageBackend::new_now(title.to_string(), body);
        if let Err(err) = self.dispatcher.dispatch(message).await {
            error!("failed to dispatch message: {err:?}");
        }
    }

    fn after(&self, delay: Duration, later: Later) {
        let tx = self.later.clone();
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            let _ = tx.send(later);
        });
    }

    async fn handle(&mut self, ev: &Event) {
        if self.selftest.owns(ev) {
            if let Some(verdict) = self.selftest.record(ev) {
                self.verdict(verdict).await;
            }
            return;
        }
        if ev.kind == EV_TAMPER {
            self.tamper(ev).await;
            return;
        }
        if ev.kind == EV_CODE_EXEC || ev.kind == EV_CODE_MMAP {
            self.after(CODE_LOOKUP, Later::Code(*ev));
            return;
        }
        let key = InodeKey {
            dev: ev.dev,
            ino: ev.ino,
        };
        let Some(watch) = self.by_key.get(&key) else {
            // Removed from our index while the event was queued.
            debug!("event {} for unknown inode {key:?}", ev.kind);
            return;
        };
        let path = watch.path.clone();
        let name = c_str(&ev.name);
        let who = format!("by {} (pid {}, uid {})", c_str(&ev.comm), ev.tgid, ev.uid);

        match ev.kind {
            EV_OPEN_WRITE => {
                info!("{} opened for writing {who}", path.display());
                self.after(OPEN_WRITE_RECHECK, Later::Hash { path, who });
            }
            EV_CLOSE_WRITE => self.check_hash(&path, &who).await,
            EV_TRUNCATE => self.after(AFTER_OPERATION, Later::Hash { path, who }),
            EV_UNLINK => {
                self.removed.insert(path.clone());
                self.send("File removed", format!("{}\n{who}", path.display()))
                    .await;
                self.after(AFTER_OPERATION, Later::Resync(path));
            }
            EV_RENAME_FROM => {
                self.send(
                    "File renamed",
                    format!("{} renamed to \"{name}\"\n{who}", path.display()),
                )
                .await;
                self.after(AFTER_OPERATION, Later::Resync(path));
            }
            EV_RENAME_OVER => {
                self.send(
                    "File replaced",
                    format!("{} replaced by \"{name}\" (rename)\n{who}", path.display()),
                )
                .await;
                self.after(AFTER_OPERATION, Later::Resync(path.clone()));
                self.after(AFTER_OPERATION, Later::Hash { path, who });
            }
            EV_LINK => {
                self.send(
                    "Hard link created",
                    format!("\"{name}\" now links to {}\n{who}", path.display()),
                )
                .await;
            }
            EV_CREATE => {
                self.send(
                    "File created",
                    format!("{}\n{who}", path.join(&name).display()),
                )
                .await;
            }
            EV_CHMOD => {
                self.send("Permissions changed", format!("{}\n{who}", path.display()))
                    .await;
            }
            EV_CHOWN => {
                self.send("Owner changed", format!("{}\n{who}", path.display()))
                    .await;
            }
            EV_MOUNT => self.after(
                AFTER_OPERATION,
                Later::Mount {
                    path,
                    key,
                    source: name,
                    who,
                },
            ),
            EV_UMOUNT => self.after(AFTER_OPERATION, Later::Umount { path, key, who }),
            EV_INODE_FREED => {
                // Already out of the watch map (the programs removed it).
                debug!("{}: inode {key:?} freed", path.display());
                self.by_key.remove(&key);
                if self.by_path.get(&path) == Some(&key) {
                    self.by_path.remove(&path);
                }
            }
            other => warn!("unknown BPF event kind {other}"),
        }
    }

    async fn verdict(&mut self, verdict: selftest::Verdict) {
        let (ok, detail) = match verdict {
            selftest::Verdict::Pass => (true, String::new()),
            selftest::Verdict::Fail(detail) => (false, detail),
            selftest::Verdict::Inconclusive => {
                debug!("self-test inconclusive: BPF events were dropped");
                return;
            }
        };
        let before = self
            .health
            .lock()
            .unwrap()
            .selftest
            .replace(heartbeat::SelfTest {
                ok,
                detail: detail.clone(),
            });
        match before {
            None if ok => info!("self-test passed"),
            Some(before) if before.ok && ok => debug!("self-test passed"),
            Some(before) if !before.ok && ok => {
                self.send(
                    "Self-test passed again",
                    "The BPF programs report the canary again.".into(),
                )
                .await
            }
            // Report a failure once, unless it changes.
            Some(before) if !before.ok && before.detail == detail => {
                debug!("self-test still failing: {detail}")
            }
            _ => self.send("Self-test failed", detail).await,
        }
    }

    async fn tamper(&mut self, ev: &Event) {
        self.health.lock().unwrap().tamper_blocked += 1;
        let comm = c_str(&ev.comm);
        let what = tamper_description(ev.dev, ev.ino, &c_str(&ev.name));
        let now = Instant::now();
        let id = (ev.dev, ev.ino, comm.clone());
        if self
            .tamper_reported
            .get(&id)
            .is_some_and(|t| now.duration_since(*t) < TAMPER_REPEAT)
        {
            debug!("tamper attempt blocked again: {what}");
            return;
        }
        self.tamper_reported.insert(id, now);
        self.send(
            "Tamper attempt blocked",
            format!("{what}\nby {comm} (pid {}, uid {})", ev.tgid, ev.uid),
        )
        .await;
    }

    async fn handle_later(&mut self, later: Later) {
        match later {
            Later::Hash { path, who } => self.check_hash(&path, &who).await,
            Later::Resync(path) => self.resync(&path),
            Later::Missing(path) => {
                if self.removed.insert(path.clone()) {
                    self.send(
                        "File removed",
                        format!("{}\n{NOT_WATCHING}", path.display()),
                    )
                    .await
                }
            }
            Later::CheckDone => self.dispatcher.release(NOT_WATCHING),
            Later::Code(ev) => self.code(&ev).await,
            Later::Mount {
                path,
                key,
                source,
                who,
            } => self.mount(&path, key, &source, &who).await,
            Later::Umount { path, key, who } => self.umount(&path, key, &who).await,
        }
    }

    async fn verity_error(&mut self, error: crate::verity::Corruption) {
        for m in self.health.lock().unwrap().verity.iter_mut() {
            if m.mount == error.mount {
                m.corrupted = true;
            }
        }
        self.send(crate::verity::ERROR_TITLE, error.body()).await;
    }

    /// Code from a file that is neither in the database nor on dm-verity.
    async fn code(&mut self, ev: &Event) {
        let key = InodeKey {
            dev: ev.dev,
            ino: ev.ino,
        };
        let who = format!("{} (pid {}, uid {})", c_str(&ev.comm), ev.tgid, ev.uid);
        let path = mapped_path(ev.tgid, key).unwrap_or_else(|| c_str(&ev.name));
        let place = if path.trim_start_matches('/').starts_with("memfd:") {
            "a memfd: it exists only in memory".to_string()
        } else {
            file_system(key.dev).map_or("file system unknown".into(), |fs| format!("on {fs}"))
        };
        let (title, what) = match ev.kind {
            EV_CODE_EXEC => ("Unknown program run", format!("{path} was run by {who}")),
            _ => (
                "Unknown code loaded",
                format!("{path} was mapped as code by {who}"),
            ),
        };
        let body = format!("{what}\nIt's neither in the hash database nor on dm-verity ({place}).");
        if !self.code_message_allowed() {
            info!("{title}: {body}");
            self.code_suppressed += 1;
            return;
        }
        self.send(title, body).await;
    }

    /// Whether another unknown-code message may go out now (and counts it).
    fn code_message_allowed(&mut self) -> bool {
        let now = Instant::now();
        while self
            .code_sent
            .front()
            .is_some_and(|t| now.duration_since(*t) > CODE_WINDOW)
        {
            self.code_sent.pop_front();
        }
        if self.code_sent.len() >= CODE_MESSAGES {
            return false;
        }
        self.code_sent.push_back(now);
        true
    }

    /// Sum up the unknown code that was only logged, once messages may go out
    /// again.
    async fn code_summary(&mut self) {
        if self.code_suppressed == 0 || !self.code_message_allowed() {
            return;
        }
        let n = std::mem::take(&mut self.code_suppressed);
        self.send(
            "Unknown code",
            format!(
                "{n} more programs or libraries from outside the hash database and dm-verity \
                 ran; they are in snitch's log (journalctl -u snitch)."
            ),
        )
        .await;
    }

    /// Something was mounted over the watched `path`.
    async fn mount(&mut self, path: &Path, key: InodeKey, source: &str, who: &str) {
        self.keys = Keys::new();
        let covered = std::fs::metadata(path).is_ok_and(|md| self.keys.key(path, &md) != key);
        let source = match source {
            "" => "something".to_string(),
            s => format!("something (source \"{s}\")"),
        };
        let body = if covered {
            let what = crate::verity::mount_table()
                .ok()
                .and_then(|mounts| mounts.into_iter().rev().find(|m| m.mount_point == path))
                .map_or(source, |m| format!("{} from {}", m.fs_type, m.source));
            format!(
                "{}: {what} is mounted over it now. It hides what snitch watches there.\n{who}",
                path.display()
            )
        } else {
            format!(
                "{}: {source} was mounted over it, and isn't any more (or the mount failed).\n{who}",
                path.display()
            )
        };
        self.send("Mount over watched files", body).await;
    }

    /// A file system whose root is watched (`key`, at `path`) was unmounted:
    /// there, or a bind mount of it elsewhere.
    async fn umount(&mut self, path: &Path, key: InodeKey, who: &str) {
        let now = std::fs::metadata(path).ok();
        if now.as_ref().map(inode_key) == Some(key) {
            debug!(
                "{}: still mounted (unmounted elsewhere, or unmounting failed)",
                path.display()
            );
            return;
        }
        self.send(
            "File system unmounted",
            format!(
                "{}: the file system snitch watched there was unmounted. snitch doesn't see \
                 its files there any more.\n{who}",
                path.display()
            ),
        )
        .await;
        // So that a mount over what is there now is reported.
        if let Some(md) = now.filter(|md| md.is_dir()) {
            self.keys = Keys::new();
            let new = self.keys.key(path, &md);
            if !self.by_key.contains_key(&new) && self.map.insert(new, WATCH_MOUNT, 0).is_ok() {
                self.by_key.insert(
                    new,
                    Watch {
                        path: path.to_owned(),
                        kind: WATCH_MOUNT,
                    },
                );
            }
        }
    }

    /// Report the file if its content differs from the database (once per
    /// distinct content).
    async fn check_hash(&mut self, path: &Path, who: &str) {
        let Some(expected) = self.baseline.get(path) else {
            return;
        };
        let hash = match hash_file(path).await {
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
        self.send(
            "Hash mismatch",
            format!("File was modified: {}\nlast written {who}", path.display()),
        )
        .await;
    }

    /// Point the watch for `path` at the inode the path has now (or drop it).
    fn resync(&mut self, path: &Path) {
        let new_key = match std::fs::symlink_metadata(path) {
            Ok(md) if md.file_type().is_file() => Some(self.keys.key(path, &md)),
            _ => None,
        };
        let old_key = self.by_path.get(path).copied();
        if old_key == new_key {
            return;
        }
        if let Some(old) = old_key {
            if self.by_key.get(&old).is_some_and(|w| w.path == path) {
                self.by_key.remove(&old);
                if let Err(err) = self.map.remove(&old) {
                    debug!("removing {} from the watch map: {err}", path.display());
                }
            }
            self.by_path.remove(path);
        }
        if let Some(new) = new_key {
            if let Err(err) = self.map.insert(new, WATCH_FILE, 0) {
                warn!("cannot watch {}: {err}", path.display());
                return;
            }
            self.by_key.insert(
                new,
                Watch {
                    path: path.to_owned(),
                    kind: WATCH_FILE,
                },
            );
            self.by_path.insert(path.to_owned(), new);
        }
        debug!("{}: now inode {new_key:?}", path.display());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verity::Mount;

    fn mount(major: u32, minor: u32, at: &str, fs_type: &str) -> Mount {
        Mount {
            major,
            minor,
            mount_point: PathBuf::from(at),
            fs_type: fs_type.into(),
            source: String::new(),
        }
    }

    fn key(major: u64, minor: u64, ino: u64) -> InodeKey {
        InodeKey {
            dev: major << 20 | minor,
            ino,
        }
    }

    #[test]
    fn keys_on_overlay_without_xino() {
        // dm-verity root, a data partition, /etc an overlay with its upper
        // layer on it (overlayfs-etc), a file bind-mounted over /etc.
        let mounts = vec![
            mount(253, 0, "/", "ext4"),
            mount(253, 16, "/data", "ext4"),
            mount(0, 24, "/etc", "overlay"),
            mount(0, 30, "/etc/machine-id", "tmpfs"),
        ];
        let devs = mounts.iter().map(mount_dev).collect();
        let mut keys = Keys {
            mounts,
            devs,
            split: BTreeSet::new(),
        };
        // Directories on the overlay: its device.
        assert_eq!(keys.key_of(Path::new("/etc"), key(0, 24, 2)), key(0, 24, 2));
        assert!(keys.split.is_empty());
        // Files from the lower (0:26) and upper (0:25) layers: pseudo devices.
        assert_eq!(
            keys.key_of(Path::new("/etc/hostname"), key(0, 26, 60)),
            key(0, 24, 60)
        );
        assert_eq!(
            keys.key_of(Path::new("/etc/new"), key(0, 25, 54)),
            key(0, 24, 54)
        );
        assert_eq!(
            keys.split.iter().collect::<Vec<_>>(),
            vec![Path::new("/etc")]
        );
        // The bind mount, and files elsewhere: as stat says.
        assert_eq!(
            keys.key_of(Path::new("/etc/machine-id"), key(0, 30, 3)),
            key(0, 30, 3)
        );
        assert_eq!(
            keys.key_of(Path::new("/data/x"), key(253, 16, 12)),
            key(253, 16, 12)
        );
        assert_eq!(
            keys.key_of(Path::new("/usr/bin/x"), key(253, 0, 99)),
            key(253, 0, 99)
        );
        // /etcetera isn't below /etc.
        assert_eq!(
            keys.key_of(Path::new("/etcetera/x"), key(0, 26, 5)),
            key(253, 0, 5)
        );
    }
}
