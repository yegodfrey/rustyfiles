//! Continuous bidirectional folder synchronization between paired trusted devices over QUIC (LAN or Tailscale).
//!
//! Each configured [`SyncFolder`] is identified across devices by a shared `id` (for instance `"wow-forever-wtf"`), while its local
//! `path` may live on different drives on each machine. A lightweight per-folder JSON index in `state_dir/sync/` tracks `(size, mtime,
//! blake3, causal version vector, deletion tombstone)` so unchanged files are skipped without re-hashing, offline deletions propagate
//! instead of resurrecting, `.ferryignore` (or an existing `.stignore`) excludes machine-local files such as `/Config.wtf`, and
//! overwritten or deleted files are archived into `.ferryversions/` up to `keep_versions` copies.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Read as _, Write as _};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, anyhow, bail};
use notify::{RecursiveMode, Watcher as _};
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization as _;

use crate::proto::{self, Hello, Outcome, Purpose, SyncFileHeader, SyncReply, SyncWant, SyncWireEntry};
use crate::{Inner, NearbyError, PART, transfer};

pub const DEFAULT_KEEP_VERSIONS: u32 = 5;
pub const IGNORE_FILE: &str = ".ferryignore";
const STIGNORE_FILE: &str = ".stignore";
pub const VERSIONS_DIR: &str = ".ferryversions";
const FOLDERS_FILE: &str = "sync_folders.json";
const STATE_SUBDIR: &str = "sync";
const PARALLEL_STREAMS: usize = 4;
const BLOCK_SIZE: usize = 2 << 20;
const WATCH_DEBOUNCE: Duration = Duration::from_secs(2);
const RESCAN_INTERVAL: Duration = Duration::from_secs(60);
const TOMBSTONE_TTL_MS: i64 = 30 * 24 * 3600 * 1000;

fn default_keep_versions() -> u32 {
    DEFAULT_KEEP_VERSIONS
}

/// A folder kept synchronized across paired trusted devices that configure the same `id`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncFolder {
    pub id: String,
    #[serde(default)]
    pub label: String,
    pub path: String,
    /// Trusted peer device IDs allowed to synchronize this folder (empty: every paired trusted device sharing `id`).
    #[serde(default)]
    pub peers: Vec<String>,
    /// Number of overwritten or deleted versions archived in `.ferryversions/` (`0` disables versioning).
    #[serde(default = "default_keep_versions")]
    pub keep_versions: u32,
    #[serde(default)]
    pub paused: bool,
}

impl SyncFolder {
    pub fn display_name(&self) -> &str {
        if self.label.trim().is_empty() { &self.id } else { self.label.trim() }
    }

    pub fn allows_peer(&self, peer_id: &str) -> bool {
        self.peers.is_empty() || self.peers.iter().any(|p| p == peer_id)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum SyncPhase {
    #[default]
    Idle,
    Scanning,
    Syncing { peer_name: String },
    Paused,
    Error { message: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncFolderStatus {
    pub folder: SyncFolder,
    pub phase: SyncPhase,
    pub local_files: u64,
    pub local_bytes: u64,
    pub last_sync_ms: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct FolderIndexState {
    #[serde(default)]
    last_sync_ms: i64,
    #[serde(default)]
    entries: BTreeMap<String, SyncWireEntry>,
}

impl FolderIndexState {
    fn load(state_dir: &Path, folder_id: &str) -> Self {
        let path = Self::file_path(state_dir, folder_id);
        std::fs::read(&path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    fn save(&self, state_dir: &Path, folder_id: &str) -> std::io::Result<()> {
        let path = Self::file_path(state_dir, folder_id);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec(self).unwrap_or_default())?;
        std::fs::rename(&tmp, &path)
    }

    fn remove_file(state_dir: &Path, folder_id: &str) {
        let _ = std::fs::remove_file(Self::file_path(state_dir, folder_id));
    }

    fn file_path(state_dir: &Path, folder_id: &str) -> PathBuf {
        let key = blake3::hash(folder_id.as_bytes()).to_hex();
        state_dir.join(STATE_SUBDIR).join(format!("{}.json", &key[..24]))
    }

    fn counts(&self) -> (u64, u64) {
        let mut files = 0u64;
        let mut bytes = 0u64;
        for e in self.entries.values() {
            if !e.deleted && !e.dir {
                files += 1;
                bytes = bytes.saturating_add(e.size);
            }
        }
        (files, bytes)
    }
}

struct RuntimeFolder {
    folder: SyncFolder,
    phase: SyncPhase,
    local_files: u64,
    local_bytes: u64,
    last_sync_ms: i64,
    lock: Arc<tokio::sync::Mutex<()>>,
}

pub(crate) struct SyncEngine {
    state_dir: PathBuf,
    folders: Mutex<Vec<RuntimeFolder>>,
    dirty: Mutex<HashSet<String>>,
    wake: Arc<tokio::sync::Notify>,
    watcher: Mutex<Option<notify::RecommendedWatcher>>,
}

impl SyncEngine {
    pub fn new(state_dir: &Path) -> Self {
        let saved: Vec<SyncFolder> = std::fs::read(state_dir.join(FOLDERS_FILE))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let mut folders = Vec::with_capacity(saved.len());
        for f in saved {
            let idx = FolderIndexState::load(state_dir, &f.id);
            let (local_files, local_bytes) = idx.counts();
            let phase = if f.paused { SyncPhase::Paused } else { SyncPhase::Idle };
            folders.push(RuntimeFolder {
                folder: f,
                phase,
                local_files,
                local_bytes,
                last_sync_ms: idx.last_sync_ms,
                lock: Arc::new(tokio::sync::Mutex::new(())),
            });
        }
        SyncEngine {
            state_dir: state_dir.to_path_buf(),
            folders: Mutex::new(folders),
            dirty: Mutex::new(HashSet::new()),
            wake: Arc::new(tokio::sync::Notify::new()),
            watcher: Mutex::new(None),
        }
    }

    pub fn start(rt: &tokio::runtime::Runtime, inner: Weak<Inner>) {
        let Some(strong) = inner.upgrade() else { return };
        strong.sync.rebuild_watcher(inner.clone());
        let wake = strong.sync.wake.clone();
        drop(strong);

        rt.spawn(async move {
            // Let initial peer discovery settle briefly on startup, then run the first scan & sync pass.
            tokio::time::sleep(Duration::from_millis(400)).await;
            loop {
                let Some(strong) = inner.upgrade() else { break };
                strong.sync.run_cycle(&strong).await;
                drop(strong);

                tokio::select! {
                    _ = wake.notified() => {
                        // Coalesce bursts of filesystem events (e.g. addon updates or WoW SavedVariables flush on logout).
                        let has_dirty = inner.upgrade().is_some_and(|s| !s.sync.dirty.lock().unwrap_or_else(|e| e.into_inner()).is_empty());
                        if has_dirty {
                            tokio::time::sleep(WATCH_DEBOUNCE).await;
                        }
                    }
                    _ = tokio::time::sleep(RESCAN_INTERVAL) => {}
                }
                if inner.strong_count() == 0 {
                    break;
                }
            }
        });
    }

    pub fn shutdown(&self) {
        *self.watcher.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.wake.notify_waiters();
    }

    pub fn wake(&self) {
        self.wake.notify_one();
    }

    pub fn statuses(&self) -> Vec<SyncFolderStatus> {
        let list = self.folders.lock().unwrap_or_else(|e| e.into_inner());
        list.iter()
            .map(|r| SyncFolderStatus {
                folder: r.folder.clone(),
                phase: r.phase.clone(),
                local_files: r.local_files,
                local_bytes: r.local_bytes,
                last_sync_ms: r.last_sync_ms,
            })
            .collect()
    }

    pub fn add_folder(&self, mut folder: SyncFolder, inner: &Arc<Inner>) -> Result<(), NearbyError> {
        folder.id = folder.id.trim().to_string();
        if folder.id.is_empty() {
            return Err(NearbyError::Io("folder id cannot be empty".into()));
        }
        let path = PathBuf::from(&folder.path);
        if !path.is_dir() {
            return Err(NearbyError::Io(format!("{} is not an existing folder", path.display())));
        }
        if folder.label.trim().is_empty() {
            folder.label = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| folder.id.clone());
        }
        {
            let mut list = self.folders.lock().unwrap_or_else(|e| e.into_inner());
            let phase = if folder.paused { SyncPhase::Paused } else { SyncPhase::Idle };
            if let Some(existing) = list.iter_mut().find(|r| r.folder.id == folder.id) {
                existing.folder = folder.clone();
                existing.phase = phase;
            } else {
                let idx = FolderIndexState::load(&self.state_dir, &folder.id);
                let (local_files, local_bytes) = idx.counts();
                list.push(RuntimeFolder {
                    folder: folder.clone(),
                    phase,
                    local_files,
                    local_bytes,
                    last_sync_ms: idx.last_sync_ms,
                    lock: Arc::new(tokio::sync::Mutex::new(())),
                });
            }
            self.save_configs_locked(&list).map_err(|e| NearbyError::Io(e.to_string()))?;
        }
        self.rebuild_watcher(Arc::downgrade(inner));
        self.notify(inner);
        self.dirty.lock().unwrap_or_else(|e| e.into_inner()).insert(folder.id);
        self.wake();
        Ok(())
    }

    pub fn remove_folder(&self, folder_id: &str, inner: &Arc<Inner>) -> Result<(), NearbyError> {
        {
            let mut list = self.folders.lock().unwrap_or_else(|e| e.into_inner());
            let before = list.len();
            list.retain(|r| r.folder.id != folder_id);
            if list.len() == before {
                return Ok(());
            }
            self.save_configs_locked(&list).map_err(|e| NearbyError::Io(e.to_string()))?;
        }
        FolderIndexState::remove_file(&self.state_dir, folder_id);
        self.rebuild_watcher(Arc::downgrade(inner));
        self.notify(inner);
        Ok(())
    }

    pub fn set_paused(&self, folder_id: &str, paused: bool, inner: &Arc<Inner>) -> Result<(), NearbyError> {
        {
            let mut list = self.folders.lock().unwrap_or_else(|e| e.into_inner());
            let Some(r) = list.iter_mut().find(|r| r.folder.id == folder_id) else {
                return Err(NearbyError::Io(format!("no synced folder {folder_id}")));
            };
            r.folder.paused = paused;
            r.phase = if paused { SyncPhase::Paused } else { SyncPhase::Idle };
            self.save_configs_locked(&list).map_err(|e| NearbyError::Io(e.to_string()))?;
        }
        self.rebuild_watcher(Arc::downgrade(inner));
        self.notify(inner);
        if !paused {
            self.dirty.lock().unwrap_or_else(|e| e.into_inner()).insert(folder_id.to_string());
            self.wake();
        }
        Ok(())
    }

    pub fn sync_now(&self, folder_id: Option<String>) {
        if let Some(id) = folder_id {
            self.dirty.lock().unwrap_or_else(|e| e.into_inner()).insert(id);
        } else {
            let ids: Vec<String> = self
                .folders
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .filter(|r| !r.folder.paused)
                .map(|r| r.folder.id.clone())
                .collect();
            let mut dirty = self.dirty.lock().unwrap_or_else(|e| e.into_inner());
            dirty.extend(ids);
        }
        self.wake();
    }

    pub fn read_ignores(&self, folder_id: &str) -> Result<String, NearbyError> {
        let root = self.folder_path(folder_id)?;
        let ferry_ig = root.join(IGNORE_FILE);
        if ferry_ig.is_file() {
            return std::fs::read_to_string(&ferry_ig).map_err(|e| NearbyError::Io(e.to_string()));
        }
        let st_ig = root.join(STIGNORE_FILE);
        if st_ig.is_file() {
            return std::fs::read_to_string(&st_ig).map_err(|e| NearbyError::Io(e.to_string()));
        }
        Ok(String::new())
    }

    pub fn write_ignores(&self, folder_id: &str, content: &str, inner: &Arc<Inner>) -> Result<(), NearbyError> {
        let root = self.folder_path(folder_id)?;
        std::fs::write(root.join(IGNORE_FILE), content.as_bytes()).map_err(|e| NearbyError::Io(e.to_string()))?;
        self.dirty.lock().unwrap_or_else(|e| e.into_inner()).insert(folder_id.to_string());
        self.notify(inner);
        self.wake();
        Ok(())
    }

    fn folder_path(&self, folder_id: &str) -> Result<PathBuf, NearbyError> {
        let list = self.folders.lock().unwrap_or_else(|e| e.into_inner());
        list.iter()
            .find(|r| r.folder.id == folder_id)
            .map(|r| PathBuf::from(&r.folder.path))
            .ok_or_else(|| NearbyError::Io(format!("no synced folder {folder_id}")))
    }

    fn folder_and_lock(&self, folder_id: &str) -> Option<(SyncFolder, Arc<tokio::sync::Mutex<()>>)> {
        let list = self.folders.lock().unwrap_or_else(|e| e.into_inner());
        list.iter().find(|r| r.folder.id == folder_id).map(|r| (r.folder.clone(), r.lock.clone()))
    }

    fn save_configs_locked(&self, list: &[RuntimeFolder]) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.state_dir)?;
        let configs: Vec<&SyncFolder> = list.iter().map(|r| &r.folder).collect();
        let path = self.state_dir.join(FOLDERS_FILE);
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(&configs).unwrap_or_default())?;
        std::fs::rename(&tmp, &path)
    }

    fn set_phase(&self, inner: &Inner, folder_id: &str, phase: SyncPhase, counts: Option<(u64, u64)>, synced_ms: Option<i64>) {
        let mut changed = false;
        {
            let mut list = self.folders.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(r) = list.iter_mut().find(|r| r.folder.id == folder_id) {
                if !r.folder.paused || matches!(phase, SyncPhase::Paused) {
                    if r.phase != phase {
                        r.phase = phase;
                        changed = true;
                    }
                }
                if let Some((files, bytes)) = counts
                    && (r.local_files != files || r.local_bytes != bytes)
                {
                    r.local_files = files;
                    r.local_bytes = bytes;
                    changed = true;
                }
                if let Some(ms) = synced_ms
                    && r.last_sync_ms != ms
                {
                    r.last_sync_ms = ms;
                    changed = true;
                }
            }
        }
        if changed {
            self.notify(inner);
        }
    }

    fn notify(&self, inner: &Inner) {
        inner.listener.sync_changed(self.statuses());
    }

    fn rebuild_watcher(&self, inner: Weak<Inner>) {
        let roots: Vec<(String, PathBuf)> = self
            .folders
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|r| !r.folder.paused)
            .map(|r| (r.folder.id.clone(), PathBuf::from(&r.folder.path)))
            .filter(|(_, p)| p.is_dir())
            .collect();
        if roots.is_empty() {
            *self.watcher.lock().unwrap_or_else(|e| e.into_inner()) = None;
            return;
        }
        let roots_for_cb = roots.clone();
        let watcher = notify::recommended_watcher(move |res: Result<notify::Event, notify::Error>| {
            let Ok(ev) = res else { return };
            if matches!(ev.kind, notify::EventKind::Access(_)) {
                return;
            }
            let Some(strong) = inner.upgrade() else { return };
            let mut woke = false;
            for path in &ev.paths {
                if is_ignored_fs_event(path) {
                    continue;
                }
                for (id, root) in &roots_for_cb {
                    if path.starts_with(root) {
                        strong.sync.dirty.lock().unwrap_or_else(|e| e.into_inner()).insert(id.clone());
                        woke = true;
                    }
                }
            }
            if woke {
                strong.sync.wake();
            }
        });
        match watcher {
            Ok(mut w) => {
                for (_, root) in &roots {
                    if let Err(e) = w.watch(root, RecursiveMode::Recursive) {
                        log::warn!("nearby sync: cannot watch {}: {e}", root.display());
                    }
                }
                *self.watcher.lock().unwrap_or_else(|e| e.into_inner()) = Some(w);
            }
            Err(e) => log::warn!("nearby sync: cannot create watcher: {e}"),
        }
    }

    async fn run_cycle(&self, inner: &Arc<Inner>) {
        // Drain dirty markers for this pass.
        let _ = self.dirty.lock().unwrap_or_else(|e| e.into_inner()).drain().collect::<Vec<_>>();
        let snapshot: Vec<(SyncFolder, Arc<tokio::sync::Mutex<()>>)> = self
            .folders
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|r| !r.folder.paused)
            .map(|r| (r.folder.clone(), r.lock.clone()))
            .collect();
        if snapshot.is_empty() {
            return;
        }
        // Online trusted peers currently reachable over LAN or Tailscale.
        let online_trusted: Vec<(String, String, Vec<SocketAddr>)> = inner
            .peer_list()
            .into_iter()
            .filter(|p| p.trusted)
            .filter_map(|p| {
                let addrs = inner.addrs_of(&p.id)?;
                if addrs.is_empty() { None } else { Some((p.id, p.name, addrs)) }
            })
            .collect();

        for (folder, lock) in snapshot {
            let Ok(_guard) = lock.try_lock_owned() else { continue };
            self.set_phase(inner, &folder.id, SyncPhase::Scanning, None, None);
            let state_dir = self.state_dir.clone();
            let my_id = inner.me.id.clone();
            let f_scan = folder.clone();
            let scanned = tokio::task::spawn_blocking(move || scan_and_save(&state_dir, &f_scan, &my_id)).await;
            let mut state = match scanned {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    self.set_phase(inner, &folder.id, SyncPhase::Error { message: format!("{e:#}") }, None, None);
                    continue;
                }
                Err(e) => {
                    self.set_phase(inner, &folder.id, SyncPhase::Error { message: e.to_string() }, None, None);
                    continue;
                }
            };
            let counts = state.counts();
            self.set_phase(inner, &folder.id, SyncPhase::Idle, Some(counts), None);

            let mut last_err: Option<String> = None;
            let mut synced_any = false;
            for (peer_id, peer_name, addrs) in &online_trusted {
                if !folder.allows_peer(peer_id) {
                    continue;
                }
                self.set_phase(inner, &folder.id, SyncPhase::Syncing { peer_name: peer_name.clone() }, None, None);
                match sync_outbound(inner, &self.state_dir, &folder, &mut state, peer_id, addrs).await {
                    Ok(true) => synced_any = true,
                    Ok(false) => {}
                    Err(e) => {
                        log::info!("nearby sync: folder {} with {}: {e:#}", folder.id, peer_name);
                        last_err = Some(format!("{peer_name}: {e:#}"));
                    }
                }
            }
            let counts = state.counts();
            let synced_ms = synced_any.then(|| state.last_sync_ms);
            let final_phase = match last_err {
                Some(message) if !synced_any => SyncPhase::Error { message },
                _ => SyncPhase::Idle,
            };
            self.set_phase(inner, &folder.id, final_phase, Some(counts), synced_ms);
        }
    }
}

fn is_ignored_fs_event(path: &Path) -> bool {
    for comp in path.components() {
        let s = comp.as_os_str().to_string_lossy();
        if s == VERSIONS_DIR || s == ".stfolder" || s == ".stversions" || s.ends_with(PART) || s.ends_with(".json.tmp") {
            return true;
        }
    }
    false
}

fn is_internal_rel_path(rel: &str) -> bool {
    if rel.ends_with(PART) {
        return true;
    }
    let first = rel.split('/').next().unwrap_or(rel);
    matches!(first, IGNORE_FILE | STIGNORE_FILE | VERSIONS_DIR | ".stfolder" | ".stversions")
}

fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

fn mtime_ms(meta: &std::fs::Metadata) -> i64 {
    meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_millis() as i64).unwrap_or(0)
}

// --------------------------------------------------------------------------------------------------------------- ignore rules

#[derive(Clone, Debug)]
struct IgnoreRule {
    negated: bool,
    dir_only: bool,
    anchored: bool,
    has_slash: bool,
    pattern: String,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct IgnoreRules {
    rules: Vec<IgnoreRule>,
    has_negation: bool,
}

impl IgnoreRules {
    pub fn load(root: &Path) -> Self {
        let ferry = root.join(IGNORE_FILE);
        if let Ok(text) = std::fs::read_to_string(&ferry) {
            return Self::parse(&text);
        }
        let st = root.join(STIGNORE_FILE);
        if let Ok(text) = std::fs::read_to_string(&st) {
            return Self::parse(&text);
        }
        Self::default()
    }

    pub fn parse(text: &str) -> Self {
        let mut rules = Vec::new();
        let mut has_negation = false;
        for raw in text.lines() {
            let line = raw.trim().trim_start_matches('\u{feff}');
            if line.is_empty() || line.starts_with("//") || line.starts_with('#') {
                continue;
            }
            let (negated, rest) = match line.strip_prefix('!') {
                Some(r) => (true, r.trim()),
                None => (false, line),
            };
            if rest.is_empty() {
                continue;
            }
            if negated {
                has_negation = true;
            }
            let norm = rest.replace('\\', "/");
            let (dir_only, norm) = match norm.strip_suffix('/') {
                Some(r) => (true, r),
                None => (false, norm.as_str()),
            };
            let (anchored, norm) = match norm.strip_prefix('/') {
                Some(r) => (true, r),
                None => (false, norm),
            };
            if norm.is_empty() {
                continue;
            }
            let has_slash = norm.contains('/');
            rules.push(IgnoreRule {
                negated,
                dir_only,
                anchored,
                has_slash,
                pattern: norm.to_lowercase(),
            });
        }
        IgnoreRules { rules, has_negation }
    }

    /// Whether `rel_path` (`/` separated, relative to folder root) is excluded.
    pub fn is_ignored(&self, rel_path: &str, is_dir: bool) -> bool {
        if is_internal_rel_path(rel_path) {
            return true;
        }
        if self.rules.is_empty() {
            return false;
        }
        let lower = rel_path.to_lowercase();
        let parts: Vec<&str> = lower.split('/').collect();
        let mut ignored = false;
        for rule in &self.rules {
            if Self::rule_matches(rule, &lower, &parts, is_dir) {
                ignored = !rule.negated;
            }
        }
        ignored
    }

    /// Can we skip descending into `rel_dir` completely during directory walk?
    pub fn can_prune_dir(&self, rel_dir: &str) -> bool {
        !self.has_negation && self.is_ignored(rel_dir, true)
    }

    fn rule_matches(rule: &IgnoreRule, lower_path: &str, parts: &[&str], is_dir: bool) -> bool {
        // Check ancestors too: if parent directory `cache` is ignored, `cache/sub/a.db` is ignored as well.
        for depth in 1..=parts.len() {
            let prefix_is_dir = if depth < parts.len() { true } else { is_dir };
            if rule.dir_only && !prefix_is_dir {
                continue;
            }
            if !rule.anchored && !rule.has_slash {
                let name = parts[depth - 1];
                if glob_match(&rule.pattern, name) {
                    return true;
                }
            } else {
                let sub = parts[..depth].join("/");
                if rule.anchored {
                    if glob_match(&rule.pattern, &sub) {
                        return true;
                    }
                } else {
                    // Unanchored pattern with `/`: may match from root or any suffix subpath.
                    for start in 0..depth {
                        let tail = parts[start..depth].join("/");
                        if glob_match(&rule.pattern, &tail) {
                            return true;
                        }
                    }
                }
            }
        }
        let _ = lower_path;
        false
    }
}

/// Glob matching supporting `*` (within segment), `**` (across `/` boundaries), and `?` (any single character except `/`).
fn glob_match(pat: &str, text: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = text.chars().collect();
    glob_chars(&p, &t)
}

fn glob_chars(p: &[char], t: &[char]) -> bool {
    if p.is_empty() {
        return t.is_empty();
    }
    if p.len() >= 2 && p[0] == '*' && p[1] == '*' {
        let mut rest = &p[2..];
        if rest.first() == Some(&'/') {
            rest = &rest[1..];
        }
        for i in 0..=t.len() {
            if glob_chars(rest, &t[i..]) {
                return true;
            }
        }
        return false;
    }
    if p[0] == '*' {
        for i in 0..=t.len() {
            if i > 0 && t[i - 1] == '/' {
                break;
            }
            if glob_chars(&p[1..], &t[i..]) {
                return true;
            }
        }
        return false;
    }
    if t.is_empty() {
        return false;
    }
    if p[0] == '?' {
        return t[0] != '/' && glob_chars(&p[1..], &t[1..]);
    }
    p[0] == t[0] && glob_chars(&p[1..], &t[1..])
}

// --------------------------------------------------------------------------------------------------------- local disk scan

fn scan_and_save(state_dir: &Path, folder: &SyncFolder, my_id: &str) -> anyhow::Result<FolderIndexState> {
    let root = PathBuf::from(&folder.path);
    anyhow::ensure!(root.is_dir(), "{} does not exist", root.display());
    let ignore = IgnoreRules::load(&root);
    let mut state = FolderIndexState::load(state_dir, &folder.id);
    let changed = scan_into(&root, &ignore, my_id, &mut state)?;
    if changed {
        state.save(state_dir, &folder.id)?;
    }
    Ok(state)
}

fn scan_into(root: &Path, ignore: &IgnoreRules, my_id: &str, state: &mut FolderIndexState) -> anyhow::Result<bool> {
    let mut seen_on_disk: HashMap<String, DiskItem> = HashMap::new();
    walk_disk(root, "", ignore, &mut seen_on_disk)?;

    let mut changed = false;
    let now = now_ms();

    // Remove any previously indexed entries that are now ignored (never turn an ignored local file into a deletion tombstone!).
    let newly_ignored: Vec<String> = state
        .entries
        .iter()
        .filter(|(p, e)| ignore.is_ignored(p, e.dir))
        .map(|(p, _)| p.clone())
        .collect();
    for p in newly_ignored {
        state.entries.remove(&p);
        changed = true;
    }

    // Mark files/dirs that vanished from disk as deletion tombstones, and prune ancient tombstones.
    let mut to_prune = Vec::new();
    for (path, entry) in state.entries.iter_mut() {
        if !seen_on_disk.contains_key(path) {
            if !entry.deleted {
                entry.deleted = true;
                entry.dir = false;
                entry.size = 0;
                entry.hash.clear();
                entry.mtime = now;
                bump_version(&mut entry.version, my_id);
                entry.modified_by = my_id.to_string();
                changed = true;
            } else if now.saturating_sub(entry.mtime) > TOMBSTONE_TTL_MS {
                to_prune.push(path.clone());
            }
        }
    }
    for p in to_prune {
        state.entries.remove(&p);
        changed = true;
    }

    // Update new or modified items found on disk.
    for (rel, disk) in seen_on_disk {
        match state.entries.get_mut(&rel) {
            Some(existing) if !existing.deleted && existing.dir == disk.dir && existing.size == disk.size && existing.mtime == disk.mtime => {
                // Fast path: unchanged metadata, reuse cached BLAKE3 hash & version vector.
            }
            Some(existing) => {
                if disk.dir {
                    if existing.deleted || !existing.dir {
                        existing.deleted = false;
                        existing.dir = true;
                        existing.size = 0;
                        existing.hash.clear();
                        existing.mtime = disk.mtime;
                        bump_version(&mut existing.version, my_id);
                        existing.modified_by = my_id.to_string();
                        changed = true;
                    } else if existing.mtime != disk.mtime {
                        existing.mtime = disk.mtime;
                        changed = true;
                    }
                } else {
                    let hash = hash_file(&disk.full_path)?;
                    if !existing.deleted && !existing.dir && existing.hash == hash {
                        // Bytes identical, only timestamp shifted: update cached mtime/size without creating network churn.
                        existing.mtime = disk.mtime;
                        existing.size = disk.size;
                        changed = true;
                    } else {
                        existing.deleted = false;
                        existing.dir = false;
                        existing.size = disk.size;
                        existing.mtime = disk.mtime;
                        existing.hash = hash;
                        bump_version(&mut existing.version, my_id);
                        existing.modified_by = my_id.to_string();
                        changed = true;
                    }
                }
            }
            None => {
                let hash = if disk.dir { String::new() } else { hash_file(&disk.full_path)? };
                let mut version = BTreeMap::new();
                version.insert(my_id.to_string(), 1);
                state.entries.insert(
                    rel.clone(),
                    SyncWireEntry {
                        path: rel,
                        deleted: false,
                        dir: disk.dir,
                        size: disk.size,
                        mtime: disk.mtime,
                        hash,
                        version,
                        modified_by: my_id.to_string(),
                    },
                );
                changed = true;
            }
        }
    }

    Ok(changed)
}

struct DiskItem {
    full_path: PathBuf,
    dir: bool,
    size: u64,
    mtime: i64,
}

fn walk_disk(dir: &Path, prefix: &str, ignore: &IgnoreRules, out: &mut HashMap<String, DiskItem>) -> anyhow::Result<()> {
    let entries = std::fs::read_dir(dir).with_context(|| format!("cannot read {}", dir.display()))?;
    let mut kept_children = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().nfc().collect::<String>();
        let rel = if prefix.is_empty() { name } else { format!("{prefix}/{name}") };
        if is_internal_rel_path(&rel) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else { continue };
        if meta.file_type().is_symlink() {
            // Skip symlinks during automatic sync so junctions / external links are never traversed unexpectedly.
            continue;
        }
        if meta.is_dir() {
            if ignore.can_prune_dir(&rel) {
                continue;
            }
            let before = out.len();
            walk_disk(&path, &rel, ignore, out)?;
            if out.len() > before {
                kept_children += 1;
            } else if !ignore.is_ignored(&rel, true) {
                kept_children += 1;
                out.insert(rel, DiskItem { full_path: path, dir: true, size: 0, mtime: mtime_ms(&meta) });
            }
        } else if meta.is_file() {
            if ignore.is_ignored(&rel, false) {
                continue;
            }
            kept_children += 1;
            out.insert(rel, DiskItem { full_path: path, dir: false, size: meta.len(), mtime: mtime_ms(&meta) });
        }
    }
    let _ = kept_children;
    Ok(())
}

fn hash_file(path: &Path) -> anyhow::Result<String> {
    let mut f = std::fs::File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; BLOCK_SIZE];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

// ----------------------------------------------------------------------------------------------- causal clocks & versioning

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VersionCmp {
    Equal,
    LocalNewer,
    RemoteNewer,
    Concurrent,
}

fn compare_versions(local: &BTreeMap<String, u64>, remote: &BTreeMap<String, u64>) -> VersionCmp {
    let mut local_gt = false;
    let mut remote_gt = false;
    for (k, &lv) in local {
        let rv = remote.get(k).copied().unwrap_or(0);
        if lv > rv {
            local_gt = true;
        } else if rv > lv {
            remote_gt = true;
        }
    }
    for (k, &rv) in remote {
        if !local.contains_key(k) && rv > 0 {
            remote_gt = true;
        }
    }
    match (local_gt, remote_gt) {
        (false, false) => VersionCmp::Equal,
        (true, false) => VersionCmp::LocalNewer,
        (false, true) => VersionCmp::RemoteNewer,
        (true, true) => VersionCmp::Concurrent,
    }
}

fn bump_version(v: &mut BTreeMap<String, u64>, device_id: &str) {
    let c = v.entry(device_id.to_string()).or_insert(0);
    *c = c.saturating_add(1);
}

fn merge_clocks(a: &BTreeMap<String, u64>, b: &BTreeMap<String, u64>, bump: Option<&str>) -> BTreeMap<String, u64> {
    let mut out = a.clone();
    for (k, &bv) in b {
        let e = out.entry(k.clone()).or_insert(0);
        if bv > *e {
            *e = bv;
        }
    }
    if let Some(winner) = bump {
        bump_version(&mut out, winner);
    }
    out
}

fn remote_wins_conflict(local: &SyncWireEntry, remote: &SyncWireEntry) -> bool {
    (remote.mtime, !remote.deleted, &remote.modified_by) > (local.mtime, !local.deleted, &local.modified_by)
}

struct PullTarget {
    entry: SyncWireEntry,
    keep_versions: u32,
}

fn plan_sync(
    folder: &SyncFolder,
    root: &Path,
    ignore: &IgnoreRules,
    state: &mut FolderIndexState,
    remote_entries: &[SyncWireEntry],
) -> anyhow::Result<(Vec<String>, HashMap<String, PullTarget>, bool)> {
    let mut want = Vec::new();
    let mut pulls = HashMap::new();
    let mut state_dirty = false;

    for r in remote_entries {
        if proto::safe_parts(&r.path).is_none() || is_internal_rel_path(&r.path) || ignore.is_ignored(&r.path, r.dir) {
            continue;
        }
        match state.entries.get(&r.path).cloned() {
            None => {
                if r.deleted {
                    state.entries.insert(r.path.clone(), r.clone());
                    state_dirty = true;
                } else if r.dir {
                    let dst = local_path(root, &r.path)?;
                    std::fs::create_dir_all(&dst)?;
                    state.entries.insert(r.path.clone(), r.clone());
                    state_dirty = true;
                } else {
                    want.push(r.path.clone());
                    pulls.insert(r.path.clone(), PullTarget { entry: r.clone(), keep_versions: folder.keep_versions });
                }
            }
            Some(l) => match compare_versions(&l.version, &r.version) {
                VersionCmp::Equal | VersionCmp::LocalNewer => {}
                VersionCmp::RemoteNewer => {
                    apply_remote_winner(folder.keep_versions, root, state, &l, r.clone(), &mut want, &mut pulls, &mut state_dirty)?;
                }
                VersionCmp::Concurrent => {
                    if l.deleted == r.deleted && l.dir == r.dir && l.hash == r.hash {
                        let mv = merge_clocks(&l.version, &r.version, None);
                        if let Some(cur) = state.entries.get_mut(&r.path)
                            && cur.version != mv
                        {
                            cur.version = mv;
                            state_dirty = true;
                        }
                    } else if remote_wins_conflict(&l, r) {
                        let mv = merge_clocks(&l.version, &r.version, Some(&r.modified_by));
                        let mut winner = r.clone();
                        winner.version = mv;
                        // Preserve at least 1 version of the losing concurrent edit so offline work is never lost.
                        let keep = folder.keep_versions.max(1);
                        apply_remote_winner(keep, root, state, &l, winner, &mut want, &mut pulls, &mut state_dirty)?;
                    } else {
                        let mv = merge_clocks(&l.version, &r.version, Some(&l.modified_by));
                        if let Some(cur) = state.entries.get_mut(&r.path)
                            && cur.version != mv
                        {
                            cur.version = mv;
                            state_dirty = true;
                        }
                    }
                }
            },
        }
    }

    Ok((want, pulls, state_dirty))
}

#[allow(clippy::too_many_arguments)]
fn apply_remote_winner(
    keep_versions: u32,
    root: &Path,
    state: &mut FolderIndexState,
    local: &SyncWireEntry,
    winner: SyncWireEntry,
    want: &mut Vec<String>,
    pulls: &mut HashMap<String, PullTarget>,
    state_dirty: &mut bool,
) -> anyhow::Result<()> {
    let dst = local_path(root, &winner.path)?;
    if winner.deleted {
        if dst.is_file() {
            archive_version(root, &winner.path, &dst, keep_versions)?;
            let _ = std::fs::remove_file(&dst);
            prune_empty_parents(root, dst.parent());
        } else if dst.is_dir() {
            let _ = std::fs::remove_dir(&dst);
            prune_empty_parents(root, dst.parent());
        }
        state.entries.insert(winner.path.clone(), winner);
        *state_dirty = true;
    } else if winner.dir {
        if dst.is_file() {
            archive_version(root, &winner.path, &dst, keep_versions)?;
            let _ = std::fs::remove_file(&dst);
        }
        std::fs::create_dir_all(&dst)?;
        state.entries.insert(winner.path.clone(), winner);
        *state_dirty = true;
    } else if !local.deleted && !local.dir && local.hash == winner.hash && dst.is_file() {
        let mut updated = winner;
        if let Ok(meta) = std::fs::symlink_metadata(&dst) {
            updated.mtime = mtime_ms(&meta);
            updated.size = meta.len();
        }
        state.entries.insert(updated.path.clone(), updated);
        *state_dirty = true;
    } else {
        want.push(winner.path.clone());
        pulls.insert(winner.path.clone(), PullTarget { entry: winner, keep_versions });
    }
    Ok(())
}

fn local_path(root: &Path, rel: &str) -> anyhow::Result<PathBuf> {
    let parts = proto::safe_parts(rel).ok_or_else(|| anyhow!("unsafe path in sync: {rel}"))?;
    let mut out = root.to_path_buf();
    for part in parts {
        out.push(proto::local_name(part));
    }
    Ok(out)
}

fn prune_empty_parents(root: &Path, mut cur: Option<&Path>) {
    while let Some(dir) = cur {
        if dir == root || !dir.starts_with(root) {
            break;
        }
        if std::fs::remove_dir(dir).is_err() {
            break;
        }
        cur = dir.parent();
    }
}

/// Archives `src_file` into `<root>/.ferryversions/<rel_dir>/<stem>~<unix_ms>.<ext>` and trims older backups past `keep`.
fn archive_version(root: &Path, rel_path: &str, src_file: &Path, keep: u32) -> anyhow::Result<()> {
    if keep == 0 || !src_file.is_file() {
        return Ok(());
    }
    let parts = proto::safe_parts(rel_path).ok_or_else(|| anyhow!("unsafe path: {rel_path}"))?;
    let mut ver_dir = root.join(VERSIONS_DIR);
    for dir_part in &parts[..parts.len().saturating_sub(1)] {
        ver_dir.push(proto::local_name(dir_part));
    }
    std::fs::create_dir_all(&ver_dir)?;

    let file_name = proto::local_name(parts.last().copied().unwrap_or("file"));
    let (stem, ext) = match file_name.rfind('.') {
        Some(idx) if idx > 0 => (&file_name[..idx], &file_name[idx..]),
        _ => (file_name.as_str(), ""),
    };
    let stamp = now_ms();
    let mut candidate = ver_dir.join(format!("{stem}~{stamp}{ext}"));
    let mut seq = 1u32;
    while candidate.exists() {
        candidate = ver_dir.join(format!("{stem}~{stamp}-{seq}{ext}"));
        seq += 1;
    }
    std::fs::copy(src_file, &candidate)?;

    let prefix = format!("{stem}~");
    let mut archived: Vec<PathBuf> = std::fs::read_dir(&ver_dir)?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(&prefix) && n.ends_with(ext))
        })
        .collect();
    archived.sort();
    let excess = archived.len().saturating_sub(keep as usize);
    for old in archived.into_iter().take(excess) {
        let _ = std::fs::remove_file(old);
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------------- QUIC wire exchange

async fn sync_outbound(
    inner: &Arc<Inner>,
    state_dir: &Path,
    folder: &SyncFolder,
    state: &mut FolderIndexState,
    peer_id: &str,
    addrs: &[SocketAddr],
) -> anyhow::Result<bool> {
    let conn = transfer::connect(inner, addrs, peer_id).await?;
    let fp = crate::tls::peer_fingerprint(&conn).ok_or_else(|| anyhow!("peer showed no certificate"))?;
    if crate::identity::id_of(&fp) != peer_id || !inner.trusts(&fp) {
        conn.close(0u32.into(), b"untrusted");
        bail!("peer is not trusted");
    }

    let (mut ctl_send, mut ctl_recv) = conn.open_bi().await?;
    let our_entries: Vec<SyncWireEntry> = state.entries.values().cloned().collect();
    let hello = Hello {
        proto: proto::PROTOCOL,
        id: inner.me.id.clone(),
        name: inner.cfg.name.clone(),
        os: inner.cfg.os.clone(),
        purpose: Purpose::Sync { folder_id: folder.id.clone(), entries: our_entries },
    };
    proto::write_frame(&mut ctl_send, &hello).await?;

    let reply: SyncReply = tokio::time::timeout(Duration::from_secs(60), proto::read_frame(&mut ctl_recv))
        .await
        .map_err(|_| anyhow!("peer timed out preparing sync index"))??;
    if !reply.accept {
        let reason = reply.reason.unwrap_or_default();
        conn.close(0u32.into(), b"skipped");
        // If the peer simply has not configured this folder ID (or is mid-cycle), skip quietly rather than marking an error.
        if reason == "unshared" || reason == "busy" || reason == "paused" {
            return Ok(false);
        }
        bail!("{}", if reason.is_empty() { "peer declined sync".into() } else { reason });
    }

    let root = PathBuf::from(&folder.path);
    let ignore = IgnoreRules::load(&root);
    let (our_want, pulls, mut state_dirty) = plan_sync(folder, &root, &ignore, state, &reply.entries)?;
    proto::write_frame(&mut ctl_send, &SyncWant { want: our_want.clone() }).await?;

    let pulls_arc = Arc::new(pulls);
    let committed = Arc::new(Mutex::new(Vec::<SyncWireEntry>::new()));
    tokio::try_join!(
        send_sync_files(&conn, &root, &ignore, reply.want),
        recv_sync_files(&conn, &root, pulls_arc, committed.clone()),
    )?;

    for entry in committed.lock().unwrap_or_else(|e| e.into_inner()).drain(..) {
        state.entries.insert(entry.path.clone(), entry);
        state_dirty = true;
    }

    proto::write_frame(&mut ctl_send, &Outcome { ok: true, error: None }).await?;
    let _ = ctl_send.finish();
    let peer_outcome: Outcome = tokio::time::timeout(Duration::from_secs(120), proto::read_frame(&mut ctl_recv))
        .await
        .map_err(|_| anyhow!("peer did not confirm sync completion"))??;
    conn.close(0u32.into(), b"synced");
    if !peer_outcome.ok {
        bail!("{}", peer_outcome.error.unwrap_or_else(|| "peer reported sync failure".into()));
    }

    state.last_sync_ms = now_ms();
    if state_dirty || state.last_sync_ms > 0 {
        state.save(state_dir, &folder.id)?;
    }
    Ok(true)
}

/// Handles an incoming `Purpose::Sync` connection from a paired trusted peer.
pub(crate) async fn serve_sync(
    inner: &Arc<Inner>,
    conn: &quinn::Connection,
    ctl_send: &mut quinn::SendStream,
    ctl_recv: &mut quinn::RecvStream,
    peer_id: &str,
    peer_name: &str,
    fp: &str,
    folder_id: String,
    remote_entries: Vec<SyncWireEntry>,
) -> anyhow::Result<()> {
    let reject = |reason: &str| SyncReply { accept: false, reason: Some(reason.to_string()), entries: Vec::new(), want: Vec::new() };
    if !inner.trusts(fp) {
        proto::write_frame(ctl_send, &reject("only trusted devices may synchronize folders")).await?;
        let _ = ctl_send.finish();
        return Ok(());
    }
    let Some((folder, lock)) = inner.sync.folder_and_lock(&folder_id) else {
        proto::write_frame(ctl_send, &reject("unshared")).await?;
        let _ = ctl_send.finish();
        return Ok(());
    };
    if folder.paused {
        proto::write_frame(ctl_send, &reject("paused")).await?;
        let _ = ctl_send.finish();
        return Ok(());
    }
    if !folder.allows_peer(peer_id) {
        proto::write_frame(ctl_send, &reject("unshared")).await?;
        let _ = ctl_send.finish();
        return Ok(());
    }
    let Ok(_guard) = lock.try_lock_owned() else {
        proto::write_frame(ctl_send, &reject("busy")).await?;
        let _ = ctl_send.finish();
        return Ok(());
    };

    let label_peer = if peer_name.is_empty() { peer_id.to_string() } else { peer_name.to_string() };
    inner.sync.set_phase(inner, &folder_id, SyncPhase::Syncing { peer_name: label_peer }, None, None);

    let res: anyhow::Result<(u64, u64, i64)> = async {
        let state_dir = inner.sync.state_dir.clone();
        let my_id = inner.me.id.clone();
        let f_scan = folder.clone();
        let mut state = tokio::task::spawn_blocking(move || scan_and_save(&state_dir, &f_scan, &my_id)).await??;

        let root = PathBuf::from(&folder.path);
        let ignore = IgnoreRules::load(&root);
        let (our_want, pulls, mut state_dirty) = plan_sync(&folder, &root, &ignore, &mut state, &remote_entries)?;
        let our_entries: Vec<SyncWireEntry> = state.entries.values().cloned().collect();

        proto::write_frame(
            ctl_send,
            &SyncReply {
                accept: true,
                reason: None,
                entries: our_entries,
                want: our_want,
            },
        )
        .await?;

        let peer_want: SyncWant = tokio::time::timeout(Duration::from_secs(60), proto::read_frame(ctl_recv))
            .await
            .map_err(|_| anyhow!("peer did not send want list"))??;

        let pulls_arc = Arc::new(pulls);
        let committed = Arc::new(Mutex::new(Vec::<SyncWireEntry>::new()));
        tokio::try_join!(
            send_sync_files(conn, &root, &ignore, peer_want.want),
            recv_sync_files(conn, &root, pulls_arc, committed.clone()),
        )?;

        for entry in committed.lock().unwrap_or_else(|e| e.into_inner()).drain(..) {
            state.entries.insert(entry.path.clone(), entry);
            state_dirty = true;
        }

        let peer_outcome: Outcome = tokio::time::timeout(Duration::from_secs(120), proto::read_frame(ctl_recv))
            .await
            .map_err(|_| anyhow!("peer did not confirm sync completion"))??;
        proto::write_frame(ctl_send, &Outcome { ok: true, error: None }).await?;
        let _ = ctl_send.finish();
        // Let the final frame reach the initiator before its connection closes.
        let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;

        if !peer_outcome.ok {
            bail!("{}", peer_outcome.error.unwrap_or_else(|| "peer reported sync failure".into()));
        }
        state.last_sync_ms = now_ms();
        if state_dirty || state.last_sync_ms > 0 {
            state.save(&inner.sync.state_dir, &folder.id)?;
        }
        let (files, bytes) = state.counts();
        Ok((files, bytes, state.last_sync_ms))
    }
    .await;

    match res {
        Ok((files, bytes, synced_ms)) => {
            inner.sync.set_phase(inner, &folder_id, SyncPhase::Idle, Some((files, bytes)), Some(synced_ms));
            Ok(())
        }
        Err(e) => {
            inner.sync.set_phase(inner, &folder_id, SyncPhase::Error { message: format!("{e:#}") }, None, None);
            Err(e)
        }
    }
}

async fn send_sync_files(conn: &quinn::Connection, root: &Path, ignore: &IgnoreRules, paths: Vec<String>) -> anyhow::Result<()> {
    if paths.is_empty() {
        return Ok(());
    }
    let sem = Arc::new(tokio::sync::Semaphore::new(PARALLEL_STREAMS));
    let mut tasks = Vec::with_capacity(paths.len());
    for rel in paths {
        if proto::safe_parts(&rel).is_none() || is_internal_rel_path(&rel) || ignore.is_ignored(&rel, false) {
            bail!("peer requested disallowed path: {rel}");
        }
        let full = local_path(root, &rel)?;
        let conn = conn.clone();
        let sem = sem.clone();
        tasks.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await?;
            let mut stream = conn.open_uni().await?;
            proto::write_frame(&mut stream, &SyncFileHeader { path: rel.clone() }).await?;
            let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(4);
            let reader = tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
                let mut f = std::fs::File::open(&full).with_context(|| format!("cannot open {}", full.display()))?;
                loop {
                    let mut buf = vec![0u8; BLOCK_SIZE];
                    let n = f.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    buf.truncate(n);
                    if tx.blocking_send(buf).is_err() {
                        break;
                    }
                }
                Ok(())
            });
            while let Some(buf) = rx.recv().await {
                stream.write_all(&buf).await?;
            }
            reader.await??;
            stream.finish()?;
            anyhow::Ok(())
        }));
    }
    for t in tasks {
        t.await??;
    }
    Ok(())
}

async fn recv_sync_files(
    conn: &quinn::Connection,
    root: &Path,
    expected: Arc<HashMap<String, PullTarget>>,
    committed: Arc<Mutex<Vec<SyncWireEntry>>>,
) -> anyhow::Result<()> {
    let needed = expected.len();
    if needed == 0 {
        return Ok(());
    }
    let received_paths = Arc::new(Mutex::new(HashSet::<String>::with_capacity(needed)));
    let mut tasks = Vec::with_capacity(needed);
    for _ in 0..needed {
        let mut stream = tokio::time::timeout(Duration::from_secs(120), conn.accept_uni())
            .await
            .map_err(|_| anyhow!("timed out waiting for incoming file stream"))??;
        let expected = expected.clone();
        let committed = committed.clone();
        let received_paths = received_paths.clone();
        let root = root.to_path_buf();
        tasks.push(tokio::spawn(async move {
            let hdr: SyncFileHeader = proto::read_frame(&mut stream).await?;
            let Some(target) = expected.get(&hdr.path) else {
                bail!("peer sent unrequested file {}", hdr.path);
            };
            {
                let mut seen = received_paths.lock().unwrap_or_else(|e| e.into_inner());
                if !seen.insert(hdr.path.clone()) {
                    bail!("duplicate stream for {}", hdr.path);
                }
            }
            let dst = local_path(&root, &hdr.path)?;
            if let Some(parent) = dst.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let file_name = dst.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "file".into());
            let part_path = dst.with_file_name(format!(".{file_name}{PART}"));

            let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(4);
            let expected_hash = target.entry.hash.clone();
            let expected_mtime = target.entry.mtime;
            let keep_versions = target.keep_versions;
            let rel_for_ver = hdr.path.clone();
            let root_for_ver = root.clone();
            let dst_for_write = dst.clone();
            let part_for_write = part_path.clone();

            let writer = tokio::task::spawn_blocking(move || -> anyhow::Result<(u64, i64)> {
                let res: anyhow::Result<(u64, i64)> = (|| {
                    let mut out = std::fs::File::create(&part_for_write)?;
                    let mut hasher = blake3::Hasher::new();
                    let mut written = 0u64;
                    while let Some(chunk) = rx.blocking_recv() {
                        hasher.update(&chunk);
                        out.write_all(&chunk)?;
                        written += chunk.len() as u64;
                    }
                    out.flush()?;
                    let actual_hash = hasher.finalize().to_hex().to_string();
                    if actual_hash != expected_hash {
                        bail!("hash mismatch for {rel_for_ver} (arrived damaged)");
                    }
                    if expected_mtime > 0
                        && let Some(ts) = UNIX_EPOCH.checked_add(Duration::from_millis(expected_mtime as u64))
                    {
                        let _ = out.set_modified(ts);
                    }
                    drop(out);

                    if dst_for_write.is_file() {
                        archive_version(&root_for_ver, &rel_for_ver, &dst_for_write, keep_versions)?;
                    } else if dst_for_write.is_dir() {
                        let _ = std::fs::remove_dir_all(&dst_for_write);
                    }
                    std::fs::rename(&part_for_write, &dst_for_write)?;
                    let meta = std::fs::symlink_metadata(&dst_for_write)?;
                    Ok((written, mtime_ms(&meta)))
                })();
                if res.is_err() {
                    let _ = std::fs::remove_file(&part_for_write);
                }
                res
            });

            let mut total_read = 0u64;
            while let Some(chunk) = stream.read_chunk(BLOCK_SIZE, true).await? {
                total_read += chunk.bytes.len() as u64;
                if total_read > target.entry.size.saturating_add(1 << 20) {
                    bail!("peer sent more bytes than declared for {}", hdr.path);
                }
                if tx.send(chunk.bytes.to_vec()).await.is_err() {
                    break;
                }
            }
            drop(tx);
            let (written, actual_mtime) = writer.await??;

            let mut saved = target.entry.clone();
            saved.size = written;
            saved.mtime = actual_mtime;
            committed.lock().unwrap_or_else(|e| e.into_inner()).push(saved);
            anyhow::Ok(())
        }));
    }
    for t in tasks {
        t.await??;
    }
    Ok(())
}

// -------------------------------------------------------------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignore_rules_match_wow_config_globs_and_negations() {
        let rules = IgnoreRules::parse(
            r#"
            // Syncthing-style comment: machine-local WoW graphics config
            /Config.wtf
            # Gitignore-style comment
            *.tmp
            Cache/
            SavedVariables/*.bak
            !SavedVariables/Keep.bak
            "#,
        );
        // Root-anchored `/Config.wtf` ignores root Config.wtf (case-insensitively), NOT nested `Account/Config.wtf`.
        assert!(rules.is_ignored("Config.wtf", false));
        assert!(rules.is_ignored("config.WTF", false));
        assert!(!rules.is_ignored("Account/567872268#1/Config.wtf", false));
        assert!(!rules.is_ignored("Account/567872268#1/config-cache.wtf", false));

        // Basename wildcard `*.tmp` matches anywhere.
        assert!(rules.is_ignored("foo.tmp", false));
        assert!(rules.is_ignored("Account/sub/bar.TMP", false));

        // Directory rule `Cache/` matches directories and anything inside them, not a regular file named `Cache`.
        assert!(!rules.is_ignored("Cache", false));
        assert!(rules.is_ignored("Cache", true));
        assert!(rules.is_ignored("Cache/adb/wdb.bin", false));

        // Subpath glob + `!` negation.
        assert!(rules.is_ignored("SavedVariables/ElvUI.bak", false));
        assert!(!rules.is_ignored("SavedVariables/Keep.bak", false));

        // Internal Ferry and Syncthing metadata files are always ignored.
        assert!(rules.is_ignored(".ferryignore", false));
        assert!(rules.is_ignored(".ferryversions/Clicked~123.lua", false));
        assert!(rules.is_ignored(".stignore", false));
        assert!(rules.is_ignored(".stfolder/marker", false));
        assert!(rules.is_ignored("Account/.Clicked.lua..ferrying", false));
    }

    #[test]
    fn causal_vector_clocks_order_and_converge_deterministically() {
        let a1 = BTreeMap::from([("A".to_string(), 1)]);
        let b1 = BTreeMap::from([("B".to_string(), 1)]);
        let ab = BTreeMap::from([("A".to_string(), 1), ("B".to_string(), 1)]);

        assert_eq!(compare_versions(&a1, &a1), VersionCmp::Equal);
        assert_eq!(compare_versions(&ab, &a1), VersionCmp::LocalNewer);
        assert_eq!(compare_versions(&a1, &ab), VersionCmp::RemoteNewer);
        assert_eq!(compare_versions(&a1, &b1), VersionCmp::Concurrent);

        // Merging concurrent clocks from either side yields the exact same vector clock.
        let m_from_a = merge_clocks(&a1, &b1, Some("A"));
        let m_from_b = merge_clocks(&b1, &a1, Some("A"));
        assert_eq!(m_from_a, m_from_b);
        assert_eq!(compare_versions(&m_from_a, &a1), VersionCmp::LocalNewer);
        assert_eq!(compare_versions(&m_from_a, &b1), VersionCmp::LocalNewer);
    }

    #[test]
    fn archive_version_keeps_only_latest_n_copies() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("Account").join("ElvUI.lua");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        for i in 1..=5 {
            std::fs::write(&file, format!("v{i}")).unwrap();
            archive_version(dir.path(), "Account/ElvUI.lua", &file, 3).unwrap();
        }
        let ver_dir = dir.path().join(VERSIONS_DIR).join("Account");
        let mut kept: Vec<_> = std::fs::read_dir(&ver_dir).unwrap().flatten().map(|e| std::fs::read_to_string(e.path()).unwrap()).collect();
        kept.sort();
        assert_eq!(kept, vec!["v3", "v4", "v5"]);
    }
}
