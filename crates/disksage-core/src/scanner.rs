use crate::models::{DirSummary, PermissionBlindspot, ScanReport, VolumeOverview};
use crate::safety;
use crate::store::DataStore;
use anyhow::{bail, Context, Result};
use jwalk::rayon::ThreadPoolBuilder;
use jwalk::{ClientState, Parallelism, WalkDirGeneric};
use std::collections::{BTreeMap, HashMap, HashSet};
#[cfg(target_os = "macos")]
use std::ffi::CStr;
use std::ffi::CString;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

#[cfg(target_os = "macos")]
const SF_DATALESS: u32 = 0x4000_0000;
const SPARSE_MIN_LOGICAL_BYTES: u64 = 100 * 1024 * 1024;
const MAX_SNAPSHOT_JSON_BYTES: usize = 4_800_000;
const PROGRESS_INTERVAL_ENTRIES: u64 = 512;
const INODE_SHARDS: usize = 64;

/// Configuration options for filesystem scanning.
#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub roots: Vec<PathBuf>,
    pub max_depth_in_snapshot: usize,
    pub top_n_dirs: usize,
    pub skip_exact: HashSet<PathBuf>,
}

impl ScanOptions {
    /// Build default macOS scan roots and safe skip exclusions for `home`.
    pub fn default_macos(home: &Path) -> Self {
        let mut skip_exact = HashSet::new();
        skip_exact.insert(PathBuf::from("/dev"));
        skip_exact.insert(PathBuf::from("/Volumes"));
        skip_exact.insert(PathBuf::from("/System/Volumes"));
        skip_exact.insert(home.join("Library/Developer/CoreDevice/DeviceFS"));

        Self {
            roots: vec![
                home.to_path_buf(),
                PathBuf::from("/Applications"),
                PathBuf::from("/Library"),
                PathBuf::from("/opt"),
                PathBuf::from("/usr/local"),
                PathBuf::from("/private/var"),
            ],
            max_depth_in_snapshot: 3,
            top_n_dirs: 200,
            skip_exact,
        }
    }

    /// Build scan options targeting explicit `roots` with default snapshot pruning limits.
    pub fn for_roots(roots: Vec<PathBuf>) -> Self {
        Self {
            roots,
            max_depth_in_snapshot: 3,
            top_n_dirs: 200,
            skip_exact: HashSet::new(),
        }
    }
}

/// Live progress snapshot emitted during filesystem scanning.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ScanProgress {
    pub dirs_scanned: u64,
    pub files_scanned: u64,
    pub bytes_counted: u64,
    pub current_root: String,
}

#[derive(Default, Debug)]
struct EntryMeta {
    skip: bool,
    is_dir: bool,
    physical_bytes: u64,
    logical_bytes: u64,
    mtime: i64,
    sparse: bool,
    category: Option<&'static str>,
    blindspot: Option<PermissionBlindspot>,
}

#[derive(Default, Debug)]
struct ScanClientState;

impl ClientState for ScanClientState {
    type ReadDirState = ();
    type DirEntryState = EntryMeta;
}

struct ShardedInodeSet {
    shards: Vec<Mutex<HashSet<(u64, u64)>>>,
}

impl ShardedInodeSet {
    fn new() -> Self {
        let mut shards = Vec::with_capacity(INODE_SHARDS);
        for _ in 0..INODE_SHARDS {
            shards.push(Mutex::new(HashSet::new()));
        }
        Self { shards }
    }

    fn insert(&self, dev: u64, ino: u64) -> bool {
        let hash = ino.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ dev;
        let idx = (hash as usize) % self.shards.len();
        let mut guard = self.shards[idx]
            .lock()
            .expect("inode dedup shard mutex poisoned");
        guard.insert((dev, ino))
    }
}

struct DirNode {
    path: PathBuf,
    depth: usize,
    parent_idx: Option<usize>,
    children: Vec<usize>,
    physical_bytes: u64,
    logical_bytes: u64,
    file_count: u64,
    last_modified_ts: i64,
    sparse: bool,
}

struct RootWalkResult {
    nodes: Vec<DirNode>,
    category_bytes: BTreeMap<String, u64>,
    blindspots: Vec<PermissionBlindspot>,
    accounted_bytes: u64,
}

struct ProgressTracker<'a> {
    dirs_scanned: AtomicU64,
    files_scanned: AtomicU64,
    bytes_counted: AtomicU64,
    entries_seen: AtomicU64,
    callback: Option<&'a (dyn Fn(ScanProgress) + Send + Sync)>,
    emit_lock: Mutex<()>,
}

impl<'a> ProgressTracker<'a> {
    fn new(callback: Option<&'a (dyn Fn(ScanProgress) + Send + Sync)>) -> Self {
        Self {
            dirs_scanned: AtomicU64::new(0),
            files_scanned: AtomicU64::new(0),
            bytes_counted: AtomicU64::new(0),
            entries_seen: AtomicU64::new(0),
            callback,
            emit_lock: Mutex::new(()),
        }
    }

    fn record_dir(&self, root_label: &str) {
        self.dirs_scanned.fetch_add(1, Ordering::Relaxed);
        self.maybe_emit(root_label);
    }

    fn record_file(&self, bytes: u64, root_label: &str) {
        self.files_scanned.fetch_add(1, Ordering::Relaxed);
        self.bytes_counted.fetch_add(bytes, Ordering::Relaxed);
        self.maybe_emit(root_label);
    }

    fn maybe_emit(&self, root_label: &str) {
        let Some(cb) = self.callback else {
            return;
        };
        let seen = self.entries_seen.fetch_add(1, Ordering::Relaxed) + 1;
        if seen.is_multiple_of(PROGRESS_INTERVAL_ENTRIES) {
            self.emit_now(cb, root_label);
        }
    }

    fn emit_final(&self, root_label: &str) {
        if let Some(cb) = self.callback {
            self.emit_now(cb, root_label);
        }
    }

    fn emit_now(&self, cb: &(dyn Fn(ScanProgress) + Send + Sync), root_label: &str) {
        let _guard = self.emit_lock.lock().expect("progress lock poisoned");
        cb(ScanProgress {
            dirs_scanned: self.dirs_scanned.load(Ordering::Relaxed),
            files_scanned: self.files_scanned.load(Ordering::Relaxed),
            bytes_counted: self.bytes_counted.load(Ordering::Relaxed),
            current_root: root_label.to_string(),
        });
    }
}

/// Scan configured roots in parallel using physical block accounting (`st_blocks * 512`),
/// hardlink deduplication, symlink non-traversal, and macOS `SF_DATALESS` skipping.
pub fn scan_filesystem(
    opts: &ScanOptions,
    on_progress: Option<&(dyn Fn(ScanProgress) + Send + Sync)>,
) -> Result<ScanReport> {
    let start = Instant::now();
    let pool = build_rayon_pool()?;
    let seen_inodes = Arc::new(ShardedInodeSet::new());
    let skip_exact = Arc::new(opts.skip_exact.clone());
    let progress = ProgressTracker::new(on_progress);

    let active_roots = deduplicate_roots(&opts.roots, &skip_exact);
    let root_results = std::thread::scope(|scope| {
        let handles: Vec<_> = active_roots
            .iter()
            .map(|root| {
                let pool = Arc::clone(&pool);
                let seen_inodes = Arc::clone(&seen_inodes);
                let skip_exact = Arc::clone(&skip_exact);
                let progress_ref = &progress;
                scope.spawn(move || {
                    walk_single_root(root, &skip_exact, &seen_inodes, Some(progress_ref), &pool)
                })
            })
            .collect();

        handles
            .into_iter()
            .map(|h| h.join().expect("scanner worker thread panicked"))
            .collect::<Vec<_>>()
    });

    let last_root_label = active_roots
        .last()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    progress.emit_final(&last_root_label);

    let mut category_bytes: BTreeMap<String, u64> = BTreeMap::new();
    let mut blindspots_by_path: BTreeMap<PathBuf, PermissionBlindspot> = BTreeMap::new();
    let mut total_accounted_bytes: u64 = 0;

    for res in &root_results {
        total_accounted_bytes = total_accounted_bytes.saturating_add(res.accounted_bytes);
        for (cat, bytes) in &res.category_bytes {
            if *bytes > 0 {
                *category_bytes.entry(cat.clone()).or_insert(0) += *bytes;
            }
        }
        for bs in &res.blindspots {
            blindspots_by_path
                .entry(bs.path.clone())
                .or_insert_with(|| bs.clone());
        }
    }

    let volume_probe_path = select_volume_probe_path(&opts.roots);
    let mut volume = query_volume_overview(&volume_probe_path);
    volume.accounted_bytes = total_accounted_bytes;
    volume.unaccounted_gap_bytes = volume.used_bytes.saturating_sub(total_accounted_bytes);

    let scan_id = format!(
        "scan-{}-{}",
        chrono::Utc::now().format("%Y%m%d-%H%M%S"),
        &uuid::Uuid::new_v4().to_string()[..8]
    );

    let mut report = ScanReport {
        scan_id,
        created_at: chrono::Utc::now().to_rfc3339(),
        elapsed_ms: start.elapsed().as_millis() as u64,
        roots: opts.roots.clone(),
        volume,
        category_bytes,
        blindspots: blindspots_by_path.into_values().collect(),
        top_dirs: build_top_dirs(&root_results, opts.max_depth_in_snapshot, opts.top_n_dirs),
        inspected_paths: Vec::new(),
        candidates: Vec::new(),
    };

    enforce_snapshot_size_budget(&mut report);
    Ok(report)
}

/// Inspect a single directory on demand up to `max_depth` levels of children.
///
/// When `store` and `scan_id` are supplied, `dir` and its immediate child directories
/// are registered in `scan.inspected_paths` and persisted for provenance validation.
pub fn inspect_directory(
    dir: &Path,
    max_depth: usize,
    store: Option<(&DataStore, &str)>,
) -> Result<DirSummary> {
    let abs_dir = if dir.is_absolute() {
        safety::lexical_normalize(dir)
    } else {
        safety::lexical_normalize(
            &std::env::current_dir()
                .context("failed to resolve current directory")?
                .join(dir),
        )
    };
    let meta = fs::symlink_metadata(&abs_dir)
        .with_context(|| format!("failed to inspect directory {}", abs_dir.display()))?;
    if meta.file_type().is_symlink() {
        bail!("refusing to follow symlink directory {}", abs_dir.display());
    }
    if !meta.is_dir() {
        bail!("path is not a directory: {}", abs_dir.display());
    }

    let pool = build_rayon_pool()?;
    let seen_inodes = Arc::new(ShardedInodeSet::new());
    let skip_exact = Arc::new(HashSet::new());
    let result = walk_single_root(&abs_dir, &skip_exact, &seen_inodes, None, &pool);

    if result.nodes.is_empty() {
        if let Some(bs) = result.blindspots.first() {
            bail!(
                "permission denied reading {}: {}",
                bs.path.display(),
                bs.error
            );
        }
        bail!("failed to read directory {}", abs_dir.display());
    }

    if let Some(bs) = result.blindspots.iter().find(|b| b.path == abs_dir) {
        bail!(
            "permission denied reading {}: {}",
            abs_dir.display(),
            bs.error
        );
    }

    let summary = build_dir_summary(&result.nodes, 0, max_depth, usize::MAX);

    if let Some((data_store, scan_id)) = store {
        let mut scan = data_store.load_scan(scan_id)?;
        register_inspected_path(&mut scan.inspected_paths, abs_dir);
        for child in &summary.children {
            register_inspected_path(&mut scan.inspected_paths, child.path.clone());
        }
        data_store.save_scan(&scan)?;
    }

    Ok(summary)
}

/// Query filesystem capacity via `libc::statvfs` and macOS Time Machine local snapshots.
pub fn query_volume_overview(mount: &Path) -> VolumeOverview {
    let probe = resolve_existing_probe(mount);
    let Ok(c_path) = CString::new(probe.as_os_str().as_bytes()) else {
        return VolumeOverview {
            mount_point: mount.to_path_buf(),
            ..Default::default()
        };
    };

    let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
    let vfs_rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut vfs) };
    if vfs_rc != 0 {
        return VolumeOverview {
            mount_point: mount.to_path_buf(),
            ..Default::default()
        };
    }

    let block_size = if vfs.f_frsize > 0 {
        vfs.f_frsize as u64
    } else {
        vfs.f_bsize as u64
    };
    let total_bytes = (vfs.f_blocks as u64).saturating_mul(block_size);
    let free_bytes = (vfs.f_bavail as u64).saturating_mul(block_size);
    let used_bytes = total_bytes.saturating_sub((vfs.f_bfree as u64).saturating_mul(block_size));

    let mount_point = resolve_mount_point(&c_path, mount);
    let tm_snapshots = query_tm_local_snapshots(&mount_point);

    VolumeOverview {
        mount_point,
        total_bytes,
        used_bytes,
        free_bytes,
        accounted_bytes: 0,
        unaccounted_gap_bytes: used_bytes,
        tm_snapshots,
    }
}

fn build_rayon_pool() -> Result<Arc<jwalk::rayon::ThreadPool>> {
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(2, 16);
    Ok(Arc::new(
        ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .context("failed to build scanner rayon threadpool")?,
    ))
}

fn normalize_root_for_dedup(path: &Path) -> PathBuf {
    if path.is_absolute() {
        safety::normalize_for_match(path)
    } else if let Ok(cwd) = std::env::current_dir() {
        safety::normalize_for_match(&cwd.join(path))
    } else {
        safety::normalize_for_match(path)
    }
}

fn deduplicate_roots(roots: &[PathBuf], skip_exact: &HashSet<PathBuf>) -> Vec<PathBuf> {
    let norm_skips: HashSet<PathBuf> = skip_exact
        .iter()
        .map(|p| normalize_root_for_dedup(p))
        .collect();

    let mut candidates: Vec<(PathBuf, PathBuf)> = roots
        .iter()
        .filter_map(|root| {
            let norm = normalize_root_for_dedup(root);
            if skip_exact.contains(root) || norm_skips.contains(&norm) {
                None
            } else {
                Some((root.clone(), norm))
            }
        })
        .collect();

    // Sort shallowest/shortest first so ancestor roots precede descendants.
    candidates.sort_by(|a, b| {
        a.1.components()
            .count()
            .cmp(&b.1.components().count())
            .then_with(|| a.1.as_os_str().len().cmp(&b.1.as_os_str().len()))
            .then_with(|| a.1.cmp(&b.1))
    });

    let mut kept: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(candidates.len());
    for (orig, norm) in candidates {
        let covered_by_kept = kept.iter().any(|(_, kept_norm)| {
            if &norm == kept_norm {
                return true;
            }
            if !norm.starts_with(kept_norm) {
                return false;
            }
            let bypassed_via_skip = norm_skips.iter().any(|skip| {
                skip != kept_norm && skip.starts_with(kept_norm) && norm.starts_with(skip)
            });
            !bypassed_via_skip
        });
        if !covered_by_kept {
            kept.push((orig, norm));
        }
    }

    kept.into_iter().map(|(orig, _)| orig).collect()
}

fn walk_single_root(
    root: &Path,
    skip_exact: &Arc<HashSet<PathBuf>>,
    seen_inodes: &Arc<ShardedInodeSet>,
    progress: Option<&ProgressTracker<'_>>,
    pool: &Arc<jwalk::rayon::ThreadPool>,
) -> RootWalkResult {
    let mut result = RootWalkResult {
        nodes: Vec::new(),
        category_bytes: BTreeMap::new(),
        blindspots: Vec::new(),
        accounted_bytes: 0,
    };

    let root_meta = match fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return result,
        Err(err) => {
            if is_permission_error(&err) {
                result
                    .blindspots
                    .push(make_blindspot(root.to_path_buf(), &err));
            }
            return result;
        }
    };

    if root_meta.file_type().is_symlink() {
        return result;
    }

    if root_meta.file_type().is_file() {
        let meta_info = measure_file_meta(root, &root_meta, seen_inodes);
        let phys = meta_info.physical_bytes;
        if phys > 0 {
            let cat = meta_info.category.unwrap_or("other");
            *result.category_bytes.entry(cat.to_string()).or_insert(0) += phys;
            result.accounted_bytes = phys;
        }
        if let Some(p) = progress {
            p.record_file(phys, &root.to_string_lossy());
        }
        return result;
    }

    if !root_meta.is_dir() {
        return result;
    }

    let root_dev = root_meta.dev();
    let root_label = root.to_string_lossy().into_owned();
    let skip_set = Arc::clone(skip_exact);
    let inodes = Arc::clone(seen_inodes);

    let walker = WalkDirGeneric::<ScanClientState>::new(root)
        .follow_links(false)
        .skip_hidden(false)
        .parallelism(Parallelism::RayonExistingPool {
            pool: Arc::clone(pool),
            busy_timeout: None,
        })
        .process_read_dir(move |_depth, _parent_path, _state, children| {
            for item in children.iter_mut() {
                let Ok(entry) = item else {
                    continue;
                };
                populate_entry_meta(entry, root_dev, &skip_set, &inodes);
            }
        });

    let mut dir_map: HashMap<PathBuf, usize> = HashMap::new();

    for item in walker {
        match item {
            Err(err) => {
                if let Some(io_err) = err.io_error() {
                    if is_permission_error(io_err) {
                        let err_path = err.path().unwrap_or(root).to_path_buf();
                        result.blindspots.push(make_blindspot(err_path, io_err));
                    }
                }
            }
            Ok(mut entry) => {
                if let Some(ref err) = entry.read_children_error {
                    if let Some(io_err) = err.io_error() {
                        if is_permission_error(io_err) {
                            let err_path = err
                                .path()
                                .map(Path::to_path_buf)
                                .unwrap_or_else(|| entry.path());
                            result.blindspots.push(make_blindspot(err_path, io_err));
                        }
                    }
                }

                if let Some(bs) = entry.client_state.blindspot.take() {
                    result.blindspots.push(bs);
                }

                if entry.client_state.skip {
                    continue;
                }

                let entry_path = entry.path();
                if entry.client_state.is_dir {
                    let parent_idx = if entry.depth == 0 {
                        None
                    } else {
                        dir_map.get(entry.parent_path()).copied()
                    };
                    if entry.depth > 0 && parent_idx.is_none() {
                        continue;
                    }
                    let idx = result.nodes.len();
                    result.nodes.push(DirNode {
                        path: entry_path.clone(),
                        depth: entry.depth,
                        parent_idx,
                        children: Vec::new(),
                        physical_bytes: 0,
                        logical_bytes: 0,
                        file_count: 0,
                        last_modified_ts: entry.client_state.mtime,
                        sparse: false,
                    });
                    if let Some(p_idx) = parent_idx {
                        result.nodes[p_idx].children.push(idx);
                    }
                    dir_map.insert(entry_path, idx);
                    if let Some(p) = progress {
                        p.record_dir(&root_label);
                    }
                } else {
                    let parent_path = if entry.depth == 0 {
                        root
                    } else {
                        entry.parent_path()
                    };
                    let Some(&p_idx) = dir_map.get(parent_path) else {
                        continue;
                    };
                    let phys = entry.client_state.physical_bytes;
                    let logical = entry.client_state.logical_bytes;
                    let node = &mut result.nodes[p_idx];
                    node.physical_bytes = node.physical_bytes.saturating_add(phys);
                    node.logical_bytes = node.logical_bytes.saturating_add(logical);
                    node.file_count = node.file_count.saturating_add(1);
                    node.last_modified_ts = node.last_modified_ts.max(entry.client_state.mtime);
                    node.sparse |= entry.client_state.sparse;

                    if phys > 0 {
                        let cat = entry.client_state.category.unwrap_or("other");
                        *result.category_bytes.entry(cat.to_string()).or_insert(0) += phys;
                        result.accounted_bytes = result.accounted_bytes.saturating_add(phys);
                    }
                    if let Some(p) = progress {
                        p.record_file(phys, &root_label);
                    }
                }
            }
        }
    }

    // Roll up totals bottom-up; DFS pre-order ensures `parent_idx < idx` for every child.
    for idx in (1..result.nodes.len()).rev() {
        let Some(p_idx) = result.nodes[idx].parent_idx else {
            continue;
        };
        let (phys, logical, files, mtime, sparse) = {
            let child = &result.nodes[idx];
            (
                child.physical_bytes,
                child.logical_bytes,
                child.file_count,
                child.last_modified_ts,
                child.sparse,
            )
        };
        let parent = &mut result.nodes[p_idx];
        parent.physical_bytes = parent.physical_bytes.saturating_add(phys);
        parent.logical_bytes = parent.logical_bytes.saturating_add(logical);
        parent.file_count = parent.file_count.saturating_add(files);
        parent.last_modified_ts = parent.last_modified_ts.max(mtime);
        parent.sparse |= sparse;
    }

    result
}

fn populate_entry_meta(
    entry: &mut jwalk::DirEntry<ScanClientState>,
    root_dev: u64,
    skip_exact: &HashSet<PathBuf>,
    seen_inodes: &ShardedInodeSet,
) {
    let path = entry.path();
    if entry.depth > 0 && skip_exact.contains(&path) {
        entry.read_children_path = None;
        entry.client_state.skip = true;
        return;
    }

    if entry.file_type.is_symlink() {
        entry.read_children_path = None;
        entry.client_state.skip = true;
        return;
    }

    if entry.file_type.is_dir() {
        match entry.metadata() {
            Ok(meta) => {
                if meta.dev() != root_dev {
                    entry.read_children_path = None;
                    entry.client_state.skip = true;
                    return;
                }
                entry.client_state.is_dir = true;
                entry.client_state.mtime = meta.mtime();
            }
            Err(err) => {
                entry.read_children_path = None;
                entry.client_state.skip = true;
                if let Some(io_err) = err.io_error() {
                    if is_permission_error(io_err) {
                        entry.client_state.blindspot = Some(make_blindspot(path, io_err));
                    }
                }
            }
        }
        return;
    }

    if entry.file_type.is_file() {
        match entry.metadata() {
            Ok(meta) => {
                if meta.dev() != root_dev {
                    entry.client_state.skip = true;
                    return;
                }
                entry.client_state = measure_file_meta(&path, &meta, seen_inodes);
            }
            Err(err) => {
                entry.client_state.skip = true;
                if let Some(io_err) = err.io_error() {
                    if is_permission_error(io_err) {
                        entry.client_state.blindspot = Some(make_blindspot(path, io_err));
                    }
                }
            }
        }
        return;
    }

    entry.client_state.skip = true;
}

fn measure_file_meta(path: &Path, meta: &fs::Metadata, seen_inodes: &ShardedInodeSet) -> EntryMeta {
    let dataless = is_dataless_file(meta);
    let logical = meta.size();
    let raw_phys = if dataless {
        0
    } else {
        meta.blocks().saturating_mul(512)
    };
    let sparse = !dataless && is_sparse_file(logical, raw_phys);
    let counted = if meta.nlink() > 1 {
        seen_inodes.insert(meta.dev(), meta.ino())
    } else {
        true
    };
    EntryMeta {
        skip: false,
        is_dir: false,
        physical_bytes: if counted { raw_phys } else { 0 },
        logical_bytes: if counted { logical } else { 0 },
        mtime: meta.mtime(),
        sparse,
        category: Some(classify_path(path)),
        blindspot: None,
    }
}

fn is_dataless_file(meta: &fs::Metadata) -> bool {
    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt as MacosMetadataExt;
        is_dataless_flags(meta.st_flags())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = meta;
        false
    }
}

#[cfg(any(target_os = "macos", test))]
fn is_dataless_flags(flags: u32) -> bool {
    #[cfg(target_os = "macos")]
    {
        flags & SF_DATALESS != 0
    }
    #[cfg(not(target_os = "macos"))]
    {
        flags & 0x4000_0000 != 0
    }
}

fn is_sparse_file(logical_bytes: u64, physical_bytes: u64) -> bool {
    logical_bytes >= SPARSE_MIN_LOGICAL_BYTES
        && (logical_bytes as u128).saturating_mul(2) > (physical_bytes as u128).saturating_mul(3)
}

fn is_permission_error(err: &std::io::Error) -> bool {
    err.kind() == ErrorKind::PermissionDenied
        || matches!(err.raw_os_error(), Some(libc::EACCES | libc::EPERM))
}

fn make_blindspot(path: PathBuf, err: &std::io::Error) -> PermissionBlindspot {
    let path_str = path.to_string_lossy();
    let (kind, guidance) = if path_str.contains("com.tencent.xinWeChat") {
        (
            "tcc_wechat",
            "macOS TCC blocked access to WeChat container. Grant Full Disk Access to your terminal app in System Settings -> Privacy & Security -> Full Disk Access, or pass the WeChat files path manually.",
        )
    } else if path
        .components()
        .any(|c| matches!(c, Component::Normal(name) if name == ".Trash"))
    {
        (
            "tcc_trash",
            "macOS TCC blocked access to Trash (~/.Trash). Grant Full Disk Access to your terminal app in System Settings -> Privacy & Security -> Full Disk Access.",
        )
    } else if path_str.contains("Safari") {
        (
            "tcc_safari",
            "macOS TCC blocked access to Safari data. Grant Full Disk Access to your terminal app in System Settings -> Privacy & Security -> Full Disk Access.",
        )
    } else if path_str.contains("MobileSync") {
        (
            "tcc_mobilesync",
            "macOS TCC blocked access to iOS MobileSync backups. Grant Full Disk Access to your terminal app in System Settings -> Privacy & Security -> Full Disk Access.",
        )
    } else {
        (
            "permission_denied",
            "Insufficient permissions for current unprivileged user. Grant Full Disk Access if TCC-protected, or inspect manually without elevated privileges.",
        )
    };

    PermissionBlindspot {
        path,
        kind: kind.to_string(),
        error: err.to_string(),
        guidance: guidance.to_string(),
    }
}

fn classify_path(path: &Path) -> &'static str {
    let s = path.to_string_lossy();

    if s.contains("/Containers/com.docker.docker")
        || s.contains("/.docker/")
        || s.contains("/var/lib/docker")
        || path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "Docker.raw")
    {
        return "docker";
    }

    if s.contains("/.cache/huggingface")
        || s.contains("/Library/Caches/huggingface")
        || s.contains("/.ollama/")
        || s.contains("/.cache/lm-studio")
        || s.contains("/.cache/whisper")
        || s.contains("/.cache/modelscope")
        || s.contains("/.opensingertrain")
        || has_ext(path, &["safetensors", "gguf", "ggml", "ckpt"])
    {
        return "ai_models";
    }

    const BUILD_COMPONENTS: &[&str] = &[
        "target",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        "build",
        ".build",
        "DerivedData",
        "dist",
        ".next",
        ".nuxt",
        "cmake-build-debug",
        "cmake-build-release",
    ];
    if path.components().any(|c| {
        matches!(c, Component::Normal(name) if name.to_str().is_some_and(|n| BUILD_COMPONENTS.contains(&n)))
    }) {
        return "build_artifacts";
    }

    if s.contains("/.cache/")
        || s.contains("/Library/Caches/")
        || s.contains("/.npm/")
        || s.contains("/.pnpm")
        || s.contains("/Library/pnpm/")
        || s.contains("/.cargo/registry")
        || s.contains("/.cargo/git")
        || s.contains("/.m2/repository")
        || s.contains("/.gradle/caches")
        || s.contains("/go/pkg/mod")
        || s.contains("/miniconda3/pkgs")
        || s.contains("/anaconda3/pkgs")
        || s.contains("/Homebrew")
        || s.contains("/Cellar/")
    {
        return "dev_cache";
    }

    if s.starts_with("/Applications/") || s.contains("/Applications/") || s.contains(".app/") {
        return "applications";
    }

    if s.contains("/Documents/")
        || s.contains("/Desktop/")
        || s.contains("/Downloads/")
        || has_ext(
            path,
            &[
                "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "pages", "numbers", "key",
                "md", "txt", "csv", "zip", "rar", "7z", "tar", "gz", "mp4", "mov", "mkv", "jpg",
                "jpeg", "png", "heic", "wav", "mp3", "dwg", "dxf",
            ],
        )
    {
        return "documents";
    }

    if (s.contains("/Library/") && !s.contains("/var/folders/"))
        || s.starts_with("/private/var/db/")
        || s.starts_with("/private/var/vm/")
        || s.starts_with("/private/var/log/")
        || s.starts_with("/usr/local/")
        || s.starts_with("/opt/")
    {
        return "system_app_data";
    }

    "other"
}

fn has_ext(path: &Path, exts: &[&str]) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    exts.iter()
        .any(|candidate| ext.eq_ignore_ascii_case(candidate))
}

fn build_top_dirs(
    results: &[RootWalkResult],
    max_depth_in_snapshot: usize,
    top_n_dirs: usize,
) -> Vec<DirSummary> {
    if top_n_dirs == 0 {
        return Vec::new();
    }

    struct RankedNode<'a> {
        root_idx: usize,
        node_idx: usize,
        physical_bytes: u64,
        depth: usize,
        path: &'a Path,
    }

    let mut all_nodes: Vec<RankedNode<'_>> = Vec::new();
    for (root_idx, res) in results.iter().enumerate() {
        for (node_idx, node) in res.nodes.iter().enumerate() {
            all_nodes.push(RankedNode {
                root_idx,
                node_idx,
                physical_bytes: node.physical_bytes,
                depth: node.depth,
                path: &node.path,
            });
        }
    }

    all_nodes.sort_by(|a, b| {
        b.physical_bytes
            .cmp(&a.physical_bytes)
            .then_with(|| a.depth.cmp(&b.depth))
            .then_with(|| a.path.cmp(b.path))
    });

    all_nodes
        .into_iter()
        .take(top_n_dirs)
        .map(|ranked| {
            let nodes = &results[ranked.root_idx].nodes;
            let depth_limit = if ranked.depth == 0 {
                max_depth_in_snapshot
            } else {
                max_depth_in_snapshot.min(2)
            };
            let max_children = if ranked.depth == 0 { 32 } else { 16 };
            build_dir_summary(nodes, ranked.node_idx, depth_limit, max_children)
        })
        .collect()
}

fn build_dir_summary(
    nodes: &[DirNode],
    idx: usize,
    remaining_depth: usize,
    max_children: usize,
) -> DirSummary {
    let node = &nodes[idx];
    let children = if remaining_depth == 0 || max_children == 0 || node.children.is_empty() {
        Vec::new()
    } else {
        let mut child_indices = node.children.clone();
        child_indices.sort_by(|&a, &b| {
            nodes[b]
                .physical_bytes
                .cmp(&nodes[a].physical_bytes)
                .then_with(|| nodes[a].path.cmp(&nodes[b].path))
        });
        let next_cap = if max_children == usize::MAX {
            usize::MAX
        } else {
            (max_children / 2).max(4)
        };
        child_indices
            .into_iter()
            .take(max_children)
            .map(|c_idx| build_dir_summary(nodes, c_idx, remaining_depth - 1, next_cap))
            .collect()
    };

    DirSummary {
        path: node.path.clone(),
        physical_bytes: node.physical_bytes,
        logical_bytes: node.logical_bytes,
        file_count: node.file_count,
        last_modified_ts: node.last_modified_ts,
        sparse: node.sparse,
        children,
    }
}

fn enforce_snapshot_size_budget(report: &mut ScanReport) {
    let serialized_len =
        |r: &ScanReport| serde_json::to_vec_pretty(r).map(|v| v.len()).unwrap_or(0);
    if serialized_len(report) <= MAX_SNAPSHOT_JSON_BYTES {
        return;
    }

    // First trim nested children on non-root top_dirs entries while keeping root trees intact.
    let roots = report.roots.clone();
    for dir in report.top_dirs.iter_mut() {
        if !roots.contains(&dir.path) {
            for child in &mut dir.children {
                child.children.clear();
            }
        }
    }
    if serialized_len(report) <= MAX_SNAPSHOT_JSON_BYTES {
        return;
    }

    for max_depth in [2usize, 1, 0] {
        for dir in &mut report.top_dirs {
            prune_dir_summary_depth(dir, max_depth);
        }
        if serialized_len(report) <= MAX_SNAPSHOT_JSON_BYTES {
            return;
        }
    }

    while report.top_dirs.len() > 20 && serialized_len(report) > MAX_SNAPSHOT_JSON_BYTES {
        report.top_dirs.pop();
    }
}

fn prune_dir_summary_depth(dir: &mut DirSummary, remaining_depth: usize) {
    if remaining_depth == 0 {
        dir.children.clear();
        return;
    }
    for child in &mut dir.children {
        prune_dir_summary_depth(child, remaining_depth - 1);
    }
}

fn register_inspected_path(inspected: &mut Vec<PathBuf>, path: PathBuf) {
    if !inspected.contains(&path) {
        inspected.push(path);
    }
}

fn select_volume_probe_path(roots: &[PathBuf]) -> PathBuf {
    for root in roots {
        if fs::symlink_metadata(root).is_ok() {
            return root.clone();
        }
    }
    #[cfg(target_os = "macos")]
    if Path::new("/System/Volumes/Data").exists() {
        return PathBuf::from("/System/Volumes/Data");
    }
    PathBuf::from("/")
}

fn resolve_existing_probe(mount: &Path) -> PathBuf {
    for cand in std::iter::once(mount).chain(mount.ancestors().skip(1)) {
        if !cand.as_os_str().is_empty() && fs::symlink_metadata(cand).is_ok() {
            return cand.to_path_buf();
        }
    }
    PathBuf::from("/")
}

fn resolve_mount_point(c_path: &CString, fallback: &Path) -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        let mut sfs: libc::statfs = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::statfs(c_path.as_ptr(), &mut sfs) };
        if rc == 0 {
            let mnt_cstr = unsafe { CStr::from_ptr(sfs.f_mntonname.as_ptr()) };
            if let Ok(mnt_str) = mnt_cstr.to_str() {
                if !mnt_str.is_empty() {
                    return PathBuf::from(mnt_str);
                }
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = c_path;
    }
    fallback.to_path_buf()
}

fn query_tm_local_snapshots(mount_point: &Path) -> Vec<String> {
    #[cfg(target_os = "macos")]
    {
        let Ok(out) = Command::new("tmutil")
            .arg("listlocalsnapshots")
            .arg(mount_point)
            .output()
        else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .filter(|line| {
                !line.is_empty() && !line.starts_with("Snapshots for disk ") && !line.ends_with(':')
            })
            .map(ToString::to_string)
            .collect()
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = mount_point;
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dataless_and_sparse_thresholds_match_spec() {
        assert!(is_dataless_flags(0x4000_0000));
        assert!(!is_dataless_flags(0));

        let mib_100 = 100 * 1024 * 1024;
        assert!(!is_sparse_file(mib_100 - 1, 0));
        // Exactly 1.5x is NOT strictly greater than physical * 1.5
        assert!(!is_sparse_file(150 * 1024 * 1024, 100 * 1024 * 1024));
        assert!(is_sparse_file(150 * 1024 * 1024 + 1, 100 * 1024 * 1024));
        assert!(is_sparse_file(mib_100, 0));
    }

    #[test]
    fn blindspot_classifies_macos_tcc_paths() {
        let err = std::io::Error::from(ErrorKind::PermissionDenied);
        assert_eq!(
            make_blindspot(PathBuf::from("/Users/u/.Trash"), &err).kind,
            "tcc_trash"
        );
        assert_eq!(
            make_blindspot(PathBuf::from("/Users/u/Library/Safari"), &err).kind,
            "tcc_safari"
        );
        assert_eq!(
            make_blindspot(
                PathBuf::from("/Users/u/Library/Application Support/MobileSync/Backup"),
                &err
            )
            .kind,
            "tcc_mobilesync"
        );
        assert_eq!(
            make_blindspot(
                PathBuf::from("/Users/u/Library/Containers/com.tencent.xinWeChat/Data"),
                &err
            )
            .kind,
            "tcc_wechat"
        );
    }

    #[test]
    fn classify_path_maps_all_categories() {
        assert_eq!(
            classify_path(Path::new(
                "/Users/u/Library/Containers/com.docker.docker/Data/Docker.raw"
            )),
            "docker"
        );
        assert_eq!(
            classify_path(Path::new(
                "/Users/u/.cache/huggingface/hub/models--foo/model.safetensors"
            )),
            "ai_models"
        );
        assert_eq!(
            classify_path(Path::new("/Users/u/workdir/app/target/debug/main.o")),
            "build_artifacts"
        );
        assert_eq!(
            classify_path(Path::new("/Users/u/.cache/uv/archive.whl")),
            "dev_cache"
        );
        assert_eq!(
            classify_path(Path::new("/Applications/Xcode.app/Contents/MacOS/Xcode")),
            "applications"
        );
        assert_eq!(
            classify_path(Path::new("/Users/u/Documents/report.pdf")),
            "documents"
        );
        assert_eq!(
            classify_path(Path::new(
                "/Users/u/Library/Application Support/Foo/data.db"
            )),
            "system_app_data"
        );
        assert_eq!(classify_path(Path::new("/Users/u/tmp/blob.dat")), "other");
    }

    #[test]
    fn deduplicate_roots_drops_covered_descendants_and_keeps_skip_exact_bypassed_subroots() {
        let mut skips = HashSet::new();
        skips.insert(PathBuf::from("/Users/u/skip_me"));

        let roots = vec![
            PathBuf::from("/Users/u/work/sub"),
            PathBuf::from("/Users/u"),
            PathBuf::from("/Users/u/skip_me"),
            PathBuf::from("/Users/u/skip_me/nested_target"),
            PathBuf::from("/Users/user_other"),
        ];
        let dedup = deduplicate_roots(&roots, &skips);
        assert!(dedup.contains(&PathBuf::from("/Users/u")));
        assert!(dedup.contains(&PathBuf::from("/Users/user_other")));
        assert!(dedup.contains(&PathBuf::from("/Users/u/skip_me/nested_target")));
        assert!(!dedup.contains(&PathBuf::from("/Users/u/work/sub")));
        assert!(!dedup.contains(&PathBuf::from("/Users/u/skip_me")));
    }
}
