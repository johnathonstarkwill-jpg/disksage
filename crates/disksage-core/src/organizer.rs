use crate::models::{OrganizeItem, OrganizeItemKind, OrganizeSource, PermissionBlindspot};
use crate::safety::{self, lexical_normalize};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const DEFAULT_MIN_FILE_BYTES: u64 = 1_048_576;
const TARGET_SKELETON_MAX_DEPTH: usize = 2;
const PARTIAL_HASH_WINDOW_BYTES: usize = 4096;
const FULL_HASH_BUFFER_BYTES: usize = 65_536;
const SUMMARY_MAX_CHILDREN: usize = 5;

#[cfg(target_os = "macos")]
const SF_DATALESS: u32 = 0x4000_0000;

const ALWAYS_INCLUDE_EXTENSIONS: &[&str] = &[
    "pdf", "docx", "xlsx", "pptx", "zip", "rar", "7z", "dwg", "dxf", "step", "stp", "key", "pages",
    "numbers",
];

const MAC_PACKAGE_EXTENSIONS: &[&str] = &[
    "app",
    "pages",
    "key",
    "numbers",
    "rtfd",
    "pkg",
    "bundle",
    "xcodeproj",
    "photoslibrary",
];

const IGNORED_TEMP_EXTENSIONS: &[&str] = &["crdownload", "part", "tmp"];

/// Configuration options for discovering WeChat and scattered files awaiting organization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrganizeScanOptions {
    pub wechat_roots: Vec<PathBuf>,
    pub scattered_sources: Vec<(OrganizeSource, PathBuf)>,
    pub target_root: PathBuf,
    pub min_file_bytes: u64,
}

impl OrganizeScanOptions {
    /// Auto-detect macOS WeChat 3.x/4.x file directories and default scattered sources
    /// (`~/Downloads`, `~/Desktop`, `~/Documents`) rooted under `home`.
    pub fn default_macos(home: &Path, target_root: PathBuf) -> Self {
        Self::default_macos_with_wechat(home, target_root, true)
    }

    /// Build default macOS scan options, optionally skipping WeChat auto-detection (`include_wechat = false`).
    pub fn default_macos_with_wechat(
        home: &Path,
        target_root: PathBuf,
        include_wechat: bool,
    ) -> Self {
        Self {
            wechat_roots: if include_wechat {
                probe_wechat_roots(home)
            } else {
                Vec::new()
            },
            scattered_sources: vec![
                (OrganizeSource::Downloads, home.join("Downloads")),
                (OrganizeSource::Desktop, home.join("Desktop")),
                (OrganizeSource::DocumentsRoot, home.join("Documents")),
            ],
            target_root,
            min_file_bytes: DEFAULT_MIN_FILE_BYTES,
        }
    }
}

/// Output of scanning WeChat/scattered organization sources, duplicate groups, and target skeleton.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrganizeScanResult {
    pub items: Vec<OrganizeItem>,
    pub duplicate_groups: BTreeMap<String, Vec<String>>,
    /// Total redundant duplicate bytes (`sum((count - 1) * size_bytes)` across duplicate groups).
    pub duplicates_reclaimable_bytes: u64,
    pub target_skeleton: Vec<String>,
    pub blindspots: Vec<PermissionBlindspot>,
}

/// Scan WeChat roots recursively, scan scattered sources at top level only (keeping macOS
/// package bundles and regular folders atomic), deduplicate exact regular files, and build
/// the 2-level target directory skeleton.
pub fn scan_organize_sources(opts: &OrganizeScanOptions) -> Result<OrganizeScanResult> {
    let mut items = Vec::new();
    let mut seen_paths = HashSet::new();
    let mut blindspots = BTreeMap::new();

    for root in &opts.wechat_roots {
        scan_wechat_root(
            root,
            opts.min_file_bytes,
            &mut items,
            &mut seen_paths,
            &mut blindspots,
        );
    }

    for &(source, ref dir) in &opts.scattered_sources {
        let skip_plain_subdirs = same_dir_path(dir, &opts.target_root);
        scan_scattered_root(
            source,
            dir,
            skip_plain_subdirs,
            opts.min_file_bytes,
            &mut items,
            &mut seen_paths,
            &mut blindspots,
        );
    }

    items.sort_by(|a, b| {
        source_priority(a.source)
            .cmp(&source_priority(b.source))
            .then_with(|| a.path.cmp(&b.path))
    });

    let (duplicate_groups, duplicates_reclaimable_bytes) =
        deduplicate_regular_files(&mut items, &mut blindspots);

    let (target_skeleton, skeleton_blindspots) =
        scan_target_skeleton_with_blindspots(&opts.target_root, TARGET_SKELETON_MAX_DEPTH);
    for bs in skeleton_blindspots {
        blindspots.entry(lexical_normalize(&bs.path)).or_insert(bs);
    }

    Ok(OrganizeScanResult {
        items,
        duplicate_groups,
        duplicates_reclaimable_bytes,
        target_skeleton,
        blindspots: blindspots.into_values().collect(),
    })
}

/// Compute lowercase hex SHA-256 of a local regular file without following symlinks or opening
/// macOS `SF_DATALESS` iCloud placeholder files.
pub fn compute_sha256(path: &Path) -> Result<String> {
    validate_hashable_regular_file(path)?;
    let mut file =
        fs::File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; FULL_HASH_BUFFER_BYTES];
    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("failed to read {}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Extract relative subdirectory paths under `target_root` up to `max_depth` levels,
/// skipping symlinks, hidden entries, and macOS package bundles.
pub fn scan_target_skeleton(target_root: &Path, max_depth: usize) -> Vec<String> {
    scan_target_skeleton_with_blindspots(target_root, max_depth).0
}

/// Return `true` if `path`'s extension matches a macOS package bundle format
/// (`.app`, `.pages`, `.key`, `.numbers`, `.rtfd`, `.pkg`, `.bundle`, `.xcodeproj`, `.photoslibrary`).
pub fn is_mac_package_bundle(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    MAC_PACKAGE_EXTENSIONS
        .iter()
        .any(|candidate| ext.eq_ignore_ascii_case(candidate))
}

#[derive(Clone, Copy)]
enum GlobSegment {
    Literal(&'static str),
    Wildcard,
}

fn probe_wechat_roots(home: &Path) -> Vec<PathBuf> {
    let container = home.join("Library/Containers/com.tencent.xinWeChat");
    match fs::symlink_metadata(&container) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => {}
        Ok(_) => return Vec::new(),
        Err(err) if err.kind() == ErrorKind::NotFound => return Vec::new(),
        Err(err) if is_permission_error(&err) => {
            return if fs::read_dir(home.join("Library/Containers")).is_ok() {
                vec![container]
            } else {
                Vec::new()
            };
        }
        Err(_) => return Vec::new(),
    }

    const V3_PATTERN: &[GlobSegment] = &[
        GlobSegment::Literal("Data"),
        GlobSegment::Literal("Library"),
        GlobSegment::Literal("Application Support"),
        GlobSegment::Literal("com.tencent.xinWeChat"),
        GlobSegment::Wildcard,
        GlobSegment::Literal("Message"),
        GlobSegment::Literal("MessageTemp"),
        GlobSegment::Wildcard,
        GlobSegment::Literal("File"),
    ];
    const V4_PATTERN: &[GlobSegment] = &[
        GlobSegment::Literal("Data"),
        GlobSegment::Literal("Documents"),
        GlobSegment::Literal("xwechat_files"),
        GlobSegment::Wildcard,
        GlobSegment::Literal("msg"),
        GlobSegment::Literal("file"),
    ];

    let mut roots = Vec::new();
    walk_wechat_pattern(&container, V3_PATTERN, &mut roots);
    walk_wechat_pattern(&container, V4_PATTERN, &mut roots);
    roots.sort();
    roots.dedup();
    roots
}

fn walk_wechat_pattern(current: &Path, segments: &[GlobSegment], out: &mut Vec<PathBuf>) {
    let meta = match fs::symlink_metadata(current) {
        Ok(m) => m,
        Err(err) if is_permission_error(&err) => {
            out.push(current.to_path_buf());
            return;
        }
        Err(_) => return,
    };

    if meta.file_type().is_symlink() || !meta.is_dir() {
        return;
    }

    let Some((first, rest)) = segments.split_first() else {
        out.push(current.to_path_buf());
        return;
    };

    let read_dir = match fs::read_dir(current) {
        Ok(rd) => rd,
        Err(err) if is_permission_error(&err) => {
            out.push(current.to_path_buf());
            return;
        }
        Err(_) => return,
    };

    match first {
        GlobSegment::Literal(name) => {
            drop(read_dir);
            walk_wechat_pattern(&current.join(name), rest, out);
        }
        GlobSegment::Wildcard => {
            for entry_res in read_dir {
                match entry_res {
                    Ok(entry) => walk_wechat_pattern(&entry.path(), rest, out),
                    Err(err) if is_permission_error(&err) => {
                        out.push(current.to_path_buf());
                        break;
                    }
                    Err(_) => {}
                }
            }
        }
    }
}

struct InspectedEntry {
    path: PathBuf,
    name: String,
    meta: fs::Metadata,
}

fn read_non_symlink_entries(
    dir: &Path,
    is_wechat_source: bool,
    skip_ignored_names: bool,
    skip_dotfiles: bool,
    blindspots: &mut BTreeMap<PathBuf, PermissionBlindspot>,
) -> Option<Vec<InspectedEntry>> {
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) => {
            if is_permission_error(&err) {
                record_blindspot(blindspots, dir.to_path_buf(), &err, is_wechat_source);
            }
            return None;
        }
    };

    let mut entries = Vec::new();
    for entry_res in rd {
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                if is_permission_error(&err) {
                    record_blindspot(blindspots, dir.to_path_buf(), &err, is_wechat_source);
                }
                continue;
            }
        };

        let name = entry.file_name().to_string_lossy().into_owned();
        if (skip_dotfiles && name.starts_with('.'))
            || (skip_ignored_names && should_ignore_name(&name))
        {
            continue;
        }

        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) => {
                if is_permission_error(&err) {
                    record_blindspot(blindspots, path, &err, is_wechat_source);
                }
                continue;
            }
        };

        if meta.file_type().is_symlink() {
            continue;
        }

        entries.push(InspectedEntry { path, name, meta });
    }

    Some(entries)
}

fn scan_wechat_root(
    root: &Path,
    min_file_bytes: u64,
    items: &mut Vec<OrganizeItem>,
    seen_paths: &mut HashSet<PathBuf>,
    blindspots: &mut BTreeMap<PathBuf, PermissionBlindspot>,
) {
    if check_dir_entry(root, true, blindspots).is_none() {
        return;
    }

    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Some(entries) = read_non_symlink_entries(&dir, true, true, false, blindspots) else {
            continue;
        };

        for entry in entries {
            if entry.meta.is_dir() {
                if entry.name != "db_storage" {
                    stack.push(entry.path);
                }
                continue;
            }

            if entry.meta.file_type().is_file() {
                maybe_push_regular_file(
                    OrganizeSource::WeChat,
                    entry.path,
                    entry.name,
                    &entry.meta,
                    min_file_bytes,
                    items,
                    seen_paths,
                );
            }
        }
    }
}

fn scan_scattered_root(
    source: OrganizeSource,
    dir: &Path,
    skip_plain_subdirs: bool,
    min_file_bytes: u64,
    items: &mut Vec<OrganizeItem>,
    seen_paths: &mut HashSet<PathBuf>,
    blindspots: &mut BTreeMap<PathBuf, PermissionBlindspot>,
) {
    let is_wechat_source = source == OrganizeSource::WeChat;
    if check_dir_entry(dir, is_wechat_source, blindspots).is_none() {
        return;
    }

    let Some(entries) = read_non_symlink_entries(dir, is_wechat_source, true, false, blindspots)
    else {
        return;
    };

    for entry in entries {
        if entry.meta.file_type().is_file() {
            maybe_push_regular_file(
                source,
                entry.path,
                entry.name,
                &entry.meta,
                min_file_bytes,
                items,
                seen_paths,
            );
            continue;
        }

        if entry.meta.is_dir() {
            let is_bundle = is_mac_package_bundle(&entry.path);
            if skip_plain_subdirs && !is_bundle {
                continue;
            }
            let norm = safety::normalize_for_match(&entry.path);
            if !seen_paths.insert(norm) {
                continue;
            }
            let kind = if is_bundle {
                OrganizeItemKind::MacPackageBundle
            } else {
                OrganizeItemKind::AtomicFolder
            };
            let ext = lowercase_extension(&entry.path);
            let summary = summarize_directory_unit(&entry.path, is_wechat_source, blindspots);
            let hint = format_directory_summary(&summary, is_bundle);
            items.push(OrganizeItem {
                id: make_item_id(source, &entry.path),
                path: entry.path,
                name: entry.name,
                ext,
                source,
                kind,
                size_bytes: summary.total_bytes,
                last_modified_ts: entry.meta.mtime(),
                sha256: None,
                duplicate_group: None,
                summary_hint: Some(hint),
            });
        }
    }
}

fn check_dir_entry(
    dir: &Path,
    is_wechat_source: bool,
    blindspots: &mut BTreeMap<PathBuf, PermissionBlindspot>,
) -> Option<fs::Metadata> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(err) => {
            if is_permission_error(&err) {
                record_blindspot(blindspots, dir.to_path_buf(), &err, is_wechat_source);
            }
            return None;
        }
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return None;
    }
    Some(meta)
}

fn maybe_push_regular_file(
    source: OrganizeSource,
    path: PathBuf,
    name: String,
    meta: &fs::Metadata,
    min_file_bytes: u64,
    items: &mut Vec<OrganizeItem>,
    seen_paths: &mut HashSet<PathBuf>,
) {
    if is_dataless_file(meta) {
        return;
    }
    let ext = lowercase_extension(&path);
    let size_bytes = meta.len();
    if !should_include_regular_file(&ext, size_bytes, min_file_bytes) {
        return;
    }
    let norm = safety::normalize_for_match(&path);
    if !seen_paths.insert(norm) {
        return;
    }
    items.push(OrganizeItem {
        id: make_item_id(source, &path),
        path,
        name,
        ext,
        source,
        kind: OrganizeItemKind::RegularFile,
        size_bytes,
        last_modified_ts: meta.mtime(),
        sha256: None,
        duplicate_group: None,
        summary_hint: None,
    });
}

struct DirectoryUnitSummary {
    total_bytes: u64,
    child_count: usize,
    file_count: usize,
    first_children: Vec<String>,
}

fn summarize_directory_unit(
    root: &Path,
    is_wechat_source: bool,
    blindspots: &mut BTreeMap<PathBuf, PermissionBlindspot>,
) -> DirectoryUnitSummary {
    let mut total_bytes: u64 = 0;
    let mut file_count: usize = 0;
    let mut immediate_names: Vec<String> = Vec::new();
    let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();
    let mut stack = vec![(root.to_path_buf(), true)];

    while let Some((dir, is_root)) = stack.pop() {
        let Some(entries) =
            read_non_symlink_entries(&dir, is_wechat_source, true, false, blindspots)
        else {
            continue;
        };

        for entry in entries {
            if is_root {
                immediate_names.push(entry.name.clone());
            }
            if entry.meta.is_dir() {
                stack.push((entry.path, false));
            } else if entry.meta.file_type().is_file() {
                file_count += 1;
                if !is_dataless_file(&entry.meta) {
                    let counted = entry.meta.nlink() <= 1
                        || seen_inodes.insert((entry.meta.dev(), entry.meta.ino()));
                    if counted {
                        total_bytes = total_bytes.saturating_add(entry.meta.len());
                    }
                }
            }
        }
    }

    immediate_names.sort();
    let child_count = immediate_names.len();
    let first_children = immediate_names
        .into_iter()
        .take(SUMMARY_MAX_CHILDREN)
        .collect();

    DirectoryUnitSummary {
        total_bytes,
        child_count,
        file_count,
        first_children,
    }
}

fn format_directory_summary(summary: &DirectoryUnitSummary, is_bundle: bool) -> String {
    let prefix = if is_bundle {
        "macOS package bundle, "
    } else {
        ""
    };
    let size_str = format_bytes(summary.total_bytes);
    if summary.child_count == 0 {
        return format!("{prefix}empty ({size_str}, 0 children)");
    }

    let child_word = if summary.child_count == 1 {
        "child"
    } else {
        "children"
    };
    let file_word = if summary.file_count == 1 {
        "file"
    } else {
        "files"
    };
    let sample = if summary.child_count > summary.first_children.len() {
        format!(
            "{} (+{} more)",
            summary.first_children.join(", "),
            summary.child_count - summary.first_children.len()
        )
    } else {
        summary.first_children.join(", ")
    };

    format!(
        "{prefix}{size_str}, {} {child_word} ({} {file_word}): {sample}",
        summary.child_count, summary.file_count
    )
}

fn deduplicate_regular_files(
    items: &mut [OrganizeItem],
    blindspots: &mut BTreeMap<PathBuf, PermissionBlindspot>,
) -> (BTreeMap<String, Vec<String>>, u64) {
    let mut size_buckets: HashMap<u64, Vec<usize>> = HashMap::new();
    for (idx, item) in items.iter().enumerate() {
        if item.kind == OrganizeItemKind::RegularFile && item.size_bytes >= 1 {
            size_buckets.entry(item.size_bytes).or_default().push(idx);
        }
    }

    let mut duplicate_groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut reclaimable_bytes: u64 = 0;

    let mut sizes: Vec<u64> = size_buckets
        .iter()
        .filter(|(_, indices)| indices.len() >= 2)
        .map(|(&sz, _)| sz)
        .collect();
    sizes.sort_unstable();

    for size_bytes in sizes {
        let indices = &size_buckets[&size_bytes];
        if size_bytes <= (PARTIAL_HASH_WINDOW_BYTES as u64) * 2 {
            // Head + tail 4 KiB windows already cover the entire file, so hash once directly.
            hash_full_bucket(
                indices,
                size_bytes,
                items,
                blindspots,
                &mut duplicate_groups,
                &mut reclaimable_bytes,
            );
            continue;
        }

        let mut partial_buckets: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for &idx in indices {
            let path = &items[idx].path;
            match compute_head_tail_hash(path, size_bytes) {
                Ok(partial) => {
                    partial_buckets.entry(partial).or_default().push(idx);
                }
                Err(err) => {
                    record_hash_error_if_permission(&err, path, items[idx].source, blindspots);
                }
            }
        }

        for (_, sub_indices) in partial_buckets {
            if sub_indices.len() < 2 {
                continue;
            }
            hash_full_bucket(
                &sub_indices,
                size_bytes,
                items,
                blindspots,
                &mut duplicate_groups,
                &mut reclaimable_bytes,
            );
        }
    }

    (duplicate_groups, reclaimable_bytes)
}

fn hash_full_bucket(
    indices: &[usize],
    size_bytes: u64,
    items: &mut [OrganizeItem],
    blindspots: &mut BTreeMap<PathBuf, PermissionBlindspot>,
    duplicate_groups: &mut BTreeMap<String, Vec<String>>,
    reclaimable_bytes: &mut u64,
) {
    let mut full_buckets: BTreeMap<String, Vec<usize>> = BTreeMap::new();

    for &idx in indices {
        let path = &items[idx].path;
        match compute_sha256(path) {
            Ok(digest) => {
                items[idx].sha256 = Some(digest.clone());
                full_buckets.entry(digest).or_default().push(idx);
            }
            Err(err) => {
                record_hash_error_if_permission(&err, path, items[idx].source, blindspots);
            }
        }
    }

    for (digest, group_indices) in full_buckets {
        if group_indices.len() < 2 {
            continue;
        }
        let group_id = unique_duplicate_group_id(&digest, duplicate_groups);
        let mut group_item_ids = Vec::with_capacity(group_indices.len());
        for &idx in &group_indices {
            items[idx].duplicate_group = Some(group_id.clone());
            group_item_ids.push(items[idx].id.clone());
        }
        let redundant = (group_indices.len() as u64).saturating_sub(1);
        *reclaimable_bytes = reclaimable_bytes.saturating_add(redundant.saturating_mul(size_bytes));
        duplicate_groups.insert(group_id, group_item_ids);
    }
}

fn record_hash_error_if_permission(
    err: &anyhow::Error,
    path: &Path,
    source: OrganizeSource,
    blindspots: &mut BTreeMap<PathBuf, PermissionBlindspot>,
) {
    if let Some(io_err) = err
        .chain()
        .find_map(|cause| cause.downcast_ref::<std::io::Error>())
    {
        if is_permission_error(io_err) {
            record_blindspot(
                blindspots,
                path.to_path_buf(),
                io_err,
                source == OrganizeSource::WeChat,
            );
        }
    }
}

fn compute_head_tail_hash(path: &Path, expected_size: u64) -> Result<String> {
    validate_hashable_regular_file(path)?;
    let mut file =
        fs::File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let mut head = [0u8; PARTIAL_HASH_WINDOW_BYTES];
    file.read_exact(&mut head)
        .with_context(|| format!("failed to read head of {}", path.display()))?;

    let tail_offset = expected_size.saturating_sub(PARTIAL_HASH_WINDOW_BYTES as u64);
    file.seek(SeekFrom::Start(tail_offset))
        .with_context(|| format!("failed to seek tail of {}", path.display()))?;
    let mut tail = [0u8; PARTIAL_HASH_WINDOW_BYTES];
    file.read_exact(&mut tail)
        .with_context(|| format!("failed to read tail of {}", path.display()))?;

    let mut hasher = Sha256::new();
    hasher.update(expected_size.to_le_bytes());
    hasher.update(head);
    hasher.update(tail);
    Ok(hex::encode(hasher.finalize()))
}

fn validate_hashable_regular_file(path: &Path) -> Result<()> {
    let meta =
        fs::symlink_metadata(path).with_context(|| format!("failed to stat {}", path.display()))?;
    if meta.file_type().is_symlink() {
        bail!("refusing to follow symlink when hashing {}", path.display());
    }
    if !meta.file_type().is_file() {
        bail!("path is not a regular file: {}", path.display());
    }
    if is_dataless_file(&meta) {
        bail!(
            "refusing to open macOS SF_DATALESS cloud placeholder {}",
            path.display()
        );
    }
    Ok(())
}

fn scan_target_skeleton_with_blindspots(
    target_root: &Path,
    max_depth: usize,
) -> (Vec<String>, Vec<PermissionBlindspot>) {
    let mut skeleton = Vec::new();
    let mut blindspots = BTreeMap::new();

    if max_depth == 0 {
        return (skeleton, Vec::new());
    }

    if check_dir_entry(target_root, false, &mut blindspots).is_none() {
        return (skeleton, blindspots.into_values().collect());
    }

    let mut queue = VecDeque::new();
    queue.push_back((target_root.to_path_buf(), String::new(), 0usize));

    while let Some((dir, rel_prefix, depth)) = queue.pop_front() {
        if depth >= max_depth {
            continue;
        }
        let Some(entries) = read_non_symlink_entries(&dir, false, false, true, &mut blindspots)
        else {
            continue;
        };

        for entry in entries {
            if !entry.meta.is_dir() || is_mac_package_bundle(&entry.path) {
                continue;
            }
            let child_rel = if rel_prefix.is_empty() {
                entry.name
            } else {
                format!("{rel_prefix}/{}", entry.name)
            };
            skeleton.push(child_rel.clone());
            if depth + 1 < max_depth {
                queue.push_back((entry.path, child_rel, depth + 1));
            }
        }
    }

    skeleton.sort();
    (skeleton, blindspots.into_values().collect())
}

fn should_ignore_name(name: &str) -> bool {
    if name == ".DS_Store" {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    if let Some(ext) = Path::new(&lower).extension().and_then(|e| e.to_str()) {
        if IGNORED_TEMP_EXTENSIONS.contains(&ext) {
            return true;
        }
    }
    IGNORED_TEMP_EXTENSIONS
        .iter()
        .any(|ext| lower == format!(".{ext}"))
}

fn should_include_regular_file(ext_lower: &str, size_bytes: u64, min_file_bytes: u64) -> bool {
    size_bytes >= min_file_bytes || ALWAYS_INCLUDE_EXTENSIONS.contains(&ext_lower)
}

fn lowercase_extension(path: &Path) -> String {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default()
}

fn source_priority(source: OrganizeSource) -> u8 {
    match source {
        OrganizeSource::WeChat => 0,
        OrganizeSource::Downloads => 1,
        OrganizeSource::Desktop => 2,
        OrganizeSource::DocumentsRoot => 3,
        OrganizeSource::Custom => 4,
    }
}

fn make_item_id(source: OrganizeSource, path: &Path) -> String {
    let mut hasher = Sha256::new();
    hasher.update([source_priority(source)]);
    hasher.update(b":");
    hasher.update(path.to_string_lossy().as_bytes());
    let digest = hex::encode(hasher.finalize());
    format!("org-{}", &digest[..12])
}

fn unique_duplicate_group_id(digest: &str, existing: &BTreeMap<String, Vec<String>>) -> String {
    for len in (12..=digest.len()).step_by(4) {
        let candidate = format!("dup-{}", &digest[..len]);
        if !existing.contains_key(&candidate) {
            return candidate;
        }
    }
    format!("dup-{digest}")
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

fn is_permission_error(err: &std::io::Error) -> bool {
    err.kind() == ErrorKind::PermissionDenied
        || matches!(err.raw_os_error(), Some(libc::EACCES | libc::EPERM))
}

fn record_blindspot(
    blindspots: &mut BTreeMap<PathBuf, PermissionBlindspot>,
    path: PathBuf,
    err: &std::io::Error,
    is_wechat_source: bool,
) {
    let norm = safety::normalize_for_match(&path);
    blindspots.entry(norm).or_insert_with(|| {
        let path_str = path.to_string_lossy();
        let wechat = is_wechat_source
            || path_str.contains("com.tencent.xinWeChat")
            || path_str.contains("xwechat_files");
        let (kind, guidance) = if wechat {
            (
                "tcc_wechat",
                "macOS TCC blocked access to WeChat container. Grant Full Disk Access to your terminal app in System Settings -> Privacy & Security -> Full Disk Access, or pass the WeChat files path manually.",
            )
        } else {
            (
                "permission_denied",
                "Insufficient permissions or macOS TCC blocked access. Grant Full Disk Access to your terminal app in System Settings -> Privacy & Security -> Full Disk Access, or inspect permissions manually without elevated privileges.",
            )
        };
        PermissionBlindspot {
            path,
            kind: kind.to_string(),
            error: err.to_string(),
            guidance: guidance.to_string(),
        }
    });
}

fn format_bytes(bytes: u64) -> String {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const KIB: f64 = 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn same_dir_path(a: &Path, b: &Path) -> bool {
    if safety::normalize_for_match(a) == safety::normalize_for_match(b) {
        return true;
    }
    if let (Ok(res_a), Ok(res_b)) = (
        safety::resolve_symlinks_lexically(a),
        safety::resolve_symlinks_lexically(b),
    ) {
        return safety::normalize_for_match(&res_a) == safety::normalize_for_match(&res_b);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn dataless_flags_and_ignore_rules_match_spec() {
        assert!(is_dataless_flags(0x4000_0000));
        assert!(!is_dataless_flags(0));

        assert!(should_ignore_name(".DS_Store"));
        assert!(should_ignore_name("file.crdownload"));
        assert!(should_ignore_name("file.PART"));
        assert!(should_ignore_name("cache.tmp"));
        assert!(should_ignore_name(".tmp"));
        assert!(!should_ignore_name("report.pdf"));
    }

    #[test]
    fn mac_package_bundles_match_all_required_extensions() {
        for ext in [
            "app",
            "pages",
            "key",
            "numbers",
            "rtfd",
            "pkg",
            "bundle",
            "xcodeproj",
            "photoslibrary",
            "APP",
        ] {
            assert!(
                is_mac_package_bundle(Path::new(&format!("Sample.{ext}"))),
                "expected bundle match for .{ext}"
            );
        }
        assert!(!is_mac_package_bundle(Path::new("PlainFolder")));
        assert!(!is_mac_package_bundle(Path::new(".app")));
    }

    #[test]
    fn head_tail_hash_distinguishes_edges_and_matches_middle_diff() {
        let tmp = TempDir::new().unwrap();
        let mut a = vec![b'A'; 16 * 1024];
        let mut b = vec![b'A'; 16 * 1024];
        a[8192] = b'X';
        b[8192] = b'Y';
        let mut c = a.clone();
        c[16 * 1024 - 1] = b'Z';

        let pa = tmp.path().join("a.bin");
        let pb = tmp.path().join("b.bin");
        let pc = tmp.path().join("c.bin");
        std::fs::write(&pa, &a).unwrap();
        std::fs::write(&pb, &b).unwrap();
        std::fs::write(&pc, &c).unwrap();

        assert_eq!(
            compute_head_tail_hash(&pa, a.len() as u64).unwrap(),
            compute_head_tail_hash(&pb, b.len() as u64).unwrap()
        );
        assert_ne!(
            compute_head_tail_hash(&pa, a.len() as u64).unwrap(),
            compute_head_tail_hash(&pc, c.len() as u64).unwrap()
        );
        assert_ne!(compute_sha256(&pa).unwrap(), compute_sha256(&pb).unwrap());
    }
}
