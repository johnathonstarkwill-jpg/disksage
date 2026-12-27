pub mod mcp;
pub mod server;

use anyhow::{bail, Context, Result};
use chrono::Utc;
use disksage_core::models::{
    AppConfig, CandidateSource, CleanupAction, CleanupCandidate, CleanupPlan, OrganizeActionKind,
    OrganizeItem, OrganizePlan, OrganizeProposal, OrganizeSource, RiskTier, SafetyFlags,
    ScanReport,
};
use disksage_core::organizer::{OrganizeScanOptions, OrganizeScanResult};
use disksage_core::safety::{
    self, contains_protected_subtree, directory_contains_wechat_db, is_protected_organize_path,
    is_wechat_db_path, is_wechat_source_path, lexical_normalize, normalize_for_match,
    paths_overlap_store, resolve_symlinks_lexically, strip_macos_private_alias,
};
use disksage_core::store::DataStore;
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

/// Resolve the user's home directory, preferring `HOME` when set and non-empty.
#[doc(hidden)]
pub fn resolve_home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("/"))
}

/// Load persisted config if `config.json` exists, otherwise build defaults rooted at `home`.
#[doc(hidden)]
pub fn load_config_for_home(store: &DataStore, home: &Path) -> Result<AppConfig> {
    if store.root().join("config.json").is_file() {
        store.load_config()
    } else {
        Ok(AppConfig::default_for_home(home))
    }
}

/// Expand `~` or `~/...` against `home`; rejects `~otheruser` and NUL bytes.
#[doc(hidden)]
pub fn expand_home_path(raw: &str, home: &Path) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    if trimmed == "~" {
        return Some(home.to_path_buf());
    }
    if let Some(rest) = trimmed.strip_prefix("~/") {
        let clean = rest.trim_start_matches('/');
        return Some(if clean.is_empty() {
            home.to_path_buf()
        } else {
            home.join(clean)
        });
    }
    if trimmed.starts_with('~') {
        return None;
    }
    Some(PathBuf::from(trimmed))
}

/// Resolve a user-supplied path (supporting `~` and relative paths against cwd).
#[doc(hidden)]
pub fn resolve_user_path(raw: &str, home: &Path) -> Result<PathBuf> {
    let expanded =
        expand_home_path(raw, home).with_context(|| format!("invalid or empty path: {raw:?}"))?;
    if expanded.is_absolute() {
        Ok(expanded)
    } else {
        Ok(std::env::current_dir()?.join(expanded))
    }
}

/// Validate that `target_root` is an absolute, non-symlink directory free of `..` traversal,
/// protected system/credential roots, WeChat containers/DBs, and `DataStore` overlap.
pub fn validate_organize_target_root(
    target_root: &Path,
    home: &Path,
    store_root: &Path,
) -> Result<()> {
    if target_root.as_os_str().is_empty()
        || target_root.to_string_lossy().contains('\0')
        || target_root
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        bail!("invalid organize target_root: {}", target_root.display());
    }
    if !target_root.is_absolute() {
        bail!("target_root must be absolute: {}", target_root.display());
    }
    let resolved = resolve_symlinks_lexically(target_root)?;
    let norm = normalize_for_match(&resolved);
    if is_protected_organize_path(&norm, Some(home))
        || is_wechat_source_path(&norm)
        || is_wechat_db_path(&norm)
        || paths_overlap_store(target_root, store_root)
        || paths_overlap_store(&norm, store_root)
    {
        bail!(
            "target_root {} cannot be a protected system, credential, WeChat, or DataStore directory",
            target_root.display()
        );
    }
    if let Ok(meta) = fs::symlink_metadata(target_root) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            bail!(
                "target_root {} must be a non-symlink directory",
                target_root.display()
            );
        }
    }
    Ok(())
}

/// Build [`OrganizeScanOptions`] merging auto-detected WeChat paths, config, and overrides.
#[doc(hidden)]
pub fn build_organize_scan_options(
    home: &Path,
    cfg: &AppConfig,
    target_root: Option<PathBuf>,
    extra_wechat_dirs: Vec<PathBuf>,
    scattered_override: Option<Vec<PathBuf>>,
    min_file_bytes: Option<u64>,
    include_wechat: bool,
) -> OrganizeScanOptions {
    let target = target_root.unwrap_or_else(|| cfg.organize_target_root.clone());
    let mut opts = OrganizeScanOptions::default_macos_with_wechat(home, target, include_wechat);

    if include_wechat {
        for dir in cfg
            .extra_wechat_dirs
            .iter()
            .cloned()
            .chain(extra_wechat_dirs)
        {
            if !opts.wechat_roots.contains(&dir) {
                opts.wechat_roots.push(dir);
            }
        }
    }

    match scattered_override {
        Some(paths) => {
            opts.scattered_sources = paths
                .into_iter()
                .map(|p| (classify_organize_source(&p, home), p))
                .collect();
        }
        None => {
            if !cfg.organize_sources.is_empty() {
                opts.scattered_sources = cfg
                    .organize_sources
                    .iter()
                    .map(|p| (classify_organize_source(p, home), p.clone()))
                    .collect();
            }
        }
    }

    opts.min_file_bytes = min_file_bytes.unwrap_or(cfg.min_organize_file_bytes);
    opts
}

fn classify_organize_source(path: &Path, home: &Path) -> OrganizeSource {
    let norm = normalize_for_match(path);
    if norm == normalize_for_match(&home.join("Downloads")) {
        OrganizeSource::Downloads
    } else if norm == normalize_for_match(&home.join("Desktop")) {
        OrganizeSource::Desktop
    } else if norm == normalize_for_match(&home.join("Documents")) {
        OrganizeSource::DocumentsRoot
    } else {
        OrganizeSource::Custom
    }
}

/// Generate a timestamped unique ID with `prefix`.
#[doc(hidden)]
pub fn new_timestamped_id(prefix: &str) -> String {
    format!(
        "{prefix}-{}-{}",
        Utc::now().format("%Y%m%d-%H%M%S"),
        &uuid::Uuid::new_v4().to_string()[..8]
    )
}

/// Format byte counts in human-readable binary units.
#[doc(hidden)]
pub fn format_bytes(bytes: u64) -> String {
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

/// Requested cleanup action override for [`build_cleanup_plan`].
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestedCleanupAction {
    Remove,
    Trash,
    Truncate,
}

/// Parameters controlling [`build_cleanup_plan`].
#[doc(hidden)]
pub struct CleanupPlanBuildOptions<'a> {
    pub candidate_ids: &'a [String],
    pub paths: &'a [String],
    pub include_tier1: bool,
    pub requested_tier: Option<RiskTier>,
    pub requested_action: Option<RequestedCleanupAction>,
}

/// Build a provenance-validated and hardened [`CleanupPlan`] from scan candidates and/or paths.
#[doc(hidden)]
pub fn build_cleanup_plan(
    scan: &ScanReport,
    home: &Path,
    store_root: &Path,
    opts: &CleanupPlanBuildOptions<'_>,
) -> Result<CleanupPlan> {
    if opts.paths.is_empty() && opts.candidate_ids.is_empty() && !opts.include_tier1 {
        bail!("provide at least one path, candidate_id, or include_tier1=true");
    }

    let running_processes = safety::list_running_process_commands();
    let mut items: Vec<CleanupCandidate> = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();

    if opts.include_tier1 {
        for cand in &scan.candidates {
            if cand.tier == RiskTier::Tier1Safe {
                let is_docker = matches!(cand.action, CleanupAction::DockerPrune { .. });
                if !is_docker {
                    if let Err(err) = fs::symlink_metadata(&cand.path) {
                        if err.kind() == ErrorKind::NotFound {
                            continue;
                        }
                    }
                }
                let hardened = harden_cleanup_candidate(
                    cand.clone(),
                    scan,
                    home,
                    store_root,
                    &running_processes,
                    None,
                    None,
                )?;
                if hardened.tier == RiskTier::Tier1Safe
                    && !hardened.safety.running_conflict
                    && !hardened.safety.git_dirty
                    && !hardened.safety.advisory_only
                    && seen_ids.insert(hardened.id.clone())
                {
                    seen_paths.insert(normalize_for_match(&hardened.path));
                    items.push(hardened);
                }
            }
        }
    }

    let cands_by_id: HashMap<&str, &CleanupCandidate> =
        scan.candidates.iter().map(|c| (c.id.as_str(), c)).collect();
    for cid in opts.candidate_ids {
        let &existing = cands_by_id
            .get(cid.as_str())
            .with_context(|| format!("candidate_id {cid:?} not found in scan {}", scan.scan_id))?;
        let hardened = harden_cleanup_candidate(
            existing.clone(),
            scan,
            home,
            store_root,
            &running_processes,
            opts.requested_tier,
            opts.requested_action,
        )?;
        if seen_ids.insert(hardened.id.clone()) {
            seen_paths.insert(normalize_for_match(&hardened.path));
            items.push(hardened);
        }
    }

    let cands_by_path: HashMap<PathBuf, &CleanupCandidate> = scan
        .candidates
        .iter()
        .map(|c| (normalize_for_match(&c.path), c))
        .collect();

    for raw_path in opts.paths {
        let target = resolve_absolute_path_strict(raw_path, home)?;
        validate_cleanup_target_security(&target, scan, home, store_root)?;
        let norm = normalize_for_match(&target);

        let base_cand = if let Some(&existing) = cands_by_path.get(&norm) {
            existing.clone()
        } else {
            build_manual_cleanup_candidate(&target, opts.requested_tier, opts.requested_action)?
        };

        let hardened = harden_cleanup_candidate(
            base_cand,
            scan,
            home,
            store_root,
            &running_processes,
            opts.requested_tier,
            opts.requested_action,
        )?;
        if seen_paths.insert(norm) && seen_ids.insert(hardened.id.clone()) {
            items.push(hardened);
        }
    }

    Ok(CleanupPlan {
        plan_id: new_timestamped_id("plan-clean"),
        scan_id: scan.scan_id.clone(),
        created_at: Utc::now().to_rfc3339(),
        items,
    })
}

/// Proposal specification shared between MCP `create_organize_plan` and Web UI organize endpoints.
#[doc(hidden)]
#[derive(Debug, Clone, Deserialize)]
pub struct OrganizeProposalSpec {
    pub item_id: Option<String>,
    pub source_path: Option<String>,
    pub dest_dir: String,
    pub dest_name: Option<String>,
    pub action: Option<String>,
    pub depends_on_item_id: Option<String>,
    pub reason: Option<String>,
    pub confidence: Option<f32>,
}

/// Build a validated [`OrganizePlan`] from user/AI proposal specifications, locking WeChat sources
/// to [`OrganizeActionKind::CopyVerify`] and confining destinations within `raw_target_root`.
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn build_organize_plan(
    raw_target_root: PathBuf,
    specs: &[OrganizeProposalSpec],
    auto_trash_duplicates: bool,
    org_res: Option<&OrganizeScanResult>,
    cfg: &AppConfig,
    home: &Path,
    store_root: &Path,
    default_reason: &str,
) -> Result<OrganizePlan> {
    if specs.is_empty() {
        bail!("proposals must be a non-empty array");
    }
    validate_organize_target_root(&raw_target_root, home, store_root)?;

    let empty_items: Vec<OrganizeItem> = Vec::new();
    let empty_groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let org_items = org_res.map_or(empty_items.as_slice(), |r| &r.items);
    let org_groups = org_res.map_or(&empty_groups, |r| &r.duplicate_groups);

    let items_by_id: HashMap<&str, &OrganizeItem> =
        org_items.iter().map(|i| (i.id.as_str(), i)).collect();
    let items_by_path: HashMap<PathBuf, &OrganizeItem> = org_items
        .iter()
        .map(|i| (normalize_for_match(&i.path), i))
        .collect();

    let mut proposals: Vec<OrganizeProposal> = Vec::with_capacity(specs.len());
    let mut included_item_ids: HashSet<String> = HashSet::new();
    let mut included_source_paths: HashSet<PathBuf> = HashSet::new();
    let mut canonical_by_group: BTreeMap<String, OrganizeProposal> = BTreeMap::new();
    let mut dup_reclaimable_bytes: u64 = 0;

    for spec in specs {
        let (item_id, source_path, matched_item) = match (&spec.item_id, &spec.source_path) {
            (Some(id), maybe_src) => {
                if let Some(&item) = items_by_id.get(id.as_str()) {
                    if let Some(raw_src) = maybe_src {
                        let resolved_src = resolve_absolute_path_strict(raw_src, home)?;
                        if normalize_for_match(&resolved_src) != normalize_for_match(&item.path) {
                            bail!("source_path does not match scanned item_id {id:?}");
                        }
                    }
                    (item.id.clone(), item.path.clone(), Some(item))
                } else if let Some(raw_src) = maybe_src {
                    let resolved_src = resolve_absolute_path_strict(raw_src, home)?;
                    let item = items_by_path
                        .get(&normalize_for_match(&resolved_src))
                        .copied();
                    (id.clone(), resolved_src, item)
                } else {
                    bail!("unknown item_id {id:?}; run scan_wechat_and_scattered first");
                }
            }
            (None, Some(raw_src)) => {
                let resolved_src = resolve_absolute_path_strict(raw_src, home)?;
                let item = items_by_path
                    .get(&normalize_for_match(&resolved_src))
                    .copied();
                let item_id = item
                    .map(|i| i.id.clone())
                    .unwrap_or_else(|| short_hash_id("org", &resolved_src.to_string_lossy()));
                (item_id, resolved_src, item)
            }
            (None, None) => bail!("each proposal requires item_id or source_path"),
        };

        let src_meta = validate_organize_source_path(&source_path, home, store_root)?;

        let is_wechat = matched_item.is_some_and(|i| i.source == OrganizeSource::WeChat)
            || is_wechat_source_path(&source_path)
            || is_under_any_dir(&source_path, &cfg.extra_wechat_dirs);

        let (dest_dir, _rel_dir) =
            validate_dest_dir_within_target_root(&spec.dest_dir, &raw_target_root, home)?;

        let dest_name = match spec.dest_name.as_deref() {
            Some(raw_name) => validate_single_filename(raw_name)?,
            None => source_path
                .file_name()
                .and_then(|s| s.to_str())
                .map(ToString::to_string)
                .context("source_path has no filename")?,
        };
        let dest_path = dest_dir.join(&dest_name);

        if src_meta.is_dir()
            && normalize_for_match(&dest_dir).starts_with(normalize_for_match(&source_path))
        {
            bail!(
                "cannot organize directory {} inside itself ({})",
                source_path.display(),
                dest_dir.display()
            );
        }

        let action = match spec.action.as_deref() {
            Some("trash_duplicate" | "TrashDuplicate") => {
                if is_wechat {
                    bail!("WeChat files cannot be trashed; WeChat items must use CopyVerify");
                }
                if !src_meta.is_file() {
                    bail!("TrashDuplicate requires a regular non-symlink file");
                }
                let dep = spec
                    .depends_on_item_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .context("TrashDuplicate requires non-empty depends_on_item_id")?
                    .to_string();
                dup_reclaimable_bytes = dup_reclaimable_bytes.saturating_add(src_meta.len());
                OrganizeActionKind::TrashDuplicate {
                    depends_on_item_id: dep,
                }
            }
            Some("copy_verify" | "CopyVerify") => OrganizeActionKind::CopyVerify,
            Some("copy" | "Copy") => {
                if is_wechat {
                    OrganizeActionKind::CopyVerify
                } else {
                    OrganizeActionKind::Copy
                }
            }
            Some("move" | "Move") | None => {
                if is_wechat {
                    OrganizeActionKind::CopyVerify
                } else {
                    OrganizeActionKind::Move
                }
            }
            Some(other) => bail!(
                "invalid organize action {other:?}; expected copy_verify, move, copy, or trash_duplicate"
            ),
        };

        let confidence = spec.confidence.unwrap_or(1.0);
        if !confidence.is_finite() {
            bail!("confidence must be a finite number");
        }
        let confidence = confidence.clamp(0.0, 1.0);
        let reason = spec
            .reason
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(default_reason)
            .to_string();

        let creates_new_dir = !dest_dir.exists();
        let prop_id = match &action {
            OrganizeActionKind::TrashDuplicate { .. } => {
                short_hash_id("dup", &format!("{item_id}:{}", dest_path.to_string_lossy()))
            }
            _ => short_hash_id(
                "prop",
                &format!("{item_id}:{}", dest_path.to_string_lossy()),
            ),
        };

        let proposal = OrganizeProposal {
            id: prop_id,
            item_id: item_id.clone(),
            source_path,
            dest_dir,
            dest_path,
            action,
            creates_new_dir,
            reason,
            confidence,
        };
        included_source_paths.insert(normalize_for_match(&proposal.source_path));
        included_item_ids.insert(item_id);
        if let Some(item) = matched_item {
            included_item_ids.insert(item.id.clone());
            if !matches!(proposal.action, OrganizeActionKind::TrashDuplicate { .. }) {
                if let Some(ref gid) = item.duplicate_group {
                    canonical_by_group
                        .entry(gid.clone())
                        .or_insert_with(|| proposal.clone());
                }
            }
        }
        proposals.push(proposal);
    }

    if auto_trash_duplicates {
        for (group_id, canonical) in canonical_by_group {
            let Some(member_ids) = org_groups.get(&group_id) else {
                continue;
            };
            let canonical_src_norm = normalize_for_match(&canonical.source_path);
            for member_id in member_ids {
                if member_id == &canonical.item_id || included_item_ids.contains(member_id) {
                    continue;
                }
                let Some(&dup_item) = items_by_id.get(member_id.as_str()) else {
                    continue;
                };
                let dup_src_norm = normalize_for_match(&dup_item.path);
                if dup_src_norm == canonical_src_norm
                    || included_source_paths.contains(&dup_src_norm)
                    || dup_item.source == OrganizeSource::WeChat
                    || is_wechat_source_path(&dup_item.path)
                {
                    continue;
                }
                dup_reclaimable_bytes = dup_reclaimable_bytes.saturating_add(dup_item.size_bytes);
                proposals.push(OrganizeProposal {
                    id: short_hash_id("dup", &format!("{group_id}:{}", dup_item.id)),
                    item_id: dup_item.id.clone(),
                    source_path: dup_item.path.clone(),
                    dest_dir: canonical.dest_dir.clone(),
                    dest_path: canonical.dest_path.clone(),
                    action: OrganizeActionKind::TrashDuplicate {
                        depends_on_item_id: canonical.item_id.clone(),
                    },
                    creates_new_dir: false,
                    reason: format!(
                        "Exact duplicate (group {group_id}) of {}; trash only after canonical archive verification.",
                        canonical
                            .dest_path
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("primary copy")
                    ),
                    confidence: 1.0,
                });
                included_item_ids.insert(dup_item.id.clone());
                included_source_paths.insert(dup_src_norm);
            }
        }
    }

    Ok(OrganizePlan {
        plan_id: new_timestamped_id("plan-org"),
        created_at: Utc::now().to_rfc3339(),
        target_root: raw_target_root,
        proposals,
        duplicates_reclaimable_bytes: dup_reclaimable_bytes,
    })
}

/// Rebase all proposal destinations in `plan` onto a validated `new_root`.
#[doc(hidden)]
pub fn rebase_organize_plan(
    plan: &mut OrganizePlan,
    new_root: &Path,
    home: &Path,
    store_root: &Path,
) -> Result<()> {
    validate_organize_target_root(new_root, home, store_root)?;
    let norm_old = normalize_for_match(&plan.target_root);
    for prop in &mut plan.proposals {
        let norm_dest_dir = normalize_for_match(&prop.dest_dir);
        let rel = norm_dest_dir.strip_prefix(&norm_old).with_context(|| {
            format!(
                "proposal {} dest_dir {} is outside original target_root {}",
                prop.id,
                prop.dest_dir.display(),
                plan.target_root.display()
            )
        })?;
        let new_dest_dir = if rel.as_os_str().is_empty() {
            new_root.to_path_buf()
        } else {
            new_root.join(rel)
        };
        let file_name = prop
            .dest_path
            .file_name()
            .context("proposal dest_path missing filename")?;
        prop.dest_dir = new_dest_dir.clone();
        prop.dest_path = new_dest_dir.join(file_name);
        prop.creates_new_dir = !new_dest_dir.exists();
    }
    plan.target_root = new_root.to_path_buf();
    Ok(())
}

/// Return the newest persisted [`OrganizePlan`], if any exist.
#[doc(hidden)]
pub fn find_latest_organize_plan(store: &DataStore) -> Result<Option<OrganizePlan>> {
    for id in store.list_plans()? {
        if let Ok(plan) = store.load_organize_plan(&id) {
            return Ok(Some(plan));
        }
    }
    Ok(None)
}

/// Expand `~/` against `home` and require an absolute path.
#[doc(hidden)]
pub fn resolve_absolute_path_strict(raw: &str, home: &Path) -> Result<PathBuf> {
    let expanded =
        expand_home_path(raw, home).with_context(|| format!("invalid or empty path: {raw:?}"))?;
    if !expanded.is_absolute() {
        bail!("path must be absolute or start with ~/ (got {raw:?})");
    }
    Ok(expanded)
}

fn validate_cleanup_target_security(
    target: &Path,
    scan: &ScanReport,
    home: &Path,
    store_root: &Path,
) -> Result<()> {
    safety::verify_scan_provenance(target, scan).map_err(anyhow::Error::from)?;
    safety::validate_safe_target(target, home).map_err(anyhow::Error::from)?;

    if contains_protected_subtree(target, home) {
        bail!(
            "path {} is an ancestor of a protected system, user, or WeChat subtree",
            target.display()
        );
    }
    if paths_overlap_store(target, store_root) {
        bail!(
            "path {} overlaps DiskSage data store {}",
            target.display(),
            store_root.display()
        );
    }
    if directory_contains_wechat_db(target) {
        bail!(
            "directory {} contains protected WeChat database files",
            target.display()
        );
    }
    if fs::symlink_metadata(target).is_err() {
        bail!("target path does not exist: {}", target.display());
    }
    Ok(())
}

fn build_manual_cleanup_candidate(
    target: &Path,
    requested_tier: Option<RiskTier>,
    requested_action: Option<RequestedCleanupAction>,
) -> Result<CleanupCandidate> {
    let meta = fs::symlink_metadata(target)
        .with_context(|| format!("failed to inspect {}", target.display()))?;
    if meta.file_type().is_symlink() {
        bail!("refusing symlink cleanup target {}", target.display());
    }

    let action = match requested_action {
        Some(RequestedCleanupAction::Remove) => CleanupAction::Remove,
        Some(RequestedCleanupAction::Trash) | None => CleanupAction::Trash,
        Some(RequestedCleanupAction::Truncate) => {
            if !meta.is_file() {
                bail!(
                    "Truncate action requires a regular file ({})",
                    target.display()
                );
            }
            CleanupAction::Truncate
        }
    };

    let tier = match requested_tier {
        Some(RiskTier::Tier3Protected) => RiskTier::Tier3Protected,
        _ => RiskTier::Tier2Review,
    };

    let estimated_bytes = measure_path_bytes(target, &meta);
    let last_modified_ts = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            meta.mtime()
        }
        #[cfg(not(unix))]
        {
            0
        }
    };
    let title = target
        .file_name()
        .and_then(|s| s.to_str())
        .map(|s| format!("Inspected target ({s})"))
        .unwrap_or_else(|| "Inspected target".to_string());

    Ok(CleanupCandidate {
        id: short_hash_id("manual", &target.to_string_lossy()),
        path: target.to_path_buf(),
        rule_id: "manual.inspected".to_string(),
        title,
        category: "manual".to_string(),
        tier,
        action,
        estimated_bytes,
        last_modified_ts,
        reason: "Selected from scan/inspect provenance for cleanup plan.".to_string(),
        safety: SafetyFlags::default(),
        source: CandidateSource::Manual,
    })
}

fn harden_cleanup_candidate(
    mut cand: CleanupCandidate,
    scan: &ScanReport,
    home: &Path,
    store_root: &Path,
    running_processes: &[String],
    requested_tier: Option<RiskTier>,
    requested_action: Option<RequestedCleanupAction>,
) -> Result<CleanupCandidate> {
    let is_docker = matches!(cand.action, CleanupAction::DockerPrune { .. });
    if !is_docker {
        validate_cleanup_target_security(&cand.path, scan, home, store_root)?;
    }

    if let Some(req_tier) = requested_tier {
        cand.tier = cand.tier.max(req_tier);
    }
    if let Some(req_action) = requested_action {
        let is_locked = cand.tier == RiskTier::Tier3Protected
            || cand.safety.running_conflict
            || cand.safety.advisory_only
            || matches!(
                cand.action,
                CleanupAction::AdvisoryOnly { .. }
                    | CleanupAction::DockerPrune { .. }
                    | CleanupAction::CliCommand { .. }
                    | CleanupAction::SurgicalIntelBrew { .. }
            );
        if !is_locked {
            cand.action = match req_action {
                RequestedCleanupAction::Remove => CleanupAction::Remove,
                RequestedCleanupAction::Trash => CleanupAction::Trash,
                RequestedCleanupAction::Truncate => {
                    let meta = fs::symlink_metadata(&cand.path)?;
                    if meta.file_type().is_symlink() || !meta.is_file() {
                        bail!(
                            "Truncate action requires a regular file ({})",
                            cand.path.display()
                        );
                    }
                    CleanupAction::Truncate
                }
            };
        }
    }

    let norm = normalize_for_match(&cand.path);
    let overlapping_running = scan.candidates.iter().find(|c| {
        c.safety.running_conflict
            && (normalize_for_match(&c.path).starts_with(&norm)
                || norm.starts_with(normalize_for_match(&c.path)))
    });
    let live_running = if is_docker {
        None
    } else {
        safety::detect_running_conflict(&cand.path, running_processes, home)
    };
    if let Some(proc_desc) = live_running.or_else(|| {
        overlapping_running.map(|c| {
            c.safety
                .running_process
                .clone()
                .unwrap_or_else(|| "running process".to_string())
        })
    }) {
        cand.safety.running_conflict = true;
        cand.safety.running_process = Some(proc_desc);
        cand.tier = RiskTier::Tier3Protected;
    }

    if !is_docker
        && fs::symlink_metadata(&cand.path).is_ok()
        && !safety::is_user_writable(&cand.path)
    {
        let is_truncate = matches!(cand.action, CleanupAction::Truncate);
        cand.safety.advisory_only = true;
        cand.tier = RiskTier::Tier3Protected;
        cand.action = CleanupAction::AdvisoryOnly {
            suggested_command: build_advisory_command(&cand.path, is_truncate),
        };
    }

    if cand.safety.advisory_only || matches!(cand.action, CleanupAction::AdvisoryOnly { .. }) {
        cand.tier = RiskTier::Tier3Protected;
    }

    let live_dirty = !is_docker
        && fs::symlink_metadata(&cand.path).is_ok_and(|m| m.is_dir())
        && safety::check_git_dirty(&cand.path);
    let is_manual = cand.source == CandidateSource::Manual;
    let scan_dirty = !is_docker
        && scan.candidates.iter().any(|c| {
            let c_norm = normalize_for_match(&c.path);
            c.safety.git_dirty
                && (c_norm.starts_with(&norm) || (is_manual && norm.starts_with(&c_norm)))
        });
    if cand.safety.git_dirty || live_dirty || scan_dirty {
        cand.safety.git_dirty = true;
        if cand.tier == RiskTier::Tier1Safe {
            cand.tier = RiskTier::Tier2Review;
        }
        if matches!(cand.action, CleanupAction::Remove) {
            cand.action = CleanupAction::Trash;
        }
    }

    Ok(cand)
}

fn validate_organize_source_path(
    source_path: &Path,
    home: &Path,
    store_root: &Path,
) -> Result<fs::Metadata> {
    if source_path.as_os_str().is_empty()
        || source_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        bail!("unsafe organize source path: {}", source_path.display());
    }
    let resolved = resolve_symlinks_lexically(source_path)?;
    if is_wechat_db_path(&normalize_for_match(source_path))
        || is_wechat_db_path(&normalize_for_match(&resolved))
        || paths_overlap_store(source_path, store_root)
        || is_protected_organize_path(source_path, Some(home))
        || is_protected_organize_path(&resolved, Some(home))
    {
        bail!(
            "source path {} is protected and cannot be organized",
            source_path.display()
        );
    }
    let meta = fs::symlink_metadata(source_path)
        .with_context(|| format!("source path unavailable: {}", source_path.display()))?;
    if meta.file_type().is_symlink() || (!meta.is_file() && !meta.is_dir()) {
        bail!(
            "organize source {} must be a regular file or non-symlink directory",
            source_path.display()
        );
    }
    if meta.is_file() && is_dataless_file(&meta) {
        bail!(
            "refusing iCloud SF_DATALESS placeholder {}",
            source_path.display()
        );
    }
    if meta.is_dir() && directory_contains_wechat_db(source_path) {
        bail!(
            "directory source {} contains protected WeChat database files",
            source_path.display()
        );
    }
    Ok(meta)
}

fn validate_dest_dir_within_target_root(
    raw_dest: &str,
    target_root: &Path,
    home: &Path,
) -> Result<(PathBuf, String)> {
    let trimmed = raw_dest.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        bail!("dest_dir must not be empty");
    }

    let expanded = if trimmed == "~" || trimmed.starts_with("~/") {
        expand_home_path(trimmed, home).with_context(|| format!("invalid dest_dir {raw_dest:?}"))?
    } else if trimmed.starts_with('~') {
        bail!("unsupported tilde dest_dir {raw_dest:?}");
    } else {
        PathBuf::from(trimmed)
    };

    if expanded
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        bail!("dest_dir {raw_dest:?} must not contain `..` traversal");
    }

    let norm_root = lexical_normalize(target_root);
    let candidate = if expanded.is_absolute() {
        lexical_normalize(&expanded)
    } else {
        lexical_normalize(&norm_root.join(&expanded))
    };

    let alias_root = strip_macos_private_alias(&norm_root);
    let alias_cand = strip_macos_private_alias(&candidate);
    let rel = alias_cand.strip_prefix(&alias_root).with_context(|| {
        format!(
            "dest_dir {} escapes target_root {}",
            raw_dest,
            target_root.display()
        )
    })?;

    let resolved_root = resolve_symlinks_lexically(&norm_root)?;
    let resolved_cand = resolve_symlinks_lexically(&candidate)?;
    if !strip_macos_private_alias(&resolved_cand)
        .starts_with(strip_macos_private_alias(&resolved_root))
    {
        bail!(
            "symlink escape detected: dest_dir {} resolves outside {}",
            raw_dest,
            target_root.display()
        );
    }
    if let Ok(meta) = fs::symlink_metadata(&resolved_cand) {
        if !meta.is_dir() {
            bail!(
                "destination {} exists and is not a directory",
                resolved_cand.display()
            );
        }
    }

    let final_dir = if rel.as_os_str().is_empty() {
        target_root.to_path_buf()
    } else {
        target_root.join(rel)
    };
    let rel_str = rel.to_string_lossy().replace('\\', "/");
    Ok((final_dir, rel_str))
}

fn validate_single_filename(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains('/')
        || trimmed.contains('\\')
    {
        bail!("invalid destination filename {raw:?}");
    }
    let mut comps = Path::new(trimmed).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(name)), None) => Ok(name.to_string_lossy().into_owned()),
        _ => bail!("invalid destination filename {raw:?}"),
    }
}

fn is_under_any_dir(path: &Path, dirs: &[PathBuf]) -> bool {
    let norm = normalize_for_match(path);
    dirs.iter()
        .any(|d| norm.starts_with(normalize_for_match(d)))
}

fn is_dataless_file(meta: &fs::Metadata) -> bool {
    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt as MacosMetadataExt;
        meta.st_flags() & 0x4000_0000 != 0
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = meta;
        false
    }
}

fn measure_path_bytes(path: &Path, meta: &fs::Metadata) -> u64 {
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_file() {
        if is_dataless_file(meta) {
            return 0;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let phys = meta.blocks().saturating_mul(512);
            return if phys > 0 { phys } else { meta.len() };
        }
        #[cfg(not(unix))]
        {
            return meta.len();
        }
    }
    if !meta.is_dir() {
        return 0;
    }
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    let mut seen = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            seen += 1;
            if seen > 20_000 {
                return total;
            }
            let p = entry.path();
            let Ok(m) = fs::symlink_metadata(&p) else {
                continue;
            };
            if m.file_type().is_symlink() {
                continue;
            }
            if m.is_dir() {
                stack.push(p);
            } else if m.is_file() && !is_dataless_file(&m) {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    let phys = m.blocks().saturating_mul(512);
                    total = total.saturating_add(if phys > 0 { phys } else { m.len() });
                }
                #[cfg(not(unix))]
                {
                    total = total.saturating_add(m.len());
                }
            }
        }
    }
    total
}

fn build_advisory_command(path: &Path, is_truncate: bool) -> String {
    let raw = path.to_string_lossy();
    let quoted = if raw
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | ':' | '+'))
    {
        raw.into_owned()
    } else {
        format!("'{}'", raw.replace('\'', "'\\''"))
    };
    if is_truncate {
        format!("sudo truncate -s 0 {quoted}")
    } else {
        format!("sudo rm -rf {quoted}")
    }
}

fn short_hash_id(prefix: &str, seed: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in seed.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{prefix}-{hash:016x}")
}
