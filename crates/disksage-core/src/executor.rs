use crate::models::{
    CleanupAction, CleanupCandidate, CleanupPlan, DockerPruneScope, OrganizeActionKind,
    OrganizePlan, OrganizeProposal, RiskTier, RunLogEntry, ScanReport,
};
use crate::organizer::{compute_sha256, is_mac_package_bundle};
use crate::safety::{
    self, contains_protected_subtree, directory_contains_wechat_db, is_protected_organize_path,
    is_wechat_db_target, is_wechat_source_path, lexical_normalize, normalize_for_match,
    paths_overlap_store, resolve_symlinks_lexically,
};
use crate::scanner::query_volume_overview;
use crate::store::DataStore;
use anyhow::{bail, Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

#[cfg(target_os = "macos")]
const SF_DATALESS: u32 = 0x4000_0000;
const COPY_BUFFER_BYTES: usize = 65_536;

/// Runtime options controlling cleanup execution guardrails and behavior.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupExecOptions {
    pub dry_run: bool,
    pub allow_dirty: bool,
    pub permanent_tier2: bool,
    pub thin_snapshots: bool,
    pub home: PathBuf,
    pub running_processes: Vec<String>,
}

/// Per-item execution outcome for cleanup and organization runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecItemOutcome {
    pub item_id: String,
    pub path: PathBuf,
    pub status: String,
    pub reclaimed_estimate: u64,
    pub error: Option<String>,
}

/// Summary and real disk-space delta for a cleanup execution run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupExecutionResult {
    pub run_id: String,
    pub dry_run: bool,
    pub free_before_bytes: u64,
    pub free_after_bytes: u64,
    pub net_reclaimed_bytes: i64,
    pub snapshots_thinned: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub docker_raw_notice: Option<String>,
    pub outcomes: Vec<ExecItemOutcome>,
}

/// Summary and real disk-space delta for an organization execution run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrganizeExecutionResult {
    pub run_id: String,
    pub dry_run: bool,
    pub outcomes: Vec<ExecItemOutcome>,
    pub succeeded_count: usize,
    pub skipped_count: usize,
    pub failed_count: usize,
    pub free_before_bytes: u64,
    pub free_after_bytes: u64,
    pub net_reclaimed_bytes: i64,
}

/// Outcome for a single replayed transaction log entry during `undo_run`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UndoItemOutcome {
    pub seq: u64,
    pub kind: String,
    pub source_path: PathBuf,
    pub dest_path: Option<PathBuf>,
    pub status: String,
    pub message: Option<String>,
}

/// Summary of rolling back a persisted run via `undo_run`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UndoResult {
    pub run_id: String,
    pub restored_count: usize,
    pub skipped_count: usize,
    pub failed_count: usize,
    pub removed_dirs: Vec<PathBuf>,
    pub notices: Vec<String>,
    pub outcomes: Vec<UndoItemOutcome>,
}

/// Execute selected items from `plan` after re-validating scan provenance, path safety,
/// running-process conflicts, `Tier3Protected`, and `git_dirty` guardrails in real time.
pub fn execute_cleanup_plan(
    plan: &CleanupPlan,
    scan: &ScanReport,
    item_ids: &[String],
    opts: &CleanupExecOptions,
    store: &DataStore,
) -> Result<CleanupExecutionResult> {
    if plan.scan_id != scan.scan_id {
        bail!(
            "cleanup plan {} targets scan {}, but scan {} was provided",
            plan.plan_id,
            plan.scan_id,
            scan.scan_id
        );
    }

    let run_id = new_run_id("clean");
    let probe_path = select_probe_path(Some(&opts.home), &scan.roots);
    let free_before_bytes = query_volume_overview(&probe_path).free_bytes;
    let has_docker_prune = !opts.dry_run
        && plan.items.iter().any(|c| {
            item_ids.iter().any(|id| id == &c.id)
                && matches!(c.action, CleanupAction::DockerPrune { .. })
        });
    let docker_raw_before = if has_docker_prune {
        measure_docker_raw_physical(&opts.home)
    } else {
        None
    };

    let candidates_by_id: HashMap<&str, &CleanupCandidate> =
        plan.items.iter().map(|c| (c.id.as_str(), c)).collect();
    let mut seen_ids = HashSet::new();
    let mut outcomes = Vec::new();
    let mut seq: u64 = 0;
    let mut reclaimed_for_snapshots: u64 = 0;

    for raw_id in item_ids {
        if !seen_ids.insert(raw_id.as_str()) {
            continue;
        }
        let Some(&cand) = candidates_by_id.get(raw_id.as_str()) else {
            outcomes.push(outcome_err(
                raw_id,
                PathBuf::new(),
                "not_found",
                format!("item_id {raw_id:?} not found in cleanup plan"),
            ));
            continue;
        };

        let outcome = execute_single_cleanup_candidate(
            cand,
            scan,
            opts,
            store,
            &run_id,
            &mut seq,
            &mut reclaimed_for_snapshots,
        )?;
        outcomes.push(outcome);
    }

    let snapshots_thinned = if opts.thin_snapshots && !opts.dry_run && reclaimed_for_snapshots > 0 {
        Some(thin_tm_snapshots(reclaimed_for_snapshots)?)
    } else {
        None
    };

    let docker_raw_notice = if has_docker_prune {
        let docker_raw_after = measure_docker_raw_physical(&opts.home);
        format_docker_raw_notice(docker_raw_before, docker_raw_after)
    } else {
        None
    };

    let free_after_bytes = if opts.dry_run {
        free_before_bytes
    } else {
        query_volume_overview(&probe_path).free_bytes
    };

    Ok(CleanupExecutionResult {
        run_id,
        dry_run: opts.dry_run,
        free_before_bytes,
        free_after_bytes,
        net_reclaimed_bytes: compute_net_reclaimed_bytes(free_before_bytes, free_after_bytes),
        snapshots_thinned,
        docker_raw_notice,
        outcomes,
    })
}

fn execute_single_cleanup_candidate(
    cand: &CleanupCandidate,
    scan: &ScanReport,
    opts: &CleanupExecOptions,
    store: &DataStore,
    run_id: &str,
    seq: &mut u64,
    reclaimed_for_snapshots: &mut u64,
) -> Result<ExecItemOutcome> {
    if let Some(refused) = guard_cleanup_candidate(cand, scan, opts, store) {
        return Ok(refused);
    }

    let est_bytes = estimate_cleanup_bytes(cand);
    if opts.dry_run {
        return Ok(outcome_ok(
            &cand.id,
            cand.path.clone(),
            "dry_run",
            est_bytes,
        ));
    }

    let is_git_dirty = cand.safety.git_dirty
        || (!matches!(cand.action, CleanupAction::DockerPrune { .. })
            && safety::check_git_dirty(&cand.path));
    let (kind_label, exec_res) = run_cleanup_mutation(cand, opts, is_git_dirty);

    *seq += 1;
    match exec_res {
        Ok(status) => {
            *reclaimed_for_snapshots = reclaimed_for_snapshots.saturating_add(est_bytes);
            append_run_log(
                store,
                run_id,
                *seq,
                kind_label,
                &cand.path,
                None,
                None,
                Vec::new(),
                "ok",
                None,
            )?;
            Ok(outcome_ok(&cand.id, cand.path.clone(), status, est_bytes))
        }
        Err(err) => {
            let err_str = err.to_string();
            append_run_log(
                store,
                run_id,
                *seq,
                kind_label,
                &cand.path,
                None,
                None,
                Vec::new(),
                "failed",
                Some(err_str.clone()),
            )?;
            Ok(outcome_err(&cand.id, cand.path.clone(), "failed", err_str))
        }
    }
}

fn guard_cleanup_candidate(
    cand: &CleanupCandidate,
    scan: &ScanReport,
    opts: &CleanupExecOptions,
    store: &DataStore,
) -> Option<ExecItemOutcome> {
    let is_docker = matches!(cand.action, CleanupAction::DockerPrune { .. });

    if !is_docker {
        if let Err(err) = safety::validate_safe_target(&cand.path, &opts.home) {
            return Some(outcome_err(
                &cand.id,
                cand.path.clone(),
                "refused_protected",
                err.to_string(),
            ));
        }
        if contains_protected_subtree(&cand.path, &opts.home) {
            return Some(outcome_err(
                &cand.id,
                cand.path.clone(),
                "refused_protected",
                format!(
                    "path {} is an ancestor of a protected user, system, or WeChat DB subtree",
                    cand.path.display()
                ),
            ));
        }
        if paths_overlap_store(&cand.path, store.root()) {
            return Some(outcome_err(
                &cand.id,
                cand.path.clone(),
                "refused_protected",
                format!(
                    "path {} overlaps DiskSage data store {}",
                    cand.path.display(),
                    store.root().display()
                ),
            ));
        }
        if matches!(
            cand.action,
            CleanupAction::Remove | CleanupAction::Trash | CleanupAction::SurgicalIntelBrew { .. }
        ) && directory_contains_wechat_db(&cand.path)
        {
            return Some(outcome_err(
                &cand.id,
                cand.path.clone(),
                "refused_protected",
                format!(
                    "directory {} contains protected WeChat database files",
                    cand.path.display()
                ),
            ));
        }
    }

    if !verify_candidate_provenance(cand, scan) {
        return Some(outcome_err(
            &cand.id,
            cand.path.clone(),
            "refused_provenance",
            format!(
                "target {} is outside provenance of scan {}",
                cand.path.display(),
                scan.scan_id
            ),
        ));
    }

    if let Some(refused) = guard_cleanup_action_structure(cand) {
        return Some(refused);
    }

    if cand.safety.running_conflict {
        let proc_desc = cand
            .safety
            .running_process
            .as_deref()
            .unwrap_or("running process");
        return Some(outcome_err(
            &cand.id,
            cand.path.clone(),
            "refused_running_conflict",
            format!("running process conflict: {proc_desc}"),
        ));
    }
    if let Some(proc_desc) =
        safety::detect_running_conflict(&cand.path, &opts.running_processes, &opts.home)
    {
        return Some(outcome_err(
            &cand.id,
            cand.path.clone(),
            "refused_running_conflict",
            format!("live running process conflict: {proc_desc}"),
        ));
    }
    if matches!(cand.action, CleanupAction::AdvisoryOnly { .. }) || cand.safety.advisory_only {
        return Some(outcome_ok(&cand.id, cand.path.clone(), "advisory_only", 0));
    }
    if cand.tier == RiskTier::Tier3Protected {
        return Some(outcome_err(
            &cand.id,
            cand.path.clone(),
            "refused_protected",
            "Tier 3 protected targets cannot be modified by executor".to_string(),
        ));
    }

    let is_git_dirty = cand.safety.git_dirty || (!is_docker && safety::check_git_dirty(&cand.path));
    if is_git_dirty && !opts.allow_dirty {
        return Some(outcome_err(
            &cand.id,
            cand.path.clone(),
            "refused_git_dirty",
            "target has uncommitted git changes; enable allow_dirty to trash".to_string(),
        ));
    }

    guard_cleanup_target_state(cand)
}

fn guard_cleanup_action_structure(cand: &CleanupCandidate) -> Option<ExecItemOutcome> {
    match &cand.action {
        CleanupAction::SurgicalIntelBrew {
            cellar_path,
            bin_dirs,
        } => {
            if normalize_for_match(cellar_path) != normalize_for_match(&cand.path) {
                return Some(outcome_err(
                    &cand.id,
                    cand.path.clone(),
                    "refused_provenance",
                    "SurgicalIntelBrew cellar_path does not match candidate path".to_string(),
                ));
            }
            for dir in bin_dirs {
                if has_parent_traversal(dir)
                    || fs::symlink_metadata(dir).is_ok_and(|m| m.file_type().is_symlink())
                {
                    return Some(outcome_err(
                        &cand.id,
                        cand.path.clone(),
                        "refused_protected",
                        format!("unsafe bin_dir for SurgicalIntelBrew: {}", dir.display()),
                    ));
                }
            }
            None
        }
        CleanupAction::CliCommand { program, args } if !is_allowed_cli_command(program, args) => {
            Some(outcome_err(
                &cand.id,
                cand.path.clone(),
                "refused_protected",
                format!("CLI command `{program}` is outside unprivileged allowlist"),
            ))
        }
        _ => None,
    }
}

fn guard_cleanup_target_state(cand: &CleanupCandidate) -> Option<ExecItemOutcome> {
    let target = match &cand.action {
        CleanupAction::SurgicalIntelBrew { cellar_path, .. } => cellar_path.as_path(),
        CleanupAction::Truncate | CleanupAction::Remove | CleanupAction::Trash => &cand.path,
        CleanupAction::AdvisoryOnly { .. }
        | CleanupAction::CliCommand { .. }
        | CleanupAction::DockerPrune { .. } => return None,
    };

    let meta = match fs::symlink_metadata(target) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Some(outcome_ok(
                &cand.id,
                cand.path.clone(),
                "skipped_not_found",
                0,
            ));
        }
        Err(err) => {
            return Some(outcome_err(
                &cand.id,
                cand.path.clone(),
                "failed",
                err.to_string(),
            ));
        }
    };

    match &cand.action {
        CleanupAction::Truncate => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Some(outcome_err(
                    &cand.id,
                    cand.path.clone(),
                    "refused_protected",
                    "Truncate refuses symlinks and non-regular files".to_string(),
                ));
            }
            if !safety::is_user_writable(&cand.path) {
                return Some(outcome_err(
                    &cand.id,
                    cand.path.clone(),
                    "advisory_only",
                    "file is not writable by current user".to_string(),
                ));
            }
        }
        CleanupAction::SurgicalIntelBrew { .. }
            if meta.file_type().is_symlink() || !meta.is_dir() =>
        {
            return Some(outcome_err(
                &cand.id,
                cand.path.clone(),
                "refused_protected",
                "SurgicalIntelBrew cellar_path must be a non-symlink directory".to_string(),
            ));
        }
        _ => {}
    }
    None
}

fn run_cleanup_mutation(
    cand: &CleanupCandidate,
    opts: &CleanupExecOptions,
    is_git_dirty: bool,
) -> (&'static str, Result<&'static str>) {
    match &cand.action {
        CleanupAction::Remove => {
            if is_git_dirty && !opts.permanent_tier2 {
                ("CleanupTrash", trash_path(&cand.path).map(|()| "trashed"))
            } else {
                (
                    "CleanupRemove",
                    remove_path_safely(&cand.path).map(|()| "removed"),
                )
            }
        }
        CleanupAction::Trash => {
            if opts.permanent_tier2 {
                (
                    "CleanupRemove",
                    remove_path_safely(&cand.path).map(|()| "removed"),
                )
            } else {
                ("CleanupTrash", trash_path(&cand.path).map(|()| "trashed"))
            }
        }
        CleanupAction::Truncate => (
            "CleanupTruncate",
            truncate_regular_file_safely(&cand.path).map(|()| "truncated"),
        ),
        CleanupAction::SurgicalIntelBrew {
            cellar_path,
            bin_dirs,
        } => (
            "CleanupSurgicalIntelBrew",
            execute_surgical_intel_brew(cellar_path, bin_dirs, false).map(|_| "intel_brew_cleaned"),
        ),
        CleanupAction::CliCommand { program, args } => (
            "CleanupCliCommand",
            execute_cli_command(program, args, &opts.home).map(|_| "command_executed"),
        ),
        CleanupAction::DockerPrune { scope } => (
            "CleanupDockerPrune",
            execute_docker_prune(*scope).map(|_| "docker_pruned"),
        ),
        CleanupAction::AdvisoryOnly { .. } => unreachable!("handled in guard_cleanup_candidate"),
    }
}

/// Execute selected proposals from `plan` in strict two-phase order:
/// Phase 1 executes all `CopyVerify`, `Move`, and `Copy` actions first;
/// Phase 2 executes `TrashDuplicate` ONLY if its `depends_on_item_id` succeeded in Phase 1
/// and its source is NOT inside a WeChat container.
pub fn execute_organize_plan(
    plan: &OrganizePlan,
    proposal_ids: &[String],
    dry_run: bool,
    store: &DataStore,
) -> Result<OrganizeExecutionResult> {
    let run_id = new_run_id("organize");
    let probe_path = select_probe_path(Some(&plan.target_root), &[]);
    let free_before_bytes = query_volume_overview(&probe_path).free_bytes;

    let proposals_by_id: HashMap<&str, &OrganizeProposal> =
        plan.proposals.iter().map(|p| (p.id.as_str(), p)).collect();

    let mut ordered_ids = Vec::new();
    let mut seen_ids = HashSet::new();
    let mut primary_proposals = Vec::new();
    let mut duplicate_proposals = Vec::new();
    let mut outcomes_by_id: HashMap<String, ExecItemOutcome> = HashMap::new();

    for pid in proposal_ids {
        if !seen_ids.insert(pid.as_str()) {
            continue;
        }
        ordered_ids.push(pid.clone());
        let Some(&prop) = proposals_by_id.get(pid.as_str()) else {
            outcomes_by_id.insert(
                pid.clone(),
                outcome_err(
                    pid,
                    PathBuf::new(),
                    "not_found",
                    format!("proposal id {pid:?} not found in organize plan"),
                ),
            );
            continue;
        };
        match prop.action {
            OrganizeActionKind::TrashDuplicate { .. } => duplicate_proposals.push(prop),
            OrganizeActionKind::CopyVerify
            | OrganizeActionKind::Move
            | OrganizeActionKind::Copy => primary_proposals.push(prop),
        }
    }

    let mut ctx = OrganizeBatchState {
        dry_run,
        store,
        run_id: &run_id,
        seq: 0,
        succeeded_item_ids: HashSet::new(),
        succeeded_sha256_by_item: HashMap::new(),
        succeeded_dest_by_item: HashMap::new(),
        dry_run_claimed_dests: HashSet::new(),
    };

    for prop in primary_proposals {
        let outcome = execute_primary_organize_proposal(prop, plan, &mut ctx)?;
        outcomes_by_id.insert(prop.id.clone(), outcome);
    }
    for prop in duplicate_proposals {
        let outcome = execute_trash_duplicate_proposal(prop, &mut ctx)?;
        outcomes_by_id.insert(prop.id.clone(), outcome);
    }

    let mut outcomes = Vec::with_capacity(ordered_ids.len());
    let (mut succeeded_count, mut skipped_count, mut failed_count) = (0usize, 0usize, 0usize);
    for pid in ordered_ids {
        if let Some(outcome) = outcomes_by_id.remove(&pid) {
            match outcome.status.as_str() {
                "copied_verified" | "copied" | "moved" | "trashed" | "dry_run" => {
                    succeeded_count += 1
                }
                "already_archived" | "skipped_dependency_failed" | "skipped_not_found" => {
                    skipped_count += 1
                }
                _ => failed_count += 1,
            }
            outcomes.push(outcome);
        }
    }

    let free_after_bytes = if dry_run {
        free_before_bytes
    } else {
        query_volume_overview(&probe_path).free_bytes
    };

    Ok(OrganizeExecutionResult {
        run_id,
        dry_run,
        outcomes,
        succeeded_count,
        skipped_count,
        failed_count,
        free_before_bytes,
        free_after_bytes,
        net_reclaimed_bytes: compute_net_reclaimed_bytes(free_before_bytes, free_after_bytes),
    })
}

struct OrganizeBatchState<'a> {
    dry_run: bool,
    store: &'a DataStore,
    run_id: &'a str,
    seq: u64,
    succeeded_item_ids: HashSet<String>,
    succeeded_sha256_by_item: HashMap<String, String>,
    succeeded_dest_by_item: HashMap<String, PathBuf>,
    dry_run_claimed_dests: HashSet<PathBuf>,
}

fn execute_primary_organize_proposal(
    prop: &OrganizeProposal,
    plan: &OrganizePlan,
    ctx: &mut OrganizeBatchState<'_>,
) -> Result<ExecItemOutcome> {
    let src_meta = match guard_primary_organize_proposal(prop, plan, ctx.store.root()) {
        Ok(m) => m,
        Err(outcome) => return Ok(outcome),
    };

    // WeChat sources ALWAYS lock to CopyVerify — never Move or delete!
    let effective_action = if is_wechat_source_path(&prop.source_path) {
        OrganizeActionKind::CopyVerify
    } else {
        prop.action.clone()
    };

    let src_is_dir = src_meta.is_dir();
    if let Some(outcome) = check_self_or_nested_organize(prop, src_is_dir, ctx) {
        return Ok(outcome);
    }

    let is_plain_atomic_folder = src_is_dir && !is_mac_package_bundle(&prop.source_path);
    let source_bytes = measure_path_bytes(&prop.source_path, &src_meta);

    if !src_is_dir
        && matches!(
            effective_action,
            OrganizeActionKind::CopyVerify | OrganizeActionKind::Copy
        )
    {
        let src_sha = match compute_sha256(&prop.source_path) {
            Ok(h) => h,
            Err(err) => {
                return Ok(outcome_err(
                    &prop.id,
                    prop.source_path.clone(),
                    "failed",
                    err.to_string(),
                ))
            }
        };
        if dest_matches_sha256(&prop.dest_path, &src_sha) {
            ctx.succeeded_item_ids.insert(prop.item_id.clone());
            ctx.succeeded_sha256_by_item
                .insert(prop.item_id.clone(), src_sha.clone());
            ctx.succeeded_dest_by_item
                .insert(prop.item_id.clone(), prop.dest_path.clone());
            if !ctx.dry_run {
                ctx.seq += 1;
                append_run_log(
                    ctx.store,
                    ctx.run_id,
                    ctx.seq,
                    action_log_kind(&effective_action),
                    &prop.source_path,
                    Some(prop.dest_path.clone()),
                    Some(src_sha),
                    Vec::new(),
                    "already_archived",
                    None,
                )?;
            }
            return Ok(outcome_ok(
                &prop.id,
                prop.dest_path.clone(),
                "already_archived",
                0,
            ));
        }
        ctx.succeeded_sha256_by_item
            .insert(prop.item_id.clone(), src_sha);
    } else if ctx.dry_run && !src_is_dir {
        if let Ok(sha) = compute_sha256(&prop.source_path) {
            ctx.succeeded_sha256_by_item
                .insert(prop.item_id.clone(), sha);
        }
    }

    if ctx.dry_run {
        let preview_dest = resolve_unique_dest_path(
            &prop.dest_path,
            is_plain_atomic_folder,
            &ctx.dry_run_claimed_dests,
        );
        ctx.dry_run_claimed_dests
            .insert(normalize_for_match(&preview_dest));
        ctx.succeeded_item_ids.insert(prop.item_id.clone());
        ctx.succeeded_dest_by_item
            .insert(prop.item_id.clone(), preview_dest.clone());
        return Ok(outcome_ok(&prop.id, preview_dest, "dry_run", 0));
    }

    let final_dest =
        resolve_unique_dest_path(&prop.dest_path, is_plain_atomic_folder, &HashSet::new());
    let dest_parent = final_dest
        .parent()
        .context("destination path has no parent directory")?;
    let created_dirs = match create_dirs_recording(&plan.target_root, dest_parent) {
        Ok(dirs) => dirs,
        Err(err) => return Ok(outcome_err(&prop.id, final_dest, "failed", err.to_string())),
    };

    let (kind_str, status_str, op_res) = run_primary_organize_op(
        &effective_action,
        &prop.source_path,
        &final_dest,
        src_is_dir,
    );

    ctx.seq += 1;
    match op_res {
        Ok(maybe_sha) => {
            if !src_is_dir {
                if let Some(ref sha) = maybe_sha {
                    ctx.succeeded_sha256_by_item
                        .insert(prop.item_id.clone(), sha.clone());
                }
            }
            ctx.succeeded_item_ids.insert(prop.item_id.clone());
            ctx.succeeded_dest_by_item
                .insert(prop.item_id.clone(), final_dest.clone());
            append_run_log(
                ctx.store,
                ctx.run_id,
                ctx.seq,
                kind_str,
                &prop.source_path,
                Some(final_dest.clone()),
                maybe_sha,
                created_dirs,
                "ok",
                None,
            )?;
            let reclaimed = if kind_str == "Move" { source_bytes } else { 0 };
            Ok(outcome_ok(&prop.id, final_dest, status_str, reclaimed))
        }
        Err(err) => {
            prune_dirs_reverse(&created_dirs);
            let err_str = err.to_string();
            append_run_log(
                ctx.store,
                ctx.run_id,
                ctx.seq,
                kind_str,
                &prop.source_path,
                Some(final_dest.clone()),
                None,
                Vec::new(),
                "failed",
                Some(err_str.clone()),
            )?;
            Ok(outcome_err(&prop.id, final_dest, "failed", err_str))
        }
    }
}

fn guard_primary_organize_proposal(
    prop: &OrganizeProposal,
    plan: &OrganizePlan,
    store_root: &Path,
) -> std::result::Result<fs::Metadata, ExecItemOutcome> {
    if prop.source_path.as_os_str().is_empty()
        || has_parent_traversal(&prop.source_path)
        || resolve_path_with_symlinks(&prop.source_path).is_err()
        || is_wechat_db_target(&prop.source_path)
        || paths_overlap_store(&prop.source_path, store_root)
        || is_protected_organize_path(&prop.source_path, dirs::home_dir().as_deref())
    {
        return Err(outcome_err(
            &prop.id,
            prop.source_path.clone(),
            "refused_protected",
            "unsafe or protected organize source path".to_string(),
        ));
    }

    if let Err(err) =
        validate_organize_destination(&plan.target_root, &prop.dest_dir, &prop.dest_path)
    {
        return Err(outcome_err(
            &prop.id,
            prop.dest_path.clone(),
            "refused_protected",
            err.to_string(),
        ));
    }

    let src_meta = fs::symlink_metadata(&prop.source_path).map_err(|err| {
        outcome_err(
            &prop.id,
            prop.source_path.clone(),
            "failed",
            format!("source unavailable: {err}"),
        )
    })?;
    if src_meta.file_type().is_symlink() || (!src_meta.is_file() && !src_meta.is_dir()) {
        return Err(outcome_err(
            &prop.id,
            prop.source_path.clone(),
            "refused_protected",
            "organize source must be a regular file or non-symlink directory".to_string(),
        ));
    }
    if src_meta.is_file() && is_dataless_file(&src_meta) {
        return Err(outcome_err(
            &prop.id,
            prop.source_path.clone(),
            "failed",
            "refusing to open macOS SF_DATALESS cloud placeholder".to_string(),
        ));
    }
    if src_meta.is_dir() && directory_contains_wechat_db(&prop.source_path) {
        return Err(outcome_err(
            &prop.id,
            prop.source_path.clone(),
            "refused_protected",
            "directory source contains protected WeChat database files".to_string(),
        ));
    }
    Ok(src_meta)
}

fn check_self_or_nested_organize(
    prop: &OrganizeProposal,
    src_is_dir: bool,
    ctx: &mut OrganizeBatchState<'_>,
) -> Option<ExecItemOutcome> {
    let (Ok((_, res_src)), Ok((_, res_dest))) = (
        resolve_path_with_symlinks(&prop.source_path),
        resolve_path_with_symlinks(&prop.dest_path),
    ) else {
        return None;
    };
    if res_src == res_dest {
        if !src_is_dir {
            if let Ok(sha) = compute_sha256(&prop.source_path) {
                ctx.succeeded_sha256_by_item
                    .insert(prop.item_id.clone(), sha);
            }
        }
        ctx.succeeded_item_ids.insert(prop.item_id.clone());
        ctx.succeeded_dest_by_item
            .insert(prop.item_id.clone(), prop.dest_path.clone());
        return Some(outcome_ok(
            &prop.id,
            prop.dest_path.clone(),
            "already_archived",
            0,
        ));
    }
    if src_is_dir && res_dest.starts_with(&res_src) {
        return Some(outcome_err(
            &prop.id,
            prop.dest_path.clone(),
            "refused_protected",
            "cannot organize a directory inside itself".to_string(),
        ));
    }
    None
}

fn dest_matches_sha256(dest_path: &Path, expected_sha: &str) -> bool {
    let Ok(dest_meta) = fs::symlink_metadata(dest_path) else {
        return false;
    };
    !dest_meta.file_type().is_symlink()
        && dest_meta.is_file()
        && !is_dataless_file(&dest_meta)
        && compute_sha256(dest_path).is_ok_and(|s| s == expected_sha)
}

fn run_primary_organize_op(
    action: &OrganizeActionKind,
    src: &Path,
    dst: &Path,
    src_is_dir: bool,
) -> (&'static str, &'static str, Result<Option<String>>) {
    match action {
        OrganizeActionKind::CopyVerify => {
            let res = if src_is_dir {
                copy_dir_verified(src, dst)
            } else {
                copy_file_verified(src, dst)
            };
            ("CopyVerify", "copied_verified", res.map(Some))
        }
        OrganizeActionKind::Copy => {
            let res = if src_is_dir {
                copy_dir_verified(src, dst)
            } else {
                copy_file_verified(src, dst)
            };
            ("Copy", "copied", res.map(Some))
        }
        OrganizeActionKind::Move => ("Move", "moved", move_path_safely(src, dst)),
        OrganizeActionKind::TrashDuplicate { .. } => unreachable!("handled in Phase 2"),
    }
}

fn execute_trash_duplicate_proposal(
    prop: &OrganizeProposal,
    ctx: &mut OrganizeBatchState<'_>,
) -> Result<ExecItemOutcome> {
    let OrganizeActionKind::TrashDuplicate { depends_on_item_id } = &prop.action else {
        unreachable!("only TrashDuplicate enters Phase 2");
    };

    if prop.source_path.as_os_str().is_empty()
        || has_parent_traversal(&prop.source_path)
        || resolve_path_with_symlinks(&prop.source_path).is_err()
    {
        return Ok(outcome_err(
            &prop.id,
            prop.source_path.clone(),
            "refused_protected",
            "unsafe duplicate source path".to_string(),
        ));
    }
    if is_wechat_source_path(&prop.source_path) || is_wechat_db_target(&prop.source_path) {
        return Ok(outcome_err(
            &prop.id,
            prop.source_path.clone(),
            "refused_wechat_protected",
            "WeChat source paths are strictly protected from deletion".to_string(),
        ));
    }
    if paths_overlap_store(&prop.source_path, ctx.store.root())
        || is_protected_organize_path(&prop.source_path, dirs::home_dir().as_deref())
    {
        return Ok(outcome_err(
            &prop.id,
            prop.source_path.clone(),
            "refused_protected",
            "protected system, credential, or store path cannot be trashed".to_string(),
        ));
    }
    if !ctx.succeeded_item_ids.contains(depends_on_item_id) {
        return Ok(outcome_err(
            &prop.id,
            prop.source_path.clone(),
            "skipped_dependency_failed",
            format!("canonical dependency {depends_on_item_id:?} did not succeed"),
        ));
    }
    let Some(canonical_sha) = ctx.succeeded_sha256_by_item.get(depends_on_item_id) else {
        return Ok(outcome_err(
            &prop.id,
            prop.source_path.clone(),
            "skipped_dependency_failed",
            format!("canonical dependency {depends_on_item_id:?} has no verified SHA-256"),
        ));
    };
    let Some(canonical_dest) = ctx.succeeded_dest_by_item.get(depends_on_item_id) else {
        return Ok(outcome_err(
            &prop.id,
            prop.source_path.clone(),
            "skipped_dependency_failed",
            format!("canonical dependency {depends_on_item_id:?} destination is unknown"),
        ));
    };

    if paths_resolve_equal(&prop.source_path, canonical_dest) {
        return Ok(outcome_err(
            &prop.id,
            prop.source_path.clone(),
            "refused_protected",
            "cannot trash canonical archived destination as duplicate".to_string(),
        ));
    }
    if !ctx.dry_run {
        match fs::symlink_metadata(canonical_dest) {
            Ok(m) if !m.file_type().is_symlink() && m.is_file() => {}
            Ok(_) => {
                return Ok(outcome_err(
                    &prop.id,
                    prop.source_path.clone(),
                    "skipped_dependency_failed",
                    format!(
                        "canonical destination {} is not a regular non-symlink file",
                        canonical_dest.display()
                    ),
                ));
            }
            Err(_) => {
                return Ok(outcome_err(
                    &prop.id,
                    prop.source_path.clone(),
                    "skipped_dependency_failed",
                    format!(
                        "canonical destination {} no longer exists on disk",
                        canonical_dest.display()
                    ),
                ));
            }
        }
    }

    let meta = match fs::symlink_metadata(&prop.source_path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Ok(outcome_ok(
                &prop.id,
                prop.source_path.clone(),
                "skipped_not_found",
                0,
            ));
        }
        Err(err) => {
            return Ok(outcome_err(
                &prop.id,
                prop.source_path.clone(),
                "failed",
                err.to_string(),
            ))
        }
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Ok(outcome_err(
            &prop.id,
            prop.source_path.clone(),
            "refused_protected",
            "TrashDuplicate requires a regular non-symlink file".to_string(),
        ));
    }

    let dup_sha = match compute_sha256(&prop.source_path) {
        Ok(h) => h,
        Err(err) => {
            return Ok(outcome_err(
                &prop.id,
                prop.source_path.clone(),
                "failed",
                err.to_string(),
            ))
        }
    };
    if canonical_sha != &dup_sha {
        return Ok(outcome_err(
            &prop.id,
            prop.source_path.clone(),
            "refused_hash_mismatch",
            "duplicate candidate SHA-256 no longer matches archived canonical copy".to_string(),
        ));
    }

    let size_bytes = measure_path_bytes(&prop.source_path, &meta);
    if ctx.dry_run {
        return Ok(outcome_ok(
            &prop.id,
            prop.source_path.clone(),
            "dry_run",
            size_bytes,
        ));
    }

    ctx.seq += 1;
    match trash_path(&prop.source_path) {
        Ok(()) => {
            append_run_log(
                ctx.store,
                ctx.run_id,
                ctx.seq,
                "TrashDuplicate",
                &prop.source_path,
                Some(prop.dest_path.clone()),
                Some(dup_sha),
                Vec::new(),
                "ok",
                None,
            )?;
            Ok(outcome_ok(
                &prop.id,
                prop.source_path.clone(),
                "trashed",
                size_bytes,
            ))
        }
        Err(err) => {
            let err_str = err.to_string();
            append_run_log(
                ctx.store,
                ctx.run_id,
                ctx.seq,
                "TrashDuplicate",
                &prop.source_path,
                Some(prop.dest_path.clone()),
                Some(dup_sha),
                Vec::new(),
                "failed",
                Some(err_str.clone()),
            )?;
            Ok(outcome_err(
                &prop.id,
                prop.source_path.clone(),
                "failed",
                err_str,
            ))
        }
    }
}

/// Replay a persisted run's JSONL entries in reverse order to restore moved items,
/// remove unedited copied files (verified via SHA-256), emit notices for trashed items,
/// and prune now-empty directories created during the run.
pub fn undo_run(run_id: &str, store: &DataStore) -> Result<UndoResult> {
    let entries = store.load_run_entries(run_id)?;
    let mut state = UndoAccumulator::default();

    for entry in entries.iter().rev() {
        if entry.status != "ok" {
            state.skipped(
                entry,
                "skipped_noop",
                Some(format!(
                    "entry recorded status {:?}; nothing to undo",
                    entry.status
                )),
                false,
            );
            continue;
        }

        match entry.kind.as_str() {
            "Move" => undo_move_entry(entry, &mut state),
            "CopyVerify" | "Copy" => undo_copy_entry(entry, &mut state),
            "TrashDuplicate" => undo_trash_duplicate_entry(entry, &mut state),
            _ => state.skipped(
                entry,
                "manual_restore_notice",
                Some(format!(
                    "cleanup action {} on {} cannot be automatically reversed",
                    entry.kind,
                    entry.source_path.display()
                )),
                true,
            ),
        }

        for dir in entry.created_dirs.iter().rev() {
            state.try_prune_dir(dir);
        }
    }

    state.prune_deferred_dirs();

    Ok(UndoResult {
        run_id: run_id.to_string(),
        restored_count: state.restored_count,
        skipped_count: state.skipped_count,
        failed_count: state.failed_count,
        removed_dirs: state.removed_dirs,
        notices: state.notices,
        outcomes: state.outcomes,
    })
}

#[derive(Default)]
struct UndoAccumulator {
    restored_count: usize,
    skipped_count: usize,
    failed_count: usize,
    removed_dirs: Vec<PathBuf>,
    removed_dir_set: HashSet<PathBuf>,
    deferred_dirs: Vec<PathBuf>,
    notices: Vec<String>,
    outcomes: Vec<UndoItemOutcome>,
}

impl UndoAccumulator {
    fn restored(&mut self, entry: &RunLogEntry, status: &str) {
        self.restored_count += 1;
        self.push_outcome(entry, status, None);
    }

    fn skipped(&mut self, entry: &RunLogEntry, status: &str, msg: Option<String>, notify: bool) {
        self.skipped_count += 1;
        if notify {
            if let Some(ref m) = msg {
                self.notices.push(m.clone());
            }
        }
        self.push_outcome(entry, status, msg);
    }

    fn failed(&mut self, entry: &RunLogEntry, msg: String, notify: bool) {
        self.failed_count += 1;
        if notify {
            self.notices.push(msg.clone());
        }
        self.push_outcome(entry, "failed", Some(msg));
    }

    fn push_outcome(&mut self, entry: &RunLogEntry, status: &str, message: Option<String>) {
        self.outcomes.push(UndoItemOutcome {
            seq: entry.seq,
            kind: entry.kind.clone(),
            source_path: entry.source_path.clone(),
            dest_path: entry.dest_path.clone(),
            status: status.to_string(),
            message,
        });
    }

    fn try_prune_dir(&mut self, dir: &Path) {
        if try_remove_empty_dir(dir) {
            if self.removed_dir_set.insert(dir.to_path_buf()) {
                self.removed_dirs.push(dir.to_path_buf());
            }
        } else {
            self.deferred_dirs.push(dir.to_path_buf());
        }
    }

    fn prune_deferred_dirs(&mut self) {
        let deferred = std::mem::take(&mut self.deferred_dirs);
        for dir in deferred {
            if !self.removed_dir_set.contains(&dir) && try_remove_empty_dir(&dir) {
                self.removed_dir_set.insert(dir.clone());
                self.removed_dirs.push(dir);
            }
        }
    }
}

fn undo_move_entry(entry: &RunLogEntry, state: &mut UndoAccumulator) {
    let Some(ref dest) = entry.dest_path else {
        state.failed(entry, "Move entry missing dest_path".to_string(), false);
        return;
    };
    if fs::symlink_metadata(dest).is_err() {
        state.skipped(
            entry,
            "skipped_missing_dest",
            Some("moved destination no longer exists".to_string()),
            false,
        );
        return;
    }
    if fs::symlink_metadata(&entry.source_path).is_ok() {
        state.skipped(
            entry,
            "skipped_source_occupied",
            Some(format!(
                "cannot restore {} because {} is already occupied",
                dest.display(),
                entry.source_path.display()
            )),
            true,
        );
        return;
    }
    if let Some(parent) = entry.source_path.parent() {
        if !parent.exists() {
            let _ = fs::create_dir_all(parent);
        }
    }
    match move_path_safely(dest, &entry.source_path) {
        Ok(_) => state.restored(entry, "restored"),
        Err(err) => state.failed(entry, format!("failed to restore Move: {err}"), true),
    }
}

fn undo_copy_entry(entry: &RunLogEntry, state: &mut UndoAccumulator) {
    let Some(ref dest) = entry.dest_path else {
        state.failed(entry, "Copy entry missing dest_path".to_string(), false);
        return;
    };
    let meta = match fs::symlink_metadata(dest) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            state.skipped(
                entry,
                "skipped_missing_dest",
                Some("copied destination already absent".to_string()),
                false,
            );
            return;
        }
        Err(err) => {
            state.failed(entry, err.to_string(), false);
            return;
        }
    };

    if meta.file_type().is_symlink() {
        state.skipped(
            entry,
            "skipped_modified",
            Some(format!(
                "preserved symlink at {} instead of following/removing",
                dest.display()
            )),
            true,
        );
        return;
    }

    let current_sha = if meta.is_dir() {
        compute_dir_manifest_sha256(dest).ok()
    } else if meta.is_file() && !is_dataless_file(&meta) {
        compute_sha256(dest).ok()
    } else {
        None
    };

    if entry.sha256.is_some() && current_sha == entry.sha256 {
        match remove_path_safely(dest) {
            Ok(()) => state.restored(entry, "removed_copy"),
            Err(err) => state.failed(entry, format!("failed to remove copy: {err}"), true),
        }
    } else {
        state.skipped(
            entry,
            "skipped_modified",
            Some(format!(
                "preserved {} because its SHA-256 changed since copy (user-edited)",
                dest.display()
            )),
            true,
        );
    }
}

fn undo_trash_duplicate_entry(entry: &RunLogEntry, state: &mut UndoAccumulator) {
    if try_restore_from_trash(&entry.source_path) {
        state.restored(entry, "restored");
        return;
    }
    let name = entry
        .source_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("duplicate");
    state.skipped(
        entry,
        "manual_restore_notice",
        Some(format!(
            "TrashDuplicate moved {name} to Trash; restore manually from Trash to {} if needed",
            entry.source_path.display()
        )),
        true,
    );
}

/// Thin macOS APFS Time Machine local snapshots conservatively by `reclaimed_bytes`
/// without invoking `sudo`. Tries `/System/Volumes/Data` first (falling back to `/`)
/// and returns an advisory terminal command if unprivileged execution fails on all targets.
pub fn thin_tm_snapshots(reclaimed_bytes: u64) -> Result<String> {
    if reclaimed_bytes == 0 {
        return Ok("No reclaimed bytes to thin Time Machine local snapshots.".to_string());
    }

    #[cfg(target_os = "macos")]
    {
        let has_data_vol = Path::new("/System/Volumes/Data").exists();
        let bytes_arg = reclaimed_bytes.to_string();
        Ok(thin_tm_snapshots_with_runner(
            reclaimed_bytes,
            has_data_vol,
            |target| {
                Command::new("/usr/bin/tmutil")
                    .args(["thinlocalsnapshots", target, &bytes_arg, "2"])
                    .output()
            },
        ))
    }

    #[cfg(not(target_os = "macos"))]
    {
        Ok(format!(
            "Time Machine snapshot thinning is only applicable on macOS (requested {reclaimed_bytes} bytes)."
        ))
    }
}

#[cfg(any(target_os = "macos", test))]
fn thin_tm_snapshots_with_runner<F>(reclaimed_bytes: u64, has_data_vol: bool, mut run: F) -> String
where
    F: FnMut(&str) -> io::Result<std::process::Output>,
{
    let mut targets: Vec<&str> = Vec::with_capacity(2);
    if has_data_vol {
        targets.push("/System/Volumes/Data");
    }
    targets.push("/");

    let mut errors: Vec<String> = Vec::new();
    let mut all_spawn_err = true;

    for target in &targets {
        match run(target) {
            Ok(out) if out.status.success() => {
                let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if stdout.is_empty() {
                    return format!(
                        "Thinned Time Machine local snapshots on {target} for {reclaimed_bytes} bytes."
                    );
                }
                return stdout;
            }
            Ok(out) => {
                all_spawn_err = false;
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
                let detail = if !stderr.is_empty() {
                    stderr
                } else if !stdout.is_empty() {
                    stdout
                } else {
                    format!("exit status {}", out.status)
                };
                errors.push(format!("{target}: {detail}"));
            }
            Err(err) => {
                errors.push(format!("{target}: {err}"));
            }
        }
    }

    let preferred_target = targets[0];
    let combined = errors.join("; ");
    if all_spawn_err {
        format!(
            "Unable to execute /usr/bin/tmutil ({combined}). Run manually if needed: sudo /usr/bin/tmutil thinlocalsnapshots {preferred_target} {reclaimed_bytes} 2"
        )
    } else {
        format!(
            "Time Machine snapshot thinning could not complete unprivileged ({combined}). Run manually if needed: sudo /usr/bin/tmutil thinlocalsnapshots {preferred_target} {reclaimed_bytes} 2"
        )
    }
}

/// Surgically remove Intel Homebrew `cellar_path` and unlink ONLY symlinks inside `bin_dirs`
/// whose `read_link` target contains `Cellar/`, preserving all non-Cellar binaries and symlinks.
pub fn execute_surgical_intel_brew(
    cellar_path: &Path,
    bin_dirs: &[PathBuf],
    dry_run: bool,
) -> Result<usize> {
    if cellar_path.as_os_str().is_empty() || has_parent_traversal(cellar_path) {
        bail!(
            "invalid Intel Homebrew cellar path: {}",
            cellar_path.display()
        );
    }
    let norm_cellar = lexical_normalize(cellar_path);
    if matches!(
        norm_cellar.to_str(),
        Some("/" | "/usr" | "/usr/local" | "/usr/local/bin" | "/usr/local/go")
    ) {
        bail!(
            "refusing protected path as Intel Homebrew cellar: {}",
            cellar_path.display()
        );
    }

    let cellar_meta = fs::symlink_metadata(cellar_path)
        .with_context(|| format!("failed to inspect cellar path {}", cellar_path.display()))?;
    if cellar_meta.file_type().is_symlink() || !cellar_meta.is_dir() {
        bail!(
            "cellar path {} must be a non-symlink directory",
            cellar_path.display()
        );
    }

    let mut symlinks_to_unlink = Vec::new();
    for bin_dir in bin_dirs {
        if has_parent_traversal(bin_dir) {
            bail!("unsafe bin_dir path: {}", bin_dir.display());
        }
        let bin_meta = match fs::symlink_metadata(bin_dir) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("failed to inspect bin_dir {}", bin_dir.display()));
            }
        };
        if bin_meta.file_type().is_symlink() || !bin_meta.is_dir() {
            continue;
        }
        for entry in fs::read_dir(bin_dir)
            .with_context(|| format!("failed to read bin_dir {}", bin_dir.display()))?
        {
            let entry_path = entry?.path();
            let Ok(entry_meta) = fs::symlink_metadata(&entry_path) else {
                continue;
            };
            if !entry_meta.file_type().is_symlink() {
                continue;
            }
            if let Ok(link_target) = fs::read_link(&entry_path) {
                if link_target.to_string_lossy().contains("Cellar/") {
                    symlinks_to_unlink.push(entry_path);
                }
            }
        }
    }

    let unlinked_count = symlinks_to_unlink.len();
    if !dry_run {
        for sym in symlinks_to_unlink {
            fs::remove_file(&sym)
                .with_context(|| format!("failed to unlink Cellar symlink {}", sym.display()))?;
        }
        if let Err(err) = remove_dir_tree_safely(cellar_path) {
            // On macOS, `/usr/local` is typically owned by root:wheel while `/usr/local/Cellar` is
            // user-owned: removing every formula inside Cellar succeeds, and only the final
            // `rmdir(/usr/local/Cellar)` hits EACCES. Treat an emptied Cellar dir as success.
            let is_now_empty = fs::read_dir(cellar_path)
                .ok()
                .is_some_and(|mut it| it.next().is_none());
            if !is_now_empty {
                return Err(err);
            }
        }
    }

    Ok(unlinked_count)
}

#[allow(clippy::too_many_arguments)]
fn append_run_log(
    store: &DataStore,
    run_id: &str,
    seq: u64,
    kind: &str,
    source_path: &Path,
    dest_path: Option<PathBuf>,
    sha256: Option<String>,
    created_dirs: Vec<PathBuf>,
    status: &str,
    error: Option<String>,
) -> Result<()> {
    store.append_run_entry(
        run_id,
        &RunLogEntry {
            seq,
            timestamp: Utc::now().to_rfc3339(),
            kind: kind.to_string(),
            source_path: source_path.to_path_buf(),
            dest_path,
            sha256,
            created_dirs,
            status: status.to_string(),
            error,
        },
    )
}

fn outcome_ok(
    item_id: &str,
    path: PathBuf,
    status: &str,
    reclaimed_estimate: u64,
) -> ExecItemOutcome {
    ExecItemOutcome {
        item_id: item_id.to_string(),
        path,
        status: status.to_string(),
        reclaimed_estimate,
        error: None,
    }
}

fn outcome_err(item_id: &str, path: PathBuf, status: &str, error: String) -> ExecItemOutcome {
    ExecItemOutcome {
        item_id: item_id.to_string(),
        path,
        status: status.to_string(),
        reclaimed_estimate: 0,
        error: Some(error),
    }
}

fn verify_candidate_provenance(cand: &CleanupCandidate, scan: &ScanReport) -> bool {
    match &cand.action {
        CleanupAction::DockerPrune { scope } => scan.candidates.iter().any(|c| {
            matches!(&c.action, CleanupAction::DockerPrune { scope: s } if s == scope)
                && (c.id == cand.id || c.path == cand.path)
        }),
        _ => safety::verify_scan_provenance(&cand.path, scan).is_ok(),
    }
}

fn new_run_id(prefix: &str) -> String {
    format!(
        "{prefix}-{}-{}",
        Utc::now().format("%Y%m%d-%H%M%S"),
        &uuid::Uuid::new_v4().to_string()[..8]
    )
}

fn select_probe_path(primary: Option<&Path>, roots: &[PathBuf]) -> PathBuf {
    if let Some(p) = primary.filter(|p| !p.as_os_str().is_empty()) {
        return p.to_path_buf();
    }
    if let Some(first) = roots.first() {
        return first.clone();
    }
    #[cfg(target_os = "macos")]
    if Path::new("/System/Volumes/Data").exists() {
        return PathBuf::from("/System/Volumes/Data");
    }
    PathBuf::from("/")
}

fn compute_net_reclaimed_bytes(before: u64, after: u64) -> i64 {
    (after as i128 - before as i128).clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

fn estimate_cleanup_bytes(cand: &CleanupCandidate) -> u64 {
    if cand.estimated_bytes > 0 {
        return cand.estimated_bytes;
    }
    fs::symlink_metadata(&cand.path)
        .map(|meta| measure_path_bytes(&cand.path, &meta))
        .unwrap_or(0)
}

fn measure_path_bytes(path: &Path, meta: &fs::Metadata) -> u64 {
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_file() {
        if is_dataless_file(meta) {
            return 0;
        }
        let phys = meta.blocks().saturating_mul(512);
        return if phys > 0 { phys } else { meta.len() };
    }
    if !meta.is_dir() {
        return 0;
    }

    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    let mut seen_entries = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            seen_entries += 1;
            if seen_entries > 20_000 {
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
                let phys = m.blocks().saturating_mul(512);
                total = total.saturating_add(if phys > 0 { phys } else { m.len() });
            }
        }
    }
    total
}

fn trash_path(path: &Path) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        use trash::macos::{DeleteMethod, TrashContextExtMacos};
        let mut ctx = trash::TrashContext::new();
        ctx.set_delete_method(DeleteMethod::NsFileManager);
        ctx.delete(path)
            .with_context(|| format!("failed to move {} to Trash", path.display()))
    }
    #[cfg(not(target_os = "macos"))]
    {
        trash::delete(path).with_context(|| format!("failed to move {} to Trash", path.display()))
    }
}

fn try_restore_from_trash(source_path: &Path) -> bool {
    #[cfg(not(target_os = "macos"))]
    {
        if let Ok(items) = trash::os_limited::list() {
            let matches: Vec<_> = items
                .into_iter()
                .filter(|item| item.original_path() == source_path)
                .collect();
            if !matches.is_empty() && trash::os_limited::restore_all(matches).is_ok() {
                return true;
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        let _ = source_path;
    }
    false
}

fn truncate_regular_file_safely(path: &Path) -> Result<()> {
    let meta =
        fs::symlink_metadata(path).with_context(|| format!("failed to stat {}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        bail!(
            "refusing to truncate non-regular or symlink path {}",
            path.display()
        );
    }
    let file = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("failed to open {} for truncation", path.display()))?;
    if !file.metadata()?.is_file() {
        bail!("opened target {} is not a regular file", path.display());
    }
    file.set_len(0)
        .with_context(|| format!("failed to truncate {}", path.display()))?;
    file.sync_all()?;
    Ok(())
}

fn remove_path_safely(path: &Path) -> Result<()> {
    let meta =
        fs::symlink_metadata(path).with_context(|| format!("failed to stat {}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        fs::remove_file(path)
            .with_context(|| format!("failed to remove file/symlink {}", path.display()))?;
        return Ok(());
    }
    remove_dir_tree_safely(path)
}

fn remove_dir_tree_safely(dir: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(dir)
        .with_context(|| format!("failed to inspect directory {}", dir.display()))?;
    if meta.file_type().is_symlink() {
        bail!("refusing to traverse symlink directory {}", dir.display());
    }
    if !meta.is_dir() {
        bail!("expected directory at {}", dir.display());
    }

    if (meta.mode() & 0o700) != 0o700 {
        ensure_dir_user_rwx(dir)
            .with_context(|| format!("failed to make directory {} writable", dir.display()))?;
    }

    let entries =
        fs::read_dir(dir).with_context(|| format!("failed to read directory {}", dir.display()))?;

    for entry_res in entries {
        let child_path = entry_res?.path();
        let child_meta = fs::symlink_metadata(&child_path)
            .with_context(|| format!("failed to inspect {}", child_path.display()))?;
        if child_meta.file_type().is_symlink() || !child_meta.is_dir() {
            if let Err(err) = fs::remove_file(&child_path) {
                if err.kind() == ErrorKind::PermissionDenied {
                    ensure_dir_user_rwx(dir).with_context(|| {
                        format!(
                            "failed to adjust permissions on parent {} to unlink {}",
                            dir.display(),
                            child_path.display()
                        )
                    })?;
                    fs::remove_file(&child_path)
                        .with_context(|| format!("failed to unlink {}", child_path.display()))?;
                } else {
                    return Err(err)
                        .with_context(|| format!("failed to unlink {}", child_path.display()));
                }
            }
        } else {
            remove_dir_tree_safely(&child_path)?;
        }
    }

    fs::remove_dir(dir).with_context(|| format!("failed to remove directory {}", dir.display()))
}

/// Open `dir` without following symlinks (`O_NOFOLLOW | O_DIRECTORY`) and add owner `rwx`
/// bits via `fchmod` so read-only user-owned directories (e.g. Go modcache `0555`) can be cleaned.
fn ensure_dir_user_rwx(dir: &Path) -> io::Result<()> {
    let c_path = std::ffi::CString::new(dir.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "NUL byte in path"))?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { fs::File::from_raw_fd(fd) };
    let new_mode = (file.metadata()?.mode() & 0o7777) | 0o700;
    if unsafe { libc::fchmod(fd, new_mode as libc::mode_t) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn is_allowed_cli_command(program: &str, args: &[String]) -> bool {
    if program.trim().is_empty() || program.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    program == "pnpm" && args.len() == 2 && args[0] == "store" && args[1] == "prune"
}

/// Locate the `pnpm` binary via `PATH` or common macOS/user install locations (`Homebrew`,
/// `~/Library/pnpm`, `~/.volta`, `~/.nvm`). Returns `None` when not installed.
pub fn resolve_pnpm_executable_for_home(home: &Path) -> Option<PathBuf> {
    find_pnpm_executable(Some(home))
}

fn find_pnpm_executable(home: Option<&Path>) -> Option<PathBuf> {
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join("pnpm");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }

    let mut candidates: Vec<PathBuf> = vec![
        PathBuf::from("/opt/homebrew/bin/pnpm"),
        PathBuf::from("/usr/local/bin/pnpm"),
    ];
    if let Some(h) = home {
        candidates.push(h.join("Library/pnpm/pnpm"));
        candidates.push(h.join(".local/share/pnpm/pnpm"));
        candidates.push(h.join(".volta/bin/pnpm"));
        let nvm_dir = h.join(".nvm/versions/node");
        if let Ok(entries) = fs::read_dir(&nvm_dir) {
            let mut versions: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path().join("bin/pnpm"))
                .filter(|p| p.is_file())
                .collect();
            versions.sort();
            versions.reverse();
            candidates.extend(versions);
        }
    }

    candidates.into_iter().find(|p| p.is_file())
}

fn resolve_pnpm_executable(home: Option<&Path>) -> PathBuf {
    find_pnpm_executable(home).unwrap_or_else(|| PathBuf::from("pnpm"))
}

fn measure_docker_raw_physical(home: &Path) -> Option<(PathBuf, u64)> {
    let candidates = [
        home.join("Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw"),
        home.join("Library/Containers/com.docker.docker/Data/Docker.raw"),
    ];
    for p in candidates {
        if let Ok(meta) = fs::symlink_metadata(&p) {
            if meta.is_file() {
                return Some((p, meta.blocks().saturating_mul(512)));
            }
        }
    }
    None
}

fn format_docker_raw_notice(
    before: Option<(PathBuf, u64)>,
    after: Option<(PathBuf, u64)>,
) -> Option<String> {
    let (path, before_bytes) = before?;
    let after_bytes = after.map_or(0, |(_, b)| b);
    let gib = |b: u64| (b as f64) / (1024.0 * 1024.0 * 1024.0);
    if after_bytes < before_bytes {
        let shrunk = before_bytes - after_bytes;
        Some(format!(
            "Docker.raw ({}) physical size shrank {:.2} GiB -> {:.2} GiB (reclaimed {:.2} GiB on APFS).",
            path.display(),
            gib(before_bytes),
            gib(after_bytes),
            gib(shrunk)
        ))
    } else if after_bytes >= 100 * 1024 * 1024 {
        Some(format!(
            "Docker.raw ({}) physical size unchanged at {:.2} GiB after prune; on macOS Docker Desktop, restart Docker or use Settings -> Resources -> Disk image size to compact unused virtual disk blocks.",
            path.display(),
            gib(after_bytes)
        ))
    } else {
        None
    }
}

fn execute_cli_command(program: &str, args: &[String], home: &Path) -> Result<String> {
    if !is_allowed_cli_command(program, args) {
        bail!("refusing disallowed CLI command: {program}");
    }
    let resolved = if program == "pnpm" {
        resolve_pnpm_executable(Some(home))
    } else {
        PathBuf::from(program)
    };
    let mut cmd = Command::new(&resolved);
    cmd.args(args);
    if let Some(parent) = resolved.parent().filter(|p| !p.as_os_str().is_empty()) {
        let mut paths = vec![parent.to_path_buf()];
        if let Some(existing) = std::env::var_os("PATH") {
            paths.extend(std::env::split_paths(&existing));
        }
        if let Ok(joined) = std::env::join_paths(paths) {
            cmd.env("PATH", joined);
        }
    }
    let out = cmd
        .output()
        .with_context(|| format!("failed to spawn {}", resolved.display()))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        bail!(
            "{} {:?} failed ({}): {}",
            resolved.display(),
            args,
            out.status,
            detail
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn execute_docker_prune(scope: DockerPruneScope) -> Result<String> {
    match scope {
        DockerPruneScope::OldStoppedContainers => run_checked_cmd(
            "docker",
            &["container", "prune", "-f", "--filter", "until=168h"],
        ),
        DockerPruneScope::DanglingImagesAndBuildCache => {
            let img = run_checked_cmd("docker", &["image", "prune", "-f"])?;
            let bld = run_checked_cmd("docker", &["builder", "prune", "-f"])?;
            Ok(format!("{img}\n{bld}"))
        }
        DockerPruneScope::UnusedTaggedImages => {
            run_checked_cmd("docker", &["image", "prune", "-a", "-f"])
        }
        DockerPruneScope::UnusedVolumes => run_checked_cmd("docker", &["volume", "prune", "-f"]),
        DockerPruneScope::RestartingContainers => {
            let ids_out = run_checked_cmd(
                "docker",
                &["ps", "-a", "--filter", "status=restarting", "-q"],
            )?;
            let ids: Vec<&str> = ids_out
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if ids.is_empty() {
                return Ok("No restarting containers found".to_string());
            }
            let mut args = vec!["rm", "-f"];
            args.extend(ids);
            run_checked_cmd("docker", &args)
        }
        DockerPruneScope::All => {
            run_checked_cmd("docker", &["system", "prune", "-a", "-f", "--volumes"])
        }
    }
}

fn run_checked_cmd(program: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("failed to spawn {program}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        bail!("{program} {:?} failed ({}): {detail}", args, out.status);
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn validate_organize_destination(
    target_root: &Path,
    dest_dir: &Path,
    dest_path: &Path,
) -> Result<()> {
    if target_root.as_os_str().is_empty()
        || dest_dir.as_os_str().is_empty()
        || dest_path.as_os_str().is_empty()
    {
        bail!("empty organize destination path");
    }
    for p in [target_root, dest_dir, dest_path] {
        if has_parent_traversal(p) || p.to_string_lossy().contains('\0') {
            bail!(
                "unsafe traversal or NUL byte in destination path {}",
                p.display()
            );
        }
    }

    let Some(parent) = dest_path.parent() else {
        bail!("destination path has no parent directory");
    };
    if normalize_for_match(parent) != normalize_for_match(dest_dir) {
        bail!(
            "dest_path {} must reside directly inside dest_dir {}",
            dest_path.display(),
            dest_dir.display()
        );
    }

    let abs_root = absolutize(target_root)?;
    let abs_dest_dir = absolutize(dest_dir)?;
    let abs_dest_path = absolutize(dest_path)?;

    let norm_root = normalize_for_match(&abs_root);
    if !normalize_for_match(&abs_dest_dir).starts_with(&norm_root)
        || !normalize_for_match(&abs_dest_path).starts_with(&norm_root)
    {
        bail!(
            "destination {} escapes target_root {}",
            dest_path.display(),
            target_root.display()
        );
    }

    let res_root = normalize_for_match(&resolve_symlinks_lexically(&abs_root)?);
    let res_dir = normalize_for_match(&resolve_symlinks_lexically(&abs_dest_dir)?);
    let res_path = normalize_for_match(&resolve_symlinks_lexically(&abs_dest_path)?);
    if !res_dir.starts_with(&res_root) || !res_path.starts_with(&res_root) {
        bail!(
            "symlink escape detected: destination {} resolves outside {}",
            dest_path.display(),
            target_root.display()
        );
    }

    if let Ok(meta) = fs::symlink_metadata(&abs_dest_dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            bail!(
                "destination directory {} must be a non-symlink directory",
                dest_dir.display()
            );
        }
    }
    Ok(())
}

fn resolve_unique_dest_path(
    desired: &Path,
    is_plain_atomic_folder: bool,
    claimed_dests: &HashSet<PathBuf>,
) -> PathBuf {
    let is_taken = |p: &Path| {
        fs::symlink_metadata(p).is_ok() || claimed_dests.contains(&normalize_for_match(p))
    };
    if !is_taken(desired) {
        return desired.to_path_buf();
    }
    let parent = desired.parent().unwrap_or_else(|| Path::new("."));
    let file_name = desired
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "item".to_string());

    let (stem, ext) = if is_plain_atomic_folder || file_name.starts_with('.') {
        (file_name.as_str(), None)
    } else {
        match file_name.rsplit_once('.') {
            Some((s, e)) if !s.is_empty() && !e.is_empty() => (s, Some(e)),
            _ => (file_name.as_str(), None),
        }
    };

    for idx in 1u64.. {
        let candidate_name = match ext {
            Some(e) => format!("{stem} ({idx}).{e}"),
            None => format!("{stem} ({idx})"),
        };
        let candidate = parent.join(candidate_name);
        if !is_taken(&candidate) {
            return candidate;
        }
    }
    unreachable!("unbounded counter")
}

fn create_dirs_recording(target_root: &Path, dest_dir: &Path) -> Result<Vec<PathBuf>> {
    let mut missing = Vec::new();
    let mut cur = dest_dir.to_path_buf();
    let norm_root = normalize_for_match(&absolutize(target_root)?);

    while !cur.exists() {
        missing.push(cur.clone());
        if normalize_for_match(&absolutize(&cur)?) == norm_root {
            break;
        }
        let Some(parent) = cur.parent() else {
            break;
        };
        cur = parent.to_path_buf();
    }

    missing.reverse();
    let mut created = Vec::new();
    for dir in missing {
        match fs::create_dir(&dir) {
            Ok(()) => created.push(dir),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
            Err(err) => {
                prune_dirs_reverse(&created);
                return Err(err)
                    .with_context(|| format!("failed to create directory {}", dir.display()));
            }
        }
    }
    Ok(created)
}

fn prune_dirs_reverse(dirs: &[PathBuf]) {
    for dir in dirs.iter().rev() {
        let _ = try_remove_empty_dir(dir);
    }
}

fn try_remove_empty_dir(dir: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return false;
    };
    !meta.file_type().is_symlink() && meta.is_dir() && fs::remove_dir(dir).is_ok()
}

fn copy_file_verified(src: &Path, dst: &Path) -> Result<String> {
    let src_meta = fs::symlink_metadata(src)
        .with_context(|| format!("failed to stat source {}", src.display()))?;
    if src_meta.file_type().is_symlink() || !src_meta.is_file() {
        bail!("source {} is not a regular non-symlink file", src.display());
    }
    if is_dataless_file(&src_meta) {
        bail!(
            "refusing to open macOS SF_DATALESS cloud placeholder {}",
            src.display()
        );
    }

    let src_sha = compute_sha256(src)?;
    if fs::symlink_metadata(dst).is_ok() {
        bail!("destination {} already exists", dst.display());
    }

    let parent = dst
        .parent()
        .context("destination path has no parent directory")?;
    let tmp_path = parent.join(format!(".disksage-tmp-{}", uuid::Uuid::new_v4()));

    let copy_res = (|| -> Result<()> {
        let mut reader = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(src)
            .with_context(|| format!("failed to open source {}", src.display()))?;
        let mut writer = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&tmp_path)
            .with_context(|| format!("failed to create temp file {}", tmp_path.display()))?;

        let mut buf = [0u8; COPY_BUFFER_BYTES];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n])?;
        }
        writer.flush()?;
        writer.sync_all()?;
        drop(writer);

        let _ = fs::set_permissions(
            &tmp_path,
            fs::Permissions::from_mode(src_meta.mode() & 0o777),
        );

        let dst_sha = compute_sha256(&tmp_path)?;
        if dst_sha != src_sha {
            bail!(
                "SHA-256 mismatch after copying {} (expected {}, got {})",
                src.display(),
                src_sha,
                dst_sha
            );
        }
        if fs::symlink_metadata(dst).is_ok() {
            bail!("destination {} appeared concurrently", dst.display());
        }
        fs::rename(&tmp_path, dst).with_context(|| {
            format!(
                "failed to finalize copy from {} to {}",
                tmp_path.display(),
                dst.display()
            )
        })
    })();

    if copy_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    copy_res.map(|()| src_sha)
}

fn copy_dir_verified(src: &Path, dst: &Path) -> Result<String> {
    let src_meta = fs::symlink_metadata(src)
        .with_context(|| format!("failed to stat source dir {}", src.display()))?;
    if src_meta.file_type().is_symlink() || !src_meta.is_dir() {
        bail!("source {} is not a non-symlink directory", src.display());
    }
    if fs::symlink_metadata(dst).is_ok() {
        bail!("destination {} already exists", dst.display());
    }

    let parent = dst
        .parent()
        .context("destination path has no parent directory")?;
    let staging = parent.join(format!(".disksage-tmp-dir-{}", uuid::Uuid::new_v4()));
    fs::create_dir(&staging)
        .with_context(|| format!("failed to create staging dir {}", staging.display()))?;

    let mut manifest = BTreeMap::new();
    let copy_res = (|| -> Result<()> {
        copy_dir_contents_verified(src, &staging, Path::new(""), &mut manifest)?;
        if fs::symlink_metadata(dst).is_ok() {
            bail!("destination {} appeared concurrently", dst.display());
        }
        fs::rename(&staging, dst).with_context(|| {
            format!(
                "failed to rename staged dir {} to {}",
                staging.display(),
                dst.display()
            )
        })
    })();

    if copy_res.is_err() {
        let _ = remove_dir_tree_safely(&staging);
    }
    copy_res.map(|()| hash_manifest(&manifest))
}

fn copy_dir_contents_verified(
    src_dir: &Path,
    dst_dir: &Path,
    rel_prefix: &Path,
    manifest: &mut BTreeMap<String, String>,
) -> Result<()> {
    for entry in fs::read_dir(src_dir)
        .with_context(|| format!("failed to read directory {}", src_dir.display()))?
    {
        let entry = entry?;
        let name = entry.file_name();
        let src_child = entry.path();
        let dst_child = dst_dir.join(&name);
        let rel_child = rel_prefix.join(&name);
        let rel_key = rel_child.to_string_lossy().replace('\\', "/");

        let meta = fs::symlink_metadata(&src_child)?;
        if meta.file_type().is_symlink() {
            let link_target = fs::read_link(&src_child)?;
            std::os::unix::fs::symlink(&link_target, &dst_child)?;
            manifest.insert(
                format!("S:{rel_key}"),
                link_target.to_string_lossy().into_owned(),
            );
        } else if meta.is_dir() {
            fs::create_dir(&dst_child)?;
            manifest.insert(format!("D:{rel_key}"), String::new());
            copy_dir_contents_verified(&src_child, &dst_child, &rel_child, manifest)?;
        } else if meta.is_file() {
            let sha = copy_file_verified(&src_child, &dst_child)?;
            manifest.insert(format!("F:{rel_key}"), sha);
        }
    }
    Ok(())
}

fn compute_dir_manifest_sha256(root: &Path) -> Result<String> {
    let mut manifest = BTreeMap::new();
    let mut stack = vec![(root.to_path_buf(), PathBuf::new())];
    while let Some((dir, rel_prefix)) = stack.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            let rel_child = rel_prefix.join(entry.file_name());
            let rel_key = rel_child.to_string_lossy().replace('\\', "/");
            let meta = fs::symlink_metadata(&path)?;
            if meta.file_type().is_symlink() {
                let target = fs::read_link(&path)?;
                manifest.insert(
                    format!("S:{rel_key}"),
                    target.to_string_lossy().into_owned(),
                );
            } else if meta.is_dir() {
                manifest.insert(format!("D:{rel_key}"), String::new());
                stack.push((path, rel_child));
            } else if meta.is_file() {
                manifest.insert(format!("F:{rel_key}"), compute_sha256(&path)?);
            }
        }
    }
    Ok(hash_manifest(&manifest))
}

fn hash_manifest(manifest: &BTreeMap<String, String>) -> String {
    let mut hasher = Sha256::new();
    for (k, v) in manifest {
        hasher.update(k.as_bytes());
        hasher.update(b"=");
        hasher.update(v.as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

fn move_path_safely(src: &Path, dst: &Path) -> Result<Option<String>> {
    let meta = fs::symlink_metadata(src)
        .with_context(|| format!("failed to stat source {}", src.display()))?;
    if meta.file_type().is_symlink() || (!meta.is_file() && !meta.is_dir()) {
        bail!(
            "refusing to move symlink or unsupported entry {}",
            src.display()
        );
    }
    if fs::symlink_metadata(dst).is_ok() {
        bail!("destination {} already exists", dst.display());
    }

    let pre_file_sha = if meta.is_file() && !is_dataless_file(&meta) {
        Some(compute_sha256(src)?)
    } else {
        None
    };

    match fs::rename(src, dst) {
        Ok(()) => {
            if let Some(ref expected) = pre_file_sha {
                let actual = compute_sha256(dst)?;
                if &actual != expected {
                    bail!(
                        "SHA-256 mismatch after moving {} to {} (expected {expected}, got {actual})",
                        src.display(),
                        dst.display()
                    );
                }
            }
            Ok(pre_file_sha)
        }
        Err(err) if is_cross_device_error(&err) => {
            if meta.is_dir() {
                let manifest_sha = copy_dir_verified(src, dst)?;
                remove_dir_tree_safely(src)?;
                Ok(Some(manifest_sha))
            } else {
                let sha = copy_file_verified(src, dst)?;
                fs::remove_file(src)?;
                Ok(Some(sha))
            }
        }
        Err(err) => Err(err)
            .with_context(|| format!("failed to move {} to {}", src.display(), dst.display())),
    }
}

fn is_cross_device_error(err: &io::Error) -> bool {
    err.kind() == ErrorKind::CrossesDevices || err.raw_os_error() == Some(libc::EXDEV)
}

fn action_log_kind(action: &OrganizeActionKind) -> &'static str {
    match action {
        OrganizeActionKind::CopyVerify => "CopyVerify",
        OrganizeActionKind::Move => "Move",
        OrganizeActionKind::Copy => "Copy",
        OrganizeActionKind::TrashDuplicate { .. } => "TrashDuplicate",
    }
}

fn resolve_path_with_symlinks(path: &Path) -> Result<(PathBuf, PathBuf)> {
    let abs = absolutize(path)?;
    let norm = normalize_for_match(&abs);
    let resolved = normalize_for_match(&resolve_symlinks_lexically(&abs)?);
    Ok((norm, resolved))
}

fn paths_resolve_equal(a: &Path, b: &Path) -> bool {
    let Ok((norm_a, res_a)) = resolve_path_with_symlinks(a) else {
        return false;
    };
    let Ok((norm_b, res_b)) = resolve_path_with_symlinks(b) else {
        return false;
    };
    norm_a == norm_b || res_a == res_b
}

fn is_dataless_file(meta: &fs::Metadata) -> bool {
    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt as MacosMetadataExt;
        meta.st_flags() & SF_DATALESS != 0
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = meta;
        false
    }
}

fn has_parent_traversal(path: &Path) -> bool {
    path.components().any(|c| matches!(c, Component::ParentDir))
}

fn absolutize(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;

    fn fake_output(code: i32, stdout: &str, stderr: &str) -> std::process::Output {
        std::process::Output {
            status: std::process::ExitStatus::from_raw(code << 8),
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.as_bytes().to_vec(),
        }
    }

    #[test]
    fn thin_tm_snapshots_targets_data_volume_first_then_falls_back_to_root() {
        let mut called = Vec::new();
        let ok_msg = thin_tm_snapshots_with_runner(4096, true, |target| {
            called.push(target.to_string());
            Ok(fake_output(0, "Thinned local snapshots\n", ""))
        });
        assert_eq!(called, vec!["/System/Volumes/Data"]);
        assert_eq!(ok_msg, "Thinned local snapshots");

        let mut called_fallback = Vec::new();
        let fallback_msg = thin_tm_snapshots_with_runner(4096, true, |target| {
            called_fallback.push(target.to_string());
            if target == "/System/Volumes/Data" {
                Ok(fake_output(1, "", "data volume busy"))
            } else {
                Ok(fake_output(0, "", ""))
            }
        });
        assert_eq!(called_fallback, vec!["/System/Volumes/Data", "/"]);
        assert!(fallback_msg.contains("on /"));

        let mut called_both_fail = Vec::new();
        let adv_msg = thin_tm_snapshots_with_runner(8192, true, |target| {
            called_both_fail.push(target.to_string());
            Ok(fake_output(1, "", "permission denied"))
        });
        assert_eq!(called_both_fail, vec!["/System/Volumes/Data", "/"]);
        assert!(
            adv_msg.contains("sudo /usr/bin/tmutil thinlocalsnapshots /System/Volumes/Data 8192 2")
        );
    }

    #[test]
    fn allowed_cli_command_requires_exact_bare_pnpm_store_prune() {
        let prune = vec!["store".to_string(), "prune".to_string()];
        assert!(is_allowed_cli_command("pnpm", &prune));
        assert!(!is_allowed_cli_command("/tmp/evil/pnpm", &prune));
        assert!(!is_allowed_cli_command("./pnpm", &prune));
        assert!(!is_allowed_cli_command("/opt/homebrew/bin/pnpm", &prune));
        assert!(!is_allowed_cli_command("pnpm", &["install".to_string()]));
    }

    #[test]
    fn docker_raw_notice_reports_shrink_or_compaction_guidance() {
        let p = PathBuf::from("/tmp/Docker.raw");
        let shrunk = format_docker_raw_notice(
            Some((p.clone(), 20 * 1024 * 1024 * 1024)),
            Some((p.clone(), 12 * 1024 * 1024 * 1024)),
        )
        .unwrap();
        assert!(shrunk.contains("shrank"));
        assert!(shrunk.contains("8.00 GiB"));

        let unchanged = format_docker_raw_notice(
            Some((p.clone(), 20 * 1024 * 1024 * 1024)),
            Some((p.clone(), 20 * 1024 * 1024 * 1024)),
        )
        .unwrap();
        assert!(unchanged.contains("unchanged"));
        assert!(unchanged.contains("compact"));

        assert!(format_docker_raw_notice(None, None).is_none());
    }
}
