use crate::{
    build_cleanup_plan, build_organize_plan, build_organize_scan_options, format_bytes,
    load_config_for_home, resolve_absolute_path_strict, resolve_user_path,
    validate_organize_target_root, CleanupPlanBuildOptions, OrganizeProposalSpec,
    RequestedCleanupAction,
};
use anyhow::{bail, Context, Result};
use disksage_core::executor::{
    execute_cleanup_plan, execute_organize_plan, thin_tm_snapshots, undo_run, CleanupExecOptions,
};
use disksage_core::models::{CleanupPlan, OrganizePlan, RiskTier, ScanReport};
use disksage_core::organizer::{scan_organize_sources, OrganizeScanResult};
use disksage_core::rules::{self, RuleContext};
use disksage_core::safety;
use disksage_core::scanner::{self, ScanOptions};
use disksage_core::store::DataStore;
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::PathBuf;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Mutex;

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Standard stdio JSON-RPC 2.0 MCP server exposing all 12 DiskSage tools.
pub struct McpServer {
    store: DataStore,
    home: PathBuf,
    last_organize_scan: Mutex<Option<OrganizeScanResult>>,
}

impl McpServer {
    /// Construct a new [`McpServer`] backed by `store` and user `home`.
    pub fn new(store: DataStore, home: PathBuf) -> Self {
        Self {
            store,
            home,
            last_organize_scan: Mutex::new(None),
        }
    }

    /// Run the MCP server loop over `stdin` / `stdout`, never writing non-JSON logs to `stdout`.
    pub async fn serve_stdio(&self) -> Result<()> {
        let stdin = tokio::io::stdin();
        let mut lines = BufReader::new(stdin).lines();
        let mut stdout = tokio::io::stdout();

        while let Some(line) = lines.next_line().await? {
            if let Some(response) = self.handle_jsonrpc_line(&line).await {
                let mut serialized = serde_json::to_string(&response)?;
                serialized.push('\n');
                stdout.write_all(serialized.as_bytes()).await?;
                stdout.flush().await?;
            }
        }
        Ok(())
    }

    /// Parse and dispatch a single newline-delimited JSON-RPC 2.0 request/notification line.
    pub async fn handle_jsonrpc_line(&self, line: &str) -> Option<Value> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }
        match serde_json::from_str::<Value>(trimmed) {
            Ok(val) => self.handle_request(val).await,
            Err(err) => Some(jsonrpc_error(
                Value::Null,
                -32700,
                format!("Parse error: {err}"),
            )),
        }
    }

    /// Handle a single parsed JSON-RPC 2.0 request or notification object.
    pub async fn handle_request(&self, req: Value) -> Option<Value> {
        let Some(obj) = req.as_object() else {
            return Some(jsonrpc_error(
                Value::Null,
                -32600,
                "Invalid Request: expected JSON object".to_string(),
            ));
        };

        let id = obj.get("id").cloned();
        let method = obj.get("method").and_then(Value::as_str);

        // JSON-RPC notifications (and MCP notifications/*) never return a response.
        if id.is_none() || method.is_some_and(|m| m.starts_with("notifications/")) {
            return None;
        }
        let req_id = id.expect("checked id.is_some()");

        let Some(method) = method else {
            return Some(jsonrpc_error(
                req_id,
                -32600,
                "Invalid Request: missing string `method`".to_string(),
            ));
        };

        let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

        match method {
            "initialize" => Some(jsonrpc_ok(req_id, handle_initialize(&params))),
            "ping" => Some(jsonrpc_ok(req_id, json!({}))),
            "tools/list" => Some(jsonrpc_ok(req_id, json!({ "tools": tool_definitions() }))),
            "tools/call" => Some(self.handle_tools_call(req_id, params).await),
            other => Some(jsonrpc_error(
                req_id,
                -32601,
                format!("Method not found: {other}"),
            )),
        }
    }

    async fn handle_tools_call(&self, req_id: Value, params: Value) -> Value {
        let Some(params_obj) = params.as_object() else {
            return jsonrpc_error(req_id, -32602, "Invalid params: expected object".into());
        };
        let Some(name) = params_obj.get("name").and_then(Value::as_str) else {
            return jsonrpc_error(req_id, -32602, "Invalid params: missing tool `name`".into());
        };
        let args = params_obj
            .get("arguments")
            .cloned()
            .filter(|v| !v.is_null())
            .unwrap_or_else(|| json!({}));

        if !args.is_object() {
            return jsonrpc_error(
                req_id,
                -32602,
                "Invalid params: `arguments` must be an object".into(),
            );
        }

        let tool_res = match name {
            "scan_disk" => self.tool_scan_disk(args).await,
            "get_scan_summary" => self.tool_get_scan_summary(args).await,
            "inspect_directory" => self.tool_inspect_directory(args).await,
            "scan_wechat_and_scattered" => self.tool_scan_wechat_and_scattered(args).await,
            "list_plans" => self.tool_list_plans(args).await,
            "get_rollback_history" => self.tool_get_rollback_history(args).await,
            "create_cleanup_plan" => self.tool_create_cleanup_plan(args).await,
            "execute_cleanup_plan" => self.tool_execute_cleanup_plan(args).await,
            "create_organize_plan" => self.tool_create_organize_plan(args).await,
            "execute_organize_plan" => self.tool_execute_organize_plan(args).await,
            "undo_run" => self.tool_undo_run(args).await,
            "thin_tm_snapshots" => self.tool_thin_tm_snapshots(args).await,
            unknown => {
                return jsonrpc_error(req_id, -32602, format!("Unknown tool: {unknown}"));
            }
        };

        let call_result = match tool_res {
            Ok((summary, structured)) => tool_ok(summary, structured),
            Err(err) => tool_err(format!("{err:#}")),
        };
        jsonrpc_ok(req_id, call_result)
    }

    async fn tool_scan_disk(&self, args: Value) -> Result<(String, Value)> {
        #[derive(Default, Deserialize)]
        #[serde(default)]
        struct Args {
            paths: Vec<String>,
            max_depth: Option<usize>,
            top_n: Option<usize>,
        }
        let parsed: Args = serde_json::from_value(args).context("invalid scan_disk arguments")?;

        let home = self.home.clone();
        let store = self.store.clone();
        let mut opts = if parsed.paths.is_empty() {
            ScanOptions::default_macos(&home)
        } else {
            let mut roots = Vec::with_capacity(parsed.paths.len());
            for raw in &parsed.paths {
                roots.push(resolve_user_path(raw, &home)?);
            }
            ScanOptions::for_roots(roots)
        };
        if let Some(d) = parsed.max_depth {
            opts.max_depth_in_snapshot = d.clamp(1, 6);
        }
        if let Some(n) = parsed.top_n {
            opts.top_n_dirs = n.clamp(1, 500);
        }

        let report = tokio::task::spawn_blocking(move || -> Result<ScanReport> {
            let mut report = scanner::scan_filesystem(&opts, None)?;
            let ctx = RuleContext::live_system(home);
            report.candidates = rules::evaluate_rules(&report, &ctx);
            store.save_scan(&report)?;
            Ok(report)
        })
        .await??;

        let structured = build_scan_summary_json(&report, 50);
        let summary = format!(
            "Scan {} complete in {} ms: free {}, accounted {}, {} candidates, {} blindspots.",
            report.scan_id,
            report.elapsed_ms,
            format_bytes(report.volume.free_bytes),
            format_bytes(report.volume.accounted_bytes),
            report.candidates.len(),
            report.blindspots.len()
        );
        Ok((summary, structured))
    }

    async fn tool_get_scan_summary(&self, args: Value) -> Result<(String, Value)> {
        #[derive(Deserialize)]
        struct Args {
            scan_id: Option<String>,
            top_n: Option<usize>,
        }
        let parsed: Args =
            serde_json::from_value(args).context("invalid get_scan_summary arguments")?;
        let top_n = parsed.top_n.unwrap_or(50).clamp(1, 200);
        let store = self.store.clone();

        let report = tokio::task::spawn_blocking(move || -> Result<ScanReport> {
            match parsed.scan_id {
                Some(id) => store.load_scan(&id),
                None => store
                    .latest_scan()?
                    .context("no persisted scan found; run scan_disk first"),
            }
        })
        .await??;

        let structured = build_scan_summary_json(&report, top_n);
        let summary = format!(
            "Scan {}: {} top_dirs, {} candidates, {} blindspots.",
            report.scan_id,
            report.top_dirs.len(),
            report.candidates.len(),
            report.blindspots.len()
        );
        Ok((summary, structured))
    }

    async fn tool_inspect_directory(&self, args: Value) -> Result<(String, Value)> {
        #[derive(Deserialize)]
        struct Args {
            path: String,
            scan_id: Option<String>,
            max_depth: Option<usize>,
        }
        let parsed: Args =
            serde_json::from_value(args).context("invalid inspect_directory arguments")?;
        let target = resolve_user_path(&parsed.path, &self.home)?;
        let depth = parsed.max_depth.unwrap_or(2).clamp(1, 3);

        let store = self.store.clone();
        let home = self.home.clone();
        let scan_id_opt = parsed.scan_id;

        let (resolved_scan_id, summary, git_dirty, running_conflict) =
            tokio::task::spawn_blocking(move || -> Result<_> {
                let target_scan_id = match scan_id_opt {
                    Some(id) => {
                        let _ = store.load_scan(&id)?;
                        Some(id)
                    }
                    None => store.latest_scan()?.map(|s| s.scan_id),
                };

                let store_ref = target_scan_id.as_deref().map(|id| (&store, id));
                let dir_summary = scanner::inspect_directory(&target, depth, store_ref)?;
                let git_dirty = safety::check_git_dirty(&target);
                let procs = safety::list_running_process_commands();
                let running_conflict = safety::detect_running_conflict(&target, &procs, &home);
                Ok((target_scan_id, dir_summary, git_dirty, running_conflict))
            })
            .await??;

        let structured = json!({
            "scan_id": resolved_scan_id,
            "path": summary.path,
            "summary": summary,
            "git_dirty": git_dirty,
            "running_conflict": running_conflict,
        });
        let text = format!(
            "Inspected {} ({}, {} files, {} immediate children){}.",
            structured["path"].as_str().unwrap_or(""),
            format_bytes(
                structured["summary"]["physical_bytes"]
                    .as_u64()
                    .unwrap_or(0)
            ),
            structured["summary"]["file_count"].as_u64().unwrap_or(0),
            structured["summary"]["children"]
                .as_array()
                .map_or(0, Vec::len),
            resolved_scan_id
                .as_deref()
                .map(|id| format!("; registered in provenance for {id}"))
                .unwrap_or_default()
        );
        Ok((text, structured))
    }

    async fn tool_scan_wechat_and_scattered(&self, args: Value) -> Result<(String, Value)> {
        #[derive(Deserialize, Default)]
        #[serde(default)]
        struct Args {
            target_root: Option<String>,
            extra_wechat_dirs: Vec<String>,
            scattered_sources: Option<Vec<String>>,
            min_file_bytes: Option<u64>,
        }
        let parsed: Args =
            serde_json::from_value(args).context("invalid scan_wechat_and_scattered arguments")?;

        let home = self.home.clone();
        let cfg = load_config_for_home(&self.store, &home)?;

        let target_override = match parsed.target_root {
            Some(ref raw) => Some(resolve_user_path(raw, &home)?),
            None => None,
        };
        let extra_wechat = parsed
            .extra_wechat_dirs
            .iter()
            .map(|r| resolve_user_path(r, &home))
            .collect::<Result<Vec<_>>>()?;
        let scattered_override = match parsed.scattered_sources {
            Some(ref list) => Some(
                list.iter()
                    .map(|r| resolve_user_path(r, &home))
                    .collect::<Result<Vec<_>>>()?,
            ),
            None => None,
        };

        let opts = build_organize_scan_options(
            &home,
            &cfg,
            target_override,
            extra_wechat,
            scattered_override,
            parsed.min_file_bytes,
            true,
        );
        let target_root = opts.target_root.clone();

        let res = tokio::task::spawn_blocking(move || scan_organize_sources(&opts)).await??;
        {
            let mut guard = self.last_organize_scan.lock().await;
            *guard = Some(res.clone());
        }

        let structured = json!({
            "target_root": target_root,
            "items": res.items,
            "duplicate_groups": res.duplicate_groups,
            "duplicates_reclaimable_bytes": res.duplicates_reclaimable_bytes,
            "target_skeleton": res.target_skeleton,
            "blindspots": res.blindspots,
        });
        let text = format!(
            "Found {} organize items across WeChat/scattered sources ({} duplicate groups, {} reclaimable, {} target dirs).",
            res.items.len(),
            res.duplicate_groups.len(),
            format_bytes(res.duplicates_reclaimable_bytes),
            res.target_skeleton.len()
        );
        Ok((text, structured))
    }

    async fn tool_list_plans(&self, args: Value) -> Result<(String, Value)> {
        #[derive(Deserialize, Default)]
        #[serde(default)]
        struct Args {
            kind: Option<String>,
        }
        let parsed: Args = serde_json::from_value(args).context("invalid list_plans arguments")?;
        let filter_kind = parsed.kind.as_deref().unwrap_or("all");
        if !matches!(filter_kind, "all" | "cleanup" | "organize") {
            bail!("invalid kind {filter_kind:?}; expected all, cleanup, or organize");
        }

        let store = self.store.clone();
        let filter = filter_kind.to_string();
        let plans = tokio::task::spawn_blocking(move || -> Result<Vec<Value>> {
            let ids = store.list_plans()?;
            let mut out = Vec::new();
            for id in ids {
                if filter == "all" || filter == "cleanup" {
                    if let Ok(p) = store.load_cleanup_plan(&id) {
                        let total_bytes: u64 = p.items.iter().map(|i| i.estimated_bytes).sum();
                        out.push(json!({
                            "plan_id": p.plan_id,
                            "kind": "cleanup",
                            "scan_id": p.scan_id,
                            "created_at": p.created_at,
                            "item_count": p.items.len(),
                            "estimated_bytes": total_bytes,
                        }));
                        continue;
                    }
                }
                if filter == "all" || filter == "organize" {
                    if let Ok(p) = store.load_organize_plan(&id) {
                        out.push(json!({
                            "plan_id": p.plan_id,
                            "kind": "organize",
                            "target_root": p.target_root,
                            "created_at": p.created_at,
                            "proposal_count": p.proposals.len(),
                            "duplicates_reclaimable_bytes": p.duplicates_reclaimable_bytes,
                        }));
                    }
                }
            }
            Ok(out)
        })
        .await??;

        let count = plans.len();
        let structured = json!({ "count": count, "plans": plans });
        Ok((format!("Listed {count} persisted plan(s)."), structured))
    }

    async fn tool_get_rollback_history(&self, args: Value) -> Result<(String, Value)> {
        #[derive(Deserialize, Default)]
        #[serde(default)]
        struct Args {
            run_id: Option<String>,
            limit: Option<usize>,
        }
        let parsed: Args =
            serde_json::from_value(args).context("invalid get_rollback_history arguments")?;
        let limit = parsed.limit.unwrap_or(20).clamp(1, 200);
        let store = self.store.clone();

        let (runs, selected_entries) = tokio::task::spawn_blocking(move || -> Result<_> {
            let run_ids = store.list_runs()?;
            let mut runs = Vec::new();
            for id in run_ids.into_iter().take(limit) {
                if let Ok(entries) = store.load_run_entries(&id) {
                    let created_at = entries
                        .first()
                        .map(|e| e.timestamp.clone())
                        .unwrap_or_default();
                    let kinds: Vec<String> = entries.iter().map(|e| e.kind.clone()).collect();
                    runs.push(json!({
                        "run_id": id,
                        "created_at": created_at,
                        "entry_count": entries.len(),
                        "kinds": kinds,
                    }));
                }
            }

            let selected_entries = match parsed.run_id {
                Some(ref rid) => Some((rid.clone(), store.load_run_entries(rid)?)),
                None => None,
            };
            Ok((runs, selected_entries))
        })
        .await??;

        let structured = match selected_entries {
            Some((rid, entries)) => json!({
                "runs": runs,
                "selected_run_id": rid,
                "entries": entries,
            }),
            None => json!({
                "runs": runs,
                "selected_run_id": Value::Null,
                "entries": [],
            }),
        };
        let text = format!(
            "Found {} recorded execution run(s).",
            structured["runs"].as_array().map_or(0, Vec::len)
        );
        Ok((text, structured))
    }

    async fn tool_create_cleanup_plan(&self, args: Value) -> Result<(String, Value)> {
        #[derive(Deserialize)]
        struct Args {
            scan_id: String,
            #[serde(default)]
            paths: Vec<String>,
            #[serde(default)]
            candidate_ids: Vec<String>,
            #[serde(default)]
            include_tier1: bool,
            tier: Option<String>,
            action: Option<String>,
        }
        let parsed: Args =
            serde_json::from_value(args).context("invalid create_cleanup_plan arguments")?;
        if parsed.paths.is_empty() && parsed.candidate_ids.is_empty() && !parsed.include_tier1 {
            bail!("provide at least one path, candidate_id, or include_tier1=true");
        }

        let requested_tier = match parsed.tier.as_deref() {
            Some("tier1" | "Tier1" | "Tier1Safe") => Some(RiskTier::Tier1Safe),
            Some("tier2" | "Tier2" | "Tier2Review") => Some(RiskTier::Tier2Review),
            Some("tier3" | "Tier3" | "Tier3Protected") => Some(RiskTier::Tier3Protected),
            Some(other) => bail!("invalid tier {other:?}; expected tier1, tier2, or tier3"),
            None => None,
        };
        let requested_action = match parsed.action.as_deref() {
            Some("remove" | "Remove") => Some(RequestedCleanupAction::Remove),
            Some("trash" | "Trash") => Some(RequestedCleanupAction::Trash),
            Some("truncate" | "Truncate") => Some(RequestedCleanupAction::Truncate),
            Some(other) => {
                bail!("invalid action {other:?}; expected remove, trash, or truncate")
            }
            None => None,
        };

        let store = self.store.clone();
        let home = self.home.clone();

        let plan = tokio::task::spawn_blocking(move || -> Result<CleanupPlan> {
            let scan = store.load_scan(&parsed.scan_id)?;
            let build_opts = CleanupPlanBuildOptions {
                candidate_ids: &parsed.candidate_ids,
                paths: &parsed.paths,
                include_tier1: parsed.include_tier1,
                requested_tier,
                requested_action,
            };
            let plan = build_cleanup_plan(&scan, &home, store.root(), &build_opts)?;
            store.save_cleanup_plan(&plan)?;
            Ok(plan)
        })
        .await??;

        let total_bytes: u64 = plan.items.iter().map(|i| i.estimated_bytes).sum();
        let structured = serde_json::to_value(&plan)?;
        let text = format!(
            "Created cleanup plan {} for scan {} with {} item(s) ({} estimated).",
            plan.plan_id,
            plan.scan_id,
            plan.items.len(),
            format_bytes(total_bytes)
        );
        Ok((text, structured))
    }

    async fn tool_execute_cleanup_plan(&self, args: Value) -> Result<(String, Value)> {
        #[derive(Deserialize)]
        struct Args {
            plan_id: String,
            item_ids: Vec<String>,
            dry_run: Option<bool>,
            allow_dirty: Option<bool>,
            permanent_tier2: Option<bool>,
            thin_snapshots: Option<bool>,
        }
        let parsed: Args =
            serde_json::from_value(args).context("invalid execute_cleanup_plan arguments")?;
        if parsed.item_ids.is_empty() {
            bail!("item_ids is required and must be non-empty");
        }

        let opts = CleanupExecOptions {
            dry_run: parsed.dry_run.unwrap_or(true),
            allow_dirty: parsed.allow_dirty.unwrap_or(false),
            permanent_tier2: parsed.permanent_tier2.unwrap_or(false),
            thin_snapshots: parsed.thin_snapshots.unwrap_or(false),
            home: self.home.clone(),
            running_processes: Vec::new(),
        };

        let store = self.store.clone();
        let plan_id = parsed.plan_id;
        let item_ids = parsed.item_ids;

        let res = tokio::task::spawn_blocking(move || -> Result<_> {
            let plan = store.load_cleanup_plan(&plan_id)?;
            let scan = store.load_scan(&plan.scan_id)?;
            let mut exec_opts = opts;
            exec_opts.running_processes = safety::list_running_process_commands();
            execute_cleanup_plan(&plan, &scan, &item_ids, &exec_opts, &store)
        })
        .await??;

        let structured = serde_json::to_value(&res)?;
        let text = format!(
            "Cleanup run {} (dry_run={}): {} outcome(s), net_reclaimed={} bytes.",
            res.run_id,
            res.dry_run,
            res.outcomes.len(),
            res.net_reclaimed_bytes
        );
        Ok((text, structured))
    }

    async fn tool_create_organize_plan(&self, args: Value) -> Result<(String, Value)> {
        #[derive(Deserialize)]
        struct Args {
            target_root: Option<String>,
            proposals: Vec<OrganizeProposalSpec>,
            #[serde(default)]
            auto_trash_duplicates: bool,
        }
        let parsed: Args =
            serde_json::from_value(args).context("invalid create_organize_plan arguments")?;
        if parsed.proposals.is_empty() {
            bail!("proposals must be a non-empty array");
        }

        let home = self.home.clone();
        let cfg = load_config_for_home(&self.store, &home)?;
        let raw_target_root = match parsed.target_root {
            Some(ref raw) => resolve_absolute_path_strict(raw, &home)?,
            None => cfg.organize_target_root.clone(),
        };
        validate_organize_target_root(&raw_target_root, &home, self.store.root())?;

        let cached_scan = self.last_organize_scan.lock().await.clone();
        let needs_scan = parsed.auto_trash_duplicates
            || parsed.proposals.iter().any(|p| p.source_path.is_none());
        let store = self.store.clone();

        let org_res = match cached_scan {
            Some(existing) => Some(existing),
            None if needs_scan => {
                let opts = build_organize_scan_options(
                    &home,
                    &cfg,
                    Some(raw_target_root.clone()),
                    Vec::new(),
                    None,
                    None,
                    true,
                );
                let scanned =
                    tokio::task::spawn_blocking(move || scan_organize_sources(&opts)).await??;
                let mut guard = self.last_organize_scan.lock().await;
                *guard = Some(scanned.clone());
                Some(scanned)
            }
            None => None,
        };

        let plan = tokio::task::spawn_blocking(move || -> Result<OrganizePlan> {
            let plan = build_organize_plan(
                raw_target_root,
                &parsed.proposals,
                parsed.auto_trash_duplicates,
                org_res.as_ref(),
                &cfg,
                &home,
                store.root(),
                "MCP organize proposal",
            )?;
            store.save_organize_plan(&plan)?;
            Ok(plan)
        })
        .await??;

        let structured = serde_json::to_value(&plan)?;
        let text = format!(
            "Created organize plan {} targeting {} with {} proposal(s).",
            plan.plan_id,
            plan.target_root.display(),
            plan.proposals.len()
        );
        Ok((text, structured))
    }

    async fn tool_execute_organize_plan(&self, args: Value) -> Result<(String, Value)> {
        #[derive(Deserialize)]
        struct Args {
            plan_id: String,
            proposal_ids: Vec<String>,
            dry_run: Option<bool>,
        }
        let parsed: Args =
            serde_json::from_value(args).context("invalid execute_organize_plan arguments")?;
        if parsed.proposal_ids.is_empty() {
            bail!("proposal_ids is required and must be non-empty");
        }

        let dry_run = parsed.dry_run.unwrap_or(true);
        let store = self.store.clone();
        let plan_id = parsed.plan_id;
        let proposal_ids = parsed.proposal_ids;

        let res = tokio::task::spawn_blocking(move || -> Result<_> {
            let plan = store.load_organize_plan(&plan_id)?;
            execute_organize_plan(&plan, &proposal_ids, dry_run, &store)
        })
        .await??;

        let structured = serde_json::to_value(&res)?;
        let text = format!(
            "Organize run {} (dry_run={}): {} succeeded, {} skipped, {} failed.",
            res.run_id, res.dry_run, res.succeeded_count, res.skipped_count, res.failed_count
        );
        Ok((text, structured))
    }

    async fn tool_undo_run(&self, args: Value) -> Result<(String, Value)> {
        #[derive(Deserialize)]
        struct Args {
            run_id: String,
        }
        let parsed: Args = serde_json::from_value(args).context("invalid undo_run arguments")?;
        let store = self.store.clone();
        let run_id = parsed.run_id;

        let res = tokio::task::spawn_blocking(move || undo_run(&run_id, &store)).await??;
        let structured = serde_json::to_value(&res)?;
        let text = format!(
            "Undo run {}: {} restored, {} skipped, {} failed, {} empty dirs pruned.",
            res.run_id,
            res.restored_count,
            res.skipped_count,
            res.failed_count,
            res.removed_dirs.len()
        );
        Ok((text, structured))
    }

    async fn tool_thin_tm_snapshots(&self, args: Value) -> Result<(String, Value)> {
        #[derive(Deserialize)]
        struct Args {
            reclaimed_bytes: u64,
        }
        let parsed: Args =
            serde_json::from_value(args).context("invalid thin_tm_snapshots arguments")?;
        let bytes = parsed.reclaimed_bytes;
        let message = tokio::task::spawn_blocking(move || thin_tm_snapshots(bytes)).await??;
        let structured = json!({
            "reclaimed_bytes": bytes,
            "message": message,
        });
        Ok((message, structured))
    }
}

fn handle_initialize(params: &Value) -> Value {
    let client_proto = params
        .get("protocolVersion")
        .and_then(Value::as_str)
        .filter(|v| matches!(*v, "2024-11-05" | "2025-03-26" | "2025-06-18"))
        .unwrap_or(MCP_PROTOCOL_VERSION);

    json!({
        "protocolVersion": client_proto,
        "capabilities": {
            "tools": {
                "listChanged": false
            }
        },
        "serverInfo": {
            "name": "disksage",
            "version": env!("CARGO_PKG_VERSION")
        }
    })
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn jsonrpc_error(id: Value, code: i64, message: String) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
}

fn tool_ok(summary: String, structured: Value) -> Value {
    json!({
        "content": [
            {
                "type": "text",
                "text": summary,
            }
        ],
        "structuredContent": structured,
        "isError": false,
    })
}

fn tool_err(message: String) -> Value {
    json!({
        "content": [
            {
                "type": "text",
                "text": message.clone(),
            }
        ],
        "structuredContent": {
            "error": message,
        },
        "isError": true,
    })
}

fn build_scan_summary_json(report: &ScanReport, top_n: usize) -> Value {
    let mut tier1_bytes = 0u64;
    let mut tier1_count = 0usize;
    let mut tier2_bytes = 0u64;
    let mut tier2_count = 0usize;
    let mut tier3_bytes = 0u64;
    let mut tier3_count = 0usize;
    for c in &report.candidates {
        match c.tier {
            RiskTier::Tier1Safe => {
                tier1_count += 1;
                tier1_bytes = tier1_bytes.saturating_add(c.estimated_bytes);
            }
            RiskTier::Tier2Review => {
                tier2_count += 1;
                tier2_bytes = tier2_bytes.saturating_add(c.estimated_bytes);
            }
            RiskTier::Tier3Protected => {
                tier3_count += 1;
                tier3_bytes = tier3_bytes.saturating_add(c.estimated_bytes);
            }
        }
    }

    let top_dirs: Vec<_> = report.top_dirs.iter().take(top_n).collect();
    json!({
        "scan_id": report.scan_id,
        "created_at": report.created_at,
        "elapsed_ms": report.elapsed_ms,
        "roots": report.roots,
        "volume": report.volume,
        "category_bytes": report.category_bytes,
        "blindspots": report.blindspots,
        "total_top_dirs": report.top_dirs.len(),
        "top_dirs": top_dirs,
        "inspected_paths": report.inspected_paths,
        "tier_totals": {
            "tier1_safe": { "count": tier1_count, "estimated_bytes": tier1_bytes },
            "tier2_review": { "count": tier2_count, "estimated_bytes": tier2_bytes },
            "tier3_protected": { "count": tier3_count, "estimated_bytes": tier3_bytes },
        },
        "candidates": report.candidates,
    })
}

fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "scan_disk",
            "description": "Run parallel physical-block disk scan and deterministic Dev/AI/Docker cleanup rule evaluation, persisting a compact scan snapshot.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "paths": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional directories to scan. Omit for macOS defaults."
                    },
                    "max_depth": { "type": "integer", "minimum": 1, "maximum": 6 },
                    "top_n": { "type": "integer", "minimum": 1, "maximum": 500 }
                }
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false }
        }),
        json!({
            "name": "get_scan_summary",
            "description": "Retrieve volume overview, category usage, TCC blindspots, top directories, and cleanup candidates for a scan_id (or latest scan).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scan_id": { "type": "string" },
                    "top_n": { "type": "integer", "minimum": 1, "maximum": 200 }
                }
            },
            "annotations": { "readOnlyHint": true }
        }),
        json!({
            "name": "inspect_directory",
            "description": "Inspect a directory on demand (1-3 levels) and register it and its immediate children in scan provenance.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "scan_id": { "type": "string" },
                    "max_depth": { "type": "integer", "minimum": 1, "maximum": 3 }
                },
                "required": ["path"]
            },
            "annotations": { "readOnlyHint": true }
        }),
        json!({
            "name": "scan_wechat_and_scattered",
            "description": "Discover WeChat (3.x/4.x) received files and scattered files/bundles/folders in Downloads, Desktop, and Documents with SHA-256 deduplication and 2-level target skeleton.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target_root": { "type": "string" },
                    "extra_wechat_dirs": { "type": "array", "items": { "type": "string" } },
                    "scattered_sources": { "type": "array", "items": { "type": "string" } },
                    "min_file_bytes": { "type": "integer", "minimum": 0 }
                }
            },
            "annotations": { "readOnlyHint": true }
        }),
        json!({
            "name": "list_plans",
            "description": "List persisted cleanup and organize plans ordered newest first.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "kind": { "type": "string", "enum": ["all", "cleanup", "organize"] }
                }
            },
            "annotations": { "readOnlyHint": true }
        }),
        json!({
            "name": "get_rollback_history",
            "description": "List executed cleanup/organize runs and optionally inspect JSONL rollback entries for a specific run_id.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "run_id": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200 }
                }
            },
            "annotations": { "readOnlyHint": true }
        }),
        json!({
            "name": "create_cleanup_plan",
            "description": "Create and persist a cleanup plan strictly validated against scan_id provenance, blacklists, symlink escapes, running conflicts, and git_dirty guards.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scan_id": { "type": "string" },
                    "paths": { "type": "array", "items": { "type": "string" } },
                    "candidate_ids": { "type": "array", "items": { "type": "string" } },
                    "include_tier1": { "type": "boolean" },
                    "tier": { "type": "string", "enum": ["tier1", "tier2", "tier3"] },
                    "action": { "type": "string", "enum": ["remove", "trash", "truncate"] }
                },
                "required": ["scan_id"]
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false }
        }),
        json!({
            "name": "execute_cleanup_plan",
            "description": "Execute selected items from a cleanup plan. Defaults to dry_run=true and allow_dirty=false.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "plan_id": { "type": "string" },
                    "item_ids": { "type": "array", "items": { "type": "string" }, "minItems": 1 },
                    "dry_run": { "type": "boolean", "default": true },
                    "allow_dirty": { "type": "boolean", "default": false },
                    "permanent_tier2": { "type": "boolean", "default": false },
                    "thin_snapshots": { "type": "boolean", "default": false }
                },
                "required": ["plan_id", "item_ids"]
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": true }
        }),
        json!({
            "name": "create_organize_plan",
            "description": "Create and persist an organization plan. Forces CopyVerify for WeChat items and rejects dest_dir escaping target_root.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target_root": { "type": "string" },
                    "auto_trash_duplicates": { "type": "boolean", "default": false },
                    "proposals": {
                        "type": "array",
                        "minItems": 1,
                        "items": {
                            "type": "object",
                            "properties": {
                                "item_id": { "type": "string" },
                                "source_path": { "type": "string" },
                                "dest_dir": { "type": "string" },
                                "dest_name": { "type": "string" },
                                "action": { "type": "string", "enum": ["copy_verify", "move", "copy", "trash_duplicate"] },
                                "depends_on_item_id": { "type": "string" },
                                "reason": { "type": "string" },
                                "confidence": { "type": "number", "minimum": 0.0, "maximum": 1.0 }
                            },
                            "required": ["dest_dir"]
                        }
                    }
                },
                "required": ["proposals"]
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false }
        }),
        json!({
            "name": "execute_organize_plan",
            "description": "Execute selected proposals from an organize plan in two phases. Defaults to dry_run=true.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "plan_id": { "type": "string" },
                    "proposal_ids": { "type": "array", "items": { "type": "string" }, "minItems": 1 },
                    "dry_run": { "type": "boolean", "default": true }
                },
                "required": ["plan_id", "proposal_ids"]
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": true }
        }),
        json!({
            "name": "undo_run",
            "description": "Replay a persisted JSONL run log in reverse order to restore moved files, safely delete unedited copies, and prune created empty directories.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "run_id": { "type": "string" }
                },
                "required": ["run_id"]
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false }
        }),
        json!({
            "name": "thin_tm_snapshots",
            "description": "Conservatively thin macOS APFS Time Machine local snapshots by reclaimed_bytes without sudo.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "reclaimed_bytes": { "type": "integer", "minimum": 0 }
                },
                "required": ["reclaimed_bytes"]
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false }
        }),
    ]
}
