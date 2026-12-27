use anyhow::{bail, Context, Result};
use chrono::Utc;
use clap::{ArgGroup, Args, Parser, Subcommand, ValueEnum};
use disksage_cli::mcp::McpServer;
use disksage_cli::{
    build_organize_scan_options, find_latest_organize_plan, format_bytes, load_config_for_home,
    new_timestamped_id, rebase_organize_plan, resolve_home_dir, resolve_user_path, server,
    validate_organize_target_root,
};
use disksage_core::ai::{self, AiClient, AnalyzeScope};
use disksage_core::executor::{self, CleanupExecOptions};
use disksage_core::models::{AiProviderKind, CleanupPlan, OrganizePlan, RiskTier, ScanReport};
use disksage_core::organizer::scan_organize_sources;
use disksage_core::rules::{self, RuleContext};
use disksage_core::safety;
use disksage_core::scanner::{self, ScanOptions};
use disksage_core::store::DataStore;
use serde_json::json;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(
    name = "disksage",
    version,
    about = "DiskSage: fast local physical-block disk scanner, safe dev/AI cleaner, WeChat/file organizer, and stdio MCP server"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan filesystem using physical blocks, hardlink deduplication, and deterministic cleanup rules
    Scan(ScanArgs),
    /// Run AI semantic diagnosis over unknown heavy directories and/or organization candidates
    Analyze(AnalyzeArgs),
    /// Execute (or dry-run) a cleanup plan or all Tier 1 safe candidates
    Clean(CleanArgs),
    /// Execute (or dry-run) an organization plan
    Organize(OrganizeArgs),
    /// Roll back an executed run using its JSONL transaction log
    Undo(UndoArgs),
    /// Launch the localhost-only embedded Web UI
    Ui(UiArgs),
    /// Start the standard stdio JSON-RPC 2.0 MCP server
    Mcp,
    /// Read and update DiskSage configuration
    Config(ConfigArgs),
    /// Check macOS Full Disk Access (TCC), toolchains, and MCP client readiness
    Doctor(DoctorArgs),
}

#[derive(Args)]
struct DoctorArgs {
    /// Output machine-readable JSON diagnostics
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct ScanArgs {
    /// Directory path(s) to scan (defaults to macOS roots when omitted)
    #[arg(long = "path", value_name = "DIR")]
    paths: Vec<PathBuf>,
    /// Print full ScanReport JSON instead of human-readable tables
    #[arg(long)]
    json: bool,
    /// Force a fresh filesystem scan instead of reusing cached state
    #[arg(long)]
    refresh: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum CliAnalyzeScope {
    Clean,
    Organize,
    All,
}

impl From<CliAnalyzeScope> for AnalyzeScope {
    fn from(value: CliAnalyzeScope) -> Self {
        match value {
            CliAnalyzeScope::Clean => AnalyzeScope::Clean,
            CliAnalyzeScope::Organize => AnalyzeScope::Organize,
            CliAnalyzeScope::All => AnalyzeScope::All,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum CliProvider {
    #[value(name = "openai-compat", alias = "openai_compat", alias = "openai")]
    OpenAiCompat,
    Gemini,
    #[value(alias = "claude")]
    Anthropic,
    Ollama,
}

impl From<CliProvider> for AiProviderKind {
    fn from(value: CliProvider) -> Self {
        match value {
            CliProvider::OpenAiCompat => AiProviderKind::OpenAiCompat,
            CliProvider::Gemini => AiProviderKind::Gemini,
            CliProvider::Anthropic => AiProviderKind::Anthropic,
            CliProvider::Ollama => AiProviderKind::Ollama,
        }
    }
}

#[derive(Args)]
struct AnalyzeArgs {
    /// Scan ID to analyze (defaults to latest persisted scan)
    #[arg(long)]
    scan: Option<String>,
    /// Analysis scope: clean, organize, or all
    #[arg(long, value_enum, default_value_t = CliAnalyzeScope::All)]
    scope: CliAnalyzeScope,
    /// Temporarily override configured AI provider for this run
    #[arg(long, value_enum)]
    provider: Option<CliProvider>,
}

#[derive(Args)]
#[command(
    group(ArgGroup::new("source").required(true).args(["plan", "tier1"])),
    group(ArgGroup::new("mode").args(["dry_run", "apply"]))
)]
struct CleanArgs {
    /// Cleanup plan ID to execute
    #[arg(long)]
    plan: Option<String>,
    /// Select all Tier 1 (Safe) candidates from the latest scan
    #[arg(long)]
    tier1: bool,
    /// Preview actions without modifying disk (default)
    #[arg(long)]
    dry_run: bool,
    /// Apply mutations on disk (required to actually remove/trash/truncate)
    #[arg(long)]
    apply: bool,
    /// Allow trashing git-dirty directories (off by default)
    #[arg(long)]
    allow_dirty: bool,
    /// Permanently remove Tier 2 / dirty targets instead of moving to Trash
    #[arg(long)]
    permanent_tier2: bool,
    /// Conservatively thin APFS Time Machine local snapshots after applying cleanup
    #[arg(long)]
    thin_snapshots: bool,
}

#[derive(Args)]
#[command(group(ArgGroup::new("mode").args(["dry_run", "apply"])))]
struct OrganizeArgs {
    /// Organize plan ID (defaults to latest organize plan)
    #[arg(long)]
    plan: Option<String>,
    /// Override target archive root directory for this run
    #[arg(long)]
    target: Option<PathBuf>,
    /// Preview actions without modifying disk (default)
    #[arg(long)]
    dry_run: bool,
    /// Apply organization actions on disk
    #[arg(long)]
    apply: bool,
}

#[derive(Args)]
struct UndoArgs {
    /// Run ID (e.g. organize-YYYYMMDD-HHMMSS-xxxx) to roll back
    run_id: String,
}

#[derive(Args)]
struct UiArgs {
    /// Localhost TCP port to bind
    #[arg(long, default_value_t = 8787)]
    port: u16,
    /// Do not automatically open the Web UI URL in the default browser
    #[arg(long)]
    no_browser: bool,
}

#[derive(Args)]
struct ConfigArgs {
    #[command(subcommand)]
    action: ConfigCommand,
}

#[derive(Subcommand)]
enum ConfigCommand {
    /// Display current configuration with API key masked
    Show {
        /// Output masked configuration as JSON
        #[arg(long)]
        json: bool,
    },
    /// Configure AI provider, model, base URL, API key, or path redaction
    SetAi(SetAiArgs),
    /// Set default organization target root directory
    SetTargetRoot {
        /// Target archive root directory (e.g. ~/Documents)
        dir: PathBuf,
    },
}

#[derive(Args)]
struct SetAiArgs {
    /// AI provider adapter
    #[arg(long, value_enum)]
    provider: Option<CliProvider>,
    /// Model identifier
    #[arg(long)]
    model: Option<String>,
    /// Custom API base URL (http:// or https://)
    #[arg(long)]
    base_url: Option<String>,
    /// Clear custom base URL and fall back to provider default
    #[arg(long)]
    clear_base_url: bool,
    /// API key to persist in config.json (mode 0600)
    #[arg(long)]
    api_key: Option<String>,
    /// Remove stored API key from config.json
    #[arg(long)]
    clear_api_key: bool,
    /// Whether to redact home directory paths to ~ before sending metadata to AI
    #[arg(long)]
    redact_home_paths: Option<bool>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let home = resolve_home_dir();
    let store = resolve_store()?;

    match cli.command {
        Commands::Scan(args) => cmd_scan(args, &store, &home),
        Commands::Analyze(args) => cmd_analyze(args, &store, &home).await,
        Commands::Clean(args) => cmd_clean(args, &store, &home),
        Commands::Organize(args) => cmd_organize(args, &store, &home),
        Commands::Undo(args) => cmd_undo(args, &store),
        Commands::Ui(args) => server::serve_ui(store, home, args.port, !args.no_browser).await,
        Commands::Mcp => McpServer::new(store, home).serve_stdio().await,
        Commands::Config(args) => cmd_config(args, &store, &home),
        Commands::Doctor(args) => cmd_doctor(args, &store, &home),
    }
}

fn resolve_store() -> Result<DataStore> {
    if let Some(dir) = std::env::var_os("DISKSAGE_DATA_DIR").filter(|v| !v.is_empty()) {
        return Ok(DataStore::new(PathBuf::from(dir)));
    }
    DataStore::default_system()
}

fn cmd_scan(args: ScanArgs, store: &DataStore, home: &Path) -> Result<()> {
    let _refresh_flag = args.refresh;
    let opts = if args.paths.is_empty() {
        ScanOptions::default_macos(home)
    } else {
        let mut resolved = Vec::with_capacity(args.paths.len());
        for p in &args.paths {
            resolved.push(resolve_user_path(&p.to_string_lossy(), home)?);
        }
        ScanOptions::for_roots(resolved)
    };

    let mut report = scanner::scan_filesystem(&opts, None)?;
    let ctx = RuleContext::live_system(home.to_path_buf());
    report.candidates = rules::evaluate_rules(&report, &ctx);
    store.save_scan(&report)?;

    if args.json {
        let payload = serde_json::to_string_pretty(&report)?;
        write_stdout_allow_broken_pipe(&payload)?;
        return Ok(());
    }

    print_scan_table(&report)?;
    Ok(())
}

fn write_stdout_allow_broken_pipe(content: &str) -> Result<()> {
    let mut out = io::stdout().lock();
    match writeln!(out, "{content}") {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(err) => Err(err.into()),
    }
}

fn is_expected_system_blindspot(bs: &disksage_core::models::PermissionBlindspot) -> bool {
    if bs.kind != "permission_denied" {
        return false;
    }
    let p = bs.path.as_path();
    p.starts_with("/private/var")
        || p.starts_with("/var")
        || p.starts_with("/Library")
        || p.starts_with("/System")
        || p.starts_with("/usr/local/mysql")
}

fn print_scan_table(report: &ScanReport) -> Result<()> {
    let mut buf = String::new();
    use std::fmt::Write as _;

    let _ = writeln!(
        buf,
        "Scan {} ({} ms) | Mount: {}",
        report.scan_id,
        report.elapsed_ms,
        report.volume.mount_point.display()
    );
    let _ = writeln!(
        buf,
        "Volume: total {} | used {} | free {} | accounted {} | gap {} | TM snapshots {}",
        format_bytes(report.volume.total_bytes),
        format_bytes(report.volume.used_bytes),
        format_bytes(report.volume.free_bytes),
        format_bytes(report.volume.accounted_bytes),
        format_bytes(report.volume.unaccounted_gap_bytes),
        report.volume.tm_snapshots.len()
    );

    if !report.blindspots.is_empty() {
        let mut tcc_priority = Vec::new();
        let mut user_other = Vec::new();
        let mut system_count = 0usize;
        for bs in &report.blindspots {
            if is_expected_system_blindspot(bs) {
                system_count += 1;
            } else if bs.kind != "permission_denied" {
                tcc_priority.push(bs);
            } else {
                user_other.push(bs);
            }
        }
        let actionable_total = tcc_priority.len() + user_other.len();
        let _ = writeln!(
            buf,
            "\nPermission Blindspots ({} total: {} actionable/TCC, {} expected system root-only):",
            report.blindspots.len(),
            actionable_total,
            system_count
        );
        for bs in &tcc_priority {
            let _ = writeln!(
                buf,
                "  [{}] {} — {}",
                bs.kind,
                bs.path.display(),
                bs.guidance
            );
        }
        const MAX_USER_OTHER_SHOWN: usize = 12;
        for bs in user_other.iter().take(MAX_USER_OTHER_SHOWN) {
            let _ = writeln!(
                buf,
                "  [{}] {} — {}",
                bs.kind,
                bs.path.display(),
                bs.guidance
            );
        }
        if user_other.len() > MAX_USER_OTHER_SHOWN {
            let omitted = user_other.len() - MAX_USER_OTHER_SHOWN;
            let _ = writeln!(
                buf,
                "  (+ {omitted} more user/TCC-blocked paths — grant Full Disk Access to your terminal, or pass --json for full list)"
            );
        }
        if system_count > 0 {
            let _ = writeln!(
                buf,
                "  (+ {system_count} expected macOS system/root-only directories under /private/var, /Library, etc.; pass --json for full list)"
            );
        }
    }

    if !report.category_bytes.is_empty() {
        let _ = writeln!(buf, "\nCategories:");
        let mut cats: Vec<_> = report.category_bytes.iter().collect();
        cats.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
        for (cat, bytes) in cats {
            let _ = writeln!(buf, "  {:<18} {:>12}", cat, format_bytes(*bytes));
        }
    }

    if !report.top_dirs.is_empty() {
        let _ = writeln!(
            buf,
            "\nTop Directories (showing up to 20 of {}):",
            report.top_dirs.len()
        );
        for dir in report.top_dirs.iter().take(20) {
            let sparse_tag = if dir.sparse { " [sparse]" } else { "" };
            let _ = writeln!(
                buf,
                "  {:>12}  {:>7} files  {}{}",
                format_bytes(dir.physical_bytes),
                dir.file_count,
                dir.path.display(),
                sparse_tag
            );
        }
    }

    let _ = writeln!(buf, "\nCleanup Candidates ({}):", report.candidates.len());
    for (tier, label) in [
        (RiskTier::Tier1Safe, "Tier 1 (Safe)"),
        (RiskTier::Tier2Review, "Tier 2 (Review)"),
        (RiskTier::Tier3Protected, "Tier 3 (Protected)"),
    ] {
        let matching: Vec<_> = report
            .candidates
            .iter()
            .filter(|c| c.tier == tier)
            .collect();
        if matching.is_empty() {
            continue;
        }
        let sum: u64 = matching.iter().map(|c| c.estimated_bytes).sum();
        let _ = writeln!(
            buf,
            "  {} — {} item(s), {}:",
            label,
            matching.len(),
            format_bytes(sum)
        );
        for c in matching {
            let mut tags = Vec::new();
            if c.safety.running_conflict {
                tags.push("running");
            }
            if c.safety.git_dirty {
                tags.push("git-dirty");
            }
            if c.safety.advisory_only {
                tags.push("advisory");
            }
            if c.safety.apfs_clone_caveat {
                tags.push("apfs-clone");
            }
            let tag_str = if tags.is_empty() {
                String::new()
            } else {
                format!(" [{}]", tags.join(","))
            };
            let _ = writeln!(
                buf,
                "    {:<34} {:>10}  {}{}",
                c.id,
                format_bytes(c.estimated_bytes),
                c.path.display(),
                tag_str
            );
        }
    }
    write_stdout_allow_broken_pipe(buf.trim_end_matches('\n'))
}

async fn cmd_analyze(args: AnalyzeArgs, store: &DataStore, home: &Path) -> Result<()> {
    let scan = match args.scan {
        Some(id) => store.load_scan(&id)?,
        None => store
            .latest_scan()?
            .context("no persisted scan found; run `disksage scan` first")?,
    };

    let mut cfg = load_config_for_home(store, home)?;
    if let Some(p) = args.provider {
        cfg.ai_provider = p.into();
    }

    let client = AiClient::from_config(&cfg)?;
    let scope: AnalyzeScope = args.scope.into();

    let org_res = if matches!(scope, AnalyzeScope::Organize | AnalyzeScope::All) {
        let opts = build_organize_scan_options(home, &cfg, None, Vec::new(), None, None, true);
        Some(scan_organize_sources(&opts)?)
    } else {
        None
    };

    let packet = ai::build_context_packet(
        &scan,
        org_res.as_ref(),
        home,
        cfg.redact_home_paths,
        ai::DEFAULT_MAX_UNKNOWN_DIRS,
    );
    let diagnosis = client.analyze(&packet, scope).await?;
    let (cleanup_candidates, organize_proposals) = ai::materialize_proposals_with_store(
        &diagnosis,
        &scan,
        org_res.as_ref(),
        &cfg.organize_target_root,
        home,
        Some(store.root()),
    );

    println!("AI Analysis complete for scan {}:", scan.scan_id);

    if matches!(scope, AnalyzeScope::Clean | AnalyzeScope::All) {
        if cleanup_candidates.is_empty() {
            println!("  Cleanup suggestions: 0 materialized candidates.");
        } else {
            let plan = CleanupPlan {
                plan_id: new_timestamped_id("plan-clean"),
                scan_id: scan.scan_id.clone(),
                created_at: Utc::now().to_rfc3339(),
                items: cleanup_candidates,
            };
            store.save_cleanup_plan(&plan)?;
            println!(
                "  Saved CleanupPlan {} ({} item(s)):",
                plan.plan_id,
                plan.items.len()
            );
            for c in &plan.items {
                println!(
                    "    [{:?}] {} ({}) -> {} — {}",
                    c.tier,
                    c.path.display(),
                    format_bytes(c.estimated_bytes),
                    c.id,
                    c.reason
                );
            }
        }
    }

    if matches!(scope, AnalyzeScope::Organize | AnalyzeScope::All) {
        if organize_proposals.is_empty() {
            println!("  Organize proposals: 0 materialized proposals.");
        } else {
            let dup_bytes = org_res
                .as_ref()
                .map_or(0, |o| o.duplicates_reclaimable_bytes);
            let plan = OrganizePlan {
                plan_id: new_timestamped_id("plan-org"),
                created_at: Utc::now().to_rfc3339(),
                target_root: cfg.organize_target_root.clone(),
                proposals: organize_proposals,
                duplicates_reclaimable_bytes: dup_bytes,
            };
            store.save_organize_plan(&plan)?;
            println!(
                "  Saved OrganizePlan {} ({} proposal(s), target {}):",
                plan.plan_id,
                plan.proposals.len(),
                plan.target_root.display()
            );
            for p in &plan.proposals {
                println!(
                    "    [{:?}] {} -> {} — {}",
                    p.action,
                    p.source_path.display(),
                    p.dest_path.display(),
                    p.reason
                );
            }
        }
    }

    Ok(())
}

fn cmd_clean(args: CleanArgs, store: &DataStore, home: &Path) -> Result<()> {
    let dry_run = !args.apply;

    let (plan, scan) = if let Some(plan_id) = args.plan {
        let plan = store.load_cleanup_plan(&plan_id)?;
        let scan = store.load_scan(&plan.scan_id)?;
        (plan, scan)
    } else if args.tier1 {
        let scan = store
            .latest_scan()?
            .context("no persisted scan found; run `disksage scan` first")?;
        let tier1_items: Vec<_> = scan
            .candidates
            .iter()
            .filter(|c| {
                c.tier == RiskTier::Tier1Safe
                    && !c.safety.running_conflict
                    && !c.safety.git_dirty
                    && !c.safety.advisory_only
            })
            .cloned()
            .collect();
        if tier1_items.is_empty() {
            println!("No Tier 1 safe candidates found in scan {}.", scan.scan_id);
            return Ok(());
        }
        let plan = CleanupPlan {
            plan_id: new_timestamped_id("plan-tier1"),
            scan_id: scan.scan_id.clone(),
            created_at: Utc::now().to_rfc3339(),
            items: tier1_items,
        };
        store.save_cleanup_plan(&plan)?;
        (plan, scan)
    } else {
        bail!("specify either --plan <id> or --tier1");
    };

    let item_ids: Vec<String> = plan.items.iter().map(|i| i.id.clone()).collect();
    let opts = CleanupExecOptions {
        dry_run,
        allow_dirty: args.allow_dirty,
        permanent_tier2: args.permanent_tier2,
        thin_snapshots: args.thin_snapshots,
        home: home.to_path_buf(),
        running_processes: safety::list_running_process_commands(),
    };

    let res = executor::execute_cleanup_plan(&plan, &scan, &item_ids, &opts, store)?;
    if res.dry_run {
        println!(
            "[DRY-RUN] Previewing cleanup plan {} (pass --apply to execute):",
            plan.plan_id
        );
    } else {
        println!(
            "Executed cleanup plan {} (run_id: {}):",
            plan.plan_id, res.run_id
        );
    }
    for o in &res.outcomes {
        let err_part = o
            .error
            .as_deref()
            .map(|e| format!(" ({e})"))
            .unwrap_or_default();
        println!(
            "  [{:<23}] {:>10}  {} ({}){}",
            o.status,
            format_bytes(o.reclaimed_estimate),
            o.path.display(),
            o.item_id,
            err_part
        );
    }
    println!(
        "Free space: {} -> {} (net delta: {} bytes)",
        format_bytes(res.free_before_bytes),
        format_bytes(res.free_after_bytes),
        res.net_reclaimed_bytes
    );
    if let Some(ref tm) = res.snapshots_thinned {
        println!("Time Machine snapshots: {tm}");
    }
    if let Some(ref docker_note) = res.docker_raw_notice {
        println!("Docker virtual disk: {docker_note}");
    }
    Ok(())
}

fn cmd_organize(args: OrganizeArgs, store: &DataStore, home: &Path) -> Result<()> {
    let dry_run = !args.apply;

    let mut plan = match args.plan {
        Some(id) => store.load_organize_plan(&id)?,
        None => find_latest_organize_plan(store)?.context(
            "no persisted organize plan found; run `disksage analyze --scope organize` first",
        )?,
    };

    validate_organize_target_root(&plan.target_root, home, store.root())?;

    if let Some(target_arg) = args.target {
        let new_root = resolve_user_path(&target_arg.to_string_lossy(), home)?;
        rebase_organize_plan(&mut plan, &new_root, home, store.root())?;
    }

    let proposal_ids: Vec<String> = plan.proposals.iter().map(|p| p.id.clone()).collect();
    let res = executor::execute_organize_plan(&plan, &proposal_ids, dry_run, store)?;

    if res.dry_run {
        println!(
            "[DRY-RUN] Previewing organize plan {} -> {} (pass --apply to execute):",
            plan.plan_id,
            plan.target_root.display()
        );
    } else {
        println!(
            "Executed organize plan {} -> {} (run_id: {}):",
            plan.plan_id,
            plan.target_root.display(),
            res.run_id
        );
    }
    for o in &res.outcomes {
        let err_part = o
            .error
            .as_deref()
            .map(|e| format!(" ({e})"))
            .unwrap_or_default();
        println!(
            "  [{:<23}] {} ({}){}",
            o.status,
            o.path.display(),
            o.item_id,
            err_part
        );
    }
    println!(
        "Summary: {} succeeded, {} skipped, {} failed.",
        res.succeeded_count, res.skipped_count, res.failed_count
    );
    Ok(())
}

fn cmd_undo(args: UndoArgs, store: &DataStore) -> Result<()> {
    let res = executor::undo_run(&args.run_id, store)?;
    println!(
        "Undo {}: {} restored, {} skipped, {} failed, {} empty directory(ies) removed.",
        res.run_id,
        res.restored_count,
        res.skipped_count,
        res.failed_count,
        res.removed_dirs.len()
    );
    for o in &res.outcomes {
        let msg = o
            .message
            .as_deref()
            .map(|m| format!(" — {m}"))
            .unwrap_or_default();
        println!(
            "  #{} [{} / {}] {}{}",
            o.seq,
            o.kind,
            o.status,
            o.source_path.display(),
            msg
        );
    }
    for notice in &res.notices {
        println!("  Notice: {notice}");
    }
    Ok(())
}

fn cmd_config(args: ConfigArgs, store: &DataStore, home: &Path) -> Result<()> {
    match args.action {
        ConfigCommand::Show { json } => {
            let cfg = load_config_for_home(store, home)?;
            let has_api_key = cfg
                .ai_api_key
                .as_deref()
                .is_some_and(|k| !k.trim().is_empty());

            if json {
                let payload = json!({
                    "store_root": store.root(),
                    "ai_provider": cfg.ai_provider,
                    "ai_base_url": cfg.ai_base_url,
                    "ai_model": cfg.ai_model,
                    "has_api_key": has_api_key,
                    "ai_api_key": if has_api_key { json!("***") } else { serde_json::Value::Null },
                    "redact_home_paths": cfg.redact_home_paths,
                    "organize_target_root": cfg.organize_target_root,
                    "extra_wechat_dirs": cfg.extra_wechat_dirs,
                    "organize_sources": cfg.organize_sources,
                    "min_organize_file_bytes": cfg.min_organize_file_bytes,
                    "max_scan_snapshots": cfg.max_scan_snapshots,
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                println!("DiskSage Configuration ({}):", store.root().display());
                println!("  ai_provider:             {:?}", cfg.ai_provider);
                println!(
                    "  ai_base_url:             {}",
                    cfg.ai_base_url.as_deref().unwrap_or("(provider default)")
                );
                println!("  ai_model:                {}", cfg.ai_model);
                println!(
                    "  ai_api_key:              {}",
                    if has_api_key {
                        "*** (set, masked)"
                    } else {
                        "(not set)"
                    }
                );
                println!("  redact_home_paths:       {}", cfg.redact_home_paths);
                println!(
                    "  organize_target_root:    {}",
                    cfg.organize_target_root.display()
                );
                println!("  extra_wechat_dirs:       {:?}", cfg.extra_wechat_dirs);
                println!("  organize_sources:        {:?}", cfg.organize_sources);
                println!("  min_organize_file_bytes: {}", cfg.min_organize_file_bytes);
                println!("  max_scan_snapshots:      {}", cfg.max_scan_snapshots);
            }
            Ok(())
        }
        ConfigCommand::SetAi(set) => {
            if set.provider.is_none()
                && set.model.is_none()
                && set.base_url.is_none()
                && !set.clear_base_url
                && set.api_key.is_none()
                && !set.clear_api_key
                && set.redact_home_paths.is_none()
            {
                bail!("provide at least one option to `config set-ai`");
            }
            let mut cfg = load_config_for_home(store, home)?;
            if let Some(p) = set.provider {
                cfg.ai_provider = p.into();
            }
            if let Some(m) = set.model {
                let trimmed = m.trim();
                if trimmed.is_empty()
                    || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
                {
                    bail!("ai_model must be non-empty and contain no whitespace or control chars");
                }
                cfg.ai_model = trimmed.to_string();
            }
            if set.clear_base_url {
                cfg.ai_base_url = None;
            } else if let Some(url) = set.base_url {
                let trimmed = url.trim().trim_end_matches('/');
                if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
                    bail!("ai_base_url must start with http:// or https://");
                }
                cfg.ai_base_url = Some(trimmed.to_string());
            }
            if set.clear_api_key {
                cfg.ai_api_key = None;
            } else if let Some(key) = set.api_key {
                let trimmed = key.trim();
                if trimmed.is_empty() {
                    bail!("api_key must not be empty (use --clear-api-key to unset)");
                }
                cfg.ai_api_key = Some(trimmed.to_string());
            }
            if let Some(redact) = set.redact_home_paths {
                cfg.redact_home_paths = redact;
            }
            store.save_config(&cfg)?;
            println!(
                "Updated AI configuration (provider={:?}, model={}, api_key={}).",
                cfg.ai_provider,
                cfg.ai_model,
                if cfg.ai_api_key.is_some() {
                    "set (masked)"
                } else {
                    "not set"
                }
            );
            Ok(())
        }
        ConfigCommand::SetTargetRoot { dir } => {
            let resolved = resolve_user_path(&dir.to_string_lossy(), home)?;
            validate_organize_target_root(&resolved, home, store.root())?;
            let mut cfg = load_config_for_home(store, home)?;
            cfg.organize_target_root = resolved;
            store.save_config(&cfg)?;
            println!(
                "Updated organize_target_root to {}",
                cfg.organize_target_root.display()
            );
            Ok(())
        }
    }
}

fn find_in_path(binary: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(binary);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn probe_tcc_dir(path: &Path) -> &'static str {
    match std::fs::symlink_metadata(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => "not_present",
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => "restricted",
        Err(_) => "restricted",
        Ok(_) => match std::fs::read_dir(path) {
            Ok(_) => "granted",
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => "restricted",
            Err(_) => "restricted",
        },
    }
}

fn check_mcp_host(name: &str, config_path: PathBuf) -> serde_json::Value {
    let exists = config_path.is_file();
    let registered = if exists {
        std::fs::read_to_string(&config_path)
            .map(|body| body.contains("disksage"))
            .unwrap_or(false)
    } else {
        false
    };
    json!({
        "host": name,
        "config_path": config_path,
        "config_exists": exists,
        "disksage_registered": registered,
    })
}

fn cmd_doctor(args: DoctorArgs, store: &DataStore, home: &Path) -> Result<()> {
    let exe_path = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("disksage"));
    let cfg = load_config_for_home(store, home)?;
    let has_env_key = match cfg.ai_provider {
        AiProviderKind::OpenAiCompat => std::env::var_os("OPENAI_API_KEY").is_some(),
        AiProviderKind::Gemini => std::env::var_os("GEMINI_API_KEY").is_some(),
        AiProviderKind::Anthropic => std::env::var_os("ANTHROPIC_API_KEY").is_some(),
        AiProviderKind::Ollama => true,
    };
    let ai_ready = cfg.ai_api_key.is_some() || has_env_key;

    let tcc_checks = [
        ("Trash", home.join(".Trash")),
        (
            "WeChat Container",
            home.join("Library/Containers/com.tencent.xinWeChat/Data"),
        ),
        ("Safari Data", home.join("Library/Safari")),
    ];
    let tcc_results: Vec<serde_json::Value> = tcc_checks
        .iter()
        .map(|(label, path)| {
            json!({
                "label": label,
                "path": path,
                "status": probe_tcc_dir(path),
            })
        })
        .collect();
    let any_restricted = tcc_results
        .iter()
        .any(|v| v["status"].as_str() == Some("restricted"));

    let tools = json!({
        "git": find_in_path("git"),
        "docker": find_in_path("docker"),
        "pnpm": executor::resolve_pnpm_executable_for_home(home),
        "tmutil": if Path::new("/usr/bin/tmutil").is_file() { Some("/usr/bin/tmutil") } else { None },
        "brew": find_in_path("brew").or_else(|| {
            [PathBuf::from("/opt/homebrew/bin/brew"), PathBuf::from("/usr/local/bin/brew")]
                .into_iter()
                .find(|p| p.is_file())
        }),
    });

    let mcp_hosts = vec![
        check_mcp_host("Claude Code", home.join(".claude.json")),
        check_mcp_host("Cursor", home.join(".cursor/mcp.json")),
        check_mcp_host(
            "Antigravity",
            home.join(".gemini/antigravity/mcp_config.json"),
        ),
        check_mcp_host("Codex", home.join(".codex/config.toml")),
    ];

    let report = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "binary_path": exe_path,
        "data_dir": store.root(),
        "full_disk_access_ok": !any_restricted,
        "tcc_probes": tcc_results,
        "toolchains": tools,
        "ai": {
            "provider": cfg.ai_provider,
            "model": cfg.ai_model,
            "configured": ai_ready,
            "redact_home_paths": cfg.redact_home_paths,
        },
        "mcp_hosts": mcp_hosts,
        "mcp_quick_add": {
            "claude_code": format!("claude mcp add disksage -- {} mcp", exe_path.display()),
            "json_snippet": {
                "mcpServers": {
                    "disksage": {
                        "command": exe_path,
                        "args": ["mcp"]
                    }
                }
            }
        }
    });

    if args.json {
        let payload = serde_json::to_string_pretty(&report)?;
        return write_stdout_allow_broken_pipe(&payload);
    }

    let mut out = String::new();
    use std::fmt::Write as _;
    let _ = writeln!(
        out,
        "DiskSage Doctor v{} ({}/{})",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    let _ = writeln!(out, "  Binary:   {}", exe_path.display());
    let _ = writeln!(out, "  Data dir: {}", store.root().display());

    let _ = writeln!(
        out,
        "\nmacOS Full Disk Access (TCC): {}",
        if any_restricted {
            "RESTRICTED (some protected folders are blocked)"
        } else {
            "OK"
        }
    );
    for probe in report["tcc_probes"].as_array().into_iter().flatten() {
        let _ = writeln!(
            out,
            "  [{:<11}] {:<18} {}",
            probe["status"].as_str().unwrap_or("unknown"),
            probe["label"].as_str().unwrap_or(""),
            probe["path"].as_str().unwrap_or("")
        );
    }
    if any_restricted && cfg!(target_os = "macos") {
        let _ = writeln!(
            out,
            "  Tip: grant Full Disk Access to your terminal/MCP host, then restart it:"
        );
        let _ = writeln!(
            out,
            "       open \"x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles\""
        );
    }

    let _ = writeln!(out, "\nToolchains:");
    for name in ["git", "docker", "pnpm", "tmutil", "brew"] {
        let val = report["toolchains"][name].as_str().unwrap_or("not found");
        let _ = writeln!(out, "  {:<8} {}", name, val);
    }

    let _ = writeln!(
        out,
        "\nAI Semantic Layer: provider={:?} | model={} | configured={}",
        cfg.ai_provider,
        cfg.ai_model,
        if ai_ready {
            "yes"
        } else {
            "no (or use MCP host directly)"
        }
    );

    let _ = writeln!(out, "\nMCP Hosts Detected:");
    for host in report["mcp_hosts"].as_array().into_iter().flatten() {
        let status = if host["disksage_registered"].as_bool().unwrap_or(false) {
            "registered"
        } else if host["config_exists"].as_bool().unwrap_or(false) {
            "detected (not registered)"
        } else {
            "not found"
        };
        let _ = writeln!(
            out,
            "  {:<13} {:<26} {}",
            host["host"].as_str().unwrap_or(""),
            status,
            host["config_path"].as_str().unwrap_or("")
        );
    }
    let _ = writeln!(
        out,
        "\nQuick MCP Setup (Claude Code):\n  {}",
        report["mcp_quick_add"]["claude_code"]
            .as_str()
            .unwrap_or("")
    );

    write_stdout_allow_broken_pipe(out.trim_end_matches('\n'))
}
