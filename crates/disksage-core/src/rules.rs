use crate::models::{
    CandidateSource, CleanupAction, CleanupCandidate, DirSummary, DockerPruneScope, RiskTier,
    SafetyFlags, ScanReport,
};
use crate::safety::{self, lexical_normalize, normalize_for_match as normalize_for_root_match};
use sha2::{Digest, Sha256};
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsStr;
use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const SEVEN_DAYS_SECS: i64 = 7 * 86_400;
const OVERSIZED_LOG_BYTES: u64 = 500 * 1024 * 1024;
const SPARSE_MIN_LOGICAL_BYTES: u64 = 100 * 1024 * 1024;
const FALLBACK_WALK_MAX_DEPTH: usize = 4;
const FALLBACK_WALK_MAX_ENTRIES: usize = 2_500;
const CLI_CMD_TIMEOUT: Duration = Duration::from_secs(5);

#[cfg(target_os = "macos")]
const SF_DATALESS: u32 = 0x4000_0000;

/// Environment and process snapshot used by the deterministic rule engine.
#[derive(Debug, Clone)]
pub struct RuleContext {
    pub home: PathBuf,
    pub now_ts: i64,
    pub running_processes: Vec<String>,
    pub docker_df_output: Option<String>,
    pub docker_ps_output: Option<String>,
    pub docker_raw_path: Option<PathBuf>,
}

impl RuleContext {
    /// Collect live system state for `home`, gracefully handling unavailable `ps` or `docker`.
    pub fn live_system(home: PathBuf) -> Self {
        let now_ts = chrono::Utc::now().timestamp();
        let running_processes = safety::list_running_process_commands();

        let docker_df_output = run_cmd_stdout("docker", &["system", "df"]);
        let docker_ps_output = run_cmd_stdout(
            "docker",
            &["ps", "-a", "--format", "{{.ID}}\t{{.Status}}\t{{.Names}}"],
        );

        let docker_raw_candidates = [
            home.join("Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw"),
            home.join("Library/Containers/com.docker.docker/Data/Docker.raw"),
        ];
        let docker_raw_path = docker_raw_candidates
            .into_iter()
            .find(|p| fs::symlink_metadata(p).is_ok_and(|m| m.is_file()));

        Self {
            home,
            now_ts,
            running_processes,
            docker_df_output,
            docker_ps_output,
            docker_raw_path,
        }
    }
}

#[derive(Clone, Copy)]
struct FixedRule {
    rel_path: &'static str,
    rule_id: &'static str,
    title: &'static str,
    category: &'static str,
    tier: RiskTier,
    trash_preferred: bool,
    apfs_clone_caveat: bool,
    age_sensitive: bool,
    reason: &'static str,
}

const FIXED_RULES: &[FixedRule] = &[
    FixedRule {
        rel_path: ".cache/uv",
        rule_id: "dev_cache.uv",
        title: "uv Python package cache",
        category: "dev_cache",
        tier: RiskTier::Tier1Safe,
        trash_preferred: false,
        apfs_clone_caveat: true,
        age_sensitive: false,
        reason: "Pure uv package/wheel cache; safe to rebuild on demand (APFS clone blocks may share space).",
    },
    FixedRule {
        rel_path: "Library/Caches/uv",
        rule_id: "dev_cache.uv_library",
        title: "uv Python package cache",
        category: "dev_cache",
        tier: RiskTier::Tier1Safe,
        trash_preferred: false,
        apfs_clone_caveat: true,
        age_sensitive: false,
        reason: "Pure uv package/wheel cache; safe to rebuild on demand (APFS clone blocks may share space).",
    },
    FixedRule {
        rel_path: "Library/Caches/go-build",
        rule_id: "dev_cache.go_build",
        title: "Go build cache",
        category: "dev_cache",
        tier: RiskTier::Tier1Safe,
        trash_preferred: false,
        apfs_clone_caveat: false,
        age_sensitive: false,
        reason: "Go compiler build cache; automatically regenerated on next build.",
    },
    FixedRule {
        rel_path: ".cache/go-build",
        rule_id: "dev_cache.go_build_xdg",
        title: "Go build cache",
        category: "dev_cache",
        tier: RiskTier::Tier1Safe,
        trash_preferred: false,
        apfs_clone_caveat: false,
        age_sensitive: false,
        reason: "Go compiler build cache; automatically regenerated on next build.",
    },
    FixedRule {
        rel_path: "workdir/go/pkg/mod",
        rule_id: "dev_cache.go_mod",
        title: "Go module cache",
        category: "dev_cache",
        tier: RiskTier::Tier1Safe,
        trash_preferred: false,
        apfs_clone_caveat: false,
        age_sensitive: false,
        reason: "Downloaded Go modules; re-fetched automatically by `go build` or `go mod download`.",
    },
    FixedRule {
        rel_path: "go/pkg/mod",
        rule_id: "dev_cache.go_mod_default",
        title: "Go module cache",
        category: "dev_cache",
        tier: RiskTier::Tier1Safe,
        trash_preferred: false,
        apfs_clone_caveat: false,
        age_sensitive: false,
        reason: "Downloaded Go modules; re-fetched automatically by `go build` or `go mod download`.",
    },
    FixedRule {
        rel_path: ".npm/_cacache",
        rule_id: "dev_cache.npm_cacache",
        title: "npm package cache",
        category: "dev_cache",
        tier: RiskTier::Tier1Safe,
        trash_preferred: false,
        apfs_clone_caveat: false,
        age_sensitive: false,
        reason: "npm content-addressable package cache; rebuilds automatically on `npm install`.",
    },
    FixedRule {
        rel_path: ".npm/_npx",
        rule_id: "dev_cache.npm_npx",
        title: "npm _npx ephemeral cache",
        category: "dev_cache",
        tier: RiskTier::Tier1Safe,
        trash_preferred: false,
        apfs_clone_caveat: false,
        age_sensitive: false,
        reason: "Cached one-off `npx` package installations; re-downloaded on demand.",
    },
    FixedRule {
        rel_path: ".cargo/registry/cache",
        rule_id: "dev_cache.cargo_registry_cache",
        title: "Cargo registry tarball cache",
        category: "dev_cache",
        tier: RiskTier::Tier1Safe,
        trash_preferred: false,
        apfs_clone_caveat: false,
        age_sensitive: false,
        reason: "Downloaded `.crate` archives; preserves `~/.cargo/bin` installed tools.",
    },
    FixedRule {
        rel_path: ".cargo/registry/src",
        rule_id: "dev_cache.cargo_registry_src",
        title: "Cargo unpacked crate sources",
        category: "dev_cache",
        tier: RiskTier::Tier1Safe,
        trash_preferred: false,
        apfs_clone_caveat: false,
        age_sensitive: false,
        reason: "Unpacked Cargo crate source cache; preserves `~/.cargo/bin` installed tools.",
    },
    FixedRule {
        rel_path: ".m2/repository",
        rule_id: "dev_cache.m2_repository",
        title: "Maven local repository cache",
        category: "dev_cache",
        tier: RiskTier::Tier1Safe,
        trash_preferred: false,
        apfs_clone_caveat: false,
        age_sensitive: false,
        reason: "Cached Maven artifacts; preserves `~/.m2/settings.xml`.",
    },
    FixedRule {
        rel_path: ".gradle/caches",
        rule_id: "dev_cache.gradle_caches",
        title: "Gradle dependency & build caches",
        category: "dev_cache",
        tier: RiskTier::Tier1Safe,
        trash_preferred: false,
        apfs_clone_caveat: false,
        age_sensitive: false,
        reason: "Cached Gradle artifacts; preserves `~/.gradle/gradle.properties`.",
    },
    FixedRule {
        rel_path: "Library/Caches/pip",
        rule_id: "dev_cache.pip",
        title: "pip package cache",
        category: "dev_cache",
        tier: RiskTier::Tier1Safe,
        trash_preferred: false,
        apfs_clone_caveat: false,
        age_sensitive: false,
        reason: "pip wheel/HTTP download cache; rebuilt automatically on install.",
    },
    FixedRule {
        rel_path: ".cache/pip",
        rule_id: "dev_cache.pip_xdg",
        title: "pip package cache",
        category: "dev_cache",
        tier: RiskTier::Tier1Safe,
        trash_preferred: false,
        apfs_clone_caveat: false,
        age_sensitive: false,
        reason: "pip wheel/HTTP download cache; rebuilt automatically on install.",
    },
    FixedRule {
        rel_path: "Library/Caches/Homebrew",
        rule_id: "dev_cache.homebrew",
        title: "Homebrew download cache",
        category: "dev_cache",
        tier: RiskTier::Tier1Safe,
        trash_preferred: false,
        apfs_clone_caveat: false,
        age_sensitive: false,
        reason: "Cached Homebrew bottles and tarballs; safe to remove without affecting installed formulas.",
    },
    FixedRule {
        rel_path: "Library/Caches/Yarn",
        rule_id: "dev_cache.yarn",
        title: "Yarn package cache",
        category: "dev_cache",
        tier: RiskTier::Tier1Safe,
        trash_preferred: false,
        apfs_clone_caveat: false,
        age_sensitive: false,
        reason: "Cached Yarn tarballs and package mirrors; rebuilt automatically on `yarn install`.",
    },
    FixedRule {
        rel_path: "Library/Caches/JetBrains",
        rule_id: "dev_cache.jetbrains",
        title: "JetBrains IDE caches",
        category: "dev_cache",
        tier: RiskTier::Tier1Safe,
        trash_preferred: false,
        apfs_clone_caveat: false,
        age_sensitive: false,
        reason: "Rebuildable JetBrains IDE index and HTTP caches (protected when a JetBrains IDE is running).",
    },
    FixedRule {
        rel_path: "Library/Caches/ms-playwright",
        rule_id: "dev_cache.ms_playwright",
        title: "Playwright browser binaries",
        category: "dev_cache",
        tier: RiskTier::Tier1Safe,
        trash_preferred: false,
        apfs_clone_caveat: false,
        age_sensitive: false,
        reason: "Downloaded Playwright browser runtimes; reinstalled automatically via `playwright install`.",
    },
    FixedRule {
        rel_path: ".cache/ms-playwright",
        rule_id: "dev_cache.ms_playwright_xdg",
        title: "Playwright browser binaries",
        category: "dev_cache",
        tier: RiskTier::Tier1Safe,
        trash_preferred: false,
        apfs_clone_caveat: false,
        age_sensitive: false,
        reason: "Downloaded Playwright browser runtimes; reinstalled automatically via `playwright install`.",
    },
    FixedRule {
        rel_path: "Library/Application Support/LarkShell/update",
        rule_id: "app_updater.larkshell_update",
        title: "Lark/Feishu updater residual packages",
        category: "dev_cache",
        tier: RiskTier::Tier1Safe,
        trash_preferred: false,
        apfs_clone_caveat: false,
        age_sensitive: false,
        reason: "Stale Lark/Feishu desktop client updater installers.",
    },
    FixedRule {
        rel_path: "Library/Caches/notion-updater",
        rule_id: "app_updater.notion_updater",
        title: "Notion updater residual packages",
        category: "dev_cache",
        tier: RiskTier::Tier1Safe,
        trash_preferred: false,
        apfs_clone_caveat: false,
        age_sensitive: false,
        reason: "Stale Notion desktop client updater downloads.",
    },
    FixedRule {
        rel_path: "Library/Android/sdk/.downloadIntermediates",
        rule_id: "app_updater.android_download_intermediates",
        title: "Android SDK download intermediates",
        category: "dev_cache",
        tier: RiskTier::Tier1Safe,
        trash_preferred: false,
        apfs_clone_caveat: false,
        age_sensitive: false,
        reason: "Temporary partial downloads left behind by Android SDK Manager.",
    },
    FixedRule {
        rel_path: "Library/Developer/Xcode/DerivedData",
        rule_id: "build.xcode_derived_data",
        title: "Xcode DerivedData",
        category: "build_artifacts",
        tier: RiskTier::Tier1Safe,
        trash_preferred: false,
        apfs_clone_caveat: false,
        age_sensitive: true,
        reason: "Xcode build intermediates and indexes; automatically rebuilt by Xcode.",
    },
    FixedRule {
        rel_path: "Library/Developer/CoreSimulator/Caches",
        rule_id: "build.xcode_simulator_caches",
        title: "Xcode Simulator dyld/download caches",
        category: "build_artifacts",
        tier: RiskTier::Tier1Safe,
        trash_preferred: false,
        apfs_clone_caveat: false,
        age_sensitive: false,
        reason: "Rebuildable Xcode Simulator runtime caches; does not remove simulator devices or app data.",
    },
    FixedRule {
        rel_path: "Library/Developer/CoreSimulator/Devices",
        rule_id: "dev_sdk.xcode_simulator_devices",
        title: "Xcode Simulator devices",
        category: "build_artifacts",
        tier: RiskTier::Tier2Review,
        trash_preferred: true,
        apfs_clone_caveat: false,
        age_sensitive: false,
        reason: "iOS/watchOS/visionOS Simulator virtual devices; verify no simulator app state is needed before removing.",
    },
    FixedRule {
        rel_path: ".ollama/models",
        rule_id: "ai_models.ollama_models",
        title: "Ollama local LLM weights",
        category: "ai_models",
        tier: RiskTier::Tier2Review,
        trash_preferred: true,
        apfs_clone_caveat: false,
        age_sensitive: false,
        reason: "Local Ollama GGUF model weights; multi-GB re-download if removed (protected while Ollama is serving).",
    },
    FixedRule {
        rel_path: ".lmstudio/models",
        rule_id: "ai_models.lmstudio_models",
        title: "LM Studio local LLM weights",
        category: "ai_models",
        tier: RiskTier::Tier2Review,
        trash_preferred: true,
        apfs_clone_caveat: false,
        age_sensitive: false,
        reason: "Local LM Studio model weights; multi-GB re-download if removed (protected while LM Studio is running).",
    },
    FixedRule {
        rel_path: ".cache/lm-studio/models",
        rule_id: "ai_models.lmstudio_cache_models",
        title: "LM Studio cached LLM weights",
        category: "ai_models",
        tier: RiskTier::Tier2Review,
        trash_preferred: true,
        apfs_clone_caveat: false,
        age_sensitive: false,
        reason: "Legacy LM Studio cached model weights; multi-GB re-download if removed.",
    },
    FixedRule {
        rel_path: "Library/Android/sdk/system-images",
        rule_id: "dev_sdk.android_system_images",
        title: "Android Emulator system images",
        category: "dev_cache",
        tier: RiskTier::Tier2Review,
        trash_preferred: true,
        apfs_clone_caveat: false,
        age_sensitive: false,
        reason: "Large Android emulator OS images; verify whether emulators are still needed before removing.",
    },
    FixedRule {
        rel_path: "Library/Android/sdk/ndk",
        rule_id: "dev_sdk.android_ndk",
        title: "Android NDK toolchains",
        category: "dev_cache",
        tier: RiskTier::Tier2Review,
        trash_preferred: true,
        apfs_clone_caveat: false,
        age_sensitive: false,
        reason: "Android C/C++ NDK toolchains; multi-GB download if re-required.",
    },
    FixedRule {
        rel_path: ".android/avd",
        rule_id: "dev_sdk.android_avd",
        title: "Android Virtual Devices (AVD images)",
        category: "build_artifacts",
        tier: RiskTier::Tier2Review,
        trash_preferred: true,
        apfs_clone_caveat: false,
        age_sensitive: false,
        reason: "Android emulator virtual device images and snapshots; verify emulators are no longer needed.",
    },
    FixedRule {
        rel_path: "Library/Application Support/Cursor/snapshots",
        rule_id: "app_state.cursor_snapshots",
        title: "Cursor workspace snapshots",
        category: "system_app_data",
        tier: RiskTier::Tier2Review,
        trash_preferred: true,
        apfs_clone_caveat: false,
        age_sensitive: false,
        reason: "Cursor local history snapshots; only clean when Cursor is completely exited.",
    },
    FixedRule {
        rel_path: "Library/Application Support/Notion/Partitions",
        rule_id: "app_state.notion_partitions",
        title: "Notion Electron cache partitions",
        category: "system_app_data",
        tier: RiskTier::Tier2Review,
        trash_preferred: true,
        apfs_clone_caveat: false,
        age_sensitive: false,
        reason: "Notion desktop cached web partitions; only clean when Notion is completely exited.",
    },
];

/// Evaluate deterministic Dev/AI/Docker cleanup rules and enforce safety tiers.
pub fn evaluate_rules(scan: &ScanReport, ctx: &RuleContext) -> Vec<CleanupCandidate> {
    let dir_index = index_dir_summaries(&scan.top_dirs);
    let mut results: BTreeMap<PathBuf, CleanupCandidate> = BTreeMap::new();
    let mut covered_subtrees: Vec<PathBuf> = Vec::new();

    // 1. Fixed home-relative rules (package caches, updaters, Android SDK, Cursor/Notion).
    for rule in FIXED_RULES {
        let path = ctx.home.join(rule.rel_path);
        if !path_within_any_root(&path, &scan.roots) {
            continue;
        }
        if let Some(cand) = build_fixed_candidate(rule, path, ctx, &dir_index) {
            record_fs_candidate(&mut results, &mut covered_subtrees, cand, true);
        }
    }

    // 2. GOMODCACHE env override (only if scoped within scanned roots, or home when roots empty).
    if let Some(gomod) = std::env::var_os("GOMODCACHE").map(PathBuf::from) {
        let in_scope = if scan.roots.is_empty() {
            gomod.starts_with(&ctx.home)
        } else {
            path_within_any_root(&gomod, &scan.roots)
        };
        if in_scope {
            let rule = FixedRule {
                rel_path: "",
                rule_id: "dev_cache.go_mod_env",
                title: "Go module cache (GOMODCACHE)",
                category: "dev_cache",
                tier: RiskTier::Tier1Safe,
                trash_preferred: false,
                apfs_clone_caveat: false,
                age_sensitive: false,
                reason: "Go module cache pointed to by GOMODCACHE; re-fetched on demand.",
            };
            if let Some(cand) = build_fixed_candidate(&rule, gomod, ctx, &dir_index) {
                record_fs_candidate(&mut results, &mut covered_subtrees, cand, true);
            }
        }
    }

    // 3. System /Library/Caches/Homebrew if scanned roots include it.
    let sys_brew_cache = PathBuf::from("/Library/Caches/Homebrew");
    if !scan.roots.is_empty() && path_within_any_root(&sys_brew_cache, &scan.roots) {
        let rule = FixedRule {
            rel_path: "",
            rule_id: "dev_cache.homebrew_system",
            title: "System Homebrew download cache",
            category: "dev_cache",
            tier: RiskTier::Tier1Safe,
            trash_preferred: false,
            apfs_clone_caveat: false,
            age_sensitive: false,
            reason: "System-wide Homebrew cache.",
        };
        if let Some(cand) = build_fixed_candidate(&rule, sys_brew_cache, ctx, &dir_index) {
            record_fs_candidate(&mut results, &mut covered_subtrees, cand, true);
        }
    }

    // 4. pnpm stores (cli prune + legacy v3 removal when newer store versions coexist).
    evaluate_pnpm_stores(
        &scan.roots,
        ctx,
        &dir_index,
        &mut results,
        &mut covered_subtrees,
    );

    // 5. Conda pkgs & envs (strictly preserving `base` and conda root).
    evaluate_conda(
        &scan.roots,
        ctx,
        &dir_index,
        &mut results,
        &mut covered_subtrees,
    );

    // 6. HuggingFace Hub model/dataset caches (`~/.cache/huggingface/hub/*`).
    evaluate_huggingface(
        &scan.roots,
        ctx,
        &dir_index,
        &mut results,
        &mut covered_subtrees,
    );

    // 6b. Enterprise WeChat (WeCom) profile caches (`.../Profiles/*/Caches`).
    evaluate_wework_caches(
        &scan.roots,
        ctx,
        &dir_index,
        &mut results,
        &mut covered_subtrees,
    );

    // 7. Intel Homebrew `/usr/local/Cellar` (surgical symlink cleanup only).
    evaluate_intel_brew(scan, ctx, &dir_index, &mut results, &mut covered_subtrees);

    // 8. Discovered directories & oversized logs from scan snapshot (or bounded walk if empty).
    let discovered = collect_discovered_dirs(scan, ctx);
    for dir in discovered {
        evaluate_discovered_dir(
            &dir,
            scan,
            ctx,
            &dir_index,
            &mut results,
            &mut covered_subtrees,
        );
    }

    // Also inspect any directly-inspected `.log` file paths and standard log directories within scan roots.
    let mut log_dirs: Vec<PathBuf> = [
        ctx.home.clone(),
        ctx.home.join("Library/Logs"),
        ctx.home.join(".local/state"),
    ]
    .into_iter()
    .filter(|d| path_in_scan_roots(d, &scan.roots))
    .collect();
    for sys_log in ["/Library/Logs", "/private/var/log"] {
        let p = Path::new(sys_log);
        if scan.roots.iter().any(|r| p.starts_with(r)) {
            log_dirs.push(p.to_path_buf());
        }
    }
    for log_dir in log_dirs {
        scan_immediate_logs(&log_dir, &scan.roots, ctx, &mut results);
    }
    for inspected in &scan.inspected_paths {
        if fs::symlink_metadata(inspected).is_ok_and(|m| m.is_file()) {
            evaluate_potential_log_file(inspected, &scan.roots, true, ctx, &mut results);
        }
    }

    // 9. Docker adapter candidates (evaluated via Docker daemon CLI rather than host fs paths).
    let mut all_candidates: Vec<CleanupCandidate> = results
        .into_values()
        .filter(|c| c.estimated_bytes > 0 || c.safety.sparse_file)
        .collect();
    if ctx.docker_df_output.is_some() || ctx.docker_ps_output.is_some() {
        let docker_raw_bytes = measure_docker_raw_bytes(ctx);
        let docker_cands = parse_docker_candidates(
            ctx.docker_df_output.as_deref().unwrap_or(""),
            ctx.docker_ps_output.as_deref().unwrap_or(""),
            docker_raw_bytes,
        );
        all_candidates.extend(docker_cands);
    }

    all_candidates.sort_by(|a, b| {
        a.tier
            .cmp(&b.tier)
            .then_with(|| Reverse(a.estimated_bytes).cmp(&Reverse(b.estimated_bytes)))
            .then_with(|| a.path.cmp(&b.path))
    });
    all_candidates
}

/// Surgically inspect a Rust Cargo `target/` directory, returning only standard Cargo build
/// subdirectories (`debug`, `release`, `incremental`, `tmp`, and target triple prefixes) while
/// preserving custom subdirectories such as `dist`, `ffmpeg-*`, and `test-fixtures`.
pub fn inspect_rust_target_surgical(target_dir: &Path, now_ts: i64) -> Vec<CleanupCandidate> {
    let empty_index: HashMap<PathBuf, &DirSummary> = HashMap::new();
    inspect_rust_target_surgical_with_index(target_dir, now_ts, &empty_index)
}

fn inspect_rust_target_surgical_with_index(
    target_dir: &Path,
    now_ts: i64,
    dir_index: &HashMap<PathBuf, &DirSummary>,
) -> Vec<CleanupCandidate> {
    let Ok(meta) = fs::symlink_metadata(target_dir) else {
        return Vec::new();
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Vec::new();
    }
    let Ok(entries) = fs::read_dir(target_dir) else {
        return Vec::new();
    };

    let mut candidates = Vec::new();
    for entry in entries.flatten() {
        let sub_path = entry.path();
        let Ok(sub_meta) = fs::symlink_metadata(&sub_path) else {
            continue;
        };
        if sub_meta.file_type().is_symlink() || !sub_meta.is_dir() {
            continue;
        }
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !is_standard_cargo_subdir(name_str) {
            continue;
        }

        let stats = if let Some(summary) = dir_index.get(&lexical_normalize(&sub_path)) {
            if summary.last_modified_ts > 0 || summary.file_count > 0 || summary.physical_bytes > 0
            {
                PathStats {
                    physical_bytes: summary.physical_bytes,
                    last_modified_ts: summary.last_modified_ts,
                    sparse: summary.sparse,
                }
            } else {
                measure_path_stats(&sub_path, &sub_meta)
            }
        } else {
            measure_path_stats(&sub_path, &sub_meta)
        };
        let recent = now_ts.saturating_sub(stats.last_modified_ts) <= SEVEN_DAYS_SECS;
        let mut tier = if recent {
            RiskTier::Tier2Review
        } else {
            RiskTier::Tier1Safe
        };
        let mut action = CleanupAction::Remove;
        let mut safety_flags = SafetyFlags {
            recent_active: recent,
            sparse_file: stats.sparse,
            ..Default::default()
        };

        if !safety::is_user_writable(&sub_path) {
            tier = RiskTier::Tier3Protected;
            safety_flags.advisory_only = true;
            action = CleanupAction::AdvisoryOnly {
                suggested_command: build_advisory_command(&sub_path, &action),
            };
        }

        let reason = if recent {
            format!(
                "Active Rust Cargo `{name_str}` build dir modified within 7 days; preserved non-Cargo subdirs in target/."
            )
        } else {
            format!(
                "Stale Rust Cargo `{name_str}` build dir (>7 days old); rebuildable via `cargo build` while preserving custom subdirs."
            )
        };

        candidates.push(CleanupCandidate {
            id: make_candidate_id("build.rust_target_subdir", &sub_path),
            path: sub_path,
            rule_id: "build.rust_target_subdir".to_string(),
            title: format!("Rust Cargo target/{name_str}"),
            category: "build_artifacts".to_string(),
            tier,
            action,
            estimated_bytes: stats.physical_bytes,
            last_modified_ts: stats.last_modified_ts,
            reason,
            safety: safety_flags,
            source: CandidateSource::Rule,
        });
    }

    candidates.sort_by(|a, b| a.path.cmp(&b.path));
    candidates
}

/// Parse `docker system df` and `docker ps -a` outputs into tiered Docker prune candidates.
pub fn parse_docker_candidates(
    df_out: &str,
    ps_out: &str,
    docker_raw_bytes: u64,
) -> Vec<CleanupCandidate> {
    let df = parse_docker_df(df_out);
    let ps = parse_docker_ps(ps_out);
    let mut out = Vec::new();

    let raw_note = if docker_raw_bytes > 0 {
        format!(
            " (Docker.raw physical size: {:.2} GiB)",
            docker_raw_bytes as f64 / (1024.0 * 1024.0 * 1024.0)
        )
    } else {
        String::new()
    };

    // Tier 1: Old stopped containers (>= 7 days)
    if !ps.old_stopped.is_empty() {
        let total_inactive = ps.old_stopped.len() + ps.recent_stopped.len() + ps.restarting.len();
        let est = if df.containers_reclaimable > 0 && total_inactive > 0 {
            df.containers_reclaimable
                .saturating_mul(ps.old_stopped.len() as u64)
                / (total_inactive as u64)
        } else {
            df.containers_reclaimable
        };
        let sample_names = summarize_names(&ps.old_stopped, 5);
        out.push(CleanupCandidate {
            id: "docker.old_stopped_containers".to_string(),
            path: PathBuf::from("/var/lib/docker/disksage/old-stopped-containers"),
            rule_id: "docker.old_stopped_containers".to_string(),
            title: format!(
                "Docker Old Stopped Containers ({} >= 7d)",
                ps.old_stopped.len()
            ),
            category: "docker".to_string(),
            tier: RiskTier::Tier1Safe,
            action: CleanupAction::DockerPrune {
                scope: DockerPruneScope::OldStoppedContainers,
            },
            estimated_bytes: est,
            last_modified_ts: 0,
            reason: format!(
                "Stopped Docker containers inactive for >= 7 days ({sample_names}); active containers untouched.{raw_note}"
            ),
            safety: SafetyFlags::default(),
            source: CandidateSource::Rule,
        });
    }

    // Tier 1: Dangling images & build cache
    if df.build_cache_reclaimable > 0 || df.images_reclaimable > 0 {
        let est = df.build_cache_reclaimable;
        out.push(CleanupCandidate {
            id: "docker.dangling_images_and_build_cache".to_string(),
            path: PathBuf::from("/var/lib/docker/disksage/dangling-images-and-build-cache"),
            rule_id: "docker.dangling_images_and_build_cache".to_string(),
            title: "Docker Dangling Images & Build Cache".to_string(),
            category: "docker".to_string(),
            tier: RiskTier::Tier1Safe,
            action: CleanupAction::DockerPrune {
                scope: DockerPruneScope::DanglingImagesAndBuildCache,
            },
            estimated_bytes: est,
            last_modified_ts: 0,
            reason: format!(
                "Dangling untagged Docker image layers and build cache (build cache reclaimable: {}; total image reclaimable pool: {}).{raw_note}",
                format_bytes(df.build_cache_reclaimable),
                format_bytes(df.images_reclaimable),
            ),
            safety: SafetyFlags::default(),
            source: CandidateSource::Rule,
        });
    }

    // Tier 2: Restarting (crash-looping) containers
    if !ps.restarting.is_empty() {
        let total_inactive = ps.old_stopped.len() + ps.recent_stopped.len() + ps.restarting.len();
        let est = if df.containers_reclaimable > 0 && total_inactive > 0 {
            df.containers_reclaimable
                .saturating_mul(ps.restarting.len() as u64)
                / (total_inactive as u64)
        } else {
            0
        };
        let names = summarize_names(&ps.restarting, 5);
        out.push(CleanupCandidate {
            id: "docker.restarting_containers".to_string(),
            path: PathBuf::from("/var/lib/docker/disksage/restarting-containers"),
            rule_id: "docker.restarting_containers".to_string(),
            title: format!("Docker Restarting Containers ({})", ps.restarting.len()),
            category: "docker".to_string(),
            tier: RiskTier::Tier2Review,
            action: CleanupAction::DockerPrune {
                scope: DockerPruneScope::RestartingContainers,
            },
            estimated_bytes: est,
            last_modified_ts: 0,
            reason: format!(
                "Restarting crash-loop container(s) detected: {names}; review before stopping/removing.{raw_note}"
            ),
            safety: SafetyFlags {
                recent_active: true,
                ..Default::default()
            },
            source: CandidateSource::Rule,
        });
    }

    // Tier 2: Unused tagged images
    if df.images_reclaimable > 0 || df.images_total > df.images_active {
        let unused_count = df.images_total.saturating_sub(df.images_active);
        out.push(CleanupCandidate {
            id: "docker.unused_tagged_images".to_string(),
            path: PathBuf::from("/var/lib/docker/disksage/unused-tagged-images"),
            rule_id: "docker.unused_tagged_images".to_string(),
            title: format!("Docker Unused Tagged Images ({unused_count} unused)"),
            category: "docker".to_string(),
            tier: RiskTier::Tier2Review,
            action: CleanupAction::DockerPrune {
                scope: DockerPruneScope::UnusedTaggedImages,
            },
            estimated_bytes: df.images_reclaimable,
            last_modified_ts: 0,
            reason: format!(
                "{unused_count} of {} Docker images are not used by any container; removing requires re-pulling.{raw_note}",
                df.images_total
            ),
            safety: SafetyFlags::default(),
            source: CandidateSource::Rule,
        });
    }

    // Tier 2: Unused local volumes
    if df.volumes_reclaimable > 0 || df.volumes_total > df.volumes_active {
        let unused_vols = df.volumes_total.saturating_sub(df.volumes_active);
        out.push(CleanupCandidate {
            id: "docker.unused_volumes".to_string(),
            path: PathBuf::from("/var/lib/docker/disksage/unused-volumes"),
            rule_id: "docker.unused_volumes".to_string(),
            title: format!("Docker Unused Volumes ({unused_vols} unmounted)"),
            category: "docker".to_string(),
            tier: RiskTier::Tier2Review,
            action: CleanupAction::DockerPrune {
                scope: DockerPruneScope::UnusedVolumes,
            },
            estimated_bytes: df.volumes_reclaimable,
            last_modified_ts: 0,
            reason: format!(
                "{unused_vols} of {} Docker local volumes are unreferenced; may hold persistent database state.{raw_note}",
                df.volumes_total
            ),
            safety: SafetyFlags::default(),
            source: CandidateSource::Rule,
        });
    }

    out
}

fn evaluate_pnpm_stores(
    scan_roots: &[PathBuf],
    ctx: &RuleContext,
    dir_index: &HashMap<PathBuf, &DirSummary>,
    results: &mut BTreeMap<PathBuf, CleanupCandidate>,
    covered_subtrees: &mut Vec<PathBuf>,
) {
    let store_candidates = [
        ctx.home.join("Library/pnpm/store"),
        ctx.home.join(".local/share/pnpm/store"),
        ctx.home.join(".pnpm-store"),
    ];

    for store_dir in store_candidates {
        if !path_in_scan_roots(&store_dir, scan_roots) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&store_dir) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        if safety::is_hard_blacklisted(&store_dir, &ctx.home) {
            continue;
        }

        let mut version_dirs: Vec<(String, PathBuf)> = Vec::new();
        if let Ok(entries) = fs::read_dir(&store_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if fs::symlink_metadata(&p).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
                {
                    if let Some(name) = entry.file_name().to_str() {
                        if name.starts_with('v') {
                            version_dirs.push((name.to_string(), p));
                        }
                    }
                }
            }
        }

        let has_newer_store = version_dirs.iter().any(|(name, _)| name != "v3");
        if has_newer_store {
            if let Some((_, v3_path)) = version_dirs.iter().find(|(name, _)| name == "v3") {
                if path_within_any_root(v3_path, scan_roots) {
                    if let Some(cand) = build_dir_candidate(
                        v3_path.clone(),
                        "dev_cache.pnpm_legacy_v3",
                        "pnpm legacy v3 store",
                        "dev_cache",
                        RiskTier::Tier1Safe,
                        CleanupAction::Remove,
                        SafetyFlags {
                            apfs_clone_caveat: true,
                            ..Default::default()
                        },
                        false,
                        "Deprecated pnpm v3 store superseded by newer store version; safe to remove.",
                        ctx,
                        dir_index,
                    ) {
                        record_fs_candidate(results, covered_subtrees, cand, true);
                    }
                }
            }
        }

        if path_within_any_root(&store_dir, scan_roots) {
            if let Some(cand) = build_dir_candidate(
                store_dir,
                "dev_cache.pnpm_store_prune",
                "pnpm global store (prune unreferenced)",
                "dev_cache",
                RiskTier::Tier1Safe,
                CleanupAction::CliCommand {
                    program: "pnpm".to_string(),
                    args: vec!["store".to_string(), "prune".to_string()],
                },
                SafetyFlags {
                    apfs_clone_caveat: true,
                    ..Default::default()
                },
                false,
                "Prunes unreferenced packages from pnpm store while preserving hardlinked project deps.",
                ctx,
                dir_index,
            ) {
                record_fs_candidate(results, covered_subtrees, cand, true);
            }
        }
    }
}

fn evaluate_conda(
    scan_roots: &[PathBuf],
    ctx: &RuleContext,
    dir_index: &HashMap<PathBuf, &DirSummary>,
    results: &mut BTreeMap<PathBuf, CleanupCandidate>,
    covered_subtrees: &mut Vec<PathBuf>,
) {
    let conda_roots = [
        "miniconda3",
        "anaconda3",
        "miniforge3",
        "mambaforge",
        "opt/miniconda3",
        "opt/anaconda3",
    ];
    for rel in conda_roots {
        let root = ctx.home.join(rel);
        let pkgs = root.join("pkgs");
        if path_within_any_root(&pkgs, scan_roots) {
            if let Some(cand) = build_dir_candidate(
                pkgs,
                "dev_cache.conda_pkgs",
                "Conda package tarball cache (pkgs)",
                "dev_cache",
                RiskTier::Tier1Safe,
                CleanupAction::Remove,
                SafetyFlags {
                    apfs_clone_caveat: true,
                    ..Default::default()
                },
                false,
                "Conda package cache; hardlinked files in active envs remain intact until envs are deleted.",
                ctx,
                dir_index,
            ) {
                record_fs_candidate(results, covered_subtrees, cand, true);
            }
        }

        evaluate_conda_envs_dir(
            scan_roots,
            &root.join("envs"),
            ctx,
            dir_index,
            results,
            covered_subtrees,
        );
    }

    evaluate_conda_envs_dir(
        scan_roots,
        &ctx.home.join(".conda/envs"),
        ctx,
        dir_index,
        results,
        covered_subtrees,
    );
}

fn evaluate_conda_envs_dir(
    scan_roots: &[PathBuf],
    envs_dir: &Path,
    ctx: &RuleContext,
    dir_index: &HashMap<PathBuf, &DirSummary>,
    results: &mut BTreeMap<PathBuf, CleanupCandidate>,
    covered_subtrees: &mut Vec<PathBuf>,
) {
    if !path_in_scan_roots(envs_dir, scan_roots) {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(envs_dir) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(envs_dir) else {
        return;
    };

    for entry in entries.flatten() {
        let env_path = entry.path();
        if !path_within_any_root(&env_path, scan_roots) {
            continue;
        }
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        // Never target Conda `base` environment.
        if name_str == "base" {
            continue;
        }
        if let Some(cand) = build_dir_candidate(
            env_path,
            "dev_env.conda_env",
            &format!("Conda environment `{name_str}`"),
            "dev_cache",
            RiskTier::Tier2Review,
            CleanupAction::Remove,
            SafetyFlags {
                apfs_clone_caveat: true,
                ..Default::default()
            },
            false,
            "Named Conda environment (preserving `base`); verify project no longer needs it.",
            ctx,
            dir_index,
        ) {
            record_fs_candidate(results, covered_subtrees, cand, true);
        }
    }
}

fn evaluate_huggingface(
    scan_roots: &[PathBuf],
    ctx: &RuleContext,
    dir_index: &HashMap<PathBuf, &DirSummary>,
    results: &mut BTreeMap<PathBuf, CleanupCandidate>,
    covered_subtrees: &mut Vec<PathBuf>,
) {
    let hub_roots = [
        ctx.home.join(".cache/huggingface/hub"),
        ctx.home.join("Library/Caches/huggingface/hub"),
    ];
    for hub in hub_roots {
        if !path_in_scan_roots(&hub, scan_roots) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&hub) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let Ok(entries) = fs::read_dir(&hub) else {
            continue;
        };
        for entry in entries.flatten() {
            let model_path = entry.path();
            if !path_within_any_root(&model_path, scan_roots) {
                continue;
            }
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if !(name_str.starts_with("models--")
                || name_str.starts_with("datasets--")
                || name_str.starts_with("spaces--"))
            {
                continue;
            }
            if let Some(cand) = build_dir_candidate(
                model_path,
                "ai_models.huggingface_hub",
                &format!("HuggingFace Hub cache `{name_str}`"),
                "ai_models",
                RiskTier::Tier2Review,
                CleanupAction::Trash,
                SafetyFlags::default(),
                false,
                "Cached HuggingFace model/dataset weights; large download if needed again.",
                ctx,
                dir_index,
            ) {
                record_fs_candidate(results, covered_subtrees, cand, true);
            }
        }
    }
}

fn evaluate_wework_caches(
    scan_roots: &[PathBuf],
    ctx: &RuleContext,
    dir_index: &HashMap<PathBuf, &DirSummary>,
    results: &mut BTreeMap<PathBuf, CleanupCandidate>,
    covered_subtrees: &mut Vec<PathBuf>,
) {
    let profiles_root = ctx
        .home
        .join("Library/Containers/com.tencent.WeWorkMac/Data/Documents/Profiles");
    if !path_in_scan_roots(&profiles_root, scan_roots) {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(&profiles_root) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(&profiles_root) else {
        return;
    };
    for entry in entries.flatten() {
        let caches = entry.path().join("Caches");
        if !path_within_any_root(&caches, scan_roots) {
            continue;
        }
        if let Some(cand) = build_dir_candidate(
            caches,
            "app_state.wework_caches",
            "WeCom (WeWork) cached files & images",
            "system_app_data",
            RiskTier::Tier2Review,
            CleanupAction::Trash,
            SafetyFlags::default(),
            false,
            "WeCom profile Caches/ (files & images); never touches chat databases and protected while WeCom is running.",
            ctx,
            dir_index,
        ) {
            record_fs_candidate(results, covered_subtrees, cand, true);
        }
    }
}

fn should_flag_intel_brew_prefix(
    prefix: &Path,
    is_aarch64: bool,
    opt_homebrew_exists: bool,
) -> bool {
    if prefix == Path::new("/usr/local") {
        // On an Intel x86_64 Mac, /usr/local/Cellar is the primary active Homebrew, not legacy Rosetta brew.
        is_aarch64 || opt_homebrew_exists
    } else {
        true
    }
}

fn evaluate_intel_brew(
    scan: &ScanReport,
    ctx: &RuleContext,
    dir_index: &HashMap<PathBuf, &DirSummary>,
    results: &mut BTreeMap<PathBuf, CleanupCandidate>,
    covered_subtrees: &mut Vec<PathBuf>,
) {
    let mut prefixes: Vec<PathBuf> = Vec::new();
    let sys_prefix = PathBuf::from("/usr/local");
    let sys_cellar = sys_prefix.join("Cellar");
    if !scan.roots.is_empty()
        && path_within_any_root(&sys_cellar, &scan.roots)
        && should_flag_intel_brew_prefix(
            &sys_prefix,
            cfg!(target_arch = "aarch64"),
            Path::new("/opt/homebrew").is_dir(),
        )
    {
        prefixes.push(sys_prefix);
    }
    for root in &scan.roots {
        if root != Path::new("/") && root != Path::new("/usr/local") && root.ends_with("usr/local")
        {
            prefixes.push(root.clone());
        }
    }

    for prefix in prefixes {
        let cellar = prefix.join("Cellar");
        if !scan.roots.is_empty() && !path_within_any_root(&cellar, &scan.roots) {
            continue;
        }
        let bin_dirs = vec![prefix.join("bin"), prefix.join("sbin")];
        if let Some(cand) = build_dir_candidate(
            cellar.clone(),
            "dev_tools.intel_brew_cellar",
            &format!("Intel Homebrew Cellar ({})", cellar.display()),
            "dev_cache",
            RiskTier::Tier2Review,
            CleanupAction::SurgicalIntelBrew {
                cellar_path: cellar,
                bin_dirs,
            },
            SafetyFlags::default(),
            false,
            "Intel x86_64 Homebrew Cellar; removes Cellar and only symlinks pointing into Cellar/, preserving non-Homebrew binaries.",
            ctx,
            dir_index,
        ) {
            record_fs_candidate(results, covered_subtrees, cand, true);
        }
    }
}

fn evaluate_discovered_dir(
    dir: &Path,
    scan: &ScanReport,
    ctx: &RuleContext,
    dir_index: &HashMap<PathBuf, &DirSummary>,
    results: &mut BTreeMap<PathBuf, CleanupCandidate>,
    covered_subtrees: &mut Vec<PathBuf>,
) {
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return;
    }
    if safety::is_hard_blacklisted(dir, &ctx.home) {
        return;
    }

    let explicitly_inspected = scan
        .inspected_paths
        .iter()
        .any(|p| normalize_for_root_match(p) == normalize_for_root_match(dir));
    if !explicitly_inspected && !path_within_any_root(dir, &scan.roots) {
        return;
    }

    let norm = lexical_normalize(dir);
    let inside_covered = covered_subtrees.iter().any(|c| norm.starts_with(c));
    if inside_covered {
        return;
    }
    if is_non_standard_cargo_target_subdir(dir) {
        return;
    }

    scan_immediate_logs(dir, &scan.roots, ctx, results);

    let name = dir.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let mut matched_dir_rule = false;
    let managed_path = is_managed_runtime_or_extension_path(dir);

    if managed_path {
        // Never treat IDE extension internals, global runtime toolchains, macOS app bundles,
        // or sandboxed app containers as disposable project build/dependency directories.
    } else if name == "target" {
        if is_rust_cargo_target_dir(dir) {
            for mut cand in inspect_rust_target_surgical_with_index(dir, ctx.now_ts, dir_index) {
                if cand.estimated_bytes > 0 && !safety::is_hard_blacklisted(&cand.path, &ctx.home) {
                    finalize_fs_candidate(&mut cand, ctx);
                    record_fs_candidate(results, covered_subtrees, cand, true);
                }
            }
            covered_subtrees.push(norm);
            matched_dir_rule = true;
        } else if dir.parent().is_some_and(|p| p.join("pom.xml").is_file()) {
            if let Some(cand) = build_dir_candidate(
                dir.to_path_buf(),
                "build.maven_target",
                "Maven build target/",
                "build_artifacts",
                RiskTier::Tier1Safe,
                CleanupAction::Remove,
                SafetyFlags::default(),
                true,
                "Maven build output directory; rebuildable via `mvn package`.",
                ctx,
                dir_index,
            ) {
                record_fs_candidate(results, covered_subtrees, cand, true);
                matched_dir_rule = true;
            }
        }
    } else if name == "build" || name == ".build" {
        let build_check = inspect_build_dir_safety(dir, name);
        let (default_tier, action, reason) = if build_check.is_verified_build
            && !build_check.tracked_in_git
            && !build_check.dirty_in_git
        {
            (
                RiskTier::Tier1Safe,
                CleanupAction::Remove,
                "Verified project build output directory; rebuildable from source.",
            )
        } else if build_check.tracked_in_git || build_check.dirty_in_git {
            (
                RiskTier::Tier2Review,
                CleanupAction::Trash,
                "Build directory contains git-tracked or uncommitted files; downgraded for review (Trash).",
            )
        } else {
            (
                RiskTier::Tier2Review,
                CleanupAction::Trash,
                "Unverified build directory (missing positive build-system markers); downgraded for review (Trash).",
            )
        };
        let flags = SafetyFlags {
            git_dirty: build_check.dirty_in_git,
            ..Default::default()
        };
        let force_trash = action == CleanupAction::Trash;
        if let Some(mut cand) = build_dir_candidate(
            dir.to_path_buf(),
            "build.standard_build_dir",
            &format!("Build artifacts ({name}/)"),
            "build_artifacts",
            default_tier,
            action,
            flags,
            true,
            reason,
            ctx,
            dir_index,
        ) {
            if default_tier == RiskTier::Tier2Review && cand.tier == RiskTier::Tier1Safe {
                cand.tier = RiskTier::Tier2Review;
            }
            if force_trash && cand.action == CleanupAction::Remove {
                cand.action = CleanupAction::Trash;
            }
            record_fs_candidate(results, covered_subtrees, cand, true);
            matched_dir_rule = true;
        }
    } else if name == ".venv" || name == "venv" {
        if let Some(cand) = build_dir_candidate(
            dir.to_path_buf(),
            "dev_env.python_venv",
            &format!("Python virtualenv ({name}/)"),
            "dev_cache",
            RiskTier::Tier2Review,
            CleanupAction::Remove,
            SafetyFlags::default(),
            false,
            "Project Python virtual environment; recreate via `uv venv` / `python -m venv`.",
            ctx,
            dir_index,
        ) {
            record_fs_candidate(results, covered_subtrees, cand, true);
            matched_dir_rule = true;
        }
    } else if name == "node_modules" {
        if let Some(cand) = build_dir_candidate(
            dir.to_path_buf(),
            "build.node_modules",
            "Node.js dependencies (node_modules/)",
            "build_artifacts",
            RiskTier::Tier2Review,
            CleanupAction::Remove,
            SafetyFlags::default(),
            false,
            "Project node_modules dependencies; reinstall via `npm`/`pnpm`.",
            ctx,
            dir_index,
        ) {
            if cand.estimated_bytes > 0 {
                record_fs_candidate(results, covered_subtrees, cand, true);
                matched_dir_rule = true;
            }
        }
    } else if name == "dist" {
        let parent_is_target = dir
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            == Some("target");
        if !parent_is_target {
            if let Some(cand) = build_dir_candidate(
                dir.to_path_buf(),
                "build.dist_dir",
                "Distribution output (dist/)",
                "build_artifacts",
                RiskTier::Tier2Review,
                CleanupAction::Trash,
                SafetyFlags::default(),
                false,
                "Project dist/ output directory; verify no release artifacts are only stored here.",
                ctx,
                dir_index,
            ) {
                if cand.estimated_bytes > 0 {
                    record_fs_candidate(results, covered_subtrees, cand, true);
                    matched_dir_rule = true;
                }
            }
        }
    }

    // Only flag standalone dirty Git worktrees/agent-copies/build-clones, never primary source repos.
    let is_scan_root = dir == ctx.home || scan.roots.iter().any(|r| r == dir);
    if !matched_dir_rule
        && !managed_path
        && !is_scan_root
        && is_disposable_git_copy_or_worktree(dir)
        && fs::symlink_metadata(dir.join(".git")).is_ok()
        && safety::check_git_dirty(dir)
    {
        if let Some(cand) = build_dir_candidate(
            dir.to_path_buf(),
            "git.dirty_worktree",
            &format!(
                "Dirty Git repo/worktree ({})",
                dir.file_name().and_then(|s| s.to_str()).unwrap_or("repo")
            ),
            "build_artifacts",
            RiskTier::Tier2Review,
            CleanupAction::Trash,
            SafetyFlags {
                git_dirty: true,
                ..Default::default()
            },
            false,
            "Git repository/worktree has uncommitted or untracked changes; never eligible for Tier 1.",
            ctx,
            dir_index,
        ) {
            record_fs_candidate(results, covered_subtrees, cand, false);
        }
    }
}

fn scan_immediate_logs(
    dir: &Path,
    scan_roots: &[PathBuf],
    ctx: &RuleContext,
    results: &mut BTreeMap<PathBuf, CleanupCandidate>,
) {
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        evaluate_potential_log_file(&p, scan_roots, false, ctx, results);
    }
}

fn evaluate_potential_log_file(
    path: &Path,
    scan_roots: &[PathBuf],
    allow_outside_roots: bool,
    ctx: &RuleContext,
    results: &mut BTreeMap<PathBuf, CleanupCandidate>,
) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return;
    }
    if safety::is_hard_blacklisted(path, &ctx.home) {
        return;
    }
    if !allow_outside_roots && !path_within_any_root(path, scan_roots) {
        return;
    }
    let is_log = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("log"));
    if !is_log {
        return;
    }
    let logical_bytes = meta.size();
    let dataless = is_dataless_file(&meta);
    let Some((est, sparse)) = estimate_oversized_log_bytes(logical_bytes, meta.blocks(), dataless)
    else {
        return;
    };

    let mut cand = CleanupCandidate {
        id: make_candidate_id("logs.oversized_log", path),
        path: path.to_path_buf(),
        rule_id: "logs.oversized_log".to_string(),
        title: format!(
            "Oversized log file ({})",
            path.file_name().and_then(|s| s.to_str()).unwrap_or("app.log")
        ),
        category: "logs".to_string(),
        tier: RiskTier::Tier1Safe,
        action: CleanupAction::Truncate,
        estimated_bytes: est,
        last_modified_ts: meta.mtime(),
        reason: format!(
            "Log file exceeds 500 MiB ({}); truncating to 0 bytes reclaims space while keeping the file handle valid.",
            format_bytes(logical_bytes)
        ),
        safety: SafetyFlags {
            sparse_file: sparse,
            ..Default::default()
        },
        source: CandidateSource::Rule,
    };
    finalize_fs_candidate(&mut cand, ctx);
    results.entry(lexical_normalize(&cand.path)).or_insert(cand);
}

fn build_fixed_candidate(
    rule: &FixedRule,
    path: PathBuf,
    ctx: &RuleContext,
    dir_index: &HashMap<PathBuf, &DirSummary>,
) -> Option<CleanupCandidate> {
    let action = if rule.trash_preferred {
        CleanupAction::Trash
    } else {
        CleanupAction::Remove
    };
    let flags = SafetyFlags {
        apfs_clone_caveat: rule.apfs_clone_caveat,
        ..Default::default()
    };
    build_dir_candidate(
        path,
        rule.rule_id,
        rule.title,
        rule.category,
        rule.tier,
        action,
        flags,
        rule.age_sensitive,
        rule.reason,
        ctx,
        dir_index,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_dir_candidate(
    path: PathBuf,
    rule_id: &str,
    title: &str,
    category: &str,
    default_tier: RiskTier,
    action: CleanupAction,
    mut flags: SafetyFlags,
    age_sensitive: bool,
    reason: &str,
    ctx: &RuleContext,
    dir_index: &HashMap<PathBuf, &DirSummary>,
) -> Option<CleanupCandidate> {
    let meta = fs::symlink_metadata(&path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return None;
    }
    if safety::is_hard_blacklisted(&path, &ctx.home) {
        return None;
    }

    let stats = if let Some(summary) = dir_index.get(&lexical_normalize(&path)) {
        if summary.last_modified_ts > 0 || summary.file_count > 0 || summary.physical_bytes > 0 {
            PathStats {
                physical_bytes: summary.physical_bytes,
                last_modified_ts: summary.last_modified_ts,
                sparse: summary.sparse,
            }
        } else {
            measure_path_stats(&path, &meta)
        }
    } else {
        measure_path_stats(&path, &meta)
    };

    flags.sparse_file |= stats.sparse;
    let recent = ctx.now_ts.saturating_sub(stats.last_modified_ts) <= SEVEN_DAYS_SECS;

    let tier = if age_sensitive {
        if recent {
            flags.recent_active = true;
            RiskTier::Tier2Review
        } else {
            flags.recent_active = false;
            RiskTier::Tier1Safe
        }
    } else {
        if default_tier == RiskTier::Tier2Review && recent && flags.git_dirty {
            flags.recent_active = true;
        }
        default_tier
    };

    let mut cand = CleanupCandidate {
        id: make_candidate_id(rule_id, &path),
        path,
        rule_id: rule_id.to_string(),
        title: title.to_string(),
        category: category.to_string(),
        tier,
        action,
        estimated_bytes: stats.physical_bytes,
        last_modified_ts: stats.last_modified_ts,
        reason: reason.to_string(),
        safety: flags,
        source: CandidateSource::Rule,
    };
    finalize_fs_candidate(&mut cand, ctx);
    Some(cand)
}

fn finalize_fs_candidate(cand: &mut CleanupCandidate, ctx: &RuleContext) {
    if let Some(proc_desc) =
        safety::detect_running_conflict(&cand.path, &ctx.running_processes, &ctx.home)
    {
        cand.safety.running_conflict = true;
        cand.safety.running_process = Some(proc_desc);
        cand.tier = RiskTier::Tier3Protected;
    }

    if !safety::is_user_writable(&cand.path) {
        cand.safety.advisory_only = true;
        cand.tier = RiskTier::Tier3Protected;
        cand.action = CleanupAction::AdvisoryOnly {
            suggested_command: build_advisory_command(&cand.path, &cand.action),
        };
    }

    if fs::symlink_metadata(&cand.path).is_ok_and(|m| m.is_dir())
        && safety::check_git_dirty(&cand.path)
    {
        cand.safety.git_dirty = true;
        if cand.tier == RiskTier::Tier1Safe {
            cand.tier = RiskTier::Tier2Review;
            if cand.action == CleanupAction::Remove {
                cand.action = CleanupAction::Trash;
            }
        }
    }
}

fn record_fs_candidate(
    results: &mut BTreeMap<PathBuf, CleanupCandidate>,
    covered_subtrees: &mut Vec<PathBuf>,
    cand: CleanupCandidate,
    cover_subtree: bool,
) {
    let key = lexical_normalize(&cand.path);
    if cover_subtree && !covered_subtrees.contains(&key) {
        covered_subtrees.push(key.clone());
    }
    results.entry(key).or_insert(cand);
}

fn index_dir_summaries<'a>(top_dirs: &'a [DirSummary]) -> HashMap<PathBuf, &'a DirSummary> {
    let mut map = HashMap::new();
    let mut stack: Vec<&'a DirSummary> = top_dirs.iter().collect();
    while let Some(node) = stack.pop() {
        map.entry(lexical_normalize(&node.path)).or_insert(node);
        for child in &node.children {
            stack.push(child);
        }
    }
    map
}

fn collect_discovered_dirs(scan: &ScanReport, ctx: &RuleContext) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    let mut dirs = Vec::new();

    if !scan.top_dirs.is_empty() || !scan.inspected_paths.is_empty() {
        let mut stack: Vec<&DirSummary> = scan.top_dirs.iter().collect();
        while let Some(node) = stack.pop() {
            let norm = lexical_normalize(&node.path);
            if seen.insert(norm) {
                dirs.push(node.path.clone());
            }
            for child in &node.children {
                stack.push(child);
            }
        }
        for p in &scan.inspected_paths {
            if fs::symlink_metadata(p).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir()) {
                let norm = lexical_normalize(p);
                if seen.insert(norm) {
                    dirs.push(p.clone());
                }
            }
        }
    } else {
        // Fallback bounded walk when evaluate_rules is called with an empty ScanReport (e.g. tests).
        let mut queue: std::collections::VecDeque<(PathBuf, usize)> =
            std::collections::VecDeque::new();
        if scan.roots.is_empty() {
            queue.push_back((ctx.home.clone(), 0));
        } else {
            for root in &scan.roots {
                queue.push_back((root.clone(), 0));
            }
        }
        let mut entries_visited = 0usize;

        while let Some((dir, depth)) = queue.pop_front() {
            if entries_visited >= FALLBACK_WALK_MAX_ENTRIES {
                break;
            }
            let Ok(meta) = fs::symlink_metadata(&dir) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                continue;
            }
            let norm = lexical_normalize(&dir);
            if seen.insert(norm) {
                dirs.push(dir.clone());
            }
            if depth >= FALLBACK_WALK_MAX_DEPTH {
                continue;
            }
            let name = dir.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if depth > 0 && matches!(name, ".git" | "node_modules" | ".venv" | "venv" | "target") {
                continue;
            }
            let Ok(read) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in read.flatten() {
                entries_visited += 1;
                if entries_visited > FALLBACK_WALK_MAX_ENTRIES {
                    break;
                }
                let child = entry.path();
                if fs::symlink_metadata(&child)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
                {
                    queue.push_back((child, depth + 1));
                }
            }
        }
    }

    // Sort shallowest first so parent project artifact dirs are matched before nested ones.
    dirs.sort_by_key(|p| (p.components().count(), p.clone()));
    dirs
}

fn is_managed_runtime_or_extension_path(path: &Path) -> bool {
    let norm = lexical_normalize(path);
    let comps: Vec<String> = norm
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();

    if comps
        .iter()
        .any(|c| c.ends_with(".app") || c.ends_with(".framework"))
    {
        return true;
    }

    if matches!(
        comps.first().map(String::as_str),
        Some("Applications" | "Library" | "System")
    ) {
        return true;
    }

    for win in comps.windows(2) {
        let (a, b) = (win[0].as_str(), win[1].as_str());
        if (a.starts_with('.') && b == "extensions")
            || matches!(
                (a, b),
                (".nvm", "versions")
                    | ("Library", "Containers")
                    | ("Library", "Group Containers")
                    | ("Library", "Application Support")
                    | ("lib", "node_modules")
            )
        {
            return true;
        }
    }

    comps.iter().any(|c| {
        matches!(
            c.as_str(),
            ".volta"
                | ".fnm"
                | ".asdf"
                | ".mise"
                | ".gemini"
                | ".claude"
                | ".codex"
                | ".config"
                | ".cache"
        )
    })
}

fn is_disposable_git_copy_or_worktree(dir: &Path) -> bool {
    // Linked `git worktree add` checkouts have a `.git` file rather than a `.git/` directory.
    if fs::symlink_metadata(dir.join(".git")).is_ok_and(|m| m.is_file()) {
        return true;
    }
    let norm = lexical_normalize(dir);
    norm.components().any(|c| match c {
        std::path::Component::Normal(s) => {
            let lower = s.to_string_lossy().to_ascii_lowercase();
            matches!(
                lower.as_str(),
                "agent-copies" | ".worktrees" | "worktrees" | "builds"
            )
        }
        _ => false,
    })
}

fn is_standard_cargo_subdir(name: &str) -> bool {
    matches!(name, "debug" | "release" | "incremental" | "tmp")
        || name.starts_with("aarch64-")
        || name.starts_with("x86_64-")
        || name.starts_with("wasm32-")
        || name.starts_with("universal-")
}

fn has_standard_cargo_subdir(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if fs::symlink_metadata(&p).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
            && entry
                .file_name()
                .to_str()
                .is_some_and(is_standard_cargo_subdir)
        {
            return true;
        }
    }
    false
}

fn is_rust_cargo_target_dir(dir: &Path) -> bool {
    dir.parent().is_some_and(|p| p.join("Cargo.toml").is_file())
        || dir.join("CACHEDIR.TAG").is_file()
        || dir.join(".rustc_info.json").is_file()
        || has_standard_cargo_subdir(dir)
}

fn is_non_standard_cargo_target_subdir(dir: &Path) -> bool {
    let Some(name) = dir.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    let Some(parent) = dir.parent() else {
        return false;
    };
    parent.file_name().and_then(|s| s.to_str()) == Some("target")
        && is_rust_cargo_target_dir(parent)
        && !is_standard_cargo_subdir(name)
}

struct PathStats {
    physical_bytes: u64,
    last_modified_ts: i64,
    sparse: bool,
}

fn measure_path_stats(root: &Path, root_meta: &fs::Metadata) -> PathStats {
    let mut physical_bytes = 0u64;
    let mut last_modified_ts = root_meta.mtime();
    let mut sparse = false;
    let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();

    if root_meta.is_file() {
        let (phys, logical, is_sp) = measure_file(root_meta, &mut seen_inodes);
        let _ = logical;
        return PathStats {
            physical_bytes: phys,
            last_modified_ts,
            sparse: is_sp,
        };
    }

    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(m) = fs::symlink_metadata(&p) else {
                continue;
            };
            if m.file_type().is_symlink() {
                continue;
            }
            last_modified_ts = last_modified_ts.max(m.mtime());
            if m.is_dir() {
                stack.push(p);
            } else if m.is_file() {
                let (phys, _logical, is_sp) = measure_file(&m, &mut seen_inodes);
                physical_bytes = physical_bytes.saturating_add(phys);
                sparse |= is_sp;
            }
        }
    }

    PathStats {
        physical_bytes,
        last_modified_ts,
        sparse,
    }
}

fn measure_file(meta: &fs::Metadata, seen_inodes: &mut HashSet<(u64, u64)>) -> (u64, u64, bool) {
    let dataless = is_dataless_file(meta);
    let logical = meta.size();
    let raw_phys = if dataless {
        0
    } else {
        meta.blocks().saturating_mul(512)
    };
    let sparse = !dataless && is_sparse_file(logical, raw_phys);
    let counted = if meta.nlink() > 1 {
        seen_inodes.insert((meta.dev(), meta.ino()))
    } else {
        true
    };
    if counted {
        (raw_phys, logical, sparse)
    } else {
        (0, 0, sparse)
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

fn estimate_oversized_log_bytes(
    logical_bytes: u64,
    blocks: u64,
    dataless: bool,
) -> Option<(u64, bool)> {
    if dataless || logical_bytes <= OVERSIZED_LOG_BYTES {
        return None;
    }
    let phys_bytes = blocks.saturating_mul(512);
    let sparse = is_sparse_file(logical_bytes, phys_bytes);
    let est = if phys_bytes > 0 {
        phys_bytes
    } else {
        logical_bytes
    };
    Some((est, sparse))
}

fn is_sparse_file(logical_bytes: u64, physical_bytes: u64) -> bool {
    logical_bytes >= SPARSE_MIN_LOGICAL_BYTES
        && (logical_bytes as u128).saturating_mul(2) > (physical_bytes as u128).saturating_mul(3)
}

fn measure_docker_raw_bytes(ctx: &RuleContext) -> u64 {
    if let Some(ref p) = ctx.docker_raw_path {
        if let Ok(m) = fs::symlink_metadata(p) {
            if !m.file_type().is_symlink() && m.is_file() {
                return m.blocks().saturating_mul(512);
            }
        }
    }
    for rel in [
        "Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw",
        "Library/Containers/com.docker.docker/Data/Docker.raw",
    ] {
        let cand = ctx.home.join(rel);
        if let Ok(m) = fs::symlink_metadata(&cand) {
            if !m.file_type().is_symlink() && m.is_file() {
                return m.blocks().saturating_mul(512);
            }
        }
    }
    0
}

#[derive(Default)]
struct DockerDfSummary {
    images_total: u64,
    images_active: u64,
    images_reclaimable: u64,
    containers_reclaimable: u64,
    volumes_total: u64,
    volumes_active: u64,
    volumes_reclaimable: u64,
    build_cache_reclaimable: u64,
}

fn parse_docker_df(df_out: &str) -> DockerDfSummary {
    let mut summary = DockerDfSummary::default();
    for raw_line in df_out.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("TYPE") {
            continue;
        }
        let parsed = if line.contains('\t') {
            parse_df_tab_row(line)
        } else {
            parse_df_space_row(line)
        };
        let Some((kind, total, active, reclaimable)) = parsed else {
            continue;
        };
        match kind {
            "Images" => {
                summary.images_total = total;
                summary.images_active = active;
                summary.images_reclaimable = reclaimable;
            }
            "Containers" => {
                summary.containers_reclaimable = reclaimable;
            }
            "Local Volumes" => {
                summary.volumes_total = total;
                summary.volumes_active = active;
                summary.volumes_reclaimable = reclaimable;
            }
            "Build Cache" => {
                summary.build_cache_reclaimable = reclaimable;
            }
            _ => {}
        }
    }
    summary
}

fn parse_df_tab_row(line: &str) -> Option<(&'static str, u64, u64, u64)> {
    let cols: Vec<&str> = line.split('\t').map(str::trim).collect();
    if cols.len() < 5 {
        return None;
    }
    let kind = normalize_df_kind(cols[0])?;
    let total = cols[1].parse::<u64>().ok()?;
    let active = cols[2].parse::<u64>().ok()?;
    let reclaimable = parse_human_bytes(cols[4]);
    Some((kind, total, active, reclaimable))
}

fn parse_df_space_row(line: &str) -> Option<(&'static str, u64, u64, u64)> {
    let kinds = ["Images", "Containers", "Local Volumes", "Build Cache"];
    for kind in kinds {
        if let Some(rest) = line.strip_prefix(kind) {
            let fields: Vec<&str> = rest.split_whitespace().collect();
            if fields.len() < 4 {
                return None;
            }
            let total = fields[0].parse::<u64>().ok()?;
            let active = fields[1].parse::<u64>().ok()?;
            let reclaimable = parse_human_bytes(fields[3]);
            return Some((kind, total, active, reclaimable));
        }
    }
    None
}

fn normalize_df_kind(raw: &str) -> Option<&'static str> {
    match raw.trim() {
        "Images" => Some("Images"),
        "Containers" => Some("Containers"),
        "Local Volumes" => Some("Local Volumes"),
        "Build Cache" => Some("Build Cache"),
        _ => None,
    }
}

#[derive(Default)]
struct DockerPsSummary {
    old_stopped: Vec<String>,
    recent_stopped: Vec<String>,
    restarting: Vec<String>,
}

fn parse_docker_ps(ps_out: &str) -> DockerPsSummary {
    let mut summary = DockerPsSummary::default();
    for raw_line in ps_out.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(3, '\t');
        let id = parts.next().unwrap_or("").trim();
        let status = parts.next().unwrap_or("").trim();
        let name = parts.next().unwrap_or(id).trim();
        let label = if name.is_empty() { id } else { name }.to_string();

        let lower = status.to_ascii_lowercase();
        if lower.contains("restarting") {
            summary.restarting.push(label);
        } else if lower.starts_with("exited")
            || lower.starts_with("created")
            || lower.starts_with("dead")
        {
            if parse_docker_age_days(&lower).is_some_and(|days| days >= 7) {
                summary.old_stopped.push(label);
            } else {
                summary.recent_stopped.push(label);
            }
        }
    }
    summary
}

fn parse_docker_age_days(status_lower: &str) -> Option<u64> {
    let tokens: Vec<&str> = status_lower.split_whitespace().collect();
    for (idx, tok) in tokens.iter().enumerate() {
        let unit = tok.trim_end_matches([',', '.', ')']);
        let days_per_unit = match unit {
            "year" | "years" => 365,
            "month" | "months" => 30,
            "week" | "weeks" => 7,
            "day" | "days" => 1,
            "hour" | "hours" | "minute" | "minutes" | "second" | "seconds" => 0,
            _ => continue,
        };
        if idx == 0 {
            continue;
        }
        let qty_tok = tokens[idx - 1].trim_start_matches('(');
        let qty = if matches!(qty_tok, "a" | "an") {
            1
        } else if let Ok(n) = qty_tok.parse::<u64>() {
            n
        } else {
            continue;
        };
        return Some(qty.saturating_mul(days_per_unit));
    }
    None
}

fn parse_human_bytes(raw: &str) -> u64 {
    let token = raw.split_whitespace().next().unwrap_or("").trim();
    if token.is_empty() {
        return 0;
    }
    let split_idx = token
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(token.len());
    let num_str = &token[..split_idx];
    let unit = token[split_idx..].trim();
    let Ok(val) = num_str.parse::<f64>() else {
        return 0;
    };
    if !val.is_finite() || val <= 0.0 {
        return 0;
    }
    let mult: f64 = match unit {
        "" | "B" => 1.0,
        "kB" | "KB" => 1_000.0,
        "KiB" => 1024.0,
        "MB" => 1_000_000.0,
        "MiB" => 1024.0 * 1024.0,
        "GB" => 1_000_000_000.0,
        "GiB" => 1024.0 * 1024.0 * 1024.0,
        "TB" => 1_000_000_000_000.0,
        "TiB" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => 1.0,
    };
    (val * mult).round().max(0.0) as u64
}

fn summarize_names(names: &[String], max_show: usize) -> String {
    if names.len() <= max_show {
        names.join(", ")
    } else {
        let head = names[..max_show].join(", ");
        format!("{head} (+{} more)", names.len() - max_show)
    }
}

fn build_advisory_command(path: &Path, original_action: &CleanupAction) -> String {
    let quoted = shell_single_quote(&path.to_string_lossy());
    match original_action {
        CleanupAction::Truncate => format!("sudo truncate -s 0 {quoted}"),
        _ => format!("sudo rm -rf {quoted}"),
    }
}

fn shell_single_quote(s: &str) -> String {
    if s.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | ':' | '+'))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

fn make_candidate_id(rule_id: &str, path: &Path) -> String {
    let mut hasher = Sha256::new();
    hasher.update(rule_id.as_bytes());
    hasher.update(b":");
    hasher.update(path.to_string_lossy().as_bytes());
    let digest = hex::encode(hasher.finalize());
    format!("{rule_id}-{}", &digest[..8])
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

struct BuildDirSafety {
    is_verified_build: bool,
    tracked_in_git: bool,
    dirty_in_git: bool,
}

fn inspect_build_dir_safety(dir: &Path, name: &str) -> BuildDirSafety {
    let is_verified_build = has_positive_build_markers(dir, name);
    let (tracked_in_git, dirty_in_git) = check_ancestor_git_build_state(dir);
    BuildDirSafety {
        is_verified_build,
        tracked_in_git,
        dirty_in_git,
    }
}

fn has_positive_build_markers(dir: &Path, name: &str) -> bool {
    if name == ".build" {
        let has_swift_manifest = dir.parent().is_some_and(|p| {
            fs::symlink_metadata(p.join("Package.swift"))
                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
        });
        let has_swift_db = ["build.db", "debug.yaml"].iter().any(|marker| {
            fs::symlink_metadata(dir.join(marker))
                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
        });
        return has_swift_manifest || has_swift_db;
    }

    const BUILD_OUTPUT_MARKERS: &[&str] = &[
        "CMakeCache.txt",
        "build.ninja",
        ".ninja_log",
        "CMakeFiles",
        "intermediates",
        "outputs",
        "generated",
        "app/outputs",
        "dev-mac-debug",
        ".last_build_id",
    ];
    if BUILD_OUTPUT_MARKERS.iter().any(|marker| {
        fs::symlink_metadata(dir.join(marker)).is_ok_and(|m| !m.file_type().is_symlink())
    }) {
        return true;
    }

    const PARENT_PROJECT_MARKERS: &[&str] = &[
        "CMakeLists.txt",
        "build.gradle",
        "build.gradle.kts",
        "pubspec.yaml",
        "pyproject.toml",
        "setup.py",
        "package.json",
        "Makefile",
    ];
    dir.parent().is_some_and(|parent| {
        PARENT_PROJECT_MARKERS.iter().any(|marker| {
            fs::symlink_metadata(parent.join(marker))
                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
        })
    })
}

fn check_ancestor_git_build_state(dir: &Path) -> (bool, bool) {
    let Some(repo_root) = dir.ancestors().skip(1).find(|anc| {
        if matches!(
            anc.to_str(),
            Some("/" | "/Users" | "/private" | "/var" | "/tmp" | "/private/var" | "/private/tmp")
        ) {
            return false;
        }
        fs::symlink_metadata(anc.join(".git")).is_ok()
    }) else {
        return (false, false);
    };

    let Ok(rel_dir) = dir.strip_prefix(repo_root) else {
        return (false, false);
    };
    if rel_dir.as_os_str().is_empty() {
        return (false, false);
    }

    let tracked = run_cmd_stdout_in_dir_with_timeout(
        Some(repo_root),
        "git",
        &[
            OsStr::new("ls-files"),
            OsStr::new("--error-unmatch"),
            OsStr::new("--"),
            rel_dir.as_os_str(),
        ],
        CLI_CMD_TIMEOUT,
    )
    .is_some_and(|out| !out.trim().is_empty());

    let dirty = run_cmd_stdout_in_dir_with_timeout(
        Some(repo_root),
        "git",
        &[
            OsStr::new("status"),
            OsStr::new("--porcelain"),
            OsStr::new("--"),
            rel_dir.as_os_str(),
        ],
        CLI_CMD_TIMEOUT,
    )
    .is_some_and(|out| !out.trim().is_empty());

    (tracked, dirty)
}

fn path_in_scan_roots(path: &Path, roots: &[PathBuf]) -> bool {
    if roots.is_empty() {
        return true;
    }
    let norm_path = normalize_for_root_match(path);
    roots.iter().any(|root| {
        let norm_root = normalize_for_root_match(root);
        norm_path.starts_with(&norm_root) || norm_root.starts_with(&norm_path)
    })
}

fn path_within_any_root(path: &Path, roots: &[PathBuf]) -> bool {
    if roots.is_empty() {
        return true;
    }
    let norm_path = normalize_for_root_match(path);
    roots.iter().any(|root| {
        let norm_root = normalize_for_root_match(root);
        norm_path.starts_with(&norm_root)
    })
}

fn run_cmd_stdout(program: &str, args: &[&str]) -> Option<String> {
    let os_args: Vec<&OsStr> = args.iter().map(|s| OsStr::new(*s)).collect();
    run_cmd_stdout_in_dir_with_timeout(None, program, &os_args, CLI_CMD_TIMEOUT)
}

fn run_cmd_stdout_in_dir_with_timeout(
    current_dir: Option<&Path>,
    program: &str,
    args: &[&OsStr],
    timeout: Duration,
) -> Option<String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Some(dir) = current_dir {
        cmd.current_dir(dir);
    }

    let mut child = cmd.spawn().ok()?;
    let mut stdout_pipe = child.stdout.take()?;
    let reader_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout_pipe.read_to_end(&mut buf);
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };

    let stdout_bytes = reader_handle.join().ok()?;
    let status = status?;
    if !status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&stdout_bytes).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_human_bytes_and_docker_ages() {
        assert_eq!(parse_human_bytes("0B"), 0);
        assert_eq!(parse_human_bytes("12.07GB (52%)"), 12_070_000_000);
        assert_eq!(parse_human_bytes("800MiB"), 800 * 1024 * 1024);

        assert_eq!(parse_docker_age_days("exited (0) 5 weeks ago"), Some(35));
        assert_eq!(parse_docker_age_days("exited (0) 7 days ago"), Some(7));
        assert_eq!(parse_docker_age_days("exited (0) 3 days ago"), Some(3));
        assert_eq!(parse_docker_age_days("exited (0) a week ago"), Some(7));
        assert_eq!(parse_docker_age_days("exited (0) 2 hours ago"), Some(0));
    }

    #[test]
    fn identifies_only_standard_cargo_subdirs() {
        assert!(is_standard_cargo_subdir("debug"));
        assert!(is_standard_cargo_subdir("release"));
        assert!(is_standard_cargo_subdir("incremental"));
        assert!(is_standard_cargo_subdir("tmp"));
        assert!(is_standard_cargo_subdir("aarch64-apple-darwin"));
        assert!(is_standard_cargo_subdir("x86_64-unknown-linux-gnu"));
        assert!(is_standard_cargo_subdir("wasm32-unknown-unknown"));
        assert!(is_standard_cargo_subdir("universal-apple-darwin"));
        assert!(!is_standard_cargo_subdir("dist"));
        assert!(!is_standard_cargo_subdir("ffmpeg-macos-lgpl"));
        assert!(!is_standard_cargo_subdir("test-fixtures"));
    }

    #[test]
    fn skips_dataless_oversized_logs_while_keeping_local_sparse_logs() {
        assert!(is_dataless_flags(0x4000_0000));
        assert!(!is_dataless_flags(0));

        let big = 600 * 1024 * 1024;
        assert_eq!(estimate_oversized_log_bytes(big, 0, true), None);
        assert_eq!(
            estimate_oversized_log_bytes(big, 0, false),
            Some((big, true))
        );
        assert_eq!(
            estimate_oversized_log_bytes(big, big / 512, false),
            Some((big, false))
        );
        assert_eq!(
            estimate_oversized_log_bytes(OVERSIZED_LOG_BYTES, 1_024_000, false),
            None
        );
    }

    #[test]
    fn command_timeout_kills_wedged_process_and_returns_none() {
        let start = Instant::now();
        let res = run_cmd_stdout_in_dir_with_timeout(
            None,
            "sh",
            &[OsStr::new("-c"), OsStr::new("sleep 5")],
            Duration::from_millis(120),
        );
        assert!(res.is_none());
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn intel_brew_prefix_guard_respects_cpu_arch_and_opt_homebrew() {
        let usr_local = Path::new("/usr/local");
        // Intel x86_64 Mac without /opt/homebrew -> /usr/local/Cellar is primary active brew (do NOT flag)
        assert!(!should_flag_intel_brew_prefix(usr_local, false, false));
        // Apple Silicon Mac -> /usr/local/Cellar is legacy Rosetta brew (flag)
        assert!(should_flag_intel_brew_prefix(usr_local, true, false));
        // Coexisting /opt/homebrew -> /usr/local/Cellar is legacy (flag)
        assert!(should_flag_intel_brew_prefix(usr_local, false, true));
        // Simulated test prefix -> always allowed
        assert!(should_flag_intel_brew_prefix(
            Path::new("/tmp/test/usr/local"),
            false,
            false
        ));
    }

    #[test]
    fn managed_runtime_and_extension_paths_are_excluded_from_build_rules() {
        assert!(is_managed_runtime_or_extension_path(Path::new(
            "/Users/alice/.vscode/extensions/foo/node_modules"
        )));
        assert!(is_managed_runtime_or_extension_path(Path::new(
            "/Users/alice/.cursor/extensions/bar/dist"
        )));
        assert!(is_managed_runtime_or_extension_path(Path::new(
            "/usr/local/lib/node_modules"
        )));
        assert!(is_managed_runtime_or_extension_path(Path::new(
            "/Users/alice/Library/Containers/com.tencent.WeWorkMac/Data/WXDrive/dist"
        )));
        assert!(!is_managed_runtime_or_extension_path(Path::new(
            "/Users/alice/workdir/myapp/node_modules"
        )));
        assert!(!is_managed_runtime_or_extension_path(Path::new(
            "/Users/alice/workdir/myapp/dist"
        )));
    }
}
