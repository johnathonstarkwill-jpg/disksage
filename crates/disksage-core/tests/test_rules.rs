use disksage_core::models::{CleanupAction, DirSummary, RiskTier, ScanReport};
use disksage_core::rules::{
    evaluate_rules, inspect_rust_target_surgical, parse_docker_candidates, RuleContext,
};
use std::fs::OpenOptions;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;
use std::process::Command;
use tempfile::TempDir;

#[test]
fn rust_target_surgical_cleans_only_standard_cargo_subdirs_and_preserves_custom() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().join("CollieCut/target");
    std::fs::create_dir_all(target.join("debug")).unwrap();
    std::fs::create_dir_all(target.join("release")).unwrap();
    std::fs::create_dir_all(target.join("incremental")).unwrap();
    std::fs::create_dir_all(target.join("tmp")).unwrap();
    std::fs::create_dir_all(target.join("aarch64-apple-darwin")).unwrap();
    std::fs::create_dir_all(target.join("x86_64-unknown-linux-gnu")).unwrap();
    std::fs::create_dir_all(target.join("wasm32-unknown-unknown")).unwrap();
    std::fs::create_dir_all(target.join("universal-apple-darwin")).unwrap();
    std::fs::create_dir_all(target.join("dist")).unwrap();
    std::fs::create_dir_all(target.join("ffmpeg-macos-lgpl")).unwrap();
    std::fs::create_dir_all(target.join("test-fixtures")).unwrap();
    std::fs::write(target.join("debug/bin.o"), vec![0u8; 64 * 1024]).unwrap();
    std::fs::write(target.join("dist/app.dmg"), vec![0u8; 64 * 1024]).unwrap();
    std::fs::write(target.join("ffmpeg-macos-lgpl/lib.a"), vec![0u8; 64 * 1024]).unwrap();
    std::fs::write(
        target.join("test-fixtures/sample.bin"),
        vec![0u8; 16 * 1024],
    )
    .unwrap();

    // >7 days old -> Tier 1
    let far_future = chrono::Utc::now().timestamp() + 30 * 86400;
    let items = inspect_rust_target_surgical(&target, far_future);
    let names: Vec<_> = items
        .iter()
        .map(|i| i.path.file_name().unwrap().to_string_lossy().to_string())
        .collect();
    for expected in [
        "debug",
        "release",
        "incremental",
        "tmp",
        "aarch64-apple-darwin",
        "x86_64-unknown-linux-gnu",
        "wasm32-unknown-unknown",
        "universal-apple-darwin",
    ] {
        assert!(names.contains(&expected.to_string()), "missing {expected}");
    }
    assert!(!names.contains(&"dist".to_string()));
    assert!(!names.contains(&"ffmpeg-macos-lgpl".to_string()));
    assert!(!names.contains(&"test-fixtures".to_string()));
    assert!(items.iter().all(|i| i.tier == RiskTier::Tier1Safe));
    assert!(items.iter().all(|i| !i.safety.recent_active));

    // Recent (<7 days) -> Tier 2 + recent_active
    let now_ts = chrono::Utc::now().timestamp();
    let recent_items = inspect_rust_target_surgical(&target, now_ts);
    assert_eq!(recent_items.len(), items.len());
    assert!(recent_items.iter().all(|i| i.tier == RiskTier::Tier2Review));
    assert!(recent_items.iter().all(|i| i.safety.recent_active));
}

#[test]
fn recent_build_dir_is_tier2_and_running_cursor_snapshots_is_tier3() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let cursor_snap = home.join("Library/Application Support/Cursor/snapshots");
    std::fs::create_dir_all(&cursor_snap).unwrap();
    std::fs::write(cursor_snap.join("snap.bin"), vec![1u8; 1024 * 1024]).unwrap();

    let notion_part = home.join("Library/Application Support/Notion/Partitions");
    std::fs::create_dir_all(&notion_part).unwrap();
    std::fs::write(notion_part.join("cache.bin"), vec![1u8; 512 * 1024]).unwrap();

    let uv_cache = home.join(".cache/uv");
    std::fs::create_dir_all(&uv_cache).unwrap();
    std::fs::write(uv_cache.join("pkg.whl"), vec![1u8; 1024 * 1024]).unwrap();

    let recent_build = home.join("proj/build");
    std::fs::create_dir_all(&recent_build).unwrap();
    std::fs::write(recent_build.join("out.o"), vec![2u8; 64 * 1024]).unwrap();

    let ctx = RuleContext {
        home: home.to_path_buf(),
        now_ts: chrono::Utc::now().timestamp(),
        running_processes: vec!["/Applications/Cursor.app/Contents/MacOS/Cursor".into()],
        docker_df_output: None,
        docker_ps_output: None,
        docker_raw_path: None,
    };
    let mut scan = ScanReport::empty_for_test("s1".into(), home);
    scan.top_dirs.push(DirSummary {
        path: recent_build.clone(),
        physical_bytes: 64 * 1024,
        logical_bytes: 64 * 1024,
        file_count: 1,
        last_modified_ts: ctx.now_ts,
        sparse: false,
        children: vec![],
    });
    let items = evaluate_rules(&scan, &ctx);

    let cursor_item = items.iter().find(|i| i.path == cursor_snap).unwrap();
    assert_eq!(cursor_item.tier, RiskTier::Tier3Protected);
    assert!(cursor_item.safety.running_conflict);
    assert!(cursor_item.safety.running_process.is_some());

    let notion_item = items.iter().find(|i| i.path == notion_part).unwrap();
    assert_eq!(notion_item.tier, RiskTier::Tier2Review);
    assert!(!notion_item.safety.running_conflict);

    let uv_item = items.iter().find(|i| i.path == uv_cache).unwrap();
    assert_eq!(uv_item.tier, RiskTier::Tier1Safe);
    assert!(uv_item.safety.apfs_clone_caveat);

    let build_item = items.iter().find(|i| i.path == recent_build).unwrap();
    assert_eq!(build_item.tier, RiskTier::Tier2Review);
    assert!(build_item.safety.recent_active);
}

#[test]
fn docker_parser_splits_tier1_dangling_and_tier2_restarting_and_volumes() {
    let df = "TYPE\tTOTAL\tACTIVE\tSIZE\tRECLAIMABLE\nImages\t65\t30\t22.9GB\t12.07GB (52%)\nContainers\t110\t34\t4.04GB\t3.11GB (77%)\nLocal Volumes\t272\t13\t26.42GB\t22.76GB (86%)\nBuild Cache\t0\t0\t0B\t0B";
    let ps = "aaa\tExited (0) 5 weeks ago\told-job\nbbb\tRestarting (1) 12 seconds ago\tsupermq-ws\nccc\tUp 2 days\tactive-pg";
    let items = parse_docker_candidates(df, ps, 55 * 1024 * 1024 * 1024);
    assert!(items.iter().any(|i| {
        i.tier == RiskTier::Tier1Safe && matches!(i.action, CleanupAction::DockerPrune { .. })
    }));
    assert!(items
        .iter()
        .any(|i| i.tier == RiskTier::Tier2Review && i.reason.contains("Restarting")));
    assert!(items
        .iter()
        .any(|i| i.tier == RiskTier::Tier2Review && i.title.contains("Volume")));
    assert!(!items.iter().any(|i| i.reason.contains("active-pg")));

    // Verify space-aligned `docker system df` format also parses cleanly
    let df_spaces = "\
TYPE            TOTAL     ACTIVE    SIZE      RECLAIMABLE
Images          10        4         5.0GB     2.5GB (50%)
Containers      4         1         200MB     150MB (75%)
Local Volumes   8         2         1.2GiB    800MiB (66%)
Build Cache     3         0         600MB     600MB (100%)";
    let space_items = parse_docker_candidates(df_spaces, ps, 0);
    assert!(space_items.iter().any(|i| i.tier == RiskTier::Tier1Safe));
    assert!(space_items
        .iter()
        .any(|i| i.tier == RiskTier::Tier2Review && i.title.contains("Volume")));
}

#[test]
fn git_dirty_repo_is_never_tier1_and_clean_repo_is_not_flagged_dirty() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let dirty_repo = home.join("work/agent-copies");
    let clean_repo = home.join("work/clean-repo");
    std::fs::create_dir_all(&dirty_repo).unwrap();
    std::fs::create_dir_all(&clean_repo).unwrap();

    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&dirty_repo)
        .status()
        .unwrap();
    std::fs::write(dirty_repo.join("uncommitted.txt"), "wip").unwrap();

    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&clean_repo)
        .status()
        .unwrap();

    let now_ts = chrono::Utc::now().timestamp();
    let mut scan = ScanReport::empty_for_test("s-git".into(), home);
    scan.top_dirs.push(DirSummary {
        path: dirty_repo.clone(),
        physical_bytes: 2 * 1024 * 1024 * 1024,
        logical_bytes: 2 * 1024 * 1024 * 1024,
        file_count: 10,
        last_modified_ts: now_ts - 30 * 86400,
        sparse: false,
        children: vec![],
    });
    scan.top_dirs.push(DirSummary {
        path: clean_repo.clone(),
        physical_bytes: 1024 * 1024,
        logical_bytes: 1024 * 1024,
        file_count: 2,
        last_modified_ts: now_ts - 30 * 86400,
        sparse: false,
        children: vec![],
    });

    let ctx = RuleContext {
        home: home.to_path_buf(),
        now_ts,
        running_processes: vec![],
        docker_df_output: None,
        docker_ps_output: None,
        docker_raw_path: None,
    };
    let items = evaluate_rules(&scan, &ctx);

    let dirty_item = items
        .iter()
        .find(|i| i.path == dirty_repo)
        .expect("dirty repo must produce a review candidate");
    assert!(dirty_item.safety.git_dirty);
    assert_ne!(dirty_item.tier, RiskTier::Tier1Safe);
    assert_eq!(dirty_item.tier, RiskTier::Tier2Review);
    assert_eq!(dirty_item.action, CleanupAction::Trash);

    assert!(!items.iter().any(|i| i.path == clean_repo));
}

#[test]
fn non_writable_path_becomes_tier3_advisory_only() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let readonly_cache = home.join("Library/Caches/pip");
    std::fs::create_dir_all(&readonly_cache).unwrap();
    std::fs::write(readonly_cache.join("wheel.bin"), vec![1u8; 4096]).unwrap();

    let readonly_log_dir = home.join("Library/Logs");
    std::fs::create_dir_all(&readonly_log_dir).unwrap();
    let readonly_log = readonly_log_dir.join("system.log");
    let f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&readonly_log)
        .unwrap();
    f.set_len(520 * 1024 * 1024).unwrap();
    drop(f);

    std::fs::set_permissions(&readonly_cache, std::fs::Permissions::from_mode(0o555)).unwrap();
    std::fs::set_permissions(&readonly_log, std::fs::Permissions::from_mode(0o444)).unwrap();

    let ctx = RuleContext {
        home: home.to_path_buf(),
        now_ts: chrono::Utc::now().timestamp(),
        running_processes: vec![],
        docker_df_output: None,
        docker_ps_output: None,
        docker_raw_path: None,
    };
    let scan = ScanReport::empty_for_test("s-ro".into(), home);
    let items = evaluate_rules(&scan, &ctx);

    // Restore permissions immediately so TempDir cleanup succeeds
    std::fs::set_permissions(&readonly_cache, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&readonly_log, std::fs::Permissions::from_mode(0o644)).unwrap();

    let cache_item = items.iter().find(|i| i.path == readonly_cache).unwrap();
    assert_eq!(cache_item.tier, RiskTier::Tier3Protected);
    assert!(cache_item.safety.advisory_only);
    match &cache_item.action {
        CleanupAction::AdvisoryOnly { suggested_command } => {
            assert!(!suggested_command.is_empty());
        }
        other => panic!("expected AdvisoryOnly, got {other:?}"),
    }

    let log_item = items.iter().find(|i| i.path == readonly_log).unwrap();
    assert_eq!(log_item.tier, RiskTier::Tier3Protected);
    assert!(log_item.safety.advisory_only);
    assert!(matches!(
        log_item.action,
        CleanupAction::AdvisoryOnly { .. }
    ));
}

#[test]
fn conda_envs_preserve_base_and_protected_toolchain_files_are_never_targeted() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();

    let conda_pkgs = home.join("miniconda3/pkgs");
    let conda_base = home.join("miniconda3/envs/base");
    let conda_exp = home.join("miniconda3/envs/old-exp");
    std::fs::create_dir_all(&conda_pkgs).unwrap();
    std::fs::create_dir_all(&conda_base).unwrap();
    std::fs::create_dir_all(&conda_exp).unwrap();
    std::fs::write(conda_pkgs.join("pkg.tar.bz2"), vec![0u8; 4096]).unwrap();
    std::fs::write(conda_base.join("python"), vec![0u8; 4096]).unwrap();
    std::fs::write(conda_exp.join("python"), vec![0u8; 4096]).unwrap();

    let cargo_bin = home.join(".cargo/bin");
    let cargo_cache = home.join(".cargo/registry/cache");
    let cargo_src = home.join(".cargo/registry/src");
    std::fs::create_dir_all(&cargo_bin).unwrap();
    std::fs::create_dir_all(&cargo_cache).unwrap();
    std::fs::create_dir_all(&cargo_src).unwrap();
    std::fs::write(cargo_bin.join("disksage"), vec![0u8; 4096]).unwrap();
    std::fs::write(cargo_cache.join("serde.crate"), vec![0u8; 4096]).unwrap();
    std::fs::write(cargo_src.join("serde.rs"), "pub fn x(){}").unwrap();

    let m2_repo = home.join(".m2/repository");
    let m2_settings = home.join(".m2/settings.xml");
    std::fs::create_dir_all(&m2_repo).unwrap();
    std::fs::write(m2_repo.join("demo.jar"), vec![1u8; 4096]).unwrap();
    std::fs::write(&m2_settings, "<settings/>").unwrap();

    let gradle_caches = home.join(".gradle/caches");
    let gradle_props = home.join(".gradle/gradle.properties");
    std::fs::create_dir_all(&gradle_caches).unwrap();
    std::fs::write(gradle_caches.join("cache.bin"), vec![1u8; 4096]).unwrap();
    std::fs::write(&gradle_props, "org.gradle.daemon=true").unwrap();

    let ctx = RuleContext {
        home: home.to_path_buf(),
        now_ts: chrono::Utc::now().timestamp(),
        running_processes: vec![],
        docker_df_output: None,
        docker_ps_output: None,
        docker_raw_path: None,
    };
    let scan = ScanReport::empty_for_test("s-conda".into(), home);
    let items = evaluate_rules(&scan, &ctx);

    let pkgs_item = items.iter().find(|i| i.path == conda_pkgs).unwrap();
    assert_eq!(pkgs_item.tier, RiskTier::Tier1Safe);
    assert!(pkgs_item.safety.apfs_clone_caveat);

    let exp_item = items.iter().find(|i| i.path == conda_exp).unwrap();
    assert_eq!(exp_item.tier, RiskTier::Tier2Review);
    assert!(exp_item.safety.apfs_clone_caveat);

    assert!(!items.iter().any(|i| i.path == conda_base));
    assert!(!items.iter().any(|i| i.path == home.join("miniconda3")));
    assert!(!items.iter().any(|i| i.path.starts_with(&cargo_bin)));
    assert!(items
        .iter()
        .any(|i| i.path == cargo_cache && i.tier == RiskTier::Tier1Safe));
    assert!(items
        .iter()
        .any(|i| i.path == cargo_src && i.tier == RiskTier::Tier1Safe));
    assert!(!items.iter().any(|i| i.path == m2_settings));
    assert!(items
        .iter()
        .any(|i| i.path == m2_repo && i.tier == RiskTier::Tier1Safe));
    assert!(!items.iter().any(|i| i.path == gradle_props));
    assert!(items
        .iter()
        .any(|i| i.path == gradle_caches && i.tier == RiskTier::Tier1Safe));
}

#[test]
fn oversized_log_over_500mib_uses_truncate_and_smaller_log_is_ignored() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let logs_dir = home.join("Library/Logs");
    std::fs::create_dir_all(&logs_dir).unwrap();

    let big_log = logs_dir.join("huge.log");
    let f_big = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&big_log)
        .unwrap();
    f_big.set_len(501 * 1024 * 1024).unwrap();

    let small_log = logs_dir.join("normal.log");
    let f_small = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&small_log)
        .unwrap();
    f_small.set_len(499 * 1024 * 1024).unwrap();

    let ctx = RuleContext {
        home: home.to_path_buf(),
        now_ts: chrono::Utc::now().timestamp(),
        running_processes: vec![],
        docker_df_output: None,
        docker_ps_output: None,
        docker_raw_path: None,
    };
    let scan = ScanReport::empty_for_test("s-log".into(), home);
    let items = evaluate_rules(&scan, &ctx);

    let big_item = items.iter().find(|i| i.path == big_log).unwrap();
    assert_eq!(big_item.tier, RiskTier::Tier1Safe);
    assert_eq!(big_item.action, CleanupAction::Truncate);
    assert!(!items.iter().any(|i| i.path == small_log));
}

#[test]
fn covers_tier1_caches_tier2_envs_hf_android_intel_brew_and_live_system() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();

    // Tier 1 caches & updaters
    let go_build = home.join("Library/Caches/go-build");
    let go_mod = home.join("workdir/go/pkg/mod");
    let npm_cache = home.join(".npm/_cacache");
    let npm_npx = home.join(".npm/_npx");
    let pnpm_v3 = home.join("Library/pnpm/store/v3");
    let pnpm_v10 = home.join("Library/pnpm/store/v10");
    let brew_cache = home.join("Library/Caches/Homebrew");
    let playwright = home.join("Library/Caches/ms-playwright");
    let lark_upd = home.join("Library/Application Support/LarkShell/update");
    let notion_upd = home.join("Library/Caches/notion-updater");
    let android_dl = home.join("Library/Android/sdk/.downloadIntermediates");

    for dir in [
        &go_build,
        &go_mod,
        &npm_cache,
        &npm_npx,
        &pnpm_v3,
        &pnpm_v10,
        &brew_cache,
        &playwright,
        &lark_upd,
        &notion_upd,
        &android_dl,
    ] {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("item.bin"), vec![1u8; 4096]).unwrap();
    }

    // Tier 2 project envs, HF models, Android SDK, and simulated Intel Homebrew
    let venv = home.join("proj/.venv");
    let node_mods = home.join("proj/node_modules");
    let proj_dist = home.join("proj/dist");
    let target_dist = home.join("rustproj/target/dist");
    let hf_model = home.join(".cache/huggingface/hub/models--qwen--demo");
    let android_sys = home.join("Library/Android/sdk/system-images");
    let android_ndk = home.join("Library/Android/sdk/ndk");
    for dir in [
        &venv,
        &node_mods,
        &proj_dist,
        &target_dist,
        &hf_model,
        &android_sys,
        &android_ndk,
    ] {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("data.bin"), vec![2u8; 4096]).unwrap();
    }

    // Simulated Intel Homebrew prefix in scan.roots (must NOT touch non-brew entries)
    let fake_usr_local = home.join("usr/local");
    let cellar = fake_usr_local.join("Cellar");
    let local_bin = fake_usr_local.join("bin");
    let local_go = fake_usr_local.join("go");
    std::fs::create_dir_all(cellar.join("wget/bin")).unwrap();
    std::fs::create_dir_all(&local_bin).unwrap();
    std::fs::create_dir_all(&local_go).unwrap();
    std::fs::write(cellar.join("wget/bin/wget"), "x86").unwrap();
    symlink("../Cellar/wget/bin/wget", local_bin.join("wget")).unwrap();
    std::fs::write(local_bin.join("docker"), "non-brew").unwrap();
    std::fs::write(local_bin.join("code"), "non-brew").unwrap();
    std::fs::write(local_bin.join("cmake"), "non-brew").unwrap();

    let mut scan = ScanReport::empty_for_test("s-all".into(), home);
    scan.roots.push(fake_usr_local.clone());
    for p in [&venv, &node_mods, &proj_dist, &target_dist] {
        scan.top_dirs.push(DirSummary {
            path: p.clone(),
            physical_bytes: 4096,
            logical_bytes: 4096,
            file_count: 1,
            last_modified_ts: chrono::Utc::now().timestamp(),
            sparse: false,
            children: vec![],
        });
    }

    let ctx = RuleContext {
        home: home.to_path_buf(),
        now_ts: chrono::Utc::now().timestamp(),
        running_processes: vec![],
        docker_df_output: Some("TYPE\tTOTAL\tACTIVE\tSIZE\tRECLAIMABLE\nImages\t4\t1\t2GB\t1GB (50%)\nContainers\t2\t0\t100MB\t100MB (100%)\nLocal Volumes\t1\t0\t500MB\t500MB (100%)\nBuild Cache\t1\t0\t200MB\t200MB (100%)".into()),
        docker_ps_output: Some("c1\tExited (0) 14 days ago\tstale".into()),
        docker_raw_path: None,
    };
    let items = evaluate_rules(&scan, &ctx);

    for t1 in [
        &go_build,
        &go_mod,
        &npm_cache,
        &npm_npx,
        &pnpm_v3,
        &brew_cache,
        &playwright,
        &lark_upd,
        &notion_upd,
        &android_dl,
    ] {
        assert!(
            items
                .iter()
                .any(|i| &i.path == t1 && i.tier == RiskTier::Tier1Safe),
            "expected Tier1Safe for {}",
            t1.display()
        );
    }

    assert!(items.iter().any(|i| {
        i.tier == RiskTier::Tier1Safe
            && matches!(&i.action, CleanupAction::CliCommand { program, .. } if program == "pnpm")
            && i.safety.apfs_clone_caveat
    }));

    for t2 in [
        &venv,
        &node_mods,
        &proj_dist,
        &hf_model,
        &android_sys,
        &android_ndk,
    ] {
        assert!(
            items
                .iter()
                .any(|i| &i.path == t2 && i.tier == RiskTier::Tier2Review),
            "expected Tier2Review for {}",
            t2.display()
        );
    }

    // target/dist MUST NEVER be targeted!
    assert!(!items.iter().any(|i| i.path == target_dist));

    // Intel Homebrew Cellar -> SurgicalIntelBrew (Tier2Review), never bin/docker or go
    let brew_item = items.iter().find(|i| i.path == cellar).unwrap();
    assert_eq!(brew_item.tier, RiskTier::Tier2Review);
    assert!(matches!(
        &brew_item.action,
        CleanupAction::SurgicalIntelBrew { cellar_path, bin_dirs }
        if *cellar_path == cellar && bin_dirs.contains(&local_bin)
    ));
    assert!(!items
        .iter()
        .any(|i| i.path == local_bin || i.path == local_go));

    // Docker candidates included via evaluate_rules
    assert!(items
        .iter()
        .any(|i| i.tier == RiskTier::Tier1Safe
            && matches!(i.action, CleanupAction::DockerPrune { .. })));

    // live_system works cleanly without panicking in sandbox
    let live_ctx = RuleContext::live_system(PathBuf::from(home));
    assert_eq!(live_ctx.home, home);
}

#[test]
fn running_binary_in_target_debug_is_tier3_and_symlinks_to_protected_dirs_are_skipped() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();

    // Create a symlinked ~/.cache/uv -> ~/.ssh and a symlinked target/debug -> ~/.ssh
    let ssh = home.join(".ssh");
    let cache_dir = home.join(".cache");
    let target_dir = home.join("app/target");
    std::fs::create_dir_all(&ssh).unwrap();
    std::fs::create_dir_all(&cache_dir).unwrap();
    std::fs::create_dir_all(&target_dir).unwrap();
    std::fs::write(ssh.join("id_ed25519"), "secret").unwrap();
    symlink(&ssh, cache_dir.join("uv")).unwrap();
    symlink(&ssh, target_dir.join("debug")).unwrap();

    // Create a real target/release with an active running binary inside it
    let release_dir = target_dir.join("release");
    std::fs::create_dir_all(&release_dir).unwrap();
    let running_bin = release_dir.join("worker");
    std::fs::write(&running_bin, "bin").unwrap();

    let ctx = RuleContext {
        home: home.to_path_buf(),
        now_ts: chrono::Utc::now().timestamp() + 30 * 86400, // >7d old, would be Tier 1 if not running
        running_processes: vec![running_bin.to_string_lossy().into_owned()],
        docker_df_output: None,
        docker_ps_output: None,
        docker_raw_path: None,
    };
    let mut scan = ScanReport::empty_for_test("s-sym".into(), home);
    scan.top_dirs.push(DirSummary {
        path: target_dir.clone(),
        physical_bytes: 4096,
        logical_bytes: 4096,
        file_count: 1,
        last_modified_ts: chrono::Utc::now().timestamp(),
        sparse: false,
        children: vec![],
    });

    let items = evaluate_rules(&scan, &ctx);
    assert!(!items.iter().any(|i| i.path == cache_dir.join("uv")));
    assert!(!items.iter().any(|i| i.path == target_dir.join("debug")));
    assert!(!items.iter().any(|i| i.path.starts_with(&ssh)));

    let rel_item = items.iter().find(|i| i.path == release_dir).unwrap();
    assert_eq!(rel_item.tier, RiskTier::Tier3Protected);
    assert!(rel_item.safety.running_conflict);
}

#[test]
fn subpath_scan_ignores_out_of_scope_home_caches_and_logs() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();

    let uv_cache = home.join(".cache/uv");
    let pnpm_v10 = home.join("Library/pnpm/store/v10");
    let conda_pkgs = home.join("miniconda3/pkgs");
    let conda_env = home.join("miniconda3/envs/exp1");
    let hf_model = home.join(".cache/huggingface/hub/models--demo");
    let other_nm = home.join("workdir/other_proj/node_modules");
    let logs_dir = home.join("Library/Logs");
    let collie_target_debug = home.join("workdir/CollieCut/target/debug");

    for dir in [
        &uv_cache,
        &pnpm_v10,
        &conda_pkgs,
        &conda_env,
        &hf_model,
        &other_nm,
        &logs_dir,
        &collie_target_debug,
    ] {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("data.bin"), vec![1u8; 4096]).unwrap();
    }

    for log_path in [home.join("home_huge.log"), logs_dir.join("app.log")] {
        let f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&log_path)
            .unwrap();
        f.set_len(520 * 1024 * 1024).unwrap();
    }

    let collie_root = home.join("workdir/CollieCut");
    // Use canonicalized root to also verify /var <-> /private/var alias matching on macOS
    let canon_collie_root = std::fs::canonicalize(&collie_root).unwrap();
    let scan = ScanReport::empty_for_test("s-sub".into(), &canon_collie_root);

    let ctx = RuleContext {
        home: home.to_path_buf(),
        now_ts: chrono::Utc::now().timestamp() + 30 * 86400,
        running_processes: vec![],
        docker_df_output: None,
        docker_ps_output: None,
        docker_raw_path: None,
    };
    let items = evaluate_rules(&scan, &ctx);

    let expected_debug = canon_collie_root.join("target/debug");
    assert!(
        items
            .iter()
            .any(|i| i.path == expected_debug && i.tier == RiskTier::Tier1Safe),
        "in-scope CollieCut/target/debug must be discovered"
    );
    for out_of_scope in [
        uv_cache.clone(),
        home.join("Library/pnpm/store"),
        conda_pkgs,
        conda_env,
        hf_model,
        other_nm,
        home.join("home_huge.log"),
        logs_dir.join("app.log"),
    ] {
        assert!(
            !items.iter().any(|i| i.path == out_of_scope),
            "out-of-scope path must NOT be emitted on subpath scan: {}",
            out_of_scope.display()
        );
    }

    // Also verify /var vs /private/var alias matching works when scan.roots targets a canonicalized home cache
    let canon_uv = std::fs::canonicalize(&uv_cache).unwrap();
    let uv_scan = ScanReport::empty_for_test("s-uv-alias".into(), &canon_uv);
    let uv_only_items = evaluate_rules(&uv_scan, &ctx);
    assert!(
        uv_only_items.iter().any(|i| i.path == uv_cache),
        "canonicalized scan.roots targeting ~/.cache/uv must still match ctx.home ~/.cache/uv"
    );
}

#[test]
fn subpath_scan_inside_cache_or_env_does_not_emit_parent_candidate() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();

    let uv_wheels = home.join(".cache/uv/wheels");
    let conda_pkgs_sub = home.join("miniconda3/pkgs/sub");
    let conda_env_sub = home.join("miniconda3/envs/exp1/lib");
    let pnpm_v3_sub = home.join("Library/pnpm/store/v3/files");
    let pnpm_v10 = home.join("Library/pnpm/store/v10");
    let hf_blobs = home.join(".cache/huggingface/hub/models--demo/blobs");

    for dir in [
        &uv_wheels,
        &conda_pkgs_sub,
        &conda_env_sub,
        &pnpm_v3_sub,
        &pnpm_v10,
        &hf_blobs,
    ] {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("data.bin"), vec![1u8; 4096]).unwrap();
    }

    let ctx = RuleContext {
        home: home.to_path_buf(),
        now_ts: chrono::Utc::now().timestamp() + 30 * 86400,
        running_processes: vec![],
        docker_df_output: None,
        docker_ps_output: None,
        docker_raw_path: None,
    };

    let uv_sub_scan = ScanReport::empty_for_test("s-uv-sub".into(), &uv_wheels);
    let uv_items = evaluate_rules(&uv_sub_scan, &ctx);
    assert!(
        !uv_items.iter().any(|i| i.path == home.join(".cache/uv")),
        "scan rooted at ~/.cache/uv/wheels must NOT emit parent ~/.cache/uv"
    );

    let conda_pkg_scan = ScanReport::empty_for_test("s-conda-pkg-sub".into(), &conda_pkgs_sub);
    assert!(!evaluate_rules(&conda_pkg_scan, &ctx)
        .iter()
        .any(|i| i.path == home.join("miniconda3/pkgs")));

    let conda_env_scan = ScanReport::empty_for_test("s-conda-env-sub".into(), &conda_env_sub);
    assert!(!evaluate_rules(&conda_env_scan, &ctx)
        .iter()
        .any(|i| i.path == home.join("miniconda3/envs/exp1")));

    let pnpm_scan = ScanReport::empty_for_test("s-pnpm-sub".into(), &pnpm_v10);
    let pnpm_items = evaluate_rules(&pnpm_scan, &ctx);
    assert!(!pnpm_items
        .iter()
        .any(|i| i.path == home.join("Library/pnpm/store")
            || i.path == home.join("Library/pnpm/store/v3")));

    let hf_scan = ScanReport::empty_for_test("s-hf-sub".into(), &hf_blobs);
    assert!(!evaluate_rules(&hf_scan, &ctx)
        .iter()
        .any(|i| i.path == home.join(".cache/huggingface/hub/models--demo")));
}

#[test]
fn covered_target_subtrees_do_not_emit_immediate_oversized_log_truncate() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();

    let target = home.join("workdir/CollieCut/target");
    let target_debug = target.join("debug");
    let target_dist = target.join("dist");
    let conda_pkgs_sub = home.join("miniconda3/pkgs/sub");

    for dir in [&target_debug, &target_dist, &conda_pkgs_sub] {
        std::fs::create_dir_all(dir).unwrap();
    }

    let debug_log = target_debug.join("huge_debug.log");
    let dist_log = target_dist.join("huge_dist.log");
    let pkg_log = conda_pkgs_sub.join("huge_pkg.log");
    for log_path in [&debug_log, &dist_log, &pkg_log] {
        let f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(log_path)
            .unwrap();
        f.set_len(520 * 1024 * 1024).unwrap();
    }

    let now_ts = chrono::Utc::now().timestamp();
    let mut scan = ScanReport::empty_for_test("s-cov".into(), home);
    for dir in [&target, &target_debug, &target_dist, &conda_pkgs_sub] {
        scan.top_dirs.push(DirSummary {
            path: dir.clone(),
            physical_bytes: 520 * 1024 * 1024,
            logical_bytes: 520 * 1024 * 1024,
            file_count: 1,
            last_modified_ts: now_ts,
            sparse: false,
            children: vec![],
        });
    }

    let ctx = RuleContext {
        home: home.to_path_buf(),
        now_ts,
        running_processes: vec![],
        docker_df_output: None,
        docker_ps_output: None,
        docker_raw_path: None,
    };
    let items = evaluate_rules(&scan, &ctx);

    assert!(items.iter().any(|i| i.path == target_debug));
    assert!(items.iter().any(|i| i.path == home.join("miniconda3/pkgs")));
    assert!(
        !items.iter().any(|i| i.path == debug_log),
        "covered target/debug must not also emit Truncate log candidate"
    );
    assert!(
        !items.iter().any(|i| i.path == dist_log),
        "custom target/dist must not emit Truncate log candidate"
    );
    assert!(
        !items.iter().any(|i| i.path == pkg_log),
        "subdir inside miniconda3/pkgs must not emit Truncate log candidate"
    );
}

#[test]
fn build_dir_requires_markers_and_respects_ancestor_git_tracking_and_dirty_state() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();

    // 1. Genuine CMake build/ (CMakeCache.txt) older than 7 days -> Tier1Safe + Remove
    let cmake_build = home.join("cmake_proj/build");
    std::fs::create_dir_all(&cmake_build).unwrap();
    std::fs::write(
        cmake_build.join("CMakeCache.txt"),
        "CMAKE_BUILD_TYPE:STRING=Release",
    )
    .unwrap();

    // 2. Genuine SwiftPM .build/ with sibling Package.swift older than 7 days -> Tier1Safe + Remove
    let swift_proj = home.join("swift_proj");
    let swift_build = swift_proj.join(".build");
    std::fs::create_dir_all(&swift_build).unwrap();
    std::fs::write(
        swift_proj.join("Package.swift"),
        "// swift-tools-version:5.9",
    )
    .unwrap();
    std::fs::write(swift_build.join("debug.yaml"), "client: {}").unwrap();

    // 3. Unverified build/ (e.g. build/deploy.sh with no build markers) older than 7 days -> Tier2Review + Trash
    let unverified_build = home.join("ops_proj/build");
    std::fs::create_dir_all(&unverified_build).unwrap();
    std::fs::write(
        unverified_build.join("deploy.sh"),
        "#!/bin/sh\necho deploy\n",
    )
    .unwrap();

    // 4. Git-tracked build/ (even with CMakeLists.txt in parent) older than 7 days -> Tier2Review + Trash
    let tracked_repo = home.join("tracked_repo");
    let tracked_build = tracked_repo.join("build");
    std::fs::create_dir_all(&tracked_build).unwrap();
    std::fs::write(tracked_repo.join("CMakeLists.txt"), "project(demo)").unwrap();
    std::fs::write(tracked_build.join("deploy.sh"), "#!/bin/sh\necho tracked\n").unwrap();
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&tracked_repo)
        .status()
        .unwrap();
    Command::new("git")
        .args(["config", "user.email", "test@example.com"])
        .current_dir(&tracked_repo)
        .status()
        .unwrap();
    Command::new("git")
        .args(["config", "user.name", "Test"])
        .current_dir(&tracked_repo)
        .status()
        .unwrap();
    Command::new("git")
        .args(["add", "CMakeLists.txt", "build/deploy.sh"])
        .current_dir(&tracked_repo)
        .status()
        .unwrap();
    Command::new("git")
        .args(["commit", "-q", "-m", "init"])
        .current_dir(&tracked_repo)
        .status()
        .unwrap();

    // 5. Git repo with untracked/modified file inside build/ -> git_dirty = true + Tier2Review + Trash
    let dirty_repo = home.join("dirty_build_repo");
    let dirty_build = dirty_repo.join("build");
    std::fs::create_dir_all(&dirty_build).unwrap();
    std::fs::write(dirty_repo.join("CMakeLists.txt"), "project(dirty)").unwrap();
    std::fs::write(dirty_build.join("CMakeCache.txt"), "cached").unwrap();
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&dirty_repo)
        .status()
        .unwrap();

    // 6. Clean git repo with gitignored CMake build/ -> Tier1Safe + Remove + !git_dirty
    let ignored_repo = home.join("ignored_build_repo");
    let ignored_build = ignored_repo.join("build");
    std::fs::create_dir_all(&ignored_build).unwrap();
    std::fs::write(ignored_repo.join(".gitignore"), "build/\n").unwrap();
    std::fs::write(ignored_repo.join("CMakeLists.txt"), "project(clean)").unwrap();
    std::fs::write(ignored_build.join("CMakeCache.txt"), "cached").unwrap();
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&ignored_repo)
        .status()
        .unwrap();

    let now_ts = chrono::Utc::now().timestamp() + 30 * 86400;
    let old_mtime = chrono::Utc::now().timestamp() - 10 * 86400;
    let mut scan = ScanReport::empty_for_test("s-build-markers".into(), home);
    for dir in [
        &cmake_build,
        &swift_build,
        &unverified_build,
        &tracked_build,
        &dirty_build,
        &ignored_build,
    ] {
        scan.top_dirs.push(DirSummary {
            path: dir.clone(),
            physical_bytes: 16 * 1024,
            logical_bytes: 16 * 1024,
            file_count: 1,
            last_modified_ts: old_mtime,
            sparse: false,
            children: vec![],
        });
    }

    let ctx = RuleContext {
        home: home.to_path_buf(),
        now_ts,
        running_processes: vec![],
        docker_df_output: None,
        docker_ps_output: None,
        docker_raw_path: None,
    };
    let items = evaluate_rules(&scan, &ctx);

    let cmake_item = items.iter().find(|i| i.path == cmake_build).unwrap();
    assert_eq!(cmake_item.tier, RiskTier::Tier1Safe);
    assert_eq!(cmake_item.action, CleanupAction::Remove);
    assert!(!cmake_item.safety.git_dirty);

    let swift_item = items.iter().find(|i| i.path == swift_build).unwrap();
    assert_eq!(swift_item.tier, RiskTier::Tier1Safe);
    assert_eq!(swift_item.action, CleanupAction::Remove);

    let unverified_item = items.iter().find(|i| i.path == unverified_build).unwrap();
    assert_eq!(unverified_item.tier, RiskTier::Tier2Review);
    assert_eq!(unverified_item.action, CleanupAction::Trash);

    let tracked_item = items.iter().find(|i| i.path == tracked_build).unwrap();
    assert_eq!(tracked_item.tier, RiskTier::Tier2Review);
    assert_eq!(tracked_item.action, CleanupAction::Trash);

    let dirty_item = items.iter().find(|i| i.path == dirty_build).unwrap();
    assert_eq!(dirty_item.tier, RiskTier::Tier2Review);
    assert_eq!(dirty_item.action, CleanupAction::Trash);
    assert!(dirty_item.safety.git_dirty);

    let ignored_item = items.iter().find(|i| i.path == ignored_build).unwrap();
    assert_eq!(ignored_item.tier, RiskTier::Tier1Safe);
    assert_eq!(ignored_item.action, CleanupAction::Remove);
    assert!(!ignored_item.safety.git_dirty);
}

#[test]
fn skips_ide_extensions_global_node_modules_app_containers_and_empty_dist() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();

    let vscode_nm = home.join(".vscode/extensions/ext-a/node_modules");
    let cursor_dist = home.join(".cursor/extensions/ext-b/dist");
    let windsurf_nm = home.join(".windsurf/extensions/ext-c/node_modules");
    let global_nm = home.join("usr/local/lib/node_modules");
    let container_dist = home.join("Library/Containers/com.tencent.WeWorkMac/Data/WXDrive/dist");
    let empty_dist = home.join("proj/empty_pkg/dist");
    let real_nm = home.join("proj/webapp/node_modules");
    let real_dist = home.join("proj/webapp/dist");

    for dir in [
        &vscode_nm,
        &cursor_dist,
        &windsurf_nm,
        &global_nm,
        &container_dist,
        &real_nm,
        &real_dist,
    ] {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("bundle.js"), vec![1u8; 8192]).unwrap();
    }
    std::fs::create_dir_all(&empty_dist).unwrap();

    let mut scan = ScanReport::empty_for_test("s-ext-filter".into(), home);
    let now_ts = chrono::Utc::now().timestamp();
    for (dir, bytes) in [
        (&vscode_nm, 8192u64),
        (&cursor_dist, 8192),
        (&windsurf_nm, 8192),
        (&global_nm, 8192),
        (&container_dist, 8192),
        (&empty_dist, 0),
        (&real_nm, 8192),
        (&real_dist, 8192),
    ] {
        scan.top_dirs.push(DirSummary {
            path: dir.clone(),
            physical_bytes: bytes,
            logical_bytes: bytes,
            file_count: u64::from(bytes > 0),
            last_modified_ts: now_ts,
            sparse: false,
            children: vec![],
        });
    }

    let ctx = RuleContext {
        home: home.to_path_buf(),
        now_ts,
        running_processes: vec![],
        docker_df_output: None,
        docker_ps_output: None,
        docker_raw_path: None,
    };
    let items = evaluate_rules(&scan, &ctx);

    for skipped in [
        &vscode_nm,
        &cursor_dist,
        &windsurf_nm,
        &global_nm,
        &container_dist,
        &empty_dist,
    ] {
        assert!(
            !items.iter().any(|i| &i.path == skipped),
            "expected {} to be skipped, not flagged for cleanup",
            skipped.display()
        );
    }
    assert!(items
        .iter()
        .any(|i| i.path == real_nm && i.tier == RiskTier::Tier2Review));
    assert!(items
        .iter()
        .any(|i| i.path == real_dist && i.tier == RiskTier::Tier2Review));
}

#[test]
fn detects_jetbrains_yarn_and_android_avd_with_jetbrains_running_guard() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();

    let jetbrains = home.join("Library/Caches/JetBrains");
    let yarn = home.join("Library/Caches/Yarn");
    let avd = home.join(".android/avd");
    for dir in [&jetbrains, &yarn, &avd] {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("data.bin"), vec![1u8; 8192]).unwrap();
    }

    let scan = ScanReport::empty_for_test("s-jb".into(), home);
    let now_ts = chrono::Utc::now().timestamp();

    // Idle: JetBrains & Yarn are Tier 1, Android AVD is Tier 2 Trash
    let idle_ctx = RuleContext {
        home: home.to_path_buf(),
        now_ts,
        running_processes: vec![],
        docker_df_output: None,
        docker_ps_output: None,
        docker_raw_path: None,
    };
    let idle_items = evaluate_rules(&scan, &idle_ctx);
    assert!(idle_items
        .iter()
        .any(|i| i.path == jetbrains && i.tier == RiskTier::Tier1Safe));
    assert!(idle_items
        .iter()
        .any(|i| i.path == yarn && i.tier == RiskTier::Tier1Safe));
    assert!(idle_items.iter().any(|i| {
        i.path == avd && i.tier == RiskTier::Tier2Review && i.action == CleanupAction::Trash
    }));

    // Running PyCharm: JetBrains cache must become Tier 3 Protected (running_conflict)
    let busy_ctx = RuleContext {
        home: home.to_path_buf(),
        now_ts,
        running_processes: vec!["/Applications/PyCharm.app/Contents/MacOS/pycharm".into()],
        docker_df_output: None,
        docker_ps_output: None,
        docker_raw_path: None,
    };
    let busy_items = evaluate_rules(&scan, &busy_ctx);
    let jb = busy_items.iter().find(|i| i.path == jetbrains).unwrap();
    assert_eq!(jb.tier, RiskTier::Tier3Protected);
    assert!(jb.safety.running_conflict);
}

#[test]
fn skips_primary_dirty_repos_trae_agent_dirs_hf_blobs_and_empty_dirs() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();

    // Primary active git repo with uncommitted changes must NOT be flagged as cleanup candidate
    let primary_repo = home.join("workdir/my-app");
    std::fs::create_dir_all(&primary_repo).unwrap();
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&primary_repo)
        .status()
        .unwrap();
    std::fs::write(primary_repo.join("wip.rs"), "fn main() {}").unwrap();

    // Worktree copy with uncommitted changes SHOULD be flagged as Tier 2 review
    let worktree_copy = home.join("workdir/my-app/.worktrees/fix-bug");
    std::fs::create_dir_all(&worktree_copy).unwrap();
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&worktree_copy)
        .status()
        .unwrap();
    std::fs::write(worktree_copy.join("wip.rs"), vec![1u8; 8192]).unwrap();

    // Trae IDE extensions & agent config/cache node_modules must be skipped
    let trae_dist = home.join(".trae/extensions/ms-python.pylance/dist");
    let gemini_nm = home.join(".gemini/config/node_modules");
    let opencode_nm = home.join(".config/opencode/node_modules");
    let opencode_cache_nm = home.join(".cache/opencode/node_modules");
    for d in [&trae_dist, &gemini_nm, &opencode_nm, &opencode_cache_nm] {
        std::fs::create_dir_all(d).unwrap();
        std::fs::write(d.join("a.js"), vec![1u8; 8192]).unwrap();
    }

    // HuggingFace hub: models--* kept, blobs/assets skipped
    let hf_model = home.join(".cache/huggingface/hub/models--org--demo");
    let hf_blobs = home.join(".cache/huggingface/hub/blobs");
    let hf_assets = home.join(".cache/huggingface/hub/assets");
    for d in [&hf_model, &hf_blobs, &hf_assets] {
        std::fs::create_dir_all(d).unwrap();
        std::fs::write(d.join("w.bin"), vec![1u8; 8192]).unwrap();
    }

    // Empty 0 B fixed rule dir & empty Rust target/tmp must be skipped
    let empty_avd = home.join(".android/avd");
    std::fs::create_dir_all(&empty_avd).unwrap();
    let rust_proj = home.join("workdir/rustapp");
    std::fs::create_dir_all(rust_proj.join("target/tmp")).unwrap();
    std::fs::create_dir_all(rust_proj.join("target/debug")).unwrap();
    std::fs::write(rust_proj.join("Cargo.toml"), "[package]\nname=\"demo\"\n").unwrap();
    std::fs::write(rust_proj.join("target/debug/app.o"), vec![1u8; 8192]).unwrap();

    let now_ts = chrono::Utc::now().timestamp();
    let mut scan = ScanReport::empty_for_test("s-real-world".into(), home);
    for d in [
        &primary_repo,
        &worktree_copy,
        &trae_dist,
        &gemini_nm,
        &opencode_nm,
        &opencode_cache_nm,
        &rust_proj.join("target"),
    ] {
        scan.top_dirs.push(DirSummary {
            path: d.clone(),
            physical_bytes: 8192,
            logical_bytes: 8192,
            file_count: 1,
            last_modified_ts: now_ts,
            sparse: false,
            children: vec![],
        });
    }

    let ctx = RuleContext {
        home: home.to_path_buf(),
        now_ts,
        running_processes: vec![],
        docker_df_output: None,
        docker_ps_output: None,
        docker_raw_path: None,
    };
    let items = evaluate_rules(&scan, &ctx);

    for forbidden in [
        &primary_repo,
        &trae_dist,
        &gemini_nm,
        &opencode_nm,
        &opencode_cache_nm,
        &hf_blobs,
        &hf_assets,
        &empty_avd,
        &rust_proj.join("target/tmp"),
    ] {
        assert!(
            !items.iter().any(|i| &i.path == forbidden),
            "expected {} to be excluded from cleanup candidates",
            forbidden.display()
        );
    }
    assert!(items
        .iter()
        .any(|i| i.path == worktree_copy && i.safety.git_dirty));
    assert!(items.iter().any(|i| i.path == hf_model));
    assert!(items
        .iter()
        .any(|i| i.path == rust_proj.join("target/debug")));
}

#[test]
fn detects_ollama_lmstudio_core_simulator_and_wework_with_running_guards() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();

    let ollama = home.join(".ollama/models");
    let lmstudio = home.join(".lmstudio/models");
    let sim_cache = home.join("Library/Developer/CoreSimulator/Caches");
    let sim_devices = home.join("Library/Developer/CoreSimulator/Devices");
    let wework_caches =
        home.join("Library/Containers/com.tencent.WeWorkMac/Data/Documents/Profiles/ABC123/Caches");

    for d in [&ollama, &lmstudio, &sim_cache, &sim_devices, &wework_caches] {
        std::fs::create_dir_all(d).unwrap();
        std::fs::write(d.join("blob.bin"), vec![1u8; 8192]).unwrap();
    }

    let scan = ScanReport::empty_for_test("s-ai-devs".into(), home);
    let now_ts = chrono::Utc::now().timestamp();

    let idle_ctx = RuleContext {
        home: home.to_path_buf(),
        now_ts,
        running_processes: vec![],
        docker_df_output: None,
        docker_ps_output: None,
        docker_raw_path: None,
    };
    let idle_items = evaluate_rules(&scan, &idle_ctx);
    assert!(idle_items
        .iter()
        .any(|i| i.path == sim_cache && i.tier == RiskTier::Tier1Safe));
    for t2 in [&ollama, &lmstudio, &sim_devices, &wework_caches] {
        assert!(
            idle_items.iter().any(|i| &i.path == t2
                && i.tier == RiskTier::Tier2Review
                && i.action == CleanupAction::Trash),
            "expected Tier2Review Trash for {}",
            t2.display()
        );
    }

    let busy_ctx = RuleContext {
        home: home.to_path_buf(),
        now_ts,
        running_processes: vec![
            "/usr/local/bin/ollama serve".into(),
            "/Applications/LM Studio.app/Contents/MacOS/LM Studio".into(),
            "/Applications/Xcode.app/Contents/Developer/Applications/Simulator.app/Contents/MacOS/Simulator".into(),
            "/Applications/WeCom.app/Contents/MacOS/WeCom".into(),
        ],
        docker_df_output: None,
        docker_ps_output: None,
        docker_raw_path: None,
    };
    let busy_items = evaluate_rules(&scan, &busy_ctx);
    for protected in [&ollama, &lmstudio, &sim_devices, &wework_caches] {
        let item = busy_items
            .iter()
            .find(|i| &i.path == protected)
            .expect("expected protected candidate when app is running");
        assert_eq!(item.tier, RiskTier::Tier3Protected);
        assert!(item.safety.running_conflict);
    }
}
