use disksage_core::models::{
    AiProviderKind, AppConfig, CleanupAction, CleanupCandidate, CleanupPlan, DirSummary,
    DockerPruneScope, OrganizeActionKind, OrganizeItem, OrganizeItemKind, OrganizePlan,
    OrganizeProposal, OrganizeSource, PermissionBlindspot, RiskTier, RunLogEntry, SafetyFlags,
    ScanReport, VolumeOverview,
};
use disksage_core::safety::{
    check_git_dirty, detect_running_conflict, is_hard_blacklisted, is_user_writable,
    list_running_process_commands, validate_safe_target, verify_scan_provenance, SafetyError,
};
use disksage_core::store::DataStore;
use std::collections::BTreeMap;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

#[test]
fn config_saved_with_0600_and_scans_pruned_to_10() {
    let tmp = TempDir::new().unwrap();
    let store = DataStore::new(tmp.path().to_path_buf());
    let mut cfg = AppConfig::default_for_home(tmp.path());
    cfg.ai_api_key = Some("sk-secret".into());
    store.save_config(&cfg).unwrap();
    let mode = std::fs::metadata(tmp.path().join("config.json"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    assert_eq!(
        store.load_config().unwrap().ai_api_key.as_deref(),
        Some("sk-secret")
    );

    for i in 0..12 {
        let scan = ScanReport::empty_for_test(format!("scan-{i:02}"), tmp.path());
        store.save_scan(&scan).unwrap();
    }
    let scans = store.list_scans().unwrap();
    assert_eq!(scans.len(), 10);
    assert_eq!(store.latest_scan().unwrap().unwrap().scan_id, "scan-11");
}

#[test]
fn blacklist_blocks_critical_paths_and_symlink_escape() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let ssh = home.join(".ssh");
    let cargo_bin = home.join(".cargo/bin");
    let work = home.join("workdir/proj");
    std::fs::create_dir_all(&ssh).unwrap();
    std::fs::create_dir_all(&cargo_bin).unwrap();
    std::fs::create_dir_all(&work).unwrap();

    assert!(is_hard_blacklisted(&ssh, &home));
    assert!(is_hard_blacklisted(&cargo_bin, &home));
    assert!(is_hard_blacklisted(Path::new("/usr/local/bin"), &home));
    assert!(is_hard_blacklisted(Path::new("/usr/local/go"), &home));

    // Symlink inside work pointing to ~/.ssh must be rejected with SymlinkEscape
    let evil_link = work.join("target");
    symlink(&ssh, &evil_link).unwrap();
    let err = validate_safe_target(&evil_link, &home).unwrap_err();
    assert!(matches!(err, SafetyError::SymlinkEscape { .. }));

    // Traversal into ~/Documents must be rejected
    let docs = home.join("Documents");
    std::fs::create_dir_all(&docs).unwrap();
    let trav = work.join("../../Documents");
    assert!(validate_safe_target(&trav, &home).is_err());
}

#[test]
fn detect_running_conflict_and_git_dirty_and_provenance() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let cursor_snap = home.join("Library/Application Support/Cursor/snapshots");
    let procs = vec!["/Applications/Cursor.app/Contents/MacOS/Cursor".to_string()];
    assert!(detect_running_conflict(&cursor_snap, &procs, home).is_some());

    let repo = home.join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&repo)
        .status()
        .unwrap();
    assert!(!check_git_dirty(&repo));
    std::fs::write(repo.join("untracked.txt"), "dirty").unwrap();
    assert!(check_git_dirty(&repo));

    let mut scan = ScanReport::empty_for_test("s1".into(), home);
    scan.inspected_paths.push(repo.clone());
    assert!(verify_scan_provenance(&repo, &scan).is_ok());
    assert!(verify_scan_provenance(&home.join("never-scanned"), &scan).is_err());
}

#[test]
fn store_handles_plans_jsonl_runs_and_full_model_roundtrips() {
    let tmp = TempDir::new().unwrap();
    let store = DataStore::new(tmp.path().to_path_buf());

    // Default config when config.json does not exist yet
    let default_cfg = store.load_config().unwrap();
    assert!(default_cfg.redact_home_paths);
    assert_eq!(default_cfg.max_scan_snapshots, 10);
    assert_eq!(default_cfg.ai_provider, AiProviderKind::OpenAiCompat);

    // Full ScanReport roundtrip
    let mut category_bytes = BTreeMap::new();
    category_bytes.insert("dev_cache".to_string(), 4096);
    let scan = ScanReport {
        scan_id: "scan-full".into(),
        created_at: "2026-12-15T00:00:00Z".into(),
        elapsed_ms: 12,
        roots: vec![tmp.path().to_path_buf()],
        volume: VolumeOverview {
            mount_point: Path::new("/System/Volumes/Data").to_path_buf(),
            total_bytes: 1000,
            used_bytes: 600,
            free_bytes: 400,
            accounted_bytes: 550,
            unaccounted_gap_bytes: 50,
            tm_snapshots: vec!["com.apple.TimeMachine.2026-12-15-000000.local".into()],
        },
        category_bytes,
        blindspots: vec![PermissionBlindspot {
            path: tmp.path().join("locked"),
            kind: "tcc".into(),
            error: "EPERM".into(),
            guidance: "Grant Full Disk Access".into(),
        }],
        top_dirs: vec![DirSummary {
            path: tmp.path().join("heavy"),
            physical_bytes: 2048,
            logical_bytes: 2048,
            file_count: 2,
            last_modified_ts: 1_700_000_000,
            sparse: false,
            children: vec![],
        }],
        inspected_paths: vec![],
        candidates: vec![CleanupCandidate::for_test(
            "c1",
            &tmp.path().join("heavy/cache"),
            RiskTier::Tier1Safe,
            CleanupAction::DockerPrune {
                scope: DockerPruneScope::DanglingImagesAndBuildCache,
            },
            SafetyFlags::default(),
        )],
    };
    store.save_scan(&scan).unwrap();
    assert_eq!(store.load_scan("scan-full").unwrap(), scan);

    // CleanupPlan & OrganizePlan roundtrips
    let c_plan = CleanupPlan {
        plan_id: "clean-1".into(),
        scan_id: "scan-full".into(),
        created_at: "2026-12-15T00:01:00Z".into(),
        items: scan.candidates.clone(),
    };
    store.save_cleanup_plan(&c_plan).unwrap();
    assert_eq!(store.load_cleanup_plan("clean-1").unwrap(), c_plan);

    let item = OrganizeItem {
        id: "item-1".into(),
        path: tmp.path().join("wechat/a.pdf"),
        name: "a.pdf".into(),
        ext: "pdf".into(),
        source: OrganizeSource::WeChat,
        kind: OrganizeItemKind::RegularFile,
        size_bytes: 1024,
        last_modified_ts: 1_700_000_000,
        sha256: Some("deadbeef".into()),
        duplicate_group: Some("g1".into()),
        summary_hint: None,
    };
    let o_plan = OrganizePlan {
        plan_id: "org-1".into(),
        created_at: "2026-12-15T00:02:00Z".into(),
        target_root: tmp.path().join("Documents"),
        proposals: vec![OrganizeProposal {
            id: "prop-1".into(),
            item_id: item.id,
            source_path: item.path,
            dest_dir: tmp.path().join("Documents/Contracts"),
            dest_path: tmp.path().join("Documents/Contracts/a.pdf"),
            action: OrganizeActionKind::CopyVerify,
            creates_new_dir: true,
            reason: "matched contract".into(),
            confidence: 0.95,
        }],
        duplicates_reclaimable_bytes: 1024,
    };
    store.save_organize_plan(&o_plan).unwrap();
    assert_eq!(store.load_organize_plan("org-1").unwrap(), o_plan);

    let plans = store.list_plans().unwrap();
    assert!(plans.contains(&"clean-1".to_string()));
    assert!(plans.contains(&"org-1".to_string()));

    // JSONL RunLogEntry append & load
    let e1 = RunLogEntry {
        seq: 1,
        timestamp: "2026-12-15T00:03:00Z".into(),
        kind: "CopyVerify".into(),
        source_path: tmp.path().join("a"),
        dest_path: Some(tmp.path().join("b")),
        sha256: Some("abc".into()),
        created_dirs: vec![tmp.path().join("Documents/Contracts")],
        status: "ok".into(),
        error: None,
    };
    let e2 = RunLogEntry {
        seq: 2,
        timestamp: "2026-12-15T00:03:01Z".into(),
        kind: "Move".into(),
        source_path: tmp.path().join("c"),
        dest_path: Some(tmp.path().join("d")),
        sha256: None,
        created_dirs: vec![],
        status: "ok".into(),
        error: None,
    };
    store.append_run_entry("run-1", &e1).unwrap();
    store.append_run_entry("run-1", &e2).unwrap();
    assert_eq!(store.load_run_entries("run-1").unwrap(), vec![e1, e2]);
    assert_eq!(store.list_runs().unwrap(), vec!["run-1".to_string()]);
    assert!(store.load_scan("../escape").is_err());
}

#[test]
fn safety_covers_all_blacklisted_roots_wechat_dbs_provenance_and_writability() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).unwrap();

    // System & user protected roots
    for p in [
        Path::new("/"),
        Path::new("/System"),
        Path::new("/System/Library"),
        Path::new("/Applications"),
        Path::new("/Users"),
        &home,
        &home.join("Documents"),
        &home.join("Desktop"),
        &home.join("Pictures"),
        Path::new("/usr/local"),
        Path::new("/usr/local/bin"),
        Path::new("/usr/local/go"),
        Path::new("/bin/sh"),
        Path::new("/sbin/mount"),
        Path::new("/etc/hosts"),
        Path::new("/private/etc/hosts"),
        Path::new("/usr/bin/env"),
        Path::new("/usr/sbin/diskutil"),
        Path::new("/usr/lib/libSystem.B.dylib"),
        &home.join(".ssh"),
        &home.join(".gnupg"),
        &home.join(".cargo/bin"),
    ] {
        assert!(is_hard_blacklisted(p, &home), "expected blacklisted: {p:?}");
    }

    // WeChat databases and sqlite files
    assert!(is_hard_blacklisted(&home.join("foo/db.sqlite"), &home));
    assert!(is_hard_blacklisted(
        &home.join("wechat/Message/msg_0.db"),
        &home
    ));
    assert!(is_hard_blacklisted(
        &home.join("wechat/xwechat_files/wxid/db_storage"),
        &home
    ));
    assert!(is_hard_blacklisted(
        &home.join("wechat/xwechat_files/wxid/db_storage/message.db"),
        &home
    ));

    // Allowed cleanup paths must NOT be hard blacklisted
    assert!(!is_hard_blacklisted(&home.join(".cache/uv"), &home));
    assert!(!is_hard_blacklisted(
        &home.join(".cargo/registry/cache"),
        &home
    ));
    assert!(!is_hard_blacklisted(Path::new("/usr/local/Cellar"), &home));

    // Sibling prefix must NOT match provenance
    let mut scan = ScanReport::empty_for_test("s-prov".into(), &home);
    let allowed_dir = home.join("proj");
    std::fs::create_dir_all(&allowed_dir).unwrap();
    scan.top_dirs.push(DirSummary {
        path: allowed_dir.clone(),
        physical_bytes: 100,
        logical_bytes: 100,
        file_count: 1,
        last_modified_ts: 0,
        sparse: false,
        children: vec![],
    });
    assert!(verify_scan_provenance(&allowed_dir.join("target/debug"), &scan).is_ok());
    assert!(verify_scan_provenance(&home.join("proj_evil"), &scan).is_err());

    // Safe target validation passes for clean directory inside work
    let safe_dir = home.join("workdir/target/debug");
    std::fs::create_dir_all(&safe_dir).unwrap();
    assert!(validate_safe_target(&safe_dir, &home).is_ok());

    // Running process conflict on executable inside target directory & writability check
    let bin = safe_dir.join("my_srv");
    std::fs::write(&bin, "bin").unwrap();
    assert!(is_user_writable(&bin));
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o444)).unwrap();
    assert!(!is_user_writable(&bin));
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(!is_user_writable(Path::new("/System")));

    let procs = vec![
        bin.to_string_lossy().to_string(),
        "/Applications/Notion.app/Contents/MacOS/Notion".to_string(),
        "/Applications/WeChat.app/Contents/MacOS/WeChat".to_string(),
    ];
    assert!(detect_running_conflict(&safe_dir, &procs, &home).is_some());
    assert!(detect_running_conflict(
        &home.join("Library/Application Support/Notion/Partitions"),
        &procs,
        &home,
    )
    .is_some());
    assert!(detect_running_conflict(
        &home.join("Library/Containers/com.tencent.xinWeChat/Data"),
        &procs,
        &home,
    )
    .is_some());
    assert!(detect_running_conflict(
        &home.join("Library/Application Support/Cursor/snapshots"),
        &procs,
        &home,
    )
    .is_none());
    let _cmds = list_running_process_commands();

    // Dangling and parent-directory symlink escapes into blacklisted paths
    let dangling_link = home.join("workdir/dangling_ssh");
    symlink(home.join(".ssh/id_ed25519"), &dangling_link).unwrap();
    assert!(matches!(
        validate_safe_target(&dangling_link, &home),
        Err(SafetyError::SymlinkEscape { .. })
    ));

    std::fs::create_dir_all(home.join("Documents")).unwrap();
    let parent_link = home.join("workdir/docs_alias");
    symlink(home.join("Documents"), &parent_link).unwrap();
    assert!(matches!(
        validate_safe_target(&parent_link.join("nested/file.txt"), &home),
        Err(SafetyError::SymlinkEscape { .. })
    ));

    // Symlink inside a scanned directory pointing outside scan scope must fail provenance
    let outside = home.join("unscanned_outside");
    std::fs::create_dir_all(&outside).unwrap();
    let escape_link = allowed_dir.join("escape_link");
    symlink(&outside, &escape_link).unwrap();
    assert!(verify_scan_provenance(&escape_link, &scan).is_err());

    // Symlink + `..` traversal bypass checks:
    // (a1) <safe_dir>/<symlink_to_docs_subdir>/.. must be rejected by validate_safe_target
    let docs_sub = home.join("Documents/Subdir");
    std::fs::create_dir_all(&docs_sub).unwrap();
    let safe_parent = home.join("workdir/safe_dir");
    std::fs::create_dir_all(&safe_parent).unwrap();
    let link_to_docs_sub = safe_parent.join("link_to_docs_sub");
    symlink(&docs_sub, &link_to_docs_sub).unwrap();
    let symlink_dotdot_to_docs = link_to_docs_sub.join("..");
    assert!(matches!(
        validate_safe_target(&symlink_dotdot_to_docs, &home),
        Err(SafetyError::SymlinkEscape { .. })
    ));

    // (a2) <scanned_dir>/<symlink_to_outside_subdir>/../victim must fail verify_scan_provenance
    let outside_sub = outside.join("sub");
    std::fs::create_dir_all(&outside_sub).unwrap();
    std::fs::write(outside.join("victim"), "secret").unwrap();
    let link_to_outside_sub = allowed_dir.join("link_to_outside_sub");
    symlink(&outside_sub, &link_to_outside_sub).unwrap();
    let symlink_dotdot_victim = link_to_outside_sub.join("../victim");
    assert!(verify_scan_provenance(&symlink_dotdot_victim, &scan).is_err());

    // (b) WeChat DB paths rejected while non-DB temp/cache paths inside WeChat container are allowed
    let wechat_container = home.join("Library/Containers/com.tencent.xinWeChat");
    let wechat_data = wechat_container.join("Data");
    let wechat_cache = wechat_data.join("Library/Caches/temp_cache");
    std::fs::create_dir_all(&wechat_cache).unwrap();
    assert!(is_hard_blacklisted(&wechat_container, &home));
    assert!(is_hard_blacklisted(&wechat_data, &home));
    assert!(!is_hard_blacklisted(&wechat_cache, &home));
    assert!(validate_safe_target(&wechat_cache, &home).is_ok());
    assert!(detect_running_conflict(&wechat_cache, &procs, &home).is_some());

    let wechat_db_dir = wechat_data.join("Documents/xwechat_files/wxid/db_storage");
    let wechat_msg_db = wechat_data.join("Message/msg_0.db");
    let wechat_sqlite = wechat_data.join("account.sqlite");
    assert!(is_hard_blacklisted(&wechat_db_dir, &home));
    assert!(is_hard_blacklisted(&wechat_msg_db, &home));
    assert!(is_hard_blacklisted(&wechat_sqlite, &home));
    assert!(validate_safe_target(&wechat_db_dir, &home).is_err());
    assert!(validate_safe_target(&wechat_msg_db, &home).is_err());
    assert!(validate_safe_target(&wechat_sqlite, &home).is_err());
}
