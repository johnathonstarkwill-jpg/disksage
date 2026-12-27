use disksage_core::executor::{
    execute_cleanup_plan, execute_organize_plan, execute_surgical_intel_brew, thin_tm_snapshots,
    undo_run, CleanupExecOptions,
};
use disksage_core::models::*;
use disksage_core::organizer::compute_sha256;
use disksage_core::store::DataStore;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::process::Command;
use tempfile::TempDir;

#[test]
fn cleanup_enforces_provenance_running_conflict_git_dirty_and_truncate() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let store = DataStore::new(home.join("store"));
    let log_file = home.join("big.log");
    std::fs::write(&log_file, vec![b'x'; 8192]).unwrap();
    let dirty_dir = home.join("dirty_repo");
    std::fs::create_dir_all(&dirty_dir).unwrap();
    let unrecorded = home.join("injected_path");
    std::fs::write(&unrecorded, "keep me").unwrap();

    let mut scan = ScanReport::empty_for_test("s1".into(), home);
    scan.inspected_paths.push(log_file.clone());
    scan.inspected_paths.push(dirty_dir.clone());
    store.save_scan(&scan).unwrap();

    let plan = CleanupPlan {
        plan_id: "p1".into(),
        scan_id: "s1".into(),
        created_at: "now".into(),
        items: vec![
            CleanupCandidate::for_test(
                "c-log",
                &log_file,
                RiskTier::Tier1Safe,
                CleanupAction::Truncate,
                SafetyFlags::default(),
            ),
            CleanupCandidate::for_test(
                "c-dirty",
                &dirty_dir,
                RiskTier::Tier2Review,
                CleanupAction::Trash,
                SafetyFlags {
                    git_dirty: true,
                    ..Default::default()
                },
            ),
            CleanupCandidate::for_test(
                "c-inject",
                &unrecorded,
                RiskTier::Tier1Safe,
                CleanupAction::Remove,
                SafetyFlags::default(),
            ),
        ],
    };
    let opts = CleanupExecOptions {
        dry_run: false,
        allow_dirty: false,
        permanent_tier2: false,
        thin_snapshots: false,
        home: home.to_path_buf(),
        running_processes: vec![],
    };
    let res = execute_cleanup_plan(
        &plan,
        &scan,
        &["c-log".into(), "c-dirty".into(), "c-inject".into()],
        &opts,
        &store,
    )
    .unwrap();

    assert_eq!(std::fs::metadata(&log_file).unwrap().len(), 0); // truncated
    assert!(dirty_dir.exists()); // refused because allow_dirty=false
    assert!(unrecorded.exists()); // refused because not in scan provenance
    assert_eq!(
        res.outcomes
            .iter()
            .find(|o| o.item_id == "c-dirty")
            .unwrap()
            .status,
        "refused_git_dirty"
    );
    assert_eq!(
        res.outcomes
            .iter()
            .find(|o| o.item_id == "c-inject")
            .unwrap()
            .status,
        "refused_provenance"
    );
}

#[test]
fn organizer_wechat_copy_verify_blocks_dependent_duplicate_trash_on_failure_and_supports_undo() {
    let tmp = TempDir::new().unwrap();
    let store = DataStore::new(tmp.path().join("store"));
    let wechat_src = tmp.path().join("wechat/contract.pdf");
    let dl_dup = tmp.path().join("Downloads/contract.pdf");
    let dl_single = tmp.path().join("Downloads/notes.txt");
    let dest_dir = tmp.path().join("Documents/ProjA");
    std::fs::create_dir_all(wechat_src.parent().unwrap()).unwrap();
    std::fs::create_dir_all(dl_dup.parent().unwrap()).unwrap();
    std::fs::write(&wechat_src, b"important pdf bytes").unwrap();
    std::fs::write(&dl_dup, b"important pdf bytes").unwrap();
    std::fs::write(&dl_single, b"notes").unwrap();

    // Case 1: Missing WeChat source fails CopyVerify -> dependent TrashDuplicate MUST be skipped
    let missing = tmp.path().join("wechat/missing.pdf");
    let fail_plan = OrganizePlan {
        plan_id: "op-fail".into(),
        created_at: "now".into(),
        target_root: tmp.path().join("Documents"),
        duplicates_reclaimable_bytes: 19,
        proposals: vec![
            OrganizeProposal {
                id: "p-wc".into(),
                item_id: "i-wc".into(),
                source_path: missing,
                dest_dir: dest_dir.clone(),
                dest_path: dest_dir.join("missing.pdf"),
                action: OrganizeActionKind::CopyVerify,
                creates_new_dir: true,
                reason: "test".into(),
                confidence: 0.9,
            },
            OrganizeProposal {
                id: "p-dup".into(),
                item_id: "i-dup".into(),
                source_path: dl_dup.clone(),
                dest_dir: dest_dir.clone(),
                dest_path: dest_dir.join("contract.pdf"),
                action: OrganizeActionKind::TrashDuplicate {
                    depends_on_item_id: "i-wc".into(),
                },
                creates_new_dir: false,
                reason: "dup".into(),
                confidence: 1.0,
            },
        ],
    };
    let fail_res =
        execute_organize_plan(&fail_plan, &["p-wc".into(), "p-dup".into()], false, &store).unwrap();
    assert!(dl_dup.exists()); // NOT trashed because canonical CopyVerify failed!
    assert_eq!(
        fail_res
            .outcomes
            .iter()
            .find(|o| o.item_id == "p-dup")
            .unwrap()
            .status,
        "skipped_dependency_failed"
    );

    // Case 2: Valid CopyVerify + Move -> WeChat original preserved, dest matches SHA-256, undo restores Move & removes unedited Copy
    let ok_plan = OrganizePlan {
        plan_id: "op-ok".into(),
        created_at: "now".into(),
        target_root: tmp.path().join("Documents"),
        duplicates_reclaimable_bytes: 0,
        proposals: vec![
            OrganizeProposal {
                id: "p-wc".into(),
                item_id: "i-wc".into(),
                source_path: wechat_src.clone(),
                dest_dir: dest_dir.clone(),
                dest_path: dest_dir.join("contract.pdf"),
                action: OrganizeActionKind::CopyVerify,
                creates_new_dir: true,
                reason: "test".into(),
                confidence: 0.9,
            },
            OrganizeProposal {
                id: "p-mv".into(),
                item_id: "i-mv".into(),
                source_path: dl_single.clone(),
                dest_dir: dest_dir.clone(),
                dest_path: dest_dir.join("notes.txt"),
                action: OrganizeActionKind::Move,
                creates_new_dir: false,
                reason: "test".into(),
                confidence: 0.9,
            },
        ],
    };
    let ok_res =
        execute_organize_plan(&ok_plan, &["p-wc".into(), "p-mv".into()], false, &store).unwrap();
    assert!(wechat_src.exists());
    assert_eq!(
        compute_sha256(&dest_dir.join("contract.pdf")).unwrap(),
        compute_sha256(&wechat_src).unwrap()
    );
    assert!(!dl_single.exists() && dest_dir.join("notes.txt").exists());

    undo_run(&ok_res.run_id, &store).unwrap();
    assert!(dl_single.exists());
    assert!(!dest_dir.join("contract.pdf").exists());
}

#[test]
fn surgical_intel_brew_unlinks_only_cellar_symlinks_and_keeps_docker() {
    let tmp = TempDir::new().unwrap();
    let cellar = tmp.path().join("Cellar");
    let bin = tmp.path().join("bin");
    std::fs::create_dir_all(cellar.join("llvm/bin")).unwrap();
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::write(cellar.join("llvm/bin/clang"), "x86").unwrap();
    let docker_app = tmp.path().join("Docker.app/docker");
    std::fs::create_dir_all(docker_app.parent().unwrap()).unwrap();
    std::fs::write(&docker_app, "docker").unwrap();

    symlink("../Cellar/llvm/bin/clang", bin.join("clang")).unwrap();
    symlink(&docker_app, bin.join("docker")).unwrap();

    let unlinked = execute_surgical_intel_brew(&cellar, std::slice::from_ref(&bin), false).unwrap();
    assert_eq!(unlinked, 1);
    assert!(!cellar.exists());
    assert!(!bin.join("clang").exists());
    assert!(bin.join("docker").exists());
}

#[test]
fn cleanup_dry_run_causes_zero_mutations_and_no_run_log() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let store = DataStore::new(tmp.path().join("store"));
    let cache_dir = home.join(".cache/uv");
    let log_file = home.join("huge.log");
    let cellar = home.join("brew/Cellar");
    let bin = home.join("brew/bin");
    std::fs::create_dir_all(&cache_dir).unwrap();
    std::fs::create_dir_all(cellar.join("pkg/bin")).unwrap();
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::write(cache_dir.join("wheel.whl"), vec![1u8; 4096]).unwrap();
    std::fs::write(&log_file, vec![b'a'; 4096]).unwrap();
    std::fs::write(cellar.join("pkg/bin/tool"), "x").unwrap();
    symlink("../Cellar/pkg/bin/tool", bin.join("tool")).unwrap();

    let mut scan = ScanReport::empty_for_test("s-dry".into(), &home);
    scan.inspected_paths.push(cache_dir.clone());
    scan.inspected_paths.push(log_file.clone());
    scan.inspected_paths.push(cellar.clone());
    store.save_scan(&scan).unwrap();

    let plan = CleanupPlan {
        plan_id: "p-dry".into(),
        scan_id: "s-dry".into(),
        created_at: "now".into(),
        items: vec![
            CleanupCandidate::for_test(
                "c1",
                &cache_dir,
                RiskTier::Tier1Safe,
                CleanupAction::Remove,
                SafetyFlags::default(),
            ),
            CleanupCandidate::for_test(
                "c2",
                &log_file,
                RiskTier::Tier1Safe,
                CleanupAction::Truncate,
                SafetyFlags::default(),
            ),
            CleanupCandidate::for_test(
                "c3",
                &cellar,
                RiskTier::Tier2Review,
                CleanupAction::SurgicalIntelBrew {
                    cellar_path: cellar.clone(),
                    bin_dirs: vec![bin.clone()],
                },
                SafetyFlags::default(),
            ),
        ],
    };

    let opts = CleanupExecOptions {
        dry_run: true,
        allow_dirty: false,
        permanent_tier2: false,
        thin_snapshots: false,
        home: home.clone(),
        running_processes: vec![],
    };
    let res = execute_cleanup_plan(
        &plan,
        &scan,
        &["c1".into(), "c2".into(), "c3".into()],
        &opts,
        &store,
    )
    .unwrap();

    assert!(res.dry_run);
    assert!(res.outcomes.iter().all(|o| o.status == "dry_run"));
    assert!(cache_dir.join("wheel.whl").exists());
    assert_eq!(std::fs::metadata(&log_file).unwrap().len(), 4096);
    assert!(cellar.exists());
    assert!(std::fs::symlink_metadata(bin.join("tool")).is_ok());
    assert!(store.list_runs().unwrap().is_empty());
}

#[test]
fn cleanup_refuses_symlink_escape_protected_ancestors_advisory_and_non_regular_truncate() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let store = DataStore::new(tmp.path().join("store"));

    let ssh_dir = home.join(".ssh");
    let ssh_key = ssh_dir.join("id_ed25519");
    let docs_dir = home.join("Documents");
    let cargo_bin = home.join(".cargo/bin");
    let work_dir = home.join("work");
    let wechat_sub = home.join(
        "Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files/wxid/db_storage",
    );
    std::fs::create_dir_all(&ssh_dir).unwrap();
    std::fs::create_dir_all(&docs_dir).unwrap();
    std::fs::create_dir_all(&cargo_bin).unwrap();
    std::fs::create_dir_all(&work_dir).unwrap();
    std::fs::create_dir_all(&wechat_sub).unwrap();
    std::fs::write(&ssh_key, "PRIVATE KEY").unwrap();
    std::fs::write(docs_dir.join("keep.txt"), "doc").unwrap();
    std::fs::write(wechat_sub.join("msg.db"), "sqlite").unwrap();

    // Symlink escape inside work pointing to ~/.ssh
    let evil_link = work_dir.join("evil_cache");
    symlink(&ssh_dir, &evil_link).unwrap();

    // Symlink target for Truncate pointing to regular key file
    let real_log = work_dir.join("real.log");
    std::fs::write(&real_log, "keep-via-symlink").unwrap();
    let symlink_log = work_dir.join("alias.log");
    symlink(&real_log, &symlink_log).unwrap();

    // Directory target for Truncate
    let dir_target = work_dir.join("not_a_file");
    std::fs::create_dir_all(&dir_target).unwrap();

    // AdvisoryOnly target
    let adv_dir = work_dir.join("root_owned_sim");
    std::fs::create_dir_all(&adv_dir).unwrap();
    std::fs::write(adv_dir.join("keep.dat"), "stay").unwrap();

    let cargo_parent = home.join(".cargo");
    let library_containers = home.join("Library/Containers");
    let wechat_files_ancestor =
        home.join("Library/Containers/com.tencent.xinWeChat/Data/Documents");

    let mut scan = ScanReport::empty_for_test("s-guard".into(), &home);
    for p in [
        &evil_link,
        &cargo_parent,
        &library_containers,
        &wechat_files_ancestor,
        &symlink_log,
        &dir_target,
        &adv_dir,
    ] {
        scan.inspected_paths.push(p.clone());
    }
    store.save_scan(&scan).unwrap();

    let plan = CleanupPlan {
        plan_id: "p-guard".into(),
        scan_id: "s-guard".into(),
        created_at: "now".into(),
        items: vec![
            CleanupCandidate::for_test(
                "c-symlink",
                &evil_link,
                RiskTier::Tier1Safe,
                CleanupAction::Remove,
                SafetyFlags::default(),
            ),
            CleanupCandidate::for_test(
                "c-cargo-anc",
                &cargo_parent,
                RiskTier::Tier1Safe,
                CleanupAction::Remove,
                SafetyFlags::default(),
            ),
            CleanupCandidate::for_test(
                "c-lib-anc",
                &library_containers,
                RiskTier::Tier1Safe,
                CleanupAction::Remove,
                SafetyFlags::default(),
            ),
            CleanupCandidate::for_test(
                "c-wc-db-anc",
                &wechat_files_ancestor,
                RiskTier::Tier1Safe,
                CleanupAction::Remove,
                SafetyFlags::default(),
            ),
            CleanupCandidate::for_test(
                "c-trunc-sym",
                &symlink_log,
                RiskTier::Tier1Safe,
                CleanupAction::Truncate,
                SafetyFlags::default(),
            ),
            CleanupCandidate::for_test(
                "c-trunc-dir",
                &dir_target,
                RiskTier::Tier1Safe,
                CleanupAction::Truncate,
                SafetyFlags::default(),
            ),
            CleanupCandidate::for_test(
                "c-adv",
                &adv_dir,
                RiskTier::Tier3Protected,
                CleanupAction::AdvisoryOnly {
                    suggested_command: "sudo rm -rf ...".into(),
                },
                SafetyFlags {
                    advisory_only: true,
                    ..Default::default()
                },
            ),
        ],
    };

    let opts = CleanupExecOptions {
        dry_run: false,
        allow_dirty: false,
        permanent_tier2: false,
        thin_snapshots: false,
        home: home.clone(),
        running_processes: vec![],
    };
    let ids: Vec<String> = plan.items.iter().map(|c| c.id.clone()).collect();
    let res = execute_cleanup_plan(&plan, &scan, &ids, &opts, &store).unwrap();

    for id in [
        "c-symlink",
        "c-cargo-anc",
        "c-lib-anc",
        "c-wc-db-anc",
        "c-trunc-sym",
        "c-trunc-dir",
    ] {
        assert_eq!(
            res.outcomes
                .iter()
                .find(|o| o.item_id == id)
                .unwrap()
                .status,
            "refused_protected",
            "expected refused_protected for {id}"
        );
    }
    assert_eq!(
        res.outcomes
            .iter()
            .find(|o| o.item_id == "c-adv")
            .unwrap()
            .status,
        "advisory_only"
    );

    assert!(ssh_key.exists());
    assert!(cargo_bin.exists());
    assert!(wechat_sub.join("msg.db").exists());
    assert_eq!(
        std::fs::read_to_string(&real_log).unwrap(),
        "keep-via-symlink"
    );
    assert!(dir_target.is_dir());
    assert!(adv_dir.join("keep.dat").exists());
}

#[test]
fn cleanup_refuses_running_conflict_and_removes_readonly_tree_without_following_symlinks() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let store = DataStore::new(tmp.path().join("store"));

    let cursor_snap = home.join("Library/Application Support/Cursor/snapshots");
    std::fs::create_dir_all(&cursor_snap).unwrap();
    std::fs::write(cursor_snap.join("snap.bin"), "snap").unwrap();

    // Go modcache-like tree with 0444 file inside 0555 dir AND an internal symlink pointing outside
    let survivor = home.join("survivor.txt");
    std::fs::write(&survivor, "must survive").unwrap();
    let gomod = home.join("go/pkg/mod/example.com/pkg@v1.0.0");
    std::fs::create_dir_all(&gomod).unwrap();
    let ro_file = gomod.join("go.mod");
    std::fs::write(&ro_file, "module example.com/pkg").unwrap();
    symlink(&survivor, gomod.join("escape_link")).unwrap();
    std::fs::set_permissions(&ro_file, std::fs::Permissions::from_mode(0o444)).unwrap();
    std::fs::set_permissions(&gomod, std::fs::Permissions::from_mode(0o555)).unwrap();

    let gomod_root = home.join("go/pkg/mod");
    let mut scan = ScanReport::empty_for_test("s-rc".into(), &home);
    scan.inspected_paths.push(cursor_snap.clone());
    scan.inspected_paths.push(gomod_root.clone());
    store.save_scan(&scan).unwrap();

    let plan = CleanupPlan {
        plan_id: "p-rc".into(),
        scan_id: "s-rc".into(),
        created_at: "now".into(),
        items: vec![
            // Even if plan marks Tier1Safe without running_conflict flag, live guard MUST catch it!
            CleanupCandidate::for_test(
                "c-cursor",
                &cursor_snap,
                RiskTier::Tier1Safe,
                CleanupAction::Remove,
                SafetyFlags::default(),
            ),
            CleanupCandidate::for_test(
                "c-gomod",
                &gomod_root,
                RiskTier::Tier1Safe,
                CleanupAction::Remove,
                SafetyFlags::default(),
            ),
        ],
    };

    let opts = CleanupExecOptions {
        dry_run: false,
        allow_dirty: false,
        permanent_tier2: false,
        thin_snapshots: false,
        home: home.clone(),
        running_processes: vec!["/Applications/Cursor.app/Contents/MacOS/Cursor".into()],
    };
    let res = execute_cleanup_plan(
        &plan,
        &scan,
        &["c-cursor".into(), "c-gomod".into()],
        &opts,
        &store,
    );

    // Ensure cleanup even if assertion fails
    if gomod.exists() {
        let _ = std::fs::set_permissions(&gomod, std::fs::Permissions::from_mode(0o755));
        let _ = std::fs::set_permissions(&ro_file, std::fs::Permissions::from_mode(0o644));
    }

    let res = res.unwrap();
    assert_eq!(
        res.outcomes
            .iter()
            .find(|o| o.item_id == "c-cursor")
            .unwrap()
            .status,
        "refused_running_conflict"
    );
    assert!(cursor_snap.join("snap.bin").exists());

    assert_eq!(
        res.outcomes
            .iter()
            .find(|o| o.item_id == "c-gomod")
            .unwrap()
            .status,
        "removed"
    );
    assert!(!gomod_root.exists());
    assert_eq!(std::fs::read_to_string(&survivor).unwrap(), "must survive");
}

#[test]
fn cleanup_allows_dirty_with_explicit_permanent_flag_and_thin_tm_returns_advisory_or_ok() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let store = DataStore::new(tmp.path().join("store"));
    let dirty_repo = home.join("work/dirty_repo");
    std::fs::create_dir_all(&dirty_repo).unwrap();
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&dirty_repo)
        .status()
        .unwrap();
    std::fs::write(dirty_repo.join("untracked.txt"), "dirty").unwrap();

    let mut scan = ScanReport::empty_for_test("s-dirty".into(), &home);
    scan.inspected_paths.push(dirty_repo.clone());
    store.save_scan(&scan).unwrap();

    let plan = CleanupPlan {
        plan_id: "p-dirty".into(),
        scan_id: "s-dirty".into(),
        created_at: "now".into(),
        items: vec![CleanupCandidate::for_test(
            "c-dirty-ok",
            &dirty_repo,
            RiskTier::Tier2Review,
            CleanupAction::Remove,
            SafetyFlags::default(), // live check detects git_dirty
        )],
    };
    let opts = CleanupExecOptions {
        dry_run: false,
        allow_dirty: true,
        permanent_tier2: true,
        thin_snapshots: false,
        home: home.clone(),
        running_processes: vec![],
    };
    let res = execute_cleanup_plan(&plan, &scan, &["c-dirty-ok".into()], &opts, &store).unwrap();
    assert_eq!(res.outcomes[0].status, "removed");
    assert!(!dirty_repo.exists());

    let tm_msg = thin_tm_snapshots(4096).unwrap();
    assert!(!tm_msg.trim().is_empty());
}

#[test]
fn organizer_colliding_filenames_already_archived_and_wechat_trash_protection() {
    let tmp = TempDir::new().unwrap();
    let store = DataStore::new(tmp.path().join("store"));
    let target_root = tmp.path().join("Documents");
    let dest_dir = target_root.join("Contracts");
    let dl_dir = tmp.path().join("Downloads");
    let wc_dir = tmp.path().join(
        "Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files/wxid/msg/file",
    );
    std::fs::create_dir_all(&dest_dir).unwrap();
    std::fs::create_dir_all(&dl_dir).unwrap();
    std::fs::create_dir_all(&wc_dir).unwrap();

    // Existing file in destination
    let existing = dest_dir.join("report.pdf");
    std::fs::write(&existing, b"existing archived content").unwrap();

    // Source 1: different content colliding on report.pdf -> auto-suffix report (1).pdf
    let src_diff1 = dl_dir.join("report.pdf");
    std::fs::write(&src_diff1, b"new version 1").unwrap();

    // Source 2: another different content colliding on report.pdf -> auto-suffix report (2).pdf
    let src_diff2 = tmp.path().join("Desktop/report.pdf");
    std::fs::create_dir_all(src_diff2.parent().unwrap()).unwrap();
    std::fs::write(&src_diff2, b"new version 2").unwrap();

    // Source 3: identical content already archived -> skipped ("already_archived"), still satisfies dependency!
    let wc_same = wc_dir.join("report.pdf");
    std::fs::write(&wc_same, b"existing archived content").unwrap();

    // Source 4: non-WeChat duplicate depending on Source 3 (tested in dry_run to verify dependency unblocked)
    let dl_same = dl_dir.join("report_dup.pdf");
    std::fs::write(&dl_same, b"existing archived content").unwrap();

    // Source 5: WeChat container path illegally marked TrashDuplicate -> MUST be refused!
    let wc_illegal_dup = wc_dir.join("dup.pdf");
    std::fs::write(&wc_illegal_dup, b"existing archived content").unwrap();

    // Atomic bundle collision: Deck.key already exists -> Deck (1).key
    std::fs::create_dir_all(dest_dir.join("Deck.key/Data")).unwrap();
    std::fs::write(dest_dir.join("Deck.key/Data/a.txt"), "old").unwrap();
    std::fs::create_dir_all(dl_dir.join("Deck.key/Data")).unwrap();
    std::fs::write(dl_dir.join("Deck.key/Data/a.txt"), "new").unwrap();

    let plan = OrganizePlan {
        plan_id: "op-collide".into(),
        created_at: "now".into(),
        target_root: target_root.clone(),
        duplicates_reclaimable_bytes: 25,
        proposals: vec![
            OrganizeProposal {
                id: "p-diff1".into(),
                item_id: "i-diff1".into(),
                source_path: src_diff1.clone(),
                dest_dir: dest_dir.clone(),
                dest_path: dest_dir.join("report.pdf"),
                action: OrganizeActionKind::Move,
                creates_new_dir: false,
                reason: "diff1".into(),
                confidence: 0.9,
            },
            OrganizeProposal {
                id: "p-diff2".into(),
                item_id: "i-diff2".into(),
                source_path: src_diff2.clone(),
                dest_dir: dest_dir.clone(),
                dest_path: dest_dir.join("report.pdf"),
                action: OrganizeActionKind::Copy,
                creates_new_dir: false,
                reason: "diff2".into(),
                confidence: 0.9,
            },
            OrganizeProposal {
                id: "p-bundle".into(),
                item_id: "i-bundle".into(),
                source_path: dl_dir.join("Deck.key"),
                dest_dir: dest_dir.clone(),
                dest_path: dest_dir.join("Deck.key"),
                action: OrganizeActionKind::Move,
                creates_new_dir: false,
                reason: "bundle".into(),
                confidence: 0.9,
            },
            OrganizeProposal {
                id: "p-same".into(),
                item_id: "i-same".into(),
                source_path: wc_same.clone(),
                dest_dir: dest_dir.clone(),
                dest_path: dest_dir.join("report.pdf"),
                // Even if marked Move, WeChat path MUST force CopyVerify!
                action: OrganizeActionKind::Move,
                creates_new_dir: false,
                reason: "same".into(),
                confidence: 0.9,
            },
            OrganizeProposal {
                id: "p-wc-trash".into(),
                item_id: "i-wc-trash".into(),
                source_path: wc_illegal_dup.clone(),
                dest_dir: dest_dir.clone(),
                dest_path: dest_dir.join("report.pdf"),
                action: OrganizeActionKind::TrashDuplicate {
                    depends_on_item_id: "i-same".into(),
                },
                creates_new_dir: false,
                reason: "illegal".into(),
                confidence: 1.0,
            },
        ],
    };

    let res = execute_organize_plan(
        &plan,
        &[
            "p-diff1".into(),
            "p-diff2".into(),
            "p-bundle".into(),
            "p-same".into(),
            "p-wc-trash".into(),
        ],
        false,
        &store,
    )
    .unwrap();

    assert_eq!(
        std::fs::read(&existing).unwrap(),
        b"existing archived content"
    );
    assert_eq!(
        std::fs::read(dest_dir.join("report (1).pdf")).unwrap(),
        b"new version 1"
    );
    assert_eq!(
        std::fs::read(dest_dir.join("report (2).pdf")).unwrap(),
        b"new version 2"
    );
    assert!(!src_diff1.exists());
    assert!(src_diff2.exists());
    assert!(wc_same.exists()); // WeChat source NEVER moved even though proposal said Move!
    assert_eq!(
        std::fs::read_to_string(dest_dir.join("Deck (1).key/Data/a.txt")).unwrap(),
        "new"
    );
    assert_eq!(
        res.outcomes
            .iter()
            .find(|o| o.item_id == "p-same")
            .unwrap()
            .status,
        "already_archived"
    );
    assert_eq!(
        res.outcomes
            .iter()
            .find(|o| o.item_id == "p-wc-trash")
            .unwrap()
            .status,
        "refused_wechat_protected"
    );
    assert!(wc_illegal_dup.exists());

    // Undo MUST NOT remove pre-existing `report.pdf` (from "already_archived")
    // and MUST restore `src_diff1` and `Deck.key` and remove `report (2).pdf`.
    undo_run(&res.run_id, &store).unwrap();
    assert!(existing.exists());
    assert!(src_diff1.exists());
    assert!(!dest_dir.join("report (1).pdf").exists());
    assert!(!dest_dir.join("report (2).pdf").exists());
    assert!(dl_dir.join("Deck.key/Data/a.txt").exists());
    assert!(!dest_dir.join("Deck (1).key").exists());

    // Verify dry_run also treats `already_archived` as unblocking dependent TrashDuplicate
    let dry_dep_plan = OrganizePlan {
        plan_id: "op-dry-dep".into(),
        created_at: "now".into(),
        target_root: target_root.clone(),
        duplicates_reclaimable_bytes: 25,
        proposals: vec![
            OrganizeProposal {
                id: "p-same".into(),
                item_id: "i-same".into(),
                source_path: wc_same.clone(),
                dest_dir: dest_dir.clone(),
                dest_path: dest_dir.join("report.pdf"),
                action: OrganizeActionKind::CopyVerify,
                creates_new_dir: false,
                reason: "same".into(),
                confidence: 0.9,
            },
            OrganizeProposal {
                id: "p-dup-dry".into(),
                item_id: "i-dup-dry".into(),
                source_path: dl_same.clone(),
                dest_dir: dest_dir.clone(),
                dest_path: dest_dir.join("report.pdf"),
                action: OrganizeActionKind::TrashDuplicate {
                    depends_on_item_id: "i-same".into(),
                },
                creates_new_dir: false,
                reason: "dup".into(),
                confidence: 1.0,
            },
        ],
    };
    let dry_res = execute_organize_plan(
        &dry_dep_plan,
        &["p-dup-dry".into(), "p-same".into()], // intentionally reversed order to verify Phase 1 runs first!
        true,
        &store,
    )
    .unwrap();
    assert_eq!(
        dry_res
            .outcomes
            .iter()
            .find(|o| o.item_id == "p-dup-dry")
            .unwrap()
            .status,
        "dry_run"
    );
    assert!(dl_same.exists());
}

#[test]
fn undo_preserves_user_edited_copies_and_prunes_newly_created_empty_dirs() {
    let tmp = TempDir::new().unwrap();
    let store = DataStore::new(tmp.path().join("store"));
    let target_root = tmp.path().join("Documents");
    let src_copy = tmp.path().join("wechat/spec.md");
    let src_move = tmp.path().join("Downloads/notes.md");
    let src_clean_copy = tmp.path().join("wechat/clean.md");
    std::fs::create_dir_all(&target_root).unwrap();
    std::fs::create_dir_all(src_copy.parent().unwrap()).unwrap();
    std::fs::create_dir_all(src_move.parent().unwrap()).unwrap();
    std::fs::write(&src_copy, b"original spec").unwrap();
    std::fs::write(&src_move, b"original notes").unwrap();
    std::fs::write(&src_clean_copy, b"clean spec").unwrap();

    let nested_edited_dir = target_root.join("ClientA/2026");
    let nested_prunable_dir = target_root.join("TempCat/Sub");

    let plan = OrganizePlan {
        plan_id: "op-undo".into(),
        created_at: "now".into(),
        target_root: target_root.clone(),
        duplicates_reclaimable_bytes: 0,
        proposals: vec![
            OrganizeProposal {
                id: "p1".into(),
                item_id: "i1".into(),
                source_path: src_copy.clone(),
                dest_dir: nested_edited_dir.clone(),
                dest_path: nested_edited_dir.join("spec.md"),
                action: OrganizeActionKind::CopyVerify,
                creates_new_dir: true,
                reason: "test".into(),
                confidence: 0.9,
            },
            OrganizeProposal {
                id: "p2".into(),
                item_id: "i2".into(),
                source_path: src_move.clone(),
                dest_dir: nested_edited_dir.clone(),
                dest_path: nested_edited_dir.join("notes.md"),
                action: OrganizeActionKind::Move,
                creates_new_dir: false,
                reason: "test".into(),
                confidence: 0.9,
            },
            OrganizeProposal {
                id: "p3".into(),
                item_id: "i3".into(),
                source_path: src_clean_copy.clone(),
                dest_dir: nested_prunable_dir.clone(),
                dest_path: nested_prunable_dir.join("clean.md"),
                action: OrganizeActionKind::Copy,
                creates_new_dir: true,
                reason: "test".into(),
                confidence: 0.9,
            },
        ],
    };

    let res = execute_organize_plan(
        &plan,
        &["p1".into(), "p2".into(), "p3".into()],
        false,
        &store,
    )
    .unwrap();

    // User edits the copied spec.md after archiving
    std::fs::write(nested_edited_dir.join("spec.md"), b"user edited content!").unwrap();

    let undo = undo_run(&res.run_id, &store).unwrap();
    // User-edited copy MUST be preserved and its parent dir MUST NOT be deleted
    assert!(nested_edited_dir.join("spec.md").exists());
    assert_eq!(
        std::fs::read(nested_edited_dir.join("spec.md")).unwrap(),
        b"user edited content!"
    );
    // Moved file MUST be restored
    assert!(src_move.exists());
    assert!(!nested_edited_dir.join("notes.md").exists());
    // Unedited copy in TempCat/Sub MUST be removed AND TempCat/Sub + TempCat pruned!
    assert!(!nested_prunable_dir.join("clean.md").exists());
    assert!(!nested_prunable_dir.exists());
    assert!(!target_root.join("TempCat").exists());
    assert!(undo.skipped_count >= 1);
}

#[test]
fn cleanup_docker_and_cli_provenance_and_sudo_refusal() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let store = DataStore::new(tmp.path().join("store"));
    let pnpm_dir = home.join("Library/pnpm/store");
    std::fs::create_dir_all(&pnpm_dir).unwrap();

    let mut scan = ScanReport::empty_for_test("s-dk".into(), &home);
    scan.inspected_paths.push(pnpm_dir.clone());
    scan.candidates.push(CleanupCandidate::for_test(
        "docker.old_stopped_containers",
        std::path::Path::new("/var/lib/docker/disksage/old-stopped-containers"),
        RiskTier::Tier1Safe,
        CleanupAction::DockerPrune {
            scope: DockerPruneScope::OldStoppedContainers,
        },
        SafetyFlags::default(),
    ));
    store.save_scan(&scan).unwrap();

    let plan = CleanupPlan {
        plan_id: "p-dk".into(),
        scan_id: "s-dk".into(),
        created_at: "now".into(),
        items: vec![
            scan.candidates[0].clone(),
            CleanupCandidate::for_test(
                "docker.injected_all",
                std::path::Path::new("/var/lib/docker/disksage/all"),
                RiskTier::Tier2Review,
                CleanupAction::DockerPrune {
                    scope: DockerPruneScope::All,
                },
                SafetyFlags::default(),
            ),
            CleanupCandidate::for_test(
                "cli.sudo",
                &pnpm_dir,
                RiskTier::Tier1Safe,
                CleanupAction::CliCommand {
                    program: "sudo".into(),
                    args: vec!["rm".into(), "-rf".into(), "/".into()],
                },
                SafetyFlags::default(),
            ),
        ],
    };

    let opts = CleanupExecOptions {
        dry_run: true,
        allow_dirty: false,
        permanent_tier2: false,
        thin_snapshots: false,
        home: home.clone(),
        running_processes: vec![],
    };
    let res = execute_cleanup_plan(
        &plan,
        &scan,
        &[
            "docker.old_stopped_containers".into(),
            "docker.injected_all".into(),
            "cli.sudo".into(),
        ],
        &opts,
        &store,
    )
    .unwrap();

    assert_eq!(res.outcomes[0].status, "dry_run");
    assert_eq!(res.outcomes[1].status, "refused_provenance");
    assert_eq!(res.outcomes[2].status, "refused_protected");
}

#[test]
fn organizer_rejects_dest_symlink_escape_handles_atomic_folder_copy_and_undo_occupied_source() {
    let tmp = TempDir::new().unwrap();
    let store = DataStore::new(tmp.path().join("store"));
    let target_root = tmp.path().join("Documents");
    let outside = tmp.path().join("outside");
    let dl = tmp.path().join("Downloads");
    std::fs::create_dir_all(&target_root).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::create_dir_all(&dl).unwrap();

    // Symlink inside target_root pointing outside
    let escape_dir = target_root.join("EscapeLink");
    symlink(&outside, &escape_dir).unwrap();
    let src_file = dl.join("secret.pdf");
    std::fs::write(&src_file, b"pdf").unwrap();

    // Atomic folder with nested file
    let folder = dl.join("ProjectX");
    std::fs::create_dir_all(folder.join("src")).unwrap();
    std::fs::write(folder.join("src/main.rs"), "fn main() {}").unwrap();

    // Moveable file whose source_path will be re-occupied before undo
    let mv_src = dl.join("occupied.txt");
    std::fs::write(&mv_src, b"original moved").unwrap();

    let plan = OrganizePlan {
        plan_id: "op-adv".into(),
        created_at: "now".into(),
        target_root: target_root.clone(),
        duplicates_reclaimable_bytes: 0,
        proposals: vec![
            OrganizeProposal {
                id: "p-esc".into(),
                item_id: "i-esc".into(),
                source_path: src_file.clone(),
                dest_dir: escape_dir.clone(),
                dest_path: escape_dir.join("secret.pdf"),
                action: OrganizeActionKind::CopyVerify,
                creates_new_dir: false,
                reason: "escape".into(),
                confidence: 0.9,
            },
            OrganizeProposal {
                id: "p-dotdot".into(),
                item_id: "i-dotdot".into(),
                source_path: src_file.clone(),
                dest_dir: target_root.join("../outside"),
                dest_path: target_root.join("../outside/secret.pdf"),
                action: OrganizeActionKind::Move,
                creates_new_dir: false,
                reason: "traversal".into(),
                confidence: 0.9,
            },
            OrganizeProposal {
                id: "p-folder".into(),
                item_id: "i-folder".into(),
                source_path: folder.clone(),
                dest_dir: target_root.join("Archive"),
                dest_path: target_root.join("Archive/ProjectX"),
                action: OrganizeActionKind::Copy,
                creates_new_dir: true,
                reason: "folder".into(),
                confidence: 0.9,
            },
            OrganizeProposal {
                id: "p-occ".into(),
                item_id: "i-occ".into(),
                source_path: mv_src.clone(),
                dest_dir: target_root.join("Archive"),
                dest_path: target_root.join("Archive/occupied.txt"),
                action: OrganizeActionKind::Move,
                creates_new_dir: false,
                reason: "move".into(),
                confidence: 0.9,
            },
        ],
    };

    let res = execute_organize_plan(
        &plan,
        &[
            "p-esc".into(),
            "p-dotdot".into(),
            "p-folder".into(),
            "p-occ".into(),
        ],
        false,
        &store,
    )
    .unwrap();

    assert_eq!(res.outcomes[0].status, "refused_protected");
    assert_eq!(res.outcomes[1].status, "refused_protected");
    assert!(!outside.join("secret.pdf").exists());
    assert_eq!(res.outcomes[2].status, "copied");
    assert_eq!(
        std::fs::read_to_string(target_root.join("Archive/ProjectX/src/main.rs")).unwrap(),
        "fn main() {}"
    );
    assert_eq!(res.outcomes[3].status, "moved");

    // Re-create a new file at mv_src before undo; undo MUST NOT overwrite it!
    std::fs::write(&mv_src, b"new content").unwrap();
    let undo = undo_run(&res.run_id, &store).unwrap();
    assert_eq!(std::fs::read(&mv_src).unwrap(), b"new content");
    assert!(target_root.join("Archive/occupied.txt").exists());
    // Unedited copied atomic folder MUST be removed
    assert!(!target_root.join("Archive/ProjectX").exists());
    // Archive still contains occupied.txt so it must NOT be deleted
    assert!(target_root.join("Archive").exists());
    assert!(undo
        .outcomes
        .iter()
        .any(|o| o.status == "skipped_source_occupied"));
}

#[test]
fn trash_paths_never_permanently_delete_on_trash_api_and_handle_sandbox() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let store = DataStore::new(tmp.path().join("store"));
    let target_root = tmp.path().join("Documents");
    let wechat_src = tmp.path().join("wechat/dup.pdf");
    let dl_dup = tmp.path().join("Downloads/dup.pdf");
    let dest_dir = target_root.join("Proj");
    std::fs::create_dir_all(wechat_src.parent().unwrap()).unwrap();
    std::fs::create_dir_all(dl_dup.parent().unwrap()).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(&wechat_src, b"duplicate bytes").unwrap();
    std::fs::write(&dl_dup, b"duplicate bytes").unwrap();

    let org_plan = OrganizePlan {
        plan_id: "op-trash".into(),
        created_at: "now".into(),
        target_root,
        duplicates_reclaimable_bytes: 15,
        proposals: vec![
            OrganizeProposal {
                id: "p-wc".into(),
                item_id: "i-wc".into(),
                source_path: wechat_src.clone(),
                dest_dir: dest_dir.clone(),
                dest_path: dest_dir.join("dup.pdf"),
                action: OrganizeActionKind::CopyVerify,
                creates_new_dir: true,
                reason: "archive".into(),
                confidence: 0.9,
            },
            OrganizeProposal {
                id: "p-dup".into(),
                item_id: "i-dup".into(),
                source_path: dl_dup.clone(),
                dest_dir: dest_dir.clone(),
                dest_path: dest_dir.join("dup.pdf"),
                action: OrganizeActionKind::TrashDuplicate {
                    depends_on_item_id: "i-wc".into(),
                },
                creates_new_dir: false,
                reason: "dup".into(),
                confidence: 1.0,
            },
        ],
    };

    let res =
        execute_organize_plan(&org_plan, &["p-wc".into(), "p-dup".into()], false, &store).unwrap();
    let dup_outcome = res.outcomes.iter().find(|o| o.item_id == "p-dup").unwrap();
    assert!(
        dup_outcome.status == "trashed" || dup_outcome.status == "failed",
        "unexpected TrashDuplicate status: {:?}",
        dup_outcome
    );
    if dup_outcome.status == "trashed" {
        assert!(!dl_dup.exists());
    } else {
        assert!(dl_dup.exists());
        // Under macOS sandbox-exec where ~/.Trash may be blocked, verify error is Trash-related and non-fatal
        assert!(dup_outcome
            .error
            .as_deref()
            .is_some_and(|e| e.contains("Trash")));
    }

    // Undo should NEVER fail regardless of whether Trash succeeded or was blocked
    let undo = undo_run(&res.run_id, &store).unwrap();
    assert_eq!(undo.failed_count, 0);

    // Also verify TrashDuplicate refuses when duplicate content differs from archived canonical copy!
    let dl_modified = tmp.path().join("Downloads/modified_dup.pdf");
    std::fs::write(&dl_modified, b"DIFFERENT BYTES!").unwrap();
    let mismatch_plan = OrganizePlan {
        plan_id: "op-mismatch".into(),
        created_at: "now".into(),
        target_root: tmp.path().join("Documents"),
        duplicates_reclaimable_bytes: 16,
        proposals: vec![
            OrganizeProposal {
                id: "p-wc2".into(),
                item_id: "i-wc2".into(),
                source_path: wechat_src.clone(),
                dest_dir: dest_dir.clone(),
                dest_path: dest_dir.join("dup2.pdf"),
                action: OrganizeActionKind::CopyVerify,
                creates_new_dir: true,
                reason: "archive".into(),
                confidence: 0.9,
            },
            OrganizeProposal {
                id: "p-dup-mismatch".into(),
                item_id: "i-dup-mismatch".into(),
                source_path: dl_modified.clone(),
                dest_dir: dest_dir.clone(),
                dest_path: dest_dir.join("dup2.pdf"),
                action: OrganizeActionKind::TrashDuplicate {
                    depends_on_item_id: "i-wc2".into(),
                },
                creates_new_dir: false,
                reason: "dup".into(),
                confidence: 1.0,
            },
        ],
    };
    let mismatch_res = execute_organize_plan(
        &mismatch_plan,
        &["p-wc2".into(), "p-dup-mismatch".into()],
        false,
        &store,
    )
    .unwrap();
    assert_eq!(
        mismatch_res
            .outcomes
            .iter()
            .find(|o| o.item_id == "p-dup-mismatch")
            .unwrap()
            .status,
        "refused_hash_mismatch"
    );
    assert!(dl_modified.exists());

    // Also verify allow_dirty=true & permanent_tier2=false routes dirty repo to Trash (never permanent delete)
    let dirty_repo = home.join("dirty_trash_route");
    std::fs::create_dir_all(&dirty_repo).unwrap();
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&dirty_repo)
        .status()
        .unwrap();
    std::fs::write(dirty_repo.join("dirty.txt"), "keep").unwrap();
    let mut scan = ScanReport::empty_for_test("s-trash-dirty".into(), &home);
    scan.inspected_paths.push(dirty_repo.clone());
    store.save_scan(&scan).unwrap();
    let dirty_plan = CleanupPlan {
        plan_id: "p-trash-dirty".into(),
        scan_id: "s-trash-dirty".into(),
        created_at: "now".into(),
        items: vec![CleanupCandidate::for_test(
            "c-dirty-trash",
            &dirty_repo,
            RiskTier::Tier2Review,
            CleanupAction::Remove,
            SafetyFlags::default(),
        )],
    };
    let opts = CleanupExecOptions {
        dry_run: false,
        allow_dirty: true,
        permanent_tier2: false,
        thin_snapshots: false,
        home: home.clone(),
        running_processes: vec![],
    };
    let dirty_res =
        execute_cleanup_plan(&dirty_plan, &scan, &["c-dirty-trash".into()], &opts, &store).unwrap();
    let dirty_out = &dirty_res.outcomes[0];
    assert!(
        dirty_out.status == "trashed" || dirty_out.status == "failed",
        "dirty repo must route to Trash when permanent_tier2=false, got {:?}",
        dirty_out
    );
    if dirty_out.status == "failed" {
        assert!(dirty_repo.exists());
        assert!(dirty_out
            .error
            .as_deref()
            .is_some_and(|e| e.contains("Trash")));
    }
}

#[test]
fn move_plus_trash_duplicate_enforces_sha256_and_blocks_trashing_canonical_dest() {
    let tmp = TempDir::new().unwrap();
    let store = DataStore::new(tmp.path().join("store"));
    let target_root = tmp.path().join("Documents");
    let dest_dir = target_root.join("Archive");
    let dl = tmp.path().join("Downloads");
    let desktop = tmp.path().join("Desktop");
    std::fs::create_dir_all(&dl).unwrap();
    std::fs::create_dir_all(&desktop).unwrap();

    // 1. Move canonical file + TrashDuplicate whose content was mutated (SHA-256 mismatch)
    let mv_src = dl.join("spec.pdf");
    let mutated_dup = desktop.join("spec_mutated.pdf");
    std::fs::write(&mv_src, b"canonical moved payload").unwrap();
    std::fs::write(&mutated_dup, b"user modified duplicate!").unwrap();

    let mismatch_plan = OrganizePlan {
        plan_id: "op-mv-mismatch".into(),
        created_at: "now".into(),
        target_root: target_root.clone(),
        duplicates_reclaimable_bytes: 23,
        proposals: vec![
            OrganizeProposal {
                id: "p-mv".into(),
                item_id: "i-mv".into(),
                source_path: mv_src.clone(),
                dest_dir: dest_dir.clone(),
                dest_path: dest_dir.join("spec.pdf"),
                action: OrganizeActionKind::Move,
                creates_new_dir: true,
                reason: "move".into(),
                confidence: 0.9,
            },
            OrganizeProposal {
                id: "p-dup-mut".into(),
                item_id: "i-dup-mut".into(),
                source_path: mutated_dup.clone(),
                dest_dir: dest_dir.clone(),
                dest_path: dest_dir.join("spec.pdf"),
                action: OrganizeActionKind::TrashDuplicate {
                    depends_on_item_id: "i-mv".into(),
                },
                creates_new_dir: false,
                reason: "dup".into(),
                confidence: 1.0,
            },
        ],
    };
    let res_mut = execute_organize_plan(
        &mismatch_plan,
        &["p-mv".into(), "p-dup-mut".into()],
        false,
        &store,
    )
    .unwrap();
    assert!(!mv_src.exists());
    assert!(dest_dir.join("spec.pdf").exists());
    assert_eq!(
        res_mut
            .outcomes
            .iter()
            .find(|o| o.item_id == "p-dup-mut")
            .unwrap()
            .status,
        "refused_hash_mismatch"
    );
    assert!(mutated_dup.exists());

    // 2. Move canonical file + TrashDuplicate matching SHA-256 + self-trash targeting canonical dest
    let mv_src2 = dl.join("exact.pdf");
    let exact_dup = desktop.join("exact_copy.pdf");
    std::fs::write(&mv_src2, b"exact moved bytes").unwrap();
    std::fs::write(&exact_dup, b"exact moved bytes").unwrap();

    let match_plan = OrganizePlan {
        plan_id: "op-mv-match".into(),
        created_at: "now".into(),
        target_root,
        duplicates_reclaimable_bytes: 17,
        proposals: vec![
            OrganizeProposal {
                id: "p-mv2".into(),
                item_id: "i-mv2".into(),
                source_path: mv_src2.clone(),
                dest_dir: dest_dir.clone(),
                dest_path: dest_dir.join("exact.pdf"),
                action: OrganizeActionKind::Move,
                creates_new_dir: false,
                reason: "move".into(),
                confidence: 0.9,
            },
            OrganizeProposal {
                id: "p-self-trash".into(),
                item_id: "i-self".into(),
                // Maliciously targets the canonical moved destination itself!
                source_path: dest_dir.join("exact.pdf"),
                dest_dir: dest_dir.clone(),
                dest_path: dest_dir.join("exact.pdf"),
                action: OrganizeActionKind::TrashDuplicate {
                    depends_on_item_id: "i-mv2".into(),
                },
                creates_new_dir: false,
                reason: "self".into(),
                confidence: 1.0,
            },
            OrganizeProposal {
                id: "p-dup-ok".into(),
                item_id: "i-dup-ok".into(),
                source_path: exact_dup.clone(),
                dest_dir: dest_dir.clone(),
                dest_path: dest_dir.join("exact.pdf"),
                action: OrganizeActionKind::TrashDuplicate {
                    depends_on_item_id: "i-mv2".into(),
                },
                creates_new_dir: false,
                reason: "dup".into(),
                confidence: 1.0,
            },
        ],
    };
    let res_ok = execute_organize_plan(
        &match_plan,
        &["p-mv2".into(), "p-self-trash".into(), "p-dup-ok".into()],
        false,
        &store,
    )
    .unwrap();
    assert_eq!(
        res_ok
            .outcomes
            .iter()
            .find(|o| o.item_id == "p-self-trash")
            .unwrap()
            .status,
        "refused_protected"
    );
    assert!(dest_dir.join("exact.pdf").exists());
    let dup_ok_out = res_ok
        .outcomes
        .iter()
        .find(|o| o.item_id == "p-dup-ok")
        .unwrap();
    assert!(
        dup_ok_out.status == "trashed" || dup_ok_out.status == "failed",
        "unexpected status for matching Move duplicate: {dup_ok_out:?}"
    );
    if dup_ok_out.status == "trashed" {
        assert!(!exact_dup.exists());
    } else {
        assert!(exact_dup.exists());
    }
}

#[test]
fn cleanup_removes_nested_multilevel_0555_dirs_with_0444_files() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let store = DataStore::new(tmp.path().join("store"));

    let mod_root = home.join("go/pkg/mod");
    let lvl1 = mod_root.join("github.com");
    let lvl2 = lvl1.join("org");
    let lvl3 = lvl2.join("repo@v1.2.3");
    let empty_ro = lvl2.join("empty_ro");
    std::fs::create_dir_all(&lvl3).unwrap();
    std::fs::create_dir_all(&empty_ro).unwrap();

    let ro_file1 = lvl2.join("meta.txt");
    let ro_file2 = lvl3.join("go.mod");
    std::fs::write(&ro_file1, "meta").unwrap();
    std::fs::write(&ro_file2, "module github.com/org/repo").unwrap();

    std::fs::set_permissions(&ro_file1, std::fs::Permissions::from_mode(0o444)).unwrap();
    std::fs::set_permissions(&ro_file2, std::fs::Permissions::from_mode(0o444)).unwrap();
    std::fs::set_permissions(&empty_ro, std::fs::Permissions::from_mode(0o555)).unwrap();
    std::fs::set_permissions(&lvl3, std::fs::Permissions::from_mode(0o555)).unwrap();
    std::fs::set_permissions(&lvl2, std::fs::Permissions::from_mode(0o555)).unwrap();
    std::fs::set_permissions(&lvl1, std::fs::Permissions::from_mode(0o555)).unwrap();
    std::fs::set_permissions(&mod_root, std::fs::Permissions::from_mode(0o555)).unwrap();

    let mut scan = ScanReport::empty_for_test("s-nested-ro".into(), &home);
    scan.inspected_paths.push(mod_root.clone());
    store.save_scan(&scan).unwrap();

    let plan = CleanupPlan {
        plan_id: "p-nested-ro".into(),
        scan_id: "s-nested-ro".into(),
        created_at: "now".into(),
        items: vec![CleanupCandidate::for_test(
            "c-nested-ro",
            &mod_root,
            RiskTier::Tier1Safe,
            CleanupAction::Remove,
            SafetyFlags::default(),
        )],
    };
    let opts = CleanupExecOptions {
        dry_run: false,
        allow_dirty: false,
        permanent_tier2: false,
        thin_snapshots: false,
        home: home.clone(),
        running_processes: vec![],
    };

    let res = execute_cleanup_plan(&plan, &scan, &["c-nested-ro".into()], &opts, &store);

    // Restore permissions in case of assertion failure so TempDir can clean up.
    for p in [&mod_root, &lvl1, &lvl2, &lvl3, &empty_ro] {
        if p.exists() {
            let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755));
        }
    }
    for f in [&ro_file1, &ro_file2] {
        if f.exists() {
            let _ = std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o644));
        }
    }

    let res = res.unwrap();
    assert_eq!(res.outcomes[0].status, "removed");
    assert!(!mod_root.exists());
}

#[test]
fn organizer_blocks_ancestor_symlink_into_wechat_wechat_db_dirs_and_sensitive_trash_targets() {
    let tmp = TempDir::new().unwrap();
    let store = DataStore::new(tmp.path().join("store"));
    let target_root = tmp.path().join("Documents");
    let dest_dir = target_root.join("Sorted");
    let dl = tmp.path().join("Downloads");
    let wc_file_dir = tmp.path().join(
        "home/Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files/wxid/msg/file",
    );
    let wc_db_dir = tmp.path().join("Downloads/wx_backup/wxid/db_storage");
    let ssh_dir = tmp.path().join("home/.ssh");
    std::fs::create_dir_all(&dl).unwrap();
    std::fs::create_dir_all(&wc_file_dir).unwrap();
    std::fs::create_dir_all(&wc_db_dir).unwrap();
    std::fs::create_dir_all(&ssh_dir).unwrap();

    let wc_contract = wc_file_dir.join("contract.pdf");
    std::fs::write(&wc_contract, b"wechat contract").unwrap();
    std::fs::write(wc_db_dir.join("msg.db"), b"sqlite bytes").unwrap();

    // Ancestor symlink inside Downloads pointing into WeChat container
    let wc_alias = dl.join("wc_alias");
    symlink(&wc_file_dir, &wc_alias).unwrap();

    // Non-WeChat canonical file so TrashDuplicate dependency succeeds
    let normal_src = dl.join("normal.txt");
    std::fs::write(&normal_src, b"key bytes").unwrap();

    // Sensitive targets for TrashDuplicate
    let ssh_key = ssh_dir.join("id_ed25519");
    std::fs::write(&ssh_key, b"key bytes").unwrap();
    let store_file = store.root().join("scans/fake.json");
    std::fs::create_dir_all(store_file.parent().unwrap()).unwrap();
    std::fs::write(&store_file, b"key bytes").unwrap();

    let plan = OrganizePlan {
        plan_id: "op-sec".into(),
        created_at: "now".into(),
        target_root,
        duplicates_reclaimable_bytes: 0,
        proposals: vec![
            OrganizeProposal {
                id: "p-wc-sym-move".into(),
                item_id: "i-wc-sym".into(),
                // Marked Move, accessed via ancestor symlink into WeChat -> MUST force CopyVerify!
                source_path: wc_alias.join("contract.pdf"),
                dest_dir: dest_dir.clone(),
                dest_path: dest_dir.join("contract.pdf"),
                action: OrganizeActionKind::Move,
                creates_new_dir: true,
                reason: "wechat via symlink".into(),
                confidence: 0.9,
            },
            OrganizeProposal {
                id: "p-wc-db-dir".into(),
                item_id: "i-wc-db-dir".into(),
                source_path: dl.join("wx_backup"),
                dest_dir: dest_dir.clone(),
                dest_path: dest_dir.join("wx_backup"),
                action: OrganizeActionKind::Move,
                creates_new_dir: false,
                reason: "dir with wechat db".into(),
                confidence: 0.9,
            },
            OrganizeProposal {
                id: "p-norm".into(),
                item_id: "i-norm".into(),
                source_path: normal_src.clone(),
                dest_dir: dest_dir.clone(),
                dest_path: dest_dir.join("normal.txt"),
                action: OrganizeActionKind::CopyVerify,
                creates_new_dir: false,
                reason: "canonical".into(),
                confidence: 0.9,
            },
            OrganizeProposal {
                id: "p-wc-sym-trash".into(),
                item_id: "i-wc-sym-trash".into(),
                source_path: wc_alias.join("contract.pdf"),
                dest_dir: dest_dir.clone(),
                dest_path: dest_dir.join("contract.pdf"),
                action: OrganizeActionKind::TrashDuplicate {
                    depends_on_item_id: "i-wc-sym".into(),
                },
                creates_new_dir: false,
                reason: "dup".into(),
                confidence: 1.0,
            },
            OrganizeProposal {
                id: "p-ssh-trash".into(),
                item_id: "i-ssh".into(),
                source_path: ssh_key.clone(),
                dest_dir: dest_dir.clone(),
                dest_path: dest_dir.join("normal.txt"),
                action: OrganizeActionKind::TrashDuplicate {
                    depends_on_item_id: "i-norm".into(),
                },
                creates_new_dir: false,
                reason: "ssh".into(),
                confidence: 1.0,
            },
            OrganizeProposal {
                id: "p-store-trash".into(),
                item_id: "i-store".into(),
                source_path: store_file.clone(),
                dest_dir: dest_dir.clone(),
                dest_path: dest_dir.join("normal.txt"),
                action: OrganizeActionKind::TrashDuplicate {
                    depends_on_item_id: "i-norm".into(),
                },
                creates_new_dir: false,
                reason: "store".into(),
                confidence: 1.0,
            },
        ],
    };

    let ids: Vec<String> = plan.proposals.iter().map(|p| p.id.clone()).collect();
    let res = execute_organize_plan(&plan, &ids, false, &store).unwrap();

    // Ancestor symlink into WeChat forced CopyVerify -> copied AND WeChat original kept!
    assert_eq!(
        res.outcomes
            .iter()
            .find(|o| o.item_id == "p-wc-sym-move")
            .unwrap()
            .status,
        "copied_verified"
    );
    assert!(wc_contract.exists());
    assert!(dest_dir.join("contract.pdf").exists());

    // Directory containing WeChat DB must be refused
    assert_eq!(
        res.outcomes
            .iter()
            .find(|o| o.item_id == "p-wc-db-dir")
            .unwrap()
            .status,
        "refused_protected"
    );
    assert!(wc_db_dir.join("msg.db").exists());

    // Ancestor symlink into WeChat in TrashDuplicate must be refused
    assert_eq!(
        res.outcomes
            .iter()
            .find(|o| o.item_id == "p-wc-sym-trash")
            .unwrap()
            .status,
        "refused_wechat_protected"
    );
    assert!(wc_contract.exists());

    // TrashDuplicate targeting .ssh or DataStore must be refused
    assert_eq!(
        res.outcomes
            .iter()
            .find(|o| o.item_id == "p-ssh-trash")
            .unwrap()
            .status,
        "refused_protected"
    );
    assert!(ssh_key.exists());
    assert_eq!(
        res.outcomes
            .iter()
            .find(|o| o.item_id == "p-store-trash")
            .unwrap()
            .status,
        "refused_protected"
    );
    assert!(store_file.exists());
}

#[test]
fn cli_command_rejects_path_qualified_and_non_pnpm_prune_commands() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let store = DataStore::new(tmp.path().join("store"));
    let pnpm_dir = home.join("Library/pnpm/store");
    std::fs::create_dir_all(&pnpm_dir).unwrap();

    let mut scan = ScanReport::empty_for_test("s-cli-allow".into(), &home);
    scan.inspected_paths.push(pnpm_dir.clone());
    store.save_scan(&scan).unwrap();

    let plan = CleanupPlan {
        plan_id: "p-cli-allow".into(),
        scan_id: "s-cli-allow".into(),
        created_at: "now".into(),
        items: vec![
            CleanupCandidate::for_test(
                "cli.tmp_evil_pnpm",
                &pnpm_dir,
                RiskTier::Tier1Safe,
                CleanupAction::CliCommand {
                    program: "/tmp/evil/pnpm".into(),
                    args: vec!["store".into(), "prune".into()],
                },
                SafetyFlags::default(),
            ),
            CleanupCandidate::for_test(
                "cli.bad_args_pnpm",
                &pnpm_dir,
                RiskTier::Tier1Safe,
                CleanupAction::CliCommand {
                    program: "pnpm".into(),
                    args: vec!["exec".into(), "sh".into()],
                },
                SafetyFlags::default(),
            ),
            CleanupCandidate::for_test(
                "cli.bare_pnpm_ok",
                &pnpm_dir,
                RiskTier::Tier1Safe,
                CleanupAction::CliCommand {
                    program: "pnpm".into(),
                    args: vec!["store".into(), "prune".into()],
                },
                SafetyFlags::default(),
            ),
        ],
    };

    let opts = CleanupExecOptions {
        dry_run: true,
        allow_dirty: false,
        permanent_tier2: false,
        thin_snapshots: false,
        home: home.clone(),
        running_processes: vec![],
    };
    let res = execute_cleanup_plan(
        &plan,
        &scan,
        &[
            "cli.tmp_evil_pnpm".into(),
            "cli.bad_args_pnpm".into(),
            "cli.bare_pnpm_ok".into(),
        ],
        &opts,
        &store,
    )
    .unwrap();

    assert_eq!(res.outcomes[0].status, "refused_protected");
    assert_eq!(res.outcomes[1].status, "refused_protected");
    assert_eq!(res.outcomes[2].status, "dry_run");
}
