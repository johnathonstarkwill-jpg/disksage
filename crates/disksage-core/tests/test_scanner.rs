use disksage_core::scanner::{
    inspect_directory, query_volume_overview, scan_filesystem, ScanOptions, ScanProgress,
};
use disksage_core::store::DataStore;
use std::fs::OpenOptions;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tempfile::TempDir;

#[test]
fn scanner_dedups_hardlinks_ignores_symlinks_and_builds_compact_tree() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let sub = root.join("proj/sub");
    std::fs::create_dir_all(&sub).unwrap();
    let f1 = sub.join("data.bin");
    std::fs::write(&f1, vec![42u8; 64 * 1024]).unwrap();
    // Hardlink to f1 must NOT double-count physical bytes
    let f2 = sub.join("data_hardlink.bin");
    std::fs::hard_link(&f1, &f2).unwrap();
    // Symlink pointing back to root must NOT cause infinite recursion
    std::os::unix::fs::symlink(root, sub.join("loop")).unwrap();
    // Dangling symlink must also be ignored safely
    std::os::unix::fs::symlink(root.join("does_not_exist"), sub.join("dangling")).unwrap();

    let opts = ScanOptions::for_roots(vec![root.to_path_buf()]);
    let report = scan_filesystem(&opts, None).unwrap();
    let root_entry = report.top_dirs.iter().find(|d| d.path == root).unwrap();
    assert!(root_entry.physical_bytes >= 64 * 1024);
    assert!(root_entry.physical_bytes < 120 * 1024);
    assert_eq!(report.volume.accounted_bytes, root_entry.physical_bytes);
}

#[test]
fn scanner_records_permission_blindspots_and_inspect_registers_provenance() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("scanroot");
    let locked = root.join("locked_dir");
    let tcc_wechat = root.join("Library/Containers/com.tencent.xinWeChat/Data");
    let open = root.join("open_dir/child/grandchild");
    std::fs::create_dir_all(&locked).unwrap();
    std::fs::create_dir_all(&tcc_wechat).unwrap();
    std::fs::create_dir_all(&open).unwrap();
    std::fs::write(open.join("a.bin"), vec![1u8; 8192]).unwrap();
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    std::fs::set_permissions(&tcc_wechat, std::fs::Permissions::from_mode(0o000)).unwrap();

    let opts = ScanOptions::for_roots(vec![root.clone()]);
    let report = scan_filesystem(&opts, None).unwrap();
    // Restore perms immediately so TempDir cleans up
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&tcc_wechat, std::fs::Permissions::from_mode(0o755)).unwrap();

    assert!(report.blindspots.iter().any(|b| b.path == locked));
    let wechat_blindspot = report
        .blindspots
        .iter()
        .find(|b| b.path == tcc_wechat)
        .expect("expected TCC blindspot for WeChat path");
    assert!(
        wechat_blindspot.guidance.contains("Full Disk Access"),
        "expected TCC guidance, got: {}",
        wechat_blindspot.guidance
    );

    let store = DataStore::new(tmp.path().join("store"));
    store.save_scan(&report).unwrap();
    let summary =
        inspect_directory(&root.join("open_dir"), 1, Some((&store, &report.scan_id))).unwrap();
    assert_eq!(summary.children.len(), 1);
    assert!(summary.physical_bytes >= 8192);
    // max_depth=1 keeps immediate children but prunes grandchild from children tree
    assert!(summary.children[0].children.is_empty());
    assert!(summary.children[0].physical_bytes >= 8192);

    let reloaded = store.load_scan(&report.scan_id).unwrap();
    assert!(reloaded.inspected_paths.contains(&root.join("open_dir")));
    assert!(reloaded
        .inspected_paths
        .contains(&root.join("open_dir/child")));

    let summary_d2 = inspect_directory(&root.join("open_dir"), 2, None).unwrap();
    assert_eq!(summary_d2.children.len(), 1);
    assert_eq!(summary_d2.children[0].children.len(), 1);
}

#[test]
fn scanner_flags_sparse_files_only_above_100_mib_threshold() {
    let tmp = TempDir::new().unwrap();
    let large_dir = tmp.path().join("vm_large");
    let small_dir = tmp.path().join("vm_small");
    std::fs::create_dir_all(&large_dir).unwrap();
    std::fs::create_dir_all(&small_dir).unwrap();

    let large_sparse = large_dir.join("Docker.raw");
    let f_large = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&large_sparse)
        .unwrap();
    f_large.set_len(128 * 1024 * 1024).unwrap();

    let small_sparse = small_dir.join("small.raw");
    let f_small = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&small_sparse)
        .unwrap();
    f_small.set_len(50 * 1024 * 1024).unwrap();

    let opts = ScanOptions::for_roots(vec![tmp.path().to_path_buf()]);
    let report = scan_filesystem(&opts, None).unwrap();

    let large_entry = report
        .top_dirs
        .iter()
        .find(|d| d.path == large_dir)
        .expect("large_dir should be in top_dirs");
    assert!(large_entry.sparse, "128 MiB sparse file must be flagged");
    assert!(large_entry.logical_bytes >= 128 * 1024 * 1024);
    assert!(large_entry.physical_bytes < 1024 * 1024);

    let small_entry = report
        .top_dirs
        .iter()
        .find(|d| d.path == small_dir)
        .expect("small_dir should be in top_dirs");
    assert!(
        !small_entry.sparse,
        "50 MiB sparse file must NOT be flagged"
    );
}

#[test]
fn scanner_aggregates_category_bytes_and_emits_progress() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    std::fs::create_dir_all(root.join(".cache/uv")).unwrap();
    std::fs::create_dir_all(root.join("proj/target/debug")).unwrap();
    std::fs::create_dir_all(root.join("Documents")).unwrap();
    std::fs::create_dir_all(root.join("misc")).unwrap();

    std::fs::write(root.join(".cache/uv/pkg.whl"), vec![1u8; 32 * 1024]).unwrap();
    std::fs::write(root.join("proj/target/debug/app.o"), vec![2u8; 32 * 1024]).unwrap();
    std::fs::write(root.join("Documents/spec.pdf"), vec![3u8; 32 * 1024]).unwrap();
    std::fs::write(root.join("misc/raw.dat"), vec![4u8; 32 * 1024]).unwrap();

    let events: Arc<Mutex<Vec<ScanProgress>>> = Arc::new(Mutex::new(Vec::new()));
    let events_cb = Arc::clone(&events);
    let cb = move |p: ScanProgress| {
        events_cb.lock().unwrap().push(p);
    };

    let opts = ScanOptions::for_roots(vec![root.to_path_buf()]);
    let report = scan_filesystem(&opts, Some(&cb)).unwrap();

    assert!(report.category_bytes.get("dev_cache").copied().unwrap_or(0) >= 32 * 1024);
    assert!(
        report
            .category_bytes
            .get("build_artifacts")
            .copied()
            .unwrap_or(0)
            >= 32 * 1024
    );
    assert!(report.category_bytes.get("documents").copied().unwrap_or(0) >= 32 * 1024);
    assert!(report.category_bytes.get("other").copied().unwrap_or(0) >= 32 * 1024);

    let sum: u64 = report.category_bytes.values().sum();
    assert_eq!(sum, report.volume.accounted_bytes);

    let recorded = events.lock().unwrap();
    assert!(!recorded.is_empty());
    let last = recorded.last().unwrap();
    assert!(last.files_scanned >= 4);
    assert!(last.bytes_counted >= 128 * 1024);
}

#[test]
fn scanner_prunes_top_n_and_depth_and_keeps_snapshot_under_5mb() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    for i in 0..35 {
        let deep = root.join(format!("dir_{i:02}/l1/l2/l3/l4"));
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(deep.join("file.bin"), vec![0u8; (i + 1) * 4096]).unwrap();
    }

    let mut opts = ScanOptions::for_roots(vec![root.to_path_buf()]);
    opts.max_depth_in_snapshot = 2;
    opts.top_n_dirs = 15;
    let report = scan_filesystem(&opts, None).unwrap();

    assert!(report.top_dirs.len() <= 15);
    let root_entry = report.top_dirs.iter().find(|d| d.path == root).unwrap();
    // Depth 2 from root: root -> l1 -> l2 (no l3 under l2)
    for c1 in &root_entry.children {
        for c2 in &c1.children {
            assert!(
                c2.children.is_empty(),
                "children must be pruned at max_depth_in_snapshot=2"
            );
        }
    }

    let json = serde_json::to_vec(&report).unwrap();
    assert!(json.len() < 5 * 1024 * 1024);
}

#[test]
fn query_volume_overview_and_default_macos_options_work() {
    let home = Path::new("/Users/tester");
    let opts = ScanOptions::default_macos(home);
    assert_eq!(opts.max_depth_in_snapshot, 3);
    assert_eq!(opts.top_n_dirs, 200);
    assert!(opts.roots.contains(&home.to_path_buf()));
    assert!(opts.roots.contains(&PathBuf::from("/Applications")));
    assert!(opts.roots.contains(&PathBuf::from("/Library")));
    assert!(opts.roots.contains(&PathBuf::from("/opt")));
    assert!(opts.roots.contains(&PathBuf::from("/usr/local")));
    assert!(opts.roots.contains(&PathBuf::from("/private/var")));
    assert!(opts.skip_exact.contains(Path::new("/dev")));
    assert!(opts.skip_exact.contains(Path::new("/Volumes")));
    assert!(opts.skip_exact.contains(Path::new("/System/Volumes")));
    assert!(opts
        .skip_exact
        .contains(&home.join("Library/Developer/CoreDevice/DeviceFS")));

    let tmp = TempDir::new().unwrap();
    let vol = query_volume_overview(tmp.path());
    assert!(vol.total_bytes > 0);
    assert!(vol.used_bytes > 0);
    assert!(vol.total_bytes >= vol.free_bytes);
    assert_eq!(vol.accounted_bytes, 0);

    #[cfg(target_os = "macos")]
    {
        let data_vol = query_volume_overview(Path::new("/System/Volumes/Data"));
        assert_eq!(data_vol.mount_point, Path::new("/System/Volumes/Data"));
        assert!(data_vol.total_bytes > 0);
    }
}

#[test]
fn scanner_respects_skip_exact_and_inspect_rejects_symlinks_and_locked_dirs() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let keep = root.join("keep");
    let skip = root.join("skip_me");
    let locked = root.join("locked");
    std::fs::create_dir_all(&keep).unwrap();
    std::fs::create_dir_all(&skip).unwrap();
    std::fs::create_dir_all(&locked).unwrap();

    std::fs::write(keep.join("a.bin"), vec![1u8; 32 * 1024]).unwrap();
    std::fs::write(skip.join("b.bin"), vec![2u8; 256 * 1024]).unwrap();
    let symlink_dir = root.join("symlink_dir");
    std::os::unix::fs::symlink(&keep, &symlink_dir).unwrap();

    let mut opts = ScanOptions::for_roots(vec![root.to_path_buf()]);
    opts.skip_exact.insert(skip.clone());
    let report = scan_filesystem(&opts, None).unwrap();

    assert!(report.volume.accounted_bytes >= 32 * 1024);
    assert!(report.volume.accounted_bytes < 128 * 1024);
    assert!(!report.top_dirs.iter().any(|d| d.path == skip));

    let live = inspect_directory(&keep, 1, None).unwrap();
    assert!(live.physical_bytes >= 32 * 1024);
    assert!(inspect_directory(&symlink_dir, 1, None).is_err());

    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    let locked_res = inspect_directory(&locked, 1, None);
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(locked_res.is_err());
}

#[test]
fn overlapping_roots_do_not_double_count_and_relative_inspect_absolutizes_provenance() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let sub = root.join("nested");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::write(sub.join("unique_nlink1.bin"), vec![9u8; 64 * 1024]).unwrap();

    // Compare single-root scan vs overlapping [root, sub] scan (and [sub, root] reversed order).
    let single_report =
        scan_filesystem(&ScanOptions::for_roots(vec![root.to_path_buf()]), None).unwrap();
    let overlap_report = scan_filesystem(
        &ScanOptions::for_roots(vec![sub.clone(), root.to_path_buf()]),
        None,
    )
    .unwrap();
    assert_eq!(
        overlap_report.volume.accounted_bytes,
        single_report.volume.accounted_bytes
    );

    // Relative inspect_directory must absolutize path before saving into scan.inspected_paths
    let store = DataStore::new(tmp.path().join("store"));
    store.save_scan(&single_report).unwrap();
    let cwd = std::env::current_dir().unwrap();
    let rel_sub = if let Ok(r) = sub.strip_prefix(&cwd) {
        r.to_path_buf()
    } else {
        // Compute relative path from cwd via common ancestor
        let mut ups = PathBuf::new();
        for _ in cwd.components().skip(1) {
            ups.push("..");
        }
        ups.join(sub.strip_prefix("/").unwrap())
    };
    let summary = inspect_directory(&rel_sub, 1, Some((&store, &single_report.scan_id))).unwrap();
    assert!(summary.path.is_absolute());
    let reloaded = store.load_scan(&single_report.scan_id).unwrap();
    assert!(reloaded.inspected_paths.iter().all(|p| p.is_absolute()));
    assert!(
        disksage_core::safety::verify_scan_provenance(&sub, &reloaded).is_ok(),
        "provenance check must succeed after relative inspect_directory"
    );
}
