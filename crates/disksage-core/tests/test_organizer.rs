use disksage_core::models::{OrganizeItemKind, OrganizeSource};
use disksage_core::organizer::{
    compute_sha256, is_mac_package_bundle, scan_organize_sources, scan_target_skeleton,
    OrganizeScanOptions,
};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;
use tempfile::TempDir;

#[test]
fn organizer_recurses_wechat_keeps_bundles_and_folders_atomic_and_finds_duplicates() {
    let tmp = TempDir::new().unwrap();
    let wechat = tmp.path().join("wechat_file/2026-12");
    let downloads = tmp.path().join("Downloads");
    let docs = tmp.path().join("Documents");
    std::fs::create_dir_all(&wechat).unwrap();
    std::fs::create_dir_all(downloads.join("Deck.key/Data")).unwrap();
    std::fs::create_dir_all(downloads.join("ExtractedProject/src")).unwrap();
    std::fs::create_dir_all(docs.join("项目归档/示例项目")).unwrap();
    std::fs::create_dir_all(docs.join("合同归档")).unwrap();

    // Identical PDF in both WeChat and Downloads -> must form one duplicate group
    let pdf_bytes = b"%PDF-1.7 identical contract payload".repeat(100);
    std::fs::write(wechat.join("示例项目_架构.pdf"), &pdf_bytes).unwrap();
    std::fs::write(downloads.join("示例项目_架构.pdf"), &pdf_bytes).unwrap();
    // Atomic macOS bundle & atomic subfolder in Downloads (must NOT recurse into them)
    std::fs::write(downloads.join("Deck.key/Data/slide.jpg"), vec![7u8; 4096]).unwrap();
    std::fs::write(
        downloads.join("ExtractedProject/src/main.rs"),
        "fn main(){}",
    )
    .unwrap();
    // Temp download must be ignored
    std::fs::write(downloads.join("partial.crdownload"), vec![0u8; 2048]).unwrap();

    let opts = OrganizeScanOptions {
        wechat_roots: vec![tmp.path().join("wechat_file")],
        scattered_sources: vec![(OrganizeSource::Downloads, downloads.clone())],
        target_root: docs.clone(),
        min_file_bytes: 1024,
    };
    let res = scan_organize_sources(&opts).unwrap();

    assert_eq!(res.duplicate_groups.len(), 1);
    assert_eq!(res.duplicates_reclaimable_bytes, pdf_bytes.len() as u64);
    assert!(res
        .items
        .iter()
        .any(|i| i.name == "Deck.key" && i.kind == OrganizeItemKind::MacPackageBundle));
    assert!(res
        .items
        .iter()
        .any(|i| i.name == "ExtractedProject" && i.kind == OrganizeItemKind::AtomicFolder));
    assert!(!res
        .items
        .iter()
        .any(|i| i.name == "slide.jpg" || i.name == "main.rs" || i.name == "partial.crdownload"));
    assert!(res
        .target_skeleton
        .contains(&"项目归档/示例项目".to_string()));
    assert!(res.target_skeleton.contains(&"合同归档".to_string()));
}

#[test]
fn default_macos_detects_wechat_3x_4x_scattered_sources_and_skips_symlinks() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();

    // WeChat 3.x path
    let v3_file = home.join(
        "Library/Containers/com.tencent.xinWeChat/Data/Library/Application Support/com.tencent.xinWeChat/abc123/Message/MessageTemp/chat01/File/2026-12",
    );
    std::fs::create_dir_all(&v3_file).unwrap();
    std::fs::write(v3_file.join("v3_spec.pdf"), b"%PDF-v3").unwrap();

    // WeChat 4.x path
    let v4_file = home.join(
        "Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files/wxid_demo/msg/file/2026-12",
    );
    std::fs::create_dir_all(&v4_file).unwrap();
    std::fs::write(v4_file.join("v4_drawing.dwg"), b"ACAD-DWG").unwrap();

    // Scattered sources
    let downloads = home.join("Downloads");
    let desktop = home.join("Desktop");
    let docs = home.join("Documents");
    std::fs::create_dir_all(&downloads).unwrap();
    std::fs::create_dir_all(&desktop).unwrap();
    std::fs::create_dir_all(docs.join("Work/Sub")).unwrap();

    std::fs::write(downloads.join("archive.zip"), b"PK\x03\x04").unwrap();
    std::fs::write(desktop.join("notes.docx"), b"docx-bytes").unwrap();
    std::fs::write(docs.join("unfiled.xlsx"), b"xlsx-bytes").unwrap();

    // Symlink traps must never be followed
    let outside = tmp.path().join("outside_secret");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("secret.pdf"), b"%PDF-secret").unwrap();
    symlink(&outside, v3_file.join("linked_dir")).unwrap();
    symlink(outside.join("secret.pdf"), downloads.join("linked.pdf")).unwrap();

    let opts = OrganizeScanOptions::default_macos(home, docs.clone());
    assert_eq!(opts.min_file_bytes, 1_048_576);
    assert_eq!(opts.wechat_roots.len(), 2);

    let res = scan_organize_sources(&opts).unwrap();
    assert!(res
        .items
        .iter()
        .any(|i| i.name == "v3_spec.pdf" && i.source == OrganizeSource::WeChat));
    assert!(res
        .items
        .iter()
        .any(|i| i.name == "v4_drawing.dwg" && i.source == OrganizeSource::WeChat));
    assert!(res
        .items
        .iter()
        .any(|i| i.name == "archive.zip" && i.source == OrganizeSource::Downloads));
    assert!(res
        .items
        .iter()
        .any(|i| i.name == "notes.docx" && i.source == OrganizeSource::Desktop));
    assert!(res
        .items
        .iter()
        .any(|i| i.name == "unfiled.xlsx" && i.source == OrganizeSource::DocumentsRoot));
    assert!(!res
        .items
        .iter()
        .any(|i| i.name == "secret.pdf" || i.name == "linked.pdf" || i.name == "linked_dir"));
}

#[test]
fn wechat_permission_denied_records_blindspot_with_full_disk_access_guidance() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let wechat_data = home.join("Library/Containers/com.tencent.xinWeChat/Data");
    std::fs::create_dir_all(wechat_data.join("Documents/xwechat_files")).unwrap();
    std::fs::create_dir_all(home.join("Documents")).unwrap();

    std::fs::set_permissions(&wechat_data, std::fs::Permissions::from_mode(0o000)).unwrap();
    let opts = OrganizeScanOptions::default_macos(home, home.join("Documents"));
    let res = scan_organize_sources(&opts);
    // Always restore permissions before asserting so TempDir cleans up cleanly.
    std::fs::set_permissions(&wechat_data, std::fs::Permissions::from_mode(0o755)).unwrap();

    let res = res.unwrap();
    assert!(
        res.blindspots.iter().any(|b| {
            b.path == wechat_data
                && b.kind == "tcc_wechat"
                && b.guidance.contains("Full Disk Access")
        }),
        "expected tcc_wechat blindspot with Full Disk Access guidance, got: {:?}",
        res.blindspots
    );
}

#[test]
fn filters_min_bytes_always_included_extensions_and_ignores_temp_files() {
    let tmp = TempDir::new().unwrap();
    let downloads = tmp.path().join("Downloads");
    let docs = tmp.path().join("Documents");
    std::fs::create_dir_all(&downloads).unwrap();
    std::fs::create_dir_all(&docs).unwrap();

    // Ignored system/partial files even if large
    std::fs::write(downloads.join(".DS_Store"), vec![1u8; 2_000_000]).unwrap();
    std::fs::write(downloads.join("movie.mp4.crdownload"), vec![2u8; 2_000_000]).unwrap();
    std::fs::write(downloads.join("ubuntu.iso.part"), vec![3u8; 2_000_000]).unwrap();
    std::fs::write(downloads.join("scratch.tmp"), vec![4u8; 2_000_000]).unwrap();

    // Small non-doc file must be excluded (< 1_048_576)
    std::fs::write(downloads.join("small_note.txt"), b"hello").unwrap();
    // Large non-doc file >= min_file_bytes must be included
    std::fs::write(downloads.join("installer.dmg"), vec![5u8; 1_100_000]).unwrap();

    // Small always-included extensions (case-insensitive check too)
    let always_names = [
        "a.PDF",
        "b.docx",
        "c.xlsx",
        "d.pptx",
        "e.zip",
        "f.rar",
        "g.7z",
        "h.dwg",
        "i.dxf",
        "j.step",
        "k.stp",
        "l.key",
        "m.pages",
        "n.numbers",
    ];
    for name in always_names {
        std::fs::write(downloads.join(name), b"payload").unwrap();
    }

    let opts = OrganizeScanOptions {
        wechat_roots: vec![],
        scattered_sources: vec![(OrganizeSource::Downloads, downloads)],
        target_root: docs,
        min_file_bytes: 1_048_576,
    };
    let res = scan_organize_sources(&opts).unwrap();

    for ignored in [
        ".DS_Store",
        "movie.mp4.crdownload",
        "ubuntu.iso.part",
        "scratch.tmp",
        "small_note.txt",
    ] {
        assert!(
            !res.items.iter().any(|i| i.name == ignored),
            "unexpected item: {ignored}"
        );
    }
    assert!(res.items.iter().any(|i| i.name == "installer.dmg"));
    for name in always_names {
        assert!(
            res.items.iter().any(|i| i.name == name),
            "expected always-included file: {name}"
        );
    }
    let pdf_item = res.items.iter().find(|i| i.name == "a.PDF").unwrap();
    assert_eq!(pdf_item.ext, "pdf");
}

#[test]
fn deduplication_distinguishes_middle_bytes_handles_triplicates_and_skips_zero_byte_files() {
    let tmp = TempDir::new().unwrap();
    let wechat = tmp.path().join("wechat");
    let downloads = tmp.path().join("Downloads");
    let docs = tmp.path().join("Documents");
    std::fs::create_dir_all(&wechat).unwrap();
    std::fs::create_dir_all(&downloads).unwrap();
    std::fs::create_dir_all(&docs).unwrap();

    // Two 0-byte PDFs must NOT be marked as duplicates
    std::fs::write(wechat.join("empty1.pdf"), b"").unwrap();
    std::fs::write(downloads.join("empty2.pdf"), b"").unwrap();

    // Two >8 KiB files sharing identical first 4 KiB and last 4 KiB, differing ONLY in middle
    let mut mid_a = vec![b'A'; 16 * 1024];
    let mut mid_b = vec![b'A'; 16 * 1024];
    mid_a[8192] = b'X';
    mid_b[8192] = b'Y';
    std::fs::write(downloads.join("same_edges_1.bin"), &mid_a).unwrap();
    std::fs::write(downloads.join("same_edges_2.bin"), &mid_b).unwrap();

    // Triplicate file: 1 in WeChat + 2 in Downloads -> 1 group, 2 redundant copies
    let tri_bytes = vec![0x5Au8; 20_000];
    std::fs::write(wechat.join("spec.pdf"), &tri_bytes).unwrap();
    std::fs::write(downloads.join("spec.pdf"), &tri_bytes).unwrap();
    std::fs::write(downloads.join("spec_copy.pdf"), &tri_bytes).unwrap();

    let opts = OrganizeScanOptions {
        wechat_roots: vec![wechat.clone()],
        scattered_sources: vec![(OrganizeSource::Downloads, downloads.clone())],
        target_root: docs,
        min_file_bytes: 1024,
    };
    let res = scan_organize_sources(&opts).unwrap();

    assert_eq!(res.duplicate_groups.len(), 1);
    let (group_id, ids) = res.duplicate_groups.iter().next().unwrap();
    assert_eq!(ids.len(), 3);
    assert_eq!(
        res.duplicates_reclaimable_bytes,
        (tri_bytes.len() as u64) * 2
    );

    let expected_sha = compute_sha256(&wechat.join("spec.pdf")).unwrap();
    for item in res.items.iter().filter(|i| i.name.starts_with("spec")) {
        assert_eq!(item.sha256.as_deref(), Some(expected_sha.as_str()));
        assert_eq!(item.duplicate_group.as_deref(), Some(group_id.as_str()));
    }

    for item in res
        .items
        .iter()
        .filter(|i| i.name.starts_with("same_edges"))
    {
        assert!(item.duplicate_group.is_none());
        assert!(item.sha256.is_some());
    }

    for item in res.items.iter().filter(|i| i.name.starts_with("empty")) {
        assert!(item.duplicate_group.is_none());
        assert!(item.sha256.is_none());
    }

    // compute_sha256 must refuse symlinks
    let link = downloads.join("link_to_spec.pdf");
    symlink(downloads.join("spec.pdf"), &link).unwrap();
    assert!(compute_sha256(&link).is_err());
}

#[test]
fn package_bundles_atomic_folder_summary_hint_and_target_skeleton_depth() {
    let tmp = TempDir::new().unwrap();
    let downloads = tmp.path().join("Downloads");
    let docs = tmp.path().join("Documents");
    std::fs::create_dir_all(&downloads).unwrap();
    std::fs::create_dir_all(&docs).unwrap();

    // All 9 macOS package bundle extensions
    let bundle_names = [
        "MyApp.app",
        "Report.pages",
        "Deck.key",
        "Budget.numbers",
        "Note.rtfd",
        "Installer.pkg",
        "Plugin.bundle",
        "Proj.xcodeproj",
        "Photos.photoslibrary",
    ];
    for name in bundle_names {
        let p = downloads.join(name);
        std::fs::create_dir_all(p.join("Contents")).unwrap();
        std::fs::write(p.join("Contents/data.bin"), vec![1u8; 512]).unwrap();
        assert!(is_mac_package_bundle(&p));
    }
    assert!(!is_mac_package_bundle(Path::new("PlainFolder")));

    // Atomic folder with 7 children -> summary_hint includes size, child count, and first 5 names only
    let folder = downloads.join("ClientAssets");
    std::fs::create_dir_all(&folder).unwrap();
    for name in [
        "f1.txt", "f2.txt", "f3.txt", "f4.txt", "f5.txt", "f6.txt", "f7.txt",
    ] {
        std::fs::write(folder.join(name), vec![b'a'; 100]).unwrap();
    }

    // Target skeleton with depth 1, 2, 3, hidden dir, and package bundle
    std::fs::create_dir_all(docs.join("Projects/Alpha/DeepLevel3")).unwrap();
    std::fs::create_dir_all(docs.join("Finance")).unwrap();
    std::fs::create_dir_all(docs.join(".hidden_meta/inner")).unwrap();
    std::fs::create_dir_all(docs.join("Embedded.xcodeproj/xcshareddata")).unwrap();

    let opts = OrganizeScanOptions {
        wechat_roots: vec![],
        scattered_sources: vec![(OrganizeSource::Downloads, downloads)],
        target_root: docs.clone(),
        min_file_bytes: 1_048_576,
    };
    let res = scan_organize_sources(&opts).unwrap();

    for name in bundle_names {
        assert!(
            res.items
                .iter()
                .any(|i| i.name == name && i.kind == OrganizeItemKind::MacPackageBundle),
            "expected bundle: {name}"
        );
    }

    let folder_item = res.items.iter().find(|i| i.name == "ClientAssets").unwrap();
    assert_eq!(folder_item.kind, OrganizeItemKind::AtomicFolder);
    assert_eq!(folder_item.size_bytes, 700);
    let hint = folder_item.summary_hint.as_deref().unwrap();
    assert!(hint.contains("700 B"), "hint={hint}");
    assert!(hint.contains("7"), "hint={hint}");
    for expected in ["f1.txt", "f2.txt", "f3.txt", "f4.txt", "f5.txt"] {
        assert!(hint.contains(expected), "expected {expected} in {hint}");
    }
    assert!(!hint.contains("f6.txt") && !hint.contains("f7.txt"));

    let skel = scan_target_skeleton(&docs, 2);
    assert!(skel.contains(&"Finance".to_string()));
    assert!(skel.contains(&"Projects".to_string()));
    assert!(skel.contains(&"Projects/Alpha".to_string()));
    assert!(!skel.iter().any(|s| s.contains("DeepLevel3")));
    assert!(!skel.iter().any(|s| s.contains(".hidden_meta")));
    assert!(!skel.iter().any(|s| s.contains("Embedded.xcodeproj")));
}

#[test]
fn unreadable_duplicate_candidate_records_blindspot_and_atomic_folder_ignores_symlinks() {
    let tmp = TempDir::new().unwrap();
    let downloads = tmp.path().join("Downloads");
    let docs = tmp.path().join("Documents");
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&downloads).unwrap();
    std::fs::create_dir_all(&docs).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    // compute_sha256 must reject directories and missing paths
    assert!(compute_sha256(&downloads).is_err());
    assert!(compute_sha256(&downloads.join("missing.pdf")).is_err());

    // Atomic folder with an empty subfolder and a symlink to an external large file
    std::fs::write(outside.join("giant.bin"), vec![9u8; 50_000]).unwrap();
    let folder = downloads.join("BundleWithLink");
    std::fs::create_dir_all(folder.join("empty_sub")).unwrap();
    std::fs::write(folder.join("real.txt"), vec![1u8; 250]).unwrap();
    symlink(outside.join("giant.bin"), folder.join("link_out.bin")).unwrap();

    // Two same-sized PDFs where one is 0o000 (triggers permission blindspot during hashing)
    let readable = downloads.join("open.pdf");
    let locked = downloads.join("locked.pdf");
    std::fs::write(&readable, vec![3u8; 10_000]).unwrap();
    std::fs::write(&locked, vec![3u8; 10_000]).unwrap();
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();

    let opts = OrganizeScanOptions {
        wechat_roots: vec![],
        scattered_sources: vec![(OrganizeSource::Downloads, downloads.clone())],
        target_root: docs,
        min_file_bytes: 1_048_576,
    };
    let res = scan_organize_sources(&opts);
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o644)).unwrap();

    let res = res.unwrap();
    let folder_item = res
        .items
        .iter()
        .find(|i| i.name == "BundleWithLink")
        .unwrap();
    assert_eq!(folder_item.size_bytes, 250);
    assert!(res.duplicate_groups.is_empty());
    assert!(res
        .blindspots
        .iter()
        .any(|b| b.path == locked && b.guidance.contains("Full Disk Access")));
}

#[test]
fn target_root_as_scattered_source_excludes_existing_category_subdirs_but_keeps_loose_files_and_bundles(
) {
    let tmp = TempDir::new().unwrap();
    let docs = tmp.path().join("Documents");
    std::fs::create_dir_all(docs.join("项目归档/子项目")).unwrap();
    std::fs::create_dir_all(docs.join("合同归档")).unwrap();
    std::fs::create_dir_all(docs.join("Deck.key/Data")).unwrap();
    std::fs::write(docs.join("项目归档/子项目/doc.pdf"), b"%PDF-nested").unwrap();
    std::fs::write(docs.join("Deck.key/Data/slide.jpg"), vec![1u8; 2048]).unwrap();
    std::fs::write(docs.join("loose.pdf"), b"%PDF-loose").unwrap();

    // Alias one path through /private/var (when TempDir sits in /var) to verify alias matching.
    let docs_str = docs.to_string_lossy();
    let aliased_docs = if let Some(rest) = docs_str.strip_prefix("/var/") {
        Path::new("/private/var").join(rest)
    } else if let Some(rest) = docs_str.strip_prefix("/private/var/") {
        Path::new("/var").join(rest)
    } else {
        docs.clone()
    };

    let opts = OrganizeScanOptions {
        wechat_roots: vec![],
        scattered_sources: vec![(OrganizeSource::DocumentsRoot, aliased_docs)],
        target_root: docs.clone(),
        min_file_bytes: 1_048_576,
    };
    let res = scan_organize_sources(&opts).unwrap();

    assert!(res.target_skeleton.contains(&"项目归档".to_string()));
    assert!(res.target_skeleton.contains(&"项目归档/子项目".to_string()));
    assert!(res.target_skeleton.contains(&"合同归档".to_string()));

    assert!(
        !res.items
            .iter()
            .any(|i| i.name == "项目归档" || i.name == "合同归档"),
        "existing category folders in target_root must NOT appear in scattered items: {:?}",
        res.items
    );
    assert!(res
        .items
        .iter()
        .any(|i| i.name == "loose.pdf" && i.kind == OrganizeItemKind::RegularFile));
    assert!(res
        .items
        .iter()
        .any(|i| i.name == "Deck.key" && i.kind == OrganizeItemKind::MacPackageBundle));
}
