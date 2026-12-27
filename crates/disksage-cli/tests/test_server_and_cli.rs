use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use disksage_cli::server::{build_router, ServerState, SseEvent};
use disksage_core::models::{
    AppConfig, CleanupAction, CleanupCandidate, CleanupPlan, RiskTier, SafetyFlags, ScanReport,
};
use disksage_core::store::DataStore;
use futures_util::StreamExt;
use serde_json::{json, Value};
use std::process::Command;
use std::sync::Arc;
use tempfile::TempDir;
use tower::ServiceExt;

async fn read_body_text(resp: axum::response::Response) -> String {
    let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

async fn read_body_json(resp: axum::response::Response) -> Value {
    let text = read_body_text(resp).await;
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("invalid JSON {e}: {text}"))
}

#[tokio::test]
async fn api_rejects_missing_token_and_foreign_origin_and_masks_api_key() {
    let tmp = TempDir::new().unwrap();
    let store = DataStore::new(tmp.path().join("store"));
    let mut cfg = AppConfig::default_for_home(tmp.path());
    cfg.ai_api_key = Some("sk-super-secret".into());
    store.save_config(&cfg).unwrap();

    let state = Arc::new(ServerState::new(
        store,
        tmp.path().to_path_buf(),
        "tok-123456".into(),
    ));
    let app = build_router(state);

    // Missing token -> 401
    let r1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/clean/execute")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        r1.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    // Valid token but evil Origin -> 403
    let r2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/clean/execute")
                .header("X-DiskSage-Token", "tok-123456")
                .header("Origin", "https://evil.example")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::FORBIDDEN);

    // GET /api/config with valid token must mask plaintext API key
    let r3 = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/config")
                .header("X-DiskSage-Token", "tok-123456")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::OK);
    assert_eq!(
        r3.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let text = read_body_text(r3).await;
    assert!(!text.contains("sk-super-secret"));
    assert!(text.contains("\"has_api_key\":true"));
}

#[tokio::test]
async fn health_is_unauthenticated_and_dns_rebinding_host_and_bad_origins_are_blocked() {
    let tmp = TempDir::new().unwrap();
    let store = DataStore::new(tmp.path().join("store"));
    let state = Arc::new(ServerState::new(
        store,
        tmp.path().to_path_buf(),
        "secret-token-xyz".into(),
    ));
    let app = build_router(state);

    // GET /api/health works without token
    let health = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/health")
                .header("Host", "127.0.0.1:8787")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    assert_eq!(
        health
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let health_json = read_body_json(health).await;
    assert_eq!(health_json, json!({ "ok": true }));

    // DNS rebinding Host header -> 403 even with valid token
    for bad_host in [
        "evil.example:8787",
        "127.0.0.1.evil.example:8787",
        "localhost.evil.com",
        "192.168.1.50:8787",
        "",
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/config")
                    .header("Host", bad_host)
                    .header("X-DiskSage-Token", "secret-token-xyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "Host {bad_host:?} should be rejected with 403"
        );
    }

    // Foreign/tricky Origin headers -> 403
    for bad_origin in [
        "null",
        "https://127.0.0.1:8787",
        "https://localhost:8787",
        "http://127.0.0.1.evil.com:8787",
        "http://localhost@evil.com:8787",
        "http://127.0.0.1:8787/path",
        "http://127.0.0.1:0",
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/config")
                    .header("Origin", bad_origin)
                    .header("X-DiskSage-Token", "secret-token-xyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "Origin {bad_origin:?} should be rejected with 403"
        );
    }

    // Valid localhost Origin + Host -> 200
    for (good_host, good_origin) in [
        ("127.0.0.1:8787", "http://127.0.0.1:8787"),
        ("localhost:8787", "http://localhost:8787"),
        ("localhost", "http://localhost"),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/config")
                    .header("Host", good_host)
                    .header("Origin", good_origin)
                    .header("X-DiskSage-Token", "secret-token-xyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
}

#[tokio::test]
async fn sse_allows_query_token_only_on_events_and_rejects_query_token_on_other_routes() {
    let tmp = TempDir::new().unwrap();
    let store = DataStore::new(tmp.path().join("store"));
    let state = Arc::new(ServerState::new(
        store,
        tmp.path().to_path_buf(),
        "sse-tok-999".into(),
    ));
    let app = build_router(state.clone());

    // ?token= MUST be rejected on non-SSE endpoints (POST & GET)
    let post_q = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/scan?token=sse-tok-999")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(post_q.status(), StatusCode::UNAUTHORIZED);

    let get_q = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/config?token=sse-tok-999")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_q.status(), StatusCode::UNAUTHORIZED);

    // Wrong token on /api/events -> 401
    let bad_sse = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/events?token=wrong-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_sse.status(), StatusCode::UNAUTHORIZED);

    // Valid ?token= on GET /api/events -> 200 SSE stream and receives broadcast event
    let sse_resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/events?token=sse-tok-999")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    let ctype = sse_resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        ctype.contains("text/event-stream"),
        "unexpected content-type: {ctype}"
    );

    let _ = state.events_tx.send(SseEvent {
        event: "test_ping".into(),
        data: json!({ "hello": "disksage" }),
    });

    let mut body_stream = sse_resp.into_body().into_data_stream();
    let mut collected = String::new();
    for _ in 0..4 {
        if let Some(Ok(chunk)) = body_stream.next().await {
            collected.push_str(&String::from_utf8_lossy(&chunk));
            if collected.contains("test_ping") {
                break;
            }
        } else {
            break;
        }
    }
    assert!(
        collected.contains("event: test_ping") && collected.contains("disksage"),
        "expected SSE event in stream, got: {collected:?}"
    );
}

#[tokio::test]
async fn scan_inspect_and_clean_preview_execute_enforce_provenance_and_tier3() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let store = DataStore::new(tmp.path().join("store"));
    let work_dir = home.join("work_area");
    let nested_dir = work_dir.join("sub_cache");
    std::fs::create_dir_all(&nested_dir).unwrap();
    let target_file = nested_dir.join("dump.bin");
    std::fs::write(&target_file, vec![42u8; 8192]).unwrap();

    let state = Arc::new(ServerState::new(
        store.clone(),
        home.clone(),
        "scan-tok-123".into(),
    ));
    let mut sse_rx = state.events_tx.subscribe();
    let app = build_router(state);

    // Initially no scan -> null
    let latest_empty = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/scan/latest")
                .header("X-DiskSage-Token", "scan-tok-123")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(latest_empty.status(), StatusCode::OK);
    assert_eq!(read_body_json(latest_empty).await, Value::Null);

    // POST /api/scan
    let scan_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/scan")
                .header("X-DiskSage-Token", "scan-tok-123")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "paths": [work_dir.to_string_lossy()] }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(scan_resp.status(), StatusCode::OK);
    let scan_json = read_body_json(scan_resp).await;
    let scan_id = scan_json["scan_id"].as_str().unwrap().to_string();

    // GET /api/scan/latest now returns the persisted scan
    let latest = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/scan/latest")
                .header("X-DiskSage-Token", "scan-tok-123")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(latest.status(), StatusCode::OK);
    assert_eq!(read_body_json(latest).await["scan_id"], scan_id);

    // GET /api/inspect registers provenance and returns DirSummary
    let inspect_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/api/inspect?path={}&scan_id={}",
                    nested_dir.to_string_lossy(),
                    scan_id
                ))
                .header("X-DiskSage-Token", "scan-tok-123")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(inspect_resp.status(), StatusCode::OK);
    let inspect_json = read_body_json(inspect_resp).await;
    assert_eq!(inspect_json["file_count"], 1);

    // Provenance enforcement: unscanned path must be rejected
    let evil_unscanned = tmp.path().join("never_scanned_dir");
    std::fs::create_dir_all(&evil_unscanned).unwrap();
    let bad_preview = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/clean/preview")
                .header("X-DiskSage-Token", "scan-tok-123")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "scan_id": scan_id,
                        "paths": [evil_unscanned.to_string_lossy()]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        bad_preview.status().is_client_error(),
        "unscanned path should be rejected, got {}",
        bad_preview.status()
    );
    assert!(evil_unscanned.exists());

    // Tier 3 hard block via persisted plan
    let protected_dir = home.join("protected_work");
    std::fs::create_dir_all(&protected_dir).unwrap();
    let mut scan_report = ScanReport::empty_for_test("scan-tier3-test".into(), &home);
    let tier3_cand = CleanupCandidate::for_test(
        "cand-tier3",
        &protected_dir,
        RiskTier::Tier3Protected,
        CleanupAction::Remove,
        SafetyFlags::default(),
    );
    scan_report.candidates.push(tier3_cand.clone());
    store.save_scan(&scan_report).unwrap();
    let tier3_plan = CleanupPlan {
        plan_id: "plan-tier3-test".into(),
        scan_id: scan_report.scan_id.clone(),
        created_at: chrono::Utc::now().to_rfc3339(),
        items: vec![tier3_cand],
    };
    store.save_cleanup_plan(&tier3_plan).unwrap();

    let tier3_exec = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/clean/execute")
                .header("X-DiskSage-Token", "scan-tok-123")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "plan_id": "plan-tier3-test",
                        "item_ids": ["cand-tier3"]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tier3_exec.status(), StatusCode::OK);
    let tier3_json = read_body_json(tier3_exec).await;
    assert_eq!(tier3_json["outcomes"][0]["status"], "refused_protected");
    assert!(protected_dir.exists());

    // Preview on valid inspected target_file -> dry_run=true, file still exists
    let preview = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/clean/preview")
                .header("X-DiskSage-Token", "scan-tok-123")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "scan_id": scan_id,
                        "paths": [target_file.to_string_lossy()]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(preview.status(), StatusCode::OK);
    let preview_json = read_body_json(preview).await;
    assert_eq!(preview_json["dry_run"], true);
    let plan_id = preview_json["plan_id"].as_str().unwrap().to_string();
    assert!(target_file.exists());

    // Execute with plan_id -> actually executes (dry_run=false) and removes file inside TempDir
    let exec = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/clean/execute")
                .header("X-DiskSage-Token", "scan-tok-123")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "plan_id": plan_id, "permanent_tier2": true }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(exec.status(), StatusCode::OK);
    let exec_json = read_body_json(exec).await;
    assert_eq!(exec_json["dry_run"], false);
    assert_eq!(exec_json["outcomes"][0]["status"], "removed");
    assert!(!target_file.exists());

    let mut emitted_events = Vec::new();
    while let Ok(ev) = sse_rx.try_recv() {
        emitted_events.push(ev.event);
    }
    assert!(emitted_events.contains(&"scan_started".to_string()));
    assert!(emitted_events.contains(&"scan_completed".to_string()));
    assert!(emitted_events.contains(&"clean_started".to_string()));
    assert!(emitted_events.contains(&"clean_completed".to_string()));
}

#[tokio::test]
async fn organize_scan_preview_execute_runs_and_undo_work() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let store = DataStore::new(tmp.path().join("store"));
    let downloads = home.join("Downloads");
    let target_root = home.join("Documents");
    std::fs::create_dir_all(&downloads).unwrap();
    std::fs::create_dir_all(&target_root).unwrap();

    let src_pdf = downloads.join("report_2026.pdf");
    std::fs::write(&src_pdf, b"%PDF-1.4 sample content for organize").unwrap();

    let mut cfg = AppConfig::default_for_home(&home);
    cfg.organize_target_root = target_root.clone();
    store.save_config(&cfg).unwrap();

    let state = Arc::new(ServerState::new(store, home.clone(), "org-tok-123".into()));
    let app = build_router(state);

    // Organize scan rejects protected target_root
    let bad_org_scan = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/organize/scan")
                .header("X-DiskSage-Token", "org-tok-123")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "target_root": home.join(".ssh").to_string_lossy() }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(bad_org_scan.status().is_client_error());

    // Valid organize scan
    let org_scan = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/organize/scan")
                .header("X-DiskSage-Token", "org-tok-123")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(org_scan.status(), StatusCode::OK);
    let org_scan_json = read_body_json(org_scan).await;
    let item_id = org_scan_json["items"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Organize preview rejects protected target_root
    let bad_preview = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/organize/preview")
                .header("X-DiskSage-Token", "org-tok-123")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "target_root": "/System",
                        "proposals": [{ "item_id": item_id, "dest_dir": "/System/Reports" }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(bad_preview.status().is_client_error());

    // Valid organize preview -> dry_run=true, file stays in Downloads
    let preview = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/organize/preview")
                .header("X-DiskSage-Token", "org-tok-123")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "target_root": target_root.to_string_lossy(),
                        "proposals": [{ "item_id": item_id, "dest_dir": "Reports", "action": "move" }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(preview.status(), StatusCode::OK);
    let preview_json = read_body_json(preview).await;
    assert_eq!(preview_json["dry_run"], true);
    let plan_id = preview_json["plan_id"].as_str().unwrap().to_string();
    assert!(src_pdf.exists());

    // Execute organize plan -> moves file
    let exec = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/organize/execute")
                .header("X-DiskSage-Token", "org-tok-123")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "plan_id": plan_id }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(exec.status(), StatusCode::OK);
    let exec_json = read_body_json(exec).await;
    assert_eq!(exec_json["dry_run"], false);
    assert_eq!(exec_json["succeeded_count"], 1);
    let run_id = exec_json["run_id"].as_str().unwrap().to_string();
    assert!(!src_pdf.exists());
    assert!(target_root.join("Reports/report_2026.pdf").exists());

    // GET /api/runs lists the run
    let runs = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/runs")
                .header("X-DiskSage-Token", "org-tok-123")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(runs.status(), StatusCode::OK);
    let runs_json = read_body_json(runs).await;
    assert_eq!(runs_json["runs"][0]["run_id"], run_id);

    // POST /api/undo/:run_id restores file
    let undo = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/undo/{run_id}"))
                .header("X-DiskSage-Token", "org-tok-123")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(undo.status(), StatusCode::OK);
    let undo_json = read_body_json(undo).await;
    assert_eq!(undo_json["restored_count"], 1);
    assert!(src_pdf.exists());
    assert!(!target_root.join("Reports/report_2026.pdf").exists());

    // Unknown undo run_id -> 404 Not Found
    let missing_undo = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/undo/run-does-not-exist")
                .header("X-DiskSage-Token", "org-tok-123")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_undo.status(), StatusCode::NOT_FOUND);

    // WeChat source file is locked to CopyVerify even if action="move" is requested
    let wechat_dir = home.join(
        "Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files/wxid/msg/file",
    );
    std::fs::create_dir_all(&wechat_dir).unwrap();
    let wx_file = wechat_dir.join("wechat_invoice.pdf");
    std::fs::write(&wx_file, b"%PDF-wechat-source").unwrap();

    let wx_exec = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/organize/execute")
                .header("X-DiskSage-Token", "org-tok-123")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "target_root": target_root.to_string_lossy(),
                        "proposals": [{
                            "source_path": wx_file.to_string_lossy(),
                            "dest_dir": "Invoices",
                            "action": "move"
                        }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wx_exec.status(), StatusCode::OK);
    let wx_json = read_body_json(wx_exec).await;
    assert_eq!(wx_json["outcomes"][0]["status"], "copied_verified");
    assert!(
        wx_file.exists(),
        "WeChat source must NEVER be moved/deleted"
    );
    assert!(target_root.join("Invoices/wechat_invoice.pdf").exists());
}

#[tokio::test]
async fn config_update_snippet_and_embedded_web_assets_work() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let store = DataStore::new(tmp.path().join("store"));
    let mut cfg = AppConfig::default_for_home(&home);
    cfg.ai_api_key = Some("sk-initial-key".into());
    store.save_config(&cfg).unwrap();

    let state = Arc::new(ServerState::new(
        store.clone(),
        home.clone(),
        "cfg-tok-456".into(),
    ));
    let app = build_router(state);

    // Reject protected target_root
    let bad_put = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/config")
                .header("X-DiskSage-Token", "cfg-tok-456")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "organize_target_root": "/System" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(bad_put.status().is_client_error());

    // Empty/omitted/*** ai_api_key preserves existing key
    let archive_dir = home.join("Archive");
    std::fs::create_dir_all(&archive_dir).unwrap();
    let ok_put = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/config")
                .header("X-DiskSage-Token", "cfg-tok-456")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "ai_model": "gpt-4.1-mini",
                        "ai_api_key": "***",
                        "organize_target_root": archive_dir.to_string_lossy()
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_put.status(), StatusCode::OK);
    let put_text = read_body_text(ok_put).await;
    assert!(!put_text.contains("sk-initial-key"));
    assert!(put_text.contains("\"has_api_key\":true"));
    assert_eq!(
        store.load_config().unwrap().ai_api_key.as_deref(),
        Some("sk-initial-key")
    );

    // Reject Gemini model with slash
    let bad_gemini = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/config")
                .header("X-DiskSage-Token", "cfg-tok-456")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "ai_provider": "gemini", "ai_model": "org/gemini-2.5" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_gemini.status(), StatusCode::BAD_REQUEST);

    // Explicitly clear API key
    let clear_put = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/config")
                .header("X-DiskSage-Token", "cfg-tok-456")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "clear_api_key": true }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(clear_put.status(), StatusCode::OK);
    let clear_json = read_body_json(clear_put).await;
    assert_eq!(clear_json["has_api_key"], false);
    assert_eq!(store.load_config().unwrap().ai_api_key, None);

    // GET /api/mcp-snippet
    let snippet = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/mcp-snippet")
                .header("X-DiskSage-Token", "cfg-tok-456")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(snippet.status(), StatusCode::OK);
    let snippet_json = read_body_json(snippet).await;
    assert_eq!(snippet_json["args"], json!(["mcp"]));
    assert!(snippet_json["claude_code"]["mcpServers"]["disksage"]["command"].is_string());
    assert!(snippet_json["cursor"]["mcpServers"]["disksage"]["command"].is_string());
    assert!(snippet_json["antigravity"]["mcpServers"]["disksage"]["command"].is_string());

    // GET / serves embedded web/index.html, GET /style.css, GET /app.js
    let index = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(index.status(), StatusCode::OK);
    let index_ctype = index
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    assert!(
        index_ctype.contains("text/html"),
        "unexpected index content-type: {index_ctype}"
    );
    let index_html = read_body_text(index).await;
    assert!(!index_html.is_empty());
    assert!(index_html.contains("DiskSage"));
    assert!(
        index_html.contains("总览")
            && index_html.contains("深度清理")
            && index_html.contains("归类整理")
    );

    let css = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/style.css")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(css.status(), StatusCode::OK);
    let css_ctype = css
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    assert!(
        css_ctype.contains("text/css"),
        "unexpected css content-type: {css_ctype}"
    );
    let css_text = read_body_text(css).await;
    assert!(!css_text.is_empty());
    assert!(css_text.contains(".app-shell"));

    let js = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/app.js")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(js.status(), StatusCode::OK);
    let js_ctype = js
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    assert!(
        js_ctype.contains("javascript"),
        "unexpected js content-type: {js_ctype}"
    );
    let js_text = read_body_text(js).await;
    assert!(!js_text.is_empty());
    assert!(js_text.contains("X-DiskSage-Token"));
    assert!(js_text.contains("/api/events?token="));

    // Unmatched /api/* still enforces auth and returns 404 when authenticated
    let api_401 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/does-not-exist")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(api_401.status(), StatusCode::UNAUTHORIZED);

    let api_404 = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/does-not-exist")
                .header("X-DiskSage-Token", "cfg-tok-456")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(api_404.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn analyze_validates_scan_api_key_scope_and_target_root_before_network() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let store = DataStore::new(tmp.path().join("store"));
    let cfg = AppConfig::default_for_home(&home);
    store.save_config(&cfg).unwrap();

    let state = Arc::new(ServerState::new(
        store.clone(),
        home.clone(),
        "ana-tok-123".into(),
    ));
    let app = build_router(state);

    // No scan yet -> 400
    let no_scan = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/analyze")
                .header("X-DiskSage-Token", "ana-tok-123")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_scan.status(), StatusCode::BAD_REQUEST);

    let scan = ScanReport::empty_for_test("scan-ana-1".into(), &home);
    store.save_scan(&scan).unwrap();

    // Invalid scope -> 400
    let bad_scope = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/analyze")
                .header("X-DiskSage-Token", "ana-tok-123")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "scope": "invalid" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_scope.status(), StatusCode::BAD_REQUEST);

    // Invalid provider -> 400
    let bad_provider = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/analyze")
                .header("X-DiskSage-Token", "ana-tok-123")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "provider": "nonexistent" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_provider.status(), StatusCode::BAD_REQUEST);

    // Invalid AI config (bad base URL scheme) -> 400 before any network call
    let mut bad_cfg = AppConfig::default_for_home(&home);
    bad_cfg.ai_provider = disksage_core::models::AiProviderKind::Ollama;
    bad_cfg.ai_base_url = Some("ftp://invalid.local".into());
    store.save_config(&bad_cfg).unwrap();

    let invalid_ai_cfg = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/analyze")
                .header("X-DiskSage-Token", "ana-tok-123")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "scan_id": "scan-ana-1" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(invalid_ai_cfg.status(), StatusCode::BAD_REQUEST);

    // Restore valid Ollama config and check protected target_root -> 403 before calling Ollama
    let mut good_cfg = AppConfig::default_for_home(&home);
    good_cfg.ai_provider = disksage_core::models::AiProviderKind::Ollama;
    store.save_config(&good_cfg).unwrap();
    let bad_target = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/analyze")
                .header("X-DiskSage-Token", "ana-tok-123")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "scan_id": "scan-ana-1",
                        "provider": "ollama",
                        "target_root": "/System"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(bad_target.status().is_client_error());
}

#[tokio::test]
async fn organize_scan_explicit_empty_scattered_sources_scans_only_wechat() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let store = DataStore::new(tmp.path().join("store"));
    let downloads = home.join("Downloads");
    let target_root = home.join("Documents");
    let wechat_dir = home.join(
        "Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files/wxid/msg/file",
    );
    std::fs::create_dir_all(&downloads).unwrap();
    std::fs::create_dir_all(&target_root).unwrap();
    std::fs::create_dir_all(&wechat_dir).unwrap();

    std::fs::write(downloads.join("ignored_download.pdf"), b"%PDF-download").unwrap();
    std::fs::write(wechat_dir.join("wx_only_contract.pdf"), b"%PDF-wechat-only").unwrap();

    let mut cfg = AppConfig::default_for_home(&home);
    cfg.organize_target_root = target_root;
    store.save_config(&cfg).unwrap();

    let state = Arc::new(ServerState::new(store, home, "wx-only-tok".into()));
    let app = build_router(state);

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/organize/scan")
                .header("X-DiskSage-Token", "wx-only-tok")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "scattered_sources": [] }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_body_json(resp).await;
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["source"], "WeChat");
    assert_eq!(items[0]["name"], "wx_only_contract.pdf");
}

#[test]
fn cli_ui_subcommand_help_is_wired() {
    let bin = env!("CARGO_BIN_EXE_disksage");
    let out = Command::new(bin).args(["ui", "--help"]).output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("--port"));
    assert!(stdout.contains("--no-browser"));
}

#[tokio::test]
async fn organize_scan_include_wechat_false_skips_auto_and_extra_wechat_roots() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let store = DataStore::new(tmp.path().join("store"));
    let downloads = home.join("Downloads");
    let target_root = home.join("Documents");
    let wechat_auto = home.join(
        "Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files/wxid/msg/file",
    );
    let wechat_extra = home.join("CustomWeChatFiles");
    std::fs::create_dir_all(&downloads).unwrap();
    std::fs::create_dir_all(&target_root).unwrap();
    std::fs::create_dir_all(&wechat_auto).unwrap();
    std::fs::create_dir_all(&wechat_extra).unwrap();

    std::fs::write(downloads.join("dl_contract.pdf"), b"%PDF-dl").unwrap();
    std::fs::write(wechat_auto.join("wx_auto.pdf"), b"%PDF-wx-auto").unwrap();
    std::fs::write(wechat_extra.join("wx_extra.pdf"), b"%PDF-wx-extra").unwrap();

    let mut cfg = AppConfig::default_for_home(&home);
    cfg.organize_target_root = target_root;
    cfg.extra_wechat_dirs = vec![wechat_extra.clone()];
    store.save_config(&cfg).unwrap();

    let state = Arc::new(ServerState::new(store, home, "inc-wx-tok".into()));
    let app = build_router(state);

    // include_wechat: false must skip BOTH auto-probed and extra_wechat_dirs
    let no_wx_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/organize/scan")
                .header("X-DiskSage-Token", "inc-wx-tok")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "include_wechat": false,
                        "scattered_sources": [downloads.to_string_lossy()],
                        "extra_wechat_dirs": [wechat_extra.to_string_lossy()]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_wx_resp.status(), StatusCode::OK);
    let no_wx_json = read_body_json(no_wx_resp).await;
    let items = no_wx_json["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["source"], "Downloads");
    assert_eq!(items[0]["name"], "dl_contract.pdf");

    // include_wechat: true returns Downloads + both WeChat sources
    let with_wx_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/organize/scan")
                .header("X-DiskSage-Token", "inc-wx-tok")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "include_wechat": true,
                        "scattered_sources": [downloads.to_string_lossy()],
                        "extra_wechat_dirs": [wechat_extra.to_string_lossy()]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(with_wx_resp.status(), StatusCode::OK);
    let with_wx_json = read_body_json(with_wx_resp).await;
    let with_items = with_wx_json["items"].as_array().unwrap();
    assert_eq!(with_items.len(), 3);
    assert!(with_items.iter().any(|i| i["name"] == "wx_auto.pdf"));
    assert!(with_items.iter().any(|i| i["name"] == "wx_extra.pdf"));
}

#[tokio::test]
async fn inspect_endpoint_returns_safety_flags_and_preserves_dir_summary_fields() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let store = DataStore::new(tmp.path().join("store"));
    let dirty_repo = home.join("dirty_repo");
    let ssh_dir = home.join(".ssh");
    std::fs::create_dir_all(&dirty_repo).unwrap();
    std::fs::create_dir_all(&ssh_dir).unwrap();
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&dirty_repo)
        .status()
        .unwrap();
    std::fs::write(dirty_repo.join("untracked.txt"), "dirty content").unwrap();
    std::fs::write(ssh_dir.join("id_ed25519"), "secret").unwrap();

    let state = Arc::new(ServerState::new(store, home, "insp-safety-tok".into()));
    let app = build_router(state);

    let dirty_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/api/inspect?path={}",
                    dirty_repo.to_string_lossy()
                ))
                .header("X-DiskSage-Token", "insp-safety-tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dirty_resp.status(), StatusCode::OK);
    let dirty_json = read_body_json(dirty_resp).await;
    assert_eq!(dirty_json["git_dirty"], true);
    assert_eq!(dirty_json["is_blacklisted"], false);
    assert!(dirty_json["file_count"].as_u64().unwrap() >= 1);
    assert!(dirty_json["physical_bytes"].is_u64());
    assert!(dirty_json["path"].is_string());

    let ssh_resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/inspect?path={}", ssh_dir.to_string_lossy()))
                .header("X-DiskSage-Token", "insp-safety-tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ssh_resp.status(), StatusCode::OK);
    let ssh_json = read_body_json(ssh_resp).await;
    assert_eq!(ssh_json["is_blacklisted"], true);
    assert_eq!(ssh_json["file_count"], 1);
}

#[tokio::test]
async fn concurrent_inspect_requests_preserve_all_inspected_paths() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let store = DataStore::new(tmp.path().join("store"));
    let dir_a = home.join("alpha");
    let dir_b = home.join("beta");
    std::fs::create_dir_all(&dir_a).unwrap();
    std::fs::create_dir_all(&dir_b).unwrap();
    std::fs::write(dir_a.join("a.bin"), vec![1u8; 64]).unwrap();
    std::fs::write(dir_b.join("b.bin"), vec![2u8; 64]).unwrap();

    let scan = ScanReport::empty_for_test("scan-conc".into(), &home);
    store.save_scan(&scan).unwrap();

    let state = Arc::new(ServerState::new(store.clone(), home, "conc-tok".into()));
    let app = build_router(state);

    let req_a = app.clone().oneshot(
        Request::builder()
            .method("GET")
            .uri(format!(
                "/api/inspect?path={}&scan_id=scan-conc",
                dir_a.to_string_lossy()
            ))
            .header("X-DiskSage-Token", "conc-tok")
            .body(Body::empty())
            .unwrap(),
    );
    let req_b = app.oneshot(
        Request::builder()
            .method("GET")
            .uri(format!(
                "/api/inspect?path={}&scan_id=scan-conc",
                dir_b.to_string_lossy()
            ))
            .header("X-DiskSage-Token", "conc-tok")
            .body(Body::empty())
            .unwrap(),
    );

    let (res_a, res_b) = tokio::join!(req_a, req_b);
    assert_eq!(res_a.unwrap().status(), StatusCode::OK);
    assert_eq!(res_b.unwrap().status(), StatusCode::OK);

    let updated = store.load_scan("scan-conc").unwrap();
    assert!(
        updated.inspected_paths.contains(&dir_a),
        "missing dir_a from inspected_paths: {:?}",
        updated.inspected_paths
    );
    assert!(
        updated.inspected_paths.contains(&dir_b),
        "missing dir_b from inspected_paths: {:?}",
        updated.inspected_paths
    );
}

#[test]
fn cli_doctor_json_reports_platform_tcc_toolchains_and_mcp_hosts() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let store = tmp.path().join("store");
    std::fs::create_dir_all(home.join(".Trash")).unwrap();
    std::fs::write(
        home.join(".claude.json"),
        r#"{"mcpServers":{"disksage":{"command":"disksage","args":["mcp"]}}}"#,
    )
    .unwrap();

    let out = std::process::Command::new(env!("CARGO_BIN_EXE_disksage"))
        .args(["doctor", "--json"])
        .env("HOME", &home)
        .env("DISKSAGE_DATA_DIR", &store)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "doctor failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed["version"], env!("CARGO_PKG_VERSION"));
    assert!(parsed["tcc_probes"].as_array().unwrap().len() >= 3);
    assert!(parsed["mcp_quick_add"]["claude_code"]
        .as_str()
        .unwrap()
        .contains("claude mcp add disksage"));
    let claude = parsed["mcp_hosts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h["host"] == "Claude Code")
        .unwrap();
    assert_eq!(claude["disksage_registered"], true);
}
