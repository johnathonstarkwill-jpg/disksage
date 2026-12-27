use disksage_cli::mcp::McpServer;
use disksage_core::models::{
    CleanupAction, CleanupCandidate, OrganizeActionKind, OrganizePlan, OrganizeProposal, RiskTier,
    SafetyFlags, ScanReport,
};
use disksage_core::organizer::compute_sha256;
use disksage_core::store::DataStore;
use serde_json::json;
use std::io::Write;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::process::{Command, Stdio};
use tempfile::TempDir;

#[tokio::test]
async fn mcp_lists_all_12_tools_and_blocks_unscanned_path_in_create_cleanup_plan() {
    let tmp = TempDir::new().unwrap();
    let store = DataStore::new(tmp.path().join("store"));
    let srv = McpServer::new(store, tmp.path().to_path_buf());

    let init = srv
        .handle_request(json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}))
        .await
        .unwrap();
    assert!(init["result"]["serverInfo"]["name"]
        .as_str()
        .unwrap()
        .contains("disksage"));

    let list = srv
        .handle_request(json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}))
        .await
        .unwrap();
    let tools = list["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 12);

    // Scan a small temp dir
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::write(work.join("a.bin"), vec![0u8; 4096]).unwrap();
    let scan_res = srv
        .handle_request(json!({
            "jsonrpc":"2.0","id":3,"method":"tools/call",
            "params":{"name":"scan_disk","arguments":{"paths":[work.to_string_lossy()]}}
        }))
        .await
        .unwrap();
    let scan_id = scan_res["result"]["structuredContent"]["scan_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Attempting to plan a never-scanned path must fail with provenance error
    let bad = srv
        .handle_request(json!({
            "jsonrpc":"2.0","id":4,"method":"tools/call",
            "params":{"name":"create_cleanup_plan","arguments":{"scan_id":scan_id,"paths":["/tmp/never-scanned-evil"]}}
        }))
        .await
        .unwrap();
    assert_eq!(bad["result"]["isError"], true);
}

#[tokio::test]
async fn mcp_notifications_return_none_and_invalid_json_returns_parse_error() {
    let tmp = TempDir::new().unwrap();
    let store = DataStore::new(tmp.path().join("store"));
    let srv = McpServer::new(store, tmp.path().to_path_buf());

    // notifications/initialized must produce NO JSON-RPC response
    assert!(srv
        .handle_request(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
        .await
        .is_none());
    assert!(srv
        .handle_jsonrpc_line(
            r#"{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}"#
        )
        .await
        .is_none());
    assert!(srv.handle_jsonrpc_line("   ").await.is_none());

    // Malformed JSON line must return JSON-RPC -32700 parse error
    let parse_err = srv.handle_jsonrpc_line("{not valid json").await.unwrap();
    assert_eq!(parse_err["error"]["code"], -32700);

    // Unknown method must return -32601
    let unknown = srv
        .handle_request(json!({"jsonrpc":"2.0","id":9,"method":"nonexistent/method"}))
        .await
        .unwrap();
    assert_eq!(unknown["error"]["code"], -32601);
}

#[tokio::test]
async fn mcp_inspect_create_and_execute_cleanup_plan_dry_run_and_apply() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let store = DataStore::new(tmp.path().join("store"));
    let target_sub = home.join("work/scratch_cache/old_dump");
    std::fs::create_dir_all(&target_sub).unwrap();
    std::fs::write(target_sub.join("blob.bin"), vec![7u8; 8192]).unwrap();

    let srv = McpServer::new(store.clone(), home.clone());

    let scan_res = srv
        .handle_request(json!({
            "jsonrpc":"2.0","id":1,"method":"tools/call",
            "params":{"name":"scan_disk","arguments":{"paths":[home.join("work").to_string_lossy()]}}
        }))
        .await
        .unwrap();
    assert_ne!(scan_res["result"]["isError"], true);
    let scan_id = scan_res["result"]["structuredContent"]["scan_id"]
        .as_str()
        .unwrap()
        .to_string();

    // get_scan_summary
    let summary_res = srv
        .handle_request(json!({
            "jsonrpc":"2.0","id":2,"method":"tools/call",
            "params":{"name":"get_scan_summary","arguments":{"scan_id":scan_id}}
        }))
        .await
        .unwrap();
    assert_eq!(
        summary_res["result"]["structuredContent"]["scan_id"],
        scan_id
    );

    // inspect_directory registers child path into scan provenance
    let inspect_res = srv
        .handle_request(json!({
            "jsonrpc":"2.0","id":3,"method":"tools/call",
            "params":{"name":"inspect_directory","arguments":{
                "path": home.join("work/scratch_cache").to_string_lossy(),
                "scan_id": scan_id,
                "max_depth": 2
            }}
        }))
        .await
        .unwrap();
    assert_ne!(inspect_res["result"]["isError"], true);
    assert_eq!(
        inspect_res["result"]["structuredContent"]["summary"]["children"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // Create cleanup plan for the inspected child directory
    let plan_res = srv
        .handle_request(json!({
            "jsonrpc":"2.0","id":4,"method":"tools/call",
            "params":{"name":"create_cleanup_plan","arguments":{
                "scan_id": scan_id,
                "paths": [target_sub.to_string_lossy()],
                "action": "remove"
            }}
        }))
        .await
        .unwrap();
    assert_ne!(plan_res["result"]["isError"], true);
    let plan_id = plan_res["result"]["structuredContent"]["plan_id"]
        .as_str()
        .unwrap()
        .to_string();
    let item_id = plan_res["result"]["structuredContent"]["items"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // list_plans includes newly created cleanup plan
    let list_plans_res = srv
        .handle_request(json!({
            "jsonrpc":"2.0","id":5,"method":"tools/call",
            "params":{"name":"list_plans","arguments":{}}
        }))
        .await
        .unwrap();
    assert!(list_plans_res["result"]["structuredContent"]["plans"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["plan_id"] == plan_id));

    // execute_cleanup_plan WITHOUT dry_run defaults to dry_run=true
    let dry_res = srv
        .handle_request(json!({
            "jsonrpc":"2.0","id":6,"method":"tools/call",
            "params":{"name":"execute_cleanup_plan","arguments":{
                "plan_id": plan_id,
                "item_ids": [item_id]
            }}
        }))
        .await
        .unwrap();
    assert_ne!(dry_res["result"]["isError"], true);
    assert_eq!(dry_res["result"]["structuredContent"]["dry_run"], true);
    assert_eq!(
        dry_res["result"]["structuredContent"]["outcomes"][0]["status"],
        "dry_run"
    );
    assert!(target_sub.exists());

    // execute_cleanup_plan with empty item_ids must fail
    let empty_ids = srv
        .handle_request(json!({
            "jsonrpc":"2.0","id":7,"method":"tools/call",
            "params":{"name":"execute_cleanup_plan","arguments":{
                "plan_id": plan_id,
                "item_ids": [],
                "dry_run": false
            }}
        }))
        .await
        .unwrap();
    assert_eq!(empty_ids["result"]["isError"], true);

    // execute_cleanup_plan with dry_run=false removes target_sub and records run history
    let apply_res = srv
        .handle_request(json!({
            "jsonrpc":"2.0","id":8,"method":"tools/call",
            "params":{"name":"execute_cleanup_plan","arguments":{
                "plan_id": plan_id,
                "item_ids": [item_id],
                "dry_run": false
            }}
        }))
        .await
        .unwrap();
    assert_ne!(apply_res["result"]["isError"], true);
    assert_eq!(apply_res["result"]["structuredContent"]["dry_run"], false);
    assert_eq!(
        apply_res["result"]["structuredContent"]["outcomes"][0]["status"],
        "removed"
    );
    assert!(!target_sub.exists());

    let run_id = apply_res["result"]["structuredContent"]["run_id"]
        .as_str()
        .unwrap()
        .to_string();
    let hist_res = srv
        .handle_request(json!({
            "jsonrpc":"2.0","id":9,"method":"tools/call",
            "params":{"name":"get_rollback_history","arguments":{"run_id": run_id}}
        }))
        .await
        .unwrap();
    assert!(hist_res["result"]["structuredContent"]["runs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["run_id"] == run_id));
    assert_eq!(
        hist_res["result"]["structuredContent"]["entries"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn mcp_enforces_git_dirty_tier3_running_conflict_and_symlink_safety() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let store = DataStore::new(tmp.path().join("store"));
    let ssh_dir = home.join(".ssh");
    let work = home.join("work");
    let dirty_repo = work.join("dirty_repo");
    let protected_dir = work.join("cursor_live_data");
    std::fs::create_dir_all(&ssh_dir).unwrap();
    std::fs::create_dir_all(&dirty_repo).unwrap();
    std::fs::create_dir_all(&protected_dir).unwrap();
    std::fs::write(ssh_dir.join("id_ed25519"), "PRIVATE").unwrap();
    std::fs::write(protected_dir.join("state.bin"), "live").unwrap();

    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&dirty_repo)
        .status()
        .unwrap();
    std::fs::write(dirty_repo.join("untracked.txt"), "important work").unwrap();

    // Symlink inside scanned dir pointing to ~/.ssh
    let evil_link = work.join("evil_ssh_link");
    symlink(&ssh_dir, &evil_link).unwrap();

    let mut scan = ScanReport::empty_for_test("s-guard".into(), &work);
    scan.inspected_paths.push(dirty_repo.clone());
    scan.inspected_paths.push(evil_link.clone());
    scan.candidates.push(CleanupCandidate::for_test(
        "cand-running",
        &protected_dir,
        RiskTier::Tier3Protected,
        CleanupAction::Trash,
        SafetyFlags {
            running_conflict: true,
            running_process: Some("Cursor".into()),
            ..Default::default()
        },
    ));
    store.save_scan(&scan).unwrap();

    let srv = McpServer::new(store, home.clone());

    // Symlink escape & blacklisted path must be rejected in create_cleanup_plan
    let bad_link = srv
        .handle_request(json!({
            "jsonrpc":"2.0","id":1,"method":"tools/call",
            "params":{"name":"create_cleanup_plan","arguments":{
                "scan_id": "s-guard",
                "paths": [evil_link.to_string_lossy()]
            }}
        }))
        .await
        .unwrap();
    assert_eq!(bad_link["result"]["isError"], true);

    // Caller tries to spoof dirty_repo as tier1 + remove -> must stay Tier2Review + Trash + git_dirty=true
    let dirty_plan_res = srv
        .handle_request(json!({
            "jsonrpc":"2.0","id":2,"method":"tools/call",
            "params":{"name":"create_cleanup_plan","arguments":{
                "scan_id": "s-guard",
                "paths": [dirty_repo.to_string_lossy()],
                "tier": "tier1",
                "action": "remove"
            }}
        }))
        .await
        .unwrap();
    assert_ne!(dirty_plan_res["result"]["isError"], true);
    let dirty_item = &dirty_plan_res["result"]["structuredContent"]["items"][0];
    assert_eq!(dirty_item["tier"], "Tier2Review");
    assert_eq!(dirty_item["action"], "Trash");
    assert_eq!(dirty_item["safety"]["git_dirty"], true);

    let dirty_plan_id = dirty_plan_res["result"]["structuredContent"]["plan_id"]
        .as_str()
        .unwrap();
    let dirty_item_id = dirty_item["id"].as_str().unwrap();

    // Executing without allow_dirty=true must refuse with refused_git_dirty
    let exec_refused = srv
        .handle_request(json!({
            "jsonrpc":"2.0","id":3,"method":"tools/call",
            "params":{"name":"execute_cleanup_plan","arguments":{
                "plan_id": dirty_plan_id,
                "item_ids": [dirty_item_id],
                "dry_run": false
            }}
        }))
        .await
        .unwrap();
    assert_eq!(
        exec_refused["result"]["structuredContent"]["outcomes"][0]["status"],
        "refused_git_dirty"
    );
    assert!(dirty_repo.exists());

    // Caller tries to spoof Tier3Protected running_conflict candidate into tier1 + remove -> blocked!
    let t3_plan_res = srv
        .handle_request(json!({
            "jsonrpc":"2.0","id":4,"method":"tools/call",
            "params":{"name":"create_cleanup_plan","arguments":{
                "scan_id": "s-guard",
                "paths": [protected_dir.to_string_lossy()],
                "tier": "tier1",
                "action": "remove"
            }}
        }))
        .await
        .unwrap();
    let t3_item = &t3_plan_res["result"]["structuredContent"]["items"][0];
    assert_eq!(t3_item["tier"], "Tier3Protected");
    assert_eq!(t3_item["safety"]["running_conflict"], true);

    let exec_t3 = srv
        .handle_request(json!({
            "jsonrpc":"2.0","id":5,"method":"tools/call",
            "params":{"name":"execute_cleanup_plan","arguments":{
                "plan_id": t3_plan_res["result"]["structuredContent"]["plan_id"],
                "item_ids": [t3_item["id"]],
                "dry_run": false,
                "allow_dirty": true
            }}
        }))
        .await
        .unwrap();
    assert_eq!(
        exec_t3["result"]["structuredContent"]["outcomes"][0]["status"],
        "refused_running_conflict"
    );
    assert!(protected_dir.exists());
}

#[tokio::test]
async fn mcp_organize_enforces_wechat_copy_verify_rejects_escape_executes_and_undoes() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let store = DataStore::new(tmp.path().join("store"));
    let wechat_file_dir = home.join(
        "Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files/wxid_1/msg/file/2026-12",
    );
    let downloads = home.join("Downloads");
    let docs = home.join("Documents");
    std::fs::create_dir_all(&wechat_file_dir).unwrap();
    std::fs::create_dir_all(&downloads).unwrap();
    std::fs::create_dir_all(docs.join("Archive")).unwrap();

    let contract_bytes = b"%PDF-1.7 contract payload for disksage mcp test".repeat(40);
    let wc_contract = wechat_file_dir.join("contract.pdf");
    let dl_notes = downloads.join("notes.pdf");
    std::fs::write(&wc_contract, &contract_bytes).unwrap();
    std::fs::write(&dl_notes, b"%PDF-1.7 unique download notes").unwrap();

    let srv = McpServer::new(store, home.clone());

    let org_scan = srv
        .handle_request(json!({
            "jsonrpc":"2.0","id":1,"method":"tools/call",
            "params":{"name":"scan_wechat_and_scattered","arguments":{
                "target_root": docs.to_string_lossy(),
                "min_file_bytes": 16
            }}
        }))
        .await
        .unwrap();
    assert_ne!(org_scan["result"]["isError"], true);
    let items = org_scan["result"]["structuredContent"]["items"]
        .as_array()
        .unwrap();
    let wc_item_id = items
        .iter()
        .find(|i| i["name"] == "contract.pdf" && i["source"] == "WeChat")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let dl_item_id = items
        .iter()
        .find(|i| i["name"] == "notes.pdf" && i["source"] == "Downloads")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // dest_dir escaping target_root must be rejected
    let bad_escape = srv
        .handle_request(json!({
            "jsonrpc":"2.0","id":2,"method":"tools/call",
            "params":{"name":"create_organize_plan","arguments":{
                "target_root": docs.to_string_lossy(),
                "proposals": [{
                    "item_id": dl_item_id,
                    "dest_dir": "../outside",
                    "action": "move",
                    "reason": "escape"
                }]
            }}
        }))
        .await
        .unwrap();
    assert_eq!(bad_escape["result"]["isError"], true);

    // Attempting to request "move" on a WeChat item must force CopyVerify
    let plan_res = srv
        .handle_request(json!({
            "jsonrpc":"2.0","id":3,"method":"tools/call",
            "params":{"name":"create_organize_plan","arguments":{
                "target_root": docs.to_string_lossy(),
                "proposals": [
                    {
                        "item_id": wc_item_id,
                        "dest_dir": "Archive",
                        "action": "move",
                        "reason": "archive contract"
                    },
                    {
                        "item_id": dl_item_id,
                        "dest_dir": "Archive",
                        "action": "move",
                        "reason": "archive notes"
                    }
                ]
            }}
        }))
        .await
        .unwrap();
    assert_ne!(plan_res["result"]["isError"], true);
    let proposals = plan_res["result"]["structuredContent"]["proposals"]
        .as_array()
        .unwrap();
    assert_eq!(proposals.len(), 2);
    let wc_prop = proposals
        .iter()
        .find(|p| p["item_id"] == wc_item_id)
        .unwrap();
    assert_eq!(
        serde_json::from_value::<OrganizeActionKind>(wc_prop["action"].clone()).unwrap(),
        OrganizeActionKind::CopyVerify
    );

    let plan_id = plan_res["result"]["structuredContent"]["plan_id"]
        .as_str()
        .unwrap()
        .to_string();
    let prop_ids: Vec<String> = proposals
        .iter()
        .map(|p| p["id"].as_str().unwrap().to_string())
        .collect();

    // Default dry_run=true leaves files untouched
    let dry_org = srv
        .handle_request(json!({
            "jsonrpc":"2.0","id":4,"method":"tools/call",
            "params":{"name":"execute_organize_plan","arguments":{
                "plan_id": plan_id,
                "proposal_ids": prop_ids
            }}
        }))
        .await
        .unwrap();
    assert_eq!(dry_org["result"]["structuredContent"]["dry_run"], true);
    assert!(dl_notes.exists());
    assert!(!docs.join("Archive/contract.pdf").exists());

    // Apply with dry_run=false
    let apply_org = srv
        .handle_request(json!({
            "jsonrpc":"2.0","id":5,"method":"tools/call",
            "params":{"name":"execute_organize_plan","arguments":{
                "plan_id": plan_id,
                "proposal_ids": prop_ids,
                "dry_run": false
            }}
        }))
        .await
        .unwrap();
    assert_ne!(apply_org["result"]["isError"], true);
    assert!(wc_contract.exists());
    assert_eq!(
        compute_sha256(&docs.join("Archive/contract.pdf")).unwrap(),
        compute_sha256(&wc_contract).unwrap()
    );
    assert!(!dl_notes.exists());
    assert!(docs.join("Archive/notes.pdf").exists());

    // Undo restores moved file and removes unedited copy while leaving WeChat intact
    let run_id = apply_org["result"]["structuredContent"]["run_id"]
        .as_str()
        .unwrap()
        .to_string();
    let undo_res = srv
        .handle_request(json!({
            "jsonrpc":"2.0","id":6,"method":"tools/call",
            "params":{"name":"undo_run","arguments":{"run_id": run_id}}
        }))
        .await
        .unwrap();
    assert_ne!(undo_res["result"]["isError"], true);
    assert!(dl_notes.exists());
    assert!(!docs.join("Archive/contract.pdf").exists());
    assert!(wc_contract.exists());

    // thin_tm_snapshots tool returns non-error summary for 0 bytes
    let thin_res = srv
        .handle_request(json!({
            "jsonrpc":"2.0","id":7,"method":"tools/call",
            "params":{"name":"thin_tm_snapshots","arguments":{"reclaimed_bytes": 0}}
        }))
        .await
        .unwrap();
    assert_ne!(thin_res["result"]["isError"], true);
}

#[test]
fn cli_config_show_masks_api_key_and_scan_json_and_clean_default_dry_run() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let data_dir = tmp.path().join("data");
    let work = home.join("work/proj/.cache/uv");
    std::fs::create_dir_all(&work).unwrap();
    let pkg = work.join("wheel.whl");
    std::fs::write(&pkg, vec![9u8; 4096]).unwrap();

    let bin = env!("CARGO_BIN_EXE_disksage");
    let secret_key = "sk-super-secret-cli-key-998877";

    // Set AI key & model via CLI
    let set_ai = Command::new(bin)
        .env("HOME", &home)
        .env("DISKSAGE_DATA_DIR", &data_dir)
        .args([
            "config",
            "set-ai",
            "--provider",
            "openai-compat",
            "--model",
            "gpt-4o-mini",
            "--api-key",
            secret_key,
        ])
        .output()
        .unwrap();
    assert!(
        set_ai.status.success(),
        "set-ai failed: {}",
        String::from_utf8_lossy(&set_ai.stderr)
    );
    let set_ai_out = String::from_utf8_lossy(&set_ai.stdout);
    assert!(!set_ai_out.contains(secret_key));
    let mode = std::fs::metadata(data_dir.join("config.json"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);

    // config show MUST mask API key and NEVER print plaintext key
    let show = Command::new(bin)
        .env("HOME", &home)
        .env("DISKSAGE_DATA_DIR", &data_dir)
        .args(["config", "show"])
        .output()
        .unwrap();
    assert!(show.status.success());
    let show_out = String::from_utf8_lossy(&show.stdout);
    assert!(!show_out.contains(secret_key));
    assert!(!show_out.contains("998877"));
    assert!(show_out.contains("gpt-4o-mini"));

    // config set-target-root
    let custom_target = home.join("Archive");
    let set_target = Command::new(bin)
        .env("HOME", &home)
        .env("DISKSAGE_DATA_DIR", &data_dir)
        .args([
            "config",
            "set-target-root",
            &custom_target.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(set_target.status.success());
    let store = DataStore::new(data_dir.clone());
    assert_eq!(
        store.load_config().unwrap().organize_target_root,
        custom_target
    );

    // scan --path <home> --json produces valid ScanReport JSON
    let scan = Command::new(bin)
        .env("HOME", &home)
        .env("DISKSAGE_DATA_DIR", &data_dir)
        .args(["scan", "--path", &home.to_string_lossy(), "--json"])
        .output()
        .unwrap();
    assert!(
        scan.status.success(),
        "scan failed: {}",
        String::from_utf8_lossy(&scan.stderr)
    );
    let report: ScanReport = serde_json::from_slice(&scan.stdout).unwrap();
    assert!(!report.scan_id.is_empty());

    // clean --tier1 without --apply MUST default to dry-run and preserve files
    let uv_cache = home.join(".cache/uv");
    std::fs::create_dir_all(&uv_cache).unwrap();
    std::fs::write(uv_cache.join("pkg.whl"), vec![3u8; 4096]).unwrap();

    let scan2 = Command::new(bin)
        .env("HOME", &home)
        .env("DISKSAGE_DATA_DIR", &data_dir)
        .args([
            "scan",
            "--path",
            &home.to_string_lossy(),
            "--refresh",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(scan2.status.success());

    let clean_dry = Command::new(bin)
        .env("HOME", &home)
        .env("DISKSAGE_DATA_DIR", &data_dir)
        .args(["clean", "--tier1"])
        .output()
        .unwrap();
    assert!(
        clean_dry.status.success(),
        "clean dry-run failed: {}",
        String::from_utf8_lossy(&clean_dry.stderr)
    );
    assert!(uv_cache.join("pkg.whl").exists());

    // clean --tier1 --apply deletes Tier 1 cache
    let clean_apply = Command::new(bin)
        .env("HOME", &home)
        .env("DISKSAGE_DATA_DIR", &data_dir)
        .args(["clean", "--tier1", "--apply"])
        .output()
        .unwrap();
    assert!(
        clean_apply.status.success(),
        "clean --apply failed: {}",
        String::from_utf8_lossy(&clean_apply.stderr)
    );
    assert!(!uv_cache.exists());

    // config show --json also masks API key
    let show_json = Command::new(bin)
        .env("HOME", &home)
        .env("DISKSAGE_DATA_DIR", &data_dir)
        .args(["config", "show", "--json"])
        .output()
        .unwrap();
    assert!(show_json.status.success());
    let show_json_str = String::from_utf8_lossy(&show_json.stdout);
    assert!(!show_json_str.contains(secret_key));
    let show_val: serde_json::Value = serde_json::from_str(&show_json_str).unwrap();
    assert_eq!(show_val["has_api_key"], true);
    assert_eq!(show_val["ai_api_key"], "***");

    // organize (dry-run default -> --apply with --target) and undo via CLI
    let dl_dir = home.join("Downloads");
    let docs_dir = home.join("Documents");
    let alt_target = home.join("SortedArchive");
    std::fs::create_dir_all(&dl_dir).unwrap();
    std::fs::create_dir_all(&docs_dir).unwrap();
    let src_file = dl_dir.join("invoice.pdf");
    std::fs::write(&src_file, b"invoice pdf payload").unwrap();

    let org_plan = OrganizePlan {
        plan_id: "plan-cli-org".into(),
        created_at: "2026-12-15T00:00:00Z".into(),
        target_root: docs_dir.clone(),
        duplicates_reclaimable_bytes: 0,
        proposals: vec![OrganizeProposal {
            id: "p-cli-1".into(),
            item_id: "i-cli-1".into(),
            source_path: src_file.clone(),
            dest_dir: docs_dir.join("Finance"),
            dest_path: docs_dir.join("Finance/invoice.pdf"),
            action: OrganizeActionKind::Move,
            creates_new_dir: true,
            reason: "finance doc".into(),
            confidence: 0.95,
        }],
    };
    store.save_organize_plan(&org_plan).unwrap();

    let org_dry = Command::new(bin)
        .env("HOME", &home)
        .env("DISKSAGE_DATA_DIR", &data_dir)
        .args([
            "organize",
            "--plan",
            "plan-cli-org",
            "--target",
            &alt_target.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(org_dry.status.success());
    assert!(src_file.exists());
    assert!(!alt_target.join("Finance/invoice.pdf").exists());

    let org_apply = Command::new(bin)
        .env("HOME", &home)
        .env("DISKSAGE_DATA_DIR", &data_dir)
        .args([
            "organize",
            "--plan",
            "plan-cli-org",
            "--target",
            &alt_target.to_string_lossy(),
            "--apply",
        ])
        .output()
        .unwrap();
    assert!(
        org_apply.status.success(),
        "organize --apply failed: {}",
        String::from_utf8_lossy(&org_apply.stderr)
    );
    assert!(!src_file.exists());
    assert!(alt_target.join("Finance/invoice.pdf").exists());

    let runs = store.list_runs().unwrap();
    let org_run_id = runs.iter().find(|r| r.starts_with("organize-")).unwrap();
    let undo_cli = Command::new(bin)
        .env("HOME", &home)
        .env("DISKSAGE_DATA_DIR", &data_dir)
        .args(["undo", org_run_id])
        .output()
        .unwrap();
    assert!(undo_cli.status.success());
    assert!(src_file.exists());
    assert!(!alt_target.join("Finance/invoice.pdf").exists());
}

#[test]
fn cli_mcp_stdio_emits_only_jsonrpc_responses_and_skips_notifications() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&home).unwrap();

    let bin = env!("CARGO_BIN_EXE_disksage");
    let mut child = Command::new(bin)
        .env("HOME", &home)
        .env("DISKSAGE_DATA_DIR", &data_dir)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let mut stdin = child.stdin.take().unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
        )
        .unwrap();
        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list"}}"#).unwrap();
        stdin.flush().unwrap();
    }

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "mcp stdio exited non-zero: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout_str = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<&str> = stdout_str.lines().collect();
    assert_eq!(
        lines.len(),
        2,
        "expected exactly 2 JSON-RPC lines, got: {stdout_str}"
    );

    let r1: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(r1["id"], 1);
    assert!(r1["result"]["serverInfo"]["name"]
        .as_str()
        .unwrap()
        .contains("disksage"));

    let r2: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(r2["id"], 2);
    assert_eq!(r2["result"]["tools"].as_array().unwrap().len(), 12);
}

#[test]
fn cli_rejects_protected_wechat_and_store_target_roots_in_config_and_organize() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let data_dir = tmp.path().join("data");
    let ssh_dir = home.join(".ssh");
    let wechat_dir = home.join("Library/Containers/com.tencent.xinWeChat/Data/Documents");
    let dl_dir = home.join("Downloads");
    let docs_dir = home.join("Documents");
    let evil_symlink = home.join("ArchiveLink");
    std::fs::create_dir_all(&ssh_dir).unwrap();
    std::fs::create_dir_all(&wechat_dir).unwrap();
    std::fs::create_dir_all(&dl_dir).unwrap();
    std::fs::create_dir_all(&docs_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();
    symlink(&ssh_dir, &evil_symlink).unwrap();

    let src_file = dl_dir.join("doc.pdf");
    std::fs::write(&src_file, b"pdf bytes").unwrap();

    let store = DataStore::new(data_dir.clone());
    let org_plan = OrganizePlan {
        plan_id: "plan-target-guard".into(),
        created_at: "2026-12-15T00:00:00Z".into(),
        target_root: docs_dir.clone(),
        duplicates_reclaimable_bytes: 0,
        proposals: vec![OrganizeProposal {
            id: "p-guard-1".into(),
            item_id: "i-guard-1".into(),
            source_path: src_file.clone(),
            dest_dir: docs_dir.join("Sub"),
            dest_path: docs_dir.join("Sub/doc.pdf"),
            action: OrganizeActionKind::Move,
            creates_new_dir: true,
            reason: "test".into(),
            confidence: 0.9,
        }],
    };
    store.save_organize_plan(&org_plan).unwrap();

    let bin = env!("CARGO_BIN_EXE_disksage");
    let bad_targets = [
        "~/.ssh".to_string(),
        ssh_dir.to_string_lossy().into_owned(),
        wechat_dir.to_string_lossy().into_owned(),
        data_dir.join("Archive").to_string_lossy().into_owned(),
        evil_symlink.to_string_lossy().into_owned(),
        "/System".to_string(),
    ];

    for bad in &bad_targets {
        let set_res = Command::new(bin)
            .env("HOME", &home)
            .env("DISKSAGE_DATA_DIR", &data_dir)
            .args(["config", "set-target-root", bad])
            .output()
            .unwrap();
        assert!(
            !set_res.status.success(),
            "config set-target-root unexpectedly succeeded for {bad}"
        );

        let org_res = Command::new(bin)
            .env("HOME", &home)
            .env("DISKSAGE_DATA_DIR", &data_dir)
            .args(["organize", "--plan", "plan-target-guard", "--target", bad])
            .output()
            .unwrap();
        assert!(
            !org_res.status.success(),
            "organize --target unexpectedly succeeded for {bad}"
        );
    }

    // Also verify a tampered plan targeting ~/.ssh is rejected even without --target
    let tampered_plan = OrganizePlan {
        plan_id: "plan-tampered".into(),
        created_at: "2026-12-15T00:00:00Z".into(),
        target_root: ssh_dir.clone(),
        duplicates_reclaimable_bytes: 0,
        proposals: vec![OrganizeProposal {
            id: "p-bad".into(),
            item_id: "i-bad".into(),
            source_path: src_file.clone(),
            dest_dir: ssh_dir.clone(),
            dest_path: ssh_dir.join("doc.pdf"),
            action: OrganizeActionKind::Move,
            creates_new_dir: false,
            reason: "tampered".into(),
            confidence: 1.0,
        }],
    };
    store.save_organize_plan(&tampered_plan).unwrap();
    let tampered_res = Command::new(bin)
        .env("HOME", &home)
        .env("DISKSAGE_DATA_DIR", &data_dir)
        .args(["organize", "--plan", "plan-tampered"])
        .output()
        .unwrap();
    assert!(!tampered_res.status.success());
    assert!(src_file.exists());
}

#[tokio::test]
async fn mcp_custom_item_id_with_auto_trash_duplicates_never_trashes_canonical_source() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let store = DataStore::new(tmp.path().join("store"));
    let downloads = home.join("Downloads");
    let desktop = home.join("Desktop");
    let docs = home.join("Documents");
    std::fs::create_dir_all(&downloads).unwrap();
    std::fs::create_dir_all(&desktop).unwrap();
    std::fs::create_dir_all(docs.join("Archive")).unwrap();

    let payload = b"%PDF-1.7 identical payload for duplicate group test".repeat(20);
    let canonical_src = downloads.join("report_a.pdf");
    let other_dup = desktop.join("report_copy.pdf");
    std::fs::write(&canonical_src, &payload).unwrap();
    std::fs::write(&other_dup, &payload).unwrap();

    let srv = McpServer::new(store, home.clone());

    let org_scan = srv
        .handle_request(json!({
            "jsonrpc":"2.0","id":1,"method":"tools/call",
            "params":{"name":"scan_wechat_and_scattered","arguments":{
                "target_root": docs.to_string_lossy(),
                "min_file_bytes": 16
            }}
        }))
        .await
        .unwrap();
    assert_ne!(org_scan["result"]["isError"], true);
    assert_eq!(
        org_scan["result"]["structuredContent"]["duplicate_groups"]
            .as_object()
            .unwrap()
            .len(),
        1
    );

    // Caller supplies a custom item_id (not the scanner-assigned id) plus matching source_path
    let plan_res = srv
        .handle_request(json!({
            "jsonrpc":"2.0","id":2,"method":"tools/call",
            "params":{"name":"create_organize_plan","arguments":{
                "target_root": docs.to_string_lossy(),
                "auto_trash_duplicates": true,
                "proposals": [{
                    "item_id": "custom-canonical-id",
                    "source_path": canonical_src.to_string_lossy(),
                    "dest_dir": "Archive",
                    "action": "move",
                    "reason": "archive canonical copy"
                }]
            }}
        }))
        .await
        .unwrap();
    assert_ne!(plan_res["result"]["isError"], true);

    let proposals = plan_res["result"]["structuredContent"]["proposals"]
        .as_array()
        .unwrap();
    assert_eq!(
        proposals.len(),
        2,
        "expected 1 Move + 1 TrashDuplicate, got: {proposals:?}"
    );

    let dup_props: Vec<_> = proposals
        .iter()
        .filter(|p| p["action"].get("TrashDuplicate").is_some())
        .collect();
    assert_eq!(dup_props.len(), 1);
    assert_eq!(
        std::path::Path::new(dup_props[0]["source_path"].as_str().unwrap()),
        other_dup.as_path(),
        "TrashDuplicate must target ONLY the other duplicate copy, never canonical_src"
    );
    assert_eq!(
        dup_props[0]["action"]["TrashDuplicate"]["depends_on_item_id"],
        "custom-canonical-id"
    );
}

#[tokio::test]
async fn mcp_create_cleanup_plan_include_tier1_skips_externally_deleted_candidates() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let store = DataStore::new(tmp.path().join("store"));
    let uv_cache = home.join(".cache/uv");
    let pip_cache = home.join("Library/Caches/pip");
    std::fs::create_dir_all(&uv_cache).unwrap();
    std::fs::create_dir_all(&pip_cache).unwrap();
    std::fs::write(uv_cache.join("wheel.whl"), vec![1u8; 4096]).unwrap();
    std::fs::write(pip_cache.join("pkg.whl"), vec![2u8; 4096]).unwrap();

    let srv = McpServer::new(store, home.clone());

    let scan_res = srv
        .handle_request(json!({
            "jsonrpc":"2.0","id":1,"method":"tools/call",
            "params":{"name":"scan_disk","arguments":{"paths":[home.to_string_lossy()]}}
        }))
        .await
        .unwrap();
    let scan_id = scan_res["result"]["structuredContent"]["scan_id"]
        .as_str()
        .unwrap()
        .to_string();
    let cands = scan_res["result"]["structuredContent"]["candidates"]
        .as_array()
        .unwrap();
    assert!(cands
        .iter()
        .any(|c| c["path"] == uv_cache.to_string_lossy().as_ref()));
    assert!(cands
        .iter()
        .any(|c| c["path"] == pip_cache.to_string_lossy().as_ref()));

    // Externally delete one Tier 1 cache before creating plan with include_tier1=true
    std::fs::remove_dir_all(&uv_cache).unwrap();

    let plan_res = srv
        .handle_request(json!({
            "jsonrpc":"2.0","id":2,"method":"tools/call",
            "params":{"name":"create_cleanup_plan","arguments":{
                "scan_id": scan_id,
                "include_tier1": true
            }}
        }))
        .await
        .unwrap();
    assert_ne!(plan_res["result"]["isError"], true);
    let items = plan_res["result"]["structuredContent"]["items"]
        .as_array()
        .unwrap();
    assert!(items
        .iter()
        .any(|i| i["path"] == pip_cache.to_string_lossy().as_ref()));
    assert!(!items
        .iter()
        .any(|i| i["path"] == uv_cache.to_string_lossy().as_ref()));

    // Explicit paths targeting the missing path MUST still error
    let explicit_missing = srv
        .handle_request(json!({
            "jsonrpc":"2.0","id":3,"method":"tools/call",
            "params":{"name":"create_cleanup_plan","arguments":{
                "scan_id": scan_id,
                "paths": [uv_cache.to_string_lossy()]
            }}
        }))
        .await
        .unwrap();
    assert_eq!(explicit_missing["result"]["isError"], true);
}
