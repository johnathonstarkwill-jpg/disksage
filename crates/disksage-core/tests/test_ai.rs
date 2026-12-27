use axum::{
    extract::Request,
    http::{HeaderMap, StatusCode},
    routing::post,
    Json, Router,
};
use disksage_core::ai::{
    build_context_packet, materialize_proposals, materialize_proposals_with_store,
    parse_ai_json_response, AiCleanupSuggestion, AiClient, AiDiagnosisResult, AiError,
    AiOrganizeAction, AiOrganizeSuggestion, AiRecommendedAction, AiTier, AnalyzeScope,
    ContextPacket, OrganizeItemBrief, UnknownDirBrief, MAX_ORGANIZE_BATCH_ITEMS,
};
use disksage_core::models::{
    AiProviderKind, AppConfig, CandidateSource, CleanupAction, CleanupCandidate, DirSummary,
    OrganizeActionKind, OrganizeItem, OrganizeItemKind, OrganizeSource, RiskTier, SafetyFlags,
    ScanReport,
};
use disksage_core::organizer::OrganizeScanResult;
use serde_json::json;
use std::collections::BTreeMap;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;

static ENV_LOCK: Mutex<()> = Mutex::new(());

struct EnvRestore {
    saved: Vec<(&'static str, Option<String>)>,
}

impl EnvRestore {
    fn capture(keys: &[&'static str]) -> Self {
        let saved = keys.iter().map(|&k| (k, std::env::var(k).ok())).collect();
        Self { saved }
    }
}

impl Drop for EnvRestore {
    fn drop(&mut self) {
        for (k, v) in &self.saved {
            match v {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }
    }
}

#[test]
fn context_packet_redacts_home_and_excludes_rule_covered_dirs() {
    let home = Path::new("/Users/alice");
    let mut scan = ScanReport::empty_for_test("s1".into(), home);
    scan.top_dirs.push(DirSummary {
        path: home.join(".opensingertrain/projects/smoke"),
        physical_bytes: 15 * 1024 * 1024 * 1024,
        logical_bytes: 15 * 1024 * 1024 * 1024,
        file_count: 200,
        last_modified_ts: 1_700_000_000,
        sparse: false,
        children: vec![],
    });
    let pkt = build_context_packet(&scan, None, home, true, 30);
    assert_eq!(pkt.unknown_heavy_dirs.len(), 1);
    assert_eq!(
        pkt.unknown_heavy_dirs[0].path,
        "~/.opensingertrain/projects/smoke"
    );
}

#[test]
fn context_packet_excludes_covered_candidates_blacklists_and_caps_max_unknown_dirs() {
    let home = Path::new("/Users/alice");
    let mut scan = ScanReport::empty_for_test("s2".into(), home);

    // Home itself and hard-blacklisted Documents must never be emitted as unknown cleanup dirs.
    scan.top_dirs.push(DirSummary {
        path: home.to_path_buf(),
        physical_bytes: 200 * 1024 * 1024 * 1024,
        logical_bytes: 200 * 1024 * 1024 * 1024,
        file_count: 1000,
        last_modified_ts: 1_700_000_000,
        sparse: false,
        children: vec![],
    });
    scan.top_dirs.push(DirSummary {
        path: home.join("Documents"),
        physical_bytes: 50 * 1024 * 1024 * 1024,
        logical_bytes: 50 * 1024 * 1024 * 1024,
        file_count: 500,
        last_modified_ts: 1_700_000_000,
        sparse: false,
        children: vec![],
    });

    // Exact candidate match and child-of-candidate must be excluded.
    let uv_cache = home.join(".cache/uv");
    scan.candidates.push(CleanupCandidate {
        id: "cand-uv".into(),
        path: uv_cache.clone(),
        rule_id: "dev_cache.uv".into(),
        title: "uv cache".into(),
        category: "dev_cache".into(),
        tier: RiskTier::Tier1Safe,
        action: CleanupAction::Remove,
        estimated_bytes: 20 * 1024 * 1024 * 1024,
        last_modified_ts: 1_700_000_000,
        reason: "cache".into(),
        safety: SafetyFlags::default(),
        source: CandidateSource::Rule,
    });
    scan.top_dirs.push(DirSummary {
        path: uv_cache.clone(),
        physical_bytes: 20 * 1024 * 1024 * 1024,
        logical_bytes: 20 * 1024 * 1024 * 1024,
        file_count: 100,
        last_modified_ts: 1_700_000_000,
        sparse: false,
        children: vec![],
    });
    scan.top_dirs.push(DirSummary {
        path: uv_cache.join("archive-v0"),
        physical_bytes: 18 * 1024 * 1024 * 1024,
        logical_bytes: 18 * 1024 * 1024 * 1024,
        file_count: 90,
        last_modified_ts: 1_700_000_000,
        sparse: false,
        children: vec![],
    });

    // Ancestor completely covered by rule candidate must also be excluded.
    scan.top_dirs.push(DirSummary {
        path: home.join(".cache"),
        physical_bytes: 20 * 1024 * 1024 * 1024,
        logical_bytes: 20 * 1024 * 1024 * 1024,
        file_count: 100,
        last_modified_ts: 1_700_000_000,
        sparse: false,
        children: vec![],
    });

    // Three unknown heavy dirs; cap = 2 must keep the 2 heaviest.
    scan.top_dirs.push(DirSummary {
        path: home.join("mystery_small"),
        physical_bytes: 1_000,
        logical_bytes: 1_000,
        file_count: 1,
        last_modified_ts: 1_700_000_000,
        sparse: false,
        children: vec![],
    });
    scan.top_dirs.push(DirSummary {
        path: home.join("mystery_huge"),
        physical_bytes: 9_000_000,
        logical_bytes: 9_000_000,
        file_count: 10,
        last_modified_ts: 1_700_000_000,
        sparse: false,
        children: vec![DirSummary {
            path: home.join("mystery_huge/weights"),
            physical_bytes: 8_000_000,
            logical_bytes: 8_000_000,
            file_count: 5,
            last_modified_ts: 1_700_000_000,
            sparse: false,
            children: vec![],
        }],
    });
    scan.top_dirs.push(DirSummary {
        path: home.join("mystery_mid"),
        physical_bytes: 5_000_000,
        logical_bytes: 5_000_000,
        file_count: 5,
        last_modified_ts: 1_700_000_000,
        sparse: false,
        children: vec![],
    });

    let org = OrganizeScanResult {
        items: vec![OrganizeItem {
            id: "org-1".into(),
            path: home.join("Downloads/spec.pdf"),
            name: "spec.pdf".into(),
            ext: "pdf".into(),
            source: OrganizeSource::Downloads,
            kind: OrganizeItemKind::RegularFile,
            size_bytes: 2048,
            last_modified_ts: 1_700_000_000,
            sha256: Some("abc".into()),
            duplicate_group: None,
            summary_hint: None,
        }],
        duplicate_groups: BTreeMap::new(),
        duplicates_reclaimable_bytes: 0,
        target_skeleton: vec!["Finance".into()],
        blindspots: vec![],
    };

    let pkt = build_context_packet(&scan, Some(&org), home, true, 2);
    assert_eq!(pkt.unknown_heavy_dirs.len(), 2);
    assert_eq!(pkt.unknown_heavy_dirs[0].path, "~/mystery_huge");
    assert_eq!(pkt.unknown_heavy_dirs[1].path, "~/mystery_mid");
    assert!(!pkt.unknown_heavy_dirs[0].child_summaries.is_empty());
    assert_eq!(pkt.organize_items.len(), 1);
    assert_eq!(pkt.organize_items[0].path, "~/Downloads/spec.pdf");
    assert_eq!(pkt.target_skeleton, vec!["Finance".to_string()]);
    assert!(!pkt.volume_summary.contains("/Users/alice"));

    // redact_home = false keeps full home paths.
    let unredacted = build_context_packet(&scan, Some(&org), home, false, 2);
    assert_eq!(
        unredacted.unknown_heavy_dirs[0].path,
        "/Users/alice/mystery_huge"
    );
    assert_eq!(
        unredacted.organize_items[0].path,
        "/Users/alice/Downloads/spec.pdf"
    );
}

#[test]
fn parse_ai_json_handles_markdown_fences_and_rejects_malformed() {
    let fenced = "Here is the result:\n```json\n{\"cleanup_suggestions\":[{\"path\":\"~/.opensingertrain/smoke\",\"category\":\"ai_checkpoint\",\"tier\":\"tier2\",\"reason\":\"smoke test\",\"recommended_action\":\"trash\"}],\"organize_proposals\":[]}\n```";
    let parsed = parse_ai_json_response(fenced).unwrap();
    assert_eq!(parsed.cleanup_suggestions.len(), 1);
    assert_eq!(parsed.cleanup_suggestions[0].tier, AiTier::Tier2);
    assert_eq!(
        parsed.cleanup_suggestions[0].recommended_action,
        AiRecommendedAction::Trash
    );

    // Plain ``` fence without json tag and valid organize proposal.
    let plain_fenced = "```\n{\"cleanup_suggestions\":[],\"organize_proposals\":[{\"item_id\":\"org-1\",\"dest_dir\":\"Finance/Invoices\",\"action\":\"move\",\"reason\":\"invoice pdf\",\"confidence\":0.92}]}\n```";
    let parsed2 = parse_ai_json_response(plain_fenced).unwrap();
    assert_eq!(parsed2.organize_proposals.len(), 1);
    assert_eq!(parsed2.organize_proposals[0].action, AiOrganizeAction::Move);

    // Backticks inside JSON string inside ```JSON fence must parse cleanly.
    let inner_ticks = "```JSON\n{\"cleanup_suggestions\":[{\"path\":\"~/x\",\"category\":\"build\",\"tier\":\"tier2\",\"reason\":\"has ```backticks```\",\"recommended_action\":\"trash\"}],\"organize_proposals\":[]}\n```";
    assert_eq!(
        parse_ai_json_response(inner_ticks)
            .unwrap()
            .cleanup_suggestions
            .len(),
        1
    );

    // Reject malformed payloads, missing fields, empty strings, invalid enums, bad dest_name, and bad confidence.
    assert!(parse_ai_json_response("not json at all").is_err());
    assert!(parse_ai_json_response("{}").is_err());
    assert!(parse_ai_json_response("{\"cleanup_suggestions\":[]}").is_err());
    assert!(parse_ai_json_response(
        "{\"cleanup_suggestions\":[{\"path\":\"\",\"category\":\"c\",\"tier\":\"tier2\",\"reason\":\"r\",\"recommended_action\":\"trash\"}],\"organize_proposals\":[]}"
    ).is_err());
    assert!(parse_ai_json_response(
        "{\"cleanup_suggestions\":[{\"path\":\"~/x\",\"category\":\"c\",\"tier\":\"tier99\",\"reason\":\"r\",\"recommended_action\":\"trash\"}],\"organize_proposals\":[]}"
    ).is_err());
    assert!(parse_ai_json_response(
        "{\"cleanup_suggestions\":[{\"path\":\"~/x\",\"category\":\"c\",\"tier\":\"tier2\",\"reason\":\"r\",\"recommended_action\":\"nuke\"}],\"organize_proposals\":[]}"
    ).is_err());
    assert!(parse_ai_json_response(
        "{\"cleanup_suggestions\":[],\"organize_proposals\":[{\"item_id\":\"org-1\",\"dest_dir\":\"Fin\",\"action\":\"move\",\"reason\":\"r\",\"confidence\":1.5}]}"
    ).is_err());
    assert!(parse_ai_json_response(
        "{\"cleanup_suggestions\":[],\"organize_proposals\":[{\"item_id\":\"org-1\",\"dest_dir\":\"Fin\",\"dest_name\":\"../evil.pdf\",\"action\":\"move\",\"reason\":\"r\",\"confidence\":0.9}]}"
    ).is_err());
}

#[tokio::test]
async fn openai_compat_client_calls_mock_server_and_parses_result() {
    let app = Router::new().route(
        "/v1/chat/completions",
        post(|| async {
            Json(json!({
                "choices": [{ "message": { "content": "{\"cleanup_suggestions\":[],\"organize_proposals\":[]}" } }]
            }))
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let mut cfg = AppConfig::default_for_home(Path::new("/tmp"));
    cfg.ai_provider = AiProviderKind::OpenAiCompat;
    cfg.ai_base_url = Some(format!("http://{addr}/v1"));
    cfg.ai_model = "gpt-test".into();
    cfg.ai_api_key = Some("sk-test".into());
    let client = AiClient::from_config(&cfg).unwrap();
    let pkt = build_context_packet(
        &ScanReport::empty_for_test("s1".into(), Path::new("/tmp")),
        None,
        Path::new("/tmp"),
        true,
        10,
    );
    let res = client.analyze(&pkt, AnalyzeScope::All).await.unwrap();
    assert!(res.cleanup_suggestions.is_empty());
}

type CapturedHeaders = Arc<Mutex<Vec<(String, Option<String>)>>>;

#[tokio::test]
async fn gemini_anthropic_and_ollama_clients_call_mock_servers_and_protect_keys() {
    let captured_headers: CapturedHeaders = Arc::new(Mutex::new(Vec::new()));

    let h_gem = Arc::clone(&captured_headers);
    let h_ant = Arc::clone(&captured_headers);

    let app = Router::new()
        .route(
            "/v1beta/models/gemini-2.5-flash:generateContent",
            post(move |headers: HeaderMap, req: Request| {
                let h_gem = Arc::clone(&h_gem);
                async move {
                    let query = req.uri().query().map(str::to_string);
                    let key_hdr = headers
                        .get("x-goog-api-key")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    h_gem.lock().unwrap().push(("gemini".into(), key_hdr));
                    // API key must travel in header, never query string.
                    assert!(query.is_none(), "unexpected query string: {query:?}");
                    Json(json!({
                        "candidates": [{
                            "content": {
                                "parts": [{
                                    "text": "```json\n{\"cleanup_suggestions\":[{\"path\":\"~/tmp_gem\",\"category\":\"ai_checkpoint\",\"tier\":\"tier2\",\"reason\":\"old run\",\"recommended_action\":\"trash\"}],\"organize_proposals\":[]}\n```"
                                }]
                            }
                        }]
                    }))
                }
            }),
        )
        .route(
            "/v1/messages",
            post(move |headers: HeaderMap| {
                let h_ant = Arc::clone(&h_ant);
                async move {
                    let key_hdr = headers
                        .get("x-api-key")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    let ver = headers
                        .get("anthropic-version")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    assert_eq!(ver.as_deref(), Some("2023-06-01"));
                    h_ant.lock().unwrap().push(("anthropic".into(), key_hdr));
                    Json(json!({
                        "content": [{
                            "type": "text",
                            "text": "{\"cleanup_suggestions\":[],\"organize_proposals\":[{\"item_id\":\"org-1\",\"dest_dir\":\"Reports\",\"action\":\"move\",\"reason\":\"match\",\"confidence\":0.88}]}"
                        }]
                    }))
                }
            }),
        )
        .route(
            "/api/chat",
            post(|| async {
                Json(json!({
                    "message": {
                        "role": "assistant",
                        "content": "{\"cleanup_suggestions\":[{\"path\":\"~/tmp_ollama\",\"category\":\"other\",\"tier\":\"tier2\",\"reason\":\"stale\",\"recommended_action\":\"trash\"}],\"organize_proposals\":[]}"
                    }
                }))
            }),
        )
        .route(
            "/err/v1beta/models/gemini-err:generateContent",
            post(|| async {
                (
                    StatusCode::UNAUTHORIZED,
                    "bad key gem-super-secret-xyz",
                )
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let pkt = build_context_packet(
        &ScanReport::empty_for_test("s1".into(), Path::new("/tmp")),
        None,
        Path::new("/tmp"),
        true,
        10,
    );

    // Env var fallback tests (serialized synchronously under ENV_LOCK, dropped before .await).
    let (gem_client, ant_client) = {
        let _guard = ENV_LOCK.lock().unwrap();
        let _restore =
            EnvRestore::capture(&["OPENAI_API_KEY", "GEMINI_API_KEY", "ANTHROPIC_API_KEY"]);
        std::env::remove_var("OPENAI_API_KEY");
        std::env::remove_var("GEMINI_API_KEY");
        std::env::remove_var("ANTHROPIC_API_KEY");

        let mut cfg_missing = AppConfig::default_for_home(Path::new("/tmp"));
        cfg_missing.ai_provider = AiProviderKind::OpenAiCompat;
        assert!(matches!(
            AiClient::from_config(&cfg_missing),
            Err(AiError::MissingApiKey {
                provider: AiProviderKind::OpenAiCompat,
                env_var: "OPENAI_API_KEY"
            })
        ));

        std::env::set_var("GEMINI_API_KEY", "gem-env-secret");
        let mut cfg_gem = AppConfig::default_for_home(Path::new("/tmp"));
        cfg_gem.ai_provider = AiProviderKind::Gemini;
        cfg_gem.ai_base_url = Some(format!("http://{addr}"));
        cfg_gem.ai_model = "gemini-2.5-flash".into();
        let gem_client = AiClient::from_config(&cfg_gem).unwrap();
        // Debug formatting must never leak the API key.
        assert!(!format!("{gem_client:?}").contains("gem-env-secret"));

        std::env::set_var("ANTHROPIC_API_KEY", "ant-env-secret");
        let mut cfg_ant = AppConfig::default_for_home(Path::new("/tmp"));
        cfg_ant.ai_provider = AiProviderKind::Anthropic;
        cfg_ant.ai_base_url = Some(format!("http://{addr}"));
        cfg_ant.ai_model = "claude-test".into();
        let ant_client = AiClient::from_config(&cfg_ant).unwrap();
        assert!(!format!("{ant_client:?}").contains("ant-env-secret"));

        (gem_client, ant_client)
    };

    let gem_res = gem_client.analyze(&pkt, AnalyzeScope::Clean).await.unwrap();
    assert_eq!(gem_res.cleanup_suggestions.len(), 1);
    assert!(gem_res.organize_proposals.is_empty());

    let ant_res = ant_client
        .analyze(&pkt, AnalyzeScope::Organize)
        .await
        .unwrap();
    assert!(ant_res.cleanup_suggestions.is_empty());
    assert_eq!(ant_res.organize_proposals.len(), 1);

    // Ollama requires no API key.
    let mut cfg_ollama = AppConfig::default_for_home(Path::new("/tmp"));
    cfg_ollama.ai_provider = AiProviderKind::Ollama;
    cfg_ollama.ai_base_url = Some(format!("http://{addr}"));
    cfg_ollama.ai_model = "qwen2.5:14b".into();
    cfg_ollama.ai_api_key = None;
    let ollama_client = AiClient::from_config(&cfg_ollama).unwrap();
    let ollama_res = ollama_client
        .analyze(&pkt, AnalyzeScope::All)
        .await
        .unwrap();
    assert_eq!(ollama_res.cleanup_suggestions.len(), 1);

    // HTTP errors must scrub any echoed secret key.
    let mut cfg_err = AppConfig::default_for_home(Path::new("/tmp"));
    cfg_err.ai_provider = AiProviderKind::Gemini;
    cfg_err.ai_base_url = Some(format!("http://{addr}/err"));
    cfg_err.ai_model = "gemini-err".into();
    cfg_err.ai_api_key = Some("gem-super-secret-xyz".into());
    let err_client = AiClient::from_config(&cfg_err).unwrap();
    let err = err_client
        .analyze(&pkt, AnalyzeScope::All)
        .await
        .unwrap_err();
    assert!(!err.to_string().contains("gem-super-secret-xyz"));

    let headers_log = captured_headers.lock().unwrap();
    assert!(headers_log
        .iter()
        .any(|(p, k)| p == "gemini" && k.as_deref() == Some("gem-env-secret")));
    assert!(headers_log
        .iter()
        .any(|(p, k)| p == "anthropic" && k.as_deref() == Some("ant-env-secret")));
}

#[test]
fn materialize_proposals_enforces_provenance_blacklist_tiers_and_dest_containment() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let target_root = home.join("Documents");
    let scanned_root = home.join("workdir");
    let dirty_repo = scanned_root.join("dirty_repo");
    let running_dir = scanned_root.join("running_app");
    let safe_dir = scanned_root.join("old_checkpoints");
    let unscanned_dir = home.join("unscanned_secret");
    let ssh_dir = home.join(".ssh");
    let outside_dir = home.join("outside_docs");
    std::fs::create_dir_all(&target_root).unwrap();
    std::fs::create_dir_all(target_root.join("Finance")).unwrap();
    std::fs::create_dir_all(&dirty_repo).unwrap();
    std::fs::create_dir_all(&running_dir).unwrap();
    std::fs::create_dir_all(&safe_dir).unwrap();
    std::fs::create_dir_all(&unscanned_dir).unwrap();
    std::fs::create_dir_all(&ssh_dir).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();

    // Symlink inside target_root pointing outside target_root.
    symlink(&outside_dir, target_root.join("escape_link")).unwrap();

    // Make dirty_repo a real dirty git repository.
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&dirty_repo)
        .status()
        .unwrap();
    std::fs::write(dirty_repo.join("wip.txt"), "uncommitted").unwrap();

    // Make scan report with provenance ONLY on `scanned_root` and `ssh_dir` (to verify blacklist beats provenance).
    let mut scan = ScanReport::empty_for_test("s-mat".into(), home);
    scan.top_dirs.push(DirSummary {
        path: scanned_root.clone(),
        physical_bytes: 5_000_000,
        logical_bytes: 5_000_000,
        file_count: 10,
        last_modified_ts: 1_700_000_000,
        sparse: false,
        children: vec![],
    });
    scan.inspected_paths.push(ssh_dir.clone());
    // Also record a candidate with running_conflict to ensure AI cannot promote it to Tier1Safe.
    scan.candidates.push(CleanupCandidate::for_test(
        "rule-running",
        &running_dir,
        RiskTier::Tier3Protected,
        CleanupAction::Trash,
        SafetyFlags {
            running_conflict: true,
            running_process: Some("TestApp".into()),
            ..Default::default()
        },
    ));

    let dl_item = OrganizeItem {
        id: "org-dl-1".into(),
        path: home.join("Downloads/report.pdf"),
        name: "report.pdf".into(),
        ext: "pdf".into(),
        source: OrganizeSource::Downloads,
        kind: OrganizeItemKind::RegularFile,
        size_bytes: 4096,
        last_modified_ts: 1_700_000_000,
        sha256: Some("1111".into()),
        duplicate_group: None,
        summary_hint: None,
    };
    let dl_item_2 = OrganizeItem {
        id: "org-dl-2".into(),
        path: home.join("Downloads/note.pdf"),
        name: "note.pdf".into(),
        ext: "pdf".into(),
        source: OrganizeSource::Downloads,
        kind: OrganizeItemKind::RegularFile,
        size_bytes: 4096,
        last_modified_ts: 1_700_000_000,
        sha256: Some("2222".into()),
        duplicate_group: None,
        summary_hint: None,
    };
    let dl_item_3 = OrganizeItem {
        id: "org-dl-3".into(),
        path: home.join("Downloads/abs_escape.pdf"),
        name: "abs_escape.pdf".into(),
        ext: "pdf".into(),
        source: OrganizeSource::Downloads,
        kind: OrganizeItemKind::RegularFile,
        size_bytes: 4096,
        last_modified_ts: 1_700_000_000,
        sha256: Some("3333".into()),
        duplicate_group: None,
        summary_hint: None,
    };
    let dl_item_4 = OrganizeItem {
        id: "org-dl-4".into(),
        path: home.join("Downloads/sym_escape.pdf"),
        name: "sym_escape.pdf".into(),
        ext: "pdf".into(),
        source: OrganizeSource::Downloads,
        kind: OrganizeItemKind::RegularFile,
        size_bytes: 4096,
        last_modified_ts: 1_700_000_000,
        sha256: Some("4444".into()),
        duplicate_group: None,
        summary_hint: None,
    };
    let org = OrganizeScanResult {
        items: vec![
            dl_item.clone(),
            dl_item_2.clone(),
            dl_item_3.clone(),
            dl_item_4.clone(),
        ],
        duplicate_groups: BTreeMap::new(),
        duplicates_reclaimable_bytes: 0,
        target_skeleton: vec!["Finance".into()],
        blindspots: vec![],
    };

    let ai = AiDiagnosisResult {
        cleanup_suggestions: vec![
            // Outside provenance -> must be rejected
            AiCleanupSuggestion {
                path: "~/unscanned_secret".into(),
                title: None,
                category: "other".into(),
                tier: AiTier::Tier1,
                reason: "injected".into(),
                recommended_action: AiRecommendedAction::Remove,
            },
            // Hard blacklisted even though inspected_paths includes it -> must be rejected
            AiCleanupSuggestion {
                path: "~/.ssh".into(),
                title: None,
                category: "other".into(),
                tier: AiTier::Tier1,
                reason: "blacklisted".into(),
                recommended_action: AiRecommendedAction::Remove,
            },
            // Git dirty repo where AI asked for Tier1 + Remove -> demoted to Tier2Review + Trash
            AiCleanupSuggestion {
                path: "~/workdir/dirty_repo".into(),
                title: None,
                category: "build_artifacts".into(),
                tier: AiTier::Tier1,
                reason: "old repo".into(),
                recommended_action: AiRecommendedAction::Remove,
            },
            // Running conflict where AI asked for Tier1 -> forced to Tier3Protected
            AiCleanupSuggestion {
                path: "~/workdir/running_app".into(),
                title: None,
                category: "app_data".into(),
                tier: AiTier::Tier1,
                reason: "app cache".into(),
                recommended_action: AiRecommendedAction::Remove,
            },
            // Valid Tier2 suggestion -> allowed with expanded path
            AiCleanupSuggestion {
                path: "~/workdir/old_checkpoints".into(),
                title: None,
                category: "ai_checkpoint".into(),
                tier: AiTier::Tier2,
                reason: "stale checkpoint".into(),
                recommended_action: AiRecommendedAction::Trash,
            },
        ],
        organize_proposals: vec![
            // .. escape -> rejected
            AiOrganizeSuggestion {
                item_id: dl_item.id.clone(),
                dest_dir: "../outside_docs".into(),
                dest_name: None,
                action: AiOrganizeAction::Move,
                reason: "traversal".into(),
                confidence: 0.9,
            },
            // Absolute outside path -> rejected
            AiOrganizeSuggestion {
                item_id: dl_item_3.id.clone(),
                dest_dir: "~/outside_docs".into(),
                dest_name: None,
                action: AiOrganizeAction::Move,
                reason: "outside".into(),
                confidence: 0.9,
            },
            // Symlink escape inside target_root -> rejected
            AiOrganizeSuggestion {
                item_id: dl_item_4.id.clone(),
                dest_dir: "escape_link/nested".into(),
                dest_name: None,
                action: AiOrganizeAction::Move,
                reason: "symlink escape".into(),
                confidence: 0.9,
            },
            // Valid existing dir specified via ~/Documents/... inside target_root -> accepted with creates_new_dir = false
            AiOrganizeSuggestion {
                item_id: dl_item_2.id.clone(),
                dest_dir: "~/Documents/Finance".into(),
                dest_name: None,
                action: AiOrganizeAction::Move,
                reason: "finance report".into(),
                confidence: 0.95,
            },
        ],
    };

    let (clean_cands, org_props) =
        materialize_proposals(&ai, &scan, Some(&org), &target_root, home);

    assert!(!clean_cands.iter().any(|c| c.path == unscanned_dir));
    assert!(!clean_cands.iter().any(|c| c.path == ssh_dir));

    let dirty_cand = clean_cands.iter().find(|c| c.path == dirty_repo).unwrap();
    assert_ne!(dirty_cand.tier, RiskTier::Tier1Safe);
    assert_eq!(dirty_cand.tier, RiskTier::Tier2Review);
    assert!(dirty_cand.safety.git_dirty);
    assert_eq!(dirty_cand.action, CleanupAction::Trash);

    let running_cand = clean_cands.iter().find(|c| c.path == running_dir).unwrap();
    assert_eq!(running_cand.tier, RiskTier::Tier3Protected);
    assert!(running_cand.safety.running_conflict);

    let safe_cand = clean_cands.iter().find(|c| c.path == safe_dir).unwrap();
    assert_eq!(safe_cand.tier, RiskTier::Tier2Review);
    assert_eq!(safe_cand.source, CandidateSource::Ai);

    assert_eq!(org_props.len(), 1);
    assert_eq!(org_props[0].item_id, dl_item_2.id);
    assert_eq!(org_props[0].dest_dir, target_root.join("Finance"));
    assert_eq!(org_props[0].dest_path, target_root.join("Finance/note.pdf"));
    assert!(!org_props[0].creates_new_dir);
}

#[test]
fn materialize_proposals_locks_wechat_copy_verify_and_wires_trash_duplicate() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let target_root = home.join("Documents");
    std::fs::create_dir_all(target_root.join("ExistingCat")).unwrap();

    // Group 1: WeChat + Downloads + Desktop (AI proposes WeChat with Move -> locked to CopyVerify,
    // Downloads + Desktop get appended TrashDuplicate depending on WeChat item).
    let w1 = OrganizeItem {
        id: "w1".into(),
        path: home.join("wechat/contract.pdf"),
        name: "contract.pdf".into(),
        ext: "pdf".into(),
        source: OrganizeSource::WeChat,
        kind: OrganizeItemKind::RegularFile,
        size_bytes: 1000,
        last_modified_ts: 100,
        sha256: Some("sha1".into()),
        duplicate_group: Some("dup-1".into()),
        summary_hint: None,
    };
    let d1 = OrganizeItem {
        id: "d1".into(),
        path: home.join("Downloads/contract.pdf"),
        name: "contract.pdf".into(),
        ext: "pdf".into(),
        source: OrganizeSource::Downloads,
        kind: OrganizeItemKind::RegularFile,
        size_bytes: 1000,
        last_modified_ts: 101,
        sha256: Some("sha1".into()),
        duplicate_group: Some("dup-1".into()),
        summary_hint: None,
    };
    let k1 = OrganizeItem {
        id: "k1".into(),
        path: home.join("Desktop/contract_copy.pdf"),
        name: "contract_copy.pdf".into(),
        ext: "pdf".into(),
        source: OrganizeSource::Desktop,
        kind: OrganizeItemKind::RegularFile,
        size_bytes: 1000,
        last_modified_ts: 102,
        sha256: Some("sha1".into()),
        duplicate_group: Some("dup-1".into()),
        summary_hint: None,
    };

    // Group 2: Two WeChat copies + 1 Downloads copy -> second WeChat copy must NEVER become TrashDuplicate.
    let w2 = OrganizeItem {
        id: "w2".into(),
        path: home.join("wechat/chat1/invoice.pdf"),
        name: "invoice.pdf".into(),
        ext: "pdf".into(),
        source: OrganizeSource::WeChat,
        kind: OrganizeItemKind::RegularFile,
        size_bytes: 2000,
        last_modified_ts: 100,
        sha256: Some("sha2".into()),
        duplicate_group: Some("dup-2".into()),
        summary_hint: None,
    };
    let w3 = OrganizeItem {
        id: "w3".into(),
        path: home.join("wechat/chat2/invoice.pdf"),
        name: "invoice.pdf".into(),
        ext: "pdf".into(),
        source: OrganizeSource::WeChat,
        kind: OrganizeItemKind::RegularFile,
        size_bytes: 2000,
        last_modified_ts: 101,
        sha256: Some("sha2".into()),
        duplicate_group: Some("dup-2".into()),
        summary_hint: None,
    };
    let d2 = OrganizeItem {
        id: "d2".into(),
        path: home.join("Downloads/invoice.pdf"),
        name: "invoice.pdf".into(),
        ext: "pdf".into(),
        source: OrganizeSource::Downloads,
        kind: OrganizeItemKind::RegularFile,
        size_bytes: 2000,
        last_modified_ts: 102,
        sha256: Some("sha2".into()),
        duplicate_group: Some("dup-2".into()),
        summary_hint: None,
    };

    // Group 3: Unproposed duplicate group -> must NOT emit orphan TrashDuplicate.
    let d_orphan_1 = OrganizeItem {
        id: "d-orp-1".into(),
        path: home.join("Downloads/orphan.pdf"),
        name: "orphan.pdf".into(),
        ext: "pdf".into(),
        source: OrganizeSource::Downloads,
        kind: OrganizeItemKind::RegularFile,
        size_bytes: 500,
        last_modified_ts: 100,
        sha256: Some("sha3".into()),
        duplicate_group: Some("dup-orphan".into()),
        summary_hint: None,
    };
    let d_orphan_2 = OrganizeItem {
        id: "d-orp-2".into(),
        path: home.join("Desktop/orphan.pdf"),
        name: "orphan.pdf".into(),
        ext: "pdf".into(),
        source: OrganizeSource::Desktop,
        kind: OrganizeItemKind::RegularFile,
        size_bytes: 500,
        last_modified_ts: 100,
        sha256: Some("sha3".into()),
        duplicate_group: Some("dup-orphan".into()),
        summary_hint: None,
    };

    let mut duplicate_groups = BTreeMap::new();
    duplicate_groups.insert("dup-1".into(), vec!["w1".into(), "d1".into(), "k1".into()]);
    duplicate_groups.insert("dup-2".into(), vec!["w2".into(), "w3".into(), "d2".into()]);
    duplicate_groups.insert(
        "dup-orphan".into(),
        vec!["d-orp-1".into(), "d-orp-2".into()],
    );

    let org = OrganizeScanResult {
        items: vec![w1, d1, k1, w2, w3, d2, d_orphan_1, d_orphan_2],
        duplicate_groups,
        duplicates_reclaimable_bytes: 4500,
        target_skeleton: vec!["ExistingCat".into()],
        blindspots: vec![],
    };

    let ai = AiDiagnosisResult {
        cleanup_suggestions: vec![],
        organize_proposals: vec![
            AiOrganizeSuggestion {
                item_id: "w1".into(),
                dest_dir: "NewContracts".into(),
                dest_name: None,
                action: AiOrganizeAction::Move, // AI tries Move on WeChat -> must be overridden to CopyVerify!
                reason: "contract".into(),
                confidence: 0.96,
            },
            // Even if AI also proposes moving Downloads duplicate d1, WeChat w1 wins as canonical
            // primary and d1 becomes a dependent TrashDuplicate.
            AiOrganizeSuggestion {
                item_id: "d1".into(),
                dest_dir: "ExistingCat".into(),
                dest_name: None,
                action: AiOrganizeAction::Move,
                reason: "duplicate download".into(),
                confidence: 0.85,
            },
            AiOrganizeSuggestion {
                item_id: "w2".into(),
                dest_dir: "ExistingCat".into(),
                dest_name: None,
                action: AiOrganizeAction::Copy, // AI tries Copy on WeChat -> must be overridden to CopyVerify!
                reason: "invoice".into(),
                confidence: 0.91,
            },
        ],
    };

    let scan = ScanReport::empty_for_test("s-org".into(), home);
    let (_cands, props) = materialize_proposals(&ai, &scan, Some(&org), &target_root, home);

    // Primaries first (w1, w2), then TrashDuplicates (d1, k1, d2).
    assert_eq!(props.len(), 5);
    let p_w1 = props.iter().find(|p| p.item_id == "w1").unwrap();
    assert_eq!(p_w1.action, OrganizeActionKind::CopyVerify);
    assert!(p_w1.creates_new_dir);
    assert_eq!(p_w1.dest_dir, target_root.join("NewContracts"));

    let p_w2 = props.iter().find(|p| p.item_id == "w2").unwrap();
    assert_eq!(p_w2.action, OrganizeActionKind::CopyVerify);
    assert!(!p_w2.creates_new_dir);

    // w3 (WeChat) must never get TrashDuplicate.
    assert!(!props.iter().any(|p| p.item_id == "w3"));
    // Orphan group must not emit TrashDuplicate.
    assert!(!props
        .iter()
        .any(|p| p.item_id == "d-orp-1" || p.item_id == "d-orp-2"));

    for dup_id in ["d1", "k1"] {
        let idx = props.iter().position(|p| p.item_id == dup_id).unwrap();
        let w1_idx = props.iter().position(|p| p.item_id == "w1").unwrap();
        assert!(idx > w1_idx);
        assert_eq!(
            props[idx].action,
            OrganizeActionKind::TrashDuplicate {
                depends_on_item_id: "w1".into()
            }
        );
    }

    let p_d2 = props.iter().find(|p| p.item_id == "d2").unwrap();
    assert_eq!(
        p_d2.action,
        OrganizeActionKind::TrashDuplicate {
            depends_on_item_id: "w2".into()
        }
    );
}

#[test]
fn materialize_proposals_guards_ancestor_of_dirty_or_running_and_protected_home_subtrees() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();

    let projects = home.join("projects");
    let dirty_descendant = projects.join("repo");
    let workapps = home.join("workapps");
    let running_descendant = workapps.join("app");
    let projects_clean = home.join("projects_clean");
    let cargo_dir = home.join(".cargo");
    let cargo_registry = cargo_dir.join("registry");
    let user_lib = home.join("Library");
    let user_containers = user_lib.join("Containers");

    for d in [
        &dirty_descendant,
        &running_descendant,
        &projects_clean,
        &cargo_registry,
        &user_containers,
    ] {
        std::fs::create_dir_all(d).unwrap();
    }

    let mut scan = ScanReport::empty_for_test("s-anc".into(), home);
    for d in [&projects, &workapps, &projects_clean, &cargo_dir, &user_lib] {
        scan.top_dirs.push(DirSummary {
            path: d.clone(),
            physical_bytes: 2_000_000,
            logical_bytes: 2_000_000,
            file_count: 10,
            last_modified_ts: 1_700_000_000,
            sparse: false,
            children: vec![],
        });
    }

    scan.candidates.push(CleanupCandidate::for_test(
        "cand-dirty-child",
        &dirty_descendant,
        RiskTier::Tier2Review,
        CleanupAction::Trash,
        SafetyFlags {
            git_dirty: true,
            ..Default::default()
        },
    ));
    scan.candidates.push(CleanupCandidate::for_test(
        "cand-running-child",
        &running_descendant,
        RiskTier::Tier3Protected,
        CleanupAction::Trash,
        SafetyFlags {
            running_conflict: true,
            running_process: Some("AppProc".into()),
            ..Default::default()
        },
    ));

    let ai = AiDiagnosisResult {
        cleanup_suggestions: vec![
            // Ancestor of dirty candidate -> must NOT stay Tier1Safe + Remove
            AiCleanupSuggestion {
                path: "~/projects".into(),
                title: None,
                category: "build_artifacts".into(),
                tier: AiTier::Tier1,
                reason: "parent project dir".into(),
                recommended_action: AiRecommendedAction::Remove,
            },
            // Ancestor of running_conflict candidate -> must be forced to Tier3Protected
            AiCleanupSuggestion {
                path: "~/workapps".into(),
                title: None,
                category: "app_data".into(),
                tier: AiTier::Tier1,
                reason: "parent app dir".into(),
                recommended_action: AiRecommendedAction::Remove,
            },
            // Sibling prefix must NOT inherit dirty/running flags
            AiCleanupSuggestion {
                path: "~/projects_clean".into(),
                title: None,
                category: "build_artifacts".into(),
                tier: AiTier::Tier1,
                reason: "clean cache".into(),
                recommended_action: AiRecommendedAction::Remove,
            },
            // Ancestor of ~/.cargo/bin -> must be rejected
            AiCleanupSuggestion {
                path: "~/.cargo".into(),
                title: None,
                category: "dev_cache".into(),
                tier: AiTier::Tier1,
                reason: "cargo home".into(),
                recommended_action: AiRecommendedAction::Remove,
            },
            // Child ~/.cargo/registry (does not contain ~/.cargo/bin) -> allowed
            AiCleanupSuggestion {
                path: "~/.cargo/registry".into(),
                title: None,
                category: "dev_cache".into(),
                tier: AiTier::Tier1,
                reason: "cargo registry".into(),
                recommended_action: AiRecommendedAction::Remove,
            },
            // ~/Library and ~/Library/Containers contain WeChat container -> must be rejected
            AiCleanupSuggestion {
                path: "~/Library".into(),
                title: None,
                category: "app_data".into(),
                tier: AiTier::Tier2,
                reason: "user library".into(),
                recommended_action: AiRecommendedAction::Trash,
            },
            AiCleanupSuggestion {
                path: "~/Library/Containers".into(),
                title: None,
                category: "app_data".into(),
                tier: AiTier::Tier2,
                reason: "containers".into(),
                recommended_action: AiRecommendedAction::Trash,
            },
        ],
        organize_proposals: vec![],
    };

    let (clean_cands, _) = materialize_proposals(&ai, &scan, None, &home.join("Documents"), home);

    let proj_cand = clean_cands.iter().find(|c| c.path == projects).unwrap();
    assert_eq!(proj_cand.tier, RiskTier::Tier2Review);
    assert_eq!(proj_cand.action, CleanupAction::Trash);
    assert!(proj_cand.safety.git_dirty);

    let app_cand = clean_cands.iter().find(|c| c.path == workapps).unwrap();
    assert_eq!(app_cand.tier, RiskTier::Tier3Protected);
    assert!(app_cand.safety.running_conflict);

    let clean_cand = clean_cands
        .iter()
        .find(|c| c.path == projects_clean)
        .unwrap();
    assert_eq!(clean_cand.tier, RiskTier::Tier1Safe);
    assert_eq!(clean_cand.action, CleanupAction::Remove);

    assert!(!clean_cands.iter().any(|c| c.path == cargo_dir));
    assert!(clean_cands.iter().any(|c| c.path == cargo_registry));
    assert!(!clean_cands.iter().any(|c| c.path == user_lib));
    assert!(!clean_cands.iter().any(|c| c.path == user_containers));
}

#[tokio::test]
async fn model_id_slash_allowed_for_openai_and_ollama_but_rejected_for_gemini() {
    let seen_models: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_oai = Arc::clone(&seen_models);
    let seen_ol = Arc::clone(&seen_models);

    let app = Router::new()
        .route(
            "/v1/chat/completions",
            post(move |Json(body): Json<serde_json::Value>| {
                let seen_oai = Arc::clone(&seen_oai);
                async move {
                    if let Some(m) = body.get("model").and_then(|v| v.as_str()) {
                        seen_oai.lock().unwrap().push(m.to_string());
                    }
                    Json(json!({
                        "choices": [{ "message": { "content": "{\"cleanup_suggestions\":[],\"organize_proposals\":[]}" } }]
                    }))
                }
            }),
        )
        .route(
            "/api/chat",
            post(move |Json(body): Json<serde_json::Value>| {
                let seen_ol = Arc::clone(&seen_ol);
                async move {
                    if let Some(m) = body.get("model").and_then(|v| v.as_str()) {
                        seen_ol.lock().unwrap().push(m.to_string());
                    }
                    Json(json!({
                        "message": { "role": "assistant", "content": "{\"cleanup_suggestions\":[],\"organize_proposals\":[]}" }
                    }))
                }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let pkt = build_context_packet(
        &ScanReport::empty_for_test("s1".into(), Path::new("/tmp")),
        None,
        Path::new("/tmp"),
        true,
        10,
    );

    let mut cfg_oai = AppConfig::default_for_home(Path::new("/tmp"));
    cfg_oai.ai_provider = AiProviderKind::OpenAiCompat;
    cfg_oai.ai_base_url = Some(format!("http://{addr}/v1"));
    cfg_oai.ai_model = "anthropic/claude-3.5-sonnet".into();
    cfg_oai.ai_api_key = Some("sk-test".into());
    let oai_client = AiClient::from_config(&cfg_oai).unwrap();
    oai_client.analyze(&pkt, AnalyzeScope::All).await.unwrap();

    let mut cfg_ol = AppConfig::default_for_home(Path::new("/tmp"));
    cfg_ol.ai_provider = AiProviderKind::Ollama;
    cfg_ol.ai_base_url = Some(format!("http://{addr}"));
    cfg_ol.ai_model = "hf.co/org/model:q4".into();
    cfg_ol.ai_api_key = None;
    let ol_client = AiClient::from_config(&cfg_ol).unwrap();
    ol_client.analyze(&pkt, AnalyzeScope::All).await.unwrap();

    let mut cfg_ant = AppConfig::default_for_home(Path::new("/tmp"));
    cfg_ant.ai_provider = AiProviderKind::Anthropic;
    cfg_ant.ai_model = "custom/claude-proxy".into();
    cfg_ant.ai_api_key = Some("ant-test".into());
    assert!(AiClient::from_config(&cfg_ant).is_ok());

    for bad in [
        "models/gemini-2.5-flash",
        "gemini?key=x",
        "gemini#frag",
        "../evil",
        "gemini with space",
        "gemini\nline",
    ] {
        let mut cfg_gem = AppConfig::default_for_home(Path::new("/tmp"));
        cfg_gem.ai_provider = AiProviderKind::Gemini;
        cfg_gem.ai_model = bad.into();
        cfg_gem.ai_api_key = Some("gem-test".into());
        assert!(
            matches!(
                AiClient::from_config(&cfg_gem),
                Err(AiError::InvalidConfig(_))
            ),
            "expected Gemini to reject model {bad:?}"
        );
    }

    // Whitespace/control chars remain rejected across non-Gemini providers too.
    for bad_ws in ["bad model", "bad\tmodel", ""] {
        let mut cfg_bad = AppConfig::default_for_home(Path::new("/tmp"));
        cfg_bad.ai_provider = AiProviderKind::OpenAiCompat;
        cfg_bad.ai_model = bad_ws.into();
        cfg_bad.ai_api_key = Some("sk-test".into());
        assert!(matches!(
            AiClient::from_config(&cfg_bad),
            Err(AiError::InvalidConfig(_))
        ));
    }

    let models = seen_models.lock().unwrap().clone();
    assert_eq!(
        models,
        vec![
            "anthropic/claude-3.5-sonnet".to_string(),
            "hf.co/org/model:q4".to_string()
        ]
    );
}

#[tokio::test]
async fn analyze_batches_large_organize_items_and_merges_proposals() {
    let seen_prompts: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_prompts);

    let app = Router::new().route(
        "/v1/chat/completions",
        post(move |Json(body): Json<serde_json::Value>| {
            let seen_clone = Arc::clone(&seen_clone);
            async move {
                let user_msg = body["messages"][1]["content"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string();
                let batch_idx = {
                    let mut guard = seen_clone.lock().unwrap();
                    guard.push(user_msg);
                    guard.len()
                };
                let payload = if batch_idx == 1 {
                    json!({
                        "cleanup_suggestions": [{
                            "path": "~/mystery_heavy",
                            "category": "ai_checkpoint",
                            "tier": "tier2",
                            "reason": "stale weights",
                            "recommended_action": "trash"
                        }],
                        "organize_proposals": [{
                            "item_id": "item-00",
                            "dest_dir": "Archive",
                            "action": "move",
                            "reason": "batch 1",
                            "confidence": 0.91
                        }]
                    })
                } else {
                    json!({
                        "cleanup_suggestions": [],
                        "organize_proposals": [{
                            "item_id": "item-64",
                            "dest_dir": "Invoices",
                            "action": "move",
                            "reason": "batch 2",
                            "confidence": 0.89
                        }]
                    })
                };
                Json(json!({
                    "choices": [{ "message": { "content": payload.to_string() } }]
                }))
            }
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let mut cfg = AppConfig::default_for_home(Path::new("/tmp"));
    cfg.ai_provider = AiProviderKind::OpenAiCompat;
    cfg.ai_base_url = Some(format!("http://{addr}/v1"));
    cfg.ai_model = "gpt-batch-test".into();
    cfg.ai_api_key = Some("sk-batch".into());
    let client = AiClient::from_config(&cfg).unwrap();

    let total_items = MAX_ORGANIZE_BATCH_ITEMS + 15;
    assert_eq!(total_items, 65);
    let organize_items = (0..total_items)
        .map(|i| OrganizeItemBrief {
            id: format!("item-{i:02}"),
            path: format!("~/Downloads/doc-{i:02}.pdf"),
            name: format!("doc-{i:02}.pdf"),
            ext: "pdf".into(),
            source: OrganizeSource::Downloads,
            kind: OrganizeItemKind::RegularFile,
            size_bytes: 1024,
            last_modified_ts: 1_700_000_000,
            duplicate_group: None,
            summary_hint: None,
        })
        .collect();

    let pkt = ContextPacket {
        volume_summary: "vol summary".into(),
        unknown_heavy_dirs: vec![UnknownDirBrief {
            path: "~/mystery_heavy".into(),
            physical_bytes: 10_000_000,
            logical_bytes: 10_000_000,
            file_count: 5,
            last_modified_ts: 1_700_000_000,
            sparse: false,
            child_summaries: vec![],
            git_dirty: false,
        }],
        organize_items,
        target_skeleton: vec!["Archive".into(), "Invoices".into()],
    };

    let res = client.analyze(&pkt, AnalyzeScope::All).await.unwrap();
    assert_eq!(res.cleanup_suggestions.len(), 1);
    assert_eq!(res.cleanup_suggestions[0].path, "~/mystery_heavy");
    assert_eq!(res.organize_proposals.len(), 2);
    assert_eq!(res.organize_proposals[0].item_id, "item-00");
    assert_eq!(res.organize_proposals[1].item_id, "item-64");

    let prompts = seen_prompts.lock().unwrap();
    assert_eq!(prompts.len(), 2);
    assert!(prompts[0].contains("item-00"));
    assert!(prompts[0].contains("item-49"));
    assert!(!prompts[0].contains("item-50"));
    assert!(prompts[0].contains("mystery_heavy"));
    assert!(prompts[1].contains("item-50"));
    assert!(prompts[1].contains("item-64"));
    assert!(!prompts[1].contains("item-49"));
    assert!(!prompts[1].contains("mystery_heavy"));
}

#[tokio::test]
async fn gemini_filters_thought_parts_before_parsing_json() {
    let app = Router::new().route(
        "/v1beta/models/gemini-2.5-pro:generateContent",
        post(|| async {
            Json(json!({
                "candidates": [{
                    "content": {
                        "parts": [
                            {
                                "thought": true,
                                "text": "Let me think {not valid json...}"
                            },
                            {
                                "text": "{\"cleanup_suggestions\":[{\"path\":\"~/tmp_gem_ok\",\"category\":\"ai_checkpoint\",\"tier\":\"tier2\",\"reason\":\"valid part\",\"recommended_action\":\"trash\"}],\"organize_proposals\":[]}"
                            }
                        ]
                    }
                }]
            }))
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let mut cfg = AppConfig::default_for_home(Path::new("/tmp"));
    cfg.ai_provider = AiProviderKind::Gemini;
    cfg.ai_base_url = Some(format!("http://{addr}"));
    cfg.ai_model = "gemini-2.5-pro".into();
    cfg.ai_api_key = Some("gem-thought-test".into());
    let client = AiClient::from_config(&cfg).unwrap();

    let pkt = build_context_packet(
        &ScanReport::empty_for_test("s-thought".into(), Path::new("/tmp")),
        None,
        Path::new("/tmp"),
        true,
        10,
    );
    let res = client.analyze(&pkt, AnalyzeScope::Clean).await.unwrap();
    assert_eq!(res.cleanup_suggestions.len(), 1);
    assert_eq!(res.cleanup_suggestions[0].path, "~/tmp_gem_ok");
}

#[test]
fn materialize_proposals_with_store_rejects_store_overlap_and_wechat_db() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let store_root = home.join(".disksage");
    let store_scans = store_root.join("scans");
    let target_root = home.join("Documents");
    let dl_wx_backup = home.join("Downloads/wx_backup/db_storage");
    let safe_dir = home.join("old_cache");
    std::fs::create_dir_all(&store_scans).unwrap();
    std::fs::create_dir_all(&target_root).unwrap();
    std::fs::create_dir_all(&dl_wx_backup).unwrap();
    std::fs::create_dir_all(&safe_dir).unwrap();
    std::fs::write(dl_wx_backup.join("msg.db"), b"sqlite").unwrap();

    let mut scan = ScanReport::empty_for_test("s-store".into(), home);
    scan.inspected_paths.push(store_root.clone());
    scan.inspected_paths.push(store_scans.clone());
    scan.inspected_paths.push(home.join("Downloads/wx_backup"));
    scan.inspected_paths.push(safe_dir.clone());

    let wx_db_item = OrganizeItem {
        id: "org-wx-db".into(),
        path: dl_wx_backup.join("msg.db"),
        name: "msg.db".into(),
        ext: "db".into(),
        source: OrganizeSource::Downloads,
        kind: OrganizeItemKind::RegularFile,
        size_bytes: 6,
        last_modified_ts: 1_700_000_000,
        sha256: Some("abcd".into()),
        duplicate_group: None,
        summary_hint: None,
    };
    let org = OrganizeScanResult {
        items: vec![wx_db_item],
        duplicate_groups: BTreeMap::new(),
        duplicates_reclaimable_bytes: 0,
        target_skeleton: vec![],
        blindspots: vec![],
    };

    let ai = AiDiagnosisResult {
        cleanup_suggestions: vec![
            AiCleanupSuggestion {
                path: "~/.disksage".into(),
                title: None,
                category: "other".into(),
                tier: AiTier::Tier2,
                reason: "store root".into(),
                recommended_action: AiRecommendedAction::Trash,
            },
            AiCleanupSuggestion {
                path: "~/.disksage/scans".into(),
                title: None,
                category: "other".into(),
                tier: AiTier::Tier2,
                reason: "store child".into(),
                recommended_action: AiRecommendedAction::Trash,
            },
            AiCleanupSuggestion {
                path: "~/Downloads/wx_backup".into(),
                title: None,
                category: "other".into(),
                tier: AiTier::Tier2,
                reason: "contains wechat db".into(),
                recommended_action: AiRecommendedAction::Trash,
            },
            AiCleanupSuggestion {
                path: "~/old_cache".into(),
                title: None,
                category: "dev_cache".into(),
                tier: AiTier::Tier2,
                reason: "ok".into(),
                recommended_action: AiRecommendedAction::Trash,
            },
        ],
        organize_proposals: vec![AiOrganizeSuggestion {
            item_id: "org-wx-db".into(),
            dest_dir: "Archive".into(),
            dest_name: None,
            action: AiOrganizeAction::Move,
            reason: "move db".into(),
            confidence: 0.9,
        }],
    };

    let (cands, props) = materialize_proposals_with_store(
        &ai,
        &scan,
        Some(&org),
        &target_root,
        home,
        Some(&store_root),
    );
    assert_eq!(cands.len(), 1);
    assert_eq!(cands[0].path, safe_dir);
    assert!(props.is_empty());
}
