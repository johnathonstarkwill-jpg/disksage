use crate::models::{
    AiProviderKind, AppConfig, CandidateSource, CleanupAction, CleanupCandidate, DirSummary,
    OrganizeActionKind, OrganizeItem, OrganizeItemKind, OrganizeProposal, OrganizeSource, RiskTier,
    SafetyFlags, ScanReport,
};
use crate::organizer::OrganizeScanResult;
use crate::safety::{
    self, contains_protected_subtree, directory_contains_wechat_db, lexical_normalize,
    normalize_for_match, paths_overlap_store, resolve_symlinks_lexically,
    strip_macos_private_alias,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;
use thiserror::Error;

/// Default cap on unknown heavy directories sent to AI context packets.
pub const DEFAULT_MAX_UNKNOWN_DIRS: usize = 30;
/// Maximum number of `organize_items` sent in a single AI request before chunking.
pub const MAX_ORGANIZE_BATCH_ITEMS: usize = 50;

const HTTP_TIMEOUT_SECS: u64 = 90;
const MAX_SUBDIR_CHILDREN_PER_LEVEL: usize = 8;
const MAX_HTTP_ERROR_BODY_CHARS: usize = 1024;
const DEFAULT_OPENAI_BASE_URL: &str = "https://api.openai.com/v1";
const DEFAULT_GEMINI_BASE_URL: &str = "https://generativelanguage.googleapis.com";
const DEFAULT_ANTHROPIC_BASE_URL: &str = "https://api.anthropic.com";
const DEFAULT_OLLAMA_BASE_URL: &str = "http://127.0.0.1:11434";
const ANTHROPIC_API_VERSION: &str = "2023-06-01";

/// Scope restricting what AI analysis is requested to evaluate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalyzeScope {
    Clean,
    Organize,
    All,
}

/// Compact metadata summary for a heavy directory not fully covered by deterministic rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnknownDirBrief {
    pub path: String,
    pub physical_bytes: u64,
    pub logical_bytes: u64,
    pub file_count: u64,
    pub last_modified_ts: i64,
    pub sparse: bool,
    pub child_summaries: Vec<String>,
    pub git_dirty: bool,
}

/// Compact metadata summary for a WeChat or scattered item awaiting organization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrganizeItemBrief {
    pub id: String,
    pub path: String,
    pub name: String,
    pub ext: String,
    pub source: OrganizeSource,
    pub kind: OrganizeItemKind,
    pub size_bytes: u64,
    pub last_modified_ts: i64,
    pub duplicate_group: Option<String>,
    pub summary_hint: Option<String>,
}

/// Privacy-redacted context packet sent to BYOK/Ollama or MCP AI clients (no file contents).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextPacket {
    pub volume_summary: String,
    pub unknown_heavy_dirs: Vec<UnknownDirBrief>,
    pub organize_items: Vec<OrganizeItemBrief>,
    pub target_skeleton: Vec<String>,
}

/// AI-suggested cleanup tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiTier {
    #[serde(alias = "Tier1Safe", alias = "tier_1", alias = "Tier1")]
    Tier1,
    #[serde(alias = "Tier2Review", alias = "tier_2", alias = "Tier2")]
    Tier2,
    #[serde(alias = "Tier3Protected", alias = "tier_3", alias = "Tier3")]
    Tier3,
}

/// AI-recommended cleanup action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiRecommendedAction {
    Trash,
    Remove,
    Truncate,
    #[serde(alias = "advisory")]
    AdvisoryOnly,
}

/// Single cleanup recommendation emitted by an AI provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiCleanupSuggestion {
    pub path: String,
    #[serde(default)]
    pub title: Option<String>,
    pub category: String,
    pub tier: AiTier,
    pub reason: String,
    pub recommended_action: AiRecommendedAction,
}

/// AI-recommended organization action (`WeChat` items are always forced to `CopyVerify`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiOrganizeAction {
    CopyVerify,
    Move,
    Copy,
}

/// Single organization recommendation emitted by an AI provider.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AiOrganizeSuggestion {
    pub item_id: String,
    pub dest_dir: String,
    #[serde(default)]
    pub dest_name: Option<String>,
    pub action: AiOrganizeAction,
    pub reason: String,
    pub confidence: f32,
}

/// Strictly validated structured response parsed from an AI provider.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AiDiagnosisResult {
    pub cleanup_suggestions: Vec<AiCleanupSuggestion>,
    pub organize_proposals: Vec<AiOrganizeSuggestion>,
}

/// Errors returned by AI client configuration, HTTP transport, or strict JSON validation.
#[derive(Debug, Error)]
pub enum AiError {
    #[error("invalid AI configuration: {0}")]
    InvalidConfig(String),
    #[error("missing API key for {provider:?}; configure ai_api_key or set {env_var}")]
    MissingApiKey {
        provider: AiProviderKind,
        env_var: &'static str,
    },
    #[error("HTTP request to AI provider failed: {0}")]
    HttpRequest(String),
    #[error("AI provider returned HTTP {status}: {body}")]
    HttpStatus { status: u16, body: String },
    #[error("unexpected AI provider response payload: {0}")]
    ProviderResponse(String),
    #[error("invalid AI diagnosis JSON: {0}")]
    InvalidJson(String),
}

/// Build a compact, privacy-respecting [`ContextPacket`] from scan and organization metadata.
///
/// Redacts `home` prefixes to `~` when `redact_home` is `true`, excludes directories already
/// covered by `scan.candidates` or hard-blacklisted roots, caps unknown directories at
/// `max_unknown_dirs`, and never reads or includes file contents.
pub fn build_context_packet(
    scan: &ScanReport,
    organize: Option<&OrganizeScanResult>,
    home: &Path,
    redact_home: bool,
    max_unknown_dirs: usize,
) -> ContextPacket {
    let volume_summary = format_volume_summary(scan, organize, home, redact_home);

    let non_overlapping_cands = collect_top_candidate_coverages(&scan.candidates);
    let mut ranked_unknowns: Vec<(u64, &DirSummary)> = Vec::new();
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();

    for dir in &scan.top_dirs {
        let key = normalize_for_match(&dir.path);
        if !seen_paths.insert(key) {
            continue;
        }
        if safety::is_hard_blacklisted(&dir.path, home) {
            continue;
        }
        if is_dir_covered_by_candidates(dir, &non_overlapping_cands) {
            continue;
        }
        let covered = covered_descendant_bytes(&dir.path, &non_overlapping_cands);
        let uncovered = dir.physical_bytes.saturating_sub(covered);
        ranked_unknowns.push((uncovered, dir));
    }

    ranked_unknowns.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.physical_bytes.cmp(&a.1.physical_bytes))
            .then_with(|| a.1.path.cmp(&b.1.path))
    });

    let unknown_heavy_dirs = ranked_unknowns
        .into_iter()
        .take(max_unknown_dirs)
        .map(|(_, dir)| UnknownDirBrief {
            path: redact_path(&dir.path, home, redact_home),
            physical_bytes: dir.physical_bytes,
            logical_bytes: dir.logical_bytes,
            file_count: dir.file_count,
            last_modified_ts: dir.last_modified_ts,
            sparse: dir.sparse,
            child_summaries: summarize_two_levels(dir),
            git_dirty: safety::check_git_dirty(&dir.path),
        })
        .collect();

    let (organize_items, target_skeleton) = match organize {
        Some(org) => {
            let items = org
                .items
                .iter()
                .map(|item| OrganizeItemBrief {
                    id: item.id.clone(),
                    path: redact_path(&item.path, home, redact_home),
                    name: item.name.clone(),
                    ext: item.ext.clone(),
                    source: item.source,
                    kind: item.kind,
                    size_bytes: item.size_bytes,
                    last_modified_ts: item.last_modified_ts,
                    duplicate_group: item.duplicate_group.clone(),
                    summary_hint: item.summary_hint.clone(),
                })
                .collect();
            let skeleton = org
                .target_skeleton
                .iter()
                .map(|entry| redact_raw_prefix(entry, home, redact_home))
                .collect();
            (items, skeleton)
        }
        None => (Vec::new(), Vec::new()),
    };

    ContextPacket {
        volume_summary,
        unknown_heavy_dirs,
        organize_items,
        target_skeleton,
    }
}

/// Extract and strictly validate [`AiDiagnosisResult`] from raw LLM output or Markdown code fences.
pub fn parse_ai_json_response(raw: &str) -> Result<AiDiagnosisResult, AiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AiError::InvalidJson("empty response payload".to_string()));
    }

    let value = extract_json_object(trimmed)?;
    let obj = value
        .as_object()
        .ok_or_else(|| AiError::InvalidJson("top-level JSON must be an object".to_string()))?;

    if !obj.contains_key("cleanup_suggestions") {
        return Err(AiError::InvalidJson(
            "missing required field `cleanup_suggestions`".to_string(),
        ));
    }
    if !obj.contains_key("organize_proposals") {
        return Err(AiError::InvalidJson(
            "missing required field `organize_proposals`".to_string(),
        ));
    }

    let parsed: AiDiagnosisResult = serde_json::from_value(value)
        .map_err(|err| AiError::InvalidJson(format!("schema mismatch: {err}")))?;

    validate_diagnosis_fields(&parsed)?;
    Ok(parsed)
}

/// Async BYOK / Ollama client supporting OpenAI-compatible, Gemini, Anthropic, and Ollama APIs.
#[derive(Clone)]
pub struct AiClient {
    provider: AiProviderKind,
    base_url: String,
    model: String,
    api_key: Option<String>,
    http: reqwest::Client,
}

impl fmt::Debug for AiClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AiClient")
            .field("provider", &self.provider)
            .field("base_url", &self.base_url)
            .field("model", &self.model)
            .field("has_api_key", &self.api_key.is_some())
            .finish()
    }
}

impl AiClient {
    /// Construct an [`AiClient`] from [`AppConfig`], falling back to `OPENAI_API_KEY`,
    /// `GEMINI_API_KEY`, or `ANTHROPIC_API_KEY` environment variables (`Ollama` needs no key).
    pub fn from_config(cfg: &AppConfig) -> Result<Self, AiError> {
        let model = cfg.ai_model.trim();
        if model.is_empty() {
            return Err(AiError::InvalidConfig("ai_model must not be empty".into()));
        }
        if model.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(AiError::InvalidConfig(
                "ai_model must not contain whitespace or control characters".into(),
            ));
        }
        if cfg.ai_provider == AiProviderKind::Gemini
            && (model.contains('/')
                || model.contains('\\')
                || model.contains('?')
                || model.contains('#')
                || model.contains(".."))
        {
            return Err(AiError::InvalidConfig(
                "Gemini ai_model contains invalid URL path characters".into(),
            ));
        }

        let base_url = resolve_base_url(cfg.ai_provider, cfg.ai_base_url.as_deref())?;
        let api_key = resolve_api_key(cfg.ai_provider, cfg.ai_api_key.as_deref())?;

        let mut builder =
            reqwest::Client::builder().timeout(Duration::from_secs(HTTP_TIMEOUT_SECS));
        if is_loopback_base_url(&base_url) {
            // Ensure local Ollama and loopback endpoints never route through system proxies.
            builder = builder.no_proxy();
        }
        let http = builder
            .build()
            .map_err(|err| AiError::InvalidConfig(format!("failed to build HTTP client: {err}")))?;

        Ok(Self {
            provider: cfg.ai_provider,
            base_url,
            model: model.to_string(),
            api_key,
            http,
        })
    }

    /// Analyze a [`ContextPacket`] under `scope` using the configured provider adapter.
    ///
    /// When `scope` includes organization and `packet.organize_items.len() > MAX_ORGANIZE_BATCH_ITEMS`,
    /// `organize_items` is split into chunks of `MAX_ORGANIZE_BATCH_ITEMS` (sending `unknown_heavy_dirs`
    /// only on the first chunk when `scope == AnalyzeScope::All`) and proposals are merged.
    pub async fn analyze(
        &self,
        packet: &ContextPacket,
        scope: AnalyzeScope,
    ) -> Result<AiDiagnosisResult, AiError> {
        if matches!(scope, AnalyzeScope::Organize | AnalyzeScope::All)
            && packet.organize_items.len() > MAX_ORGANIZE_BATCH_ITEMS
        {
            let mut merged = AiDiagnosisResult {
                cleanup_suggestions: Vec::new(),
                organize_proposals: Vec::new(),
            };
            for (idx, chunk) in packet
                .organize_items
                .chunks(MAX_ORGANIZE_BATCH_ITEMS)
                .enumerate()
            {
                let chunk_scope = if idx == 0 {
                    scope
                } else {
                    AnalyzeScope::Organize
                };
                let chunk_packet = ContextPacket {
                    volume_summary: packet.volume_summary.clone(),
                    unknown_heavy_dirs: if idx == 0 && scope == AnalyzeScope::All {
                        packet.unknown_heavy_dirs.clone()
                    } else {
                        Vec::new()
                    },
                    organize_items: chunk.to_vec(),
                    target_skeleton: packet.target_skeleton.clone(),
                };
                let chunk_res = self.analyze_single(&chunk_packet, chunk_scope).await?;
                if idx == 0 {
                    merged
                        .cleanup_suggestions
                        .extend(chunk_res.cleanup_suggestions);
                }
                merged
                    .organize_proposals
                    .extend(chunk_res.organize_proposals);
            }
            return Ok(merged);
        }

        self.analyze_single(packet, scope).await
    }

    async fn analyze_single(
        &self,
        packet: &ContextPacket,
        scope: AnalyzeScope,
    ) -> Result<AiDiagnosisResult, AiError> {
        let (system_prompt, user_prompt) = build_prompts(packet, scope);
        let raw_text = match self.provider {
            AiProviderKind::OpenAiCompat => self.call_openai(&system_prompt, &user_prompt).await?,
            AiProviderKind::Gemini => self.call_gemini(&system_prompt, &user_prompt).await?,
            AiProviderKind::Anthropic => self.call_anthropic(&system_prompt, &user_prompt).await?,
            AiProviderKind::Ollama => self.call_ollama(&system_prompt, &user_prompt).await?,
        };

        let mut parsed = parse_ai_json_response(&raw_text)?;
        match scope {
            AnalyzeScope::Clean => parsed.organize_proposals.clear(),
            AnalyzeScope::Organize => parsed.cleanup_suggestions.clear(),
            AnalyzeScope::All => {}
        }
        Ok(parsed)
    }

    async fn call_openai(&self, system_prompt: &str, user_prompt: &str) -> Result<String, AiError> {
        let url = format!("{}/chat/completions", self.base_url);
        let key = self.require_key()?;
        let body = json!({
            "model": self.model,
            "temperature": 0.1,
            "messages": [
                { "role": "system", "content": system_prompt },
                { "role": "user", "content": user_prompt },
            ],
        });

        let payload = self
            .send_json(self.http.post(url).bearer_auth(key).json(&body), Some(key))
            .await?;

        let content = payload
            .pointer("/choices/0/message/content")
            .ok_or_else(|| {
                AiError::ProviderResponse("missing choices[0].message.content".into())
            })?;

        extract_text_from_value(content).ok_or_else(|| {
            AiError::ProviderResponse("unsupported choices[0].message.content shape".into())
        })
    }

    async fn call_gemini(&self, system_prompt: &str, user_prompt: &str) -> Result<String, AiError> {
        let url = if self.base_url.ends_with("/v1beta") {
            format!("{}/models/{}:generateContent", self.base_url, self.model)
        } else {
            format!(
                "{}/v1beta/models/{}:generateContent",
                self.base_url, self.model
            )
        };
        let key = self.require_key()?;
        let body = json!({
            "systemInstruction": {
                "parts": [{ "text": system_prompt }]
            },
            "contents": [{
                "role": "user",
                "parts": [{ "text": user_prompt }]
            }],
            "generationConfig": {
                "temperature": 0.1,
                "responseMimeType": "application/json"
            }
        });

        // Pass key via header (never URL query param) so transport logs/errors cannot expose it.
        let payload = self
            .send_json(
                self.http
                    .post(url)
                    .header("x-goog-api-key", key)
                    .json(&body),
                Some(key),
            )
            .await?;

        let parts = payload
            .pointer("/candidates/0/content/parts")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                AiError::ProviderResponse("missing candidates[0].content.parts".into())
            })?;

        let combined: String = parts
            .iter()
            .filter(|p| p.get("thought").and_then(Value::as_bool) != Some(true))
            .filter_map(|p| p.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join("\n");

        if combined.trim().is_empty() {
            return Err(AiError::ProviderResponse(
                "Gemini response contained no text parts".into(),
            ));
        }
        Ok(combined)
    }

    async fn call_anthropic(
        &self,
        system_prompt: &str,
        user_prompt: &str,
    ) -> Result<String, AiError> {
        let url = if self.base_url.ends_with("/v1") {
            format!("{}/messages", self.base_url)
        } else {
            format!("{}/v1/messages", self.base_url)
        };
        let key = self.require_key()?;
        let body = json!({
            "model": self.model,
            "max_tokens": 4096,
            "temperature": 0.1,
            "system": system_prompt,
            "messages": [
                { "role": "user", "content": user_prompt }
            ],
        });

        let payload = self
            .send_json(
                self.http
                    .post(url)
                    .header("x-api-key", key)
                    .header("anthropic-version", ANTHROPIC_API_VERSION)
                    .json(&body),
                Some(key),
            )
            .await?;

        let content = payload
            .get("content")
            .and_then(Value::as_array)
            .ok_or_else(|| AiError::ProviderResponse("missing Anthropic content array".into()))?;

        let combined: String = content
            .iter()
            .filter(|block| block.get("type").and_then(Value::as_str) == Some("text"))
            .filter_map(|block| block.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join("\n");

        if combined.trim().is_empty() {
            return Err(AiError::ProviderResponse(
                "Anthropic response contained no text blocks".into(),
            ));
        }
        Ok(combined)
    }

    async fn call_ollama(&self, system_prompt: &str, user_prompt: &str) -> Result<String, AiError> {
        let url = if self.base_url.ends_with("/api") {
            format!("{}/chat", self.base_url)
        } else {
            format!("{}/api/chat", self.base_url)
        };
        let body = json!({
            "model": self.model,
            "stream": false,
            "format": "json",
            "options": { "temperature": 0.1 },
            "messages": [
                { "role": "system", "content": system_prompt },
                { "role": "user", "content": user_prompt },
            ],
        });

        let payload = self
            .send_json(self.http.post(url).json(&body), self.api_key.as_deref())
            .await?;

        payload
            .pointer("/message/content")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| AiError::ProviderResponse("missing Ollama message.content".into()))
    }

    fn require_key(&self) -> Result<&str, AiError> {
        self.api_key
            .as_deref()
            .ok_or(AiError::InvalidConfig("API key unavailable".into()))
    }

    async fn send_json(
        &self,
        req: reqwest::RequestBuilder,
        secret: Option<&str>,
    ) -> Result<Value, AiError> {
        let resp = req
            .send()
            .await
            .map_err(|err| AiError::HttpRequest(format_error_chain(&err, secret)))?;

        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|err| AiError::HttpRequest(format_error_chain(&err, secret)))?;

        if !status.is_success() {
            let scrubbed = scrub_secret(&text, secret);
            let body = truncate_chars(&scrubbed, MAX_HTTP_ERROR_BODY_CHARS);
            return Err(AiError::HttpStatus {
                status: status.as_u16(),
                body,
            });
        }

        serde_json::from_str(&text)
            .map_err(|err| AiError::ProviderResponse(format!("non-JSON HTTP response: {err}")))
    }
}

/// Convert validated AI suggestions into guarded [`CleanupCandidate`] and [`OrganizeProposal`] items.
///
/// Enforces:
/// - `~` expansion back to `home`
/// - `safety::verify_scan_provenance`, `safety::is_hard_blacklisted`, and `safety::validate_safe_target`
/// - Never allowing AI to promote `git_dirty`, `running_conflict`, or non-writable paths to `Tier1Safe`
/// - Locking `OrganizeSource::WeChat` items to [`OrganizeActionKind::CopyVerify`]
/// - Strict `dest_dir` containment inside `target_root` (no `..`, external, or symlink escape)
/// - `creates_new_dir` detection and dependency-ordered [`OrganizeActionKind::TrashDuplicate`]
///   proposals for exact non-WeChat duplicates in the same `duplicate_group`.
pub fn materialize_proposals(
    ai: &AiDiagnosisResult,
    scan: &ScanReport,
    org: Option<&OrganizeScanResult>,
    target_root: &Path,
    home: &Path,
) -> (Vec<CleanupCandidate>, Vec<OrganizeProposal>) {
    materialize_proposals_with_store(ai, scan, org, target_root, home, None)
}

/// Convert validated AI suggestions into guarded [`CleanupCandidate`] and [`OrganizeProposal`] items,
/// additionally rejecting any proposal whose path overlaps `store_root` (`DataStore`).
pub fn materialize_proposals_with_store(
    ai: &AiDiagnosisResult,
    scan: &ScanReport,
    org: Option<&OrganizeScanResult>,
    target_root: &Path,
    home: &Path,
    store_root: Option<&Path>,
) -> (Vec<CleanupCandidate>, Vec<OrganizeProposal>) {
    let cleanup_candidates =
        materialize_cleanup_candidates(&ai.cleanup_suggestions, scan, home, store_root);
    let organize_proposals = match org {
        Some(org_res) => materialize_organize_proposals(
            &ai.organize_proposals,
            org_res,
            target_root,
            home,
            store_root,
        ),
        None => Vec::new(),
    };
    (cleanup_candidates, organize_proposals)
}

fn materialize_cleanup_candidates(
    suggestions: &[AiCleanupSuggestion],
    scan: &ScanReport,
    home: &Path,
    store_root: Option<&Path>,
) -> Vec<CleanupCandidate> {
    let running_processes = safety::list_running_process_commands();
    let dir_index = index_dir_summaries(&scan.top_dirs);
    let rule_cand_index = index_candidates(&scan.candidates);

    let mut seen_paths: HashSet<PathBuf> = HashSet::new();
    let mut out = Vec::new();

    for sug in suggestions {
        let Some(expanded) = expand_home_path(&sug.path, home) else {
            continue;
        };
        if !expanded.is_absolute() {
            continue;
        }
        if safety::verify_scan_provenance(&expanded, scan).is_err() {
            continue;
        }
        if safety::is_hard_blacklisted(&expanded, home) {
            continue;
        }
        if contains_protected_subtree(&expanded, home) {
            continue;
        }
        if store_root.is_some_and(|sr| paths_overlap_store(&expanded, sr)) {
            continue;
        }
        if directory_contains_wechat_db(&expanded) {
            continue;
        }
        if safety::validate_safe_target(&expanded, home).is_err() {
            continue;
        }

        let norm = normalize_for_match(&expanded);
        if !seen_paths.insert(norm.clone()) {
            continue;
        }

        let rule_cand = rule_cand_index.get(&norm).copied();
        let meta = fs::symlink_metadata(&expanded).ok();
        let dir_summary = dir_index.get(&norm).copied();

        let (estimated_bytes, last_modified_ts, sparse) = if let Some(ds) = dir_summary {
            (ds.physical_bytes, ds.last_modified_ts, ds.sparse)
        } else if let Some(rc) = rule_cand {
            (
                rc.estimated_bytes,
                rc.last_modified_ts,
                rc.safety.sparse_file,
            )
        } else if let Some(ref m) = meta {
            (m.blocks().saturating_mul(512), m.mtime(), false)
        } else {
            (0, 0, false)
        };

        let mut tier = match sug.tier {
            AiTier::Tier1 => RiskTier::Tier1Safe,
            AiTier::Tier2 => RiskTier::Tier2Review,
            AiTier::Tier3 => RiskTier::Tier3Protected,
        };
        let mut action = match sug.recommended_action {
            AiRecommendedAction::Trash => CleanupAction::Trash,
            AiRecommendedAction::Remove => CleanupAction::Remove,
            AiRecommendedAction::Truncate => CleanupAction::Truncate,
            AiRecommendedAction::AdvisoryOnly => CleanupAction::AdvisoryOnly {
                suggested_command: build_advisory_command(&expanded, false),
            },
        };
        let mut safety_flags = SafetyFlags {
            sparse_file: sparse,
            advisory_only: matches!(action, CleanupAction::AdvisoryOnly { .. }),
            ..Default::default()
        };
        if safety_flags.advisory_only {
            tier = RiskTier::Tier3Protected;
        }

        // Running-conflict guard (live process table OR persisted scan candidate, ancestor or descendant).
        let live_conflict = safety::detect_running_conflict(&expanded, &running_processes, home);
        let cand_conflict = scan.candidates.iter().find(|c| {
            c.safety.running_conflict && paths_overlap(&norm, &normalize_for_match(&c.path))
        });
        if let Some(proc_desc) = live_conflict.or_else(|| {
            cand_conflict.map(|c| {
                c.safety
                    .running_process
                    .clone()
                    .unwrap_or_else(|| "running process".to_string())
            })
        }) {
            safety_flags.running_conflict = true;
            safety_flags.running_process = Some(proc_desc);
            tier = RiskTier::Tier3Protected;
        }

        // Non-writable guard when target exists on disk.
        if meta.is_some() && !safety::is_user_writable(&expanded) {
            let is_truncate = matches!(action, CleanupAction::Truncate);
            safety_flags.advisory_only = true;
            tier = RiskTier::Tier3Protected;
            action = CleanupAction::AdvisoryOnly {
                suggested_command: build_advisory_command(&expanded, is_truncate),
            };
        }

        // Git-dirty guard (live repo check OR persisted scan candidate, ancestor or descendant).
        // Never allow Tier1Safe.
        let live_dirty =
            meta.as_ref().is_some_and(|m| m.is_dir()) && safety::check_git_dirty(&expanded);
        let cand_dirty = scan
            .candidates
            .iter()
            .any(|c| c.safety.git_dirty && paths_overlap(&norm, &normalize_for_match(&c.path)));
        if live_dirty || cand_dirty {
            safety_flags.git_dirty = true;
            if tier == RiskTier::Tier1Safe {
                tier = RiskTier::Tier2Review;
            }
            if matches!(action, CleanupAction::Remove) {
                action = CleanupAction::Trash;
            }
        }

        let rule_id = format!("ai.{}", sanitize_rule_segment(&sug.category));
        let title = sug
            .title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| {
                let leaf = expanded
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("directory");
                format!("{} ({leaf})", sug.category.trim())
            });

        out.push(CleanupCandidate {
            id: short_hash_id("ai", &format!("{rule_id}:{}", expanded.to_string_lossy())),
            path: expanded,
            rule_id,
            title,
            category: sug.category.trim().to_string(),
            tier,
            action,
            estimated_bytes,
            last_modified_ts,
            reason: sug.reason.trim().to_string(),
            safety: safety_flags,
            source: CandidateSource::Ai,
        });
    }

    out
}

fn materialize_organize_proposals(
    suggestions: &[AiOrganizeSuggestion],
    org: &OrganizeScanResult,
    target_root: &Path,
    home: &Path,
    store_root: Option<&Path>,
) -> Vec<OrganizeProposal> {
    let items_by_id: HashMap<&str, &OrganizeItem> =
        org.items.iter().map(|i| (i.id.as_str(), i)).collect();

    let mut raw_primaries: Vec<(&OrganizeItem, OrganizeProposal)> = Vec::new();
    let mut seen_item_ids: HashSet<&str> = HashSet::new();

    for sug in suggestions {
        let Some(&item) = items_by_id.get(sug.item_id.as_str()) else {
            continue;
        };
        if !seen_item_ids.insert(item.id.as_str()) {
            continue;
        }
        if safety::is_wechat_db_target(&item.path)
            || (item.kind != OrganizeItemKind::RegularFile
                && directory_contains_wechat_db(&item.path))
        {
            continue;
        }
        let Some((dest_dir, rel_dir)) =
            validate_dest_dir_within_target_root(&sug.dest_dir, target_root, home)
        else {
            continue;
        };
        if store_root.is_some_and(|sr| {
            paths_overlap_store(&item.path, sr) || paths_overlap_store(&dest_dir, sr)
        }) {
            continue;
        }

        let dest_name = match sug.dest_name.as_deref() {
            Some(name) => {
                let Some(clean) = validate_single_filename(name) else {
                    continue;
                };
                clean
            }
            None => item.name.clone(),
        };

        let dest_path = dest_dir.join(&dest_name);
        let creates_new_dir =
            compute_creates_new_dir(&dest_dir, &rel_dir, target_root, &org.target_skeleton);
        let is_wechat =
            item.source == OrganizeSource::WeChat || safety::is_wechat_source_path(&item.path);
        let action = if is_wechat {
            OrganizeActionKind::CopyVerify
        } else {
            match sug.action {
                AiOrganizeAction::CopyVerify => OrganizeActionKind::CopyVerify,
                AiOrganizeAction::Move => OrganizeActionKind::Move,
                AiOrganizeAction::Copy => OrganizeActionKind::Copy,
            }
        };

        let proposal = OrganizeProposal {
            id: short_hash_id("prop", &item.id),
            item_id: item.id.clone(),
            source_path: item.path.clone(),
            dest_dir,
            dest_path,
            action,
            creates_new_dir,
            reason: sug.reason.trim().to_string(),
            confidence: sug.confidence.clamp(0.0, 1.0),
        };
        raw_primaries.push((item, proposal));
    }

    // Deduplicate primary proposals per duplicate_group: pick one canonical item (preferring
    // WeChat, then lower source_priority) so duplicate copies aren't archived multiple times.
    let mut canonical_by_group: BTreeMap<String, usize> = BTreeMap::new();
    for (idx, (item, _)) in raw_primaries.iter().enumerate() {
        let Some(ref group_id) = item.duplicate_group else {
            continue;
        };
        canonical_by_group
            .entry(group_id.clone())
            .and_modify(|best_idx| {
                let best_item = raw_primaries[*best_idx].0;
                if organize_source_priority(item.source)
                    < organize_source_priority(best_item.source)
                {
                    *best_idx = idx;
                }
            })
            .or_insert(idx);
    }

    let mut canonical_indices: HashSet<usize> = HashSet::new();
    let mut primaries: Vec<OrganizeProposal> = Vec::new();
    let mut canonical_proposals_by_group: BTreeMap<String, OrganizeProposal> = BTreeMap::new();

    for (group_id, idx) in &canonical_by_group {
        canonical_indices.insert(*idx);
        canonical_proposals_by_group.insert(group_id.clone(), raw_primaries[*idx].1.clone());
    }

    for (idx, (item, prop)) in raw_primaries.into_iter().enumerate() {
        if item.duplicate_group.is_none() || canonical_indices.contains(&idx) {
            primaries.push(prop);
        }
    }

    // Append dependency-ordered TrashDuplicate proposals for exact non-WeChat duplicates
    // sharing a duplicate_group with a canonical primary archive proposal.
    let mut trash_duplicates: Vec<OrganizeProposal> = Vec::new();
    for (group_id, canonical) in &canonical_proposals_by_group {
        let Some(member_ids) = org.duplicate_groups.get(group_id) else {
            continue;
        };
        for member_id in member_ids {
            if member_id == &canonical.item_id {
                continue;
            }
            let Some(&dup_item) = items_by_id.get(member_id.as_str()) else {
                continue;
            };
            // WeChat files are strictly read-only copies and must NEVER be trashed.
            if dup_item.source == OrganizeSource::WeChat
                || safety::is_wechat_source_path(&dup_item.path)
            {
                continue;
            }
            trash_duplicates.push(OrganizeProposal {
                id: short_hash_id("dup", &format!("{group_id}:{}", dup_item.id)),
                item_id: dup_item.id.clone(),
                source_path: dup_item.path.clone(),
                dest_dir: canonical.dest_dir.clone(),
                dest_path: canonical.dest_path.clone(),
                action: OrganizeActionKind::TrashDuplicate {
                    depends_on_item_id: canonical.item_id.clone(),
                },
                creates_new_dir: false,
                reason: format!(
                    "Exact duplicate (group {group_id}) of {}; trash only after canonical archive verification.",
                    canonical.dest_path.file_name().and_then(|s| s.to_str()).unwrap_or("primary copy")
                ),
                confidence: 1.0,
            });
        }
    }

    primaries.extend(trash_duplicates);
    primaries
}

fn validate_dest_dir_within_target_root(
    raw_dest: &str,
    target_root: &Path,
    home: &Path,
) -> Option<(PathBuf, String)> {
    let trimmed = raw_dest.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }

    let expanded = if trimmed == "~" || trimmed.starts_with("~/") {
        expand_home_path(trimmed, home)?
    } else if trimmed.starts_with('~') {
        return None;
    } else {
        PathBuf::from(trimmed)
    };

    // Never allow `..` traversal components anywhere in the AI-proposed destination.
    if expanded
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return None;
    }

    let norm_root = lexical_normalize(target_root);
    let candidate = if expanded.is_absolute() {
        lexical_normalize(&expanded)
    } else {
        lexical_normalize(&norm_root.join(&expanded))
    };

    let alias_root = strip_macos_private_alias(&norm_root);
    let alias_cand = strip_macos_private_alias(&candidate);
    let rel = alias_cand.strip_prefix(&alias_root).ok()?;

    // Verify no symlink segment along target_root..candidate escapes target_root,
    // and ensure an existing destination path is a directory rather than a regular file.
    if norm_root.is_absolute() && candidate.is_absolute() {
        let resolved_root = resolve_symlinks_lexically(&norm_root).ok()?;
        let resolved_cand = resolve_symlinks_lexically(&candidate).ok()?;
        if !strip_macos_private_alias(&resolved_cand)
            .starts_with(strip_macos_private_alias(&resolved_root))
        {
            return None;
        }
        if let Ok(meta) = fs::symlink_metadata(&resolved_cand) {
            if !meta.is_dir() {
                return None;
            }
        }
    }

    // Re-anchor onto the caller's exact `target_root` representation so paths match expectations.
    let final_dir = if rel.as_os_str().is_empty() {
        target_root.to_path_buf()
    } else {
        target_root.join(rel)
    };
    let rel_str = rel.to_string_lossy().replace('\\', "/");
    Some((final_dir, rel_str))
}

fn validate_single_filename(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains('/')
        || trimmed.contains('\\')
    {
        return None;
    }
    let mut comps = Path::new(trimmed).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(name)), None) => Some(name.to_string_lossy().into_owned()),
        _ => None,
    }
}

fn compute_creates_new_dir(
    dest_dir: &Path,
    rel_dir: &str,
    target_root: &Path,
    target_skeleton: &[String],
) -> bool {
    if dest_dir.exists() {
        return false;
    }
    if rel_dir.is_empty() {
        return !target_root.exists();
    }
    if !target_root.exists() && target_skeleton.iter().any(|s| s == rel_dir) {
        return false;
    }
    true
}

fn expand_home_path(raw: &str, home: &Path) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    if trimmed == "~" {
        return Some(home.to_path_buf());
    }
    if let Some(rest) = trimmed.strip_prefix("~/") {
        let clean_rest = rest.trim_start_matches('/');
        return Some(if clean_rest.is_empty() {
            home.to_path_buf()
        } else {
            home.join(clean_rest)
        });
    }
    if trimmed.starts_with('~') {
        return None;
    }
    Some(PathBuf::from(trimmed))
}

fn extract_json_object(raw: &str) -> Result<Value, AiError> {
    if let Ok(val) = serde_json::from_str::<Value>(raw) {
        if val.is_object() {
            return Ok(val);
        }
        return Err(AiError::InvalidJson(
            "expected a JSON object at top level".to_string(),
        ));
    }

    if let Some(fenced_val) = try_extract_from_markdown_fences(raw) {
        return Ok(fenced_val);
    }

    if let Some(braced_val) = try_extract_balanced_object(raw) {
        return Ok(braced_val);
    }

    Err(AiError::InvalidJson(
        "could not locate a valid JSON object in AI response".to_string(),
    ))
}

fn try_extract_from_markdown_fences(raw: &str) -> Option<Value> {
    let mut search_from = 0usize;
    while let Some(rel_start) = raw[search_from..].find("```") {
        let fence_start = search_from + rel_start;
        let after_ticks = &raw[fence_start + 3..];
        let body_start = match after_ticks.find('\n') {
            Some(nl) => {
                let tag = after_ticks[..nl].trim();
                if tag.is_empty() || tag.eq_ignore_ascii_case("json") {
                    fence_start + 3 + nl + 1
                } else {
                    search_from = fence_start + 3;
                    continue;
                }
            }
            None => break,
        };

        // Try closing fences from the last ``` backwards so backticks inside JSON strings work.
        let tail = &raw[body_start..];
        let mut closing_positions: Vec<usize> = tail.match_indices("```").map(|(i, _)| i).collect();
        closing_positions.reverse();
        for close_rel in closing_positions {
            let candidate = tail[..close_rel].trim();
            if let Ok(val) = serde_json::from_str::<Value>(candidate) {
                if val.is_object() {
                    return Some(val);
                }
            }
        }
        search_from = fence_start + 3;
    }
    None
}

fn try_extract_balanced_object(raw: &str) -> Option<Value> {
    let bytes = raw.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        if bytes[idx] != b'{' {
            idx += 1;
            continue;
        }
        let mut depth = 0usize;
        let mut in_string = false;
        let mut escaped = false;
        let mut j = idx;
        while j < bytes.len() {
            let b = bytes[j];
            if in_string {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_string = false;
                }
            } else {
                match b {
                    b'"' => in_string = true,
                    b'{' => depth += 1,
                    b'}' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            let slice = &raw[idx..=j];
                            if let Ok(val) = serde_json::from_str::<Value>(slice) {
                                if val.is_object() {
                                    return Some(val);
                                }
                            }
                            break;
                        }
                    }
                    _ => {}
                }
            }
            j += 1;
        }
        idx += 1;
    }
    None
}

fn validate_diagnosis_fields(res: &AiDiagnosisResult) -> Result<(), AiError> {
    for (idx, c) in res.cleanup_suggestions.iter().enumerate() {
        if c.path.trim().is_empty() {
            return Err(AiError::InvalidJson(format!(
                "cleanup_suggestions[{idx}].path must not be empty"
            )));
        }
        if c.category.trim().is_empty() {
            return Err(AiError::InvalidJson(format!(
                "cleanup_suggestions[{idx}].category must not be empty"
            )));
        }
        if c.reason.trim().is_empty() {
            return Err(AiError::InvalidJson(format!(
                "cleanup_suggestions[{idx}].reason must not be empty"
            )));
        }
    }
    for (idx, p) in res.organize_proposals.iter().enumerate() {
        if p.item_id.trim().is_empty() {
            return Err(AiError::InvalidJson(format!(
                "organize_proposals[{idx}].item_id must not be empty"
            )));
        }
        if p.dest_dir.trim().is_empty() {
            return Err(AiError::InvalidJson(format!(
                "organize_proposals[{idx}].dest_dir must not be empty"
            )));
        }
        if p.reason.trim().is_empty() {
            return Err(AiError::InvalidJson(format!(
                "organize_proposals[{idx}].reason must not be empty"
            )));
        }
        if !p.confidence.is_finite() || !(0.0..=1.0).contains(&p.confidence) {
            return Err(AiError::InvalidJson(format!(
                "organize_proposals[{idx}].confidence must be within [0.0, 1.0]"
            )));
        }
        if let Some(ref name) = p.dest_name {
            if validate_single_filename(name).is_none() {
                return Err(AiError::InvalidJson(format!(
                    "organize_proposals[{idx}].dest_name must be a valid single filename"
                )));
            }
        }
    }
    Ok(())
}

fn resolve_base_url(provider: AiProviderKind, configured: Option<&str>) -> Result<String, AiError> {
    let raw = configured
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(match provider {
            AiProviderKind::OpenAiCompat => DEFAULT_OPENAI_BASE_URL,
            AiProviderKind::Gemini => DEFAULT_GEMINI_BASE_URL,
            AiProviderKind::Anthropic => DEFAULT_ANTHROPIC_BASE_URL,
            AiProviderKind::Ollama => DEFAULT_OLLAMA_BASE_URL,
        });
    let trimmed = raw.trim_end_matches('/');
    if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
        return Err(AiError::InvalidConfig(format!(
            "ai_base_url must start with http:// or https:// (got {trimmed:?})"
        )));
    }
    Ok(trimmed.to_string())
}

fn resolve_api_key(
    provider: AiProviderKind,
    configured: Option<&str>,
) -> Result<Option<String>, AiError> {
    if let Some(k) = configured.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(Some(k.to_string()));
    }

    let env_var = match provider {
        AiProviderKind::OpenAiCompat => "OPENAI_API_KEY",
        AiProviderKind::Gemini => "GEMINI_API_KEY",
        AiProviderKind::Anthropic => "ANTHROPIC_API_KEY",
        AiProviderKind::Ollama => return Ok(None),
    };

    if let Ok(val) = std::env::var(env_var) {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Ok(Some(trimmed.to_string()));
        }
    }

    Err(AiError::MissingApiKey { provider, env_var })
}

fn build_prompts(packet: &ContextPacket, scope: AnalyzeScope) -> (String, String) {
    let system_prompt = concat!(
        "You are DiskSage, a macOS disk cleanup and file organization analyst. ",
        "You NEVER see file contents, only redacted directory/file metadata. ",
        "Respond with a single strict JSON object ONLY (no prose outside JSON), matching:\n",
        "{\n",
        "  \"cleanup_suggestions\": [\n",
        "    {\"path\": \"~/...\", \"category\": \"ai_checkpoint|build_artifacts|dev_cache|app_data|logs|other\", \"tier\": \"tier1|tier2|tier3\", \"reason\": \"...\", \"recommended_action\": \"trash|remove|truncate|advisory_only\"}\n",
        "  ],\n",
        "  \"organize_proposals\": [\n",
        "    {\"item_id\": \"org-...\", \"dest_dir\": \"relative/subdir\", \"action\": \"move|copy|copy_verify\", \"reason\": \"...\", \"confidence\": 0.9}\n",
        "  ]\n",
        "}\n",
        "Rules:\n",
        "- For cleanup_suggestions, ONLY use exact `path` strings from `unknown_heavy_dirs`. Leave empty when scope is organize.\n",
        "- Never classify git_dirty or active project data as tier1; prefer trash for uncertain directories.\n",
        "- For organize_proposals, ONLY use exact `item_id` values from `organize_items`. Leave empty when scope is clean.\n",
        "- For WeChat items, always use `copy_verify`.\n",
        "- `dest_dir` MUST be a relative path inside the target root (no `..`), aligning with `target_skeleton` when appropriate."
    )
    .to_string();

    let scoped_payload = match scope {
        AnalyzeScope::Clean => json!({
            "scope": "clean",
            "volume_summary": packet.volume_summary,
            "unknown_heavy_dirs": packet.unknown_heavy_dirs,
        }),
        AnalyzeScope::Organize => json!({
            "scope": "organize",
            "volume_summary": packet.volume_summary,
            "organize_items": packet.organize_items,
            "target_skeleton": packet.target_skeleton,
        }),
        AnalyzeScope::All => json!({
            "scope": "all",
            "volume_summary": packet.volume_summary,
            "unknown_heavy_dirs": packet.unknown_heavy_dirs,
            "organize_items": packet.organize_items,
            "target_skeleton": packet.target_skeleton,
        }),
    };

    let user_prompt = serde_json::to_string_pretty(&scoped_payload).unwrap_or_default();
    (system_prompt, user_prompt)
}

fn extract_text_from_value(val: &Value) -> Option<String> {
    if let Some(s) = val.as_str() {
        return Some(s.to_string());
    }
    if let Some(arr) = val.as_array() {
        let joined: String = arr
            .iter()
            .filter_map(|item| item.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join("\n");
        if !joined.trim().is_empty() {
            return Some(joined);
        }
    }
    None
}

fn format_volume_summary(
    scan: &ScanReport,
    organize: Option<&OrganizeScanResult>,
    home: &Path,
    redact_home: bool,
) -> String {
    let mount = redact_path(&scan.volume.mount_point, home, redact_home);
    let mut parts = vec![format!(
        "mount={mount} total={} used={} free={} accounted={} gap={} tm_snapshots={} blindspots={} rule_candidates={}",
        format_bytes(scan.volume.total_bytes),
        format_bytes(scan.volume.used_bytes),
        format_bytes(scan.volume.free_bytes),
        format_bytes(scan.volume.accounted_bytes),
        format_bytes(scan.volume.unaccounted_gap_bytes),
        scan.volume.tm_snapshots.len(),
        scan.blindspots.len(),
        scan.candidates.len(),
    )];

    if !scan.category_bytes.is_empty() {
        let mut cats: Vec<(&String, &u64)> = scan.category_bytes.iter().collect();
        cats.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
        let cat_str = cats
            .into_iter()
            .take(8)
            .map(|(k, v)| format!("{k}:{}", format_bytes(*v)))
            .collect::<Vec<_>>()
            .join(",");
        parts.push(format!("categories=[{cat_str}]"));
    }

    if let Some(org) = organize {
        parts.push(format!(
            "organize_items={} duplicate_groups={} duplicates_reclaimable={}",
            org.items.len(),
            org.duplicate_groups.len(),
            format_bytes(org.duplicates_reclaimable_bytes),
        ));
    }

    parts.join(" ")
}

fn summarize_two_levels(dir: &DirSummary) -> Vec<String> {
    let mut out = Vec::new();
    let mut l1: Vec<&DirSummary> = dir.children.iter().collect();
    l1.sort_by(|a, b| {
        b.physical_bytes
            .cmp(&a.physical_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });
    for child in l1.into_iter().take(MAX_SUBDIR_CHILDREN_PER_LEVEL) {
        let cname = child
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("subdir");
        out.push(format!(
            "{cname} ({}, {} files)",
            format_bytes(child.physical_bytes),
            child.file_count
        ));

        let mut l2: Vec<&DirSummary> = child.children.iter().collect();
        l2.sort_by(|a, b| {
            b.physical_bytes
                .cmp(&a.physical_bytes)
                .then_with(|| a.path.cmp(&b.path))
        });
        for grand in l2.into_iter().take(MAX_SUBDIR_CHILDREN_PER_LEVEL / 2) {
            let gname = grand
                .path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("subdir");
            out.push(format!(
                "{cname}/{gname} ({}, {} files)",
                format_bytes(grand.physical_bytes),
                grand.file_count
            ));
        }
    }
    out
}

struct CandidateCoverage {
    norm_path: PathBuf,
    estimated_bytes: u64,
}

fn collect_top_candidate_coverages(candidates: &[CleanupCandidate]) -> Vec<CandidateCoverage> {
    let mut entries: Vec<CandidateCoverage> = candidates
        .iter()
        .map(|c| CandidateCoverage {
            norm_path: normalize_for_match(&c.path),
            estimated_bytes: c.estimated_bytes,
        })
        .collect();
    entries.sort_by_key(|e| (e.norm_path.components().count(), e.norm_path.clone()));

    let mut top: Vec<CandidateCoverage> = Vec::new();
    for entry in entries {
        if top
            .iter()
            .any(|parent| entry.norm_path.starts_with(&parent.norm_path))
        {
            continue;
        }
        top.push(entry);
    }
    top
}

fn is_dir_covered_by_candidates(dir: &DirSummary, cands: &[CandidateCoverage]) -> bool {
    let norm_dir = normalize_for_match(&dir.path);
    if cands.iter().any(|c| norm_dir.starts_with(&c.norm_path)) {
        return true;
    }
    if dir.physical_bytes > 0 {
        let covered = covered_descendant_bytes(&dir.path, cands);
        if covered >= dir.physical_bytes {
            return true;
        }
    }
    false
}

fn covered_descendant_bytes(dir: &Path, cands: &[CandidateCoverage]) -> u64 {
    let norm_dir = normalize_for_match(dir);
    cands
        .iter()
        .filter(|c| c.norm_path != norm_dir && c.norm_path.starts_with(&norm_dir))
        .fold(0u64, |acc, c| acc.saturating_add(c.estimated_bytes))
}

fn index_dir_summaries<'a>(top_dirs: &'a [DirSummary]) -> HashMap<PathBuf, &'a DirSummary> {
    let mut map = HashMap::new();
    let mut stack: Vec<&'a DirSummary> = top_dirs.iter().collect();
    while let Some(node) = stack.pop() {
        map.entry(normalize_for_match(&node.path)).or_insert(node);
        for child in &node.children {
            stack.push(child);
        }
    }
    map
}

fn index_candidates(candidates: &[CleanupCandidate]) -> HashMap<PathBuf, &CleanupCandidate> {
    let mut map = HashMap::new();
    for cand in candidates {
        map.entry(normalize_for_match(&cand.path)).or_insert(cand);
    }
    map
}

fn redact_path(path: &Path, home: &Path, redact_home: bool) -> String {
    if !redact_home {
        return path.to_string_lossy().into_owned();
    }
    let norm_path = lexical_normalize(path);
    let norm_home = lexical_normalize(home);
    if norm_path == norm_home {
        return "~".to_string();
    }
    if let Ok(rest) = norm_path.strip_prefix(&norm_home) {
        return format!("~/{}", rest.to_string_lossy());
    }
    let alias_path = strip_macos_private_alias(&norm_path);
    let alias_home = strip_macos_private_alias(&norm_home);
    if alias_path == alias_home {
        return "~".to_string();
    }
    if let Ok(rest) = alias_path.strip_prefix(&alias_home) {
        return format!("~/{}", rest.to_string_lossy());
    }
    path.to_string_lossy().into_owned()
}

fn redact_raw_prefix(raw: &str, home: &Path, redact_home: bool) -> String {
    if !redact_home {
        return raw.to_string();
    }
    let p = Path::new(raw);
    if p.is_absolute() {
        return redact_path(p, home, true);
    }
    raw.to_string()
}

fn is_loopback_base_url(base_url: &str) -> bool {
    let rest = base_url
        .strip_prefix("http://")
        .or_else(|| base_url.strip_prefix("https://"))
        .unwrap_or(base_url);
    let host_port = rest.split('/').next().unwrap_or("");
    let host = if host_port.starts_with('[') {
        host_port
            .split(']')
            .next()
            .unwrap_or("")
            .trim_start_matches('[')
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

fn scrub_secret(text: &str, secret: Option<&str>) -> String {
    match secret {
        Some(k) if !k.is_empty() => text.replace(k, "[REDACTED]"),
        _ => text.to_string(),
    }
}

fn format_error_chain(err: &dyn std::error::Error, secret: Option<&str>) -> String {
    let mut parts = vec![err.to_string()];
    let mut cur = err.source();
    while let Some(cause) = cur {
        parts.push(cause.to_string());
        cur = cause.source();
    }
    scrub_secret(&parts.join(": "), secret)
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars).collect();
    out.push_str("...");
    out
}

fn organize_source_priority(source: OrganizeSource) -> u8 {
    match source {
        OrganizeSource::WeChat => 0,
        OrganizeSource::Downloads => 1,
        OrganizeSource::Desktop => 2,
        OrganizeSource::DocumentsRoot => 3,
        OrganizeSource::Custom => 4,
    }
}

fn short_hash_id(prefix: &str, seed: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(seed.as_bytes());
    let digest = hex::encode(hasher.finalize());
    format!("{prefix}-{}", &digest[..12])
}

fn sanitize_rule_segment(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() {
        "suggestion".to_string()
    } else {
        trimmed.to_string()
    }
}

fn build_advisory_command(path: &Path, is_truncate: bool) -> String {
    let raw = path.to_string_lossy();
    let quoted = if raw
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | ':' | '+'))
    {
        raw.into_owned()
    } else {
        format!("'{}'", raw.replace('\'', "'\\''"))
    };
    if is_truncate {
        format!("sudo truncate -s 0 {quoted}")
    } else {
        format!("sudo rm -rf {quoted}")
    }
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

fn paths_overlap(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}
