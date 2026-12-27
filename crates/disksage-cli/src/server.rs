use crate::{
    build_cleanup_plan, build_organize_plan, build_organize_scan_options, load_config_for_home,
    rebase_organize_plan, resolve_absolute_path_strict, validate_organize_target_root,
    CleanupPlanBuildOptions, OrganizeProposalSpec, RequestedCleanupAction,
};
use anyhow::{bail, Context, Result};
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use chrono::Utc;
use disksage_core::ai::{self, AiClient, AiDiagnosisResult, AiError, AnalyzeScope};
use disksage_core::executor::{
    self, CleanupExecOptions, CleanupExecutionResult, OrganizeExecutionResult,
};
use disksage_core::models::{
    AiProviderKind, AppConfig, CleanupPlan, OrganizePlan, RiskTier, ScanReport,
};
use disksage_core::organizer::{scan_organize_sources, OrganizeScanResult};
use disksage_core::rules::{self, RuleContext};
use disksage_core::safety::{self, SafetyError};
use disksage_core::scanner::{self, ScanOptions};
use disksage_core::store::DataStore;
use futures_util::stream::{self, Stream};
use futures_util::StreamExt;
use rand::RngCore;
use rust_embed::RustEmbed;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::convert::Infallible;
use std::fmt::Write as _;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::{broadcast, Mutex};
use tokio_stream::wrappers::errors::BroadcastStreamRecvError;
use tokio_stream::wrappers::BroadcastStream;

#[derive(RustEmbed)]
#[folder = "../../web"]
struct WebAssets;

/// Server-Sent Event payload broadcast to connected Web UI clients via `GET /api/events`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SseEvent {
    pub event: String,
    pub data: Value,
}

/// Shared application state for the localhost Web UI HTTP and SSE server.
pub struct ServerState {
    pub store: DataStore,
    pub home: PathBuf,
    pub session_token: String,
    pub events_tx: broadcast::Sender<SseEvent>,
    last_organize_scan: Mutex<Option<OrganizeScanResult>>,
    scan_write_lock: Arc<std::sync::Mutex<()>>,
}

impl ServerState {
    /// Construct a new [`ServerState`] backed by `store`, user `home`, and `session_token`.
    pub fn new(store: DataStore, home: PathBuf, session_token: String) -> Self {
        let (events_tx, _) = broadcast::channel(256);
        Self {
            store,
            home,
            session_token,
            events_tx,
            last_organize_scan: Mutex::new(None),
            scan_write_lock: Arc::new(std::sync::Mutex::new(())),
        }
    }

    /// Broadcast an SSE event to active subscribers (ignoring errors when none are listening).
    pub fn emit(&self, event: impl Into<String>, data: Value) {
        let _ = self.events_tx.send(SseEvent {
            event: event.into(),
            data,
        });
    }
}

/// Generate a cryptographically random 32-byte (64-char hex) session token.
pub fn generate_session_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let mut hex = String::with_capacity(64);
    for byte in bytes {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

/// Build the Axum [`Router`] with localhost/token/Origin/Host security and embedded static UI.
pub fn build_router(state: Arc<ServerState>) -> Router {
    let api_routes = Router::new()
        .route("/health", get(handle_health))
        .route("/scan/latest", get(handle_scan_latest))
        .route("/scan", post(handle_scan))
        .route("/inspect", get(handle_inspect))
        .route("/analyze", post(handle_analyze))
        .route("/clean/preview", post(handle_clean_preview))
        .route("/clean/execute", post(handle_clean_execute))
        .route("/organize/scan", post(handle_organize_scan))
        .route("/organize/preview", post(handle_organize_preview))
        .route("/organize/execute", post(handle_organize_execute))
        .route("/runs", get(handle_runs))
        .route("/undo/:run_id", post(handle_undo))
        .route("/config", get(handle_get_config).put(handle_put_config))
        .route("/mcp-snippet", get(handle_mcp_snippet))
        .route("/events", get(handle_events))
        .fallback(handle_api_not_found)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            api_security_middleware,
        ));

    Router::new()
        .route("/", get(handle_index))
        .route(
            "/api",
            any(handle_api_not_found).layer(middleware::from_fn_with_state(
                state.clone(),
                api_security_middleware,
            )),
        )
        .nest("/api", api_routes)
        .fallback(get(handle_static_asset))
        .with_state(state)
}

/// Start the localhost-only Web UI HTTP/SSE server bound strictly to `127.0.0.1:<port>`.
pub async fn serve_ui(
    store: DataStore,
    home: PathBuf,
    port: u16,
    open_browser: bool,
) -> Result<()> {
    let session_token = generate_session_token();
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("failed to bind localhost Web UI server on {addr}"))?;
    let bound_addr = listener.local_addr()?;

    let state = Arc::new(ServerState::new(store, home, session_token.clone()));
    let app = build_router(state);

    let url = format!(
        "http://127.0.0.1:{}/#token={}",
        bound_addr.port(),
        session_token
    );
    println!("DiskSage Web UI listening at {url}");

    if open_browser {
        let open_url = url.clone();
        tokio::task::spawn_blocking(move || {
            if let Err(err) = open::that_detached(&open_url) {
                eprintln!("Warning: failed to open browser automatically: {err}");
            }
        });
    }

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("Web UI HTTP server error")?;
    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

// =============================================================================
// Security Middleware (Origin / Host DNS-rebinding + Constant-Time Token)
// =============================================================================

async fn api_security_middleware(
    State(state): State<Arc<ServerState>>,
    req: Request,
    next: Next,
) -> Response {
    let mut resp = match verify_api_request(&state, &req) {
        Ok(()) => next.run(req).await,
        Err(err_resp) => err_resp,
    };
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn verify_api_request(state: &ServerState, req: &Request) -> Result<(), Response> {
    if !validate_host_header(req.headers()) {
        return Err(json_error_response(
            StatusCode::FORBIDDEN,
            "forbidden: non-localhost Host header",
        ));
    }
    if !validate_origin_header(req.headers()) {
        return Err(json_error_response(
            StatusCode::FORBIDDEN,
            "forbidden: non-localhost Origin header",
        ));
    }

    let path = req.uri().path();
    let method = req.method();
    if *method == Method::GET && path == "/health" {
        return Ok(());
    }

    let header_token = match extract_single_header_str(req.headers(), "X-DiskSage-Token") {
        Ok(tok) => tok,
        Err(()) => {
            return Err(json_error_response(
                StatusCode::UNAUTHORIZED,
                "unauthorized: malformed X-DiskSage-Token header",
            ));
        }
    };

    let authorized = if let Some(tok) = header_token {
        constant_time_eq(&state.session_token, tok)
    } else if *method == Method::GET && path == "/events" {
        match extract_query_token(req.uri().query()) {
            Ok(Some(q_tok)) => constant_time_eq(&state.session_token, &q_tok),
            Ok(None) | Err(()) => false,
        }
    } else {
        false
    };

    if !authorized {
        return Err(json_error_response(
            StatusCode::UNAUTHORIZED,
            "unauthorized: missing or invalid session token",
        ));
    }
    Ok(())
}

fn constant_time_eq(expected: &str, provided: &str) -> bool {
    let a = expected.as_bytes();
    let b = provided.as_bytes();
    if a.is_empty() || a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn extract_single_header_str<'a>(
    headers: &'a HeaderMap,
    name: &str,
) -> Result<Option<&'a str>, ()> {
    let mut vals = headers.get_all(name).iter();
    let Some(first) = vals.next() else {
        return Ok(None);
    };
    if vals.next().is_some() {
        return Err(());
    }
    let s = first.to_str().map_err(|_| ())?;
    Ok(Some(s))
}

fn extract_query_token(query: Option<&str>) -> Result<Option<String>, ()> {
    let Some(raw_q) = query else {
        return Ok(None);
    };
    let mut found: Option<String> = None;
    for pair in raw_q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        if k == "token" {
            let decoded = percent_decode_strict(v)?;
            if let Some(ref prev) = found {
                if prev != &decoded {
                    return Err(());
                }
            } else {
                found = Some(decoded);
            }
        }
    }
    Ok(found)
}

fn percent_decode_strict(raw: &str) -> Result<String, ()> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(());
            }
            let hi = hex_nibble(bytes[i + 1]).ok_or(())?;
            let lo = hex_nibble(bytes[i + 2]).ok_or(())?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn validate_host_header(headers: &HeaderMap) -> bool {
    let mut vals = headers.get_all(header::HOST).iter();
    let Some(first) = vals.next() else {
        // In-process tower::ServiceExt::oneshot tests omit Host; real HTTP/1.1 requests supply it.
        return true;
    };
    if vals.next().is_some() {
        return false;
    }
    let Ok(raw) = first.to_str() else {
        return false;
    };
    is_valid_localhost_host(raw)
}

fn validate_origin_header(headers: &HeaderMap) -> bool {
    let mut vals = headers.get_all(header::ORIGIN).iter();
    let Some(first) = vals.next() else {
        return true;
    };
    if vals.next().is_some() {
        return false;
    }
    let Ok(raw) = first.to_str() else {
        return false;
    };
    if raw.len() <= 7 || !raw[..7].eq_ignore_ascii_case("http://") {
        return false;
    }
    is_valid_localhost_host(&raw[7..])
}

fn is_valid_localhost_host(raw: &str) -> bool {
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        || raw.contains('/')
        || raw.contains('\\')
        || raw.contains('@')
        || raw.contains('?')
        || raw.contains('#')
    {
        return false;
    }
    match raw.split_once(':') {
        Some((host, port_str)) => {
            is_localhost_hostname(host)
                && !port_str.is_empty()
                && !port_str.starts_with('0')
                && port_str.bytes().all(|b| b.is_ascii_digit())
                && port_str.parse::<u16>().is_ok()
        }
        None => is_localhost_hostname(raw),
    }
}

fn is_localhost_hostname(host: &str) -> bool {
    host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost")
}

// =============================================================================
// Error & Response Helpers
// =============================================================================

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    fn from_anyhow(err: anyhow::Error) -> Self {
        if let Some(safety_err) = err.downcast_ref::<SafetyError>() {
            return Self::new(StatusCode::FORBIDDEN, safety_err.to_string());
        }
        if let Some(ai_err) = err.downcast_ref::<AiError>() {
            return match ai_err {
                AiError::InvalidConfig(_) | AiError::MissingApiKey { .. } => {
                    Self::new(StatusCode::BAD_REQUEST, ai_err.to_string())
                }
                AiError::HttpRequest(_)
                | AiError::HttpStatus { .. }
                | AiError::ProviderResponse(_)
                | AiError::InvalidJson(_) => Self::new(StatusCode::BAD_GATEWAY, ai_err.to_string()),
            };
        }
        if err.chain().any(|c| {
            c.downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == ErrorKind::NotFound)
        }) {
            return Self::new(StatusCode::NOT_FOUND, format!("{err:#}"));
        }
        if err.chain().any(|c| {
            c.downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == ErrorKind::PermissionDenied)
        }) {
            return Self::new(StatusCode::FORBIDDEN, format!("{err:#}"));
        }
        Self::bad_request(format!("{err:#}"))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        json_error_response(self.status, &self.message)
    }
}

fn json_error_response(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

fn parse_optional_json<T: DeserializeOwned + Default>(body: &Bytes) -> Result<T, ApiError> {
    if body.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(T::default());
    }
    serde_json::from_slice(body)
        .map_err(|err| ApiError::bad_request(format!("invalid JSON request body: {err}")))
}

async fn run_blocking<T, F>(f: F) -> Result<T, ApiError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    let res = tokio::task::spawn_blocking(f).await.map_err(|err| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("worker failed: {err}"),
        )
    })?;
    res.map_err(ApiError::from_anyhow)
}

// =============================================================================
// Embedded Static Web UI Handlers
// =============================================================================

async fn handle_index() -> Response {
    serve_embedded_path("index.html")
}

async fn handle_static_asset(req: Request) -> Response {
    let raw_path = req.uri().path().trim_start_matches('/');
    if raw_path.is_empty() {
        return serve_embedded_path("index.html");
    }
    if raw_path.contains("..") || raw_path.contains('\\') || raw_path.contains('\0') {
        return (StatusCode::NOT_FOUND, "Not Found").into_response();
    }
    serve_embedded_path(raw_path)
}

fn serve_embedded_path(rel_path: &str) -> Response {
    let Some(asset) = WebAssets::get(rel_path) else {
        return (StatusCode::NOT_FOUND, "Not Found").into_response();
    };
    let mime = mime_guess::from_path(rel_path).first_or_octet_stream();
    let content_type = if mime.type_() == "text" {
        format!("{}; charset=utf-8", mime.essence_str())
    } else {
        mime.to_string()
    };
    let mut headers = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_str(&content_type) {
        headers.insert(header::CONTENT_TYPE, val);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    (StatusCode::OK, headers, asset.data.into_owned()).into_response()
}

// =============================================================================
// REST & SSE API Handlers
// =============================================================================

async fn handle_api_not_found() -> Response {
    json_error_response(StatusCode::NOT_FOUND, "API endpoint not found")
}

async fn handle_health() -> impl IntoResponse {
    Json(json!({ "ok": true }))
}

async fn handle_scan_latest(
    State(state): State<Arc<ServerState>>,
) -> Result<Json<Value>, ApiError> {
    let store = state.store.clone();
    let scan = run_blocking(move || store.latest_scan()).await?;
    let payload = serde_json::to_value(scan)
        .map_err(|err| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?;
    Ok(Json(payload))
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ScanRequest {
    paths: Vec<String>,
    max_depth: Option<usize>,
    top_n: Option<usize>,
}

async fn handle_scan(
    State(state): State<Arc<ServerState>>,
    body: Bytes,
) -> Result<Json<ScanReport>, ApiError> {
    let req: ScanRequest = parse_optional_json(&body)?;
    let home = state.home.clone();
    let store = state.store.clone();

    let mut opts = if req.paths.is_empty() {
        ScanOptions::default_macos(&home)
    } else {
        let mut roots = Vec::with_capacity(req.paths.len());
        for raw in &req.paths {
            roots.push(resolve_absolute_path_strict(raw, &home).map_err(ApiError::from_anyhow)?);
        }
        ScanOptions::for_roots(roots)
    };
    if let Some(d) = req.max_depth {
        opts.max_depth_in_snapshot = d.clamp(1, 6);
    }
    if let Some(n) = req.top_n {
        opts.top_n_dirs = n.clamp(1, 500);
    }

    state.emit("scan_started", json!({ "roots": opts.roots }));
    let sse_state = Arc::clone(&state);

    let report_res = run_blocking(move || -> Result<ScanReport> {
        let cb = |progress: scanner::ScanProgress| {
            if let Ok(val) = serde_json::to_value(&progress) {
                sse_state.emit("scan_progress", val);
            }
        };
        let mut report = scanner::scan_filesystem(&opts, Some(&cb))?;
        let ctx = RuleContext::live_system(home);
        report.candidates = rules::evaluate_rules(&report, &ctx);
        store.save_scan(&report)?;
        Ok(report)
    })
    .await;

    match report_res {
        Ok(report) => {
            state.emit(
                "scan_completed",
                json!({
                    "scan_id": report.scan_id,
                    "elapsed_ms": report.elapsed_ms,
                    "candidates_count": report.candidates.len(),
                    "blindspots_count": report.blindspots.len(),
                }),
            );
            Ok(Json(report))
        }
        Err(err) => {
            state.emit("scan_failed", json!({ "error": err.message }));
            Err(err)
        }
    }
}

#[derive(Debug, Deserialize)]
struct InspectQuery {
    path: String,
    scan_id: Option<String>,
    max_depth: Option<usize>,
}

#[derive(Debug, Serialize)]
struct InspectResponse {
    #[serde(flatten)]
    summary: disksage_core::models::DirSummary,
    is_blacklisted: bool,
    running_conflict: bool,
    running_process: Option<String>,
    git_dirty: bool,
    advisory_only: bool,
}

async fn handle_inspect(
    State(state): State<Arc<ServerState>>,
    Query(query): Query<InspectQuery>,
) -> Result<Json<InspectResponse>, ApiError> {
    let target =
        resolve_absolute_path_strict(&query.path, &state.home).map_err(ApiError::from_anyhow)?;
    let depth = query.max_depth.unwrap_or(2).clamp(1, 3);
    let scan_id = query
        .scan_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let store = state.store.clone();
    let home = state.home.clone();
    let scan_write_lock = Arc::clone(&state.scan_write_lock);

    let resp = run_blocking(move || -> Result<InspectResponse> {
        let (summary, loaded_scan) = if let Some(ref sid) = scan_id {
            let _guard = scan_write_lock.lock().unwrap_or_else(|e| e.into_inner());
            let scan = store.load_scan(sid)?;
            let summary = scanner::inspect_directory(&target, depth, Some((&store, sid.as_str())))?;
            (summary, Some(scan))
        } else {
            (scanner::inspect_directory(&target, depth, None)?, None)
        };

        let is_blacklisted = safety::is_hard_blacklisted(&target, &home)
            || safety::contains_protected_subtree(&target, &home)
            || safety::paths_overlap_store(&target, store.root())
            || safety::validate_safe_target(&target, &home).is_err()
            || safety::directory_contains_wechat_db(&target);

        let procs = safety::list_running_process_commands();
        let norm_target = safety::normalize_for_match(&target);
        let running_process =
            safety::detect_running_conflict(&target, &procs, &home).or_else(|| {
                loaded_scan.as_ref().and_then(|s| {
                    s.candidates
                        .iter()
                        .find(|c| {
                            c.safety.running_conflict
                                && (safety::normalize_for_match(&c.path).starts_with(&norm_target)
                                    || norm_target
                                        .starts_with(safety::normalize_for_match(&c.path)))
                        })
                        .map(|c| {
                            c.safety
                                .running_process
                                .clone()
                                .unwrap_or_else(|| "running process".to_string())
                        })
                })
            });
        let running_conflict = running_process.is_some();

        let scan_dirty = loaded_scan.as_ref().is_some_and(|s| {
            s.candidates.iter().any(|c| {
                let c_norm = safety::normalize_for_match(&c.path);
                c.safety.git_dirty
                    && (c_norm.starts_with(&norm_target) || norm_target.starts_with(&c_norm))
            })
        });
        let git_dirty = safety::check_git_dirty(&target) || scan_dirty;
        let advisory_only = !safety::is_user_writable(&target);

        Ok(InspectResponse {
            summary,
            is_blacklisted,
            running_conflict,
            running_process,
            git_dirty,
            advisory_only,
        })
    })
    .await?;

    Ok(Json(resp))
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct AnalyzeRequest {
    scan_id: Option<String>,
    scope: Option<String>,
    provider: Option<String>,
    include_organize_scan: Option<bool>,
    #[serde(default)]
    pub include_wechat: Option<bool>,
    target_root: Option<String>,
    extra_wechat_dirs: Vec<String>,
    scattered_sources: Option<Vec<String>>,
    min_file_bytes: Option<u64>,
}

#[derive(Debug, Serialize)]
struct AnalyzeSummary {
    cleanup_suggestions_count: usize,
    cleanup_materialized_count: usize,
    organize_suggestions_count: usize,
    organize_materialized_count: usize,
    volume_summary: String,
}

#[derive(Debug, Serialize)]
struct AnalyzeResponse {
    scan_id: String,
    scope: AnalyzeScope,
    cleanup_plan: Option<CleanupPlan>,
    organize_plan: Option<OrganizePlan>,
    diagnosis: AiDiagnosisResult,
    summary: AnalyzeSummary,
}

async fn handle_analyze(
    State(state): State<Arc<ServerState>>,
    body: Bytes,
) -> Result<Json<AnalyzeResponse>, ApiError> {
    let req: AnalyzeRequest = parse_optional_json(&body)?;
    let scope = parse_analyze_scope(req.scope.as_deref())?;
    let provider_override = match req.provider.as_deref() {
        Some(raw) => Some(parse_ai_provider(raw)?),
        None => None,
    };

    let home = state.home.clone();
    let store = state.store.clone();
    let scan_id_opt = req
        .scan_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let (scan, mut cfg) = run_blocking({
        let store = store.clone();
        let home = home.clone();
        move || -> Result<_> {
            let scan = match scan_id_opt {
                Some(id) => store.load_scan(&id)?,
                None => store
                    .latest_scan()?
                    .context("no persisted scan found; run a disk scan first")?,
            };
            let cfg = load_config_for_home(&store, &home)?;
            Ok((scan, cfg))
        }
    })
    .await?;

    if let Some(p) = provider_override {
        cfg.ai_provider = p;
    }
    let client = AiClient::from_config(&cfg).map_err(|e| ApiError::from_anyhow(e.into()))?;

    let include_organize = matches!(scope, AnalyzeScope::Organize | AnalyzeScope::All)
        && req.include_organize_scan != Some(false);

    let effective_target_root = match req.target_root.as_deref() {
        Some(raw) => resolve_absolute_path_strict(raw, &home).map_err(ApiError::from_anyhow)?,
        None => cfg.organize_target_root.clone(),
    };
    if include_organize {
        validate_organize_target_root(&effective_target_root, &home, store.root())
            .map_err(ApiError::from_anyhow)?;
    }

    state.emit(
        "analyze_started",
        json!({ "scan_id": scan.scan_id, "scope": scope }),
    );

    let org_res = if include_organize {
        let include_wechat = req.include_wechat.unwrap_or(true);
        state.emit(
            "analyze_progress",
            json!({ "stage": "scanning_organize_sources" }),
        );
        let extra_wechat = if include_wechat {
            req.extra_wechat_dirs
                .iter()
                .map(|r| resolve_absolute_path_strict(r, &home))
                .collect::<Result<Vec<_>>>()
                .map_err(|e| {
                    let api_err = ApiError::from_anyhow(e);
                    state.emit("analyze_failed", json!({ "error": api_err.message }));
                    api_err
                })?
        } else {
            Vec::new()
        };
        let scattered_override = match req.scattered_sources {
            Some(ref list) => Some(
                list.iter()
                    .map(|r| resolve_absolute_path_strict(r, &home))
                    .collect::<Result<Vec<_>>>()
                    .map_err(|e| {
                        let api_err = ApiError::from_anyhow(e);
                        state.emit("analyze_failed", json!({ "error": api_err.message }));
                        api_err
                    })?,
            ),
            None => None,
        };
        let opts = build_organize_scan_options(
            &home,
            &cfg,
            Some(effective_target_root.clone()),
            extra_wechat,
            scattered_override,
            req.min_file_bytes,
            include_wechat,
        );
        let scanned = match run_blocking(move || scan_organize_sources(&opts)).await {
            Ok(s) => s,
            Err(err) => {
                state.emit("analyze_failed", json!({ "error": err.message }));
                return Err(err);
            }
        };
        let mut guard = state.last_organize_scan.lock().await;
        *guard = Some(scanned.clone());
        Some(scanned)
    } else {
        None
    };

    let packet = {
        let scan_ref = scan.clone();
        let org_ref = org_res.clone();
        let home_c = home.clone();
        let redact = cfg.redact_home_paths;
        run_blocking(move || {
            Ok(ai::build_context_packet(
                &scan_ref,
                org_ref.as_ref(),
                &home_c,
                redact,
                ai::DEFAULT_MAX_UNKNOWN_DIRS,
            ))
        })
        .await?
    };

    state.emit(
        "analyze_progress",
        json!({
            "stage": "calling_ai",
            "provider": cfg.ai_provider,
            "model": cfg.ai_model,
            "unknown_dirs_count": packet.unknown_heavy_dirs.len(),
            "organize_items_count": packet.organize_items.len(),
        }),
    );

    let diagnosis = match client.analyze(&packet, scope).await {
        Ok(d) => d,
        Err(err) => {
            let api_err = ApiError::from_anyhow(err.into());
            state.emit("analyze_failed", json!({ "error": api_err.message }));
            return Err(api_err);
        }
    };

    let resp = finalize_analyze_response(
        &state,
        &scan,
        org_res.as_ref(),
        &effective_target_root,
        scope,
        diagnosis,
        packet.volume_summary,
    )
    .await?;

    Ok(Json(resp))
}

async fn finalize_analyze_response(
    state: &ServerState,
    scan: &ScanReport,
    org_res: Option<&OrganizeScanResult>,
    effective_target_root: &Path,
    scope: AnalyzeScope,
    diagnosis: AiDiagnosisResult,
    volume_summary: String,
) -> Result<AnalyzeResponse, ApiError> {
    let (cleanup_candidates, organize_proposals) = {
        let diag_c = diagnosis.clone();
        let scan_c = scan.clone();
        let org_c = org_res.cloned();
        let target_c = effective_target_root.to_path_buf();
        let home_c = state.home.clone();
        let store_c = state.store.clone();
        run_blocking(move || {
            Ok(ai::materialize_proposals_with_store(
                &diag_c,
                &scan_c,
                org_c.as_ref(),
                &target_c,
                &home_c,
                Some(store_c.root()),
            ))
        })
        .await?
    };

    let cleanup_plan = if matches!(scope, AnalyzeScope::Clean | AnalyzeScope::All)
        && !cleanup_candidates.is_empty()
    {
        let plan = CleanupPlan {
            plan_id: crate::new_timestamped_id("plan-clean"),
            scan_id: scan.scan_id.clone(),
            created_at: Utc::now().to_rfc3339(),
            items: cleanup_candidates,
        };
        let store_c = state.store.clone();
        let plan_c = plan.clone();
        run_blocking(move || store_c.save_cleanup_plan(&plan_c)).await?;
        Some(plan)
    } else {
        None
    };

    let organize_plan = if matches!(scope, AnalyzeScope::Organize | AnalyzeScope::All)
        && !organize_proposals.is_empty()
    {
        let dup_bytes = org_res.map_or(0, |o| o.duplicates_reclaimable_bytes);
        let plan = OrganizePlan {
            plan_id: crate::new_timestamped_id("plan-org"),
            created_at: Utc::now().to_rfc3339(),
            target_root: effective_target_root.to_path_buf(),
            proposals: organize_proposals,
            duplicates_reclaimable_bytes: dup_bytes,
        };
        let store_c = state.store.clone();
        let plan_c = plan.clone();
        run_blocking(move || store_c.save_organize_plan(&plan_c)).await?;
        Some(plan)
    } else {
        None
    };

    let cleanup_materialized_count = cleanup_plan.as_ref().map_or(0, |p| p.items.len());
    let organize_materialized_count = organize_plan.as_ref().map_or(0, |p| p.proposals.len());

    state.emit(
        "analyze_completed",
        json!({
            "scan_id": scan.scan_id,
            "cleanup_plan_id": cleanup_plan.as_ref().map(|p| &p.plan_id),
            "organize_plan_id": organize_plan.as_ref().map(|p| &p.plan_id),
            "cleanup_count": cleanup_materialized_count,
            "organize_count": organize_materialized_count,
        }),
    );

    let summary = AnalyzeSummary {
        cleanup_suggestions_count: diagnosis.cleanup_suggestions.len(),
        cleanup_materialized_count,
        organize_suggestions_count: diagnosis.organize_proposals.len(),
        organize_materialized_count,
        volume_summary,
    };

    Ok(AnalyzeResponse {
        scan_id: scan.scan_id.clone(),
        scope,
        cleanup_plan,
        organize_plan,
        diagnosis,
        summary,
    })
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct CleanActionRequest {
    plan_id: Option<String>,
    scan_id: Option<String>,
    item_ids: Vec<String>,
    paths: Vec<String>,
    include_tier1: bool,
    tier: Option<String>,
    action: Option<String>,
    allow_dirty: bool,
    permanent_tier2: bool,
    thin_snapshots: bool,
}

#[derive(Debug, Serialize)]
struct CleanActionResponse {
    plan_id: String,
    scan_id: String,
    #[serde(flatten)]
    result: CleanupExecutionResult,
}

async fn handle_clean_preview(
    State(state): State<Arc<ServerState>>,
    body: Bytes,
) -> Result<Json<CleanActionResponse>, ApiError> {
    handle_clean_action(state, body, true).await
}

async fn handle_clean_execute(
    State(state): State<Arc<ServerState>>,
    body: Bytes,
) -> Result<Json<CleanActionResponse>, ApiError> {
    handle_clean_action(state, body, false).await
}

async fn handle_clean_action(
    state: Arc<ServerState>,
    body: Bytes,
    dry_run: bool,
) -> Result<Json<CleanActionResponse>, ApiError> {
    let req: CleanActionRequest = parse_optional_json(&body)?;
    let requested_tier = parse_optional_risk_tier(req.tier.as_deref())?;
    let requested_action = parse_optional_cleanup_action(req.action.as_deref())?;

    let plan_id_opt = req
        .plan_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let scan_id_opt = req
        .scan_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if plan_id_opt.is_none()
        && req.item_ids.is_empty()
        && req.paths.is_empty()
        && !req.include_tier1
    {
        return Err(ApiError::bad_request(
            "provide plan_id, or scan_id with item_ids/paths/include_tier1",
        ));
    }

    let store = state.store.clone();
    let home = state.home.clone();
    let req_item_ids = req.item_ids;
    let req_paths = req.paths;
    let include_tier1 = req.include_tier1;

    let (plan, scan, exec_item_ids) = run_blocking(move || -> Result<_> {
        if let Some(pid) = plan_id_opt {
            let plan = store.load_cleanup_plan(&pid)?;
            if let Some(ref sid) = scan_id_opt {
                if sid != &plan.scan_id {
                    bail!(
                        "plan {} belongs to scan {}, not {}",
                        plan.plan_id,
                        plan.scan_id,
                        sid
                    );
                }
            }
            let scan = store.load_scan(&plan.scan_id)?;
            let ids = if req_item_ids.is_empty() {
                plan.items.iter().map(|i| i.id.clone()).collect::<Vec<_>>()
            } else {
                req_item_ids
            };
            if ids.is_empty() {
                bail!("cleanup plan {} has no selectable items", plan.plan_id);
            }
            Ok((plan, scan, ids))
        } else {
            let scan = match scan_id_opt {
                Some(sid) => store.load_scan(&sid)?,
                None => store
                    .latest_scan()?
                    .context("no persisted scan found; run a disk scan first")?,
            };
            let build_opts = CleanupPlanBuildOptions {
                candidate_ids: &req_item_ids,
                paths: &req_paths,
                include_tier1,
                requested_tier,
                requested_action,
            };
            let plan = build_cleanup_plan(&scan, &home, store.root(), &build_opts)?;
            if plan.items.is_empty() {
                bail!("no eligible cleanup items matched the selection");
            }
            store.save_cleanup_plan(&plan)?;
            let ids = plan.items.iter().map(|i| i.id.clone()).collect::<Vec<_>>();
            Ok((plan, scan, ids))
        }
    })
    .await?;

    state.emit(
        "clean_started",
        json!({
            "plan_id": plan.plan_id,
            "scan_id": scan.scan_id,
            "dry_run": dry_run,
            "item_count": exec_item_ids.len(),
        }),
    );

    let store_c = state.store.clone();
    let home_c = state.home.clone();
    let plan_c = plan.clone();
    let scan_c = scan.clone();
    let exec_res = run_blocking(move || {
        let exec_opts = CleanupExecOptions {
            dry_run,
            allow_dirty: req.allow_dirty,
            permanent_tier2: req.permanent_tier2,
            thin_snapshots: req.thin_snapshots,
            home: home_c,
            running_processes: safety::list_running_process_commands(),
        };
        executor::execute_cleanup_plan(&plan_c, &scan_c, &exec_item_ids, &exec_opts, &store_c)
    })
    .await;

    match exec_res {
        Ok(res) => {
            state.emit(
                "clean_completed",
                json!({
                    "plan_id": plan.plan_id,
                    "run_id": res.run_id,
                    "dry_run": res.dry_run,
                    "net_reclaimed_bytes": res.net_reclaimed_bytes,
                    "outcomes": res.outcomes,
                }),
            );
            Ok(Json(CleanActionResponse {
                plan_id: plan.plan_id,
                scan_id: scan.scan_id,
                result: res,
            }))
        }
        Err(err) => {
            state.emit("clean_failed", json!({ "error": err.message }));
            Err(err)
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct OrganizeScanRequest {
    target_root: Option<String>,
    #[serde(default)]
    pub include_wechat: Option<bool>,
    extra_wechat_dirs: Vec<String>,
    scattered_sources: Option<Vec<String>>,
    min_file_bytes: Option<u64>,
}

async fn handle_organize_scan(
    State(state): State<Arc<ServerState>>,
    body: Bytes,
) -> Result<Json<OrganizeScanResult>, ApiError> {
    let req: OrganizeScanRequest = parse_optional_json(&body)?;
    let include_wechat = req.include_wechat.unwrap_or(true);
    let home = state.home.clone();
    let store = state.store.clone();
    let cfg = run_blocking({
        let store = store.clone();
        let home = home.clone();
        move || load_config_for_home(&store, &home)
    })
    .await?;

    let target_root = match req.target_root.as_deref() {
        Some(raw) => resolve_absolute_path_strict(raw, &home).map_err(ApiError::from_anyhow)?,
        None => cfg.organize_target_root.clone(),
    };
    validate_organize_target_root(&target_root, &home, store.root())
        .map_err(ApiError::from_anyhow)?;

    let extra_wechat = if include_wechat {
        req.extra_wechat_dirs
            .iter()
            .map(|r| resolve_absolute_path_strict(r, &home))
            .collect::<Result<Vec<_>>>()
            .map_err(ApiError::from_anyhow)?
    } else {
        Vec::new()
    };
    let scattered_override = match req.scattered_sources {
        Some(ref list) => Some(
            list.iter()
                .map(|r| resolve_absolute_path_strict(r, &home))
                .collect::<Result<Vec<_>>>()
                .map_err(ApiError::from_anyhow)?,
        ),
        None => None,
    };

    let opts = build_organize_scan_options(
        &home,
        &cfg,
        Some(target_root.clone()),
        extra_wechat,
        scattered_override,
        req.min_file_bytes,
        include_wechat,
    );

    state.emit(
        "organize_scan_started",
        json!({ "target_root": target_root }),
    );

    let res = match run_blocking(move || scan_organize_sources(&opts)).await {
        Ok(res) => res,
        Err(err) => {
            state.emit("organize_scan_failed", json!({ "error": err.message }));
            return Err(err);
        }
    };

    {
        let mut guard = state.last_organize_scan.lock().await;
        *guard = Some(res.clone());
    }

    state.emit(
        "organize_scan_completed",
        json!({
            "items_count": res.items.len(),
            "duplicate_groups_count": res.duplicate_groups.len(),
            "duplicates_reclaimable_bytes": res.duplicates_reclaimable_bytes,
        }),
    );

    Ok(Json(res))
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct OrganizeActionRequest {
    plan_id: Option<String>,
    proposal_ids: Vec<String>,
    target_root: Option<String>,
    proposals: Vec<OrganizeProposalSpec>,
    auto_trash_duplicates: bool,
}

#[derive(Debug, Serialize)]
struct OrganizeActionResponse {
    plan_id: String,
    target_root: PathBuf,
    #[serde(flatten)]
    result: OrganizeExecutionResult,
}

async fn handle_organize_preview(
    State(state): State<Arc<ServerState>>,
    body: Bytes,
) -> Result<Json<OrganizeActionResponse>, ApiError> {
    handle_organize_action(state, body, true).await
}

async fn handle_organize_execute(
    State(state): State<Arc<ServerState>>,
    body: Bytes,
) -> Result<Json<OrganizeActionResponse>, ApiError> {
    handle_organize_action(state, body, false).await
}

async fn handle_organize_action(
    state: Arc<ServerState>,
    body: Bytes,
    dry_run: bool,
) -> Result<Json<OrganizeActionResponse>, ApiError> {
    let req: OrganizeActionRequest = parse_optional_json(&body)?;
    let plan_id_opt = req
        .plan_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if plan_id_opt.is_none() && req.proposals.is_empty() {
        return Err(ApiError::bad_request(
            "provide plan_id or non-empty proposals",
        ));
    }

    let home = state.home.clone();
    let store = state.store.clone();
    let target_override = match req.target_root.as_deref() {
        Some(raw) => Some(resolve_absolute_path_strict(raw, &home).map_err(ApiError::from_anyhow)?),
        None => None,
    };

    let (plan, exec_proposal_ids) = if !req.proposals.is_empty() {
        let cfg = run_blocking({
            let store = store.clone();
            let home = home.clone();
            move || load_config_for_home(&store, &home)
        })
        .await?;
        let effective_root = target_override.unwrap_or_else(|| cfg.organize_target_root.clone());
        validate_organize_target_root(&effective_root, &home, store.root())
            .map_err(ApiError::from_anyhow)?;

        let cached = state.last_organize_scan.lock().await.clone();
        let needs_scan =
            req.auto_trash_duplicates || req.proposals.iter().any(|p| p.source_path.is_none());
        let org_res = match cached {
            Some(existing) => Some(existing),
            None if needs_scan => {
                let opts = build_organize_scan_options(
                    &home,
                    &cfg,
                    Some(effective_root.clone()),
                    Vec::new(),
                    None,
                    None,
                    true,
                );
                let scanned = run_blocking(move || scan_organize_sources(&opts)).await?;
                let mut guard = state.last_organize_scan.lock().await;
                *guard = Some(scanned.clone());
                Some(scanned)
            }
            None => None,
        };

        let specs = req.proposals;
        let auto_dup = req.auto_trash_duplicates;
        run_blocking({
            let store = store.clone();
            let home = home.clone();
            move || -> Result<_> {
                let plan = build_organize_plan(
                    effective_root,
                    &specs,
                    auto_dup,
                    org_res.as_ref(),
                    &cfg,
                    &home,
                    store.root(),
                    "Web UI organize proposal",
                )?;
                store.save_organize_plan(&plan)?;
                let ids = plan
                    .proposals
                    .iter()
                    .map(|p| p.id.clone())
                    .collect::<Vec<_>>();
                Ok((plan, ids))
            }
        })
        .await?
    } else {
        let pid = plan_id_opt.expect("checked plan_id_opt.is_some()");
        let req_pids = req.proposal_ids;
        run_blocking({
            let store = store.clone();
            let home = home.clone();
            move || -> Result<_> {
                let mut plan = store.load_organize_plan(&pid)?;
                validate_organize_target_root(&plan.target_root, &home, store.root())?;
                if let Some(ref new_root) = target_override {
                    rebase_organize_plan(&mut plan, new_root, &home, store.root())?;
                }
                let ids = if req_pids.is_empty() {
                    plan.proposals
                        .iter()
                        .map(|p| p.id.clone())
                        .collect::<Vec<_>>()
                } else {
                    req_pids
                };
                if ids.is_empty() {
                    bail!("organize plan {} has no selectable proposals", plan.plan_id);
                }
                Ok((plan, ids))
            }
        })
        .await?
    };

    state.emit(
        "organize_started",
        json!({
            "plan_id": plan.plan_id,
            "target_root": plan.target_root,
            "dry_run": dry_run,
            "proposal_count": exec_proposal_ids.len(),
        }),
    );

    let plan_c = plan.clone();
    let store_c = store.clone();
    let exec_res = run_blocking(move || {
        executor::execute_organize_plan(&plan_c, &exec_proposal_ids, dry_run, &store_c)
    })
    .await;

    match exec_res {
        Ok(res) => {
            state.emit(
                "organize_completed",
                json!({
                    "plan_id": plan.plan_id,
                    "run_id": res.run_id,
                    "dry_run": res.dry_run,
                    "succeeded_count": res.succeeded_count,
                    "skipped_count": res.skipped_count,
                    "failed_count": res.failed_count,
                    "outcomes": res.outcomes,
                }),
            );
            Ok(Json(OrganizeActionResponse {
                plan_id: plan.plan_id,
                target_root: plan.target_root,
                result: res,
            }))
        }
        Err(err) => {
            state.emit("organize_failed", json!({ "error": err.message }));
            Err(err)
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RunsQuery {
    limit: Option<usize>,
}

async fn handle_runs(
    State(state): State<Arc<ServerState>>,
    Query(query): Query<RunsQuery>,
) -> Result<Json<Value>, ApiError> {
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let store = state.store.clone();

    let runs = run_blocking(move || -> Result<Vec<Value>> {
        let ids = store.list_runs()?;
        let mut out = Vec::new();
        for id in ids.into_iter().take(limit) {
            if let Ok(entries) = store.load_run_entries(&id) {
                let created_at = entries
                    .first()
                    .map(|e| e.timestamp.clone())
                    .unwrap_or_default();
                let ok_count = entries
                    .iter()
                    .filter(|e| matches!(e.status.as_str(), "ok" | "already_archived"))
                    .count();
                let failed_count = entries.iter().filter(|e| e.status == "failed").count();
                let kinds: Vec<String> = entries.iter().map(|e| e.kind.clone()).collect();
                out.push(json!({
                    "run_id": id,
                    "created_at": created_at,
                    "entry_count": entries.len(),
                    "ok_count": ok_count,
                    "failed_count": failed_count,
                    "kinds": kinds,
                    "entries": entries,
                }));
            }
        }
        Ok(out)
    })
    .await?;

    Ok(Json(json!({ "runs": runs })))
}

async fn handle_undo(
    State(state): State<Arc<ServerState>>,
    AxumPath(run_id): AxumPath<String>,
) -> Result<Json<executor::UndoResult>, ApiError> {
    state.emit("undo_started", json!({ "run_id": run_id }));
    let store = state.store.clone();
    let rid = run_id.clone();

    match run_blocking(move || executor::undo_run(&rid, &store)).await {
        Ok(res) => {
            state.emit(
                "undo_completed",
                json!({
                    "run_id": res.run_id,
                    "restored_count": res.restored_count,
                    "skipped_count": res.skipped_count,
                    "failed_count": res.failed_count,
                }),
            );
            Ok(Json(res))
        }
        Err(err) => {
            state.emit(
                "undo_failed",
                json!({ "run_id": run_id, "error": err.message }),
            );
            Err(err)
        }
    }
}

#[derive(Debug, Serialize)]
struct MaskedConfigResponse {
    home: PathBuf,
    store_root: PathBuf,
    ai_provider: AiProviderKind,
    ai_base_url: Option<String>,
    ai_model: String,
    has_api_key: bool,
    ai_api_key: Option<&'static str>,
    redact_home_paths: bool,
    organize_target_root: PathBuf,
    extra_wechat_dirs: Vec<PathBuf>,
    organize_sources: Vec<PathBuf>,
    min_organize_file_bytes: u64,
    max_scan_snapshots: usize,
}

impl MaskedConfigResponse {
    fn from_config(cfg: &AppConfig, store_root: &Path, home: &Path) -> Self {
        let has_api_key = cfg
            .ai_api_key
            .as_deref()
            .is_some_and(|k| !k.trim().is_empty());
        Self {
            home: home.to_path_buf(),
            store_root: store_root.to_path_buf(),
            ai_provider: cfg.ai_provider,
            ai_base_url: cfg.ai_base_url.clone(),
            ai_model: cfg.ai_model.clone(),
            has_api_key,
            ai_api_key: if has_api_key { Some("***") } else { None },
            redact_home_paths: cfg.redact_home_paths,
            organize_target_root: cfg.organize_target_root.clone(),
            extra_wechat_dirs: cfg.extra_wechat_dirs.clone(),
            organize_sources: cfg.organize_sources.clone(),
            min_organize_file_bytes: cfg.min_organize_file_bytes,
            max_scan_snapshots: cfg.max_scan_snapshots,
        }
    }
}

async fn handle_get_config(
    State(state): State<Arc<ServerState>>,
) -> Result<Json<MaskedConfigResponse>, ApiError> {
    let store = state.store.clone();
    let home = state.home.clone();
    let cfg = run_blocking(move || load_config_for_home(&store, &home)).await?;
    Ok(Json(MaskedConfigResponse::from_config(
        &cfg,
        state.store.root(),
        &state.home,
    )))
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct UpdateConfigRequest {
    ai_provider: Option<String>,
    ai_base_url: Option<String>,
    clear_base_url: bool,
    ai_model: Option<String>,
    ai_api_key: Option<String>,
    clear_api_key: bool,
    redact_home_paths: Option<bool>,
    organize_target_root: Option<String>,
    extra_wechat_dirs: Option<Vec<String>>,
    organize_sources: Option<Vec<String>>,
    min_organize_file_bytes: Option<u64>,
    max_scan_snapshots: Option<usize>,
}

async fn handle_put_config(
    State(state): State<Arc<ServerState>>,
    body: Bytes,
) -> Result<Json<MaskedConfigResponse>, ApiError> {
    let req: UpdateConfigRequest = parse_optional_json(&body)?;
    let parsed_provider = match req.ai_provider.as_deref() {
        Some(raw) => Some(parse_ai_provider(raw)?),
        None => None,
    };

    let store = state.store.clone();
    let home = state.home.clone();
    let cfg = run_blocking(move || -> Result<AppConfig> {
        let mut cfg = load_config_for_home(&store, &home)?;

        if let Some(p) = parsed_provider {
            cfg.ai_provider = p;
        }
        if let Some(raw_model) = req.ai_model {
            let trimmed = raw_model.trim();
            if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
                bail!("ai_model must be non-empty and contain no whitespace or control characters");
            }
            cfg.ai_model = trimmed.to_string();
        }
        if cfg.ai_provider == AiProviderKind::Gemini
            && (cfg.ai_model.contains('/')
                || cfg.ai_model.contains('\\')
                || cfg.ai_model.contains('?')
                || cfg.ai_model.contains('#')
                || cfg.ai_model.contains(".."))
        {
            bail!("Gemini ai_model contains invalid URL path characters");
        }

        if req.clear_base_url {
            cfg.ai_base_url = None;
        } else if let Some(raw_url) = req.ai_base_url {
            let trimmed = raw_url.trim().trim_end_matches('/');
            if trimmed.is_empty() {
                cfg.ai_base_url = None;
            } else {
                if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
                    bail!("ai_base_url must start with http:// or https://");
                }
                cfg.ai_base_url = Some(trimmed.to_string());
            }
        }

        if req.clear_api_key {
            cfg.ai_api_key = None;
        } else if let Some(raw_key) = req.ai_api_key {
            let trimmed = raw_key.trim();
            // Empty or masked placeholder preserves existing stored API key.
            if !trimmed.is_empty() && trimmed != "***" {
                cfg.ai_api_key = Some(trimmed.to_string());
            }
        }

        if let Some(redact) = req.redact_home_paths {
            cfg.redact_home_paths = redact;
        }

        if let Some(raw_target) = req.organize_target_root {
            let resolved = resolve_absolute_path_strict(&raw_target, &home)?;
            validate_organize_target_root(&resolved, &home, store.root())?;
            cfg.organize_target_root = resolved;
        }

        if let Some(extra_dirs) = req.extra_wechat_dirs {
            cfg.extra_wechat_dirs = extra_dirs
                .iter()
                .map(|r| resolve_absolute_path_strict(r, &home))
                .collect::<Result<Vec<_>>>()?;
        }

        if let Some(sources) = req.organize_sources {
            cfg.organize_sources = sources
                .iter()
                .map(|r| resolve_absolute_path_strict(r, &home))
                .collect::<Result<Vec<_>>>()?;
        }

        if let Some(min_bytes) = req.min_organize_file_bytes {
            cfg.min_organize_file_bytes = min_bytes;
        }

        if let Some(max_snaps) = req.max_scan_snapshots {
            if max_snaps == 0 {
                bail!("max_scan_snapshots must be >= 1");
            }
            cfg.max_scan_snapshots = max_snaps;
        }

        store.save_config(&cfg)?;
        Ok(cfg)
    })
    .await?;

    let resp = MaskedConfigResponse::from_config(&cfg, state.store.root(), &state.home);
    state.emit(
        "config_updated",
        json!({
            "ai_provider": resp.ai_provider,
            "ai_model": resp.ai_model,
            "has_api_key": resp.has_api_key,
        }),
    );
    Ok(Json(resp))
}

async fn handle_mcp_snippet() -> impl IntoResponse {
    let exe_path = std::env::current_exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "disksage".to_string());

    let mcp_entry = json!({
        "mcpServers": {
            "disksage": {
                "command": exe_path,
                "args": ["mcp"],
            }
        }
    });

    Json(json!({
        "command": exe_path,
        "args": ["mcp"],
        "claude_code": mcp_entry,
        "cursor": mcp_entry,
        "antigravity": mcp_entry,
        "clients": {
            "claude_code": {
                "name": "Claude Code",
                "config_path": "~/.claude.json (or .mcp.json)",
                "cli_command": format!("claude mcp add disksage -- {exe_path} mcp"),
                "snippet": mcp_entry,
            },
            "cursor": {
                "name": "Cursor",
                "config_path": "~/.cursor/mcp.json",
                "snippet": mcp_entry,
            },
            "antigravity": {
                "name": "Antigravity",
                "config_path": "~/.gemini/antigravity/mcp_config.json",
                "snippet": mcp_entry,
            },
        },
    }))
}

async fn handle_events(
    State(state): State<Arc<ServerState>>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = state.events_tx.subscribe();
    let initial = stream::once(async {
        Ok::<Event, Infallible>(Event::default().event("connected").data(r#"{"ok":true}"#))
    });
    let updates = BroadcastStream::new(rx).filter_map(|msg| async move {
        match msg {
            Ok(ev) => {
                let data = serde_json::to_string(&ev.data).unwrap_or_else(|_| "{}".to_string());
                Some(Ok(Event::default().event(ev.event).data(data)))
            }
            Err(BroadcastStreamRecvError::Lagged(skipped)) => Some(Ok(Event::default()
                .event("lagged")
                .data(format!(r#"{{"skipped":{skipped}}}"#)))),
        }
    });

    Sse::new(initial.chain(updates)).keep_alive(KeepAlive::default())
}

// =============================================================================
// Input Parsers
// =============================================================================

fn parse_analyze_scope(raw: Option<&str>) -> Result<AnalyzeScope, ApiError> {
    match raw.map(str::trim) {
        None | Some("" | "all" | "All") => Ok(AnalyzeScope::All),
        Some("clean" | "Clean") => Ok(AnalyzeScope::Clean),
        Some("organize" | "Organize") => Ok(AnalyzeScope::Organize),
        Some(other) => Err(ApiError::bad_request(format!(
            "invalid analyze scope {other:?}; expected clean, organize, or all"
        ))),
    }
}

fn parse_ai_provider(raw: &str) -> Result<AiProviderKind, ApiError> {
    match raw.trim() {
        "OpenAiCompat" | "openai_compat" | "openai-compat" | "openai" => {
            Ok(AiProviderKind::OpenAiCompat)
        }
        "Gemini" | "gemini" => Ok(AiProviderKind::Gemini),
        "Anthropic" | "anthropic" | "claude" => Ok(AiProviderKind::Anthropic),
        "Ollama" | "ollama" => Ok(AiProviderKind::Ollama),
        other => Err(ApiError::bad_request(format!(
            "invalid ai_provider {other:?}; expected OpenAiCompat, Gemini, Anthropic, or Ollama"
        ))),
    }
}

fn parse_optional_risk_tier(raw: Option<&str>) -> Result<Option<RiskTier>, ApiError> {
    match raw.map(str::trim) {
        None | Some("") => Ok(None),
        Some("tier1" | "Tier1" | "Tier1Safe") => Ok(Some(RiskTier::Tier1Safe)),
        Some("tier2" | "Tier2" | "Tier2Review") => Ok(Some(RiskTier::Tier2Review)),
        Some("tier3" | "Tier3" | "Tier3Protected") => Ok(Some(RiskTier::Tier3Protected)),
        Some(other) => Err(ApiError::bad_request(format!(
            "invalid tier {other:?}; expected tier1, tier2, or tier3"
        ))),
    }
}

fn parse_optional_cleanup_action(
    raw: Option<&str>,
) -> Result<Option<RequestedCleanupAction>, ApiError> {
    match raw.map(str::trim) {
        None | Some("") => Ok(None),
        Some("remove" | "Remove") => Ok(Some(RequestedCleanupAction::Remove)),
        Some("trash" | "Trash") => Ok(Some(RequestedCleanupAction::Trash)),
        Some("truncate" | "Truncate") => Ok(Some(RequestedCleanupAction::Truncate)),
        Some(other) => Err(ApiError::bad_request(format!(
            "invalid action {other:?}; expected remove, trash, or truncate"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use disksage_core::ai::{
        AiCleanupSuggestion, AiOrganizeAction, AiOrganizeSuggestion, AiRecommendedAction, AiTier,
    };
    use disksage_core::models::{
        DirSummary, OrganizeActionKind, OrganizeItem, OrganizeItemKind, OrganizeSource,
    };
    use std::collections::BTreeMap;
    use tempfile::TempDir;

    #[test]
    fn session_token_is_64_hex_chars_and_constant_time_eq_works() {
        let t1 = generate_session_token();
        let t2 = generate_session_token();
        assert_eq!(t1.len(), 64);
        assert_eq!(t2.len(), 64);
        assert!(t1.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert_ne!(t1, t2);

        assert!(constant_time_eq(&t1, &t1));
        assert!(!constant_time_eq(&t1, &t2));
        assert!(!constant_time_eq(&t1, &t1[..63]));
        assert!(!constant_time_eq("", ""));
    }

    #[tokio::test]
    async fn finalize_analyze_persists_plans_locks_wechat_and_emits_sse() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let store = DataStore::new(tmp.path().join("store"));
        let target_root = home.join("Documents");
        let cache_dir = home.join("work/temp_cache");
        let wechat_dir = home.join(
            "Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files/wxid/msg/file",
        );
        std::fs::create_dir_all(&target_root).unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::create_dir_all(&wechat_dir).unwrap();
        std::fs::write(cache_dir.join("blob.bin"), vec![1u8; 2048]).unwrap();
        let wx_pdf = wechat_dir.join("contract.pdf");
        std::fs::write(&wx_pdf, b"pdf bytes").unwrap();

        let mut scan = ScanReport::empty_for_test("scan-unit-1".into(), &home);
        scan.top_dirs.push(DirSummary {
            path: cache_dir.clone(),
            physical_bytes: 4096,
            logical_bytes: 2048,
            file_count: 1,
            last_modified_ts: 1_700_000_000,
            sparse: false,
            children: vec![],
        });
        store.save_scan(&scan).unwrap();

        let org_res = OrganizeScanResult {
            items: vec![OrganizeItem {
                id: "wx-1".into(),
                path: wx_pdf,
                name: "contract.pdf".into(),
                ext: "pdf".into(),
                source: OrganizeSource::WeChat,
                kind: OrganizeItemKind::RegularFile,
                size_bytes: 9,
                last_modified_ts: 1_700_000_000,
                sha256: None,
                duplicate_group: None,
                summary_hint: None,
            }],
            duplicate_groups: BTreeMap::new(),
            duplicates_reclaimable_bytes: 0,
            target_skeleton: vec![],
            blindspots: vec![],
        };

        let diagnosis = AiDiagnosisResult {
            cleanup_suggestions: vec![AiCleanupSuggestion {
                path: "~/work/temp_cache".into(),
                title: Some("Temp cache".into()),
                category: "cache".into(),
                tier: AiTier::Tier2,
                reason: "safe cache".into(),
                recommended_action: AiRecommendedAction::Trash,
            }],
            organize_proposals: vec![AiOrganizeSuggestion {
                item_id: "wx-1".into(),
                dest_dir: "Contracts".into(),
                dest_name: None,
                action: AiOrganizeAction::Move,
                reason: "contract pdf".into(),
                confidence: 0.95,
            }],
        };

        let state = ServerState::new(store.clone(), home, "tok".into());
        let mut rx = state.events_tx.subscribe();

        let resp = finalize_analyze_response(
            &state,
            &scan,
            Some(&org_res),
            &target_root,
            AnalyzeScope::All,
            diagnosis,
            "summary".into(),
        )
        .await
        .unwrap();

        let cplan = resp.cleanup_plan.unwrap();
        assert_eq!(cplan.items.len(), 1);
        assert!(store.load_cleanup_plan(&cplan.plan_id).is_ok());

        let oplan = resp.organize_plan.unwrap();
        assert_eq!(oplan.proposals.len(), 1);
        assert_eq!(oplan.proposals[0].action, OrganizeActionKind::CopyVerify);
        assert!(store.load_organize_plan(&oplan.plan_id).is_ok());

        let sse = rx.try_recv().unwrap();
        assert_eq!(sse.event, "analyze_completed");
        assert_eq!(sse.data["cleanup_count"], 1);
        assert_eq!(sse.data["organize_count"], 1);
    }
}
