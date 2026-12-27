use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Risk classification tier for cleanup candidates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RiskTier {
    Tier1Safe,
    Tier2Review,
    Tier3Protected,
}

/// Scope for `docker system prune` / selective Docker cleanup actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DockerPruneScope {
    OldStoppedContainers,
    DanglingImagesAndBuildCache,
    UnusedTaggedImages,
    UnusedVolumes,
    RestartingContainers,
    All,
}

/// Action executed for a cleanup candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CleanupAction {
    Remove,
    Trash,
    Truncate,
    CliCommand {
        program: String,
        args: Vec<String>,
    },
    DockerPrune {
        scope: DockerPruneScope,
    },
    SurgicalIntelBrew {
        cellar_path: PathBuf,
        bin_dirs: Vec<PathBuf>,
    },
    AdvisoryOnly {
        suggested_command: String,
    },
}

/// Safety annotations and risk caveats attached to a cleanup candidate.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyFlags {
    pub running_conflict: bool,
    pub running_process: Option<String>,
    pub git_dirty: bool,
    pub advisory_only: bool,
    pub sparse_file: bool,
    pub apfs_clone_caveat: bool,
    pub recent_active: bool,
}

/// Filesystem capacity and Time Machine local snapshot overview.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeOverview {
    pub mount_point: PathBuf,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub free_bytes: u64,
    pub accounted_bytes: u64,
    pub unaccounted_gap_bytes: u64,
    pub tm_snapshots: Vec<String>,
}

/// Directory blocked by permissions (e.g., macOS TCC or root ownership).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionBlindspot {
    pub path: PathBuf,
    pub kind: String,
    pub error: String,
    pub guidance: String,
}

/// Aggregated physical and logical disk usage summary for a directory node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirSummary {
    pub path: PathBuf,
    pub physical_bytes: u64,
    pub logical_bytes: u64,
    pub file_count: u64,
    pub last_modified_ts: i64,
    pub sparse: bool,
    pub children: Vec<DirSummary>,
}

/// Origin of a cleanup candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CandidateSource {
    Rule,
    Ai,
    Manual,
}

/// Discovered cleanup candidate with risk classification and safety flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupCandidate {
    pub id: String,
    pub path: PathBuf,
    pub rule_id: String,
    pub title: String,
    pub category: String,
    pub tier: RiskTier,
    pub action: CleanupAction,
    pub estimated_bytes: u64,
    pub last_modified_ts: i64,
    pub reason: String,
    pub safety: SafetyFlags,
    pub source: CandidateSource,
}

impl CleanupCandidate {
    /// Construct a minimal candidate for integration tests.
    #[doc(hidden)]
    pub fn for_test(
        id: &str,
        path: &Path,
        tier: RiskTier,
        action: CleanupAction,
        safety: SafetyFlags,
    ) -> Self {
        Self {
            id: id.to_string(),
            path: path.to_path_buf(),
            rule_id: "test".to_string(),
            title: id.to_string(),
            category: "test".to_string(),
            tier,
            action,
            estimated_bytes: 0,
            last_modified_ts: 0,
            reason: "test".to_string(),
            safety,
            source: CandidateSource::Rule,
        }
    }
}

/// Compact persisted snapshot of a filesystem scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanReport {
    pub scan_id: String,
    pub created_at: String,
    pub elapsed_ms: u64,
    pub roots: Vec<PathBuf>,
    pub volume: VolumeOverview,
    pub category_bytes: BTreeMap<String, u64>,
    pub blindspots: Vec<PermissionBlindspot>,
    pub top_dirs: Vec<DirSummary>,
    pub inspected_paths: Vec<PathBuf>,
    pub candidates: Vec<CleanupCandidate>,
}

impl ScanReport {
    /// Construct a minimal empty scan report for integration tests.
    #[doc(hidden)]
    pub fn empty_for_test(scan_id: String, root: &Path) -> Self {
        Self {
            scan_id,
            created_at: chrono::Utc::now().to_rfc3339(),
            elapsed_ms: 0,
            roots: vec![root.to_path_buf()],
            volume: VolumeOverview {
                mount_point: root.to_path_buf(),
                ..Default::default()
            },
            category_bytes: BTreeMap::new(),
            blindspots: Vec::new(),
            top_dirs: Vec::new(),
            inspected_paths: Vec::new(),
            candidates: Vec::new(),
        }
    }
}

/// Source category for discovered files/bundles awaiting organization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OrganizeSource {
    WeChat,
    Downloads,
    Desktop,
    DocumentsRoot,
    Custom,
}

/// Filesystem unit granularity for organization items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OrganizeItemKind {
    RegularFile,
    MacPackageBundle,
    AtomicFolder,
}

/// Discovered file, macOS package bundle, or atomic folder for organization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrganizeItem {
    pub id: String,
    pub path: PathBuf,
    pub name: String,
    pub ext: String,
    pub source: OrganizeSource,
    pub kind: OrganizeItemKind,
    pub size_bytes: u64,
    pub last_modified_ts: i64,
    pub sha256: Option<String>,
    pub duplicate_group: Option<String>,
    pub summary_hint: Option<String>,
}

/// Action kind for file organization proposals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OrganizeActionKind {
    CopyVerify,
    Move,
    Copy,
    TrashDuplicate { depends_on_item_id: String },
}

/// Proposed organization change for a single item.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OrganizeProposal {
    pub id: String,
    pub item_id: String,
    pub source_path: PathBuf,
    pub dest_dir: PathBuf,
    pub dest_path: PathBuf,
    pub action: OrganizeActionKind,
    pub creates_new_dir: bool,
    pub reason: String,
    pub confidence: f32,
}

/// Persisted cleanup execution plan tied to a scan snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupPlan {
    pub plan_id: String,
    pub scan_id: String,
    pub created_at: String,
    pub items: Vec<CleanupCandidate>,
}

/// Persisted organization execution plan.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OrganizePlan {
    pub plan_id: String,
    pub created_at: String,
    pub target_root: PathBuf,
    pub proposals: Vec<OrganizeProposal>,
    pub duplicates_reclaimable_bytes: u64,
}

/// Single JSONL transaction log entry supporting undo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunLogEntry {
    pub seq: u64,
    pub timestamp: String,
    pub kind: String,
    pub source_path: PathBuf,
    pub dest_path: Option<PathBuf>,
    pub sha256: Option<String>,
    pub created_dirs: Vec<PathBuf>,
    pub status: String,
    pub error: Option<String>,
}

/// Supported AI inference provider adapters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AiProviderKind {
    OpenAiCompat,
    Gemini,
    Anthropic,
    Ollama,
}

/// Persistent user configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppConfig {
    pub ai_provider: AiProviderKind,
    pub ai_base_url: Option<String>,
    pub ai_model: String,
    pub ai_api_key: Option<String>,
    pub redact_home_paths: bool,
    pub organize_target_root: PathBuf,
    pub extra_wechat_dirs: Vec<PathBuf>,
    pub organize_sources: Vec<PathBuf>,
    pub min_organize_file_bytes: u64,
    pub max_scan_snapshots: usize,
}

impl AppConfig {
    /// Build a default configuration rooted at `home`.
    pub fn default_for_home(home: &Path) -> Self {
        Self {
            ai_provider: AiProviderKind::OpenAiCompat,
            ai_base_url: None,
            ai_model: "gpt-4o-mini".to_string(),
            ai_api_key: None,
            redact_home_paths: true,
            organize_target_root: home.join("Documents"),
            extra_wechat_dirs: Vec::new(),
            organize_sources: vec![
                home.join("Downloads"),
                home.join("Desktop"),
                home.join("Documents"),
            ],
            min_organize_file_bytes: 1_048_576,
            max_scan_snapshots: 10,
        }
    }
}
