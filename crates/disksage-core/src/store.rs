use crate::models::{AppConfig, CleanupPlan, OrganizePlan, RunLogEntry, ScanReport};
use anyhow::{bail, Context, Result};
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

const DEFAULT_MAX_SCAN_SNAPSHOTS: usize = 10;

/// JSON/JSONL persistent storage for configuration, scans, plans, and run logs.
#[derive(Debug, Clone)]
pub struct DataStore {
    root: PathBuf,
}

impl DataStore {
    /// Create a `DataStore` backed by `root`.
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    /// Create a `DataStore` at the platform default application data directory.
    pub fn default_system() -> Result<Self> {
        #[cfg(target_os = "macos")]
        let base = dirs::data_local_dir()
            .or_else(|| dirs::home_dir().map(|h| h.join("Library/Application Support")))
            .context("unable to resolve macOS Application Support directory")?
            .join("DiskSage");

        #[cfg(not(target_os = "macos"))]
        let base = dirs::data_local_dir()
            .or_else(|| dirs::home_dir().map(|h| h.join(".local/share")))
            .context("unable to resolve local data directory")?
            .join("disksage");

        Ok(Self::new(base))
    }

    /// Return the root directory path for this store.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn config_path(&self) -> PathBuf {
        self.root.join("config.json")
    }

    fn scans_dir(&self) -> PathBuf {
        self.root.join("scans")
    }

    fn plans_dir(&self) -> PathBuf {
        self.root.join("plans")
    }

    fn runs_dir(&self) -> PathBuf {
        self.root.join("runs")
    }

    /// Load configuration, returning defaults if `config.json` has not been created yet.
    pub fn load_config(&self) -> Result<AppConfig> {
        let path = self.config_path();
        if !path.exists() {
            let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/"));
            return Ok(AppConfig::default_for_home(&home));
        }
        read_json(&path)
    }

    /// Persist configuration atomically with strict `0600` permissions.
    pub fn save_config(&self, cfg: &AppConfig) -> Result<()> {
        write_json(&self.config_path(), cfg, Some(0o600))
    }

    /// Persist a scan snapshot and prune older scans beyond `max_scan_snapshots`.
    pub fn save_scan(&self, scan: &ScanReport) -> Result<()> {
        let id = validate_id(&scan.scan_id)?;
        let path = self.scans_dir().join(format!("{id}.json"));
        write_json(&path, scan, None)?;

        let max_keep = self
            .load_config()
            .map(|c| c.max_scan_snapshots)
            .unwrap_or(DEFAULT_MAX_SCAN_SNAPSHOTS)
            .max(1);

        let ids = self.list_scans()?;
        for old_id in ids.iter().skip(max_keep) {
            let old_path = self.scans_dir().join(format!("{old_id}.json"));
            let _ = fs::remove_file(old_path);
        }
        Ok(())
    }

    /// Load a scan snapshot by ID.
    pub fn load_scan(&self, scan_id: &str) -> Result<ScanReport> {
        let id = validate_id(scan_id)?;
        read_json(&self.scans_dir().join(format!("{id}.json")))
    }

    /// Return the most recent scan snapshot, if any exist.
    pub fn latest_scan(&self) -> Result<Option<ScanReport>> {
        let ids = self.list_scans()?;
        match ids.first() {
            Some(id) => Ok(Some(self.load_scan(id)?)),
            None => Ok(None),
        }
    }

    /// List persisted scan IDs ordered newest first.
    pub fn list_scans(&self) -> Result<Vec<String>> {
        list_dir_ids(&self.scans_dir(), ".json")
    }

    /// Persist a cleanup plan.
    pub fn save_cleanup_plan(&self, plan: &CleanupPlan) -> Result<()> {
        let id = validate_id(&plan.plan_id)?;
        write_json(&self.plans_dir().join(format!("{id}.json")), plan, None)
    }

    /// Load a cleanup plan by ID.
    pub fn load_cleanup_plan(&self, plan_id: &str) -> Result<CleanupPlan> {
        let id = validate_id(plan_id)?;
        read_json(&self.plans_dir().join(format!("{id}.json")))
    }

    /// Persist an organize plan.
    pub fn save_organize_plan(&self, plan: &OrganizePlan) -> Result<()> {
        let id = validate_id(&plan.plan_id)?;
        write_json(&self.plans_dir().join(format!("{id}.json")), plan, None)
    }

    /// Load an organize plan by ID.
    pub fn load_organize_plan(&self, plan_id: &str) -> Result<OrganizePlan> {
        let id = validate_id(plan_id)?;
        read_json(&self.plans_dir().join(format!("{id}.json")))
    }

    /// List persisted plan IDs ordered newest first.
    pub fn list_plans(&self) -> Result<Vec<String>> {
        list_dir_ids(&self.plans_dir(), ".json")
    }

    /// Append a transaction entry to `runs/<run_id>.jsonl`.
    pub fn append_run_entry(&self, run_id: &str, entry: &RunLogEntry) -> Result<()> {
        let id = validate_id(run_id)?;
        let runs_dir = self.runs_dir();
        fs::create_dir_all(&runs_dir)
            .with_context(|| format!("failed to create runs directory {}", runs_dir.display()))?;
        let path = runs_dir.join(format!("{id}.jsonl"));
        let mut line = serde_json::to_string(entry)?;
        line.push('\n');

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .with_context(|| format!("failed to open run log {}", path.display()))?;
        file.write_all(line.as_bytes())
            .with_context(|| format!("failed to append run log {}", path.display()))?;
        file.flush()?;
        Ok(())
    }

    /// Load all transaction entries for `run_id` in recorded order.
    pub fn load_run_entries(&self, run_id: &str) -> Result<Vec<RunLogEntry>> {
        let id = validate_id(run_id)?;
        let path = self.runs_dir().join(format!("{id}.jsonl"));
        let file = fs::File::open(&path)
            .with_context(|| format!("failed to open run log {}", path.display()))?;
        let reader = BufReader::new(file);
        let mut entries = Vec::new();
        for (idx, line) in reader.lines().enumerate() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            let entry: RunLogEntry = serde_json::from_str(&line).with_context(|| {
                format!(
                    "invalid JSONL entry at line {} of {}",
                    idx + 1,
                    path.display()
                )
            })?;
            entries.push(entry);
        }
        Ok(entries)
    }

    /// List persisted run IDs ordered newest first.
    pub fn list_runs(&self) -> Result<Vec<String>> {
        list_dir_ids(&self.runs_dir(), ".jsonl")
    }
}

fn validate_id(id: &str) -> Result<&str> {
    if id.is_empty()
        || id == "."
        || id == ".."
        || id.contains('/')
        || id.contains('\\')
        || id.contains('\0')
    {
        bail!("invalid store identifier: {id:?}");
    }
    Ok(id)
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read JSON file {}", path.display()))?;
    serde_json::from_str(&raw)
        .with_context(|| format!("failed to parse JSON file {}", path.display()))
}

fn write_json<T: Serialize>(path: &Path, value: &T, mode: Option<u32>) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(value)?;
    write_atomic(path, &bytes, mode)
}

fn write_atomic(path: &Path, bytes: &[u8], mode: Option<u32>) -> Result<()> {
    let parent = path
        .parent()
        .context("target store path has no parent directory")?;
    fs::create_dir_all(parent)
        .with_context(|| format!("failed to create directory {}", parent.display()))?;

    let tmp_path = parent.join(format!(".tmp-{}", uuid::Uuid::new_v4()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    if let Some(m) = mode {
        opts.mode(m);
    }

    let write_res = (|| -> Result<()> {
        let mut file = opts
            .open(&tmp_path)
            .with_context(|| format!("failed to create temp file {}", tmp_path.display()))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        if let Some(m) = mode {
            // Re-apply explicitly so process umask never widens or narrows restricted secrets.
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(m))?;
        }
        fs::rename(&tmp_path, path).with_context(|| {
            format!(
                "failed to rename {} to {}",
                tmp_path.display(),
                path.display()
            )
        })?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

fn list_dir_ids(dir: &Path, suffix: &str) -> Result<Vec<String>> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut entries: Vec<(SystemTime, String)> = Vec::new();
    for entry in
        fs::read_dir(dir).with_context(|| format!("failed to list directory {}", dir.display()))?
    {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with('.') || !name_str.ends_with(suffix) {
            continue;
        }
        let meta = entry.metadata()?;
        if !meta.is_file() {
            continue;
        }
        let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        let id = name_str
            .strip_suffix(suffix)
            .unwrap_or(&name_str)
            .to_string();
        entries.push((mtime, id));
    }
    // Sort newest first; break sub-clock ties deterministically by descending ID.
    entries.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    Ok(entries.into_iter().map(|(_, id)| id).collect())
}
