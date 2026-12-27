use crate::models::{DirSummary, ScanReport};
use std::ffi::CString;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use thiserror::Error;

const MAX_SYMLINK_HOPS: usize = 40;
const WECHAT_DB_SCAN_MAX_DEPTH: usize = 6;
const WECHAT_DB_SCAN_MAX_ENTRIES: usize = 4_096;

/// Hard security guardrail errors for path validation and provenance enforcement.
#[derive(Debug, Error)]
pub enum SafetyError {
    #[error("path is hard-blacklisted and cannot be modified: {path}")]
    BlacklistedPath { path: PathBuf },
    #[error("symlink escape detected: {path} resolves to protected path {resolved}")]
    SymlinkEscape { path: PathBuf, resolved: PathBuf },
    #[error("wechat database path is strictly protected: {path}")]
    WeChatDatabaseProtected { path: PathBuf },
    #[error("path {path} is outside provenance of scan {scan_id}")]
    OutsideScanProvenance { path: PathBuf, scan_id: String },
    #[error("invalid target path {path}: {reason}")]
    InvalidPath { path: PathBuf, reason: String },
    #[error("filesystem error inspecting {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// Return `true` if `path` matches any non-overridable system, credential, user-data,
/// or WeChat database protection rule.
pub fn is_hard_blacklisted(path: &Path, home: &Path) -> bool {
    if path.as_os_str().is_empty() {
        return true;
    }
    let norm = lexical_normalize(path);
    if is_wechat_db_path(&norm) {
        return true;
    }

    const EXACT_SYSTEM_ROOTS: &[&str] = &[
        "/",
        "/Users",
        "/Library",
        "/usr",
        "/usr/local",
        "/opt",
        "/var",
        "/private",
        "/private/var",
        "/bin",
        "/sbin",
        "/etc",
        "/private/etc",
    ];
    for exact in EXACT_SYSTEM_ROOTS {
        if norm == Path::new(exact) {
            return true;
        }
    }

    const SUBTREE_SYSTEM_ROOTS: &[&str] = &[
        "/System",
        "/Applications",
        "/usr/local/bin",
        "/usr/local/go",
        "/bin",
        "/sbin",
        "/etc",
        "/private/etc",
        "/usr/bin",
        "/usr/sbin",
        "/usr/lib",
    ];
    for root in SUBTREE_SYSTEM_ROOTS {
        if norm.starts_with(root) {
            return true;
        }
    }

    let alias_norm = strip_macos_private_alias(&norm);
    for home_var in home_variants(home) {
        let alias_home = strip_macos_private_alias(&home_var);
        if norm == home_var
            || alias_norm == alias_home
            || norm == home_var.join("Library/Containers/com.tencent.xinWeChat")
            || alias_norm == alias_home.join("Library/Containers/com.tencent.xinWeChat")
            || norm == home_var.join("Library/Containers/com.tencent.xinWeChat/Data")
            || alias_norm == alias_home.join("Library/Containers/com.tencent.xinWeChat/Data")
        {
            return true;
        }
        const HOME_SUBTREES: &[&str] = &[
            "Documents",
            "Desktop",
            "Pictures",
            ".ssh",
            ".gnupg",
            ".cargo/bin",
        ];
        for sub in HOME_SUBTREES {
            if norm.starts_with(home_var.join(sub)) || alias_norm.starts_with(alias_home.join(sub))
            {
                return true;
            }
        }
    }

    false
}

/// Validate that `path` has no `..` traversal or symlink escape into any blacklisted
/// or WeChat database target, returning the resolved safe path.
pub fn validate_safe_target(path: &Path, home: &Path) -> Result<PathBuf, SafetyError> {
    if path.as_os_str().is_empty() {
        return Err(SafetyError::InvalidPath {
            path: path.to_path_buf(),
            reason: "empty path".to_string(),
        });
    }

    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|source| SafetyError::Io {
                path: path.to_path_buf(),
                source,
            })?
            .join(path)
    };
    let lexical = lexical_normalize(&abs);

    if is_wechat_db_path(&lexical) {
        return Err(SafetyError::WeChatDatabaseProtected { path: lexical });
    }
    if is_hard_blacklisted(&lexical, home) {
        return Err(SafetyError::BlacklistedPath { path: lexical });
    }

    let resolved = resolve_symlinks_lexically(&abs)?;
    if is_wechat_db_path(&resolved) || is_hard_blacklisted(&resolved, home) {
        return Err(SafetyError::SymlinkEscape {
            path: lexical,
            resolved,
        });
    }

    if let Ok(canon) = fs::canonicalize(&abs) {
        if is_wechat_db_path(&canon) || is_hard_blacklisted(&canon, home) {
            return Err(SafetyError::SymlinkEscape {
                path: lexical,
                resolved: canon,
            });
        }
    }

    Ok(resolved)
}

/// Ensure `target` traces back to a candidate, `inspected_paths` entry, or `top_dirs`
/// entry recorded in `scan`, preventing arbitrary path injection outside scan scope.
pub fn verify_scan_provenance(target: &Path, scan: &ScanReport) -> Result<(), SafetyError> {
    if target.as_os_str().is_empty() {
        return Err(SafetyError::OutsideScanProvenance {
            path: target.to_path_buf(),
            scan_id: scan.scan_id.clone(),
        });
    }

    let abs_target = if target.is_absolute() {
        target.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(target)
    } else {
        target.to_path_buf()
    };

    let candidate_match = scan
        .candidates
        .iter()
        .any(|c| path_within_provenance(&abs_target, &c.path));
    if candidate_match {
        return Ok(());
    }

    let inspected_match = scan
        .inspected_paths
        .iter()
        .any(|p| path_within_provenance(&abs_target, p));
    if inspected_match {
        return Ok(());
    }

    let top_dir_match = scan
        .top_dirs
        .iter()
        .any(|d| dir_summary_matches_provenance(&abs_target, d));
    if top_dir_match {
        return Ok(());
    }

    Err(SafetyError::OutsideScanProvenance {
        path: lexical_normalize(&abs_target),
        scan_id: scan.scan_id.clone(),
    })
}

/// Return `true` if `dir` is a Git repository or worktree with uncommitted/untracked changes.
pub fn check_git_dirty(dir: &Path) -> bool {
    if !dir.is_dir() || fs::symlink_metadata(dir.join(".git")).is_err() {
        return false;
    }
    match Command::new("git")
        .args(["status", "--porcelain"])
        .current_dir(dir)
        .output()
    {
        Ok(out) => out.status.success() && !out.stdout.is_empty(),
        Err(_) => false,
    }
}

/// Snapshot currently running process command lines via `ps`.
pub fn list_running_process_commands() -> Vec<String> {
    match Command::new("ps").args(["-axo", "args="]).output() {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

/// Detect whether `path` conflicts with a currently running application or executable.
pub fn detect_running_conflict(
    path: &Path,
    process_lines: &[String],
    home: &Path,
) -> Option<String> {
    let norm = lexical_normalize(path);
    let norm_str = norm.to_string_lossy();

    const APP_CONFLICTS: &[(&str, &str, &[&str])] = &[
        (
            "Cursor",
            "Library/Application Support/Cursor",
            &["Cursor.app/Contents/MacOS/Cursor", "Cursor Helper"],
        ),
        (
            "Notion",
            "Library/Application Support/Notion",
            &["Notion.app/Contents/MacOS/Notion", "Notion Helper"],
        ),
        (
            "WeChat",
            "Library/Containers/com.tencent.xinWeChat",
            &[
                "WeChat.app/Contents/MacOS/WeChat",
                "WeChatAppEx",
                "xinWeChat",
            ],
        ),
        (
            "Lark",
            "Library/Application Support/LarkShell",
            &["Lark.app", "LarkShell", "Feishu.app"],
        ),
        (
            "Docker",
            "Library/Containers/com.docker.docker",
            &["Docker.app", "com.docker.backend", "dockerd"],
        ),
        (
            "JetBrains",
            "Library/Caches/JetBrains",
            &[
                "PyCharm.app",
                "IntelliJ IDEA",
                "WebStorm.app",
                "GoLand.app",
                "CLion.app",
                "RustRover.app",
                "Rider.app",
                "DataGrip.app",
                "PhpStorm.app",
                "RubyMine.app",
                "JetBrains Toolbox",
            ],
        ),
        ("Ollama", ".ollama/models", &["Ollama.app", "ollama serve"]),
        (
            "LM Studio",
            ".lmstudio/models",
            &["LM Studio.app", "lm-studio"],
        ),
        (
            "LM Studio",
            ".cache/lm-studio/models",
            &["LM Studio.app", "lm-studio"],
        ),
        (
            "Xcode Simulator",
            "Library/Developer/CoreSimulator/Devices",
            &["Simulator.app/Contents/MacOS/Simulator"],
        ),
        (
            "WeCom",
            "Library/Containers/com.tencent.WeWorkMac",
            &["WeCom.app", "WXWork", "WeWorkMac"],
        ),
    ];

    let homes = home_variants(home);
    for (app_name, rel_dir, proc_markers) in APP_CONFLICTS {
        let dir_suffix = format!("/{rel_dir}");
        let under_app_dir = homes.iter().any(|h| norm.starts_with(h.join(rel_dir)))
            || norm_str.contains(&dir_suffix)
            || (*app_name == "Docker" && norm.file_name().is_some_and(|n| n == "Docker.raw"))
            || (*app_name == "WeChat" && norm_str.contains("/xwechat_files"));

        if under_app_dir {
            if let Some(matched) = process_lines
                .iter()
                .find(|line| proc_markers.iter().any(|m| line.contains(m)))
            {
                return Some(format!("{app_name} ({matched})"));
            }
        }
    }

    // Check whether an active process executable resides inside `path` (e.g., a running
    // binary inside a Rust `target/debug` directory).
    let is_broad_root =
        norm == Path::new("/") || homes.contains(&norm) || norm.components().count() < 3;
    if !is_broad_root {
        let mut candidates = vec![norm];
        if let Ok(canon) = fs::canonicalize(path) {
            candidates.push(canon);
        }
        for cand in candidates {
            let prefix = cand.to_string_lossy();
            let dir_prefix = format!("{prefix}/");
            let arg_prefix = format!("{prefix} ");
            if let Some(matched) = process_lines.iter().find(|line| {
                line.as_str() == prefix.as_ref()
                    || line.starts_with(&dir_prefix)
                    || line.starts_with(&arg_prefix)
            }) {
                return Some(matched.clone());
            }
        }
    }

    None
}

/// Check whether the current unprivileged user has write permission on `path`.
pub fn is_user_writable(path: &Path) -> bool {
    if fs::symlink_metadata(path).is_err() {
        return false;
    }
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    unsafe { libc::access(c_path.as_ptr(), libc::W_OK) == 0 }
}

fn home_variants(home: &Path) -> Vec<PathBuf> {
    let norm = lexical_normalize(home);
    let mut variants = vec![norm.clone()];
    let alias = strip_macos_private_alias(&norm);
    if !variants.contains(&alias) {
        variants.push(alias);
    }
    if let Ok(resolved) = resolve_symlinks_lexically(&norm) {
        if !variants.contains(&resolved) {
            variants.push(resolved);
        }
    }
    if let Ok(canon) = fs::canonicalize(home) {
        if !variants.contains(&canon) {
            variants.push(canon);
        }
    }
    variants
}

fn absolutize_path(path: &Path) -> Result<PathBuf, SafetyError> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()
            .map_err(|source| SafetyError::Io {
                path: path.to_path_buf(),
                source,
            })?
            .join(path))
    }
}

fn is_wechat_path_str(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    lower.contains("com.tencent.xinwechat")
        || lower.contains("xwechat_files")
        || lower.contains("/messagetemp/")
        || lower.ends_with("/messagetemp")
}

/// Return `true` if `path` (or its symlink-resolved target) belongs to a WeChat file cache or container.
pub fn is_wechat_source_path(path: &Path) -> bool {
    if path.as_os_str().is_empty() {
        return false;
    }
    if is_wechat_path_str(&lexical_normalize(path)) {
        return true;
    }
    resolve_symlinks_lexically(path)
        .ok()
        .is_some_and(|resolved| is_wechat_path_str(&resolved))
}

fn is_sqlite_filename(lower_name: &str) -> bool {
    lower_name.ends_with(".sqlite")
        || lower_name.ends_with(".sqlite3")
        || lower_name.ends_with(".sqlite-wal")
        || lower_name.ends_with(".sqlite-shm")
}

fn is_wechat_msg_db_filename(parent_dir: Option<&Path>, lower_name: &str) -> bool {
    let in_message = parent_dir
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        == Some("Message");
    in_message
        && lower_name.starts_with("msg_")
        && (lower_name.ends_with(".db")
            || lower_name.ends_with(".db-wal")
            || lower_name.ends_with(".db-shm"))
}

/// Return `true` if `path` matches a WeChat database directory or SQLite/msg database file.
pub fn is_wechat_db_path(path: &Path) -> bool {
    let norm = lexical_normalize(path);
    if norm
        .components()
        .any(|c| matches!(c, Component::Normal(s) if s == "db_storage"))
    {
        return true;
    }

    if let Some(file_name) = norm.file_name().and_then(|s| s.to_str()) {
        let lower = file_name.to_ascii_lowercase();
        if is_sqlite_filename(&lower) || is_wechat_msg_db_filename(norm.parent(), &lower) {
            return true;
        }
    }

    false
}

/// Return `true` if `path` or its symlink-resolved target points to a WeChat database path.
pub fn is_wechat_db_target(path: &Path) -> bool {
    if is_wechat_db_path(path) {
        return true;
    }
    resolve_symlinks_lexically(path)
        .ok()
        .is_some_and(|resolved| is_wechat_db_path(&resolved))
}

/// Return `true` if directory `dir` contains a WeChat `db_storage` folder or WeChat database files.
pub fn directory_contains_wechat_db(dir: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return false;
    }

    let lower_root = dir.to_string_lossy().to_ascii_lowercase();
    let resolved_lower = resolve_symlinks_lexically(dir)
        .ok()
        .map(|r| r.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let is_wechat_path = lower_root.contains("com.tencent.xinwechat")
        || lower_root.contains("xwechat")
        || resolved_lower.contains("com.tencent.xinwechat")
        || resolved_lower.contains("xwechat");

    let mut stack = vec![(dir.to_path_buf(), 0usize)];
    let mut seen = 0usize;

    while let Some((cur, depth)) = stack.pop() {
        if !is_wechat_path && depth >= WECHAT_DB_SCAN_MAX_DEPTH {
            continue;
        }
        let Ok(rd) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in rd.flatten() {
            seen += 1;
            if !is_wechat_path && seen > WECHAT_DB_SCAN_MAX_ENTRIES {
                return false;
            }
            let p = entry.path();
            let Ok(m) = fs::symlink_metadata(&p) else {
                continue;
            };
            if m.file_type().is_symlink() {
                continue;
            }
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            let lower = name_str.to_ascii_lowercase();
            if m.is_dir() {
                if name_str == "db_storage" {
                    return true;
                }
                stack.push((p, depth + 1));
            } else if m.is_file()
                && (is_wechat_msg_db_filename(Some(&cur), &lower)
                    || (is_wechat_path && is_sqlite_filename(&lower)))
            {
                return true;
            }
        }
    }
    false
}

/// Return `true` if `path` is an ancestor of (or resolves to an ancestor of) any protected
/// system root, credential directory, user folder (`Documents`/`Desktop`/`Pictures`), or WeChat container.
pub fn contains_protected_subtree(path: &Path, home: &Path) -> bool {
    let Ok(abs) = absolutize_path(path) else {
        return true;
    };
    let norm = normalize_for_match(&abs);
    let resolved = resolve_symlinks_lexically(&abs)
        .ok()
        .map(|p| normalize_for_match(&p));
    let is_ancestor_of = |prot: &Path| {
        let p = normalize_for_match(prot);
        p.starts_with(&norm) || resolved.as_ref().is_some_and(|r| p.starts_with(r))
    };

    const SYSTEM_PROTECTED: &[&str] = &[
        "/",
        "/System",
        "/Applications",
        "/Users",
        "/Library",
        "/usr",
        "/usr/local",
        "/usr/local/bin",
        "/usr/local/go",
        "/usr/bin",
        "/usr/sbin",
        "/usr/lib",
        "/opt",
        "/var",
        "/private",
        "/private/var",
        "/bin",
        "/sbin",
        "/etc",
        "/private/etc",
    ];
    if SYSTEM_PROTECTED
        .iter()
        .any(|s| is_ancestor_of(Path::new(s)))
    {
        return true;
    }

    const HOME_PROTECTED_SUBTREES: &[&str] = &[
        "Documents",
        "Desktop",
        "Pictures",
        ".ssh",
        ".gnupg",
        ".cargo/bin",
        "Library/Containers/com.tencent.xinWeChat",
        "Library/Containers/com.tencent.xinWeChat/Data",
    ];
    for hv in home_variants(home) {
        if is_ancestor_of(&hv)
            || HOME_PROTECTED_SUBTREES
                .iter()
                .any(|s| is_ancestor_of(&hv.join(s)))
        {
            return true;
        }
    }
    false
}

/// Return `true` if `path` and `store_root` overlap (either is an ancestor of the other),
/// failing closed if `path` cannot be symlink-resolved.
pub fn paths_overlap_store(path: &Path, store_root: &Path) -> bool {
    let Ok(res_target) = resolve_symlinks_lexically(path) else {
        return true;
    };
    let norm_target = normalize_for_match(path);
    let norm_res_target = normalize_for_match(&res_target);
    let norm_store = normalize_for_match(store_root);
    let norm_res_store = resolve_symlinks_lexically(store_root)
        .map(|p| normalize_for_match(&p))
        .unwrap_or_else(|_| norm_store.clone());

    norm_target.starts_with(&norm_store)
        || norm_store.starts_with(&norm_target)
        || norm_res_target.starts_with(&norm_res_store)
        || norm_res_store.starts_with(&norm_res_target)
}

fn has_credential_components(path: &Path) -> bool {
    let comps: Vec<_> = path.components().collect();
    for (idx, comp) in comps.iter().enumerate() {
        if let Component::Normal(seg) = comp {
            if *seg == ".ssh" || *seg == ".gnupg" {
                return true;
            }
            if *seg == ".cargo"
                && comps
                    .get(idx + 1)
                    .is_some_and(|next| matches!(next, Component::Normal(s) if *s == "bin"))
            {
                return true;
            }
        }
    }
    false
}

/// Return `true` if `path` is a protected system or credential path unsuitable as an organize
/// `target_root` or organize `source_path`.
pub fn is_protected_organize_path(path: &Path, home: Option<&Path>) -> bool {
    let Ok(res_path) = resolve_symlinks_lexically(path) else {
        return true;
    };
    let norm = normalize_for_match(path);
    let resolved = normalize_for_match(&res_path);

    const EXACT_SYSTEM_ROOTS: &[&str] =
        &["/", "/Users", "/opt", "/var", "/private", "/private/var"];
    const SUBTREE_SYSTEM_ROOTS: &[&str] = &[
        "/System",
        "/Applications",
        "/usr",
        "/bin",
        "/sbin",
        "/etc",
        "/private/etc",
        "/Library",
    ];
    for candidate in [&norm, &resolved] {
        if EXACT_SYSTEM_ROOTS
            .iter()
            .any(|r| candidate == &normalize_for_match(Path::new(r)))
        {
            return true;
        }
        if SUBTREE_SYSTEM_ROOTS
            .iter()
            .any(|r| candidate.starts_with(normalize_for_match(Path::new(r))))
        {
            return true;
        }
        if has_credential_components(candidate) {
            return true;
        }
    }

    if let Some(h) = home {
        for hv in home_variants(h) {
            let norm_hv = normalize_for_match(&hv);
            for candidate in [&norm, &resolved] {
                if candidate == &norm_hv
                    || candidate.starts_with(norm_hv.join(".ssh"))
                    || candidate.starts_with(norm_hv.join(".gnupg"))
                    || candidate.starts_with(norm_hv.join(".cargo/bin"))
                {
                    return true;
                }
            }
        }
    }

    false
}

/// Normalize `.` and `..` components lexically without accessing the filesystem.
pub fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                let can_pop = matches!(out.components().next_back(), Some(Component::Normal(_)));
                if can_pop {
                    out.pop();
                } else if !out.has_root() {
                    out.push(Component::ParentDir.as_os_str());
                }
            }
            Component::Normal(s) => out.push(s),
        }
    }
    if out.as_os_str().is_empty() && path.is_absolute() {
        PathBuf::from("/")
    } else {
        out
    }
}

/// Normalize `path` and canonicalize macOS `/private/var` -> `/var` and `/private/tmp` -> `/tmp`.
pub fn normalize_for_match(path: &Path) -> PathBuf {
    strip_macos_private_alias(&lexical_normalize(path))
}

enum PathSeg {
    Cur,
    Parent,
    Normal(std::ffi::OsString),
}

fn push_components_reversed(stack: &mut Vec<PathSeg>, path: &Path) {
    let mut segs = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => segs.push(PathSeg::Cur),
            Component::ParentDir => segs.push(PathSeg::Parent),
            Component::Normal(s) => segs.push(PathSeg::Normal(s.to_os_string())),
            Component::Prefix(_) | Component::RootDir => {}
        }
    }
    segs.reverse();
    stack.extend(segs);
}

/// Resolve symlinks along `path` component-by-component without following non-existent leaf targets,
/// guarding against symlink loops exceeding `MAX_SYMLINK_HOPS`.
pub fn resolve_symlinks_lexically(path: &Path) -> Result<PathBuf, SafetyError> {
    if path.as_os_str().is_empty() {
        return Err(SafetyError::InvalidPath {
            path: path.to_path_buf(),
            reason: "empty path".to_string(),
        });
    }
    let abs_raw = absolutize_path(path)?;
    let mut remaining = Vec::new();
    push_components_reversed(&mut remaining, &abs_raw);

    let mut current = PathBuf::from("/");
    let mut hops = 0usize;

    while let Some(seg) = remaining.pop() {
        match seg {
            PathSeg::Cur => {}
            PathSeg::Parent => {
                // Only pop after preceding components (including symlinks) are resolved.
                if current != Path::new("/") {
                    current.pop();
                    if current.as_os_str().is_empty() {
                        current = PathBuf::from("/");
                    }
                }
            }
            PathSeg::Normal(name) => {
                current.push(&name);
                match fs::symlink_metadata(&current) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        hops += 1;
                        if hops > MAX_SYMLINK_HOPS {
                            return Err(SafetyError::SymlinkEscape {
                                path: abs_raw,
                                resolved: current,
                            });
                        }
                        let target = fs::read_link(&current).map_err(|source| SafetyError::Io {
                            path: current.clone(),
                            source,
                        })?;
                        if target.is_absolute() {
                            current = PathBuf::from("/");
                        } else {
                            current.pop();
                            if current.as_os_str().is_empty() {
                                current = PathBuf::from("/");
                            }
                        }
                        push_components_reversed(&mut remaining, &target);
                    }
                    Ok(_) => {}
                    Err(err) if err.kind() == ErrorKind::NotFound => {}
                    Err(source) => {
                        return Err(SafetyError::Io {
                            path: current,
                            source,
                        });
                    }
                }
            }
        }
    }

    Ok(current)
}

fn path_within_provenance(raw_target: &Path, allowed_raw: &Path) -> bool {
    let norm_target = lexical_normalize(raw_target);
    let norm_allowed = lexical_normalize(allowed_raw);
    let lexical_ok = starts_with_alias(&norm_target, &norm_allowed);
    if !lexical_ok {
        return false;
    }

    if raw_target.is_absolute() && allowed_raw.is_absolute() {
        let Ok(res_target) = resolve_symlinks_lexically(raw_target) else {
            return false;
        };
        let Ok(res_allowed) = resolve_symlinks_lexically(allowed_raw) else {
            return false;
        };
        return starts_with_alias(&res_target, &res_allowed);
    }

    true
}

fn starts_with_alias(candidate: &Path, root: &Path) -> bool {
    if candidate == root || candidate.starts_with(root) {
        return true;
    }
    let cand_alias = strip_macos_private_alias(candidate);
    let root_alias = strip_macos_private_alias(root);
    cand_alias == root_alias || cand_alias.starts_with(&root_alias)
}

fn dir_summary_matches_provenance(norm_target: &Path, summary: &DirSummary) -> bool {
    path_within_provenance(norm_target, &summary.path)
        || summary
            .children
            .iter()
            .any(|child| dir_summary_matches_provenance(norm_target, child))
}

/// Canonicalize macOS `/private/var` -> `/var` and `/private/tmp` -> `/tmp` aliases for comparison.
pub fn strip_macos_private_alias(path: &Path) -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        if let Ok(rest) = path.strip_prefix("/private/var") {
            return Path::new("/var").join(rest);
        }
        if let Ok(rest) = path.strip_prefix("/private/tmp") {
            return Path::new("/tmp").join(rest);
        }
    }
    path.to_path_buf()
}
