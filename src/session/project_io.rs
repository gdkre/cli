//! `.gdkp` project persistence, concurrent project lockfiles, and C type header parsing.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use gdk_api::{
    CommentPlacement, ExternalComment, ExternalFunctionParam, ExternalFunctionSymbol,
    ExternalStructDef, ExternalStructField, ExternalSymbolBatch, FunctionDecompileOverrides,
};
use gdk_install::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::output::CliError;
use crate::session::protocol::now_unix_secs;

pub const CLI_SYMBOL_PROVIDER_ID: &str = "gdk.cli.user";

/// Bookmark entry persisted in `.gdkp` projects (compatible with GDK Desktop).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionBookmark {
    pub address: u64,
    #[serde(default)]
    pub func_address: Option<u64>,
    pub name: String,
    #[serde(default)]
    pub location: String,
    #[serde(default = "default_view_mode")]
    pub view_mode: String,
    #[serde(default = "default_presentation")]
    pub presentation: String,
    #[serde(default)]
    pub line_idx: Option<usize>,
}

fn default_view_mode() -> String {
    "disasm".to_string()
}

fn default_presentation() -> String {
    "listing".to_string()
}

/// In-memory session annotations and edits tracked inside an isolated worker.
#[derive(Clone, Debug, Default)]
pub struct SessionAnnotations {
    pub user_renames: BTreeMap<u64, String>,
    pub local_renames: BTreeMap<(u64, String), String>,
    pub local_types: BTreeMap<(u64, String), String>,
    pub comments: BTreeMap<u64, String>,
    pub comment_placements: BTreeMap<u64, CommentPlacement>,
    pub signatures: BTreeMap<u64, String>,
    pub function_overrides: BTreeMap<u64, FunctionDecompileOverrides>,
    pub bookmarks: Vec<SessionBookmark>,
    pub type_sources: Vec<String>,
    pub imported_structs: Vec<ExternalStructDef>,
}

impl SessionAnnotations {
    /// Builds an [`ExternalSymbolBatch`] covering all user renames, signatures,
    /// comments, and imported structs so they can be pushed live into `gdk-engine`.
    pub fn to_external_symbol_batch(
        &self,
        image_base: u64,
        pointer_width: u32,
    ) -> ExternalSymbolBatch {
        let mut func_addrs: Vec<u64> = self
            .user_renames
            .keys()
            .chain(self.signatures.keys())
            .copied()
            .collect();
        func_addrs.sort_unstable();
        func_addrs.dedup();

        let functions = func_addrs
            .into_iter()
            .map(|va| {
                let rva = va.saturating_sub(image_base);
                let name = self
                    .user_renames
                    .get(&va)
                    .cloned()
                    .unwrap_or_else(|| format!("sub_{va:x}"));
                let c_signature = self.signatures.get(&va).cloned();
                let (return_type, parameters) = c_signature
                    .as_deref()
                    .map(parse_c_signature_parts)
                    .unwrap_or((None, Vec::new()));
                ExternalFunctionSymbol {
                    rva,
                    name,
                    c_signature,
                    return_type,
                    parameters,
                    namespace: None,
                    seed_function: false,
                }
            })
            .collect();

        let comments = self
            .comments
            .iter()
            .map(|(&va, text)| ExternalComment {
                rva: va.saturating_sub(image_base),
                placement: self
                    .comment_placements
                    .get(&va)
                    .copied()
                    .unwrap_or(CommentPlacement::Above),
                text: text.clone(),
            })
            .collect();

        ExternalSymbolBatch {
            provider_id: CLI_SYMBOL_PROVIDER_ID.to_string(),
            pointer_width,
            functions,
            globals: Vec::new(),
            comments,
            structs: self.imported_structs.clone(),
            namespaces: Vec::new(),
            class_hierarchy: Vec::new(),
            allocator_hints: Vec::new(),
        }
    }

    /// Converts annotations into `McpWorkspaceAnnotations` for in-worker plugin/MCP tools.
    pub fn to_mcp_annotations(
        &self,
        project_path: Option<&Path>,
        binary_path: &Path,
    ) -> gdk_api::McpWorkspaceAnnotations {
        let project = project_path.map(|p| {
            let name = p
                .parent()
                .and_then(|d| d.file_name())
                .or_else(|| p.file_stem())
                .and_then(|n| n.to_str())
                .unwrap_or("project")
                .to_string();
            gdk_api::McpWorkspaceProject {
                id: format!("cli-{}", name),
                name,
                path: p.display().to_string(),
                binaries: vec![binary_path.display().to_string()],
                active_binary: Some(binary_path.display().to_string()),
            }
        });
        gdk_api::McpWorkspaceAnnotations {
            user_renames: self
                .user_renames
                .iter()
                .map(|(&k, v)| (k, v.clone()))
                .collect(),
            comments: self.comments.iter().map(|(&k, v)| (k, v.clone())).collect(),
            signatures: self
                .signatures
                .iter()
                .map(|(&k, v)| (k, v.clone()))
                .collect(),
            bookmark_labels: self.bookmarks.iter().map(|b| b.name.clone()).collect(),
            project,
        }
    }

    /// Syncs a local rename or local type into `function_overrides[func_va]` and returns it.
    pub fn sync_function_override(&mut self, func_va: u64) -> FunctionDecompileOverrides {
        let entry = self.function_overrides.entry(func_va).or_default();
        entry.variable_renames.clear();
        for ((va, old_name), new_name) in &self.local_renames {
            if *va == func_va {
                entry
                    .variable_renames
                    .insert(old_name.clone(), new_name.clone());
            }
        }
        entry.variable_types.clear();
        for ((va, var_name), ty) in &self.local_types {
            if *va == func_va {
                entry.variable_types.insert(var_name.clone(), ty.clone());
            }
        }
        entry.clone()
    }
}

/// Loaded `.gdkp` project metadata + preserved raw JSON document.
#[derive(Clone, Debug)]
pub struct LoadedProject {
    pub project_path: PathBuf,
    pub name: String,
    pub binary_path: PathBuf,
    pub annotations: SessionAnnotations,
    pub raw_doc: Value,
    pub disk_sha256: String,
}

/// Normalizes a `.gdkp` path by canonicalizing its existing parent directory
/// (removing `..`, symlinks, and Windows verbatim prefixes) so concurrent saves
/// using different path spellings map to the exact same file and `.lock` path.
pub fn normalize_project_path(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };
    let resolved = if abs.exists() {
        fs::canonicalize(&abs).unwrap_or(abs)
    } else if let (Some(parent), Some(file_name)) = (abs.parent(), abs.file_name()) {
        if parent.exists() {
            fs::canonicalize(parent)
                .map(|cp| cp.join(file_name))
                .unwrap_or(abs)
        } else {
            abs
        }
    } else {
        abs
    };
    strip_windows_verbatim_prefix(resolved)
}

fn strip_windows_verbatim_prefix(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        let raw = path.to_string_lossy();
        if let Some(stripped) = raw.strip_prefix(r"\\?\")
            && !stripped.starts_with("UNC\\")
        {
            return PathBuf::from(stripped);
        }
    }
    path
}

/// Computes the SHA-256 hex digest of an existing file on disk, or `None` if absent.
pub fn file_sha256_if_exists(path: &Path) -> Result<Option<String>, CliError> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(sha256_hex(&bytes))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(CliError::runtime_failure(format!(
            "failed to read '{}' for conflict check: {e}",
            path.display()
        ))),
    }
}

/// Resolves a `.gdkp` file path from either an explicit `.gdkp` file or a project directory.
pub fn resolve_gdkp_path(path: &Path) -> Option<PathBuf> {
    if path.is_file()
        && path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("gdkp"))
    {
        return Some(path.to_path_buf());
    }
    if path.is_dir() {
        let candidate = path.join("project.gdkp");
        if candidate.is_file() {
            return Some(candidate);
        }
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_file()
                    && p.extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("gdkp"))
                {
                    return Some(p);
                }
            }
        }
    }
    None
}

/// Loads a JSON `.gdkp` project file and extracts its active binary and annotations.
pub fn load_gdkp_project(
    project_file: &Path,
    pointer_width_hint: u32,
) -> Result<LoadedProject, CliError> {
    let project_file = normalize_project_path(project_file);
    let bytes = fs::read(&project_file).map_err(|e| {
        CliError::not_found(format!(
            "failed to read project '{}': {e}",
            project_file.display()
        ))
    })?;
    let disk_sha256 = sha256_hex(&bytes);
    let trimmed = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&bytes);
    let doc: Value = serde_json::from_slice(trimmed).map_err(|e| {
        CliError::invalid_usage(format!(
            "invalid .gdkp project JSON '{}': {e}",
            project_file.display()
        ))
    })?;

    let name = doc
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| {
            project_file
                .parent()
                .and_then(|p| p.file_name())
                .or_else(|| project_file.file_stem())
                .and_then(|n| n.to_str())
                .unwrap_or("project")
                .to_string()
        });

    let binaries_arr = doc.get("binaries").and_then(Value::as_array);
    let active_binary_str = doc
        .get("active_binary")
        .and_then(Value::as_str)
        .or_else(|| doc.get("binary_path").and_then(Value::as_str))
        .or_else(|| {
            binaries_arr.and_then(|arr| {
                arr.first()
                    .and_then(|b| b.get("path").and_then(Value::as_str))
            })
        })
        .ok_or_else(|| {
            CliError::invalid_usage(format!(
                "project '{}' has no associated binary path",
                project_file.display()
            ))
        })?;

    let raw_bin_path = PathBuf::from(active_binary_str);
    let binary_path = if raw_bin_path.is_absolute() || raw_bin_path.is_file() {
        raw_bin_path
    } else if let Some(parent) = project_file.parent() {
        let joined = parent.join(&raw_bin_path);
        if joined.is_file() {
            joined
        } else {
            raw_bin_path
        }
    } else {
        raw_bin_path
    };

    // Select matching binary state entry inside `binaries[]` if present, otherwise fall back to top-level.
    let bin_entry = binaries_arr.and_then(|arr| {
        arr.iter()
            .find(|b| {
                b.get("path")
                    .and_then(Value::as_str)
                    .is_some_and(|p| p.eq_ignore_ascii_case(active_binary_str))
            })
            .or_else(|| arr.first())
    });

    let mut annotations = SessionAnnotations::default();
    let sources: Vec<&Value> = match bin_entry {
        Some(entry) => vec![&doc, entry],
        None => vec![&doc],
    };

    for src in sources {
        if let Some(map) = src.get("user_renames").and_then(Value::as_object) {
            for (k, v) in map {
                if let (Ok(addr), Some(n)) = (k.parse::<u64>(), v.as_str()) {
                    annotations.user_renames.insert(addr, n.to_string());
                }
            }
        }
        if let Some(map) = src.get("comments").and_then(Value::as_object) {
            for (k, v) in map {
                if let (Ok(addr), Some(t)) = (k.parse::<u64>(), v.as_str()) {
                    annotations.comments.insert(addr, t.to_string());
                }
            }
        }
        if let Some(map) = src.get("signatures").and_then(Value::as_object) {
            for (k, v) in map {
                if let (Ok(addr), Some(s)) = (k.parse::<u64>(), v.as_str()) {
                    annotations.signatures.insert(addr, s.to_string());
                }
            }
        }
        if let Some(arr) = src.get("local_renames").and_then(Value::as_array) {
            for item in arr {
                if let Some(tuple) = item.as_array()
                    && tuple.len() == 3
                    && let (Some(va), Some(old), Some(new)) =
                        (tuple[0].as_u64(), tuple[1].as_str(), tuple[2].as_str())
                {
                    annotations
                        .local_renames
                        .insert((va, old.to_string()), new.to_string());
                }
            }
        }
        if let Some(arr) = src.get("local_types").and_then(Value::as_array) {
            for item in arr {
                if let Some(tuple) = item.as_array()
                    && tuple.len() == 3
                    && let (Some(va), Some(var), Some(ty)) =
                        (tuple[0].as_u64(), tuple[1].as_str(), tuple[2].as_str())
                {
                    annotations
                        .local_types
                        .insert((va, var.to_string()), ty.to_string());
                }
            }
        }
        if let Some(map) = src.get("function_overrides").and_then(Value::as_object) {
            for (k, v) in map {
                if let (Ok(addr), Ok(ov)) = (
                    k.parse::<u64>(),
                    serde_json::from_value::<FunctionDecompileOverrides>(v.clone()),
                ) {
                    annotations.function_overrides.insert(addr, ov);
                }
            }
        }
        if let Some(arr) = src.get("bookmarks").and_then(Value::as_array)
            && !arr.is_empty()
        {
            annotations.bookmarks.clear();
            for item in arr {
                if let Ok(bm) = serde_json::from_value::<SessionBookmark>(item.clone()) {
                    annotations.bookmarks.push(bm);
                }
            }
        }
    }

    if let Some(arr) = doc.get("type_sources").and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str() {
                annotations.type_sources.push(s.to_string());
                annotations
                    .imported_structs
                    .extend(parse_c_types(s, pointer_width_hint));
            }
        }
    }

    // Reconcile local_renames / local_types into function_overrides.
    let mut override_vas: Vec<u64> = annotations
        .local_renames
        .keys()
        .chain(annotations.local_types.keys())
        .map(|(va, _)| *va)
        .collect();
    override_vas.sort_unstable();
    override_vas.dedup();
    for va in override_vas {
        annotations.sync_function_override(va);
    }

    Ok(LoadedProject {
        project_path: project_file,
        name,
        binary_path,
        annotations,
        raw_doc: doc,
        disk_sha256,
    })
}

/// Result returned after atomically persisting a `.gdkp` project file.
#[derive(Clone, Debug)]
pub struct SavedProjectResult {
    pub doc: Value,
    pub disk_sha256: String,
}

/// Atomically persists session annotations into a GDK Desktop-compatible `.gdkp` file.
pub fn save_gdkp_project(
    project_file: &Path,
    binary_path: &Path,
    annotations: &SessionAnnotations,
    existing_doc: Option<&Value>,
) -> Result<SavedProjectResult, CliError> {
    if let Some(parent) = project_file.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| {
            CliError::runtime_failure(format!(
                "failed to create project directory '{}': {e}",
                parent.display()
            ))
        })?;
    }
    let project_file = normalize_project_path(project_file);

    let now = now_unix_secs();
    let default_name = project_file
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.eq_ignore_ascii_case("project"))
        .or_else(|| {
            project_file
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|s| s.to_str())
        })
        .unwrap_or("project")
        .to_string();

    let mut root_obj = existing_doc
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_else(|| {
            let mut m = Map::new();
            m.insert("version".into(), json!(2));
            m.insert("name".into(), json!(default_name));
            m.insert("created_at".into(), json!(now));
            m
        });

    root_obj
        .entry("version".to_string())
        .or_insert_with(|| json!(2));
    root_obj
        .entry("name".to_string())
        .or_insert_with(|| json!(default_name));
    root_obj
        .entry("created_at".to_string())
        .or_insert_with(|| json!(now));
    root_obj.insert("updated_at".into(), json!(now));

    let bin_str = binary_path.display().to_string();
    root_obj.insert("binary_path".into(), json!(bin_str));
    root_obj.insert("active_binary".into(), json!(bin_str));

    let renames_json = u64_map_to_json(&annotations.user_renames);
    let comments_json = u64_map_to_json(&annotations.comments);
    let sigs_json = u64_map_to_json(&annotations.signatures);
    let local_renames_json: Value = annotations
        .local_renames
        .iter()
        .map(|((va, old), new)| json!([va, old, new]))
        .collect::<Vec<_>>()
        .into();
    let local_types_json: Value = annotations
        .local_types
        .iter()
        .map(|((va, var), ty)| json!([va, var, ty]))
        .collect::<Vec<_>>()
        .into();
    let func_overrides_json = {
        let mut m = Map::new();
        for (&va, ov) in &annotations.function_overrides {
            if let Ok(v) = serde_json::to_value(ov) {
                m.insert(va.to_string(), v);
            }
        }
        Value::Object(m)
    };
    let bookmarks_json = serde_json::to_value(&annotations.bookmarks)
        .map_err(|e| CliError::runtime_failure(format!("failed to serialize bookmarks: {e}")))?;
    let type_sources_json = serde_json::to_value(&annotations.type_sources)
        .map_err(|e| CliError::runtime_failure(format!("failed to serialize type sources: {e}")))?;

    // Update top-level compatibility fields.
    root_obj.insert("user_renames".into(), renames_json.clone());
    root_obj.insert("comments".into(), comments_json.clone());
    root_obj.insert("signatures".into(), sigs_json.clone());
    root_obj.insert("local_renames".into(), local_renames_json.clone());
    root_obj.insert("local_types".into(), local_types_json.clone());
    root_obj.insert("function_overrides".into(), func_overrides_json.clone());
    root_obj.insert("bookmarks".into(), bookmarks_json.clone());
    root_obj.insert("type_sources".into(), type_sources_json);

    // Update or append matching entry in `binaries[]`.
    let binaries_val = root_obj
        .entry("binaries".to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    if !binaries_val.is_array() {
        *binaries_val = Value::Array(Vec::new());
    }
    let binaries_arr = binaries_val.as_array_mut().unwrap();
    let existing_idx = binaries_arr.iter().position(|item| {
        item.get("path")
            .and_then(Value::as_str)
            .is_some_and(|p| p.eq_ignore_ascii_case(&bin_str))
    });
    let target_entry = if let Some(idx) = existing_idx {
        binaries_arr[idx].as_object_mut()
    } else {
        binaries_arr.push(json!({ "path": bin_str }));
        binaries_arr.last_mut().and_then(Value::as_object_mut)
    };
    if let Some(bin_obj) = target_entry {
        bin_obj.insert("path".into(), json!(bin_str));
        bin_obj.insert("user_renames".into(), renames_json);
        bin_obj.insert("comments".into(), comments_json);
        bin_obj.insert("signatures".into(), sigs_json);
        bin_obj.insert("local_renames".into(), local_renames_json);
        bin_obj.insert("local_types".into(), local_types_json);
        bin_obj.insert("function_overrides".into(), func_overrides_json);
        bin_obj.insert("bookmarks".into(), bookmarks_json);
    }

    let doc = Value::Object(root_obj);
    let serialized = serde_json::to_vec_pretty(&doc)
        .map_err(|e| CliError::runtime_failure(format!("failed to serialize project: {e}")))?;
    let disk_sha256 = sha256_hex(&serialized);

    // Atomic temp-file write + fsync + single-syscall atomic replace.
    let tmp_name = format!(
        ".{}.{}.tmp",
        project_file
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("project.gdkp"),
        uuid::Uuid::new_v4()
    );
    let tmp_path = project_file
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(tmp_name);
    {
        let mut tmp_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| {
                CliError::runtime_failure(format!(
                    "failed to create temporary project file '{}': {e}",
                    tmp_path.display()
                ))
            })?;
        tmp_file.write_all(&serialized).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            CliError::runtime_failure(format!(
                "failed to write temporary project file '{}': {e}",
                tmp_path.display()
            ))
        })?;
        let _ = tmp_file.sync_all();
    }

    if let Err(e) = atomic_replace_file(&tmp_path, &project_file) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::runtime_failure(format!(
            "failed to commit project file '{}': {e}",
            project_file.display()
        )));
    }

    Ok(SavedProjectResult { doc, disk_sha256 })
}

fn atomic_replace_file(src: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
        const MOVEFILE_WRITE_THROUGH: u32 = 0x8;

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn MoveFileExW(
                lp_existing_file_name: *const u16,
                lp_new_file_name: *const u16,
                dw_flags: u32,
            ) -> i32;
        }

        let src_w: Vec<u16> = src.as_os_str().encode_wide().chain(Some(0)).collect();
        let dst_w: Vec<u16> = dst.as_os_str().encode_wide().chain(Some(0)).collect();
        let ok = unsafe {
            MoveFileExW(
                src_w.as_ptr(),
                dst_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok != 0 {
            return Ok(());
        }
        Err(std::io::Error::last_os_error())
    }
    #[cfg(not(windows))]
    {
        fs::rename(src, dst)
    }
}

fn u64_map_to_json(map: &BTreeMap<u64, String>) -> Value {
    let mut obj = Map::new();
    for (&k, v) in map {
        obj.insert(k.to_string(), Value::String(v.clone()));
    }
    Value::Object(obj)
}

/// Metadata written into `<project>.gdkp.lock` while a writable session holds the project.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProjectLockInfo {
    pub pid: u32,
    pub session_id: String,
    pub acquired_at: u64,
    pub host: String,
}

/// RAII lockfile guard preventing concurrent writable opens of the same `.gdkp` project.
#[derive(Debug)]
pub struct ProjectLock {
    lock_path: PathBuf,
    pid: u32,
    session_id: String,
}

impl ProjectLock {
    pub fn lock_path_for(project_file: &Path) -> PathBuf {
        let norm = normalize_project_path(project_file);
        PathBuf::from(format!("{}.lock", norm.display()))
    }

    /// Acquires an exclusive advisory lockfile for `project_file`, failing with
    /// actionable remediation if another live process already holds it.
    pub fn acquire(project_file: &Path, session_id: &str) -> Result<Self, CliError> {
        if let Some(parent) = project_file.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = fs::create_dir_all(parent);
        }
        let lock_path = Self::lock_path_for(project_file);

        let pid = std::process::id();
        let info = ProjectLockInfo {
            pid,
            session_id: session_id.to_string(),
            acquired_at: now_unix_secs(),
            host: "gdk-cli".to_string(),
        };

        for attempt in 0..2 {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
            {
                Ok(mut f) => {
                    let body = serde_json::to_vec_pretty(&info).unwrap_or_default();
                    let _ = f.write_all(&body);
                    let _ = f.flush();
                    return Ok(Self {
                        lock_path,
                        pid,
                        session_id: session_id.to_string(),
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    if let Ok(raw) = fs::read_to_string(&lock_path)
                        && let Ok(existing) = serde_json::from_str::<ProjectLockInfo>(&raw)
                    {
                        if existing.pid == pid && existing.session_id == session_id {
                            return Ok(Self {
                                lock_path,
                                pid,
                                session_id: session_id.to_string(),
                            });
                        }
                        if is_pid_alive(existing.pid) {
                            return Err(CliError::invalid_usage(format!(
                                "project '{}' is already open for writing by {} (pid {}, session {})",
                                project_file.display(),
                                existing.host,
                                existing.pid,
                                existing.session_id
                            ))
                            .with_remediation(format!(
                                "Attach to session '{}' with `--session {}`, close the other writer, or pass `--read-only` to open a read-only session.",
                                existing.session_id, existing.session_id
                            )));
                        }
                        // Stale lock from a dead process — remove and retry once.
                        if attempt == 0 {
                            let _ = fs::remove_file(&lock_path);
                            continue;
                        }
                    } else if attempt == 0 {
                        // A brand-new empty/partial lock file may still be written by another
                        // concurrent creator; only treat unparseable lock files as stale once
                        // they are older than 5 seconds.
                        let is_old_corrupt = fs::metadata(&lock_path)
                            .and_then(|m| m.modified())
                            .and_then(|t| t.elapsed().map_err(std::io::Error::other))
                            .is_ok_and(|age| age >= std::time::Duration::from_secs(5));
                        if is_old_corrupt {
                            let _ = fs::remove_file(&lock_path);
                            continue;
                        }
                    }
                    return Err(CliError::invalid_usage(format!(
                        "project '{}' is currently locked ({})",
                        project_file.display(),
                        lock_path.display()
                    ))
                    .with_remediation(
                        "Close the process holding the project lock or pass `--read-only`.",
                    ));
                }
                Err(e) => {
                    return Err(CliError::runtime_failure(format!(
                        "failed to create project lock '{}': {e}",
                        lock_path.display()
                    )));
                }
            }
        }

        Err(CliError::runtime_failure(format!(
            "failed to acquire project lock '{}'",
            lock_path.display()
        )))
    }
}

impl Drop for ProjectLock {
    fn drop(&mut self) {
        if let Ok(raw) = fs::read_to_string(&self.lock_path)
            && let Ok(existing) = serde_json::from_str::<ProjectLockInfo>(&raw)
            && existing.pid == self.pid
            && existing.session_id == self.session_id
        {
            let _ = fs::remove_file(&self.lock_path);
        }
    }
}

/// Checks whether a process with `pid` is currently alive on the host OS.
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if pid == std::process::id() {
        return true;
    }
    #[cfg(target_os = "windows")]
    {
        type Handle = isize;
        const INVALID_HANDLE_VALUE: Handle = -1;
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        const STILL_ACTIVE: u32 = 259;

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn OpenProcess(
                dw_desired_access: u32,
                b_inherit_handle: i32,
                dw_process_id: u32,
            ) -> Handle;
            fn GetExitCodeProcess(h_process: Handle, lp_exit_code: *mut u32) -> i32;
            fn CloseHandle(h_object: Handle) -> i32;
        }

        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle == 0 || handle == INVALID_HANDLE_VALUE {
            return false;
        }
        let mut exit_code = 0u32;
        let ok = unsafe { GetExitCodeProcess(handle, &mut exit_code) };
        unsafe {
            let _ = CloseHandle(handle);
        }
        ok != 0 && exit_code == STILL_ACTIVE
    }
    #[cfg(unix)]
    {
        unsafe extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        let Ok(pid_i32) = i32::try_from(pid) else {
            return false;
        };
        let rc = unsafe { kill(pid_i32, 0) };
        if rc == 0 {
            return true;
        }
        // EPERM (1) means the process exists even though we cannot signal it.
        std::io::Error::last_os_error().raw_os_error() == Some(1)
    }
}

/// Best-effort C function signature parser extracting return type and parameter list.
pub fn parse_c_signature_parts(sig: &str) -> (Option<String>, Vec<ExternalFunctionParam>) {
    let trimmed = sig.trim().trim_end_matches(';').trim();
    let Some(open) = trimmed.find('(') else {
        return (None, Vec::new());
    };
    let Some(close) = trimmed.rfind(')') else {
        return (None, Vec::new());
    };
    if close < open {
        return (None, Vec::new());
    }
    let before = trimmed[..open].trim();
    let params_str = trimmed[open + 1..close].trim();

    // Extract return type by stripping the trailing function identifier (and calling conv).
    let ret = extract_return_type(before);

    let mut params = Vec::new();
    if !params_str.is_empty() && params_str != "void" {
        for (idx, raw_param) in params_str.split(',').enumerate() {
            let p = raw_param.trim();
            if p.is_empty() || p == "..." {
                continue;
            }
            if let Some((ty, name)) = split_c_decl(p) {
                params.push(ExternalFunctionParam { name, c_type: ty });
            } else {
                params.push(ExternalFunctionParam {
                    name: format!("arg{}", idx + 1),
                    c_type: p.to_string(),
                });
            }
        }
    }
    (ret, params)
}

fn extract_return_type(before_paren: &str) -> Option<String> {
    let tokens: Vec<&str> = before_paren.split_whitespace().collect();
    if tokens.len() < 2 {
        return None;
    }
    let mut parts = tokens[..tokens.len() - 1].to_vec();
    // Strip common calling conventions from return type tokens.
    parts.retain(|t| {
        !matches!(
            t.to_ascii_lowercase().as_str(),
            "__cdecl" | "__stdcall" | "__fastcall" | "__thiscall" | "__vectorcall" | "winapi"
        )
    });
    if parts.is_empty() {
        return None;
    }
    let mut ret = parts.join(" ");
    // Attach leading `*` from the function name token if written `void *foo`.
    let last = tokens[tokens.len() - 1];
    let stars = last.chars().take_while(|&c| c == '*').count();
    for _ in 0..stars {
        ret.push('*');
    }
    Some(ret)
}

fn split_c_decl(decl: &str) -> Option<(String, String)> {
    let clean = decl.trim().trim_end_matches(';').trim();
    if clean.is_empty() {
        return None;
    }
    // Strip optional array suffix from name: `char buf[32]` -> base=`char buf`, arr=`[32]`.
    let (base, _arr) = match clean.find('[') {
        Some(pos) => (clean[..pos].trim(), &clean[pos..]),
        None => (clean, ""),
    };
    let last_ident_start = base
        .char_indices()
        .rev()
        .find(|&(_, c)| !(c.is_ascii_alphanumeric() || c == '_'))
        .map(|(idx, ch)| idx + ch.len_utf8())
        .unwrap_or(0);
    let name = base[last_ident_start..].trim();
    let ty = base[..last_ident_start].trim();
    if name.is_empty() || ty.is_empty() {
        return None;
    }
    Some((ty.to_string(), name.to_string()))
}

fn next_char_index(s: &str, idx: usize) -> usize {
    s[idx..]
        .chars()
        .next()
        .map(|c| idx + c.len_utf8())
        .unwrap_or(s.len())
}

fn is_word_boundary_before(s: &str, idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    s[..idx]
        .chars()
        .next_back()
        .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'))
}

/// Parses C `struct` and `typedef struct` declarations into [`ExternalStructDef`] records
/// with naturally aligned field offsets and sizes.
pub fn parse_c_types(source: &str, pointer_width: u32) -> Vec<ExternalStructDef> {
    let stripped = strip_c_comments(source);
    let ptr_sz = pointer_width.clamp(4, 8);
    let mut known_sizes: HashMap<String, (u32, u32)> = HashMap::new();
    let mut structs = Vec::new();

    let mut i = 0usize;
    while i < stripped.len() {
        let rest = &stripped[i..];
        let at_boundary = is_word_boundary_before(&stripped, i);
        let is_typedef = at_boundary
            && rest.starts_with("typedef")
            && rest
                .as_bytes()
                .get(7)
                .is_some_and(|b| b.is_ascii_whitespace());
        let is_struct = at_boundary
            && rest.starts_with("struct")
            && rest
                .as_bytes()
                .get(6)
                .is_some_and(|b| b.is_ascii_whitespace() || *b == b'{');

        if !is_typedef && !is_struct {
            i = next_char_index(&stripped, i);
            continue;
        }

        let start = i;
        // Find matching `{ ... }` block if this is a struct definition.
        let Some(brace_rel) = rest.find('{') else {
            i = next_char_index(&stripped, i);
            continue;
        };
        let raw_header = &rest[..brace_rel];
        let header = raw_header.trim();
        if !header.contains("struct") {
            i = next_char_index(&stripped, i);
            continue;
        }
        // Make sure there isn't a `;` before `{` (which would be a forward declaration).
        if let Some(semi_in_header) = raw_header.find(';') {
            i = start + semi_in_header + 1;
            continue;
        }

        let open_brace = start + brace_rel;
        let Some(close_brace) = find_matching_brace(&stripped, open_brace) else {
            break;
        };
        let body = &stripped[open_brace + 1..close_brace];
        let after_brace = &stripped[close_brace + 1..];
        let Some(semi_rel) = after_brace.find(';') else {
            i = close_brace + 1;
            continue;
        };
        let tail = after_brace[..semi_rel].trim();

        // Determine struct name: typedef alias takes priority, else tag name after `struct`.
        let tag_name = header
            .split_whitespace()
            .skip_while(|&t| t != "struct")
            .nth(1)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let alias_name = if is_typedef {
            tail.split(',')
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.starts_with('*'))
        } else {
            None
        };
        let struct_name = alias_name.or(tag_name).map(ToString::to_string);

        if let Some(name) = struct_name {
            let mut fields = Vec::new();
            let mut offset = 0u32;
            let mut max_align = 1u32;

            for stmt in body.split(';') {
                let s = stmt.trim();
                if s.is_empty() {
                    continue;
                }
                if let Some((field_type, field_name, array_len)) = parse_struct_field(s) {
                    let (elem_size, align) =
                        estimate_c_type_layout(&field_type, ptr_sz, &known_sizes);
                    let total_size = elem_size.saturating_mul(array_len);
                    let align = align.max(1);
                    max_align = max_align.max(align);
                    offset = align_up(offset, align);
                    let full_c_type = if array_len > 1 {
                        format!("{field_type}[{array_len}]")
                    } else {
                        field_type.clone()
                    };
                    fields.push(ExternalStructField {
                        name: field_name,
                        offset,
                        size: total_size,
                        data_type: full_c_type.clone(),
                        pointer_width: field_type.contains('*').then_some(ptr_sz),
                        referenced_class_name: None,
                        c_type: Some(full_c_type),
                    });
                    offset = offset.saturating_add(total_size);
                }
            }

            let total_size = align_up(offset, max_align).max(1);
            known_sizes.insert(name.clone(), (total_size, max_align));
            if let Some(tag) = tag_name
                && tag != name
            {
                known_sizes.insert(tag.to_string(), (total_size, max_align));
            }
            structs.push(ExternalStructDef {
                name,
                namespace: None,
                size: total_size,
                fields,
            });
        }

        i = close_brace + 1 + semi_rel + 1;
    }

    structs
}

fn strip_c_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if i + 1 < chars.len() && chars[i] == '/' && chars[i + 1] == '/' {
            i += 2;
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
        } else if i + 1 < chars.len() && chars[i] == '/' && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i = (i + 2).min(chars.len());
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

fn find_matching_brace(src: &str, open_idx: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (rel, ch) in src[open_idx..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(open_idx + rel);
                }
            }
            _ => {}
        }
    }
    None
}

fn parse_struct_field(stmt: &str) -> Option<(String, String, u32)> {
    let clean = stmt.trim();
    let (base, array_len) = if let Some(lbracket) = clean.find('[') {
        let rbracket = clean[lbracket + 1..].find(']')?;
        let count_str = clean[lbracket + 1..lbracket + 1 + rbracket].trim();
        let count = if let Some(hex) = count_str
            .strip_prefix("0x")
            .or_else(|| count_str.strip_prefix("0X"))
        {
            u32::from_str_radix(hex, 16).unwrap_or(1)
        } else {
            count_str.parse::<u32>().unwrap_or(1)
        }
        .max(1);
        (clean[..lbracket].trim(), count)
    } else {
        (clean, 1)
    };
    let (ty, name) = split_c_decl(base)?;
    Some((ty, name, array_len))
}

fn estimate_c_type_layout(
    raw_type: &str,
    ptr_sz: u32,
    known: &HashMap<String, (u32, u32)>,
) -> (u32, u32) {
    let trimmed = raw_type.trim();
    if trimmed.contains('*') {
        return (ptr_sz, ptr_sz);
    }
    let norm = trimmed
        .replace("const ", "")
        .replace("volatile ", "")
        .replace("struct ", "")
        .trim()
        .to_string();
    if let Some(&(sz, align)) = known.get(&norm) {
        return (sz, align);
    }
    match norm.as_str() {
        "char" | "signed char" | "unsigned char" | "int8_t" | "uint8_t" | "bool" | "_Bool"
        | "BYTE" | "BOOLEAN" | "u8" | "i8" => (1, 1),
        "short" | "short int" | "unsigned short" | "int16_t" | "uint16_t" | "WORD" | "wchar_t"
        | "WCHAR" | "u16" | "i16" => (2, 2),
        "int" | "signed" | "unsigned" | "unsigned int" | "long" | "unsigned long" | "int32_t"
        | "uint32_t" | "float" | "DWORD" | "BOOL" | "ULONG" | "LONG" | "UINT" | "u32" | "i32" => {
            (4, 4)
        }
        "long long" | "unsigned long long" | "int64_t" | "uint64_t" | "double" | "QWORD"
        | "ULONGLONG" | "LONGLONG" | "u64" | "i64" => (8, 8),
        "size_t" | "ssize_t" | "uintptr_t" | "intptr_t" | "ptrdiff_t" | "HANDLE" | "PVOID"
        | "LPVOID" | "LPCSTR" | "LPSTR" | "LPCWSTR" | "LPWSTR" | "HMODULE" | "HWND" => {
            (ptr_sz, ptr_sz)
        }
        _ => (ptr_sz, ptr_sz),
    }
}

const fn align_up(offset: u32, align: u32) -> u32 {
    if align <= 1 {
        return offset;
    }
    let rem = offset % align;
    if rem == 0 {
        offset
    } else {
        offset.saturating_add(align - rem)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_c_structs_with_alignment_and_arrays() {
        let header = r#"
            // Sample C header
            typedef struct ExampleHeader {
                uint8_t magic;
                uint32_t version;
                void *ctx;
                char name[16];
            } ExampleHeader;

            struct Wrapper {
                ExampleHeader hdr;
                uint64_t flags;
            };
        "#;
        let defs = parse_c_types(header, 8);
        assert_eq!(defs.len(), 2);

        let hdr = &defs[0];
        assert_eq!(hdr.name, "ExampleHeader");
        assert_eq!(hdr.fields.len(), 4);
        assert_eq!(hdr.fields[0].offset, 0);
        assert_eq!(hdr.fields[1].offset, 4);
        assert_eq!(hdr.fields[2].offset, 8);
        assert_eq!(hdr.fields[3].offset, 16);
        assert_eq!(hdr.fields[3].size, 16);
        assert_eq!(hdr.size, 32);

        let wrapper = &defs[1];
        assert_eq!(wrapper.name, "Wrapper");
        assert_eq!(wrapper.fields[0].offset, 0);
        assert_eq!(wrapper.fields[0].size, 32);
        assert_eq!(wrapper.fields[1].offset, 32);
        assert_eq!(wrapper.size, 40);
    }

    #[test]
    fn project_save_load_preserves_unknown_fields_and_roundtrips_annotations() {
        let dir = tempfile::tempdir().unwrap();
        let proj = dir.path().join("project.gdkp");
        let bin = dir.path().join("example.exe");
        fs::write(&bin, b"MZ").unwrap();

        let existing = json!({
            "version": 2,
            "name": "Example Project",
            "custom_desktop_field": "preserve-me"
        });

        let mut ann = SessionAnnotations::default();
        ann.user_renames.insert(0x140001000, "example_init".into());
        ann.comments.insert(0x140001000, "entry helper".into());
        ann.signatures
            .insert(0x140001000, "int example_init(void *ctx)".into());
        ann.local_renames
            .insert((0x140001000, "var_1".into()), "ctx".into());
        ann.local_types
            .insert((0x140001000, "ctx".into()), "ExampleHeader*".into());
        ann.bookmarks.push(SessionBookmark {
            address: 0x140001000,
            func_address: Some(0x140001000),
            name: "init_mark".into(),
            location: "example_init".into(),
            view_mode: "disasm".into(),
            presentation: "listing".into(),
            line_idx: None,
        });
        ann.type_sources
            .push("struct ExampleHeader { uint32_t x; };".into());

        let saved = save_gdkp_project(&proj, &bin, &ann, Some(&existing)).unwrap();
        assert_eq!(saved.doc["custom_desktop_field"], "preserve-me");

        let loaded = load_gdkp_project(&proj, 8).unwrap();
        assert_eq!(loaded.name, "Example Project");
        assert_eq!(
            loaded
                .annotations
                .user_renames
                .get(&0x140001000)
                .map(String::as_str),
            Some("example_init")
        );
        assert_eq!(
            loaded
                .annotations
                .comments
                .get(&0x140001000)
                .map(String::as_str),
            Some("entry helper")
        );
        assert_eq!(
            loaded
                .annotations
                .signatures
                .get(&0x140001000)
                .map(String::as_str),
            Some("int example_init(void *ctx)")
        );
        assert_eq!(loaded.annotations.bookmarks.len(), 1);
        assert_eq!(loaded.annotations.imported_structs.len(), 1);
    }

    #[test]
    fn project_lock_detects_active_holder_and_cleans_stale_lock() {
        let dir = tempfile::tempdir().unwrap();
        let proj = dir.path().join("project.gdkp");
        fs::write(&proj, "{}").unwrap();

        let lock1 = ProjectLock::acquire(&proj, "s-1").unwrap();
        // Same process with a different session_id sees an active lock conflict.
        let conflict = ProjectLock::acquire(&proj, "s-2");
        assert!(conflict.is_err());
        drop(lock1);

        // Lock released cleanly after Drop.
        let lock2 = ProjectLock::acquire(&proj, "s-2").unwrap();
        drop(lock2);

        // Stale lock with nonexistent PID is recovered automatically.
        let stale = ProjectLockInfo {
            pid: 999_999_999,
            session_id: "dead-session".into(),
            acquired_at: 1,
            host: "gdk-cli".into(),
        };
        fs::write(
            ProjectLock::lock_path_for(&proj),
            serde_json::to_vec(&stale).unwrap(),
        )
        .unwrap();
        let recovered = ProjectLock::acquire(&proj, "s-3").unwrap();
        drop(recovered);
    }
}
