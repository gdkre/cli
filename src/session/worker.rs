//! Isolated per-session worker process hosting one live `gdk-engine` `Image`,
//! in-memory edits, plugin host, and in-process MCP tool router.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::thread;
use std::time::{Duration, Instant};

use gdk_api::{
    ApplySymbolsOptions, Capability, CommentPlacement, Engine, Image, McpServer, McpSettings,
    PluginContext, PluginManager,
};
use gdk_install::DebugPermissions;
use gdk_install::settings::{
    load_disabled_plugins_from_map, load_settings_map, resolve_settings_file,
};
use serde_json::{Value, json};

use crate::RuntimeContext;
use crate::cli::{AnalysisMode, DecompileTier, SymbolKindFilter, XrefDirFilter};
use crate::commands::dissect::{
    arch_label, build_decompile_payload, build_disasm_payload, build_functions_payload,
    build_info_payload, build_sections_payload, build_strings_payload, build_symbols_payload,
    build_xrefs_payload, format_va, load_active_engine, options_for_mode, parse_address_literal,
};
use crate::output::CliError;
use crate::schema::{
    BookmarkItem, BookmarksPayload, CallToolPayload, EditResultPayload, ImportTypesPayload,
    PluginCliMetadata, SessionPluginDescriptor, ToolCliMetadata, ToolDescriptorPayload,
    ToolsListPayload,
};
use crate::session::debugger::HeadlessDebuggerHost;
use crate::session::project_io::{
    ProjectLock, SessionAnnotations, SessionBookmark, file_sha256_if_exists, is_pid_alive,
    load_gdkp_project, normalize_project_path, parse_c_types, resolve_gdkp_path, save_gdkp_project,
};
use crate::session::protocol::{
    DebugRequest, RpcError, SessionSavePayload, WorkerOpenSummary, WorkerReadyHandshake,
    WorkerRequest, WorkerRequestEnvelope, WorkerResponse, read_json_line, write_json_line,
};

/// Startup configuration passed from the daemon to a spawned worker process.
#[derive(Clone, Debug)]
pub struct WorkerStartArgs {
    pub session_id: String,
    pub target: PathBuf,
    pub mode: AnalysisMode,
    pub threads: Option<u32>,
    pub pdb: Option<PathBuf>,
    pub read_only: bool,
    pub debug_permissions: DebugPermissions,
    pub parent_pid: Option<u32>,
}

struct WorkerState {
    session_id: String,
    binary_path: PathBuf,
    binary_sha256: Option<String>,
    data_directory: PathBuf,
    project_path: Option<PathBuf>,
    project_doc: Option<Value>,
    project_disk_sha256: Option<String>,
    project_lock: Option<ProjectLock>,
    engine_version: String,
    read_only: bool,
    debug_permissions: DebugPermissions,
    dirty: bool,
    edit_count: usize,
    image_base: u64,
    pointer_width: u32,
    annotations: SessionAnnotations,
    image: Image,
    mcp_server: Option<McpServer>,
    plugins: Option<PluginManager>,
    loaded_plugins: Vec<SessionPluginDescriptor>,
    tool_cli_overrides: HashMap<(String, String), ToolCliMetadata>,
    debugger: HeadlessDebuggerHost,
}

impl WorkerState {
    fn sync_engine_overlays(&mut self) {
        let batch = self
            .annotations
            .to_external_symbol_batch(self.image_base, self.pointer_width);
        let opts = ApplySymbolsOptions {
            binary_path: Some(self.binary_path.display().to_string()),
            ..ApplySymbolsOptions::default()
        };
        let _ = self.image.apply_external_symbols(&batch, &opts);

        for (&va, ov) in &self.annotations.function_overrides {
            let _ = self.image.set_function_overrides(va, ov);
        }

        if let Some(mcp) = &self.mcp_server {
            let mcp_ann = self
                .annotations
                .to_mcp_annotations(self.project_path.as_deref(), &self.binary_path);
            let _ = mcp.set_workspace(Some(&self.image), &mcp_ann);
        }
    }

    fn require_writable(&self, action: &str) -> Result<(), CliError> {
        if self.read_only {
            return Err(CliError::invalid_usage(format!(
                "cannot {action}: session '{}' is open in read-only mode",
                self.session_id
            ))
            .with_remediation(
                "Re-open without `--read-only` to mutate session state, or use `gdk save --out <new.gdkp>` to save a copy.",
            ));
        }
        Ok(())
    }

    fn resolve_target_va(&self, target: &str) -> Result<u64, CliError> {
        resolve_target_va_in_image(&self.image, &self.annotations, target)
    }

    fn resolve_target_list(
        &self,
        target: &str,
        limit: usize,
    ) -> Result<Vec<(u64, Option<String>)>, CliError> {
        let trimmed = target.trim();
        if trimmed.is_empty() {
            return Err(CliError::invalid_usage(
                "target address or symbol cannot be empty",
            ));
        }
        if trimmed.eq_ignore_ascii_case("all") {
            let slab = self
                .image
                .functions_slab()
                .map_err(CliError::from_api_error)?;
            let cap = if limit == 0 { usize::MAX } else { limit };
            let items: Vec<(u64, Option<String>)> = slab
                .iter()
                .filter(|f| !f.is_import() && !f.is_thunk() && f.size > 0)
                .take(cap)
                .map(|f| {
                    let name = self
                        .annotations
                        .user_renames
                        .get(&f.address)
                        .cloned()
                        .unwrap_or_else(|| f.name.to_string());
                    (f.address, Some(name))
                })
                .collect();
            if items.is_empty() {
                return Err(CliError::not_found(
                    "no non-thunk functions found in binary",
                ));
            }
            return Ok(items);
        }

        if trimmed.contains(',') {
            let mut out = Vec::new();
            for part in trimmed.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let va = self.resolve_target_va(part)?;
                out.push((va, self.annotations.user_renames.get(&va).cloned()));
            }
            if out.is_empty() {
                return Err(CliError::invalid_usage(
                    "target address or symbol cannot be empty",
                ));
            }
            return Ok(out);
        }

        let va = self.resolve_target_va(trimmed)?;
        Ok(vec![(va, self.annotations.user_renames.get(&va).cloned())])
    }

    fn effective_name_for_va(&self, va: u64) -> String {
        if let Some(name) = self.annotations.user_renames.get(&va) {
            return name.clone();
        }
        if let Ok(slab) = self.image.functions_slab() {
            for f in slab.iter() {
                if f.address == va {
                    return f.name.to_string();
                }
            }
        }
        format!("sub_{va:x}")
    }

    fn handle_request(&mut self, req: WorkerRequest) -> Result<Value, CliError> {
        match req {
            WorkerRequest::Ping => Ok(json!({
                "ok": true,
                "session_id": self.session_id,
                "debug_policy": self.debug_permissions.policy.as_str(),
                "debug_allow_launch": self.debug_permissions.allow_launch,
                "debug_allow_attach": self.debug_permissions.allow_attach,
            })),
            WorkerRequest::Info => {
                let payload =
                    build_info_payload(&self.binary_path, &self.engine_version, &self.image)?;
                to_json_value(&payload)
            }
            WorkerRequest::Sections => {
                let payload = build_sections_payload(&self.binary_path, &self.image)?;
                to_json_value(&payload)
            }
            WorkerRequest::Functions {
                filter,
                offset,
                limit,
            } => {
                let payload = build_functions_payload(
                    &self.binary_path,
                    &self.image,
                    Some(&self.annotations.user_renames),
                    filter.as_deref(),
                    offset,
                    limit,
                )?;
                to_json_value(&payload)
            }
            WorkerRequest::Symbols {
                kind,
                filter,
                limit,
            } => {
                let kind_enum = match kind.to_ascii_lowercase().as_str() {
                    "import" => SymbolKindFilter::Import,
                    "export" => SymbolKindFilter::Export,
                    _ => SymbolKindFilter::All,
                };
                let payload = build_symbols_payload(
                    &self.binary_path,
                    &self.image,
                    kind_enum,
                    filter.as_deref(),
                    limit,
                )?;
                to_json_value(&payload)
            }
            WorkerRequest::Strings {
                filter,
                min_len,
                limit,
            } => {
                let payload = build_strings_payload(
                    &self.binary_path,
                    &self.image,
                    filter.as_deref(),
                    min_len,
                    limit,
                )?;
                to_json_value(&payload)
            }
            WorkerRequest::Disasm { target, count } => {
                let va = self.resolve_target_va(&target)?;
                let payload = build_disasm_payload(
                    &self.binary_path,
                    &self.engine_version,
                    &self.image,
                    va,
                    count,
                )?;
                to_json_value(&payload)
            }
            WorkerRequest::Decompile {
                command_id: _,
                target,
                tiers,
                beautify,
                raw,
                limit,
            } => {
                let parsed_tiers: Vec<DecompileTier> =
                    tiers.iter().filter_map(|s| parse_tier_str(s)).collect();
                let targets = self.resolve_target_list(&target, limit)?;
                let payload = build_decompile_payload(
                    &self.binary_path,
                    &self.engine_version,
                    &self.image,
                    &targets,
                    &parsed_tiers,
                    beautify,
                    raw,
                )?;
                to_json_value(&payload)
            }
            WorkerRequest::Xrefs {
                target,
                direction,
                limit,
            } => {
                let va = self.resolve_target_va(&target)?;
                let dir = match direction.to_ascii_lowercase().as_str() {
                    "to" => XrefDirFilter::To,
                    "from" => XrefDirFilter::From,
                    _ => XrefDirFilter::Both,
                };
                let payload = build_xrefs_payload(&self.binary_path, &self.image, va, dir, limit)?;
                to_json_value(&payload)
            }
            WorkerRequest::Rename {
                target,
                new_name,
                local_var,
            } => {
                self.require_writable("rename symbol")?;
                let clean_name = new_name.trim();
                if clean_name.is_empty() || clean_name.contains('\0') {
                    return Err(CliError::invalid_usage(
                        "new name cannot be empty or contain NUL bytes",
                    ));
                }
                let va = self.resolve_target_va(&target)?;
                let detail = if let Some(var) = local_var
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    self.annotations
                        .local_renames
                        .insert((va, var.to_string()), clean_name.to_string());
                    let ov = self.annotations.sync_function_override(va);
                    let _ = self.image.set_function_overrides(va, &ov);
                    format!("renamed local '{var}' -> '{clean_name}'")
                } else {
                    self.annotations
                        .user_renames
                        .insert(va, clean_name.to_string());
                    self.sync_engine_overlays();
                    format!("renamed symbol at {} -> '{clean_name}'", format_va(va))
                };
                self.dirty = true;
                self.edit_count += 1;
                to_json_value(&EditResultPayload {
                    session_id: self.session_id.clone(),
                    action: "rename".to_string(),
                    address: format_va(va),
                    value: clean_name.to_string(),
                    detail,
                    dirty: self.dirty,
                })
            }
            WorkerRequest::Comment {
                target,
                text,
                placement,
            } => {
                self.require_writable("set comment")?;
                let va = self.resolve_target_va(&target)?;
                let place = match placement.to_ascii_lowercase().as_str() {
                    "inline" => CommentPlacement::Inline,
                    "below" => CommentPlacement::Below,
                    _ => CommentPlacement::Above,
                };
                if text.trim().is_empty() {
                    self.annotations.comments.remove(&va);
                    self.annotations.comment_placements.remove(&va);
                } else {
                    self.annotations.comments.insert(va, text.clone());
                    self.annotations.comment_placements.insert(va, place);
                }
                self.sync_engine_overlays();
                self.dirty = true;
                self.edit_count += 1;
                to_json_value(&EditResultPayload {
                    session_id: self.session_id.clone(),
                    action: "comment".to_string(),
                    address: format_va(va),
                    value: text,
                    detail: format!("set {} comment at {}", place.as_str(), format_va(va)),
                    dirty: self.dirty,
                })
            }
            WorkerRequest::Sig { target, signature } => {
                self.require_writable("set function signature")?;
                let clean_sig = signature.trim();
                if clean_sig.is_empty() || clean_sig.contains('\0') {
                    return Err(CliError::invalid_usage(
                        "signature cannot be empty or contain NUL bytes",
                    ));
                }
                let va = self.resolve_target_va(&target)?;
                self.annotations
                    .signatures
                    .insert(va, clean_sig.to_string());
                self.sync_engine_overlays();
                self.dirty = true;
                self.edit_count += 1;
                to_json_value(&EditResultPayload {
                    session_id: self.session_id.clone(),
                    action: "sig".to_string(),
                    address: format_va(va),
                    value: clean_sig.to_string(),
                    detail: format!("set signature at {}", format_va(va)),
                    dirty: self.dirty,
                })
            }
            WorkerRequest::SetType {
                target,
                var,
                c_type,
            } => {
                self.require_writable("set variable type")?;
                let clean_var = var.trim();
                let clean_ty = c_type.trim();
                if clean_var.is_empty()
                    || clean_ty.is_empty()
                    || clean_var.contains('\0')
                    || clean_ty.contains('\0')
                {
                    return Err(CliError::invalid_usage(
                        "variable name and type cannot be empty or contain NUL bytes",
                    ));
                }
                let va = self.resolve_target_va(&target)?;
                self.annotations
                    .local_types
                    .insert((va, clean_var.to_string()), clean_ty.to_string());
                let ov = self.annotations.sync_function_override(va);
                let _ = self.image.set_function_overrides(va, &ov);
                self.dirty = true;
                self.edit_count += 1;
                to_json_value(&EditResultPayload {
                    session_id: self.session_id.clone(),
                    action: "type".to_string(),
                    address: format_va(va),
                    value: format!("{clean_var}: {clean_ty}"),
                    detail: format!(
                        "set type of '{clean_var}' to '{clean_ty}' in {}",
                        format_va(va)
                    ),
                    dirty: self.dirty,
                })
            }
            WorkerRequest::BookmarkAdd { target, label } => {
                self.require_writable("add bookmark")?;
                let clean_label = label.trim();
                if clean_label.is_empty() {
                    return Err(CliError::invalid_usage("bookmark label cannot be empty"));
                }
                let va = self.resolve_target_va(&target)?;
                let location = self.effective_name_for_va(va);
                self.annotations
                    .bookmarks
                    .retain(|b| !(b.address == va && b.name.eq_ignore_ascii_case(clean_label)));
                self.annotations.bookmarks.push(SessionBookmark {
                    address: va,
                    func_address: Some(va),
                    name: clean_label.to_string(),
                    location,
                    view_mode: "disasm".to_string(),
                    presentation: "listing".to_string(),
                    line_idx: None,
                });
                self.sync_engine_overlays();
                self.dirty = true;
                self.edit_count += 1;
                let payload = BookmarksPayload {
                    session_id: self.session_id.clone(),
                    bookmarks: self
                        .annotations
                        .bookmarks
                        .iter()
                        .map(|b| BookmarkItem {
                            address: format_va(b.address),
                            label: b.name.clone(),
                            location: b.location.clone(),
                        })
                        .collect(),
                    dirty: self.dirty,
                };
                to_json_value(&payload)
            }
            WorkerRequest::BookmarkList => {
                let payload = BookmarksPayload {
                    session_id: self.session_id.clone(),
                    bookmarks: self
                        .annotations
                        .bookmarks
                        .iter()
                        .map(|b| BookmarkItem {
                            address: format_va(b.address),
                            label: b.name.clone(),
                            location: b.location.clone(),
                        })
                        .collect(),
                    dirty: self.dirty,
                };
                to_json_value(&payload)
            }
            WorkerRequest::BookmarkRemove { target } => {
                self.require_writable("remove bookmark")?;
                let trimmed = target.trim();
                let addr_match =
                    parse_address_literal(trimmed).or_else(|| self.resolve_target_va(trimmed).ok());
                let before = self.annotations.bookmarks.len();
                self.annotations.bookmarks.retain(|b| {
                    let matches_label = b.name.eq_ignore_ascii_case(trimmed);
                    let matches_addr = addr_match.is_some_and(|va| b.address == va);
                    !(matches_label || matches_addr)
                });
                let removed = before.saturating_sub(self.annotations.bookmarks.len());
                if removed == 0 {
                    return Err(CliError::not_found(format!(
                        "no bookmark matching '{trimmed}'"
                    )));
                }
                self.sync_engine_overlays();
                self.dirty = true;
                self.edit_count += 1;
                let payload = BookmarksPayload {
                    session_id: self.session_id.clone(),
                    bookmarks: self
                        .annotations
                        .bookmarks
                        .iter()
                        .map(|b| BookmarkItem {
                            address: format_va(b.address),
                            label: b.name.clone(),
                            location: b.location.clone(),
                        })
                        .collect(),
                    dirty: self.dirty,
                };
                to_json_value(&payload)
            }
            WorkerRequest::ImportTypes { source, is_file } => {
                self.require_writable("import types")?;
                let text = if is_file {
                    fs::read_to_string(&source).map_err(|e| {
                        CliError::not_found(format!("failed to read header file '{source}': {e}"))
                    })?
                } else {
                    source.clone()
                };
                if text.trim().is_empty() {
                    return Err(CliError::invalid_usage("type definition source is empty"));
                }
                let parsed = parse_c_types(&text, self.pointer_width);
                let struct_names: Vec<String> = parsed.iter().map(|s| s.name.clone()).collect();
                for def in parsed {
                    self.annotations
                        .imported_structs
                        .retain(|existing| existing.name != def.name);
                    self.annotations.imported_structs.push(def);
                }
                if !self.annotations.type_sources.contains(&text) {
                    self.annotations.type_sources.push(text);
                }
                self.sync_engine_overlays();
                self.dirty = true;
                self.edit_count += 1;
                let payload = ImportTypesPayload {
                    session_id: self.session_id.clone(),
                    imported_structs: struct_names.len(),
                    struct_names,
                    total_type_sources: self.annotations.type_sources.len(),
                    dirty: self.dirty,
                };
                to_json_value(&payload)
            }
            WorkerRequest::ListTools => {
                let mut tools = Vec::new();
                if let Some(mcp) = &self.mcp_server
                    && let Ok(specs) = mcp.tools()
                {
                    for spec in specs {
                        let cli = self
                            .tool_cli_overrides
                            .get(&(spec.source.clone(), spec.name.clone()))
                            .cloned();
                        tools.push(ToolDescriptorPayload {
                            name: spec.name,
                            description: spec.description,
                            category: spec.category_id,
                            source: spec.source,
                            is_write: spec.is_write,
                            input_schema: spec.input_schema,
                            cli,
                        });
                    }
                }
                let payload = ToolsListPayload {
                    session_id: self.session_id.clone(),
                    tools,
                    plugins: self.loaded_plugins.clone(),
                };
                to_json_value(&payload)
            }
            WorkerRequest::CallTool { tool, args } => {
                let trimmed = tool.trim();
                if trimmed.is_empty() {
                    return Err(CliError::invalid_usage("tool name cannot be empty"));
                }
                let args = match args {
                    Value::Null => json!({}),
                    v @ Value::Object(_) => v,
                    _ => {
                        return Err(CliError::invalid_usage(
                            "tool arguments must be a JSON object",
                        ));
                    }
                };

                // Support both `tool_name` and `plugin_id:tool_name` addressing.
                let (plugin_hint, tool_name) = match trimmed.split_once(':') {
                    Some((p, t)) if !p.trim().is_empty() && !t.trim().is_empty() => {
                        (Some(p.trim()), t.trim())
                    }
                    _ => (None, trimmed),
                };

                let started = Instant::now();
                let (source, is_write, result) = if let Some(plugin_id) = plugin_hint {
                    if let Some(handle) = self
                        .plugins
                        .as_mut()
                        .and_then(|mgr| mgr.get(plugin_id).ok())
                    {
                        let funcs = handle.functions();
                        let matched_fn = funcs.iter().find(|f| f.name == tool_name);
                        if !funcs.is_empty() && matched_fn.is_none() {
                            return Err(CliError::not_found(format!(
                                "tool '{tool_name}' not found on plugin '{plugin_id}'"
                            ))
                            .with_remediation(
                                "Run `gdk p --list --json` to inspect available plugin methods.",
                            ));
                        }
                        let is_w = matched_fn.is_some_and(|f| {
                            f.is_write
                                || f.capabilities.iter().any(|cap| {
                                    matches!(
                                        cap,
                                        Capability::AnalysisWrite | Capability::ProjectWrite
                                    )
                                })
                        });
                        if is_w {
                            self.require_writable(&format!("invoke write tool '{trimmed}'"))?;
                        }
                        let plugin_ctx = PluginContext {
                            binary_id: self.binary_sha256.clone(),
                            binary_name: Some(self.binary_path.display().to_string()),
                            project_id: self
                                .project_path
                                .as_ref()
                                .and_then(|p| p.file_stem())
                                .and_then(|s| s.to_str())
                                .map(ToString::to_string),
                            project_path: self
                                .project_path
                                .as_ref()
                                .map(|p| p.display().to_string()),
                            data_directory: Some(self.data_directory.display().to_string()),
                        };
                        let res = handle
                            .call_with_context(&plugin_ctx, tool_name, args)
                            .map_err(CliError::from_api_error)?;
                        (plugin_id.to_string(), is_w, res)
                    } else if let Some(mcp) = &self.mcp_server {
                        let specs = mcp.tools().map_err(CliError::from_api_error)?;
                        let Some(spec) = specs.into_iter().find(|s| {
                            s.name == tool_name && s.source.eq_ignore_ascii_case(plugin_id)
                        }) else {
                            return Err(CliError::not_found(format!(
                                "plugin tool '{trimmed}' is not loaded in this session"
                            ))
                            .with_remediation(
                                "Run `gdk p --list --json` or `gdk plugins list --json` to verify active plugins.",
                            ));
                        };
                        if spec.is_write {
                            self.require_writable(&format!("invoke write tool '{trimmed}'"))?;
                        }
                        let res = mcp
                            .call_tool(&spec.name, args)
                            .map_err(CliError::from_api_error)?;
                        (spec.source, spec.is_write, res)
                    } else {
                        return Err(CliError::runtime_failure(
                            "plugin manager is unavailable in this worker",
                        ));
                    }
                } else if let Some(mcp) = &self.mcp_server {
                    let specs = mcp.tools().map_err(CliError::from_api_error)?;
                    let Some(spec) = specs.into_iter().find(|s| s.name == tool_name) else {
                        return Err(CliError::not_found(format!(
                            "tool '{tool_name}' not found in session '{}'",
                            self.session_id
                        ))
                        .with_remediation(
                            "Run `gdk call --list --json` to inspect available core and plugin tools.",
                        ));
                    };
                    if spec.is_write {
                        self.require_writable(&format!("invoke write tool '{tool_name}'"))?;
                    }
                    let res = mcp
                        .call_tool(tool_name, args)
                        .map_err(CliError::from_api_error)?;
                    (spec.source, spec.is_write, res)
                } else {
                    return Err(CliError::runtime_failure(
                        "tool dispatch is unavailable in this engine build",
                    ));
                };

                if is_write {
                    self.dirty = true;
                    self.edit_count += 1;
                }
                let payload = CallToolPayload {
                    session_id: self.session_id.clone(),
                    tool: tool_name.to_string(),
                    source,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    result,
                };
                to_json_value(&payload)
            }
            WorkerRequest::Save { out, force } => {
                let target_path = match out.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    Some(raw) => {
                        let p = PathBuf::from(raw);
                        let p = if p.is_dir() {
                            p.join("project.gdkp")
                        } else if p.extension().is_none() {
                            p.with_extension("gdkp")
                        } else {
                            p
                        };
                        normalize_project_path(&p)
                    }
                    None => {
                        if self.read_only {
                            return Err(CliError::invalid_usage(format!(
                                "session '{}' is read-only; pass `--out <path.gdkp>` to save a copy",
                                self.session_id
                            )));
                        }
                        self.project_path.clone().ok_or_else(|| {
                            CliError::invalid_usage(
                                "standalone binary session has no project file yet",
                            )
                            .with_remediation(
                                "Pass `--out <path.gdkp>` to save this session as a GDK project.",
                            )
                        })?
                    }
                };

                let is_same_project = self
                    .project_path
                    .as_deref()
                    .is_some_and(|existing| paths_equivalent(existing, &target_path));

                if self.read_only && is_same_project {
                    return Err(CliError::invalid_usage(format!(
                        "cannot overwrite '{}' from a read-only session",
                        target_path.display()
                    ))
                    .with_remediation("Pass a different `--out <path.gdkp>` path."));
                }

                // Always acquire the target `.gdkp.lock` when saving to a path we don't
                // already hold the lock for — including read-only `--out` exports — so two
                // sessions can never concurrently write or clobber the same `.gdkp` file.
                let new_lock = if !is_same_project || self.project_lock.is_none() {
                    Some(ProjectLock::acquire(&target_path, &self.session_id)?)
                } else {
                    None
                };

                // Detect external modifications on disk (e.g., another tool or GDK Desktop
                // saved to this `.gdkp` since we opened/last saved it) unless `--force` is passed.
                if !force {
                    let current_sha = file_sha256_if_exists(&target_path)?;
                    if is_same_project {
                        if let (Some(expected), Some(actual)) =
                            (self.project_disk_sha256.as_deref(), current_sha.as_deref())
                            && expected != actual
                        {
                            return Err(CliError::invalid_usage(format!(
                                "project '{}' was modified on disk by another process since it was opened",
                                target_path.display()
                            ))
                            .with_remediation(
                                "Save to a separate copy with `--out <copy.gdkp>`, or re-run with `--force` to overwrite.",
                            ));
                        }
                    } else if current_sha.is_some() {
                        return Err(CliError::invalid_usage(format!(
                            "target project '{}' already exists on disk",
                            target_path.display()
                        ))
                        .with_remediation(
                            "Choose a new `--out <path.gdkp>` path, or pass `--force` to overwrite the existing project.",
                        ));
                    }
                }

                let saved = save_gdkp_project(
                    &target_path,
                    &self.binary_path,
                    &self.annotations,
                    if is_same_project {
                        self.project_doc.as_ref()
                    } else {
                        None
                    },
                )?;

                if !self.read_only {
                    if let Some(lock) = new_lock {
                        self.project_lock = Some(lock);
                    }
                    self.project_path = Some(target_path.clone());
                    self.project_doc = Some(saved.doc);
                    self.project_disk_sha256 = Some(saved.disk_sha256);
                    self.dirty = false;
                }
                // If `self.read_only`, `new_lock` drops automatically here, releasing the
                // transient export lock while keeping the session read-only.

                let payload = SessionSavePayload {
                    session_id: self.session_id.clone(),
                    project_path: target_path.display().to_string(),
                    binary: self.binary_path.display().to_string(),
                    dirty: self.dirty,
                    saved_renames: self.annotations.user_renames.len(),
                    saved_comments: self.annotations.comments.len(),
                    saved_signatures: self.annotations.signatures.len(),
                    saved_local_edits: self.annotations.local_renames.len()
                        + self.annotations.local_types.len(),
                    saved_bookmarks: self.annotations.bookmarks.len(),
                    saved_type_sources: self.annotations.type_sources.len(),
                };
                to_json_value(&payload)
            }
            WorkerRequest::Debug { request } => {
                authorize_worker_debug_request(
                    &self.session_id,
                    self.read_only,
                    self.debug_permissions,
                    &request,
                )?;
                let session_id = self.session_id.clone();
                let image = &self.image;
                let annotations = &self.annotations;
                self.debugger.handle_request_with_context(
                    request,
                    &session_id,
                    |sym| resolve_target_va_in_image(image, annotations, sym),
                    |static_va| resolve_static_symbol_name(image, annotations, static_va),
                )
            }
            WorkerRequest::Shutdown => Ok(json!({ "shutdown": true })),
        }
    }
}

fn resolve_static_symbol_name(
    image: &Image,
    annotations: &SessionAnnotations,
    static_va: u64,
) -> Option<(String, u64)> {
    if let Some(name) = annotations.user_renames.get(&static_va) {
        return Some((name.clone(), 0));
    }
    let funcs = image.functions_slab().ok()?;
    let mut best: Option<(String, u64)> = None;
    for f in funcs.iter() {
        if static_va >= f.address && f.size > 0 && static_va < f.address.saturating_add(f.size) {
            let offset = static_va - f.address;
            let name = annotations
                .user_renames
                .get(&f.address)
                .cloned()
                .unwrap_or_else(|| f.name.to_string());
            if best.as_ref().is_none_or(|(_, d)| offset < *d) {
                best = Some((name, offset));
            }
        }
    }
    best
}

/// Enforces granular debugger authorization (`off` / `inspect` / `allow` plus
/// independent `allow_launch` and `allow_attach` gates) and read-only mode inside a worker.
pub fn authorize_worker_debug_request(
    session_id: &str,
    read_only: bool,
    perms: DebugPermissions,
    req: &DebugRequest,
) -> Result<(), CliError> {
    if !perms.allows_inspect() {
        return Err(CliError::invalid_usage(format!(
            "debugger access is disabled for session '{session_id}' (`debug_policy = off`)"
        ))
        .with_code("debug_unauthorized")
        .with_remediation(
            "Re-open with `--debug-policy inspect|allow` (or `--allow-debug`), or configure `sessionBridge.debugPolicy`.",
        ));
    }
    if req.is_launch() {
        if read_only {
            return Err(CliError::invalid_usage(format!(
                "cannot launch a debug target: session '{session_id}' is open in read-only mode"
            ))
            .with_code("read_only")
            .with_remediation("Re-open without `--read-only` to launch a debug target."));
        }
        if !perms.allows_launch() {
            return Err(CliError::invalid_usage(format!(
                "launching executables under the debugger is not authorized for session '{session_id}'"
            ))
            .with_code("debug_unauthorized")
            .with_remediation(
                "Re-open with `--debug-policy allow --allow-debug-launch` (or `--allow-debug`), or enable `sessionBridge.debugAllowLaunch`.",
            ));
        }
        return Ok(());
    }
    if req.is_attach() {
        if read_only {
            return Err(CliError::invalid_usage(format!(
                "cannot attach a debugger: session '{session_id}' is open in read-only mode"
            ))
            .with_code("read_only")
            .with_remediation("Re-open without `--read-only` to attach a debugger."));
        }
        if !perms.allows_attach() {
            return Err(CliError::invalid_usage(format!(
                "attaching a debugger is not authorized for session '{session_id}'"
            ))
            .with_code("debug_unauthorized")
            .with_remediation(
                "Re-open with `--debug-policy allow --allow-debug-attach` (or `--allow-debug`), or enable `sessionBridge.debugAllowAttach`.",
            ));
        }
        return Ok(());
    }
    if req.is_mutating() {
        if read_only {
            return Err(CliError::invalid_usage(format!(
                "cannot mutate debugger target: session '{session_id}' is open in read-only mode"
            ))
            .with_code("read_only")
            .with_remediation("Re-open without `--read-only` to control the debugger."));
        }
        if !perms.allows_control() {
            return Err(CliError::invalid_usage(format!(
                "debugger execution control is not authorized for session '{session_id}' (`debug_policy = {}`)",
                perms.policy.as_str()
            ))
            .with_code("debug_unauthorized")
            .with_remediation(
                "Read-only debugger inspection is permitted; re-open with `--debug-policy allow` (or `--allow-debug`) to control execution.",
            ));
        }
    }
    Ok(())
}

fn resolve_target_va_in_image(
    image: &Image,
    annotations: &SessionAnnotations,
    target: &str,
) -> Result<u64, CliError> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err(CliError::invalid_usage(
            "target address or symbol cannot be empty",
        ));
    }
    if trimmed.eq_ignore_ascii_case("entry") || trimmed.eq_ignore_ascii_case("entrypoint") {
        let summary = image.summary().map_err(CliError::from_api_error)?;
        return summary
            .entry_point
            .ok_or_else(|| CliError::not_found("binary has no entry point"));
    }
    if let Some(va) = parse_address_literal(trimmed) {
        return Ok(va);
    }

    let mut rename_exact = Vec::new();
    let mut rename_ci = Vec::new();
    for (&va, name) in &annotations.user_renames {
        if name == trimmed {
            rename_exact.push(va);
        } else if name.eq_ignore_ascii_case(trimmed) {
            rename_ci.push(va);
        }
    }
    if rename_exact.len() == 1 {
        return Ok(rename_exact[0]);
    }
    if rename_ci.len() == 1 {
        return Ok(rename_ci[0]);
    }

    let funcs = image.functions_slab().map_err(CliError::from_api_error)?;
    let mut exact = Vec::new();
    let mut ci_exact = Vec::new();
    let mut substr = Vec::new();
    let needle = trimmed.to_ascii_lowercase();
    for f in funcs.iter() {
        let effective_name = annotations
            .user_renames
            .get(&f.address)
            .map(String::as_str)
            .unwrap_or(f.name);
        if effective_name == trimmed {
            exact.push(f.address);
        } else if effective_name.eq_ignore_ascii_case(trimmed) {
            ci_exact.push(f.address);
        } else if effective_name.to_ascii_lowercase().contains(&needle) {
            substr.push((f.address, effective_name.to_string()));
        }
    }

    if exact.len() == 1 {
        return Ok(exact[0]);
    }
    if ci_exact.len() == 1 {
        return Ok(ci_exact[0]);
    }
    if exact.len() > 1 || ci_exact.len() > 1 {
        return Err(CliError::invalid_usage(format!(
            "ambiguous symbol '{trimmed}'; pass an explicit hex VA (e.g. `0x{:x}`)",
            exact.first().or(ci_exact.first()).copied().unwrap_or(0)
        )));
    }
    if substr.len() == 1 {
        return Ok(substr[0].0);
    }
    if substr.len() > 1 {
        let preview: Vec<String> = substr
            .iter()
            .take(5)
            .map(|(va, name)| format!("{name} (0x{va:x})"))
            .collect();
        return Err(CliError::invalid_usage(format!(
            "ambiguous symbol '{trimmed}' matched {} functions (e.g. {})",
            substr.len(),
            preview.join(", ")
        )));
    }

    Err(CliError::not_found(format!(
        "symbol or address '{trimmed}' not found"
    )))
}

fn parse_tier_str(raw: &str) -> Option<DecompileTier> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "c" => Some(DecompileTier::C),
        "cpp" | "c++" => Some(DecompileTier::Cpp),
        "rust" | "rs" => Some(DecompileTier::Rust),
        "hlil" => Some(DecompileTier::Hlil),
        "hlil-ssa" | "hlil_ssa" => Some(DecompileTier::HlilSsa),
        "mlil" => Some(DecompileTier::Mlil),
        "mlil-ssa" | "mlil_ssa" => Some(DecompileTier::MlilSsa),
        "llil" => Some(DecompileTier::Llil),
        "llil-ssa" | "llil_ssa" => Some(DecompileTier::LlilSsa),
        _ => None,
    }
}

fn to_json_value<T: serde::Serialize>(val: &T) -> Result<Value, CliError> {
    serde_json::to_value(val)
        .map_err(|e| CliError::runtime_failure(format!("failed to serialize worker result: {e}")))
}

fn paths_equivalent(a: &Path, b: &Path) -> bool {
    if let (Ok(ca), Ok(cb)) = (fs::canonicalize(a), fs::canonicalize(b)) {
        return ca == cb;
    }
    #[cfg(windows)]
    {
        a.to_string_lossy()
            .eq_ignore_ascii_case(&b.to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        a == b
    }
}

type LoadedPluginState = (
    Option<PluginManager>,
    Option<McpServer>,
    Vec<SessionPluginDescriptor>,
    HashMap<(String, String), ToolCliMetadata>,
);

fn parse_manifest_cli_metadata(
    raw: &Value,
) -> Option<(SessionPluginDescriptor, Vec<(String, ToolCliMetadata)>)> {
    let id = raw.get("id")?.as_str()?.trim();
    if id.is_empty() {
        return None;
    }
    let name = raw
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or(id)
        .to_string();
    let version = raw
        .get("version")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let description = raw
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let category = raw
        .get("mcpCategory")
        .and_then(|c| c.get("id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let cli = raw
        .get("cli")
        .and_then(|v| serde_json::from_value::<PluginCliMetadata>(v.clone()).ok());

    let mut tool_overrides = Vec::new();
    if let Some(tools) = raw.get("mcpTools").and_then(Value::as_array) {
        for tool in tools {
            if let Some(tname) = tool.get("name").and_then(Value::as_str)
                && let Some(tcli) = tool
                    .get("cli")
                    .and_then(|v| serde_json::from_value::<ToolCliMetadata>(v.clone()).ok())
            {
                tool_overrides.push((tname.to_string(), tcli));
            }
        }
    }

    Some((
        SessionPluginDescriptor {
            id: id.to_string(),
            name,
            version,
            description,
            category,
            cli,
        },
        tool_overrides,
    ))
}

/// Discovers and loads all enabled installed plugins under `<data_dir>/plugins/`
/// into a headless [`PluginManager`], respecting `plugins.disabled` in `settings.json`.
pub(crate) fn load_enabled_plugins(
    ctx: &RuntimeContext,
    engine: &Engine,
) -> (
    PluginManager,
    Vec<SessionPluginDescriptor>,
    HashMap<(String, String), ToolCliMetadata>,
) {
    let settings_path = resolve_settings_file(&ctx.layout, ctx.isolated_data_dir);
    let disabled: HashSet<String> = load_settings_map(&settings_path)
        .map(|m| load_disabled_plugins_from_map(&m))
        .unwrap_or_default();

    let plugins_dir = ctx.layout.plugins_dir();
    let mut plugin_mgr = engine
        .plugins()
        .with_search_dirs(vec![plugins_dir.clone()])
        .with_state_dir(ctx.layout.config_dir().join("plugin-state"));

    let mut loaded_plugins = Vec::new();
    let mut tool_cli_overrides = HashMap::new();

    if plugins_dir.is_dir()
        && let Ok(entries) = fs::read_dir(&plugins_dir)
    {
        for entry in entries.flatten() {
            let dir = entry.path();
            if !dir.is_dir() || !dir.join("plugin.json").is_file() {
                continue;
            }
            let manifest_val = fs::read_to_string(dir.join("plugin.json"))
                .ok()
                .and_then(|s| serde_json::from_str::<Value>(&s).ok());
            let manifest_id = manifest_val
                .as_ref()
                .and_then(|v| v.get("id").and_then(Value::as_str).map(ToString::to_string));
            if let Some(id) = manifest_id.as_deref()
                && disabled.iter().any(|d| d.eq_ignore_ascii_case(id))
            {
                continue;
            }
            if plugin_mgr.load_dir(&dir).is_ok()
                && let Some(raw) = manifest_val.as_ref()
                && let Some((desc, overrides)) = parse_manifest_cli_metadata(raw)
            {
                let pid = desc.id.clone();
                loaded_plugins.push(desc);
                for (tname, tcli) in overrides {
                    tool_cli_overrides.insert((pid.clone(), tname), tcli);
                }
            }
        }
    }
    loaded_plugins.sort_by(|a, b| a.id.cmp(&b.id));
    (plugin_mgr, loaded_plugins, tool_cli_overrides)
}

fn init_plugins_and_mcp(
    ctx: &RuntimeContext,
    engine: &Engine,
    image: &Image,
    annotations: &SessionAnnotations,
    project_path: Option<&Path>,
    binary_path: &Path,
) -> LoadedPluginState {
    let (mut plugin_mgr, loaded_plugins, tool_cli_overrides) = load_enabled_plugins(ctx, engine);

    let mcp_server = engine.mcp_server(McpSettings::default()).ok();
    if let Some(mcp) = &mcp_server {
        let _ = mcp.attach_plugins(&mut plugin_mgr);
        let mcp_ann = annotations.to_mcp_annotations(project_path, binary_path);
        let _ = mcp.set_workspace(Some(image), &mcp_ann);
    }

    (
        Some(plugin_mgr),
        mcp_server,
        loaded_plugins,
        tool_cli_overrides,
    )
}

/// Entrypoint for `gdk daemon worker` (hidden internal subcommand spawned by the daemon).
pub fn run_worker(ctx: &RuntimeContext, args: WorkerStartArgs) -> Result<(), CliError> {
    match run_worker_inner(ctx, args) {
        Ok(()) => Ok(()),
        Err(err) => {
            // Always emit a structured handshake error on stdout so the daemon can
            // propagate the exact CliError + exit code back to the user.
            let fail = WorkerReadyHandshake {
                ready: false,
                addr: None,
                token: None,
                pid: std::process::id(),
                summary: None,
                error: Some(RpcError::from_cli_error(&err)),
            };
            if let Ok(line) = serde_json::to_string(&fail) {
                let mut stdout = std::io::stdout().lock();
                let _ = writeln!(stdout, "{line}");
                let _ = stdout.flush();
            }
            Err(err)
        }
    }
}

fn run_worker_inner(ctx: &RuntimeContext, args: WorkerStartArgs) -> Result<(), CliError> {
    let loaded_project = if let Some(gdkp_path) = resolve_gdkp_path(&args.target) {
        Some(load_gdkp_project(&gdkp_path, 8)?)
    } else {
        None
    };

    let (binary_path, project_path, project_doc, project_disk_sha256, mut annotations) =
        match loaded_project {
            Some(lp) => (
                lp.binary_path,
                Some(lp.project_path),
                Some(lp.raw_doc),
                Some(lp.disk_sha256),
                lp.annotations,
            ),
            None => (
                args.target.clone(),
                None,
                None,
                None,
                SessionAnnotations::default(),
            ),
        };

    if !binary_path.is_file() {
        return Err(CliError::not_found(format!(
            "target binary does not exist: {}",
            binary_path.display()
        )));
    }

    // Acquire exclusive project lock unless opened read-only.
    let project_lock = match (&project_path, args.read_only) {
        (Some(proj), false) => Some(ProjectLock::acquire(proj, &args.session_id)?),
        _ => None,
    };

    let (engine, active) = load_active_engine(ctx)?;
    let mut image = engine
        .open(&binary_path)
        .map_err(CliError::from_api_error)?;

    if let Some(pdb_path) = &args.pdb {
        if !pdb_path.is_file() {
            return Err(CliError::not_found(format!(
                "PDB/symbol file does not exist: {}",
                pdb_path.display()
            )));
        }
        if let Ok(mut overrides) = image.binary_overrides() {
            overrides.symbol_path = Some(pdb_path.display().to_string());
            let _ = image.set_binary_overrides(&overrides);
        }
    }

    let opts = options_for_mode(args.mode, args.threads);
    let started = Instant::now();
    image
        .analyze_with_options(opts, |_phase, _done, _total, _unit| {})
        .map_err(CliError::from_api_error)?;
    let elapsed_ms = started.elapsed().as_millis() as u64;

    let summary = image.summary().map_err(CliError::from_api_error)?;
    let pointer_width = if summary.bitness <= 32 { 4 } else { 8 };

    // Re-parse project type_sources with the binary's exact pointer width.
    if !annotations.type_sources.is_empty() {
        annotations.imported_structs.clear();
        for src in &annotations.type_sources {
            annotations
                .imported_structs
                .extend(parse_c_types(src, pointer_width));
        }
    }

    let (plugins, mcp_server, loaded_plugins, tool_cli_overrides) = init_plugins_and_mcp(
        ctx,
        &engine,
        &image,
        &annotations,
        project_path.as_deref(),
        &binary_path,
    );

    let settings_path = resolve_settings_file(&ctx.layout, ctx.isolated_data_dir);
    let disabled_plugins: HashSet<String> = load_settings_map(&settings_path)
        .map(|m| load_disabled_plugins_from_map(&m))
        .unwrap_or_default();
    let debugger = HeadlessDebuggerHost::discover(
        &ctx.layout.plugins_dir(),
        &disabled_plugins,
        binary_path.clone(),
        summary.image_base,
    );

    let binary_sha256 = file_sha256_if_exists(&binary_path).ok().flatten();
    let mut state = WorkerState {
        session_id: args.session_id.clone(),
        binary_path: binary_path.clone(),
        binary_sha256,
        data_directory: ctx.layout.root().to_path_buf(),
        project_path: project_path.clone(),
        project_doc,
        project_disk_sha256,
        project_lock,
        engine_version: active.version.clone(),
        read_only: args.read_only,
        debug_permissions: args.debug_permissions,
        dirty: false,
        edit_count: 0,
        image_base: summary.image_base,
        pointer_width,
        annotations,
        image,
        mcp_server,
        plugins,
        loaded_plugins,
        tool_cli_overrides,
        debugger,
    };

    // Push any loaded project annotations into the live engine immediately.
    if !state.annotations.user_renames.is_empty()
        || !state.annotations.comments.is_empty()
        || !state.annotations.signatures.is_empty()
        || !state.annotations.imported_structs.is_empty()
        || !state.annotations.function_overrides.is_empty()
    {
        state.sync_engine_overlays();
    }

    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| {
        CliError::runtime_failure(format!("failed to bind session worker socket: {e}"))
    })?;
    listener.set_nonblocking(true).map_err(|e| {
        CliError::runtime_failure(format!("failed to configure worker socket: {e}"))
    })?;
    let addr = listener
        .local_addr()
        .map_err(|e| CliError::runtime_failure(format!("failed to inspect worker addr: {e}")))?
        .to_string();
    let token = uuid::Uuid::new_v4().to_string();

    let open_summary = WorkerOpenSummary {
        binary: binary_path.display().to_string(),
        project: project_path.as_ref().map(|p| p.display().to_string()),
        engine_version: active.version,
        engine_source: active.source,
        mode: args.mode.as_str().to_string(),
        architecture: arch_label(summary.architecture),
        bitness: summary.bitness,
        image_base: format_va(summary.image_base),
        entry_point: summary.entry_point.map(format_va),
        section_count: summary.section_count,
        function_count: summary.function_count,
        data_finding_count: summary.data_finding_count,
        elapsed_ms,
        read_only: args.read_only,
        debug_policy: args.debug_permissions.policy.as_str().to_string(),
        debug_allow_launch: args.debug_permissions.allow_launch,
        debug_allow_attach: args.debug_permissions.allow_attach,
        dirty: false,
        edit_count: 0,
    };

    let ready = WorkerReadyHandshake {
        ready: true,
        addr: Some(addr),
        token: Some(token.clone()),
        pid: std::process::id(),
        summary: Some(open_summary),
        error: None,
    };
    {
        let mut stdout = std::io::stdout().lock();
        let line = serde_json::to_string(&ready).map_err(|e| {
            CliError::runtime_failure(format!("failed to serialize worker ready line: {e}"))
        })?;
        writeln!(stdout, "{line}")
            .and_then(|_| stdout.flush())
            .map_err(|e| CliError::runtime_failure(format!("failed to write ready line: {e}")))?;
    }

    let shutdown = Arc::new(AtomicBool::new(false));
    if let Some(ppid) = args.parent_pid {
        let stop_flag = Arc::clone(&shutdown);
        thread::spawn(move || {
            while !stop_flag.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_secs(3));
                if !is_pid_alive(ppid) {
                    stop_flag.store(true, Ordering::SeqCst);
                    break;
                }
            }
        });
    }

    let shared_state = Arc::new(Mutex::new(state));
    while !shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                let st = Arc::clone(&shared_state);
                let expected_tok = token.clone();
                let stop_flag = Arc::clone(&shutdown);
                thread::spawn(move || {
                    handle_worker_conn(stream, &expected_tok, &st, &stop_flag);
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(15));
            }
            Err(_) => break,
        }
    }

    // Explicitly drop state so `ProjectLock::drop` cleans up `<project>.gdkp.lock`.
    drop(shared_state);
    Ok(())
}

fn handle_worker_conn(
    mut stream: TcpStream,
    expected_token: &str,
    state: &Arc<Mutex<WorkerState>>,
    shutdown: &Arc<AtomicBool>,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
    let _ = stream.set_nodelay(true);

    let read_clone = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut reader = BufReader::new(read_clone);
    let envelope: WorkerRequestEnvelope = match read_json_line(&mut reader) {
        Ok(env) => env,
        Err(err) => {
            let _ = write_json_line(&mut stream, &WorkerResponse::err(err, false, 0, None));
            return;
        }
    };

    if envelope.token != expected_token {
        let _ = write_json_line(
            &mut stream,
            &WorkerResponse::err(
                CliError::auth_required("invalid worker IPC token"),
                false,
                0,
                None,
            ),
        );
        return;
    }

    let is_shutdown = matches!(envelope.request, WorkerRequest::Shutdown);
    let resp = match state.lock() {
        Ok(mut guard) => match guard.handle_request(envelope.request) {
            Ok(data) => WorkerResponse::ok(
                data,
                guard.dirty,
                guard.edit_count,
                guard.project_path.as_ref().map(|p| p.display().to_string()),
            )
            .with_debugger_attached(guard.debugger.is_attached()),
            Err(err) => WorkerResponse::err(
                err,
                guard.dirty,
                guard.edit_count,
                guard.project_path.as_ref().map(|p| p.display().to_string()),
            )
            .with_debugger_attached(guard.debugger.is_attached()),
        },
        Err(_) => WorkerResponse::err(
            CliError::runtime_failure("worker state lock poisoned"),
            false,
            0,
            None,
        ),
    };

    let _ = write_json_line(&mut stream, &resp);
    if is_shutdown {
        shutdown.store(true, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_manifest_cli_metadata_extracts_plugin_and_tool_overrides() {
        let raw = json!({
            "id": "example.unity-dissector",
            "name": "Unity Dissector",
            "version": "1.0.0",
            "description": "Inspect Unity binaries",
            "mcpCategory": { "id": "unity", "label": "Unity" },
            "cli": {
                "slug": "unity",
                "aliases": ["il2cpp"],
                "description": "Unity CLI tools"
            },
            "mcpTools": [
                {
                    "name": "unity_il2cpp_dump",
                    "description": "Dump metadata",
                    "cli": {
                        "name": "dump",
                        "positional": ["va"],
                        "examples": ["gdk p unity dump 0x1000 --json"]
                    }
                }
            ]
        });

        let (desc, overrides) = parse_manifest_cli_metadata(&raw).expect("parses metadata");
        assert_eq!(desc.id, "example.unity-dissector");
        assert_eq!(desc.category.as_deref(), Some("unity"));
        assert_eq!(
            desc.cli.as_ref().and_then(|c| c.slug.as_deref()),
            Some("unity")
        );
        assert_eq!(overrides.len(), 1);
        assert_eq!(overrides[0].0, "unity_il2cpp_dump");
        assert_eq!(overrides[0].1.name.as_deref(), Some("dump"));
        assert_eq!(overrides[0].1.positional, vec!["va"]);
    }
}
