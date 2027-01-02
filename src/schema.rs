//! JSON Schema generation for `gdk schema <command>` so AI agents and scripts
//! can introspect exact `--json` response shapes without guessing.

use schemars::{JsonSchema, schema_for};
use serde::{Deserialize, Serialize};

use crate::commands::CommandsCatalog;
use crate::output::{CliError, ErrorEnvelope, SuccessEnvelope};
use crate::session::{
    DaemonStatusPayload, SessionClosePayload, SessionEventsPayload, SessionJob, SessionJobsPayload,
    SessionOpenPayload, SessionSavePayload, SessionSnapshot, SessionsListPayload,
};

/// Canonical schema keys supported by `gdk schema <command>`.
pub const SUPPORTED_SCHEMAS: &[&str] = &[
    "commands",
    "schema",
    "version",
    "error",
    "guide",
    "guide.list",
    "open",
    "sessions",
    "session.list",
    "session.attach",
    "session.status",
    "session.snapshot",
    "session.events",
    "session.jobs",
    "session.job-submit",
    "session.job-stop",
    "session.job-pause",
    "session.job-resume",
    "session.job-status",
    "session.detach",
    "save",
    "close",
    "daemon.status",
    "daemon.start",
    "daemon.stop",
    "rename",
    "comment",
    "sig",
    "type",
    "bookmark.add",
    "bookmark.list",
    "bookmark.remove",
    "import-types",
    "script.run",
    "script.eval",
    "script.load",
    "script.list",
    "script.new",
    "call",
    "p",
    "p.list",
    "dbg.engines",
    "dbg.attach",
    "dbg.launch",
    "dbg.connect",
    "dbg.dump",
    "dbg.detach",
    "dbg.terminate",
    "dbg.bp.add",
    "dbg.bp.list",
    "dbg.bp.remove",
    "dbg.bp.enable",
    "dbg.bp.disable",
    "dbg.continue",
    "dbg.break",
    "dbg.step",
    "dbg.wait",
    "dbg.status",
    "dbg.regs",
    "dbg.reg-set",
    "dbg.mem.read",
    "dbg.mem.write",
    "dbg.mem.regions",
    "dbg.bt",
    "dbg.threads",
    "dbg.thread",
    "dbg.modules",
    "dbg.eval",
    "dbg.exec",
    "engine.list",
    "engine.install",
    "engine.use",
    "engine.uninstall",
    "engine.prune",
    "desktop.list",
    "desktop.install",
    "desktop.use",
    "desktop.uninstall",
    "desktop.launch",
    "plugins.search",
    "plugins.list",
    "plugins.info",
    "plugins.install",
    "plugins.update",
    "plugins.remove",
    "plugins.enable",
    "plugins.disable",
    "plugins.scaffold",
    "plugins.verify",
    "auth.login",
    "auth.status",
    "auth.leases",
    "auth.switch",
    "auth.logout",
    "config.list",
    "config.get",
    "config.set",
    "config.unset",
    "doctor",
    "mcp.diagnose",
    "mcp.install",
    "skill.install",
    "update",
    "self.update",
    "self.uninstall",
    "uninstall",
    "analyze",
    "info",
    "sections",
    "functions",
    "symbols",
    "strings",
    "disasm",
    "decompile",
    "lift",
    "xrefs",
    "search",
    "diff",
    "versions.list",
    "versions.commit",
    "versions.diff",
    "versions.recover",
    "project.list",
    "project.info",
];

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SchemaPayload {
    pub target_command: String,
    pub schema: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_schema: Option<serde_json::Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ActiveComponentInfo {
    pub version: String,
    pub source: String,
    pub path: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct VersionPayload {
    pub cli_name: String,
    pub cli_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli_commit: Option<String>,
    pub api_abi_version: u32,
    pub target: String,
    pub data_dir: String,
    pub origin: String,
    pub active_engine: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_engine_detail: Option<ActiveComponentInfo>,
    pub active_desktop: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_desktop_detail: Option<ActiveComponentInfo>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct InstalledVersionItem {
    pub version: String,
    pub path: String,
    pub active: bool,
    pub source: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct RemoteReleaseItem {
    pub version: String,
    pub abi_version: u32,
    pub abi_compatible: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_engine_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended_engine_version: Option<String>,
    pub published_at: String,
    pub filename: Option<String>,
    pub size: Option<u64>,
    pub installed: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct EngineListPayload {
    pub data_dir: String,
    pub engines_dir: String,
    pub active_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_source: Option<String>,
    pub installed: Vec<InstalledVersionItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_latest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote: Option<Vec<RemoteReleaseItem>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct EngineInstallPayload {
    pub version: String,
    pub path: String,
    pub active: bool,
    pub abi_version: u32,
    pub sha256: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct EngineUsePayload {
    pub version: String,
    pub source: String,
    pub path: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct PathCleanupSummary {
    pub target: String,
    pub removed_entries: Vec<String>,
    pub modified: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct WipeSummary {
    pub root: String,
    pub dry_run: bool,
    pub include_projects: bool,
    pub removed: Vec<String>,
    pub preserved: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path_cleanups: Vec<PathCleanupSummary>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct EngineUninstallPayload {
    pub version: String,
    pub removed_path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed: Vec<String>,
    pub new_active_version: Option<String>,
    #[serde(default)]
    pub wiped: bool,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wipe_report: Option<WipeSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub velopack_notice: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct EnginePrunePayload {
    pub removed: Vec<InstalledVersionItem>,
    pub kept_active: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct DesktopListPayload {
    pub data_dir: String,
    pub desktops_dir: String,
    pub active_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_source: Option<String>,
    pub installed: Vec<InstalledVersionItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_latest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote: Option<Vec<RemoteReleaseItem>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct DesktopInstallPayload {
    pub version: String,
    pub mode: String,
    pub path: String,
    pub active: bool,
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_engine_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended_engine_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_compatibility_warning: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct DesktopUsePayload {
    pub version: String,
    pub source: String,
    pub path: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct DesktopUninstallPayload {
    pub removed: Vec<String>,
    pub new_active_version: Option<String>,
    pub purged_data: bool,
    #[serde(default)]
    pub wiped: bool,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wipe_report: Option<WipeSummary>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct DesktopLaunchPayload {
    pub version: String,
    pub source: String,
    pub executable: String,
    pub pid: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct InstalledPluginToolSummary {
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(default)]
    pub is_write: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct InstalledPluginItem {
    pub id: String,
    pub name: Option<String>,
    pub version: Option<String>,
    pub runtime: Option<String>,
    pub path: String,
    pub enabled: bool,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<InstalledPluginToolSummary>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct PluginArtifactSummary {
    pub target: String,
    pub platform: String,
    pub filename: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct PluginCatalogItem {
    pub id: String,
    pub name: String,
    pub version: String,
    pub runtime: String,
    pub publisher: String,
    pub description: String,
    pub changelog: String,
    pub kind: String,
    pub available: bool,
    #[serde(default)]
    pub artifacts: Vec<PluginArtifactSummary>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct PluginListPayload {
    pub plugins_dir: String,
    pub installed: Vec<InstalledPluginItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub available: Option<Vec<PluginCatalogItem>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct PluginSearchPayload {
    pub query: Option<String>,
    pub runtime: Option<String>,
    pub platform: String,
    pub results: Vec<PluginCatalogItem>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct PluginInfoPayload {
    pub id: String,
    pub installed: Option<InstalledPluginItem>,
    pub catalog: Option<PluginCatalogItem>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct PluginInstallPayload {
    pub id: String,
    pub version: String,
    pub path: String,
    pub sha256: Option<String>,
    pub manifest_sha256: Option<String>,
    pub entry_sha256: Option<String>,
    pub archived_previous: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct PluginUpdateItem {
    pub id: String,
    pub status: String,
    pub previous_version: Option<String>,
    pub new_version: Option<String>,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct PluginUpdatePayload {
    pub updates: Vec<PluginUpdateItem>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct PluginRemovePayload {
    pub id: String,
    pub archived_path: Option<String>,
    pub purged: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct PluginTogglePayload {
    pub id: String,
    pub enabled: bool,
    pub settings_file: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct PluginScaffoldPayload {
    pub id: String,
    pub template: String,
    pub path: String,
    pub files: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct PluginVerifyPayload {
    pub path: String,
    pub valid: bool,
    pub id: Option<String>,
    pub version: Option<String>,
    pub runtime: Option<String>,
    pub api_version: Option<u32>,
    pub entry: Option<String>,
    pub capabilities: Vec<String>,
    pub manifest_sha256: Option<String>,
    pub entry_sha256: Option<String>,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AuthLoginPayload {
    pub method: String,
    pub origin: String,
    pub license_id: Option<String>,
    pub license_kind: Option<String>,
    pub stored_path: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AuthStatusPayload {
    pub authenticated: bool,
    pub source: Option<String>,
    pub origin: String,
    pub lease_id: Option<String>,
    pub license_id: Option<String>,
    pub license_kind: Option<String>,
    pub team_name: Option<String>,
    pub label: Option<String>,
    pub seat_limit: Option<u32>,
    pub seats_in_use: Option<u32>,
    pub ai_quota_limit: Option<u32>,
    pub ai_quota_used: Option<u32>,
    pub license_files: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AuthLeaseItem {
    pub id: String,
    pub kind: String,
    pub edition: String,
    pub status: String,
    pub label: Option<String>,
    pub team_name: Option<String>,
    pub seat_limit: Option<u32>,
    pub seats_in_use: Option<u32>,
    pub user_has_active_lease: bool,
    pub expires_at: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AuthLeasesPayload {
    pub origin: String,
    pub active_license_id: Option<String>,
    pub active_lease_id: Option<String>,
    pub licenses: Vec<AuthLeaseItem>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AuthSwitchPayload {
    pub license_id: String,
    pub lease_id: Option<String>,
    pub license_kind: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AuthLogoutPayload {
    pub cleared_local: bool,
    pub released_remote: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ConfigEntry {
    pub key: String,
    pub value: serde_json::Value,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ConfigListPayload {
    pub settings_file: String,
    pub entries: Vec<ConfigEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ConfigGetPayload {
    pub key: String,
    pub value: serde_json::Value,
    pub is_default: bool,
    pub settings_file: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ConfigSetPayload {
    pub key: String,
    pub value: serde_json::Value,
    pub settings_file: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ConfigUnsetPayload {
    pub key: String,
    pub removed: bool,
    pub settings_file: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct DirDiskUsageItem {
    pub name: String,
    pub path: String,
    pub bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct DoctorCheck {
    pub id: String,
    pub status: String,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct DoctorPayload {
    pub healthy: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fixes_applied: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disk_usage: Vec<DirDiskUsageItem>,
    pub checks: Vec<DoctorCheck>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct McpDiagnosePayload {
    pub endpoint: String,
    pub reachable: bool,
    pub latency_ms: Option<u64>,
    pub protocol_version: Option<String>,
    pub server_name: Option<String>,
    pub tool_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct McpInstallPayload {
    pub host: String,
    pub scope: String,
    pub transport: String,
    pub config_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup_path: Option<String>,
    pub changed: bool,
    pub dry_run: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SkillInstallItem {
    pub target: String,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup_path: Option<String>,
    pub changed: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SkillInstallPayload {
    pub scope: String,
    pub dry_run: bool,
    pub installed: Vec<SkillInstallItem>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ComponentUpdateResult {
    pub component: String,
    pub status: String,
    pub previous_version: Option<String>,
    pub new_version: Option<String>,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct UpdatePayload {
    pub results: Vec<ComponentUpdateResult>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SelfUpdatePayload {
    pub current_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_commit: Option<String>,
    pub latest_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_commit: Option<String>,
    pub update_available: bool,
    pub updated: bool,
    pub binary_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SelfUninstallPayload {
    pub binary_path: String,
    pub scheduled_removal: bool,
    pub purged_data: bool,
    #[serde(default)]
    pub wiped: bool,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wipe_report: Option<WipeSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path_cleanups: Vec<PathCleanupSummary>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct UninstallPayload {
    pub dry_run: bool,
    pub wiped: bool,
    pub include_projects: bool,
    pub keep_cli: bool,
    #[serde(default)]
    pub removed_desktops: Vec<String>,
    #[serde(default)]
    pub removed_engines: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cleaned_integrations: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub terminated_pids: Vec<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wipe_report: Option<WipeSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path_cleanups: Vec<PathCleanupSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli_binary_path: Option<String>,
    #[serde(default)]
    pub cli_scheduled_removal: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AnalyzePayload {
    pub binary: String,
    pub engine_version: String,
    pub engine_source: String,
    pub mode: String,
    pub architecture: String,
    pub bitness: u8,
    pub image_base: String,
    pub entry_point: Option<String>,
    pub section_count: u64,
    pub function_count: u64,
    pub data_finding_count: u64,
    pub elapsed_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct BinaryInfoPayload {
    pub binary: String,
    pub engine_version: String,
    pub architecture: String,
    pub bitness: u8,
    pub image_base: String,
    pub entry_point: Option<String>,
    pub section_count: u64,
    pub function_count: u64,
    pub data_finding_count: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SectionItem {
    pub name: String,
    pub va: String,
    pub virtual_size: u64,
    pub raw_offset: u64,
    pub raw_size: u64,
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SectionsPayload {
    pub binary: String,
    pub sections: Vec<SectionItem>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct FunctionItem {
    pub address: String,
    pub size: u64,
    pub name: String,
    pub is_entry_point: bool,
    pub is_thunk: bool,
    pub is_import: bool,
    pub is_export: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct FunctionsPayload {
    pub binary: String,
    pub total: usize,
    pub offset: usize,
    pub limit: usize,
    pub functions: Vec<FunctionItem>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SymbolItem {
    pub address: String,
    pub kind: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SymbolsPayload {
    pub binary: String,
    pub total: usize,
    pub symbols: Vec<SymbolItem>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct StringItem {
    pub address: String,
    pub size: u64,
    pub encoding: String,
    pub value: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct StringsPayload {
    pub binary: String,
    pub total: usize,
    pub strings: Vec<StringItem>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct DisasmInstructionItem {
    pub address: String,
    pub bytes: String,
    pub mnemonic: String,
    pub operands: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct DisasmPayload {
    pub binary: String,
    pub engine_version: String,
    pub function_address: String,
    pub instruction_count: usize,
    pub instructions: Vec<DisasmInstructionItem>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct LiftDiagnosticsPayload {
    pub complete: bool,
    pub unsupported_count: u64,
    pub validation_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unsupported_addresses: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct DecompileEntryPayload {
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub tier: String,
    #[serde(default)]
    pub raw: bool,
    pub signature: Option<String>,
    pub lines: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_va: Vec<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<LiftDiagnosticsPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct DecompilePayload {
    pub binary: String,
    pub engine_version: String,
    pub address: String,
    pub tier: String,
    #[serde(default)]
    pub raw: bool,
    pub signature: Option<String>,
    pub lines: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_va: Vec<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<LiftDiagnosticsPayload>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub results: Vec<DecompileEntryPayload>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct XrefItem {
    pub source: String,
    pub target: String,
    pub containing_function: Option<String>,
    pub direction: String,
    pub kind: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct XrefsPayload {
    pub binary: String,
    pub address: String,
    pub total: usize,
    pub xrefs: Vec<XrefItem>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SearchHitItem {
    /// Virtual address of the match (`0x...`).
    pub address: String,
    /// Backing file offset of the match.
    pub file_offset: u64,
    /// Section that contains the match, when known.
    pub section: Option<String>,
    /// Module (image file name) that contains the match, when known.
    pub module: Option<String>,
    /// Function that contains the match, when known.
    pub function: Option<String>,
    /// The matched bytes as lowercase hex pairs.
    pub bytes: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SearchPayload {
    pub binary: String,
    /// The byte pattern as supplied on the command line.
    pub pattern: String,
    /// Explicit mask applied to the pattern, if any.
    pub mask: Option<String>,
    /// Pattern format used (`auto`, `ida`, or `code`).
    pub format: String,
    /// Human-readable description of the scanned scope.
    pub scope: String,
    /// Length of the parsed signature in bytes.
    pub pattern_length: usize,
    /// Number of hits returned.
    pub total: usize,
    /// True when more matches existed than `--max-hits` allowed.
    pub truncated: bool,
    /// Number of bytes examined by the search.
    pub scanned_bytes: u64,
    /// Wall-clock search duration in milliseconds.
    pub elapsed_ms: u64,
    pub hits: Vec<SearchHitItem>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct DiffMatchItem {
    pub status: String,
    pub similarity: f32,
    pub confidence: f32,
    pub algorithm: String,
    pub primary_addr: Option<String>,
    pub secondary_addr: Option<String>,
    pub primary_name: Option<String>,
    pub secondary_name: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct DiffPayload {
    pub primary: String,
    pub secondary: String,
    pub engine_version: String,
    pub identical_count: usize,
    pub modified_count: usize,
    pub added_count: usize,
    pub removed_count: usize,
    pub overall_similarity: f32,
    pub elapsed_ms: u64,
    pub matches: Vec<DiffMatchItem>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct VersionsResultPayload {
    pub engine_version: String,
    pub result: serde_json::Value,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ProjectItem {
    pub name: String,
    pub path: String,
    pub size_bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ProjectListPayload {
    pub projects_dir: String,
    pub projects: Vec<ProjectItem>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ProjectInfoPayload {
    pub project: ProjectItem,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct EditResultPayload {
    pub session_id: String,
    pub action: String,
    pub address: String,
    pub value: String,
    pub detail: String,
    pub dirty: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct BookmarkItem {
    pub address: String,
    pub label: String,
    pub location: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct BookmarksPayload {
    pub session_id: String,
    pub bookmarks: Vec<BookmarkItem>,
    pub dirty: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ImportTypesPayload {
    pub session_id: String,
    pub imported_structs: usize,
    pub struct_names: Vec<String>,
    pub total_type_sources: usize,
    pub dirty: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ScriptRunPayload {
    pub ok: bool,
    pub exit_code: i32,
    pub elapsed_ms: u64,
    pub session: Option<String>,
    pub session_kind: Option<String>,
    pub script: String,
    #[serde(default)]
    pub result: serde_json::Value,
    pub stdout: String,
    pub stderr: String,
    pub edits_applied: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ScriptLoadPayload {
    pub name: String,
    pub path: String,
    pub scope: String,
    pub description: String,
    pub entrypoint: Option<String>,
    pub parameters: Vec<String>,
    pub syntax_valid: bool,
    pub metadata_valid: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ScriptDescriptor {
    pub name: String,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entrypoint: Option<String>,
    pub parameters: Vec<String>,
    pub signature: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ScriptListPayload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    pub global_dir: String,
    pub scripts: Vec<ScriptDescriptor>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ScriptNewPayload {
    pub name: String,
    pub path: String,
    pub scope: String,
    pub template: String,
    pub description: String,
    pub created: bool,
}

/// Optional CLI projection overrides declared on a plugin's `plugin.json`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PluginCliMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slug: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Optional CLI projection overrides declared on a plugin tool (`mcpTools[i].cli`).
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ToolCliMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub positional: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub examples: Vec<String>,
    #[serde(default)]
    pub hidden: bool,
}

/// Active plugin summary returned by a session alongside its tools.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct SessionPluginDescriptor {
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli: Option<PluginCliMetadata>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ToolDescriptorPayload {
    pub name: String,
    pub description: String,
    pub category: String,
    pub source: String,
    pub is_write: bool,
    pub input_schema: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli: Option<ToolCliMetadata>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ToolsListPayload {
    pub session_id: String,
    pub tools: Vec<ToolDescriptorPayload>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub plugins: Vec<SessionPluginDescriptor>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct CallToolPayload {
    pub session_id: String,
    pub tool: String,
    pub source: String,
    pub elapsed_ms: u64,
    pub result: serde_json::Value,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct PluginCliMethodSummary {
    pub name: String,
    pub tool_name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    pub description: String,
    pub is_write: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub positional: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub examples: Vec<String>,
    pub input_schema: serde_json::Value,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct PluginCliSummary {
    pub id: String,
    pub slug: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub description: String,
    pub method_count: usize,
    pub methods: Vec<PluginCliMethodSummary>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct PluginCliListPayload {
    pub session_id: String,
    pub plugins: Vec<PluginCliSummary>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct PluginCliCallPayload {
    pub session_id: String,
    pub plugin_id: String,
    pub plugin_slug: String,
    pub method: String,
    pub tool: String,
    pub source: String,
    pub elapsed_ms: u64,
    pub result: serde_json::Value,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct GuideListItem {
    pub topic: String,
    pub source: String,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct GuideListPayload {
    pub guides: Vec<GuideListItem>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct GuidePayload {
    pub topic: String,
    pub source: String,
    pub summary: String,
    pub content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct DebugHitBreakpoint {
    pub id: u64,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub static_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    #[serde(default)]
    pub hit_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct DebugIpInfo {
    pub address: String,
    pub static_address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_offset: Option<String>,
    pub rebased: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct DebugRegisterSnapshotItem {
    pub name: String,
    pub category: String,
    pub bit_width: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    pub display: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct DebugStackFrameItem {
    pub index: u32,
    pub instruction_pointer: String,
    pub static_ip: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_pointer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack_pointer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_offset: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_line: Option<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct DebugDisasmItem {
    pub address: String,
    pub static_address: String,
    pub bytes: String,
    pub mnemonic: String,
    pub operands: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    pub is_current_ip: bool,
}

/// Standardized composite debugger stop snapshot returned by `gdk dbg status`,
/// `wait`, `continue`, `step`, `break`, and target attach/launch commands.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct DebugStopSnapshot {
    pub session_id: String,
    pub attached: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_id: Option<String>,
    pub state: String,
    pub execution_state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pointer_size: Option<u8>,
    #[serde(default)]
    pub minimal: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_reason_detail: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hit_breakpoint: Option<DebugHitBreakpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_thread_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub static_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_symbol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_info: Option<DebugIpInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub static_image_base: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_module_base: Option<String>,
    #[serde(default)]
    pub rebased: bool,
    #[serde(default)]
    pub timed_out: bool,
    #[serde(default)]
    pub registers: Vec<DebugRegisterSnapshotItem>,
    #[serde(default)]
    pub stack: Vec<DebugStackFrameItem>,
    #[serde(default)]
    pub disassembly: Vec<DebugDisasmItem>,
    #[serde(default)]
    pub recent_events: Vec<serde_json::Value>,
}

/// Payload emitted by `gdk session attach --json` (and `gdk session status --json`).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SessionAttachPayload {
    pub session: crate::session::SessionInfo,
    #[serde(default)]
    pub debug_override_active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub debugger: Option<DebugStopSnapshot>,
    pub env_var: String,
    pub env_export: String,
}

/// Normalizes command identifiers (`"plugins install"`, `"plugins/install"`,
/// `"plugins:install"`) into canonical dot notation (`"plugins.install"`).
pub fn normalize_command_key(raw: &str) -> String {
    raw.trim()
        .to_ascii_lowercase()
        .replace([' ', '/', ':'], ".")
        .split('.')
        .filter(|segment| !segment.is_empty())
        .collect::<Vec<_>>()
        .join(".")
}

/// Returns `true` if a schema exists for the given command key.
pub fn has_schema(command: &str) -> bool {
    let key = normalize_command_key(command);
    SUPPORTED_SCHEMAS.contains(&key.as_str())
}

fn to_value<T: JsonSchema>() -> Result<serde_json::Value, CliError> {
    let schema = schema_for!(T);
    serde_json::to_value(&schema)
        .map_err(|e| CliError::runtime_failure(format!("failed to build JSON schema: {e}")))
}

/// Builds the JSON Schema for the requested command's `--json` output envelope.
pub fn resolve_schema(command: &str) -> Result<(String, serde_json::Value), CliError> {
    let key = normalize_command_key(command);
    let value = match key.as_str() {
        "commands" => to_value::<SuccessEnvelope<CommandsCatalog>>()?,
        "schema" => to_value::<SuccessEnvelope<SchemaPayload>>()?,
        "version" => to_value::<SuccessEnvelope<VersionPayload>>()?,
        "error" => to_value::<ErrorEnvelope>()?,
        "guide" => to_value::<SuccessEnvelope<GuidePayload>>()?,
        "guide.list" => to_value::<SuccessEnvelope<GuideListPayload>>()?,
        "open" => to_value::<SuccessEnvelope<SessionOpenPayload>>()?,
        "sessions" | "session.list" => to_value::<SuccessEnvelope<SessionsListPayload>>()?,
        "session.attach" | "session.status" => to_value::<SuccessEnvelope<SessionAttachPayload>>()?,
        "session.snapshot" => to_value::<SuccessEnvelope<SessionSnapshot>>()?,
        "session.events" => to_value::<SuccessEnvelope<SessionEventsPayload>>()?,
        "session.jobs" => to_value::<SuccessEnvelope<SessionJobsPayload>>()?,
        "session.job-submit" | "session.job-stop" | "session.job-pause" | "session.job-resume"
        | "session.job-status" => to_value::<SuccessEnvelope<SessionJob>>()?,
        "session.detach" => to_value::<SuccessEnvelope<serde_json::Value>>()?,
        "save" => to_value::<SuccessEnvelope<SessionSavePayload>>()?,
        "close" => to_value::<SuccessEnvelope<SessionClosePayload>>()?,
        "daemon.status" | "daemon.start" | "daemon.stop" => {
            to_value::<SuccessEnvelope<DaemonStatusPayload>>()?
        }
        "rename" | "comment" | "sig" | "type" => to_value::<SuccessEnvelope<EditResultPayload>>()?,
        "bookmark.add" | "bookmark.list" | "bookmark.remove" => {
            to_value::<SuccessEnvelope<BookmarksPayload>>()?
        }
        "import-types" => to_value::<SuccessEnvelope<ImportTypesPayload>>()?,
        "script.run" | "script.eval" => to_value::<SuccessEnvelope<ScriptRunPayload>>()?,
        "script.load" => to_value::<SuccessEnvelope<ScriptLoadPayload>>()?,
        "script.list" => to_value::<SuccessEnvelope<ScriptListPayload>>()?,
        "script.new" => to_value::<SuccessEnvelope<ScriptNewPayload>>()?,
        "call" => to_value::<SuccessEnvelope<CallToolPayload>>()?,
        "p" | "run" => to_value::<SuccessEnvelope<PluginCliCallPayload>>()?,
        "p.list" | "run.list" => to_value::<SuccessEnvelope<PluginCliListPayload>>()?,
        "dbg.attach" | "dbg.launch" | "dbg.connect" | "dbg.dump" | "dbg.continue" | "dbg.break"
        | "dbg.step" | "dbg.wait" | "dbg.status" => {
            to_value::<SuccessEnvelope<DebugStopSnapshot>>()?
        }
        "dbg.engines" | "dbg.detach" | "dbg.terminate" | "dbg.bp.add" | "dbg.bp.list"
        | "dbg.bp.remove" | "dbg.bp.enable" | "dbg.bp.disable" | "dbg.regs" | "dbg.reg-set"
        | "dbg.mem.read" | "dbg.mem.write" | "dbg.mem.regions" | "dbg.bt" | "dbg.threads"
        | "dbg.thread" | "dbg.modules" | "dbg.eval" | "dbg.exec" => {
            to_value::<SuccessEnvelope<serde_json::Value>>()?
        }
        "engine.list" => to_value::<SuccessEnvelope<EngineListPayload>>()?,
        "engine.install" => to_value::<SuccessEnvelope<EngineInstallPayload>>()?,
        "engine.use" => to_value::<SuccessEnvelope<EngineUsePayload>>()?,
        "engine.uninstall" => to_value::<SuccessEnvelope<EngineUninstallPayload>>()?,
        "engine.prune" => to_value::<SuccessEnvelope<EnginePrunePayload>>()?,
        "desktop.list" => to_value::<SuccessEnvelope<DesktopListPayload>>()?,
        "desktop.install" => to_value::<SuccessEnvelope<DesktopInstallPayload>>()?,
        "desktop.use" => to_value::<SuccessEnvelope<DesktopUsePayload>>()?,
        "desktop.uninstall" => to_value::<SuccessEnvelope<DesktopUninstallPayload>>()?,
        "desktop.launch" => to_value::<SuccessEnvelope<DesktopLaunchPayload>>()?,
        "plugins.search" => to_value::<SuccessEnvelope<PluginSearchPayload>>()?,
        "plugins.list" => to_value::<SuccessEnvelope<PluginListPayload>>()?,
        "plugins.info" => to_value::<SuccessEnvelope<PluginInfoPayload>>()?,
        "plugins.install" => to_value::<SuccessEnvelope<PluginInstallPayload>>()?,
        "plugins.update" => to_value::<SuccessEnvelope<PluginUpdatePayload>>()?,
        "plugins.remove" => to_value::<SuccessEnvelope<PluginRemovePayload>>()?,
        "plugins.enable" | "plugins.disable" => to_value::<SuccessEnvelope<PluginTogglePayload>>()?,
        "plugins.scaffold" => to_value::<SuccessEnvelope<PluginScaffoldPayload>>()?,
        "plugins.verify" => to_value::<SuccessEnvelope<PluginVerifyPayload>>()?,
        "auth.login" => to_value::<SuccessEnvelope<AuthLoginPayload>>()?,
        "auth.status" => to_value::<SuccessEnvelope<AuthStatusPayload>>()?,
        "auth.leases" => to_value::<SuccessEnvelope<AuthLeasesPayload>>()?,
        "auth.switch" => to_value::<SuccessEnvelope<AuthSwitchPayload>>()?,
        "auth.logout" => to_value::<SuccessEnvelope<AuthLogoutPayload>>()?,
        "config.list" => to_value::<SuccessEnvelope<ConfigListPayload>>()?,
        "config.get" => to_value::<SuccessEnvelope<ConfigGetPayload>>()?,
        "config.set" => to_value::<SuccessEnvelope<ConfigSetPayload>>()?,
        "config.unset" => to_value::<SuccessEnvelope<ConfigUnsetPayload>>()?,
        "doctor" => to_value::<SuccessEnvelope<DoctorPayload>>()?,
        "mcp.diagnose" => to_value::<SuccessEnvelope<McpDiagnosePayload>>()?,
        "mcp.install" => to_value::<SuccessEnvelope<McpInstallPayload>>()?,
        "skill.install" => to_value::<SuccessEnvelope<SkillInstallPayload>>()?,
        "update" => to_value::<SuccessEnvelope<UpdatePayload>>()?,
        "self.update" => to_value::<SuccessEnvelope<SelfUpdatePayload>>()?,
        "self.uninstall" => to_value::<SuccessEnvelope<SelfUninstallPayload>>()?,
        "uninstall" => to_value::<SuccessEnvelope<UninstallPayload>>()?,
        "analyze" => to_value::<SuccessEnvelope<AnalyzePayload>>()?,
        "info" => to_value::<SuccessEnvelope<BinaryInfoPayload>>()?,
        "sections" => to_value::<SuccessEnvelope<SectionsPayload>>()?,
        "functions" => to_value::<SuccessEnvelope<FunctionsPayload>>()?,
        "symbols" => to_value::<SuccessEnvelope<SymbolsPayload>>()?,
        "strings" => to_value::<SuccessEnvelope<StringsPayload>>()?,
        "disasm" => to_value::<SuccessEnvelope<DisasmPayload>>()?,
        "decompile" | "lift" => to_value::<SuccessEnvelope<DecompilePayload>>()?,
        "xrefs" => to_value::<SuccessEnvelope<XrefsPayload>>()?,
        "search" => to_value::<SuccessEnvelope<SearchPayload>>()?,
        "diff" => to_value::<SuccessEnvelope<DiffPayload>>()?,
        "versions.list" | "versions.commit" | "versions.diff" | "versions.recover" => {
            to_value::<SuccessEnvelope<VersionsResultPayload>>()?
        }
        "project.list" => to_value::<SuccessEnvelope<ProjectListPayload>>()?,
        "project.info" => to_value::<SuccessEnvelope<ProjectInfoPayload>>()?,
        _ => {
            return Err(CliError::not_found(format!(
                "no JSON schema registered for command '{command}'"
            ))
            .with_remediation(
                "Run `gdk commands --json` to inspect available commands and schemas.",
            ));
        }
    };
    Ok((key, value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_supported_schema_generates_valid_json_schema() {
        for &name in SUPPORTED_SCHEMAS {
            let (key, schema) = resolve_schema(name).expect("registered schema must resolve");
            assert_eq!(key, name);
            assert!(
                schema.get("$schema").is_some(),
                "schema for {name} missing $schema"
            );
            assert!(
                schema.get("properties").is_some(),
                "schema for {name} missing properties"
            );
        }
    }

    #[test]
    fn normalizes_separators_and_returns_not_found_for_unknown() {
        let (key, _) = resolve_schema("plugins install").unwrap();
        assert_eq!(key, "plugins.install");

        let err = resolve_schema("nonexistent.cmd").unwrap_err();
        assert_eq!(err.exit_code, crate::output::CliExitCode::NotFound);
    }
}
