//! Python script execution, evaluation, registration, discovery, and scaffolding.

use std::env;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::RuntimeContext;
use crate::cli::{
    ScriptCommand, ScriptEvalArgs, ScriptLoadArgs, ScriptNewArgs, ScriptRunArgs, ScriptTemplate,
};
use crate::output::CliError;
use crate::schema::{
    ScriptDescriptor, ScriptListPayload, ScriptLoadPayload, ScriptNewPayload, ScriptRunPayload,
};
use crate::session::client::{
    DaemonClient, DaemonConnection, WorkerConnection, discover_desktop_sessions,
    inspect_session_attach,
};
use crate::session::protocol::{
    DaemonRequest, SessionOpenPayload, SessionSnapshot, WorkerEndpointPayload, WorkerRequest,
};

const EVENT_MARKER: &str = "\x1eGDK_EVENT\x1f";
const OPEN_TIMEOUT: Duration = Duration::from_secs(600);
const CONTROL_TIMEOUT: Duration = Duration::from_secs(30);
const SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_SCRIPT_BYTES: u64 = 4 * 1024 * 1024;

static SCRIPT_INTERRUPTED: AtomicBool = AtomicBool::new(false);

const SCRIPT_BOOTSTRAP: &str = r#"
import inspect
import json
import os
import runpy
import sys

mode = os.environ.get("GDK_SCRIPT_MODE", "file")
try:
    script_args = json.loads(os.environ.get("GDK_SCRIPT_ARGS_JSON", "{}"))
except Exception:
    script_args = {}
if not isinstance(script_args, dict):
    script_args = {}

if mode == "eval":
    source = sys.stdin.read()
    sys.argv = ["<eval>"] + sys.argv[1:]
    namespace = {"__name__": "__main__", "__file__": "<eval>"}
    exec(compile(source, "<eval>", "exec"), namespace)
else:
    path = sys.argv[1]
    sys.argv = [path] + sys.argv[2:]
    namespace = runpy.run_path(path, run_name="__main__")

entry = namespace.get("run")
if not callable(entry):
    entry = None
    for value in namespace.values():
        if callable(value) and hasattr(value, "__gdk_script__"):
            entry = value
            break

if entry is not None:
    import gdk

    params = list(inspect.signature(entry).parameters.values())

    def invoke(session):
        call_args = []
        call_kwargs = {}
        for index, param in enumerate(params):
            if param.kind == inspect.Parameter.VAR_POSITIONAL:
                continue
            if param.kind == inspect.Parameter.VAR_KEYWORD:
                call_kwargs.update(script_args)
                continue
            if index == 0 and param.kind in (
                inspect.Parameter.POSITIONAL_ONLY,
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
            ):
                call_args.append(session)
                continue
            if (
                index == 0
                and param.kind == inspect.Parameter.KEYWORD_ONLY
                and param.name == "session"
            ):
                call_kwargs["session"] = session
                continue
            if param.name in script_args:
                if param.kind == inspect.Parameter.POSITIONAL_ONLY:
                    call_args.append(script_args[param.name])
                else:
                    call_kwargs[param.name] = script_args[param.name]
        return entry(*call_args, **call_kwargs)

    if params:
        with gdk.connect() as session:
            invoke(session)
    else:
        invoke(None)
"#;

const SCRIPT_INSPECT: &str = r#"
import ast
import json
import sys

results = []
for path in sys.argv[1:]:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            source = handle.read()
        tree = ast.parse(source, filename=path)
    except SyntaxError as exc:
        results.append({
            "path": path,
            "valid": False,
            "metadata_valid": True,
            "error": f"SyntaxError: {exc}",
            "name": "",
            "description": "",
            "entrypoint": None,
            "parameters": [],
        })
        continue
    except Exception as exc:
        results.append({
            "path": path,
            "valid": False,
            "metadata_valid": True,
            "error": str(exc),
            "name": "",
            "description": "",
            "entrypoint": None,
            "parameters": [],
        })
        continue

    name = ""
    description = ""
    metadata_valid = True
    error = None
    decorated = None
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        decorator_node = None
        for decorator in node.decorator_list:
            target = decorator.func if isinstance(decorator, ast.Call) else decorator
            is_script = (
                isinstance(target, ast.Attribute) and target.attr == "script"
            ) or (isinstance(target, ast.Name) and target.id == "script")
            if is_script:
                decorator_node = decorator
        if decorator_node is None:
            continue
        if decorated is None:
            decorated = node
        if not isinstance(decorator_node, ast.Call):
            continue
        if decorator_node.args:
            arg = decorator_node.args[0]
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                name = arg.value
            else:
                metadata_valid = False
                error = "script name must be a string literal"
        for keyword in decorator_node.keywords:
            if keyword.arg == "name":
                if isinstance(keyword.value, ast.Constant) and isinstance(keyword.value.value, str):
                    name = keyword.value.value
                else:
                    metadata_valid = False
                    error = "script name must be a string literal"
            elif keyword.arg == "description":
                if isinstance(keyword.value, ast.Constant) and isinstance(keyword.value.value, str):
                    description = keyword.value.value
                else:
                    metadata_valid = False
                    error = "script description must be a string literal"

    entry = None
    parameters = []
    if decorated is not None:
        entry = decorated.name
        if not name:
            name = decorated.name
        parameters = [arg.arg for arg in decorated.args.args]
    else:
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "run":
                entry = "run"
                parameters = [arg.arg for arg in node.args.args]
                break
    results.append({
        "path": path,
        "valid": True,
        "metadata_valid": metadata_valid,
        "error": error,
        "name": name,
        "description": description,
        "entrypoint": entry,
        "parameters": parameters,
    })

print(json.dumps(results))
"#;

#[derive(Debug, Deserialize)]
struct ScriptInspection {
    #[serde(default)]
    valid: bool,
    #[serde(default = "default_true")]
    metadata_valid: bool,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    entrypoint: Option<String>,
    #[serde(default)]
    parameters: Vec<String>,
}

fn default_true() -> bool {
    true
}

struct SessionEndpoint {
    addr: String,
    token: String,
    session_id: String,
    kind: String,
    project: Option<String>,
    cleanup: Option<(DaemonConnection, String)>,
}

struct ResolvedScript {
    display_name: String,
    path: Option<PathBuf>,
    code: Option<String>,
}

struct PythonRunSpec<'a> {
    mode: &'static str,
    script_args: &'a [String],
    args_json: &'a str,
    python: Option<&'a str>,
    uv: bool,
    timeout: Option<u64>,
}

struct ProcessOutcome {
    exit_code: i32,
    stdout: String,
    stderr: String,
    timed_out: bool,
    interrupted: bool,
}

pub fn dispatch(ctx: &RuntimeContext, action: ScriptCommand) -> Result<(), CliError> {
    match action {
        ScriptCommand::Run(args) => cmd_run(ctx, args),
        ScriptCommand::Eval(args) => cmd_eval(ctx, args),
        ScriptCommand::Load(args) => cmd_load(ctx, args),
        ScriptCommand::List => cmd_list(ctx),
        ScriptCommand::New(args) => cmd_new(ctx, args),
    }
}

fn cmd_run(ctx: &RuntimeContext, args: ScriptRunArgs) -> Result<(), CliError> {
    let args_json = parse_kv_args(&args.kv_args)?;
    let endpoint = resolve_session_endpoint(ctx, args.binary.as_deref(), args.project.as_deref())?;
    let project = args
        .project
        .as_deref()
        .map(project_scripts_dir)
        .or_else(|| {
            endpoint
                .project
                .as_deref()
                .map(|path| project_scripts_dir(Path::new(path)))
        });
    let script = match resolve_script(ctx, project.as_deref(), &args.script) {
        Ok(script) => script,
        Err(err) => {
            cleanup_endpoint(endpoint);
            return Err(err);
        }
    };
    let mode = if script.path.is_some() {
        "file"
    } else {
        "eval"
    };
    let result = execute_and_report(
        ctx,
        &endpoint,
        script,
        PythonRunSpec {
            mode,
            script_args: &args.script_args,
            args_json: &args_json,
            python: args.python.as_deref(),
            uv: args.uv,
            timeout: args.timeout,
        },
        "script.run",
    );
    cleanup_endpoint(endpoint);
    result
}

fn cmd_eval(ctx: &RuntimeContext, args: ScriptEvalArgs) -> Result<(), CliError> {
    let args_json = parse_kv_args(&args.kv_args)?;
    let code = if args.code == "-" {
        let mut buffer = String::new();
        std::io::stdin()
            .read_to_string(&mut buffer)
            .map_err(|e| CliError::runtime_failure(format!("failed to read stdin: {e}")))?;
        buffer
    } else {
        args.code
    };
    let endpoint = resolve_session_endpoint(ctx, args.binary.as_deref(), args.project.as_deref())?;
    let script = ResolvedScript {
        display_name: "<eval>".to_string(),
        path: None,
        code: Some(code),
    };
    let result = execute_and_report(
        ctx,
        &endpoint,
        script,
        PythonRunSpec {
            mode: "eval",
            script_args: &[],
            args_json: &args_json,
            python: args.python.as_deref(),
            uv: args.uv,
            timeout: args.timeout,
        },
        "script.eval",
    );
    cleanup_endpoint(endpoint);
    result
}

fn execute_and_report(
    ctx: &RuntimeContext,
    endpoint: &SessionEndpoint,
    script: ResolvedScript,
    spec: PythonRunSpec<'_>,
    command_id: &str,
) -> Result<(), CliError> {
    let code = script.code.clone();
    let path = script.path.clone();
    let display_name = script.display_name.clone();

    let before_edits = fetch_snapshot(endpoint).map(|snapshot| snapshot.edit_count);
    let started = Instant::now();
    let outcome = run_python_process(
        ctx,
        endpoint,
        &spec,
        path.as_deref(),
        code.as_deref(),
        &display_name,
    )?;
    let elapsed_ms = started.elapsed().as_millis() as u64;
    let after_edits = fetch_snapshot(endpoint).map(|snapshot| snapshot.edit_count);
    let edits_applied = match (before_edits, after_edits) {
        (Some(before), Some(after)) => after.saturating_sub(before),
        _ => 0,
    };
    let (stdout, result) = split_event_stream(&outcome.stdout);
    let ok = outcome.exit_code == 0 && !outcome.timed_out && !outcome.interrupted;
    let payload = ScriptRunPayload {
        ok,
        exit_code: outcome.exit_code,
        elapsed_ms,
        session: Some(endpoint.session_id.clone()),
        session_kind: Some(endpoint.kind.clone()),
        script: display_name,
        result,
        stdout: stdout.clone(),
        stderr: outcome.stderr.clone(),
        edits_applied,
    };

    if ctx.output.json {
        ctx.output.emit_json(command_id, &payload)?;
    } else {
        if !stdout.is_empty() {
            let mut out = std::io::stdout().lock();
            let _ = out.write_all(stdout.as_bytes());
            if !stdout.ends_with('\n') {
                let _ = out.write_all(b"\n");
            }
        }
        if !outcome.stderr.is_empty() {
            let mut err = std::io::stderr().lock();
            let _ = err.write_all(outcome.stderr.as_bytes());
            if !outcome.stderr.ends_with('\n') {
                let _ = err.write_all(b"\n");
            }
        }
        if outcome.timed_out && !ctx.output.quiet {
            eprintln!("script timed out and its process tree was terminated");
        } else if outcome.interrupted && !ctx.output.quiet {
            eprintln!("script interrupted and its process tree was terminated");
        }
    }

    if ok {
        Ok(())
    } else {
        Err(CliError::runtime_failure("script process failed")
            .with_code("script_exit")
            .with_details(json!({ "exit_code": payload.exit_code })))
    }
}

fn resolve_session_endpoint(
    ctx: &RuntimeContext,
    binary: Option<&Path>,
    project: Option<&Path>,
) -> Result<SessionEndpoint, CliError> {
    if let Some(target) = binary.or(project) {
        if !target.exists() {
            return Err(CliError::not_found(format!(
                "target '{}' does not exist",
                target.display()
            )));
        }
        let conn = DaemonClient::ensure_running(ctx, None)?;
        let open: SessionOpenPayload = conn.request(
            DaemonRequest::Open {
                target: target.display().to_string(),
                name: Some(format!("script-{}", std::process::id())),
                mode: "balanced".to_string(),
                threads: None,
                pdb: None,
                read_only: false,
                debug_policy: "off".to_string(),
                debug_allow_launch: false,
                debug_allow_attach: false,
                engine_override: ctx.engine_override.clone(),
                engine_path_override: ctx
                    .engine_path_override
                    .as_ref()
                    .map(|path| path.display().to_string()),
                new_session: true,
            },
            OPEN_TIMEOUT,
        )?;
        let endpoint: WorkerEndpointPayload = conn.request(
            DaemonRequest::WorkerEndpoint {
                session: Some(open.id.clone()),
            },
            CONTROL_TIMEOUT,
        )?;
        return Ok(SessionEndpoint {
            addr: endpoint.addr,
            token: endpoint.token,
            session_id: endpoint.session_id,
            kind: "standalone".to_string(),
            project: open.project,
            cleanup: Some((conn, open.id)),
        });
    }

    let (info, _, _) = inspect_session_attach(ctx, None, false)?;
    if info.kind == "desktop" {
        let descriptor = discover_desktop_sessions(ctx)
            .into_iter()
            .find(|session| session.descriptor.id == info.id)
            .map(|session| session.descriptor)
            .ok_or_else(|| {
                CliError::not_found(format!(
                    "Desktop session '{}' is no longer available",
                    info.id
                ))
            })?;
        return Ok(SessionEndpoint {
            addr: descriptor.addr,
            token: descriptor.token,
            session_id: descriptor.id,
            kind: "desktop".to_string(),
            project: descriptor.project,
            cleanup: None,
        });
    }

    let conn = DaemonClient::try_connect(ctx)
        .ok_or_else(|| CliError::runtime_failure("headless session daemon is not reachable"))?;
    let endpoint: WorkerEndpointPayload = conn.request(
        DaemonRequest::WorkerEndpoint {
            session: Some(info.id.clone()),
        },
        CONTROL_TIMEOUT,
    )?;
    Ok(SessionEndpoint {
        addr: endpoint.addr,
        token: endpoint.token,
        session_id: endpoint.session_id,
        kind: info.kind,
        project: info.project,
        cleanup: None,
    })
}

fn cleanup_endpoint(mut endpoint: SessionEndpoint) {
    if let Some((conn, session_id)) = endpoint.cleanup.take() {
        let _ = conn.request::<Value>(
            DaemonRequest::Close {
                session: Some(session_id),
                all: false,
                save: false,
                discard: true,
                out: None,
            },
            CONTROL_TIMEOUT,
        );
    }
}

fn fetch_snapshot(endpoint: &SessionEndpoint) -> Option<SessionSnapshot> {
    let mut connection = WorkerConnection::connect(&endpoint.addr, &endpoint.token).ok()?;
    connection
        .request::<SessionSnapshot>(WorkerRequest::Snapshot, SNAPSHOT_TIMEOUT)
        .ok()
}

fn resolve_script(
    ctx: &RuntimeContext,
    project_scripts: Option<&Path>,
    name: &str,
) -> Result<ResolvedScript, CliError> {
    let direct = Path::new(name);
    if direct.is_file() {
        let path = fs::canonicalize(direct).unwrap_or_else(|_| direct.to_path_buf());
        return Ok(ResolvedScript {
            display_name: file_stem(&path),
            path: Some(path),
            code: None,
        });
    }
    if name.ends_with(".py") || name.contains('/') || name.contains('\\') {
        return Err(CliError::not_found(format!(
            "script file '{name}' not found"
        )));
    }
    let file_name = format!("{name}.py");
    if let Some(dir) = project_scripts {
        let candidate = dir.join(&file_name);
        if candidate.is_file() {
            let path = fs::canonicalize(&candidate).unwrap_or(candidate);
            return Ok(ResolvedScript {
                display_name: name.to_string(),
                path: Some(path),
                code: None,
            });
        }
    }
    let global = ctx.layout.scripts_dir().join(&file_name);
    if global.is_file() {
        let path = fs::canonicalize(&global).unwrap_or(global);
        return Ok(ResolvedScript {
            display_name: name.to_string(),
            path: Some(path),
            code: None,
        });
    }
    if let Some(template) = template_by_name(name) {
        return Ok(ResolvedScript {
            display_name: name.to_string(),
            path: None,
            code: Some(render_template(template, name)),
        });
    }
    Err(CliError::not_found(format!(
        "no script named '{name}' found in the active project, global library, or built-in templates"
    ))
    .with_remediation("Pass a script path or run `gdk script list --json`."))
}

fn cmd_load(ctx: &RuntimeContext, args: ScriptLoadArgs) -> Result<(), CliError> {
    if !args.file.is_file() {
        return Err(CliError::not_found(format!(
            "script file '{}' not found",
            args.file.display()
        )));
    }
    let metadata = fs::metadata(&args.file).map_err(|e| {
        CliError::runtime_failure(format!("failed to inspect '{}': {e}", args.file.display()))
    })?;
    if metadata.len() > MAX_SCRIPT_BYTES {
        return Err(CliError::invalid_usage(format!(
            "script exceeds the maximum size of {MAX_SCRIPT_BYTES} bytes"
        )));
    }
    let bytes = fs::read(&args.file).map_err(|e| {
        CliError::runtime_failure(format!("failed to read '{}': {e}", args.file.display()))
    })?;
    let _source = String::from_utf8(bytes.clone()).map_err(|_| {
        CliError::invalid_usage(format!(
            "script '{}' is not valid UTF-8",
            args.file.display()
        ))
    })?;
    let inspection = inspect_script_files(std::slice::from_ref(&args.file))?
        .into_iter()
        .next()
        .ok_or_else(|| CliError::runtime_failure("script inspection returned no result"))?;
    if !inspection.valid {
        return Err(CliError::invalid_usage(format!(
            "invalid Python script: {}",
            inspection
                .error
                .unwrap_or_else(|| "syntax error".to_string())
        )));
    }
    if !inspection.metadata_valid {
        return Err(CliError::invalid_usage(format!(
            "invalid @gdk.script metadata: {}",
            inspection
                .error
                .unwrap_or_else(|| "metadata must use string literals".to_string())
        )));
    }
    let fallback_name = file_stem(&args.file);
    let name = args
        .name
        .clone()
        .or_else(|| (!inspection.name.is_empty()).then(|| inspection.name.clone()))
        .unwrap_or(fallback_name);
    let name = validate_script_name(&name)?;
    let (scope, dir) = target_scope_dir(ctx, args.global, args.project)?;
    fs::create_dir_all(&dir).map_err(|e| {
        CliError::runtime_failure(format!(
            "failed to create scripts directory '{}': {e}",
            dir.display()
        ))
    })?;
    let target = dir.join(format!("{name}.py"));
    fs::write(&target, &bytes).map_err(|e| {
        CliError::runtime_failure(format!("failed to write '{}': {e}", target.display()))
    })?;
    let payload = ScriptLoadPayload {
        name,
        path: target.display().to_string(),
        scope,
        description: inspection.description,
        entrypoint: inspection.entrypoint,
        parameters: inspection.parameters,
        syntax_valid: true,
        metadata_valid: true,
    };
    if ctx.output.json {
        return ctx.output.emit_json("script.load", &payload);
    }
    ctx.output.emit_text(&format!(
        "Loaded script '{}' into {} library: {}",
        payload.name, payload.scope, payload.path
    ))
}

fn cmd_list(ctx: &RuntimeContext) -> Result<(), CliError> {
    let project_path = active_project_path(ctx, false)?;
    let project_scripts = project_path
        .as_deref()
        .map(|path| project_scripts_dir(Path::new(path)));
    let global_dir = ctx.layout.scripts_dir();
    let mut descriptors = Vec::new();
    if let Some(dir) = project_scripts.as_deref() {
        descriptors.extend(describe_directory(dir, "project")?);
    }
    descriptors.extend(describe_directory(&global_dir, "global")?);
    for template in [
        ScriptTemplate::Decrypt,
        ScriptTemplate::Xrefs,
        ScriptTemplate::Rename,
        ScriptTemplate::Struct,
        ScriptTemplate::Blank,
    ] {
        let description = template_description(template);
        let parameters = vec!["session".to_string()];
        descriptors.push(ScriptDescriptor {
            name: template.as_str().to_string(),
            source: "built-in".to_string(),
            path: None,
            description: description.to_string(),
            entrypoint: Some("main".to_string()),
            signature: "(session)".to_string(),
            parameters,
        });
    }
    let payload = ScriptListPayload {
        project: project_path,
        global_dir: global_dir.display().to_string(),
        scripts: descriptors,
    };
    if ctx.output.json {
        return ctx.output.emit_json("script.list", &payload);
    }
    if payload.scripts.is_empty() {
        return ctx.output.emit_text("No scripts found.");
    }
    let lines: Vec<String> = payload
        .scripts
        .iter()
        .map(|script| {
            format!(
                "{:<20} {:<9} {}{}",
                script.name,
                script.source,
                script.signature,
                if script.description.is_empty() {
                    String::new()
                } else {
                    format!("  {}", script.description)
                }
            )
        })
        .collect();
    ctx.output.emit_text(&lines.join("\n"))
}

fn cmd_new(ctx: &RuntimeContext, args: ScriptNewArgs) -> Result<(), CliError> {
    let name = validate_script_name(&args.name)?;
    let (scope, dir) = target_scope_dir(ctx, args.global, args.project)?;
    fs::create_dir_all(&dir).map_err(|e| {
        CliError::runtime_failure(format!(
            "failed to create scripts directory '{}': {e}",
            dir.display()
        ))
    })?;
    let target = dir.join(format!("{name}.py"));
    if target.exists() {
        return Err(CliError::invalid_usage(format!(
            "script '{}' already exists at {}",
            name,
            target.display()
        )));
    }
    let source = render_template(args.template, &name);
    fs::write(&target, source).map_err(|e| {
        CliError::runtime_failure(format!("failed to write '{}': {e}", target.display()))
    })?;
    let payload = ScriptNewPayload {
        name,
        path: target.display().to_string(),
        scope,
        template: args.template.as_str().to_string(),
        description: template_description(args.template).to_string(),
        created: true,
    };
    if ctx.output.json {
        return ctx.output.emit_json("script.new", &payload);
    }
    ctx.output.emit_text(&format!(
        "Created {} script '{}' at {}",
        payload.template, payload.name, payload.path
    ))
}

fn active_project_path(ctx: &RuntimeContext, required: bool) -> Result<Option<String>, CliError> {
    match inspect_session_attach(ctx, None, false) {
        Ok((info, _, _)) => Ok(info.project),
        Err(err) if required || ctx.session.is_some() => Err(err),
        Err(_) => Ok(None),
    }
}

fn target_scope_dir(
    ctx: &RuntimeContext,
    global: bool,
    project: bool,
) -> Result<(String, PathBuf), CliError> {
    if global {
        return Ok(("global".to_string(), ctx.layout.scripts_dir()));
    }
    let project_path = active_project_path(ctx, project)?;
    if project {
        let path = project_path.ok_or_else(|| {
            CliError::not_found("no active project session found").with_remediation(
                "Pass `--session <id|name>` for a project session or use `--global`.",
            )
        })?;
        return Ok(("project".to_string(), project_scripts_dir(Path::new(&path))));
    }
    if let Some(path) = project_path {
        return Ok(("project".to_string(), project_scripts_dir(Path::new(&path))));
    }
    Ok(("global".to_string(), ctx.layout.scripts_dir()))
}

fn project_scripts_dir(project: &Path) -> PathBuf {
    if project.is_dir() {
        project.join("scripts")
    } else {
        project
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("scripts")
    }
}

fn describe_directory(dir: &Path, source: &str) -> Result<Vec<ScriptDescriptor>, CliError> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| {
            CliError::runtime_failure(format!(
                "failed to read scripts directory '{}': {e}",
                dir.display()
            ))
        })?
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_file()
                && path
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("py"))
        })
        .collect();
    files.sort();
    if files.is_empty() {
        return Ok(Vec::new());
    }
    let inspections = inspect_script_files(&files)?;
    let mut descriptors = Vec::new();
    for (path, inspection) in files.iter().zip(inspections) {
        let name = file_stem(path);
        let description = if inspection.valid && inspection.metadata_valid {
            inspection.description
        } else {
            format!(
                "invalid: {}",
                inspection
                    .error
                    .unwrap_or_else(|| "syntax error".to_string())
            )
        };
        let signature = format!("({})", inspection.parameters.join(", "));
        descriptors.push(ScriptDescriptor {
            name,
            source: source.to_string(),
            path: Some(path.display().to_string()),
            description,
            entrypoint: inspection.entrypoint,
            parameters: inspection.parameters,
            signature,
        });
    }
    Ok(descriptors)
}

fn inspect_script_files(files: &[PathBuf]) -> Result<Vec<ScriptInspection>, CliError> {
    if files.is_empty() {
        return Ok(Vec::new());
    }
    let python = resolve_python(None);
    let mut command = Command::new(&python);
    command.arg("-c").arg(SCRIPT_INSPECT);
    for file in files {
        command.arg(file);
    }
    let output = command.output().map_err(|e| {
        CliError::runtime_failure(format!(
            "failed to launch Python interpreter '{python}': {e}"
        ))
        .with_remediation(
            "Install Python 3, ensure `python` / `python3` is on PATH, or set `GDK_PYTHON`.",
        )
    })?;
    if !output.status.success() {
        return Err(CliError::runtime_failure(format!(
            "Python script inspection failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    serde_json::from_slice(&output.stdout).map_err(|e| {
        CliError::runtime_failure(format!("failed to decode script inspection output: {e}"))
    })
}

fn run_python_process(
    ctx: &RuntimeContext,
    endpoint: &SessionEndpoint,
    spec: &PythonRunSpec<'_>,
    path: Option<&Path>,
    eval_code: Option<&str>,
    script_name: &str,
) -> Result<ProcessOutcome, CliError> {
    let (dependencies, requires_python) = if spec.uv {
        if let Some(path) = path {
            match fs::read_to_string(path) {
                Ok(source) => parse_pep723(&source),
                Err(_) => (Vec::new(), None),
            }
        } else {
            (Vec::new(), None)
        }
    } else {
        (Vec::new(), None)
    };

    let mut command = if spec.uv {
        let mut command = Command::new("uv");
        command.arg("run");
        if let Some(python) = spec.python.map(str::trim).filter(|value| !value.is_empty()) {
            command.arg("--python").arg(python);
        } else if let Some(requirement) = requires_python.as_deref() {
            command.arg("--python").arg(requirement);
        }
        for dependency in &dependencies {
            command.arg("--with").arg(dependency);
        }
        command.arg("python").arg("-c").arg(SCRIPT_BOOTSTRAP);
        command
    } else {
        let python = resolve_python(spec.python);
        let mut command = Command::new(python);
        command.arg("-c").arg(SCRIPT_BOOTSTRAP);
        command
    };

    if spec.mode == "file" {
        let path = path.ok_or_else(|| {
            CliError::runtime_failure("internal error: file script path is missing")
        })?;
        command.arg(path);
        command.args(spec.script_args);
    } else {
        command.args(spec.script_args);
    }

    command
        .env("GDK_IPC_ADDR", &endpoint.addr)
        .env("GDK_IPC_TOKEN", &endpoint.token)
        .env("GDK_SESSION_ID", &endpoint.session_id)
        .env("GDK_SESSION_KIND", &endpoint.kind)
        .env("GDK_SCRIPT_ARGS_JSON", spec.args_json)
        .env("GDK_SCRIPT_MODE", spec.mode)
        .env("GDK_SCRIPT_NAME", script_name)
        .env("GDK_DATA_DIR", ctx.layout.root())
        .stdin(if spec.mode == "eval" {
            Stdio::piped()
        } else {
            Stdio::inherit()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        command.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
    }

    let mut child = command.spawn().map_err(|e| {
        CliError::runtime_failure(format!("failed to launch Python script: {e}")).with_remediation(
            "Install Python 3 and the `gdkre` package (`pip install gdkre`), or pass `--python <exe>`.",
        )
    })?;
    if spec.mode == "eval"
        && let Some(mut stdin) = child.stdin.take()
    {
        let code = eval_code.unwrap_or("");
        let _ = stdin.write_all(code.as_bytes());
    }
    let stdout_handle = child.stdout.take().map(|mut stream| {
        thread::spawn(move || {
            let mut buffer = Vec::new();
            let _ = stream.read_to_end(&mut buffer);
            buffer
        })
    });
    let stderr_handle = child.stderr.take().map(|mut stream| {
        thread::spawn(move || {
            let mut buffer = Vec::new();
            let _ = stream.read_to_end(&mut buffer);
            buffer
        })
    });

    SCRIPT_INTERRUPTED.store(false, Ordering::SeqCst);
    let _ = ctrlc::set_handler(|| {
        SCRIPT_INTERRUPTED.store(true, Ordering::SeqCst);
    });
    let started = Instant::now();
    let mut timed_out = false;
    let mut interrupted = false;
    let exit_code = loop {
        if let Some(status) = child.try_wait().map_err(|e| {
            CliError::runtime_failure(format!("failed to wait for Python script: {e}"))
        })? {
            break status.code().unwrap_or(1);
        }
        if SCRIPT_INTERRUPTED.load(Ordering::SeqCst) {
            interrupted = true;
            terminate_process_tree(&mut child);
            break 130;
        }
        if let Some(limit) = spec.timeout
            && started.elapsed() >= Duration::from_secs(limit)
        {
            timed_out = true;
            terminate_process_tree(&mut child);
            break 124;
        }
        thread::sleep(Duration::from_millis(20));
    };
    let stdout = stdout_handle
        .and_then(|handle| handle.join().ok())
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default();
    let stderr = stderr_handle
        .and_then(|handle| handle.join().ok())
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default();
    Ok(ProcessOutcome {
        exit_code,
        stdout,
        stderr,
        timed_out,
        interrupted,
    })
}

fn terminate_process_tree(child: &mut Child) {
    let pid = child.id();
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-KILL", &format!("-{pid}")])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn split_event_stream(stdout: &str) -> (String, Value) {
    let mut logs = String::new();
    let mut result = Value::Null;
    for line in stdout.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if let Some(rest) = trimmed.strip_prefix(EVENT_MARKER) {
            if let Ok(event) = serde_json::from_str::<Value>(rest)
                && event.get("kind").and_then(Value::as_str) == Some("result")
            {
                result = event.get("payload").cloned().unwrap_or(Value::Null);
            }
            continue;
        }
        logs.push_str(line);
    }
    (logs, result)
}

fn parse_kv_args(raw: &[String]) -> Result<String, CliError> {
    let mut map = Map::new();
    for item in raw {
        let Some((key, value)) = item.split_once('=') else {
            return Err(CliError::invalid_usage(format!(
                "invalid --arg '{item}'; expected key=value"
            )));
        };
        let key = key.trim();
        if key.is_empty() {
            return Err(CliError::invalid_usage(format!(
                "invalid --arg '{item}'; key cannot be empty"
            )));
        }
        let parsed = serde_json::from_str::<Value>(value)
            .unwrap_or_else(|_| Value::String(value.to_string()));
        map.insert(key.to_string(), parsed);
    }
    Ok(Value::Object(map).to_string())
}

fn parse_pep723(source: &str) -> (Vec<String>, Option<String>) {
    let mut in_block = false;
    let mut in_dependencies = false;
    let mut dependencies = Vec::new();
    let mut requires_python = None;
    for line in source.lines() {
        let trimmed = line.trim_start();
        let content = trimmed
            .strip_prefix('#')
            .map(str::trim_start)
            .unwrap_or(trimmed);
        if content == "/// script" {
            in_block = true;
            continue;
        }
        if in_block && content == "///" {
            break;
        }
        if !in_block {
            continue;
        }
        if let Some(rest) = content.strip_prefix("requires-python")
            && let Some(eq) = rest.find('=')
        {
            requires_python = first_quoted(rest[eq + 1..].trim());
            continue;
        }
        if let Some(rest) = content.strip_prefix("dependencies")
            && let Some(eq) = rest.find('=')
        {
            in_dependencies = true;
            let tail = &rest[eq + 1..];
            dependencies.extend(quoted_strings(tail));
            if tail.contains(']') {
                in_dependencies = false;
            }
            continue;
        }
        if in_dependencies {
            dependencies.extend(quoted_strings(content));
            if content.contains(']') {
                in_dependencies = false;
            }
        }
    }
    (dependencies, requires_python)
}

fn first_quoted(text: &str) -> Option<String> {
    quoted_strings(text).into_iter().next()
}

fn quoted_strings(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quote = None;
    let mut escaped = false;
    for ch in text.chars() {
        if let Some(active) = quote {
            if escaped {
                current.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == active {
                out.push(std::mem::take(&mut current));
                quote = None;
            } else {
                current.push(ch);
            }
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
        }
    }
    out
}

fn resolve_python(explicit: Option<&str>) -> String {
    if let Some(value) = explicit.map(str::trim).filter(|value| !value.is_empty()) {
        return value.to_string();
    }
    if let Ok(value) = env::var("GDK_PYTHON")
        && !value.trim().is_empty()
    {
        return value.trim().to_string();
    }
    for candidate in ["python3", "python"] {
        if Command::new(candidate)
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
        {
            return candidate.to_string();
        }
    }
    "python".to_string()
}

fn validate_script_name(raw: &str) -> Result<String, CliError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 96
        || trimmed.starts_with('.')
        || trimmed.ends_with('.')
        || trimmed.contains("..")
        || !trimmed
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(CliError::invalid_usage(format!(
            "invalid script name '{raw}'; use letters, digits, '.', '-', or '_'"
        )));
    }
    Ok(trimmed.to_string())
}

fn file_stem(path: &Path) -> String {
    path.file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or("script")
        .to_string()
}

fn template_by_name(name: &str) -> Option<ScriptTemplate> {
    match name.trim().to_ascii_lowercase().as_str() {
        "decrypt" => Some(ScriptTemplate::Decrypt),
        "xrefs" => Some(ScriptTemplate::Xrefs),
        "rename" => Some(ScriptTemplate::Rename),
        "struct" => Some(ScriptTemplate::Struct),
        "blank" => Some(ScriptTemplate::Blank),
        _ => None,
    }
}

fn template_description(template: ScriptTemplate) -> &'static str {
    match template {
        ScriptTemplate::Decrypt => "Decode XOR-obfuscated bytes from the active session",
        ScriptTemplate::Xrefs => "Export a call graph for functions in the active session",
        ScriptTemplate::Rename => "Rename a symbol and attach a comment atomically",
        ScriptTemplate::Struct => "Define and apply a C struct type atomically",
        ScriptTemplate::Blank => "Minimal typed GDK script scaffold",
    }
}

fn render_template(template: ScriptTemplate, name: &str) -> String {
    let body = match template {
        ScriptTemplate::Decrypt => {
            r#"
import json
import os

import gdk


@gdk.script("__NAME__", description="Decode XOR-obfuscated bytes from the active session")
def main(session: gdk.Session) -> None:
    args = json.loads(os.environ.get("GDK_SCRIPT_ARGS_JSON", "{}"))
    target = args.get("target", "entry")
    length = int(args.get("length", 16))
    key = int(str(args.get("key", 0)), 0)
    encoded = session.read(target, length)
    decoded = bytes(byte ^ key for byte in encoded)
    gdk.emit_result({"decoded_hex": decoded.hex()})
"#
        }
        ScriptTemplate::Xrefs => {
            r#"
import json
import os

import gdk


@gdk.script("__NAME__", description="Export a call graph for functions in the active session")
def main(session: gdk.Session) -> None:
    args = json.loads(os.environ.get("GDK_SCRIPT_ARGS_JSON", "{}"))
    limit = int(args.get("limit", 50))
    graph = {}
    for index, function in enumerate(session.functions):
        if index >= limit:
            break
        graph[function.name] = [str(edge["target"]) for edge in function.callees()]
    gdk.emit_result(graph)
"#
        }
        ScriptTemplate::Rename => {
            r#"
import json
import os

import gdk


@gdk.script("__NAME__", description="Rename a symbol and attach a comment atomically")
def main(session: gdk.Session) -> None:
    args = json.loads(os.environ.get("GDK_SCRIPT_ARGS_JSON", "{}"))
    target = args.get("target", "entry")
    new_name = args.get("name", "renamed_symbol")
    with session.transaction("Rename from script") as transaction:
        transaction.rename(target, new_name)
        transaction.comment(target, "Renamed by script")
    gdk.emit_result({"renamed": new_name})
"#
        }
        ScriptTemplate::Struct => {
            r#"
import json
import os

import gdk


@gdk.script("__NAME__", description="Define and apply a C struct type atomically")
def main(session: gdk.Session) -> None:
    args = json.loads(os.environ.get("GDK_SCRIPT_ARGS_JSON", "{}"))
    target = args.get("target", "entry")
    c_type = args.get("type", "struct Example")
    declaration = args.get("declaration", "struct Example { int value; };")
    with session.transaction("Apply type from script") as transaction:
        transaction.define_types(declaration)
        transaction.apply_type(target, c_type)
        transaction.comment(target, f"Applied {c_type}")
    gdk.emit_result({"applied_type": c_type})
"#
        }
        ScriptTemplate::Blank => {
            r#"
import gdk


@gdk.script("__NAME__", description="Minimal typed GDK script scaffold")
def main(session: gdk.Session) -> None:
    gdk.emit_result({"functions": len(session.functions)})
"#
        }
    };
    format!(
        "\"\"\"{}.\"\"\"\n\nfrom __future__ import annotations\n{}",
        template_description(template),
        body.trim_start_matches('\n').replace("__NAME__", name)
    )
}
