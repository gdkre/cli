//! Reverse-engineering dissection commands backed dynamically by `gdk-api`
//! (`analyze`, `info`, `sections`, `functions`, `symbols`, `strings`, `disasm`,
//! `decompile`, `lift`, `xrefs`, `diff`).
//!
//! When a headless session is targeted (`--session`, `GDK_SESSION`, omitted binary
//! with a single open session, or a binary path matching an open warm session),
//! read commands route directly through the warm session worker without
//! re-opening or re-analyzing the binary cold.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Instant;

use gdk_api::{
    AnalysisOptions, BinaryDiffOptions, DataFindingKind, DecompileOptions, DiffStatus, Engine,
    ILTier, Image, XrefDirection,
};
use serde::de::DeserializeOwned;

use crate::RuntimeContext;
use crate::cli::{AnalysisMode, DecompileTier, DiffStatusFilter, SymbolKindFilter, XrefDirFilter};
use crate::commands::engine;
use crate::output::{CliError, CliExitCode};
use crate::schema::{
    ActiveComponentInfo, AnalyzePayload, BinaryInfoPayload, DecompileEntryPayload,
    DecompilePayload, DiffMatchItem, DiffPayload, DisasmInstructionItem, DisasmPayload,
    FunctionItem, FunctionsPayload, LiftDiagnosticsPayload, SectionItem, SectionsPayload,
    StringItem, StringsPayload, SymbolItem, SymbolsPayload, XrefItem, XrefsPayload,
};
use crate::session::client::DaemonClient;
use crate::session::protocol::WorkerRequest;

/// Loads the active (or `--engine-path` / `--engine-version` overridden) `gdk-engine` shared library.
pub fn load_active_engine(ctx: &RuntimeContext) -> Result<(Engine, ActiveComponentInfo), CliError> {
    let active = engine::resolve_active_engine(ctx).ok_or_else(|| {
        if let Some(override_path) = &ctx.engine_path_override {
            CliError::not_found(format!(
                "gdk-engine override path not found: {}",
                override_path.display()
            ))
            .with_remediation(
                "Pass a valid path to the backend shared library or directory containing it via `--engine-path` or `GDK_ENGINE_PATH`.",
            )
        } else if let Some(pin) = &ctx.engine_override {
            CliError::not_found(format!("gdk-engine v{pin} is not installed"))
                .with_remediation(format!("Run `gdk engine install {pin}` first."))
        } else {
            CliError::not_found("no gdk-engine installation found")
                .with_remediation("Run `gdk engine install latest` first.")
        }
    })?;

    let engine = Engine::load_from(Path::new(&active.path)).map_err(|err| {
        CliError::from_api_error(err).with_remediation(
            "Verify the installed engine with `gdk doctor --json` or reinstall via `gdk engine install latest`.",
        )
    })?;
    let _ = engine.initialize();
    engine.check_license().map_err(CliError::from_api_error)?;
    Ok((engine, active))
}

fn ensure_binary_exists(path: &Path) -> Result<(), CliError> {
    if !path.is_file() {
        return Err(CliError::not_found(format!(
            "target binary does not exist: {}",
            path.display()
        )));
    }
    Ok(())
}

pub(crate) fn options_for_mode(mode: AnalysisMode, threads: Option<u32>) -> AnalysisOptions {
    let mut opts = AnalysisOptions::default();
    match mode {
        AnalysisMode::Fast => {
            opts.fast_function_sizing = true;
            opts.pointer_scan = false;
        }
        AnalysisMode::Balanced => {}
        AnalysisMode::Deep => {
            opts.fast_function_sizing = false;
            opts.pointer_scan = true;
            opts.control_flow = true;
            opts.references = true;
            opts.strings = true;
        }
    }
    if let Some(t) = threads {
        opts.threads = t.max(1);
    }
    opts
}

fn open_and_analyze(
    ctx: &RuntimeContext,
    binary: &Path,
    mode: AnalysisMode,
    threads: Option<u32>,
    pdb: Option<&Path>,
) -> Result<(ActiveComponentInfo, Image, u64), CliError> {
    ensure_binary_exists(binary)?;
    let (engine, active) = load_active_engine(ctx)?;
    let mut image = engine.open(binary).map_err(CliError::from_api_error)?;

    if let Some(pdb_path) = pdb {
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

    let opts = options_for_mode(mode, threads);
    ctx.output.log_info(&format!(
        "Analyzing {} with gdk-engine v{} [{}]...",
        binary.display(),
        active.version,
        active.source
    ));
    let start = Instant::now();
    image
        .analyze_with_options(opts, |_phase, _done, _total, _unit| {})
        .map_err(CliError::from_api_error)?;
    let elapsed_ms = start.elapsed().as_millis() as u64;
    Ok((active, image, elapsed_ms))
}

/// Attempts to serve a read command from a warm headless session.
///
/// - If `--session`/`GDK_SESSION` is set or `binary` is omitted, a warm session is
///   mandatory (errors are returned directly).
/// - If `binary` is provided without `--session`, a warm session matching `binary`
///   is used when available; if no warm session matches, returns `Ok(None)` so the
///   caller falls back to cold analysis.
fn try_warm_read<T: DeserializeOwned>(
    ctx: &RuntimeContext,
    binary: Option<&Path>,
    req: WorkerRequest,
) -> Result<Option<T>, CliError> {
    let explicit_session = ctx.session.as_deref();
    let must_use_session = explicit_session.is_some() || binary.is_none();

    let Some(conn) = DaemonClient::try_connect(ctx) else {
        if must_use_session {
            let msg = match explicit_session {
                Some(sel) => format!(
                    "headless session '{sel}' not found (session daemon is not running)"
                ),
                None => "no binary path provided and no headless sessions are open".to_string(),
            };
            return Err(CliError::not_found(msg).with_remediation(
                "Open a session with `gdk open <binary-or-project.gdkp>` or pass a binary path.",
            ));
        }
        return Ok(None);
    };

    let binary_hint = if explicit_session.is_some() {
        None
    } else {
        binary.map(|p| {
            std::fs::canonicalize(p)
                .unwrap_or_else(|_| p.to_path_buf())
                .display()
                .to_string()
        })
    };

    match conn.forward_worker::<T>(explicit_session, binary_hint.as_deref(), req) {
        Ok(payload) => Ok(Some(payload)),
        Err(err) if !must_use_session && err.exit_code == CliExitCode::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

pub(crate) fn parse_address_literal(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        return u64::from_str_radix(hex, 16).ok();
    }
    if let Some(hex) = trimmed
        .strip_suffix('h')
        .or_else(|| trimmed.strip_suffix('H'))
    {
        return u64::from_str_radix(hex, 16).ok();
    }
    trimmed.parse::<u64>().ok()
}

fn resolve_target_va(image: &Image, target: &str) -> Result<u64, CliError> {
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

    let funcs = image.functions_slab().map_err(CliError::from_api_error)?;
    let mut exact = Vec::new();
    let mut ci_exact = Vec::new();
    let mut substr = Vec::new();
    let needle = trimmed.to_ascii_lowercase();
    for f in funcs.iter() {
        if f.name == trimmed {
            exact.push(f.address);
        } else if f.name.eq_ignore_ascii_case(trimmed) {
            ci_exact.push(f.address);
        } else if f.name.to_ascii_lowercase().contains(&needle) {
            substr.push((f.address, f.name.to_string()));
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

pub(crate) fn format_va(va: u64) -> String {
    format!("0x{va:x}")
}

pub(crate) fn arch_label(arch: gdk_api::Architecture) -> String {
    format!("{arch:?}")
}

pub(crate) fn build_info_payload(
    binary: &Path,
    engine_version: &str,
    image: &Image,
) -> Result<BinaryInfoPayload, CliError> {
    let summary = image.summary().map_err(CliError::from_api_error)?;
    Ok(BinaryInfoPayload {
        binary: binary.display().to_string(),
        engine_version: engine_version.to_string(),
        architecture: arch_label(summary.architecture),
        bitness: summary.bitness,
        image_base: format_va(summary.image_base),
        entry_point: summary.entry_point.map(format_va),
        section_count: summary.section_count,
        function_count: summary.function_count,
        data_finding_count: summary.data_finding_count,
    })
}

pub(crate) fn build_sections_payload(
    binary: &Path,
    image: &Image,
) -> Result<SectionsPayload, CliError> {
    let slab = image.sections().map_err(CliError::from_api_error)?;
    let sections: Vec<SectionItem> = slab
        .iter()
        .map(|s| SectionItem {
            name: s.name.to_string(),
            va: format_va(s.va),
            virtual_size: s.virtual_size,
            raw_offset: s.raw_offset,
            raw_size: s.raw_size,
            read: s.read,
            write: s.write,
            execute: s.execute,
        })
        .collect();
    Ok(SectionsPayload {
        binary: binary.display().to_string(),
        sections,
    })
}

pub(crate) fn build_functions_payload(
    binary: &Path,
    image: &Image,
    renames: Option<&BTreeMap<u64, String>>,
    filter: Option<&str>,
    offset: usize,
    limit: usize,
) -> Result<FunctionsPayload, CliError> {
    let slab = image.functions_slab().map_err(CliError::from_api_error)?;
    let needle = filter.map(|f| f.trim().to_ascii_lowercase());

    let mut matched = Vec::new();
    for f in slab.iter() {
        let name = renames
            .and_then(|m| m.get(&f.address))
            .map(String::as_str)
            .unwrap_or(f.name);
        if let Some(q) = &needle
            && !q.is_empty()
            && !name.to_ascii_lowercase().contains(q)
        {
            continue;
        }
        matched.push(FunctionItem {
            address: format_va(f.address),
            size: f.size,
            name: name.to_string(),
            is_entry_point: f.is_entry_point,
            is_thunk: f.is_thunk(),
            is_import: f.is_import(),
            is_export: f.is_export(),
        });
    }
    let total = matched.len();
    let functions: Vec<FunctionItem> = matched.into_iter().skip(offset).take(limit).collect();

    Ok(FunctionsPayload {
        binary: binary.display().to_string(),
        total,
        offset,
        limit,
        functions,
    })
}

pub(crate) fn build_symbols_payload(
    binary: &Path,
    image: &Image,
    kind: SymbolKindFilter,
    filter: Option<&str>,
    limit: usize,
) -> Result<SymbolsPayload, CliError> {
    let slab = image.data_findings().map_err(CliError::from_api_error)?;
    let needle = filter.map(|f| f.trim().to_ascii_lowercase());

    let mut matched = Vec::new();
    for d in slab.iter() {
        let kind_str = match d.kind {
            DataFindingKind::Import => "import",
            DataFindingKind::Export => "export",
            _ => continue,
        };
        if matches!(kind, SymbolKindFilter::Import) && d.kind != DataFindingKind::Import {
            continue;
        }
        if matches!(kind, SymbolKindFilter::Export) && d.kind != DataFindingKind::Export {
            continue;
        }
        if let Some(q) = &needle
            && !q.is_empty()
            && !d.name.to_ascii_lowercase().contains(q)
            && !d.value.to_ascii_lowercase().contains(q)
        {
            continue;
        }
        matched.push(SymbolItem {
            address: format_va(d.address),
            kind: kind_str.to_string(),
            name: d.name.to_string(),
            value: (!d.value.is_empty()).then(|| d.value.to_string()),
        });
    }
    let total = matched.len();
    let symbols: Vec<SymbolItem> = matched.into_iter().take(limit).collect();

    Ok(SymbolsPayload {
        binary: binary.display().to_string(),
        total,
        symbols,
    })
}

pub(crate) fn build_strings_payload(
    binary: &Path,
    image: &Image,
    filter: Option<&str>,
    min_len: usize,
    limit: usize,
) -> Result<StringsPayload, CliError> {
    let slab = image.data_findings().map_err(CliError::from_api_error)?;
    let needle = filter.map(|f| f.trim().to_ascii_lowercase());

    let mut matched = Vec::new();
    for d in slab.iter() {
        if d.kind != DataFindingKind::String {
            continue;
        }
        if d.value.len() < min_len {
            continue;
        }
        if let Some(q) = &needle
            && !q.is_empty()
            && !d.value.to_ascii_lowercase().contains(q)
        {
            continue;
        }
        matched.push(StringItem {
            address: format_va(d.address),
            size: d.size,
            encoding: d.encoding.to_string(),
            value: d.value.to_string(),
        });
    }
    let total = matched.len();
    let strings: Vec<StringItem> = matched.into_iter().take(limit).collect();

    Ok(StringsPayload {
        binary: binary.display().to_string(),
        total,
        strings,
    })
}

pub(crate) fn build_disasm_payload(
    binary: &Path,
    engine_version: &str,
    image: &Image,
    va: u64,
    count: Option<usize>,
) -> Result<DisasmPayload, CliError> {
    let disasm = match image.disassemble_function(va) {
        Ok(d) => d,
        Err(_) => {
            let max_insns = count.unwrap_or(64).max(1);
            image
                .disassemble_range(va, max_insns.saturating_mul(16), max_insns)
                .map_err(CliError::from_api_error)?
        }
    };

    let func_va = disasm.function_address();
    let iter = disasm.instructions().map(|i| {
        let hex_bytes = i
            .bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" ");
        DisasmInstructionItem {
            address: format_va(i.address),
            bytes: hex_bytes,
            mnemonic: i.mnemonic.to_string(),
            operands: i.operands.to_string(),
        }
    });
    let instructions: Vec<DisasmInstructionItem> = match count {
        Some(n) => iter.take(n).collect(),
        None => iter.collect(),
    };

    Ok(DisasmPayload {
        binary: binary.display().to_string(),
        engine_version: engine_version.to_string(),
        function_address: format_va(func_va),
        instruction_count: instructions.len(),
        instructions,
    })
}

fn is_llil_tier(tier: DecompileTier) -> bool {
    matches!(tier, DecompileTier::Llil | DecompileTier::LlilSsa)
}

fn to_api_il_tier(tier: DecompileTier) -> ILTier {
    match tier {
        DecompileTier::C => ILTier::PseudoC,
        DecompileTier::Cpp => ILTier::PseudoCpp,
        DecompileTier::Rust => ILTier::PseudoRust,
        DecompileTier::Hlil => ILTier::High,
        DecompileTier::HlilSsa => ILTier::HighSsa,
        DecompileTier::Mlil => ILTier::Med,
        DecompileTier::MlilSsa => ILTier::MedSsa,
        DecompileTier::Llil => ILTier::Low,
        DecompileTier::LlilSsa => ILTier::LowSsa,
    }
}

fn collect_llil_diagnostics(
    lines: &[String],
    source_va: &[Option<String>],
) -> LiftDiagnosticsPayload {
    let mut unsupported_count = 0u64;
    let mut block_count = 0u64;
    let mut unsupported_addresses = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("bb") && trimmed.ends_with(':') {
            block_count += 1;
        }
        if trimmed.starts_with("// unsupported:") {
            unsupported_count += 1;
            if let Some(Some(va)) = source_va.get(idx)
                && !unsupported_addresses.contains(va)
            {
                unsupported_addresses.push(va.clone());
            }
        }
    }
    LiftDiagnosticsPayload {
        complete: unsupported_count == 0,
        unsupported_count,
        validation_status: "ok".to_string(),
        block_count: Some(block_count),
        unsupported_addresses,
    }
}

pub(crate) fn build_decompile_payload(
    binary: &Path,
    engine_version: &str,
    image: &Image,
    targets: &[(u64, Option<String>)],
    tiers: &[DecompileTier],
    beautify: bool,
    raw: bool,
) -> Result<DecompilePayload, CliError> {
    let mut unique_tiers = Vec::new();
    for &t in tiers {
        if !unique_tiers.contains(&t) {
            unique_tiers.push(t);
        }
    }
    if unique_tiers.is_empty() {
        unique_tiers.push(DecompileTier::C);
    }

    let is_multi = targets.len() > 1 || unique_tiers.len() > 1;
    let mut entries = Vec::with_capacity(targets.len() * unique_tiers.len());
    for (va, name) in targets {
        let opts = DecompileOptions {
            function_name: name.clone(),
            beautify,
            raw_mode: raw,
            ..DecompileOptions::default()
        };
        for &tier in &unique_tiers {
            let il_tier = to_api_il_tier(tier);
            match image.decompile_function(*va, il_tier, &opts) {
                Ok(dec) => {
                    let signature = dec.signature().map(ToString::to_string);
                    let mut lines = Vec::new();
                    let mut source_va = Vec::new();
                    for line in dec.lines() {
                        lines.push(line.text.to_string());
                        source_va.push(line.address.map(format_va));
                    }
                    let diagnostics =
                        is_llil_tier(tier).then(|| collect_llil_diagnostics(&lines, &source_va));
                    entries.push(DecompileEntryPayload {
                        address: format_va(*va),
                        name: name.clone(),
                        tier: tier.as_str().to_string(),
                        raw,
                        signature,
                        lines,
                        source_va,
                        diagnostics,
                        error: None,
                    });
                }
                Err(err) if !is_multi => {
                    return Err(CliError::from_api_error(err));
                }
                Err(err) => {
                    entries.push(DecompileEntryPayload {
                        address: format_va(*va),
                        name: name.clone(),
                        tier: tier.as_str().to_string(),
                        raw,
                        signature: None,
                        lines: Vec::new(),
                        source_va: Vec::new(),
                        diagnostics: is_llil_tier(tier).then(|| LiftDiagnosticsPayload {
                            complete: false,
                            unsupported_count: 0,
                            validation_status: format!("error: {err}"),
                            block_count: None,
                            unsupported_addresses: Vec::new(),
                        }),
                        error: Some(err.to_string()),
                    });
                }
            }
        }
    }

    let Some(first) = entries.first() else {
        return Err(CliError::not_found("no functions matched decompile target"));
    };
    Ok(DecompilePayload {
        binary: binary.display().to_string(),
        engine_version: engine_version.to_string(),
        address: first.address.clone(),
        tier: first.tier.clone(),
        raw,
        signature: first.signature.clone(),
        lines: first.lines.clone(),
        source_va: first.source_va.clone(),
        diagnostics: first.diagnostics.clone(),
        results: if is_multi { entries } else { Vec::new() },
    })
}

pub(crate) fn build_xrefs_payload(
    binary: &Path,
    image: &Image,
    va: u64,
    direction: XrefDirFilter,
    limit: u32,
) -> Result<XrefsPayload, CliError> {
    let slab = image.xrefs(va, limit).map_err(CliError::from_api_error)?;
    let xrefs: Vec<XrefItem> = slab
        .iter()
        .filter(|x| match direction {
            XrefDirFilter::Both => true,
            XrefDirFilter::To => x.direction == XrefDirection::To,
            XrefDirFilter::From => x.direction == XrefDirection::From,
        })
        .map(|x| XrefItem {
            source: format_va(x.source_va),
            target: format_va(x.target_va),
            containing_function: x.containing_function.map(format_va),
            direction: match x.direction {
                XrefDirection::To => "to".to_string(),
                XrefDirection::From => "from".to_string(),
            },
            kind: format!("{:?}", x.kind).to_ascii_lowercase(),
        })
        .collect();

    Ok(XrefsPayload {
        binary: binary.display().to_string(),
        address: format_va(va),
        total: xrefs.len(),
        xrefs,
    })
}

pub fn cmd_analyze(
    ctx: &RuntimeContext,
    binary: &Path,
    mode: AnalysisMode,
    threads: Option<u32>,
    pdb: Option<&Path>,
) -> Result<(), CliError> {
    let (active, image, elapsed_ms) = open_and_analyze(ctx, binary, mode, threads, pdb)?;
    let summary = image.summary().map_err(CliError::from_api_error)?;

    let payload = AnalyzePayload {
        binary: binary.display().to_string(),
        engine_version: active.version,
        engine_source: active.source,
        mode: mode.as_str().to_string(),
        architecture: arch_label(summary.architecture),
        bitness: summary.bitness,
        image_base: format_va(summary.image_base),
        entry_point: summary.entry_point.map(format_va),
        section_count: summary.section_count,
        function_count: summary.function_count,
        data_finding_count: summary.data_finding_count,
        elapsed_ms,
    };

    if ctx.output.json {
        return ctx.output.emit_json("analyze", &payload);
    }
    ctx.output.emit_text(&format!(
        "Analyzed {} ({}, {}-bit) in {} ms\n  engine: v{} [{}]\n  image base: {}\n  entry point: {}\n  sections: {}, functions: {}, data findings: {}",
        payload.binary,
        payload.architecture,
        payload.bitness,
        payload.elapsed_ms,
        payload.engine_version,
        payload.engine_source,
        payload.image_base,
        payload.entry_point.as_deref().unwrap_or("none"),
        payload.section_count,
        payload.function_count,
        payload.data_finding_count,
    ))
}

pub fn cmd_info(ctx: &RuntimeContext, binary: Option<&Path>) -> Result<(), CliError> {
    let payload = match try_warm_read::<BinaryInfoPayload>(ctx, binary, WorkerRequest::Info)? {
        Some(warm) => warm,
        None => {
            let binary = binary.expect("cold path requires binary");
            ensure_binary_exists(binary)?;
            let (engine, active) = load_active_engine(ctx)?;
            let mut image = engine.open(binary).map_err(CliError::from_api_error)?;
            if image
                .analyze_sections(&[], AnalysisOptions::default(), |_, _, _, _| {})
                .is_err()
            {
                image
                    .analyze_with_options(
                        options_for_mode(AnalysisMode::Fast, None),
                        |_, _, _, _| {},
                    )
                    .map_err(CliError::from_api_error)?;
            }
            build_info_payload(binary, &active.version, &image)?
        }
    };

    if ctx.output.json {
        return ctx.output.emit_json("info", &payload);
    }
    ctx.output.emit_text(&format!(
        "{} ({}, {}-bit)\n  image base: {}\n  entry point: {}\n  sections: {}\n  functions: {}\n  data findings: {}",
        payload.binary,
        payload.architecture,
        payload.bitness,
        payload.image_base,
        payload.entry_point.as_deref().unwrap_or("none"),
        payload.section_count,
        payload.function_count,
        payload.data_finding_count,
    ))
}

pub fn cmd_sections(ctx: &RuntimeContext, binary: Option<&Path>) -> Result<(), CliError> {
    let payload = match try_warm_read::<SectionsPayload>(ctx, binary, WorkerRequest::Sections)? {
        Some(warm) => warm,
        None => {
            let binary = binary.expect("cold path requires binary");
            ensure_binary_exists(binary)?;
            let (engine, _) = load_active_engine(ctx)?;
            let mut image = engine.open(binary).map_err(CliError::from_api_error)?;
            if image
                .analyze_sections(&[], AnalysisOptions::default(), |_, _, _, _| {})
                .is_err()
            {
                image
                    .analyze_with_options(
                        options_for_mode(AnalysisMode::Fast, None),
                        |_, _, _, _| {},
                    )
                    .map_err(CliError::from_api_error)?;
            }
            build_sections_payload(binary, &image)?
        }
    };

    if ctx.output.json {
        return ctx.output.emit_json("sections", &payload);
    }
    let lines: Vec<String> = payload
        .sections
        .iter()
        .map(|s| {
            let perms = format!(
                "{}{}{}",
                if s.read { 'r' } else { '-' },
                if s.write { 'w' } else { '-' },
                if s.execute { 'x' } else { '-' }
            );
            format!(
                "{:<16} {:<18} vsize={:#x} raw={:#x} [{perms}]",
                s.name, s.va, s.virtual_size, s.raw_size
            )
        })
        .collect();
    ctx.output.emit_text(&lines.join("\n"))
}

pub fn cmd_functions(
    ctx: &RuntimeContext,
    binary: Option<&Path>,
    filter: Option<&str>,
    offset: usize,
    limit: usize,
) -> Result<(), CliError> {
    let payload = match try_warm_read::<FunctionsPayload>(
        ctx,
        binary,
        WorkerRequest::Functions {
            filter: filter.map(ToString::to_string),
            offset,
            limit,
        },
    )? {
        Some(warm) => warm,
        None => {
            let binary = binary.expect("cold path requires binary");
            let (_, image, _) = open_and_analyze(ctx, binary, AnalysisMode::Fast, None, None)?;
            build_functions_payload(binary, &image, None, filter, offset, limit)?
        }
    };

    if ctx.output.json {
        return ctx.output.emit_json("functions", &payload);
    }
    let lines: Vec<String> = payload
        .functions
        .iter()
        .map(|f| format!("{:<18} size={:<8} {}", f.address, f.size, f.name))
        .collect();
    ctx.output.emit_text(&lines.join("\n"))
}

pub fn cmd_symbols(
    ctx: &RuntimeContext,
    binary: Option<&Path>,
    kind: SymbolKindFilter,
    filter: Option<&str>,
    limit: usize,
) -> Result<(), CliError> {
    let kind_str = match kind {
        SymbolKindFilter::All => "all",
        SymbolKindFilter::Import => "import",
        SymbolKindFilter::Export => "export",
    };
    let payload = match try_warm_read::<SymbolsPayload>(
        ctx,
        binary,
        WorkerRequest::Symbols {
            kind: kind_str.to_string(),
            filter: filter.map(ToString::to_string),
            limit,
        },
    )? {
        Some(warm) => warm,
        None => {
            let binary = binary.expect("cold path requires binary");
            let (_, image, _) = open_and_analyze(ctx, binary, AnalysisMode::Fast, None, None)?;
            build_symbols_payload(binary, &image, kind, filter, limit)?
        }
    };

    if ctx.output.json {
        return ctx.output.emit_json("symbols", &payload);
    }
    let lines: Vec<String> = payload
        .symbols
        .iter()
        .map(|s| format!("{:<18} [{:<6}] {}", s.address, s.kind, s.name))
        .collect();
    ctx.output.emit_text(&lines.join("\n"))
}

pub fn cmd_strings(
    ctx: &RuntimeContext,
    binary: Option<&Path>,
    filter: Option<&str>,
    min_len: usize,
    limit: usize,
) -> Result<(), CliError> {
    let payload = match try_warm_read::<StringsPayload>(
        ctx,
        binary,
        WorkerRequest::Strings {
            filter: filter.map(ToString::to_string),
            min_len,
            limit,
        },
    )? {
        Some(warm) => warm,
        None => {
            let binary = binary.expect("cold path requires binary");
            let (_, image, _) = open_and_analyze(ctx, binary, AnalysisMode::Fast, None, None)?;
            build_strings_payload(binary, &image, filter, min_len, limit)?
        }
    };

    if ctx.output.json {
        return ctx.output.emit_json("strings", &payload);
    }
    let lines: Vec<String> = payload
        .strings
        .iter()
        .map(|s| format!("{:<18} [{}] {:?}", s.address, s.encoding, s.value))
        .collect();
    ctx.output.emit_text(&lines.join("\n"))
}

pub fn cmd_disasm(
    ctx: &RuntimeContext,
    binary: Option<&Path>,
    target: &str,
    count: Option<usize>,
) -> Result<(), CliError> {
    let payload = match try_warm_read::<DisasmPayload>(
        ctx,
        binary,
        WorkerRequest::Disasm {
            target: target.to_string(),
            count,
        },
    )? {
        Some(warm) => warm,
        None => {
            let binary = binary.expect("cold path requires binary");
            let (active, image, _) =
                open_and_analyze(ctx, binary, AnalysisMode::Balanced, None, None)?;
            let va = resolve_target_va(&image, target)?;
            build_disasm_payload(binary, &active.version, &image, va, count)?
        }
    };

    if ctx.output.json {
        return ctx.output.emit_json("disasm", &payload);
    }
    let lines: Vec<String> = payload
        .instructions
        .iter()
        .map(|i| {
            if i.operands.is_empty() {
                format!("{}  {:<24} {}", i.address, i.bytes, i.mnemonic)
            } else {
                format!(
                    "{}  {:<24} {} {}",
                    i.address, i.bytes, i.mnemonic, i.operands
                )
            }
        })
        .collect();
    ctx.output.emit_text(&lines.join("\n"))
}

fn resolve_target_list(
    image: &Image,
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
        let slab = image.functions_slab().map_err(CliError::from_api_error)?;
        let cap = if limit == 0 { usize::MAX } else { limit };
        let items: Vec<(u64, Option<String>)> = slab
            .iter()
            .filter(|f| !f.is_import() && !f.is_thunk() && f.size > 0)
            .take(cap)
            .map(|f| (f.address, Some(f.name.to_string())))
            .collect();
        if items.is_empty() {
            return Err(CliError::not_found("no non-thunk functions found in binary"));
        }
        return Ok(items);
    }

    if trimmed.contains(',') {
        let mut out = Vec::new();
        for part in trimmed.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let va = resolve_target_va(image, part)?;
            out.push((va, None));
        }
        if out.is_empty() {
            return Err(CliError::invalid_usage(
                "target address or symbol cannot be empty",
            ));
        }
        return Ok(out);
    }

    let va = resolve_target_va(image, trimmed)?;
    Ok(vec![(va, None)])
}

#[allow(clippy::too_many_arguments)]
fn run_decompile_command(
    ctx: &RuntimeContext,
    command_id: &str,
    binary: Option<&Path>,
    target: &str,
    tiers: &[DecompileTier],
    beautify: bool,
    raw: bool,
    limit: usize,
    mode: AnalysisMode,
) -> Result<(), CliError> {
    let tier_strings: Vec<String> = tiers.iter().map(|t| t.as_str().to_string()).collect();
    let payload = match try_warm_read::<DecompilePayload>(
        ctx,
        binary,
        WorkerRequest::Decompile {
            command_id: command_id.to_string(),
            target: target.to_string(),
            tiers: tier_strings,
            beautify,
            raw,
            limit,
        },
    )? {
        Some(warm) => warm,
        None => {
            let binary = binary.expect("cold path requires binary");
            let (active, image, _) = open_and_analyze(ctx, binary, mode, None, None)?;
            let targets = resolve_target_list(&image, target, limit)?;
            build_decompile_payload(
                binary,
                &active.version,
                &image,
                &targets,
                tiers,
                beautify,
                raw,
            )?
        }
    };

    if ctx.output.json {
        return ctx.output.emit_json(command_id, &payload);
    }

    if !payload.results.is_empty() {
        let mut sections = Vec::new();
        for entry in &payload.results {
            let mut block = Vec::new();
            let header = match &entry.name {
                Some(n) => format!("// {} ({}) [{}]", n, entry.address, entry.tier),
                None => format!("// {} [{}]", entry.address, entry.tier),
            };
            block.push(header);
            if let Some(err) = &entry.error {
                block.push(format!("// error: {err}"));
            } else {
                if let Some(sig) = &entry.signature {
                    block.push(format!("// {sig}"));
                }
                block.extend(entry.lines.iter().cloned());
            }
            sections.push(block.join("\n"));
        }
        return ctx.output.emit_text(&sections.join("\n\n"));
    }

    let mut out = Vec::new();
    if let Some(sig) = &payload.signature {
        out.push(format!("// {sig}"));
    }
    out.extend(payload.lines.iter().cloned());
    ctx.output.emit_text(&out.join("\n"))
}

#[allow(clippy::too_many_arguments)]
pub fn cmd_decompile(
    ctx: &RuntimeContext,
    binary: Option<&Path>,
    target: &str,
    tiers: &[DecompileTier],
    beautify: bool,
    raw: bool,
    limit: usize,
    mode: AnalysisMode,
) -> Result<(), CliError> {
    run_decompile_command(
        ctx,
        "decompile",
        binary,
        target,
        tiers,
        beautify,
        raw,
        limit,
        mode,
    )
}

pub fn cmd_lift(
    ctx: &RuntimeContext,
    binary: Option<&Path>,
    target: &str,
    tiers: &[DecompileTier],
    raw: bool,
    limit: usize,
    mode: AnalysisMode,
) -> Result<(), CliError> {
    run_decompile_command(ctx, "lift", binary, target, tiers, false, raw, limit, mode)
}

pub fn cmd_xrefs(
    ctx: &RuntimeContext,
    binary: Option<&Path>,
    target: &str,
    direction: XrefDirFilter,
    limit: u32,
) -> Result<(), CliError> {
    let dir_str = match direction {
        XrefDirFilter::Both => "both",
        XrefDirFilter::To => "to",
        XrefDirFilter::From => "from",
    };
    let payload = match try_warm_read::<XrefsPayload>(
        ctx,
        binary,
        WorkerRequest::Xrefs {
            target: target.to_string(),
            direction: dir_str.to_string(),
            limit,
        },
    )? {
        Some(warm) => warm,
        None => {
            let binary = binary.expect("cold path requires binary");
            let (_, image, _) = open_and_analyze(ctx, binary, AnalysisMode::Balanced, None, None)?;
            let va = resolve_target_va(&image, target)?;
            build_xrefs_payload(binary, &image, va, direction, limit)?
        }
    };

    if ctx.output.json {
        return ctx.output.emit_json("xrefs", &payload);
    }
    if payload.xrefs.is_empty() {
        return ctx.output.emit_text(&format!(
            "No cross-references found for {}.",
            payload.address
        ));
    }
    let lines: Vec<String> = payload
        .xrefs
        .iter()
        .map(|x| {
            format!(
                "[{:<4}] {} -> {} ({})",
                x.direction, x.source, x.target, x.kind
            )
        })
        .collect();
    ctx.output.emit_text(&lines.join("\n"))
}

pub struct DiffCommandArgs<'a> {
    pub primary: &'a Path,
    pub secondary: &'a Path,
    pub mode: AnalysisMode,
    pub threads: Option<u32>,
    pub status_filter: Option<DiffStatusFilter>,
    pub filter: Option<&'a str>,
    pub min_confidence: Option<f32>,
    pub enable_il_hashing: bool,
    pub offset: usize,
    pub limit: usize,
    pub show_matches: bool,
}

pub fn cmd_diff(ctx: &RuntimeContext, args: DiffCommandArgs<'_>) -> Result<(), CliError> {
    ensure_binary_exists(args.primary)?;
    ensure_binary_exists(args.secondary)?;
    let (engine, active) = load_active_engine(ctx)?;

    ctx.output.log_info(&format!(
        "Analyzing {} and {} with gdk-engine v{}...",
        args.primary.display(),
        args.secondary.display(),
        active.version
    ));
    let analysis_opts = options_for_mode(args.mode, args.threads);
    let mut primary = engine
        .open(args.primary)
        .map_err(CliError::from_api_error)?;
    primary
        .analyze_with_options(analysis_opts, |_, _, _, _| {})
        .map_err(CliError::from_api_error)?;

    let mut secondary = engine
        .open(args.secondary)
        .map_err(CliError::from_api_error)?;
    secondary
        .analyze_with_options(analysis_opts, |_, _, _, _| {})
        .map_err(CliError::from_api_error)?;

    let diff_opts = BinaryDiffOptions {
        enable_il_hashing: args.enable_il_hashing,
        threads: args.threads.unwrap_or(0) as usize,
        ..BinaryDiffOptions::default()
    };
    let report = primary
        .diff_against(&secondary, &diff_opts)
        .map_err(CliError::from_api_error)?;

    let query_lower = args
        .filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    let matches: Vec<DiffMatchItem> = report
        .matches
        .into_iter()
        .filter(|m| {
            args.status_filter.is_none_or(|f| match f {
                DiffStatusFilter::Identical => m.status == DiffStatus::Identical,
                DiffStatusFilter::Modified => m.status == DiffStatus::Modified,
                DiffStatusFilter::Added => m.status == DiffStatus::Added,
                DiffStatusFilter::Removed => m.status == DiffStatus::Removed,
            })
        })
        .filter(|m| args.min_confidence.is_none_or(|min_c| m.confidence >= min_c))
        .filter(|m| {
            query_lower.as_deref().is_none_or(|q| {
                m.primary_name
                    .as_deref()
                    .is_some_and(|n| n.to_ascii_lowercase().contains(q))
                    || m.secondary_name
                        .as_deref()
                        .is_some_and(|n| n.to_ascii_lowercase().contains(q))
                    || m.primary_addr.is_some_and(|a| format!("{a:x}").contains(q))
                    || m.secondary_addr
                        .is_some_and(|a| format!("{a:x}").contains(q))
                    || m.match_algorithm.to_ascii_lowercase().contains(q)
            })
        })
        .skip(args.offset)
        .take(args.limit)
        .map(|m| DiffMatchItem {
            status: match m.status {
                DiffStatus::Identical => "identical".to_string(),
                DiffStatus::Modified => "modified".to_string(),
                DiffStatus::Added => "added".to_string(),
                DiffStatus::Removed => "removed".to_string(),
            },
            similarity: m.similarity,
            confidence: m.confidence,
            algorithm: m.match_algorithm,
            primary_addr: m.primary_addr.map(format_va),
            secondary_addr: m.secondary_addr.map(format_va),
            primary_name: m.primary_name,
            secondary_name: m.secondary_name,
        })
        .collect();

    let payload = DiffPayload {
        primary: args.primary.display().to_string(),
        secondary: args.secondary.display().to_string(),
        engine_version: active.version,
        identical_count: report.identical_count,
        modified_count: report.modified_count,
        added_count: report.added_count,
        removed_count: report.removed_count,
        overall_similarity: report.overall_similarity,
        elapsed_ms: report.elapsed_ms,
        matches,
    };
    if ctx.output.json {
        return ctx.output.emit_json("diff", &payload);
    }
    let mut text = format!(
        "Diff complete in {} ms (similarity {:.1}%)\n  identical: {}, modified: {}, added: {}, removed: {}",
        payload.elapsed_ms,
        payload.overall_similarity * 100.0,
        payload.identical_count,
        payload.modified_count,
        payload.added_count,
        payload.removed_count,
    );
    if args.show_matches || args.status_filter.is_some() || args.filter.is_some() {
        for m in &payload.matches {
            let p_va = m.primary_addr.as_deref().unwrap_or("-");
            let s_va = m.secondary_addr.as_deref().unwrap_or("-");
            let name = m
                .primary_name
                .as_deref()
                .or(m.secondary_name.as_deref())
                .unwrap_or("unnamed");
            text.push_str(&format!(
                "\n  [{:<9}] sim={:.2} conf={:.2} {} -> {} ({}) [{}]",
                m.status, m.similarity, m.confidence, p_va, s_va, name, m.algorithm
            ));
        }
    }
    ctx.output.emit_text(&text)
}
