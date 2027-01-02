//! Byte-signature search (`gdk search`): IDA-style patterns, code-style byte literals, and
//! explicit byte masks, scoped to the whole binary, a section, a module, or a VA range.
//!
//! Searches run against the live image bytes returned by [`Image::export_patched_bytes`], so
//! enabled patches are reflected in the matches.

mod pattern;

use std::fmt::Write as _;
use std::path::Path;
use std::time::Instant;

use gdk_api::Image;

use self::pattern::BytePattern;
use crate::RuntimeContext;
use crate::cli::{AnalysisMode, SearchArgs, SearchFormat};
use crate::commands::dissect::{format_va, open_and_analyze, parse_address_literal, try_warm_read};
use crate::output::CliError;
use crate::schema::{SearchHitItem, SearchPayload};
use crate::session::protocol::WorkerRequest;

/// Default maximum number of hits returned when no limit is specified.
pub const DEFAULT_MAX_HITS: usize = 1000;
/// Hard upper bound on the number of hits returned by a single search.
pub const MAX_MAX_HITS: usize = 10_000;

/// A byte-signature search request shared by the CLI cold path and warm session workers.
#[derive(Clone, Debug)]
pub struct SearchRequest {
    pub pattern: String,
    pub mask: Option<String>,
    pub format: SearchFormat,
    pub section: Option<String>,
    pub module: Option<String>,
    pub start: Option<u64>,
    pub end: Option<u64>,
    pub whole_binary: bool,
    pub max_hits: usize,
}

impl SearchRequest {
    /// Builds a [`SearchRequest`] from parsed CLI flags.
    fn from_cli_args(args: &SearchArgs) -> Result<Self, CliError> {
        let (start, end) = parse_range_bounds(args.start.as_deref(), args.end.as_deref())?;
        Ok(Self {
            pattern: args.pattern.clone(),
            mask: args.mask.clone(),
            format: args.format,
            section: args.section.clone(),
            module: args.module.clone(),
            start,
            end,
            whole_binary: args.whole_binary,
            max_hits: args.max_hits,
        })
    }

    fn to_worker_request(&self) -> WorkerRequest {
        WorkerRequest::Search {
            pattern: self.pattern.clone(),
            mask: self.mask.clone(),
            format: self.format.as_str().to_string(),
            section: self.section.clone(),
            module: self.module.clone(),
            start: self.start,
            end: self.end,
            whole_binary: self.whole_binary,
            max_hits: self.max_hits,
        }
    }
}

struct SectionSpan {
    name: String,
    va: u64,
    raw_offset: u64,
    raw_size: u64,
}

struct FunctionRange {
    start: u64,
    end: u64,
    name: String,
}

struct ScanContext<'a> {
    spans: &'a [SectionSpan],
    functions: &'a [FunctionRange],
    image_base: u64,
    module_name: Option<&'a str>,
}

struct ScanOutcome {
    hits: Vec<SearchHitItem>,
    truncated: bool,
    scanned_bytes: u64,
}

/// Executes `gdk search`, routing to a warm session when targeted or falling back to cold
/// analysis.
pub fn cmd_search(ctx: &RuntimeContext, args: &SearchArgs) -> Result<(), CliError> {
    let req = SearchRequest::from_cli_args(args)?;
    // Validate syntax and scope constraints up front so bad usage fails immediately with exit
    // code 2 before loading the engine or querying a warm session.
    validate_request(&req)?;

    let payload =
        match try_warm_read::<SearchPayload>(ctx, args.binary.as_deref(), req.to_worker_request())?
        {
            Some(warm) => warm,
            None => {
                let binary = args.binary.as_deref().ok_or_else(|| {
                    CliError::invalid_usage("a binary path is required when no session is active")
                })?;
                let (_, image, _) = open_and_analyze(ctx, binary, AnalysisMode::Fast, None, None)?;
                build_search_payload(binary, &image, &req)?
            }
        };

    if ctx.output.json {
        return ctx.output.emit_json("search", &payload);
    }
    ctx.output.emit_text(&format_hits_text(&payload))
}

/// Searches `image` for the byte signature in `req` and builds the JSON payload.
pub fn build_search_payload(
    binary: &Path,
    image: &Image,
    req: &SearchRequest,
) -> Result<SearchPayload, CliError> {
    let started = Instant::now();
    let pattern = validate_request(req)?;
    let max_hits = resolved_max_hits(req.max_hits);

    let bytes = image
        .export_patched_bytes()
        .map_err(CliError::from_api_error)?;
    let summary = image.summary().map_err(CliError::from_api_error)?;
    let image_base = summary.image_base;
    let file_len = bytes.len() as u64;

    let spans = collect_section_spans(image, image_base, file_len)?;
    let module_name = binary
        .file_name()
        .map(|name| name.to_string_lossy().into_owned());
    let raw_ranges = resolve_scan_ranges(
        binary,
        req,
        &spans,
        image_base,
        file_len,
        module_name.as_deref(),
    )?;
    let merged_ranges = merge_ranges(raw_ranges);
    let functions = collect_function_ranges(image)?;

    let scan_ctx = ScanContext {
        spans: &spans,
        functions: &functions,
        image_base,
        module_name: module_name.as_deref(),
    };
    let outcome = scan_ranges(&bytes, &pattern, &merged_ranges, &scan_ctx, max_hits);

    Ok(SearchPayload {
        binary: binary.display().to_string(),
        pattern: req.pattern.trim().to_string(),
        mask: req.mask.clone(),
        format: req.format.as_str().to_string(),
        scope: describe_scope(req, image_base),
        pattern_length: pattern.atoms().len(),
        total: outcome.hits.len(),
        truncated: outcome.truncated,
        scanned_bytes: outcome.scanned_bytes,
        elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        hits: outcome.hits,
    })
}

/// Resolves `--start` / `--end` address strings into virtual addresses.
pub fn parse_range_bounds(
    start: Option<&str>,
    end: Option<&str>,
) -> Result<(Option<u64>, Option<u64>), CliError> {
    let parse = |flag: &str, raw: &str| {
        parse_address_literal(raw)
            .ok_or_else(|| CliError::invalid_usage(format!("invalid {flag} address `{raw}`")))
    };
    let start = start.map(|raw| parse("--start", raw)).transpose()?;
    let end = end.map(|raw| parse("--end", raw)).transpose()?;
    Ok((start, end))
}

fn validate_request(req: &SearchRequest) -> Result<BytePattern, CliError> {
    let parsed = match req.mask.as_deref() {
        Some(mask) => BytePattern::parse_with_mask_and_format(&req.pattern, mask, req.format),
        None => BytePattern::parse_with_format(&req.pattern, req.format),
    }
    .map_err(|err| CliError::invalid_usage(format!("invalid byte pattern: {err}")))?;

    if req.module.is_some() && req.section.is_some() {
        return Err(CliError::invalid_usage(
            "--module and --section cannot be combined",
        ));
    }
    if req.whole_binary
        && (req.start.is_some()
            || req.end.is_some()
            || req.module.is_some()
            || req.section.is_some())
    {
        return Err(CliError::invalid_usage(
            "--whole-binary cannot be combined with --start, --end, --module, or --section",
        ));
    }
    if let (Some(start), Some(end)) = (req.start, req.end)
        && end <= start
    {
        return Err(CliError::invalid_usage(
            "--end must be greater than --start",
        ));
    }

    Ok(parsed)
}

const fn resolved_max_hits(max_hits: usize) -> usize {
    if max_hits == 0 {
        DEFAULT_MAX_HITS
    } else if max_hits > MAX_MAX_HITS {
        MAX_MAX_HITS
    } else {
        max_hits
    }
}

fn collect_section_spans(
    image: &Image,
    image_base: u64,
    file_len: u64,
) -> Result<Vec<SectionSpan>, CliError> {
    let mut spans: Vec<SectionSpan> = image
        .sections()
        .map_err(CliError::from_api_error)?
        .iter()
        .map(|section| SectionSpan {
            name: section.name.to_string(),
            va: section.va,
            raw_offset: section.raw_offset,
            raw_size: section.raw_size,
        })
        .collect();
    if spans.is_empty() {
        spans.push(SectionSpan {
            name: String::new(),
            va: image_base,
            raw_offset: 0,
            raw_size: file_len,
        });
    }
    Ok(spans)
}

fn collect_function_ranges(image: &Image) -> Result<Vec<FunctionRange>, CliError> {
    let mut functions: Vec<FunctionRange> = image
        .functions()
        .map_err(CliError::from_api_error)?
        .into_iter()
        .filter(|function| function.size > 0)
        .map(|function| FunctionRange {
            start: function.address,
            end: function.address.saturating_add(function.size),
            name: function.name,
        })
        .collect();
    functions.sort_by_key(|function| function.start);
    Ok(functions)
}

fn resolve_scan_ranges(
    binary: &Path,
    req: &SearchRequest,
    spans: &[SectionSpan],
    image_base: u64,
    file_len: u64,
    module_name: Option<&str>,
) -> Result<Vec<(usize, usize)>, CliError> {
    let mut ranges = Vec::new();
    if let Some(section_name) = &req.section {
        let span = find_section(spans, section_name).ok_or_else(|| {
            CliError::invalid_usage(format!(
                "section `{section_name}` was not found in {}",
                binary.display()
            ))
        })?;
        if let Some(range) = span_file_range(span, file_len) {
            ranges.push(range);
        }
        return Ok(ranges);
    }

    if let Some(module) = &req.module {
        let wanted = module.trim();
        let is_current_module = module_name.is_some_and(|name| name.eq_ignore_ascii_case(wanted))
            || binary
                .file_stem()
                .map(|stem| stem.to_string_lossy())
                .is_some_and(|stem| stem.eq_ignore_ascii_case(wanted));
        if is_current_module {
            if let Some(range) = clip_range(0, file_len, file_len) {
                ranges.push(range);
            }
            return Ok(ranges);
        }
        if let Some(span) = find_section(spans, module) {
            if let Some(range) = span_file_range(span, file_len) {
                ranges.push(range);
            }
            return Ok(ranges);
        }
        return Err(CliError::invalid_usage(format!(
            "module `{module}` does not match {} or any of its sections",
            binary.display()
        )));
    }

    if req.start.is_some() || req.end.is_some() {
        let lo_va = req.start.unwrap_or(0);
        let hi_va = req.end.unwrap_or(u64::MAX);
        for span in spans {
            let span_end = span.va.saturating_add(span.raw_size);
            let lo = span.va.max(lo_va);
            let hi = span_end.min(hi_va);
            if lo < hi {
                let file_lo = span.raw_offset.saturating_add(lo - span.va);
                let file_hi = span.raw_offset.saturating_add(hi - span.va);
                if let Some(range) = clip_range(file_lo, file_hi, file_len) {
                    ranges.push(range);
                }
            }
        }
        // Fallback for header addresses mapped linearly at `image_base` outside listed sections.
        if ranges.is_empty()
            && let Some(file_lo) = lo_va.checked_sub(image_base)
            && file_lo < file_len
        {
            let file_hi = match req.end {
                Some(end) => end
                    .checked_sub(image_base)
                    .unwrap_or(file_len)
                    .min(file_len),
                None => file_len,
            };
            if let Some(range) = clip_range(file_lo, file_hi, file_len) {
                ranges.push(range);
            }
        }
        if ranges.is_empty() {
            return Err(CliError::invalid_usage(format!(
                "address range is not mapped in {}",
                binary.display()
            )));
        }
        return Ok(ranges);
    }

    if let Some(range) = clip_range(0, file_len, file_len) {
        ranges.push(range);
    }
    Ok(ranges)
}

fn span_file_range(span: &SectionSpan, file_len: u64) -> Option<(usize, usize)> {
    clip_range(
        span.raw_offset,
        span.raw_offset.saturating_add(span.raw_size),
        file_len,
    )
}

fn merge_ranges(mut ranges: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    ranges.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
    for (lo, hi) in ranges {
        if let Some(last) = merged.last_mut()
            && lo <= last.1
        {
            last.1 = last.1.max(hi);
        } else {
            merged.push((lo, hi));
        }
    }
    merged
}

fn scan_ranges(
    bytes: &[u8],
    pattern: &BytePattern,
    ranges: &[(usize, usize)],
    scan_ctx: &ScanContext<'_>,
    max_hits: usize,
) -> ScanOutcome {
    let Some((&first, rest)) = pattern.atoms().split_first() else {
        return ScanOutcome {
            hits: Vec::new(),
            truncated: false,
            scanned_bytes: 0,
        };
    };
    let pat_len = pattern.atoms().len();
    let mut hits = Vec::new();
    let mut truncated = false;
    let mut scanned_bytes: u64 = 0;

    'outer: for &(lo, hi) in ranges {
        scanned_bytes += (hi - lo) as u64;
        if hi - lo < pat_len {
            continue;
        }
        let last = hi - pat_len;
        for offset in lo..=last {
            if !first.matches(bytes[offset]) {
                continue;
            }
            if !rest
                .iter()
                .zip(&bytes[offset + 1..offset + pat_len])
                .all(|(atom, &byte)| atom.matches(byte))
            {
                continue;
            }
            if hits.len() >= max_hits {
                truncated = true;
                break 'outer;
            }
            let file_offset = offset as u64;
            let (address, section) = locate(scan_ctx.spans, scan_ctx.image_base, file_offset);
            let function = function_at(scan_ctx.functions, address);
            hits.push(SearchHitItem {
                address: format_va(address),
                file_offset,
                section,
                module: scan_ctx.module_name.map(ToString::to_string),
                function,
                bytes: format_hex_bytes(&bytes[offset..offset + pat_len]),
            });
        }
    }

    ScanOutcome {
        hits,
        truncated,
        scanned_bytes,
    }
}

fn format_hex_bytes(slice: &[u8]) -> String {
    let mut out = String::with_capacity(slice.len().saturating_mul(3));
    for (idx, byte) in slice.iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn format_hits_text(payload: &SearchPayload) -> String {
    if payload.hits.is_empty() {
        return "No matches found.".to_string();
    }
    let mut lines: Vec<String> = payload
        .hits
        .iter()
        .map(|hit| {
            let section = hit.section.as_deref().unwrap_or("-");
            let function = hit.function.as_deref().unwrap_or("-");
            format!(
                "{:<18} [{:<10}] {:<32} {}",
                hit.address, section, function, hit.bytes
            )
        })
        .collect();
    if payload.truncated {
        lines.push(format!(
            "truncated after {} hits (raise --max-hits to see more)",
            payload.hits.len()
        ));
    }
    lines.join("\n")
}

fn normalize_section_name(name: &str) -> String {
    name.trim().trim_start_matches('.').to_ascii_lowercase()
}

fn find_section<'a>(spans: &'a [SectionSpan], wanted: &str) -> Option<&'a SectionSpan> {
    let wanted_norm = normalize_section_name(wanted);
    if wanted_norm.is_empty() {
        return None;
    }
    spans
        .iter()
        .find(|span| !span.name.is_empty() && normalize_section_name(&span.name) == wanted_norm)
}

fn clip_range(lo: u64, hi: u64, file_len: u64) -> Option<(usize, usize)> {
    let lo = usize::try_from(lo.min(file_len)).ok()?;
    let hi = usize::try_from(hi.min(file_len)).ok()?;
    (hi > lo).then_some((lo, hi))
}

fn function_at(functions: &[FunctionRange], address: u64) -> Option<String> {
    let idx = functions.partition_point(|function| function.start <= address);
    if idx == 0 {
        return None;
    }
    let candidate = &functions[idx - 1];
    (address < candidate.end).then(|| candidate.name.clone())
}

fn locate(spans: &[SectionSpan], image_base: u64, file_offset: u64) -> (u64, Option<String>) {
    for span in spans {
        if file_offset >= span.raw_offset
            && file_offset < span.raw_offset.saturating_add(span.raw_size)
        {
            let address = span
                .va
                .saturating_add(file_offset.saturating_sub(span.raw_offset));
            let section = (!span.name.is_empty()).then(|| span.name.clone());
            return (address, section);
        }
    }
    (image_base.saturating_add(file_offset), None)
}

fn describe_scope(req: &SearchRequest, image_base: u64) -> String {
    if let Some(section) = &req.section {
        return format!("section {section}");
    }
    if let Some(module) = &req.module {
        return format!("module {module}");
    }
    match (req.start, req.end) {
        (Some(start), Some(end)) => format!("range 0x{start:x}-0x{end:x}"),
        (Some(start), None) => format!("range 0x{start:x}-"),
        (None, Some(end)) => format!("range 0x{image_base:x}-0x{end:x}"),
        (None, None) => "whole binary".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_request(pattern: &str) -> SearchRequest {
        SearchRequest {
            pattern: pattern.to_string(),
            mask: None,
            format: SearchFormat::Auto,
            section: None,
            module: None,
            start: None,
            end: None,
            whole_binary: false,
            max_hits: 0,
        }
    }

    #[test]
    fn parses_range_bounds_from_hex_and_decimal() {
        assert_eq!(
            parse_range_bounds(Some("0x140001000"), Some("4096")).unwrap(),
            (Some(0x140001000), Some(4096))
        );
        assert_eq!(parse_range_bounds(None, None).unwrap(), (None, None));
        assert!(parse_range_bounds(Some("nope"), None).is_err());
    }

    #[test]
    fn validates_conflicting_scopes_and_bounds() {
        let mut req = sample_request("48 89");
        req.module = Some("example.exe".to_string());
        req.section = Some(".text".to_string());
        assert!(validate_request(&req).is_err());

        let mut req = sample_request("48 89");
        req.whole_binary = true;
        req.start = Some(0x1000);
        assert!(validate_request(&req).is_err());

        let mut req = sample_request("48 89");
        req.start = Some(0x2000);
        req.end = Some(0x2000);
        assert!(validate_request(&req).is_err());
    }

    #[test]
    fn resolves_and_merges_section_module_and_va_ranges() {
        let binary = Path::new("example.exe");
        let spans = vec![
            SectionSpan {
                name: ".text".to_string(),
                va: 0x1_4000_1000,
                raw_offset: 0x400,
                raw_size: 0x200,
            },
            SectionSpan {
                name: ".rdata".to_string(),
                va: 0x1_4000_2000,
                raw_offset: 0x600,
                raw_size: 0x100,
            },
        ];

        let mut section_req = sample_request("48 89");
        section_req.section = Some("TEXT".to_string());
        assert_eq!(
            resolve_scan_ranges(
                binary,
                &section_req,
                &spans,
                0x1_4000_0000,
                0x800,
                Some("example.exe"),
            )
            .unwrap(),
            vec![(0x400, 0x600)]
        );

        let mut module_req = sample_request("48 89");
        module_req.module = Some("example".to_string());
        assert_eq!(
            resolve_scan_ranges(
                binary,
                &module_req,
                &spans,
                0x1_4000_0000,
                0x800,
                Some("example.exe"),
            )
            .unwrap(),
            vec![(0, 0x800)]
        );

        assert_eq!(
            merge_ranges(vec![(0x400, 0x600), (0x500, 0x700), (0x100, 0x200)]),
            vec![(0x100, 0x200), (0x400, 0x700)]
        );
    }

    #[test]
    fn scans_ranges_annotates_hits_and_tracks_truncation() {
        let bytes = [
            0x90, 0x48, 0x8B, 0x05, 0x90, 0x48, 0x8B, 0xFF, 0x90, 0x48, 0x8B, 0x10,
        ];
        let pattern = BytePattern::parse_with_format("48 8B ??", SearchFormat::Auto).unwrap();
        let spans = [SectionSpan {
            name: ".text".to_string(),
            va: 0x1000,
            raw_offset: 0,
            raw_size: bytes.len() as u64,
        }];
        let functions = [FunctionRange {
            start: 0x1000,
            end: 0x1008,
            name: "example_fn".to_string(),
        }];

        let scan_ctx = ScanContext {
            spans: &spans,
            functions: &functions,
            image_base: 0x1000,
            module_name: Some("example.exe"),
        };
        let outcome = scan_ranges(&bytes, &pattern, &[(0, bytes.len())], &scan_ctx, 2);
        assert!(outcome.truncated);
        assert_eq!(outcome.hits.len(), 2);
        assert_eq!(outcome.hits[0].address, "0x1001");
        assert_eq!(outcome.hits[0].section.as_deref(), Some(".text"));
        assert_eq!(outcome.hits[0].function.as_deref(), Some("example_fn"));
        assert_eq!(outcome.hits[0].bytes, "48 8b 05");
        assert_eq!(outcome.hits[1].address, "0x1005");
        assert_eq!(outcome.hits[1].bytes, "48 8b ff");
    }
}
