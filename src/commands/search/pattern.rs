//! Byte-signature and mask parsing for `gdk search`.
//!
//! Supports IDA-style hex patterns (spaced or packed), code-style byte arrays and escaped byte
//! strings, full wildcards (`?`, `??`, `*`, `**`), nibble masks (`?0`, `4?`), and explicit
//! per-byte masks.

use crate::cli::SearchFormat;

/// Largest byte pattern accepted by [`BytePattern`].
pub(super) const MAX_PATTERN_BYTES: usize = 4096;

/// One masked byte atom: matches when `(byte & mask) == (value & mask)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PatternAtom {
    pub(super) value: u8,
    pub(super) mask: u8,
}

impl PatternAtom {
    #[must_use]
    pub(super) const fn exact(value: u8) -> Self {
        Self { value, mask: 0xFF }
    }

    #[must_use]
    pub(super) const fn wildcard() -> Self {
        Self { value: 0, mask: 0 }
    }

    #[inline]
    #[must_use]
    pub(super) const fn matches(&self, byte: u8) -> bool {
        (byte & self.mask) == (self.value & self.mask)
    }
}

/// A parsed byte signature: one masked atom per byte to match.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct BytePattern {
    atoms: Vec<PatternAtom>,
}

impl BytePattern {
    /// Parses `input` using `format`, validating length limits.
    pub(super) fn parse_with_format(input: &str, format: SearchFormat) -> Result<Self, String> {
        let atoms = match format {
            SearchFormat::Ida => parse_ida(input)?,
            SearchFormat::Code => parse_code(input)?,
            SearchFormat::Auto => parse_auto(input)?,
        };
        validate_pattern_len(atoms.len())?;
        Ok(Self { atoms })
    }

    /// Parses `input` using `format` and applies an explicit byte mask.
    pub(super) fn parse_with_mask_and_format(
        input: &str,
        mask: &str,
        format: SearchFormat,
    ) -> Result<Self, String> {
        let mut pattern = Self::parse_with_format(input, format)?;
        let masks = parse_mask(mask)?;
        if masks.len() != pattern.atoms.len() {
            return Err(format!(
                "mask has {} byte(s) but the pattern has {}",
                masks.len(),
                pattern.atoms.len()
            ));
        }
        for (atom, mask_bits) in pattern.atoms.iter_mut().zip(masks) {
            atom.mask &= mask_bits;
            atom.value &= atom.mask;
        }
        Ok(pattern)
    }

    #[must_use]
    pub(super) fn atoms(&self) -> &[PatternAtom] {
        &self.atoms
    }
}

fn validate_pattern_len(len: usize) -> Result<(), String> {
    if len == 0 {
        return Err("byte pattern is empty".to_string());
    }
    if len > MAX_PATTERN_BYTES {
        return Err(format!(
            "byte pattern is too long ({len} bytes, maximum {MAX_PATTERN_BYTES})"
        ));
    }
    Ok(())
}

fn parse_auto(input: &str) -> Result<Vec<PatternAtom>, String> {
    if looks_like_code(input) {
        parse_code(input).or_else(|code_err| parse_ida(input).map_err(|_| code_err))
    } else {
        parse_ida(input).or_else(|ida_err| parse_code(input).map_err(|_| ida_err))
    }
}

fn strip_hex_prefix(token: &str) -> &str {
    token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))
        .unwrap_or(token)
}

fn parse_nibble(c: char) -> Option<u8> {
    c.to_digit(16).map(|d| d as u8)
}

fn is_wildcard_char(c: char) -> bool {
    matches!(c, '?' | '*')
}

fn is_wildcard_token(token: &str) -> bool {
    matches!(token, "?" | "??" | "*" | "**")
}

fn parse_byte_pair(hi: char, lo: char, token: &str) -> Result<PatternAtom, String> {
    let (hi_value, hi_mask) = if is_wildcard_char(hi) {
        (0u8, 0x00u8)
    } else {
        let nibble = parse_nibble(hi).ok_or_else(|| format!("invalid hex nibble in `{token}`"))?;
        (nibble << 4, 0xF0u8)
    };
    let (lo_value, lo_mask) = if is_wildcard_char(lo) {
        (0u8, 0x00u8)
    } else {
        let nibble = parse_nibble(lo).ok_or_else(|| format!("invalid hex nibble in `{token}`"))?;
        (nibble, 0x0Fu8)
    };
    Ok(PatternAtom {
        value: hi_value | lo_value,
        mask: hi_mask | lo_mask,
    })
}

fn parse_byte_token(token: &str) -> Result<PatternAtom, String> {
    let tok = token.trim();
    if tok.is_empty() {
        return Err("empty byte token".to_string());
    }
    if is_wildcard_token(tok) {
        return Ok(PatternAtom::wildcard());
    }
    let mut chars = tok.chars();
    let Some(first) = chars.next() else {
        return Err("empty byte token".to_string());
    };
    let Some(second) = chars.next() else {
        let nibble =
            parse_nibble(first).ok_or_else(|| format!("invalid hex byte token `{tok}`"))?;
        return Ok(PatternAtom::exact(nibble));
    };
    if chars.next().is_some() {
        return Err(format!(
            "invalid byte token `{tok}`: expected one or two hex digits or wildcards"
        ));
    }
    parse_byte_pair(first, second, tok)
}

fn parse_mask_token(token: &str) -> Result<u8, String> {
    let tok = token.trim();
    if is_wildcard_token(tok) {
        return Ok(0);
    }
    let mut chars = tok.chars();
    let Some(first) = chars.next() else {
        return Err("empty mask token".to_string());
    };
    let Some(second) = chars.next() else {
        return parse_nibble(first).ok_or_else(|| format!("invalid mask token `{tok}`"));
    };
    if chars.next().is_some() {
        return Err(format!("invalid mask token `{tok}`"));
    }
    let hi = if is_wildcard_char(first) {
        0u8
    } else {
        parse_nibble(first).ok_or_else(|| format!("invalid hex nibble in mask `{tok}`"))?
    };
    let lo = if is_wildcard_char(second) {
        0u8
    } else {
        parse_nibble(second).ok_or_else(|| format!("invalid hex nibble in mask `{tok}`"))?
    };
    Ok((hi << 4) | lo)
}

/// Splits whitespace/comma-separated or packed hex tokens without per-token allocation.
fn tokenize_hex_stream(trimmed: &str) -> Result<Vec<&str>, String> {
    if trimmed.contains(|c: char| c.is_whitespace() || c == ',') {
        return Ok(trimmed
            .split(|c: char| c.is_whitespace() || c == ',')
            .filter(|token| !token.is_empty())
            .map(strip_hex_prefix)
            .collect());
    }
    let stripped = strip_hex_prefix(trimmed);
    if !stripped.is_ascii() {
        return Err(format!(
            "invalid non-ASCII character in packed hex pattern `{trimmed}`"
        ));
    }
    if !stripped.len().is_multiple_of(2) {
        return Err("packed hex pattern must have an even number of characters".to_string());
    }
    let mut tokens = Vec::with_capacity(stripped.len() / 2);
    for idx in (0..stripped.len()).step_by(2) {
        tokens.push(&stripped[idx..idx + 2]);
    }
    Ok(tokens)
}

fn parse_ida(input: &str) -> Result<Vec<PatternAtom>, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("enter a byte pattern (e.g. 48 89 5C ?? ?0)".to_string());
    }
    let tokens = tokenize_hex_stream(trimmed)?;
    if tokens.is_empty() {
        return Err("byte pattern is empty".to_string());
    }
    tokens.into_iter().map(parse_byte_token).collect()
}

fn parse_mask(mask: &str) -> Result<Vec<u8>, String> {
    let trimmed = mask.trim();
    if trimmed.is_empty() {
        return Err("mask is empty".to_string());
    }
    let tokens = tokenize_hex_stream(trimmed)?;
    if tokens.is_empty() {
        return Err("mask is empty".to_string());
    }
    tokens.into_iter().map(parse_mask_token).collect()
}

fn looks_like_code(input: &str) -> bool {
    let trimmed = input.trim();
    if trimmed.starts_with('{')
        || trimmed.starts_with('[')
        || trimmed.starts_with('"')
        || trimmed.starts_with("b\"")
        || trimmed.starts_with("B\"")
        || trimmed.contains("\\x")
        || trimmed.contains("\\X")
    {
        return true;
    }
    trimmed
        .split(|c: char| c == ',' || c.is_whitespace())
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .any(|token| {
            token.starts_with("0x")
                || token.starts_with("0X")
                || token.ends_with("u8")
                || token.ends_with("i8")
        })
}

fn parse_code(input: &str) -> Result<Vec<PatternAtom>, String> {
    let mut trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("enter a byte pattern (e.g. { 0x48, 0x89, ?? })".to_string());
    }
    if let Some(rest) = trimmed
        .strip_prefix("b\"")
        .or_else(|| trimmed.strip_prefix("B\""))
        .or_else(|| trimmed.strip_prefix('"'))
    {
        let inner = rest
            .strip_suffix('"')
            .ok_or_else(|| "unterminated byte string literal".to_string())?;
        return parse_escaped_byte_string(inner);
    }
    if let Some(rest) = trimmed.strip_prefix('{') {
        trimmed = rest
            .strip_suffix('}')
            .ok_or_else(|| "unbalanced `{` in byte array".to_string())?;
    } else if let Some(rest) = trimmed.strip_prefix('[') {
        trimmed = rest
            .strip_suffix(']')
            .ok_or_else(|| "unbalanced `[` in byte array".to_string())?;
    } else if trimmed.ends_with('}') || trimmed.ends_with(']') {
        return Err("unbalanced bracket in byte array".to_string());
    }
    let mut out = Vec::new();
    for token in trimmed.split(|c: char| c == ',' || c.is_whitespace()) {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        out.push(parse_code_element(token)?);
    }
    if out.is_empty() {
        return Err("byte array is empty".to_string());
    }
    Ok(out)
}

fn parse_code_element(token: &str) -> Result<PatternAtom, String> {
    let mut tok = token.trim();
    for suffix in [
        "usize", "isize", "u64", "i64", "u32", "i32", "u16", "i16", "u8", "i8",
    ] {
        if let Some(rest) = tok.strip_suffix(suffix) {
            tok = rest.trim_end_matches('_');
            break;
        }
    }
    if is_wildcard_token(tok) {
        return Ok(PatternAtom::wildcard());
    }
    let body = strip_hex_prefix(tok);
    let body: String = body.chars().filter(|&c| c != '_').collect();
    if body.is_empty() {
        return Err(format!("invalid byte literal `{token}`"));
    }
    parse_byte_token(&body).map_err(|_| {
        format!(
            "invalid byte literal `{token}`: expected 0x00-0xFF, a ?? wildcard, or a nibble mask like 0x4?"
        )
    })
}

fn parse_escaped_byte_string(inner: &str) -> Result<Vec<PatternAtom>, String> {
    let mut out = Vec::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            if !c.is_ascii() {
                return Err(format!(
                    "non-ASCII character `{c}` in byte string; use \\xNN escapes"
                ));
            }
            out.push(PatternAtom::exact(c as u8));
            continue;
        }
        let escape = chars
            .next()
            .ok_or_else(|| "trailing backslash in byte string".to_string())?;
        match escape {
            'x' | 'X' => {
                let hi = chars
                    .next()
                    .ok_or_else(|| "\\x escape needs two hex or wildcard digits".to_string())?;
                let lo = chars
                    .next()
                    .ok_or_else(|| "\\x escape needs two hex or wildcard digits".to_string())?;
                let atom = parse_byte_pair(hi, lo, "")
                    .map_err(|_| format!("invalid \\x escape `\\x{hi}{lo}`"))?;
                out.push(atom);
            }
            'n' => out.push(PatternAtom::exact(b'\n')),
            'r' => out.push(PatternAtom::exact(b'\r')),
            't' => out.push(PatternAtom::exact(b'\t')),
            '0' => out.push(PatternAtom::exact(0)),
            '\\' => out.push(PatternAtom::exact(b'\\')),
            '"' => out.push(PatternAtom::exact(b'"')),
            '\'' => out.push(PatternAtom::exact(b'\'')),
            '?' => out.push(PatternAtom::exact(b'?')),
            other => return Err(format!("unsupported escape `\\{other}` in byte string")),
        }
    }
    if out.is_empty() {
        return Err("byte string is empty".to_string());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ida_and_code_style_patterns_identically() {
        let ida = BytePattern::parse_with_format("48 89 5C ?? 57", SearchFormat::Auto).unwrap();
        let code =
            BytePattern::parse_with_format("{ 0x48, 0x89, 0x5C, 0x??, 0x57 }", SearchFormat::Auto)
                .unwrap();
        let escaped =
            BytePattern::parse_with_format("\"\\x48\\x89\\x5C\\x??\\x57\"", SearchFormat::Auto)
                .unwrap();
        assert_eq!(ida, code);
        assert_eq!(ida, escaped);
        assert_eq!(ida.atoms().len(), 5);
        assert!(ida.atoms()[3].matches(0xAB));
    }

    #[test]
    fn applies_explicit_masks_and_rejects_mismatches() {
        let pat =
            BytePattern::parse_with_mask_and_format("48 89", "FF 0F", SearchFormat::Auto).unwrap();
        assert!(pat.atoms()[1].matches(0x89));
        assert!(pat.atoms()[1].matches(0xF9));
        assert!(!pat.atoms()[1].matches(0x8F));
        assert!(
            BytePattern::parse_with_mask_and_format("48 89", "FF", SearchFormat::Auto).is_err()
        );
        assert!(BytePattern::parse_with_format("48 ZZ", SearchFormat::Auto).is_err());
        assert!(BytePattern::parse_with_format("48895", SearchFormat::Auto).is_err());
        assert!(BytePattern::parse_with_format("éé", SearchFormat::Auto).is_err());
    }
}
