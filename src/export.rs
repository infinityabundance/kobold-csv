//! `KOBOLD.CSV.EXPORT.1` -- build forensic delimited (CSV) evidence from raw COBOL records + their copybook.
//!
//! CSV is a flat, tabular format: a row is a sequence of columns. That shapes the three modes:
//!
//! * [`Mode::Compact`] -- a header row of leaf field NAMES, then one row PER record of decoded values. This
//!   is the classic analyst extract: `ACCOUNT_NO,BALANCE,STATUS` then a line per account.
//! * [`Mode::Audit`] -- a LONG/tall table: header `field,value,pic,offset,length,raw_hex,findings`, one row
//!   per (record, field). A wide row cannot carry per-field metadata, so custody data goes tall.
//! * [`Mode::Evidence`] -- tall like Audit, prefixed with `record_hash,copybook_hash`:
//!   `record_hash,copybook_hash,field,value,pic,offset,length,raw_hex,findings`. Hashes are `sha256:`-prefixed.
//!
//! Numeric/alnum value rendering is IDENTICAL to kobold-json (leading-zero strip, decimal at scale, sign via
//! zoned overpunch). A numeric field whose bytes are not valid digits emits a `NUMERIC_NONDIGIT` [`Finding`]
//! -- NEVER a silent coercion -- and the `raw_hex` column preserves the byte truth regardless.
//!
//! This module is independent of GnuCOBOL/libcob.

use crate::dialect::{write_row, Dialect};
use crate::model::{Copybook, FieldDecl, FieldKind, Finding};
use crate::sha256;

/// The evidence detail level of an exported table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Header of field names + one row of values per record.
    Compact,
    /// Tall: `field,value,pic,offset,length,raw_hex,findings`, one row per (record, field).
    Audit,
    /// Tall with custody hashes: `record_hash,copybook_hash,field,value,pic,offset,length,raw_hex,findings`.
    Evidence,
}

/// Render an alphanumeric value: bytes as Latin-1-ish text (each byte -> its code point), trailing spaces
/// and NULs trimmed. A 1:1 byte->char mapping keeps the value lossless against the raw_hex companion.
pub(crate) fn render_alnum(data: &[u8]) -> String {
    let mut end = data.len();
    while end > 0 && (data[end - 1] == b' ' || data[end - 1] == 0) {
        end -= 1;
    }
    data[..end].iter().map(|&b| b as char).collect()
}

/// Render a numeric value from its raw display bytes. Returns the rendered string plus any findings. A zoned
/// sign overpunch in the last byte is recognized for signed fields; otherwise any non-digit byte yields a
/// `NUMERIC_NONDIGIT` finding (NOT a silent coercion).
pub(crate) fn render_numeric(data: &[u8], scale: usize, signed: bool) -> (String, Vec<Finding>) {
    let mut findings = Vec::new();
    let mut digits: Vec<u8> = Vec::with_capacity(data.len());
    let mut negative = false;

    for (idx, &b) in data.iter().enumerate() {
        let is_last = idx + 1 == data.len();
        if b.is_ascii_digit() {
            digits.push(b);
            continue;
        }
        if signed && is_last {
            if let Some((dgt, neg)) = overpunch(b) {
                digits.push(dgt);
                negative = neg;
                continue;
            }
        }
        findings.push(Finding::new(
            "NUMERIC_NONDIGIT",
            format!("non-digit byte 0x{:02x} at position {} in numeric field", b, idx),
        ));
    }

    if digits.is_empty() {
        digits.push(b'0');
    }
    let s = format_digits(&digits, scale, negative);
    (s, findings)
}

/// Map a zoned-decimal overpunch byte to `(digit, negative)`. ASCII zoned convention:
/// `{ABCDEFGHI` = +0..+9, `}JKLMNOPQR` = -0..-9.
fn overpunch(b: u8) -> Option<(u8, bool)> {
    match b {
        b'{' => Some((b'0', false)),
        b'A'..=b'I' => Some((b'0' + (b - b'A' + 1), false)),
        b'}' => Some((b'0', true)),
        b'J'..=b'R' => Some((b'0' + (b - b'J' + 1), true)),
        _ => None,
    }
}

/// Format decimal `digits` with the implied `scale` and sign: leading zeros stripped to one integer digit,
/// the decimal point inserted at `scale`, a leading `-` when negative. A `-0`/`-0.00` sign is suppressed.
pub(crate) fn format_digits(digits: &[u8], scale: usize, negative: bool) -> String {
    let d: Vec<u8> = digits.iter().copied().filter(|b| b.is_ascii_digit()).collect();
    let d = if d.is_empty() { vec![b'0'] } else { d };
    let mut padded = d;
    while padded.len() <= scale {
        padded.insert(0, b'0');
    }
    let int_len = padded.len() - scale;
    let int_part = &padded[..int_len];
    let mut start = 0;
    while start + 1 < int_part.len() && int_part[start] == b'0' {
        start += 1;
    }
    let mut s = String::new();
    let int_str: String = int_part[start..].iter().map(|&b| b as char).collect();
    let all_zero = padded.iter().all(|&b| b == b'0');
    if negative && !all_zero {
        s.push('-');
    }
    s.push_str(&int_str);
    if scale > 0 {
        s.push('.');
        let frac: String = padded[int_len..].iter().map(|&b| b as char).collect();
        s.push_str(&frac);
    }
    s
}

fn hex_lower(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for &b in data {
        sha256::push_hex_byte(b, &mut s);
    }
    s
}

/// The decoded result of one leaf field against a record.
pub(crate) struct LeafDecode {
    pub value: String,
    pub raw: Vec<u8>,
    pub findings: Vec<Finding>,
}

/// Decode one LEAF declaration against the full record bytes (groups are flattened by the caller via
/// [`Copybook::leaf_fields`], so this only ever sees leaves).
pub(crate) fn decode_leaf(decl: &FieldDecl, record: &[u8]) -> LeafDecode {
    let start = decl.offset;
    let end = decl.offset.saturating_add(decl.length);
    if end > record.len() {
        let raw = if start < record.len() { record[start..].to_vec() } else { Vec::new() };
        return LeafDecode {
            value: String::new(),
            raw,
            findings: vec![Finding::new(
                "FIELD_OUT_OF_RANGE",
                format!(
                    "field {} [{}..{}] exceeds record length {}",
                    decl.name, start, end, record.len()
                ),
            )],
        };
    }
    let raw = record[start..end].to_vec();
    match &decl.kind {
        FieldKind::Alphanumeric => LeafDecode { value: render_alnum(&raw), raw, findings: Vec::new() },
        FieldKind::Numeric { scale, signed } => {
            let (s, findings) = render_numeric(&raw, *scale, *signed);
            LeafDecode { value: s, raw, findings }
        }
        // leaf_fields never yields a group, but keep this total.
        FieldKind::Group(_) => LeafDecode { value: String::new(), raw, findings: Vec::new() },
    }
}

/// Flatten a findings list into one CSV cell: `code:message` entries joined by `; `. Empty = clean.
fn findings_cell(findings: &[Finding]) -> String {
    let mut parts: Vec<String> = Vec::with_capacity(findings.len());
    for f in findings {
        parts.push(format!("{}:{}", f.code, f.message));
    }
    parts.join("; ")
}

/// `KOBOLD.CSV.EXPORT.1` -- export `records` against `copybook` into delimited text at the given [`Mode`]
/// under dialect `d`.
pub fn export(copybook: &Copybook, records: &[&[u8]], mode: Mode, dialect: &Dialect) -> String {
    let leaves = copybook.leaf_fields();
    let mut out = String::new();

    match mode {
        Mode::Compact => {
            // Header: leaf field names.
            let header: Vec<String> = leaves.iter().map(|f| f.name.clone()).collect();
            write_row(&header, dialect, &mut out);
            // One row of values per record.
            for rec in records {
                let row: Vec<String> =
                    leaves.iter().map(|f| decode_leaf(f, rec).value).collect();
                write_row(&row, dialect, &mut out);
            }
        }
        Mode::Audit => {
            let header: Vec<String> = vec![
                "field".into(),
                "value".into(),
                "pic".into(),
                "offset".into(),
                "length".into(),
                "raw_hex".into(),
                "findings".into(),
            ];
            write_row(&header, dialect, &mut out);
            for rec in records {
                for f in &leaves {
                    let dec = decode_leaf(f, rec);
                    let row = vec![
                        f.name.clone(),
                        dec.value,
                        f.pic.clone(),
                        f.offset.to_string(),
                        f.length.to_string(),
                        hex_lower(&dec.raw),
                        findings_cell(&dec.findings),
                    ];
                    write_row(&row, dialect, &mut out);
                }
            }
        }
        Mode::Evidence => {
            let header: Vec<String> = vec![
                "record_hash".into(),
                "copybook_hash".into(),
                "field".into(),
                "value".into(),
                "pic".into(),
                "offset".into(),
                "length".into(),
                "raw_hex".into(),
                "findings".into(),
            ];
            write_row(&header, dialect, &mut out);
            let copybook_hash = format!("sha256:{}", sha256::hex_digest(&copybook.canonical_bytes()));
            for rec in records {
                let record_hash = format!("sha256:{}", sha256::hex_digest(rec));
                for f in &leaves {
                    let dec = decode_leaf(f, rec);
                    let row = vec![
                        record_hash.clone(),
                        copybook_hash.clone(),
                        f.name.clone(),
                        dec.value,
                        f.pic.clone(),
                        f.offset.to_string(),
                        f.length.to_string(),
                        hex_lower(&dec.raw),
                        findings_cell(&dec.findings),
                    ];
                    write_row(&row, dialect, &mut out);
                }
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn copybook() -> Copybook {
        Copybook {
            record_name: "CUST".into(),
            encoding: "ascii".into(),
            fields: vec![
                FieldDecl::alnum("NAME", "X(4)", 0, 4),
                FieldDecl::numeric("AMT", "9(3)V99", 4, 5, 2, false),
            ],
        }
    }

    #[test]
    fn compact_header_and_values() {
        let cb = copybook();
        let recs: Vec<&[u8]> = vec![b"JOHN01250", b"JANE00099"];
        let csv = export(&cb, &recs, Mode::Compact, &Dialect::csv());
        assert_eq!(csv, "NAME,AMT\nJOHN,12.50\nJANE,0.99\n");
    }

    #[test]
    fn audit_is_tall_with_storage_truth() {
        let cb = copybook();
        let recs: Vec<&[u8]> = vec![b"JOHN01250"];
        let csv = export(&cb, &recs, Mode::Audit, &Dialect::csv());
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines[0], "field,value,pic,offset,length,raw_hex,findings");
        // AMT row: value 12.50, pic 9(3)V99, offset 4, length 5, raw_hex of "01250"
        assert!(lines.iter().any(|l| l.starts_with("AMT,12.50,9(3)V99,4,5,3031323530,")));
    }

    #[test]
    fn evidence_has_hashes() {
        let cb = copybook();
        let recs: Vec<&[u8]> = vec![b"JOHN01250"];
        let csv = export(&cb, &recs, Mode::Evidence, &Dialect::csv());
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(
            lines[0],
            "record_hash,copybook_hash,field,value,pic,offset,length,raw_hex,findings"
        );
        assert!(lines[1].starts_with("sha256:"));
    }

    #[test]
    fn numeric_nondigit_is_a_finding_not_coercion() {
        let cb = copybook();
        let recs: Vec<&[u8]> = vec![b"JOHN0AB50"]; // AMT = "0AB50", non-digits
        let csv = export(&cb, &recs, Mode::Audit, &Dialect::csv());
        // The findings cell is quoted (contains a comma); ensure NUMERIC_NONDIGIT appears and raw_hex intact.
        assert!(csv.contains("NUMERIC_NONDIGIT"));
        assert!(csv.contains("3041423530")); // raw_hex of "0AB50" preserved
    }

    #[test]
    fn numeric_formatting() {
        assert_eq!(format_digits(b"042", 0, false), "42");
        assert_eq!(format_digits(b"01250", 2, false), "12.50");
        assert_eq!(format_digits(b"0000", 0, false), "0");
        assert_eq!(format_digits(b"042", 0, true), "-42");
        assert_eq!(format_digits(b"00", 2, true), "0.00");
        assert_eq!(format_digits(b"5", 2, false), "0.05");
    }
}
