//! `KOBOLD.CSV.CONTROLTOTAL.1` -- the reconciliation killer feature.
//!
//! A batch CONTROL TOTAL is the figure banks reconcile a file against: the sum of an amount field across
//! every record, plus the record count. If the control total of the source file matches the control total
//! of the migrated/target file, the batch balanced; if not, money moved and someone must explain it.
//!
//! [`control_totals`] sums each named numeric leaf field across all records. Crucially it sums as EXACT
//! integer-scaled values (the digits at the field's implied scale, as `i128`), NEVER as floating point --
//! a `0.1 + 0.2 != 0.3` rounding drift in a financial control total is itself a defect. The sum is then
//! rendered back at the field's scale for the report. A non-numeric byte in a field contributes a
//! [`Finding`] and that record's value is treated as 0 for the sum (the finding makes the gap auditable).
//!
//! This module is independent of GnuCOBOL/libcob.

use crate::export::decode_leaf;
use crate::model::{Copybook, FieldKind, Finding};

/// A control total for one numeric field across a record set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlTotal {
    /// The field name summed.
    pub field: String,
    /// The number of records included in the sum.
    pub count: usize,
    /// The exact sum, rendered at the field's implied scale (e.g. `12345.67`), sign included.
    pub sum_rendered: String,
    /// Findings raised while summing (e.g. a non-numeric value, or an unknown field name).
    pub findings: Vec<Finding>,
}

/// `KOBOLD.CSV.CONTROLTOTAL.1` -- compute the control total of each field in `numeric_fields` across
/// `records`, decoded per `copybook`. Unknown or non-numeric field names yield a `CONTROL_FIELD_UNKNOWN`
/// finding with a zero sum (fail-closed: the reconciliation cannot silently skip a field it was told to sum).
pub fn control_totals(
    copybook: &Copybook,
    records: &[&[u8]],
    numeric_fields: &[&str],
) -> Vec<ControlTotal> {
    let leaves = copybook.leaf_fields();
    let mut out = Vec::with_capacity(numeric_fields.len());

    for &name in numeric_fields {
        let decl = leaves.iter().find(|f| f.name == name);
        let (scale, signed) = match decl.map(|d| &d.kind) {
            Some(FieldKind::Numeric { scale, signed }) => (*scale, *signed),
            Some(_) => {
                out.push(ControlTotal {
                    field: name.to_string(),
                    count: records.len(),
                    sum_rendered: "0".to_string(),
                    findings: vec![Finding::new(
                        "CONTROL_FIELD_NOT_NUMERIC",
                        format!("field {} is not a numeric field; cannot sum", name),
                    )],
                });
                continue;
            }
            None => {
                out.push(ControlTotal {
                    field: name.to_string(),
                    count: records.len(),
                    sum_rendered: "0".to_string(),
                    findings: vec![Finding::new(
                        "CONTROL_FIELD_UNKNOWN",
                        format!("field {} is not a leaf field of copybook {}", name, copybook.record_name),
                    )],
                });
                continue;
            }
        };
        let decl = decl.unwrap();

        let mut sum: i128 = 0;
        let mut findings: Vec<Finding> = Vec::new();
        for (ri, rec) in records.iter().enumerate() {
            let dec = decode_leaf(decl, rec);
            if !dec.findings.is_empty() {
                for f in dec.findings {
                    findings.push(Finding::new(
                        f.code,
                        format!("record {}: {} (treated as 0 in the sum)", ri, f.message),
                    ));
                }
                continue;
            }
            match scaled_int(&dec.value, scale) {
                Ok(v) => sum += v,
                Err(msg) => findings.push(Finding::new(
                    "CONTROL_VALUE_UNPARSED",
                    format!("record {}: {} (treated as 0 in the sum)", ri, msg),
                )),
            }
        }

        out.push(ControlTotal {
            field: name.to_string(),
            count: records.len(),
            sum_rendered: render_scaled(sum, scale, signed),
            findings,
        });
    }

    out
}

/// Parse a rendered numeric string (e.g. `-12.50`) into an exact integer scaled to `scale` decimal places.
/// `-12.50` at scale 2 -> -1250. Fail-closed on a malformed value or too-many fraction digits.
fn scaled_int(value: &str, scale: usize) -> Result<i128, String> {
    let mut s = value.trim();
    let mut negative = false;
    if let Some(rest) = s.strip_prefix('-') {
        negative = true;
        s = rest;
    } else if let Some(rest) = s.strip_prefix('+') {
        s = rest;
    }
    let (int_str, frac_str) = match s.split_once('.') {
        Some((i, f)) => (i, f),
        None => (s, ""),
    };
    if int_str.is_empty() && frac_str.is_empty() {
        return Err("empty numeric value".to_string());
    }
    for part in [int_str, frac_str] {
        if !part.chars().all(|c| c.is_ascii_digit()) {
            return Err(format!("non-numeric value {:?}", value));
        }
    }
    if frac_str.len() > scale {
        return Err(format!("value {:?} has more fraction digits than scale {}", value, scale));
    }
    let mut digits = String::new();
    digits.push_str(int_str);
    digits.push_str(frac_str);
    for _ in 0..(scale - frac_str.len()) {
        digits.push('0');
    }
    if digits.is_empty() {
        digits.push('0');
    }
    let mag: i128 = digits.parse::<i128>().map_err(|_| format!("value {:?} overflows i128", value))?;
    Ok(if negative { -mag } else { mag })
}

/// Render an exact integer-scaled `value` back to a decimal string at `scale`. `signed` is informational:
/// an unsigned field never produces a negative sum here, but a negative `i128` is still rendered with `-`
/// so a reconciliation never hides a sign.
fn render_scaled(value: i128, scale: usize, _signed: bool) -> String {
    let negative = value < 0;
    let mag = value.unsigned_abs();
    let mut digits = mag.to_string();
    while digits.len() <= scale {
        digits.insert(0, '0');
    }
    let int_len = digits.len() - scale;
    let mut s = String::new();
    if negative && mag != 0 {
        s.push('-');
    }
    s.push_str(&digits[..int_len]);
    if scale > 0 {
        s.push('.');
        s.push_str(&digits[int_len..]);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::FieldDecl;

    fn copybook() -> Copybook {
        Copybook {
            record_name: "TXN".into(),
            encoding: "ascii".into(),
            fields: vec![
                FieldDecl::alnum("ACCT", "X(4)", 0, 4),
                FieldDecl::numeric("AMT", "9(3)V99", 4, 5, 2, false),
            ],
        }
    }

    #[test]
    fn control_total_sums_a_field() {
        // KOBOLD.CSV.CONTROLTOTAL.1: 12.50 + 0.99 + 100.00 = 113.49
        let cb = copybook();
        let recs: Vec<&[u8]> = vec![b"A00101250", b"A00200099", b"A00310000"];
        let ct = control_totals(&cb, &recs, &["AMT"]);
        assert_eq!(ct.len(), 1);
        assert_eq!(ct[0].field, "AMT");
        assert_eq!(ct[0].count, 3);
        assert_eq!(ct[0].sum_rendered, "113.49");
        assert!(ct[0].findings.is_empty());
    }

    #[test]
    fn scaled_int_exact() {
        assert_eq!(scaled_int("12.50", 2).unwrap(), 1250);
        assert_eq!(scaled_int("0.99", 2).unwrap(), 99);
        assert_eq!(scaled_int("-1.00", 2).unwrap(), -100);
        assert_eq!(scaled_int("100", 2).unwrap(), 10000);
    }

    #[test]
    fn render_scaled_exact() {
        assert_eq!(render_scaled(11349, 2, false), "113.49");
        assert_eq!(render_scaled(-100, 2, true), "-1.00");
        assert_eq!(render_scaled(0, 2, false), "0.00");
        assert_eq!(render_scaled(42, 0, false), "42");
    }

    #[test]
    fn unknown_field_is_a_finding() {
        let cb = copybook();
        let recs: Vec<&[u8]> = vec![b"A00101250"];
        let ct = control_totals(&cb, &recs, &["NOPE"]);
        assert_eq!(ct[0].findings[0].code, "CONTROL_FIELD_UNKNOWN");
    }

    #[test]
    fn nonnumeric_field_name_is_a_finding() {
        let cb = copybook();
        let recs: Vec<&[u8]> = vec![b"A00101250"];
        let ct = control_totals(&cb, &recs, &["ACCT"]);
        assert_eq!(ct[0].findings[0].code, "CONTROL_FIELD_NOT_NUMERIC");
    }
}
