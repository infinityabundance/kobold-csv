//! # kobold-csv -- forensic CSV/delimited evidence for COBOL record migration
//!
//! Export raw COBOL records + their copybook into deterministic delimited (CSV/`|`/TSV) text that preserves
//! **both the semantic value AND the storage truth** (`pic` / `offset` / `length` / `raw_hex` /
//! `copybook_hash` / `record_hash` / `findings`), parse a Compact extract back into the exact record bytes,
//! prove the round trip, and compute the batch **control totals** banks reconcile on. Parsing and
//! re-encoding are **fail-closed**: a value too long for its field, a non-numeric value into a numeric
//! field, a header that does not match the copybook, or a malformed quoted cell yields a [`model::Finding`]
//! -- never a silent truncation, coercion, or best-effort guess.
//!
//! ## Non-claim
//!
//! **kobold-csv is clean-room and zero-libcob.** It links no COBOL runtime, contains no libcob-derived or
//! GnuCOBOL-derived code, and depends on no crate at all (`std`-only) -- in particular not on `gnucobol-rs`,
//! `gnucobol-rs-json`, `kobold-json`, or `kobold-xml`. It is **NOT a generic CSV library** and **NOT a
//! GnuCOBOL 3.2 parity claim.** It answers *"what should forensic delimited-file evidence for a COBOL record
//! migration / reconciliation / ETL review look like?"* Evidence here is the [`COURT_NAMESPACE`]
//! (`KOBOLD.CSV.*`) court.
//!
//! ## Courts
//!
//! * `KOBOLD.CSV.EXPORT.1` -- [`export::export`]: records + copybook -> delimited evidence (Compact / Audit
//!   / Evidence).
//! * `KOBOLD.CSV.PARSE.1` -- [`parse::parse_into`]: a Compact extract + copybook -> reconstructed record
//!   bytes (fail-closed).
//! * `KOBOLD.CSV.ROUNDTRIP.1` -- [`parse::roundtrip`]: records -> Compact CSV -> `parse_into` -> identical
//!   bytes (or an honest per-record non-roundtrip finding).
//! * `KOBOLD.CSV.DIFF.1` -- [`diff::diff`]: row/field-wise differences between a source and target table.
//! * `KOBOLD.CSV.CONTROLTOTAL.1` -- [`controltotal::control_totals`]: exact integer-scaled field sums +
//!   record count -- the batch control totals a reconciliation balances on.
//!
//! Quoting (`KOBOLD.CSV.ESCAPE`) is RFC-4180 style and lives in [`dialect`]; the writer and the fail-closed
//! [`dialect::parse_row`] reader are exact inverses. SHA-256 is the pure-Rust [`sha256`] module.

#![forbid(unsafe_code)]

pub mod controltotal;
pub mod diff;
pub mod dialect;
pub mod export;
pub mod model;
pub mod parse;
pub mod sha256;

/// The court namespace this crate's evidence is filed under.
pub const COURT_NAMESPACE: &str = "KOBOLD.CSV";

// Re-exports for the common surface.
pub use controltotal::{control_totals, ControlTotal};
pub use diff::{diff, parse_table, DiffEntry, DiffReport, Table};
pub use dialect::{parse_row, write_field, write_row, Dialect, LineTerminator};
pub use export::{export, Mode};
pub use model::{Copybook, DecodedField, FieldDecl, FieldKind, Finding};
pub use parse::{parse_into, roundtrip, RoundtripRecord, RoundtripReport};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn end_to_end_export_parse_roundtrip_diff_total() {
        // A small reconciliation through the whole public surface.
        let cb = Copybook {
            record_name: "ACCT".into(),
            encoding: "ascii".into(),
            fields: vec![
                FieldDecl::alnum("HOLDER", "X(6)", 0, 6),
                FieldDecl::numeric("BAL", "S9(4)V99", 6, 6, 2, true),
            ],
        };
        // BAL = +0123.45 zoned "012345" overpunch last '5' positive -> 'E' (+5).
        let recs: Vec<&[u8]> = vec![b"ALICE 01234E", b"BOB   00010A"]; // second BAL = +0.101? -> "00010A"

        // EXPORT.1 (Compact) + PARSE.1 + ROUNDTRIP.1
        let report = roundtrip(&cb, &recs, &Dialect::csv());
        assert!(report.all_identical(), "roundtrip: {:?}", report);

        // EXPORT.1 Evidence carries hashes.
        let evidence = export(&cb, &recs, Mode::Evidence, &Dialect::csv());
        assert!(evidence.contains("sha256:"));

        // DIFF.1: a table diffs cleanly against itself.
        let compact = export(&cb, &recs, Mode::Compact, &Dialect::csv());
        let t = parse_table(compact.as_bytes(), &Dialect::csv()).unwrap();
        assert!(diff(&t, &t).is_clean());

        // CONTROLTOTAL.1: sum BAL across the two records.
        let totals = control_totals(&cb, &recs, &["BAL"]);
        assert_eq!(totals[0].count, 2);
        assert!(totals[0].findings.is_empty());

        assert_eq!(COURT_NAMESPACE, "KOBOLD.CSV");
    }
}
