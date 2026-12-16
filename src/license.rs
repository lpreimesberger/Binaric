// Copyright (c) 2026 Creative Artistic Technology Camp

//! Shared SPDX license-expression and copyright-notice validation, plus the
//! consumer-side SPDX policy gate used by both `pkg` and `project`.
//!
//! License expressions are parsed under `spdx::ParseMode::STRICT`, so only real
//! SPDX short identifiers (case-sensitive), `WITH` exceptions, `AND`/`OR`
//! compounds, parentheses, and `LicenseRef-*` / `DocumentRef-*:LicenseRef-*`
//! terms are accepted. Freeform junk, `NOASSERTION`, `NONE`, and bare ambiguous
//! names like `BSD` or `GPL` are rejected by the parser.

use spdx::{Expression, LicenseItem, LicenseReq, ParseMode};
use std::collections::BTreeSet;

/// Maximum accepted length (in bytes) of a single SPDX license expression.
pub const MAX_LICENSE_BYTES: usize = 256;
/// Maximum number of copyright notice strings.
pub const MAX_COPYRIGHT_NOTICES: usize = 32;
/// Maximum accepted length (in bytes) of a single copyright notice string.
pub const MAX_COPYRIGHT_BYTES: usize = 512;

fn has_ascii_control(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// Validate a license expression: non-empty, `1..=256` bytes, no ASCII control
/// chars, and parseable under `spdx::ParseMode::STRICT`. Returns the parsed
/// expression on success.
pub fn validate_spdx_license(raw: &str) -> Result<Expression, String> {
    if raw.is_empty() {
        return Err("license must not be empty".to_string());
    }
    if raw.len() > MAX_LICENSE_BYTES {
        return Err(format!(
            "license exceeds {MAX_LICENSE_BYTES} bytes ({} bytes)",
            raw.len()
        ));
    }
    if has_ascii_control(raw) {
        return Err("license must not contain ASCII control characters".to_string());
    }
    let expr = Expression::parse_mode(raw, ParseMode::STRICT)
        .map_err(|e| format!("invalid SPDX license expression: {e}"))?;
    // The `spdx` crate exposes `NOASSERTION` (and, on some lists, `NONE`) as valid
    // identifiers, but the Binaric package format forbids them: a record must assert a
    // concrete license, never a sentinel. Reject them anywhere in the expression.
    for node in expr.iter() {
        if let spdx::expression::ExprNode::Req(r) = node {
            if let LicenseItem::Spdx { id, .. } = &r.req.license {
                if id.name == "NOASSERTION" || id.name == "NONE" {
                    return Err(format!(
                        "license expression must not use reserved id '{}'",
                        id.name
                    ));
                }
            }
        }
    }
    Ok(expr)
}

/// Validate copyright notices: non-empty array of `1..=32` strings, each
/// `1..=512` bytes, non-empty after trimming, and free of ASCII control chars.
pub fn validate_copyright(notices: &[String]) -> Result<(), String> {
    if notices.is_empty() {
        return Err("copyright must contain at least one notice".to_string());
    }
    if notices.len() > MAX_COPYRIGHT_NOTICES {
        return Err(format!(
            "copyright has {} notices (max {MAX_COPYRIGHT_NOTICES})",
            notices.len()
        ));
    }
    for (i, notice) in notices.iter().enumerate() {
        if notice.trim().is_empty() {
            return Err(format!("copyright notice #{i} must not be empty"));
        }
        if notice.len() > MAX_COPYRIGHT_BYTES {
            return Err(format!(
                "copyright notice #{i} exceeds {MAX_COPYRIGHT_BYTES} bytes ({} bytes)",
                notice.len()
            ));
        }
        if has_ascii_control(notice) {
            return Err(format!(
                "copyright notice #{i} must not contain ASCII control characters"
            ));
        }
    }
    Ok(())
}

/// Canonical string id for a single license requirement, used to match against
/// `--allow-license` / `--deny-license` policy entries.
fn license_req_id(req: &LicenseReq) -> String {
    match &req.license {
        LicenseItem::Spdx { id, .. } => id.name.to_string(),
        LicenseItem::Other { doc_ref, lic_ref } => {
            let mut s = String::new();
            if let Some(dr) = doc_ref {
                s.push_str("DocumentRef-");
                s.push_str(dr);
                s.push(':');
            }
            s.push_str("LicenseRef-");
            s.push_str(lic_ref);
            s
        }
    }
}

/// Validate a list of policy entries (each must be a single SPDX license id or
/// `LicenseRef-*`), used for manifest-level `allow_licenses` / `deny_licenses`.
pub fn validate_policy_ids(entries: &[String], what: &str) -> Result<(), String> {
    for entry in entries {
        validate_policy_id(entry, what)?;
    }
    Ok(())
}

/// Validate a policy entry and return its canonical id. Each `allow` / `deny`
/// entry must be a single SPDX license id or `LicenseRef-*` (a compound
/// expression is rejected so the gate semantics stay well-defined).
fn validate_policy_id(entry: &str, what: &str) -> Result<String, String> {
    let expr = validate_spdx_license(entry)?;
    let mut req_id: Option<String> = None;
    for node in expr.iter() {
        match node {
            spdx::expression::ExprNode::Op(_) => {
                return Err(format!(
                    "{what} entry '{entry}' must be a single license id, not a compound expression"
                ));
            }
            spdx::expression::ExprNode::Req(r) => {
                if req_id.is_some() {
                    return Err(format!(
                        "{what} entry '{entry}' must be a single license id, not a compound expression"
                    ));
                }
                req_id = Some(license_req_id(&r.req));
            }
        }
    }
    req_id.ok_or_else(|| format!("{what} entry '{entry}' is empty"))
}

/// Evaluate a license expression against consumer allow/deny policy using
/// SPDX `AND`/`OR` semantics (NOT substring matching).
///
/// * A non-empty `allow` list requires the expression to evaluate true where a
///   requirement is allowed iff it is in `allow` and not in `deny`. This lets
///   `"MIT OR GPL-3.0-only"` pass `--allow-license MIT --deny-license GPL-3.0-only`
///   (the consumer elects MIT) while `"MIT AND GPL-3.0-only"` fails.
/// * An empty `allow` list with a non-empty `deny` list requires every
///   requirement to be absent from `deny`.
/// * Both empty means no license policy is applied (always allowed).
pub fn license_allowed(
    expr: &Expression,
    allow: &[String],
    deny: &[String],
) -> Result<bool, String> {
    let allow_set: BTreeSet<String> = allow
        .iter()
        .map(|a| validate_policy_id(a, "--allow-license"))
        .collect::<Result<_, _>>()?;
    let deny_set: BTreeSet<String> = deny
        .iter()
        .map(|d| validate_policy_id(d, "--deny-license"))
        .collect::<Result<_, _>>()?;

    if !allow_set.is_empty() {
        Ok(expr.evaluate(|req| {
            let id = license_req_id(req);
            allow_set.contains(&id) && !deny_set.contains(&id)
        }))
    } else if !deny_set.is_empty() {
        Ok(expr.evaluate(|req| !deny_set.contains(&license_req_id(req))))
    } else {
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_accepts_valid_and_rejects_junk() {
        for good in [
            "MIT",
            "Apache-2.0 OR MIT",
            "Apache-2.0 WITH LLVM-exception",
            "LicenseRef-Proprietary",
            "BSD-3-Clause",
            "GPL-3.0-only",
            "(MIT OR Apache-2.0) AND LicenseRef-Proprietary",
        ] {
            assert!(validate_spdx_license(good).is_ok(), "should accept {good}");
        }
        for bad in ["", "do whatever", "BSD", "GPL", "NOASSERTION", "NONE"] {
            assert!(validate_spdx_license(bad).is_err(), "should reject {bad:?}");
        }
        // Length cap.
        let too_long = "A".repeat(MAX_LICENSE_BYTES + 1);
        assert!(validate_spdx_license(&too_long).is_err());
    }

    #[test]
    fn copyright_validation() {
        assert!(validate_copyright(&["Copyright (c) 2026 Acme Corp".to_string()]).is_ok());
        assert!(validate_copyright(&[]).is_err());
        let many: Vec<String> = (0..=MAX_COPYRIGHT_NOTICES)
            .map(|i| format!("Notice {i}"))
            .collect();
        assert!(validate_copyright(&many).is_err());
        let too_long = "x".repeat(MAX_COPYRIGHT_BYTES + 1);
        assert!(validate_copyright(&[too_long]).is_err());
        assert!(validate_copyright(&["   ".to_string()]).is_err());
        assert!(validate_copyright(&["has\ncontrol".to_string()]).is_err());
    }

    #[test]
    fn compound_policy_gates() {
        let or_expr = validate_spdx_license("MIT OR GPL-3.0-only").unwrap();
        let and_expr = validate_spdx_license("MIT AND GPL-3.0-only").unwrap();

        assert!(license_allowed(
            &or_expr,
            &["MIT".to_string()],
            &["GPL-3.0-only".to_string()]
        )
        .unwrap());
        assert!(!license_allowed(
            &and_expr,
            &["MIT".to_string()],
            &["GPL-3.0-only".to_string()]
        )
        .unwrap());

        // Empty allow, deny-only: `MIT OR GPL-3.0-only` still passes because the
        // consumer elects the non-denied MIT branch (`true OR false == true`).
        assert!(license_allowed(&or_expr, &[], &["GPL-3.0-only".to_string()]).unwrap());
        // `MIT AND GPL-3.0-only` fails deny-only (`true AND false == false`).
        assert!(!license_allowed(&and_expr, &[], &["GPL-3.0-only".to_string()]).unwrap());
        // Both empty -> no policy.
        assert!(license_allowed(&and_expr, &[], &[]).unwrap());

        // Compound allow entry is rejected.
        assert!(license_allowed(&or_expr, &["MIT OR Apache-2.0".to_string()], &[]).is_err());
    }
}
