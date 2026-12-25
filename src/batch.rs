// Copyright (c) 2026 Creative Artistic Technology Camp

use crate::edit::{EditOp, EditOutcome, EditRejection, Editor};
use crate::hash::CommittedProgram;
use crate::ir::{
    BedrockId, ChanTypedOp, DstPort, EffectMask, Lit, NodeBlueprint, NodeId, NodeKind, PrimOp,
    RegionId, ResourceId, SrcPort, SubgraphHash, Type,
};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub struct BatchReport {
    pub ops_applied: Vec<EditOp>,
    pub committed: Option<CommittedProgram>,
    pub bindings: BTreeMap<String, NodeId>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BatchError {
    pub line: usize,
    pub raw_line: String,
    pub rejection: Box<EditRejection>,
}

impl std::fmt::Display for BatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "batch error at line {}: {}",
            self.line, self.rejection.reason
        )
    }
}

impl std::error::Error for BatchError {}

fn batch_rej(line: usize, raw_line: &str, reason: impl Into<String>) -> BatchError {
    BatchError {
        line,
        raw_line: raw_line.to_string(),
        rejection: Box::new(EditRejection {
            reason: reason.into(),
            legal_sources: None,
            legal_ops: Vec::new(),
        }),
    }
}

/// Executes a batch edit script transactionally against `editor`.
///
/// Accepts either:
/// 1. A JSON array of `EditOp`s (starting with `[`), or
/// 2. The line-oriented Symbolic Graph-Edit DSL (`add`, `splice-hole`, `splice-edge`,
///    `wire`, `capture`, `delete`, `rollback`, `commit`, with optional `-> $name` bindings).
///
/// On any parse or verifier error, `editor` is left completely untouched.
pub fn apply_batch_script(editor: &mut Editor, script: &str) -> Result<BatchReport, BatchError> {
    let trimmed = script.trim_start();
    if trimmed.starts_with('[') {
        let ops: Vec<EditOp> = serde_json::from_str(trimmed)
            .map_err(|e| batch_rej(1, "<json-array>", format!("invalid EditOp JSON array: {e}")))?;
        let mut working = editor.clone();
        let mut ops_applied = Vec::with_capacity(ops.len());
        let mut committed = None;
        for (idx, op) in ops.into_iter().enumerate() {
            let line = idx + 1;
            let raw = serde_json::to_string(&op).unwrap_or_default();
            let outcome = working.apply(op.clone()).map_err(|rej| BatchError {
                line,
                raw_line: raw,
                rejection: Box::new(rej),
            })?;
            ops_applied.push(op);
            committed = match outcome {
                EditOutcome::Committed(c) => Some(c),
                EditOutcome::Edited { .. } | EditOutcome::RolledBack { .. } => None,
            };
        }
        *editor = working;
        return Ok(BatchReport {
            ops_applied,
            committed,
            bindings: BTreeMap::new(),
        });
    }

    let mut working = editor.clone();
    let mut ops_applied = Vec::new();
    let mut committed = None;
    let mut bindings: BTreeMap<String, NodeId> = BTreeMap::new();

    for (zero_idx, raw_line) in script.lines().enumerate() {
        let line_no = zero_idx + 1;
        let tokens =
            tokenize_dsl_line(raw_line).map_err(|msg| batch_rej(line_no, raw_line.trim(), msg))?;
        if tokens.is_empty() {
            continue;
        }

        let (op, bind_name) = parse_dsl_statement(&tokens, &working, &bindings)
            .map_err(|msg| batch_rej(line_no, raw_line.trim(), msg))?;

        let outcome = working.apply(op.clone()).map_err(|rej| BatchError {
            line: line_no,
            raw_line: raw_line.trim().to_string(),
            rejection: Box::new(rej),
        })?;
        ops_applied.push(op);

        match &outcome {
            EditOutcome::Committed(c) => {
                committed = Some(c.clone());
            }
            EditOutcome::Edited { created_nodes, .. } => {
                committed = None;
                if let Some(name) = bind_name {
                    let Some(&nid) = created_nodes.first() else {
                        return Err(batch_rej(
                            line_no,
                            raw_line.trim(),
                            format!("op produced no created node to bind to ${name}"),
                        ));
                    };
                    bindings.insert(name, nid);
                }
            }
            EditOutcome::RolledBack { .. } => {
                committed = None;
            }
        }
    }

    *editor = working;
    Ok(BatchReport {
        ops_applied,
        committed,
        bindings,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    LParen,
    RParen,
    LBracket,
    RBracket,
    Arrow,
    Str(String),
    HexBytes(Vec<u8>),
    Word(String),
}

fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, String> {
    if !hex.len().is_multiple_of(2) {
        return Err(format!(
            "hex literal #x\"{hex}\" must have an even number of digits"
        ));
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for (i, pair) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| format!("invalid hex digit at byte {i} in #x\"{hex}\""))?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| format!("invalid hex digit at byte {i} in #x\"{hex}\""))?;
        bytes.push(((hi << 4) | lo) as u8);
    }
    Ok(bytes)
}

fn tokenize_dsl_line(line: &str) -> Result<Vec<Tok>, String> {
    let mut tokens = Vec::new();
    let mut chars = line.char_indices().peekable();

    while let Some(&(idx, ch)) = chars.peek() {
        if ch.is_whitespace() || ch == ',' {
            chars.next();
            continue;
        }
        if ch == ';' {
            break;
        }
        if ch == '/' && line[idx..].starts_with("//") {
            break;
        }
        if ch == '#' && line[idx..].starts_with("#x\"") {
            chars.next(); // #
            chars.next(); // x
            chars.next(); // "
            let mut hex = String::new();
            let mut closed = false;
            for (_, c) in chars.by_ref() {
                if c == '"' {
                    closed = true;
                    break;
                }
                hex.push(c);
            }
            if !closed {
                return Err("unterminated #x\"...\" hex bytes literal".to_string());
            }
            tokens.push(Tok::HexBytes(decode_hex_bytes(&hex)?));
            continue;
        }
        if ch == '#' {
            // Treat `#` as a comment ONLY if empty/followed by whitespace or `#`
            // (so `#<64_hex>` subgraph hashes tokenize cleanly as Word).
            let rest = &line[idx + 1..];
            if rest.is_empty() || rest.starts_with(char::is_whitespace) || rest.starts_with('#') {
                break;
            }
        }

        match ch {
            '(' => {
                chars.next();
                tokens.push(Tok::LParen);
            }
            ')' => {
                chars.next();
                tokens.push(Tok::RParen);
            }
            '[' => {
                chars.next();
                tokens.push(Tok::LBracket);
            }
            ']' => {
                chars.next();
                tokens.push(Tok::RBracket);
            }
            '"' => {
                chars.next();
                let mut s = String::new();
                let mut closed = false;
                while let Some((_, c)) = chars.next() {
                    if c == '"' {
                        closed = true;
                        break;
                    }
                    if c == '\\' {
                        let Some((_, esc)) = chars.next() else {
                            return Err("unterminated string escape".to_string());
                        };
                        match esc {
                            '\\' => s.push('\\'),
                            '"' => s.push('"'),
                            'n' => s.push('\n'),
                            'r' => s.push('\r'),
                            't' => s.push('\t'),
                            'u' => {
                                let Some((_, open)) = chars.next() else {
                                    return Err("expected '{' after \\u".to_string());
                                };
                                if open != '{' {
                                    return Err("expected '{' after \\u".to_string());
                                }
                                let mut hex = String::new();
                                loop {
                                    let Some((_, hc)) = chars.next() else {
                                        return Err("unterminated \\u{...} escape".to_string());
                                    };
                                    if hc == '}' {
                                        break;
                                    }
                                    hex.push(hc);
                                }
                                let code = u32::from_str_radix(&hex, 16)
                                    .map_err(|_| format!("invalid \\u{{{hex}}} escape"))?;
                                let decoded = char::from_u32(code)
                                    .ok_or_else(|| format!("invalid unicode scalar 0x{hex}"))?;
                                s.push(decoded);
                            }
                            other => return Err(format!("unknown string escape \\{other}")),
                        }
                    } else {
                        s.push(c);
                    }
                }
                if !closed {
                    return Err("unterminated string literal".to_string());
                }
                tokens.push(Tok::Str(s));
            }
            _ => {
                let start = idx;
                let mut end = idx;
                while let Some(&(j, c)) = chars.peek() {
                    if c.is_whitespace() || matches!(c, '(' | ')' | '[' | ']' | ',' | '"' | ';') {
                        break;
                    }
                    chars.next();
                    end = j + c.len_utf8();
                }
                let word = &line[start..end];
                if word == "->" {
                    tokens.push(Tok::Arrow);
                } else {
                    tokens.push(Tok::Word(word.to_string()));
                }
            }
        }
    }

    Ok(tokens)
}

fn expect_word<'a>(tokens: &'a [Tok], pos: &mut usize, what: &str) -> Result<&'a str, String> {
    match tokens.get(*pos) {
        Some(Tok::Word(w)) => {
            *pos += 1;
            Ok(w.as_str())
        }
        other => Err(format!("expected {what}, got {other:?}")),
    }
}

fn parse_dsl_statement(
    tokens: &[Tok],
    working: &Editor,
    bindings: &BTreeMap<String, NodeId>,
) -> Result<(EditOp, Option<String>), String> {
    let mut end = tokens.len();
    let mut bind_name: Option<String> = None;

    if end >= 2 {
        if let (Tok::Arrow, Tok::Word(w)) = (&tokens[end - 2], &tokens[end - 1]) {
            if let Some(name) = w.strip_prefix('$') {
                if name.is_empty() {
                    return Err("empty binding name after '$'".to_string());
                }
                bind_name = Some(name.to_string());
                end -= 2;
            }
        }
    }

    let stmt = &tokens[..end];
    let mut pos = 0usize;
    let cmd = expect_word(stmt, &mut pos, "command")?;

    let op = match cmd {
        "add" | "AddNode" => {
            let reg_tok = expect_word(stmt, &mut pos, "region ref")?;
            let region = parse_reg_ref(reg_tok, working, bindings)?;
            let blueprint = parse_blueprint(stmt, &mut pos)?;
            if pos != stmt.len() {
                return Err(format!("unexpected trailing tokens: {:?}", &stmt[pos..]));
            }
            EditOp::AddNode { region, blueprint }
        }
        "splice-hole" | "SpliceHole" => {
            let hole_tok = expect_word(stmt, &mut pos, "hole ref")?;
            let hole = parse_hole_ref(hole_tok, working, bindings)?;
            let blueprint = parse_blueprint(stmt, &mut pos)?;
            let mut out_port = 0u16;
            if pos < stmt.len() {
                let kw = expect_word(stmt, &mut pos, "'out'")?;
                if kw != "out" {
                    return Err(format!("expected 'out <port>', got '{kw}'"));
                }
                let p_raw = expect_word(stmt, &mut pos, "out port")?;
                out_port = p_raw
                    .parse::<u16>()
                    .map_err(|e| format!("invalid out port '{p_raw}': {e}"))?;
            }
            if pos != stmt.len() {
                return Err(format!("unexpected trailing tokens: {:?}", &stmt[pos..]));
            }
            EditOp::SpliceHole {
                hole,
                blueprint,
                out_port,
            }
        }
        "splice-edge" | "SpliceEdge" => {
            let dst_tok = expect_word(stmt, &mut pos, "destination port ref")?;
            let dst = parse_dst_ref(dst_tok, working, bindings)?;
            let blueprint = parse_blueprint(stmt, &mut pos)?;
            let mut in_port = 0u16;
            let mut out_port = 0u16;
            while pos < stmt.len() {
                let kw = expect_word(stmt, &mut pos, "'in' or 'out'")?;
                match kw {
                    "in" => {
                        let p_raw = expect_word(stmt, &mut pos, "in port")?;
                        in_port = p_raw
                            .parse::<u16>()
                            .map_err(|e| format!("invalid in port '{p_raw}': {e}"))?;
                    }
                    "out" => {
                        let p_raw = expect_word(stmt, &mut pos, "out port")?;
                        out_port = p_raw
                            .parse::<u16>()
                            .map_err(|e| format!("invalid out port '{p_raw}': {e}"))?;
                    }
                    other => {
                        return Err(format!("expected 'in' or 'out', got '{other}'"));
                    }
                }
            }
            EditOp::SpliceEdge {
                dst,
                blueprint,
                in_port,
                out_port,
            }
        }
        "wire" | "Wire" => {
            if bind_name.is_some() {
                return Err("'wire' does not create a node to bind".to_string());
            }
            let src_tok = expect_word(stmt, &mut pos, "source port ref")?;
            let dst_tok = expect_word(stmt, &mut pos, "destination port ref")?;
            if pos != stmt.len() {
                return Err(format!("unexpected trailing tokens: {:?}", &stmt[pos..]));
            }
            let src = parse_src_ref(src_tok, working, bindings)?;
            let dst = parse_dst_ref(dst_tok, working, bindings)?;
            EditOp::Wire { src, dst }
        }
        "capture" | "CaptureOuter" => {
            if bind_name.is_some() {
                return Err("'capture' does not create a node to bind".to_string());
            }
            let src_tok = expect_word(stmt, &mut pos, "outer source port ref")?;
            let reg_tok = expect_word(stmt, &mut pos, "target region ref")?;
            if pos != stmt.len() {
                return Err(format!("unexpected trailing tokens: {:?}", &stmt[pos..]));
            }
            let outer_src = parse_src_ref(src_tok, working, bindings)?;
            let target_region = parse_reg_ref(reg_tok, working, bindings)?;
            EditOp::CaptureOuter {
                outer_src,
                target_region,
            }
        }
        "delete" | "DeleteNode" => {
            if bind_name.is_some() {
                return Err("'delete' does not create a node to bind".to_string());
            }
            let node_tok = expect_word(stmt, &mut pos, "node ref")?;
            if pos != stmt.len() {
                return Err(format!("unexpected trailing tokens: {:?}", &stmt[pos..]));
            }
            let node = parse_node_ref(node_tok, bindings)?;
            EditOp::DeleteNode { node }
        }
        "rollback" | "Rollback" => {
            if bind_name.is_some() {
                return Err("'rollback' does not create a node to bind".to_string());
            }
            let steps_tok = expect_word(stmt, &mut pos, "rollback step count")?;
            if pos != stmt.len() {
                return Err(format!("unexpected trailing tokens: {:?}", &stmt[pos..]));
            }
            let steps = steps_tok
                .parse::<usize>()
                .map_err(|e| format!("invalid rollback steps '{steps_tok}': {e}"))?;
            EditOp::Rollback { steps }
        }
        "commit" | "Commit" => {
            if bind_name.is_some() {
                return Err("'commit' does not create a node to bind".to_string());
            }
            if pos != stmt.len() {
                return Err(format!("unexpected trailing tokens: {:?}", &stmt[pos..]));
            }
            EditOp::Commit
        }
        other => return Err(format!("unknown batch command '{other}'")),
    };

    Ok((op, bind_name))
}

fn parse_node_ref(tok: &str, bindings: &BTreeMap<String, NodeId>) -> Result<NodeId, String> {
    if let Some(name) = tok.strip_prefix('$') {
        return bindings
            .get(name)
            .copied()
            .ok_or_else(|| format!("unknown bound node '${name}'"));
    }
    if let Some(raw_id) = tok.strip_prefix('n') {
        let id = raw_id
            .parse::<u32>()
            .map_err(|e| format!("invalid node ref '{tok}': {e}"))?;
        return Ok(NodeId(id));
    }
    Err(format!(
        "invalid node ref '{tok}' (expected n<id> or $<name>)"
    ))
}

fn parse_reg_ref(
    tok: &str,
    working: &Editor,
    bindings: &BTreeMap<String, NodeId>,
) -> Result<RegionId, String> {
    if let Some(raw_id) = tok.strip_prefix('r') {
        if let Ok(id) = raw_id.parse::<u32>() {
            return Ok(RegionId(id));
        }
    }
    if let Some((head, sub)) = tok.rsplit_once('.') {
        let nid = parse_node_ref(head, bindings)?;
        let node = working
            .program()
            .nodes
            .get(&nid)
            .ok_or_else(|| format!("missing node {:?} for region ref '{tok}'", nid))?;
        return match (&node.kind, sub) {
            (NodeKind::Gamma { branches, .. }, "false") => Ok(branches[0]),
            (NodeKind::Gamma { branches, .. }, "true") => Ok(branches[1]),
            (NodeKind::Theta { body, .. }, "body") => Ok(*body),
            (NodeKind::Match { arms, .. }, rest) => {
                if let Some(arm_str) = rest.strip_prefix("arm") {
                    let idx = arm_str
                        .parse::<usize>()
                        .map_err(|e| format!("invalid match arm index '.{sub}': {e}"))?;
                    arms.get(idx).copied().ok_or_else(|| {
                        format!(
                            "match {:?} arm index {idx} out of bounds (len={})",
                            nid,
                            arms.len()
                        )
                    })
                } else {
                    Err(format!(
                        "invalid region suffix '.{sub}' on {:?} in '{tok}'",
                        nid
                    ))
                }
            }
            (NodeKind::Par { branches, .. }, rest) if rest.starts_with("branch") => {
                let idx = rest["branch".len()..]
                    .parse::<usize>()
                    .map_err(|e| format!("invalid par branch index '.{sub}': {e}"))?;
                branches.get(idx).copied().ok_or_else(|| {
                    format!(
                        "par {:?} branch index {idx} out of bounds (len={})",
                        nid,
                        branches.len()
                    )
                })
            }
            _ => Err(format!(
                "invalid region suffix '.{sub}' on {:?} in '{tok}'",
                nid
            )),
        };
    }
    Err(format!(
        "invalid region ref '{tok}' (expected r<id>, $<name>.false|true|body, or n<id>.false|true|body)"
    ))
}

fn parse_src_ref(
    tok: &str,
    working: &Editor,
    bindings: &BTreeMap<String, NodeId>,
) -> Result<SrcPort, String> {
    if let Some((head, tail)) = tok.rsplit_once('.') {
        if let Some(idx_str) = tail.strip_prefix('a') {
            if !idx_str.is_empty() && idx_str.chars().all(|c| c.is_ascii_digit()) {
                let rid = parse_reg_ref(head, working, bindings)?;
                let idx = idx_str
                    .parse::<u16>()
                    .map_err(|e| format!("invalid arg index in '{tok}': {e}"))?;
                return Ok(SrcPort::RegionArg(rid, idx));
            }
        }
        let nid = parse_node_ref(head, bindings)?;
        let port_raw = tail.strip_prefix("out").unwrap_or(tail);
        let port = port_raw
            .parse::<u16>()
            .map_err(|e| format!("invalid output port in '{tok}': {e}"))?;
        return Ok(SrcPort::NodeOut(nid, port));
    }

    let nid = parse_node_ref(tok, bindings)?;
    Ok(SrcPort::NodeOut(nid, 0))
}

fn parse_dst_ref(
    tok: &str,
    working: &Editor,
    bindings: &BTreeMap<String, NodeId>,
) -> Result<DstPort, String> {
    let Some((head, tail)) = tok.rsplit_once('.') else {
        return Err(format!(
            "invalid dst ref '{tok}' (expected <region>.res<idx> or <node>.in<idx>)"
        ));
    };
    if let Some(idx_str) = tail.strip_prefix("res") {
        let rid = parse_reg_ref(head, working, bindings)?;
        let idx = idx_str
            .parse::<u16>()
            .map_err(|e| format!("invalid result port in '{tok}': {e}"))?;
        return Ok(DstPort::RegionResult(rid, idx));
    }
    if let Some(idx_str) = tail.strip_prefix("in") {
        let nid = parse_node_ref(head, bindings)?;
        let idx = idx_str
            .parse::<u16>()
            .map_err(|e| format!("invalid input port in '{tok}': {e}"))?;
        return Ok(DstPort::NodeIn(nid, idx));
    }
    Err(format!(
        "invalid dst ref '{tok}' (expected .res<idx> or .in<idx>)"
    ))
}

fn parse_hole_ref(
    tok: &str,
    working: &Editor,
    bindings: &BTreeMap<String, NodeId>,
) -> Result<NodeId, String> {
    let raw_digits = tok
        .strip_prefix("?h")
        .or_else(|| tok.strip_prefix('h'))
        .unwrap_or(tok);
    if !raw_digits.is_empty() && raw_digits.chars().all(|c| c.is_ascii_digit()) {
        let id = raw_digits
            .parse::<u32>()
            .map_err(|e| format!("invalid hole id '{tok}': {e}"))?;
        return Ok(NodeId(id));
    }

    let dst = parse_dst_ref(tok, working, bindings)?;
    let Some(SrcPort::NodeOut(hid, 0)) = working.program().src_of_dst(dst) else {
        return Err(format!(
            "destination '{tok}' does not currently hold a hole"
        ));
    };
    let Some(node) = working.program().nodes.get(&hid) else {
        return Err(format!("missing hole node {:?}", hid));
    };
    if !node.is_hole() {
        return Err(format!(
            "destination '{tok}' is wired to {:?}, not a hole",
            hid
        ));
    }
    Ok(hid)
}

fn parse_prim_name(w: &str) -> Option<PrimOp> {
    match w.to_ascii_lowercase().as_str() {
        "add" => Some(PrimOp::Add),
        "sub" => Some(PrimOp::Sub),
        "mul" => Some(PrimOp::Mul),
        "bitand" => Some(PrimOp::BitAnd),
        "eq" => Some(PrimOp::Eq),
        "lt" => Some(PrimOp::Lt),
        "str_eq" | "streq" => Some(PrimOp::StrEq),
        "str_concat" | "strconcat" => Some(PrimOp::StrConcat),
        "i64_to_str" | "i64tostr" => Some(PrimOp::I64ToStr),
        "not" => Some(PrimOp::Not),
        "and" => Some(PrimOp::And),
        "or" => Some(PrimOp::Or),
        "bytes_len" | "byteslen" => Some(PrimOp::BytesLen),
        "bytes_eq" | "byteseq" => Some(PrimOp::BytesEq),
        "bytes_concat" | "bytesconcat" => Some(PrimOp::BytesConcat),
        "bytes_at" | "bytesat" => Some(PrimOp::BytesAt),
        "bytes_slice" | "bytesslice" => Some(PrimOp::BytesSlice),
        "bytes_of_u8" | "bytesofu8" => Some(PrimOp::BytesOfU8),
        "str_as_bytes" | "strasbytes" => Some(PrimOp::StrAsBytes),
        "str_from_bytes" | "strfrombytes" => Some(PrimOp::StrFromBytes),
        "bitor" => Some(PrimOp::BitOr),
        "bitxor" => Some(PrimOp::BitXor),
        "bitnot" => Some(PrimOp::BitNot),
        "shl" => Some(PrimOp::Shl),
        "shr_u" | "shru" => Some(PrimOp::ShrU),
        "shr_s" | "shrs" => Some(PrimOp::ShrS),
        "div_s" | "divs" => Some(PrimOp::DivS),
        "rem_s" | "rems" => Some(PrimOp::RemS),
        "div_u" | "divu" => Some(PrimOp::DivU),
        "rem_u" | "remu" => Some(PrimOp::RemU),
        "lt_u" | "ltu" => Some(PrimOp::LtU),
        "rotl" => Some(PrimOp::Rotl),
        "rotr" => Some(PrimOp::Rotr),
        "clz" => Some(PrimOp::Clz),
        "ctz" => Some(PrimOp::Ctz),
        "popcnt" | "popcount" => Some(PrimOp::Popcnt),
        other => PrimOp::ALL.iter().copied().find(|op| op.name() == other),
    }
}

fn parse_bedrock_name(w: &str) -> Option<BedrockId> {
    BedrockId::from_name(w)
}

fn parse_batch_type(tokens: &[Tok], pos: &mut usize) -> Result<Type, String> {
    match tokens.get(*pos) {
        Some(Tok::LParen) => {
            *pos += 1;
            let head = expect_word(tokens, pos, "'cap' or 'sum'")?;
            if head.eq_ignore_ascii_case("cap") {
                if matches!(tokens.get(*pos), Some(Tok::LParen)) {
                    *pos += 1;
                    let end = expect_word(tokens, pos, "'tx_t' or 'rx_t'")?;
                    let inner = parse_batch_type(tokens, pos)?;
                    match tokens.get(*pos) {
                        Some(Tok::RParen) => *pos += 1,
                        other => return Err(format!("expected ')', got {other:?}")),
                    }
                    match tokens.get(*pos) {
                        Some(Tok::RParen) => *pos += 1,
                        other => return Err(format!("expected ')', got {other:?}")),
                    }
                    return match end.to_ascii_lowercase().as_str() {
                        "tx_t" => Ok(Type::Cap(ResourceId::TxT(Box::new(inner)))),
                        "rx_t" => Ok(Type::Cap(ResourceId::RxT(Box::new(inner)))),
                        other => Err(format!("expected 'tx_t' or 'rx_t', got '{other}'")),
                    };
                }
                let res = expect_word(tokens, pos, "resource name")?;
                match tokens.get(*pos) {
                    Some(Tok::RParen) => *pos += 1,
                    other => return Err(format!("expected ')', got {other:?}")),
                }
                parse_cap_resource(res)
            } else if head.eq_ignore_ascii_case("sum") {
                let mut variants = Vec::new();
                while let Some(tok) = tokens.get(*pos) {
                    if matches!(tok, Tok::RParen) {
                        *pos += 1;
                        if variants.is_empty() {
                            return Err("sum type must have at least 1 variant".to_string());
                        }
                        return Ok(Type::Sum(variants));
                    }
                    variants.push(parse_type_list(tokens, pos)?);
                }
                Err("unclosed '(' in sum type".to_string())
            } else {
                Err(format!(
                    "expected '(cap ...)' or '(sum ...)', got '({head} ...)'"
                ))
            }
        }
        Some(Tok::Word(w)) => {
            *pos += 1;
            parse_single_type(w)
        }
        other => Err(format!("unexpected token in type: {other:?}")),
    }
}

fn parse_type_list(tokens: &[Tok], pos: &mut usize) -> Result<Vec<Type>, String> {
    match tokens.get(*pos) {
        Some(Tok::LParen) => *pos += 1,
        other => return Err(format!("expected '(' starting type list, got {other:?}")),
    }
    let mut tys = Vec::new();
    while let Some(tok) = tokens.get(*pos) {
        if matches!(tok, Tok::RParen) {
            *pos += 1;
            return Ok(tys);
        }
        tys.push(parse_batch_type(tokens, pos)?);
    }
    Err("unclosed '(' in type list".to_string())
}

fn parse_cap_resource(res: &str) -> Result<Type, String> {
    ResourceId::from_name(res)
        .map(Type::Cap)
        .ok_or_else(|| format!("unknown capability resource '{res}'"))
}

fn parse_single_type(w: &str) -> Result<Type, String> {
    let low = w.to_ascii_lowercase();
    match low.as_str() {
        "i64" => Ok(Type::I64),
        "bool" => Ok(Type::Bool),
        "str" => Ok(Type::Str),
        "bytes" => Ok(Type::Bytes),
        "buf" => Ok(Type::Buf),
        _ => {
            let inner = low
                .strip_prefix("cap:")
                .or_else(|| low.strip_prefix("cap(").and_then(|s| s.strip_suffix(')')))
                .unwrap_or(low.as_str());
            ResourceId::from_name(inner)
                .map(Type::Cap)
                .ok_or_else(|| format!("unknown type '{low}'"))
        }
    }
}

fn parse_effect_list(tokens: &[Tok], pos: &mut usize) -> Result<EffectMask, String> {
    match tokens.get(*pos) {
        Some(Tok::LBracket) => *pos += 1,
        other => return Err(format!("expected '[' starting effect mask, got {other:?}")),
    }
    let mut mask = EffectMask::PURE;
    while let Some(tok) = tokens.get(*pos) {
        match tok {
            Tok::RBracket => {
                *pos += 1;
                return Ok(mask);
            }
            Tok::Word(w) => {
                *pos += 1;
                match w.to_ascii_lowercase().as_str() {
                    "pure" => {}
                    "io" => mask = mask.union(EffectMask::IO),
                    "kv" => mask = mask.union(EffectMask::KV),
                    "secret" => mask = mask.union(EffectMask::SECRET),
                    "clock" => mask = mask.union(EffectMask::CLOCK),
                    "http" => mask = mask.union(EffectMask::HTTP),
                    "fs" => mask = mask.union(EffectMask::FS),
                    "net" => mask = mask.union(EffectMask::NET),
                    "crypto" => mask = mask.union(EffectMask::CRYPTO),
                    "hw" => mask = mask.union(EffectMask::HW),
                    "raw" => mask = mask.union(EffectMask::RAW),
                    "sched" => mask = mask.union(EffectMask::SCHED),
                    "proc" => mask = mask.union(EffectMask::PROC),
                    "env" => mask = mask.union(EffectMask::ENV),
                    "ui" => mask = mask.union(EffectMask::UI),
                    "clipboard" => mask = mask.union(EffectMask::CLIPBOARD),
                    "trust" => mask = mask.union(EffectMask::TRUST),
                    other => return Err(format!("unknown effect '{other}'")),
                }
            }
            other => return Err(format!("unexpected token in effect mask: {other:?}")),
        }
    }
    Err("unclosed '[' in effect mask".to_string())
}

fn parse_blueprint(tokens: &[Tok], pos: &mut usize) -> Result<NodeBlueprint, String> {
    let head = expect_word(tokens, pos, "blueprint")?;
    match head.to_ascii_lowercase().as_str() {
        "const" => {
            let ty_word = expect_word(tokens, pos, "const type (i64|bool|str)")?;
            match ty_word.to_ascii_lowercase().as_str() {
                "i64" => {
                    let val_word = expect_word(tokens, pos, "i64 literal")?;
                    let val = val_word
                        .parse::<i64>()
                        .map_err(|e| format!("invalid i64 '{val_word}': {e}"))?;
                    Ok(NodeBlueprint::Const(Lit::I64(val)))
                }
                "bool" => {
                    let val_word = expect_word(tokens, pos, "bool literal")?;
                    match val_word {
                        "true" => Ok(NodeBlueprint::Const(Lit::Bool(true))),
                        "false" => Ok(NodeBlueprint::Const(Lit::Bool(false))),
                        _ => Err(format!("invalid bool '{val_word}'")),
                    }
                }
                "str" => match tokens.get(*pos) {
                    Some(Tok::Str(s)) => {
                        *pos += 1;
                        Ok(NodeBlueprint::Const(Lit::Str(s.clone())))
                    }
                    other => Err(format!("expected quoted string literal, got {other:?}")),
                },
                "bytes" => match tokens.get(*pos) {
                    Some(Tok::HexBytes(b)) => {
                        *pos += 1;
                        Ok(NodeBlueprint::Const(Lit::Bytes(b.clone())))
                    }
                    other => Err(format!(
                        "expected #x\"...\" hex bytes literal, got {other:?}"
                    )),
                },
                other => Err(format!("unknown const type '{other}'")),
            }
        }
        "prim" => {
            let op_word = expect_word(tokens, pos, "prim op")?;
            let op =
                parse_prim_name(op_word).ok_or_else(|| format!("unknown prim op '{op_word}'"))?;
            Ok(NodeBlueprint::PrimOp(op))
        }
        "bedrock" => {
            let b_word = expect_word(tokens, pos, "bedrock op")?;
            let id = parse_bedrock_name(b_word)
                .ok_or_else(|| format!("unknown bedrock op '{b_word}'"))?;
            Ok(NodeBlueprint::BedrockCall(id))
        }
        "gamma" => {
            let forwarded_types = parse_type_list(tokens, pos)?;
            match tokens.get(*pos) {
                Some(Tok::Arrow) => *pos += 1,
                other => return Err(format!("expected '->' in gamma blueprint, got {other:?}")),
            }
            let output_types = parse_type_list(tokens, pos)?;
            Ok(NodeBlueprint::Gamma {
                forwarded_types,
                output_types,
            })
        }
        "theta" => {
            let loop_types = parse_type_list(tokens, pos)?;
            Ok(NodeBlueprint::Theta { loop_types })
        }
        "inject" => {
            let ty = parse_batch_type(tokens, pos)?;
            let Type::Sum(variants) = ty else {
                return Err(format!("inject expects (sum ...) type, got {ty:?}"));
            };
            let tag_word = expect_word(tokens, pos, "inject tag u16")?;
            let tag = tag_word
                .parse::<u16>()
                .map_err(|e| format!("invalid inject tag '{tag_word}': {e}"))?;
            if (tag as usize) >= variants.len() {
                return Err(format!(
                    "inject tag {tag} out of bounds for {} variant(s)",
                    variants.len()
                ));
            }
            Ok(NodeBlueprint::Inject { variants, tag })
        }
        "match" => {
            let ty = parse_batch_type(tokens, pos)?;
            let Type::Sum(variants) = ty else {
                return Err(format!("match expects (sum ...) type, got {ty:?}"));
            };
            let forwarded_types = parse_type_list(tokens, pos)?;
            match tokens.get(*pos) {
                Some(Tok::Arrow) => *pos += 1,
                other => return Err(format!("expected '->' in match blueprint, got {other:?}")),
            }
            let output_types = parse_type_list(tokens, pos)?;
            Ok(NodeBlueprint::Match {
                variants,
                forwarded_types,
                output_types,
            })
        }
        "call" => {
            let hash_word = expect_word(tokens, pos, "call target #<64_hex>")?;
            let hex = hash_word
                .strip_prefix('#')
                .ok_or_else(|| format!("expected '#<64_hex>', got '{hash_word}'"))?;
            let target = SubgraphHash::from_hex(hex)?;
            let effects = parse_effect_list(tokens, pos)?;
            let arg_types = parse_type_list(tokens, pos)?;
            match tokens.get(*pos) {
                Some(Tok::Arrow) => *pos += 1,
                other => return Err(format!("expected '->' in call blueprint, got {other:?}")),
            }
            let result_types = parse_type_list(tokens, pos)?;
            Ok(NodeBlueprint::Call {
                target,
                arg_types,
                result_types,
                effects,
            })
        }
        // v0.9b: `spawn #<64_hex> [effects] (arg types...)`; the target returns `()`.
        "spawn" => {
            let hash_word = expect_word(tokens, pos, "spawn target #<64_hex>")?;
            let hex = hash_word
                .strip_prefix('#')
                .ok_or_else(|| format!("expected '#<64_hex>', got '{hash_word}'"))?;
            let target = SubgraphHash::from_hex(hex)?;
            let effects = parse_effect_list(tokens, pos)?;
            let arg_types = parse_type_list(tokens, pos)?;
            Ok(NodeBlueprint::Spawn {
                target,
                arg_types,
                effects,
            })
        }
        "seq" => {
            let types = parse_type_list(tokens, pos)?;
            if types.is_empty() {
                return Err("seq blueprint requires at least 1 type".to_string());
            }
            Ok(NodeBlueprint::Seq { types })
        }
        "typed" => {
            let op_word = expect_word(tokens, pos, "typed channel op")?;
            let mut op = ChanTypedOp::from_name(&op_word.to_ascii_lowercase())
                .ok_or_else(|| format!("unknown typed channel op '{op_word}'"))?;
            let msg_ty = parse_batch_type(tokens, pos)?;
            // v0.14 event sources: `typed <op> <T> <arm> [<pin|panel>]`, as in the S-expr form.
            let mut statics = [0u16; 2];
            for slot in statics.iter_mut().take(op.static_words()) {
                let w = expect_word(tokens, pos, "arm / pin / panel (u16)")?;
                *slot = w.parse::<u16>().map_err(|_| {
                    format!("typed '{op_word}' static data must be a u16, got '{w}'")
                })?;
            }
            op = op.with_static(statics[0], statics[1]);
            Ok(NodeBlueprint::ChanTyped { op, msg_ty })
        }
        _ => {
            if let Some(op) = parse_prim_name(head) {
                return Ok(NodeBlueprint::PrimOp(op));
            }
            if let Some(id) = parse_bedrock_name(head) {
                return Ok(NodeBlueprint::BedrockCall(id));
            }
            Err(format!("unknown blueprint '{head}'"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hello_loop_trace;
    use crate::interp::{exec, HostArg, HostResult, RecordingHost};

    #[test]
    fn batch_sum_to_n_exact_hash_and_exec() {
        let mut editor = Editor::new(EffectMask::PURE, vec![Type::I64], vec![Type::I64]);
        let script = r#"
            ; Synthesize sum_to_n(n) in one atomic transaction
            splice-hole r0.res0 gamma (i64) -> (i64) -> $g
            splice-hole $g.in0 prim lt -> $cond
            wire r0.a0 $g.in1
            splice-hole $cond.in0 const i64 0
            wire r0.a0 $cond.in1
            splice-hole $g.false.res0 const i64 0
            splice-hole $g.true.res0 theta (i64 i64) out 1 -> $loop
            wire $g.true.a0 $loop.in0
            splice-hole $loop.in1 const i64 0
            splice-hole $loop.body.res0 prim lt -> $cont
            splice-hole $loop.body.res1 prim sub -> $rem
            splice-hole $loop.body.res2 prim add -> $acc
            wire $loop.body.a0 $rem.in0
            splice-hole $rem.in1 const i64 1
            wire $loop.body.a1 $acc.in0
            wire $loop.body.a0 $acc.in1
            splice-hole $cont.in0 const i64 0
            wire $rem $cont.in1
            commit
        "#;

        let report = apply_batch_script(&mut editor, script).expect("batch sum_to_n must succeed");
        assert_eq!(report.ops_applied.len(), 19);
        let committed = report.committed.expect("final op was commit");
        assert_eq!(
            committed.hash_hex(),
            "3ed4b2ba32756654bb35588702ffb04eda9c28e2aae671edeaea6b92bca7900c"
        );

        for (n, want) in [(0, 0), (3, 6), (10, 55), (-4, 0)] {
            let mut host = RecordingHost::default();
            let res =
                exec(&committed, vec![HostArg::I64(n)], &mut host, 10_000).expect("exec sum_to_n");
            assert_eq!(res, vec![HostResult::I64(want)]);
        }
    }

    #[test]
    fn batch_hello_loop_splice_edge_exact_hash() {
        let trace = hello_loop_trace();
        let mut editor = Editor::new(trace.declared_effects, trace.args, trace.results);
        for op in trace.ops {
            if matches!(op, EditOp::Commit) {
                continue;
            }
            editor.apply(op).expect("demo step");
        }

        let script = r#"
            # Atomically splice StdoutWrite on outer Gamma's branch false
            splice-edge r1.res0 bedrock stdout_write in 0 out 0 -> $w
            splice-hole $w.in1 const str "empty"
            commit
        "#;
        let report = apply_batch_script(&mut editor, script).expect("hello_loop edit batch");
        assert_eq!(report.ops_applied.len(), 3);
        let committed = report.committed.expect("committed");
        assert_eq!(
            committed.hash_hex(),
            "7895880fad10b9fe0aeab8a41f31ac5819abcb3e070a088283a2c16885994e1b"
        );

        let mut host = RecordingHost::default();
        let res = exec(
            &committed,
            vec![HostArg::I64(0), HostArg::Cap(ResourceId::Stdout)],
            &mut host,
            10_000,
        )
        .unwrap();
        assert_eq!(host.lines, vec!["empty"]);
        assert_eq!(res, vec![HostResult::Cap(ResourceId::Stdout)]);
    }

    #[test]
    fn batch_is_atomic_on_error() {
        let mut editor = Editor::new(EffectMask::PURE, vec![Type::I64], vec![Type::I64]);
        let initial_holes = editor.open_holes().len();
        let script = r#"
            splice-hole r0.res0 prim add -> $a
            wire r0.a0 $a.in0
            splice-hole $a.in1 const str "wrong-type"
        "#;
        let err = apply_batch_script(&mut editor, script).expect_err("type mismatch must fail");
        assert_eq!(err.line, 4);
        assert_eq!(editor.open_holes().len(), initial_holes);
        assert_eq!(editor.program().nodes.len(), 1);
    }

    #[test]
    fn batch_json_array_mode_works() {
        let mut editor = Editor::new(EffectMask::PURE, vec![Type::I64], vec![Type::I64]);
        let script = r#"[
            {"Wire": {"src": {"RegionArg": [0, 0]}, "dst": {"RegionResult": [0, 0]}}},
            "Commit"
        ]"#;
        let report = apply_batch_script(&mut editor, script).expect("json array batch");
        assert_eq!(report.ops_applied.len(), 2);
        assert!(report.committed.is_some());
    }
}
