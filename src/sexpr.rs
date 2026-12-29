// Copyright (c) 2026 Creative Artistic Technology Camp

use crate::ir::{
    BedrockId, ChanTypedOp, EffectMask, Lit, Node, NodeId, NodeKind, PeriphOp, PrimOp, Program,
    Region, RegionId, ResourceId, SrcPort, SubgraphHash, Type, MAX_PAR_BRANCHES,
};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet};
use std::fmt::Write as _;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ParseError {
    #[error("parse error: {0}")]
    Message(String),
}

impl ParseError {
    fn at(line: usize, col: usize, msg: impl Into<String>) -> Self {
        Self::Message(format!("line {line}:{col}: {}", msg.into()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedCallTarget {
    pub hash: SubgraphHash,
    pub effects: EffectMask,
    pub arg_types: Vec<Type>,
    pub result_types: Vec<Type>,
}

pub trait CallTargetResolver {
    fn resolve_call_target(&self, spec: &str) -> Result<ResolvedCallTarget, String>;
}

/// Human-authored variable names captured alongside parsing (strictly non-hashed debug metadata).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DebugVarNames {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub region_args: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub node_outputs: BTreeMap<String, String>,
}

impl DebugVarNames {
    pub fn is_empty(&self) -> bool {
        self.region_args.is_empty() && self.node_outputs.is_empty()
    }

    pub fn insert_region_arg(&mut self, region: RegionId, port: u16, name: &str) {
        self.region_args
            .insert(format!("{}:{port}", region.0), name.to_string());
    }

    pub fn insert_node_output(&mut self, node: NodeId, port: u16, name: &str) {
        self.node_outputs
            .insert(format!("{}:{port}", node.0), name.to_string());
    }

    pub fn get_region_arg(&self, region: RegionId, port: u16) -> Option<&str> {
        self.region_args
            .get(&format!("{}:{port}", region.0))
            .map(String::as_str)
    }

    pub fn get_node_output(&self, node: NodeId, port: u16) -> Option<&str> {
        self.node_outputs
            .get(&format!("{}:{port}", node.0))
            .map(String::as_str)
    }
}

/// 1-based `(line, col)` source positions captured alongside parsing (strictly non-hashed).
pub type SourceLocs = BTreeMap<SrcPort, (usize, usize)>;

/// 1-based line/column and 0-based UTF-8 byte offsets within a printed `sexpr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SexprSpan {
    pub start_line: usize,
    pub start_col: usize,
    pub end_line: usize,
    pub end_col: usize,
    pub start_byte: usize,
    pub end_byte: usize,
}

/// Result of pretty-printing a `Program` with optional `@name` call targets, human variable names,
/// and exact source spans per node and region.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrintedSexpr {
    pub text: String,
    pub node_spans: BTreeMap<u32, SexprSpan>,
    pub region_spans: BTreeMap<u32, SexprSpan>,
    pub var_names: DebugVarNames,
}

// ============================================================================
// Pretty-Printer
// ============================================================================

/// Formats a `Program` (committed or mid-edit with holes) into typed S-expression syntax per SPEC §8.
pub fn print_program(prog: &Program) -> String {
    let empty_names = BTreeMap::new();
    print_program_annotated(prog, &empty_names, None).text
}

/// Formats `prog` using `@name` for call/spawn targets present in `known_names`, human variable
/// names from `debug_names` where non-colliding, and recording exact node/region `SexprSpan`s.
pub fn print_program_annotated(
    prog: &Program,
    known_names: &BTreeMap<SubgraphHash, String>,
    debug_names: Option<&DebugVarNames>,
) -> PrintedSexpr {
    let mut w = SexprWriter::new();
    let effects = format_effects(prog.declared_effects);

    let Some(root) = prog.regions.get(&prog.body) else {
        let start = w.pos();
        w.push_str(&format!("(program {effects} () -> () (results))"));
        let span = w.span_from(start);
        w.region_spans.insert(prog.body.0, span);
        return PrintedSexpr {
            text: w.out,
            node_spans: w.node_spans,
            region_spans: w.region_spans,
            var_names: DebugVarNames::default(),
        };
    };

    let (resolved_args, resolved_outs, effective_var_names) =
        build_resolved_var_names(prog, debug_names);
    let ctx = PrintCtx {
        known_names,
        resolved_args: &resolved_args,
        resolved_outs: &resolved_outs,
    };

    let root_start = w.pos();
    let args_str = format_bindings(prog.body, &root.args, ctx.resolved_args);
    let results_str = format_type_list(&root.results);

    w.push_str(&format!(
        "(program {effects} ({args_str}) -> ({results_str}) ; r{}\n",
        prog.body.0
    ));
    print_region_body(prog, prog.body, 2, &ctx, &mut w);
    w.push_char(')');
    let root_span = w.span_from(root_start);
    w.region_spans.insert(prog.body.0, root_span);

    PrintedSexpr {
        text: w.out,
        node_spans: w.node_spans,
        region_spans: w.region_spans,
        var_names: effective_var_names,
    }
}

struct PrintCtx<'a> {
    known_names: &'a BTreeMap<SubgraphHash, String>,
    resolved_args: &'a BTreeMap<(RegionId, u16), String>,
    resolved_outs: &'a BTreeMap<(NodeId, u16), String>,
}

struct SexprWriter {
    out: String,
    line: usize,
    col: usize,
    node_spans: BTreeMap<u32, SexprSpan>,
    region_spans: BTreeMap<u32, SexprSpan>,
}

impl SexprWriter {
    fn new() -> Self {
        Self {
            out: String::new(),
            line: 1,
            col: 1,
            node_spans: BTreeMap::new(),
            region_spans: BTreeMap::new(),
        }
    }

    fn pos(&self) -> (usize, usize, usize) {
        (self.line, self.col, self.out.len())
    }

    fn push_char(&mut self, ch: char) {
        self.out.push(ch);
        if ch == '\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
    }

    fn push_str(&mut self, s: &str) {
        self.out.push_str(s);
        for ch in s.chars() {
            if ch == '\n' {
                self.line += 1;
                self.col = 1;
            } else {
                self.col += 1;
            }
        }
    }

    fn push_indent(&mut self, indent: usize) {
        for _ in 0..indent {
            self.push_char(' ');
        }
    }

    fn span_from(&self, start: (usize, usize, usize)) -> SexprSpan {
        SexprSpan {
            start_line: start.0,
            start_col: start.1,
            end_line: self.line,
            end_col: self.col,
            start_byte: start.2,
            end_byte: self.out.len(),
        }
    }
}

fn is_safe_var_token(s: &str) -> bool {
    is_valid_var(s)
        && !s
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '(' | ')' | '[' | ']' | '"' | ';'))
}

fn is_safe_call_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('#')
        && !name
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '(' | ')' | '[' | ']' | '"' | ';'))
}

fn format_call_target_token(
    target: SubgraphHash,
    known_names: &BTreeMap<SubgraphHash, String>,
) -> String {
    if let Some(name) = known_names.get(&target) {
        if is_safe_call_name(name) {
            return format!("@{name}");
        }
    }
    format!("#{}", target.to_hex())
}

fn claim_unique_var(
    used: &mut HashSet<String>,
    preferred: Option<&str>,
    fallback: String,
) -> String {
    if let Some(cand) = preferred {
        if is_safe_var_token(cand) && used.insert(cand.to_string()) {
            return cand.to_string();
        }
    }
    if used.insert(fallback.clone()) {
        return fallback;
    }
    let mut k = 0usize;
    loop {
        let alt = format!("{fallback}_{k}");
        if used.insert(alt.clone()) {
            return alt;
        }
        k += 1;
    }
}

#[allow(clippy::type_complexity)]
fn build_resolved_var_names(
    prog: &Program,
    debug_names: Option<&DebugVarNames>,
) -> (
    BTreeMap<(RegionId, u16), String>,
    BTreeMap<(NodeId, u16), String>,
    DebugVarNames,
) {
    let mut resolved_args = BTreeMap::new();
    let mut resolved_outs = BTreeMap::new();
    let mut effective = DebugVarNames::default();

    for (&rid, reg) in &prog.regions {
        let mut used = HashSet::new();
        for i in 0..reg.args.len() {
            let port = i as u16;
            let pref = debug_names.and_then(|dn| dn.get_region_arg(rid, port));
            let fallback = format!("%r{}_a{}", rid.0, i);
            let chosen = claim_unique_var(&mut used, pref, fallback);
            effective.insert_region_arg(rid, port, &chosen);
            resolved_args.insert((rid, port), chosen);
        }

        for nid in topo_order_for_print(prog, reg) {
            let Some(node) = prog.nodes.get(&nid) else {
                continue;
            };
            if node.is_hole() {
                continue;
            }
            let num_outs = node.output_types().len();
            for p in 0..num_outs {
                let port = p as u16;
                let pref = debug_names.and_then(|dn| dn.get_node_output(nid, port));
                let fallback = if num_outs == 1 {
                    format!("%n{}", nid.0)
                } else {
                    format!("%n{}_{p}", nid.0)
                };
                let chosen = claim_unique_var(&mut used, pref, fallback);
                effective.insert_node_output(nid, port, &chosen);
                resolved_outs.insert((nid, port), chosen);
            }
        }
    }

    (resolved_args, resolved_outs, effective)
}

fn format_effects(effects: EffectMask) -> String {
    let mut flags = Vec::new();
    if effects.contains(EffectMask::IO) {
        flags.push("io");
    }
    if effects.contains(EffectMask::KV) {
        flags.push("kv");
    }
    if effects.contains(EffectMask::SECRET) {
        flags.push("secret");
    }
    if effects.contains(EffectMask::CLOCK) {
        flags.push("clock");
    }
    if effects.contains(EffectMask::HTTP) {
        flags.push("http");
    }
    if effects.contains(EffectMask::FS) {
        flags.push("fs");
    }
    if effects.contains(EffectMask::NET) {
        flags.push("net");
    }
    if effects.contains(EffectMask::CRYPTO) {
        flags.push("crypto");
    }
    if effects.contains(EffectMask::HW) {
        flags.push("hw");
    }
    if effects.contains(EffectMask::RAW) {
        flags.push("raw");
    }
    if effects.contains(EffectMask::SCHED) {
        flags.push("sched");
    }
    if effects.contains(EffectMask::PROC) {
        flags.push("proc");
    }
    if effects.contains(EffectMask::ENV) {
        flags.push("env");
    }
    if effects.contains(EffectMask::UI) {
        flags.push("ui");
    }
    if effects.contains(EffectMask::CLIPBOARD) {
        flags.push("clipboard");
    }
    if effects.contains(EffectMask::TRUST) {
        flags.push("trust");
    }
    format!("[{}]", flags.join(" "))
}

pub fn format_type(ty: &Type) -> String {
    match ty {
        Type::I64 => "i64".to_string(),
        Type::Bool => "bool".to_string(),
        Type::Str => "str".to_string(),
        Type::Bytes => "bytes".to_string(),
        Type::Buf => "buf".to_string(),
        Type::Cap(ResourceId::TxT(inner)) => format!("(cap (tx_t {}))", format_type(inner)),
        Type::Cap(ResourceId::RxT(inner)) => format!("(cap (rx_t {}))", format_type(inner)),
        Type::Cap(res) => format!("(cap {})", res.name()),
        Type::Sum(variants) => {
            let parts: Vec<String> = variants
                .iter()
                .map(|fields| format!("({})", format_type_list(fields)))
                .collect();
            format!("(sum {})", parts.join(" "))
        }
    }
}

fn format_type_list(types: &[Type]) -> String {
    types.iter().map(format_type).collect::<Vec<_>>().join(" ")
}

fn format_bindings(
    reg_id: RegionId,
    types: &[Type],
    resolved_args: &BTreeMap<(RegionId, u16), String>,
) -> String {
    types
        .iter()
        .enumerate()
        .map(|(i, ty)| {
            let var = resolved_args
                .get(&(reg_id, i as u16))
                .cloned()
                .unwrap_or_else(|| format!("%r{}_a{}", reg_id.0, i));
            format!("({var} {})", format_type(ty))
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn format_src(
    prog: &Program,
    src: SrcPort,
    resolved_args: &BTreeMap<(RegionId, u16), String>,
    resolved_outs: &BTreeMap<(NodeId, u16), String>,
) -> String {
    match src {
        SrcPort::RegionArg(reg_id, idx) => resolved_args
            .get(&(reg_id, idx))
            .cloned()
            .unwrap_or_else(|| format!("%r{}_a{}", reg_id.0, idx)),
        SrcPort::NodeOut(nid, port) => {
            if let Some(node) = prog.nodes.get(&nid) {
                if node.is_hole() {
                    format!("?h{}", nid.0)
                } else if let Some(var) = resolved_outs.get(&(nid, port)) {
                    var.clone()
                } else if node.output_types().len() == 1 {
                    format!("%n{}", nid.0)
                } else {
                    format!("%n{}_{}", nid.0, port)
                }
            } else {
                format!("%n{}_{}", nid.0, port)
            }
        }
    }
}

fn escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn topo_order_for_print(prog: &Program, region: &Region) -> Vec<NodeId> {
    let n = region.nodes.len();
    let mut pos_of: HashMap<NodeId, usize> = HashMap::with_capacity(n);
    for (idx, &nid) in region.nodes.iter().enumerate() {
        pos_of.insert(nid, idx);
    }

    let mut in_degree = vec![0usize; n];
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];

    for (dst_pos, &nid) in region.nodes.iter().enumerate() {
        if let Some(node) = prog.nodes.get(&nid) {
            for &src in &node.inputs {
                if let SrcPort::NodeOut(src_nid, _) = src {
                    if let Some(&src_pos) = pos_of.get(&src_nid) {
                        if src_pos != dst_pos {
                            adj[src_pos].push(dst_pos);
                            in_degree[dst_pos] += 1;
                        }
                    }
                }
            }
        }
    }

    let mut ready = BinaryHeap::new();
    for (pos, &deg) in in_degree.iter().enumerate() {
        if deg == 0 {
            ready.push(Reverse(pos));
        }
    }

    let mut visited = vec![false; n];
    let mut order = Vec::with_capacity(n);
    while let Some(Reverse(pos)) = ready.pop() {
        visited[pos] = true;
        order.push(region.nodes[pos]);
        for &dep_pos in &adj[pos] {
            in_degree[dep_pos] -= 1;
            if in_degree[dep_pos] == 0 {
                ready.push(Reverse(dep_pos));
            }
        }
    }

    // Fallback for any malformed cyclic graph so printing never drops nodes.
    for (pos, &nid) in region.nodes.iter().enumerate() {
        if !visited[pos] {
            order.push(nid);
        }
    }

    order
}

fn print_region_body(
    prog: &Program,
    region_id: RegionId,
    indent: usize,
    ctx: &PrintCtx<'_>,
    w: &mut SexprWriter,
) {
    let Some(region) = prog.regions.get(&region_id) else {
        return;
    };

    for nid in topo_order_for_print(prog, region) {
        let Some(node) = prog.nodes.get(&nid) else {
            continue;
        };
        print_stmt(prog, node, indent, ctx, w);
        w.push_char('\n');
    }

    w.push_indent(indent);
    w.push_str("(results");
    for &src in &region.result_srcs {
        w.push_char(' ');
        w.push_str(&format_src(prog, src, ctx.resolved_args, ctx.resolved_outs));
    }
    w.push_char(')');
}

fn print_stmt(prog: &Program, node: &Node, indent: usize, ctx: &PrintCtx<'_>, w: &mut SexprWriter) {
    w.push_indent(indent);
    let stmt_start = w.pos();
    if let NodeKind::Hole(ty) = &node.kind {
        w.push_str(&format!("(?h{} (hole {}))", node.id.0, format_type(ty)));
        let span = w.span_from(stmt_start);
        w.node_spans.insert(node.id.0, span);
        return;
    }

    let num_outs = node.output_types().len();
    let lhs = if num_outs == 1 {
        ctx.resolved_outs
            .get(&(node.id, 0))
            .cloned()
            .unwrap_or_else(|| format!("%n{}", node.id.0))
    } else {
        let vars: Vec<String> = (0..num_outs)
            .map(|p| {
                ctx.resolved_outs
                    .get(&(node.id, p as u16))
                    .cloned()
                    .unwrap_or_else(|| format!("%n{}_{p}", node.id.0))
            })
            .collect();
        format!("({})", vars.join(" "))
    };

    let fmt_val = |src| format_src(prog, src, ctx.resolved_args, ctx.resolved_outs);

    match &node.kind {
        NodeKind::Const(lit) => {
            let lit_str = match lit {
                Lit::I64(v) => format!("i64 {v}"),
                Lit::Bool(b) => format!("bool {b}"),
                Lit::Str(s) => format!("str {}", escape_str(s)),
                Lit::Bytes(b) => {
                    let mut hex = String::with_capacity(b.len() * 2 + 4);
                    hex.push_str("#x\"");
                    for byte in b {
                        let _ = write!(hex, "{byte:02x}");
                    }
                    hex.push('"');
                    format!("bytes {hex}")
                }
            };
            w.push_str(&format!("({lhs} (const {lit_str}))"));
        }
        NodeKind::PrimOp(op) => {
            let op_str = op.name();
            let args: Vec<String> = node.inputs.iter().map(|&src| fmt_val(src)).collect();
            w.push_str(&format!("({lhs} (prim {op_str} {}))", args.join(" ")));
        }
        NodeKind::BedrockCall(id) => {
            let args: Vec<String> = node.inputs.iter().map(|&src| fmt_val(src)).collect();
            if args.is_empty() {
                w.push_str(&format!("({lhs} (bedrock {}))", id.name()));
            } else {
                w.push_str(&format!(
                    "({lhs} (bedrock {} {}))",
                    id.name(),
                    args.join(" ")
                ));
            }
        }
        NodeKind::Seq { .. } => {
            let args: Vec<String> = node.inputs.iter().map(|&src| fmt_val(src)).collect();
            w.push_str(&format!("({lhs} (seq {}))", args.join(" ")));
        }
        NodeKind::ChanTyped { op, msg_ty } => {
            let args: Vec<String> = node.inputs.iter().map(|&src| fmt_val(src)).collect();
            // v0.14 event sources spell their static data (arm, then pin/panel) after `T`.
            let statics: String = [op.arm(), op.instance()]
                .into_iter()
                .flatten()
                .map(|w| format!(" {w}"))
                .collect();
            w.push_str(&format!(
                "({lhs} (typed {} {}{statics} {}))",
                op.name(),
                format_type(msg_ty),
                args.join(" ")
            ));
        }
        NodeKind::PeriphCall { op, param } => {
            let args: Vec<String> = node.inputs.iter().map(|&src| fmt_val(src)).collect();
            w.push_str(&format!(
                "({lhs} (periph {} {param} {}))",
                op.name(),
                args.join(" ")
            ));
        }
        NodeKind::Call {
            target,
            arg_types,
            result_types,
            effects,
        } => {
            let target_tok = format_call_target_token(*target, ctx.known_names);
            let eff_str = format_effects(*effects);
            let arg_tys_str = format_type_list(arg_types);
            let res_tys_str = format_type_list(result_types);
            let vals: Vec<String> = node.inputs.iter().map(|&src| fmt_val(src)).collect();
            if vals.is_empty() {
                w.push_str(&format!(
                    "({lhs} (call {target_tok} {eff_str} ({arg_tys_str}) -> ({res_tys_str})))"
                ));
            } else {
                w.push_str(&format!(
                    "({lhs} (call {target_tok} {eff_str} ({arg_tys_str}) -> ({res_tys_str}) {}))",
                    vals.join(" ")
                ));
            }
        }
        NodeKind::Spawn {
            target,
            arg_types,
            effects,
        } => {
            let target_tok = format_call_target_token(*target, ctx.known_names);
            let eff_str = format_effects(*effects);
            let arg_tys_str = format_type_list(arg_types);
            let vals: Vec<String> = node.inputs.iter().map(|&src| fmt_val(src)).collect();
            w.push_str(&format!(
                "({lhs} (spawn {target_tok} {eff_str} ({arg_tys_str}) {}))",
                vals.join(" ")
            ));
        }
        NodeKind::Gamma {
            branches,
            forwarded_types,
            output_types,
        } => {
            let pred = fmt_val(node.inputs[0]);
            let cap_binds = forwarded_types
                .iter()
                .enumerate()
                .map(|(i, ty)| {
                    let src = fmt_val(node.inputs[1 + i]);
                    format!("(%g{}_a{} {} {src})", node.id.0, i, format_type(ty))
                })
                .collect::<Vec<_>>()
                .join(" ");
            let out_tys = format_type_list(output_types);
            w.push_str(&format!("({lhs}\n"));
            w.push_indent(indent + 2);
            w.push_str(&format!("(gamma {pred} ({cap_binds}) -> ({out_tys})\n"));

            for (label, &branch_reg) in [("false", &branches[0]), ("true", &branches[1])] {
                let branch_bindings = prog
                    .regions
                    .get(&branch_reg)
                    .map(|r| format_bindings(branch_reg, &r.args, ctx.resolved_args))
                    .unwrap_or_default();
                let branch_results = prog
                    .regions
                    .get(&branch_reg)
                    .map(|r| format_type_list(&r.results))
                    .unwrap_or_default();
                w.push_indent(indent + 4);
                let reg_start = w.pos();
                w.push_str(&format!(
                    "(branch {label} ({branch_bindings}) -> ({branch_results}) ; r{}\n",
                    branch_reg.0
                ));
                print_region_body(prog, branch_reg, indent + 6, ctx, w);
                w.push_char(')');
                let reg_span = w.span_from(reg_start);
                w.region_spans.insert(branch_reg.0, reg_span);
                if label == "false" {
                    w.push_char('\n');
                }
            }
            w.push_str("))");
        }
        NodeKind::Theta { body, loop_types } => {
            let cap_binds = loop_types
                .iter()
                .enumerate()
                .map(|(i, ty)| {
                    let src = fmt_val(node.inputs[i]);
                    let var = ctx
                        .resolved_args
                        .get(&(*body, i as u16))
                        .cloned()
                        .unwrap_or_else(|| format!("%r{}_a{}", body.0, i));
                    format!("({var} {} {src})", format_type(ty))
                })
                .collect::<Vec<_>>()
                .join(" ");
            w.push_str(&format!("({lhs}\n"));
            w.push_indent(indent + 2);
            let reg_start = w.pos();
            w.push_str(&format!("(theta ({cap_binds}) ; r{}\n", body.0));
            print_region_body(prog, *body, indent + 4, ctx, w);
            w.push_char(')');
            let reg_span = w.span_from(reg_start);
            w.region_spans.insert(body.0, reg_span);
            w.push_char(')');
        }
        NodeKind::Inject { variants, tag } => {
            let sum_ty = format_type(&Type::Sum(variants.clone()));
            if node.inputs.is_empty() {
                w.push_str(&format!("({lhs} (inject {sum_ty} {tag}))"));
            } else {
                let args: Vec<String> = node.inputs.iter().map(|&src| fmt_val(src)).collect();
                w.push_str(&format!(
                    "({lhs} (inject {sum_ty} {tag} {}))",
                    args.join(" ")
                ));
            }
        }
        NodeKind::Match {
            arms,
            forwarded_types,
            output_types,
            ..
        } => {
            let scrut = fmt_val(node.inputs[0]);
            let cap_binds = forwarded_types
                .iter()
                .enumerate()
                .map(|(i, ty)| {
                    let src = fmt_val(node.inputs[1 + i]);
                    format!("(%m{}_a{} {} {src})", node.id.0, i, format_type(ty))
                })
                .collect::<Vec<_>>()
                .join(" ");
            let out_tys = format_type_list(output_types);
            w.push_str(&format!("({lhs}\n"));
            w.push_indent(indent + 2);
            w.push_str(&format!("(match {scrut} ({cap_binds}) -> ({out_tys})\n"));

            for (idx, &arm_reg) in arms.iter().enumerate() {
                let arm_bindings = prog
                    .regions
                    .get(&arm_reg)
                    .map(|r| format_bindings(arm_reg, &r.args, ctx.resolved_args))
                    .unwrap_or_default();
                let arm_results = prog
                    .regions
                    .get(&arm_reg)
                    .map(|r| format_type_list(&r.results))
                    .unwrap_or_default();
                w.push_indent(indent + 4);
                let reg_start = w.pos();
                w.push_str(&format!(
                    "(arm {idx} ({arm_bindings}) -> ({arm_results}) ; r{}\n",
                    arm_reg.0
                ));
                print_region_body(prog, arm_reg, indent + 6, ctx, w);
                w.push_char(')');
                let reg_span = w.span_from(reg_start);
                w.region_spans.insert(arm_reg.0, reg_span);
                if idx + 1 < arms.len() {
                    w.push_char('\n');
                }
            }
            w.push_str("))");
        }
        NodeKind::Par {
            branches,
            branch_inputs,
            branch_outputs,
        } => {
            // Printed in the explicit form so that print -> parse is exact: every branch
            // argument (used or not, in its original order) is bound to its outer source.
            w.push_str(&format!("({lhs}\n"));
            w.push_indent(indent + 2);
            w.push_str("(par");
            let mut offset = 0usize;
            for (idx, &branch_reg) in branches.iter().enumerate() {
                let ins = &branch_inputs[idx];
                let binds = ins
                    .iter()
                    .enumerate()
                    .map(|(i, ty)| {
                        let src = node
                            .inputs
                            .get(offset + i)
                            .map(|&s| fmt_val(s))
                            .unwrap_or_else(|| "%missing".to_string());
                        let var = ctx
                            .resolved_args
                            .get(&(branch_reg, i as u16))
                            .cloned()
                            .unwrap_or_else(|| format!("%r{}_a{}", branch_reg.0, i));
                        format!("({var} {} {src})", format_type(ty))
                    })
                    .collect::<Vec<_>>()
                    .join(" ");
                offset += ins.len();
                w.push_char('\n');
                w.push_indent(indent + 4);
                let reg_start = w.pos();
                w.push_str(&format!(
                    "(branch ({binds}) -> ({}) ; r{}\n",
                    format_type_list(&branch_outputs[idx]),
                    branch_reg.0
                ));
                print_region_body(prog, branch_reg, indent + 6, ctx, w);
                w.push_char(')');
                let reg_span = w.span_from(reg_start);
                w.region_spans.insert(branch_reg.0, reg_span);
            }
            w.push_str("))");
        }
        NodeKind::Hole(_) => unreachable!(),
    }

    let stmt_span = w.span_from(stmt_start);
    w.node_spans.insert(node.id.0, stmt_span);
}

// ============================================================================
// Lexer & Parser
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokenKind {
    LParen,
    RParen,
    LBracket,
    RBracket,
    Arrow,
    Str(String),
    HexBytes(Vec<u8>),
    Atom(String),
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokenKind,
    line: usize,
    col: usize,
}

fn tokenize(input: &str) -> Result<Vec<Token>, ParseError> {
    let mut tokens = Vec::new();
    let mut chars = input.char_indices().peekable();
    let mut line = 1usize;
    let mut col = 1usize;

    let advance_pos = |ch: char, line: &mut usize, col: &mut usize| {
        if ch == '\n' {
            *line += 1;
            *col = 1;
        } else {
            *col += 1;
        }
    };

    while let Some(&(idx, ch)) = chars.peek() {
        if ch.is_whitespace() {
            chars.next();
            advance_pos(ch, &mut line, &mut col);
            continue;
        }

        if ch == ';' {
            while let Some(&(_, c)) = chars.peek() {
                chars.next();
                advance_pos(c, &mut line, &mut col);
                if c == '\n' {
                    break;
                }
            }
            continue;
        }

        let tok_line = line;
        let tok_col = col;

        match ch {
            '(' => {
                chars.next();
                advance_pos(ch, &mut line, &mut col);
                tokens.push(Token {
                    kind: TokenKind::LParen,
                    line: tok_line,
                    col: tok_col,
                });
            }
            ')' => {
                chars.next();
                advance_pos(ch, &mut line, &mut col);
                tokens.push(Token {
                    kind: TokenKind::RParen,
                    line: tok_line,
                    col: tok_col,
                });
            }
            '[' => {
                chars.next();
                advance_pos(ch, &mut line, &mut col);
                tokens.push(Token {
                    kind: TokenKind::LBracket,
                    line: tok_line,
                    col: tok_col,
                });
            }
            ']' => {
                chars.next();
                advance_pos(ch, &mut line, &mut col);
                tokens.push(Token {
                    kind: TokenKind::RBracket,
                    line: tok_line,
                    col: tok_col,
                });
            }
            '"' => {
                chars.next();
                advance_pos(ch, &mut line, &mut col);
                let mut s = String::new();
                let mut closed = false;
                while let Some((_, c)) = chars.next() {
                    advance_pos(c, &mut line, &mut col);
                    if c == '"' {
                        closed = true;
                        break;
                    } else if c == '\\' {
                        let Some((_, esc)) = chars.next() else {
                            return Err(ParseError::at(
                                tok_line,
                                tok_col,
                                "unterminated escape in string literal",
                            ));
                        };
                        advance_pos(esc, &mut line, &mut col);
                        match esc {
                            '\\' => s.push('\\'),
                            '"' => s.push('"'),
                            'n' => s.push('\n'),
                            'r' => s.push('\r'),
                            't' => s.push('\t'),
                            '0' => s.push('\0'),
                            'u' => {
                                let Some((_, open)) = chars.next() else {
                                    return Err(ParseError::at(
                                        line,
                                        col,
                                        "expected '{' after \\u",
                                    ));
                                };
                                advance_pos(open, &mut line, &mut col);
                                if open != '{' {
                                    return Err(ParseError::at(
                                        line,
                                        col,
                                        "expected '{' after \\u",
                                    ));
                                }
                                let mut hex = String::new();
                                loop {
                                    let Some((_, hc)) = chars.next() else {
                                        return Err(ParseError::at(
                                            line,
                                            col,
                                            "unterminated \\u{...} escape",
                                        ));
                                    };
                                    advance_pos(hc, &mut line, &mut col);
                                    if hc == '}' {
                                        break;
                                    }
                                    hex.push(hc);
                                }
                                let code = u32::from_str_radix(&hex, 16).map_err(|_| {
                                    ParseError::at(
                                        line,
                                        col,
                                        format!("invalid unicode escape \\u{{{hex}}}"),
                                    )
                                })?;
                                let decoded = char::from_u32(code).ok_or_else(|| {
                                    ParseError::at(
                                        line,
                                        col,
                                        format!("invalid unicode scalar 0x{hex}"),
                                    )
                                })?;
                                s.push(decoded);
                            }
                            other => {
                                return Err(ParseError::at(
                                    line,
                                    col,
                                    format!("unknown escape sequence \\{other}"),
                                ));
                            }
                        }
                    } else {
                        s.push(c);
                    }
                }
                if !closed {
                    return Err(ParseError::at(
                        tok_line,
                        tok_col,
                        "unterminated string literal",
                    ));
                }
                tokens.push(Token {
                    kind: TokenKind::Str(s),
                    line: tok_line,
                    col: tok_col,
                });
            }
            _ if ch == '#' && input[idx..].starts_with("#x\"") => {
                chars.next();
                advance_pos('#', &mut line, &mut col);
                chars.next();
                advance_pos('x', &mut line, &mut col);
                chars.next();
                advance_pos('"', &mut line, &mut col);
                let mut hex = String::new();
                let mut closed = false;
                for (_, c) in chars.by_ref() {
                    advance_pos(c, &mut line, &mut col);
                    if c == '"' {
                        closed = true;
                        break;
                    }
                    hex.push(c);
                }
                if !closed {
                    return Err(ParseError::at(
                        tok_line,
                        tok_col,
                        "unterminated #x\"...\" hex bytes literal",
                    ));
                }
                if !hex.len().is_multiple_of(2) {
                    return Err(ParseError::at(
                        tok_line,
                        tok_col,
                        format!("hex literal #x\"{hex}\" must have an even number of digits"),
                    ));
                }
                let mut bytes = Vec::with_capacity(hex.len() / 2);
                for (i, pair) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
                    let hi = (pair[0] as char).to_digit(16).ok_or_else(|| {
                        ParseError::at(
                            tok_line,
                            tok_col,
                            format!("invalid hex digit at byte {i} in #x\"{hex}\""),
                        )
                    })?;
                    let lo = (pair[1] as char).to_digit(16).ok_or_else(|| {
                        ParseError::at(
                            tok_line,
                            tok_col,
                            format!("invalid hex digit at byte {i} in #x\"{hex}\""),
                        )
                    })?;
                    bytes.push(((hi << 4) | lo) as u8);
                }
                tokens.push(Token {
                    kind: TokenKind::HexBytes(bytes),
                    line: tok_line,
                    col: tok_col,
                });
            }
            _ => {
                let start = idx;
                let mut end = idx;
                while let Some(&(j, c)) = chars.peek() {
                    if c.is_whitespace() || matches!(c, '(' | ')' | '[' | ']' | '"' | ';') {
                        break;
                    }
                    chars.next();
                    advance_pos(c, &mut line, &mut col);
                    end = j + c.len_utf8();
                }
                let word = &input[start..end];
                let kind = if word == "->" {
                    TokenKind::Arrow
                } else {
                    TokenKind::Atom(word.to_string())
                };
                tokens.push(Token {
                    kind,
                    line: tok_line,
                    col: tok_col,
                });
            }
        }
    }

    Ok(tokens)
}

type Scope = HashMap<String, (SrcPort, Type)>;

/// True for names the canonical formatter generates (`%r0_a1`, `%g3_a0`, `%m2_a1`, `%n7`, `%n7_1`).
fn looks_canonical_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix('%') else {
        return false;
    };
    let mut chars = rest.chars();
    let Some(kind) = chars.next() else {
        return false;
    };
    if !matches!(kind, 'r' | 'g' | 'm' | 'n') {
        return false;
    }
    let tail = chars.as_str();
    let mut parts = tail.split('_');
    let first_ok = parts
        .next()
        .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()));
    let rest_ok = parts.all(|p| {
        let d = p.strip_prefix('a').unwrap_or(p);
        !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit())
    });
    first_ok && rest_ok
}
type CapBind = (String, Type, SrcPort, usize, usize);
type ParsedRegion = (Vec<NodeId>, Vec<SrcPort>, Vec<Type>);
/// A parsed `par` branch: its region, input types, output types, and the outer sources wired
/// to its inputs.
type ParsedParBranch = (RegionId, Vec<Type>, Vec<Type>, Vec<SrcPort>);

struct IfCaptureFrame {
    outer_scope: Scope,
    captured: Vec<(String, SrcPort, Type)>,
    captured_idx: HashMap<String, usize>,
    active_branch: RegionId,
    active_payload_offset: usize,
}

struct ThetaCaptureFrame {
    outer_scope: Scope,
    body_id: RegionId,
    explicit_state_count: usize,
    cloned_consts: HashMap<String, (NodeId, Type)>,
    cloned_const_nodes: Vec<NodeId>,
    captured: Vec<(String, SrcPort, Type)>,
    captured_idx: HashMap<String, usize>,
}

enum CaptureFrame {
    Closed,
    Auto(IfCaptureFrame),
    Theta(ThetaCaptureFrame),
}

/// Region kind passed into `parse_region_contents` for clearer parse diagnostics.
#[derive(Clone, Copy)]
enum RegionCtx {
    Program,
    IfThen,
    IfElse,
    CondClause(usize),
    GammaBranch(bool),
    ThetaBody { state_count: usize },
    MatchArm(usize),
    ParBranch,
}

impl RegionCtx {
    fn label(self) -> String {
        match self {
            RegionCtx::Program => "program body".to_string(),
            RegionCtx::IfThen => "if then branch".to_string(),
            RegionCtx::IfElse => "if else branch".to_string(),
            RegionCtx::CondClause(idx) => format!("cond clause {idx}"),
            RegionCtx::GammaBranch(false) => "gamma false branch".to_string(),
            RegionCtx::GammaBranch(true) => "gamma true branch".to_string(),
            RegionCtx::ThetaBody { .. } => "theta body".to_string(),
            RegionCtx::MatchArm(idx) => format!("match arm {idx}"),
            RegionCtx::ParBranch => "par branch".to_string(),
        }
    }
}

struct Parser<'a> {
    tokens: Vec<Token>,
    pos: usize,
    regions: BTreeMap<RegionId, Region>,
    nodes: BTreeMap<NodeId, Node>,
    next_region_id: u32,
    next_node_id: u32,
    call_resolver: Option<&'a dyn CallTargetResolver>,
    capture_frames: Vec<CaptureFrame>,
    theta_explicit_outputs: HashMap<NodeId, usize>,
    debug_var_names: DebugVarNames,
    source_locs: SourceLocs,
    /// Synthetic nodes (inline literals / nested pure exprs) awaiting insertion into the current
    /// region before the statement that consumes them.
    pending_synth: Vec<NodeId>,
    /// `(define NAME literal)` constants of the program file, substituted in value positions.
    defines: BTreeMap<String, Lit>,
}

impl<'a> Parser<'a> {
    fn new(tokens: Vec<Token>, call_resolver: Option<&'a dyn CallTargetResolver>) -> Self {
        Self {
            tokens,
            pos: 0,
            regions: BTreeMap::new(),
            nodes: BTreeMap::new(),
            next_region_id: 0,
            next_node_id: 0,
            call_resolver,
            capture_frames: Vec::new(),
            theta_explicit_outputs: HashMap::new(),
            debug_var_names: DebugVarNames::default(),
            source_locs: SourceLocs::new(),
            pending_synth: Vec::new(),
            defines: BTreeMap::new(),
        }
    }

    fn resolve_in_capture_stack(
        &mut self,
        depth: usize,
        name: &str,
        line: usize,
        col: usize,
    ) -> Result<(SrcPort, Type), ParseError> {
        enum Lookup {
            Hit((SrcPort, Type)),
            CheckOuter(Option<(SrcPort, Type)>, bool),
        }
        let lookup = match &self.capture_frames[depth] {
            CaptureFrame::Closed => {
                return Err(ParseError::at(line, col, format!("unbound value '{name}'")));
            }
            CaptureFrame::Auto(frame) => {
                if let Some(&idx) = frame.captured_idx.get(name) {
                    let ty = frame.captured[idx].2.clone();
                    Lookup::Hit((
                        SrcPort::RegionArg(
                            frame.active_branch,
                            (frame.active_payload_offset + idx) as u16,
                        ),
                        ty,
                    ))
                } else {
                    Lookup::CheckOuter(frame.outer_scope.get(name).cloned(), false)
                }
            }
            CaptureFrame::Theta(frame) => {
                if let Some(&(cnid, ref ty)) = frame.cloned_consts.get(name) {
                    Lookup::Hit((SrcPort::NodeOut(cnid, 0), ty.clone()))
                } else if let Some(&idx) = frame.captured_idx.get(name) {
                    let ty = frame.captured[idx].2.clone();
                    Lookup::Hit((
                        SrcPort::RegionArg(
                            frame.body_id,
                            (frame.explicit_state_count + idx) as u16,
                        ),
                        ty,
                    ))
                } else {
                    Lookup::CheckOuter(frame.outer_scope.get(name).cloned(), true)
                }
            }
        };

        let (outer_hit, is_theta) = match lookup {
            Lookup::Hit(res) => return Ok(res),
            Lookup::CheckOuter(hit, is_theta) => (hit, is_theta),
        };

        let (outer_src, ty) = match outer_hit {
            Some(hit) => hit,
            None => {
                if depth == 0 {
                    let msg = if is_theta {
                        format!(
                            "unbound value '{name}' in theta body (not in loop state or any enclosing scope)"
                        )
                    } else {
                        format!("unbound value '{name}'")
                    };
                    return Err(ParseError::at(line, col, msg));
                }
                match self.resolve_in_capture_stack(depth - 1, name, line, col) {
                    Ok(hit) => hit,
                    Err(err) => {
                        if is_theta
                            && matches!(&err, ParseError::Message(m) if m.contains("unbound value '"))
                        {
                            return Err(ParseError::at(
                                line,
                                col,
                                format!(
                                    "unbound value '{name}' in theta body (not in loop state or any enclosing scope)"
                                ),
                            ));
                        }
                        return Err(err);
                    }
                }
            }
        };

        if !is_theta {
            let CaptureFrame::Auto(frame) = &mut self.capture_frames[depth] else {
                unreachable!("auto capture frame")
            };
            let idx = frame.captured.len();
            frame
                .captured
                .push((name.to_string(), outer_src, ty.clone()));
            frame.captured_idx.insert(name.to_string(), idx);
            return Ok((
                SrcPort::RegionArg(
                    frame.active_branch,
                    (frame.active_payload_offset + idx) as u16,
                ),
                ty,
            ));
        }

        if ty.is_linear() {
            let ty_str = format_type(&ty);
            return Err(ParseError::at(
                line,
                col,
                format!(
                    "cannot auto-capture linear value '{name}' (type '{ty_str}') into theta body — thread linear values explicitly in theta's state list ((%var {ty_str} {name}) ...)"
                ),
            ));
        }

        let const_lit = match outer_src {
            SrcPort::NodeOut(cnid, 0) => match self.nodes.get(&cnid).map(|n| &n.kind) {
                Some(NodeKind::Const(lit)) => Some(lit.clone()),
                _ => None,
            },
            _ => None,
        };
        if let Some(lit) = const_lit {
            let body_id = match &self.capture_frames[depth] {
                CaptureFrame::Theta(f) => f.body_id,
                _ => unreachable!("theta capture frame"),
            };
            let new_cnid = self.alloc_node_id();
            self.nodes.insert(
                new_cnid,
                Node {
                    id: new_cnid,
                    region: body_id,
                    kind: NodeKind::Const(lit),
                    inputs: Vec::new(),
                },
            );
            self.debug_var_names.insert_node_output(new_cnid, 0, name);
            if let Some(&loc) = self.source_locs.get(&outer_src) {
                self.source_locs.insert(SrcPort::NodeOut(new_cnid, 0), loc);
            }
            let CaptureFrame::Theta(frame) = &mut self.capture_frames[depth] else {
                unreachable!("theta capture frame")
            };
            frame
                .cloned_consts
                .insert(name.to_string(), (new_cnid, ty.clone()));
            frame.cloned_const_nodes.push(new_cnid);
            return Ok((SrcPort::NodeOut(new_cnid, 0), ty));
        }

        let CaptureFrame::Theta(frame) = &mut self.capture_frames[depth] else {
            unreachable!("theta capture frame")
        };
        let idx = frame.captured.len();
        frame
            .captured
            .push((name.to_string(), outer_src, ty.clone()));
        frame.captured_idx.insert(name.to_string(), idx);
        Ok((
            SrcPort::RegionArg(frame.body_id, (frame.explicit_state_count + idx) as u16),
            ty,
        ))
    }

    fn resolve_val(
        &mut self,
        scope: &Scope,
        name: &str,
        line: usize,
        col: usize,
    ) -> Result<(SrcPort, Type), ParseError> {
        if let Some(hit) = scope.get(name).cloned() {
            return Ok(hit);
        }
        let res = if !self.capture_frames.is_empty() {
            let top = self.capture_frames.len() - 1;
            self.resolve_in_capture_stack(top, name, line, col)
        } else {
            Err(ParseError::at(line, col, format!("unbound value '{name}'")))
        };
        match res {
            Err(ParseError::Message(m)) if m.contains("unbound value '") => {
                let hints = self.unbound_hints(scope, name, m.contains("in theta body"));
                Err(ParseError::Message(format!("{m}{hints}")))
            }
            other => other,
        }
    }

    /// Extra diagnostic lines (each starting with `\n  hint:`) for an unbound value.
    fn unbound_hints(&self, scope: &Scope, name: &str, in_theta: bool) -> String {
        let mut names: BTreeSet<&str> = scope.keys().map(String::as_str).collect();
        for frame in self.capture_frames.iter().rev() {
            match frame {
                CaptureFrame::Closed => break,
                CaptureFrame::Auto(f) => names.extend(f.outer_scope.keys().map(String::as_str)),
                CaptureFrame::Theta(f) => names.extend(f.outer_scope.keys().map(String::as_str)),
            }
        }
        let mut out = String::new();
        if names.is_empty() {
            out.push_str("\n  hint: no values are in scope here");
        } else {
            let shown: Vec<&str> = names.iter().take(12).copied().collect();
            out.push_str(&format!("\n  hint: in scope: {}", shown.join(", ")));
            if names.len() > 12 {
                out.push_str(&format!(" (+{} more)", names.len() - 12));
            }
        }
        if looks_canonical_name(name) {
            out.push_str(&format!(
                "\n  hint: names like {name} are printed by the canonical formatter; user-written .sexpr binds its own parameter names"
            ));
        }
        if in_theta {
            out.push_str(&format!(
                "\n  hint: theta bodies see enclosing non-linear values, but linear values (cap, buf) must be threaded through the theta state list ((%s T {name}) ...); values bound inside a nested body are not visible outside it"
            ));
        }
        out
    }

    fn alloc_region_id(&mut self) -> RegionId {
        let id = RegionId(self.next_region_id);
        self.next_region_id += 1;
        id
    }

    fn alloc_node_id(&mut self) -> NodeId {
        let id = NodeId(self.next_node_id);
        self.next_node_id += 1;
        id
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn eof_err(&self, expected: &str) -> ParseError {
        if let Some(last) = self.tokens.last() {
            ParseError::at(
                last.line,
                last.col,
                format!("unexpected end of input; expected {expected}"),
            )
        } else {
            ParseError::at(
                1,
                1,
                format!("unexpected end of input; expected {expected}"),
            )
        }
    }

    fn next(&mut self, expected: &str) -> Result<Token, ParseError> {
        let tok = self
            .tokens
            .get(self.pos)
            .cloned()
            .ok_or_else(|| self.eof_err(expected))?;
        self.pos += 1;
        Ok(tok)
    }

    fn expect_lparen(&mut self) -> Result<Token, ParseError> {
        let tok = self.next("'('")?;
        if tok.kind == TokenKind::LParen {
            Ok(tok)
        } else {
            Err(ParseError::at(
                tok.line,
                tok.col,
                format!("expected '(', found {:?}", tok.kind),
            ))
        }
    }

    fn expect_rparen(&mut self) -> Result<(), ParseError> {
        let tok = self.next("')'")?;
        if tok.kind == TokenKind::RParen {
            Ok(())
        } else {
            Err(ParseError::at(
                tok.line,
                tok.col,
                format!("expected ')', found {:?}", tok.kind),
            ))
        }
    }

    fn expect_lbracket(&mut self) -> Result<(), ParseError> {
        let tok = self.next("'['")?;
        if tok.kind == TokenKind::LBracket {
            Ok(())
        } else {
            Err(ParseError::at(
                tok.line,
                tok.col,
                format!("expected '[', found {:?}", tok.kind),
            ))
        }
    }

    fn expect_arrow(&mut self) -> Result<(), ParseError> {
        let tok = self.next("'->'")?;
        if tok.kind == TokenKind::Arrow {
            Ok(())
        } else {
            Err(ParseError::at(
                tok.line,
                tok.col,
                format!("expected '->', found {:?}", tok.kind),
            ))
        }
    }

    fn expect_atom(&mut self, expected: &str) -> Result<(String, usize, usize), ParseError> {
        let tok = self.next(expected)?;
        match tok.kind {
            TokenKind::Atom(s) => Ok((s, tok.line, tok.col)),
            other => Err(ParseError::at(
                tok.line,
                tok.col,
                format!("expected {expected}, found {other:?}"),
            )),
        }
    }

    fn expect_keyword(&mut self, kw: &str) -> Result<(usize, usize), ParseError> {
        let (s, line, col) = self.expect_atom(&format!("'{kw}'"))?;
        if s == kw {
            Ok((line, col))
        } else {
            Err(ParseError::at(
                line,
                col,
                format!("expected '{kw}', found '{s}'"),
            ))
        }
    }

    fn expect_var(&mut self) -> Result<(String, usize, usize), ParseError> {
        let (s, line, col) = self.expect_atom("variable (%...)")?;
        if is_valid_var(&s) {
            Ok((s, line, col))
        } else {
            Err(ParseError::at(
                line,
                col,
                format!("invalid variable name '{s}' (must start with '%')"),
            ))
        }
    }

    fn expect_hole_id(&mut self) -> Result<(String, usize, usize), ParseError> {
        let (s, line, col) = self.expect_atom("hole id (?...)")?;
        if is_valid_hole_id(&s) {
            Ok((s, line, col))
        } else {
            Err(ParseError::at(
                line,
                col,
                format!("invalid hole identifier '{s}' (must start with '?')"),
            ))
        }
    }

    /// Allocates a synthetic `Const` in `region_id`, queued ahead of the consuming statement.
    fn synth_const(&mut self, region_id: RegionId, lit: Lit) -> (SrcPort, Type) {
        let ty = match &lit {
            Lit::I64(_) => Type::I64,
            Lit::Bool(_) => Type::Bool,
            Lit::Str(_) => Type::Str,
            Lit::Bytes(_) => Type::Bytes,
        };
        let nid = self.alloc_node_id();
        self.nodes.insert(
            nid,
            Node {
                id: nid,
                region: region_id,
                kind: NodeKind::Const(lit),
                inputs: Vec::new(),
            },
        );
        self.pending_synth.push(nid);
        (SrcPort::NodeOut(nid, 0), ty)
    }

    /// Parses a value operand: a `%var`, `?hole`, an inline literal (integer, `true`/`false`,
    /// `"str"`, `#x"bytes"`), a `define`d constant name, or a nested pure single-output
    /// expression (`const`, non-linear single-output `prim`, `select`, and pure non-linear
    /// single-output `call`, `if`, `cond`). Literals and nested expressions desugar into synthetic
    /// nodes appended to `region_id` before the consuming node, left to right.
    /// Returns `(display name, source, type, line, col)`.
    fn parse_operand(
        &mut self,
        region_id: RegionId,
        scope: &Scope,
    ) -> Result<(String, SrcPort, Type, usize, usize), ParseError> {
        let tok = self
            .peek()
            .cloned()
            .ok_or_else(|| self.eof_err("value (%var, ?hole, literal or pure expression)"))?;
        let (line, col) = (tok.line, tok.col);
        match tok.kind {
            TokenKind::Atom(s) if is_valid_var(&s) || is_valid_hole_id(&s) => {
                self.pos += 1;
                let (src, ty) = self.resolve_val(scope, &s, line, col)?;
                Ok((s, src, ty, line, col))
            }
            TokenKind::Atom(s) => {
                let lit = match s.as_str() {
                    "true" => Lit::Bool(true),
                    "false" => Lit::Bool(false),
                    name if self.defines.contains_key(name) => self.defines[name].clone(),
                    _ => match s.parse::<i64>() {
                        Ok(v) => Lit::I64(v),
                        Err(_) => {
                            return Err(ParseError::at(
                                line,
                                col,
                                format!(
                                    "invalid value '{s}': expected %var, ?hole, or an inline literal (integer, true/false, \"str\", #x\"hex\")"
                                ),
                            ));
                        }
                    },
                };
                self.pos += 1;
                let (src, ty) = self.synth_const(region_id, lit);
                Ok((s, src, ty, line, col))
            }
            TokenKind::Str(v) => {
                self.pos += 1;
                let (src, ty) = self.synth_const(region_id, Lit::Str(v));
                Ok(("<str literal>".to_string(), src, ty, line, col))
            }
            TokenKind::HexBytes(v) => {
                self.pos += 1;
                let (src, ty) = self.synth_const(region_id, Lit::Bytes(v));
                Ok(("<bytes literal>".to_string(), src, ty, line, col))
            }
            TokenKind::LParen => {
                let head = match self.tokens.get(self.pos + 1).map(|t| &t.kind) {
                    Some(TokenKind::Atom(h)) => h.clone(),
                    _ => {
                        return Err(ParseError::at(
                            line,
                            col,
                            "expected an expression operator after '(' in value position"
                                .to_string(),
                        ));
                    }
                };
                let rule = |what: &str| {
                    ParseError::at(
                        line,
                        col,
                        format!(
                            "`{what}` cannot be nested in a value position: effectful, linear or multi-output expressions must be bound first with (%v ...) or ((%a %b) ...)"
                        ),
                    )
                };
                match head.as_str() {
                    // `call`, `if` and `cond` are checked after parsing, from the built node.
                    "const" | "select" | "call" | "if" | "cond" => {}
                    "prim" => {
                        if let Some(TokenKind::Atom(op_name)) =
                            self.tokens.get(self.pos + 2).map(|t| &t.kind)
                        {
                            if let Some(op) = prim_op_from_name(op_name) {
                                let linear = op
                                    .input_types()
                                    .iter()
                                    .chain(op.output_types())
                                    .any(|t| t.is_linear());
                                if linear || op.output_types().len() != 1 {
                                    return Err(rule(&format!("prim {op_name}")));
                                }
                            }
                        }
                    }
                    "bedrock" | "periph" | "typed" | "gamma" | "theta" | "match" | "par"
                    | "spawn" | "seq" | "inject" => {
                        return Err(rule(&head));
                    }
                    _ => {}
                }
                let nid = self.parse_expr_into_node(region_id, scope)?;
                if matches!(head.as_str(), "call" | "if" | "cond") {
                    if let Some(why) = self.nesting_violation(nid) {
                        return Err(ParseError::at(
                            line,
                            col,
                            format!(
                                "`{head}` cannot be nested in a value position: {why}; it must be bound first with (%v ...) or ((%a %b) ...)"
                            ),
                        ));
                    }
                }
                let ty = self.nodes[&nid].output_types().remove(0);
                self.pending_synth.push(nid);
                Ok((
                    "<expr>".to_string(),
                    SrcPort::NodeOut(nid, 0),
                    ty,
                    line,
                    col,
                ))
            }
            other => Err(ParseError::at(
                line,
                col,
                format!(
                    "expected value (%var, ?hole, literal or pure expression), found {other:?}"
                ),
            )),
        }
    }

    /// Why the `call` or `if` node `nid` may not appear in a value position, if it may not:
    /// nesting requires no effects, exactly one output, and no linear values in or out.
    fn nesting_violation(&mut self, nid: NodeId) -> Option<String> {
        // Borrow the parser's graph as a `Program` to reuse the canonical effect computation.
        let prog = Program {
            declared_effects: EffectMask::PURE,
            body: RegionId(0),
            regions: std::mem::take(&mut self.regions),
            nodes: std::mem::take(&mut self.nodes),
            next_region_id: self.next_region_id,
            next_node_id: self.next_node_id,
        };
        let effects = prog.direct_node_effect(nid);
        self.regions = prog.regions;
        self.nodes = prog.nodes;

        let node = &self.nodes[&nid];
        let outputs = node.output_types();
        if !effects.is_pure() {
            Some(format!(
                "it is effectful (effects {})",
                format_effects(effects)
            ))
        } else if outputs.len() != 1 {
            Some(format!(
                "it has {} outputs (a nested expression must have exactly one)",
                outputs.len()
            ))
        } else if let Some(ty) = node.input_types().iter().find(|t| t.is_linear()) {
            Some(format!(
                "it consumes a linear value (type '{}')",
                format_type(ty)
            ))
        } else {
            outputs
                .first()
                .filter(|t| t.is_linear())
                .map(|ty| format!("it produces a linear value (type '{}')", format_type(ty)))
        }
    }

    fn peek_is_clause(&self, keyword: &str) -> bool {
        matches!(self.peek().map(|t| &t.kind), Some(TokenKind::LParen))
            && matches!(
                self.tokens.get(self.pos + 1).map(|t| &t.kind),
                Some(TokenKind::Atom(s)) if s == keyword
            )
    }

    /// Parses the remainder of `(if cond (then BODY) (else BODY))`, or, with `cond_clause` set,
    /// of `(cond (c1 BODY) (c2 BODY) ... (else BODY))` starting at clause `cond_clause`. A BODY is
    /// `stmt* (results ...)`, exactly as in `then`/`else`. `cond` is defined as the nested `if`
    /// chain: every clause after the first lives in the `else` region of the previous one, so
    /// later conditions are evaluated there.
    fn parse_conditional(
        &mut self,
        region_id: RegionId,
        scope: &Scope,
        cond_clause: Option<usize>,
    ) -> Result<(NodeId, NodeKind, Vec<SrcPort>), ParseError> {
        // An enclosing `theta` pops its own capture frame even when its body fails, so frames
        // pushed here must not survive an error.
        let depth = self.capture_frames.len();
        let res = self.parse_conditional_inner(region_id, scope, cond_clause);
        if res.is_err() {
            self.capture_frames.truncate(depth);
        }
        res
    }

    fn parse_conditional_inner(
        &mut self,
        region_id: RegionId,
        scope: &Scope,
        cond_clause: Option<usize>,
    ) -> Result<(NodeId, NodeKind, Vec<SrcPort>), ParseError> {
        const COND_SHAPE: &str =
            "cond requires at least one (condition ... (results ...)) clause followed by a final (else ... (results ...)) clause";
        let form = if cond_clause.is_some() { "cond" } else { "if" };
        if cond_clause.is_some() {
            if self.peek_is_clause("else")
                || !matches!(self.peek().map(|t| &t.kind), Some(TokenKind::LParen))
            {
                let (line, col) = self.peek().map_or((1, 1), |t| (t.line, t.col));
                return Err(ParseError::at(line, col, COND_SHAPE));
            }
            self.expect_lparen()?;
        }
        let (_pred_name, pred_src, pred_ty, pline, pcol) = self.parse_operand(region_id, scope)?;
        if pred_ty != Type::Bool {
            return Err(ParseError::at(
                pline,
                pcol,
                format!("{form} condition expects Bool, got {pred_ty:?}"),
            ));
        }

        let nid = self.alloc_node_id();
        let then_reg_id = self.alloc_region_id();
        let else_reg_id = self.alloc_region_id();
        self.capture_frames.push(CaptureFrame::Auto(IfCaptureFrame {
            outer_scope: scope.clone(),
            captured: Vec::new(),
            captured_idx: HashMap::new(),
            active_branch: then_reg_id,
            active_payload_offset: 0,
        }));

        let then_ctx = match cond_clause {
            Some(idx) => RegionCtx::CondClause(idx),
            None => {
                self.expect_lparen()?;
                self.expect_keyword("then")?;
                RegionCtx::IfThen
            }
        };
        let (then_nodes, then_result_srcs, output_types) =
            self.parse_region_contents(then_reg_id, &[], None, then_ctx)?;
        self.expect_rparen()?;

        if let Some(CaptureFrame::Auto(frame)) = self.capture_frames.last_mut() {
            frame.active_branch = else_reg_id;
        }

        let (else_nodes, else_result_srcs) = match cond_clause {
            Some(idx) if !self.peek_is_clause("else") => {
                if !matches!(self.peek().map(|t| &t.kind), Some(TokenKind::LParen)) {
                    let (line, col) = self.peek().map_or((pline, pcol), |t| (t.line, t.col));
                    return Err(ParseError::at(line, col, COND_SHAPE));
                }
                let (line, col) = self.peek().map_or((pline, pcol), |t| (t.line, t.col));
                let outer_pending = std::mem::take(&mut self.pending_synth);
                let (inner, kind, inputs) =
                    self.parse_conditional(else_reg_id, &HashMap::new(), Some(idx + 1))?;
                let mut nodes = std::mem::replace(&mut self.pending_synth, outer_pending);
                nodes.push(inner);
                self.nodes.insert(
                    inner,
                    Node {
                        id: inner,
                        region: else_reg_id,
                        kind,
                        inputs,
                    },
                );
                let inner_types = self.nodes[&inner].output_types();
                if inner_types != output_types {
                    return Err(ParseError::at(
                        line,
                        col,
                        format!(
                            "cond clause results type mismatch: clause {idx} yields ({}), later clauses yield ({})",
                            format_type_list(&output_types),
                            format_type_list(&inner_types)
                        ),
                    ));
                }
                let srcs = (0..inner_types.len())
                    .map(|p| SrcPort::NodeOut(inner, p as u16))
                    .collect();
                (nodes, srcs)
            }
            _ => {
                self.expect_lparen()?;
                self.expect_keyword("else")?;
                let (nodes, srcs, _) = self.parse_region_contents(
                    else_reg_id,
                    &[],
                    Some(&output_types),
                    RegionCtx::IfElse,
                )?;
                self.expect_rparen()?;
                // Closes the `if` / `cond` form itself.
                self.expect_rparen()?;
                (nodes, srcs)
            }
        };

        let CaptureFrame::Auto(frame) = self
            .capture_frames
            .pop()
            .expect("if capture frame must exist")
        else {
            unreachable!("expected auto capture frame")
        };
        let mut forwarded_types = Vec::with_capacity(frame.captured.len());
        let mut inputs = Vec::with_capacity(1 + frame.captured.len());
        inputs.push(pred_src);
        for (idx, (cap_name, src, ty)) in frame.captured.into_iter().enumerate() {
            self.debug_var_names
                .insert_region_arg(else_reg_id, idx as u16, &cap_name);
            self.debug_var_names
                .insert_region_arg(then_reg_id, idx as u16, &cap_name);
            if let Some(&loc) = self.source_locs.get(&src) {
                self.source_locs
                    .insert(SrcPort::RegionArg(else_reg_id, idx as u16), loc);
                self.source_locs
                    .insert(SrcPort::RegionArg(then_reg_id, idx as u16), loc);
            }
            forwarded_types.push(ty);
            inputs.push(src);
        }

        for (id, nodes, result_srcs) in [
            (else_reg_id, else_nodes, else_result_srcs),
            (then_reg_id, then_nodes, then_result_srcs),
        ] {
            self.regions.insert(
                id,
                Region {
                    id,
                    parent: Some(nid),
                    args: forwarded_types.clone(),
                    results: output_types.clone(),
                    nodes,
                    result_srcs,
                },
            );
        }

        Ok((
            nid,
            NodeKind::Gamma {
                branches: [else_reg_id, then_reg_id],
                forwarded_types,
                output_types,
            },
            inputs,
        ))
    }

    /// Parses `(define NAME literal)` forms between the program signature and the first
    /// statement. `NAME` then stands for that literal in every value position of the file.
    fn parse_defines(&mut self) -> Result<(), ParseError> {
        while self.peek_is_clause("define") {
            self.expect_lparen()?;
            self.expect_keyword("define")?;
            let (name, line, col) = self.expect_atom("constant name")?;
            if !name.starts_with(|c: char| c.is_alphabetic() || c == '_') {
                return Err(ParseError::at(
                    line,
                    col,
                    format!("invalid constant name '{name}' (must start with a letter or '_')"),
                ));
            }
            if is_reserved_word(&name) {
                return Err(ParseError::at(
                    line,
                    col,
                    format!("constant name '{name}' clashes with a reserved word or operator name"),
                ));
            }
            let tok = self.next("literal (i64, true/false, \"str\", #x\"hex\")")?;
            let lit = match tok.kind {
                TokenKind::Str(s) => Some(Lit::Str(s)),
                TokenKind::HexBytes(b) => Some(Lit::Bytes(b)),
                TokenKind::Atom(ref s) if s == "true" => Some(Lit::Bool(true)),
                TokenKind::Atom(ref s) if s == "false" => Some(Lit::Bool(false)),
                TokenKind::Atom(ref s) => s.parse::<i64>().ok().map(Lit::I64),
                _ => None,
            };
            let Some(lit) = lit else {
                return Err(ParseError::at(
                    tok.line,
                    tok.col,
                    format!(
                        "define '{name}' expects a literal (i64, true/false, \"str\", #x\"hex\")"
                    ),
                ));
            };
            self.expect_rparen()?;
            if self.defines.insert(name.clone(), lit).is_some() {
                return Err(ParseError::at(
                    line,
                    col,
                    format!("duplicate define '{name}'"),
                ));
            }
        }
        Ok(())
    }

    /// Parses `(next cont (field value)...)`, the named partial form of a theta body's
    /// `(results ...)`. `field` is a loop state variable name without its `%`; state variables not
    /// listed carry their current value forward. Values are parsed in state slot order (not the
    /// written order) so the graph is the one the flat `(results ...)` would build.
    fn parse_theta_next(
        &mut self,
        region_id: RegionId,
        scope: &Scope,
        state: &[(String, Type, usize, usize)],
    ) -> Result<Vec<SrcPort>, ParseError> {
        let (_name, cont_src, cont_ty, cline, ccol) = self.parse_operand(region_id, scope)?;
        if cont_ty != Type::Bool {
            return Err(ParseError::at(
                cline,
                ccol,
                format!("theta `next` continue-loop bool expects Bool, got {cont_ty:?}"),
            ));
        }

        let mut updates: Vec<Option<usize>> = vec![None; state.len()];
        loop {
            if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::RParen)) {
                break;
            }
            self.expect_lparen()?;
            let (field, line, col) = self.expect_atom("theta state field name")?;
            let Some(slot) = state
                .iter()
                .position(|(var, ..)| var.strip_prefix('%') == Some(field.as_str()))
            else {
                let names: Vec<&str> = state
                    .iter()
                    .map(|(var, ..)| var.trim_start_matches('%'))
                    .collect();
                return Err(ParseError::at(
                    line,
                    col,
                    format!(
                        "unknown theta state field '{field}' (fields are state variable names without '%': {})",
                        names.join(", ")
                    ),
                ));
            };
            if updates[slot].replace(self.pos).is_some() {
                return Err(ParseError::at(
                    line,
                    col,
                    format!("duplicate theta state field '{field}' in `next`"),
                ));
            }
            // Skip over the value; it is parsed below, in slot order.
            match self.peek().map(|t| &t.kind) {
                Some(TokenKind::LParen) => {
                    self.pos = self
                        .matching_rparen(self.pos)
                        .ok_or_else(|| self.eof_err("')'"))?
                        + 1;
                }
                Some(TokenKind::RParen) | None => {
                    return Err(ParseError::at(
                        line,
                        col,
                        format!("theta state field '{field}' is missing its value"),
                    ));
                }
                Some(_) => self.pos += 1,
            }
            self.expect_rparen()?;
        }
        let end = self.pos;

        let mut srcs = Vec::with_capacity(1 + state.len());
        srcs.push(cont_src);
        for (slot, ((var, ty, ..), update)) in state.iter().zip(updates).enumerate() {
            let Some(value_pos) = update else {
                srcs.push(SrcPort::RegionArg(region_id, slot as u16));
                continue;
            };
            self.pos = value_pos;
            let (_name, src, actual_ty, line, col) = self.parse_operand(region_id, scope)?;
            self.expect_rparen()?;
            if actual_ty != *ty {
                return Err(ParseError::at(
                    line,
                    col,
                    format!(
                        "theta state field '{}' expects {ty:?}, got {actual_ty:?}",
                        var.trim_start_matches('%')
                    ),
                ));
            }
            srcs.push(src);
        }
        self.pos = end;
        self.expect_rparen()?;
        Ok(srcs)
    }

    fn parse_effects(&mut self) -> Result<EffectMask, ParseError> {
        self.expect_lbracket()?;
        let mut mask = EffectMask::PURE;
        loop {
            let tok = self.next("effect flag or ']'")?;
            match tok.kind {
                TokenKind::RBracket => break,
                TokenKind::Atom(ref flag) if flag == "io" => {
                    mask = mask.union(EffectMask::IO);
                }
                TokenKind::Atom(ref flag) if flag == "kv" => {
                    mask = mask.union(EffectMask::KV);
                }
                TokenKind::Atom(ref flag) if flag == "secret" => {
                    mask = mask.union(EffectMask::SECRET);
                }
                TokenKind::Atom(ref flag) if flag == "clock" => {
                    mask = mask.union(EffectMask::CLOCK);
                }
                TokenKind::Atom(ref flag) if flag == "http" => {
                    mask = mask.union(EffectMask::HTTP);
                }
                TokenKind::Atom(ref flag) if flag == "fs" => {
                    mask = mask.union(EffectMask::FS);
                }
                TokenKind::Atom(ref flag) if flag == "net" => {
                    mask = mask.union(EffectMask::NET);
                }
                TokenKind::Atom(ref flag) if flag == "crypto" => {
                    mask = mask.union(EffectMask::CRYPTO);
                }
                TokenKind::Atom(ref flag) if flag == "hw" => {
                    mask = mask.union(EffectMask::HW);
                }
                TokenKind::Atom(ref flag) if flag == "raw" => {
                    mask = mask.union(EffectMask::RAW);
                }
                TokenKind::Atom(ref flag) if flag == "sched" => {
                    mask = mask.union(EffectMask::SCHED);
                }
                TokenKind::Atom(ref flag) if flag == "proc" => {
                    mask = mask.union(EffectMask::PROC);
                }
                TokenKind::Atom(ref flag) if flag == "env" => {
                    mask = mask.union(EffectMask::ENV);
                }
                TokenKind::Atom(ref flag) if flag == "ui" => {
                    mask = mask.union(EffectMask::UI);
                }
                TokenKind::Atom(ref flag) if flag == "clipboard" => {
                    mask = mask.union(EffectMask::CLIPBOARD);
                }
                TokenKind::Atom(ref flag) if flag == "trust" => {
                    mask = mask.union(EffectMask::TRUST);
                }
                TokenKind::Atom(other) => {
                    return Err(ParseError::at(
                        tok.line,
                        tok.col,
                        format!("unknown effect flag '{other}'"),
                    ));
                }
                other => {
                    return Err(ParseError::at(
                        tok.line,
                        tok.col,
                        format!("expected effect flag or ']', found {other:?}"),
                    ));
                }
            }
        }
        Ok(mask)
    }

    fn parse_type(&mut self) -> Result<Type, ParseError> {
        let tok = self.next("type")?;
        match tok.kind {
            TokenKind::Atom(s) => match s.as_str() {
                "i64" => Ok(Type::I64),
                "bool" => Ok(Type::Bool),
                "str" => Ok(Type::Str),
                "bytes" => Ok(Type::Bytes),
                "buf" => Ok(Type::Buf),
                other => Err(ParseError::at(
                    tok.line,
                    tok.col,
                    format!("unknown type '{other}'"),
                )),
            },
            TokenKind::LParen => {
                let (kw, kline, kcol) = self.expect_atom("composite type ('cap' or 'sum')")?;
                match kw.as_str() {
                    "cap" => {
                        let resource = if matches!(
                            self.peek().map(|t| &t.kind),
                            Some(TokenKind::LParen)
                        ) {
                            self.pos += 1;
                            let (head, hdline, hdcol) =
                                self.expect_atom("typed channel end ('tx_t' or 'rx_t')")?;
                            let inner = self.parse_type()?;
                            self.expect_rparen()?;
                            match head.as_str() {
                                "tx_t" => ResourceId::TxT(Box::new(inner)),
                                "rx_t" => ResourceId::RxT(Box::new(inner)),
                                other => {
                                    return Err(ParseError::at(
                                            hdline,
                                            hdcol,
                                            format!(
                                                "unknown parameterized capability '{other}' (expected 'tx_t' or 'rx_t')"
                                            ),
                                        ));
                                }
                            }
                        } else {
                            let (res, line, col) = self.expect_atom("capability resource")?;
                            ResourceId::from_name(&res).ok_or_else(|| {
                                ParseError::at(
                                    line,
                                    col,
                                    format!("unknown capability resource '{res}'"),
                                )
                            })?
                        };
                        self.expect_rparen()?;
                        Ok(Type::Cap(resource))
                    }
                    "sum" => {
                        let mut variants = Vec::new();
                        while let Some(tok) = self.peek() {
                            if tok.kind == TokenKind::RParen {
                                self.pos += 1;
                                if variants.is_empty() {
                                    return Err(ParseError::at(
                                        kline,
                                        kcol,
                                        "sum type must declare at least 1 variant",
                                    ));
                                }
                                if variants.len() > u16::MAX as usize {
                                    return Err(ParseError::at(
                                        kline,
                                        kcol,
                                        "sum type exceeded u16::MAX variants",
                                    ));
                                }
                                return Ok(Type::Sum(variants));
                            }
                            variants.push(self.parse_type_list()?);
                        }
                        Err(self.eof_err("')'"))
                    }
                    other => Err(ParseError::at(
                        kline,
                        kcol,
                        format!("unknown composite type '{other}' (expected 'cap' or 'sum')"),
                    )),
                }
            }
            other => Err(ParseError::at(
                tok.line,
                tok.col,
                format!("expected type, found {other:?}"),
            )),
        }
    }

    fn parse_type_list(&mut self) -> Result<Vec<Type>, ParseError> {
        self.expect_lparen()?;
        let mut tys = Vec::new();
        while let Some(tok) = self.peek() {
            if tok.kind == TokenKind::RParen {
                self.pos += 1;
                return Ok(tys);
            }
            tys.push(self.parse_type()?);
        }
        Err(self.eof_err("')'"))
    }

    fn parse_var_list(&mut self) -> Result<Vec<(String, usize, usize)>, ParseError> {
        self.expect_lparen()?;
        let mut out = Vec::new();
        while let Some(tok) = self.peek() {
            if tok.kind == TokenKind::RParen {
                self.pos += 1;
                return Ok(out);
            }
            out.push(self.expect_var()?);
        }
        Err(self.eof_err("')'"))
    }

    fn parse_sum_tag(&mut self, num_variants: usize) -> Result<(u16, usize, usize), ParseError> {
        let (tag_str, line, col) = self.expect_atom("variant tag (index or ok/err)")?;
        let tag: usize = match tag_str.as_str() {
            "ok" => 0,
            "err" => 1,
            s => s.parse().map_err(|_| {
                ParseError::at(line, col, format!("invalid sum variant tag '{tag_str}'"))
            })?,
        };
        if tag >= num_variants {
            return Err(ParseError::at(
                line,
                col,
                format!("sum variant tag {tag} out of bounds for {num_variants}-variant sum"),
            ));
        }
        Ok((tag as u16, line, col))
    }

    fn parse_bindings(&mut self) -> Result<Vec<(String, Type, usize, usize)>, ParseError> {
        self.expect_lparen()?;
        let mut out = Vec::new();
        while let Some(tok) = self.peek() {
            if tok.kind == TokenKind::RParen {
                self.pos += 1;
                return Ok(out);
            }
            self.expect_lparen()?;
            let (var, line, col) = self.expect_var()?;
            let ty = self.parse_type()?;
            self.expect_rparen()?;
            out.push((var, ty, line, col));
        }
        Err(self.eof_err("')'"))
    }

    fn parse_cap_binds(
        &mut self,
        region_id: RegionId,
        outer_scope: &Scope,
    ) -> Result<Vec<CapBind>, ParseError> {
        self.expect_lparen()?;
        let mut out = Vec::new();
        while let Some(tok) = self.peek() {
            if tok.kind == TokenKind::RParen {
                self.pos += 1;
                return Ok(out);
            }
            self.expect_lparen()?;
            let (var, line, col) = self.expect_var()?;
            let ty = self.parse_type()?;
            let (val_name, src, actual_ty, vline, vcol) =
                self.parse_operand(region_id, outer_scope)?;
            if actual_ty != ty {
                return Err(ParseError::at(
                    vline,
                    vcol,
                    format!(
                        "cap_bind '{var}' expects {ty:?}, but '{val_name}' has type {actual_ty:?}"
                    ),
                ));
            }
            self.expect_rparen()?;
            out.push((var, ty, src, line, col));
        }
        Err(self.eof_err("')'"))
    }

    fn parse_program(&mut self) -> Result<Program, ParseError> {
        self.expect_lparen()?;
        self.expect_keyword("program")?;
        let declared_effects = self.parse_effects()?;
        let bindings = self.parse_bindings()?;
        self.expect_arrow()?;
        let result_types = self.parse_type_list()?;

        self.parse_defines()?;

        let body_id = self.alloc_region_id();
        let (region_nodes, result_srcs, _) = self.parse_region_contents(
            body_id,
            &bindings,
            Some(&result_types),
            RegionCtx::Program,
        )?;
        self.expect_rparen()?;

        if let Some(extra) = self.peek() {
            return Err(ParseError::at(
                extra.line,
                extra.col,
                format!("unexpected trailing token {:?}", extra.kind),
            ));
        }

        let args: Vec<Type> = bindings.into_iter().map(|(_, ty, _, _)| ty).collect();
        self.regions.insert(
            body_id,
            Region {
                id: body_id,
                parent: None,
                args,
                results: result_types,
                nodes: region_nodes,
                result_srcs,
            },
        );

        Ok(Program {
            declared_effects,
            body: body_id,
            regions: std::mem::take(&mut self.regions),
            nodes: std::mem::take(&mut self.nodes),
            next_region_id: self.next_region_id,
            next_node_id: self.next_node_id,
        })
    }

    fn parse_region_contents(
        &mut self,
        region_id: RegionId,
        bindings: &[(String, Type, usize, usize)],
        expected_results: Option<&[Type]>,
        ctx: RegionCtx,
    ) -> Result<ParsedRegion, ParseError> {
        // Synthetic nodes queued for the enclosing region must not leak into this one.
        let outer_pending = std::mem::take(&mut self.pending_synth);
        let res = self.parse_region_contents_inner(region_id, bindings, expected_results, ctx);
        self.pending_synth = outer_pending;
        res
    }

    fn parse_region_contents_inner(
        &mut self,
        region_id: RegionId,
        bindings: &[(String, Type, usize, usize)],
        expected_results: Option<&[Type]>,
        ctx: RegionCtx,
    ) -> Result<ParsedRegion, ParseError> {
        let mut scope: Scope = HashMap::new();
        for (i, (var, ty, line, col)) in bindings.iter().enumerate() {
            if scope
                .insert(
                    var.clone(),
                    (SrcPort::RegionArg(region_id, i as u16), ty.clone()),
                )
                .is_some()
            {
                return Err(ParseError::at(
                    *line,
                    *col,
                    format!("duplicate binding '{var}' in region"),
                ));
            }
            self.debug_var_names
                .insert_region_arg(region_id, i as u16, var);
            self.source_locs
                .insert(SrcPort::RegionArg(region_id, i as u16), (*line, *col));
        }

        let mut region_nodes = Vec::new();
        let result_srcs;
        let mut inferred_types = Vec::new();

        loop {
            match self.peek() {
                None => {
                    return Err(self.eof_err(&format!(
                        "'(results ...)' at end of {} (every region must end with (results ...))",
                        ctx.label()
                    )));
                }
                Some(tok) if tok.kind == TokenKind::RParen => {
                    return Err(ParseError::at(
                        tok.line,
                        tok.col,
                        format!(
                            "{} ended with ')' before '(results ...)' (every region must end with (results ...))",
                            ctx.label()
                        ),
                    ));
                }
                _ => {}
            }
            let open = self.expect_lparen()?;
            let next_tok = self.peek().ok_or_else(|| {
                self.eof_err(&format!(
                    "'(results ...)' at end of {} (every region must end with (results ...))",
                    ctx.label()
                ))
            })?;

            match &next_tok.kind {
                TokenKind::Atom(kw) if kw == "results" => {
                    self.pos += 1;
                    let mut srcs = Vec::new();
                    while let Some(t) = self.peek() {
                        if t.kind == TokenKind::RParen {
                            self.pos += 1;
                            break;
                        }
                        let (_val_name, src, actual_ty, vline, vcol) =
                            self.parse_operand(region_id, &scope)?;
                        let idx = srcs.len();
                        if let Some(exp) = expected_results {
                            let expected_ty = exp.get(idx).ok_or_else(|| {
                                let msg = match ctx {
                                    RegionCtx::ThetaBody { state_count } => format!(
                                        "theta body has too many results: expected {} (1 continue-loop bool + {} loop state var(s)), got at least {}",
                                        exp.len(),
                                        state_count,
                                        idx + 1
                                    ),
                                    _ => format!(
                                        "too many results: expected {}, got at least {}",
                                        exp.len(),
                                        idx + 1
                                    ),
                                };
                                ParseError::at(vline, vcol, msg)
                            })?;
                            if actual_ty != *expected_ty {
                                let msg = match ctx {
                                    RegionCtx::ThetaBody { state_count } if idx == 0 => format!(
                                        "theta body result 0 (the continue-loop bool; true=repeat, false=exit) type mismatch: expected Bool, got {actual_ty:?} — theta (results ...) must start with the continue bool followed by the {state_count} loop state var(s)"
                                    ),
                                    RegionCtx::ThetaBody { .. } => format!(
                                        "theta body result {idx} (loop state var {}, after leading continue-loop bool) type mismatch: expected {expected_ty:?}, got {actual_ty:?}",
                                        idx - 1
                                    ),
                                    _ => format!(
                                        "result {idx} type mismatch: expected {expected_ty:?}, got {actual_ty:?}"
                                    ),
                                };
                                return Err(ParseError::at(vline, vcol, msg));
                            }
                        } else {
                            inferred_types.push(actual_ty);
                        }
                        srcs.push(src);
                    }
                    if let Some(exp) = expected_results {
                        if srcs.len() != exp.len() {
                            let msg = match ctx {
                                RegionCtx::ThetaBody { state_count } => format!(
                                    "theta body results arity mismatch: expected {} (1 continue-loop bool + {} loop state var(s)), got {}",
                                    exp.len(),
                                    state_count,
                                    srcs.len()
                                ),
                                _ => format!(
                                    "results arity mismatch: expected {}, got {}",
                                    exp.len(),
                                    srcs.len()
                                ),
                            };
                            return Err(ParseError::at(open.line, open.col, msg));
                        }
                        inferred_types = exp.to_vec();
                    }
                    region_nodes.append(&mut self.pending_synth);
                    result_srcs = srcs;
                    break;
                }
                TokenKind::Atom(kw) if kw == "next" => {
                    let (line, col) = (next_tok.line, next_tok.col);
                    if !matches!(ctx, RegionCtx::ThetaBody { .. }) {
                        return Err(ParseError::at(
                            line,
                            col,
                            format!(
                                "`next` is only valid as the terminator of a theta body, not in {}",
                                ctx.label()
                            ),
                        ));
                    }
                    self.pos += 1;
                    result_srcs = self.parse_theta_next(region_id, &scope, bindings)?;
                    inferred_types = expected_results.map(<[Type]>::to_vec).unwrap_or_default();
                    region_nodes.append(&mut self.pending_synth);
                    break;
                }
                TokenKind::Atom(kw) if kw == "define" => {
                    return Err(ParseError::at(
                        next_tok.line,
                        next_tok.col,
                        "`define` is only allowed between the program signature and the first statement",
                    ));
                }
                TokenKind::LParen => {
                    // Multi-output (including 0-output) stmt: ((var*) expr)
                    self.pos += 1;
                    let mut lhs_vars = Vec::new();
                    while let Some(t) = self.peek() {
                        if t.kind == TokenKind::RParen {
                            self.pos += 1;
                            break;
                        }
                        lhs_vars.push(self.expect_var()?);
                    }
                    let nid = self.parse_expr_into_node(region_id, &scope)?;
                    self.expect_rparen()?;
                    region_nodes.append(&mut self.pending_synth);
                    self.bind_node_outputs(
                        nid,
                        &lhs_vars,
                        open.line,
                        open.col,
                        &mut scope,
                        &mut region_nodes,
                    )?;
                }
                TokenKind::Atom(name) if is_valid_hole_id(name) => {
                    let (hole_name, hline, hcol) = self.expect_hole_id()?;
                    self.expect_lparen()?;
                    self.expect_keyword("hole")?;
                    let ty = self.parse_type()?;
                    self.expect_rparen()?;
                    self.expect_rparen()?;

                    let nid = self.alloc_node_id();
                    self.nodes.insert(
                        nid,
                        Node {
                            id: nid,
                            region: region_id,
                            kind: NodeKind::Hole(ty.clone()),
                            inputs: Vec::new(),
                        },
                    );
                    if scope
                        .insert(hole_name.clone(), (SrcPort::NodeOut(nid, 0), ty))
                        .is_some()
                    {
                        return Err(ParseError::at(
                            hline,
                            hcol,
                            format!("duplicate hole identifier '{hole_name}'"),
                        ));
                    }
                    region_nodes.push(nid);
                }
                TokenKind::Atom(name) if is_valid_var(name) => {
                    let lhs_var = self.expect_var()?;
                    let nid = if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::LParen)) {
                        self.parse_expr_into_node(region_id, &scope)?
                    } else {
                        self.parse_bare_lit_const_node(region_id)?
                    };
                    self.expect_rparen()?;
                    region_nodes.append(&mut self.pending_synth);
                    self.bind_node_outputs(
                        nid,
                        &[lhs_var],
                        open.line,
                        open.col,
                        &mut scope,
                        &mut region_nodes,
                    )?;
                }
                other => {
                    return Err(ParseError::at(
                        next_tok.line,
                        next_tok.col,
                        format!("expected variable, hole id, '(', or 'results', found {other:?}"),
                    ));
                }
            }
        }

        Ok((region_nodes, result_srcs, inferred_types))
    }

    fn bind_node_outputs(
        &mut self,
        nid: NodeId,
        lhs_vars: &[(String, usize, usize)],
        stmt_line: usize,
        stmt_col: usize,
        scope: &mut Scope,
        region_nodes: &mut Vec<NodeId>,
    ) -> Result<(), ParseError> {
        let out_types = self.nodes[&nid].output_types();
        let expected_count = self
            .theta_explicit_outputs
            .get(&nid)
            .copied()
            .unwrap_or(out_types.len());
        if lhs_vars.len() != expected_count {
            let (line, col) = lhs_vars
                .first()
                .map(|(_, l, c)| (*l, *c))
                .unwrap_or((stmt_line, stmt_col));
            let theta_note = if matches!(self.nodes[&nid].kind, NodeKind::Theta { .. })
                && lhs_vars.len() == expected_count + 1
            {
                " (note: theta returns only its loop state vars, not the continue-loop bool)"
            } else {
                ""
            };
            return Err(ParseError::at(
                line,
                col,
                format!(
                    "statement binds {} output(s), but expression produces {}{}",
                    lhs_vars.len(),
                    expected_count,
                    theta_note
                ),
            ));
        }
        for (port, ((var, line, col), ty)) in lhs_vars
            .iter()
            .zip(out_types.into_iter().take(expected_count))
            .enumerate()
        {
            if scope
                .insert(var.clone(), (SrcPort::NodeOut(nid, port as u16), ty))
                .is_some()
            {
                return Err(ParseError::at(
                    *line,
                    *col,
                    format!("duplicate variable '{var}' in region"),
                ));
            }
            self.debug_var_names
                .insert_node_output(nid, port as u16, var);
            self.source_locs
                .insert(SrcPort::NodeOut(nid, port as u16), (*line, *col));
        }
        region_nodes.push(nid);
        Ok(())
    }

    fn parse_expr_into_node(
        &mut self,
        region_id: RegionId,
        scope: &Scope,
    ) -> Result<NodeId, ParseError> {
        let open = self.expect_lparen()?;
        let (head, hline, hcol) = self.expect_atom("expression operator")?;
        // Allocated after the node's own operands so synthetic operand nodes get lower ids,
        // mirroring hand-flattened SSA statement order (the printed form is id-ordered).
        let nid: NodeId;

        let (kind, inputs) = match head.as_str() {
            "const" => {
                let (ty_kw, tline, tcol) = self.expect_atom("const type")?;
                let named = match self.peek() {
                    Some(Token {
                        kind: TokenKind::Atom(name),
                        line,
                        col,
                    }) => self
                        .defines
                        .get(name)
                        .map(|lit| (name.clone(), lit.clone(), *line, *col)),
                    _ => None,
                };
                let lit = match ty_kw.as_str() {
                    "i64" | "bool" | "str" | "bytes" if named.is_some() => {
                        let (name, lit, line, col) = named.expect("checked by guard");
                        let actual = match lit {
                            Lit::I64(_) => "i64",
                            Lit::Bool(_) => "bool",
                            Lit::Str(_) => "str",
                            Lit::Bytes(_) => "bytes",
                        };
                        if actual != ty_kw {
                            return Err(ParseError::at(
                                line,
                                col,
                                format!("constant '{name}' has type {actual}, expected {ty_kw}"),
                            ));
                        }
                        self.pos += 1;
                        lit
                    }
                    "i64" => {
                        let (num_str, nline, ncol) = self.expect_atom("i64 literal")?;
                        let v: i64 = num_str.parse().map_err(|_| {
                            ParseError::at(nline, ncol, format!("invalid i64 literal '{num_str}'"))
                        })?;
                        Lit::I64(v)
                    }
                    "bool" => {
                        let (b_str, bline, bcol) = self.expect_atom("bool literal")?;
                        match b_str.as_str() {
                            "true" => Lit::Bool(true),
                            "false" => Lit::Bool(false),
                            _ => {
                                return Err(ParseError::at(
                                    bline,
                                    bcol,
                                    format!("invalid bool literal '{b_str}'"),
                                ));
                            }
                        }
                    }
                    "str" => {
                        let tok = self.next("string literal")?;
                        match tok.kind {
                            TokenKind::Str(s) => Lit::Str(s),
                            other => {
                                return Err(ParseError::at(
                                    tok.line,
                                    tok.col,
                                    format!("expected string literal, found {other:?}"),
                                ));
                            }
                        }
                    }
                    "bytes" => {
                        let tok = self.next("hex bytes literal (#x\"...\")")?;
                        match tok.kind {
                            TokenKind::HexBytes(b) => Lit::Bytes(b),
                            other => {
                                return Err(ParseError::at(
                                    tok.line,
                                    tok.col,
                                    format!(
                                        "expected #x\"...\" hex bytes literal, found {other:?}"
                                    ),
                                ));
                            }
                        }
                    }
                    other => {
                        return Err(ParseError::at(
                            tline,
                            tcol,
                            format!("invalid const type '{other}'"),
                        ));
                    }
                };
                self.expect_rparen()?;
                nid = self.alloc_node_id();
                (NodeKind::Const(lit), Vec::new())
            }
            "prim" => {
                let (op_str, oline, ocol) = self.expect_atom("prim_op")?;
                if SUGAR_PRIM_NAMES.contains(&op_str.as_str()) {
                    let mut ops = Vec::with_capacity(2);
                    for idx in 0..2 {
                        let (_v, src, actual_ty, l, c) = self.parse_operand(region_id, scope)?;
                        if actual_ty != Type::I64 {
                            return Err(ParseError::at(
                                l,
                                c,
                                format!("prim '{op_str}' arg {idx} expects I64, got {actual_ty:?}"),
                            ));
                        }
                        ops.push(src);
                    }
                    self.expect_rparen()?;
                    let (a, b) = (ops[0], ops[1]);
                    let (out_nid, kind, inputs) = match op_str.as_str() {
                        "gt" => (
                            self.alloc_node_id(),
                            NodeKind::PrimOp(PrimOp::Lt),
                            vec![b, a],
                        ),
                        "gt_u" => (
                            self.alloc_node_id(),
                            NodeKind::PrimOp(PrimOp::LtU),
                            vec![b, a],
                        ),
                        "le" => {
                            let lt = self.push_synth_node(
                                region_id,
                                NodeKind::PrimOp(PrimOp::Lt),
                                vec![b, a],
                            );
                            (
                                self.alloc_node_id(),
                                NodeKind::PrimOp(PrimOp::Not),
                                vec![lt],
                            )
                        }
                        "le_u" => {
                            let lt = self.push_synth_node(
                                region_id,
                                NodeKind::PrimOp(PrimOp::LtU),
                                vec![b, a],
                            );
                            (
                                self.alloc_node_id(),
                                NodeKind::PrimOp(PrimOp::Not),
                                vec![lt],
                            )
                        }
                        "ge" => {
                            let lt = self.push_synth_node(
                                region_id,
                                NodeKind::PrimOp(PrimOp::Lt),
                                vec![a, b],
                            );
                            (
                                self.alloc_node_id(),
                                NodeKind::PrimOp(PrimOp::Not),
                                vec![lt],
                            )
                        }
                        "ge_u" => {
                            let lt = self.push_synth_node(
                                region_id,
                                NodeKind::PrimOp(PrimOp::LtU),
                                vec![a, b],
                            );
                            (
                                self.alloc_node_id(),
                                NodeKind::PrimOp(PrimOp::Not),
                                vec![lt],
                            )
                        }
                        "ne" => {
                            let eq = self.push_synth_node(
                                region_id,
                                NodeKind::PrimOp(PrimOp::Eq),
                                vec![a, b],
                            );
                            (
                                self.alloc_node_id(),
                                NodeKind::PrimOp(PrimOp::Not),
                                vec![eq],
                            )
                        }
                        "min" => {
                            let lt = self.push_synth_node(
                                region_id,
                                NodeKind::PrimOp(PrimOp::Lt),
                                vec![a, b],
                            );
                            self.build_select_gamma(lt, a, b, Type::I64)
                        }
                        "max" => {
                            let lt = self.push_synth_node(
                                region_id,
                                NodeKind::PrimOp(PrimOp::Lt),
                                vec![a, b],
                            );
                            self.build_select_gamma(lt, b, a, Type::I64)
                        }
                        _ => unreachable!(),
                    };
                    self.nodes.insert(
                        out_nid,
                        Node {
                            id: out_nid,
                            region: region_id,
                            kind,
                            inputs,
                        },
                    );
                    return Ok(out_nid);
                }
                let op = prim_op_from_name(op_str.as_str()).ok_or_else(|| {
                    ParseError::at(oline, ocol, format!("unknown prim_op '{op_str}'"))
                })?;
                let expected_tys = op.input_types();
                let mut inputs = Vec::with_capacity(expected_tys.len());
                if matches!(op, PrimOp::StrConcat | PrimOp::BytesConcat) {
                    // Variadic sugar: >= 2 operands, left-folded into binary nodes.
                    let elem_ty = expected_tys[0].clone();
                    let mut operands: Vec<SrcPort> = Vec::new();
                    while let Some(tok) = self.peek() {
                        if tok.kind == TokenKind::RParen {
                            break;
                        }
                        let (_v, src, actual_ty, l, c) = self.parse_operand(region_id, scope)?;
                        if actual_ty != elem_ty {
                            return Err(ParseError::at(
                                l,
                                c,
                                format!(
                                    "prim '{op_str}' arg {} expects {elem_ty:?}, got {actual_ty:?}",
                                    operands.len()
                                ),
                            ));
                        }
                        operands.push(src);
                    }
                    if operands.len() < 2 {
                        return Err(ParseError::at(
                            hline,
                            hcol,
                            format!(
                                "prim '{op_str}' arity mismatch: expected at least 2 operands, got {}",
                                operands.len()
                            ),
                        ));
                    }
                    self.expect_rparen()?;
                    let last = operands.pop().expect("at least 2 operands");
                    let mut acc = operands[0];
                    for src in operands.into_iter().skip(1) {
                        let sid = self.alloc_node_id();
                        self.nodes.insert(
                            sid,
                            Node {
                                id: sid,
                                region: region_id,
                                kind: NodeKind::PrimOp(op),
                                inputs: vec![acc, src],
                            },
                        );
                        self.pending_synth.push(sid);
                        acc = SrcPort::NodeOut(sid, 0);
                    }
                    nid = self.alloc_node_id();
                    inputs.push(acc);
                    inputs.push(last);
                    self.nodes.insert(
                        nid,
                        Node {
                            id: nid,
                            region: region_id,
                            kind: NodeKind::PrimOp(op),
                            inputs,
                        },
                    );
                    return Ok(nid);
                }
                for (idx, expected_ty) in expected_tys.iter().enumerate() {
                    let (_v, src, actual_ty, l, c) = self.parse_operand(region_id, scope)?;
                    if actual_ty != *expected_ty {
                        let eq_hint = match (op_str.as_str(), &actual_ty) {
                            ("eq", Type::Str) => {
                                "\n  hint: use (prim str_eq %a %b) for str equality"
                            }
                            ("eq", Type::Bytes) => {
                                "\n  hint: use (prim bytes_eq %a %b) for bytes equality"
                            }
                            ("eq", Type::Bool) => {
                                "\n  hint: for bool equality use (select %a %b (prim not %b))"
                            }
                            _ => "",
                        };
                        let buf_hint = if op_str.starts_with("buf_")
                            && matches!(
                                (expected_ty, &actual_ty),
                                (Type::Buf, Type::Bool) | (Type::Bool, Type::Buf)
                            ) {
                            " (note: buf_new returns (ok, buf), whereas buf_len/buf_get/buf_set/buf_write/buf_read return (buf, ok, ...))"
                        } else {
                            ""
                        };
                        return Err(ParseError::at(
                            l,
                            c,
                            format!("prim '{op_str}' arg {idx} expects {expected_ty:?}, got {actual_ty:?}{buf_hint}{eq_hint}"),
                        ));
                    }
                    inputs.push(src);
                }
                self.expect_rparen()?;
                nid = self.alloc_node_id();
                (NodeKind::PrimOp(op), inputs)
            }
            "bedrock" => {
                let (b_str, bline, bcol) = self.expect_atom("bedrock op")?;
                let id = BedrockId::ALL
                    .iter()
                    .copied()
                    .find(|id| id.name() == b_str.as_str())
                    .ok_or_else(|| {
                        ParseError::at(bline, bcol, format!("unknown bedrock op '{b_str}'"))
                    })?;
                let expected_tys = id.input_types();
                let mut inputs = Vec::with_capacity(expected_tys.len());
                for (idx, expected_ty) in expected_tys.into_iter().enumerate() {
                    let (_v, src, actual_ty, l, c) = self.parse_operand(region_id, scope)?;
                    if actual_ty != expected_ty {
                        return Err(ParseError::at(
                            l,
                            c,
                            format!("{b_str} arg {idx} expects {expected_ty:?}, got {actual_ty:?}"),
                        ));
                    }
                    inputs.push(src);
                }
                self.expect_rparen()?;
                nid = self.alloc_node_id();
                (NodeKind::BedrockCall(id), inputs)
            }
            "seq" => {
                let mut inputs = Vec::new();
                let mut types = Vec::new();
                while let Some(tok) = self.peek() {
                    if tok.kind == TokenKind::RParen {
                        break;
                    }
                    let (_v, src, ty, _l, _c) = self.parse_operand(region_id, scope)?;
                    inputs.push(src);
                    types.push(ty);
                }
                if inputs.is_empty() {
                    return Err(ParseError::at(
                        hline,
                        hcol,
                        "seq needs at least one value".to_string(),
                    ));
                }
                self.expect_rparen()?;
                nid = self.alloc_node_id();
                (NodeKind::Seq { types }, inputs)
            }
            "periph" => {
                let (op_str, oline, ocol) = self.expect_atom("periph op")?;
                let op = PeriphOp::from_name(&op_str).ok_or_else(|| {
                    ParseError::at(oline, ocol, format!("unknown periph op '{op_str}'"))
                })?;
                let (p_str, pline, pcol) = self.expect_atom("periph instance (u16)")?;
                let param = p_str.parse::<u16>().map_err(|_| {
                    ParseError::at(
                        pline,
                        pcol,
                        format!("periph instance must be a u16, got '{p_str}'"),
                    )
                })?;
                let expected_tys = op.input_types(param);
                let mut inputs = Vec::with_capacity(expected_tys.len());
                for (idx, expected_ty) in expected_tys.into_iter().enumerate() {
                    let (_v, src, actual_ty, l, c) = self.parse_operand(region_id, scope)?;
                    if actual_ty != expected_ty {
                        return Err(ParseError::at(
                            l,
                            c,
                            format!("{op_str} {param} arg {idx} expects {expected_ty:?}, got {actual_ty:?}"),
                        ));
                    }
                    inputs.push(src);
                }
                self.expect_rparen()?;
                nid = self.alloc_node_id();
                (NodeKind::PeriphCall { op, param }, inputs)
            }
            "typed" => {
                let (op_str, oline, ocol) = self.expect_atom("typed channel op")?;
                let mut op = ChanTypedOp::from_name(&op_str).ok_or_else(|| {
                    ParseError::at(oline, ocol, format!("unknown typed channel op '{op_str}'"))
                })?;
                let msg_ty = self.parse_type()?;
                // v0.14 event sources: `(typed <op> <T> <arm> [<pin|panel>] args...)`.
                let mut statics = [0u16; 2];
                for (slot, what) in statics
                    .iter_mut()
                    .zip(["arm (u16)", "pin or panel (u16)"])
                    .take(op.static_words())
                {
                    let (w_str, wline, wcol) = self.expect_atom(what)?;
                    *slot = w_str.parse::<u16>().map_err(|_| {
                        ParseError::at(
                            wline,
                            wcol,
                            format!("typed '{op_str}' {what} must be a u16, got '{w_str}'"),
                        )
                    })?;
                }
                op = op.with_static(statics[0], statics[1]);
                let expected_tys = crate::ir::chan_typed_input_types(op, &msg_ty);
                let mut inputs = Vec::with_capacity(expected_tys.len());
                for (idx, expected_ty) in expected_tys.into_iter().enumerate() {
                    let (_v, src, actual_ty, l, c) = self.parse_operand(region_id, scope)?;
                    if actual_ty != expected_ty {
                        return Err(ParseError::at(
                            l,
                            c,
                            format!(
                                "typed '{op_str}' arg {idx} expects {expected_ty:?}, got {actual_ty:?}"
                            ),
                        ));
                    }
                    inputs.push(src);
                }
                self.expect_rparen()?;
                nid = self.alloc_node_id();
                (NodeKind::ChanTyped { op, msg_ty }, inputs)
            }
            "call" => {
                let (target_atom, tline, tcol) =
                    self.expect_atom("subgraph ref (#<hash_or_prefix> or @name)")?;
                let (prefix_ch, spec) = if let Some(rest) = target_atom.strip_prefix('#') {
                    ('#', rest)
                } else if let Some(rest) = target_atom.strip_prefix('@') {
                    ('@', rest)
                } else {
                    return Err(ParseError::at(
                        tline,
                        tcol,
                        format!("call target must start with '#' or '@', found '{target_atom}'"),
                    ));
                };

                let is_canonical = prefix_ch == '#'
                    && spec.len() == 64
                    && spec.chars().all(|c| c.is_ascii_hexdigit())
                    && matches!(self.peek().map(|t| &t.kind), Some(TokenKind::LBracket));

                let (target, effects, arg_types, result_types) = if is_canonical {
                    let target = SubgraphHash::from_hex(spec).map_err(|e| {
                        ParseError::at(
                            tline,
                            tcol,
                            format!("invalid call target '{target_atom}': {e}"),
                        )
                    })?;
                    let effects = self.parse_effects()?;
                    let arg_types = self.parse_type_list()?;
                    self.expect_arrow()?;
                    let result_types = self.parse_type_list()?;
                    (target, effects, arg_types, result_types)
                } else {
                    let resolver = self.call_resolver.ok_or_else(|| {
                        ParseError::at(
                            tline,
                            tcol,
                            format!(
                                "call target '{target_atom}' requires a store resolver (--store <dir>)"
                            ),
                        )
                    })?;
                    let resolved = resolver.resolve_call_target(spec).map_err(|e| {
                        ParseError::at(
                            tline,
                            tcol,
                            format!("failed to resolve call target '{target_atom}': {e}"),
                        )
                    })?;
                    if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::LBracket)) {
                        let effects = self.parse_effects()?;
                        let arg_types = self.parse_type_list()?;
                        self.expect_arrow()?;
                        let result_types = self.parse_type_list()?;
                        (resolved.hash, effects, arg_types, result_types)
                    } else {
                        (
                            resolved.hash,
                            resolved.effects,
                            resolved.arg_types,
                            resolved.result_types,
                        )
                    }
                };

                let mut inputs = Vec::with_capacity(arg_types.len());
                while let Some(tok) = self.peek() {
                    if tok.kind == TokenKind::RParen {
                        break;
                    }
                    let (_v, src, actual_ty, l, c) = self.parse_operand(region_id, scope)?;
                    let idx = inputs.len();
                    let expected_ty = arg_types.get(idx).ok_or_else(|| {
                        ParseError::at(
                            l,
                            c,
                            format!(
                                "call arity mismatch: expected {} argument(s), got at least {}",
                                arg_types.len(),
                                idx + 1
                            ),
                        )
                    })?;
                    if actual_ty != *expected_ty {
                        return Err(ParseError::at(
                            l,
                            c,
                            format!("call arg {idx} expects {expected_ty:?}, got {actual_ty:?}"),
                        ));
                    }
                    inputs.push(src);
                }
                if inputs.len() != arg_types.len() {
                    return Err(ParseError::at(
                        open.line,
                        open.col,
                        format!(
                            "call arity mismatch: expected {} argument(s), got {}",
                            arg_types.len(),
                            inputs.len()
                        ),
                    ));
                }
                self.expect_rparen()?;
                nid = self.alloc_node_id();
                (
                    NodeKind::Call {
                        target,
                        arg_types,
                        result_types,
                        effects,
                    },
                    inputs,
                )
            }
            // v0.9b: `(spawn @name %sched %args...)` (resolved like `call`), or the canonical
            // printed form `(spawn #<64_hex> [effects] (arg types...) %sched %args...)`.
            "spawn" => {
                let (target_atom, tline, tcol) =
                    self.expect_atom("spawn target (#<hash_or_prefix> or @name)")?;
                let (prefix_ch, spec) = if let Some(rest) = target_atom.strip_prefix('#') {
                    ('#', rest)
                } else if let Some(rest) = target_atom.strip_prefix('@') {
                    ('@', rest)
                } else {
                    return Err(ParseError::at(
                        tline,
                        tcol,
                        format!("spawn target must start with '#' or '@', found '{target_atom}'"),
                    ));
                };
                let is_canonical = prefix_ch == '#'
                    && spec.len() == 64
                    && spec.chars().all(|c| c.is_ascii_hexdigit())
                    && matches!(self.peek().map(|t| &t.kind), Some(TokenKind::LBracket));
                let (target, effects, arg_types) = if is_canonical {
                    let target = SubgraphHash::from_hex(spec).map_err(|e| {
                        ParseError::at(
                            tline,
                            tcol,
                            format!("invalid spawn target '{target_atom}': {e}"),
                        )
                    })?;
                    let effects = self.parse_effects()?;
                    let arg_types = self.parse_type_list()?;
                    (target, effects, arg_types)
                } else {
                    let resolver = self.call_resolver.ok_or_else(|| {
                        ParseError::at(
                            tline,
                            tcol,
                            format!(
                                "spawn target '{target_atom}' requires a store resolver (--store <dir>)"
                            ),
                        )
                    })?;
                    let resolved = resolver.resolve_call_target(spec).map_err(|e| {
                        ParseError::at(
                            tline,
                            tcol,
                            format!("failed to resolve spawn target '{target_atom}': {e}"),
                        )
                    })?;
                    // A task may return anything: its results go to the host, which reclaims
                    // the caps among them (v0.9b).
                    if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::LBracket)) {
                        let effects = self.parse_effects()?;
                        let arg_types = self.parse_type_list()?;
                        (resolved.hash, effects, arg_types)
                    } else {
                        (resolved.hash, resolved.effects, resolved.arg_types)
                    }
                };

                let expected = crate::ir::spawn_input_types(&arg_types);
                let mut inputs = Vec::with_capacity(expected.len());
                while let Some(tok) = self.peek() {
                    if tok.kind == TokenKind::RParen {
                        break;
                    }
                    let (_v, src, actual_ty, l, c) = self.parse_operand(region_id, scope)?;
                    let idx = inputs.len();
                    let expected_ty = expected.get(idx).ok_or_else(|| {
                        ParseError::at(
                            l,
                            c,
                            format!(
                                "spawn arity mismatch: expected the sched cap and {} argument(s), got at least {}",
                                arg_types.len(),
                                idx
                            ),
                        )
                    })?;
                    if actual_ty != *expected_ty {
                        let what = if idx == 0 {
                            "spawn's first value (the sched cap)".to_string()
                        } else {
                            format!("spawn arg {}", idx - 1)
                        };
                        return Err(ParseError::at(
                            l,
                            c,
                            format!("{what} expects {expected_ty:?}, got {actual_ty:?}"),
                        ));
                    }
                    inputs.push(src);
                }
                if inputs.len() != expected.len() {
                    return Err(ParseError::at(
                        open.line,
                        open.col,
                        format!(
                            "spawn arity mismatch: expected the sched cap and {} argument(s), got {} value(s)",
                            arg_types.len(),
                            inputs.len()
                        ),
                    ));
                }
                self.expect_rparen()?;
                nid = self.alloc_node_id();
                (
                    NodeKind::Spawn {
                        target,
                        arg_types,
                        effects,
                    },
                    inputs,
                )
            }
            "gamma" => {
                let (_pred_name, pred_src, pred_ty, pline, pcol) =
                    self.parse_operand(region_id, scope)?;
                if pred_ty != Type::Bool {
                    return Err(ParseError::at(
                        pline,
                        pcol,
                        format!("gamma predicate expects Bool, got {pred_ty:?}"),
                    ));
                }
                let cap_binds = self.parse_cap_binds(region_id, scope)?;
                let mut seen_cap_vars = HashSet::new();
                let mut forwarded_types = Vec::with_capacity(cap_binds.len());
                let mut inputs = Vec::with_capacity(1 + cap_binds.len());
                inputs.push(pred_src);
                for (var, ty, src, vline, vcol) in cap_binds {
                    if !seen_cap_vars.insert(var.clone()) {
                        return Err(ParseError::at(
                            vline,
                            vcol,
                            format!("duplicate cap_bind variable '{var}' in gamma"),
                        ));
                    }
                    forwarded_types.push(ty);
                    inputs.push(src);
                }

                nid = self.alloc_node_id();
                self.expect_arrow()?;
                let output_types = self.parse_type_list()?;

                let (b0_label, b0_reg, _, _) =
                    self.parse_branch(nid, &forwarded_types, &output_types)?;
                let (b1_label, b1_reg, b1_line, b1_col) =
                    self.parse_branch(nid, &forwarded_types, &output_types)?;
                self.expect_rparen()?;

                let branches = match (b0_label, b1_label) {
                    (false, true) => [b0_reg, b1_reg],
                    (true, false) => [b1_reg, b0_reg],
                    (false, false) => {
                        return Err(ParseError::at(
                            b1_line,
                            b1_col,
                            "gamma has duplicate 'false' branch (missing 'true' branch)",
                        ));
                    }
                    (true, true) => {
                        return Err(ParseError::at(
                            b1_line,
                            b1_col,
                            "gamma has duplicate 'true' branch (missing 'false' branch)",
                        ));
                    }
                };

                (
                    NodeKind::Gamma {
                        branches,
                        forwarded_types,
                        output_types,
                    },
                    inputs,
                )
            }
            "if" | "cond" => {
                let cond_clause = (head == "cond").then_some(0);
                let (if_nid, kind, inputs) =
                    self.parse_conditional(region_id, scope, cond_clause)?;
                nid = if_nid;
                (kind, inputs)
            }
            "select" => {
                let (_cond_name, cond_src, cond_ty, cline, ccol) =
                    self.parse_operand(region_id, scope)?;
                if cond_ty != Type::Bool {
                    return Err(ParseError::at(
                        cline,
                        ccol,
                        format!("select condition expects Bool, got {cond_ty:?}"),
                    ));
                }
                let (then_name, then_src, then_ty, _tline, _tcol) =
                    self.parse_operand(region_id, scope)?;
                let (else_name, else_src, else_ty, eline, ecol) =
                    self.parse_operand(region_id, scope)?;
                self.expect_rparen()?;

                if then_ty != else_ty {
                    return Err(ParseError::at(
                        eline,
                        ecol,
                        format!(
                            "select branch value types must match: then value '{then_name}' is {}, else value '{else_name}' is {}",
                            format_type(&then_ty),
                            format_type(&else_ty)
                        ),
                    ));
                }
                if then_ty.is_linear() {
                    return Err(ParseError::at(
                        hline,
                        hcol,
                        format!(
                            "select only supports non-linear values (type '{}' is linear; use 'if' so both branches consume it)",
                            format_type(&then_ty)
                        ),
                    ));
                }

                let (sel_nid, kind, inputs) =
                    self.build_select_gamma(cond_src, then_src, else_src, then_ty);
                nid = sel_nid;
                (kind, inputs)
            }
            "theta" => {
                let cap_binds = self.parse_cap_binds(region_id, scope)?;
                let explicit_count = cap_binds.len();
                nid = self.alloc_node_id();
                let body_id = self.alloc_region_id();
                let mut loop_types = Vec::with_capacity(explicit_count);
                let mut inputs = Vec::with_capacity(explicit_count);
                let mut body_bindings = Vec::with_capacity(explicit_count);

                for (var, ty, src, vline, vcol) in cap_binds {
                    loop_types.push(ty.clone());
                    inputs.push(src);
                    body_bindings.push((var, ty, vline, vcol));
                }

                let mut body_expected_results = Vec::with_capacity(1 + loop_types.len());
                body_expected_results.push(Type::Bool);
                body_expected_results.extend_from_slice(&loop_types);

                self.capture_frames
                    .push(CaptureFrame::Theta(ThetaCaptureFrame {
                        outer_scope: scope.clone(),
                        body_id,
                        explicit_state_count: explicit_count,
                        cloned_consts: HashMap::new(),
                        cloned_const_nodes: Vec::new(),
                        captured: Vec::new(),
                        captured_idx: HashMap::new(),
                    }));
                let body_res = self.parse_region_contents(
                    body_id,
                    &body_bindings,
                    Some(&body_expected_results),
                    RegionCtx::ThetaBody {
                        state_count: explicit_count,
                    },
                );
                let CaptureFrame::Theta(frame) = self
                    .capture_frames
                    .pop()
                    .expect("theta capture frame must exist")
                else {
                    unreachable!("expected theta capture frame")
                };
                let (body_nodes, mut body_result_srcs, _) = body_res?;
                self.expect_rparen()?;

                let mut final_nodes = frame.cloned_const_nodes;
                final_nodes.extend(body_nodes);
                for (idx, (cap_name, outer_src, ty)) in frame.captured.into_iter().enumerate() {
                    let arg_port = (explicit_count + idx) as u16;
                    self.debug_var_names
                        .insert_region_arg(body_id, arg_port, &cap_name);
                    if let Some(&loc) = self.source_locs.get(&outer_src) {
                        self.source_locs
                            .insert(SrcPort::RegionArg(body_id, arg_port), loc);
                    }
                    loop_types.push(ty.clone());
                    inputs.push(outer_src);
                    body_expected_results.push(ty);
                    body_result_srcs.push(SrcPort::RegionArg(body_id, arg_port));
                }
                self.theta_explicit_outputs.insert(nid, explicit_count);

                self.regions.insert(
                    body_id,
                    Region {
                        id: body_id,
                        parent: Some(nid),
                        args: loop_types.clone(),
                        results: body_expected_results,
                        nodes: final_nodes,
                        result_srcs: body_result_srcs,
                    },
                );

                (
                    NodeKind::Theta {
                        body: body_id,
                        loop_types,
                    },
                    inputs,
                )
            }
            "inject" => {
                let tline = self.peek().map(|t| t.line).unwrap_or(hline);
                let tcol = self.peek().map(|t| t.col).unwrap_or(hcol);
                let sum_ty = self.parse_type()?;
                let Type::Sum(variants) = sum_ty else {
                    return Err(ParseError::at(
                        tline,
                        tcol,
                        format!("inject expects a (sum ...) type, got {sum_ty:?}"),
                    ));
                };
                let (tag, _, _) = self.parse_sum_tag(variants.len())?;
                let field_tys = &variants[tag as usize];
                let mut inputs = Vec::with_capacity(field_tys.len());
                while let Some(tok) = self.peek() {
                    if tok.kind == TokenKind::RParen {
                        break;
                    }
                    let (_v, src, actual_ty, l, c) = self.parse_operand(region_id, scope)?;
                    let idx = inputs.len();
                    let expected_ty = field_tys.get(idx).ok_or_else(|| {
                        ParseError::at(
                            l,
                            c,
                            format!(
                                "inject variant {tag} arity mismatch: expected {} arg(s), got at least {}",
                                field_tys.len(),
                                idx + 1
                            ),
                        )
                    })?;
                    if &actual_ty != expected_ty {
                        return Err(ParseError::at(
                            l,
                            c,
                            format!(
                                "inject variant {tag} arg {idx} expects {expected_ty:?}, got {actual_ty:?}"
                            ),
                        ));
                    }
                    inputs.push(src);
                }
                if inputs.len() != field_tys.len() {
                    return Err(ParseError::at(
                        open.line,
                        open.col,
                        format!(
                            "inject variant {tag} arity mismatch: expected {} arg(s), got {}",
                            field_tys.len(),
                            inputs.len()
                        ),
                    ));
                }
                self.expect_rparen()?;
                nid = self.alloc_node_id();
                (NodeKind::Inject { variants, tag }, inputs)
            }
            "match" => {
                let (_scrut_name, scrut_src, scrut_ty, sline, scol) =
                    self.parse_operand(region_id, scope)?;
                let Type::Sum(variants) = scrut_ty else {
                    return Err(ParseError::at(
                        sline,
                        scol,
                        format!("match scrutinee expects a (sum ...) type, got {scrut_ty:?}"),
                    ));
                };
                let num_variants = variants.len();
                nid = self.alloc_node_id();
                let is_sugar = matches!(self.peek().map(|t| &t.kind), Some(TokenKind::LParen))
                    && matches!(
                        self.tokens.get(self.pos + 1).map(|t| &t.kind),
                        Some(TokenKind::Atom(s)) if s == "arm"
                    );
                if is_sugar {
                    self.capture_frames.push(CaptureFrame::Auto(IfCaptureFrame {
                        outer_scope: scope.clone(),
                        captured: Vec::new(),
                        captured_idx: HashMap::new(),
                        active_branch: RegionId(0),
                        active_payload_offset: 0,
                    }));
                    type SugarMatchArm = (usize, RegionId, Vec<NodeId>, Vec<SrcPort>);
                    type SugarMatchParsed = (Vec<SugarMatchArm>, Vec<Type>);
                    let sugar_res: Result<SugarMatchParsed, ParseError> = (|| {
                        let mut parsed_arms = Vec::with_capacity(num_variants);
                        let mut seen = vec![false; num_variants];
                        let mut inferred_outputs: Option<Vec<Type>> = None;
                        for _ in 0..num_variants {
                            let arm_open = self.expect_lparen()?;
                            self.expect_keyword("arm")?;
                            let (tag, tline, tcol) = self.parse_sum_tag(num_variants)?;
                            let tag_idx = tag as usize;
                            if seen[tag_idx] {
                                return Err(ParseError::at(
                                    tline,
                                    tcol,
                                    format!("duplicate arm for variant {tag_idx} in match"),
                                ));
                            }
                            seen[tag_idx] = true;
                            let payload_vars = self.parse_var_list()?;
                            let payload_tys = &variants[tag_idx];
                            if payload_vars.len() != payload_tys.len() {
                                return Err(ParseError::at(
                                    arm_open.line,
                                    arm_open.col,
                                    format!(
                                        "match arm {tag_idx} binds {} payload var(s), expected {}",
                                        payload_vars.len(),
                                        payload_tys.len()
                                    ),
                                ));
                            }
                            let payload_bindings: Vec<(String, Type, usize, usize)> = payload_vars
                                .into_iter()
                                .zip(payload_tys.iter())
                                .map(|((v, l, c), ty)| (v, ty.clone(), l, c))
                                .collect();
                            let arm_reg_id = self.alloc_region_id();
                            if let Some(CaptureFrame::Auto(frame)) = self.capture_frames.last_mut()
                            {
                                frame.active_branch = arm_reg_id;
                                frame.active_payload_offset = payload_tys.len();
                            }
                            let (arm_nodes, arm_res_srcs, arm_out_tys) = self
                                .parse_region_contents(
                                    arm_reg_id,
                                    &payload_bindings,
                                    inferred_outputs.as_deref(),
                                    RegionCtx::MatchArm(tag_idx),
                                )?;
                            if inferred_outputs.is_none() {
                                inferred_outputs = Some(arm_out_tys);
                            }
                            self.expect_rparen()?;
                            parsed_arms.push((tag_idx, arm_reg_id, arm_nodes, arm_res_srcs));
                        }
                        self.expect_rparen()?;
                        let output_types = inferred_outputs.ok_or_else(|| {
                            ParseError::at(open.line, open.col, "match requires at least 1 arm")
                        })?;
                        Ok((parsed_arms, output_types))
                    })();
                    let popped = self.capture_frames.pop();
                    let (parsed_arms, output_types) = sugar_res?;
                    let CaptureFrame::Auto(frame) = popped.expect("match capture frame must exist")
                    else {
                        unreachable!("expected auto capture frame")
                    };

                    let mut forwarded_types = Vec::with_capacity(frame.captured.len());
                    let mut captured_meta = Vec::with_capacity(frame.captured.len());
                    let mut inputs = Vec::with_capacity(1 + frame.captured.len());
                    inputs.push(scrut_src);
                    for (cap_name, src, ty) in frame.captured {
                        captured_meta.push((cap_name, src));
                        forwarded_types.push(ty);
                        inputs.push(src);
                    }

                    let mut arm_regs_by_tag: Vec<Option<RegionId>> = vec![None; num_variants];
                    for (tag_idx, arm_reg_id, arm_nodes, arm_res_srcs) in parsed_arms {
                        let base_offset = variants[tag_idx].len();
                        for (idx, (cap_name, src)) in captured_meta.iter().enumerate() {
                            let arg_port = (base_offset + idx) as u16;
                            self.debug_var_names
                                .insert_region_arg(arm_reg_id, arg_port, cap_name);
                            if let Some(&loc) = self.source_locs.get(src) {
                                self.source_locs
                                    .insert(SrcPort::RegionArg(arm_reg_id, arg_port), loc);
                            }
                        }
                        let mut args = variants[tag_idx].clone();
                        args.extend_from_slice(&forwarded_types);
                        self.regions.insert(
                            arm_reg_id,
                            Region {
                                id: arm_reg_id,
                                parent: Some(nid),
                                args,
                                results: output_types.clone(),
                                nodes: arm_nodes,
                                result_srcs: arm_res_srcs,
                            },
                        );
                        arm_regs_by_tag[tag_idx] = Some(arm_reg_id);
                    }
                    let arms: Vec<RegionId> = arm_regs_by_tag
                        .into_iter()
                        .map(|r| r.expect("all variants covered"))
                        .collect();
                    (
                        NodeKind::Match {
                            variants,
                            arms,
                            forwarded_types,
                            output_types,
                        },
                        inputs,
                    )
                } else {
                    let cap_binds = self.parse_cap_binds(region_id, scope)?;
                    let mut seen_cap_vars = HashSet::new();
                    let mut forwarded_types = Vec::with_capacity(cap_binds.len());
                    let mut inputs = Vec::with_capacity(1 + cap_binds.len());
                    inputs.push(scrut_src);
                    for (var, ty, src, vline, vcol) in cap_binds {
                        if !seen_cap_vars.insert(var.clone()) {
                            return Err(ParseError::at(
                                vline,
                                vcol,
                                format!("duplicate cap_bind variable '{var}' in match"),
                            ));
                        }
                        forwarded_types.push(ty);
                        inputs.push(src);
                    }

                    self.expect_arrow()?;
                    let output_types = self.parse_type_list()?;

                    let mut arm_regs_by_tag: Vec<Option<RegionId>> = vec![None; num_variants];
                    for _ in 0..num_variants {
                        let (tag_idx, arm_reg, aline, acol) =
                            self.parse_match_arm(nid, &variants, &forwarded_types, &output_types)?;
                        if arm_regs_by_tag[tag_idx].is_some() {
                            return Err(ParseError::at(
                                aline,
                                acol,
                                format!("duplicate arm for variant {tag_idx} in match"),
                            ));
                        }
                        arm_regs_by_tag[tag_idx] = Some(arm_reg);
                    }
                    self.expect_rparen()?;

                    let arms: Vec<RegionId> = arm_regs_by_tag
                        .into_iter()
                        .map(|r| r.expect("all variants covered"))
                        .collect();
                    (
                        NodeKind::Match {
                            variants,
                            arms,
                            forwarded_types,
                            output_types,
                        },
                        inputs,
                    )
                }
            }
            "par" => {
                nid = self.alloc_node_id();
                let mut branches = Vec::new();
                let mut branch_inputs = Vec::new();
                let mut branch_outputs = Vec::new();
                let mut inputs = Vec::new();
                loop {
                    match self.peek().map(|t| &t.kind) {
                        Some(TokenKind::RParen) => {
                            self.pos += 1;
                            break;
                        }
                        Some(_) => {
                            let (rid, in_tys, out_tys, srcs) =
                                self.parse_par_branch(nid, region_id, scope)?;
                            branches.push(rid);
                            branch_inputs.push(in_tys);
                            branch_outputs.push(out_tys);
                            inputs.extend(srcs);
                        }
                        None => return Err(self.eof_err("'(branch ...)' or ')'")),
                    }
                }
                if branches.is_empty() || branches.len() > MAX_PAR_BRANCHES {
                    return Err(ParseError::at(
                        open.line,
                        open.col,
                        format!(
                            "par requires 1..={MAX_PAR_BRANCHES} branches, got {}",
                            branches.len()
                        ),
                    ));
                }
                (
                    NodeKind::Par {
                        branches,
                        branch_inputs,
                        branch_outputs,
                    },
                    inputs,
                )
            }
            other => {
                return Err(ParseError::at(
                    hline,
                    hcol,
                    format!(
                        "unknown expression operator '{other}' (at {}:{})",
                        open.line, open.col
                    ),
                ));
            }
        };

        self.nodes.insert(
            nid,
            Node {
                id: nid,
                region: region_id,
                kind,
                inputs,
            },
        );
        Ok(nid)
    }

    /// Index of the token that closes the parenthesis opened at `open_pos`.
    fn matching_rparen(&self, open_pos: usize) -> Option<usize> {
        let mut depth = 0usize;
        for (i, tok) in self.tokens.iter().enumerate().skip(open_pos) {
            match tok.kind {
                TokenKind::LParen => depth += 1,
                TokenKind::RParen => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(i);
                    }
                }
                _ => {}
            }
        }
        None
    }

    /// Parses one `par` branch. Two forms:
    /// - sugar: `(branch <stmt>* (results ...))`, no parameters; every outer value the body
    ///   mentions is auto-captured (as `if`/`match` arms do) and becomes one input of this
    ///   branch, in order of first mention;
    /// - explicit (what the printer emits): `(branch ((%v T %src) ...) -> (T ...) <stmt>*
    ///   (results ...))`, a closed region whose arguments are bound to outer sources.
    ///
    /// Returns the branch region, its input and output types, and the outer sources wired to
    /// its inputs.
    fn parse_par_branch(
        &mut self,
        par_nid: NodeId,
        region_id: RegionId,
        scope: &Scope,
    ) -> Result<ParsedParBranch, ParseError> {
        self.expect_lparen()?;
        self.expect_keyword("branch")?;

        let is_explicit = matches!(self.peek().map(|t| &t.kind), Some(TokenKind::LParen))
            && self
                .matching_rparen(self.pos)
                .and_then(|close| self.tokens.get(close + 1))
                .is_some_and(|t| t.kind == TokenKind::Arrow);

        let reg_id = self.alloc_region_id();
        let (in_tys, out_tys, srcs, nodes, result_srcs) = if is_explicit {
            let cap_binds = self.parse_cap_binds(region_id, scope)?;
            let mut seen = HashSet::new();
            let mut in_tys = Vec::with_capacity(cap_binds.len());
            let mut srcs = Vec::with_capacity(cap_binds.len());
            let mut bindings = Vec::with_capacity(cap_binds.len());
            for (var, ty, src, vline, vcol) in cap_binds {
                if !seen.insert(var.clone()) {
                    return Err(ParseError::at(
                        vline,
                        vcol,
                        format!("duplicate binding '{var}' in par branch"),
                    ));
                }
                in_tys.push(ty.clone());
                srcs.push(src);
                bindings.push((var, ty, vline, vcol));
            }
            self.expect_arrow()?;
            let out_tys = self.parse_type_list()?;
            self.capture_frames.push(CaptureFrame::Closed);
            let res =
                self.parse_region_contents(reg_id, &bindings, Some(&out_tys), RegionCtx::ParBranch);
            self.capture_frames.pop();
            let (nodes, result_srcs, _) = res?;
            (in_tys, out_tys, srcs, nodes, result_srcs)
        } else {
            self.capture_frames.push(CaptureFrame::Auto(IfCaptureFrame {
                outer_scope: scope.clone(),
                captured: Vec::new(),
                captured_idx: HashMap::new(),
                active_branch: reg_id,
                active_payload_offset: 0,
            }));
            let res = self.parse_region_contents(reg_id, &[], None, RegionCtx::ParBranch);
            let CaptureFrame::Auto(frame) = self
                .capture_frames
                .pop()
                .expect("par capture frame must exist")
            else {
                unreachable!("expected auto capture frame")
            };
            let (nodes, result_srcs, out_tys) = res?;
            let mut in_tys = Vec::with_capacity(frame.captured.len());
            let mut srcs = Vec::with_capacity(frame.captured.len());
            for (idx, (cap_name, src, ty)) in frame.captured.into_iter().enumerate() {
                self.debug_var_names
                    .insert_region_arg(reg_id, idx as u16, &cap_name);
                if let Some(&loc) = self.source_locs.get(&src) {
                    self.source_locs
                        .insert(SrcPort::RegionArg(reg_id, idx as u16), loc);
                }
                in_tys.push(ty);
                srcs.push(src);
            }
            (in_tys, out_tys, srcs, nodes, result_srcs)
        };
        self.expect_rparen()?;

        self.regions.insert(
            reg_id,
            Region {
                id: reg_id,
                parent: Some(par_nid),
                args: in_tys.clone(),
                results: out_tys.clone(),
                nodes,
                result_srcs,
            },
        );
        Ok((reg_id, in_tys, out_tys, srcs))
    }

    fn parse_branch(
        &mut self,
        gamma_nid: NodeId,
        expected_args: &[Type],
        expected_results: &[Type],
    ) -> Result<(bool, RegionId, usize, usize), ParseError> {
        let open = self.expect_lparen()?;
        self.expect_keyword("branch")?;
        let (label_str, lline, lcol) = self.expect_atom("branch label ('false' or 'true')")?;
        let label = match label_str.as_str() {
            "false" => false,
            "true" => true,
            other => {
                return Err(ParseError::at(
                    lline,
                    lcol,
                    format!("invalid branch label '{other}' (expected 'false' or 'true')"),
                ));
            }
        };

        let bindings = self.parse_bindings()?;
        let branch_arg_types: Vec<Type> = bindings.iter().map(|(_, ty, _, _)| ty.clone()).collect();
        if branch_arg_types != expected_args {
            return Err(ParseError::at(
                open.line,
                open.col,
                format!(
                    "branch '{label_str}' args {branch_arg_types:?} do not match gamma forwarded_types {expected_args:?}"
                ),
            ));
        }

        self.expect_arrow()?;
        let branch_result_types = self.parse_type_list()?;
        if branch_result_types != expected_results {
            return Err(ParseError::at(
                open.line,
                open.col,
                format!(
                    "branch '{label_str}' results {branch_result_types:?} do not match gamma output_types {expected_results:?}"
                ),
            ));
        }

        let reg_id = self.alloc_region_id();
        self.capture_frames.push(CaptureFrame::Closed);
        let reg_res = self.parse_region_contents(
            reg_id,
            &bindings,
            Some(expected_results),
            RegionCtx::GammaBranch(label),
        );
        self.capture_frames.pop();
        let (nodes, result_srcs, _) = reg_res?;
        self.expect_rparen()?;

        self.regions.insert(
            reg_id,
            Region {
                id: reg_id,
                parent: Some(gamma_nid),
                args: branch_arg_types,
                results: branch_result_types,
                nodes,
                result_srcs,
            },
        );

        Ok((label, reg_id, lline, lcol))
    }

    fn parse_match_arm(
        &mut self,
        match_nid: NodeId,
        variants: &[Vec<Type>],
        forwarded_types: &[Type],
        expected_results: &[Type],
    ) -> Result<(usize, RegionId, usize, usize), ParseError> {
        let open = self.expect_lparen()?;
        self.expect_keyword("arm")?;
        let (tag, tline, tcol) = self.parse_sum_tag(variants.len())?;
        let tag_idx = tag as usize;

        let bindings = self.parse_bindings()?;
        let arm_arg_types: Vec<Type> = bindings.iter().map(|(_, ty, _, _)| ty.clone()).collect();
        let mut expected_args = variants[tag_idx].clone();
        expected_args.extend_from_slice(forwarded_types);
        if arm_arg_types != expected_args {
            return Err(ParseError::at(
                open.line,
                open.col,
                format!(
                    "arm {tag_idx} args {arm_arg_types:?} do not match expected {expected_args:?}"
                ),
            ));
        }

        self.expect_arrow()?;
        let arm_result_types = self.parse_type_list()?;
        if arm_result_types != expected_results {
            return Err(ParseError::at(
                open.line,
                open.col,
                format!(
                    "arm {tag_idx} results {arm_result_types:?} do not match match output_types {expected_results:?}"
                ),
            ));
        }

        let reg_id = self.alloc_region_id();
        self.capture_frames.push(CaptureFrame::Closed);
        let reg_res = self.parse_region_contents(
            reg_id,
            &bindings,
            Some(expected_results),
            RegionCtx::MatchArm(tag_idx),
        );
        self.capture_frames.pop();
        let (nodes, result_srcs, _) = reg_res?;
        self.expect_rparen()?;

        self.regions.insert(
            reg_id,
            Region {
                id: reg_id,
                parent: Some(match_nid),
                args: arm_arg_types,
                results: arm_result_types,
                nodes,
                result_srcs,
            },
        );

        Ok((tag_idx, reg_id, tline, tcol))
    }

    fn push_synth_node(
        &mut self,
        region_id: RegionId,
        kind: NodeKind,
        inputs: Vec<SrcPort>,
    ) -> SrcPort {
        let nid = self.alloc_node_id();
        self.nodes.insert(
            nid,
            Node {
                id: nid,
                region: region_id,
                kind,
                inputs,
            },
        );
        self.pending_synth.push(nid);
        SrcPort::NodeOut(nid, 0)
    }

    fn build_select_gamma(
        &mut self,
        cond_src: SrcPort,
        then_src: SrcPort,
        else_src: SrcPort,
        val_ty: Type,
    ) -> (NodeId, NodeKind, Vec<SrcPort>) {
        let nid = self.alloc_node_id();
        let then_reg_id = self.alloc_region_id();
        let else_reg_id = self.alloc_region_id();
        let forwarded_types = vec![val_ty.clone(), val_ty.clone()];
        let inputs = vec![cond_src, then_src, else_src];
        self.regions.insert(
            else_reg_id,
            Region {
                id: else_reg_id,
                parent: Some(nid),
                args: forwarded_types.clone(),
                results: vec![val_ty.clone()],
                nodes: Vec::new(),
                result_srcs: vec![SrcPort::RegionArg(else_reg_id, 1)],
            },
        );
        self.regions.insert(
            then_reg_id,
            Region {
                id: then_reg_id,
                parent: Some(nid),
                args: forwarded_types.clone(),
                results: vec![val_ty.clone()],
                nodes: Vec::new(),
                result_srcs: vec![SrcPort::RegionArg(then_reg_id, 0)],
            },
        );
        (
            nid,
            NodeKind::Gamma {
                branches: [else_reg_id, then_reg_id],
                forwarded_types,
                output_types: vec![val_ty],
            },
            inputs,
        )
    }

    fn parse_bare_lit_const_node(&mut self, region_id: RegionId) -> Result<NodeId, ParseError> {
        let tok = self.peek().cloned().ok_or_else(|| {
            self.eof_err("expression (...) or literal (i64, true/false, \"str\", #x\"hex\")")
        })?;
        let (line, col) = (tok.line, tok.col);
        let lit = match tok.kind {
            TokenKind::Atom(ref s) if s == "true" => Lit::Bool(true),
            TokenKind::Atom(ref s) if s == "false" => Lit::Bool(false),
            TokenKind::Atom(ref s) if self.defines.contains_key(s) => self.defines[s].clone(),
            TokenKind::Atom(ref s) => match s.parse::<i64>() {
                Ok(v) => Lit::I64(v),
                Err(_) => {
                    return Err(ParseError::at(
                        line,
                        col,
                        format!(
                            "invalid binding value '{s}': expected expression (...) or literal (i64, true/false, \"str\", #x\"hex\")"
                        ),
                    ));
                }
            },
            TokenKind::Str(s) => Lit::Str(s),
            TokenKind::HexBytes(b) => Lit::Bytes(b),
            other => {
                return Err(ParseError::at(
                    line,
                    col,
                    format!(
                        "expected expression (...) or literal (i64, true/false, \"str\", #x\"hex\"), found {other:?}"
                    ),
                ));
            }
        };
        self.pos += 1;
        let nid = self.alloc_node_id();
        self.nodes.insert(
            nid,
            Node {
                id: nid,
                region: region_id,
                kind: NodeKind::Const(lit),
                inputs: Vec::new(),
            },
        );
        Ok(nid)
    }
}

/// Surface-only binary `i64` primop sugar desugared in the parser to canonical `PrimOp` /
/// `Gamma` nodes (zero IR, hash, or backend changes).
pub const SUGAR_PRIM_NAMES: &[&str] =
    &["gt", "le", "ge", "gt_u", "le_u", "ge_u", "ne", "min", "max"];

fn prim_op_from_name(name: &str) -> Option<PrimOp> {
    Some(match name {
        "add" => PrimOp::Add,
        "sub" => PrimOp::Sub,
        "mul" => PrimOp::Mul,
        "bitand" => PrimOp::BitAnd,
        "eq" => PrimOp::Eq,
        "lt" => PrimOp::Lt,
        "str_eq" => PrimOp::StrEq,
        "str_concat" => PrimOp::StrConcat,
        "i64_to_str" => PrimOp::I64ToStr,
        "not" => PrimOp::Not,
        "and" => PrimOp::And,
        "or" => PrimOp::Or,
        "bytes_len" => PrimOp::BytesLen,
        "bytes_eq" => PrimOp::BytesEq,
        "bytes_concat" => PrimOp::BytesConcat,
        "bytes_at" => PrimOp::BytesAt,
        "bytes_slice" => PrimOp::BytesSlice,
        "bytes_of_u8" => PrimOp::BytesOfU8,
        "str_as_bytes" => PrimOp::StrAsBytes,
        "str_from_bytes" => PrimOp::StrFromBytes,
        "bitor" => PrimOp::BitOr,
        "bitxor" => PrimOp::BitXor,
        "bitnot" => PrimOp::BitNot,
        "shl" => PrimOp::Shl,
        "shr_u" => PrimOp::ShrU,
        "shr_s" => PrimOp::ShrS,
        "buf_new" => PrimOp::BufNew,
        "buf_of_bytes" => PrimOp::BufOfBytes,
        "buf_len" => PrimOp::BufLen,
        "buf_get" => PrimOp::BufGet,
        "buf_set" => PrimOp::BufSet,
        "buf_write" => PrimOp::BufWrite,
        "buf_read" => PrimOp::BufRead,
        "buf_freeze" => PrimOp::BufFreeze,
        "div_s" => PrimOp::DivS,
        "rem_s" => PrimOp::RemS,
        "div_u" => PrimOp::DivU,
        "rem_u" => PrimOp::RemU,
        "lt_u" => PrimOp::LtU,
        "rotl" => PrimOp::Rotl,
        "rotr" => PrimOp::Rotr,
        "clz" => PrimOp::Clz,
        "ctz" => PrimOp::Ctz,
        "popcnt" => PrimOp::Popcnt,
        "bytes_find" => PrimOp::BytesFind,
        "bytes_find_any" => PrimOp::BytesFindAny,
        "bytes_u16_le" => PrimOp::BytesU16Le,
        "bytes_u32_le" => PrimOp::BytesU32Le,
        "bytes_u64_le" => PrimOp::BytesU64Le,
        "bytes_of_u16_le" => PrimOp::BytesOfU16Le,
        "bytes_of_u32_le" => PrimOp::BytesOfU32Le,
        "bytes_of_u64_le" => PrimOp::BytesOfU64Le,
        "buf_set_u16_le" => PrimOp::BufSetU16Le,
        "buf_set_u32_le" => PrimOp::BufSetU32Le,
        "buf_set_u64_le" => PrimOp::BufSetU64Le,
        _ => return None,
    })
}

/// Words a `define` may not take: keywords, types, effect flags and operator names.
fn is_reserved_word(name: &str) -> bool {
    const WORDS: &[&str] = &[
        "program",
        "define",
        "results",
        "next",
        "if",
        "then",
        "else",
        "cond",
        "gamma",
        "branch",
        "theta",
        "match",
        "arm",
        "par",
        "spawn",
        "call",
        "prim",
        "const",
        "bedrock",
        "periph",
        "typed",
        "seq",
        "inject",
        "select",
        "hole",
        "true",
        "false",
        "ok",
        "err",
        "i64",
        "bool",
        "str",
        "bytes",
        "buf",
        "cap",
        "sum",
        "tx_t",
        "rx_t",
        "io",
        "kv",
        "secret",
        "clock",
        "http",
        "fs",
        "net",
        "crypto",
        "hw",
        "raw",
        "sched",
        "proc",
        "env",
        "ui",
        "clipboard",
        "trust",
    ];
    WORDS.contains(&name)
        || SUGAR_PRIM_NAMES.contains(&name)
        || prim_op_from_name(name).is_some()
        || BedrockId::ALL.iter().any(|id| id.name() == name)
}

fn is_valid_var(s: &str) -> bool {
    s.starts_with('%') && s.len() > 1
}

fn is_valid_hole_id(s: &str) -> bool {
    s.starts_with('?') && s.len() > 1
}

pub fn parse_program_with_debug_info(
    input: &str,
    resolver: Option<&dyn CallTargetResolver>,
) -> Result<(Program, DebugVarNames, SourceLocs), ParseError> {
    let tokens = tokenize(input)?;
    let mut parser = Parser::new(tokens, resolver);
    let prog = parser.parse_program()?;
    let debug_names = std::mem::take(&mut parser.debug_var_names);
    let source_locs = std::mem::take(&mut parser.source_locs);
    Ok((prog, debug_names, source_locs))
}

pub fn parse_program_with_debug_names(
    input: &str,
    resolver: Option<&dyn CallTargetResolver>,
) -> Result<(Program, DebugVarNames), ParseError> {
    let (prog, debug_names, _) = parse_program_with_debug_info(input, resolver)?;
    Ok((prog, debug_names))
}

pub fn parse_program_with_resolver(
    input: &str,
    resolver: Option<&dyn CallTargetResolver>,
) -> Result<Program, ParseError> {
    let (prog, _) = parse_program_with_debug_names(input, resolver)?;
    Ok(prog)
}

/// Parses an S-expression string into a `Program` per SPEC §8 EBNF.
pub fn parse_program(input: &str) -> Result<Program, ParseError> {
    parse_program_with_resolver(input, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::{canonicalize_and_hash, CommittedProgram};
    use crate::interp::{exec, HostArg, HostResult, RecordingHost};

    const HELLO_LOOP_SEXPR: &str = r#"(program [io] ((%0 i64) (%1 (cap stdout))) -> ((cap stdout))
  (%zero (const i64 0))
  (%has_iters (prim lt %zero %0))
  (%out
    (gamma %has_iters ((%g_n i64 %0) (%g_out (cap stdout) %1)) -> ((cap stdout))
      (branch false ((%f0 i64) (%f1 (cap stdout))) -> ((cap stdout))
        (results %f1))
      (branch true ((%t_n i64) (%t_out (cap stdout))) -> ((cap stdout))
        (%t_zero (const i64 0))
        ((%f_n %f_i %f_end)
          (theta ((%l_n i64 %t_n) (%l_i i64 %t_zero) (%l_out (cap stdout) %t_out))
            (%k1 (const i64 1))
            (%k0 (const i64 0))
            (%lsb (prim bitand %l_i %k1))
            (%is_even (prim eq %lsb %k0))
            (%b_res
              (gamma %is_even ((%b_in (cap stdout) %l_out)) -> ((cap stdout))
                (branch false ((%w_in (cap stdout))) -> ((cap stdout))
                  (%sw (const str "world"))
                  (%w_out (bedrock stdout_write %w_in %sw))
                  (results %w_out))
                (branch true ((%h_in (cap stdout))) -> ((cap stdout))
                  (%sh (const str "hello"))
                  (%h_out (bedrock stdout_write %h_in %sh))
                  (results %h_out))))
            (%next_i (prim add %l_i %k1))
            (%cont (prim lt %next_i %l_n))
            (results %cont %l_n %next_i %b_res)))
        (results %f_end))))
  (results %out))"#;

    #[test]
    fn parse_and_exec_spec_hello_loop() {
        let prog = parse_program(HELLO_LOOP_SEXPR).expect("hello_loop should parse");
        let printed = print_program(&prog);
        let reparsed = parse_program(&printed).expect("printed hello_loop should reparse");
        assert_eq!(prog, reparsed);

        let committed = CommittedProgram {
            derived_effects: prog.declared_effects,
            program: prog,
            canonical_bytes: Vec::new(),
            hash: [0u8; 32],
        };

        let mut host = RecordingHost::default();
        let r0 = exec(
            &committed,
            vec![HostArg::I64(0), HostArg::Cap(ResourceId::Stdout)],
            &mut host,
            100,
        )
        .unwrap();
        assert_eq!(r0, vec![HostResult::Cap(ResourceId::Stdout)]);
        assert!(host.lines.is_empty());

        let r_neg = exec(
            &committed,
            vec![HostArg::I64(-2), HostArg::Cap(ResourceId::Stdout)],
            &mut host,
            100,
        )
        .unwrap();
        assert_eq!(r_neg, vec![HostResult::Cap(ResourceId::Stdout)]);
        assert!(host.lines.is_empty());

        let r3 = exec(
            &committed,
            vec![HostArg::I64(3), HostArg::Cap(ResourceId::Stdout)],
            &mut host,
            100,
        )
        .unwrap();
        assert_eq!(r3, vec![HostResult::Cap(ResourceId::Stdout)]);
        assert_eq!(host.lines, vec!["hello", "world", "hello"]);
    }

    #[test]
    fn mid_edit_holes_round_trip() {
        let src = r#"
        ; Mid-edit program with holes
        (program [io] ((%w_in (cap stdout))) -> ((cap stdout))
          (?h0 (hole (cap stdout)))
          (?h1 (hole str))
          (%w_out (bedrock stdout_write ?h0 ?h1))
          (results %w_out))
        "#;
        let prog = parse_program(src).expect("mid-edit hole program should parse");
        assert_eq!(prog.nodes.len(), 3);
        let printed = print_program(&prog);
        assert!(printed.contains("(?h0 (hole (cap stdout)))"));
        assert!(printed.contains("(?h1 (hole str))"));
        let reparsed = parse_program(&printed).expect("printed hole program should reparse");
        assert_eq!(prog, reparsed);
    }

    #[test]
    fn print_handles_unsorted_nodes() {
        let mut prog = parse_program(
            r#"(program [] ((%a i64)) -> (i64)
              (%c (const i64 10))
              (%sum (prim add %a %c))
              (results %sum))"#,
        )
        .unwrap();

        // Reverse region.nodes order to simulate unsorted node insertion
        let r0 = prog.body;
        prog.regions.get_mut(&r0).unwrap().nodes.reverse();

        let printed = print_program(&prog);
        let reparsed = parse_program(&printed).expect("topologically sorted print should parse");
        assert_eq!(reparsed.nodes.len(), 2);
        assert_eq!(reparsed.regions[&RegionId(0)].results, vec![Type::I64]);
    }

    #[test]
    fn string_escaping_and_signed_ints_round_trip() {
        let src = r#"(program [] () -> (str i64 i64)
  (%s (const str "line1\nline2\t\"quoted\"\\slash\r"))
  (%min (const i64 -9223372036854775808))
  (%neg (const i64 -42))
  (results %s %min %neg))"#;

        let prog = parse_program(src).unwrap();
        let printed = print_program(&prog);
        let reparsed = parse_program(&printed).unwrap();
        assert_eq!(prog, reparsed);

        let committed = CommittedProgram {
            derived_effects: prog.declared_effects,
            program: prog,
            canonical_bytes: Vec::new(),
            hash: [0u8; 32],
        };
        let mut host = RecordingHost::default();
        let res = exec(&committed, vec![], &mut host, 10).unwrap();
        assert_eq!(
            res,
            vec![
                HostResult::Str("line1\nline2\t\"quoted\"\\slash\r".to_string()),
                HostResult::I64(i64::MIN),
                HostResult::I64(-42),
            ]
        );
    }

    #[test]
    fn branch_order_by_label_and_errors() {
        // Swapped branch order (true before false) maps true->1, false->0
        let swapped = r#"(program [] ((%b bool) (%x i64)) -> (i64)
  (%r (gamma %b ((%gx i64 %x)) -> (i64)
    (branch true ((%tx i64)) -> (i64)
      (%one (const i64 1))
      (%res (prim add %tx %one))
      (results %res))
    (branch false ((%fx i64)) -> (i64)
      (results %fx))))
  (results %r))"#;
        let prog = parse_program(swapped).unwrap();
        let committed = CommittedProgram {
            derived_effects: prog.declared_effects,
            program: prog,
            canonical_bytes: Vec::new(),
            hash: [0u8; 32],
        };
        let mut host = RecordingHost::default();
        assert_eq!(
            exec(
                &committed,
                vec![HostArg::Bool(true), HostArg::I64(10)],
                &mut host,
                10
            )
            .unwrap(),
            vec![HostResult::I64(11)]
        );
        assert_eq!(
            exec(
                &committed,
                vec![HostArg::Bool(false), HostArg::I64(10)],
                &mut host,
                10
            )
            .unwrap(),
            vec![HostResult::I64(10)]
        );

        // Duplicate branch label -> ParseError
        let dup_branch = r#"(program [] ((%b bool) (%x i64)) -> (i64)
  (%r (gamma %b ((%gx i64 %x)) -> (i64)
    (branch false ((%fx i64)) -> (i64) (results %fx))
    (branch false ((%fx2 i64)) -> (i64) (results %fx2))))
  (results %r))"#;
        assert!(parse_program(dup_branch).is_err());

        // Type mismatch -> ParseError
        let bad_type = r#"(program [] ((%b bool)) -> (i64) (results %b))"#;
        assert!(parse_program(bad_type).is_err());

        // Unbound var -> ParseError
        let unbound = r#"(program [] () -> (i64) (results %missing))"#;
        assert!(parse_program(unbound).is_err());
    }

    #[test]
    fn kv_bedrock_and_io_kv_effects_round_trip() {
        let src = r#"(program [io kv] ((%out (cap stdout)) (%kv (cap kv)) (%val i64)) -> ((cap stdout) (cap kv) i64)
  (%msg (const str "updating"))
  (%out2 (bedrock stdout_write %out %msg))
  (%key (const str "count"))
  (%kv2 (bedrock kv_put %kv %key %val))
  ((%kv3 %loaded) (bedrock kv_get %kv2 %key))
  (results %out2 %kv3 %loaded))"#;

        let prog = parse_program(src).expect("kv + io program should parse");
        assert_eq!(prog.declared_effects, EffectMask::IO.union(EffectMask::KV));
        let printed = print_program(&prog);
        assert!(printed.starts_with("(program [io kv] "));
        assert!(printed.contains("(cap kv)"));
        assert!(printed.contains("(bedrock kv_put "));
        assert!(printed.contains("(bedrock kv_get "));
        let reparsed = parse_program(&printed).expect("printed kv + io program should reparse");
        assert_eq!(prog, reparsed);

        let committed = CommittedProgram {
            derived_effects: prog.declared_effects,
            program: prog,
            canonical_bytes: Vec::new(),
            hash: [0u8; 32],
        };
        let mut host = RecordingHost::default();
        let res = exec(
            &committed,
            vec![
                HostArg::Cap(ResourceId::Stdout),
                HostArg::Cap(ResourceId::Kv),
                HostArg::I64(123),
            ],
            &mut host,
            20,
        )
        .unwrap();
        assert_eq!(
            res,
            vec![
                HostResult::Cap(ResourceId::Stdout),
                HostResult::Cap(ResourceId::Kv),
                HostResult::I64(123),
            ]
        );
        assert_eq!(host.lines, vec!["updating"]);
        assert_eq!(host.kv.get("count"), Some(&123));
    }

    #[test]
    fn call_node_round_trip_and_errors() {
        let hash_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let zero_hex = "0000000000000000000000000000000000000000000000000000000000000000";

        let src = format!(
            r#"(program [io kv] ((%kv (cap kv)) (%x i64)) -> ((cap kv) i64)
  (() (call #{zero_hex} [] () -> ()))
  (%single (call #{hash_hex} [io] (i64) -> (i64) %x))
  ((%kv2 %res) (call #{hash_hex} [kv] ((cap kv) i64) -> ((cap kv) i64) %kv %single))
  (results %kv2 %res))"#
        );

        let prog = parse_program(&src).expect("call program should parse");
        let printed = print_program(&prog);
        assert!(printed.contains(&format!("(() (call #{zero_hex} [] () -> ()))")));
        assert!(printed.contains(&format!("(call #{hash_hex} [io] (i64) -> (i64) %r0_a1)")));
        assert!(printed.contains(&format!(
            "(call #{hash_hex} [kv] ((cap kv) i64) -> ((cap kv) i64) %r0_a0 %n1)"
        )));

        let reparsed = parse_program(&printed).expect("printed call program should reparse");
        assert_eq!(prog, reparsed);

        // Bad arity (too few / too many)
        let too_few = format!(
            r#"(program [] ((%x i64)) -> (i64)
  (%r (call #{hash_hex} [] (i64 i64) -> (i64) %x))
  (results %r))"#
        );
        assert!(parse_program(&too_few).is_err());

        let too_many = format!(
            r#"(program [] ((%x i64)) -> (i64)
  (%r (call #{hash_hex} [] (i64) -> (i64) %x %x))
  (results %r))"#
        );
        assert!(parse_program(&too_many).is_err());

        // Type mismatch on call arg
        let bad_arg_ty = format!(
            r#"(program [] ((%b bool)) -> (i64)
  (%r (call #{hash_hex} [] (i64) -> (i64) %b))
  (results %r))"#
        );
        assert!(parse_program(&bad_arg_ty).is_err());

        // Bad target hash (missing '#' or wrong hex len)
        let missing_hash = format!(
            r#"(program [] ((%x i64)) -> (i64)
  (%r (call {hash_hex} [] (i64) -> (i64) %x))
  (results %r))"#
        );
        assert!(parse_program(&missing_hash).is_err());

        let short_hash = r#"(program [] ((%x i64)) -> (i64)
  (%r (call #abcd [] (i64) -> (i64) %x))
  (results %r))"#;
        assert!(parse_program(short_hash).is_err());
    }

    #[test]
    fn inline_literals_and_pure_exprs_desugar_but_effectful_nesting_is_refused() {
        let ok = r#"(program [] ((%x i64)) -> (i64)
  (%r (prim add %x (const i64 1)))
  (results %r))"#;
        assert!(parse_program(ok).is_ok());
        let ok = r#"(program [] ((%x i64)) -> (i64)
  (%r (prim add %x 1))
  (results %r))"#;
        assert!(parse_program(ok).is_ok());

        let bad_literal = r#"(program [] ((%x i64)) -> (i64)
  (%r (prim add %x 1.5))
  (results %r))"#;
        let err = parse_program(bad_literal).unwrap_err().to_string();
        assert!(err.contains("inline literal"), "{err}");

        let nested_bedrock = r#"(program [io] ((%o (cap stdout))) -> ((cap stdout))
  (%r (prim str_eq "a" (bedrock stdout_write %o "a")))
  (results %o))"#;
        let err = parse_program(nested_bedrock).unwrap_err().to_string();
        assert!(
            err.contains("cannot be nested in a value position"),
            "{err}"
        );
    }

    #[test]
    fn if_missing_results_names_region_and_rule() {
        let missing_then = r#"(program [] ((%f bool) (%a i64) (%b i64)) -> (i64)
  (%r
    (if %f
      (then (%c (prim add %a %b)))
      (else (results %b))))
  (results %r))"#;
        let err = parse_program(missing_then).unwrap_err().to_string();
        assert!(err.contains("if then branch"), "{err}");
        assert!(err.contains("(results ...)"), "{err}");

        let missing_else = r#"(program [] ((%f bool) (%a i64) (%b i64)) -> (i64)
  (%r
    (if %f
      (then (results %a))
      (else (%c (prim add %a %b)))))
  (results %r))"#;
        let err = parse_program(missing_else).unwrap_err().to_string();
        assert!(err.contains("if else branch"), "{err}");
        assert!(err.contains("(results ...)"), "{err}");
    }

    #[test]
    fn theta_result_0_and_lhs_errors_mention_continue_bool() {
        // Forgot %cont in (results %lx) when %lx is i64 -> slot 0 type mismatch.
        let missing_cont_type = r#"(program [] ((%n i64)) -> (i64)
  (%out
    (theta ((%lx i64 %n))
      (results %lx)))
  (results %out))"#;
        let err = parse_program(missing_cont_type).unwrap_err().to_string();
        assert!(err.contains("continue-loop bool"), "{err}");

        // Fewer results than 1 + loop_types.len() -> arity mismatch naming continue-loop bool.
        let missing_cont_arity = r#"(program [] ((%n i64)) -> (i64)
  (%out
    (theta ((%lx i64 %n))
      (results)))
  (results %out))"#;
        let err = parse_program(missing_cont_arity).unwrap_err().to_string();
        assert!(err.contains("continue-loop bool"), "{err}");

        // Binding N + 1 LHS outputs on theta notes that %cont is not returned by theta.
        let extra_lhs = r#"(program [] ((%n i64)) -> (i64)
  ((%cont %out)
    (theta ((%lx i64 %n))
      (%stop (const bool false))
      (results %stop %lx)))
  (results %out))"#;
        let err = parse_program(extra_lhs).unwrap_err().to_string();
        assert!(err.contains("not the continue-loop bool"), "{err}");
    }

    #[test]
    fn select_sugar_runs_and_rejects_linear() {
        let src = r#"(program [] ((%c bool) (%a i64) (%b i64)) -> (i64)
  (%r (select %c %a %b))
  (results %r))"#;
        let prog = parse_program(src).expect("select program parses");
        let committed = canonicalize_and_hash(&prog).expect("select commits");

        let mut host = RecordingHost::default();
        let res_t = exec(
            &committed,
            vec![HostArg::Bool(true), HostArg::I64(10), HostArg::I64(20)],
            &mut host,
            100,
        )
        .unwrap();
        assert_eq!(res_t, vec![HostResult::I64(10)]);

        let res_f = exec(
            &committed,
            vec![HostArg::Bool(false), HostArg::I64(10), HostArg::I64(20)],
            &mut host,
            100,
        )
        .unwrap();
        assert_eq!(res_f, vec![HostResult::I64(20)]);

        let lin = r#"(program [] ((%c bool) (%b1 buf) (%b2 buf)) -> (buf)
  (%r (select %c %b1 %b2))
  (results %r))"#;
        let err = parse_program(lin).unwrap_err().to_string();
        assert!(
            err.contains("select only supports non-linear values"),
            "{err}"
        );
    }

    #[test]
    fn theta_auto_captures_consts_and_non_linear_values() {
        // Outer consts (%zero, %one) are cloned into theta (zero extra state slots);
        // outer non-linear values (%table bytes, %n i64) are auto-threaded read-only,
        // including through a nested `if` inside `theta`.
        let src = r#"(program [] ((%table bytes) (%n i64)) -> (i64)
  (%zero (const i64 0))
  (%one (const i64 1))
  ((%out_i %out_acc)
    (theta ((%i i64 %zero) (%acc i64 %zero))
      ((%in_range %val) (prim bytes_at %table %i))
      (%step
        (if %in_range
          (then (results %val))
          (else (results %zero))))
      (%next_acc (prim add %acc %step))
      (%next_i (prim add %i %one))
      (%cont (prim lt %next_i %n))
      (results %cont %next_i %next_acc)))
  (results %out_acc))"#;
        let prog = parse_program(src).expect("theta with outer captures parses");
        let committed = canonicalize_and_hash(&prog).expect("theta captures commit");

        let args = vec![HostArg::Bytes(vec![3, 5, 7, 99]), HostArg::I64(3)];
        let mut h_interp = RecordingHost::default();
        let interp_res = exec(&committed, args.clone(), &mut h_interp, 500).unwrap();
        assert_eq!(interp_res, vec![HostResult::I64(15)]);

        let image = crate::bytecode::compile_to_bytecode(&committed);
        let mut h_vm = RecordingHost::default();
        let vm_res =
            crate::bytecode::vm_exec(&image, args, &mut h_vm, &crate::interp::EmptyResolver, 500)
                .unwrap();
        assert_eq!(vm_res, vec![HostResult::I64(15)]);

        // Also verify `theta` nested inside `if` capturing outer const and outer i64.
        let nested_src = r#"(program [] ((%flag bool) (%lim i64) (%inc i64)) -> (i64)
  (%zero (const i64 0))
  (%one (const i64 1))
  (%res
    (if %flag
      (then
        ((%fi %fsum)
          (theta ((%i i64 %zero) (%sum i64 %zero))
            (%nsum (prim add %sum %inc))
            (%ni (prim add %i %one))
            (%cont (prim lt %ni %lim))
            (results %cont %ni %nsum)))
        (results %fsum))
      (else
        (results %zero))))
  (results %res))"#;
        let nested_prog = parse_program(nested_src).expect("theta inside if parses");
        let nested_committed = canonicalize_and_hash(&nested_prog).expect("nested commits");
        let mut h = RecordingHost::default();
        let out = exec(
            &nested_committed,
            vec![HostArg::Bool(true), HostArg::I64(4), HostArg::I64(10)],
            &mut h,
            500,
        )
        .unwrap();
        assert_eq!(out, vec![HostResult::I64(40)]);
    }

    #[test]
    fn theta_refuses_linear_auto_capture_and_buf_prim_gives_order_hint() {
        let linear_src = r#"(program [] ((%b buf)) -> (buf)
  (%r
    (theta ()
      ((%b2 %len) (prim buf_len %b))
      (%done (const bool false))
      (results %done)))
  (results %b))"#;
        let err = parse_program(linear_src).unwrap_err().to_string();
        assert!(err.contains("cannot auto-capture linear value"), "{err}");

        let unbound_src = r#"(program [] ((%n i64)) -> (i64)
  (%out
    (theta ((%lx i64 %n))
      (%y (prim add %lx %nope))
      (%done (const bool false))
      (results %done %y)))
  (results %out))"#;
        let err = parse_program(unbound_src).unwrap_err().to_string();
        assert!(err.contains("unbound value '%nope'"), "{err}");
        assert!(err.contains("theta body"), "{err}");

        let swapped_buf = r#"(program [] () -> (bytes)
  (%z (const i64 0))
  ((%b %ok) (prim buf_new %z %z))
  (%res (prim buf_freeze %b))
  (results %res))"#;
        let err = parse_program(swapped_buf).unwrap_err().to_string();
        assert!(err.contains("buf_new returns (ok, buf)"), "{err}");
    }

    #[test]
    fn print_program_annotated_tracks_spans_human_vars_and_call_names() {
        let callee_hash = SubgraphHash([0xAB; 32]);
        struct TestResolver(SubgraphHash);
        impl CallTargetResolver for TestResolver {
            fn resolve_call_target(&self, spec: &str) -> Result<ResolvedCallTarget, String> {
                if spec == "double_it" {
                    Ok(ResolvedCallTarget {
                        hash: self.0,
                        effects: EffectMask::PURE,
                        arg_types: vec![Type::I64],
                        result_types: vec![Type::I64],
                    })
                } else {
                    Err(format!("unknown {spec}"))
                }
            }
        }
        let resolver = TestResolver(callee_hash);
        let src = r#"(program [] ((%flag bool) (%input i64)) -> (i64)
  (%zero (const i64 0))
  (%branch_res
    (if %flag
      (then
        (%doubled (call @double_it %input))
        (results %doubled))
      (else
        (results %zero))))
  (results %branch_res))"#;

        let (prog, raw_names) = parse_program_with_debug_names(src, Some(&resolver)).unwrap();
        let mut known = BTreeMap::new();
        known.insert(callee_hash, "math/double_it".to_string());

        let printed = print_program_annotated(&prog, &known, Some(&raw_names));
        assert!(printed.text.contains("(%flag bool)"), "{}", printed.text);
        assert!(printed.text.contains("(%input i64)"), "{}", printed.text);
        assert!(
            printed.text.contains("(call @math/double_it"),
            "{}",
            printed.text
        );
        assert!(printed.text.contains("%doubled"), "{}", printed.text);

        // Every recorded node & region span must slice cleanly back to valid matching parens.
        for (&nid, span) in &printed.node_spans {
            let slice = &printed.text[span.start_byte..span.end_byte];
            assert!(
                slice.starts_with('(') && slice.ends_with(')'),
                "bad node {nid} span slice: {slice:?}"
            );
        }
        for (&rid, span) in &printed.region_spans {
            let slice = &printed.text[span.start_byte..span.end_byte];
            assert!(
                slice.starts_with('(') && slice.ends_with(')'),
                "bad region {rid} span slice: {slice:?}"
            );
        }

        // Annotated S-expr must re-parse back to the exact same canonical BLAKE3 digest.
        struct ReparseResolver(SubgraphHash);
        impl CallTargetResolver for ReparseResolver {
            fn resolve_call_target(&self, spec: &str) -> Result<ResolvedCallTarget, String> {
                if spec == "math/double_it" || spec == "double_it" {
                    Ok(ResolvedCallTarget {
                        hash: self.0,
                        effects: EffectMask::PURE,
                        arg_types: vec![Type::I64],
                        result_types: vec![Type::I64],
                    })
                } else {
                    Err(format!("unknown {spec}"))
                }
            }
        }
        let re_res = ReparseResolver(callee_hash);
        let reparsed = parse_program_with_resolver(&printed.text, Some(&re_res)).unwrap();
        assert_eq!(
            canonicalize_and_hash(&prog).unwrap().hash,
            canonicalize_and_hash(&reparsed).unwrap().hash
        );
    }

    #[test]
    fn malformed_if_inside_theta_returns_parse_error_without_panic() {
        let src = r#"(program [] ((%flag bool) (%x i64)) -> (i64)
  ((%out)
    (theta ((%s i64 %x))
      (%v (if %flag (results %s)))
      (%f (const bool false))
      (results %f %v)))
  (results %out))"#;
        let err = parse_program(src).unwrap_err().to_string();
        assert!(err.contains("expected 'then'"), "unexpected error: {err}");
    }
    #[test]
    fn perf03_unbound_value_hints() {
        let src = r#"(program [] ((%a i64) (%b i64)) -> (i64)
  (%x (prim add %a %nope))
  (results %x))"#;
        let err = parse_program(src).unwrap_err().to_string();
        assert!(err.contains("unbound value '%nope'"), "{err}");
        assert!(err.contains("hint: in scope: %a, %b"), "{err}");
        assert!(!err.contains("canonical formatter"), "{err}");

        let src = r#"(program [] ((%a i64)) -> (i64)
  (%x (prim add %a %r0_a1))
  (results %x))"#;
        let err = parse_program(src).unwrap_err().to_string();
        assert!(err.contains("canonical formatter"), "{err}");

        let src = r#"(program [] ((%n i64)) -> (i64)
  (%out
    (theta ((%lx i64 %n))
      (%y (prim add %lx %nope))
      (%done (const bool false))
      (results %done %y)))
  (results %out))"#;
        let err = parse_program(src).unwrap_err().to_string();
        assert!(err.contains("hint: in scope:"), "{err}");
        assert!(err.contains("theta state list"), "{err}");
        assert!(err.contains("linear values"), "{err}");
    }

    #[test]
    fn perf03_canonical_name_detection() {
        for ok in ["%r0_a1", "%g3_a0", "%m2_a1", "%n7", "%n7_1"] {
            assert!(looks_canonical_name(ok), "{ok}");
        }
        for bad in ["%n", "%res", "%r_a1", "%acc", "%n7x", "x"] {
            assert!(!looks_canonical_name(bad), "{bad}");
        }
    }

    #[test]
    fn perf03_prim_eq_type_hints() {
        for (ty, hint) in [
            ("str", "(prim str_eq %a %b)"),
            ("bytes", "(prim bytes_eq %a %b)"),
            ("bool", "(select %a %b (prim not %b))"),
        ] {
            let src = format!(
                "(program [] ((%a {ty}) (%b {ty})) -> (bool)\n  (%x (prim eq %a %b))\n  (results %x))"
            );
            let err = parse_program(&src).unwrap_err().to_string();
            assert!(err.contains("prim 'eq' arg 0 expects I64"), "{err}");
            assert!(err.contains(hint), "{err}");
        }
    }

    #[test]
    fn missing_results_reports_hint_for_all_region_kinds_and_eof() {
        let cases = [
            // program
            "(program [] ((%x i64)) -> (i64)\n  (%y (prim add %x 1)))",
            // if (then branch)
            "(program [] ((%f bool) (%x i64)) -> (i64)\n  (%r (if %f (then (%y (prim add %x 1))) (else (results %x))))\n  (results %r))",
            // gamma branch
            "(program [] ((%f bool) (%x i64)) -> (i64)\n  (%r (gamma %f ((%g i64 %x)) -> (i64)\n    (branch false ((%a i64)) -> (i64) (results %a))\n    (branch true ((%b i64)) -> (i64))))\n  (results %r))",
            // theta body
            "(program [] ((%x i64)) -> (i64)\n  (%r (theta ((%lx i64 %x)) (%y (prim add %lx 1))))\n  (results %r))",
            // match arm
            "(program [] ((%x i64)) -> (i64)\n  (%s (inject (sum () ()) 0))\n  (%r (match %s (arm 0 ()) (arm 1 () (results %x))))\n  (results %r))",
            // par branch
            "(program [] ((%x i64)) -> (i64 i64)\n  ((%a %b) (par (branch ((%p i64 %x)) -> (i64) (results %p)) (branch ((%q i64 %x)) -> (i64))))\n  (results %a %b))",
            // truncated EOF
            "(program [] ((%x i64)) -> (i64)\n  (%y (prim add %x 1))",
        ];
        for src in cases {
            let err = parse_program(src).unwrap_err().to_string();
            assert!(
                err.contains("(every region must end with (results ...))"),
                "unexpected error for `{src}`: {err}"
            );
        }
    }

    #[test]
    fn sugar_comparison_and_minmax_match_canonical_hashes_and_values() {
        type SugarCase<'a> = (&'a str, &'a str, &'a str, &'a [(i64, i64, HostResult)]);
        let cases: [SugarCase<'_>; 9] = [
            (
                "gt",
                "bool",
                "(prim lt %b %a)",
                &[
                    (5, 3, HostResult::Bool(true)),
                    (3, 3, HostResult::Bool(false)),
                    (-1, 1, HostResult::Bool(false)),
                ],
            ),
            (
                "gt_u",
                "bool",
                "(prim lt_u %b %a)",
                &[
                    (-1, 1, HostResult::Bool(true)),
                    (1, -1, HostResult::Bool(false)),
                    (3, 3, HostResult::Bool(false)),
                ],
            ),
            (
                "le",
                "bool",
                "(prim not (prim lt %b %a))",
                &[
                    (2, 3, HostResult::Bool(true)),
                    (3, 3, HostResult::Bool(true)),
                    (4, 3, HostResult::Bool(false)),
                ],
            ),
            (
                "le_u",
                "bool",
                "(prim not (prim lt_u %b %a))",
                &[
                    (1, -1, HostResult::Bool(true)),
                    (-1, -1, HostResult::Bool(true)),
                    (-1, 1, HostResult::Bool(false)),
                ],
            ),
            (
                "ge",
                "bool",
                "(prim not (prim lt %a %b))",
                &[
                    (4, 3, HostResult::Bool(true)),
                    (3, 3, HostResult::Bool(true)),
                    (-1, 1, HostResult::Bool(false)),
                ],
            ),
            (
                "ge_u",
                "bool",
                "(prim not (prim lt_u %a %b))",
                &[
                    (-1, 1, HostResult::Bool(true)),
                    (3, 3, HostResult::Bool(true)),
                    (1, -1, HostResult::Bool(false)),
                ],
            ),
            (
                "ne",
                "bool",
                "(prim not (prim eq %a %b))",
                &[
                    (1, 2, HostResult::Bool(true)),
                    (2, 2, HostResult::Bool(false)),
                ],
            ),
            (
                "min",
                "i64",
                "(select (prim lt %a %b) %a %b)",
                &[
                    (-1, 1, HostResult::I64(-1)),
                    (5, 2, HostResult::I64(2)),
                    (3, 3, HostResult::I64(3)),
                ],
            ),
            (
                "max",
                "i64",
                "(select (prim lt %a %b) %b %a)",
                &[
                    (-1, 1, HostResult::I64(1)),
                    (5, 2, HostResult::I64(5)),
                    (3, 3, HostResult::I64(3)),
                ],
            ),
        ];

        for (op, ret_ty, expanded, checks) in cases {
            let sugar_src = format!(
                "(program [] ((%a i64) (%b i64)) -> ({ret_ty})\n  (%r (prim {op} %a %b))\n  (results %r))"
            );
            let exp_src = format!(
                "(program [] ((%a i64) (%b i64)) -> ({ret_ty})\n  (%r {expanded})\n  (results %r))"
            );
            let sugar_c =
                crate::hash::canonicalize_and_hash(&parse_program(&sugar_src).unwrap()).unwrap();
            let exp_c =
                crate::hash::canonicalize_and_hash(&parse_program(&exp_src).unwrap()).unwrap();
            assert_eq!(sugar_c.hash, exp_c.hash, "canonical hash mismatch for {op}");

            for (a, b, want) in checks {
                let mut host = RecordingHost::default();
                let got = exec(
                    &sugar_c,
                    vec![HostArg::I64(*a), HostArg::I64(*b)],
                    &mut host,
                    100,
                )
                .unwrap();
                assert_eq!(got, vec![want.clone()], "{op}({a}, {b})");
            }
        }

        // Nested usage inside prim / select / results.
        let nested = r#"(program [] ((%x i64) (%a i64) (%b i64)) -> (bool i64)
  (%ok (prim and (prim ge %x 0) (prim lt %x (prim max %a %b))))
  (%clamped (prim min (prim max %x %a) %b))
  (results %ok %clamped))"#;
        let nested_c = crate::hash::canonicalize_and_hash(&parse_program(nested).unwrap()).unwrap();
        let mut host = RecordingHost::default();
        assert_eq!(
            exec(
                &nested_c,
                vec![HostArg::I64(5), HostArg::I64(1), HostArg::I64(10)],
                &mut host,
                100
            )
            .unwrap(),
            vec![HostResult::Bool(true), HostResult::I64(5)]
        );

        // Non-i64 operand is cleanly rejected.
        let bad =
            "(program [] ((%a str) (%b str)) -> (bool)\n  (%r (prim ge %a %b))\n  (results %r))";
        let err = parse_program(bad).unwrap_err().to_string();
        assert!(err.contains("prim 'ge' arg 0 expects I64"), "{err}");
    }

    #[test]
    fn bare_literal_bindings_match_const_hashes_and_reject_invalid() {
        let bare = r#"(program [] () -> (i64 i64 bool str bytes)
  (%a 42)
  (%b -7)
  (%c true)
  (%d "hi\n")
  (%e #x"deadbeef")
  (results %a %b %c %d %e))"#;
        let explicit = r#"(program [] () -> (i64 i64 bool str bytes)
  (%a (const i64 42))
  (%b (const i64 -7))
  (%c (const bool true))
  (%d (const str "hi\n"))
  (%e (const bytes #x"deadbeef"))
  (results %a %b %c %d %e))"#;

        let bare_c = crate::hash::canonicalize_and_hash(&parse_program(bare).unwrap()).unwrap();
        let exp_c = crate::hash::canonicalize_and_hash(&parse_program(explicit).unwrap()).unwrap();
        assert_eq!(bare_c.hash, exp_c.hash);

        let mut host = RecordingHost::default();
        assert_eq!(
            exec(&bare_c, vec![], &mut host, 100).unwrap(),
            vec![
                HostResult::I64(42),
                HostResult::I64(-7),
                HostResult::Bool(true),
                HostResult::Str("hi\n".to_string()),
                HostResult::Bytes(vec![0xde, 0xad, 0xbe, 0xef]),
            ]
        );

        for bad in [
            "(program [] ((%y i64)) -> (i64)\n  (%x %y)\n  (results %x))",
            "(program [] () -> (i64)\n  (%x bogus)\n  (results %x))",
        ] {
            let err = parse_program(bad).unwrap_err().to_string();
            assert!(
                err.contains("expected expression (...) or literal"),
                "{err}"
            );
        }
    }
}
