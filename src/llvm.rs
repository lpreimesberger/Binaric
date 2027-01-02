use crate::fastpath::{lookup_fastpath, matches_fastpath_sig, FastPathEntry, FastPathKind};
use crate::hash::CommittedProgram;
use crate::interp::{InterpError, SubgraphResolver};
use crate::ir::{
    BedrockId, ChanTypedOp, EffectMask, KeyAlg, Lit, NodeId, NodeKind, PrimOp, Program, RegionId,
    ResourceId, SrcPort, SubgraphHash, TotalClose, Type,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, thiserror::Error)]
pub enum LlvmError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("interpreter/resolver error: {0}")]
    Interp(#[from] InterpError),
    #[error("native compiler failed: {0}")]
    CompilerFailed(String),
    #[error("unsupported IR construct: {0}")]
    Unsupported(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlvmModule {
    pub root_hash: SubgraphHash,
    pub ir_text: String,
    pub functions: Vec<SubgraphHash>,
    pub uses_crypto: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LlvmEmitOptions {
    pub enable_fastpath: bool,
    /// Link the executable without symbols and debug info.
    pub strip: bool,
}

impl Default for LlvmEmitOptions {
    fn default() -> Self {
        Self {
            enable_fastpath: true,
            strip: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeBuildReport {
    pub root_hash: SubgraphHash,
    pub output_path: PathBuf,
    pub ir_lines: usize,
    pub binary_bytes: u64,
    pub functions_compiled: usize,
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Default)]
struct StringPool {
    map: HashMap<String, usize>,
    entries: Vec<String>,
}

impl StringPool {
    fn intern(&mut self, s: &str) -> (usize, usize) {
        let byte_len = s.len() + 1;
        if let Some(&idx) = self.map.get(s) {
            return (idx, byte_len);
        }
        let idx = self.entries.len();
        self.entries.push(s.to_string());
        self.map.insert(s.to_string(), idx);
        (idx, byte_len)
    }
}

#[derive(Default)]
struct BytesPool {
    map: HashMap<Vec<u8>, usize>,
    entries: Vec<Vec<u8>>,
}

impl BytesPool {
    fn intern(&mut self, b: &[u8]) -> (usize, usize) {
        if let Some(&idx) = self.map.get(b) {
            return (idx, b.len());
        }
        let idx = self.entries.len();
        self.entries.push(b.to_vec());
        self.map.insert(b.to_vec(), idx);
        (idx, b.len())
    }
}

#[derive(Default)]
struct LiteralPools {
    strs: StringPool,
    bytes: BytesPool,
}

fn llvm_ty(ty: &Type) -> &'static str {
    match ty {
        Type::I64 | Type::Cap(_) => "i64",
        Type::Bool => "i1",
        Type::Str | Type::Bytes | Type::Buf | Type::Sum(_) => "ptr",
    }
}

fn llvm_ret_ty(results: &[Type]) -> String {
    match results {
        [] => "void".to_string(),
        [single] => llvm_ty(single).to_string(),
        many => {
            let parts: Vec<&str> = many.iter().map(llvm_ty).collect();
            format!("{{ {} }}", parts.join(", "))
        }
    }
}

fn escape_llvm_cstr(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for &b in s.as_bytes() {
        if !(0x20..0x7f).contains(&b) || b == b'"' || b == b'\\' {
            let _ = write!(out, "\\{b:02X}");
        } else {
            out.push(b as char);
        }
    }
    out.push_str("\\00");
    out
}

fn escape_llvm_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
        if !(0x20..0x7f).contains(&b) || b == b'"' || b == b'\\' {
            let _ = write!(out, "\\{b:02X}");
        } else {
            out.push(b as char);
        }
    }
    out
}

fn topo_sort_region(prog: &Program, region_id: RegionId) -> Result<Vec<NodeId>, LlvmError> {
    let region = prog
        .regions
        .get(&region_id)
        .ok_or_else(|| InterpError::RuntimeError(format!("missing region {region_id:?}")))?;

    let node_set: HashSet<NodeId> = region.nodes.iter().copied().collect();
    let mut in_degree: HashMap<NodeId, usize> = HashMap::with_capacity(region.nodes.len());
    let mut adj: HashMap<NodeId, Vec<NodeId>> = HashMap::with_capacity(region.nodes.len());

    for &nid in &region.nodes {
        in_degree.insert(nid, 0);
        adj.insert(nid, Vec::new());
    }

    for &nid in &region.nodes {
        let node = prog
            .nodes
            .get(&nid)
            .ok_or_else(|| InterpError::RuntimeError(format!("missing node {nid:?}")))?;
        for &src in &node.inputs {
            if let SrcPort::NodeOut(src_nid, _) = src {
                if !node_set.contains(&src_nid) {
                    return Err(InterpError::RuntimeError(format!(
                        "node {nid:?} in {region_id:?} references out-of-region node {src_nid:?}"
                    ))
                    .into());
                }
                if src_nid == nid {
                    return Err(InterpError::RuntimeError(format!(
                        "self-loop on node {nid:?} in {region_id:?}"
                    ))
                    .into());
                }
                adj.get_mut(&src_nid).expect("src node in region").push(nid);
                *in_degree.get_mut(&nid).expect("dst node in region") += 1;
            }
        }
    }

    let mut queue = VecDeque::new();
    for &nid in &region.nodes {
        if in_degree[&nid] == 0 {
            queue.push_back(nid);
        }
    }

    let mut order = Vec::with_capacity(region.nodes.len());
    while let Some(nid) = queue.pop_front() {
        order.push(nid);
        if let Some(deps) = adj.get(&nid) {
            for &dep in deps {
                let deg = in_degree.get_mut(&dep).expect("dep in region");
                *deg -= 1;
                if *deg == 0 {
                    queue.push_back(dep);
                }
            }
        }
    }

    if order.len() != region.nodes.len() {
        return Err(InterpError::RuntimeError(format!("cycle detected in {region_id:?}")).into());
    }

    Ok(order)
}

fn resolve_src(
    region_id: RegionId,
    region_args: &[String],
    node_outputs: &HashMap<NodeId, Vec<String>>,
    src: SrcPort,
) -> Result<String, LlvmError> {
    match src {
        SrcPort::RegionArg(r, idx) => {
            if r != region_id {
                return Err(InterpError::RuntimeError(format!(
                    "cross-region read from {r:?} inside {region_id:?}"
                ))
                .into());
            }
            region_args.get(idx as usize).cloned().ok_or_else(|| {
                InterpError::RuntimeError(format!("invalid region arg {r:?}[{idx}]")).into()
            })
        }
        SrcPort::NodeOut(nid, idx) => node_outputs
            .get(&nid)
            .and_then(|outs| outs.get(idx as usize))
            .cloned()
            .ok_or_else(|| {
                InterpError::RuntimeError(format!("invalid node output {nid:?}[{idx}]")).into()
            }),
    }
}

/// Recursive static check: does lowering `region` (or any nested Gamma/Theta/Match/Par
/// region under it) allocate into the current bump arena?  A `theta` whose body only
/// does pure arithmetic / `bytes_at` / `buf_set` never allocates, so it keeps emitting
/// the tight zero-overhead loop IR instead of an arena-scoped loop.
fn region_may_alloc(prog: &Program, region_id: RegionId) -> bool {
    let Some(region) = prog.regions.get(&region_id) else {
        return false;
    };
    for &nid in &region.nodes {
        let Some(node) = prog.nodes.get(&nid) else {
            continue;
        };
        match &node.kind {
            NodeKind::Call { .. } | NodeKind::Spawn { .. } | NodeKind::Inject { .. } => {
                return true;
            }
            NodeKind::BedrockCall(b) => {
                if b.output_types()
                    .iter()
                    .any(|t| matches!(t, Type::Str | Type::Bytes | Type::Sum(_)))
                {
                    return true;
                }
            }
            NodeKind::PrimOp(op) => {
                if matches!(
                    op,
                    PrimOp::StrConcat
                        | PrimOp::I64ToStr
                        | PrimOp::BytesConcat
                        | PrimOp::BytesSlice
                        | PrimOp::BytesOfU8
                        | PrimOp::BytesOfU16Le
                        | PrimOp::BytesOfU32Le
                        | PrimOp::BytesOfU64Le
                        | PrimOp::StrAsBytes
                        | PrimOp::StrFromBytes
                        | PrimOp::BufNew
                        | PrimOp::BufOfBytes
                        | PrimOp::BufWrite
                        | PrimOp::BufFreeze
                ) {
                    return true;
                }
            }
            NodeKind::Gamma { branches, .. } => {
                if region_may_alloc(prog, branches[0]) || region_may_alloc(prog, branches[1]) {
                    return true;
                }
            }
            NodeKind::Theta { body, .. } => {
                if region_may_alloc(prog, *body) {
                    return true;
                }
            }
            NodeKind::Match { arms, .. } => {
                if arms.iter().any(|&arm| region_may_alloc(prog, arm)) {
                    return true;
                }
            }
            NodeKind::Par { branches, .. }
                if branches
                    .iter()
                    .any(|&branch| region_may_alloc(prog, branch)) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn lower_region(
    prog: &Program,
    fn_hex: &str,
    region_id: RegionId,
    region_args: &[String],
    pools: &mut LiteralPools,
    helpers: &mut SpawnHelpers,
    out: &mut String,
) -> Result<Vec<String>, LlvmError> {
    let short_hex = &fn_hex[..12];
    let region = prog
        .regions
        .get(&region_id)
        .ok_or_else(|| InterpError::RuntimeError(format!("missing region {region_id:?}")))?;

    if region_args.len() != region.args.len() {
        return Err(InterpError::RuntimeError(format!(
            "region {region_id:?} expected {} args, got {}",
            region.args.len(),
            region_args.len()
        ))
        .into());
    }

    let order = topo_sort_region(prog, region_id)?;
    let mut node_outputs: HashMap<NodeId, Vec<String>> = HashMap::with_capacity(order.len());

    for nid in order {
        let node = prog
            .nodes
            .get(&nid)
            .ok_or_else(|| InterpError::RuntimeError(format!("missing node {nid:?}")))?;
        let mut inputs = Vec::with_capacity(node.inputs.len());
        for &src in &node.inputs {
            inputs.push(resolve_src(region_id, region_args, &node_outputs, src)?);
        }

        let _ = writeln!(out, "  ; binaric:{short_hex}:r{}:n{}", region_id.0, nid.0);
        let id = nid.0;

        let outs = match &node.kind {
            NodeKind::Const(lit) => {
                let reg = format!("%n{id}_0");
                match lit {
                    Lit::I64(v) => {
                        let _ = writeln!(out, "  {reg} = add i64 0, {v}");
                    }
                    Lit::Bool(b) => {
                        let lit_str = if *b { "true" } else { "false" };
                        let _ = writeln!(out, "  {reg} = or i1 false, {lit_str}");
                    }
                    Lit::Str(s) => {
                        let (b_idx, _byte_len) = pools.bytes.intern(s.as_bytes());
                        let _ = writeln!(
                            out,
                            "  {reg} = getelementptr inbounds %BinaricBytes, ptr @.bytes.{b_idx}, i64 0"
                        );
                    }
                    Lit::Bytes(b) => {
                        let (b_idx, _byte_len) = pools.bytes.intern(b);
                        let _ = writeln!(
                            out,
                            "  {reg} = getelementptr inbounds %BinaricBytes, ptr @.bytes.{b_idx}, i64 0"
                        );
                    }
                }
                vec![reg]
            }
            NodeKind::PrimOp(op) => {
                let expected = op.input_types().len();
                if inputs.len() != expected {
                    return Err(InterpError::RuntimeError(format!(
                        "PrimOp {op:?} expected {expected} inputs, got {}",
                        inputs.len()
                    ))
                    .into());
                }
                let reg = format!("%n{id}_0");
                match op {
                    PrimOp::BufNew => {
                        let ok_reg = format!("%n{id}_0");
                        let buf_reg = format!("%n{id}_1");
                        let ok_raw = format!("%bn_ok_{id}");
                        let _ = writeln!(
                            out,
                            "  {ok_raw} = call i64 @binaric_buf_new(i64 {}, i64 {}, ptr %bn{id}_out)",
                            inputs[0], inputs[1]
                        );
                        let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                        let _ = writeln!(out, "  {buf_reg} = load ptr, ptr %bn{id}_out");
                        vec![ok_reg, buf_reg]
                    }
                    PrimOp::BufOfBytes => {
                        let _ = writeln!(
                            out,
                            "  {reg} = call ptr @binaric_buf_of_bytes(ptr {})",
                            inputs[0]
                        );
                        vec![reg]
                    }
                    PrimOp::BufLen => {
                        let len_ptr = format!("%bufl_ptr_{id}");
                        let len_reg = format!("%n{id}_1");
                        let _ = writeln!(
                            out,
                            "  {len_ptr} = getelementptr inbounds %BinaricBytes, ptr {}, i32 0, i32 0",
                            inputs[0]
                        );
                        let _ = writeln!(out, "  {len_reg} = load i64, ptr {len_ptr}");
                        vec![inputs[0].clone(), len_reg]
                    }
                    PrimOp::BufGet => {
                        let ok_reg = format!("%n{id}_1");
                        let val_reg = format!("%n{id}_2");
                        let ok_raw = format!("%bg_ok_{id}");
                        let _ = writeln!(
                            out,
                            "  {ok_raw} = call i64 @binaric_bytes_at(ptr {}, i64 {}, ptr %bg{id}_out)",
                            inputs[0], inputs[1]
                        );
                        let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                        let _ = writeln!(out, "  {val_reg} = load i64, ptr %bg{id}_out");
                        vec![inputs[0].clone(), ok_reg, val_reg]
                    }
                    PrimOp::BufSet => {
                        let ok_reg = format!("%n{id}_1");
                        let ok_raw = format!("%bset_ok_{id}");
                        let _ = writeln!(
                            out,
                            "  {ok_raw} = call i64 @binaric_buf_set(ptr {}, i64 {}, i64 {})",
                            inputs[0], inputs[1], inputs[2]
                        );
                        let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                        vec![inputs[0].clone(), ok_reg]
                    }
                    PrimOp::BufSetU16Le | PrimOp::BufSetU32Le | PrimOp::BufSetU64Le => {
                        let sym = match op {
                            PrimOp::BufSetU16Le => "binaric_buf_set_u16_le",
                            PrimOp::BufSetU32Le => "binaric_buf_set_u32_le",
                            PrimOp::BufSetU64Le => "binaric_buf_set_u64_le",
                            _ => unreachable!(),
                        };
                        let ok_reg = format!("%n{id}_1");
                        let ok_raw = format!("%bset_ok_{id}");
                        let _ = writeln!(
                            out,
                            "  {ok_raw} = call i64 @{sym}(ptr {}, i64 {}, i64 {})",
                            inputs[0], inputs[1], inputs[2]
                        );
                        let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                        vec![inputs[0].clone(), ok_reg]
                    }
                    PrimOp::BufWrite => {
                        let ok_reg = format!("%n{id}_1");
                        let ok_raw = format!("%bw_ok_{id}");
                        let _ = writeln!(
                            out,
                            "  {ok_raw} = call i64 @binaric_buf_write(ptr {}, i64 {}, ptr {})",
                            inputs[0], inputs[1], inputs[2]
                        );
                        let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                        vec![inputs[0].clone(), ok_reg]
                    }
                    PrimOp::BufRead => {
                        let ok_reg = format!("%n{id}_1");
                        let data_reg = format!("%n{id}_2");
                        let ok_raw = format!("%br_ok_{id}");
                        let _ = writeln!(
                            out,
                            "  {ok_raw} = call i64 @binaric_buf_read(ptr {}, i64 {}, i64 {}, ptr %br{id}_out)",
                            inputs[0], inputs[1], inputs[2]
                        );
                        let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                        let _ = writeln!(out, "  {data_reg} = load ptr, ptr %br{id}_out");
                        vec![inputs[0].clone(), ok_reg, data_reg]
                    }
                    PrimOp::BufFreeze => {
                        let _ = writeln!(
                            out,
                            "  {reg} = call ptr @binaric_buf_freeze(ptr {})",
                            inputs[0]
                        );
                        vec![reg]
                    }
                    PrimOp::Add
                    | PrimOp::Sub
                    | PrimOp::Mul
                    | PrimOp::BitAnd
                    | PrimOp::BitOr
                    | PrimOp::BitXor
                    | PrimOp::Eq
                    | PrimOp::Lt
                    | PrimOp::LtU => {
                        let instr = match op {
                            PrimOp::Add => "add",
                            PrimOp::Sub => "sub",
                            PrimOp::Mul => "mul",
                            PrimOp::BitAnd => "and",
                            PrimOp::BitOr => "or",
                            PrimOp::BitXor => "xor",
                            PrimOp::Eq => "icmp eq",
                            PrimOp::Lt => "icmp slt",
                            PrimOp::LtU => "icmp ult",
                            _ => unreachable!(),
                        };
                        let _ = writeln!(out, "  {reg} = {instr} i64 {}, {}", inputs[0], inputs[1]);
                        vec![reg]
                    }
                    PrimOp::BitNot => {
                        let _ = writeln!(out, "  {reg} = xor i64 {}, -1", inputs[0]);
                        vec![reg]
                    }
                    PrimOp::Shl | PrimOp::ShrU | PrimOp::ShrS => {
                        let instr = match op {
                            PrimOp::Shl => "shl",
                            PrimOp::ShrU => "lshr",
                            PrimOp::ShrS => "ashr",
                            _ => unreachable!(),
                        };
                        let sh_reg = format!("%sh_{id}");
                        let _ = writeln!(out, "  {sh_reg} = and i64 {}, 63", inputs[1]);
                        let _ = writeln!(out, "  {reg} = {instr} i64 {}, {sh_reg}", inputs[0]);
                        vec![reg]
                    }
                    PrimOp::Rotl | PrimOp::Rotr => {
                        let helper = match op {
                            PrimOp::Rotl => "binaric_rotl",
                            PrimOp::Rotr => "binaric_rotr",
                            _ => unreachable!(),
                        };
                        let _ = writeln!(
                            out,
                            "  {reg} = call i64 @{helper}(i64 {}, i64 {})",
                            inputs[0], inputs[1]
                        );
                        vec![reg]
                    }
                    PrimOp::Clz | PrimOp::Ctz | PrimOp::Popcnt => {
                        let helper = match op {
                            PrimOp::Clz => "binaric_clz",
                            PrimOp::Ctz => "binaric_ctz",
                            PrimOp::Popcnt => "binaric_popcnt",
                            _ => unreachable!(),
                        };
                        let _ = writeln!(out, "  {reg} = call i64 @{helper}(i64 {})", inputs[0]);
                        vec![reg]
                    }
                    PrimOp::DivS | PrimOp::RemS | PrimOp::DivU | PrimOp::RemU => {
                        let ok_reg = format!("%n{id}_0");
                        let val_reg = format!("%n{id}_1");
                        let ok_raw = format!("%dv_ok_{id}");
                        let helper = match op {
                            PrimOp::DivS => "binaric_div_s",
                            PrimOp::RemS => "binaric_rem_s",
                            PrimOp::DivU => "binaric_div_u",
                            PrimOp::RemU => "binaric_rem_u",
                            _ => unreachable!(),
                        };
                        let _ = writeln!(
                            out,
                            "  {ok_raw} = call i64 @{helper}(i64 {}, i64 {}, ptr %dv{id}_out)",
                            inputs[0], inputs[1]
                        );
                        let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                        let _ = writeln!(out, "  {val_reg} = load i64, ptr %dv{id}_out");
                        vec![ok_reg, val_reg]
                    }
                    PrimOp::StrEq => {
                        let raw = format!("%streq_{id}_i64");
                        let _ = writeln!(
                            out,
                            "  {raw} = call i64 @binaric_str_eq(ptr {}, ptr {})",
                            inputs[0], inputs[1]
                        );
                        let _ = writeln!(out, "  {reg} = icmp ne i64 {raw}, 0");
                        vec![reg]
                    }
                    PrimOp::StrConcat => {
                        let _ = writeln!(
                            out,
                            "  {reg} = call ptr @binaric_str_concat(ptr {}, ptr {})",
                            inputs[0], inputs[1]
                        );
                        vec![reg]
                    }
                    PrimOp::I64ToStr => {
                        let _ = writeln!(
                            out,
                            "  {reg} = call ptr @binaric_i64_to_str(i64 {})",
                            inputs[0]
                        );
                        vec![reg]
                    }
                    PrimOp::Not => {
                        let _ = writeln!(out, "  {reg} = xor i1 {}, true", inputs[0]);
                        vec![reg]
                    }
                    PrimOp::And => {
                        let _ = writeln!(out, "  {reg} = and i1 {}, {}", inputs[0], inputs[1]);
                        vec![reg]
                    }
                    PrimOp::Or => {
                        let _ = writeln!(out, "  {reg} = or i1 {}, {}", inputs[0], inputs[1]);
                        vec![reg]
                    }
                    PrimOp::BytesLen => {
                        let len_ptr = format!("%bl_ptr_{id}");
                        let _ = writeln!(
                            out,
                            "  {len_ptr} = getelementptr inbounds %BinaricBytes, ptr {}, i32 0, i32 0",
                            inputs[0]
                        );
                        let _ = writeln!(out, "  {reg} = load i64, ptr {len_ptr}");
                        vec![reg]
                    }
                    PrimOp::BytesEq => {
                        let raw = format!("%byteseq_{id}_i64");
                        let _ = writeln!(
                            out,
                            "  {raw} = call i64 @binaric_bytes_eq(ptr {}, ptr {})",
                            inputs[0], inputs[1]
                        );
                        let _ = writeln!(out, "  {reg} = icmp ne i64 {raw}, 0");
                        vec![reg]
                    }
                    PrimOp::BytesConcat => {
                        let _ = writeln!(
                            out,
                            "  {reg} = call ptr @binaric_bytes_concat(ptr {}, ptr {})",
                            inputs[0], inputs[1]
                        );
                        vec![reg]
                    }
                    PrimOp::BytesAt => {
                        let ok_reg = format!("%n{id}_0");
                        let val_reg = format!("%n{id}_1");
                        let ok_raw = format!("%ba_ok_{id}");
                        let _ = writeln!(
                            out,
                            "  {ok_raw} = call i64 @binaric_bytes_at(ptr {}, i64 {}, ptr %ba{id}_out)",
                            inputs[0], inputs[1]
                        );
                        let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                        let _ = writeln!(out, "  {val_reg} = load i64, ptr %ba{id}_out");
                        vec![ok_reg, val_reg]
                    }
                    PrimOp::BytesSlice => {
                        let ok_reg = format!("%n{id}_0");
                        let slice_reg = format!("%n{id}_1");
                        let ok_raw = format!("%bs_ok_{id}");
                        let _ = writeln!(
                            out,
                            "  {ok_raw} = call i64 @binaric_bytes_slice(ptr {}, i64 {}, i64 {}, ptr %bs{id}_out)",
                            inputs[0], inputs[1], inputs[2]
                        );
                        let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                        let _ = writeln!(out, "  {slice_reg} = load ptr, ptr %bs{id}_out");
                        vec![ok_reg, slice_reg]
                    }
                    PrimOp::BytesOfU8 => {
                        let _ = writeln!(
                            out,
                            "  {reg} = call ptr @binaric_bytes_of_u8(i64 {})",
                            inputs[0]
                        );
                        vec![reg]
                    }
                    PrimOp::BytesOfU16Le | PrimOp::BytesOfU32Le | PrimOp::BytesOfU64Le => {
                        let sym = match op {
                            PrimOp::BytesOfU16Le => "binaric_bytes_of_u16_le",
                            PrimOp::BytesOfU32Le => "binaric_bytes_of_u32_le",
                            PrimOp::BytesOfU64Le => "binaric_bytes_of_u64_le",
                            _ => unreachable!(),
                        };
                        let _ = writeln!(out, "  {reg} = call ptr @{sym}(i64 {})", inputs[0]);
                        vec![reg]
                    }
                    PrimOp::BytesU16Le | PrimOp::BytesU32Le | PrimOp::BytesU64Le => {
                        let sym = match op {
                            PrimOp::BytesU16Le => "binaric_bytes_u16_le",
                            PrimOp::BytesU32Le => "binaric_bytes_u32_le",
                            PrimOp::BytesU64Le => "binaric_bytes_u64_le",
                            _ => unreachable!(),
                        };
                        let ok_reg = format!("%n{id}_0");
                        let val_reg = format!("%n{id}_1");
                        let ok_raw = format!("%ba_ok_{id}");
                        let _ = writeln!(
                            out,
                            "  {ok_raw} = call i64 @{sym}(ptr {}, i64 {}, ptr %ba{id}_out)",
                            inputs[0], inputs[1]
                        );
                        let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                        let _ = writeln!(out, "  {val_reg} = load i64, ptr %ba{id}_out");
                        vec![ok_reg, val_reg]
                    }
                    PrimOp::BytesFind | PrimOp::BytesFindAny => {
                        let sym = match op {
                            PrimOp::BytesFind => "binaric_bytes_find",
                            PrimOp::BytesFindAny => "binaric_bytes_find_any",
                            _ => unreachable!(),
                        };
                        let ok_reg = format!("%n{id}_0");
                        let val_reg = format!("%n{id}_1");
                        let ok_raw = format!("%ba_ok_{id}");
                        let _ = writeln!(
                            out,
                            "  {ok_raw} = call i64 @{sym}(ptr {}, i64 {}, ptr {}, ptr %ba{id}_out)",
                            inputs[0], inputs[1], inputs[2]
                        );
                        let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                        let _ = writeln!(out, "  {val_reg} = load i64, ptr %ba{id}_out");
                        vec![ok_reg, val_reg]
                    }
                    PrimOp::StrAsBytes => {
                        let _ = writeln!(
                            out,
                            "  {reg} = call ptr @binaric_str_as_bytes(ptr {})",
                            inputs[0]
                        );
                        vec![reg]
                    }
                    PrimOp::StrFromBytes => {
                        let ok_reg = format!("%n{id}_0");
                        let str_reg = format!("%n{id}_1");
                        let ok_raw = format!("%sfb_ok_{id}");
                        let _ = writeln!(
                            out,
                            "  {ok_raw} = call i64 @binaric_str_from_bytes(ptr {}, ptr %sfb{id}_out)",
                            inputs[0]
                        );
                        let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                        let _ = writeln!(out, "  {str_reg} = load ptr, ptr %sfb{id}_out");
                        vec![ok_reg, str_reg]
                    }
                }
            }
            NodeKind::BedrockCall(bedrock) => match bedrock {
                // Refused by `native_refusal` before this match.
                BedrockId::ChanSendAfter
                | BedrockId::ChanCarry(..)
                | BedrockId::RxDupOf(..)
                | BedrockId::EnvGet
                | BedrockId::ProcSpawn
                | BedrockId::ChildWrite
                | BedrockId::ChildCloseStdin
                | BedrockId::ChildRead
                | BedrockId::ChildKill
                | BedrockId::ChildWait
                | BedrockId::UiSize
                | BedrockId::UiSetTitle
                | BedrockId::UiMeasureText
                | BedrockId::UiPresent
                | BedrockId::UiPollEvent
                | BedrockId::UiImageStat
                | BedrockId::UiImageLoad
                | BedrockId::UiImageCreate
                | BedrockId::UiImageEncodePng
                | BedrockId::UiImageFree
                | BedrockId::UiImageRender
                | BedrockId::UiFontLoad
                | BedrockId::UiFontFree
                | BedrockId::UiFontMetrics
                | BedrockId::UiSetFullscreen
                | BedrockId::UiMeasureTextFx
                | BedrockId::UiTextAdvances
                | BedrockId::UiFontLineMetrics
                | BedrockId::UiClipboardGet
                | BedrockId::UiClipboardSet
                | BedrockId::TrustCount
                | BedrockId::TrustLookup
                | BedrockId::TrustAt
                | BedrockId::OtaApply => {
                    return Err(refused_native(&node.kind));
                }
                BedrockId::StdoutWrite => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "StdoutWrite expected 2 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let reg = format!("%n{id}_0");
                    let _ = writeln!(
                        out,
                        "  {reg} = call i64 @binaric_stdout_write(i64 {}, ptr {})",
                        inputs[0], inputs[1]
                    );
                    vec![reg]
                }
                BedrockId::KvGet => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "KvGet expected 2 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let val_reg = format!("%n{id}_1");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_kv_get(i64 {}, ptr {}, ptr %kv{id}_out)",
                        inputs[0], inputs[1]
                    );
                    let _ = writeln!(out, "  {val_reg} = load i64, ptr %kv{id}_out");
                    vec![cap_reg, val_reg]
                }
                BedrockId::KvPut => {
                    if inputs.len() != 3 {
                        return Err(InterpError::RuntimeError(format!(
                            "KvPut expected 3 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let reg = format!("%n{id}_0");
                    let _ = writeln!(
                        out,
                        "  {reg} = call i64 @binaric_kv_put(i64 {}, ptr {}, i64 {})",
                        inputs[0], inputs[1], inputs[2]
                    );
                    vec![reg]
                }
                BedrockId::SecretGet => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "SecretGet expected 2 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let val_reg = format!("%n{id}_1");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_secret_get(i64 {}, ptr {}, ptr %sec{id}_out)",
                        inputs[0], inputs[1]
                    );
                    let _ = writeln!(out, "  {val_reg} = load ptr, ptr %sec{id}_out");
                    vec![cap_reg, val_reg]
                }
                BedrockId::ClockNowMs => {
                    if inputs.len() != 1 {
                        return Err(InterpError::RuntimeError(format!(
                            "ClockNowMs expected 1 input, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ms_reg = format!("%n{id}_1");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_clock_now_ms(i64 {}, ptr %clk{id}_out)",
                        inputs[0]
                    );
                    let _ = writeln!(out, "  {ms_reg} = load i64, ptr %clk{id}_out");
                    vec![cap_reg, ms_reg]
                }
                BedrockId::ExitSet => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "ExitSet expected 2 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let err_reg = format!("%n{id}_2");
                    let ok_raw = format!("%bx{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_exit_set(i64 {}, i64 {}, ptr %bx{id}_ok, ptr %bx{id}_val)",
                        inputs[0], inputs[1]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {err_reg} = load i64, ptr %bx{id}_val");
                    vec![cap_reg, ok_reg, err_reg]
                }
                BedrockId::ArgsCount => {
                    if inputs.len() != 1 {
                        return Err(InterpError::RuntimeError(format!(
                            "ArgsCount expected 1 input, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let cnt_reg = format!("%n{id}_1");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_args_count(i64 {}, ptr %ac{id}_out)",
                        inputs[0]
                    );
                    let _ = writeln!(out, "  {cnt_reg} = load i64, ptr %ac{id}_out");
                    vec![cap_reg, cnt_reg]
                }
                BedrockId::ArgsGet => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "ArgsGet expected 2 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_raw = format!("%ag_ok_raw_{id}");
                    let ok_reg = format!("%n{id}_1");
                    let val_reg = format!("%n{id}_2");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_args_get(i64 {}, i64 {}, ptr %ag{id}_ok, ptr %ag{id}_val)",
                        inputs[0], inputs[1]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %ag{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {val_reg} = load ptr, ptr %ag{id}_val");
                    vec![cap_reg, ok_reg, val_reg]
                }
                BedrockId::HttpRespond => {
                    if inputs.len() != 3 {
                        return Err(InterpError::RuntimeError(format!(
                            "HttpRespond expected 3 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let reg = format!("%n{id}_0");
                    let _ = writeln!(
                        out,
                        "  {reg} = call i64 @binaric_http_respond(i64 {}, i64 {}, ptr {})",
                        inputs[0], inputs[1], inputs[2]
                    );
                    vec![reg]
                }
                BedrockId::KvLookup => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "KvLookup expected 2 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let hit_reg = format!("%n{id}_1");
                    let val_reg = format!("%n{id}_2");
                    let hit_raw = format!("%kvl{id}_hraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_kv_lookup(i64 {}, ptr {}, ptr %kvl{id}_hit, ptr %kvl{id}_val)",
                        inputs[0], inputs[1]
                    );
                    let _ = writeln!(out, "  {hit_raw} = load i64, ptr %kvl{id}_hit");
                    let _ = writeln!(out, "  {hit_reg} = icmp ne i64 {hit_raw}, 0");
                    let _ = writeln!(out, "  {val_reg} = load i64, ptr %kvl{id}_val");
                    vec![cap_reg, hit_reg, val_reg]
                }
                BedrockId::SecretEq => {
                    if inputs.len() != 3 {
                        return Err(InterpError::RuntimeError(format!(
                            "SecretEq expected 3 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let eq_reg = format!("%n{id}_1");
                    let eq_raw = format!("%seq{id}_raw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_secret_eq(i64 {}, ptr {}, ptr {}, ptr %seq{id}_eq)",
                        inputs[0], inputs[1], inputs[2]
                    );
                    let _ = writeln!(out, "  {eq_raw} = load i64, ptr %seq{id}_eq");
                    let _ = writeln!(out, "  {eq_reg} = icmp ne i64 {eq_raw}, 0");
                    vec![cap_reg, eq_reg]
                }
                BedrockId::MonoNowNs => {
                    if inputs.len() != 1 {
                        return Err(InterpError::RuntimeError(format!(
                            "MonoNowNs expected 1 input, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ns_reg = format!("%n{id}_1");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_mono_now_ns(i64 {}, ptr %mns{id}_out)",
                        inputs[0]
                    );
                    let _ = writeln!(out, "  {ns_reg} = load i64, ptr %mns{id}_out");
                    vec![cap_reg, ns_reg]
                }
                BedrockId::SleepMs => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "SleepMs expected 2 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let reg = format!("%n{id}_0");
                    let _ = writeln!(
                        out,
                        "  {reg} = call i64 @binaric_sleep_ms(i64 {}, i64 {})",
                        inputs[0], inputs[1]
                    );
                    vec![reg]
                }
                BedrockId::StreamWrite => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "StreamWrite expected 2 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let n_reg = format!("%n{id}_2");
                    let ok_raw = format!("%sw{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_stream_write(i64 {}, ptr {}, ptr %sw{id}_ok, ptr %sw{id}_n)",
                        inputs[0], inputs[1]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %sw{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {n_reg} = load i64, ptr %sw{id}_n");
                    vec![cap_reg, ok_reg, n_reg]
                }
                BedrockId::StderrWrite => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "StderrWrite expected 2 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let n_reg = format!("%n{id}_2");
                    let ok_raw = format!("%ew{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_stderr_write(i64 {}, ptr {}, ptr %ew{id}_ok, ptr %ew{id}_n)",
                        inputs[0], inputs[1]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %ew{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {n_reg} = load i64, ptr %ew{id}_n");
                    vec![cap_reg, ok_reg, n_reg]
                }
                BedrockId::StreamRead => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "StreamRead expected 2 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let data_reg = format!("%n{id}_2");
                    let err_reg = format!("%n{id}_3");
                    let ok_raw = format!("%sr{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_stream_read(i64 {}, i64 {}, ptr %sr{id}_ok, ptr %sr{id}_data, ptr %sr{id}_err)",
                        inputs[0], inputs[1]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %sr{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {data_reg} = load ptr, ptr %sr{id}_data");
                    let _ = writeln!(out, "  {err_reg} = load i64, ptr %sr{id}_err");
                    vec![cap_reg, ok_reg, data_reg, err_reg]
                }
                BedrockId::TraceEmit => {
                    if inputs.len() != 3 {
                        return Err(InterpError::RuntimeError(format!(
                            "TraceEmit expected 3 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let (sidx, slen) = pools.strs.intern(fn_hex);
                    let hash_reg = format!("%te{id}_hash");
                    let _ = writeln!(
                        out,
                        "  {hash_reg} = getelementptr [{slen} x i8], ptr @.str.{sidx}, i64 0, i64 0"
                    );
                    let reg = format!("%n{id}_0");
                    let _ = writeln!(
                        out,
                        "  {reg} = call i64 @binaric_trace_emit(i64 {}, ptr {hash_reg}, i64 {}, i64 {id}, i64 {}, ptr {})",
                        inputs[0], region_id.0, inputs[1], inputs[2]
                    );
                    vec![reg]
                }
                // v0.15 total destructors: the shim releases the handle on every path and
                // returns the errno (0 = ok), so the outputs are `(Bool ok, I64 err)`.
                BedrockId::Total(which) => {
                    if matches!(which, TotalClose::CarryTx(_) | TotalClose::CarryRx(_)) {
                        return Err(refused_native(&node.kind));
                    }
                    if inputs.len() != 1 {
                        return Err(InterpError::RuntimeError(format!(
                            "{} expected 1 input, got {}",
                            bedrock.name(),
                            inputs.len()
                        ))
                        .into());
                    }
                    let rcode = res_code(which.target());
                    let ok_reg = format!("%n{id}_0");
                    let err_reg = format!("%n{id}_1");
                    let _ = writeln!(
                        out,
                        "  {err_reg} = call i64 @binaric_cap_close_total(i64 {rcode}, i64 {})",
                        inputs[0]
                    );
                    let _ = writeln!(out, "  {ok_reg} = icmp eq i64 {err_reg}, 0");
                    vec![ok_reg, err_reg]
                }
                BedrockId::StreamClose
                | BedrockId::StdinClose
                | BedrockId::StderrClose
                | BedrockId::FsRootClose
                | BedrockId::FsClose
                | BedrockId::NetScopedClose
                | BedrockId::ConnClose
                | BedrockId::ListenerClose
                | BedrockId::TlsClose
                | BedrockId::TxClose
                | BedrockId::RxClose
                | BedrockId::KeyDestroyMlDsa87
                | BedrockId::KeyDestroyEd25519
                | BedrockId::KeyDestroyAes256Gcm
                | BedrockId::KeyDestroyHmacSha256 => {
                    if inputs.len() != 1 {
                        return Err(InterpError::RuntimeError(format!(
                            "{} expected 1 input, got {}",
                            bedrock.name(),
                            inputs.len()
                        ))
                        .into());
                    }
                    let crate::ir::CapLaw::Destroy { target } = bedrock.cap_law() else {
                        unreachable!()
                    };
                    let rcode = res_code(target);
                    let reg = format!("%n{id}_0");
                    let _ = writeln!(
                        out,
                        "  {reg} = call ptr @binaric_cap_close(i64 {rcode}, i64 {})",
                        inputs[0]
                    );
                    vec![reg]
                }
                BedrockId::FsOpen => {
                    if inputs.len() != 3 {
                        return Err(InterpError::RuntimeError(format!(
                            "FsOpen expected 3 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let sum_reg = format!("%n{id}_1");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_fs_open(i64 {}, ptr {}, i64 {}, ptr %bx{id}_sum)",
                        inputs[0], inputs[1], inputs[2]
                    );
                    let _ = writeln!(out, "  {sum_reg} = load ptr, ptr %bx{id}_sum");
                    vec![cap_reg, sum_reg]
                }
                BedrockId::FsSubdir => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "FsSubdir expected 2 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let sum_reg = format!("%n{id}_1");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_fs_subdir(i64 {}, ptr {}, ptr %bx{id}_sum)",
                        inputs[0], inputs[1]
                    );
                    let _ = writeln!(out, "  {sum_reg} = load ptr, ptr %bx{id}_sum");
                    vec![cap_reg, sum_reg]
                }
                BedrockId::FsRead => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "FsRead expected 2 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let data_reg = format!("%n{id}_2");
                    let err_reg = format!("%n{id}_3");
                    let ok_raw = format!("%bx{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_fs_read(i64 {}, i64 {}, ptr %bx{id}_ok, ptr %bx{id}_data, ptr %bx{id}_err)",
                        inputs[0], inputs[1]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {data_reg} = load ptr, ptr %bx{id}_data");
                    let _ = writeln!(out, "  {err_reg} = load i64, ptr %bx{id}_err");
                    vec![cap_reg, ok_reg, data_reg, err_reg]
                }
                BedrockId::FsWrite => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "FsWrite expected 2 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let val_reg = format!("%n{id}_2");
                    let ok_raw = format!("%bx{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_fs_write(i64 {}, ptr {}, ptr %bx{id}_ok, ptr %bx{id}_val)",
                        inputs[0], inputs[1]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {val_reg} = load i64, ptr %bx{id}_val");
                    vec![cap_reg, ok_reg, val_reg]
                }
                BedrockId::FsSync => {
                    if inputs.len() != 1 {
                        return Err(InterpError::RuntimeError(format!(
                            "FsSync expected 1 input, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let val_reg = format!("%n{id}_2");
                    let ok_raw = format!("%bx{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_fs_sync(i64 {}, ptr %bx{id}_ok, ptr %bx{id}_val)",
                        inputs[0]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {val_reg} = load i64, ptr %bx{id}_val");
                    vec![cap_reg, ok_reg, val_reg]
                }
                BedrockId::FsStat => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "FsStat expected 2 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let sz_reg = format!("%n{id}_2");
                    let kind_reg = format!("%n{id}_3");
                    let err_reg = format!("%n{id}_4");
                    let ok_raw = format!("%bx{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_fs_stat(i64 {}, ptr {}, ptr %bx{id}_ok, ptr %bx{id}_sz, ptr %bx{id}_kind, ptr %bx{id}_err)",
                        inputs[0], inputs[1]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {sz_reg} = load i64, ptr %bx{id}_sz");
                    let _ = writeln!(out, "  {kind_reg} = load i64, ptr %bx{id}_kind");
                    let _ = writeln!(out, "  {err_reg} = load i64, ptr %bx{id}_err");
                    vec![cap_reg, ok_reg, sz_reg, kind_reg, err_reg]
                }
                BedrockId::FsStatV2 => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "FsStatV2 expected 2 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let sz_reg = format!("%n{id}_2");
                    let kind_reg = format!("%n{id}_3");
                    let mtime_reg = format!("%n{id}_4");
                    let err_reg = format!("%n{id}_5");
                    let ok_raw = format!("%bx{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_fs_stat2(i64 {}, ptr {}, ptr %bx{id}_ok, ptr %bx{id}_sz, ptr %bx{id}_kind, ptr %bx{id}_mtime, ptr %bx{id}_err)",
                        inputs[0], inputs[1]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {sz_reg} = load i64, ptr %bx{id}_sz");
                    let _ = writeln!(out, "  {kind_reg} = load i64, ptr %bx{id}_kind");
                    let _ = writeln!(out, "  {mtime_reg} = load i64, ptr %bx{id}_mtime");
                    let _ = writeln!(out, "  {err_reg} = load i64, ptr %bx{id}_err");
                    vec![cap_reg, ok_reg, sz_reg, kind_reg, mtime_reg, err_reg]
                }
                BedrockId::ConnPeerAddr => {
                    if inputs.len() != 1 {
                        return Err(InterpError::RuntimeError(format!(
                            "ConnPeerAddr expected 1 input, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let ip_reg = format!("%n{id}_2");
                    let port_reg = format!("%n{id}_3");
                    let err_reg = format!("%n{id}_4");
                    let ok_raw = format!("%bx{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_conn_peer_addr(i64 {}, ptr %bx{id}_ok, ptr %bx{id}_data, ptr %bx{id}_port, ptr %bx{id}_err)",
                        inputs[0]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {ip_reg} = load ptr, ptr %bx{id}_data");
                    let _ = writeln!(out, "  {port_reg} = load i64, ptr %bx{id}_port");
                    let _ = writeln!(out, "  {err_reg} = load i64, ptr %bx{id}_err");
                    vec![cap_reg, ok_reg, ip_reg, port_reg, err_reg]
                }
                BedrockId::ConnSetTimeouts => {
                    if inputs.len() != 3 {
                        return Err(InterpError::RuntimeError(format!(
                            "ConnSetTimeouts expected 3 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let err_reg = format!("%n{id}_2");
                    let ok_raw = format!("%bx{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_conn_set_timeouts(i64 {}, i64 {}, i64 {}, ptr %bx{id}_ok, ptr %bx{id}_val)",
                        inputs[0], inputs[1], inputs[2]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {err_reg} = load i64, ptr %bx{id}_val");
                    vec![cap_reg, ok_reg, err_reg]
                }
                BedrockId::ConnSetDeadline => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "ConnSetDeadline expected 2 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let err_reg = format!("%n{id}_2");
                    let ok_raw = format!("%bx{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_conn_set_deadline(i64 {}, i64 {}, ptr %bx{id}_ok, ptr %bx{id}_val)",
                        inputs[0], inputs[1]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {err_reg} = load i64, ptr %bx{id}_val");
                    vec![cap_reg, ok_reg, err_reg]
                }
                BedrockId::GzipCompress | BedrockId::GzipDecompress | BedrockId::InflateRaw => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "{} expected 2 inputs, got {}",
                            bedrock.name(),
                            inputs.len()
                        ))
                        .into());
                    }
                    let ok_reg = format!("%n{id}_0");
                    let data_reg = format!("%n{id}_1");
                    let err_reg = format!("%n{id}_2");
                    let ok_raw = format!("%bx{id}_oraw");
                    let sym = match bedrock {
                        BedrockId::GzipCompress => "binaric_gzip_compress",
                        BedrockId::InflateRaw => "binaric_inflate_raw",
                        _ => "binaric_gzip_decompress",
                    };
                    let _ = writeln!(
                        out,
                        "  call void @{sym}(ptr {}, i64 {}, ptr %bx{id}_ok, ptr %bx{id}_data, ptr %bx{id}_err)",
                        inputs[0], inputs[1]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {data_reg} = load ptr, ptr %bx{id}_data");
                    let _ = writeln!(out, "  {err_reg} = load i64, ptr %bx{id}_err");
                    vec![ok_reg, data_reg, err_reg]
                }
                BedrockId::Crc32 => {
                    if inputs.len() != 1 {
                        return Err(InterpError::RuntimeError(format!(
                            "crc32 expected 1 input, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let sum_reg = format!("%n{id}_0");
                    let _ = writeln!(
                        out,
                        "  {sum_reg} = call i64 @binaric_crc32(ptr {})",
                        inputs[0]
                    );
                    vec![sum_reg]
                }
                BedrockId::Blake3 => {
                    if inputs.len() != 1 {
                        return Err(InterpError::RuntimeError(format!(
                            "blake3 expected 1 input, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let digest_reg = format!("%n{id}_0");
                    let _ = writeln!(
                        out,
                        "  {digest_reg} = call ptr @binaric_blake3(ptr {})",
                        inputs[0]
                    );
                    vec![digest_reg]
                }
                BedrockId::FsLock => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "FsLock expected 2 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let err_reg = format!("%n{id}_2");
                    let ok_raw = format!("%bx{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_fs_lock(i64 {}, i64 {}, ptr %bx{id}_ok, ptr %bx{id}_val)",
                        inputs[0], inputs[1]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {err_reg} = load i64, ptr %bx{id}_val");
                    vec![cap_reg, ok_reg, err_reg]
                }
                BedrockId::FsSyncDir => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "FsSyncDir expected 2 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let err_reg = format!("%n{id}_2");
                    let ok_raw = format!("%bx{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_fs_sync_dir(i64 {}, ptr {}, ptr %bx{id}_ok, ptr %bx{id}_val)",
                        inputs[0], inputs[1]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {err_reg} = load i64, ptr %bx{id}_val");
                    vec![cap_reg, ok_reg, err_reg]
                }
                BedrockId::ConnShutdown => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "ConnShutdown expected 2 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let err_reg = format!("%n{id}_2");
                    let ok_raw = format!("%bx{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_conn_shutdown(i64 {}, i64 {}, ptr %bx{id}_ok, ptr %bx{id}_val)",
                        inputs[0], inputs[1]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {err_reg} = load i64, ptr %bx{id}_val");
                    vec![cap_reg, ok_reg, err_reg]
                }
                BedrockId::FsList => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "FsList expected 2 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let data_reg = format!("%n{id}_2");
                    let err_reg = format!("%n{id}_3");
                    let ok_raw = format!("%bx{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_fs_list(i64 {}, ptr {}, ptr %bx{id}_ok, ptr %bx{id}_data, ptr %bx{id}_err)",
                        inputs[0], inputs[1]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {data_reg} = load ptr, ptr %bx{id}_data");
                    let _ = writeln!(out, "  {err_reg} = load i64, ptr %bx{id}_err");
                    vec![cap_reg, ok_reg, data_reg, err_reg]
                }
                BedrockId::FsRemove => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "FsRemove expected 2 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let val_reg = format!("%n{id}_2");
                    let ok_raw = format!("%bx{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_fs_remove(i64 {}, ptr {}, ptr %bx{id}_ok, ptr %bx{id}_val)",
                        inputs[0], inputs[1]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {val_reg} = load i64, ptr %bx{id}_val");
                    vec![cap_reg, ok_reg, val_reg]
                }
                BedrockId::FsRename => {
                    if inputs.len() != 3 {
                        return Err(InterpError::RuntimeError(format!(
                            "FsRename expected 3 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let val_reg = format!("%n{id}_2");
                    let ok_raw = format!("%bx{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_fs_rename(i64 {}, ptr {}, ptr {}, ptr %bx{id}_ok, ptr %bx{id}_val)",
                        inputs[0], inputs[1], inputs[2]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {val_reg} = load i64, ptr %bx{id}_val");
                    vec![cap_reg, ok_reg, val_reg]
                }
                BedrockId::FsMkdir => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "FsMkdir expected 2 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let val_reg = format!("%n{id}_2");
                    let ok_raw = format!("%bx{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_fs_mkdir(i64 {}, ptr {}, ptr %bx{id}_ok, ptr %bx{id}_val)",
                        inputs[0], inputs[1]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {val_reg} = load i64, ptr %bx{id}_val");
                    vec![cap_reg, ok_reg, val_reg]
                }
                BedrockId::NetResolve => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "NetResolve expected 2 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let data_reg = format!("%n{id}_2");
                    let err_reg = format!("%n{id}_3");
                    let ok_raw = format!("%bx{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_net_resolve(i64 {}, ptr {}, ptr %bx{id}_ok, ptr %bx{id}_data, ptr %bx{id}_err)",
                        inputs[0], inputs[1]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {data_reg} = load ptr, ptr %bx{id}_data");
                    let _ = writeln!(out, "  {err_reg} = load i64, ptr %bx{id}_err");
                    vec![cap_reg, ok_reg, data_reg, err_reg]
                }
                BedrockId::NetConnect => {
                    if inputs.len() != 3 {
                        return Err(InterpError::RuntimeError(format!(
                            "NetConnect expected 3 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let sum_reg = format!("%n{id}_1");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_net_connect(i64 {}, ptr {}, i64 {}, ptr %bx{id}_sum)",
                        inputs[0], inputs[1], inputs[2]
                    );
                    let _ = writeln!(out, "  {sum_reg} = load ptr, ptr %bx{id}_sum");
                    vec![cap_reg, sum_reg]
                }
                BedrockId::NetConnectTimeout => {
                    if inputs.len() != 4 {
                        return Err(InterpError::RuntimeError(format!(
                            "NetConnectTimeout expected 4 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let sum_reg = format!("%n{id}_1");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_net_connect_timeout(i64 {}, ptr {}, i64 {}, i64 {}, ptr %bx{id}_sum)",
                        inputs[0], inputs[1], inputs[2], inputs[3]
                    );
                    let _ = writeln!(out, "  {sum_reg} = load ptr, ptr %bx{id}_sum");
                    vec![cap_reg, sum_reg]
                }
                BedrockId::NetListen => {
                    if inputs.len() != 3 {
                        return Err(InterpError::RuntimeError(format!(
                            "NetListen expected 3 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let sum_reg = format!("%n{id}_1");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_net_listen(i64 {}, ptr {}, i64 {}, ptr %bx{id}_sum)",
                        inputs[0], inputs[1], inputs[2]
                    );
                    let _ = writeln!(out, "  {sum_reg} = load ptr, ptr %bx{id}_sum");
                    vec![cap_reg, sum_reg]
                }
                BedrockId::NetPing | BedrockId::NetScopedPing => {
                    let cfn = if *bedrock == BedrockId::NetPing {
                        "binaric_net_ping"
                    } else {
                        "binaric_net_scoped_ping"
                    };
                    if inputs.len() != 3 {
                        return Err(InterpError::RuntimeError(format!(
                            "{} expected 3 inputs, got {}",
                            bedrock.name(),
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let rtt_reg = format!("%n{id}_2");
                    let err_reg = format!("%n{id}_3");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @{cfn}(i64 {}, ptr {}, i64 {}, ptr %bx{id}_ok, ptr %bx{id}_rtt, ptr %bx{id}_err)",
                        inputs[0], inputs[1], inputs[2]
                    );
                    let _ = writeln!(out, "  %bx{id}_oraw = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 %bx{id}_oraw, 0");
                    let _ = writeln!(out, "  {rtt_reg} = load i64, ptr %bx{id}_rtt");
                    let _ = writeln!(out, "  {err_reg} = load i64, ptr %bx{id}_err");
                    vec![cap_reg, ok_reg, rtt_reg, err_reg]
                }
                BedrockId::NetAccept => {
                    if inputs.len() != 1 {
                        return Err(InterpError::RuntimeError(format!(
                            "NetAccept expected 1 input, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let sum_reg = format!("%n{id}_1");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_net_accept(i64 {}, ptr %bx{id}_sum)",
                        inputs[0]
                    );
                    let _ = writeln!(out, "  {sum_reg} = load ptr, ptr %bx{id}_sum");
                    vec![cap_reg, sum_reg]
                }
                BedrockId::NetRestrict => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "NetRestrict expected 2 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let sum_reg = format!("%n{id}_1");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_net_restrict(i64 {}, ptr {}, ptr %bx{id}_sum)",
                        inputs[0], inputs[1]
                    );
                    let _ = writeln!(out, "  {sum_reg} = load ptr, ptr %bx{id}_sum");
                    vec![cap_reg, sum_reg]
                }
                BedrockId::NetScopedConnect => {
                    if inputs.len() != 3 {
                        return Err(InterpError::RuntimeError(format!(
                            "NetScopedConnect expected 3 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let sum_reg = format!("%n{id}_1");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_net_scoped_connect(i64 {}, ptr {}, i64 {}, ptr %bx{id}_sum)",
                        inputs[0], inputs[1], inputs[2]
                    );
                    let _ = writeln!(out, "  {sum_reg} = load ptr, ptr %bx{id}_sum");
                    vec![cap_reg, sum_reg]
                }
                BedrockId::NetScopedConnectTimeout => {
                    if inputs.len() != 4 {
                        return Err(InterpError::RuntimeError(format!(
                            "NetScopedConnectTimeout expected 4 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let sum_reg = format!("%n{id}_1");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_net_scoped_connect_timeout(i64 {}, ptr {}, i64 {}, i64 {}, ptr %bx{id}_sum)",
                        inputs[0], inputs[1], inputs[2], inputs[3]
                    );
                    let _ = writeln!(out, "  {sum_reg} = load ptr, ptr %bx{id}_sum");
                    vec![cap_reg, sum_reg]
                }
                BedrockId::ConnRead => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "ConnRead expected 2 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let data_reg = format!("%n{id}_2");
                    let err_reg = format!("%n{id}_3");
                    let ok_raw = format!("%bx{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_conn_read(i64 {}, i64 {}, ptr %bx{id}_ok, ptr %bx{id}_data, ptr %bx{id}_err)",
                        inputs[0], inputs[1]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {data_reg} = load ptr, ptr %bx{id}_data");
                    let _ = writeln!(out, "  {err_reg} = load i64, ptr %bx{id}_err");
                    vec![cap_reg, ok_reg, data_reg, err_reg]
                }
                BedrockId::ConnWrite => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "ConnWrite expected 2 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let val_reg = format!("%n{id}_2");
                    let ok_raw = format!("%bx{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_conn_write(i64 {}, ptr {}, ptr %bx{id}_ok, ptr %bx{id}_val)",
                        inputs[0], inputs[1]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {val_reg} = load i64, ptr %bx{id}_val");
                    vec![cap_reg, ok_reg, val_reg]
                }
                BedrockId::UdpSend => {
                    if inputs.len() != 4 {
                        return Err(InterpError::RuntimeError(format!(
                            "UdpSend expected 4 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let val_reg = format!("%n{id}_2");
                    let ok_raw = format!("%bx{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_udp_send(i64 {}, ptr {}, i64 {}, ptr {}, ptr %bx{id}_ok, ptr %bx{id}_val)",
                        inputs[0], inputs[1], inputs[2], inputs[3]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {val_reg} = load i64, ptr %bx{id}_val");
                    vec![cap_reg, ok_reg, val_reg]
                }
                BedrockId::UdpRecv => {
                    if inputs.len() != 5 {
                        return Err(InterpError::RuntimeError(format!(
                            "UdpRecv expected 5 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let data_reg = format!("%n{id}_2");
                    let peer_reg = format!("%n{id}_3");
                    let port_reg = format!("%n{id}_4");
                    let err_reg = format!("%n{id}_5");
                    let ok_raw = format!("%bx{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_udp_recv(i64 {}, ptr {}, i64 {}, i64 {}, i64 {}, ptr %bx{id}_ok, ptr %bx{id}_data, ptr %bx{id}_peer, ptr %bx{id}_port, ptr %bx{id}_err)",
                        inputs[0], inputs[1], inputs[2], inputs[3], inputs[4]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {data_reg} = load ptr, ptr %bx{id}_data");
                    let _ = writeln!(out, "  {peer_reg} = load ptr, ptr %bx{id}_peer");
                    let _ = writeln!(out, "  {port_reg} = load i64, ptr %bx{id}_port");
                    let _ = writeln!(out, "  {err_reg} = load i64, ptr %bx{id}_err");
                    vec![cap_reg, ok_reg, data_reg, peer_reg, port_reg, err_reg]
                }
                BedrockId::RandomBytes => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "RandomBytes expected 2 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let data_reg = format!("%n{id}_2");
                    let err_reg = format!("%n{id}_3");
                    let ok_raw = format!("%bx{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_crypto_random_bytes(i64 {}, i64 {}, ptr %bx{id}_ok, ptr %bx{id}_data, ptr %bx{id}_err)",
                        inputs[0], inputs[1]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {data_reg} = load ptr, ptr %bx{id}_data");
                    let _ = writeln!(out, "  {err_reg} = load i64, ptr %bx{id}_err");
                    vec![cap_reg, ok_reg, data_reg, err_reg]
                }
                BedrockId::Sha256 => {
                    if inputs.len() != 1 {
                        return Err(InterpError::RuntimeError(format!(
                            "Sha256 expected 1 input, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let reg = format!("%n{id}_0");
                    let _ = writeln!(
                        out,
                        "  {reg} = call ptr @binaric_crypto_sha256(ptr {})",
                        inputs[0]
                    );
                    vec![reg]
                }
                BedrockId::KeygenMlDsa87 => {
                    if inputs.len() != 1 {
                        return Err(InterpError::RuntimeError(format!(
                            "KeygenMlDsa87 expected 1 input, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let sum_reg = format!("%n{id}_1");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_crypto_keygen_mldsa87(i64 {}, ptr %bx{id}_sum)",
                        inputs[0]
                    );
                    let _ = writeln!(out, "  {sum_reg} = load ptr, ptr %bx{id}_sum");
                    vec![cap_reg, sum_reg]
                }
                BedrockId::SignMlDsa87 => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "SignMlDsa87 expected 2 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let sig_reg = format!("%n{id}_2");
                    let err_reg = format!("%n{id}_3");
                    let ok_raw = format!("%bx{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_crypto_sign_mldsa87(i64 {}, ptr {}, ptr %bx{id}_ok, ptr %bx{id}_data, ptr %bx{id}_err)",
                        inputs[0], inputs[1]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {sig_reg} = load ptr, ptr %bx{id}_data");
                    let _ = writeln!(out, "  {err_reg} = load i64, ptr %bx{id}_err");
                    vec![cap_reg, ok_reg, sig_reg, err_reg]
                }
                BedrockId::SignMlDsa87Ctx => {
                    if inputs.len() != 3 {
                        return Err(InterpError::RuntimeError(format!(
                            "SignMlDsa87Ctx expected 3 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let sig_reg = format!("%n{id}_2");
                    let err_reg = format!("%n{id}_3");
                    let ok_raw = format!("%bx{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_crypto_sign_mldsa87_ctx(i64 {}, ptr {}, ptr {}, ptr %bx{id}_ok, ptr %bx{id}_data, ptr %bx{id}_err)",
                        inputs[0], inputs[1], inputs[2]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {sig_reg} = load ptr, ptr %bx{id}_data");
                    let _ = writeln!(out, "  {err_reg} = load i64, ptr %bx{id}_err");
                    vec![cap_reg, ok_reg, sig_reg, err_reg]
                }
                BedrockId::VerifyMlDsa87 => {
                    if inputs.len() != 3 {
                        return Err(InterpError::RuntimeError(format!(
                            "VerifyMlDsa87 expected 3 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let raw_reg = format!("%bx{id}_vraw");
                    let bool_reg = format!("%n{id}_0");
                    let _ = writeln!(
                        out,
                        "  {raw_reg} = call i64 @binaric_crypto_verify_mldsa87(ptr {}, ptr {}, ptr {})",
                        inputs[0], inputs[1], inputs[2]
                    );
                    let _ = writeln!(out, "  {bool_reg} = icmp ne i64 {raw_reg}, 0");
                    vec![bool_reg]
                }
                BedrockId::VerifyMlDsa87Ctx => {
                    if inputs.len() != 4 {
                        return Err(InterpError::RuntimeError(format!(
                            "VerifyMlDsa87Ctx expected 4 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let raw_reg = format!("%bx{id}_vraw");
                    let bool_reg = format!("%n{id}_0");
                    let _ = writeln!(
                        out,
                        "  {raw_reg} = call i64 @binaric_crypto_verify_mldsa87_ctx(ptr {}, ptr {}, ptr {}, ptr {})",
                        inputs[0], inputs[1], inputs[2], inputs[3]
                    );
                    let _ = writeln!(out, "  {bool_reg} = icmp ne i64 {raw_reg}, 0");
                    vec![bool_reg]
                }
                BedrockId::KeygenEd25519 => {
                    if inputs.len() != 1 {
                        return Err(InterpError::RuntimeError(format!(
                            "KeygenEd25519 expected 1 input, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let sum_reg = format!("%n{id}_1");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_crypto_keygen_ed25519(i64 {}, ptr %bx{id}_sum)",
                        inputs[0]
                    );
                    let _ = writeln!(out, "  {sum_reg} = load ptr, ptr %bx{id}_sum");
                    vec![cap_reg, sum_reg]
                }
                BedrockId::SignEd25519 => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "SignEd25519 expected 2 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let sig_reg = format!("%n{id}_2");
                    let err_reg = format!("%n{id}_3");
                    let ok_raw = format!("%bx{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_crypto_sign_ed25519(i64 {}, ptr {}, ptr %bx{id}_ok, ptr %bx{id}_data, ptr %bx{id}_err)",
                        inputs[0], inputs[1]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {sig_reg} = load ptr, ptr %bx{id}_data");
                    let _ = writeln!(out, "  {err_reg} = load i64, ptr %bx{id}_err");
                    vec![cap_reg, ok_reg, sig_reg, err_reg]
                }
                BedrockId::VerifyEd25519 => {
                    if inputs.len() != 3 {
                        return Err(InterpError::RuntimeError(format!(
                            "VerifyEd25519 expected 3 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let raw_reg = format!("%bx{id}_vraw");
                    let bool_reg = format!("%n{id}_0");
                    let _ = writeln!(
                        out,
                        "  {raw_reg} = call i64 @binaric_crypto_verify_ed25519(ptr {}, ptr {}, ptr {})",
                        inputs[0], inputs[1], inputs[2]
                    );
                    let _ = writeln!(out, "  {bool_reg} = icmp ne i64 {raw_reg}, 0");
                    vec![bool_reg]
                }
                BedrockId::VerifyEcdsaP384 => {
                    if inputs.len() != 3 {
                        return Err(InterpError::RuntimeError(format!(
                            "VerifyEcdsaP384 expected 3 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let raw_reg = format!("%bx{id}_vraw");
                    let bool_reg = format!("%n{id}_0");
                    let _ = writeln!(
                        out,
                        "  {raw_reg} = call i64 @binaric_crypto_verify_ecdsa_p384(ptr {}, ptr {}, ptr {})",
                        inputs[0], inputs[1], inputs[2]
                    );
                    let _ = writeln!(out, "  {bool_reg} = icmp ne i64 {raw_reg}, 0");
                    vec![bool_reg]
                }
                BedrockId::KeygenAes256Gcm => {
                    if inputs.len() != 1 {
                        return Err(InterpError::RuntimeError(format!(
                            "KeygenAes256Gcm expected 1 input, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let sum_reg = format!("%n{id}_1");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_crypto_keygen_aes256gcm(i64 {}, ptr %bx{id}_sum)",
                        inputs[0]
                    );
                    let _ = writeln!(out, "  {sum_reg} = load ptr, ptr %bx{id}_sum");
                    vec![cap_reg, sum_reg]
                }
                BedrockId::AeadSealAes256Gcm => {
                    if inputs.len() != 4 {
                        return Err(InterpError::RuntimeError(format!(
                            "AeadSealAes256Gcm expected 4 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let kcap_reg = format!("%n{id}_0");
                    let ncap_reg = format!("%n{id}_1");
                    let ok_reg = format!("%n{id}_2");
                    let ct_reg = format!("%n{id}_3");
                    let err_reg = format!("%n{id}_4");
                    let ok_raw = format!("%bx{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {kcap_reg} = call i64 @binaric_crypto_aead_seal(i64 {}, i64 {}, ptr {}, ptr {}, ptr %bx{id}_ntok, ptr %bx{id}_ok, ptr %bx{id}_data, ptr %bx{id}_err)",
                        inputs[0], inputs[1], inputs[2], inputs[3]
                    );
                    let _ = writeln!(out, "  {ncap_reg} = load i64, ptr %bx{id}_ntok");
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {ct_reg} = load ptr, ptr %bx{id}_data");
                    let _ = writeln!(out, "  {err_reg} = load i64, ptr %bx{id}_err");
                    vec![kcap_reg, ncap_reg, ok_reg, ct_reg, err_reg]
                }
                BedrockId::AeadOpenAes256Gcm => {
                    if inputs.len() != 3 {
                        return Err(InterpError::RuntimeError(format!(
                            "AeadOpenAes256Gcm expected 3 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let pt_reg = format!("%n{id}_2");
                    let err_reg = format!("%n{id}_3");
                    let ok_raw = format!("%bx{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_crypto_aead_open(i64 {}, ptr {}, ptr {}, ptr %bx{id}_ok, ptr %bx{id}_data, ptr %bx{id}_err)",
                        inputs[0], inputs[1], inputs[2]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {pt_reg} = load ptr, ptr %bx{id}_data");
                    let _ = writeln!(out, "  {err_reg} = load i64, ptr %bx{id}_err");
                    vec![cap_reg, ok_reg, pt_reg, err_reg]
                }
                BedrockId::KeygenHmacSha256 => {
                    if inputs.len() != 1 {
                        return Err(InterpError::RuntimeError(format!(
                            "KeygenHmacSha256 expected 1 input, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let sum_reg = format!("%n{id}_1");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_crypto_keygen_hmac_sha256(i64 {}, ptr %bx{id}_sum)",
                        inputs[0]
                    );
                    let _ = writeln!(out, "  {sum_reg} = load ptr, ptr %bx{id}_sum");
                    vec![cap_reg, sum_reg]
                }
                BedrockId::HmacSha256Sign => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "HmacSha256Sign expected 2 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let tag_reg = format!("%n{id}_2");
                    let err_reg = format!("%n{id}_3");
                    let ok_raw = format!("%bx{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_crypto_hmac_sha256_sign(i64 {}, ptr {}, ptr %bx{id}_ok, ptr %bx{id}_data, ptr %bx{id}_err)",
                        inputs[0], inputs[1]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {tag_reg} = load ptr, ptr %bx{id}_data");
                    let _ = writeln!(out, "  {err_reg} = load i64, ptr %bx{id}_err");
                    vec![cap_reg, ok_reg, tag_reg, err_reg]
                }
                BedrockId::HmacSha256Verify => {
                    if inputs.len() != 3 {
                        return Err(InterpError::RuntimeError(format!(
                            "HmacSha256Verify expected 3 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let ok_raw = format!("%bx{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_crypto_hmac_sha256_verify(i64 {}, ptr {}, ptr {}, ptr %bx{id}_ok)",
                        inputs[0], inputs[1], inputs[2]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    vec![cap_reg, ok_reg]
                }
                BedrockId::Sha384 | BedrockId::Sha512 => {
                    if inputs.len() != 1 {
                        return Err(InterpError::RuntimeError(format!(
                            "{} expected 1 input, got {}",
                            bedrock.name(),
                            inputs.len()
                        ))
                        .into());
                    }
                    let reg = format!("%n{id}_0");
                    let _ = writeln!(
                        out,
                        "  {reg} = call ptr @binaric_crypto_{}(ptr {})",
                        bedrock.name(),
                        inputs[0]
                    );
                    vec![reg]
                }
                BedrockId::KeygenHmacSha384
                | BedrockId::KeygenHmacSha512
                | BedrockId::KeygenMlKem1024
                | BedrockId::KeygenEcdsaP384 => {
                    if inputs.len() != 1 {
                        return Err(InterpError::RuntimeError(format!(
                            "{} expected 1 input, got {}",
                            bedrock.name(),
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let sum_reg = format!("%n{id}_1");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_crypto_{}(i64 {}, ptr %bx{id}_sum)",
                        bedrock.name(),
                        inputs[0]
                    );
                    let _ = writeln!(out, "  {sum_reg} = load ptr, ptr %bx{id}_sum");
                    vec![cap_reg, sum_reg]
                }
                BedrockId::HmacSha384Sign
                | BedrockId::HmacSha512Sign
                | BedrockId::SignEcdsaP384 => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "{} expected 2 inputs, got {}",
                            bedrock.name(),
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let tag_reg = format!("%n{id}_2");
                    let err_reg = format!("%n{id}_3");
                    let ok_raw = format!("%bx{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_crypto_{}(i64 {}, ptr {}, ptr %bx{id}_ok, ptr %bx{id}_data, ptr %bx{id}_err)",
                        bedrock.name(),
                        inputs[0],
                        inputs[1]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {tag_reg} = load ptr, ptr %bx{id}_data");
                    let _ = writeln!(out, "  {err_reg} = load i64, ptr %bx{id}_err");
                    vec![cap_reg, ok_reg, tag_reg, err_reg]
                }
                BedrockId::HmacSha384Verify | BedrockId::HmacSha512Verify => {
                    if inputs.len() != 3 {
                        return Err(InterpError::RuntimeError(format!(
                            "{} expected 3 inputs, got {}",
                            bedrock.name(),
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let ok_raw = format!("%bx{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_crypto_{}(i64 {}, ptr {}, ptr {}, ptr %bx{id}_ok)",
                        bedrock.name(),
                        inputs[0],
                        inputs[1],
                        inputs[2]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    vec![cap_reg, ok_reg]
                }
                // v0.19a direct total destructors: same shape as `Total(..)`.
                BedrockId::KeyDestroyHmacSha384
                | BedrockId::KeyDestroyHmacSha512
                | BedrockId::KeyDestroyMlKem1024
                | BedrockId::KeyDestroyKdfSecret
                | BedrockId::KeyDestroyEcdsaP384 => {
                    if inputs.len() != 1 {
                        return Err(InterpError::RuntimeError(format!(
                            "{} expected 1 input, got {}",
                            bedrock.name(),
                            inputs.len()
                        ))
                        .into());
                    }
                    let crate::ir::CapLaw::DestroyTotal { target } = bedrock.cap_law() else {
                        unreachable!()
                    };
                    let rcode = res_code(target);
                    let ok_reg = format!("%n{id}_0");
                    let err_reg = format!("%n{id}_1");
                    let _ = writeln!(
                        out,
                        "  {err_reg} = call i64 @binaric_cap_close_total(i64 {rcode}, i64 {})",
                        inputs[0]
                    );
                    let _ = writeln!(out, "  {ok_reg} = icmp eq i64 {err_reg}, 0");
                    vec![ok_reg, err_reg]
                }
                BedrockId::MlKem1024Encap | BedrockId::MlKem1024Decap => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "{} expected 2 inputs, got {}",
                            bedrock.name(),
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let sum_reg = format!("%n{id}_1");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_crypto_{}(i64 {}, ptr {}, ptr %bx{id}_sum)",
                        bedrock.name(),
                        inputs[0],
                        inputs[1]
                    );
                    let _ = writeln!(out, "  {sum_reg} = load ptr, ptr %bx{id}_sum");
                    vec![cap_reg, sum_reg]
                }
                BedrockId::HkdfSha384DeriveAes256Gcm
                | BedrockId::HkdfSha384DeriveHmacSha384
                | BedrockId::HkdfSha512DeriveHmacSha512
                | BedrockId::HkdfSha384DeriveKdfSecret => {
                    if inputs.len() != 3 {
                        return Err(InterpError::RuntimeError(format!(
                            "{} expected 3 inputs, got {}",
                            bedrock.name(),
                            inputs.len()
                        ))
                        .into());
                    }
                    let (kind, _) = crate::interp::hkdf_kind(*bedrock).expect("hkdf bedrock");
                    let cap_reg = format!("%n{id}_0");
                    let sum_reg = format!("%n{id}_1");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_crypto_hkdf_derive(i64 {kind}, i64 {}, ptr {}, ptr {}, ptr %bx{id}_sum)",
                        inputs[0], inputs[1], inputs[2]
                    );
                    let _ = writeln!(out, "  {sum_reg} = load ptr, ptr %bx{id}_sum");
                    vec![cap_reg, sum_reg]
                }
                // v0.19b `key_open_<alg>`: `(Cap<KeyStore>, Str slot) -> (Cap<KeyStore>, Sum)`.
                BedrockId::KeyOpen(alg) => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "{} expected 2 inputs, got {}",
                            bedrock.name(),
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let sum_reg = format!("%n{id}_1");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_crypto_key_open(i64 {}, i64 {}, ptr {}, ptr %bx{id}_sum)",
                        alg.wire_param(),
                        inputs[0],
                        inputs[1]
                    );
                    let _ = writeln!(out, "  {sum_reg} = load ptr, ptr %bx{id}_sum");
                    vec![cap_reg, sum_reg]
                }
                // v0.19b `key_release_<alg>/2`: same shape as a total destroy.
                BedrockId::KeyRelease(alg) => {
                    if inputs.len() != 1 {
                        return Err(InterpError::RuntimeError(format!(
                            "{} expected 1 input, got {}",
                            bedrock.name(),
                            inputs.len()
                        ))
                        .into());
                    }
                    let rcode = res_code(ResourceId::Key(*alg));
                    let ok_reg = format!("%n{id}_0");
                    let err_reg = format!("%n{id}_1");
                    let _ = writeln!(
                        out,
                        "  {err_reg} = call i64 @binaric_crypto_key_release(i64 {rcode}, i64 {})",
                        inputs[0]
                    );
                    let _ = writeln!(out, "  {ok_reg} = icmp eq i64 {err_reg}, 0");
                    vec![ok_reg, err_reg]
                }
                BedrockId::TlsConnect => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "TlsConnect expected 2 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let sum_reg = format!("%n{id}_1");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_tls_connect(i64 {}, ptr {}, ptr %bx{id}_sum)",
                        inputs[0], inputs[1]
                    );
                    let _ = writeln!(out, "  {sum_reg} = load ptr, ptr %bx{id}_sum");
                    vec![cap_reg, sum_reg]
                }
                BedrockId::TlsAccept => {
                    if inputs.len() != 1 {
                        return Err(InterpError::RuntimeError(format!(
                            "TlsAccept expected 1 input, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let sum_reg = format!("%n{id}_1");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_tls_accept(i64 {}, ptr %bx{id}_sum)",
                        inputs[0]
                    );
                    let _ = writeln!(out, "  {sum_reg} = load ptr, ptr %bx{id}_sum");
                    vec![cap_reg, sum_reg]
                }
                // v0.20a `tls_accept_with_key`: `(Conn, Key<EcdsaP384>, pem) -> (Conn, Key, Sum)`.
                BedrockId::TlsAcceptWithKey => {
                    if inputs.len() != 3 {
                        return Err(InterpError::RuntimeError(format!(
                            "TlsAcceptWithKey expected 3 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let sum_reg = format!("%n{id}_2");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_tls_accept_with_key(i64 {}, i64 {}, ptr {}, ptr %bx{id}_sum)",
                        inputs[0], inputs[1], inputs[2]
                    );
                    let _ = writeln!(out, "  {sum_reg} = load ptr, ptr %bx{id}_sum");
                    vec![cap_reg, inputs[1].clone(), sum_reg]
                }
                BedrockId::TlsRead => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "TlsRead expected 2 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let data_reg = format!("%n{id}_2");
                    let err_reg = format!("%n{id}_3");
                    let ok_raw = format!("%bx{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_tls_read(i64 {}, i64 {}, ptr %bx{id}_ok, ptr %bx{id}_data, ptr %bx{id}_err)",
                        inputs[0], inputs[1]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {data_reg} = load ptr, ptr %bx{id}_data");
                    let _ = writeln!(out, "  {err_reg} = load i64, ptr %bx{id}_err");
                    vec![cap_reg, ok_reg, data_reg, err_reg]
                }
                BedrockId::TlsWrite => {
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "TlsWrite expected 2 inputs, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let val_reg = format!("%n{id}_2");
                    let ok_raw = format!("%bx{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_tls_write(i64 {}, ptr {}, ptr %bx{id}_ok, ptr %bx{id}_val)",
                        inputs[0], inputs[1]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {val_reg} = load i64, ptr %bx{id}_val");
                    vec![cap_reg, ok_reg, val_reg]
                }
                BedrockId::ChanNew => {
                    if inputs.len() != 1 {
                        return Err(InterpError::RuntimeError(format!(
                            "ChanNew expected 1 input, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let sum_reg = format!("%n{id}_1");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_chan_new(i64 {}, ptr %bx{id}_sum)",
                        inputs[0]
                    );
                    let _ = writeln!(out, "  {sum_reg} = load ptr, ptr %bx{id}_sum");
                    vec![cap_reg, sum_reg]
                }
                BedrockId::TxDup => {
                    if inputs.len() != 1 {
                        return Err(InterpError::RuntimeError(format!(
                            "TxDup expected 1 input, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let sum_reg = format!("%n{id}_1");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_tx_dup(i64 {}, ptr %bx{id}_sum)",
                        inputs[0]
                    );
                    let _ = writeln!(out, "  {sum_reg} = load ptr, ptr %bx{id}_sum");
                    vec![cap_reg, sum_reg]
                }
                BedrockId::RxDup => {
                    if inputs.len() != 1 {
                        return Err(InterpError::RuntimeError(format!(
                            "RxDup expected 1 input, got {}",
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let sum_reg = format!("%n{id}_1");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_rx_dup(i64 {}, ptr %bx{id}_sum)",
                        inputs[0]
                    );
                    let _ = writeln!(out, "  {sum_reg} = load ptr, ptr %bx{id}_sum");
                    vec![cap_reg, sum_reg]
                }
                BedrockId::ChanSend | BedrockId::ChanSendWait => {
                    let cfn = if *bedrock == BedrockId::ChanSendWait {
                        "binaric_chan_send_wait"
                    } else {
                        "binaric_chan_send"
                    };
                    if inputs.len() != 2 {
                        return Err(InterpError::RuntimeError(format!(
                            "{} expected 2 inputs, got {}",
                            bedrock.name(),
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let err_reg = format!("%n{id}_2");
                    let ok_raw = format!("%bx{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @{cfn}(i64 {}, ptr {}, ptr %bx{id}_ok, ptr %bx{id}_val)",
                        inputs[0], inputs[1]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {err_reg} = load i64, ptr %bx{id}_val");
                    vec![cap_reg, ok_reg, err_reg]
                }
                BedrockId::ChanRecv | BedrockId::ChanTryRecv => {
                    if inputs.len() != 1 {
                        return Err(InterpError::RuntimeError(format!(
                            "{} expected 1 input, got {}",
                            bedrock.name(),
                            inputs.len()
                        ))
                        .into());
                    }
                    let cap_reg = format!("%n{id}_0");
                    let ok_reg = format!("%n{id}_1");
                    let data_reg = format!("%n{id}_2");
                    let err_reg = format!("%n{id}_3");
                    let ok_raw = format!("%bx{id}_oraw");
                    let _ = writeln!(
                        out,
                        "  {cap_reg} = call i64 @binaric_{}(i64 {}, ptr %bx{id}_ok, ptr %bx{id}_data, ptr %bx{id}_err)",
                        bedrock.name(),
                        inputs[0]
                    );
                    let _ = writeln!(out, "  {ok_raw} = load i64, ptr %bx{id}_ok");
                    let _ = writeln!(out, "  {ok_reg} = icmp ne i64 {ok_raw}, 0");
                    let _ = writeln!(out, "  {data_reg} = load ptr, ptr %bx{id}_data");
                    let _ = writeln!(out, "  {err_reg} = load i64, ptr %bx{id}_err");
                    vec![cap_reg, ok_reg, data_reg, err_reg]
                }
            },
            NodeKind::Call {
                target,
                arg_types,
                result_types,
                ..
            } => {
                if inputs.len() != arg_types.len() {
                    return Err(InterpError::RuntimeError(format!(
                        "Call {nid:?} expected {} inputs, got {}",
                        arg_types.len(),
                        inputs.len()
                    ))
                    .into());
                }
                let args_formatted: Vec<String> = arg_types
                    .iter()
                    .zip(inputs.iter())
                    .map(|(ty, val)| format!("{} {val}", llvm_ty(ty)))
                    .collect();
                let fn_name = format!("@binaric_fn_{}", target.to_hex());
                match result_types.len() {
                    0 => {
                        let _ =
                            writeln!(out, "  call void {fn_name}({})", args_formatted.join(", "));
                        Vec::new()
                    }
                    1 => {
                        let reg = format!("%n{id}_0");
                        let ret_ty = llvm_ty(&result_types[0]);
                        let _ = writeln!(
                            out,
                            "  {reg} = call {ret_ty} {fn_name}({})",
                            args_formatted.join(", ")
                        );
                        vec![reg]
                    }
                    n => {
                        let ret_ty = llvm_ret_ty(result_types);
                        let struct_reg = format!("%n{id}_ret");
                        let _ = writeln!(
                            out,
                            "  {struct_reg} = call {ret_ty} {fn_name}({})",
                            args_formatted.join(", ")
                        );
                        let mut res = Vec::with_capacity(n);
                        for i in 0..n {
                            let reg = format!("%n{id}_{i}");
                            let _ =
                                writeln!(out, "  {reg} = extractvalue {ret_ty} {struct_reg}, {i}");
                            res.push(reg);
                        }
                        res
                    }
                }
            }
            NodeKind::Gamma {
                branches,
                forwarded_types,
                output_types,
            } => {
                if inputs.len() != 1 + forwarded_types.len() {
                    return Err(InterpError::RuntimeError(format!(
                        "Gamma {nid:?} expected {} inputs, got {}",
                        1 + forwarded_types.len(),
                        inputs.len()
                    ))
                    .into());
                }
                let pred = &inputs[0];
                let fwd = &inputs[1..];
                let true_lbl = format!("g{id}_true");
                let false_lbl = format!("g{id}_false");
                let merge_lbl = format!("g{id}_merge");

                let _ = writeln!(out, "  br i1 {pred}, label %{true_lbl}, label %{false_lbl}");

                let _ = writeln!(out, "{true_lbl}:");
                let true_res = lower_region(prog, fn_hex, branches[1], fwd, pools, helpers, out)?;
                if true_res.len() != output_types.len() {
                    return Err(InterpError::RuntimeError(format!(
                        "Gamma {nid:?} true branch returned {} outputs, expected {}",
                        true_res.len(),
                        output_types.len()
                    ))
                    .into());
                }
                for (i, (val, ty)) in true_res.iter().zip(output_types.iter()).enumerate() {
                    let _ = writeln!(out, "  store {} {val}, ptr %g{id}_out_{i}", llvm_ty(ty));
                }
                let _ = writeln!(out, "  br label %{merge_lbl}");

                let _ = writeln!(out, "{false_lbl}:");
                let false_res = lower_region(prog, fn_hex, branches[0], fwd, pools, helpers, out)?;
                if false_res.len() != output_types.len() {
                    return Err(InterpError::RuntimeError(format!(
                        "Gamma {nid:?} false branch returned {} outputs, expected {}",
                        false_res.len(),
                        output_types.len()
                    ))
                    .into());
                }
                for (i, (val, ty)) in false_res.iter().zip(output_types.iter()).enumerate() {
                    let _ = writeln!(out, "  store {} {val}, ptr %g{id}_out_{i}", llvm_ty(ty));
                }
                let _ = writeln!(out, "  br label %{merge_lbl}");

                let _ = writeln!(out, "{merge_lbl}:");
                let mut res = Vec::with_capacity(output_types.len());
                for (i, ty) in output_types.iter().enumerate() {
                    let reg = format!("%n{id}_{i}");
                    let _ = writeln!(out, "  {reg} = load {}, ptr %g{id}_out_{i}", llvm_ty(ty));
                    res.push(reg);
                }
                res
            }
            NodeKind::Theta { body, loop_types } => {
                if inputs.len() != loop_types.len() {
                    return Err(InterpError::RuntimeError(format!(
                        "Theta {nid:?} expected {} inputs, got {}",
                        loop_types.len(),
                        inputs.len()
                    ))
                    .into());
                }
                let loop_lbl = format!("t{id}_loop");
                let exit_lbl = format!("t{id}_exit");

                for (i, (val, ty)) in inputs.iter().zip(loop_types.iter()).enumerate() {
                    let _ = writeln!(out, "  store {} {val}, ptr %t{id}_state_{i}", llvm_ty(ty));
                }

                let may_alloc = region_may_alloc(prog, *body);
                let has_ptr_state = loop_types.iter().any(needs_deep_clone);

                if !may_alloc {
                    // Non-allocating body: keep the exact tight loop IR (zero arena overhead).
                    let _ = writeln!(out, "  br label %{loop_lbl}");

                    let _ = writeln!(out, "{loop_lbl}:");
                    let mut loop_args = Vec::with_capacity(loop_types.len());
                    for (i, ty) in loop_types.iter().enumerate() {
                        let reg = format!("%t{id}_arg_{i}");
                        let _ =
                            writeln!(out, "  {reg} = load {}, ptr %t{id}_state_{i}", llvm_ty(ty));
                        loop_args.push(reg);
                    }

                    let body_res =
                        lower_region(prog, fn_hex, *body, &loop_args, pools, helpers, out)?;
                    if body_res.len() != 1 + loop_types.len() {
                        return Err(InterpError::RuntimeError(format!(
                            "Theta {nid:?} body returned {} results, expected {}",
                            body_res.len(),
                            1 + loop_types.len()
                        ))
                        .into());
                    }
                    let cont = &body_res[0];
                    for (i, (val, ty)) in body_res[1..].iter().zip(loop_types.iter()).enumerate() {
                        let _ =
                            writeln!(out, "  store {} {val}, ptr %t{id}_state_{i}", llvm_ty(ty));
                    }
                    let _ = writeln!(out, "  br i1 {cont}, label %{loop_lbl}, label %{exit_lbl}");
                } else if !has_ptr_state {
                    // Fast path: allocating body with only scalar loop state -> one scratch arena.
                    let outer_reg = format!("%t{id}_outer");
                    let cont_lbl = format!("t{id}_cont");
                    let exit_finish_lbl = format!("t{id}_exit_finish");

                    let _ = writeln!(
                        out,
                        "  {outer_reg} = call ptr @binaric_arena_enter(ptr %t{id}_arena_a)"
                    );
                    let _ = writeln!(out, "  br label %{loop_lbl}");

                    let _ = writeln!(out, "{loop_lbl}:");
                    let mut loop_args = Vec::with_capacity(loop_types.len());
                    for (i, ty) in loop_types.iter().enumerate() {
                        let reg = format!("%t{id}_arg_{i}");
                        let _ =
                            writeln!(out, "  {reg} = load {}, ptr %t{id}_state_{i}", llvm_ty(ty));
                        loop_args.push(reg);
                    }

                    let body_res =
                        lower_region(prog, fn_hex, *body, &loop_args, pools, helpers, out)?;
                    if body_res.len() != 1 + loop_types.len() {
                        return Err(InterpError::RuntimeError(format!(
                            "Theta {nid:?} body returned {} results, expected {}",
                            body_res.len(),
                            1 + loop_types.len()
                        ))
                        .into());
                    }
                    let cont = &body_res[0];
                    for (i, (val, ty)) in body_res[1..].iter().zip(loop_types.iter()).enumerate() {
                        let _ =
                            writeln!(out, "  store {} {val}, ptr %t{id}_state_{i}", llvm_ty(ty));
                    }
                    let _ = writeln!(
                        out,
                        "  br i1 {cont}, label %{cont_lbl}, label %{exit_finish_lbl}"
                    );

                    let _ = writeln!(out, "{cont_lbl}:");
                    let _ = writeln!(
                        out,
                        "  call void @binaric_arena_reset_keep_one(ptr %t{id}_arena_a)"
                    );
                    let _ = writeln!(out, "  br label %{loop_lbl}");

                    let _ = writeln!(out, "{exit_finish_lbl}:");
                    let _ = writeln!(out, "  call void @binaric_arena_switch(ptr {outer_reg})");
                    let _ = writeln!(
                        out,
                        "  call void @binaric_arena_destroy(ptr %t{id}_arena_a)"
                    );
                    let _ = writeln!(out, "  br label %{exit_lbl}");
                } else {
                    // General path: allocating body with pointer-bearing loop state -> ping-pong.
                    let outer_reg = format!("%t{id}_outer");
                    let cont_lbl = format!("t{id}_cont");
                    let exit_promote_lbl = format!("t{id}_exit_promote");

                    let a_head = format!("%t{id}_ah");
                    let b_head = format!("%t{id}_bh");
                    let a_cap = format!("%t{id}_ac");
                    let b_cap = format!("%t{id}_bc");
                    let _ = writeln!(
                        out,
                        "  {a_head} = getelementptr inbounds %BinaricArena, ptr %t{id}_arena_a, i32 0, i32 0"
                    );
                    let _ = writeln!(out, "  store ptr null, ptr {a_head}");
                    let _ = writeln!(
                        out,
                        "  {a_cap} = getelementptr inbounds %BinaricArena, ptr %t{id}_arena_a, i32 0, i32 1"
                    );
                    let _ = writeln!(out, "  store i64 0, ptr {a_cap}");
                    let _ = writeln!(
                        out,
                        "  {b_head} = getelementptr inbounds %BinaricArena, ptr %t{id}_arena_b, i32 0, i32 0"
                    );
                    let _ = writeln!(out, "  store ptr null, ptr {b_head}");
                    let _ = writeln!(
                        out,
                        "  {b_cap} = getelementptr inbounds %BinaricArena, ptr %t{id}_arena_b, i32 0, i32 1"
                    );
                    let _ = writeln!(out, "  store i64 0, ptr {b_cap}");
                    let _ = writeln!(out, "  store ptr %t{id}_arena_a, ptr %t{id}_cur");
                    let _ = writeln!(out, "  store ptr %t{id}_arena_b, ptr %t{id}_nxt");
                    let _ = writeln!(
                        out,
                        "  {outer_reg} = call ptr @binaric_arena_enter(ptr %t{id}_arena_a)"
                    );
                    let _ = writeln!(out, "  br label %{loop_lbl}");

                    let _ = writeln!(out, "{loop_lbl}:");
                    let mut loop_args = Vec::with_capacity(loop_types.len());
                    for (i, ty) in loop_types.iter().enumerate() {
                        let reg = format!("%t{id}_arg_{i}");
                        let _ =
                            writeln!(out, "  {reg} = load {}, ptr %t{id}_state_{i}", llvm_ty(ty));
                        loop_args.push(reg);
                    }

                    let body_res =
                        lower_region(prog, fn_hex, *body, &loop_args, pools, helpers, out)?;
                    if body_res.len() != 1 + loop_types.len() {
                        return Err(InterpError::RuntimeError(format!(
                            "Theta {nid:?} body returned {} results, expected {}",
                            body_res.len(),
                            1 + loop_types.len()
                        ))
                        .into());
                    }
                    let cont = &body_res[0];
                    let _ = writeln!(
                        out,
                        "  br i1 {cont}, label %{cont_lbl}, label %{exit_promote_lbl}"
                    );

                    let cur_a = format!("%t{id}_cur_a");
                    let nxt_a = format!("%t{id}_nxt_a");
                    let _ = writeln!(out, "{cont_lbl}:");
                    let _ = writeln!(out, "  {cur_a} = load ptr, ptr %t{id}_cur");
                    let _ = writeln!(out, "  {nxt_a} = load ptr, ptr %t{id}_nxt");
                    let _ = writeln!(out, "  call void @binaric_arena_switch(ptr {nxt_a})");
                    for (i, (val, ty)) in body_res[1..].iter().zip(loop_types.iter()).enumerate() {
                        emit_promote_loop_state(
                            out,
                            &format!("%t{id}_state_{i}"),
                            &format!("t{id}_cont_s{i}"),
                            ty,
                            val,
                            &cur_a,
                            helpers,
                        );
                    }
                    let _ = writeln!(
                        out,
                        "  call void @binaric_arena_reset_keep_one(ptr {cur_a})"
                    );
                    let _ = writeln!(out, "  store ptr {nxt_a}, ptr %t{id}_cur");
                    let _ = writeln!(out, "  store ptr {cur_a}, ptr %t{id}_nxt");
                    let _ = writeln!(out, "  br label %{loop_lbl}");

                    let cur_b = format!("%t{id}_cur_b");
                    let nxt_b = format!("%t{id}_nxt_b");
                    let _ = writeln!(out, "{exit_promote_lbl}:");
                    let _ = writeln!(out, "  {cur_b} = load ptr, ptr %t{id}_cur");
                    let _ = writeln!(out, "  {nxt_b} = load ptr, ptr %t{id}_nxt");
                    let _ = writeln!(out, "  call void @binaric_arena_switch(ptr {outer_reg})");
                    for (i, (val, ty)) in body_res[1..].iter().zip(loop_types.iter()).enumerate() {
                        emit_promote_loop_state(
                            out,
                            &format!("%t{id}_state_{i}"),
                            &format!("t{id}_exit_s{i}"),
                            ty,
                            val,
                            &cur_b,
                            helpers,
                        );
                    }
                    let _ = writeln!(out, "  call void @binaric_arena_destroy(ptr {cur_b})");
                    let _ = writeln!(out, "  call void @binaric_arena_destroy(ptr {nxt_b})");
                    let _ = writeln!(out, "  br label %{exit_lbl}");
                }

                let _ = writeln!(out, "{exit_lbl}:");
                let mut res = Vec::with_capacity(loop_types.len());
                for (i, ty) in loop_types.iter().enumerate() {
                    let reg = format!("%n{id}_{i}");
                    let _ = writeln!(out, "  {reg} = load {}, ptr %t{id}_state_{i}", llvm_ty(ty));
                    res.push(reg);
                }
                res
            }
            NodeKind::Inject { variants, tag } => {
                let Some(field_tys) = variants.get(*tag as usize) else {
                    return Err(InterpError::RuntimeError(format!(
                        "Inject {nid:?} tag {tag} out of bounds ({} variants)",
                        variants.len()
                    ))
                    .into());
                };
                if inputs.len() != field_tys.len() {
                    return Err(InterpError::RuntimeError(format!(
                        "Inject {nid:?} tag {tag} expected {} inputs, got {}",
                        field_tys.len(),
                        inputs.len()
                    ))
                    .into());
                }
                let reg = format!("%n{id}_0");
                let n_fields = field_tys.len();
                let _ = writeln!(
                    out,
                    "  {reg} = call ptr @binaric_sum_alloc(i64 {tag}, i64 {n_fields})"
                );
                if n_fields > 0 {
                    let fields_pptr = format!("%inj{id}_fp");
                    let fields_ptr = format!("%inj{id}_fields");
                    let _ = writeln!(
                        out,
                        "  {fields_pptr} = getelementptr inbounds %BinaricSum, ptr {reg}, i32 0, i32 1"
                    );
                    let _ = writeln!(out, "  {fields_ptr} = load ptr, ptr {fields_pptr}");
                    for (i, (val, fty)) in inputs.iter().zip(field_tys.iter()).enumerate() {
                        let raw_i64 = match fty {
                            Type::I64 | Type::Cap(_) => val.clone(),
                            Type::Bool => {
                                let ext = format!("%inj{id}_ext_{i}");
                                let _ = writeln!(out, "  {ext} = zext i1 {val} to i64");
                                ext
                            }
                            Type::Str | Type::Bytes | Type::Buf | Type::Sum(_) => {
                                let p2i = format!("%inj{id}_p2i_{i}");
                                let _ = writeln!(out, "  {p2i} = ptrtoint ptr {val} to i64");
                                p2i
                            }
                        };
                        let slot_ptr = format!("%inj{id}_slot_{i}");
                        let _ = writeln!(
                            out,
                            "  {slot_ptr} = getelementptr inbounds i64, ptr {fields_ptr}, i64 {i}"
                        );
                        let _ = writeln!(out, "  store i64 {raw_i64}, ptr {slot_ptr}");
                    }
                }
                vec![reg]
            }
            NodeKind::Match {
                variants,
                arms,
                forwarded_types,
                output_types,
            } => {
                if inputs.len() != 1 + forwarded_types.len() {
                    return Err(InterpError::RuntimeError(format!(
                        "Match {nid:?} expected {} inputs, got {}",
                        1 + forwarded_types.len(),
                        inputs.len()
                    ))
                    .into());
                }
                if variants.len() != arms.len() || arms.is_empty() {
                    return Err(InterpError::RuntimeError(format!(
                        "Match {nid:?} variants/arms mismatch ({}/{})",
                        variants.len(),
                        arms.len()
                    ))
                    .into());
                }
                let scrut = &inputs[0];
                let fwd = &inputs[1..];
                let tag_ptr = format!("%m{id}_tag_p");
                let tag_val = format!("%m{id}_tag");
                let fp_ptr = format!("%m{id}_fp");
                let fields_ptr = format!("%m{id}_fields");
                let trap_lbl = format!("m{id}_trap");
                let merge_lbl = format!("m{id}_merge");

                let _ = writeln!(
                    out,
                    "  {tag_ptr} = getelementptr inbounds %BinaricSum, ptr {scrut}, i32 0, i32 0"
                );
                let _ = writeln!(out, "  {tag_val} = load i64, ptr {tag_ptr}");
                let _ = writeln!(
                    out,
                    "  {fp_ptr} = getelementptr inbounds %BinaricSum, ptr {scrut}, i32 0, i32 1"
                );
                let _ = writeln!(out, "  {fields_ptr} = load ptr, ptr {fp_ptr}");

                let switch_cases: Vec<String> = (0..arms.len())
                    .map(|i| format!("i64 {i}, label %m{id}_arm_{i}"))
                    .collect();
                let _ = writeln!(
                    out,
                    "  switch i64 {tag_val}, label %{trap_lbl} [ {} ]",
                    switch_cases.join(" ")
                );
                let _ = writeln!(out, "{trap_lbl}:");
                let _ = writeln!(out, "  unreachable");

                for (arm_idx, (&arm_rid, field_tys)) in arms.iter().zip(variants.iter()).enumerate()
                {
                    let arm_lbl = format!("m{id}_arm_{arm_idx}");
                    let _ = writeln!(out, "{arm_lbl}:");
                    let mut arm_args = Vec::with_capacity(field_tys.len() + fwd.len());
                    for (fidx, fty) in field_tys.iter().enumerate() {
                        let slot_ptr = format!("%m{id}_a{arm_idx}_sp_{fidx}");
                        let raw = format!("%m{id}_a{arm_idx}_raw_{fidx}");
                        let _ = writeln!(
                            out,
                            "  {slot_ptr} = getelementptr inbounds i64, ptr {fields_ptr}, i64 {fidx}"
                        );
                        let _ = writeln!(out, "  {raw} = load i64, ptr {slot_ptr}");
                        let typed_val = match fty {
                            Type::I64 | Type::Cap(_) => raw,
                            Type::Bool => {
                                let b = format!("%m{id}_a{arm_idx}_b_{fidx}");
                                let _ = writeln!(out, "  {b} = icmp ne i64 {raw}, 0");
                                b
                            }
                            Type::Str | Type::Bytes | Type::Buf | Type::Sum(_) => {
                                let p = format!("%m{id}_a{arm_idx}_p_{fidx}");
                                let _ = writeln!(out, "  {p} = inttoptr i64 {raw} to ptr");
                                p
                            }
                        };
                        arm_args.push(typed_val);
                    }
                    arm_args.extend(fwd.iter().cloned());

                    let arm_res =
                        lower_region(prog, fn_hex, arm_rid, &arm_args, pools, helpers, out)?;
                    if arm_res.len() != output_types.len() {
                        return Err(InterpError::RuntimeError(format!(
                            "Match {nid:?} arm {arm_idx} returned {} outputs, expected {}",
                            arm_res.len(),
                            output_types.len()
                        ))
                        .into());
                    }
                    for (i, (val, ty)) in arm_res.iter().zip(output_types.iter()).enumerate() {
                        let _ = writeln!(out, "  store {} {val}, ptr %m{id}_out_{i}", llvm_ty(ty));
                    }
                    let _ = writeln!(out, "  br label %{merge_lbl}");
                }

                let _ = writeln!(out, "{merge_lbl}:");
                let mut res = Vec::with_capacity(output_types.len());
                for (i, ty) in output_types.iter().enumerate() {
                    let reg = format!("%n{id}_{i}");
                    let _ = writeln!(out, "  {reg} = load {}, ptr %m{id}_out_{i}", llvm_ty(ty));
                    res.push(reg);
                }
                res
            }
            NodeKind::Hole(_) => {
                return Err(refused_native(&node.kind));
            }
            NodeKind::Par { .. } => {
                return Err(refused_native(&node.kind));
            }
            NodeKind::Spawn {
                target, arg_types, ..
            } => {
                if inputs.len() != 1 + arg_types.len() {
                    return Err(InterpError::RuntimeError(format!(
                        "Spawn {nid:?} expected {} inputs, got {}",
                        1 + arg_types.len(),
                        inputs.len()
                    ))
                    .into());
                }
                let n_args = arg_types.len();
                let args_ptr = if n_args == 0 {
                    "null".to_string()
                } else {
                    for (i, (val, ty)) in inputs[1..].iter().zip(arg_types.iter()).enumerate() {
                        let raw_i64 = match ty {
                            Type::I64 | Type::Cap(_) => val.clone(),
                            Type::Bool => {
                                let ext = format!("%sp{id}_ext_{i}");
                                let _ = writeln!(out, "  {ext} = zext i1 {val} to i64");
                                ext
                            }
                            Type::Str | Type::Bytes | Type::Buf | Type::Sum(_) => {
                                let p2i = format!("%sp{id}_p2i_{i}");
                                let _ = writeln!(out, "  {p2i} = ptrtoint ptr {val} to i64");
                                p2i
                            }
                        };
                        let slot = format!("%sp{id}_slot_{i}");
                        let _ = writeln!(
                            out,
                            "  {slot} = getelementptr inbounds [{n_args} x i64], ptr %sp{id}_args, i64 0, i64 {i}"
                        );
                        let _ = writeln!(out, "  store i64 {raw_i64}, ptr {slot}");
                    }
                    format!("%sp{id}_args")
                };
                let hex = target.to_hex();
                let clone_fn = if arg_types.iter().any(needs_deep_clone) {
                    format!("@binaric_spawn_clone_{hex}")
                } else {
                    "null".to_string()
                };
                let cap_reg = format!("%n{id}_0");
                let sum_reg = format!("%n{id}_1");
                let _ = writeln!(
                    out,
                    "  {cap_reg} = call i64 @binaric_spawn(i64 {}, ptr @binaric_spawn_trampoline_{hex}, ptr {clone_fn}, ptr {args_ptr}, i64 {n_args}, ptr %sp{id}_sum)",
                    inputs[0]
                );
                let _ = writeln!(out, "  {sum_reg} = load ptr, ptr %sp{id}_sum");
                vec![cap_reg, sum_reg]
            }
            NodeKind::ChanTyped { op, msg_ty } => {
                lower_chan_typed(id, *op, msg_ty, &inputs, helpers, out)?
            }
            // SSA aliases; nodes are emitted in topological order, which is the ordering.
            NodeKind::Seq { .. } => inputs.clone(),
            NodeKind::PeriphCall { .. } => {
                return Err(refused_native(&node.kind));
            }
        };

        node_outputs.insert(nid, outs);
    }

    if region.result_srcs.len() != region.results.len() {
        return Err(InterpError::RuntimeError(format!(
            "region {region_id:?} result_srcs len ({}) != results len ({})",
            region.result_srcs.len(),
            region.results.len()
        ))
        .into());
    }

    let mut results = Vec::with_capacity(region.result_srcs.len());
    for &src in &region.result_srcs {
        results.push(resolve_src(region_id, region_args, &node_outputs, src)?);
    }
    Ok(results)
}

fn lower_function(
    prog: &Program,
    fn_hash: SubgraphHash,
    pools: &mut LiteralPools,
    helpers: &mut SpawnHelpers,
) -> Result<String, LlvmError> {
    let fn_hex = fn_hash.to_hex();
    let body_rid = prog.body;
    let body_reg = prog
        .regions
        .get(&body_rid)
        .ok_or_else(|| InterpError::RuntimeError(format!("missing root region {body_rid:?}")))?;

    let params: Vec<String> = body_reg
        .args
        .iter()
        .enumerate()
        .map(|(i, ty)| format!("{} %arg{i}", llvm_ty(ty)))
        .collect();
    let ret_ty = llvm_ret_ty(&body_reg.results);

    let mut out = String::new();
    let _ = writeln!(
        out,
        "define {ret_ty} @binaric_fn_{fn_hex}({}) {{",
        params.join(", ")
    );
    let _ = writeln!(out, "entry:");

    // Hoist ALL allocas (Gamma/Match output slots, Theta state slots, KvGet out-value slots)
    // into the entry basic block so loops never execute stack allocations.
    for (&nid, node) in &prog.nodes {
        let id = nid.0;
        match &node.kind {
            NodeKind::Gamma { output_types, .. } => {
                for (i, ty) in output_types.iter().enumerate() {
                    let _ = writeln!(out, "  %g{id}_out_{i} = alloca {}", llvm_ty(ty));
                }
            }
            NodeKind::Match { output_types, .. } => {
                for (i, ty) in output_types.iter().enumerate() {
                    let _ = writeln!(out, "  %m{id}_out_{i} = alloca {}", llvm_ty(ty));
                }
            }
            NodeKind::Theta { body, loop_types } => {
                for (i, ty) in loop_types.iter().enumerate() {
                    let _ = writeln!(out, "  %t{id}_state_{i} = alloca {}", llvm_ty(ty));
                }
                // Scoped arena reclamation (Decision 12): hoist the scratch-arena
                // allocas into the entry block so loops never stack-allocate.
                if region_may_alloc(prog, *body) {
                    if loop_types.iter().any(needs_deep_clone) {
                        let _ = writeln!(out, "  %t{id}_arena_a = alloca %BinaricArena");
                        let _ = writeln!(out, "  %t{id}_arena_b = alloca %BinaricArena");
                        let _ = writeln!(out, "  %t{id}_cur = alloca ptr");
                        let _ = writeln!(out, "  %t{id}_nxt = alloca ptr");
                    } else {
                        let _ = writeln!(out, "  %t{id}_arena_a = alloca %BinaricArena");
                    }
                }
            }
            NodeKind::BedrockCall(BedrockId::KvGet) => {
                let _ = writeln!(out, "  %kv{id}_out = alloca i64");
            }
            NodeKind::BedrockCall(BedrockId::SecretGet) => {
                let _ = writeln!(out, "  %sec{id}_out = alloca ptr");
            }
            NodeKind::BedrockCall(BedrockId::ClockNowMs) => {
                let _ = writeln!(out, "  %clk{id}_out = alloca i64");
            }
            NodeKind::BedrockCall(BedrockId::ArgsCount) => {
                let _ = writeln!(out, "  %ac{id}_out = alloca i64");
            }
            NodeKind::BedrockCall(BedrockId::ArgsGet) => {
                let _ = writeln!(out, "  %ag{id}_ok = alloca i64");
                let _ = writeln!(out, "  %ag{id}_val = alloca ptr");
            }
            NodeKind::BedrockCall(BedrockId::KvLookup) => {
                let _ = writeln!(out, "  %kvl{id}_hit = alloca i64");
                let _ = writeln!(out, "  %kvl{id}_val = alloca i64");
            }
            NodeKind::BedrockCall(BedrockId::SecretEq) => {
                let _ = writeln!(out, "  %seq{id}_eq = alloca i64");
            }
            NodeKind::BedrockCall(BedrockId::MonoNowNs) => {
                let _ = writeln!(out, "  %mns{id}_out = alloca i64");
            }
            NodeKind::BedrockCall(BedrockId::StreamWrite) => {
                let _ = writeln!(out, "  %sw{id}_ok = alloca i64");
                let _ = writeln!(out, "  %sw{id}_n = alloca i64");
            }
            NodeKind::BedrockCall(BedrockId::StderrWrite) => {
                let _ = writeln!(out, "  %ew{id}_ok = alloca i64");
                let _ = writeln!(out, "  %ew{id}_n = alloca i64");
            }
            NodeKind::BedrockCall(BedrockId::StreamRead) => {
                let _ = writeln!(out, "  %sr{id}_ok = alloca i64");
                let _ = writeln!(out, "  %sr{id}_data = alloca ptr");
                let _ = writeln!(out, "  %sr{id}_err = alloca i64");
            }
            NodeKind::BedrockCall(
                BedrockId::FsOpen
                | BedrockId::FsSubdir
                | BedrockId::NetConnect
                | BedrockId::NetConnectTimeout
                | BedrockId::NetListen
                | BedrockId::NetAccept
                | BedrockId::NetRestrict
                | BedrockId::NetScopedConnect
                | BedrockId::NetScopedConnectTimeout
                | BedrockId::KeygenMlDsa87
                | BedrockId::KeygenEd25519
                | BedrockId::KeygenAes256Gcm
                | BedrockId::KeygenHmacSha256
                | BedrockId::KeygenHmacSha384
                | BedrockId::KeygenHmacSha512
                | BedrockId::KeygenMlKem1024
                | BedrockId::KeygenEcdsaP384
                | BedrockId::MlKem1024Encap
                | BedrockId::MlKem1024Decap
                | BedrockId::HkdfSha384DeriveAes256Gcm
                | BedrockId::HkdfSha384DeriveHmacSha384
                | BedrockId::HkdfSha512DeriveHmacSha512
                | BedrockId::HkdfSha384DeriveKdfSecret
                | BedrockId::KeyOpen(_)
                | BedrockId::TlsConnect
                | BedrockId::TlsAccept
                | BedrockId::TlsAcceptWithKey
                | BedrockId::ChanNew
                | BedrockId::TxDup
                | BedrockId::RxDup,
            ) => {
                let _ = writeln!(out, "  %bx{id}_sum = alloca ptr");
            }
            NodeKind::BedrockCall(
                BedrockId::FsRead
                | BedrockId::FsList
                | BedrockId::NetResolve
                | BedrockId::ConnRead
                | BedrockId::TlsRead
                | BedrockId::ChanRecv
                | BedrockId::ChanTryRecv
                | BedrockId::RandomBytes
                | BedrockId::SignMlDsa87
                | BedrockId::SignMlDsa87Ctx
                | BedrockId::SignEd25519
                | BedrockId::AeadOpenAes256Gcm
                | BedrockId::HmacSha256Sign
                | BedrockId::HmacSha384Sign
                | BedrockId::HmacSha512Sign
                | BedrockId::SignEcdsaP384
                | BedrockId::GzipCompress
                | BedrockId::GzipDecompress
                | BedrockId::InflateRaw,
            ) => {
                let _ = writeln!(out, "  %bx{id}_ok = alloca i64");
                let _ = writeln!(out, "  %bx{id}_data = alloca ptr");
                let _ = writeln!(out, "  %bx{id}_err = alloca i64");
            }
            NodeKind::BedrockCall(BedrockId::AeadSealAes256Gcm) => {
                let _ = writeln!(out, "  %bx{id}_ntok = alloca i64");
                let _ = writeln!(out, "  %bx{id}_ok = alloca i64");
                let _ = writeln!(out, "  %bx{id}_data = alloca ptr");
                let _ = writeln!(out, "  %bx{id}_err = alloca i64");
            }
            NodeKind::BedrockCall(
                BedrockId::HmacSha256Verify
                | BedrockId::HmacSha384Verify
                | BedrockId::HmacSha512Verify,
            ) => {
                let _ = writeln!(out, "  %bx{id}_ok = alloca i64");
            }
            NodeKind::BedrockCall(
                BedrockId::FsWrite
                | BedrockId::FsSync
                | BedrockId::FsRemove
                | BedrockId::FsRename
                | BedrockId::FsMkdir
                | BedrockId::ConnWrite
                | BedrockId::ConnSetTimeouts
                | BedrockId::ConnSetDeadline
                | BedrockId::ExitSet
                | BedrockId::FsLock
                | BedrockId::FsSyncDir
                | BedrockId::ConnShutdown
                | BedrockId::TlsWrite
                | BedrockId::ChanSend
                | BedrockId::ChanSendWait
                | BedrockId::UdpSend,
            ) => {
                let _ = writeln!(out, "  %bx{id}_ok = alloca i64");
                let _ = writeln!(out, "  %bx{id}_val = alloca i64");
            }
            NodeKind::BedrockCall(BedrockId::NetPing | BedrockId::NetScopedPing) => {
                let _ = writeln!(out, "  %bx{id}_ok = alloca i64");
                let _ = writeln!(out, "  %bx{id}_rtt = alloca i64");
                let _ = writeln!(out, "  %bx{id}_err = alloca i64");
            }
            NodeKind::ChanTyped { .. } => {
                let _ = writeln!(out, "  %ct{id}_ok = alloca i64");
                let _ = writeln!(out, "  %ct{id}_err = alloca i64");
                let _ = writeln!(out, "  %ct{id}_val = alloca i64");
                let _ = writeln!(out, "  %ct{id}_sum = alloca ptr");
                let _ = writeln!(out, "  %ct{id}_arena = alloca %BinaricArena");
                let _ = writeln!(out, "  %ct{id}_msg = alloca %BinaricArena");
            }
            NodeKind::Spawn { arg_types, .. } => {
                let _ = writeln!(out, "  %sp{id}_sum = alloca ptr");
                if !arg_types.is_empty() {
                    let _ = writeln!(out, "  %sp{id}_args = alloca [{} x i64]", arg_types.len());
                }
            }
            NodeKind::BedrockCall(BedrockId::FsStat) => {
                let _ = writeln!(out, "  %bx{id}_ok = alloca i64");
                let _ = writeln!(out, "  %bx{id}_sz = alloca i64");
                let _ = writeln!(out, "  %bx{id}_kind = alloca i64");
                let _ = writeln!(out, "  %bx{id}_err = alloca i64");
            }
            NodeKind::BedrockCall(BedrockId::FsStatV2) => {
                let _ = writeln!(out, "  %bx{id}_ok = alloca i64");
                let _ = writeln!(out, "  %bx{id}_sz = alloca i64");
                let _ = writeln!(out, "  %bx{id}_kind = alloca i64");
                let _ = writeln!(out, "  %bx{id}_mtime = alloca i64");
                let _ = writeln!(out, "  %bx{id}_err = alloca i64");
            }
            NodeKind::BedrockCall(BedrockId::ConnPeerAddr) => {
                let _ = writeln!(out, "  %bx{id}_ok = alloca i64");
                let _ = writeln!(out, "  %bx{id}_data = alloca ptr");
                let _ = writeln!(out, "  %bx{id}_port = alloca i64");
                let _ = writeln!(out, "  %bx{id}_err = alloca i64");
            }
            NodeKind::BedrockCall(BedrockId::UdpRecv) => {
                let _ = writeln!(out, "  %bx{id}_ok = alloca i64");
                let _ = writeln!(out, "  %bx{id}_data = alloca ptr");
                let _ = writeln!(out, "  %bx{id}_peer = alloca ptr");
                let _ = writeln!(out, "  %bx{id}_port = alloca i64");
                let _ = writeln!(out, "  %bx{id}_err = alloca i64");
            }
            NodeKind::PrimOp(
                PrimOp::BytesAt
                | PrimOp::BytesFind
                | PrimOp::BytesFindAny
                | PrimOp::BytesU16Le
                | PrimOp::BytesU32Le
                | PrimOp::BytesU64Le,
            ) => {
                let _ = writeln!(out, "  %ba{id}_out = alloca i64");
            }
            NodeKind::PrimOp(PrimOp::BytesSlice) => {
                let _ = writeln!(out, "  %bs{id}_out = alloca ptr");
            }
            NodeKind::PrimOp(PrimOp::StrFromBytes) => {
                let _ = writeln!(out, "  %sfb{id}_out = alloca ptr");
            }
            NodeKind::PrimOp(PrimOp::BufNew) => {
                let _ = writeln!(out, "  %bn{id}_out = alloca ptr");
            }
            NodeKind::PrimOp(PrimOp::BufGet) => {
                let _ = writeln!(out, "  %bg{id}_out = alloca i64");
            }
            NodeKind::PrimOp(PrimOp::BufRead) => {
                let _ = writeln!(out, "  %br{id}_out = alloca ptr");
            }
            NodeKind::PrimOp(PrimOp::DivS | PrimOp::RemS | PrimOp::DivU | PrimOp::RemU) => {
                let _ = writeln!(out, "  %dv{id}_out = alloca i64");
            }
            _ => {}
        }
    }

    let body_entry_lbl = format!("r{}_entry", body_rid.0);
    let _ = writeln!(out, "  br label %{body_entry_lbl}");
    let _ = writeln!(out, "{body_entry_lbl}:");

    let root_args: Vec<String> = (0..body_reg.args.len())
        .map(|i| format!("%arg{i}"))
        .collect();
    let root_res = lower_region(
        prog, &fn_hex, body_rid, &root_args, pools, helpers, &mut out,
    )?;

    match body_reg.results.len() {
        0 => {
            let _ = writeln!(out, "  ret void");
        }
        1 => {
            let _ = writeln!(
                out,
                "  ret {} {}",
                llvm_ty(&body_reg.results[0]),
                root_res[0]
            );
        }
        _ => {
            let mut prev = "undef".to_string();
            for (i, (val, ty)) in root_res.iter().zip(body_reg.results.iter()).enumerate() {
                let next = format!("%ret_{i}");
                let _ = writeln!(
                    out,
                    "  {next} = insertvalue {ret_ty} {prev}, {} {val}, {i}",
                    llvm_ty(ty)
                );
                prev = next;
            }
            let _ = writeln!(out, "  ret {ret_ty} {prev}");
        }
    }

    let _ = writeln!(out, "}}");
    Ok(out)
}

fn emit_entry_wrapper(root: &CommittedProgram) -> Result<String, LlvmError> {
    let root_hash = SubgraphHash(root.hash);
    let body = root
        .program
        .regions
        .get(&root.program.body)
        .ok_or_else(|| {
            InterpError::RuntimeError(format!("missing root region {:?}", root.program.body))
        })?;

    let mut out = String::new();
    let _ = writeln!(
        out,
        "define void @binaric_entry(ptr %args_i64, ptr %args_str, ptr %outs_i64, ptr %outs_str) {{"
    );
    let _ = writeln!(out, "entry:");

    let mut call_args = Vec::with_capacity(body.args.len());
    for (idx, ty) in body.args.iter().enumerate() {
        match ty {
            Type::I64 | Type::Cap(_) => {
                let _ = writeln!(
                    out,
                    "  %arg_ptr_{idx} = getelementptr inbounds i64, ptr %args_i64, i64 {idx}"
                );
                let _ = writeln!(out, "  %arg_{idx} = load i64, ptr %arg_ptr_{idx}");
                call_args.push(format!("i64 %arg_{idx}"));
            }
            Type::Bool => {
                let _ = writeln!(
                    out,
                    "  %arg_ptr_{idx} = getelementptr inbounds i64, ptr %args_i64, i64 {idx}"
                );
                let _ = writeln!(out, "  %arg_raw_{idx} = load i64, ptr %arg_ptr_{idx}");
                let _ = writeln!(out, "  %arg_{idx} = icmp ne i64 %arg_raw_{idx}, 0");
                call_args.push(format!("i1 %arg_{idx}"));
            }
            Type::Str | Type::Bytes | Type::Buf | Type::Sum(_) => {
                let _ = writeln!(
                    out,
                    "  %arg_ptr_{idx} = getelementptr inbounds ptr, ptr %args_str, i64 {idx}"
                );
                let _ = writeln!(out, "  %arg_{idx} = load ptr, ptr %arg_ptr_{idx}");
                call_args.push(format!("ptr %arg_{idx}"));
            }
        }
    }

    let root_fn = format!("@binaric_fn_{}", root_hash.to_hex());
    let res_vals: Vec<String> = match body.results.len() {
        0 => {
            let _ = writeln!(out, "  call void {root_fn}({})", call_args.join(", "));
            Vec::new()
        }
        1 => {
            let _ = writeln!(
                out,
                "  %res_0 = call {} {root_fn}({})",
                llvm_ty(&body.results[0]),
                call_args.join(", ")
            );
            vec!["%res_0".to_string()]
        }
        n => {
            let ret_ty = llvm_ret_ty(&body.results);
            let _ = writeln!(
                out,
                "  %res_struct = call {ret_ty} {root_fn}({})",
                call_args.join(", ")
            );
            let mut vals = Vec::with_capacity(n);
            for i in 0..n {
                let reg = format!("%res_{i}");
                let _ = writeln!(out, "  {reg} = extractvalue {ret_ty} %res_struct, {i}");
                vals.push(reg);
            }
            vals
        }
    };

    for (idx, (val, ty)) in res_vals.iter().zip(body.results.iter()).enumerate() {
        match ty {
            Type::I64 | Type::Cap(_) => {
                let _ = writeln!(
                    out,
                    "  %out_ptr_{idx} = getelementptr inbounds i64, ptr %outs_i64, i64 {idx}"
                );
                let _ = writeln!(out, "  store i64 {val}, ptr %out_ptr_{idx}");
            }
            Type::Bool => {
                let _ = writeln!(out, "  %res_ext_{idx} = zext i1 {val} to i64");
                let _ = writeln!(
                    out,
                    "  %out_ptr_{idx} = getelementptr inbounds i64, ptr %outs_i64, i64 {idx}"
                );
                let _ = writeln!(out, "  store i64 %res_ext_{idx}, ptr %out_ptr_{idx}");
            }
            Type::Str | Type::Bytes | Type::Buf | Type::Sum(_) => {
                let _ = writeln!(
                    out,
                    "  %out_ptr_{idx} = getelementptr inbounds ptr, ptr %outs_str, i64 {idx}"
                );
                let _ = writeln!(out, "  store ptr {val}, ptr %out_ptr_{idx}");
            }
        }
    }

    let _ = writeln!(out, "  ret void");
    let _ = writeln!(out, "}}");
    Ok(out)
}

/// True when the contract's native lowering calls into `libbinaric_crypto_rt` (the crypto
/// contracts, sealed TLS, and v0.16 gzip, whose shared implementations live in that crate).
pub fn is_crypto_bedrock(b: BedrockId) -> bool {
    matches!(
        b,
        BedrockId::GzipCompress
            | BedrockId::GzipDecompress
            | BedrockId::InflateRaw
            | BedrockId::RandomBytes
            | BedrockId::Sha256
            | BedrockId::KeygenMlDsa87
            | BedrockId::SignMlDsa87
            | BedrockId::VerifyMlDsa87
            | BedrockId::SignMlDsa87Ctx
            | BedrockId::VerifyMlDsa87Ctx
            | BedrockId::KeyDestroyMlDsa87
            | BedrockId::KeygenEd25519
            | BedrockId::SignEd25519
            | BedrockId::VerifyEd25519
            | BedrockId::KeyDestroyEd25519
            | BedrockId::KeygenAes256Gcm
            | BedrockId::AeadSealAes256Gcm
            | BedrockId::AeadOpenAes256Gcm
            | BedrockId::KeyDestroyAes256Gcm
            | BedrockId::KeygenHmacSha256
            | BedrockId::HmacSha256Sign
            | BedrockId::HmacSha256Verify
            | BedrockId::KeyDestroyHmacSha256
            | BedrockId::Sha384
            | BedrockId::Sha512
            | BedrockId::KeygenHmacSha384
            | BedrockId::HmacSha384Sign
            | BedrockId::HmacSha384Verify
            | BedrockId::KeyDestroyHmacSha384
            | BedrockId::KeygenHmacSha512
            | BedrockId::HmacSha512Sign
            | BedrockId::HmacSha512Verify
            | BedrockId::KeyDestroyHmacSha512
            | BedrockId::KeygenMlKem1024
            | BedrockId::MlKem1024Encap
            | BedrockId::MlKem1024Decap
            | BedrockId::KeyDestroyMlKem1024
            | BedrockId::KeyDestroyKdfSecret
            | BedrockId::HkdfSha384DeriveAes256Gcm
            | BedrockId::HkdfSha384DeriveHmacSha384
            | BedrockId::HkdfSha512DeriveHmacSha512
            | BedrockId::HkdfSha384DeriveKdfSecret
            | BedrockId::KeyOpen(_)
            | BedrockId::KeyRelease(_)
            | BedrockId::KeygenEcdsaP384
            | BedrockId::SignEcdsaP384
            | BedrockId::VerifyEcdsaP384
            | BedrockId::KeyDestroyEcdsaP384
            | BedrockId::TlsConnect
            | BedrockId::TlsAccept
            | BedrockId::TlsAcceptWithKey
            | BedrockId::TlsRead
            | BedrockId::TlsWrite
            | BedrockId::TlsClose
            | BedrockId::Total(
                TotalClose::Tls
                    | TotalClose::KeyMlDsa87
                    | TotalClose::KeyEd25519
                    | TotalClose::KeyAes256Gcm
                    | TotalClose::KeyHmacSha256
            )
    )
}

fn tls_cap_in(ty: &Type) -> bool {
    match ty {
        Type::Cap(ResourceId::Tls) => true,
        Type::Sum(vs) => vs.iter().flatten().any(tls_cap_in),
        _ => false,
    }
}

fn prog_uses_crypto(prog: &Program) -> bool {
    prog.declared_effects.contains(EffectMask::CRYPTO)
        || prog
            .nodes
            .values()
            .any(|node| matches!(node.kind, NodeKind::BedrockCall(b) if is_crypto_bedrock(b)))
        || prog
            .regions
            .values()
            .any(|r| r.args.iter().chain(r.results.iter()).any(tls_cap_in))
}

fn needs_deep_clone(ty: &Type) -> bool {
    matches!(ty, Type::Str | Type::Bytes | Type::Buf | Type::Sum(_))
}

fn has_cap(ty: &Type) -> bool {
    match ty {
        Type::Cap(_) => true,
        Type::Sum(vs) => vs.iter().flatten().any(has_cap),
        _ => false,
    }
}

/// Emit the per-iteration promotion of one `theta` loop-state value out of the
/// just-finished scratch arena (`from`) into the now-active destination arena.
/// Scalars (`I64`/`Bool`/`Cap`) are stored verbatim; `Str`/`Bytes`/`Buf` go
/// through `binaric_promote_bytes` (which returns the pointer untouched unless
/// it is owned by `from`, so read-only outer values are never copied); `Sum`s
/// are deep-cloned only when their header lives in `from`.
fn emit_promote_loop_state(
    out: &mut String,
    slot: &str,
    tmp: &str,
    ty: &Type,
    val: &str,
    from: &str,
    helpers: &mut SpawnHelpers,
) {
    match ty {
        Type::Str => {
            let _ = writeln!(
                out,
                "  %{tmp} = call ptr @binaric_promote_str(ptr {from}, ptr {val})"
            );
            let _ = writeln!(out, "  store ptr %{tmp}, ptr {slot}");
        }
        Type::Bytes | Type::Buf => {
            let _ = writeln!(
                out,
                "  %{tmp} = call ptr @binaric_promote_bytes(ptr {from}, ptr {val})"
            );
            let _ = writeln!(out, "  store ptr %{tmp}, ptr {slot}");
        }
        Type::Sum(_) => {
            let sid = helpers.ensure_clone_sum(ty);
            let _ = writeln!(
                out,
                "  %{tmp}_c = call i64 @binaric_arena_contains_ptr(ptr {from}, ptr {val})"
            );
            let _ = writeln!(out, "  %{tmp}_is = icmp ne i64 %{tmp}_c, 0");
            let _ = writeln!(out, "  br i1 %{tmp}_is, label %{tmp}_cp, label %{tmp}_keep");
            let _ = writeln!(out, "{tmp}_cp:");
            let _ = writeln!(
                out,
                "  %{tmp}_cloned = call ptr @binaric_clone_sum_{sid}(ptr {val})"
            );
            let _ = writeln!(out, "  br label %{tmp}_merge");
            let _ = writeln!(out, "{tmp}_keep:");
            let _ = writeln!(out, "  br label %{tmp}_merge");
            let _ = writeln!(out, "{tmp}_merge:");
            let _ = writeln!(
                out,
                "  %{tmp}_merged = phi ptr [ %{tmp}_cloned, %{tmp}_cp ], [ {val}, %{tmp}_keep ]"
            );
            let _ = writeln!(out, "  store ptr %{tmp}_merged, ptr {slot}");
        }
        Type::I64 | Type::Bool | Type::Cap(_) => {
            let _ = writeln!(out, "  store {} {val}, ptr {slot}", llvm_ty(ty));
        }
    }
}

#[derive(Default)]
struct SpawnHelpers {
    clone_sums: BTreeMap<Type, usize>,
    clone_defs: Vec<String>,
    reclaim_sums: BTreeMap<Type, usize>,
    reclaim_defs: Vec<String>,
    chan_clones: BTreeMap<Type, usize>,
    chan_reclaims: BTreeMap<Type, usize>,
    chan_defaults: BTreeMap<Type, usize>,
}

impl SpawnHelpers {
    fn ensure_clone_sum(&mut self, ty: &Type) -> usize {
        if let Some(&id) = self.clone_sums.get(ty) {
            return id;
        }
        let Type::Sum(variants) = ty else {
            unreachable!("ensure_clone_sum expects Type::Sum");
        };
        let mut nested_ids = HashMap::new();
        for fields in variants {
            for fty in fields {
                if matches!(fty, Type::Sum(_)) {
                    let nid = self.ensure_clone_sum(fty);
                    nested_ids.insert(fty.clone(), nid);
                }
            }
        }
        let id = self.clone_sums.len();
        self.clone_sums.insert(ty.clone(), id);
        let mut ir = String::new();
        let _ = writeln!(
            ir,
            "define private ptr @binaric_clone_sum_{id}(ptr %src) {{"
        );
        let _ = writeln!(ir, "entry:");
        let _ = writeln!(ir, "  %isnull = icmp eq ptr %src, null");
        let _ = writeln!(ir, "  br i1 %isnull, label %ret_null, label %nonnull");
        let _ = writeln!(ir, "ret_null:");
        let _ = writeln!(ir, "  ret ptr null");
        let _ = writeln!(ir, "nonnull:");
        let _ = writeln!(
            ir,
            "  %tag_p = getelementptr inbounds %BinaricSum, ptr %src, i32 0, i32 0"
        );
        let _ = writeln!(ir, "  %tag = load i64, ptr %tag_p");
        let _ = writeln!(
            ir,
            "  %fp_p = getelementptr inbounds %BinaricSum, ptr %src, i32 0, i32 1"
        );
        let _ = writeln!(ir, "  %src_fields = load ptr, ptr %fp_p");
        let cases: Vec<String> = (0..variants.len())
            .map(|t| format!("i64 {t}, label %tag_{t}"))
            .collect();
        let _ = writeln!(ir, "  switch i64 %tag, label %trap [ {} ]", cases.join(" "));
        let _ = writeln!(ir, "trap:");
        let _ = writeln!(ir, "  unreachable");
        for (t, fields) in variants.iter().enumerate() {
            let nf = fields.len();
            let _ = writeln!(ir, "tag_{t}:");
            let _ = writeln!(
                ir,
                "  %dst_{t} = call ptr @binaric_sum_alloc(i64 {t}, i64 {nf})"
            );
            if nf > 0 {
                let _ = writeln!(
                    ir,
                    "  %dfp_{t} = getelementptr inbounds %BinaricSum, ptr %dst_{t}, i32 0, i32 1"
                );
                let _ = writeln!(ir, "  %df_{t} = load ptr, ptr %dfp_{t}");
                for (fidx, fty) in fields.iter().enumerate() {
                    let _ = writeln!(
                        ir,
                        "  %sp_{t}_{fidx} = getelementptr inbounds i64, ptr %src_fields, i64 {fidx}"
                    );
                    let _ = writeln!(ir, "  %sv_{t}_{fidx} = load i64, ptr %sp_{t}_{fidx}");
                    let cloned = match fty {
                        Type::Str => {
                            let _ = writeln!(
                                ir,
                                "  %p_{t}_{fidx} = inttoptr i64 %sv_{t}_{fidx} to ptr"
                            );
                            let _ = writeln!(
                                ir,
                                "  %cp_{t}_{fidx} = call ptr @binaric_clone_str(ptr %p_{t}_{fidx})"
                            );
                            let _ = writeln!(
                                ir,
                                "  %cv_{t}_{fidx} = ptrtoint ptr %cp_{t}_{fidx} to i64"
                            );
                            format!("%cv_{t}_{fidx}")
                        }
                        Type::Bytes | Type::Buf => {
                            let _ = writeln!(
                                ir,
                                "  %p_{t}_{fidx} = inttoptr i64 %sv_{t}_{fidx} to ptr"
                            );
                            let _ = writeln!(
                                ir,
                                "  %cp_{t}_{fidx} = call ptr @binaric_clone_bytes(ptr %p_{t}_{fidx})"
                            );
                            let _ = writeln!(
                                ir,
                                "  %cv_{t}_{fidx} = ptrtoint ptr %cp_{t}_{fidx} to i64"
                            );
                            format!("%cv_{t}_{fidx}")
                        }
                        Type::Sum(_) => {
                            let nid = nested_ids[fty];
                            let _ = writeln!(
                                ir,
                                "  %p_{t}_{fidx} = inttoptr i64 %sv_{t}_{fidx} to ptr"
                            );
                            let _ = writeln!(
                                ir,
                                "  %cp_{t}_{fidx} = call ptr @binaric_clone_sum_{nid}(ptr %p_{t}_{fidx})"
                            );
                            let _ = writeln!(
                                ir,
                                "  %cv_{t}_{fidx} = ptrtoint ptr %cp_{t}_{fidx} to i64"
                            );
                            format!("%cv_{t}_{fidx}")
                        }
                        Type::I64 | Type::Bool | Type::Cap(_) => format!("%sv_{t}_{fidx}"),
                    };
                    let _ = writeln!(
                        ir,
                        "  %dp_{t}_{fidx} = getelementptr inbounds i64, ptr %df_{t}, i64 {fidx}"
                    );
                    let _ = writeln!(ir, "  store i64 {cloned}, ptr %dp_{t}_{fidx}");
                }
            }
            let _ = writeln!(ir, "  ret ptr %dst_{t}");
        }
        let _ = writeln!(ir, "}}");
        self.clone_defs.push(ir);
        id
    }

    fn ensure_reclaim_sum(&mut self, ty: &Type) -> usize {
        if let Some(&id) = self.reclaim_sums.get(ty) {
            return id;
        }
        let Type::Sum(variants) = ty else {
            unreachable!("ensure_reclaim_sum expects Type::Sum");
        };
        let mut nested_ids = HashMap::new();
        for fields in variants {
            for fty in fields {
                if matches!(fty, Type::Sum(_)) && has_cap(fty) {
                    let nid = self.ensure_reclaim_sum(fty);
                    nested_ids.insert(fty.clone(), nid);
                }
            }
        }
        let id = self.reclaim_sums.len();
        self.reclaim_sums.insert(ty.clone(), id);
        let mut ir = String::new();
        let _ = writeln!(
            ir,
            "define private void @binaric_reclaim_sum_{id}(ptr %src, ptr %reclaim) {{"
        );
        let _ = writeln!(ir, "entry:");
        let _ = writeln!(ir, "  %isnull = icmp eq ptr %src, null");
        let _ = writeln!(ir, "  br i1 %isnull, label %done, label %nonnull");
        let _ = writeln!(ir, "done:");
        let _ = writeln!(ir, "  ret void");
        let _ = writeln!(ir, "nonnull:");
        let _ = writeln!(
            ir,
            "  %tag_p = getelementptr inbounds %BinaricSum, ptr %src, i32 0, i32 0"
        );
        let _ = writeln!(ir, "  %tag = load i64, ptr %tag_p");
        let _ = writeln!(
            ir,
            "  %fp_p = getelementptr inbounds %BinaricSum, ptr %src, i32 0, i32 1"
        );
        let _ = writeln!(ir, "  %src_fields = load ptr, ptr %fp_p");
        let cases: Vec<String> = (0..variants.len())
            .map(|t| format!("i64 {t}, label %tag_{t}"))
            .collect();
        let _ = writeln!(ir, "  switch i64 %tag, label %trap [ {} ]", cases.join(" "));
        let _ = writeln!(ir, "trap:");
        let _ = writeln!(ir, "  unreachable");
        for (t, fields) in variants.iter().enumerate() {
            let _ = writeln!(ir, "tag_{t}:");
            for (fidx, fty) in fields.iter().enumerate() {
                if !has_cap(fty) {
                    continue;
                }
                let _ = writeln!(
                    ir,
                    "  %sp_{t}_{fidx} = getelementptr inbounds i64, ptr %src_fields, i64 {fidx}"
                );
                let _ = writeln!(ir, "  %sv_{t}_{fidx} = load i64, ptr %sp_{t}_{fidx}");
                match fty {
                    Type::Cap(r) => {
                        let rcode = res_code(r.clone());
                        let _ = writeln!(
                            ir,
                            "  call void @binaric_reclaim_push(ptr %reclaim, i64 {rcode}, i64 %sv_{t}_{fidx})"
                        );
                    }
                    Type::Sum(_) => {
                        let nid = nested_ids[fty];
                        let _ =
                            writeln!(ir, "  %p_{t}_{fidx} = inttoptr i64 %sv_{t}_{fidx} to ptr");
                        let _ = writeln!(
                            ir,
                            "  call void @binaric_reclaim_sum_{nid}(ptr %p_{t}_{fidx}, ptr %reclaim)"
                        );
                    }
                    _ => {}
                }
            }
            let _ = writeln!(ir, "  ret void");
        }
        let _ = writeln!(ir, "}}");
        self.reclaim_defs.push(ir);
        id
    }
}

fn emit_spawn_clone_fn(hex: &str, arg_types: &[Type], helpers: &mut SpawnHelpers) -> String {
    let mut ir = String::new();
    let _ = writeln!(
        ir,
        "define void @binaric_spawn_clone_{hex}(ptr %raw_args) {{"
    );
    let _ = writeln!(ir, "entry:");
    for (i, ty) in arg_types.iter().enumerate() {
        if !needs_deep_clone(ty) {
            continue;
        }
        let _ = writeln!(
            ir,
            "  %slot_{i} = getelementptr inbounds i64, ptr %raw_args, i64 {i}"
        );
        let _ = writeln!(ir, "  %raw_{i} = load i64, ptr %slot_{i}");
        let _ = writeln!(ir, "  %p_{i} = inttoptr i64 %raw_{i} to ptr");
        match ty {
            Type::Str => {
                let _ = writeln!(ir, "  %cp_{i} = call ptr @binaric_clone_str(ptr %p_{i})");
            }
            Type::Bytes | Type::Buf => {
                let _ = writeln!(ir, "  %cp_{i} = call ptr @binaric_clone_bytes(ptr %p_{i})");
            }
            Type::Sum(_) => {
                let sid = helpers.ensure_clone_sum(ty);
                let _ = writeln!(
                    ir,
                    "  %cp_{i} = call ptr @binaric_clone_sum_{sid}(ptr %p_{i})"
                );
            }
            _ => unreachable!(),
        }
        let _ = writeln!(ir, "  %ci_{i} = ptrtoint ptr %cp_{i} to i64");
        let _ = writeln!(ir, "  store i64 %ci_{i}, ptr %slot_{i}");
    }
    let _ = writeln!(ir, "  ret void");
    let _ = writeln!(ir, "}}");
    ir
}

fn emit_spawn_trampoline_fn(
    hex: &str,
    arg_types: &[Type],
    result_types: &[Type],
    helpers: &mut SpawnHelpers,
) -> String {
    let mut ir = String::new();
    let _ = writeln!(
        ir,
        "define void @binaric_spawn_trampoline_{hex}(ptr %raw_args, ptr %reclaim) {{"
    );
    let _ = writeln!(ir, "entry:");
    let mut call_args = Vec::with_capacity(arg_types.len());
    for (i, ty) in arg_types.iter().enumerate() {
        let _ = writeln!(
            ir,
            "  %slot_{i} = getelementptr inbounds i64, ptr %raw_args, i64 {i}"
        );
        let _ = writeln!(ir, "  %raw_{i} = load i64, ptr %slot_{i}");
        let val = match ty {
            Type::I64 | Type::Cap(_) => format!("%raw_{i}"),
            Type::Bool => {
                let _ = writeln!(ir, "  %b_{i} = icmp ne i64 %raw_{i}, 0");
                format!("%b_{i}")
            }
            Type::Str | Type::Bytes | Type::Buf | Type::Sum(_) => {
                let _ = writeln!(ir, "  %p_{i} = inttoptr i64 %raw_{i} to ptr");
                format!("%p_{i}")
            }
        };
        call_args.push(format!("{} {val}", llvm_ty(ty)));
    }
    let res_vals = match result_types.len() {
        0 => {
            let _ = writeln!(
                ir,
                "  call void @binaric_fn_{hex}({})",
                call_args.join(", ")
            );
            Vec::new()
        }
        1 => {
            let _ = writeln!(
                ir,
                "  %res_0 = call {} @binaric_fn_{hex}({})",
                llvm_ty(&result_types[0]),
                call_args.join(", ")
            );
            vec!["%res_0".to_string()]
        }
        n => {
            let ret_ty = llvm_ret_ty(result_types);
            let _ = writeln!(
                ir,
                "  %res_all = call {ret_ty} @binaric_fn_{hex}({})",
                call_args.join(", ")
            );
            let mut vals = Vec::with_capacity(n);
            for i in 0..n {
                let _ = writeln!(ir, "  %res_{i} = extractvalue {ret_ty} %res_all, {i}");
                vals.push(format!("%res_{i}"));
            }
            vals
        }
    };
    for (val, ty) in res_vals.iter().zip(result_types.iter()) {
        match ty {
            Type::Cap(r) => {
                let rcode = res_code(r.clone());
                let _ = writeln!(
                    ir,
                    "  call void @binaric_reclaim_push(ptr %reclaim, i64 {rcode}, i64 {val})"
                );
            }
            Type::Sum(_) if has_cap(ty) => {
                let sid = helpers.ensure_reclaim_sum(ty);
                let _ = writeln!(
                    ir,
                    "  call void @binaric_reclaim_sum_{sid}(ptr {val}, ptr %reclaim)"
                );
            }
            _ => {}
        }
    }
    let _ = writeln!(ir, "  ret void");
    let _ = writeln!(ir, "}}");
    ir
}

fn pack_i64(out: &mut String, id: u32, tag: &str, ty: &Type, val: &str) -> String {
    match ty {
        Type::I64 | Type::Cap(_) => val.to_string(),
        Type::Bool => {
            let r = format!("%ct{id}_{tag}_z");
            let _ = writeln!(out, "  {r} = zext i1 {val} to i64");
            r
        }
        _ => {
            let r = format!("%ct{id}_{tag}_p");
            let _ = writeln!(out, "  {r} = ptrtoint ptr {val} to i64");
            r
        }
    }
}

fn unpack_val(out: &mut String, id: u32, tag: &str, ty: &Type, raw: &str) -> String {
    match ty {
        Type::I64 | Type::Cap(_) => raw.to_string(),
        Type::Bool => {
            let r = format!("%ct{id}_{tag}_b");
            let _ = writeln!(out, "  {r} = icmp ne i64 {raw}, 0");
            r
        }
        _ => {
            let r = format!("%ct{id}_{tag}_u");
            let _ = writeln!(out, "  {r} = inttoptr i64 {raw} to ptr");
            r
        }
    }
}

impl SpawnHelpers {
    fn ensure_chan_clone(&mut self, ty: &Type) -> usize {
        if let Some(&id) = self.chan_clones.get(ty) {
            return id;
        }
        let id = self.chan_clones.len();
        self.chan_clones.insert(ty.clone(), id);
        let mut ir = String::new();
        let _ = writeln!(ir, "define i64 @binaric_chan_clone_{id}(i64 %val) {{");
        let _ = writeln!(ir, "entry:");
        let cloned = match ty {
            Type::Str => {
                let _ = writeln!(ir, "  %p = inttoptr i64 %val to ptr");
                let _ = writeln!(ir, "  %c = call ptr @binaric_clone_str(ptr %p)");
                "%c".to_string()
            }
            Type::Bytes | Type::Buf => {
                let _ = writeln!(ir, "  %p = inttoptr i64 %val to ptr");
                let _ = writeln!(ir, "  %c = call ptr @binaric_clone_bytes(ptr %p)");
                "%c".to_string()
            }
            Type::Sum(_) => {
                let sid = self.ensure_clone_sum(ty);
                let _ = writeln!(ir, "  %p = inttoptr i64 %val to ptr");
                let _ = writeln!(ir, "  %c = call ptr @binaric_clone_sum_{sid}(ptr %p)");
                "%c".to_string()
            }
            _ => "%val".to_string(),
        };
        if cloned == "%val" {
            let _ = writeln!(ir, "  ret i64 %val");
        } else {
            let _ = writeln!(ir, "  %r = ptrtoint ptr {cloned} to i64");
            let _ = writeln!(ir, "  ret i64 %r");
        }
        let _ = writeln!(ir, "}}");
        self.clone_defs.push(ir);
        id
    }

    fn ensure_chan_reclaim(&mut self, ty: &Type) -> usize {
        if let Some(&id) = self.chan_reclaims.get(ty) {
            return id;
        }
        let id = self.chan_reclaims.len();
        self.chan_reclaims.insert(ty.clone(), id);
        let mut ir = String::new();
        let _ = writeln!(
            ir,
            "define void @binaric_chan_reclaim_{id}(i64 %val, ptr %reclaim) {{"
        );
        let _ = writeln!(ir, "entry:");
        match ty {
            Type::Cap(r) => {
                let code = res_code(r.clone());
                let _ = writeln!(
                    ir,
                    "  call void @binaric_reclaim_push(ptr %reclaim, i64 {code}, i64 %val)"
                );
            }
            Type::Sum(_) => {
                let sid = self.ensure_reclaim_sum(ty);
                let _ = writeln!(ir, "  %p = inttoptr i64 %val to ptr");
                let _ = writeln!(
                    ir,
                    "  call void @binaric_reclaim_sum_{sid}(ptr %p, ptr %reclaim)"
                );
            }
            _ => {}
        }
        let _ = writeln!(ir, "  ret void");
        let _ = writeln!(ir, "}}");
        self.reclaim_defs.push(ir);
        id
    }

    fn ensure_default_sum(&mut self, ty: &Type) -> usize {
        if let Some(&id) = self.chan_defaults.get(ty) {
            return id;
        }
        let Type::Sum(variants) = ty else {
            unreachable!("default sum");
        };
        let id = self.chan_defaults.len();
        self.chan_defaults.insert(ty.clone(), id);
        let fields = variants.first().cloned().unwrap_or_default();
        let mut nested = Vec::new();
        for f in &fields {
            if matches!(f, Type::Sum(_)) {
                nested.push((f.clone(), self.ensure_default_sum(f)));
            }
        }
        let mut ir = String::new();
        let _ = writeln!(ir, "define ptr @binaric_default_sum_{id}() {{");
        let _ = writeln!(ir, "entry:");
        let _ = writeln!(
            ir,
            "  %s = call ptr @binaric_sum_alloc(i64 0, i64 {})",
            fields.len()
        );
        if !fields.is_empty() {
            let _ = writeln!(
                ir,
                "  %fp = getelementptr inbounds %BinaricSum, ptr %s, i32 0, i32 1"
            );
            let _ = writeln!(ir, "  %f = load ptr, ptr %fp");
            for (i, f) in fields.iter().enumerate() {
                let slot = format!("%d{i}");
                let _ = writeln!(ir, "  {slot} = getelementptr inbounds i64, ptr %f, i64 {i}");
                match f {
                    Type::Str | Type::Bytes | Type::Buf => {
                        let _ = writeln!(ir, "  %e{i} = call ptr @binaric_empty_bytes()");
                        let _ = writeln!(ir, "  %ei{i} = ptrtoint ptr %e{i} to i64");
                        let _ = writeln!(ir, "  store i64 %ei{i}, ptr {slot}");
                    }
                    Type::Sum(_) => {
                        let did = nested
                            .iter()
                            .find(|(t, _)| t == f)
                            .map(|(_, n)| *n)
                            .unwrap();
                        let _ = writeln!(ir, "  %n{i} = call ptr @binaric_default_sum_{did}()");
                        let _ = writeln!(ir, "  %ni{i} = ptrtoint ptr %n{i} to i64");
                        let _ = writeln!(ir, "  store i64 %ni{i}, ptr {slot}");
                    }
                    _ => {
                        let _ = writeln!(ir, "  store i64 0, ptr {slot}");
                    }
                }
            }
        }
        let _ = writeln!(ir, "  ret ptr %s");
        let _ = writeln!(ir, "}}");
        self.clone_defs.push(ir);
        id
    }
}

fn lower_chan_typed(
    id: u32,
    op: ChanTypedOp,
    msg_ty: &Type,
    inputs: &[String],
    helpers: &mut SpawnHelpers,
    out: &mut String,
) -> Result<Vec<String>, LlvmError> {
    let linear = msg_ty.is_linear();
    match op {
        ChanTypedOp::ChanNewT => {
            let drop = if has_cap(msg_ty) {
                let rid = helpers.ensure_chan_reclaim(msg_ty);
                format!("@binaric_chan_reclaim_{rid}")
            } else {
                "null".to_string()
            };
            let _ = writeln!(
                out,
                "  %n{id}_0 = call i64 @binaric_chan_new_t(i64 {}, ptr {drop}, ptr %ct{id}_sum)",
                inputs[0]
            );
            let _ = writeln!(out, "  %n{id}_1 = load ptr, ptr %ct{id}_sum");
            Ok(vec![format!("%n{id}_0"), format!("%n{id}_1")])
        }
        ChanTypedOp::TxDupT | ChanTypedOp::RxDupT => {
            let cfn = if op == ChanTypedOp::TxDupT {
                "binaric_tx_dup"
            } else {
                "binaric_rx_dup"
            };
            let _ = writeln!(
                out,
                "  %n{id}_0 = call i64 @{cfn}(i64 {}, ptr %ct{id}_sum)",
                inputs[0]
            );
            let _ = writeln!(out, "  %n{id}_1 = load ptr, ptr %ct{id}_sum");
            Ok(vec![format!("%n{id}_0"), format!("%n{id}_1")])
        }
        ChanTypedOp::TxCloseT | ChanTypedOp::RxCloseT => {
            let code = if op == ChanTypedOp::TxCloseT { 26 } else { 27 };
            let _ = writeln!(
                out,
                "  %n{id}_0 = call ptr @binaric_cap_close(i64 {code}, i64 {})",
                inputs[0]
            );
            Ok(vec![format!("%n{id}_0")])
        }
        ChanTypedOp::TxCloseTotalT | ChanTypedOp::RxCloseTotalT => {
            let code = if op == ChanTypedOp::TxCloseTotalT {
                26
            } else {
                27
            };
            let _ = writeln!(
                out,
                "  %ct{id}_cerr = call i64 @binaric_cap_close_total(i64 {code}, i64 {})",
                inputs[0]
            );
            let _ = writeln!(out, "  %n{id}_0 = icmp eq i64 %ct{id}_cerr, 0");
            let _ = writeln!(out, "  %n{id}_1 = add i64 %ct{id}_cerr, 0");
            Ok(vec![format!("%n{id}_0"), format!("%n{id}_1")])
        }
        ChanTypedOp::ChanSendT | ChanTypedOp::ChanSendWaitT => {
            let wait = if op == ChanTypedOp::ChanSendWaitT {
                1
            } else {
                0
            };
            let packed = pack_i64(out, id, "sv", msg_ty, &inputs[1]);
            let deep = needs_deep_clone(msg_ty);
            let (send_val, arena, accounted) = if deep {
                let cid = helpers.ensure_chan_clone(msg_ty);
                // `arena_enter` clears `min_cap`; set the 256-byte chunk size afterwards.
                let _ = writeln!(
                    out,
                    "  %ct{id}_prev = call ptr @binaric_arena_enter(ptr %ct{id}_msg)"
                );
                let _ = writeln!(
                    out,
                    "  call void @binaric_arena_set_min_cap(ptr %ct{id}_msg, i64 256)"
                );
                let _ = writeln!(
                    out,
                    "  %ct{id}_cloned = call i64 @binaric_chan_clone_{cid}(i64 {packed})"
                );
                let _ = writeln!(
                    out,
                    "  %ct{id}_acct = call i64 @binaric_arena_used_bytes(ptr %ct{id}_msg)"
                );
                let _ = writeln!(out, "  call void @binaric_arena_switch(ptr %ct{id}_prev)");
                (
                    format!("%ct{id}_cloned"),
                    format!("%ct{id}_msg"),
                    format!("%ct{id}_acct"),
                )
            } else {
                let n = if matches!(msg_ty, Type::Bool) { 1 } else { 8 };
                (packed, "null".to_string(), n.to_string())
            };
            let _ = writeln!(
                out,
                "  %n{id}_0 = call i64 @binaric_chan_send_typed(i64 {}, i64 {send_val}, ptr {arena}, i64 {accounted}, i64 {wait}, ptr %ct{id}_ok, ptr %ct{id}_err)",
                inputs[0]
            );
            let _ = writeln!(out, "  %ct{id}_okv = load i64, ptr %ct{id}_ok");
            let _ = writeln!(out, "  %ct{id}_errv = load i64, ptr %ct{id}_err");
            if deep {
                let _ = writeln!(out, "  %ct{id}_fail = icmp eq i64 %ct{id}_okv, 0");
                let fail = format!("Lct{id}_fail");
                let done = format!("Lct{id}_sdone");
                let _ = writeln!(out, "  br i1 %ct{id}_fail, label %{fail}, label %{done}");
                let _ = writeln!(out, "{fail}:");
                let _ = writeln!(out, "  call void @binaric_arena_destroy(ptr %ct{id}_msg)");
                let _ = writeln!(out, "  br label %{done}");
                let _ = writeln!(out, "{done}:");
            }
            if linear {
                let _ = writeln!(out, "  %ct{id}_sok = icmp ne i64 %ct{id}_okv, 0");
                let ok_l = format!("Lct{id}_sok");
                let bad_l = format!("Lct{id}_sbad");
                let end_l = format!("Lct{id}_send");
                let _ = writeln!(out, "  br i1 %ct{id}_sok, label %{ok_l}, label %{bad_l}");
                let _ = writeln!(out, "{ok_l}:");
                let _ = writeln!(
                    out,
                    "  %ct{id}_oksum = call ptr @binaric_sum_alloc(i64 0, i64 0)"
                );
                let _ = writeln!(out, "  br label %{end_l}");
                let _ = writeln!(out, "{bad_l}:");
                let nfields = 2;
                let _ = writeln!(
                    out,
                    "  %ct{id}_badsum = call ptr @binaric_sum_alloc(i64 1, i64 {nfields})"
                );
                let _ = writeln!(
                    out,
                    "  %ct{id}_bfp = getelementptr inbounds %BinaricSum, ptr %ct{id}_badsum, i32 0, i32 1"
                );
                let _ = writeln!(out, "  %ct{id}_bf = load ptr, ptr %ct{id}_bfp");
                let orig = pack_i64(out, id, "orig", msg_ty, &inputs[1]);
                let _ = writeln!(out, "  store i64 {orig}, ptr %ct{id}_bf");
                let _ = writeln!(
                    out,
                    "  %ct{id}_ef = getelementptr inbounds i64, ptr %ct{id}_bf, i64 1"
                );
                let _ = writeln!(out, "  store i64 %ct{id}_errv, ptr %ct{id}_ef");
                let _ = writeln!(out, "  br label %{end_l}");
                let _ = writeln!(out, "{end_l}:");
                let _ = writeln!(
                    out,
                    "  %n{id}_1 = phi ptr [ %ct{id}_oksum, %{ok_l} ], [ %ct{id}_badsum, %{bad_l} ]"
                );
                Ok(vec![format!("%n{id}_0"), format!("%n{id}_1")])
            } else {
                let _ = writeln!(out, "  %n{id}_1 = icmp ne i64 %ct{id}_okv, 0");
                let _ = writeln!(out, "  %n{id}_2 = add i64 %ct{id}_errv, 0");
                Ok(vec![
                    format!("%n{id}_0"),
                    format!("%n{id}_1"),
                    format!("%n{id}_2"),
                ])
            }
        }
        ChanTypedOp::ChanRecvT | ChanTypedOp::ChanTryRecvT => {
            let try_only = if op == ChanTypedOp::ChanTryRecvT {
                1
            } else {
                0
            };
            let _ = writeln!(
                out,
                "  %n{id}_0 = call i64 @binaric_chan_recv_typed(i64 {}, i64 {try_only}, ptr %ct{id}_val, ptr %ct{id}_arena, ptr %ct{id}_ok, ptr %ct{id}_err)",
                inputs[0]
            );
            let _ = writeln!(out, "  %ct{id}_okv = load i64, ptr %ct{id}_ok");
            let _ = writeln!(out, "  %ct{id}_errv = load i64, ptr %ct{id}_err");
            let _ = writeln!(out, "  %ct{id}_raw = load i64, ptr %ct{id}_val");
            let deep = needs_deep_clone(msg_ty);
            let got = if deep {
                let cid = helpers.ensure_chan_clone(msg_ty);
                let _ = writeln!(out, "  %ct{id}_rok = icmp ne i64 %ct{id}_okv, 0");
                let yes = format!("Lct{id}_ryes");
                let no = format!("Lct{id}_rno");
                let end = format!("Lct{id}_rend");
                let _ = writeln!(out, "  br i1 %ct{id}_rok, label %{yes}, label %{no}");
                let _ = writeln!(out, "{yes}:");
                let _ = writeln!(
                    out,
                    "  %ct{id}_rcl = call i64 @binaric_chan_clone_{cid}(i64 %ct{id}_raw)"
                );
                let _ = writeln!(out, "  call void @binaric_arena_destroy(ptr %ct{id}_arena)");
                let _ = writeln!(out, "  br label %{end}");
                let _ = writeln!(out, "{no}:");
                let _ = writeln!(out, "  br label %{end}");
                let _ = writeln!(out, "{end}:");
                let _ = writeln!(
                    out,
                    "  %ct{id}_got = phi i64 [ %ct{id}_rcl, %{yes} ], [ 0, %{no} ]"
                );
                format!("%ct{id}_got")
            } else {
                format!("%ct{id}_raw")
            };
            if linear {
                let _ = writeln!(out, "  %ct{id}_lok = icmp ne i64 %ct{id}_okv, 0");
                let yes = format!("Lct{id}_lyes");
                let no = format!("Lct{id}_lno");
                let end = format!("Lct{id}_lend");
                let _ = writeln!(out, "  br i1 %ct{id}_lok, label %{yes}, label %{no}");
                let _ = writeln!(out, "{yes}:");
                let _ = writeln!(
                    out,
                    "  %ct{id}_lsum = call ptr @binaric_sum_alloc(i64 0, i64 1)"
                );
                let _ = writeln!(
                    out,
                    "  %ct{id}_lfp = getelementptr inbounds %BinaricSum, ptr %ct{id}_lsum, i32 0, i32 1"
                );
                let _ = writeln!(out, "  %ct{id}_lf = load ptr, ptr %ct{id}_lfp");
                let _ = writeln!(out, "  store i64 {got}, ptr %ct{id}_lf");
                let _ = writeln!(out, "  br label %{end}");
                let _ = writeln!(out, "{no}:");
                let _ = writeln!(
                    out,
                    "  %ct{id}_esum = call ptr @binaric_sum_alloc(i64 1, i64 1)"
                );
                let _ = writeln!(
                    out,
                    "  %ct{id}_efp = getelementptr inbounds %BinaricSum, ptr %ct{id}_esum, i32 0, i32 1"
                );
                let _ = writeln!(out, "  %ct{id}_ef = load ptr, ptr %ct{id}_efp");
                let _ = writeln!(out, "  store i64 %ct{id}_errv, ptr %ct{id}_ef");
                let _ = writeln!(out, "  br label %{end}");
                let _ = writeln!(out, "{end}:");
                let _ = writeln!(
                    out,
                    "  %n{id}_1 = phi ptr [ %ct{id}_lsum, %{yes} ], [ %ct{id}_esum, %{no} ]"
                );
                Ok(vec![format!("%n{id}_0"), format!("%n{id}_1")])
            } else {
                let _ = writeln!(out, "  %n{id}_1 = icmp ne i64 %ct{id}_okv, 0");
                let value = if matches!(msg_ty, Type::Sum(_)) {
                    let did = helpers.ensure_default_sum(msg_ty);
                    let _ = writeln!(out, "  %ct{id}_cok = icmp ne i64 %ct{id}_okv, 0");
                    let yes = format!("Lct{id}_cyes");
                    let no = format!("Lct{id}_cno");
                    let end = format!("Lct{id}_cend");
                    let _ = writeln!(out, "  br i1 %ct{id}_cok, label %{yes}, label %{no}");
                    let _ = writeln!(out, "{yes}:");
                    let okp = unpack_val(out, id, "oksum", msg_ty, &got);
                    let _ = writeln!(out, "  br label %{end}");
                    let _ = writeln!(out, "{no}:");
                    let _ = writeln!(out, "  %ct{id}_def = call ptr @binaric_default_sum_{did}()");
                    let _ = writeln!(out, "  br label %{end}");
                    let _ = writeln!(out, "{end}:");
                    let _ = writeln!(
                        out,
                        "  %n{id}_2 = phi ptr [ {okp}, %{yes} ], [ %ct{id}_def, %{no} ]"
                    );
                    format!("%n{id}_2")
                } else if deep {
                    // Failed str/bytes/buf: a non-null empty value, never a null pointer.
                    let _ = writeln!(out, "  %ct{id}_cok = icmp ne i64 %ct{id}_okv, 0");
                    let yes = format!("Lct{id}_cyes");
                    let no = format!("Lct{id}_cno");
                    let end = format!("Lct{id}_cend");
                    let _ = writeln!(out, "  br i1 %ct{id}_cok, label %{yes}, label %{no}");
                    let _ = writeln!(out, "{yes}:");
                    let okp = unpack_val(out, id, "okb", msg_ty, &got);
                    let _ = writeln!(out, "  br label %{end}");
                    let _ = writeln!(out, "{no}:");
                    let _ = writeln!(out, "  %ct{id}_emp = call ptr @binaric_empty_bytes()");
                    let _ = writeln!(out, "  br label %{end}");
                    let _ = writeln!(out, "{end}:");
                    let _ = writeln!(
                        out,
                        "  %n{id}_2 = phi ptr [ {okp}, %{yes} ], [ %ct{id}_emp, %{no} ]"
                    );
                    format!("%n{id}_2")
                } else {
                    let v = unpack_val(out, id, "rv", msg_ty, &got);
                    let _ = writeln!(
                        out,
                        "  %n{id}_2 = {}",
                        match msg_ty {
                            Type::Bool => format!("and i1 {v}, true"),
                            Type::I64 | Type::Cap(_) => format!("add i64 {v}, 0"),
                            _ => format!("bitcast ptr {v} to ptr"),
                        }
                    );
                    format!("%n{id}_2")
                };
                let _ = writeln!(out, "  %n{id}_3 = add i64 %ct{id}_errv, 0");
                Ok(vec![
                    format!("%n{id}_0"),
                    format!("%n{id}_1"),
                    value,
                    format!("%n{id}_3"),
                ])
            }
        }
        ChanTypedOp::ChanSendAfterT { .. }
        | ChanTypedOp::GpioWatchT { .. }
        | ChanTypedOp::TouchWatchT { .. }
        | ChanTypedOp::StdinWatchT { .. } => Err(LlvmError::Unsupported(format!(
            "{} has no native lowering",
            op.name()
        ))),
    }
}

fn matched_fastpath(
    hash: SubgraphHash,
    prog: &Program,
    opts: LlvmEmitOptions,
) -> Option<&'static FastPathEntry> {
    if !opts.enable_fastpath {
        return None;
    }
    let entry = lookup_fastpath(hash)?;
    let body = prog.regions.get(&prog.body)?;
    if matches_fastpath_sig(entry, prog.declared_effects, &body.args, &body.results) {
        Some(entry)
    } else {
        None
    }
}

/// Why native code cannot run `kind`, naming the op; `None` if it can. The one list of refused
/// ops: [`emit_llvm_module`] applies it to every reachable subgraph before lowering, and
/// `binaric check --native` through [`check_native_lowerable`].
fn native_node_refusal(kind: &NodeKind) -> Option<String> {
    match kind {
        NodeKind::Hole(_) => Some("cannot lower an uncommitted Hole node".to_string()),
        NodeKind::Par { .. } => Some(
            "par (structured fork-join) has no native lowering; use the interpreter or BIRC"
                .to_string(),
        ),
        NodeKind::ChanTyped { op, msg_ty } => {
            let event = matches!(
                op,
                ChanTypedOp::ChanSendAfterT { .. }
                    | ChanTypedOp::GpioWatchT { .. }
                    | ChanTypedOp::TouchWatchT { .. }
                    | ChanTypedOp::StdinWatchT { .. }
            );
            if event {
                Some(format!(
                    "{} (event sources) has no native lowering; use the interpreter or BIRC",
                    op.name()
                ))
            } else {
                native_type_refusal(msg_ty).map(|why| {
                    format!(
                        "{} cannot carry a message native code refuses: {why}",
                        op.name()
                    )
                })
            }
        }
        NodeKind::PeriphCall { op, param } => Some(format!(
            "hardware contract {}({param}) has no native host target; use BIRC/embed",
            op.name()
        )),
        NodeKind::BedrockCall(bedrock) => match bedrock {
            BedrockId::Total(TotalClose::CarryTx(_) | TotalClose::CarryRx(_)) => Some(format!(
                "{} has no native lowering (as for its /1 form); use the interpreter or BIRC",
                bedrock.name()
            )),
            BedrockId::ChanSendAfter | BedrockId::ChanCarry(..) | BedrockId::RxDupOf(..) => {
                Some(format!(
                    "{} (carrying channels and timers) has no native lowering; use the interpreter or BIRC",
                    bedrock.name()
                ))
            }
            BedrockId::EnvGet
            | BedrockId::ProcSpawn
            | BedrockId::ChildWrite
            | BedrockId::ChildCloseStdin
            | BedrockId::ChildRead
            | BedrockId::ChildKill
            | BedrockId::ChildWait => {
                Some(format!(
                    "{} (environment and processes) has no native lowering; use the interpreter or BIRC",
                    bedrock.name()
                ))
            }
            BedrockId::UiSize
            | BedrockId::UiSetTitle
            | BedrockId::UiMeasureText
            | BedrockId::UiPresent
            | BedrockId::UiPollEvent
            | BedrockId::UiImageStat
            | BedrockId::UiImageLoad
            | BedrockId::UiImageCreate
            | BedrockId::UiImageEncodePng
            | BedrockId::UiImageFree
            | BedrockId::UiImageRender
            | BedrockId::UiFontLoad
            | BedrockId::UiFontFree
            | BedrockId::UiFontMetrics
            | BedrockId::UiSetFullscreen
            | BedrockId::UiMeasureTextFx
            | BedrockId::UiTextAdvances
            | BedrockId::UiFontLineMetrics => {
                Some(format!(
                    "{} (window UI) has no native lowering; {UI_HINT}",
                    bedrock.name()
                ))
            }
            BedrockId::UiClipboardGet | BedrockId::UiClipboardSet => {
                Some(format!(
                    "{} (clipboard) has no native lowering; {UI_HINT}",
                    bedrock.name()
                ))
            }
            BedrockId::TrustCount | BedrockId::TrustLookup | BedrockId::TrustAt => {
                Some(format!(
                    "{} (trust) has no native lowering; {UI_HINT}",
                    bedrock.name()
                ))
            }
            BedrockId::OtaApply => {
                Some("ota_apply has no native host target; use BIRC/embed".to_string())
            }
            _ => None,
        },
        _ => None,
    }
}

fn refused_native(kind: &NodeKind) -> LlvmError {
    LlvmError::Unsupported(
        native_node_refusal(kind).unwrap_or_else(|| "no native lowering".to_string()),
    )
}

/// Why native code cannot run `prog`: an op it refuses, or else a capability it has no runtime
/// for (a program may pass one along without using it).
fn native_refusal(prog: &Program) -> Option<String> {
    if let Some(why) = prog
        .nodes
        .values()
        .find_map(|n| native_node_refusal(&n.kind))
    {
        return Some(why);
    }
    prog.regions
        .values()
        .flat_map(|r| r.args.iter().chain(r.results.iter()))
        .find_map(native_type_refusal)
}

fn native_type_refusal(ty: &Type) -> Option<String> {
    let res = match ty {
        Type::Cap(res) => res,
        Type::Sum(variants) => return variants.iter().flatten().find_map(native_type_refusal),
        _ => return None,
    };
    let (what, hint) = match res {
        ResourceId::Window => ("window UI", UI_HINT),
        ResourceId::Clipboard => ("clipboard", UI_HINT),
        ResourceId::Trust => ("trust", UI_HINT),
        ResourceId::TxOf(_) | ResourceId::RxOf(_) => ("carrying channels", USE_OTHER_ENGINE),
        ResourceId::TxT(t) | ResourceId::RxT(t) => return native_type_refusal(t),
        ResourceId::Env | ResourceId::Proc | ResourceId::Child => {
            ("environment and processes", USE_OTHER_ENGINE)
        }
        _ => return None,
    };
    Some(format!(
        "Cap<{}> ({what}) has no native lowering; {hint}",
        res.name()
    ))
}

/// Whether `binaric compile` can lower `root` and everything it calls or spawns. The error
/// names the offending op and the subgraph it is in. This runs the real lowering and drops its
/// output, so the two cannot disagree; no C compiler is needed.
pub fn check_native_lowerable(
    root: &CommittedProgram,
    resolver: &dyn SubgraphResolver,
) -> Result<(), LlvmError> {
    emit_llvm_module(root, resolver).map(|_| ())
}

pub fn emit_llvm_module(
    root: &CommittedProgram,
    resolver: &dyn SubgraphResolver,
) -> Result<LlvmModule, LlvmError> {
    emit_llvm_module_with_options(root, resolver, LlvmEmitOptions::default())
}

pub fn emit_llvm_module_with_options(
    root: &CommittedProgram,
    resolver: &dyn SubgraphResolver,
    opts: LlvmEmitOptions,
) -> Result<LlvmModule, LlvmError> {
    let root_hash = SubgraphHash(root.hash);
    if let Some(res) = root
        .program
        .regions
        .get(&root.program.body)
        .and_then(|r| r.args.iter().chain(r.results.iter()).find_map(hw_cap_in))
    {
        return Err(LlvmError::Unsupported(format!(
            "hardware cap {} has no native host target; use BIRC/embed",
            res.name()
        )));
    }
    if root
        .program
        .regions
        .get(&root.program.body)
        .is_some_and(|r| {
            r.args
                .iter()
                .chain(r.results.iter())
                .any(|t| *t == Type::Buf)
        })
    {
        return Err(LlvmError::Unsupported(
            "Buf cannot cross the program boundary (freeze it or build it inside)".to_string(),
        ));
    }
    if !root.program.regions.contains_key(&root.program.body) {
        return Err(InterpError::RuntimeError(format!(
            "missing root region {:?}",
            root.program.body
        ))
        .into());
    }

    let mut functions = vec![root_hash];
    let mut visited: HashSet<SubgraphHash> = HashSet::new();
    visited.insert(root_hash);
    let mut callees: BTreeMap<SubgraphHash, CommittedProgram> = BTreeMap::new();
    let mut spawn_targets: BTreeSet<SubgraphHash> = BTreeSet::new();
    let mut queue: VecDeque<SubgraphHash> = VecDeque::new();
    queue.push_back(root_hash);

    while let Some(curr_hash) = queue.pop_front() {
        let curr_prog = if curr_hash == root_hash {
            &root.program
        } else {
            &callees[&curr_hash].program
        };
        if matched_fastpath(curr_hash, curr_prog, opts).is_some() {
            continue;
        }
        if let Some(why) = native_refusal(curr_prog) {
            let place = if curr_hash == root_hash {
                "the root program".to_string()
            } else {
                format!("subgraph #{}", curr_hash.to_hex())
            };
            return Err(LlvmError::Unsupported(format!("{why} (in {place})")));
        }
        type CallSiteSpec = (
            NodeId,
            SubgraphHash,
            Vec<Type>,
            Option<Vec<Type>>,
            crate::ir::EffectMask,
        );
        let calls: Vec<CallSiteSpec> = curr_prog
            .nodes
            .iter()
            .filter_map(|(&nid, node)| match &node.kind {
                NodeKind::Call {
                    target,
                    arg_types,
                    result_types,
                    effects,
                } => Some((
                    nid,
                    *target,
                    arg_types.clone(),
                    Some(result_types.clone()),
                    *effects,
                )),
                NodeKind::Spawn {
                    target,
                    arg_types,
                    effects,
                } => Some((nid, *target, arg_types.clone(), None, *effects)),
                _ => None,
            })
            .collect();

        for (nid, target, arg_types, result_types, effects) in calls {
            let is_spawn = result_types.is_none();
            let kind = if is_spawn { "Spawn" } else { "Call" };
            if target != root_hash && !callees.contains_key(&target) {
                let resolved = resolver.resolve(target)?;
                callees.insert(target, resolved);
            }
            let callee = if target == root_hash {
                root
            } else {
                &callees[&target]
            };

            if callee.hash != target.0 {
                return Err(InterpError::RuntimeError(format!(
                    "{kind} {nid:?} hash mismatch: expected #{}, got #{}",
                    target.to_hex(),
                    callee.hash_hex()
                ))
                .into());
            }
            if callee.program.declared_effects != effects {
                return Err(InterpError::RuntimeError(format!(
                    "{kind} {nid:?} effects mismatch: expected {:?}, got {:?}",
                    effects, callee.program.declared_effects
                ))
                .into());
            }
            let callee_body = callee
                .program
                .regions
                .get(&callee.program.body)
                .ok_or_else(|| {
                    InterpError::RuntimeError(format!(
                        "{kind} {nid:?} callee missing root region {:?}",
                        callee.program.body
                    ))
                })?;
            if callee_body.args != arg_types {
                return Err(InterpError::RuntimeError(format!(
                    "{kind} {nid:?} arg types mismatch: expected {:?}, got {:?}",
                    arg_types, callee_body.args
                ))
                .into());
            }
            if let Some(expected_results) = result_types {
                if callee_body.results != expected_results {
                    return Err(InterpError::RuntimeError(format!(
                        "Call {nid:?} result types mismatch: expected {:?}, got {:?}",
                        expected_results, callee_body.results
                    ))
                    .into());
                }
            }
            if is_spawn {
                spawn_targets.insert(target);
            }

            if visited.insert(target) {
                functions.push(target);
                queue.push_back(target);
            }
        }
    }

    let mut pools = LiteralPools::default();
    let mut fn_ir_blocks = Vec::with_capacity(functions.len());
    let mut used_fastpath_blake3 = false;
    let mut uses_crypto = false;
    // Clone/sum helpers must exist before any function is lowered: `theta` loop
    // promotion asks `ensure_clone_sum` for deep-copy thunks during lowering.
    let mut spawn_helpers = SpawnHelpers::default();
    for &fn_hash in &functions {
        let prog = if fn_hash == root_hash {
            &root.program
        } else {
            &callees[&fn_hash].program
        };
        if prog_uses_crypto(prog) {
            uses_crypto = true;
        }
        if let Some(fp) = matched_fastpath(fn_hash, prog, opts) {
            match fp.kind {
                FastPathKind::Blake3Hash => {
                    used_fastpath_blake3 = true;
                    let hex = fn_hash.to_hex();
                    let ir = format!(
                        "; fast-path pinned to reference graph #{hex} ({})\ndefine ptr @binaric_fn_{hex}(ptr %arg0) {{\nentry:\n  %fp = call ptr @{}(ptr %arg0)\n  ret ptr %fp\n}}\n",
                        fp.name, fp.c_symbol
                    );
                    fn_ir_blocks.push(ir);
                }
            }
        } else {
            fn_ir_blocks.push(lower_function(
                prog,
                fn_hash,
                &mut pools,
                &mut spawn_helpers,
            )?);
        }
    }

    let mut spawn_ir_blocks = Vec::new();
    for &target in &spawn_targets {
        let prog = if target == root_hash {
            &root.program
        } else {
            &callees[&target].program
        };
        let body = &prog.regions[&prog.body];
        let hex = target.to_hex();
        if body.args.iter().any(needs_deep_clone) {
            spawn_ir_blocks.push(emit_spawn_clone_fn(&hex, &body.args, &mut spawn_helpers));
        }
        spawn_ir_blocks.push(emit_spawn_trampoline_fn(
            &hex,
            &body.args,
            &body.results,
            &mut spawn_helpers,
        ));
    }

    let entry_ir = emit_entry_wrapper(root)?;

    let mut ir_text = String::new();
    let _ = writeln!(ir_text, "%BinaricBytes = type {{ i64, ptr }}");
    let _ = writeln!(ir_text, "%BinaricSum = type {{ i64, ptr }}");
    let _ = writeln!(ir_text, "%BinaricArena = type {{ ptr, i64 }}");
    let _ = writeln!(ir_text);
    let _ = writeln!(ir_text, "declare i64 @binaric_stdout_write(i64, ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_kv_get(i64, ptr, ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_kv_put(i64, ptr, i64)");
    let _ = writeln!(ir_text, "declare i64 @binaric_str_eq(ptr, ptr)");
    let _ = writeln!(ir_text, "declare ptr @binaric_str_concat(ptr, ptr)");
    let _ = writeln!(ir_text, "declare ptr @binaric_i64_to_str(i64)");
    let _ = writeln!(ir_text, "declare i64 @binaric_secret_get(i64, ptr, ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_clock_now_ms(i64, ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_args_count(i64, ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_args_get(i64, i64, ptr, ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_http_respond(i64, i64, ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_bytes_eq(ptr, ptr)");
    let _ = writeln!(ir_text, "declare ptr @binaric_bytes_concat(ptr, ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_bytes_at(ptr, i64, ptr)");
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_bytes_slice(ptr, i64, i64, ptr)"
    );
    let _ = writeln!(ir_text, "declare ptr @binaric_bytes_of_u8(i64)");
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_bytes_find(ptr, i64, ptr, ptr)"
    );
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_bytes_find_any(ptr, i64, ptr, ptr)"
    );
    let _ = writeln!(ir_text, "declare i64 @binaric_bytes_u16_le(ptr, i64, ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_bytes_u32_le(ptr, i64, ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_bytes_u64_le(ptr, i64, ptr)");
    let _ = writeln!(ir_text, "declare ptr @binaric_bytes_of_u16_le(i64)");
    let _ = writeln!(ir_text, "declare ptr @binaric_bytes_of_u32_le(i64)");
    let _ = writeln!(ir_text, "declare ptr @binaric_bytes_of_u64_le(i64)");
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_buf_set_u16_le(ptr, i64, i64)"
    );
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_buf_set_u32_le(ptr, i64, i64)"
    );
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_buf_set_u64_le(ptr, i64, i64)"
    );
    let _ = writeln!(ir_text, "declare i64 @binaric_crc32(ptr)");
    let _ = writeln!(ir_text, "declare ptr @binaric_blake3(ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_fs_lock(i64, i64, ptr, ptr)");
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_fs_sync_dir(i64, ptr, ptr, ptr)"
    );
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_conn_shutdown(i64, i64, ptr, ptr)"
    );
    let _ = writeln!(ir_text, "declare i64 @binaric_buf_new(i64, i64, ptr)");
    let _ = writeln!(ir_text, "declare ptr @binaric_buf_of_bytes(ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_buf_set(ptr, i64, i64)");
    let _ = writeln!(ir_text, "declare i64 @binaric_buf_write(ptr, i64, ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_buf_read(ptr, i64, i64, ptr)");
    let _ = writeln!(ir_text, "declare ptr @binaric_buf_freeze(ptr)");
    let _ = writeln!(ir_text, "declare ptr @binaric_str_as_bytes(ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_str_from_bytes(ptr, ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_rotl(i64, i64)");
    let _ = writeln!(ir_text, "declare i64 @binaric_rotr(i64, i64)");
    let _ = writeln!(ir_text, "declare i64 @binaric_clz(i64)");
    let _ = writeln!(ir_text, "declare i64 @binaric_ctz(i64)");
    let _ = writeln!(ir_text, "declare i64 @binaric_popcnt(i64)");
    let _ = writeln!(ir_text, "declare i64 @binaric_div_s(i64, i64, ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_rem_s(i64, i64, ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_div_u(i64, i64, ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_rem_u(i64, i64, ptr)");
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_kv_lookup(i64, ptr, ptr, ptr)"
    );
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_secret_eq(i64, ptr, ptr, ptr)"
    );
    let _ = writeln!(ir_text, "declare i64 @binaric_mono_now_ns(i64, ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_sleep_ms(i64, i64)");
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_stream_write(i64, ptr, ptr, ptr)"
    );
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_stderr_write(i64, ptr, ptr, ptr)"
    );
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_stream_read(i64, i64, ptr, ptr, ptr)"
    );
    let _ = writeln!(ir_text, "declare ptr @binaric_sum_alloc(i64, i64)");
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_trace_emit(i64, ptr, i64, i64, i64, ptr)"
    );
    let _ = writeln!(ir_text, "declare ptr @binaric_cap_close(i64, i64)");
    let _ = writeln!(ir_text, "declare i64 @binaric_cap_close_total(i64, i64)");
    let _ = writeln!(ir_text, "declare i64 @binaric_fs_open(i64, ptr, i64, ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_fs_subdir(i64, ptr, ptr)");
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_fs_read(i64, i64, ptr, ptr, ptr)"
    );
    let _ = writeln!(ir_text, "declare i64 @binaric_fs_write(i64, ptr, ptr, ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_fs_sync(i64, ptr, ptr)");
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_fs_stat(i64, ptr, ptr, ptr, ptr, ptr)"
    );
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_fs_list(i64, ptr, ptr, ptr, ptr)"
    );
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_fs_remove(i64, ptr, ptr, ptr)"
    );
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_fs_rename(i64, ptr, ptr, ptr, ptr)"
    );
    let _ = writeln!(ir_text, "declare i64 @binaric_fs_mkdir(i64, ptr, ptr, ptr)");
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_net_resolve(i64, ptr, ptr, ptr, ptr)"
    );
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_net_connect(i64, ptr, i64, ptr)"
    );
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_net_listen(i64, ptr, i64, ptr)"
    );
    let _ = writeln!(ir_text, "declare i64 @binaric_net_accept(i64, ptr)");
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_fs_stat2(i64, ptr, ptr, ptr, ptr, ptr, ptr)"
    );
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_conn_peer_addr(i64, ptr, ptr, ptr, ptr)"
    );
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_conn_set_timeouts(i64, i64, i64, ptr, ptr)"
    );
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_conn_set_deadline(i64, i64, ptr, ptr)"
    );
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_net_connect_timeout(i64, ptr, i64, i64, ptr)"
    );
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_net_scoped_connect_timeout(i64, ptr, i64, i64, ptr)"
    );
    let _ = writeln!(ir_text, "declare i64 @binaric_net_restrict(i64, ptr, ptr)");
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_net_scoped_connect(i64, ptr, i64, ptr)"
    );
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_conn_read(i64, i64, ptr, ptr, ptr)"
    );
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_conn_write(i64, ptr, ptr, ptr)"
    );
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_udp_send(i64, ptr, i64, ptr, ptr, ptr)"
    );
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_udp_recv(i64, ptr, i64, i64, i64, ptr, ptr, ptr, ptr, ptr)"
    );
    let _ = writeln!(ir_text, "declare i64 @binaric_chan_new(i64, ptr)");
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_chan_send_wait(i64, ptr, ptr, ptr)"
    );
    let _ = writeln!(ir_text, "declare i64 @binaric_chan_new_t(i64, ptr, ptr)");
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_chan_send_typed(i64, i64, ptr, i64, i64, ptr, ptr)"
    );
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_chan_recv_typed(i64, i64, ptr, ptr, ptr, ptr)"
    );
    let _ = writeln!(ir_text, "declare i64 @binaric_arena_used_bytes(ptr)");
    let _ = writeln!(ir_text, "declare void @binaric_arena_set_min_cap(ptr, i64)");
    let _ = writeln!(ir_text, "declare ptr @binaric_empty_bytes()");
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_net_ping(i64, ptr, i64, ptr, ptr, ptr)"
    );
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_net_scoped_ping(i64, ptr, i64, ptr, ptr, ptr)"
    );
    let _ = writeln!(ir_text, "declare i64 @binaric_tx_dup(i64, ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_rx_dup(i64, ptr)");
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_chan_send(i64, ptr, ptr, ptr)"
    );
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_chan_recv(i64, ptr, ptr, ptr)"
    );
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_chan_try_recv(i64, ptr, ptr, ptr)"
    );
    let _ = writeln!(ir_text, "declare i64 @binaric_exit_set(i64, i64, ptr, ptr)");
    let _ = writeln!(
        ir_text,
        "declare i64 @binaric_spawn(i64, ptr, ptr, ptr, i64, ptr)"
    );
    let _ = writeln!(ir_text, "declare ptr @binaric_clone_str(ptr)");
    let _ = writeln!(ir_text, "declare ptr @binaric_clone_bytes(ptr)");
    let _ = writeln!(ir_text, "declare void @binaric_reclaim_push(ptr, i64, i64)");
    let _ = writeln!(ir_text, "declare ptr @binaric_arena_enter(ptr)");
    let _ = writeln!(ir_text, "declare void @binaric_arena_switch(ptr)");
    let _ = writeln!(ir_text, "declare void @binaric_arena_reset_keep_one(ptr)");
    let _ = writeln!(ir_text, "declare void @binaric_arena_destroy(ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_arena_contains_ptr(ptr, ptr)");
    let _ = writeln!(ir_text, "declare ptr @binaric_promote_bytes(ptr, ptr)");
    let _ = writeln!(ir_text, "declare ptr @binaric_promote_str(ptr, ptr)");
    if used_fastpath_blake3 {
        let _ = writeln!(ir_text, "declare ptr @binaric_fastpath_blake3_hash(ptr)");
    }
    if uses_crypto {
        let _ = writeln!(
            ir_text,
            "declare i64 @binaric_crypto_random_bytes(i64, i64, ptr, ptr, ptr)"
        );
        let _ = writeln!(ir_text, "declare ptr @binaric_crypto_sha256(ptr)");
        let _ = writeln!(
            ir_text,
            "declare void @binaric_gzip_compress(ptr, i64, ptr, ptr, ptr)"
        );
        let _ = writeln!(
            ir_text,
            "declare void @binaric_gzip_decompress(ptr, i64, ptr, ptr, ptr)"
        );
        let _ = writeln!(
            ir_text,
            "declare void @binaric_inflate_raw(ptr, i64, ptr, ptr, ptr)"
        );
        let _ = writeln!(
            ir_text,
            "declare i64 @binaric_crypto_keygen_mldsa87(i64, ptr)"
        );
        let _ = writeln!(
            ir_text,
            "declare i64 @binaric_crypto_sign_mldsa87(i64, ptr, ptr, ptr, ptr)"
        );
        let _ = writeln!(
            ir_text,
            "declare i64 @binaric_crypto_sign_mldsa87_ctx(i64, ptr, ptr, ptr, ptr, ptr)"
        );
        let _ = writeln!(
            ir_text,
            "declare i64 @binaric_crypto_verify_mldsa87(ptr, ptr, ptr)"
        );
        let _ = writeln!(
            ir_text,
            "declare i64 @binaric_crypto_verify_mldsa87_ctx(ptr, ptr, ptr, ptr)"
        );
        let _ = writeln!(
            ir_text,
            "declare i64 @binaric_crypto_keygen_ed25519(i64, ptr)"
        );
        let _ = writeln!(
            ir_text,
            "declare i64 @binaric_crypto_sign_ed25519(i64, ptr, ptr, ptr, ptr)"
        );
        let _ = writeln!(
            ir_text,
            "declare i64 @binaric_crypto_verify_ed25519(ptr, ptr, ptr)"
        );
        let _ = writeln!(
            ir_text,
            "declare i64 @binaric_crypto_keygen_ecdsa_p384(i64, ptr)"
        );
        let _ = writeln!(
            ir_text,
            "declare i64 @binaric_crypto_sign_ecdsa_p384(i64, ptr, ptr, ptr, ptr)"
        );
        let _ = writeln!(
            ir_text,
            "declare i64 @binaric_crypto_verify_ecdsa_p384(ptr, ptr, ptr)"
        );
        let _ = writeln!(
            ir_text,
            "declare i64 @binaric_crypto_keygen_aes256gcm(i64, ptr)"
        );
        let _ = writeln!(
            ir_text,
            "declare i64 @binaric_crypto_aead_seal(i64, i64, ptr, ptr, ptr, ptr, ptr, ptr)"
        );
        let _ = writeln!(
            ir_text,
            "declare i64 @binaric_crypto_aead_open(i64, ptr, ptr, ptr, ptr, ptr)"
        );
        let _ = writeln!(
            ir_text,
            "declare i64 @binaric_crypto_keygen_hmac_sha256(i64, ptr)"
        );
        let _ = writeln!(
            ir_text,
            "declare i64 @binaric_crypto_hmac_sha256_sign(i64, ptr, ptr, ptr, ptr)"
        );
        let _ = writeln!(
            ir_text,
            "declare i64 @binaric_crypto_hmac_sha256_verify(i64, ptr, ptr, ptr)"
        );
        let _ = writeln!(ir_text, "declare ptr @binaric_crypto_sha384(ptr)");
        let _ = writeln!(ir_text, "declare ptr @binaric_crypto_sha512(ptr)");
        for alg in ["hmac_sha384", "hmac_sha512"] {
            let _ = writeln!(
                ir_text,
                "declare i64 @binaric_crypto_keygen_{alg}(i64, ptr)"
            );
            let _ = writeln!(
                ir_text,
                "declare i64 @binaric_crypto_{alg}_sign(i64, ptr, ptr, ptr, ptr)"
            );
            let _ = writeln!(
                ir_text,
                "declare i64 @binaric_crypto_{alg}_verify(i64, ptr, ptr, ptr)"
            );
        }
        let _ = writeln!(
            ir_text,
            "declare i64 @binaric_crypto_keygen_ml_kem_1024(i64, ptr)"
        );
        let _ = writeln!(
            ir_text,
            "declare i64 @binaric_crypto_ml_kem_1024_encap(i64, ptr, ptr)"
        );
        let _ = writeln!(
            ir_text,
            "declare i64 @binaric_crypto_ml_kem_1024_decap(i64, ptr, ptr)"
        );
        let _ = writeln!(
            ir_text,
            "declare i64 @binaric_crypto_hkdf_derive(i64, i64, ptr, ptr, ptr)"
        );
        let _ = writeln!(
            ir_text,
            "declare i64 @binaric_crypto_key_open(i64, i64, ptr, ptr)"
        );
        let _ = writeln!(ir_text, "declare i64 @binaric_crypto_key_release(i64, i64)");
        let _ = writeln!(ir_text, "declare i64 @binaric_tls_connect(i64, ptr, ptr)");
        let _ = writeln!(ir_text, "declare i64 @binaric_tls_accept(i64, ptr)");
        let _ = writeln!(
            ir_text,
            "declare i64 @binaric_tls_accept_with_key(i64, i64, ptr, ptr)"
        );
        let _ = writeln!(
            ir_text,
            "declare i64 @binaric_tls_read(i64, i64, ptr, ptr, ptr)"
        );
        let _ = writeln!(
            ir_text,
            "declare i64 @binaric_tls_write(i64, ptr, ptr, ptr)"
        );
    }

    if !pools.strs.entries.is_empty() {
        ir_text.push('\n');
        for (idx, s) in pools.strs.entries.iter().enumerate() {
            let byte_len = s.len() + 1;
            let escaped = escape_llvm_cstr(s);
            let _ = writeln!(
                ir_text,
                "@.str.{idx} = private unnamed_addr constant [{byte_len} x i8] c\"{escaped}\""
            );
        }
    }

    if !pools.bytes.entries.is_empty() {
        ir_text.push('\n');
        for (idx, b) in pools.bytes.entries.iter().enumerate() {
            let len = b.len();
            if len == 0 {
                let _ = writeln!(
                    ir_text,
                    "@.bytes.data.{idx} = private unnamed_addr constant [0 x i8] zeroinitializer"
                );
            } else {
                let escaped = escape_llvm_bytes(b);
                let _ = writeln!(
                    ir_text,
                    "@.bytes.data.{idx} = private unnamed_addr constant [{len} x i8] c\"{escaped}\""
                );
            }
            let _ = writeln!(
                ir_text,
                "@.bytes.{idx} = private unnamed_addr constant %BinaricBytes {{ i64 {len}, ptr @.bytes.data.{idx} }}"
            );
        }
    }

    for fn_ir in fn_ir_blocks {
        ir_text.push('\n');
        ir_text.push_str(&fn_ir);
    }

    for helper_ir in spawn_helpers
        .clone_defs
        .into_iter()
        .chain(spawn_helpers.reclaim_defs)
        .chain(spawn_ir_blocks)
    {
        ir_text.push('\n');
        ir_text.push_str(&helper_ir);
    }

    ir_text.push('\n');
    ir_text.push_str(&entry_ir);

    Ok(LlvmModule {
        root_hash,
        ir_text,
        functions,
        uses_crypto,
    })
}

fn res_code(r: ResourceId) -> i32 {
    match r {
        ResourceId::Stdout => 0,
        ResourceId::Kv => 1,
        ResourceId::Secret => 2,
        ResourceId::Clock => 3,
        ResourceId::Http => 4,
        ResourceId::Mono => 5,
        ResourceId::Stdin => 6,
        ResourceId::Stderr => 7,
        ResourceId::Log => 8,
        ResourceId::FsRoot => 9,
        ResourceId::File => 10,
        ResourceId::Dns => 11,
        ResourceId::Net => 12,
        ResourceId::NetScoped => 13,
        ResourceId::Conn => 14,
        ResourceId::Listener => 15,
        ResourceId::PublicRng => 16,
        ResourceId::KeyRng => 17,
        ResourceId::NonceCounter => 18,
        ResourceId::Key(KeyAlg::MlDsa87) => 19,
        ResourceId::Key(KeyAlg::Ed25519) => 20,
        ResourceId::Key(KeyAlg::Aes256Gcm) => 21,
        ResourceId::Key(KeyAlg::HmacSha256) => 22,
        ResourceId::Key(KeyAlg::HmacSha384) => 32,
        ResourceId::Key(KeyAlg::HmacSha512) => 33,
        ResourceId::Key(KeyAlg::MlKem1024) => 34,
        ResourceId::Key(KeyAlg::KdfSecret) => 35,
        ResourceId::KeyStore => 36,
        // Unreachable in practice: emission rejects the window cap up front.
        ResourceId::Window => 38,
        // Unreachable in practice: emission rejects the clipboard cap up front.
        ResourceId::Clipboard => 39,
        // Unreachable in practice: emission rejects the trust cap up front.
        ResourceId::Trust => 40,
        ResourceId::Key(KeyAlg::EcdsaP384) => 37,
        // Unreachable in practice: emission rejects hardware caps up front.
        ResourceId::Pin(n)
        | ResourceId::Pwm(n)
        | ResourceId::I2c(n)
        | ResourceId::Spi(n)
        | ResourceId::Audio(n)
        | ResourceId::Led(n)
        | ResourceId::Touch(n)
        | ResourceId::Display(n)
        | ResourceId::Dir(n) => 1000 + i32::from(n),
        ResourceId::Ota => 23,
        ResourceId::Tls => 24,
        ResourceId::Sched => 25,
        ResourceId::Tx => 26,
        ResourceId::Rx => 27,
        ResourceId::Args => 31,
        ResourceId::Exit => 41,
        // Unreachable in practice: emission rejects environment and process caps up front.
        ResourceId::Env => 28,
        ResourceId::Proc => 29,
        ResourceId::Child => 30,
        // Unreachable in practice: emission rejects carrying-channel caps up front.
        ResourceId::TxOf(c) => 2000 + c.index() as i32,
        ResourceId::RxOf(c) => 2100 + c.index() as i32,
        // Typed ends share the bytes-channel resource codes: the checker keeps the
        // families apart, and close / reclaim already handle TX and RX.
        ResourceId::TxT(_) => 26,
        ResourceId::RxT(_) => 27,
    }
}

/// Where UI programs run instead of a native ELF.
const UI_HINT: &str = "UI apps run as .bnr bundles inside binaric-ui";

/// Where programs with other unsupported parts run.
const USE_OTHER_ENGINE: &str = "use the interpreter or BIRC";

fn hw_cap_in(ty: &Type) -> Option<ResourceId> {
    match ty {
        Type::Cap(r) if r.is_hw() => Some(r.clone()),
        Type::Sum(vs) => vs.iter().flatten().find_map(hw_cap_in),
        _ => None,
    }
}

fn res_name(r: ResourceId) -> std::borrow::Cow<'static, str> {
    r.name()
}

fn collect_c_minted_caps(ty: &Type, next_tok: &mut i64, out: &mut Vec<(ResourceId, i64)>) {
    if let Type::Cap(r) = ty {
        let tok = *next_tok;
        *next_tok += 1;
        out.push((r.clone(), tok));
    }
}

fn emit_c_collect_caps(
    c: &mut String,
    expr: &str,
    ty: &Type,
    store_arrays: bool,
    indent: usize,
    var_id: &mut usize,
) {
    let pad = " ".repeat(indent);
    match ty {
        Type::Cap(r) => {
            let code = res_code(r.clone());
            let _ = writeln!(c, "{pad}if (ret_cap_n < 64) {{");
            if store_arrays {
                let _ = writeln!(c, "{pad}    ret_cap_res[ret_cap_n] = {code};");
                let _ = writeln!(c, "{pad}    ret_cap_tok[ret_cap_n] = {expr};");
            }
            let _ = writeln!(c, "{pad}    ret_cap_n++;");
            let _ = writeln!(c, "{pad}}}");
        }
        Type::Sum(variants) if ty.is_linear() => {
            let id = *var_id;
            *var_id += 1;
            let _ = writeln!(c, "{pad}{{");
            let _ = writeln!(c, "{pad}    const BinaricSum *cs_{id} = {expr};");
            let _ = writeln!(c, "{pad}    if (!cs_{id}) {{");
            let _ = writeln!(
                c,
                "{pad}        fprintf(stderr, \"null sum pointer in capability check\\n\");"
            );
            let _ = writeln!(c, "{pad}        binaric_arena_free_all();");
            let _ = writeln!(c, "{pad}        return 2;");
            let _ = writeln!(c, "{pad}    }}");
            let _ = writeln!(c, "{pad}    switch (cs_{id}->tag) {{");
            for (tag, fields) in variants.iter().enumerate() {
                let _ = writeln!(c, "{pad}        case {tag}: {{");
                for (fidx, fty) in fields.iter().enumerate() {
                    if fty.is_linear() {
                        match fty {
                            Type::Cap(_) => {
                                let fexpr = format!(
                                    "(cs_{id}->fields ? (int64_t)cs_{id}->fields[{fidx}] : 0)"
                                );
                                emit_c_collect_caps(
                                    c,
                                    &fexpr,
                                    fty,
                                    store_arrays,
                                    indent + 12,
                                    var_id,
                                );
                            }
                            Type::Sum(_) => {
                                let fexpr = format!(
                                    "(const BinaricSum *)(uintptr_t)(cs_{id}->fields ? cs_{id}->fields[{fidx}] : 0u)"
                                );
                                emit_c_collect_caps(
                                    c,
                                    &fexpr,
                                    fty,
                                    store_arrays,
                                    indent + 12,
                                    var_id,
                                );
                            }
                            _ => {}
                        }
                    }
                }
                let _ = writeln!(c, "{pad}            break;");
                let _ = writeln!(c, "{pad}        }}");
            }
            let _ = writeln!(c, "{pad}        default:");
            let _ = writeln!(
                c,
                "{pad}            fprintf(stderr, \"invalid sum tag in capability check\\n\");"
            );
            let _ = writeln!(c, "{pad}            binaric_arena_free_all();");
            let _ = writeln!(c, "{pad}            return 2;");
            let _ = writeln!(c, "{pad}    }}");
            let _ = writeln!(c, "{pad}}}");
        }
        _ => {}
    }
}

fn emit_c_print_sum(
    c: &mut String,
    expr: &str,
    variants: &[Vec<Type>],
    indent: usize,
    var_id: &mut usize,
) {
    let id = *var_id;
    *var_id += 1;
    let pad = " ".repeat(indent);
    let _ = writeln!(c, "{pad}{{");
    let _ = writeln!(c, "{pad}    const BinaricSum *ps_{id} = {expr};");
    let _ = writeln!(c, "{pad}    if (!ps_{id}) {{");
    let _ = writeln!(c, "{pad}        printf(\"(sum null)\");");
    let _ = writeln!(c, "{pad}    }} else {{");
    let _ = writeln!(c, "{pad}        switch (ps_{id}->tag) {{");
    for (tag, fields) in variants.iter().enumerate() {
        let _ = writeln!(c, "{pad}            case {tag}: {{");
        if fields.is_empty() {
            let _ = writeln!(c, "{pad}                printf(\"(sum {tag})\");");
        } else {
            let _ = writeln!(c, "{pad}                printf(\"(sum {tag}\");");
            for (fidx, fty) in fields.iter().enumerate() {
                let _ = writeln!(c, "{pad}                putchar(' ');");
                let raw = format!("(ps_{id}->fields ? ps_{id}->fields[{fidx}] : 0u)");
                match fty {
                    Type::I64 => {
                        let _ = writeln!(
                            c,
                            "{pad}                printf(\"%\" PRId64, (int64_t){raw});"
                        );
                    }
                    Type::Bool => {
                        let _ = writeln!(
                            c,
                            "{pad}                printf(\"%s\", {raw} ? \"true\" : \"false\");"
                        );
                    }
                    Type::Str => {
                        let _ = writeln!(
                            c,
                            "{pad}                binaric_print_quoted_str((const BinaricBytes *)(uintptr_t){raw});"
                        );
                    }
                    Type::Bytes => {
                        let _ = writeln!(
                            c,
                            "{pad}                binaric_print_bytes_inline((const BinaricBytes *)(uintptr_t){raw});"
                        );
                    }
                    Type::Cap(r) => {
                        let _ = writeln!(
                            c,
                            "{pad}                printf(\"(cap {})\");",
                            res_name(r.clone())
                        );
                    }
                    Type::Buf => unreachable!("Buf is never a program value or sum field"),
                    Type::Sum(inner_variants) => {
                        let inner_expr = format!("(const BinaricSum *)(uintptr_t){raw}");
                        emit_c_print_sum(c, &inner_expr, inner_variants, indent + 16, var_id);
                    }
                }
            }
            let _ = writeln!(c, "{pad}                putchar(')');");
        }
        let _ = writeln!(c, "{pad}                break;");
        let _ = writeln!(c, "{pad}            }}");
    }
    let _ = writeln!(c, "{pad}            default:");
    let _ = writeln!(
        c,
        "{pad}                printf(\"(sum %\" PRId64 \")\", ps_{id}->tag);"
    );
    let _ = writeln!(c, "{pad}                break;");
    let _ = writeln!(c, "{pad}        }}");
    let _ = writeln!(c, "{pad}    }}");
    let _ = writeln!(c, "{pad}}}");
}

pub fn emit_c_runtime_shim(root: &CommittedProgram) -> String {
    emit_c_runtime_shim_with_crypto(root, false)
}

pub fn emit_c_runtime_shim_with_crypto(root: &CommittedProgram, enable_crypto_rt: bool) -> String {
    let body = &root.program.regions[&root.program.body];
    let num_args = body.args.len();
    let num_res = body.results.len();

    let mut non_cap_args = 0usize;
    let mut cap_args: Vec<(usize, ResourceId)> = Vec::new();
    for (idx, ty) in body.args.iter().enumerate() {
        if let Type::Cap(res) = ty {
            cap_args.push((idx, res.clone()));
        } else {
            non_cap_args += 1;
        }
    }

    let has_sum_arg = body.args.iter().any(|ty| matches!(ty, Type::Sum(_)));
    let has_linear_results = body.results.iter().any(Type::is_linear);
    let has_args_cap = body
        .args
        .iter()
        .any(|ty| matches!(ty, Type::Cap(ResourceId::Args)));
    let mut sig_parts: Vec<&'static str> =
        Vec::with_capacity(non_cap_args + usize::from(has_args_cap));
    for ty in &body.args {
        match ty {
            Type::I64 => sig_parts.push("<i64>"),
            Type::Bool => sig_parts.push("<bool>"),
            Type::Str => sig_parts.push("<str>"),
            Type::Bytes => sig_parts.push("<bytes>"),
            Type::Sum(_) => sig_parts.push("<sum>"),
            Type::Cap(_) | Type::Buf => {}
        }
    }
    if has_args_cap {
        sig_parts.push("[program-args...]");
    }
    let sig_hint = sig_parts.join(" ");

    let mut c = String::new();
    if enable_crypto_rt {
        c.push_str("#define BINARIC_ENABLE_CRYPTO_RT 1\n");
    }
    if cfg!(windows) {
        c.push_str(include_str!("llvm_shim_win.h"));
    }
    c.push_str(include_str!("llvm_shim.c"));
    let _ = writeln!(c, "int main(int argc, char **argv) {{");
    let _ = writeln!(c, "    binaric_startup(&argc, &argv);");
    if has_sum_arg {
        let _ = writeln!(c, "    (void)argc;");
        let _ = writeln!(c, "    (void)argv;");
        let _ = writeln!(
            c,
            "    if (0) {{ binaric_cap_init(); (void)binaric_cap_verify_exit(NULL, NULL, 0); binaric_sched_root_done_and_wait(); binaric_arena_free_all(); }}"
        );
        let _ = writeln!(
            c,
            "    fprintf(stderr, \"sum arguments are not supported via CLI\\n\");"
        );
        let _ = writeln!(c, "    return 1;");
        let _ = writeln!(c, "}}");
        return c;
    }
    let _ = writeln!(c, "    const char **pos_argv = NULL;");
    let _ = writeln!(c, "    int pos_argc = 0;");
    let has_args_flag = if has_args_cap { 1 } else { 0 };
    let _ = writeln!(
        c,
        "    int cli_rc = binaric_parse_cli(argc, argv, {has_args_flag}, {non_cap_args}, \"{sig_hint}\", &pos_argv, &pos_argc);"
    );
    let _ = writeln!(c, "    if (cli_rc != 0) {{ return cli_rc == 2 ? 0 : 1; }}");
    let _ = writeln!(c, "    (void)pos_argc;");
    let _ = writeln!(c, "    binaric_cap_init();");
    let _ = writeln!(c, "    if (0) {{ binaric_arena_free_all(); }}");
    let _ = writeln!(c, "    int64_t args_i64[{num_args} + 1] = {{0}};");
    let _ = writeln!(c, "    const void *args_str[{num_args} + 1] = {{0}};");
    let _ = writeln!(c, "    int64_t outs_i64[{num_res} + 1] = {{0}};");
    let _ = writeln!(c, "    const void *outs_str[{num_res} + 1] = {{0}};");

    if non_cap_args > 0 {
        let _ = writeln!(c, "    int arg_cursor = 0;");
    }

    let mut next_token = 1i64;
    let mut cap_minted: Vec<(ResourceId, i64)> = Vec::with_capacity(cap_args.len());
    for (idx, ty) in body.args.iter().enumerate() {
        match ty {
            Type::I64 => {
                let _ = writeln!(c, "    {{");
                let _ = writeln!(c, "        char *end = NULL;");
                let _ = writeln!(
                    c,
                    "        args_i64[{idx}] = (int64_t)strtoll(pos_argv[arg_cursor], &end, 10);"
                );
                let _ = writeln!(
                    c,
                    "        if (pos_argv[arg_cursor][0] == '\\0' || (end && *end != '\\0')) {{"
                );
                let _ = writeln!(
                    c,
                    "            fprintf(stderr, \"invalid i64 argument: %s\\n\", pos_argv[arg_cursor]);"
                );
                let _ = writeln!(c, "            free((void *)pos_argv);");
                let _ = writeln!(c, "            return 1;");
                let _ = writeln!(c, "        }}");
                let _ = writeln!(c, "        arg_cursor++;");
                let _ = writeln!(c, "    }}");
            }
            Type::Bool => {
                let _ = writeln!(
                    c,
                    "    args_i64[{idx}] = (strcmp(pos_argv[arg_cursor++], \"true\") == 0) ? 1 : 0;"
                );
            }
            Type::Str => {
                let _ = writeln!(
                    c,
                    "    args_str[{idx}] = binaric_str_from_cstr(pos_argv[arg_cursor++]);"
                );
            }
            Type::Bytes => {
                let _ = writeln!(c, "    {{");
                let _ = writeln!(
                    c,
                    "        const BinaricBytes *parsed = binaric_parse_bytes_arg(pos_argv[arg_cursor]);"
                );
                let _ = writeln!(c, "        if (!parsed) {{");
                let _ = writeln!(
                    c,
                    "            fprintf(stderr, \"invalid bytes argument: %s\\n\", pos_argv[arg_cursor]);"
                );
                let _ = writeln!(c, "            free((void *)pos_argv);");
                let _ = writeln!(c, "            binaric_arena_free_all();");
                let _ = writeln!(c, "            return 1;");
                let _ = writeln!(c, "        }}");
                let _ = writeln!(c, "        args_str[{idx}] = parsed;");
                let _ = writeln!(c, "        arg_cursor++;");
                let _ = writeln!(c, "    }}");
            }
            Type::Cap(_) => {
                let tok = next_token;
                if matches!(ty, Type::Cap(ResourceId::KeyStore)) {
                    // v0.19b: default-deny. Only --key-slot / --key-policy / --allow-keystore
                    // (parsed above) grant the key store.
                    let _ = writeln!(c, "    if (!binaric_keystore_granted()) {{");
                    let _ = writeln!(
                        c,
                        "        fprintf(stderr, \"permission denied: this program requires (cap keystore); pass --key-slot <name>=<uri>, --key-policy <path.json> or --allow-keystore\\n\");"
                    );
                    let _ = writeln!(c, "        free((void *)pos_argv);");
                    let _ = writeln!(c, "        return 1;");
                    let _ = writeln!(c, "    }}");
                }
                collect_c_minted_caps(ty, &mut next_token, &mut cap_minted);
                if let Some((res, _)) = cap_minted.last() {
                    let rcode = res_code(res.clone());
                    let _ = writeln!(c, "    binaric_cap_mint_root({rcode}, {tok});");
                }
                let _ = writeln!(c, "    args_i64[{idx}] = {tok};");
            }
            Type::Sum(_) => unreachable!("checked above"),
            Type::Buf => unreachable!("Buf cannot be a program argument"),
        }
    }

    if has_args_cap {
        let _ = writeln!(
            c,
            "    g_prog_argv = (pos_argc > {non_cap_args}) ? (pos_argv + {non_cap_args}) : NULL;"
        );
        let _ = writeln!(c, "    g_prog_argc = (int64_t)(pos_argc - {non_cap_args});");
    }

    let _ = writeln!(
        c,
        "    binaric_entry(args_i64, args_str, outs_i64, outs_str);"
    );
    let _ = writeln!(c, "    binaric_sched_root_done_and_wait();");
    let _ = writeln!(c, "    g_prog_argv = NULL;");
    let _ = writeln!(c, "    g_prog_argc = 0;");
    let _ = writeln!(c, "    free((void *)pos_argv);");

    if !cap_minted.is_empty() || has_linear_results {
        let _ = writeln!(c, "    int ret_cap_res[64];");
        let _ = writeln!(c, "    int64_t ret_cap_tok[64];");
        let _ = writeln!(c, "    int ret_cap_n = 0;");
        let mut var_id = 0usize;
        for (res_idx, ty) in body.results.iter().enumerate() {
            if ty.is_linear() {
                match ty {
                    Type::Cap(_) => {
                        let fexpr = format!("outs_i64[{res_idx}]");
                        emit_c_collect_caps(&mut c, &fexpr, ty, true, 4, &mut var_id);
                    }
                    Type::Sum(_) => {
                        let fexpr = format!("(const BinaricSum *)outs_str[{res_idx}]");
                        emit_c_collect_caps(&mut c, &fexpr, ty, true, 4, &mut var_id);
                    }
                    _ => {}
                }
            }
        }
        let _ = writeln!(
            c,
            "    if (!binaric_cap_verify_exit(ret_cap_res, ret_cap_tok, ret_cap_n)) {{"
        );
        let _ = writeln!(c, "        binaric_cap_cleanup();");
        let _ = writeln!(c, "        binaric_arena_free_all();");
        let _ = writeln!(c, "        return 2;");
        let _ = writeln!(c, "    }}");
    } else {
        let _ = writeln!(c, "    if (!binaric_cap_verify_exit(NULL, NULL, 0)) {{");
        let _ = writeln!(c, "        binaric_cap_cleanup();");
        let _ = writeln!(c, "        binaric_arena_free_all();");
        let _ = writeln!(c, "        return 2;");
        let _ = writeln!(c, "    }}");
    }

    let mut print_var_id = 0usize;
    for (idx, ty) in body.results.iter().enumerate() {
        match ty {
            Type::I64 => {
                let _ = writeln!(c, "    printf(\"%\" PRId64 \"\\n\", outs_i64[{idx}]);");
            }
            Type::Bool => {
                let _ = writeln!(
                    c,
                    "    printf(\"%s\\n\", outs_i64[{idx}] ? \"true\" : \"false\");"
                );
            }
            Type::Str => {
                let _ = writeln!(
                    c,
                    "    binaric_print_str_line((const BinaricBytes *)outs_str[{idx}]);"
                );
            }
            Type::Bytes => {
                let _ = writeln!(
                    c,
                    "    binaric_print_bytes_hex((const BinaricBytes *)outs_str[{idx}]);"
                );
            }
            Type::Sum(variants) => {
                let expr = format!("(const BinaricSum *)outs_str[{idx}]");
                emit_c_print_sum(&mut c, &expr, variants, 4, &mut print_var_id);
                let _ = writeln!(c, "    putchar('\\n');");
            }
            Type::Cap(_) => {}
            Type::Buf => unreachable!("Buf cannot be a program result"),
        }
    }

    let _ = writeln!(c, "    binaric_cap_cleanup();");
    let _ = writeln!(c, "    binaric_arena_free_all();");
    let _ = writeln!(c, "    return binaric_get_exit_code();");
    let _ = writeln!(c, "}}");
    c
}

const MSVC_CRYPTO_RT_LIB: &str = "binaric_crypto_rt.lib";
const MINGW_OR_UNIX_CRYPTO_RT_LIB: &str = "libbinaric_crypto_rt.a";

/// Whether the clang on PATH targets MinGW. On Windows it targets MinGW or MSVC, depending on
/// where it came from, and the two cannot link each other's libraries.
fn clang_targets_mingw() -> bool {
    cfg!(windows)
        && Command::new("clang")
            .arg("-dumpmachine")
            .output()
            .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("windows-gnu"))
}

/// What rustc calls the `binaric-crypto-rt` staticlib for the target clang links for.
fn crypto_rt_lib_name(mingw: bool) -> &'static str {
    if cfg!(windows) && !mingw {
        MSVC_CRYPTO_RT_LIB
    } else {
        MINGW_OR_UNIX_CRYPTO_RT_LIB
    }
}

fn resolve_crypto_rt_staticlib(
    env_path: Option<&std::ffi::OsStr>,
    lib_name: &str,
    exe_dir: Option<&Path>,
    target_dir: &Path,
    manifest_dir: &Path,
    profiles: &[&str],
) -> Result<PathBuf, LlvmError> {
    if let Some(val) = env_path {
        if !val.is_empty() {
            let p = PathBuf::from(val);
            if p.is_file() {
                return Ok(p);
            }
            return Err(LlvmError::CompilerFailed(format!(
                "BINARIC_CRYPTO_RT_LIB is set to '{}', but that file does not exist",
                p.display()
            )));
        }
    }
    if let Some(dir) = exe_dir {
        for candidate in [
            dir.join(lib_name),
            dir.join(format!("../lib/{lib_name}")),
            dir.join(format!("../{lib_name}")),
            dir.join(format!("deps/{lib_name}")),
        ] {
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    for prof in profiles {
        let candidate = target_dir.join(prof).join(lib_name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }

    if !manifest_dir.join("Cargo.toml").is_file() {
        let searched = match exe_dir {
            Some(dir) => format!(
                "{}, {}, {}, {}",
                dir.join(lib_name).display(),
                dir.join(format!("../lib/{lib_name}")).display(),
                dir.join(format!("../{lib_name}")).display(),
                dir.join(format!("deps/{lib_name}")).display(),
            ),
            None => format!("next to the binaric binary and ../lib/{lib_name}"),
        };
        if lib_name != MSVC_CRYPTO_RT_LIB
            && exe_dir.is_some_and(|dir| dir.join(MSVC_CRYPTO_RT_LIB).is_file())
        {
            return Err(LlvmError::CompilerFailed(format!(
                "the clang on PATH targets MinGW, but the {MSVC_CRYPTO_RT_LIB} shipped with binaric \
                 is for MSVC. Put LLVM's own Windows clang (with the Visual Studio Build Tools) \
                 first on PATH, or set BINARIC_CRYPTO_RT_LIB to a MinGW build of {MINGW_OR_UNIX_CRYPTO_RT_LIB}"
            )));
        }
        return Err(LlvmError::CompilerFailed(format!(
            "could not locate {lib_name} (required for native compilation of crypto/TLS/gzip ops). \
             Checked BINARIC_CRYPTO_RT_LIB and [{searched}]. \
             Keep {lib_name} from the release archive alongside binaric, install it into \
             <prefix>/lib/{lib_name}, or set BINARIC_CRYPTO_RT_LIB=/path/to/{lib_name}"
        )));
    }

    let mut cmd = Command::new("cargo");
    cmd.current_dir(manifest_dir)
        .arg("build")
        .arg("-p")
        .arg("binaric-crypto-rt");
    if !cfg!(debug_assertions) {
        cmd.arg("--release");
    }
    let out = cmd.output().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            LlvmError::CompilerFailed(format!(
                "could not locate {lib_name} and `cargo` is not available on PATH to build it. \
                 Keep {lib_name} alongside binaric, install it into <prefix>/lib/{lib_name}, \
                 or set BINARIC_CRYPTO_RT_LIB=/path/to/{lib_name}"
            ))
        } else {
            e.into()
        }
    })?;
    if !out.status.success() {
        return Err(LlvmError::CompilerFailed(format!(
            "failed to build binaric-crypto-rt staticlib: {}{}",
            String::from_utf8_lossy(&out.stderr),
            String::from_utf8_lossy(&out.stdout)
        )));
    }
    let built = target_dir.join(profiles[0]).join(lib_name);
    if built.is_file() {
        return Ok(built);
    }
    Err(LlvmError::CompilerFailed(format!(
        "could not locate {lib_name} at {}",
        built.display()
    )))
}

fn locate_crypto_rt_staticlib(mingw: bool) -> Result<PathBuf, LlvmError> {
    let env_path = std::env::var_os("BINARIC_CRYPTO_RT_LIB");
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest_dir.join("target"));
    let profiles: [&str; 2] = if cfg!(debug_assertions) {
        ["debug", "release"]
    } else {
        ["release", "debug"]
    };
    resolve_crypto_rt_staticlib(
        env_path.as_deref(),
        crypto_rt_lib_name(mingw),
        exe_dir.as_deref(),
        &target_dir,
        manifest_dir,
        &profiles,
    )
}

/// Libraries and linker settings the generated program needs, `crypto` meaning it also links
/// `binaric-crypto-rt`.
fn native_link_args(crypto: bool, mingw: bool) -> Vec<&'static str> {
    if !cfg!(windows) {
        return if crypto {
            vec!["-lpthread", "-ldl", "-lm"]
        } else {
            vec!["-lpthread"]
        };
    }
    // The main thread gets the 8 MiB stack it has on Linux.
    let mut args = vec![
        if mingw {
            "-Wl,--stack,8388608"
        } else {
            "-Wl,/STACK:8388608"
        },
        "-lws2_32",
        "-liphlpapi",
    ];
    if crypto {
        // What `rustc --print native-static-libs` lists for the crate.
        args.extend([
            "-lbcrypt",
            "-ladvapi32",
            "-lkernel32",
            "-lntdll",
            "-luserenv",
            "-ldbghelp",
            "-lsynchronization",
        ]);
        if mingw {
            // Rust's MinGW std unwinds through libgcc, and the C crypto code uses winpthreads.
            // Static, so the program needs no MinGW DLL.
            args.extend(["-lgcc_eh", "-Wl,-Bstatic", "-lwinpthread", "-Wl,-Bdynamic"]);
        }
    }
    args
}

/// The clang flag that links without symbols. MSVC's linker embeds none unless asked to, and
/// Apple's rejects `-s` as obsolete.
fn strip_link_arg(mingw: bool) -> Option<&'static str> {
    if cfg!(target_os = "macos") {
        Some("-Wl,-S")
    } else if cfg!(windows) && !mingw {
        None
    } else {
        Some("-s")
    }
}

pub fn compile_to_native(
    root: &CommittedProgram,
    resolver: &dyn SubgraphResolver,
    out_path: &Path,
) -> Result<NativeBuildReport, LlvmError> {
    compile_to_native_with_options(root, resolver, out_path, LlvmEmitOptions::default())
}

pub fn compile_to_native_with_options(
    root: &CommittedProgram,
    resolver: &dyn SubgraphResolver,
    out_path: &Path,
    opts: LlvmEmitOptions,
) -> Result<NativeBuildReport, LlvmError> {
    let module = emit_llvm_module_with_options(root, resolver, opts)?;
    let c_shim = emit_c_runtime_shim_with_crypto(root, module.uses_crypto);
    let mingw = clang_targets_mingw();
    let crypto_lib = if module.uses_crypto {
        Some(locate_crypto_rt_staticlib(mingw)?)
    } else {
        None
    };

    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_dir = std::env::temp_dir();
    let ll_path = tmp_dir.join(format!("binaric_{pid}_{seq}.ll"));
    let c_path = tmp_dir.join(format!("binaric_{pid}_{seq}.c"));

    std::fs::write(&ll_path, &module.ir_text)?;
    if let Err(e) = std::fs::write(&c_path, &c_shim) {
        let _ = std::fs::remove_file(&ll_path);
        return Err(e.into());
    }

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Err(e) = std::fs::create_dir_all(parent) {
                let _ = std::fs::remove_file(&ll_path);
                let _ = std::fs::remove_file(&c_path);
                return Err(e.into());
            }
        }
    }

    // Windows starts a program by its extension.
    let out_path = &if cfg!(windows) && out_path.extension().is_none() {
        out_path.with_extension("exe")
    } else {
        out_path.to_path_buf()
    };

    let mut clang = Command::new("clang");
    clang
        .arg("-O2")
        .arg("-Wno-override-module")
        .arg(&ll_path)
        .arg(&c_path);
    if let Some(ref lib_path) = crypto_lib {
        clang.arg(lib_path);
    }
    clang.args(native_link_args(crypto_lib.is_some(), mingw));
    if opts.strip {
        clang.args(strip_link_arg(mingw));
    }
    clang.arg("-o").arg(out_path);
    let output = clang.output();

    let _ = std::fs::remove_file(&ll_path);
    let _ = std::fs::remove_file(&c_path);

    let output = output.map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            LlvmError::CompilerFailed(
                "clang was not found on PATH; native compilation needs clang 18 or newer".into(),
            )
        } else {
            e.into()
        }
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(LlvmError::CompilerFailed(format!(
            "clang exited with {}: {}{}",
            output.status, stderr, stdout
        )));
    }

    let binary_bytes = std::fs::metadata(out_path)?.len();
    let ir_lines = module.ir_text.lines().count();

    Ok(NativeBuildReport {
        root_hash: module.root_hash,
        output_path: out_path.to_path_buf(),
        ir_lines,
        binary_bytes,
        functions_compiled: module.functions.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edit::Editor;
    use crate::hash::canonicalize_and_hash;
    use crate::hello_loop_trace;
    use crate::interp::EmptyResolver;
    use crate::ir::{EffectMask, Node, NodeBlueprint, Region};

    struct MapResolver {
        programs: BTreeMap<SubgraphHash, CommittedProgram>,
    }

    impl SubgraphResolver for MapResolver {
        fn resolve(&self, hash: SubgraphHash) -> Result<CommittedProgram, InterpError> {
            self.programs.get(&hash).cloned().ok_or_else(|| {
                InterpError::RuntimeError(format!("unresolved subgraph #{}", hash.to_hex()))
            })
        }
    }

    fn temp_bin_path(name: &str) -> PathBuf {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("binaric_test_{name}_{}_{seq}", std::process::id()))
    }

    /// Builds pure `sum_to_n(n: i64) -> i64` returning `0 + 1 + ... + n` (0 if n <= 0).
    fn build_sum_to_n() -> CommittedProgram {
        let mut prog = Program::new_with_holes(EffectMask::PURE, vec![Type::I64], vec![Type::I64]);
        let r0 = prog.body;
        prog.nodes.clear();

        let n_zero = NodeId(0);
        let n_lt = NodeId(1);
        let n_gamma = NodeId(2);
        let r_false = RegionId(1);
        let r_true = RegionId(2);
        let n_t_zero = NodeId(3);
        let n_theta = NodeId(4);
        let r_theta = RegionId(3);
        let n_k1 = NodeId(5);
        let n_next_i = NodeId(6);
        let n_next_acc = NodeId(7);
        let n_cont = NodeId(8);

        prog.nodes.insert(
            n_zero,
            Node {
                id: n_zero,
                region: r0,
                kind: NodeKind::Const(Lit::I64(0)),
                inputs: vec![],
            },
        );
        prog.nodes.insert(
            n_lt,
            Node {
                id: n_lt,
                region: r0,
                kind: NodeKind::PrimOp(PrimOp::Lt),
                inputs: vec![SrcPort::NodeOut(n_zero, 0), SrcPort::RegionArg(r0, 0)],
            },
        );
        prog.nodes.insert(
            n_gamma,
            Node {
                id: n_gamma,
                region: r0,
                kind: NodeKind::Gamma {
                    branches: [r_false, r_true],
                    forwarded_types: vec![Type::I64],
                    output_types: vec![Type::I64],
                },
                inputs: vec![SrcPort::NodeOut(n_lt, 0), SrcPort::RegionArg(r0, 0)],
            },
        );

        let reg0 = prog.regions.get_mut(&r0).unwrap();
        reg0.nodes = vec![n_zero, n_lt, n_gamma];
        reg0.result_srcs = vec![SrcPort::NodeOut(n_gamma, 0)];

        // False branch (n <= 0): return 0
        let n_f_zero = NodeId(9);
        prog.nodes.insert(
            n_f_zero,
            Node {
                id: n_f_zero,
                region: r_false,
                kind: NodeKind::Const(Lit::I64(0)),
                inputs: vec![],
            },
        );
        prog.regions.insert(
            r_false,
            Region {
                id: r_false,
                parent: Some(n_gamma),
                args: vec![Type::I64],
                results: vec![Type::I64],
                nodes: vec![n_f_zero],
                result_srcs: vec![SrcPort::NodeOut(n_f_zero, 0)],
            },
        );

        // True branch (n > 0): loop state (n, i=1, acc=0)
        let n_t_one = NodeId(10);
        prog.nodes.insert(
            n_t_zero,
            Node {
                id: n_t_zero,
                region: r_true,
                kind: NodeKind::Const(Lit::I64(0)),
                inputs: vec![],
            },
        );
        prog.nodes.insert(
            n_t_one,
            Node {
                id: n_t_one,
                region: r_true,
                kind: NodeKind::Const(Lit::I64(1)),
                inputs: vec![],
            },
        );
        prog.nodes.insert(
            n_theta,
            Node {
                id: n_theta,
                region: r_true,
                kind: NodeKind::Theta {
                    body: r_theta,
                    loop_types: vec![Type::I64, Type::I64, Type::I64],
                },
                inputs: vec![
                    SrcPort::RegionArg(r_true, 0),
                    SrcPort::NodeOut(n_t_one, 0),
                    SrcPort::NodeOut(n_t_zero, 0),
                ],
            },
        );
        prog.regions.insert(
            r_true,
            Region {
                id: r_true,
                parent: Some(n_gamma),
                args: vec![Type::I64],
                results: vec![Type::I64],
                nodes: vec![n_t_zero, n_t_one, n_theta],
                result_srcs: vec![SrcPort::NodeOut(n_theta, 2)],
            },
        );

        // Theta body: args (n, i, acc) -> (cont = i < n, n, i + 1, acc + i)
        prog.nodes.insert(
            n_k1,
            Node {
                id: n_k1,
                region: r_theta,
                kind: NodeKind::Const(Lit::I64(1)),
                inputs: vec![],
            },
        );
        prog.nodes.insert(
            n_next_i,
            Node {
                id: n_next_i,
                region: r_theta,
                kind: NodeKind::PrimOp(PrimOp::Add),
                inputs: vec![SrcPort::RegionArg(r_theta, 1), SrcPort::NodeOut(n_k1, 0)],
            },
        );
        prog.nodes.insert(
            n_next_acc,
            Node {
                id: n_next_acc,
                region: r_theta,
                kind: NodeKind::PrimOp(PrimOp::Add),
                inputs: vec![
                    SrcPort::RegionArg(r_theta, 2),
                    SrcPort::RegionArg(r_theta, 1),
                ],
            },
        );
        prog.nodes.insert(
            n_cont,
            Node {
                id: n_cont,
                region: r_theta,
                kind: NodeKind::PrimOp(PrimOp::Lt),
                inputs: vec![
                    SrcPort::RegionArg(r_theta, 1),
                    SrcPort::RegionArg(r_theta, 0),
                ],
            },
        );
        prog.regions.insert(
            r_theta,
            Region {
                id: r_theta,
                parent: Some(n_theta),
                args: vec![Type::I64, Type::I64, Type::I64],
                results: vec![Type::Bool, Type::I64, Type::I64, Type::I64],
                nodes: vec![n_k1, n_next_i, n_next_acc, n_cont],
                result_srcs: vec![
                    SrcPort::NodeOut(n_cont, 0),
                    SrcPort::RegionArg(r_theta, 0),
                    SrcPort::NodeOut(n_next_i, 0),
                    SrcPort::NodeOut(n_next_acc, 0),
                ],
            },
        );

        prog.next_region_id = 4;
        prog.next_node_id = 11;
        canonicalize_and_hash(&prog).expect("sum_to_n should commit")
    }

    #[test]
    fn compile_and_run_sum_to_n() {
        let prog = build_sum_to_n();
        let bin = temp_bin_path("sum_to_n");
        let report = compile_to_native(&prog, &EmptyResolver, &bin).expect("compile sum_to_n");
        assert!(report.binary_bytes > 0);
        assert_eq!(report.functions_compiled, 1);

        let out0 = Command::new(&bin)
            .arg("0")
            .output()
            .expect("run sum_to_n 0");
        assert!(out0.status.success());
        assert_eq!(String::from_utf8_lossy(&out0.stdout), "0\n");

        let out10 = Command::new(&bin)
            .arg("10")
            .output()
            .expect("run sum_to_n 10");
        assert!(out10.status.success());
        assert_eq!(String::from_utf8_lossy(&out10.stdout), "55\n");

        let _ = std::fs::remove_file(&bin);
    }

    #[test]
    fn compile_and_run_hello_loop() {
        let trace = hello_loop_trace();
        let mut editor = Editor::new(
            trace.declared_effects,
            trace.args.clone(),
            trace.results.clone(),
        );
        let mut committed = None;
        for op in trace.ops {
            if let crate::edit::EditOutcome::Committed(c) = editor.apply(op).unwrap() {
                committed = Some(c);
            }
        }
        let prog = committed.expect("hello_loop commits");

        let bin = temp_bin_path("hello_loop");
        let report = compile_to_native(&prog, &EmptyResolver, &bin).expect("compile hello_loop");
        assert!(report.binary_bytes > 0);

        let out0 = Command::new(&bin)
            .arg("0")
            .output()
            .expect("run hello_loop 0");
        assert!(out0.status.success());
        assert_eq!(String::from_utf8_lossy(&out0.stdout), "");

        let out3 = Command::new(&bin)
            .arg("3")
            .output()
            .expect("run hello_loop 3");
        assert!(out3.status.success());
        assert_eq!(
            String::from_utf8_lossy(&out3.stdout),
            "hello\nworld\nhello\n"
        );

        let _ = std::fs::remove_file(&bin);
    }

    #[test]
    fn compile_and_run_multi_subgraph_call_kv_and_stdout() {
        // Callee: bump_kv(kv: Cap<Kv>, key: Str, delta: I64) -> (Cap<Kv>, I64)
        // Reads key, adds delta, writes key, returns (kv, new_val).
        let mut callee_prog = Program::new_with_holes(
            EffectMask::KV,
            vec![Type::Cap(ResourceId::Kv), Type::Str, Type::I64],
            vec![Type::Cap(ResourceId::Kv), Type::I64],
        );
        let cr0 = callee_prog.body;
        callee_prog.nodes.clear();
        let cn_get = NodeId(0);
        let cn_add = NodeId(1);
        let cn_put = NodeId(2);
        callee_prog.nodes.insert(
            cn_get,
            Node {
                id: cn_get,
                region: cr0,
                kind: NodeKind::BedrockCall(BedrockId::KvGet),
                inputs: vec![SrcPort::RegionArg(cr0, 0), SrcPort::RegionArg(cr0, 1)],
            },
        );
        callee_prog.nodes.insert(
            cn_add,
            Node {
                id: cn_add,
                region: cr0,
                kind: NodeKind::PrimOp(PrimOp::Add),
                inputs: vec![SrcPort::NodeOut(cn_get, 1), SrcPort::RegionArg(cr0, 2)],
            },
        );
        callee_prog.nodes.insert(
            cn_put,
            Node {
                id: cn_put,
                region: cr0,
                kind: NodeKind::BedrockCall(BedrockId::KvPut),
                inputs: vec![
                    SrcPort::NodeOut(cn_get, 0),
                    SrcPort::RegionArg(cr0, 1),
                    SrcPort::NodeOut(cn_add, 0),
                ],
            },
        );
        let creg = callee_prog.regions.get_mut(&cr0).unwrap();
        creg.nodes = vec![cn_get, cn_add, cn_put];
        creg.result_srcs = vec![SrcPort::NodeOut(cn_put, 0), SrcPort::NodeOut(cn_add, 0)];
        callee_prog.next_node_id = 3;
        let callee = canonicalize_and_hash(&callee_prog).expect("callee commits");
        let callee_hash = SubgraphHash(callee.hash);

        // Caller: (io: Cap<Stdout>, kv: Cap<Kv>, x: I64) -> (Cap<Stdout>, Cap<Kv>, I64, Str)
        // Calls bump_kv(kv, "count\n\"k\"", x), calls bump_kv(kv1, "count\n\"k\"", 5),
        // writes "done" to stdout, returns (io1, kv2, sum, "ok \"utf8: λ\"").
        let mut caller_prog = Program::new_with_holes(
            EffectMask::IO.union(EffectMask::KV),
            vec![
                Type::Cap(ResourceId::Stdout),
                Type::Cap(ResourceId::Kv),
                Type::I64,
            ],
            vec![
                Type::Cap(ResourceId::Stdout),
                Type::Cap(ResourceId::Kv),
                Type::I64,
                Type::Str,
            ],
        );
        let r0 = caller_prog.body;
        caller_prog.nodes.clear();

        let n_key = NodeId(0);
        let n_call1 = NodeId(1);
        let n_five = NodeId(2);
        let n_call2 = NodeId(3);
        let n_msg = NodeId(4);
        let n_out = NodeId(5);
        let n_ret_str = NodeId(6);

        let key_str = "count\n\"k\"";
        let ret_str = "ok \"utf8: λ\"";

        caller_prog.nodes.insert(
            n_key,
            Node {
                id: n_key,
                region: r0,
                kind: NodeKind::Const(Lit::Str(key_str.to_string())),
                inputs: vec![],
            },
        );
        caller_prog.nodes.insert(
            n_call1,
            Node {
                id: n_call1,
                region: r0,
                kind: NodeKind::Call {
                    target: callee_hash,
                    arg_types: vec![Type::Cap(ResourceId::Kv), Type::Str, Type::I64],
                    result_types: vec![Type::Cap(ResourceId::Kv), Type::I64],
                    effects: EffectMask::KV,
                },
                inputs: vec![
                    SrcPort::RegionArg(r0, 1),
                    SrcPort::NodeOut(n_key, 0),
                    SrcPort::RegionArg(r0, 2),
                ],
            },
        );
        caller_prog.nodes.insert(
            n_five,
            Node {
                id: n_five,
                region: r0,
                kind: NodeKind::Const(Lit::I64(5)),
                inputs: vec![],
            },
        );
        caller_prog.nodes.insert(
            n_call2,
            Node {
                id: n_call2,
                region: r0,
                kind: NodeKind::Call {
                    target: callee_hash,
                    arg_types: vec![Type::Cap(ResourceId::Kv), Type::Str, Type::I64],
                    result_types: vec![Type::Cap(ResourceId::Kv), Type::I64],
                    effects: EffectMask::KV,
                },
                inputs: vec![
                    SrcPort::NodeOut(n_call1, 0),
                    SrcPort::NodeOut(n_key, 0),
                    SrcPort::NodeOut(n_five, 0),
                ],
            },
        );
        caller_prog.nodes.insert(
            n_msg,
            Node {
                id: n_msg,
                region: r0,
                kind: NodeKind::Const(Lit::Str("done".to_string())),
                inputs: vec![],
            },
        );
        caller_prog.nodes.insert(
            n_out,
            Node {
                id: n_out,
                region: r0,
                kind: NodeKind::BedrockCall(BedrockId::StdoutWrite),
                inputs: vec![SrcPort::RegionArg(r0, 0), SrcPort::NodeOut(n_msg, 0)],
            },
        );
        caller_prog.nodes.insert(
            n_ret_str,
            Node {
                id: n_ret_str,
                region: r0,
                kind: NodeKind::Const(Lit::Str(ret_str.to_string())),
                inputs: vec![],
            },
        );

        let reg0 = caller_prog.regions.get_mut(&r0).unwrap();
        reg0.nodes = vec![n_key, n_call1, n_five, n_call2, n_msg, n_out, n_ret_str];
        reg0.result_srcs = vec![
            SrcPort::NodeOut(n_out, 0),
            SrcPort::NodeOut(n_call2, 0),
            SrcPort::NodeOut(n_call2, 1),
            SrcPort::NodeOut(n_ret_str, 0),
        ];
        caller_prog.next_node_id = 7;

        let caller = canonicalize_and_hash(&caller_prog).expect("caller commits");

        let mut resolver = MapResolver {
            programs: BTreeMap::new(),
        };
        resolver.programs.insert(callee_hash, callee);

        let module = emit_llvm_module(&caller, &resolver).expect("emit llvm module");
        assert_eq!(module.functions.len(), 2);
        // String constant "count\n\"k\"" is deduplicated in the module (length-prefixed, no trailing NUL)
        assert_eq!(module.ir_text.matches("c\"count\\0A\\22k\\22\"").count(), 1);
        // i64::MIN and provenance comments check
        assert!(module.ir_text.contains("; binaric:"));

        let bin = temp_bin_path("multi_call_kv");
        let report = compile_to_native(&caller, &resolver, &bin).expect("compile caller");
        assert_eq!(report.functions_compiled, 2);

        let out = Command::new(&bin)
            .arg("37")
            .output()
            .expect("run multi_call_kv 37");
        assert!(out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "done\n42\nok \"utf8: λ\"\n"
        );

        let _ = std::fs::remove_file(&bin);
        let _ = NodeBlueprint::Const(Lit::Bool(true));
    }

    #[test]
    fn i64_min_const_and_negative_wrapping_compile_cleanly() {
        let mut prog =
            Program::new_with_holes(EffectMask::PURE, vec![], vec![Type::I64, Type::Bool]);
        let r0 = prog.body;
        prog.nodes.clear();
        let n_min = NodeId(0);
        let n_one = NodeId(1);
        let n_sub = NodeId(2);
        let n_lt = NodeId(3);
        prog.nodes.insert(
            n_min,
            Node {
                id: n_min,
                region: r0,
                kind: NodeKind::Const(Lit::I64(i64::MIN)),
                inputs: vec![],
            },
        );
        prog.nodes.insert(
            n_one,
            Node {
                id: n_one,
                region: r0,
                kind: NodeKind::Const(Lit::I64(1)),
                inputs: vec![],
            },
        );
        prog.nodes.insert(
            n_sub,
            Node {
                id: n_sub,
                region: r0,
                kind: NodeKind::PrimOp(PrimOp::Sub),
                inputs: vec![SrcPort::NodeOut(n_min, 0), SrcPort::NodeOut(n_one, 0)],
            },
        );
        prog.nodes.insert(
            n_lt,
            Node {
                id: n_lt,
                region: r0,
                kind: NodeKind::PrimOp(PrimOp::Lt),
                inputs: vec![SrcPort::NodeOut(n_min, 0), SrcPort::NodeOut(n_one, 0)],
            },
        );
        let reg = prog.regions.get_mut(&r0).unwrap();
        reg.nodes = vec![n_min, n_one, n_sub, n_lt];
        reg.result_srcs = vec![SrcPort::NodeOut(n_sub, 0), SrcPort::NodeOut(n_lt, 0)];
        prog.next_node_id = 4;

        let committed = canonicalize_and_hash(&prog).expect("commits");
        let bin = temp_bin_path("i64_min");
        compile_to_native(&committed, &EmptyResolver, &bin).expect("compile i64_min");
        let out = Command::new(&bin).output().expect("run i64_min");
        assert!(out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            format!("{}\ntrue\n", i64::MAX)
        );
        let _ = std::fs::remove_file(&bin);
    }

    #[test]
    fn transitive_bfs_call_discovery_and_verification() {
        // Leaf: add1(x: I64) -> I64
        let mut leaf_prog =
            Program::new_with_holes(EffectMask::PURE, vec![Type::I64], vec![Type::I64]);
        let lr0 = leaf_prog.body;
        leaf_prog.nodes.clear();
        let lk1 = NodeId(0);
        let ladd = NodeId(1);
        leaf_prog.nodes.insert(
            lk1,
            Node {
                id: lk1,
                region: lr0,
                kind: NodeKind::Const(Lit::I64(1)),
                inputs: vec![],
            },
        );
        leaf_prog.nodes.insert(
            ladd,
            Node {
                id: ladd,
                region: lr0,
                kind: NodeKind::PrimOp(PrimOp::Add),
                inputs: vec![SrcPort::RegionArg(lr0, 0), SrcPort::NodeOut(lk1, 0)],
            },
        );
        let lreg = leaf_prog.regions.get_mut(&lr0).unwrap();
        lreg.nodes = vec![lk1, ladd];
        lreg.result_srcs = vec![SrcPort::NodeOut(ladd, 0)];
        leaf_prog.next_node_id = 2;
        let leaf = canonicalize_and_hash(&leaf_prog).unwrap();
        let leaf_hash = SubgraphHash(leaf.hash);

        // Mid: add2(x: I64) -> I64 via two calls to leaf
        let mut mid_prog =
            Program::new_with_holes(EffectMask::PURE, vec![Type::I64], vec![Type::I64]);
        let mr0 = mid_prog.body;
        mid_prog.nodes.clear();
        let mc1 = NodeId(0);
        let mc2 = NodeId(1);
        mid_prog.nodes.insert(
            mc1,
            Node {
                id: mc1,
                region: mr0,
                kind: NodeKind::Call {
                    target: leaf_hash,
                    arg_types: vec![Type::I64],
                    result_types: vec![Type::I64],
                    effects: EffectMask::PURE,
                },
                inputs: vec![SrcPort::RegionArg(mr0, 0)],
            },
        );
        mid_prog.nodes.insert(
            mc2,
            Node {
                id: mc2,
                region: mr0,
                kind: NodeKind::Call {
                    target: leaf_hash,
                    arg_types: vec![Type::I64],
                    result_types: vec![Type::I64],
                    effects: EffectMask::PURE,
                },
                inputs: vec![SrcPort::NodeOut(mc1, 0)],
            },
        );
        let mreg = mid_prog.regions.get_mut(&mr0).unwrap();
        mreg.nodes = vec![mc1, mc2];
        mreg.result_srcs = vec![SrcPort::NodeOut(mc2, 0)];
        mid_prog.next_node_id = 2;
        let mid = canonicalize_and_hash(&mid_prog).unwrap();
        let mid_hash = SubgraphHash(mid.hash);

        // Root: add3(x: I64) -> I64 via mid(x) then leaf(...)
        let mut root_prog =
            Program::new_with_holes(EffectMask::PURE, vec![Type::I64], vec![Type::I64]);
        let rr0 = root_prog.body;
        root_prog.nodes.clear();
        let rc_mid = NodeId(0);
        let rc_leaf = NodeId(1);
        root_prog.nodes.insert(
            rc_mid,
            Node {
                id: rc_mid,
                region: rr0,
                kind: NodeKind::Call {
                    target: mid_hash,
                    arg_types: vec![Type::I64],
                    result_types: vec![Type::I64],
                    effects: EffectMask::PURE,
                },
                inputs: vec![SrcPort::RegionArg(rr0, 0)],
            },
        );
        root_prog.nodes.insert(
            rc_leaf,
            Node {
                id: rc_leaf,
                region: rr0,
                kind: NodeKind::Call {
                    target: leaf_hash,
                    arg_types: vec![Type::I64],
                    result_types: vec![Type::I64],
                    effects: EffectMask::PURE,
                },
                inputs: vec![SrcPort::NodeOut(rc_mid, 0)],
            },
        );
        let rreg = root_prog.regions.get_mut(&rr0).unwrap();
        rreg.nodes = vec![rc_mid, rc_leaf];
        rreg.result_srcs = vec![SrcPort::NodeOut(rc_leaf, 0)];
        root_prog.next_node_id = 2;
        let root = canonicalize_and_hash(&root_prog).unwrap();
        let root_hash = SubgraphHash(root.hash);

        let mut resolver = MapResolver {
            programs: BTreeMap::new(),
        };
        resolver.programs.insert(leaf_hash, leaf.clone());
        resolver.programs.insert(mid_hash, mid);

        let module = emit_llvm_module(&root, &resolver).expect("emit transitive module");
        assert_eq!(module.functions, vec![root_hash, mid_hash, leaf_hash]);

        let bin = temp_bin_path("transitive_calls");
        compile_to_native(&root, &resolver, &bin).expect("compile transitive");
        let out = Command::new(&bin).arg("39").output().expect("run");
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout), "42\n");
        let _ = std::fs::remove_file(&bin);

        // Verify callee effects mismatch is rejected
        let mut bad_leaf = leaf;
        bad_leaf.program.declared_effects = EffectMask::IO;
        let mut bad_resolver = MapResolver {
            programs: BTreeMap::new(),
        };
        bad_resolver.programs.insert(leaf_hash, bad_leaf);
        let err = emit_llvm_module(&root, &bad_resolver).unwrap_err();
        assert!(matches!(
            err,
            LlvmError::Interp(InterpError::RuntimeError(_))
        ));
    }

    #[test]
    fn allocas_hoisted_to_entry_and_c_shim_warning_free() {
        let trace = hello_loop_trace();
        let mut editor = Editor::new(
            trace.declared_effects,
            trace.args.clone(),
            trace.results.clone(),
        );
        let mut committed = None;
        for op in trace.ops {
            if let crate::edit::EditOutcome::Committed(c) = editor.apply(op).unwrap() {
                committed = Some(c);
            }
        }
        let hello = committed.unwrap();
        let module = emit_llvm_module(&hello, &EmptyResolver).unwrap();

        // Check every `alloca` in @binaric_fn_ appears before `br label %r0_entry`.
        let fn_start = module.ir_text.find("define i64 @binaric_fn_").unwrap();
        let fn_body = &module.ir_text[fn_start..];
        let body_entry_br = fn_body.find("br label %r0_entry").unwrap();
        for (idx, _) in fn_body.match_indices("alloca ") {
            assert!(
                idx < body_entry_br,
                "alloca found after entry branch at offset {idx}"
            );
        }

        // Verify C shim compiles with -Wall -Wextra -Werror -std=c99 and 0 warnings
        // for both hello_loop and a Bool/Str/void-return program.
        let mut void_prog = Program::new_with_holes(
            EffectMask::PURE,
            vec![Type::Bool, Type::Str],
            vec![Type::Bool, Type::Str],
        );
        let vr0 = void_prog.body;
        void_prog.nodes.clear();
        let vreg = void_prog.regions.get_mut(&vr0).unwrap();
        vreg.nodes = vec![];
        vreg.result_srcs = vec![SrcPort::RegionArg(vr0, 0), SrcPort::RegionArg(vr0, 1)];
        let bool_str_prog = canonicalize_and_hash(&void_prog).unwrap();

        let mut zero_prog = Program::new_with_holes(EffectMask::PURE, vec![], vec![]);
        let zr0 = zero_prog.body;
        zero_prog.nodes.clear();
        let zreg = zero_prog.regions.get_mut(&zr0).unwrap();
        zreg.nodes = vec![];
        zreg.result_srcs = vec![];
        let zero_committed = canonicalize_and_hash(&zero_prog).unwrap();

        for (tag, prog) in [
            ("hello", &hello),
            ("bool_str", &bool_str_prog),
            ("zero_void", &zero_committed),
        ] {
            let m = emit_llvm_module(prog, &EmptyResolver).unwrap();
            let c_shim = emit_c_runtime_shim(prog);
            let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let ll = std::env::temp_dir().join(format!("binaric_w_{tag}_{pid}_{seq}.ll"));
            let c = std::env::temp_dir().join(format!("binaric_w_{tag}_{pid}_{seq}.c"));
            let bin = temp_bin_path(&format!("w_{tag}"));
            std::fs::write(&ll, &m.ir_text).unwrap();
            std::fs::write(&c, &c_shim).unwrap();

            let res = Command::new("clang")
                .args([
                    "-O2",
                    "-std=c99",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-Wno-override-module",
                ])
                .arg(&ll)
                .arg(&c)
                .args(native_link_args(false, clang_targets_mingw()))
                .arg("-o")
                .arg(&bin)
                .output()
                .unwrap();

            let _ = std::fs::remove_file(&ll);
            let _ = std::fs::remove_file(&c);
            assert!(
                res.status.success(),
                "clang -Wall -Wextra -Werror failed for {tag}: {}",
                String::from_utf8_lossy(&res.stderr)
            );
            assert!(
                res.stderr.is_empty(),
                "unexpected clang stderr for {tag}: {}",
                String::from_utf8_lossy(&res.stderr)
            );

            if tag == "bool_str" {
                let run = Command::new(&bin).args(["true", "abc"]).output().unwrap();
                assert!(run.status.success());
                assert_eq!(String::from_utf8_lossy(&run.stdout), "true\nabc\n");
            }
            let _ = std::fs::remove_file(&bin);
        }
    }

    #[test]
    fn resolve_crypto_rt_staticlib_paths_and_errors() {
        const LIB: &str = MINGW_OR_UNIX_CRYPTO_RT_LIB;
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let root = std::env::temp_dir().join(format!("binaric_crypto_rt_lookup_{pid}_{seq}"));
        let bin_dir = root.join("bin");
        let lib_dir = root.join("lib");
        let missing_manifest = root.join("no_manifest");
        let empty_target = root.join("target");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&lib_dir).unwrap();

        let explicit = root.join("custom_crypto.a");
        std::fs::write(&explicit, b"stub").unwrap();
        let got = resolve_crypto_rt_staticlib(
            Some(explicit.as_os_str()),
            LIB,
            Some(&bin_dir),
            &empty_target,
            &missing_manifest,
            &["release", "debug"],
        )
        .unwrap();
        assert_eq!(got, explicit);

        let missing_explicit = root.join("does_not_exist.a");
        let err = resolve_crypto_rt_staticlib(
            Some(missing_explicit.as_os_str()),
            LIB,
            Some(&bin_dir),
            &empty_target,
            &missing_manifest,
            &["release", "debug"],
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("BINARIC_CRYPTO_RT_LIB"), "unexpected: {msg}");

        // Without the staticlib anywhere and without Cargo.toml, fail cleanly without spawning cargo.
        let err = resolve_crypto_rt_staticlib(
            None,
            LIB,
            Some(&bin_dir),
            &empty_target,
            &missing_manifest,
            &["release", "debug"],
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("BINARIC_CRYPTO_RT_LIB"), "unexpected: {msg}");
        assert!(msg.contains("../lib/"), "unexpected: {msg}");

        // FHS layout: <prefix>/lib/libbinaric_crypto_rt.a
        let fhs_lib = lib_dir.join("libbinaric_crypto_rt.a");
        std::fs::write(&fhs_lib, b"fhs").unwrap();
        // Empty BINARIC_CRYPTO_RT_LIB falls through to executable-relative lookup.
        let got = resolve_crypto_rt_staticlib(
            Some(std::ffi::OsStr::new("")),
            LIB,
            Some(&bin_dir),
            &empty_target,
            &missing_manifest,
            &["release", "debug"],
        )
        .unwrap();
        assert_eq!(got, bin_dir.join("../lib/libbinaric_crypto_rt.a"));

        // Side-by-side layout takes precedence over ../lib/.
        let beside = bin_dir.join("libbinaric_crypto_rt.a");
        std::fs::write(&beside, b"beside").unwrap();
        let got = resolve_crypto_rt_staticlib(
            None,
            LIB,
            Some(&bin_dir),
            &empty_target,
            &missing_manifest,
            &["release", "debug"],
        )
        .unwrap();
        assert_eq!(got, beside);

        // An MSVC library beside a MinGW clang is explained, not reported as missing.
        std::fs::remove_file(&beside).unwrap();
        std::fs::remove_file(&fhs_lib).unwrap();
        std::fs::write(bin_dir.join(MSVC_CRYPTO_RT_LIB), b"msvc").unwrap();
        let find = |lib| {
            resolve_crypto_rt_staticlib(
                None,
                lib,
                Some(&bin_dir),
                &empty_target,
                &missing_manifest,
                &["release"],
            )
        };
        assert!(find(MSVC_CRYPTO_RT_LIB).is_ok());
        let msg = find(LIB).unwrap_err().to_string();
        assert!(msg.contains("targets MinGW"), "unexpected: {msg}");

        let _ = std::fs::remove_dir_all(&root);
    }
}
