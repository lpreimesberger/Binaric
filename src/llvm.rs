use crate::hash::CommittedProgram;
use crate::interp::{InterpError, SubgraphResolver};
use crate::ir::{
    BedrockId, Lit, NodeId, NodeKind, PrimOp, Program, RegionId, ResourceId, SrcPort,
    SubgraphHash, Type,
};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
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
        Type::Str | Type::Bytes | Type::Sum(_) => "ptr",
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
        return Err(
            InterpError::RuntimeError(format!("cycle detected in {region_id:?}")).into(),
        );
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

fn lower_region(
    prog: &Program,
    short_hex: &str,
    region_id: RegionId,
    region_args: &[String],
    pools: &mut LiteralPools,
    out: &mut String,
) -> Result<Vec<String>, LlvmError> {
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
                        let (str_idx, byte_len) = pools.strs.intern(s);
                        let _ = writeln!(
                            out,
                            "  {reg} = getelementptr inbounds [{byte_len} x i8], ptr @.str.{str_idx}, i64 0, i64 0"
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
                    PrimOp::Add
                    | PrimOp::Sub
                    | PrimOp::Mul
                    | PrimOp::BitAnd
                    | PrimOp::BitOr
                    | PrimOp::BitXor
                    | PrimOp::Eq
                    | PrimOp::Lt => {
                        let instr = match op {
                            PrimOp::Add => "add",
                            PrimOp::Sub => "sub",
                            PrimOp::Mul => "mul",
                            PrimOp::BitAnd => "and",
                            PrimOp::BitOr => "or",
                            PrimOp::BitXor => "xor",
                            PrimOp::Eq => "icmp eq",
                            PrimOp::Lt => "icmp slt",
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
                        let _ = writeln!(
                            out,
                            "  call void {fn_name}({})",
                            args_formatted.join(", ")
                        );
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
                            let _ = writeln!(
                                out,
                                "  {reg} = extractvalue {ret_ty} {struct_reg}, {i}"
                            );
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
                let true_res =
                    lower_region(prog, short_hex, branches[1], fwd, pools, out)?;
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
                let false_res =
                    lower_region(prog, short_hex, branches[0], fwd, pools, out)?;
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
                let _ = writeln!(out, "  br label %{loop_lbl}");

                let _ = writeln!(out, "{loop_lbl}:");
                let mut loop_args = Vec::with_capacity(loop_types.len());
                for (i, ty) in loop_types.iter().enumerate() {
                    let reg = format!("%t{id}_arg_{i}");
                    let _ = writeln!(
                        out,
                        "  {reg} = load {}, ptr %t{id}_state_{i}",
                        llvm_ty(ty)
                    );
                    loop_args.push(reg);
                }

                let body_res =
                    lower_region(prog, short_hex, *body, &loop_args, pools, out)?;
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
                    let _ = writeln!(out, "  store {} {val}, ptr %t{id}_state_{i}", llvm_ty(ty));
                }
                let _ = writeln!(out, "  br i1 {cont}, label %{loop_lbl}, label %{exit_lbl}");

                let _ = writeln!(out, "{exit_lbl}:");
                let mut res = Vec::with_capacity(loop_types.len());
                for (i, ty) in loop_types.iter().enumerate() {
                    let reg = format!("%n{id}_{i}");
                    let _ = writeln!(
                        out,
                        "  {reg} = load {}, ptr %t{id}_state_{i}",
                        llvm_ty(ty)
                    );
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
                            Type::Str | Type::Bytes | Type::Sum(_) => {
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
                            Type::Str | Type::Bytes | Type::Sum(_) => {
                                let p = format!("%m{id}_a{arm_idx}_p_{fidx}");
                                let _ = writeln!(out, "  {p} = inttoptr i64 {raw} to ptr");
                                p
                            }
                        };
                        arm_args.push(typed_val);
                    }
                    arm_args.extend(fwd.iter().cloned());

                    let arm_res = lower_region(prog, short_hex, arm_rid, &arm_args, pools, out)?;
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
                return Err(LlvmError::Unsupported(format!(
                    "cannot lower uncommitted Hole node {nid:?}"
                )));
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
) -> Result<String, LlvmError> {
    let fn_hex = fn_hash.to_hex();
    let short_hex = &fn_hex[..12];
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
            NodeKind::Theta { loop_types, .. } => {
                for (i, ty) in loop_types.iter().enumerate() {
                    let _ = writeln!(out, "  %t{id}_state_{i} = alloca {}", llvm_ty(ty));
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
            NodeKind::PrimOp(PrimOp::BytesAt) => {
                let _ = writeln!(out, "  %ba{id}_out = alloca i64");
            }
            NodeKind::PrimOp(PrimOp::BytesSlice) => {
                let _ = writeln!(out, "  %bs{id}_out = alloca ptr");
            }
            NodeKind::PrimOp(PrimOp::StrFromBytes) => {
                let _ = writeln!(out, "  %sfb{id}_out = alloca ptr");
            }
            _ => {}
        }
    }

    let body_entry_lbl = format!("r{}_entry", body_rid.0);
    let _ = writeln!(out, "  br label %{body_entry_lbl}");
    let _ = writeln!(out, "{body_entry_lbl}:");

    let root_args: Vec<String> = (0..body_reg.args.len()).map(|i| format!("%arg{i}")).collect();
    let root_res = lower_region(prog, short_hex, body_rid, &root_args, pools, &mut out)?;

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
            Type::Str | Type::Bytes | Type::Sum(_) => {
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
            Type::Str | Type::Bytes | Type::Sum(_) => {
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

pub fn emit_llvm_module(
    root: &CommittedProgram,
    resolver: &dyn SubgraphResolver,
) -> Result<LlvmModule, LlvmError> {
    let root_hash = SubgraphHash(root.hash);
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
    let mut queue: VecDeque<SubgraphHash> = VecDeque::new();
    queue.push_back(root_hash);

    while let Some(curr_hash) = queue.pop_front() {
        type CallSiteSpec = (NodeId, SubgraphHash, Vec<Type>, Vec<Type>, crate::ir::EffectMask);
        let calls: Vec<CallSiteSpec> = {
            let prog = if curr_hash == root_hash {
                &root.program
            } else {
                &callees[&curr_hash].program
            };
            prog.nodes
                .iter()
                .filter_map(|(&nid, node)| {
                    if let NodeKind::Call {
                        target,
                        arg_types,
                        result_types,
                        effects,
                    } = &node.kind
                    {
                        Some((
                            nid,
                            *target,
                            arg_types.clone(),
                            result_types.clone(),
                            *effects,
                        ))
                    } else {
                        None
                    }
                })
                .collect()
        };

        for (nid, target, arg_types, result_types, effects) in calls {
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
                    "Call {nid:?} hash mismatch: expected #{}, got #{}",
                    target.to_hex(),
                    callee.hash_hex()
                ))
                .into());
            }
            if callee.program.declared_effects != effects {
                return Err(InterpError::RuntimeError(format!(
                    "Call {nid:?} effects mismatch: expected {:?}, got {:?}",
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
                        "Call {nid:?} callee missing root region {:?}",
                        callee.program.body
                    ))
                })?;
            if callee_body.args != arg_types {
                return Err(InterpError::RuntimeError(format!(
                    "Call {nid:?} arg types mismatch: expected {:?}, got {:?}",
                    arg_types, callee_body.args
                ))
                .into());
            }
            if callee_body.results != result_types {
                return Err(InterpError::RuntimeError(format!(
                    "Call {nid:?} result types mismatch: expected {:?}, got {:?}",
                    result_types, callee_body.results
                ))
                .into());
            }

            if visited.insert(target) {
                functions.push(target);
                queue.push_back(target);
            }
        }
    }

    let mut pools = LiteralPools::default();
    let mut fn_ir_blocks = Vec::with_capacity(functions.len());
    for &fn_hash in &functions {
        let prog = if fn_hash == root_hash {
            &root.program
        } else {
            &callees[&fn_hash].program
        };
        fn_ir_blocks.push(lower_function(prog, fn_hash, &mut pools)?);
    }

    let entry_ir = emit_entry_wrapper(root)?;

    let mut ir_text = String::new();
    let _ = writeln!(ir_text, "%BinaricBytes = type {{ i64, ptr }}");
    let _ = writeln!(ir_text, "%BinaricSum = type {{ i64, ptr }}");
    let _ = writeln!(ir_text);
    let _ = writeln!(ir_text, "declare i64 @binaric_stdout_write(i64, ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_kv_get(i64, ptr, ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_kv_put(i64, ptr, i64)");
    let _ = writeln!(ir_text, "declare i64 @binaric_str_eq(ptr, ptr)");
    let _ = writeln!(ir_text, "declare ptr @binaric_str_concat(ptr, ptr)");
    let _ = writeln!(ir_text, "declare ptr @binaric_i64_to_str(i64)");
    let _ = writeln!(ir_text, "declare i64 @binaric_secret_get(i64, ptr, ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_clock_now_ms(i64, ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_http_respond(i64, i64, ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_bytes_eq(ptr, ptr)");
    let _ = writeln!(ir_text, "declare ptr @binaric_bytes_concat(ptr, ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_bytes_at(ptr, i64, ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_bytes_slice(ptr, i64, i64, ptr)");
    let _ = writeln!(ir_text, "declare ptr @binaric_bytes_of_u8(i64)");
    let _ = writeln!(ir_text, "declare ptr @binaric_str_as_bytes(ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_str_from_bytes(ptr, ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_kv_lookup(i64, ptr, ptr, ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_secret_eq(i64, ptr, ptr, ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_mono_now_ns(i64, ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_sleep_ms(i64, i64)");
    let _ = writeln!(ir_text, "declare i64 @binaric_stream_write(i64, ptr, ptr, ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_stderr_write(i64, ptr, ptr, ptr)");
    let _ = writeln!(ir_text, "declare i64 @binaric_stream_read(i64, i64, ptr, ptr, ptr)");
    let _ = writeln!(ir_text, "declare ptr @binaric_sum_alloc(i64, i64)");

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

    ir_text.push('\n');
    ir_text.push_str(&entry_ir);

    Ok(LlvmModule {
        root_hash,
        ir_text,
        functions,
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
    }
}

fn res_name(r: ResourceId) -> &'static str {
    match r {
        ResourceId::Stdout => "stdout",
        ResourceId::Kv => "kv",
        ResourceId::Secret => "secret",
        ResourceId::Clock => "clock",
        ResourceId::Http => "http",
        ResourceId::Mono => "mono",
        ResourceId::Stdin => "stdin",
        ResourceId::Stderr => "stderr",
    }
}

fn collect_c_minted_caps(ty: &Type, next_tok: &mut i64, out: &mut Vec<(ResourceId, i64)>) {
    if let Type::Cap(r) = ty {
        let tok = *next_tok;
        *next_tok += 1;
        out.push((*r, tok));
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
            let code = res_code(*r);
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
                            "{pad}                binaric_print_quoted_str((const char *)(uintptr_t){raw});"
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
                            res_name(*r)
                        );
                    }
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
    let body = &root.program.regions[&root.program.body];
    let num_args = body.args.len();
    let num_res = body.results.len();

    let mut non_cap_args = 0usize;
    let mut cap_args: Vec<(usize, ResourceId)> = Vec::new();
    for (idx, ty) in body.args.iter().enumerate() {
        if let Type::Cap(res) = ty {
            cap_args.push((idx, *res));
        } else {
            non_cap_args += 1;
        }
    }

    let has_sum_arg = body.args.iter().any(|ty| matches!(ty, Type::Sum(_)));
    let has_linear_results = body.results.iter().any(Type::is_linear);

    let mut c = String::new();
    let _ = writeln!(c, "#define _POSIX_C_SOURCE 200809L");
    let _ = writeln!(c, "#include <errno.h>");
    let _ = writeln!(c, "#include <inttypes.h>");
    let _ = writeln!(c, "#include <stdint.h>");
    let _ = writeln!(c, "#include <stdio.h>");
    let _ = writeln!(c, "#include <stdlib.h>");
    let _ = writeln!(c, "#include <string.h>");
    let _ = writeln!(c, "#include <time.h>");
    let _ = writeln!(c);
    let _ = writeln!(c, "typedef struct {{");
    let _ = writeln!(c, "    int64_t len;");
    let _ = writeln!(c, "    const uint8_t *data;");
    let _ = writeln!(c, "}} BinaricBytes;");
    let _ = writeln!(c);
    let _ = writeln!(c, "typedef struct {{");
    let _ = writeln!(c, "    int64_t tag;");
    let _ = writeln!(c, "    uint64_t *fields;");
    let _ = writeln!(c, "}} BinaricSum;");
    let _ = writeln!(c);
    let _ = writeln!(c, "static const uint8_t g_empty_byte[1] = {{0}};");
    let _ = writeln!(c, "static const BinaricBytes g_empty_bytes = {{ 0, g_empty_byte }};");
    let _ = writeln!(c);
    let _ = writeln!(c, "#define BINARIC_ARENA_CHUNK_CAP 65536u");
    let _ = writeln!(c, "typedef struct BinaricArenaChunk {{");
    let _ = writeln!(c, "    struct BinaricArenaChunk *next;");
    let _ = writeln!(c, "    size_t used;");
    let _ = writeln!(c, "    size_t cap;");
    let _ = writeln!(c, "    uint8_t data[];");
    let _ = writeln!(c, "}} BinaricArenaChunk;");
    let _ = writeln!(c);
    let _ = writeln!(c, "static BinaricArenaChunk *g_arena_head = NULL;");
    let _ = writeln!(c);
    let _ = writeln!(c, "static void *binaric_arena_alloc(size_t size) {{");
    let _ = writeln!(c, "    size_t aligned = (size + 7u) & ~(size_t)7u;");
    let _ = writeln!(c, "    if (aligned == 0u) {{ aligned = 8u; }}");
    let _ = writeln!(c, "    if (!g_arena_head || aligned > g_arena_head->cap - g_arena_head->used) {{");
    let _ = writeln!(c, "        size_t cap = aligned > BINARIC_ARENA_CHUNK_CAP ? aligned : BINARIC_ARENA_CHUNK_CAP;");
    let _ = writeln!(c, "        BinaricArenaChunk *chunk = (BinaricArenaChunk *)malloc(sizeof(BinaricArenaChunk) + cap);");
    let _ = writeln!(c, "        if (!chunk) {{ return NULL; }}");
    let _ = writeln!(c, "        chunk->next = g_arena_head;");
    let _ = writeln!(c, "        chunk->used = 0u;");
    let _ = writeln!(c, "        chunk->cap = cap;");
    let _ = writeln!(c, "        g_arena_head = chunk;");
    let _ = writeln!(c, "    }}");
    let _ = writeln!(c, "    void *ptr = g_arena_head->data + g_arena_head->used;");
    let _ = writeln!(c, "    g_arena_head->used += aligned;");
    let _ = writeln!(c, "    return ptr;");
    let _ = writeln!(c, "}}");
    let _ = writeln!(c);
    let _ = writeln!(c, "static void binaric_arena_free_all(void) {{");
    let _ = writeln!(c, "    while (g_arena_head) {{");
    let _ = writeln!(c, "        BinaricArenaChunk *next = g_arena_head->next;");
    let _ = writeln!(c, "        free(g_arena_head);");
    let _ = writeln!(c, "        g_arena_head = next;");
    let _ = writeln!(c, "    }}");
    let _ = writeln!(c, "}}");
    let _ = writeln!(c);
    let _ = writeln!(c, "BinaricSum *binaric_sum_alloc(int64_t tag, int64_t n_fields) {{");
    let _ = writeln!(c, "    BinaricSum *s = (BinaricSum *)binaric_arena_alloc(sizeof(BinaricSum));");
    let _ = writeln!(c, "    if (!s) {{ return NULL; }}");
    let _ = writeln!(c, "    s->tag = tag;");
    let _ = writeln!(c, "    if (n_fields > 0) {{");
    let _ = writeln!(c, "        size_t bytes = (size_t)n_fields * sizeof(uint64_t);");
    let _ = writeln!(c, "        s->fields = (uint64_t *)binaric_arena_alloc(bytes);");
    let _ = writeln!(c, "        if (s->fields) {{");
    let _ = writeln!(c, "            memset(s->fields, 0, bytes);");
    let _ = writeln!(c, "        }}");
    let _ = writeln!(c, "    }} else {{");
    let _ = writeln!(c, "        s->fields = NULL;");
    let _ = writeln!(c, "    }}");
    let _ = writeln!(c, "    return s;");
    let _ = writeln!(c, "}}");
    let _ = writeln!(c);
    let _ = writeln!(
        c,
        "extern void binaric_entry(int64_t *args_i64, const void **args_str, int64_t *outs_i64, const void **outs_str);"
    );
    let _ = writeln!(c);
    let _ = writeln!(c, "int64_t binaric_str_eq(const char *a, const char *b) {{");
    let _ = writeln!(c, "    return strcmp(a ? a : \"\", b ? b : \"\") == 0 ? 1 : 0;");
    let _ = writeln!(c, "}}");
    let _ = writeln!(c);
    let _ = writeln!(c, "const char *binaric_str_concat(const char *a, const char *b) {{");
    let _ = writeln!(c, "    const char *sa = a ? a : \"\";");
    let _ = writeln!(c, "    const char *sb = b ? b : \"\";");
    let _ = writeln!(c, "    size_t la = strlen(sa);");
    let _ = writeln!(c, "    size_t lb = strlen(sb);");
    let _ = writeln!(c, "    char *buf = (char *)binaric_arena_alloc(la + lb + 1u);");
    let _ = writeln!(c, "    if (!buf) {{ return \"\"; }}");
    let _ = writeln!(c, "    if (la > 0u) {{ memcpy(buf, sa, la); }}");
    let _ = writeln!(c, "    if (lb > 0u) {{ memcpy(buf + la, sb, lb); }}");
    let _ = writeln!(c, "    buf[la + lb] = '\\0';");
    let _ = writeln!(c, "    return buf;");
    let _ = writeln!(c, "}}");
    let _ = writeln!(c);
    let _ = writeln!(c, "const char *binaric_i64_to_str(int64_t val) {{");
    let _ = writeln!(c, "    char *buf = (char *)binaric_arena_alloc(32u);");
    let _ = writeln!(c, "    if (!buf) {{ return \"\"; }}");
    let _ = writeln!(c, "    snprintf(buf, 32u, \"%\" PRId64, val);");
    let _ = writeln!(c, "    return buf;");
    let _ = writeln!(c, "}}");
    let _ = writeln!(c);
    let _ = writeln!(c, "int64_t binaric_bytes_eq(const BinaricBytes *a, const BinaricBytes *b) {{");
    let _ = writeln!(c, "    const BinaricBytes *ba = a ? a : &g_empty_bytes;");
    let _ = writeln!(c, "    const BinaricBytes *bb = b ? b : &g_empty_bytes;");
    let _ = writeln!(c, "    if (ba->len != bb->len || ba->len < 0) {{ return 0; }}");
    let _ = writeln!(c, "    if (ba->len == 0) {{ return 1; }}");
    let _ = writeln!(c, "    return memcmp(ba->data, bb->data, (size_t)ba->len) == 0 ? 1 : 0;");
    let _ = writeln!(c, "}}");
    let _ = writeln!(c);
    let _ = writeln!(c, "const BinaricBytes *binaric_bytes_concat(const BinaricBytes *a, const BinaricBytes *b) {{");
    let _ = writeln!(c, "    const BinaricBytes *ba = a ? a : &g_empty_bytes;");
    let _ = writeln!(c, "    const BinaricBytes *bb = b ? b : &g_empty_bytes;");
    let _ = writeln!(c, "    size_t la = ba->len > 0 ? (size_t)ba->len : 0u;");
    let _ = writeln!(c, "    size_t lb = bb->len > 0 ? (size_t)bb->len : 0u;");
    let _ = writeln!(c, "    if (la > SIZE_MAX - lb) {{ return &g_empty_bytes; }}");
    let _ = writeln!(c, "    size_t total = la + lb;");
    let _ = writeln!(c, "    BinaricBytes *res = (BinaricBytes *)binaric_arena_alloc(sizeof(BinaricBytes));");
    let _ = writeln!(c, "    if (!res) {{ return &g_empty_bytes; }}");
    let _ = writeln!(c, "    if (total == 0u) {{");
    let _ = writeln!(c, "        res->len = 0;");
    let _ = writeln!(c, "        res->data = g_empty_bytes.data;");
    let _ = writeln!(c, "        return res;");
    let _ = writeln!(c, "    }}");
    let _ = writeln!(c, "    uint8_t *buf = (uint8_t *)binaric_arena_alloc(total);");
    let _ = writeln!(c, "    if (!buf) {{ return &g_empty_bytes; }}");
    let _ = writeln!(c, "    if (la > 0u && ba->data) {{ memcpy(buf, ba->data, la); }}");
    let _ = writeln!(c, "    if (lb > 0u && bb->data) {{ memcpy(buf + la, bb->data, lb); }}");
    let _ = writeln!(c, "    res->len = (int64_t)total;");
    let _ = writeln!(c, "    res->data = buf;");
    let _ = writeln!(c, "    return res;");
    let _ = writeln!(c, "}}");
    let _ = writeln!(c);
    let _ = writeln!(c, "int64_t binaric_bytes_at(const BinaricBytes *b, int64_t idx, int64_t *out_val) {{");
    let _ = writeln!(c, "    const BinaricBytes *src = b ? b : &g_empty_bytes;");
    let _ = writeln!(c, "    if (idx >= 0 && src->len >= 0 && (uint64_t)idx < (uint64_t)src->len && src->data) {{");
    let _ = writeln!(c, "        if (out_val) {{ *out_val = (int64_t)src->data[(size_t)idx]; }}");
    let _ = writeln!(c, "        return 1;");
    let _ = writeln!(c, "    }}");
    let _ = writeln!(c, "    if (out_val) {{ *out_val = 0; }}");
    let _ = writeln!(c, "    return 0;");
    let _ = writeln!(c, "}}");
    let _ = writeln!(c);
    let _ = writeln!(c, "int64_t binaric_bytes_slice(const BinaricBytes *b, int64_t start, int64_t len, const BinaricBytes **out_slice) {{");
    let _ = writeln!(c, "    const BinaricBytes *src = b ? b : &g_empty_bytes;");
    let _ = writeln!(c, "    if (start < 0 || len < 0 || src->len < 0) {{");
    let _ = writeln!(c, "        if (out_slice) {{ *out_slice = &g_empty_bytes; }}");
    let _ = writeln!(c, "        return 0;");
    let _ = writeln!(c, "    }}");
    let _ = writeln!(c, "    uint64_t ustart = (uint64_t)start;");
    let _ = writeln!(c, "    uint64_t ulen = (uint64_t)len;");
    let _ = writeln!(c, "    uint64_t src_len = (uint64_t)src->len;");
    let _ = writeln!(c, "    if (ustart > src_len || ulen > src_len - ustart) {{");
    let _ = writeln!(c, "        if (out_slice) {{ *out_slice = &g_empty_bytes; }}");
    let _ = writeln!(c, "        return 0;");
    let _ = writeln!(c, "    }}");
    let _ = writeln!(c, "    BinaricBytes *res = (BinaricBytes *)binaric_arena_alloc(sizeof(BinaricBytes));");
    let _ = writeln!(c, "    if (!res) {{");
    let _ = writeln!(c, "        if (out_slice) {{ *out_slice = &g_empty_bytes; }}");
    let _ = writeln!(c, "        return 0;");
    let _ = writeln!(c, "    }}");
    let _ = writeln!(c, "    res->len = len;");
    let _ = writeln!(c, "    res->data = (len > 0 && src->data) ? (src->data + (size_t)ustart) : g_empty_bytes.data;");
    let _ = writeln!(c, "    if (out_slice) {{ *out_slice = res; }}");
    let _ = writeln!(c, "    return 1;");
    let _ = writeln!(c, "}}");
    let _ = writeln!(c);
    let _ = writeln!(c, "const BinaricBytes *binaric_bytes_of_u8(int64_t v) {{");
    let _ = writeln!(c, "    BinaricBytes *res = (BinaricBytes *)binaric_arena_alloc(sizeof(BinaricBytes));");
    let _ = writeln!(c, "    uint8_t *buf = (uint8_t *)binaric_arena_alloc(1u);");
    let _ = writeln!(c, "    if (!res || !buf) {{ return &g_empty_bytes; }}");
    let _ = writeln!(c, "    buf[0] = (uint8_t)((uint64_t)v & 0xffu);");
    let _ = writeln!(c, "    res->len = 1;");
    let _ = writeln!(c, "    res->data = buf;");
    let _ = writeln!(c, "    return res;");
    let _ = writeln!(c, "}}");
    let _ = writeln!(c);
    let _ = writeln!(c, "const BinaricBytes *binaric_str_as_bytes(const char *s) {{");
    let _ = writeln!(c, "    const char *sa = s ? s : \"\";");
    let _ = writeln!(c, "    size_t len = strlen(sa);");
    let _ = writeln!(c, "    BinaricBytes *res = (BinaricBytes *)binaric_arena_alloc(sizeof(BinaricBytes));");
    let _ = writeln!(c, "    if (!res) {{ return &g_empty_bytes; }}");
    let _ = writeln!(c, "    res->len = (int64_t)len;");
    let _ = writeln!(c, "    res->data = (const uint8_t *)sa;");
    let _ = writeln!(c, "    return res;");
    let _ = writeln!(c, "}}");
    let _ = writeln!(c);
    let _ = writeln!(c, "static int binaric_is_valid_utf8(const uint8_t *s, size_t n) {{");
    let _ = writeln!(c, "    size_t i = 0u;");
    let _ = writeln!(c, "    while (i < n) {{");
    let _ = writeln!(c, "        uint8_t b0 = s[i];");
    let _ = writeln!(c, "        if (b0 <= 0x7fu) {{");
    let _ = writeln!(c, "            i += 1u;");
    let _ = writeln!(c, "        }} else if (b0 >= 0xc2u && b0 <= 0xdfu) {{");
    let _ = writeln!(c, "            if (i + 1u >= n) {{ return 0; }}");
    let _ = writeln!(c, "            uint8_t b1 = s[i + 1u];");
    let _ = writeln!(c, "            if (b1 < 0x80u || b1 > 0xbfu) {{ return 0; }}");
    let _ = writeln!(c, "            i += 2u;");
    let _ = writeln!(c, "        }} else if (b0 >= 0xe0u && b0 <= 0xefu) {{");
    let _ = writeln!(c, "            if (i + 2u >= n) {{ return 0; }}");
    let _ = writeln!(c, "            uint8_t b1 = s[i + 1u];");
    let _ = writeln!(c, "            uint8_t b2 = s[i + 2u];");
    let _ = writeln!(c, "            if (b2 < 0x80u || b2 > 0xbfu) {{ return 0; }}");
    let _ = writeln!(c, "            if (b0 == 0xe0u) {{");
    let _ = writeln!(c, "                if (b1 < 0xa0u || b1 > 0xbfu) {{ return 0; }}");
    let _ = writeln!(c, "            }} else if (b0 == 0xedu) {{");
    let _ = writeln!(c, "                if (b1 < 0x80u || b1 > 0x9fu) {{ return 0; }}");
    let _ = writeln!(c, "            }} else {{");
    let _ = writeln!(c, "                if (b1 < 0x80u || b1 > 0xbfu) {{ return 0; }}");
    let _ = writeln!(c, "            }}");
    let _ = writeln!(c, "            i += 3u;");
    let _ = writeln!(c, "        }} else if (b0 >= 0xf0u && b0 <= 0xf4u) {{");
    let _ = writeln!(c, "            if (i + 3u >= n) {{ return 0; }}");
    let _ = writeln!(c, "            uint8_t b1 = s[i + 1u];");
    let _ = writeln!(c, "            uint8_t b2 = s[i + 2u];");
    let _ = writeln!(c, "            uint8_t b3 = s[i + 3u];");
    let _ = writeln!(c, "            if (b2 < 0x80u || b2 > 0xbfu || b3 < 0x80u || b3 > 0xbfu) {{ return 0; }}");
    let _ = writeln!(c, "            if (b0 == 0xf0u) {{");
    let _ = writeln!(c, "                if (b1 < 0x90u || b1 > 0xbfu) {{ return 0; }}");
    let _ = writeln!(c, "            }} else if (b0 == 0xf4u) {{");
    let _ = writeln!(c, "                if (b1 < 0x80u || b1 > 0x8fu) {{ return 0; }}");
    let _ = writeln!(c, "            }} else {{");
    let _ = writeln!(c, "                if (b1 < 0x80u || b1 > 0xbfu) {{ return 0; }}");
    let _ = writeln!(c, "            }}");
    let _ = writeln!(c, "            i += 4u;");
    let _ = writeln!(c, "        }} else {{");
    let _ = writeln!(c, "            return 0;");
    let _ = writeln!(c, "        }}");
    let _ = writeln!(c, "    }}");
    let _ = writeln!(c, "    return 1;");
    let _ = writeln!(c, "}}");
    let _ = writeln!(c);
    let _ = writeln!(c, "int64_t binaric_str_from_bytes(const BinaricBytes *b, const char **out_str) {{");
    let _ = writeln!(c, "    const BinaricBytes *src = b ? b : &g_empty_bytes;");
    let _ = writeln!(c, "    if (src->len < 0) {{");
    let _ = writeln!(c, "        if (out_str) {{ *out_str = \"\"; }}");
    let _ = writeln!(c, "        return 0;");
    let _ = writeln!(c, "    }}");
    let _ = writeln!(c, "    size_t n = (size_t)src->len;");
    let _ = writeln!(c, "    if (n == 0u) {{");
    let _ = writeln!(c, "        if (out_str) {{ *out_str = \"\"; }}");
    let _ = writeln!(c, "        return 1;");
    let _ = writeln!(c, "    }}");
    let _ = writeln!(c, "    if (!src->data || !binaric_is_valid_utf8(src->data, n)) {{");
    let _ = writeln!(c, "        if (out_str) {{ *out_str = \"\"; }}");
    let _ = writeln!(c, "        return 0;");
    let _ = writeln!(c, "    }}");
    let _ = writeln!(c, "    char *buf = (char *)binaric_arena_alloc(n + 1u);");
    let _ = writeln!(c, "    if (!buf) {{");
    let _ = writeln!(c, "        if (out_str) {{ *out_str = \"\"; }}");
    let _ = writeln!(c, "        return 0;");
    let _ = writeln!(c, "    }}");
    let _ = writeln!(c, "    memcpy(buf, src->data, n);");
    let _ = writeln!(c, "    buf[n] = '\\0';");
    let _ = writeln!(c, "    if (out_str) {{ *out_str = buf; }}");
    let _ = writeln!(c, "    return 1;");
    let _ = writeln!(c, "}}");
    let _ = writeln!(c);
    let _ = writeln!(c, "int64_t binaric_secret_get(int64_t cap, const char *key, const char **out_val) {{");
    let _ = writeln!(c, "    const char *k = key ? key : \"\";");
    let _ = writeln!(c, "    const char *found = NULL;");
    let _ = writeln!(c, "    char prefixed[512];");
    let _ = writeln!(c, "    size_t klen = strlen(k);");
    let _ = writeln!(c, "    if (klen < sizeof(prefixed) - 16) {{");
    let _ = writeln!(c, "        memcpy(prefixed, \"BINARIC_SECRET_\", 15);");
    let _ = writeln!(c, "        memcpy(prefixed + 15, k, klen + 1);");
    let _ = writeln!(c, "        found = getenv(prefixed);");
    let _ = writeln!(c, "    }}");
    let _ = writeln!(c, "    if (!found) {{ found = getenv(k); }}");
    let _ = writeln!(c, "    if (out_val) {{ *out_val = found ? found : \"\"; }}");
    let _ = writeln!(c, "    return cap;");
    let _ = writeln!(c, "}}");
    let _ = writeln!(c);
    let _ = writeln!(c, "int64_t binaric_clock_now_ms(int64_t cap, int64_t *out_ms) {{");
    let _ = writeln!(c, "    int64_t ms = 0;");
    let _ = writeln!(c, "    const char *fixed = getenv(\"BINARIC_CLOCK_MS\");");
    let _ = writeln!(c, "    if (fixed && fixed[0] != '\\0') {{");
    let _ = writeln!(c, "        ms = (int64_t)strtoll(fixed, NULL, 10);");
    let _ = writeln!(c, "    }} else {{");
    let _ = writeln!(c, "        struct timespec ts;");
    let _ = writeln!(c, "        if (clock_gettime(CLOCK_REALTIME, &ts) == 0) {{");
    let _ = writeln!(c, "            ms = (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000);");
    let _ = writeln!(c, "        }}");
    let _ = writeln!(c, "    }}");
    let _ = writeln!(c, "    if (out_ms) {{ *out_ms = ms; }}");
    let _ = writeln!(c, "    return cap;");
    let _ = writeln!(c, "}}");
    let _ = writeln!(c);
    let _ = writeln!(c, "int64_t binaric_http_respond(int64_t cap, int64_t status, const char *body) {{");
    let _ = writeln!(c, "    printf(\"HTTP %\" PRId64 \"\\n%s\\n\", status, body ? body : \"\");");
    let _ = writeln!(c, "    return cap;");
    let _ = writeln!(c, "}}");
    let _ = writeln!(c);
    let _ = writeln!(c, "int64_t binaric_stdout_write(int64_t cap, const char *msg) {{");
    let _ = writeln!(c, "    printf(\"%s\\n\", msg ? msg : \"\");");
    let _ = writeln!(c, "    return cap;");
    let _ = writeln!(c, "}}");
    let _ = writeln!(c);
    let _ = writeln!(c, "typedef struct {{");
    let _ = writeln!(c, "    char key[256];");
    let _ = writeln!(c, "    int64_t val;");
    let _ = writeln!(c, "    int used;");
    let _ = writeln!(c, "}} BinaricKvSlot;");
    let _ = writeln!(c);
    let _ = writeln!(c, "static BinaricKvSlot g_kv[256];");
    let _ = writeln!(c);
    let _ = writeln!(
        c,
        "int64_t binaric_kv_get(int64_t cap, const char *key, int64_t *out_val) {{"
    );
    let _ = writeln!(c, "    const char *k = key ? key : \"\";");
    let _ = writeln!(c, "    int64_t val = 0;");
    let _ = writeln!(c, "    for (int i = 0; i < 256; i++) {{");
    let _ = writeln!(c, "        if (g_kv[i].used && strcmp(g_kv[i].key, k) == 0) {{");
    let _ = writeln!(c, "            val = g_kv[i].val;");
    let _ = writeln!(c, "            break;");
    let _ = writeln!(c, "        }}");
    let _ = writeln!(c, "    }}");
    let _ = writeln!(c, "    if (out_val) {{");
    let _ = writeln!(c, "        *out_val = val;");
    let _ = writeln!(c, "    }}");
    let _ = writeln!(c, "    return cap;");
    let _ = writeln!(c, "}}");
    let _ = writeln!(c);
    let _ = writeln!(
        c,
        "int64_t binaric_kv_put(int64_t cap, const char *key, int64_t val) {{"
    );
    let _ = writeln!(c, "    const char *k = key ? key : \"\";");
    let _ = writeln!(c, "    int free_idx = -1;");
    let _ = writeln!(c, "    for (int i = 0; i < 256; i++) {{");
    let _ = writeln!(c, "        if (g_kv[i].used) {{");
    let _ = writeln!(c, "            if (strcmp(g_kv[i].key, k) == 0) {{");
    let _ = writeln!(c, "                g_kv[i].val = val;");
    let _ = writeln!(c, "                return cap;");
    let _ = writeln!(c, "            }}");
    let _ = writeln!(c, "        }} else if (free_idx < 0) {{");
    let _ = writeln!(c, "            free_idx = i;");
    let _ = writeln!(c, "        }}");
    let _ = writeln!(c, "    }}");
    let _ = writeln!(c, "    if (free_idx >= 0) {{");
    let _ = writeln!(c, "        size_t len = strlen(k);");
    let _ = writeln!(c, "        if (len >= sizeof(g_kv[free_idx].key)) {{");
    let _ = writeln!(c, "            len = sizeof(g_kv[free_idx].key) - 1;");
    let _ = writeln!(c, "        }}");
    let _ = writeln!(c, "        memcpy(g_kv[free_idx].key, k, len);");
    let _ = writeln!(c, "        g_kv[free_idx].key[len] = '\\0';");
    let _ = writeln!(c, "        g_kv[free_idx].val = val;");
    let _ = writeln!(c, "        g_kv[free_idx].used = 1;");
    let _ = writeln!(c, "    }}");
    let _ = writeln!(c, "    return cap;");
    let _ = writeln!(c, "}}");
    let _ = writeln!(c);
    let _ = writeln!(
        c,
        "int64_t binaric_kv_lookup(int64_t cap, const char *key, int64_t *out_hit, int64_t *out_val) {{"
    );
    let _ = writeln!(c, "    const char *k = key ? key : \"\";");
    let _ = writeln!(c, "    int64_t hit = 0;");
    let _ = writeln!(c, "    int64_t val = 0;");
    let _ = writeln!(c, "    for (int i = 0; i < 256; i++) {{");
    let _ = writeln!(c, "        if (g_kv[i].used && strcmp(g_kv[i].key, k) == 0) {{");
    let _ = writeln!(c, "            hit = 1;");
    let _ = writeln!(c, "            val = g_kv[i].val;");
    let _ = writeln!(c, "            break;");
    let _ = writeln!(c, "        }}");
    let _ = writeln!(c, "    }}");
    let _ = writeln!(c, "    if (out_hit) {{ *out_hit = hit; }}");
    let _ = writeln!(c, "    if (out_val) {{ *out_val = val; }}");
    let _ = writeln!(c, "    return cap;");
    let _ = writeln!(c, "}}");
    let _ = writeln!(c);
    let _ = writeln!(
        c,
        "int64_t binaric_secret_eq(int64_t cap, const BinaricBytes *name, const BinaricBytes *provided, int64_t *out_eq) {{"
    );
    let _ = writeln!(c, "    const BinaricBytes *n = name ? name : &g_empty_bytes;");
    let _ = writeln!(c, "    const BinaricBytes *p = provided ? provided : &g_empty_bytes;");
    let _ = writeln!(c, "    int64_t eq = 0;");
    let _ = writeln!(c, "    if (n->len >= 0 && p->len >= 0 && (size_t)n->len < 496u) {{");
    let _ = writeln!(c, "        size_t nlen = (size_t)n->len;");
    let _ = writeln!(c, "        int has_nul = 0;");
    let _ = writeln!(c, "        for (size_t i = 0u; i < nlen; i++) {{");
    let _ = writeln!(c, "            if (n->data[i] == 0u) {{ has_nul = 1; break; }}");
    let _ = writeln!(c, "        }}");
    let _ = writeln!(c, "        if (!has_nul) {{");
    let _ = writeln!(c, "            char keybuf[512];");
    let _ = writeln!(c, "            memcpy(keybuf, \"BINARIC_SECRET_\", 15u);");
    let _ = writeln!(c, "            if (nlen > 0u) {{ memcpy(keybuf + 15u, n->data, nlen); }}");
    let _ = writeln!(c, "            keybuf[15u + nlen] = '\\0';");
    let _ = writeln!(c, "            const char *found = getenv(keybuf);");
    let _ = writeln!(c, "            if (!found) {{ found = getenv(keybuf + 15u); }}");
    let _ = writeln!(c, "            if (found) {{");
    let _ = writeln!(c, "                size_t exp_len = strlen(found);");
    let _ = writeln!(c, "                size_t plen = (size_t)p->len;");
    let _ = writeln!(c, "                size_t max_len = exp_len > plen ? exp_len : plen;");
    let _ = writeln!(c, "                volatile uint8_t diff = (uint8_t)(exp_len != plen ? 1u : 0u);");
    let _ = writeln!(c, "                for (size_t i = 0u; i < max_len; i++) {{");
    let _ = writeln!(c, "                    uint8_t a = i < exp_len ? (uint8_t)found[i] : 0u;");
    let _ = writeln!(c, "                    uint8_t b = (i < plen && p->data) ? p->data[i] : 0u;");
    let _ = writeln!(c, "                    diff = (uint8_t)(diff | (uint8_t)(a ^ b));");
    let _ = writeln!(c, "                }}");
    let _ = writeln!(c, "                eq = (diff == 0u) ? 1 : 0;");
    let _ = writeln!(c, "            }}");
    let _ = writeln!(c, "        }}");
    let _ = writeln!(c, "    }}");
    let _ = writeln!(c, "    if (out_eq) {{ *out_eq = eq; }}");
    let _ = writeln!(c, "    return cap;");
    let _ = writeln!(c, "}}");
    let _ = writeln!(c);
    let _ = writeln!(c, "static int64_t g_mono_offset_ns = 0;");
    let _ = writeln!(c);
    let _ = writeln!(c, "int64_t binaric_mono_now_ns(int64_t cap, int64_t *out_ns) {{");
    let _ = writeln!(c, "    int64_t ns = 0;");
    let _ = writeln!(c, "    const char *fixed = getenv(\"BINARIC_MONO_NS\");");
    let _ = writeln!(c, "    if (fixed && fixed[0] != '\\0') {{");
    let _ = writeln!(c, "        ns = (int64_t)strtoll(fixed, NULL, 10) + g_mono_offset_ns;");
    let _ = writeln!(c, "    }} else {{");
    let _ = writeln!(c, "        struct timespec ts;");
    let _ = writeln!(c, "        if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {{");
    let _ = writeln!(c, "            ns = (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;");
    let _ = writeln!(c, "        }}");
    let _ = writeln!(c, "    }}");
    let _ = writeln!(c, "    if (out_ns) {{ *out_ns = ns; }}");
    let _ = writeln!(c, "    return cap;");
    let _ = writeln!(c, "}}");
    let _ = writeln!(c);
    let _ = writeln!(c, "int64_t binaric_sleep_ms(int64_t cap, int64_t ms) {{");
    let _ = writeln!(c, "    if (ms > 0) {{");
    let _ = writeln!(c, "        const char *fixed = getenv(\"BINARIC_MONO_NS\");");
    let _ = writeln!(c, "        if (fixed && fixed[0] != '\\0') {{");
    let _ = writeln!(c, "            g_mono_offset_ns += ms * 1000000LL;");
    let _ = writeln!(c, "        }} else {{");
    let _ = writeln!(c, "            struct timespec req;");
    let _ = writeln!(c, "            req.tv_sec = (time_t)(ms / 1000);");
    let _ = writeln!(c, "            req.tv_nsec = (long)((ms % 1000) * 1000000LL);");
    let _ = writeln!(c, "            nanosleep(&req, NULL);");
    let _ = writeln!(c, "        }}");
    let _ = writeln!(c, "    }}");
    let _ = writeln!(c, "    return cap;");
    let _ = writeln!(c, "}}");
    let _ = writeln!(c);
    let _ = writeln!(c, "static void binaric_write_file_stream(FILE *fp, const BinaricBytes *data, int64_t *out_ok, int64_t *out_n) {{");
    let _ = writeln!(c, "    const BinaricBytes *b = data ? data : &g_empty_bytes;");
    let _ = writeln!(c, "    if (b->len < 0) {{");
    let _ = writeln!(c, "        if (out_ok) {{ *out_ok = 0; }}");
    let _ = writeln!(c, "        if (out_n) {{ *out_n = 0; }}");
    let _ = writeln!(c, "        return;");
    let _ = writeln!(c, "    }}");
    let _ = writeln!(c, "    size_t len = (size_t)b->len;");
    let _ = writeln!(c, "    if (len == 0u) {{");
    let _ = writeln!(c, "        if (out_ok) {{ *out_ok = 1; }}");
    let _ = writeln!(c, "        if (out_n) {{ *out_n = 0; }}");
    let _ = writeln!(c, "        return;");
    let _ = writeln!(c, "    }}");
    let _ = writeln!(c, "    size_t written = b->data ? fwrite(b->data, 1u, len, fp) : 0u;");
    let _ = writeln!(c, "    fflush(fp);");
    let _ = writeln!(c, "    int ok = (written == len && !ferror(fp)) ? 1 : 0;");
    let _ = writeln!(c, "    if (out_ok) {{ *out_ok = ok; }}");
    let _ = writeln!(c, "    if (out_n) {{ *out_n = (int64_t)written; }}");
    let _ = writeln!(c, "}}");
    let _ = writeln!(c);
    let _ = writeln!(c, "int64_t binaric_stream_write(int64_t cap, const BinaricBytes *data, int64_t *out_ok, int64_t *out_n) {{");
    let _ = writeln!(c, "    binaric_write_file_stream(stdout, data, out_ok, out_n);");
    let _ = writeln!(c, "    return cap;");
    let _ = writeln!(c, "}}");
    let _ = writeln!(c);
    let _ = writeln!(c, "int64_t binaric_stderr_write(int64_t cap, const BinaricBytes *data, int64_t *out_ok, int64_t *out_n) {{");
    let _ = writeln!(c, "    binaric_write_file_stream(stderr, data, out_ok, out_n);");
    let _ = writeln!(c, "    return cap;");
    let _ = writeln!(c, "}}");
    let _ = writeln!(c);
    let _ = writeln!(c, "int64_t binaric_stream_read(int64_t cap, int64_t max_len, int64_t *out_ok, const BinaricBytes **out_data, int64_t *out_err) {{");
    let _ = writeln!(c, "    if (max_len < 0 || (uint64_t)max_len > (uint64_t)(SIZE_MAX / 2u)) {{");
    let _ = writeln!(c, "        if (out_ok) {{ *out_ok = 0; }}");
    let _ = writeln!(c, "        if (out_data) {{ *out_data = &g_empty_bytes; }}");
    let _ = writeln!(c, "        if (out_err) {{ *out_err = 22; }}");
    let _ = writeln!(c, "        return cap;");
    let _ = writeln!(c, "    }}");
    let _ = writeln!(c, "    size_t want = (size_t)max_len;");
    let _ = writeln!(c, "    if (want == 0u) {{");
    let _ = writeln!(c, "        if (out_ok) {{ *out_ok = 1; }}");
    let _ = writeln!(c, "        if (out_data) {{ *out_data = &g_empty_bytes; }}");
    let _ = writeln!(c, "        if (out_err) {{ *out_err = 0; }}");
    let _ = writeln!(c, "        return cap;");
    let _ = writeln!(c, "    }}");
    let _ = writeln!(c, "    BinaricBytes *res = (BinaricBytes *)binaric_arena_alloc(sizeof(BinaricBytes));");
    let _ = writeln!(c, "    uint8_t *buf = (uint8_t *)binaric_arena_alloc(want);");
    let _ = writeln!(c, "    if (!res || !buf) {{");
    let _ = writeln!(c, "        if (out_ok) {{ *out_ok = 0; }}");
    let _ = writeln!(c, "        if (out_data) {{ *out_data = &g_empty_bytes; }}");
    let _ = writeln!(c, "        if (out_err) {{ *out_err = 12; }}");
    let _ = writeln!(c, "        return cap;");
    let _ = writeln!(c, "    }}");
    let _ = writeln!(c, "    errno = 0;");
    let _ = writeln!(c, "    size_t got = fread(buf, 1u, want, stdin);");
    let _ = writeln!(c, "    if (got == 0u && ferror(stdin)) {{");
    let _ = writeln!(c, "        int err = errno ? errno : 5;");
    let _ = writeln!(c, "        if (out_ok) {{ *out_ok = 0; }}");
    let _ = writeln!(c, "        if (out_data) {{ *out_data = &g_empty_bytes; }}");
    let _ = writeln!(c, "        if (out_err) {{ *out_err = (int64_t)err; }}");
    let _ = writeln!(c, "        return cap;");
    let _ = writeln!(c, "    }}");
    let _ = writeln!(c, "    res->len = (int64_t)got;");
    let _ = writeln!(c, "    res->data = buf;");
    let _ = writeln!(c, "    if (out_ok) {{ *out_ok = 1; }}");
    let _ = writeln!(c, "    if (out_data) {{ *out_data = res; }}");
    let _ = writeln!(c, "    if (out_err) {{ *out_err = 0; }}");
    let _ = writeln!(c, "    return cap;");
    let _ = writeln!(c, "}}");
    let _ = writeln!(c);
    let _ = writeln!(c, "static int binaric_hex_nibble(char ch) {{");
    let _ = writeln!(c, "    if (ch >= '0' && ch <= '9') {{ return ch - '0'; }}");
    let _ = writeln!(c, "    if (ch >= 'a' && ch <= 'f') {{ return 10 + (ch - 'a'); }}");
    let _ = writeln!(c, "    if (ch >= 'A' && ch <= 'F') {{ return 10 + (ch - 'A'); }}");
    let _ = writeln!(c, "    return -1;");
    let _ = writeln!(c, "}}");
    let _ = writeln!(c);
    let _ = writeln!(c, "const BinaricBytes *binaric_parse_bytes_arg(const char *raw) {{");
    let _ = writeln!(c, "    if (!raw) {{ return &g_empty_bytes; }}");
    let _ = writeln!(c, "    const char *hex_start = NULL;");
    let _ = writeln!(c, "    size_t hex_len = 0u;");
    let _ = writeln!(c, "    size_t raw_len = strlen(raw);");
    let _ = writeln!(c, "    if (strncmp(raw, \"#x\\\"\", 3u) == 0) {{");
    let _ = writeln!(c, "        if (raw_len < 4u || raw[raw_len - 1u] != '\\\"') {{ return NULL; }}");
    let _ = writeln!(c, "        hex_start = raw + 3u;");
    let _ = writeln!(c, "        hex_len = raw_len - 4u;");
    let _ = writeln!(c, "    }} else if (strncmp(raw, \"0x\", 2u) == 0) {{");
    let _ = writeln!(c, "        hex_start = raw + 2u;");
    let _ = writeln!(c, "        hex_len = raw_len - 2u;");
    let _ = writeln!(c, "    }}");
    let _ = writeln!(c, "    BinaricBytes *res = (BinaricBytes *)binaric_arena_alloc(sizeof(BinaricBytes));");
    let _ = writeln!(c, "    if (!res) {{ return NULL; }}");
    let _ = writeln!(c, "    if (hex_start) {{");
    let _ = writeln!(c, "        if ((hex_len & 1u) != 0u) {{ return NULL; }}");
    let _ = writeln!(c, "        size_t n = hex_len / 2u;");
    let _ = writeln!(c, "        if (n == 0u) {{");
    let _ = writeln!(c, "            res->len = 0;");
    let _ = writeln!(c, "            res->data = g_empty_bytes.data;");
    let _ = writeln!(c, "            return res;");
    let _ = writeln!(c, "        }}");
    let _ = writeln!(c, "        uint8_t *buf = (uint8_t *)binaric_arena_alloc(n);");
    let _ = writeln!(c, "        if (!buf) {{ return NULL; }}");
    let _ = writeln!(c, "        for (size_t i = 0u; i < n; i++) {{");
    let _ = writeln!(c, "            int hi = binaric_hex_nibble(hex_start[i * 2u]);");
    let _ = writeln!(c, "            int lo = binaric_hex_nibble(hex_start[i * 2u + 1u]);");
    let _ = writeln!(c, "            if (hi < 0 || lo < 0) {{ return NULL; }}");
    let _ = writeln!(c, "            buf[i] = (uint8_t)((hi << 4) | lo);");
    let _ = writeln!(c, "        }}");
    let _ = writeln!(c, "        res->len = (int64_t)n;");
    let _ = writeln!(c, "        res->data = buf;");
    let _ = writeln!(c, "        return res;");
    let _ = writeln!(c, "    }}");
    let _ = writeln!(c, "    res->len = (int64_t)raw_len;");
    let _ = writeln!(c, "    res->data = (const uint8_t *)raw;");
    let _ = writeln!(c, "    return res;");
    let _ = writeln!(c, "}}");
    let _ = writeln!(c);
    let _ = writeln!(c, "void binaric_print_bytes_inline(const BinaricBytes *b) {{");
    let _ = writeln!(c, "    const BinaricBytes *src = b ? b : &g_empty_bytes;");
    let _ = writeln!(c, "    printf(\"#x\\\"\");");
    let _ = writeln!(c, "    if (src->len > 0 && src->data) {{");
    let _ = writeln!(c, "        size_t n = (size_t)src->len;");
    let _ = writeln!(c, "        for (size_t i = 0u; i < n; i++) {{");
    let _ = writeln!(c, "            printf(\"%02x\", (unsigned int)src->data[i]);");
    let _ = writeln!(c, "        }}");
    let _ = writeln!(c, "    }}");
    let _ = writeln!(c, "    putchar('\"');");
    let _ = writeln!(c, "}}");
    let _ = writeln!(c);
    let _ = writeln!(c, "void binaric_print_bytes_hex(const BinaricBytes *b) {{");
    let _ = writeln!(c, "    binaric_print_bytes_inline(b);");
    let _ = writeln!(c, "    putchar('\\n');");
    let _ = writeln!(c, "}}");
    let _ = writeln!(c);
    let _ = writeln!(c, "void binaric_print_quoted_str(const char *s) {{");
    let _ = writeln!(c, "    const char *p = s ? s : \"\";");
    let _ = writeln!(c, "    putchar('\"');");
    let _ = writeln!(c, "    while (*p) {{");
    let _ = writeln!(c, "        unsigned char ch = (unsigned char)*p++;");
    let _ = writeln!(c, "        if (ch == '\\\\') {{ printf(\"\\\\\\\\\"); }}");
    let _ = writeln!(c, "        else if (ch == '\"') {{ printf(\"\\\\\\\"\"); }}");
    let _ = writeln!(c, "        else if (ch == '\\n') {{ printf(\"\\\\n\"); }}");
    let _ = writeln!(c, "        else if (ch == '\\r') {{ printf(\"\\\\r\"); }}");
    let _ = writeln!(c, "        else if (ch == '\\t') {{ printf(\"\\\\t\"); }}");
    let _ = writeln!(c, "        else if (ch < 0x20u || ch == 0x7fu) {{ printf(\"\\\\x%02x\", (unsigned int)ch); }}");
    let _ = writeln!(c, "        else {{ putchar((int)ch); }}");
    let _ = writeln!(c, "    }}");
    let _ = writeln!(c, "    putchar('\"');");
    let _ = writeln!(c, "}}");
    let _ = writeln!(c);
    let _ = writeln!(c, "int main(int argc, char **argv) {{");
    let _ = writeln!(c, "    (void)argc;");
    let _ = writeln!(c, "    (void)argv;");
    let _ = writeln!(c, "    if (0) {{ binaric_arena_free_all(); }}");
    if has_sum_arg {
        let _ = writeln!(
            c,
            "    fprintf(stderr, \"sum arguments are not supported via CLI\\n\");"
        );
        let _ = writeln!(c, "    return 1;");
        let _ = writeln!(c, "}}");
        return c;
    }
    let _ = writeln!(c, "    int64_t args_i64[{num_args} + 1] = {{0}};");
    let _ = writeln!(c, "    const void *args_str[{num_args} + 1] = {{0}};");
    let _ = writeln!(c, "    int64_t outs_i64[{num_res} + 1] = {{0}};");
    let _ = writeln!(c, "    const void *outs_str[{num_res} + 1] = {{0}};");

    if non_cap_args > 0 {
        let _ = writeln!(c, "    if (argc - 1 < {non_cap_args}) {{");
        let _ = writeln!(
            c,
            "        fprintf(stderr, \"expected {non_cap_args} argument(s), got %d\\n\", argc - 1);"
        );
        let _ = writeln!(c, "        return 1;");
        let _ = writeln!(c, "    }}");
        let _ = writeln!(c, "    int arg_cursor = 1;");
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
                    "        args_i64[{idx}] = (int64_t)strtoll(argv[arg_cursor], &end, 10);"
                );
                let _ = writeln!(
                    c,
                    "        if (argv[arg_cursor][0] == '\\0' || (end && *end != '\\0')) {{"
                );
                let _ = writeln!(
                    c,
                    "            fprintf(stderr, \"invalid i64 argument: %s\\n\", argv[arg_cursor]);"
                );
                let _ = writeln!(c, "            return 1;");
                let _ = writeln!(c, "        }}");
                let _ = writeln!(c, "        arg_cursor++;");
                let _ = writeln!(c, "    }}");
            }
            Type::Bool => {
                let _ = writeln!(
                    c,
                    "    args_i64[{idx}] = (strcmp(argv[arg_cursor++], \"true\") == 0) ? 1 : 0;"
                );
            }
            Type::Str => {
                let _ = writeln!(c, "    args_str[{idx}] = argv[arg_cursor++];");
            }
            Type::Bytes => {
                let _ = writeln!(c, "    {{");
                let _ = writeln!(
                    c,
                    "        const BinaricBytes *parsed = binaric_parse_bytes_arg(argv[arg_cursor]);"
                );
                let _ = writeln!(c, "        if (!parsed) {{");
                let _ = writeln!(
                    c,
                    "            fprintf(stderr, \"invalid bytes argument: %s\\n\", argv[arg_cursor]);"
                );
                let _ = writeln!(c, "            binaric_arena_free_all();");
                let _ = writeln!(c, "            return 1;");
                let _ = writeln!(c, "        }}");
                let _ = writeln!(c, "        args_str[{idx}] = parsed;");
                let _ = writeln!(c, "        arg_cursor++;");
                let _ = writeln!(c, "    }}");
            }
            Type::Cap(_) => {
                let tok = next_token;
                collect_c_minted_caps(ty, &mut next_token, &mut cap_minted);
                let _ = writeln!(c, "    args_i64[{idx}] = {tok};");
            }
            Type::Sum(_) => unreachable!("checked above"),
        }
    }

    let _ = writeln!(
        c,
        "    binaric_entry(args_i64, args_str, outs_i64, outs_str);"
    );

    if !cap_minted.is_empty() || has_linear_results {
        if !cap_minted.is_empty() && !has_linear_results {
            let _ = writeln!(
                c,
                "    fprintf(stderr, \"capability token count mismatch\\n\");"
            );
            let _ = writeln!(c, "    binaric_arena_free_all();");
            let _ = writeln!(c, "    return 2;");
        } else {
            let n_caps = cap_minted.len();
            let store_arrays = n_caps > 0;
            if store_arrays {
                let _ = writeln!(c, "    int ret_cap_res[64];");
                let _ = writeln!(c, "    int64_t ret_cap_tok[64];");
            }
            let _ = writeln!(c, "    int ret_cap_n = 0;");
            let mut var_id = 0usize;
            for (res_idx, ty) in body.results.iter().enumerate() {
                if ty.is_linear() {
                    match ty {
                        Type::Cap(_) => {
                            let fexpr = format!("outs_i64[{res_idx}]");
                            emit_c_collect_caps(
                                &mut c,
                                &fexpr,
                                ty,
                                store_arrays,
                                4,
                                &mut var_id,
                            );
                        }
                        Type::Sum(_) => {
                            let fexpr = format!("(const BinaricSum *)outs_str[{res_idx}]");
                            emit_c_collect_caps(
                                &mut c,
                                &fexpr,
                                ty,
                                store_arrays,
                                4,
                                &mut var_id,
                            );
                        }
                        _ => {}
                    }
                }
            }
            let _ = writeln!(c, "    if (ret_cap_n != {n_caps}) {{");
            let _ = writeln!(
                c,
                "        fprintf(stderr, \"capability token count mismatch\\n\");"
            );
            let _ = writeln!(c, "        binaric_arena_free_all();");
            let _ = writeln!(c, "        return 2;");
            let _ = writeln!(c, "    }}");
            if store_arrays {
                let exp_res: Vec<String> = cap_minted
                    .iter()
                    .map(|(r, _)| res_code(*r).to_string())
                    .collect();
                let exp_tok: Vec<String> =
                    cap_minted.iter().map(|(_, t)| t.to_string()).collect();
                let _ = writeln!(
                    c,
                    "    const int exp_cap_res[{n_caps}] = {{{}}};",
                    exp_res.join(", ")
                );
                let _ = writeln!(
                    c,
                    "    const int64_t exp_cap_tok[{n_caps}] = {{{}}};",
                    exp_tok.join(", ")
                );
                let _ = writeln!(c, "    int matched_caps[{n_caps}] = {{0}};");
                let _ = writeln!(c, "    for (int i = 0; i < {n_caps}; i++) {{");
                let _ = writeln!(c, "        int found = 0;");
                let _ = writeln!(c, "        for (int j = 0; j < {n_caps}; j++) {{");
                let _ = writeln!(
                    c,
                    "            if (!matched_caps[j] && exp_cap_res[j] == ret_cap_res[i] && exp_cap_tok[j] == ret_cap_tok[i]) {{"
                );
                let _ = writeln!(c, "                matched_caps[j] = 1;");
                let _ = writeln!(c, "                found = 1;");
                let _ = writeln!(c, "                break;");
                let _ = writeln!(c, "            }}");
                let _ = writeln!(c, "        }}");
                let _ = writeln!(c, "        if (!found) {{");
                let _ = writeln!(
                    c,
                    "            fprintf(stderr, \"capability token mismatch\\n\");"
                );
                let _ = writeln!(c, "            binaric_arena_free_all();");
                let _ = writeln!(c, "            return 2;");
                let _ = writeln!(c, "        }}");
                let _ = writeln!(c, "    }}");
                let _ = writeln!(c, "    for (int j = 0; j < {n_caps}; j++) {{");
                let _ = writeln!(c, "        if (!matched_caps[j]) {{");
                let _ = writeln!(
                    c,
                    "            fprintf(stderr, \"dropped capability token\\n\");"
                );
                let _ = writeln!(c, "            binaric_arena_free_all();");
                let _ = writeln!(c, "            return 2;");
                let _ = writeln!(c, "        }}");
                let _ = writeln!(c, "    }}");
            }
        }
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
                    "    printf(\"%s\\n\", outs_str[{idx}] ? (const char *)outs_str[{idx}] : \"\");"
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
        }
    }

    let _ = writeln!(c, "    binaric_arena_free_all();");
    let _ = writeln!(c, "    return 0;");
    let _ = writeln!(c, "}}");
    c
}

pub fn compile_to_native(
    root: &CommittedProgram,
    resolver: &dyn SubgraphResolver,
    out_path: &Path,
) -> Result<NativeBuildReport, LlvmError> {
    let module = emit_llvm_module(root, resolver)?;
    let c_shim = emit_c_runtime_shim(root);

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

    let output = Command::new("clang")
        .arg("-O2")
        .arg("-Wno-override-module")
        .arg(&ll_path)
        .arg(&c_path)
        .arg("-o")
        .arg(out_path)
        .output();

    let _ = std::fs::remove_file(&ll_path);
    let _ = std::fs::remove_file(&c_path);

    let output = output?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(LlvmError::CompilerFailed(format!(
            "clang exited with {}: {}{}",
            output.status,
            stderr,
            stdout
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
        let mut prog =
            Program::new_with_holes(EffectMask::PURE, vec![Type::I64], vec![Type::I64]);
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
                inputs: vec![SrcPort::RegionArg(r_theta, 2), SrcPort::RegionArg(r_theta, 1)],
            },
        );
        prog.nodes.insert(
            n_cont,
            Node {
                id: n_cont,
                region: r_theta,
                kind: NodeKind::PrimOp(PrimOp::Lt),
                inputs: vec![SrcPort::RegionArg(r_theta, 1), SrcPort::RegionArg(r_theta, 0)],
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

        let out0 = Command::new(&bin).arg("0").output().expect("run sum_to_n 0");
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
        let mut editor = Editor::new(trace.declared_effects, trace.args.clone(), trace.results.clone());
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
            vec![Type::Cap(ResourceId::Stdout), Type::Cap(ResourceId::Kv), Type::I64],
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
        // String constant "count\n\"k\"" is deduplicated in the module
        assert_eq!(module.ir_text.matches("c\"count\\0A\\22k\\22\\00\"").count(), 1);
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
        let mut prog = Program::new_with_holes(EffectMask::PURE, vec![], vec![Type::I64, Type::Bool]);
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
        assert!(matches!(err, LlvmError::Interp(InterpError::RuntimeError(_))));
    }

    #[test]
    fn allocas_hoisted_to_entry_and_c_shim_warning_free() {
        let trace = hello_loop_trace();
        let mut editor = Editor::new(trace.declared_effects, trace.args.clone(), trace.results.clone());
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
                .args(["-O2", "-std=c99", "-Wall", "-Wextra", "-Werror", "-Wno-override-module"])
                .arg(&ll)
                .arg(&c)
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
}
