use crate::hash::CommittedProgram;
use crate::interp::{HostArg, HostEnv, HostResult, InterpError, SubgraphResolver, Value};
use crate::ir::{
    BedrockId, EffectMask, Lit, Node, NodeId, NodeKind, PrimOp, Program, RegionId, ResourceId,
    SrcPort, SubgraphHash, Type,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceMapEntry {
    pub pc: u32,
    pub byte_offset: u32,
    pub subgraph_hash: SubgraphHash,
    pub region: RegionId,
    pub node: Option<NodeId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrashProvenance {
    pub pc: u32,
    pub subgraph_hash: SubgraphHash,
    pub region: RegionId,
    pub node: Option<NodeId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallSiteMeta {
    pub target: SubgraphHash,
    pub arg_types: Vec<Type>,
    pub result_types: Vec<Type>,
    pub effects: EffectMask,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Instr {
    ConstI64 { dst: u16, val: i64 },
    ConstBool { dst: u16, val: bool },
    ConstStr { dst: u16, str_idx: u16 },
    Move { dst: u16, src: u16 },
    PrimOp { op: PrimOp, dst: u16, lhs: u16, rhs: u16 },
    StdoutWrite { cap_dst: u16, cap_src: u16, msg: u16 },
    KvGet { cap_dst: u16, val_dst: u16, cap_src: u16, key: u16 },
    KvPut { cap_dst: u16, cap_src: u16, key: u16, val: u16 },
    Call { target_idx: u16, args: Vec<u16>, dsts: Vec<u16> },
    JumpIfFalse { cond: u16, target_pc: u32 },
    JumpIfTrue { cond: u16, target_pc: u32 },
    Jump { target_pc: u32 },
    Return { srcs: Vec<u16> },
    I64ToStr { dst: u16, src: u16 },
    SecretGet { cap_dst: u16, val_dst: u16, cap_src: u16, key: u16 },
    ClockNowMs { cap_dst: u16, ts_dst: u16, cap_src: u16 },
    HttpRespond { cap_dst: u16, cap_src: u16, status: u16, body: u16 },
    Not { dst: u16, src: u16 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BytecodeImage {
    pub core_hash: SubgraphHash,
    pub declared_effects: EffectMask,
    pub arg_types: Vec<Type>,
    pub result_types: Vec<Type>,
    pub num_regs: u16,
    pub const_strs: Vec<String>,
    pub call_targets: Vec<CallSiteMeta>,
    pub code: Vec<Instr>,
    pub source_map: Vec<SourceMapEntry>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum BytecodeError {
    #[error("invalid BIRC magic header")]
    InvalidMagic,
    #[error("unsupported BIRC version {0}")]
    UnsupportedVersion(u8),
    #[error("truncated or malformed BIRC bytecode: {0}")]
    Malformed(String),
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum VmError {
    #[error("VM execution ran out of fuel")]
    OutOfFuel(Option<CrashProvenance>),
    #[error("argument mismatch: {0}")]
    ArgMismatch(String),
    #[error("linear capability token mismatch: {0}")]
    TokenMismatch(String),
    #[error("VM runtime error: {message}")]
    RuntimeError {
        message: String,
        provenance: Option<CrashProvenance>,
    },
    #[error(transparent)]
    Decode(#[from] BytecodeError),
}

struct Compiler<'a> {
    ir: &'a Program,
    subgraph_hash: SubgraphHash,
    next_reg: u16,
    const_strs: Vec<String>,
    str_intern: HashMap<String, u16>,
    call_targets: Vec<CallSiteMeta>,
    code: Vec<Instr>,
    source_map: Vec<SourceMapEntry>,
    port_regs: HashMap<SrcPort, u16>,
}

impl<'a> Compiler<'a> {
    fn new(prog: &'a CommittedProgram) -> Self {
        Self {
            ir: &prog.program,
            subgraph_hash: SubgraphHash(prog.hash),
            next_reg: 0,
            const_strs: Vec::new(),
            str_intern: HashMap::new(),
            call_targets: Vec::new(),
            code: Vec::new(),
            source_map: Vec::new(),
            port_regs: HashMap::new(),
        }
    }

    fn alloc_reg(&mut self) -> u16 {
        let r = self.next_reg;
        self.next_reg = self
            .next_reg
            .checked_add(1)
            .expect("bytecode register count exceeded u16::MAX");
        r
    }

    fn alloc_regs(&mut self, count: usize) -> Vec<u16> {
        (0..count).map(|_| self.alloc_reg()).collect()
    }

    fn intern_str(&mut self, s: &str) -> u16 {
        if let Some(&idx) = self.str_intern.get(s) {
            return idx;
        }
        let idx = u16::try_from(self.const_strs.len())
            .expect("const string pool exceeded u16::MAX");
        self.const_strs.push(s.to_owned());
        self.str_intern.insert(s.to_owned(), idx);
        idx
    }

    fn intern_call(&mut self, meta: CallSiteMeta) -> u16 {
        if let Some(pos) = self.call_targets.iter().position(|m| m == &meta) {
            return pos as u16;
        }
        let idx = u16::try_from(self.call_targets.len())
            .expect("call target table exceeded u16::MAX");
        self.call_targets.push(meta);
        idx
    }

    fn emit(&mut self, instr: Instr, region: RegionId, node: Option<NodeId>) -> usize {
        let pc = self.code.len();
        self.code.push(instr);
        self.source_map.push(SourceMapEntry {
            pc: u32::try_from(pc).expect("bytecode pc exceeded u32::MAX"),
            byte_offset: 0,
            subgraph_hash: self.subgraph_hash,
            region,
            node,
        });
        pc
    }

    fn resolve_src(&self, src: SrcPort) -> u16 {
        *self
            .port_regs
            .get(&src)
            .unwrap_or_else(|| panic!("unmapped source port {src:?}"))
    }

    fn topo_sort_region(&self, region_id: RegionId) -> Vec<NodeId> {
        let region = &self.ir.regions[&region_id];
        let node_set: HashSet<NodeId> = region.nodes.iter().copied().collect();
        let mut in_degree: HashMap<NodeId, usize> = HashMap::with_capacity(region.nodes.len());
        let mut adj: HashMap<NodeId, Vec<NodeId>> = HashMap::with_capacity(region.nodes.len());

        for &nid in &region.nodes {
            in_degree.insert(nid, 0);
            adj.insert(nid, Vec::new());
        }

        for &nid in &region.nodes {
            let node = &self.ir.nodes[&nid];
            for &src in &node.inputs {
                if let SrcPort::NodeOut(src_nid, _) = src {
                    assert!(
                        node_set.contains(&src_nid) && src_nid != nid,
                        "invalid intra-region dependency {src_nid:?} -> {nid:?} in {region_id:?}"
                    );
                    adj.get_mut(&src_nid).unwrap().push(nid);
                    *in_degree.get_mut(&nid).unwrap() += 1;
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
                    let deg = in_degree.get_mut(&dep).unwrap();
                    *deg -= 1;
                    if *deg == 0 {
                        queue.push_back(dep);
                    }
                }
            }
        }

        assert_eq!(
            order.len(),
            region.nodes.len(),
            "cycle detected in {region_id:?}"
        );
        order
    }

    fn lower_region(&mut self, region_id: RegionId) -> Vec<u16> {
        let order = self.topo_sort_region(region_id);
        for nid in order {
            self.lower_node(region_id, nid);
        }
        let region = &self.ir.regions[&region_id];
        region
            .result_srcs
            .iter()
            .map(|&src| self.resolve_src(src))
            .collect()
    }

    fn lower_node(&mut self, region_id: RegionId, nid: NodeId) {
        let node = &self.ir.nodes[&nid];
        let in_regs: Vec<u16> = node.inputs.iter().map(|&s| self.resolve_src(s)).collect();

        match &node.kind {
            NodeKind::Const(lit) => {
                let dst = self.alloc_reg();
                let instr = match lit {
                    Lit::I64(val) => Instr::ConstI64 { dst, val: *val },
                    Lit::Bool(val) => Instr::ConstBool { dst, val: *val },
                    Lit::Str(s) => {
                        let str_idx = self.intern_str(s);
                        Instr::ConstStr { dst, str_idx }
                    }
                };
                self.emit(instr, region_id, Some(nid));
                self.port_regs.insert(SrcPort::NodeOut(nid, 0), dst);
            }
            NodeKind::PrimOp(op) => {
                let dst = self.alloc_reg();
                if *op == PrimOp::I64ToStr {
                    self.emit(
                        Instr::I64ToStr {
                            dst,
                            src: in_regs[0],
                        },
                        region_id,
                        Some(nid),
                    );
                } else if *op == PrimOp::Not {
                    self.emit(
                        Instr::Not {
                            dst,
                            src: in_regs[0],
                        },
                        region_id,
                        Some(nid),
                    );
                } else {
                    self.emit(
                        Instr::PrimOp {
                            op: *op,
                            dst,
                            lhs: in_regs[0],
                            rhs: in_regs[1],
                        },
                        region_id,
                        Some(nid),
                    );
                }
                self.port_regs.insert(SrcPort::NodeOut(nid, 0), dst);
            }
            NodeKind::BedrockCall(id) => match id {
                BedrockId::StdoutWrite => {
                    let cap_dst = self.alloc_reg();
                    self.emit(
                        Instr::StdoutWrite {
                            cap_dst,
                            cap_src: in_regs[0],
                            msg: in_regs[1],
                        },
                        region_id,
                        Some(nid),
                    );
                    self.port_regs.insert(SrcPort::NodeOut(nid, 0), cap_dst);
                }
                BedrockId::KvGet => {
                    let cap_dst = self.alloc_reg();
                    let val_dst = self.alloc_reg();
                    self.emit(
                        Instr::KvGet {
                            cap_dst,
                            val_dst,
                            cap_src: in_regs[0],
                            key: in_regs[1],
                        },
                        region_id,
                        Some(nid),
                    );
                    self.port_regs.insert(SrcPort::NodeOut(nid, 0), cap_dst);
                    self.port_regs.insert(SrcPort::NodeOut(nid, 1), val_dst);
                }
                BedrockId::KvPut => {
                    let cap_dst = self.alloc_reg();
                    self.emit(
                        Instr::KvPut {
                            cap_dst,
                            cap_src: in_regs[0],
                            key: in_regs[1],
                            val: in_regs[2],
                        },
                        region_id,
                        Some(nid),
                    );
                    self.port_regs.insert(SrcPort::NodeOut(nid, 0), cap_dst);
                }
                BedrockId::SecretGet => {
                    let cap_dst = self.alloc_reg();
                    let val_dst = self.alloc_reg();
                    self.emit(
                        Instr::SecretGet {
                            cap_dst,
                            val_dst,
                            cap_src: in_regs[0],
                            key: in_regs[1],
                        },
                        region_id,
                        Some(nid),
                    );
                    self.port_regs.insert(SrcPort::NodeOut(nid, 0), cap_dst);
                    self.port_regs.insert(SrcPort::NodeOut(nid, 1), val_dst);
                }
                BedrockId::ClockNowMs => {
                    let cap_dst = self.alloc_reg();
                    let ts_dst = self.alloc_reg();
                    self.emit(
                        Instr::ClockNowMs {
                            cap_dst,
                            ts_dst,
                            cap_src: in_regs[0],
                        },
                        region_id,
                        Some(nid),
                    );
                    self.port_regs.insert(SrcPort::NodeOut(nid, 0), cap_dst);
                    self.port_regs.insert(SrcPort::NodeOut(nid, 1), ts_dst);
                }
                BedrockId::HttpRespond => {
                    let cap_dst = self.alloc_reg();
                    self.emit(
                        Instr::HttpRespond {
                            cap_dst,
                            cap_src: in_regs[0],
                            status: in_regs[1],
                            body: in_regs[2],
                        },
                        region_id,
                        Some(nid),
                    );
                    self.port_regs.insert(SrcPort::NodeOut(nid, 0), cap_dst);
                }
            },
            NodeKind::Call {
                target,
                arg_types,
                result_types,
                effects,
            } => {
                let target_idx = self.intern_call(CallSiteMeta {
                    target: *target,
                    arg_types: arg_types.clone(),
                    result_types: result_types.clone(),
                    effects: *effects,
                });
                let dsts = self.alloc_regs(result_types.len());
                self.emit(
                    Instr::Call {
                        target_idx,
                        args: in_regs,
                        dsts: dsts.clone(),
                    },
                    region_id,
                    Some(nid),
                );
                for (i, dst) in dsts.into_iter().enumerate() {
                    self.port_regs.insert(SrcPort::NodeOut(nid, i as u16), dst);
                }
            }
            NodeKind::Gamma {
                branches,
                output_types,
                ..
            } => {
                let pred_reg = in_regs[0];
                let forwarded_regs = &in_regs[1..];
                let gamma_out_regs = self.alloc_regs(output_types.len());

                let jif_pc = self.emit(
                    Instr::JumpIfFalse {
                        cond: pred_reg,
                        target_pc: 0,
                    },
                    region_id,
                    Some(nid),
                );

                // True branch: branches[1]
                for (i, &r) in forwarded_regs.iter().enumerate() {
                    self.port_regs
                        .insert(SrcPort::RegionArg(branches[1], i as u16), r);
                }
                let true_res = self.lower_region(branches[1]);
                for (&dst, &src) in gamma_out_regs.iter().zip(true_res.iter()) {
                    self.emit(Instr::Move { dst, src }, region_id, Some(nid));
                }
                let jump_end_pc = self.emit(Instr::Jump { target_pc: 0 }, region_id, Some(nid));

                let false_pc = u32::try_from(self.code.len()).expect("code len exceeded u32::MAX");
                if let Instr::JumpIfFalse { target_pc, .. } = &mut self.code[jif_pc] {
                    *target_pc = false_pc;
                }

                // False branch: branches[0]
                for (i, &r) in forwarded_regs.iter().enumerate() {
                    self.port_regs
                        .insert(SrcPort::RegionArg(branches[0], i as u16), r);
                }
                let false_res = self.lower_region(branches[0]);
                for (&dst, &src) in gamma_out_regs.iter().zip(false_res.iter()) {
                    self.emit(Instr::Move { dst, src }, region_id, Some(nid));
                }

                let end_pc = u32::try_from(self.code.len()).expect("code len exceeded u32::MAX");
                if let Instr::Jump { target_pc } = &mut self.code[jump_end_pc] {
                    *target_pc = end_pc;
                }

                for (i, dst) in gamma_out_regs.into_iter().enumerate() {
                    self.port_regs.insert(SrcPort::NodeOut(nid, i as u16), dst);
                }
            }
            NodeKind::Theta { body, loop_types } => {
                let m = loop_types.len();
                let theta_state_regs = self.alloc_regs(m);
                for (i, (&dst, &src)) in theta_state_regs.iter().zip(in_regs.iter()).enumerate() {
                    self.emit(Instr::Move { dst, src }, region_id, Some(nid));
                    self.port_regs
                        .insert(SrcPort::RegionArg(*body, i as u16), dst);
                }

                let loop_start = u32::try_from(self.code.len()).expect("code len exceeded u32::MAX");
                let body_res = self.lower_region(*body);
                let mut cont_reg = body_res[0];
                let next_regs = &body_res[1..];

                // Protect cont_reg if it aliases a loop state register overwritten below.
                if theta_state_regs.contains(&cont_reg) {
                    let saved = self.alloc_reg();
                    self.emit(
                        Instr::Move {
                            dst: saved,
                            src: cont_reg,
                        },
                        region_id,
                        Some(nid),
                    );
                    cont_reg = saved;
                }

                // Parallel-safe loop state update via fresh temporaries.
                let tmp_regs = self.alloc_regs(m);
                for (&dst, &src) in tmp_regs.iter().zip(next_regs.iter()) {
                    self.emit(Instr::Move { dst, src }, region_id, Some(nid));
                }
                for (&dst, &src) in theta_state_regs.iter().zip(tmp_regs.iter()) {
                    self.emit(Instr::Move { dst, src }, region_id, Some(nid));
                }

                self.emit(
                    Instr::JumpIfTrue {
                        cond: cont_reg,
                        target_pc: loop_start,
                    },
                    region_id,
                    Some(nid),
                );

                for (i, dst) in theta_state_regs.into_iter().enumerate() {
                    self.port_regs.insert(SrcPort::NodeOut(nid, i as u16), dst);
                }
            }
            NodeKind::Hole(_) => {
                panic!("cannot compile uncommitted Hole node {nid:?}");
            }
        }
    }
}

pub fn compile_to_bytecode(prog: &CommittedProgram) -> BytecodeImage {
    let body_id = prog.program.body;
    let body = &prog.program.regions[&body_id];

    let mut compiler = Compiler::new(prog);
    let arg_regs = compiler.alloc_regs(body.args.len());
    for (i, reg) in arg_regs.into_iter().enumerate() {
        compiler
            .port_regs
            .insert(SrcPort::RegionArg(body_id, i as u16), reg);
    }

    let root_res = compiler.lower_region(body_id);
    compiler.emit(Instr::Return { srcs: root_res }, body_id, None);

    let mut image = BytecodeImage {
        core_hash: SubgraphHash(prog.hash),
        declared_effects: prog.program.declared_effects,
        arg_types: body.args.clone(),
        result_types: body.results.clone(),
        num_regs: compiler.next_reg,
        const_strs: compiler.const_strs,
        call_targets: compiler.call_targets,
        code: compiler.code,
        source_map: compiler.source_map,
    };

    let offsets = image.instr_byte_offsets();
    for entry in &mut image.source_map {
        entry.byte_offset = offsets[entry.pc as usize];
    }

    image
}

const BIRC_MAGIC: &[u8; 4] = b"BIRC";
const BIRC_VERSION: u8 = 1;
const FLAG_SOURCE_MAP: u8 = 1;

fn encode_type(out: &mut Vec<u8>, ty: Type) {
    match ty {
        Type::I64 => out.push(0),
        Type::Bool => out.push(1),
        Type::Str => out.push(2),
        Type::Cap(ResourceId::Stdout) => {
            out.push(3);
            out.push(0);
        }
        Type::Cap(ResourceId::Kv) => {
            out.push(3);
            out.push(1);
        }
        Type::Cap(ResourceId::Secret) => {
            out.push(3);
            out.push(2);
        }
        Type::Cap(ResourceId::Clock) => {
            out.push(3);
            out.push(3);
        }
        Type::Cap(ResourceId::Http) => {
            out.push(3);
            out.push(4);
        }
    }
}

fn encode_type_list(out: &mut Vec<u8>, types: &[Type]) {
    let len = u16::try_from(types.len()).expect("type list exceeded u16::MAX");
    out.extend_from_slice(&len.to_le_bytes());
    for &ty in types {
        encode_type(out, ty);
    }
}

fn encode_u16_list(out: &mut Vec<u8>, vals: &[u16]) {
    let len = u16::try_from(vals.len()).expect("register list exceeded u16::MAX");
    out.extend_from_slice(&len.to_le_bytes());
    for &v in vals {
        out.extend_from_slice(&v.to_le_bytes());
    }
}

fn encode_prim_op(op: PrimOp) -> u8 {
    match op {
        PrimOp::Add => 0,
        PrimOp::Sub => 1,
        PrimOp::Mul => 2,
        PrimOp::BitAnd => 3,
        PrimOp::Eq => 4,
        PrimOp::Lt => 5,
        PrimOp::StrEq => 6,
        PrimOp::StrConcat => 7,
        PrimOp::I64ToStr => 8,
        PrimOp::Not => 9,
        PrimOp::And => 10,
        PrimOp::Or => 11,
    }
}

fn encode_instr(out: &mut Vec<u8>, instr: &Instr) {
    match instr {
        Instr::ConstI64 { dst, val } => {
            out.push(0);
            out.extend_from_slice(&dst.to_le_bytes());
            out.extend_from_slice(&val.to_le_bytes());
        }
        Instr::ConstBool { dst, val } => {
            out.push(1);
            out.extend_from_slice(&dst.to_le_bytes());
            out.push(u8::from(*val));
        }
        Instr::ConstStr { dst, str_idx } => {
            out.push(2);
            out.extend_from_slice(&dst.to_le_bytes());
            out.extend_from_slice(&str_idx.to_le_bytes());
        }
        Instr::Move { dst, src } => {
            out.push(3);
            out.extend_from_slice(&dst.to_le_bytes());
            out.extend_from_slice(&src.to_le_bytes());
        }
        Instr::PrimOp { op, dst, lhs, rhs } => {
            out.push(4);
            out.push(encode_prim_op(*op));
            out.extend_from_slice(&dst.to_le_bytes());
            out.extend_from_slice(&lhs.to_le_bytes());
            out.extend_from_slice(&rhs.to_le_bytes());
        }
        Instr::StdoutWrite {
            cap_dst,
            cap_src,
            msg,
        } => {
            out.push(5);
            out.extend_from_slice(&cap_dst.to_le_bytes());
            out.extend_from_slice(&cap_src.to_le_bytes());
            out.extend_from_slice(&msg.to_le_bytes());
        }
        Instr::KvGet {
            cap_dst,
            val_dst,
            cap_src,
            key,
        } => {
            out.push(6);
            out.extend_from_slice(&cap_dst.to_le_bytes());
            out.extend_from_slice(&val_dst.to_le_bytes());
            out.extend_from_slice(&cap_src.to_le_bytes());
            out.extend_from_slice(&key.to_le_bytes());
        }
        Instr::KvPut {
            cap_dst,
            cap_src,
            key,
            val,
        } => {
            out.push(7);
            out.extend_from_slice(&cap_dst.to_le_bytes());
            out.extend_from_slice(&cap_src.to_le_bytes());
            out.extend_from_slice(&key.to_le_bytes());
            out.extend_from_slice(&val.to_le_bytes());
        }
        Instr::Call {
            target_idx,
            args,
            dsts,
        } => {
            out.push(8);
            out.extend_from_slice(&target_idx.to_le_bytes());
            encode_u16_list(out, args);
            encode_u16_list(out, dsts);
        }
        Instr::JumpIfFalse { cond, target_pc } => {
            out.push(9);
            out.extend_from_slice(&cond.to_le_bytes());
            out.extend_from_slice(&target_pc.to_le_bytes());
        }
        Instr::JumpIfTrue { cond, target_pc } => {
            out.push(10);
            out.extend_from_slice(&cond.to_le_bytes());
            out.extend_from_slice(&target_pc.to_le_bytes());
        }
        Instr::Jump { target_pc } => {
            out.push(11);
            out.extend_from_slice(&target_pc.to_le_bytes());
        }
        Instr::Return { srcs } => {
            out.push(12);
            encode_u16_list(out, srcs);
        }
        Instr::I64ToStr { dst, src } => {
            out.push(13);
            out.extend_from_slice(&dst.to_le_bytes());
            out.extend_from_slice(&src.to_le_bytes());
        }
        Instr::SecretGet {
            cap_dst,
            val_dst,
            cap_src,
            key,
        } => {
            out.push(14);
            out.extend_from_slice(&cap_dst.to_le_bytes());
            out.extend_from_slice(&val_dst.to_le_bytes());
            out.extend_from_slice(&cap_src.to_le_bytes());
            out.extend_from_slice(&key.to_le_bytes());
        }
        Instr::ClockNowMs {
            cap_dst,
            ts_dst,
            cap_src,
        } => {
            out.push(15);
            out.extend_from_slice(&cap_dst.to_le_bytes());
            out.extend_from_slice(&ts_dst.to_le_bytes());
            out.extend_from_slice(&cap_src.to_le_bytes());
        }
        Instr::HttpRespond {
            cap_dst,
            cap_src,
            status,
            body,
        } => {
            out.push(16);
            out.extend_from_slice(&cap_dst.to_le_bytes());
            out.extend_from_slice(&cap_src.to_le_bytes());
            out.extend_from_slice(&status.to_le_bytes());
            out.extend_from_slice(&body.to_le_bytes());
        }
        Instr::Not { dst, src } => {
            out.push(17);
            out.extend_from_slice(&dst.to_le_bytes());
            out.extend_from_slice(&src.to_le_bytes());
        }
    }
}

fn encode_image(image: &BytecodeImage, include_source_map: bool) -> (Vec<u8>, Vec<u32>) {
    let mut out = Vec::new();
    out.extend_from_slice(BIRC_MAGIC);
    out.push(BIRC_VERSION);
    out.push(if include_source_map { FLAG_SOURCE_MAP } else { 0 });
    out.extend_from_slice(&image.core_hash.0);
    out.extend_from_slice(&image.declared_effects.bits().to_le_bytes());
    out.extend_from_slice(&image.num_regs.to_le_bytes());

    encode_type_list(&mut out, &image.arg_types);
    encode_type_list(&mut out, &image.result_types);

    let str_count = u16::try_from(image.const_strs.len()).expect("const_strs exceeded u16::MAX");
    out.extend_from_slice(&str_count.to_le_bytes());
    for s in &image.const_strs {
        let len = u32::try_from(s.len()).expect("string len exceeded u32::MAX");
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(s.as_bytes());
    }

    let call_count =
        u16::try_from(image.call_targets.len()).expect("call_targets exceeded u16::MAX");
    out.extend_from_slice(&call_count.to_le_bytes());
    for meta in &image.call_targets {
        out.extend_from_slice(&meta.target.0);
        encode_type_list(&mut out, &meta.arg_types);
        encode_type_list(&mut out, &meta.result_types);
        out.extend_from_slice(&meta.effects.bits().to_le_bytes());
    }

    let code_count = u32::try_from(image.code.len()).expect("code len exceeded u32::MAX");
    out.extend_from_slice(&code_count.to_le_bytes());
    let mut instr_offsets = Vec::with_capacity(image.code.len());
    for instr in &image.code {
        let offset = u32::try_from(out.len()).expect("bytecode stream exceeded u32::MAX");
        instr_offsets.push(offset);
        encode_instr(&mut out, instr);
    }

    if include_source_map {
        let sm_count =
            u32::try_from(image.source_map.len()).expect("source_map exceeded u32::MAX");
        out.extend_from_slice(&sm_count.to_le_bytes());
        for entry in &image.source_map {
            out.extend_from_slice(&entry.pc.to_le_bytes());
            out.extend_from_slice(&entry.byte_offset.to_le_bytes());
            out.extend_from_slice(&entry.subgraph_hash.0);
            out.extend_from_slice(&entry.region.0.to_le_bytes());
            match entry.node {
                None => out.push(0),
                Some(nid) => {
                    out.push(1);
                    out.extend_from_slice(&nid.0.to_le_bytes());
                }
            }
        }
    }

    (out, instr_offsets)
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn read_exact(&mut self, n: usize, what: &str) -> Result<&'a [u8], BytecodeError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| BytecodeError::Malformed(format!("length overflow reading {what}")))?;
        if end > self.bytes.len() {
            return Err(BytecodeError::Malformed(format!(
                "unexpected EOF reading {what} at offset {}",
                self.pos
            )));
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self, what: &str) -> Result<u8, BytecodeError> {
        Ok(self.read_exact(1, what)?[0])
    }

    fn read_bool(&mut self, what: &str) -> Result<bool, BytecodeError> {
        match self.read_u8(what)? {
            0 => Ok(false),
            1 => Ok(true),
            b => Err(BytecodeError::Malformed(format!(
                "invalid bool byte {b} for {what}"
            ))),
        }
    }

    fn read_u16(&mut self, what: &str) -> Result<u16, BytecodeError> {
        let b: [u8; 2] = self.read_exact(2, what)?.try_into().unwrap();
        Ok(u16::from_le_bytes(b))
    }

    fn read_u32(&mut self, what: &str) -> Result<u32, BytecodeError> {
        let b: [u8; 4] = self.read_exact(4, what)?.try_into().unwrap();
        Ok(u32::from_le_bytes(b))
    }

    fn read_u64(&mut self, what: &str) -> Result<u64, BytecodeError> {
        let b: [u8; 8] = self.read_exact(8, what)?.try_into().unwrap();
        Ok(u64::from_le_bytes(b))
    }

    fn read_i64(&mut self, what: &str) -> Result<i64, BytecodeError> {
        let b: [u8; 8] = self.read_exact(8, what)?.try_into().unwrap();
        Ok(i64::from_le_bytes(b))
    }

    fn read_hash(&mut self, what: &str) -> Result<SubgraphHash, BytecodeError> {
        let b: [u8; 32] = self.read_exact(32, what)?.try_into().unwrap();
        Ok(SubgraphHash(b))
    }

    fn read_type(&mut self) -> Result<Type, BytecodeError> {
        match self.read_u8("type tag")? {
            0 => Ok(Type::I64),
            1 => Ok(Type::Bool),
            2 => Ok(Type::Str),
            3 => match self.read_u8("resource id")? {
                0 => Ok(Type::Cap(ResourceId::Stdout)),
                1 => Ok(Type::Cap(ResourceId::Kv)),
                2 => Ok(Type::Cap(ResourceId::Secret)),
                3 => Ok(Type::Cap(ResourceId::Clock)),
                4 => Ok(Type::Cap(ResourceId::Http)),
                r => Err(BytecodeError::Malformed(format!("unknown resource id {r}"))),
            },
            t => Err(BytecodeError::Malformed(format!("unknown type tag {t}"))),
        }
    }

    fn read_type_list(&mut self, what: &str) -> Result<Vec<Type>, BytecodeError> {
        let len = self.read_u16(what)? as usize;
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push(self.read_type()?);
        }
        Ok(out)
    }

    fn read_reg(&mut self, num_regs: u16, what: &str) -> Result<u16, BytecodeError> {
        let r = self.read_u16(what)?;
        if r >= num_regs {
            return Err(BytecodeError::Malformed(format!(
                "register r{r} out of bounds (num_regs={num_regs}) in {what}"
            )));
        }
        Ok(r)
    }

    fn read_reg_list(&mut self, num_regs: u16, what: &str) -> Result<Vec<u16>, BytecodeError> {
        let len = self.read_u16(what)? as usize;
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push(self.read_reg(num_regs, what)?);
        }
        Ok(out)
    }

    fn read_instr(
        &mut self,
        num_regs: u16,
        num_strs: usize,
        num_calls: usize,
    ) -> Result<Instr, BytecodeError> {
        match self.read_u8("opcode")? {
            0 => Ok(Instr::ConstI64 {
                dst: self.read_reg(num_regs, "ConstI64.dst")?,
                val: self.read_i64("ConstI64.val")?,
            }),
            1 => Ok(Instr::ConstBool {
                dst: self.read_reg(num_regs, "ConstBool.dst")?,
                val: self.read_bool("ConstBool.val")?,
            }),
            2 => {
                let dst = self.read_reg(num_regs, "ConstStr.dst")?;
                let str_idx = self.read_u16("ConstStr.str_idx")?;
                if (str_idx as usize) >= num_strs {
                    return Err(BytecodeError::Malformed(format!(
                        "ConstStr.str_idx {str_idx} out of bounds (len={num_strs})"
                    )));
                }
                Ok(Instr::ConstStr { dst, str_idx })
            }
            3 => Ok(Instr::Move {
                dst: self.read_reg(num_regs, "Move.dst")?,
                src: self.read_reg(num_regs, "Move.src")?,
            }),
            4 => {
                let op = match self.read_u8("PrimOp.op")? {
                    0 => PrimOp::Add,
                    1 => PrimOp::Sub,
                    2 => PrimOp::Mul,
                    3 => PrimOp::BitAnd,
                    4 => PrimOp::Eq,
                    5 => PrimOp::Lt,
                    6 => PrimOp::StrEq,
                    7 => PrimOp::StrConcat,
                    8 => PrimOp::I64ToStr,
                    9 => PrimOp::Not,
                    10 => PrimOp::And,
                    11 => PrimOp::Or,
                    t => {
                        return Err(BytecodeError::Malformed(format!(
                            "unknown PrimOp tag {t}"
                        )));
                    }
                };
                Ok(Instr::PrimOp {
                    op,
                    dst: self.read_reg(num_regs, "PrimOp.dst")?,
                    lhs: self.read_reg(num_regs, "PrimOp.lhs")?,
                    rhs: self.read_reg(num_regs, "PrimOp.rhs")?,
                })
            }
            5 => Ok(Instr::StdoutWrite {
                cap_dst: self.read_reg(num_regs, "StdoutWrite.cap_dst")?,
                cap_src: self.read_reg(num_regs, "StdoutWrite.cap_src")?,
                msg: self.read_reg(num_regs, "StdoutWrite.msg")?,
            }),
            6 => Ok(Instr::KvGet {
                cap_dst: self.read_reg(num_regs, "KvGet.cap_dst")?,
                val_dst: self.read_reg(num_regs, "KvGet.val_dst")?,
                cap_src: self.read_reg(num_regs, "KvGet.cap_src")?,
                key: self.read_reg(num_regs, "KvGet.key")?,
            }),
            7 => Ok(Instr::KvPut {
                cap_dst: self.read_reg(num_regs, "KvPut.cap_dst")?,
                cap_src: self.read_reg(num_regs, "KvPut.cap_src")?,
                key: self.read_reg(num_regs, "KvPut.key")?,
                val: self.read_reg(num_regs, "KvPut.val")?,
            }),
            8 => {
                let target_idx = self.read_u16("Call.target_idx")?;
                if (target_idx as usize) >= num_calls {
                    return Err(BytecodeError::Malformed(format!(
                        "Call.target_idx {target_idx} out of bounds (len={num_calls})"
                    )));
                }
                let args = self.read_reg_list(num_regs, "Call.args")?;
                let dsts = self.read_reg_list(num_regs, "Call.dsts")?;
                Ok(Instr::Call {
                    target_idx,
                    args,
                    dsts,
                })
            }
            9 => Ok(Instr::JumpIfFalse {
                cond: self.read_reg(num_regs, "JumpIfFalse.cond")?,
                target_pc: self.read_u32("JumpIfFalse.target_pc")?,
            }),
            10 => Ok(Instr::JumpIfTrue {
                cond: self.read_reg(num_regs, "JumpIfTrue.cond")?,
                target_pc: self.read_u32("JumpIfTrue.target_pc")?,
            }),
            11 => Ok(Instr::Jump {
                target_pc: self.read_u32("Jump.target_pc")?,
            }),
            12 => Ok(Instr::Return {
                srcs: self.read_reg_list(num_regs, "Return.srcs")?,
            }),
            13 => Ok(Instr::I64ToStr {
                dst: self.read_reg(num_regs, "I64ToStr.dst")?,
                src: self.read_reg(num_regs, "I64ToStr.src")?,
            }),
            14 => Ok(Instr::SecretGet {
                cap_dst: self.read_reg(num_regs, "SecretGet.cap_dst")?,
                val_dst: self.read_reg(num_regs, "SecretGet.val_dst")?,
                cap_src: self.read_reg(num_regs, "SecretGet.cap_src")?,
                key: self.read_reg(num_regs, "SecretGet.key")?,
            }),
            15 => Ok(Instr::ClockNowMs {
                cap_dst: self.read_reg(num_regs, "ClockNowMs.cap_dst")?,
                ts_dst: self.read_reg(num_regs, "ClockNowMs.ts_dst")?,
                cap_src: self.read_reg(num_regs, "ClockNowMs.cap_src")?,
            }),
            16 => Ok(Instr::HttpRespond {
                cap_dst: self.read_reg(num_regs, "HttpRespond.cap_dst")?,
                cap_src: self.read_reg(num_regs, "HttpRespond.cap_src")?,
                status: self.read_reg(num_regs, "HttpRespond.status")?,
                body: self.read_reg(num_regs, "HttpRespond.body")?,
            }),
            17 => Ok(Instr::Not {
                dst: self.read_reg(num_regs, "Not.dst")?,
                src: self.read_reg(num_regs, "Not.src")?,
            }),
            op => Err(BytecodeError::Malformed(format!("unknown opcode {op}"))),
        }
    }
}

impl BytecodeImage {
    /// Returns the exact byte offset in `to_exec_bytes()` for each instruction in `code`.
    pub fn instr_byte_offsets(&self) -> Vec<u32> {
        encode_image(self, false).1
    }

    pub fn to_exec_bytes(&self) -> Vec<u8> {
        encode_image(self, false).0
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        encode_image(self, true).0
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BytecodeError> {
        if bytes.len() < 4 {
            if !bytes.is_empty() && !BIRC_MAGIC.starts_with(bytes) {
                return Err(BytecodeError::InvalidMagic);
            }
            return Err(BytecodeError::Malformed("truncated BIRC header".into()));
        }
        if &bytes[..4] != BIRC_MAGIC {
            return Err(BytecodeError::InvalidMagic);
        }

        let mut r = Reader::new(&bytes[4..]);
        let version = r.read_u8("version")?;
        if version != BIRC_VERSION {
            return Err(BytecodeError::UnsupportedVersion(version));
        }

        let flags = r.read_u8("flags")?;
        if flags & !FLAG_SOURCE_MAP != 0 {
            return Err(BytecodeError::Malformed(format!(
                "unsupported BIRC flags 0x{flags:02x}"
            )));
        }

        let core_hash = r.read_hash("core_hash")?;
        let declared_effects = EffectMask(r.read_u64("declared_effects")?);
        let num_regs = r.read_u16("num_regs")?;
        let arg_types = r.read_type_list("arg_types")?;
        let result_types = r.read_type_list("result_types")?;

        if arg_types.len() > num_regs as usize {
            return Err(BytecodeError::Malformed(format!(
                "arg_types len ({}) exceeds num_regs ({num_regs})",
                arg_types.len()
            )));
        }

        let str_count = r.read_u16("const_strs len")? as usize;
        let mut const_strs = Vec::with_capacity(str_count);
        for _ in 0..str_count {
            let slen = r.read_u32("const_str len")? as usize;
            let raw = r.read_exact(slen, "const_str bytes")?;
            let s = std::str::from_utf8(raw)
                .map_err(|e| BytecodeError::Malformed(format!("invalid UTF-8 string: {e}")))?;
            const_strs.push(s.to_owned());
        }

        let call_count = r.read_u16("call_targets len")? as usize;
        let mut call_targets = Vec::with_capacity(call_count);
        for _ in 0..call_count {
            let target = r.read_hash("CallSiteMeta.target")?;
            let ct_args = r.read_type_list("CallSiteMeta.arg_types")?;
            let ct_results = r.read_type_list("CallSiteMeta.result_types")?;
            let effects = EffectMask(r.read_u64("CallSiteMeta.effects")?);
            call_targets.push(CallSiteMeta {
                target,
                arg_types: ct_args,
                result_types: ct_results,
                effects,
            });
        }

        let code_count = r.read_u32("code len")? as usize;
        let mut code = Vec::with_capacity(code_count);
        for _ in 0..code_count {
            code.push(r.read_instr(num_regs, const_strs.len(), call_targets.len())?);
        }

        for (pc, instr) in code.iter().enumerate() {
            let target = match instr {
                Instr::JumpIfFalse { target_pc, .. }
                | Instr::JumpIfTrue { target_pc, .. }
                | Instr::Jump { target_pc } => Some(*target_pc),
                _ => None,
            };
            if let Some(t) = target {
                if (t as usize) >= code.len() {
                    return Err(BytecodeError::Malformed(format!(
                        "jump at pc {pc} targets out-of-bounds pc {t} (code len={})",
                        code.len()
                    )));
                }
            }
        }

        let source_map = if flags & FLAG_SOURCE_MAP != 0 {
            let sm_count = r.read_u32("source_map len")? as usize;
            let mut entries = Vec::with_capacity(sm_count);
            for _ in 0..sm_count {
                let pc = r.read_u32("SourceMapEntry.pc")?;
                if !code.is_empty() && (pc as usize) >= code.len() {
                    return Err(BytecodeError::Malformed(format!(
                        "SourceMapEntry.pc {pc} out of bounds (code len={})",
                        code.len()
                    )));
                }
                let byte_offset = r.read_u32("SourceMapEntry.byte_offset")?;
                let subgraph_hash = r.read_hash("SourceMapEntry.subgraph_hash")?;
                let region = RegionId(r.read_u32("SourceMapEntry.region")?);
                let node = match r.read_u8("SourceMapEntry.node tag")? {
                    0 => None,
                    1 => Some(NodeId(r.read_u32("SourceMapEntry.node")?)),
                    t => {
                        return Err(BytecodeError::Malformed(format!(
                            "invalid SourceMapEntry.node tag {t}"
                        )));
                    }
                };
                entries.push(SourceMapEntry {
                    pc,
                    byte_offset,
                    subgraph_hash,
                    region,
                    node,
                });
            }
            entries
        } else {
            Vec::new()
        };

        if r.pos != r.bytes.len() {
            return Err(BytecodeError::Malformed(format!(
                "trailing {} byte(s) after BIRC image",
                r.bytes.len() - r.pos
            )));
        }

        Ok(Self {
            core_hash,
            declared_effects,
            arg_types,
            result_types,
            num_regs,
            const_strs,
            call_targets,
            code,
            source_map,
        })
    }
}

fn value_ty(val: &Value) -> Type {
    match val {
        Value::I64(_) => Type::I64,
        Value::Bool(_) => Type::Bool,
        Value::Str(_) => Type::Str,
        Value::Cap { resource, .. } => Type::Cap(*resource),
    }
}

fn host_arg_ty(arg: &HostArg) -> Type {
    match arg {
        HostArg::I64(_) => Type::I64,
        HostArg::Bool(_) => Type::Bool,
        HostArg::Str(_) => Type::Str,
        HostArg::Cap(r) => Type::Cap(*r),
    }
}

fn prov_at(image: &BytecodeImage, pc: usize) -> Option<CrashProvenance> {
    let pc_u32 = u32::try_from(pc).ok()?;
    let entry = image
        .source_map
        .get(pc)
        .filter(|e| e.pc == pc_u32)
        .or_else(|| image.source_map.iter().find(|e| e.pc == pc_u32))?;
    Some(CrashProvenance {
        pc: entry.pc,
        subgraph_hash: entry.subgraph_hash,
        region: entry.region,
        node: entry.node,
    })
}

fn vm_err(image: &BytecodeImage, pc: usize, message: impl Into<String>) -> VmError {
    VmError::RuntimeError {
        message: message.into(),
        provenance: prov_at(image, pc),
    }
}

fn read_reg(
    regs: &[Option<Value>],
    idx: u16,
    image: &BytecodeImage,
    pc: usize,
) -> Result<Value, VmError> {
    regs.get(idx as usize)
        .and_then(|slot| slot.as_ref())
        .cloned()
        .ok_or_else(|| vm_err(image, pc, format!("read of uninitialized or out-of-bounds r{idx}")))
}

fn read_i64(
    regs: &[Option<Value>],
    idx: u16,
    image: &BytecodeImage,
    pc: usize,
    role: &str,
) -> Result<i64, VmError> {
    match read_reg(regs, idx, image, pc)? {
        Value::I64(v) => Ok(v),
        other => Err(vm_err(image, pc, format!("{role} expected I64, got {other:?}"))),
    }
}

fn read_bool(
    regs: &[Option<Value>],
    idx: u16,
    image: &BytecodeImage,
    pc: usize,
    role: &str,
) -> Result<bool, VmError> {
    match read_reg(regs, idx, image, pc)? {
        Value::Bool(v) => Ok(v),
        other => Err(vm_err(image, pc, format!("{role} expected Bool, got {other:?}"))),
    }
}

fn read_str(
    regs: &[Option<Value>],
    idx: u16,
    image: &BytecodeImage,
    pc: usize,
    role: &str,
) -> Result<String, VmError> {
    match read_reg(regs, idx, image, pc)? {
        Value::Str(s) => Ok(s),
        other => Err(vm_err(image, pc, format!("{role} expected Str, got {other:?}"))),
    }
}

fn read_cap(
    regs: &[Option<Value>],
    idx: u16,
    expected: ResourceId,
    image: &BytecodeImage,
    pc: usize,
    role: &str,
) -> Result<u64, VmError> {
    match read_reg(regs, idx, image, pc)? {
        Value::Cap { resource, token_id } if resource == expected => Ok(token_id),
        other => Err(vm_err(
            image,
            pc,
            format!("{role} expected Cap<{expected:?}>, got {other:?}"),
        )),
    }
}

fn write_reg(
    regs: &mut [Option<Value>],
    idx: u16,
    val: Value,
    image: &BytecodeImage,
    pc: usize,
) -> Result<(), VmError> {
    let slot = regs
        .get_mut(idx as usize)
        .ok_or_else(|| vm_err(image, pc, format!("write to out-of-bounds r{idx}")))?;
    *slot = Some(val);
    Ok(())
}

fn vm_run_frame(
    image: &BytecodeImage,
    args: &[Value],
    host: &mut dyn HostEnv,
    resolver: &dyn SubgraphResolver,
    fuel: &mut u64,
) -> Result<Vec<Value>, VmError> {
    let mut regs: Vec<Option<Value>> = vec![None; image.num_regs as usize];
    if args.len() > regs.len() {
        return Err(vm_err(
            image,
            0,
            format!(
                "frame received {} arg(s) but num_regs={}",
                args.len(),
                regs.len()
            ),
        ));
    }
    for (i, val) in args.iter().enumerate() {
        regs[i] = Some(val.clone());
    }

    let mut pc: usize = 0;
    loop {
        let Some(instr) = image.code.get(pc) else {
            return Err(vm_err(image, pc, format!("pc {pc} fell off end of bytecode")));
        };

        match instr {
            Instr::ConstI64 { dst, val } => {
                write_reg(&mut regs, *dst, Value::I64(*val), image, pc)?;
                pc += 1;
            }
            Instr::ConstBool { dst, val } => {
                write_reg(&mut regs, *dst, Value::Bool(*val), image, pc)?;
                pc += 1;
            }
            Instr::ConstStr { dst, str_idx } => {
                let s = image
                    .const_strs
                    .get(*str_idx as usize)
                    .ok_or_else(|| {
                        vm_err(image, pc, format!("const_strs[{str_idx}] out of bounds"))
                    })?
                    .clone();
                write_reg(&mut regs, *dst, Value::Str(s), image, pc)?;
                pc += 1;
            }
            Instr::Move { dst, src } => {
                let val = read_reg(&regs, *src, image, pc)?;
                write_reg(&mut regs, *dst, val, image, pc)?;
                pc += 1;
            }
            Instr::PrimOp { op, dst, lhs, rhs } => {
                let out = match op {
                    PrimOp::Add | PrimOp::Sub | PrimOp::Mul | PrimOp::BitAnd | PrimOp::Eq | PrimOp::Lt => {
                        let a = read_i64(&regs, *lhs, image, pc, "PrimOp lhs")?;
                        let b = read_i64(&regs, *rhs, image, pc, "PrimOp rhs")?;
                        match op {
                            PrimOp::Add => Value::I64(a.wrapping_add(b)),
                            PrimOp::Sub => Value::I64(a.wrapping_sub(b)),
                            PrimOp::Mul => Value::I64(a.wrapping_mul(b)),
                            PrimOp::BitAnd => Value::I64(a & b),
                            PrimOp::Eq => Value::Bool(a == b),
                            PrimOp::Lt => Value::Bool(a < b),
                            _ => unreachable!(),
                        }
                    }
                    PrimOp::StrEq => {
                        let a = read_str(&regs, *lhs, image, pc, "StrEq lhs")?;
                        let b = read_str(&regs, *rhs, image, pc, "StrEq rhs")?;
                        Value::Bool(a == b)
                    }
                    PrimOp::StrConcat => {
                        let a = read_str(&regs, *lhs, image, pc, "StrConcat lhs")?;
                        let b = read_str(&regs, *rhs, image, pc, "StrConcat rhs")?;
                        Value::Str(format!("{a}{b}"))
                    }
                    PrimOp::I64ToStr => {
                        let a = read_i64(&regs, *lhs, image, pc, "I64ToStr src")?;
                        Value::Str(a.to_string())
                    }
                    PrimOp::Not => {
                        let a = read_bool(&regs, *lhs, image, pc, "Not src")?;
                        Value::Bool(!a)
                    }
                    PrimOp::And | PrimOp::Or => {
                        let a = read_bool(&regs, *lhs, image, pc, "BoolOp lhs")?;
                        let b = read_bool(&regs, *rhs, image, pc, "BoolOp rhs")?;
                        Value::Bool(if *op == PrimOp::And { a && b } else { a || b })
                    }
                };
                write_reg(&mut regs, *dst, out, image, pc)?;
                pc += 1;
            }
            Instr::Not { dst, src } => {
                let a = read_bool(&regs, *src, image, pc, "Not src")?;
                write_reg(&mut regs, *dst, Value::Bool(!a), image, pc)?;
                pc += 1;
            }
            Instr::I64ToStr { dst, src } => {
                let a = read_i64(&regs, *src, image, pc, "I64ToStr src")?;
                write_reg(&mut regs, *dst, Value::Str(a.to_string()), image, pc)?;
                pc += 1;
            }
            Instr::SecretGet {
                cap_dst,
                val_dst,
                cap_src,
                key,
            } => {
                let token_id =
                    read_cap(&regs, *cap_src, ResourceId::Secret, image, pc, "SecretGet")?;
                let k = read_str(&regs, *key, image, pc, "SecretGet key")?;
                let v = host.secret_get(&k);
                write_reg(
                    &mut regs,
                    *cap_dst,
                    Value::Cap {
                        resource: ResourceId::Secret,
                        token_id,
                    },
                    image,
                    pc,
                )?;
                write_reg(&mut regs, *val_dst, Value::Str(v), image, pc)?;
                pc += 1;
            }
            Instr::ClockNowMs {
                cap_dst,
                ts_dst,
                cap_src,
            } => {
                let token_id =
                    read_cap(&regs, *cap_src, ResourceId::Clock, image, pc, "ClockNowMs")?;
                let ms = host.clock_now_ms();
                write_reg(
                    &mut regs,
                    *cap_dst,
                    Value::Cap {
                        resource: ResourceId::Clock,
                        token_id,
                    },
                    image,
                    pc,
                )?;
                write_reg(&mut regs, *ts_dst, Value::I64(ms), image, pc)?;
                pc += 1;
            }
            Instr::HttpRespond {
                cap_dst,
                cap_src,
                status,
                body,
            } => {
                let token_id =
                    read_cap(&regs, *cap_src, ResourceId::Http, image, pc, "HttpRespond")?;
                let st = read_i64(&regs, *status, image, pc, "HttpRespond status")?;
                let b = read_str(&regs, *body, image, pc, "HttpRespond body")?;
                host.http_respond(st, &b);
                write_reg(
                    &mut regs,
                    *cap_dst,
                    Value::Cap {
                        resource: ResourceId::Http,
                        token_id,
                    },
                    image,
                    pc,
                )?;
                pc += 1;
            }
            Instr::StdoutWrite {
                cap_dst,
                cap_src,
                msg,
            } => {
                let token_id =
                    read_cap(&regs, *cap_src, ResourceId::Stdout, image, pc, "StdoutWrite")?;
                let s = read_str(&regs, *msg, image, pc, "StdoutWrite msg")?;
                host.stdout_write(&s);
                write_reg(
                    &mut regs,
                    *cap_dst,
                    Value::Cap {
                        resource: ResourceId::Stdout,
                        token_id,
                    },
                    image,
                    pc,
                )?;
                pc += 1;
            }
            Instr::KvGet {
                cap_dst,
                val_dst,
                cap_src,
                key,
            } => {
                let token_id = read_cap(&regs, *cap_src, ResourceId::Kv, image, pc, "KvGet")?;
                let k = read_str(&regs, *key, image, pc, "KvGet key")?;
                let v = host.kv_get(&k);
                write_reg(
                    &mut regs,
                    *cap_dst,
                    Value::Cap {
                        resource: ResourceId::Kv,
                        token_id,
                    },
                    image,
                    pc,
                )?;
                write_reg(&mut regs, *val_dst, Value::I64(v), image, pc)?;
                pc += 1;
            }
            Instr::KvPut {
                cap_dst,
                cap_src,
                key,
                val,
            } => {
                let token_id = read_cap(&regs, *cap_src, ResourceId::Kv, image, pc, "KvPut")?;
                let k = read_str(&regs, *key, image, pc, "KvPut key")?;
                let v = read_i64(&regs, *val, image, pc, "KvPut val")?;
                host.kv_put(&k, v);
                write_reg(
                    &mut regs,
                    *cap_dst,
                    Value::Cap {
                        resource: ResourceId::Kv,
                        token_id,
                    },
                    image,
                    pc,
                )?;
                pc += 1;
            }
            Instr::Call {
                target_idx,
                args: arg_regs,
                dsts,
            } => {
                if *fuel == 0 {
                    return Err(VmError::OutOfFuel(prov_at(image, pc)));
                }
                *fuel -= 1;

                let meta = image.call_targets.get(*target_idx as usize).ok_or_else(|| {
                    vm_err(image, pc, format!("call_targets[{target_idx}] out of bounds"))
                })?;

                if arg_regs.len() != meta.arg_types.len() {
                    return Err(vm_err(
                        image,
                        pc,
                        format!(
                            "Call arg count mismatch: expected {}, got {}",
                            meta.arg_types.len(),
                            arg_regs.len()
                        ),
                    ));
                }
                if dsts.len() != meta.result_types.len() {
                    return Err(vm_err(
                        image,
                        pc,
                        format!(
                            "Call result count mismatch: expected {}, got {}",
                            meta.result_types.len(),
                            dsts.len()
                        ),
                    ));
                }

                let mut call_args = Vec::with_capacity(arg_regs.len());
                for (i, (&r, &expected_ty)) in
                    arg_regs.iter().zip(meta.arg_types.iter()).enumerate()
                {
                    let val = read_reg(&regs, r, image, pc)?;
                    if value_ty(&val) != expected_ty {
                        return Err(vm_err(
                            image,
                            pc,
                            format!(
                                "Call arg {i}: expected {expected_ty:?}, got {:?}",
                                value_ty(&val)
                            ),
                        ));
                    }
                    call_args.push(val);
                }

                let callee = resolver.resolve(meta.target).map_err(|e| match e {
                    InterpError::OutOfFuel => VmError::OutOfFuel(prov_at(image, pc)),
                    other => vm_err(image, pc, other.to_string()),
                })?;

                if callee.hash != meta.target.0 {
                    return Err(vm_err(
                        image,
                        pc,
                        format!(
                            "Call hash mismatch: expected #{}, got #{}",
                            meta.target.to_hex(),
                            callee.hash_hex()
                        ),
                    ));
                }
                if callee.program.declared_effects != meta.effects {
                    return Err(vm_err(
                        image,
                        pc,
                        format!(
                            "Call effects mismatch: expected {:?}, got {:?}",
                            meta.effects, callee.program.declared_effects
                        ),
                    ));
                }
                let callee_body = callee
                    .program
                    .regions
                    .get(&callee.program.body)
                    .ok_or_else(|| {
                        vm_err(
                            image,
                            pc,
                            format!("callee missing root region {:?}", callee.program.body),
                        )
                    })?;
                if callee_body.args != meta.arg_types {
                    return Err(vm_err(
                        image,
                        pc,
                        format!(
                            "Call arg types mismatch: expected {:?}, got {:?}",
                            meta.arg_types, callee_body.args
                        ),
                    ));
                }
                if callee_body.results != meta.result_types {
                    return Err(vm_err(
                        image,
                        pc,
                        format!(
                            "Call result types mismatch: expected {:?}, got {:?}",
                            meta.result_types, callee_body.results
                        ),
                    ));
                }

                let callee_image = compile_to_bytecode(&callee);
                let call_outs =
                    vm_run_frame(&callee_image, &call_args, host, resolver, fuel).map_err(
                        |err| match err {
                            VmError::OutOfFuel(None) => VmError::OutOfFuel(prov_at(image, pc)),
                            VmError::RuntimeError {
                                message,
                                provenance: None,
                            } => VmError::RuntimeError {
                                message,
                                provenance: prov_at(image, pc),
                            },
                            other => other,
                        },
                    )?;

                if call_outs.len() != dsts.len() {
                    return Err(vm_err(
                        image,
                        pc,
                        format!(
                            "Call returned {} output(s), expected {}",
                            call_outs.len(),
                            dsts.len()
                        ),
                    ));
                }
                for (&dst, val) in dsts.iter().zip(call_outs.into_iter()) {
                    write_reg(&mut regs, dst, val, image, pc)?;
                }
                pc += 1;
            }
            Instr::JumpIfFalse { cond, target_pc } => {
                let b = read_bool(&regs, *cond, image, pc, "JumpIfFalse cond")?;
                if !b {
                    pc = *target_pc as usize;
                } else {
                    pc += 1;
                }
            }
            Instr::JumpIfTrue { cond, target_pc } => {
                if (*target_pc as usize) <= pc {
                    if *fuel == 0 {
                        return Err(VmError::OutOfFuel(prov_at(image, pc)));
                    }
                    *fuel -= 1;
                }
                let b = read_bool(&regs, *cond, image, pc, "JumpIfTrue cond")?;
                if b {
                    pc = *target_pc as usize;
                } else {
                    pc += 1;
                }
            }
            Instr::Jump { target_pc } => {
                pc = *target_pc as usize;
            }
            Instr::Return { srcs } => {
                let mut results = Vec::with_capacity(srcs.len());
                for &src in srcs {
                    results.push(read_reg(&regs, src, image, pc)?);
                }
                return Ok(results);
            }
        }
    }
}

pub fn vm_exec(
    image: &BytecodeImage,
    args: Vec<HostArg>,
    host: &mut dyn HostEnv,
    resolver: &dyn SubgraphResolver,
    mut fuel: u64,
) -> Result<Vec<HostResult>, VmError> {
    if args.len() != image.arg_types.len() {
        return Err(VmError::ArgMismatch(format!(
            "expected {} argument(s), got {}",
            image.arg_types.len(),
            args.len()
        )));
    }

    let mut next_token_id: u64 = 1;
    let mut expected_tokens: BTreeMap<(ResourceId, u64), usize> = BTreeMap::new();
    let mut init_values = Vec::with_capacity(args.len());

    for (idx, (arg, &expected_ty)) in args.into_iter().zip(image.arg_types.iter()).enumerate() {
        let actual_ty = host_arg_ty(&arg);
        if actual_ty != expected_ty {
            return Err(VmError::ArgMismatch(format!(
                "argument {idx}: expected {expected_ty:?}, got {actual_ty:?}"
            )));
        }
        let val = match arg {
            HostArg::I64(v) => Value::I64(v),
            HostArg::Bool(v) => Value::Bool(v),
            HostArg::Str(s) => Value::Str(s),
            HostArg::Cap(resource) => {
                let token_id = next_token_id;
                next_token_id += 1;
                *expected_tokens.entry((resource, token_id)).or_insert(0) += 1;
                Value::Cap { resource, token_id }
            }
        };
        init_values.push(val);
    }

    let results = vm_run_frame(image, &init_values, host, resolver, &mut fuel)?;

    if results.len() != image.result_types.len() {
        return Err(VmError::RuntimeError {
            message: format!(
                "root returned {} value(s), expected {}",
                results.len(),
                image.result_types.len()
            ),
            provenance: None,
        });
    }

    let mut actual_tokens: BTreeMap<(ResourceId, u64), usize> = BTreeMap::new();
    for val in &results {
        if let Value::Cap { resource, token_id } = val {
            *actual_tokens.entry((*resource, *token_id)).or_insert(0) += 1;
        }
    }
    if actual_tokens != expected_tokens {
        return Err(VmError::TokenMismatch(format!(
            "expected capability tokens {expected_tokens:?}, got {actual_tokens:?}"
        )));
    }

    let mut host_results = Vec::with_capacity(results.len());
    for (idx, (val, &expected_ty)) in results.into_iter().zip(image.result_types.iter()).enumerate()
    {
        let actual_ty = value_ty(&val);
        if actual_ty != expected_ty {
            return Err(VmError::RuntimeError {
                message: format!("result {idx}: expected {expected_ty:?}, got {actual_ty:?}"),
                provenance: None,
            });
        }
        host_results.push(match val {
            Value::I64(v) => HostResult::I64(v),
            Value::Bool(v) => HostResult::Bool(v),
            Value::Str(s) => HostResult::Str(s),
            Value::Cap { resource, .. } => HostResult::Cap(resource),
        });
    }

    Ok(host_results)
}

fn summarize_node(node: &Node) -> String {
    match &node.kind {
        NodeKind::Const(lit) => format!("Const({lit:?})"),
        NodeKind::PrimOp(op) => format!("PrimOp({op:?})"),
        NodeKind::BedrockCall(id) => format!("BedrockCall({id:?})"),
        NodeKind::Call { target, .. } => format!("Call(#{})", &target.to_hex()[..12]),
        NodeKind::Gamma { branches, .. } => {
            format!("Gamma({:?}, {:?})", branches[0], branches[1])
        }
        NodeKind::Theta { body, .. } => format!("Theta({body:?})"),
        NodeKind::Hole(ty) => format!("Hole({ty:?})"),
    }
}

pub fn format_provenance(prov: &CrashProvenance, prog: &Program) -> String {
    let hash_hex = prov.subgraph_hash.to_hex();
    match prov.node {
        Some(nid) => match prog.nodes.get(&nid) {
            Some(node) => format!(
                "pc={} subgraph=#{} region={:?} node={:?} ({})",
                prov.pc,
                hash_hex,
                prov.region,
                nid,
                summarize_node(node)
            ),
            None => format!(
                "pc={} subgraph=#{} region={:?} node={:?} (<missing node>)",
                prov.pc, hash_hex, prov.region, nid
            ),
        },
        None => format!(
            "pc={} subgraph=#{} region={:?} node=None (region exit)",
            prov.pc, hash_hex, prov.region
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edit::Editor;
    use crate::hash::canonicalize_and_hash;
    use crate::hello_loop_trace;
    use crate::interp::{EmptyResolver, RecordingHost};
    use crate::ir::Region;

    struct MapResolver(HashMap<SubgraphHash, CommittedProgram>);

    impl SubgraphResolver for MapResolver {
        fn resolve(&self, hash: SubgraphHash) -> Result<CommittedProgram, InterpError> {
            self.0.get(&hash).cloned().ok_or_else(|| {
                InterpError::RuntimeError(format!("unresolved subgraph call #{}", hash.to_hex()))
            })
        }
    }

    #[test]
    fn hello_loop_compiles_executes_and_roundtrips() {
        let trace = hello_loop_trace();
        let (_editor, committed) = Editor::replay_trace(&trace).expect("hello_loop replays");
        let image = compile_to_bytecode(&committed);

        let exec_bytes = image.to_exec_bytes();
        let full_bytes = image.to_bytes();
        eprintln!(
            "hello_loop to_exec_bytes().len() = {}, to_bytes().len() = {}",
            exec_bytes.len(),
            full_bytes.len()
        );
        assert!(
            exec_bytes.len() < 512,
            "expected hello_loop exec bytes < 512, got {}",
            exec_bytes.len()
        );
        assert_eq!(exec_bytes[4], 1);
        assert_eq!(exec_bytes[5], 0);
        assert_eq!(full_bytes[4], 1);
        assert_eq!(full_bytes[5], 1);

        // Verify source_map byte offsets match exact instruction positions in to_exec_bytes()
        assert_eq!(image.source_map.len(), image.code.len());
        let offsets = image.instr_byte_offsets();
        for (i, entry) in image.source_map.iter().enumerate() {
            assert_eq!(entry.pc, i as u32);
            assert_eq!(entry.byte_offset, offsets[i]);
            assert!((entry.byte_offset as usize) < exec_bytes.len());
        }

        // Round-trip full bytes (with source map)
        let decoded_full = BytecodeImage::from_bytes(&full_bytes).expect("decode full bytes");
        assert_eq!(decoded_full, image);

        // Round-trip exec bytes (without source map)
        let decoded_exec = BytecodeImage::from_bytes(&exec_bytes).expect("decode exec bytes");
        assert!(decoded_exec.source_map.is_empty());
        assert_eq!(decoded_exec.code, image.code);
        assert_eq!(decoded_exec.const_strs, image.const_strs);

        // Error checks on malformed inputs
        assert_eq!(
            BytecodeImage::from_bytes(b"NOPE"),
            Err(BytecodeError::InvalidMagic)
        );
        let mut bad_ver = exec_bytes.clone();
        bad_ver[4] = 99;
        assert_eq!(
            BytecodeImage::from_bytes(&bad_ver),
            Err(BytecodeError::UnsupportedVersion(99))
        );
        let mut bad_flags = exec_bytes.clone();
        bad_flags[5] = 2;
        assert!(matches!(
            BytecodeImage::from_bytes(&bad_flags),
            Err(BytecodeError::Malformed(_))
        ));
        assert!(matches!(
            BytecodeImage::from_bytes(&exec_bytes[..10]),
            Err(BytecodeError::Malformed(_))
        ));

        for img in [&image, &decoded_full, &decoded_exec] {
            for (n, expected) in [
                (0i64, Vec::<&str>::new()),
                (-2, Vec::new()),
                (3, vec!["hello", "world", "hello"]),
            ] {
                let mut host = RecordingHost::default();
                let res = vm_exec(
                    img,
                    vec![HostArg::I64(n), HostArg::Cap(ResourceId::Stdout)],
                    &mut host,
                    &EmptyResolver,
                    100,
                )
                .expect("hello_loop executes");
                assert_eq!(res, vec![HostResult::Cap(ResourceId::Stdout)]);
                assert_eq!(
                    host.lines,
                    expected.iter().map(|s| (*s).to_string()).collect::<Vec<_>>()
                );
            }
        }
    }

    #[test]
    fn theta_parallel_swap_does_not_clobber() {
        // Theta loop with state (a, b, rem) -> each iteration swaps (b, a) and decrements rem until rem == 0.
        // Inputs: (10, 20, 3) -> 3 iterations -> odd swaps -> (20, 10, 0).
        let r0 = RegionId(0);
        let r_body = RegionId(1);
        let theta_id = NodeId(0);
        let k_one = NodeId(1);
        let k_zero = NodeId(2);
        let sub_rem = NodeId(3);
        let lt_cont = NodeId(4);

        let mut nodes = BTreeMap::new();
        nodes.insert(
            theta_id,
            Node {
                id: theta_id,
                region: r0,
                kind: NodeKind::Theta {
                    body: r_body,
                    loop_types: vec![Type::I64, Type::I64, Type::I64],
                },
                inputs: vec![
                    SrcPort::RegionArg(r0, 0),
                    SrcPort::RegionArg(r0, 1),
                    SrcPort::RegionArg(r0, 2),
                ],
            },
        );
        nodes.insert(
            k_one,
            Node {
                id: k_one,
                region: r_body,
                kind: NodeKind::Const(Lit::I64(1)),
                inputs: vec![],
            },
        );
        nodes.insert(
            k_zero,
            Node {
                id: k_zero,
                region: r_body,
                kind: NodeKind::Const(Lit::I64(0)),
                inputs: vec![],
            },
        );
        nodes.insert(
            sub_rem,
            Node {
                id: sub_rem,
                region: r_body,
                kind: NodeKind::PrimOp(PrimOp::Sub),
                inputs: vec![SrcPort::RegionArg(r_body, 2), SrcPort::NodeOut(k_one, 0)],
            },
        );
        nodes.insert(
            lt_cont,
            Node {
                id: lt_cont,
                region: r_body,
                kind: NodeKind::PrimOp(PrimOp::Lt),
                inputs: vec![SrcPort::NodeOut(k_zero, 0), SrcPort::NodeOut(sub_rem, 0)],
            },
        );

        let mut regions = BTreeMap::new();
        regions.insert(
            r0,
            Region {
                id: r0,
                parent: None,
                args: vec![Type::I64, Type::I64, Type::I64],
                results: vec![Type::I64, Type::I64],
                nodes: vec![theta_id],
                result_srcs: vec![SrcPort::NodeOut(theta_id, 0), SrcPort::NodeOut(theta_id, 1)],
            },
        );
        regions.insert(
            r_body,
            Region {
                id: r_body,
                parent: Some(theta_id),
                args: vec![Type::I64, Type::I64, Type::I64],
                results: vec![Type::Bool, Type::I64, Type::I64, Type::I64],
                // Deliberately reversed order to exercise Kahn's topo sort as well.
                nodes: vec![lt_cont, sub_rem, k_zero, k_one],
                result_srcs: vec![
                    SrcPort::NodeOut(lt_cont, 0),
                    SrcPort::RegionArg(r_body, 1), // b -> a
                    SrcPort::RegionArg(r_body, 0), // a -> b
                    SrcPort::NodeOut(sub_rem, 0),  // rem - 1
                ],
            },
        );

        let committed = canonicalize_and_hash(&Program {
            declared_effects: EffectMask::PURE,
            body: r0,
            regions,
            nodes,
            next_region_id: 2,
            next_node_id: 5,
        })
        .expect("canonicalizes");

        let image = compile_to_bytecode(&committed);
        let mut host = RecordingHost::default();
        let res = vm_exec(
            &image,
            vec![HostArg::I64(10), HostArg::I64(20), HostArg::I64(3)],
            &mut host,
            &EmptyResolver,
            100,
        )
        .expect("executes swap loop");
        assert_eq!(res, vec![HostResult::I64(20), HostResult::I64(10)]);

        let res_even = vm_exec(
            &image,
            vec![HostArg::I64(10), HostArg::I64(20), HostArg::I64(4)],
            &mut host,
            &EmptyResolver,
            100,
        )
        .expect("executes even swap loop");
        assert_eq!(res_even, vec![HostResult::I64(10), HostResult::I64(20)]);
    }

    #[test]
    fn out_of_fuel_provenance_points_to_infinite_theta() {
        let r0 = RegionId(0);
        let r_body = RegionId(1);
        let theta_id = NodeId(0);
        let c_true = NodeId(1);

        let mut nodes = BTreeMap::new();
        nodes.insert(
            theta_id,
            Node {
                id: theta_id,
                region: r0,
                kind: NodeKind::Theta {
                    body: r_body,
                    loop_types: vec![Type::I64],
                },
                inputs: vec![SrcPort::RegionArg(r0, 0)],
            },
        );
        nodes.insert(
            c_true,
            Node {
                id: c_true,
                region: r_body,
                kind: NodeKind::Const(Lit::Bool(true)),
                inputs: vec![],
            },
        );

        let mut regions = BTreeMap::new();
        regions.insert(
            r0,
            Region {
                id: r0,
                parent: None,
                args: vec![Type::I64],
                results: vec![Type::I64],
                nodes: vec![theta_id],
                result_srcs: vec![SrcPort::NodeOut(theta_id, 0)],
            },
        );
        regions.insert(
            r_body,
            Region {
                id: r_body,
                parent: Some(theta_id),
                args: vec![Type::I64],
                results: vec![Type::Bool, Type::I64],
                nodes: vec![c_true],
                result_srcs: vec![SrcPort::NodeOut(c_true, 0), SrcPort::RegionArg(r_body, 0)],
            },
        );

        let committed = canonicalize_and_hash(&Program {
            declared_effects: EffectMask::PURE,
            body: r0,
            regions,
            nodes,
            next_region_id: 2,
            next_node_id: 2,
        })
        .expect("canonicalizes");

        let image = compile_to_bytecode(&committed);
        let mut host = RecordingHost::default();
        let err = vm_exec(
            &image,
            vec![HostArg::I64(42)],
            &mut host,
            &EmptyResolver,
            5,
        )
        .expect_err("infinite loop must run out of fuel");

        let prov = match err {
            VmError::OutOfFuel(Some(p)) => p,
            other => panic!("expected OutOfFuel with provenance, got {other:?}"),
        };

        assert_eq!(prov.subgraph_hash, SubgraphHash(committed.hash));
        assert_eq!(prov.region, committed.program.body);
        let crashed_node_id = prov.node.expect("provenance must reference theta node");
        assert!(matches!(
            committed.program.nodes[&crashed_node_id].kind,
            NodeKind::Theta { .. }
        ));

        let formatted = format_provenance(&prov, &committed.program);
        assert!(formatted.contains("Theta("));
        assert!(formatted.contains(&committed.hash_hex()));
    }

    #[test]
    fn cross_subgraph_call_and_kv_operations() {
        // Callee: puts ("hits", old + 1) and returns (Cap<Kv>, old + 1)
        let r0 = RegionId(0);
        let c_key = NodeId(0);
        let c_one = NodeId(1);
        let n_get = NodeId(2);
        let n_inc = NodeId(3);
        let n_put = NodeId(4);

        let mut callee_nodes = BTreeMap::new();
        callee_nodes.insert(
            c_key,
            Node {
                id: c_key,
                region: r0,
                kind: NodeKind::Const(Lit::Str("hits".into())),
                inputs: vec![],
            },
        );
        callee_nodes.insert(
            c_one,
            Node {
                id: c_one,
                region: r0,
                kind: NodeKind::Const(Lit::I64(1)),
                inputs: vec![],
            },
        );
        callee_nodes.insert(
            n_get,
            Node {
                id: n_get,
                region: r0,
                kind: NodeKind::BedrockCall(BedrockId::KvGet),
                inputs: vec![SrcPort::RegionArg(r0, 0), SrcPort::NodeOut(c_key, 0)],
            },
        );
        callee_nodes.insert(
            n_inc,
            Node {
                id: n_inc,
                region: r0,
                kind: NodeKind::PrimOp(PrimOp::Add),
                inputs: vec![SrcPort::NodeOut(n_get, 1), SrcPort::NodeOut(c_one, 0)],
            },
        );
        callee_nodes.insert(
            n_put,
            Node {
                id: n_put,
                region: r0,
                kind: NodeKind::BedrockCall(BedrockId::KvPut),
                inputs: vec![
                    SrcPort::NodeOut(n_get, 0),
                    SrcPort::NodeOut(c_key, 0),
                    SrcPort::NodeOut(n_inc, 0),
                ],
            },
        );
        let mut callee_regions = BTreeMap::new();
        callee_regions.insert(
            r0,
            Region {
                id: r0,
                parent: None,
                args: vec![Type::Cap(ResourceId::Kv)],
                results: vec![Type::Cap(ResourceId::Kv), Type::I64],
                nodes: vec![c_key, c_one, n_get, n_inc, n_put],
                result_srcs: vec![SrcPort::NodeOut(n_put, 0), SrcPort::NodeOut(n_inc, 0)],
            },
        );
        let callee = canonicalize_and_hash(&Program {
            declared_effects: EffectMask::KV,
            body: r0,
            regions: callee_regions,
            nodes: callee_nodes,
            next_region_id: 1,
            next_node_id: 5,
        })
        .expect("callee canonicalizes");
        let callee_hash = SubgraphHash(callee.hash);

        // Caller calls callee twice (testing call_targets deduplication and linear Cap<Kv> threading)
        let call1 = NodeId(0);
        let call2 = NodeId(1);
        let mut caller_nodes = BTreeMap::new();
        caller_nodes.insert(
            call1,
            Node {
                id: call1,
                region: r0,
                kind: NodeKind::Call {
                    target: callee_hash,
                    arg_types: vec![Type::Cap(ResourceId::Kv)],
                    result_types: vec![Type::Cap(ResourceId::Kv), Type::I64],
                    effects: EffectMask::KV,
                },
                inputs: vec![SrcPort::RegionArg(r0, 0)],
            },
        );
        caller_nodes.insert(
            call2,
            Node {
                id: call2,
                region: r0,
                kind: NodeKind::Call {
                    target: callee_hash,
                    arg_types: vec![Type::Cap(ResourceId::Kv)],
                    result_types: vec![Type::Cap(ResourceId::Kv), Type::I64],
                    effects: EffectMask::KV,
                },
                inputs: vec![SrcPort::NodeOut(call1, 0)],
            },
        );
        let mut caller_regions = BTreeMap::new();
        caller_regions.insert(
            r0,
            Region {
                id: r0,
                parent: None,
                args: vec![Type::Cap(ResourceId::Kv)],
                results: vec![Type::Cap(ResourceId::Kv), Type::I64, Type::I64],
                nodes: vec![call1, call2],
                result_srcs: vec![
                    SrcPort::NodeOut(call2, 0),
                    SrcPort::NodeOut(call1, 1),
                    SrcPort::NodeOut(call2, 1),
                ],
            },
        );
        let caller = canonicalize_and_hash(&Program {
            declared_effects: EffectMask::KV,
            body: r0,
            regions: caller_regions,
            nodes: caller_nodes,
            next_region_id: 1,
            next_node_id: 2,
        })
        .expect("caller canonicalizes");

        let caller_image = compile_to_bytecode(&caller);
        assert_eq!(caller_image.call_targets.len(), 1);

        let mut map = HashMap::new();
        map.insert(callee_hash, callee);
        let resolver = MapResolver(map);

        let mut host = RecordingHost::default();
        host.kv.insert("hits".into(), 10);
        let res = vm_exec(
            &caller_image,
            vec![HostArg::Cap(ResourceId::Kv)],
            &mut host,
            &resolver,
            10,
        )
        .expect("cross-subgraph call executes");
        assert_eq!(
            res,
            vec![
                HostResult::Cap(ResourceId::Kv),
                HostResult::I64(11),
                HostResult::I64(12),
            ]
        );
        assert_eq!(host.kv.get("hits"), Some(&12));

        // Fuel = 1 runs out before the second Call
        let err = vm_exec(
            &caller_image,
            vec![HostArg::Cap(ResourceId::Kv)],
            &mut host,
            &resolver,
            1,
        )
        .expect_err("second call must run out of fuel");
        assert!(matches!(err, VmError::OutOfFuel(Some(_))));

        // Unresolved call returns RuntimeError with provenance
        let err_unres = vm_exec(
            &caller_image,
            vec![HostArg::Cap(ResourceId::Kv)],
            &mut host,
            &EmptyResolver,
            10,
        )
        .expect_err("unresolved call must error");
        assert!(matches!(
            err_unres,
            VmError::RuntimeError {
                provenance: Some(_),
                ..
            }
        ));
    }
}
