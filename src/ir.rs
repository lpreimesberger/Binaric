use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubgraphHash(pub [u8; 32]);

impl SubgraphHash {
    pub fn to_hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }

    pub fn from_hex(s: &str) -> Result<Self, String> {
        let s = s.trim();
        if s.len() != 64 {
            return Err(format!("expected 64 hex chars, got {}", s.len()));
        }
        let mut bytes = [0u8; 32];
        for (i, chunk) in s.as_bytes().chunks_exact(2).enumerate() {
            let hi = (chunk[0] as char)
                .to_digit(16)
                .ok_or_else(|| format!("invalid hex digit at byte {i}"))?;
            let lo = (chunk[1] as char)
                .to_digit(16)
                .ok_or_else(|| format!("invalid hex digit at byte {i}"))?;
            bytes[i] = ((hi << 4) | lo) as u8;
        }
        Ok(Self(bytes))
    }
}

impl Serialize for SubgraphHash {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for SubgraphHash {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RegionId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NodeId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ResourceId {
    Stdout,
    Kv,
    Secret,
    Clock,
    Http,
    Mono,
    Stdin,
    Stderr,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Type {
    I64,
    Bool,
    Str,
    Cap(ResourceId),
    Bytes,
    Sum(Vec<Vec<Type>>),
}

impl Type {
    pub fn is_linear(&self) -> bool {
        match self {
            Type::Cap(_) => true,
            Type::Sum(variants) => variants.iter().any(|fields| fields.iter().any(Type::is_linear)),
            Type::I64 | Type::Bool | Type::Str | Type::Bytes => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
pub struct EffectMask(pub u64);

impl EffectMask {
    pub const PURE: Self = Self(0);
    pub const IO: Self = Self(1 << 0);
    pub const KV: Self = Self(1 << 1);
    pub const SECRET: Self = Self(1 << 2);
    pub const CLOCK: Self = Self(1 << 3);
    pub const HTTP: Self = Self(1 << 4);

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn contains(self, other: Self) -> bool {
        (other.0 & !self.0) == 0
    }

    pub const fn is_pure(self) -> bool {
        self.0 == 0
    }

    pub const fn bits(self) -> u64 {
        self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Lit {
    I64(i64),
    Bool(bool),
    Str(String),
    Bytes(Vec<u8>),
}

impl Lit {
    pub fn ty(&self) -> Type {
        match self {
            Lit::I64(_) => Type::I64,
            Lit::Bool(_) => Type::Bool,
            Lit::Str(_) => Type::Str,
            Lit::Bytes(_) => Type::Bytes,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PrimOp {
    Add,
    Sub,
    Mul,
    BitAnd,
    Eq,
    Lt,
    StrEq,
    StrConcat,
    I64ToStr,
    Not,
    And,
    Or,
    BytesLen,
    BytesEq,
    BytesConcat,
    BytesAt,
    BytesSlice,
    BytesOfU8,
    StrAsBytes,
    StrFromBytes,
    BitOr,
    BitXor,
    BitNot,
    Shl,
    ShrU,
    ShrS,
}

impl PrimOp {
    pub fn input_types(&self) -> &'static [Type] {
        match self {
            PrimOp::Add
            | PrimOp::Sub
            | PrimOp::Mul
            | PrimOp::BitAnd
            | PrimOp::Eq
            | PrimOp::Lt
            | PrimOp::BitOr
            | PrimOp::BitXor
            | PrimOp::Shl
            | PrimOp::ShrU
            | PrimOp::ShrS => &[Type::I64, Type::I64],
            PrimOp::StrEq | PrimOp::StrConcat => &[Type::Str, Type::Str],
            PrimOp::I64ToStr | PrimOp::BytesOfU8 | PrimOp::BitNot => &[Type::I64],
            PrimOp::Not => &[Type::Bool],
            PrimOp::And | PrimOp::Or => &[Type::Bool, Type::Bool],
            PrimOp::BytesLen | PrimOp::StrFromBytes => &[Type::Bytes],
            PrimOp::BytesEq | PrimOp::BytesConcat => &[Type::Bytes, Type::Bytes],
            PrimOp::BytesAt => &[Type::Bytes, Type::I64],
            PrimOp::BytesSlice => &[Type::Bytes, Type::I64, Type::I64],
            PrimOp::StrAsBytes => &[Type::Str],
        }
    }

    pub fn output_types(&self) -> &'static [Type] {
        match self {
            PrimOp::Add
            | PrimOp::Sub
            | PrimOp::Mul
            | PrimOp::BitAnd
            | PrimOp::BytesLen
            | PrimOp::BitOr
            | PrimOp::BitXor
            | PrimOp::BitNot
            | PrimOp::Shl
            | PrimOp::ShrU
            | PrimOp::ShrS => &[Type::I64],
            PrimOp::Eq
            | PrimOp::Lt
            | PrimOp::StrEq
            | PrimOp::Not
            | PrimOp::And
            | PrimOp::Or
            | PrimOp::BytesEq => &[Type::Bool],
            PrimOp::StrConcat | PrimOp::I64ToStr => &[Type::Str],
            PrimOp::BytesConcat | PrimOp::BytesOfU8 | PrimOp::StrAsBytes => &[Type::Bytes],
            PrimOp::BytesAt => &[Type::Bool, Type::I64],
            PrimOp::BytesSlice => &[Type::Bool, Type::Bytes],
            PrimOp::StrFromBytes => &[Type::Bool, Type::Str],
        }
    }

    pub fn is_pure(&self) -> bool {
        true
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum BedrockId {
    StdoutWrite,
    KvGet,
    KvPut,
    SecretGet,
    ClockNowMs,
    HttpRespond,
    KvLookup,
    SecretEq,
    MonoNowNs,
    SleepMs,
    StreamWrite,
    StderrWrite,
    StreamRead,
}

impl BedrockId {
    pub fn contract_id(&self) -> &'static str {
        match self {
            BedrockId::StdoutWrite => "binaric.stdout.write/1",
            BedrockId::KvGet => "binaric.kv.get/1",
            BedrockId::KvPut => "binaric.kv.put/1",
            BedrockId::SecretGet => "binaric.secret.get/1",
            BedrockId::ClockNowMs => "binaric.clock.now_ms/1",
            BedrockId::HttpRespond => "binaric.http.respond/1",
            BedrockId::KvLookup => "binaric.kv.lookup/1",
            BedrockId::SecretEq => "binaric.secret.eq/1",
            BedrockId::MonoNowNs => "binaric.mono.now_ns/1",
            BedrockId::SleepMs => "binaric.mono.sleep_ms/1",
            BedrockId::StreamWrite => "binaric.stream.write/1",
            BedrockId::StderrWrite => "binaric.stderr.write/1",
            BedrockId::StreamRead => "binaric.stream.read/1",
        }
    }

    pub fn input_types(&self) -> Vec<Type> {
        match self {
            BedrockId::StdoutWrite => vec![Type::Cap(ResourceId::Stdout), Type::Str],
            BedrockId::KvGet | BedrockId::KvLookup => vec![Type::Cap(ResourceId::Kv), Type::Str],
            BedrockId::KvPut => vec![Type::Cap(ResourceId::Kv), Type::Str, Type::I64],
            BedrockId::SecretGet => vec![Type::Cap(ResourceId::Secret), Type::Str],
            BedrockId::SecretEq => {
                vec![Type::Cap(ResourceId::Secret), Type::Bytes, Type::Bytes]
            }
            BedrockId::ClockNowMs => vec![Type::Cap(ResourceId::Clock)],
            BedrockId::HttpRespond => vec![Type::Cap(ResourceId::Http), Type::I64, Type::Str],
            BedrockId::MonoNowNs => vec![Type::Cap(ResourceId::Mono)],
            BedrockId::SleepMs => vec![Type::Cap(ResourceId::Mono), Type::I64],
            BedrockId::StreamWrite => vec![Type::Cap(ResourceId::Stdout), Type::Bytes],
            BedrockId::StderrWrite => vec![Type::Cap(ResourceId::Stderr), Type::Bytes],
            BedrockId::StreamRead => vec![Type::Cap(ResourceId::Stdin), Type::I64],
        }
    }

    pub fn output_types(&self) -> Vec<Type> {
        match self {
            BedrockId::StdoutWrite => vec![Type::Cap(ResourceId::Stdout)],
            BedrockId::KvGet => vec![Type::Cap(ResourceId::Kv), Type::I64],
            BedrockId::KvLookup => vec![Type::Cap(ResourceId::Kv), Type::Bool, Type::I64],
            BedrockId::KvPut => vec![Type::Cap(ResourceId::Kv)],
            BedrockId::SecretGet => vec![Type::Cap(ResourceId::Secret), Type::Str],
            BedrockId::SecretEq => vec![Type::Cap(ResourceId::Secret), Type::Bool],
            BedrockId::ClockNowMs => vec![Type::Cap(ResourceId::Clock), Type::I64],
            BedrockId::HttpRespond => vec![Type::Cap(ResourceId::Http)],
            BedrockId::MonoNowNs => vec![Type::Cap(ResourceId::Mono), Type::I64],
            BedrockId::SleepMs => vec![Type::Cap(ResourceId::Mono)],
            BedrockId::StreamWrite => vec![Type::Cap(ResourceId::Stdout), Type::Bool, Type::I64],
            BedrockId::StderrWrite => vec![Type::Cap(ResourceId::Stderr), Type::Bool, Type::I64],
            BedrockId::StreamRead => {
                vec![Type::Cap(ResourceId::Stdin), Type::Bool, Type::Bytes, Type::I64]
            }
        }
    }

    pub fn effect(&self) -> EffectMask {
        match self {
            BedrockId::StdoutWrite
            | BedrockId::StreamWrite
            | BedrockId::StderrWrite
            | BedrockId::StreamRead => EffectMask::IO,
            BedrockId::KvGet | BedrockId::KvPut | BedrockId::KvLookup => EffectMask::KV,
            BedrockId::SecretGet | BedrockId::SecretEq => EffectMask::SECRET,
            BedrockId::ClockNowMs | BedrockId::MonoNowNs | BedrockId::SleepMs => EffectMask::CLOCK,
            BedrockId::HttpRespond => EffectMask::HTTP,
        }
    }

    /// Asserts capability signature conservation on every Bedrock contract.
    pub fn assert_conserves_caps(&self) {
        let in_caps = Program::linear_multiset(&self.input_types());
        let out_caps = Program::linear_multiset(&self.output_types());
        assert_eq!(
            in_caps, out_caps,
            "BedrockId::{self:?} violates linear capability conservation"
        );
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SrcPort {
    RegionArg(RegionId, u16),
    NodeOut(NodeId, u16),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum DstPort {
    NodeIn(NodeId, u16),
    RegionResult(RegionId, u16),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeKind {
    Const(Lit),
    PrimOp(PrimOp),
    BedrockCall(BedrockId),
    Call {
        target: SubgraphHash,
        arg_types: Vec<Type>,
        result_types: Vec<Type>,
        effects: EffectMask,
    },
    Gamma {
        branches: [RegionId; 2],
        forwarded_types: Vec<Type>,
        output_types: Vec<Type>,
    },
    Theta {
        body: RegionId,
        loop_types: Vec<Type>,
    },
    Inject {
        variants: Vec<Vec<Type>>,
        tag: u16,
    },
    Match {
        variants: Vec<Vec<Type>>,
        arms: Vec<RegionId>,
        forwarded_types: Vec<Type>,
        output_types: Vec<Type>,
    },
    Hole(Type),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeBlueprint {
    Const(Lit),
    PrimOp(PrimOp),
    BedrockCall(BedrockId),
    Call {
        target: SubgraphHash,
        arg_types: Vec<Type>,
        result_types: Vec<Type>,
        effects: EffectMask,
    },
    Gamma {
        forwarded_types: Vec<Type>,
        output_types: Vec<Type>,
    },
    Theta {
        loop_types: Vec<Type>,
    },
    Inject {
        variants: Vec<Vec<Type>>,
        tag: u16,
    },
    Match {
        variants: Vec<Vec<Type>>,
        forwarded_types: Vec<Type>,
        output_types: Vec<Type>,
    },
}

impl NodeBlueprint {
    pub fn input_types(&self) -> Vec<Type> {
        match self {
            NodeBlueprint::Const(_) => Vec::new(),
            NodeBlueprint::PrimOp(op) => op.input_types().to_vec(),
            NodeBlueprint::BedrockCall(id) => id.input_types(),
            NodeBlueprint::Call { arg_types, .. } => arg_types.clone(),
            NodeBlueprint::Gamma { forwarded_types, .. } => {
                let mut v = Vec::with_capacity(1 + forwarded_types.len());
                v.push(Type::Bool);
                v.extend(forwarded_types.iter().cloned());
                v
            }
            NodeBlueprint::Theta { loop_types } => loop_types.clone(),
            NodeBlueprint::Inject { variants, tag } => {
                variants.get(*tag as usize).cloned().unwrap_or_default()
            }
            NodeBlueprint::Match {
                variants,
                forwarded_types,
                ..
            } => {
                let mut v = Vec::with_capacity(1 + forwarded_types.len());
                v.push(Type::Sum(variants.clone()));
                v.extend(forwarded_types.iter().cloned());
                v
            }
        }
    }

    pub fn output_types(&self) -> Vec<Type> {
        match self {
            NodeBlueprint::Const(lit) => vec![lit.ty()],
            NodeBlueprint::PrimOp(op) => op.output_types().to_vec(),
            NodeBlueprint::BedrockCall(id) => id.output_types(),
            NodeBlueprint::Call { result_types, .. } => result_types.clone(),
            NodeBlueprint::Gamma { output_types, .. } => output_types.clone(),
            NodeBlueprint::Theta { loop_types } => loop_types.clone(),
            NodeBlueprint::Inject { variants, .. } => vec![Type::Sum(variants.clone())],
            NodeBlueprint::Match { output_types, .. } => output_types.clone(),
        }
    }

    /// Coarse leaf effect of this blueprint before adding child operations.
    pub fn leaf_effect(&self) -> EffectMask {
        match self {
            NodeBlueprint::BedrockCall(id) => id.effect(),
            NodeBlueprint::Call { effects, .. } => *effects,
            _ => EffectMask::PURE,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Node {
    pub id: NodeId,
    pub region: RegionId,
    pub kind: NodeKind,
    pub inputs: Vec<SrcPort>,
}

impl Node {
    pub fn input_types(&self) -> Vec<Type> {
        match &self.kind {
            NodeKind::Const(_) | NodeKind::Hole(_) => Vec::new(),
            NodeKind::PrimOp(op) => op.input_types().to_vec(),
            NodeKind::BedrockCall(id) => id.input_types(),
            NodeKind::Call { arg_types, .. } => arg_types.clone(),
            NodeKind::Gamma { forwarded_types, .. } => {
                let mut v = Vec::with_capacity(1 + forwarded_types.len());
                v.push(Type::Bool);
                v.extend(forwarded_types.iter().cloned());
                v
            }
            NodeKind::Theta { loop_types, .. } => loop_types.clone(),
            NodeKind::Inject { variants, tag } => {
                variants.get(*tag as usize).cloned().unwrap_or_default()
            }
            NodeKind::Match {
                variants,
                forwarded_types,
                ..
            } => {
                let mut v = Vec::with_capacity(1 + forwarded_types.len());
                v.push(Type::Sum(variants.clone()));
                v.extend(forwarded_types.iter().cloned());
                v
            }
        }
    }

    pub fn output_types(&self) -> Vec<Type> {
        match &self.kind {
            NodeKind::Const(lit) => vec![lit.ty()],
            NodeKind::PrimOp(op) => op.output_types().to_vec(),
            NodeKind::BedrockCall(id) => id.output_types(),
            NodeKind::Call { result_types, .. } => result_types.clone(),
            NodeKind::Gamma { output_types, .. } => output_types.clone(),
            NodeKind::Theta { loop_types, .. } => loop_types.clone(),
            NodeKind::Inject { variants, .. } => vec![Type::Sum(variants.clone())],
            NodeKind::Match { output_types, .. } => output_types.clone(),
            NodeKind::Hole(ty) => vec![ty.clone()],
        }
    }

    pub fn is_hole(&self) -> bool {
        matches!(self.kind, NodeKind::Hole(_))
    }

    pub fn is_pure_leaf(&self) -> bool {
        matches!(self.kind, NodeKind::Const(_) | NodeKind::PrimOp(_))
    }

    pub fn child_regions(&self) -> Vec<RegionId> {
        match &self.kind {
            NodeKind::Gamma { branches, .. } => vec![branches[0], branches[1]],
            NodeKind::Theta { body, .. } => vec![*body],
            NodeKind::Match { arms, .. } => arms.clone(),
            _ => Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Region {
    pub id: RegionId,
    pub parent: Option<NodeId>,
    pub args: Vec<Type>,
    pub results: Vec<Type>,
    pub nodes: Vec<NodeId>,
    pub result_srcs: Vec<SrcPort>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Program {
    pub declared_effects: EffectMask,
    pub body: RegionId,
    pub regions: BTreeMap<RegionId, Region>,
    pub nodes: BTreeMap<NodeId, Node>,
    pub next_region_id: u32,
    pub next_node_id: u32,
}

impl Program {
    /// Creates a new program with its root body region and fresh typed Hole nodes
    /// wired to every root result port.
    pub fn new_with_holes(declared_effects: EffectMask, args: Vec<Type>, results: Vec<Type>) -> Self {
        let mut regions = BTreeMap::new();
        let mut nodes = BTreeMap::new();
        let body = RegionId(0);
        let mut next_node_id = 0u32;
        let mut body_nodes = Vec::with_capacity(results.len());
        let mut result_srcs = Vec::with_capacity(results.len());

        for ty in &results {
            let hid = NodeId(next_node_id);
            next_node_id += 1;
            nodes.insert(
                hid,
                Node {
                    id: hid,
                    region: body,
                    kind: NodeKind::Hole(ty.clone()),
                    inputs: Vec::new(),
                },
            );
            body_nodes.push(hid);
            result_srcs.push(SrcPort::NodeOut(hid, 0));
        }

        regions.insert(
            body,
            Region {
                id: body,
                parent: None,
                args,
                results,
                nodes: body_nodes,
                result_srcs,
            },
        );

        Self {
            declared_effects,
            body,
            regions,
            nodes,
            next_region_id: 1,
            next_node_id,
        }
    }

    pub fn alloc_region_id(&mut self) -> RegionId {
        let id = RegionId(self.next_region_id);
        self.next_region_id += 1;
        id
    }

    pub fn alloc_node_id(&mut self) -> NodeId {
        let id = NodeId(self.next_node_id);
        self.next_node_id += 1;
        id
    }

    pub fn region_of_src(&self, src: SrcPort) -> Option<RegionId> {
        match src {
            SrcPort::RegionArg(r, idx) => self
                .regions
                .get(&r)
                .filter(|reg| (idx as usize) < reg.args.len())
                .map(|_| r),
            SrcPort::NodeOut(nid, idx) => self.nodes.get(&nid).and_then(|n| {
                if (idx as usize) < n.output_types().len() {
                    Some(n.region)
                } else {
                    None
                }
            }),
        }
    }

    pub fn region_of_dst(&self, dst: DstPort) -> Option<RegionId> {
        match dst {
            DstPort::NodeIn(nid, idx) => self.nodes.get(&nid).and_then(|n| {
                if (idx as usize) < n.inputs.len() {
                    Some(n.region)
                } else {
                    None
                }
            }),
            DstPort::RegionResult(r, idx) => self
                .regions
                .get(&r)
                .filter(|reg| (idx as usize) < reg.result_srcs.len())
                .map(|_| r),
        }
    }

    pub fn type_of_src(&self, src: SrcPort) -> Option<Type> {
        match src {
            SrcPort::RegionArg(r, idx) => {
                self.regions.get(&r).and_then(|reg| reg.args.get(idx as usize).cloned())
            }
            SrcPort::NodeOut(nid, idx) => self
                .nodes
                .get(&nid)
                .and_then(|n| n.output_types().get(idx as usize).cloned()),
        }
    }

    pub fn type_of_dst(&self, dst: DstPort) -> Option<Type> {
        match dst {
            DstPort::NodeIn(nid, idx) => self
                .nodes
                .get(&nid)
                .and_then(|n| n.input_types().get(idx as usize).cloned()),
            DstPort::RegionResult(r, idx) => {
                self.regions.get(&r).and_then(|reg| reg.results.get(idx as usize).cloned())
            }
        }
    }

    pub fn src_of_dst(&self, dst: DstPort) -> Option<SrcPort> {
        match dst {
            DstPort::NodeIn(nid, idx) => self
                .nodes
                .get(&nid)
                .and_then(|n| n.inputs.get(idx as usize).copied()),
            DstPort::RegionResult(r, idx) => self
                .regions
                .get(&r)
                .and_then(|reg| reg.result_srcs.get(idx as usize).copied()),
        }
    }

    pub fn set_src_of_dst(&mut self, dst: DstPort, src: SrcPort) -> Option<SrcPort> {
        match dst {
            DstPort::NodeIn(nid, idx) => self.nodes.get_mut(&nid).and_then(|n| {
                n.inputs.get_mut(idx as usize).map(|slot| std::mem::replace(slot, src))
            }),
            DstPort::RegionResult(r, idx) => self.regions.get_mut(&r).and_then(|reg| {
                reg.result_srcs
                    .get_mut(idx as usize)
                    .map(|slot| std::mem::replace(slot, src))
            }),
        }
    }

    pub fn uses_of_src(&self, src: SrcPort) -> Vec<DstPort> {
        let Some(region_id) = self.region_of_src(src) else {
            return Vec::new();
        };
        let Some(region) = self.regions.get(&region_id) else {
            return Vec::new();
        };
        let mut uses = Vec::new();
        for &nid in &region.nodes {
            if let Some(node) = self.nodes.get(&nid) {
                for (i, &in_src) in node.inputs.iter().enumerate() {
                    if in_src == src {
                        uses.push(DstPort::NodeIn(nid, i as u16));
                    }
                }
            }
        }
        for (i, &res_src) in region.result_srcs.iter().enumerate() {
            if res_src == src {
                uses.push(DstPort::RegionResult(region_id, i as u16));
            }
        }
        uses
    }

    /// Computes the monotone effect mask of a single node, folding child regions.
    pub fn direct_node_effect(&self, node_id: NodeId) -> EffectMask {
        let Some(node) = self.nodes.get(&node_id) else {
            return EffectMask::PURE;
        };
        match &node.kind {
            NodeKind::Const(_)
            | NodeKind::PrimOp(_)
            | NodeKind::Hole(_)
            | NodeKind::Inject { .. } => EffectMask::PURE,
            NodeKind::BedrockCall(id) => id.effect(),
            NodeKind::Call { effects, .. } => *effects,
            NodeKind::Gamma { branches, .. } => self
                .region_effect(branches[0])
                .union(self.region_effect(branches[1])),
            NodeKind::Theta { body, .. } => self.region_effect(*body),
            NodeKind::Match { arms, .. } => arms
                .iter()
                .fold(EffectMask::PURE, |acc, &rid| acc.union(self.region_effect(rid))),
        }
    }

    /// Computes the bitwise OR of direct node effects within `region_id`.
    pub fn region_effect(&self, region_id: RegionId) -> EffectMask {
        let Some(region) = self.regions.get(&region_id) else {
            return EffectMask::PURE;
        };
        let mut mask = EffectMask::PURE;
        for &nid in &region.nodes {
            mask = mask.union(self.direct_node_effect(nid));
        }
        mask
    }

    pub fn linear_multiset(types: &[Type]) -> BTreeMap<ResourceId, usize> {
        let mut counts = BTreeMap::new();
        for ty in types {
            if let Type::Cap(res) = ty {
                *counts.entry(*res).or_insert(0) += 1;
            }
        }
        counts
    }

    pub fn dst_ports_in_region(&self, region_id: RegionId) -> Vec<DstPort> {
        let Some(region) = self.regions.get(&region_id) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for &nid in &region.nodes {
            if let Some(node) = self.nodes.get(&nid) {
                for i in 0..node.inputs.len() {
                    out.push(DstPort::NodeIn(nid, i as u16));
                }
            }
        }
        for i in 0..region.result_srcs.len() {
            out.push(DstPort::RegionResult(region_id, i as u16));
        }
        out
    }

    /// Returns `true` if `target` is reachable from `from` via zero or more forward
    /// intra-region dataflow edges (`from ->* target`).
    /// Wiring `src_node -> dst_node` creates a cycle iff `can_reach_in_region(dst_node, src_node)`.
    pub fn can_reach_in_region(&self, from: NodeId, target: NodeId) -> bool {
        if from == target {
            return true;
        }
        let Some(from_node) = self.nodes.get(&from) else {
            return false;
        };
        let region_id = from_node.region;
        let Some(region) = self.regions.get(&region_id) else {
            return false;
        };

        // Build intra-region adjacency: producer NodeId -> consumer NodeIds.
        let mut adj: BTreeMap<NodeId, Vec<NodeId>> = BTreeMap::new();
        for &nid in &region.nodes {
            if let Some(node) = self.nodes.get(&nid) {
                for &src in &node.inputs {
                    if let SrcPort::NodeOut(src_nid, _) = src {
                        adj.entry(src_nid).or_default().push(nid);
                    }
                }
            }
        }

        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        visited.insert(from);
        queue.push_back(from);

        while let Some(curr) = queue.pop_front() {
            if curr == target {
                return true;
            }
            if let Some(nexts) = adj.get(&curr) {
                for &next in nexts {
                    if visited.insert(next) {
                        queue.push_back(next);
                    }
                }
            }
        }
        false
    }

    /// Returns all unique `SubgraphHash` targets referenced by `NodeKind::Call` nodes.
    pub fn call_targets(&self) -> BTreeSet<SubgraphHash> {
        let mut out = BTreeSet::new();
        for node in self.nodes.values() {
            if let NodeKind::Call { target, .. } = &node.kind {
                out.insert(*target);
            }
        }
        out
    }
}
