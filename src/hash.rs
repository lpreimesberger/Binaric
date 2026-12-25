// Copyright (c) 2026 Creative Artistic Technology Camp

use crate::check::{check_commit, CheckError};
use crate::ir::{
    BedrockId, CapWire, ChanTypedOp, EffectMask, Lit, Node, NodeId, NodeKind, PeriphOp, PrimOp,
    Program, Region, RegionId, ResourceId, SrcPort, SubgraphHash, Type, MAX_PAR_BRANCHES,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub const HASH_FORMAT_VERSION: u32 = 3;
pub const HASH_DOMAIN_TAG: &[u8] = b"binaric-rvsdg-v0.13";
pub const CHECK_FORMAT_VERSION: u32 = HASH_FORMAT_VERSION;
pub const CHECK_DOMAIN_TAG: &[u8] = b"binaric-graph-v0.13";

#[derive(Clone, Copy, PartialEq, Eq)]
enum DecodeMode {
    Canonical,
    Check,
}
pub const MAX_DECODE_TYPE_DEPTH: usize = 64;
pub const MAX_DECODE_REGION_DEPTH: usize = 64;
pub const MAX_DECODE_NODES: usize = 100_000;
pub const MAX_DECODE_REGIONS: usize = 65_535;
pub const MAX_DECODE_PORTS: usize = u16::MAX as usize;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DecodeError {
    #[error("unsupported hash format version {found} (expected {expected})")]
    UnsupportedHashVersion { found: u32, expected: u32 },
    #[error("invalid canonical domain tag")]
    InvalidDomainTag,
    #[error("unexpected end of canonical byte stream")]
    UnexpectedEof,
    #[error("trailing {remaining} byte(s) after canonical object")]
    TrailingBytes { remaining: usize },
    #[error("{kind} nesting depth exceeds limit {limit}")]
    NestingLimitExceeded { kind: &'static str, limit: usize },
    #[error("{kind} count exceeds limit {count}")]
    ResourceLimitExceeded { kind: &'static str, count: usize },
    #[error("invalid UTF-8 in canonical stream")]
    InvalidUtf8,
    #[error("unknown type tag 0x{0:02x}")]
    UnknownTypeTag(u8),
    #[error("unknown resource wire code {0}")]
    UnknownResourceCode(u8),
    #[error("unknown parameterized resource (family={family}, param={param})")]
    UnknownParamResource { family: u8, param: u16 },
    #[error("unknown node kind tag {0}")]
    UnknownNodeKind(u8),
    #[error("unknown literal tag {0}")]
    UnknownLitTag(u8),
    #[error("unknown primop wire code {0}")]
    UnknownPrimOp(u8),
    #[error("unknown bedrock contract '{0}'")]
    UnknownContractId(String),
    #[error("forbidden hole node in committed canonical bytes")]
    ForbiddenHole,
    #[error("invalid bool byte {0}")]
    InvalidBool(u8),
    #[error("unknown effect bits 0x{0:x}")]
    InvalidEffectBits(u64),
    #[error("invalid edge or framing: {0}")]
    InvalidEdge(String),
    #[error("non-canonical object bytes: {0}")]
    NonCanonical(String),
    #[error(transparent)]
    Hash(#[from] HashError),
    #[error(transparent)]
    Check(#[from] CheckError),
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum HashError {
    #[error(transparent)]
    Check(#[from] CheckError),
    #[error("non-deterministic tie among ready nodes in region {region:?}")]
    NonDeterministicTie { region: RegionId },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedProgram {
    pub program: Program,
    pub derived_effects: EffectMask,
    pub canonical_bytes: Vec<u8>,
    pub hash: [u8; 32],
}

impl CommittedProgram {
    pub fn hash_hex(&self) -> String {
        self.hash.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// Validates `prog` via `check_commit`, then runs Intra-Region DCE, Intra-Region Fixed-Point CSE,
/// Bottom-Up Region Canonicalization & Port-Ordered Kahn's Sort, and encodes canonical bytes -> BLAKE3.
pub fn canonicalize_and_hash(prog: &Program) -> Result<CommittedProgram, HashError> {
    check_commit(prog)?;

    let mut work = prog.clone();

    let body = work.body;

    // Stage 1: Intra-Region DCE (recursively handles dead pure Gamma child regions).
    dce_region(&mut work, body);

    // Stage 2: Intra-Region Fixed-Point CSE across all surviving regions.
    let surviving_regions: Vec<RegionId> = work.regions.keys().copied().collect();
    for rid in surviving_regions {
        cse_region(&mut work, rid);
    }

    // Stage 3 & 4: Bottom-Up Region Canonicalization, Port-Ordered Kahn's Sort, and Canonical Bytes.
    let mut region_bytes: BTreeMap<RegionId, Vec<u8>> = BTreeMap::new();
    let mut region_hashes: BTreeMap<RegionId, [u8; 32]> = BTreeMap::new();
    canonicalize_region(&mut work, body, &mut region_bytes, &mut region_hashes)?;

    let mut canonical_bytes = Vec::new();
    canonical_bytes.extend_from_slice(HASH_DOMAIN_TAG);
    canonical_bytes.extend_from_slice(&work.declared_effects.bits().to_le_bytes());
    canonical_bytes.extend_from_slice(&region_bytes[&body]);

    let hash = *blake3::hash(&canonical_bytes).as_bytes();
    let derived_effects = check_commit(&work)?;

    Ok(CommittedProgram {
        program: work,
        derived_effects,
        canonical_bytes,
        hash,
    })
}

/// Maps parser `RegionId`/`NodeId` keys in `raw` to the sequential IDs assigned when
/// `decode_and_verify_canonical` decodes `committed.canonical_bytes`.
pub fn remap_debug_var_names(
    committed: &CommittedProgram,
    raw: &crate::sexpr::DebugVarNames,
) -> crate::sexpr::DebugVarNames {
    if raw.is_empty() {
        return raw.clone();
    }

    fn walk_region(
        prog: &Program,
        old_rid: RegionId,
        next_rid: &mut u32,
        next_nid: &mut u32,
        region_map: &mut BTreeMap<RegionId, RegionId>,
        node_map: &mut BTreeMap<NodeId, NodeId>,
    ) {
        let canon_rid = RegionId(*next_rid);
        *next_rid += 1;
        region_map.insert(old_rid, canon_rid);

        let Some(reg) = prog.regions.get(&old_rid) else {
            return;
        };
        for &old_nid in &reg.nodes {
            let canon_nid = NodeId(*next_nid);
            *next_nid += 1;
            node_map.insert(old_nid, canon_nid);
            if let Some(node) = prog.nodes.get(&old_nid) {
                for child_rid in node.child_regions() {
                    walk_region(prog, child_rid, next_rid, next_nid, region_map, node_map);
                }
            }
        }
    }

    let mut next_rid = 0u32;
    let mut next_nid = 0u32;
    let mut region_map = BTreeMap::new();
    let mut node_map = BTreeMap::new();
    walk_region(
        &committed.program,
        committed.program.body,
        &mut next_rid,
        &mut next_nid,
        &mut region_map,
        &mut node_map,
    );

    let mut out = crate::sexpr::DebugVarNames::default();
    for (k, v) in &raw.region_args {
        if let Some((r_str, p_str)) = k.split_once(':') {
            if let (Ok(r), Ok(p)) = (r_str.parse::<u32>(), p_str.parse::<u16>()) {
                if let Some(&canon_r) = region_map.get(&RegionId(r)) {
                    out.insert_region_arg(canon_r, p, v);
                }
            }
        }
    }
    for (k, v) in &raw.node_outputs {
        if let Some((n_str, p_str)) = k.split_once(':') {
            if let (Ok(n), Ok(p)) = (n_str.parse::<u32>(), p_str.parse::<u16>()) {
                if let Some(&canon_n) = node_map.get(&NodeId(n)) {
                    out.insert_node_output(canon_n, p, v);
                }
            }
        }
    }
    out
}

fn dce_region(work: &mut Program, region_id: RegionId) {
    let reg = work.regions[&region_id].clone();
    let mut live = BTreeSet::new();
    let mut queue = VecDeque::new();

    for &src in &reg.result_srcs {
        if let SrcPort::NodeOut(nid, _) = src {
            if live.insert(nid) {
                queue.push_back(nid);
            }
        }
    }

    for &nid in &reg.nodes {
        let node = &work.nodes[&nid];
        let intrinsically_live = match &node.kind {
            NodeKind::BedrockCall(_)
            | NodeKind::PeriphCall { .. }
            | NodeKind::Theta { .. }
            | NodeKind::Call { .. }
            | NodeKind::Spawn { .. }
            | NodeKind::ChanTyped { .. } => true,
            NodeKind::Gamma { .. } | NodeKind::Match { .. } | NodeKind::Par { .. } => {
                !work.direct_node_effect(nid).is_pure()
                    || node.input_types().iter().any(Type::is_linear)
                    || node.output_types().iter().any(Type::is_linear)
            }
            NodeKind::Inject { variants, .. } => variants
                .iter()
                .any(|fields| fields.iter().any(Type::is_linear)),
            NodeKind::Seq { types } => types.iter().any(Type::is_linear),
            NodeKind::PrimOp(op) => {
                op.input_types().iter().any(Type::is_linear)
                    || op.output_types().iter().any(Type::is_linear)
            }
            NodeKind::Const(_) | NodeKind::Hole(_) => false,
        };
        if intrinsically_live && live.insert(nid) {
            queue.push_back(nid);
        }
    }

    while let Some(nid) = queue.pop_front() {
        for &src in &work.nodes[&nid].inputs {
            if let SrcPort::NodeOut(src_nid, _) = src {
                if live.insert(src_nid) {
                    queue.push_back(src_nid);
                }
            }
        }
    }

    let mut surviving = Vec::with_capacity(live.len());
    for &nid in &reg.nodes {
        if live.contains(&nid) {
            surviving.push(nid);
        } else if let Some(dead_node) = work.nodes.remove(&nid) {
            for child_rid in dead_node.child_regions() {
                delete_region_recursive(work, child_rid);
            }
        }
    }

    work.regions
        .get_mut(&region_id)
        .expect("region exists")
        .nodes = surviving.clone();

    for nid in surviving {
        let children = work.nodes[&nid].child_regions();
        for child_rid in children {
            dce_region(work, child_rid);
        }
    }
}

fn delete_region_recursive(work: &mut Program, region_id: RegionId) {
    let Some(reg) = work.regions.remove(&region_id) else {
        return;
    };
    for nid in reg.nodes {
        if let Some(node) = work.nodes.remove(&nid) {
            for child_rid in node.child_regions() {
                delete_region_recursive(work, child_rid);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum CseKey {
    Const(Lit),
    PrimOp(PrimOp, Vec<SrcPort>),
    PureInject {
        variants: Vec<Vec<Type>>,
        tag: u16,
        inputs: Vec<SrcPort>,
    },
    PureCall {
        target: SubgraphHash,
        arg_types: Vec<Type>,
        result_types: Vec<Type>,
        inputs: Vec<SrcPort>,
    },
}

fn cse_region(work: &mut Program, region_id: RegionId) {
    loop {
        let node_ids = work.regions[&region_id].nodes.clone();
        let mut seen: BTreeMap<CseKey, NodeId> = BTreeMap::new();
        let mut rewire: BTreeMap<NodeId, NodeId> = BTreeMap::new();

        for &nid in &node_ids {
            let node = &work.nodes[&nid];
            let key = match &node.kind {
                NodeKind::Const(lit) => CseKey::Const(lit.clone()),
                // Never merge nodes that consume or produce a linear value (`Buf`): each is its own buffer.
                NodeKind::PrimOp(op)
                    if !op.input_types().iter().any(Type::is_linear)
                        && !op.output_types().iter().any(Type::is_linear) =>
                {
                    CseKey::PrimOp(*op, node.inputs.clone())
                }
                NodeKind::Inject { variants, tag }
                    if !variants
                        .iter()
                        .any(|fields| fields.iter().any(Type::is_linear)) =>
                {
                    CseKey::PureInject {
                        variants: variants.clone(),
                        tag: *tag,
                        inputs: node.inputs.clone(),
                    }
                }
                NodeKind::Call {
                    target,
                    arg_types,
                    result_types,
                    effects,
                } if effects.is_pure()
                    && !arg_types.iter().any(Type::is_linear)
                    && !result_types.iter().any(Type::is_linear) =>
                {
                    CseKey::PureCall {
                        target: *target,
                        arg_types: arg_types.clone(),
                        result_types: result_types.clone(),
                        inputs: node.inputs.clone(),
                    }
                }
                _ => continue,
            };
            if let Some(&winner) = seen.get(&key) {
                rewire.insert(nid, winner);
            } else {
                seen.insert(key, nid);
            }
        }

        if rewire.is_empty() {
            break;
        }

        let mut surviving = Vec::with_capacity(node_ids.len() - rewire.len());
        for nid in node_ids {
            if rewire.contains_key(&nid) {
                work.nodes.remove(&nid);
            } else {
                surviving.push(nid);
            }
        }

        for &nid in &surviving {
            let node = work.nodes.get_mut(&nid).expect("surviving node");
            for src in &mut node.inputs {
                if let SrcPort::NodeOut(src_nid, port) = *src {
                    if let Some(&winner) = rewire.get(&src_nid) {
                        *src = SrcPort::NodeOut(winner, port);
                    }
                }
            }
        }

        let reg = work.regions.get_mut(&region_id).expect("region exists");
        reg.nodes = surviving;
        for src in &mut reg.result_srcs {
            if let SrcPort::NodeOut(src_nid, port) = *src {
                if let Some(&winner) = rewire.get(&src_nid) {
                    *src = SrcPort::NodeOut(winner, port);
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct StructuralKey {
    kind_tag: u8,
    canonical_payload_bytes: Vec<u8>,
    port_ordered_input_keys: Vec<(u8, u32, u16)>,
    child_region_hashes: Vec<[u8; 32]>,
}

fn canonicalize_region(
    work: &mut Program,
    region_id: RegionId,
    region_bytes: &mut BTreeMap<RegionId, Vec<u8>>,
    region_hashes: &mut BTreeMap<RegionId, [u8; 32]>,
) -> Result<(), HashError> {
    let node_ids = work.regions[&region_id].nodes.clone();

    // Recursively canonicalize child regions bottom-up first.
    for &nid in &node_ids {
        let children = work.nodes[&nid].child_regions();
        for child_rid in children {
            canonicalize_region(work, child_rid, region_bytes, region_hashes)?;
        }
    }

    // Build Kahn's DAG with deduplicated (producer -> consumer) edges.
    let mut in_degree: BTreeMap<NodeId, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<NodeId, Vec<NodeId>> = BTreeMap::new();
    for &nid in &node_ids {
        let mut unique_producers = BTreeSet::new();
        for &src in &work.nodes[&nid].inputs {
            if let SrcPort::NodeOut(src_nid, _) = src {
                unique_producers.insert(src_nid);
            }
        }
        in_degree.insert(nid, unique_producers.len());
        for prod in unique_producers {
            dependents.entry(prod).or_default().push(nid);
        }
    }

    let mut rank: BTreeMap<NodeId, u32> = BTreeMap::new();
    let mut sorted_nodes = Vec::with_capacity(node_ids.len());
    // Ordered by structure first; the consumer signature only breaks ties between
    // nodes that are structurally identical (two `buf_new 4 0` that must stay two
    // buffers), so every program that canonicalized before keeps its bytes.
    let mut ready: BTreeMap<(StructuralKey, [u8; 32]), NodeId> = BTreeMap::new();
    let fwd = consumer_signatures(work, region_id);

    for &nid in &node_ids {
        if in_degree[&nid] == 0 {
            let key = (
                build_structural_key(&work.nodes[&nid], &rank, region_hashes),
                fwd[&nid],
            );
            if ready.insert(key, nid).is_some() {
                return Err(HashError::NonDeterministicTie { region: region_id });
            }
        }
    }

    while let Some((_, nid)) = ready.pop_first() {
        let r = sorted_nodes.len() as u32;
        rank.insert(nid, r);
        sorted_nodes.push(nid);

        if let Some(deps) = dependents.get(&nid) {
            for &dep in deps {
                let deg = in_degree.get_mut(&dep).expect("dep in region");
                *deg -= 1;
                if *deg == 0 {
                    let key = (
                        build_structural_key(&work.nodes[&dep], &rank, region_hashes),
                        fwd[&dep],
                    );
                    if ready.insert(key, dep).is_some() {
                        return Err(HashError::NonDeterministicTie { region: region_id });
                    }
                }
            }
        }
    }

    debug_assert_eq!(sorted_nodes.len(), node_ids.len());
    work.regions
        .get_mut(&region_id)
        .expect("region exists")
        .nodes = sorted_nodes;

    let bytes = encode_region(work, region_id, &rank, region_bytes);
    let hash = *blake3::hash(&bytes).as_bytes();
    region_bytes.insert(region_id, bytes);
    region_hashes.insert(region_id, hash);
    Ok(())
}

/// A node's uses: (output port, consumer or `None` for a region result, input port or result index).
type UseList = Vec<(u16, Option<NodeId>, u32)>;

/// For each node of a region, a hash of where its outputs go: every use as
/// (output port, consumer's syntax and child regions, input port, consumer's own
/// signature) or (output port, region result index), sorted. It depends only on
/// the graph's shape, never on node ids, so it is a deterministic tie-break.
fn consumer_signatures(work: &Program, region_id: RegionId) -> BTreeMap<NodeId, [u8; 32]> {
    let reg = &work.regions[&region_id];
    let mut uses: BTreeMap<NodeId, UseList> = BTreeMap::new();
    for &nid in &reg.nodes {
        for (in_port, src) in work.nodes[&nid].inputs.iter().enumerate() {
            if let SrcPort::NodeOut(p, out_port) = *src {
                uses.entry(p)
                    .or_default()
                    .push((out_port, Some(nid), in_port as u32));
            }
        }
    }
    for (idx, src) in reg.result_srcs.iter().enumerate() {
        if let SrcPort::NodeOut(p, out_port) = *src {
            uses.entry(p)
                .or_default()
                .push((out_port, None, idx as u32));
        }
    }

    fn sig(
        nid: NodeId,
        work: &Program,
        uses: &BTreeMap<NodeId, UseList>,
        memo: &mut BTreeMap<NodeId, [u8; 32]>,
    ) -> [u8; 32] {
        if let Some(s) = memo.get(&nid) {
            return *s;
        }
        let mut entries: Vec<Vec<u8>> = Vec::new();
        for &(out_port, consumer, in_port) in uses.get(&nid).map(Vec::as_slice).unwrap_or(&[]) {
            let mut e = out_port.to_le_bytes().to_vec();
            match consumer {
                Some(c) => {
                    e.push(1);
                    let node = &work.nodes[&c];
                    let (tag, payload) = encode_node_syntax(node);
                    e.push(tag);
                    e.extend_from_slice(&(payload.len() as u32).to_le_bytes());
                    e.extend_from_slice(&payload);
                    e.extend_from_slice(&in_port.to_le_bytes());
                    e.extend_from_slice(&sig(c, work, uses, memo));
                }
                None => {
                    e.push(0);
                    e.extend_from_slice(&in_port.to_le_bytes());
                }
            }
            entries.push(e);
        }
        entries.sort();
        let mut h = blake3::Hasher::new();
        for e in &entries {
            h.update(&(e.len() as u32).to_le_bytes());
            h.update(e);
        }
        let out = *h.finalize().as_bytes();
        memo.insert(nid, out);
        out
    }

    let mut memo = BTreeMap::new();
    for &nid in &reg.nodes {
        sig(nid, work, &uses, &mut memo);
    }
    memo
}

fn build_structural_key(
    node: &Node,
    rank: &BTreeMap<NodeId, u32>,
    region_hashes: &BTreeMap<RegionId, [u8; 32]>,
) -> StructuralKey {
    let (kind_tag, canonical_payload_bytes) = encode_node_syntax(node);
    let child_region_hashes = node
        .child_regions()
        .into_iter()
        .map(|rid| region_hashes[&rid])
        .collect();
    let port_ordered_input_keys = node
        .inputs
        .iter()
        .map(|&src| match src {
            SrcPort::RegionArg(_, arg_idx) => (0u8, arg_idx as u32, 0u16),
            SrcPort::NodeOut(src_nid, src_port) => (1u8, rank[&src_nid], src_port),
        })
        .collect();

    StructuralKey {
        kind_tag,
        canonical_payload_bytes,
        port_ordered_input_keys,
        child_region_hashes,
    }
}

fn encode_node_syntax(node: &Node) -> (u8, Vec<u8>) {
    let mut payload = Vec::new();
    match &node.kind {
        NodeKind::Const(lit) => {
            match lit {
                Lit::I64(v) => {
                    payload.push(0u8);
                    payload.extend_from_slice(&v.to_le_bytes());
                }
                Lit::Bool(b) => {
                    payload.push(1u8);
                    payload.push(if *b { 1u8 } else { 0u8 });
                }
                Lit::Str(s) => {
                    payload.push(2u8);
                    payload.extend_from_slice(&(s.len() as u32).to_le_bytes());
                    payload.extend_from_slice(s.as_bytes());
                }
                Lit::Bytes(b) => {
                    payload.push(3u8);
                    payload.extend_from_slice(&(b.len() as u32).to_le_bytes());
                    payload.extend_from_slice(b);
                }
            }
            (0u8, payload)
        }
        NodeKind::PrimOp(op) => {
            payload.push(op.wire_code());
            (1u8, payload)
        }
        NodeKind::BedrockCall(id) => {
            let cid = id.contract_id().as_bytes();
            payload.extend_from_slice(&(cid.len() as u32).to_le_bytes());
            payload.extend_from_slice(cid);
            (2u8, payload)
        }
        NodeKind::PeriphCall { op, param } => {
            let cid = op.contract_id().as_bytes();
            payload.extend_from_slice(&(cid.len() as u32).to_le_bytes());
            payload.extend_from_slice(cid);
            payload.extend_from_slice(&param.to_le_bytes());
            (9u8, payload)
        }
        NodeKind::Seq { types } => {
            encode_type_slice(&mut payload, types);
            (10u8, payload)
        }
        NodeKind::Gamma {
            forwarded_types,
            output_types,
            ..
        } => {
            encode_type_slice(&mut payload, forwarded_types);
            encode_type_slice(&mut payload, output_types);
            (3u8, payload)
        }
        NodeKind::Theta { loop_types, .. } => {
            encode_type_slice(&mut payload, loop_types);
            (4u8, payload)
        }
        NodeKind::Hole(ty) => {
            encode_type(&mut payload, ty);
            (5u8, payload)
        }
        NodeKind::Call {
            target,
            arg_types,
            result_types,
            effects,
        } => {
            payload.extend_from_slice(&target.0);
            encode_type_slice(&mut payload, arg_types);
            encode_type_slice(&mut payload, result_types);
            payload.extend_from_slice(&effects.bits().to_le_bytes());
            (6u8, payload)
        }
        NodeKind::Inject { variants, tag } => {
            encode_type(&mut payload, &Type::Sum(variants.clone()));
            payload.extend_from_slice(&tag.to_le_bytes());
            (7u8, payload)
        }
        NodeKind::Match {
            variants,
            forwarded_types,
            output_types,
            ..
        } => {
            encode_type(&mut payload, &Type::Sum(variants.clone()));
            encode_type_slice(&mut payload, forwarded_types);
            encode_type_slice(&mut payload, output_types);
            (8u8, payload)
        }
        // v0.9a: branch count, then each branch's input and output type lists. The branch
        // regions follow in `child_regions()` order, i.e. branch index order (not sorted):
        // branch order fixes output order.
        NodeKind::Par {
            branch_inputs,
            branch_outputs,
            ..
        } => {
            payload.extend_from_slice(&(branch_inputs.len() as u32).to_le_bytes());
            for (ins, outs) in branch_inputs.iter().zip(branch_outputs.iter()) {
                encode_type_slice(&mut payload, ins);
                encode_type_slice(&mut payload, outs);
            }
            (11u8, payload)
        }
        // v0.9b: target hash, argument types, then the target's effect mask (as `Call`,
        // without result types: a task returns `()`).
        NodeKind::Spawn {
            target,
            arg_types,
            effects,
        } => {
            payload.extend_from_slice(&target.0);
            encode_type_slice(&mut payload, arg_types);
            payload.extend_from_slice(&effects.bits().to_le_bytes());
            (12u8, payload)
        }
        // v0.13: op index, then the message type. Contract identity is the op name plus the
        // content hash of `T`, so two `chan_send_t` nodes over different `T`s hash apart.
        NodeKind::ChanTyped { op, msg_ty } => {
            payload.push(op.index() as u8);
            // v0.14: the event sources carry static data after the op code (arm, then the pin
            // or panel). Ops 0-6 have none, so their bytes (and every v0.13 hash) are unchanged.
            for word in chan_typed_static_words(*op) {
                payload.extend_from_slice(&word.to_le_bytes());
            }
            encode_type(&mut payload, msg_ty);
            (13u8, payload)
        }
    }
}

fn encode_region(
    work: &Program,
    region_id: RegionId,
    rank: &BTreeMap<NodeId, u32>,
    region_bytes: &BTreeMap<RegionId, Vec<u8>>,
) -> Vec<u8> {
    let reg = &work.regions[&region_id];
    let mut out = Vec::new();

    encode_type_slice(&mut out, &reg.args);
    encode_type_slice(&mut out, &reg.results);

    out.extend_from_slice(&(reg.nodes.len() as u32).to_le_bytes());

    for (dst_rank, &nid) in reg.nodes.iter().enumerate() {
        let node = &work.nodes[&nid];
        let (kind_tag, payload) = encode_node_syntax(node);
        out.push(kind_tag);
        out.extend_from_slice(&payload);

        for child_rid in node.child_regions() {
            out.extend_from_slice(&region_bytes[&child_rid]);
        }

        out.extend_from_slice(&(node.inputs.len() as u32).to_le_bytes());
        for (dst_port, &src) in node.inputs.iter().enumerate() {
            encode_edge(&mut out, src, rank, 0u8, dst_rank as u32, dst_port as u16);
        }
    }

    out.extend_from_slice(&(reg.result_srcs.len() as u32).to_le_bytes());
    for (res_idx, &src) in reg.result_srcs.iter().enumerate() {
        encode_edge(&mut out, src, rank, 1u8, res_idx as u32, 0u16);
    }

    out
}

fn encode_type_slice(out: &mut Vec<u8>, types: &[Type]) {
    out.extend_from_slice(&(types.len() as u32).to_le_bytes());
    for ty in types {
        encode_type(out, ty);
    }
}

fn encode_type(out: &mut Vec<u8>, ty: &Type) {
    match ty {
        Type::I64 => out.push(0u8),
        Type::Bool => out.push(1u8),
        Type::Str => out.push(2u8),
        Type::Bytes => out.push(4u8),
        Type::Buf => out.push(7u8),
        Type::Cap(res) => match res.wire_repr() {
            CapWire::Simple(code) => {
                out.push(3u8);
                out.push(code);
            }
            CapWire::Parameterized { family, param } => {
                out.push(6u8);
                out.push(family);
                out.extend_from_slice(&param.to_le_bytes());
            }
            CapWire::Typed { family, ty } => {
                out.push(8u8);
                out.push(family);
                encode_type(out, &ty);
            }
        },
        Type::Sum(variants) => {
            out.push(5u8);
            out.extend_from_slice(&(variants.len() as u32).to_le_bytes());
            for fields in variants {
                encode_type_slice(out, fields);
            }
        }
    }
}

/// The static data of an event-source op as wire words: `arm`, then the pin or panel if any.
fn chan_typed_static_words(op: ChanTypedOp) -> Vec<u16> {
    let mut words = Vec::new();
    if let Some(arm) = op.arm() {
        words.push(arm);
    }
    if let Some(instance) = op.instance() {
        words.push(instance);
    }
    words
}

/// Content-addressed contract identity for a typed-channel op (`op` name + canonical hash of
/// `msg_ty`, so `chan_send_t` over different message types produce distinct IDs).
///
/// The v0.14 event sources hash their static data in after the type: the arm decides which
/// variant of `T` reaches the receiver and the pin or panel decides which hardware is
/// watched, so `gpio_watch_t` on arm 0 / pin 4 and on arm 1 / pin 5 are different contracts
/// for the purposes of imports, the CBOM and policy. The v0.13 ops have no static data, so
/// their identities are unchanged.
pub fn chan_typed_contract_id(op: ChanTypedOp, msg_ty: &Type) -> String {
    let mut buf = Vec::new();
    encode_type(&mut buf, msg_ty);
    for word in chan_typed_static_words(op) {
        buf.extend_from_slice(&word.to_le_bytes());
    }
    let hash = blake3::hash(&buf);
    format!("{}#{}", op.base_contract_id(), hash.to_hex())
}

fn encode_edge(
    out: &mut Vec<u8>,
    src: SrcPort,
    rank: &BTreeMap<NodeId, u32>,
    dst_kind_tag: u8,
    dst_rank_or_result_idx: u32,
    dst_port: u16,
) {
    match src {
        SrcPort::RegionArg(_, arg_idx) => {
            out.push(0u8);
            out.extend_from_slice(&(arg_idx as u32).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
        }
        SrcPort::NodeOut(src_nid, src_port) => {
            out.push(1u8);
            out.extend_from_slice(&rank[&src_nid].to_le_bytes());
            out.extend_from_slice(&src_port.to_le_bytes());
        }
    }
    out.push(dst_kind_tag);
    out.extend_from_slice(&dst_rank_or_result_idx.to_le_bytes());
    out.extend_from_slice(&dst_port.to_le_bytes());
}

struct ByteCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ByteCursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], DecodeError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(DecodeError::UnexpectedEof)?;
        if end > self.buf.len() {
            return Err(DecodeError::UnexpectedEof);
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn read_u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.read_slice(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, DecodeError> {
        let s = self.read_slice(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, DecodeError> {
        let s = self.read_slice(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, DecodeError> {
        let s = self.read_slice(8)?;
        Ok(u64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn read_i64(&mut self) -> Result<i64, DecodeError> {
        let s = self.read_slice(8)?;
        Ok(i64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn read_bytes_32(&mut self) -> Result<[u8; 32], DecodeError> {
        let s = self.read_slice(32)?;
        let mut out = [0u8; 32];
        out.copy_from_slice(s);
        Ok(out)
    }

    fn read_len_prefixed_bytes(&mut self) -> Result<Vec<u8>, DecodeError> {
        let len = self.read_u32()? as usize;
        if len > self.remaining() {
            return Err(DecodeError::UnexpectedEof);
        }
        Ok(self.read_slice(len)?.to_vec())
    }

    fn read_utf8_string(&mut self) -> Result<String, DecodeError> {
        let len = self.read_u32()? as usize;
        if len > self.remaining() {
            return Err(DecodeError::UnexpectedEof);
        }
        let s = self.read_slice(len)?;
        std::str::from_utf8(s)
            .map(str::to_string)
            .map_err(|_| DecodeError::InvalidUtf8)
    }
}

/// Decodes committed canonical object bytes into a `Program` with defensive DoS bounds.
pub fn decode_canonical_bytes(hash_version: u32, bytes: &[u8]) -> Result<Program, DecodeError> {
    if hash_version != HASH_FORMAT_VERSION {
        return Err(DecodeError::UnsupportedHashVersion {
            found: hash_version,
            expected: HASH_FORMAT_VERSION,
        });
    }
    decode_canonical_v2(bytes)
}

/// Decodes canonical bytes, runs `check_commit`, re-canonicalizes, and enforces fixed-point
/// byte equality (`canonical_bytes == bytes`) so non-canonical objects cannot slip through.
pub fn decode_and_verify_canonical(
    hash_version: u32,
    bytes: &[u8],
) -> Result<CommittedProgram, DecodeError> {
    let prog = decode_canonical_bytes(hash_version, bytes)?;
    let committed = canonicalize_and_hash(&prog)?;
    if committed.canonical_bytes != bytes {
        return Err(DecodeError::NonCanonical(
            "decoded program did not reproduce identical canonical bytes".to_string(),
        ));
    }
    Ok(committed)
}

/// Encodes `prog` in the check grammar. Does not run `check_commit`.
///
/// Only in-memory map integrity that the tree wire format cannot represent is rejected.
/// Holes, cycles, dead nodes, and ill-typed edges encode cleanly.
pub fn encode_check_bytes(prog: &Program) -> Result<Vec<u8>, CheckError> {
    validate_check_program(prog)?;
    let mut out = Vec::new();
    out.extend_from_slice(CHECK_DOMAIN_TAG);
    out.extend_from_slice(&prog.declared_effects.bits().to_le_bytes());
    encode_check_region(prog, prog.body, &mut out)?;
    Ok(out)
}

/// Decodes check-encoding bytes into a `Program`. Holes and non-topological edges are kept.
pub fn decode_check_bytes(format_version: u32, bytes: &[u8]) -> Result<Program, DecodeError> {
    if format_version != CHECK_FORMAT_VERSION {
        return Err(DecodeError::UnsupportedHashVersion {
            found: format_version,
            expected: CHECK_FORMAT_VERSION,
        });
    }
    decode_object(bytes, DecodeMode::Check)
}

/// Decodes check-encoding bytes and runs `check_commit`.
pub fn check_encoded_bytes(format_version: u32, bytes: &[u8]) -> Result<EffectMask, DecodeError> {
    let prog = decode_check_bytes(format_version, bytes)?;
    Ok(check_commit(&prog)?)
}

fn count_overflow(kind: &str, n: usize, limit: usize) -> Result<(), CheckError> {
    if n > limit {
        Err(CheckError::Structural(format!(
            "{kind} count {n} exceeds wire limit {limit}"
        )))
    } else {
        Ok(())
    }
}

fn validate_check_program(prog: &Program) -> Result<(), CheckError> {
    let body = prog
        .regions
        .get(&prog.body)
        .ok_or(CheckError::MissingRegion(prog.body))?;
    if body.parent.is_some() {
        return Err(CheckError::Structural(
            "root region must have parent == None".to_string(),
        ));
    }

    let mut seen_regions = BTreeSet::new();
    let mut seen_nodes = BTreeSet::new();
    let mut stack = vec![prog.body];
    seen_regions.insert(prog.body);

    while let Some(rid) = stack.pop() {
        let reg = prog
            .regions
            .get(&rid)
            .ok_or(CheckError::MissingRegion(rid))?;
        if reg.id != rid {
            return Err(CheckError::Structural(format!(
                "region map key {rid:?} does not match Region::id {:?}",
                reg.id
            )));
        }
        count_overflow("region args", reg.args.len(), u32::MAX as usize)?;
        count_overflow("region results", reg.results.len(), u32::MAX as usize)?;
        count_overflow("region nodes", reg.nodes.len(), u32::MAX as usize)?;
        count_overflow("region results", reg.results.len(), u16::MAX as usize)?;
        count_overflow("region args", reg.args.len(), u16::MAX as usize)?;

        let mut rank = BTreeMap::new();
        for (i, &nid) in reg.nodes.iter().enumerate() {
            let node = prog.nodes.get(&nid).ok_or(CheckError::MissingNode(nid))?;
            if node.id != nid {
                return Err(CheckError::Structural(format!(
                    "node map key {nid:?} does not match Node::id {:?}",
                    node.id
                )));
            }
            if node.region != rid {
                return Err(CheckError::Structural(format!(
                    "node {nid:?} belongs to {:?} but appears in region {rid:?}",
                    node.region
                )));
            }
            if !seen_nodes.insert(nid) {
                return Err(CheckError::Structural(format!(
                    "duplicate node {nid:?} in region tree"
                )));
            }
            if rank.insert(nid, i as u32).is_some() {
                return Err(CheckError::Structural(format!(
                    "duplicate node {nid:?} in region {rid:?}"
                )));
            }
        }
        for &nid in &reg.nodes {
            let node = prog.nodes.get(&nid).ok_or(CheckError::MissingNode(nid))?;
            count_overflow("node inputs", node.inputs.len(), u32::MAX as usize)?;
            count_overflow("node inputs", node.inputs.len(), u16::MAX as usize)?;
            for &src in &node.inputs {
                check_src_local(prog, rid, src, &rank)?;
            }
            for child in node.child_regions() {
                if !prog.regions.contains_key(&child) {
                    return Err(CheckError::MissingRegion(child));
                }
                if !seen_regions.insert(child) {
                    return Err(CheckError::Structural(format!(
                        "duplicate or shared region {child:?}"
                    )));
                }
                stack.push(child);
            }
        }
        for &src in &reg.result_srcs {
            check_src_local(prog, rid, src, &rank)?;
        }
    }

    for &rid in prog.regions.keys() {
        if !seen_regions.contains(&rid) {
            return Err(CheckError::Structural(format!(
                "orphan region {rid:?} unreachable from root {:?}",
                prog.body
            )));
        }
    }
    for &nid in prog.nodes.keys() {
        if !seen_nodes.contains(&nid) {
            return Err(CheckError::Structural(format!(
                "orphan node {nid:?} not owned by any reachable region"
            )));
        }
    }
    Ok(())
}

fn check_src_local(
    prog: &Program,
    rid: RegionId,
    src: SrcPort,
    rank: &BTreeMap<NodeId, u32>,
) -> Result<(), CheckError> {
    match src {
        SrcPort::RegionArg(sr, idx) => {
            if sr != rid {
                return Err(CheckError::CrossRegionEdge {
                    src,
                    src_region: sr,
                    dst: crate::ir::DstPort::RegionResult(rid, 0),
                    dst_region: rid,
                });
            }
            let reg = prog.regions.get(&sr).ok_or(CheckError::MissingRegion(sr))?;
            if (idx as usize) >= reg.args.len() {
                return Err(CheckError::Structural(format!(
                    "region arg {idx} out of bounds for {sr:?}"
                )));
            }
            Ok(())
        }
        SrcPort::NodeOut(nid, _) => {
            let node = prog.nodes.get(&nid).ok_or(CheckError::MissingNode(nid))?;
            if node.region != rid || !rank.contains_key(&nid) {
                return Err(CheckError::CrossRegionEdge {
                    src,
                    src_region: node.region,
                    dst: crate::ir::DstPort::RegionResult(rid, 0),
                    dst_region: rid,
                });
            }
            Ok(())
        }
    }
}

fn encode_check_region(prog: &Program, rid: RegionId, out: &mut Vec<u8>) -> Result<(), CheckError> {
    let reg = prog
        .regions
        .get(&rid)
        .ok_or(CheckError::MissingRegion(rid))?;
    encode_type_slice(out, &reg.args);
    encode_type_slice(out, &reg.results);
    out.extend_from_slice(&(reg.nodes.len() as u32).to_le_bytes());

    let mut rank = BTreeMap::new();
    for (i, &nid) in reg.nodes.iter().enumerate() {
        rank.insert(nid, i as u32);
    }
    for (dst_rank, &nid) in reg.nodes.iter().enumerate() {
        let node = prog.nodes.get(&nid).ok_or(CheckError::MissingNode(nid))?;
        let (kind_tag, payload) = encode_node_syntax(node);
        out.push(kind_tag);
        out.extend_from_slice(&payload);
        for child in node.child_regions() {
            encode_check_region(prog, child, out)?;
        }
        out.extend_from_slice(&(node.inputs.len() as u32).to_le_bytes());
        for (dst_port, &src) in node.inputs.iter().enumerate() {
            encode_edge(out, src, &rank, 0u8, dst_rank as u32, dst_port as u16);
        }
    }
    out.extend_from_slice(&(reg.result_srcs.len() as u32).to_le_bytes());
    for (res_idx, &src) in reg.result_srcs.iter().enumerate() {
        encode_edge(out, src, &rank, 1u8, res_idx as u32, 0u16);
    }
    Ok(())
}

fn decode_canonical_v2(bytes: &[u8]) -> Result<Program, DecodeError> {
    decode_object(bytes, DecodeMode::Canonical)
}

fn decode_object(bytes: &[u8], mode: DecodeMode) -> Result<Program, DecodeError> {
    let domain = match mode {
        DecodeMode::Canonical => HASH_DOMAIN_TAG,
        DecodeMode::Check => CHECK_DOMAIN_TAG,
    };
    let mut cursor = ByteCursor::new(bytes);
    if cursor.remaining() < domain.len() {
        return Err(DecodeError::InvalidDomainTag);
    }
    let tag = cursor.read_slice(domain.len())?;
    if tag != domain {
        return Err(DecodeError::InvalidDomainTag);
    }

    let effects_bits = cursor.read_u64()?;
    if (effects_bits & !EffectMask::ALL_KNOWN_BITS) != 0 {
        return Err(DecodeError::InvalidEffectBits(effects_bits));
    }

    let mut prog = Program {
        declared_effects: EffectMask(effects_bits),
        body: RegionId(0),
        regions: BTreeMap::new(),
        nodes: BTreeMap::new(),
        next_region_id: 0,
        next_node_id: 0,
    };

    let body = decode_region(&mut cursor, &mut prog, None, 0, mode)?;
    prog.body = body;
    if cursor.remaining() != 0 {
        return Err(DecodeError::TrailingBytes {
            remaining: cursor.remaining(),
        });
    }
    Ok(prog)
}

fn decode_type_slice(cursor: &mut ByteCursor<'_>, depth: usize) -> Result<Vec<Type>, DecodeError> {
    let len = cursor.read_u32()? as usize;
    if len > MAX_DECODE_PORTS {
        return Err(DecodeError::ResourceLimitExceeded {
            kind: "port/type slice",
            count: MAX_DECODE_PORTS,
        });
    }
    // Each encoded Type is at least 1 byte; check remaining before allocating.
    if len > cursor.remaining() {
        return Err(DecodeError::UnexpectedEof);
    }
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        out.push(decode_type(cursor, depth)?);
    }
    Ok(out)
}

fn decode_type(cursor: &mut ByteCursor<'_>, depth: usize) -> Result<Type, DecodeError> {
    if depth > MAX_DECODE_TYPE_DEPTH {
        return Err(DecodeError::NestingLimitExceeded {
            kind: "type",
            limit: MAX_DECODE_TYPE_DEPTH,
        });
    }
    match cursor.read_u8()? {
        0 => Ok(Type::I64),
        1 => Ok(Type::Bool),
        2 => Ok(Type::Str),
        3 => {
            let code = cursor.read_u8()?;
            ResourceId::from_simple_wire(code)
                .map(Type::Cap)
                .ok_or(DecodeError::UnknownResourceCode(code))
        }
        6 => {
            let family = cursor.read_u8()?;
            let param = cursor.read_u16()?;
            ResourceId::from_param_wire(family, param)
                .map(Type::Cap)
                .ok_or(DecodeError::UnknownParamResource { family, param })
        }
        8 => {
            let family = cursor.read_u8()?;
            let ty = decode_type(cursor, depth + 1)?;
            ResourceId::from_typed_wire(family, &ty)
                .map(Type::Cap)
                .ok_or(DecodeError::UnknownParamResource { family, param: 0 })
        }
        4 => Ok(Type::Bytes),
        7 => Ok(Type::Buf),
        5 => {
            let var_count = cursor.read_u32()? as usize;
            if var_count == 0 {
                return Err(DecodeError::InvalidEdge(
                    "sum type must have at least 1 variant".to_string(),
                ));
            }
            if var_count > u16::MAX as usize {
                return Err(DecodeError::ResourceLimitExceeded {
                    kind: "sum variants",
                    count: u16::MAX as usize,
                });
            }
            // Each variant starts with a u32 slice length (4 bytes minimum).
            if var_count.saturating_mul(4) > cursor.remaining() {
                return Err(DecodeError::UnexpectedEof);
            }
            let mut variants = Vec::with_capacity(var_count);
            for _ in 0..var_count {
                variants.push(decode_type_slice(cursor, depth + 1)?);
            }
            Ok(Type::Sum(variants))
        }
        other => Err(DecodeError::UnknownTypeTag(other)),
    }
}

fn decode_edge(
    cursor: &mut ByteCursor<'_>,
    rid: RegionId,
    reg_args: &[Type],
    rank_to_nid: &[NodeId],
    expected_dst_kind: u8,
    expected_dst_idx: u32,
    expected_dst_port: u16,
) -> Result<SrcPort, DecodeError> {
    let src_kind = cursor.read_u8()?;
    let src_idx = cursor.read_u32()?;
    let src_port = cursor.read_u16()?;
    let dst_kind = cursor.read_u8()?;
    let dst_idx = cursor.read_u32()?;
    let dst_port = cursor.read_u16()?;

    if dst_kind != expected_dst_kind || dst_idx != expected_dst_idx || dst_port != expected_dst_port
    {
        return Err(DecodeError::InvalidEdge(format!(
            "expected dst ({expected_dst_kind}, {expected_dst_idx}, {expected_dst_port}), got ({dst_kind}, {dst_idx}, {dst_port})"
        )));
    }

    match src_kind {
        0 => {
            if src_port != 0 || (src_idx as usize) >= reg_args.len() {
                return Err(DecodeError::InvalidEdge(format!(
                    "invalid region arg source ({src_idx}, {src_port}) for {} args",
                    reg_args.len()
                )));
            }
            Ok(SrcPort::RegionArg(rid, src_idx as u16))
        }
        1 => {
            let src_nid = rank_to_nid.get(src_idx as usize).copied().ok_or_else(|| {
                DecodeError::InvalidEdge(format!(
                    "invalid or non-topological node source rank {src_idx} (ready ranks={})",
                    rank_to_nid.len()
                ))
            })?;
            Ok(SrcPort::NodeOut(src_nid, src_port))
        }
        other => Err(DecodeError::InvalidEdge(format!(
            "unknown edge src_kind {other}"
        ))),
    }
}

fn decode_region(
    cursor: &mut ByteCursor<'_>,
    prog: &mut Program,
    parent: Option<NodeId>,
    depth: usize,
    mode: DecodeMode,
) -> Result<RegionId, DecodeError> {
    if depth > MAX_DECODE_REGION_DEPTH {
        return Err(DecodeError::NestingLimitExceeded {
            kind: "region",
            limit: MAX_DECODE_REGION_DEPTH,
        });
    }
    if (prog.next_region_id as usize) >= MAX_DECODE_REGIONS {
        return Err(DecodeError::ResourceLimitExceeded {
            kind: "region",
            count: MAX_DECODE_REGIONS,
        });
    }
    let rid = RegionId(prog.next_region_id);
    prog.next_region_id += 1;

    let args = decode_type_slice(cursor, 0)?;
    let results = decode_type_slice(cursor, 0)?;
    let node_count = cursor.read_u32()? as usize;
    if node_count > MAX_DECODE_NODES
        || prog.nodes.len().saturating_add(node_count) > MAX_DECODE_NODES
    {
        return Err(DecodeError::ResourceLimitExceeded {
            kind: "node",
            count: MAX_DECODE_NODES,
        });
    }
    // Each encoded node has at least 1 byte kind_tag + 4 bytes inputs len = 5 bytes.
    if node_count.saturating_mul(5) > cursor.remaining() {
        return Err(DecodeError::UnexpectedEof);
    }

    let mut rank_to_nid = Vec::with_capacity(node_count);
    if mode == DecodeMode::Check {
        if (prog.next_node_id as usize).saturating_add(node_count) > MAX_DECODE_NODES {
            return Err(DecodeError::ResourceLimitExceeded {
                kind: "node",
                count: MAX_DECODE_NODES,
            });
        }
        for _ in 0..node_count {
            let nid = NodeId(prog.next_node_id);
            prog.next_node_id =
                prog.next_node_id
                    .checked_add(1)
                    .ok_or(DecodeError::ResourceLimitExceeded {
                        kind: "node",
                        count: MAX_DECODE_NODES,
                    })?;
            rank_to_nid.push(nid);
        }
    }
    for dst_rank in 0..node_count {
        if mode == DecodeMode::Canonical && prog.nodes.len() >= MAX_DECODE_NODES {
            return Err(DecodeError::ResourceLimitExceeded {
                kind: "node",
                count: MAX_DECODE_NODES,
            });
        }
        let nid = if mode == DecodeMode::Check {
            rank_to_nid[dst_rank]
        } else {
            let nid = NodeId(prog.next_node_id);
            prog.next_node_id =
                prog.next_node_id
                    .checked_add(1)
                    .ok_or(DecodeError::ResourceLimitExceeded {
                        kind: "node",
                        count: MAX_DECODE_NODES,
                    })?;
            nid
        };

        let kind_tag = cursor.read_u8()?;
        let kind = match kind_tag {
            0 => {
                let lit = match cursor.read_u8()? {
                    0 => Lit::I64(cursor.read_i64()?),
                    1 => match cursor.read_u8()? {
                        0 => Lit::Bool(false),
                        1 => Lit::Bool(true),
                        other => return Err(DecodeError::InvalidBool(other)),
                    },
                    2 => Lit::Str(cursor.read_utf8_string()?),
                    3 => Lit::Bytes(cursor.read_len_prefixed_bytes()?),
                    other => return Err(DecodeError::UnknownLitTag(other)),
                };
                NodeKind::Const(lit)
            }
            1 => {
                let code = cursor.read_u8()?;
                let op = PrimOp::from_wire_code(code).ok_or(DecodeError::UnknownPrimOp(code))?;
                NodeKind::PrimOp(op)
            }
            2 => {
                let cid = cursor.read_utf8_string()?;
                let id =
                    BedrockId::from_contract_id(&cid).ok_or(DecodeError::UnknownContractId(cid))?;
                NodeKind::BedrockCall(id)
            }
            3 => {
                let forwarded_types = decode_type_slice(cursor, 0)?;
                let output_types = decode_type_slice(cursor, 0)?;
                let b0 = decode_region(cursor, prog, Some(nid), depth + 1, mode)?;
                let b1 = decode_region(cursor, prog, Some(nid), depth + 1, mode)?;
                NodeKind::Gamma {
                    branches: [b0, b1],
                    forwarded_types,
                    output_types,
                }
            }
            4 => {
                let loop_types = decode_type_slice(cursor, 0)?;
                let body = decode_region(cursor, prog, Some(nid), depth + 1, mode)?;
                NodeKind::Theta { body, loop_types }
            }
            5 => {
                if mode == DecodeMode::Canonical {
                    return Err(DecodeError::ForbiddenHole);
                }
                NodeKind::Hole(decode_type(cursor, 0)?)
            }
            6 => {
                let target = SubgraphHash(cursor.read_bytes_32()?);
                let arg_types = decode_type_slice(cursor, 0)?;
                let result_types = decode_type_slice(cursor, 0)?;
                let effects_bits = cursor.read_u64()?;
                if (effects_bits & !EffectMask::ALL_KNOWN_BITS) != 0 {
                    return Err(DecodeError::InvalidEffectBits(effects_bits));
                }
                NodeKind::Call {
                    target,
                    arg_types,
                    result_types,
                    effects: EffectMask(effects_bits),
                }
            }
            12 => {
                let target = SubgraphHash(cursor.read_bytes_32()?);
                let arg_types = decode_type_slice(cursor, 0)?;
                let effects_bits = cursor.read_u64()?;
                if (effects_bits & !EffectMask::ALL_KNOWN_BITS) != 0 {
                    return Err(DecodeError::InvalidEffectBits(effects_bits));
                }
                NodeKind::Spawn {
                    target,
                    arg_types,
                    effects: EffectMask(effects_bits),
                }
            }
            7 => {
                let ty = decode_type(cursor, 0)?;
                let Type::Sum(variants) = ty else {
                    return Err(DecodeError::InvalidEdge(
                        "inject payload must encode a sum type".to_string(),
                    ));
                };
                let tag = cursor.read_u16()?;
                if (tag as usize) >= variants.len() {
                    return Err(DecodeError::InvalidEdge(format!(
                        "inject tag {tag} out of bounds for {} variants",
                        variants.len()
                    )));
                }
                NodeKind::Inject { variants, tag }
            }
            8 => {
                let ty = decode_type(cursor, 0)?;
                let Type::Sum(variants) = ty else {
                    return Err(DecodeError::InvalidEdge(
                        "match payload must encode a sum type".to_string(),
                    ));
                };
                let forwarded_types = decode_type_slice(cursor, 0)?;
                let output_types = decode_type_slice(cursor, 0)?;
                let mut arms = Vec::with_capacity(variants.len());
                for _ in 0..variants.len() {
                    arms.push(decode_region(cursor, prog, Some(nid), depth + 1, mode)?);
                }
                NodeKind::Match {
                    variants,
                    arms,
                    forwarded_types,
                    output_types,
                }
            }
            9 => {
                let cid = cursor.read_utf8_string()?;
                let op =
                    PeriphOp::from_contract_id(&cid).ok_or(DecodeError::UnknownContractId(cid))?;
                let param = cursor.read_u16()?;
                NodeKind::PeriphCall { op, param }
            }
            10 => NodeKind::Seq {
                types: decode_type_slice(cursor, 0)?,
            },
            11 => {
                let count = cursor.read_u32()? as usize;
                if count == 0 || count > MAX_PAR_BRANCHES {
                    return Err(DecodeError::NonCanonical(format!(
                        "par branch count {count} outside 1..={MAX_PAR_BRANCHES}"
                    )));
                }
                let mut branch_inputs = Vec::with_capacity(count);
                let mut branch_outputs = Vec::with_capacity(count);
                for _ in 0..count {
                    branch_inputs.push(decode_type_slice(cursor, 0)?);
                    branch_outputs.push(decode_type_slice(cursor, 0)?);
                }
                let mut branches = Vec::with_capacity(count);
                for _ in 0..count {
                    branches.push(decode_region(cursor, prog, Some(nid), depth + 1, mode)?);
                }
                NodeKind::Par {
                    branches,
                    branch_inputs,
                    branch_outputs,
                }
            }
            13 => {
                let op_byte = cursor.read_u8()?;
                let mut words = [0u16; 2];
                for w in words
                    .iter_mut()
                    .take(ChanTypedOp::static_words_for_index(op_byte as usize))
                {
                    *w = cursor.read_u16()?;
                }
                let op = ChanTypedOp::from_index(op_byte as usize, words[0], words[1]).ok_or_else(
                    || DecodeError::NonCanonical(format!("unknown ChanTyped op {op_byte}")),
                )?;
                let msg_ty = decode_type(cursor, 0)?;
                NodeKind::ChanTyped { op, msg_ty }
            }
            other => return Err(DecodeError::UnknownNodeKind(other)),
        };

        let input_count = cursor.read_u32()? as usize;
        if input_count > MAX_DECODE_PORTS {
            return Err(DecodeError::ResourceLimitExceeded {
                kind: "node inputs",
                count: MAX_DECODE_PORTS,
            });
        }
        // Each encoded edge is fixed 14 bytes (1+4+2+1+4+2).
        if input_count.saturating_mul(14) > cursor.remaining() {
            return Err(DecodeError::UnexpectedEof);
        }
        let mut inputs = Vec::with_capacity(input_count);
        for port_idx in 0..input_count {
            inputs.push(decode_edge(
                cursor,
                rid,
                &args,
                &rank_to_nid,
                0u8,
                dst_rank as u32,
                port_idx as u16,
            )?);
        }

        prog.nodes.insert(
            nid,
            Node {
                id: nid,
                region: rid,
                kind,
                inputs,
            },
        );
        if mode == DecodeMode::Canonical {
            rank_to_nid.push(nid);
        }
    }

    let res_count = cursor.read_u32()? as usize;
    if res_count != results.len() {
        return Err(DecodeError::InvalidEdge(format!(
            "region {rid:?} result_srcs len {res_count} != results len {}",
            results.len()
        )));
    }
    if res_count.saturating_mul(14) > cursor.remaining() {
        return Err(DecodeError::UnexpectedEof);
    }
    let mut result_srcs = Vec::with_capacity(res_count);
    for res_idx in 0..res_count {
        result_srcs.push(decode_edge(
            cursor,
            rid,
            &args,
            &rank_to_nid,
            1u8,
            res_idx as u32,
            0u16,
        )?);
    }

    prog.regions.insert(
        rid,
        Region {
            id: rid,
            parent,
            args,
            results,
            nodes: rank_to_nid,
            result_srcs,
        },
    );
    Ok(rid)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_sub_siblings(sub1_first: bool, flip_ids: bool) -> Program {
        let mut prog = Program::new_with_holes(
            EffectMask::PURE,
            vec![Type::I64, Type::I64],
            vec![Type::I64, Type::I64],
        );
        let body = prog.body;
        prog.nodes.clear();

        let (id1, id2) = if flip_ids {
            (NodeId(42), NodeId(7))
        } else {
            (NodeId(10), NodeId(11))
        };

        let n_ab = Node {
            id: id1,
            region: body,
            kind: NodeKind::PrimOp(PrimOp::Sub),
            inputs: vec![SrcPort::RegionArg(body, 0), SrcPort::RegionArg(body, 1)],
        };
        let n_ba = Node {
            id: id2,
            region: body,
            kind: NodeKind::PrimOp(PrimOp::Sub),
            inputs: vec![SrcPort::RegionArg(body, 1), SrcPort::RegionArg(body, 0)],
        };
        prog.nodes.insert(id1, n_ab);
        prog.nodes.insert(id2, n_ba);

        let reg = prog.regions.get_mut(&body).unwrap();
        reg.nodes = if sub1_first {
            vec![id1, id2]
        } else {
            vec![id2, id1]
        };
        reg.result_srcs = vec![SrcPort::NodeOut(id1, 0), SrcPort::NodeOut(id2, 0)];
        prog
    }

    #[test]
    fn sub_siblings_in_opposite_orders_produce_identical_hash() {
        let p1 = make_sub_siblings(true, false);
        let p2 = make_sub_siblings(false, true);

        let c1 = canonicalize_and_hash(&p1).expect("p1 hashes");
        let c2 = canonicalize_and_hash(&p2).expect("p2 hashes");

        assert_eq!(c1.canonical_bytes, c2.canonical_bytes);
        assert_eq!(c1.hash, c2.hash);
    }

    #[test]
    fn sub_ab_vs_sub_ba_alone_hash_differently() {
        let make_single = |swap: bool| {
            let mut prog = Program::new_with_holes(
                EffectMask::PURE,
                vec![Type::I64, Type::I64],
                vec![Type::I64],
            );
            let body = prog.body;
            prog.nodes.clear();
            let id = NodeId(0);
            let inputs = if swap {
                vec![SrcPort::RegionArg(body, 1), SrcPort::RegionArg(body, 0)]
            } else {
                vec![SrcPort::RegionArg(body, 0), SrcPort::RegionArg(body, 1)]
            };
            prog.nodes.insert(
                id,
                Node {
                    id,
                    region: body,
                    kind: NodeKind::PrimOp(PrimOp::Sub),
                    inputs,
                },
            );
            let reg = prog.regions.get_mut(&body).unwrap();
            reg.nodes = vec![id];
            reg.result_srcs = vec![SrcPort::NodeOut(id, 0)];
            prog
        };

        let c_ab = canonicalize_and_hash(&make_single(false)).unwrap();
        let c_ba = canonicalize_and_hash(&make_single(true)).unwrap();
        assert_ne!(c_ab.hash, c_ba.hash);
        assert_ne!(c_ab.canonical_bytes, c_ba.canonical_bytes);
    }

    #[test]
    fn fixed_point_cse_merges_duplicate_consts_and_primops() {
        // Build: k1=Const(1), k2=Const(1), a1=Add(arg0, k1), a2=Add(arg0, k2), res=Mul(a1, a2)
        let mut prog = Program::new_with_holes(EffectMask::PURE, vec![Type::I64], vec![Type::I64]);
        let body = prog.body;
        prog.nodes.clear();

        let k1 = NodeId(10);
        let k2 = NodeId(20);
        let a1 = NodeId(30);
        let a2 = NodeId(40);
        let m = NodeId(50);

        prog.nodes.insert(
            k1,
            Node {
                id: k1,
                region: body,
                kind: NodeKind::Const(Lit::I64(1)),
                inputs: vec![],
            },
        );
        prog.nodes.insert(
            k2,
            Node {
                id: k2,
                region: body,
                kind: NodeKind::Const(Lit::I64(1)),
                inputs: vec![],
            },
        );
        prog.nodes.insert(
            a1,
            Node {
                id: a1,
                region: body,
                kind: NodeKind::PrimOp(PrimOp::Add),
                inputs: vec![SrcPort::RegionArg(body, 0), SrcPort::NodeOut(k1, 0)],
            },
        );
        prog.nodes.insert(
            a2,
            Node {
                id: a2,
                region: body,
                kind: NodeKind::PrimOp(PrimOp::Add),
                inputs: vec![SrcPort::RegionArg(body, 0), SrcPort::NodeOut(k2, 0)],
            },
        );
        prog.nodes.insert(
            m,
            Node {
                id: m,
                region: body,
                kind: NodeKind::PrimOp(PrimOp::Mul),
                inputs: vec![SrcPort::NodeOut(a1, 0), SrcPort::NodeOut(a2, 0)],
            },
        );
        let reg = prog.regions.get_mut(&body).unwrap();
        reg.nodes = vec![k1, k2, a1, a2, m];
        reg.result_srcs = vec![SrcPort::NodeOut(m, 0)];

        let committed_dup = canonicalize_and_hash(&prog).unwrap();
        assert_eq!(committed_dup.program.nodes.len(), 3); // k1, a1, m

        // Compare against minimal hand-deduplicated graph
        let mut min_prog =
            Program::new_with_holes(EffectMask::PURE, vec![Type::I64], vec![Type::I64]);
        let mbody = min_prog.body;
        min_prog.nodes.clear();
        let mk = NodeId(0);
        let ma = NodeId(1);
        let mm = NodeId(2);
        min_prog.nodes.insert(
            mk,
            Node {
                id: mk,
                region: mbody,
                kind: NodeKind::Const(Lit::I64(1)),
                inputs: vec![],
            },
        );
        min_prog.nodes.insert(
            ma,
            Node {
                id: ma,
                region: mbody,
                kind: NodeKind::PrimOp(PrimOp::Add),
                inputs: vec![SrcPort::RegionArg(mbody, 0), SrcPort::NodeOut(mk, 0)],
            },
        );
        min_prog.nodes.insert(
            mm,
            Node {
                id: mm,
                region: mbody,
                kind: NodeKind::PrimOp(PrimOp::Mul),
                inputs: vec![SrcPort::NodeOut(ma, 0), SrcPort::NodeOut(ma, 0)],
            },
        );
        let mreg = min_prog.regions.get_mut(&mbody).unwrap();
        mreg.nodes = vec![mk, ma, mm];
        mreg.result_srcs = vec![SrcPort::NodeOut(mm, 0)];

        let committed_min = canonicalize_and_hash(&min_prog).unwrap();
        assert_eq!(committed_dup.hash, committed_min.hash);
        assert_eq!(committed_dup.canonical_bytes, committed_min.canonical_bytes);
    }

    #[test]
    fn dce_eliminates_dead_pure_nodes_and_pure_gamma_without_changing_hash() {
        let mut clean = Program::new_with_holes(EffectMask::PURE, vec![Type::I64], vec![Type::I64]);
        let cbody = clean.body;
        clean.nodes.clear();
        let ck = NodeId(0);
        let cadd = NodeId(1);
        clean.nodes.insert(
            ck,
            Node {
                id: ck,
                region: cbody,
                kind: NodeKind::Const(Lit::I64(5)),
                inputs: vec![],
            },
        );
        clean.nodes.insert(
            cadd,
            Node {
                id: cadd,
                region: cbody,
                kind: NodeKind::PrimOp(PrimOp::Add),
                inputs: vec![SrcPort::RegionArg(cbody, 0), SrcPort::NodeOut(ck, 0)],
            },
        );
        let creg = clean.regions.get_mut(&cbody).unwrap();
        creg.nodes = vec![ck, cadd];
        creg.result_srcs = vec![SrcPort::NodeOut(cadd, 0)];

        // Now build a noisy version with dead Const, dead PrimOp, and dead pure Gamma
        let mut noisy = clean.clone();
        noisy.next_node_id = 10;
        let dead_k = noisy.alloc_node_id();
        let dead_p = noisy.alloc_node_id();
        let dead_bool = noisy.alloc_node_id();
        let dead_g = noisy.alloc_node_id();
        let b0 = noisy.alloc_region_id();
        let b1 = noisy.alloc_region_id();
        let inner_dead_k = noisy.alloc_node_id();

        noisy.nodes.insert(
            dead_k,
            Node {
                id: dead_k,
                region: cbody,
                kind: NodeKind::Const(Lit::I64(999)),
                inputs: vec![],
            },
        );
        noisy.nodes.insert(
            dead_p,
            Node {
                id: dead_p,
                region: cbody,
                kind: NodeKind::PrimOp(PrimOp::Mul),
                inputs: vec![SrcPort::NodeOut(dead_k, 0), SrcPort::RegionArg(cbody, 0)],
            },
        );
        noisy.nodes.insert(
            dead_bool,
            Node {
                id: dead_bool,
                region: cbody,
                kind: NodeKind::Const(Lit::Bool(true)),
                inputs: vec![],
            },
        );
        noisy.nodes.insert(
            inner_dead_k,
            Node {
                id: inner_dead_k,
                region: b0,
                kind: NodeKind::Const(Lit::I64(123)),
                inputs: vec![],
            },
        );
        noisy.regions.insert(
            b0,
            Region {
                id: b0,
                parent: Some(dead_g),
                args: vec![Type::I64],
                results: vec![Type::I64],
                nodes: vec![inner_dead_k],
                result_srcs: vec![SrcPort::NodeOut(inner_dead_k, 0)],
            },
        );
        noisy.regions.insert(
            b1,
            Region {
                id: b1,
                parent: Some(dead_g),
                args: vec![Type::I64],
                results: vec![Type::I64],
                nodes: vec![],
                result_srcs: vec![SrcPort::RegionArg(b1, 0)],
            },
        );
        noisy.nodes.insert(
            dead_g,
            Node {
                id: dead_g,
                region: cbody,
                kind: NodeKind::Gamma {
                    branches: [b0, b1],
                    forwarded_types: vec![Type::I64],
                    output_types: vec![Type::I64],
                },
                inputs: vec![SrcPort::NodeOut(dead_bool, 0), SrcPort::NodeOut(dead_p, 0)],
            },
        );
        noisy
            .regions
            .get_mut(&cbody)
            .unwrap()
            .nodes
            .extend([dead_k, dead_p, dead_bool, dead_g]);

        let c_clean = canonicalize_and_hash(&clean).unwrap();
        let c_noisy = canonicalize_and_hash(&noisy).unwrap();
        assert_eq!(c_clean.hash, c_noisy.hash);
        assert_eq!(c_clean.canonical_bytes, c_noisy.canonical_bytes);
        assert_eq!(c_noisy.program.regions.len(), 1);
        assert_eq!(c_noisy.program.nodes.len(), 2);
    }

    #[test]
    fn identical_pure_gammas_tie_break_on_their_consumers() {
        // Two identical pure Gamma nodes fed by the same Bool & I64 inputs and feeding results 0 and 1.
        // Neither can be CSE'd (only Const/PrimOp are CSE'd) and both are ready with identical
        // structural keys; where their outputs go (result 0 vs result 1) orders them, so the
        // bytes do not depend on which node id feeds which result.
        let mut prog = Program::new_with_holes(
            EffectMask::PURE,
            vec![Type::Bool, Type::I64],
            vec![Type::I64, Type::I64],
        );
        let body = prog.body;
        prog.nodes.clear();

        let make_gamma = |prog: &mut Program| -> NodeId {
            let b0 = prog.alloc_region_id();
            let b1 = prog.alloc_region_id();
            let gid = prog.alloc_node_id();
            prog.regions.insert(
                b0,
                Region {
                    id: b0,
                    parent: Some(gid),
                    args: vec![Type::I64],
                    results: vec![Type::I64],
                    nodes: vec![],
                    result_srcs: vec![SrcPort::RegionArg(b0, 0)],
                },
            );
            prog.regions.insert(
                b1,
                Region {
                    id: b1,
                    parent: Some(gid),
                    args: vec![Type::I64],
                    results: vec![Type::I64],
                    nodes: vec![],
                    result_srcs: vec![SrcPort::RegionArg(b1, 0)],
                },
            );
            prog.nodes.insert(
                gid,
                Node {
                    id: gid,
                    region: body,
                    kind: NodeKind::Gamma {
                        branches: [b0, b1],
                        forwarded_types: vec![Type::I64],
                        output_types: vec![Type::I64],
                    },
                    inputs: vec![SrcPort::RegionArg(body, 0), SrcPort::RegionArg(body, 1)],
                },
            );
            gid
        };

        let g1 = make_gamma(&mut prog);
        let g2 = make_gamma(&mut prog);
        let reg = prog.regions.get_mut(&body).unwrap();
        reg.nodes = vec![g1, g2];
        reg.result_srcs = vec![SrcPort::NodeOut(g1, 0), SrcPort::NodeOut(g2, 0)];

        let a = canonicalize_and_hash(&prog).expect("tie broken by consumers");
        let mut swapped = prog.clone();
        swapped.regions.get_mut(&body).unwrap().result_srcs =
            vec![SrcPort::NodeOut(g2, 0), SrcPort::NodeOut(g1, 0)];
        let b = canonicalize_and_hash(&swapped).unwrap();
        assert_eq!(a.hash, b.hash);
        assert_eq!(
            decode_and_verify_canonical(HASH_FORMAT_VERSION, &a.canonical_bytes)
                .unwrap()
                .hash,
            a.hash
        );
    }

    #[test]
    fn rejects_invalid_commit_before_hashing() {
        let prog = Program::new_with_holes(EffectMask::PURE, vec![Type::I64], vec![Type::I64]);
        assert_eq!(
            canonicalize_and_hash(&prog),
            Err(HashError::Check(CheckError::HoleForbidden(NodeId(0))))
        );
    }

    #[test]
    fn io_program_retains_bedrock_and_hashes_cleanly() {
        let mut prog = Program::new_with_holes(
            EffectMask::IO,
            vec![Type::Cap(ResourceId::Stdout)],
            vec![Type::Cap(ResourceId::Stdout)],
        );
        let body = prog.body;
        prog.nodes.clear();
        let s = NodeId(1);
        let w = NodeId(2);
        prog.nodes.insert(
            s,
            Node {
                id: s,
                region: body,
                kind: NodeKind::Const(Lit::Str("hello".into())),
                inputs: vec![],
            },
        );
        prog.nodes.insert(
            w,
            Node {
                id: w,
                region: body,
                kind: NodeKind::BedrockCall(BedrockId::StdoutWrite),
                inputs: vec![SrcPort::RegionArg(body, 0), SrcPort::NodeOut(s, 0)],
            },
        );
        let reg = prog.regions.get_mut(&body).unwrap();
        reg.nodes = vec![w, s]; // Intentionally reversed order; Kahn's sort must normalize to [s, w]
        reg.result_srcs = vec![SrcPort::NodeOut(w, 0)];

        let committed = canonicalize_and_hash(&prog).unwrap();
        assert_eq!(committed.derived_effects, EffectMask::IO);
        assert_eq!(committed.program.regions[&body].nodes, vec![s, w]);
        assert_eq!(committed.hash_hex().len(), 64);
    }

    #[test]
    fn pure_call_cse_merges_duplicate_calls_with_identical_args() {
        let target = SubgraphHash([0xAB; 32]);
        let mut prog = Program::new_with_holes(EffectMask::PURE, vec![Type::I64], vec![Type::I64]);
        let body = prog.body;
        prog.nodes.clear();

        let k1 = NodeId(10);
        let k2 = NodeId(11);
        let c1 = NodeId(12);
        let c2 = NodeId(13);
        let add = NodeId(14);

        prog.nodes.insert(
            k1,
            Node {
                id: k1,
                region: body,
                kind: NodeKind::Const(Lit::I64(2)),
                inputs: vec![],
            },
        );
        prog.nodes.insert(
            k2,
            Node {
                id: k2,
                region: body,
                kind: NodeKind::Const(Lit::I64(2)),
                inputs: vec![],
            },
        );
        prog.nodes.insert(
            c1,
            Node {
                id: c1,
                region: body,
                kind: NodeKind::Call {
                    target,
                    arg_types: vec![Type::I64, Type::I64],
                    result_types: vec![Type::I64],
                    effects: EffectMask::PURE,
                },
                inputs: vec![SrcPort::RegionArg(body, 0), SrcPort::NodeOut(k1, 0)],
            },
        );
        prog.nodes.insert(
            c2,
            Node {
                id: c2,
                region: body,
                kind: NodeKind::Call {
                    target,
                    arg_types: vec![Type::I64, Type::I64],
                    result_types: vec![Type::I64],
                    effects: EffectMask::PURE,
                },
                inputs: vec![SrcPort::RegionArg(body, 0), SrcPort::NodeOut(k2, 0)],
            },
        );
        prog.nodes.insert(
            add,
            Node {
                id: add,
                region: body,
                kind: NodeKind::PrimOp(PrimOp::Add),
                inputs: vec![SrcPort::NodeOut(c1, 0), SrcPort::NodeOut(c2, 0)],
            },
        );
        let reg = prog.regions.get_mut(&body).unwrap();
        reg.nodes = vec![add, c2, k2, c1, k1];
        reg.result_srcs = vec![SrcPort::NodeOut(add, 0)];

        let committed_dup = canonicalize_and_hash(&prog).unwrap();
        assert_eq!(committed_dup.program.nodes.len(), 3); // k1, c1, add

        // Build minimal single-call version and compare hashes.
        let mut min_prog =
            Program::new_with_holes(EffectMask::PURE, vec![Type::I64], vec![Type::I64]);
        let mbody = min_prog.body;
        min_prog.nodes.clear();
        let mk = NodeId(0);
        let mc = NodeId(1);
        let madd = NodeId(2);
        min_prog.nodes.insert(
            mk,
            Node {
                id: mk,
                region: mbody,
                kind: NodeKind::Const(Lit::I64(2)),
                inputs: vec![],
            },
        );
        min_prog.nodes.insert(
            mc,
            Node {
                id: mc,
                region: mbody,
                kind: NodeKind::Call {
                    target,
                    arg_types: vec![Type::I64, Type::I64],
                    result_types: vec![Type::I64],
                    effects: EffectMask::PURE,
                },
                inputs: vec![SrcPort::RegionArg(mbody, 0), SrcPort::NodeOut(mk, 0)],
            },
        );
        min_prog.nodes.insert(
            madd,
            Node {
                id: madd,
                region: mbody,
                kind: NodeKind::PrimOp(PrimOp::Add),
                inputs: vec![SrcPort::NodeOut(mc, 0), SrcPort::NodeOut(mc, 0)],
            },
        );
        let mreg = min_prog.regions.get_mut(&mbody).unwrap();
        mreg.nodes = vec![mk, mc, madd];
        mreg.result_srcs = vec![SrcPort::NodeOut(madd, 0)];

        let committed_min = canonicalize_and_hash(&min_prog).unwrap();
        assert_eq!(committed_dup.hash, committed_min.hash);
        assert_eq!(committed_dup.canonical_bytes, committed_min.canonical_bytes);
    }

    #[test]
    fn call_canonical_hashing_and_kv_bedrock() {
        let make_call = |target: SubgraphHash, effects: EffectMask| -> Program {
            let mut prog = Program::new_with_holes(
                effects,
                vec![Type::Cap(ResourceId::Kv), Type::I64],
                vec![Type::Cap(ResourceId::Kv), Type::I64],
            );
            let body = prog.body;
            prog.nodes.clear();
            let cid = NodeId(0);
            prog.nodes.insert(
                cid,
                Node {
                    id: cid,
                    region: body,
                    kind: NodeKind::Call {
                        target,
                        arg_types: vec![Type::Cap(ResourceId::Kv), Type::I64],
                        result_types: vec![Type::Cap(ResourceId::Kv), Type::I64],
                        effects,
                    },
                    inputs: vec![SrcPort::RegionArg(body, 0), SrcPort::RegionArg(body, 1)],
                },
            );
            let reg = prog.regions.get_mut(&body).unwrap();
            reg.nodes = vec![cid];
            reg.result_srcs = vec![SrcPort::NodeOut(cid, 0), SrcPort::NodeOut(cid, 1)];
            prog
        };

        let c_a_kv =
            canonicalize_and_hash(&make_call(SubgraphHash([1u8; 32]), EffectMask::KV)).unwrap();
        let c_b_kv =
            canonicalize_and_hash(&make_call(SubgraphHash([2u8; 32]), EffectMask::KV)).unwrap();
        let c_a_io_kv = canonicalize_and_hash(&make_call(
            SubgraphHash([1u8; 32]),
            EffectMask::IO.union(EffectMask::KV),
        ))
        .unwrap();

        assert_ne!(c_a_kv.hash, c_b_kv.hash);
        assert_ne!(c_a_kv.hash, c_a_io_kv.hash);

        // Also test KvPut + KvGet canonicalization
        let mut kv_prog = Program::new_with_holes(
            EffectMask::KV,
            vec![Type::Cap(ResourceId::Kv)],
            vec![Type::Cap(ResourceId::Kv), Type::I64],
        );
        let body = kv_prog.body;
        kv_prog.nodes.clear();
        let k_str = NodeId(5);
        let k_val = NodeId(6);
        let put = NodeId(7);
        let get = NodeId(8);
        kv_prog.nodes.insert(
            k_str,
            Node {
                id: k_str,
                region: body,
                kind: NodeKind::Const(Lit::Str("x".into())),
                inputs: vec![],
            },
        );
        kv_prog.nodes.insert(
            k_val,
            Node {
                id: k_val,
                region: body,
                kind: NodeKind::Const(Lit::I64(9)),
                inputs: vec![],
            },
        );
        kv_prog.nodes.insert(
            put,
            Node {
                id: put,
                region: body,
                kind: NodeKind::BedrockCall(BedrockId::KvPut),
                inputs: vec![
                    SrcPort::RegionArg(body, 0),
                    SrcPort::NodeOut(k_str, 0),
                    SrcPort::NodeOut(k_val, 0),
                ],
            },
        );
        kv_prog.nodes.insert(
            get,
            Node {
                id: get,
                region: body,
                kind: NodeKind::BedrockCall(BedrockId::KvGet),
                inputs: vec![SrcPort::NodeOut(put, 0), SrcPort::NodeOut(k_str, 0)],
            },
        );
        let reg = kv_prog.regions.get_mut(&body).unwrap();
        reg.nodes = vec![get, put, k_val, k_str];
        reg.result_srcs = vec![SrcPort::NodeOut(get, 0), SrcPort::NodeOut(get, 1)];

        let c_kv = canonicalize_and_hash(&kv_prog).unwrap();
        assert_eq!(c_kv.derived_effects, EffectMask::KV);
        assert_eq!(
            c_kv.program.regions[&body].nodes,
            vec![k_val, k_str, put, get]
        );
    }

    #[test]
    fn multi_output_primop_cse_rewrites_all_ports() {
        let mut prog = Program::new_with_holes(
            EffectMask::PURE,
            vec![Type::Bytes, Type::I64],
            vec![Type::Bool, Type::I64],
        );
        let body = prog.body;
        prog.nodes.clear();

        let n_at1 = NodeId(0);
        let n_at2 = NodeId(1);
        let inputs = vec![SrcPort::RegionArg(body, 0), SrcPort::RegionArg(body, 1)];
        prog.nodes.insert(
            n_at1,
            Node {
                id: n_at1,
                region: body,
                kind: NodeKind::PrimOp(PrimOp::BytesAt),
                inputs: inputs.clone(),
            },
        );
        prog.nodes.insert(
            n_at2,
            Node {
                id: n_at2,
                region: body,
                kind: NodeKind::PrimOp(PrimOp::BytesAt),
                inputs,
            },
        );
        let reg = prog.regions.get_mut(&body).unwrap();
        reg.nodes = vec![n_at1, n_at2];
        reg.result_srcs = vec![SrcPort::NodeOut(n_at1, 0), SrcPort::NodeOut(n_at2, 1)];

        let committed = canonicalize_and_hash(&prog).expect("multi-output CSE succeeds");
        assert_eq!(committed.program.regions[&body].nodes.len(), 1);
        let winner = committed.program.regions[&body].nodes[0];
        assert_eq!(
            committed.program.regions[&body].result_srcs,
            vec![SrcPort::NodeOut(winner, 0), SrcPort::NodeOut(winner, 1)]
        );
    }

    #[test]
    fn dce_preserves_dead_buf_freeze() {
        use crate::interp::{exec_with_resolver, EmptyResolver, HostArg, HostEnv, HostResult};
        use crate::sexpr::parse_program;

        struct Pure;
        impl HostEnv for Pure {
            fn stdout_write(&mut self, _msg: &str) {}
        }

        let top_level = r#"(program [] ((%n i64)) -> (bool)
  (%zero (const i64 0))
  ((%ok %b) (prim buf_new %n %zero))
  (%_dead (prim buf_freeze %b))
  (results %ok))"#;
        let c1 = canonicalize_and_hash(&parse_program(top_level).unwrap())
            .expect("dead buf_freeze must survive DCE");
        assert_eq!(
            exec_with_resolver(&c1, vec![HostArg::I64(4)], &mut Pure, &EmptyResolver, 1000)
                .unwrap(),
            vec![HostResult::Bool(true)]
        );
        assert_eq!(
            exec_with_resolver(&c1, vec![HostArg::I64(-1)], &mut Pure, &EmptyResolver, 1000)
                .unwrap(),
            vec![HostResult::Bool(false)]
        );

        let if_discard = r#"(program [] ((%n i64)) -> (bool bytes)
  (%zero (const i64 0))
  ((%ok %b) (prim buf_new %n %zero))
  ((%res_ok %res_bytes)
    (if %ok
      (then
        (%data (prim buf_freeze %b))
        (%t (const bool true))
        (results %t %data))
      (else
        (%_drop (prim buf_freeze %b))
        (%f (const bool false))
        (%empty (const bytes #x""))
        (results %f %empty))))
  (results %res_ok %res_bytes))"#;
        let c2 = canonicalize_and_hash(&parse_program(if_discard).unwrap())
            .expect("if-branch dead buf_freeze discard must survive DCE");
        assert_eq!(
            exec_with_resolver(&c2, vec![HostArg::I64(4)], &mut Pure, &EmptyResolver, 1000)
                .unwrap(),
            vec![HostResult::Bool(true), HostResult::Bytes(vec![0, 0, 0, 0])]
        );
        assert_eq!(
            exec_with_resolver(&c2, vec![HostArg::I64(-1)], &mut Pure, &EmptyResolver, 1000)
                .unwrap(),
            vec![HostResult::Bool(false), HostResult::Bytes(vec![])]
        );
    }

    fn const_i64_program() -> Program {
        let mut prog = Program::new_with_holes(EffectMask::PURE, vec![], vec![Type::I64]);
        let body = prog.body;
        prog.nodes.clear();
        let nid = NodeId(0);
        prog.nodes.insert(
            nid,
            Node {
                id: nid,
                region: body,
                kind: NodeKind::Const(Lit::I64(7)),
                inputs: vec![],
            },
        );
        let reg = prog.regions.get_mut(&body).unwrap();
        reg.nodes = vec![nid];
        reg.result_srcs = vec![SrcPort::NodeOut(nid, 0)];
        prog.next_node_id = 1;
        prog
    }

    #[test]
    fn check_encoding_round_trips_canonical_bytes() {
        let committed = canonicalize_and_hash(&const_i64_program()).unwrap();
        let decoded =
            decode_canonical_bytes(HASH_FORMAT_VERSION, &committed.canonical_bytes).unwrap();
        let check = encode_check_bytes(&decoded).unwrap();
        assert_eq!(&check[..CHECK_DOMAIN_TAG.len()], CHECK_DOMAIN_TAG);
        assert_ne!(&check[..HASH_DOMAIN_TAG.len()], HASH_DOMAIN_TAG);
        let back = decode_check_bytes(CHECK_FORMAT_VERSION, &check).unwrap();
        let again = canonicalize_and_hash(&back).unwrap();
        assert_eq!(again.canonical_bytes, committed.canonical_bytes);
        assert_eq!(again.hash, committed.hash);
        assert!(matches!(
            decode_canonical_bytes(HASH_FORMAT_VERSION, &check),
            Err(DecodeError::InvalidDomainTag)
        ));
        assert_eq!(
            check_encoded_bytes(CHECK_FORMAT_VERSION, &check).unwrap(),
            EffectMask::PURE
        );
    }

    #[test]
    fn check_encoding_keeps_non_topological_order_cycles_and_holes() {
        let mut prog = const_i64_program();
        let body = prog.body;
        let a = NodeId(0);
        let b = NodeId(1);
        prog.nodes.insert(
            b,
            Node {
                id: b,
                region: body,
                kind: NodeKind::PrimOp(PrimOp::Add),
                inputs: vec![SrcPort::NodeOut(a, 0), SrcPort::NodeOut(a, 0)],
            },
        );
        // Forward edge: the consumer is stored before its producer.
        prog.regions.get_mut(&body).unwrap().nodes = vec![b, a];
        prog.regions.get_mut(&body).unwrap().result_srcs = vec![SrcPort::NodeOut(b, 0)];
        prog.next_node_id = 2;
        let bytes = encode_check_bytes(&prog).unwrap();
        let decoded = decode_check_bytes(CHECK_FORMAT_VERSION, &bytes).unwrap();
        let decoded_body = decoded.body;
        let decoded_nodes = &decoded.regions[&decoded_body].nodes;
        assert_eq!(decoded_nodes.len(), 2);
        assert!(matches!(
            decoded.nodes[&decoded_nodes[0]].kind,
            NodeKind::PrimOp(PrimOp::Add)
        ));
        assert!(matches!(
            decoded.nodes[&decoded_nodes[1]].kind,
            NodeKind::Const(Lit::I64(7))
        ));
        assert_eq!(
            decoded.nodes[&decoded_nodes[0]].inputs,
            vec![
                SrcPort::NodeOut(decoded_nodes[1], 0),
                SrcPort::NodeOut(decoded_nodes[1], 0)
            ]
        );
        let canonical = canonicalize_and_hash(&decoded).unwrap();
        let direct = canonicalize_and_hash(&prog).unwrap();
        assert_eq!(canonical.canonical_bytes, direct.canonical_bytes);

        let mut cyclic = const_i64_program();
        let body = cyclic.body;
        let n0 = NodeId(0);
        let n1 = NodeId(1);
        cyclic.nodes.insert(
            n0,
            Node {
                id: n0,
                region: body,
                kind: NodeKind::PrimOp(PrimOp::Add),
                inputs: vec![SrcPort::NodeOut(n1, 0), SrcPort::RegionArg(body, 0)],
            },
        );
        cyclic.nodes.insert(
            n1,
            Node {
                id: n1,
                region: body,
                kind: NodeKind::PrimOp(PrimOp::Add),
                inputs: vec![SrcPort::NodeOut(n0, 0), SrcPort::NodeOut(n0, 0)],
            },
        );
        cyclic.regions.get_mut(&body).unwrap().args = vec![Type::I64];
        cyclic.regions.get_mut(&body).unwrap().nodes = vec![n0, n1];
        cyclic.regions.get_mut(&body).unwrap().result_srcs = vec![SrcPort::NodeOut(n1, 0)];
        cyclic.next_node_id = 2;
        let cyclic_bytes = encode_check_bytes(&cyclic).unwrap();
        let cyclic_prog = decode_check_bytes(CHECK_FORMAT_VERSION, &cyclic_bytes).unwrap();
        assert!(matches!(
            check_commit(&cyclic_prog),
            Err(CheckError::CycleDetected(_))
        ));

        let mut holey = Program::new_with_holes(EffectMask::PURE, vec![Type::I64], vec![Type::I64]);
        let body = holey.body;
        let hole = holey.regions[&body].nodes[0];
        holey.regions.get_mut(&body).unwrap().result_srcs = vec![SrcPort::NodeOut(hole, 0)];
        let hole_bytes = encode_check_bytes(&holey).unwrap();
        let hole_prog = decode_check_bytes(CHECK_FORMAT_VERSION, &hole_bytes).unwrap();
        assert!(matches!(hole_prog.nodes[&hole].kind, NodeKind::Hole(_)));
        assert!(matches!(
            check_commit(&hole_prog),
            Err(CheckError::HoleForbidden(_))
        ));
        assert!(matches!(
            decode_canonical_bytes(HASH_FORMAT_VERSION, &hole_bytes),
            Err(DecodeError::InvalidDomainTag)
        ));
    }
}
