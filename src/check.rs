use crate::ir::{
    CapLaw, DstPort, EffectMask, NodeId, NodeKind, Program, RegionId, ResourceId, SrcPort, Type,
    MAX_PAR_BRANCHES,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CheckError {
    #[error("missing region {0:?}")]
    MissingRegion(RegionId),
    #[error("missing node {0:?}")]
    MissingNode(NodeId),
    #[error("cross-region edge from {src:?} ({src_region:?}) to {dst:?} ({dst_region:?})")]
    CrossRegionEdge {
        src: SrcPort,
        src_region: RegionId,
        dst: DstPort,
        dst_region: RegionId,
    },
    #[error("type mismatch at {dst:?}: expected {expected:?}, got {actual:?}")]
    TypeMismatch {
        dst: DstPort,
        expected: Type,
        actual: Type,
    },
    #[error("cycle detected in region {0:?}")]
    CycleDetected(RegionId),
    #[error("linear value {src:?} used {uses} times (affine violation)")]
    UseAfterMove { src: SrcPort, uses: usize },
    #[error("unconsumed linear value {src:?} in region {region:?}")]
    UnconsumedLinear { src: SrcPort, region: RegionId },
    #[error("hole {0:?} must have out-degree == 1, got {1}")]
    InvalidHoleOutDegree(NodeId, usize),
    #[error("hole {0:?} forbidden at commit")]
    HoleForbidden(NodeId),
    #[error("effect violation: declared {declared:?}, derived {derived:?}")]
    EffectViolation {
        declared: EffectMask,
        derived: EffectMask,
    },
    #[error("structural invariant violation: {0}")]
    Structural(String),
}

/// v0.14 phase 3: an event source sends one statically chosen arm of a `Sum`, so the arm must
/// exist and its payload must be exactly what the source produces. Rejecting a mismatch here is
/// what lets the receiver's `match` trust the fields it unpacks.
fn check_event_source_arm(op: crate::ir::ChanTypedOp, msg_ty: &Type) -> Result<(), CheckError> {
    let (Some(arm), Some(payload)) = (op.arm(), crate::ir::chan_typed_arm_payload(op)) else {
        return Ok(());
    };
    let Type::Sum(variants) = msg_ty else {
        return Err(CheckError::Structural(format!(
            "{} needs a Sum message type, got {msg_ty:?}",
            op.name()
        )));
    };
    let Some(variant) = variants.get(usize::from(arm)) else {
        return Err(CheckError::Structural(format!(
            "{} arm {arm} is out of range for a Sum with {} variant(s)",
            op.name(),
            variants.len()
        )));
    };
    if *variant != payload {
        return Err(CheckError::Structural(format!(
            "{} arm {arm} must carry exactly {payload:?}, but the Sum's variant is {variant:?}",
            op.name()
        )));
    }
    Ok(())
}

fn check_type_well_formed(ty: &Type) -> Result<(), CheckError> {
    match ty {
        Type::Sum(variants) => {
            if variants.is_empty() {
                return Err(CheckError::Structural(
                    "sum type must have at least 1 variant".to_string(),
                ));
            }
            if variants.len() > u16::MAX as usize {
                return Err(CheckError::Structural(format!(
                    "sum type exceeds u16 variant count limit ({})",
                    variants.len()
                )));
            }
            for fields in variants {
                for field_ty in fields {
                    if *field_ty == Type::Buf {
                        return Err(CheckError::Structural(
                            "Buf cannot be a sum field (v0.8a)".to_string(),
                        ));
                    }
                    check_type_well_formed(field_ty)?;
                }
            }
        }
        Type::Cap(ResourceId::TxT(inner) | ResourceId::RxT(inner)) => {
            if **inner == Type::Buf {
                return Err(CheckError::Structural(
                    "Buf cannot be a typed-channel message type (v0.13)".to_string(),
                ));
            }
            check_type_well_formed(inner)?;
        }
        _ => {}
    }
    Ok(())
}

fn has_linear_sum(ty: &Type) -> bool {
    matches!(ty, Type::Sum(_)) && ty.is_linear()
}

/// How a node's input and output capability multisets must relate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CapCheck {
    /// The node moves, mints or destroys caps under its own law.
    None,
    /// Every cap that goes in comes out, and nothing else does.
    Equal,
    /// Caps may be consumed, but every cap that comes out went in.
    Subset,
}

fn flat_cap_check(law: &CapLaw) -> CapCheck {
    match law {
        CapLaw::Destroy { .. }
        | CapLaw::DestroyTotal { .. }
        | CapLaw::Hand { .. }
        | CapLaw::MintDerived { .. }
        | CapLaw::MintDerived2 { .. } => CapCheck::None,
        CapLaw::Preserve => CapCheck::Equal,
    }
}

/// Enforces all `⊢_edit` invariants from SPEC_v0.1.md §4.
pub fn check_edit(prog: &Program) -> Result<(), CheckError> {
    let body_reg = prog
        .regions
        .get(&prog.body)
        .ok_or(CheckError::MissingRegion(prog.body))?;
    if body_reg.parent.is_some() {
        return Err(CheckError::Structural(format!(
            "root region {:?} must have parent == None",
            prog.body
        )));
    }

    // Verify region tree reachability, ownership, and structural signatures.
    let mut visited_regions = BTreeSet::new();
    let mut visited_nodes = BTreeSet::new();
    let mut region_queue = VecDeque::new();
    visited_regions.insert(prog.body);
    region_queue.push_back(prog.body);

    while let Some(rid) = region_queue.pop_front() {
        let reg = prog
            .regions
            .get(&rid)
            .ok_or(CheckError::MissingRegion(rid))?;

        if reg.id != rid {
            return Err(CheckError::Structural(format!(
                "region map key {:?} does not match Region::id {:?}",
                rid, reg.id
            )));
        }
        if reg.result_srcs.len() != reg.results.len() {
            return Err(CheckError::Structural(format!(
                "region {:?} result_srcs len {} != results len {}",
                rid,
                reg.result_srcs.len(),
                reg.results.len()
            )));
        }
        if reg.args.len() > u16::MAX as usize || reg.results.len() > u16::MAX as usize {
            return Err(CheckError::Structural(format!(
                "region {:?} exceeds u16 port index limit",
                rid
            )));
        }
        for ty in &reg.args {
            check_type_well_formed(ty)?;
        }
        for ty in &reg.results {
            check_type_well_formed(ty)?;
        }

        for &nid in &reg.nodes {
            let node = prog.nodes.get(&nid).ok_or(CheckError::MissingNode(nid))?;
            if node.id != nid {
                return Err(CheckError::Structural(format!(
                    "node map key {:?} does not match Node::id {:?}",
                    nid, node.id
                )));
            }
            if node.region != rid {
                return Err(CheckError::Structural(format!(
                    "node {:?} belongs to {:?} but appears in region {:?}",
                    nid, node.region, rid
                )));
            }
            if !visited_nodes.insert(nid) {
                return Err(CheckError::Structural(format!(
                    "duplicate node {:?} in region tree",
                    nid
                )));
            }

            let expected_in_types = node.input_types();
            let expected_out_types = node.output_types();
            for ty in &expected_in_types {
                check_type_well_formed(ty)?;
            }
            for ty in &expected_out_types {
                check_type_well_formed(ty)?;
            }
            if node.inputs.len() != expected_in_types.len() {
                return Err(CheckError::Structural(format!(
                    "node {:?} inputs len {} != expected {}",
                    nid,
                    node.inputs.len(),
                    expected_in_types.len()
                )));
            }
            if node.inputs.len() > u16::MAX as usize || expected_out_types.len() > u16::MAX as usize
            {
                return Err(CheckError::Structural(format!(
                    "node {:?} exceeds u16 port index limit",
                    nid
                )));
            }

            match &node.kind {
                NodeKind::BedrockCall(id) => {
                    id.verify_cap_law();
                }
                NodeKind::ChanTyped { op, msg_ty } => {
                    check_type_well_formed(msg_ty)?;
                    check_event_source_arm(*op, msg_ty)?;
                    crate::ir::verify_chan_typed_cap_law(*op, msg_ty);
                }
                NodeKind::PeriphCall { .. } => {}
                NodeKind::Seq { types } => {
                    if types.is_empty() || types.len() > u16::MAX as usize {
                        return Err(CheckError::Structural(format!(
                            "seq node {:?} must order 1..=65535 values, has {}",
                            nid,
                            types.len()
                        )));
                    }
                }
                NodeKind::Call {
                    target: _,
                    arg_types,
                    result_types,
                    effects: _,
                } => {
                    if arg_types.len() > u16::MAX as usize || result_types.len() > u16::MAX as usize
                    {
                        return Err(CheckError::Structural(format!(
                            "call node {:?} exceeds u16 port index limit",
                            nid
                        )));
                    }
                }
                NodeKind::Spawn { arg_types, .. } => {
                    if arg_types.len() >= u16::MAX as usize {
                        return Err(CheckError::Structural(format!(
                            "spawn node {:?} exceeds u16 port index limit",
                            nid
                        )));
                    }
                }
                NodeKind::Gamma {
                    branches,
                    forwarded_types,
                    output_types,
                } => {
                    if branches[0] == branches[1] {
                        return Err(CheckError::Structural(format!(
                            "gamma node {:?} branches must be distinct (both {:?})",
                            nid, branches[0]
                        )));
                    }
                    if expected_in_types.first() != Some(&Type::Bool) {
                        return Err(CheckError::Structural(format!(
                            "gamma node {:?} input 0 must be Bool",
                            nid
                        )));
                    }
                    for (idx, &branch_id) in branches.iter().enumerate() {
                        let branch_reg = prog
                            .regions
                            .get(&branch_id)
                            .ok_or(CheckError::MissingRegion(branch_id))?;
                        if branch_reg.parent != Some(nid) {
                            return Err(CheckError::Structural(format!(
                                "gamma {:?} branch {} region {:?} has parent {:?}, expected Some({:?})",
                                nid, idx, branch_id, branch_reg.parent, nid
                            )));
                        }
                        if &branch_reg.args != forwarded_types {
                            return Err(CheckError::Structural(format!(
                                "gamma {:?} branch {} args {:?} != forwarded_types {:?}",
                                nid, idx, branch_reg.args, forwarded_types
                            )));
                        }
                        if &branch_reg.results != output_types {
                            return Err(CheckError::Structural(format!(
                                "gamma {:?} branch {} results {:?} != output_types {:?}",
                                nid, idx, branch_reg.results, output_types
                            )));
                        }
                        if !visited_regions.insert(branch_id) {
                            return Err(CheckError::Structural(format!(
                                "duplicate or shared region {:?} referenced by gamma {:?}",
                                branch_id, nid
                            )));
                        }
                        region_queue.push_back(branch_id);
                    }
                }
                NodeKind::Theta { body, loop_types } => {
                    let body_reg = prog
                        .regions
                        .get(body)
                        .ok_or(CheckError::MissingRegion(*body))?;
                    if body_reg.parent != Some(nid) {
                        return Err(CheckError::Structural(format!(
                            "theta {:?} body region {:?} has parent {:?}, expected Some({:?})",
                            nid, body, body_reg.parent, nid
                        )));
                    }
                    if &body_reg.args != loop_types {
                        return Err(CheckError::Structural(format!(
                            "theta {:?} body args {:?} != loop_types {:?}",
                            nid, body_reg.args, loop_types
                        )));
                    }
                    if body_reg.results.len() != 1 + loop_types.len() {
                        return Err(CheckError::Structural(format!(
                            "theta {:?} body results len {} != 1 + loop_types len {}",
                            nid,
                            body_reg.results.len(),
                            loop_types.len()
                        )));
                    }
                    if body_reg.results.first() != Some(&Type::Bool) {
                        return Err(CheckError::Structural(format!(
                            "theta {:?} body result 0 must be Bool, got {:?}",
                            nid,
                            body_reg.results.first()
                        )));
                    }
                    if &body_reg.results[1..] != loop_types.as_slice() {
                        return Err(CheckError::Structural(format!(
                            "theta {:?} body results[1..] {:?} != loop_types {:?}",
                            nid,
                            &body_reg.results[1..],
                            loop_types
                        )));
                    }
                    if !visited_regions.insert(*body) {
                        return Err(CheckError::Structural(format!(
                            "duplicate or shared region {:?} referenced by theta {:?}",
                            body, nid
                        )));
                    }
                    region_queue.push_back(*body);
                }
                NodeKind::Inject { variants, tag } => {
                    check_type_well_formed(&Type::Sum(variants.clone()))?;
                    if (*tag as usize) >= variants.len() {
                        return Err(CheckError::Structural(format!(
                            "inject {:?} tag {} out of bounds for {} variant(s)",
                            nid,
                            tag,
                            variants.len()
                        )));
                    }
                }
                NodeKind::Match {
                    variants,
                    arms,
                    forwarded_types,
                    output_types,
                } => {
                    check_type_well_formed(&Type::Sum(variants.clone()))?;
                    if arms.len() != variants.len() {
                        return Err(CheckError::Structural(format!(
                            "match {:?} arm count {} != variant count {}",
                            nid,
                            arms.len(),
                            variants.len()
                        )));
                    }
                    if expected_in_types.first() != Some(&Type::Sum(variants.clone())) {
                        return Err(CheckError::Structural(format!(
                            "match {:?} input 0 must match Sum variants",
                            nid
                        )));
                    }
                    for (idx, &arm_id) in arms.iter().enumerate() {
                        let arm_reg = prog
                            .regions
                            .get(&arm_id)
                            .ok_or(CheckError::MissingRegion(arm_id))?;
                        if arm_reg.parent != Some(nid) {
                            return Err(CheckError::Structural(format!(
                                "match {:?} arm {} region {:?} has parent {:?}, expected Some({:?})",
                                nid, idx, arm_id, arm_reg.parent, nid
                            )));
                        }
                        let mut expected_args = variants[idx].clone();
                        expected_args.extend(forwarded_types.iter().cloned());
                        if arm_reg.args != expected_args {
                            return Err(CheckError::Structural(format!(
                                "match {:?} arm {} args {:?} != expected {:?}",
                                nid, idx, arm_reg.args, expected_args
                            )));
                        }
                        if &arm_reg.results != output_types {
                            return Err(CheckError::Structural(format!(
                                "match {:?} arm {} results {:?} != output_types {:?}",
                                nid, idx, arm_reg.results, output_types
                            )));
                        }
                        if !visited_regions.insert(arm_id) {
                            return Err(CheckError::Structural(format!(
                                "duplicate or shared region {:?} referenced by match {:?}",
                                arm_id, nid
                            )));
                        }
                        region_queue.push_back(arm_id);
                    }
                }
                NodeKind::Par {
                    branches,
                    branch_inputs,
                    branch_outputs,
                } => {
                    if branches.is_empty() || branches.len() > MAX_PAR_BRANCHES {
                        return Err(CheckError::Structural(format!(
                            "par {:?} must have 1..={} branches, has {}",
                            nid,
                            MAX_PAR_BRANCHES,
                            branches.len()
                        )));
                    }
                    if branch_inputs.len() != branches.len()
                        || branch_outputs.len() != branches.len()
                    {
                        return Err(CheckError::Structural(format!(
                            "par {:?} has {} branches but {} branch_inputs and {} branch_outputs",
                            nid,
                            branches.len(),
                            branch_inputs.len(),
                            branch_outputs.len()
                        )));
                    }
                    for (idx, &branch_id) in branches.iter().enumerate() {
                        let branch_reg = prog
                            .regions
                            .get(&branch_id)
                            .ok_or(CheckError::MissingRegion(branch_id))?;
                        if branch_reg.parent != Some(nid) {
                            return Err(CheckError::Structural(format!(
                                "par {:?} branch {} region {:?} has parent {:?}, expected Some({:?})",
                                nid, idx, branch_id, branch_reg.parent, nid
                            )));
                        }
                        if branch_reg.args != branch_inputs[idx] {
                            return Err(CheckError::Structural(format!(
                                "par {:?} branch {} args {:?} != branch_inputs {:?}",
                                nid, idx, branch_reg.args, branch_inputs[idx]
                            )));
                        }
                        if branch_reg.results != branch_outputs[idx] {
                            return Err(CheckError::Structural(format!(
                                "par {:?} branch {} results {:?} != branch_outputs {:?}",
                                nid, idx, branch_reg.results, branch_outputs[idx]
                            )));
                        }
                        if !visited_regions.insert(branch_id) {
                            return Err(CheckError::Structural(format!(
                                "duplicate or shared region {:?} referenced by par {:?}",
                                branch_id, nid
                            )));
                        }
                        region_queue.push_back(branch_id);
                    }
                }
                NodeKind::Const(_) | NodeKind::PrimOp(_) | NodeKind::Hole(_) => {}
            }

            let cap_check = match &node.kind {
                // `Destroy`, `DestroyTotal` and `Hand` move a cap out of the caller (or back through the
                // failure arm of their result sum), and `MintDerived`/`MintDerived2` mint a
                // child into their success arm, so none of them are flat-conserving. (The
                // recursive `linear_multiset` now descends into the success sum and sees the
                // minted child, so these must be exempt explicitly rather than accidentally.)
                NodeKind::BedrockCall(id) => flat_cap_check(&id.cap_law()),
                NodeKind::ChanTyped { op, msg_ty } => {
                    flat_cap_check(&crate::ir::chan_typed_cap_law(*op, msg_ty))
                }
                NodeKind::PeriphCall { .. } | NodeKind::Seq { .. } => CapCheck::Equal,
                NodeKind::PrimOp(_) | NodeKind::Const(_) | NodeKind::Theta { .. } => {
                    CapCheck::Equal
                }
                // A callee may close a cap it was given (a `/2` total destructor leaves no cap
                // in its signature), but a cap in the results must have come in. A linear sum
                // can carry a minted or handed-back cap, so it is left to the callee's check.
                NodeKind::Call {
                    arg_types,
                    result_types,
                    ..
                } => {
                    if arg_types.iter().chain(result_types).any(has_linear_sum) {
                        CapCheck::None
                    } else {
                        CapCheck::Subset
                    }
                }
                // Spawn moves its argument caps into the task (or back out through the
                // failure arm of its result sum), so it is not flat-conserving.
                NodeKind::Inject { .. }
                | NodeKind::Match { .. }
                | NodeKind::Par { .. }
                | NodeKind::Spawn { .. }
                | NodeKind::Gamma { .. }
                | NodeKind::Hole(_) => CapCheck::None,
            };
            if cap_check != CapCheck::None {
                let in_caps = Program::linear_multiset(&expected_in_types);
                let out_caps = Program::linear_multiset(&expected_out_types);
                if cap_check == CapCheck::Equal && in_caps != out_caps {
                    return Err(CheckError::Structural(format!(
                        "node {:?} violates linear capability conservation: in={:?}, out={:?}",
                        nid, in_caps, out_caps
                    )));
                }
                let minted = out_caps
                    .iter()
                    .any(|(res, n)| *n > in_caps.get(res).copied().unwrap_or(0));
                if cap_check == CapCheck::Subset && minted {
                    return Err(CheckError::Structural(format!(
                        "call {nid:?} violates linear capability conservation: a call without a linear sum may consume passed-in capabilities (e.g. via /2 destructors) but cannot mint new capabilities: in={in_caps:?}, out={out_caps:?}"
                    )));
                }
            }
        }
    }

    for &rid in prog.regions.keys() {
        if !visited_regions.contains(&rid) {
            return Err(CheckError::Structural(format!(
                "orphan region {:?} unreachable from root {:?}",
                rid, prog.body
            )));
        }
    }
    for &nid in prog.nodes.keys() {
        if !visited_nodes.contains(&nid) {
            return Err(CheckError::Structural(format!(
                "orphan node {:?} not owned by any reachable region",
                nid
            )));
        }
    }

    // Per-region edge locality, type equality, acyclicity, hole out-degree, and affine linearity.
    for (&rid, reg) in &prog.regions {
        for &nid in &reg.nodes {
            let node = &prog.nodes[&nid];
            for (port_idx, &src) in node.inputs.iter().enumerate() {
                let dst = DstPort::NodeIn(nid, port_idx as u16);
                check_edge(prog, rid, src, dst)?;
            }
        }
        for (res_idx, &src) in reg.result_srcs.iter().enumerate() {
            let dst = DstPort::RegionResult(rid, res_idx as u16);
            check_edge(prog, rid, src, dst)?;
        }

        check_region_acyclic(prog, rid)?;

        let uses = region_src_use_counts(prog, rid);

        for &nid in &reg.nodes {
            if prog.nodes[&nid].is_hole() {
                let count = uses.get(&SrcPort::NodeOut(nid, 0)).copied().unwrap_or(0);
                if count != 1 {
                    return Err(CheckError::InvalidHoleOutDegree(nid, count));
                }
            }
        }

        for (idx, ty) in reg.args.iter().enumerate() {
            if ty.is_linear() {
                let src = SrcPort::RegionArg(rid, idx as u16);
                let count = uses.get(&src).copied().unwrap_or(0);
                if count > 1 {
                    return Err(CheckError::UseAfterMove { src, uses: count });
                }
            }
        }

        for &nid in &reg.nodes {
            let node = &prog.nodes[&nid];
            for (idx, ty) in node.output_types().iter().enumerate() {
                if ty.is_linear() {
                    let src = SrcPort::NodeOut(nid, idx as u16);
                    let count = uses.get(&src).copied().unwrap_or(0);
                    if count > 1 {
                        return Err(CheckError::UseAfterMove { src, uses: count });
                    }
                }
            }
        }
    }

    Ok(())
}

/// Enforces all `⊢_commit` invariants from SPEC_v0.1.md §4 and returns the derived effect mask.
pub fn check_commit(prog: &Program) -> Result<EffectMask, CheckError> {
    check_edit(prog)?;

    for (&nid, node) in &prog.nodes {
        if node.is_hole() {
            return Err(CheckError::HoleForbidden(nid));
        }
    }

    for (&rid, reg) in &prog.regions {
        let uses = region_src_use_counts(prog, rid);

        for (idx, ty) in reg.args.iter().enumerate() {
            if ty.is_linear() {
                let src = SrcPort::RegionArg(rid, idx as u16);
                let count = uses.get(&src).copied().unwrap_or(0);
                if count == 0 {
                    return Err(CheckError::UnconsumedLinear { src, region: rid });
                }
                if count > 1 {
                    return Err(CheckError::UseAfterMove { src, uses: count });
                }
            }
        }

        for &nid in &reg.nodes {
            let node = &prog.nodes[&nid];
            for (idx, ty) in node.output_types().iter().enumerate() {
                if ty.is_linear() {
                    let src = SrcPort::NodeOut(nid, idx as u16);
                    let count = uses.get(&src).copied().unwrap_or(0);
                    if count == 0 {
                        return Err(CheckError::UnconsumedLinear { src, region: rid });
                    }
                    if count > 1 {
                        return Err(CheckError::UseAfterMove { src, uses: count });
                    }
                }
            }
        }
    }

    let derived = prog.region_effect(prog.body);
    if !prog.declared_effects.contains(derived) {
        return Err(CheckError::EffectViolation {
            declared: prog.declared_effects,
            derived,
        });
    }

    Ok(derived)
}

fn describe_region(prog: &Program, rid: RegionId) -> String {
    let Some(reg) = prog.regions.get(&rid) else {
        return format!("region r{}", rid.0);
    };
    let Some(parent_nid) = reg.parent else {
        return if rid == prog.body {
            format!("program body (r{})", rid.0)
        } else {
            format!("detached region (r{})", rid.0)
        };
    };
    let Some(parent_node) = prog.nodes.get(&parent_nid) else {
        return format!("region r{}", rid.0);
    };
    match &parent_node.kind {
        NodeKind::Gamma { branches, .. } => {
            if branches[0] == rid {
                format!("if/gamma false/else branch (r{})", rid.0)
            } else if branches[1] == rid {
                format!("if/gamma true/then branch (r{})", rid.0)
            } else {
                format!("if/gamma branch (r{})", rid.0)
            }
        }
        NodeKind::Theta { .. } => format!("theta loop body (r{})", rid.0),
        NodeKind::Match { arms, .. } => match arms.iter().position(|&a| a == rid) {
            Some(k) => format!("match arm {k} (r{})", rid.0),
            None => format!("match arm (r{})", rid.0),
        },
        NodeKind::Par { branches, .. } => match branches.iter().position(|&b| b == rid) {
            Some(k) => format!("par branch {k} (r{})", rid.0),
            None => format!("par branch (r{})", rid.0),
        },
        _ => format!("region r{}", rid.0),
    }
}

fn node_kind_label(kind: &NodeKind) -> String {
    match kind {
        NodeKind::Const(_) => "const".to_string(),
        NodeKind::PrimOp(op) => format!("prim {}", op.name()),
        NodeKind::BedrockCall(id) => format!("bedrock {}", id.name()),
        NodeKind::PeriphCall { op, .. } => format!("periph {}", op.name()),
        NodeKind::Call { .. } => "call".to_string(),
        NodeKind::Gamma { .. } => "if/gamma".to_string(),
        NodeKind::Theta { .. } => "theta".to_string(),
        NodeKind::Inject { tag, .. } => format!("inject {tag}"),
        NodeKind::Match { .. } => "match".to_string(),
        NodeKind::Par { .. } => "par".to_string(),
        NodeKind::Spawn { .. } => "spawn".to_string(),
        NodeKind::Hole(_) => "hole".to_string(),
        NodeKind::Seq { .. } => "seq".to_string(),
        NodeKind::ChanTyped { op, .. } => format!("typed {}", op.name()),
    }
}

fn describe_src(prog: &Program, src: SrcPort) -> String {
    match src {
        SrcPort::RegionArg(sr, idx) => {
            let ty = prog
                .regions
                .get(&sr)
                .and_then(|r| r.args.get(idx as usize))
                .map(crate::sexpr::format_type)
                .unwrap_or_else(|| "?".to_string());
            format!("arg {idx} (`{ty}`) of {}", describe_region(prog, sr))
        }
        SrcPort::NodeOut(nid, idx) => {
            let Some(node) = prog.nodes.get(&nid) else {
                return format!("{src:?}");
            };
            let ty = node
                .output_types()
                .get(idx as usize)
                .map(crate::sexpr::format_type)
                .unwrap_or_else(|| "?".to_string());
            format!(
                "output {idx} (`{ty}`) of `{}` (n{}) in {}",
                node_kind_label(&node.kind),
                nid.0,
                describe_region(prog, node.region)
            )
        }
    }
}

/// Formats a `CheckError` with region, parent-node, and type context from `prog`.
pub fn format_check_error(prog: &Program, err: &CheckError) -> String {
    format_check_error_with_debug(prog, err, None, None)
}

/// Formats a `CheckError` with optional non-hashed parser debug metadata (`%var` names and
/// 1-based `(line, col)` source positions).
pub fn format_check_error_with_debug(
    prog: &Program,
    err: &CheckError,
    var_names: Option<&crate::sexpr::DebugVarNames>,
    src_locs: Option<&crate::sexpr::SourceLocs>,
) -> String {
    let lookup_name = |src: SrcPort| -> Option<&str> {
        let names = var_names?;
        match src {
            SrcPort::RegionArg(r, p) => names.get_region_arg(r, p),
            SrcPort::NodeOut(n, p) => names.get_node_output(n, p),
        }
    };
    let loc_prefix = |src: SrcPort| -> String {
        match src_locs.and_then(|m| m.get(&src)).copied() {
            Some((line, col)) => format!("line {line}:{col}: "),
            None => String::new(),
        }
    };
    let name_tag = |src: SrcPort| -> String {
        match lookup_name(src) {
            Some(name) => format!(" `{name}`"),
            None => String::new(),
        }
    };
    match err {
        CheckError::UnconsumedLinear { src, region } => {
            let parent_kind = prog
                .regions
                .get(region)
                .and_then(|r| r.parent)
                .and_then(|nid| prog.nodes.get(&nid))
                .map(|n| &n.kind);
            let hint = match parent_kind {
                Some(NodeKind::Gamma { .. }) => {
                    "a linear value (cap or buf) captured by one branch of if/gamma is forwarded into both branches — both branches must consume or return it"
                }
                Some(NodeKind::Theta { .. }) => {
                    "linear loop state vars in theta must be consumed once and returned in the matching (results %cont ...) slot"
                }
                Some(NodeKind::Match { .. }) => {
                    "every match arm must consume or return linear payload and captured values"
                }
                Some(NodeKind::Par { .. }) => {
                    "every par branch must consume or return any linear value it captures"
                }
                _ => {
                    "return the linear value in (results ...) or consume it (e.g. buf_freeze for buf, close/destroy for caps)"
                }
            };
            format!(
                "{}unconsumed linear value{} ({}; {src:?}) in {} — hint: {hint}",
                loc_prefix(*src),
                name_tag(*src),
                describe_src(prog, *src),
                describe_region(prog, *region)
            )
        }
        CheckError::UseAfterMove { src, uses } => {
            format!(
                "{}linear value{} ({}; {src:?}) used {uses} times (affine violation) — hint: linear values (caps and buf) can only be used once — thread the updated output (including out of if/gamma or theta) instead of reusing the original binding",
                loc_prefix(*src),
                name_tag(*src),
                describe_src(prog, *src)
            )
        }
        other => other.to_string(),
    }
}

fn check_edge(
    prog: &Program,
    dst_region: RegionId,
    src: SrcPort,
    dst: DstPort,
) -> Result<(), CheckError> {
    let (src_region, actual_ty) = match src {
        SrcPort::RegionArg(sr, idx) => {
            let sreg = prog.regions.get(&sr).ok_or(CheckError::MissingRegion(sr))?;
            let ty = sreg.args.get(idx as usize).cloned().ok_or_else(|| {
                CheckError::Structural(format!(
                    "source port {:?} out of bounds for region {:?} (args len {})",
                    src,
                    sr,
                    sreg.args.len()
                ))
            })?;
            (sr, ty)
        }
        SrcPort::NodeOut(snid, idx) => {
            let snode = prog.nodes.get(&snid).ok_or(CheckError::MissingNode(snid))?;
            let out_types = snode.output_types();
            let ty = out_types.get(idx as usize).cloned().ok_or_else(|| {
                CheckError::Structural(format!(
                    "source port {:?} out of bounds for node {:?} (outputs len {})",
                    src,
                    snid,
                    out_types.len()
                ))
            })?;
            (snode.region, ty)
        }
    };

    if src_region != dst_region {
        return Err(CheckError::CrossRegionEdge {
            src,
            src_region,
            dst,
            dst_region,
        });
    }

    let expected_ty = prog.type_of_dst(dst).ok_or_else(|| {
        CheckError::Structural(format!("destination port {:?} out of bounds", dst))
    })?;
    if actual_ty != expected_ty {
        return Err(CheckError::TypeMismatch {
            dst,
            expected: expected_ty,
            actual: actual_ty,
        });
    }

    Ok(())
}

fn check_region_acyclic(prog: &Program, rid: RegionId) -> Result<(), CheckError> {
    let reg = &prog.regions[&rid];
    let mut in_degree: BTreeMap<NodeId, usize> = BTreeMap::new();
    let mut adj: BTreeMap<NodeId, Vec<NodeId>> = BTreeMap::new();

    for &nid in &reg.nodes {
        in_degree.entry(nid).or_insert(0);
        for &src in &prog.nodes[&nid].inputs {
            if let SrcPort::NodeOut(src_nid, _) = src {
                *in_degree.entry(nid).or_insert(0) += 1;
                adj.entry(src_nid).or_default().push(nid);
            }
        }
    }

    let mut queue: VecDeque<NodeId> = in_degree
        .iter()
        .filter(|(_, &deg)| deg == 0)
        .map(|(&nid, _)| nid)
        .collect();
    let mut visited = 0usize;

    while let Some(u) = queue.pop_front() {
        visited += 1;
        if let Some(nexts) = adj.get(&u) {
            for &v in nexts {
                let deg = in_degree.get_mut(&v).expect("node in region");
                *deg -= 1;
                if *deg == 0 {
                    queue.push_back(v);
                }
            }
        }
    }

    if visited != reg.nodes.len() {
        return Err(CheckError::CycleDetected(rid));
    }
    Ok(())
}

fn region_src_use_counts(prog: &Program, rid: RegionId) -> BTreeMap<SrcPort, usize> {
    let reg = &prog.regions[&rid];
    let mut uses = BTreeMap::new();
    for &nid in &reg.nodes {
        for &src in &prog.nodes[&nid].inputs {
            *uses.entry(src).or_insert(0) += 1;
        }
    }
    for &src in &reg.result_srcs {
        *uses.entry(src).or_insert(0) += 1;
    }
    uses
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{BedrockId, Lit, Node, PrimOp, Region, ResourceId, SubgraphHash};

    fn simple_add_program() -> Program {
        let mut prog = Program::new_with_holes(
            EffectMask::PURE,
            vec![Type::I64, Type::I64],
            vec![Type::I64],
        );
        // Remove initial hole node 0 and replace with Add(arg0, arg1)
        let body = prog.body;
        prog.nodes.clear();
        let add_id = NodeId(0);
        prog.nodes.insert(
            add_id,
            Node {
                id: add_id,
                region: body,
                kind: NodeKind::PrimOp(PrimOp::Add),
                inputs: vec![SrcPort::RegionArg(body, 0), SrcPort::RegionArg(body, 1)],
            },
        );
        let reg = prog.regions.get_mut(&body).unwrap();
        reg.nodes = vec![add_id];
        reg.result_srcs = vec![SrcPort::NodeOut(add_id, 0)];
        prog
    }

    #[test]
    fn valid_edit_with_holes_passes_edit_but_fails_commit() {
        let prog = Program::new_with_holes(
            EffectMask::IO,
            vec![Type::Cap(ResourceId::Stdout)],
            vec![Type::Cap(ResourceId::Stdout)],
        );
        assert_eq!(check_edit(&prog), Ok(()));
        assert_eq!(
            check_commit(&prog),
            Err(CheckError::HoleForbidden(NodeId(0)))
        );
    }

    #[test]
    fn valid_pure_program_passes_commit() {
        let prog = simple_add_program();
        assert_eq!(check_commit(&prog), Ok(EffectMask::PURE));
    }

    #[test]
    fn missing_root_region_rejected() {
        let mut prog = simple_add_program();
        prog.regions.remove(&prog.body);
        assert_eq!(check_edit(&prog), Err(CheckError::MissingRegion(prog.body)));
    }

    #[test]
    fn orphan_region_rejected() {
        let mut prog = simple_add_program();
        let orphan = prog.alloc_region_id();
        prog.regions.insert(
            orphan,
            Region {
                id: orphan,
                parent: None,
                args: vec![],
                results: vec![],
                nodes: vec![],
                result_srcs: vec![],
            },
        );
        assert!(matches!(check_edit(&prog), Err(CheckError::Structural(_))));
    }

    #[test]
    fn orphan_node_rejected() {
        let mut prog = simple_add_program();
        let orphan = prog.alloc_node_id();
        prog.nodes.insert(
            orphan,
            Node {
                id: orphan,
                region: prog.body,
                kind: NodeKind::Const(Lit::I64(1)),
                inputs: vec![],
            },
        );
        assert!(matches!(check_edit(&prog), Err(CheckError::Structural(_))));
    }

    #[test]
    fn gamma_signature_and_branch_checks() {
        let mut prog = Program::new_with_holes(
            EffectMask::PURE,
            vec![Type::Bool, Type::I64],
            vec![Type::I64],
        );
        let body = prog.body;
        prog.nodes.clear();

        let b0 = prog.alloc_region_id();
        let b1 = prog.alloc_region_id();
        let g_id = prog.alloc_node_id();

        prog.regions.insert(
            b0,
            Region {
                id: b0,
                parent: Some(g_id),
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
                parent: Some(g_id),
                args: vec![Type::I64],
                results: vec![Type::I64],
                nodes: vec![],
                result_srcs: vec![SrcPort::RegionArg(b1, 0)],
            },
        );
        prog.nodes.insert(
            g_id,
            Node {
                id: g_id,
                region: body,
                kind: NodeKind::Gamma {
                    branches: [b0, b1],
                    forwarded_types: vec![Type::I64],
                    output_types: vec![Type::I64],
                },
                inputs: vec![SrcPort::RegionArg(body, 0), SrcPort::RegionArg(body, 1)],
            },
        );
        let root = prog.regions.get_mut(&body).unwrap();
        root.nodes = vec![g_id];
        root.result_srcs = vec![SrcPort::NodeOut(g_id, 0)];

        assert_eq!(check_commit(&prog), Ok(EffectMask::PURE));

        // Break branch 1 args
        prog.regions.get_mut(&b1).unwrap().args.push(Type::Bool);
        assert!(matches!(check_edit(&prog), Err(CheckError::Structural(_))));
    }

    #[test]
    fn theta_signature_checks() {
        let mut prog = Program::new_with_holes(EffectMask::PURE, vec![Type::I64], vec![Type::I64]);
        let body = prog.body;
        prog.nodes.clear();

        let t_body = prog.alloc_region_id();
        let t_id = prog.alloc_node_id();
        let k_false = prog.alloc_node_id();

        prog.nodes.insert(
            k_false,
            Node {
                id: k_false,
                region: t_body,
                kind: NodeKind::Const(Lit::Bool(false)),
                inputs: vec![],
            },
        );
        prog.regions.insert(
            t_body,
            Region {
                id: t_body,
                parent: Some(t_id),
                args: vec![Type::I64],
                results: vec![Type::Bool, Type::I64],
                nodes: vec![k_false],
                result_srcs: vec![SrcPort::NodeOut(k_false, 0), SrcPort::RegionArg(t_body, 0)],
            },
        );
        prog.nodes.insert(
            t_id,
            Node {
                id: t_id,
                region: body,
                kind: NodeKind::Theta {
                    body: t_body,
                    loop_types: vec![Type::I64],
                },
                inputs: vec![SrcPort::RegionArg(body, 0)],
            },
        );
        let root = prog.regions.get_mut(&body).unwrap();
        root.nodes = vec![t_id];
        root.result_srcs = vec![SrcPort::NodeOut(t_id, 0)];

        assert_eq!(check_commit(&prog), Ok(EffectMask::PURE));

        // Break theta result 0 type
        prog.regions.get_mut(&t_body).unwrap().results[0] = Type::I64;
        assert!(matches!(check_edit(&prog), Err(CheckError::Structural(_))));
    }

    #[test]
    fn rejects_cross_region_edge() {
        let mut prog = Program::new_with_holes(
            EffectMask::PURE,
            vec![Type::Bool, Type::I64],
            vec![Type::I64],
        );
        let body = prog.body;
        prog.nodes.clear();

        let b0 = prog.alloc_region_id();
        let b1 = prog.alloc_region_id();
        let g_id = prog.alloc_node_id();

        prog.regions.insert(
            b0,
            Region {
                id: b0,
                parent: Some(g_id),
                args: vec![Type::I64],
                results: vec![Type::I64],
                nodes: vec![],
                // Illegal cross-region reference to root RegionArg!
                result_srcs: vec![SrcPort::RegionArg(body, 1)],
            },
        );
        prog.regions.insert(
            b1,
            Region {
                id: b1,
                parent: Some(g_id),
                args: vec![Type::I64],
                results: vec![Type::I64],
                nodes: vec![],
                result_srcs: vec![SrcPort::RegionArg(b1, 0)],
            },
        );
        prog.nodes.insert(
            g_id,
            Node {
                id: g_id,
                region: body,
                kind: NodeKind::Gamma {
                    branches: [b0, b1],
                    forwarded_types: vec![Type::I64],
                    output_types: vec![Type::I64],
                },
                inputs: vec![SrcPort::RegionArg(body, 0), SrcPort::RegionArg(body, 1)],
            },
        );
        let root = prog.regions.get_mut(&body).unwrap();
        root.nodes = vec![g_id];
        root.result_srcs = vec![SrcPort::NodeOut(g_id, 0)];

        assert_eq!(
            check_edit(&prog),
            Err(CheckError::CrossRegionEdge {
                src: SrcPort::RegionArg(body, 1),
                src_region: body,
                dst: DstPort::RegionResult(b0, 0),
                dst_region: b0,
            })
        );
    }

    #[test]
    fn rejects_type_mismatch() {
        let mut prog = simple_add_program();
        let k_bool = prog.alloc_node_id();
        let body = prog.body;
        prog.nodes.insert(
            k_bool,
            Node {
                id: k_bool,
                region: body,
                kind: NodeKind::Const(Lit::Bool(true)),
                inputs: vec![],
            },
        );
        prog.regions.get_mut(&body).unwrap().nodes.push(k_bool);
        prog.nodes.get_mut(&NodeId(0)).unwrap().inputs[0] = SrcPort::NodeOut(k_bool, 0);

        assert_eq!(
            check_edit(&prog),
            Err(CheckError::TypeMismatch {
                dst: DstPort::NodeIn(NodeId(0), 0),
                expected: Type::I64,
                actual: Type::Bool,
            })
        );
    }

    #[test]
    fn rejects_cycle_in_region() {
        let mut prog = simple_add_program();
        let body = prog.body;
        let a = NodeId(0);
        let b = prog.alloc_node_id();
        prog.nodes.insert(
            b,
            Node {
                id: b,
                region: body,
                kind: NodeKind::PrimOp(PrimOp::Sub),
                inputs: vec![SrcPort::NodeOut(a, 0), SrcPort::RegionArg(body, 1)],
            },
        );
        prog.nodes.get_mut(&a).unwrap().inputs[0] = SrcPort::NodeOut(b, 0);
        prog.regions.get_mut(&body).unwrap().nodes.push(b);

        assert_eq!(check_edit(&prog), Err(CheckError::CycleDetected(body)));
    }

    #[test]
    fn rejects_invalid_hole_out_degree() {
        let mut prog = Program::new_with_holes(
            EffectMask::PURE,
            vec![Type::I64],
            vec![Type::I64, Type::I64],
        );
        let body = prog.body;
        // Wire both results to Hole 0 -> Hole 0 out-degree 2, Hole 1 out-degree 0
        prog.regions.get_mut(&body).unwrap().result_srcs[1] = SrcPort::NodeOut(NodeId(0), 0);
        assert_eq!(
            check_edit(&prog),
            Err(CheckError::InvalidHoleOutDegree(NodeId(0), 2))
        );

        // Remove unused Hole 1 only? Wait, Hole 0 has 2 uses; make Hole 0 unused
        let mut prog2 = Program::new_with_holes(EffectMask::PURE, vec![Type::I64], vec![Type::I64]);
        let body2 = prog2.body;
        prog2.regions.get_mut(&body2).unwrap().result_srcs[0] = SrcPort::RegionArg(body2, 0);
        assert_eq!(
            check_edit(&prog2),
            Err(CheckError::InvalidHoleOutDegree(NodeId(0), 0))
        );
    }

    #[test]
    fn rejects_use_after_move_and_unconsumed_linear() {
        // Use-after-move: linear Cap(Stdout) used twice
        let mut prog = Program::new_with_holes(
            EffectMask::IO,
            vec![Type::Cap(ResourceId::Stdout)],
            vec![Type::Cap(ResourceId::Stdout), Type::Cap(ResourceId::Stdout)],
        );
        let body = prog.body;
        prog.nodes.clear();
        let reg = prog.regions.get_mut(&body).unwrap();
        reg.nodes.clear();
        reg.result_srcs = vec![SrcPort::RegionArg(body, 0), SrcPort::RegionArg(body, 0)];
        assert_eq!(
            check_edit(&prog),
            Err(CheckError::UseAfterMove {
                src: SrcPort::RegionArg(body, 0),
                uses: 2,
            })
        );

        // Unconsumed linear: edit passes when hole satisfies result, commit fails
        let mut prog2 = Program::new_with_holes(
            EffectMask::IO,
            vec![Type::Cap(ResourceId::Stdout)],
            vec![Type::Cap(ResourceId::Stdout)],
        );
        let body2 = prog2.body;
        // Replace hole with BedrockCall? No, create a program where a linear NodeOut is unused,
        // wait: signature conservation forces any linear cap output to equal inputs, so if
        // RegionArg is unused and result comes from... wait: if we have a Hole, commit already
        // rejects HoleForbidden. To test UnconsumedLinear specifically without holes:
        // two linear args, one used twice? No, that's UseAfterMove.
        // Without holes, if 1 linear arg is unconsumed, then result_src must come from somewhere:
        // e.g. 2 regions? No, in a single region, a node's linear outputs == linear inputs.
        // Wait: if arg0 is Cap and result0 is... arg0 is unused ONLY if there are 2 Caps and 1 is used?
        // No, if 1 arg Cap and 0 result Caps? Wait: a region with args=[Cap] and results=[] has
        // result_srcs=[]!
        prog2.nodes.clear();
        let reg2 = prog2.regions.get_mut(&body2).unwrap();
        reg2.nodes.clear();
        reg2.results.clear();
        reg2.result_srcs.clear();
        // check_edit allows unconsumed linear (open obligation)
        assert_eq!(check_edit(&prog2), Ok(()));
        // check_commit rejects unconsumed linear
        assert_eq!(
            check_commit(&prog2),
            Err(CheckError::UnconsumedLinear {
                src: SrcPort::RegionArg(body2, 0),
                region: body2,
            })
        );
    }

    #[test]
    fn rejects_effect_violation() {
        let mut prog = Program::new_with_holes(
            EffectMask::PURE,
            vec![Type::Cap(ResourceId::Stdout)],
            vec![Type::Cap(ResourceId::Stdout)],
        );
        let body = prog.body;
        prog.nodes.clear();
        let s_id = NodeId(0);
        let w_id = NodeId(1);
        prog.nodes.insert(
            s_id,
            Node {
                id: s_id,
                region: body,
                kind: NodeKind::Const(Lit::Str("hi".into())),
                inputs: vec![],
            },
        );
        prog.nodes.insert(
            w_id,
            Node {
                id: w_id,
                region: body,
                kind: NodeKind::BedrockCall(BedrockId::StdoutWrite),
                inputs: vec![SrcPort::RegionArg(body, 0), SrcPort::NodeOut(s_id, 0)],
            },
        );
        let reg = prog.regions.get_mut(&body).unwrap();
        reg.nodes = vec![s_id, w_id];
        reg.result_srcs = vec![SrcPort::NodeOut(w_id, 0)];

        assert_eq!(check_edit(&prog), Ok(()));
        assert_eq!(
            check_commit(&prog),
            Err(CheckError::EffectViolation {
                declared: EffectMask::PURE,
                derived: EffectMask::IO,
            })
        );
    }

    #[test]
    fn call_and_kv_bedrock_checks() {
        // Valid Call with Cap(Kv) and EffectMask::KV, plus BedrockId::KvPut and KvGet
        let mut prog = Program::new_with_holes(
            EffectMask::KV,
            vec![Type::Cap(ResourceId::Kv)],
            vec![Type::Cap(ResourceId::Kv), Type::I64],
        );
        let body = prog.body;
        prog.nodes.clear();
        let k_key = NodeId(0);
        let k_val = NodeId(1);
        let put_id = NodeId(2);
        let get_id = NodeId(3);
        let call_id = NodeId(4);

        prog.nodes.insert(
            k_key,
            Node {
                id: k_key,
                region: body,
                kind: NodeKind::Const(Lit::Str("k".into())),
                inputs: vec![],
            },
        );
        prog.nodes.insert(
            k_val,
            Node {
                id: k_val,
                region: body,
                kind: NodeKind::Const(Lit::I64(42)),
                inputs: vec![],
            },
        );
        prog.nodes.insert(
            put_id,
            Node {
                id: put_id,
                region: body,
                kind: NodeKind::BedrockCall(BedrockId::KvPut),
                inputs: vec![
                    SrcPort::RegionArg(body, 0),
                    SrcPort::NodeOut(k_key, 0),
                    SrcPort::NodeOut(k_val, 0),
                ],
            },
        );
        prog.nodes.insert(
            get_id,
            Node {
                id: get_id,
                region: body,
                kind: NodeKind::BedrockCall(BedrockId::KvGet),
                inputs: vec![SrcPort::NodeOut(put_id, 0), SrcPort::NodeOut(k_key, 0)],
            },
        );
        prog.nodes.insert(
            call_id,
            Node {
                id: call_id,
                region: body,
                kind: NodeKind::Call {
                    target: SubgraphHash([7u8; 32]),
                    arg_types: vec![Type::Cap(ResourceId::Kv), Type::I64],
                    result_types: vec![Type::Cap(ResourceId::Kv), Type::I64],
                    effects: EffectMask::KV,
                },
                inputs: vec![SrcPort::NodeOut(get_id, 0), SrcPort::NodeOut(get_id, 1)],
            },
        );
        let reg = prog.regions.get_mut(&body).unwrap();
        reg.nodes = vec![k_key, k_val, put_id, get_id, call_id];
        reg.result_srcs = vec![SrcPort::NodeOut(call_id, 0), SrcPort::NodeOut(call_id, 1)];

        assert_eq!(check_commit(&prog), Ok(EffectMask::KV));

        // Effect violation when declared_effects omits KV
        prog.declared_effects = EffectMask::IO;
        assert_eq!(
            check_commit(&prog),
            Err(CheckError::EffectViolation {
                declared: EffectMask::IO,
                derived: EffectMask::KV,
            })
        );

        // A call may not mint a flat cap, from nothing or by duplicating one it was given.
        for (args, results) in [
            (vec![], vec![Type::Cap(ResourceId::Kv)]),
            (
                vec![Type::Cap(ResourceId::Kv)],
                vec![Type::Cap(ResourceId::Kv), Type::Cap(ResourceId::Kv)],
            ),
            (
                vec![Type::Cap(ResourceId::Kv)],
                vec![Type::Cap(ResourceId::Stdout)],
            ),
        ] {
            match check_commit(&lone_call(args, results, EffectMask::KV)) {
                Err(CheckError::Structural(msg)) => {
                    assert!(msg.contains("cannot mint new capabilities"), "{msg}");
                    assert!(msg.contains("in={") && msg.contains("out={"), "{msg}");
                }
                other => panic!("{other:?}"),
            }
        }
    }

    /// A program whose body is one call, with the same signature as the call.
    fn lone_call(args: Vec<Type>, results: Vec<Type>, effects: EffectMask) -> Program {
        let mut prog = Program::new_with_holes(effects, args.clone(), results.clone());
        let body = prog.body;
        prog.nodes.clear();
        let id = NodeId(0);
        let inputs = (0..args.len())
            .map(|i| SrcPort::RegionArg(body, i as u16))
            .collect();
        let outputs = (0..results.len())
            .map(|i| SrcPort::NodeOut(id, i as u16))
            .collect();
        let kind = NodeKind::Call {
            target: SubgraphHash([7u8; 32]),
            arg_types: args,
            result_types: results,
            effects,
        };
        prog.nodes.insert(
            id,
            Node {
                id,
                region: body,
                kind,
                inputs,
            },
        );
        let reg = prog.regions.get_mut(&body).unwrap();
        reg.nodes = vec![id];
        reg.result_srcs = outputs;
        prog
    }

    #[test]
    fn call_may_consume_caps() {
        let conn = || Type::Cap(ResourceId::Conn);
        let kv = || Type::Cap(ResourceId::Kv);
        for (args, results) in [
            (vec![conn()], vec![Type::Bool, Type::I64]),
            (vec![conn(), kv()], vec![kv(), Type::Bool]),
            (vec![kv(), kv()], vec![kv()]),
            (vec![kv()], vec![kv()]),
        ] {
            let prog = lone_call(args, results, EffectMask::NET);
            assert_eq!(check_commit(&prog), Ok(EffectMask::NET));
        }
    }

    #[test]
    fn format_check_error_adds_context_for_if_capture_unconsumed_buf() {
        let src = r#"(program [] ((%flag bool) (%b buf)) -> (buf)
  (%res
    (if %flag
      (then
        ((%b2 %len) (prim buf_len %b))
        (results %b2))
      (else
        (%zero (const i64 0))
        ((%ok %fresh) (prim buf_new %zero %zero))
        (results %fresh))))
  (results %res))"#;
        let prog = crate::sexpr::parse_program(src).expect("if program parses");
        let err = check_commit(&prog).unwrap_err();
        assert!(
            matches!(err, CheckError::UnconsumedLinear { .. }),
            "{err:?}"
        );
        let formatted = format_check_error(&prog, &err);
        assert!(formatted.contains("buf"), "{formatted}");
        assert!(
            formatted.contains("if/gamma false/else branch"),
            "{formatted}"
        );
        assert!(formatted.contains("both branches"), "{formatted}");
    }

    #[test]
    fn format_check_error_adds_context_for_theta_reused_outer_buf() {
        let src = r#"(program [] ((%b buf)) -> (bytes bytes)
  (%b_after
    (theta ((%lb buf %b))
      (%stop (const bool false))
      (results %stop %lb)))
  (%x1 (prim buf_freeze %b_after))
  (%x2 (prim buf_freeze %b))
  (results %x1 %x2))"#;
        let prog = crate::sexpr::parse_program(src).expect("theta program parses");
        let err = check_commit(&prog).unwrap_err();
        assert!(
            matches!(err, CheckError::UseAfterMove { uses: 2, .. }),
            "{err:?}"
        );
        let formatted = format_check_error(&prog, &err);
        assert!(formatted.contains("buf"), "{formatted}");
        assert!(formatted.contains("used 2 times"), "{formatted}");
    }

    #[test]
    fn format_check_error_with_debug_includes_line_col_and_var_name() {
        // 1. Direct unconsumed buf binding.
        let src = "(program [] ((%raw bytes)) -> (i64)\n  (%b (prim buf_of_bytes %raw))\n  (%z (const i64 0))\n  (results %z))";
        let (prog, names, locs) = crate::sexpr::parse_program_with_debug_info(src, None).unwrap();
        let err = check_commit(&prog).unwrap_err();
        let msg = format_check_error_with_debug(&prog, &err, Some(&names), Some(&locs));
        assert!(msg.starts_with("line 2:4: "), "{msg}");
        assert!(msg.contains("unconsumed linear value `%b`"), "{msg}");

        // 2. Unconsumed (cap stdout) region arg.
        let src_cap =
            "(program [io] ((%out (cap stdout))) -> (i64)\n  (%z (const i64 0))\n  (results %z))";
        let (prog, names, locs) =
            crate::sexpr::parse_program_with_debug_info(src_cap, None).unwrap();
        let err = check_commit(&prog).unwrap_err();
        let msg = format_check_error_with_debug(&prog, &err, Some(&names), Some(&locs));
        assert!(msg.starts_with("line 1:"), "{msg}");
        assert!(msg.contains("unconsumed linear value `%out`"), "{msg}");

        // 3. Unconsumed linear value captured into an if branch.
        let src_if = "(program [] ((%flag bool) (%b buf)) -> (buf)\n  (%res\n    (if %flag\n      (then\n        ((%b2 %len) (prim buf_len %b))\n        (results %b2))\n      (else\n        (%zero (const i64 0))\n        ((%ok %fresh) (prim buf_new %zero %zero))\n        (results %fresh))))\n  (results %res))";
        let (prog, names, locs) =
            crate::sexpr::parse_program_with_debug_info(src_if, None).unwrap();
        let err = check_commit(&prog).unwrap_err();
        let msg = format_check_error_with_debug(&prog, &err, Some(&names), Some(&locs));
        assert!(msg.starts_with("line 1:"), "{msg}");
        assert!(msg.contains("unconsumed linear value `%b`"), "{msg}");

        // 4. UseAfterMove on %out.
        let src_uam = "(program [io] ((%out (cap stdout))) -> ((cap stdout) (cap stdout))\n  (%o1 (bedrock stdout_write %out \"a\"))\n  (%o2 (bedrock stdout_write %out \"b\"))\n  (results %o1 %o2))";
        let (prog, names, locs) =
            crate::sexpr::parse_program_with_debug_info(src_uam, None).unwrap();
        let err = check_commit(&prog).unwrap_err();
        let msg = format_check_error_with_debug(&prog, &err, Some(&names), Some(&locs));
        assert!(msg.starts_with("line 1:"), "{msg}");
        assert!(msg.contains("linear value `%out`"), "{msg}");
        assert!(msg.contains("used 2 times"), "{msg}");
    }
}
