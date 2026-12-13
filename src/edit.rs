use crate::check::{self, CheckError};
use crate::hash::{self, CommittedProgram};
use crate::ir::{
    BedrockId, DstPort, EffectMask, Lit, Node, NodeBlueprint, NodeId, NodeKind, PrimOp, Program,
    Region, RegionId, ResourceId, SrcPort, Type,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EditOp {
    AddNode {
        region: RegionId,
        blueprint: NodeBlueprint,
    },
    Wire {
        src: SrcPort,
        dst: DstPort,
    },
    SpliceHole {
        hole: NodeId,
        blueprint: NodeBlueprint,
        out_port: u16,
    },
    SpliceEdge {
        dst: DstPort,
        blueprint: NodeBlueprint,
        in_port: u16,
        out_port: u16,
    },
    CaptureOuter {
        outer_src: SrcPort,
        target_region: RegionId,
    },
    DeleteNode {
        node: NodeId,
    },
    Rollback {
        steps: usize,
    },
    Commit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditOutcome {
    Edited {
        created_nodes: Vec<NodeId>,
        created_holes: Vec<NodeId>,
        captured_port: Option<SrcPort>,
    },
    RolledBack {
        steps: usize,
    },
    Committed(CommittedProgram),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegalSources {
    pub dst: DstPort,
    pub in_region: Vec<SrcPort>,
    pub capture_outer: Vec<SrcPort>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegalOpTemplate {
    pub blueprint: NodeBlueprint,
    pub matching_out_ports: Vec<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditRejection {
    pub reason: String,
    pub legal_sources: Option<LegalSources>,
    pub legal_ops: Vec<LegalOpTemplate>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditTrace {
    pub declared_effects: EffectMask,
    pub args: Vec<Type>,
    pub results: Vec<Type>,
    pub ops: Vec<EditOp>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Editor {
    prog: Program,
    history: Vec<Program>,
}

impl Editor {
    pub fn new(declared_effects: EffectMask, args: Vec<Type>, results: Vec<Type>) -> Self {
        Self {
            prog: Program::new_with_holes(declared_effects, args, results),
            history: Vec::new(),
        }
    }

    pub fn from_program(prog: Program) -> Result<Self, CheckError> {
        check::check_edit(&prog)?;
        Ok(Self {
            prog,
            history: Vec::new(),
        })
    }

    pub fn program(&self) -> &Program {
        &self.prog
    }

    pub fn apply(&mut self, op: EditOp) -> Result<EditOutcome, EditRejection> {
        match op {
            EditOp::AddNode { region, blueprint } => self.apply_add_node(region, blueprint),
            EditOp::Wire { src, dst } => self.apply_wire(src, dst),
            EditOp::SpliceHole {
                hole,
                blueprint,
                out_port,
            } => self.apply_splice_hole(hole, blueprint, out_port),
            EditOp::SpliceEdge {
                dst,
                blueprint,
                in_port,
                out_port,
            } => self.apply_splice_edge(dst, blueprint, in_port, out_port),
            EditOp::CaptureOuter {
                outer_src,
                target_region,
            } => self.apply_capture_outer(outer_src, target_region),
            EditOp::DeleteNode { node } => self.apply_delete_node(node),
            EditOp::Rollback { steps } => self.apply_rollback(steps),
            EditOp::Commit => {
                let committed = self.commit()?;
                Ok(EditOutcome::Committed(committed))
            }
        }
    }

    pub fn commit(&self) -> Result<CommittedProgram, EditRejection> {
        hash::canonicalize_and_hash(&self.prog).map_err(|err| simple_rejection(err.to_string()))
    }

    pub fn legal_sources(&self, dst: DstPort) -> LegalSources {
        let Some(target_region) = self.prog.region_of_dst(dst) else {
            return LegalSources {
                dst,
                in_region: Vec::new(),
                capture_outer: Vec::new(),
            };
        };
        let Some(target_ty) = self.prog.type_of_dst(dst) else {
            return LegalSources {
                dst,
                in_region: Vec::new(),
                capture_outer: Vec::new(),
            };
        };

        let mut in_region = Vec::new();
        if let Some(reg) = self.prog.regions.get(&target_region) {
            for (idx, arg_ty) in reg.args.iter().enumerate() {
                let src = SrcPort::RegionArg(target_region, idx as u16);
                if *arg_ty == target_ty && self.is_legal_in_region_src(src, dst, &target_ty) {
                    in_region.push(src);
                }
            }
            for &nid in &reg.nodes {
                let Some(node) = self.prog.nodes.get(&nid) else {
                    continue;
                };
                if node.is_hole() {
                    continue;
                }
                for (idx, out_ty) in node.output_types().into_iter().enumerate() {
                    let src = SrcPort::NodeOut(nid, idx as u16);
                    if out_ty == target_ty && self.is_legal_in_region_src(src, dst, &target_ty) {
                        in_region.push(src);
                    }
                }
            }
        }

        let mut capture_outer = Vec::new();
        for (top_struct_node, ancestor_region) in self.strict_ancestors(target_region) {
            let Some(reg) = self.prog.regions.get(&ancestor_region) else {
                continue;
            };
            for (idx, arg_ty) in reg.args.iter().enumerate() {
                let src = SrcPort::RegionArg(ancestor_region, idx as u16);
                if *arg_ty == target_ty
                    && self.is_legal_capture_src(src, top_struct_node, &target_ty)
                {
                    capture_outer.push(src);
                }
            }
            for &nid in &reg.nodes {
                let Some(node) = self.prog.nodes.get(&nid) else {
                    continue;
                };
                if node.is_hole() {
                    continue;
                }
                for (idx, out_ty) in node.output_types().into_iter().enumerate() {
                    let src = SrcPort::NodeOut(nid, idx as u16);
                    if out_ty == target_ty
                        && self.is_legal_capture_src(src, top_struct_node, &target_ty)
                    {
                        capture_outer.push(src);
                    }
                }
            }
        }

        LegalSources {
            dst,
            in_region,
            capture_outer,
        }
    }

    pub fn legal_ops(&self, hole: NodeId) -> Vec<LegalOpTemplate> {
        let Some(node) = self.prog.nodes.get(&hole) else {
            return Vec::new();
        };
        let NodeKind::Hole(ref hole_ty) = node.kind else {
            return Vec::new();
        };

        let mut candidates = Vec::new();
        match hole_ty {
            Type::I64 => candidates.push(NodeBlueprint::Const(Lit::I64(0))),
            Type::Bool => {
                candidates.push(NodeBlueprint::Const(Lit::Bool(false)));
                candidates.push(NodeBlueprint::Const(Lit::Bool(true)));
            }
            Type::Str => candidates.push(NodeBlueprint::Const(Lit::Str(String::new()))),
            Type::Bytes => candidates.push(NodeBlueprint::Const(Lit::Bytes(Vec::new()))),
            Type::Cap(_) | Type::Buf => {}
            Type::Sum(variants) => {
                for tag in 0..variants.len() {
                    if let Ok(tag_u16) = u16::try_from(tag) {
                        candidates.push(NodeBlueprint::Inject {
                            variants: variants.clone(),
                            tag: tag_u16,
                        });
                    }
                }
            }
        }

        for op in [
            PrimOp::Add,
            PrimOp::Sub,
            PrimOp::Mul,
            PrimOp::BitAnd,
            PrimOp::Eq,
            PrimOp::Lt,
            PrimOp::StrEq,
            PrimOp::StrConcat,
            PrimOp::I64ToStr,
            PrimOp::Not,
            PrimOp::And,
            PrimOp::Or,
            PrimOp::BytesLen,
            PrimOp::BytesEq,
            PrimOp::BytesConcat,
            PrimOp::BytesAt,
            PrimOp::BytesSlice,
            PrimOp::BytesOfU8,
            PrimOp::StrAsBytes,
            PrimOp::StrFromBytes,
            PrimOp::BitOr,
            PrimOp::BitXor,
            PrimOp::BitNot,
            PrimOp::Shl,
            PrimOp::ShrU,
            PrimOp::ShrS,
        ] {
            candidates.push(NodeBlueprint::PrimOp(op));
        }

        for &id in BedrockId::ALL {
            candidates.push(NodeBlueprint::BedrockCall(id));
        }

        let gamma_forwarded = if hole_ty.is_linear() {
            vec![hole_ty.clone()]
        } else {
            Vec::new()
        };
        candidates.push(NodeBlueprint::Gamma {
            forwarded_types: gamma_forwarded,
            output_types: vec![hole_ty.clone()],
        });
        candidates.push(NodeBlueprint::Theta {
            loop_types: vec![hole_ty.clone()],
        });

        let mut templates = Vec::new();
        for blueprint in candidates {
            if !self.prog.declared_effects.contains(blueprint.leaf_effect()) {
                continue;
            }
            let matching_out_ports: Vec<u16> = blueprint
                .output_types()
                .into_iter()
                .enumerate()
                .filter_map(|(idx, ty)| (ty == *hole_ty).then_some(idx as u16))
                .collect();
            if !matching_out_ports.is_empty() {
                templates.push(LegalOpTemplate {
                    blueprint,
                    matching_out_ports,
                });
            }
        }
        templates
    }

    pub fn open_holes(&self) -> Vec<(NodeId, Type, DstPort)> {
        let mut out = Vec::new();
        for (&nid, node) in &self.prog.nodes {
            if let NodeKind::Hole(ty) = &node.kind {
                for dst in self.prog.uses_of_src(SrcPort::NodeOut(nid, 0)) {
                    out.push((nid, ty.clone(), dst));
                }
            }
        }
        out
    }

    pub fn open_linear_obligations(&self) -> Vec<(SrcPort, ResourceId)> {
        let mut out = Vec::new();
        for (&rid, reg) in &self.prog.regions {
            for (idx, ty) in reg.args.iter().enumerate() {
                if let Type::Cap(res) = ty {
                    let src = SrcPort::RegionArg(rid, idx as u16);
                    if self.prog.uses_of_src(src).is_empty() {
                        out.push((src, res.clone()));
                    }
                }
            }
            for &nid in &reg.nodes {
                let Some(node) = self.prog.nodes.get(&nid) else {
                    continue;
                };
                if node.is_hole() {
                    continue;
                }
                for (idx, ty) in node.output_types().into_iter().enumerate() {
                    if let Type::Cap(res) = ty {
                        let src = SrcPort::NodeOut(nid, idx as u16);
                        if self.prog.uses_of_src(src).is_empty() {
                            out.push((src, res));
                        }
                    }
                }
            }
        }
        out
    }

    pub fn replay_trace(trace: &EditTrace) -> Result<(Self, CommittedProgram), EditRejection> {
        let mut editor = Self::new(
            trace.declared_effects,
            trace.args.clone(),
            trace.results.clone(),
        );
        let mut last_committed = None;
        for op in &trace.ops {
            match editor.apply(op.clone())? {
                EditOutcome::Committed(committed) => {
                    last_committed = Some(committed);
                }
                _ => {
                    last_committed = None;
                }
            }
        }
        let committed = match last_committed {
            Some(cp) => cp,
            None => editor.commit()?,
        };
        Ok((editor, committed))
    }

    fn apply_add_node(
        &mut self,
        region: RegionId,
        blueprint: NodeBlueprint,
    ) -> Result<EditOutcome, EditRejection> {
        if !self.prog.regions.contains_key(&region) {
            return Err(simple_rejection(format!("missing region {region:?}")));
        }

        let mut candidate = self.prog.clone();
        let (new_nid, created_holes) =
            instantiate_blueprint(&mut candidate, region, blueprint, None, None);

        self.push_verified_candidate(
            candidate,
            EditOutcome::Edited {
                created_nodes: vec![new_nid],
                created_holes,
                captured_port: None,
            },
        )
        .map_err(|err| simple_rejection(err.to_string()))
    }

    fn apply_wire(&mut self, src: SrcPort, dst: DstPort) -> Result<EditOutcome, EditRejection> {
        let Some(src_region) = self.prog.region_of_src(src) else {
            return Err(self.wire_rejection(dst, format!("invalid source port {src:?}")));
        };
        let Some(dst_region) = self.prog.region_of_dst(dst) else {
            return Err(self.wire_rejection(dst, format!("invalid destination port {dst:?}")));
        };
        if src_region != dst_region {
            return Err(self.wire_rejection(
                dst,
                format!(
                    "cross-region wire from {src:?} ({src_region:?}) to {dst:?} ({dst_region:?})"
                ),
            ));
        }

        let Some(src_ty) = self.prog.type_of_src(src) else {
            return Err(self.wire_rejection(dst, format!("missing type for source {src:?}")));
        };
        let Some(dst_ty) = self.prog.type_of_dst(dst) else {
            return Err(self.wire_rejection(dst, format!("missing type for destination {dst:?}")));
        };
        if src_ty != dst_ty {
            return Err(self.wire_rejection(
                dst,
                format!("type mismatch at {dst:?}: expected {dst_ty:?}, got {src_ty:?}"),
            ));
        }

        let prior_src = self.prog.src_of_dst(dst);
        if self.is_hole_src(src) && prior_src != Some(src) {
            return Err(self.wire_rejection(
                dst,
                format!("cannot wire existing hole {src:?} to another destination {dst:?}"),
            ));
        }

        if src_ty.is_linear() {
            let uses = self.prog.uses_of_src(src);
            if uses.iter().any(|&u| u != dst) {
                return Err(
                    self.wire_rejection(dst, format!("linear capability {src:?} is already used"))
                );
            }
        }

        if let (SrcPort::NodeOut(src_nid, _), DstPort::NodeIn(dst_nid, _)) = (src, dst) {
            if self.prog.can_reach_in_region(dst_nid, src_nid) {
                return Err(self.wire_rejection(
                    dst,
                    format!("wiring {src:?} -> {dst:?} would create a cycle in {dst_region:?}"),
                ));
            }
        }

        let mut candidate = self.prog.clone();
        if prior_src != Some(src) {
            candidate.set_src_of_dst(dst, src);
            if let Some(SrcPort::NodeOut(hole_nid, _)) = prior_src {
                if candidate.nodes.get(&hole_nid).is_some_and(Node::is_hole) {
                    remove_node_from_region(&mut candidate, hole_nid);
                }
            }
        }

        match self.push_verified_candidate(
            candidate,
            EditOutcome::Edited {
                created_nodes: Vec::new(),
                created_holes: Vec::new(),
                captured_port: None,
            },
        ) {
            Ok(outcome) => Ok(outcome),
            Err(err) => Err(self.wire_rejection(dst, err.to_string())),
        }
    }

    fn apply_splice_hole(
        &mut self,
        hole: NodeId,
        blueprint: NodeBlueprint,
        out_port: u16,
    ) -> Result<EditOutcome, EditRejection> {
        let Some(hole_node) = self.prog.nodes.get(&hole) else {
            return Err(simple_rejection(format!("missing hole node {hole:?}")));
        };
        let NodeKind::Hole(hole_ty) = &hole_node.kind else {
            return Err(simple_rejection(format!("node {hole:?} is not a hole")));
        };
        let hole_ty = hole_ty.clone();
        let region_id = hole_node.region;

        let uses = self.prog.uses_of_src(SrcPort::NodeOut(hole, 0));
        if uses.len() != 1 {
            return Err(EditRejection {
                reason: format!(
                    "hole {hole:?} must have exactly 1 consumer, got {}",
                    uses.len()
                ),
                legal_sources: None,
                legal_ops: self.legal_ops(hole),
            });
        }
        let dst = uses[0];

        let out_types = blueprint.output_types();
        if out_types.get(out_port as usize) != Some(&hole_ty) {
            return Err(EditRejection {
                reason: format!(
                    "blueprint output port {out_port} does not match hole type {hole_ty:?}"
                ),
                legal_sources: Some(self.legal_sources(dst)),
                legal_ops: self.legal_ops(hole),
            });
        }

        let mut candidate = self.prog.clone();
        let hole_pos = candidate
            .regions
            .get(&region_id)
            .and_then(|reg| reg.nodes.iter().position(|&id| id == hole));
        let (new_nid, created_holes) =
            instantiate_blueprint(&mut candidate, region_id, blueprint, hole_pos, None);
        candidate.set_src_of_dst(dst, SrcPort::NodeOut(new_nid, out_port));
        remove_node_from_region(&mut candidate, hole);

        match self.push_verified_candidate(
            candidate,
            EditOutcome::Edited {
                created_nodes: vec![new_nid],
                created_holes,
                captured_port: None,
            },
        ) {
            Ok(outcome) => Ok(outcome),
            Err(err) => Err(EditRejection {
                reason: err.to_string(),
                legal_sources: Some(self.legal_sources(dst)),
                legal_ops: self.legal_ops(hole),
            }),
        }
    }

    fn apply_splice_edge(
        &mut self,
        dst: DstPort,
        blueprint: NodeBlueprint,
        in_port: u16,
        out_port: u16,
    ) -> Result<EditOutcome, EditRejection> {
        let Some(region_id) = self.prog.region_of_dst(dst) else {
            return Err(simple_rejection(format!(
                "invalid destination port {dst:?}"
            )));
        };
        let Some(prior_src) = self.prog.src_of_dst(dst) else {
            return Err(self.wire_rejection(dst, format!("missing source for destination {dst:?}")));
        };
        let Some(dst_ty) = self.prog.type_of_dst(dst) else {
            return Err(self.wire_rejection(dst, format!("missing type for destination {dst:?}")));
        };
        let Some(prior_ty) = self.prog.type_of_src(prior_src) else {
            return Err(self.wire_rejection(dst, format!("missing type for source {prior_src:?}")));
        };

        let in_types = blueprint.input_types();
        if in_types.get(in_port as usize) != Some(&prior_ty) {
            return Err(self.wire_rejection(
                dst,
                format!(
                    "blueprint input port {in_port} does not match wire source type {prior_ty:?}"
                ),
            ));
        }

        let out_types = blueprint.output_types();
        if out_types.get(out_port as usize) != Some(&dst_ty) {
            return Err(self.wire_rejection(
                dst,
                format!(
                    "blueprint output port {out_port} does not match destination type {dst_ty:?}"
                ),
            ));
        }

        let mut candidate = self.prog.clone();
        let insert_at = match dst {
            DstPort::NodeIn(dst_nid, _) => candidate
                .regions
                .get(&region_id)
                .and_then(|reg| reg.nodes.iter().position(|&id| id == dst_nid)),
            DstPort::RegionResult(_, _) => None,
        };

        let (new_nid, created_holes) = instantiate_blueprint(
            &mut candidate,
            region_id,
            blueprint,
            insert_at,
            Some((in_port, prior_src)),
        );
        candidate.set_src_of_dst(dst, SrcPort::NodeOut(new_nid, out_port));

        match self.push_verified_candidate(
            candidate,
            EditOutcome::Edited {
                created_nodes: vec![new_nid],
                created_holes,
                captured_port: None,
            },
        ) {
            Ok(outcome) => Ok(outcome),
            Err(err) => Err(self.wire_rejection(dst, err.to_string())),
        }
    }

    fn apply_capture_outer(
        &mut self,
        outer_src: SrcPort,
        target_region: RegionId,
    ) -> Result<EditOutcome, EditRejection> {
        let Some(outer_region) = self.prog.region_of_src(outer_src) else {
            return Err(simple_rejection(format!(
                "invalid outer source {outer_src:?}"
            )));
        };
        if !self.prog.regions.contains_key(&target_region) {
            return Err(simple_rejection(format!(
                "missing target region {target_region:?}"
            )));
        }
        if self.is_hole_src(outer_src) {
            return Err(simple_rejection(format!(
                "cannot capture hole {outer_src:?}"
            )));
        }
        let Some(ty) = self.prog.type_of_src(outer_src) else {
            return Err(simple_rejection(format!(
                "missing type for outer source {outer_src:?}"
            )));
        };

        let Some(path) = self.ancestry_path(outer_region, target_region) else {
            return Err(simple_rejection(format!(
                "{outer_src:?} in {outer_region:?} is not in a strict ancestor region of {target_region:?}"
            )));
        };

        if ty.is_linear() && !self.prog.uses_of_src(outer_src).is_empty() {
            return Err(simple_rejection(format!(
                "linear capability {outer_src:?} has already been used"
            )));
        }

        let top_struct_node = path[0].0;
        if let SrcPort::NodeOut(src_nid, _) = outer_src {
            if self.prog.can_reach_in_region(top_struct_node, src_nid) {
                return Err(simple_rejection(format!(
                    "capturing {outer_src:?} into {target_region:?} would create an ancestor cycle through {top_struct_node:?}"
                )));
            }
        }

        let mut candidate = self.prog.clone();
        let mut created_holes = Vec::new();
        let mut current_src = outer_src;

        let mut par_output_shift: Option<(NodeId, usize)> = None;
        for (parent_nid, entered_child) in path {
            let parent_node = candidate.nodes.get_mut(&parent_nid).ok_or_else(|| {
                simple_rejection(format!("missing ancestor structural node {parent_nid:?}"))
            })?;
            parent_node.inputs.push(current_src);

            match &mut parent_node.kind {
                NodeKind::Gamma {
                    branches,
                    forwarded_types,
                    output_types,
                } => {
                    let [b0, b1] = *branches;
                    let new_arg_idx = forwarded_types.len() as u16;
                    forwarded_types.push(ty.clone());
                    if ty.is_linear() {
                        output_types.push(ty.clone());
                    }

                    for branch_rid in [b0, b1] {
                        candidate
                            .regions
                            .get_mut(&branch_rid)
                            .expect("gamma branch region must exist")
                            .args
                            .push(ty.clone());
                        if ty.is_linear() {
                            let hid = alloc_hole(&mut candidate, branch_rid, ty.clone());
                            created_holes.push(hid);
                            let branch_reg = candidate
                                .regions
                                .get_mut(&branch_rid)
                                .expect("gamma branch region must exist");
                            branch_reg.results.push(ty.clone());
                            branch_reg.result_srcs.push(SrcPort::NodeOut(hid, 0));
                        }
                    }

                    current_src = SrcPort::RegionArg(entered_child, new_arg_idx);
                }
                NodeKind::Theta { body, loop_types } => {
                    let body_rid = *body;
                    let new_arg_idx = loop_types.len() as u16;
                    loop_types.push(ty.clone());

                    if ty.is_linear() {
                        let hid = alloc_hole(&mut candidate, body_rid, ty.clone());
                        created_holes.push(hid);
                        let body_reg = candidate
                            .regions
                            .get_mut(&body_rid)
                            .expect("theta body region must exist");
                        body_reg.args.push(ty.clone());
                        body_reg.results.push(ty.clone());
                        body_reg.result_srcs.push(SrcPort::NodeOut(hid, 0));
                    } else {
                        let body_reg = candidate
                            .regions
                            .get_mut(&body_rid)
                            .expect("theta body region must exist");
                        body_reg.args.push(ty.clone());
                        body_reg.results.push(ty.clone());
                        body_reg
                            .result_srcs
                            .push(SrcPort::RegionArg(body_rid, new_arg_idx));
                    }

                    current_src = SrcPort::RegionArg(body_rid, new_arg_idx);
                }
                NodeKind::Match {
                    variants,
                    arms,
                    forwarded_types,
                    output_types,
                } => {
                    let entered_arm_idx = arms
                        .iter()
                        .position(|&r| r == entered_child)
                        .ok_or_else(|| {
                            simple_rejection(format!(
                                "entered region {entered_child:?} is not an arm of match {parent_nid:?}"
                            ))
                        })?;
                    let old_fwd_len = forwarded_types.len();
                    forwarded_types.push(ty.clone());
                    if ty.is_linear() {
                        output_types.push(ty.clone());
                    }
                    let arms_snapshot = arms.clone();
                    let payload_len = variants[entered_arm_idx].len();

                    for arm_rid in arms_snapshot {
                        candidate
                            .regions
                            .get_mut(&arm_rid)
                            .expect("match arm region must exist")
                            .args
                            .push(ty.clone());
                        if ty.is_linear() {
                            let hid = alloc_hole(&mut candidate, arm_rid, ty.clone());
                            created_holes.push(hid);
                            let arm_reg = candidate
                                .regions
                                .get_mut(&arm_rid)
                                .expect("match arm region must exist");
                            arm_reg.results.push(ty.clone());
                            arm_reg.result_srcs.push(SrcPort::NodeOut(hid, 0));
                        }
                    }

                    current_src =
                        SrcPort::RegionArg(entered_child, (payload_len + old_fwd_len) as u16);
                }
                NodeKind::Par {
                    branches,
                    branch_inputs,
                    branch_outputs,
                } => {
                    // Only the entered branch gains the input (and, for a linear value, a
                    // hole-fed result threading it back out, as Gamma/Match do).
                    let entered_idx = branches
                        .iter()
                        .position(|&r| r == entered_child)
                        .ok_or_else(|| {
                            simple_rejection(format!(
                                "entered region {entered_child:?} is not a branch of par {parent_nid:?}"
                            ))
                        })?;
                    let in_pos: usize = branch_inputs[..=entered_idx].iter().map(Vec::len).sum();
                    let new_arg_idx = branch_inputs[entered_idx].len() as u16;
                    branch_inputs[entered_idx].push(ty.clone());
                    // The pushed input belongs at the end of the entered branch's slice.
                    let pushed = parent_node.inputs.pop().expect("input was just pushed");
                    parent_node.inputs.insert(in_pos, pushed);
                    if ty.is_linear() {
                        let out_pos: usize =
                            branch_outputs[..=entered_idx].iter().map(Vec::len).sum();
                        branch_outputs[entered_idx].push(ty.clone());
                        par_output_shift = Some((parent_nid, out_pos));
                    }

                    let branch_reg = candidate
                        .regions
                        .get_mut(&entered_child)
                        .expect("par branch region must exist");
                    branch_reg.args.push(ty.clone());
                    if ty.is_linear() {
                        let hid = alloc_hole(&mut candidate, entered_child, ty.clone());
                        created_holes.push(hid);
                        let branch_reg = candidate
                            .regions
                            .get_mut(&entered_child)
                            .expect("par branch region must exist");
                        branch_reg.results.push(ty.clone());
                        branch_reg.result_srcs.push(SrcPort::NodeOut(hid, 0));
                    }

                    current_src = SrcPort::RegionArg(entered_child, new_arg_idx);
                }
                _ => {
                    return Err(simple_rejection(format!(
                        "ancestor node {parent_nid:?} is not a Gamma, Theta, Match, or Par"
                    )));
                }
            }

            // A linear capture into a non-last Par branch inserts a node output in the middle:
            // renumber the existing consumers of the outputs after it.
            if let Some((par_nid, out_pos)) = par_output_shift.take() {
                shift_node_outputs(&mut candidate, par_nid, out_pos);
            }
        }

        self.push_verified_candidate(
            candidate,
            EditOutcome::Edited {
                created_nodes: Vec::new(),
                created_holes,
                captured_port: Some(current_src),
            },
        )
        .map_err(|err| simple_rejection(err.to_string()))
    }

    fn apply_delete_node(&mut self, node: NodeId) -> Result<EditOutcome, EditRejection> {
        let Some(target) = self.prog.nodes.get(&node) else {
            return Err(simple_rejection(format!("missing node {node:?}")));
        };
        if target.is_hole() {
            return Err(simple_rejection(format!(
                "cannot delete hole {node:?} directly; wire or splice it instead"
            )));
        }
        let region_id = target.region;
        let output_types = target.output_types();
        let inputs = target.inputs.clone();

        let mut candidate = self.prog.clone();
        let mut created_holes = Vec::new();

        for (out_idx, out_ty) in output_types.into_iter().enumerate() {
            let src = SrcPort::NodeOut(node, out_idx as u16);
            let consumers = candidate.uses_of_src(src);
            for dst in consumers {
                let hid = alloc_hole(&mut candidate, region_id, out_ty.clone());
                created_holes.push(hid);
                candidate.set_src_of_dst(dst, SrcPort::NodeOut(hid, 0));
            }
        }

        let mut orphan_holes = BTreeSet::new();
        for src in inputs {
            if let SrcPort::NodeOut(in_nid, _) = src {
                if candidate.nodes.get(&in_nid).is_some_and(Node::is_hole) {
                    orphan_holes.insert(in_nid);
                }
            }
        }

        remove_node_and_descendants(&mut candidate, node);
        for hole_nid in orphan_holes {
            remove_node_from_region(&mut candidate, hole_nid);
        }

        self.push_verified_candidate(
            candidate,
            EditOutcome::Edited {
                created_nodes: Vec::new(),
                created_holes,
                captured_port: None,
            },
        )
        .map_err(|err| simple_rejection(err.to_string()))
    }

    fn apply_rollback(&mut self, steps: usize) -> Result<EditOutcome, EditRejection> {
        if steps > self.history.len() {
            return Err(simple_rejection(format!(
                "cannot roll back {steps} steps; history only has {} snapshots",
                self.history.len()
            )));
        }
        if steps > 0 {
            let target_idx = self.history.len() - steps;
            let restored = self
                .history
                .drain(target_idx..)
                .next()
                .expect("target_idx < history.len()");
            self.prog = restored;
        }
        Ok(EditOutcome::RolledBack { steps })
    }

    fn push_verified_candidate(
        &mut self,
        candidate: Program,
        outcome: EditOutcome,
    ) -> Result<EditOutcome, CheckError> {
        check::check_edit(&candidate)?;
        let prev = std::mem::replace(&mut self.prog, candidate);
        self.history.push(prev);
        Ok(outcome)
    }

    fn wire_rejection(&self, dst: DstPort, reason: String) -> EditRejection {
        if self.prog.region_of_dst(dst).is_none() {
            return simple_rejection(reason);
        }
        let legal_ops = match self.prog.src_of_dst(dst) {
            Some(SrcPort::NodeOut(hid, _))
                if self.prog.nodes.get(&hid).is_some_and(Node::is_hole) =>
            {
                self.legal_ops(hid)
            }
            _ => Vec::new(),
        };
        EditRejection {
            reason,
            legal_sources: Some(self.legal_sources(dst)),
            legal_ops,
        }
    }

    fn is_hole_src(&self, src: SrcPort) -> bool {
        matches!(src, SrcPort::NodeOut(nid, _) if self.prog.nodes.get(&nid).is_some_and(Node::is_hole))
    }

    fn is_legal_in_region_src(&self, src: SrcPort, dst: DstPort, ty: &Type) -> bool {
        if let (SrcPort::NodeOut(src_nid, _), DstPort::NodeIn(dst_nid, _)) = (src, dst) {
            if self.prog.can_reach_in_region(dst_nid, src_nid) {
                return false;
            }
        }
        if ty.is_linear() && self.prog.uses_of_src(src).into_iter().any(|u| u != dst) {
            return false;
        }
        true
    }

    fn is_legal_capture_src(&self, src: SrcPort, top_struct_node: NodeId, ty: &Type) -> bool {
        if ty.is_linear() && !self.prog.uses_of_src(src).is_empty() {
            return false;
        }
        if let SrcPort::NodeOut(src_nid, _) = src {
            if self.prog.can_reach_in_region(top_struct_node, src_nid) {
                return false;
            }
        }
        true
    }

    /// Returns `(top_struct_node_in_ancestor, ancestor_region)` pairs walking upward
    /// from `target_region`'s parent up to the root region.
    fn strict_ancestors(&self, target_region: RegionId) -> Vec<(NodeId, RegionId)> {
        let mut out = Vec::new();
        let mut visited = BTreeSet::new();
        let mut curr = target_region;
        visited.insert(curr);

        while let Some(parent_nid) = self.prog.regions.get(&curr).and_then(|r| r.parent) {
            let Some(parent_node) = self.prog.nodes.get(&parent_nid) else {
                break;
            };
            let parent_reg = parent_node.region;
            if !visited.insert(parent_reg) {
                break;
            }
            // Note: `parent_nid` lives in `parent_reg`, so `parent_nid` is the
            // structural node in `parent_reg` along the path down to `target_region`.
            out.push((parent_nid, parent_reg));
            curr = parent_reg;
        }
        out
    }

    /// Returns the downward path `[(struct_node, entered_child_region), ...]` from
    /// `outer_region` down to `target_region`, or `None` if `outer_region` is not a
    /// strict ancestor of `target_region`.
    fn ancestry_path(
        &self,
        outer_region: RegionId,
        target_region: RegionId,
    ) -> Option<Vec<(NodeId, RegionId)>> {
        let mut path_rev = Vec::new();
        let mut visited = BTreeSet::new();
        let mut curr = target_region;
        visited.insert(curr);

        while let Some(parent_nid) = self.prog.regions.get(&curr).and_then(|r| r.parent) {
            let parent_node = self.prog.nodes.get(&parent_nid)?;
            let parent_reg = parent_node.region;
            if !visited.insert(parent_reg) {
                return None;
            }
            path_rev.push((parent_nid, curr));
            if parent_reg == outer_region {
                path_rev.reverse();
                return Some(path_rev);
            }
            curr = parent_reg;
        }
        None
    }
}

fn simple_rejection(reason: String) -> EditRejection {
    EditRejection {
        reason,
        legal_sources: None,
        legal_ops: Vec::new(),
    }
}

fn alloc_hole(prog: &mut Program, region: RegionId, ty: Type) -> NodeId {
    let hid = prog.alloc_node_id();
    prog.nodes.insert(
        hid,
        Node {
            id: hid,
            region,
            kind: NodeKind::Hole(ty),
            inputs: Vec::new(),
        },
    );
    prog.regions
        .get_mut(&region)
        .expect("region must exist")
        .nodes
        .push(hid);
    hid
}

fn remove_node_from_region(prog: &mut Program, nid: NodeId) {
    if let Some(node) = prog.nodes.remove(&nid) {
        if let Some(reg) = prog.regions.get_mut(&node.region) {
            reg.nodes.retain(|&id| id != nid);
        }
    }
}

fn remove_region_recursive(prog: &mut Program, rid: RegionId) {
    if let Some(reg) = prog.regions.remove(&rid) {
        for desc_nid in reg.nodes {
            if let Some(desc_node) = prog.nodes.remove(&desc_nid) {
                for child_rid in desc_node.child_regions() {
                    remove_region_recursive(prog, child_rid);
                }
            }
        }
    }
}

fn remove_node_and_descendants(prog: &mut Program, nid: NodeId) {
    if let Some(node) = prog.nodes.remove(&nid) {
        if let Some(reg) = prog.regions.get_mut(&node.region) {
            reg.nodes.retain(|&id| id != nid);
        }
        for child_rid in node.child_regions() {
            remove_region_recursive(prog, child_rid);
        }
    }
}

/// Instantiates `blueprint` inside `region`, allocating fresh typed `Hole`s for
/// all inputs (except an optional `prewired_input` slot) and any child region results.
/// If `insert_at` is `Some(idx)`, inserts the input holes and the new node before `idx`
/// in `region.nodes`.
fn instantiate_blueprint(
    prog: &mut Program,
    region: RegionId,
    blueprint: NodeBlueprint,
    insert_at: Option<usize>,
    prewired_input: Option<(u16, SrcPort)>,
) -> (NodeId, Vec<NodeId>) {
    let new_nid = prog.alloc_node_id();
    let mut created_holes = Vec::new();

    let in_types = blueprint.input_types();
    let mut inputs = Vec::with_capacity(in_types.len());
    let mut in_hole_ids = Vec::with_capacity(in_types.len());
    for (idx, in_ty) in in_types.into_iter().enumerate() {
        if let Some((pre_idx, pre_src)) = prewired_input {
            if idx == pre_idx as usize {
                inputs.push(pre_src);
                continue;
            }
        }
        let hid = prog.alloc_node_id();
        prog.nodes.insert(
            hid,
            Node {
                id: hid,
                region,
                kind: NodeKind::Hole(in_ty),
                inputs: Vec::new(),
            },
        );
        in_hole_ids.push(hid);
        created_holes.push(hid);
        inputs.push(SrcPort::NodeOut(hid, 0));
    }

    let kind = match blueprint {
        NodeBlueprint::Const(lit) => NodeKind::Const(lit),
        NodeBlueprint::PrimOp(op) => NodeKind::PrimOp(op),
        NodeBlueprint::BedrockCall(id) => NodeKind::BedrockCall(id),
        NodeBlueprint::PeriphCall { op, param } => NodeKind::PeriphCall { op, param },
        NodeBlueprint::Call {
            target,
            arg_types,
            result_types,
            effects,
        } => NodeKind::Call {
            target,
            arg_types,
            result_types,
            effects,
        },
        NodeBlueprint::Spawn {
            target,
            arg_types,
            effects,
        } => NodeKind::Spawn {
            target,
            arg_types,
            effects,
        },
        NodeBlueprint::ChanTyped { op, msg_ty } => NodeKind::ChanTyped { op, msg_ty },
        NodeBlueprint::Gamma {
            forwarded_types,
            output_types,
        } => {
            let false_rid = create_child_region_with_holes(
                prog,
                new_nid,
                forwarded_types.clone(),
                output_types.clone(),
                &mut created_holes,
            );
            let true_rid = create_child_region_with_holes(
                prog,
                new_nid,
                forwarded_types.clone(),
                output_types.clone(),
                &mut created_holes,
            );
            NodeKind::Gamma {
                branches: [false_rid, true_rid],
                forwarded_types,
                output_types,
            }
        }
        NodeBlueprint::Theta { loop_types } => {
            let mut body_results = Vec::with_capacity(1 + loop_types.len());
            body_results.push(Type::Bool);
            body_results.extend(loop_types.iter().cloned());
            let body_rid = create_child_region_with_holes(
                prog,
                new_nid,
                loop_types.clone(),
                body_results,
                &mut created_holes,
            );
            NodeKind::Theta {
                body: body_rid,
                loop_types,
            }
        }
        NodeBlueprint::Inject { variants, tag } => NodeKind::Inject { variants, tag },
        NodeBlueprint::Match {
            variants,
            forwarded_types,
            output_types,
        } => {
            let mut arms = Vec::with_capacity(variants.len());
            for fields in &variants {
                let mut arm_args = fields.clone();
                arm_args.extend(forwarded_types.iter().cloned());
                let arm_rid = create_child_region_with_holes(
                    prog,
                    new_nid,
                    arm_args,
                    output_types.clone(),
                    &mut created_holes,
                );
                arms.push(arm_rid);
            }
            NodeKind::Match {
                variants,
                arms,
                forwarded_types,
                output_types,
            }
        }
        NodeBlueprint::Par {
            branch_inputs,
            branch_outputs,
        } => {
            let branches = branch_inputs
                .iter()
                .zip(branch_outputs.iter())
                .map(|(ins, outs)| {
                    create_child_region_with_holes(
                        prog,
                        new_nid,
                        ins.clone(),
                        outs.clone(),
                        &mut created_holes,
                    )
                })
                .collect();
            NodeKind::Par {
                branches,
                branch_inputs,
                branch_outputs,
            }
        }
    };

    prog.nodes.insert(
        new_nid,
        Node {
            id: new_nid,
            region,
            kind,
            inputs,
        },
    );

    let reg = prog.regions.get_mut(&region).expect("region must exist");
    match insert_at {
        Some(idx) if idx <= reg.nodes.len() => {
            let mut to_insert = in_hole_ids;
            to_insert.push(new_nid);
            reg.nodes.splice(idx..idx, to_insert);
        }
        _ => {
            reg.nodes.extend(in_hole_ids);
            reg.nodes.push(new_nid);
        }
    }

    (new_nid, created_holes)
}

/// Renumbers every use of `NodeOut(nid, k)` with `k >= from` to `NodeOut(nid, k + 1)`, making
/// room for a new output port at index `from`.
fn shift_node_outputs(prog: &mut Program, nid: NodeId, from: usize) {
    let Some(region_id) = prog.nodes.get(&nid).map(|n| n.region) else {
        return;
    };
    let bump = |src: &mut SrcPort| {
        if let SrcPort::NodeOut(src_nid, port) = src {
            if *src_nid == nid && (*port as usize) >= from {
                *port += 1;
            }
        }
    };
    let node_ids = prog.regions[&region_id].nodes.clone();
    for user in node_ids {
        if let Some(node) = prog.nodes.get_mut(&user) {
            node.inputs.iter_mut().for_each(bump);
        }
    }
    if let Some(reg) = prog.regions.get_mut(&region_id) {
        reg.result_srcs.iter_mut().for_each(bump);
    }
}

fn create_child_region_with_holes(
    prog: &mut Program,
    parent: NodeId,
    args: Vec<Type>,
    results: Vec<Type>,
    created_holes: &mut Vec<NodeId>,
) -> RegionId {
    let rid = prog.alloc_region_id();
    let mut nodes = Vec::with_capacity(results.len());
    let mut result_srcs = Vec::with_capacity(results.len());

    for ty in &results {
        let hid = prog.alloc_node_id();
        prog.nodes.insert(
            hid,
            Node {
                id: hid,
                region: rid,
                kind: NodeKind::Hole(ty.clone()),
                inputs: Vec::new(),
            },
        );
        nodes.push(hid);
        created_holes.push(hid);
        result_srcs.push(SrcPort::NodeOut(hid, 0));
    }

    prog.regions.insert(
        rid,
        Region {
            id: rid,
            parent: Some(parent),
            args,
            results,
            nodes,
            result_srcs,
        },
    );
    rid
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_new_and_open_obligations() {
        let editor = Editor::new(
            EffectMask::IO,
            vec![Type::I64, Type::Cap(ResourceId::Stdout)],
            vec![Type::Cap(ResourceId::Stdout)],
        );
        assert_eq!(editor.open_holes().len(), 1);
        assert_eq!(
            editor.open_linear_obligations(),
            vec![(SrcPort::RegionArg(RegionId(0), 1), ResourceId::Stdout)]
        );
    }

    #[test]
    fn test_legal_ops_respects_effects_and_types() {
        let pure_editor = Editor::new(
            EffectMask::PURE,
            vec![Type::Cap(ResourceId::Stdout)],
            vec![Type::Cap(ResourceId::Stdout)],
        );
        let hole = pure_editor.open_holes()[0].0;
        let ops = pure_editor.legal_ops(hole);
        assert!(ops
            .iter()
            .all(|t| !matches!(t.blueprint, NodeBlueprint::BedrockCall(_))));
        assert!(ops.iter().any(|t| matches!(
            &t.blueprint,
            NodeBlueprint::Gamma { forwarded_types, output_types }
            if forwarded_types == &vec![Type::Cap(ResourceId::Stdout)]
                && output_types == &vec![Type::Cap(ResourceId::Stdout)]
        )));

        let io_editor = Editor::new(
            EffectMask::IO,
            vec![Type::Cap(ResourceId::Stdout)],
            vec![Type::Cap(ResourceId::Stdout)],
        );
        let io_hole = io_editor.open_holes()[0].0;
        let io_ops = io_editor.legal_ops(io_hole);
        assert!(io_ops.iter().any(|t| matches!(
            t.blueprint,
            NodeBlueprint::BedrockCall(BedrockId::StdoutWrite)
        )));
    }

    #[test]
    fn test_legal_sources_filters_types_and_cycles() {
        let editor = Editor::new(
            EffectMask::IO,
            vec![Type::I64, Type::Cap(ResourceId::Stdout)],
            vec![Type::Cap(ResourceId::Stdout)],
        );
        let root = editor.program().body;
        let sources = editor.legal_sources(DstPort::RegionResult(root, 0));
        assert_eq!(sources.in_region, vec![SrcPort::RegionArg(root, 1)]);
        assert!(sources.capture_outer.is_empty());
    }

    #[test]
    fn test_splice_edge_on_linear_wire_atomic() {
        let mut editor = Editor::new(
            EffectMask::IO,
            vec![Type::Cap(ResourceId::Stdout)],
            vec![Type::Cap(ResourceId::Stdout)],
        );
        let root = editor.program().body;
        editor
            .apply(EditOp::Wire {
                src: SrcPort::RegionArg(root, 0),
                dst: DstPort::RegionResult(root, 0),
            })
            .unwrap();
        assert!(editor.open_holes().is_empty());
        assert!(editor.open_linear_obligations().is_empty());

        // Atomically insert StdoutWrite onto RegionArg(0,0) -> RegionResult(0,0)
        let outcome = editor
            .apply(EditOp::SpliceEdge {
                dst: DstPort::RegionResult(root, 0),
                blueprint: NodeBlueprint::BedrockCall(BedrockId::StdoutWrite),
                in_port: 0,
                out_port: 0,
            })
            .unwrap();
        match outcome {
            EditOutcome::Edited {
                created_nodes,
                created_holes,
                ..
            } => {
                assert_eq!(created_nodes.len(), 1);
                assert_eq!(created_holes.len(), 1); // only Str input hole created
            }
            _ => panic!("expected Edited"),
        }

        // Linear Cap<Stdout> stays conserved with zero open linear obligations and 1 Str hole
        assert!(editor.open_linear_obligations().is_empty());
        let holes = editor.open_holes();
        assert_eq!(holes.len(), 1);
        assert_eq!(holes[0].1, Type::Str);

        // Complete the Str hole and verify commit succeeds cleanly
        editor
            .apply(EditOp::SpliceHole {
                hole: holes[0].0,
                blueprint: NodeBlueprint::Const(Lit::Str("hi".into())),
                out_port: 0,
            })
            .unwrap();
        editor
            .commit()
            .expect("spliced linear graph commits cleanly");
    }

    #[test]
    fn test_multi_capability_isolation_and_kv_legal_ops() {
        // 1. Cap(Stdout) and Cap(Kv) never leak into each other's legal_sources.
        let mut both_editor = Editor::new(
            EffectMask::IO.union(EffectMask::KV),
            vec![
                Type::Cap(ResourceId::Stdout),
                Type::Cap(ResourceId::Kv),
                Type::Str,
            ],
            vec![Type::Cap(ResourceId::Stdout), Type::Cap(ResourceId::Kv)],
        );
        let root = both_editor.program().body;

        let stdout_sources = both_editor.legal_sources(DstPort::RegionResult(root, 0));
        assert_eq!(stdout_sources.in_region, vec![SrcPort::RegionArg(root, 0)]);
        assert!(stdout_sources.capture_outer.is_empty());

        let kv_sources = both_editor.legal_sources(DstPort::RegionResult(root, 1));
        assert_eq!(kv_sources.in_region, vec![SrcPort::RegionArg(root, 1)]);
        assert!(kv_sources.capture_outer.is_empty());

        // Cross-capability wiring is rejected and reports only matching capability sources.
        let cross_err = both_editor
            .apply(EditOp::Wire {
                src: SrcPort::RegionArg(root, 1),
                dst: DstPort::RegionResult(root, 0),
            })
            .unwrap_err();
        assert_eq!(
            cross_err.legal_sources.unwrap().in_region,
            vec![SrcPort::RegionArg(root, 0)]
        );

        // Add KvGet and StdoutWrite nodes and check their outputs remain capability-isolated.
        let kv_get_nid = match both_editor
            .apply(EditOp::AddNode {
                region: root,
                blueprint: NodeBlueprint::BedrockCall(BedrockId::KvGet),
            })
            .unwrap()
        {
            EditOutcome::Edited { created_nodes, .. } => created_nodes[0],
            _ => panic!("expected Edited"),
        };
        let stdout_nid = match both_editor
            .apply(EditOp::AddNode {
                region: root,
                blueprint: NodeBlueprint::BedrockCall(BedrockId::StdoutWrite),
            })
            .unwrap()
        {
            EditOutcome::Edited { created_nodes, .. } => created_nodes[0],
            _ => panic!("expected Edited"),
        };

        let stdout_sources_after = both_editor.legal_sources(DstPort::RegionResult(root, 0));
        assert!(stdout_sources_after
            .in_region
            .contains(&SrcPort::NodeOut(stdout_nid, 0)));
        assert!(!stdout_sources_after
            .in_region
            .contains(&SrcPort::NodeOut(kv_get_nid, 0)));

        let kv_sources_after = both_editor.legal_sources(DstPort::RegionResult(root, 1));
        assert!(kv_sources_after
            .in_region
            .contains(&SrcPort::NodeOut(kv_get_nid, 0)));
        assert!(!kv_sources_after
            .in_region
            .contains(&SrcPort::NodeOut(stdout_nid, 0)));

        // 2. KvGet / KvPut appear in legal_ops ONLY when EffectMask::KV is declared.
        for effects in [EffectMask::PURE, EffectMask::IO] {
            let editor = Editor::new(
                effects,
                vec![Type::Cap(ResourceId::Kv), Type::Cap(ResourceId::Stdout)],
                vec![
                    Type::Cap(ResourceId::Kv),
                    Type::I64,
                    Type::Cap(ResourceId::Stdout),
                ],
            );
            let holes = editor.open_holes();
            for (hid, hole_ty, _) in holes {
                let ops = editor.legal_ops(hid);
                assert!(
                    ops.iter().all(|t| !matches!(
                        t.blueprint,
                        NodeBlueprint::BedrockCall(BedrockId::KvGet | BedrockId::KvPut)
                    )),
                    "KV ops leaked into {effects:?} for hole type {hole_ty:?}"
                );
                if effects == EffectMask::IO && hole_ty == Type::Cap(ResourceId::Stdout) {
                    assert!(ops.iter().any(|t| {
                        t.blueprint == NodeBlueprint::BedrockCall(BedrockId::StdoutWrite)
                            && t.matching_out_ports == vec![0]
                    }));
                } else {
                    assert!(
                        ops.iter()
                            .all(|t| t.blueprint
                                != NodeBlueprint::BedrockCall(BedrockId::StdoutWrite))
                    );
                }
            }
        }

        // With EffectMask::KV declared:
        let kv_editor = Editor::new(
            EffectMask::KV,
            vec![Type::Cap(ResourceId::Kv)],
            vec![
                Type::Cap(ResourceId::Kv),
                Type::I64,
                Type::Cap(ResourceId::Stdout),
            ],
        );
        let holes = kv_editor.open_holes();
        let kv_hole = holes
            .iter()
            .find(|h| h.1 == Type::Cap(ResourceId::Kv))
            .unwrap()
            .0;
        let i64_hole = holes.iter().find(|h| h.1 == Type::I64).unwrap().0;
        let stdout_hole = holes
            .iter()
            .find(|h| h.1 == Type::Cap(ResourceId::Stdout))
            .unwrap()
            .0;

        let kv_hole_ops = kv_editor.legal_ops(kv_hole);
        assert!(kv_hole_ops.iter().any(|t| {
            t.blueprint == NodeBlueprint::BedrockCall(BedrockId::KvGet)
                && t.matching_out_ports == vec![0]
        }));
        assert!(kv_hole_ops.iter().any(|t| {
            t.blueprint == NodeBlueprint::BedrockCall(BedrockId::KvPut)
                && t.matching_out_ports == vec![0]
        }));
        assert!(kv_hole_ops
            .iter()
            .all(|t| t.blueprint != NodeBlueprint::BedrockCall(BedrockId::StdoutWrite)));

        let i64_hole_ops = kv_editor.legal_ops(i64_hole);
        assert!(i64_hole_ops.iter().any(|t| {
            t.blueprint == NodeBlueprint::BedrockCall(BedrockId::KvGet)
                && t.matching_out_ports == vec![1]
        }));
        assert!(i64_hole_ops
            .iter()
            .all(|t| t.blueprint != NodeBlueprint::BedrockCall(BedrockId::KvPut)));

        let stdout_hole_ops = kv_editor.legal_ops(stdout_hole);
        assert!(stdout_hole_ops
            .iter()
            .all(|t| !matches!(t.blueprint, NodeBlueprint::BedrockCall(_))));
    }

    #[test]
    fn test_add_node_and_splice_hole_with_call_blueprint() {
        use crate::ir::SubgraphHash;

        // AddNode with NodeBlueprint::Call creates typed input holes and wires cleanly.
        let mut editor = Editor::new(
            EffectMask::KV,
            vec![Type::Cap(ResourceId::Kv), Type::Str],
            vec![Type::Cap(ResourceId::Kv), Type::I64],
        );
        let root = editor.program().body;
        let target = SubgraphHash([0xab; 32]);
        let call_bp = NodeBlueprint::Call {
            target,
            arg_types: vec![Type::Cap(ResourceId::Kv), Type::Str],
            result_types: vec![Type::Cap(ResourceId::Kv), Type::I64],
            effects: EffectMask::KV,
        };

        let (call_nid, created_holes) = match editor
            .apply(EditOp::AddNode {
                region: root,
                blueprint: call_bp,
            })
            .unwrap()
        {
            EditOutcome::Edited {
                created_nodes,
                created_holes,
                ..
            } => {
                assert_eq!(created_nodes.len(), 1);
                (created_nodes[0], created_holes)
            }
            _ => panic!("expected Edited"),
        };

        assert_eq!(created_holes.len(), 2);
        assert_eq!(
            editor.program().nodes[&created_holes[0]].kind,
            NodeKind::Hole(Type::Cap(ResourceId::Kv))
        );
        assert_eq!(
            editor.program().nodes[&created_holes[1]].kind,
            NodeKind::Hole(Type::Str)
        );
        assert_eq!(
            editor.program().nodes[&call_nid].kind,
            NodeKind::Call {
                target,
                arg_types: vec![Type::Cap(ResourceId::Kv), Type::Str],
                result_types: vec![Type::Cap(ResourceId::Kv), Type::I64],
                effects: EffectMask::KV,
            }
        );

        // Wire inputs and outputs of the Call node cleanly.
        editor
            .apply(EditOp::Wire {
                src: SrcPort::RegionArg(root, 0),
                dst: DstPort::NodeIn(call_nid, 0),
            })
            .unwrap();
        editor
            .apply(EditOp::Wire {
                src: SrcPort::RegionArg(root, 1),
                dst: DstPort::NodeIn(call_nid, 1),
            })
            .unwrap();
        editor
            .apply(EditOp::Wire {
                src: SrcPort::NodeOut(call_nid, 0),
                dst: DstPort::RegionResult(root, 0),
            })
            .unwrap();
        editor
            .apply(EditOp::Wire {
                src: SrcPort::NodeOut(call_nid, 1),
                dst: DstPort::RegionResult(root, 1),
            })
            .unwrap();
        assert!(editor.open_holes().is_empty());
        assert!(editor.open_linear_obligations().is_empty());

        // SpliceHole with NodeBlueprint::Call replaces the hole and creates typed input holes.
        let mut splice_editor = Editor::new(
            EffectMask::PURE,
            vec![Type::I64, Type::Bool],
            vec![Type::I64],
        );
        let splice_root = splice_editor.program().body;
        let initial_hole = splice_editor.open_holes()[0].0;
        let pure_target = SubgraphHash([0x11; 32]);
        let (spliced_nid, spliced_holes) = match splice_editor
            .apply(EditOp::SpliceHole {
                hole: initial_hole,
                blueprint: NodeBlueprint::Call {
                    target: pure_target,
                    arg_types: vec![Type::I64, Type::Bool],
                    result_types: vec![Type::I64],
                    effects: EffectMask::PURE,
                },
                out_port: 0,
            })
            .unwrap()
        {
            EditOutcome::Edited {
                created_nodes,
                created_holes,
                ..
            } => {
                assert_eq!(created_nodes.len(), 1);
                (created_nodes[0], created_holes)
            }
            _ => panic!("expected Edited"),
        };

        assert_eq!(spliced_holes.len(), 2);
        assert_eq!(
            splice_editor.program().nodes[&spliced_holes[0]].kind,
            NodeKind::Hole(Type::I64)
        );
        assert_eq!(
            splice_editor.program().nodes[&spliced_holes[1]].kind,
            NodeKind::Hole(Type::Bool)
        );
        assert_eq!(
            splice_editor
                .program()
                .src_of_dst(DstPort::RegionResult(splice_root, 0)),
            Some(SrcPort::NodeOut(spliced_nid, 0))
        );

        splice_editor
            .apply(EditOp::Wire {
                src: SrcPort::RegionArg(splice_root, 0),
                dst: DstPort::NodeIn(spliced_nid, 0),
            })
            .unwrap();
        splice_editor
            .apply(EditOp::Wire {
                src: SrcPort::RegionArg(splice_root, 1),
                dst: DstPort::NodeIn(spliced_nid, 1),
            })
            .unwrap();
        assert!(splice_editor.open_holes().is_empty());
    }
}
