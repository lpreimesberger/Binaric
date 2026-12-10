use crate::hash::CommittedProgram;
use crate::ir::{BedrockId, Lit, NodeId, NodeKind, PrimOp, RegionId, ResourceId, SrcPort, Type};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    I64(i64),
    Bool(bool),
    Str(String),
    Cap { resource: ResourceId, token_id: u64 },
}

impl Value {
    fn ty(&self) -> Type {
        match self {
            Value::I64(_) => Type::I64,
            Value::Bool(_) => Type::Bool,
            Value::Str(_) => Type::Str,
            Value::Cap { resource, .. } => Type::Cap(*resource),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostArg {
    I64(i64),
    Bool(bool),
    Str(String),
    Cap(ResourceId),
}

impl HostArg {
    fn ty(&self) -> Type {
        match self {
            HostArg::I64(_) => Type::I64,
            HostArg::Bool(_) => Type::Bool,
            HostArg::Str(_) => Type::Str,
            HostArg::Cap(r) => Type::Cap(*r),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostResult {
    I64(i64),
    Bool(bool),
    Str(String),
    Cap(ResourceId),
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum InterpError {
    #[error("execution ran out of fuel")]
    OutOfFuel,
    #[error("argument mismatch: {0}")]
    ArgMismatch(String),
    #[error("linear capability token mismatch: {0}")]
    TokenMismatch(String),
    #[error("runtime error: {0}")]
    RuntimeError(String),
}

pub trait HostEnv {
    fn stdout_write(&mut self, msg: &str);
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RecordingHost {
    pub lines: Vec<String>,
}

impl HostEnv for RecordingHost {
    fn stdout_write(&mut self, msg: &str) {
        self.lines.push(msg.to_string());
    }
}

/// Executes a committed RVSDG program directly over its regions without CFG reconstruction.
pub fn exec(
    prog: &CommittedProgram,
    args: Vec<HostArg>,
    host: &mut dyn HostEnv,
    mut fuel: u64,
) -> Result<Vec<HostResult>, InterpError> {
    let ir = &prog.program;
    let body = ir
        .regions
        .get(&ir.body)
        .ok_or_else(|| InterpError::RuntimeError(format!("missing root region {:?}", ir.body)))?;

    if args.len() != body.args.len() {
        return Err(InterpError::ArgMismatch(format!(
            "expected {} argument(s), got {}",
            body.args.len(),
            args.len()
        )));
    }

    let mut next_token_id: u64 = 1;
    let mut expected_tokens: BTreeMap<(ResourceId, u64), usize> = BTreeMap::new();
    let mut init_values = Vec::with_capacity(args.len());

    for (idx, (arg, &expected_ty)) in args.into_iter().zip(body.args.iter()).enumerate() {
        let actual_ty = arg.ty();
        if actual_ty != expected_ty {
            return Err(InterpError::ArgMismatch(format!(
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

    let results = eval_region(ir, ir.body, &init_values, host, &mut fuel)?;

    if results.len() != body.results.len() {
        return Err(InterpError::RuntimeError(format!(
            "root region returned {} value(s), expected {}",
            results.len(),
            body.results.len()
        )));
    }

    let mut actual_tokens: BTreeMap<(ResourceId, u64), usize> = BTreeMap::new();
    for val in &results {
        if let Value::Cap { resource, token_id } = val {
            *actual_tokens.entry((*resource, *token_id)).or_insert(0) += 1;
        }
    }

    if actual_tokens != expected_tokens {
        return Err(InterpError::TokenMismatch(format!(
            "expected capability tokens {expected_tokens:?}, got {actual_tokens:?}"
        )));
    }

    let mut host_results = Vec::with_capacity(results.len());
    for (idx, (val, &expected_ty)) in results.into_iter().zip(body.results.iter()).enumerate() {
        if val.ty() != expected_ty {
            return Err(InterpError::RuntimeError(format!(
                "result {idx}: expected {expected_ty:?}, got {:?}",
                val.ty()
            )));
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

fn topo_sort_region(prog: &crate::ir::Program, region_id: RegionId) -> Result<Vec<NodeId>, InterpError> {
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
                    )));
                }
                if src_nid == nid {
                    return Err(InterpError::RuntimeError(format!(
                        "self-loop on node {nid:?} in {region_id:?}"
                    )));
                }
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

    if order.len() != region.nodes.len() {
        return Err(InterpError::RuntimeError(format!(
            "cycle detected in {region_id:?}"
        )));
    }

    Ok(order)
}

fn resolve_src(
    region_id: RegionId,
    region_args: &[Value],
    node_outputs: &HashMap<NodeId, Vec<Value>>,
    src: SrcPort,
) -> Result<Value, InterpError> {
    match src {
        SrcPort::RegionArg(r, idx) => {
            if r != region_id {
                return Err(InterpError::RuntimeError(format!(
                    "cross-region read from {r:?} inside {region_id:?}"
                )));
            }
            region_args
                .get(idx as usize)
                .cloned()
                .ok_or_else(|| InterpError::RuntimeError(format!("invalid region arg {r:?}[{idx}]")))
        }
        SrcPort::NodeOut(nid, idx) => node_outputs
            .get(&nid)
            .and_then(|outs| outs.get(idx as usize))
            .cloned()
            .ok_or_else(|| InterpError::RuntimeError(format!("invalid node output {nid:?}[{idx}]"))),
    }
}

fn eval_region(
    prog: &crate::ir::Program,
    region_id: RegionId,
    args: &[Value],
    host: &mut dyn HostEnv,
    fuel: &mut u64,
) -> Result<Vec<Value>, InterpError> {
    let region = prog
        .regions
        .get(&region_id)
        .ok_or_else(|| InterpError::RuntimeError(format!("missing region {region_id:?}")))?;

    if args.len() != region.args.len() {
        return Err(InterpError::RuntimeError(format!(
            "region {region_id:?} expected {} args, got {}",
            region.args.len(),
            args.len()
        )));
    }

    let order = topo_sort_region(prog, region_id)?;
    let mut node_outputs: HashMap<NodeId, Vec<Value>> = HashMap::with_capacity(order.len());

    for nid in order {
        let node = prog
            .nodes
            .get(&nid)
            .ok_or_else(|| InterpError::RuntimeError(format!("missing node {nid:?}")))?;
        let mut inputs = Vec::with_capacity(node.inputs.len());
        for &src in &node.inputs {
            inputs.push(resolve_src(region_id, args, &node_outputs, src)?);
        }

        let outs = match &node.kind {
            NodeKind::Const(lit) => vec![match lit {
                Lit::I64(v) => Value::I64(*v),
                Lit::Bool(v) => Value::Bool(*v),
                Lit::Str(s) => Value::Str(s.clone()),
            }],
            NodeKind::PrimOp(op) => eval_prim_op(*op, &inputs)?,
            NodeKind::BedrockCall(BedrockId::StdoutWrite) => {
                if inputs.len() != 2 {
                    return Err(InterpError::RuntimeError(format!(
                        "StdoutWrite expected 2 inputs, got {}",
                        inputs.len()
                    )));
                }
                let token_id = match &inputs[0] {
                    Value::Cap {
                        resource: ResourceId::Stdout,
                        token_id,
                    } => *token_id,
                    other => {
                        return Err(InterpError::RuntimeError(format!(
                            "StdoutWrite expected Cap<Stdout>, got {other:?}"
                        )));
                    }
                };
                let s = match &inputs[1] {
                    Value::Str(s) => s,
                    other => {
                        return Err(InterpError::RuntimeError(format!(
                            "StdoutWrite expected Str, got {other:?}"
                        )));
                    }
                };
                host.stdout_write(s);
                vec![Value::Cap {
                    resource: ResourceId::Stdout,
                    token_id,
                }]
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
                    )));
                }
                let pred = match inputs[0] {
                    Value::Bool(b) => b,
                    ref other => {
                        return Err(InterpError::RuntimeError(format!(
                            "Gamma {nid:?} predicate must be Bool, got {other:?}"
                        )));
                    }
                };
                let branch_region = branches[if pred { 1 } else { 0 }];
                let branch_outs = eval_region(prog, branch_region, &inputs[1..], host, fuel)?;
                if branch_outs.len() != output_types.len() {
                    return Err(InterpError::RuntimeError(format!(
                        "Gamma {nid:?} branch returned {} outputs, expected {}",
                        branch_outs.len(),
                        output_types.len()
                    )));
                }
                branch_outs
            }
            NodeKind::Theta { body, loop_types } => {
                if inputs.len() != loop_types.len() {
                    return Err(InterpError::RuntimeError(format!(
                        "Theta {nid:?} expected {} inputs, got {}",
                        loop_types.len(),
                        inputs.len()
                    )));
                }
                let mut state = inputs;
                loop {
                    if *fuel == 0 {
                        return Err(InterpError::OutOfFuel);
                    }
                    *fuel -= 1;

                    let body_results = eval_region(prog, *body, &state, host, fuel)?;
                    if body_results.len() != 1 + loop_types.len() {
                        return Err(InterpError::RuntimeError(format!(
                            "Theta {nid:?} body returned {} results, expected {}",
                            body_results.len(),
                            1 + loop_types.len()
                        )));
                    }
                    let cont = match body_results[0] {
                        Value::Bool(b) => b,
                        ref other => {
                            return Err(InterpError::RuntimeError(format!(
                                "Theta {nid:?} continue bit must be Bool, got {other:?}"
                            )));
                        }
                    };
                    let next_state = body_results[1..].to_vec();
                    if cont {
                        state = next_state;
                    } else {
                        break next_state;
                    }
                }
            }
            NodeKind::Hole(_) => {
                return Err(InterpError::RuntimeError(format!(
                    "cannot execute uncommitted Hole node {nid:?}"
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
        )));
    }

    let mut results = Vec::with_capacity(region.result_srcs.len());
    for &src in &region.result_srcs {
        results.push(resolve_src(region_id, args, &node_outputs, src)?);
    }
    Ok(results)
}

fn eval_prim_op(op: PrimOp, inputs: &[Value]) -> Result<Vec<Value>, InterpError> {
    if inputs.len() != 2 {
        return Err(InterpError::RuntimeError(format!(
            "PrimOp {op:?} expected 2 inputs, got {}",
            inputs.len()
        )));
    }
    let a = match inputs[0] {
        Value::I64(v) => v,
        ref other => {
            return Err(InterpError::RuntimeError(format!(
                "PrimOp {op:?} lhs expected I64, got {other:?}"
            )));
        }
    };
    let b = match inputs[1] {
        Value::I64(v) => v,
        ref other => {
            return Err(InterpError::RuntimeError(format!(
                "PrimOp {op:?} rhs expected I64, got {other:?}"
            )));
        }
    };
    let out = match op {
        PrimOp::Add => Value::I64(a.wrapping_add(b)),
        PrimOp::Sub => Value::I64(a.wrapping_sub(b)),
        PrimOp::Mul => Value::I64(a.wrapping_mul(b)),
        PrimOp::BitAnd => Value::I64(a & b),
        PrimOp::Eq => Value::Bool(a == b),
        PrimOp::Lt => Value::Bool(a < b),
    };
    Ok(vec![out])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{EffectMask, Node, Program, Region};

    fn dummy_committed(program: Program) -> CommittedProgram {
        CommittedProgram {
            derived_effects: program.declared_effects,
            program,
            canonical_bytes: Vec::new(),
            hash: [0u8; 32],
        }
    }

    #[test]
    fn prim_ops_and_unsorted_nodes() {
        // Nodes inserted in reverse topological order:
        // n2 = Sub(n0, n1), n1 = Const(5), n0 = Const(i64::MIN) -> wrapping sub
        let mut regions = BTreeMap::new();
        let mut nodes = BTreeMap::new();
        let r0 = RegionId(0);
        let n0 = NodeId(0);
        let n1 = NodeId(1);
        let n2 = NodeId(2);
        let n3 = NodeId(3);

        nodes.insert(
            n0,
            Node {
                id: n0,
                region: r0,
                kind: NodeKind::Const(Lit::I64(i64::MIN)),
                inputs: vec![],
            },
        );
        nodes.insert(
            n1,
            Node {
                id: n1,
                region: r0,
                kind: NodeKind::Const(Lit::I64(1)),
                inputs: vec![],
            },
        );
        nodes.insert(
            n2,
            Node {
                id: n2,
                region: r0,
                kind: NodeKind::PrimOp(PrimOp::Sub),
                inputs: vec![SrcPort::NodeOut(n0, 0), SrcPort::NodeOut(n1, 0)],
            },
        );
        nodes.insert(
            n3,
            Node {
                id: n3,
                region: r0,
                kind: NodeKind::PrimOp(PrimOp::Lt),
                inputs: vec![SrcPort::NodeOut(n0, 0), SrcPort::RegionArg(r0, 0)],
            },
        );

        regions.insert(
            r0,
            Region {
                id: r0,
                parent: None,
                args: vec![Type::I64],
                results: vec![Type::I64, Type::Bool],
                nodes: vec![n3, n2, n1, n0],
                result_srcs: vec![SrcPort::NodeOut(n2, 0), SrcPort::NodeOut(n3, 0)],
            },
        );

        let prog = dummy_committed(Program {
            declared_effects: EffectMask::PURE,
            body: r0,
            regions,
            nodes,
            next_region_id: 1,
            next_node_id: 4,
        });

        let mut host = RecordingHost::default();
        let res = exec(&prog, vec![HostArg::I64(-5)], &mut host, 100).unwrap();
        assert_eq!(res, vec![HostResult::I64(i64::MAX), HostResult::Bool(true)]);
        assert!(host.lines.is_empty());
    }

    #[test]
    fn arg_mismatch_checks() {
        let mut regions = BTreeMap::new();
        let r0 = RegionId(0);
        regions.insert(
            r0,
            Region {
                id: r0,
                parent: None,
                args: vec![Type::I64],
                results: vec![Type::I64],
                nodes: vec![],
                result_srcs: vec![SrcPort::RegionArg(r0, 0)],
            },
        );
        let prog = dummy_committed(Program {
            declared_effects: EffectMask::PURE,
            body: r0,
            regions,
            nodes: BTreeMap::new(),
            next_region_id: 1,
            next_node_id: 0,
        });

        let mut host = RecordingHost::default();
        assert!(matches!(
            exec(&prog, vec![], &mut host, 10),
            Err(InterpError::ArgMismatch(_))
        ));
        assert!(matches!(
            exec(&prog, vec![HostArg::Bool(true)], &mut host, 10),
            Err(InterpError::ArgMismatch(_))
        ));
    }

    #[test]
    fn token_conservation_rejects_drop_and_duplicate() {
        // Program takes 2 Cap<Stdout> and tries to drop one and duplicate the other.
        let mut regions = BTreeMap::new();
        let r0 = RegionId(0);
        regions.insert(
            r0,
            Region {
                id: r0,
                parent: None,
                args: vec![Type::Cap(ResourceId::Stdout), Type::Cap(ResourceId::Stdout)],
                results: vec![Type::Cap(ResourceId::Stdout), Type::Cap(ResourceId::Stdout)],
                nodes: vec![],
                // Duplicate arg 0, drop arg 1!
                result_srcs: vec![SrcPort::RegionArg(r0, 0), SrcPort::RegionArg(r0, 0)],
            },
        );
        let dup_prog = dummy_committed(Program {
            declared_effects: EffectMask::PURE,
            body: r0,
            regions,
            nodes: BTreeMap::new(),
            next_region_id: 1,
            next_node_id: 0,
        });
        let mut host = RecordingHost::default();
        assert!(matches!(
            exec(
                &dup_prog,
                vec![HostArg::Cap(ResourceId::Stdout), HostArg::Cap(ResourceId::Stdout)],
                &mut host,
                10
            ),
            Err(InterpError::TokenMismatch(_))
        ));

        // Dropped token case: takes 1 Cap<Stdout>, returns 0 results.
        let mut regions2 = BTreeMap::new();
        regions2.insert(
            r0,
            Region {
                id: r0,
                parent: None,
                args: vec![Type::Cap(ResourceId::Stdout)],
                results: vec![],
                nodes: vec![],
                result_srcs: vec![],
            },
        );
        let drop_prog = dummy_committed(Program {
            declared_effects: EffectMask::PURE,
            body: r0,
            regions: regions2,
            nodes: BTreeMap::new(),
            next_region_id: 1,
            next_node_id: 0,
        });
        assert!(matches!(
            exec(&drop_prog, vec![HostArg::Cap(ResourceId::Stdout)], &mut host, 10),
            Err(InterpError::TokenMismatch(_))
        ));
    }

    #[test]
    fn theta_out_of_fuel() {
        // Infinite loop: theta body always returns cont = true.
        let r0 = RegionId(0);
        let r1 = RegionId(1);
        let theta_id = NodeId(0);
        let c_true = NodeId(1);

        let mut nodes = BTreeMap::new();
        nodes.insert(
            theta_id,
            Node {
                id: theta_id,
                region: r0,
                kind: NodeKind::Theta {
                    body: r1,
                    loop_types: vec![Type::I64],
                },
                inputs: vec![SrcPort::RegionArg(r0, 0)],
            },
        );
        nodes.insert(
            c_true,
            Node {
                id: c_true,
                region: r1,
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
            r1,
            Region {
                id: r1,
                parent: Some(theta_id),
                args: vec![Type::I64],
                results: vec![Type::Bool, Type::I64],
                nodes: vec![c_true],
                result_srcs: vec![SrcPort::NodeOut(c_true, 0), SrcPort::RegionArg(r1, 0)],
            },
        );

        let prog = dummy_committed(Program {
            declared_effects: EffectMask::PURE,
            body: r0,
            regions,
            nodes,
            next_region_id: 2,
            next_node_id: 2,
        });

        let mut host = RecordingHost::default();
        assert_eq!(
            exec(&prog, vec![HostArg::I64(42)], &mut host, 5),
            Err(InterpError::OutOfFuel)
        );
    }

    #[test]
    fn gamma_and_stdout_write() {
        // if flag { write("yes") } else { write("no") }
        let r0 = RegionId(0);
        let r_false = RegionId(1);
        let r_true = RegionId(2);
        let gamma_id = NodeId(0);
        let s_no = NodeId(1);
        let w_no = NodeId(2);
        let s_yes = NodeId(3);
        let w_yes = NodeId(4);

        let mut nodes = BTreeMap::new();
        nodes.insert(
            gamma_id,
            Node {
                id: gamma_id,
                region: r0,
                kind: NodeKind::Gamma {
                    branches: [r_false, r_true],
                    forwarded_types: vec![Type::Cap(ResourceId::Stdout)],
                    output_types: vec![Type::Cap(ResourceId::Stdout)],
                },
                inputs: vec![SrcPort::RegionArg(r0, 0), SrcPort::RegionArg(r0, 1)],
            },
        );
        nodes.insert(
            s_no,
            Node {
                id: s_no,
                region: r_false,
                kind: NodeKind::Const(Lit::Str("no".into())),
                inputs: vec![],
            },
        );
        nodes.insert(
            w_no,
            Node {
                id: w_no,
                region: r_false,
                kind: NodeKind::BedrockCall(BedrockId::StdoutWrite),
                inputs: vec![SrcPort::RegionArg(r_false, 0), SrcPort::NodeOut(s_no, 0)],
            },
        );
        nodes.insert(
            s_yes,
            Node {
                id: s_yes,
                region: r_true,
                kind: NodeKind::Const(Lit::Str("yes".into())),
                inputs: vec![],
            },
        );
        nodes.insert(
            w_yes,
            Node {
                id: w_yes,
                region: r_true,
                kind: NodeKind::BedrockCall(BedrockId::StdoutWrite),
                inputs: vec![SrcPort::RegionArg(r_true, 0), SrcPort::NodeOut(s_yes, 0)],
            },
        );

        let mut regions = BTreeMap::new();
        regions.insert(
            r0,
            Region {
                id: r0,
                parent: None,
                args: vec![Type::Bool, Type::Cap(ResourceId::Stdout)],
                results: vec![Type::Cap(ResourceId::Stdout)],
                nodes: vec![gamma_id],
                result_srcs: vec![SrcPort::NodeOut(gamma_id, 0)],
            },
        );
        regions.insert(
            r_false,
            Region {
                id: r_false,
                parent: Some(gamma_id),
                args: vec![Type::Cap(ResourceId::Stdout)],
                results: vec![Type::Cap(ResourceId::Stdout)],
                nodes: vec![w_no, s_no], // intentionally unsorted
                result_srcs: vec![SrcPort::NodeOut(w_no, 0)],
            },
        );
        regions.insert(
            r_true,
            Region {
                id: r_true,
                parent: Some(gamma_id),
                args: vec![Type::Cap(ResourceId::Stdout)],
                results: vec![Type::Cap(ResourceId::Stdout)],
                nodes: vec![s_yes, w_yes],
                result_srcs: vec![SrcPort::NodeOut(w_yes, 0)],
            },
        );

        let prog = dummy_committed(Program {
            declared_effects: EffectMask::IO,
            body: r0,
            regions,
            nodes,
            next_region_id: 3,
            next_node_id: 5,
        });

        let mut host = RecordingHost::default();
        let res = exec(
            &prog,
            vec![HostArg::Bool(false), HostArg::Cap(ResourceId::Stdout)],
            &mut host,
            10,
        )
        .unwrap();
        assert_eq!(res, vec![HostResult::Cap(ResourceId::Stdout)]);
        assert_eq!(host.lines, vec!["no"]);

        let res2 = exec(
            &prog,
            vec![HostArg::Bool(true), HostArg::Cap(ResourceId::Stdout)],
            &mut host,
            10,
        )
        .unwrap();
        assert_eq!(res2, vec![HostResult::Cap(ResourceId::Stdout)]);
        assert_eq!(host.lines, vec!["no", "yes"]);
    }
}
