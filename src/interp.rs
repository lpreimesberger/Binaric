use crate::hash::CommittedProgram;
use crate::ir::{
    BedrockId, Lit, NodeId, NodeKind, PrimOp, RegionId, ResourceId, SrcPort, SubgraphHash, Type,
};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    I64(i64),
    Bool(bool),
    Str(String),
    Bytes(Vec<u8>),
    Cap { resource: ResourceId, token_id: u64 },
    Sum {
        variants: Vec<Vec<Type>>,
        tag: u16,
        fields: Vec<Value>,
    },
}

impl Value {
    fn ty(&self) -> Type {
        match self {
            Value::I64(_) => Type::I64,
            Value::Bool(_) => Type::Bool,
            Value::Str(_) => Type::Str,
            Value::Bytes(_) => Type::Bytes,
            Value::Cap { resource, .. } => Type::Cap(*resource),
            Value::Sum { variants, .. } => Type::Sum(variants.clone()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostArg {
    I64(i64),
    Bool(bool),
    Str(String),
    Bytes(Vec<u8>),
    Cap(ResourceId),
    Sum {
        variants: Vec<Vec<Type>>,
        tag: u16,
        fields: Vec<HostArg>,
    },
}

impl HostArg {
    fn ty(&self) -> Type {
        match self {
            HostArg::I64(_) => Type::I64,
            HostArg::Bool(_) => Type::Bool,
            HostArg::Str(_) => Type::Str,
            HostArg::Bytes(_) => Type::Bytes,
            HostArg::Cap(r) => Type::Cap(*r),
            HostArg::Sum { variants, .. } => Type::Sum(variants.clone()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostResult {
    I64(i64),
    Bool(bool),
    Str(String),
    Bytes(Vec<u8>),
    Cap(ResourceId),
    Sum {
        variants: Vec<Vec<Type>>,
        tag: u16,
        fields: Vec<HostResult>,
    },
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

pub trait SubgraphResolver {
    fn resolve(&self, hash: SubgraphHash) -> Result<CommittedProgram, InterpError>;
}

pub struct EmptyResolver;

impl SubgraphResolver for EmptyResolver {
    fn resolve(&self, hash: SubgraphHash) -> Result<CommittedProgram, InterpError> {
        Err(InterpError::RuntimeError(format!(
            "unresolved subgraph call #{}",
            hash.to_hex()
        )))
    }
}

pub trait HostEnv {
    fn stdout_write(&mut self, msg: &str);
    fn kv_get(&mut self, key: &str) -> i64 {
        let _ = key;
        0
    }
    fn kv_put(&mut self, key: &str, val: i64) {
        let _ = (key, val);
    }
    fn secret_get(&mut self, key: &str) -> String {
        let _ = key;
        String::new()
    }
    fn clock_now_ms(&mut self) -> i64 {
        0
    }
    fn http_respond(&mut self, status: i64, body: &str) {
        let _ = (status, body);
    }
    fn kv_lookup(&mut self, key: &str) -> (bool, i64) {
        let _ = key;
        (false, 0)
    }
    fn secret_eq(&mut self, name: &[u8], provided: &[u8]) -> bool {
        let _ = (name, provided);
        false
    }
    fn mono_now_ns(&mut self) -> i64 {
        0
    }
    fn sleep_ms(&mut self, ms: i64) {
        let _ = ms;
    }
    fn stream_write(&mut self, data: &[u8]) -> (bool, i64) {
        (true, data.len() as i64)
    }
    fn stderr_write(&mut self, data: &[u8]) -> (bool, i64) {
        (true, data.len() as i64)
    }
    fn stream_read(&mut self, max_len: i64) -> (bool, Vec<u8>, i64) {
        let _ = max_len;
        (true, Vec::new(), 0)
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RecordingHost {
    pub lines: Vec<String>,
    pub kv: BTreeMap<String, i64>,
    pub secrets: BTreeMap<String, String>,
    pub clock_ms: i64,
    pub mono_ns: i64,
    pub stdin_buf: Vec<u8>,
    pub stdin_pos: usize,
    pub stdout_stream: Vec<u8>,
    pub stderr_stream: Vec<u8>,
    pub http_response: Option<(i64, String)>,
}

impl HostEnv for RecordingHost {
    fn stdout_write(&mut self, msg: &str) {
        self.lines.push(msg.to_string());
    }

    fn kv_get(&mut self, key: &str) -> i64 {
        self.kv.get(key).copied().unwrap_or(0)
    }

    fn kv_put(&mut self, key: &str, val: i64) {
        self.kv.insert(key.to_string(), val);
    }

    fn secret_get(&mut self, key: &str) -> String {
        self.secrets.get(key).cloned().unwrap_or_default()
    }

    fn clock_now_ms(&mut self) -> i64 {
        self.clock_ms
    }

    fn http_respond(&mut self, status: i64, body: &str) {
        self.http_response = Some((status, body.to_string()));
    }

    fn kv_lookup(&mut self, key: &str) -> (bool, i64) {
        match self.kv.get(key).copied() {
            Some(v) => (true, v),
            None => (false, 0),
        }
    }

    fn secret_eq(&mut self, name: &[u8], provided: &[u8]) -> bool {
        let Ok(name_str) = std::str::from_utf8(name) else {
            return false;
        };
        let Some(exp_str) = self.secrets.get(name_str) else {
            return false;
        };
        let exp = exp_str.as_bytes();
        let len = exp.len().max(provided.len());
        let mut diff = (exp.len() != provided.len()) as u8;
        for i in 0..len {
            let a = exp.get(i).copied().unwrap_or(0);
            let b = provided.get(i).copied().unwrap_or(0);
            diff |= a ^ b;
        }
        std::hint::black_box(diff) == 0
    }

    fn mono_now_ns(&mut self) -> i64 {
        self.mono_ns
    }

    fn sleep_ms(&mut self, ms: i64) {
        if ms > 0 {
            self.mono_ns = self.mono_ns.saturating_add(ms.saturating_mul(1_000_000));
        }
    }

    fn stream_write(&mut self, data: &[u8]) -> (bool, i64) {
        self.stdout_stream.extend_from_slice(data);
        (true, data.len() as i64)
    }

    fn stderr_write(&mut self, data: &[u8]) -> (bool, i64) {
        self.stderr_stream.extend_from_slice(data);
        (true, data.len() as i64)
    }

    fn stream_read(&mut self, max_len: i64) -> (bool, Vec<u8>, i64) {
        if max_len < 0 {
            return (false, Vec::new(), 22);
        }
        let avail = self.stdin_buf.len().saturating_sub(self.stdin_pos);
        let n = avail.min(max_len as usize);
        let chunk = self.stdin_buf[self.stdin_pos..self.stdin_pos + n].to_vec();
        self.stdin_pos += n;
        (true, chunk, 0)
    }
}

/// Executes a committed RVSDG program directly over its regions without CFG reconstruction.
pub fn exec(
    prog: &CommittedProgram,
    args: Vec<HostArg>,
    host: &mut dyn HostEnv,
    fuel: u64,
) -> Result<Vec<HostResult>, InterpError> {
    exec_with_resolver(prog, args, host, &EmptyResolver, fuel)
}

/// Executes a committed RVSDG program with an external subgraph resolver for `NodeKind::Call`.
fn mint_host_arg(
    arg: HostArg,
    expected_ty: &Type,
    idx: usize,
    next_token_id: &mut u64,
    expected_tokens: &mut BTreeMap<(ResourceId, u64), usize>,
) -> Result<Value, InterpError> {
    let actual_ty = arg.ty();
    if actual_ty != *expected_ty {
        return Err(InterpError::ArgMismatch(format!(
            "argument {idx}: expected {expected_ty:?}, got {actual_ty:?}"
        )));
    }
    match arg {
        HostArg::I64(v) => Ok(Value::I64(v)),
        HostArg::Bool(v) => Ok(Value::Bool(v)),
        HostArg::Str(s) => Ok(Value::Str(s)),
        HostArg::Bytes(b) => Ok(Value::Bytes(b)),
        HostArg::Cap(resource) => {
            let token_id = *next_token_id;
            *next_token_id += 1;
            *expected_tokens.entry((resource, token_id)).or_insert(0) += 1;
            Ok(Value::Cap { resource, token_id })
        }
        HostArg::Sum {
            variants,
            tag,
            fields,
        } => {
            let expected_fields = variants.get(tag as usize).ok_or_else(|| {
                InterpError::ArgMismatch(format!(
                    "argument {idx}: sum tag {tag} out of bounds for {} variant(s)",
                    variants.len()
                ))
            })?;
            if fields.len() != expected_fields.len() {
                return Err(InterpError::ArgMismatch(format!(
                    "argument {idx}: sum variant {tag} expected {} field(s), got {}",
                    expected_fields.len(),
                    fields.len()
                )));
            }
            let mut minted_fields = Vec::with_capacity(fields.len());
            for (field, field_ty) in fields.into_iter().zip(expected_fields.iter()) {
                minted_fields.push(mint_host_arg(
                    field,
                    field_ty,
                    idx,
                    next_token_id,
                    expected_tokens,
                )?);
            }
            Ok(Value::Sum {
                variants,
                tag,
                fields: minted_fields,
            })
        }
    }
}

fn collect_value_tokens(val: &Value, actual_tokens: &mut BTreeMap<(ResourceId, u64), usize>) {
    match val {
        Value::Cap { resource, token_id } => {
            *actual_tokens.entry((*resource, *token_id)).or_insert(0) += 1;
        }
        Value::Sum { fields, .. } => {
            for f in fields {
                collect_value_tokens(f, actual_tokens);
            }
        }
        Value::I64(_) | Value::Bool(_) | Value::Str(_) | Value::Bytes(_) => {}
    }
}

fn value_to_host_result(val: Value, expected_ty: &Type, idx: usize) -> Result<HostResult, InterpError> {
    if val.ty() != *expected_ty {
        return Err(InterpError::RuntimeError(format!(
            "result {idx}: expected {expected_ty:?}, got {:?}",
            val.ty()
        )));
    }
    match val {
        Value::I64(v) => Ok(HostResult::I64(v)),
        Value::Bool(v) => Ok(HostResult::Bool(v)),
        Value::Str(s) => Ok(HostResult::Str(s)),
        Value::Bytes(b) => Ok(HostResult::Bytes(b)),
        Value::Cap { resource, .. } => Ok(HostResult::Cap(resource)),
        Value::Sum {
            variants,
            tag,
            fields,
        } => {
            let expected_fields = variants.get(tag as usize).ok_or_else(|| {
                InterpError::RuntimeError(format!(
                    "result {idx}: sum tag {tag} out of bounds for {} variant(s)",
                    variants.len()
                ))
            })?;
            let mut host_fields = Vec::with_capacity(fields.len());
            for (field, field_ty) in fields.into_iter().zip(expected_fields.iter()) {
                host_fields.push(value_to_host_result(field, field_ty, idx)?);
            }
            Ok(HostResult::Sum {
                variants,
                tag,
                fields: host_fields,
            })
        }
    }
}

/// Executes a committed RVSDG program directly over its regions without CFG reconstruction,
/// resolving cross-subgraph `NodeKind::Call` targets via `resolver`.
pub fn exec_with_resolver(
    prog: &CommittedProgram,
    args: Vec<HostArg>,
    host: &mut dyn HostEnv,
    resolver: &dyn SubgraphResolver,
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

    for (idx, (arg, expected_ty)) in args.into_iter().zip(body.args.iter()).enumerate() {
        init_values.push(mint_host_arg(
            arg,
            expected_ty,
            idx,
            &mut next_token_id,
            &mut expected_tokens,
        )?);
    }

    let results = eval_region(ir, ir.body, &init_values, host, resolver, &mut fuel)?;

    if results.len() != body.results.len() {
        return Err(InterpError::RuntimeError(format!(
            "root region returned {} value(s), expected {}",
            results.len(),
            body.results.len()
        )));
    }

    let mut actual_tokens: BTreeMap<(ResourceId, u64), usize> = BTreeMap::new();
    for val in &results {
        collect_value_tokens(val, &mut actual_tokens);
    }

    if actual_tokens != expected_tokens {
        return Err(InterpError::TokenMismatch(format!(
            "expected capability tokens {expected_tokens:?}, got {actual_tokens:?}"
        )));
    }

    let mut host_results = Vec::with_capacity(results.len());
    for (idx, (val, expected_ty)) in results.into_iter().zip(body.results.iter()).enumerate() {
        host_results.push(value_to_host_result(val, expected_ty, idx)?);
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
    resolver: &dyn SubgraphResolver,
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
                Lit::Bytes(b) => Value::Bytes(b.clone()),
            }],
            NodeKind::PrimOp(op) => eval_prim_op(*op, &inputs)?,
            NodeKind::BedrockCall(id) => eval_bedrock_call(*id, &inputs, host)?,
            NodeKind::Call {
                target,
                arg_types,
                result_types,
                effects,
            } => {
                if *fuel == 0 {
                    return Err(InterpError::OutOfFuel);
                }
                *fuel -= 1;

                if inputs.len() != arg_types.len() {
                    return Err(InterpError::RuntimeError(format!(
                        "Call {nid:?} expected {} inputs, got {}",
                        arg_types.len(),
                        inputs.len()
                    )));
                }
                for (idx, (val, expected_ty)) in inputs.iter().zip(arg_types.iter()).enumerate() {
                    if val.ty() != *expected_ty {
                        return Err(InterpError::RuntimeError(format!(
                            "Call {nid:?} arg {idx}: expected {expected_ty:?}, got {:?}",
                            val.ty()
                        )));
                    }
                }

                let callee = resolver.resolve(*target)?;
                if callee.hash != target.0 {
                    return Err(InterpError::RuntimeError(format!(
                        "Call {nid:?} hash mismatch: expected #{}, got #{}",
                        target.to_hex(),
                        callee.hash_hex()
                    )));
                }
                if callee.program.declared_effects != *effects {
                    return Err(InterpError::RuntimeError(format!(
                        "Call {nid:?} effects mismatch: expected {:?}, got {:?}",
                        effects, callee.program.declared_effects
                    )));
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
                if callee_body.args != *arg_types {
                    return Err(InterpError::RuntimeError(format!(
                        "Call {nid:?} arg types mismatch: expected {:?}, got {:?}",
                        arg_types, callee_body.args
                    )));
                }
                if callee_body.results != *result_types {
                    return Err(InterpError::RuntimeError(format!(
                        "Call {nid:?} result types mismatch: expected {:?}, got {:?}",
                        result_types, callee_body.results
                    )));
                }

                let call_outs = eval_region(
                    &callee.program,
                    callee.program.body,
                    &inputs,
                    host,
                    resolver,
                    fuel,
                )?;
                if call_outs.len() != result_types.len() {
                    return Err(InterpError::RuntimeError(format!(
                        "Call {nid:?} returned {} outputs, expected {}",
                        call_outs.len(),
                        result_types.len()
                    )));
                }
                call_outs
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
                let branch_outs =
                    eval_region(prog, branch_region, &inputs[1..], host, resolver, fuel)?;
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

                    let body_results = eval_region(prog, *body, &state, host, resolver, fuel)?;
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
            NodeKind::Inject { variants, tag } => {
                let expected_fields = variants.get(*tag as usize).ok_or_else(|| {
                    InterpError::RuntimeError(format!(
                        "Inject {nid:?} tag {tag} out of bounds for {} variant(s)",
                        variants.len()
                    ))
                })?;
                if inputs.len() != expected_fields.len() {
                    return Err(InterpError::RuntimeError(format!(
                        "Inject {nid:?} expected {} payload inputs, got {}",
                        expected_fields.len(),
                        inputs.len()
                    )));
                }
                for (i, (val, exp_ty)) in inputs.iter().zip(expected_fields.iter()).enumerate() {
                    if val.ty() != *exp_ty {
                        return Err(InterpError::RuntimeError(format!(
                            "Inject {nid:?} payload {i}: expected {exp_ty:?}, got {:?}",
                            val.ty()
                        )));
                    }
                }
                vec![Value::Sum {
                    variants: variants.clone(),
                    tag: *tag,
                    fields: inputs,
                }]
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
                    )));
                }
                let (tag, fields) = match &inputs[0] {
                    Value::Sum {
                        variants: sum_vars,
                        tag,
                        fields,
                    } => {
                        if sum_vars != variants {
                            return Err(InterpError::RuntimeError(format!(
                                "Match {nid:?} sum type mismatch: expected {variants:?}, got {sum_vars:?}"
                            )));
                        }
                        (*tag as usize, fields)
                    }
                    other => {
                        return Err(InterpError::RuntimeError(format!(
                            "Match {nid:?} scrutinee must be Sum, got {other:?}"
                        )));
                    }
                };
                let arm_rid = *arms.get(tag).ok_or_else(|| {
                    InterpError::RuntimeError(format!(
                        "Match {nid:?} tag {tag} out of bounds for {} arm(s)",
                        arms.len()
                    ))
                })?;
                let mut arm_args = Vec::with_capacity(fields.len() + inputs.len() - 1);
                arm_args.extend(fields.iter().cloned());
                arm_args.extend(inputs[1..].iter().cloned());
                let arm_outs = eval_region(prog, arm_rid, &arm_args, host, resolver, fuel)?;
                if arm_outs.len() != output_types.len() {
                    return Err(InterpError::RuntimeError(format!(
                        "Match {nid:?} arm {tag} returned {} outputs, expected {}",
                        arm_outs.len(),
                        output_types.len()
                    )));
                }
                arm_outs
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

fn extract_cap(val: &Value, expected: ResourceId, op_name: &str) -> Result<u64, InterpError> {
    match val {
        Value::Cap { resource, token_id } if *resource == expected => Ok(*token_id),
        other => Err(InterpError::RuntimeError(format!(
            "{op_name} expected Cap<{expected:?}>, got {other:?}"
        ))),
    }
}

fn extract_str<'a>(val: &'a Value, op_name: &str, arg_idx: usize) -> Result<&'a str, InterpError> {
    match val {
        Value::Str(s) => Ok(s),
        other => Err(InterpError::RuntimeError(format!(
            "{op_name} arg {arg_idx} expected Str, got {other:?}"
        ))),
    }
}

fn extract_bytes<'a>(val: &'a Value, op_name: &str, arg_idx: usize) -> Result<&'a [u8], InterpError> {
    match val {
        Value::Bytes(b) => Ok(b),
        other => Err(InterpError::RuntimeError(format!(
            "{op_name} arg {arg_idx} expected Bytes, got {other:?}"
        ))),
    }
}

fn extract_i64(val: &Value, op_name: &str, arg_idx: usize) -> Result<i64, InterpError> {
    match val {
        Value::I64(v) => Ok(*v),
        other => Err(InterpError::RuntimeError(format!(
            "{op_name} arg {arg_idx} expected I64, got {other:?}"
        ))),
    }
}

fn eval_bedrock_call(
    id: BedrockId,
    inputs: &[Value],
    host: &mut dyn HostEnv,
) -> Result<Vec<Value>, InterpError> {
    match id {
        BedrockId::StdoutWrite => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(format!(
                    "StdoutWrite expected 2 inputs, got {}",
                    inputs.len()
                )));
            }
            let token_id = extract_cap(&inputs[0], ResourceId::Stdout, "StdoutWrite")?;
            let s = extract_str(&inputs[1], "StdoutWrite", 1)?;
            host.stdout_write(s);
            Ok(vec![Value::Cap {
                resource: ResourceId::Stdout,
                token_id,
            }])
        }
        BedrockId::KvGet => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(format!(
                    "KvGet expected 2 inputs, got {}",
                    inputs.len()
                )));
            }
            let token_id = extract_cap(&inputs[0], ResourceId::Kv, "KvGet")?;
            let key = extract_str(&inputs[1], "KvGet", 1)?;
            let val = host.kv_get(key);
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Kv,
                    token_id,
                },
                Value::I64(val),
            ])
        }
        BedrockId::KvPut => {
            if inputs.len() != 3 {
                return Err(InterpError::RuntimeError(format!(
                    "KvPut expected 3 inputs, got {}",
                    inputs.len()
                )));
            }
            let token_id = extract_cap(&inputs[0], ResourceId::Kv, "KvPut")?;
            let key = extract_str(&inputs[1], "KvPut", 1)?;
            let val = match inputs[2] {
                Value::I64(v) => v,
                ref other => {
                    return Err(InterpError::RuntimeError(format!(
                        "KvPut arg 2 expected I64, got {other:?}"
                    )));
                }
            };
            host.kv_put(key, val);
            Ok(vec![Value::Cap {
                resource: ResourceId::Kv,
                token_id,
            }])
        }
        BedrockId::SecretGet => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(format!(
                    "SecretGet expected 2 inputs, got {}",
                    inputs.len()
                )));
            }
            let token_id = extract_cap(&inputs[0], ResourceId::Secret, "SecretGet")?;
            let key = extract_str(&inputs[1], "SecretGet", 1)?;
            let val = host.secret_get(key);
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Secret,
                    token_id,
                },
                Value::Str(val),
            ])
        }
        BedrockId::ClockNowMs => {
            if inputs.len() != 1 {
                return Err(InterpError::RuntimeError(format!(
                    "ClockNowMs expected 1 input, got {}",
                    inputs.len()
                )));
            }
            let token_id = extract_cap(&inputs[0], ResourceId::Clock, "ClockNowMs")?;
            let ms = host.clock_now_ms();
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Clock,
                    token_id,
                },
                Value::I64(ms),
            ])
        }
        BedrockId::HttpRespond => {
            if inputs.len() != 3 {
                return Err(InterpError::RuntimeError(format!(
                    "HttpRespond expected 3 inputs, got {}",
                    inputs.len()
                )));
            }
            let token_id = extract_cap(&inputs[0], ResourceId::Http, "HttpRespond")?;
            let status = extract_i64(&inputs[1], "HttpRespond", 1)?;
            let body = extract_str(&inputs[2], "HttpRespond", 2)?;
            host.http_respond(status, body);
            Ok(vec![Value::Cap {
                resource: ResourceId::Http,
                token_id,
            }])
        }
        BedrockId::KvLookup => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(format!(
                    "KvLookup expected 2 inputs, got {}",
                    inputs.len()
                )));
            }
            let token_id = extract_cap(&inputs[0], ResourceId::Kv, "KvLookup")?;
            let key = extract_str(&inputs[1], "KvLookup", 1)?;
            let (hit, val) = host.kv_lookup(key);
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Kv,
                    token_id,
                },
                Value::Bool(hit),
                Value::I64(val),
            ])
        }
        BedrockId::SecretEq => {
            if inputs.len() != 3 {
                return Err(InterpError::RuntimeError(format!(
                    "SecretEq expected 3 inputs, got {}",
                    inputs.len()
                )));
            }
            let token_id = extract_cap(&inputs[0], ResourceId::Secret, "SecretEq")?;
            let name = extract_bytes(&inputs[1], "SecretEq", 1)?;
            let provided = extract_bytes(&inputs[2], "SecretEq", 2)?;
            let ok = host.secret_eq(name, provided);
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Secret,
                    token_id,
                },
                Value::Bool(ok),
            ])
        }
        BedrockId::MonoNowNs => {
            if inputs.len() != 1 {
                return Err(InterpError::RuntimeError(format!(
                    "MonoNowNs expected 1 input, got {}",
                    inputs.len()
                )));
            }
            let token_id = extract_cap(&inputs[0], ResourceId::Mono, "MonoNowNs")?;
            let ns = host.mono_now_ns();
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Mono,
                    token_id,
                },
                Value::I64(ns),
            ])
        }
        BedrockId::SleepMs => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(format!(
                    "SleepMs expected 2 inputs, got {}",
                    inputs.len()
                )));
            }
            let token_id = extract_cap(&inputs[0], ResourceId::Mono, "SleepMs")?;
            let ms = extract_i64(&inputs[1], "SleepMs", 1)?;
            host.sleep_ms(ms);
            Ok(vec![Value::Cap {
                resource: ResourceId::Mono,
                token_id,
            }])
        }
        BedrockId::StreamWrite => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(format!(
                    "StreamWrite expected 2 inputs, got {}",
                    inputs.len()
                )));
            }
            let token_id = extract_cap(&inputs[0], ResourceId::Stdout, "StreamWrite")?;
            let data = extract_bytes(&inputs[1], "StreamWrite", 1)?;
            let (ok, n_or_err) = host.stream_write(data);
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Stdout,
                    token_id,
                },
                Value::Bool(ok),
                Value::I64(n_or_err),
            ])
        }
        BedrockId::StderrWrite => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(format!(
                    "StderrWrite expected 2 inputs, got {}",
                    inputs.len()
                )));
            }
            let token_id = extract_cap(&inputs[0], ResourceId::Stderr, "StderrWrite")?;
            let data = extract_bytes(&inputs[1], "StderrWrite", 1)?;
            let (ok, n_or_err) = host.stderr_write(data);
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Stderr,
                    token_id,
                },
                Value::Bool(ok),
                Value::I64(n_or_err),
            ])
        }
        BedrockId::StreamRead => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(format!(
                    "StreamRead expected 2 inputs, got {}",
                    inputs.len()
                )));
            }
            let token_id = extract_cap(&inputs[0], ResourceId::Stdin, "StreamRead")?;
            let max_len = extract_i64(&inputs[1], "StreamRead", 1)?;
            let (ok, data, err) = host.stream_read(max_len);
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Stdin,
                    token_id,
                },
                Value::Bool(ok),
                Value::Bytes(data),
                Value::I64(err),
            ])
        }
    }
}

fn eval_prim_op(op: PrimOp, inputs: &[Value]) -> Result<Vec<Value>, InterpError> {
    let expected = op.input_types().len();
    if inputs.len() != expected {
        return Err(InterpError::RuntimeError(format!(
            "PrimOp {op:?} expected {expected} inputs, got {}",
            inputs.len()
        )));
    }
    match op {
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
        | PrimOp::ShrS => {
            let a = extract_i64(&inputs[0], "PrimOp", 0)?;
            let b = extract_i64(&inputs[1], "PrimOp", 1)?;
            let sh = (b & 63) as u32;
            let v = match op {
                PrimOp::Add => Value::I64(a.wrapping_add(b)),
                PrimOp::Sub => Value::I64(a.wrapping_sub(b)),
                PrimOp::Mul => Value::I64(a.wrapping_mul(b)),
                PrimOp::BitAnd => Value::I64(a & b),
                PrimOp::Eq => Value::Bool(a == b),
                PrimOp::Lt => Value::Bool(a < b),
                PrimOp::BitOr => Value::I64(a | b),
                PrimOp::BitXor => Value::I64(a ^ b),
                PrimOp::Shl => Value::I64(a.wrapping_shl(sh)),
                PrimOp::ShrU => Value::I64(((a as u64).wrapping_shr(sh)) as i64),
                PrimOp::ShrS => Value::I64(a.wrapping_shr(sh)),
                _ => unreachable!(),
            };
            Ok(vec![v])
        }
        PrimOp::BitNot => {
            let a = extract_i64(&inputs[0], "BitNot", 0)?;
            Ok(vec![Value::I64(!a)])
        }
        PrimOp::StrEq | PrimOp::StrConcat => {
            let a = extract_str(&inputs[0], "PrimOp", 0)?;
            let b = extract_str(&inputs[1], "PrimOp", 1)?;
            let v = match op {
                PrimOp::StrEq => Value::Bool(a == b),
                PrimOp::StrConcat => Value::Str(format!("{a}{b}")),
                _ => unreachable!(),
            };
            Ok(vec![v])
        }
        PrimOp::I64ToStr => {
            let a = extract_i64(&inputs[0], "I64ToStr", 0)?;
            Ok(vec![Value::Str(a.to_string())])
        }
        PrimOp::Not => {
            let a = match inputs[0] {
                Value::Bool(v) => v,
                ref other => {
                    return Err(InterpError::RuntimeError(format!(
                        "PrimOp Not input expected Bool, got {other:?}"
                    )));
                }
            };
            Ok(vec![Value::Bool(!a)])
        }
        PrimOp::And | PrimOp::Or => {
            let a = match inputs[0] {
                Value::Bool(v) => v,
                ref other => {
                    return Err(InterpError::RuntimeError(format!(
                        "PrimOp {op:?} lhs expected Bool, got {other:?}"
                    )));
                }
            };
            let b = match inputs[1] {
                Value::Bool(v) => v,
                ref other => {
                    return Err(InterpError::RuntimeError(format!(
                        "PrimOp {op:?} rhs expected Bool, got {other:?}"
                    )));
                }
            };
            Ok(vec![Value::Bool(if op == PrimOp::And {
                a && b
            } else {
                a || b
            })])
        }
        PrimOp::BytesLen => {
            let b = extract_bytes(&inputs[0], "BytesLen", 0)?;
            Ok(vec![Value::I64(b.len() as i64)])
        }
        PrimOp::BytesEq => {
            let a = extract_bytes(&inputs[0], "BytesEq", 0)?;
            let b = extract_bytes(&inputs[1], "BytesEq", 1)?;
            Ok(vec![Value::Bool(a == b)])
        }
        PrimOp::BytesConcat => {
            let a = extract_bytes(&inputs[0], "BytesConcat", 0)?;
            let b = extract_bytes(&inputs[1], "BytesConcat", 1)?;
            let mut out = Vec::with_capacity(a.len() + b.len());
            out.extend_from_slice(a);
            out.extend_from_slice(b);
            Ok(vec![Value::Bytes(out)])
        }
        PrimOp::BytesAt => {
            let b = extract_bytes(&inputs[0], "BytesAt", 0)?;
            let idx = extract_i64(&inputs[1], "BytesAt", 1)?;
            if idx < 0 {
                return Ok(vec![Value::Bool(false), Value::I64(0)]);
            }
            let u = idx as usize;
            if let Some(&byte) = b.get(u) {
                Ok(vec![Value::Bool(true), Value::I64(byte as i64)])
            } else {
                Ok(vec![Value::Bool(false), Value::I64(0)])
            }
        }
        PrimOp::BytesSlice => {
            let b = extract_bytes(&inputs[0], "BytesSlice", 0)?;
            let start = extract_i64(&inputs[1], "BytesSlice", 1)?;
            let len = extract_i64(&inputs[2], "BytesSlice", 2)?;
            if start < 0 || len < 0 {
                return Ok(vec![Value::Bool(false), Value::Bytes(Vec::new())]);
            }
            let s = start as usize;
            let l = len as usize;
            match s.checked_add(l) {
                Some(end) if end <= b.len() => {
                    Ok(vec![Value::Bool(true), Value::Bytes(b[s..end].to_vec())])
                }
                _ => Ok(vec![Value::Bool(false), Value::Bytes(Vec::new())]),
            }
        }
        PrimOp::BytesOfU8 => {
            let v = extract_i64(&inputs[0], "BytesOfU8", 0)?;
            Ok(vec![Value::Bytes(vec![(v & 0xff) as u8])])
        }
        PrimOp::StrAsBytes => {
            let s = extract_str(&inputs[0], "StrAsBytes", 0)?;
            Ok(vec![Value::Bytes(s.as_bytes().to_vec())])
        }
        PrimOp::StrFromBytes => {
            let b = extract_bytes(&inputs[0], "StrFromBytes", 0)?;
            match std::str::from_utf8(b) {
                Ok(s) => Ok(vec![Value::Bool(true), Value::Str(s.to_owned())]),
                Err(_) => Ok(vec![Value::Bool(false), Value::Str(String::new())]),
            }
        }
    }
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

    impl SubgraphResolver for HashMap<SubgraphHash, CommittedProgram> {
        fn resolve(&self, hash: SubgraphHash) -> Result<CommittedProgram, InterpError> {
            self.get(&hash).cloned().ok_or_else(|| {
                InterpError::RuntimeError(format!("unresolved subgraph call #{}", hash.to_hex()))
            })
        }
    }

    fn committed_with_hash(program: Program, hash_byte: u8) -> CommittedProgram {
        CommittedProgram {
            derived_effects: program.declared_effects,
            program,
            canonical_bytes: Vec::new(),
            hash: [hash_byte; 32],
        }
    }

    #[test]
    fn kv_get_and_kv_put_preserve_tokens_and_state() {
        let r0 = RegionId(0);
        let k_missing = NodeId(0);
        let g_missing = NodeId(1);
        let k_key = NodeId(2);
        let v_put = NodeId(3);
        let p_op = NodeId(4);
        let g_present = NodeId(5);

        let mut nodes = BTreeMap::new();
        nodes.insert(
            k_missing,
            Node {
                id: k_missing,
                region: r0,
                kind: NodeKind::Const(Lit::Str("missing".into())),
                inputs: vec![],
            },
        );
        nodes.insert(
            g_missing,
            Node {
                id: g_missing,
                region: r0,
                kind: NodeKind::BedrockCall(BedrockId::KvGet),
                inputs: vec![SrcPort::RegionArg(r0, 0), SrcPort::NodeOut(k_missing, 0)],
            },
        );
        nodes.insert(
            k_key,
            Node {
                id: k_key,
                region: r0,
                kind: NodeKind::Const(Lit::Str("counter".into())),
                inputs: vec![],
            },
        );
        nodes.insert(
            v_put,
            Node {
                id: v_put,
                region: r0,
                kind: NodeKind::Const(Lit::I64(99)),
                inputs: vec![],
            },
        );
        nodes.insert(
            p_op,
            Node {
                id: p_op,
                region: r0,
                kind: NodeKind::BedrockCall(BedrockId::KvPut),
                inputs: vec![
                    SrcPort::NodeOut(g_missing, 0),
                    SrcPort::NodeOut(k_key, 0),
                    SrcPort::NodeOut(v_put, 0),
                ],
            },
        );
        nodes.insert(
            g_present,
            Node {
                id: g_present,
                region: r0,
                kind: NodeKind::BedrockCall(BedrockId::KvGet),
                inputs: vec![SrcPort::NodeOut(p_op, 0), SrcPort::NodeOut(k_key, 0)],
            },
        );

        let mut regions = BTreeMap::new();
        regions.insert(
            r0,
            Region {
                id: r0,
                parent: None,
                args: vec![Type::Cap(ResourceId::Kv)],
                results: vec![Type::Cap(ResourceId::Kv), Type::I64, Type::I64],
                nodes: vec![k_missing, g_missing, k_key, v_put, p_op, g_present],
                result_srcs: vec![
                    SrcPort::NodeOut(g_present, 0),
                    SrcPort::NodeOut(g_missing, 1),
                    SrcPort::NodeOut(g_present, 1),
                ],
            },
        );

        let prog = dummy_committed(Program {
            declared_effects: EffectMask::KV,
            body: r0,
            regions,
            nodes,
            next_region_id: 1,
            next_node_id: 6,
        });

        let mut host = RecordingHost::default();
        let res = exec(&prog, vec![HostArg::Cap(ResourceId::Kv)], &mut host, 10).unwrap();
        assert_eq!(
            res,
            vec![HostResult::Cap(ResourceId::Kv), HostResult::I64(0), HostResult::I64(99)]
        );
        assert_eq!(host.kv.get("counter"), Some(&99));
    }

    fn make_kv_put_callee(key: &str, hash_byte: u8) -> CommittedProgram {
        let r0 = RegionId(0);
        let k_node = NodeId(0);
        let put_node = NodeId(1);
        let mut nodes = BTreeMap::new();
        nodes.insert(
            k_node,
            Node {
                id: k_node,
                region: r0,
                kind: NodeKind::Const(Lit::Str(key.into())),
                inputs: vec![],
            },
        );
        nodes.insert(
            put_node,
            Node {
                id: put_node,
                region: r0,
                kind: NodeKind::BedrockCall(BedrockId::KvPut),
                inputs: vec![
                    SrcPort::RegionArg(r0, 0),
                    SrcPort::NodeOut(k_node, 0),
                    SrcPort::RegionArg(r0, 1),
                ],
            },
        );
        let mut regions = BTreeMap::new();
        regions.insert(
            r0,
            Region {
                id: r0,
                parent: None,
                args: vec![Type::Cap(ResourceId::Kv), Type::I64],
                results: vec![Type::Cap(ResourceId::Kv)],
                nodes: vec![k_node, put_node],
                result_srcs: vec![SrcPort::NodeOut(put_node, 0)],
            },
        );
        committed_with_hash(
            Program {
                declared_effects: EffectMask::KV,
                body: r0,
                regions,
                nodes,
                next_region_id: 1,
                next_node_id: 2,
            },
            hash_byte,
        )
    }

    #[test]
    fn call_subgraph_resolves_and_forwards_linear_caps() {
        let callee = make_kv_put_callee("x", 0x11);
        let callee_hash = SubgraphHash(callee.hash);

        let r0 = RegionId(0);
        let call_node = NodeId(0);
        let mut nodes = BTreeMap::new();
        nodes.insert(
            call_node,
            Node {
                id: call_node,
                region: r0,
                kind: NodeKind::Call {
                    target: callee_hash,
                    arg_types: vec![Type::Cap(ResourceId::Kv), Type::I64],
                    result_types: vec![Type::Cap(ResourceId::Kv)],
                    effects: EffectMask::KV,
                },
                inputs: vec![SrcPort::RegionArg(r0, 0), SrcPort::RegionArg(r0, 1)],
            },
        );
        let mut regions = BTreeMap::new();
        regions.insert(
            r0,
            Region {
                id: r0,
                parent: None,
                args: vec![Type::Cap(ResourceId::Kv), Type::I64],
                results: vec![Type::Cap(ResourceId::Kv)],
                nodes: vec![call_node],
                result_srcs: vec![SrcPort::NodeOut(call_node, 0)],
            },
        );
        let caller = committed_with_hash(
            Program {
                declared_effects: EffectMask::KV,
                body: r0,
                regions,
                nodes,
                next_region_id: 1,
                next_node_id: 1,
            },
            0x22,
        );

        let mut resolver = HashMap::new();
        resolver.insert(callee_hash, callee);

        let mut host = RecordingHost::default();
        let res = exec_with_resolver(
            &caller,
            vec![HostArg::Cap(ResourceId::Kv), HostArg::I64(77)],
            &mut host,
            &resolver,
            10,
        )
        .unwrap();
        assert_eq!(res, vec![HostResult::Cap(ResourceId::Kv)]);
        assert_eq!(host.kv.get("x"), Some(&77));

        // EmptyResolver rejects unresolved subgraph call
        assert!(matches!(
            exec(
                &caller,
                vec![HostArg::Cap(ResourceId::Kv), HostArg::I64(77)],
                &mut host,
                10
            ),
            Err(InterpError::RuntimeError(_))
        ));
    }

    #[test]
    fn call_fuel_exhaustion_across_recursive_and_repeated_calls() {
        // Recursive self-call (infinite recursion via Call to self).
        let self_hash = SubgraphHash([0x33; 32]);
        let r0 = RegionId(0);
        let call_node = NodeId(0);
        let mut nodes = BTreeMap::new();
        nodes.insert(
            call_node,
            Node {
                id: call_node,
                region: r0,
                kind: NodeKind::Call {
                    target: self_hash,
                    arg_types: vec![Type::I64],
                    result_types: vec![Type::I64],
                    effects: EffectMask::PURE,
                },
                inputs: vec![SrcPort::RegionArg(r0, 0)],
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
                nodes: vec![call_node],
                result_srcs: vec![SrcPort::NodeOut(call_node, 0)],
            },
        );
        let rec_prog = committed_with_hash(
            Program {
                declared_effects: EffectMask::PURE,
                body: r0,
                regions,
                nodes,
                next_region_id: 1,
                next_node_id: 1,
            },
            0x33,
        );

        let mut resolver = HashMap::new();
        resolver.insert(self_hash, rec_prog.clone());

        let mut host = RecordingHost::default();
        assert_eq!(
            exec_with_resolver(&rec_prog, vec![HostArg::I64(1)], &mut host, &resolver, 4),
            Err(InterpError::OutOfFuel)
        );

        // Repeated calls in sequence: 2 calls need fuel >= 2; fuel = 1 runs out on second call.
        let leaf_hash = SubgraphHash([0x44; 32]);
        let mut leaf_regions = BTreeMap::new();
        leaf_regions.insert(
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
        let leaf = committed_with_hash(
            Program {
                declared_effects: EffectMask::PURE,
                body: r0,
                regions: leaf_regions,
                nodes: BTreeMap::new(),
                next_region_id: 1,
                next_node_id: 0,
            },
            0x44,
        );

        let c1 = NodeId(0);
        let c2 = NodeId(1);
        let mut rep_nodes = BTreeMap::new();
        for (cid, src) in [(c1, SrcPort::RegionArg(r0, 0)), (c2, SrcPort::NodeOut(c1, 0))] {
            rep_nodes.insert(
                cid,
                Node {
                    id: cid,
                    region: r0,
                    kind: NodeKind::Call {
                        target: leaf_hash,
                        arg_types: vec![Type::I64],
                        result_types: vec![Type::I64],
                        effects: EffectMask::PURE,
                    },
                    inputs: vec![src],
                },
            );
        }
        let mut rep_regions = BTreeMap::new();
        rep_regions.insert(
            r0,
            Region {
                id: r0,
                parent: None,
                args: vec![Type::I64],
                results: vec![Type::I64],
                nodes: vec![c1, c2],
                result_srcs: vec![SrcPort::NodeOut(c2, 0)],
            },
        );
        let rep_caller = committed_with_hash(
            Program {
                declared_effects: EffectMask::PURE,
                body: r0,
                regions: rep_regions,
                nodes: rep_nodes,
                next_region_id: 1,
                next_node_id: 2,
            },
            0x45,
        );

        resolver.insert(leaf_hash, leaf);
        assert_eq!(
            exec_with_resolver(&rep_caller, vec![HostArg::I64(5)], &mut host, &resolver, 1),
            Err(InterpError::OutOfFuel)
        );
        assert_eq!(
            exec_with_resolver(&rep_caller, vec![HostArg::I64(5)], &mut host, &resolver, 2),
            Ok(vec![HostResult::I64(5)])
        );
    }

    #[test]
    fn call_signature_and_hash_mismatch_protection() {
        let r0 = RegionId(0);
        let target_hash = SubgraphHash([0x55; 32]);

        let make_caller = |arg_types, result_types: Vec<Type>, effects, input_tys: Vec<Type>| {
            let call_id = NodeId(0);
            let mut nodes = BTreeMap::new();
            let inputs = (0..input_tys.len())
                .map(|i| SrcPort::RegionArg(r0, i as u16))
                .collect();
            nodes.insert(
                call_id,
                Node {
                    id: call_id,
                    region: r0,
                    kind: NodeKind::Call {
                        target: target_hash,
                        arg_types,
                        result_types: result_types.clone(),
                        effects,
                    },
                    inputs,
                },
            );
            let mut regions = BTreeMap::new();
            regions.insert(
                r0,
                Region {
                    id: r0,
                    parent: None,
                    args: input_tys,
                    results: result_types.clone(),
                    nodes: vec![call_id],
                    result_srcs: (0..result_types.len())
                        .map(|i| SrcPort::NodeOut(call_id, i as u16))
                        .collect(),
                },
            );
            committed_with_hash(
                Program {
                    declared_effects: effects,
                    body: r0,
                    regions,
                    nodes,
                    next_region_id: 1,
                    next_node_id: 1,
                },
                0x66,
            )
        };

        let caller = make_caller(
            vec![Type::I64],
            vec![Type::I64],
            EffectMask::PURE,
            vec![Type::I64],
        );

        let mut base_callee_regions = BTreeMap::new();
        base_callee_regions.insert(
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
        let valid_callee = committed_with_hash(
            Program {
                declared_effects: EffectMask::PURE,
                body: r0,
                regions: base_callee_regions.clone(),
                nodes: BTreeMap::new(),
                next_region_id: 1,
                next_node_id: 0,
            },
            0x55,
        );

        let mut host = RecordingHost::default();

        // 1. Hash mismatch
        let mut wrong_hash_callee = valid_callee.clone();
        wrong_hash_callee.hash = [0x99; 32];
        let mut res_map = HashMap::new();
        res_map.insert(target_hash, wrong_hash_callee);
        assert!(matches!(
            exec_with_resolver(&caller, vec![HostArg::I64(1)], &mut host, &res_map, 10),
            Err(InterpError::RuntimeError(_))
        ));

        // 2. Effects mismatch
        let mut wrong_eff_callee = valid_callee.clone();
        wrong_eff_callee.program.declared_effects = EffectMask::KV;
        res_map.insert(target_hash, wrong_eff_callee);
        assert!(matches!(
            exec_with_resolver(&caller, vec![HostArg::I64(1)], &mut host, &res_map, 10),
            Err(InterpError::RuntimeError(_))
        ));

        // 3. Arg types mismatch
        let mut wrong_arg_callee = valid_callee.clone();
        wrong_arg_callee.program.regions.get_mut(&r0).unwrap().args = vec![Type::Bool];
        res_map.insert(target_hash, wrong_arg_callee);
        assert!(matches!(
            exec_with_resolver(&caller, vec![HostArg::I64(1)], &mut host, &res_map, 10),
            Err(InterpError::RuntimeError(_))
        ));

        // 4. Result types mismatch
        let mut wrong_res_callee = valid_callee;
        wrong_res_callee.program.regions.get_mut(&r0).unwrap().results = vec![Type::Bool];
        res_map.insert(target_hash, wrong_res_callee);
        assert!(matches!(
            exec_with_resolver(&caller, vec![HostArg::I64(1)], &mut host, &res_map, 10),
            Err(InterpError::RuntimeError(_))
        ));
    }
}
