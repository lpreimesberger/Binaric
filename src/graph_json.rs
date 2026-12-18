// Copyright (c) 2026 Creative Artistic Technology Camp

use crate::bundle::{
    collect_store_provenance_detailed, Bundle, BundleInspectRoot, BundleNameEntry, CellOrigin,
    SignatureVerdict, TrustedPubKey,
};
use crate::cloud::format_effect_names;
use crate::edit::{Editor, LegalSources};
use crate::hash::{chan_typed_contract_id, CommittedProgram};
use crate::interp::SubgraphResolver;
use crate::ir::{
    chan_typed_cap_law, CapLaw, DstPort, EffectMask, Lit, Node, NodeKind, Program, RegionId,
    ResourceId, SrcPort, SubgraphHash, Type,
};
use crate::sexpr::{format_type, print_program_annotated, DebugVarNames, SexprSpan};
use crate::store::Store;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub const GRAPH_JSON_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphJsonDocument {
    pub schema_version: u32,
    pub source_kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle: Option<BundleGraphMeta>,
    pub entry: Option<String>,
    pub subgraphs: Vec<SubgraphGraphJson>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open_holes: Vec<HoleGraphJson>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open_linear_obligations: Vec<LinearObligationJson>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleSignerJson {
    pub alg: String,
    pub pubkey_sha256: String,
    pub verdict: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleGraphMeta {
    pub bundle_id: String,
    pub bundle_version: u16,
    pub hash_version: u32,
    pub file_bytes: usize,
    pub signature_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance_status: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signers: Vec<BundleSignerJson>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meta: Option<String>,
    pub sidecars_present: Vec<String>,
    pub roots: Vec<BundleInspectRoot>,
    pub names: Vec<BundleNameEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubgraphGraphJson {
    pub hash: Option<String>,
    pub name: Option<String>,
    pub is_root: bool,
    #[serde(default)]
    pub sealed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<CellOrigin>,
    pub declared_effects: u64,
    pub declared_effect_names: Vec<String>,
    pub derived_effects: Option<u64>,
    pub derived_effect_names: Vec<String>,
    pub body_region: u32,
    pub sexpr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub var_names: Option<DebugVarNames>,
    pub call_targets: Vec<String>,
    pub regions: Vec<RegionGraphJson>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegionGraphJson {
    pub id: u32,
    pub parent_node: Option<u32>,
    pub role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arm_index: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sexpr_span: Option<SexprSpan>,
    pub args: Vec<PortJson>,
    pub results: Vec<PortJson>,
    pub nodes: Vec<NodeGraphJson>,
    pub edges: Vec<EdgeGraphJson>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortJson {
    pub index: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(rename = "type")]
    pub ty: String,
    pub is_linear: bool,
    pub cap_resource: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeGraphJson {
    pub id: u32,
    pub kind: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sexpr_span: Option<SexprSpan>,
    pub child_regions: Vec<u32>,
    pub inputs: Vec<PortJson>,
    pub outputs: Vec<PortJson>,
    pub is_linear_touching: bool,
    pub provenance: ProvenanceJson,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lit_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lit_value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prim: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bedrock: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contract_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cap_law: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effect: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub call_target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub call_target_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_target_sealed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inject_tag: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sum_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hole_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceJson {
    pub subgraph: Option<String>,
    pub region: u32,
    pub node: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeGraphJson {
    pub from: EndpointJson,
    pub to: EndpointJson,
    #[serde(rename = "type")]
    pub ty: String,
    pub is_linear: bool,
    pub cap_resource: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EndpointJson {
    RegionArg { region: u32, port: u16 },
    NodeOut { node: u32, port: u16 },
    NodeIn { node: u32, port: u16 },
    RegionResult { region: u32, port: u16 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HoleGraphJson {
    pub hole_id: u32,
    pub region: u32,
    #[serde(rename = "type")]
    pub ty: String,
    pub dst: EndpointJson,
    pub legal_sources: LegalSources,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinearObligationJson {
    pub src: EndpointJson,
    pub resource: String,
}

fn port_from_type(index: u16, ty: &Type) -> PortJson {
    PortJson {
        index,
        name: None,
        ty: format_type(ty),
        is_linear: ty.is_linear(),
        cap_resource: match ty {
            Type::Cap(res) => Some(res.name().to_string()),
            _ => None,
        },
    }
}

fn ports_from_slice(types: &[Type]) -> Vec<PortJson> {
    types
        .iter()
        .enumerate()
        .map(|(i, ty)| port_from_type(i as u16, ty))
        .collect()
}

fn endpoint_from_src(src: SrcPort) -> EndpointJson {
    match src {
        SrcPort::RegionArg(rid, port) => EndpointJson::RegionArg {
            region: rid.0,
            port,
        },
        SrcPort::NodeOut(nid, port) => EndpointJson::NodeOut { node: nid.0, port },
    }
}

fn endpoint_from_dst(dst: DstPort) -> EndpointJson {
    match dst {
        DstPort::NodeIn(nid, port) => EndpointJson::NodeIn { node: nid.0, port },
        DstPort::RegionResult(rid, port) => EndpointJson::RegionResult {
            region: rid.0,
            port,
        },
    }
}

fn resolve_src_type(prog: &Program, src: SrcPort) -> Option<Type> {
    match src {
        SrcPort::RegionArg(rid, port) => prog
            .regions
            .get(&rid)
            .and_then(|reg| reg.args.get(port as usize))
            .cloned(),
        SrcPort::NodeOut(nid, port) => prog
            .nodes
            .get(&nid)
            .and_then(|node| node.output_types().get(port as usize).cloned()),
    }
}

fn effect_label_single(mask: EffectMask) -> Option<String> {
    let names = format_effect_names(mask);
    if names.is_empty() {
        Some("pure".to_string())
    } else {
        Some(names.join(","))
    }
}

fn format_cap_law(law: CapLaw) -> String {
    match law {
        CapLaw::Preserve => "preserve".to_string(),
        CapLaw::MintDerived { parent, child } => {
            format!("mint_derived({}->{})", parent.name(), format_type(&child))
        }
        CapLaw::MintDerived2 { parent, children } => format!(
            "mint_derived({}->{},{})",
            parent.name(),
            children[0].name(),
            children[1].name()
        ),
        CapLaw::Destroy { target } => format!("destroy({})", target.name()),
        CapLaw::DestroyTotal { target } => format!("destroy_total({})", target.name()),
        CapLaw::Hand { keep, give } => format!("hand({},{})", keep.name(), format_type(&give)),
    }
}

fn format_lit_bytes(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(4 + bytes.len() * 2);
    s.push_str("#x\"");
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s.push('"');
    s
}

fn region_role_map(prog: &Program) -> BTreeMap<RegionId, (&'static str, Option<usize>)> {
    let mut map = BTreeMap::new();
    map.insert(prog.body, ("body", None));
    for node in prog.nodes.values() {
        match &node.kind {
            NodeKind::Gamma { branches, .. } => {
                map.insert(branches[0], ("gamma_false", None));
                map.insert(branches[1], ("gamma_true", None));
            }
            NodeKind::Theta { body, .. } => {
                map.insert(*body, ("theta_body", None));
            }
            NodeKind::Match { arms, .. } => {
                for (arm_idx, &arm_rid) in arms.iter().enumerate() {
                    map.insert(arm_rid, ("match_arm", Some(arm_idx)));
                }
            }
            NodeKind::Par { branches, .. } => {
                for (branch_idx, &branch_rid) in branches.iter().enumerate() {
                    map.insert(branch_rid, ("par_branch", Some(branch_idx)));
                }
            }
            _ => {}
        }
    }
    map
}

fn build_node_json(
    node: &Node,
    subgraph_hex: Option<&str>,
    known_names: &BTreeMap<SubgraphHash, String>,
    sealed_hashes: &BTreeSet<SubgraphHash>,
    var_names: &DebugVarNames,
    node_span: Option<SexprSpan>,
) -> NodeGraphJson {
    let input_types = node.input_types();
    let output_types = node.output_types();
    let inputs = ports_from_slice(&input_types);
    let mut outputs = ports_from_slice(&output_types);
    if !node.is_hole() {
        for (p, port) in outputs.iter_mut().enumerate() {
            port.name = var_names
                .get_node_output(node.id, p as u16)
                .map(str::to_string);
        }
    }
    let is_linear_touching =
        inputs.iter().any(|p| p.is_linear) || outputs.iter().any(|p| p.is_linear);
    let child_regions: Vec<u32> = node.child_regions().into_iter().map(|r| r.0).collect();

    let mut out = NodeGraphJson {
        id: node.id.0,
        kind: String::new(),
        label: String::new(),
        sexpr_span: node_span,
        child_regions,
        inputs,
        outputs,
        is_linear_touching,
        provenance: ProvenanceJson {
            subgraph: subgraph_hex.map(str::to_string),
            region: node.region.0,
            node: node.id.0,
        },
        lit_kind: None,
        lit_value: None,
        prim: None,
        bedrock: None,
        contract_id: None,
        cap_law: None,
        effect: None,
        call_target: None,
        call_target_name: None,
        call_target_sealed: None,
        inject_tag: None,
        sum_type: None,
        hole_type: None,
    };

    match &node.kind {
        NodeKind::Const(lit) => {
            out.kind = "const".to_string();
            let (lk, lv, short) = match lit {
                Lit::I64(v) => ("i64", v.to_string(), format!("const {v}")),
                Lit::Bool(b) => ("bool", b.to_string(), format!("const {b}")),
                Lit::Str(s) => ("str", s.clone(), format!("const {s:?}")),
                Lit::Bytes(b) => {
                    let hx = format_lit_bytes(b);
                    let preview = if b.len() > 8 {
                        format!("const bytes[{}]", b.len())
                    } else {
                        format!("const {hx}")
                    };
                    ("bytes", hx, preview)
                }
            };
            out.label = short;
            out.lit_kind = Some(lk.to_string());
            out.lit_value = Some(lv);
        }
        NodeKind::PrimOp(op) => {
            let pname = op.name();
            out.kind = "prim".to_string();
            out.label = format!("prim {pname}");
            out.prim = Some(pname.to_string());
        }
        NodeKind::BedrockCall(id) => {
            let bname = id.name();
            out.kind = "bedrock".to_string();
            out.label = format!("bedrock {bname}");
            out.bedrock = Some(bname.to_string());
            out.contract_id = Some(id.contract_id().to_string());
            out.cap_law = Some(format_cap_law(id.cap_law()));
            out.effect = effect_label_single(id.effect());
        }
        // Hardware contracts reuse the v1 `bedrock` kind so existing viewers render them;
        // the instance is in the label and `contract_id` is `binaric.hw.*`.
        NodeKind::PeriphCall { op, param } => {
            let bname = op.name();
            out.kind = "bedrock".to_string();
            out.label = format!("bedrock {bname} {}", op.cap(*param).name());
            out.bedrock = Some(bname.to_string());
            out.contract_id = Some(op.contract_id().to_string());
            out.cap_law = Some(format_cap_law(op.cap_law()));
            out.effect = effect_label_single(op.effect());
        }
        NodeKind::Call {
            target, effects, ..
        } => {
            let target_hex = target.to_hex();
            let target_name = known_names.get(target).cloned();
            let display = target_name
                .as_deref()
                .map(|n| format!("call @{n}"))
                .unwrap_or_else(|| format!("call #{}", &target_hex[..12]));
            out.kind = "call".to_string();
            out.label = display;
            out.call_target = Some(target_hex);
            out.call_target_name = target_name;
            out.call_target_sealed = Some(sealed_hashes.contains(target));
            out.effect = effect_label_single(*effects);
        }
        NodeKind::Spawn {
            target, effects, ..
        } => {
            let target_hex = target.to_hex();
            let target_name = known_names.get(target).cloned();
            let display = target_name
                .as_deref()
                .map(|n| format!("spawn @{n}"))
                .unwrap_or_else(|| format!("spawn #{}", &target_hex[..12]));
            out.kind = "spawn".to_string();
            out.label = display;
            out.call_target = Some(target_hex);
            out.call_target_name = target_name;
            out.call_target_sealed = Some(sealed_hashes.contains(target));
            out.effect = effect_label_single(effects.union(EffectMask::SCHED));
        }
        NodeKind::Gamma { .. } => {
            out.kind = "gamma".to_string();
            out.label = "gamma".to_string();
        }
        NodeKind::Theta { .. } => {
            out.kind = "theta".to_string();
            out.label = "theta".to_string();
        }
        NodeKind::Inject { variants, tag } => {
            out.kind = "inject".to_string();
            out.label = format!("inject {tag}");
            out.inject_tag = Some(*tag);
            out.sum_type = Some(format_type(&Type::Sum(variants.clone())));
        }
        NodeKind::Match { variants, .. } => {
            out.kind = "match".to_string();
            out.label = format!("match ({} arms)", variants.len());
            out.sum_type = Some(format_type(&Type::Sum(variants.clone())));
        }
        NodeKind::Par { branches, .. } => {
            out.kind = "par".to_string();
            out.label = format!("par ({} branches)", branches.len());
        }
        NodeKind::Seq { types } => {
            out.kind = "seq".to_string();
            out.label = format!("seq ({})", types.len());
        }
        NodeKind::ChanTyped { op, msg_ty } => {
            out.kind = "bedrock".to_string();
            let statics: String = [op.arm(), op.instance()]
                .into_iter()
                .flatten()
                .map(|w| format!(", {w}"))
                .collect();
            out.label = format!("bedrock {}<{}{statics}>", op.name(), format_type(msg_ty));
            out.bedrock = Some(op.name().to_string());
            out.contract_id = Some(chan_typed_contract_id(*op, msg_ty));
            out.cap_law = Some(format_cap_law(chan_typed_cap_law(*op, msg_ty)));
            out.effect = effect_label_single(op.effect());
        }
        NodeKind::Hole(ty) => {
            let ts = format_type(ty);
            out.kind = "hole".to_string();
            out.label = format!("?h{} : {ts}", node.id.0);
            out.hole_type = Some(ts);
        }
    }

    out
}

#[allow(clippy::too_many_arguments)]
fn build_program_subgraph_json(
    prog: &Program,
    hash: Option<SubgraphHash>,
    derived_effects: Option<EffectMask>,
    name: Option<String>,
    is_root: bool,
    known_names: &BTreeMap<SubgraphHash, String>,
    origin: Option<CellOrigin>,
    sealed_hashes: &BTreeSet<SubgraphHash>,
    debug_names: Option<&DebugVarNames>,
) -> SubgraphGraphJson {
    let hash_hex = hash.map(|h| h.to_hex());
    let role_map = region_role_map(prog);
    let printed = print_program_annotated(prog, known_names, debug_names);
    let mut regions = Vec::with_capacity(prog.regions.len());

    for (&rid, reg) in &prog.regions {
        let (role, arm_index) = role_map.get(&rid).copied().unwrap_or(("region", None));
        let mut args = ports_from_slice(&reg.args);
        for (idx, arg) in args.iter_mut().enumerate() {
            arg.name = printed
                .var_names
                .get_region_arg(rid, idx as u16)
                .map(str::to_string);
        }
        let results = ports_from_slice(&reg.results);

        let mut nodes = Vec::with_capacity(reg.nodes.len());
        let mut edges = Vec::new();

        for &nid in &reg.nodes {
            if let Some(node) = prog.nodes.get(&nid) {
                nodes.push(build_node_json(
                    node,
                    hash_hex.as_deref(),
                    known_names,
                    sealed_hashes,
                    &printed.var_names,
                    printed.node_spans.get(&nid.0).copied(),
                ));
                for (port_idx, &src) in node.inputs.iter().enumerate() {
                    let src_ty = resolve_src_type(prog, src);
                    let (ty_str, is_linear, cap_res) = match src_ty {
                        Some(ref t) => (
                            format_type(t),
                            t.is_linear(),
                            match t {
                                Type::Cap(r) => Some(r.name().to_string()),
                                _ => None,
                            },
                        ),
                        None => ("unknown".to_string(), false, None),
                    };
                    edges.push(EdgeGraphJson {
                        from: endpoint_from_src(src),
                        to: EndpointJson::NodeIn {
                            node: nid.0,
                            port: port_idx as u16,
                        },
                        ty: ty_str,
                        is_linear,
                        cap_resource: cap_res,
                    });
                }
            }
        }

        for (res_idx, &src) in reg.result_srcs.iter().enumerate() {
            let src_ty = resolve_src_type(prog, src).or_else(|| reg.results.get(res_idx).cloned());
            let (ty_str, is_linear, cap_res) = match src_ty {
                Some(ref t) => (
                    format_type(t),
                    t.is_linear(),
                    match t {
                        Type::Cap(r) => Some(r.name().to_string()),
                        _ => None,
                    },
                ),
                None => ("unknown".to_string(), false, None),
            };
            edges.push(EdgeGraphJson {
                from: endpoint_from_src(src),
                to: EndpointJson::RegionResult {
                    region: rid.0,
                    port: res_idx as u16,
                },
                ty: ty_str,
                is_linear,
                cap_resource: cap_res,
            });
        }

        regions.push(RegionGraphJson {
            id: rid.0,
            parent_node: reg.parent.map(|n| n.0),
            role: role.to_string(),
            arm_index,
            sexpr_span: printed.region_spans.get(&rid.0).copied(),
            args,
            results,
            nodes,
            edges,
        });
    }

    let call_targets: Vec<String> = prog
        .call_targets()
        .into_iter()
        .map(|h| h.to_hex())
        .collect();

    SubgraphGraphJson {
        hash: hash_hex,
        name,
        is_root,
        sealed: origin.as_ref().is_some_and(CellOrigin::is_verified),
        origin,
        declared_effects: prog.declared_effects.bits(),
        declared_effect_names: format_effect_names(prog.declared_effects),
        derived_effects: derived_effects.map(EffectMask::bits),
        derived_effect_names: derived_effects.map(format_effect_names).unwrap_or_default(),
        body_region: prog.body.0,
        sexpr: printed.text,
        var_names: if debug_names.is_some_and(|d| !d.is_empty()) {
            Some(printed.var_names)
        } else {
            None
        },
        call_targets,
        regions,
    }
}

fn matches_trusted(alg: u16, pubkey: &[u8], trusted: &[TrustedPubKey]) -> bool {
    trusted.iter().any(|t| t.alg == alg && t.pubkey == pubkey)
}

pub fn from_bundle(bundle: &Bundle) -> GraphJsonDocument {
    from_bundle_with_trust(bundle, &[])
}

pub fn from_bundle_with_trust(bundle: &Bundle, trusted: &[TrustedPubKey]) -> GraphJsonDocument {
    let known_names = bundle.known_names_map();
    let root_hashes: BTreeSet<SubgraphHash> = bundle.roots.iter().map(|r| r.hash).collect();
    let sealed_hashes: BTreeSet<SubgraphHash> = bundle
        .cell_provenance
        .iter()
        .filter_map(|(&h, o)| o.is_verified().then_some(h))
        .collect();
    let annotate_origin = |h: SubgraphHash| -> Option<CellOrigin> {
        let mut origin = bundle.cell_provenance.get(&h)?.clone();
        if !trusted.is_empty() {
            origin.trusted = Some(
                origin.is_verified()
                    && bundle
                        .provenance_author_keys
                        .get(&h)
                        .is_some_and(|k| matches_trusted(k.alg, &k.pubkey, trusted)),
            );
        }
        Some(origin)
    };
    let mut emitted = BTreeSet::new();
    let mut subgraphs = Vec::with_capacity(bundle.objects.len());

    // Emit ROOTS first in canonical ROOTS order.
    for r in &bundle.roots {
        if emitted.insert(r.hash) {
            let committed = &bundle.objects[&r.hash];
            subgraphs.push(build_program_subgraph_json(
                &committed.program,
                Some(r.hash),
                Some(committed.derived_effects),
                Some(r.name.clone()),
                true,
                &known_names,
                annotate_origin(r.hash),
                &sealed_hashes,
                bundle.debug_names.get(&r.hash),
            ));
        }
    }

    // Emit remaining closure objects in ascending hash order.
    for (&h, committed) in &bundle.objects {
        if emitted.insert(h) {
            subgraphs.push(build_program_subgraph_json(
                &committed.program,
                Some(h),
                Some(committed.derived_effects),
                known_names.get(&h).cloned(),
                root_hashes.contains(&h),
                &known_names,
                annotate_origin(h),
                &sealed_hashes,
                bundle.debug_names.get(&h),
            ));
        }
    }

    let report = bundle.inspect_report();
    let signers = bundle
        .signature_verifications
        .iter()
        .map(|v| BundleSignerJson {
            alg: v.alg_name.clone(),
            pubkey_sha256: v.pubkey_sha256.clone(),
            verdict: match v.verdict {
                SignatureVerdict::Valid => "valid".to_string(),
                SignatureVerdict::Invalid => "invalid".to_string(),
                SignatureVerdict::UnknownAlg => "unknown_alg".to_string(),
            },
            trusted: if trusted.is_empty() {
                None
            } else {
                Some(
                    v.verdict == SignatureVerdict::Valid
                        && matches_trusted(v.alg, &v.pubkey, trusted),
                )
            },
        })
        .collect();
    GraphJsonDocument {
        schema_version: GRAPH_JSON_SCHEMA_VERSION,
        source_kind: "bundle".to_string(),
        bundle: Some(BundleGraphMeta {
            bundle_id: report.bundle_id,
            bundle_version: report.bundle_version,
            hash_version: report.hash_version,
            file_bytes: report.file_bytes,
            signature_status: report.signature_status,
            provenance_status: Some(bundle.provenance_status().to_string()),
            signers,
            meta: report.meta,
            sidecars_present: report.sidecars_present,
            roots: report.roots,
            names: report.names,
        }),
        entry: bundle.roots.first().map(|r| r.hash.to_hex()),
        subgraphs,
        open_holes: Vec::new(),
        open_linear_obligations: Vec::new(),
    }
}

pub fn from_store_target(
    store: &Store,
    root: &CommittedProgram,
    root_name: Option<&str>,
) -> Result<GraphJsonDocument, String> {
    from_store_target_with_debug_and_trust(store, root, root_name, None, &[])
}

pub fn from_store_target_with_debug(
    store: &Store,
    root: &CommittedProgram,
    root_name: Option<&str>,
    root_debug: Option<&DebugVarNames>,
) -> Result<GraphJsonDocument, String> {
    from_store_target_with_debug_and_trust(store, root, root_name, root_debug, &[])
}

pub fn from_store_target_with_debug_and_trust(
    store: &Store,
    root: &CommittedProgram,
    root_name: Option<&str>,
    root_debug: Option<&DebugVarNames>,
    trusted: &[TrustedPubKey],
) -> Result<GraphJsonDocument, String> {
    let mut known_names: BTreeMap<SubgraphHash, String> = BTreeMap::new();
    if let Ok(names) = store.list_names() {
        for (n, h) in names {
            known_names.entry(h).or_insert(n);
        }
    }
    let root_hash = SubgraphHash(root.hash);
    if let Some(rn) = root_name {
        known_names.insert(root_hash, rn.to_string());
    }

    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    let mut order = Vec::new();
    visited.insert(root_hash);
    queue.push_back(root_hash);

    let mut loaded = BTreeMap::new();
    loaded.insert(root_hash, root.clone());

    while let Some(curr) = queue.pop_front() {
        order.push(curr);
        let deps = loaded[&curr].program.call_targets();
        for dep in deps {
            if visited.insert(dep) {
                let callee = store.resolve(dep).map_err(|e| e.to_string())?;
                loaded.insert(dep, callee);
                queue.push_back(dep);
            }
        }
    }

    let store_prov = collect_store_provenance_detailed(store, &loaded);
    let sealed_hashes: BTreeSet<SubgraphHash> = store_prov
        .origins
        .iter()
        .filter_map(|(&h, o)| o.is_verified().then_some(h))
        .collect();

    let mut subgraphs = Vec::with_capacity(order.len());
    for h in order {
        let committed = &loaded[&h];
        let name = if h == root_hash {
            root_name
                .map(str::to_string)
                .or_else(|| known_names.get(&h).cloned())
        } else {
            known_names.get(&h).cloned()
        };
        let stored_dn = store.load_debug_names(h);
        let debug_names = if h == root_hash {
            root_debug.or(stored_dn.as_ref())
        } else {
            stored_dn.as_ref()
        };
        let origin = store_prov.origins.get(&h).cloned().map(|mut o| {
            if !trusted.is_empty() {
                o.trusted = Some(
                    o.is_verified()
                        && store_prov
                            .author_keys
                            .get(&h)
                            .is_some_and(|k| matches_trusted(k.alg, &k.pubkey, trusted)),
                );
            }
            o
        });
        subgraphs.push(build_program_subgraph_json(
            &committed.program,
            Some(h),
            Some(committed.derived_effects),
            name,
            h == root_hash,
            &known_names,
            origin,
            &sealed_hashes,
            debug_names,
        ));
    }

    Ok(GraphJsonDocument {
        schema_version: GRAPH_JSON_SCHEMA_VERSION,
        source_kind: "store".to_string(),
        bundle: None,
        entry: Some(root_hash.to_hex()),
        subgraphs,
        open_holes: Vec::new(),
        open_linear_obligations: Vec::new(),
    })
}

pub fn from_committed(committed: &CommittedProgram, name: Option<&str>) -> GraphJsonDocument {
    from_committed_with_debug(committed, name, None)
}

pub fn from_committed_with_debug(
    committed: &CommittedProgram,
    name: Option<&str>,
    debug_names: Option<&DebugVarNames>,
) -> GraphJsonDocument {
    let hash = SubgraphHash(committed.hash);
    let mut known_names = BTreeMap::new();
    if let Some(n) = name {
        known_names.insert(hash, n.to_string());
    }
    let sealed_hashes = BTreeSet::new();
    let sg = build_program_subgraph_json(
        &committed.program,
        Some(hash),
        Some(committed.derived_effects),
        name.map(str::to_string),
        true,
        &known_names,
        None,
        &sealed_hashes,
        debug_names,
    );
    GraphJsonDocument {
        schema_version: GRAPH_JSON_SCHEMA_VERSION,
        source_kind: "sexpr".to_string(),
        bundle: None,
        entry: Some(hash.to_hex()),
        subgraphs: vec![sg],
        open_holes: Vec::new(),
        open_linear_obligations: Vec::new(),
    }
}

pub fn from_editor(editor: &Editor) -> GraphJsonDocument {
    let prog = editor.program();
    let known_names = BTreeMap::new();
    let sealed_hashes = BTreeSet::new();
    let sg = build_program_subgraph_json(
        prog,
        None,
        None,
        None,
        true,
        &known_names,
        None,
        &sealed_hashes,
        None,
    );

    let open_holes = editor
        .open_holes()
        .into_iter()
        .map(|(hole, ty, dst)| HoleGraphJson {
            hole_id: hole.0,
            region: prog.nodes[&hole].region.0,
            ty: format_type(&ty),
            dst: endpoint_from_dst(dst),
            legal_sources: editor.legal_sources(dst),
        })
        .collect();

    let open_linear_obligations = editor
        .open_linear_types()
        .into_iter()
        .map(|(src, ty)| {
            let resource = match ty {
                Type::Cap(ResourceId::TxT(_)) | Type::Cap(ResourceId::RxT(_)) => format_type(&ty),
                Type::Cap(res) => res.name().to_string(),
                _ => format_type(&ty),
            };
            LinearObligationJson {
                src: endpoint_from_src(src),
                resource,
            }
        })
        .collect();

    GraphJsonDocument {
        schema_version: GRAPH_JSON_SCHEMA_VERSION,
        source_kind: "session".to_string(),
        bundle: None,
        entry: None,
        subgraphs: vec![sg],
        open_holes,
        open_linear_obligations,
    }
}
