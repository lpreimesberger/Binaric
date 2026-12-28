// Copyright (c) 2026 Creative Artistic Technology Camp

use crate::bundle::derive_root_imports;
use crate::bytecode::{compile_to_bytecode, vm_exec, BytecodeImage};
use crate::hash::{canonicalize_and_hash, CommittedProgram};
use crate::interp::{
    exec_with_resolver, HostArg, HostEnv, HostResult, InterpError, SubgraphResolver,
};
use crate::ir::{BedrockId, EffectMask, NodeKind, ResourceId, SubgraphHash, Type};
use crate::sexpr::parse_program;
use crate::store::Store;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const DEFAULT_CLOUD_FUEL: u64 = 50_000;

fn format_cloud_host_result(r: &HostResult) -> String {
    match r {
        HostResult::I64(v) => v.to_string(),
        HostResult::Bool(b) => b.to_string(),
        HostResult::Str(s) => s.clone(),
        HostResult::Bytes(b) => {
            let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
            format!("#x\"{hex}\"")
        }
        HostResult::Cap(r) => format!("(cap {r:?})"),
        HostResult::Sum { tag, fields, .. } => {
            if fields.is_empty() {
                format!("(sum {tag})")
            } else {
                let parts: Vec<String> = fields.iter().map(format_cloud_host_result).collect();
                format!("(sum {tag} {})", parts.join(" "))
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CloudEngine {
    Birc,
    Interp,
}

impl CloudEngine {
    pub fn as_str(&self) -> &'static str {
        match self {
            CloudEngine::Birc => "birc",
            CloudEngine::Interp => "interp",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubgraphAudit {
    pub hash: SubgraphHash,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub effects: EffectMask,
    pub capabilities: Vec<String>,
    pub bedrock_calls: Vec<String>,
    pub direct_deps: Vec<SubgraphHash>,
    pub birc_exec_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudCbom {
    pub root_hash: SubgraphHash,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_name: Option<String>,
    pub combined_effects: EffectMask,
    pub required_capabilities: Vec<String>,
    pub all_bedrock_calls: Vec<String>,
    pub total_birc_exec_bytes: usize,
    pub subgraphs: Vec<SubgraphAudit>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudDemoHashes {
    pub auth_check: SubgraphHash,
    pub bump_counter: SubgraphHash,
    pub format_hit_json: SubgraphHash,
    pub api_handler: SubgraphHash,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub query: BTreeMap<String, String>,
    pub api_key: String,
    pub body: String,
    #[serde(default)]
    pub raw_query: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudInvokeResult {
    pub status: i64,
    pub content_type: String,
    pub body: String,
    pub stdout: Vec<String>,
    pub kv: BTreeMap<String, i64>,
    pub exec_us: u64,
    pub root_hash: SubgraphHash,
    pub effects: EffectMask,
    pub birc_exec_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServeConfig {
    pub host: String,
    pub port: u16,
    pub engine: CloudEngine,
    pub secrets: BTreeMap<String, String>,
    pub fixed_clock_ms: Option<i64>,
    pub allow: Option<EffectMask>,
    pub deny: EffectMask,
    pub max_requests: Option<usize>,
    /// v0.18: read-only program arguments exposed through `Cap<Args>`.
    pub args: Vec<Vec<u8>>,
}

impl Default for ServeConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 8080,
            engine: CloudEngine::Birc,
            secrets: BTreeMap::new(),
            fixed_clock_ms: None,
            allow: None,
            deny: EffectMask::PURE,
            max_requests: None,
            args: Vec::new(),
        }
    }
}

pub fn format_effect_names(mask: EffectMask) -> Vec<String> {
    let mut out = Vec::new();
    if mask.contains(EffectMask::IO) {
        out.push("io".to_string());
    }
    if mask.contains(EffectMask::KV) {
        out.push("kv".to_string());
    }
    if mask.contains(EffectMask::SECRET) {
        out.push("secret".to_string());
    }
    if mask.contains(EffectMask::CLOCK) {
        out.push("clock".to_string());
    }
    if mask.contains(EffectMask::HTTP) {
        out.push("http".to_string());
    }
    if mask.contains(EffectMask::FS) {
        out.push("fs".to_string());
    }
    if mask.contains(EffectMask::NET) {
        out.push("net".to_string());
    }
    if mask.contains(EffectMask::CRYPTO) {
        out.push("crypto".to_string());
    }
    if mask.contains(EffectMask::HW) {
        out.push("hw".to_string());
    }
    if mask.contains(EffectMask::RAW) {
        out.push("raw".to_string());
    }
    if mask.contains(EffectMask::SCHED) {
        out.push("sched".to_string());
    }
    if mask.contains(EffectMask::PROC) {
        out.push("proc".to_string());
    }
    if mask.contains(EffectMask::ENV) {
        out.push("env".to_string());
    }
    if mask.contains(EffectMask::UI) {
        out.push("ui".to_string());
    }
    if mask.contains(EffectMask::CLIPBOARD) {
        out.push("clipboard".to_string());
    }
    if mask.contains(EffectMask::TRUST) {
        out.push("trust".to_string());
    }
    out
}

pub fn resource_name(res: ResourceId) -> std::borrow::Cow<'static, str> {
    res.name()
}

fn bedrock_name(id: BedrockId) -> &'static str {
    id.name()
}

fn capabilities_from_program(prog: &CommittedProgram) -> Vec<String> {
    let mut caps = BTreeSet::new();
    if let Some(body) = prog.program.regions.get(&prog.program.body) {
        for ty in &body.args {
            if let Type::Cap(res) = ty {
                caps.insert(resource_name(res.clone()).to_string());
            }
        }
    }
    caps.into_iter().collect()
}

pub struct MemoryResolver {
    programs: BTreeMap<SubgraphHash, CommittedProgram>,
}

impl MemoryResolver {
    pub fn from_root(
        root: &CommittedProgram,
        resolver: &dyn SubgraphResolver,
    ) -> Result<Self, String> {
        let mut programs = BTreeMap::new();
        let root_hash = SubgraphHash(root.hash);
        programs.insert(root_hash, root.clone());

        let mut queue = VecDeque::new();
        queue.push_back(root_hash);

        while let Some(curr) = queue.pop_front() {
            let calls: Vec<(SubgraphHash, Vec<Type>, Vec<Type>, EffectMask)> = programs[&curr]
                .program
                .nodes
                .values()
                .filter_map(|n| match &n.kind {
                    NodeKind::Call {
                        target,
                        arg_types,
                        result_types,
                        effects,
                    } => Some((*target, arg_types.clone(), result_types.clone(), *effects)),
                    // A spawned task links like a call returning `()` (v0.9b).
                    NodeKind::Spawn {
                        target,
                        arg_types,
                        effects,
                    } => Some((*target, arg_types.clone(), Vec::new(), *effects)),
                    _ => None,
                })
                .collect();

            for (target, arg_types, result_types, effects) in calls {
                let callee = if let Some(existing) = programs.get(&target) {
                    existing.clone()
                } else {
                    let loaded = resolver.resolve(target).map_err(|e| {
                        format!("failed to resolve callee #{}: {e}", target.to_hex())
                    })?;
                    programs.insert(target, loaded.clone());
                    queue.push_back(target);
                    loaded
                };

                if callee.hash != target.0 {
                    return Err(format!(
                        "callee hash mismatch: expected #{}, got #{}",
                        target.to_hex(),
                        callee.hash_hex()
                    ));
                }
                if callee.program.declared_effects != effects {
                    return Err(format!(
                        "callee #{} declared effects {:?} != call site {:?}",
                        target.to_hex(),
                        callee.program.declared_effects,
                        effects
                    ));
                }
                let body = callee
                    .program
                    .regions
                    .get(&callee.program.body)
                    .ok_or_else(|| format!("callee #{} missing root body", target.to_hex()))?;
                if body.args != arg_types || body.results != result_types {
                    return Err(format!(
                        "callee #{} signature mismatch: call ({:?}) -> ({:?}) vs def ({:?}) -> ({:?})",
                        target.to_hex(),
                        arg_types,
                        result_types,
                        body.args,
                        body.results
                    ));
                }
            }
        }

        Ok(Self { programs })
    }

    pub fn programs(&self) -> &BTreeMap<SubgraphHash, CommittedProgram> {
        &self.programs
    }
}

impl SubgraphResolver for MemoryResolver {
    fn resolve(&self, hash: SubgraphHash) -> Result<CommittedProgram, InterpError> {
        self.programs.get(&hash).cloned().ok_or_else(|| {
            InterpError::RuntimeError(format!("missing cached subgraph #{}", hash.to_hex()))
        })
    }
}

pub fn audit_cloud_function(
    root: &CommittedProgram,
    root_name: Option<&str>,
    resolver: &dyn SubgraphResolver,
    known_names: Option<&BTreeMap<SubgraphHash, String>>,
) -> Result<CloudCbom, String> {
    let mem = MemoryResolver::from_root(root, resolver)?;
    let root_imports = derive_root_imports(root, &mem)?;
    let root_hash = SubgraphHash(root.hash);

    let mut queue = VecDeque::new();
    let mut visited = HashSet::new();
    queue.push_back(root_hash);
    visited.insert(root_hash);

    let mut subgraphs = Vec::new();
    let mut all_bedrock = BTreeSet::new();
    let mut total_birc_exec_bytes = 0usize;

    while let Some(curr) = queue.pop_front() {
        let prog = &mem.programs[&curr];
        let caps = capabilities_from_program(prog);

        let mut local_bedrock = BTreeSet::new();
        let mut local_deps = BTreeSet::new();
        for node in prog.program.nodes.values() {
            match &node.kind {
                NodeKind::BedrockCall(id) => {
                    let b = bedrock_name(*id).to_string();
                    local_bedrock.insert(b.clone());
                    all_bedrock.insert(b);
                }
                NodeKind::PeriphCall { op, .. } => {
                    let b = op.name().to_string();
                    local_bedrock.insert(b.clone());
                    all_bedrock.insert(b);
                }
                NodeKind::ChanTyped { op, .. } => {
                    let b = op.name().to_string();
                    local_bedrock.insert(b.clone());
                    all_bedrock.insert(b);
                }
                NodeKind::Call { target, .. } | NodeKind::Spawn { target, .. } => {
                    local_deps.insert(*target);
                    if visited.insert(*target) {
                        queue.push_back(*target);
                    }
                }
                _ => {}
            }
        }

        let birc_exec_bytes = compile_to_bytecode(prog).to_exec_bytes().len();
        total_birc_exec_bytes += birc_exec_bytes;

        let resolved_name = if curr == root_hash {
            root_name
                .map(str::to_string)
                .or_else(|| known_names.and_then(|m| m.get(&curr).cloned()))
        } else {
            known_names.and_then(|m| m.get(&curr).cloned())
        };

        subgraphs.push(SubgraphAudit {
            hash: curr,
            name: resolved_name,
            effects: prog.derived_effects,
            capabilities: caps,
            bedrock_calls: local_bedrock.into_iter().collect(),
            direct_deps: local_deps.into_iter().collect(),
            birc_exec_bytes,
        });
    }

    let required_capabilities: Vec<String> = root_imports
        .entry_caps
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    Ok(CloudCbom {
        root_hash,
        root_name: root_name.map(str::to_string),
        combined_effects: root_imports.effects,
        required_capabilities,
        all_bedrock_calls: all_bedrock.into_iter().collect(),
        total_birc_exec_bytes,
        subgraphs,
    })
}

pub fn check_policy(
    cbom: &CloudCbom,
    allow: Option<EffectMask>,
    deny: EffectMask,
) -> Result<(), String> {
    let denied_bits = EffectMask(cbom.combined_effects.bits() & deny.bits());
    if !denied_bits.is_pure() {
        let offenders: Vec<String> = cbom
            .subgraphs
            .iter()
            .filter(|s| (s.effects.bits() & deny.bits()) != 0)
            .map(|s| {
                let hex = s.hash.to_hex();
                let label = s.name.as_deref().unwrap_or(&hex[..12]);
                format!("{label} ({})", format_effect_names(s.effects).join(","))
            })
            .collect();
        return Err(format!(
            "CBOM policy violation: forbidden effect(s) [{}] found in [{}]",
            format_effect_names(denied_bits).join(", "),
            offenders.join(", ")
        ));
    }

    if let Some(allowed) = allow {
        if !allowed.contains(cbom.combined_effects) {
            let disallowed = EffectMask(cbom.combined_effects.bits() & !allowed.bits());
            return Err(format!(
                "CBOM policy violation: effect(s) [{}] not permitted by --allow [{}]",
                format_effect_names(disallowed).join(", "),
                format_effect_names(allowed).join(", ")
            ));
        }
    }

    Ok(())
}

/// `--profile`: a static crypto-hygiene gate over the transitive CBOM (SEALED_KEYS_v0.19.md 4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CryptoProfile {
    /// No algorithm restriction.
    #[default]
    Default,
    /// CNSA 2.0: admit only CNSA 2.0 crypto contracts; rejects `sha256`, `hmac_sha256`, `ed25519` and
    /// any other non-CNSA crypto family ([`BedrockId::cnsa2_rejects`]).
    Cnsa2,
}

impl CryptoProfile {
    /// Parses a `--profile` value: `default` or `cnsa-2.0`.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "default" => Ok(Self::Default),
            "cnsa-2.0" => Ok(Self::Cnsa2),
            other => Err(format!(
                "unknown --profile '{other}' (expected default or cnsa-2.0)"
            )),
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Cnsa2 => "cnsa-2.0",
        }
    }
}

/// Checks a CBOM against `profile`. Under `cnsa-2.0` every rejected contract in the transitive
/// closure is reported once, with the subgraph(s) that call it (name, else the first 12 hex
/// digits of the hash).
pub fn check_crypto_profile(cbom: &CloudCbom, profile: CryptoProfile) -> Result<(), String> {
    if profile == CryptoProfile::Default {
        return Ok(());
    }
    let mut offenders: BTreeMap<&'static str, BTreeSet<String>> = BTreeMap::new();
    for sg in &cbom.subgraphs {
        for call in &sg.bedrock_calls {
            let Some(id) = BedrockId::ALL.iter().find(|id| id.name() == call) else {
                continue;
            };
            if id.cnsa2_rejects() {
                let hex = sg.hash.to_hex();
                let label = sg.name.clone().unwrap_or_else(|| hex[..12].to_string());
                offenders
                    .entry(id.contract_id())
                    .or_default()
                    .insert(format!("{label} (#{})", &hex[..12]));
            }
        }
    }
    if offenders.is_empty() {
        return Ok(());
    }
    let lines: Vec<String> = offenders
        .iter()
        .map(|(cid, callers)| {
            format!(
                "  {cid} called by {}",
                callers.iter().cloned().collect::<Vec<_>>().join(", ")
            )
        })
        .collect();
    Err(format!(
        "profile cnsa-2.0 violation: {} rejected contract(s) (CNSA 2.0 admits only sha384/512, hmac_sha384/512, ml_dsa_87, ml_kem_1024, kdf_secret/hkdf, aes_256_gcm and random_bytes; ecdsa_p384 and tls_accept_with_key are WebPKI interop only):\n{}",
        lines.len(),
        lines.join("\n")
    ))
}

/// Audits `root` (and its whole call closure through `resolver`) against `profile`.
pub fn enforce_crypto_profile(
    root: &CommittedProgram,
    root_name: Option<&str>,
    resolver: &dyn SubgraphResolver,
    known_names: Option<&BTreeMap<SubgraphHash, String>>,
    profile: CryptoProfile,
) -> Result<(), String> {
    if profile == CryptoProfile::Default {
        return Ok(());
    }
    let cbom = audit_cloud_function(root, root_name, resolver, known_names)?;
    check_crypto_profile(&cbom, profile)
}

pub fn init_cloud_demo_store(store: &Store) -> Result<CloudDemoHashes, String> {
    // 1. auth_check: [secret] ONLY
    let auth_src = r#"(program [secret] ((%sec (cap secret)) (%provided str)) -> ((cap secret) bool)
  (%key (const str "API_KEY"))
  ((%sec1 %expected) (bedrock secret_get %sec %key))
  (%ok (prim str_eq %expected %provided))
  (results %sec1 %ok))"#;
    let auth_prog = canonicalize_and_hash(&parse_program(auth_src).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let auth_hash = store.put(&auth_prog).map_err(|e| e.to_string())?;
    store
        .bind_name("auth_check", auth_hash)
        .map_err(|e| e.to_string())?;

    // 2. bump_counter: [kv] ONLY
    let bump_src = r#"(program [kv] ((%kv (cap kv)) (%key str)) -> ((cap kv) i64)
  ((%kv1 %cur) (bedrock kv_get %kv %key))
  (%one (const i64 1))
  (%next (prim add %cur %one))
  (%kv2 (bedrock kv_put %kv1 %key %next))
  (results %kv2 %next))"#;
    let bump_prog = canonicalize_and_hash(&parse_program(bump_src).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let bump_hash = store.put(&bump_prog).map_err(|e| e.to_string())?;
    store
        .bind_name("bump_counter", bump_hash)
        .map_err(|e| e.to_string())?;

    // 3. format_hit_json: PURE [] ONLY
    let fmt_src = r#"(program [] ((%key str) (%hits i64) (%ts i64)) -> (str)
  (%p0 (const str "{\"ok\":true,\"key\":\""))
  (%p1 (prim str_concat %p0 %key))
  (%p2 (const str "\",\"hits\":"))
  (%hits_s (prim i64_to_str %hits))
  (%p3 (prim str_concat %p1 %p2))
  (%p4 (prim str_concat %p3 %hits_s))
  (%p5 (const str ",\"ts\":"))
  (%ts_s (prim i64_to_str %ts))
  (%p6 (prim str_concat %p4 %p5))
  (%p7 (prim str_concat %p6 %ts_s))
  (%p8 (const str "}"))
  (%json (prim str_concat %p7 %p8))
  (results %json))"#;
    let fmt_prog = canonicalize_and_hash(&parse_program(fmt_src).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let fmt_hash = store.put(&fmt_prog).map_err(|e| e.to_string())?;
    store
        .bind_name("format_hit_json", fmt_hash)
        .map_err(|e| e.to_string())?;

    // 4. api_handler: orchestrates all 3 callees + Clock + Stdout + Http
    let api_src = format!(
        r#"(program [io kv secret clock http] ((%out (cap stdout)) (%kv (cap kv)) (%sec (cap secret)) (%clk (cap clock)) (%http (cap http)) (%path str) (%key str) (%api_key str)) -> ((cap stdout) (cap kv) (cap secret) (cap clock) (cap http))
  (%health (const str "/health"))
  (%is_health (prim str_eq %path %health))
  ((%out_f %kv_f %sec_f %clk_f %http_f)
    (gamma %is_health ((%g_out (cap stdout) %out) (%g_kv (cap kv) %kv) (%g_sec (cap secret) %sec) (%g_clk (cap clock) %clk) (%g_http (cap http) %http) (%g_key str %key) (%g_api str %api_key)) -> ((cap stdout) (cap kv) (cap secret) (cap clock) (cap http))
      (branch false ((%f_out (cap stdout)) (%f_kv (cap kv)) (%f_sec (cap secret)) (%f_clk (cap clock)) (%f_http (cap http)) (%f_key str) (%f_api str)) -> ((cap stdout) (cap kv) (cap secret) (cap clock) (cap http))
        ((%f_sec1 %authed) (call #{auth} [secret] ((cap secret) str) -> ((cap secret) bool) %f_sec %f_api))
        ((%i_out %i_kv %i_clk %i_http)
          (gamma %authed ((%ig_out (cap stdout) %f_out) (%ig_kv (cap kv) %f_kv) (%ig_clk (cap clock) %f_clk) (%ig_http (cap http) %f_http) (%ig_key str %f_key)) -> ((cap stdout) (cap kv) (cap clock) (cap http))
            (branch false ((%u_out (cap stdout)) (%u_kv (cap kv)) (%u_clk (cap clock)) (%u_http (cap http)) (%u_key str)) -> ((cap stdout) (cap kv) (cap clock) (cap http))
              (%m_deny (const str "auth_denied"))
              (%u_out1 (bedrock stdout_write %u_out %m_deny))
              (%st401 (const i64 401))
              (%eb (const str "{{\"error\":\"unauthorized\"}}"))
              (%u_http1 (bedrock http_respond %u_http %st401 %eb))
              (results %u_out1 %u_kv %u_clk %u_http1))
            (branch true ((%a_out (cap stdout)) (%a_kv (cap kv)) (%a_clk (cap clock)) (%a_http (cap http)) (%a_key str)) -> ((cap stdout) (cap kv) (cap clock) (cap http))
              ((%a_kv1 %hits) (call #{bump} [kv] ((cap kv) str) -> ((cap kv) i64) %a_kv %a_key))
              ((%a_clk1 %ts) (bedrock clock_now_ms %a_clk))
              (%json (call #{fmt} [] (str i64 i64) -> (str) %a_key %hits %ts))
              (%m_ok (const str "hit_ok"))
              (%a_out1 (bedrock stdout_write %a_out %m_ok))
              (%st200 (const i64 200))
              (%a_http1 (bedrock http_respond %a_http %st200 %json))
              (results %a_out1 %a_kv1 %a_clk1 %a_http1))))
        (results %i_out %i_kv %f_sec1 %i_clk %i_http))
      (branch true ((%t_out (cap stdout)) (%t_kv (cap kv)) (%t_sec (cap secret)) (%t_clk (cap clock)) (%t_http (cap http)) (%t_key str) (%t_api str)) -> ((cap stdout) (cap kv) (cap secret) (cap clock) (cap http))
        (%st200_h (const i64 200))
        (%hb (const str "{{\"status\":\"healthy\"}}"))
        (%t_http1 (bedrock http_respond %t_http %st200_h %hb))
        (results %t_out %t_kv %t_sec %t_clk %t_http1))))
  (results %out_f %kv_f %sec_f %clk_f %http_f))"#,
        auth = auth_hash.to_hex(),
        bump = bump_hash.to_hex(),
        fmt = fmt_hash.to_hex(),
    );
    let api_prog = canonicalize_and_hash(&parse_program(&api_src).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let api_hash = store.put(&api_prog).map_err(|e| e.to_string())?;
    store
        .bind_name("api_handler", api_hash)
        .map_err(|e| e.to_string())?;

    Ok(CloudDemoHashes {
        auth_check: auth_hash,
        bump_counter: bump_hash,
        format_hit_json: fmt_hash,
        api_handler: api_hash,
    })
}

struct CloudHost<'a> {
    kv: &'a mut BTreeMap<String, i64>,
    secrets: &'a BTreeMap<String, String>,
    args: &'a [Vec<u8>],
    clock_ms: i64,
    lines: Vec<String>,
    http_response: Option<(i64, String)>,
}

impl<'a> HostEnv for CloudHost<'a> {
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

    fn args_count(&mut self, _args_tok: u64) -> i64 {
        i64::try_from(self.args.len()).unwrap_or(i64::MAX)
    }

    fn args_get(&mut self, _args_tok: u64, idx: i64) -> Option<Vec<u8>> {
        if idx < 0 {
            return None;
        }
        self.args.get(idx as usize).cloned()
    }
}

pub struct CloudRuntime {
    root: CommittedProgram,
    root_image: BytecodeImage,
    resolver: MemoryResolver,
    cbom: CloudCbom,
    engine: CloudEngine,
    pub kv: BTreeMap<String, i64>,
    pub secrets: BTreeMap<String, String>,
    pub args: Vec<Vec<u8>>,
    pub fixed_clock_ms: Option<i64>,
}

impl CloudRuntime {
    pub fn new(
        root: CommittedProgram,
        root_name: Option<&str>,
        backing_resolver: &dyn SubgraphResolver,
        known_names: Option<&BTreeMap<SubgraphHash, String>>,
        engine: CloudEngine,
        secrets: BTreeMap<String, String>,
        fixed_clock_ms: Option<i64>,
    ) -> Result<Self, String> {
        let cbom = audit_cloud_function(&root, root_name, backing_resolver, known_names)?;
        let resolver = MemoryResolver::from_root(&root, backing_resolver)?;
        let root_image = compile_to_bytecode(&root);
        Ok(Self {
            root,
            root_image,
            resolver,
            cbom,
            engine,
            kv: BTreeMap::new(),
            secrets,
            args: Vec::new(),
            fixed_clock_ms,
        })
    }

    pub fn with_args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<Vec<u8>>,
    {
        self.args = args.into_iter().map(Into::into).collect();
        self
    }

    pub fn cbom(&self) -> &CloudCbom {
        &self.cbom
    }

    pub fn invoke(&mut self, req: &HttpRequest) -> Result<CloudInvokeResult, String> {
        let host_args = bind_http_args(&self.root, req)?;
        let clock_ms = self.fixed_clock_ms.unwrap_or_else(current_epoch_ms);
        let mut host = CloudHost {
            kv: &mut self.kv,
            secrets: &self.secrets,
            args: &self.args,
            clock_ms,
            lines: Vec::new(),
            http_response: None,
        };

        let start = Instant::now();
        let results = match self.engine {
            CloudEngine::Birc => vm_exec(
                &self.root_image,
                host_args,
                &mut host,
                &self.resolver,
                DEFAULT_CLOUD_FUEL,
            )
            .map_err(|e| format!("{e}"))?,
            CloudEngine::Interp => exec_with_resolver(
                &self.root,
                host_args,
                &mut host,
                &self.resolver,
                DEFAULT_CLOUD_FUEL,
            )
            .map_err(|e| format!("{e}"))?,
        };
        let exec_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);

        let (status, body) = match host.http_response {
            Some((st, b)) => (st, b),
            None => {
                let non_cap: Vec<String> = results
                    .iter()
                    .filter_map(|r| match r {
                        HostResult::I64(v) => Some(v.to_string()),
                        HostResult::Bool(b) => Some(b.to_string()),
                        HostResult::Str(s) => Some(s.clone()),
                        HostResult::Bytes(b) => {
                            let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
                            Some(format!("#x\"{hex}\""))
                        }
                        HostResult::Sum { .. } => Some(format_cloud_host_result(r)),
                        HostResult::Cap(_) => None,
                    })
                    .collect();
                (
                    200,
                    serde_json::json!({
                        "stdout": host.lines,
                        "results": non_cap,
                    })
                    .to_string(),
                )
            }
        };

        let content_type =
            if body.trim_start().starts_with('{') || body.trim_start().starts_with('[') {
                "application/json".to_string()
            } else {
                "text/plain; charset=utf-8".to_string()
            };

        Ok(CloudInvokeResult {
            status,
            content_type,
            body,
            stdout: host.lines,
            kv: self.kv.clone(),
            exec_us,
            root_hash: self.cbom.root_hash,
            effects: self.cbom.combined_effects,
            birc_exec_bytes: self.cbom.total_birc_exec_bytes,
        })
    }
}

fn current_epoch_ms() -> i64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(dur.as_millis()).unwrap_or(i64::MAX)
}

fn bind_http_args(root: &CommittedProgram, req: &HttpRequest) -> Result<Vec<HostArg>, String> {
    let body = &root.program.regions[&root.program.body];
    let mut host_args = Vec::with_capacity(body.args.len());
    let mut non_cap_idx = 0usize;

    let key_val = req
        .query
        .get("key")
        .cloned()
        .unwrap_or_else(|| "default".to_string());
    let api_key_val = if !req.api_key.is_empty() {
        req.api_key.clone()
    } else {
        req.query.get("api_key").cloned().unwrap_or_default()
    };

    for ty in &body.args {
        match ty {
            Type::Cap(res) => host_args.push(HostArg::Cap(res.clone())),
            Type::Str => {
                let v = match non_cap_idx {
                    0 => req.path.clone(),
                    1 => key_val.clone(),
                    2 => api_key_val.clone(),
                    3 => req.body.clone(),
                    _ => req.raw_query.clone(),
                };
                non_cap_idx += 1;
                host_args.push(HostArg::Str(v));
            }
            Type::I64 => {
                let raw = req.query.get("n").map(String::as_str).unwrap_or("0");
                let v = raw
                    .parse::<i64>()
                    .map_err(|e| format!("invalid query i64 'n={raw}': {e}"))?;
                non_cap_idx += 1;
                host_args.push(HostArg::I64(v));
            }
            Type::Bool => {
                let raw = req.query.get("flag").map(String::as_str).unwrap_or("false");
                let v = raw == "true" || raw == "1";
                non_cap_idx += 1;
                host_args.push(HostArg::Bool(v));
            }
            Type::Bytes => {
                let v = match non_cap_idx {
                    0 => req.path.as_bytes().to_vec(),
                    1 => key_val.as_bytes().to_vec(),
                    2 => api_key_val.as_bytes().to_vec(),
                    3 => req.body.as_bytes().to_vec(),
                    _ => req.raw_query.as_bytes().to_vec(),
                };
                non_cap_idx += 1;
                host_args.push(HostArg::Bytes(v));
            }
            Type::Sum(_) => {
                return Err("sum type HTTP query arguments are not supported".to_string());
            }
            Type::Buf => {
                return Err("Buf cannot be a program argument".to_string());
            }
        }
    }

    Ok(host_args)
}

fn url_decode(raw: &str) -> String {
    let mut bytes = Vec::with_capacity(raw.len());
    let src = raw.as_bytes();
    let mut i = 0usize;
    while i < src.len() {
        if src[i] == b'+' {
            bytes.push(b' ');
            i += 1;
        } else if src[i] == b'%' && i + 2 < src.len() {
            if let (Some(hi), Some(lo)) = (
                (src[i + 1] as char).to_digit(16),
                (src[i + 2] as char).to_digit(16),
            ) {
                bytes.push(((hi << 4) | lo) as u8);
                i += 3;
                continue;
            }
            bytes.push(src[i]);
            i += 1;
        } else {
            bytes.push(src[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

pub fn parse_query_string(raw_query: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in raw_query.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(url_decode(k), url_decode(v));
        } else {
            map.insert(url_decode(pair), String::new());
        }
    }
    map
}

fn parse_http_request(stream: &mut TcpStream) -> Result<Option<HttpRequest>, String> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    let n = match reader.read_line(&mut request_line) {
        Ok(n) => n,
        // An idle client that never sent a byte: close it quietly (#40).
        Err(e)
            if request_line.is_empty()
                && matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
        {
            0
        }
        Err(e) => return Err(format!("failed reading HTTP request line: {e}")),
    };
    if n == 0 {
        return Ok(None);
    }

    let line_trimmed = request_line.trim_end_matches(['\r', '\n']);
    let mut parts = line_trimmed.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let target = parts.next().unwrap_or("/");

    let (raw_path, raw_query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q),
        None => (target.to_string(), ""),
    };
    let query = parse_query_string(raw_query);

    let mut api_key = String::new();
    let mut content_length = 0usize;

    loop {
        let mut hdr = String::new();
        let hn = reader
            .read_line(&mut hdr)
            .map_err(|e| format!("failed reading HTTP header: {e}"))?;
        if hn == 0 {
            break;
        }
        let trimmed = hdr.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key_lower = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key_lower == "x-api-key" {
                api_key = val.to_string();
            } else if key_lower == "content-length" {
                content_length = val.parse::<usize>().unwrap_or(0);
            }
        }
    }

    let mut body = String::new();
    if content_length > 0 && content_length <= 1024 * 1024 {
        let mut buf = vec![0u8; content_length];
        reader
            .read_exact(&mut buf)
            .map_err(|e| format!("failed reading HTTP body: {e}"))?;
        body = String::from_utf8_lossy(&buf).into_owned();
    }

    Ok(Some(HttpRequest {
        method,
        path: raw_path,
        query,
        api_key,
        body,
        raw_query: raw_query.to_string(),
    }))
}

fn status_reason(status: i64) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        _ => "OK",
    }
}

pub fn serve_http(
    root: CommittedProgram,
    root_name: Option<&str>,
    backing_resolver: &dyn SubgraphResolver,
    known_names: Option<&BTreeMap<SubgraphHash, String>>,
    config: ServeConfig,
) -> Result<(), String> {
    let listener = TcpListener::bind((config.host.as_str(), config.port))
        .map_err(|e| format!("failed to bind {}:{}: {e}", config.host, config.port))?;
    serve_http_on(
        listener,
        root,
        root_name,
        backing_resolver,
        known_names,
        config,
    )
}

/// `serve_http` on an already-bound listener. Callers that reserve a port up front (so a
/// client can connect to it without a bind/rebind race) bind the listener themselves and
/// pass it here; the `host`/`port` in `config` are then unused for binding.
pub fn serve_http_on(
    listener: TcpListener,
    root: CommittedProgram,
    root_name: Option<&str>,
    backing_resolver: &dyn SubgraphResolver,
    known_names: Option<&BTreeMap<SubgraphHash, String>>,
    config: ServeConfig,
) -> Result<(), String> {
    let mut runtime = CloudRuntime::new(
        root,
        root_name,
        backing_resolver,
        known_names,
        config.engine,
        config.secrets,
        config.fixed_clock_ms,
    )?
    .with_args(config.args);

    check_policy(runtime.cbom(), config.allow, config.deny)?;

    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("local_addr failed: {e}"))?;

    println!("LISTENING http://{local_addr}");
    std::io::stdout()
        .flush()
        .map_err(|e| format!("stdout flush failed: {e}"))?;

    let hash_hex = runtime.cbom().root_hash.to_hex();
    let effects_hdr = format_effect_names(runtime.cbom().combined_effects).join(",");
    let payload_bytes = runtime.cbom().total_birc_exec_bytes;
    let engine_name = config.engine.as_str();

    // #40: connections are read and written on a bounded pool of worker threads with
    // socket timeouts, so an idle client never holds up anyone else. Requests are executed
    // one at a time on this thread, which owns the runtime (and its KV state); workers hand
    // each parsed request over and wait for the formatted response.
    let (req_tx, req_rx) = mpsc::channel::<(HttpRequest, mpsc::Sender<String>)>();
    let (conn_tx, conn_rx) = mpsc::sync_channel::<TcpStream>(HTTP_ACCEPT_BACKLOG);
    let conn_rx = Mutex::new(conn_rx);
    let stop = AtomicBool::new(false);
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking failed: {e}"))?;

    std::thread::scope(|scope| {
        let accept_err = scope.spawn(|| accept_loop(&listener, conn_tx, &stop));
        for _ in 0..HTTP_WORKERS {
            let req_tx = req_tx.clone();
            let conn_rx = &conn_rx;
            scope.spawn(move || loop {
                let next = lock_unpoisoned(conn_rx).recv();
                let Ok(stream) = next else { break };
                handle_http_connection(stream, &req_tx);
            });
        }
        drop(req_tx);

        for (handled, (req, reply)) in (1usize..).zip(&req_rx) {
            let resp = match runtime.invoke(&req) {
                Ok(out) => format!(
                    "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nX-Binaric-Hash: {}\r\nX-Binaric-Engine: {}\r\nX-Binaric-Effects: {}\r\nX-Binaric-Exec-Us: {}\r\nX-Binaric-Payload-Bytes: {}\r\n\r\n{}",
                    out.status,
                    status_reason(out.status),
                    out.content_type,
                    out.body.len(),
                    hash_hex,
                    engine_name,
                    effects_hdr,
                    out.exec_us,
                    payload_bytes,
                    out.body
                ),
                Err(e) => {
                    let err_body = format!("{{\"error\":{:?}}}", e);
                    format!(
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nX-Binaric-Hash: {}\r\nX-Binaric-Engine: {}\r\n\r\n{}",
                        err_body.len(),
                        hash_hex,
                        engine_name,
                        err_body
                    )
                }
            };
            let _ = reply.send(resp);
            if config.max_requests.is_some_and(|max| handled >= max) {
                break;
            }
        }
        // Stop accepting; workers finish their current connection (bounded by the socket
        // timeouts) and exit once the connection queue is closed.
        stop.store(true, Ordering::SeqCst);
        drop(req_rx);
        accept_err
            .join()
            .unwrap_or_else(|_| Err("accept thread panicked".to_string()))
    })
}

/// Worker threads reading and writing HTTP connections for [`serve_http_on`].
const HTTP_WORKERS: usize = 16;
/// Accepted connections waiting for a free worker before `accept` pauses.
const HTTP_ACCEPT_BACKLOG: usize = 64;
/// Read/write timeout on each accepted connection (same as the multi-tenant host's).
const HTTP_SOCKET_TIMEOUT: Duration = Duration::from_secs(5);
/// How often the non-blocking accept loop checks for a stop request when idle.
const HTTP_ACCEPT_POLL: Duration = Duration::from_millis(10);

fn lock_unpoisoned<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// Accept connections until `stop` is set, queueing each for a worker. Dropping `conn_tx`
/// on return lets the workers drain and exit.
fn accept_loop(
    listener: &TcpListener,
    conn_tx: mpsc::SyncSender<TcpStream>,
    stop: &AtomicBool,
) -> Result<(), String> {
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                // Accepted sockets inherit non-blocking mode on some platforms.
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(HTTP_SOCKET_TIMEOUT));
                let _ = stream.set_write_timeout(Some(HTTP_SOCKET_TIMEOUT));
                if conn_tx.send(stream).is_err() {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(HTTP_ACCEPT_POLL);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => {
                stop.store(true, Ordering::SeqCst);
                return Err(format!("accept failed: {e}"));
            }
        }
    }
    Ok(())
}

/// Read one request from `stream`, hand it to the executing thread, and write the reply.
/// A client that sends nothing hits the read timeout and is closed without a response.
fn handle_http_connection(
    mut stream: TcpStream,
    req_tx: &mpsc::Sender<(HttpRequest, mpsc::Sender<String>)>,
) {
    let resp = match parse_http_request(&mut stream) {
        Ok(Some(req)) => {
            let (reply_tx, reply_rx) = mpsc::channel();
            if req_tx.send((req, reply_tx)).is_err() {
                return; // server is shutting down
            }
            match reply_rx.recv() {
                Ok(resp) => resp,
                Err(_) => return,
            }
        }
        Ok(None) => return,
        Err(e) => {
            let err_body = format!("{{\"error\":{:?}}}", e);
            format!(
                "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                err_body.len(),
                err_body
            )
        }
    };
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

#[path = "cloud_host.rs"]
mod cloud_host;
pub use cloud_host::{
    serve_multi_tenant, serve_multi_tenant_on, HostServeConfig, LoadedTenantInfo, MultiTenantHost,
    TenantConfig, TenantLoadReport, DEFAULT_TENANT_EFFECTS, DEFAULT_TENANT_FUEL,
    DEFAULT_TENANT_MAX_MEM_BYTES, DEFAULT_TENANT_MAX_REQUEST_BYTES,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempCloudDir {
        path: std::path::PathBuf,
    }

    impl TempCloudDir {
        fn new(label: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let id = SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "binaric_cloud_unit_{label}_{}_{id}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            Self { path }
        }
    }

    impl Drop for TempCloudDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn cloud_cbom_audit_policy_and_persistent_kv_auth_flow() {
        let dir = TempCloudDir::new("cbom_flow");
        let store = Store::open(&dir.path).unwrap();
        let hashes = init_cloud_demo_store(&store).unwrap();
        let names_by_hash: BTreeMap<SubgraphHash, String> = store
            .list_names()
            .unwrap()
            .into_iter()
            .map(|(k, v)| (v, k))
            .collect();

        let api_prog = store.get(hashes.api_handler).unwrap();
        let cbom =
            audit_cloud_function(&api_prog, Some("api_handler"), &store, Some(&names_by_hash))
                .unwrap();
        assert_eq!(cbom.subgraphs.len(), 4);
        assert_eq!(
            cbom.required_capabilities,
            vec!["clock", "http", "kv", "secret", "stdout"]
        );
        assert!(check_policy(&cbom, None, EffectMask::SECRET).is_err());
        assert!(check_policy(&cbom, None, EffectMask::PURE).is_ok());

        // Check isolated subgraphs pass stricter policies
        let bump_prog = store.get(hashes.bump_counter).unwrap();
        let bump_cbom = audit_cloud_function(
            &bump_prog,
            Some("bump_counter"),
            &store,
            Some(&names_by_hash),
        )
        .unwrap();
        assert!(check_policy(&bump_cbom, Some(EffectMask::KV), EffectMask::SECRET).is_ok());

        let fmt_prog = store.get(hashes.format_hit_json).unwrap();
        let fmt_cbom = audit_cloud_function(
            &fmt_prog,
            Some("format_hit_json"),
            &store,
            Some(&names_by_hash),
        )
        .unwrap();
        assert!(check_policy(&fmt_cbom, Some(EffectMask::PURE), EffectMask::PURE).is_ok());

        let mut secrets = BTreeMap::new();
        secrets.insert("API_KEY".to_string(), "s3cr3t".to_string());
        let mut rt = CloudRuntime::new(
            api_prog,
            Some("api_handler"),
            &store,
            Some(&names_by_hash),
            CloudEngine::Birc,
            secrets,
            Some(1_700_000_000_000),
        )
        .unwrap();

        let r_health = rt
            .invoke(&HttpRequest {
                method: "GET".into(),
                path: "/health".into(),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(r_health.status, 200);
        assert_eq!(r_health.body, r#"{"status":"healthy"}"#);

        let r_unauth = rt
            .invoke(&HttpRequest {
                method: "GET".into(),
                path: "/hit".into(),
                query: [("key".into(), "home".into())].into(),
                api_key: "wrong".into(),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(r_unauth.status, 401);
        assert_eq!(r_unauth.body, r#"{"error":"unauthorized"}"#);
        assert_eq!(r_unauth.stdout, vec!["auth_denied"]);

        let r_hit1 = rt
            .invoke(&HttpRequest {
                method: "GET".into(),
                path: "/hit".into(),
                query: [("key".into(), "home".into())].into(),
                api_key: "s3cr3t".into(),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(r_hit1.status, 200);
        assert_eq!(
            r_hit1.body,
            r#"{"ok":true,"key":"home","hits":1,"ts":1700000000000}"#
        );
        assert_eq!(r_hit1.stdout, vec!["hit_ok"]);

        let r_hit2 = rt
            .invoke(&HttpRequest {
                method: "GET".into(),
                path: "/hit".into(),
                query: [("key".into(), "home".into())].into(),
                api_key: "s3cr3t".into(),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(r_hit2.status, 200);
        assert_eq!(
            r_hit2.body,
            r#"{"ok":true,"key":"home","hits":2,"ts":1700000000000}"#
        );
    }

    #[test]
    fn cloud_http_tcp_end_to_end() {
        let dir = TempCloudDir::new("http_tcp");
        let store = Store::open(&dir.path).unwrap();
        let hashes = init_cloud_demo_store(&store).unwrap();
        let api_prog = store.get(hashes.api_handler).unwrap();

        // Reserve the port once and hand the bound listener to the server thread, so there
        // is no window where the port is free and could be taken by another process.
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();

        let store_path = dir.path.clone();
        let handle = std::thread::spawn(move || {
            let st = Store::open(&store_path).unwrap();
            let prog = st.get(hashes.api_handler).unwrap();
            let mut secrets = BTreeMap::new();
            secrets.insert("API_KEY".to_string(), "tok42".to_string());
            serve_http_on(
                listener,
                prog,
                Some("api_handler"),
                &st,
                None,
                ServeConfig {
                    host: addr.ip().to_string(),
                    port: addr.port(),
                    engine: CloudEngine::Birc,
                    secrets,
                    fixed_clock_ms: Some(999_000),
                    allow: None,
                    deny: EffectMask::PURE,
                    max_requests: Some(2),
                    args: Vec::new(),
                },
            )
        });

        let mut connected = None;
        for _ in 0..50 {
            if let Ok(s) = TcpStream::connect(addr) {
                connected = Some(s);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let mut s1 = connected.expect("server should start listening");
        s1.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut resp1 = String::new();
        s1.read_to_string(&mut resp1).unwrap();
        assert!(resp1.starts_with("HTTP/1.1 200 OK"), "resp1={resp1}");
        assert!(resp1.contains(r#"{"status":"healthy"}"#), "resp1={resp1}");
        assert!(resp1.contains("X-Binaric-Hash:"), "resp1={resp1}");

        let mut s2 = TcpStream::connect(addr).unwrap();
        s2.write_all(b"GET /hit?key=beta HTTP/1.1\r\nHost: localhost\r\nX-Api-Key: tok42\r\n\r\n")
            .unwrap();
        let mut resp2 = String::new();
        s2.read_to_string(&mut resp2).unwrap();
        assert!(resp2.starts_with("HTTP/1.1 200 OK"), "resp2={resp2}");
        assert!(
            resp2.contains(r#"{"ok":true,"key":"beta","hits":1,"ts":999000}"#),
            "resp2={resp2}"
        );

        let _ = api_prog;
        handle.join().unwrap().unwrap();
    }

    #[test]
    fn cloud_http_idle_connection_does_not_block_others() {
        let dir = TempCloudDir::new("http_idle");
        let store = Store::open(&dir.path).unwrap();
        let hashes = init_cloud_demo_store(&store).unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let store_path = dir.path.clone();
        let handle = std::thread::spawn(move || {
            let st = Store::open(&store_path).unwrap();
            let prog = st.get(hashes.api_handler).unwrap();
            serve_http_on(
                listener,
                prog,
                Some("api_handler"),
                &st,
                None,
                ServeConfig {
                    host: addr.ip().to_string(),
                    port: addr.port(),
                    engine: CloudEngine::Birc,
                    secrets: BTreeMap::new(),
                    fixed_clock_ms: Some(1),
                    allow: None,
                    deny: EffectMask::PURE,
                    max_requests: Some(2),
                    args: Vec::new(),
                },
            )
        });

        let get_health = || {
            let mut s = TcpStream::connect(addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            s.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .unwrap();
            let mut resp = String::new();
            s.read_to_string(&mut resp).unwrap();
            resp
        };

        // A client that connects and never sends a byte.
        let mut idle = TcpStream::connect(addr).unwrap();
        idle.set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();

        let started = Instant::now();
        let resp = get_health();
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "health check waited on the idle client: {:?}",
            started.elapsed()
        );

        // The idle connection is closed by the server's read timeout, without a response.
        let mut buf = Vec::new();
        let n = idle.read_to_end(&mut buf).unwrap_or(0);
        assert_eq!(n, 0, "idle client got: {:?}", String::from_utf8_lossy(&buf));
        assert!(
            started.elapsed() < HTTP_SOCKET_TIMEOUT + Duration::from_secs(5),
            "idle connection was not timed out"
        );

        // Traffic after the timeout is still served; the second request ends the server.
        let resp = get_health();
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");
        handle.join().unwrap().unwrap();
    }

    #[test]
    fn bind_http_args_passes_body_and_raw_query_to_str_and_bytes() {
        let prog5 = parse_program(
            r#"(program [] ((%p str) (%k str) (%ak str) (%b str) (%q str)) -> (str)
  (results %q))"#,
        )
        .unwrap();
        let committed5 = canonicalize_and_hash(&prog5).unwrap();
        let req = HttpRequest {
            method: "POST".to_string(),
            path: "/q".to_string(),
            query: [("key".to_string(), "k1".to_string())].into(),
            api_key: "secret".to_string(),
            body: "hello body".to_string(),
            raw_query: "a=1&key=k1&b=2".to_string(),
        };
        let bound = bind_http_args(&committed5, &req).unwrap();
        assert_eq!(
            bound,
            vec![
                HostArg::Str("/q".to_string()),
                HostArg::Str("k1".to_string()),
                HostArg::Str("secret".to_string()),
                HostArg::Str("hello body".to_string()),
                HostArg::Str("a=1&key=k1&b=2".to_string()),
            ]
        );

        let prog3 = parse_program(
            r#"(program [] ((%p str) (%k str) (%ak str)) -> (str)
  (results %k))"#,
        )
        .unwrap();
        let committed3 = canonicalize_and_hash(&prog3).unwrap();
        let req_default = HttpRequest {
            path: "/x".to_string(),
            api_key: "ak".to_string(),
            raw_query: "name=Ada".to_string(),
            ..Default::default()
        };
        assert_eq!(
            bind_http_args(&committed3, &req_default).unwrap(),
            vec![
                HostArg::Str("/x".to_string()),
                HostArg::Str("default".to_string()),
                HostArg::Str("ak".to_string()),
            ]
        );
    }
}
