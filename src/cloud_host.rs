//! Multi-tenant isolate host (`binaric cloud host`).
//!
//! Each request runs in-process against a tenant's admitted `.bnr`, with a fresh
//! `HostEnv` seeded only from that tenant's KV and secrets, a per-isolate fuel and
//! memory budget, and a host-wide [`ImageCache`] keyed by verified subgraph hash.

use super::{
    audit_cloud_function, bind_http_args, check_crypto_profile, format_effect_names,
    parse_query_string, status_reason, CloudCbom, CloudHost, CryptoProfile, HttpRequest,
    MemoryResolver,
};
use crate::bundle::{is_bundle_bytes, Bundle, TrustedPubKey};
use crate::bytecode::{
    compile_to_bytecode, vm_exec_with_options, BytecodeImage, ImageCache, VmError,
};
use crate::hash::CommittedProgram;
use crate::interp::{ExecLimits, HostResult};
use crate::ir::{EffectMask, ResourceId, SubgraphHash};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

pub const DEFAULT_TENANT_FUEL: u64 = 50_000;
pub const DEFAULT_TENANT_MAX_MEM_BYTES: u64 = 8 * 1024 * 1024;
pub const DEFAULT_TENANT_MAX_REQUEST_BYTES: usize = 1024 * 1024;
pub const DEFAULT_HOST_WORKERS_MIN: usize = 2;
pub const DEFAULT_HOST_MAX_QUEUE: usize = 256;

/// Default tenant effect ceiling: IO, KV, secret, clock, HTTP, crypto.
/// FS, NET, PROC, ENV, HW, RAW, UI, and CLIPBOARD stay denied unless configured.
pub const DEFAULT_TENANT_EFFECTS: EffectMask = EffectMask(
    EffectMask::IO.0
        | EffectMask::KV.0
        | EffectMask::SECRET.0
        | EffectMask::CLOCK.0
        | EffectMask::HTTP.0
        | EffectMask::CRYPTO.0,
);

const SOCKET_TIMEOUT: Duration = Duration::from_secs(5);
const ADMIN_MAX_BODY: usize = 16 * 1024 * 1024;

fn default_fuel() -> u64 {
    DEFAULT_TENANT_FUEL
}
fn default_mem() -> u64 {
    DEFAULT_TENANT_MAX_MEM_BYTES
}
fn default_req() -> usize {
    DEFAULT_TENANT_MAX_REQUEST_BYTES
}

/// One tenant route. `bundle_path` is resolved when the tenant is loaded from a manifest;
/// `bundle_bytes` carries a raw `.bnr` for programmatic or admin hot-load.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantConfig {
    pub id: String,
    #[serde(default)]
    pub bundle_path: Option<PathBuf>,
    #[serde(skip)]
    pub bundle_bytes: Option<Vec<u8>>,
    #[serde(default)]
    pub root: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub allowed_effects: Option<Vec<String>>,
    #[serde(default)]
    pub crypto_profile: Option<String>,
    #[serde(default = "default_fuel")]
    pub fuel: u64,
    #[serde(default = "default_mem")]
    pub max_mem_bytes: u64,
    #[serde(default = "default_req")]
    pub max_request_bytes: usize,
    #[serde(default)]
    pub kv: BTreeMap<String, i64>,
    #[serde(default)]
    pub secrets: BTreeMap<String, String>,
    #[serde(default)]
    pub args: Vec<String>,
}

impl TenantConfig {
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            bundle_path: None,
            bundle_bytes: None,
            root: None,
            host: None,
            allowed_effects: None,
            crypto_profile: None,
            fuel: DEFAULT_TENANT_FUEL,
            max_mem_bytes: DEFAULT_TENANT_MAX_MEM_BYTES,
            max_request_bytes: DEFAULT_TENANT_MAX_REQUEST_BYTES,
            kv: BTreeMap::new(),
            secrets: BTreeMap::new(),
            args: Vec::new(),
        }
    }

    fn effects(&self) -> Result<EffectMask, String> {
        match &self.allowed_effects {
            None => Ok(DEFAULT_TENANT_EFFECTS),
            Some(names) => parse_effect_names(names),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct ManifestFile {
    #[serde(default)]
    tenants: Vec<TenantConfig>,
}

/// Host-wide listen and admission options.
#[derive(Debug, Clone)]
pub struct HostServeConfig {
    pub listen: String,
    pub workers: usize,
    pub max_queue: usize,
    pub allow_unsigned: bool,
    pub trusted: Vec<TrustedPubKey>,
    pub profile: CryptoProfile,
    pub admin_listen: Option<String>,
    pub admin_token: Option<String>,
}

impl Default for HostServeConfig {
    fn default() -> Self {
        let workers = thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(DEFAULT_HOST_WORKERS_MIN)
            .max(DEFAULT_HOST_WORKERS_MIN);
        Self {
            listen: "127.0.0.1:8080".to_string(),
            workers,
            max_queue: DEFAULT_HOST_MAX_QUEUE,
            allow_unsigned: false,
            trusted: Vec::new(),
            profile: CryptoProfile::Default,
            admin_listen: None,
            admin_token: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TenantLoadReport {
    pub id: String,
    pub newly_compiled: usize,
    pub cache_hits: usize,
    pub root_hash: SubgraphHash,
}

#[derive(Debug, Clone, Serialize)]
pub struct LoadedTenantInfo {
    pub id: String,
    pub root_hash: String,
    pub effects: Vec<String>,
    pub requests: u64,
    pub errors: u64,
    pub fuel_rejects: u64,
    pub mem_rejects: u64,
    pub total_latency_us: u64,
    pub cbom_effects: Vec<String>,
    pub required_capabilities: Vec<String>,
}

struct TenantStats {
    requests: AtomicU64,
    errors: AtomicU64,
    fuel_rejects: AtomicU64,
    mem_rejects: AtomicU64,
    total_latency_us: AtomicU64,
}

impl TenantStats {
    fn new() -> Self {
        Self {
            requests: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            fuel_rejects: AtomicU64::new(0),
            mem_rejects: AtomicU64::new(0),
            total_latency_us: AtomicU64::new(0),
        }
    }
}

struct LoadedTenant {
    config: TenantConfig,
    allowed_effects: EffectMask,
    root: CommittedProgram,
    image: Arc<BytecodeImage>,
    resolver: MemoryResolver,
    cbom: CloudCbom,
    hashes: HashSet<SubgraphHash>,
    kv: Mutex<BTreeMap<String, i64>>,
    secrets: BTreeMap<String, String>,
    args: Vec<Vec<u8>>,
    stats: TenantStats,
}

/// In-process multi-tenant isolate host.
pub struct MultiTenantHost {
    routes: RwLock<HashMap<String, Arc<LoadedTenant>>>,
    hosts: RwLock<HashMap<String, String>>,
    images: ImageCache,
    allow_unsigned: bool,
    trusted: Vec<TrustedPubKey>,
    default_profile: CryptoProfile,
    stop: AtomicBool,
    pub_listen: Mutex<Option<String>>,
    pub_admin: Mutex<Option<String>>,
}

impl MultiTenantHost {
    pub fn new(config: &HostServeConfig) -> Self {
        Self {
            routes: RwLock::new(HashMap::new()),
            hosts: RwLock::new(HashMap::new()),
            images: ImageCache::default(),
            allow_unsigned: config.allow_unsigned,
            trusted: config.trusted.clone(),
            default_profile: config.profile,
            stop: AtomicBool::new(false),
            pub_listen: Mutex::new(None),
            pub_admin: Mutex::new(None),
        }
    }

    pub fn bound_listen(&self) -> Option<String> {
        self.pub_listen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn bound_admin(&self) -> Option<String> {
        self.pub_admin
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn image_cache(&self) -> &ImageCache {
        &self.images
    }

    pub fn request_stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }

    pub fn tenant_count(&self) -> usize {
        self.routes.read().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn load_manifest(&self, path: &Path) -> Result<Vec<TenantLoadReport>, String> {
        let raw = std::fs::read(path).map_err(|e| format!("manifest '{}': {e}", path.display()))?;
        let tenants = parse_manifest(&raw)?;
        let base = path.parent().unwrap_or_else(|| Path::new("."));
        let mut reports = Vec::new();
        for mut tenant in tenants {
            if let Some(rel) = tenant.bundle_path.clone() {
                if rel.is_relative() {
                    tenant.bundle_path = Some(base.join(rel));
                }
            }
            reports.push(self.load_tenant(tenant)?);
        }
        Ok(reports)
    }

    /// Admits a tenant and atomically swaps it into the route table. On any admission
    /// failure the previously loaded version, if any, stays live.
    pub fn load_tenant(&self, config: TenantConfig) -> Result<TenantLoadReport, String> {
        validate_tenant_id(&config.id)?;
        let loaded = self.admit(config)?;
        let report = TenantLoadReport {
            id: loaded.tenant.config.id.clone(),
            newly_compiled: loaded.newly_compiled,
            cache_hits: loaded.cache_hits,
            root_hash: loaded.tenant.cbom.root_hash,
        };
        let id = loaded.tenant.config.id.clone();
        let host_name = loaded.tenant.config.host.clone();
        {
            let mut routes = self.routes.write().unwrap_or_else(|e| e.into_inner());
            routes.insert(id.clone(), Arc::new(loaded.tenant));
        }
        if let Some(host_name) = host_name {
            let mut hosts = self.hosts.write().unwrap_or_else(|e| e.into_inner());
            hosts.insert(host_name.to_ascii_lowercase(), id);
        }
        self.prune_cache();
        Ok(report)
    }

    pub fn reload_tenant(&self, config: TenantConfig) -> Result<TenantLoadReport, String> {
        self.load_tenant(config)
    }

    pub fn unload_tenant(&self, id: &str) -> Result<(), String> {
        let removed = {
            let mut routes = self.routes.write().unwrap_or_else(|e| e.into_inner());
            routes.remove(id)
        };
        let Some(tenant) = removed else {
            return Err(format!("tenant '{id}' is not loaded"));
        };
        if let Some(host_name) = &tenant.config.host {
            let mut hosts = self.hosts.write().unwrap_or_else(|e| e.into_inner());
            if hosts
                .get(&host_name.to_ascii_lowercase())
                .map(String::as_str)
                == Some(id)
            {
                hosts.remove(&host_name.to_ascii_lowercase());
            }
        }
        drop(tenant);
        self.prune_cache();
        Ok(())
    }

    fn prune_cache(&self) {
        let mut live = HashSet::new();
        let routes = self.routes.read().unwrap_or_else(|e| e.into_inner());
        for tenant in routes.values() {
            live.extend(tenant.hashes.iter().copied());
        }
        drop(routes);
        self.images.retain_hashes(&live);
    }

    fn admit(&self, config: TenantConfig) -> Result<Admitted, String> {
        let bytes = match (&config.bundle_bytes, &config.bundle_path) {
            (Some(bytes), _) => bytes.clone(),
            (None, Some(path)) => std::fs::read(path).map_err(|e| {
                format!(
                    "tenant '{}': failed to read '{}': {e}",
                    config.id,
                    path.display()
                )
            })?,
            (None, None) => {
                return Err(format!(
                    "tenant '{}': bundle_path or bundle bytes required",
                    config.id
                ))
            }
        };
        if !is_bundle_bytes(&bytes) {
            return Err(format!("tenant '{}': not a .bnr bundle", config.id));
        }
        let bundle =
            Bundle::from_bytes(&bytes).map_err(|e| format!("tenant '{}': {e}", config.id))?;
        bundle
            .enforce_trust(&self.trusted, !self.allow_unsigned, false)
            .map_err(|e| format!("tenant '{}': {e}", config.id))?;

        let root_name = choose_root(&bundle, config.root.as_deref())?;
        let (root_meta, committed, _) = bundle
            .select_root(root_name.as_deref())
            .map_err(|e| format!("tenant '{}': {e}", config.id))?;
        let root = committed.clone();
        let root_label = root_meta.name.clone();
        let known = bundle.known_names_map();
        let cbom = audit_cloud_function(&root, Some(&root_label), &bundle, Some(&known))
            .map_err(|e| format!("tenant '{}': {e}", config.id))?;

        let allowed = config.effects()?;
        if !allowed.contains(cbom.combined_effects) {
            let extra = EffectMask(cbom.combined_effects.bits() & !allowed.bits());
            return Err(format!(
                "tenant '{}': CBOM effects [{}] exceed allowed [{}]",
                config.id,
                format_effect_names(extra).join(", "),
                format_effect_names(allowed).join(", ")
            ));
        }
        let profile = match config.crypto_profile.as_deref() {
            Some(raw) => CryptoProfile::parse(raw)?,
            None => self.default_profile,
        };
        check_crypto_profile(&cbom, profile).map_err(|e| format!("tenant '{}': {e}", config.id))?;
        check_entry_caps(&config.id, &cbom, allowed)?;

        let resolver = MemoryResolver::from_root(&root, &bundle)
            .map_err(|e| format!("tenant '{}': {e}", config.id))?;
        let (newly_compiled, cache_hits, hashes) = precompile_closure(&resolver, &self.images)?;
        let image = self.images.get(SubgraphHash(root.hash)).unwrap_or_else(|| {
            self.images
                .insert(SubgraphHash(root.hash), compile_to_bytecode(&root))
        });

        let args = config.args.iter().map(|s| s.as_bytes().to_vec()).collect();
        let tenant = LoadedTenant {
            allowed_effects: allowed,
            root,
            image,
            resolver,
            hashes,
            kv: Mutex::new(config.kv.clone()),
            secrets: config.secrets.clone(),
            args,
            stats: TenantStats::new(),
            cbom,
            config,
        };
        Ok(Admitted {
            tenant,
            newly_compiled,
            cache_hits,
        })
    }

    fn lookup(&self, path: &str, host_header: &str) -> Option<(Arc<LoadedTenant>, String)> {
        if let Some(rest) = path.strip_prefix("/fn/") {
            let (id, sub) = match rest.split_once('/') {
                Some((id, sub)) => (id, format!("/{sub}")),
                None => (rest, "/".to_string()),
            };
            if id.is_empty() {
                return None;
            }
            let routes = self.routes.read().unwrap_or_else(|e| e.into_inner());
            return routes.get(id).cloned().map(|t| (t, sub));
        }
        let host_key = host_header
            .split(':')
            .next()
            .unwrap_or(host_header)
            .to_ascii_lowercase();
        let id = {
            let hosts = self.hosts.read().unwrap_or_else(|e| e.into_inner());
            hosts.get(&host_key).cloned()
        }?;
        let routes = self.routes.read().unwrap_or_else(|e| e.into_inner());
        routes.get(&id).cloned().map(|t| (t, path.to_string()))
    }

    fn handle_tenant(
        &self,
        tenant: &LoadedTenant,
        mut req: HttpRequest,
        subpath: String,
    ) -> (i64, String) {
        req.path = subpath;
        let started = Instant::now();
        tenant.stats.requests.fetch_add(1, Ordering::Relaxed);
        let result = self.invoke_tenant(tenant, &req);
        let elapsed = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        tenant
            .stats
            .total_latency_us
            .fetch_add(elapsed, Ordering::Relaxed);
        match result {
            Ok(body) => body,
            Err(InvokeFail::Fuel) => {
                tenant.stats.errors.fetch_add(1, Ordering::Relaxed);
                tenant.stats.fuel_rejects.fetch_add(1, Ordering::Relaxed);
                (
                    504,
                    serde_json::json!({"error":"out of fuel","tenant": tenant.config.id})
                        .to_string(),
                )
            }
            Err(InvokeFail::Memory(limit)) => {
                tenant.stats.errors.fetch_add(1, Ordering::Relaxed);
                tenant.stats.mem_rejects.fetch_add(1, Ordering::Relaxed);
                (
                    503,
                    serde_json::json!({"error":"memory limit exceeded","limit": limit, "tenant": tenant.config.id})
                        .to_string(),
                )
            }
            Err(InvokeFail::Other(msg)) => {
                tenant.stats.errors.fetch_add(1, Ordering::Relaxed);
                (
                    500,
                    serde_json::json!({"error": msg, "tenant": tenant.config.id}).to_string(),
                )
            }
        }
    }

    fn invoke_tenant(
        &self,
        tenant: &LoadedTenant,
        req: &HttpRequest,
    ) -> Result<(i64, String), InvokeFail> {
        let host_args = bind_http_args(&tenant.root, req).map_err(InvokeFail::Other)?;
        let mut kv = tenant.kv.lock().unwrap_or_else(|e| e.into_inner());
        let clock_ms = current_ms();
        let mut host = CloudHost {
            kv: &mut kv,
            secrets: &tenant.secrets,
            args: &tenant.args,
            clock_ms,
            lines: Vec::new(),
            http_response: None,
        };
        let limits = ExecLimits {
            fuel: tenant.config.fuel,
            max_mem_bytes: Some(tenant.config.max_mem_bytes),
        };
        let results = vm_exec_with_options(
            &tenant.image,
            host_args,
            &mut host,
            &tenant.resolver,
            limits,
            true,
            Some(&self.images),
        )
        .map_err(classify_vm)?;
        let _ = tenant.allowed_effects;
        let (status, body) = match host.http_response {
            Some((st, b)) => (st, b),
            None => {
                let non_cap: Vec<String> = results.iter().filter_map(format_result).collect();
                (
                    200,
                    serde_json::json!({"stdout": host.lines, "results": non_cap}).to_string(),
                )
            }
        };
        Ok((status, body))
    }

    pub fn status_json(&self) -> String {
        let routes = self.routes.read().unwrap_or_else(|e| e.into_inner());
        let mut tenants = Vec::new();
        for tenant in routes.values() {
            tenants.push(LoadedTenantInfo {
                id: tenant.config.id.clone(),
                root_hash: tenant.cbom.root_hash.to_hex(),
                effects: format_effect_names(tenant.allowed_effects),
                requests: tenant.stats.requests.load(Ordering::Relaxed),
                errors: tenant.stats.errors.load(Ordering::Relaxed),
                fuel_rejects: tenant.stats.fuel_rejects.load(Ordering::Relaxed),
                mem_rejects: tenant.stats.mem_rejects.load(Ordering::Relaxed),
                total_latency_us: tenant.stats.total_latency_us.load(Ordering::Relaxed),
                cbom_effects: format_effect_names(tenant.cbom.combined_effects),
                required_capabilities: tenant.cbom.required_capabilities.clone(),
            });
        }
        tenants.sort_by(|a, b| a.id.cmp(&b.id));
        let stats = self.images.stats();
        serde_json::json!({
            "tenants": tenants.len(),
            "routes": tenants,
            "image_cache": {
                "entries": stats.entries,
                "hits": stats.hits,
                "misses": stats.misses,
            }
        })
        .to_string()
    }
}

struct Admitted {
    tenant: LoadedTenant,
    newly_compiled: usize,
    cache_hits: usize,
}

enum InvokeFail {
    Fuel,
    Memory(u64),
    Other(String),
}

fn classify_vm(err: VmError) -> InvokeFail {
    match err {
        VmError::OutOfFuel(_) => InvokeFail::Fuel,
        VmError::MemoryLimitExceeded { limit, .. } => InvokeFail::Memory(limit),
        other => InvokeFail::Other(other.to_string()),
    }
}

fn format_result(r: &HostResult) -> Option<String> {
    match r {
        HostResult::I64(v) => Some(v.to_string()),
        HostResult::Bool(b) => Some(b.to_string()),
        HostResult::Str(s) => Some(s.clone()),
        HostResult::Bytes(b) => {
            let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
            Some(format!("#x\"{hex}\""))
        }
        HostResult::Sum { .. } => Some(format!("{r:?}")),
        HostResult::Cap(_) => None,
    }
}

fn current_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn validate_tenant_id(id: &str) -> Result<(), String> {
    if id.is_empty()
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!("tenant id '{id}' must be non-empty [A-Za-z0-9_-]"));
    }
    Ok(())
}

fn choose_root(bundle: &Bundle, requested: Option<&str>) -> Result<Option<String>, String> {
    if let Some(name) = requested {
        return Ok(Some(name.to_string()));
    }
    if bundle.roots.len() == 1 {
        return Ok(None);
    }
    for candidate in ["main", "handler"] {
        if bundle.roots.iter().any(|r| r.name == candidate) {
            return Ok(Some(candidate.to_string()));
        }
    }
    let names: Vec<&str> = bundle.roots.iter().map(|r| r.name.as_str()).collect();
    Err(format!(
        "bundle has {} roots ({}); set root to main, handler, or an explicit name",
        bundle.roots.len(),
        names.join(", ")
    ))
}

fn parse_effect_names(names: &[String]) -> Result<EffectMask, String> {
    let mut mask = EffectMask::PURE;
    for name in names {
        let bit = match name.trim().to_ascii_lowercase().as_str() {
            "pure" | "" => EffectMask::PURE,
            "io" => EffectMask::IO,
            "kv" => EffectMask::KV,
            "secret" => EffectMask::SECRET,
            "clock" => EffectMask::CLOCK,
            "http" => EffectMask::HTTP,
            "fs" => EffectMask::FS,
            "net" => EffectMask::NET,
            "crypto" => EffectMask::CRYPTO,
            "hw" => EffectMask::HW,
            "raw" => EffectMask::RAW,
            "sched" => EffectMask::SCHED,
            "proc" => EffectMask::PROC,
            "env" => EffectMask::ENV,
            "ui" => EffectMask::UI,
            "clipboard" => EffectMask::CLIPBOARD,
            "trust" => EffectMask::TRUST,
            other => return Err(format!("unknown effect '{other}'")),
        };
        mask = mask.union(bit);
    }
    Ok(mask)
}

fn cap_effect(name: &str) -> Option<EffectMask> {
    let res = ResourceId::from_name(name)?;
    Some(match res {
        ResourceId::Stdout
        | ResourceId::Stdin
        | ResourceId::Stderr
        | ResourceId::Log
        | ResourceId::Args
        | ResourceId::Exit => EffectMask::IO,
        ResourceId::Kv => EffectMask::KV,
        ResourceId::Secret => EffectMask::SECRET,
        ResourceId::Clock | ResourceId::Mono => EffectMask::CLOCK,
        ResourceId::Http => EffectMask::HTTP,
        ResourceId::FsRoot | ResourceId::File => EffectMask::FS,
        ResourceId::Dns
        | ResourceId::Net
        | ResourceId::NetScoped
        | ResourceId::Conn
        | ResourceId::Listener
        | ResourceId::Tls => EffectMask::NET,
        ResourceId::PublicRng
        | ResourceId::KeyRng
        | ResourceId::NonceCounter
        | ResourceId::KeyStore
        | ResourceId::Key(_) => EffectMask::CRYPTO,
        ResourceId::Sched | ResourceId::Tx | ResourceId::Rx => EffectMask::SCHED,
        ResourceId::Env => EffectMask::ENV,
        ResourceId::Proc | ResourceId::Child => EffectMask::PROC,
        ResourceId::Window => EffectMask::UI,
        ResourceId::Clipboard => EffectMask::CLIPBOARD,
        ResourceId::Trust => EffectMask::TRUST,
        ResourceId::Ota => EffectMask::HW,
        ResourceId::Pin(_)
        | ResourceId::Pwm(_)
        | ResourceId::I2c(_)
        | ResourceId::Spi(_)
        | ResourceId::Audio(_)
        | ResourceId::Led(_)
        | ResourceId::Touch(_)
        | ResourceId::Display(_)
        | ResourceId::Dir(_) => EffectMask::HW,
        _ => EffectMask::PURE,
    })
}

fn check_entry_caps(id: &str, cbom: &CloudCbom, allowed: EffectMask) -> Result<(), String> {
    for cap in &cbom.required_capabilities {
        let Some(effect) = cap_effect(cap) else {
            return Err(format!("tenant '{id}': unknown entry capability '{cap}'"));
        };
        if !effect.is_pure() && !allowed.contains(effect) {
            return Err(format!(
                "tenant '{id}': entry capability '{cap}' requires effect '{}' which is not allowed",
                format_effect_names(effect).join(", ")
            ));
        }
    }
    Ok(())
}

fn precompile_closure(
    resolver: &MemoryResolver,
    cache: &ImageCache,
) -> Result<(usize, usize, HashSet<SubgraphHash>), String> {
    let mut newly = 0usize;
    let mut hits = 0usize;
    let mut hashes = HashSet::new();
    for (hash, prog) in &resolver.programs {
        hashes.insert(*hash);
        if prog.hash != hash.0 {
            return Err(format!(
                "callee hash mismatch: expected #{}, got #{}",
                hash.to_hex(),
                prog.hash_hex()
            ));
        }
        if cache.get(*hash).is_some() {
            hits += 1;
        } else {
            cache.insert(*hash, compile_to_bytecode(prog));
            newly += 1;
        }
    }
    Ok((newly, hits, hashes))
}

fn parse_manifest(raw: &[u8]) -> Result<Vec<TenantConfig>, String> {
    if let Ok(file) = serde_json::from_slice::<ManifestFile>(raw) {
        if !file.tenants.is_empty() || raw.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{')
        {
            return Ok(file.tenants);
        }
    }
    serde_json::from_slice::<Vec<TenantConfig>>(raw).map_err(|e| format!("manifest JSON: {e}"))
}

/// Serves `host` until [`MultiTenantHost::request_stop`].
pub fn serve_multi_tenant(
    host: Arc<MultiTenantHost>,
    config: HostServeConfig,
) -> Result<(), String> {
    let listener = TcpListener::bind(&config.listen)
        .map_err(|e| format!("failed to bind {}: {e}", config.listen))?;
    serve_multi_tenant_on(host, listener, config)
}

pub fn serve_multi_tenant_on(
    host: Arc<MultiTenantHost>,
    listener: TcpListener,
    config: HostServeConfig,
) -> Result<(), String> {
    if config.admin_listen.is_some() && config.admin_token.as_deref().unwrap_or("").is_empty() {
        return Err("--admin-listen requires --admin-token".to_string());
    }
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("listener nonblocking: {e}"))?;
    let local = listener
        .local_addr()
        .map_err(|e| format!("local_addr failed: {e}"))?;
    *host.pub_listen.lock().unwrap_or_else(|e| e.into_inner()) = Some(local.to_string());
    println!("LISTENING http://{local}");
    let _ = std::io::stdout().flush();

    let queue = Arc::new(JobQueue::new(config.max_queue.max(1)));
    let workers = config.workers.max(1);
    let mut handles = Vec::new();
    for _ in 0..workers {
        let host = Arc::clone(&host);
        let queue = Arc::clone(&queue);
        handles.push(thread::spawn(move || worker_loop(host, queue)));
    }

    let admin = if let (Some(addr), Some(token)) =
        (config.admin_listen.clone(), config.admin_token.clone())
    {
        let host = Arc::clone(&host);
        Some(thread::spawn(move || {
            if let Err(e) = serve_admin(host, &addr, token) {
                eprintln!("admin server: {e}");
            }
        }))
    } else {
        None
    };

    while !host.stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(SOCKET_TIMEOUT));
                let _ = stream.set_write_timeout(Some(SOCKET_TIMEOUT));
                if !queue.try_push(stream) {
                    // try_push returns the stream only on success; on failure the stream was
                    // already answered and dropped inside try_push. See JobQueue.
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => {
                queue.close();
                return Err(format!("accept failed: {e}"));
            }
        }
    }
    queue.close();
    for handle in handles {
        let _ = handle.join();
    }
    if let Some(admin) = admin {
        let _ = admin.join();
    }
    Ok(())
}

struct JobQueue {
    inner: Mutex<VecDequeStream>,
    cv: Condvar,
    cap: usize,
    closed: AtomicBool,
}

struct VecDequeStream {
    items: std::collections::VecDeque<TcpStream>,
}

impl JobQueue {
    fn new(cap: usize) -> Self {
        Self {
            inner: Mutex::new(VecDequeStream {
                items: std::collections::VecDeque::new(),
            }),
            cv: Condvar::new(),
            cap,
            closed: AtomicBool::new(false),
        }
    }

    fn try_push(&self, mut stream: TcpStream) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.items.len() >= self.cap {
            drop(guard);
            let body = "{\"error\":\"service unavailable\"}";
            let resp = format!(
                "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
            return false;
        }
        guard.items.push_back(stream);
        self.cv.notify_one();
        true
    }

    fn pop(&self) -> Option<TcpStream> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(stream) = guard.items.pop_front() {
                return Some(stream);
            }
            if self.closed.load(Ordering::SeqCst) {
                return None;
            }
            let (next, _) = self
                .cv
                .wait_timeout(guard, Duration::from_millis(50))
                .unwrap_or_else(|e| e.into_inner());
            guard = next;
        }
    }

    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.cv.notify_all();
    }
}

fn worker_loop(host: Arc<MultiTenantHost>, queue: Arc<JobQueue>) {
    while let Some(mut stream) = queue.pop() {
        let _ = handle_public(&host, &mut stream);
    }
}

fn handle_public(host: &MultiTenantHost, stream: &mut TcpStream) -> Result<(), String> {
    let parsed = match read_http(stream, DEFAULT_TENANT_MAX_REQUEST_BYTES.saturating_mul(4)) {
        Ok(Some(p)) => p,
        Ok(None) => return Ok(()),
        Err(e) => {
            write_json(stream, 400, &serde_json::json!({"error": e}).to_string());
            return Ok(());
        }
    };
    let Some((tenant, subpath)) = host.lookup(&parsed.req.path, &parsed.host) else {
        write_json(stream, 404, "{\"error\":\"tenant not found\"}");
        return Ok(());
    };
    let total = parsed.req.body.len() + parsed.req.path.len();
    if total > tenant.config.max_request_bytes || parsed.raw_len > tenant.config.max_request_bytes {
        write_json(stream, 413, "{\"error\":\"request too large\"}");
        return Ok(());
    }
    let (status, body) = host.handle_tenant(&tenant, parsed.req, subpath);
    write_response(stream, status, &body);
    Ok(())
}

struct ParsedHttp {
    req: HttpRequest,
    host: String,
    authorization: String,
    raw_len: usize,
    raw_body: Vec<u8>,
}

fn read_http(stream: &mut TcpStream, max_bytes: usize) -> Result<Option<ParsedHttp>, String> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    let n = reader
        .read_line(&mut request_line)
        .map_err(|e| format!("failed reading HTTP request line: {e}"))?;
    if n == 0 {
        return Ok(None);
    }
    if request_line.len() > 8 * 1024 {
        return Err("request line too long".to_string());
    }
    let line = request_line.trim_end_matches(['\r', '\n']);
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let target = parts.next().unwrap_or("/");
    let (raw_path, raw_query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.to_string(), String::new()),
    };
    let query = parse_query_string(&raw_query);
    let mut api_key = String::new();
    let mut content_length = 0usize;
    let mut host = String::new();
    let mut authorization = String::new();
    let mut header_bytes = request_line.len();
    loop {
        let mut hdr = String::new();
        let hn = reader
            .read_line(&mut hdr)
            .map_err(|e| format!("failed reading HTTP header: {e}"))?;
        if hn == 0 {
            break;
        }
        header_bytes += hdr.len();
        if header_bytes > 16 * 1024 {
            return Err("headers too large".to_string());
        }
        let trimmed = hdr.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "x-api-key" => api_key = v.trim().to_string(),
                "content-length" => {
                    content_length = v
                        .trim()
                        .parse::<usize>()
                        .map_err(|_| "invalid content-length".to_string())?;
                }
                "host" => host = v.trim().to_string(),
                "authorization" => authorization = v.trim().to_string(),
                _ => {}
            }
        }
    }
    if content_length > max_bytes {
        return Err("request body too large".to_string());
    }
    let mut raw_body = vec![0u8; content_length];
    if content_length > 0 {
        reader
            .read_exact(&mut raw_body)
            .map_err(|e| format!("failed reading HTTP body: {e}"))?;
    }
    let body = String::from_utf8_lossy(&raw_body).into_owned();
    Ok(Some(ParsedHttp {
        req: HttpRequest {
            method,
            path: raw_path,
            query,
            api_key,
            body,
            raw_query,
        },
        host,
        authorization,
        raw_len: header_bytes + content_length,
        raw_body,
    }))
}

fn write_json(stream: &mut TcpStream, status: i64, body: &str) {
    write_response(stream, status, body);
}

fn write_response(stream: &mut TcpStream, status: i64, body: &str) {
    let reason = match status {
        413 => "Payload Too Large",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        other => status_reason(other),
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn serve_admin(host: Arc<MultiTenantHost>, addr: &str, token: String) -> Result<(), String> {
    let listener =
        TcpListener::bind(addr).map_err(|e| format!("failed to bind admin {addr}: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("admin nonblocking: {e}"))?;
    let local = listener
        .local_addr()
        .map_err(|e| format!("admin local_addr: {e}"))?;
    *host.pub_admin.lock().unwrap_or_else(|e| e.into_inner()) = Some(local.to_string());
    println!("ADMIN http://{local}");
    let _ = std::io::stdout().flush();
    while !host.stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(SOCKET_TIMEOUT));
                let _ = stream.set_write_timeout(Some(SOCKET_TIMEOUT));
                let _ = handle_admin(&host, &mut stream, &token);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(format!("admin accept failed: {e}")),
        }
    }
    Ok(())
}

fn handle_admin(host: &MultiTenantHost, stream: &mut TcpStream, token: &str) -> Result<(), String> {
    let parsed = match read_http(stream, ADMIN_MAX_BODY) {
        Ok(Some(p)) => p,
        Ok(None) => return Ok(()),
        Err(e) => {
            write_json(stream, 400, &serde_json::json!({"error": e}).to_string());
            return Ok(());
        }
    };
    if !bearer_ok(&parsed.authorization, token) {
        write_json(stream, 401, "{\"error\":\"unauthorized\"}");
        return Ok(());
    }
    let path = parsed.req.path.as_str();
    match (parsed.req.method.as_str(), path) {
        ("GET", "/_admin/status") => {
            write_response(stream, 200, &host.status_json());
        }
        ("POST", p) if p.starts_with("/_admin/tenants/") => {
            let id = p.trim_start_matches("/_admin/tenants/");
            match admin_load(host, id, &parsed) {
                Ok(report) => {
                    let body = serde_json::json!({
                        "id": report.id,
                        "newly_compiled": report.newly_compiled,
                        "cache_hits": report.cache_hits,
                        "root_hash": report.root_hash.to_hex(),
                    })
                    .to_string();
                    write_response(stream, 200, &body);
                }
                Err(e) => write_json(stream, 400, &serde_json::json!({"error": e}).to_string()),
            }
        }
        ("DELETE", p) if p.starts_with("/_admin/tenants/") => {
            let id = p.trim_start_matches("/_admin/tenants/");
            match host.unload_tenant(id) {
                Ok(()) => write_response(stream, 200, "{\"ok\":true}"),
                Err(e) => write_json(stream, 404, &serde_json::json!({"error": e}).to_string()),
            }
        }
        _ => write_json(stream, 404, "{\"error\":\"not found\"}"),
    }
    Ok(())
}

fn admin_load(
    host: &MultiTenantHost,
    id: &str,
    parsed: &ParsedHttp,
) -> Result<TenantLoadReport, String> {
    validate_tenant_id(id)?;
    let mut config = if parsed.raw_body.first() == Some(&b'{') {
        let mut cfg: TenantConfig =
            serde_json::from_slice(&parsed.raw_body).map_err(|e| format!("tenant JSON: {e}"))?;
        if cfg.id.is_empty() {
            cfg.id = id.to_string();
        }
        if cfg.id != id {
            return Err("tenant id in body does not match path".to_string());
        }
        cfg
    } else if is_bundle_bytes(&parsed.raw_body) {
        let mut cfg = TenantConfig::new(id);
        cfg.bundle_bytes = Some(parsed.raw_body.clone());
        cfg
    } else {
        return Err("admin body must be raw .bnr bytes or JSON config".to_string());
    };
    if config.bundle_bytes.is_none()
        && config.bundle_path.is_none()
        && is_bundle_bytes(&parsed.raw_body)
    {
        config.bundle_bytes = Some(parsed.raw_body.clone());
    }
    host.load_tenant(config)
}

fn bearer_ok(header: &str, token: &str) -> bool {
    let Some(got) = header
        .strip_prefix("Bearer ")
        .or_else(|| header.strip_prefix("bearer "))
    else {
        return false;
    };
    constant_time_eq(got.as_bytes(), token.as_bytes())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
