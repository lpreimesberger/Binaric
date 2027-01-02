use crate::bui::{self, Cmd};
use crate::hash::CommittedProgram;
use crate::ir::{
    fs_lock_mode_ok, BedrockId, Carry, ChanCarryOp, ChanTypedOp, KeyAlg, Lit, NodeId, NodeKind,
    PeriphOp, PrimOp, RegionId, ResourceId, SrcPort, SubgraphHash, TotalClose, Type, CONN_SHUT_RD,
    CONN_SHUT_RDWR, CONN_SHUT_WR, FS_LOCK_NONBLOCK, FS_LOCK_SHARED, FS_LOCK_UNLOCK, FS_O_APPEND,
    FS_O_CREATE, FS_O_EXCL, FS_O_READ, FS_O_TRUNC, FS_O_WRITE,
};
use crate::ui::{
    clamp_timeout_ms, font_free_request, font_load_request, font_metrics_request,
    font_size_fx_request, measure_fx_request, measure_request, recording_measure,
    recording_measure_fx, text_advances_request, FontLineMetrics, FontMetrics, UiEvent,
};
use binaric_crypto_rt::{
    ed25519_verify, mldsa87_verify, sha256_digest, sha384_digest, sha512_digest, KeyVault,
    RUNTIME_CRYPTO_CTX,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::Arc;

/// Immutable byte string behind an `Arc`, so cloning it is O(1).
#[derive(Clone, PartialEq, Eq, Default)]
pub struct SharedBytes(Arc<[u8]>);

impl SharedBytes {
    /// Owned copy.
    pub fn into_vec(self) -> Vec<u8> {
        self.0.to_vec()
    }
}

impl std::ops::Deref for SharedBytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for SharedBytes {
    fn from(v: Vec<u8>) -> Self {
        SharedBytes(v.into())
    }
}

impl From<&[u8]> for SharedBytes {
    fn from(v: &[u8]) -> Self {
        SharedBytes(v.into())
    }
}

impl std::fmt::Debug for SharedBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(&*self.0, f)
    }
}

/// Immutable string behind an `Arc`, so cloning it is O(1).
#[derive(Clone, PartialEq, Eq, Default)]
pub struct SharedStr(Arc<str>);

impl SharedStr {
    /// Owned copy.
    pub fn into_string(self) -> String {
        self.0.to_string()
    }
}

impl std::ops::Deref for SharedStr {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl From<String> for SharedStr {
    fn from(s: String) -> Self {
        SharedStr(s.into())
    }
}

impl From<&str> for SharedStr {
    fn from(s: &str) -> Self {
        SharedStr(s.into())
    }
}

impl std::fmt::Debug for SharedStr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(&*self.0, f)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    I64(i64),
    Bool(bool),
    Str(SharedStr),
    Bytes(SharedBytes),
    /// A linear mutable byte buffer (v0.8a). Never crosses the program boundary.
    Buf(Vec<u8>),
    Cap {
        resource: ResourceId,
        token_id: u64,
    },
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
            Value::Buf(_) => Type::Buf,
            Value::Cap { resource, .. } => Type::Cap(resource.clone()),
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
            HostArg::Cap(r) => Type::Cap(r.clone()),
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
    #[error("memory limit exceeded: limit {limit} bytes")]
    MemoryLimitExceeded { limit: u64 },
}

/// Per-run execution ceilings. `max_mem_bytes: None` leaves allocation unbounded
/// (the historical behavior of `exec`, `exec_with_resolver`, and `vm_exec`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecLimits {
    pub fuel: u64,
    pub max_mem_bytes: Option<u64>,
}

impl ExecLimits {
    pub fn fuel_only(fuel: u64) -> Self {
        Self {
            fuel,
            max_mem_bytes: None,
        }
    }
}

/// Cumulative payload bytes charged to one isolate. `par` branches and `spawn`
/// tasks share the same budget, matching how they share fuel.
#[derive(Debug)]
pub struct MemBudget {
    used: AtomicU64,
    limit: u64,
}

impl MemBudget {
    pub fn new(limit: u64) -> Arc<Self> {
        Arc::new(Self {
            used: AtomicU64::new(0),
            limit,
        })
    }

    pub fn limit(&self) -> u64 {
        self.limit
    }

    pub fn used(&self) -> u64 {
        self.used.load(AtomicOrdering::Relaxed)
    }

    /// Charges `needed` bytes. On overflow or over-limit the counter is left
    /// unchanged and the allocation must not proceed.
    pub fn charge(&self, needed: u64) -> Result<(), InterpError> {
        let mut cur = self.used.load(AtomicOrdering::Relaxed);
        loop {
            let next = cur
                .checked_add(needed)
                .ok_or(InterpError::MemoryLimitExceeded { limit: self.limit })?;
            if next > self.limit {
                return Err(InterpError::MemoryLimitExceeded { limit: self.limit });
            }
            match self.used.compare_exchange_weak(
                cur,
                next,
                AtomicOrdering::Relaxed,
                AtomicOrdering::Relaxed,
            ) {
                Ok(_) => return Ok(()),
                Err(actual) => cur = actual,
            }
        }
    }
}

thread_local! {
    static MEM_BUDGET: std::cell::RefCell<Option<Arc<MemBudget>>> =
        const { std::cell::RefCell::new(None) };
}

/// Installs `budget` on this thread for the duration of the guard. Nested
/// frames restore the previous budget, and `par` / `spawn` threads install the
/// shared isolate budget from [`RunCx`].
pub(crate) struct BudgetGuard {
    prev: Option<Arc<MemBudget>>,
}

impl BudgetGuard {
    pub(crate) fn enter(budget: Option<Arc<MemBudget>>) -> Self {
        let prev = MEM_BUDGET.with(|slot| slot.replace(budget));
        Self { prev }
    }
}

impl Drop for BudgetGuard {
    fn drop(&mut self) {
        MEM_BUDGET.with(|slot| {
            slot.replace(self.prev.take());
        });
    }
}

/// Charges `needed` payload bytes against the isolate budget, if one is active.
/// Call this *before* the allocation it accounts for.
pub(crate) fn charge_alloc(needed: u64) -> Result<(), InterpError> {
    MEM_BUDGET.with(|slot| match slot.borrow().as_ref() {
        None => Ok(()),
        Some(budget) => budget.charge(needed),
    })
}

pub(crate) fn charged_bytes(data: Vec<u8>) -> Result<SharedBytes, InterpError> {
    charge_alloc(data.len() as u64)?;
    Ok(data.into())
}

pub(crate) fn charged_str(data: String) -> Result<SharedStr, InterpError> {
    charge_alloc(data.len() as u64)?;
    Ok(data.into())
}

/// `Sync` so `par` branches on scoped threads can share one resolver (v0.9a).
pub trait SubgraphResolver: Sync {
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceRecord {
    pub subgraph: SubgraphHash,
    pub region: u32,
    pub node: u32,
    pub level: i64,
    pub msg: Vec<u8>,
}

/// The addresses a [`NetPolicy`] covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetTarget {
    /// `host:<name_or_ip>`: exactly this text.
    Host(String),
    /// `cidr:<ip>/<prefix>`.
    Cidr(IpAddr, u8),
    /// `lan`: loopback, private and link-local addresses.
    Lan,
}

/// The ranges behind `lan`. None is routable on the public internet.
const LAN_NETS: [(IpAddr, u8); 8] = [
    (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8),
    (IpAddr::V4(Ipv4Addr::new(172, 16, 0, 0)), 12),
    (IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)), 16),
    (IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)), 8),
    (IpAddr::V4(Ipv4Addr::new(169, 254, 0, 0)), 16),
    (IpAddr::V6(Ipv6Addr::LOCALHOST), 128),
    (IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)), 7),
    (IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)), 10),
];

/// `ip` is in `net/prefix`. An IPv4-mapped IPv6 address counts as the IPv4 address it reaches, so
/// no IPv6 range covers it.
fn in_cidr(ip: IpAddr, net: IpAddr, prefix: u8) -> bool {
    match (ip.to_canonical(), net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            (u32::from(a) ^ u32::from(n)) & mask == 0
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            (u128::from(a) ^ u128::from(n)) & mask == 0
        }
        _ => false,
    }
}

fn parse_cidr(s: &str) -> Option<NetTarget> {
    let (ip, prefix) = s.split_once('/')?;
    let ip: IpAddr = ip.parse().ok()?;
    if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let prefix: u8 = prefix.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    (prefix <= max).then_some(NetTarget::Cidr(ip, prefix))
}

/// What a `net_scoped` cap, or a host's `--allow-net`, may connect to: one target
/// (`host:..`, `cidr:..` or `lan`) and an optional `port:N` or `ports:LO-HI`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetPolicy {
    pub target: NetTarget,
    pub port_lo: u16,
    pub port_hi: u16,
}

impl NetPolicy {
    pub fn parse(raw: &[u8]) -> Result<Self, i64> {
        if raw.contains(&0) {
            return Err(22);
        }
        let s = std::str::from_utf8(raw).map_err(|_| 22i64)?;
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err(22);
        }
        let mut target: Option<NetTarget> = None;
        let mut port_range: Option<(u16, u16)> = None;
        for clause in trimmed.split(';') {
            let clause = clause.trim();
            if clause.is_empty() {
                return Err(22);
            }
            if let Some(h) = clause.strip_prefix("host:") {
                let h = h.trim();
                if h.is_empty() || target.is_some() {
                    return Err(22);
                }
                target = Some(NetTarget::Host(h.to_string()));
            } else if let Some(c) = clause.strip_prefix("cidr:") {
                if target.is_some() {
                    return Err(22);
                }
                target = Some(parse_cidr(c.trim()).ok_or(22i64)?);
            } else if clause == "lan" {
                if target.is_some() {
                    return Err(22);
                }
                target = Some(NetTarget::Lan);
            } else if let Some(p_str) = clause.strip_prefix("port:") {
                if port_range.is_some() {
                    return Err(22);
                }
                let p = p_str.trim().parse::<u16>().map_err(|_| 22i64)?;
                if p == 0 {
                    return Err(22);
                }
                port_range = Some((p, p));
            } else if let Some(r_str) = clause.strip_prefix("ports:") {
                if port_range.is_some() {
                    return Err(22);
                }
                let (lo_s, hi_s) = r_str.trim().split_once('-').ok_or(22i64)?;
                let lo = lo_s.trim().parse::<u16>().map_err(|_| 22i64)?;
                let hi = hi_s.trim().parse::<u16>().map_err(|_| 22i64)?;
                if lo == 0 || lo > hi {
                    return Err(22);
                }
                port_range = Some((lo, hi));
            } else {
                return Err(22);
            }
        }
        let target = target.ok_or(22i64)?;
        let (port_lo, port_hi) = port_range.unwrap_or((1, u16::MAX));
        Ok(Self {
            target,
            port_lo,
            port_hi,
        })
    }

    /// An address range admits only an IP literal: a name could resolve to anything by the time
    /// it is used.
    /// Host text only (no port). `host:` matches the name exactly; `cidr:` and `lan`
    /// admit an IP literal and refuse a name, so a lookup cannot rebound.
    pub fn allows_host(&self, host: &str) -> bool {
        match &self.target {
            NetTarget::Host(h) => h == host,
            _ => host.parse().is_ok_and(|ip| self.allows_ip(ip)),
        }
    }

    pub fn allows(&self, host: &str, port: i64) -> bool {
        let host_ok = match &self.target {
            NetTarget::Host(h) => h == host,
            _ => host.parse().is_ok_and(|ip| self.allows_ip(ip)),
        };
        if !host_ok {
            return false;
        }
        if !(1..=i64::from(u16::MAX)).contains(&port) {
            return false;
        }
        let p = port as u16;
        p >= self.port_lo && p <= self.port_hi
    }

    /// The address about to be connected to is in the policy's range. A `host:` policy names no
    /// addresses, so it admits whatever its host resolved to.
    pub fn allows_ip(&self, ip: IpAddr) -> bool {
        match &self.target {
            NetTarget::Host(_) => true,
            NetTarget::Cidr(net, prefix) => in_cidr(ip, *net, *prefix),
            NetTarget::Lan => LAN_NETS
                .iter()
                .any(|(net, prefix)| in_cidr(ip, *net, *prefix)),
        }
    }
}

/// The status `exit_set` stores for `code`: `EINVAL` (22) outside
/// `0..=`[`MAX_EXIT_CODE`](crate::ir::MAX_EXIT_CODE).
pub fn check_exit_code(code: i64) -> Result<u8, i64> {
    u8::try_from(code)
        .ok()
        .filter(|c| i64::from(*c) <= crate::ir::MAX_EXIT_CODE)
        .ok_or(22)
}

/// The argument checks of `net_connect_timeout` and `net_scoped_connect_timeout`, made before
/// anything else. Returns the host text.
pub fn check_timed_connect(host: &[u8], port: i64, timeout_ms: i64) -> Result<&str, i64> {
    if host.is_empty()
        || host.contains(&0)
        || !(1..=i64::from(u16::MAX)).contains(&port)
        || !(1..=crate::ir::MAX_CONNECT_TIMEOUT_MS).contains(&timeout_ms)
    {
        return Err(22);
    }
    std::str::from_utf8(host).map_err(|_| 22)
}

/// Argument checks of `net_ping` / `net_scoped_ping`, before DNS, policy, or a socket.
pub fn check_ping_args(host: &[u8], timeout_ms: i64) -> Result<&str, i64> {
    if host.is_empty()
        || host.contains(&0)
        || !(1..=crate::ir::MAX_CONNECT_TIMEOUT_MS).contains(&timeout_ms)
    {
        return Err(22);
    }
    std::str::from_utf8(host).map_err(|_| 22)
}

pub fn encode_framed_entries(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut sorted = entries.to_vec();
    sorted.sort();
    let total_bytes: usize = sorted.iter().map(|e| 4 + e.len()).sum();
    let mut out = Vec::with_capacity(total_bytes);
    for entry in sorted {
        out.extend_from_slice(&(entry.len() as u32).to_le_bytes());
        out.extend_from_slice(&entry);
    }
    out
}

#[derive(Debug, Default, Clone)]
pub struct TokenTracker {
    pub next_token_id: u64,
    pub live: BTreeSet<(ResourceId, u64)>,
    /// Inside a `par` branch (v0.9a): the counter shared by every branch of the outermost
    /// running `par`, so ids minted on different threads never collide. `next_token_id` is
    /// unused while this is set.
    pub shared_next: Option<Arc<AtomicU64>>,
}

impl TokenTracker {
    pub fn new() -> Self {
        Self {
            next_token_id: 1,
            live: BTreeSet::new(),
            shared_next: None,
        }
    }

    pub fn alloc_id(&mut self) -> u64 {
        if let Some(next) = &self.shared_next {
            return next.fetch_add(1, AtomicOrdering::Relaxed);
        }
        let id = self.next_token_id;
        self.next_token_id += 1;
        id
    }

    pub fn mint_live(&mut self, resource: ResourceId, token_id: u64) {
        self.live.insert((resource, token_id));
    }

    pub fn is_live(&self, resource: ResourceId, token_id: u64) -> bool {
        self.live.contains(&(resource, token_id))
    }

    pub fn require_live(&self, resource: ResourceId, token_id: u64) -> Result<(), InterpError> {
        if self.is_live(resource.clone(), token_id) {
            Ok(())
        } else {
            Err(InterpError::TokenMismatch(format!(
                "capability ({resource:?}, {token_id}) is not live"
            )))
        }
    }

    pub fn destroy_live(&mut self, resource: ResourceId, token_id: u64) -> Result<(), InterpError> {
        if self.live.remove(&(resource.clone(), token_id)) {
            Ok(())
        } else {
            Err(InterpError::TokenMismatch(format!(
                "cannot destroy non-live capability ({resource:?}, {token_id})"
            )))
        }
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
    /// Drives GPIO `pin` (HW tier). The cap proves the program was granted this pin.
    fn gpio_set(&mut self, pin: u16, level: bool) {
        let _ = (pin, level);
    }
    /// Samples GPIO `pin` (HW tier).
    fn gpio_get(&mut self, pin: u16) -> bool {
        let _ = pin;
        false
    }
    /// Sets PWM channel `ch` to `freq_hz` at `duty_bp` basis points. `(ok, errno)`.
    fn pwm_set(&mut self, ch: u16, freq_hz: i64, duty_bp: i64) -> (bool, i64) {
        let _ = (ch, freq_hz, duty_bp);
        (false, ERRNO_ENOSYS)
    }
    /// Plays a sine tone on audio output `out` (`freq_hz == 0` is a rest) and returns once it
    /// is queued. `(ok, errno)`.
    fn tone_play(
        &mut self,
        out: u16,
        freq_hz: i64,
        duration_ms: i64,
        volume_bp: i64,
    ) -> (bool, i64) {
        let _ = (out, freq_hz, duration_ms, volume_bp);
        (false, ERRNO_ENOSYS)
    }
    /// Latches `rgb.len() / 3` pixels on addressable-LED strip `strip`. `(ok, errno)`.
    fn led_write(&mut self, strip: u16, rgb: &[u8]) -> (bool, i64) {
        let _ = (strip, rgb);
        (false, ERRNO_ENOSYS)
    }
    /// Reads up to `len` bytes of file `name` (a valid 8.3 name; the engines check) in
    /// directory `dir` from `offset`. `(ok, data, errno)`; short at end of file.
    fn file_read(&mut self, dir: u16, name: &str, offset: i64, len: i64) -> (bool, Vec<u8>, i64) {
        let _ = (dir, name, offset, len);
        (false, Vec::new(), ERRNO_ENOSYS)
    }
    /// Creates or replaces file `name` in directory `dir`. `(ok, errno)`.
    fn file_write(&mut self, dir: u16, name: &str, data: &[u8]) -> (bool, i64) {
        let _ = (dir, name, data);
        (false, ERRNO_ENOSYS)
    }
    /// Draws `text` on display `display` (style and length already checked by the engines),
    /// clipped; pixels per `binaric_embed::text_runs`. `(ok, errno)`.
    fn draw_text(
        &mut self,
        display: u16,
        x: i64,
        y: i64,
        text: &str,
        style: binaric_embed::TextStyle,
    ) -> (bool, i64) {
        let _ = (display, x, y, text, style);
        (false, ERRNO_ENOSYS)
    }
    /// Draws `text` on display `display` in a smoothed font at its real pixel size
    /// (`draw_text/2`; style and length already checked by the engines), clipped. `(ok, errno)`.
    fn draw_text_px(
        &mut self,
        display: u16,
        x: i64,
        y: i64,
        text: &str,
        style: binaric_embed::FontStyle,
    ) -> (bool, i64) {
        let _ = (display, x, y, text, style);
        (false, ERRNO_ENOSYS)
    }
    /// Fills a rectangle on display `display` with an RGB565 colour (clipped). `(ok, errno)`.
    fn fill_rect(
        &mut self,
        display: u16,
        x: i64,
        y: i64,
        w: i64,
        h: i64,
        rgb565: i64,
    ) -> (bool, i64) {
        let _ = (display, x, y, w, h, rgb565);
        (false, ERRNO_ENOSYS)
    }
    /// Samples touch panel `panel`. `(ok, count, x, y, errno)`.
    fn touch_read(&mut self, panel: u16) -> (bool, i64, i64, i64, i64) {
        let _ = panel;
        (false, 0, 0, 0, ERRNO_ENOSYS)
    }
    /// I2C write-then-read on `bus` to 7-bit `addr`. `(ok, read_bytes, errno)`.
    fn i2c_xfer(
        &mut self,
        bus: u16,
        addr: i64,
        write: &[u8],
        read_len: i64,
    ) -> (bool, Vec<u8>, i64) {
        let _ = (bus, addr, write, read_len);
        (false, Vec::new(), ERRNO_ENOSYS)
    }
    /// Full-duplex SPI transfer on device slot `dev`. `(ok, rx, errno)`, `rx.len() == tx.len()`.
    fn spi_xfer(&mut self, dev: u16, tx: &[u8]) -> (bool, Vec<u8>, i64) {
        let _ = (dev, tx);
        (false, Vec::new(), ERRNO_ENOSYS)
    }
    /// Offers an update to the device. The host checks it against the device policy
    /// (effects, caps, pins, then signatures) and stages it only if accepted. Returns
    /// `(accepted, code)`; codes are `crate::device::OTA_ERR_*`. Default-deny: no policy.
    fn ota_apply(&mut self, payload: &[u8]) -> (bool, i64) {
        let _ = payload;
        (false, crate::device::OTA_ERR_NO_POLICY)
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
    fn on_root_cap_minted(&mut self, _resource: ResourceId, _token_id: u64) {}
    fn trace_emit(&mut self, _rec: TraceRecord) {}
    fn cap_close(&mut self, _resource: ResourceId, _token_id: u64) -> (bool, i64) {
        (true, 0)
    }
    /// v0.15 total close (`*_close/2`, `key_destroy_*/2`): release the resource on every path,
    /// then report what went wrong as `(false, errno)`. The engine drops the cap whatever this
    /// returns, so a host must not keep the handle on failure. The default is [`cap_close`],
    /// for hosts whose `cap_close` already releases before it fails.
    ///
    /// [`cap_close`]: HostEnv::cap_close
    fn cap_close_total(&mut self, resource: ResourceId, token_id: u64) -> (bool, i64) {
        self.cap_close(resource, token_id)
    }
    fn fs_open(&mut self, _root_tok: u64, _path: &[u8], _flags: i64, _new_tok: u64) -> (bool, i64) {
        (false, 38)
    }
    fn fs_subdir(&mut self, _root_tok: u64, _path: &[u8], _new_tok: u64) -> (bool, i64) {
        (false, 38)
    }
    fn fs_read(&mut self, _file_tok: u64, _max_len: i64) -> (bool, Vec<u8>, i64) {
        (false, Vec::new(), 38)
    }
    fn fs_write(&mut self, _file_tok: u64, _data: &[u8]) -> (bool, i64) {
        (false, 38)
    }
    fn fs_sync(&mut self, _file_tok: u64) -> (bool, i64) {
        (false, 38)
    }
    fn fs_stat(&mut self, _root_tok: u64, _path: &[u8]) -> (bool, i64, i64, i64) {
        (false, 0, 0, 38)
    }
    /// v0.16 `fs_stat/2`: `(ok, size, kind, mtime_ms, err)`; `mtime_ms` is Unix epoch
    /// milliseconds (0 on error).
    fn fs_stat_v2(&mut self, _root_tok: u64, _path: &[u8]) -> (bool, i64, i64, i64, i64) {
        (false, 0, 0, 0, 38)
    }
    /// v0.16 `conn_peer_addr`: `(ok, ip_text, port, err)` for the remote end of a connection.
    fn conn_peer_addr(&mut self, _conn_tok: u64) -> (bool, Vec<u8>, i64, i64) {
        (false, Vec::new(), 0, 38)
    }
    /// v0.17 `conn_set_timeouts`: sets read/write timeouts (`0` clears) on a connection; `(ok, err)`.
    fn conn_set_timeouts(&mut self, _conn_tok: u64, _read_ms: i64, _write_ms: i64) -> (bool, i64) {
        (false, 38)
    }
    /// v0.26 `net_connect_timeout`: `net_connect` that fails with `ETIMEDOUT` after `timeout_ms`.
    fn net_connect_timeout(
        &mut self,
        _net_tok: u64,
        _host: &[u8],
        _port: i64,
        _timeout_ms: i64,
        _new_tok: u64,
    ) -> (bool, i64) {
        (false, 38)
    }
    /// v0.26 `net_scoped_connect_timeout`: the same within a `net_scoped` cap's policy.
    fn net_scoped_connect_timeout(
        &mut self,
        _scoped_tok: u64,
        _host: &[u8],
        _port: i64,
        _timeout_ms: i64,
        _new_tok: u64,
    ) -> (bool, i64) {
        (false, 38)
    }
    /// v0.34 `net_ping`: unprivileged echo-only ICMP. `(ok, rtt_us, err)`.
    fn net_ping(&mut self, _net_tok: u64, _host: &[u8], _timeout_ms: i64) -> (bool, i64, i64) {
        (false, 0, 38)
    }
    /// v0.34 `net_scoped_ping`: `net_ping` within a `net_scoped` cap's policy.
    fn net_scoped_ping(
        &mut self,
        _scoped_tok: u64,
        _host: &[u8],
        _timeout_ms: i64,
    ) -> (bool, i64, i64) {
        (false, 0, 38)
    }
    /// v0.26 `conn_set_deadline`: every operation on the connection, one already running
    /// included, fails with `ETIMEDOUT` once `ms` have passed from now (`0` clears); `(ok, err)`.
    fn conn_set_deadline(&mut self, _conn_tok: u64, _ms: i64) -> (bool, i64) {
        (false, 38)
    }
    /// v0.30 `conn_shutdown`: stops reading (0), writing (1) or both (2); `(ok, err)`. `EBUSY`
    /// (16) while a TLS session is live on the connection.
    fn conn_shutdown(&mut self, _conn_tok: u64, how: i64) -> (bool, i64) {
        if !(CONN_SHUT_RD..=CONN_SHUT_RDWR).contains(&how) {
            return (false, 22);
        }
        (false, 38)
    }
    /// v0.30 `fs_lock`: advisory whole-file lock held by this open file; `(ok, err)`.
    fn fs_lock(&mut self, _file_tok: u64, mode: i64) -> (bool, i64) {
        (false, if fs_lock_mode_ok(mode) { 38 } else { 22 })
    }
    /// v0.30 `fs_sync_dir`: flushes the directory's entries to disk; `(ok, err)`.
    fn fs_sync_dir(&mut self, _root_tok: u64, _path: &[u8]) -> (bool, i64) {
        (false, 38)
    }
    fn fs_list(&mut self, _root_tok: u64, _path: &[u8]) -> (bool, Vec<u8>, i64) {
        (false, Vec::new(), 38)
    }
    fn fs_remove(&mut self, _root_tok: u64, _path: &[u8]) -> (bool, i64) {
        (false, 38)
    }
    fn fs_rename(&mut self, _root_tok: u64, _from: &[u8], _to: &[u8]) -> (bool, i64) {
        (false, 38)
    }
    fn fs_mkdir(&mut self, _root_tok: u64, _path: &[u8]) -> (bool, i64) {
        (false, 38)
    }
    fn net_resolve(&mut self, _dns_tok: u64, _name: &[u8]) -> (bool, Vec<u8>, i64) {
        (false, Vec::new(), 38)
    }
    fn net_connect(
        &mut self,
        _net_tok: u64,
        _host: &[u8],
        _port: i64,
        _new_tok: u64,
    ) -> (bool, i64) {
        (false, 38)
    }
    fn net_listen(
        &mut self,
        _net_tok: u64,
        _host: &[u8],
        _port: i64,
        _new_tok: u64,
    ) -> (bool, i64, i64) {
        (false, 0, 38)
    }
    fn net_accept(&mut self, _listener_tok: u64, _new_tok: u64) -> (bool, i64) {
        (false, 38)
    }
    fn net_restrict(&mut self, _net_tok: u64, _policy: &[u8], _new_tok: u64) -> (bool, i64) {
        (false, 38)
    }
    fn net_scoped_connect(
        &mut self,
        _scoped_tok: u64,
        _host: &[u8],
        _port: i64,
        _new_tok: u64,
    ) -> (bool, i64) {
        (false, 38)
    }
    fn conn_read(&mut self, _conn_tok: u64, _max_len: i64) -> (bool, Vec<u8>, i64) {
        (false, Vec::new(), 38)
    }
    fn conn_write(&mut self, _conn_tok: u64, _data: &[u8]) -> (bool, i64) {
        (false, 38)
    }
    /// Sealed TLS client handshake over `conn_tok` (v0.8b). On success the host binds
    /// session `new_tok` to the connection and marks the `Conn` busy (`EBUSY` 16 for
    /// `conn_*`) until `cap_close(Tls, new_tok)`. On failure the `Conn` stays the
    /// program's to close. Trust roots are host policy. Default: no TLS (`ENOSYS`).
    fn tls_connect(&mut self, _conn_tok: u64, _server_name: &[u8], _new_tok: u64) -> (bool, i64) {
        (false, 38)
    }
    /// Sealed TLS server handshake with the host's configured identity (`ENOENT` 2 if none).
    fn tls_accept(&mut self, _conn_tok: u64, _new_tok: u64) -> (bool, i64) {
        (false, 38)
    }
    /// v0.20a sealed-key TLS server handshake over `conn_tok`: the identity is the PEM
    /// certificate chain `chain_pem` plus the ECDSA P-384 key behind `key_tok` (the private key
    /// never leaves the vault / TPM). Like `tls_accept`: on success session `new_tok` is bound
    /// to the connection and the `Conn` is busy until the session closes; the key is NOT
    /// retained by the session. Errors: `EINVAL` 22 (empty / invalid PEM, or the leaf's public
    /// key is not the key's), `EBADF` 9. Default: `ENOSYS`.
    fn tls_accept_with_key(
        &mut self,
        _conn_tok: u64,
        _key_tok: u64,
        _chain_pem: &[u8],
        _new_tok: u64,
    ) -> (bool, i64) {
        (false, 38)
    }
    /// Up to `max_len` plaintext bytes; `(false, [], errno)` on failure.
    fn tls_read(&mut self, _tls_tok: u64, _max_len: i64) -> (bool, Vec<u8>, i64) {
        (false, Vec::new(), 38)
    }
    /// Like `conn_write`: `(true, bytes_written)` or `(false, errno)`.
    fn tls_write(&mut self, _tls_tok: u64, _data: &[u8]) -> (bool, i64) {
        (false, 38)
    }
    fn udp_send(&mut self, _net_tok: u64, _host: &[u8], _port: i64, _data: &[u8]) -> (bool, i64) {
        (false, 38)
    }
    fn udp_recv(
        &mut self,
        _net_tok: u64,
        _bind_host: &[u8],
        _bind_port: i64,
        _max_len: i64,
        _timeout_ms: i64,
    ) -> (bool, Vec<u8>, Vec<u8>, i64, i64) {
        (false, Vec::new(), Vec::new(), 0, 38)
    }
    fn crypto_random_bytes(&mut self, _rng_tok: u64, _len: i64) -> (bool, Vec<u8>, i64) {
        (false, Vec::new(), 38)
    }
    fn crypto_sha256(&mut self, data: &[u8]) -> Vec<u8> {
        sha256_digest(data).to_vec()
    }
    fn crypto_keygen_mldsa87(&mut self, _rng_tok: u64, _new_tok: u64) -> (bool, Vec<u8>, i64) {
        (false, Vec::new(), 38)
    }
    fn crypto_sign_mldsa87(&mut self, _key_tok: u64, _msg: &[u8]) -> (bool, Vec<u8>, i64) {
        (false, Vec::new(), 38)
    }
    /// v0.30: ML-DSA-87 signature under a caller context. `ctx.len() > 255` is `EINVAL`.
    fn crypto_sign_mldsa87_ctx(
        &mut self,
        _key_tok: u64,
        _msg: &[u8],
        ctx: &[u8],
    ) -> (bool, Vec<u8>, i64) {
        (false, Vec::new(), if ctx.len() > 255 { 22 } else { 38 })
    }
    fn crypto_verify_mldsa87(&mut self, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        mldsa87_verify(pk, msg, sig, RUNTIME_CRYPTO_CTX)
    }
    /// v0.22: ML-DSA-87 verify with a caller context. `ctx.len() > 255` is `false`.
    fn crypto_verify_mldsa87_ctx(&mut self, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
        if ctx.len() > 255 {
            return false;
        }
        mldsa87_verify(pk, msg, sig, ctx)
    }
    fn crypto_keygen_ed25519(&mut self, _rng_tok: u64, _new_tok: u64) -> (bool, Vec<u8>, i64) {
        (false, Vec::new(), 38)
    }
    fn crypto_sign_ed25519(&mut self, _key_tok: u64, _msg: &[u8]) -> (bool, Vec<u8>, i64) {
        (false, Vec::new(), 38)
    }
    fn crypto_verify_ed25519(&mut self, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        ed25519_verify(pk, msg, sig)
    }
    fn crypto_keygen_aes256gcm(&mut self, _rng_tok: u64, _new_tok: u64) -> (bool, i64) {
        (false, 38)
    }
    fn crypto_aead_seal(
        &mut self,
        _key_tok: u64,
        _nonce_tok: u64,
        _aad: &[u8],
        _pt: &[u8],
    ) -> (bool, Vec<u8>, i64) {
        (false, Vec::new(), 38)
    }
    fn crypto_aead_open(
        &mut self,
        _key_tok: u64,
        _aad: &[u8],
        _sealed: &[u8],
    ) -> (bool, Vec<u8>, i64) {
        (false, Vec::new(), 38)
    }
    fn crypto_keygen_hmac_sha256(&mut self, _rng_tok: u64, _new_tok: u64) -> (bool, i64) {
        (false, 38)
    }
    fn crypto_hmac_sha256_sign(&mut self, _key_tok: u64, _msg: &[u8]) -> (bool, Vec<u8>, i64) {
        (false, Vec::new(), 38)
    }
    fn crypto_hmac_sha256_verify(&mut self, _key_tok: u64, _msg: &[u8], _tag: &[u8]) -> bool {
        false
    }
    // ---- v0.19a CNSA 2.0 primitives. Hashes are pure; every keyed op defaults to `ENOSYS`.
    fn crypto_sha384(&mut self, data: &[u8]) -> Vec<u8> {
        sha384_digest(data).to_vec()
    }
    fn crypto_sha512(&mut self, data: &[u8]) -> Vec<u8> {
        sha512_digest(data).to_vec()
    }
    fn crypto_keygen_hmac_sha384(&mut self, _rng_tok: u64, _new_tok: u64) -> (bool, i64) {
        (false, 38)
    }
    fn crypto_hmac_sha384_sign(&mut self, _key_tok: u64, _msg: &[u8]) -> (bool, Vec<u8>, i64) {
        (false, Vec::new(), 38)
    }
    fn crypto_hmac_sha384_verify(&mut self, _key_tok: u64, _msg: &[u8], _tag: &[u8]) -> bool {
        false
    }
    fn crypto_keygen_hmac_sha512(&mut self, _rng_tok: u64, _new_tok: u64) -> (bool, i64) {
        (false, 38)
    }
    fn crypto_hmac_sha512_sign(&mut self, _key_tok: u64, _msg: &[u8]) -> (bool, Vec<u8>, i64) {
        (false, Vec::new(), 38)
    }
    fn crypto_hmac_sha512_verify(&mut self, _key_tok: u64, _msg: &[u8], _tag: &[u8]) -> bool {
        false
    }
    /// ML-KEM-1024 keygen: `(ok, ek, err)`; the decapsulation key stays host-side.
    fn crypto_keygen_mlkem1024(&mut self, _rng_tok: u64, _new_tok: u64) -> (bool, Vec<u8>, i64) {
        (false, Vec::new(), 38)
    }
    /// ML-KEM-1024 encapsulation: `(ok, ct, err)`; the shared secret becomes the
    /// `Key<KdfSecret>` handle `new_tok`.
    fn crypto_mlkem1024_encap(
        &mut self,
        _rng_tok: u64,
        _new_tok: u64,
        _ek: &[u8],
    ) -> (bool, Vec<u8>, i64) {
        (false, Vec::new(), 38)
    }
    /// ML-KEM-1024 decapsulation: the shared secret becomes the `Key<KdfSecret>` handle
    /// `new_tok`. `(ok, err)`.
    fn crypto_mlkem1024_decap(&mut self, _key_tok: u64, _new_tok: u64, _ct: &[u8]) -> (bool, i64) {
        (false, 38)
    }
    /// Sealed HKDF derivation (`kind` is a [`hkdf_kind`] code) from the `KdfSecret` `src_tok`
    /// into the new handle `new_tok`. `(ok, err)`.
    fn crypto_hkdf_derive(
        &mut self,
        _kind: u8,
        _src_tok: u64,
        _new_tok: u64,
        _salt: &[u8],
        _info: &[u8],
    ) -> (bool, i64) {
        (false, 38)
    }
    // ---- v0.20a ECDSA P-384 (ES384): 97 B SEC1 public keys, 96 B raw `r || s` signatures.
    fn crypto_keygen_ecdsa_p384(&mut self, _rng_tok: u64, _new_tok: u64) -> (bool, Vec<u8>, i64) {
        (false, Vec::new(), 38)
    }
    fn crypto_sign_ecdsa_p384(&mut self, _key_tok: u64, _msg: &[u8]) -> (bool, Vec<u8>, i64) {
        (false, Vec::new(), 38)
    }
    /// Pure and total: malformed inputs are `false`.
    fn crypto_verify_ecdsa_p384(&mut self, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        binaric_crypto_rt::ecdsa_p384_verify(pk, msg, sig)
    }
    // ---- v0.21a window UI (`Cap<Window>`). Arguments are validated by the shared dispatch
    // (`eval_ui_bedrock`) before these are called. Defaults: there is no window (`ENOSYS`).

    /// `ui_size`: `(logical width, logical height, scale x 1000)`; zeros without a window.
    fn ui_size(&mut self) -> (i64, i64, i64) {
        (0, 0, 0)
    }
    fn ui_set_title(&mut self, _title: &str) -> (bool, i64) {
        (false, 38)
    }
    /// `ui_measure_text` for a request that passed [`crate::ui::measure_request`].
    fn ui_measure_text(
        &mut self,
        _font_id: u16,
        _size_px: u16,
        _max_w_px: Option<u32>,
        _text: &str,
    ) -> (i64, i64) {
        (0, 0)
    }
    /// `ui_present`: `frame` is the BUI1 bytes and `cmds` their decoding. Never called for a
    /// frame that does not decode.
    fn ui_present(&mut self, _frame: &[u8], _cmds: Vec<Cmd>) -> (bool, i64) {
        (false, 38)
    }
    /// `ui_poll_event`, `timeout_ms` already clamped. Without a window every poll is
    /// `CloseRequested`, so an event loop terminates.
    fn ui_poll_event(&mut self, _timeout_ms: i64) -> UiEvent {
        UiEvent::CloseRequested
    }
    /// v0.21b image ops. Defaults: no window (`ENOSYS`).
    fn ui_image_stat(&mut self, _data: &[u8]) -> crate::ui::ImageStat {
        crate::ui::stat_fail(38)
    }
    fn ui_image_load(&mut self, _data: &[u8], _max_w: i64, _max_h: i64) -> crate::ui::ImageLoad {
        (0, 0, 0, 38)
    }
    fn ui_image_create(&mut self, _w: i64, _h: i64, _rgba: i64) -> crate::ui::ImageCreate {
        (0, 38)
    }
    fn ui_image_encode_png(&mut self, _img_id: i64) -> crate::ui::ImageEncode {
        (false, Vec::new(), 38)
    }
    fn ui_image_free(&mut self, _img_id: i64) -> (bool, i64) {
        (false, 38)
    }
    fn ui_image_render(&mut self, _img_id: i64, _frame: &[u8], _cmds: Vec<Cmd>) -> (bool, i64) {
        (false, 38)
    }
    /// Whether retained image `img_id` is live. Used to reject a frame before it is drawn.
    fn ui_image_live(&mut self, _img_id: u32) -> bool {
        false
    }
    // ---- v0.24 fonts and fullscreen. Defaults: no window (`ENOSYS`).
    /// `ui_font_load` for a request that passed [`crate::ui::font_load_request`]:
    /// `(font_id, errno)`.
    fn ui_font_load(&mut self, _data: &[u8], _face_index: u32) -> (i64, i64) {
        (0, 38)
    }
    /// `ui_font_free` for an id that is not a built-in font.
    fn ui_font_free(&mut self, _font_id: i64) -> (bool, i64) {
        (false, 38)
    }
    /// `ui_font_metrics` with `size_px` in range. `Err` is an errno.
    fn ui_font_metrics(&mut self, _font_id: i64, _size_px: u16) -> Result<FontMetrics, i64> {
        Err(38)
    }
    /// `ui_measure_text_fx` for a request that passed [`crate::ui::measure_fx_request`].
    fn ui_measure_text_fx(
        &mut self,
        _font_id: u16,
        _size_64: u16,
        _max_w_px: Option<f32>,
        _text: &str,
    ) -> (i64, i64) {
        (0, 0)
    }
    /// `ui_text_advances` for a request that passed [`crate::ui::text_advances_request`].
    fn ui_text_advances(
        &mut self,
        _font_id: i64,
        _size_64: u16,
        _text: &str,
    ) -> Result<Vec<u8>, i64> {
        Err(38)
    }
    /// `ui_font_line_metrics` for a request that passed [`crate::ui::font_size_fx_request`].
    fn ui_font_line_metrics(
        &mut self,
        _font_id: i64,
        _size_64: u16,
    ) -> Result<FontLineMetrics, i64> {
        Err(38)
    }
    fn ui_set_fullscreen(&mut self, _enabled: bool) -> (bool, i64) {
        (false, 38)
    }
    // ---- v0.21c clipboard (`Cap<Clipboard>`). Size limits are enforced by
    // `eval_clipboard_bedrock`. Defaults: this host has no clipboard (`ENOSYS`).
    /// `clipboard_get`: `(ok, text, errno)`.
    fn clipboard_get(&mut self) -> (bool, String, i64) {
        (false, String::new(), 38)
    }
    /// `clipboard_set`: `(ok, errno)`.
    fn clipboard_set(&mut self, _text: &str) -> (bool, i64) {
        (false, 38)
    }
    // ---- v0.22 trust (`Cap<Trust>`). Defaults: this host has no trust ring.
    /// Number of loaded trust entries. `0` when the host has no ring.
    fn trust_count(&mut self) -> i64 {
        0
    }
    /// `(found, alg, pubkey, label, roles, errno)`. Default `ENOSYS`.
    fn trust_lookup(
        &mut self,
        _pubkey_sha256: &[u8; 32],
    ) -> (bool, i64, Vec<u8>, String, String, i64) {
        (false, 0, Vec::new(), String::new(), String::new(), 38)
    }
    /// `(found, alg, pubkey, pubkey_sha256, label, roles, errno)`. Default `ENOSYS`.
    fn trust_at(&mut self, _index: i64) -> (bool, i64, Vec<u8>, [u8; 32], String, String, i64) {
        (
            false,
            0,
            Vec::new(),
            [0u8; 32],
            String::new(),
            String::new(),
            38,
        )
    }
    /// v0.19b `key_open_<alg>`: opens the configured slot `slot` as algorithm `alg` into the
    /// new handle `new_tok`; `(ok, public key (asymmetric algs, else empty), errno)`. Errno per
    /// SEALED_KEYS_v0.19.md section 3.2. Default: `ENOSYS`.
    fn crypto_key_open(
        &mut self,
        _store_tok: u64,
        _new_tok: u64,
        _alg: KeyAlg,
        _slot: &str,
    ) -> (bool, Vec<u8>, i64) {
        (false, Vec::new(), 38)
    }
    /// v0.19b `key_release_<alg>/2`: flushes the session handle and zeroizes the RAM copy of
    /// `tok`; a persistent slot stays reopenable. `(true, 0)` for both origins. The engine drops
    /// the cap whatever this returns. Default: the total destroy of the key.
    fn crypto_key_release(&mut self, alg: KeyAlg, tok: u64) -> (bool, i64) {
        self.cap_close_total(ResourceId::Key(alg), tok)
    }
    /// `par` fork (v0.9a): a child host owning the host-side state behind exactly `caps`,
    /// moved out of `self`, for a branch that may run on another thread. `None` means this
    /// host cannot fork (now); the engine then runs the branches sequentially on `self`.
    /// A host that returns `Some` for some branches and `None` for a later one leaves the
    /// engine to `par_join` the children it already has before falling back.
    fn par_fork(&mut self, caps: &[(ResourceId, u64)]) -> Option<Box<dyn ParHost>> {
        let _ = caps;
        None
    }
    /// `par` join: merges a child from `par_fork` back (its surviving caps' state, caps it
    /// minted, buffered output). The engine joins children in branch order.
    fn par_join(&mut self, child: Box<dyn ParHost>) {
        let _ = child;
    }

    // ---- v0.9b channels and tasks -------------------------------------------------
    //
    // Token ids are allocated by the engine's `TokenTracker` (as for `tls_connect`): the
    // host binds its state to the ids it is handed and the engine marks them live only on
    // `Ok`. Errors are errnos: `ENOSYS` 38 (no scheduler), `EAGAIN` 11 (host limit),
    // `ENOBUFS` 105 (queue full), `EPIPE` 32 (other end closed / end of stream),
    // `EDEADLK` 35 (no runnable thread can ever send).

    /// `chan_new`: create a channel whose sending end is `tx_tok` and receiving end is
    /// `rx_tok`, under the scheduler cap `sched_tok`. `Err(EAGAIN)` past a host limit.
    /// Default: no scheduler (`ENOSYS`).
    fn chan_new(&mut self, _sched_tok: u64, _tx_tok: u64, _rx_tok: u64) -> Result<(), i64> {
        Err(38)
    }
    /// `tx_dup`: a second sending end `new_tok` for the channel behind `tx_tok`.
    /// Default: `ENOSYS`.
    fn tx_dup(&mut self, _tx_tok: u64, _new_tok: u64) -> Result<(), i64> {
        Err(38)
    }
    /// `chan_send`: enqueue `msg`; never blocks. `Err(ENOBUFS)` past the host's queue
    /// limit, `Err(EPIPE)` once the receiver is closed. Default: `ENOSYS`.
    fn chan_send(&mut self, _tx_tok: u64, _msg: &[u8]) -> Result<(), i64> {
        Err(38)
    }
    /// v0.34 `chan_send_wait`: `chan_send` that parks while the queue is full. `EPIPE`
    /// once every receiver is closed, `ENOBUFS` if the message can never fit, `EDEADLK`
    /// if nothing runnable remains. Default: `ENOSYS`.
    fn chan_send_wait(&mut self, _tx_tok: u64, _msg: &[u8]) -> Result<(), i64> {
        Err(38)
    }
    /// `chan_recv`: block until a message arrives. `Err(EPIPE)` once every `Tx` is closed
    /// and the queue is drained (end of stream); `Err(EDEADLK)` when no runnable thread
    /// remains that could send. Default: `ENOSYS`.
    fn chan_recv(&mut self, _rx_tok: u64) -> Result<Vec<u8>, i64> {
        Err(38)
    }
    /// v0.27 `chan_try_recv`: the oldest queued message, or at once `Err(EAGAIN)` while a
    /// sender (or a pending timer) is alive and `Err(EPIPE)` once none is. It never waits, so
    /// it is never `EDEADLK`. Default: `ENOSYS`.
    fn chan_try_recv(&mut self, _rx_tok: u64) -> Result<Vec<u8>, i64> {
        Err(38)
    }
    /// `tx_close`: destroy the sending end `tx_tok` (used instead of `cap_close` for
    /// `Cap<Tx>`). On `Err` the program gets the cap back. Default: `ENOSYS`.
    fn tx_close(&mut self, _tx_tok: u64) -> Result<(), i64> {
        Err(38)
    }
    /// `rx_close`: destroy the receiving end `rx_tok` (used instead of `cap_close` for
    /// `Cap<Rx>`); later sends fail with `EPIPE`. Default: `ENOSYS`.
    fn rx_close(&mut self, _rx_tok: u64) -> Result<(), i64> {
        Err(38)
    }
    /// `rx_dup` (v0.12): a second receiving end `new_tok` for the channel behind `rx_tok`,
    /// the receiver-side mirror of `tx_dup`. The queue survives until the last receiver is
    /// closed. Default: `ENOSYS`.
    fn rx_dup(&mut self, _rx_tok: u64, _new_tok: u64) -> Result<(), i64> {
        Err(38)
    }
    /// `spawn` admission: `Err(EAGAIN)` (or another errno) refuses the task, and the
    /// failure arm hands every argument back. Default: allowed.
    fn spawn_allowed(&mut self) -> Result<(), i64> {
        Ok(())
    }
    /// Thread lifecycle for deadlock detection: the calling thread is about to wait at a
    /// `par` join on `forked` concurrently running branches (it is not runnable until the
    /// last of them finishes). Default: no-op.
    fn sched_wait(&mut self, forked: usize) {
        let _ = forked;
    }
    /// Thread lifecycle: a `par` branch, a task, or the root's graph code has finished on
    /// this host. Default: no-op.
    fn sched_done(&mut self) {}
    /// A detached task failed. `seq` is its spawn number (0-based, in spawn order) and
    /// `message` the engine's error. The program's results are unaffected. Default: no-op.
    fn task_failed(&mut self, seq: u64, message: &str) {
        let _ = (seq, message);
    }
    /// v0.9b: a finished task returned these caps (nobody receives a task's results). The
    /// host drops whatever state is behind them: open sockets close, a reclaimed `Tx`
    /// counts as closed for its channel's end-of-stream. Default: no-op.
    fn reclaim(&mut self, caps: &[(ResourceId, u64)]) {
        let _ = caps;
    }

    // ---- v0.18 program arguments -----------------------------------------------------

    /// `args_count` (v0.18): number of program arguments supplied to this invocation
    /// (0-indexed, excluding binary path `argv[0]`). Default: `0`.
    fn args_count(&mut self, _args_tok: u64) -> i64 {
        0
    }

    /// `args_get` (v0.18): raw bytes of program argument `idx` (`0 <= idx < count`), or
    /// `None` when out of range. Default: `None`.
    fn args_get(&mut self, _args_tok: u64, _idx: i64) -> Option<Vec<u8>> {
        None
    }
    /// v0.27 `exit_set`: record the status the process ends with once the program returns
    /// ([`check_exit_code`] validates it; an invalid code changes nothing). Default: `ENOSYS`.
    fn exit_set(&mut self, _exit_tok: u64, _code: i64) -> Result<(), i64> {
        Err(38)
    }
    /// The status recorded by the last valid `exit_set`, 0 without one.
    fn exit_code(&self) -> u8 {
        0
    }

    // ---- v0.10 environment and processes ---------------------------------------------
    //
    // As for channels, the engine allocates `Child` token ids from its `TokenTracker` and
    // marks them live only on `Ok`. Errors are errnos: `EACCES` 13 (not allowlisted),
    // `EINVAL` 22 (relative exe, bad framing), `E2BIG` 7, `ENOENT` 2, `EBADF` 9 (unknown
    // token), `ENOSYS` 38 (no process support), otherwise the OS errno.

    /// `env_get`: the value of allowlisted variable `name` in the host's start-time
    /// snapshot. A name outside the allowlist reads exactly like an unset one (`None`), so a
    /// program cannot probe the policy. Default: no environment (`None`, `found = false`).
    fn env_get(&mut self, _env_tok: u64, _name: &[u8]) -> Option<Vec<u8>> {
        None
    }
    /// `proc_spawn`: start the allowlisted absolute path `exe` with arguments `argv` and
    /// the child's entire environment `env` (both NUL-terminated lists; see
    /// [`parse_nul_list`] / [`parse_env_list`]), binding the child and its stdin/stdout pipes
    /// to `child_tok`. Default: no process support (`ENOSYS`).
    fn proc_spawn(
        &mut self,
        _proc_tok: u64,
        _child_tok: u64,
        _exe: &[u8],
        _argv: &[u8],
        _env: &[u8],
    ) -> Result<(), i64> {
        Err(38)
    }
    /// `child_write`: write `data` to the child's stdin; `Ok(bytes_written)` (short writes
    /// are legal). Default: `ENOSYS`.
    fn child_write(&mut self, _child_tok: u64, _data: &[u8]) -> Result<i64, i64> {
        Err(38)
    }
    /// `child_close_stdin`: close the child's stdin (EOF for the child). Default: `ENOSYS`.
    fn child_close_stdin(&mut self, _child_tok: u64) -> Result<(), i64> {
        Err(38)
    }
    /// `child_read`: up to `max_len` bytes of the child's stdout; `Ok(empty)` at EOF (as
    /// `stream_read`). Blocks only while nothing is buffered and stdout is still open.
    /// Default: `ENOSYS`.
    fn child_read(&mut self, _child_tok: u64, _max_len: i64) -> Result<Vec<u8>, i64> {
        Err(38)
    }
    /// `child_kill`: send `SIGKILL`; the program must still `child_wait`. Default: `ENOSYS`.
    fn child_kill(&mut self, _child_tok: u64) -> Result<(), i64> {
        Err(38)
    }
    /// `child_wait`: block until the child exits, reap it and drop its state: `Ok(status)`,
    /// the exit code or `128 + signal`. On `Ok` the engine destroys the `Child` token; on
    /// `Err` the program gets the cap back. Default: `ENOSYS`.
    fn child_wait(&mut self, _child_tok: u64) -> Result<i64, i64> {
        Err(38)
    }

    // ---- v0.11 carrying channels and timers -------------------------------------------
    //
    // A carrying channel of kind `carry` moves one cap per message. The engine allocates the
    // ids of minted ends and received caps from its `TokenTracker`, marks them live only on
    // `Ok`, and drops a given cap from its live set only on `Ok`. On send the host removes the
    // state behind `cap_tok` (the same per-token move as `par_fork`) and queues it with the
    // bytes; on receive it installs it under `new_tok`. Errors follow the `Bytes` channel, plus
    // `EBUSY` 16 (a `Conn` under a live TLS session) and `EBADF` 9 (a token the host doesn't
    // hold).

    /// `chan_new_F`: a carrying channel with ends `tx_tok` (`Cap<Tx:F>`) and `rx_tok`
    /// (`Cap<Rx:F>`). Default: no scheduler (`ENOSYS`).
    fn chan_new_carry(
        &mut self,
        _carry: Carry,
        _sched_tok: u64,
        _tx_tok: u64,
        _rx_tok: u64,
    ) -> Result<(), i64> {
        Err(38)
    }
    /// `tx_dup_F`: a second sending end `new_tok`. Default: `ENOSYS`.
    fn tx_dup_carry(&mut self, _carry: Carry, _tx_tok: u64, _new_tok: u64) -> Result<(), i64> {
        Err(38)
    }
    /// `chan_send_F`: queue `msg` with the cap behind `cap_tok`, which leaves this host on
    /// `Ok`. On `Err` the program gets the cap back. Default: `ENOSYS`.
    fn chan_send_carry(
        &mut self,
        _carry: Carry,
        _tx_tok: u64,
        _msg: &[u8],
        _cap_tok: u64,
    ) -> Result<(), i64> {
        Err(38)
    }
    /// `chan_recv_F`: block for a message, install its cap under `new_tok` and return its
    /// bytes. `EPIPE` at end of stream, `EDEADLK` by the deadlock rule. Default: `ENOSYS`.
    fn chan_recv_carry(
        &mut self,
        _carry: Carry,
        _rx_tok: u64,
        _new_tok: u64,
    ) -> Result<Vec<u8>, i64> {
        Err(38)
    }
    /// `tx_close_F`: destroy the sending end `tx_tok`. Default: `ENOSYS`.
    fn tx_close_carry(&mut self, _carry: Carry, _tx_tok: u64) -> Result<(), i64> {
        Err(38)
    }
    /// `rx_close_F`: destroy the receiving end `rx_tok`; caps still queued are dropped as if
    /// reclaimed. Default: `ENOSYS`.
    fn rx_close_carry(&mut self, _carry: Carry, _rx_tok: u64) -> Result<(), i64> {
        Err(38)
    }
    /// `rx_dup_F` (v0.12): a second receiving end `new_tok` for the carrying channel behind
    /// `rx_tok`. The queue survives until the last receiver is closed. Default: `ENOSYS`.
    fn rx_dup_carry(&mut self, _carry: Carry, _rx_tok: u64, _new_tok: u64) -> Result<(), i64> {
        Err(38)
    }
    /// `chan_send_after`: take the `Bytes`-channel end `tx_tok`; after `ms` milliseconds send
    /// `msg` on it, then close it. `EINVAL` for negative `ms`. A pending timer is a live
    /// sender and counts as runnable. Default: `ENOSYS`.
    fn chan_send_after(
        &mut self,
        _mono_tok: u64,
        _ms: i64,
        _msg: &[u8],
        _tx_tok: u64,
    ) -> Result<(), i64> {
        Err(38)
    }

    // ---- v0.13 typed channels ----------------------------------------------------------
    //
    // A typed channel `Tx<T>` moves one value of type `T` per message. The engine serializes
    // a copy message to bytes and moves linear caps out of its token space; the host moves
    // the state behind each cap and queues `(bytes, caps)`. On receive the host decodes the
    // message, installing each cap's state under a fresh engine token. Errors follow the
    // carrying channels: `EPIPE` 32, `EDEADLK` 35, `EBADF` 9, plus `EBUSY` 16 and `ENOBUFS`
    // 105 for the same reasons.

    /// `chan_new_t<T>`: a typed channel with ends `tx_tok` (`Cap<Tx<T>>`) and `rx_tok`
    /// (`Cap<Rx<T>>`). Default: no scheduler (`ENOSYS`).
    fn chan_new_t(
        &mut self,
        _ty: &Type,
        _sched_tok: u64,
        _tx_tok: u64,
        _rx_tok: u64,
    ) -> Result<(), i64> {
        Err(38)
    }
    /// `tx_dup_t<T>`: a second sending end `new_tok`. Default: `ENOSYS`.
    fn tx_dup_t(&mut self, _ty: &Type, _tx_tok: u64, _new_tok: u64) -> Result<(), i64> {
        Err(38)
    }
    /// `rx_dup_t<T>`: a second receiving end `new_tok`. Default: `ENOSYS`.
    fn rx_dup_t(&mut self, _ty: &Type, _rx_tok: u64, _new_tok: u64) -> Result<(), i64> {
        Err(38)
    }
    /// `chan_send_t<T>`: queue the serialized `msg` and move the state behind each cap in
    /// `caps` (in field order) into the channel. On `Err` the program keeps its caps.
    /// Default: `ENOSYS`.
    fn chan_send_t(
        &mut self,
        _ty: &Type,
        _tx_tok: u64,
        _msg: &[u8],
        _caps: &[(ResourceId, u64)],
    ) -> Result<(), i64> {
        Err(38)
    }
    /// v0.34 `chan_send_wait_t<T>`: `chan_send_t` that parks while the queue is full.
    /// On `Err` the program keeps its caps. Default: `ENOSYS`.
    fn chan_send_wait_t(
        &mut self,
        _ty: &Type,
        _tx_tok: u64,
        _msg: &[u8],
        _caps: &[(ResourceId, u64)],
    ) -> Result<(), i64> {
        Err(38)
    }
    /// `chan_recv_t<T>`: block for a message, decode it with fresh tokens from `fresh_tok`,
    /// install each cap's state, and return the value plus `(resource, token)` for every
    /// minted cap. Default: `ENOSYS`.
    fn chan_recv_t(
        &mut self,
        _ty: &Type,
        _rx_tok: u64,
        _fresh_tok: &mut dyn FnMut() -> u64,
    ) -> Result<(Value, Vec<(ResourceId, u64)>), i64> {
        Err(38)
    }
    /// v0.27 `chan_try_recv_t<T>`: `chan_recv_t` that never waits, with the errnos of
    /// `chan_try_recv`. Default: `ENOSYS`.
    fn chan_try_recv_t(
        &mut self,
        _ty: &Type,
        _rx_tok: u64,
        _fresh_tok: &mut dyn FnMut() -> u64,
    ) -> Result<(Value, Vec<(ResourceId, u64)>), i64> {
        Err(38)
    }
    /// `tx_close_t<T>`: destroy the sending end `tx_tok`. Default: `ENOSYS`.
    fn tx_close_t(&mut self, _ty: &Type, _tx_tok: u64) -> Result<(), i64> {
        Err(38)
    }
    /// `rx_close_t<T>`: destroy the receiving end `rx_tok`; caps still queued are dropped as
    /// if reclaimed. Default: `ENOSYS`.
    fn rx_close_t(&mut self, _ty: &Type, _rx_tok: u64) -> Result<(), i64> {
        Err(38)
    }

    // ---- v0.14 phase 3: device events are typed senders the host owns ------------------
    //
    // Each takes the `Tx<T>` end `tx_tok` and, later, sends arm `arm` of the sum `ty` on it
    // (the checker has already matched the arm's payload to the source). The host owns the
    // `Tx` from `Ok` on: it is a live sender until the source is exhausted or the channel's
    // last receiver is gone (`EPIPE` on its next send), then the host drops it. On `Err` the
    // host took nothing and the engine hands the `Tx` back. `ty` is passed, as for the other
    // typed ops, so a host can check the end really carries `T` (`EBADF` if not).

    /// `chan_send_after_t<T, k>`: after `ms` milliseconds send the empty arm `arm`, then close
    /// the `Tx`. `EINVAL` for negative `ms`. A pending timer is a live sender. Default:
    /// `ENOSYS`.
    fn chan_send_after_t(
        &mut self,
        _ty: &Type,
        _mono_tok: u64,
        _ms: i64,
        _tx_tok: u64,
        _arm: u16,
    ) -> Result<(), i64> {
        Err(38)
    }
    /// `gpio_watch_t<T, k, n>`: one `(Bool level, I64 mono_ns)` per matching edge of pin
    /// `pin` (`edge`: 1 rising, 2 falling, 3 both; anything else is `EINVAL`). Default:
    /// `ENOSYS`.
    fn gpio_watch_t(
        &mut self,
        _ty: &Type,
        _pin: u16,
        _edge: i64,
        _tx_tok: u64,
        _arm: u16,
    ) -> Result<(), i64> {
        Err(38)
    }
    /// `touch_watch_t<T, k, n>`: one `(I64 count, I64 x, I64 y)` per touch event of panel
    /// `panel`. Default: `ENOSYS`.
    fn touch_watch_t(
        &mut self,
        _ty: &Type,
        _panel: u16,
        _tx_tok: u64,
        _arm: u16,
    ) -> Result<(), i64> {
        Err(38)
    }
    /// `stdin_watch_t<T, k>`: one `(Bytes)` per chunk of input, closing the `Tx` at end of
    /// input. Default: `ENOSYS`.
    fn stdin_watch_t(
        &mut self,
        _ty: &Type,
        _stdin_tok: u64,
        _tx_tok: u64,
        _arm: u16,
    ) -> Result<(), i64> {
        Err(38)
    }
}

/// v0.10 limit on the combined `argv` + `env` bytes of one `proc_spawn` (1 MiB).
pub const PROC_SPAWN_MAX_ARG_BYTES: usize = 1 << 20;

/// v0.10 framing: a list of entries, each followed by exactly one `0x00` byte. Empty input is
/// the empty list; trailing bytes without a terminator are `EINVAL` (22).
pub fn parse_nul_list(raw: &[u8]) -> Result<Vec<Vec<u8>>, i64> {
    if raw.last().is_some_and(|&b| b != 0) {
        return Err(22);
    }
    Ok(raw
        .split_inclusive(|&b| b == 0)
        .map(|e| e[..e.len() - 1].to_vec())
        .collect())
}

/// v0.10 framing for a child's environment: [`parse_nul_list`] where every entry must contain
/// `=` (`KEY=VALUE`), else `EINVAL` (22).
pub fn parse_env_list(raw: &[u8]) -> Result<Vec<Vec<u8>>, i64> {
    let list = parse_nul_list(raw)?;
    if list.iter().any(|e| !e.contains(&b'=')) {
        return Err(22);
    }
    Ok(list)
}

/// Unframed `proc_spawn` arguments: `(argv entries, env entries)`.
pub type SpawnArgs = (Vec<Vec<u8>>, Vec<Vec<u8>>);

/// v0.10 `proc_spawn` argument checks shared by hosts: `E2BIG` (7) past
/// [`PROC_SPAWN_MAX_ARG_BYTES`] of `argv` + `env`, then the framing of each. Returns
/// `(argv entries, env entries)`.
pub fn parse_spawn_args(argv: &[u8], env: &[u8]) -> Result<SpawnArgs, i64> {
    if argv.len().saturating_add(env.len()) > PROC_SPAWN_MAX_ARG_BYTES {
        return Err(7);
    }
    Ok((parse_nul_list(argv)?, parse_env_list(env)?))
}

/// A host forked for one `par` branch. It runs on its own thread, so it is `Send`; hosts in
/// general are not. `into_any` lets the parent downcast its own children at `par_join`.
pub trait ParHost: HostEnv + Send {
    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any + Send>;
}

/// Stack size for `par` branch threads. Both engines recurse on the Rust stack (nested regions,
/// calls), so a branch gets what a process main thread usually has, not the 2 MiB default.
const PAR_BRANCH_STACK: usize = 8 << 20;

/// Host for a `par` branch that holds no caps. Every host contract takes a cap, so the branch
/// cannot reach one; the capless defaults (`crypto_sha256`, `crypto_verify_*`) are pure.
struct NullHost;

impl HostEnv for NullHost {
    fn stdout_write(&mut self, _msg: &str) {
        unreachable!("par: a branch without capabilities made a host call");
    }
}

/// Every capability inside `val` (directly or nested in `Sum` payloads). `Buf` is linear data,
/// not a cap, and needs no host state.
fn collect_caps(val: &Value, out: &mut Vec<(ResourceId, u64)>) {
    match val {
        Value::Cap { resource, token_id } => out.push((resource.clone(), *token_id)),
        Value::Sum { fields, .. } => fields.iter().for_each(|f| collect_caps(f, out)),
        Value::I64(_) | Value::Bool(_) | Value::Str(_) | Value::Bytes(_) | Value::Buf(_) => {}
    }
}

// ---- v0.13 typed value codec -------------------------------------------------------------
//
// A typed message of type `T` travels as `(bytes, caps)`. `bytes` holds the copy scalars
// (`I64`/`Bool`/`Str`/`Bytes`/`Buf`) in field order; `caps` lists every `Cap` as a
// `(resource, token)` pair, also in field order. `Buf` is linear data but not authority, so
// it travels as bytes and needs no host state. `Sum` tags are written explicitly (u16 LE),
// so the decoder can pick the variant. The decoder is driven by the *type*, so sender and
// receiver agree on framing without a schema in the message itself.

pub(crate) type EncodedTypedValue = (Vec<u8>, Vec<(ResourceId, u64)>);

/// Serialize a value of type `ty` into `(bytes, caps)` (see module note above).
pub(crate) fn encode_typed_value(ty: &Type, val: &Value) -> Result<EncodedTypedValue, InterpError> {
    let mut caps = Vec::new();
    let mut out = Vec::new();
    encode_typed_into(ty, val, &mut caps, &mut out)?;
    Ok((out, caps))
}

fn encode_typed_into(
    ty: &Type,
    val: &Value,
    caps: &mut Vec<(ResourceId, u64)>,
    out: &mut Vec<u8>,
) -> Result<(), InterpError> {
    let err = |msg: String| InterpError::RuntimeError(msg);
    match (ty, val) {
        (Type::I64, Value::I64(v)) => out.extend_from_slice(&v.to_le_bytes()),
        (Type::Bool, Value::Bool(b)) => out.push(if *b { 1 } else { 0 }),
        (Type::Str, Value::Str(s)) => {
            out.extend_from_slice(&(s.len() as u32).to_le_bytes());
            out.extend_from_slice(s.as_bytes());
        }
        (Type::Bytes, Value::Bytes(b)) => {
            out.extend_from_slice(&(b.len() as u32).to_le_bytes());
            out.extend_from_slice(b);
        }
        (Type::Buf, Value::Buf(b)) => {
            out.extend_from_slice(&(b.len() as u32).to_le_bytes());
            out.extend_from_slice(b);
        }
        (Type::Cap(res), Value::Cap { resource, token_id }) => {
            if resource != res {
                return Err(err(format!(
                    "typed value of type {ty:?} held Cap<{resource:?}>, expected Cap<{res:?}>"
                )));
            }
            caps.push((resource.clone(), *token_id));
        }
        (
            Type::Sum(variants),
            Value::Sum {
                variants: vv,
                tag,
                fields,
            },
        ) => {
            if vv != variants {
                return Err(err(
                    "typed value's Sum variants disagree with its type".to_string()
                ));
            }
            let fields_ty = variants
                .get(*tag as usize)
                .ok_or_else(|| err(format!("typed Sum tag {tag} out of range for {variants:?}")))?;
            if fields_ty.len() != fields.len() {
                return Err(err(format!(
                    "typed Sum tag {tag} expected {} fields, got {}",
                    fields_ty.len(),
                    fields.len()
                )));
            }
            out.extend_from_slice(&tag.to_le_bytes());
            for (fty, fval) in fields_ty.iter().zip(fields.iter()) {
                encode_typed_into(fty, fval, caps, out)?;
            }
        }
        (expected, actual) => {
            return Err(err(format!(
                "typed value of type {expected:?} got {actual:?}"
            )))
        }
    }
    Ok(())
}

/// Deserialize `(bytes, caps)` back into a value of type `ty` (see module note above). The
/// caps are consumed in field order and must exactly cover the type's `Cap` leaves.
pub(crate) fn decode_typed_value(
    ty: &Type,
    bytes: &[u8],
    caps: &[(ResourceId, u64)],
) -> Result<Value, InterpError> {
    let mut cursor = bytes;
    let mut ci = 0usize;
    let val = decode_typed_from(ty, &mut cursor, caps, &mut ci)?;
    if !cursor.is_empty() {
        return Err(InterpError::RuntimeError(format!(
            "typed value decode: {} trailing bytes for type {ty:?}",
            cursor.len()
        )));
    }
    if ci != caps.len() {
        return Err(InterpError::RuntimeError(format!(
            "typed value decode: {} unconsumed caps for type {ty:?}",
            caps.len() - ci
        )));
    }
    Ok(val)
}

fn take_codec_bytes<'a>(bytes: &mut &'a [u8], n: usize) -> Result<&'a [u8], InterpError> {
    if bytes.len() < n {
        return Err(InterpError::RuntimeError(format!(
            "typed value decode: need {n} bytes, have {}",
            bytes.len()
        )));
    }
    let (head, rest) = bytes.split_at(n);
    *bytes = rest;
    Ok(head)
}

fn take_codec_u16(bytes: &mut &[u8]) -> Result<u16, InterpError> {
    Ok(u16::from_le_bytes(
        take_codec_bytes(bytes, 2)?.try_into().unwrap(),
    ))
}

fn take_codec_u32(bytes: &mut &[u8]) -> Result<u32, InterpError> {
    Ok(u32::from_le_bytes(
        take_codec_bytes(bytes, 4)?.try_into().unwrap(),
    ))
}

fn decode_typed_from(
    ty: &Type,
    bytes: &mut &[u8],
    caps: &[(ResourceId, u64)],
    ci: &mut usize,
) -> Result<Value, InterpError> {
    let err = |msg: String| InterpError::RuntimeError(msg);
    match ty {
        Type::I64 => Ok(Value::I64(i64::from_le_bytes(
            take_codec_bytes(bytes, 8)?.try_into().unwrap(),
        ))),
        Type::Bool => Ok(Value::Bool(take_codec_bytes(bytes, 1)?[0] != 0)),
        Type::Str => {
            let n = take_codec_u32(bytes)? as usize;
            let s = take_codec_bytes(bytes, n)?;
            let text = String::from_utf8(s.to_vec())
                .map_err(|_| err("typed Str is not UTF-8".to_string()))?;
            Ok(Value::Str(charged_str(text)?))
        }
        Type::Bytes => {
            let n = take_codec_u32(bytes)? as usize;
            Ok(Value::Bytes(charged_bytes(
                take_codec_bytes(bytes, n)?.to_vec(),
            )?))
        }
        Type::Buf => {
            let n = take_codec_u32(bytes)? as usize;
            charge_alloc(n as u64)?;
            Ok(Value::Buf(take_codec_bytes(bytes, n)?.to_vec()))
        }
        Type::Cap(res) => {
            let (res2, tok) = caps
                .get(*ci)
                .cloned()
                .ok_or_else(|| err(format!("typed value decode: missing cap for Cap<{res:?}>")))?;
            *ci += 1;
            if res2 != *res {
                return Err(err(format!(
                    "typed value decode: expected Cap<{res:?}>, got Cap<{res2:?}>"
                )));
            }
            Ok(Value::Cap {
                resource: res2,
                token_id: tok,
            })
        }
        Type::Sum(variants) => {
            let tag = take_codec_u16(bytes)? as usize;
            let fields_ty = variants
                .get(tag)
                .ok_or_else(|| err(format!("typed Sum tag {tag} out of range for {variants:?}")))?;
            let mut fields = Vec::with_capacity(fields_ty.len());
            for fty in fields_ty {
                fields.push(decode_typed_from(fty, bytes, caps, ci)?);
            }
            Ok(Value::Sum {
                variants: variants.clone(),
                tag: tag as u16,
                fields,
            })
        }
    }
}

/// The placeholder value of type `ty` returned on the `ok = false` arm of a copy-message
/// `chan_recv_t`. Only copy types reach it (`Cap`/`Buf` are linear), so every leaf is a
/// scalar and a `Sum` picks tag 0.
pub(crate) fn default_value(ty: &Type) -> Value {
    match ty {
        Type::I64 => Value::I64(0),
        Type::Bool => Value::Bool(false),
        Type::Str => Value::Str(String::new().into()),
        Type::Bytes => Value::Bytes(Vec::new().into()),
        Type::Buf => Value::Buf(Vec::new()),
        Type::Cap(_) => unreachable!("linear types have no default value"),
        Type::Sum(variants) => {
            let fields_ty = &variants[0];
            Value::Sum {
                variants: variants.clone(),
                tag: 0,
                fields: fields_ty.iter().map(default_value).collect(),
            }
        }
    }
}

/// One finished `par` branch: its result, its token view, and the fuel it used.
type ParBranchOutcome<E> = (Result<Vec<Value>, E>, TokenTracker, u64);
/// A branch thread's outcome plus the child host it ran on, to join back.
type ParThreadOutcome<E> = (ParBranchOutcome<E>, Option<Box<dyn ParHost>>);

/// Runs a `par` node's branches (v0.9a); shared by the interpreter and the BIRC VM.
///
/// `branch_args[i]` are branch *i*'s inputs. `run_branch(i, args, host, tracker, fuel)` runs
/// branch *i* to completion. Scheduling:
///
/// - **Tokens.** Each branch gets its own `TokenTracker` whose live set is exactly the caps
///   among its arguments (moved out of `tracker`'s live set) and which allocates from one
///   counter shared by every branch (`TokenTracker::shared_next`, reused by nested `par`s).
///   Afterwards `tracker`'s live set gains every branch's live set (survivors and mints).
/// - **Hosts.** Each branch holding caps gets `host.par_fork(its caps)`; capless branches get
///   a `NullHost`. Branches then run concurrently on scoped threads, and every child is
///   `par_join`ed back in branch order, failed branches included. If any fork returns `None`,
///   the children forked so far are joined and every branch runs in index order on `host`.
/// - **Scheduler hooks (v0.9b).** Concurrent schedule only: `host.sched_wait(n)` before
///   waiting on the `n` forked branches, and `child.sched_done()` on each child host as its
///   branch returns (before its thread ends). The sequential fallback calls neither.
/// - **Fuel.** Each branch starts with `*fuel`; afterwards the sum used is charged, and
///   `out_of_fuel()` is returned if it exceeds `*fuel`. Same on both schedules.
/// - **Errors.** Every branch runs to completion; the error of the lowest-index failing branch
///   is returned. Results are the branch results concatenated in branch order.
pub(crate) fn run_par<E, F>(
    host: &mut dyn HostEnv,
    tracker: &mut TokenTracker,
    fuel: &mut u64,
    branch_args: Vec<Vec<Value>>,
    out_of_fuel: impl Fn() -> E,
    run_branch: F,
) -> Result<Vec<Value>, E>
where
    E: Send,
    F: Fn(
            usize,
            Vec<Value>,
            &mut dyn HostEnv,
            &mut TokenTracker,
            &mut u64,
        ) -> Result<Vec<Value>, E>
        + Sync,
{
    let shared = match &tracker.shared_next {
        Some(next) => Arc::clone(next),
        None => Arc::new(AtomicU64::new(tracker.next_token_id)),
    };
    let mut branch_caps = Vec::with_capacity(branch_args.len());
    let mut trackers = Vec::with_capacity(branch_args.len());
    for args in &branch_args {
        let mut caps = Vec::new();
        args.iter().for_each(|v| collect_caps(v, &mut caps));
        // A cap that is not live here stays out of the branch's view, so the branch's own
        // liveness check rejects it, as it would without `par`.
        caps.retain(|c| tracker.live.remove(c));
        trackers.push(TokenTracker {
            next_token_id: 0,
            live: caps.iter().cloned().collect(),
            shared_next: Some(Arc::clone(&shared)),
        });
        branch_caps.push(caps);
    }

    // Fork every branch that holds caps; on the first refusal, undo and go sequential.
    let mut children: Vec<Option<Box<dyn ParHost>>> = Vec::with_capacity(branch_args.len());
    let mut concurrent = true;
    for caps in &branch_caps {
        if caps.is_empty() {
            children.push(None);
            continue;
        }
        match host.par_fork(caps) {
            Some(child) => children.push(Some(child)),
            None => {
                concurrent = false;
                break;
            }
        }
    }

    let start_fuel = *fuel;
    let outcomes: Vec<ParBranchOutcome<E>> = if concurrent {
        // v0.9b deadlock accounting: this thread waits on the forked branches (each reports
        // `sched_done` on its child host when it finishes). Capless branches hold no host and
        // can never block on a channel, so they are not counted.
        let forked = children.iter().filter(|c| c.is_some()).count();
        if forked > 0 {
            host.sched_wait(forked);
        }
        let run_branch = &run_branch;
        let joined: Vec<ParThreadOutcome<E>> = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(branch_args.len());
            for (i, ((args, mut t), child)) in branch_args
                .into_iter()
                .zip(trackers)
                .zip(children)
                .enumerate()
            {
                let work = move || {
                    let mut f = start_fuel;
                    let mut child = child;
                    let res = match child.as_deref_mut() {
                        Some(h) => {
                            let res = run_branch(i, args, h, &mut t, &mut f);
                            h.sched_done();
                            res
                        }
                        None => run_branch(i, args, &mut NullHost, &mut t, &mut f),
                    };
                    ((res, t, start_fuel - f), child)
                };
                let handle = std::thread::Builder::new()
                    .name(format!("binaric-par-{i}"))
                    .stack_size(PAR_BRANCH_STACK)
                    .spawn_scoped(scope, work)
                    .expect("par: failed to spawn a branch thread");
                handles.push(handle);
            }
            // Join every thread before acting on any panic, so no branch is left running.
            let results: Vec<_> = handles.into_iter().map(|h| h.join()).collect();
            results
                .into_iter()
                .map(|r| r.unwrap_or_else(|p| std::panic::resume_unwind(p)))
                .collect()
        });
        let mut outcomes = Vec::with_capacity(joined.len());
        for (outcome, child) in joined {
            if let Some(child) = child {
                host.par_join(child);
            }
            outcomes.push(outcome);
        }
        outcomes
    } else {
        for child in children.into_iter().flatten() {
            host.par_join(child);
        }
        branch_args
            .into_iter()
            .zip(trackers)
            .enumerate()
            .map(|(i, (args, mut t))| {
                let mut f = start_fuel;
                let res = run_branch(i, args, host, &mut t, &mut f);
                (res, t, start_fuel - f)
            })
            .collect()
    };

    if tracker.shared_next.is_none() {
        tracker.next_token_id = shared.load(AtomicOrdering::Relaxed);
    }
    let mut used: u64 = 0;
    let mut results = Vec::new();
    let mut first_err = None;
    for (res, t, u) in outcomes {
        tracker.live.extend(t.live);
        used = used.saturating_add(u);
        match res {
            Ok(vals) => results.extend(vals),
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }
    if let Some(e) = first_err {
        return Err(e);
    }
    if used > *fuel {
        return Err(out_of_fuel());
    }
    *fuel -= used;
    Ok(results)
}

/// Run-level state for v0.9b detached tasks: the spawn counter (a task's `seq`, shared by
/// every task of the run, tasks spawned by tasks included) and the child hosts of finished
/// concurrent tasks, joined back into the root host when the run ends.
#[derive(Default)]
pub(crate) struct TaskState {
    seq: AtomicU64,
    finished: std::sync::Mutex<Vec<(u64, Box<dyn ParHost>)>>,
}

impl TaskState {
    /// After the run's task scope has closed (every task finished): joins each concurrent
    /// task's child host back into the root host, in spawn order.
    pub(crate) fn join_into(self, host: &mut dyn HostEnv) {
        let mut finished = self
            .finished
            .into_inner()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        finished.sort_by_key(|(seq, _)| *seq);
        for (_, child) in finished {
            host.par_join(child);
        }
    }
}

/// What every frame of one run shares (v0.9b): the subgraph resolver and the run's task
/// scope. The top-level entry points (`exec_with_resolver`, `bytecode::vm_exec_with_fastpath`)
/// run the root graph inside `std::thread::scope`; a concurrent task is a thread of that
/// scope, so it may outlive the frame that spawned it but not the run. `Copy` and `Send`, so
/// `par` branches and tasks carry it to their threads (a task holding `Cap<Sched>` spawns).
#[derive(Clone, Copy)]
pub(crate) struct RunCx<'s, 'e> {
    pub(crate) resolver: &'e dyn SubgraphResolver,
    scope: &'s std::thread::Scope<'s, 'e>,
    tasks: &'s TaskState,
    pub(crate) images: &'s crate::bytecode::ImageCache,
    pub(crate) mem: Option<&'s Arc<MemBudget>>,
}

impl<'s, 'e> RunCx<'s, 'e> {
    pub(crate) fn with_budget(
        resolver: &'e dyn SubgraphResolver,
        scope: &'s std::thread::Scope<'s, 'e>,
        tasks: &'s TaskState,
        images: &'s crate::bytecode::ImageCache,
        mem: Option<&'s Arc<MemBudget>>,
    ) -> Self {
        Self {
            resolver,
            scope,
            tasks,
            images,
            mem,
        }
    }

    pub(crate) fn budget_arc(&self) -> Option<Arc<MemBudget>> {
        self.mem.cloned()
    }
}

/// Resolves and checks a `spawn` target (as `Call` does, except that the target may return
/// anything: a task's results go to the host).
pub(crate) fn resolve_task_target(
    resolver: &dyn SubgraphResolver,
    target: SubgraphHash,
    arg_types: &[Type],
    effects: crate::ir::EffectMask,
) -> Result<CommittedProgram, String> {
    let callee = resolver.resolve(target).map_err(|e| e.to_string())?;
    if callee.hash != target.0 {
        return Err(format!(
            "spawn target hash mismatch: expected #{}, got #{}",
            target.to_hex(),
            callee.hash_hex()
        ));
    }
    if callee.program.declared_effects != effects {
        return Err(format!(
            "spawn target effects mismatch: expected {:?}, got {:?}",
            effects, callee.program.declared_effects
        ));
    }
    let body = callee
        .program
        .regions
        .get(&callee.program.body)
        .ok_or_else(|| "spawn target missing root region".to_string())?;
    if body.args != arg_types {
        return Err(format!(
            "spawn target arg types mismatch: expected {arg_types:?}, got {:?}",
            body.args
        ));
    }
    Ok(callee)
}

/// A finished task's outcome goes to the host it ran on: the caps among its results are
/// reclaimed, an error is reported as `task_failed(seq, ..)`.
fn finish_task(host: &mut dyn HostEnv, seq: u64, res: Result<Vec<Value>, String>) {
    match res {
        Ok(vals) => {
            let mut caps = Vec::new();
            vals.iter().for_each(|v| collect_caps(v, &mut caps));
            host.reclaim(&caps);
        }
        Err(msg) => host.task_failed(seq, &msg),
    }
}

/// Runs a `spawn` node (v0.9b); shared by the interpreter and the BIRC VM.
///
/// `inputs` are the `Cap<Sched>` then the task's arguments (`arg_types`). Returns the node's
/// outputs: the `Cap<Sched>` and `Sum[(), (arg_types..., I64 err)]`. `body(cx, host, tracker,
/// fuel, args)` resolves the target and runs it to completion. Protocol:
///
/// - Costs 1 fuel. The sched cap and every cap among the arguments must be live.
/// - `host.spawn_allowed()`; on `Err(e)` the failure arm hands every argument back with `e`.
/// - Otherwise the argument caps leave `tracker`'s live set and form the task's own live set
///   (ids from the run's shared counter); the task's `seq` is taken; and, immediately after
///   `spawn_allowed`, `host.par_fork(caps)`:
///   - `Some(child)`: the task runs on a new thread of the run's scope with the spawner's
///     remaining fuel (not charged back). When it finishes, `child.reclaim(caps in its
///     results)` or `child.task_failed(seq, message)`, then `child.sched_done()`; the child
///     is joined into the root host after the root finishes (`TaskState::join_into`).
///   - `None`: the task runs to completion now on `host` (sequential schedule), with the same
///     reclaim / `task_failed` handling and no scheduler hooks.
/// - A task's error never becomes the spawner's.
pub(crate) fn run_spawn<'s, 'e, F>(
    cx: RunCx<'s, 'e>,
    host: &mut dyn HostEnv,
    tracker: &mut TokenTracker,
    fuel: &mut u64,
    mut inputs: Vec<Value>,
    arg_types: &[Type],
    body: F,
) -> Result<Vec<Value>, InterpError>
where
    F: FnOnce(
            RunCx<'s, 'e>,
            &mut dyn HostEnv,
            &mut TokenTracker,
            &mut u64,
            Vec<Value>,
        ) -> Result<Vec<Value>, String>
        + Send
        + 's,
{
    if *fuel == 0 {
        return Err(InterpError::OutOfFuel);
    }
    *fuel -= 1;
    if inputs.len() != 1 + arg_types.len() {
        return Err(InterpError::RuntimeError(format!(
            "spawn expected the sched cap and {} argument(s), got {} input(s)",
            arg_types.len(),
            inputs.len()
        )));
    }
    let sched = inputs.remove(0);
    match &sched {
        Value::Cap {
            resource: ResourceId::Sched,
            token_id,
        } => tracker.require_live(ResourceId::Sched, *token_id)?,
        other => {
            return Err(InterpError::RuntimeError(format!(
                "spawn expected Cap<Sched>, got {:?}",
                other.ty()
            )));
        }
    }
    for (idx, (val, ty)) in inputs.iter().zip(arg_types).enumerate() {
        if val.ty() != *ty {
            return Err(InterpError::RuntimeError(format!(
                "spawn arg {idx}: expected {ty:?}, got {:?}",
                val.ty()
            )));
        }
    }
    let mut caps = Vec::new();
    inputs.iter().for_each(|v| collect_caps(v, &mut caps));
    for (resource, token_id) in &caps {
        tracker.require_live(resource.clone(), *token_id)?;
    }
    let Type::Sum(variants) = crate::ir::spawn_result_sum(arg_types) else {
        unreachable!("spawn_result_sum is a sum")
    };

    if let Err(errno) = host.spawn_allowed() {
        inputs.push(Value::I64(errno));
        return Ok(vec![
            sched,
            Value::Sum {
                variants,
                tag: 1,
                fields: inputs,
            },
        ]);
    }

    for c in &caps {
        tracker.live.remove(c);
    }
    // From here on the spawner may mint concurrently with the task: both draw from one counter.
    let next = tracker.next_token_id;
    let shared = Arc::clone(
        tracker
            .shared_next
            .get_or_insert_with(|| Arc::new(AtomicU64::new(next))),
    );
    let mut task_tracker = TokenTracker {
        next_token_id: 0,
        live: caps.iter().cloned().collect(),
        shared_next: Some(shared),
    };
    let seq = cx.tasks.seq.fetch_add(1, AtomicOrdering::Relaxed);
    let mut task_fuel = *fuel;

    match host.par_fork(&caps) {
        Some(mut child) => {
            let work = move || {
                let res = body(cx, &mut *child, &mut task_tracker, &mut task_fuel, inputs);
                finish_task(&mut *child, seq, res);
                child.sched_done();
                cx.tasks
                    .finished
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push((seq, child));
            };
            std::thread::Builder::new()
                .name(format!("binaric-task-{seq}"))
                .stack_size(PAR_BRANCH_STACK)
                .spawn_scoped(cx.scope, work)
                .expect("spawn: failed to start a task thread");
        }
        None => {
            let res = body(cx, host, &mut task_tracker, &mut task_fuel, inputs);
            finish_task(host, seq, res);
        }
    }
    Ok(vec![
        sched,
        Value::Sum {
            variants,
            tag: 0,
            fields: Vec::new(),
        },
    ])
}

#[derive(Default)]
pub struct CryptoVaultBox(pub KeyVault);

impl std::fmt::Debug for CryptoVaultBox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CryptoVaultBox(<redacted>)")
    }
}

impl Clone for CryptoVaultBox {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl PartialEq for CryptoVaultBox {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for CryptoVaultBox {}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct VirtualOpenFile {
    path: String,
    pos: usize,
    can_read: bool,
    can_write: bool,
    append: bool,
    /// `fs_lock` held by this open file: `FS_LOCK_UNLOCK`, `FS_LOCK_SHARED` or `FS_LOCK_EX`.
    lock: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualConnEnd {
    read_queue_id: usize,
    read_pos: usize,
    write_queue_id: usize,
    /// `conn_set_deadline`, on the host's virtual monotonic clock.
    deadline_ns: Option<i64>,
    /// Directions closed by `conn_shutdown`.
    shut_rd: bool,
    shut_wr: bool,
}

impl VirtualConnEnd {
    fn expired(&self, now_ns: i64) -> bool {
        self.deadline_ns.is_some_and(|d| now_ns >= d)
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
    pub traces: Vec<TraceRecord>,
    pub fail_close_resources: BTreeSet<ResourceId>,
    pub closed_tokens: Vec<(ResourceId, u64)>,
    pub vfs_files: BTreeMap<String, Vec<u8>>,
    pub vfs_dirs: BTreeSet<String>,
    pub vfs_symlinks: BTreeSet<String>,
    pub vfs_roots: BTreeMap<u64, String>,
    pub vfs_open_files: BTreeMap<u64, VirtualOpenFile>,
    pub dns_records: BTreeMap<String, Vec<String>>,
    pub udp_loopback: bool,
    pub udp_sent: Vec<(String, i64, Vec<u8>)>,
    pub udp_inbox: VecDeque<(Vec<u8>, String, i64)>,
    pub vnet_listeners: BTreeMap<u64, (String, u16)>,
    pub vnet_ports: BTreeMap<(String, u16), u64>,
    pub vnet_pending: BTreeMap<u64, VecDeque<VirtualConnEnd>>,
    pub vnet_pipes: Vec<Vec<u8>>,
    pub vnet_conns: BTreeMap<u64, VirtualConnEnd>,
    pub vnet_policies: BTreeMap<u64, NetPolicy>,
    pub vnet_next_ephemeral: u16,
    pub crypto_vault: CryptoVaultBox,
    /// Simulated GPIO levels (HW tier).
    pub gpio_levels: BTreeMap<u16, bool>,
    /// Every `gpio_set` in order, for tests: `(pin, level)`.
    pub gpio_writes: Vec<(u16, bool)>,
    /// Simulated PWM / I2C / SPI bank (HW tier).
    pub periph: PeriphSim,
    /// Device policy `ota_apply` checks against; `None` rejects every update.
    pub ota_policy: Option<crate::device::DevicePolicy>,
    /// Updates `ota_apply` accepted, in order.
    pub ota_staged: Vec<Vec<u8>>,
    /// The policy report for every `ota_apply` call, accepted or not.
    pub ota_reports: Vec<crate::device::PolicyReport>,
    /// v0.9b channels, by creation order (single-threaded: no sharing, no blocking).
    pub chans: Vec<RecordingChan>,
    /// v0.9b: `Tx` token -> index into `chans`.
    pub chan_tx: BTreeMap<u64, usize>,
    /// v0.9b: `Rx` token -> index into `chans`.
    pub chan_rx: BTreeMap<u64, usize>,
    /// v0.9b: every `task_failed` `(seq, message)`.
    pub task_failures: Vec<(u64, String)>,
    /// v0.9b: every cap handed to `reclaim`, in order.
    pub reclaimed: Vec<(ResourceId, u64)>,
    /// v0.10 `env_get`: the allowlisted environment snapshot (name -> value). A name not in
    /// the map reads as `found = false`.
    pub env: BTreeMap<Vec<u8>, Vec<u8>>,
    /// v0.18 `args_count`/`args_get`: program arguments supplied to this invocation
    /// (0-indexed, excluding binary path `argv[0]`).
    pub args: Vec<Vec<u8>>,
    /// v0.27: the last valid `exit_set` status (default 0). Nothing exits.
    pub exit_code: u8,
    /// v0.10 scripted processes: absolute exe path -> (canned stdout, exit status). Only
    /// these exes may be spawned (`EACCES` otherwise); nothing really runs.
    pub proc_script: BTreeMap<Vec<u8>, (Vec<u8>, i64)>,
    /// v0.10: live children by `Child` token.
    pub children: BTreeMap<u64, RecordingChild>,
    /// v0.10: children reaped by `child_wait` (or reclaimed), in order, with what they saw.
    /// A child dropped while queued on a carrying channel (v0.11) has no token: 0.
    pub reaped_children: Vec<(u64, RecordingChild)>,
    /// v0.11 carrying channels, by creation order.
    pub carry_chans: Vec<RecordingCarryChan>,
    /// v0.11: `Tx:F` token -> index into `carry_chans`.
    pub carry_tx: BTreeMap<u64, usize>,
    /// v0.11: `Rx:F` token -> index into `carry_chans`.
    pub carry_rx: BTreeMap<u64, usize>,
    /// v0.13 typed channels, by creation order.
    pub typed_chans: Vec<RecordingTypedChan>,
    /// v0.13: `Tx<T>` token -> index into `typed_chans`.
    pub typed_tx: BTreeMap<u64, usize>,
    /// v0.13: `Rx<T>` token -> index into `typed_chans`.
    pub typed_rx: BTreeMap<u64, usize>,
    /// v0.11 `chan_send_after` timers, in the order they were set. Nothing sleeps: a receive
    /// that would wait for one delivers it at once and advances `mono_ns` to its due time.
    pub timers: Vec<RecordingTimer>,
    /// v0.14 scripted GPIO edges per pin, as `(level, mono_ns)` in order. A `gpio_watch_t` on
    /// the pin takes the pin's script when it is installed.
    pub gpio_script: BTreeMap<u16, VecDeque<(bool, i64)>>,
    /// v0.14 scripted touches per panel, as `(count, x, y)` in order; taken by the first
    /// `touch_watch_t` on the panel.
    pub touch_script: BTreeMap<u16, VecDeque<(i64, i64, i64)>>,
    /// v0.14 scripted stdin chunks; taken by the first `stdin_watch_t`. With no chunks, the
    /// unread rest of `stdin_buf` is delivered as one chunk (and consumed).
    pub stdin_chunks: VecDeque<Vec<u8>>,
    /// v0.14 typed event sources (`chan_send_after_t` and the watchers), in install order.
    /// Nothing sleeps and no interrupt fires: a `chan_recv_t` that would block pulls the next
    /// event from them (watchers first, in install order and script order; then the earliest
    /// timer, advancing `mono_ns` to its due time). A source with nothing left is dropped and
    /// its `Tx` closed; so is every source of a channel whose last `Rx` closed.
    pub typed_sources: Vec<RecordingTypedSource>,
    /// v0.21a: the scripted window behind `Cap<Window>`.
    pub ui: RecordingUi,
    /// v0.21c: scripted clipboard text. `None` is an empty clipboard (`ENOENT`).
    pub clipboard: Option<String>,
    /// v0.22: scripted trust ring. `None` means this host has no trust ring (`ENOSYS`).
    pub trust: Option<crate::trust::TrustRing>,
}

/// `RecordingHost`'s window: a script of events and a log of what the program did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordingUi {
    /// What `ui_size` returns: `(w, h, scale_x1000)`.
    pub size: (i64, i64, i64),
    /// Events `ui_poll_event` returns in order, whatever its timeout. Once empty, every poll
    /// is `CloseRequested`, so an event loop terminates.
    pub events: VecDeque<UiEvent>,
    /// The raw bytes of every accepted frame, in order.
    pub frames: Vec<Vec<u8>>,
    /// Every `ui_set_title`, in order.
    pub titles: Vec<String>,
    /// The (clamped) timeout of every `ui_poll_event`, in order.
    pub polls: Vec<i64>,
    /// v0.21b retained images.
    pub images: crate::ui::RecordingImages,
    /// v0.24 loaded fonts.
    pub fonts: crate::ui::RecordingFonts,
    /// v0.24: whether the host was started with a fullscreen grant. Without it
    /// `ui_set_fullscreen(true)` is `EACCES`.
    pub allow_fullscreen: bool,
    /// v0.24: whether the window is fullscreen now.
    pub fullscreen: bool,
}

impl Default for RecordingUi {
    fn default() -> Self {
        Self {
            size: (800, 600, 1000),
            events: VecDeque::new(),
            frames: Vec::new(),
            titles: Vec::new(),
            polls: Vec::new(),
            images: crate::ui::RecordingImages::default(),
            fonts: crate::ui::RecordingFonts::default(),
            allow_fullscreen: false,
            fullscreen: false,
        }
    }
}

/// What a [`RecordingTypedSource`] sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordingSourceKind {
    /// `chan_send_after_t`: the empty arm once, at `due_ns`.
    Timer { ms: i64, due_ns: i64 },
    /// `gpio_watch_t`: the pin's remaining scripted edges that match `edge` (1 rising,
    /// 2 falling, 3 both), as `(level, mono_ns)`.
    Gpio {
        pin: u16,
        edge: i64,
        script: VecDeque<(bool, i64)>,
    },
    /// `touch_watch_t`: the panel's remaining scripted `(count, x, y)` events.
    Touch {
        panel: u16,
        script: VecDeque<(i64, i64, i64)>,
    },
    /// `stdin_watch_t`: the remaining scripted chunks.
    Stdin { chunks: VecDeque<Vec<u8>> },
}

/// One `RecordingHost` v0.14 event source: it holds a `Tx<T>` of typed channel `chan` (still
/// a live sender) and sends arm `arm` of `T` per event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordingTypedSource {
    /// Index into `typed_chans`.
    pub chan: usize,
    pub arm: u16,
    pub kind: RecordingSourceKind,
    /// Exhausted or stopped; its `Tx` is closed.
    pub done: bool,
}

/// One `RecordingHost` carrying channel (v0.11). Each queued message holds the fake state of
/// the cap it carries, removed from the sender's token and installed under the receiver's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordingCarryChan {
    pub carry: Carry,
    pub queue: VecDeque<(Vec<u8>, RecordingCarried)>,
    pub bytes: usize,
    pub live_tx: usize,
    pub live_rx: usize,
}

pub type RecordingTypedMsg = (Vec<u8>, Vec<(ResourceId, RecordingCarried)>);

/// One `RecordingHost` typed channel (v0.13). Each queued message is `(bytes, caps)`: the
/// serialized copy scalars plus every carried cap's resource and fake state, in field order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordingTypedChan {
    pub msg_ty: Type,
    pub queue: VecDeque<RecordingTypedMsg>,
    pub bytes: usize,
    pub live_tx: usize,
    pub live_rx: usize,
}

/// The fake host state behind a cap in flight on a carrying channel (v0.11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordingCarried {
    Conn(VirtualConnEnd),
    /// The socket stays bound while in flight: its port and backlog stay keyed by the
    /// sender's token `tok` until a receiver takes it.
    Listener {
        tok: u64,
        addr: (String, u16),
    },
    File(VirtualOpenFile),
    Child(RecordingChild),
    /// A `Bytes`-channel end, by index into `chans`. A queued `Tx` is still a live sender.
    Tx(usize),
    Rx(usize),
}

/// One `RecordingHost` `chan_send_after` timer (v0.11).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RecordingTimer {
    /// The `Bytes` channel (index into `chans`) whose `Tx` the timer holds.
    pub chan: usize,
    pub ms: i64,
    pub msg: Vec<u8>,
    /// `mono_ns` when it is due.
    pub due_ns: i64,
    /// Sent (and its `Tx` closed).
    pub fired: bool,
}

/// One scripted `RecordingHost` child process (v0.10).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RecordingChild {
    pub exe: Vec<u8>,
    /// Arguments after `argv[0]`, unframed.
    pub argv: Vec<Vec<u8>>,
    /// The child's whole environment, unframed `KEY=VALUE` entries.
    pub env: Vec<Vec<u8>>,
    /// Everything written to stdin, in order.
    pub stdin: Vec<u8>,
    pub stdin_closed: bool,
    /// Canned stdout not yet read.
    pub stdout: VecDeque<u8>,
    /// Exit status `child_wait` returns (`128 + 9` once killed).
    pub status: i64,
    pub killed: bool,
}

/// One `RecordingHost` channel.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RecordingChan {
    pub queue: VecDeque<Vec<u8>>,
    pub bytes: usize,
    pub live_tx: usize,
    pub live_rx: usize,
}

/// `RecordingHost` channel limits (as `OsHost`'s defaults).
const RECORDING_CHAN_MAX_MSGS: usize = 4096;
const RECORDING_CHAN_MAX_BYTES: usize = 64 << 20;

impl RecordingHost {
    /// v0.18: populate the program arguments exposed through `Cap<Args>`.
    pub fn with_args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<Vec<u8>>,
    {
        self.args = args.into_iter().map(Into::into).collect();
        self
    }

    fn rec_close_tx(&mut self, tx_tok: u64) -> Result<(), i64> {
        let i = self.chan_tx.remove(&tx_tok).ok_or(9i64)?;
        let c = &mut self.chans[i];
        c.live_tx = c.live_tx.saturating_sub(1);
        Ok(())
    }

    fn rec_close_rx(&mut self, rx_tok: u64) -> Result<(), i64> {
        let i = self.chan_rx.remove(&rx_tok).ok_or(9i64)?;
        self.rec_drop_rx_chan(i);
        Ok(())
    }

    fn rec_drop_rx_chan(&mut self, i: usize) {
        let c = &mut self.chans[i];
        c.live_rx = c.live_rx.saturating_sub(1);
        if c.live_rx == 0 {
            c.queue.clear();
            c.bytes = 0;
        }
    }

    /// The carrying channel behind `tok` in `ends`, if it carries `carry` (else `EBADF`).
    fn rec_carry_chan(
        &self,
        ends: &BTreeMap<u64, usize>,
        carry: Carry,
        tok: u64,
    ) -> Result<usize, i64> {
        match ends.get(&tok) {
            Some(&i) if self.carry_chans[i].carry == carry => Ok(i),
            _ => Err(9),
        }
    }

    /// Removes the fake state behind `tok` so it can travel (`EBADF` if this host holds none).
    fn rec_take_carried(&mut self, carry: Carry, tok: u64) -> Result<RecordingCarried, i64> {
        let taken = match carry {
            Carry::Conn => self.vnet_conns.remove(&tok).map(RecordingCarried::Conn),
            Carry::Listener => self
                .vnet_listeners
                .remove(&tok)
                .map(|addr| RecordingCarried::Listener { tok, addr }),
            Carry::File => self.vfs_open_files.remove(&tok).map(RecordingCarried::File),
            Carry::Child => self.children.remove(&tok).map(RecordingCarried::Child),
            Carry::Tx => self.chan_tx.remove(&tok).map(RecordingCarried::Tx),
            Carry::Rx => self.chan_rx.remove(&tok).map(RecordingCarried::Rx),
        };
        taken.ok_or(9)
    }

    fn rec_install_carried(&mut self, new_tok: u64, carried: RecordingCarried) {
        match carried {
            RecordingCarried::Conn(end) => {
                self.vnet_conns.insert(new_tok, end);
            }
            RecordingCarried::Listener { tok, addr } => {
                if let Some(q) = self.vnet_pending.remove(&tok) {
                    self.vnet_pending.insert(new_tok, q);
                }
                self.vnet_ports.insert(addr.clone(), new_tok);
                self.vnet_listeners.insert(new_tok, addr);
            }
            RecordingCarried::File(f) => {
                self.vfs_open_files.insert(new_tok, f);
            }
            RecordingCarried::Child(c) => {
                self.children.insert(new_tok, c);
            }
            RecordingCarried::Tx(i) => {
                self.chan_tx.insert(new_tok, i);
            }
            RecordingCarried::Rx(i) => {
                self.chan_rx.insert(new_tok, i);
            }
        }
    }

    /// A cap dropped with its queue is reclaimed: sockets close, a child is killed and reaped,
    /// a `Tx` counts as closed.
    fn rec_drop_carried(&mut self, carried: RecordingCarried) {
        match carried {
            RecordingCarried::Conn(_) | RecordingCarried::File(_) => {}
            RecordingCarried::Listener { tok, addr } => {
                self.vnet_ports.remove(&addr);
                self.vnet_pending.remove(&tok);
            }
            RecordingCarried::Child(mut c) => {
                if !c.killed {
                    c.killed = true;
                    c.status = 128 + 9;
                }
                self.reaped_children.push((0, c));
            }
            RecordingCarried::Tx(i) => {
                let c = &mut self.chans[i];
                c.live_tx = c.live_tx.saturating_sub(1);
            }
            RecordingCarried::Rx(i) => self.rec_drop_rx_chan(i),
        }
    }

    fn rec_close_carry_tx(&mut self, carry: Carry, tx_tok: u64) -> Result<(), i64> {
        let i = self.rec_carry_chan(&self.carry_tx, carry, tx_tok)?;
        self.carry_tx.remove(&tx_tok);
        let c = &mut self.carry_chans[i];
        c.live_tx = c.live_tx.saturating_sub(1);
        Ok(())
    }

    fn rec_close_carry_rx(&mut self, carry: Carry, rx_tok: u64) -> Result<(), i64> {
        let i = self.rec_carry_chan(&self.carry_rx, carry, rx_tok)?;
        self.carry_rx.remove(&rx_tok);
        let c = &mut self.carry_chans[i];
        c.live_rx = c.live_rx.saturating_sub(1);
        if c.live_rx > 0 {
            return Ok(());
        }
        c.bytes = 0;
        let queue = std::mem::take(&mut c.queue);
        for (_, carried) in queue {
            self.rec_drop_carried(carried);
        }
        Ok(())
    }

    /// The typed channel behind `tok` in `ends`, if it carries message type `ty` (else
    /// `EBADF`).
    fn rec_typed_chan(
        &self,
        ends: &BTreeMap<u64, usize>,
        ty: &Type,
        tok: u64,
    ) -> Result<usize, i64> {
        match ends.get(&tok) {
            Some(&i) if self.typed_chans[i].msg_ty == *ty => Ok(i),
            _ => Err(9),
        }
    }

    /// Moves the fake state behind every cap in `caps` (in field order) into the channel's
    /// queue. `EINVAL` if a cap is not one of the six carrying kinds; `EBADF` if this host
    /// holds no such cap. On error nothing moved.
    fn rec_take_typed_caps(
        &mut self,
        caps: &[(ResourceId, u64)],
    ) -> Result<Vec<(ResourceId, RecordingCarried)>, i64> {
        let mut out = Vec::with_capacity(caps.len());
        for (res, tok) in caps {
            let carry = res.as_carry().ok_or(22i64)?; // EINVAL
            let carried = self.rec_take_carried(carry, *tok)?;
            out.push((res.clone(), carried));
        }
        Ok(out)
    }

    /// Installs a typed message's carried caps under fresh tokens, in field order.
    fn rec_install_typed_caps(
        &mut self,
        carried: Vec<(ResourceId, RecordingCarried)>,
        fresh_tok: &mut dyn FnMut() -> u64,
    ) -> Vec<(ResourceId, u64)> {
        let mut out = Vec::with_capacity(carried.len());
        for (res, c) in carried {
            let tok = fresh_tok();
            self.rec_install_carried(tok, c);
            out.push((res, tok));
        }
        out
    }

    /// Checks that `arm` of the sum `ty` exists and that `tx_tok` is a `Tx<ty>` end; returns
    /// the channel. Nothing is taken yet, so a refused watcher leaves every script in place.
    fn rec_check_source(&self, ty: &Type, tx_tok: u64, arm: u16) -> Result<usize, i64> {
        let i = self.rec_typed_chan(&self.typed_tx, ty, tx_tok)?;
        match ty {
            Type::Sum(vs) if usize::from(arm) < vs.len() => Ok(i),
            _ => Err(22), // EINVAL: the checker rejects this; an image may not
        }
    }

    /// Takes the end into a new source. The source holds the `Tx` (a live sender) from now on.
    fn rec_push_source(&mut self, chan: usize, tx_tok: u64, arm: u16, kind: RecordingSourceKind) {
        self.typed_tx.remove(&tx_tok);
        self.typed_sources.push(RecordingTypedSource {
            chan,
            arm,
            kind,
            done: false,
        });
    }

    /// Builds the queued bytes of arm `arm` with `fields` over the sum `ty`.
    fn rec_event_msg(ty: &Type, arm: u16, fields: Vec<Value>) -> Option<Vec<u8>> {
        let Type::Sum(variants) = ty else {
            return None;
        };
        let val = Value::Sum {
            variants: variants.clone(),
            tag: arm,
            fields,
        };
        encode_typed_value(ty, &val).ok().map(|(bytes, _)| bytes)
    }

    /// Called when a receive on typed channel `i` would block with an empty queue: pulls the
    /// next scripted event into the queue (see `typed_sources`), dropping exhausted sources
    /// on the way. Leaves the queue empty if the world has nothing more to send.
    fn rec_pump_typed(&mut self, i: usize) {
        let ty = self.typed_chans[i].msg_ty.clone();
        for s in 0..self.typed_sources.len() {
            if self.typed_sources[s].chan != i || self.typed_sources[s].done {
                continue;
            }
            let arm = self.typed_sources[s].arm;
            let (event, ts): (Option<Vec<Value>>, Option<i64>) =
                match &mut self.typed_sources[s].kind {
                    RecordingSourceKind::Timer { .. } => continue,
                    RecordingSourceKind::Gpio { edge, script, .. } => {
                        // Edges that do not match are consumed, as the hardware would not
                        // have reported them.
                        let mut found = None;
                        while let Some((level, ts)) = script.pop_front() {
                            if (*edge == 1 && level) || (*edge == 2 && !level) || *edge == 3 {
                                found = Some((vec![Value::Bool(level), Value::I64(ts)], ts));
                                break;
                            }
                        }
                        match found {
                            Some((f, ts)) => (Some(f), Some(ts)),
                            None => (None, None),
                        }
                    }
                    RecordingSourceKind::Touch { script, .. } => (
                        script
                            .pop_front()
                            .map(|(c, x, y)| vec![Value::I64(c), Value::I64(x), Value::I64(y)]),
                        None,
                    ),
                    RecordingSourceKind::Stdin { chunks } => (
                        chunks.pop_front().map(|c| vec![Value::Bytes(c.into())]),
                        None,
                    ),
                };
            match event {
                Some(fields) => {
                    if let Some(ts) = ts {
                        self.mono_ns = self.mono_ns.max(ts);
                    }
                    if let Some(msg) = Self::rec_event_msg(&ty, arm, fields) {
                        let c = &mut self.typed_chans[i];
                        c.bytes += msg.len();
                        c.queue.push_back((msg, Vec::new()));
                        return;
                    }
                    // An ill-typed arm cannot be delivered: treat the source as broken.
                    self.typed_sources[s].done = true;
                    let c = &mut self.typed_chans[i];
                    c.live_tx = c.live_tx.saturating_sub(1);
                }
                None => {
                    self.typed_sources[s].done = true;
                    let c = &mut self.typed_chans[i];
                    c.live_tx = c.live_tx.saturating_sub(1);
                }
            }
        }
        // No watcher has anything left: "sleep" until the earliest pending timer is due.
        let due = (0..self.typed_sources.len())
            .filter(|&s| {
                let src = &self.typed_sources[s];
                src.chan == i && !src.done && matches!(src.kind, RecordingSourceKind::Timer { .. })
            })
            .min_by_key(|&s| match self.typed_sources[s].kind {
                RecordingSourceKind::Timer { due_ns, .. } => due_ns,
                _ => i64::MAX,
            });
        if let Some(s) = due {
            let arm = self.typed_sources[s].arm;
            if let RecordingSourceKind::Timer { due_ns, .. } = self.typed_sources[s].kind {
                self.mono_ns = self.mono_ns.max(due_ns);
            }
            self.typed_sources[s].done = true;
            let c = &mut self.typed_chans[i];
            c.live_tx = c.live_tx.saturating_sub(1);
            if let Some(msg) = Self::rec_event_msg(&ty, arm, Vec::new()) {
                let c = &mut self.typed_chans[i];
                c.bytes += msg.len();
                c.queue.push_back((msg, Vec::new()));
            }
        }
    }

    /// Queues the message of every timer on `Bytes` channel `i` that is due by now and closes
    /// its `Tx`, as the clock would have. Used by the receives that do not sleep.
    fn rec_fire_due(&mut self, i: usize) {
        let now = self.mono_ns;
        let mut due: Vec<usize> = (0..self.timers.len())
            .filter(|&t| {
                let t = &self.timers[t];
                t.chan == i && !t.fired && t.due_ns <= now
            })
            .collect();
        due.sort_by_key(|&t| self.timers[t].due_ns);
        for t in due {
            self.timers[t].fired = true;
            let msg = self.timers[t].msg.clone();
            let c = &mut self.chans[i];
            c.live_tx = c.live_tx.saturating_sub(1);
            c.bytes += msg.len();
            c.queue.push_back(msg);
        }
    }

    /// As `rec_fire_due` for the `chan_send_after_t` timers of typed channel `i`. Scripted
    /// hardware and stdin events have no arrival time, so only a waiting receive pulls them.
    fn rec_fire_due_typed(&mut self, i: usize) {
        let now = self.mono_ns;
        let due_of = |src: &RecordingTypedSource| match src.kind {
            RecordingSourceKind::Timer { due_ns, .. } if src.chan == i && !src.done => Some(due_ns),
            _ => None,
        };
        let mut due: Vec<(i64, usize)> = self
            .typed_sources
            .iter()
            .enumerate()
            .filter_map(|(s, src)| due_of(src).filter(|&d| d <= now).map(|d| (d, s)))
            .collect();
        due.sort_unstable();
        let ty = self.typed_chans[i].msg_ty.clone();
        for (_, s) in due {
            self.typed_sources[s].done = true;
            let msg = Self::rec_event_msg(&ty, self.typed_sources[s].arm, Vec::new());
            let c = &mut self.typed_chans[i];
            c.live_tx = c.live_tx.saturating_sub(1);
            if let Some(msg) = msg {
                c.bytes += msg.len();
                c.queue.push_back((msg, Vec::new()));
            }
        }
    }

    fn rec_close_typed_tx(&mut self, ty: &Type, tx_tok: u64) -> Result<(), i64> {
        let i = self.rec_typed_chan(&self.typed_tx, ty, tx_tok)?;
        self.typed_tx.remove(&tx_tok);
        let c = &mut self.typed_chans[i];
        c.live_tx = c.live_tx.saturating_sub(1);
        Ok(())
    }

    fn rec_close_typed_rx(&mut self, ty: &Type, rx_tok: u64) -> Result<(), i64> {
        let i = self.rec_typed_chan(&self.typed_rx, ty, rx_tok)?;
        self.typed_rx.remove(&rx_tok);
        let c = &mut self.typed_chans[i];
        c.live_rx = c.live_rx.saturating_sub(1);
        if c.live_rx > 0 {
            return Ok(());
        }
        // The last receiver is gone: a source's next send would be `EPIPE`, so it stops and
        // drops its `Tx`.
        for src in self
            .typed_sources
            .iter_mut()
            .filter(|s| s.chan == i && !s.done)
        {
            src.done = true;
            self.typed_chans[i].live_tx = self.typed_chans[i].live_tx.saturating_sub(1);
        }
        let c = &mut self.typed_chans[i];
        c.bytes = 0;
        let queue = std::mem::take(&mut c.queue);
        for (_, caps) in queue {
            for (_, carried) in caps {
                self.rec_drop_carried(carried);
            }
        }
        Ok(())
    }
}

impl RecordingHost {
    /// Every open file, including those in flight on a channel.
    fn open_files_anywhere(&self) -> impl Iterator<Item = &VirtualOpenFile> {
        let carried = self
            .carry_chans
            .iter()
            .flat_map(|c| c.queue.iter().map(|(_, cap)| cap));
        let typed = self
            .typed_chans
            .iter()
            .flat_map(|c| c.queue.iter())
            .flat_map(|(_, caps)| caps.iter().map(|(_, cap)| cap));
        let in_flight = carried.chain(typed).filter_map(|cap| match cap {
            RecordingCarried::File(f) => Some(f),
            _ => None,
        });
        self.vfs_open_files.values().chain(in_flight)
    }

    fn resolve_vfs_path(&self, root_tok: u64, raw: &[u8], allow_dot: bool) -> Result<String, i64> {
        let Some(base) = self.vfs_roots.get(&root_tok) else {
            return Err(9); // EBADF
        };
        if raw.contains(&0) {
            return Err(22);
        }
        let s = std::str::from_utf8(raw).map_err(|_| 22i64)?;
        if s.starts_with('/') {
            return Err(18); // EXDEV
        }
        let mut parts: Vec<&str> = if base.is_empty() {
            Vec::new()
        } else {
            base.split('/').collect()
        };
        if !s.is_empty() && s != "." {
            for comp in s.split('/') {
                if comp.is_empty() || comp == "." {
                    if comp.is_empty() && s.ends_with('/') {
                        continue;
                    }
                    if comp.is_empty() {
                        return Err(22);
                    }
                    continue;
                }
                if comp == ".." {
                    return Err(18); // EXDEV
                }
                parts.push(comp);
                let prefix = parts.join("/");
                if self.vfs_symlinks.contains(&prefix) {
                    return Err(40); // ELOOP
                }
            }
        }
        let rel = parts.join("/");
        if !allow_dot && rel == *base && (s.is_empty() || s == ".") {
            return Err(22);
        }
        if !allow_dot && rel.is_empty() {
            return Err(22);
        }
        if self.vfs_symlinks.contains(&rel) {
            return Err(40);
        }
        Ok(rel)
    }

    fn vfs_parent_exists(&self, rel: &str) -> Result<(), i64> {
        let Some((parent, _)) = rel.rsplit_once('/') else {
            return Ok(());
        };
        if self.vfs_symlinks.contains(parent) {
            return Err(40);
        }
        if self.vfs_dirs.contains(parent) {
            Ok(())
        } else if self.vfs_files.contains_key(parent) {
            Err(20) // ENOTDIR
        } else {
            Err(2) // ENOENT
        }
    }
}

impl RecordingHost {
    /// Shared body of `cap_close` and `cap_close_total`. A `/1` close that fails leaves the
    /// handle in place (the cap is handed back); a total close releases first and reports after.
    fn close_cap(&mut self, resource: ResourceId, token_id: u64, total: bool) -> (bool, i64) {
        let hooked = self.fail_close_resources.contains(&resource);
        if hooked && !total {
            return (false, 5); // EIO
        }
        let mut err = if hooked { 5 } else { 0 };
        match resource {
            ResourceId::FsRoot => {
                self.vfs_roots.remove(&token_id);
            }
            ResourceId::File => {
                self.vfs_open_files.remove(&token_id);
            }
            ResourceId::NetScoped => {
                self.vnet_policies.remove(&token_id);
            }
            ResourceId::Conn => {
                self.vnet_conns.remove(&token_id);
            }
            ResourceId::Listener => {
                if let Some(addr) = self.vnet_listeners.remove(&token_id) {
                    self.vnet_ports.remove(&addr);
                    self.vnet_pending.remove(&token_id);
                }
            }
            ResourceId::Key(alg) => {
                let r = if total {
                    self.crypto_vault
                        .0
                        .destroy_key_total(token_id, alg.wire_param())
                } else {
                    self.crypto_vault.0.destroy_key(token_id, alg.wire_param())
                };
                if let Err(e) = r {
                    if !total {
                        return (false, e);
                    }
                    if err == 0 {
                        err = e;
                    }
                }
            }
            _ => {}
        }
        self.closed_tokens.push((resource, token_id));
        (err == 0, err)
    }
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

    fn gpio_set(&mut self, pin: u16, level: bool) {
        self.gpio_levels.insert(pin, level);
        self.gpio_writes.push((pin, level));
    }

    fn gpio_get(&mut self, pin: u16) -> bool {
        self.gpio_levels.get(&pin).copied().unwrap_or(false)
    }

    fn pwm_set(&mut self, ch: u16, freq_hz: i64, duty_bp: i64) -> (bool, i64) {
        self.periph.pwm_set(ch, freq_hz, duty_bp)
    }

    fn tone_play(
        &mut self,
        out: u16,
        freq_hz: i64,
        duration_ms: i64,
        volume_bp: i64,
    ) -> (bool, i64) {
        self.periph.tone_play(out, freq_hz, duration_ms, volume_bp)
    }

    fn led_write(&mut self, strip: u16, rgb: &[u8]) -> (bool, i64) {
        self.periph.led_write(strip, rgb)
    }

    fn touch_read(&mut self, panel: u16) -> (bool, i64, i64, i64, i64) {
        self.periph.touch_read(panel)
    }

    fn fill_rect(
        &mut self,
        display: u16,
        x: i64,
        y: i64,
        w: i64,
        h: i64,
        rgb565: i64,
    ) -> (bool, i64) {
        self.periph.fill_rect(display, x, y, w, h, rgb565)
    }

    fn file_read(&mut self, dir: u16, name: &str, offset: i64, len: i64) -> (bool, Vec<u8>, i64) {
        self.periph.file_read(dir, name, offset, len)
    }

    fn draw_text(
        &mut self,
        display: u16,
        x: i64,
        y: i64,
        text: &str,
        style: binaric_embed::TextStyle,
    ) -> (bool, i64) {
        self.periph.draw_text(display, x, y, text, style)
    }

    fn draw_text_px(
        &mut self,
        display: u16,
        x: i64,
        y: i64,
        text: &str,
        style: binaric_embed::FontStyle,
    ) -> (bool, i64) {
        self.periph.draw_text_px(display, x, y, text, style)
    }

    fn file_write(&mut self, dir: u16, name: &str, data: &[u8]) -> (bool, i64) {
        self.periph.file_write(dir, name, data)
    }

    fn i2c_xfer(
        &mut self,
        bus: u16,
        addr: i64,
        write: &[u8],
        read_len: i64,
    ) -> (bool, Vec<u8>, i64) {
        self.periph.i2c_xfer(bus, addr, write, read_len)
    }

    fn spi_xfer(&mut self, dev: u16, tx: &[u8]) -> (bool, Vec<u8>, i64) {
        self.periph.spi_xfer(dev, tx)
    }

    fn ota_apply(&mut self, payload: &[u8]) -> (bool, i64) {
        let Some(policy) = &self.ota_policy else {
            return (false, crate::device::OTA_ERR_NO_POLICY);
        };
        let report = policy.check_bytes(payload);
        let (ok, code) = (report.accepted(), report.code());
        self.ota_reports.push(report);
        if ok {
            self.ota_staged.push(payload.to_vec());
        }
        (ok, code)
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

    fn on_root_cap_minted(&mut self, resource: ResourceId, token_id: u64) {
        if resource == ResourceId::FsRoot {
            self.vfs_roots.insert(token_id, String::new());
        }
    }

    fn trace_emit(&mut self, rec: TraceRecord) {
        self.traces.push(rec);
    }

    fn cap_close(&mut self, resource: ResourceId, token_id: u64) -> (bool, i64) {
        self.close_cap(resource, token_id, false)
    }

    fn cap_close_total(&mut self, resource: ResourceId, token_id: u64) -> (bool, i64) {
        self.close_cap(resource, token_id, true)
    }

    fn fs_open(&mut self, root_tok: u64, path: &[u8], flags: i64, new_tok: u64) -> (bool, i64) {
        let rel = match self.resolve_vfs_path(root_tok, path, false) {
            Ok(p) => p,
            Err(e) => return (false, e),
        };
        if let Err(e) = self.vfs_parent_exists(&rel) {
            return (false, e);
        }
        let can_read = (flags & FS_O_READ) != 0;
        let can_write = (flags & FS_O_WRITE) != 0;
        let create = (flags & FS_O_CREATE) != 0;
        let excl = (flags & FS_O_EXCL) != 0;
        if excl && !(create && can_write) {
            return (false, 22); // EINVAL
        }
        if self.vfs_dirs.contains(&rel) {
            return (false, if excl { 17 } else { 21 }); // EEXIST, EISDIR
        }
        if (flags & !63) != 0 || (flags & 3) == 0 {
            return (false, 22); // EINVAL
        }
        let trunc = (flags & FS_O_TRUNC) != 0;
        let append = (flags & FS_O_APPEND) != 0;
        if !self.vfs_files.contains_key(&rel) {
            if !create {
                return (false, 2); // ENOENT
            }
            self.vfs_files.insert(rel.clone(), Vec::new());
        } else if excl {
            return (false, 17); // EEXIST
        } else if trunc && can_write {
            if let Some(buf) = self.vfs_files.get_mut(&rel) {
                buf.clear();
            }
        }
        let pos = if append {
            self.vfs_files.get(&rel).map_or(0, Vec::len)
        } else {
            0
        };
        self.vfs_open_files.insert(
            new_tok,
            VirtualOpenFile {
                path: rel,
                pos,
                can_read,
                can_write,
                append,
                lock: FS_LOCK_UNLOCK,
            },
        );
        (true, 0)
    }

    fn fs_subdir(&mut self, root_tok: u64, path: &[u8], new_tok: u64) -> (bool, i64) {
        let rel = match self.resolve_vfs_path(root_tok, path, true) {
            Ok(p) => p,
            Err(e) => return (false, e),
        };
        if !rel.is_empty() {
            if self.vfs_files.contains_key(&rel) {
                return (false, 20); // ENOTDIR
            }
            if !self.vfs_dirs.contains(&rel) {
                return (false, 2);
            }
        }
        self.vfs_roots.insert(new_tok, rel);
        (true, 0)
    }

    fn fs_read(&mut self, file_tok: u64, max_len: i64) -> (bool, Vec<u8>, i64) {
        if max_len < 0 {
            return (false, Vec::new(), 22);
        }
        let Some(handle) = self.vfs_open_files.get_mut(&file_tok) else {
            return (false, Vec::new(), 9);
        };
        if !handle.can_read {
            return (false, Vec::new(), 9);
        }
        let Some(buf) = self.vfs_files.get(&handle.path) else {
            return (false, Vec::new(), 2);
        };
        let avail = buf.len().saturating_sub(handle.pos);
        let n = avail.min(max_len as usize);
        let chunk = buf[handle.pos..handle.pos + n].to_vec();
        handle.pos += n;
        (true, chunk, 0)
    }

    fn fs_write(&mut self, file_tok: u64, data: &[u8]) -> (bool, i64) {
        let Some(handle) = self.vfs_open_files.get_mut(&file_tok) else {
            return (false, 9);
        };
        if !handle.can_write {
            return (false, 9);
        }
        let Some(buf) = self.vfs_files.get_mut(&handle.path) else {
            return (false, 2);
        };
        if handle.append {
            handle.pos = buf.len();
        }
        let end = handle.pos + data.len();
        if end > buf.len() {
            buf.resize(end, 0);
        }
        buf[handle.pos..end].copy_from_slice(data);
        handle.pos = end;
        (true, data.len() as i64)
    }

    fn fs_sync(&mut self, file_tok: u64) -> (bool, i64) {
        if self.vfs_open_files.contains_key(&file_tok) {
            (true, 0)
        } else {
            (false, 9)
        }
    }

    fn fs_stat(&mut self, root_tok: u64, path: &[u8]) -> (bool, i64, i64, i64) {
        let rel = match self.resolve_vfs_path(root_tok, path, true) {
            Ok(p) => p,
            Err(e) => return (false, 0, 0, e),
        };
        if rel.is_empty() || self.vfs_dirs.contains(&rel) {
            return (true, 0, 2, 0);
        }
        if let Some(buf) = self.vfs_files.get(&rel) {
            return (true, buf.len() as i64, 1, 0);
        }
        (false, 0, 0, 2)
    }

    /// Deterministic: the virtual filesystem has no clock, so every mtime is 0.
    fn fs_stat_v2(&mut self, root_tok: u64, path: &[u8]) -> (bool, i64, i64, i64, i64) {
        let (ok, size, kind, err) = self.fs_stat(root_tok, path);
        (ok, size, kind, 0, err)
    }

    /// Deterministic stub: every live virtual connection reports `127.0.0.1` port 0.
    fn conn_peer_addr(&mut self, conn_tok: u64) -> (bool, Vec<u8>, i64, i64) {
        if self.vnet_conns.contains_key(&conn_tok) {
            (true, b"127.0.0.1".to_vec(), 0, 0)
        } else {
            (false, Vec::new(), 0, 9)
        }
    }

    /// Deterministic validation for virtual connections: bounds-checks timeouts and token liveness.
    fn conn_set_timeouts(&mut self, conn_tok: u64, read_ms: i64, write_ms: i64) -> (bool, i64) {
        if !(0..=crate::ir::MAX_CONN_TIMEOUT_MS).contains(&read_ms)
            || !(0..=crate::ir::MAX_CONN_TIMEOUT_MS).contains(&write_ms)
        {
            return (false, 22);
        }
        if self.vnet_conns.contains_key(&conn_tok) {
            (true, 0)
        } else {
            (false, 9)
        }
    }

    /// Deterministic: the deadline runs on the virtual clock (`mono_ns`), which `sleep_ms` and
    /// timers advance.
    fn conn_set_deadline(&mut self, conn_tok: u64, ms: i64) -> (bool, i64) {
        if !(0..=crate::ir::MAX_CONN_TIMEOUT_MS).contains(&ms) {
            return (false, 22);
        }
        let now = self.mono_ns;
        let Some(end) = self.vnet_conns.get_mut(&conn_tok) else {
            return (false, 9);
        };
        end.deadline_ns = (ms != 0).then(|| now.saturating_add(ms * 1_000_000));
        (true, 0)
    }

    fn conn_shutdown(&mut self, conn_tok: u64, how: i64) -> (bool, i64) {
        if !(CONN_SHUT_RD..=CONN_SHUT_RDWR).contains(&how) {
            return (false, 22);
        }
        // This host opens no TLS sessions, so no connection is ever busy.
        let Some(end) = self.vnet_conns.get_mut(&conn_tok) else {
            return (false, 9);
        };
        end.shut_rd |= how != CONN_SHUT_WR;
        end.shut_wr |= how != CONN_SHUT_RD;
        (true, 0)
    }

    /// Like `flock(2)`: asking for another mode first drops the lock held, so a refused change
    /// leaves the file unlocked. Waiting here could never end, so it is `EDEADLK` (35).
    fn fs_lock(&mut self, file_tok: u64, mode: i64) -> (bool, i64) {
        if !fs_lock_mode_ok(mode) {
            return (false, 22);
        }
        let want = mode & !FS_LOCK_NONBLOCK;
        let Some(file) = self.vfs_open_files.get_mut(&file_tok) else {
            return (false, 9);
        };
        file.lock = FS_LOCK_UNLOCK;
        let path = file.path.clone();
        let conflict = want != FS_LOCK_UNLOCK
            && self.open_files_anywhere().any(|f| {
                f.path == path
                    && f.lock != FS_LOCK_UNLOCK
                    && !(want == FS_LOCK_SHARED && f.lock == FS_LOCK_SHARED)
            });
        if conflict {
            let waits = (mode & FS_LOCK_NONBLOCK) == 0;
            return (false, if waits { 35 } else { 11 });
        }
        if let Some(file) = self.vfs_open_files.get_mut(&file_tok) {
            file.lock = want;
        }
        (true, 0)
    }

    fn fs_sync_dir(&mut self, root_tok: u64, path: &[u8]) -> (bool, i64) {
        let rel = match self.resolve_vfs_path(root_tok, path, true) {
            Ok(p) => p,
            Err(e) => return (false, e),
        };
        if self.vfs_files.contains_key(&rel) {
            return (false, 20); // ENOTDIR
        }
        if !rel.is_empty() && !self.vfs_dirs.contains(&rel) {
            return (false, 2); // ENOENT
        }
        (true, 0)
    }

    fn fs_list(&mut self, root_tok: u64, path: &[u8]) -> (bool, Vec<u8>, i64) {
        let rel = match self.resolve_vfs_path(root_tok, path, true) {
            Ok(p) => p,
            Err(e) => return (false, Vec::new(), e),
        };
        if !rel.is_empty() {
            if self.vfs_files.contains_key(&rel) {
                return (false, Vec::new(), 20);
            }
            if !self.vfs_dirs.contains(&rel) {
                return (false, Vec::new(), 2);
            }
        }
        let prefix = if rel.is_empty() {
            String::new()
        } else {
            format!("{rel}/")
        };
        let mut names: BTreeSet<Vec<u8>> = BTreeSet::new();
        for key in self
            .vfs_files
            .keys()
            .chain(self.vfs_dirs.iter())
            .chain(self.vfs_symlinks.iter())
        {
            if let Some(rest) = key.strip_prefix(&prefix) {
                if !rest.is_empty() && !rest.contains('/') {
                    names.insert(rest.as_bytes().to_vec());
                }
            }
        }
        let entries: Vec<Vec<u8>> = names.into_iter().collect();
        (true, encode_framed_entries(&entries), 0)
    }

    fn fs_remove(&mut self, root_tok: u64, path: &[u8]) -> (bool, i64) {
        let rel = match self.resolve_vfs_path(root_tok, path, false) {
            Ok(p) => p,
            Err(e) => return (false, e),
        };
        if self.vfs_files.remove(&rel).is_some() {
            return (true, 0);
        }
        if self.vfs_dirs.contains(&rel) {
            let prefix = format!("{rel}/");
            let has_child = self
                .vfs_files
                .keys()
                .chain(self.vfs_dirs.iter())
                .any(|k| k.starts_with(&prefix));
            if has_child {
                return (false, 39); // ENOTEMPTY
            }
            self.vfs_dirs.remove(&rel);
            return (true, 0);
        }
        (false, 2)
    }

    fn fs_rename(&mut self, root_tok: u64, from: &[u8], to: &[u8]) -> (bool, i64) {
        let from_rel = match self.resolve_vfs_path(root_tok, from, false) {
            Ok(p) => p,
            Err(e) => return (false, e),
        };
        let to_rel = match self.resolve_vfs_path(root_tok, to, false) {
            Ok(p) => p,
            Err(e) => return (false, e),
        };
        if let Err(e) = self.vfs_parent_exists(&to_rel) {
            return (false, e);
        }
        if self.vfs_dirs.contains(&to_rel) {
            return (false, 21);
        }
        if let Some(data) = self.vfs_files.remove(&from_rel) {
            self.vfs_files.insert(to_rel, data);
            return (true, 0);
        }
        (false, 2)
    }

    fn fs_mkdir(&mut self, root_tok: u64, path: &[u8]) -> (bool, i64) {
        let rel = match self.resolve_vfs_path(root_tok, path, false) {
            Ok(p) => p,
            Err(e) => return (false, e),
        };
        if let Err(e) = self.vfs_parent_exists(&rel) {
            return (false, e);
        }
        if self.vfs_dirs.contains(&rel) || self.vfs_files.contains_key(&rel) {
            return (false, 17); // EEXIST
        }
        self.vfs_dirs.insert(rel);
        (true, 0)
    }

    fn net_resolve(&mut self, _dns_tok: u64, name: &[u8]) -> (bool, Vec<u8>, i64) {
        if name.contains(&0) {
            return (false, Vec::new(), 22);
        }
        let Ok(host) = std::str::from_utf8(name) else {
            return (false, Vec::new(), 22);
        };
        if host.is_empty() {
            return (false, Vec::new(), 22);
        }
        if let Some(addrs) = self.dns_records.get(host) {
            let entries: Vec<Vec<u8>> = addrs.iter().map(|a| a.as_bytes().to_vec()).collect();
            return (true, encode_framed_entries(&entries), 0);
        }
        if host == "localhost" {
            return (true, encode_framed_entries(&[b"127.0.0.1".to_vec()]), 0);
        }
        (false, Vec::new(), 2)
    }

    fn net_connect(&mut self, _net_tok: u64, host: &[u8], port: i64, new_tok: u64) -> (bool, i64) {
        if host.contains(&0) || port < 1 || port > i64::from(u16::MAX) {
            return (false, 22);
        }
        let Ok(host_str) = std::str::from_utf8(host) else {
            return (false, 22);
        };
        let key = (host_str.to_string(), port as u16);
        let Some(&listener_tok) = self.vnet_ports.get(&key) else {
            return (false, 111); // ECONNREFUSED
        };
        let c2s = self.vnet_pipes.len();
        self.vnet_pipes.push(Vec::new());
        let s2c = self.vnet_pipes.len();
        self.vnet_pipes.push(Vec::new());
        self.vnet_conns.insert(
            new_tok,
            VirtualConnEnd {
                read_queue_id: s2c,
                read_pos: 0,
                write_queue_id: c2s,
                deadline_ns: None,
                shut_rd: false,
                shut_wr: false,
            },
        );
        self.vnet_pending
            .entry(listener_tok)
            .or_default()
            .push_back(VirtualConnEnd {
                read_queue_id: c2s,
                read_pos: 0,
                write_queue_id: s2c,
                deadline_ns: None,
                shut_rd: false,
                shut_wr: false,
            });
        (true, 0)
    }

    fn net_listen(
        &mut self,
        _net_tok: u64,
        host: &[u8],
        port: i64,
        new_tok: u64,
    ) -> (bool, i64, i64) {
        if host.contains(&0) || port < 0 || port > i64::from(u16::MAX) {
            return (false, 0, 22);
        }
        let Ok(host_str) = std::str::from_utf8(host) else {
            return (false, 0, 22);
        };
        let bound_port = if port == 0 {
            if self.vnet_next_ephemeral < 10_000 {
                self.vnet_next_ephemeral = 10_000;
            }
            self.vnet_next_ephemeral += 1;
            self.vnet_next_ephemeral
        } else {
            port as u16
        };
        let key = (host_str.to_string(), bound_port);
        if self.vnet_ports.contains_key(&key) {
            return (false, 0, 98); // EADDRINUSE
        }
        self.vnet_listeners.insert(new_tok, key.clone());
        self.vnet_ports.insert(key, new_tok);
        self.vnet_pending.entry(new_tok).or_default();
        (true, i64::from(bound_port), 0)
    }

    fn net_accept(&mut self, listener_tok: u64, new_tok: u64) -> (bool, i64) {
        let Some(q) = self.vnet_pending.get_mut(&listener_tok) else {
            return (false, 9);
        };
        let Some(conn_end) = q.pop_front() else {
            return (false, 11); // EAGAIN
        };
        self.vnet_conns.insert(new_tok, conn_end);
        (true, 0)
    }

    fn net_restrict(&mut self, _net_tok: u64, policy: &[u8], new_tok: u64) -> (bool, i64) {
        match NetPolicy::parse(policy) {
            Ok(parsed) => {
                self.vnet_policies.insert(new_tok, parsed);
                (true, 0)
            }
            Err(e) => (false, e),
        }
    }

    fn net_scoped_connect(
        &mut self,
        scoped_tok: u64,
        host: &[u8],
        port: i64,
        new_tok: u64,
    ) -> (bool, i64) {
        if host.contains(&0) {
            return (false, 22);
        }
        let Ok(host_str) = std::str::from_utf8(host) else {
            return (false, 22);
        };
        let Some(pol) = self.vnet_policies.get(&scoped_tok) else {
            return (false, 9);
        };
        if !pol.allows(host_str, port) {
            return (false, 13); // EACCES
        }
        self.net_connect(0, host, port, new_tok)
    }

    /// Virtual connections open at once or are refused, so none times out.
    fn net_connect_timeout(
        &mut self,
        net_tok: u64,
        host: &[u8],
        port: i64,
        timeout_ms: i64,
        new_tok: u64,
    ) -> (bool, i64) {
        match check_timed_connect(host, port, timeout_ms) {
            Ok(_) => self.net_connect(net_tok, host, port, new_tok),
            Err(e) => (false, e),
        }
    }

    fn net_scoped_connect_timeout(
        &mut self,
        scoped_tok: u64,
        host: &[u8],
        port: i64,
        timeout_ms: i64,
        new_tok: u64,
    ) -> (bool, i64) {
        match check_timed_connect(host, port, timeout_ms) {
            Ok(_) => self.net_scoped_connect(scoped_tok, host, port, new_tok),
            Err(e) => (false, e),
        }
    }

    fn net_ping(&mut self, _net_tok: u64, host: &[u8], timeout_ms: i64) -> (bool, i64, i64) {
        match check_ping_args(host, timeout_ms) {
            Ok(_) => (false, 0, 38),
            Err(e) => (false, 0, e),
        }
    }

    fn net_scoped_ping(
        &mut self,
        scoped_tok: u64,
        host: &[u8],
        timeout_ms: i64,
    ) -> (bool, i64, i64) {
        let h = match check_ping_args(host, timeout_ms) {
            Ok(h) => h,
            Err(e) => return (false, 0, e),
        };
        let Some(pol) = self.vnet_policies.get(&scoped_tok) else {
            return (false, 0, 9);
        };
        if !pol.allows_host(h) {
            return (false, 0, 13);
        }
        (false, 0, 38)
    }

    fn conn_read(&mut self, conn_tok: u64, max_len: i64) -> (bool, Vec<u8>, i64) {
        if max_len < 0 {
            return (false, Vec::new(), 22);
        }
        let Some(end) = self.vnet_conns.get_mut(&conn_tok) else {
            return (false, Vec::new(), 9);
        };
        if end.expired(self.mono_ns) {
            return (false, Vec::new(), 110);
        }
        if end.shut_rd {
            return (true, Vec::new(), 0);
        }
        let q = &self.vnet_pipes[end.read_queue_id];
        let avail = q.len().saturating_sub(end.read_pos);
        let n = avail.min(max_len as usize);
        let chunk = q[end.read_pos..end.read_pos + n].to_vec();
        end.read_pos += n;
        (true, chunk, 0)
    }

    fn conn_write(&mut self, conn_tok: u64, data: &[u8]) -> (bool, i64) {
        let Some(end) = self.vnet_conns.get(&conn_tok) else {
            return (false, 9);
        };
        if end.expired(self.mono_ns) {
            return (false, 110);
        }
        if end.shut_wr {
            return (false, 32); // EPIPE
        }
        let wid = end.write_queue_id;
        self.vnet_pipes[wid].extend_from_slice(data);
        (true, data.len() as i64)
    }

    fn udp_send(&mut self, _net_tok: u64, host: &[u8], port: i64, data: &[u8]) -> (bool, i64) {
        if host.contains(&0) || port < 1 || port > i64::from(u16::MAX) {
            return (false, 22);
        }
        let Ok(host_str) = std::str::from_utf8(host) else {
            return (false, 22);
        };
        self.udp_sent
            .push((host_str.to_string(), port, data.to_vec()));
        if self.udp_loopback {
            self.udp_inbox
                .push_back((data.to_vec(), host_str.to_string(), port));
        }
        (true, data.len() as i64)
    }

    fn udp_recv(
        &mut self,
        _net_tok: u64,
        bind_host: &[u8],
        bind_port: i64,
        max_len: i64,
        _timeout_ms: i64,
    ) -> (bool, Vec<u8>, Vec<u8>, i64, i64) {
        if bind_host.contains(&0)
            || std::str::from_utf8(bind_host).is_err()
            || bind_port < 0
            || bind_port > i64::from(u16::MAX)
            || max_len < 0
        {
            return (false, Vec::new(), Vec::new(), 0, 22);
        }
        let Some((mut data, peer_h, peer_p)) = self.udp_inbox.pop_front() else {
            return (false, Vec::new(), Vec::new(), 0, 11); // EAGAIN
        };
        if data.len() > max_len as usize {
            data.truncate(max_len as usize);
        }
        (true, data, peer_h.into_bytes(), peer_p, 0)
    }

    fn crypto_random_bytes(&mut self, _rng_tok: u64, len: i64) -> (bool, Vec<u8>, i64) {
        match self.crypto_vault.0.random_bytes(len) {
            Ok(b) => (true, b, 0),
            Err(e) => (false, Vec::new(), e),
        }
    }

    fn crypto_sha256(&mut self, data: &[u8]) -> Vec<u8> {
        self.crypto_vault.0.sha256(data)
    }

    fn crypto_keygen_mldsa87(&mut self, _rng_tok: u64, new_tok: u64) -> (bool, Vec<u8>, i64) {
        match self.crypto_vault.0.keygen_mldsa87(new_tok) {
            Ok(pk) => (true, pk, 0),
            Err(e) => (false, Vec::new(), e),
        }
    }

    fn crypto_sign_mldsa87(&mut self, key_tok: u64, msg: &[u8]) -> (bool, Vec<u8>, i64) {
        match self.crypto_vault.0.sign_mldsa87(key_tok, msg) {
            Ok(sig) => (true, sig, 0),
            Err(e) => (false, Vec::new(), e),
        }
    }

    fn crypto_sign_mldsa87_ctx(
        &mut self,
        key_tok: u64,
        msg: &[u8],
        ctx: &[u8],
    ) -> (bool, Vec<u8>, i64) {
        match self.crypto_vault.0.sign_mldsa87_ctx(key_tok, msg, ctx) {
            Ok(sig) => (true, sig, 0),
            Err(e) => (false, Vec::new(), e),
        }
    }

    fn crypto_verify_mldsa87(&mut self, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        self.crypto_vault.0.verify_mldsa87(pk, msg, sig)
    }

    fn crypto_keygen_ed25519(&mut self, _rng_tok: u64, new_tok: u64) -> (bool, Vec<u8>, i64) {
        match self.crypto_vault.0.keygen_ed25519(new_tok) {
            Ok(pk) => (true, pk, 0),
            Err(e) => (false, Vec::new(), e),
        }
    }

    fn crypto_sign_ed25519(&mut self, key_tok: u64, msg: &[u8]) -> (bool, Vec<u8>, i64) {
        match self.crypto_vault.0.sign_ed25519(key_tok, msg) {
            Ok(sig) => (true, sig, 0),
            Err(e) => (false, Vec::new(), e),
        }
    }

    fn crypto_verify_ed25519(&mut self, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        self.crypto_vault.0.verify_ed25519(pk, msg, sig)
    }

    fn crypto_keygen_aes256gcm(&mut self, _rng_tok: u64, new_tok: u64) -> (bool, i64) {
        match self.crypto_vault.0.keygen_aes256gcm(new_tok) {
            Ok(()) => (true, 0),
            Err(e) => (false, e),
        }
    }

    fn crypto_aead_seal(
        &mut self,
        key_tok: u64,
        nonce_tok: u64,
        aad: &[u8],
        pt: &[u8],
    ) -> (bool, Vec<u8>, i64) {
        match self.crypto_vault.0.aead_seal(key_tok, nonce_tok, aad, pt) {
            Ok(ct) => (true, ct, 0),
            Err(e) => (false, Vec::new(), e),
        }
    }

    fn crypto_aead_open(
        &mut self,
        key_tok: u64,
        aad: &[u8],
        sealed: &[u8],
    ) -> (bool, Vec<u8>, i64) {
        match self.crypto_vault.0.aead_open(key_tok, aad, sealed) {
            Ok(pt) => (true, pt, 0),
            Err(e) => (false, Vec::new(), e),
        }
    }

    fn crypto_keygen_hmac_sha256(&mut self, _rng_tok: u64, new_tok: u64) -> (bool, i64) {
        match self.crypto_vault.0.keygen_hmac_sha256(new_tok) {
            Ok(()) => (true, 0),
            Err(e) => (false, e),
        }
    }

    fn crypto_hmac_sha256_sign(&mut self, key_tok: u64, msg: &[u8]) -> (bool, Vec<u8>, i64) {
        match self.crypto_vault.0.hmac_sha256_sign(key_tok, msg) {
            Ok(tag) => (true, tag, 0),
            Err(e) => (false, Vec::new(), e),
        }
    }

    fn crypto_hmac_sha256_verify(&mut self, key_tok: u64, msg: &[u8], tag: &[u8]) -> bool {
        self.crypto_vault.0.hmac_sha256_verify(key_tok, msg, tag)
    }

    fn crypto_keygen_hmac_sha384(&mut self, _rng_tok: u64, new_tok: u64) -> (bool, i64) {
        host_unit(self.crypto_vault.0.keygen_hmac_sha384(new_tok))
    }

    fn crypto_hmac_sha384_sign(&mut self, key_tok: u64, msg: &[u8]) -> (bool, Vec<u8>, i64) {
        match self.crypto_vault.0.hmac_sha384_sign(key_tok, msg) {
            Ok(tag) => (true, tag, 0),
            Err(e) => (false, Vec::new(), e),
        }
    }

    fn crypto_hmac_sha384_verify(&mut self, key_tok: u64, msg: &[u8], tag: &[u8]) -> bool {
        self.crypto_vault.0.hmac_sha384_verify(key_tok, msg, tag)
    }

    fn crypto_keygen_hmac_sha512(&mut self, _rng_tok: u64, new_tok: u64) -> (bool, i64) {
        host_unit(self.crypto_vault.0.keygen_hmac_sha512(new_tok))
    }

    fn crypto_hmac_sha512_sign(&mut self, key_tok: u64, msg: &[u8]) -> (bool, Vec<u8>, i64) {
        match self.crypto_vault.0.hmac_sha512_sign(key_tok, msg) {
            Ok(tag) => (true, tag, 0),
            Err(e) => (false, Vec::new(), e),
        }
    }

    fn crypto_hmac_sha512_verify(&mut self, key_tok: u64, msg: &[u8], tag: &[u8]) -> bool {
        self.crypto_vault.0.hmac_sha512_verify(key_tok, msg, tag)
    }

    fn crypto_keygen_mlkem1024(&mut self, _rng_tok: u64, new_tok: u64) -> (bool, Vec<u8>, i64) {
        match self.crypto_vault.0.keygen_mlkem1024(new_tok) {
            Ok(ek) => (true, ek, 0),
            Err(e) => (false, Vec::new(), e),
        }
    }

    fn crypto_mlkem1024_encap(
        &mut self,
        _rng_tok: u64,
        new_tok: u64,
        ek: &[u8],
    ) -> (bool, Vec<u8>, i64) {
        match self.crypto_vault.0.mlkem1024_encap(new_tok, ek) {
            Ok(ct) => (true, ct, 0),
            Err(e) => (false, Vec::new(), e),
        }
    }

    fn crypto_mlkem1024_decap(&mut self, key_tok: u64, new_tok: u64, ct: &[u8]) -> (bool, i64) {
        host_unit(self.crypto_vault.0.mlkem1024_decap(key_tok, new_tok, ct))
    }

    fn crypto_hkdf_derive(
        &mut self,
        kind: u8,
        src_tok: u64,
        new_tok: u64,
        salt: &[u8],
        info: &[u8],
    ) -> (bool, i64) {
        let v = &mut self.crypto_vault.0;
        host_unit(match kind {
            HKDF_SHA384_AES256GCM => v.hkdf_sha384_derive_aes256gcm(src_tok, new_tok, salt, info),
            HKDF_SHA384_HMAC_SHA384 => {
                v.hkdf_sha384_derive_hmac_sha384(src_tok, new_tok, salt, info)
            }
            HKDF_SHA512_HMAC_SHA512 => {
                v.hkdf_sha512_derive_hmac_sha512(src_tok, new_tok, salt, info)
            }
            HKDF_SHA384_KDF_SECRET => v.hkdf_sha384_derive_kdf_secret(src_tok, new_tok, salt, info),
            _ => Err(22),
        })
    }

    fn ui_size(&mut self) -> (i64, i64, i64) {
        self.ui.size
    }

    fn ui_set_title(&mut self, title: &str) -> (bool, i64) {
        self.ui.titles.push(title.to_string());
        (true, 0)
    }

    fn ui_measure_text(
        &mut self,
        font_id: u16,
        size_px: u16,
        max_w_px: Option<u32>,
        text: &str,
    ) -> (i64, i64) {
        if !self.ui.fonts.contains(font_id) {
            return (0, 0);
        }
        recording_measure(size_px, max_w_px, text)
    }

    fn ui_present(&mut self, frame: &[u8], cmds: Vec<Cmd>) -> (bool, i64) {
        if let Err(err) = self.ui.fonts.check_draws(&cmds) {
            return (false, err);
        }
        if let Err(err) = self.ui.images.check_draws(&cmds, None) {
            return (false, err);
        }
        self.ui.frames.push(frame.to_vec());
        (true, 0)
    }

    fn ui_image_stat(&mut self, data: &[u8]) -> crate::ui::ImageStat {
        self.ui.images.stat(data)
    }

    fn ui_image_load(&mut self, data: &[u8], max_w: i64, max_h: i64) -> crate::ui::ImageLoad {
        self.ui.images.load(data, max_w, max_h)
    }

    fn ui_image_create(&mut self, w: i64, h: i64, rgba: i64) -> crate::ui::ImageCreate {
        self.ui.images.create(w, h, rgba)
    }

    fn ui_image_encode_png(&mut self, img_id: i64) -> crate::ui::ImageEncode {
        self.ui.images.encode_png(img_id)
    }

    fn ui_image_free(&mut self, img_id: i64) -> (bool, i64) {
        self.ui.images.free(img_id)
    }

    fn ui_image_render(&mut self, img_id: i64, frame: &[u8], cmds: Vec<Cmd>) -> (bool, i64) {
        if let Err(err) = self.ui.fonts.check_draws(&cmds) {
            return (false, err);
        }
        self.ui.images.render(img_id, frame, &cmds)
    }

    fn ui_image_live(&mut self, img_id: u32) -> bool {
        self.ui.images.contains(img_id)
    }

    fn ui_font_load(&mut self, data: &[u8], face_index: u32) -> (i64, i64) {
        self.ui.fonts.load(data, face_index)
    }

    fn ui_font_free(&mut self, font_id: i64) -> (bool, i64) {
        self.ui.fonts.free(font_id)
    }

    fn ui_font_metrics(&mut self, font_id: i64, size_px: u16) -> Result<FontMetrics, i64> {
        self.ui.fonts.metrics(font_id, size_px)
    }

    fn ui_measure_text_fx(
        &mut self,
        font_id: u16,
        size_64: u16,
        max_w_px: Option<f32>,
        text: &str,
    ) -> (i64, i64) {
        if !self.ui.fonts.contains(font_id) {
            return (0, 0);
        }
        recording_measure_fx(size_64, max_w_px, text)
    }

    fn ui_text_advances(&mut self, font_id: i64, size_64: u16, text: &str) -> Result<Vec<u8>, i64> {
        self.ui.fonts.text_advances(font_id, size_64, text)
    }

    fn ui_font_line_metrics(&mut self, font_id: i64, size_64: u16) -> Result<FontLineMetrics, i64> {
        self.ui.fonts.line_metrics(font_id, size_64)
    }

    fn ui_set_fullscreen(&mut self, enabled: bool) -> (bool, i64) {
        if enabled && !self.ui.allow_fullscreen {
            return (false, crate::ui::EACCES);
        }
        self.ui.fullscreen = enabled;
        (true, 0)
    }

    fn clipboard_get(&mut self) -> (bool, String, i64) {
        match &self.clipboard {
            Some(text) if !text.is_empty() => (true, text.clone(), 0),
            _ => (false, String::new(), 2),
        }
    }

    fn clipboard_set(&mut self, text: &str) -> (bool, i64) {
        self.clipboard = Some(text.to_string());
        (true, 0)
    }

    fn trust_count(&mut self) -> i64 {
        self.trust.as_ref().map(|r| r.len() as i64).unwrap_or(0)
    }

    fn trust_lookup(
        &mut self,
        pubkey_sha256: &[u8; 32],
    ) -> (bool, i64, Vec<u8>, String, String, i64) {
        let Some(ring) = &self.trust else {
            return (false, 0, Vec::new(), String::new(), String::new(), 38);
        };
        match ring.lookup(pubkey_sha256) {
            Some(e) => (
                true,
                i64::from(e.alg),
                e.pubkey.clone(),
                e.label.clone(),
                e.roles_csv(),
                0,
            ),
            None => (false, 0, Vec::new(), String::new(), String::new(), 2),
        }
    }

    fn trust_at(&mut self, index: i64) -> (bool, i64, Vec<u8>, [u8; 32], String, String, i64) {
        let Some(ring) = &self.trust else {
            return (
                false,
                0,
                Vec::new(),
                [0u8; 32],
                String::new(),
                String::new(),
                38,
            );
        };
        match ring.at(index) {
            Some(e) => (
                true,
                i64::from(e.alg),
                e.pubkey.clone(),
                e.pubkey_sha256,
                e.label.clone(),
                e.roles_csv(),
                0,
            ),
            None => (
                false,
                0,
                Vec::new(),
                [0u8; 32],
                String::new(),
                String::new(),
                2,
            ),
        }
    }

    fn ui_poll_event(&mut self, timeout_ms: i64) -> UiEvent {
        self.ui.polls.push(timeout_ms);
        self.ui
            .events
            .pop_front()
            .unwrap_or(UiEvent::CloseRequested)
    }

    fn crypto_keygen_ecdsa_p384(&mut self, _rng_tok: u64, new_tok: u64) -> (bool, Vec<u8>, i64) {
        match self.crypto_vault.0.keygen_ecdsa_p384(new_tok) {
            Ok(pk) => (true, pk, 0),
            Err(e) => (false, Vec::new(), e),
        }
    }

    fn crypto_sign_ecdsa_p384(&mut self, key_tok: u64, msg: &[u8]) -> (bool, Vec<u8>, i64) {
        match self.crypto_vault.0.sign_ecdsa_p384(key_tok, msg) {
            Ok(sig) => (true, sig, 0),
            Err(e) => (false, Vec::new(), e),
        }
    }

    fn crypto_key_open(
        &mut self,
        _store_tok: u64,
        new_tok: u64,
        alg: KeyAlg,
        slot: &str,
    ) -> (bool, Vec<u8>, i64) {
        match self
            .crypto_vault
            .0
            .key_open(new_tok, alg.wire_param(), slot)
        {
            Ok(pk) => (true, pk, 0),
            Err(e) => (false, Vec::new(), e),
        }
    }

    fn crypto_key_release(&mut self, alg: KeyAlg, tok: u64) -> (bool, i64) {
        self.closed_tokens.push((ResourceId::Key(alg), tok));
        host_unit(self.crypto_vault.0.release_key(tok, alg.wire_param()))
    }

    // v0.9b channels, sequential: this host never forks, so the calling thread is the only
    // runnable one and a receive that would block can never be woken (`EDEADLK`).

    fn chan_new(&mut self, _sched_tok: u64, tx_tok: u64, rx_tok: u64) -> Result<(), i64> {
        let i = self.chans.len();
        self.chans.push(RecordingChan {
            live_tx: 1,
            live_rx: 1,
            ..RecordingChan::default()
        });
        self.chan_tx.insert(tx_tok, i);
        self.chan_rx.insert(rx_tok, i);
        Ok(())
    }

    fn tx_dup(&mut self, tx_tok: u64, new_tok: u64) -> Result<(), i64> {
        let i = *self.chan_tx.get(&tx_tok).ok_or(9i64)?;
        self.chans[i].live_tx += 1;
        self.chan_tx.insert(new_tok, i);
        Ok(())
    }

    fn rx_dup(&mut self, rx_tok: u64, new_tok: u64) -> Result<(), i64> {
        let i = *self.chan_rx.get(&rx_tok).ok_or(9i64)?;
        self.chans[i].live_rx += 1;
        self.chan_rx.insert(new_tok, i);
        Ok(())
    }

    fn chan_send(&mut self, tx_tok: u64, msg: &[u8]) -> Result<(), i64> {
        let i = *self.chan_tx.get(&tx_tok).ok_or(9i64)?;
        let c = &mut self.chans[i];
        if c.live_rx == 0 {
            return Err(32); // EPIPE
        }
        if c.queue.len() >= RECORDING_CHAN_MAX_MSGS
            || c.bytes.saturating_add(msg.len()) > RECORDING_CHAN_MAX_BYTES
        {
            return Err(105); // ENOBUFS
        }
        c.queue.push_back(msg.to_vec());
        c.bytes += msg.len();
        Ok(())
    }

    fn chan_send_wait(&mut self, tx_tok: u64, msg: &[u8]) -> Result<(), i64> {
        let i = *self.chan_tx.get(&tx_tok).ok_or(9i64)?;
        let c = &self.chans[i];
        if c.live_rx == 0 {
            return Err(32);
        }
        if msg.len() > RECORDING_CHAN_MAX_BYTES {
            return Err(105);
        }
        if c.queue.len() >= RECORDING_CHAN_MAX_MSGS
            || c.bytes.saturating_add(msg.len()) > RECORDING_CHAN_MAX_BYTES
        {
            // Single-threaded: nothing else can drain the queue.
            return Err(35);
        }
        self.chan_send(tx_tok, msg)
    }

    fn chan_recv(&mut self, rx_tok: u64) -> Result<Vec<u8>, i64> {
        let i = *self.chan_rx.get(&rx_tok).ok_or(9i64)?;
        let c = &mut self.chans[i];
        if let Some(m) = c.queue.pop_front() {
            c.bytes -= m.len();
            return Ok(m);
        }
        if c.live_tx == 0 {
            return Err(32); // EPIPE: end of stream
        }
        // A pending timer is a sender the clock will wake: "sleep" until the earliest one on
        // this channel is due, deliver it, and close its `Tx`.
        let due = self
            .timers
            .iter_mut()
            .filter(|t| t.chan == i && !t.fired)
            .min_by_key(|t| t.due_ns);
        let Some(t) = due else {
            return Err(35); // EDEADLK
        };
        t.fired = true;
        let (msg, due_ns) = (t.msg.clone(), t.due_ns);
        self.mono_ns = self.mono_ns.max(due_ns);
        let c = &mut self.chans[i];
        c.live_tx = c.live_tx.saturating_sub(1);
        Ok(msg)
    }

    fn chan_try_recv(&mut self, rx_tok: u64) -> Result<Vec<u8>, i64> {
        let i = *self.chan_rx.get(&rx_tok).ok_or(9i64)?;
        self.rec_fire_due(i);
        let c = &mut self.chans[i];
        let Some(m) = c.queue.pop_front() else {
            return Err(if c.live_tx == 0 { 32 } else { 11 }); // EPIPE / EAGAIN
        };
        c.bytes -= m.len();
        Ok(m)
    }

    fn tx_close(&mut self, tx_tok: u64) -> Result<(), i64> {
        self.rec_close_tx(tx_tok)
    }

    fn rx_close(&mut self, rx_tok: u64) -> Result<(), i64> {
        self.rec_close_rx(rx_tok)
    }

    fn task_failed(&mut self, seq: u64, message: &str) {
        self.task_failures.push((seq, message.to_string()));
    }

    // v0.18: program arguments.

    fn args_count(&mut self, _args_tok: u64) -> i64 {
        i64::try_from(self.args.len()).unwrap_or(i64::MAX)
    }

    fn args_get(&mut self, _args_tok: u64, idx: i64) -> Option<Vec<u8>> {
        if idx < 0 {
            return None;
        }
        self.args.get(idx as usize).cloned()
    }

    fn exit_set(&mut self, _exit_tok: u64, code: i64) -> Result<(), i64> {
        self.exit_code = check_exit_code(code)?;
        Ok(())
    }

    fn exit_code(&self) -> u8 {
        self.exit_code
    }

    // v0.10: environment snapshot and scripted processes (nothing really runs).

    fn env_get(&mut self, _env_tok: u64, name: &[u8]) -> Option<Vec<u8>> {
        self.env.get(name).cloned()
    }

    fn proc_spawn(
        &mut self,
        _proc_tok: u64,
        child_tok: u64,
        exe: &[u8],
        argv: &[u8],
        env: &[u8],
    ) -> Result<(), i64> {
        let (argv, env) = parse_spawn_args(argv, env)?;
        if !exe.starts_with(b"/") {
            return Err(22); // EINVAL: no PATH search
        }
        let (stdout, status) = self.proc_script.get(exe).ok_or(13i64)?.clone();
        self.children.insert(
            child_tok,
            RecordingChild {
                exe: exe.to_vec(),
                argv,
                env,
                stdout: stdout.into(),
                status,
                ..RecordingChild::default()
            },
        );
        Ok(())
    }

    fn child_write(&mut self, child_tok: u64, data: &[u8]) -> Result<i64, i64> {
        let c = self.children.get_mut(&child_tok).ok_or(9i64)?;
        if c.stdin_closed {
            return Err(32); // EPIPE
        }
        c.stdin.extend_from_slice(data);
        Ok(data.len() as i64)
    }

    fn child_close_stdin(&mut self, child_tok: u64) -> Result<(), i64> {
        let c = self.children.get_mut(&child_tok).ok_or(9i64)?;
        c.stdin_closed = true;
        Ok(())
    }

    fn child_read(&mut self, child_tok: u64, max_len: i64) -> Result<Vec<u8>, i64> {
        let c = self.children.get_mut(&child_tok).ok_or(9i64)?;
        if max_len < 0 {
            return Err(22);
        }
        let n = c.stdout.len().min(max_len as usize);
        Ok(c.stdout.drain(..n).collect())
    }

    fn child_kill(&mut self, child_tok: u64) -> Result<(), i64> {
        let c = self.children.get_mut(&child_tok).ok_or(9i64)?;
        if !c.killed {
            c.killed = true;
            c.status = 128 + 9;
            c.stdout.clear();
        }
        Ok(())
    }

    fn child_wait(&mut self, child_tok: u64) -> Result<i64, i64> {
        let c = self.children.remove(&child_tok).ok_or(9i64)?;
        let status = c.status;
        self.reaped_children.push((child_tok, c));
        Ok(status)
    }

    // v0.11 carrying channels and timers, sequential like the `Bytes` channels above.

    fn chan_new_carry(
        &mut self,
        carry: Carry,
        _sched_tok: u64,
        tx_tok: u64,
        rx_tok: u64,
    ) -> Result<(), i64> {
        let i = self.carry_chans.len();
        self.carry_chans.push(RecordingCarryChan {
            carry,
            queue: VecDeque::new(),
            bytes: 0,
            live_tx: 1,
            live_rx: 1,
        });
        self.carry_tx.insert(tx_tok, i);
        self.carry_rx.insert(rx_tok, i);
        Ok(())
    }

    fn tx_dup_carry(&mut self, carry: Carry, tx_tok: u64, new_tok: u64) -> Result<(), i64> {
        let i = self.rec_carry_chan(&self.carry_tx, carry, tx_tok)?;
        self.carry_chans[i].live_tx += 1;
        self.carry_tx.insert(new_tok, i);
        Ok(())
    }

    fn rx_dup_carry(&mut self, carry: Carry, rx_tok: u64, new_tok: u64) -> Result<(), i64> {
        let i = self.rec_carry_chan(&self.carry_rx, carry, rx_tok)?;
        self.carry_chans[i].live_rx += 1;
        self.carry_rx.insert(new_tok, i);
        Ok(())
    }

    fn chan_send_carry(
        &mut self,
        carry: Carry,
        tx_tok: u64,
        msg: &[u8],
        cap_tok: u64,
    ) -> Result<(), i64> {
        let i = self.rec_carry_chan(&self.carry_tx, carry, tx_tok)?;
        let c = &self.carry_chans[i];
        if c.live_rx == 0 {
            return Err(32); // EPIPE
        }
        if c.queue.len() >= RECORDING_CHAN_MAX_MSGS
            || c.bytes.saturating_add(msg.len()) > RECORDING_CHAN_MAX_BYTES
        {
            return Err(105); // ENOBUFS
        }
        let carried = self.rec_take_carried(carry, cap_tok)?;
        let c = &mut self.carry_chans[i];
        c.queue.push_back((msg.to_vec(), carried));
        c.bytes += msg.len();
        Ok(())
    }

    fn chan_recv_carry(&mut self, carry: Carry, rx_tok: u64, new_tok: u64) -> Result<Vec<u8>, i64> {
        let i = self.rec_carry_chan(&self.carry_rx, carry, rx_tok)?;
        let c = &mut self.carry_chans[i];
        let Some((msg, carried)) = c.queue.pop_front() else {
            return Err(if c.live_tx == 0 { 32 } else { 35 }); // EPIPE / EDEADLK
        };
        c.bytes -= msg.len();
        self.rec_install_carried(new_tok, carried);
        Ok(msg)
    }

    fn tx_close_carry(&mut self, carry: Carry, tx_tok: u64) -> Result<(), i64> {
        self.rec_close_carry_tx(carry, tx_tok)
    }

    fn rx_close_carry(&mut self, carry: Carry, rx_tok: u64) -> Result<(), i64> {
        self.rec_close_carry_rx(carry, rx_tok)
    }

    fn chan_send_after(
        &mut self,
        _mono_tok: u64,
        ms: i64,
        msg: &[u8],
        tx_tok: u64,
    ) -> Result<(), i64> {
        if ms < 0 {
            return Err(22); // EINVAL
        }
        // The timer holds the `Tx` (still a live sender) until it fires.
        let chan = self.chan_tx.remove(&tx_tok).ok_or(9i64)?;
        self.timers.push(RecordingTimer {
            chan,
            ms,
            msg: msg.to_vec(),
            due_ns: self.mono_ns.saturating_add(ms.saturating_mul(1_000_000)),
            fired: false,
        });
        Ok(())
    }

    // v0.13 typed channels, sequential like the `Bytes` and carrying channels above.

    fn chan_new_t(
        &mut self,
        ty: &Type,
        _sched_tok: u64,
        tx_tok: u64,
        rx_tok: u64,
    ) -> Result<(), i64> {
        let i = self.typed_chans.len();
        self.typed_chans.push(RecordingTypedChan {
            msg_ty: ty.clone(),
            queue: VecDeque::new(),
            bytes: 0,
            live_tx: 1,
            live_rx: 1,
        });
        self.typed_tx.insert(tx_tok, i);
        self.typed_rx.insert(rx_tok, i);
        Ok(())
    }

    fn tx_dup_t(&mut self, ty: &Type, tx_tok: u64, new_tok: u64) -> Result<(), i64> {
        let i = self.rec_typed_chan(&self.typed_tx, ty, tx_tok)?;
        self.typed_chans[i].live_tx += 1;
        self.typed_tx.insert(new_tok, i);
        Ok(())
    }

    fn rx_dup_t(&mut self, ty: &Type, rx_tok: u64, new_tok: u64) -> Result<(), i64> {
        let i = self.rec_typed_chan(&self.typed_rx, ty, rx_tok)?;
        self.typed_chans[i].live_rx += 1;
        self.typed_rx.insert(new_tok, i);
        Ok(())
    }

    fn chan_send_t(
        &mut self,
        ty: &Type,
        tx_tok: u64,
        msg: &[u8],
        caps: &[(ResourceId, u64)],
    ) -> Result<(), i64> {
        let i = self.rec_typed_chan(&self.typed_tx, ty, tx_tok)?;
        let c = &self.typed_chans[i];
        if c.live_rx == 0 {
            return Err(32); // EPIPE
        }
        if c.queue.len() >= RECORDING_CHAN_MAX_MSGS
            || c.bytes.saturating_add(msg.len()) > RECORDING_CHAN_MAX_BYTES
        {
            return Err(105); // ENOBUFS
        }
        let carried = self.rec_take_typed_caps(caps)?;
        let c = &mut self.typed_chans[i];
        c.queue.push_back((msg.to_vec(), carried));
        c.bytes += msg.len();
        Ok(())
    }

    fn chan_send_wait_t(
        &mut self,
        ty: &Type,
        tx_tok: u64,
        msg: &[u8],
        caps: &[(ResourceId, u64)],
    ) -> Result<(), i64> {
        let i = self.rec_typed_chan(&self.typed_tx, ty, tx_tok)?;
        let c = &self.typed_chans[i];
        if c.live_rx == 0 {
            return Err(32);
        }
        if msg.len() > RECORDING_CHAN_MAX_BYTES {
            return Err(105);
        }
        if c.queue.len() >= RECORDING_CHAN_MAX_MSGS
            || c.bytes.saturating_add(msg.len()) > RECORDING_CHAN_MAX_BYTES
        {
            return Err(35);
        }
        self.chan_send_t(ty, tx_tok, msg, caps)
    }

    fn chan_recv_t(
        &mut self,
        ty: &Type,
        rx_tok: u64,
        fresh_tok: &mut dyn FnMut() -> u64,
    ) -> Result<(Value, Vec<(ResourceId, u64)>), i64> {
        let i = self.rec_typed_chan(&self.typed_rx, ty, rx_tok)?;
        if self.typed_chans[i].queue.is_empty() && self.typed_chans[i].live_tx > 0 {
            // Would block: the world (timers, scripted hardware) may wake it.
            self.rec_pump_typed(i);
        }
        let c = &mut self.typed_chans[i];
        let Some((msg, carried)) = c.queue.pop_front() else {
            return Err(if c.live_tx == 0 { 32 } else { 35 }); // EPIPE / EDEADLK
        };
        c.bytes -= msg.len();
        let caps = self.rec_install_typed_caps(carried, fresh_tok);
        let val = decode_typed_value(ty, &msg, &caps).map_err(|_| 5i64)?; // EIO
        Ok((val, caps))
    }

    fn chan_try_recv_t(
        &mut self,
        ty: &Type,
        rx_tok: u64,
        fresh_tok: &mut dyn FnMut() -> u64,
    ) -> Result<(Value, Vec<(ResourceId, u64)>), i64> {
        let i = self.rec_typed_chan(&self.typed_rx, ty, rx_tok)?;
        self.rec_fire_due_typed(i);
        let c = &self.typed_chans[i];
        if c.queue.is_empty() {
            return Err(if c.live_tx == 0 { 32 } else { 11 }); // EPIPE / EAGAIN
        }
        self.chan_recv_t(ty, rx_tok, fresh_tok)
    }

    fn tx_close_t(&mut self, ty: &Type, tx_tok: u64) -> Result<(), i64> {
        self.rec_close_typed_tx(ty, tx_tok)
    }

    fn rx_close_t(&mut self, ty: &Type, rx_tok: u64) -> Result<(), i64> {
        self.rec_close_typed_rx(ty, rx_tok)
    }

    // v0.14 phase 3: typed event sources over the scripts above.

    fn chan_send_after_t(
        &mut self,
        ty: &Type,
        _mono_tok: u64,
        ms: i64,
        tx_tok: u64,
        arm: u16,
    ) -> Result<(), i64> {
        if ms < 0 {
            return Err(22); // EINVAL
        }
        let chan = self.rec_check_source(ty, tx_tok, arm)?;
        let due_ns = self.mono_ns.saturating_add(ms.saturating_mul(1_000_000));
        self.rec_push_source(chan, tx_tok, arm, RecordingSourceKind::Timer { ms, due_ns });
        Ok(())
    }

    fn gpio_watch_t(
        &mut self,
        ty: &Type,
        pin: u16,
        edge: i64,
        tx_tok: u64,
        arm: u16,
    ) -> Result<(), i64> {
        if !(1..=3).contains(&edge) {
            return Err(22); // EINVAL
        }
        let chan = self.rec_check_source(ty, tx_tok, arm)?;
        let script = self.gpio_script.remove(&pin).unwrap_or_default();
        self.rec_push_source(
            chan,
            tx_tok,
            arm,
            RecordingSourceKind::Gpio { pin, edge, script },
        );
        Ok(())
    }

    fn touch_watch_t(&mut self, ty: &Type, panel: u16, tx_tok: u64, arm: u16) -> Result<(), i64> {
        let chan = self.rec_check_source(ty, tx_tok, arm)?;
        let script = self.touch_script.remove(&panel).unwrap_or_default();
        self.rec_push_source(
            chan,
            tx_tok,
            arm,
            RecordingSourceKind::Touch { panel, script },
        );
        Ok(())
    }

    fn stdin_watch_t(
        &mut self,
        ty: &Type,
        _stdin_tok: u64,
        tx_tok: u64,
        arm: u16,
    ) -> Result<(), i64> {
        let chan = self.rec_check_source(ty, tx_tok, arm)?;
        let mut chunks = std::mem::take(&mut self.stdin_chunks);
        if chunks.is_empty() && self.stdin_pos < self.stdin_buf.len() {
            chunks.push_back(self.stdin_buf[self.stdin_pos..].to_vec());
        }
        // The watcher owns stdin from here on: nothing is left for `stream_read`.
        self.stdin_pos = self.stdin_buf.len();
        self.rec_push_source(chan, tx_tok, arm, RecordingSourceKind::Stdin { chunks });
        Ok(())
    }

    fn reclaim(&mut self, caps: &[(ResourceId, u64)]) {
        for (res, tok) in caps.iter().cloned() {
            match res.clone() {
                ResourceId::TxOf(c) => {
                    let _ = self.rec_close_carry_tx(c, tok);
                }
                ResourceId::RxOf(c) => {
                    let _ = self.rec_close_carry_rx(c, tok);
                }
                ResourceId::TxT(ty) => {
                    let _ = self.rec_close_typed_tx(&ty, tok);
                }
                ResourceId::RxT(ty) => {
                    let _ = self.rec_close_typed_rx(&ty, tok);
                }
                ResourceId::Child => {
                    if let Some(c) = self.children.remove(&tok) {
                        self.reaped_children.push((tok, c));
                    }
                }
                ResourceId::Tx => {
                    let _ = self.rec_close_tx(tok);
                }
                ResourceId::Rx => {
                    let _ = self.rec_close_rx(tok);
                }
                ResourceId::FsRoot => {
                    self.vfs_roots.remove(&tok);
                }
                ResourceId::File => {
                    self.vfs_open_files.remove(&tok);
                }
                ResourceId::NetScoped => {
                    self.vnet_policies.remove(&tok);
                }
                ResourceId::Conn => {
                    self.vnet_conns.remove(&tok);
                }
                ResourceId::Listener => {
                    if let Some(addr) = self.vnet_listeners.remove(&tok) {
                        self.vnet_ports.remove(&addr);
                        self.vnet_pending.remove(&tok);
                    }
                }
                ResourceId::Key(_) => {
                    self.crypto_vault.0.flush_key(tok);
                }
                _ => {}
            }
            self.reclaimed.push((res, tok));
        }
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
    tracker: &mut TokenTracker,
    host: &mut dyn HostEnv,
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
        HostArg::Str(s) => Ok(Value::Str(charged_str(s)?)),
        HostArg::Bytes(b) => Ok(Value::Bytes(charged_bytes(b)?)),
        HostArg::Cap(resource) => {
            let token_id = tracker.alloc_id();
            tracker.mint_live(resource.clone(), token_id);
            host.on_root_cap_minted(resource.clone(), token_id);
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
                minted_fields.push(mint_host_arg(field, field_ty, idx, tracker, host)?);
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
            *actual_tokens
                .entry((resource.clone(), *token_id))
                .or_insert(0) += 1;
        }
        Value::Sum { fields, .. } => {
            for f in fields {
                collect_value_tokens(f, actual_tokens);
            }
        }
        Value::I64(_) | Value::Bool(_) | Value::Str(_) | Value::Bytes(_) | Value::Buf(_) => {}
    }
}

fn value_to_host_result(
    val: Value,
    expected_ty: &Type,
    idx: usize,
) -> Result<HostResult, InterpError> {
    if val.ty() != *expected_ty {
        return Err(InterpError::RuntimeError(format!(
            "result {idx}: expected {expected_ty:?}, got {:?}",
            val.ty()
        )));
    }
    match val {
        Value::I64(v) => Ok(HostResult::I64(v)),
        Value::Bool(v) => Ok(HostResult::Bool(v)),
        Value::Str(s) => Ok(HostResult::Str(s.into_string())),
        Value::Bytes(b) => Ok(HostResult::Bytes(b.into_vec())),
        Value::Buf(_) => Err(InterpError::RuntimeError(format!(
            "result {idx}: Buf cannot cross the program boundary"
        ))),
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
    fuel: u64,
) -> Result<Vec<HostResult>, InterpError> {
    exec_with_limits(prog, args, host, resolver, ExecLimits::fuel_only(fuel))
}

/// Interpreter entry that honors an optional per-isolate memory budget.
pub fn exec_with_limits(
    prog: &CommittedProgram,
    args: Vec<HostArg>,
    host: &mut dyn HostEnv,
    resolver: &dyn SubgraphResolver,
    limits: ExecLimits,
) -> Result<Vec<HostResult>, InterpError> {
    let mut fuel = limits.fuel;
    let budget = limits.max_mem_bytes.map(MemBudget::new);
    let _budget_guard = BudgetGuard::enter(budget.clone());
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

    let mut tracker = TokenTracker::new();
    let mut init_values = Vec::with_capacity(args.len());

    for (idx, (arg, expected_ty)) in args.into_iter().zip(body.args.iter()).enumerate() {
        init_values.push(mint_host_arg(arg, expected_ty, idx, &mut tracker, host)?);
    }

    // v0.9b: detached tasks are threads of this scope; it closes once every task (including
    // tasks spawned by tasks) has finished, after which their hosts join the root's.
    let tasks = TaskState::default();
    let images = crate::bytecode::ImageCache::default();
    let results = std::thread::scope(|scope| {
        let res = eval_region(
            ir,
            SubgraphHash(prog.hash),
            ir.body,
            init_values,
            host,
            RunCx::with_budget(resolver, scope, &tasks, &images, budget.as_ref()),
            &mut tracker,
            &mut fuel,
        );
        host.sched_done();
        res
    });
    tasks.join_into(host);
    let results = results?;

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

    let expected_tokens: BTreeMap<(ResourceId, u64), usize> =
        tracker.live.iter().map(|k| (k.clone(), 1usize)).collect();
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

fn topo_sort_region(
    prog: &crate::ir::Program,
    region_id: RegionId,
) -> Result<Vec<NodeId>, InterpError> {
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

/// Takes a linear `Value::Buf` out of its slot (moving it without copying) and clones
/// all other values. Leaves `None` behind when a `Buf` is moved so a malformed graph
/// reading it twice fails closed.
fn take_or_clone_src(
    region_id: RegionId,
    region_args: &mut [Option<Value>],
    node_outputs: &mut HashMap<NodeId, Vec<Option<Value>>>,
    src: SrcPort,
) -> Result<Value, InterpError> {
    let slot = match src {
        SrcPort::RegionArg(r, idx) => {
            if r != region_id {
                return Err(InterpError::RuntimeError(format!(
                    "cross-region read from {r:?} inside {region_id:?}"
                )));
            }
            region_args.get_mut(idx as usize).ok_or_else(|| {
                InterpError::RuntimeError(format!("invalid region arg {r:?}[{idx}]"))
            })?
        }
        SrcPort::NodeOut(nid, idx) => node_outputs
            .get_mut(&nid)
            .and_then(|outs| outs.get_mut(idx as usize))
            .ok_or_else(|| {
                InterpError::RuntimeError(format!("invalid node output {nid:?}[{idx}]"))
            })?,
    };
    match slot.as_ref() {
        Some(Value::Buf(_)) => Ok(slot.take().unwrap()),
        Some(other) => Ok(other.clone()),
        None => Err(InterpError::RuntimeError(format!(
            "use-after-move of linear value at {src:?}"
        ))),
    }
}

/// Borrowing form of source lookup: same checks and errors, no copy of the value.
fn resolve_src_ref<'v>(
    region_id: RegionId,
    region_args: &'v [Option<Value>],
    node_outputs: &'v HashMap<NodeId, Vec<Option<Value>>>,
    src: SrcPort,
) -> Result<&'v Value, InterpError> {
    let slot = match src {
        SrcPort::RegionArg(r, idx) => {
            if r != region_id {
                return Err(InterpError::RuntimeError(format!(
                    "cross-region read from {r:?} inside {region_id:?}"
                )));
            }
            region_args.get(idx as usize).ok_or_else(|| {
                InterpError::RuntimeError(format!("invalid region arg {r:?}[{idx}]"))
            })?
        }
        SrcPort::NodeOut(nid, idx) => node_outputs
            .get(&nid)
            .and_then(|outs| outs.get(idx as usize))
            .ok_or_else(|| {
                InterpError::RuntimeError(format!("invalid node output {nid:?}[{idx}]"))
            })?,
    };
    slot.as_ref().ok_or_else(|| {
        InterpError::RuntimeError(format!("use-after-move of linear value at {src:?}"))
    })
}

#[allow(clippy::too_many_arguments)]
fn eval_region<'s, 'e>(
    prog: &crate::ir::Program,
    subgraph_hash: SubgraphHash,
    region_id: RegionId,
    args: Vec<Value>,
    host: &mut dyn HostEnv,
    cx: RunCx<'s, 'e>,
    tracker: &mut TokenTracker,
    fuel: &mut u64,
) -> Result<Vec<Value>, InterpError> {
    let _budget_guard = BudgetGuard::enter(cx.budget_arc());
    let resolver = cx.resolver;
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
    let mut region_args: Vec<Option<Value>> = args.into_iter().map(Some).collect();
    let mut node_outputs: HashMap<NodeId, Vec<Option<Value>>> = HashMap::with_capacity(order.len());

    for nid in order {
        let node = prog
            .nodes
            .get(&nid)
            .ok_or_else(|| InterpError::RuntimeError(format!("missing node {nid:?}")))?;
        // BytesLen and BytesAt only read their operand, so they borrow it
        // instead of cloning the whole value.
        let borrowed = match &node.kind {
            NodeKind::PrimOp(
                op @ (PrimOp::BytesAt
                | PrimOp::BytesLen
                | PrimOp::BytesFind
                | PrimOp::BytesFindAny
                | PrimOp::BytesU16Le
                | PrimOp::BytesU32Le
                | PrimOp::BytesU64Le),
            ) if node.inputs.len() == op.input_types().len() => Some(*op),
            _ => None,
        };
        let mut inputs = Vec::with_capacity(node.inputs.len());
        if borrowed.is_none() {
            for &src in &node.inputs {
                inputs.push(take_or_clone_src(
                    region_id,
                    &mut region_args,
                    &mut node_outputs,
                    src,
                )?);
            }
        }

        let outs = match &node.kind {
            NodeKind::Const(lit) => vec![match lit {
                Lit::I64(v) => Value::I64(*v),
                Lit::Bool(v) => Value::Bool(*v),
                Lit::Str(s) => Value::Str(s.as_str().into()),
                Lit::Bytes(b) => Value::Bytes(b.as_slice().into()),
            }],
            NodeKind::PrimOp(op) => match borrowed {
                Some(read_op) => {
                    let refs = node
                        .inputs
                        .iter()
                        .map(|&src| resolve_src_ref(region_id, &region_args, &node_outputs, src))
                        .collect::<Result<Vec<&Value>, _>>()?;
                    eval_bytes_read_op(read_op, &refs, fuel)?
                }
                None => eval_prim_op(*op, inputs, fuel)?,
            },
            NodeKind::BedrockCall(id) => eval_bedrock_call(
                *id,
                subgraph_hash,
                region_id,
                nid,
                &inputs,
                host,
                tracker,
                fuel,
            )?,
            NodeKind::PeriphCall { op, param } => {
                eval_periph_call(*op, *param, &inputs, host, tracker)?
            }
            // v0.9b: task execution lands with the scheduler; the front end is complete.
            NodeKind::Spawn {
                target,
                arg_types,
                effects,
            } => {
                let (target, task_arg_types, effects) = (*target, arg_types.clone(), *effects);
                run_spawn(
                    cx,
                    host,
                    tracker,
                    fuel,
                    inputs,
                    arg_types,
                    move |cx, host, tracker, fuel, args| {
                        let callee =
                            resolve_task_target(cx.resolver, target, &task_arg_types, effects)?;
                        eval_region(
                            &callee.program,
                            target,
                            callee.program.body,
                            args,
                            host,
                            cx,
                            tracker,
                            fuel,
                        )
                        .map_err(|e| e.to_string())
                    },
                )?
            }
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
                    *target,
                    callee.program.body,
                    inputs,
                    host,
                    cx,
                    tracker,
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
                let pred = match inputs.remove(0) {
                    Value::Bool(b) => b,
                    other => {
                        return Err(InterpError::RuntimeError(format!(
                            "Gamma {nid:?} predicate must be Bool, got {other:?}"
                        )));
                    }
                };
                let branch_region = branches[if pred { 1 } else { 0 }];
                let branch_outs = eval_region(
                    prog,
                    subgraph_hash,
                    branch_region,
                    inputs,
                    host,
                    cx,
                    tracker,
                    fuel,
                )?;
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

                    let mut body_results =
                        eval_region(prog, subgraph_hash, *body, state, host, cx, tracker, fuel)?;
                    if body_results.len() != 1 + loop_types.len() {
                        return Err(InterpError::RuntimeError(format!(
                            "Theta {nid:?} body returned {} results, expected {}",
                            body_results.len(),
                            1 + loop_types.len()
                        )));
                    }
                    let cont = match body_results.remove(0) {
                        Value::Bool(b) => b,
                        other => {
                            return Err(InterpError::RuntimeError(format!(
                                "Theta {nid:?} continue bit must be Bool, got {other:?}"
                            )));
                        }
                    };
                    if cont {
                        state = body_results;
                    } else {
                        break body_results;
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
                let mut it = inputs.into_iter();
                let scrut = it.next().unwrap();
                let (tag, fields) = match scrut {
                    Value::Sum {
                        variants: sum_vars,
                        tag,
                        fields,
                    } => {
                        if &sum_vars != variants {
                            return Err(InterpError::RuntimeError(format!(
                                "Match {nid:?} sum type mismatch: expected {variants:?}, got {sum_vars:?}"
                            )));
                        }
                        (tag as usize, fields)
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
                let mut arm_args = fields;
                arm_args.extend(it);
                let arm_outs = eval_region(
                    prog,
                    subgraph_hash,
                    arm_rid,
                    arm_args,
                    host,
                    cx,
                    tracker,
                    fuel,
                )?;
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
            NodeKind::Par {
                branches,
                branch_inputs,
                branch_outputs,
            } => {
                let expected: usize = branch_inputs.iter().map(Vec::len).sum();
                if inputs.len() != expected || branches.len() != branch_inputs.len() {
                    return Err(InterpError::RuntimeError(format!(
                        "Par {nid:?} expected {expected} inputs, got {}",
                        inputs.len()
                    )));
                }
                let mut rest = inputs.into_iter();
                let branch_args: Vec<Vec<Value>> = branch_inputs
                    .iter()
                    .map(|tys| rest.by_ref().take(tys.len()).collect())
                    .collect();
                run_par(
                    host,
                    tracker,
                    fuel,
                    branch_args,
                    || InterpError::OutOfFuel,
                    |i, args, host, tracker, fuel| {
                        let outs = eval_region(
                            prog,
                            subgraph_hash,
                            branches[i],
                            args,
                            host,
                            cx,
                            tracker,
                            fuel,
                        )?;
                        if outs.len() != branch_outputs[i].len() {
                            return Err(InterpError::RuntimeError(format!(
                                "Par {nid:?} branch {i} returned {} outputs, expected {}",
                                outs.len(),
                                branch_outputs[i].len()
                            )));
                        }
                        Ok(outs)
                    },
                )?
            }
            // Nodes run in topological order, so this already happens after its inputs exist.
            NodeKind::Seq { .. } => inputs,
            NodeKind::ChanTyped { op, msg_ty } => {
                eval_chan_typed(*op, msg_ty, &inputs, host, tracker)?
            }
        };

        node_outputs.insert(nid, outs.into_iter().map(Some).collect());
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
        results.push(take_or_clone_src(
            region_id,
            &mut region_args,
            &mut node_outputs,
            src,
        )?);
    }
    Ok(results)
}

fn eval_periph_call(
    op: PeriphOp,
    param: u16,
    inputs: &[Value],
    host: &mut dyn HostEnv,
    tracker: &mut TokenTracker,
) -> Result<Vec<Value>, InterpError> {
    let expected_in = op.input_types(param).len();
    if inputs.len() != expected_in {
        return Err(InterpError::RuntimeError(format!(
            "{} expected {expected_in} inputs, got {}",
            op.name(),
            inputs.len()
        )));
    }
    let res = op.cap(param);
    let token_id = extract_cap(&inputs[0], res.clone(), op.name())?;
    tracker.require_live(res.clone(), token_id)?;
    let cap = Value::Cap {
        resource: res,
        token_id,
    };
    match op {
        PeriphOp::GpioSet => {
            let level = match &inputs[1] {
                Value::Bool(b) => *b,
                other => {
                    return Err(InterpError::RuntimeError(format!(
                        "gpio_set arg 1 expected Bool, got {other:?}"
                    )))
                }
            };
            host.gpio_set(param, level);
            Ok(vec![cap])
        }
        PeriphOp::GpioGet => {
            let level = host.gpio_get(param);
            Ok(vec![cap, Value::Bool(level)])
        }
        PeriphOp::PwmSet => {
            let freq = extract_i64(&inputs[1], "pwm_set", 1)?;
            let duty = extract_i64(&inputs[2], "pwm_set", 2)?;
            let (ok, err) = host.pwm_set(param, freq, duty);
            Ok(vec![cap, Value::Bool(ok), Value::I64(err)])
        }
        PeriphOp::TonePlay => {
            let freq = extract_i64(&inputs[1], "tone_play", 1)?;
            let dur = extract_i64(&inputs[2], "tone_play", 2)?;
            let vol = extract_i64(&inputs[3], "tone_play", 3)?;
            let (ok, err) = host.tone_play(param, freq, dur, vol);
            Ok(vec![cap, Value::Bool(ok), Value::I64(err)])
        }
        PeriphOp::DrawText => {
            let x = extract_i64(&inputs[1], "draw_text", 1)?;
            let y = extract_i64(&inputs[2], "draw_text", 2)?;
            let text = extract_str(&inputs[3], "draw_text", 3)?;
            let style = binaric_embed::TextStyle {
                scale: extract_i64(&inputs[4], "draw_text", 4)?,
                fg: extract_i64(&inputs[5], "draw_text", 5)?,
                bg: extract_i64(&inputs[6], "draw_text", 6)?,
            };
            let (ok, err) = if style.is_valid() && text.len() <= binaric_embed::TEXT_MAX_BYTES {
                host.draw_text(param, x, y, text, style)
            } else {
                (false, ERRNO_EINVAL)
            };
            Ok(vec![cap, Value::Bool(ok), Value::I64(err)])
        }
        PeriphOp::DrawText2 => {
            let x = extract_i64(&inputs[1], "draw_text/2", 1)?;
            let y = extract_i64(&inputs[2], "draw_text/2", 2)?;
            let text = extract_str(&inputs[3], "draw_text/2", 3)?;
            let style = binaric_embed::FontStyle {
                font: extract_i64(&inputs[4], "draw_text/2", 4)?,
                size_px: extract_i64(&inputs[5], "draw_text/2", 5)?,
                fg: extract_i64(&inputs[6], "draw_text/2", 6)?,
                bg: extract_i64(&inputs[7], "draw_text/2", 7)?,
            };
            let (ok, err) = if style.is_valid() && text.len() <= binaric_embed::TEXT_MAX_BYTES {
                host.draw_text_px(param, x, y, text, style)
            } else {
                (false, ERRNO_EINVAL)
            };
            Ok(vec![cap, Value::Bool(ok), Value::I64(err)])
        }
        PeriphOp::FileRead => {
            let name = extract_str(&inputs[1], "file_read", 1)?;
            let offset = extract_i64(&inputs[2], "file_read", 2)?;
            let len = extract_i64(&inputs[3], "file_read", 3)?;
            let (ok, data, err) = if !binaric_embed::is_short_name(name) || offset < 0 || len < 0 {
                (false, Vec::new(), ERRNO_EINVAL)
            } else {
                host.file_read(param, name, offset, len)
            };
            let data = if ok { data } else { Vec::new() };
            Ok(vec![
                cap,
                Value::Bool(ok),
                Value::Bytes(charged_bytes(data)?),
                Value::I64(err),
            ])
        }
        PeriphOp::FileWrite => {
            let name = extract_str(&inputs[1], "file_write", 1)?;
            let data = extract_bytes(&inputs[2], "file_write", 2)?;
            let (ok, err) = if binaric_embed::is_short_name(name) {
                host.file_write(param, name, data)
            } else {
                (false, ERRNO_EINVAL)
            };
            Ok(vec![cap, Value::Bool(ok), Value::I64(err)])
        }
        PeriphOp::FillRect => {
            let x = extract_i64(&inputs[1], "fill_rect", 1)?;
            let y = extract_i64(&inputs[2], "fill_rect", 2)?;
            let w = extract_i64(&inputs[3], "fill_rect", 3)?;
            let h = extract_i64(&inputs[4], "fill_rect", 4)?;
            let c = extract_i64(&inputs[5], "fill_rect", 5)?;
            let (ok, err) = host.fill_rect(param, x, y, w, h, c);
            Ok(vec![cap, Value::Bool(ok), Value::I64(err)])
        }
        PeriphOp::TouchRead => {
            let (ok, count, x, y, err) = host.touch_read(param);
            Ok(vec![
                cap,
                Value::Bool(ok),
                Value::I64(count),
                Value::I64(x),
                Value::I64(y),
                Value::I64(err),
            ])
        }
        PeriphOp::LedWrite => {
            let rgb = extract_bytes(&inputs[1], "led_write", 1)?;
            let (ok, err) = host.led_write(param, rgb);
            Ok(vec![cap, Value::Bool(ok), Value::I64(err)])
        }
        PeriphOp::I2cXfer => {
            let addr = extract_i64(&inputs[1], "i2c_xfer", 1)?;
            let write = extract_bytes(&inputs[2], "i2c_xfer", 2)?;
            let read_len = extract_i64(&inputs[3], "i2c_xfer", 3)?;
            let (ok, data, err) = if read_len < 0 {
                (false, Vec::new(), ERRNO_EINVAL)
            } else {
                host.i2c_xfer(param, addr, write, read_len)
            };
            let data = if ok { data } else { Vec::new() };
            Ok(vec![
                cap,
                Value::Bool(ok),
                Value::Bytes(charged_bytes(data)?),
                Value::I64(err),
            ])
        }
        PeriphOp::SpiXfer => {
            let tx = extract_bytes(&inputs[1], "spi_xfer", 1)?;
            let (ok, rx, err) = host.spi_xfer(param, tx);
            let rx = if ok { rx } else { Vec::new() };
            Ok(vec![
                cap,
                Value::Bool(ok),
                Value::Bytes(charged_bytes(rx)?),
                Value::I64(err),
            ])
        }
    }
}

pub const ERRNO_ENXIO: i64 = 6;
pub const ERRNO_ENOENT: i64 = 2;
pub const ERRNO_EFBIG: i64 = 27;
pub const ERRNO_EINVAL: i64 = 22;
pub const ERRNO_ENOSYS: i64 = 38;
/// Largest simulated I2C read.
/// Longest strip the simulated hosts accept.
pub const LED_SIM_MAX_PIXELS: usize = 1024;
pub const I2C_SIM_MAX_READ: i64 = 4096;

/// One simulated I2C device: a 256-byte register file with an auto-incrementing pointer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I2cRegDevice {
    pub regs: Vec<u8>,
    pub ptr: u8,
}

impl Default for I2cRegDevice {
    fn default() -> Self {
        Self {
            regs: vec![0; 256],
            ptr: 0,
        }
    }
}

/// Deterministic PWM / I2C / SPI bank shared by the simulated hosts, so every engine sees
/// the same semantics:
/// - PWM: `freq_hz > 0` and `0 <= duty_bp <= 10000`, else `EINVAL`.
/// - I2C: 7-bit address; absent device `ENXIO`. The first written byte sets the register
///   pointer, later bytes are stored there; reads return `read_len` bytes from the pointer.
/// - SPI: loopback (`rx == tx`).
/// - Audio: `tone_play` validates its ranges (`EINVAL`) and records `(out, freq, ms, vol)`.
/// - LED strips: `led_write` needs whole pixels, at most `LED_SIM_MAX_PIXELS`; records frames.
/// - Touch: `touch_read` pops `touch_script` (`(count, x, y)` per sample); empty = untouched.
/// - Storage: `file_read` / `file_write` on an in-memory map (names are case-insensitive, as
///   on FAT); files up to `FILE_SIM_MAX_BYTES`.
/// - Displays: `fill_rect` records each call and paints a `DISPLAY_SIM_W` x `DISPLAY_SIM_H`
///   RGB565 framebuffer (allocated on first draw; one shared by all panels), clipped.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PeriphSim {
    /// Simulated storage: `(dir, upper-cased 8.3 name) -> contents`.
    pub files: std::collections::BTreeMap<(u16, String), Vec<u8>>,
    pub rects: Vec<(u16, i64, i64, i64, i64, i64)>,
    /// `draw_text` calls: `(display, x, y, text)`.
    pub texts: Vec<(u16, i64, i64, String)>,
    pub framebuffer: Vec<u16>,
    pub touch_script: std::collections::VecDeque<(i64, i64, i64)>,
    pub pwm: BTreeMap<u16, (i64, i64)>,
    pub tones: Vec<(u16, i64, i64, i64)>,
    pub led_frames: Vec<(u16, Vec<u8>)>,
    pub i2c_devices: BTreeMap<(u16, u8), I2cRegDevice>,
    pub spi_log: Vec<(u16, Vec<u8>)>,
}

pub const FILE_SIM_MAX_BYTES: usize = 64 * 1024;
pub const DISPLAY_SIM_W: i64 = 240;
pub const DISPLAY_SIM_H: i64 = 320;

impl PeriphSim {
    pub fn file_read(
        &mut self,
        dir: u16,
        name: &str,
        offset: i64,
        len: i64,
    ) -> (bool, Vec<u8>, i64) {
        if !binaric_embed::is_short_name(name) || offset < 0 || len < 0 {
            return (false, Vec::new(), ERRNO_EINVAL);
        }
        let Some(file) = self.files.get(&(dir, name.to_ascii_uppercase())) else {
            return (false, Vec::new(), ERRNO_ENOENT);
        };
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(file.len());
        let end = start
            .saturating_add(usize::try_from(len).unwrap_or(usize::MAX))
            .min(file.len());
        (true, file[start..end].to_vec(), 0)
    }

    pub fn file_write(&mut self, dir: u16, name: &str, data: &[u8]) -> (bool, i64) {
        if !binaric_embed::is_short_name(name) {
            return (false, ERRNO_EINVAL);
        }
        if data.len() > FILE_SIM_MAX_BYTES {
            return (false, ERRNO_EFBIG);
        }
        self.files
            .insert((dir, name.to_ascii_uppercase()), data.to_vec());
        (true, 0)
    }

    pub fn draw_text_px(
        &mut self,
        display: u16,
        x: i64,
        y: i64,
        text: &str,
        style: binaric_embed::FontStyle,
    ) -> (bool, i64) {
        if !style.is_valid() || text.len() > binaric_embed::TEXT_MAX_BYTES {
            return (false, ERRNO_EINVAL);
        }
        self.texts.push((display, x, y, text.to_string()));
        let opaque = style.bg >= 0;
        if self.framebuffer.is_empty() {
            self.framebuffer = vec![0; (DISPLAY_SIM_W * DISPLAY_SIM_H) as usize];
        }
        let (fg, bg) = (style.fg as u16, style.bg as u16);
        binaric_embed::text_spans(text, x, y, style.size_px, opaque, |sx, sy, w, alpha| {
            let colour = |current: u16| match alpha {
                0 => bg,
                15 => fg,
                a => binaric_embed::blend565(if opaque { bg } else { current }, fg, a),
            };
            if !(0..DISPLAY_SIM_H).contains(&sy) {
                return;
            }
            for px in sx.max(0)..sx.saturating_add(w).min(DISPLAY_SIM_W) {
                let idx = (sy * DISPLAY_SIM_W + px) as usize;
                self.framebuffer[idx] = colour(self.framebuffer[idx]);
            }
        });
        (true, 0)
    }

    pub fn fill_rect(
        &mut self,
        display: u16,
        x: i64,
        y: i64,
        w: i64,
        h: i64,
        rgb565: i64,
    ) -> (bool, i64) {
        if w < 0 || h < 0 || !(0..=0xFFFF).contains(&rgb565) {
            return (false, ERRNO_EINVAL);
        }
        self.rects.push((display, x, y, w, h, rgb565));
        self.paint(x, y, w, h, rgb565 as u16);
        (true, 0)
    }

    pub fn draw_text(
        &mut self,
        display: u16,
        x: i64,
        y: i64,
        text: &str,
        style: binaric_embed::TextStyle,
    ) -> (bool, i64) {
        if !style.is_valid() || text.len() > binaric_embed::TEXT_MAX_BYTES {
            return (false, ERRNO_EINVAL);
        }
        self.texts.push((display, x, y, text.to_string()));
        binaric_embed::text_runs(text, x, y, style, |rx, ry, rw, rh, c| {
            self.paint(rx, ry, rw, rh, c)
        });
        (true, 0)
    }

    fn paint(&mut self, x: i64, y: i64, w: i64, h: i64, rgb565: u16) {
        if self.framebuffer.is_empty() {
            self.framebuffer = vec![0; (DISPLAY_SIM_W * DISPLAY_SIM_H) as usize];
        }
        let (x0, x1) = (
            x.clamp(0, DISPLAY_SIM_W),
            x.saturating_add(w).clamp(0, DISPLAY_SIM_W),
        );
        let (y0, y1) = (
            y.clamp(0, DISPLAY_SIM_H),
            y.saturating_add(h).clamp(0, DISPLAY_SIM_H),
        );
        for py in y0..y1 {
            let row = (py * DISPLAY_SIM_W) as usize;
            self.framebuffer[row + x0 as usize..row + x1 as usize].fill(rgb565);
        }
    }

    /// The simulated panel's pixel at `(x, y)` (0 before anything is drawn).
    pub fn pixel(&self, x: i64, y: i64) -> u16 {
        if !(0..DISPLAY_SIM_W).contains(&x) || !(0..DISPLAY_SIM_H).contains(&y) {
            return 0;
        }
        self.framebuffer
            .get((y * DISPLAY_SIM_W + x) as usize)
            .copied()
            .unwrap_or(0)
    }

    pub fn touch_read(&mut self, _panel: u16) -> (bool, i64, i64, i64, i64) {
        let (count, x, y) = self.touch_script.pop_front().unwrap_or((0, 0, 0));
        (true, count, x, y, 0)
    }

    pub fn led_write(&mut self, strip: u16, rgb: &[u8]) -> (bool, i64) {
        if !rgb.len().is_multiple_of(3) || rgb.len() / 3 > LED_SIM_MAX_PIXELS {
            return (false, ERRNO_EINVAL);
        }
        self.led_frames.push((strip, rgb.to_vec()));
        (true, 0)
    }

    pub fn tone_play(
        &mut self,
        out: u16,
        freq_hz: i64,
        duration_ms: i64,
        volume_bp: i64,
    ) -> (bool, i64) {
        if !(0..=20_000).contains(&freq_hz)
            || !(0..=10_000).contains(&duration_ms)
            || !(0..=10_000).contains(&volume_bp)
        {
            return (false, ERRNO_EINVAL);
        }
        self.tones.push((out, freq_hz, duration_ms, volume_bp));
        (true, 0)
    }

    pub fn pwm_set(&mut self, ch: u16, freq_hz: i64, duty_bp: i64) -> (bool, i64) {
        if freq_hz <= 0 || !(0..=10_000).contains(&duty_bp) {
            return (false, ERRNO_EINVAL);
        }
        self.pwm.insert(ch, (freq_hz, duty_bp));
        (true, 0)
    }

    pub fn i2c_xfer(
        &mut self,
        bus: u16,
        addr: i64,
        write: &[u8],
        read_len: i64,
    ) -> (bool, Vec<u8>, i64) {
        if !(0..=0x7f).contains(&addr) || !(0..=I2C_SIM_MAX_READ).contains(&read_len) {
            return (false, Vec::new(), ERRNO_EINVAL);
        }
        let Some(dev) = self.i2c_devices.get_mut(&(bus, addr as u8)) else {
            return (false, Vec::new(), ERRNO_ENXIO);
        };
        if let Some((&reg, data)) = write.split_first() {
            dev.ptr = reg;
            for &b in data {
                dev.regs[dev.ptr as usize] = b;
                dev.ptr = dev.ptr.wrapping_add(1);
            }
        }
        let mut out = Vec::with_capacity(read_len as usize);
        for _ in 0..read_len {
            out.push(dev.regs[dev.ptr as usize]);
            dev.ptr = dev.ptr.wrapping_add(1);
        }
        (true, out, 0)
    }

    pub fn spi_xfer(&mut self, dev: u16, tx: &[u8]) -> (bool, Vec<u8>, i64) {
        self.spi_log.push((dev, tx.to_vec()));
        (true, tx.to_vec(), 0)
    }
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

fn extract_bytes<'a>(
    val: &'a Value,
    op_name: &str,
    arg_idx: usize,
) -> Result<&'a [u8], InterpError> {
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

fn make_mint_sum(
    child_res: ResourceId,
    ok: bool,
    child_tok: u64,
    extra_i64: Option<i64>,
    err: i64,
) -> Value {
    let mut v0 = vec![Type::Cap(child_res.clone())];
    if extra_i64.is_some() {
        v0.push(Type::I64);
    }
    let variants = vec![v0, vec![Type::I64]];
    if ok {
        let mut fields = vec![Value::Cap {
            resource: child_res,
            token_id: child_tok,
        }];
        if let Some(v) = extra_i64 {
            fields.push(Value::I64(v));
        }
        Value::Sum {
            variants,
            tag: 0,
            fields,
        }
    } else {
        Value::Sum {
            variants,
            tag: 1,
            fields: vec![Value::I64(err)],
        }
    }
}

fn make_mint_pk_sum(
    child_res: ResourceId,
    ok: bool,
    child_tok: u64,
    pk: Vec<u8>,
    err: i64,
) -> Value {
    let variants = vec![
        vec![Type::Cap(child_res.clone()), Type::Bytes],
        vec![Type::I64],
    ];
    if ok {
        Value::Sum {
            variants,
            tag: 0,
            fields: vec![
                Value::Cap {
                    resource: child_res,
                    token_id: child_tok,
                },
                Value::Bytes(pk.into()),
            ],
        }
    } else {
        Value::Sum {
            variants,
            tag: 1,
            fields: vec![Value::I64(err)],
        }
    }
}

/// v0.19a `hkdf_*` derivation kinds passed to [`HostEnv::crypto_hkdf_derive`].
pub const HKDF_SHA384_AES256GCM: u8 = 0;
pub const HKDF_SHA384_HMAC_SHA384: u8 = 1;
pub const HKDF_SHA512_HMAC_SHA512: u8 = 2;
pub const HKDF_SHA384_KDF_SECRET: u8 = 3;

/// The [`HostEnv::crypto_hkdf_derive`] kind and minted key algorithm for an `hkdf_*` bedrock.
pub fn hkdf_kind(id: BedrockId) -> Option<(u8, KeyAlg)> {
    match id {
        BedrockId::HkdfSha384DeriveAes256Gcm => Some((HKDF_SHA384_AES256GCM, KeyAlg::Aes256Gcm)),
        BedrockId::HkdfSha384DeriveHmacSha384 => {
            Some((HKDF_SHA384_HMAC_SHA384, KeyAlg::HmacSha384))
        }
        BedrockId::HkdfSha512DeriveHmacSha512 => {
            Some((HKDF_SHA512_HMAC_SHA512, KeyAlg::HmacSha512))
        }
        BedrockId::HkdfSha384DeriveKdfSecret => Some((HKDF_SHA384_KDF_SECRET, KeyAlg::KdfSecret)),
        _ => None,
    }
}

/// `Result<(), errno>` from a v0.9b host method as the engines' `(ok, err)` pair.
pub fn host_unit(r: Result<(), i64>) -> (bool, i64) {
    match r {
        Ok(()) => (true, 0),
        Err(e) => (false, e),
    }
}

/// The `child_wait` result (v0.10): tag 0 `(I64 status)` once reaped, else tag 1
/// `(Cap<Child>, I64 err)` handing the cap back.
pub fn make_child_wait_sum(r: Result<i64, i64>, child_tok: u64) -> Value {
    let Type::Sum(variants) = crate::ir::child_wait_sum() else {
        unreachable!("child_wait_sum is a sum")
    };
    match r {
        Ok(status) => Value::Sum {
            variants,
            tag: 0,
            fields: vec![Value::I64(status)],
        },
        Err(e) => Value::Sum {
            variants,
            tag: 1,
            fields: vec![
                Value::Cap {
                    resource: ResourceId::Child,
                    token_id: child_tok,
                },
                Value::I64(e),
            ],
        },
    }
}

/// The `chan_new` result sum: `Sum[(Cap<Tx>, Cap<Rx>), (I64)]`.
pub fn make_chan_sum(ok: bool, tx_tok: u64, rx_tok: u64, err: i64) -> Value {
    let variants = vec![
        vec![Type::Cap(ResourceId::Tx), Type::Cap(ResourceId::Rx)],
        vec![Type::I64],
    ];
    if ok {
        Value::Sum {
            variants,
            tag: 0,
            fields: vec![
                Value::Cap {
                    resource: ResourceId::Tx,
                    token_id: tx_tok,
                },
                Value::Cap {
                    resource: ResourceId::Rx,
                    token_id: rx_tok,
                },
            ],
        }
    } else {
        Value::Sum {
            variants,
            tag: 1,
            fields: vec![Value::I64(err)],
        }
    }
}

/// The result of a v0.11 hand-off (`Hand` law) or carrying close (`Destroy`): on `Ok` the
/// cap leaves the live set and tag 0 is empty; on `Err` tag 1 hands it back with the errno.
fn give_up_sum(
    tracker: &mut TokenTracker,
    res: ResourceId,
    tok: u64,
    r: Result<(), i64>,
) -> Result<Value, InterpError> {
    let variants = vec![vec![], vec![Type::Cap(res.clone()), Type::I64]];
    Ok(match r {
        Ok(()) => {
            tracker.destroy_live(res, tok)?;
            Value::Sum {
                variants,
                tag: 0,
                fields: Vec::new(),
            }
        }
        Err(e) => Value::Sum {
            variants,
            tag: 1,
            fields: vec![
                Value::Cap {
                    resource: res,
                    token_id: tok,
                },
                Value::I64(e),
            ],
        },
    })
}

/// v0.11 carrying channels and `chan_send_after`, shared by interp and BIRC (which hands over
/// the values in its input registers), so both engines have one semantics.
pub fn eval_carry_bedrock(
    id: BedrockId,
    inputs: &[Value],
    host: &mut dyn HostEnv,
    tracker: &mut TokenTracker,
) -> Result<Vec<Value>, InterpError> {
    let name = id.name();
    let want = id.input_types().len();
    if inputs.len() != want {
        return Err(InterpError::RuntimeError(format!(
            "{name} expected {want} inputs, got {}",
            inputs.len()
        )));
    }
    let cap = |resource, token_id| Value::Cap { resource, token_id };
    let take = |tracker: &TokenTracker, idx: usize, res: ResourceId| {
        let tok = extract_cap(&inputs[idx], res.clone(), name)?;
        tracker.require_live(res.clone(), tok)?;
        Ok::<u64, InterpError>(tok)
    };
    let (op, c) = match id {
        BedrockId::ChanSendAfter => {
            let mtok = take(tracker, 0, ResourceId::Mono)?;
            let ms = extract_i64(&inputs[1], name, 1)?;
            let msg = extract_bytes(&inputs[2], name, 2)?;
            let ttok = take(tracker, 3, ResourceId::Tx)?;
            let r = host.chan_send_after(mtok, ms, msg, ttok);
            return Ok(vec![
                cap(ResourceId::Mono, mtok),
                give_up_sum(tracker, ResourceId::Tx, ttok, r)?,
            ]);
        }
        BedrockId::ChanCarry(op, c) => (op, c),
        BedrockId::RxDupOf(c) => {
            let rx_res = ResourceId::RxOf(c);
            let rtok = take(tracker, 0, rx_res.clone())?;
            let new_tok = tracker.alloc_id();
            let (ok, err) = host_unit(host.rx_dup_carry(c, rtok, new_tok));
            if ok {
                tracker.mint_live(rx_res.clone(), new_tok);
            }
            return Ok(vec![
                cap(rx_res.clone(), rtok),
                make_mint_sum(rx_res, ok, new_tok, None, err),
            ]);
        }
        other => {
            return Err(InterpError::RuntimeError(format!(
                "{} is not a carrying-channel contract",
                other.name()
            )))
        }
    };
    let (tx_res, rx_res, f_res) = (ResourceId::TxOf(c), ResourceId::RxOf(c), c.resource());
    match op {
        ChanCarryOp::New => {
            let stok = take(tracker, 0, ResourceId::Sched)?;
            let tx_tok = tracker.alloc_id();
            let rx_tok = tracker.alloc_id();
            let variants = vec![
                vec![Type::Cap(tx_res.clone()), Type::Cap(rx_res.clone())],
                vec![Type::I64],
            ];
            let sum = match host.chan_new_carry(c, stok, tx_tok, rx_tok) {
                Ok(()) => {
                    tracker.mint_live(tx_res.clone(), tx_tok);
                    tracker.mint_live(rx_res.clone(), rx_tok);
                    Value::Sum {
                        variants,
                        tag: 0,
                        fields: vec![cap(tx_res, tx_tok), cap(rx_res, rx_tok)],
                    }
                }
                Err(e) => Value::Sum {
                    variants,
                    tag: 1,
                    fields: vec![Value::I64(e)],
                },
            };
            Ok(vec![cap(ResourceId::Sched, stok), sum])
        }
        ChanCarryOp::TxDup => {
            let ttok = take(tracker, 0, tx_res.clone())?;
            let new_tok = tracker.alloc_id();
            let (ok, err) = host_unit(host.tx_dup_carry(c, ttok, new_tok));
            if ok {
                tracker.mint_live(tx_res.clone(), new_tok);
            }
            Ok(vec![
                cap(tx_res.clone(), ttok),
                make_mint_sum(tx_res, ok, new_tok, None, err),
            ])
        }
        ChanCarryOp::Send => {
            let ttok = take(tracker, 0, tx_res.clone())?;
            let msg = extract_bytes(&inputs[1], name, 1)?;
            let gtok = take(tracker, 2, f_res.clone())?;
            let r = host.chan_send_carry(c, ttok, msg, gtok);
            Ok(vec![
                cap(tx_res, ttok),
                give_up_sum(tracker, f_res, gtok, r)?,
            ])
        }
        ChanCarryOp::Recv => {
            let rtok = take(tracker, 0, rx_res.clone())?;
            let new_tok = tracker.alloc_id();
            let Type::Sum(variants) = crate::ir::carry_recv_sum(c) else {
                unreachable!("carry_recv_sum is a sum")
            };
            let sum = match host.chan_recv_carry(c, rtok, new_tok) {
                Ok(msg) => {
                    tracker.mint_live(f_res.clone(), new_tok);
                    Value::Sum {
                        variants,
                        tag: 0,
                        fields: vec![Value::Bytes(charged_bytes(msg)?), cap(f_res, new_tok)],
                    }
                }
                Err(e) => Value::Sum {
                    variants,
                    tag: 1,
                    fields: vec![Value::I64(e)],
                },
            };
            Ok(vec![cap(rx_res, rtok), sum])
        }
        ChanCarryOp::TxClose => {
            let ttok = take(tracker, 0, tx_res.clone())?;
            let r = host.tx_close_carry(c, ttok);
            Ok(vec![give_up_sum(tracker, tx_res, ttok, r)?])
        }
        ChanCarryOp::RxClose => {
            let rtok = take(tracker, 0, rx_res.clone())?;
            let r = host.rx_close_carry(c, rtok);
            Ok(vec![give_up_sum(tracker, rx_res, rtok, r)?])
        }
    }
}

/// v0.13 typed channels, shared by interp (BIRC defers to step 5). The message value moves
/// through the host as `(bytes, caps)` (see the codec above); `Cap<Tx<T>>`/`Cap<Rx<T>>` ends
/// themselves are tokens in the engine, so the host only ever sees their token ids.
pub fn eval_chan_typed(
    op: ChanTypedOp,
    msg_ty: &Type,
    inputs: &[Value],
    host: &mut dyn HostEnv,
    tracker: &mut TokenTracker,
) -> Result<Vec<Value>, InterpError> {
    let name = op.name();
    let want = crate::ir::chan_typed_input_types(op, msg_ty).len();
    if inputs.len() != want {
        return Err(InterpError::RuntimeError(format!(
            "{name} expected {want} inputs, got {}",
            inputs.len()
        )));
    }
    let cap = |resource, token_id| Value::Cap { resource, token_id };
    let take = |tracker: &TokenTracker, idx: usize, res: ResourceId| {
        let tok = extract_cap(&inputs[idx], res.clone(), name)?;
        tracker.require_live(res.clone(), tok)?;
        Ok::<u64, InterpError>(tok)
    };
    let tx_res = ResourceId::TxT(Box::new(msg_ty.clone()));
    let rx_res = ResourceId::RxT(Box::new(msg_ty.clone()));
    let linear = msg_ty.is_linear();

    match op {
        ChanTypedOp::ChanNewT => {
            let stok = take(tracker, 0, ResourceId::Sched)?;
            let tx_tok = tracker.alloc_id();
            let rx_tok = tracker.alloc_id();
            let variants = vec![
                vec![Type::Cap(tx_res.clone()), Type::Cap(rx_res.clone())],
                vec![Type::I64],
            ];
            let sum = match host.chan_new_t(msg_ty, stok, tx_tok, rx_tok) {
                Ok(()) => {
                    tracker.mint_live(tx_res.clone(), tx_tok);
                    tracker.mint_live(rx_res.clone(), rx_tok);
                    Value::Sum {
                        variants,
                        tag: 0,
                        fields: vec![cap(tx_res, tx_tok), cap(rx_res, rx_tok)],
                    }
                }
                Err(e) => Value::Sum {
                    variants,
                    tag: 1,
                    fields: vec![Value::I64(e)],
                },
            };
            Ok(vec![cap(ResourceId::Sched, stok), sum])
        }
        ChanTypedOp::TxDupT => {
            let ttok = take(tracker, 0, tx_res.clone())?;
            let new_tok = tracker.alloc_id();
            let (ok, err) = host_unit(host.tx_dup_t(msg_ty, ttok, new_tok));
            if ok {
                tracker.mint_live(tx_res.clone(), new_tok);
            }
            Ok(vec![
                cap(tx_res.clone(), ttok),
                make_mint_sum(tx_res, ok, new_tok, None, err),
            ])
        }
        ChanTypedOp::RxDupT => {
            let rtok = take(tracker, 0, rx_res.clone())?;
            let new_tok = tracker.alloc_id();
            let (ok, err) = host_unit(host.rx_dup_t(msg_ty, rtok, new_tok));
            if ok {
                tracker.mint_live(rx_res.clone(), new_tok);
            }
            Ok(vec![
                cap(rx_res.clone(), rtok),
                make_mint_sum(rx_res, ok, new_tok, None, err),
            ])
        }
        ChanTypedOp::ChanSendT | ChanTypedOp::ChanSendWaitT => {
            let ttok = take(tracker, 0, tx_res.clone())?;
            let msg = &inputs[1];
            let (bytes, caps) = encode_typed_value(msg_ty, msg)?;
            let r = if op == ChanTypedOp::ChanSendWaitT {
                host.chan_send_wait_t(msg_ty, ttok, &bytes, &caps)
            } else {
                host.chan_send_t(msg_ty, ttok, &bytes, &caps)
            };
            if linear {
                // `Hand { keep Tx<T>, give T }`: on success the message's caps leave the
                // live set; on failure the host moved nothing and the message comes back.
                let variants = vec![vec![], vec![msg_ty.clone(), Type::I64]];
                let sum = match r {
                    Ok(()) => {
                        let mut moved = Vec::new();
                        collect_caps(msg, &mut moved);
                        for (res, tok) in moved {
                            tracker.destroy_live(res, tok)?;
                        }
                        Value::Sum {
                            variants,
                            tag: 0,
                            fields: Vec::new(),
                        }
                    }
                    Err(e) => Value::Sum {
                        variants,
                        tag: 1,
                        fields: vec![msg.clone(), Value::I64(e)],
                    },
                };
                Ok(vec![cap(tx_res, ttok), sum])
            } else {
                let (ok, err) = host_unit(r);
                Ok(vec![cap(tx_res, ttok), Value::Bool(ok), Value::I64(err)])
            }
        }
        ChanTypedOp::ChanRecvT | ChanTypedOp::ChanTryRecvT => {
            let rtok = take(tracker, 0, rx_res.clone())?;
            let mut fresh = || tracker.alloc_id();
            let got = if op == ChanTypedOp::ChanRecvT {
                host.chan_recv_t(msg_ty, rtok, &mut fresh)
            } else {
                host.chan_try_recv_t(msg_ty, rtok, &mut fresh)
            };
            if linear {
                // `MintDerived { Rx<T> -> T }`: a fresh message value is minted, its caps
                // allocated by the engine's counter via `fresh_tok`.
                let variants = vec![vec![msg_ty.clone()], vec![Type::I64]];
                let sum = match got {
                    Ok((val, minted)) => {
                        for (res, tok) in minted {
                            tracker.mint_live(res, tok);
                        }
                        Value::Sum {
                            variants,
                            tag: 0,
                            fields: vec![val],
                        }
                    }
                    Err(e) => Value::Sum {
                        variants,
                        tag: 1,
                        fields: vec![Value::I64(e)],
                    },
                };
                Ok(vec![cap(rx_res, rtok), sum])
            } else {
                // `Preserve`: `(Rx<T>, Bool ok, T, I64 err)`; on failure a placeholder value.
                let (ok, val, err) = match got {
                    Ok((val, minted)) => {
                        debug_assert!(minted.is_empty(), "copy message must carry no caps");
                        (true, val, 0)
                    }
                    Err(e) => (false, default_value(msg_ty), e),
                };
                Ok(vec![
                    cap(rx_res, rtok),
                    Value::Bool(ok),
                    val,
                    Value::I64(err),
                ])
            }
        }
        ChanTypedOp::TxCloseT => {
            let ttok = take(tracker, 0, tx_res.clone())?;
            let r = host.tx_close_t(msg_ty, ttok);
            Ok(vec![give_up_sum(tracker, tx_res, ttok, r)?])
        }
        ChanTypedOp::RxCloseT => {
            let rtok = take(tracker, 0, rx_res.clone())?;
            let r = host.rx_close_t(msg_ty, rtok);
            Ok(vec![give_up_sum(tracker, rx_res, rtok, r)?])
        }
        // v0.15 total closes: the end is dropped on every path, the result is `(Bool, I64)`.
        ChanTypedOp::TxCloseTotalT => {
            let ttok = take(tracker, 0, tx_res.clone())?;
            let (ok, err) = host_unit(host.tx_close_t(msg_ty, ttok));
            tracker.destroy_live(tx_res, ttok)?;
            Ok(vec![Value::Bool(ok), Value::I64(err)])
        }
        ChanTypedOp::RxCloseTotalT => {
            let rtok = take(tracker, 0, rx_res.clone())?;
            let (ok, err) = host_unit(host.rx_close_t(msg_ty, rtok));
            tracker.destroy_live(rx_res, rtok)?;
            Ok(vec![Value::Bool(ok), Value::I64(err)])
        }
        // v0.14 phase 3: `Hand { keep <source cap>, give Tx<T> }`. The host owns the `Tx` only
        // on `Ok`; `give_up_sum` takes it out of the live set then, and hands it back (same
        // token) on `Err`, so a refused watcher never loses the sender.
        ChanTypedOp::ChanSendAfterT { arm } => {
            let mtok = take(tracker, 0, ResourceId::Mono)?;
            let ms = extract_i64(&inputs[1], name, 1)?;
            let ttok = take(tracker, 2, tx_res.clone())?;
            let r = host.chan_send_after_t(msg_ty, mtok, ms, ttok, arm);
            Ok(vec![
                cap(ResourceId::Mono, mtok),
                give_up_sum(tracker, tx_res, ttok, r)?,
            ])
        }
        ChanTypedOp::GpioWatchT { arm, pin } => {
            let ptok = take(tracker, 0, ResourceId::Pin(pin))?;
            let edge = extract_i64(&inputs[1], name, 1)?;
            let ttok = take(tracker, 2, tx_res.clone())?;
            let r = host.gpio_watch_t(msg_ty, pin, edge, ttok, arm);
            Ok(vec![
                cap(ResourceId::Pin(pin), ptok),
                give_up_sum(tracker, tx_res, ttok, r)?,
            ])
        }
        ChanTypedOp::TouchWatchT { arm, panel } => {
            let ptok = take(tracker, 0, ResourceId::Touch(panel))?;
            let ttok = take(tracker, 1, tx_res.clone())?;
            let r = host.touch_watch_t(msg_ty, panel, ttok, arm);
            Ok(vec![
                cap(ResourceId::Touch(panel), ptok),
                give_up_sum(tracker, tx_res, ttok, r)?,
            ])
        }
        ChanTypedOp::StdinWatchT { arm } => {
            let stok = take(tracker, 0, ResourceId::Stdin)?;
            let ttok = take(tracker, 1, tx_res.clone())?;
            let r = host.stdin_watch_t(msg_ty, stok, ttok, arm);
            Ok(vec![
                cap(ResourceId::Stdin, stok),
                give_up_sum(tracker, tx_res, ttok, r)?,
            ])
        }
    }
}

/// v0.15 total destructors (`*_close/2`, `key_destroy_*/2`), shared by the interpreter and the
/// BIRC VM: the host releases the resource (it never keeps it on failure), the cap leaves the
/// live set on every path, and the result is `(Bool ok, I64 err)`.
pub fn eval_total_close(
    which: TotalClose,
    inputs: &[Value],
    host: &mut dyn HostEnv,
    tracker: &mut TokenTracker,
) -> Result<Vec<Value>, InterpError> {
    let name = which.name();
    if inputs.len() != 1 {
        return Err(InterpError::RuntimeError(format!(
            "{name} expected 1 input, got {}",
            inputs.len()
        )));
    }
    let target = which.target();
    let tok = extract_cap(&inputs[0], target.clone(), name)?;
    tracker.require_live(target.clone(), tok)?;
    let (ok, err) = match which {
        TotalClose::Tx => host_unit(host.tx_close(tok)),
        TotalClose::Rx => host_unit(host.rx_close(tok)),
        TotalClose::CarryTx(c) => host_unit(host.tx_close_carry(c, tok)),
        TotalClose::CarryRx(c) => host_unit(host.rx_close_carry(c, tok)),
        _ => host.cap_close_total(target.clone(), tok),
    };
    tracker.destroy_live(target, tok)?;
    Ok(vec![Value::Bool(ok), Value::I64(err)])
}

/// A direct `DestroyTotal` bedrock (`key_destroy_*/2` of v0.19a): the cap is released on every
/// path, then `(ok, err)` is reported.
fn eval_destroy_total(
    target: ResourceId,
    name: &str,
    inputs: &[Value],
    host: &mut dyn HostEnv,
    tracker: &mut TokenTracker,
) -> Result<Vec<Value>, InterpError> {
    if inputs.len() != 1 {
        return Err(InterpError::RuntimeError(format!(
            "{name} expected 1 input, got {}",
            inputs.len()
        )));
    }
    let tok = extract_cap(&inputs[0], target.clone(), name)?;
    tracker.require_live(target.clone(), tok)?;
    let (ok, err) = host.cap_close_total(target.clone(), tok);
    tracker.destroy_live(target, tok)?;
    Ok(vec![Value::Bool(ok), Value::I64(err)])
}

fn eval_destroy_bedrock(
    target_res: ResourceId,
    op_name: &str,
    inputs: &[Value],
    host: &mut dyn HostEnv,
    tracker: &mut TokenTracker,
) -> Result<Vec<Value>, InterpError> {
    if inputs.len() != 1 {
        return Err(InterpError::RuntimeError(format!(
            "{op_name} expected 1 input, got {}",
            inputs.len()
        )));
    }
    let tok = extract_cap(&inputs[0], target_res.clone(), op_name)?;
    tracker.require_live(target_res.clone(), tok)?;
    // v0.9b channel ends close through their own host methods.
    let (ok, err) = match target_res.clone() {
        ResourceId::Tx => host_unit(host.tx_close(tok)),
        ResourceId::Rx => host_unit(host.rx_close(tok)),
        _ => host.cap_close(target_res.clone(), tok),
    };
    let variants = vec![vec![], vec![Type::Cap(target_res.clone()), Type::I64]];
    let res = if ok {
        tracker.destroy_live(target_res, tok)?;
        Value::Sum {
            variants,
            tag: 0,
            fields: Vec::new(),
        }
    } else {
        Value::Sum {
            variants,
            tag: 1,
            fields: vec![
                Value::Cap {
                    resource: target_res,
                    token_id: tok,
                },
                Value::I64(err),
            ],
        }
    };
    Ok(vec![res])
}

#[allow(clippy::too_many_arguments)]
fn eval_bedrock_call(
    id: BedrockId,
    subgraph_hash: SubgraphHash,
    region_id: RegionId,
    node_id: NodeId,
    inputs: &[Value],
    host: &mut dyn HostEnv,
    tracker: &mut TokenTracker,
    fuel: &mut u64,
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
                Value::Str(charged_str(val)?),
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
                Value::Bytes(charged_bytes(data)?),
                Value::I64(err),
            ])
        }
        BedrockId::TraceEmit => {
            if inputs.len() != 3 {
                return Err(InterpError::RuntimeError(format!(
                    "TraceEmit expected 3 inputs, got {}",
                    inputs.len()
                )));
            }
            let token_id = extract_cap(&inputs[0], ResourceId::Log, "TraceEmit")?;
            tracker.require_live(ResourceId::Log, token_id)?;
            let level = extract_i64(&inputs[1], "TraceEmit", 1)?;
            let msg = extract_bytes(&inputs[2], "TraceEmit", 2)?.to_vec();
            host.trace_emit(TraceRecord {
                subgraph: subgraph_hash,
                region: region_id.0,
                node: node_id.0,
                level,
                msg,
            });
            Ok(vec![Value::Cap {
                resource: ResourceId::Log,
                token_id,
            }])
        }
        BedrockId::StreamClose => {
            eval_destroy_bedrock(ResourceId::Stdout, "StreamClose", inputs, host, tracker)
        }
        BedrockId::StdinClose => {
            eval_destroy_bedrock(ResourceId::Stdin, "StdinClose", inputs, host, tracker)
        }
        BedrockId::StderrClose => {
            eval_destroy_bedrock(ResourceId::Stderr, "StderrClose", inputs, host, tracker)
        }
        BedrockId::FsRootClose => {
            eval_destroy_bedrock(ResourceId::FsRoot, "FsRootClose", inputs, host, tracker)
        }
        BedrockId::FsClose => {
            eval_destroy_bedrock(ResourceId::File, "FsClose", inputs, host, tracker)
        }
        BedrockId::NetScopedClose => eval_destroy_bedrock(
            ResourceId::NetScoped,
            "NetScopedClose",
            inputs,
            host,
            tracker,
        ),
        BedrockId::ConnClose => {
            eval_destroy_bedrock(ResourceId::Conn, "ConnClose", inputs, host, tracker)
        }
        BedrockId::TlsClose => {
            eval_destroy_bedrock(ResourceId::Tls, "TlsClose", inputs, host, tracker)
        }
        BedrockId::TxClose => {
            eval_destroy_bedrock(ResourceId::Tx, "TxClose", inputs, host, tracker)
        }
        BedrockId::RxClose => {
            eval_destroy_bedrock(ResourceId::Rx, "RxClose", inputs, host, tracker)
        }
        BedrockId::ExitSet => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(
                    "ExitSet expected 2 inputs".into(),
                ));
            }
            let tok = extract_cap(&inputs[0], ResourceId::Exit, "ExitSet")?;
            tracker.require_live(ResourceId::Exit, tok)?;
            let code = extract_i64(&inputs[1], "ExitSet", 1)?;
            let (ok, err) = host_unit(host.exit_set(tok, code));
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Exit,
                    token_id: tok,
                },
                Value::Bool(ok),
                Value::I64(err),
            ])
        }
        BedrockId::ArgsCount => {
            if inputs.len() != 1 {
                return Err(InterpError::RuntimeError(
                    "ArgsCount expected 1 input".into(),
                ));
            }
            let tok = extract_cap(&inputs[0], ResourceId::Args, "ArgsCount")?;
            tracker.require_live(ResourceId::Args, tok)?;
            let n = host.args_count(tok);
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Args,
                    token_id: tok,
                },
                Value::I64(n),
            ])
        }
        BedrockId::ArgsGet => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(
                    "ArgsGet expected 2 inputs".into(),
                ));
            }
            let tok = extract_cap(&inputs[0], ResourceId::Args, "ArgsGet")?;
            tracker.require_live(ResourceId::Args, tok)?;
            let idx = extract_i64(&inputs[1], "ArgsGet", 1)?;
            let value = host.args_get(tok, idx);
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Args,
                    token_id: tok,
                },
                Value::Bool(value.is_some()),
                Value::Bytes(charged_bytes(value.unwrap_or_default())?),
            ])
        }
        BedrockId::EnvGet => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError("EnvGet expected 2 inputs".into()));
            }
            let etok = extract_cap(&inputs[0], ResourceId::Env, "EnvGet")?;
            tracker.require_live(ResourceId::Env, etok)?;
            let name = extract_bytes(&inputs[1], "EnvGet", 1)?;
            let value = host.env_get(etok, name);
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Env,
                    token_id: etok,
                },
                Value::Bool(value.is_some()),
                Value::Bytes(charged_bytes(value.unwrap_or_default())?),
            ])
        }
        BedrockId::ProcSpawn => {
            if inputs.len() != 4 {
                return Err(InterpError::RuntimeError(
                    "ProcSpawn expected 4 inputs".into(),
                ));
            }
            let ptok = extract_cap(&inputs[0], ResourceId::Proc, "ProcSpawn")?;
            tracker.require_live(ResourceId::Proc, ptok)?;
            let exe = extract_bytes(&inputs[1], "ProcSpawn", 1)?;
            let argv = extract_bytes(&inputs[2], "ProcSpawn", 2)?;
            let env = extract_bytes(&inputs[3], "ProcSpawn", 3)?;
            let ctok = tracker.alloc_id();
            let (ok, err) = host_unit(host.proc_spawn(ptok, ctok, exe, argv, env));
            if ok {
                tracker.mint_live(ResourceId::Child, ctok);
            }
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Proc,
                    token_id: ptok,
                },
                make_mint_sum(ResourceId::Child, ok, ctok, None, err),
            ])
        }
        BedrockId::ChildWrite | BedrockId::ChildCloseStdin | BedrockId::ChildKill => {
            let name = id.name();
            let want = id.input_types().len();
            if inputs.len() != want {
                return Err(InterpError::RuntimeError(format!(
                    "{name} expected {want} inputs"
                )));
            }
            let ctok = extract_cap(&inputs[0], ResourceId::Child, name)?;
            tracker.require_live(ResourceId::Child, ctok)?;
            let r = match id {
                BedrockId::ChildWrite => {
                    host.child_write(ctok, extract_bytes(&inputs[1], name, 1)?)
                }
                BedrockId::ChildCloseStdin => host.child_close_stdin(ctok).map(|()| 0),
                _ => host.child_kill(ctok).map(|()| 0),
            };
            let (ok, n_or_err) = match r {
                Ok(n) => (true, n),
                Err(e) => (false, e),
            };
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Child,
                    token_id: ctok,
                },
                Value::Bool(ok),
                Value::I64(n_or_err),
            ])
        }
        BedrockId::ChildRead => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(
                    "ChildRead expected 2 inputs".into(),
                ));
            }
            let ctok = extract_cap(&inputs[0], ResourceId::Child, "ChildRead")?;
            tracker.require_live(ResourceId::Child, ctok)?;
            let max_len = extract_i64(&inputs[1], "ChildRead", 1)?;
            let (ok, data, err) = match host.child_read(ctok, max_len) {
                Ok(d) => (true, d, 0),
                Err(e) => (false, Vec::new(), e),
            };
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Child,
                    token_id: ctok,
                },
                Value::Bool(ok),
                Value::Bytes(charged_bytes(data)?),
                Value::I64(err),
            ])
        }
        BedrockId::ChildWait => {
            if inputs.len() != 1 {
                return Err(InterpError::RuntimeError(
                    "ChildWait expected 1 input".into(),
                ));
            }
            let ctok = extract_cap(&inputs[0], ResourceId::Child, "ChildWait")?;
            tracker.require_live(ResourceId::Child, ctok)?;
            let r = host.child_wait(ctok);
            if r.is_ok() {
                tracker.destroy_live(ResourceId::Child, ctok)?;
            }
            Ok(vec![make_child_wait_sum(r, ctok)])
        }
        BedrockId::Total(which) => eval_total_close(which, inputs, host, tracker),
        BedrockId::ChanSendAfter | BedrockId::ChanCarry(..) | BedrockId::RxDupOf(..) => {
            eval_carry_bedrock(id, inputs, host, tracker)
        }
        BedrockId::ChanNew => {
            if inputs.len() != 1 {
                return Err(InterpError::RuntimeError("ChanNew expected 1 input".into()));
            }
            let stok = extract_cap(&inputs[0], ResourceId::Sched, "ChanNew")?;
            tracker.require_live(ResourceId::Sched, stok)?;
            let tx_tok = tracker.alloc_id();
            let rx_tok = tracker.alloc_id();
            let (ok, err) = host_unit(host.chan_new(stok, tx_tok, rx_tok));
            if ok {
                tracker.mint_live(ResourceId::Tx, tx_tok);
                tracker.mint_live(ResourceId::Rx, rx_tok);
            }
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Sched,
                    token_id: stok,
                },
                make_chan_sum(ok, tx_tok, rx_tok, err),
            ])
        }
        BedrockId::TxDup => {
            if inputs.len() != 1 {
                return Err(InterpError::RuntimeError("TxDup expected 1 input".into()));
            }
            let ttok = extract_cap(&inputs[0], ResourceId::Tx, "TxDup")?;
            tracker.require_live(ResourceId::Tx, ttok)?;
            let new_tok = tracker.alloc_id();
            let (ok, err) = host_unit(host.tx_dup(ttok, new_tok));
            if ok {
                tracker.mint_live(ResourceId::Tx, new_tok);
            }
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Tx,
                    token_id: ttok,
                },
                make_mint_sum(ResourceId::Tx, ok, new_tok, None, err),
            ])
        }
        BedrockId::RxDup => {
            if inputs.len() != 1 {
                return Err(InterpError::RuntimeError("RxDup expected 1 input".into()));
            }
            let rtok = extract_cap(&inputs[0], ResourceId::Rx, "RxDup")?;
            tracker.require_live(ResourceId::Rx, rtok)?;
            let new_tok = tracker.alloc_id();
            let (ok, err) = host_unit(host.rx_dup(rtok, new_tok));
            if ok {
                tracker.mint_live(ResourceId::Rx, new_tok);
            }
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Rx,
                    token_id: rtok,
                },
                make_mint_sum(ResourceId::Rx, ok, new_tok, None, err),
            ])
        }
        BedrockId::ChanSend | BedrockId::ChanSendWait => {
            let name = id.name();
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(format!(
                    "{name} expected 2 inputs"
                )));
            }
            let ttok = extract_cap(&inputs[0], ResourceId::Tx, name)?;
            tracker.require_live(ResourceId::Tx, ttok)?;
            let msg = extract_bytes(&inputs[1], name, 1)?;
            let sent = if id == BedrockId::ChanSendWait {
                host.chan_send_wait(ttok, msg)
            } else {
                host.chan_send(ttok, msg)
            };
            let (ok, err) = host_unit(sent);
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Tx,
                    token_id: ttok,
                },
                Value::Bool(ok),
                Value::I64(err),
            ])
        }
        BedrockId::NetPing | BedrockId::NetScopedPing => {
            let name = id.name();
            if inputs.len() != 3 {
                return Err(InterpError::RuntimeError(format!(
                    "{name} expected 3 inputs"
                )));
            }
            let res = if id == BedrockId::NetPing {
                ResourceId::Net
            } else {
                ResourceId::NetScoped
            };
            let tok = extract_cap(&inputs[0], res.clone(), name)?;
            tracker.require_live(res.clone(), tok)?;
            let host_b = extract_bytes(&inputs[1], name, 1)?;
            let ms = extract_i64(&inputs[2], name, 2)?;
            let (ok, rtt, err) = if id == BedrockId::NetPing {
                host.net_ping(tok, host_b, ms)
            } else {
                host.net_scoped_ping(tok, host_b, ms)
            };
            Ok(vec![
                Value::Cap {
                    resource: res,
                    token_id: tok,
                },
                Value::Bool(ok),
                Value::I64(rtt),
                Value::I64(err),
            ])
        }
        BedrockId::ChanRecv | BedrockId::ChanTryRecv => {
            let name = id.name();
            if inputs.len() != 1 {
                return Err(InterpError::RuntimeError(format!(
                    "{name} expected 1 input"
                )));
            }
            let rtok = extract_cap(&inputs[0], ResourceId::Rx, name)?;
            tracker.require_live(ResourceId::Rx, rtok)?;
            let got = if id == BedrockId::ChanRecv {
                host.chan_recv(rtok)
            } else {
                host.chan_try_recv(rtok)
            };
            let (ok, data, err) = match got {
                Ok(d) => (true, d, 0),
                Err(e) => (false, Vec::new(), e),
            };
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Rx,
                    token_id: rtok,
                },
                Value::Bool(ok),
                Value::Bytes(charged_bytes(data)?),
                Value::I64(err),
            ])
        }
        BedrockId::TlsConnect | BedrockId::TlsAccept => {
            let name = id.name();
            let want = id.input_types().len();
            if inputs.len() != want {
                return Err(InterpError::RuntimeError(format!(
                    "{name} expected {want} inputs"
                )));
            }
            let ctok = extract_cap(&inputs[0], ResourceId::Conn, name)?;
            tracker.require_live(ResourceId::Conn, ctok)?;
            let ttok = tracker.alloc_id();
            let (ok, err) = if id == BedrockId::TlsConnect {
                let server_name = extract_bytes(&inputs[1], name, 1)?;
                host.tls_connect(ctok, server_name, ttok)
            } else {
                host.tls_accept(ctok, ttok)
            };
            if ok {
                tracker.mint_live(ResourceId::Tls, ttok);
            }
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Conn,
                    token_id: ctok,
                },
                make_mint_sum(ResourceId::Tls, ok, ttok, None, err),
            ])
        }
        BedrockId::TlsRead => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(
                    "TlsRead expected 2 inputs".into(),
                ));
            }
            let ttok = extract_cap(&inputs[0], ResourceId::Tls, "TlsRead")?;
            tracker.require_live(ResourceId::Tls, ttok)?;
            let max_len = extract_i64(&inputs[1], "TlsRead", 1)?;
            let (ok, data, err) = host.tls_read(ttok, max_len);
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Tls,
                    token_id: ttok,
                },
                Value::Bool(ok),
                Value::Bytes(charged_bytes(data)?),
                Value::I64(err),
            ])
        }
        BedrockId::TlsWrite => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(
                    "TlsWrite expected 2 inputs".into(),
                ));
            }
            let ttok = extract_cap(&inputs[0], ResourceId::Tls, "TlsWrite")?;
            tracker.require_live(ResourceId::Tls, ttok)?;
            let data = extract_bytes(&inputs[1], "TlsWrite", 1)?;
            let (ok, n_or_err) = host.tls_write(ttok, data);
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Tls,
                    token_id: ttok,
                },
                Value::Bool(ok),
                Value::I64(n_or_err),
            ])
        }
        BedrockId::ListenerClose => {
            eval_destroy_bedrock(ResourceId::Listener, "ListenerClose", inputs, host, tracker)
        }
        BedrockId::FsOpen => {
            if inputs.len() != 3 {
                return Err(InterpError::RuntimeError("FsOpen expected 3 inputs".into()));
            }
            let rtok = extract_cap(&inputs[0], ResourceId::FsRoot, "FsOpen")?;
            tracker.require_live(ResourceId::FsRoot, rtok)?;
            let path = extract_bytes(&inputs[1], "FsOpen", 1)?;
            let flags = extract_i64(&inputs[2], "FsOpen", 2)?;
            let ftok = tracker.alloc_id();
            let (ok, err) = host.fs_open(rtok, path, flags, ftok);
            if ok {
                tracker.mint_live(ResourceId::File, ftok);
            }
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::FsRoot,
                    token_id: rtok,
                },
                make_mint_sum(ResourceId::File, ok, ftok, None, err),
            ])
        }
        BedrockId::FsSubdir => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(
                    "FsSubdir expected 2 inputs".into(),
                ));
            }
            let rtok = extract_cap(&inputs[0], ResourceId::FsRoot, "FsSubdir")?;
            tracker.require_live(ResourceId::FsRoot, rtok)?;
            let path = extract_bytes(&inputs[1], "FsSubdir", 1)?;
            let ntok = tracker.alloc_id();
            let (ok, err) = host.fs_subdir(rtok, path, ntok);
            if ok {
                tracker.mint_live(ResourceId::FsRoot, ntok);
            }
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::FsRoot,
                    token_id: rtok,
                },
                make_mint_sum(ResourceId::FsRoot, ok, ntok, None, err),
            ])
        }
        BedrockId::FsRead => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError("FsRead expected 2 inputs".into()));
            }
            let ftok = extract_cap(&inputs[0], ResourceId::File, "FsRead")?;
            tracker.require_live(ResourceId::File, ftok)?;
            let max_len = extract_i64(&inputs[1], "FsRead", 1)?;
            let (ok, data, err) = host.fs_read(ftok, max_len);
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::File,
                    token_id: ftok,
                },
                Value::Bool(ok),
                Value::Bytes(charged_bytes(data)?),
                Value::I64(err),
            ])
        }
        BedrockId::OtaApply => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(
                    "OtaApply expected 2 inputs".into(),
                ));
            }
            let otok = extract_cap(&inputs[0], ResourceId::Ota, "OtaApply")?;
            tracker.require_live(ResourceId::Ota, otok)?;
            let payload = extract_bytes(&inputs[1], "OtaApply", 1)?;
            let (ok, code) = host.ota_apply(payload);
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Ota,
                    token_id: otok,
                },
                Value::Bool(ok),
                Value::I64(code),
            ])
        }
        BedrockId::FsWrite => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(
                    "FsWrite expected 2 inputs".into(),
                ));
            }
            let ftok = extract_cap(&inputs[0], ResourceId::File, "FsWrite")?;
            tracker.require_live(ResourceId::File, ftok)?;
            let data = extract_bytes(&inputs[1], "FsWrite", 1)?;
            let (ok, n_or_err) = host.fs_write(ftok, data);
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::File,
                    token_id: ftok,
                },
                Value::Bool(ok),
                Value::I64(n_or_err),
            ])
        }
        BedrockId::FsSync => {
            if inputs.len() != 1 {
                return Err(InterpError::RuntimeError("FsSync expected 1 input".into()));
            }
            let ftok = extract_cap(&inputs[0], ResourceId::File, "FsSync")?;
            tracker.require_live(ResourceId::File, ftok)?;
            let (ok, err) = host.fs_sync(ftok);
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::File,
                    token_id: ftok,
                },
                Value::Bool(ok),
                Value::I64(err),
            ])
        }
        BedrockId::FsStat => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError("FsStat expected 2 inputs".into()));
            }
            let rtok = extract_cap(&inputs[0], ResourceId::FsRoot, "FsStat")?;
            tracker.require_live(ResourceId::FsRoot, rtok)?;
            let path = extract_bytes(&inputs[1], "FsStat", 1)?;
            let (ok, size, kind, err) = host.fs_stat(rtok, path);
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::FsRoot,
                    token_id: rtok,
                },
                Value::Bool(ok),
                Value::I64(size),
                Value::I64(kind),
                Value::I64(err),
            ])
        }
        BedrockId::FsStatV2 => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(
                    "FsStatV2 expected 2 inputs".into(),
                ));
            }
            let rtok = extract_cap(&inputs[0], ResourceId::FsRoot, "FsStatV2")?;
            tracker.require_live(ResourceId::FsRoot, rtok)?;
            let path = extract_bytes(&inputs[1], "FsStatV2", 1)?;
            let (ok, size, kind, mtime_ms, err) = host.fs_stat_v2(rtok, path);
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::FsRoot,
                    token_id: rtok,
                },
                Value::Bool(ok),
                Value::I64(size),
                Value::I64(kind),
                Value::I64(mtime_ms),
                Value::I64(err),
            ])
        }
        BedrockId::ConnPeerAddr => {
            if inputs.len() != 1 {
                return Err(InterpError::RuntimeError(
                    "ConnPeerAddr expected 1 input".into(),
                ));
            }
            let ctok = extract_cap(&inputs[0], ResourceId::Conn, "ConnPeerAddr")?;
            tracker.require_live(ResourceId::Conn, ctok)?;
            let (ok, ip, port, err) = host.conn_peer_addr(ctok);
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Conn,
                    token_id: ctok,
                },
                Value::Bool(ok),
                Value::Bytes(charged_bytes(ip)?),
                Value::I64(port),
                Value::I64(err),
            ])
        }
        BedrockId::ConnSetTimeouts => {
            if inputs.len() != 3 {
                return Err(InterpError::RuntimeError(
                    "ConnSetTimeouts expected 3 inputs".into(),
                ));
            }
            let ctok = extract_cap(&inputs[0], ResourceId::Conn, "ConnSetTimeouts")?;
            let read_ms = extract_i64(&inputs[1], "ConnSetTimeouts", 1)?;
            let write_ms = extract_i64(&inputs[2], "ConnSetTimeouts", 2)?;
            tracker.require_live(ResourceId::Conn, ctok)?;
            let (ok, err) = host.conn_set_timeouts(ctok, read_ms, write_ms);
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Conn,
                    token_id: ctok,
                },
                Value::Bool(ok),
                Value::I64(err),
            ])
        }
        BedrockId::ConnSetDeadline => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(
                    "ConnSetDeadline expected 2 inputs".into(),
                ));
            }
            let ctok = extract_cap(&inputs[0], ResourceId::Conn, "ConnSetDeadline")?;
            let ms = extract_i64(&inputs[1], "ConnSetDeadline", 1)?;
            tracker.require_live(ResourceId::Conn, ctok)?;
            let (ok, err) = host.conn_set_deadline(ctok, ms);
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Conn,
                    token_id: ctok,
                },
                Value::Bool(ok),
                Value::I64(err),
            ])
        }
        BedrockId::GzipCompress => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(
                    "GzipCompress expected 2 inputs".into(),
                ));
            }
            let data = extract_bytes(&inputs[0], "GzipCompress", 0)?;
            let level = extract_i64(&inputs[1], "GzipCompress", 1)?;
            let (ok, gz, err) = binaric_crypto_rt::gzip_compress(data, level);
            Ok(vec![
                Value::Bool(ok),
                Value::Bytes(charged_bytes(gz)?),
                Value::I64(err),
            ])
        }
        BedrockId::GzipDecompress => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(
                    "GzipDecompress expected 2 inputs".into(),
                ));
            }
            let gz = extract_bytes(&inputs[0], "GzipDecompress", 0)?;
            let max_out = extract_i64(&inputs[1], "GzipDecompress", 1)?;
            let (ok, data, err) = binaric_crypto_rt::gzip_decompress(gz, max_out);
            Ok(vec![
                Value::Bool(ok),
                Value::Bytes(charged_bytes(data)?),
                Value::I64(err),
            ])
        }
        BedrockId::InflateRaw => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(
                    "InflateRaw expected 2 inputs".into(),
                ));
            }
            let stream = extract_bytes(&inputs[0], "InflateRaw", 0)?;
            let max_out = extract_i64(&inputs[1], "InflateRaw", 1)?;
            let (ok, data, err) = binaric_crypto_rt::inflate_raw(stream, max_out);
            Ok(vec![
                Value::Bool(ok),
                Value::Bytes(charged_bytes(data)?),
                Value::I64(err),
            ])
        }
        BedrockId::Crc32 => {
            if inputs.len() != 1 {
                return Err(InterpError::RuntimeError("Crc32 expected 1 input".into()));
            }
            let data = extract_bytes(&inputs[0], "Crc32", 0)?;
            let cost = (data.len() as u64) / 256;
            *fuel = fuel.checked_sub(cost).ok_or(InterpError::OutOfFuel)?;
            let sum = binaric_crypto_rt::crc32(data);
            Ok(vec![Value::I64(i64::from(sum))])
        }
        BedrockId::Blake3 => {
            if inputs.len() != 1 {
                return Err(InterpError::RuntimeError("Blake3 expected 1 input".into()));
            }
            let data = extract_bytes(&inputs[0], "Blake3", 0)?;
            let cost = (data.len() as u64) / 64;
            *fuel = fuel.checked_sub(cost).ok_or(InterpError::OutOfFuel)?;
            let digest = blake3::hash(data).as_bytes().to_vec();
            Ok(vec![Value::Bytes(charged_bytes(digest)?)])
        }
        BedrockId::FsLock => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError("FsLock expected 2 inputs".into()));
            }
            let tok = extract_cap(&inputs[0], ResourceId::File, "FsLock")?;
            let arg = extract_i64(&inputs[1], "FsLock", 1)?;
            tracker.require_live(ResourceId::File, tok)?;
            let (ok, err) = host.fs_lock(tok, arg);
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::File,
                    token_id: tok,
                },
                Value::Bool(ok),
                Value::I64(err),
            ])
        }
        BedrockId::FsSyncDir => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(
                    "FsSyncDir expected 2 inputs".into(),
                ));
            }
            let tok = extract_cap(&inputs[0], ResourceId::FsRoot, "FsSyncDir")?;
            let arg = extract_bytes(&inputs[1], "FsSyncDir", 1)?;
            tracker.require_live(ResourceId::FsRoot, tok)?;
            let (ok, err) = host.fs_sync_dir(tok, arg);
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::FsRoot,
                    token_id: tok,
                },
                Value::Bool(ok),
                Value::I64(err),
            ])
        }
        BedrockId::ConnShutdown => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(
                    "ConnShutdown expected 2 inputs".into(),
                ));
            }
            let tok = extract_cap(&inputs[0], ResourceId::Conn, "ConnShutdown")?;
            let arg = extract_i64(&inputs[1], "ConnShutdown", 1)?;
            tracker.require_live(ResourceId::Conn, tok)?;
            let (ok, err) = host.conn_shutdown(tok, arg);
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Conn,
                    token_id: tok,
                },
                Value::Bool(ok),
                Value::I64(err),
            ])
        }
        BedrockId::FsList => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError("FsList expected 2 inputs".into()));
            }
            let rtok = extract_cap(&inputs[0], ResourceId::FsRoot, "FsList")?;
            tracker.require_live(ResourceId::FsRoot, rtok)?;
            let path = extract_bytes(&inputs[1], "FsList", 1)?;
            let (ok, data, err) = host.fs_list(rtok, path);
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::FsRoot,
                    token_id: rtok,
                },
                Value::Bool(ok),
                Value::Bytes(charged_bytes(data)?),
                Value::I64(err),
            ])
        }
        BedrockId::FsRemove => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(
                    "FsRemove expected 2 inputs".into(),
                ));
            }
            let rtok = extract_cap(&inputs[0], ResourceId::FsRoot, "FsRemove")?;
            tracker.require_live(ResourceId::FsRoot, rtok)?;
            let path = extract_bytes(&inputs[1], "FsRemove", 1)?;
            let (ok, err) = host.fs_remove(rtok, path);
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::FsRoot,
                    token_id: rtok,
                },
                Value::Bool(ok),
                Value::I64(err),
            ])
        }
        BedrockId::FsRename => {
            if inputs.len() != 3 {
                return Err(InterpError::RuntimeError(
                    "FsRename expected 3 inputs".into(),
                ));
            }
            let rtok = extract_cap(&inputs[0], ResourceId::FsRoot, "FsRename")?;
            tracker.require_live(ResourceId::FsRoot, rtok)?;
            let from = extract_bytes(&inputs[1], "FsRename", 1)?;
            let to = extract_bytes(&inputs[2], "FsRename", 2)?;
            let (ok, err) = host.fs_rename(rtok, from, to);
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::FsRoot,
                    token_id: rtok,
                },
                Value::Bool(ok),
                Value::I64(err),
            ])
        }
        BedrockId::FsMkdir => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(
                    "FsMkdir expected 2 inputs".into(),
                ));
            }
            let rtok = extract_cap(&inputs[0], ResourceId::FsRoot, "FsMkdir")?;
            tracker.require_live(ResourceId::FsRoot, rtok)?;
            let path = extract_bytes(&inputs[1], "FsMkdir", 1)?;
            let (ok, err) = host.fs_mkdir(rtok, path);
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::FsRoot,
                    token_id: rtok,
                },
                Value::Bool(ok),
                Value::I64(err),
            ])
        }
        BedrockId::NetResolve => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(
                    "NetResolve expected 2 inputs".into(),
                ));
            }
            let dtok = extract_cap(&inputs[0], ResourceId::Dns, "NetResolve")?;
            tracker.require_live(ResourceId::Dns, dtok)?;
            let name = extract_bytes(&inputs[1], "NetResolve", 1)?;
            let (ok, addrs, err) = host.net_resolve(dtok, name);
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Dns,
                    token_id: dtok,
                },
                Value::Bool(ok),
                Value::Bytes(charged_bytes(addrs)?),
                Value::I64(err),
            ])
        }
        BedrockId::NetConnect => {
            if inputs.len() != 3 {
                return Err(InterpError::RuntimeError(
                    "NetConnect expected 3 inputs".into(),
                ));
            }
            let ntok = extract_cap(&inputs[0], ResourceId::Net, "NetConnect")?;
            tracker.require_live(ResourceId::Net, ntok)?;
            let h = extract_bytes(&inputs[1], "NetConnect", 1)?;
            let p = extract_i64(&inputs[2], "NetConnect", 2)?;
            let ctok = tracker.alloc_id();
            let (ok, err) = host.net_connect(ntok, h, p, ctok);
            if ok {
                tracker.mint_live(ResourceId::Conn, ctok);
            }
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Net,
                    token_id: ntok,
                },
                make_mint_sum(ResourceId::Conn, ok, ctok, None, err),
            ])
        }
        BedrockId::NetConnectTimeout => {
            if inputs.len() != 4 {
                return Err(InterpError::RuntimeError(
                    "NetConnectTimeout expected 4 inputs".into(),
                ));
            }
            let ntok = extract_cap(&inputs[0], ResourceId::Net, "NetConnectTimeout")?;
            tracker.require_live(ResourceId::Net, ntok)?;
            let h = extract_bytes(&inputs[1], "NetConnectTimeout", 1)?;
            let p = extract_i64(&inputs[2], "NetConnectTimeout", 2)?;
            let ms = extract_i64(&inputs[3], "NetConnectTimeout", 3)?;
            let ctok = tracker.alloc_id();
            let (ok, err) = host.net_connect_timeout(ntok, h, p, ms, ctok);
            if ok {
                tracker.mint_live(ResourceId::Conn, ctok);
            }
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Net,
                    token_id: ntok,
                },
                make_mint_sum(ResourceId::Conn, ok, ctok, None, err),
            ])
        }
        BedrockId::NetListen => {
            if inputs.len() != 3 {
                return Err(InterpError::RuntimeError(
                    "NetListen expected 3 inputs".into(),
                ));
            }
            let ntok = extract_cap(&inputs[0], ResourceId::Net, "NetListen")?;
            tracker.require_live(ResourceId::Net, ntok)?;
            let h = extract_bytes(&inputs[1], "NetListen", 1)?;
            let p = extract_i64(&inputs[2], "NetListen", 2)?;
            let ltok = tracker.alloc_id();
            let (ok, bound_port, err) = host.net_listen(ntok, h, p, ltok);
            if ok {
                tracker.mint_live(ResourceId::Listener, ltok);
            }
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Net,
                    token_id: ntok,
                },
                make_mint_sum(ResourceId::Listener, ok, ltok, Some(bound_port), err),
            ])
        }
        BedrockId::NetAccept => {
            if inputs.len() != 1 {
                return Err(InterpError::RuntimeError(
                    "NetAccept expected 1 input".into(),
                ));
            }
            let ltok = extract_cap(&inputs[0], ResourceId::Listener, "NetAccept")?;
            tracker.require_live(ResourceId::Listener, ltok)?;
            let ctok = tracker.alloc_id();
            let (ok, err) = host.net_accept(ltok, ctok);
            if ok {
                tracker.mint_live(ResourceId::Conn, ctok);
            }
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Listener,
                    token_id: ltok,
                },
                make_mint_sum(ResourceId::Conn, ok, ctok, None, err),
            ])
        }
        BedrockId::NetRestrict => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(
                    "NetRestrict expected 2 inputs".into(),
                ));
            }
            let ntok = extract_cap(&inputs[0], ResourceId::Net, "NetRestrict")?;
            tracker.require_live(ResourceId::Net, ntok)?;
            let pol = extract_bytes(&inputs[1], "NetRestrict", 1)?;
            let stok = tracker.alloc_id();
            let (ok, err) = host.net_restrict(ntok, pol, stok);
            if ok {
                tracker.mint_live(ResourceId::NetScoped, stok);
            }
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Net,
                    token_id: ntok,
                },
                make_mint_sum(ResourceId::NetScoped, ok, stok, None, err),
            ])
        }
        BedrockId::NetScopedConnect => {
            if inputs.len() != 3 {
                return Err(InterpError::RuntimeError(
                    "NetScopedConnect expected 3 inputs".into(),
                ));
            }
            let stok = extract_cap(&inputs[0], ResourceId::NetScoped, "NetScopedConnect")?;
            tracker.require_live(ResourceId::NetScoped, stok)?;
            let h = extract_bytes(&inputs[1], "NetScopedConnect", 1)?;
            let p = extract_i64(&inputs[2], "NetScopedConnect", 2)?;
            let ctok = tracker.alloc_id();
            let (ok, err) = host.net_scoped_connect(stok, h, p, ctok);
            if ok {
                tracker.mint_live(ResourceId::Conn, ctok);
            }
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::NetScoped,
                    token_id: stok,
                },
                make_mint_sum(ResourceId::Conn, ok, ctok, None, err),
            ])
        }
        BedrockId::NetScopedConnectTimeout => {
            if inputs.len() != 4 {
                return Err(InterpError::RuntimeError(
                    "NetScopedConnectTimeout expected 4 inputs".into(),
                ));
            }
            let stok = extract_cap(&inputs[0], ResourceId::NetScoped, "NetScopedConnectTimeout")?;
            tracker.require_live(ResourceId::NetScoped, stok)?;
            let h = extract_bytes(&inputs[1], "NetScopedConnectTimeout", 1)?;
            let p = extract_i64(&inputs[2], "NetScopedConnectTimeout", 2)?;
            let ms = extract_i64(&inputs[3], "NetScopedConnectTimeout", 3)?;
            let ctok = tracker.alloc_id();
            let (ok, err) = host.net_scoped_connect_timeout(stok, h, p, ms, ctok);
            if ok {
                tracker.mint_live(ResourceId::Conn, ctok);
            }
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::NetScoped,
                    token_id: stok,
                },
                make_mint_sum(ResourceId::Conn, ok, ctok, None, err),
            ])
        }
        BedrockId::ConnRead => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(
                    "ConnRead expected 2 inputs".into(),
                ));
            }
            let ctok = extract_cap(&inputs[0], ResourceId::Conn, "ConnRead")?;
            tracker.require_live(ResourceId::Conn, ctok)?;
            let max_len = extract_i64(&inputs[1], "ConnRead", 1)?;
            let (ok, data, err) = host.conn_read(ctok, max_len);
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Conn,
                    token_id: ctok,
                },
                Value::Bool(ok),
                Value::Bytes(charged_bytes(data)?),
                Value::I64(err),
            ])
        }
        BedrockId::ConnWrite => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(
                    "ConnWrite expected 2 inputs".into(),
                ));
            }
            let ctok = extract_cap(&inputs[0], ResourceId::Conn, "ConnWrite")?;
            tracker.require_live(ResourceId::Conn, ctok)?;
            let data = extract_bytes(&inputs[1], "ConnWrite", 1)?;
            let (ok, n_or_err) = host.conn_write(ctok, data);
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Conn,
                    token_id: ctok,
                },
                Value::Bool(ok),
                Value::I64(n_or_err),
            ])
        }
        BedrockId::UdpSend => {
            if inputs.len() != 4 {
                return Err(InterpError::RuntimeError(
                    "UdpSend expected 4 inputs".into(),
                ));
            }
            let ntok = extract_cap(&inputs[0], ResourceId::Net, "UdpSend")?;
            tracker.require_live(ResourceId::Net, ntok)?;
            let h = extract_bytes(&inputs[1], "UdpSend", 1)?;
            let p = extract_i64(&inputs[2], "UdpSend", 2)?;
            let d = extract_bytes(&inputs[3], "UdpSend", 3)?;
            let (ok, n_or_err) = host.udp_send(ntok, h, p, d);
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Net,
                    token_id: ntok,
                },
                Value::Bool(ok),
                Value::I64(n_or_err),
            ])
        }
        BedrockId::UdpRecv => {
            if inputs.len() != 5 {
                return Err(InterpError::RuntimeError(
                    "UdpRecv expected 5 inputs".into(),
                ));
            }
            let ntok = extract_cap(&inputs[0], ResourceId::Net, "UdpRecv")?;
            tracker.require_live(ResourceId::Net, ntok)?;
            let bh = extract_bytes(&inputs[1], "UdpRecv", 1)?;
            let bp = extract_i64(&inputs[2], "UdpRecv", 2)?;
            let ml = extract_i64(&inputs[3], "UdpRecv", 3)?;
            let tmo = extract_i64(&inputs[4], "UdpRecv", 4)?;
            let (ok, data, ph, pp, err) = host.udp_recv(ntok, bh, bp, ml, tmo);
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::Net,
                    token_id: ntok,
                },
                Value::Bool(ok),
                Value::Bytes(charged_bytes(data)?),
                Value::Bytes(charged_bytes(ph)?),
                Value::I64(pp),
                Value::I64(err),
            ])
        }
        BedrockId::RandomBytes => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(
                    "RandomBytes expected 2 inputs".into(),
                ));
            }
            let rtok = extract_cap(&inputs[0], ResourceId::PublicRng, "RandomBytes")?;
            tracker.require_live(ResourceId::PublicRng, rtok)?;
            let len = extract_i64(&inputs[1], "RandomBytes", 1)?;
            let (ok, bytes, err) = host.crypto_random_bytes(rtok, len);
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::PublicRng,
                    token_id: rtok,
                },
                Value::Bool(ok),
                Value::Bytes(charged_bytes(bytes)?),
                Value::I64(err),
            ])
        }
        BedrockId::Sha256 => {
            if inputs.len() != 1 {
                return Err(InterpError::RuntimeError("Sha256 expected 1 input".into()));
            }
            let data = extract_bytes(&inputs[0], "Sha256", 0)?;
            Ok(vec![Value::Bytes(charged_bytes(host.crypto_sha256(data))?)])
        }
        BedrockId::KeygenMlDsa87 => {
            if inputs.len() != 1 {
                return Err(InterpError::RuntimeError(
                    "KeygenMlDsa87 expected 1 input".into(),
                ));
            }
            let rtok = extract_cap(&inputs[0], ResourceId::KeyRng, "KeygenMlDsa87")?;
            tracker.require_live(ResourceId::KeyRng, rtok)?;
            let ktok = tracker.alloc_id();
            let (ok, pk, err) = host.crypto_keygen_mldsa87(rtok, ktok);
            let child_res = ResourceId::Key(KeyAlg::MlDsa87);
            if ok {
                tracker.mint_live(child_res.clone(), ktok);
            }
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::KeyRng,
                    token_id: rtok,
                },
                make_mint_pk_sum(child_res, ok, ktok, pk, err),
            ])
        }
        BedrockId::SignMlDsa87 => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(
                    "SignMlDsa87 expected 2 inputs".into(),
                ));
            }
            let child_res = ResourceId::Key(KeyAlg::MlDsa87);
            let ktok = extract_cap(&inputs[0], child_res.clone(), "SignMlDsa87")?;
            tracker.require_live(child_res.clone(), ktok)?;
            let msg = extract_bytes(&inputs[1], "SignMlDsa87", 1)?;
            let (ok, sig, err) = host.crypto_sign_mldsa87(ktok, msg);
            Ok(vec![
                Value::Cap {
                    resource: child_res,
                    token_id: ktok,
                },
                Value::Bool(ok),
                Value::Bytes(charged_bytes(sig)?),
                Value::I64(err),
            ])
        }
        BedrockId::SignMlDsa87Ctx => {
            if inputs.len() != 3 {
                return Err(InterpError::RuntimeError(
                    "SignMlDsa87Ctx expected 3 inputs".into(),
                ));
            }
            let child_res = ResourceId::Key(KeyAlg::MlDsa87);
            let ktok = extract_cap(&inputs[0], child_res.clone(), "SignMlDsa87Ctx")?;
            tracker.require_live(child_res.clone(), ktok)?;
            let msg = extract_bytes(&inputs[1], "SignMlDsa87Ctx", 1)?;
            let ctx = extract_bytes(&inputs[2], "SignMlDsa87Ctx", 2)?;
            let (ok, sig, err) = host.crypto_sign_mldsa87_ctx(ktok, msg, ctx);
            Ok(vec![
                Value::Cap {
                    resource: child_res,
                    token_id: ktok,
                },
                Value::Bool(ok),
                Value::Bytes(charged_bytes(sig)?),
                Value::I64(err),
            ])
        }
        BedrockId::VerifyMlDsa87 => {
            if inputs.len() != 3 {
                return Err(InterpError::RuntimeError(
                    "VerifyMlDsa87 expected 3 inputs".into(),
                ));
            }
            let pk = extract_bytes(&inputs[0], "VerifyMlDsa87", 0)?;
            let msg = extract_bytes(&inputs[1], "VerifyMlDsa87", 1)?;
            let sig = extract_bytes(&inputs[2], "VerifyMlDsa87", 2)?;
            Ok(vec![Value::Bool(host.crypto_verify_mldsa87(pk, msg, sig))])
        }
        BedrockId::VerifyMlDsa87Ctx => {
            if inputs.len() != 4 {
                return Err(InterpError::RuntimeError(
                    "VerifyMlDsa87Ctx expected 4 inputs".into(),
                ));
            }
            let pk = extract_bytes(&inputs[0], "VerifyMlDsa87Ctx", 0)?;
            let msg = extract_bytes(&inputs[1], "VerifyMlDsa87Ctx", 1)?;
            let ctx = extract_bytes(&inputs[2], "VerifyMlDsa87Ctx", 2)?;
            let sig = extract_bytes(&inputs[3], "VerifyMlDsa87Ctx", 3)?;
            Ok(vec![Value::Bool(
                host.crypto_verify_mldsa87_ctx(pk, msg, ctx, sig),
            )])
        }
        BedrockId::KeyDestroyMlDsa87 => eval_destroy_bedrock(
            ResourceId::Key(KeyAlg::MlDsa87),
            "KeyDestroyMlDsa87",
            inputs,
            host,
            tracker,
        ),
        BedrockId::KeygenEd25519 => {
            if inputs.len() != 1 {
                return Err(InterpError::RuntimeError(
                    "KeygenEd25519 expected 1 input".into(),
                ));
            }
            let rtok = extract_cap(&inputs[0], ResourceId::KeyRng, "KeygenEd25519")?;
            tracker.require_live(ResourceId::KeyRng, rtok)?;
            let ktok = tracker.alloc_id();
            let (ok, pk, err) = host.crypto_keygen_ed25519(rtok, ktok);
            let child_res = ResourceId::Key(KeyAlg::Ed25519);
            if ok {
                tracker.mint_live(child_res.clone(), ktok);
            }
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::KeyRng,
                    token_id: rtok,
                },
                make_mint_pk_sum(child_res, ok, ktok, pk, err),
            ])
        }
        BedrockId::SignEd25519 => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(
                    "SignEd25519 expected 2 inputs".into(),
                ));
            }
            let child_res = ResourceId::Key(KeyAlg::Ed25519);
            let ktok = extract_cap(&inputs[0], child_res.clone(), "SignEd25519")?;
            tracker.require_live(child_res.clone(), ktok)?;
            let msg = extract_bytes(&inputs[1], "SignEd25519", 1)?;
            let (ok, sig, err) = host.crypto_sign_ed25519(ktok, msg);
            Ok(vec![
                Value::Cap {
                    resource: child_res,
                    token_id: ktok,
                },
                Value::Bool(ok),
                Value::Bytes(charged_bytes(sig)?),
                Value::I64(err),
            ])
        }
        BedrockId::VerifyEd25519 => {
            if inputs.len() != 3 {
                return Err(InterpError::RuntimeError(
                    "VerifyEd25519 expected 3 inputs".into(),
                ));
            }
            let pk = extract_bytes(&inputs[0], "VerifyEd25519", 0)?;
            let msg = extract_bytes(&inputs[1], "VerifyEd25519", 1)?;
            let sig = extract_bytes(&inputs[2], "VerifyEd25519", 2)?;
            Ok(vec![Value::Bool(host.crypto_verify_ed25519(pk, msg, sig))])
        }
        BedrockId::KeyDestroyEd25519 => eval_destroy_bedrock(
            ResourceId::Key(KeyAlg::Ed25519),
            "KeyDestroyEd25519",
            inputs,
            host,
            tracker,
        ),
        BedrockId::KeygenAes256Gcm => {
            if inputs.len() != 1 {
                return Err(InterpError::RuntimeError(
                    "KeygenAes256Gcm expected 1 input".into(),
                ));
            }
            let rtok = extract_cap(&inputs[0], ResourceId::KeyRng, "KeygenAes256Gcm")?;
            tracker.require_live(ResourceId::KeyRng, rtok)?;
            let ktok = tracker.alloc_id();
            let (ok, err) = host.crypto_keygen_aes256gcm(rtok, ktok);
            let child_res = ResourceId::Key(KeyAlg::Aes256Gcm);
            if ok {
                tracker.mint_live(child_res.clone(), ktok);
            }
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::KeyRng,
                    token_id: rtok,
                },
                make_mint_sum(child_res, ok, ktok, None, err),
            ])
        }
        BedrockId::AeadSealAes256Gcm => {
            if inputs.len() != 4 {
                return Err(InterpError::RuntimeError(
                    "AeadSealAes256Gcm expected 4 inputs".into(),
                ));
            }
            let key_res = ResourceId::Key(KeyAlg::Aes256Gcm);
            let ktok = extract_cap(&inputs[0], key_res.clone(), "AeadSealAes256Gcm")?;
            tracker.require_live(key_res.clone(), ktok)?;
            let ntok = extract_cap(&inputs[1], ResourceId::NonceCounter, "AeadSealAes256Gcm")?;
            tracker.require_live(ResourceId::NonceCounter, ntok)?;
            let aad = extract_bytes(&inputs[2], "AeadSealAes256Gcm", 2)?;
            let pt = extract_bytes(&inputs[3], "AeadSealAes256Gcm", 3)?;
            let (ok, ct, err) = host.crypto_aead_seal(ktok, ntok, aad, pt);
            Ok(vec![
                Value::Cap {
                    resource: key_res,
                    token_id: ktok,
                },
                Value::Cap {
                    resource: ResourceId::NonceCounter,
                    token_id: ntok,
                },
                Value::Bool(ok),
                Value::Bytes(charged_bytes(ct)?),
                Value::I64(err),
            ])
        }
        BedrockId::AeadOpenAes256Gcm => {
            if inputs.len() != 3 {
                return Err(InterpError::RuntimeError(
                    "AeadOpenAes256Gcm expected 3 inputs".into(),
                ));
            }
            let key_res = ResourceId::Key(KeyAlg::Aes256Gcm);
            let ktok = extract_cap(&inputs[0], key_res.clone(), "AeadOpenAes256Gcm")?;
            tracker.require_live(key_res.clone(), ktok)?;
            let aad = extract_bytes(&inputs[1], "AeadOpenAes256Gcm", 1)?;
            let sealed = extract_bytes(&inputs[2], "AeadOpenAes256Gcm", 2)?;
            let (ok, pt, err) = host.crypto_aead_open(ktok, aad, sealed);
            Ok(vec![
                Value::Cap {
                    resource: key_res,
                    token_id: ktok,
                },
                Value::Bool(ok),
                Value::Bytes(charged_bytes(pt)?),
                Value::I64(err),
            ])
        }
        BedrockId::KeyDestroyAes256Gcm => eval_destroy_bedrock(
            ResourceId::Key(KeyAlg::Aes256Gcm),
            "KeyDestroyAes256Gcm",
            inputs,
            host,
            tracker,
        ),
        BedrockId::KeygenHmacSha256 => {
            if inputs.len() != 1 {
                return Err(InterpError::RuntimeError(
                    "KeygenHmacSha256 expected 1 input".into(),
                ));
            }
            let rtok = extract_cap(&inputs[0], ResourceId::KeyRng, "KeygenHmacSha256")?;
            tracker.require_live(ResourceId::KeyRng, rtok)?;
            let ktok = tracker.alloc_id();
            let (ok, err) = host.crypto_keygen_hmac_sha256(rtok, ktok);
            let child_res = ResourceId::Key(KeyAlg::HmacSha256);
            if ok {
                tracker.mint_live(child_res.clone(), ktok);
            }
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::KeyRng,
                    token_id: rtok,
                },
                make_mint_sum(child_res, ok, ktok, None, err),
            ])
        }
        BedrockId::HmacSha256Sign => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(
                    "HmacSha256Sign expected 2 inputs".into(),
                ));
            }
            let key_res = ResourceId::Key(KeyAlg::HmacSha256);
            let ktok = extract_cap(&inputs[0], key_res.clone(), "HmacSha256Sign")?;
            tracker.require_live(key_res.clone(), ktok)?;
            let msg = extract_bytes(&inputs[1], "HmacSha256Sign", 1)?;
            let (ok, tag, err) = host.crypto_hmac_sha256_sign(ktok, msg);
            Ok(vec![
                Value::Cap {
                    resource: key_res,
                    token_id: ktok,
                },
                Value::Bool(ok),
                Value::Bytes(charged_bytes(tag)?),
                Value::I64(err),
            ])
        }
        BedrockId::HmacSha256Verify => {
            if inputs.len() != 3 {
                return Err(InterpError::RuntimeError(
                    "HmacSha256Verify expected 3 inputs".into(),
                ));
            }
            let key_res = ResourceId::Key(KeyAlg::HmacSha256);
            let ktok = extract_cap(&inputs[0], key_res.clone(), "HmacSha256Verify")?;
            tracker.require_live(key_res.clone(), ktok)?;
            let msg = extract_bytes(&inputs[1], "HmacSha256Verify", 1)?;
            let tag = extract_bytes(&inputs[2], "HmacSha256Verify", 2)?;
            Ok(vec![
                Value::Cap {
                    resource: key_res,
                    token_id: ktok,
                },
                Value::Bool(host.crypto_hmac_sha256_verify(ktok, msg, tag)),
            ])
        }
        BedrockId::KeyDestroyHmacSha256 => eval_destroy_bedrock(
            ResourceId::Key(KeyAlg::HmacSha256),
            "KeyDestroyHmacSha256",
            inputs,
            host,
            tracker,
        ),
        BedrockId::Sha384
        | BedrockId::Sha512
        | BedrockId::KeygenHmacSha384
        | BedrockId::KeygenHmacSha512
        | BedrockId::HmacSha384Sign
        | BedrockId::HmacSha512Sign
        | BedrockId::HmacSha384Verify
        | BedrockId::HmacSha512Verify
        | BedrockId::KeyDestroyHmacSha384
        | BedrockId::KeyDestroyHmacSha512
        | BedrockId::KeyDestroyMlKem1024
        | BedrockId::KeyDestroyKdfSecret
        | BedrockId::KeygenMlKem1024
        | BedrockId::MlKem1024Encap
        | BedrockId::MlKem1024Decap
        | BedrockId::HkdfSha384DeriveAes256Gcm
        | BedrockId::HkdfSha384DeriveHmacSha384
        | BedrockId::HkdfSha512DeriveHmacSha512
        | BedrockId::HkdfSha384DeriveKdfSecret
        | BedrockId::KeygenEcdsaP384
        | BedrockId::SignEcdsaP384
        | BedrockId::VerifyEcdsaP384
        | BedrockId::KeyDestroyEcdsaP384 => eval_v019a_bedrock(id, inputs, host, tracker),
        BedrockId::KeyOpen(_) | BedrockId::KeyRelease(_) => {
            eval_v019b_bedrock(id, inputs, host, tracker)
        }
        BedrockId::TlsAcceptWithKey => eval_tls_accept_with_key(inputs, host, tracker),
        BedrockId::UiSize
        | BedrockId::UiSetTitle
        | BedrockId::UiMeasureText
        | BedrockId::UiPresent
        | BedrockId::UiPollEvent
        | BedrockId::UiImageStat
        | BedrockId::UiImageLoad
        | BedrockId::UiImageCreate
        | BedrockId::UiImageEncodePng
        | BedrockId::UiImageFree
        | BedrockId::UiImageRender
        | BedrockId::UiFontLoad
        | BedrockId::UiFontFree
        | BedrockId::UiFontMetrics
        | BedrockId::UiSetFullscreen
        | BedrockId::UiMeasureTextFx
        | BedrockId::UiTextAdvances
        | BedrockId::UiFontLineMetrics => eval_ui_bedrock(id, inputs, host, tracker),
        BedrockId::UiClipboardGet | BedrockId::UiClipboardSet => {
            eval_clipboard_bedrock(id, inputs, host, tracker)
        }
        BedrockId::TrustCount | BedrockId::TrustLookup | BedrockId::TrustAt => {
            eval_trust_bedrock(id, inputs, host, tracker)
        }
    }
}

/// v0.22 trust bedrocks, shared by the interpreter and the BIRC VM.
/// `trust_lookup` rejects a digest that is not 32 bytes with `EINVAL` before the host is called.
pub fn eval_trust_bedrock(
    id: BedrockId,
    inputs: &[Value],
    host: &mut dyn HostEnv,
    tracker: &mut TokenTracker,
) -> Result<Vec<Value>, InterpError> {
    let name = id.name();
    let want = id.input_types().len();
    if inputs.len() != want {
        return Err(InterpError::RuntimeError(format!(
            "{name} expected {want} inputs, got {}",
            inputs.len()
        )));
    }
    let token_id = extract_cap(&inputs[0], ResourceId::Trust, name)?;
    tracker.require_live(ResourceId::Trust, token_id)?;
    let cap = Value::Cap {
        resource: ResourceId::Trust,
        token_id,
    };
    match id {
        BedrockId::TrustCount => Ok(vec![cap, Value::I64(host.trust_count())]),
        BedrockId::TrustLookup => {
            let digest = extract_bytes(&inputs[1], name, 1)?;
            if digest.len() != 32 {
                return Ok(vec![
                    cap,
                    Value::Bool(false),
                    Value::I64(0),
                    Value::Bytes(Vec::<u8>::new().into()),
                    Value::Str(String::new().into()),
                    Value::Str(String::new().into()),
                    Value::I64(22),
                ]);
            }
            let mut fp = [0u8; 32];
            fp.copy_from_slice(digest);
            let (found, alg, pk, label, roles, err) = host.trust_lookup(&fp);
            Ok(vec![
                cap,
                Value::Bool(found),
                Value::I64(alg),
                Value::Bytes(charged_bytes(pk)?),
                Value::Str(charged_str(label)?),
                Value::Str(charged_str(roles)?),
                Value::I64(err),
            ])
        }
        BedrockId::TrustAt => {
            let index = match &inputs[1] {
                Value::I64(v) => *v,
                other => {
                    return Err(InterpError::RuntimeError(format!(
                        "{name}: input 1 must be i64, got {other:?}"
                    )))
                }
            };
            let (found, alg, pk, fp, label, roles, err) = host.trust_at(index);
            Ok(vec![
                cap,
                Value::Bool(found),
                Value::I64(alg),
                Value::Bytes(charged_bytes(pk)?),
                Value::Bytes(charged_bytes(fp.to_vec())?),
                Value::Str(charged_str(label)?),
                Value::Str(charged_str(roles)?),
                Value::I64(err),
            ])
        }
        _ => Err(InterpError::RuntimeError(format!(
            "{name} is not a trust bedrock"
        ))),
    }
}

/// The v0.21c clipboard bedrocks, shared by the interpreter and the BIRC VM. Both preserve
/// `Cap<Clipboard>`. `clipboard_set` rejects text over [`crate::ui::MAX_CLIPBOARD_BYTES`]
/// before the host is called; `clipboard_get` fails closed if the host returns more than that.
pub fn eval_clipboard_bedrock(
    id: BedrockId,
    inputs: &[Value],
    host: &mut dyn HostEnv,
    tracker: &mut TokenTracker,
) -> Result<Vec<Value>, InterpError> {
    let name = id.name();
    let want = id.input_types().len();
    if inputs.len() != want {
        return Err(InterpError::RuntimeError(format!(
            "{name} expected {want} inputs, got {}",
            inputs.len()
        )));
    }
    let token_id = extract_cap(&inputs[0], ResourceId::Clipboard, name)?;
    tracker.require_live(ResourceId::Clipboard, token_id)?;
    let cap = Value::Cap {
        resource: ResourceId::Clipboard,
        token_id,
    };
    match id {
        BedrockId::UiClipboardGet => {
            let (mut ok, mut text, mut err) = host.clipboard_get();
            if ok && text.len() > crate::ui::MAX_CLIPBOARD_BYTES {
                ok = false;
                text.clear();
                err = crate::ui::EFBIG;
            } else if ok && text.is_empty() {
                ok = false;
                err = crate::ui::ENOENT;
            }
            Ok(vec![
                cap,
                Value::Bool(ok),
                Value::Str(charged_str(text)?),
                Value::I64(err),
            ])
        }
        BedrockId::UiClipboardSet => {
            let text = match &inputs[1] {
                Value::Str(v) => &**v,
                other => {
                    return Err(InterpError::RuntimeError(format!(
                        "{name}: input 1 must be str, got {other:?}"
                    )))
                }
            };
            let (ok, err) = if text.len() > crate::ui::MAX_CLIPBOARD_BYTES {
                (false, crate::ui::EFBIG)
            } else {
                host.clipboard_set(text)
            };
            Ok(vec![cap, Value::Bool(ok), Value::I64(err)])
        }
        _ => Err(InterpError::RuntimeError(format!(
            "{name} is not a clipboard bedrock"
        ))),
    }
}

/// The v0.19b (`Cap<KeyStore>`) bedrocks `key_open_<alg>` / `key_release_<alg>/2`, shared by the
/// interpreter and the BIRC VM so the two engines cannot disagree.
pub fn eval_v019b_bedrock(
    id: BedrockId,
    inputs: &[Value],
    host: &mut dyn HostEnv,
    tracker: &mut TokenTracker,
) -> Result<Vec<Value>, InterpError> {
    let name = id.name();
    match id {
        BedrockId::KeyOpen(alg) => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(format!(
                    "{name} expected 2 inputs, got {}",
                    inputs.len()
                )));
            }
            let stok = extract_cap(&inputs[0], ResourceId::KeyStore, name)?;
            tracker.require_live(ResourceId::KeyStore, stok)?;
            let slot = extract_str(&inputs[1], name, 1)?;
            let ktok = tracker.alloc_id();
            let (ok, pk, err) = host.crypto_key_open(stok, ktok, alg, slot);
            let child_res = ResourceId::Key(alg);
            if ok {
                tracker.mint_live(child_res.clone(), ktok);
            }
            let sum = if alg.is_asymmetric() {
                make_mint_pk_sum(child_res, ok, ktok, pk, err)
            } else {
                make_mint_sum(child_res, ok, ktok, None, err)
            };
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::KeyStore,
                    token_id: stok,
                },
                sum,
            ])
        }
        BedrockId::KeyRelease(alg) => {
            if inputs.len() != 1 {
                return Err(InterpError::RuntimeError(format!(
                    "{name} expected 1 input, got {}",
                    inputs.len()
                )));
            }
            let res = ResourceId::Key(alg);
            let tok = extract_cap(&inputs[0], res.clone(), name)?;
            tracker.require_live(res.clone(), tok)?;
            let (ok, err) = host.crypto_key_release(alg, tok);
            tracker.destroy_live(res, tok)?;
            Ok(vec![Value::Bool(ok), Value::I64(err)])
        }
        other => Err(InterpError::RuntimeError(format!(
            "{} is not a v0.19b bedrock",
            other.name()
        ))),
    }
}

/// The window bedrocks (v0.21a, v0.21b, v0.24), shared by the interpreter and the BIRC VM. All
/// preserve `Cap<Window>`. Every argument is checked here, so no `HostEnv` sees an invalid frame, font,
/// size or timeout.
pub fn eval_ui_bedrock(
    id: BedrockId,
    inputs: &[Value],
    host: &mut dyn HostEnv,
    tracker: &mut TokenTracker,
) -> Result<Vec<Value>, InterpError> {
    let name = id.name();
    let want = id.input_types().len();
    if inputs.len() != want {
        return Err(InterpError::RuntimeError(format!(
            "{name} expected {want} inputs, got {}",
            inputs.len()
        )));
    }
    let token_id = extract_cap(&inputs[0], ResourceId::Window, name)?;
    tracker.require_live(ResourceId::Window, token_id)?;
    let int = |i: usize| match &inputs[i] {
        Value::I64(v) => Ok(*v),
        other => Err(InterpError::RuntimeError(format!(
            "{name}: input {i} must be i64, got {other:?}"
        ))),
    };
    let text = |i: usize| match &inputs[i] {
        Value::Str(v) => Ok(&v[..]),
        other => Err(InterpError::RuntimeError(format!(
            "{name}: input {i} must be str, got {other:?}"
        ))),
    };
    let mut out = vec![Value::Cap {
        resource: ResourceId::Window,
        token_id,
    }];
    let status = |(ok, err): (bool, i64)| [Value::Bool(ok), Value::I64(err)];
    match id {
        BedrockId::UiSize => {
            let (w, h, scale) = host.ui_size();
            out.extend([w, h, scale].map(Value::I64));
        }
        BedrockId::UiSetTitle => out.extend(status(host.ui_set_title(text(1)?))),
        BedrockId::UiMeasureText => {
            let (w, h) = match measure_request(int(1)?, int(2)?, int(3)?, text(4)?) {
                Some((font, size, max_w)) => host.ui_measure_text(font, size, max_w, text(4)?),
                None => (0, 0),
            };
            out.extend([w, h].map(Value::I64));
        }
        BedrockId::UiPresent => {
            let frame = extract_bytes(&inputs[1], name, 1)?;
            out.extend(status(match bui::decode(frame) {
                Ok(cmds) => host.ui_present(frame, cmds),
                Err(e) => (false, e.errno()),
            }));
        }
        BedrockId::UiImageStat => {
            let data = extract_bytes(&inputs[1], name, 1)?;
            let (ok, w, h, format, color, err) = if data.len() > crate::ui::MAX_IMAGE_INPUT {
                crate::ui::stat_fail(crate::ui::EFBIG)
            } else {
                host.ui_image_stat(data)
            };
            out.push(Value::Bool(ok));
            out.extend([w, h, format, color, err].map(Value::I64));
        }
        BedrockId::UiImageLoad => {
            let data = extract_bytes(&inputs[1], name, 1)?;
            let (id, w, h, err) = if data.len() > crate::ui::MAX_IMAGE_INPUT {
                (0, 0, 0, crate::ui::EFBIG)
            } else {
                host.ui_image_load(data, int(2)?, int(3)?)
            };
            out.extend([id, w, h, err].map(Value::I64));
        }
        BedrockId::UiImageCreate => {
            let (id, err) = host.ui_image_create(int(1)?, int(2)?, int(3)?);
            out.extend([id, err].map(Value::I64));
        }
        BedrockId::UiImageEncodePng => {
            let (ok, png, err) = host.ui_image_encode_png(int(1)?);
            out.push(Value::Bool(ok));
            out.push(Value::Bytes(charged_bytes(png)?));
            out.push(Value::I64(err));
        }
        BedrockId::UiImageFree => out.extend(status(host.ui_image_free(int(1)?))),
        BedrockId::UiImageRender => {
            let frame = extract_bytes(&inputs[2], name, 2)?;
            out.extend(status(match bui::decode(frame) {
                Ok(cmds) => host.ui_image_render(int(1)?, frame, cmds),
                Err(e) => (false, e.errno()),
            }));
        }
        BedrockId::UiFontLoad => {
            let data = extract_bytes(&inputs[1], name, 1)?;
            let (id, err) = match font_load_request(data.len(), int(2)?) {
                Ok(face_index) => host.ui_font_load(data, face_index),
                Err(err) => (0, err),
            };
            out.extend([id, err].map(Value::I64));
        }
        BedrockId::UiFontFree => out.extend(status(match font_free_request(int(1)?) {
            Ok(font_id) => host.ui_font_free(font_id),
            Err(err) => (false, err),
        })),
        BedrockId::UiFontMetrics => {
            let font_id = int(1)?;
            let got = font_metrics_request(int(2)?)
                .and_then(|size_px| host.ui_font_metrics(font_id, size_px));
            out.push(Value::Bool(got.is_ok()));
            let (m, err) = match got {
                Ok(m) => (m, 0),
                Err(err) => (FontMetrics::default(), err),
            };
            out.extend(m.to_abi().map(Value::I64));
            out.push(Value::I64(err));
        }
        BedrockId::UiMeasureTextFx => {
            let (font_id, size_64, max_w_64) = (int(1)?, int(2)?, int(3)?);
            let text = extract_str(&inputs[4], name, 4)?;
            let (w, h) = match measure_fx_request(font_id, size_64, max_w_64, text) {
                Some((font, size, max_w)) => host.ui_measure_text_fx(font, size, max_w, text),
                None => (0, 0),
            };
            out.push(Value::I64(w));
            out.push(Value::I64(h));
        }
        BedrockId::UiTextAdvances => {
            let font_id = int(1)?;
            let size_64 = int(2)?;
            let text = extract_str(&inputs[3], name, 3)?;
            let got = text_advances_request(size_64, text)
                .and_then(|size| host.ui_text_advances(font_id, size, text));
            match got {
                Ok(bytes) => {
                    out.push(Value::Bool(true));
                    out.push(Value::Bytes(charged_bytes(bytes)?));
                    out.push(Value::I64(0));
                }
                Err(err) => {
                    out.push(Value::Bool(false));
                    out.push(Value::Bytes(Vec::new().into()));
                    out.push(Value::I64(err));
                }
            }
        }
        BedrockId::UiFontLineMetrics => {
            let font_id = int(1)?;
            let got = font_size_fx_request(int(2)?)
                .and_then(|size_64| host.ui_font_line_metrics(font_id, size_64));
            out.push(Value::Bool(got.is_ok()));
            let (m, err) = match got {
                Ok(m) => (m, 0),
                Err(err) => (
                    FontLineMetrics {
                        ascent_x1000: 0,
                        descent_x1000: 0,
                        line_gap_x1000: 0,
                        units_per_em: 0,
                    },
                    err,
                ),
            };
            out.extend(m.to_abi().map(Value::I64));
            out.push(Value::I64(err));
        }
        BedrockId::UiSetFullscreen => {
            let Value::Bool(enabled) = &inputs[1] else {
                return Err(InterpError::RuntimeError(format!(
                    "{name}: input 1 must be bool, got {:?}",
                    inputs[1]
                )));
            };
            out.extend(status(host.ui_set_fullscreen(*enabled)));
        }
        BedrockId::UiPollEvent => {
            let (kind, a, b, c, event_text) =
                host.ui_poll_event(clamp_timeout_ms(int(1)?)).to_abi();
            out.extend([kind, a, b, c].map(Value::I64));
            out.push(Value::Str(charged_str(event_text)?));
        }
        _ => {
            return Err(InterpError::RuntimeError(format!(
                "{name} is not a UI bedrock"
            )))
        }
    }
    Ok(out)
}

/// v0.20a `tls_accept_with_key`, shared by the interpreter and the BIRC VM. Both the `Conn` and
/// the `Key<EcdsaP384>` caps come back on every path; the session holds no reference to the key.
pub fn eval_tls_accept_with_key(
    inputs: &[Value],
    host: &mut dyn HostEnv,
    tracker: &mut TokenTracker,
) -> Result<Vec<Value>, InterpError> {
    let name = BedrockId::TlsAcceptWithKey.name();
    if inputs.len() != 3 {
        return Err(InterpError::RuntimeError(format!(
            "{name} expected 3 inputs, got {}",
            inputs.len()
        )));
    }
    let key_res = ResourceId::Key(KeyAlg::EcdsaP384);
    let ctok = extract_cap(&inputs[0], ResourceId::Conn, name)?;
    tracker.require_live(ResourceId::Conn, ctok)?;
    let ktok = extract_cap(&inputs[1], key_res.clone(), name)?;
    tracker.require_live(key_res.clone(), ktok)?;
    let chain = extract_bytes(&inputs[2], name, 2)?;
    let ttok = tracker.alloc_id();
    let (ok, err) = host.tls_accept_with_key(ctok, ktok, chain, ttok);
    if ok {
        tracker.mint_live(ResourceId::Tls, ttok);
    }
    Ok(vec![
        Value::Cap {
            resource: ResourceId::Conn,
            token_id: ctok,
        },
        Value::Cap {
            resource: key_res,
            token_id: ktok,
        },
        make_mint_sum(ResourceId::Tls, ok, ttok, None, err),
    ])
}

/// The v0.19a (CNSA 2.0 primitives) bedrocks, shared by the interpreter and the BIRC VM so the
/// two engines cannot disagree.
pub fn eval_v019a_bedrock(
    id: BedrockId,
    inputs: &[Value],
    host: &mut dyn HostEnv,
    tracker: &mut TokenTracker,
) -> Result<Vec<Value>, InterpError> {
    match id {
        BedrockId::Sha384 | BedrockId::Sha512 => {
            if inputs.len() != 1 {
                return Err(InterpError::RuntimeError(format!(
                    "{} expected 1 input",
                    id.name()
                )));
            }
            let data = extract_bytes(&inputs[0], id.name(), 0)?;
            let digest = if id == BedrockId::Sha384 {
                host.crypto_sha384(data)
            } else {
                host.crypto_sha512(data)
            };
            Ok(vec![Value::Bytes(charged_bytes(digest)?)])
        }
        BedrockId::KeygenHmacSha384 | BedrockId::KeygenHmacSha512 => {
            let name = id.name();
            if inputs.len() != 1 {
                return Err(InterpError::RuntimeError(format!(
                    "{name} expected 1 input"
                )));
            }
            let rtok = extract_cap(&inputs[0], ResourceId::KeyRng, name)?;
            tracker.require_live(ResourceId::KeyRng, rtok)?;
            let ktok = tracker.alloc_id();
            let (alg, (ok, err)) = if id == BedrockId::KeygenHmacSha384 {
                (
                    KeyAlg::HmacSha384,
                    host.crypto_keygen_hmac_sha384(rtok, ktok),
                )
            } else {
                (
                    KeyAlg::HmacSha512,
                    host.crypto_keygen_hmac_sha512(rtok, ktok),
                )
            };
            let child_res = ResourceId::Key(alg);
            if ok {
                tracker.mint_live(child_res.clone(), ktok);
            }
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::KeyRng,
                    token_id: rtok,
                },
                make_mint_sum(child_res, ok, ktok, None, err),
            ])
        }
        BedrockId::HmacSha384Sign | BedrockId::HmacSha512Sign => {
            let name = id.name();
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(format!(
                    "{name} expected 2 inputs"
                )));
            }
            let is384 = id == BedrockId::HmacSha384Sign;
            let key_res = ResourceId::Key(if is384 {
                KeyAlg::HmacSha384
            } else {
                KeyAlg::HmacSha512
            });
            let ktok = extract_cap(&inputs[0], key_res.clone(), name)?;
            tracker.require_live(key_res.clone(), ktok)?;
            let msg = extract_bytes(&inputs[1], name, 1)?;
            let (ok, tag, err) = if is384 {
                host.crypto_hmac_sha384_sign(ktok, msg)
            } else {
                host.crypto_hmac_sha512_sign(ktok, msg)
            };
            Ok(vec![
                Value::Cap {
                    resource: key_res,
                    token_id: ktok,
                },
                Value::Bool(ok),
                Value::Bytes(charged_bytes(tag)?),
                Value::I64(err),
            ])
        }
        BedrockId::HmacSha384Verify | BedrockId::HmacSha512Verify => {
            let name = id.name();
            if inputs.len() != 3 {
                return Err(InterpError::RuntimeError(format!(
                    "{name} expected 3 inputs"
                )));
            }
            let is384 = id == BedrockId::HmacSha384Verify;
            let key_res = ResourceId::Key(if is384 {
                KeyAlg::HmacSha384
            } else {
                KeyAlg::HmacSha512
            });
            let ktok = extract_cap(&inputs[0], key_res.clone(), name)?;
            tracker.require_live(key_res.clone(), ktok)?;
            let msg = extract_bytes(&inputs[1], name, 1)?;
            let tag = extract_bytes(&inputs[2], name, 2)?;
            let valid = if is384 {
                host.crypto_hmac_sha384_verify(ktok, msg, tag)
            } else {
                host.crypto_hmac_sha512_verify(ktok, msg, tag)
            };
            Ok(vec![
                Value::Cap {
                    resource: key_res,
                    token_id: ktok,
                },
                Value::Bool(valid),
            ])
        }
        // v0.20a ECDSA P-384.
        BedrockId::KeygenEcdsaP384 => {
            let name = id.name();
            if inputs.len() != 1 {
                return Err(InterpError::RuntimeError(format!(
                    "{name} expected 1 input"
                )));
            }
            let rtok = extract_cap(&inputs[0], ResourceId::KeyRng, name)?;
            tracker.require_live(ResourceId::KeyRng, rtok)?;
            let ktok = tracker.alloc_id();
            let (ok, pk, err) = host.crypto_keygen_ecdsa_p384(rtok, ktok);
            let child_res = ResourceId::Key(KeyAlg::EcdsaP384);
            if ok {
                tracker.mint_live(child_res.clone(), ktok);
            }
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::KeyRng,
                    token_id: rtok,
                },
                make_mint_pk_sum(child_res, ok, ktok, pk, err),
            ])
        }
        BedrockId::SignEcdsaP384 => {
            let name = id.name();
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(format!(
                    "{name} expected 2 inputs"
                )));
            }
            let key_res = ResourceId::Key(KeyAlg::EcdsaP384);
            let ktok = extract_cap(&inputs[0], key_res.clone(), name)?;
            tracker.require_live(key_res.clone(), ktok)?;
            let msg = extract_bytes(&inputs[1], name, 1)?;
            let (ok, sig, err) = host.crypto_sign_ecdsa_p384(ktok, msg);
            Ok(vec![
                Value::Cap {
                    resource: key_res,
                    token_id: ktok,
                },
                Value::Bool(ok),
                Value::Bytes(charged_bytes(sig)?),
                Value::I64(err),
            ])
        }
        BedrockId::VerifyEcdsaP384 => {
            let name = id.name();
            if inputs.len() != 3 {
                return Err(InterpError::RuntimeError(format!(
                    "{name} expected 3 inputs"
                )));
            }
            let pk = extract_bytes(&inputs[0], name, 0)?;
            let msg = extract_bytes(&inputs[1], name, 1)?;
            let sig = extract_bytes(&inputs[2], name, 2)?;
            Ok(vec![Value::Bool(
                host.crypto_verify_ecdsa_p384(pk, msg, sig),
            )])
        }
        BedrockId::KeyDestroyHmacSha384
        | BedrockId::KeyDestroyHmacSha512
        | BedrockId::KeyDestroyMlKem1024
        | BedrockId::KeyDestroyKdfSecret
        | BedrockId::KeyDestroyEcdsaP384 => {
            let alg = match id {
                BedrockId::KeyDestroyHmacSha384 => KeyAlg::HmacSha384,
                BedrockId::KeyDestroyHmacSha512 => KeyAlg::HmacSha512,
                BedrockId::KeyDestroyMlKem1024 => KeyAlg::MlKem1024,
                BedrockId::KeyDestroyEcdsaP384 => KeyAlg::EcdsaP384,
                _ => KeyAlg::KdfSecret,
            };
            eval_destroy_total(ResourceId::Key(alg), id.name(), inputs, host, tracker)
        }
        BedrockId::KeygenMlKem1024 => {
            if inputs.len() != 1 {
                return Err(InterpError::RuntimeError(
                    "KeygenMlKem1024 expected 1 input".into(),
                ));
            }
            let rtok = extract_cap(&inputs[0], ResourceId::KeyRng, "KeygenMlKem1024")?;
            tracker.require_live(ResourceId::KeyRng, rtok)?;
            let ktok = tracker.alloc_id();
            let (ok, ek, err) = host.crypto_keygen_mlkem1024(rtok, ktok);
            let child_res = ResourceId::Key(KeyAlg::MlKem1024);
            if ok {
                tracker.mint_live(child_res.clone(), ktok);
            }
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::KeyRng,
                    token_id: rtok,
                },
                make_mint_pk_sum(child_res, ok, ktok, ek, err),
            ])
        }
        BedrockId::MlKem1024Encap => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(
                    "MlKem1024Encap expected 2 inputs".into(),
                ));
            }
            let rtok = extract_cap(&inputs[0], ResourceId::KeyRng, "MlKem1024Encap")?;
            tracker.require_live(ResourceId::KeyRng, rtok)?;
            let ek = extract_bytes(&inputs[1], "MlKem1024Encap", 1)?;
            let ktok = tracker.alloc_id();
            let (ok, ct, err) = host.crypto_mlkem1024_encap(rtok, ktok, ek);
            let child_res = ResourceId::Key(KeyAlg::KdfSecret);
            if ok {
                tracker.mint_live(child_res.clone(), ktok);
            }
            let variants = vec![
                vec![Type::Bytes, Type::Cap(child_res.clone())],
                vec![Type::I64],
            ];
            let sum = if ok {
                Value::Sum {
                    variants,
                    tag: 0,
                    fields: vec![
                        Value::Bytes(charged_bytes(ct)?),
                        Value::Cap {
                            resource: child_res,
                            token_id: ktok,
                        },
                    ],
                }
            } else {
                Value::Sum {
                    variants,
                    tag: 1,
                    fields: vec![Value::I64(err)],
                }
            };
            Ok(vec![
                Value::Cap {
                    resource: ResourceId::KeyRng,
                    token_id: rtok,
                },
                sum,
            ])
        }
        BedrockId::MlKem1024Decap => {
            if inputs.len() != 2 {
                return Err(InterpError::RuntimeError(
                    "MlKem1024Decap expected 2 inputs".into(),
                ));
            }
            let key_res = ResourceId::Key(KeyAlg::MlKem1024);
            let ktok = extract_cap(&inputs[0], key_res.clone(), "MlKem1024Decap")?;
            tracker.require_live(key_res.clone(), ktok)?;
            let ct = extract_bytes(&inputs[1], "MlKem1024Decap", 1)?;
            let newtok = tracker.alloc_id();
            let (ok, err) = host.crypto_mlkem1024_decap(ktok, newtok, ct);
            let child_res = ResourceId::Key(KeyAlg::KdfSecret);
            if ok {
                tracker.mint_live(child_res.clone(), newtok);
            }
            Ok(vec![
                Value::Cap {
                    resource: key_res,
                    token_id: ktok,
                },
                make_mint_sum(child_res, ok, newtok, None, err),
            ])
        }
        BedrockId::HkdfSha384DeriveAes256Gcm
        | BedrockId::HkdfSha384DeriveHmacSha384
        | BedrockId::HkdfSha512DeriveHmacSha512
        | BedrockId::HkdfSha384DeriveKdfSecret => {
            let name = id.name();
            if inputs.len() != 3 {
                return Err(InterpError::RuntimeError(format!(
                    "{name} expected 3 inputs"
                )));
            }
            let (kind, out_alg) = hkdf_kind(id).expect("hkdf bedrock");
            let src_res = ResourceId::Key(KeyAlg::KdfSecret);
            let stok = extract_cap(&inputs[0], src_res.clone(), name)?;
            tracker.require_live(src_res.clone(), stok)?;
            let salt = extract_bytes(&inputs[1], name, 1)?;
            let info = extract_bytes(&inputs[2], name, 2)?;
            let newtok = tracker.alloc_id();
            let (ok, err) = host.crypto_hkdf_derive(kind, stok, newtok, salt, info);
            let child_res = ResourceId::Key(out_alg);
            if ok {
                tracker.mint_live(child_res.clone(), newtok);
            }
            Ok(vec![
                Value::Cap {
                    resource: src_res,
                    token_id: stok,
                },
                make_mint_sum(child_res, ok, newtok, None, err),
            ])
        }
        other => Err(InterpError::RuntimeError(format!(
            "{} is not a v0.19a bedrock",
            other.name()
        ))),
    }
}

fn into_buf(val: Value, op_name: &str, arg_idx: usize) -> Result<Vec<u8>, InterpError> {
    match val {
        Value::Buf(b) => Ok(b),
        other => Err(InterpError::RuntimeError(format!(
            "{op_name} arg {arg_idx} expected Buf, got {other:?}"
        ))),
    }
}

/// `off..off+len` as a range inside a buffer of `cap` bytes, or `None`.
fn buf_range(off: i64, len: i64, cap: usize) -> Option<std::ops::Range<usize>> {
    if off < 0 || len < 0 {
        return None;
    }
    let end = off.checked_add(len)?;
    if end as u64 > cap as u64 {
        return None;
    }
    Some(off as usize..end as usize)
}

/// The `Buf` primops (v0.8a). Shared by the interpreter and the BIRC VM so the
/// two engines cannot disagree. Takes ownership of linear `Buf` operands so
/// mutations happen in place without copying the backing `Vec<u8>`.
pub(crate) fn eval_buf_op(op: PrimOp, inputs: Vec<Value>) -> Result<Vec<Value>, InterpError> {
    let name = op.name();
    let expected = op.input_types().len();
    if inputs.len() != expected {
        return Err(InterpError::RuntimeError(format!(
            "{name} expected {expected} inputs, got {}",
            inputs.len()
        )));
    }
    let mut it = inputs.into_iter();
    match op {
        PrimOp::BufNew => {
            let len_v = it.next().unwrap();
            let fill_v = it.next().unwrap();
            let len = extract_i64(&len_v, name, 0)?;
            let fill = extract_i64(&fill_v, name, 1)?;
            if (0..=crate::ir::BUF_MAX_LEN).contains(&len) {
                charge_alloc(len as u64)?;
                Ok(vec![
                    Value::Bool(true),
                    Value::Buf(vec![(fill & 0xff) as u8; len as usize]),
                ])
            } else {
                Ok(vec![Value::Bool(false), Value::Buf(Vec::new())])
            }
        }
        PrimOp::BufOfBytes => {
            let b_v = it.next().unwrap();
            let b = extract_bytes(&b_v, name, 0)?;
            charge_alloc(b.len() as u64)?;
            Ok(vec![Value::Buf(b.to_vec())])
        }
        PrimOp::BufLen => {
            let b = into_buf(it.next().unwrap(), name, 0)?;
            let len = b.len() as i64;
            Ok(vec![Value::Buf(b), Value::I64(len)])
        }
        PrimOp::BufGet => {
            let b = into_buf(it.next().unwrap(), name, 0)?;
            let i_v = it.next().unwrap();
            let i = extract_i64(&i_v, name, 1)?;
            let (ok, byte) = match buf_range(i, 1, b.len()) {
                Some(r) => (true, b[r.start] as i64),
                None => (false, 0),
            };
            Ok(vec![Value::Buf(b), Value::Bool(ok), Value::I64(byte)])
        }
        PrimOp::BufSet => {
            let mut b = into_buf(it.next().unwrap(), name, 0)?;
            let i_v = it.next().unwrap();
            let byte_v = it.next().unwrap();
            let i = extract_i64(&i_v, name, 1)?;
            let byte = extract_i64(&byte_v, name, 2)?;
            let ok = match buf_range(i, 1, b.len()) {
                Some(r) if (0..=255).contains(&byte) => {
                    b[r.start] = byte as u8;
                    true
                }
                _ => false,
            };
            Ok(vec![Value::Buf(b), Value::Bool(ok)])
        }
        PrimOp::BufWrite => {
            let mut b = into_buf(it.next().unwrap(), name, 0)?;
            let off_v = it.next().unwrap();
            let data_v = it.next().unwrap();
            let off = extract_i64(&off_v, name, 1)?;
            let data = extract_bytes(&data_v, name, 2)?;
            let ok = match buf_range(off, data.len() as i64, b.len()) {
                Some(r) => {
                    b[r].copy_from_slice(data);
                    true
                }
                None => false,
            };
            Ok(vec![Value::Buf(b), Value::Bool(ok)])
        }
        PrimOp::BufSetU16Le | PrimOp::BufSetU32Le | PrimOp::BufSetU64Le => {
            let mut b = into_buf(it.next().unwrap(), name, 0)?;
            let off_v = it.next().unwrap();
            let val_v = it.next().unwrap();
            let off = extract_i64(&off_v, name, 1)?;
            let val = extract_i64(&val_v, name, 2)?;
            let width = match op {
                PrimOp::BufSetU16Le => 2,
                PrimOp::BufSetU32Le => 4,
                PrimOp::BufSetU64Le => 8,
                _ => unreachable!(),
            };
            let ok = match buf_range(off, width as i64, b.len()) {
                Some(r) => {
                    b[r].copy_from_slice(&val.to_le_bytes()[..width]);
                    true
                }
                None => false,
            };
            Ok(vec![Value::Buf(b), Value::Bool(ok)])
        }
        PrimOp::BufRead => {
            let b = into_buf(it.next().unwrap(), name, 0)?;
            let off_v = it.next().unwrap();
            let len_v = it.next().unwrap();
            let off = extract_i64(&off_v, name, 1)?;
            let len = extract_i64(&len_v, name, 2)?;
            let (ok, out) = match buf_range(off, len, b.len()) {
                Some(r) => {
                    charge_alloc(r.len() as u64)?;
                    (true, b[r].to_vec())
                }
                None => (false, Vec::new()),
            };
            Ok(vec![
                Value::Buf(b),
                Value::Bool(ok),
                Value::Bytes(out.into()),
            ])
        }
        PrimOp::BufFreeze => {
            let b = into_buf(it.next().unwrap(), name, 0)?;
            charge_alloc(b.len() as u64)?;
            Ok(vec![Value::Bytes(b.into())])
        }
        _ => Err(InterpError::RuntimeError(format!(
            "{name} is not a Buf primop"
        ))),
    }
}

/// Borrowed read-only bytes primops (`inputs` are the op's operands).
fn eval_bytes_read_op(
    op: PrimOp,
    inputs: &[&Value],
    fuel: &mut u64,
) -> Result<Vec<Value>, InterpError> {
    match op {
        PrimOp::BytesLen => {
            let b = extract_bytes(inputs[0], "BytesLen", 0)?;
            Ok(vec![Value::I64(b.len() as i64)])
        }
        PrimOp::BytesAt => {
            let b = extract_bytes(inputs[0], "BytesAt", 0)?;
            let idx = extract_i64(inputs[1], "BytesAt", 1)?;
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
        PrimOp::BytesFind | PrimOp::BytesFindAny => {
            let data = extract_bytes(inputs[0], op.name(), 0)?;
            let start = extract_i64(inputs[1], op.name(), 1)?;
            let pat = extract_bytes(inputs[2], op.name(), 2)?;
            let res = if op == PrimOp::BytesFind {
                binaric_embed::bytes_find_fuel(data, start, pat, fuel)
            } else {
                binaric_embed::bytes_find_any_fuel(data, start, pat, fuel)
            };
            let (found, idx) = res.map_err(|()| InterpError::OutOfFuel)?;
            Ok(vec![Value::Bool(found), Value::I64(idx)])
        }
        PrimOp::BytesU16Le | PrimOp::BytesU32Le | PrimOp::BytesU64Le => {
            let b = extract_bytes(inputs[0], op.name(), 0)?;
            let off = extract_i64(inputs[1], op.name(), 1)?;
            let width = match op {
                PrimOp::BytesU16Le => 2,
                PrimOp::BytesU32Le => 4,
                PrimOp::BytesU64Le => 8,
                _ => unreachable!(),
            };
            if let Ok(s) = usize::try_from(off) {
                if let Some(slice) = s.checked_add(width).and_then(|e| b.get(s..e)) {
                    let mut buf = [0u8; 8];
                    buf[..width].copy_from_slice(slice);
                    return Ok(vec![Value::Bool(true), Value::I64(i64::from_le_bytes(buf))]);
                }
            }
            Ok(vec![Value::Bool(false), Value::I64(0)])
        }
        _ => Err(InterpError::RuntimeError(format!(
            "PrimOp {op:?} is not a borrowed bytes read"
        ))),
    }
}

fn eval_prim_op(op: PrimOp, inputs: Vec<Value>, fuel: &mut u64) -> Result<Vec<Value>, InterpError> {
    let expected = op.input_types().len();
    if inputs.len() != expected {
        return Err(InterpError::RuntimeError(format!(
            "PrimOp {op:?} expected {expected} inputs, got {}",
            inputs.len()
        )));
    }
    match op {
        PrimOp::BufNew
        | PrimOp::BufOfBytes
        | PrimOp::BufLen
        | PrimOp::BufGet
        | PrimOp::BufSet
        | PrimOp::BufSetU16Le
        | PrimOp::BufSetU32Le
        | PrimOp::BufSetU64Le
        | PrimOp::BufWrite
        | PrimOp::BufRead
        | PrimOp::BufFreeze => eval_buf_op(op, inputs),
        PrimOp::BytesFind
        | PrimOp::BytesFindAny
        | PrimOp::BytesU16Le
        | PrimOp::BytesU32Le
        | PrimOp::BytesU64Le => {
            let refs: Vec<&Value> = inputs.iter().collect();
            eval_bytes_read_op(op, &refs, fuel)
        }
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
        | PrimOp::ShrS
        | PrimOp::LtU
        | PrimOp::Rotl
        | PrimOp::Rotr => {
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
                PrimOp::LtU => Value::Bool((a as u64) < (b as u64)),
                PrimOp::Rotl => Value::I64((a as u64).rotate_left(sh) as i64),
                PrimOp::Rotr => Value::I64((a as u64).rotate_right(sh) as i64),
                _ => unreachable!(),
            };
            Ok(vec![v])
        }
        PrimOp::BitNot | PrimOp::Clz | PrimOp::Ctz | PrimOp::Popcnt => {
            let a = extract_i64(&inputs[0], "PrimOp", 0)?;
            let v = match op {
                PrimOp::BitNot => Value::I64(!a),
                PrimOp::Clz => Value::I64((a as u64).leading_zeros() as i64),
                PrimOp::Ctz => Value::I64((a as u64).trailing_zeros() as i64),
                PrimOp::Popcnt => Value::I64((a as u64).count_ones() as i64),
                _ => unreachable!(),
            };
            Ok(vec![v])
        }
        PrimOp::DivS | PrimOp::RemS | PrimOp::DivU | PrimOp::RemU => {
            let a = extract_i64(&inputs[0], "PrimOp", 0)?;
            let b = extract_i64(&inputs[1], "PrimOp", 1)?;
            let ok = match op {
                PrimOp::DivS | PrimOp::RemS => !(b == 0 || (a == i64::MIN && b == -1)),
                PrimOp::DivU | PrimOp::RemU => b != 0,
                _ => unreachable!(),
            };
            if !ok {
                return Ok(vec![Value::Bool(false), Value::I64(0)]);
            }
            let out = match op {
                PrimOp::DivS => a / b,
                PrimOp::RemS => a % b,
                PrimOp::DivU => (a as u64 / b as u64) as i64,
                PrimOp::RemU => (a as u64 % b as u64) as i64,
                _ => unreachable!(),
            };
            Ok(vec![Value::Bool(true), Value::I64(out)])
        }
        PrimOp::StrEq | PrimOp::StrConcat => {
            let a = extract_str(&inputs[0], "PrimOp", 0)?;
            let b = extract_str(&inputs[1], "PrimOp", 1)?;
            let v = match op {
                PrimOp::StrEq => Value::Bool(a == b),
                PrimOp::StrConcat => {
                    let needed = (a.len() as u64).saturating_add(b.len() as u64);
                    charge_alloc(needed)?;
                    Value::Str(format!("{a}{b}").into())
                }
                _ => unreachable!(),
            };
            Ok(vec![v])
        }
        PrimOp::I64ToStr => {
            let a = extract_i64(&inputs[0], "I64ToStr", 0)?;
            let text = a.to_string();
            charge_alloc(text.len() as u64)?;
            Ok(vec![Value::Str(text.into())])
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
        PrimOp::BytesLen | PrimOp::BytesAt => {
            let refs: Vec<&Value> = inputs.iter().collect();
            eval_bytes_read_op(op, &refs, fuel)
        }
        PrimOp::BytesEq => {
            let a = extract_bytes(&inputs[0], "BytesEq", 0)?;
            let b = extract_bytes(&inputs[1], "BytesEq", 1)?;
            Ok(vec![Value::Bool(a == b)])
        }
        PrimOp::BytesConcat => {
            let a = extract_bytes(&inputs[0], "BytesConcat", 0)?;
            let b = extract_bytes(&inputs[1], "BytesConcat", 1)?;
            let needed = a
                .len()
                .checked_add(b.len())
                .ok_or_else(|| InterpError::RuntimeError("bytes concat length overflow".into()))?;
            charge_alloc(needed as u64)?;
            let mut out = Vec::with_capacity(a.len() + b.len());
            out.extend_from_slice(a);
            out.extend_from_slice(b);
            Ok(vec![Value::Bytes(out.into())])
        }
        PrimOp::BytesSlice => {
            let b = extract_bytes(&inputs[0], "BytesSlice", 0)?;
            let start = extract_i64(&inputs[1], "BytesSlice", 1)?;
            let len = extract_i64(&inputs[2], "BytesSlice", 2)?;
            if start < 0 || len < 0 {
                return Ok(vec![Value::Bool(false), Value::Bytes(Vec::new().into())]);
            }
            let s = start as usize;
            let l = len as usize;
            match s.checked_add(l) {
                Some(end) if end <= b.len() => {
                    charge_alloc(l as u64)?;
                    Ok(vec![Value::Bool(true), Value::Bytes(b[s..end].into())])
                }
                _ => Ok(vec![Value::Bool(false), Value::Bytes(Vec::new().into())]),
            }
        }
        PrimOp::BytesOfU8 => {
            let v = extract_i64(&inputs[0], "BytesOfU8", 0)?;
            charge_alloc(1)?;
            Ok(vec![Value::Bytes(vec![(v & 0xff) as u8].into())])
        }
        PrimOp::BytesOfU16Le | PrimOp::BytesOfU32Le | PrimOp::BytesOfU64Le => {
            let v = extract_i64(&inputs[0], op.name(), 0)?;
            let width = match op {
                PrimOp::BytesOfU16Le => 2,
                PrimOp::BytesOfU32Le => 4,
                PrimOp::BytesOfU64Le => 8,
                _ => unreachable!(),
            };
            charge_alloc(width as u64)?;
            Ok(vec![Value::Bytes(v.to_le_bytes()[..width].into())])
        }
        PrimOp::StrAsBytes => {
            let s = extract_str(&inputs[0], "StrAsBytes", 0)?;
            charge_alloc(s.len() as u64)?;
            Ok(vec![Value::Bytes(s.as_bytes().into())])
        }
        PrimOp::StrFromBytes => {
            let b = extract_bytes(&inputs[0], "StrFromBytes", 0)?;
            match std::str::from_utf8(b) {
                Ok(s) => {
                    charge_alloc(s.len() as u64)?;
                    Ok(vec![Value::Bool(true), Value::Str(s.into())])
                }
                Err(_) => Ok(vec![Value::Bool(false), Value::Str(String::new().into())]),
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
                vec![
                    HostArg::Cap(ResourceId::Stdout),
                    HostArg::Cap(ResourceId::Stdout)
                ],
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
            exec(
                &drop_prog,
                vec![HostArg::Cap(ResourceId::Stdout)],
                &mut host,
                10
            ),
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
            vec![
                HostResult::Cap(ResourceId::Kv),
                HostResult::I64(0),
                HostResult::I64(99)
            ]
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
        for (cid, src) in [
            (c1, SrcPort::RegionArg(r0, 0)),
            (c2, SrcPort::NodeOut(c1, 0)),
        ] {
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
        wrong_res_callee
            .program
            .regions
            .get_mut(&r0)
            .unwrap()
            .results = vec![Type::Bool];
        res_map.insert(target_hash, wrong_res_callee);
        assert!(matches!(
            exec_with_resolver(&caller, vec![HostArg::I64(1)], &mut host, &res_map, 10),
            Err(InterpError::RuntimeError(_))
        ));
    }

    #[test]
    fn eval_buf_op_mutates_in_place_without_reallocating() {
        let buf = vec![0u8; 4096];
        let orig_ptr = buf.as_ptr();

        let mut outs = eval_buf_op(
            PrimOp::BufSet,
            vec![Value::Buf(buf), Value::I64(10), Value::I64(0xab)],
        )
        .unwrap();
        assert_eq!(outs[1], Value::Bool(true));
        let buf = outs.remove(0);

        let mut outs = eval_buf_op(
            PrimOp::BufWrite,
            vec![buf, Value::I64(100), Value::Bytes(b"hello".to_vec().into())],
        )
        .unwrap();
        assert_eq!(outs[1], Value::Bool(true));
        let buf = outs.remove(0);

        let mut outs = eval_buf_op(PrimOp::BufGet, vec![buf, Value::I64(10)]).unwrap();
        assert_eq!(outs[1], Value::Bool(true));
        assert_eq!(outs[2], Value::I64(0xab));
        let buf = outs.remove(0);

        let mut outs = eval_buf_op(PrimOp::BufLen, vec![buf]).unwrap();
        assert_eq!(outs[1], Value::I64(4096));
        let buf = outs.remove(0);

        let mut outs =
            eval_buf_op(PrimOp::BufRead, vec![buf, Value::I64(100), Value::I64(5)]).unwrap();
        assert_eq!(outs[1], Value::Bool(true));
        assert_eq!(outs[2], Value::Bytes(b"hello".to_vec().into()));
        match outs.remove(0) {
            Value::Buf(out) => {
                assert_eq!(out.as_ptr(), orig_ptr);
                assert_eq!(out[10], 0xab);
                assert_eq!(&out[100..105], b"hello");
            }
            other => panic!("expected Buf, got {other:?}"),
        }
    }
}
