//! v0.23 multi-tenant isolate host: per-isolate memory budgets, shared ImageCache
//! deduplication, signed hot-reloadable routes, and a 1,000-tenant density proof.

use binaric::bundle::{write_keypair_files, Bundle, TrustedPubKey, SIG_ALG_ED25519};
use binaric::bytecode::{compile_to_bytecode, vm_exec_with_options, ImageCache, VmError};
use binaric::cloud::{serve_multi_tenant_on, HostServeConfig, MultiTenantHost, TenantConfig};
use binaric::hash::{canonicalize_and_hash, CommittedProgram};
use binaric::interp::{
    exec_with_limits, EmptyResolver, ExecLimits, HostResult, InterpError, RecordingHost,
};
use binaric::ir::SubgraphHash;
use binaric::sexpr::parse_program;
use binaric::store::Store;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("binaric_p44_{name}_{}_{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn commit(src: &str) -> CommittedProgram {
    canonicalize_and_hash(&parse_program(src).unwrap_or_else(|e| panic!("{e}\n{src}")))
        .unwrap_or_else(|e| panic!("{e:?}\n{src}"))
}

fn doubling_program() -> String {
    let mut src = String::from("(program [] () -> (bytes)\n  (%b0 (const bytes #x\"00\"))\n");
    for i in 0..25 {
        src.push_str(&format!(
            "  (%b{} (prim bytes_concat %b{} %b{}))\n",
            i + 1,
            i,
            i
        ));
    }
    src.push_str("  (results %b25))\n");
    src
}

fn hex_bytes(n: usize, fill: u8) -> String {
    let mut s = String::from("#x\"");
    for _ in 0..n {
        s.push_str(&format!("{fill:02x}"));
    }
    s.push('"');
    s
}

fn run_interp(prog: &CommittedProgram, limits: ExecLimits) -> Result<Vec<HostResult>, InterpError> {
    let mut host = RecordingHost::default();
    exec_with_limits(prog, vec![], &mut host, &EmptyResolver, limits)
}

fn run_birc(prog: &CommittedProgram, limits: ExecLimits) -> Result<Vec<HostResult>, VmError> {
    let image = compile_to_bytecode(prog);
    let mut host = RecordingHost::default();
    vm_exec_with_options(
        &image,
        vec![],
        &mut host,
        &EmptyResolver,
        limits,
        true,
        None,
    )
}

#[test]
fn exponential_bytes_concat_hits_memory_limit_on_both_engines() {
    let prog = commit(&doubling_program());
    let limits = ExecLimits {
        fuel: 10_000,
        max_mem_bytes: Some(64 * 1024),
    };
    let interp = run_interp(&prog, limits).unwrap_err();
    assert!(
        matches!(interp, InterpError::MemoryLimitExceeded { limit: 65536 }),
        "{interp:?}"
    );
    let birc = run_birc(&prog, limits).unwrap_err();
    assert!(
        matches!(birc, VmError::MemoryLimitExceeded { limit: 65536, .. }),
        "{birc:?}"
    );
}

#[test]
fn par_branches_share_the_isolate_memory_budget() {
    let chunk = hex_bytes(600, 0xab);
    let src = format!(
        r#"(program [] () -> (bytes bytes)
  ((%a %b)
    (par
      (branch
        (%x (const bytes {chunk}))
        (%y (const bytes {chunk}))
        (%z (prim bytes_concat %x %y))
        (results %z))
      (branch
        (%x (const bytes {chunk}))
        (%y (const bytes {chunk}))
        (%z (prim bytes_concat %x %y))
        (results %z))))
  (results %a %b))"#
    );
    let prog = commit(&src);
    // Each branch allocates a 1,200-byte concat. Together they exceed 2,000.
    let limits = ExecLimits {
        fuel: 10_000,
        max_mem_bytes: Some(2_000),
    };
    let interp = run_interp(&prog, limits).unwrap_err();
    assert!(
        matches!(interp, InterpError::MemoryLimitExceeded { .. }),
        "{interp:?}"
    );
    let birc = run_birc(&prog, limits).unwrap_err();
    assert!(
        matches!(birc, VmError::MemoryLimitExceeded { .. }),
        "{birc:?}"
    );

    let roomy = ExecLimits {
        fuel: 10_000,
        max_mem_bytes: Some(8_000),
    };
    let ok_i = run_interp(&prog, roomy).unwrap();
    let ok_b = run_birc(&prog, roomy).unwrap();
    assert_eq!(ok_i, ok_b);
}

#[test]
fn programs_under_budget_match_unlimited_runs() {
    let prog = commit(
        r#"(program [] () -> (bytes)
  (%a (const bytes #x"0102"))
  (%b (const bytes #x"0304"))
  (%c (prim bytes_concat %a %b))
  (results %c))"#,
    );
    let capped = ExecLimits {
        fuel: 1_000,
        max_mem_bytes: Some(1024),
    };
    let open = ExecLimits::fuel_only(1_000);
    assert_eq!(
        run_interp(&prog, capped).unwrap(),
        run_interp(&prog, open).unwrap()
    );
    assert_eq!(
        run_birc(&prog, capped).unwrap(),
        run_birc(&prog, open).unwrap()
    );
    assert_eq!(
        run_interp(&prog, capped).unwrap(),
        run_birc(&prog, capped).unwrap()
    );
}

struct Signer {
    alg: u16,
    public: Vec<u8>,
    secret: Vec<u8>,
    trusted: TrustedPubKey,
}

fn make_signer(dir: &TempDir) -> Signer {
    let (key, _) = write_keypair_files(&dir.path.join("signer"), SIG_ALG_ED25519).unwrap();
    let (alg, public, secret) = key.decoded_keys().unwrap();
    Signer {
        alg,
        public: public.clone(),
        secret: secret.to_vec(),
        trusted: TrustedPubKey {
            alg,
            pubkey: public,
        },
    }
}

fn sign(raw: &[u8], signer: &Signer) -> Vec<u8> {
    Bundle::sign_bundle_bytes(raw, signer.alg, &signer.public, &signer.secret)
        .unwrap()
        .0
}

fn echo_bundle(dir: &TempDir, name: &str, body: &str, signer: &Signer) -> Vec<u8> {
    let store = Store::open(dir.path.join(format!("store-{name}"))).unwrap();
    let src = format!(
        r#"(program [io http]
  ((%out (cap stdout)) (%http (cap http)) (%path str) (%key str) (%api_key str))
  -> ((cap stdout) (cap http))
  (%st (const i64 200))
  (%body (const str "{body}"))
  (%h (bedrock http_respond %http %st %body))
  (results %out %h))"#
    );
    let hash = store.put(&commit(&src)).unwrap();
    store.bind_name("main", hash).unwrap();
    let (raw, _) = Bundle::export_from_store(&store, &["main".to_string()], false, None).unwrap();
    sign(&raw, signer)
}

fn secret_bundle(dir: &TempDir, name: &str, signer: &Signer) -> Vec<u8> {
    let store = Store::open(dir.path.join(format!("store-{name}"))).unwrap();
    let src = r#"(program [secret http]
  ((%sec (cap secret)) (%http (cap http)) (%path str) (%key str) (%api_key str))
  -> ((cap secret) (cap http))
  (%k (const str "TOKEN"))
  ((%sec1 %val) (bedrock secret_get %sec %k))
  (%st (const i64 200))
  (%h (bedrock http_respond %http %st %val))
  (results %sec1 %h))"#;
    let hash = store.put(&commit(src)).unwrap();
    store.bind_name("main", hash).unwrap();
    let (raw, _) = Bundle::export_from_store(&store, &["main".to_string()], false, None).unwrap();
    sign(&raw, signer)
}

fn kv_bundle(dir: &TempDir, name: &str, signer: &Signer) -> Vec<u8> {
    let store = Store::open(dir.path.join(format!("store-{name}"))).unwrap();
    let src = r#"(program [kv http]
  ((%kv (cap kv)) (%http (cap http)) (%path str) (%key str) (%api_key str))
  -> ((cap kv) (cap http))
  (%k (const str "hits"))
  ((%kv1 %cur) (bedrock kv_get %kv %k))
  (%one (const i64 1))
  (%next (prim add %cur %one))
  (%kv2 (bedrock kv_put %kv1 %k %next))
  (%st (const i64 200))
  (%body (prim i64_to_str %next))
  (%h (bedrock http_respond %http %st %body))
  (results %kv2 %h))"#;
    let hash = store.put(&commit(src)).unwrap();
    store.bind_name("main", hash).unwrap();
    let (raw, _) = Bundle::export_from_store(&store, &["main".to_string()], false, None).unwrap();
    sign(&raw, signer)
}

fn mem_bomb_bundle(dir: &TempDir, signer: &Signer) -> Vec<u8> {
    let store = Store::open(dir.path.join("store-bomb")).unwrap();
    let mut src = String::from(
        "(program [http] ((%http (cap http)) (%path str) (%key str) (%api_key str)) -> ((cap http))\n  (%b0 (const bytes #x\"00\"))\n",
    );
    for i in 0..20 {
        src.push_str(&format!(
            "  (%b{} (prim bytes_concat %b{} %b{}))\n",
            i + 1,
            i,
            i
        ));
    }
    src.push_str("  (%n (prim bytes_len %b20))\n  (%st (const i64 200))\n  (%body (prim i64_to_str %n))\n  (%h (bedrock http_respond %http %st %body))\n  (results %h))\n");
    let hash = store.put(&commit(&src)).unwrap();
    store.bind_name("main", hash).unwrap();
    let (raw, _) = Bundle::export_from_store(&store, &["main".to_string()], false, None).unwrap();
    sign(&raw, signer)
}

fn fuel_bomb_bundle(dir: &TempDir, signer: &Signer) -> Vec<u8> {
    let store = Store::open(dir.path.join("store-fuel")).unwrap();
    let src = r#"(program [http] ((%http (cap http)) (%path str) (%key str) (%api_key str)) -> ((cap http))
  (%zero (const i64 0))
  (%one (const i64 1))
  (%n (theta ((%i i64 %zero))
    (%n1 (prim add %i %one))
    (%again (const bool true))
    (results %again %n1)))
  (%st (const i64 200))
  (%body (prim i64_to_str %n))
  (%h (bedrock http_respond %http %st %body))
  (results %h))"#;
    let hash = store.put(&commit(src)).unwrap();
    store.bind_name("main", hash).unwrap();
    let (raw, _) = Bundle::export_from_store(&store, &["main".to_string()], false, None).unwrap();
    sign(&raw, signer)
}

fn fs_bundle(dir: &TempDir, signer: &Signer) -> Vec<u8> {
    let store = Store::open(dir.path.join("store-fs")).unwrap();
    let src = r#"(program [fs] ((%root (cap fs_root))) -> ((cap fs_root))
  (results %root))"#;
    let hash = store.put(&commit(src)).unwrap();
    store.bind_name("main", hash).unwrap();
    let (raw, _) = Bundle::export_from_store(&store, &["main".to_string()], false, None).unwrap();
    sign(&raw, signer)
}

fn host_with(signer: &Signer) -> (Arc<MultiTenantHost>, HostServeConfig) {
    let cfg = HostServeConfig {
        trusted: vec![signer.trusted.clone()],
        workers: 4,
        max_queue: 64,
        ..HostServeConfig::default()
    };
    let host = Arc::new(MultiTenantHost::new(&cfg));
    (host, cfg)
}

fn load_bytes(host: &MultiTenantHost, id: &str, bytes: Vec<u8>) {
    let mut cfg = TenantConfig::new(id);
    cfg.bundle_bytes = Some(bytes);
    host.load_tenant(cfg).unwrap();
}

struct Server {
    host: Arc<MultiTenantHost>,
    addr: String,
    admin: Option<String>,
}

impl Server {
    fn start(host: Arc<MultiTenantHost>, mut cfg: HostServeConfig, admin: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        if admin {
            cfg.admin_listen = Some("127.0.0.1:0".to_string());
            cfg.admin_token = Some("test-admin-token".to_string());
            cfg.listen = addr.clone();
            let host_thread = Arc::clone(&host);
            let cfg_thread = cfg.clone();
            thread::spawn(move || {
                let _ = serve_multi_tenant_on(host_thread, listener, cfg_thread);
            });
            wait_ready(&addr);
            let admin_addr = wait_admin(&host);
            Self {
                host,
                addr,
                admin: Some(admin_addr),
            }
        } else {
            cfg.listen = addr.clone();
            let host_thread = Arc::clone(&host);
            thread::spawn(move || {
                let _ = serve_multi_tenant_on(host_thread, listener, cfg);
            });
            wait_ready(&addr);
            Self {
                host,
                addr,
                admin: None,
            }
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.host.request_stop();
    }
}

fn wait_admin(host: &MultiTenantHost) -> String {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(5) {
        if let Some(addr) = host.bound_admin() {
            wait_ready(&addr);
            return addr;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("admin server did not start");
}

fn wait_ready(addr: &str) {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(5) {
        if TcpStream::connect(addr).is_ok() {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("server at {addr} did not start");
}

fn http(addr: &str, req: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let status = raw
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = raw
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body)
}

fn get(addr: &str, path: &str) -> (u16, String) {
    http(
        addr,
        &format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
    )
}

#[test]
fn tenants_cannot_observe_each_others_kv_or_secrets() {
    let dir = TempDir::new("iso");
    let signer = make_signer(&dir);
    let (host, cfg) = host_with(&signer);
    let mut a = TenantConfig::new("alpha");
    a.bundle_bytes = Some(secret_bundle(&dir, "alpha", &signer));
    a.secrets.insert("TOKEN".into(), "alpha-secret".into());
    host.load_tenant(a).unwrap();
    let mut b = TenantConfig::new("beta");
    b.bundle_bytes = Some(kv_bundle(&dir, "beta", &signer));
    b.kv.insert("hits".into(), 40);
    host.load_tenant(b).unwrap();
    let mut a_kv = TenantConfig::new("alpha_kv");
    a_kv.bundle_bytes = Some(kv_bundle(&dir, "alpha-kv", &signer));
    a_kv.kv.insert("hits".into(), 1);
    host.load_tenant(a_kv).unwrap();

    let server = Server::start(Arc::clone(&host), cfg, false);
    let addr = server.addr.clone();
    let mut joins = Vec::new();
    for _ in 0..8 {
        let addr = addr.clone();
        joins.push(thread::spawn(move || {
            let (st, body) = get(&addr, "/fn/alpha");
            assert_eq!(st, 200, "{body}");
            assert_eq!(body, "alpha-secret");
            let (st, body) = get(&addr, "/fn/beta");
            assert_eq!(st, 200, "{body}");
            let n: i64 = body.parse().unwrap();
            assert!(n > 40, "{body}");
        }));
    }
    for j in joins {
        j.join().unwrap();
    }
    let (st, body) = get(&server.addr, "/fn/alpha");
    assert_eq!((st, body.as_str()), (200, "alpha-secret"));
    let (st, body) = get(&server.addr, "/fn/alpha_kv");
    assert_eq!(st, 200, "{body}");
    let n: i64 = body.parse().unwrap();
    assert!(n < 20, "alpha kv leaked beta traffic: {body}");
}

#[test]
fn hostile_tenants_return_5xx_while_healthy_tenants_stay_up() {
    let dir = TempDir::new("hostile");
    let signer = make_signer(&dir);
    let (host, cfg) = host_with(&signer);
    load_bytes(&host, "ok", echo_bundle(&dir, "ok", "healthy", &signer));
    let mut bomb = TenantConfig::new("bomb");
    bomb.bundle_bytes = Some(mem_bomb_bundle(&dir, &signer));
    bomb.max_mem_bytes = 8 * 1024;
    bomb.fuel = 50_000;
    host.load_tenant(bomb).unwrap();
    let mut spin = TenantConfig::new("spin");
    spin.bundle_bytes = Some(fuel_bomb_bundle(&dir, &signer));
    spin.fuel = 20;
    host.load_tenant(spin).unwrap();

    let server = Server::start(Arc::clone(&host), cfg, false);
    let addr = server.addr.clone();
    let healthy = {
        let addr = addr.clone();
        thread::spawn(move || {
            for _ in 0..12 {
                let (st, body) = get(&addr, "/fn/ok");
                assert_eq!(st, 200, "{body}");
                assert_eq!(body, "healthy");
            }
        })
    };
    let (st, body) = get(&addr, "/fn/bomb");
    assert_eq!(st, 503, "{body}");
    assert!(body.contains("memory limit exceeded"), "{body}");
    let (st, body) = get(&addr, "/fn/spin");
    assert_eq!(st, 504, "{body}");
    assert!(body.contains("out of fuel"), "{body}");
    healthy.join().unwrap();
    let (st, body) = get(&addr, "/fn/ok");
    assert_eq!((st, body.as_str()), (200, "healthy"));
}

#[test]
fn bad_bundles_are_rejected_and_live_tenant_keeps_serving() {
    let dir = TempDir::new("admit");
    let signer = make_signer(&dir);
    let (host, cfg) = host_with(&signer);
    let good = echo_bundle(&dir, "live", "live-v1", &signer);
    load_bytes(&host, "live", good.clone());

    let store = Store::open(dir.path.join("unsigned")).unwrap();
    let hash = store
        .put(&commit(
            r#"(program [] () -> (i64)
  (%n (const i64 1))
  (results %n))"#,
        ))
        .unwrap();
    store.bind_name("main", hash).unwrap();
    let (unsigned, _) =
        Bundle::export_from_store(&store, &["main".to_string()], false, None).unwrap();
    let mut bad = TenantConfig::new("live");
    bad.bundle_bytes = Some(unsigned);
    assert!(host.load_tenant(bad).is_err());

    let mut tampered = good.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xff;
    let mut bad = TenantConfig::new("live");
    bad.bundle_bytes = Some(tampered);
    assert!(host.load_tenant(bad).is_err());

    let mut fs = TenantConfig::new("live");
    fs.bundle_bytes = Some(fs_bundle(&dir, &signer));
    let err = host.load_tenant(fs).unwrap_err();
    assert!(
        err.contains("fs") || err.contains("FS") || err.contains("exceed"),
        "{err}"
    );

    let server = Server::start(Arc::clone(&host), cfg, false);
    let (st, body) = get(&server.addr, "/fn/live");
    assert_eq!((st, body.as_str()), (200, "live-v1"));
}

#[test]
fn hot_swap_and_unload_under_load_drop_no_requests() {
    let dir = TempDir::new("swap");
    let signer = make_signer(&dir);
    let (host, cfg) = host_with(&signer);

    // Shared helper plus two tenant roots.
    let helper = commit(
        r#"(program [] ((%x str)) -> (str)
  (results %x))"#,
    );
    let helper_hex: String = helper.hash.iter().map(|b| format!("{b:02x}")).collect();
    let store = Store::open(dir.path.join("shared")).unwrap();
    store.put(&helper).unwrap();
    let root_src = |label: &str| {
        format!(
            r#"(program [http] ((%http (cap http)) (%path str) (%key str) (%api_key str)) -> ((cap http))
  (%in (const str "{label}"))
  (%out (call #{helper_hex} [] (str) -> (str) %in))
  (%st (const i64 200))
  (%h (bedrock http_respond %http %st %out))
  (results %h))"#
        )
    };
    let h1 = store.put(&commit(&root_src("one"))).unwrap();
    store.bind_name("main", h1).unwrap();
    let (raw1, _) = Bundle::export_from_store(&store, &["main".to_string()], false, None).unwrap();
    let signed1 = sign(&raw1, &signer);
    store.unbind_name("main").unwrap();
    let h2 = store.put(&commit(&root_src("two"))).unwrap();
    store.bind_name("main", h2).unwrap();
    let (raw2, _) = Bundle::export_from_store(&store, &["main".to_string()], false, None).unwrap();
    let signed2 = sign(&raw2, &signer);

    load_bytes(&host, "swap", signed1);
    load_bytes(&host, "peer", signed2.clone());
    assert!(host.image_cache().len() >= 3);

    let server = Server::start(Arc::clone(&host), cfg, false);
    let addr = server.addr.clone();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let client = thread::spawn(move || {
        let mut n = 0u64;
        while !stop_c.load(Ordering::Relaxed) {
            let (st, body) = get(&addr, "/fn/swap");
            assert_eq!(st, 200, "{body}");
            assert!(body == "one" || body == "two", "{body}");
            n += 1;
        }
        n
    });
    thread::sleep(Duration::from_millis(80));
    load_bytes(&host, "swap", signed2);
    thread::sleep(Duration::from_millis(80));
    stop.store(true, Ordering::Relaxed);
    let served = client.join().unwrap();
    assert!(served > 0);

    let addr = server.addr.clone();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let peer_client = thread::spawn(move || {
        let mut n = 0u64;
        while !stop_c.load(Ordering::Relaxed) {
            let (st, body) = get(&addr, "/fn/peer");
            assert_eq!(st, 200, "{body}");
            assert_eq!(body, "two");
            n += 1;
        }
        n
    });
    thread::sleep(Duration::from_millis(40));
    host.unload_tenant("swap").unwrap();
    thread::sleep(Duration::from_millis(40));
    stop.store(true, Ordering::Relaxed);
    assert!(peer_client.join().unwrap() > 0);
    // Shared helper stays because peer still references it; swap-only root is gone.
    let live_after = host.image_cache().len();
    assert!(live_after >= 2, "shared cells pruned: {live_after}");
    let (st, body) = get(&server.addr, "/fn/peer");
    assert_eq!((st, body.as_str()), (200, "two"));
    let (st, _) = get(&server.addr, "/fn/swap");
    assert_eq!(st, 404);
}

#[test]
fn admin_api_requires_bearer_token_and_hot_loads() {
    let dir = TempDir::new("admin");
    let signer = make_signer(&dir);
    let (host, cfg) = host_with(&signer);
    let server = Server::start(Arc::clone(&host), cfg, true);
    let admin = server.admin.clone().unwrap();
    let bundle = echo_bundle(&dir, "admin", "admin-ok", &signer);

    let (st, _) = http(
        &admin,
        "GET /_admin/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st, 401);
    let (st, _) = http(
        &admin,
        "GET /_admin/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer wrong\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st, 401);

    let mut req = format!(
        "POST /_admin/tenants/admined HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer test-admin-token\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bundle.len()
    )
    .into_bytes();
    req.extend_from_slice(&bundle);
    let (st, body) = http_bytes(&admin, &req);
    assert_eq!(st, 200, "{body}");

    let (st, body) = get(&server.addr, "/fn/admined");
    assert_eq!((st, body.as_str()), (200, "admin-ok"));

    let (st, body) = http(
        &admin,
        "GET /_admin/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer test-admin-token\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st, 200, "{body}");
    assert!(body.contains("admined"), "{body}");
    assert!(body.contains("image_cache"), "{body}");

    let (st, body) = http(
        &admin,
        "DELETE /_admin/tenants/admined HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer test-admin-token\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st, 200, "{body}");
    let (st, _) = get(&server.addr, "/fn/admined");
    assert_eq!(st, 404);
}

fn http_bytes(addr: &str, req: &[u8]) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(req).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw);
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body)
}

#[test]
fn thousand_tenants_share_five_library_cells() {
    let dir = TempDir::new("scale");
    let signer = make_signer(&dir);
    let store = Store::open(dir.path.join("lib")).unwrap();
    let mut helper_hex = Vec::new();
    for i in 0..5 {
        let src = format!(
            "(program [] ((%x str)) -> (str)\n  (%p (const str \"h{i}\"))\n  (%y (prim str_concat %p %x))\n  (results %y))"
        );
        let prog = commit(&src);
        helper_hex.push(
            prog.hash
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
        );
        store.put(&prog).unwrap();
    }

    let (host, cfg) = host_with(&signer);
    let started = Instant::now();
    let mut bundles = Vec::with_capacity(1000);
    for i in 0..1000 {
        let mut src = String::from(
            "(program [http] ((%http (cap http)) (%path str) (%key str) (%api_key str)) -> ((cap http))\n",
        );
        let mut prev = "%path".to_string();
        for (n, hex) in helper_hex.iter().enumerate() {
            src.push_str(&format!(
                "  (%c{n} (call #{hex} [] (str) -> (str) {prev}))\n"
            ));
            prev = format!("%c{n}");
        }
        src.push_str(&format!(
            "  (%id (const str \"t{i}:\"))\n  (%body (prim str_concat %id {prev}))\n  (%st (const i64 200))\n  (%h (bedrock http_respond %http %st %body))\n  (results %h))\n"
        ));
        let hash = store.put(&commit(&src)).unwrap();
        let name = format!("t{i}");
        store.bind_name(&name, hash).unwrap();
        let (raw, _) =
            Bundle::export_from_store(&store, std::slice::from_ref(&name), false, None).unwrap();
        store.unbind_name(&name).unwrap();
        bundles.push(sign(&raw, &signer));
    }
    for (i, bytes) in bundles.into_iter().enumerate() {
        load_bytes(&host, &format!("t{i}"), bytes);
    }
    let load_ms = started.elapsed().as_millis();
    assert_eq!(
        host.image_cache().len(),
        1_005,
        "expected 1000 roots + 5 shared cells, got {}",
        host.image_cache().len()
    );
    let stats = host.image_cache().stats();
    println!(
        "v0.23 scale: load_ms={load_ms} cache_entries={} hits={} misses={}",
        stats.entries, stats.hits, stats.misses
    );

    let server = Server::start(Arc::clone(&host), cfg, false);
    let sample = [0usize, 1, 17, 255, 512, 999];
    let mut latencies = Vec::new();
    let addr = server.addr.clone();
    let mut joins = Vec::new();
    for id in sample {
        let addr = addr.clone();
        joins.push(thread::spawn(move || {
            let t0 = Instant::now();
            let (st, body) = get(&addr, &format!("/fn/t{id}"));
            let us = t0.elapsed().as_micros();
            assert_eq!(st, 200, "{body}");
            assert!(body.starts_with(&format!("t{id}:")), "{body}");
            assert!(body.contains("h0") && body.contains("h4"), "{body}");
            us
        }));
    }
    for j in joins {
        latencies.push(j.join().unwrap());
    }
    latencies.sort_unstable();
    let p50 = latencies[latencies.len() / 2];
    let p95 = latencies[(latencies.len() * 95) / 100];
    println!(
        "v0.23 scale: invoke_p50_us={p50} invoke_p95_us={p95} samples={}",
        latencies.len()
    );
}

#[test]
fn image_cache_retain_keeps_shared_hashes() {
    let cache = ImageCache::default();
    let a = SubgraphHash([1u8; 32]);
    let b = SubgraphHash([2u8; 32]);
    let prog = commit(
        r#"(program [] () -> (i64)
  (%n (const i64 7))
  (results %n))"#,
    );
    cache.insert(a, compile_to_bytecode(&prog));
    cache.insert(b, compile_to_bytecode(&prog));
    let mut live = std::collections::HashSet::new();
    live.insert(a);
    cache.retain_hashes(&live);
    assert_eq!(cache.len(), 1);
    assert!(cache.get(a).is_some());
    assert!(cache.get(b).is_none());
    let _ = BTreeMap::<String, i64>::new();
}
