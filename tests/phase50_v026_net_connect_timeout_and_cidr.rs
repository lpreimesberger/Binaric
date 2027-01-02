//! v0.26 timed connects (`net_connect_timeout` 213, `net_scoped_connect_timeout` 214) and the
//! `cidr:` / `lan` network policies, on the interpreter, the BIRC VM, native ELF and the
//! embedded VM.

use binaric::bytecode::{compile_to_bytecode, vm_exec, BedrockExtOp};
use binaric::hash::{canonicalize_and_hash, CommittedProgram, HASH_FORMAT_VERSION};
use binaric::interp::{
    exec_with_resolver, EmptyResolver, HostArg, HostEnv, HostResult, InterpError, NetPolicy,
    RecordingHost, SubgraphResolver,
};
use binaric::ir::{
    BedrockId, CapLaw, EffectMask, ResourceId, SubgraphHash, Type, MAX_CONNECT_TIMEOUT_MS,
    V026_BEDROCKS,
};
use binaric::llvm::{compile_to_native, emit_c_runtime_shim};
use binaric::os_host::OsHost;
use binaric::sexpr::{parse_program, print_program};
use binaric::skill::NET_PROBE_WORKER;
use binaric_embed::{
    vm_exec as embed_vm_exec, EmbedHost, HostArg as EmbedHostArg, ResourceId as EmbedRes,
    SliceResolver, VmScratch, XipImage,
};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const FUEL: u64 = 1_000_000;
const EACCES: i64 = 13;
const EINVAL: i64 = 22;
const ENOSYS: i64 = 38;
const ETIMEDOUT: i64 = 110;
const ECONNREFUSED: i64 = 111;

fn commit(src: &str) -> CommittedProgram {
    let prog = parse_program(src).unwrap_or_else(|e| panic!("parse failed: {e}\n{src}"));
    canonicalize_and_hash(&prog).unwrap_or_else(|e| panic!("check failed: {e}\n{src}"))
}

/// `-> (cap net, 0 on success or the errno)`, through `(cap net)`.
const DIRECT: &str = r#"(program [net] ((%n (cap net)) (%host bytes) (%port i64) (%ms i64)) -> ((cap net) i64)
  ((%n1 %sum) (bedrock net_connect_timeout %n %host %port %ms))
  (%r (match %sum
    (arm 0 (%c)
      ((%ok %err) (bedrock conn_close/2 %c))
      (results %err))
    (arm 1 (%e) (results %e))))
  (results %n1 %r))"#;

/// The same through `net_restrict %pol`; an errno of the restriction itself is negated.
const SCOPED: &str = r#"(program [net] ((%n (cap net)) (%host bytes) (%port i64) (%ms i64) (%pol bytes)) -> ((cap net) i64)
  ((%n1 %ssum) (bedrock net_restrict %n %pol))
  (%r (match %ssum
    (arm 0 (%s)
      ((%s1 %sum) (bedrock net_scoped_connect_timeout %s %host %port %ms))
      (%r1 (match %sum
        (arm 0 (%c)
          ((%ok %err) (bedrock conn_close/2 %c))
          (results %err))
        (arm 1 (%e) (results %e))))
      ((%sok %serr) (bedrock net_scoped_close/2 %s1))
      (results %r1))
    (arm 1 (%e) (results (prim sub 0 %e)))))
  (results %n1 %r))"#;

/// `net_scoped_connect`, whose policy matching is shared.
fn untimed() -> String {
    SCOPED.replace(
        "net_scoped_connect_timeout %s %host %port %ms",
        "net_scoped_connect %s %host %port",
    )
}

struct Prog {
    committed: CommittedProgram,
    elf: PathBuf,
}

/// Direct, scoped, and scoped without a timeout, each with its ELF; built once.
fn progs() -> &'static [Prog; 3] {
    static PROGS: OnceLock<[Prog; 3]> = OnceLock::new();
    PROGS.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("binaric_p50net_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        [
            ("direct", DIRECT.to_string()),
            ("scoped", SCOPED.to_string()),
            ("untimed", untimed()),
        ]
        .map(|(name, src)| {
            let committed = commit(&src);
            let c = dir.join(format!("{name}.c"));
            std::fs::write(&c, emit_c_runtime_shim(&committed)).unwrap();
            let out = Command::new("clang")
                .args(["-fsyntax-only", "-std=c99", "-Wall", "-Wextra", "-Werror"])
                .arg(&c)
                .output()
                .expect("invoke clang");
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            let elf = dir.join(name);
            compile_to_native(&committed, &EmptyResolver, &elf).expect("compile_to_native");
            Prog { committed, elf }
        })
    })
}

fn errno_of(r: &[HostResult]) -> i64 {
    match r[1] {
        HostResult::I64(v) => v,
        ref other => panic!("{other:?}"),
    }
}

fn on_host(vm: bool, prog: &Prog, args: Vec<HostArg>, host: &mut dyn HostEnv) -> i64 {
    let r = if vm {
        let image = compile_to_bytecode(&prog.committed);
        vm_exec(&image, args, host, &EmptyResolver, FUEL).unwrap()
    } else {
        exec_with_resolver(&prog.committed, args, host, &EmptyResolver, FUEL).unwrap()
    };
    errno_of(&r)
}

/// The result on each real engine: `[interp, vm, native]`. `pol` picks the scoped program.
fn connect_all(prog: &Prog, host: &[u8], port: i64, ms: i64, pol: Option<&str>) -> [i64; 3] {
    let mut args = vec![
        HostArg::Cap(ResourceId::Net),
        HostArg::Bytes(host.to_vec()),
        HostArg::I64(port),
        HostArg::I64(ms),
    ];
    args.extend(pol.map(|p| HostArg::Bytes(p.as_bytes().to_vec())));
    let hex = |b: &[u8]| {
        let digits: String = b.iter().map(|x| format!("{x:02x}")).collect();
        format!("#x\"{digits}\"")
    };
    let mut cmd = Command::new(&prog.elf);
    cmd.args([hex(host), port.to_string(), ms.to_string()]);
    cmd.args(pol.map(|p| hex(p.as_bytes())));
    let out = cmd.output().expect("run elf");
    let text = String::from_utf8(out.stdout).unwrap();
    let native = text.lines().next().and_then(|l| l.parse().ok());
    [
        on_host(false, prog, args.clone(), &mut OsHost::new()),
        on_host(true, prog, args, &mut OsHost::new()),
        native.unwrap_or_else(|| panic!("elf: {text:?} {}", String::from_utf8_lossy(&out.stderr))),
    ]
}

fn listener() -> (TcpListener, i64) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = i64::from(l.local_addr().unwrap().port());
    (l, port)
}

/// A loopback port that answers nothing: its accept queue is full, so new SYNs are dropped.
#[cfg(target_os = "linux")]
fn blackhole() -> (TcpListener, Vec<TcpStream>, i64) {
    let (l, port) = listener();
    let addr = l.local_addr().unwrap();
    let mut held = Vec::new();
    while let Ok(s) = TcpStream::connect_timeout(&addr, Duration::from_millis(300)) {
        held.push(s);
        assert!(held.len() < 10_000, "the accept queue never filled");
    }
    (l, held, port)
}

#[test]
fn metadata_wire_ops_and_text_round_trip() {
    let ids = [
        BedrockId::NetConnectTimeout,
        BedrockId::NetScopedConnectTimeout,
    ];
    assert_eq!(V026_BEDROCKS[1..], ids);
    assert_eq!(
        &BedrockId::ALL[BedrockId::ALL.len() - 13..BedrockId::ALL.len() - 10],
        &V026_BEDROCKS
    );
    assert_eq!(BedrockExtOp::from_u8(225), None);
    assert_eq!(HASH_FORMAT_VERSION, 3);
    let rows = [
        (
            213u8,
            "net_connect_timeout",
            "connect_timeout",
            ResourceId::Net,
        ),
        (
            214,
            "net_scoped_connect_timeout",
            "scoped_connect_timeout",
            ResourceId::NetScoped,
        ),
    ];
    for (id, (op, name, contract, parent)) in ids.into_iter().zip(rows) {
        assert_eq!(id.name(), name);
        assert_eq!(id.contract_id(), format!("binaric.net.{contract}/1"));
        assert_eq!(id.effect(), EffectMask::NET);
        id.verify_cap_law();
        let conn = Type::Cap(ResourceId::Conn);
        assert_eq!(
            id.cap_law(),
            CapLaw::MintDerived {
                parent: parent.clone(),
                child: conn.clone(),
            }
        );
        assert_eq!(
            id.input_types(),
            vec![Type::Cap(parent.clone()), Type::Bytes, Type::I64, Type::I64]
        );
        assert_eq!(
            id.output_types(),
            vec![
                Type::Cap(parent),
                Type::Sum(vec![vec![conn], vec![Type::I64]])
            ]
        );
        let ext = BedrockExtOp::from_bedrock_id(id).unwrap();
        assert_eq!(ext as u8, op);
        assert_eq!(BedrockExtOp::from_u8(op), Some(ext));
        assert_eq!(ext.to_bedrock_id(), id);
    }
    for src in [DIRECT, SCOPED] {
        let prog = commit(src);
        assert_eq!(commit(&print_program(&prog.program)).hash, prog.hash);
    }
}

#[test]
fn connects_and_is_refused_on_every_engine() {
    let [direct, scoped, untimed] = progs();
    let (l, port) = listener();
    for host in [&b"127.0.0.1"[..], b"localhost"] {
        assert_eq!(connect_all(direct, host, port, 5_000, None), [0; 3]);
    }
    for pol in [
        "host:127.0.0.1",
        "cidr:127.0.0.0/8",
        "lan",
        " lan ; ports:1-65535 ",
    ] {
        for prog in [scoped, untimed] {
            let r = connect_all(prog, b"127.0.0.1", port, 5_000, Some(pol));
            assert_eq!(r, [0; 3], "{pol}");
        }
    }
    drop(l);
    let r = connect_all(direct, b"127.0.0.1", port, 5_000, None);
    assert_eq!(r, [ECONNREFUSED; 3]);
    let r = connect_all(scoped, b"127.0.0.1", port, 5_000, Some("lan"));
    assert_eq!(r, [ECONNREFUSED; 3]);
}

#[cfg(target_os = "linux")]
#[test]
fn no_answer_is_etimedout_within_the_budget() {
    let [direct, scoped, _] = progs();
    let (_l, _held, port) = blackhole();
    for (prog, pol) in [(direct, None), (scoped, Some("cidr:127.0.0.0/8"))] {
        let t0 = Instant::now();
        let r = connect_all(prog, b"127.0.0.1", port, 400, pol);
        let took = t0.elapsed();
        assert_eq!(r, [ETIMEDOUT; 3]);
        // Three engines in turn; the kernel alone would retry for minutes.
        assert!(
            took >= Duration::from_millis(1_200) && took < Duration::from_secs(20),
            "{took:?}"
        );
    }
}

#[test]
fn a_timed_connection_is_blocking_and_usable() {
    let (l, port) = listener();
    let mut h = OsHost::new();
    assert_eq!(
        h.net_connect_timeout(1, b"127.0.0.1", port, 2_000, 7),
        (true, 0)
    );
    let (mut peer, _) = l.accept().unwrap();
    let t = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        std::io::Write::write_all(&mut peer, b"late").unwrap();
    });
    assert_eq!(h.conn_read(7, 16), (true, b"late".to_vec(), 0));
    t.join().unwrap();
    // Native: the program reads what arrives after the connect, so the socket must block.
    let prog = commit(
        r#"(program [net] ((%n (cap net)) (%host bytes) (%port i64) (%ms i64)) -> ((cap net) bytes i64)
  ((%n1 %sum) (bedrock net_connect_timeout %n %host %port %ms))
  ((%d %r) (match %sum
    (arm 0 (%c)
      ((%c1 %ok %data %err) (bedrock conn_read %c 16))
      ((%cok %cerr) (bedrock conn_close/2 %c1))
      (results %data %err))
    (arm 1 (%e) (results #x"" %e))))
  (results %n1 %d %r))"#,
    );
    let elf = std::env::temp_dir().join(format!("binaric_p50net_read_{}", std::process::id()));
    compile_to_native(&prog, &EmptyResolver, &elf).unwrap();
    let t = std::thread::spawn(move || {
        let (mut peer, _) = l.accept().unwrap();
        std::thread::sleep(Duration::from_millis(200));
        std::io::Write::write_all(&mut peer, b"late").unwrap();
    });
    let out = Command::new(&elf)
        .args(["#x\"3132372e302e302e31\"", &port.to_string(), "2000"])
        .output()
        .unwrap();
    t.join().unwrap();
    let _ = std::fs::remove_file(&elf);
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(text.lines().collect::<Vec<_>>(), ["#x\"6c617465\"", "0"]);
}

struct NullEmbed;

impl EmbedHost for NullEmbed {
    fn stdout_write(&mut self, _msg: &str) {}
    fn kv_get(&mut self, _key: &str) -> i64 {
        0
    }
    fn kv_put(&mut self, _key: &str, _val: i64) {}
    fn clock_now_ms(&mut self) -> i64 {
        0
    }
}

fn embed_errno(op: &str, res: &str, cap: EmbedRes, host: &[u8], port: i64, ms: i64) -> i64 {
    let src = format!(
        r#"(program [net] ((%n (cap {res})) (%host bytes) (%port i64) (%ms i64)) -> ((cap {res}) (sum ((cap conn)) (i64)))
  ((%n1 %sum) (bedrock {op} %n %host %port %ms))
  (results %n1 %sum))"#
    );
    let exec = compile_to_bytecode(&commit(&src)).to_exec_bytes();
    assert!(XipImage::validate(&exec, 0).is_err(), "requires NET effect");
    let xip = XipImage::validate(&exec, EffectMask::NET.bits()).expect("decodes");
    let mut scr: VmScratch<128, 4096> = VmScratch::new();
    let eo = embed_vm_exec(
        &xip,
        &[
            EmbedHostArg::Cap(cap),
            EmbedHostArg::Bytes(host),
            EmbedHostArg::I64(port),
            EmbedHostArg::I64(ms),
        ],
        &mut NullEmbed,
        &SliceResolver(&[]),
        &mut scr,
        100_000,
    )
    .expect("embed vm_exec");
    let out = binaric::embed_demo::embed_outputs_to_host(&xip, &eo).expect("embed outputs");
    match &out[1] {
        HostResult::Sum { tag: 1, fields, .. } => match fields[..] {
            [HostResult::I64(e)] => e,
            ref other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    }
}

#[test]
fn bad_arguments_are_einval_everywhere_before_the_policy() {
    let [direct, scoped, _] = progs();
    let ok = &b"127.0.0.1"[..];
    for (host, port, ms) in [
        (ok, 80, 0),
        (ok, 80, -1),
        (ok, 80, MAX_CONNECT_TIMEOUT_MS + 1),
        (ok, 0, 100),
        (ok, -1, 100),
        (ok, 65_536, 100),
        (b"127.0.0.1\0", 80, 100),
        (b"\xff\xfe", 80, 100),
        (b"", 80, 100),
    ] {
        let what = format!("{host:?}:{port} {ms}ms");
        assert_eq!(
            connect_all(direct, host, port, ms, None),
            [EINVAL; 3],
            "{what}"
        );
        // A policy that would refuse the target does not hide the bad argument.
        let r = connect_all(scoped, host, port, ms, Some("host:other;port:1"));
        assert_eq!(r, [EINVAL; 3], "{what}");
        let mut rec = RecordingHost::default();
        assert_eq!(
            rec.net_connect_timeout(1, host, port, ms, 2),
            (false, EINVAL)
        );
        assert_eq!(
            rec.net_scoped_connect_timeout(1, host, port, ms, 2),
            (false, EINVAL)
        );
        for (op, res, cap) in [
            ("net_connect_timeout", "net", EmbedRes::Net),
            (
                "net_scoped_connect_timeout",
                "net_scoped",
                EmbedRes::NetScoped,
            ),
        ] {
            assert_eq!(embed_errno(op, res, cap, host, port, ms), EINVAL, "{what}");
            assert_eq!(embed_errno(op, res, cap, ok, 80, 100), ENOSYS);
        }
    }
}

#[test]
fn recording_host_connects_or_refuses_deterministically() {
    let mut h = RecordingHost::default();
    assert!(h.net_listen(1, b"10.1.2.3", 80, 2).0);
    assert_eq!(h.net_connect_timeout(1, b"10.1.2.3", 80, 5, 3), (true, 0));
    let refused = (false, ECONNREFUSED);
    assert_eq!(h.net_connect_timeout(1, b"10.1.2.3", 81, 5, 4), refused);
    assert_eq!(h.net_restrict(1, b"cidr:10.1.0.0/16;port:80", 5), (true, 0));
    let mut scoped = |host: &[u8], port, tok| h.net_scoped_connect_timeout(5, host, port, 5, tok);
    assert_eq!(scoped(b"10.1.2.3", 80, 6), (true, 0));
    assert_eq!(scoped(b"10.1.2.3", 81, 7), (false, EACCES));
    assert_eq!(scoped(b"10.2.2.3", 80, 8), (false, EACCES));
    assert_eq!(scoped(b"10.1.2.4", 80, 9), refused);
}

#[test]
fn cidr_and_lan_match_exactly_their_ranges() {
    let allows = |pol: &str, ip: &str| NetPolicy::parse(pol.as_bytes()).unwrap().allows(ip, 80);
    for (pol, inside, outside) in [
        ("cidr:0.0.0.0/0", "8.8.8.8", "::1"),
        ("cidr:::/0", "2001:db8::1", "8.8.8.8"),
        ("cidr:192.168.1.7/32", "192.168.1.7", "192.168.1.6"),
        ("cidr:192.168.1.0/24", "192.168.1.255", "192.168.2.0"),
        // Host bits in the address are ignored.
        ("cidr:192.168.1.77/24", "192.168.1.1", "192.168.0.255"),
        ("cidr:10.0.0.0/9", "10.127.255.255", "10.128.0.0"),
        ("cidr:2001:db8::1/128", "2001:db8::1", "2001:db8::2"),
        ("cidr:2001:db8::/33", "2001:db8:7fff::", "2001:db8:8000::"),
        // A mapped address is the IPv4 address it reaches.
        ("cidr:10.0.0.0/8", "::ffff:10.1.1.1", "::ffff:11.1.1.1"),
        ("cidr:::/0", "::1", "::ffff:8.8.8.8"),
        ("lan", "10.0.0.0", "9.255.255.255"),
        ("lan", "10.255.255.255", "11.0.0.0"),
        ("lan", "172.16.0.0", "172.15.255.255"),
        ("lan", "172.31.255.255", "172.32.0.0"),
        ("lan", "192.168.0.0", "192.167.255.255"),
        ("lan", "192.168.255.255", "192.169.0.0"),
        ("lan", "127.0.0.1", "128.0.0.0"),
        ("lan", "169.254.255.255", "169.255.0.0"),
        ("lan", "::1", "::2"),
        ("lan", "fc00::", "fbff:ffff::"),
        ("lan", "fdff:ffff::1", "fe00::"),
        ("lan", "fe80::1", "fe7f:ffff::"),
        ("lan", "febf:ffff::1", "fec0::"),
        ("lan", "::ffff:192.168.0.1", "::ffff:8.8.8.8"),
        ("lan", "127.255.255.255", "0.0.0.0"),
    ] {
        assert!(allows(pol, inside), "{pol} should allow {inside}");
        assert!(!allows(pol, outside), "{pol} should refuse {outside}");
    }
    // Only IP literals, in their one unambiguous spelling.
    for host in [
        "localhost",
        "router.lan",
        "127.1",
        "0177.0.0.1",
        "2130706433",
        "",
        " 127.0.0.1",
        "fe80::1%lo",
        "[::1]",
    ] {
        assert!(!allows("lan", host), "{host}");
        assert!(!allows("cidr:0.0.0.0/0", host), "{host}");
    }
    let p = NetPolicy::parse(b"lan;ports:20-30").unwrap();
    assert!(p.allows("10.0.0.1", 20) && p.allows("10.0.0.1", 30));
    assert!(!p.allows("10.0.0.1", 19) && !p.allows("10.0.0.1", 31));
}

/// The C parser and matcher must agree with `NetPolicy`; ELF runs are the only way in.
#[test]
fn policies_agree_across_engines() {
    let [_, scoped, untimed] = progs();
    for pol in [
        "cidr:10.0.0.0",
        "cidr:10.0.0.0/",
        "cidr:10.0.0.0/33",
        "cidr:10.0.0.0/+8",
        "cidr:10.0.0.0/-1",
        "cidr:10.0.0.0/8/8",
        "cidr:10.0.0/8",
        "cidr:010.0.0.0/8",
        "cidr:::1/129",
        "cidr:::1/4294967296",
        "cidr:localhost/8",
        "cidr:/8",
        "cidr:",
        "lan:",
        "LAN",
        "lan;lan",
        "lan;cidr:10.0.0.0/8",
        "cidr:10.0.0.0/8;cidr:10.0.0.0/8",
        "host:a;cidr:10.0.0.0/8",
        "host:a;lan",
        "lan;port:0",
        "lan;",
        "port:80",
    ] {
        assert_eq!(NetPolicy::parse(pol.as_bytes()), Err(EINVAL), "{pol}");
        let r = connect_all(scoped, b"127.0.0.1", 9, 50, Some(pol));
        assert_eq!(r, [-EINVAL; 3], "{pol}");
    }
    let (_l, port) = listener();
    let closed_ports = format!("lan;port:{}", if port == 1 { 2 } else { 1 });
    for (host, pol) in [
        ("8.8.8.8", "lan"),
        ("172.32.0.1", "lan"),
        ("2606:4700::1111", "lan"),
        ("::ffff:8.8.8.8", "lan"),
        ("::ffff:127.0.0.1", "cidr:::/0"),
        ("localhost", "lan"),
        ("localhost", "cidr:127.0.0.0/8"),
        ("127.1", "lan"),
        ("127.0.0.1", "cidr:127.0.0.2/31"),
        ("127.0.0.1", closed_ports.as_str()),
    ] {
        for prog in [scoped, untimed] {
            let r = connect_all(prog, host.as_bytes(), port, 2_000, Some(pol));
            assert_eq!(r, [EACCES; 3], "{host} under {pol}");
        }
    }
    for pol in ["cidr:127.0.0.0/31", "cidr:0.0.0.0/0", "cidr:127.0.0.1/32"] {
        let r = connect_all(scoped, b"127.0.0.1", port, 2_000, Some(pol));
        assert_eq!(r, [0; 3], "{pol}");
    }
}

#[test]
fn restricting_cannot_widen_the_host_policy() {
    let [direct, scoped, untimed] = progs();
    let (_l, port) = listener();
    for vm in [false, true] {
        let run = |prog: &Prog, root: &str, pol: Option<&str>| {
            let mut h = OsHost::new();
            h.root_net_policy = Some(NetPolicy::parse(root.as_bytes()).unwrap());
            let mut args = vec![
                HostArg::Cap(ResourceId::Net),
                HostArg::Bytes(b"127.0.0.1".to_vec()),
                HostArg::I64(port),
                HostArg::I64(2_000),
            ];
            args.extend(pol.map(|p| HostArg::Bytes(p.as_bytes().to_vec())));
            on_host(vm, prog, args, &mut h)
        };
        assert_eq!(run(direct, "lan", None), 0);
        assert_eq!(run(direct, "cidr:10.0.0.0/8", None), EACCES);
        for prog in [scoped, untimed] {
            assert_eq!(run(prog, "cidr:10.0.0.0/8", Some("cidr:0.0.0.0/0")), EACCES);
            assert_eq!(run(prog, "cidr:10.0.0.0/8", Some("host:127.0.0.1")), EACCES);
            assert_eq!(run(prog, "lan", Some("cidr:10.0.0.0/8")), EACCES);
            assert_eq!(run(prog, "lan", Some("cidr:127.0.0.1/32")), 0);
        }
    }
}

struct One(CommittedProgram);

impl SubgraphResolver for One {
    fn resolve(&self, hash: SubgraphHash) -> Result<CommittedProgram, InterpError> {
        assert_eq!(hash, SubgraphHash(self.0.hash));
        Ok(self.0.clone())
    }
}

/// The skill guide's worker, spawned once per port the way the guide says to.
#[test]
fn the_documented_worker_probes_concurrently() {
    let worker = One(commit(NET_PROBE_WORKER));
    let probe = |k: usize| {
        format!(
            r#"
        ((%n{b} %ns{k}) (bedrock net_restrict %n{k} %pol))
        ((%tx{b} %ts{k}) (typed tx_dup_t i64 %tx{k}))
        (%s{b} (match %ns{k}
          (arm 0 (%w)
            (%sa (match %ts{k}
              (arm 0 (%t)
                ((%s_ %sp) (spawn #{hash} [net sched] ((cap net_scoped) (cap (tx_t i64)) bytes i64 i64) %s{k} %w %t %host %p{k} %ms))
                (%z (match %sp
                  (arm 0 () (results 0))
                  (arm 1 (%rw %rt %_h %_p %_m %e)
                    ((%_a %_b) (bedrock net_scoped_close/2 %rw))
                    ((%_c %_d) (typed tx_close_t/2 i64 %rt))
                    (results %e))))
                (results %s_))
              (arm 1 (%e)
                ((%_a %_b) (bedrock net_scoped_close/2 %w))
                (results %s{k}))))
            (results %sa))
          (arm 1 (%e)
            (%sb (match %ts{k}
              (arm 0 (%t)
                ((%_c %_d) (typed tx_close_t/2 i64 %t))
                (results %s{k}))
              (arm 1 (%_e) (results %s{k}))))
            (results %sb))))"#,
            b = k + 1,
            hash = SubgraphHash(worker.0.hash).to_hex(),
        )
    };
    let src = format!(
        r#"(program [net sched] ((%n0 (cap net)) (%sched (cap sched)) (%host bytes) (%p0 i64) (%p1 i64) (%ms i64) (%pol bytes)) -> ((cap net) (cap sched) i64 i64)
  ((%s0 %ch) (typed chan_new_t i64 %sched))
  ((%n %s %a %b) (match %ch
    (arm 0 (%tx0 %rx){}{}
        ((%_x %_y) (typed tx_close_t/2 i64 %tx2))
        ((%s3 %rx0) (seq %s2 %rx))
        ((%rx1 %ok1 %v1 %_e1) (typed chan_recv_t i64 %rx0))
        ((%rx2 %ok2 %v2 %_e2) (typed chan_recv_t i64 %rx1))
        ((%_u %_v) (typed rx_close_t/2 i64 %rx2))
        (results %n2 %s3 (select %ok1 %v1 (prim sub -1 %_e1)) (select %ok2 %v2 (prim sub -1 %_e2))))
    (arm 1 (%e) (results %n0 %s0 %e %e))))
  (results %n %s %a %b))"#,
        probe(0),
        probe(1)
    );
    let prog = commit(&src);
    let (_l, open) = listener();
    let closed = {
        let (l, port) = listener();
        drop(l);
        port
    };
    for vm in [false, true] {
        let args = vec![
            HostArg::Cap(ResourceId::Net),
            HostArg::Cap(ResourceId::Sched),
            HostArg::Bytes(b"127.0.0.1".to_vec()),
            HostArg::I64(open),
            HostArg::I64(closed),
            HostArg::I64(5_000),
            HostArg::Bytes(b"lan".to_vec()),
        ];
        let mut h = OsHost::new();
        h.root_net_policy = Some(NetPolicy::parse(b"cidr:127.0.0.0/8").unwrap());
        let r = if vm {
            vm_exec(&compile_to_bytecode(&prog), args, &mut h, &worker, FUEL).unwrap()
        } else {
            exec_with_resolver(&prog, args, &mut h, &worker, FUEL).unwrap()
        };
        let mut got = r[2..]
            .iter()
            .map(|v| match v {
                HostResult::I64(v) => *v,
                other => panic!("{other:?}"),
            })
            .collect::<Vec<_>>();
        got.sort_unstable();
        assert_eq!(got, [0, ECONNREFUSED]);
    }
}
