//! v0.8b: sealed TLS contracts at the wire level (no real TLS here).
//! Proves the five `tls_*` ops parse, canonicalize, round-trip, validate in the
//! `no_std` VM, and behave identically on all three engines against hosts with
//! no TLS (`ENOSYS` 38, the `Conn` always comes back).

use binaric::bytecode::{compile_to_bytecode, vm_exec, BytecodeImage};
use binaric::check::check_commit;
use binaric::embed_demo::embed_outputs_to_host;
use binaric::hash::{canonicalize_and_hash, CommittedProgram};
use binaric::interp::{
    exec_with_resolver, HostArg, HostResult, InterpError, RecordingHost, SubgraphResolver,
};
use binaric::ir::{ResourceId, SubgraphHash};
use binaric::sexpr::{parse_program, print_program};
use binaric_embed::{
    vm_exec as embed_vm_exec, EmbedHost, HostArg as EmbedHostArg, ResourceId as EmbedResourceId,
    SliceResolver, VmScratch, XipImage, EFFECT_CRYPTO, EFFECT_NET,
};

const TLS_SRC: &str = r#"(program [net crypto] ((%c1 (cap conn)) (%c2 (cap conn)) (%name bytes)) -> ((sum () ((cap conn) i64)) (sum () ((cap conn) i64)) (sum () ((cap tls) i64)) (sum () ((cap tls) i64)) i64 i64)
  ((%c1b %s1) (bedrock tls_connect %c1 %name))
  ((%cl1 %e1)
    (match %s1
      (arm 0 (%t)
        (%msg (const bytes #x"6869"))
        (%m (const i64 16))
        ((%t1 %_w %_n) (bedrock tls_write %t %msg))
        ((%t2 %_r %_d %_e) (bedrock tls_read %t1 %m))
        (%cl (bedrock tls_close %t2))
        (%z (const i64 0))
        (results %cl %z))
      (arm 1 (%e)
        (%nok (inject (sum () ((cap tls) i64)) 0))
        (results %nok %e))))
  ((%c2b %s2) (bedrock tls_accept %c2))
  ((%cl2 %e2)
    (match %s2
      (arm 0 (%t)
        (%cl (bedrock tls_close %t))
        (%z (const i64 0))
        (results %cl %z))
      (arm 1 (%e)
        (%nok (inject (sum () ((cap tls) i64)) 0))
        (results %nok %e))))
  (%cc1 (bedrock conn_close %c1b))
  (%cc2 (bedrock conn_close %c2b))
  (results %cc1 %cc2 %cl1 %cl2 %e1 %e2))"#;

struct NoResolver;
impl SubgraphResolver for NoResolver {
    fn resolve(&self, hash: SubgraphHash) -> Result<CommittedProgram, InterpError> {
        Err(InterpError::RuntimeError(format!(
            "missing subgraph {}",
            hash.to_hex()
        )))
    }
}

fn compile_src(src: &str) -> CommittedProgram {
    let prog = parse_program(src).unwrap_or_else(|e| panic!("parse failed: {e}"));
    canonicalize_and_hash(&prog).unwrap_or_else(|e| panic!("check failed: {e}"))
}

/// An embed host that implements only the required methods: every `tls_*` is the
/// trait default (`ENOSYS`).
struct DefaultEmbedHost;
impl EmbedHost for DefaultEmbedHost {
    fn stdout_write(&mut self, _msg: &str) {}
    fn kv_get(&mut self, _key: &str) -> i64 {
        0
    }
    fn kv_put(&mut self, _key: &str, _val: i64) {}
    fn clock_now_ms(&mut self) -> i64 {
        0
    }
    fn cap_close(&mut self, _resource: EmbedResourceId, _token_id: u64) -> (bool, i64) {
        (true, 0)
    }
}

fn args() -> Vec<HostArg> {
    vec![
        HostArg::Cap(ResourceId::Conn),
        HostArg::Cap(ResourceId::Conn),
        HostArg::Bytes(b"example.test".to_vec()),
    ]
}

#[test]
fn v08b_tls_parse_canonicalize_roundtrip_and_effects() {
    let committed = compile_src(TLS_SRC);
    let printed = print_program(&committed.program);
    for op in [
        "tls_connect",
        "tls_accept",
        "tls_read",
        "tls_write",
        "tls_close",
    ] {
        assert!(printed.contains(op), "printed program lacks {op}");
    }
    assert!(printed.contains("(cap tls)"));
    let reparsed = compile_src(&printed);
    assert_eq!(reparsed.hash_hex(), committed.hash_hex());

    // Effects must be declared: net alone is not enough.
    let no_crypto = TLS_SRC.replacen("[net crypto]", "[net]", 1);
    assert!(check_commit(&parse_program(&no_crypto).unwrap()).is_err());
    let no_net = TLS_SRC.replacen("[net crypto]", "[crypto]", 1);
    assert!(check_commit(&parse_program(&no_net).unwrap()).is_err());
}

#[test]
fn v08b_tls_birc_and_xip_roundtrip_and_effect_gate() {
    let committed = compile_src(TLS_SRC);
    let img = compile_to_bytecode(&committed);
    let full = img.to_bytes();
    assert_eq!(BytecodeImage::from_bytes(&full).unwrap(), img);

    let exec = img.to_exec_bytes();
    XipImage::validate(&exec, EFFECT_NET | EFFECT_CRYPTO).expect("net|crypto accepted");
    assert!(XipImage::validate(&exec, EFFECT_NET).is_err());
    assert!(XipImage::validate(&exec, EFFECT_CRYPTO).is_err());
}

#[test]
fn v08b_tls_three_engines_enosys_and_conn_comes_back() {
    let committed = compile_src(TLS_SRC);
    let img = compile_to_bytecode(&committed);

    let mut h_i = RecordingHost::default();
    let r_i = exec_with_resolver(&committed, args(), &mut h_i, &NoResolver, 10_000).unwrap();
    let mut h_b = RecordingHost::default();
    let r_b = vm_exec(&img, args(), &mut h_b, &NoResolver, 10_000).unwrap();
    assert_eq!(r_i, r_b);

    let xip_bytes = img.to_exec_bytes();
    let xip = XipImage::validate(&xip_bytes, EFFECT_NET | EFFECT_CRYPTO).unwrap();
    let e_args = [
        EmbedHostArg::Cap(EmbedResourceId::Conn),
        EmbedHostArg::Cap(EmbedResourceId::Conn),
        EmbedHostArg::Bytes(b"example.test"),
    ];
    let mut scr: VmScratch<128, 2048> = VmScratch::new();
    let eo = embed_vm_exec(
        &xip,
        &e_args,
        &mut DefaultEmbedHost,
        &SliceResolver(&[]),
        &mut scr,
        50_000,
    )
    .unwrap();
    let r_e = embed_outputs_to_host(&xip, &eo).unwrap();
    assert_eq!(r_e, r_i);

    // Both handshakes failed with ENOSYS; both Conns were closed by the program.
    assert_eq!(r_i[4], HostResult::I64(38));
    assert_eq!(r_i[5], HostResult::I64(38));
    for r in r_i.iter().take(2) {
        let HostResult::Sum { tag, .. } = r else {
            panic!("conn_close result must be a sum");
        };
        assert_eq!(*tag, 0, "conn_close ok");
    }
}

#[test]
fn v08b_tls_cap_is_linear() {
    let ok_src = TLS_SRC;
    assert!(check_commit(&parse_program(ok_src).unwrap()).is_ok());

    // Using the Tls cap twice (tls_write consumes %t; reuse it).
    let twice = ok_src.replacen(
        "((%t2 %_r %_d %_e) (bedrock tls_read %t1 %m))",
        "((%t2 %_r %_d %_e) (bedrock tls_read %t %m))",
        1,
    );
    assert_ne!(twice, ok_src);
    assert!(canonicalize_and_hash(&parse_program(&twice).unwrap()).is_err());

    // Dropping the Tls cap (never closing or returning it).
    let dropped = ok_src.replacen(
        "(%cl (bedrock tls_close %t))\n        (%z (const i64 0))\n        (results %cl %z))",
        "(%cl (inject (sum () ((cap tls) i64)) 0))\n        (%z (const i64 0))\n        (results %cl %z))",
        1,
    );
    assert_ne!(dropped, ok_src);
    assert!(canonicalize_and_hash(&parse_program(&dropped).unwrap()).is_err());
}
