//! v0.10 environment and processes, front end and wire: `Cap<Env>`/`Cap<Proc>`/`Cap<Child>`,
//! the seven contracts (`env_get`, `proc_spawn`, `child_*`), the `[env]`/`[proc]` effects,
//! `child_wait`'s `Destroy` law with a status payload, BIRC ops 59-65, the `no_std` VM's
//! validation, LLVM's refusal, and the framing helpers. Real processes are `OsHost`'s; here
//! hosts are the trait defaults (`ENOSYS` / not found) or `RecordingHost`'s scripted fake.

use binaric::bytecode::{compile_to_bytecode, vm_exec, BytecodeImage, Instr};
use binaric::check::check_commit;
use binaric::cloud::format_effect_names;
use binaric::embed_demo::embed_outputs_to_host;
use binaric::hash::{
    canonicalize_and_hash, decode_and_verify_canonical, CommittedProgram, HASH_FORMAT_VERSION,
};
use binaric::interp::{
    exec_with_resolver, parse_env_list, parse_nul_list, parse_spawn_args, EmptyResolver, HostArg,
    HostEnv, HostResult, RecordingHost, PROC_SPAWN_MAX_ARG_BYTES,
};
use binaric::ir::{BedrockId, CapLaw, EffectMask, ResourceId, Type};
use binaric::llvm::{emit_llvm_module, LlvmError};
use binaric::sexpr::{parse_program, print_program};
use binaric_embed::{
    vm_exec as embed_vm_exec, EmbedHost, HostArg as EmbedHostArg, ResourceId as EmbedResourceId,
    SliceResolver, VmScratch, XipImage, EFFECT_ENV, EFFECT_PROC,
};

/// Every v0.10 contract: read a variable, spawn a child, feed it, close its stdin, read its
/// output and wait. The wait sum is returned (a failed wait hands the `Child` back).
const PROC_SRC: &str = r#"(program [env proc] ((%e (cap env)) (%p (cap proc)) (%name bytes) (%exe bytes) (%argv bytes) (%envl bytes) (%input bytes)) -> ((cap env) bool bytes (cap proc) bool i64 bool i64 bool bytes i64 (sum (i64) ((cap child) i64)) i64)
  ((%e1 %found %val) (bedrock env_get %e %name))
  ((%p1 %sp) (bedrock proc_spawn %p %exe %argv %envl))
  ((%wok %wn %cok %cerr %rok %rdata %rerr %w %serr)
    (match %sp
      (arm 0 (%c)
        (%max (const i64 64))
        ((%c1 %wok0 %wn0) (bedrock child_write %c %input))
        ((%c2 %cok0 %cerr0) (bedrock child_close_stdin %c1))
        ((%c3 %rok0 %rdata0 %rerr0) (bedrock child_read %c2 %max))
        (%w0 (bedrock child_wait %c3))
        (%z (const i64 0))
        (results %wok0 %wn0 %cok0 %cerr0 %rok0 %rdata0 %rerr0 %w0 %z))
      (arm 1 (%err)
        (%f (const bool false))
        (%nb (const bytes #x""))
        (%z1 (const i64 0))
        (%nw (inject (sum (i64) ((cap child) i64)) 0 %z1))
        (results %f %z1 %f %z1 %f %nb %z1 %nw %err))))
  (results %e1 %found %val %p1 %wok %wn %cok %cerr %rok %rdata %rerr %w %serr))"#;

const EXE: &[u8] = b"/usr/bin/fake-cat";

fn commit(src: &str) -> CommittedProgram {
    let prog = parse_program(src).unwrap_or_else(|e| panic!("parse failed: {e}"));
    canonicalize_and_hash(&prog).unwrap_or_else(|e| panic!("check failed: {e}"))
}

fn args(exe: &[u8], argv: &[u8], envl: &[u8]) -> Vec<HostArg> {
    vec![
        HostArg::Cap(ResourceId::Env),
        HostArg::Cap(ResourceId::Proc),
        HostArg::Bytes(b"HOME".to_vec()),
        HostArg::Bytes(exe.to_vec()),
        HostArg::Bytes(argv.to_vec()),
        HostArg::Bytes(envl.to_vec()),
        HostArg::Bytes(b"hello".to_vec()),
    ]
}

fn default_args() -> Vec<HostArg> {
    args(EXE, b"-n\0", b"LANG=C\0")
}

fn scripted_host() -> RecordingHost {
    let mut h = RecordingHost::default();
    h.env.insert(b"HOME".to_vec(), b"/home/x".to_vec());
    h.proc_script
        .insert(EXE.to_vec(), (b"canned output".to_vec(), 3));
    h
}

/// A std host with only the required method: every v0.10 op is the trait default.
struct DefaultStdHost;
impl HostEnv for DefaultStdHost {
    fn stdout_write(&mut self, _msg: &str) {}
}

/// An embed host with only the required methods: every v0.10 op is the trait default.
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
}

#[test]
fn v10_ir_codes_names_laws_and_effects() {
    for (r, name, code) in [
        (ResourceId::Env, "env", 24),
        (ResourceId::Proc, "proc", 25),
        (ResourceId::Child, "child", 26),
    ] {
        assert_eq!(ResourceId::from_name(name), Some(r.clone()));
        assert_eq!(r.name(), name);
        assert_eq!(r.wire_repr(), binaric::ir::CapWire::Simple(code));
        assert_eq!(ResourceId::from_simple_wire(code), Some(r));
    }
    assert_eq!(EffectMask::PROC.bits(), 1 << 11);
    assert_eq!(EffectMask::ENV.bits(), 1 << 12);
    assert_eq!(EFFECT_PROC, 1 << 11);
    assert_eq!(EFFECT_ENV, 1 << 12);
    assert!(EffectMask::ALL_KNOWN_BITS & EffectMask::PROC.bits() != 0);
    assert!(EffectMask::ALL_KNOWN_BITS & EffectMask::ENV.bits() != 0);
    assert_eq!(
        format_effect_names(EffectMask::PROC.union(EffectMask::ENV)),
        vec!["proc".to_string(), "env".to_string()]
    );

    let seven = [
        (BedrockId::EnvGet, "env_get", "binaric.env.get/1"),
        (BedrockId::ProcSpawn, "proc_spawn", "binaric.proc.spawn/1"),
        (
            BedrockId::ChildWrite,
            "child_write",
            "binaric.child.write/1",
        ),
        (
            BedrockId::ChildCloseStdin,
            "child_close_stdin",
            "binaric.child.close_stdin/1",
        ),
        (BedrockId::ChildRead, "child_read", "binaric.child.read/1"),
        (BedrockId::ChildKill, "child_kill", "binaric.child.kill/1"),
        (BedrockId::ChildWait, "child_wait", "binaric.child.wait/1"),
    ];
    for (id, name, cid) in seven {
        assert_eq!(id.name(), name);
        assert_eq!(BedrockId::from_name(name), Some(id));
        assert_eq!(id.contract_id(), cid);
        assert_eq!(BedrockId::from_contract_id(cid), Some(id));
        let want = if id == BedrockId::EnvGet {
            EffectMask::ENV
        } else {
            EffectMask::PROC
        };
        assert_eq!(id.effect(), want);
        id.verify_cap_law();
    }
    // Every contract still satisfies its law after the Destroy verifier was widened.
    for &id in BedrockId::ALL {
        id.verify_cap_law();
    }
    assert_eq!(
        BedrockId::ProcSpawn.cap_law(),
        CapLaw::MintDerived {
            parent: ResourceId::Proc,
            child: Type::Cap(ResourceId::Child),
        }
    );
    assert_eq!(
        BedrockId::ChildWait.cap_law(),
        CapLaw::Destroy {
            target: ResourceId::Child,
        }
    );
    assert_eq!(
        BedrockId::ChildWait.output_types(),
        vec![Type::Sum(vec![
            vec![Type::I64],
            vec![Type::Cap(ResourceId::Child), Type::I64],
        ])]
    );
    assert_eq!(
        BedrockId::EnvGet.output_types(),
        vec![Type::Cap(ResourceId::Env), Type::Bool, Type::Bytes]
    );
    assert_eq!(
        BedrockId::ProcSpawn.input_types(),
        vec![
            Type::Cap(ResourceId::Proc),
            Type::Bytes,
            Type::Bytes,
            Type::Bytes
        ]
    );
}

#[test]
fn v10_parse_check_hash_roundtrip_and_effects_required() {
    let committed = commit(PROC_SRC);
    assert_eq!(
        committed.derived_effects,
        EffectMask::ENV.union(EffectMask::PROC)
    );
    let printed = print_program(&committed.program);
    for op in [
        "env_get",
        "proc_spawn",
        "child_write",
        "child_close_stdin",
        "child_read",
        "child_wait",
    ] {
        assert!(printed.contains(op), "printed program lacks {op}");
    }
    assert!(printed.starts_with("(program [proc env]"), "{printed}");
    assert!(printed.contains("(cap env)") && printed.contains("(cap child)"));
    let reparsed = commit(&printed);
    assert_eq!(reparsed.hash_hex(), committed.hash_hex());
    let decoded = decode_and_verify_canonical(HASH_FORMAT_VERSION, &committed.canonical_bytes)
        .expect("canonical bytes decode");
    assert_eq!(decoded.hash, committed.hash);

    // Both effects are required.
    for only in ["[env]", "[proc]", "[]"] {
        let src = PROC_SRC.replacen("[env proc]", only, 1);
        assert!(
            check_commit(&parse_program(&src).unwrap()).is_err(),
            "{only}"
        );
    }
    // child_kill parses and hashes too.
    let kill = commit(&PROC_SRC.replacen("child_close_stdin", "child_kill", 1));
    assert_ne!(kill.hash, committed.hash);
    assert!(parse_program(&PROC_SRC.replacen("[env proc]", "[env procx]", 1)).is_err());
}

#[test]
fn v10_child_linearity_laws() {
    // Dropping a Child (never waited) is a linearity error.
    let dropped = PROC_SRC.replacen(
        "(%w0 (bedrock child_wait %c3))",
        "(%w0 (inject (sum (i64) ((cap child) i64)) 0 %max))",
        1,
    );
    assert_ne!(dropped, PROC_SRC);
    assert!(parse_program(&dropped)
        .ok()
        .and_then(|p| canonicalize_and_hash(&p).ok())
        .is_none());

    // Using a Child twice.
    let twice = PROC_SRC.replacen(
        "((%c2 %cok0 %cerr0) (bedrock child_close_stdin %c1))",
        "((%c2 %cok0 %cerr0) (bedrock child_close_stdin %c))",
        1,
    );
    assert_ne!(twice, PROC_SRC);
    assert!(parse_program(&twice)
        .ok()
        .and_then(|p| canonicalize_and_hash(&p).ok())
        .is_none());

    // child_wait's success arm is (I64), not (): binding no field is rejected.
    let wait_unit = r#"(program [proc] ((%c (cap child))) -> (i64)
  (%w (bedrock child_wait %c))
  (%s (match %w
    (arm 0 ()
      (%z (const i64 0))
      (results %z))
    (arm 1 (%c1 %e)
      (%k (bedrock child_wait %c1))
      (%z2 (const i64 1))
      (results %z2))))
  (results %s))"#;
    assert!(parse_program(wait_unit)
        .ok()
        .and_then(|p| canonicalize_and_hash(&p).ok())
        .is_none());

    // A wait that matches the status and retries cannot drop the cap in the failure arm.
    let drop_in_fail = r#"(program [proc] ((%c (cap child))) -> (i64)
  (%w (bedrock child_wait %c))
  (%s (match %w
    (arm 0 (%st)
      (results %st))
    (arm 1 (%c1 %e)
      (results %e))))
  (results %s))"#;
    assert!(parse_program(drop_in_fail)
        .ok()
        .and_then(|p| canonicalize_and_hash(&p).ok())
        .is_none());

    // An Env where a Proc is expected.
    let wrong = PROC_SRC.replacen(
        "(bedrock proc_spawn %p %exe",
        "(bedrock proc_spawn %e1 %exe",
        1,
    );
    assert!(parse_program(&wrong)
        .ok()
        .and_then(|p| canonicalize_and_hash(&p).ok())
        .is_none());
}

#[test]
fn v10_birc_wire_roundtrip_and_xip_validation() {
    let committed = commit(PROC_SRC);
    let img = compile_to_bytecode(&committed);
    assert_eq!(BytecodeImage::from_bytes(&img.to_bytes()).unwrap(), img);
    let kill = compile_to_bytecode(&commit(&PROC_SRC.replacen(
        "child_close_stdin",
        "child_kill",
        1,
    )));
    let mut ops: Vec<u8> = img
        .code
        .iter()
        .chain(kill.code.iter())
        .filter_map(|i| match i {
            Instr::BedrockExt { op, .. } => Some(*op as u8),
            _ => None,
        })
        .collect();
    ops.sort_unstable();
    ops.dedup();
    assert_eq!(ops, vec![59, 60, 61, 62, 63, 64, 65]);

    for image in [&img, &kill] {
        let exec = image.to_exec_bytes();
        XipImage::validate(&exec, EFFECT_ENV | EFFECT_PROC).expect("env|proc accepted");
        assert!(XipImage::validate(&exec, EFFECT_PROC).is_err());
        assert!(XipImage::validate(&exec, EFFECT_ENV).is_err());
    }
}

fn wait_status(r: &HostResult) -> (u16, Vec<HostResult>) {
    match r {
        HostResult::Sum { tag, fields, .. } => (*tag, fields.clone()),
        other => panic!("wait result must be a sum, got {other:?}"),
    }
}

#[test]
fn v10_default_hosts_enosys_and_not_found_on_three_engines() {
    let committed = commit(PROC_SRC);
    let img = compile_to_bytecode(&committed);

    let mut h_i = DefaultStdHost;
    let r_i = exec_with_resolver(&committed, default_args(), &mut h_i, &EmptyResolver, 10_000)
        .expect("interp runs");
    let mut h_b = DefaultStdHost;
    let r_b = vm_exec(&img, default_args(), &mut h_b, &EmptyResolver, 10_000).expect("birc runs");
    assert_eq!(r_i, r_b);
    assert_eq!(r_i[0], HostResult::Cap(ResourceId::Env));
    assert_eq!(r_i[1], HostResult::Bool(false));
    assert_eq!(r_i[2], HostResult::Bytes(Vec::new()));
    assert_eq!(r_i[3], HostResult::Cap(ResourceId::Proc));
    assert_eq!(r_i[12], HostResult::I64(38));

    let xip_bytes = img.to_exec_bytes();
    let xip = XipImage::validate(&xip_bytes, EFFECT_ENV | EFFECT_PROC).unwrap();
    let mut scr: VmScratch<128, 2048> = VmScratch::new();
    let eargs = [
        EmbedHostArg::Cap(EmbedResourceId::Env),
        EmbedHostArg::Cap(EmbedResourceId::Proc),
        EmbedHostArg::Bytes(b"HOME"),
        EmbedHostArg::Bytes(EXE),
        EmbedHostArg::Bytes(b"-n\0"),
        EmbedHostArg::Bytes(b"LANG=C\0"),
        EmbedHostArg::Bytes(b"hello"),
    ];
    let eo = embed_vm_exec(
        &xip,
        &eargs,
        &mut DefaultEmbedHost,
        &SliceResolver(&[]),
        &mut scr,
        50_000,
    )
    .unwrap();
    let r_e = embed_outputs_to_host(&xip, &eo).unwrap();
    assert_eq!(r_e, r_i);
}

#[test]
fn v10_recording_host_env_and_scripted_process_on_interp_and_birc() {
    let committed = commit(PROC_SRC);
    let img = compile_to_bytecode(&committed);

    let mut h_i = scripted_host();
    let r_i =
        exec_with_resolver(&committed, default_args(), &mut h_i, &EmptyResolver, 10_000).unwrap();
    let mut h_b = scripted_host();
    let r_b = vm_exec(&img, default_args(), &mut h_b, &EmptyResolver, 10_000).unwrap();
    assert_eq!(r_i, r_b);
    assert_eq!(h_i, h_b);

    assert_eq!(r_i[1], HostResult::Bool(true));
    assert_eq!(r_i[2], HostResult::Bytes(b"/home/x".to_vec()));
    // write: ok, 5 bytes; close stdin: ok; read: the canned output.
    assert_eq!(r_i[4], HostResult::Bool(true));
    assert_eq!(r_i[5], HostResult::I64(5));
    assert_eq!(r_i[6], HostResult::Bool(true));
    assert_eq!(r_i[8], HostResult::Bool(true));
    assert_eq!(r_i[9], HostResult::Bytes(b"canned output".to_vec()));
    // wait: tag 0 carrying the status; the Child is gone.
    assert_eq!(wait_status(&r_i[11]), (0, vec![HostResult::I64(3)]));
    assert_eq!(r_i[12], HostResult::I64(0));

    assert!(h_i.children.is_empty());
    assert_eq!(h_i.reaped_children.len(), 1);
    let child = &h_i.reaped_children[0].1;
    assert_eq!(child.exe, EXE);
    assert_eq!(child.argv, vec![b"-n".to_vec()]);
    assert_eq!(child.env, vec![b"LANG=C".to_vec()]);
    assert_eq!(child.stdin, b"hello");
    assert!(child.stdin_closed);

    // An unset (or not allowlisted) name reads as found = false.
    let mut h = scripted_host();
    h.env.clear();
    let r = exec_with_resolver(&committed, default_args(), &mut h, &EmptyResolver, 10_000).unwrap();
    assert_eq!(r[1], HostResult::Bool(false));

    // Kill instead of closing stdin: status 128 + SIGKILL.
    let kill = commit(&PROC_SRC.replacen("child_close_stdin", "child_kill", 1));
    let mut h = scripted_host();
    let r = exec_with_resolver(&kill, default_args(), &mut h, &EmptyResolver, 10_000).unwrap();
    assert_eq!(wait_status(&r[11]), (0, vec![HostResult::I64(137)]));
    let mut h = scripted_host();
    let rb = vm_exec(
        &compile_to_bytecode(&kill),
        default_args(),
        &mut h,
        &EmptyResolver,
        10_000,
    )
    .unwrap();
    assert_eq!(r, rb);
}

#[test]
fn v10_recording_host_spawn_errors() {
    let committed = commit(PROC_SRC);
    let img = compile_to_bytecode(&committed);
    type Case<'a> = (&'a [u8], &'a [u8], &'a [u8], i64);
    let cases: [Case; 4] = [
        (b"/usr/bin/other", b"", b"", 13), // not allowlisted: EACCES
        (b"fake-cat", b"", b"", 22),       // relative: EINVAL
        (EXE, b"-n", b"", 22),             // unterminated argv: EINVAL
        (EXE, b"", b"NOEQUALS\0", 22),     // env entry without '=': EINVAL
    ];
    for (exe, argv, envl, want) in cases {
        let mut h = scripted_host();
        let r = exec_with_resolver(
            &committed,
            args(exe, argv, envl),
            &mut h,
            &EmptyResolver,
            1000,
        )
        .unwrap();
        assert_eq!(r[12], HostResult::I64(want), "{exe:?} {argv:?} {envl:?}");
        let mut h = scripted_host();
        let rb = vm_exec(&img, args(exe, argv, envl), &mut h, &EmptyResolver, 1000).unwrap();
        assert_eq!(r, rb);
        assert!(h.children.is_empty());
    }
    // E2BIG past 1 MiB of argv + env.
    let big = vec![b'a'; PROC_SPAWN_MAX_ARG_BYTES];
    let mut big_argv = big.clone();
    big_argv.push(0);
    let mut h = scripted_host();
    let r = exec_with_resolver(
        &committed,
        args(EXE, &big_argv, b""),
        &mut h,
        &EmptyResolver,
        1000,
    )
    .unwrap();
    assert_eq!(r[12], HostResult::I64(7));
}

#[test]
fn v10_llvm_refuses_env_and_proc() {
    let committed = commit(PROC_SRC);
    let err = emit_llvm_module(&committed, &EmptyResolver).unwrap_err();
    assert!(
        matches!(&err, LlvmError::Unsupported(m) if m.contains("environment and processes")),
        "{err:?}"
    );
    // A cap merely passed through is refused too.
    let pass = commit(r#"(program [] ((%c (cap child))) -> ((cap child)) (results %c))"#);
    let err = emit_llvm_module(&pass, &EmptyResolver).unwrap_err();
    assert!(matches!(err, LlvmError::Unsupported(_)), "{err:?}");
}

#[test]
fn v10_framing_helpers() {
    assert_eq!(parse_nul_list(b""), Ok(vec![]));
    assert_eq!(parse_nul_list(b"\0"), Ok(vec![Vec::new()]));
    assert_eq!(
        parse_nul_list(b"a\0bc\0"),
        Ok(vec![b"a".to_vec(), b"bc".to_vec()])
    );
    assert_eq!(parse_nul_list(b"a\0bc"), Err(22));
    assert_eq!(parse_nul_list(b"a"), Err(22));

    assert_eq!(parse_env_list(b""), Ok(vec![]));
    assert_eq!(
        parse_env_list(b"A=1\0B=\0"),
        Ok(vec![b"A=1".to_vec(), b"B=".to_vec()])
    );
    assert_eq!(parse_env_list(b"A=1\0B\0"), Err(22));
    assert_eq!(parse_env_list(b"A=1"), Err(22));

    let at_limit = vec![0u8; PROC_SPAWN_MAX_ARG_BYTES];
    assert!(parse_spawn_args(&at_limit, b"").is_ok());
    assert_eq!(parse_spawn_args(&at_limit, b"A=1\0"), Err(7));
    assert_eq!(
        parse_spawn_args(b"x\0", b"K=V\0"),
        Ok((vec![b"x".to_vec()], vec![b"K=V".to_vec()]))
    );
}
