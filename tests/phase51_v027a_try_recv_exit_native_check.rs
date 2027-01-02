//! v0.27a: `chan_try_recv` (215) and `chan_try_recv_t` (typed op 13), `(cap exit)` with
//! `exit_set` (216), and `binaric check --native`, on the interpreter, the BIRC VM, the
//! embedded VM and native ELF. The `binaric-ui` and `binaric-runtime` processes are tested in
//! their own crates, which is where Cargo exposes their binaries.

use binaric::bytecode::{compile_to_bytecode, vm_exec, BedrockExtOp};
use binaric::embed_demo::embed_outputs_to_host;
use binaric::hash::{canonicalize_and_hash, CommittedProgram, HASH_FORMAT_VERSION};
use binaric::interp::{
    exec_with_resolver, HostArg, HostEnv, HostResult, InterpError, RecordingHost, SubgraphResolver,
};
use binaric::ir::{
    chan_typed_cap_law, chan_typed_input_types, chan_typed_output_types, BedrockId, CapLaw,
    CapWire, ChanTypedOp, EffectMask, ResourceId, SubgraphHash, Type, MAX_EXIT_CODE, V027_BEDROCKS,
};
use binaric::llvm::{
    check_native_lowerable, compile_to_native, emit_c_runtime_shim, emit_llvm_module,
};
use binaric::os_host::OsHost;
use binaric::sexpr::{parse_program, print_program};
use binaric_embed::{
    vm_exec as embed_vm_exec, EmbedHost, HostArg as EArg, ResourceId as ERes, SliceResolver,
    VmScratch, XipImage,
};
use std::path::PathBuf;
use std::process::{Command, Output};

const FUEL: u64 = 1_000_000;

fn commit(src: &str) -> CommittedProgram {
    let prog = parse_program(src).unwrap_or_else(|e| panic!("parse failed: {e}\n{src}"));
    canonicalize_and_hash(&prog).unwrap_or_else(|e| panic!("check failed: {e}\n{src}"))
}

fn hex(src: &str) -> String {
    SubgraphHash(commit(src).hash).to_hex()
}

/// The subgraphs a root calls or spawns.
struct Lib(Vec<CommittedProgram>);

impl Lib {
    fn new(srcs: &[&str]) -> Lib {
        Lib(srcs.iter().map(|s| commit(s)).collect())
    }
}

impl SubgraphResolver for Lib {
    fn resolve(&self, hash: SubgraphHash) -> Result<CommittedProgram, InterpError> {
        let found = self.0.iter().find(|p| p.hash == hash.0).cloned();
        found.ok_or_else(|| InterpError::RuntimeError(format!("unresolved #{}", hash.to_hex())))
    }
}

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("binaric_p51_{}_{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }

    fn write(&self, name: &str, contents: &str) -> String {
        let path = self.0.join(name);
        std::fs::write(&path, contents).unwrap();
        path.to_str().unwrap().to_string()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn binaric(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_binaric"))
        .args(args)
        .output()
        .expect("run binaric")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The copy results, one per line, as a native ELF prints them.
fn lines(results: &[HostResult]) -> Vec<String> {
    let line = |r: &HostResult| match r {
        HostResult::I64(v) => Some(v.to_string()),
        HostResult::Bool(b) => Some(b.to_string()),
        HostResult::Bytes(b) => {
            let digits: String = b.iter().map(|x| format!("{x:02x}")).collect();
            Some(format!("#x\"{digits}\""))
        }
        HostResult::Cap(_) => None,
        other => panic!("{other:?}"),
    };
    results.iter().filter_map(line).collect()
}

fn std_args(caps: &[ResourceId], ints: &[i64]) -> Vec<HostArg> {
    let caps = caps.iter().cloned().map(HostArg::Cap);
    caps.chain(ints.iter().copied().map(HostArg::I64)).collect()
}

/// Runs on the interpreter (`vm` false) or the BIRC VM.
fn on_std(
    vm: bool,
    prog: &CommittedProgram,
    lib: &Lib,
    caps: &[ResourceId],
    ints: &[i64],
    host: &mut dyn HostEnv,
) -> Vec<String> {
    let args = std_args(caps, ints);
    let out = if vm {
        vm_exec(&compile_to_bytecode(prog), args, host, lib, FUEL).expect("vm")
    } else {
        exec_with_resolver(prog, args, host, lib, FUEL).expect("interp")
    };
    lines(&out)
}

/// An embedded host with a virtual clock that remembers the exit status.
#[derive(Default)]
struct Board {
    now_ms: i64,
    exit: Option<i64>,
    failed: u32,
}

impl EmbedHost for Board {
    fn stdout_write(&mut self, _msg: &str) {}
    fn kv_get(&mut self, _key: &str) -> i64 {
        0
    }
    fn kv_put(&mut self, _key: &str, _val: i64) {}
    fn clock_now_ms(&mut self) -> i64 {
        0
    }
    fn mono_now_ns(&mut self) -> i64 {
        self.now_ms * 1_000_000
    }
    fn sleep_ms(&mut self, ms: i64) {
        self.now_ms += ms;
    }
    fn exit_set(&mut self, _exit_tok: u64, code: i64) -> Result<(), i64> {
        self.exit = Some(code);
        Ok(())
    }
    fn task_failed(&mut self, _seq: u32, _err: binaric_embed::EmbedError) {
        self.failed += 1;
    }
}

fn on_embed(prog: &CommittedProgram, caps: &[ERes], ints: &[i64]) -> (Vec<String>, Board) {
    let bytes = compile_to_bytecode(prog).to_exec_bytes();
    let xip = XipImage::validate(&bytes, u64::MAX).expect("embed accepts the image");
    let mut args: Vec<EArg<'_>> = caps.iter().map(|c| EArg::Cap(*c)).collect();
    args.extend(ints.iter().map(|v| EArg::I64(*v)));
    let mut scratch: VmScratch<512, 4096> = VmScratch::new();
    let mut board = Board::default();
    let outs = embed_vm_exec(
        &xip,
        &args,
        &mut board,
        &SliceResolver(&[]),
        &mut scratch,
        FUEL,
    )
    .expect("embed");
    let out = embed_outputs_to_host(&xip, &outs).expect("outputs convert");
    (lines(&out), board)
}

/// Compiles and runs the program; its output lines and exit status.
fn on_native(
    dir: &Dir,
    name: &str,
    prog: &CommittedProgram,
    lib: &Lib,
    args: &[&str],
) -> (Vec<String>, i32) {
    let elf = dir.0.join(name);
    if !elf.exists() {
        compile_to_native(prog, lib, &elf).expect("compile_to_native");
    }
    let out = Command::new(&elf).args(args).output().expect("run elf");
    let code = out.status.code().unwrap_or_else(|| panic!("{out:?}"));
    (
        text(&out.stdout).lines().map(str::to_string).collect(),
        code,
    )
}

// ---- registry and wire -----------------------------------------------------------------------

#[test]
fn registry_and_wire_codes_are_pinned() {
    assert_eq!(HASH_FORMAT_VERSION, 3);
    assert_eq!(V027_BEDROCKS, [BedrockId::ChanTryRecv, BedrockId::ExitSet]);
    let v27_end = BedrockId::ALL.len() - 8;
    assert!(BedrockId::ALL[..v27_end].ends_with(&V027_BEDROCKS));
    let (rx, exit) = (Type::Cap(ResourceId::Rx), Type::Cap(ResourceId::Exit));
    for (code, id, ext, name, contract, effect, ins, outs) in [
        (
            215,
            BedrockId::ChanTryRecv,
            BedrockExtOp::ChanTryRecv,
            "chan_try_recv",
            "binaric.chan.try_recv/1",
            EffectMask::SCHED,
            vec![rx.clone()],
            vec![rx, Type::Bool, Type::Bytes, Type::I64],
        ),
        (
            216,
            BedrockId::ExitSet,
            BedrockExtOp::ExitSet,
            "exit_set",
            "binaric.exit.set/1",
            EffectMask::IO,
            vec![exit.clone(), Type::I64],
            vec![exit, Type::Bool, Type::I64],
        ),
    ] {
        assert_eq!(ext as u8, code);
        assert_eq!(BedrockExtOp::from_u8(code), Some(ext));
        assert_eq!(BedrockExtOp::from_bedrock_id(id), Some(ext));
        assert_eq!(ext.to_bedrock_id(), id);
        assert_eq!((id.name(), id.contract_id()), (name, contract));
        assert_eq!(id.effect(), effect);
        assert_eq!(id.input_types(), ins);
        assert_eq!(id.output_types(), outs);
        assert_eq!(id.cap_law(), CapLaw::Preserve);
        id.verify_cap_law();
    }
    assert_eq!(BedrockExtOp::from_u8(214).map(|o| o as u8), Some(214));
    assert_eq!(BedrockExtOp::from_u8(225), None);

    assert_eq!(ResourceId::Exit.wire_repr(), CapWire::Simple(32));
    assert_eq!(ResourceId::from_simple_wire(32), Some(ResourceId::Exit));
    assert_eq!(ResourceId::from_simple_wire(33), None);
    assert_eq!(ResourceId::Exit.name(), "exit");
    assert_eq!(ResourceId::from_name("exit"), Some(ResourceId::Exit));
    assert!(ResourceId::ALL.contains(&ResourceId::Exit));
    assert_eq!(MAX_EXIT_CODE, 125);
}

#[test]
fn typed_op_is_index_13_and_follows_chan_recv_t() {
    let op = ChanTypedOp::ChanTryRecvT;
    assert_eq!(op.name(), "chan_try_recv_t");
    assert_eq!(op.base_contract_id(), "binaric.chan.try_recv_t/1");
    assert_eq!(op.effect(), EffectMask::SCHED);
    assert_eq!(ChanTypedOp::ALL.len(), 7);
    assert!(!ChanTypedOp::ALL.contains(&op));
    assert_eq!(ChanTypedOp::ALL_KINDS.len(), 15);
    assert_eq!(ChanTypedOp::ALL_KINDS[13], op);
    for (i, kind) in ChanTypedOp::ALL_KINDS.iter().enumerate() {
        assert_eq!(ChanTypedOp::from_index(i, 0, 0), Some(*kind));
    }
    let tx = Type::Cap(ResourceId::Tx);
    for ty in [Type::I64, Type::Bytes, tx.clone()] {
        let recv = ChanTypedOp::ChanRecvT;
        assert_eq!(
            chan_typed_input_types(op, &ty),
            chan_typed_input_types(recv, &ty)
        );
        assert_eq!(
            chan_typed_output_types(op, &ty),
            chan_typed_output_types(recv, &ty)
        );
        assert_eq!(chan_typed_cap_law(op, &ty), chan_typed_cap_law(recv, &ty));
    }
    assert_eq!(chan_typed_cap_law(op, &Type::I64), CapLaw::Preserve);
    assert!(matches!(
        chan_typed_cap_law(op, &tx),
        CapLaw::MintDerived { .. }
    ));
}

#[test]
fn text_round_trips_keep_the_hash() {
    let typed = TYPED_COPY.to_string();
    for src in [
        TRY_RECV.to_string(),
        typed,
        TYPED_LINEAR.into(),
        EXIT.into(),
    ] {
        let first = commit(&src);
        let again = commit(&print_program(&first.program));
        assert_eq!(first.hash, again.hash);
    }
}

// ---- chan_try_recv ---------------------------------------------------------------------------

/// Tries an empty channel, one with two messages, an empty one again, then one message left
/// behind by a closed sender, and end of stream.
const TRY_RECV: &str = r#"(program [sched] ((%s (cap sched))) -> ((cap sched) bool i64 bytes i64 bytes i64 i64 bytes i64 bool i64)
  ((%s1 %ch) (bedrock chan_new %s))
  ((%k0 %e0 %m1 %e1 %m2 %e2 %e3 %m4 %e4 %k5 %e5) (match %ch
    (arm 0 (%tx %rx)
      ((%rx1 %a0 %b0 %c0) (bedrock chan_try_recv %rx))
      ((%_1 %tx1) (seq %c0 %tx))
      ((%tx2 %_2 %_3) (bedrock chan_send %tx1 #x"61"))
      ((%tx3 %_4 %o2) (bedrock chan_send %tx2 #x"62"))
      ((%_5 %rx2) (seq %o2 %rx1))
      ((%rx3 %a1 %b1 %c1) (bedrock chan_try_recv %rx2))
      ((%rx4 %a2 %b2 %c2) (bedrock chan_try_recv %rx3))
      ((%rx5 %a3 %b3 %c3) (bedrock chan_try_recv %rx4))
      ((%_6 %tx4) (seq %c3 %tx3))
      ((%tx5 %_7 %_8) (bedrock chan_send %tx4 #x"63"))
      ((%_9 %o5) (bedrock tx_close/2 %tx5))
      ((%_10 %rx6) (seq %o5 %rx5))
      ((%rx7 %a4 %b4 %c4) (bedrock chan_try_recv %rx6))
      ((%rx8 %a5 %b5 %c5) (bedrock chan_try_recv %rx7))
      ((%_11 %_12) (bedrock rx_close/2 %rx8))
      (results %a0 %c0 %b1 %c1 %b2 %c2 %c3 %b4 %c4 %a5 %c5))
    (arm 1 (%e) (results false %e #x"" %e #x"" %e %e #x"" %e false %e))))
  (results %s1 %k0 %e0 %m1 %e1 %m2 %e2 %e3 %m4 %e4 %k5 %e5))"#;

const TRY_RECV_OUT: [&str; 11] = [
    "false", "11", "#x\"61\"", "0", "#x\"62\"", "0", "11", "#x\"63\"", "0", "false", "32",
];

#[test]
fn try_recv_agrees_on_every_engine() {
    let (prog, lib) = (commit(TRY_RECV), Lib::new(&[]));
    let caps = [ResourceId::Sched];
    for vm in [false, true] {
        let on = |host: &mut dyn HostEnv| on_std(vm, &prog, &lib, &caps, &[], host);
        assert_eq!(on(&mut OsHost::new()), TRY_RECV_OUT, "os host, vm {vm}");
        assert_eq!(on(&mut RecordingHost::default()), TRY_RECV_OUT, "vm {vm}");
    }
    assert_eq!(on_embed(&prog, &[ERes::Sched], &[]).0, TRY_RECV_OUT);
    let dir = Dir::new("try");
    let (out, code) = on_native(&dir, "try", &prog, &lib, &[]);
    assert_eq!((out, code), (TRY_RECV_OUT.map(String::from).to_vec(), 0));
}

/// A pending timer is a sender: 11 before it is due, its message after, then end of stream.
const TIMER: &str = r#"(program [sched clock] ((%s (cap sched)) (%m (cap mono))) -> ((cap sched) (cap mono) i64 bytes i64 i64)
  ((%s1 %ch) (bedrock chan_new %s))
  ((%m9 %r0 %r1 %r2 %r3) (match %ch
    (arm 0 (%tx %rx)
      ((%m1 %sent) (bedrock chan_send_after %m 200 #x"74" %tx))
      (%z (match %sent
        (arm 0 () (results 0))
        (arm 1 (%back %e)
          ((%_1 %_2) (bedrock tx_close/2 %back))
          (results %e))))
      ((%_3 %rx1) (seq %z %rx))
      ((%rx2 %a0 %b0 %c0) (bedrock chan_try_recv %rx1))
      ((%_4 %m2) (seq %c0 %m1))
      (%m3 (bedrock sleep_ms %m2 600))
      ((%m4 %t) (bedrock mono_now_ns %m3))
      ((%_5 %rx3) (seq %t %rx2))
      ((%rx4 %a1 %b1 %c1) (bedrock chan_try_recv %rx3))
      ((%rx5 %a2 %b2 %c2) (bedrock chan_try_recv %rx4))
      ((%_6 %_7) (bedrock rx_close/2 %rx5))
      (results %m4 %c0 %b1 %c1 %c2))
    (arm 1 (%e) (results %m %e #x"" %e %e))))
  (results %s1 %m9 %r0 %r1 %r2 %r3))"#;

#[test]
fn a_pending_timer_counts_as_a_sender() {
    let (prog, lib) = (commit(TIMER), Lib::new(&[]));
    let caps = [ResourceId::Sched, ResourceId::Mono];
    let want = ["11", "#x\"74\"", "0", "32"];
    for vm in [false, true] {
        let on = |host: &mut dyn HostEnv| on_std(vm, &prog, &lib, &caps, &[], host);
        assert_eq!(on(&mut OsHost::new()), want, "os host, vm {vm}");
        assert_eq!(on(&mut RecordingHost::default()), want, "vm {vm}");
    }
    assert_eq!(on_embed(&prog, &[ERes::Sched, ERes::Mono], &[]).0, want);
    // Native code has no timers.
    let err = check_native_lowerable(&prog, &lib).unwrap_err().to_string();
    assert!(err.contains("chan_send_after"), "{err}");
}

/// Waits for a go on `%go`, then sends one message and closes both ends.
const WORKER: &str = r#"(program [sched] ((%tx (cap tx)) (%go (cap rx))) -> ()
  ((%go1 %_1 %_2 %e) (bedrock chan_recv %go))
  ((%_3 %tx1) (seq %e %tx))
  ((%tx2 %_4 %_5) (bedrock chan_send %tx1 (select (prim eq %e 0) #x"77" #x"")))
  ((%_6 %_7) (bedrock tx_close/2 %tx2))
  ((%_8 %_9) (bedrock rx_close/2 %go1))
  (results))"#;

/// Spawns `WORKER` and tries its channel (11: the worker holds the sender and waits), then
/// tells it to go and receives its message and end of stream. The try must not make either
/// side look deadlocked.
fn beside_a_worker() -> String {
    format!(
        r#"(program [sched] ((%s (cap sched))) -> ((cap sched) i64 i64 bytes i64)
  ((%s1 %ch) (bedrock chan_new %s))
  ((%s9 %r0 %r1 %r2 %r3) (match %ch
    (arm 0 (%tx %rx)
      ((%s2 %gch) (bedrock chan_new %s1))
      ((%s8 %q0 %q1 %q2 %q3) (match %gch
        (arm 0 (%gtx %grx)
          ((%s3 %sp) (spawn #{} [sched] ((cap tx) (cap rx)) %s2 %tx %grx))
          (%z (match %sp
            (arm 0 () (results 0))
            (arm 1 (%t %g %e)
              ((%_1 %_2) (bedrock tx_close/2 %t))
              ((%_3 %_4) (bedrock rx_close/2 %g))
              (results %e))))
          ((%_5 %rx1) (seq %z %rx))
          ((%rx2 %_6 %_7 %c0) (bedrock chan_try_recv %rx1))
          ((%_8 %gtx1) (seq %c0 %gtx))
          ((%gtx2 %_9 %se) (bedrock chan_send %gtx1 #x""))
          ((%_10 %rx3) (seq %se %rx2))
          ((%rx4 %_11 %b1 %_12) (bedrock chan_recv %rx3))
          ((%rx5 %_13 %_14 %c2) (bedrock chan_recv %rx4))
          ((%_15 %_16) (bedrock rx_close/2 %rx5))
          ((%_17 %_18) (bedrock tx_close/2 %gtx2))
          (results %s3 %z %c0 %b1 %c2))
        (arm 1 (%e)
          ((%_19 %_20) (bedrock tx_close/2 %tx))
          ((%_21 %_22) (bedrock rx_close/2 %rx))
          (results %s2 %e %e #x"" %e))))
      (results %s8 %q0 %q1 %q2 %q3))
    (arm 1 (%e) (results %s1 %e %e #x"" %e))))
  (results %s9 %r0 %r1 %r2 %r3))"#,
        hex(WORKER)
    )
}

// ---- chan_try_recv_t -------------------------------------------------------------------------

const TYPED_COPY: &str = r#"(program [sched] ((%s (cap sched))) -> ((cap sched) bool i64 i64 i64 i64 i64 i64 bool i64)
  ((%s1 %ch) (typed chan_new_t i64 %s))
  ((%k0 %e0 %v1 %e1 %v2 %e2 %e3 %k4 %e4) (match %ch
    (arm 0 (%tx %rx)
      ((%rx1 %a0 %b0 %c0) (typed chan_try_recv_t i64 %rx))
      ((%_1 %tx1) (seq %c0 %tx))
      ((%tx2 %_2 %_3) (typed chan_send_t i64 %tx1 -7))
      ((%tx3 %_4 %o2) (typed chan_send_t i64 %tx2 8))
      ((%_5 %rx2) (seq %o2 %rx1))
      ((%rx3 %a1 %b1 %c1) (typed chan_try_recv_t i64 %rx2))
      ((%rx4 %a2 %b2 %c2) (typed chan_try_recv_t i64 %rx3))
      ((%rx5 %a3 %b3 %c3) (typed chan_try_recv_t i64 %rx4))
      ((%_6 %tx4) (seq %c3 %tx3))
      ((%_7 %o4) (typed tx_close_t/2 i64 %tx4))
      ((%_8 %rx6) (seq %o4 %rx5))
      ((%rx7 %a4 %b4 %c4) (typed chan_try_recv_t i64 %rx6))
      ((%_9 %_10) (typed rx_close_t/2 i64 %rx7))
      (results %a0 %c0 %b1 %c1 %b2 %c2 %c3 %a4 %c4))
    (arm 1 (%e) (results false %e 0 %e 0 %e %e false %e))))
  (results %s1 %k0 %e0 %v1 %e1 %v2 %e2 %e3 %k4 %e4))"#;

#[test]
fn typed_try_recv_of_a_copy_message() {
    let (prog, lib) = (commit(TYPED_COPY), Lib::new(&[]));
    let want = ["false", "11", "-7", "0", "8", "0", "11", "false", "32"];
    for vm in [false, true] {
        let on = |host: &mut dyn HostEnv| on_std(vm, &prog, &lib, &[ResourceId::Sched], &[], host);
        assert_eq!(on(&mut OsHost::new()), want, "os host, vm {vm}");
        assert_eq!(on(&mut RecordingHost::default()), want, "vm {vm}");
    }
    assert_eq!(on_embed(&prog, &[ERes::Sched], &[]).0, want);
}

/// Moves a `(cap tx)` through a typed channel. The received one must be live: a message sent
/// on it arrives on the `bytes` channel it belongs to.
const TYPED_LINEAR: &str = r#"(program [sched] ((%s (cap sched))) -> ((cap sched) i64 i64 bytes i64 i64)
  ((%s1 %chb) (bedrock chan_new %s))
  ((%s9 %r0 %r1 %r2 %r3 %r4) (match %chb
    (arm 0 (%btx %brx)
      ((%s2 %ch) (typed chan_new_t (cap tx) %s1))
      ((%q0 %q1 %q2 %q3 %q4) (match %ch
        (arm 0 (%tx %rx)
          ((%rx1 %g0) (typed chan_try_recv_t (cap tx) %rx))
          (%e0 (match %g0
            (arm 0 (%t)
              ((%_1 %_2) (bedrock tx_close/2 %t))
              (results -1))
            (arm 1 (%e) (results %e))))
          ((%_3 %tx1) (seq %e0 %tx))
          ((%tx2 %sent) (typed chan_send_t (cap tx) %tx1 %btx))
          (%e1 (match %sent
            (arm 0 () (results 0))
            (arm 1 (%t %e)
              ((%_4 %_5) (bedrock tx_close/2 %t))
              (results %e))))
          ((%_6 %rx2) (seq %e1 %rx1))
          ((%rx3 %g1) (typed chan_try_recv_t (cap tx) %rx2))
          (%e2 (match %g1
            (arm 0 (%t)
              ((%t1 %_7 %se) (bedrock chan_send %t #x"6c697665"))
              ((%_8 %t2) (seq %se %t1))
              ((%_9 %_10) (bedrock tx_close/2 %t2))
              (results %se))
            (arm 1 (%e) (results %e))))
          ((%_11 %brx1) (seq %e2 %brx))
          ((%brx2 %_12 %msg %_13) (bedrock chan_try_recv %brx1))
          ((%_14 %_15) (bedrock rx_close/2 %brx2))
          ((%_16 %o3) (typed tx_close_t/2 (cap tx) %tx2))
          ((%_17 %rx4) (seq %o3 %rx3))
          ((%rx5 %g2) (typed chan_try_recv_t (cap tx) %rx4))
          (%e3 (match %g2
            (arm 0 (%t)
              ((%_18 %_19) (bedrock tx_close/2 %t))
              (results -1))
            (arm 1 (%e) (results %e))))
          ((%_20 %_21) (typed rx_close_t/2 (cap tx) %rx5))
          (results %e0 %e1 %msg %e2 %e3))
        (arm 1 (%e)
          ((%_22 %_23) (bedrock tx_close/2 %btx))
          ((%_24 %_25) (bedrock rx_close/2 %brx))
          (results %e %e #x"" %e %e))))
      (results %s2 %q0 %q1 %q2 %q3 %q4))
    (arm 1 (%e) (results %s1 %e %e #x"" %e %e))))
  (results %s9 %r0 %r1 %r2 %r3 %r4))"#;

#[test]
fn typed_try_recv_of_a_linear_message_delivers_a_live_cap() {
    let (prog, lib) = (commit(TYPED_LINEAR), Lib::new(&[]));
    let want = ["11", "0", "#x\"6c697665\"", "0", "32"];
    for vm in [false, true] {
        let on = |host: &mut dyn HostEnv| on_std(vm, &prog, &lib, &[ResourceId::Sched], &[], host);
        assert_eq!(on(&mut OsHost::new()), want, "os host, vm {vm}");
        assert_eq!(on(&mut RecordingHost::default()), want, "vm {vm}");
    }
    assert_eq!(on_embed(&prog, &[ERes::Sched], &[]).0, want);
}

// ---- exit_set --------------------------------------------------------------------------------

/// Two `exit_set` calls, each reporting `ok` and `err`.
const EXIT: &str = r#"(program [io] ((%x (cap exit)) (%a i64) (%b i64)) -> ((cap exit) bool i64 bool i64)
  ((%x1 %k1 %e1) (bedrock exit_set %x %a))
  ((%x2 %k2 %e2) (bedrock exit_set %x1 %b))
  (results %x2 %k1 %e1 %k2 %e2))"#;

/// The two codes, whether each is accepted, and the final status.
const EXIT_CASES: [(i64, i64, bool, bool, u8); 9] = [
    (0, 0, true, true, 0),
    (0, 1, true, true, 1),
    (1, 42, true, true, 42),
    (42, 125, true, true, 125),
    (42, 0, true, true, 0),
    (42, -1, true, false, 42),
    (42, 126, true, false, 42),
    (126, 7, false, true, 7),
    (i64::MIN, i64::MAX, false, false, 0),
];

fn exit_lines(ok1: bool, ok2: bool) -> Vec<String> {
    let err = |ok: bool| if ok { "0" } else { "22" }.to_string();
    vec![ok1.to_string(), err(ok1), ok2.to_string(), err(ok2)]
}

#[test]
fn exit_set_keeps_the_last_valid_status_on_every_engine() {
    let (prog, lib) = (commit(EXIT), Lib::new(&[]));
    let dir = Dir::new("exit");
    let file = dir.write("exit.sexpr", EXIT);
    let caps = [ResourceId::Exit];
    for (a, b, ok1, ok2, status) in EXIT_CASES {
        let want = exit_lines(ok1, ok2);
        for vm in [false, true] {
            let mut os = OsHost::new();
            assert_eq!(on_std(vm, &prog, &lib, &caps, &[a, b], &mut os), want);
            assert_eq!(os.exit_code(), status, "os host, vm {vm}: {a}, {b}");
            let mut rec = RecordingHost::default();
            assert_eq!(on_std(vm, &prog, &lib, &caps, &[a, b], &mut rec), want);
            assert_eq!(rec.exit_code(), status, "vm {vm}: {a}, {b}");
        }
        let (out, board) = on_embed(&prog, &[ERes::Exit], &[a, b]);
        assert_eq!(out, want);
        assert_eq!(board.exit.unwrap_or(0), i64::from(status), "embed {a}, {b}");

        let (a, b) = (a.to_string(), b.to_string());
        let (out, code) = on_native(&dir, "exit", &prog, &lib, &[&a, &b]);
        assert_eq!((out, code), (want, i32::from(status)), "native {a}, {b}");
        // With `(cap exit)` left out and spelled out.
        for args in [
            &["run", &file, &a, &b][..],
            &["run", &file, "cap:exit", &a, &b],
        ] {
            let out = binaric(args);
            assert_eq!(out.status.code(), Some(i32::from(status)), "{out:?}");
        }
    }
}

/// Opens a file, sets the status, and only then writes, closes and prints.
const CLOSES: &str = r#"(program [io fs] ((%x (cap exit)) (%root (cap fs_root)) (%out (cap stdout))) -> ((cap exit) (cap fs_root) (cap stdout) i64 i64)
  ((%root1 %f) (bedrock fs_open %root #x"6f7574" 14))
  ((%x9 %e0 %e1) (match %f
    (arm 0 (%f0)
      ((%x1 %_1 %e) (bedrock exit_set %x 42))
      ((%_2 %f1) (seq %e %f0))
      ((%f2 %_3 %n) (bedrock fs_write %f1 #x"646f6e65"))
      ((%_4 %c) (bedrock fs_close/2 %f2))
      (results %x1 %n %c))
    (arm 1 (%e) (results %x %e %e))))
  ((%_5 %out1) (seq %e1 %out))
  (%out2 (bedrock stdout_write %out1 "after"))
  (results %x9 %root1 %out2 %e0 %e1))"#;

#[test]
fn a_status_does_not_cut_the_program_short() {
    let dir = Dir::new("closes");
    let file = dir.write("closes.sexpr", CLOSES);
    let (prog, lib) = (commit(CLOSES), Lib::new(&[]));
    let written = |root: &str| std::fs::read_to_string(dir.0.join(root).join("out")).unwrap();
    for root in ["native", "run"] {
        std::fs::create_dir_all(dir.0.join(root)).unwrap();
    }

    let root = dir.0.join("native").to_str().unwrap().to_string();
    let (out, code) = on_native(&dir, "elf", &prog, &lib, &["--fs-root", &root]);
    assert_eq!(code, 42);
    assert!(out.iter().any(|l| l.contains("after")), "{out:?}");
    assert_eq!(&out[out.len() - 2..], ["4", "0"]);
    assert_eq!(written("native"), "done");

    let root = dir.0.join("run").to_str().unwrap().to_string();
    let out = binaric(&["run", &file, "--fs-root", &root]);
    assert_eq!(out.status.code(), Some(42), "{out:?}");
    assert!(text(&out.stdout).contains("after"), "{out:?}");
    assert_eq!(written("run"), "done");
}

const EXIT_TASK: &str = r#"(program [io] ((%x (cap exit)) (%c i64)) -> ((cap exit))
  ((%x1 %_1 %_2) (bedrock exit_set %x %c))
  (results %x1))"#;

#[test]
fn a_spawned_task_can_set_the_status() {
    let src = format!(
        r#"(program [io sched] ((%x (cap exit)) (%s (cap sched))) -> ((cap sched) (sum () ((cap exit) i64 i64)))
  ((%s1 %sp) (spawn #{} [io] ((cap exit) i64) %s %x 9))
  (results %s1 %sp))"#,
        hex(EXIT_TASK)
    );
    let (prog, lib) = (commit(&src), Lib::new(&[EXIT_TASK]));
    let args = || std_args(&[ResourceId::Exit, ResourceId::Sched], &[]);
    let mut os = OsHost::new();
    exec_with_resolver(&prog, args(), &mut os, &lib, FUEL).unwrap();
    assert_eq!(os.exit_code(), 9);
    let mut os = OsHost::new();
    vm_exec(&compile_to_bytecode(&prog), args(), &mut os, &lib, FUEL).unwrap();
    assert_eq!(os.exit_code(), 9);
    let (_, code) = on_native(&Dir::new("task"), "task", &prog, &lib, &[]);
    assert_eq!(code, 9);
}

#[test]
fn store_run_ends_with_the_status() {
    let dir = Dir::new("storerun");
    let store = dir.0.join("store");
    let store = store.to_str().unwrap();
    let file = dir.write("exit.sexpr", EXIT);
    let out = binaric(&["store", "put", &file, "--name", "x", "--store", store]);
    assert!(out.status.success(), "{out:?}");
    for (a, b, status) in [("1", "0", 0), ("0", "42", 42), ("125", "126", 125)] {
        let args = ["store", "run", "x", "cap:exit", a, b, "--store", store];
        let out = binaric(&args);
        assert_eq!(out.status.code(), Some(status), "{out:?}");
        assert!(text(&out.stdout).contains("\"results\""), "{out:?}");
    }
}

/// `project test` grants the cap without an entry in `args`, with `cli_args` and without.
#[test]
fn project_tests_grant_the_exit_cap() {
    let dir = Dir::new("project");
    let store = dir.0.join("store");
    let file = dir.write("exit.sexpr", EXIT);
    let with_args = EXIT
        .replace("((%x (cap exit))", "((%y (cap args)) (%x (cap exit))")
        .replace("-> (", "-> ((cap args) ")
        .replace("(results ", "(results %y ");
    let with_args = dir.write("args.sexpr", &with_args);
    for (name, file) in [("x", &file), ("y", &with_args)] {
        let store = store.to_str().unwrap();
        let out = binaric(&["store", "put", file, "--name", name, "--store", store]);
        assert!(out.status.success(), "{out:?}");
    }
    let manifest = dir.write(
        "binaric.json",
        r#"{"schema_version": 1, "name": "exits", "version": "0.1.0", "store": "store", "roots": {"x": "x", "y": "y"}, "targets": {},
  "tests": [
    {"name": "plain", "root": "x", "args": [7, 126], "expect_bool": true},
    {"name": "refused", "root": "x", "args": [126, 7], "expect_bool": false},
    {"name": "cli", "root": "y", "args": [7, 8], "cli_args": ["a"], "expect_bool": true}
  ]}"#,
    );
    let out = binaric(&["project", "test", &manifest]);
    assert!(out.status.success(), "{out:?}");
}

/// A runtime error keeps its own status, whatever the program had stored.
#[test]
fn failures_keep_their_own_status() {
    let src = r#"(program [io] ((%x (cap exit)) (%n i64)) -> ((cap exit) i64)
  ((%x1 %_1 %e) (bedrock exit_set %x 42))
  (%i (theta ((%i i64 %n))
    (%j (prim add %i 1))
    (results (prim lt %j 0) %j)))
  (results %x1 (prim add %i %e)))"#;
    let dir = Dir::new("fail");
    let file = dir.write("fail.sexpr", src);
    let out = binaric(&["run", &file, "--fuel", "50", "-100000"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(text(&out.stderr).contains("fuel"), "{out:?}");
    let out = binaric(&["run", &file, "--fuel", "50", "0"]);
    assert_eq!(out.status.code(), Some(42), "{out:?}");
}

// ---- check --native --------------------------------------------------------------------------

/// `bytes` channels, a task, `chan_try_recv` and `exit_set`: everything native code runs.
fn native_pool() -> String {
    let src = beside_a_worker();
    let body = src.split_once("i64 bytes i64)\n").unwrap().1;
    let (body, results) = body.rsplit_once("  (results ").unwrap();
    format!(
        "(program [io sched] ((%x (cap exit)) (%s (cap sched))) -> ((cap exit) (cap sched) i64 i64 bytes i64)\n\
         {body}  ((%x1 %_1 %_2) (bedrock exit_set %x 3))\n  (results %x1 {results}"
    )
}

#[test]
fn a_worker_reports_while_the_root_tries() {
    let (src, lib) = (beside_a_worker(), Lib::new(&[WORKER]));
    let prog = commit(&src);
    let caps = [ResourceId::Sched];
    let want = ["0", "11", "#x\"77\"", "32"];
    for vm in [false, true] {
        let out = on_std(vm, &prog, &lib, &caps, &[], &mut OsHost::new());
        assert_eq!(out, want, "vm {vm}");
    }
    let (out, code) = on_native(
        &Dir::new("pool"),
        "pool",
        &commit(&native_pool()),
        &lib,
        &[],
    );
    assert_eq!((out, code), (want.map(String::from).to_vec(), 3));
}

#[test]
fn check_native_accepts_what_compile_accepts() {
    let dir = Dir::new("accept");
    let store = dir.0.join("store");
    let store = store.to_str().unwrap();
    let worker = dir.write("worker.sexpr", WORKER);
    let out = binaric(&[
        "store", "put", &worker, "--name", "worker", "--store", store,
    ]);
    assert!(out.status.success(), "{out:?}");
    let pool = dir.write("pool.sexpr", &native_pool());
    let out = binaric(&["check", "--native", &pool, "--store", store]);
    assert!(out.status.success(), "{out:?}");
    check_native_lowerable(&commit(&native_pool()), &Lib::new(&[WORKER])).unwrap();
}

#[test]
fn check_native_names_the_op_and_its_subgraph() {
    let typed = r#"(program [sched clock] ((%s (cap sched)) (%m (cap mono))) -> ((cap sched) (cap mono) i64)
  (%ms (const i64 1))
  ((%s1 %ch) (typed chan_new_t (sum () ()) %s))
  ((%m1 %e) (match %ch
    (arm 0 (%tx %rx)
      ((%m1 %hs) (typed chan_send_after_t (sum () ()) 0 %m %ms %tx))
      (%e1 (match %hs
        (arm 0 () (results 0))
        (arm 1 (%back %err)
          ((%_1 %_2) (typed tx_close_t/2 (sum () ()) %back))
          (results %err))))
      ((%_3 %_4) (typed rx_close_t/2 (sum () ()) %rx))
      (results %m1 %e1))
    (arm 1 (%e) (results %m %e))))
  (results %s1 %m1 %e))"#;
    let native_typed = r#"(program [sched] ((%s (cap sched))) -> ((cap sched) i64)
  ((%s1 %ch) (typed chan_new_t i64 %s))
  (%e (match %ch
    (arm 0 (%tx %rx)
      ((%_1 %_2) (typed tx_close_t/2 i64 %tx))
      ((%_3 %_4) (typed rx_close_t/2 i64 %rx))
      (results 0))
    (arm 1 (%e) (results %e))))
  (results %s1 %e))"#;
    let ui = r##"(program [ui] ((%w (cap window))) -> ((cap window))
  ((%w1 %_1 %_2) (bedrock ui_present %w #x"42554931"))
  (results %w1))"##;
    let caller = format!(
        "(program [sched clock] ((%s (cap sched)) (%m (cap mono))) -> ((cap sched) (cap mono) i64)\n  \
         ((%s1 %m1 %e) (call #{} [sched clock] ((cap sched) (cap mono)) -> ((cap sched) (cap mono) i64) %s %m))\n  (results %s1 %m1 %e))",
        hex(typed)
    );
    let dir = Dir::new("reject");
    let store = dir.0.join("store");
    let store = store.to_str().unwrap();
    let typed_file = dir.write("typed.sexpr", typed);
    let out = binaric(&[
        "store",
        "put",
        &typed_file,
        "--name",
        "pool",
        "--store",
        store,
    ]);
    assert!(out.status.success(), "{out:?}");

    let sub = format!("(in subgraph @pool #{})", hex(typed));
    for (name, src, op, place) in [
        ("typed", typed, "chan_send_after_t", "(in the root program)"),
        ("ui", ui, "ui_present", "(in the root program)"),
        ("caller", &caller, "chan_send_after_t", &sub),
    ] {
        let file = dir.write(&format!("{name}.sexpr"), src);
        // The program itself is fine; only native compilation is refused.
        let plain = binaric(&["check", &file, "--store", store]);
        assert!(plain.status.success(), "{plain:?}");
        let out = binaric(&["check", &file, "--native", "--store", store]);
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        let err = text(&out.stderr);
        assert!(err.contains(op) && err.contains(place), "{err}");
    }

    // The check and the compiler give the same answer.
    let (prog, lib) = (commit(typed), Lib::new(&[]));
    assert_eq!(
        check_native_lowerable(&prog, &lib).unwrap_err().to_string(),
        emit_llvm_module(&prog, &lib).unwrap_err().to_string()
    );
    let help = binaric(&["check", "--help"]);
    assert!(text(&help.stdout).contains("--native"), "{help:?}");

    // v0.34: a typed channel of a native-eligible message compiles.
    let ok_file = dir.write("native_typed.sexpr", native_typed);
    let ok = binaric(&["check", &ok_file, "--native", "--store", store]);
    assert!(ok.status.success(), "{ok:?}");
    check_native_lowerable(&commit(native_typed), &Lib::new(&[])).unwrap();
}

#[test]
fn the_c_shim_compiles_without_warnings() {
    let dir = Dir::new("shim");
    for (name, src) in [("try", TRY_RECV), ("exit", EXIT)] {
        let c = dir.write(&format!("{name}.c"), &emit_c_runtime_shim(&commit(src)));
        let out = Command::new("clang")
            .args(["-fsyntax-only", "-std=c99", "-Wall", "-Wextra", "-Werror"])
            .arg(&c)
            .output()
            .expect("invoke clang");
        assert!(out.status.success(), "{}", text(&out.stderr));
    }
}
