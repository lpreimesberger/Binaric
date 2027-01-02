//! v0.34: native typed channels, `chan_send_wait` / `chan_send_wait_t`, and
//! unprivileged echo-only `net_ping` / `net_scoped_ping`.

use binaric::bytecode::{compile_to_bytecode, vm_exec, BedrockExtOp};
use binaric::embed_demo::embed_outputs_to_host;
use binaric::hash::{canonicalize_and_hash, CommittedProgram, HASH_FORMAT_VERSION};
use binaric::interp::{
    exec_with_resolver, HostArg, HostResult, InterpError, NetPolicy, SubgraphResolver,
};
use binaric::ir::{BedrockId, ChanTypedOp, ResourceId, SubgraphHash, V034_BEDROCKS};
use binaric::llvm::{check_native_lowerable, compile_to_native};
use binaric::os_host::OsHost;
use binaric::sexpr::parse_program;
use binaric_embed::{
    vm_exec as embed_vm_exec, EmbedHost, HostArg as EArg, SliceResolver, VmScratch, XipImage,
};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

const FUEL: u64 = 5_000_000;

fn commit(src: &str) -> CommittedProgram {
    let prog = parse_program(src).unwrap_or_else(|e| panic!("parse failed: {e}\n{src}"));
    canonicalize_and_hash(&prog).unwrap_or_else(|e| panic!("check failed: {e}\n{src}"))
}

struct Lib(Vec<CommittedProgram>);

impl Lib {
    fn new(srcs: &[&str]) -> Lib {
        Lib(srcs.iter().map(|s| commit(s)).collect())
    }
}

impl SubgraphResolver for Lib {
    fn resolve(&self, hash: SubgraphHash) -> Result<CommittedProgram, InterpError> {
        self.0
            .iter()
            .find(|p| p.hash == hash.0)
            .cloned()
            .ok_or_else(|| InterpError::RuntimeError(format!("unresolved #{}", hash.to_hex())))
    }
}

struct Dir(PathBuf);
impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("binaric_p58_{}_{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn lines(results: &[HostResult]) -> Vec<String> {
    results
        .iter()
        .filter_map(|r| match r {
            HostResult::I64(v) => Some(v.to_string()),
            HostResult::Bool(b) => Some(b.to_string()),
            HostResult::Cap(_) => None,
            other => panic!("{other:?}"),
        })
        .collect()
}

fn apply_limits(host: &mut OsHost, env: &[(&str, &str)]) {
    if let Some((_, v)) = env.iter().find(|(k, _)| *k == "BINARIC_CHAN_MAX_MSGS") {
        host.chan_max_msgs = v.parse().unwrap();
    }
    if let Some((_, v)) = env.iter().find(|(k, _)| *k == "BINARIC_CHAN_MAX_BYTES") {
        host.chan_max_bytes = v.parse().unwrap();
    }
    if let Some((_, v)) = env.iter().find(|(k, _)| *k == "BINARIC_NET_ALLOW") {
        host.root_net_policy = Some(NetPolicy::parse(v.as_bytes()).unwrap());
    }
}

fn on_std(
    vm: bool,
    prog: &CommittedProgram,
    lib: &Lib,
    args: Vec<HostArg>,
    host: &mut OsHost,
) -> Vec<String> {
    let out = if vm {
        vm_exec(&compile_to_bytecode(prog), args, host, lib, FUEL).expect("vm")
    } else {
        exec_with_resolver(prog, args, host, lib, FUEL).expect("interp")
    };
    lines(&out)
}

fn on_native(elf: &std::path::Path, args: &[String], env: &[(&str, &str)]) -> Vec<String> {
    let mut cmd = Command::new(elf);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd.args(args).output().expect("run elf");
    assert!(
        out.status.success(),
        "native failed: {}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_string)
        .collect()
}

struct NoHost;
impl EmbedHost for NoHost {
    fn stdout_write(&mut self, _msg: &str) {}
    fn kv_get(&mut self, _key: &str) -> i64 {
        0
    }
    fn kv_put(&mut self, _key: &str, _val: i64) {}
    fn clock_now_ms(&mut self) -> i64 {
        0
    }
}

fn on_embed(prog: &CommittedProgram, libs: &[&str], args: &[EArg<'_>]) -> Vec<String> {
    let image = compile_to_bytecode(prog).to_exec_bytes();
    let xip = XipImage::validate(&image, u64::MAX).expect("embed accepts");
    let lib_bytes: Vec<Vec<u8>> = libs
        .iter()
        .map(|s| compile_to_bytecode(&commit(s)).to_exec_bytes())
        .collect();
    let xips: Vec<XipImage<'_>> = lib_bytes
        .iter()
        .map(|b| XipImage::validate(b, u64::MAX).expect("embed lib"))
        .collect();
    let mut scratch = VmScratch::<256, 4096>::new();
    let mut host = NoHost;
    let out = embed_vm_exec(
        &xip,
        args,
        &mut host,
        &SliceResolver(&xips),
        &mut scratch,
        FUEL,
    )
    .expect("embed");
    embed_outputs_to_host(&xip, &out)
        .expect("embed outputs")
        .iter()
        .filter_map(|r| match r {
            HostResult::I64(v) => Some(v.to_string()),
            HostResult::Bool(b) => Some(b.to_string()),
            HostResult::Cap(_) => None,
            other => panic!("{other:?}"),
        })
        .collect()
}

fn engines(
    prog: &CommittedProgram,
    lib: &Lib,
    args: Vec<HostArg>,
    elf_args: &[String],
    env: &[(&str, &str)],
) -> Vec<String> {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let dir_elf = std::env::temp_dir().join(format!(
        "binaric_p58_elf_{}_{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::create_dir_all(dir_elf.parent().unwrap());
    compile_to_native(prog, lib, &dir_elf).expect("native");
    let mut host = OsHost::new();
    apply_limits(&mut host, env);
    let interp = on_std(false, prog, lib, args.clone(), &mut host);
    let mut host = OsHost::new();
    apply_limits(&mut host, env);
    let vm = on_std(true, prog, lib, args, &mut host);
    let native = on_native(&dir_elf, elf_args, env);
    let _ = std::fs::remove_file(&dir_elf);
    assert_eq!(interp, vm, "interp vs birc");
    assert_eq!(interp, native, "interp vs native");
    interp
}

#[test]
fn registry_pins_v034() {
    assert_eq!(HASH_FORMAT_VERSION, 3);
    assert_eq!(BedrockId::ALL.len(), 238);
    assert!(BedrockId::ALL.ends_with(&V034_BEDROCKS));
    assert_eq!(BedrockExtOp::from_u8(222), Some(BedrockExtOp::ChanSendWait));
    assert_eq!(BedrockExtOp::from_u8(223), Some(BedrockExtOp::NetPing));
    assert_eq!(
        BedrockExtOp::from_u8(224),
        Some(BedrockExtOp::NetScopedPing)
    );
    assert_eq!(BedrockExtOp::from_u8(225), None);
    assert_eq!(ChanTypedOp::ChanSendWaitT.index(), 14);
    assert_eq!(
        ChanTypedOp::from_index(14, 0, 0),
        Some(ChanTypedOp::ChanSendWaitT)
    );
}

const COPY_I64: &str = r#"(program [sched] ((%s (cap sched))) -> ((cap sched) i64)
  (%v (const i64 7))
  ((%s1 %ch) (typed chan_new_t i64 %s))
  (%got (match %ch
    (arm 0 (%tx %rx)
      ((%tx1 %ok %err) (typed chan_send_t i64 %tx %v))
      ((%rx1 %rok %got %rerr) (typed chan_recv_t i64 %rx))
      ((%_a %_b) (typed tx_close_t/2 i64 %tx1))
      ((%_c %_d) (typed rx_close_t/2 i64 %rx1))
      (results %got))
    (arm 1 (%e) (results %e))))
  (results %s1 %got))"#;

const WORKER: &str = r#"(program [sched] ((%tx (cap (tx_t i64))) (%v i64)) -> ()
  ((%tx1 %ok %err) (typed chan_send_t i64 %tx %v))
  ((%_a %_b) (typed tx_close_t/2 i64 %tx1))
  (results))"#;

#[test]
fn native_typed_copy_survives_sender_exit() {
    let worker = commit(WORKER);
    let hex = SubgraphHash(worker.hash).to_hex();
    let src = format!(
        r#"(program [sched] ((%s (cap sched))) -> ((cap sched) i64)
  (%v (const i64 9))
  ((%s1 %ch) (typed chan_new_t i64 %s))
  ((%s2 %got) (match %ch
    (arm 0 (%tx %rx)
      ((%s2 %sp) (spawn #{hex} [sched] ((cap (tx_t i64)) i64) %s1 %tx %v))
      ((%rxs %s2s) (seq %rx %s2))
      ((%rx1 %ok %got %err) (typed chan_recv_t i64 %rxs))
      ((%_c %_d) (typed rx_close_t/2 i64 %rx1))
      (%drop (match %sp (arm 0 () (results 0)) (arm 1 (%txb %vb %e)
        ((%_x %_y) (typed tx_close_t/2 i64 %txb))
        (results %e))))
      (results %s2s %got))
    (arm 1 (%e) (results %s1 %e))))
  (results %s2 %got))"#
    );
    let prog = commit(&src);
    let lib = Lib::new(&[WORKER]);
    let dir = Dir::new("copy");
    let elf = dir.0.join("copy");
    compile_to_native(&prog, &lib, &elf).expect("native copy");
    let mut host = OsHost::new();
    let interp = on_std(
        false,
        &prog,
        &lib,
        vec![HostArg::Cap(ResourceId::Sched)],
        &mut host,
    );
    let native = on_native(&elf, &[], &[]);
    assert_eq!(interp, vec!["9".to_string()]);
    assert_eq!(native, interp);
    let mut host = OsHost::new();
    assert_eq!(
        on_std(
            true,
            &prog,
            &lib,
            vec![HostArg::Cap(ResourceId::Sched)],
            &mut host
        ),
        interp
    );
    assert_eq!(
        on_embed(
            &prog,
            &[WORKER],
            &[EArg::Cap(binaric_embed::ResourceId::Sched)]
        ),
        interp
    );
    let copy = commit(COPY_I64);
    assert_eq!(
        engines(
            &copy,
            &Lib::new(&[]),
            vec![HostArg::Cap(ResourceId::Sched)],
            &[],
            &[]
        ),
        vec!["7".to_string()]
    );
    assert_eq!(
        on_embed(&copy, &[], &[EArg::Cap(binaric_embed::ResourceId::Sched)]),
        vec!["7".to_string()]
    );
}

const THETA_STR: &str = r#"(program [sched] ((%s (cap sched))) -> ((cap sched) i64)
  (%z (const i64 0))
  (%one (const i64 1))
  (%three (const i64 3))
  (%msg (const str "theta"))
  ((%s1 %ch) (typed chan_new_t str %s))
  (%n (match %ch
    (arm 0 (%tx %rx)
      ((%i_f %tx_f %rx_f %ok_f) (theta ((%i i64 %z) (%t (cap (tx_t str)) %tx) (%r (cap (rx_t str)) %rx) (%ok i64 %z))
        (%go (prim lt %i %three))
        ((%ni %nt %nr %nok) (if %go
          (then
            ((%t1 %sok %serr) (typed chan_send_t str %t %msg))
            ((%r1 %rok %got %rerr) (typed chan_recv_t str %r))
            (%same (prim str_eq %got %msg))
            (%nok1 (if %same (then (results %ok)) (else (results %one))))
            (%ni1 (prim add %i %one))
            (results %ni1 %t1 %r1 %nok1))
          (else (results %i %t %r %ok))))
        (results %go %ni %nt %nr %nok)))
      ((%_a %_b) (typed tx_close_t/2 str %tx_f))
      ((%_c %_d) (typed rx_close_t/2 str %rx_f))
      (results %ok_f))
    (arm 1 (%e) (results %e))))
  (results %s1 %n))"#;

#[test]
fn typed_str_survives_theta_scratch_resets() {
    let prog = commit(THETA_STR);
    let lib = Lib::new(&[]);
    let got = engines(&prog, &lib, vec![HostArg::Cap(ResourceId::Sched)], &[], &[]);
    assert_eq!(got, vec!["0".to_string()], "{got:?}");
}

const TRY_SUM: &str = r#"(program [sched] ((%s (cap sched))) -> ((cap sched) bool i64 i64)
  ((%s1 %ch) (typed chan_new_t (sum (i64) (i64)) %s))
  ((%ok %err %tag) (match %ch
    (arm 0 (%tx %rx)
      ((%rx1 %ok %v %err) (typed chan_try_recv_t (sum (i64) (i64)) %rx))
      (%tag (match %v
        (arm 0 (%a) (results %a))
        (arm 1 (%b) (results %b))))
      ((%txs %oks %errs %tags %rxs) (seq %tx %ok %err %tag %rx1))
      ((%_a %_b) (typed tx_close_t/2 (sum (i64) (i64)) %txs))
      ((%_c %_d) (typed rx_close_t/2 (sum (i64) (i64)) %rxs))
      (results %oks %errs %tags))
    (arm 1 (%e) (results false %e %e))))
  (results %s1 %ok %err %tag))"#;

#[test]
fn copy_sum_try_recv_returns_a_default_value() {
    let prog = commit(TRY_SUM);
    let lib = Lib::new(&[]);
    let got = engines(&prog, &lib, vec![HostArg::Cap(ResourceId::Sched)], &[], &[]);
    assert_eq!(
        got,
        vec!["false".to_string(), "11".to_string(), "0".to_string()],
        "{got:?}"
    );
}

const LINEAR_DROP: &str = r#"(program [sched] ((%s (cap sched))) -> ((cap sched) bool i64)
  ((%s1 %inner) (bedrock chan_new %s))
  ((%s2 %ok %err) (match %inner
    (arm 0 (%itx %irx)
      ((%s2 %outer) (typed chan_new_t (cap tx) %s1))
      ((%ok %err) (match %outer
        (arm 0 (%otx %orx)
          ((%otx1 %sent) (typed chan_send_t (cap tx) %otx %itx))
          (%sent_ok (match %sent
            (arm 0 () (results true))
            (arm 1 (%back %e)
              ((%_a %_b) (bedrock tx_close/2 %back))
              (results false))))
          ((%orx1 %otx2 %ok_s) (seq %orx %otx1 %sent_ok))
          ((%closed %_d) (typed rx_close_t/2 (cap tx) %orx1))
          ((%_e %_f) (typed tx_close_t/2 (cap tx) %otx2))
          ((%irxs %_closed) (seq %irx %closed))
          ((%irx1 %rok %msg %rerr) (bedrock chan_try_recv %irxs))
          ((%_g %_h) (bedrock rx_close/2 %irx1))
          ((%rok2 %rerr2) (if %ok_s (then (results %rok %rerr)) (else (results false 0))))
          (results %rok2 %rerr2))
        (arm 1 (%e)
          ((%_x %_y) (bedrock tx_close/2 %itx))
          ((%_p %_q) (bedrock rx_close/2 %irx))
          (results false %e))))
      (results %s2 %ok %err))
    (arm 1 (%e) (results %s1 false %e))))
  (results %s2 %ok %err))"#;

#[test]
fn unread_linear_message_is_dropped_on_rx_close() {
    let prog = commit(LINEAR_DROP);
    let lib = Lib::new(&[]);
    let got = engines(&prog, &lib, vec![HostArg::Cap(ResourceId::Sched)], &[], &[]);
    assert_eq!(got, vec!["false".to_string(), "32".to_string()], "{got:?}");
}

const DRAIN: &str = r#"(program [sched] ((%rx (cap rx))) -> (i64)
  (%z (const i64 0))
  (%one (const i64 1))
  ((%sum_f %_rx) (theta ((%sum i64 %z) (%r (cap rx) %rx))
    ((%r1 %ok %msg %err) (bedrock chan_recv %r))
    (%n (if %ok (then (%m (prim add %sum %one)) (results %m)) (else (results %sum))))
    (results %ok %n %r1)))
  ((%_a %_b) (bedrock rx_close/2 %_rx))
  (results %sum_f))"#;

fn produce(drain_hex: &str, typed: bool) -> String {
    if typed {
        format!(
            r#"(program [sched] ((%s (cap sched))) -> ((cap sched) i64 i64)
  (%z (const i64 0))
  (%one (const i64 1))
  (%fifty (const i64 50))
  (%msg (const i64 7))
  ((%s1 %ch) (typed chan_new_t i64 %s))
  ((%s2 %sent_f %bad_f) (match %ch
    (arm 0 (%tx %rx)
      ((%s2 %sp) (spawn #{drain_hex} [sched] ((cap (rx_t i64))) %s1 %rx))
      ((%i_f %tx_f %sent_f %bad_f %s_f) (theta ((%i i64 %z) (%t (cap (tx_t i64)) %tx) (%sent i64 %z) (%bad i64 %z) (%sc (cap sched) %s2))
        (%go (prim lt %i %fifty))
        ((%ni %nt %ns %nb) (if %go
          (then
            ((%t1 %ok %err) (typed chan_send_wait_t i64 %t %msg))
            (%ns1 (if %ok (then (%x (prim add %sent %one)) (results %x)) (else (results %sent))))
            (%nb1 (if %ok (then (results %bad)) (else (results %err))))
            (%ni1 (prim add %i %one))
            (results %ni1 %t1 %ns1 %nb1))
          (else (results %i %t %sent %bad))))
        (results %go %ni %nt %ns %nb %sc)))
      ((%_a %_b) (typed tx_close_t/2 i64 %tx_f))
      (%drop (match %sp (arm 0 () (results 0)) (arm 1 (%rxb %e)
        ((%_x %_y) (typed rx_close_t/2 i64 %rxb))
        (results %e))))
      (results %s_f %sent_f %bad_f))
    (arm 1 (%e) (results %s1 %e %e))))
  (results %s2 %sent_f %bad_f))"#
        )
    } else {
        format!(
            r#"(program [sched] ((%s (cap sched))) -> ((cap sched) i64 i64)
  (%z (const i64 0))
  (%one (const i64 1))
  (%fifty (const i64 50))
  (%msg (const bytes #x"78"))
  ((%s1 %ch) (bedrock chan_new %s))
  ((%s2 %sent_f %bad_f) (match %ch
    (arm 0 (%tx %rx)
      ((%s2 %sp) (spawn #{drain_hex} [sched] ((cap rx)) %s1 %rx))
      ((%i_f %tx_f %sent_f %bad_f %s_f) (theta ((%i i64 %z) (%t (cap tx) %tx) (%sent i64 %z) (%bad i64 %z) (%sc (cap sched) %s2))
        (%go (prim lt %i %fifty))
        ((%ni %nt %ns %nb) (if %go
          (then
            ((%t1 %ok %err) (bedrock chan_send_wait %t %msg))
            (%ns1 (if %ok (then (%x (prim add %sent %one)) (results %x)) (else (results %sent))))
            (%nb1 (if %ok (then (results %bad)) (else (results %err))))
            (%ni1 (prim add %i %one))
            (results %ni1 %t1 %ns1 %nb1))
          (else (results %i %t %sent %bad))))
        (results %go %ni %nt %ns %nb %sc)))
      ((%_a %_b) (bedrock tx_close/2 %tx_f))
      (%drop (match %sp (arm 0 () (results 0)) (arm 1 (%rxb %e)
        ((%_x %_y) (bedrock rx_close/2 %rxb))
        (results %e))))
      (results %s_f %sent_f %bad_f))
    (arm 1 (%e) (results %s1 %e %e))))
  (results %s2 %sent_f %bad_f))"#
        )
    }
}

const TRY_DRAIN: &str = r#"(program [sched] ((%rx (cap rx))) -> (i64)
  (%z (const i64 0))
  (%one (const i64 1))
  (%fifty (const i64 50))
  ((%sum_f %_rx) (theta ((%sum i64 %z) (%r (cap rx) %rx))
    ((%r1 %ok %msg %err) (bedrock chan_try_recv %r))
    (%n (if %ok (then (%m (prim add %sum %one)) (results %m)) (else (results %sum))))
    (%more (prim lt %n %fifty))
    (results %more %n %r1)))
  ((%_a %_b) (bedrock rx_close/2 %_rx))
  (results %sum_f))"#;

#[test]
fn send_wait_delivers_every_message() {
    for typed in [false, true] {
        let drain = if typed {
            r#"(program [sched] ((%rx (cap (rx_t i64)))) -> (i64)
  (%z (const i64 0))
  (%one (const i64 1))
  ((%sum_f %_rx) (theta ((%sum i64 %z) (%r (cap (rx_t i64)) %rx))
    ((%r1 %ok %msg %err) (typed chan_recv_t i64 %r))
    (%n (if %ok (then (%m (prim add %sum %one)) (results %m)) (else (results %sum))))
    (results %ok %n %r1)))
  ((%_a %_b) (typed rx_close_t/2 i64 %_rx))
  (results %sum_f))"#
        } else {
            DRAIN
        };
        let hex = SubgraphHash(commit(drain).hash).to_hex();
        let src = produce(&hex, typed);
        let prog = commit(&src);
        let lib = Lib::new(&[drain]);
        check_native_lowerable(&prog, &lib).unwrap();
        let got = engines(
            &prog,
            &lib,
            vec![HostArg::Cap(ResourceId::Sched)],
            &[],
            &[("BINARIC_CHAN_MAX_MSGS", "2")],
        );
        assert_eq!(
            got,
            vec!["50".to_string(), "0".to_string()],
            "typed={typed} {got:?}"
        );
        assert_eq!(
            on_embed(
                &prog,
                &[drain],
                &[EArg::Cap(binaric_embed::ResourceId::Sched)]
            ),
            got,
            "embed typed={typed}"
        );
    }
}

#[test]
fn send_wait_is_woken_by_try_recv() {
    let hex = SubgraphHash(commit(TRY_DRAIN).hash).to_hex();
    let src = produce(&hex, false);
    let prog = commit(&src);
    let lib = Lib::new(&[TRY_DRAIN]);
    let got = engines(
        &prog,
        &lib,
        vec![HostArg::Cap(ResourceId::Sched)],
        &[],
        &[("BINARIC_CHAN_MAX_MSGS", "2")],
    );
    assert_eq!(got, vec!["50".to_string(), "0".to_string()], "{got:?}");
}

const SELF_DEADLOCK: &str = r#"(program [sched] ((%s (cap sched))) -> ((cap sched) i64)
  (%msg (const bytes #x"61"))
  ((%s1 %ch) (bedrock chan_new %s))
  (%err (match %ch
    (arm 0 (%tx %rx)
      ((%tx1 %ok1 %e1) (bedrock chan_send %tx %msg))
      ((%tx2 %ok2 %e2) (bedrock chan_send %tx1 %msg))
      ((%tx3 %ok3 %e3) (bedrock chan_send_wait %tx2 %msg))
      ((%rxs %e3s %tx3s) (seq %rx %e3 %tx3))
      ((%_a %_b) (bedrock tx_close/2 %tx3s))
      ((%_c %_d) (bedrock rx_close/2 %rxs))
      (results %e3s))
    (arm 1 (%e) (results %e))))
  (results %s1 %err))"#;

#[test]
fn send_wait_self_deadlock_is_edeadlk() {
    let prog = commit(SELF_DEADLOCK);
    let lib = Lib::new(&[]);
    let got = engines(
        &prog,
        &lib,
        vec![HostArg::Cap(ResourceId::Sched)],
        &[],
        &[("BINARIC_CHAN_MAX_MSGS", "2")],
    );
    assert_eq!(got, vec!["35".to_string()]);
    let embed_src = r#"(program [sched] ((%s (cap sched))) -> ((cap sched) i64)
  (%msg (const bytes #x"61"))
  (%z (const i64 0))
  (%one (const i64 1))
  (%sixteen (const i64 16))
  ((%s1 %ch) (bedrock chan_new %s))
  (%err (match %ch
    (arm 0 (%tx %rx)
      ((%_i %tx_f) (theta ((%i i64 %z) (%t (cap tx) %tx))
        (%go (prim lt %i %sixteen))
        ((%ni %nt) (if %go
          (then
            ((%t1 %ok %e) (bedrock chan_send %t %msg))
            (%ni1 (prim add %i %one))
            (results %ni1 %t1))
          (else (results %i %t))))
        (results %go %ni %nt)))
      ((%tx1 %ok %err) (bedrock chan_send_wait %tx_f %msg))
      ((%rxs %errs %txs) (seq %rx %err %tx1))
      ((%_a %_b) (bedrock tx_close/2 %txs))
      ((%_c %_d) (bedrock rx_close/2 %rxs))
      (results %errs))
    (arm 1 (%e) (results %e))))
  (results %s1 %err))"#;
    let embed_prog = commit(embed_src);
    assert_eq!(
        on_embed(
            &embed_prog,
            &[],
            &[EArg::Cap(binaric_embed::ResourceId::Sched)]
        ),
        vec!["35".to_string()]
    );
}

const OVERSIZE: &str = r#"(program [sched] ((%s (cap sched))) -> ((cap sched) bool i64)
  (%msg (const bytes #x"616263"))
  ((%s1 %ch) (bedrock chan_new %s))
  ((%ok_f %err_f) (match %ch
    (arm 0 (%tx %rx)
      ((%tx1 %ok %err) (bedrock chan_send_wait %tx %msg))
      ((%rxs %oks %errs %txs) (seq %rx %ok %err %tx1))
      ((%_a %_b) (bedrock tx_close/2 %txs))
      ((%_c %_d) (bedrock rx_close/2 %rxs))
      (results %oks %errs))
    (arm 1 (%e) (results false %e))))
  (results %s1 %ok_f %err_f))"#;

#[test]
fn oversized_send_wait_is_enobufs_without_blocking() {
    let prog = commit(OVERSIZE);
    let lib = Lib::new(&[]);
    let got = engines(
        &prog,
        &lib,
        vec![HostArg::Cap(ResourceId::Sched)],
        &[],
        &[("BINARIC_CHAN_MAX_BYTES", "2")],
    );
    assert_eq!(got, vec!["false".to_string(), "105".to_string()], "{got:?}");
    let big = "61".repeat(513);
    let embed_src = OVERSIZE.replace("#x\"616263\"", &format!("#x\"{big}\""));
    let embed_prog = commit(&embed_src);
    assert_eq!(
        on_embed(
            &embed_prog,
            &[],
            &[EArg::Cap(binaric_embed::ResourceId::Sched)]
        ),
        vec!["false".to_string(), "105".to_string()]
    );
}

const LINEAR_FAIL: &str = r#"(program [sched] ((%s (cap sched))) -> ((cap sched) i64)
  ((%s1 %inner) (bedrock chan_new %s))
  ((%s2 %err) (match %inner
    (arm 0 (%itx %irx)
      ((%s2 %outer) (typed chan_new_t (cap tx) %s1))
      (%err (match %outer
        (arm 0 (%otx %orx)
          ((%otx1 %sent) (typed chan_send_wait_t (cap tx) %otx %itx))
          (%err (match %sent
            (arm 0 () (results 0))
            (arm 1 (%back %e)
              ((%_a %_b) (bedrock tx_close/2 %back))
              (results %e))))
          ((%orx1 %err1 %otx2) (seq %orx %err %otx1))
          ((%_c %_d) (typed tx_close_t/2 (cap tx) %otx2))
          ((%_e %_f) (typed rx_close_t/2 (cap tx) %orx1))
          ((%_g %_h) (bedrock rx_close/2 %irx))
          (results %err1))
        (arm 1 (%e)
          ((%_x %_y) (bedrock tx_close/2 %itx))
          ((%_p %_q) (bedrock rx_close/2 %irx))
          (results %e))))
      (results %s2 %err))
    (arm 1 (%e) (results %s1 %e))))
  (results %s2 %err))"#;

#[test]
fn linear_send_wait_returns_the_cap_when_the_message_cannot_fit() {
    let prog = commit(LINEAR_FAIL);
    let lib = Lib::new(&[]);
    let got = engines(
        &prog,
        &lib,
        vec![HostArg::Cap(ResourceId::Sched)],
        &[],
        &[("BINARIC_CHAN_MAX_MSGS", "0")],
    );
    assert_eq!(got, vec!["105".to_string()], "{got:?}");
}

const PING: &str = r#"(program [net] ((%n (cap net)) (%host bytes) (%ms i64)) -> ((cap net) bool i64 i64)
  ((%n1 %ok %rtt %err) (bedrock net_ping %n %host %ms))
  (results %n1 %ok %rtt %err))"#;

/// A loopback ping either succeeds with a non-negative RTT or, where the host
/// refuses unprivileged ICMP, returns EACCES. The RTT itself is timing, so two
/// runs are not expected to print the same microsecond count.
fn loopback_ping_ok(got: &[String]) -> bool {
    got.len() == 3
        && ((got[0] == "true" && got[2] == "0" && got[1].parse::<i64>().is_ok_and(|rtt| rtt >= 0))
            || got == ["false", "0", "13"])
}

#[test]
fn ping_argument_checks_and_loopback() {
    let prog = commit(PING);
    let lib = Lib::new(&[]);
    for (host, ms) in [
        (b"".as_slice(), 1000),
        (b"127.0.0.1\0x".as_slice(), 1000),
        (&[0xff, 0xfe], 1000),
        (b"127.0.0.1".as_slice(), 0),
        (b"127.0.0.1".as_slice(), 60001),
    ] {
        let mut host_os = OsHost::new();
        let args = vec![
            HostArg::Cap(ResourceId::Net),
            HostArg::Bytes(host.to_vec()),
            HostArg::I64(ms),
        ];
        let got = on_std(false, &prog, &lib, args.clone(), &mut host_os);
        assert_eq!(got, vec!["false", "0", "22"], "{got:?}");
        let mut host_os = OsHost::new();
        assert_eq!(on_std(true, &prog, &lib, args, &mut host_os), got);
        let embed_bad = on_embed(
            &prog,
            &[],
            &[
                EArg::Cap(binaric_embed::ResourceId::Net),
                EArg::Bytes(host),
                EArg::I64(ms),
            ],
        );
        assert_eq!(embed_bad, got);
    }
    let embed = on_embed(
        &prog,
        &[],
        &[
            EArg::Cap(binaric_embed::ResourceId::Net),
            EArg::Bytes(b""),
            EArg::I64(1000),
        ],
    );
    assert_eq!(embed, vec!["false", "0", "22"]);
    let embed_ok = on_embed(
        &prog,
        &[],
        &[
            EArg::Cap(binaric_embed::ResourceId::Net),
            EArg::Bytes(b"127.0.0.1"),
            EArg::I64(1000),
        ],
    );
    assert_eq!(embed_ok, vec!["false", "0", "38"]);

    let mut host_os = OsHost::new();
    let args = vec![
        HostArg::Cap(ResourceId::Net),
        HostArg::Bytes(b"127.0.0.1".to_vec()),
        HostArg::I64(1000),
    ];
    let got = on_std(false, &prog, &lib, args.clone(), &mut host_os);
    assert!(loopback_ping_ok(&got), "loopback ping: {got:?}");
    if cfg!(any(windows, target_os = "macos")) {
        assert_eq!(got[0], "true", "loopback ping: {got:?}");
    }
    let mut host_os = OsHost::new();
    let birc = on_std(true, &prog, &lib, args, &mut host_os);
    assert!(loopback_ping_ok(&birc), "birc loopback ping: {birc:?}");
    assert_eq!(birc[0], got[0], "interp {got:?} birc {birc:?}");
    let mut host_os = OsHost::new();
    let v6 = on_std(
        false,
        &prog,
        &lib,
        vec![
            HostArg::Cap(ResourceId::Net),
            HostArg::Bytes(b"::1".to_vec()),
            HostArg::I64(1000),
        ],
        &mut host_os,
    );
    assert!(loopback_ping_ok(&v6), "loopback ping ::1: {v6:?}");

    let dir = Dir::new("ping");
    let elf = dir.0.join("ping");
    compile_to_native(&prog, &lib, &elf).expect("native ping");
    for (host, ms) in [("", "1000"), ("127.0.0.1", "0"), ("127.0.0.1", "60001")] {
        let native = on_native(&elf, &[host.into(), ms.into()], &[]);
        assert_eq!(native, vec!["false", "0", "22"], "{host} {ms} {native:?}");
    }
    for host in ["127.0.0.1", "::1"] {
        let native = on_native(&elf, &[host.into(), "1000".into()], &[]);
        assert!(
            loopback_ping_ok(&native),
            "loopback ping {host}: {native:?}"
        );
        if cfg!(any(windows, target_os = "macos")) && host == "127.0.0.1" {
            assert_eq!(native[0], "true", "loopback ping: {native:?}");
        }
    }
}

const SCOPED: &str = r#"(program [net] ((%n (cap net)) (%host bytes) (%ms i64) (%pol bytes)) -> ((cap net) i64)
  ((%n1 %sum) (bedrock net_restrict %n %pol))
  (%err (match %sum
    (arm 0 (%s)
      ((%s1 %ok %rtt %e) (bedrock net_scoped_ping %s %host %ms))
      ((%_c %_d) (bedrock net_scoped_close/2 %s1))
      (results %e))
    (arm 1 (%e) (results %e))))
  (results %n1 %err))"#;

#[test]
fn scoped_ping_policy_rejects_before_the_socket() {
    let prog = commit(SCOPED);
    let lib = Lib::new(&[]);
    for pol in ["cidr:127.0.0.0/8", "lan", "host:127.0.0.1"] {
        for host in [b"8.8.8.8".as_slice(), b"example.com".as_slice()] {
            let mut os = OsHost::new();
            let got = on_std(
                false,
                &prog,
                &lib,
                vec![
                    HostArg::Cap(ResourceId::Net),
                    HostArg::Bytes(host.to_vec()),
                    HostArg::I64(200),
                    HostArg::Bytes(pol.as_bytes().to_vec()),
                ],
                &mut os,
            );
            assert_eq!(got, vec!["13".to_string()], "{pol} {host:?} {got:?}");
            let mut os = OsHost::new();
            let birc = on_std(
                true,
                &prog,
                &lib,
                vec![
                    HostArg::Cap(ResourceId::Net),
                    HostArg::Bytes(host.to_vec()),
                    HostArg::I64(200),
                    HostArg::Bytes(pol.as_bytes().to_vec()),
                ],
                &mut os,
            );
            assert_eq!(birc, got, "birc {pol} {host:?}");
        }
    }
    let mut os = OsHost::new();
    os.root_net_policy = Some(NetPolicy::parse(b"cidr:127.0.0.0/8").unwrap());
    let ping = commit(PING);
    let got = on_std(
        false,
        &ping,
        &lib,
        vec![
            HostArg::Cap(ResourceId::Net),
            HostArg::Bytes(b"8.8.8.8".to_vec()),
            HostArg::I64(200),
        ],
        &mut os,
    );
    assert_eq!(got, vec!["false", "0", "13"]);
    let mut os = OsHost::new();
    os.root_net_policy = Some(NetPolicy::parse(b"host:example.com").unwrap());
    let scoped = on_std(
        false,
        &prog,
        &lib,
        vec![
            HostArg::Cap(ResourceId::Net),
            HostArg::Bytes(b"127.0.0.1".to_vec()),
            HostArg::I64(200),
            HostArg::Bytes(b"cidr:127.0.0.0/8".to_vec()),
        ],
        &mut os,
    );
    assert_eq!(scoped, vec!["13".to_string()], "{scoped:?}");
    let dir = Dir::new("policy");
    let elf = dir.0.join("policy");
    compile_to_native(&ping, &lib, &elf).expect("native policy");
    let native = on_native(
        &elf,
        &["8.8.8.8".into(), "200".into()],
        &[("BINARIC_NET_ALLOW", "cidr:127.0.0.0/8")],
    );
    assert_eq!(native, vec!["false", "0", "13"]);
}

#[test]
fn native_check_accepts_typed_i64_and_refuses_window_payload() {
    let ok = commit(COPY_I64);
    check_native_lowerable(&ok, &Lib::new(&[])).unwrap();
    let bad = r#"(program [sched] ((%s (cap sched))) -> ((cap sched) i64)
  ((%s1 %ch) (typed chan_new_t (cap window) %s))
  (%z (match %ch
    (arm 0 (%tx %rx)
      ((%_a %_b) (typed tx_close_t/2 (cap window) %tx))
      ((%_c %_d) (typed rx_close_t/2 (cap window) %rx))
      (results 0))
    (arm 1 (%e) (results %e))))
  (results %s1 %z))"#;
    let err = check_native_lowerable(&commit(bad), &Lib::new(&[]))
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("chan_new_t") || err.contains("window"),
        "{err}"
    );
    let wait = r#"(program [sched] ((%s (cap sched))) -> ((cap sched) i64)
  (%v (const i64 1))
  ((%s1 %ch) (typed chan_new_t i64 %s))
  (%got (match %ch
    (arm 0 (%tx %rx)
      ((%tx1 %ok %err) (typed chan_send_wait_t i64 %tx %v))
      ((%rx1 %rok %got %rerr) (typed chan_recv_t i64 %rx))
      ((%_a %_b) (typed tx_close_t/2 i64 %tx1))
      ((%_c %_d) (typed rx_close_t/2 i64 %rx1))
      (results %got))
    (arm 1 (%e) (results %e))))
  (results %s1 %got))"#;
    check_native_lowerable(&commit(wait), &Lib::new(&[])).unwrap();
    let stdin = r#"(program [sched io] ((%s (cap stdin)) (%tx (cap (tx_t (sum (bytes) ()))))) -> ((cap stdin) (sum () ((cap (tx_t (sum (bytes) ()))) i64)))
  ((%s1 %r) (typed stdin_watch_t (sum (bytes) ()) 0 %s %tx))
  (results %s1 %r))"#;
    let err = check_native_lowerable(&commit(stdin), &Lib::new(&[]))
        .unwrap_err()
        .to_string();
    assert!(err.contains("stdin_watch_t"), "{err}");
    let after = r#"(program [sched clock] ((%s (cap sched)) (%m (cap mono))) -> ((cap sched) (cap mono) i64)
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
    let err = check_native_lowerable(&commit(after), &Lib::new(&[]))
        .unwrap_err()
        .to_string();
    assert!(err.contains("chan_send_after_t"), "{err}");
}

const DUP_CLOSE: &str = r#"(program [sched] ((%s (cap sched))) -> ((cap sched) i64)
  (%v (const i64 4))
  ((%s1 %ch) (typed chan_new_t i64 %s))
  (%got (match %ch
    (arm 0 (%tx %rx)
      ((%tx1 %dup) (typed tx_dup_t i64 %tx))
      ((%rx1 %rdup) (typed rx_dup_t i64 %rx))
      (%got (match %dup
        (arm 0 (%extra)
          ((%extra1 %ok %err) (typed chan_send_t i64 %extra %v))
          ((%_a %_b) (typed tx_close_t/2 i64 %extra1))
          ((%rx2 %rok %got %rerr) (typed chan_recv_t i64 %rx1))
          ((%_c %_d) (typed tx_close_t/2 i64 %tx1))
          ((%_e %_f) (typed rx_close_t/2 i64 %rx2))
          (%drop (match %rdup
            (arm 0 (%rextra)
              ((%_g %_h) (typed rx_close_t/2 i64 %rextra))
              (results 0))
            (arm 1 (%e) (results %e))))
          (results %got))
        (arm 1 (%e)
          ((%_i %_j) (typed tx_close_t/2 i64 %tx1))
          ((%_k %_l) (typed rx_close_t/2 i64 %rx1))
          (%drop (match %rdup
            (arm 0 (%rextra)
              ((%_m %_n) (typed rx_close_t/2 i64 %rextra))
              (results 0))
            (arm 1 (%re) (results %re))))
          (results %e))))
      (results %got))
    (arm 1 (%e) (results %e))))
  (results %s1 %got))"#;

#[test]
fn typed_dup_and_close_agree_on_every_engine() {
    let prog = commit(DUP_CLOSE);
    let lib = Lib::new(&[]);
    let got = engines(&prog, &lib, vec![HostArg::Cap(ResourceId::Sched)], &[], &[]);
    assert_eq!(got, vec!["4".to_string()], "{got:?}");
    assert_eq!(
        on_embed(&prog, &[], &[EArg::Cap(binaric_embed::ResourceId::Sched)]),
        got
    );
}

const CYCLE_WORKER: &str = r#"(program [sched] ((%rx (cap rx)) (%tx (cap tx)) (%out (cap tx))) -> ()
  (%msg (const bytes #x"62"))
  (%dead (const bytes #x"23"))
  (%pipe (const bytes #x"20"))
  (%other (const bytes #x"00"))
  (%e35 (const i64 35))
  (%e32 (const i64 32))
  ((%tx1 %ok %err) (bedrock chan_send_wait %tx %msg))
  (%isdead (prim eq %err %e35))
  (%ispipe (prim eq %err %e32))
  (%pipe_or (if %ispipe (then (results %pipe)) (else (results %other))))
  (%bad (if %isdead (then (results %dead)) (else (results %pipe_or))))
  (%note (if %ok (then (results %other)) (else (results %bad))))
  ((%out1 %sok %serr) (bedrock chan_send %out %note))
  ((%_a %_b) (bedrock tx_close/2 %tx1))
  ((%rxs %sent) (seq %rx %err))
  ((%_c %_d) (bedrock rx_close/2 %rxs))
  ((%_e %_f) (bedrock tx_close/2 %out1))
  (results))"#;

#[test]
fn two_thread_full_channel_cycle_is_edeadlk() {
    let hex = SubgraphHash(commit(CYCLE_WORKER).hash).to_hex();
    let src = format!(
        r#"(program [sched] ((%s (cap sched))) -> ((cap sched) i64 i64)
  (%fill (const bytes #x"61"))
  (%msg (const bytes #x"63"))
  ((%s1 %a) (bedrock chan_new %s))
  ((%s2 %ea %eb) (match %a
    (arm 0 (%atx %arx)
      ((%s2 %b) (bedrock chan_new %s1))
      ((%s4 %ea %eb) (match %b
        (arm 0 (%btx %brx)
          ((%atx1 %aok %aerr) (bedrock chan_send %atx %fill))
          ((%btx1 %bok %berr) (bedrock chan_send %btx %fill))
          ((%s3 %out) (bedrock chan_new %s2))
          ((%s4 %ea %eb) (match %out
            (arm 0 (%otx %orx)
              ((%s4 %sp) (spawn #{hex} [sched] ((cap rx) (cap tx) (cap tx)) %s3 %arx %btx1 %otx))
              ((%atx1s %s5) (seq %atx1 %s4))
              ((%atx2 %ok %ea) (bedrock chan_send_wait %atx1s %msg))
              ((%orxs %atx2s) (seq %orx %atx2))
              ((%orx1 %rok %got %rerr) (bedrock chan_recv %orxs))
              (%want (const bytes #x"23"))
              (%pipe (const bytes #x"20"))
              (%same (prim bytes_eq %got %want))
              (%wasp (prim bytes_eq %got %pipe))
              (%pipe_or (if %wasp (then (%p (const i64 32)) (results %p)) (else (results %rerr))))
              (%eb (if %same (then (%n (const i64 35)) (results %n)) (else (results %pipe_or))))
              (%drop (match %sp (arm 0 () (results 0)) (arm 1 (%rxb %txb %ob %e)
                ((%_1 %_2) (bedrock rx_close/2 %rxb))
                ((%_3 %_4) (bedrock tx_close/2 %txb))
                ((%_5 %_6) (bedrock tx_close/2 %ob))
                (results %e))))
              ((%_7 %_8) (bedrock tx_close/2 %atx2s))
              ((%brxs %noted) (seq %brx %rok))
              ((%_9 %_10) (bedrock rx_close/2 %brxs))
              ((%_11 %_12) (bedrock rx_close/2 %orx1))
              (results %s5 %ea %eb))
            (arm 1 (%e)
              ((%_13 %_14) (bedrock tx_close/2 %atx1))
              ((%_15 %_16) (bedrock rx_close/2 %arx))
              ((%_17 %_18) (bedrock tx_close/2 %btx1))
              ((%_19 %_20) (bedrock rx_close/2 %brx))
              (results %s3 %e %e))))
          (results %s4 %ea %eb))
        (arm 1 (%e)
          ((%_9 %_10) (bedrock tx_close/2 %atx))
          ((%_11 %_12) (bedrock rx_close/2 %arx))
          (results %s2 %e %e))))
      (results %s4 %ea %eb))
    (arm 1 (%e) (results %s1 %e %e))))
  (results %s2 %ea %eb))"#
    );
    let prog = commit(&src);
    let lib = Lib::new(&[CYCLE_WORKER]);
    let got = engines(
        &prog,
        &lib,
        vec![HostArg::Cap(ResourceId::Sched)],
        &[],
        &[("BINARIC_CHAN_MAX_MSGS", "1")],
    );
    assert_eq!(got, vec!["35".to_string(), "35".to_string()], "{got:?}");

    // Embed queues are shared and hold 16 messages, so the cycle fills that budget.
    let embed_worker = r#"(program [sched] ((%rx (cap rx)) (%tx (cap tx)) (%out (cap tx))) -> ()
  (%msg (const bytes #x"62"))
  (%dead (const bytes #x"23"))
  (%other (const bytes #x"00"))
  (%e35 (const i64 35))
  ((%tx1 %ok %err) (bedrock chan_send_wait %tx %msg))
  (%isdead (prim eq %err %e35))
  (%note (if %isdead (then (results %dead)) (else (results %other))))
  ((%out1 %sok %serr) (bedrock chan_send %out %note))
  ((%_a %_b) (bedrock tx_close/2 %tx1))
  ((%rxs %sent) (seq %rx %err))
  ((%_c %_d) (bedrock rx_close/2 %rxs))
  ((%_e %_f) (bedrock tx_close/2 %out1))
  (results))"#;
    let embed_hex = SubgraphHash(commit(embed_worker).hash).to_hex();
    let embed_src = format!(
        r#"(program [sched] ((%s (cap sched))) -> ((cap sched) i64 i64)
  (%fill (const bytes #x"61"))
  (%msg (const bytes #x"63"))
  (%z (const i64 0))
  (%one (const i64 1))
  (%sixteen (const i64 16))
  ((%s1 %a) (bedrock chan_new %s))
  ((%s2 %ea %eb) (match %a
    (arm 0 (%atx %arx)
      ((%s2 %b) (bedrock chan_new %s1))
      ((%s4 %ea %eb) (match %b
        (arm 0 (%btx %brx)
          ((%_i %atx1) (theta ((%i i64 %z) (%t (cap tx) %atx))
            (%go (prim lt %i %sixteen))
            ((%ni %nt) (if %go
              (then
                ((%t1 %ok %e) (bedrock chan_send %t %fill))
                (%ni1 (prim add %i %one))
                (results %ni1 %t1))
              (else (results %i %t))))
            (results %go %ni %nt)))
          ((%s3 %out) (bedrock chan_new %s2))
          ((%s4 %ea %eb) (match %out
            (arm 0 (%otx %orx)
              ((%s4 %sp) (spawn #{embed_hex} [sched] ((cap rx) (cap tx) (cap tx)) %s3 %arx %btx %otx))
              ((%atx1s %s5) (seq %atx1 %s4))
              ((%atx2 %ok %ea) (bedrock chan_send_wait %atx1s %msg))
              ((%orxs %atx2s) (seq %orx %atx2))
              ((%orx1 %rok %got %rerr) (bedrock chan_recv %orxs))
              (%want (const bytes #x"23"))
              (%same (prim bytes_eq %got %want))
              (%eb (if %same (then (%n (const i64 35)) (results %n)) (else (results %rerr))))
              ((%_7 %_8) (bedrock tx_close/2 %atx2s))
              ((%brxs %noted) (seq %brx %rok))
              ((%_9 %_10) (bedrock rx_close/2 %brxs))
              ((%_11 %_12) (bedrock rx_close/2 %orx1))
              (%drop (match %sp (arm 0 () (results 0)) (arm 1 (%rxb %txb %ob %e)
                ((%_1 %_2) (bedrock rx_close/2 %rxb))
                ((%_3 %_4) (bedrock tx_close/2 %txb))
                ((%_5 %_6) (bedrock tx_close/2 %ob))
                (results %e))))
              (results %s5 %ea %eb))
            (arm 1 (%e)
              ((%_13 %_14) (bedrock tx_close/2 %atx1))
              ((%_15 %_16) (bedrock rx_close/2 %arx))
              ((%_17 %_18) (bedrock tx_close/2 %btx))
              ((%_19 %_20) (bedrock rx_close/2 %brx))
              (results %s3 %e %e))))
          (results %s4 %ea %eb))
        (arm 1 (%e)
          ((%_9 %_10) (bedrock tx_close/2 %atx))
          ((%_11 %_12) (bedrock rx_close/2 %arx))
          (results %s2 %e %e))))
      (results %s4 %ea %eb))
    (arm 1 (%e) (results %s1 %e %e))))
  (results %s2 %ea %eb))"#
    );
    let embed_prog = commit(&embed_src);
    assert_eq!(
        on_embed(
            &embed_prog,
            &[embed_worker],
            &[EArg::Cap(binaric_embed::ResourceId::Sched)]
        ),
        vec!["35".to_string(), "35".to_string()]
    );
}

const CLOSE_WORKER: &str = r#"(program [sched] ((%tx (cap tx)) (%ready (cap tx)) (%out (cap tx))) -> ()
  (%hi (const bytes #x"72"))
  (%msg (const bytes #x"77"))
  (%pipe (const bytes #x"20"))
  (%other (const bytes #x"00"))
  ((%ready1 %ok %err) (bedrock chan_send %ready %hi))
  ((%_r %_e) (bedrock tx_close/2 %ready1))
  ((%tx1 %sok %serr) (bedrock chan_send_wait %tx %msg))
  (%note (if %sok (then (results %other)) (else (results %pipe))))
  ((%out1 %aok %aerr) (bedrock chan_send %out %note))
  ((%_a %_b) (bedrock tx_close/2 %tx1))
  ((%_c %_d) (bedrock tx_close/2 %out1))
  (results))"#;

#[test]
fn rx_close_wakes_a_blocked_sender_with_epipe() {
    let hex = SubgraphHash(commit(CLOSE_WORKER).hash).to_hex();
    let src = format!(
        r#"(program [sched] ((%s (cap sched))) -> ((cap sched) i64)
  (%fill (const bytes #x"61"))
  ((%s1 %ch) (bedrock chan_new %s))
  ((%s2 %err) (match %ch
    (arm 0 (%tx %rx)
      ((%s2 %ready) (bedrock chan_new %s1))
      ((%s4 %err) (match %ready
        (arm 0 (%rtx %rrx)
          ((%s3 %out) (bedrock chan_new %s2))
          ((%s4 %err) (match %out
            (arm 0 (%otx %orx)
              ((%tx1 %ok %e0) (bedrock chan_send %tx %fill))
              ((%txs %rtxs %otxs) (seq %tx1 %rtx %otx))
              ((%s4 %sp) (spawn #{hex} [sched] ((cap tx) (cap tx) (cap tx)) %s3 %txs %rtxs %otxs))
              ((%rrxs %s5) (seq %rrx %s4))
              ((%rrx1 %rok %got %rerr) (bedrock chan_recv %rrxs))
              ((%rxs %rdone) (seq %rx %rok))
              ((%_c %_d) (bedrock rx_close/2 %rxs))
              ((%orxs %closed) (seq %orx %_c))
              ((%orx1 %ook %note %oerr) (bedrock chan_recv %orxs))
              (%want (const bytes #x"20"))
              (%same (prim bytes_eq %note %want))
              (%badnote (prim add %oerr 200))
              (%noteok (if %same (then (%n (const i64 32)) (results %n)) (else (%m (const i64 300)) (results %m))))
              (%mid (if %ook (then (results %noteok)) (else (results %badnote))))
              (%badrdy (prim add %rerr 100))
              (%err (if %rok (then (results %mid)) (else (results %badrdy))))
              ((%_e %_f) (bedrock rx_close/2 %rrx1))
              ((%_g %_h) (bedrock rx_close/2 %orx1))
              (%drop (match %sp (arm 0 () (results 0)) (arm 1 (%txb %rb %ob %e)
                ((%_1 %_2) (bedrock tx_close/2 %txb))
                ((%_3 %_4) (bedrock tx_close/2 %rb))
                ((%_5 %_6) (bedrock tx_close/2 %ob))
                (results %e))))
              (results %s5 %err))
            (arm 1 (%e)
              ((%_7 %_8) (bedrock tx_close/2 %tx))
              ((%_9 %_10) (bedrock rx_close/2 %rx))
              ((%_11 %_12) (bedrock tx_close/2 %rtx))
              ((%_13 %_14) (bedrock rx_close/2 %rrx))
              (results %s3 %e))))
          (results %s4 %err))
        (arm 1 (%e)
          ((%_15 %_16) (bedrock tx_close/2 %tx))
          ((%_17 %_18) (bedrock rx_close/2 %rx))
          (results %s2 %e))))
      (results %s4 %err))
    (arm 1 (%e) (results %s1 %e))))
  (results %s2 %err))"#
    );
    let prog = commit(&src);
    let lib = Lib::new(&[CLOSE_WORKER]);
    let got = engines(
        &prog,
        &lib,
        vec![HostArg::Cap(ResourceId::Sched)],
        &[],
        &[("BINARIC_CHAN_MAX_MSGS", "1")],
    );
    assert_eq!(got, vec!["32".to_string()], "{got:?}");
}

const LINEAR_CLOSE_WORKER: &str = r#"(program [sched] ((%tx (cap (tx_t (cap tx)))) (%ready (cap tx)) (%msg (cap tx)) (%out (cap tx))) -> ()
  (%hi (const bytes #x"72"))
  (%pipe (const bytes #x"20"))
  (%other (const bytes #x"00"))
  ((%ready1 %ok %ready_err) (bedrock chan_send %ready %hi))
  ((%_r %_e) (bedrock tx_close/2 %ready1))
  ((%tx1 %sent) (typed chan_send_wait_t (cap tx) %tx %msg))
  (%note (match %sent
    (arm 0 () (results %other))
    (arm 1 (%back %e)
      ((%_a %_b) (bedrock tx_close/2 %back))
      (results %pipe))))
  ((%out1 %sok %serr) (bedrock chan_send %out %note))
  ((%_c %_d) (typed tx_close_t/2 (cap tx) %tx1))
  ((%_f %_g) (bedrock tx_close/2 %out1))
  (results))"#;

#[test]
fn linear_send_wait_returns_the_cap_when_rx_close_wakes_it() {
    let hex = SubgraphHash(commit(LINEAR_CLOSE_WORKER).hash).to_hex();
    let src = format!(
        r#"(program [sched] ((%s (cap sched))) -> ((cap sched) i64)
  ((%s1 %inner) (bedrock chan_new %s))
  ((%s6 %err) (match %inner
    (arm 0 (%itx %irx)
      ((%s2 %fill) (bedrock chan_new %s1))
      ((%s6 %err) (match %fill
        (arm 0 (%ftx %frx)
          ((%s3 %outer) (typed chan_new_t (cap tx) %s2))
          ((%s6 %err) (match %outer
            (arm 0 (%otx %orx)
              ((%s4 %ready) (bedrock chan_new %s3))
              ((%s6 %err) (match %ready
                (arm 0 (%rtx %rrx)
                  ((%s5 %out) (bedrock chan_new %s4))
                  ((%s6 %err) (match %out
                    (arm 0 (%outx %outrx)
                      ((%otx1 %sent) (typed chan_send_t (cap tx) %otx %ftx))
                      (%filled (match %sent
                        (arm 0 () (results true))
                        (arm 1 (%back %e)
                          ((%_z %_y) (bedrock tx_close/2 %back))
                          (results false))))
                      ((%s6 %sp) (spawn #{hex} [sched] ((cap (tx_t (cap tx))) (cap tx) (cap tx) (cap tx)) %s5 %otx1 %rtx %itx %outx))
                      ((%rrxs %s7) (seq %rrx %s6))
                      ((%rrx1 %rok %got %rerr) (bedrock chan_recv %rrxs))
                      ((%orxs %rdone) (seq %orx %rok))
                      ((%_c %_d) (typed rx_close_t/2 (cap tx) %orxs))
                      ((%outs %closed) (seq %outrx %_c))
                      ((%outrx1 %ook %note %oerr) (bedrock chan_recv %outs))
                      (%want (const bytes #x"20"))
                      (%same (prim bytes_eq %note %want))
                      (%err (if %same (then (%n (const i64 32)) (results %n)) (else (results %oerr))))
                      ((%_e %_f) (bedrock rx_close/2 %rrx1))
                      ((%_g %_h) (bedrock rx_close/2 %outrx1))
                      ((%_i %_j) (bedrock rx_close/2 %frx))
                      ((%_k %_l) (bedrock rx_close/2 %irx))
                      (%drop (match %sp (arm 0 () (results 0)) (arm 1 (%txb %rb %mb %ob %e)
                        ((%_1 %_2) (typed tx_close_t/2 (cap tx) %txb))
                        ((%_3 %_4) (bedrock tx_close/2 %rb))
                        ((%_5 %_6) (bedrock tx_close/2 %mb))
                        ((%_7 %_8) (bedrock tx_close/2 %ob))
                        (results %e))))
                      (results %s7 %err))
                    (arm 1 (%e)
                      ((%_9 %_10) (typed tx_close_t/2 (cap tx) %otx))
                      ((%_11 %_12) (typed rx_close_t/2 (cap tx) %orx))
                      ((%_13 %_14) (bedrock tx_close/2 %itx))
                      ((%_15 %_16) (bedrock tx_close/2 %ftx))
                      ((%_17 %_18) (bedrock rx_close/2 %frx))
                      ((%_19 %_20) (bedrock rx_close/2 %irx))
                      ((%_21 %_22) (bedrock tx_close/2 %rtx))
                      ((%_23 %_24) (bedrock rx_close/2 %rrx))
                      (results %s5 %e))))
                  (results %s6 %err))
                (arm 1 (%e)
                  ((%_25 %_26) (typed tx_close_t/2 (cap tx) %otx))
                  ((%_27 %_28) (typed rx_close_t/2 (cap tx) %orx))
                  ((%_29 %_30) (bedrock tx_close/2 %itx))
                  ((%_31 %_32) (bedrock tx_close/2 %ftx))
                  ((%_33 %_34) (bedrock rx_close/2 %frx))
                  ((%_35 %_36) (bedrock rx_close/2 %irx))
                  (results %s4 %e))))
              (results %s6 %err))
            (arm 1 (%e)
              ((%_37 %_38) (bedrock tx_close/2 %itx))
              ((%_39 %_40) (bedrock tx_close/2 %ftx))
              ((%_41 %_42) (bedrock rx_close/2 %frx))
              ((%_43 %_44) (bedrock rx_close/2 %irx))
              (results %s3 %e))))
          (results %s6 %err))
        (arm 1 (%e)
          ((%_45 %_46) (bedrock tx_close/2 %itx))
          ((%_47 %_48) (bedrock rx_close/2 %irx))
          (results %s2 %e))))
      (results %s6 %err))
    (arm 1 (%e) (results %s1 %e))))
  (results %s6 %err))"#
    );
    let prog = commit(&src);
    let lib = Lib::new(&[LINEAR_CLOSE_WORKER]);
    let got = engines(
        &prog,
        &lib,
        vec![HostArg::Cap(ResourceId::Sched)],
        &[],
        &[("BINARIC_CHAN_MAX_MSGS", "1")],
    );
    assert_eq!(got, vec!["32".to_string()], "{got:?}");
}

const COPY_BYTES_WORKER: &str = r#"(program [sched] ((%tx (cap (tx_t bytes))) (%v bytes)) -> ()
  ((%tx1 %ok %err) (typed chan_send_t bytes %tx %v))
  ((%_a %_b) (typed tx_close_t/2 bytes %tx1))
  (results))"#;

#[test]
fn native_copy_payloads_survive_spawn_and_theta() {
    let hex = SubgraphHash(commit(COPY_BYTES_WORKER).hash).to_hex();
    let src = format!(
        r#"(program [sched] ((%s (cap sched))) -> ((cap sched) bool)
  (%v (const bytes #x"6162"))
  ((%s1 %ch) (typed chan_new_t bytes %s))
  ((%s2 %same) (match %ch
    (arm 0 (%tx %rx)
      ((%s2 %sp) (spawn #{hex} [sched] ((cap (tx_t bytes)) bytes) %s1 %tx %v))
      ((%rxs %s2s) (seq %rx %s2))
      ((%rx1 %ok %got %err) (typed chan_recv_t bytes %rxs))
      (%same (prim bytes_eq %got %v))
      ((%_c %_d) (typed rx_close_t/2 bytes %rx1))
      (%drop (match %sp (arm 0 () (results 0)) (arm 1 (%txb %vb %e)
        ((%_x %_y) (typed tx_close_t/2 bytes %txb))
        (results %e))))
      (results %s2s %same))
    (arm 1 (%e) (results %s1 false))))
  (results %s2 %same))"#
    );
    let prog = commit(&src);
    let lib = Lib::new(&[COPY_BYTES_WORKER]);
    let got = engines(&prog, &lib, vec![HostArg::Cap(ResourceId::Sched)], &[], &[]);
    assert_eq!(got, vec!["true".to_string()], "{got:?}");

    let theta = r#"(program [sched] ((%s (cap sched))) -> ((cap sched) i64)
  (%z (const i64 0))
  (%one (const i64 1))
  (%two (const i64 2))
  (%yes (const bool true))
  ((%s1 %bch) (typed chan_new_t bool %s))
  ((%s2 %bad) (match %bch
    (arm 0 (%btx %brx)
      ((%s2 %sch) (typed chan_new_t (sum (i64) (bool)) %s1))
      ((%s4 %bad) (match %sch
        (arm 0 (%stx %srx)
          ((%i_f %btx_f %brx_f %stx_f %srx_f %bad_f %s_f) (theta ((%i i64 %z) (%bt (cap (tx_t bool)) %btx) (%br (cap (rx_t bool)) %brx) (%st (cap (tx_t (sum (i64) (bool)))) %stx) (%sr (cap (rx_t (sum (i64) (bool)))) %srx) (%bad i64 %z) (%sc (cap sched) %s2))
            (%go (prim lt %i %two))
            ((%ni %nbt %nbr %nst %nsr %nbad) (if %go
              (then
                ((%bt1 %bok %berr) (typed chan_send_t bool %bt %yes))
                ((%brs %boks) (seq %br %bok))
                ((%br1 %brok %bgot %brerr) (typed chan_recv_t bool %brs))
                (%sumv (inject (sum (i64) (bool)) 1 %bgot))
                ((%st1 %sok %serr) (typed chan_send_t (sum (i64) (bool)) %st %sumv))
                ((%srs %soks) (seq %sr %sok))
                ((%sr1 %srok %sgot %srerr) (typed chan_recv_t (sum (i64) (bool)) %srs))
                (%tagok (match %sgot
                  (arm 0 (%n) (results false))
                  (arm 1 (%b) (results %b))))
                (%both (if %bgot (then (results %tagok)) (else (results false))))
                (%nbad1 (if %both (then (results %bad)) (else (results %one))))
                (%ni1 (prim add %i %one))
                (results %ni1 %bt1 %br1 %st1 %sr1 %nbad1))
              (else (results %i %bt %br %st %sr %bad))))
            (results %go %ni %nbt %nbr %nst %nsr %nbad %sc)))
          ((%_a %_b) (typed tx_close_t/2 bool %btx_f))
          ((%_c %_d) (typed rx_close_t/2 bool %brx_f))
          ((%_e %_f) (typed tx_close_t/2 (sum (i64) (bool)) %stx_f))
          ((%_g %_h) (typed rx_close_t/2 (sum (i64) (bool)) %srx_f))
          (results %s_f %bad_f))
        (arm 1 (%e)
          ((%_i %_j) (typed tx_close_t/2 bool %btx))
          ((%_k %_l) (typed rx_close_t/2 bool %brx))
          (results %s2 %e))))
      (results %s4 %bad))
    (arm 1 (%e) (results %s1 %e))))
  (results %s2 %bad))"#;
    let prog = commit(theta);
    let got = engines(
        &prog,
        &Lib::new(&[]),
        vec![HostArg::Cap(ResourceId::Sched)],
        &[],
        &[],
    );
    assert_eq!(got, vec!["0".to_string()], "{got:?}");
}

const LINEAR_WORKER: &str = r#"(program [sched] ((%tx (cap (tx_t (cap tx)))) (%msg (cap tx))) -> ()
  ((%tx1 %sent) (typed chan_send_t (cap tx) %tx %msg))
  (%drop (match %sent
    (arm 0 () (results 0))
    (arm 1 (%back %e)
      ((%_a %_b) (bedrock tx_close/2 %back))
      (results %e))))
  ((%_c %_d) (typed tx_close_t/2 (cap tx) %tx1))
  (results))"#;

#[test]
fn linear_cap_crosses_threads_and_is_usable() {
    let hex = SubgraphHash(commit(LINEAR_WORKER).hash).to_hex();
    let src = format!(
        r#"(program [sched] ((%s (cap sched))) -> ((cap sched) bool)
  (%msg (const bytes #x"7a"))
  ((%s1 %inner) (bedrock chan_new %s))
  ((%s2 %same) (match %inner
    (arm 0 (%itx %irx)
      ((%s2 %outer) (typed chan_new_t (cap tx) %s1))
      ((%s4 %same) (match %outer
        (arm 0 (%otx %orx)
          ((%s3 %sp) (spawn #{hex} [sched] ((cap (tx_t (cap tx))) (cap tx)) %s2 %otx %itx))
          ((%orxs %s4) (seq %orx %s3))
          ((%orx1 %got) (typed chan_recv_t (cap tx) %orxs))
          (%same (match %got
            (arm 0 (%carried)
              ((%carried1 %ok %err) (bedrock chan_send %carried %msg))
              ((%irxs %sent) (seq %irx %ok))
              ((%irx1 %rok %gotb %rerr) (bedrock chan_recv %irxs))
              (%eq (prim bytes_eq %gotb %msg))
              ((%_a %_b) (bedrock tx_close/2 %carried1))
              ((%_c %_d) (bedrock rx_close/2 %irx1))
              (results %eq))
            (arm 1 (%e)
              ((%_e %_f) (bedrock rx_close/2 %irx))
              (results false))))
          ((%_g %_h) (typed rx_close_t/2 (cap tx) %orx1))
          (%drop (match %sp (arm 0 () (results 0)) (arm 1 (%txb %mb %e)
            ((%_x %_y) (typed tx_close_t/2 (cap tx) %txb))
            ((%_p %_q) (bedrock tx_close/2 %mb))
            (results %e))))
          (results %s4 %same))
        (arm 1 (%e)
          ((%_i %_j) (bedrock tx_close/2 %itx))
          ((%_k %_l) (bedrock rx_close/2 %irx))
          (results %s2 false))))
      (results %s4 %same))
    (arm 1 (%e) (results %s1 false))))
  (results %s2 %same))"#
    );
    let prog = commit(&src);
    let lib = Lib::new(&[LINEAR_WORKER]);
    let got = engines(&prog, &lib, vec![HostArg::Cap(ResourceId::Sched)], &[], &[]);
    assert_eq!(got, vec!["true".to_string()], "{got:?}");
}
