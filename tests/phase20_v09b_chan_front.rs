//! v0.9b channels and tasks, front end and wire: `Cap<Sched>`/`Cap<Tx>`/`Cap<Rx>`, the six
//! channel contracts, `NodeKind::Spawn`, the `[sched]` effect, store/bundle closure over spawn
//! targets, BIRC ops 53-58 and opcode 34, the `no_std` VM's validation, and LLVM lowering.
//! Real channels and task execution are covered elsewhere (`phase20c`); here every default
//! host answers `ENOSYS`.

use binaric::bundle::{derive_root_imports, Bundle};
use binaric::bytecode::{compile_to_bytecode, vm_exec, BytecodeImage, Instr};
use binaric::check::check_commit;
use binaric::cloud::{audit_cloud_function, check_policy};
use binaric::embed_demo::embed_outputs_to_host;
use binaric::hash::{
    canonicalize_and_hash, decode_and_verify_canonical, CommittedProgram, HASH_FORMAT_VERSION,
};
use binaric::interp::{
    exec_with_resolver, EmptyResolver, HostArg, HostEnv, HostResult, RecordingHost,
};
use binaric::ir::{BedrockId, CapLaw, EffectMask, NodeKind, ResourceId, SubgraphHash, Type};
use binaric::llvm::emit_llvm_module;
use binaric::sexpr::{parse_program, parse_program_with_resolver, print_program};
use binaric::store::Store;
use binaric_embed::{
    vm_exec as embed_vm_exec, EmbedHost, HostArg as EmbedHostArg, ResourceId as EmbedResourceId,
    SliceResolver, VmScratch, XipImage, EFFECT_SCHED,
};
use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

/// Every channel contract: make a channel, send, dup the sender, receive, close all ends.
/// The `seq` orders the receive after the send (the two ends share no data edge).
const CHAN_SRC: &str = r#"(program [sched] ((%s (cap sched))) -> ((cap sched) (sum () ((cap tx) i64)) (sum () ((cap rx) i64)) (sum () ((cap tx) i64)) bool bytes i64)
  ((%s1 %ch) (bedrock chan_new %s))
  ((%ctx %crx %cdup %got %data %err)
    (match %ch
      (arm 0 (%tx %rx)
        (%msg (const bytes #x"6869"))
        ((%tx1 %_sok %_serr) (bedrock chan_send %tx %msg))
        ((%tx1s %rxs) (seq %tx1 %rx))
        ((%tx2 %dup) (bedrock tx_dup %tx1s))
        ((%rx1 %rok %rdata %rerr) (bedrock chan_recv %rxs))
        (%c1 (bedrock tx_close %tx2))
        (%c2 (bedrock rx_close %rx1))
        (%c3
          (match %dup
            (arm 0 (%t3)
              (%cc (bedrock tx_close %t3))
              (results %cc))
            (arm 1 (%_de)
              (%nok (inject (sum () ((cap tx) i64)) 0))
              (results %nok))))
        (results %c1 %c2 %c3 %rok %rdata %rerr))
      (arm 1 (%e)
        (%o1 (inject (sum () ((cap tx) i64)) 0))
        (%o2 (inject (sum () ((cap rx) i64)) 0))
        (%o3 (inject (sum () ((cap tx) i64)) 0))
        (%f (const bool false))
        (%nb (const bytes #x""))
        (results %o1 %o2 %o3 %f %nb %e))))
  (results %s1 %ctx %crx %cdup %got %data %err))"#;

/// A task body: copy arguments only, returns `()`.
const TASK_SRC: &str = r#"(program [] ((%x i64) (%m bytes)) -> ()
  (results))"#;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("binaric_p20_{label}_{}_{id}", std::process::id()));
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
    let prog = parse_program(src).unwrap_or_else(|e| panic!("parse failed: {e}"));
    canonicalize_and_hash(&prog).unwrap_or_else(|e| panic!("check failed: {e}"))
}

fn spawn_src(task: SubgraphHash) -> String {
    format!(
        r#"(program [sched] ((%s (cap sched)) (%n i64) (%m bytes)) -> ((cap sched) (sum () (i64 bytes i64)))
  ((%s1 %r) (spawn #{} [] (i64 bytes) %s %n %m))
  (results %s1 %r))"#,
        task.to_hex()
    )
}

/// An embed host with only the required methods: every channel op is the default (`ENOSYS`).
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

/// A std host with only the required method: every channel op is the trait default
/// (`ENOSYS`). (`RecordingHost` implements channels.)
struct DefaultStdHost;
impl HostEnv for DefaultStdHost {
    fn stdout_write(&mut self, _msg: &str) {}
}

/// A single-threaded in-memory channel host, enough to drive the success arms.
#[derive(Default)]
struct MockChanHost {
    queues: BTreeMap<u64, VecDeque<Vec<u8>>>,
    /// end token -> channel id
    ends: BTreeMap<u64, u64>,
    closed: Vec<u64>,
}

impl HostEnv for MockChanHost {
    fn stdout_write(&mut self, _msg: &str) {}
    fn chan_new(&mut self, _sched_tok: u64, tx_tok: u64, rx_tok: u64) -> Result<(), i64> {
        self.queues.insert(tx_tok, VecDeque::new());
        self.ends.insert(tx_tok, tx_tok);
        self.ends.insert(rx_tok, tx_tok);
        Ok(())
    }
    fn tx_dup(&mut self, tx_tok: u64, new_tok: u64) -> Result<(), i64> {
        let ch = *self.ends.get(&tx_tok).ok_or(9)?;
        self.ends.insert(new_tok, ch);
        Ok(())
    }
    fn chan_send(&mut self, tx_tok: u64, msg: &[u8]) -> Result<(), i64> {
        let ch = *self.ends.get(&tx_tok).ok_or(9)?;
        self.queues.get_mut(&ch).ok_or(32)?.push_back(msg.to_vec());
        Ok(())
    }
    fn chan_recv(&mut self, rx_tok: u64) -> Result<Vec<u8>, i64> {
        let ch = *self.ends.get(&rx_tok).ok_or(9)?;
        self.queues.get_mut(&ch).ok_or(32)?.pop_front().ok_or(35)
    }
    fn tx_close(&mut self, tx_tok: u64) -> Result<(), i64> {
        self.ends.remove(&tx_tok).ok_or(9)?;
        self.closed.push(tx_tok);
        Ok(())
    }
    fn rx_close(&mut self, rx_tok: u64) -> Result<(), i64> {
        self.ends.remove(&rx_tok).ok_or(9)?;
        self.closed.push(rx_tok);
        Ok(())
    }
}

fn sched_args() -> Vec<HostArg> {
    vec![HostArg::Cap(ResourceId::Sched)]
}

#[test]
fn v09b_ir_codes_names_laws_and_effects() {
    assert_eq!(ResourceId::from_name("sched"), Some(ResourceId::Sched));
    assert_eq!(ResourceId::from_name("tx"), Some(ResourceId::Tx));
    assert_eq!(ResourceId::from_name("rx"), Some(ResourceId::Rx));
    for (r, code) in [
        (ResourceId::Sched, 21),
        (ResourceId::Tx, 22),
        (ResourceId::Rx, 23),
    ] {
        assert_eq!(r.wire_repr(), binaric::ir::CapWire::Simple(code));
        assert_eq!(ResourceId::from_simple_wire(code), Some(r));
    }
    assert_eq!(EffectMask::SCHED.bits(), 1 << 10);
    assert!(EffectMask::ALL_KNOWN_BITS & EffectMask::SCHED.bits() != 0);

    let six = [
        (BedrockId::ChanNew, "chan_new", "binaric.chan.new/1"),
        (BedrockId::TxDup, "tx_dup", "binaric.chan.tx_dup/1"),
        (BedrockId::ChanSend, "chan_send", "binaric.chan.send/1"),
        (BedrockId::ChanRecv, "chan_recv", "binaric.chan.recv/1"),
        (BedrockId::TxClose, "tx_close", "binaric.chan.tx_close/1"),
        (BedrockId::RxClose, "rx_close", "binaric.chan.rx_close/1"),
    ];
    for (id, name, cid) in six {
        assert_eq!(id.name(), name);
        assert_eq!(id.contract_id(), cid);
        assert_eq!(BedrockId::from_contract_id(cid), Some(id));
        assert_eq!(id.effect(), EffectMask::SCHED);
        id.verify_cap_law();
    }
    assert_eq!(
        BedrockId::ChanNew.cap_law(),
        CapLaw::MintDerived2 {
            parent: ResourceId::Sched,
            children: [ResourceId::Tx, ResourceId::Rx],
        }
    );
    assert_eq!(
        BedrockId::TxDup.cap_law(),
        CapLaw::MintDerived {
            parent: ResourceId::Tx,
            child: Type::Cap(ResourceId::Tx),
        }
    );
    assert_eq!(
        BedrockId::ChanNew.output_types()[1],
        Type::Sum(vec![
            vec![Type::Cap(ResourceId::Tx), Type::Cap(ResourceId::Rx)],
            vec![Type::I64],
        ])
    );
}

#[test]
fn v09b_chan_parse_check_hash_roundtrip_and_sched_effect() {
    let committed = commit(CHAN_SRC);
    assert_eq!(committed.derived_effects, EffectMask::SCHED);
    let printed = print_program(&committed.program);
    for op in [
        "chan_new",
        "tx_dup",
        "chan_send",
        "chan_recv",
        "tx_close",
        "rx_close",
    ] {
        assert!(printed.contains(op), "printed program lacks {op}");
    }
    assert!(printed.starts_with("(program [sched]"));
    assert!(printed.contains("(cap sched)") && printed.contains("(cap rx)"));
    let reparsed = commit(&printed);
    assert_eq!(reparsed.hash_hex(), committed.hash_hex());
    let decoded = decode_and_verify_canonical(HASH_FORMAT_VERSION, &committed.canonical_bytes)
        .expect("canonical bytes decode");
    assert_eq!(decoded.hash, committed.hash);

    // `[sched]` is required.
    let undeclared = CHAN_SRC.replacen("[sched]", "[net]", 1);
    assert!(check_commit(&parse_program(&undeclared).unwrap()).is_err());
    // Unknown effects are still rejected; `sched` is known.
    assert!(parse_program(&CHAN_SRC.replacen("[sched]", "[schedx]", 1)).is_err());
}

#[test]
fn v09b_chan_linearity_laws() {
    // Dropping an Rx is a linearity error.
    let drop_rx = CHAN_SRC.replacen(
        "(%c2 (bedrock rx_close %rx1))",
        "(%c2 (inject (sum () ((cap rx) i64)) 0))",
        1,
    );
    assert_ne!(drop_rx, CHAN_SRC);
    assert!(canonicalize_and_hash(&parse_program(&drop_rx).unwrap()).is_err());

    // Using a Tx twice.
    let tx_twice = CHAN_SRC.replacen(
        "((%tx2 %dup) (bedrock tx_dup %tx1s))",
        "((%tx2 %dup) (bedrock tx_dup %tx))",
        1,
    );
    assert_ne!(tx_twice, CHAN_SRC);
    assert!(canonicalize_and_hash(&parse_program(&tx_twice).unwrap()).is_err());

    // chan_new's success arm binds exactly (Tx, Rx).
    let one_field = CHAN_SRC.replacen("(arm 0 (%tx %rx)", "(arm 0 (%tx)", 1);
    assert_ne!(one_field, CHAN_SRC);
    assert!(parse_program(&one_field)
        .ok()
        .and_then(|p| canonicalize_and_hash(&p).ok())
        .is_none());
    let swapped = CHAN_SRC.replacen("(arm 0 (%tx %rx)", "(arm 0 (%rx %tx)", 1);
    assert!(parse_program(&swapped)
        .ok()
        .and_then(|p| canonicalize_and_hash(&p).ok())
        .is_none());

    // A Rx where a Tx is expected.
    let wrong_end = CHAN_SRC.replacen(
        "((%tx1 %_sok %_serr) (bedrock chan_send %tx %msg))",
        "((%tx1 %_sok %_serr) (bedrock chan_send %rx %msg))",
        1,
    );
    assert!(parse_program(&wrong_end).is_err());
}

#[test]
fn v09b_spawn_front_end_roundtrip_and_effects() {
    let task = commit(TASK_SRC);
    let th = SubgraphHash(task.hash);
    let src = spawn_src(th);
    let committed = commit(&src);
    assert_eq!(committed.derived_effects, EffectMask::SCHED);

    let spawn = committed
        .program
        .nodes
        .values()
        .find(|n| matches!(n.kind, NodeKind::Spawn { .. }))
        .expect("spawn node");
    assert_eq!(
        spawn.input_types(),
        vec![Type::Cap(ResourceId::Sched), Type::I64, Type::Bytes]
    );
    assert_eq!(
        spawn.output_types(),
        vec![
            Type::Cap(ResourceId::Sched),
            Type::Sum(vec![vec![], vec![Type::I64, Type::Bytes, Type::I64]]),
        ]
    );
    assert_eq!(
        committed
            .program
            .call_targets()
            .into_iter()
            .collect::<Vec<_>>(),
        vec![th]
    );

    let printed = print_program(&committed.program);
    assert!(
        printed.contains(&format!("(spawn #{} [] (i64 bytes)", th.to_hex())),
        "{printed}"
    );
    let reparsed = commit(&printed);
    assert_eq!(reparsed.hash_hex(), committed.hash_hex());
    let decoded = decode_and_verify_canonical(HASH_FORMAT_VERSION, &committed.canonical_bytes)
        .expect("spawn decodes");
    assert_eq!(decoded.hash, committed.hash);

    // SCHED is required even when the task itself is pure.
    let no_sched = src.replacen("[sched]", "[]", 1);
    assert!(check_commit(&parse_program(&no_sched).unwrap()).is_err());
    // The task's effects flow into the spawner's.
    let io_target = src.replacen("[] (i64 bytes)", "[io] (i64 bytes)", 1);
    assert!(check_commit(&parse_program(&io_target).unwrap()).is_err());
    let io_both = io_target.replacen("[sched]", "[io sched]", 1);
    assert!(check_commit(&parse_program(&io_both).unwrap()).is_ok());

    // First value must be the sched cap; arity is checked.
    let bad_first = src.replacen("%s %n %m))", "%n %s %m))", 1);
    assert!(parse_program(&bad_first).is_err());
    let short = src.replacen("%s %n %m))", "%s %n))", 1);
    assert!(parse_program(&short).is_err());

    // The sum must be consumed (linear while any arg is a cap).
    let cap_task = format!(
        r#"(program [sched] ((%s (cap sched)) (%t (cap tx))) -> ((cap sched) (sum () ((cap tx) i64)))
  ((%s1 %r) (spawn #{} [sched] ((cap tx)) %s %t))
  (results %s1 %r))"#,
        th.to_hex()
    );
    assert!(canonicalize_and_hash(&parse_program(&cap_task).unwrap()).is_ok());
    let dropped = cap_task.replacen("(results %s1 %r))", "(results %s1 %s1))", 1);
    assert!(parse_program(&dropped)
        .ok()
        .and_then(|p| canonicalize_and_hash(&p).ok())
        .is_none());
}

#[test]
fn v09b_spawn_store_bundle_and_audit_closure() {
    let tmp = TempDir::new("closure");
    let store = Store::open(&tmp.path).unwrap();
    let task = commit(TASK_SRC);
    let th = store.put(&task).unwrap();
    store.bind_name("task", th).unwrap();

    // Short form resolves `@task` through the store.
    let short = r#"(program [sched] ((%s (cap sched)) (%n i64) (%m bytes)) -> ((cap sched) (sum () (i64 bytes i64)))
  ((%s1 %r) (spawn @task %s %n %m))
  (results %s1 %r))"#;
    let prog = parse_program_with_resolver(short, Some(&store)).expect("short spawn parses");
    let root = canonicalize_and_hash(&prog).unwrap();
    // Same graph as the canonical printed form.
    assert_eq!(root.hash, commit(&spawn_src(th)).hash);
    let rh = store.put(&root).unwrap();
    store.bind_name("root", rh).unwrap();
    assert!(store.deps_of(rh).unwrap().contains(&th));

    // Bundle closure includes the task.
    let (_bytes, bundle) =
        Bundle::export_from_store(&store, &["root".to_string()], false, None).unwrap();
    assert_eq!(bundle.index.len(), 2);
    assert!(bundle.objects.contains_key(&th));

    // Imports and audit see the spawn edge and SCHED.
    let imports = derive_root_imports(&root, &store).unwrap();
    assert_eq!(imports.effects, EffectMask::SCHED);
    assert_eq!(imports.entry_caps, vec!["sched"]);
    let cbom = audit_cloud_function(&root, Some("root"), &store, None).unwrap();
    assert_eq!(cbom.subgraphs.len(), 2);
    assert!(cbom.subgraphs[0].direct_deps.contains(&th));
    assert!(check_policy(&cbom, None, EffectMask::SCHED).is_err());
    assert!(check_policy(&cbom, None, EffectMask::NET).is_ok());

    // A target may return anything: a task's results go to the host.
    let returns = commit(r#"(program [] ((%x i64)) -> (i64) (results %x))"#);
    let ret_h = store.put(&returns).unwrap();
    store.bind_name("returns", ret_h).unwrap();
    let short = r#"(program [sched] ((%s (cap sched)) (%n i64)) -> ((cap sched) (sum () (i64 i64)))
  ((%s1 %r) (spawn @returns %s %n))
  (results %s1 %r))"#;
    let parsed = parse_program_with_resolver(short, Some(&store)).expect("returning target");
    let explicit = format!(
        r#"(program [sched] ((%s (cap sched)) (%n i64)) -> ((cap sched) (sum () (i64 i64)))
  ((%s1 %r) (spawn #{} [] (i64) %s %n))
  (results %s1 %r))"#,
        ret_h.to_hex()
    );
    let explicit = commit(&explicit);
    assert_eq!(canonicalize_and_hash(&parsed).unwrap().hash, explicit.hash);
    store.put(&explicit).expect("a returning target links");
    // Argument types must match the target's.
    let wrong_args = format!(
        r#"(program [sched] ((%s (cap sched)) (%b bool)) -> ((cap sched) (sum () (bool i64)))
  ((%s1 %r) (spawn #{} [] (bool) %s %b))
  (results %s1 %r))"#,
        th.to_hex()
    );
    assert!(store.put(&commit(&wrong_args)).is_err());
}

#[test]
fn v09b_chan_birc_wire_and_xip_validation() {
    let committed = commit(CHAN_SRC);
    let img = compile_to_bytecode(&committed);
    assert_eq!(BytecodeImage::from_bytes(&img.to_bytes()).unwrap(), img);
    let mut ops: Vec<u8> = img
        .code
        .iter()
        .filter_map(|i| match i {
            Instr::BedrockExt { op, .. } => Some(*op as u8),
            _ => None,
        })
        .collect();
    ops.sort_unstable();
    ops.dedup();
    assert_eq!(ops, vec![53, 54, 55, 56, 57, 58]);

    let exec = img.to_exec_bytes();
    XipImage::validate(&exec, EFFECT_SCHED).expect("sched accepted");
    assert!(XipImage::validate(&exec, 0).is_err());
}

#[test]
fn v09b_spawn_birc_encoding_roundtrip_and_embed_accepts() {
    let task = commit(TASK_SRC);
    let committed = commit(&spawn_src(SubgraphHash(task.hash)));
    let img = compile_to_bytecode(&committed);
    let bytes = img.to_bytes();
    assert_eq!(BytecodeImage::from_bytes(&bytes).unwrap(), img);

    let (target_idx, sum_idx, args) = img
        .code
        .iter()
        .find_map(|i| match i {
            Instr::Spawn {
                target_idx,
                sum_idx,
                args,
                ..
            } => Some((*target_idx, *sum_idx, args.clone())),
            _ => None,
        })
        .expect("spawn instr");
    assert_eq!(args.len(), 3);
    let meta = &img.call_targets[target_idx as usize];
    assert_eq!(meta.target, SubgraphHash(task.hash));
    assert!(meta.result_types.is_empty());
    assert_eq!(meta.arg_types, vec![Type::I64, Type::Bytes]);
    assert_eq!(
        img.sum_defs[sum_idx as usize],
        vec![vec![], vec![Type::I64, Type::Bytes, Type::I64]]
    );

    // A tampered image whose spawn sum has the wrong shape is rejected at decode.
    let mut bad = img.clone();
    bad.sum_defs[sum_idx as usize] = vec![vec![], vec![Type::I64]];
    bad.result_types[1] = Type::Sum(vec![vec![], vec![Type::I64]]);
    let err = BytecodeImage::from_bytes(&bad.to_bytes()).unwrap_err();
    assert!(format!("{err}").contains("spawn"), "{err}");

    // The no_std VM validates opcode 34 (it runs spawn inline).
    let exec = img.to_exec_bytes();
    XipImage::validate(&exec, EFFECT_SCHED).expect("embed accepts spawn");
}

#[test]
fn v09b_default_hosts_answer_enosys_on_three_engines() {
    let committed = commit(CHAN_SRC);
    let img = compile_to_bytecode(&committed);

    let mut h_i = DefaultStdHost;
    let r_i = exec_with_resolver(&committed, sched_args(), &mut h_i, &EmptyResolver, 10_000)
        .expect("interp runs");
    let mut h_b = DefaultStdHost;
    let r_b = vm_exec(&img, sched_args(), &mut h_b, &EmptyResolver, 10_000).expect("birc runs");
    assert_eq!(r_i, r_b);
    assert_eq!(r_i[0], HostResult::Cap(ResourceId::Sched));
    assert_eq!(r_i[4], HostResult::Bool(false));
    assert_eq!(r_i[6], HostResult::I64(38));

    let xip_bytes = img.to_exec_bytes();
    let xip = XipImage::validate(&xip_bytes, EFFECT_SCHED).unwrap();
    let mut scr: VmScratch<128, 2048> = VmScratch::new();
    let eo = embed_vm_exec(
        &xip,
        &[EmbedHostArg::Cap(EmbedResourceId::Sched)],
        &mut DefaultEmbedHost,
        &SliceResolver(&[]),
        &mut scr,
        50_000,
    )
    .unwrap();
    let r_e = embed_outputs_to_host(&xip, &eo).unwrap();
    // Since v0.14 phase 2a the embed VM runs `Bytes` channels itself (the host trait no longer
    // carries them), so the program's send/recv succeeds there: the received message, "hi",
    // and a zero errno. The std default host still answers ENOSYS (r_i above); everything the
    // channel ops do not touch agrees.
    assert_eq!(r_e[..4], r_i[..4]);
    assert_eq!(r_e[4], HostResult::Bool(true));
    assert_eq!(r_e[5], HostResult::Bytes(b"hi".to_vec()));
    assert_eq!(r_e[6], HostResult::I64(0));
}

#[test]
fn v09b_chan_success_path_mints_two_children_and_closes() {
    let committed = commit(CHAN_SRC);
    let img = compile_to_bytecode(&committed);

    let mut h_i = MockChanHost::default();
    let r_i =
        exec_with_resolver(&committed, sched_args(), &mut h_i, &EmptyResolver, 10_000).unwrap();
    let mut h_b = MockChanHost::default();
    let r_b = vm_exec(&img, sched_args(), &mut h_b, &EmptyResolver, 10_000).unwrap();
    assert_eq!(r_i, r_b);
    assert_eq!(r_i[4], HostResult::Bool(true));
    assert_eq!(r_i[5], HostResult::Bytes(b"hi".to_vec()));
    assert_eq!(r_i[6], HostResult::I64(0));
    for r in &r_i[1..4] {
        let HostResult::Sum { tag, .. } = r else {
            panic!("close result must be a sum, got {r:?}");
        };
        assert_eq!(*tag, 0, "close ok");
    }
    // tx, rx and the dup were all closed through tx_close/rx_close.
    assert_eq!(h_i.closed.len(), 3);
    assert!(h_i.ends.is_empty());
}

#[test]
fn v09b_spawn_unresolvable_target_is_a_task_failure() {
    // With no resolver the task fails (inline: `RecordingHost` does not fork); the spawn
    // itself succeeds and the program's results are unaffected.
    let task = commit(TASK_SRC);
    let committed = commit(&spawn_src(SubgraphHash(task.hash)));
    let args = vec![
        HostArg::Cap(ResourceId::Sched),
        HostArg::I64(1),
        HostArg::Bytes(b"x".to_vec()),
    ];
    let mut h = RecordingHost::default();
    let r = exec_with_resolver(&committed, args.clone(), &mut h, &EmptyResolver, 1000).unwrap();
    assert!(matches!(&r[1], HostResult::Sum { tag: 0, .. }), "{r:?}");
    assert_eq!(h.task_failures.len(), 1);
    assert_eq!(h.task_failures[0].0, 0);
    let img = compile_to_bytecode(&committed);
    let mut h = RecordingHost::default();
    let r2 = vm_exec(&img, args, &mut h, &EmptyResolver, 1000).unwrap();
    assert_eq!(r, r2);
    assert_eq!(h.task_failures.len(), 1);
}

#[test]
fn v09b_llvm_lowers_channels_and_spawn() {
    use binaric::interp::{InterpError, SubgraphResolver};
    struct SingleResolver(SubgraphHash, CommittedProgram);
    impl SubgraphResolver for SingleResolver {
        fn resolve(&self, hash: SubgraphHash) -> Result<CommittedProgram, InterpError> {
            if hash == self.0 {
                Ok(self.1.clone())
            } else {
                Err(InterpError::RuntimeError(format!(
                    "unresolved subgraph call #{}",
                    hash.to_hex()
                )))
            }
        }
    }

    let committed = commit(CHAN_SRC);
    let mod_chan = emit_llvm_module(&committed, &EmptyResolver).expect("channels lower to LLVM IR");
    assert!(mod_chan.ir_text.contains("@binaric_chan_new"));

    let task = commit(TASK_SRC);
    let task_hash = SubgraphHash(task.hash);
    let committed = commit(&spawn_src(task_hash));
    let mod_spawn = emit_llvm_module(&committed, &SingleResolver(task_hash, task))
        .expect("spawn lowers to LLVM IR");
    assert!(mod_spawn
        .ir_text
        .contains(&format!("@binaric_spawn_trampoline_{}", task_hash.to_hex())));
}
