//! v0.11 caps over channels and timers, front end and wire: the `Tx:F`/`Rx:F` cap families
//! (11/12), `chan_send_after` (BIRC op 66) and the 36 carrying contracts (ops 67-102), the new
//! `Hand` law and the widened `MintDerived`, linearity of a hand-off, the unchanged hashes and
//! images of earlier programs, the `no_std` VM's validation (`ENOSYS`) and LLVM's refusal.
//! Every host here is a trait default; `RecordingHost` runs are in `phase22c`.

use binaric::bytecode::{compile_to_bytecode, vm_exec, BedrockExtOp, BytecodeImage, Instr};
use binaric::check::check_commit;
use binaric::embed_demo::embed_outputs_to_host;
use binaric::hash::{
    canonicalize_and_hash, decode_and_verify_canonical, CommittedProgram, HASH_FORMAT_VERSION,
};
use binaric::interp::{exec_with_resolver, EmptyResolver, HostArg, HostEnv, HostResult};
use binaric::ir::{BedrockId, CapLaw, CapWire, Carry, ChanCarryOp, EffectMask, ResourceId, Type};
use binaric::llvm::{emit_llvm_module, LlvmError};
use binaric::sexpr::{parse_program, print_program};
use binaric_embed::{
    vm_exec as embed_vm_exec, EmbedHost, HostArg as EmbedHostArg, ResourceId as EmbedResourceId,
    SliceResolver, VmScratch, XipImage, EFFECT_CLOCK, EFFECT_SCHED,
};

/// Every carrying contract of one kind plus a timer: arm a timer on `%t`, make a `conn`
/// channel, send `%c` through it, dup the sender, receive, close every end. Replacing `conn`
/// gives the same program for every other kind.
const CARRY_SRC: &str = r#"(program [sched clock] ((%s (cap sched)) (%c (cap conn)) (%m (cap mono)) (%t (cap tx))) -> ((cap sched) (cap mono) (sum () ((cap tx) i64)) (sum () ((cap conn) i64)) (sum (bytes (cap conn)) (i64)) (sum () ((cap tx:conn) i64)) (sum () ((cap rx:conn) i64)) (sum () ((cap tx:conn) i64)) i64)
  (%ms (const i64 25))
  (%tick (const bytes #x"74"))
  ((%m1 %armed) (bedrock chan_send_after %m %ms %tick %t))
  ((%s1 %ch) (bedrock chan_new_conn %s))
  ((%sent %got %ct %cr %cd %err)
    (match %ch
      (arm 0 (%tx %rx)
        (%hello (const bytes #x"6869"))
        ((%tx1 %sent0) (bedrock chan_send_conn %tx %hello %c))
        ((%tx1s %rxs) (seq %tx1 %rx))
        ((%tx2 %dup) (bedrock tx_dup_conn %tx1s))
        ((%rx1 %got0) (bedrock chan_recv_conn %rxs))
        (%ct0 (bedrock tx_close_conn %tx2))
        (%cr0 (bedrock rx_close_conn %rx1))
        (%cd0
          (match %dup
            (arm 0 (%t3)
              (%cc (bedrock tx_close_conn %t3))
              (results %cc))
            (arm 1 (%de)
              (%nok (inject (sum () ((cap tx:conn) i64)) 0))
              (results %nok))))
        (%z (const i64 0))
        (results %sent0 %got0 %ct0 %cr0 %cd0 %z))
      (arm 1 (%e)
        (%back (inject (sum () ((cap conn) i64)) 1 %c %e))
        (%none (inject (sum (bytes (cap conn)) (i64)) 1 %e))
        (%o1 (inject (sum () ((cap tx:conn) i64)) 0))
        (%o2 (inject (sum () ((cap rx:conn) i64)) 0))
        (%o3 (inject (sum () ((cap tx:conn) i64)) 0))
        (results %back %none %o1 %o2 %o3 %e))))
  (results %s1 %m1 %armed %sent %got %ct %cr %cd %err))"#;

const V09B_CHAN_SRC: &str = r#"(program [sched] ((%s (cap sched))) -> ((cap sched) (sum () ((cap tx) i64)) (sum () ((cap rx) i64)) (sum () ((cap tx) i64)) bool bytes i64)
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

const V10_PROC_SRC: &str = r#"(program [env proc] ((%e (cap env)) (%p (cap proc)) (%name bytes) (%exe bytes) (%argv bytes) (%envl bytes) (%input bytes)) -> ((cap env) bool bytes (cap proc) bool i64 bool i64 bool bytes i64 (sum (i64) ((cap child) i64)) i64)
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

const KINDS: [(&str, Carry); 6] = [
    ("conn", Carry::Conn),
    ("listener", Carry::Listener),
    ("file", Carry::File),
    ("child", Carry::Child),
    ("tx", Carry::Tx),
    ("rx", Carry::Rx),
];

fn commit(src: &str) -> CommittedProgram {
    let prog = parse_program(src).unwrap_or_else(|e| panic!("parse failed: {e}\n{src}"));
    canonicalize_and_hash(&prog).unwrap_or_else(|e| panic!("check failed: {e}\n{src}"))
}

/// Why `src` is refused (parse or check), or a panic if it is accepted.
fn rejection(src: &str) -> String {
    match parse_program(src) {
        Err(e) => e.to_string(),
        Ok(p) => match canonicalize_and_hash(&p) {
            Err(e) => e.to_string(),
            Ok(_) => panic!("accepted:\n{src}"),
        },
    }
}

fn carry_src(kind: &str) -> String {
    CARRY_SRC.replace("conn", kind)
}

fn args(c: Carry) -> Vec<HostArg> {
    vec![
        HostArg::Cap(ResourceId::Sched),
        HostArg::Cap(c.resource()),
        HostArg::Cap(ResourceId::Mono),
        HostArg::Cap(ResourceId::Tx),
    ]
}

fn embed_res(c: Carry) -> EmbedResourceId {
    match c {
        Carry::Conn => EmbedResourceId::Conn,
        Carry::Listener => EmbedResourceId::Listener,
        Carry::File => EmbedResourceId::File,
        Carry::Child => EmbedResourceId::Child,
        Carry::Tx => EmbedResourceId::Tx,
        Carry::Rx => EmbedResourceId::Rx,
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn sum_of(r: &HostResult) -> (u16, Vec<HostResult>) {
    match r {
        HostResult::Sum { tag, fields, .. } => (*tag, fields.clone()),
        other => panic!("expected a sum, got {other:?}"),
    }
}

/// A std host with only the required method: every v0.11 op is the trait default.
struct DefaultStdHost;
impl HostEnv for DefaultStdHost {
    fn stdout_write(&mut self, _msg: &str) {}
}

/// An embed host with only the required methods.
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
fn v11_carry_cap_families_and_spellings() {
    for (i, (name, c)) in KINDS.iter().enumerate() {
        assert_eq!(Carry::ALL[i], *c);
        assert_eq!(c.index(), i);
        assert_eq!(c.name(), *name);
        let code = match c.resource().wire_repr() {
            CapWire::Simple(code) => code,
            other => panic!("{other:?}"),
        };
        assert_eq!(c.wire_code(), code);
        assert_eq!(Carry::from_wire_code(u16::from(code)), Some(*c));
        for (res, fam, prefix) in [
            (ResourceId::TxOf(*c), 11u8, "tx"),
            (ResourceId::RxOf(*c), 12u8, "rx"),
        ] {
            let spelled = format!("{prefix}:{name}");
            assert_eq!(res.name(), spelled);
            assert_eq!(ResourceId::from_name(&spelled), Some(res.clone()));
            let wire = CapWire::Parameterized {
                family: fam,
                param: u16::from(code),
            };
            assert_eq!(res.wire_repr(), wire);
            assert_eq!(
                ResourceId::from_param_wire(fam, u16::from(code)),
                Some(res.clone())
            );
            assert!(ResourceId::ALL.contains(&res));
            assert!(!res.is_hw());
            assert_eq!(
                EmbedResourceId::from_param_wire(fam, u16::from(code)).ok(),
                Some(if fam == 11 {
                    EmbedResourceId::TxOf(binaric_embed::Carry::ALL[i])
                } else {
                    EmbedResourceId::RxOf(binaric_embed::Carry::ALL[i])
                })
            );
        }
    }
    // The codes are the carried caps' simple codes.
    let codes: Vec<u8> = Carry::ALL.iter().map(|c| c.wire_code()).collect();
    assert_eq!(codes, vec![14, 15, 10, 26, 22, 23]);
    // A param that is not a carry kind decodes to nothing (no nesting, no root caps).
    for bad in [0u16, 1, 9, 11, 20, 21, 24, 25, 27, 256, u16::MAX] {
        for fam in [11u8, 12] {
            assert_eq!(ResourceId::from_param_wire(fam, bad), None, "{fam} {bad}");
            assert!(EmbedResourceId::from_param_wire(fam, bad).is_err());
        }
    }
    for bad in [
        "tx:tls",
        "rx:sched",
        "tx:tx:conn",
        "tx:",
        "tx:7",
        "rx:key:ed25519",
    ] {
        assert_eq!(ResourceId::from_name(bad), None, "{bad}");
    }
    // `tx`/`rx` alone are still the Bytes channel.
    assert_eq!(ResourceId::from_name("tx"), Some(ResourceId::Tx));
    assert_eq!(ResourceId::from_name("rx"), Some(ResourceId::Rx));

    // A program typed with a bogus family-11 param is rejected by the canonical decoder.
    let committed = commit(&carry_src("conn"));
    let mut bytes = committed.canonical_bytes.clone();
    let needle = [6u8, 11, 14, 0];
    let at = bytes
        .windows(4)
        .position(|w| w == needle)
        .expect("tx:conn is encoded as param family 11, code 14");
    bytes[at + 2] = 21; // sched: not a carry kind
    assert!(decode_and_verify_canonical(HASH_FORMAT_VERSION, &bytes).is_err());
}

#[test]
fn v11_contract_names_codes_laws_and_effects() {
    let send_after = BedrockId::ChanSendAfter;
    assert_eq!(send_after.name(), "chan_send_after");
    assert_eq!(send_after.contract_id(), "binaric.chan.send_after/1");
    assert_eq!(
        send_after.effect(),
        EffectMask::SCHED.union(EffectMask::CLOCK)
    );
    assert_eq!(
        send_after.cap_law(),
        CapLaw::Hand {
            keep: ResourceId::Mono,
            give: Type::Cap(ResourceId::Tx),
        }
    );
    assert_eq!(
        send_after.input_types(),
        vec![
            Type::Cap(ResourceId::Mono),
            Type::I64,
            Type::Bytes,
            Type::Cap(ResourceId::Tx)
        ]
    );
    assert_eq!(
        BedrockExtOp::from_bedrock_id(send_after).map(|op| op as u8),
        Some(66)
    );

    let ops = [
        ("chan_new", "new"),
        ("tx_dup", "tx_dup"),
        ("chan_send", "send"),
        ("chan_recv", "recv"),
        ("tx_close", "tx_close"),
        ("rx_close", "rx_close"),
    ];
    let mut n = 0;
    for (k, (kind, c)) in KINDS.iter().enumerate() {
        for (o, (name, cid)) in ops.iter().enumerate() {
            let op = ChanCarryOp::ALL[o];
            let id = BedrockId::ChanCarry(op, *c);
            let want_name = format!("{name}_{kind}");
            let want_cid = format!("binaric.chan.{cid}_{kind}/1");
            assert_eq!(id.name(), want_name);
            assert_eq!(id.contract_id(), want_cid);
            assert_eq!(BedrockId::from_name(&want_name), Some(id));
            assert_eq!(BedrockId::from_contract_id(&want_cid), Some(id));
            assert_eq!(id.effect(), EffectMask::SCHED);
            id.verify_cap_law();
            let code = 67 + 6 * k + o;
            let ext = BedrockExtOp::from_bedrock_id(id).expect("wire op");
            assert_eq!(ext as u8 as usize, code, "{want_name}");
            assert_eq!(BedrockExtOp::from_u8(code as u8), Some(ext));
            assert_eq!(ext.to_bedrock_id(), id);
            assert!(BedrockId::ALL.contains(&id));
            n += 1;
        }
    }
    assert_eq!(n, 36);

    // v0.12 rx_dup: one Bytes-channel contract (BIRC op 103) and six carrying ones
    // (ops 104-109, kind-major), each minting a second receiver of the same channel.
    let rx_dup = BedrockId::RxDup;
    assert_eq!(rx_dup.name(), "rx_dup");
    assert_eq!(rx_dup.contract_id(), "binaric.chan.rx_dup/1");
    assert_eq!(rx_dup.effect(), EffectMask::SCHED);
    assert_eq!(
        rx_dup.cap_law(),
        CapLaw::MintDerived {
            parent: ResourceId::Rx,
            child: Type::Cap(ResourceId::Rx),
        }
    );
    assert_eq!(rx_dup.input_types(), vec![Type::Cap(ResourceId::Rx)]);
    assert_eq!(
        rx_dup.output_types(),
        vec![
            Type::Cap(ResourceId::Rx),
            Type::Sum(vec![vec![Type::Cap(ResourceId::Rx)], vec![Type::I64]])
        ]
    );
    assert_eq!(
        BedrockExtOp::from_bedrock_id(rx_dup).map(|op| op as u8),
        Some(103)
    );
    assert_eq!(
        BedrockExtOp::from_u8(103).map(|e| e.to_bedrock_id()),
        Some(rx_dup)
    );
    assert!(BedrockId::ALL.contains(&rx_dup));

    for (k, (kind, c)) in KINDS.iter().enumerate() {
        let id = BedrockId::RxDupOf(*c);
        let rx = ResourceId::RxOf(*c);
        let want_name = format!("rx_dup_{kind}");
        let want_cid = format!("binaric.chan.rx_dup_{kind}/1");
        assert_eq!(id.name(), want_name);
        assert_eq!(id.contract_id(), want_cid);
        assert_eq!(BedrockId::from_name(&want_name), Some(id));
        assert_eq!(BedrockId::from_contract_id(&want_cid), Some(id));
        assert_eq!(id.effect(), EffectMask::SCHED);
        assert_eq!(
            id.cap_law(),
            CapLaw::MintDerived {
                parent: rx.clone(),
                child: Type::Cap(rx.clone())
            }
        );
        assert_eq!(id.input_types(), vec![Type::Cap(rx.clone())]);
        assert_eq!(
            id.output_types(),
            vec![
                Type::Cap(rx.clone()),
                Type::Sum(vec![vec![Type::Cap(rx.clone())], vec![Type::I64]])
            ]
        );
        id.verify_cap_law();
        let code = 104 + k;
        let ext = BedrockExtOp::from_bedrock_id(id).expect("wire op");
        assert_eq!(ext as u8 as usize, code, "{want_name}");
        assert_eq!(BedrockExtOp::from_u8(code as u8), Some(ext));
        assert_eq!(ext.to_bedrock_id(), id);
        assert!(BedrockId::ALL.contains(&id));
    }

    // 79 earlier contracts, the timer, the 36 carrying ones, the 7 rx_dup ones, the 27
    // v0.15 total destructors (`/2`), the 4 v0.16 additive bedrocks, the v0.17
    // `conn_set_timeouts` bedrock, and the 2 v0.18 `args_*` bedrocks, the 19 v0.19a, 16 v0.19b, 7 v0.20a, 5 v0.21a, 6 v0.21b, 2 v0.21c, 4 v0.22, 5 v0.24, 4 v0.25, 3 v0.26, 2 v0.27 and 5 v0.30 ones; every one checks its law.
    assert_eq!(
        BedrockId::ALL.len(),
        79 + 1 + 36 + 7 + 27 + 4 + 1 + 2 + 19 + 16 + 7 + 5 + 6 + 2 + 4 + 5 + 4 + 3 + 2 + 5 + 3
    );
    for &id in BedrockId::ALL {
        id.verify_cap_law();
    }

    let c = Carry::Conn;
    let (tx, rx) = (ResourceId::TxOf(c), ResourceId::RxOf(c));
    let laws = [
        (
            ChanCarryOp::New,
            CapLaw::MintDerived2 {
                parent: ResourceId::Sched,
                children: [tx.clone(), rx.clone()],
            },
        ),
        (
            ChanCarryOp::TxDup,
            CapLaw::MintDerived {
                parent: tx.clone(),
                child: Type::Cap(tx.clone()),
            },
        ),
        (
            ChanCarryOp::Send,
            CapLaw::Hand {
                keep: tx.clone(),
                give: Type::Cap(ResourceId::Conn),
            },
        ),
        (
            ChanCarryOp::Recv,
            CapLaw::MintDerived {
                parent: rx.clone(),
                child: Type::Cap(ResourceId::Conn),
            },
        ),
        (ChanCarryOp::TxClose, CapLaw::Destroy { target: tx.clone() }),
        (ChanCarryOp::RxClose, CapLaw::Destroy { target: rx.clone() }),
    ];
    for (op, law) in laws {
        assert_eq!(BedrockId::ChanCarry(op, c).cap_law(), law, "{op:?}");
    }
    // chan_send_F is (Tx:F, Bytes, F) -> (Tx:F, Sum[(), (F, I64)]);
    // chan_recv_F mints with the bytes before the child: (Rx:F) -> (Rx:F, Sum[(Bytes, F), (I64)]).
    assert_eq!(
        BedrockId::ChanCarry(ChanCarryOp::Send, c).output_types(),
        vec![
            Type::Cap(tx.clone()),
            Type::Sum(vec![vec![], vec![Type::Cap(ResourceId::Conn), Type::I64]])
        ]
    );
    assert_eq!(
        BedrockId::ChanCarry(ChanCarryOp::Recv, c).output_types(),
        vec![
            Type::Cap(rx.clone()),
            Type::Sum(vec![
                vec![Type::Bytes, Type::Cap(ResourceId::Conn)],
                vec![Type::I64]
            ])
        ]
    );
}

#[test]
fn v11_parse_print_check_and_hash_roundtrip_every_kind() {
    let mut hashes = Vec::new();
    for (kind, _) in KINDS {
        let src = carry_src(kind);
        let committed = commit(&src);
        assert_eq!(
            committed.derived_effects,
            EffectMask::SCHED.union(EffectMask::CLOCK)
        );
        let printed = print_program(&committed.program);
        for want in [
            format!("(cap tx:{kind})"),
            format!("(bedrock chan_send_{kind} "),
            format!("(bedrock chan_recv_{kind} "),
            "(bedrock chan_send_after ".to_string(),
        ] {
            assert!(printed.contains(&want), "{want} missing:\n{printed}");
        }
        let reparsed = commit(&printed);
        assert_eq!(reparsed.hash_hex(), committed.hash_hex());
        let decoded = decode_and_verify_canonical(HASH_FORMAT_VERSION, &committed.canonical_bytes)
            .expect("canonical bytes decode");
        assert_eq!(decoded.hash, committed.hash);
        hashes.push(committed.hash);
    }
    hashes.sort();
    hashes.dedup();
    assert_eq!(hashes.len(), 6);

    // `chan_send_after` observes time: both effects are required.
    for only in ["[sched]", "[clock]", "[]"] {
        let src = CARRY_SRC.replacen("[sched clock]", only, 1);
        assert!(
            check_commit(&parse_program(&src).unwrap()).is_err(),
            "{only}"
        );
    }
}

#[test]
fn v11_hand_and_mint_linearity() {
    // Using the given cap after a successful send is a use after move.
    let reuse = CARRY_SRC.replacen(
        "(%z (const i64 0))",
        "((%cx %zok %zb %z) (bedrock conn_read %c %ms))",
        1,
    );
    assert_ne!(reuse, CARRY_SRC);
    let why = rejection(&reuse.replacen("[sched clock]", "[sched clock net]", 1));
    assert!(why.contains("used 2 times"), "{why}");

    // The timer's Tx is gone after `chan_send_after` too.
    let reuse_tx = CARRY_SRC.replacen(
        "(%hello (const bytes #x\"6869\"))",
        "((%t9 %ok9 %er9) (bedrock chan_send %t %tick))\n        (%hello (const bytes #x\"6869\"))",
        1,
    );
    assert_ne!(reuse_tx, CARRY_SRC);
    let why = rejection(&reuse_tx);
    assert!(why.contains("used 2 times"), "{why}");

    // Dropping the cap a failed send hands back is a linearity error...
    let drop_back = r#"(program [sched] ((%tx (cap tx:conn)) (%c (cap conn))) -> ((cap tx:conn) i64)
  (%m (const bytes #x""))
  ((%tx1 %sent) (bedrock chan_send_conn %tx %m %c))
  (%e (match %sent
    (arm 0 ()
      (%z (const i64 0))
      (results %z))
    (arm 1 (%back %err)
      (results %err))))
  (results %tx1 %e))"#;
    let why = rejection(drop_back);
    assert!(why.contains("unconsumed linear"), "{why}");
    // ...and handing it on is fine.
    let keep_back = drop_back
        .replace(
            "-> ((cap tx:conn) i64)",
            "-> ((cap tx:conn) i64 (sum () ((cap conn) i64)))",
        )
        .replace(
            "(results %z))",
            "(%nb (inject (sum () ((cap conn) i64)) 0))\n      (results %z %nb))",
        )
        .replace(
            "(results %err))))",
            "(%rb (inject (sum () ((cap conn) i64)) 1 %back %err))\n      (results %err %rb))))",
        )
        .replace("(%e (match", "((%e %left) (match")
        .replace("(results %tx1 %e))", "(results %tx1 %e %left))");
    commit(&keep_back);

    // chan_recv_F's success arm is (Bytes, Cap<F>): the copy comes first, the child last.
    let recv = r#"(program [sched] ((%rx (cap rx:file))) -> ((cap rx:file) bytes (sum ((cap file)) (i64)))
  ((%rx1 %got) (bedrock chan_recv_file %rx))
  ((%b %f)
    (match %got
      (arm 0 (%m %fl)
        (%ok (inject (sum ((cap file)) (i64)) 0 %fl))
        (results %m %ok))
      (arm 1 (%e)
        (%nb (const bytes #x""))
        (%no (inject (sum ((cap file)) (i64)) 1 %e))
        (results %nb %no))))
  (results %rx1 %b %f))"#;
    commit(recv);
    // Binding only the cap (dropping the bytes is fine, but the arity must match).
    let why = rejection(&recv.replacen("(arm 0 (%m %fl)", "(arm 0 (%fl)", 1));
    assert!(why.contains("binds 1 payload"), "{why}");
    // Dropping the received cap is not.
    let why = rejection(&recv.replacen(
        "(%ok (inject (sum ((cap file)) (i64)) 0 %fl))",
        "(%e0 (const i64 0))\n        (%ok (inject (sum ((cap file)) (i64)) 1 %e0))",
        1,
    ));
    assert!(why.contains("unconsumed linear"), "{why}");
    // A carrying end of one kind is not another kind's, nor the Bytes channel's.
    let why = rejection(&recv.replacen("chan_recv_file", "chan_recv_conn", 1));
    assert!(why.contains("expects Cap(RxOf(Conn))"), "{why}");
    let why = rejection(&recv.replacen("(cap rx:file))) ->", "(cap rx))) ->", 1));
    assert!(why.contains("got Cap(Rx)"), "{why}");
}

#[test]
fn v11_earlier_hashes_and_images_are_unchanged() {
    // Pinned from the v0.10 build: canonical hash, then SHA-256 of the BIRC image and of its
    // executable form. v0.11 adds names and a cap family only, so none of these move.
    for (src, hash, img_sha, exec_sha) in [
        (
            V09B_CHAN_SRC,
            "bc6e58231426609987f718872908ac63c85f1e27a082551891402225ca890a82",
            "6d8836990e8d0cbbd01b830a5ef390de2cc11db38f5de05d678e6d84b7884431",
            "abfd9cdca5cc9f0bc3a674f3345aecf0a09ed4ec73f8153b4ebaf59967e5b8b9",
        ),
        (
            V10_PROC_SRC,
            "972c246f1957ba825485515486181816c0f3f214003cb1ae992717d5bc8b1c51",
            "efd8ba2cf1f3f853de7f83992c0fcb727e8a96103027efa72f07386257c1765b",
            "3d8f04e23b70339bd50da4fa6157bd7a715d9541cbf82c02314714c1fd6e7a45",
        ),
    ] {
        let committed = commit(src);
        assert_eq!(committed.hash_hex(), hash);
        let img = compile_to_bytecode(&committed);
        assert_eq!(
            hex(&binaric_crypto_rt::sha256_digest(&img.to_bytes())),
            img_sha
        );
        assert_eq!(
            hex(&binaric_crypto_rt::sha256_digest(&img.to_exec_bytes())),
            exec_sha
        );
    }
}

#[test]
fn v11_birc_wire_roundtrip_and_xip_validation() {
    let mut all_ops = Vec::new();
    for (kind, _) in KINDS {
        let img = compile_to_bytecode(&commit(&carry_src(kind)));
        assert_eq!(BytecodeImage::from_bytes(&img.to_bytes()).unwrap(), img);
        all_ops.extend(img.code.iter().filter_map(|i| match i {
            Instr::BedrockExt { op, .. } => Some(*op as u8),
            _ => None,
        }));
        let exec = img.to_exec_bytes();
        XipImage::validate(&exec, EFFECT_SCHED | EFFECT_CLOCK).expect("sched|clock accepted");
        assert!(XipImage::validate(&exec, EFFECT_SCHED).is_err());
        assert!(XipImage::validate(&exec, EFFECT_CLOCK).is_err());
    }
    all_ops.sort_unstable();
    all_ops.dedup();
    assert_eq!(all_ops, (66..=102).collect::<Vec<u8>>());

    // A BIRC op byte past the carrying range is malformed.
    let img = compile_to_bytecode(&commit(&carry_src("conn")));
    let bytes = img.to_bytes();
    let probe = img.code.iter().find_map(|i| match i {
        Instr::BedrockExt { op, .. } if *op as u8 == 66 => Some(()),
        _ => None,
    });
    assert!(probe.is_some());
    let mut bad = bytes.clone();
    let at = bad
        .windows(2)
        .position(|w| w == [31, 66])
        .expect("BedrockExt chan_send_after encoded");
    bad[at + 1] = 103;
    assert!(BytecodeImage::from_bytes(&bad).is_err());

    // A `Tx:F` whose param is not a carry kind is malformed on both decoders.
    let needle = [6u8, 11, 14, 0];
    let at = bytes
        .windows(4)
        .position(|w| w == needle)
        .expect("tx:conn in the image's type table");
    let mut bad = bytes.clone();
    bad[at + 2] = 21;
    assert!(BytecodeImage::from_bytes(&bad).is_err());
    let exec = img.to_exec_bytes();
    let at = exec
        .windows(4)
        .position(|w| w == needle)
        .expect("tx:conn in the executable image");
    let mut bad = exec.clone();
    bad[at + 2] = 21;
    assert!(XipImage::validate(&bad, EFFECT_SCHED | EFFECT_CLOCK).is_err());
}

#[test]
fn v11_default_hosts_enosys_on_three_engines_every_kind() {
    for (i, (kind, c)) in KINDS.iter().enumerate() {
        let committed = commit(&carry_src(kind));
        let img = compile_to_bytecode(&committed);

        let r_i = exec_with_resolver(
            &committed,
            args(*c),
            &mut DefaultStdHost,
            &EmptyResolver,
            10_000,
        )
        .expect("interp runs");
        let r_b = vm_exec(&img, args(*c), &mut DefaultStdHost, &EmptyResolver, 10_000)
            .expect("birc runs");
        assert_eq!(r_i, r_b, "{kind}");
        assert_eq!(r_i[0], HostResult::Cap(ResourceId::Sched));
        assert_eq!(r_i[1], HostResult::Cap(ResourceId::Mono));
        // The timer and the failed channel hand their caps back with ENOSYS.
        assert_eq!(
            sum_of(&r_i[2]),
            (
                1,
                vec![HostResult::Cap(ResourceId::Tx), HostResult::I64(38)]
            )
        );
        assert_eq!(
            sum_of(&r_i[3]),
            (1, vec![HostResult::Cap(c.resource()), HostResult::I64(38)])
        );
        assert_eq!(r_i[8], HostResult::I64(38));

        let xip_bytes = img.to_exec_bytes();
        let xip = XipImage::validate(&xip_bytes, EFFECT_SCHED | EFFECT_CLOCK).unwrap();
        let mut scr: VmScratch<128, 2048> = VmScratch::new();
        let eargs = [
            EmbedHostArg::Cap(EmbedResourceId::Sched),
            EmbedHostArg::Cap(embed_res(*c)),
            EmbedHostArg::Cap(EmbedResourceId::Mono),
            EmbedHostArg::Cap(EmbedResourceId::Tx),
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
        // The embed VM runs the channels itself (v0.14 phase 2): the plain `chan_send_after`
        // (result 2) on a host-supplied Tx answers EBADF (9), because that token is not a
        // channel end the VM opened, where the std default host says ENOSYS; and the
        // `chan_new_F` / `chan_send_F` / `chan_recv_F` round trip succeeds, bringing the
        // same cap back with its bytes.
        let mut want = r_i.clone();
        if let HostResult::Sum { fields, .. } = &mut want[2] {
            fields[1] = HostResult::I64(9);
        }
        if let HostResult::Sum { tag, fields, .. } = &mut want[3] {
            *tag = 0;
            fields.clear();
        }
        if let HostResult::Sum { tag, fields, .. } = &mut want[4] {
            *tag = 0;
            *fields = vec![
                HostResult::Bytes(b"hi".to_vec()),
                HostResult::Cap(c.resource()),
            ];
        }
        want[8] = HostResult::I64(0);
        assert_eq!(r_e, want, "{kind}");
        assert_eq!(binaric_embed::Carry::ALL[i] as usize, i);
    }
}

#[test]
fn v11_llvm_refuses_carrying_channels_and_timers() {
    let err = emit_llvm_module(&commit(&carry_src("conn")), &EmptyResolver).unwrap_err();
    assert!(matches!(err, LlvmError::Unsupported(_)), "{err:?}");
    // A carrying end merely passed through is refused.
    let pass = commit(r#"(program [] ((%r (cap rx:child))) -> ((cap rx:child)) (results %r))"#);
    let err = emit_llvm_module(&pass, &EmptyResolver).unwrap_err();
    assert!(matches!(err, LlvmError::Unsupported(_)), "{err:?}");
    // The timer alone (a Bytes-channel Tx in, the Mono back) names the contract.
    let timer = commit(
        r#"(program [sched clock] ((%m (cap mono)) (%t (cap tx))) -> ((cap mono) (sum () ((cap tx) i64)))
  (%ms (const i64 1))
  (%b (const bytes #x""))
  ((%m1 %r) (bedrock chan_send_after %m %ms %b %t))
  (results %m1 %r))"#,
    );
    let err = emit_llvm_module(&timer, &EmptyResolver).unwrap_err();
    assert!(matches!(err, LlvmError::Unsupported(_)), "{err:?}");
}
