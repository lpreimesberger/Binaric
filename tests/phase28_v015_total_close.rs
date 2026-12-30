//! v0.15 total destructors (BEDROCK_CONTRACTS.md section 1.1): the `/2` contract beside every
//! `Destroy` contract except `child_wait`. `(Cap<C>) -> (Bool ok, I64 err)`, and the host
//! releases the resource on every path, so a helper can open, use and close its own cap
//! with no cap in its signature.
//!
//! Covered here: the contract table (names, ids, laws, wire ops), the checker, the key
//! tests (a file helper and a key helper behind `@name`, run on the interpreter, the BIRC VM
//! and `OsHost`, plus native LLVM for the file helper), forced close errors (the cap is
//! consumed and the host handle is released, versus `/1` which hands both back), channel
//! closes (bytes, typed, carrying) across interpreter, BIRC VM and the embedded VM,
//! `conn_close/2` over a live `Tls`, export round trips and `/1` stability.

use binaric::bytecode::{compile_to_bytecode, vm_exec, BedrockExtOp};
use binaric::check::CheckError;
use binaric::hash::{
    canonicalize_and_hash, chan_typed_contract_id, decode_and_verify_canonical, CommittedProgram,
    HashError, HASH_FORMAT_VERSION,
};
use binaric::interp::{
    eval_chan_typed, eval_total_close, exec_with_resolver, EmptyResolver, HostArg, HostEnv,
    HostResult, InterpError, RecordingHost, SubgraphResolver, TokenTracker, Value,
};
use binaric::ir::{
    chan_typed_cap_law, chan_typed_input_types, chan_typed_output_types, BedrockId, CapLaw, Carry,
    ChanCarryOp, ChanTypedOp, EffectMask, KeyAlg, ResourceId, SubgraphHash, TotalClose, Type,
    BIRC_OP_TOTAL_CLOSE_BASE,
};
use binaric::llvm::{compile_to_native, emit_c_runtime_shim};
use binaric::os_host::OsHost;
use binaric::sexpr::{
    parse_program, parse_program_with_resolver, print_program, CallTargetResolver,
    ResolvedCallTarget,
};
use binaric_embed::{
    vm_exec as embed_vm_exec, EmbedHost, HostArg as EmbedHostArg, ResourceId as EmbedResourceId,
    SliceResolver, VmScratch, XipImage, EFFECT_CRYPTO, EFFECT_FS, EFFECT_IO, EFFECT_SCHED,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

const EIO: i64 = 5;
const EBUSY: i64 = 16;
const EPIPE: i64 = 32;
const ALL_EFFECTS: u64 = EFFECT_IO | EFFECT_FS | EFFECT_CRYPTO | EFFECT_SCHED;

const FILE_HELPER: &str = include_str!("../tools/skill/fixtures/close_file_total.sexpr");
const KEY_HELPER: &str = include_str!("../tools/skill/fixtures/destroy_key_total.sexpr");

// ---------------------------------------------------------------------------------------------
// plumbing
// ---------------------------------------------------------------------------------------------

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("binaric_p28_{label}_{}_{id}", std::process::id()));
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
    let prog = parse_program(src).unwrap_or_else(|e| panic!("parse failed: {e}\n{src}"));
    canonicalize_and_hash(&prog).unwrap_or_else(|e| panic!("check failed: {e}\n{src}"))
}

/// The error the checker (or the parser) gives `src`, or a panic if it is accepted.
fn rejection(src: &str) -> String {
    match parse_program(src) {
        Err(e) => e.to_string(),
        Ok(p) => match canonicalize_and_hash(&p) {
            Err(e) => e.to_string(),
            Ok(_) => panic!("accepted:\n{src}"),
        },
    }
}

/// A one-name store: `@name` resolves to a committed callee, and its hash resolves back.
#[derive(Default)]
struct Names {
    by_name: BTreeMap<String, CommittedProgram>,
}

impl Names {
    fn with(mut self, name: &str, src: &str) -> Self {
        self.by_name.insert(name.to_string(), commit(src));
        self
    }
}

impl CallTargetResolver for Names {
    fn resolve_call_target(&self, spec: &str) -> Result<ResolvedCallTarget, String> {
        let c = self
            .by_name
            .get(spec)
            .ok_or_else(|| format!("unknown callee @{spec}"))?;
        let body = &c.program.regions[&c.program.body];
        Ok(ResolvedCallTarget {
            hash: SubgraphHash(c.hash),
            effects: c.program.declared_effects,
            arg_types: body.args.clone(),
            result_types: body.results.clone(),
        })
    }
}

impl SubgraphResolver for Names {
    fn resolve(&self, hash: SubgraphHash) -> Result<CommittedProgram, InterpError> {
        self.by_name
            .values()
            .find(|c| c.hash == hash.0)
            .cloned()
            .ok_or_else(|| InterpError::RuntimeError(format!("missing {}", hash.to_hex())))
    }
}

fn caller(names: &Names, src: &str) -> CommittedProgram {
    let prog = parse_program_with_resolver(src, Some(names))
        .unwrap_or_else(|e| panic!("parse failed: {e}\n{src}"));
    canonicalize_and_hash(&prog).unwrap_or_else(|e| panic!("check failed: {e}\n{src}"))
}

fn expect_bool(r: &HostResult) -> bool {
    match r {
        HostResult::Bool(b) => *b,
        other => panic!("expected bool, got {other:?}"),
    }
}

fn expect_i64(r: &HostResult) -> i64 {
    match r {
        HostResult::I64(v) => *v,
        other => panic!("expected i64, got {other:?}"),
    }
}

fn expect_bytes(r: &HostResult) -> Vec<u8> {
    match r {
        HostResult::Bytes(b) => b.clone(),
        other => panic!("expected bytes, got {other:?}"),
    }
}

/// No result of a program is a cap or a sum holding one (apart from the cap it was given).
fn no_cap_results(rs: &[HostResult]) -> bool {
    rs.iter()
        .all(|r| !matches!(r, HostResult::Cap(_) | HostResult::Sum { .. }))
}

struct EmbedProbe {
    fail: bool,
    total_calls: Vec<(EmbedResourceId, u64)>,
    plain_calls: usize,
}

impl EmbedProbe {
    fn new(fail: bool) -> Self {
        Self {
            fail,
            total_calls: Vec::new(),
            plain_calls: 0,
        }
    }
}

impl EmbedHost for EmbedProbe {
    fn stdout_write(&mut self, _msg: &str) {}
    fn kv_get(&mut self, _key: &str) -> i64 {
        0
    }
    fn kv_put(&mut self, _key: &str, _val: i64) {}
    fn clock_now_ms(&mut self) -> i64 {
        0
    }
    fn cap_close(&mut self, _resource: EmbedResourceId, _token_id: u64) -> (bool, i64) {
        self.plain_calls += 1;
        if self.fail {
            (false, EIO)
        } else {
            (true, 0)
        }
    }
    fn cap_close_total(&mut self, resource: EmbedResourceId, token_id: u64) -> (bool, i64) {
        self.total_calls.push((resource, token_id));
        if self.fail {
            (false, EIO)
        } else {
            (true, 0)
        }
    }
}

fn run_embed(
    committed: &CommittedProgram,
    args: &[EmbedHostArg<'_>],
    host: &mut dyn EmbedHost,
) -> Vec<HostResult> {
    let img = compile_to_bytecode(committed);
    let exec = img.to_exec_bytes();
    let xip = XipImage::validate(&exec, ALL_EFFECTS).expect("embed validates the image");
    let mut scr: VmScratch<128, 2048> = VmScratch::new();
    let eo = embed_vm_exec(&xip, args, host, &SliceResolver(&[]), &mut scr, 100_000)
        .expect("embed vm_exec");
    binaric::embed_demo::embed_outputs_to_host(&xip, &eo).expect("embed outputs")
}

fn hex_bytes(b: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::from("#x\"");
    for &x in b {
        let _ = write!(&mut s, "{x:02x}");
    }
    s.push('"');
    s
}

/// What a native ELF prints for results made of `bool`, `i64`, `bytes` and caps.
fn cli_lines(results: &[HostResult]) -> Vec<String> {
    results
        .iter()
        .filter_map(|r| match r {
            HostResult::I64(v) => Some(v.to_string()),
            HostResult::Bool(b) => Some(b.to_string()),
            HostResult::Bytes(b) => Some(hex_bytes(b)),
            HostResult::Cap(_) => None,
            other => panic!("unsupported ELF result {other:?}"),
        })
        .collect()
}

fn build_elf(
    dir: &TempDir,
    name: &str,
    committed: &CommittedProgram,
    r: &dyn SubgraphResolver,
) -> PathBuf {
    // The generated C runtime must stay warning-free under -Wall -Wextra -Werror.
    let c_path = dir.path.join(format!("{name}_shim.c"));
    let o_path = dir.path.join(format!("{name}_shim.o"));
    std::fs::write(&c_path, emit_c_runtime_shim(committed)).unwrap();
    let out = Command::new("clang")
        .args(["-c", "-O2", "-std=c99", "-Wall", "-Wextra", "-Werror"])
        .arg(&c_path)
        .arg("-o")
        .arg(&o_path)
        .output()
        .expect("invoke clang");
    assert!(
        out.status.success() && out.stderr.is_empty(),
        "{name}: C99 shim: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let elf = dir.path.join(format!("{name}_elf"));
    compile_to_native(committed, r, &elf).expect("compile_to_native");
    elf
}

fn run_elf(elf: &Path, envs: &[(&str, &str)]) -> Vec<String> {
    let mut cmd = Command::new(elf);
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("run elf");
    assert!(
        out.status.success(),
        "elf failed: {:?}\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(ToString::to_string)
        .collect()
}

// ---------------------------------------------------------------------------------------------
// the contracts
// ---------------------------------------------------------------------------------------------

#[test]
fn total_contract_table_names_ids_laws_and_wire_ops() {
    assert_eq!(TotalClose::ALL.len(), 27);
    assert_eq!(BIRC_OP_TOTAL_CLOSE_BASE, 110);
    let mut names = BTreeSet::new();
    let mut ids = BTreeSet::new();
    for (i, &t) in TotalClose::ALL.iter().enumerate() {
        assert_eq!(t.index(), i, "{t:?}");
        let id = BedrockId::Total(t);
        let base = t.base();
        // Same family and target as the `/1` contract it sits beside.
        let CapLaw::Destroy { target } = base.cap_law() else {
            panic!("{base:?} is not a Destroy contract");
        };
        assert_eq!(t.target(), target);
        assert_eq!(id.cap_law(), CapLaw::DestroyTotal { target });
        assert_eq!(id.input_types(), base.input_types());
        assert_eq!(id.input_types(), vec![Type::Cap(t.target())]);
        assert_eq!(id.output_types(), vec![Type::Bool, Type::I64]);
        assert!(
            id.output_types().iter().all(|ty| !ty.is_linear()),
            "{id:?} outputs hold a cap"
        );
        assert_eq!(id.effect(), base.effect(), "effects are the /1 effects");
        id.verify_cap_law();
        // Surface and contract ids: the /1 spelling with `/2`.
        assert_eq!(id.name(), format!("{}/2", base.name()));
        assert_eq!(
            id.contract_id(),
            base.contract_id().replace("/1", "/2"),
            "{id:?}"
        );
        assert!(names.insert(id.name()), "duplicate name {}", id.name());
        assert!(ids.insert(id.contract_id()), "duplicate id");
        assert_eq!(BedrockId::from_name(id.name()), Some(id));
        assert_eq!(BedrockId::from_contract_id(id.contract_id()), Some(id));
        assert!(BedrockId::ALL.contains(&id));
        // The bare name is still /1.
        assert_eq!(BedrockId::from_name(base.name()), Some(base));
        // BIRC: appended after the last op (109).
        let ext = BedrockExtOp::from_bedrock_id(id).expect("wire op");
        assert_eq!(ext as u8, 110 + i as u8, "{}", id.name());
        assert_eq!(BedrockExtOp::from_u8(110 + i as u8), Some(ext));
        assert_eq!(ext.to_bedrock_id(), id);
    }
    // 137..=140 are v0.16 (phase29), 141 is v0.17 conn_set_timeouts (phase30), 142..=143 are v0.18 args_* (phase32); 144..=162 are v0.19a (phase34); 163..=178 are v0.19b (phase35); 179..=185 are v0.20a (phase37); 186..=190 are v0.21a (phase41); 191..=196 are v0.21b; 197..=198 are v0.21c; 199..=202 are v0.22; 203..=207 are v0.24; 208..=211 are v0.25; 212 is v0.26 conn_set_deadline (phase50).
    assert_eq!(BedrockExtOp::from_u8(213), None);
    // Spec ids, spot-checked by hand.
    for (name, cid) in [
        ("stream_close/2", "binaric.stream.close/2"),
        ("stdin_close/2", "binaric.stdin.close/2"),
        ("fs_close/2", "binaric.fs.close/2"),
        ("fs_root_close/2", "binaric.fs.root_close/2"),
        ("conn_close/2", "binaric.conn.close/2"),
        ("listener_close/2", "binaric.listener.close/2"),
        ("net_scoped_close/2", "binaric.net.scoped_close/2"),
        ("tls_close/2", "binaric.tls.close/2"),
        ("tx_close/2", "binaric.chan.tx_close/2"),
        ("rx_close/2", "binaric.chan.rx_close/2"),
        ("tx_close_conn/2", "binaric.chan.tx_close_conn/2"),
        ("rx_close_rx/2", "binaric.chan.rx_close_rx/2"),
        (
            "key_destroy_mldsa87/2",
            "binaric.crypto.key_destroy_mldsa87/2",
        ),
        (
            "key_destroy_ed25519/2",
            "binaric.crypto.key_destroy_ed25519/2",
        ),
        (
            "key_destroy_aes256gcm/2",
            "binaric.crypto.key_destroy_aes256gcm/2",
        ),
        (
            "key_destroy_hmac_sha256/2",
            "binaric.crypto.key_destroy_hmac_sha256/2",
        ),
    ] {
        let id = BedrockId::from_name(name).unwrap_or_else(|| panic!("{name}"));
        assert_eq!(id.contract_id(), cid);
        assert!(matches!(id, BedrockId::Total(_)));
    }
    // One /2 per carry kind and end, one per key algorithm.
    for c in Carry::ALL {
        assert!(TotalClose::ALL.contains(&TotalClose::CarryTx(c)));
        assert!(TotalClose::ALL.contains(&TotalClose::CarryRx(c)));
    }
    for alg in KeyAlg::ALL {
        let t = match alg {
            KeyAlg::MlDsa87 => TotalClose::KeyMlDsa87,
            KeyAlg::Ed25519 => TotalClose::KeyEd25519,
            KeyAlg::Aes256Gcm => TotalClose::KeyAes256Gcm,
            KeyAlg::HmacSha256 => TotalClose::KeyHmacSha256,
            // v0.19a algorithms have direct `DestroyTotal` bedrocks, not `TotalClose` ones.
            KeyAlg::HmacSha384
            | KeyAlg::HmacSha512
            | KeyAlg::MlKem1024
            | KeyAlg::KdfSecret
            | KeyAlg::EcdsaP384 => {
                continue;
            }
        };
        assert_eq!(t.target(), ResourceId::Key(*alg));
    }
}

#[test]
fn hand_and_child_wait_are_deliberately_not_total() {
    assert!(!TotalClose::ALL
        .iter()
        .any(|t| t.base() == BedrockId::ChildWait));
    assert!(BedrockId::from_name("child_wait/2").is_none());
    assert!(BedrockId::from_name("chan_send_conn/2").is_none());
    assert!(BedrockId::from_name("chan_send_after/2").is_none());
    // child_wait is still a Destroy whose failure arm hands the child back.
    assert!(matches!(
        BedrockId::ChildWait.cap_law(),
        CapLaw::Destroy { .. }
    ));
    for c in Carry::ALL {
        assert!(matches!(
            BedrockId::ChanCarry(ChanCarryOp::Send, c).cap_law(),
            CapLaw::Hand { .. }
        ));
    }
    for op in [
        ChanTypedOp::ChanSendAfterT { arm: 0 },
        ChanTypedOp::GpioWatchT { arm: 0, pin: 0 },
        ChanTypedOp::TouchWatchT { arm: 0, panel: 0 },
        ChanTypedOp::StdinWatchT { arm: 0 },
    ] {
        assert!(matches!(
            chan_typed_cap_law(op, &Type::Sum(vec![vec![]])),
            CapLaw::Hand { .. }
        ));
    }
}

#[test]
fn typed_total_closes_keep_the_message_type_suffix() {
    for msg in [Type::I64, Type::Bytes, Type::Cap(ResourceId::Tx)] {
        for (op, name, index, tx) in [
            (ChanTypedOp::TxCloseTotalT, "tx_close_t/2", 11usize, true),
            (ChanTypedOp::RxCloseTotalT, "rx_close_t/2", 12usize, false),
        ] {
            assert_eq!(op.name(), name);
            assert_eq!(ChanTypedOp::from_name(name), Some(op));
            assert_eq!(op.index(), index);
            assert_eq!(ChanTypedOp::from_index(index, 0, 0), Some(op));
            assert_eq!(op.static_words(), 0);
            assert_eq!(op.effect(), EffectMask::SCHED);
            let cid = chan_typed_contract_id(op, &msg);
            assert!(
                cid.starts_with(if tx {
                    "binaric.chan.tx_close_t/2#"
                } else {
                    "binaric.chan.rx_close_t/2#"
                }),
                "{cid}"
            );
            assert_eq!(cid.len(), "binaric.chan.tx_close_t/2#".len() + 64);
            let ends = if tx {
                ResourceId::TxT(Box::new(msg.clone()))
            } else {
                ResourceId::RxT(Box::new(msg.clone()))
            };
            assert_eq!(
                chan_typed_cap_law(op, &msg),
                CapLaw::DestroyTotal {
                    target: ends.clone()
                }
            );
            assert_eq!(chan_typed_input_types(op, &msg), vec![Type::Cap(ends)]);
            assert_eq!(
                chan_typed_output_types(op, &msg),
                vec![Type::Bool, Type::I64]
            );
            binaric::ir::verify_chan_typed_cap_law(op, &msg);
        }
    }
    // The /1 ids are unchanged and distinct from the /2 ones.
    assert_eq!(
        ChanTypedOp::TxCloseT.base_contract_id(),
        "binaric.chan.tx_close_t/1"
    );
    assert_eq!(ChanTypedOp::TxCloseT.index(), 5);
    assert_eq!(ChanTypedOp::RxCloseT.index(), 6);
    assert_ne!(
        chan_typed_contract_id(ChanTypedOp::TxCloseT, &Type::I64),
        chan_typed_contract_id(ChanTypedOp::TxCloseTotalT, &Type::I64)
    );
}

#[test]
fn legacy_v1_contracts_keep_their_ids_laws_and_wire_ops() {
    for (id, cid, op) in [
        (BedrockId::StreamClose, "binaric.stream.close/1", 1u8),
        (BedrockId::FsClose, "binaric.fs.close/1", 10),
        (BedrockId::ConnClose, "binaric.conn.close/1", 25),
        (
            BedrockId::KeyDestroyEd25519,
            "binaric.crypto.key_destroy_ed25519/1",
            38,
        ),
        (BedrockId::TxClose, "binaric.chan.tx_close/1", 57),
        (BedrockId::ChildWait, "binaric.child.wait/1", 65),
    ] {
        assert_eq!(id.contract_id(), cid);
        assert!(matches!(id.cap_law(), CapLaw::Destroy { .. }));
        assert_eq!(BedrockExtOp::from_bedrock_id(id).unwrap() as u8, op);
        assert_eq!(BedrockExtOp::from_u8(op).unwrap().to_bedrock_id(), id);
    }
    assert_eq!(BedrockExtOp::RxDupRx as u8, 109);
    // The closes still return the linear sum.
    assert!(matches!(
        BedrockId::FsClose.output_types().as_slice(),
        [Type::Sum(_)]
    ));
    // close_stdout's frozen corpus hash is unmoved (no HASH_FORMAT_VERSION bump).
    let close_stdout = commit(include_str!("../tools/skill/fixtures/close_stdout.sexpr"));
    assert_eq!(
        close_stdout.hash_hex(),
        "4514f967076f0d1e9589ca9be2710fe39f1f9c7d51bee2ecf548d399c0e1845d"
    );
}

// ---------------------------------------------------------------------------------------------
// the checker
// ---------------------------------------------------------------------------------------------

#[test]
fn checker_accepts_total_close_and_rejects_reuse_after_it() {
    let ok = commit(
        r#"(program [io] ((%out (cap stdout))) -> (bool i64)
  ((%ok %err) (bedrock stream_close/2 %out))
  (results %ok %err))"#,
    );
    // Both outputs are copies: a program may ignore them.
    let ignored = commit(
        r#"(program [io] ((%out (cap stdout))) -> (i64)
  ((%ok %err) (bedrock stream_close/2 %out))
  (%z (const i64 7))
  (results %z))"#,
    );
    assert_ne!(ok.hash, ignored.hash);

    // The cap is gone after /2: using it again is a use-after-move.
    let reuse = r#"(program [io] ((%out (cap stdout))) -> (bool i64 (cap stdout))
  ((%ok %err) (bedrock stream_close/2 %out))
  (%msg (const str "late"))
  (%out2 (bedrock stdout_write %out %msg))
  (results %ok %err %out2))"#;
    let prog = parse_program(reuse).expect("parses");
    match canonicalize_and_hash(&prog) {
        Err(HashError::Check(CheckError::UseAfterMove { .. })) => {}
        other => panic!("expected UseAfterMove, got {other:?}"),
    }

    // Returning a cap from a /2 close does not typecheck: the outputs hold no cap.
    let claims_cap = r#"(program [io] ((%out (cap stdout))) -> ((cap stdout))
  ((%ok %err) (bedrock stream_close/2 %out))
  (results %ok))"#;
    assert!(!rejection(claims_cap).is_empty());
    // And the /1 sum shape is not what /2 returns.
    let wants_sum = r#"(program [io] ((%out (cap stdout))) -> ((sum () ((cap stdout) i64)))
  (%c (bedrock stream_close/2 %out))
  (results %c))"#;
    assert!(!rejection(wants_sum).is_empty());
    // Wrong input cap family.
    let wrong_cap = r#"(program [fs] ((%f (cap file))) -> (bool i64)
  ((%ok %err) (bedrock stream_close/2 %f))
  (results %ok %err))"#;
    assert!(!rejection(wrong_cap).is_empty());
    // A /2 name that does not exist is a parse error, not a silent /1.
    assert!(rejection(
        r#"(program [] ((%c (cap child))) -> (bool i64)
  ((%ok %err) (bedrock child_wait/2 %c))
  (results %ok %err))"#
    )
    .contains("unknown"));
}

#[test]
fn a_legacy_close_result_cannot_be_dropped() {
    // The motivating bug: with /1 the cap rides in the result sum, so a helper cannot hide it.
    let leaks = r#"(program [fs] ((%root (cap fs_root)) (%p bytes)) -> ((cap fs_root) bool)
  (%mode (const i64 1))
  ((%r1 %opened) (bedrock fs_open %root %p %mode))
  (%ok
    (match %opened
      (arm 0 (%f)
        (%cs (bedrock fs_close %f))
        (%t (const bool true))
        (results %t))
      (arm 1 (%e)
        (%f2 (const bool false))
        (results %f2))))
  (results %r1 %ok))"#;
    let prog = parse_program(leaks);
    let err = match prog {
        Err(e) => e.to_string(),
        Ok(p) => match canonicalize_and_hash(&p) {
            Err(e) => e.to_string(),
            Ok(_) => panic!("a dropped /1 close sum must not check"),
        },
    };
    assert!(
        err.to_lowercase().contains("linear") || err.to_lowercase().contains("consum"),
        "{err}"
    );
}

#[test]
fn malformed_destroy_total_signatures_are_caught_by_the_law_assertion() {
    // The law is asserted by `ir::tests`; here the public per-contract check stays green for
    // every shipped contract, and every shape the law forbids is out of the table.
    for &id in BedrockId::ALL {
        id.verify_cap_law();
        if let CapLaw::DestroyTotal { target } = id.cap_law() {
            assert_eq!(id.input_types(), vec![Type::Cap(target)]);
            assert_eq!(id.output_types(), vec![Type::Bool, Type::I64]);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// the key test: a helper that opens, reads and closes its own file, and one for keys
// ---------------------------------------------------------------------------------------------

const FILE_CALLER: &str = r#"(program [fs] ((%root (cap fs_root))) -> ((cap fs_root) bool bytes i64 bool bytes i64)
  (%p1 (const bytes #x"612e747874"))
  ((%r1 %ok1 %d1 %e1) (call @read_file_total %root %p1))
  (%p2 (const bytes #x"6d697373696e672e747874"))
  ((%r2 %ok2 %d2 %e2) (call @read_file_total %r1 %p2))
  (results %r2 %ok1 %d1 %e1 %ok2 %d2 %e2))"#;

fn file_names() -> Names {
    Names::default().with("read_file_total", FILE_HELPER)
}

#[test]
fn file_helper_returns_no_file_cap_and_releases_it_on_every_engine() {
    let names = file_names();
    // The helper's own signature has no (cap file) anywhere.
    let helper = &names.by_name["read_file_total"];
    let body = &helper.program.regions[&helper.program.body];
    for ty in body.args.iter().chain(body.results.iter()) {
        assert!(
            !format!("{ty:?}").contains("File"),
            "helper signature mentions a file cap: {ty:?}"
        );
    }
    let prog = caller(&names, FILE_CALLER);

    // RecordingHost (virtual fs): interpreter and BIRC VM.
    let mut hi = RecordingHost::default();
    hi.vfs_files.insert("a.txt".into(), b"hello".to_vec());
    let ri = exec_with_resolver(
        &prog,
        vec![HostArg::Cap(ResourceId::FsRoot)],
        &mut hi,
        &names,
        20_000,
    )
    .unwrap();
    assert_eq!(ri[0], HostResult::Cap(ResourceId::FsRoot));
    assert!(expect_bool(&ri[1]));
    assert_eq!(expect_bytes(&ri[2]), b"hello");
    assert_eq!(expect_i64(&ri[3]), 0);
    assert!(!expect_bool(&ri[4]), "missing file");
    assert!(expect_bytes(&ri[5]).is_empty());
    assert_eq!(expect_i64(&ri[6]), 2, "ENOENT");
    assert!(hi.vfs_open_files.is_empty());
    assert!(no_cap_results(&ri[1..]));

    let img = compile_to_bytecode(&prog);
    let mut hb = RecordingHost::default();
    hb.vfs_files.insert("a.txt".into(), b"hello".to_vec());
    let rb = binaric::bytecode::vm_exec(
        &img,
        vec![HostArg::Cap(ResourceId::FsRoot)],
        &mut hb,
        &names,
        20_000,
    )
    .unwrap();
    assert_eq!(rb, ri);
    assert!(hb.vfs_open_files.is_empty());
    assert_eq!(hb.closed_tokens.len(), hi.closed_tokens.len());

    // Real OsHost on a temp dir.
    let dir = TempDir::new("file_helper");
    let root = dir.path.join("root");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("a.txt"), b"hello").unwrap();
    let mut ho = OsHost::with_fs_root(&root);
    let ro = exec_with_resolver(
        &prog,
        vec![HostArg::Cap(ResourceId::FsRoot)],
        &mut ho,
        &names,
        20_000,
    )
    .unwrap();
    assert_eq!(ro, ri);
    assert_eq!(ho.live_handles().files, 0, "OsHost leaked a file");
    let mut hob = OsHost::with_fs_root(&root);
    let rob = vm_exec(
        &img,
        vec![HostArg::Cap(ResourceId::FsRoot)],
        &mut hob,
        &names,
        20_000,
    )
    .unwrap();
    assert_eq!(rob, ri);
    assert_eq!(hob.live_handles().files, 0);

    // Native LLVM ELF under BINARIC_FS_ROOT.
    let elf = build_elf(&dir, "file_helper", &prog, &names);
    let lines = run_elf(&elf, &[("BINARIC_FS_ROOT", root.to_str().unwrap())]);
    assert_eq!(lines, cli_lines(&ri));
}

const KEY_CALLER: &str = r#"(program [crypto] ((%rng (cap key_rng)) (%m bytes)) -> ((cap key_rng) bool bytes)
  ((%r1 %ok %sig) (call @sign_once %rng %m))
  (results %r1 %ok %sig))"#;

#[test]
fn key_helper_signs_and_destroys_with_no_key_cap_in_its_signature() {
    let names = Names::default().with("sign_once", KEY_HELPER);
    let helper = &names.by_name["sign_once"];
    let body = &helper.program.regions[&helper.program.body];
    for ty in body.args.iter().chain(body.results.iter()) {
        assert!(
            !format!("{ty:?}").contains("Key("),
            "helper signature mentions a key cap: {ty:?}"
        );
    }
    let prog = caller(&names, KEY_CALLER);
    let args = || {
        vec![
            HostArg::Cap(ResourceId::KeyRng),
            HostArg::Bytes(b"attest".to_vec()),
        ]
    };

    let mut hi = RecordingHost::default();
    let ri = exec_with_resolver(&prog, args(), &mut hi, &names, 20_000).unwrap();
    assert!(expect_bool(&ri[1]));
    assert_eq!(expect_bytes(&ri[2]).len(), 64);
    assert_eq!(hi.crypto_vault.0.key_count(), 0, "RecordingHost kept a key");
    assert!(hi
        .closed_tokens
        .iter()
        .any(|(r, _)| *r == ResourceId::Key(KeyAlg::Ed25519)));

    let img = compile_to_bytecode(&prog);
    let mut hb = RecordingHost::default();
    let rb = vm_exec(&img, args(), &mut hb, &names, 20_000).unwrap();
    assert!(expect_bool(&rb[1]));
    assert_eq!(expect_bytes(&rb[2]).len(), 64);
    assert_eq!(hb.crypto_vault.0.key_count(), 0);

    let mut ho = OsHost::new();
    let ro = exec_with_resolver(&prog, args(), &mut ho, &names, 20_000).unwrap();
    assert!(expect_bool(&ro[1]));
    assert_eq!(expect_bytes(&ro[2]).len(), 64);
    assert_eq!(ho.live_handles().keys, 0, "OsHost kept a key");
    let mut hob = OsHost::new();
    let rob = vm_exec(&img, args(), &mut hob, &names, 20_000).unwrap();
    assert!(expect_bool(&rob[1]));
    assert_eq!(hob.live_handles().keys, 0);

    // Native: the ELF prints the same shape (the signature differs per run: random key).
    let dir = TempDir::new("key_helper");
    let elf = build_elf(&dir, "key_helper", &prog, &names);
    let out = Command::new(&elf)
        .arg(hex_bytes(b"attest"))
        .output()
        .expect("run elf");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lines: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(ToString::to_string)
        .collect();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(lines[0], "true");
    assert_eq!(lines[1].len(), "#x\"\"".len() + 128);
}

// ---------------------------------------------------------------------------------------------
// forced close errors: the cap is consumed AND the host released the handle
// ---------------------------------------------------------------------------------------------

#[test]
fn a_failed_total_close_still_consumes_the_cap_and_releases_the_file() {
    let names = file_names();
    let prog = caller(&names, FILE_CALLER);

    let mut fail = BTreeSet::new();
    fail.insert(ResourceId::File);

    // RecordingHost.
    let mut h = RecordingHost {
        fail_close_resources: fail.clone(),
        ..Default::default()
    };
    h.vfs_files.insert("a.txt".into(), b"hello".to_vec());
    let r = exec_with_resolver(
        &prog,
        vec![HostArg::Cap(ResourceId::FsRoot)],
        &mut h,
        &names,
        20_000,
    )
    .unwrap();
    // The read worked, the close failed (EIO): ok = false, err = EIO, data still there.
    assert!(!expect_bool(&r[1]));
    assert_eq!(expect_bytes(&r[2]), b"hello");
    assert_eq!(expect_i64(&r[3]), EIO);
    assert!(h.vfs_open_files.is_empty(), "the handle was not released");
    assert!(h
        .closed_tokens
        .iter()
        .any(|(res, _)| *res == ResourceId::File));
    // Same on the BIRC VM.
    let img = compile_to_bytecode(&prog);
    let mut hb = RecordingHost {
        fail_close_resources: fail.clone(),
        ..Default::default()
    };
    hb.vfs_files.insert("a.txt".into(), b"hello".to_vec());
    let rb = vm_exec(
        &img,
        vec![HostArg::Cap(ResourceId::FsRoot)],
        &mut hb,
        &names,
        20_000,
    )
    .unwrap();
    assert_eq!(rb, r);
    assert!(hb.vfs_open_files.is_empty());

    // OsHost.
    let dir = TempDir::new("fail_close");
    let root = dir.path.join("root");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("a.txt"), b"hello").unwrap();
    let mut ho = OsHost::with_fs_root(&root);
    ho.fail_close_resources = fail.clone();
    let ro = exec_with_resolver(
        &prog,
        vec![HostArg::Cap(ResourceId::FsRoot)],
        &mut ho,
        &names,
        20_000,
    )
    .unwrap();
    assert_eq!(ro, r);
    assert_eq!(ho.live_handles().files, 0, "OsHost kept the descriptor");
    let mut hob = OsHost::with_fs_root(&root);
    hob.fail_close_resources = fail;
    let rob = vm_exec(
        &img,
        vec![HostArg::Cap(ResourceId::FsRoot)],
        &mut hob,
        &names,
        20_000,
    )
    .unwrap();
    assert_eq!(rob, r);
    assert_eq!(hob.live_handles().files, 0);
}

#[test]
fn legacy_close_failure_keeps_the_handle_and_hands_the_cap_back() {
    // The contrast: /1 on a failing close leaves the file open and returns the cap.
    let src = r#"(program [fs] ((%root (cap fs_root)) (%p bytes)) -> ((cap fs_root) (sum () ((cap file) i64)))
  (%mode (const i64 1))
  ((%r1 %opened) (bedrock fs_open %root %p %mode))
  (%closed
    (match %opened
      (arm 0 (%f)
        (%cs (bedrock fs_close %f))
        (results %cs))
      (arm 1 (%e)
        (%none (inject (sum () ((cap file) i64)) 0))
        (results %none))))
  (results %r1 %closed))"#;
    let prog = commit(src);
    let mut h = RecordingHost::default();
    h.fail_close_resources.insert(ResourceId::File);
    h.vfs_files.insert("a.txt".into(), b"x".to_vec());
    let r = exec_with_resolver(
        &prog,
        vec![
            HostArg::Cap(ResourceId::FsRoot),
            HostArg::Bytes(b"a.txt".to_vec()),
        ],
        &mut h,
        &EmptyResolver,
        20_000,
    )
    .unwrap();
    match &r[1] {
        HostResult::Sum { tag, fields, .. } => {
            assert_eq!(*tag, 1, "the failed /1 close hands the cap back");
            assert!(matches!(fields[0], HostResult::Cap(ResourceId::File)));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(h.vfs_open_files.len(), 1, "/1 leaves the handle open");
}

const KEY_ERR_SRC: &str = r#"(program [crypto] ((%rng (cap key_rng))) -> ((cap key_rng) bool bool i64)
  ((%rng1 %made) (bedrock keygen_ed25519 %rng))
  ((%sok %dok %derr)
    (match %made
      (arm 0 (%k %pk)
        (%m (const bytes #x"6d"))
        ((%k1 %sok0 %s %serr) (bedrock sign_ed25519 %k %m))
        ((%dok0 %derr0) (bedrock key_destroy_ed25519/2 %k1))
        (results %sok0 %dok0 %derr0))
      (arm 1 (%kerr)
        (%no (const bool false))
        (results %no %no %kerr))))
  (results %rng1 %sok %dok %derr))"#;

#[test]
fn a_failed_key_destroy_still_zeroizes_and_frees_the_handle() {
    let prog = commit(KEY_ERR_SRC);
    let img = compile_to_bytecode(&prog);
    let mut fail = BTreeSet::new();
    fail.insert(ResourceId::Key(KeyAlg::Ed25519));

    for failing in [false, true] {
        let set = if failing {
            fail.clone()
        } else {
            BTreeSet::new()
        };
        let want = if failing { (false, EIO) } else { (true, 0) };

        let mut ho = OsHost::new();
        ho.fail_close_resources = set.clone();
        let r = exec_with_resolver(
            &prog,
            vec![HostArg::Cap(ResourceId::KeyRng)],
            &mut ho,
            &EmptyResolver,
            20_000,
        )
        .unwrap();
        assert!(expect_bool(&r[1]), "signing worked");
        assert_eq!((expect_bool(&r[2]), expect_i64(&r[3])), want);
        assert_eq!(ho.live_handles().keys, 0, "key kept (failing={failing})");

        let mut hb = OsHost::new();
        hb.fail_close_resources = set.clone();
        let rb = vm_exec(
            &img,
            vec![HostArg::Cap(ResourceId::KeyRng)],
            &mut hb,
            &EmptyResolver,
            20_000,
        )
        .unwrap();
        assert_eq!((expect_bool(&rb[2]), expect_i64(&rb[3])), want);
        assert_eq!(hb.live_handles().keys, 0);

        let mut hr = RecordingHost {
            fail_close_resources: set,
            ..Default::default()
        };
        let rr = exec_with_resolver(
            &prog,
            vec![HostArg::Cap(ResourceId::KeyRng)],
            &mut hr,
            &EmptyResolver,
            20_000,
        )
        .unwrap();
        assert_eq!((expect_bool(&rr[2]), expect_i64(&rr[3])), want);
        assert_eq!(hr.crypto_vault.0.key_count(), 0);
    }
}

/// A host whose channel closes always fail: the engine still has to drop the cap.
struct RefusingChanHost;
impl HostEnv for RefusingChanHost {
    fn stdout_write(&mut self, _msg: &str) {}
    fn tx_close(&mut self, _tok: u64) -> Result<(), i64> {
        Err(EIO)
    }
    fn rx_close(&mut self, _tok: u64) -> Result<(), i64> {
        Err(EIO)
    }
    fn tx_close_carry(&mut self, _c: Carry, _tok: u64) -> Result<(), i64> {
        Err(EIO)
    }
    fn rx_close_carry(&mut self, _c: Carry, _tok: u64) -> Result<(), i64> {
        Err(EIO)
    }
    fn tx_close_t(&mut self, _ty: &Type, _tok: u64) -> Result<(), i64> {
        Err(EIO)
    }
    fn rx_close_t(&mut self, _ty: &Type, _tok: u64) -> Result<(), i64> {
        Err(EIO)
    }
}

#[test]
fn engine_drops_the_cap_even_when_a_channel_host_reports_an_error() {
    // Linearity makes a channel double-close unreachable, so the failure is injected at the
    // host: whatever it says, the cap leaves the live set and the result is `(false, err)`.
    let mut host = RefusingChanHost;
    for t in TotalClose::ALL {
        if !matches!(
            t,
            TotalClose::Tx | TotalClose::Rx | TotalClose::CarryTx(_) | TotalClose::CarryRx(_)
        ) {
            continue;
        }
        let res = t.target();
        let mut tracker = TokenTracker::new();
        tracker.mint_live(res.clone(), 7);
        let cap = Value::Cap {
            resource: res.clone(),
            token_id: 7,
        };
        let outs = eval_total_close(t, &[cap], &mut host, &mut tracker).unwrap();
        assert!(matches!(outs[0], Value::Bool(false)), "{t:?}");
        assert!(matches!(outs[1], Value::I64(EIO)), "{t:?}");
        assert!(!tracker.is_live(res, 7), "{t:?} left the cap live");
    }
    for op in [ChanTypedOp::TxCloseTotalT, ChanTypedOp::RxCloseTotalT] {
        let msg = Type::I64;
        let res = chan_typed_input_types(op, &msg)
            .into_iter()
            .map(|t| match t {
                Type::Cap(r) => r,
                other => panic!("{other:?}"),
            })
            .next()
            .unwrap();
        let mut tracker = TokenTracker::new();
        tracker.mint_live(res.clone(), 9);
        let cap = Value::Cap {
            resource: res.clone(),
            token_id: 9,
        };
        let outs = eval_chan_typed(op, &msg, &[cap], &mut host, &mut tracker).unwrap();
        assert!(matches!(outs[0], Value::Bool(false)));
        assert!(matches!(outs[1], Value::I64(EIO)));
        assert!(!tracker.is_live(res, 9), "{op:?} left the cap live");
    }
}

#[test]
fn conn_close_over_a_live_tls_tears_the_session_down_and_answers_ebusy() {
    use binaric_crypto_rt::tls::{TlsConfig, TlsSession};
    use std::net::TcpListener;

    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "binaric test ca");
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::new(ca_params, ca_key);
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .unwrap()
        .signed_by(&leaf_key, &issuer)
        .unwrap();
    let (cert_pem, key_pem, ca_pem) = (leaf.pem(), leaf_key.serialize_pem(), ca.pem());

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut cfg = TlsConfig::new();
        cfg.set_identity_pem(cert_pem.as_bytes(), key_pem.as_bytes())
            .unwrap();
        let mut s = TlsSession::server(&cfg.server_config().unwrap()).unwrap();
        s.handshake(&mut sock).unwrap();
        // The client tears down without close_notify; whatever it sends or not, finish.
        let _ = s.read(&mut sock, 8);
    });

    let mut host = OsHost::new()
        .with_tls_ca_pem_bytes(ca_pem.as_bytes())
        .unwrap();
    let (net, conn, tls) = (1u64, 2u64, 3u64);
    let _ = net;
    assert_eq!(
        host.net_connect(1, b"127.0.0.1", i64::from(port), conn),
        (true, 0)
    );
    assert_eq!(host.tls_connect(conn, b"localhost", tls), (true, 0));
    assert_eq!(host.live_handles().conns, 1);
    assert_eq!(host.live_handles().tls_sessions, 1);

    // conn_close/2 with a live Tls: the session is torn down, the Conn is released, EBUSY.
    assert_eq!(host.cap_close_total(ResourceId::Conn, conn), (false, EBUSY));
    let h = host.live_handles();
    assert_eq!((h.conns, h.tls_sessions), (0, 0), "{h:?}");
    // Later tls_* on that Tls fail with EPIPE.
    assert_eq!(host.tls_write(tls, b"x"), (false, EPIPE));
    let (ok, data, err) = host.tls_read(tls, 8);
    assert!((ok, data.len(), err) == (false, 0, EPIPE));
    // tls_close/2 still consumes it, and nothing is left.
    assert_eq!(host.cap_close_total(ResourceId::Tls, tls), (true, 0));
    assert_eq!(host.live_handles(), Default::default());
    server.join().unwrap();

    // Without a live Tls conn_close/2 is a plain close; /1 on the busy Conn still keeps it.
    let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let p2 = l2.local_addr().unwrap().port();
    let mut plain = OsHost::new();
    assert_eq!(
        plain.net_connect(1, b"127.0.0.1", i64::from(p2), 5),
        (true, 0)
    );
    assert_eq!(plain.cap_close_total(ResourceId::Conn, 5), (true, 0));
    assert_eq!(plain.live_handles().conns, 0);
}

// ---------------------------------------------------------------------------------------------
// engines: streams, bytes / typed / carrying channels
// ---------------------------------------------------------------------------------------------

#[test]
fn stream_total_closes_agree_on_interp_birc_embed_and_native() {
    let dir = TempDir::new("stream_close");
    for (res, name, close) in [
        (ResourceId::Stdout, "stdout", "stream_close/2"),
        (ResourceId::Stdin, "stdin", "stdin_close/2"),
        (ResourceId::Stderr, "stderr", "stderr_close/2"),
    ] {
        let src = format!(
            r#"(program [io] ((%c (cap {name}))) -> (bool i64)
  ((%ok %err) (bedrock {close} %c))
  (results %ok %err))"#
        );
        let prog = commit(&src);
        let img = compile_to_bytecode(&prog);
        let elf = build_elf(&dir, name, &prog, &EmptyResolver);
        let eres = match res {
            ResourceId::Stdout => EmbedResourceId::Stdout,
            ResourceId::Stdin => EmbedResourceId::Stdin,
            _ => EmbedResourceId::Stderr,
        };
        for failing in [false, true] {
            let want = if failing {
                vec![HostResult::Bool(false), HostResult::I64(EIO)]
            } else {
                vec![HostResult::Bool(true), HostResult::I64(0)]
            };
            let mut set = BTreeSet::new();
            if failing {
                set.insert(res.clone());
            }
            let mut hi = RecordingHost {
                fail_close_resources: set.clone(),
                ..Default::default()
            };
            let ri = exec_with_resolver(
                &prog,
                vec![HostArg::Cap(res.clone())],
                &mut hi,
                &EmptyResolver,
                10_000,
            )
            .unwrap();
            assert_eq!(ri, want, "{name} failing={failing}");
            // Released even on failure: the host saw the close.
            assert_eq!(hi.closed_tokens.len(), 1, "{name}");
            let mut hb = RecordingHost {
                fail_close_resources: set,
                ..Default::default()
            };
            let rb = vm_exec(
                &img,
                vec![HostArg::Cap(res.clone())],
                &mut hb,
                &EmptyResolver,
                10_000,
            )
            .unwrap();
            assert_eq!(rb, want);
            assert_eq!(hb.closed_tokens.len(), 1);
            let mut he = EmbedProbe::new(failing);
            let re = run_embed(&prog, &[EmbedHostArg::Cap(eres)], &mut he);
            assert_eq!(re, want, "embed {name} failing={failing}");
            assert_eq!(he.total_calls.len(), 1, "embed called cap_close_total once");
            assert_eq!(he.plain_calls, 0, "embed must not use the /1 close");
            let lines = run_elf(
                &elf,
                &[("BINARIC_FAIL_CLOSE", if failing { name } else { "" })],
            );
            assert_eq!(lines, cli_lines(&want), "native {name} failing={failing}");
        }
    }
}

const BYTES_CHAN_SRC: &str = r#"(program [sched] ((%s (cap sched))) -> ((cap sched) bool i64 bool i64)
  ((%s1 %ch) (bedrock chan_new %s))
  ((%a %b %c %d)
    (match %ch
      (arm 0 (%tx %rx)
        ((%tok %terr) (bedrock tx_close/2 %tx))
        ((%rok %rerr) (bedrock rx_close/2 %rx))
        (results %tok %terr %rok %rerr))
      (arm 1 (%e)
        (%f (const bool false))
        (%z (const i64 0))
        (results %f %e %f %z))))
  (results %s1 %a %b %c %d))"#;

const TYPED_CHAN_SRC: &str = r#"(program [sched] ((%s (cap sched))) -> ((cap sched) bool i64 bool i64)
  ((%s1 %ch) (typed chan_new_t i64 %s))
  ((%a %b %c %d)
    (match %ch
      (arm 0 (%tx %rx)
        ((%tok %terr) (typed tx_close_t/2 i64 %tx))
        ((%rok %rerr) (typed rx_close_t/2 i64 %rx))
        (results %tok %terr %rok %rerr))
      (arm 1 (%e)
        (%f (const bool false))
        (%z (const i64 0))
        (results %f %e %f %z))))
  (results %s1 %a %b %c %d))"#;

fn carry_chan_src(kind: &str) -> String {
    BYTES_CHAN_SRC
        .replace("chan_new ", &format!("chan_new_{kind} "))
        .replace("tx_close/2", &format!("tx_close_{kind}/2"))
        .replace("rx_close/2", &format!("rx_close_{kind}/2"))
}

/// Runs a channel program on the interpreter (RecordingHost and OsHost), the BIRC VM and the
/// embedded VM; every engine must answer `(sched, true, 0, true, 0)` and leave no end open.
fn channel_close_on_every_engine(label: &str, src: &str) {
    let prog = commit(src);
    let want = vec![
        HostResult::Cap(ResourceId::Sched),
        HostResult::Bool(true),
        HostResult::I64(0),
        HostResult::Bool(true),
        HostResult::I64(0),
    ];
    let args = || vec![HostArg::Cap(ResourceId::Sched)];

    let mut hi = RecordingHost::default();
    let ri = exec_with_resolver(&prog, args(), &mut hi, &EmptyResolver, 50_000)
        .unwrap_or_else(|e| panic!("{label}: interp: {e}"));
    assert_eq!(ri, want, "{label}: interp");

    let img = compile_to_bytecode(&prog);
    let mut hb = RecordingHost::default();
    let rb = vm_exec(&img, args(), &mut hb, &EmptyResolver, 50_000)
        .unwrap_or_else(|e| panic!("{label}: birc: {e}"));
    assert_eq!(rb, want, "{label}: birc");

    let mut ho = OsHost::new();
    let ro = exec_with_resolver(&prog, args(), &mut ho, &EmptyResolver, 50_000)
        .unwrap_or_else(|e| panic!("{label}: oshost: {e}"));
    assert_eq!(ro, want, "{label}: oshost interp");
    let h = ho.live_handles();
    assert_eq!(
        (h.tx_ends, h.rx_ends),
        (0, 0),
        "{label}: OsHost leaked an end"
    );
    let mut hob = OsHost::new();
    let rob = vm_exec(&img, args(), &mut hob, &EmptyResolver, 50_000)
        .unwrap_or_else(|e| panic!("{label}: oshost birc: {e}"));
    assert_eq!(rob, want, "{label}: oshost birc");
    let h = hob.live_handles();
    assert_eq!(
        (h.tx_ends, h.rx_ends),
        (0, 0),
        "{label}: OsHost birc leaked an end"
    );

    let mut he = EmbedProbe::new(false);
    let re = run_embed(&prog, &[EmbedHostArg::Cap(EmbedResourceId::Sched)], &mut he);
    assert_eq!(re, want, "{label}: embed");
    // Channel ends are the VM's own: they never reach the host.
    assert!(he.total_calls.is_empty() && he.plain_calls == 0, "{label}");
}

#[test]
fn bytes_channel_total_closes_agree_on_every_engine() {
    channel_close_on_every_engine("tx_close/2 rx_close/2", BYTES_CHAN_SRC);
}

#[test]
fn typed_channel_total_closes_agree_on_every_engine() {
    channel_close_on_every_engine("tx_close_t/2 rx_close_t/2", TYPED_CHAN_SRC);
}

#[test]
fn carrying_channel_total_closes_agree_on_every_engine() {
    for kind in ["conn", "listener", "file", "child", "tx", "rx"] {
        channel_close_on_every_engine(&format!("tx_close_{kind}/2"), &carry_chan_src(kind));
    }
}

#[test]
fn old_images_decode_identically_and_new_ops_stay_above_109() {
    // A /1 program still compiles to the /1 op, byte for byte as before the append.
    let prog = commit(include_str!("../tools/skill/fixtures/close_stdout.sexpr"));
    let img = compile_to_bytecode(&prog);
    let again = binaric::bytecode::BytecodeImage::from_bytes(&img.to_bytes()).expect("decodes");
    assert_eq!(again.to_bytes(), img.to_bytes());
    let exec = img.to_exec_bytes();
    // The only bedrock op in that image is `stream_close` = 1: [31 (BedrockExt), 1, ...].
    assert!(exec.windows(2).any(|w| w == [31, 1]));
    // A /2 program uses op 110 and decodes back to /2.
    let total = commit(
        r#"(program [io] ((%out (cap stdout))) -> (bool i64)
  ((%ok %err) (bedrock stream_close/2 %out))
  (results %ok %err))"#,
    );
    let timg = compile_to_bytecode(&total);
    let texec = timg.to_exec_bytes();
    assert!(texec.windows(2).any(|w| w == [31, 110]));
    let tback = binaric::bytecode::BytecodeImage::from_bytes(&timg.to_bytes()).expect("decodes");
    assert_eq!(tback.to_bytes(), timg.to_bytes());
}

// ---------------------------------------------------------------------------------------------
// export
// ---------------------------------------------------------------------------------------------

#[test]
fn total_close_nodes_round_trip_through_sexpr_canonical_bytes_and_json() {
    let srcs = [
        r#"(program [io] ((%out (cap stdout))) -> (bool i64)
  ((%ok %err) (bedrock stream_close/2 %out))
  (results %ok %err))"#
            .to_string(),
        TYPED_CHAN_SRC.to_string(),
        BYTES_CHAN_SRC.to_string(),
        carry_chan_src("file"),
        KEY_ERR_SRC.to_string(),
    ];
    for src in &srcs {
        let a = commit(src);
        let printed = print_program(&a.program);
        assert!(
            printed.contains("/2"),
            "printed form lost the /2:\n{printed}"
        );
        let b = commit(&printed);
        assert_eq!(
            a.hash, b.hash,
            "sexpr round trip moved the hash:\n{printed}"
        );
        let decoded =
            decode_and_verify_canonical(HASH_FORMAT_VERSION, &a.canonical_bytes).expect("decodes");
        assert_eq!(decoded.hash, a.hash);
    }
    // The JSON view carries the law and the typed id.
    let typed = commit(TYPED_CHAN_SRC);
    let json = serde_json::to_string(&binaric::graph_json::from_committed(&typed, None)).unwrap();
    assert!(json.contains("destroy_total(tx_t)"), "{json}");
    assert!(json.contains("binaric.chan.tx_close_t/2#"), "{json}");
    let plain = commit(&srcs[0]);
    let json = serde_json::to_string(&binaric::graph_json::from_committed(&plain, None)).unwrap();
    assert!(json.contains("destroy_total(stdout)"), "{json}");
    assert!(json.contains("binaric.stream.close/2"), "{json}");
}

#[test]
fn batch_scripts_and_the_session_editor_accept_total_names() {
    use binaric::batch::apply_batch_script;
    use binaric::edit::Editor;

    let mut editor = Editor::new(
        EffectMask::IO,
        vec![Type::Cap(ResourceId::Stdout)],
        vec![Type::Bool, Type::I64],
    );
    let script = r#"
        splice-hole r0.res0 bedrock stream_close/2 -> $c
        wire r0.a0 $c.in0
        wire $c.out1 r0.res1
        commit
    "#;
    let report = apply_batch_script(&mut editor, script).expect("batch with a /2 name");
    let committed = report.committed.expect("committed");
    let direct = commit(
        r#"(program [io] ((%out (cap stdout))) -> (bool i64)
  ((%ok %err) (bedrock stream_close/2 %out))
  (results %ok %err))"#,
    );
    assert_eq!(
        committed.hash, direct.hash,
        "batch and sexpr build the same graph"
    );
}
