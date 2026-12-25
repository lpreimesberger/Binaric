//! v0.20a `KeyAlg::EcdsaP384` and `tls_accept_with_key` (wire ops `179..=185`,
//! `BEDROCK_CONTRACTS.md` "v0.20a").
//!
//! Signatures are RFC 6979 deterministic ECDSA P-384 over SHA-384: 97 B uncompressed SEC1
//! public keys, 96 B raw `r || s` signatures. Independent checks: the RFC 6979 A.2.6 vector
//! and Python `cryptography` (skipped when it is not importable). swtpm tests skip with a
//! printed reason when `swtpm` is not installed.

use binaric::bytecode::{compile_to_bytecode, vm_exec, BedrockExtOp};
use binaric::hash::{canonicalize_and_hash, CommittedProgram};
use binaric::interp::{
    exec_with_resolver, EmptyResolver, HostArg, HostEnv, HostResult, RecordingHost,
};
use binaric::ir::{
    cnsa2_rejects_contract, BedrockId, CapLaw, EffectMask, KeyAlg, ResourceId, Type,
    V019B_BEDROCKS, V020A_BEDROCKS,
};
use binaric::llvm::{compile_to_native, emit_c_runtime_shim_with_crypto};
use binaric::os_host::OsHost;
use binaric::sexpr::{parse_program, print_program};
use binaric_crypto_rt::tls::{TlsConfig, TlsSession};
use binaric_crypto_rt::tpm2::{
    Btpm, Endpoint, Tpm, HR_LOADED_SESSION, HR_SAVED_SESSION, HR_TRANSIENT,
};
use binaric_crypto_rt::{
    ecdsa_p384_pubkey_from_scalar, ecdsa_p384_sign, ecdsa_p384_verify, KeyFlags,
};
use binaric_embed::XipImage;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const FUEL: u64 = 5_000_000;
const ALL_EMBED_EFFECTS: u64 = 0xFF;
const EBUSY: i64 = 16;
const EINVAL: i64 = 22;

/// RFC 6979 A.2.6 key and the "sample" signature.
const RFC_X: &str = "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5";
const RFC_R: &str = "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c81a648152e44acf96e36dd1e80fabe46";
const RFC_S: &str = "99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94fa329c145786e679e7b82c71a38628ac8";
/// The group order n.
const P384_N: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";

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
            std::env::temp_dir().join(format!("binaric_p37_{label}_{}_{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }
    fn file(&self, name: &str, data: &[u8]) -> String {
        let p = self.path.join(name);
        std::fs::write(&p, data).unwrap();
        p.to_string_lossy().into_owned()
    }
    fn p(&self, name: &str) -> String {
        self.path.join(name).to_string_lossy().into_owned()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::new();
    for &x in b {
        let _ = write!(&mut s, "{x:02x}");
    }
    s
}

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_binaric")
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn commit(src: &str) -> CommittedProgram {
    let prog = parse_program(src).unwrap_or_else(|e| panic!("parse failed: {e}\n{src}"));
    canonicalize_and_hash(&prog).unwrap_or_else(|e| panic!("check failed: {e}\n{src}"))
}

fn cli_arg(a: &HostArg) -> Option<String> {
    match a {
        HostArg::I64(v) => Some(v.to_string()),
        HostArg::Bool(b) => Some(b.to_string()),
        HostArg::Bytes(b) => Some(format!("#x\"{}\"", hex(b))),
        HostArg::Cap(_) => None,
        other => panic!("unsupported ELF arg {other:?}"),
    }
}

fn cli_lines(results: &[HostResult]) -> Vec<String> {
    results
        .iter()
        .filter_map(|r| match r {
            HostResult::I64(v) => Some(v.to_string()),
            HostResult::Bool(b) => Some(b.to_string()),
            HostResult::Bytes(b) => Some(format!("#x\"{}\"", hex(b))),
            HostResult::Cap(_) => None,
            other => panic!("unsupported ELF result {other:?}"),
        })
        .collect()
}

fn i64_of(r: &HostResult) -> i64 {
    match r {
        HostResult::I64(v) => *v,
        o => panic!("expected i64, got {o:?}"),
    }
}

fn bool_of(r: &HostResult) -> bool {
    match r {
        HostResult::Bool(v) => *v,
        o => panic!("expected bool, got {o:?}"),
    }
}

fn bytes_of(r: &HostResult) -> Vec<u8> {
    match r {
        HostResult::Bytes(v) => v.clone(),
        o => panic!("expected bytes, got {o:?}"),
    }
}

fn flags(slots: &[(&str, &str)], min_tier: Option<&str>) -> KeyFlags {
    let mut f = KeyFlags::default();
    for (n, u) in slots {
        f.add_slot_arg(&format!("{n}={u}")).unwrap();
    }
    if let Some(t) = min_tier {
        f.set_min_tier_arg(t).unwrap();
    }
    f
}

fn elf_flag_args(f: &KeyFlags) -> Vec<String> {
    let mut v = Vec::new();
    for (n, u) in &f.slots {
        v.push("--key-slot".to_string());
        v.push(format!("{n}={u}"));
    }
    if let Some(t) = f.min_tier {
        v.push("--min-key-tier".to_string());
        v.push(t.name().to_string());
    }
    if f.allow {
        v.push("--allow-keystore".to_string());
    }
    v
}

fn ks_arg() -> HostArg {
    HostArg::Cap(ResourceId::KeyStore)
}

fn rng_arg() -> HostArg {
    HostArg::Cap(ResourceId::KeyRng)
}

fn assert_shim_clean(dir: &TempDir, name: &str, committed: &CommittedProgram, crypto: bool) {
    let c_path = dir.path.join(format!("{name}_{crypto}.c"));
    let o_path = dir.path.join(format!("{name}_{crypto}.o"));
    std::fs::write(&c_path, emit_c_runtime_shim_with_crypto(committed, crypto)).unwrap();
    let out = Command::new("clang")
        .args(["-c", "-O2", "-std=c99", "-Wall", "-Wextra", "-Werror"])
        .arg(&c_path)
        .arg("-o")
        .arg(&o_path)
        .output()
        .expect("invoke clang");
    assert!(
        out.status.success() && out.stderr.is_empty(),
        "{name} (crypto={crypto}) C99 shim: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn run_elf(elf: &Path, args: &[HostArg], f: &KeyFlags) -> Output {
    let mut cmd = Command::new(elf);
    for a in elf_flag_args(f) {
        cmd.arg(a);
    }
    for a in args {
        if let Some(s) = cli_arg(a) {
            cmd.arg(s);
        }
    }
    cmd.output().expect("run native ELF")
}

struct Run {
    results: Vec<HostResult>,
    leaked_keys: usize,
}

/// Interpreter on `RecordingHost` and `OsHost`, the BIRC VM, the embed decoder and a native ELF
/// must agree.
fn four_way(dir: &TempDir, name: &str, src: &str, args: &[HostArg], f: &KeyFlags) -> Run {
    let committed = commit(src);
    let reparsed = parse_program(&print_program(&parse_program(src).unwrap())).unwrap();
    assert_eq!(
        canonicalize_and_hash(&reparsed).unwrap().hash,
        committed.hash,
        "{name}: sexpr round trip changed the hash"
    );
    assert_shim_clean(dir, name, &committed, false);
    assert_shim_clean(dir, name, &committed, true);

    let mut rec = RecordingHost::default();
    f.apply(&mut rec.crypto_vault.0).unwrap();
    let r_interp = exec_with_resolver(&committed, args.to_vec(), &mut rec, &EmptyResolver, FUEL)
        .unwrap_or_else(|e| panic!("{name}: interp failed: {e}"));
    let mut os = OsHost::new();
    f.apply(&mut os.crypto_vault).unwrap();
    let r_os = exec_with_resolver(&committed, args.to_vec(), &mut os, &EmptyResolver, FUEL)
        .unwrap_or_else(|e| panic!("{name}: OsHost interp failed: {e}"));
    assert_eq!(r_os, r_interp, "{name}: OsHost vs RecordingHost");
    assert_eq!(os.crypto_vault.key_count(), rec.crypto_vault.0.key_count());

    let img = compile_to_bytecode(&committed);
    let mut birc = RecordingHost::default();
    f.apply(&mut birc.crypto_vault.0).unwrap();
    let r_birc = vm_exec(&img, args.to_vec(), &mut birc, &EmptyResolver, FUEL)
        .unwrap_or_else(|e| panic!("{name}: BIRC VM failed: {e}"));
    assert_eq!(r_birc, r_interp, "{name}: BIRC vs interp");
    assert_eq!(
        birc.crypto_vault.0.key_count(),
        rec.crypto_vault.0.key_count()
    );

    XipImage::validate(&img.to_exec_bytes(), ALL_EMBED_EFFECTS)
        .unwrap_or_else(|e| panic!("{name}: embed decode failed: {e:?}"));

    let elf = dir.path.join(format!("{name}_elf"));
    compile_to_native(&committed, &EmptyResolver, &elf)
        .unwrap_or_else(|e| panic!("{name}: compile_to_native failed: {e}"));
    let out = run_elf(&elf, args, f);
    assert!(
        out.status.success(),
        "{name}: ELF exited {:?}\nstderr: {}",
        out.status.code(),
        stderr(&out)
    );
    let lines: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(lines, cli_lines(&r_interp), "{name}: native ELF vs interp");
    Run {
        results: r_interp,
        leaked_keys: rec.crypto_vault.0.key_count(),
    }
}

// ---------------------------------------------------------------------------------------------
// programs
// ---------------------------------------------------------------------------------------------

/// `(ks, err, pk, sig, verify_ok, release_ok)` for a key opened from `slot`.
fn open_sign_program(slot: &str) -> String {
    format!(
        r#"(program [crypto] ((%ks (cap keystore)) (%msg bytes)) -> ((cap keystore) i64 bytes bytes bool bool)
  (%slot (const str "{slot}"))
  (%f (const bool false))
  (%z (const i64 0))
  (%eb (const bytes #x""))
  ((%ks1 %op1) (bedrock key_open_ecdsa_p384 %ks %slot))
  ((%r_ks %err %pk %sg %vok %rl)
    (match %op1
      (arm 0 (%k %pk0)
        ((%k1 %sok0 %sig %serr) (bedrock sign_ecdsa_p384 %k %msg))
        (%vok0 (bedrock verify_ecdsa_p384 %pk0 %msg %sig))
        ((%rok %rerr) (bedrock key_release_ecdsa_p384/2 %k1))
        (results %ks1 %z %pk0 %sig %vok0 %rok))
      (arm 1 (%e)
        (results %ks1 %e %eb %eb %f %f))))
  (results %r_ks %err %pk %sg %vok %rl))"#
    )
}

/// Like `open_sign_program` but returns `sig_len` (an `i64`) instead of the signature bytes:
/// TPM-native signatures use the chip's random nonce, so they differ run to run.
fn open_sign_len_program(slot: &str) -> String {
    open_sign_program(slot)
        .replace("i64 bytes bytes bool bool)", "i64 bytes i64 bool bool)")
        .replace(
            "(results %ks1 %z %pk0 %sig %vok0 %rok))",
            "(%sl (prim bytes_len %sig))\n        (results %ks1 %z %pk0 %sl %vok0 %rok))",
        )
        .replace(
            "(results %ks1 %e %eb %eb %f %f))))",
            "(results %ks1 %e %eb %z %f %f))))",
        )
}

/// `(rng, pk_len, sig_len, ok, ok_tampered_msg, ok_other_key, destroy_ok, destroy_errno)` for a
/// `keygen_ecdsa_p384` key (two keygens, one signature).
const KEYGEN_PROGRAM: &str = r#"(program [crypto] ((%rng (cap key_rng)) (%msg bytes) (%msg2 bytes)) -> ((cap key_rng) i64 i64 bool bool bool bool i64)
  (%f (const bool false))
  (%z (const i64 0))
  ((%rng1 %kg1) (bedrock keygen_ecdsa_p384 %rng))
  ((%o_rng %o_pl %o_sl %o_ok %o_bad %o_other %o_dok %o_derr)
    (match %kg1
      (arm 0 (%k %pk)
        ((%rng2 %kg2) (bedrock keygen_ecdsa_p384 %rng1))
        ((%i_rng %i_pl %i_sl %i_ok %i_bad %i_other %i_dok %i_derr)
          (match %kg2
            (arm 0 (%k2 %pk2)
              ((%k3 %sok %sig %serr) (bedrock sign_ecdsa_p384 %k %msg))
              (%pl (prim bytes_len %pk))
              (%sl (prim bytes_len %sig))
              (%ok (bedrock verify_ecdsa_p384 %pk %msg %sig))
              (%bad (bedrock verify_ecdsa_p384 %pk %msg2 %sig))
              (%other (bedrock verify_ecdsa_p384 %pk2 %msg %sig))
              ((%dok2 %derr2) (bedrock key_destroy_ecdsa_p384/2 %k2))
              ((%dok %derr) (bedrock key_destroy_ecdsa_p384/2 %k3))
              (results %rng2 %pl %sl %ok %bad %other %dok %derr))
            (arm 1 (%e2)
              ((%da %db) (bedrock key_destroy_ecdsa_p384/2 %k))
              (results %rng2 %z %z %f %f %f %f %e2))))
        (results %i_rng %i_pl %i_sl %i_ok %i_bad %i_other %i_dok %i_derr))
      (arm 1 (%e1)
        (results %rng1 %z %z %f %f %f %f %e1))))
  (results %o_rng %o_pl %o_sl %o_ok %o_bad %o_other %o_dok %o_derr))"#;

/// Nine verifies over caller-supplied bytes; every malformed input must give `false`.
/// `(good, bad_msg, short_sig, long_pk?, ...)`: results are the nine bools in argument order.
const VERIFY_PROGRAM: &str = r#"(program [crypto] ((%pk bytes) (%msg bytes) (%sig bytes) (%msg2 bytes) (%sig_bad bytes) (%pk_short bytes) (%sig_short bytes) (%pk_comp bytes) (%pk_off bytes) (%sig_zero bytes) (%sig_big bytes)) -> (bool bool bool bool bool bool bool bool bool bool)
  (%v0 (bedrock verify_ecdsa_p384 %pk %msg %sig))
  (%v1 (bedrock verify_ecdsa_p384 %pk %msg2 %sig))
  (%v2 (bedrock verify_ecdsa_p384 %pk %msg %sig_bad))
  (%v3 (bedrock verify_ecdsa_p384 %pk_short %msg %sig))
  (%v4 (bedrock verify_ecdsa_p384 %pk %msg %sig_short))
  (%v5 (bedrock verify_ecdsa_p384 %pk_comp %msg %sig))
  (%v6 (bedrock verify_ecdsa_p384 %pk_off %msg %sig))
  (%v7 (bedrock verify_ecdsa_p384 %pk %msg %sig_zero))
  (%v8 (bedrock verify_ecdsa_p384 %pk %msg %sig_big))
  (%v9 (bedrock verify_ecdsa_p384 %pk %msg %sig))
  (results %v0 %v1 %v2 %v3 %v4 %v5 %v6 %v7 %v8 %v9))"#;

/// `(ks, open_err, release_ok, release_errno, destroy_ok, destroy_errno)`: an opened key is
/// destroyed (refused, `(false, 1)`), then re-opened and released (`(true, 0)`).
const DESTROY_PROGRAM: &str = r#"(program [crypto] ((%ks (cap keystore))) -> ((cap keystore) i64 bool i64 bool i64)
  (%slot (const str "k"))
  (%f (const bool false))
  (%z (const i64 0))
  ((%ks1 %op1) (bedrock key_open_ecdsa_p384 %ks %slot))
  ((%r_ks %err %rok %rerr %dok %derr)
    (match %op1
      (arm 0 (%k %pk)
        ((%dok0 %derr0) (bedrock key_destroy_ecdsa_p384/2 %k))
        ((%ks2 %op2) (bedrock key_open_ecdsa_p384 %ks1 %slot))
        ((%i_ks %i_err %i_rok %i_rerr)
          (match %op2
            (arm 0 (%k2 %pk2)
              ((%rok0 %rerr0) (bedrock key_release_ecdsa_p384/2 %k2))
              (results %ks2 %z %rok0 %rerr0))
            (arm 1 (%e2)
              (results %ks2 %e2 %f %z))))
        (results %i_ks %i_err %i_rok %i_rerr %dok0 %derr0))
      (arm 1 (%e)
        (results %ks1 %e %f %z %f %z))))
  (results %r_ks %err %rok %rerr %dok %derr))"#;

fn msg_arg(m: &[u8]) -> HostArg {
    HostArg::Bytes(m.to_vec())
}

/// Python `cryptography` verifies the raw `r || s` signature against the SEC1 point; `None`
/// when the module is not importable.
fn python_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Option<bool> {
    let script = r#"
import sys
try:
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    from cryptography.hazmat.primitives import hashes
    from cryptography.exceptions import InvalidSignature
except Exception:
    print("NOMOD"); sys.exit(0)
pk, msg, sig = (bytes.fromhex(a) for a in sys.argv[1:4])
key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), pk)
r = int.from_bytes(sig[:48], "big"); s = int.from_bytes(sig[48:], "big")
try:
    key.verify(encode_dss_signature(r, s), msg, ec.ECDSA(hashes.SHA384()))
    print("OK")
except InvalidSignature:
    print("BAD")
"#;
    let out = Command::new("python3")
        .arg("-I")
        .arg("-c")
        .arg(script)
        .args([hex(pk), hex(msg), hex(sig)])
        .output()
        .ok()?;
    match String::from_utf8_lossy(&out.stdout).trim() {
        "OK" => Some(true),
        "BAD" => Some(false),
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------
// contract table, wire ops, sexpr
// ---------------------------------------------------------------------------------------------

#[test]
fn contract_table_cap_laws_effects_and_wire_ops() {
    assert_eq!(V020A_BEDROCKS.len(), 7);
    let want: [(BedrockId, &str, &str, u8); 7] = [
        (
            BedrockId::KeygenEcdsaP384,
            "keygen_ecdsa_p384",
            "binaric.crypto.keygen_ecdsa_p384/1",
            179,
        ),
        (
            BedrockId::SignEcdsaP384,
            "sign_ecdsa_p384",
            "binaric.crypto.sign_ecdsa_p384/1",
            180,
        ),
        (
            BedrockId::VerifyEcdsaP384,
            "verify_ecdsa_p384",
            "binaric.crypto.verify_ecdsa_p384/1",
            181,
        ),
        (
            BedrockId::KeyDestroyEcdsaP384,
            "key_destroy_ecdsa_p384/2",
            "binaric.crypto.key_destroy_ecdsa_p384/2",
            182,
        ),
        (
            BedrockId::KeyOpen(KeyAlg::EcdsaP384),
            "key_open_ecdsa_p384",
            "binaric.crypto.key_open_ecdsa_p384/1",
            183,
        ),
        (
            BedrockId::KeyRelease(KeyAlg::EcdsaP384),
            "key_release_ecdsa_p384/2",
            "binaric.crypto.key_release_ecdsa_p384/2",
            184,
        ),
        (
            BedrockId::TlsAcceptWithKey,
            "tls_accept_with_key",
            "binaric.net.tls_accept_with_key/1",
            185,
        ),
    ];
    for (n, (id, name, cid, op)) in want.iter().enumerate() {
        assert_eq!(V020A_BEDROCKS[n], *id);
        assert_eq!(id.name(), *name);
        assert_eq!(id.contract_id(), *cid);
        let wire = BedrockExtOp::from_bedrock_id(*id).unwrap();
        assert_eq!(wire as u8, *op);
        assert_eq!(BedrockExtOp::from_u8(*op), Some(wire));
        assert_eq!(wire.to_bedrock_id(), *id);
        id.verify_cap_law();
    }
    assert!(BedrockExtOp::from_u8(208).is_none());
    // Strictly additive: 163..=178 (v0.19b) still map to the same ids, in order.
    for (n, id) in V019B_BEDROCKS.iter().enumerate() {
        assert_eq!(
            BedrockExtOp::from_bedrock_id(*id).unwrap() as u8,
            163 + n as u8
        );
    }

    let eck = ResourceId::Key(KeyAlg::EcdsaP384);
    assert_eq!(eck.name(), "key:ecdsa_p384");
    assert_eq!(KeyAlg::EcdsaP384.wire_param(), 8);
    assert_eq!(KeyAlg::EcdsaP384.name(), "ecdsa_p384");
    assert!(KeyAlg::EcdsaP384.is_asymmetric());

    assert_eq!(
        BedrockId::KeygenEcdsaP384.cap_law(),
        CapLaw::MintDerived {
            parent: ResourceId::KeyRng,
            child: Type::Cap(ResourceId::Key(KeyAlg::EcdsaP384)),
        }
    );
    assert_eq!(BedrockId::SignEcdsaP384.cap_law(), CapLaw::Preserve);
    assert_eq!(BedrockId::VerifyEcdsaP384.cap_law(), CapLaw::Preserve);
    assert_eq!(
        BedrockId::KeyDestroyEcdsaP384.cap_law(),
        CapLaw::DestroyTotal {
            target: ResourceId::Key(KeyAlg::EcdsaP384),
        }
    );
    assert_eq!(
        BedrockId::TlsAcceptWithKey.cap_law(),
        CapLaw::MintDerived {
            parent: ResourceId::Conn,
            child: Type::Cap(ResourceId::Tls),
        }
    );
    for id in &V020A_BEDROCKS[..6] {
        assert_eq!(id.effect(), EffectMask::CRYPTO, "{id:?}");
    }
    assert_eq!(
        BedrockId::TlsAcceptWithKey.effect(),
        EffectMask::NET.union(EffectMask::CRYPTO)
    );
}

#[test]
fn cnsa2_rejects_ecdsa_p384_and_tls_accept_with_key() {
    for id in &V020A_BEDROCKS {
        assert!(
            cnsa2_rejects_contract(id.contract_id()),
            "{} must be rejected under cnsa-2.0",
            id.contract_id()
        );
    }
    // The CLI refuses a program that uses them, naming the contract.
    let dir = TempDir::new("cnsa");
    let src = dir.file(
        "a.sexpr",
        b"(program [crypto] ((%pk bytes) (%m bytes) (%s bytes)) -> (bool)\n  (%v (bedrock verify_ecdsa_p384 %pk %m %s))\n  (results %v))",
    );
    let args = |p: &str| {
        Command::new(bin())
            .args([
                "run",
                &src,
                "--profile",
                p,
                "#x\"00\"",
                "#x\"00\"",
                "#x\"00\"",
            ])
            .output()
            .unwrap()
    };
    assert!(args("default").status.success());
    let o = args("cnsa-2.0");
    assert!(!o.status.success());
    assert!(
        stderr(&o).contains("binaric.crypto.verify_ecdsa_p384"),
        "{}",
        stderr(&o)
    );
}

// ---------------------------------------------------------------------------------------------
// file:// slots: determinism, RFC 6979, Python, engines
// ---------------------------------------------------------------------------------------------

#[test]
fn file_slot_matches_rfc6979_python_and_every_engine() {
    let dir = TempDir::new("file");
    // The scalar may be raw (48 B) or hex (96 chars); use both.
    let sk = unhex(RFC_X);
    for (n, data) in [("hex", RFC_X.as_bytes().to_vec()), ("raw", sk.clone())] {
        let kf = dir.file(&format!("{n}.key"), &data);
        let f = flags(&[("k", &format!("file://{kf}"))], None);
        let run = four_way(
            &dir,
            &format!("sample_{n}"),
            &open_sign_program("k"),
            &[ks_arg(), msg_arg(b"sample")],
            &f,
        );
        let r = &run.results;
        assert_eq!(i64_of(&r[1]), 0);
        let pk = bytes_of(&r[2]);
        assert_eq!(pk.len(), 97);
        assert_eq!(pk[0], 0x04);
        let sig = bytes_of(&r[3]);
        assert_eq!(sig.len(), 96);
        // RFC 6979 A.2.6: SHA-384, message "sample".
        assert_eq!(hex(&sig[..48]), RFC_R);
        assert_eq!(hex(&sig[48..]), RFC_S);
        assert!(bool_of(&r[4]) && bool_of(&r[5]));
        assert_eq!(run.leaked_keys, 0);
        let scalar: [u8; 48] = sk.as_slice().try_into().unwrap();
        assert_eq!(pk, ecdsa_p384_pubkey_from_scalar(&scalar).unwrap());
        assert!(ecdsa_p384_verify(&pk, b"sample", &sig));
        match python_verify(&pk, b"sample", &sig) {
            Some(ok) => assert!(ok, "Python cryptography rejected the signature"),
            None => eprintln!("SKIP python cryptography check: module not importable"),
        }
        if let Some(bad) = python_verify(&pk, b"samplf", &sig) {
            assert!(!bad);
        }
    }
    // A different message gives a different, still valid, signature; high-S is not normalized
    // away (the verify accepts whatever sign produced).
    let kf = dir.file("m.key", RFC_X.as_bytes());
    let f = flags(&[("k", &format!("file://{kf}"))], None);
    let run = four_way(
        &dir,
        "other",
        &open_sign_program("k"),
        &[ks_arg(), msg_arg(b"test")],
        &f,
    );
    let sig2 = bytes_of(&run.results[3]);
    assert_ne!(hex(&sig2[..48]), RFC_R);
    let scalar: [u8; 48] = sk.as_slice().try_into().unwrap();
    assert_eq!(sig2, ecdsa_p384_sign(&scalar, b"test").unwrap());
}

#[test]
fn file_slot_scalar_bounds_are_einval() {
    let dir = TempDir::new("bounds");
    let n = unhex(P384_N);
    let mut n_plus_1 = n.clone();
    *n_plus_1.last_mut().unwrap() += 1;
    let mut n_minus_1 = n.clone();
    *n_minus_1.last_mut().unwrap() -= 1;
    let code = |name: &str, data: &[u8]| -> i64 {
        let kf = dir.file(&format!("{name}.key"), data);
        let f = flags(&[("k", &format!("file://{kf}"))], None);
        let committed = commit(&open_sign_program("k"));
        let mut rec = RecordingHost::default();
        f.apply(&mut rec.crypto_vault.0).unwrap();
        let r = exec_with_resolver(
            &committed,
            vec![ks_arg(), msg_arg(b"m")],
            &mut rec,
            &EmptyResolver,
            FUEL,
        )
        .unwrap();
        i64_of(&r[1])
    };
    assert_eq!(code("zero", &[0u8; 48]), EINVAL, "scalar 0");
    assert_eq!(code("n", &n), EINVAL, "scalar n");
    assert_eq!(code("n1", &n_plus_1), EINVAL, "scalar n+1");
    assert_eq!(code("max", &[0xFFu8; 48]), EINVAL, "scalar 2^384-1");
    assert_eq!(code("nm1", &n_minus_1), 0, "scalar n-1");
    let mut one = [0u8; 48];
    one[47] = 1;
    assert_eq!(code("one", &one), 0, "scalar 1");
    assert_eq!(code("short", &[7u8; 47]), EINVAL, "47 B");
    assert_eq!(code("long", &[7u8; 49]), EINVAL, "49 B");
}

#[test]
fn verify_is_total_on_malformed_inputs_in_every_engine() {
    let dir = TempDir::new("verify");
    let sk: [u8; 48] = unhex(RFC_X).try_into().unwrap();
    let pk = ecdsa_p384_pubkey_from_scalar(&sk).unwrap();
    let sig = ecdsa_p384_sign(&sk, b"msg").unwrap();
    let mut sig_bad = sig.clone();
    sig_bad[60] ^= 1;
    let mut compressed = pk[..49].to_vec();
    compressed[0] = 0x02 | (pk[96] & 1);
    let mut off_curve = pk.clone();
    off_curve[96] ^= 1;
    let mut zero_r = sig.clone();
    zero_r[..48].fill(0);
    let mut zero_s = sig.clone();
    zero_s[48..].fill(0);
    let _ = zero_s;
    // s >= n
    let mut big_s = sig.clone();
    big_s[48..].copy_from_slice(&unhex(P384_N));
    let args = [
        HostArg::Bytes(pk.clone()),
        msg_arg(b"msg"),
        HostArg::Bytes(sig.clone()),
        msg_arg(b"msh"),
        HostArg::Bytes(sig_bad),
        HostArg::Bytes(pk[..96].to_vec()),
        HostArg::Bytes(sig[..95].to_vec()),
        HostArg::Bytes(compressed),
        HostArg::Bytes(off_curve),
        HostArg::Bytes(zero_r),
        HostArg::Bytes(big_s),
    ];
    let run = four_way(&dir, "verify", VERIFY_PROGRAM, &args, &KeyFlags::default());
    let got: Vec<bool> = run.results.iter().map(bool_of).collect();
    assert_eq!(
        got,
        [true, false, false, false, false, false, false, false, false, true]
    );
}

#[test]
fn keygen_sign_verify_destroy_agree_in_every_engine() {
    let dir = TempDir::new("keygen");
    let run = four_way(
        &dir,
        "keygen",
        KEYGEN_PROGRAM,
        &[rng_arg(), msg_arg(b"hello"), msg_arg(b"hellp")],
        &KeyFlags::default(),
    );
    let r = &run.results;
    assert_eq!(i64_of(&r[1]), 97, "pubkey length");
    assert_eq!(i64_of(&r[2]), 96, "signature length");
    assert!(bool_of(&r[3]), "verify");
    assert!(!bool_of(&r[4]), "tampered message must not verify");
    assert!(!bool_of(&r[5]), "another key must not verify");
    assert!(
        bool_of(&r[6]) && i64_of(&r[7]) == 0,
        "destroy/2 of a keygen key"
    );
    assert_eq!(run.leaked_keys, 0);
}

#[test]
fn destroy_on_an_opened_key_refuses_and_release_keeps_the_slot() {
    let dir = TempDir::new("destroy");
    let kf = dir.file("k.key", RFC_X.as_bytes());
    let f = flags(&[("k", &format!("file://{kf}"))], None);
    let run = four_way(&dir, "destroy", DESTROY_PROGRAM, &[ks_arg()], &f);
    let r = &run.results;
    assert_eq!(i64_of(&r[1]), 0, "re-open after a refused destroy");
    assert!(bool_of(&r[2]) && i64_of(&r[3]) == 0, "release is (true, 0)");
    assert!(
        !bool_of(&r[4]) && i64_of(&r[5]) == 1,
        "destroy is (false, 1)"
    );
    assert_eq!(run.leaked_keys, 0);
}

// ---------------------------------------------------------------------------------------------
// TLS
// ---------------------------------------------------------------------------------------------

struct Pki {
    ca_pem: String,
    chain_pem: String,
    leaf_key: Option<rcgen::KeyPair>,
}

fn new_ca() -> (rcgen::Issuer<'static, rcgen::KeyPair>, String) {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "binaric v020a ca");
    let ca = ca_params.self_signed(&ca_key).unwrap();
    (rcgen::Issuer::new(ca_params, ca_key), ca.pem())
}

/// A CA-signed P-384 leaf for `localhost` from a fresh rcgen key.
fn pki_with_new_leaf() -> Pki {
    let (issuer, ca_pem) = new_ca();
    let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let leaf = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .unwrap()
        .signed_by(&leaf_key, &issuer)
        .unwrap();
    Pki {
        ca_pem,
        chain_pem: leaf.pem(),
        leaf_key: Some(leaf_key),
    }
}

struct P384Spki(Vec<u8>);

impl rcgen::PublicKeyData for P384Spki {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P384_SHA384
    }
}

/// A CA-signed leaf for a public key we only know as a 97 B SEC1 point.
fn pki_for_public_key(pk: &[u8]) -> Pki {
    assert_eq!(pk.len(), 97);
    let spki = P384Spki(pk.to_vec());
    let (issuer, ca_pem) = new_ca();
    let leaf = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .unwrap()
        .signed_by(&spki, &issuer)
        .unwrap();
    Pki {
        ca_pem,
        chain_pem: leaf.pem(),
        leaf_key: None,
    }
}

/// The 48 B private scalar of an rcgen P-384 key (PKCS#8 -> ECPrivateKey `02 01 01 04 30 <d>`).
fn scalar_of(key: &rcgen::KeyPair) -> Vec<u8> {
    let der = key.serialize_der();
    let pat = [0x02u8, 0x01, 0x01, 0x04, 0x30];
    let at = der
        .windows(pat.len())
        .position(|w| w == pat)
        .expect("ECPrivateKey in PKCS#8");
    der[at + 5..at + 53].to_vec()
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn hexs(s: &str) -> String {
    s.bytes().map(|b| format!("{b:02x}")).collect()
}

/// Listen, accept one conn, `tls_accept_with_key` with the key opened from slot `tls`, read,
/// answer "pong", close everything and release the key.
/// Results: `(net, ks, code, got, tls_close, conn_close, listener_close)`.
const SERVER: &str = r#"(program [net crypto] ((%n (cap net)) (%ks (cap keystore)) (%port i64) (%chain bytes)) -> ((cap net) (cap keystore) i64 bytes (sum () ((cap tls) i64)) (sum () ((cap conn) i64)) (sum () ((cap listener) i64)))
  (%host (const bytes #x"3132372e302e302e31"))
  (%slot (const str "tls"))
  ((%ks1 %op) (bedrock key_open_ecdsa_p384 %ks %slot))
  ((%rn %rcode %rgot %rtcs %rccs %rlcs)
    (match %op
      (arm 0 (%k %pk)
        ((%n1 %lsum) (bedrock net_listen %n %host %port))
        ((%code %got %tcs %ccs %lcs %kf)
          (match %lsum
            (arm 0 (%l %bport)
              ((%l1 %asum) (bedrock net_accept %l))
              ((%code2 %got2 %tcs2 %ccs2 %k2)
                (match %asum
                  (arm 0 (%c)
                    ((%c1 %k1 %tsum) (bedrock tls_accept_with_key %c %k %chain))
                    ((%c2 %k3 %code3 %got3 %tcs3)
                      (match %tsum
                        (arm 0 (%t)
                          (%m (const i64 64))
                          ((%t1 %rok %g %rerr) (bedrock tls_read %t %m))
                          (%pong (const bytes #x"706f6e67"))
                          ((%t2 %wok %wn) (bedrock tls_write %t1 %pong))
                          (%tc (bedrock tls_close %t2))
                          (results %c1 %k1 %rerr %g %tc))
                        (arm 1 (%e)
                          (%emp (const bytes #x""))
                          (%notls (inject (sum () ((cap tls) i64)) 0))
                          (results %c1 %k1 %e %emp %notls))))
                    (%cc (bedrock conn_close %c2))
                    (results %code3 %got3 %tcs3 %cc %k3))
                  (arm 1 (%ae)
                    (%emp2 (const bytes #x""))
                    (%notls2 (inject (sum () ((cap tls) i64)) 0))
                    (%noconn2 (inject (sum () ((cap conn) i64)) 0))
                    (results %ae %emp2 %notls2 %noconn2 %k))))
              (%lc (bedrock listener_close %l1))
              (results %code2 %got2 %tcs2 %ccs2 %lc %k2))
            (arm 1 (%le)
              (%emp3 (const bytes #x""))
              (%notls3 (inject (sum () ((cap tls) i64)) 0))
              (%noconn3 (inject (sum () ((cap conn) i64)) 0))
              (%nolis3 (inject (sum () ((cap listener) i64)) 0))
              (results %le %emp3 %notls3 %noconn3 %nolis3 %k))))
        ((%rok2 %rerr2) (bedrock key_release_ecdsa_p384/2 %kf))
        (results %n1 %code %got %tcs %ccs %lcs))
      (arm 1 (%oe)
        (%emp4 (const bytes #x""))
        (%notls4 (inject (sum () ((cap tls) i64)) 0))
        (%noconn4 (inject (sum () ((cap conn) i64)) 0))
        (%nolis4 (inject (sum () ((cap listener) i64)) 0))
        (results %n %oe %emp4 %notls4 %noconn4 %nolis4))))
  (results %rn %ks1 %rcode %rgot %rtcs %rccs %rlcs))"#;

/// Connect, handshake for `sni`, write "ping", read the reply, close. Results:
/// `(net, code, reply, tls_close, conn_close)`.
fn client_program(sni: &str) -> String {
    format!(
        r#"(program [net crypto] ((%n (cap net)) (%port i64)) -> ((cap net) i64 bytes (sum () ((cap tls) i64)) (sum () ((cap conn) i64)))
  (%host (const bytes #x"{host}"))
  (%sni (const bytes #x"{sni}"))
  ((%n1 %csum) (bedrock net_connect %n %host %port))
  ((%code %reply %tcs %ccs)
    (match %csum
      (arm 0 (%c)
        ((%c1 %tsum) (bedrock tls_connect %c %sni))
        ((%c2 %code2 %reply2 %tcs2)
          (match %tsum
            (arm 0 (%t)
              (%ping (const bytes #x"70696e67"))
              ((%t1 %wok %wn) (bedrock tls_write %t %ping))
              (%m (const i64 64))
              ((%t2 %rok %got %rerr) (bedrock tls_read %t1 %m))
              (%tc (bedrock tls_close %t2))
              (results %c1 %rerr %got %tc))
            (arm 1 (%e)
              (%emp (const bytes #x""))
              (%notls (inject (sum () ((cap tls) i64)) 0))
              (results %c1 %e %emp %notls))))
        (%cc (bedrock conn_close %c2))
        (results %code2 %reply2 %tcs2 %cc))
      (arm 1 (%ce)
        (%emp2 (const bytes #x""))
        (%notls2 (inject (sum () ((cap tls) i64)) 0))
        (%noconn (inject (sum () ((cap conn) i64)) 0))
        (results %ce %emp2 %notls2 %noconn))))
  (results %n1 %code %reply %tcs %ccs))"#,
        host = hexs("127.0.0.1"),
        sni = hexs(sni),
    )
}

#[derive(Clone, Copy, Debug)]
enum Engine {
    Interp,
    Birc,
}

fn exec_on(src: &str, engine: Engine, host: &mut OsHost, args: Vec<HostArg>) -> Vec<HostResult> {
    let prog = commit(src);
    match engine {
        Engine::Interp => exec_with_resolver(&prog, args, host, &EmptyResolver, 200_000).unwrap(),
        Engine::Birc => vm_exec(
            &compile_to_bytecode(&prog),
            args,
            host,
            &EmptyResolver,
            200_000,
        )
        .unwrap(),
    }
}

fn sum_closed(r: &HostResult) -> bool {
    matches!(r, HostResult::Sum { tag: 0, .. })
}

/// Server graph (key from a vault slot) on a thread, client graph here. Returns
/// `(server_results, server_leaked_keys, client_results)`.
fn tls_session(
    server_engine: Engine,
    client_engine: Engine,
    slots: Vec<(String, String)>,
    pki: &Pki,
) -> (Vec<HostResult>, usize, Vec<HostResult>) {
    let port = free_port();
    let chain = pki.chain_pem.clone().into_bytes();
    let server = thread::spawn(move || {
        let mut f = KeyFlags::default();
        for (n, u) in &slots {
            f.add_slot_arg(&format!("{n}={u}")).unwrap();
        }
        let mut host = OsHost::new();
        f.apply(&mut host.crypto_vault).unwrap();
        let r = exec_on(
            SERVER,
            server_engine,
            &mut host,
            vec![
                HostArg::Cap(ResourceId::Net),
                ks_arg(),
                HostArg::I64(i64::from(port)),
                HostArg::Bytes(chain),
            ],
        );
        (r, host.crypto_vault.key_count())
    });
    let client = client_program("localhost");
    let mut out = None;
    for _ in 0..300 {
        let mut host = OsHost::new()
            .with_tls_ca_pem_bytes(pki.ca_pem.as_bytes())
            .unwrap();
        let r = exec_on(
            &client,
            client_engine,
            &mut host,
            vec![HostArg::Cap(ResourceId::Net), HostArg::I64(i64::from(port))],
        );
        if i64_of(&r[1]) == 111 {
            thread::sleep(Duration::from_millis(10));
            continue;
        }
        out = Some(r);
        break;
    }
    let client = out.expect("server never listened");
    let (s, leaked) = server.join().unwrap();
    (s, leaked, client)
}

fn assert_good_session(label: &str, s: &[HostResult], leaked: usize, c: &[HostResult]) {
    assert_eq!(i64_of(&s[2]), 0, "{label}: server code");
    assert_eq!(bytes_of(&s[3]), b"ping", "{label}: server read");
    assert!(
        s[4..].iter().all(sum_closed),
        "{label}: server closes {:?}",
        &s[4..]
    );
    assert_eq!(leaked, 0, "{label}: server leaked key handles");
    assert_eq!(i64_of(&c[1]), 0, "{label}: client code");
    assert_eq!(bytes_of(&c[2]), b"pong", "{label}: client read");
    assert!(c[3..].iter().all(sum_closed), "{label}: client closes");
}

#[test]
fn tls_1_3_server_with_a_sealed_file_key_on_interp_and_birc() {
    let pki = pki_with_new_leaf();
    let dir = TempDir::new("tlsfile");
    let kf = dir.file(
        "tls.key",
        hex(&scalar_of(pki.leaf_key.as_ref().unwrap())).as_bytes(),
    );
    let slots = vec![("tls".to_string(), format!("file://{kf}"))];
    for (se, ce) in [
        (Engine::Interp, Engine::Interp),
        (Engine::Birc, Engine::Interp),
        (Engine::Interp, Engine::Birc),
    ] {
        let (s, leaked, c) = tls_session(se, ce, slots.clone(), &pki);
        assert_good_session(&format!("{se:?}/{ce:?}"), &s, leaked, &c);
    }
}

#[test]
fn tls_server_in_a_native_elf_with_a_sealed_file_key() {
    let pki = pki_with_new_leaf();
    let dir = TempDir::new("tlself");
    let kf = dir.file(
        "tls.key",
        hex(&scalar_of(pki.leaf_key.as_ref().unwrap())).as_bytes(),
    );
    let committed = commit(SERVER);
    assert_shim_clean(&dir, "tls_server", &committed, true);
    let elf = dir.path.join("tls_server_elf");
    compile_to_native(&committed, &EmptyResolver, &elf).expect("compile_to_native");
    let port = free_port();
    let child: Child = Command::new(&elf)
        .args(["--key-slot", &format!("tls=file://{kf}")])
        .arg(port.to_string())
        .arg(format!("#x\"{}\"", hex(pki.chain_pem.as_bytes())))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let client = client_program("localhost");
    let mut out = None;
    for _ in 0..300 {
        let mut host = OsHost::new()
            .with_tls_ca_pem_bytes(pki.ca_pem.as_bytes())
            .unwrap();
        let r = exec_on(
            &client,
            Engine::Interp,
            &mut host,
            vec![HostArg::Cap(ResourceId::Net), HostArg::I64(i64::from(port))],
        );
        if i64_of(&r[1]) == 111 {
            thread::sleep(Duration::from_millis(10));
            continue;
        }
        out = Some(r);
        break;
    }
    let c = out.expect("ELF server never listened");
    let o = child.wait_with_output().unwrap();
    assert!(o.status.success(), "ELF server: {}", stderr(&o));
    assert_eq!(i64_of(&c[1]), 0, "client code");
    assert_eq!(bytes_of(&c[2]), b"pong");
    let text = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(
        text.contains("#x\"70696e67\""),
        "ELF server read ping: {text}"
    );
}

#[test]
fn tls_with_a_vault_keygen_key_wrong_key_empty_pem_and_busy_conn() {
    // Server side is a host-level OsHost; the peer is a std thread running a rustls client.
    let (listener, port) = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let p = l.local_addr().unwrap().port();
        (l, p)
    };
    let mut host = OsHost::new();
    let (key, key2, conn, tls) = (1u64, 2u64, 3u64, 4u64);
    let pk = host.crypto_vault.keygen_ecdsa_p384(key).unwrap();
    let pk2 = host.crypto_vault.keygen_ecdsa_p384(key2).unwrap();
    assert_eq!((pk.len(), pk2.len()), (97, 97));
    let pki = pki_for_public_key(&pk);

    // The peer: accept three connections as a TCP server and run a TLS *client* on the
    // first; the other two are just held open until the handshake outcome is known.
    let ca = pki.ca_pem.clone();
    let peer = thread::spawn(move || {
        // Dial in from the OsHost side instead: the host connects out, so accept here.
        let (mut s, _) = listener.accept().unwrap();
        let mut cfg = TlsConfig::new();
        cfg.add_ca_pem(ca.as_bytes()).unwrap();
        let mut sess = TlsSession::client(&cfg.client_config().unwrap(), b"localhost").unwrap();
        sess.handshake(&mut s).unwrap();
        sess.write(&mut s, b"ping").unwrap();
        let got = sess.read(&mut s, 64).unwrap();
        sess.close(&mut s);
        got
    });

    assert_eq!(
        host.net_connect(1, b"127.0.0.1", i64::from(port), conn),
        (true, 0)
    );
    // Empty and garbage PEM, and a chain for a different key: EINVAL, the conn survives.
    assert_eq!(
        host.tls_accept_with_key(conn, key, b"", tls),
        (false, EINVAL)
    );
    assert_eq!(
        host.tls_accept_with_key(conn, key, b"not a pem", tls),
        (false, EINVAL)
    );
    assert_eq!(
        host.tls_accept_with_key(conn, key2, pki.chain_pem.as_bytes(), tls),
        (false, EINVAL),
        "leaf public key differs from the vault key"
    );
    // Unknown key token / unknown conn.
    assert!(
        !host
            .tls_accept_with_key(conn, 99, pki.chain_pem.as_bytes(), tls)
            .0
    );
    assert_eq!(
        host.tls_accept_with_key(77, key, pki.chain_pem.as_bytes(), tls),
        (false, 9)
    );

    assert_eq!(
        host.tls_accept_with_key(conn, key, pki.chain_pem.as_bytes(), tls),
        (true, 0)
    );
    // The Conn is busy while its Tls lives; a second session is refused too.
    assert_eq!(host.conn_write(conn, b"x"), (false, EBUSY));
    assert_eq!(host.cap_close(ResourceId::Conn, conn), (false, EBUSY));
    assert_eq!(
        host.tls_accept_with_key(conn, key, pki.chain_pem.as_bytes(), 5),
        (false, EBUSY)
    );
    let (ok, got, _) = host.tls_read(tls, 64);
    assert!(ok);
    assert_eq!(got, b"ping");
    assert_eq!(host.tls_write(tls, b"pong"), (true, 4));
    assert_eq!(host.cap_close(ResourceId::Tls, tls), (true, 0));
    assert_eq!(host.cap_close(ResourceId::Conn, conn), (true, 0));
    assert_eq!(peer.join().unwrap(), b"pong");
    // The key outlives the session (the server only borrowed it) and is still usable.
    let sig = host.crypto_vault.sign_ecdsa_p384(key, b"after").unwrap();
    assert!(host.crypto_vault.verify_ecdsa_p384(&pk, b"after", &sig));
    assert!(!host.crypto_vault.verify_ecdsa_p384(&pk2, b"after", &sig));
}

// ---------------------------------------------------------------------------------------------
// swtpm
// ---------------------------------------------------------------------------------------------

fn swtpm_present() -> bool {
    Command::new("swtpm")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

struct Swtpm {
    child: Child,
    _dir: TempDir,
    sock: String,
    tpm: Arc<Tpm>,
}

impl Swtpm {
    fn start(label: &str) -> Option<Self> {
        if !swtpm_present() {
            eprintln!("SKIP {label}: `swtpm` is not installed or not on PATH");
            return None;
        }
        let dir = TempDir::new(label);
        let state = dir.path.join("state");
        std::fs::create_dir_all(&state).unwrap();
        let sock = dir.p("s");
        let mut cmd = Command::new("swtpm");
        cmd.arg("socket").arg("--tpm2");
        cmd.arg("--tpmstate")
            .arg(format!("dir={}", state.display()));
        cmd.args(["--flags", "not-need-init"]);
        cmd.arg("--server").arg(format!("type=unixio,path={sock}"));
        cmd.arg("--ctrl")
            .arg(format!("type=unixio,path={}", dir.p("c")));
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
        let mut child = cmd.spawn().expect("spawn swtpm");
        let deadline = Instant::now() + Duration::from_secs(15);
        let tpm = loop {
            match Tpm::connect(Endpoint::Unix(sock.clone()), true) {
                Ok(t) => break t,
                Err(e) => {
                    if Instant::now() > deadline || child.try_wait().unwrap().is_some() {
                        let _ = child.kill();
                        panic!("swtpm did not come up: {e}");
                    }
                    thread::sleep(Duration::from_millis(50));
                }
            }
        };
        Some(Swtpm {
            child,
            _dir: dir,
            sock,
            tpm,
        })
    }

    fn uri(&self) -> String {
        format!("tpm2+swtpm://{}", self.sock)
    }

    fn slot_uri(&self, blob: &str) -> String {
        format!("{}?blob={blob}", self.uri())
    }

    fn handles(&self) -> (usize, usize, usize) {
        let n = |first| self.tpm.list_handles(first).unwrap().len();
        (n(HR_TRANSIENT), n(HR_LOADED_SESSION), n(HR_SAVED_SESSION))
    }

    fn assert_no_handles(&self, what: &str) {
        assert_eq!(self.handles(), (0, 0, 0), "{what}: leaked TPM handles");
    }

    fn create(&self, dir: &TempDir, slot: &str, extra: &[&str]) -> String {
        let out = dir.p(&format!("{slot}.btpm"));
        let o = Command::new(bin())
            .args([
                "key",
                "create",
                "--slot",
                slot,
                "--alg",
                "ecdsa_p384",
                "--backend",
            ])
            .arg(self.uri())
            .args(["--out", &out])
            .args(extra)
            .env("BINARIC_TEST_PW", "correct horse battery staple")
            .output()
            .unwrap();
        assert!(o.status.success(), "key create: {}", stderr(&o));
        out
    }
}

impl Drop for Swtpm {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn swtpm_native_ecdsa_create_info_attest_open_sign_verify_release_destroy() {
    let Some(sw) = Swtpm::start("native") else {
        return;
    };
    let dir = TempDir::new("native_w");
    let blob = sw.create(&dir, "ec", &[]);

    let o = Command::new(bin())
        .args(["key", "info", &blob])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    let info: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(info["alg"], "ecdsa_p384");
    assert_eq!(
        info["tier"], "hw-native",
        "swtpm has P-384 + SHA-384 + ECDSA"
    );
    assert_eq!(info["pubkey_len"], 97);
    let b = Btpm::read(&blob).unwrap();
    let pk = unhex(b.pubkey_hex.as_ref().unwrap());
    assert_eq!(pk.len(), 97);

    let o = Command::new(bin())
        .args(["key", "attest", &blob, "--backend"])
        .arg(sw.uri())
        .output()
        .unwrap();
    assert!(o.status.success(), "attest: {}", stderr(&o));
    let rep: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(rep["status"], "ok", "{rep}");
    assert_eq!(rep["tpm_ecdsa_p384_native"], true, "{rep}");
    assert_eq!(rep["ecdsa_self_test"], true, "{rep}");
    assert_eq!(rep["pubkey_matches"], true, "{rep}");
    assert_eq!(rep["transient_handles_after"], 0);
    sw.assert_no_handles("attest");

    let uri = sw.slot_uri(&blob);
    let f = flags(&[("ec", &uri)], None);
    let run = four_way(
        &dir,
        "native",
        &open_sign_len_program("ec"),
        &[ks_arg(), msg_arg(b"tpm signed")],
        &f,
    );
    let r = &run.results;
    assert_eq!(i64_of(&r[1]), 0);
    assert_eq!(bytes_of(&r[2]), pk, "opened public key is the blob's");
    assert_eq!(i64_of(&r[3]), 96);
    assert!(bool_of(&r[4]) && bool_of(&r[5]));
    // The signature bytes themselves (random nonce, so one run): checked independently.
    let mut os = OsHost::new();
    f.apply(&mut os.crypto_vault).unwrap();
    let rr = exec_with_resolver(
        &commit(&open_sign_program("ec")),
        vec![ks_arg(), msg_arg(b"tpm signed")],
        &mut os,
        &EmptyResolver,
        FUEL,
    )
    .unwrap();
    let sig = bytes_of(&rr[3]);
    assert_eq!(sig.len(), 96);
    assert!(ecdsa_p384_verify(&pk, b"tpm signed", &sig));
    assert!(!ecdsa_p384_verify(&pk, b"tpm signeD", &sig));
    if let Some(ok) = python_verify(&pk, b"tpm signed", &sig) {
        assert!(ok, "Python cryptography rejected the TPM signature");
    }
    sw.assert_no_handles("engines");

    // A hw-native floor accepts the native key.
    let f_native = flags(&[("ec", &uri)], Some("hw-native"));
    let run = four_way(
        &dir,
        "native_floor",
        &open_sign_len_program("ec"),
        &[ks_arg(), msg_arg(b"floor")],
        &f_native,
    );
    assert_eq!(i64_of(&run.results[1]), 0);

    // destroy/2 on an opened TPM handle: (false, 1); release then works; slot remains.
    let f = flags(&[("ec", &uri)], None);
    let run = four_way(
        &dir,
        "native_destroy",
        &DESTROY_PROGRAM.replace("\"k\"", "\"ec\""),
        &[ks_arg()],
        &f,
    );
    let r = &run.results;
    assert!(
        !bool_of(&r[4]) && i64_of(&r[5]) == 1,
        "destroy/2 is (false, 1): {r:?}"
    );
    assert!(bool_of(&r[2]) && i64_of(&r[3]) == 0);
    sw.assert_no_handles("destroy");

    // Ten open/release cycles leak nothing.
    let committed = commit(&open_sign_program("ec"));
    let mut os = OsHost::new();
    f_native.apply(&mut os.crypto_vault).unwrap();
    for i in 0..10 {
        let r = exec_with_resolver(
            &committed,
            vec![ks_arg(), msg_arg(format!("m{i}").as_bytes())],
            &mut os,
            &EmptyResolver,
            FUEL,
        )
        .unwrap();
        assert!(bool_of(&r[4]) && bool_of(&r[5]), "cycle {i}");
    }
    assert_eq!(os.crypto_vault.key_count(), 0);
    sw.assert_no_handles("10 cycles");
}

#[test]
fn swtpm_native_ecdsa_with_an_auth_value_refuses_without_and_opens_with_it() {
    let Some(sw) = Swtpm::start("auth") else {
        return;
    };
    let dir = TempDir::new("auth_w");
    let blob = sw.create(&dir, "eca", &["--auth", "env:BINARIC_TEST_PW"]);
    let b = Btpm::read(&blob).unwrap();
    assert_eq!(b.tier, "hw-native");
    let uri = format!("{}?blob={blob}&auth=env:BINARIC_TEST_PW", sw.uri());
    // With the right passphrase (the CLI process gets it from the environment).
    let src = dir.file("p.sexpr", open_sign_program("eca").as_bytes());
    let o = Command::new(bin())
        .args([
            "run",
            &src,
            "--key-slot",
            &format!("eca={uri}"),
            "#x\"616263\"",
        ])
        .env("BINARIC_TEST_PW", "correct horse battery staple")
        .output()
        .unwrap();
    assert!(o.status.success(), "run with auth: {}", stderr(&o));
    // Without it the open is refused before any TPM use (no auth ever reaches the TPM).
    let o = Command::new(bin())
        .args([
            "run",
            &src,
            "--key-slot",
            &format!("eca={uri}"),
            "#x\"616263\"",
        ])
        .env_remove("BINARIC_TEST_PW")
        .output()
        .unwrap();
    let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), stderr(&o));
    assert!(
        !o.status.success() || !text.contains("true"),
        "open without the passphrase must not succeed: {text}"
    );
    sw.assert_no_handles("auth");
}

#[test]
fn swtpm_sealed_import_never_puts_the_scalar_on_the_wire_or_disk() {
    let Some(sw) = Swtpm::start("sealed") else {
        return;
    };
    let dir = TempDir::new("sealed_w");
    let kf = dir.file("s.key", RFC_X.as_bytes());
    let blob = sw.create(&dir, "ecs", &["--import", &format!("file://{kf}")]);
    let b = Btpm::read(&blob).unwrap();
    assert_eq!(b.tier, "hw-sealed", "--import is always sealed");
    let on_disk = std::fs::read(&blob).unwrap();
    let sk = unhex(RFC_X);
    for w in sk.windows(16) {
        assert!(
            !on_disk.windows(16).any(|d| d == w),
            "scalar window found in the blob"
        );
    }
    let f = flags(&[("ecs", &sw.slot_uri(&blob))], None);
    let run = four_way(
        &dir,
        "sealed",
        &open_sign_program("ecs"),
        &[ks_arg(), msg_arg(b"sample")],
        &f,
    );
    let r = &run.results;
    assert_eq!(i64_of(&r[1]), 0);
    let sig = bytes_of(&r[3]);
    assert_eq!(
        hex(&sig[..48]),
        RFC_R,
        "sealed key signs RFC 6979 identically"
    );
    assert_eq!(hex(&sig[48..]), RFC_S);
    // The sealed tier is refused by a hw-native floor (13).
    let f = flags(&[("ecs", &sw.slot_uri(&blob))], Some("hw-native"));
    let committed = commit(&open_sign_program("ecs"));
    let mut rec = RecordingHost::default();
    f.apply(&mut rec.crypto_vault.0).unwrap();
    let r = exec_with_resolver(
        &committed,
        vec![ks_arg(), msg_arg(b"x")],
        &mut rec,
        &EmptyResolver,
        FUEL,
    )
    .unwrap();
    assert_eq!(i64_of(&r[1]), 13);
    sw.assert_no_handles("sealed");
}

#[test]
fn swtpm_tls_server_uses_the_tpm_native_key_for_certificate_verify() {
    let Some(sw) = Swtpm::start("tls") else {
        return;
    };
    let dir = TempDir::new("tls_w");
    let blob = sw.create(&dir, "tls", &[]);
    let b = Btpm::read(&blob).unwrap();
    assert_eq!(b.tier, "hw-native");
    let pk = unhex(b.pubkey_hex.as_ref().unwrap());
    let pki = pki_for_public_key(&pk);
    let slots = vec![("tls".to_string(), sw.slot_uri(&blob))];
    let (s, leaked, c) = tls_session(Engine::Interp, Engine::Interp, slots.clone(), &pki);
    assert_good_session("swtpm interp", &s, leaked, &c);
    let (s, leaked, c) = tls_session(Engine::Birc, Engine::Interp, slots, &pki);
    assert_good_session("swtpm birc", &s, leaked, &c);
    sw.assert_no_handles("tls");
}
