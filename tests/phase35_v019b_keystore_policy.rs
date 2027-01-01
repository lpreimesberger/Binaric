//! v0.19b `Cap<KeyStore>`, `KeyProvider`, `key_open_*` / `key_release_*/2` (wire ops
//! `163..=178`), `file://` / `software://` slots, `--key-policy`, `--min-key-tier` and
//! `--profile cnsa-2.0` (SEALED_KEYS_v0.19.md sections 3.2-3.5).
//!
//! HMAC keys are 32/48/64 bytes (the spec's per-algorithm lengths), so the RFC 4231 vectors do
//! not apply; the expected tags come from Python `hmac` over `key[i] = (7 i + 3) mod 256`,
//! message `"abc"`.

use binaric::bytecode::{compile_to_bytecode, vm_exec, BedrockExtOp};
use binaric::hash::{canonicalize_and_hash, CommittedProgram, HASH_FORMAT_VERSION};
use binaric::interp::{exec_with_resolver, EmptyResolver, HostArg, HostResult, RecordingHost};
use binaric::ir::{
    BedrockId, CapLaw, CapWire, EffectMask, KeyAlg, ResourceId, V019A_BEDROCKS, V019B_BEDROCKS,
};
use binaric::llvm::{compile_to_native, emit_c_runtime_shim_with_crypto, emit_llvm_module};
use binaric::os_host::OsHost;
use binaric::sexpr::{parse_program, print_program};
use binaric_crypto_rt::KeyFlags;
use binaric_embed::{
    vm_exec as embed_vm_exec, EmbedHost, HostArg as EmbedHostArg, KeyAlg as EmbedKeyAlg,
    ResourceId as EmbedRes, SliceResolver, VmScratch, XipImage,
};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

const FUEL: u64 = 5_000_000;
const ALL_EMBED_EFFECTS: u64 = 0xFF;

const KEY32: &str = "030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc";
const KEY48: &str = "030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c";
const KEY64: &str = "030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bc";
const TAG256: &str = "91b3c80721caf148a5f6851a8e2622b2092416e0c4baedcb686aae634fbf65c2";
const TAG384: &str = "e955b6568a73668519c9ecb845acf3fe9dd19fa76e4348b559696daef9829dbb748e33ffb163aadbd3440dde4b285f6b";
const TAG512: &str = "09137b8878dc0e39cdc9d6aaa592c7215eba6fe99fd84b09ef9efcf1d74233deb9bb55196571d0eb7e72f75b2b3229d5a186c93cc7421b9dea5e0b51442bc4d7";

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
            std::env::temp_dir().join(format!("binaric_p35_{label}_{}_{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }
    fn file(&self, name: &str, data: &[u8]) -> String {
        let p = self.path.join(name);
        std::fs::write(&p, data).unwrap();
        p.to_string_lossy().into_owned()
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

fn commit(src: &str) -> CommittedProgram {
    let prog = parse_program(src).unwrap_or_else(|e| panic!("parse failed: {e}\n{src}"));
    canonicalize_and_hash(&prog).unwrap_or_else(|e| panic!("check failed: {e}\n{src}"))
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

fn cli_arg(a: &HostArg) -> Option<String> {
    match a {
        HostArg::I64(v) => Some(v.to_string()),
        HostArg::Bool(b) => Some(b.to_string()),
        HostArg::Bytes(b) => Some(format!("#x\"{}\"", hex(b))),
        HostArg::Cap(_) => None,
        other => panic!("unsupported ELF arg {other:?}"),
    }
}

fn to_embed_res(r: &ResourceId) -> EmbedRes {
    match r {
        ResourceId::KeyStore => EmbedRes::KeyStore,
        ResourceId::Window => EmbedRes::Window,
        ResourceId::Clipboard => EmbedRes::Clipboard,
        ResourceId::Trust => EmbedRes::Trust,
        ResourceId::KeyRng => EmbedRes::KeyRng,
        ResourceId::Key(alg) => EmbedRes::Key(match alg {
            KeyAlg::MlDsa87 => EmbedKeyAlg::MlDsa87,
            KeyAlg::Ed25519 => EmbedKeyAlg::Ed25519,
            KeyAlg::Aes256Gcm => EmbedKeyAlg::Aes256Gcm,
            KeyAlg::HmacSha256 => EmbedKeyAlg::HmacSha256,
            KeyAlg::HmacSha384 => EmbedKeyAlg::HmacSha384,
            KeyAlg::HmacSha512 => EmbedKeyAlg::HmacSha512,
            KeyAlg::MlKem1024 => EmbedKeyAlg::MlKem1024,
            KeyAlg::KdfSecret => EmbedKeyAlg::KdfSecret,
            KeyAlg::EcdsaP384 => EmbedKeyAlg::EcdsaP384,
        }),
        other => panic!("unsupported embed cap {other:?}"),
    }
}

fn to_embed_arg(a: &HostArg) -> EmbedHostArg<'_> {
    match a {
        HostArg::I64(v) => EmbedHostArg::I64(*v),
        HostArg::Bool(b) => EmbedHostArg::Bool(*b),
        HostArg::Bytes(b) => EmbedHostArg::Bytes(b.as_slice()),
        HostArg::Cap(r) => EmbedHostArg::Cap(to_embed_res(r)),
        other => panic!("unsupported embed arg {other:?}"),
    }
}

/// The embed VM answers `ENOSYS` itself; the host is never consulted for key ops.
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

fn run_elf_raw(elf: &Path, args: &[HostArg], f: &KeyFlags) -> Output {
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

/// Interpreter (RecordingHost and OsHost), BIRC VM and native ELF must agree. The key-store
/// flags are applied identically to each host.
fn four_way(dir: &TempDir, name: &str, src: &str, args: &[HostArg], f: &KeyFlags) -> Run {
    let committed = commit(src);
    let reparsed = parse_program(&print_program(&parse_program(src).unwrap())).unwrap();
    assert_eq!(
        canonicalize_and_hash(&reparsed).unwrap().hash,
        committed.hash,
        "{name}: sexpr round trip changed the hash"
    );
    let module = emit_llvm_module(&committed, &EmptyResolver).expect("emit_llvm_module");
    assert!(module.uses_crypto, "{name}: must link libbinaric_crypto_rt");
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

    let exec_b = img.to_exec_bytes();
    XipImage::validate(&exec_b, ALL_EMBED_EFFECTS)
        .unwrap_or_else(|e| panic!("{name}: embed validate failed: {e:?}"));

    let elf = dir.path.join(format!("{name}_elf"));
    compile_to_native(&committed, &EmptyResolver, &elf)
        .unwrap_or_else(|e| panic!("{name}: compile_to_native failed: {e}"));
    let out = run_elf_raw(&elf, args, f);
    assert!(
        out.status.success(),
        "{name}: ELF exited {:?}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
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

/// Interpreter plus BIRC VM on one host each, for programs whose bytes are random per host
/// (ephemeral software slots); the two engines are not compared byte for byte.
fn rec_only(name: &str, src: &str, args: &[HostArg], f: &KeyFlags) -> Vec<HostResult> {
    let committed = commit(src);
    let mut rec = RecordingHost::default();
    f.apply(&mut rec.crypto_vault.0).unwrap();
    let r = exec_with_resolver(&committed, args.to_vec(), &mut rec, &EmptyResolver, FUEL)
        .unwrap_or_else(|e| panic!("{name}: interp failed: {e}"));
    assert_eq!(rec.crypto_vault.0.key_count(), 0, "{name}: leaked keys");
    let img = compile_to_bytecode(&committed);
    let mut birc = RecordingHost::default();
    f.apply(&mut birc.crypto_vault.0).unwrap();
    let r2 = vm_exec(&img, args.to_vec(), &mut birc, &EmptyResolver, FUEL)
        .unwrap_or_else(|e| panic!("{name}: BIRC failed: {e}"));
    assert_eq!(r.len(), r2.len());
    r
}

fn ks_arg() -> HostArg {
    HostArg::Cap(ResourceId::KeyStore)
}

fn abc() -> HostArg {
    HostArg::Bytes(b"abc".to_vec())
}

fn bytes_of(r: &HostResult) -> Vec<u8> {
    match r {
        HostResult::Bytes(b) => b.clone(),
        other => panic!("expected bytes, got {other:?}"),
    }
}

fn i64_of(r: &HostResult) -> i64 {
    match r {
        HostResult::I64(v) => *v,
        other => panic!("expected i64, got {other:?}"),
    }
}

fn bool_of(r: &HostResult) -> bool {
    match r {
        HostResult::Bool(v) => *v,
        other => panic!("expected bool, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------------------------
// programs
// ---------------------------------------------------------------------------------------------

/// Opens `slot` as `a1`, signs `msg`, releases; then opens as `a2`, signs, releases. Results:
/// `(ks, sok1, tag1, rel_ok1, err1, sok2, tag2, rel_ok2, err2)`.
fn open_twice_program(slot: &str, a1: &str, a2: &str) -> String {
    format!(
        r#"(program [crypto] ((%ks (cap keystore)) (%msg bytes)) -> ((cap keystore) bool bytes bool i64 bool bytes bool i64)
  (%slot (const str "{slot}"))
  (%f (const bool false))
  (%z (const i64 0))
  (%eb (const bytes #x""))
  ((%ks1 %op1) (bedrock key_open_{a1} %ks %slot))
  ((%r_ks %s1 %t1 %rl1 %e1 %s2 %t2 %rl2 %e2)
    (match %op1
      (arm 0 (%k)
        ((%k1 %sok1 %tag1 %serr1) (bedrock {a1}_sign %k %msg))
        ((%rok1 %rerr1) (bedrock key_release_{a1}/2 %k1))
        ((%ks2 %op2) (bedrock key_open_{a2} %ks1 %slot))
        ((%q_ks %q_s2 %q_t2 %q_rl2 %q_e2)
          (match %op2
            (arm 0 (%kb)
              ((%kb1 %sok2 %tag2 %serr2) (bedrock {a2}_sign %kb %msg))
              ((%rok2 %rerr2) (bedrock key_release_{a2}/2 %kb1))
              (results %ks2 %sok2 %tag2 %rok2 %z))
            (arm 1 (%e2x)
              (results %ks2 %f %eb %f %e2x))))
        (results %q_ks %sok1 %tag1 %rok1 %z %q_s2 %q_t2 %q_rl2 %q_e2))
      (arm 1 (%e1x)
        (results %ks1 %f %eb %f %e1x %f %eb %f %z))))
  (results %r_ks %s1 %t1 %rl1 %e1 %s2 %t2 %rl2 %e2))"#
    )
}

/// Opens, destroys with `/2` (must refuse and zeroize the session handle), reopens, signs and
/// releases. Results: `(ks, destroy_ok, destroy_err, open2_err, sign_ok, tag, release_ok)`.
fn destroy_then_reopen_program(slot: &str, alg: &str) -> String {
    format!(
        r#"(program [crypto] ((%ks (cap keystore)) (%msg bytes)) -> ((cap keystore) bool i64 i64 bool bytes bool)
  (%slot (const str "{slot}"))
  (%f (const bool false))
  (%z (const i64 0))
  (%eb (const bytes #x""))
  ((%ks1 %op1) (bedrock key_open_{alg} %ks %slot))
  ((%r_ks %d_ok %d_err %o2e %sok %tag %rl)
    (match %op1
      (arm 0 (%k)
        ((%dok %derr) (bedrock key_destroy_{alg}/2 %k))
        ((%ks2 %op2) (bedrock key_open_{alg} %ks1 %slot))
        ((%q_ks %q_e %q_sok %q_tag %q_rl)
          (match %op2
            (arm 0 (%kb)
              ((%kb1 %sok2 %tag2 %serr2) (bedrock {alg}_sign %kb %msg))
              ((%rok2 %rerr2) (bedrock key_release_{alg}/2 %kb1))
              (results %ks2 %z %sok2 %tag2 %rok2))
            (arm 1 (%e2x)
              (results %ks2 %e2x %f %eb %f))))
        (results %q_ks %dok %derr %q_e %q_sok %q_tag %q_rl))
      (arm 1 (%e1x)
        (results %ks1 %f %z %e1x %f %eb %f))))
  (results %r_ks %d_ok %d_err %o2e %sok %tag %rl))"#
    )
}

/// Opens an asymmetric key, signs and verifies, releases. Results:
/// `(ks, open_err, pk, sign_ok, verify_ok, release_ok)`.
fn sign_verify_program(slot: &str, alg: &str, sign: &str, verify: &str) -> String {
    format!(
        r#"(program [crypto] ((%ks (cap keystore)) (%msg bytes)) -> ((cap keystore) i64 bytes bool bool bool)
  (%slot (const str "{slot}"))
  (%f (const bool false))
  (%z (const i64 0))
  (%eb (const bytes #x""))
  ((%ks1 %op1) (bedrock key_open_{alg} %ks %slot))
  ((%r_ks %err %pk %sok %vok %rl)
    (match %op1
      (arm 0 (%k %pk0)
        ((%k1 %sok0 %sig %serr) (bedrock {sign} %k %msg))
        (%vok0 (bedrock {verify} %pk0 %msg %sig))
        ((%rok %rerr) (bedrock key_release_{alg}/2 %k1))
        (results %ks1 %z %pk0 %sok0 %vok0 %rok))
      (arm 1 (%e)
        (results %ks1 %e %eb %f %f %f))))
  (results %r_ks %err %pk %sok %vok %rl))"#
    )
}

fn hmac_key_hex(alg: &str) -> (&'static str, &'static str) {
    match alg {
        "hmac_sha256" => (KEY32, TAG256),
        "hmac_sha384" => (KEY48, TAG384),
        "hmac_sha512" => (KEY64, TAG512),
        _ => unreachable!(),
    }
}

// ---------------------------------------------------------------------------------------------
// registry
// ---------------------------------------------------------------------------------------------

const ALGS: [(&str, KeyAlg); 8] = [
    ("ml_dsa_87", KeyAlg::MlDsa87),
    ("ed25519", KeyAlg::Ed25519),
    ("aes_256_gcm", KeyAlg::Aes256Gcm),
    ("hmac_sha256", KeyAlg::HmacSha256),
    ("hmac_sha384", KeyAlg::HmacSha384),
    ("hmac_sha512", KeyAlg::HmacSha512),
    ("ml_kem_1024", KeyAlg::MlKem1024),
    ("kdf_secret", KeyAlg::KdfSecret),
];

#[test]
fn registry_names_ids_laws_effects_and_wire_ops() {
    assert_eq!(HASH_FORMAT_VERSION, 3, "HASH_FORMAT_VERSION must not move");
    assert_eq!(V019B_BEDROCKS.len(), 16);
    // v0.20a (7), v0.21a (5), v0.21b (6), v0.21c (2), v0.22 (4), v0.24 (5), v0.25 (4), v0.26 (3), v0.27 (2) and v0.30 (5) follow the v0.19b block.
    let v19b_end = BedrockId::ALL.len() - 43;
    let tail = &BedrockId::ALL[v19b_end - 16..v19b_end];
    assert_eq!(tail, &V019B_BEDROCKS[..]);
    assert_eq!(
        &BedrockId::ALL[v19b_end - 35..v19b_end - 16],
        &V019A_BEDROCKS[..]
    );
    for (n, (an, alg)) in ALGS.iter().enumerate() {
        let open = BedrockId::KeyOpen(*alg);
        let rel = BedrockId::KeyRelease(*alg);
        assert_eq!(V019B_BEDROCKS[n], open);
        assert_eq!(V019B_BEDROCKS[8 + n], rel);
        assert_eq!(open.name(), format!("key_open_{an}"));
        assert_eq!(rel.name(), format!("key_release_{an}/2"));
        assert_eq!(
            open.contract_id(),
            format!("binaric.crypto.key_open_{an}/1")
        );
        assert_eq!(
            rel.contract_id(),
            format!("binaric.crypto.key_release_{an}/2")
        );
        for id in [open, rel] {
            assert_eq!(id.effect(), EffectMask::CRYPTO);
            assert_eq!(BedrockId::from_name(id.name()), Some(id));
            assert_eq!(BedrockId::from_contract_id(id.contract_id()), Some(id));
            id.verify_cap_law();
        }
        let ext = BedrockExtOp::from_bedrock_id(open).unwrap();
        assert_eq!(ext as u8, 163 + n as u8);
        assert_eq!(ext.to_bedrock_id(), open);
        let ext = BedrockExtOp::from_bedrock_id(rel).unwrap();
        assert_eq!(ext as u8, 171 + n as u8);
        assert_eq!(ext.to_bedrock_id(), rel);
        match open.cap_law() {
            CapLaw::MintDerived { parent, child } => {
                assert_eq!(parent, ResourceId::KeyStore);
                assert_eq!(child, binaric::ir::Type::Cap(ResourceId::Key(*alg)));
            }
            other => panic!("key_open_{an}: {other:?}"),
        }
        assert!(
            matches!(rel.cap_law(), CapLaw::DestroyTotal { .. }),
            "key_release_{an}/2"
        );
    }
    assert_eq!(BedrockExtOp::from_u8(178).map(|o| o as u8), Some(178));
    // 179..=185 are v0.20a (phase37).
    assert!(BedrockExtOp::from_u8(222).is_none());
    // The cap: wire 28, S-expr `(cap keystore)`, linear, never defaulted.
    assert_eq!(ResourceId::KeyStore.name(), "keystore");
    assert_eq!(ResourceId::KeyStore.wire_repr(), CapWire::Simple(28));
    assert!(ResourceId::ALL.contains(&ResourceId::KeyStore));
    assert_eq!(ResourceId::from_simple_wire(28), Some(ResourceId::KeyStore));
    let src = "(program [crypto] ((%ks (cap keystore))) -> ((cap keystore))\n  (results %ks))";
    let c = commit(src);
    let again = parse_program(&print_program(&parse_program(src).unwrap())).unwrap();
    assert_eq!(canonicalize_and_hash(&again).unwrap().hash, c.hash);
}

#[test]
fn cnsa2_rejection_predicate_covers_exactly_the_legacy_families() {
    let mut n = 0;
    for &id in BedrockId::ALL {
        let cid = id.contract_id();
        let legacy = cid.starts_with("binaric.crypto.")
            && (cid.contains("sha256") || cid.contains("ed25519") || cid.contains("ecdsa_p384"));
        // v0.20a: `tls_accept_with_key` (binaric.net.*) is rejected by name (non-CNSA key type).
        let tls_key = cid == "binaric.net.tls_accept_with_key/1";
        assert_eq!(id.cnsa2_rejects(), legacy || tls_key, "{cid}");
        n += usize::from(legacy);
    }
    // sha256 + (keygen, sign, verify, destroy, destroy/2, key_open, key_release) x 2 algs
    // + the 6 ecdsa_p384 crypto contracts (v0.20a).
    assert_eq!(n, 21);
}

#[test]
fn cnsa2_predicate_fails_closed_for_unknown_crypto_families() {
    use binaric::ir::cnsa2_rejects_contract;
    for cid in [
        "binaric.crypto.x25519_agree/1",
        "binaric.crypto.sha1/1",
        "binaric.crypto.keygen_p256/1",
        "binaric.crypto.aes128gcm_seal/1",
    ] {
        assert!(cnsa2_rejects_contract(cid), "{cid} must be rejected");
    }
    for cid in [
        "binaric.tls.connect/1",
        "binaric.fs.stat/2",
        "binaric.crypto.sha384/1",
    ] {
        assert!(!cnsa2_rejects_contract(cid), "{cid} must be admitted");
    }
}

// ---------------------------------------------------------------------------------------------
// four-way: file:// HMAC
// ---------------------------------------------------------------------------------------------

#[test]
fn file_slot_hmac_matches_python_four_way_and_release_keeps_the_slot() {
    for alg in ["hmac_sha256", "hmac_sha384", "hmac_sha512"] {
        let dir = TempDir::new(alg);
        let (key, tag) = hmac_key_hex(alg);
        // Hex with a trailing newline for the first slot, the same key as raw bytes for the second.
        let hexf = dir.file("hex.key", format!("{key}\n").as_bytes());
        let rawf = dir.file("raw.key", &unhex(key));
        for (slot, path) in [("hexk", &hexf), ("rawk", &rawf)] {
            let uri = format!("file://{path}");
            let f = flags(&[(slot, &uri)], None);
            let r = four_way(
                &dir,
                &format!("{alg}_{slot}"),
                &open_twice_program(slot, alg, alg),
                &[ks_arg(), abc()],
                &f,
            );
            let r = &r.results;
            assert!(bool_of(&r[1]) && bool_of(&r[5]), "{alg}/{slot}: sign ok");
            assert_eq!(hex(&bytes_of(&r[2])), tag, "{alg}/{slot}: tag 1");
            assert_eq!(
                hex(&bytes_of(&r[6])),
                tag,
                "{alg}/{slot}: tag 2 (slot reopened)"
            );
            assert!(
                bool_of(&r[3]) && bool_of(&r[7]),
                "{alg}: release is (true, _)"
            );
            assert_eq!((i64_of(&r[4]), i64_of(&r[8])), (0, 0));
        }
    }
}

#[test]
fn key_destroy_total_on_a_persistent_handle_refuses_zeroizes_and_keeps_the_slot() {
    let dir = TempDir::new("destroy");
    let hexf = dir.file("k.key", KEY48.as_bytes());
    let f = flags(&[("k", &format!("file://{hexf}"))], None);
    let run = four_way(
        &dir,
        "destroy",
        &destroy_then_reopen_program("k", "hmac_sha384"),
        &[ks_arg(), abc()],
        &f,
    );
    let r = &run.results;
    assert!(
        !bool_of(&r[1]),
        "destroy/2 on a persistent handle is (false, _)"
    );
    assert_eq!(i64_of(&r[2]), 1, "EPERM");
    assert_eq!(i64_of(&r[3]), 0, "slot still reopenable");
    assert!(bool_of(&r[4]));
    assert_eq!(hex(&bytes_of(&r[5])), TAG384);
    assert!(bool_of(&r[6]));
    assert_eq!(run.leaked_keys, 0, "the session handle is gone");
}

#[test]
fn ephemeral_software_slot_is_stable_per_label_and_binds_its_algorithm() {
    let f = flags(&[("e", "software://ephemeral/one")], None);
    let r = rec_only(
        "eph_same",
        &open_twice_program("e", "hmac_sha384", "hmac_sha384"),
        &[ks_arg(), abc()],
        &f,
    );
    assert!(bool_of(&r[1]) && bool_of(&r[5]));
    assert_eq!(bytes_of(&r[2]).len(), 48);
    assert_eq!(bytes_of(&r[2]), bytes_of(&r[6]), "same label, same key");
    // A different algorithm on the same label is refused (13 = EACCES).
    let r = rec_only(
        "eph_mismatch",
        &open_twice_program("e", "hmac_sha384", "hmac_sha512"),
        &[ks_arg(), abc()],
        &f,
    );
    assert_eq!(i64_of(&r[4]), 0);
    assert!(!bool_of(&r[5]));
    assert_eq!(i64_of(&r[8]), 13);
}

#[test]
fn open_error_codes_are_the_specified_ones() {
    let dir = TempDir::new("errs");
    let good = dir.file("g.key", KEY48.as_bytes());
    let short = dir.file("s.key", b"00ff");
    let uri = format!("file://{good}");
    let f = flags(
        &[
            ("g", &uri),
            ("short", &format!("file://{short}")),
            ("missing", &format!("file://{}/nope", dir.path.display())),
            ("hw", "pkcs11://slot0"),
        ],
        None,
    );
    let code = |name: &str, slot: &str, alg: &str, f: &KeyFlags| -> i64 {
        let r = four_way(
            &dir,
            name,
            &open_twice_program(slot, alg, alg),
            &[ks_arg(), abc()],
            f,
        )
        .results;
        assert!(!bool_of(&r[1]), "{name}: open must fail");
        i64_of(&r[4])
    };
    assert_eq!(code("e_unknown", "nosuch", "hmac_sha384", &f), 2, "ENOENT");
    assert_eq!(
        code("e_badname", "bad/name", "hmac_sha384", &f),
        22,
        "EINVAL"
    );
    assert_eq!(
        code("e_alg", "g", "hmac_sha512", &f),
        22,
        "wrong key length for alg"
    );
    assert_eq!(
        code("e_short", "short", "hmac_sha384", &f),
        22,
        "bad key file length"
    );
    assert_eq!(code("e_io", "missing", "hmac_sha384", &f), 5, "EIO");
    assert_eq!(
        code("e_tpm", "hw", "hmac_sha384", &f),
        38,
        "ENOSYS (reserved pkcs11 provider)"
    );
    // A global floor above the file provider's tier refuses the open.
    let f2 = flags(&[("g", &uri)], Some("hw-sealed"));
    assert_eq!(
        code("e_tier", "g", "hmac_sha384", &f2),
        13,
        "EACCES below min tier"
    );
}

#[test]
fn asymmetric_opens_sign_verify_and_expose_the_matching_public_key() {
    let dir = TempDir::new("asym");
    // Ed25519: RFC 8032 test vector 1.
    let sk = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    let pk = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    let edf = dir.file("ed.key", sk.as_bytes());
    let f = flags(&[("ed", &format!("file://{edf}"))], None);
    let r = four_way(
        &dir,
        "ed",
        &sign_verify_program("ed", "ed25519", "sign_ed25519", "verify_ed25519"),
        &[ks_arg(), abc()],
        &f,
    )
    .results;
    assert_eq!(i64_of(&r[1]), 0);
    assert_eq!(bytes_of(&r[2]).len(), 32);
    assert!(bool_of(&r[3]) && bool_of(&r[4]) && bool_of(&r[5]));
    assert_eq!(hex(&bytes_of(&r[2])), pk);

    let seed32: Vec<u8> = (0..32u8).map(|i| 0x80 + i).collect();
    let mlf = dir.file("ml.key", &seed32);
    let f = flags(&[("ml", &format!("file://{mlf}"))], None);
    let r = four_way(
        &dir,
        "mldsa",
        &sign_verify_program("ml", "ml_dsa_87", "sign_mldsa87", "verify_mldsa87"),
        &[ks_arg(), abc()],
        &f,
    )
    .results;
    assert_eq!(i64_of(&r[1]), 0);
    let expect_pk =
        binaric_crypto_rt::mldsa87_keygen_from_seed(&seed32.clone().try_into().unwrap()).0;
    assert_eq!(bytes_of(&r[2]), expect_pk);
    assert!(bool_of(&r[3]) && bool_of(&r[4]) && bool_of(&r[5]));
}

#[test]
fn ml_kem_open_returns_the_encapsulation_key_for_the_d_z_seed() {
    let dir = TempDir::new("kem");
    let seed: Vec<u8> = (0..64u8).collect();
    let kf = dir.file("kem.key", hex(&seed).as_bytes());
    let f = flags(&[("kem", &format!("file://{kf}"))], None);
    let src = r#"(program [crypto] ((%ks (cap keystore))) -> ((cap keystore) i64 bytes bool)
  (%slot (const str "kem"))
  (%f (const bool false))
  (%z (const i64 0))
  (%eb (const bytes #x""))
  ((%ks1 %op1) (bedrock key_open_ml_kem_1024 %ks %slot))
  ((%r_ks %err %ek %rl)
    (match %op1
      (arm 0 (%k %ek0)
        ((%rok %rerr) (bedrock key_release_ml_kem_1024/2 %k))
        (results %ks1 %z %ek0 %rok))
      (arm 1 (%e)
        (results %ks1 %e %eb %f))))
  (results %r_ks %err %ek %rl))"#;
    let run = four_way(&dir, "kem", src, &[ks_arg()], &f);
    let r = &run.results;
    assert_eq!(i64_of(&r[1]), 0);
    let ek = bytes_of(&r[2]);
    assert_eq!(ek.len(), 1568);
    let (ek_expect, _dk) =
        binaric_crypto_rt::mlkem1024_keygen_from_seed(&seed.clone().try_into().unwrap());
    assert_eq!(ek, ek_expect);
    assert!(bool_of(&r[3]));
    assert_eq!(run.leaked_keys, 0);
}

// ---------------------------------------------------------------------------------------------
// embed: ENOSYS
// ---------------------------------------------------------------------------------------------

#[test]
fn embed_vm_decodes_every_v019b_op_and_answers_enosys() {
    let committed = commit(&open_twice_program("k", "hmac_sha384", "hmac_sha384"));
    let img = compile_to_bytecode(&committed);
    let exec_b = img.to_exec_bytes();
    let xip = XipImage::validate(&exec_b, ALL_EMBED_EFFECTS).expect("valid image");
    assert!(
        XipImage::validate(&exec_b, 0).is_err(),
        "CRYPTO must be declared"
    );
    let args = [ks_arg(), abc()];
    let embed_args: Vec<EmbedHostArg<'_>> = args.iter().map(to_embed_arg).collect();
    let mut scratch: VmScratch<256, 16384> = VmScratch::new();
    let outs = embed_vm_exec(
        &xip,
        &embed_args,
        &mut NoHost,
        &SliceResolver(&[]),
        &mut scratch,
        FUEL,
    )
    .expect("embed VM");
    let r = binaric::embed_demo::embed_outputs_to_host(&xip, &outs).expect("outputs");
    assert!(!bool_of(&r[1]), "no key store on embed");
    assert_eq!(i64_of(&r[4]), 38, "ENOSYS");
}

// ---------------------------------------------------------------------------------------------
// default-deny and CLI
// ---------------------------------------------------------------------------------------------

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_binaric")
}

fn dbg_bytes(h: &str) -> String {
    let v: Vec<String> = unhex(h).iter().map(|b| b.to_string()).collect();
    format!("Bytes([{}])", v.join(", "))
}

/// Everything the process printed (`run` writes `results=[...]` to stderr).
fn stdout(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}
fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn keystore_is_default_deny_in_the_cli_and_in_native_elfs() {
    let dir = TempDir::new("deny");
    let src = open_twice_program("k", "hmac_sha384", "hmac_sha384");
    let sexpr = dir.file("p.sexpr", src.as_bytes());
    let out = Command::new(bin())
        .args(["run", &sexpr, "#x\"616263\""])
        .output()
        .unwrap();
    assert!(!out.status.success(), "run without key flags must fail");
    assert!(stderr(&out).contains("keystore"), "{}", stderr(&out));

    let committed = commit(&src);
    let elf = dir.path.join("deny_elf");
    compile_to_native(&committed, &EmptyResolver, &elf).unwrap();
    let out = run_elf_raw(&elf, &[ks_arg(), abc()], &KeyFlags::default());
    assert!(!out.status.success(), "ELF without key flags must fail");
    assert!(stderr(&out).contains("keystore"), "{}", stderr(&out));
}

#[test]
fn cli_run_with_key_slot_flags_and_policy_json() {
    let dir = TempDir::new("cli");
    let key = dir.file("k.key", KEY48.as_bytes()).replace('\\', "/");
    let sexpr = dir.file(
        "p.sexpr",
        open_twice_program("k", "hmac_sha384", "hmac_sha384").as_bytes(),
    );
    let out = Command::new(bin())
        .args([
            "run",
            &sexpr,
            "--key-slot",
            &format!("k=file://{key}"),
            "#x\"616263\"",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stdout(&out).contains(&dbg_bytes(TAG384)),
        "{}",
        stdout(&out)
    );

    // Policy file: slots, per-slot alg, unknown fields rejected.
    let pol = dir.file(
        "pol.json",
        format!(
            r#"{{"min_key_tier":"software","slots":[{{"name":"k","uri":"file://{key}","alg":"hmac_sha384"}}]}}"#
        )
        .as_bytes(),
    );
    let out = Command::new(bin())
        .args(["run", &sexpr, "--key-policy", &pol, "#x\"616263\""])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains(&dbg_bytes(TAG384)));

    // Policy alg mismatch -> EACCES (13) at open time, not a crash.
    let pol_bad_alg = dir.file(
        "pol2.json",
        format!(r#"{{"slots":[{{"name":"k","uri":"file://{key}","alg":"hmac_sha512"}}]}}"#)
            .as_bytes(),
    );
    let out = Command::new(bin())
        .args(["run", &sexpr, "--key-policy", &pol_bad_alg, "#x\"616263\""])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("I64(13)"), "{}", stdout(&out));

    for (label, body) in [
        ("unk_top", r#"{"slotz":[]}"#.to_string()),
        (
            "unk_slot",
            format!(
                r#"{{"slots":[{{"name":"k","uri":"file://{key}","alg":"hmac_sha384","extra":1}}]}}"#
            ),
        ),
        (
            "bad_tier",
            r#"{"min_key_tier":"gold","slots":[]}"#.to_string(),
        ),
        (
            "dup",
            format!(
                r#"{{"slots":[{{"name":"k","uri":"file://{key}","alg":"hmac_sha384"}},{{"name":"k","uri":"file://{key}","alg":"hmac_sha384"}}]}}"#
            ),
        ),
        (
            "no_alg",
            format!(r#"{{"slots":[{{"name":"k","uri":"file://{key}"}}]}}"#),
        ),
        ("not_json", "slots: []".to_string()),
    ] {
        let p = dir.file(&format!("{label}.json"), body.as_bytes());
        let out = Command::new(bin())
            .args(["run", &sexpr, "--key-policy", &p, "#x\"616263\""])
            .output()
            .unwrap();
        assert!(!out.status.success(), "{label}: policy must be rejected");
    }
    // Unknown scheme and bad slot name are configuration errors.
    for arg in ["k=bogus://x", "bad/name=file:///x", "noequals"] {
        let out = Command::new(bin())
            .args(["run", &sexpr, "--key-slot", arg, "#x\"616263\""])
            .output()
            .unwrap();
        assert!(!out.status.success(), "{arg}");
    }
    // --min-key-tier alone never grants the store.
    let out = Command::new(bin())
        .args(["run", &sexpr, "--min-key-tier", "hw-native", "#x\"616263\""])
        .output()
        .unwrap();
    assert!(!out.status.success());
}

// ---------------------------------------------------------------------------------------------
// par: a persistent handle moves into a worker branch and is released there
// ---------------------------------------------------------------------------------------------

#[test]
fn opened_key_moves_into_a_par_branch_which_signs_and_releases_it() {
    let dir = TempDir::new("par");
    let kf = dir.file("k.key", KEY48.as_bytes());
    let f = flags(&[("k", &format!("file://{kf}"))], None);
    let src = r#"(program [crypto] ((%ks (cap keystore)) (%msg bytes)) -> ((cap keystore) i64 bytes bool i64)
  (%slot (const str "k"))
  (%f (const bool false))
  (%z (const i64 0))
  (%eb (const bytes #x""))
  ((%ks1 %op1) (bedrock key_open_hmac_sha384 %ks %slot))
  ((%r_ks %err %tag %rl %one)
    (match %op1
      (arm 0 (%k)
        ((%tag0 %rok0 %one0)
          (par
            (branch
              ((%kb %sok %tg %serr) (bedrock hmac_sha384_sign %k %msg))
              ((%rok %rerr) (bedrock key_release_hmac_sha384/2 %kb))
              (results %tg %rok))
            (branch
              (%o (const i64 1))
              (results %o))))
        (results %ks1 %z %tag0 %rok0 %one0))
      (arm 1 (%e)
        (results %ks1 %e %eb %f %z))))
  (results %r_ks %err %tag %rl %one))"#;
    let run = four_way_no_elf(&dir, "par", src, &[ks_arg(), abc()], &f);
    let r = &run.results;
    assert_eq!(i64_of(&r[1]), 0);
    assert_eq!(hex(&bytes_of(&r[2])), TAG384);
    assert!(bool_of(&r[3]));
    assert_eq!(i64_of(&r[4]), 1);
    assert_eq!(run.leaked_keys, 0, "the worker released the handle");
}

/// Interpreter on both hosts and the BIRC VM (the native ELF does not schedule `par`).
fn four_way_no_elf(_dir: &TempDir, name: &str, src: &str, args: &[HostArg], f: &KeyFlags) -> Run {
    let committed = commit(src);
    let mut rec = RecordingHost::default();
    f.apply(&mut rec.crypto_vault.0).unwrap();
    let r = exec_with_resolver(&committed, args.to_vec(), &mut rec, &EmptyResolver, FUEL)
        .unwrap_or_else(|e| panic!("{name}: interp failed: {e}"));
    let mut os = OsHost::new();
    f.apply(&mut os.crypto_vault).unwrap();
    let r_os = exec_with_resolver(&committed, args.to_vec(), &mut os, &EmptyResolver, FUEL)
        .unwrap_or_else(|e| panic!("{name}: OsHost failed: {e}"));
    assert_eq!(r_os, r, "{name}: OsHost vs RecordingHost");
    assert_eq!(os.crypto_vault.key_count(), 0, "{name}: OsHost leak");
    let img = compile_to_bytecode(&committed);
    let mut birc = RecordingHost::default();
    f.apply(&mut birc.crypto_vault.0).unwrap();
    let r_birc = vm_exec(&img, args.to_vec(), &mut birc, &EmptyResolver, FUEL)
        .unwrap_or_else(|e| panic!("{name}: BIRC failed: {e}"));
    assert_eq!(r_birc, r, "{name}: BIRC vs interp");
    Run {
        results: r,
        leaked_keys: rec.crypto_vault.0.key_count(),
    }
}

// ---------------------------------------------------------------------------------------------
// --profile cnsa-2.0
// ---------------------------------------------------------------------------------------------

struct MapResolver(std::collections::BTreeMap<binaric::ir::SubgraphHash, CommittedProgram>);

impl binaric::interp::SubgraphResolver for MapResolver {
    fn resolve(
        &self,
        hash: binaric::ir::SubgraphHash,
    ) -> Result<CommittedProgram, binaric::interp::InterpError> {
        self.0.get(&hash).cloned().ok_or_else(|| {
            binaric::interp::InterpError::RuntimeError(format!("missing #{}", hash.to_hex()))
        })
    }
}

#[test]
fn profile_cnsa2_rejects_legacy_primitives_directly_and_through_callees() {
    use binaric::cloud::{enforce_crypto_profile, CryptoProfile};
    // A callee using sha256; the root only calls it.
    let callee = commit(
        r#"(program [crypto] ((%m bytes)) -> (bytes)
  (%h (bedrock sha256 %m))
  (results %h))"#,
    );
    let hex = callee
        .hash
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let root = commit(&format!(
        r#"(program [crypto] ((%m bytes)) -> (bytes)
  (%r (call #{hex} [crypto] (bytes) -> (bytes) %m))
  (results %r))"#
    ));
    let mut map = std::collections::BTreeMap::new();
    map.insert(binaric::ir::SubgraphHash(callee.hash), callee.clone());
    map.insert(binaric::ir::SubgraphHash(root.hash), root.clone());
    let res = MapResolver(map);
    assert!(
        enforce_crypto_profile(&root, Some("root"), &res, None, CryptoProfile::Default).is_ok()
    );
    let err = enforce_crypto_profile(&root, Some("root"), &res, None, CryptoProfile::Cnsa2)
        .expect_err("transitive sha256 must be rejected");
    assert!(err.contains("binaric.crypto.sha256"), "{err}");
    assert!(
        err.contains(&hex[..12]),
        "names the offending subgraph: {err}"
    );

    // Admitted: sha384, hmac_sha384, ml_dsa_87, ml_kem_1024, aes_256_gcm opens.
    for alg in [
        "hmac_sha384",
        "ml_dsa_87",
        "ml_kem_1024",
        "aes_256_gcm",
        "hmac_sha512",
    ] {
        let open = commit(&format!(
            r#"(program [crypto] ((%ks (cap keystore)) (%m bytes)) -> ((cap keystore))
  (%slot (const str "k"))
  ((%ks1 %op1) (bedrock key_open_{alg} %ks %slot))
  (%unit (const bool false))
  ((%ks2) (match %op1
    (arm 0 (%k {pk})
      ((%rok %rerr) (bedrock key_release_{alg}/2 %k))
      (results %ks1))
    (arm 1 (%e) (results %ks1))))
  (results %ks2))"#,
            pk = if matches!(alg, "ml_dsa_87" | "ml_kem_1024") {
                "%pk"
            } else {
                ""
            }
        ));
        enforce_crypto_profile(
            &open,
            None,
            &MapResolver(Default::default()),
            None,
            CryptoProfile::Cnsa2,
        )
        .unwrap_or_else(|e| panic!("{alg} must be admitted: {e}"));
    }
    // Rejected: every legacy family.
    for alg in ["hmac_sha256", "ed25519"] {
        let pk = if alg == "ed25519" { "%pk" } else { "" };
        let open = commit(&format!(
            r#"(program [crypto] ((%ks (cap keystore))) -> ((cap keystore))
  (%slot (const str "k"))
  ((%ks1 %op1) (bedrock key_open_{alg} %ks %slot))
  ((%ks2) (match %op1
    (arm 0 (%k {pk})
      ((%rok %rerr) (bedrock key_release_{alg}/2 %k))
      (results %ks1))
    (arm 1 (%e) (results %ks1))))
  (results %ks2))"#
        ));
        let err = enforce_crypto_profile(
            &open,
            None,
            &MapResolver(Default::default()),
            None,
            CryptoProfile::Cnsa2,
        )
        .expect_err(alg);
        assert!(err.contains(&format!("key_open_{alg}")), "{err}");
        assert!(err.contains(&format!("key_release_{alg}/2")), "{err}");
    }
    assert_eq!(CryptoProfile::parse("cnsa-2.0"), Ok(CryptoProfile::Cnsa2));
    assert_eq!(CryptoProfile::parse("default"), Ok(CryptoProfile::Default));
    assert!(CryptoProfile::parse("fips").is_err());
}

#[test]
fn cli_profile_cnsa2_gates_run_and_validates_the_flag() {
    let dir = TempDir::new("prof");
    let sha256 = dir.file(
        "a.sexpr",
        b"(program [crypto] ((%m bytes)) -> (bytes)\n  (%h (bedrock sha256 %m))\n  (results %h))",
    );
    let sha384 = dir.file(
        "b.sexpr",
        b"(program [crypto] ((%m bytes)) -> (bytes)\n  (%h (bedrock sha384 %m))\n  (results %h))",
    );
    let run = |file: &str, profile: &str| {
        Command::new(bin())
            .args(["run", file, "--profile", profile, "#x\"616263\""])
            .output()
            .unwrap()
    };
    assert!(run(&sha256, "default").status.success());
    let out = run(&sha256, "cnsa-2.0");
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("binaric.crypto.sha256"),
        "{}",
        stderr(&out)
    );
    assert!(run(&sha384, "cnsa-2.0").status.success());
    let out = run(&sha384, "fips-140");
    assert!(!out.status.success(), "unknown profile name");
}

// ---------------------------------------------------------------------------------------------
// file:// key material format
// ---------------------------------------------------------------------------------------------

#[test]
fn file_key_format_rules_and_size_limits() {
    let dir = TempDir::new("fmt");
    let code = |name: &str, data: &[u8]| -> i64 {
        let p = dir.file(&format!("{name}.key"), data);
        let f = flags(&[("k", &format!("file://{p}"))], None);
        let src = open_twice_program("k", "hmac_sha384", "hmac_sha384");
        let r = rec_only(name, &src, &[ks_arg(), abc()], &f);
        i64_of(&r[4])
    };
    let raw48: Vec<u8> = (0..48u8).map(|i| 0x80 + i).collect();
    assert_eq!(code("hex", KEY48.as_bytes()), 0);
    assert_eq!(code("hex_crlf", format!("  {KEY48}\r\n").as_bytes()), 0);
    assert_eq!(code("hex_upper", KEY48.to_uppercase().as_bytes()), 0);
    assert_eq!(code("raw", &raw48), 0);
    assert_eq!(code("raw_no_trim", &raw48), 0);
    assert_eq!(
        code("short_hex", &KEY48.as_bytes()[..94]),
        22,
        "47-byte key"
    );
    assert_eq!(
        code("long_hex", format!("{KEY48}00").as_bytes()),
        22,
        "49-byte key"
    );
    assert_eq!(code("odd_hex", &KEY48.as_bytes()[..95]), 22);
    assert_eq!(code("empty", b""), 22);
    assert_eq!(
        code("huge", &vec![0x80u8; 4096]),
        22,
        "over the 1024 byte cap"
    );
    // A directory is not key material.
    let f = flags(&[("k", &format!("file://{}", dir.path.display()))], None);
    let r = rec_only(
        "dir",
        &open_twice_program("k", "hmac_sha384", "hmac_sha384"),
        &[ks_arg(), abc()],
        &f,
    );
    assert_eq!(i64_of(&r[4]), 22);
}
