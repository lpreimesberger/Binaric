//! v0.22: domain-separated ML-DSA-87 verification and the read-only trust keyring.
//!
//! Wire ops `199..=202`, `(cap trust)` wire 31, effect `trust` (bit 15). `HASH_FORMAT_VERSION`
//! stays 3. `sign_mldsa87` stays pinned to `binaric-crypto-v1`.

use binaric::bundle::{write_keypair_files, Bundle, SIG_ALG_ML_DSA_87};
use binaric::bytecode::{compile_to_bytecode, vm_exec, BedrockExtOp};
use binaric::embed_demo::embed_outputs_to_host;
use binaric::hash::{canonicalize_and_hash, CommittedProgram, HASH_FORMAT_VERSION};
use binaric::interp::{
    exec_with_resolver, EmptyResolver, HostArg, HostEnv, HostResult, RecordingHost,
};
use binaric::ir::{BedrockId, CapLaw, CapWire, EffectMask, ResourceId, Type, V022_BEDROCKS};
use binaric::llvm::{compile_to_native, emit_llvm_module};
use binaric::os_host::OsHost;
use binaric::sexpr::parse_program;
use binaric::store::Store;
use binaric::trust::{entry_for_add, load_trust_dir, write_trust_entry, TrustRing};
use binaric_crypto_rt::{mldsa87_keygen, mldsa87_sign, sha256_digest, RUNTIME_CRYPTO_CTX};
use binaric_embed::{
    vm_exec as embed_vm_exec, EmbedHost, HostArg as EmbedHostArg, ResourceId as EmbedRes,
    SliceResolver, VmScratch, XipImage,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const FUEL: u64 = 2_000_000;
const EINVAL: i64 = 22;
const ENOENT: i64 = 2;
const ENOSYS: i64 = 38;
const BUNDLE_CTX: &[u8] = b"binaric-bundle-v1";

fn commit(src: &str) -> CommittedProgram {
    let prog = parse_program(src).unwrap_or_else(|e| panic!("parse failed: {e}\n{src}"));
    canonicalize_and_hash(&prog).unwrap_or_else(|e| panic!("check failed: {e}\n{src}"))
}

fn rejection(src: &str) -> String {
    match parse_program(src) {
        Err(e) => e.to_string(),
        Ok(p) => match canonicalize_and_hash(&p) {
            Err(e) => format!("{e:?}"),
            Ok(_) => panic!("accepted:\n{src}"),
        },
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn interp<H: HostEnv>(p: &CommittedProgram, args: &[HostArg], host: &mut H) -> Vec<HostResult> {
    exec_with_resolver(p, args.to_vec(), host, &EmptyResolver, FUEL).expect("interp")
}

fn birc<H: HostEnv>(p: &CommittedProgram, args: &[HostArg], host: &mut H) -> Vec<HostResult> {
    let image = compile_to_bytecode(p);
    vm_exec(&image, args.to_vec(), host, &EmptyResolver, FUEL).expect("BIRC")
}

fn both<H: HostEnv + Default>(
    p: &CommittedProgram,
    args: &[HostArg],
    mut host: impl FnMut() -> H,
) -> Vec<HostResult> {
    let a = interp(p, args, &mut host());
    let b = birc(p, args, &mut host());
    assert_eq!(a, b, "interp and BIRC");
    a
}

fn b(r: &HostResult) -> bool {
    match r {
        HostResult::Bool(v) => *v,
        other => panic!("bool, got {other:?}"),
    }
}

fn i(r: &HostResult) -> i64 {
    match r {
        HostResult::I64(v) => *v,
        other => panic!("i64, got {other:?}"),
    }
}

fn s(r: &HostResult) -> &str {
    match r {
        HostResult::Str(v) => v,
        other => panic!("str, got {other:?}"),
    }
}

fn bytes(r: &HostResult) -> &[u8] {
    match r {
        HostResult::Bytes(v) => v,
        other => panic!("bytes, got {other:?}"),
    }
}

struct Temp(PathBuf);

impl Temp {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("binaric-v022-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn contracts_are_additive_and_pinned() {
    assert_eq!(HASH_FORMAT_VERSION, 3);
    assert_eq!(ResourceId::Trust.wire_repr(), CapWire::Simple(31));
    assert_eq!(ResourceId::from_simple_wire(31), Some(ResourceId::Trust));
    assert_eq!(ResourceId::from_name("trust"), Some(ResourceId::Trust));
    assert!(Type::Cap(ResourceId::Trust).is_linear());
    assert_eq!(EffectMask::TRUST.bits(), 1 << 15);
    assert_eq!(
        EffectMask::ALL_KNOWN_BITS & EffectMask::TRUST.bits(),
        EffectMask::TRUST.bits()
    );
    assert!(!BedrockId::VerifyMlDsa87Ctx.cnsa2_rejects());
    let expect = [
        (
            199u8,
            "verify_mldsa87_ctx",
            "binaric.crypto.verify_mldsa87_ctx/1",
            EffectMask::CRYPTO,
            vec![Type::Bytes, Type::Bytes, Type::Bytes, Type::Bytes],
            vec![Type::Bool],
        ),
        (
            200,
            "trust_count",
            "binaric.trust.count/1",
            EffectMask::TRUST,
            vec![Type::Cap(ResourceId::Trust)],
            vec![Type::Cap(ResourceId::Trust), Type::I64],
        ),
        (
            201,
            "trust_lookup",
            "binaric.trust.lookup/1",
            EffectMask::TRUST,
            vec![Type::Cap(ResourceId::Trust), Type::Bytes],
            vec![
                Type::Cap(ResourceId::Trust),
                Type::Bool,
                Type::I64,
                Type::Bytes,
                Type::Str,
                Type::Str,
                Type::I64,
            ],
        ),
        (
            202,
            "trust_at",
            "binaric.trust.at/1",
            EffectMask::TRUST,
            vec![Type::Cap(ResourceId::Trust), Type::I64],
            vec![
                Type::Cap(ResourceId::Trust),
                Type::Bool,
                Type::I64,
                Type::Bytes,
                Type::Bytes,
                Type::Str,
                Type::Str,
                Type::I64,
            ],
        ),
    ];
    for (id, (op, name, contract, effect, ins, outs)) in V022_BEDROCKS.into_iter().zip(expect) {
        assert_eq!(id.name(), name);
        assert_eq!(id.contract_id(), contract);
        assert_eq!(id.effect(), effect);
        assert_eq!(id.cap_law(), CapLaw::Preserve);
        assert_eq!(id.input_types(), ins);
        assert_eq!(id.output_types(), outs);
        assert_eq!(BedrockExtOp::from_bedrock_id(id).map(|o| o as u8), Some(op));
        assert_eq!(
            BedrockExtOp::from_u8(op).map(|o| o.to_bedrock_id()),
            Some(id)
        );
    }
    assert_eq!(BedrockExtOp::from_u8(222), None);
    assert_eq!(
        &BedrockId::ALL[BedrockId::ALL.len() - 23..BedrockId::ALL.len() - 19],
        &V022_BEDROCKS
    );
}

const VERIFY: &str = r#"(program [crypto] ((%pk bytes) (%msg bytes) (%ctx bytes) (%sig bytes)) -> (bool)
  (%ok (bedrock verify_mldsa87_ctx %pk %msg %ctx %sig))
  (results %ok))"#;

const VERIFY_PINNED: &str = r#"(program [crypto] ((%pk bytes) (%msg bytes) (%sig bytes)) -> (bool)
  (%ok (bedrock verify_mldsa87 %pk %msg %sig))
  (results %ok))"#;

#[test]
fn verify_ctx_checks_a_real_bundle_signature_on_interp_birc_and_native() {
    let dir = Temp::new("bundle-sig");
    let store = Store::open(dir.0.join("store")).unwrap();
    let program = parse_program(
        r#"(program [] ((%n i64)) -> (i64)
  (results %n))"#,
    )
    .unwrap();
    let hash = store
        .put(&canonicalize_and_hash(&program).unwrap())
        .unwrap();
    store.bind_name("app", hash).unwrap();
    let (raw, _) = Bundle::export_from_store(&store, &["app".to_string()], false, None).unwrap();
    let (key, _) = write_keypair_files(&dir.0.join("signer"), SIG_ALG_ML_DSA_87).unwrap();
    let (alg, public, secret) = key.decoded_keys().unwrap();
    let (signed, bundle) = Bundle::sign_bundle_bytes(&raw, alg, &public, &secret).unwrap();
    assert!(!signed.is_empty());
    let sig = &bundle.signatures[0];
    assert_eq!(sig.pubkey, public);

    let p = commit(VERIFY);
    let good = [
        HostArg::Bytes(public.clone()),
        HostArg::Bytes(bundle.bundle_id.to_vec()),
        HostArg::Bytes(BUNDLE_CTX.to_vec()),
        HostArg::Bytes(sig.sig.clone()),
    ];
    let r = both(&p, &good, RecordingHost::default);
    assert!(b(&r[0]), "bundle context must verify");

    let wrong_ctx = [
        HostArg::Bytes(public.clone()),
        HostArg::Bytes(bundle.bundle_id.to_vec()),
        HostArg::Bytes(RUNTIME_CRYPTO_CTX.to_vec()),
        HostArg::Bytes(sig.sig.clone()),
    ];
    assert!(!b(&both(&p, &wrong_ctx, RecordingHost::default)[0]));

    let long = vec![b'x'; 256];
    let too_long = [
        HostArg::Bytes(public.clone()),
        HostArg::Bytes(bundle.bundle_id.to_vec()),
        HostArg::Bytes(long),
        HostArg::Bytes(sig.sig.clone()),
    ];
    assert!(!b(&both(&p, &too_long, RecordingHost::default)[0]));

    // Guest verification without a context stays pinned to binaric-crypto-v1.
    let pinned = commit(VERIFY_PINNED);
    let pinned_args = [
        HostArg::Bytes(public.clone()),
        HostArg::Bytes(bundle.bundle_id.to_vec()),
        HostArg::Bytes(sig.sig.clone()),
    ];
    assert!(!b(&both(&pinned, &pinned_args, RecordingHost::default)[0]));

    let crypto_sig = mldsa87_sign(&secret, b"hello", RUNTIME_CRYPTO_CTX).unwrap();
    let crypto_args = [
        HostArg::Bytes(public.clone()),
        HostArg::Bytes(b"hello".to_vec()),
        HostArg::Bytes(RUNTIME_CRYPTO_CTX.to_vec()),
        HostArg::Bytes(crypto_sig.clone()),
    ];
    assert!(b(&both(&p, &crypto_args, RecordingHost::default)[0]));
    let pinned_crypto = [
        HostArg::Bytes(public.clone()),
        HostArg::Bytes(b"hello".to_vec()),
        HostArg::Bytes(crypto_sig),
    ];
    assert!(b(&both(&pinned, &pinned_crypto, RecordingHost::default)[0]));

    let elf = dir.0.join("verify-elf");
    compile_to_native(&p, &EmptyResolver, &elf).expect("native verify_mldsa87_ctx");
    let out = Command::new(&elf)
        .arg(format!("#x\"{}\"", hex(&public)))
        .arg(format!("#x\"{}\"", hex(&bundle.bundle_id)))
        .arg(format!("#x\"{}\"", hex(BUNDLE_CTX)))
        .arg(format!("#x\"{}\"", hex(&sig.sig)))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "true");

    let embed = embed_verify(&p, &good);
    assert!(b(&embed[0]), "embed verifies with the bundle context");
}

fn embed_verify(p: &CommittedProgram, args: &[HostArg]) -> Vec<HostResult> {
    let bytes = compile_to_bytecode(p).to_exec_bytes();
    let xip = XipImage::validate(&bytes, u64::MAX).expect("image");
    let owned: Vec<Vec<u8>> = args
        .iter()
        .map(|a| match a {
            HostArg::Bytes(b) => b.clone(),
            _ => panic!("bytes"),
        })
        .collect();
    let embed_args: Vec<EmbedHostArg<'_>> = owned.iter().map(|b| EmbedHostArg::Bytes(b)).collect();
    let mut scratch: VmScratch<64, 32768> = VmScratch::new();
    let outs = embed_vm_exec(
        &xip,
        &embed_args,
        &mut NoHost,
        &SliceResolver(&[]),
        &mut scratch,
        FUEL,
    )
    .expect("embed");
    embed_outputs_to_host(&xip, &outs).expect("outputs")
}

const LOOKUP: &str = r#"(program [trust] ((%t (cap trust)) (%fp bytes)) -> ((cap trust) bool i64 bytes str str i64)
  ((%t1 %found %alg %pk %label %roles %err) (bedrock trust_lookup %t %fp))
  (results %t1 %found %alg %pk %label %roles %err))"#;

const COUNT: &str = r#"(program [trust] ((%t (cap trust))) -> ((cap trust) i64)
  ((%t1 %n) (bedrock trust_count %t))
  (results %t1 %n))"#;

const AT: &str = r#"(program [trust] ((%t (cap trust)) (%i i64)) -> ((cap trust) bool i64 bytes bytes str str i64)
  ((%t1 %found %alg %pk %fp %label %roles %err) (bedrock trust_at %t %i))
  (results %t1 %found %alg %pk %fp %label %roles %err))"#;

fn ring_with(entries: Vec<binaric::trust::TrustEntry>) -> TrustRing {
    TrustRing::from_entries(entries).unwrap()
}

#[test]
fn trust_ops_cover_einval_enoent_enosys_and_sorted_order() {
    let dir = Temp::new("ring");
    let (key_a, _) = write_keypair_files(&dir.0.join("a"), SIG_ALG_ML_DSA_87).unwrap();
    let (key_b, pub_b) = write_keypair_files(&dir.0.join("b"), SIG_ALG_ML_DSA_87).unwrap();
    let mut ea = entry_for_add(
        &dir.0.join("a.bpub.json"),
        "Alpha",
        vec!["catalog".into(), "author".into()],
    )
    .unwrap();
    let eb = entry_for_add(&dir.0.join("b.bpub.json"), "Beta", vec!["auditor".into()]).unwrap();
    ea.roles = vec!["author".into(), "catalog".into()];
    let _ = key_a;
    let _ = key_b;
    let mut ordered = [ea.clone(), eb.clone()];
    ordered.sort_by_key(|x| x.pubkey_sha256);
    let ring = ring_with(vec![ea.clone(), eb.clone()]);
    assert_eq!(ring.entries()[0].pubkey_sha256, ordered[0].pubkey_sha256);

    let lookup = commit(LOOKUP);
    let count = commit(COUNT);
    let at = commit(AT);
    let cap = HostArg::Cap(ResourceId::Trust);

    let none = both(&count, std::slice::from_ref(&cap), RecordingHost::default);
    assert_eq!(i(&none[1]), 0);
    let missing_ring = both(
        &lookup,
        &[cap.clone(), HostArg::Bytes(ea.pubkey_sha256.to_vec())],
        RecordingHost::default,
    );
    assert!(!b(&missing_ring[1]));
    assert_eq!(i(&missing_ring[6]), ENOSYS);
    let bad = both(
        &lookup,
        &[cap.clone(), HostArg::Bytes(vec![1, 2, 3])],
        RecordingHost::default,
    );
    assert_eq!(i(&bad[6]), EINVAL);
    let at_none = both(&at, &[cap.clone(), HostArg::I64(0)], RecordingHost::default);
    assert_eq!(i(&at_none[7]), ENOSYS);

    let mut host = RecordingHost {
        trust: Some(ring.clone()),
        ..Default::default()
    };
    let n = interp(&count, std::slice::from_ref(&cap), &mut host);
    assert_eq!(i(&n[1]), 2);
    let hit = interp(
        &lookup,
        &[cap.clone(), HostArg::Bytes(ea.pubkey_sha256.to_vec())],
        &mut host,
    );
    assert!(b(&hit[1]));
    assert_eq!(i(&hit[2]), i64::from(SIG_ALG_ML_DSA_87));
    assert_eq!(bytes(&hit[3]), ea.pubkey.as_slice());
    assert_eq!(s(&hit[4]), "Alpha");
    assert_eq!(s(&hit[5]), "author,catalog");
    assert_eq!(i(&hit[6]), 0);
    let miss_fp = sha256_digest(b"not-a-key");
    let miss = interp(
        &lookup,
        &[cap.clone(), HostArg::Bytes(miss_fp.to_vec())],
        &mut host,
    );
    assert!(!b(&miss[1]));
    assert_eq!(i(&miss[6]), ENOENT);

    let first = interp(&at, &[cap.clone(), HostArg::I64(0)], &mut host);
    assert!(b(&first[1]));
    assert_eq!(bytes(&first[4]), &ordered[0].pubkey_sha256);
    assert_eq!(s(&first[5]), ordered[0].label.as_str());
    let second = interp(&at, &[cap.clone(), HostArg::I64(1)], &mut host);
    assert_eq!(bytes(&second[4]), &ordered[1].pubkey_sha256);
    let oob = interp(&at, &[cap.clone(), HostArg::I64(2)], &mut host);
    assert_eq!(i(&oob[7]), ENOENT);
    let neg = interp(&at, &[cap.clone(), HostArg::I64(-1)], &mut host);
    assert_eq!(i(&neg[7]), ENOENT);

    let mut os = OsHost::new().with_trust(ring);
    let os_hit = birc(
        &lookup,
        &[cap.clone(), HostArg::Bytes(eb.pubkey_sha256.to_vec())],
        &mut os,
    );
    assert!(b(&os_hit[1]));
    assert_eq!(s(&os_hit[4]), "Beta");
    let _ = pub_b;

    // The signed bundle key is found by sha256(pubkey) inside a Binaric program.
    let fp = sha256_digest(&ea.pubkey);
    assert_eq!(fp, ea.pubkey_sha256);
}

#[test]
fn a_program_verifies_a_bundle_and_looks_the_signer_up() {
    let dir = Temp::new("viewer");
    let store = Store::open(dir.0.join("store")).unwrap();
    let program = parse_program("(program [] () -> () (results))").unwrap();
    let hash = store
        .put(&canonicalize_and_hash(&program).unwrap())
        .unwrap();
    store.bind_name("app", hash).unwrap();
    let (raw, _) = Bundle::export_from_store(&store, &["app".to_string()], false, None).unwrap();
    let (key, _) = write_keypair_files(&dir.0.join("signer"), SIG_ALG_ML_DSA_87).unwrap();
    let (alg, public, secret) = key.decoded_keys().unwrap();
    let (_, bundle) = Bundle::sign_bundle_bytes(&raw, alg, &public, &secret).unwrap();
    let sig = &bundle.signatures[0];
    let entry = entry_for_add(&dir.0.join("signer.bpub.json"), "CATCamp Official", vec![]).unwrap();
    let ring = ring_with(vec![entry.clone()]);

    let src = format!(
        r#"(program [crypto trust] ((%t (cap trust))) -> ((cap trust) bool bool str)
  (%pk (const bytes #x"{pk}"))
  (%msg (const bytes #x"{msg}"))
  (%ctx (const bytes #x"{ctx}"))
  (%sig (const bytes #x"{sig}"))
  (%ok (bedrock verify_mldsa87_ctx %pk %msg %ctx %sig))
  (%fp (bedrock sha256 %pk))
  ((%t1 %found %alg %out %label %roles %err) (bedrock trust_lookup %t %fp))
  (results %t1 %ok %found %label))"#,
        pk = hex(&public),
        msg = hex(&bundle.bundle_id),
        ctx = hex(BUNDLE_CTX),
        sig = hex(&sig.sig),
    );
    let p = commit(&src);
    let cap = HostArg::Cap(ResourceId::Trust);
    for engine in [0, 1] {
        let mut host = RecordingHost {
            trust: Some(ring.clone()),
            ..Default::default()
        };
        let r = if engine == 0 {
            interp(&p, std::slice::from_ref(&cap), &mut host)
        } else {
            birc(&p, std::slice::from_ref(&cap), &mut host)
        };
        assert!(b(&r[1]), "signature");
        assert!(b(&r[2]), "trusted");
        assert_eq!(s(&r[3]), "CATCamp Official");
    }
}

#[test]
fn linearity_effects_par_and_native_refusal() {
    let dropped = rejection(
        r#"(program [trust] ((%t (cap trust))) -> (i64)
  ((%t1 %n) (bedrock trust_count %t))
  (results %n))"#,
    );
    assert!(
        dropped.contains("UnconsumedLinear") || dropped.to_lowercase().contains("trust"),
        "{dropped}"
    );
    let undeclared = rejection(
        r#"(program [] ((%t (cap trust))) -> ((cap trust) i64)
  ((%t1 %n) (bedrock trust_count %t))
  (results %t1 %n))"#,
    );
    assert!(
        undeclared.contains("EffectViolation") || undeclared.contains("trust"),
        "{undeclared}"
    );

    let dir = Temp::new("par");
    let (_, _) = write_keypair_files(&dir.0.join("k"), SIG_ALG_ML_DSA_87).unwrap();
    let entry = entry_for_add(&dir.0.join("k.bpub.json"), "Key", vec![]).unwrap();
    let ring = ring_with(vec![entry]);
    let p = commit(
        r#"(program [trust] ((%t (cap trust))) -> ((cap trust) i64)
  ((%t2 %n)
    (par
      (branch ((%t1 (cap trust) %t)) -> ((cap trust) i64)
        ((%t3 %n1) (bedrock trust_count %t1))
        (results %t3 %n1))
      (branch () -> ()
        (results))))
  (results %t2 %n))"#,
    );
    let mut host = OsHost::new().with_trust(ring.clone());
    let r = interp(&p, &[HostArg::Cap(ResourceId::Trust)], &mut host);
    assert_eq!(i(&r[1]), 1);
    let mut host = OsHost::new().with_trust(ring);
    let r = birc(&p, &[HostArg::Cap(ResourceId::Trust)], &mut host);
    assert_eq!(i(&r[1]), 1);

    let err = emit_llvm_module(&commit(COUNT), &EmptyResolver).unwrap_err();
    let msg = format!("{err}");
    assert!(msg.contains("trust"), "{msg}");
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

#[test]
fn embed_trust_is_enosys_and_checks_digest_length_first() {
    let count = commit(COUNT);
    let bytes = compile_to_bytecode(&count).to_exec_bytes();
    let xip = XipImage::validate(&bytes, u64::MAX).expect("image");
    assert!(XipImage::validate(&bytes, !EffectMask::TRUST.bits()).is_err());
    let mut scratch: VmScratch<64, 4096> = VmScratch::new();
    let outs = embed_vm_exec(
        &xip,
        &[EmbedHostArg::Cap(EmbedRes::Trust)],
        &mut NoHost,
        &SliceResolver(&[]),
        &mut scratch,
        FUEL,
    )
    .expect("embed count");
    let r = embed_outputs_to_host(&xip, &outs).expect("outputs");
    assert_eq!(r[0], HostResult::Cap(ResourceId::Trust));
    assert_eq!(i(&r[1]), 0);

    let lookup = commit(LOOKUP);
    let run_lookup = |fp: &[u8]| {
        let bytes = compile_to_bytecode(&lookup).to_exec_bytes();
        let xip = XipImage::validate(&bytes, u64::MAX).expect("lookup");
        let mut scratch: VmScratch<64, 4096> = VmScratch::new();
        let outs = embed_vm_exec(
            &xip,
            &[EmbedHostArg::Cap(EmbedRes::Trust), EmbedHostArg::Bytes(fp)],
            &mut NoHost,
            &SliceResolver(&[]),
            &mut scratch,
            FUEL,
        )
        .expect("embed lookup");
        embed_outputs_to_host(&xip, &outs).expect("outputs")
    };
    let short = run_lookup(&[0u8; 3]);
    assert_eq!(i(&short[6]), EINVAL);
    let full = run_lookup(&[0u8; 32]);
    assert_eq!(i(&full[6]), ENOSYS);

    let at = commit(AT);
    let bytes = compile_to_bytecode(&at).to_exec_bytes();
    let xip = XipImage::validate(&bytes, u64::MAX).expect("at");
    let mut scratch: VmScratch<64, 4096> = VmScratch::new();
    let outs = embed_vm_exec(
        &xip,
        &[EmbedHostArg::Cap(EmbedRes::Trust), EmbedHostArg::I64(0)],
        &mut NoHost,
        &SliceResolver(&[]),
        &mut scratch,
        FUEL,
    )
    .expect("embed at");
    let r = embed_outputs_to_host(&xip, &outs).expect("outputs");
    assert_eq!(i(&r[7]), ENOSYS);
}

fn binaric(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_binaric"))
        .args(args)
        .output()
        .unwrap()
}

fn text(o: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

#[test]
fn trust_cli_add_list_show_rm_and_fail_closed_load() {
    let dir = Temp::new("cli");
    let trust = dir.0.join("trust");
    let (_, _) = write_keypair_files(&dir.0.join("one"), SIG_ALG_ML_DSA_87).unwrap();
    let key = dir.0.join("one.bpub.json");
    let trust_s = trust.to_str().unwrap();
    let add = binaric(&[
        "trust",
        "add",
        key.to_str().unwrap(),
        "--label",
        "Official",
        "--role",
        "catalog",
        "--role",
        "author",
        "--trust-dir",
        trust_s,
    ]);
    assert!(add.status.success(), "{}", text(&add));
    let list = binaric(&["trust", "list", "--trust-dir", trust_s]);
    assert!(list.status.success(), "{}", text(&list));
    let listed = String::from_utf8_lossy(&list.stdout);
    assert!(listed.contains("Official"), "{listed}");
    assert!(listed.contains("author,catalog"), "{listed}");
    let fp = listed.split_whitespace().next().unwrap().to_string();
    let show = binaric(&["trust", "show", &fp[..8], "--trust-dir", trust_s, "--json"]);
    assert!(show.status.success(), "{}", text(&show));
    let shown = String::from_utf8_lossy(&show.stdout);
    assert!(shown.contains("Official"), "{shown}");
    assert!(shown.contains("ml-dsa-87"), "{shown}");

    // Ambiguous prefix: keep adding keys until two fingerprints share a first hex digit.
    let mut prefixes = std::collections::BTreeMap::<char, String>::new();
    prefixes.insert(fp.chars().next().unwrap(), fp.clone());
    let mut ambiguous = None;
    for n in 0..40 {
        let name = format!("k{n}");
        let (_, _) = write_keypair_files(&dir.0.join(&name), SIG_ALG_ML_DSA_87).unwrap();
        let path = dir.0.join(format!("{name}.bpub.json"));
        let add = binaric(&[
            "trust",
            "add",
            path.to_str().unwrap(),
            "--label",
            &name,
            "--trust-dir",
            trust_s,
        ]);
        assert!(add.status.success(), "{}", text(&add));
        let ring = load_trust_dir(&trust).unwrap();
        for entry in ring.entries() {
            let hex = entry.fingerprint_hex();
            let c = hex.chars().next().unwrap();
            if let Some(prev) = prefixes.get(&c) {
                if prev != &hex {
                    ambiguous = Some(c.to_string());
                    break;
                }
            } else {
                prefixes.insert(c, hex);
            }
        }
        if ambiguous.is_some() {
            break;
        }
    }
    let prefix = ambiguous.expect("two keys sharing a prefix");
    let rm = binaric(&["trust", "rm", &prefix, "--trust-dir", trust_s]);
    assert!(!rm.status.success(), "{}", text(&rm));
    assert!(text(&rm).contains("matches"), "{}", text(&rm));

    let rm = binaric(&["trust", "rm", &fp, "--trust-dir", trust_s]);
    assert!(rm.status.success(), "{}", text(&rm));
    let show = binaric(&["trust", "show", &fp, "--trust-dir", trust_s]);
    assert!(!show.status.success());

    let bad = trust.join("deadbeef.btrust.json");
    fs::write(&bad, "{").unwrap();
    let err = load_trust_dir(&trust).unwrap_err();
    assert!(err.contains("corrupt"), "{err}");
    fs::remove_file(&bad).unwrap();

    let entry = entry_for_add(&key, "Again", vec![]).unwrap();
    write_trust_entry(&trust, &entry).unwrap();
    let path = trust.join(format!("{}.btrust.json", entry.fingerprint_hex()));
    let mut body = fs::read_to_string(&path).unwrap();
    body = body.replace(&entry.fingerprint_hex(), &"00".repeat(32));
    fs::write(&path, body).unwrap();
    let err = load_trust_dir(&trust).unwrap_err();
    assert!(
        err.contains("does not match") || err.contains("file name"),
        "{err}"
    );

    // Bundle verify accepts a signer that lives only in the trust directory.
    let store = Store::open(dir.0.join("store")).unwrap();
    let program = parse_program("(program [] () -> () (results))").unwrap();
    let hash = store
        .put(&canonicalize_and_hash(&program).unwrap())
        .unwrap();
    store.bind_name("app", hash).unwrap();
    let (raw, _) = Bundle::export_from_store(&store, &["app".to_string()], false, None).unwrap();
    let (signer, _) = write_keypair_files(&dir.0.join("signer"), SIG_ALG_ML_DSA_87).unwrap();
    let (alg, public, secret) = signer.decoded_keys().unwrap();
    let (signed, _) = Bundle::sign_bundle_bytes(&raw, alg, &public, &secret).unwrap();
    let bnr = dir.0.join("signed.bnr");
    fs::write(&bnr, signed).unwrap();
    let only = dir.0.join("only");
    let signer_entry = entry_for_add(&dir.0.join("signer.bpub.json"), "Signer", vec![]).unwrap();
    write_trust_entry(&only, &signer_entry).unwrap();
    let (_, _) = write_keypair_files(&dir.0.join("other"), SIG_ALG_ML_DSA_87).unwrap();
    let other = dir.0.join("other.bpub.json");
    let refused = binaric(&[
        "bundle",
        "verify",
        bnr.to_str().unwrap(),
        "--require-signed",
        "--trust",
        other.to_str().unwrap(),
    ]);
    assert!(!refused.status.success(), "{}", text(&refused));
    let ok = binaric(&[
        "bundle",
        "verify",
        bnr.to_str().unwrap(),
        "--require-signed",
        "--trust-dir",
        only.to_str().unwrap(),
    ]);
    assert!(ok.status.success(), "{}", text(&ok));
}

#[test]
fn keygen_helper_is_available() {
    let (pk, _) = mldsa87_keygen().unwrap();
    assert_eq!(pk.len(), 2592);
}

fn _path_ty(_: &Path) {}
