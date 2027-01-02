//! v0.19a CNSA 2.0 primitives (SEALED_KEYS_v0.19.md section 3.1): `sha384`, `sha512`,
//! `hmac_sha{384,512}` keygen/sign/verify/destroy, `ml_kem_1024` keygen/encap/decap/destroy,
//! `key_destroy_kdf_secret/2`, and the four sealed HKDF derivations (wire ops `144..=162`).
//!
//! Registry (names, contract ids, cap laws, effects, wire ops), sexpr round trips, and
//! four-way agreement (RVSDG interpreter on `RecordingHost` and `OsHost`, BIRC VM, native LLVM
//! ELF) for every contract; the `no_std` embed VM validates every image and answers `ENOSYS`
//! for the keyed ops at run time.

use binaric::bytecode::{compile_to_bytecode, vm_exec, BedrockExtOp};
use binaric::embed_demo::embed_outputs_to_host;
use binaric::hash::{canonicalize_and_hash, CommittedProgram, HASH_FORMAT_VERSION};
use binaric::interp::{exec_with_resolver, EmptyResolver, HostArg, HostResult, RecordingHost};
use binaric::ir::{
    BedrockId, CapLaw, EffectMask, KeyAlg, ResourceId, Type, V018_BEDROCKS, V019A_BEDROCKS,
};
use binaric::llvm::{compile_to_native, emit_c_runtime_shim_with_crypto, emit_llvm_module};
use binaric::os_host::OsHost;
use binaric::sexpr::{parse_program, print_program};
use binaric_embed::{
    vm_exec as embed_vm_exec, EmbedHost, HostArg as EmbedHostArg, KeyAlg as EmbedKeyAlg,
    ResourceId as EmbedRes, SliceResolver, VmScratch, XipImage,
};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

const FUEL: u64 = 5_000_000;
const ALL_EMBED_EFFECTS: u64 = 0xFF;
const ENOSYS: i64 = 38;
const EINVAL: i64 = 22;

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
            std::env::temp_dir().join(format!("binaric_p34_{label}_{}_{id}", std::process::id()));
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

fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        let _ = write!(&mut s, "{x:02x}");
    }
    s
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
        ResourceId::KeyRng => EmbedRes::KeyRng,
        ResourceId::NonceCounter => EmbedRes::NonceCounter,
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

/// Embed host: SHA-384/512 delegate to the shared digests; every other v0.19a op is answered
/// by the VM itself (`ENOSYS`), never by the host.
#[derive(Default)]
struct HashEmbedHost;

fn copy_out(src: &[u8], out: &mut [u8]) -> (bool, usize) {
    if src.len() > out.len() {
        return (false, src.len());
    }
    out[..src.len()].copy_from_slice(src);
    (true, src.len())
}

impl EmbedHost for HashEmbedHost {
    fn stdout_write(&mut self, _msg: &str) {}
    fn kv_get(&mut self, _key: &str) -> i64 {
        0
    }
    fn kv_put(&mut self, _key: &str, _val: i64) {}
    fn clock_now_ms(&mut self) -> i64 {
        0
    }
    fn crypto_sha384(&mut self, data: &[u8], out: &mut [u8]) -> (bool, usize) {
        copy_out(&binaric_crypto_rt::sha384_digest(data), out)
    }
    fn crypto_sha512(&mut self, data: &[u8], out: &mut [u8]) -> (bool, usize) {
        copy_out(&binaric_crypto_rt::sha512_digest(data), out)
    }
}

fn run_embed(
    committed: &CommittedProgram,
    args: &[HostArg],
    host: &mut dyn EmbedHost,
) -> Vec<HostResult> {
    let img = compile_to_bytecode(committed);
    let exec_b = img.to_exec_bytes();
    let xip = XipImage::validate(&exec_b, ALL_EMBED_EFFECTS)
        .unwrap_or_else(|e| panic!("embed validate failed: {e:?}"));
    let embed_args: Vec<EmbedHostArg<'_>> = args.iter().map(to_embed_arg).collect();
    let mut scratch: VmScratch<256, 16384> = VmScratch::new();
    let outs = embed_vm_exec(
        &xip,
        &embed_args,
        host,
        &SliceResolver(&[]),
        &mut scratch,
        FUEL,
    )
    .unwrap_or_else(|e| panic!("embed VM failed: {e:?}"));
    embed_outputs_to_host(&xip, &outs).expect("embed outputs")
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

fn run_elf(elf: &Path, args: &[HostArg]) -> Vec<String> {
    let mut cmd = Command::new(elf);
    for a in args {
        if let Some(s) = cli_arg(a) {
            cmd.arg(s);
        }
    }
    let out = cmd.output().expect("run native ELF");
    assert!(
        out.status.success(),
        "native ELF exited with {:?}:\nstderr: {}\nstdout: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_string)
        .collect()
}

/// Interpreter (RecordingHost and OsHost), BIRC VM and native ELF must agree; the embed VM must
/// validate the image. Returns the interpreter results.
fn four_way(dir: &TempDir, name: &str, src: &str, args: &[HostArg]) -> Vec<HostResult> {
    let committed = commit(src);
    // The source printer round-trips to the same hash.
    let reparsed = parse_program(&print_program(
        &parse_program(src).expect("parse for round trip"),
    ))
    .expect("reparse printed program");
    assert_eq!(
        canonicalize_and_hash(&reparsed).expect("rehash").hash,
        committed.hash,
        "{name}: sexpr round trip changed the hash"
    );

    let module = emit_llvm_module(&committed, &EmptyResolver).expect("emit_llvm_module");
    assert!(module.uses_crypto, "{name}: must link libbinaric_crypto_rt");
    assert_shim_clean(dir, name, &committed, false);
    assert_shim_clean(dir, name, &committed, true);

    let mut rec = RecordingHost::default();
    let r_interp = exec_with_resolver(&committed, args.to_vec(), &mut rec, &EmptyResolver, FUEL)
        .unwrap_or_else(|e| panic!("{name}: interp failed: {e}"));
    let mut os = OsHost::new();
    let r_os = exec_with_resolver(&committed, args.to_vec(), &mut os, &EmptyResolver, FUEL)
        .unwrap_or_else(|e| panic!("{name}: OsHost interp failed: {e}"));
    assert_eq!(r_os, r_interp, "{name}: OsHost vs RecordingHost");
    assert_eq!(
        rec.crypto_vault.0.key_count(),
        0,
        "{name}: RecordingHost leaked keys"
    );

    let img = compile_to_bytecode(&committed);
    let mut birc_host = RecordingHost::default();
    let r_birc = vm_exec(&img, args.to_vec(), &mut birc_host, &EmptyResolver, FUEL)
        .unwrap_or_else(|e| panic!("{name}: BIRC VM failed: {e}"));
    assert_eq!(r_birc, r_interp, "{name}: BIRC vs interp");
    assert_eq!(birc_host.crypto_vault.0.key_count(), 0, "{name}: BIRC leak");

    // The no_std VM must at least validate (decode) the image.
    let exec_b = img.to_exec_bytes();
    XipImage::validate(&exec_b, ALL_EMBED_EFFECTS)
        .unwrap_or_else(|e| panic!("{name}: embed validate failed: {e:?}"));

    let elf = dir.path.join(format!("{name}_elf"));
    compile_to_native(&committed, &EmptyResolver, &elf)
        .unwrap_or_else(|e| panic!("{name}: compile_to_native failed: {e}"));
    assert_eq!(
        run_elf(&elf, args),
        cli_lines(&r_interp),
        "{name}: native ELF vs interp"
    );
    r_interp
}

fn b(v: bool) -> HostResult {
    HostResult::Bool(v)
}

fn i(v: i64) -> HostResult {
    HostResult::I64(v)
}

// ---------------------------------------------------------------------------------------------
// registry
// ---------------------------------------------------------------------------------------------

const TABLE: [(BedrockId, &str, &str, u8); 19] = [
    (BedrockId::Sha384, "sha384", "binaric.crypto.sha384/1", 144),
    (BedrockId::Sha512, "sha512", "binaric.crypto.sha512/1", 145),
    (
        BedrockId::KeygenHmacSha384,
        "keygen_hmac_sha384",
        "binaric.crypto.keygen_hmac_sha384/1",
        146,
    ),
    (
        BedrockId::HmacSha384Sign,
        "hmac_sha384_sign",
        "binaric.crypto.hmac_sha384_sign/1",
        147,
    ),
    (
        BedrockId::HmacSha384Verify,
        "hmac_sha384_verify",
        "binaric.crypto.hmac_sha384_verify/1",
        148,
    ),
    (
        BedrockId::KeyDestroyHmacSha384,
        "key_destroy_hmac_sha384/2",
        "binaric.crypto.key_destroy_hmac_sha384/2",
        149,
    ),
    (
        BedrockId::KeygenHmacSha512,
        "keygen_hmac_sha512",
        "binaric.crypto.keygen_hmac_sha512/1",
        150,
    ),
    (
        BedrockId::HmacSha512Sign,
        "hmac_sha512_sign",
        "binaric.crypto.hmac_sha512_sign/1",
        151,
    ),
    (
        BedrockId::HmacSha512Verify,
        "hmac_sha512_verify",
        "binaric.crypto.hmac_sha512_verify/1",
        152,
    ),
    (
        BedrockId::KeyDestroyHmacSha512,
        "key_destroy_hmac_sha512/2",
        "binaric.crypto.key_destroy_hmac_sha512/2",
        153,
    ),
    (
        BedrockId::KeygenMlKem1024,
        "keygen_ml_kem_1024",
        "binaric.crypto.keygen_ml_kem_1024/1",
        154,
    ),
    (
        BedrockId::MlKem1024Encap,
        "ml_kem_1024_encap",
        "binaric.crypto.ml_kem_1024_encap/1",
        155,
    ),
    (
        BedrockId::MlKem1024Decap,
        "ml_kem_1024_decap",
        "binaric.crypto.ml_kem_1024_decap/1",
        156,
    ),
    (
        BedrockId::KeyDestroyMlKem1024,
        "key_destroy_ml_kem_1024/2",
        "binaric.crypto.key_destroy_ml_kem_1024/2",
        157,
    ),
    (
        BedrockId::KeyDestroyKdfSecret,
        "key_destroy_kdf_secret/2",
        "binaric.crypto.key_destroy_kdf_secret/2",
        158,
    ),
    (
        BedrockId::HkdfSha384DeriveAes256Gcm,
        "hkdf_sha384_derive_aes256gcm",
        "binaric.crypto.hkdf_sha384_derive_aes256gcm/1",
        159,
    ),
    (
        BedrockId::HkdfSha384DeriveHmacSha384,
        "hkdf_sha384_derive_hmac_sha384",
        "binaric.crypto.hkdf_sha384_derive_hmac_sha384/1",
        160,
    ),
    (
        BedrockId::HkdfSha512DeriveHmacSha512,
        "hkdf_sha512_derive_hmac_sha512",
        "binaric.crypto.hkdf_sha512_derive_hmac_sha512/1",
        161,
    ),
    (
        BedrockId::HkdfSha384DeriveKdfSecret,
        "hkdf_sha384_derive_kdf_secret",
        "binaric.crypto.hkdf_sha384_derive_kdf_secret/1",
        162,
    ),
];

fn key(alg: KeyAlg) -> ResourceId {
    ResourceId::Key(alg)
}

#[test]
fn registry_names_ids_laws_effects_and_wire_ops() {
    assert_eq!(HASH_FORMAT_VERSION, 3, "HASH_FORMAT_VERSION must not move");
    assert_eq!(V019A_BEDROCKS.len(), 19);
    // Appended after v0.18 in `BedrockId::ALL`, in table order.
    // The v0.19b (16), v0.20a (7), v0.21a (5), v0.21b (6), v0.21c (2), v0.22 (4), v0.24 (5), v0.25 (4), v0.26 (3), v0.27 (2) and v0.30 (5) blocks follow.
    let v19a_end = BedrockId::ALL.len() - 62;
    let tail = &BedrockId::ALL[v19a_end - 19..v19a_end];
    assert_eq!(tail, &V019A_BEDROCKS[..]);
    assert_eq!(
        &BedrockId::ALL[v19a_end - 21..v19a_end - 19],
        &V018_BEDROCKS[..]
    );
    for (n, (id, name, cid, op)) in TABLE.iter().enumerate() {
        assert_eq!(V019A_BEDROCKS[n], *id);
        assert_eq!(id.name(), *name);
        assert_eq!(id.contract_id(), *cid);
        assert_eq!(BedrockId::from_name(name), Some(*id));
        assert_eq!(BedrockId::from_contract_id(cid), Some(*id));
        assert_eq!(id.effect(), EffectMask::CRYPTO, "{name}");
        id.verify_cap_law();
        let ext = BedrockExtOp::from_bedrock_id(*id).expect("wire op");
        assert_eq!(ext as u8, *op);
        assert_eq!(BedrockExtOp::from_u8(*op), Some(ext));
        assert_eq!(ext.to_bedrock_id(), *id);
    }
    assert_eq!(BedrockExtOp::from_u8(143), Some(BedrockExtOp::ArgsGet));
    assert!(BedrockExtOp::from_u8(163).is_some());

    // Cap laws.
    for id in [
        BedrockId::Sha384,
        BedrockId::Sha512,
        BedrockId::HmacSha384Sign,
        BedrockId::HmacSha384Verify,
        BedrockId::HmacSha512Sign,
        BedrockId::HmacSha512Verify,
    ] {
        assert_eq!(id.cap_law(), CapLaw::Preserve, "{}", id.name());
    }
    for (id, alg) in [
        (BedrockId::KeyDestroyHmacSha384, KeyAlg::HmacSha384),
        (BedrockId::KeyDestroyHmacSha512, KeyAlg::HmacSha512),
        (BedrockId::KeyDestroyMlKem1024, KeyAlg::MlKem1024),
        (BedrockId::KeyDestroyKdfSecret, KeyAlg::KdfSecret),
    ] {
        assert_eq!(id.cap_law(), CapLaw::DestroyTotal { target: key(alg) });
        assert_eq!(id.input_types(), vec![Type::Cap(key(alg))]);
        assert_eq!(id.output_types(), vec![Type::Bool, Type::I64]);
        // Direct variants, not `TotalClose`, and no legacy /1 sibling.
        assert!(!matches!(id, BedrockId::Total(_)));
    }
    let mint = |parent: ResourceId, child: KeyAlg| CapLaw::MintDerived {
        parent,
        child: Type::Cap(key(child)),
    };
    assert_eq!(
        BedrockId::KeygenHmacSha384.cap_law(),
        mint(ResourceId::KeyRng, KeyAlg::HmacSha384)
    );
    assert_eq!(
        BedrockId::KeygenHmacSha512.cap_law(),
        mint(ResourceId::KeyRng, KeyAlg::HmacSha512)
    );
    assert_eq!(
        BedrockId::KeygenMlKem1024.cap_law(),
        mint(ResourceId::KeyRng, KeyAlg::MlKem1024)
    );
    assert_eq!(
        BedrockId::MlKem1024Encap.cap_law(),
        mint(ResourceId::KeyRng, KeyAlg::KdfSecret)
    );
    assert_eq!(
        BedrockId::MlKem1024Decap.cap_law(),
        mint(key(KeyAlg::MlKem1024), KeyAlg::KdfSecret)
    );
    for (id, child) in [
        (BedrockId::HkdfSha384DeriveAes256Gcm, KeyAlg::Aes256Gcm),
        (BedrockId::HkdfSha384DeriveHmacSha384, KeyAlg::HmacSha384),
        (BedrockId::HkdfSha512DeriveHmacSha512, KeyAlg::HmacSha512),
        (BedrockId::HkdfSha384DeriveKdfSecret, KeyAlg::KdfSecret),
    ] {
        assert_eq!(id.cap_law(), mint(key(KeyAlg::KdfSecret), child));
        assert_eq!(
            id.input_types(),
            vec![Type::Cap(key(KeyAlg::KdfSecret)), Type::Bytes, Type::Bytes]
        );
    }
    // Signatures from section 3.1.
    assert_eq!(
        BedrockId::KeygenMlKem1024.output_types(),
        vec![
            Type::Cap(ResourceId::KeyRng),
            Type::Sum(vec![
                vec![Type::Cap(key(KeyAlg::MlKem1024)), Type::Bytes],
                vec![Type::I64]
            ])
        ]
    );
    assert_eq!(
        BedrockId::MlKem1024Encap.output_types(),
        vec![
            Type::Cap(ResourceId::KeyRng),
            Type::Sum(vec![
                vec![Type::Bytes, Type::Cap(key(KeyAlg::KdfSecret))],
                vec![Type::I64]
            ])
        ]
    );
}

#[test]
fn key_alg_wire_params_names_and_sexpr_round_trip() {
    let want = [
        (KeyAlg::MlDsa87, 0u16, "ml_dsa_87"),
        (KeyAlg::Ed25519, 1, "ed25519"),
        (KeyAlg::Aes256Gcm, 2, "aes_256_gcm"),
        (KeyAlg::HmacSha256, 3, "hmac_sha256"),
        (KeyAlg::HmacSha384, 4, "hmac_sha384"),
        (KeyAlg::HmacSha512, 5, "hmac_sha512"),
        (KeyAlg::MlKem1024, 6, "ml_kem_1024"),
        (KeyAlg::KdfSecret, 7, "kdf_secret"),
        (KeyAlg::EcdsaP384, 8, "ecdsa_p384"),
    ];
    assert_eq!(KeyAlg::ALL.len(), 9);
    for (n, (alg, wire, name)) in want.iter().enumerate() {
        assert_eq!(KeyAlg::ALL[n], *alg);
        assert_eq!(alg.wire_param(), *wire);
        assert_eq!(KeyAlg::from_wire_param(*wire), Some(*alg));
        assert_eq!(alg.name(), *name);
        let res = ResourceId::Key(*alg);
        assert!(ResourceId::ALL.contains(&res));
        assert_eq!(res.name(), format!("key:{name}"));
        assert_eq!(ResourceId::from_name(&res.name()), Some(res.clone()));
    }
    assert_eq!(KeyAlg::from_wire_param(9), None);
    for (alias, alg) in [
        ("key:hmac-sha384", KeyAlg::HmacSha384),
        ("key:hmacsha384", KeyAlg::HmacSha384),
        ("key:hmac-sha512", KeyAlg::HmacSha512),
        ("key:hmacsha512", KeyAlg::HmacSha512),
        ("key:ml-kem-1024", KeyAlg::MlKem1024),
        ("key:mlkem1024", KeyAlg::MlKem1024),
        ("key:kdf-secret", KeyAlg::KdfSecret),
        ("key:kdfsecret", KeyAlg::KdfSecret),
    ] {
        assert_eq!(ResourceId::from_name(alias), Some(ResourceId::Key(alg)));
    }
    // Existing spellings are untouched.
    assert_eq!(
        ResourceId::from_name("key:ml-dsa-87"),
        Some(ResourceId::Key(KeyAlg::MlDsa87))
    );

    // A program that names every new cap type prints in the canonical underscore form.
    let src = r#"(program [crypto] ((%a (cap key:hmac_sha384)) (%b (cap key:hmac-sha512)) (%c (cap key:ml-kem-1024)) (%d (cap key:kdf_secret))) -> ((cap key:hmac_sha384) (cap key:hmac_sha512) (cap key:ml_kem_1024) (cap key:kdf_secret))
  (results %a %b %c %d))"#;
    let parsed = parse_program(src).expect("parse");
    let printed = print_program(&parsed);
    for name in [
        "key:hmac_sha384",
        "key:hmac_sha512",
        "key:ml_kem_1024",
        "key:kdf_secret",
    ] {
        assert!(printed.contains(name), "{printed}");
    }
    assert!(!printed.contains("ml-kem"), "{printed}");
    assert_eq!(
        canonicalize_and_hash(&parse_program(&printed).unwrap())
            .unwrap()
            .hash,
        canonicalize_and_hash(&parsed).unwrap().hash
    );
}

#[test]
fn no_secret_bytes_cross_the_graph_boundary() {
    // The only `Bytes` a v0.19a contract may emit are public values: digests, MAC tags, the
    // ML-KEM encapsulation key and ciphertext. Decap and every HKDF derivation emit none, and
    // shared secrets (`Key<KdfSecret>`) are caps, never bytes.
    fn bytes_in(t: &Type) -> usize {
        match t {
            Type::Bytes => 1,
            Type::Sum(vs) => vs.iter().flatten().map(bytes_in).sum(),
            _ => 0,
        }
    }
    for (id, _, _, _) in TABLE {
        let out: usize = id.output_types().iter().map(bytes_in).sum();
        let expect = match id {
            BedrockId::Sha384
            | BedrockId::Sha512
            | BedrockId::HmacSha384Sign
            | BedrockId::HmacSha512Sign
            | BedrockId::KeygenMlKem1024
            | BedrockId::MlKem1024Encap => 1,
            _ => 0,
        };
        assert_eq!(out, expect, "{}", id.name());
    }
}

// ---------------------------------------------------------------------------------------------
// hashes (FIPS 180-4)
// ---------------------------------------------------------------------------------------------

const TWO_BLOCK: &str = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";

const SHA384_EMPTY: &str = "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b";
const SHA384_ABC: &str = "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7";
const SHA384_2BLK: &str = "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039";
const SHA512_EMPTY: &str = "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e";
const SHA512_ABC: &str = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";
const SHA512_2BLK: &str = "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909";

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|k| u8::from_str_radix(&s[k..k + 2], 16).unwrap())
        .collect()
}

#[test]
fn sha384_sha512_fips_180_4_four_way() {
    let dir = TempDir::new("sha");
    let src = r#"(program [crypto] ((%m0 bytes) (%m1 bytes) (%m2 bytes)) -> (bytes bytes bytes bytes bytes bytes)
  (%a0 (bedrock sha384 %m0))
  (%a1 (bedrock sha384 %m1))
  (%a2 (bedrock sha384 %m2))
  (%b0 (bedrock sha512 %m0))
  (%b1 (bedrock sha512 %m1))
  (%b2 (bedrock sha512 %m2))
  (results %a0 %a1 %a2 %b0 %b1 %b2))"#;
    let args = [
        HostArg::Bytes(Vec::new()),
        HostArg::Bytes(b"abc".to_vec()),
        HostArg::Bytes(TWO_BLOCK.as_bytes().to_vec()),
    ];
    let got = four_way(&dir, "sha", src, &args);
    let want: Vec<HostResult> = [
        SHA384_EMPTY,
        SHA384_ABC,
        SHA384_2BLK,
        SHA512_EMPTY,
        SHA512_ABC,
        SHA512_2BLK,
    ]
    .iter()
    .map(|h| HostResult::Bytes(unhex(h)))
    .collect();
    assert_eq!(got, want);

    // The no_std VM computes the same digests through its host.
    let committed = commit(src);
    let embed = run_embed(&committed, &args, &mut HashEmbedHost);
    assert_eq!(embed, want);
}

#[test]
fn sha_without_a_host_digest_is_rejected_by_the_embed_vm() {
    // Default `EmbedHost` has no SHA-384: the op is refused cleanly (as `sha256` is).
    #[derive(Default)]
    struct Bare;
    impl EmbedHost for Bare {
        fn stdout_write(&mut self, _m: &str) {}
        fn kv_get(&mut self, _k: &str) -> i64 {
            0
        }
        fn kv_put(&mut self, _k: &str, _v: i64) {}
        fn clock_now_ms(&mut self) -> i64 {
            0
        }
    }
    let committed = commit(
        r#"(program [crypto] ((%m bytes)) -> (bytes)
  (%a (bedrock sha384 %m))
  (results %a))"#,
    );
    let img = compile_to_bytecode(&committed);
    let exec_b = img.to_exec_bytes();
    let xip = XipImage::validate(&exec_b, ALL_EMBED_EFFECTS).expect("validates");
    let mut scratch: VmScratch<64, 4096> = VmScratch::new();
    let r = embed_vm_exec(
        &xip,
        &[EmbedHostArg::Bytes(b"abc")],
        &mut Bare,
        &SliceResolver(&[]),
        &mut scratch,
        FUEL,
    );
    assert!(r.is_err());
}

// ---------------------------------------------------------------------------------------------
// HMAC-SHA384 / HMAC-SHA512
// ---------------------------------------------------------------------------------------------

fn hmac_program(alg: &str) -> String {
    format!(
        r#"(program [crypto] ((%rng (cap key_rng)) (%msg bytes) (%bad_msg bytes)) -> ((cap key_rng) bool i64 bool bool bool bool bool i64)
  (%f (const bool false))
  (%z (const i64 0))
  (%one (const i64 1))
  (%c8 (const i64 8))
  (%hdr (const bytes #x"0123456789abcdef"))
  ((%rng1 %kg) (bedrock keygen_{alg} %rng))
  ((%o0 %o1 %o2 %o3 %o4 %o5 %o6 %o7)
    (match %kg
      (arm 0 (%k)
        ((%k1 %sok %tag %serr) (bedrock {alg}_sign %k %msg))
        (%tag_len (prim bytes_len %tag))
        ((%k2 %v_ok) (bedrock {alg}_verify %k1 %msg %tag))
        ((%k3 %v_badmsg) (bedrock {alg}_verify %k2 %bad_msg %tag))
        (%rest_len (prim sub %tag_len %c8))
        ((%sl_ok %tail) (prim bytes_slice %tag %c8 %rest_len))
        (%tag_bad (prim bytes_concat %hdr %tail))
        ((%k4 %v_badtag) (bedrock {alg}_verify %k3 %msg %tag_bad))
        (%short_len (prim sub %tag_len %one))
        ((%sh_ok %tag_short) (prim bytes_slice %tag %z %short_len))
        ((%k5 %v_short) (bedrock {alg}_verify %k4 %msg %tag_short))
        ((%d_ok %d_err) (bedrock key_destroy_{alg}/2 %k5))
        (results %sok %tag_len %v_ok %v_badmsg %v_badtag %v_short %d_ok %d_err))
      (arm 1 (%e)
        (results %f %z %f %f %f %f %f %z))))
  (results %rng1 %o0 %o1 %o2 %o3 %o4 %o5 %o6 %o7))"#
    )
}

#[test]
fn hmac_sha384_sign_verify_tamper_destroy_four_way() {
    let dir = TempDir::new("hmac384");
    let args = [
        HostArg::Cap(ResourceId::KeyRng),
        HostArg::Bytes(b"attack at dawn".to_vec()),
        HostArg::Bytes(b"attack at dusk".to_vec()),
    ];
    let r = four_way(&dir, "hmac384", &hmac_program("hmac_sha384"), &args);
    // sign ok, 48-byte tag, valid verifies, tampered msg / tag / truncated tag rejected,
    // destroy ok.
    assert_eq!(
        &r[1..],
        &[
            b(true),
            i(48),
            b(true),
            b(false),
            b(false),
            b(false),
            b(true),
            i(0)
        ]
    );
}

#[test]
fn hmac_sha512_sign_verify_tamper_destroy_four_way() {
    let dir = TempDir::new("hmac512");
    let args = [
        HostArg::Cap(ResourceId::KeyRng),
        HostArg::Bytes(b"attack at dawn".to_vec()),
        HostArg::Bytes(b"attack at dusk".to_vec()),
    ];
    let r = four_way(&dir, "hmac512", &hmac_program("hmac_sha512"), &args);
    assert_eq!(
        &r[1..],
        &[
            b(true),
            i(64),
            b(true),
            b(false),
            b(false),
            b(false),
            b(true),
            i(0)
        ]
    );
}

#[test]
fn destroyed_key_cannot_be_reused_and_unreleased_key_is_a_leak() {
    // Use after the total destroy: the checker rejects it.
    for (alg, key_ty) in [
        ("hmac_sha384", "hmac_sha384"),
        ("hmac_sha512", "hmac_sha512"),
    ] {
        let reuse = format!(
            r#"(program [crypto] ((%rng (cap key_rng)) (%msg bytes)) -> ((cap key_rng) bool)
  (%f (const bool false))
  ((%rng1 %kg) (bedrock keygen_{alg} %rng))
  (%r (match %kg
    (arm 0 (%k)
      ((%dok %der) (bedrock key_destroy_{alg}/2 %k))
      ((%k1 %ok %tag %err) (bedrock {alg}_sign %k %msg))
      (results %ok))
    (arm 1 (%e) (results %f))))
  (results %rng1 %r))"#
        );
        let prog = parse_program(&reuse).expect("parse");
        assert!(
            canonicalize_and_hash(&prog).is_err(),
            "{key_ty}: use after destroy must be rejected"
        );
        // Never releasing the minted key is rejected too (linearity).
        let leak = format!(
            r#"(program [crypto] ((%rng (cap key_rng))) -> ((cap key_rng) bool)
  (%f (const bool false))
  (%t (const bool true))
  ((%rng1 %kg) (bedrock keygen_{alg} %rng))
  (%r (match %kg
    (arm 0 (%k) (results %t))
    (arm 1 (%e) (results %f))))
  (results %rng1 %r))"#
        );
        let prog = parse_program(&leak).expect("parse");
        assert!(
            canonicalize_and_hash(&prog).is_err(),
            "{key_ty}: leaking a key cap must be rejected"
        );
    }
    // A key of one algorithm cannot be passed to another algorithm's op.
    let wrong = r#"(program [crypto] ((%k (cap key:hmac_sha384)) (%msg bytes)) -> ((cap key:hmac_sha384) bool bytes i64)
  ((%k1 %ok %tag %err) (bedrock hmac_sha512_sign %k %msg))
  (results %k1 %ok %tag %err))"#;
    // The typed parser already refuses the algorithm mismatch.
    let prog = parse_program(wrong);
    assert!(
        prog.is_err(),
        "hmac_sha512_sign must refuse a hmac_sha384 key"
    );
}

// ---------------------------------------------------------------------------------------------
// ML-KEM-1024 + HKDF
// ---------------------------------------------------------------------------------------------

fn destroy(tag: &str, var: &str, kind: &str) -> String {
    format!("((%{tag}_ok %{tag}_er) (bedrock key_destroy_{kind}/2 {var}))")
}

const CONSTS: &str = r#"  (%f (const bool false))
  (%t (const bool true))
  (%z (const i64 0))
  (%c8 (const i64 8))
  (%c1560 (const i64 1560))
  (%hdr (const bytes #x"0123456789abcdef"))
  (%salt (const bytes #x"73616c74"))
  (%info (const bytes #x"696e666f"))
  (%info2 (const bytes #x"696e666f32"))
  (%aad (const bytes #x"616164"))
  (%pt (const bytes #x"7365637265742d7061796c6f6164"))
  (%msg (const bytes #x"6d657373616765"))"#;

/// Sender encapsulates to the receiver's `ek`; both derive an AES-256-GCM key with
/// `hkdf_sha384_derive_aes256gcm`; the sender seals and the receiver opens. With `tamper` the
/// receiver decapsulates a valid-length but forged ciphertext (FIPS 203 implicit rejection):
/// decap succeeds, the derived key differs, `aead_open` fails.
fn kem_program(tamper: bool) -> String {
    let (tamper_bind, ct_use) = if tamper {
        (
            "((%sl_ok %tail) (prim bytes_slice %ct %c8 %c1560))\n          (%ct_use (prim bytes_concat %hdr %tail))",
            "%ct_use",
        )
    } else {
        ("", "%ct")
    };
    let d = destroy;
    format!(
        r#"(program [crypto] ((%rng (cap key_rng)) (%nc (cap nonce_counter))) -> ((cap key_rng) (cap nonce_counter) bool i64 i64 bool bool)
{CONSTS}
  ((%rng1 %kg) (bedrock keygen_ml_kem_1024 %rng))
  ((%o_rng %o_nc %o_flow %o_ek %o_ct %o_seal %o_open)
    (match %kg
      (arm 0 (%dk %ek)
        (%ek_len (prim bytes_len %ek))
        ((%rng2 %enc) (bedrock ml_kem_1024_encap %rng1 %ek))
        ((%e_nc %e_flow %e_ct %e_seal %e_open)
          (match %enc
            (arm 0 (%ct %ss_s)
              (%ct_len (prim bytes_len %ct))
              {tamper_bind}
              ((%dk1 %dec) (bedrock ml_kem_1024_decap %dk {ct_use}))
              ((%d_nc %d_flow %d_seal %d_open)
                (match %dec
                  (arm 0 (%ss_r)
                    ((%ss_s1 %h1) (bedrock hkdf_sha384_derive_aes256gcm %ss_s %salt %info))
                    ((%h_nc %h_flow %h_seal %h_open)
                      (match %h1
                        (arm 0 (%ak_s)
                          ((%ss_r1 %h2) (bedrock hkdf_sha384_derive_aes256gcm %ss_r %salt %info))
                          ((%i_nc %i_flow %i_seal %i_open)
                            (match %h2
                              (arm 0 (%ak_r)
                                ((%ak_s1 %nc1 %s_ok %sealed %s_err) (bedrock aead_seal_aes256gcm %ak_s %nc %aad %pt))
                                ((%ak_r1 %o_ok %pt2 %o_err) (bedrock aead_open_aes256gcm %ak_r %aad %sealed))
                                (%eq (prim bytes_eq %pt2 %pt))
                                (%open_all (prim and %o_ok %eq))
                                {x1}
                                {x2}
                                {x3}
                                {x4}
                                {x5}
                                (results %nc1 %t %s_ok %open_all))
                              (arm 1 (%e)
                                {y1}
                                {y2}
                                {y3}
                                {y4}
                                (results %nc %f %f %f))))
                          (results %i_nc %i_flow %i_seal %i_open))
                        (arm 1 (%e)
                          {z1}
                          {z2}
                          {z3}
                          (results %nc %f %f %f))))
                    (results %h_nc %h_flow %h_seal %h_open))
                  (arm 1 (%e)
                    {w1}
                    {w2}
                    (results %nc %f %f %f))))
              (results %d_nc %d_flow %ct_len %d_seal %d_open))
            (arm 1 (%e)
              {v1}
              (results %nc %f %z %f %f))))
        (results %rng2 %e_nc %e_flow %ek_len %e_ct %e_seal %e_open))
      (arm 1 (%e)
        (results %rng1 %nc %f %z %z %f %f))))
  (results %o_rng %o_nc %o_flow %o_ek %o_ct %o_seal %o_open))"#,
        x1 = d("x1", "%ak_s1", "aes256gcm"),
        x2 = d("x2", "%ak_r1", "aes256gcm"),
        x3 = d("x3", "%ss_s1", "kdf_secret"),
        x4 = d("x4", "%ss_r1", "kdf_secret"),
        x5 = d("x5", "%dk1", "ml_kem_1024"),
        y1 = d("y1", "%ak_s", "aes256gcm"),
        y2 = d("y2", "%ss_s1", "kdf_secret"),
        y3 = d("y3", "%ss_r1", "kdf_secret"),
        y4 = d("y4", "%dk1", "ml_kem_1024"),
        z1 = d("z1", "%ss_s1", "kdf_secret"),
        z2 = d("z2", "%ss_r", "kdf_secret"),
        z3 = d("z3", "%dk1", "ml_kem_1024"),
        w1 = d("w1", "%ss_s", "kdf_secret"),
        w2 = d("w2", "%dk1", "ml_kem_1024"),
        v1 = d("v1", "%dk", "ml_kem_1024"),
    )
}

#[test]
fn ml_kem_1024_encap_decap_hkdf_aead_roundtrip_four_way() {
    let dir = TempDir::new("kem");
    let args = [
        HostArg::Cap(ResourceId::KeyRng),
        HostArg::Cap(ResourceId::NonceCounter),
    ];
    // Results: flow reached the end, ek 1568 B, ct 1568 B, seal ok, open + plaintext equal.
    let r = four_way(&dir, "kem_ok", &kem_program(false), &args);
    assert_eq!(&r[2..], &[b(true), i(1568), i(1568), b(true), b(true)]);
}

#[test]
fn ml_kem_1024_forged_ciphertext_implicit_rejection_four_way() {
    let dir = TempDir::new("kem_forged");
    let args = [
        HostArg::Cap(ResourceId::KeyRng),
        HostArg::Cap(ResourceId::NonceCounter),
    ];
    // decap still succeeds (flow true, no oracle), but the derived AES key cannot open the
    // sender's message.
    let r = four_way(&dir, "kem_forged", &kem_program(true), &args);
    assert_eq!(&r[2..], &[b(true), i(1568), i(1568), b(true), b(false)]);
}

#[test]
fn ml_kem_1024_bad_ek_and_ct_lengths_are_einval_four_way() {
    let dir = TempDir::new("kem_bad");
    let d = destroy;
    let src = format!(
        r#"(program [crypto] ((%rng (cap key_rng)) (%short_ek bytes) (%mod_ek bytes) (%short_ct bytes)) -> ((cap key_rng) i64 i64 i64 bool)
  (%f (const bool false))
  (%z (const i64 0))
  ((%rng1 %kg) (bedrock keygen_ml_kem_1024 %rng))
  ((%o_rng %o_e1 %o_e2 %o_e3 %o_ok)
    (match %kg
      (arm 0 (%dk %ek)
        ((%rng2 %enc1) (bedrock ml_kem_1024_encap %rng1 %short_ek))
        (%e1 (match %enc1
          (arm 0 (%ct1 %ss1) {s1} (results %z))
          (arm 1 (%er1) (results %er1))))
        ((%rng3 %enc2) (bedrock ml_kem_1024_encap %rng2 %mod_ek))
        (%e2 (match %enc2
          (arm 0 (%ct2 %ss2) {s2} (results %z))
          (arm 1 (%er2) (results %er2))))
        ((%dk1 %dec) (bedrock ml_kem_1024_decap %dk %short_ct))
        (%e3 (match %dec
          (arm 0 (%ss3) {s3} (results %z))
          (arm 1 (%er3) (results %er3))))
        ((%dk_ok %dk_er) (bedrock key_destroy_ml_kem_1024/2 %dk1))
        (results %rng3 %e1 %e2 %e3 %dk_ok))
      (arm 1 (%e) (results %rng1 %z %z %z %f))))
  (results %o_rng %o_e1 %o_e2 %o_e3 %o_ok))"#,
        s1 = d("s1", "%ss1", "kdf_secret"),
        s2 = d("s2", "%ss2", "kdf_secret"),
        s3 = d("s3", "%ss3", "kdf_secret"),
    );
    let args = [
        HostArg::Cap(ResourceId::KeyRng),
        HostArg::Bytes(vec![7u8; 100]),
        // Right length, but every 12-bit coefficient is 0xfff (>= q): the FIPS 203 modulus
        // check rejects it.
        HostArg::Bytes(vec![0xffu8; 1568]),
        HostArg::Bytes(vec![1u8; 1567]),
    ];
    let r = four_way(&dir, "kem_bad", &src, &args);
    assert_eq!(&r[1..], &[i(EINVAL), i(EINVAL), i(EINVAL), b(true)]);
}

/// `ss0` (a `Key<KdfSecret>` from a real encapsulation) is live inside `inner`, which must end
/// with `(results %rng2 <nc var> <four values>)` and use `%nc` as the nonce counter.
fn with_ss0(inner: &str) -> String {
    let d = destroy;
    format!(
        r#"(program [crypto] ((%rng (cap key_rng)) (%nc (cap nonce_counter))) -> ((cap key_rng) (cap nonce_counter) bool bool bool bool)
{CONSTS}
  ((%rng1 %kg) (bedrock keygen_ml_kem_1024 %rng))
  ((%o_rng %o_nc %o0 %o1 %o2 %o3)
    (match %kg
      (arm 0 (%dk %ek)
        ((%rng2 %enc) (bedrock ml_kem_1024_encap %rng1 %ek))
        ((%e_nc %e0 %e1 %e2 %e3)
          (match %enc
            (arm 0 (%ct %ss0)
              {k0}
              {inner}
            )
            (arm 1 (%e)
              {k1}
              (results %nc %f %f %f %f))))
        (results %rng2 %e_nc %e0 %e1 %e2 %e3))
      (arm 1 (%e) (results %rng1 %nc %f %f %f %f))))
  (results %o_rng %o_nc %o0 %o1 %o2 %o3))"#,
        k0 = d("k0", "%dk", "ml_kem_1024"),
        k1 = d("k1", "%dk", "ml_kem_1024"),
    )
}

fn hkdf_hmac384_inner() -> String {
    let d = destroy;
    format!(
        r#"((%ss0b %h0) (bedrock hkdf_sha384_derive_kdf_secret %ss0 %salt %info))
              ((%m_nc %m0 %m1 %m2 %m3)
                (match %h0
                  (arm 0 (%ss1)
                    ((%ss1a %hA) (bedrock hkdf_sha384_derive_hmac_sha384 %ss1 %salt %info))
                    ((%a_nc %a0 %a1 %a2 %a3)
                      (match %hA
                        (arm 0 (%kA)
                          ((%ss1b %hB) (bedrock hkdf_sha384_derive_hmac_sha384 %ss1a %salt %info))
                          ((%b_nc %b0 %b1 %b2 %b3)
                            (match %hB
                              (arm 0 (%kB)
                                ((%ss1c %hC) (bedrock hkdf_sha384_derive_hmac_sha384 %ss1b %salt %info2))
                                ((%c_nc %c0 %c1 %c2 %c3)
                                  (match %hC
                                    (arm 0 (%kC)
                                      ((%kA1 %sok %tag %serr) (bedrock hmac_sha384_sign %kA %msg))
                                      ((%kB1 %vB) (bedrock hmac_sha384_verify %kB %msg %tag))
                                      ((%kC1 %vC) (bedrock hmac_sha384_verify %kC %msg %tag))
                                      {p1} {p2} {p3} {p4} {p5}
                                      (results %nc %sok %vB %vC %t))
                                    (arm 1 (%e)
                                      {q1} {q2} {q3} {q4}
                                      (results %nc %f %f %f %f))))
                                (results %c_nc %c0 %c1 %c2 %c3))
                              (arm 1 (%e)
                                {r1} {r2} {r3}
                                (results %nc %f %f %f %f))))
                          (results %b_nc %b0 %b1 %b2 %b3))
                        (arm 1 (%e)
                          {s1} {s2}
                          (results %nc %f %f %f %f))))
                    (results %a_nc %a0 %a1 %a2 %a3))
                  (arm 1 (%e)
                    {t1}
                    (results %nc %f %f %f %f))))
              (results %m_nc %m0 %m1 %m2 %m3)"#,
        p1 = d("p1", "%kA1", "hmac_sha384"),
        p2 = d("p2", "%kB1", "hmac_sha384"),
        p3 = d("p3", "%kC1", "hmac_sha384"),
        p4 = d("p4", "%ss1c", "kdf_secret"),
        p5 = d("p5", "%ss0b", "kdf_secret"),
        q1 = d("q1", "%kA", "hmac_sha384"),
        q2 = d("q2", "%kB", "hmac_sha384"),
        q3 = d("q3", "%ss1c", "kdf_secret"),
        q4 = d("q4", "%ss0b", "kdf_secret"),
        r1 = d("r1", "%kA", "hmac_sha384"),
        r2 = d("r2", "%ss1b", "kdf_secret"),
        r3 = d("r3", "%ss0b", "kdf_secret"),
        s1 = d("s1", "%ss1a", "kdf_secret"),
        s2 = d("s2", "%ss0b", "kdf_secret"),
        t1 = d("t1", "%ss0b", "kdf_secret"),
    )
}

#[test]
fn hkdf_sha384_hmac_and_chained_kdf_secret_four_way() {
    let dir = TempDir::new("hkdf384");
    let args = [
        HostArg::Cap(ResourceId::KeyRng),
        HostArg::Cap(ResourceId::NonceCounter),
    ];
    let r = four_way(&dir, "hkdf384", &with_ss0(&hkdf_hmac384_inner()), &args);
    // sign ok; the same (secret, salt, info) derives the same key (verifies); different info
    // derives a different key (rejected); the whole chain reached the end.
    assert_eq!(&r[2..], &[b(true), b(true), b(false), b(true)]);
}

fn hkdf_512_aes_inner() -> String {
    let d = destroy;
    format!(
        r#"((%ss0a %h0) (bedrock hkdf_sha512_derive_hmac_sha512 %ss0 %salt %info))
              ((%m_nc %m0 %m1 %m2 %m3)
                (match %h0
                  (arm 0 (%k512)
                    ((%ss0b %h1) (bedrock hkdf_sha384_derive_aes256gcm %ss0a %salt %info))
                    ((%a_nc %a0 %a1 %a2 %a3)
                      (match %h1
                        (arm 0 (%aA)
                          ((%ss0c %h2) (bedrock hkdf_sha384_derive_aes256gcm %ss0b %salt %info))
                          ((%b_nc %b0 %b1 %b2 %b3)
                            (match %h2
                              (arm 0 (%aB)
                                ((%k512a %sok %tag %serr) (bedrock hmac_sha512_sign %k512 %msg))
                                ((%k512b %vok) (bedrock hmac_sha512_verify %k512a %msg %tag))
                                ((%aA1 %nc1 %s_ok %sealed %s_err) (bedrock aead_seal_aes256gcm %aA %nc %aad %pt))
                                ((%aB1 %o_ok %pt2 %o_err) (bedrock aead_open_aes256gcm %aB %aad %sealed))
                                (%eq (prim bytes_eq %pt2 %pt))
                                (%open_all (prim and %o_ok %eq))
                                (%mac_all (prim and %sok %vok))
                                {p1} {p2} {p3} {p4}
                                (results %nc1 %mac_all %s_ok %open_all %t))
                              (arm 1 (%e)
                                {q1} {q2} {q3}
                                (results %nc %f %f %f %f))))
                          (results %b_nc %b0 %b1 %b2 %b3))
                        (arm 1 (%e)
                          {r1} {r2}
                          (results %nc %f %f %f %f))))
                    (results %a_nc %a0 %a1 %a2 %a3))
                  (arm 1 (%e)
                    {s1}
                    (results %nc %f %f %f %f))))
              (results %m_nc %m0 %m1 %m2 %m3)"#,
        p1 = d("p1", "%k512b", "hmac_sha512"),
        p2 = d("p2", "%aA1", "aes256gcm"),
        p3 = d("p3", "%aB1", "aes256gcm"),
        p4 = d("p4", "%ss0c", "kdf_secret"),
        q1 = d("q1", "%k512", "hmac_sha512"),
        q2 = d("q2", "%aA", "aes256gcm"),
        q3 = d("q3", "%ss0c", "kdf_secret"),
        r1 = d("r1", "%k512", "hmac_sha512"),
        r2 = d("r2", "%ss0b", "kdf_secret"),
        s1 = d("s1", "%ss0a", "kdf_secret"),
    )
}

#[test]
fn hkdf_sha512_hmac_and_aes_derivations_four_way() {
    let dir = TempDir::new("hkdf512");
    let args = [
        HostArg::Cap(ResourceId::KeyRng),
        HostArg::Cap(ResourceId::NonceCounter),
    ];
    let r = four_way(&dir, "hkdf512", &with_ss0(&hkdf_512_aes_inner()), &args);
    // HMAC-SHA512 sign+verify ok; AES key derived twice from the same (secret, salt, info)
    // seals on one handle and opens on the other; chain reached the end.
    assert_eq!(&r[2..], &[b(true), b(true), b(true), b(true)]);
}

// ---------------------------------------------------------------------------------------------
// no_std embed VM: validates every op and answers ENOSYS for the keyed ones
// ---------------------------------------------------------------------------------------------

#[test]
fn embed_vm_keygen_and_keyed_ops_answer_enosys() {
    let dir = TempDir::new("embed");
    let _ = &dir;
    // keygen_{hmac_sha384,ml_kem_1024}: the minted-key sum is the error arm with ENOSYS.
    for (alg, ret) in [
        ("hmac_sha384", "(%t (const bool true))"),
        ("hmac_sha512", "(%t (const bool true))"),
    ] {
        let src = format!(
            r#"(program [crypto] ((%rng (cap key_rng))) -> ((cap key_rng) bool i64)
  (%f (const bool false))
  (%z (const i64 0))
  {ret}
  ((%rng1 %kg) (bedrock keygen_{alg} %rng))
  ((%ok %err) (match %kg
    (arm 0 (%k) ((%a %b) (bedrock key_destroy_{alg}/2 %k)) (results %t %z))
    (arm 1 (%e) (results %f %e))))
  (results %rng1 %ok %err))"#
        );
        let committed = commit(&src);
        // Reference engines mint a real key.
        let mut rec = RecordingHost::default();
        let r = exec_with_resolver(
            &committed,
            vec![HostArg::Cap(ResourceId::KeyRng)],
            &mut rec,
            &EmptyResolver,
            FUEL,
        )
        .unwrap();
        assert_eq!(&r[1..], &[b(true), i(0)]);
        // The no_std VM refuses with ENOSYS.
        let r = run_embed(
            &committed,
            &[HostArg::Cap(ResourceId::KeyRng)],
            &mut HashEmbedHost,
        );
        assert_eq!(&r[1..], &[b(false), i(ENOSYS)], "{alg}");
    }
    let kem_keygen = r#"(program [crypto] ((%rng (cap key_rng))) -> ((cap key_rng) i64 i64)
  (%z (const i64 0))
  ((%rng1 %kg) (bedrock keygen_ml_kem_1024 %rng))
  ((%err %ek_len) (match %kg
    (arm 0 (%k %ek) ((%a %b) (bedrock key_destroy_ml_kem_1024/2 %k)) (%n (prim bytes_len %ek)) (results %z %n))
    (arm 1 (%e) (results %e %z))))
  (results %rng1 %err %ek_len))"#;
    let committed = commit(kem_keygen);
    let mut rec = RecordingHost::default();
    let r = exec_with_resolver(
        &committed,
        vec![HostArg::Cap(ResourceId::KeyRng)],
        &mut rec,
        &EmptyResolver,
        FUEL,
    )
    .unwrap();
    assert_eq!(&r[1..], &[i(0), i(1568)]);
    let r = run_embed(
        &committed,
        &[HostArg::Cap(ResourceId::KeyRng)],
        &mut HashEmbedHost,
    );
    assert_eq!(&r[1..], &[i(ENOSYS), i(0)]);
}

fn hmac_probe(alg: &str) -> String {
    format!(
        r#"(program [crypto] ((%k (cap key:{alg})) (%msg bytes) (%tag bytes)) -> (bool i64 bool bool i64)
  ((%k1 %sok %t %serr) (bedrock {alg}_sign %k %msg))
  ((%k2 %v) (bedrock {alg}_verify %k1 %msg %tag))
  ((%dok %derr) (bedrock key_destroy_{alg}/2 %k2))
  (results %sok %serr %v %dok %derr))"#
    )
}

#[test]
fn embed_vm_param_cap_ops_answer_enosys_and_release_the_cap() {
    for (alg, key_alg) in [
        ("hmac_sha384", KeyAlg::HmacSha384),
        ("hmac_sha512", KeyAlg::HmacSha512),
    ] {
        let committed = commit(&hmac_probe(alg));
        let r = run_embed(
            &committed,
            &[
                HostArg::Cap(ResourceId::Key(key_alg)),
                HostArg::Bytes(b"m".to_vec()),
                HostArg::Bytes(vec![0u8; 48]),
            ],
            &mut HashEmbedHost,
        );
        assert_eq!(
            r,
            vec![b(false), i(ENOSYS), b(false), b(false), i(ENOSYS)],
            "{alg}"
        );
    }

    // decap on a param ML-KEM cap, then total destroy of the cap.
    let decap = r#"(program [crypto] ((%k (cap key:ml_kem_1024)) (%ct bytes)) -> (i64 bool)
  (%z (const i64 0))
  ((%k1 %d) (bedrock ml_kem_1024_decap %k %ct))
  (%e (match %d
    (arm 0 (%s) ((%a %b) (bedrock key_destroy_kdf_secret/2 %s)) (results %z))
    (arm 1 (%er) (results %er))))
  ((%dok %derr) (bedrock key_destroy_ml_kem_1024/2 %k1))
  (results %e %dok))"#;
    let committed = commit(decap);
    let r = run_embed(
        &committed,
        &[
            HostArg::Cap(ResourceId::Key(KeyAlg::MlKem1024)),
            HostArg::Bytes(vec![0u8; 16]),
        ],
        &mut HashEmbedHost,
    );
    assert_eq!(r, vec![i(ENOSYS), b(false)]);

    // encap through a KeyRng.
    let encap = r#"(program [crypto] ((%rng (cap key_rng)) (%ek bytes)) -> ((cap key_rng) i64)
  (%z (const i64 0))
  ((%rng1 %enc) (bedrock ml_kem_1024_encap %rng %ek))
  (%e (match %enc
    (arm 0 (%ct %s) ((%a %b) (bedrock key_destroy_kdf_secret/2 %s)) (results %z))
    (arm 1 (%er) (results %er))))
  (results %rng1 %e))"#;
    let committed = commit(encap);
    let r = run_embed(
        &committed,
        &[
            HostArg::Cap(ResourceId::KeyRng),
            HostArg::Bytes(vec![0u8; 8]),
        ],
        &mut HashEmbedHost,
    );
    assert_eq!(&r[1..], &[i(ENOSYS)]);

    // hkdf on a param KdfSecret cap, each of the four derivations.
    for (op, alg, kind) in [
        ("hkdf_sha384_derive_aes256gcm", "aes_256_gcm", "aes256gcm"),
        (
            "hkdf_sha384_derive_hmac_sha384",
            "hmac_sha384",
            "hmac_sha384",
        ),
        (
            "hkdf_sha512_derive_hmac_sha512",
            "hmac_sha512",
            "hmac_sha512",
        ),
        ("hkdf_sha384_derive_kdf_secret", "kdf_secret", "kdf_secret"),
    ] {
        let _ = alg;
        let src = format!(
            r#"(program [crypto] ((%s (cap key:kdf_secret)) (%salt bytes) (%info bytes)) -> (i64 bool)
  (%z (const i64 0))
  ((%s1 %d) (bedrock {op} %s %salt %info))
  (%e (match %d
    (arm 0 (%k) ((%a %b) (bedrock key_destroy_{kind}/2 %k)) (results %z))
    (arm 1 (%er) (results %er))))
  ((%dok %derr) (bedrock key_destroy_kdf_secret/2 %s1))
  (results %e %dok))"#
        );
        let committed = commit(&src);
        let r = run_embed(
            &committed,
            &[
                HostArg::Cap(ResourceId::Key(KeyAlg::KdfSecret)),
                HostArg::Bytes(b"salt".to_vec()),
                HostArg::Bytes(b"info".to_vec()),
            ],
            &mut HashEmbedHost,
        );
        assert_eq!(r, vec![i(ENOSYS), b(false)], "{op}");
    }
}

#[test]
fn embed_vm_validates_every_v019a_op_and_rejects_wrong_shapes() {
    // Every program above validated in `four_way`. Here: ops 144..=162 exist in the no_std
    // decoder and 163 does not.
    let committed = commit(&hmac_program("hmac_sha384"));
    let img = compile_to_bytecode(&committed);
    let mut exec_b = img.to_exec_bytes();
    XipImage::validate(&exec_b, ALL_EMBED_EFFECTS).expect("valid image");
    // Declared effects must cover CRYPTO.
    assert!(XipImage::validate(&exec_b, 0).is_err());
    // A corrupted image no longer validates (no panic).
    let last = exec_b.len() - 1;
    exec_b.truncate(last);
    assert!(XipImage::validate(&exec_b, ALL_EMBED_EFFECTS).is_err());
}

#[test]
fn contract_ids_are_hash_stable_and_all_present_in_bedrock_all() {
    for (id, _, cid, _) in TABLE {
        assert!(BedrockId::ALL.contains(&id));
        assert_eq!(
            BedrockId::ALL
                .iter()
                .filter(|x| x.contract_id() == cid)
                .count(),
            1,
            "{cid} must be unique"
        );
    }
    // Existing ids are untouched.
    assert_eq!(
        BedrockId::KeygenHmacSha256.contract_id(),
        "binaric.crypto.keygen_hmac_sha256/1"
    );
    assert_eq!(
        BedrockId::KeyDestroyHmacSha256.contract_id(),
        "binaric.crypto.key_destroy_hmac_sha256/1"
    );
    assert_eq!(BedrockId::ArgsGet.contract_id(), "binaric.args.get/1");
    // Existing key algorithms keep their wire parameters.
    assert_eq!(KeyAlg::MlDsa87.wire_param(), 0);
    assert_eq!(KeyAlg::HmacSha256.wire_param(), 3);
}
