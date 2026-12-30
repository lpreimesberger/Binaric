use binaric::blake3_ref::{blake3_hash_digest, blake3_ref_graph};
use binaric::bundle::Bundle;
use binaric::bytecode::{compile_to_bytecode, vm_exec, BytecodeImage};
use binaric::check::{check_commit, CheckError};
use binaric::edit::Editor;
use binaric::embed_demo::embed_outputs_to_host;
use binaric::hash::{
    canonicalize_and_hash, decode_and_verify_canonical, CommittedProgram, HASH_FORMAT_VERSION,
};
use binaric::hello_loop_trace;
use binaric::interp::{
    exec_with_resolver, EmptyResolver, HostArg, HostResult, InterpError, RecordingHost,
    SubgraphResolver,
};
use binaric::ir::{KeyAlg, ResourceId, SubgraphHash};
use binaric::llvm::{
    compile_to_native, emit_c_runtime_shim, emit_c_runtime_shim_with_crypto, emit_llvm_module,
};
use binaric::os_host::OsHost;
use binaric::sexpr::{parse_program, print_program};
use binaric::store::Store;
use binaric_crypto_rt::KeyVault;
use binaric_embed::{
    vm_exec as embed_vm_exec, EmbedHost, HostArg as EmbedHostArg, KeyAlg as EmbedKeyAlg,
    ResourceId as EmbedResourceId, SliceResolver, VmScratch, XipImage, EFFECT_CRYPTO, EFFECT_PURE,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

const HELLO_LOOP_PINNED_HASH: &str =
    "a78475f00a4f3c3c60001a0310b92c5079c813d8bba8d4ec29a908d203d4671e";
const ALL_EMBED_EFFECTS: u64 = 0xFF;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("binaric_p10_{label}_{}_{id}", std::process::id()));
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

#[derive(Default)]
struct MapResolver {
    map: BTreeMap<SubgraphHash, CommittedProgram>,
}

impl MapResolver {
    fn insert(&mut self, committed: &CommittedProgram) {
        self.map
            .insert(SubgraphHash(committed.hash), committed.clone());
    }
}

impl SubgraphResolver for MapResolver {
    fn resolve(&self, hash: SubgraphHash) -> Result<CommittedProgram, InterpError> {
        self.map.get(&hash).cloned().ok_or_else(|| {
            InterpError::RuntimeError(format!("missing subgraph #{}", hash.to_hex()))
        })
    }
}

fn compile_src(src: &str) -> CommittedProgram {
    let prog = parse_program(src).unwrap_or_else(|e| panic!("parse failed: {e}\nsrc:\n{src}"));
    canonicalize_and_hash(&prog).unwrap_or_else(|e| panic!("hash/check failed: {e}\nsrc:\n{src}"))
}

fn decode_hex_bytes(hex: &str) -> Vec<u8> {
    assert!(hex.len().is_multiple_of(2));
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}

fn format_hex_bytes(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn to_embed_res(r: ResourceId) -> EmbedResourceId {
    match r {
        ResourceId::Stdout => EmbedResourceId::Stdout,
        ResourceId::Kv => EmbedResourceId::Kv,
        ResourceId::Secret => EmbedResourceId::Secret,
        ResourceId::Clock => EmbedResourceId::Clock,
        ResourceId::Http => EmbedResourceId::Http,
        ResourceId::Mono => EmbedResourceId::Mono,
        ResourceId::Stdin => EmbedResourceId::Stdin,
        ResourceId::Stderr => EmbedResourceId::Stderr,
        ResourceId::Log => EmbedResourceId::Log,
        ResourceId::FsRoot => EmbedResourceId::FsRoot,
        ResourceId::File => EmbedResourceId::File,
        ResourceId::Dns => EmbedResourceId::Dns,
        ResourceId::Net => EmbedResourceId::Net,
        ResourceId::NetScoped => EmbedResourceId::NetScoped,
        ResourceId::Conn => EmbedResourceId::Conn,
        ResourceId::Listener => EmbedResourceId::Listener,
        ResourceId::PublicRng => EmbedResourceId::PublicRng,
        ResourceId::KeyRng => EmbedResourceId::KeyRng,
        ResourceId::NonceCounter => EmbedResourceId::NonceCounter,
        ResourceId::Ota => EmbedResourceId::Ota,
        ResourceId::Tls => EmbedResourceId::Tls,
        ResourceId::Sched => EmbedResourceId::Sched,
        ResourceId::Tx => EmbedResourceId::Tx,
        ResourceId::Rx => EmbedResourceId::Rx,
        ResourceId::Env => EmbedResourceId::Env,
        ResourceId::Proc => EmbedResourceId::Proc,
        ResourceId::Child => EmbedResourceId::Child,
        ResourceId::Args => EmbedResourceId::Args,
        ResourceId::KeyStore => EmbedResourceId::KeyStore,
        ResourceId::Window => EmbedResourceId::Window,
        ResourceId::Clipboard => EmbedResourceId::Clipboard,
        ResourceId::Trust => EmbedResourceId::Trust,
        ResourceId::Exit => EmbedResourceId::Exit,
        ResourceId::TxOf(c) => EmbedResourceId::TxOf(binaric_embed::Carry::ALL[c.index()]),
        ResourceId::RxOf(c) => EmbedResourceId::RxOf(binaric_embed::Carry::ALL[c.index()]),
        ResourceId::Key(alg) => EmbedResourceId::Key(match alg {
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
        ResourceId::Pin(n) => EmbedResourceId::Pin(u8::try_from(n).expect("embed pins are u8")),
        ResourceId::Pwm(n) => {
            EmbedResourceId::Pwm(u8::try_from(n).expect("embed hw instances are u8"))
        }
        ResourceId::I2c(n) => {
            EmbedResourceId::I2c(u8::try_from(n).expect("embed hw instances are u8"))
        }
        ResourceId::Spi(n) => {
            EmbedResourceId::Spi(u8::try_from(n).expect("embed hw instances are u8"))
        }
        ResourceId::Audio(n) => {
            EmbedResourceId::Audio(u8::try_from(n).expect("embed hw instances are u8"))
        }
        ResourceId::Led(n) => {
            EmbedResourceId::Led(u8::try_from(n).expect("embed hw instances are u8"))
        }
        ResourceId::Touch(n) => {
            EmbedResourceId::Touch(u8::try_from(n).expect("embed hw instances are u8"))
        }
        ResourceId::Display(n) => {
            EmbedResourceId::Display(u8::try_from(n).expect("embed hw instances are u8"))
        }
        ResourceId::Dir(n) => {
            EmbedResourceId::Dir(u8::try_from(n).expect("embed hw instances are u8"))
        }
        ResourceId::TxT(_) | ResourceId::RxT(_) => {
            unreachable!("typed channels are not supported in the embed mirror yet")
        }
    }
}

fn to_embed_arg(arg: &HostArg) -> EmbedHostArg<'_> {
    match arg {
        HostArg::I64(v) => EmbedHostArg::I64(*v),
        HostArg::Bool(b) => EmbedHostArg::Bool(*b),
        HostArg::Str(s) => EmbedHostArg::Str(s.as_str()),
        HostArg::Bytes(b) => EmbedHostArg::Bytes(b.as_slice()),
        HostArg::Cap(r) => EmbedHostArg::Cap(to_embed_res(r.clone())),
        HostArg::Sum { .. } => panic!("test inputs use non-sum args"),
    }
}

fn format_sum_like_c(r: &HostResult) -> String {
    match r {
        HostResult::Sum { tag, fields, .. } => {
            if fields.is_empty() {
                format!("(sum {tag})")
            } else {
                let parts: Vec<String> = fields
                    .iter()
                    .map(|f| match f {
                        HostResult::I64(v) => v.to_string(),
                        HostResult::Bool(b) => if *b { "true" } else { "false" }.to_string(),
                        HostResult::Str(s) => format!("{s:?}"),
                        HostResult::Bytes(b) => format!("#x\"{}\"", format_hex_bytes(b)),
                        HostResult::Cap(res) => format!("(cap {})", res.name()),
                        HostResult::Sum { .. } => format_sum_like_c(f),
                    })
                    .collect();
                format!("(sum {tag} {})", parts.join(" "))
            }
        }
        other => panic!("expected sum, got {other:?}"),
    }
}

fn expected_cli_lines(results: &[HostResult]) -> Vec<String> {
    let mut out = Vec::new();
    for r in results {
        match r {
            HostResult::I64(v) => out.push(v.to_string()),
            HostResult::Bool(b) => out.push(if *b { "true" } else { "false" }.to_string()),
            HostResult::Str(s) => out.push(s.clone()),
            HostResult::Bytes(b) => out.push(format!("#x\"{}\"", format_hex_bytes(b))),
            HostResult::Cap(_) => {}
            HostResult::Sum { .. } => out.push(format_sum_like_c(r)),
        }
    }
    out
}

fn write_slice_or_overflow(src: &[u8], out: &mut [u8]) -> (bool, usize, i64) {
    if src.len() > out.len() {
        return (false, src.len(), 12);
    }
    out[..src.len()].copy_from_slice(src);
    (true, src.len(), 0)
}

#[derive(Default)]
struct CryptoEmbedHost {
    vault: KeyVault,
}

impl EmbedHost for CryptoEmbedHost {
    fn stdout_write(&mut self, _msg: &str) {}
    fn kv_get(&mut self, _key: &str) -> i64 {
        0
    }
    fn kv_put(&mut self, _key: &str, _val: i64) {}
    fn clock_now_ms(&mut self) -> i64 {
        0
    }

    fn cap_close(&mut self, resource: EmbedResourceId, token_id: u64) -> (bool, i64) {
        let alg = match resource {
            EmbedResourceId::Key(EmbedKeyAlg::MlDsa87) => binaric_crypto_rt::KEY_ALG_ML_DSA_87,
            EmbedResourceId::Key(EmbedKeyAlg::Ed25519) => binaric_crypto_rt::KEY_ALG_ED25519,
            EmbedResourceId::Key(EmbedKeyAlg::Aes256Gcm) => binaric_crypto_rt::KEY_ALG_AES_256_GCM,
            EmbedResourceId::Key(EmbedKeyAlg::HmacSha256) => binaric_crypto_rt::KEY_ALG_HMAC_SHA256,
            _ => return (true, 0),
        };
        match self.vault.destroy_key(token_id, alg) {
            Ok(()) => (true, 0),
            Err(e) => (false, e),
        }
    }

    fn crypto_random_bytes(
        &mut self,
        _rng_tok: u64,
        len: i64,
        out: &mut [u8],
    ) -> (bool, usize, i64) {
        match self.vault.random_bytes(len) {
            Ok(bytes) => write_slice_or_overflow(&bytes, out),
            Err(e) => (false, 0, e),
        }
    }

    fn crypto_sha256(&mut self, data: &[u8], out: &mut [u8]) -> (bool, usize) {
        let digest = self.vault.sha256(data);
        if digest.len() > out.len() {
            return (false, digest.len());
        }
        out[..digest.len()].copy_from_slice(&digest);
        (true, digest.len())
    }

    fn crypto_keygen_mldsa87(
        &mut self,
        _rng_tok: u64,
        new_tok: u64,
        pk_out: &mut [u8],
    ) -> (bool, usize, i64) {
        match self.vault.keygen_mldsa87(new_tok) {
            Ok(pk) => {
                let res = write_slice_or_overflow(&pk, pk_out);
                if !res.0 {
                    let _ = self
                        .vault
                        .destroy_key(new_tok, binaric_crypto_rt::KEY_ALG_ML_DSA_87);
                }
                res
            }
            Err(e) => (false, 0, e),
        }
    }

    fn crypto_sign_mldsa87(
        &mut self,
        key_tok: u64,
        msg: &[u8],
        sig_out: &mut [u8],
    ) -> (bool, usize, i64) {
        match self.vault.sign_mldsa87(key_tok, msg) {
            Ok(sig) => write_slice_or_overflow(&sig, sig_out),
            Err(e) => (false, 0, e),
        }
    }

    fn crypto_verify_mldsa87(&mut self, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        self.vault.verify_mldsa87(pk, msg, sig)
    }

    fn crypto_keygen_ed25519(
        &mut self,
        _rng_tok: u64,
        new_tok: u64,
        pk_out: &mut [u8],
    ) -> (bool, usize, i64) {
        match self.vault.keygen_ed25519(new_tok) {
            Ok(pk) => {
                let res = write_slice_or_overflow(&pk, pk_out);
                if !res.0 {
                    let _ = self
                        .vault
                        .destroy_key(new_tok, binaric_crypto_rt::KEY_ALG_ED25519);
                }
                res
            }
            Err(e) => (false, 0, e),
        }
    }

    fn crypto_sign_ed25519(
        &mut self,
        key_tok: u64,
        msg: &[u8],
        sig_out: &mut [u8],
    ) -> (bool, usize, i64) {
        match self.vault.sign_ed25519(key_tok, msg) {
            Ok(sig) => write_slice_or_overflow(&sig, sig_out),
            Err(e) => (false, 0, e),
        }
    }

    fn crypto_verify_ed25519(&mut self, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        self.vault.verify_ed25519(pk, msg, sig)
    }

    fn crypto_keygen_aes256gcm(&mut self, _rng_tok: u64, new_tok: u64) -> (bool, i64) {
        match self.vault.keygen_aes256gcm(new_tok) {
            Ok(()) => (true, 0),
            Err(e) => (false, e),
        }
    }

    fn crypto_aead_seal(
        &mut self,
        key_tok: u64,
        nonce_tok: u64,
        aad: &[u8],
        pt: &[u8],
        out: &mut [u8],
    ) -> (bool, usize, i64) {
        match self.vault.aead_seal(key_tok, nonce_tok, aad, pt) {
            Ok(ct) => write_slice_or_overflow(&ct, out),
            Err(e) => (false, 0, e),
        }
    }

    fn crypto_aead_open(
        &mut self,
        key_tok: u64,
        aad: &[u8],
        sealed: &[u8],
        out: &mut [u8],
    ) -> (bool, usize, i64) {
        match self.vault.aead_open(key_tok, aad, sealed) {
            Ok(pt) => write_slice_or_overflow(&pt, out),
            Err(e) => (false, 0, e),
        }
    }

    fn crypto_keygen_hmac_sha256(&mut self, _rng_tok: u64, new_tok: u64) -> (bool, i64) {
        match self.vault.keygen_hmac_sha256(new_tok) {
            Ok(()) => (true, 0),
            Err(e) => (false, e),
        }
    }

    fn crypto_hmac_sha256_sign(
        &mut self,
        key_tok: u64,
        msg: &[u8],
        out: &mut [u8],
    ) -> (bool, usize, i64) {
        match self.vault.hmac_sha256_sign(key_tok, msg) {
            Ok(tag) => write_slice_or_overflow(&tag, out),
            Err(e) => (false, 0, e),
        }
    }

    fn crypto_hmac_sha256_verify(&mut self, key_tok: u64, msg: &[u8], tag: &[u8]) -> bool {
        self.vault.hmac_sha256_verify(key_tok, msg, tag)
    }
}

fn assert_c_shim_compile_zero_warnings(c_path: &Path, obj_path: &Path, c_src: &str, label: &str) {
    std::fs::write(c_path, c_src).unwrap();
    let out = Command::new("clang")
        .args(["-c", "-O2", "-std=c99", "-Wall", "-Wextra", "-Werror"])
        .arg(c_path)
        .arg("-o")
        .arg(obj_path)
        .output()
        .expect("invoke clang on C99 shim");
    assert!(
        out.status.success(),
        "{label} C99 shim compile failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.stderr.is_empty(),
        "{label} C99 shim emitted warnings:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn assert_llvm_and_four_way(
    dir: &TempDir,
    name: &str,
    committed: &CommittedProgram,
    args: &[HostArg],
) {
    let mut resolver = MapResolver::default();
    resolver.insert(committed);

    let module = emit_llvm_module(committed, &resolver).expect("emit_llvm_module");
    assert!(
        module.uses_crypto,
        "{name}: expected module.uses_crypto == true"
    );

    // Check entry alloca hoisting.
    let mut pos = 0usize;
    while let Some(rel) = module.ir_text[pos..].find("define ") {
        let start = pos + rel;
        if let Some(body_rel) = module.ir_text[start..].find("@binaric_fn_") {
            let fn_start = start + body_rel;
            let fn_end = module.ir_text[fn_start..]
                .find("\n}\n")
                .map_or(module.ir_text.len(), |e| fn_start + e);
            let fn_body = &module.ir_text[fn_start..fn_end];
            if let Some(br_pos) = fn_body.find("br label %r0_entry") {
                for (a_idx, _) in fn_body.match_indices("alloca ") {
                    assert!(
                        a_idx < br_pos,
                        "{name}: alloca after entry branch at offset {a_idx}"
                    );
                }
            }
        }
        pos = start + 7;
    }

    // Verify C99 shim builds cleanly with -Wall -Wextra -Werror BOTH without and with BINARIC_ENABLE_CRYPTO_RT.
    assert_c_shim_compile_zero_warnings(
        &dir.path.join(format!("{name}_nocrypto.c")),
        &dir.path.join(format!("{name}_nocrypto.o")),
        &emit_c_runtime_shim(committed),
        &format!("{name}_nocrypto"),
    );
    assert_c_shim_compile_zero_warnings(
        &dir.path.join(format!("{name}_crypto.c")),
        &dir.path.join(format!("{name}_crypto.o")),
        &emit_c_runtime_shim_with_crypto(committed, true),
        &format!("{name}_crypto"),
    );

    // 1a. Direct RVSDG Interpreter (RecordingHost).
    let mut h_rec = RecordingHost::default();
    let r_interp = exec_with_resolver(committed, args.to_vec(), &mut h_rec, &resolver, 50_000)
        .unwrap_or_else(|e| panic!("{name} interp failed: {e}"));

    // 1b. Direct RVSDG Interpreter (OsHost).
    let mut h_os = OsHost::new();
    let r_os = exec_with_resolver(committed, args.to_vec(), &mut h_os, &resolver, 50_000)
        .unwrap_or_else(|e| panic!("{name} OsHost interp failed: {e}"));
    assert_eq!(r_os, r_interp, "{name}: OsHost vs RecordingHost mismatch");

    // 2. std BIRC Bytecode VM.
    let img = compile_to_bytecode(committed);
    let mut h_birc = RecordingHost::default();
    let r_birc = vm_exec(&img, args.to_vec(), &mut h_birc, &resolver, 50_000)
        .unwrap_or_else(|e| panic!("{name} BIRC VM failed: {e}"));
    assert_eq!(r_birc, r_interp, "{name}: BIRC vs Interp mismatch");

    // 3. #![no_std] binaric-embed XIP VM (32 KiB scratch for ML-DSA-87 pk+sig).
    let exec_b = img.to_exec_bytes();
    let xip = XipImage::validate(&exec_b, ALL_EMBED_EFFECTS)
        .unwrap_or_else(|e| panic!("{name} XipImage::validate failed: {e:?}"));
    let embed_args: Vec<EmbedHostArg<'_>> = args.iter().map(to_embed_arg).collect();
    let mut h_embed = CryptoEmbedHost::default();
    let mut scratch: VmScratch<256, 32768> = VmScratch::new();
    let embed_outs = embed_vm_exec(
        &xip,
        &embed_args,
        &mut h_embed,
        &SliceResolver(&[]),
        &mut scratch,
        50_000,
    )
    .unwrap_or_else(|e| panic!("{name} embed VM failed: {e:?}"));
    let r_embed = embed_outputs_to_host(&xip, &embed_outs)
        .unwrap_or_else(|e| panic!("{name} embed outputs failed: {e:?}"));
    assert_eq!(r_embed, r_interp, "{name}: Embed vs Interp mismatch");

    // 4. LLVM 18 Native ELF linked against libbinaric_crypto_rt.a.
    let elf_path = dir.path.join(format!("{name}_elf"));
    compile_to_native(committed, &resolver, &elf_path)
        .unwrap_or_else(|e| panic!("{name} compile_to_native failed: {e}"));
    let mut cmd = Command::new(&elf_path);
    for a in args {
        match a {
            HostArg::Cap(_) => {}
            HostArg::I64(v) => {
                cmd.arg(v.to_string());
            }
            HostArg::Bool(b) => {
                cmd.arg(if *b { "true" } else { "false" });
            }
            HostArg::Str(s) => {
                cmd.arg(s);
            }
            HostArg::Bytes(b) => {
                cmd.arg(format!("#x\"{}\"", format_hex_bytes(b)));
            }
            HostArg::Sum { .. } => panic!("non-sum args only"),
        }
    }
    let elf_out = cmd.output().expect("run native ELF");
    assert!(
        elf_out.status.success(),
        "{name} native ELF exited with {:?}:\nstderr: {}\nstdout: {}",
        elf_out.status.code(),
        String::from_utf8_lossy(&elf_out.stderr),
        String::from_utf8_lossy(&elf_out.stdout)
    );
    let llvm_lines: Vec<String> = String::from_utf8_lossy(&elf_out.stdout)
        .lines()
        .map(str::to_string)
        .collect();
    let want_lines = expected_cli_lines(&r_interp);
    assert_eq!(
        llvm_lines, want_lines,
        "{name}: LLVM ELF output vs Interp mismatch"
    );
}

#[test]
fn v07a_bundle_pqc_mldsa87_ed25519_signing_and_cli() {
    let dir = TempDir::new("cli_signing");
    let bin = env!("CARGO_BIN_EXE_binaric");

    let store_dir = dir.path.join("store");
    let store = Store::open(&store_dir).unwrap();

    let pure_prog = compile_src(
        r#"(program [] ((%n i64)) -> (i64)
  (%k (const i64 7))
  (%s (prim add %n %k))
  (results %s))"#,
    );
    let crypto_prog = compile_src(
        r#"(program [crypto] ((%rng (cap public_rng)) (%len i64)) -> ((cap public_rng) bool i64 i64)
  ((%rng1 %ok %data %err) (bedrock random_bytes %rng %len))
  (%n (prim bytes_len %data))
  (results %rng1 %ok %n %err))"#,
    );

    let ph = store.put(&pure_prog).unwrap();
    store.bind_name("add_seven", ph).unwrap();
    let ch = store.put(&crypto_prog).unwrap();
    store.bind_name("rng_len", ch).unwrap();

    let pure_bnr = dir.path.join("pure.bnr");
    let (pure_bytes, _) =
        Bundle::export_from_store(&store, &["add_seven".to_string()], true, None).unwrap();
    std::fs::write(&pure_bnr, pure_bytes).unwrap();

    let crypto_bnr = dir.path.join("crypto.bnr");
    let (crypto_bytes, _) =
        Bundle::export_from_store(&store, &["rng_len".to_string()], true, None).unwrap();
    std::fs::write(&crypto_bnr, crypto_bytes).unwrap();

    // 1. Default keygen MUST be ml-dsa-87 (FIPS 204, alg_id=2, 2592 B pk, 0600 sk perms on Unix).
    let pqc_prefix = dir.path.join("pqc_key");
    let kg_out = Command::new(bin)
        .args(["bundle", "keygen", "-o", pqc_prefix.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        kg_out.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&kg_out.stderr)
    );
    let kg_json: serde_json::Value = serde_json::from_slice(&kg_out.stdout).unwrap();
    assert_eq!(kg_json["alg"], "ml-dsa-87");
    assert_eq!(kg_json["alg_id"], 2);
    let pqc_sk_path = dir.path.join("pqc_key.bkey.json");
    let pqc_pk_path = dir.path.join("pqc_key.bpub.json");
    let pqc_pk_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&pqc_pk_path).unwrap()).unwrap();
    assert_eq!(
        decode_hex_bytes(pqc_pk_json["pubkey_hex"].as_str().unwrap()).len(),
        2592
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&pqc_sk_path)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "secret key file must be 0600");
    }

    // 2. Explicit --alg ed25519 keygen + 3rd untrusted key.
    let ed_prefix = dir.path.join("ed_key");
    let ed_out = Command::new(bin)
        .args([
            "bundle",
            "keygen",
            "-o",
            ed_prefix.to_str().unwrap(),
            "--alg",
            "ed25519",
        ])
        .output()
        .unwrap();
    assert!(ed_out.status.success());
    let ed_json: serde_json::Value = serde_json::from_slice(&ed_out.stdout).unwrap();
    assert_eq!(ed_json["alg"], "ed25519");
    assert_eq!(ed_json["alg_id"], 1);
    let ed_sk_path = dir.path.join("ed_key.bkey.json");
    let ed_pk_path = dir.path.join("ed_key.bpub.json");
    let ed_pk_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&ed_pk_path).unwrap()).unwrap();
    assert_eq!(
        decode_hex_bytes(ed_pk_json["pubkey_hex"].as_str().unwrap()).len(),
        32
    );

    let wrong_prefix = dir.path.join("wrong_key");
    assert!(Command::new(bin)
        .args(["bundle", "keygen", "-o", wrong_prefix.to_str().unwrap()])
        .status()
        .unwrap()
        .success());
    let wrong_pk_path = dir.path.join("wrong_key.bpub.json");

    // 3. Sign pure.bnr with ML-DSA-87 (-o dual_signed.bnr), then add Ed25519 signature in-place.
    let dual_bnr = dir.path.join("dual_signed.bnr");
    let sign1 = Command::new(bin)
        .args([
            "bundle",
            "sign",
            pure_bnr.to_str().unwrap(),
            "--key",
            pqc_sk_path.to_str().unwrap(),
            "-o",
            dual_bnr.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        sign1.status.success(),
        "sign1 failed: {}",
        String::from_utf8_lossy(&sign1.stderr)
    );
    let sign1_json: serde_json::Value = serde_json::from_slice(&sign1.stdout).unwrap();
    assert_eq!(sign1_json["status"], "SIGNED");
    assert_eq!(sign1_json["alg"], "ml-dsa-87");
    assert_eq!(sign1_json["signature_count"], 1);

    let sign2 = Command::new(bin)
        .args([
            "bundle",
            "sign",
            dual_bnr.to_str().unwrap(),
            "--key",
            ed_sk_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(sign2.status.success());
    let sign2_json: serde_json::Value = serde_json::from_slice(&sign2.stdout).unwrap();
    assert_eq!(sign2_json["signature_count"], 2);

    // Verify dual-signed bundle under pqc key, ed key, or both.
    for trust_args in [
        vec!["--trust", pqc_pk_path.to_str().unwrap(), "--require-signed"],
        vec!["--trust", ed_pk_path.to_str().unwrap(), "--require-signed"],
        vec![
            "--trust",
            pqc_pk_path.to_str().unwrap(),
            "--trust",
            ed_pk_path.to_str().unwrap(),
            "--require-signed",
        ],
    ] {
        let mut cmd = Command::new(bin);
        cmd.args(["bundle", "verify", dual_bnr.to_str().unwrap()]);
        cmd.args(&trust_args);
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "verify with {trust_args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["status"], "PASS");
        assert!(!v["verified_signers"].as_array().unwrap().is_empty());
    }

    // 4. Fail-closed negatives.
    // 4a. Unsigned bundle with --require-signed.
    let v_unsig = Command::new(bin)
        .args([
            "bundle",
            "verify",
            pure_bnr.to_str().unwrap(),
            "--require-signed",
        ])
        .output()
        .unwrap();
    assert!(!v_unsig.status.success());

    // 4b. Signed bundle with wrong trusted key.
    let v_wrong = Command::new(bin)
        .args([
            "bundle",
            "verify",
            dual_bnr.to_str().unwrap(),
            "--trust",
            wrong_pk_path.to_str().unwrap(),
            "--require-signed",
        ])
        .output()
        .unwrap();
    assert!(!v_wrong.status.success());

    // 4c. Tampered signature byte inside SIGNATURES section.
    let mut bad_sig_bytes = std::fs::read(&dual_bnr).unwrap();
    let last_idx = bad_sig_bytes.len() - 1;
    bad_sig_bytes[last_idx] ^= 0x01;
    let bad_sig_bnr = dir.path.join("bad_sig.bnr");
    std::fs::write(&bad_sig_bnr, &bad_sig_bytes).unwrap();
    assert_ne!(
        Bundle::from_bytes(&bad_sig_bytes)
            .unwrap()
            .verified_signers()
            .len(),
        2
    );
    let parsed_bad = Bundle::from_bytes(&bad_sig_bytes).unwrap();
    assert!(parsed_bad.has_invalid_signature());
    assert!(!parsed_bad.is_verified_signed());
    let v_badsig = Command::new(bin)
        .args([
            "bundle",
            "verify",
            bad_sig_bnr.to_str().unwrap(),
            "--trust",
            pqc_pk_path.to_str().unwrap(),
            "--require-signed",
        ])
        .output()
        .unwrap();
    assert!(!v_badsig.status.success());

    // 4d. Tampered payload byte in first signed bundle.
    let mut single_bytes = std::fs::read(&dual_bnr).unwrap();
    // Flip a byte inside header bundle_id or object area (offset 48) -> checksum/hash mismatch.
    single_bytes[48] ^= 0xFF;
    let tampered_bnr = dir.path.join("tampered.bnr");
    std::fs::write(&tampered_bnr, &single_bytes).unwrap();
    assert!(!Command::new(bin)
        .args(["bundle", "verify", tampered_bnr.to_str().unwrap()])
        .status()
        .unwrap()
        .success());

    // 4e. run / store import reject unsigned when --require-signed.
    let run_unsig = Command::new(bin)
        .args(["run", pure_bnr.to_str().unwrap(), "--require-signed", "5"])
        .output()
        .unwrap();
    assert!(!run_unsig.status.success());

    let import_store = dir.path.join("import_store");
    let imp_unsig = Command::new(bin)
        .args([
            "store",
            "import",
            pure_bnr.to_str().unwrap(),
            "--require-signed",
            "--store",
            import_store.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!imp_unsig.status.success());

    // 5. store import --trust --require-signed succeeds on valid signed bundle.
    let imp_ok = Command::new(bin)
        .args([
            "store",
            "import",
            dual_bnr.to_str().unwrap(),
            "--trust",
            pqc_pk_path.to_str().unwrap(),
            "--require-signed",
            "--store",
            import_store.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        imp_ok.status.success(),
        "store import failed: {}",
        String::from_utf8_lossy(&imp_ok.stderr)
    );

    // 6. Sign crypto.bnr with ML-DSA-87 and check --allow-crypto default-deny gate on `run`.
    let signed_crypto_bnr = dir.path.join("crypto_signed.bnr");
    assert!(Command::new(bin)
        .args([
            "bundle",
            "sign",
            crypto_bnr.to_str().unwrap(),
            "--key",
            pqc_sk_path.to_str().unwrap(),
            "-o",
            signed_crypto_bnr.to_str().unwrap(),
        ])
        .status()
        .unwrap()
        .success());

    let run_denied = Command::new(bin)
        .args([
            "run",
            signed_crypto_bnr.to_str().unwrap(),
            "--trust",
            pqc_pk_path.to_str().unwrap(),
            "--require-signed",
            "16",
        ])
        .output()
        .unwrap();
    assert!(!run_denied.status.success());
    let denied_err = String::from_utf8_lossy(&run_denied.stderr);
    assert!(
        denied_err.contains("--allow-crypto") && denied_err.contains("public_rng"),
        "expected default-deny grant hint, got: {denied_err}"
    );

    for engine in ["birc", "interp"] {
        let run_ok = Command::new(bin)
            .args([
                "run",
                signed_crypto_bnr.to_str().unwrap(),
                "--engine",
                engine,
                "--trust",
                pqc_pk_path.to_str().unwrap(),
                "--require-signed",
                "--allow-crypto",
                "16",
            ])
            .output()
            .unwrap();
        assert!(
            run_ok.status.success(),
            "run --allow-crypto ({engine}) failed: {}",
            String::from_utf8_lossy(&run_ok.stderr)
        );
        let stdout_s = String::from_utf8_lossy(&run_ok.stdout);
        let lines: Vec<&str> = stdout_s.lines().collect();
        assert_eq!(lines, vec!["true", "16", "0"]);
    }
}

#[test]
fn v07a_widened_caps_linearity_soundness_and_backwards_compat() {
    // 1. Backwards compatibility for hello_loop & blake3_hash + FLAG_PARAM_CAPS unset.
    let (_ed, hello) = Editor::replay_trace(&hello_loop_trace()).unwrap();
    assert_eq!(hello.hash_hex(), HELLO_LOOP_PINNED_HASH);
    let hello_birc = compile_to_bytecode(&hello).to_exec_bytes();
    assert_eq!(
        hello_birc[5] & (1 << 3),
        0,
        "hello_loop must NOT set FLAG_PARAM_CAPS"
    );

    let b3 = blake3_ref_graph();
    assert_eq!(b3.root_hash, blake3_hash_digest());
    let b3_birc = compile_to_bytecode(&b3.root).to_exec_bytes();
    assert_eq!(
        b3_birc[5] & (1 << 3),
        0,
        "blake3_hash must NOT set FLAG_PARAM_CAPS"
    );

    // 2. Parameterized Cap<Key<KeyAlg>> roundtrip across canonical, S-expr, BIRC (FLAG_PARAM_CAPS), XipImage, and .bnr.
    let key_roundtrip_src = r#"(program [crypto] ((%k (cap key:ml_dsa_87)) (%msg bytes)) -> ((cap key:ml_dsa_87) bool bytes i64)
  ((%k1 %ok %sig %err) (bedrock sign_mldsa87 %k %msg))
  (results %k1 %ok %sig %err))"#;
    let committed = compile_src(key_roundtrip_src);
    let decoded =
        decode_and_verify_canonical(HASH_FORMAT_VERSION, &committed.canonical_bytes).unwrap();
    assert_eq!(decoded.hash_hex(), committed.hash_hex());

    let printed = print_program(&committed.program);
    assert!(printed.contains("(cap key:ml_dsa_87)"));
    let reparsed = compile_src(&printed);
    assert_eq!(reparsed.hash_hex(), committed.hash_hex());

    let param_img = compile_to_bytecode(&committed);
    let param_birc = param_img.to_exec_bytes();
    assert_ne!(
        param_birc[5] & (1 << 3),
        0,
        "parameterized Key cap MUST set FLAG_PARAM_CAPS"
    );
    let round_img = BytecodeImage::from_bytes(&param_birc).unwrap();
    assert_eq!(round_img.core_hash, param_img.core_hash);
    assert!(XipImage::validate(&param_birc, EFFECT_CRYPTO).is_ok());

    let store_dir = TempDir::new("param_bnr");
    let store = Store::open(&store_dir.path).unwrap();
    let kh = store.put(&committed).unwrap();
    store.bind_name("sign_mldsa", kh).unwrap();
    let (bundle_bytes, bundle) =
        Bundle::export_from_store(&store, &["sign_mldsa".to_string()], true, None).unwrap();
    let parsed_bundle = Bundle::from_bytes(&bundle_bytes).unwrap();
    assert_eq!(parsed_bundle.bundle_id, bundle.bundle_id);

    // Verify all 4 key algorithm S-expr caps parse cleanly & set FLAG_PARAM_CAPS in BIRC.
    for (cap_name, bedrock_line, out_types) in [
        (
            "key:ml_dsa_87",
            "(%r (bedrock key_destroy_mldsa87 %k))",
            "(sum () ((cap key:ml_dsa_87) i64))",
        ),
        (
            "key:ed25519",
            "(%r (bedrock key_destroy_ed25519 %k))",
            "(sum () ((cap key:ed25519) i64))",
        ),
        (
            "key:aes_256_gcm",
            "(%r (bedrock key_destroy_aes256gcm %k))",
            "(sum () ((cap key:aes_256_gcm) i64))",
        ),
        (
            "key:hmac_sha256",
            "(%r (bedrock key_destroy_hmac_sha256 %k))",
            "(sum () ((cap key:hmac_sha256) i64))",
        ),
    ] {
        let src = format!(
            "(program [crypto] ((%k (cap {cap_name}))) -> ({out_types})\n  {bedrock_line}\n  (results %r))"
        );
        let c = compile_src(&src);
        let b = compile_to_bytecode(&c).to_exec_bytes();
        assert_ne!(b[5] & (1 << 3), 0, "{cap_name} must set FLAG_PARAM_CAPS");
        assert!(XipImage::validate(&b, EFFECT_CRYPTO).is_ok());
    }

    // 3. Linearity and type soundness negatives.
    // 3a. Leaking minted Key<MlDsa87>.
    let leak_src = r#"(program [crypto] ((%rng (cap key_rng))) -> ((cap key_rng) i64)
  ((%rng1 %res) (bedrock keygen_mldsa87 %rng))
  (%z (const i64 0))
  (%out
    (match %res
      (arm 0 (%_k %_pk)
        (results %z))
      (arm 1 (%e)
        (results %e))))
  (results %rng1 %out))"#;
    assert!(matches!(
        check_commit(&parse_program(leak_src).unwrap()),
        Err(CheckError::UnconsumedLinear { .. })
    ));

    // 3b. Cross-algorithm key confusion (Key<Ed25519> into sign_mldsa87).
    let wrong_alg_src = r#"(program [crypto] ((%k (cap key:ed25519)) (%m bytes)) -> ((cap key:ed25519) bool bytes i64)
  ((%k1 %ok %sig %err) (bedrock sign_mldsa87 %k %m))
  (results %k1 %ok %sig %err))"#;
    // Rejected either at parse time (typed bedrock args) or by the checker.
    match parse_program(wrong_alg_src) {
        Err(_) => {}
        Ok(p) => assert!(matches!(
            check_commit(&p),
            Err(CheckError::TypeMismatch { .. })
        )),
    }

    // 3c. Use-after-destroy on Key<Ed25519>.
    let uaf_src = r#"(program [crypto] ((%k (cap key:ed25519)) (%m bytes)) -> ((sum () ((cap key:ed25519) i64)) bytes)
  (%dres (bedrock key_destroy_ed25519 %k))
  ((%k_bad %_ok %sig %_err) (bedrock sign_ed25519 %k %m))
  (results %dres %sig))"#;
    assert!(check_commit(&parse_program(uaf_src).unwrap()).is_err());

    // 3d. Missing [crypto] effect on random_bytes and keygen_ed25519.
    let no_eff_src = r#"(program [] ((%rng (cap public_rng)) (%n i64)) -> ((cap public_rng) bool bytes i64)
  ((%r1 %ok %d %e) (bedrock random_bytes %rng %n))
  (results %r1 %ok %d %e))"#;
    assert!(matches!(
        check_commit(&parse_program(no_eff_src).unwrap()),
        Err(CheckError::EffectViolation { .. })
    ));

    // 3e. Cap-free sealed crypto (sha256/verify) still carries the [crypto] effect but needs zero capabilities.
    let pure_verify_src = r#"(program [crypto] ((%pk bytes) (%msg bytes) (%sig bytes)) -> (bytes bool bool)
  (%h (bedrock sha256 %msg))
  (%v1 (bedrock verify_mldsa87 %pk %msg %sig))
  (%v2 (bedrock verify_ed25519 %pk %msg %sig))
  (results %h %v1 %v2))"#;
    let pure_c = compile_src(pure_verify_src);
    assert!(!pure_c.program.declared_effects.is_pure());
    assert!(
        XipImage::validate(&compile_to_bytecode(&pure_c).to_exec_bytes(), EFFECT_CRYPTO).is_ok()
    );
    assert!(
        XipImage::validate(&compile_to_bytecode(&pure_c).to_exec_bytes(), EFFECT_PURE).is_err()
    );
}

#[test]
fn v07a_sealed_crypto_four_way_equivalence() {
    let dir = TempDir::new("four_way_crypto");

    // Program A: Pure SHA-256 NIST KAT on b"abc" (#x"616263").
    // Expects ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad.
    let prog_a = compile_src(
        r#"(program [crypto] ((%msg bytes)) -> (bool bytes)
  (%digest (bedrock sha256 %msg))
  (%kat (const bytes #x"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"))
  (%eq (prim bytes_eq %digest %kat))
  (results %eq %digest))"#,
    );
    assert_llvm_and_four_way(
        &dir,
        "pure_sha256",
        &prog_a,
        &[HostArg::Bytes(b"abc".to_vec())],
    );
    // Sanity check exact KAT output on interpreter.
    let mut h_check = RecordingHost::default();
    let res_a = exec_with_resolver(
        &prog_a,
        vec![HostArg::Bytes(b"abc".to_vec())],
        &mut h_check,
        &EmptyResolver,
        10_000,
    )
    .unwrap();
    assert_eq!(res_a[0], HostResult::Bool(true));

    // Program B: ML-DSA-87 + Ed25519 (keygen, sign, verify valid + invalid, key_destroy).
    let prog_b = compile_src(
        r#"(program [crypto] ((%rng (cap key_rng))) -> ((cap key_rng) bool i64 i64 bool bool (sum () ((cap key:ml_dsa_87) i64)) bool i64 i64 bool bool (sum () ((cap key:ed25519) i64)))
  (%true (const bool true))
  (%false (const bool false))
  (%zero (const i64 0))
  (%msg (const bytes #x"68656c6c6f2d707163"))
  (%bad_msg (const bytes #x"74616d7065726564"))
  ((%rng1 %mres) (bedrock keygen_mldsa87 %rng))
  ((%m_ok %m_pklen %m_siglen %m_vok %m_vbad %m_dres)
    (match %mres
      (arm 0 (%mk %mpk)
        (%mpk_len (prim bytes_len %mpk))
        ((%mk1 %ms_ok %msig %_ms_err) (bedrock sign_mldsa87 %mk %msg))
        (%msig_len (prim bytes_len %msig))
        (%mv_ok (bedrock verify_mldsa87 %mpk %msg %msig))
        (%mv_bad (bedrock verify_mldsa87 %mpk %bad_msg %msig))
        (%mdres (bedrock key_destroy_mldsa87 %mk1))
        (results %ms_ok %mpk_len %msig_len %mv_ok %mv_bad %mdres))
      (arm 1 (%_me)
        (%empty_d (inject (sum () ((cap key:ml_dsa_87) i64)) 0))
        (results %false %zero %zero %false %false %empty_d))))
  ((%rng2 %eres) (bedrock keygen_ed25519 %rng1))
  ((%e_ok %e_pklen %e_siglen %e_vok %e_vbad %e_dres)
    (match %eres
      (arm 0 (%ek %epk)
        (%epk_len (prim bytes_len %epk))
        ((%ek1 %es_ok %esig %_es_err) (bedrock sign_ed25519 %ek %msg))
        (%esig_len (prim bytes_len %esig))
        (%ev_ok (bedrock verify_ed25519 %epk %msg %esig))
        (%ev_bad (bedrock verify_ed25519 %epk %bad_msg %esig))
        (%edres (bedrock key_destroy_ed25519 %ek1))
        (results %es_ok %epk_len %esig_len %ev_ok %ev_bad %edres))
      (arm 1 (%_ee)
        (%empty_d (inject (sum () ((cap key:ed25519) i64)) 0))
        (results %false %zero %zero %false %false %empty_d))))
  (results %rng2 %m_ok %m_pklen %m_siglen %m_vok %m_vbad %m_dres %e_ok %e_pklen %e_siglen %e_vok %e_vbad %e_dres))"#,
    );
    assert_llvm_and_four_way(
        &dir,
        "sig_algos",
        &prog_b,
        &[HostArg::Cap(ResourceId::KeyRng)],
    );

    // Check exact expected crypto field results on Program B.
    let mut h_b = OsHost::new();
    let res_b = exec_with_resolver(
        &prog_b,
        vec![HostArg::Cap(ResourceId::KeyRng)],
        &mut h_b,
        &EmptyResolver,
        50_000,
    )
    .unwrap();
    assert_eq!(res_b[1], HostResult::Bool(true)); // ML-DSA-87 sign ok
    assert_eq!(res_b[2], HostResult::I64(2592)); // ML-DSA-87 pk_len
    assert_eq!(res_b[3], HostResult::I64(4627)); // ML-DSA-87 sig_len
    assert_eq!(res_b[4], HostResult::Bool(true)); // ML-DSA-87 verify valid
    assert_eq!(res_b[5], HostResult::Bool(false)); // ML-DSA-87 verify bad msg
    assert_eq!(res_b[7], HostResult::Bool(true)); // Ed25519 sign ok
    assert_eq!(res_b[8], HostResult::I64(32)); // Ed25519 pk_len
    assert_eq!(res_b[9], HostResult::I64(64)); // Ed25519 sig_len
    assert_eq!(res_b[10], HostResult::Bool(true)); // Ed25519 verify valid
    assert_eq!(res_b[11], HostResult::Bool(false)); // Ed25519 verify bad msg
    let _ = &true;

    // Program C: random_bytes (valid + invalid len) + AES-256-GCM (2 seals w/ distinct nonces, open, wrong-aad fail, destroy)
    //          + HMAC-SHA256 (sign, verify valid + tampered tag, destroy).
    let prog_c = compile_src(
        r#"(program [crypto] ((%prng (cap public_rng)) (%krng (cap key_rng)) (%nc (cap nonce_counter))) -> ((cap public_rng) (cap key_rng) (cap nonce_counter) bool i64 bool i64 bool i64 (sum () ((cap key:aes_256_gcm) i64)) bool i64 bool bool (sum () ((cap key:hmac_sha256) i64)))
  (%false (const bool false))
  (%zero (const i64 0))
  (%c12 (const i64 12))
  (%c16 (const i64 16))
  (%neg1 (const i64 -1))
  (%aad (const bytes #x"616164"))
  (%bad_aad (const bytes #x"626164"))
  (%pt (const bytes #x"7365637265742d7061796c6f6164"))
  (%bad_tag (const bytes #x"0000000000000000000000000000000000000000000000000000000000000000"))

  ((%prng1 %r_ok %r_bytes %_r_err) (bedrock random_bytes %prng %c16))
  (%r_len (prim bytes_len %r_bytes))
  ((%prng2 %rb_ok %_rb_bytes %rb_err) (bedrock random_bytes %prng1 %neg1))

  ((%krng1 %ares) (bedrock keygen_aes256gcm %krng))
  ((%nc_out %aead_pass %aead_bad_err %aead_dres)
    (match %ares
      (arm 0 (%ak)
        ((%ak1 %nc1 %s1_ok %ct1 %_s1_err) (bedrock aead_seal_aes256gcm %ak %nc %aad %pt))
        ((%ak2 %nc2 %s2_ok %ct2 %_s2_err) (bedrock aead_seal_aes256gcm %ak1 %nc1 %aad %pt))
        ((%n1_ok %n1) (prim bytes_slice %ct1 %zero %c12))
        ((%n2_ok %n2) (prim bytes_slice %ct2 %zero %c12))
        (%same_nonce (prim bytes_eq %n1 %n2))
        (%diff_nonces (prim not %same_nonce))
        ((%ak3 %o1_ok %pt1 %_o1_err) (bedrock aead_open_aes256gcm %ak2 %aad %ct1))
        (%rt_eq (prim bytes_eq %pt1 %pt))
        ((%ak4 %o2_ok %_pt2 %o2_err) (bedrock aead_open_aes256gcm %ak3 %bad_aad %ct1))
        (%not_o2 (prim not %o2_ok))
        (%p1 (prim and %s1_ok %s2_ok))
        (%p2 (prim and %p1 %n1_ok))
        (%p3 (prim and %p2 %n2_ok))
        (%p4 (prim and %p3 %diff_nonces))
        (%p5 (prim and %p4 %o1_ok))
        (%p6 (prim and %p5 %rt_eq))
        (%p7 (prim and %p6 %not_o2))
        (%adres (bedrock key_destroy_aes256gcm %ak4))
        (results %nc2 %p7 %o2_err %adres))
      (arm 1 (%_ae)
        (%empty_ad (inject (sum () ((cap key:aes_256_gcm) i64)) 0))
        (results %nc %false %zero %empty_ad))))

  ((%krng2 %hres) (bedrock keygen_hmac_sha256 %krng1))
  ((%h_ok %h_taglen %h_vok %h_vbad %h_dres)
    (match %hres
      (arm 0 (%hk)
        ((%hk1 %hs_ok %tag %_hs_err) (bedrock hmac_sha256_sign %hk %pt))
        (%htag_len (prim bytes_len %tag))
        ((%hk2 %hv_ok) (bedrock hmac_sha256_verify %hk1 %pt %tag))
        ((%hk3 %hv_bad) (bedrock hmac_sha256_verify %hk2 %pt %bad_tag))
        (%hdres (bedrock key_destroy_hmac_sha256 %hk3))
        (results %hs_ok %htag_len %hv_ok %hv_bad %hdres))
      (arm 1 (%_he)
        (%empty_hd (inject (sum () ((cap key:hmac_sha256) i64)) 0))
        (results %false %zero %false %false %empty_hd))))

  (results %prng2 %krng2 %nc_out %r_ok %r_len %rb_ok %rb_err %aead_pass %aead_bad_err %aead_dres %h_ok %h_taglen %h_vok %h_vbad %h_dres))"#,
    );
    assert_llvm_and_four_way(
        &dir,
        "sym_rng_aead_hmac",
        &prog_c,
        &[
            HostArg::Cap(ResourceId::PublicRng),
            HostArg::Cap(ResourceId::KeyRng),
            HostArg::Cap(ResourceId::NonceCounter),
        ],
    );

    let mut h_c = OsHost::new();
    let res_c = exec_with_resolver(
        &prog_c,
        vec![
            HostArg::Cap(ResourceId::PublicRng),
            HostArg::Cap(ResourceId::KeyRng),
            HostArg::Cap(ResourceId::NonceCounter),
        ],
        &mut h_c,
        &EmptyResolver,
        50_000,
    )
    .unwrap();
    assert_eq!(res_c[3], HostResult::Bool(true)); // random_bytes ok
    assert_eq!(res_c[4], HostResult::I64(16)); // 16 random bytes
    assert_eq!(res_c[5], HostResult::Bool(false)); // negative len rejected
    assert_eq!(res_c[6], HostResult::I64(22)); // EINVAL
    assert_eq!(res_c[7], HostResult::Bool(true)); // AEAD roundtrip + distinct nonces + bad-AAD fail
    assert_eq!(res_c[8], HostResult::I64(74)); // EBADMSG on bad AAD
    assert_eq!(res_c[10], HostResult::Bool(true)); // HMAC sign ok
    assert_eq!(res_c[11], HostResult::I64(32)); // 32-byte HMAC-SHA256 tag
    assert_eq!(res_c[12], HostResult::Bool(true)); // HMAC valid tag
    assert_eq!(res_c[13], HostResult::Bool(false)); // HMAC tampered tag
}
