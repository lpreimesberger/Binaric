//! v0.19c pure-Rust TPM 2.0 `KeyProvider`, `.btpm` blobs and `binaric key`
//! (SEALED_KEYS_v0.19.md section 5).
//!
//! Every suite test runs against its own ephemeral `swtpm` (Unix socket, temp state dir, killed
//! in `Drop`) and skips with a printed reason when `swtpm` is not installed. The `#[ignore]`d
//! `live_tpm2` test drives a real TPM and is gated on `BINARIC_TPM2_TEST_DEVICE`; it only ever
//! uses transient objects, GetCapability, PCR_Read, policy sessions and sequence HMAC.
//!
//! Native-HMAC keys are generated inside the TPM, so their tags cannot be predicted: engines are
//! compared with each other, and the HMAC sequence mechanics (all chunk boundaries) are checked
//! against host HMACs through keys imported with the test-only `Tpm::create_hmac(.., Some(key))`.

use binaric::bytecode::{compile_to_bytecode, vm_exec};
use binaric::hash::{canonicalize_and_hash, CommittedProgram};
use binaric::interp::{exec_with_resolver, EmptyResolver, HostArg, HostResult, RecordingHost};
use binaric::ir::ResourceId;
use binaric::llvm::compile_to_native;
use binaric::os_host::OsHost;
use binaric::sexpr::{parse_program, print_program};
use binaric_crypto_rt::tpm2::{
    self, Btpm, CreateRequest, Endpoint, Tpm, ALG_SHA256, ALG_SHA384, ALG_SHA512,
    HR_LOADED_SESSION, HR_SAVED_SESSION, HR_TRANSIENT,
};
use binaric_crypto_rt::{
    KeyAssuranceTier, KeyFlags, KeyVault, KEY_ALG_AES_256_GCM, KEY_ALG_HMAC_SHA256,
    KEY_ALG_HMAC_SHA384, KEY_ALG_HMAC_SHA512, KEY_ALG_KDF_SECRET, KEY_ALG_ML_DSA_87,
    KEY_ALG_ML_KEM_1024,
};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const FUEL: u64 = 5_000_000;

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
        // Short: a Unix socket path must fit in 108 bytes.
        let path = std::env::temp_dir().join(format!("bp36_{label}_{}_{id}", std::process::id()));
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
    tpm2::hex_decode(s).expect("hex")
}

fn hex(b: &[u8]) -> String {
    tpm2::hex_encode(b)
}

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_binaric")
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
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

fn flag_args(f: &KeyFlags) -> Vec<String> {
    let mut v = Vec::new();
    for (n, u) in &f.slots {
        v.push("--key-slot".to_string());
        v.push(format!("{n}={u}"));
    }
    if let Some(t) = f.min_tier {
        v.push("--min-key-tier".to_string());
        v.push(t.name().to_string());
    }
    v
}

fn run_elf(elf: &Path, args: &[HostArg], f: &KeyFlags) -> Output {
    let mut cmd = Command::new(elf);
    for a in flag_args(f) {
        cmd.arg(a);
    }
    for a in args {
        if let Some(s) = cli_arg(a) {
            cmd.arg(s);
        }
    }
    cmd.output().expect("run native ELF")
}

/// Interpreter on two hosts, the BIRC VM and a native ELF must agree.
fn engines(
    dir: &TempDir,
    name: &str,
    src: &str,
    args: &[HostArg],
    f: &KeyFlags,
) -> Vec<HostResult> {
    let committed = commit(src);
    let reparsed = parse_program(&print_program(&parse_program(src).unwrap())).unwrap();
    assert_eq!(
        canonicalize_and_hash(&reparsed).unwrap().hash,
        committed.hash
    );

    let mut rec = RecordingHost::default();
    f.apply(&mut rec.crypto_vault.0).unwrap();
    let r_interp = exec_with_resolver(&committed, args.to_vec(), &mut rec, &EmptyResolver, FUEL)
        .unwrap_or_else(|e| panic!("{name}: interp failed: {e}"));
    assert_eq!(
        rec.crypto_vault.0.key_count(),
        0,
        "{name}: leaked key handles"
    );

    let mut os = OsHost::new();
    f.apply(&mut os.crypto_vault).unwrap();
    let r_os = exec_with_resolver(&committed, args.to_vec(), &mut os, &EmptyResolver, FUEL)
        .unwrap_or_else(|e| panic!("{name}: OsHost interp failed: {e}"));
    assert_eq!(r_os, r_interp, "{name}: OsHost vs RecordingHost");

    let img = compile_to_bytecode(&committed);
    let mut birc = RecordingHost::default();
    f.apply(&mut birc.crypto_vault.0).unwrap();
    let r_birc = vm_exec(&img, args.to_vec(), &mut birc, &EmptyResolver, FUEL)
        .unwrap_or_else(|e| panic!("{name}: BIRC VM failed: {e}"));
    assert_eq!(r_birc, r_interp, "{name}: BIRC vs interp");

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
    let lines: Vec<String> = stdout(&out).lines().map(str::to_string).collect();
    assert_eq!(lines, cli_lines(&r_interp), "{name}: native ELF vs interp");
    r_interp
}

/// Interpreter only (programs whose results are random per run).
fn interp_only(name: &str, src: &str, args: &[HostArg], f: &KeyFlags) -> Vec<HostResult> {
    let committed = commit(src);
    let mut rec = RecordingHost::default();
    f.apply(&mut rec.crypto_vault.0).unwrap();
    let r = exec_with_resolver(&committed, args.to_vec(), &mut rec, &EmptyResolver, FUEL)
        .unwrap_or_else(|e| panic!("{name}: interp failed: {e}"));
    assert_eq!(
        rec.crypto_vault.0.key_count(),
        0,
        "{name}: leaked key handles"
    );
    r
}

fn ks_arg() -> HostArg {
    HostArg::Cap(ResourceId::KeyStore)
}

fn bytes_of(r: &HostResult) -> Vec<u8> {
    match r {
        HostResult::Bytes(b) => b.clone(),
        o => panic!("expected bytes, got {o:?}"),
    }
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

// ---------------------------------------------------------------------------------------------
// swtpm harness
// ---------------------------------------------------------------------------------------------

fn swtpm_present() -> bool {
    Command::new("swtpm")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

enum Wire {
    Unix(String),
    Tcp(u16),
}

struct Swtpm {
    child: Child,
    dir: TempDir,
    wire: Wire,
    tpm: Arc<Tpm>,
}

impl Swtpm {
    /// `None` (with a printed reason) when `swtpm` is not installed.
    fn start(label: &str) -> Option<Self> {
        if !swtpm_present() {
            eprintln!("SKIP {label}: `swtpm` is not installed or not on PATH");
            return None;
        }
        Some(Self::spawn(label, false))
    }

    fn start_tcp(label: &str) -> Option<Self> {
        if !swtpm_present() {
            eprintln!("SKIP {label}: `swtpm` is not installed or not on PATH");
            return None;
        }
        Some(Self::spawn(label, true))
    }

    fn spawn(label: &str, tcp: bool) -> Self {
        let dir = TempDir::new(label);
        let state = dir.path.join("state");
        std::fs::create_dir_all(&state).unwrap();
        let mut cmd = Command::new("swtpm");
        cmd.arg("socket").arg("--tpm2");
        cmd.arg("--tpmstate")
            .arg(format!("dir={}", state.display()));
        cmd.args(["--flags", "not-need-init"]);
        let wire = if tcp {
            let free = || {
                std::net::TcpListener::bind("127.0.0.1:0")
                    .unwrap()
                    .local_addr()
                    .unwrap()
                    .port()
            };
            let (p, c) = (free(), free());
            cmd.arg("--server")
                .arg(format!("type=tcp,bindaddr=127.0.0.1,port={p}"));
            cmd.arg("--ctrl")
                .arg(format!("type=tcp,bindaddr=127.0.0.1,port={c}"));
            Wire::Tcp(p)
        } else {
            let s = dir.p("s");
            cmd.arg("--server").arg(format!("type=unixio,path={s}"));
            cmd.arg("--ctrl")
                .arg(format!("type=unixio,path={}", dir.p("c")));
            Wire::Unix(s)
        };
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
        let mut child = cmd.spawn().expect("spawn swtpm");
        let ep = match &wire {
            Wire::Unix(s) => Endpoint::Unix(s.clone()),
            Wire::Tcp(p) => Endpoint::Tcp(format!("127.0.0.1:{p}")),
        };
        let deadline = Instant::now() + Duration::from_secs(15);
        let tpm = loop {
            match Tpm::connect(ep.clone(), true) {
                Ok(t) => break t,
                Err(e) => {
                    if Instant::now() > deadline || child.try_wait().unwrap().is_some() {
                        let _ = child.kill();
                        panic!("swtpm did not come up: {e}");
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        };
        Swtpm {
            child,
            dir,
            wire,
            tpm,
        }
    }

    fn uri(&self) -> String {
        match &self.wire {
            Wire::Unix(s) => format!("tpm2+swtpm://{s}"),
            Wire::Tcp(p) => format!("tpm2+swtpm://127.0.0.1:{p}"),
        }
    }

    fn slot_uri(&self, blob: &str) -> String {
        format!("{}?blob={blob}", self.uri())
    }

    /// `(transient objects, loaded sessions, saved sessions)` currently in the TPM.
    fn handles(&self) -> (usize, usize, usize) {
        let n = |first| self.tpm.list_handles(first).unwrap().len();
        (n(HR_TRANSIENT), n(HR_LOADED_SESSION), n(HR_SAVED_SESSION))
    }

    fn assert_no_handles(&self, what: &str) {
        assert_eq!(self.handles(), (0, 0, 0), "{what}: leaked TPM handles");
    }

    /// `binaric key create` against this TPM. Returns the blob path.
    fn create(&self, dir: &TempDir, slot: &str, alg: &str, extra: &[&str]) -> String {
        let out = dir.p(&format!("{slot}.btpm"));
        let o = Command::new(bin())
            .args(["key", "create", "--slot", slot, "--alg", alg, "--backend"])
            .arg(self.uri())
            .args(["--out", &out])
            .args(extra)
            .output()
            .unwrap();
        assert!(o.status.success(), "key create {alg}: {}", stderr(&o));
        out
    }

    /// Extends `pcr` in every allocated bank (swtpm only; the harness never runs on hardware).
    fn pcr_extend(&self, pcr: u32) {
        let caps = self.tpm.caps().unwrap();
        let mut params = Vec::new();
        let banks: Vec<(u16, usize)> = caps
            .pcr_banks
            .keys()
            .filter_map(|a| match *a {
                0x0004 => Some((*a, 20)),
                0x000B => Some((*a, 32)),
                0x000C => Some((*a, 48)),
                0x000D => Some((*a, 64)),
                _ => None,
            })
            .collect();
        params.extend((banks.len() as u32).to_be_bytes());
        for (alg, n) in banks {
            params.extend(alg.to_be_bytes());
            params.extend(vec![0xA5u8; n]);
        }
        let mut f = Vec::new();
        f.extend(0x8002u16.to_be_bytes());
        f.extend(0u32.to_be_bytes());
        f.extend(0x182u32.to_be_bytes()); // TPM2_PCR_Extend
        f.extend(pcr.to_be_bytes());
        f.extend(9u32.to_be_bytes());
        f.extend(0x4000_0009u32.to_be_bytes()); // TPM_RS_PW
        f.extend([0, 0, 0, 0, 0]);
        f.extend(params);
        let n = f.len() as u32;
        f[2..6].copy_from_slice(&n.to_be_bytes());
        let r = self.tpm.transact(&f).unwrap();
        assert_eq!(
            u32::from_be_bytes([r[6], r[7], r[8], r[9]]),
            0,
            "PCR_Extend"
        );
    }
}

impl Drop for Swtpm {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = &self.dir;
    }
}

// ---------------------------------------------------------------------------------------------
// programs
// ---------------------------------------------------------------------------------------------

/// Results: `(ks, open_err, sign_ok, tag, verify_ok, forged_verify, release_ok)`.
fn hmac_program(slot: &str, alg: &str) -> String {
    format!(
        r#"(program [crypto] ((%ks (cap keystore)) (%msg bytes)) -> ((cap keystore) i64 bool bytes bool bool bool)
  (%slot (const str "{slot}"))
  (%f (const bool false))
  (%z (const i64 0))
  (%eb (const bytes #x""))
  ((%ks1 %op1) (bedrock key_open_{alg} %ks %slot))
  ((%r_ks %err %sok %tag %vok %bad %rl)
    (match %op1
      (arm 0 (%k)
        ((%k1 %sok0 %tag0 %serr) (bedrock {alg}_sign %k %msg))
        ((%k2 %vok0) (bedrock {alg}_verify %k1 %msg %tag0))
        ((%k3 %bad0) (bedrock {alg}_verify %k2 %msg %msg))
        ((%rok %rerr) (bedrock key_release_{alg}/2 %k3))
        (results %ks1 %z %sok0 %tag0 %vok0 %bad0 %rok))
      (arm 1 (%e)
        (results %ks1 %e %f %eb %f %f %f))))
  (results %r_ks %err %sok %tag %vok %bad %rl))"#
    )
}

/// `(ks, destroy_ok, destroy_err, reopen_err, sign_ok, tag, release_ok)`.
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

/// `(ks, open_err, pk, sign_ok, verify_ok, release_ok)`.
fn sign_verify_program(slot: &str) -> String {
    format!(
        r#"(program [crypto] ((%ks (cap keystore)) (%msg bytes)) -> ((cap keystore) i64 bytes bool bool bool)
  (%slot (const str "{slot}"))
  (%f (const bool false))
  (%z (const i64 0))
  (%eb (const bytes #x""))
  ((%ks1 %op1) (bedrock key_open_ml_dsa_87 %ks %slot))
  ((%r_ks %err %pk %sok %vok %rl)
    (match %op1
      (arm 0 (%k %pk0)
        ((%k1 %sok0 %sig %serr) (bedrock sign_mldsa87 %k %msg))
        (%vok0 (bedrock verify_mldsa87 %pk0 %msg %sig))
        ((%rok %rerr) (bedrock key_release_ml_dsa_87/2 %k1))
        (results %ks1 %z %pk0 %sok0 %vok0 %rok))
      (arm 1 (%e)
        (results %ks1 %e %eb %f %f %f))))
  (results %r_ks %err %pk %sok %vok %rl))"#
    )
}

/// `(ks, nc, open_err, seal_ok, open_and_equal)`.
fn aes_program(slot: &str) -> String {
    format!(
        r#"(program [crypto] ((%ks (cap keystore)) (%nc (cap nonce_counter))) -> ((cap keystore) (cap nonce_counter) i64 bool bool)
  (%slot (const str "{slot}"))
  (%f (const bool false))
  (%z (const i64 0))
  (%aad (const bytes #x"616164"))
  (%pt (const bytes #x"7365637265742d7061796c6f6164"))
  ((%ks1 %op1) (bedrock key_open_aes_256_gcm %ks %slot))
  ((%r_nc %err %sok %ook)
    (match %op1
      (arm 0 (%k)
        ((%k1 %nc1 %s_ok %sealed %s_err) (bedrock aead_seal_aes256gcm %k %nc %aad %pt))
        ((%k2 %o_ok %pt2 %o_err) (bedrock aead_open_aes256gcm %k1 %aad %sealed))
        (%eq (prim bytes_eq %pt2 %pt))
        (%all (prim and %o_ok %eq))
        ((%rok %rerr) (bedrock key_release_aes_256_gcm/2 %k2))
        (results %nc1 %z %s_ok %all))
      (arm 1 (%e)
        (results %nc %e %f %f))))
  (results %ks1 %r_nc %err %sok %ook))"#
    )
}

fn destroy(tag: &str, var: &str, kind: &str) -> String {
    format!("((%{tag}_ok %{tag}_er) (bedrock key_destroy_{kind}/2 {var}))")
}

fn release_kem(tag: &str, var: &str) -> String {
    format!("((%{tag}_ok %{tag}_er) (bedrock key_release_ml_kem_1024/2 {var}))")
}

/// Opens the KEM slot, encapsulates to its `ek`, decapsulates with the opened key, derives an
/// AES-256-GCM key on both sides with HKDF-SHA-384, seals on one side and opens on the other.
/// `(ks, rng, nc, open_err, ek_len, seal_ok, open_and_equal)`.
fn kem_program(slot: &str) -> String {
    let (x1, x2, x3, x4, x5) = (
        destroy("x1", "%ak_s1", "aes256gcm"),
        destroy("x2", "%ak_r1", "aes256gcm"),
        destroy("x3", "%ss_s1", "kdf_secret"),
        destroy("x4", "%ss_r1", "kdf_secret"),
        release_kem("x5", "%dk1"),
    );
    let (y1, y2, y3, y4) = (
        destroy("y1", "%ak_s", "aes256gcm"),
        destroy("y2", "%ss_s1", "kdf_secret"),
        destroy("y3", "%ss_r1", "kdf_secret"),
        release_kem("y4", "%dk1"),
    );
    let (z1, z2, z3) = (
        destroy("z1", "%ss_s1", "kdf_secret"),
        destroy("z2", "%ss_r", "kdf_secret"),
        release_kem("z3", "%dk1"),
    );
    let (w1, w2) = (
        destroy("w1", "%ss_s", "kdf_secret"),
        release_kem("w2", "%dk1"),
    );
    let v1 = release_kem("v1", "%dk");
    format!(
        r#"(program [crypto] ((%ks (cap keystore)) (%rng (cap key_rng)) (%nc (cap nonce_counter))) -> ((cap keystore) (cap key_rng) (cap nonce_counter) i64 i64 bool bool)
  (%slot (const str "{slot}"))
  (%f (const bool false))
  (%t (const bool true))
  (%z (const i64 0))
  (%salt (const bytes #x"73616c74"))
  (%info (const bytes #x"696e666f"))
  (%aad (const bytes #x"616164"))
  (%pt (const bytes #x"7365637265742d7061796c6f6164"))
  ((%ks1 %op1) (bedrock key_open_ml_kem_1024 %ks %slot))
  ((%o_rng %o_nc %o_err %o_ek %o_seal %o_open)
    (match %op1
      (arm 0 (%dk %ek)
        (%ek_len (prim bytes_len %ek))
        ((%rng2 %enc) (bedrock ml_kem_1024_encap %rng %ek))
        ((%e_nc %e_seal %e_open)
          (match %enc
            (arm 0 (%ct %ss_s)
              ((%dk1 %dec) (bedrock ml_kem_1024_decap %dk %ct))
              ((%d_nc %d_seal %d_open)
                (match %dec
                  (arm 0 (%ss_r)
                    ((%ss_s1 %h1) (bedrock hkdf_sha384_derive_aes256gcm %ss_s %salt %info))
                    ((%h_nc %h_seal %h_open)
                      (match %h1
                        (arm 0 (%ak_s)
                          ((%ss_r1 %h2) (bedrock hkdf_sha384_derive_aes256gcm %ss_r %salt %info))
                          ((%i_nc %i_seal %i_open)
                            (match %h2
                              (arm 0 (%ak_r)
                                ((%ak_s1 %nc1 %s_ok %sealed %s_err) (bedrock aead_seal_aes256gcm %ak_s %nc %aad %pt))
                                ((%ak_r1 %o_ok %pt2 %o_err2) (bedrock aead_open_aes256gcm %ak_r %aad %sealed))
                                (%eq (prim bytes_eq %pt2 %pt))
                                (%open_all (prim and %o_ok %eq))
                                {x1}
                                {x2}
                                {x3}
                                {x4}
                                {x5}
                                (results %nc1 %s_ok %open_all))
                              (arm 1 (%e)
                                {y1}
                                {y2}
                                {y3}
                                {y4}
                                (results %nc %f %f))))
                          (results %i_nc %i_seal %i_open))
                        (arm 1 (%e)
                          {z1}
                          {z2}
                          {z3}
                          (results %nc %f %f))))
                    (results %h_nc %h_seal %h_open))
                  (arm 1 (%e)
                    {w1}
                    {w2}
                    (results %nc %f %f))))
              (results %d_nc %d_seal %d_open))
            (arm 1 (%e)
              {v1}
              (results %nc %f %f))))
        (results %rng2 %e_nc %z %ek_len %e_seal %e_open))
      (arm 1 (%e)
        (results %rng %nc %e %z %f %f))))
  (results %ks1 %o_rng %o_nc %o_err %o_ek %o_seal %o_open))"#
    )
}

/// Opens twice, signing each time (any HMAC alg). `(ks, sok1, tag1, rel1, err1, sok2, tag2, rel2, err2)`.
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

fn msg_arg(n: usize) -> HostArg {
    HostArg::Bytes((0..n).map(|i| (i * 7 + 3) as u8).collect())
}

// ---------------------------------------------------------------------------------------------
// swtpm suite
// ---------------------------------------------------------------------------------------------

#[test]
fn native_hmac_create_info_attest_and_every_engine_agree() {
    let Some(tpm) = Swtpm::start("hmac") else {
        return;
    };
    let dir = TempDir::new("hmac_w");
    for (alg, tag_len) in [
        ("hmac_sha256", 32),
        ("hmac_sha384", 48),
        ("hmac_sha512", 64),
    ] {
        let blob = tpm.create(&dir, alg, alg, &[]);

        // info: no TPM involved (the swtpm is not even addressed).
        let o = Command::new(bin())
            .args(["key", "info", &blob])
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", stderr(&o));
        let info: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(info["alg"], alg);
        assert_eq!(info["tier"], "hw-native");
        assert_eq!(info["emulated"], true);
        assert_eq!(info["srk_profile"], "ecc-p384-sha384-aes256");
        assert!(info.get("pubkey_len").is_some_and(|v| v.is_null()));

        // attest.
        let o = Command::new(bin())
            .args(["key", "attest", &blob, "--backend"])
            .arg(tpm.uri())
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "{alg} attest: {}{}",
            stdout(&o),
            stderr(&o)
        );
        let rep: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(rep["status"], "ok");
        assert_eq!(rep["hmac_self_test"], true);
        assert_eq!(rep["transient_handles_after"], 0);
        tpm.assert_no_handles("attest");

        // engines: a >4 KiB message exercises several SequenceUpdate chunks (991 B each).
        let uri = tpm.slot_uri(&blob);
        let f = flags(&[(alg, &uri)], None);
        for (n, len) in [("small", 3usize), ("multi", 4500)] {
            let r = engines(
                &dir,
                &format!("{alg}_{n}"),
                &hmac_program(alg, alg),
                &[ks_arg(), msg_arg(len)],
                &f,
            );
            assert_eq!(i64_of(&r[1]), 0, "{alg}/{n}: open");
            assert!(bool_of(&r[2]), "{alg}/{n}: sign");
            assert_eq!(bytes_of(&r[3]).len(), tag_len);
            assert!(bool_of(&r[4]), "{alg}/{n}: verify");
            assert!(!bool_of(&r[5]), "{alg}/{n}: forged tag must not verify");
            assert!(bool_of(&r[6]), "{alg}/{n}: release");
            tpm.assert_no_handles(&format!("{alg}/{n}"));
        }

        // The `binaric run` CLI path (the ELF path is covered by `engines`).
        let src = dir.file("p.sexpr", hmac_program(alg, alg).as_bytes());
        let o = Command::new(bin())
            .args([
                "run",
                &src,
                "--key-slot",
                &format!("{alg}={uri}"),
                "#x\"616263\"",
            ])
            .output()
            .unwrap();
        assert!(o.status.success(), "{alg} binaric run: {}", stderr(&o));
        tpm.assert_no_handles("binaric run");
    }
}

#[test]
fn sequence_hmac_matches_host_hmac_at_every_chunk_boundary() {
    let Some(sw) = Swtpm::start("kat") else {
        return;
    };
    let dir = TempDir::new("kat_w");
    // Known keys imported through the library API (test-only): the TPM must reproduce the host
    // tags for lengths straddling the 991-byte chunk size.
    let tpm = &sw.tpm;
    let chunk = tpm.caps().unwrap().seq_chunk();
    assert_eq!(chunk, 1024 - 33);
    let (srk_profile, srk) = tpm.create_srk_auto().unwrap();
    assert_eq!(srk_profile, "ecc-p384-sha384-aes256");
    for (hash, alg, klen) in [
        (ALG_SHA256, "hmac_sha256", 32usize),
        (ALG_SHA384, "hmac_sha384", 48),
        (ALG_SHA512, "hmac_sha512", 64),
    ] {
        let key: Vec<u8> = (0..klen).map(|i| (i * 11 + 5) as u8).collect();
        let kfile = dir.file(&format!("{alg}.key"), hex(&key).as_bytes());
        let mut host = KeyVault::new();
        host.configure_slot("k", &format!("file://{kfile}"))
            .unwrap();
        let alg_code = match alg {
            "hmac_sha256" => KEY_ALG_HMAC_SHA256,
            "hmac_sha384" => KEY_ALG_HMAC_SHA384,
            _ => KEY_ALG_HMAC_SHA512,
        };
        host.key_open(1, alg_code, "k").unwrap();

        let created = tpm.create_hmac(&srk, hash, None, Some(&key)).unwrap();
        let obj = tpm.load(&srk, &created.private, &created.public).unwrap();
        for len in [
            0usize,
            1,
            64,
            128,
            chunk - 1,
            chunk,
            chunk + 1,
            2 * chunk,
            2 * chunk + 1,
            4500,
        ] {
            let msg: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let got = tpm.hmac(&obj, hash, &msg, None).unwrap();
            let want = match alg {
                "hmac_sha256" => host.hmac_sha256_sign(1, &msg),
                "hmac_sha384" => host.hmac_sha384_sign(1, &msg),
                _ => host.hmac_sha512_sign(1, &msg),
            }
            .unwrap();
            assert_eq!(got, want, "{alg} len {len}");
        }
        drop(obj);
    }
    drop(srk);
    sw.assert_no_handles("kat");
}

#[test]
fn sealed_hmac_import_matches_the_file_slot_known_answers() {
    // `--import file://` seals caller-chosen bytes (hw-sealed), so its tags equal the file://
    // slot's: the same Python-derived vectors as phase 35.
    let Some(tpm) = Swtpm::start("import") else {
        return;
    };
    let dir = TempDir::new("import_w");
    let key48 = "030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c";
    let tag384 = "e955b6568a73668519c9ecb845acf3fe9dd19fa76e4348b559696daef9829dbb748e33ffb163aadbd3440dde4b285f6b";
    let kf = dir.file("k.key", key48.as_bytes());
    let blob = tpm.create(
        &dir,
        "imp",
        "hmac_sha384",
        &["--import", &format!("file://{kf}")],
    );
    let b = Btpm::read(&blob).unwrap();
    assert_eq!(b.tier, "hw-sealed");
    // No plaintext on disk: neither the hex nor the raw key nor any 16-byte window of it.
    let on_disk = std::fs::read(&blob).unwrap();
    assert_no_secret(&on_disk, &unhex(key48));

    let f = flags(&[("imp", &tpm.slot_uri(&blob))], None);
    let r = engines(
        &dir,
        "imp",
        &hmac_program("imp", "hmac_sha384"),
        &[ks_arg(), HostArg::Bytes(b"abc".to_vec())],
        &f,
    );
    assert_eq!(i64_of(&r[1]), 0);
    assert_eq!(hex(&bytes_of(&r[3])), tag384);
    tpm.assert_no_handles("sealed hmac");

    // Sealed HMAC is refused by a hw-native floor, accepted by hw-sealed.
    let f = flags(&[("imp", &tpm.slot_uri(&blob))], Some("hw-native"));
    let r = interp_only(
        "imp_native_floor",
        &open_twice_program("imp", "hmac_sha384", "hmac_sha384"),
        &[ks_arg(), HostArg::Bytes(b"abc".to_vec())],
        &f,
    );
    assert_eq!(i64_of(&r[4]), 13);
}

/// Neither `secret`, its hex, nor any 16-byte window of either appears in `haystack`.
fn assert_no_secret(haystack: &[u8], secret: &[u8]) {
    let has = |needle: &[u8]| haystack.windows(needle.len()).any(|w| w == needle);
    let h = hex(secret);
    assert!(!has(secret) && !has(h.as_bytes()), "secret on disk");
    for w in secret.windows(16) {
        assert!(!has(w), "secret window on disk");
    }
    for w in h.as_bytes().windows(32) {
        assert!(!has(w), "secret hex window on disk");
    }
}

#[test]
fn detector_would_catch_a_plaintext_secret() {
    let secret: Vec<u8> = (0..32u8)
        .map(|i| i.wrapping_mul(9).wrapping_add(1))
        .collect();
    let leaky = format!("{{\"seed\": \"{}\"}}", hex(&secret));
    let r = std::panic::catch_unwind(|| assert_no_secret(leaky.as_bytes(), &secret));
    assert!(r.is_err(), "the checker must flag a hex secret");
}

#[test]
fn sealed_algs_open_sign_encap_seal_on_every_engine() {
    let Some(tpm) = Swtpm::start("sealed") else {
        return;
    };
    let dir = TempDir::new("sealed_w");

    // ml_dsa_87: imported seed -> the public key must equal the seed's, tags verify.
    let seed32: Vec<u8> = (0..32u8).map(|i| 0x80 + i).collect();
    let sf = dir.file("ml.key", hex(&seed32).as_bytes());
    let blob = tpm.create(
        &dir,
        "dsa",
        "ml_dsa_87",
        &["--import", &format!("file://{sf}")],
    );
    let b = Btpm::read(&blob).unwrap();
    assert_eq!(b.tier, "hw-sealed");
    assert_no_secret(&std::fs::read(&blob).unwrap(), &seed32);
    let expect_pk =
        binaric_crypto_rt::mldsa87_keygen_from_seed(&seed32.clone().try_into().unwrap()).0;
    assert_eq!(b.pubkey_hex.as_deref(), Some(hex(&expect_pk).as_str()));
    let f = flags(&[("dsa", &tpm.slot_uri(&blob))], None);
    let r = engines(
        &dir,
        "dsa",
        &sign_verify_program("dsa"),
        &[ks_arg(), HostArg::Bytes(b"abc".to_vec())],
        &f,
    );
    assert_eq!(i64_of(&r[1]), 0);
    assert_eq!(bytes_of(&r[2]), expect_pk);
    assert!(bool_of(&r[3]) && bool_of(&r[4]) && bool_of(&r[5]));
    tpm.assert_no_handles("ml_dsa_87");

    // Freshly generated ML-DSA key: signs and verifies against the blob's public key.
    let blob = tpm.create(&dir, "dsa2", "ml_dsa_87", &[]);
    let pk = unhex(Btpm::read(&blob).unwrap().pubkey_hex.as_deref().unwrap());
    let f = flags(&[("dsa2", &tpm.slot_uri(&blob))], None);
    let r = engines(
        &dir,
        "dsa2",
        &sign_verify_program("dsa2"),
        &[ks_arg(), HostArg::Bytes(b"abc".to_vec())],
        &f,
    );
    assert_eq!(bytes_of(&r[2]), pk);
    assert!(bool_of(&r[4]));

    // ml_kem_1024 (random encapsulation: only the flags are compared across runs).
    let blob = tpm.create(&dir, "kem", "ml_kem_1024", &[]);
    let b = Btpm::read(&blob).unwrap();
    assert_eq!(b.pubkey_hex.as_ref().unwrap().len(), 1568 * 2);
    assert_eq!(b.tier, "hw-sealed");
    let f = flags(&[("kem", &tpm.slot_uri(&blob))], None);
    let kem_args = [
        ks_arg(),
        HostArg::Cap(ResourceId::KeyRng),
        HostArg::Cap(ResourceId::NonceCounter),
    ];
    let r = interp_only("kem_interp", &kem_program("kem"), &kem_args, &f);
    // (ks, rng, nc, open_err, ek_len, seal_ok, open_and_equal): the cap results are skipped by
    // the interpreter's result list only in the ELF's stdout.
    let tail: Vec<&HostResult> = r.iter().rev().take(4).collect();
    assert_eq!(i64_of(tail[3]), 0, "open_err");
    assert_eq!(i64_of(tail[2]), 1568, "ek length");
    assert!(bool_of(tail[1]) && bool_of(tail[0]), "seal and open");
    tpm.assert_no_handles("ml_kem_1024");
    // The same program through the native ELF.
    let committed = commit(&kem_program("kem"));
    let elf = dir.path.join("kem_elf");
    compile_to_native(&committed, &EmptyResolver, &elf).unwrap();
    let out = run_elf(&elf, &kem_args, &f);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(
        stdout(&out).lines().collect::<Vec<_>>(),
        ["0", "1568", "true", "true"]
    );
    tpm.assert_no_handles("ml_kem_1024 elf");

    // aes_256_gcm: sealed key, seal + open on every engine.
    let blob = tpm.create(&dir, "aes", "aes_256_gcm", &[]);
    let f = flags(&[("aes", &tpm.slot_uri(&blob))], None);
    let r = engines(
        &dir,
        "aes",
        &aes_program("aes"),
        &[ks_arg(), HostArg::Cap(ResourceId::NonceCounter)],
        &f,
    );
    let tail: Vec<&HostResult> = r.iter().rev().take(3).collect();
    assert_eq!(i64_of(tail[2]), 0);
    assert!(bool_of(tail[1]) && bool_of(tail[0]));

    // kdf_secret: opens (vault level; the only consumer is HKDF).
    let blob = tpm.create(&dir, "kdf", "kdf_secret", &[]);
    let mut v = KeyVault::new();
    v.configure_slot("kdf", &tpm.slot_uri(&blob)).unwrap();
    v.key_open(1, KEY_ALG_KDF_SECRET, "kdf").unwrap();
    v.release_key(1, KEY_ALG_KDF_SECRET).unwrap();
    tpm.assert_no_handles("sealed set");
}

#[test]
fn open_release_loop_and_destroy_leak_no_handles() {
    let Some(tpm) = Swtpm::start("leak") else {
        return;
    };
    let dir = TempDir::new("leak_w");
    let nat = tpm.create(&dir, "nat", "hmac_sha384", &[]);
    let kem = tpm.create(&dir, "kem", "ml_kem_1024", &[]);
    let mut v = KeyVault::new();
    v.configure_slot("nat", &tpm.slot_uri(&nat)).unwrap();
    v.configure_slot("kem", &tpm.slot_uri(&kem)).unwrap();

    for i in 0..20u64 {
        v.key_open(10 + i, KEY_ALG_HMAC_SHA384, "nat").unwrap();
        // A native key keeps exactly its own handle loaded while open.
        assert_eq!(tpm.handles(), (1, 0, 0), "native open #{i}");
        let tag = v.hmac_sha384_sign(10 + i, b"loop").unwrap();
        assert!(v.hmac_sha384_verify(10 + i, b"loop", &tag));
        v.release_key(10 + i, KEY_ALG_HMAC_SHA384).unwrap();
        tpm.assert_no_handles(&format!("native release #{i}"));

        let ek = v.key_open(100 + i, KEY_ALG_ML_KEM_1024, "kem").unwrap();
        assert_eq!(ek.len(), 1568);
        // A sealed key's TPM handles are flushed before open returns.
        tpm.assert_no_handles(&format!("sealed open #{i}"));
        v.release_key(100 + i, KEY_ALG_ML_KEM_1024).unwrap();
    }
    assert_eq!(v.key_count(), 0);

    // Two simultaneous native handles (swtpm has no resource manager: 3 object slots).
    v.key_open(1, KEY_ALG_HMAC_SHA384, "nat").unwrap();
    v.key_open(2, KEY_ALG_HMAC_SHA384, "nat").unwrap();
    assert_eq!(tpm.handles().0, 2);
    // A third concurrent native key does not fit (SRK + 2 children fill the 3 slots): EIO,
    // and nothing is left half-loaded.
    assert_eq!(v.key_open(3, KEY_ALG_HMAC_SHA384, "nat"), Err(5));
    assert_eq!(tpm.handles().0, 2);
    let t1 = v.hmac_sha384_sign(1, b"m").unwrap();
    assert_eq!(
        t1,
        v.hmac_sha384_sign(2, b"m").unwrap(),
        "same key behind both handles"
    );
    // key_destroy_*/2 on a TPM handle: EPERM, but the handle is flushed (never leaked).
    assert_eq!(v.destroy_key_total(1, KEY_ALG_HMAC_SHA384), Err(1));
    assert_eq!(tpm.handles().0, 1);
    // A vault dropped with a live native handle flushes it (the Drop guard).
    drop(v);
    tpm.assert_no_handles("vault drop");

    // The blob still opens after the destroy attempts.
    let mut v = KeyVault::new();
    v.configure_slot("nat", &tpm.slot_uri(&nat)).unwrap();
    v.key_open(1, KEY_ALG_HMAC_SHA384, "nat").unwrap();
    assert_eq!(
        v.hmac_sha384_sign(1, b"m").unwrap(),
        t1,
        "same key after reopen"
    );
    v.flush_key(1);
    tpm.assert_no_handles("flush_key");
}

#[test]
fn key_destroy_2_on_a_tpm_handle_is_false_eperm_in_every_engine() {
    let Some(tpm) = Swtpm::start("destroy") else {
        return;
    };
    let dir = TempDir::new("destroy_w");
    for alg in ["hmac_sha384", "hmac_sha256"] {
        let blob = tpm.create(&dir, alg, alg, &[]);
        let f = flags(&[(alg, &tpm.slot_uri(&blob))], None);
        let r = engines(
            &dir,
            &format!("d_{alg}"),
            &destroy_then_reopen_program(alg, alg),
            &[ks_arg(), HostArg::Bytes(b"abc".to_vec())],
            &f,
        );
        assert!(!bool_of(&r[1]), "destroy/2 is false");
        assert_eq!(i64_of(&r[2]), 1, "EPERM");
        assert_eq!(i64_of(&r[3]), 0, "blob still opens");
        assert!(bool_of(&r[4]) && bool_of(&r[6]));
        assert_eq!(
            bytes_of(&r[5]).len(),
            if alg == "hmac_sha384" { 48 } else { 32 }
        );
        tpm.assert_no_handles("destroy");
    }
}

#[test]
fn min_key_tier_accepts_native_hmac_and_rejects_sealed_algs() {
    let Some(tpm) = Swtpm::start("tier") else {
        return;
    };
    let dir = TempDir::new("tier_w");
    let hm = tpm.create(&dir, "hm", "hmac_sha384", &[]);
    let dsa = tpm.create(&dir, "dsa", "ml_dsa_87", &[]);
    let f = flags(
        &[("hm", &tpm.slot_uri(&hm)), ("dsa", &tpm.slot_uri(&dsa))],
        Some("hw-native"),
    );
    let msg = HostArg::Bytes(b"abc".to_vec());
    let r = interp_only(
        "tier_hm",
        &open_twice_program("hm", "hmac_sha384", "hmac_sha384"),
        &[ks_arg(), msg.clone()],
        &f,
    );
    assert!(bool_of(&r[1]) && bool_of(&r[5]), "native hmac accepted");
    let r = interp_only(
        "tier_dsa",
        &sign_verify_program("dsa"),
        &[ks_arg(), msg.clone()],
        &f,
    );
    assert_eq!(
        i64_of(&r[1]),
        13,
        "sealed ml_dsa_87 below hw-native: EACCES"
    );
    // The same slot opens under a hw-sealed floor.
    let f = flags(&[("dsa", &tpm.slot_uri(&dsa))], Some("hw-sealed"));
    let r = interp_only(
        "tier_dsa2",
        &sign_verify_program("dsa"),
        &[ks_arg(), msg],
        &f,
    );
    assert_eq!(i64_of(&r[1]), 0);
    tpm.assert_no_handles("tier");
    // Provider tiers as reported by the store.
    let mut v = KeyVault::new();
    v.configure_slot("hm", &tpm.slot_uri(&hm)).unwrap();
    v.set_min_tier(KeyAssuranceTier::HardwareNative);
    assert!(v.key_open(1, KEY_ALG_HMAC_SHA384, "hm").is_ok());
}

#[test]
fn pcr_binding_opens_until_the_pcr_changes_then_fails_cleanly() {
    let Some(tpm) = Swtpm::start("pcr") else {
        return;
    };
    let dir = TempDir::new("pcr_w");
    let sealed = tpm.create(&dir, "bound", "ml_kem_1024", &["--pcr", "7"]);
    let native = tpm.create(&dir, "boundh", "hmac_sha384", &["--pcr", "7,0"]);
    let b = Btpm::read(&sealed).unwrap();
    assert_eq!(b.pcr_selection, vec![7]);
    assert!(matches!(b.pcr_bank.as_deref(), Some("sha384" | "sha256")));
    assert_eq!(
        Btpm::read(&native).unwrap().pcr_selection,
        vec![0, 7],
        "sorted"
    );

    let mut v = KeyVault::new();
    v.configure_slot("bound", &tpm.slot_uri(&sealed)).unwrap();
    v.configure_slot("boundh", &tpm.slot_uri(&native)).unwrap();
    let ek = v.key_open(1, KEY_ALG_ML_KEM_1024, "bound").unwrap();
    assert_eq!(ek.len(), 1568);
    v.release_key(1, KEY_ALG_ML_KEM_1024).unwrap();
    v.key_open(2, KEY_ALG_HMAC_SHA384, "boundh").unwrap();
    let t = v.hmac_sha384_sign(2, b"m").unwrap();
    v.release_key(2, KEY_ALG_HMAC_SHA384).unwrap();
    tpm.assert_no_handles("bound open");
    let attest = |blob: &str| {
        Command::new(bin())
            .args(["key", "attest", blob, "--backend"])
            .arg(tpm.uri())
            .output()
            .unwrap()
    };
    let o = attest(&sealed);
    assert!(o.status.success(), "{}{}", stdout(&o), stderr(&o));
    let rep: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(rep["pcr_policy_matches_live_pcrs"], true);
    assert!(rep["pcr_values"]["7"].is_string());

    tpm.pcr_extend(7);

    assert_eq!(
        v.key_open(3, KEY_ALG_ML_KEM_1024, "bound"),
        Err(13),
        "sealed: EACCES"
    );
    assert_eq!(
        v.key_open(4, KEY_ALG_HMAC_SHA384, "boundh"),
        Err(13),
        "native: EACCES"
    );
    tpm.assert_no_handles("after PCR change");
    assert_eq!(v.key_count(), 0);
    let o = attest(&sealed);
    assert!(!o.status.success(), "attest must fail after the PCR change");
    let rep: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(rep["status"], "pcr-mismatch");
    assert_eq!(rep["pcr_policy_matches_live_pcrs"], false);
    tpm.assert_no_handles("attest after PCR change");

    // A blob created now binds to the new value and opens; the old one stays refused.
    let fresh = tpm.create(&dir, "fresh", "ml_kem_1024", &["--pcr", "7"]);
    v.configure_slot("fresh", &tpm.slot_uri(&fresh)).unwrap();
    assert!(v.key_open(5, KEY_ALG_ML_KEM_1024, "fresh").is_ok());
    v.release_key(5, KEY_ALG_ML_KEM_1024).unwrap();
    assert_ne!(t.len(), 0);
    tpm.assert_no_handles("fresh");
}

#[test]
fn malformed_blobs_and_bindings_map_to_the_specified_errnos() {
    let Some(tpm) = Swtpm::start("bad") else {
        return;
    };
    let dir = TempDir::new("bad_w");
    let good = tpm.create(&dir, "g", "ml_kem_1024", &[]);
    let hm = tpm.create(&dir, "h", "hmac_sha384", &[]);
    let text = std::fs::read_to_string(&good).unwrap();
    let mut v = KeyVault::new();
    let open = |v: &mut KeyVault, name: &str, body: &str, alg: u16| -> Result<usize, i64> {
        let p = dir.file(&format!("{name}.btpm"), body.as_bytes());
        v.configure_slot(name, &format!("{}?blob={p}", tpm.uri()))
            .unwrap();
        v.key_open(77, alg, name).map(|pk| pk.len())
    };
    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
    let mutate = |f: &dyn Fn(&mut serde_json::Value)| -> String {
        let mut j = json.clone();
        f(&mut j);
        j.to_string()
    };
    // The sanity case: a copy named for its slot opens.
    let same = mutate(&|j| j["slot"] = "c0".into());
    assert_eq!(open(&mut v, "c0", &same, KEY_ALG_ML_KEM_1024), Ok(1568));
    v.release_key(77, KEY_ALG_ML_KEM_1024).unwrap();

    let cases: Vec<(&str, String)> = vec![
        ("garbage", "not json".to_string()),
        ("empty", String::new()),
        (
            "schema4",
            mutate(&|j| {
                j["schema_version"] = 4.into();
                j["slot"] = "schema4".into()
            }),
        ),
        (
            "v1_with_pin",
            mutate(&|j| {
                j["schema_version"] = 1.into();
                j["slot"] = "v1_with_pin".into()
            }),
        ),
        (
            "v2_without_pin",
            mutate(&|j| {
                j["slot"] = "v2_without_pin".into();
                j.as_object_mut().unwrap().remove("srk_name_hex");
            }),
        ),
        (
            "v2_short_pin",
            mutate(&|j| {
                j["slot"] = "v2_short_pin".into();
                j["srk_name_hex"] = "000c00".into()
            }),
        ),
        (
            "v2_wrong_alg_pin",
            mutate(&|j| {
                j["slot"] = "v2_wrong_alg_pin".into();
                // a SHA-256-shaped Name on a SHA-384 SRK profile
                j["srk_name_hex"] = format!("000b{}", "11".repeat(32)).into()
            }),
        ),
        (
            "unknown_field",
            mutate(&|j| {
                j["slot"] = "unknown_field".into();
                j["extra"] = 1.into()
            }),
        ),
        (
            "bad_alg",
            mutate(&|j| {
                j["slot"] = "bad_alg".into();
                j["alg"] = "ed25519".into()
            }),
        ),
        (
            "unk_alg",
            mutate(&|j| {
                j["slot"] = "unk_alg".into();
                j["alg"] = "rot13".into()
            }),
        ),
        (
            "bad_hex",
            mutate(&|j| {
                j["slot"] = "bad_hex".into();
                j["tpm2b_private_hex"] = "zz".into()
            }),
        ),
        (
            "odd_hex",
            mutate(&|j| {
                j["slot"] = "odd_hex".into();
                j["tpm2b_public_hex"] = "abc".into()
            }),
        ),
        (
            "bad_tier",
            mutate(&|j| {
                j["slot"] = "bad_tier".into();
                j["tier"] = "hw-native".into()
            }),
        ),
        (
            "bad_srk",
            mutate(&|j| {
                j["slot"] = "bad_srk".into();
                j["srk_profile"] = "x".into()
            }),
        ),
        (
            "pcr_unsorted",
            mutate(&|j| {
                j["slot"] = "pcr_unsorted".into();
                j["pcr_selection"] = serde_json::json!([7, 0]);
                j["pcr_bank"] = "sha256".into()
            }),
        ),
        (
            "pcr_no_bank",
            mutate(&|j| {
                j["slot"] = "pcr_no_bank".into();
                j["pcr_selection"] = serde_json::json!([7])
            }),
        ),
        (
            "no_pubkey",
            mutate(&|j| {
                j["slot"] = "no_pubkey".into();
                j.as_object_mut().unwrap().remove("pubkey_hex");
            }),
        ),
        (
            "short_pubkey",
            mutate(&|j| {
                j["slot"] = "short_pubkey".into();
                j["pubkey_hex"] = "00".into()
            }),
        ),
        ("bad_slot_name", mutate(&|j| j["slot"] = "bad/name".into())),
        (
            "size_prefix",
            mutate(&|j| {
                j["slot"] = "size_prefix".into();
                j["tpm2b_public_hex"] = "0001ff".into()
            }),
        ),
        (
            "pubkey_lie",
            mutate(&|j| {
                j["slot"] = "pubkey_lie".into();
                j["pubkey_hex"] = "00".repeat(1568).into()
            }),
        ),
    ];
    for (name, body) in &cases {
        assert_eq!(
            open(&mut v, name, body, KEY_ALG_ML_KEM_1024),
            Err(22),
            "{name}: malformed blob must be EINVAL"
        );
    }
    // Truncated private blob is rejected by the TPM at Load (parameter error -> EINVAL).
    let trunc = mutate(&|j| {
        j["slot"] = "trunc".into();
        let p = j["tpm2b_private_hex"].as_str().unwrap().to_string();
        // Flip a body byte: the integrity HMAC no longer matches.
        let mut b = unhex(&p);
        let last = b.len() - 1;
        b[last] ^= 0xFF;
        j["tpm2b_private_hex"] = hex(&b).into();
    });
    assert_eq!(
        open(&mut v, "trunc", &trunc, KEY_ALG_ML_KEM_1024),
        Err(22),
        "tampered private blob"
    );
    tpm.assert_no_handles("malformed");

    // Spec section 3.2: algorithm mismatch / wrong slot binding is EACCES; missing file is EIO.
    let wrong_alg = mutate(&|j| j["slot"] = "wrong_alg".into());
    assert_eq!(
        open(&mut v, "wrong_alg", &wrong_alg, KEY_ALG_ML_DSA_87),
        Err(13)
    );
    let other_slot = mutate(&|j| j["slot"] = "someone_else".into());
    assert_eq!(
        open(&mut v, "renamed", &other_slot, KEY_ALG_ML_KEM_1024),
        Err(13)
    );
    v.configure_slot(
        "gone",
        &format!("{}?blob={}", tpm.uri(), dir.p("nope.btpm")),
    )
    .unwrap();
    assert_eq!(v.key_open(78, KEY_ALG_ML_KEM_1024, "gone"), Err(5));
    // hw blob on an emulated backend kind it was not made for.
    let hw = mutate(&|j| {
        j["slot"] = "hwflag".into();
        j["emulated"] = false.into()
    });
    assert_eq!(open(&mut v, "hwflag", &hw, KEY_ALG_ML_KEM_1024), Err(13));
    // Unsupported algorithms of the TPM backend.
    assert_eq!(
        open(&mut v, "ed", &text, binaric_crypto_rt::KEY_ALG_ED25519),
        Err(38)
    );
    // A dead endpoint is EIO, not a hang or a panic.
    let dead_blob = dir.file(
        "dead.btpm",
        mutate(&|j| j["slot"] = "dead".into()).as_bytes(),
    );
    let dead = format!("tpm2+swtpm://{}?blob={dead_blob}", dir.p("no-such-socket"));
    v.configure_slot("dead", &dead).unwrap();
    assert_eq!(v.key_open(79, KEY_ALG_ML_KEM_1024, "dead"), Err(5));
    // Bad URIs are rejected when the slot is configured.
    for u in [
        "tpm2:///dev/tpmrm0",
        "tpm2:///dev/tpmrm0?blob=",
        "tpm2:///dev/tpmrm0?x=y",
        "tpm2+swtpm://nohost?blob=/a",
        "tpm2://rel?blob=/a",
    ] {
        assert_eq!(v.configure_slot("u", u), Err(22), "{u}");
    }
    // The `info` command: no TPM needed, malformed blob is a clear error.
    let bad = dir.file("junk.btpm", b"{");
    let o = Command::new(bin())
        .args(["key", "info", &bad])
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(stderr(&o).contains("invalid .btpm"), "{}", stderr(&o));
    let _ = hm;
}

#[test]
fn srk_profiles_rsa_fallback_works_and_is_deterministic() {
    let Some(sw) = Swtpm::start("rsa") else {
        return;
    };
    let tpm = &sw.tpm;
    // The RSA-2048 fallback profile: seal under one primary, load and unseal under a second
    // CreatePrimary of the same template (CreatePrimary is deterministic).
    let a = tpm.create_primary("rsa2048-sha256-aes128").unwrap();
    let sealed = tpm.create_sealed(&a, &[0x42; 32], None).unwrap();
    drop(a);
    let b = tpm.create_primary("rsa2048-sha256-aes128").unwrap();
    let mut enc = tpm.start_enc_session(&b).unwrap().unwrap();
    assert_eq!(enc.salt_method(), "rsa-oaep");
    let obj = tpm.load(&b, &sealed.private, &sealed.public).unwrap();
    assert_eq!(
        &tpm.unseal(&obj, None, Some(&mut enc)).unwrap()[..],
        &[0x42; 32]
    );
    // The session continues: a second unseal with rolled nonces works too.
    assert_eq!(
        &tpm.unseal(&obj, None, Some(&mut enc)).unwrap()[..],
        &[0x42; 32]
    );
    drop(enc);
    drop(obj);
    drop(b);
    // The middle ECC profile as well.
    let c = tpm.create_primary("ecc-p384-sha256-aes256").unwrap();
    let s2 = tpm.create_sealed(&c, &[7; 64], None).unwrap();
    let mut enc = tpm.start_enc_session(&c).unwrap().unwrap();
    assert_eq!(enc.salt_method(), "ecdh-p384+kdfe");
    let o2 = tpm.load(&c, &s2.private, &s2.public).unwrap();
    assert_eq!(
        &tpm.unseal(&o2, None, Some(&mut enc)).unwrap()[..],
        &[7; 64]
    );
    drop(enc);
    drop(o2);
    drop(c);
    // A blob made under one profile does not load under another.
    let c = tpm.create_primary("ecc-p384-sha384-aes256").unwrap();
    assert!(tpm.load(&c, &s2.private, &s2.public).is_err());
    drop(c);
    sw.assert_no_handles("srk profiles");
}

#[test]
fn tcp_endpoint_create_attest_and_run() {
    let Some(tpm) = Swtpm::start_tcp("tcp") else {
        return;
    };
    let dir = TempDir::new("tcp_w");
    let blob = tpm.create(&dir, "tcpk", "hmac_sha512", &[]);
    let o = Command::new(bin())
        .args(["key", "attest", &blob, "--backend"])
        .arg(tpm.uri())
        .output()
        .unwrap();
    assert!(o.status.success(), "{}{}", stdout(&o), stderr(&o));
    let f = flags(&[("tcpk", &tpm.slot_uri(&blob))], None);
    let r = engines(
        &dir,
        "tcp",
        &hmac_program("tcpk", "hmac_sha512"),
        &[ks_arg(), msg_arg(1500)],
        &f,
    );
    assert!(bool_of(&r[2]) && bool_of(&r[4]));
    tpm.assert_no_handles("tcp");
    // attest without --backend on an emulated blob is refused with guidance.
    let o = Command::new(bin())
        .args(["key", "attest", &blob])
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(stderr(&o).contains("--backend"), "{}", stderr(&o));
}

#[test]
fn file_backend_create_and_cli_surface() {
    let dir = TempDir::new("cli_w");
    let key = dir.p("fresh.key");
    let o = Command::new(bin())
        .args([
            "key",
            "create",
            "--slot",
            "f",
            "--alg",
            "hmac_sha384",
            "--backend",
        ])
        .arg(format!("file://{key}"))
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    let text = std::fs::read_to_string(&key).unwrap();
    assert_eq!(text.trim().len(), 96, "48 bytes of hex");
    // It is a 19b file:// slot.
    let mut v = KeyVault::new();
    v.configure_slot("f", &format!("file://{key}")).unwrap();
    v.key_open(1, KEY_ALG_HMAC_SHA384, "f").unwrap();
    v.release_key(1, KEY_ALG_HMAC_SHA384).unwrap();
    // Never overwrites.
    let o = Command::new(bin())
        .args([
            "key",
            "create",
            "--slot",
            "f",
            "--alg",
            "hmac_sha384",
            "--backend",
        ])
        .arg(format!("file://{key}"))
        .output()
        .unwrap();
    assert!(!o.status.success());
    // Help and usage mention the command; bad invocations fail.
    let o = Command::new(bin()).args(["key", "help"]).output().unwrap();
    assert!(o.status.success() && stdout(&o).contains("binaric key create"));
    let o = Command::new(bin()).output().unwrap();
    assert!(stderr(&o).contains("binaric key <create|info|attest|help>"));
    for args in [
        vec!["key", "create", "--slot", "s"],
        vec![
            "key",
            "create",
            "--slot",
            "s",
            "--alg",
            "ed25519",
            "--backend",
            "tpm2:///dev/null",
            "--out",
            "/tmp/x",
        ],
        vec!["key", "create", "--bogus", "1"],
        vec!["key", "info"],
        vec!["key", "frobnicate"],
    ] {
        let o = Command::new(bin()).args(&args).output().unwrap();
        assert!(!o.status.success(), "{args:?} must fail");
    }
}

// ---------------------------------------------------------------------------------------------
// live hardware (ignored by default)
// ---------------------------------------------------------------------------------------------

/// Drives a real TPM. Transient objects only; never extends a PCR, writes NV, evicts or
/// attempts a failing authorization. Run:
/// `BINARIC_TPM2_TEST_DEVICE=/dev/tpmrm0 cargo test --test phase36_v019c_tpm2 live_tpm2 -- --ignored --nocapture`
// ---------------------------------------------------------------------------------------------
// v0.19d: salted parameter-encryption session, response verification, SRK pinning
// ---------------------------------------------------------------------------------------------
use binaric_crypto_rt::tpm2::test_hooks;

const CC_UNSEAL: u32 = 0x15E;
const CC_START_AUTH_SESSION: u32 = 0x176;

/// Whether `secret`, its hex, or any 16-byte window of either appears in any recorded frame.
fn frames_leak(frames: &[test_hooks::Frame], secret: &[u8]) -> bool {
    let h = hex(secret);
    let mut needles: Vec<Vec<u8>> = vec![secret.to_vec(), h.as_bytes().to_vec()];
    needles.extend(secret.windows(16).map(<[u8]>::to_vec));
    needles.extend(h.as_bytes().windows(32).map(<[u8]>::to_vec));
    frames.iter().any(|f| {
        [&f.cmd, &f.resp].iter().any(|b| {
            needles
                .iter()
                .any(|n| b.windows(n.len()).any(|w| w == &n[..]))
        })
    })
}

/// Offset of the first nonceTPM byte of the last session entry of a response frame.
fn last_session_nonce_offset(resp: &[u8]) -> usize {
    let psize = u32::from_be_bytes([resp[10], resp[11], resp[12], resp[13]]) as usize;
    let mut i = 14 + psize;
    let mut last = i + 2;
    while i < resp.len() {
        last = i + 2;
        let n = usize::from(u16::from_be_bytes([resp[i], resp[i + 1]]));
        i += 2 + n + 1;
        let h = usize::from(u16::from_be_bytes([resp[i], resp[i + 1]]));
        i += 2 + h;
    }
    last
}

fn known_secret(seed: u8, n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u8).wrapping_mul(37).wrapping_add(seed) | 0x80)
        .collect()
}

/// Imports `secret` for `alg` through the in-process admin path, then opens it through the
/// provider; returns `(frames during create, frames during open, open result)`.
fn tapped_import_cycle(
    sw: &Swtpm,
    dir: &TempDir,
    slot: &str,
    alg: &str,
    code: u16,
    secret: &[u8],
    pcrs: Vec<u8>,
) -> (
    Vec<test_hooks::Frame>,
    Vec<test_hooks::Frame>,
    Result<usize, i64>,
) {
    let imp = dir.file(&format!("{slot}.seed"), hex(secret).as_bytes());
    test_hooks::start_tap();
    let blob = tpm2::create_blob(&CreateRequest {
        slot,
        alg,
        backend: &sw.uri(),
        pcrs,
        import: Some(&format!("file://{imp}")),
        auth: None,
    })
    .expect("create with import");
    let created = test_hooks::take_tap();
    assert_eq!(blob.schema_version, 3);
    assert_eq!(blob.tier, "hw-sealed", "an imported key is always sealed");
    let path = dir.p(&format!("{slot}.btpm"));
    tpm2::write_blob(&path, &blob).unwrap();
    let mut v = KeyVault::new();
    v.configure_slot(slot, &sw.slot_uri(&path)).unwrap();
    test_hooks::start_tap();
    let opened = v.key_open(1, code, slot).map(|pk| pk.len());
    let open_frames = test_hooks::take_tap();
    if opened.is_ok() {
        v.release_key(1, code).unwrap();
    }
    (created, open_frames, opened)
}

#[test]
fn wire_tap_secrets_never_cross_the_interface_with_the_session_and_do_without_it() {
    let Some(sw) = Swtpm::start("tap") else {
        return;
    };
    let dir = TempDir::new("tap_w");
    let cases = [
        (
            "tap_dsa",
            "ml_dsa_87",
            KEY_ALG_ML_DSA_87,
            known_secret(1, 32),
            vec![],
        ),
        (
            "tap_hmac",
            "hmac_sha256",
            KEY_ALG_HMAC_SHA256,
            known_secret(2, 32),
            vec![],
        ),
        (
            "tap_kem",
            "ml_kem_1024",
            KEY_ALG_ML_KEM_1024,
            known_secret(3, 64),
            vec![7],
        ),
    ];
    for (slot, alg, code, secret, pcrs) in cases {
        // Detector self-test on synthetic frames.
        let fake = test_hooks::Frame {
            cmd: vec![0; 4],
            resp: [&[1, 2][..], &secret].concat(),
        };
        assert!(
            frames_leak(&[fake], &secret),
            "the detector must see a clear secret"
        );

        // Session on: create and open leak nothing, and a session really was used.
        let (cf, of, r) = tapped_import_cycle(&sw, &dir, slot, alg, code, &secret, pcrs.clone());
        r.unwrap_or_else(|e| panic!("{alg}: open failed with {e}"));
        assert!(
            !frames_leak(&cf, &secret),
            "{alg}: secret on the wire during create"
        );
        assert!(
            !frames_leak(&of, &secret),
            "{alg}: secret on the wire during open"
        );
        for frames in [&cf, &of] {
            assert!(
                frames
                    .iter()
                    .any(|f| f.cmd.len() > 9 && f.cmd[6..10] == CC_START_AUTH_SESSION.to_be_bytes()),
                "{alg}: no salted session was started"
            );
        }
        assert!(
            of.iter().any(|f| f.cmd[6..10] == CC_UNSEAL.to_be_bytes()),
            "{alg}: open never unsealed"
        );

        // Session off (test-only switch): the same operations expose the secret.
        test_hooks::set_encryption_disabled(true);
        let slot2 = format!("{slot}_clr");
        let (cf, of, r) = tapped_import_cycle(&sw, &dir, &slot2, alg, code, &secret, pcrs);
        test_hooks::set_encryption_disabled(false);
        r.unwrap_or_else(|e| panic!("{alg} (clear): open failed with {e}"));
        assert!(
            frames_leak(&cf, &secret),
            "{alg}: detector missed the clear create"
        );
        assert!(
            frames_leak(&of, &secret),
            "{alg}: detector missed the clear unseal"
        );
    }
    sw.assert_no_handles("wire tap");
}

#[test]
fn tampered_encrypted_responses_are_eio_and_leave_nothing_behind() {
    let Some(sw) = Swtpm::start("tamper") else {
        return;
    };
    let dir = TempDir::new("tamper_w");
    for (slot, pcrs) in [("tm_plain", vec![]), ("tm_pcr", vec![7u8])] {
        let secret = known_secret(9, 32);
        let imp = dir.file(&format!("{slot}.seed"), hex(&secret).as_bytes());
        let blob = tpm2::create_blob(&CreateRequest {
            slot,
            alg: "ml_dsa_87",
            backend: &sw.uri(),
            pcrs,
            import: Some(&format!("file://{imp}")),
            auth: None,
        })
        .unwrap();
        let path = dir.p(&format!("{slot}.btpm"));
        tpm2::write_blob(&path, &blob).unwrap();
        let mut v = KeyVault::new();
        v.configure_slot(slot, &sw.slot_uri(&path)).unwrap();
        v.key_open(1, KEY_ALG_ML_DSA_87, slot).unwrap(); // untampered baseline
        v.release_key(1, KEY_ALG_ML_DSA_87).unwrap();

        // The first encrypted byte of outData, the last byte of the response HMAC, and the
        // first byte of the encryption session's own nonceTPM (the last session entry).
        for (what, at) in [
            ("ciphertext", Some(16usize)),
            ("hmac", None),
            ("nonce", Some(0)),
        ] {
            test_hooks::set_response_tamper(Some(Box::new(move |cc, resp| {
                if cc == CC_UNSEAL {
                    let i = match at {
                        Some(0) => last_session_nonce_offset(resp),
                        Some(i) => i,
                        None => resp.len() - 1,
                    };
                    if i < resp.len() {
                        resp[i] ^= 0x01;
                    }
                }
            })));
            test_hooks::start_tap();
            let r = v.key_open(2, KEY_ALG_ML_DSA_87, slot);
            let frames = test_hooks::take_tap();
            test_hooks::set_response_tamper(None);
            assert_eq!(
                r.map(|p| p.len()),
                Err(5),
                "{slot}/{what}: tampered Unseal must be EIO"
            );
            assert!(!frames_leak(&frames, &secret), "{slot}/{what}: leaked");
            assert_eq!(v.key_count(), 0, "{slot}/{what}: key left open");
            sw.assert_no_handles(&format!("{slot}/{what}"));
        }
        // And the slot still opens afterwards (the failure did not poison anything).
        v.key_open(3, KEY_ALG_ML_DSA_87, slot).unwrap();
        v.release_key(3, KEY_ALG_ML_DSA_87).unwrap();
    }
    sw.assert_no_handles("tamper");
}

#[test]
fn srk_pin_mismatch_is_eacces_and_v1_blobs_open_unpinned() {
    let Some(sw) = Swtpm::start("pin") else {
        return;
    };
    let dir = TempDir::new("pin_w");
    let good = sw.create(&dir, "pinned", "ml_kem_1024", &[]);
    let text = std::fs::read_to_string(&good).unwrap();
    let j: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(j["schema_version"], 3);
    let pin = j["srk_name_hex"].as_str().unwrap().to_string();
    assert_eq!(pin.len(), 2 * (2 + 48), "SHA-384 SRK Name");
    assert!(pin.starts_with("000c"));

    let info = |path: &str| -> serde_json::Value {
        let o = Command::new(bin())
            .args(["key", "info", path])
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", stderr(&o));
        serde_json::from_slice(&o.stdout).unwrap()
    };
    assert_eq!(info(&good)["srk_pinned"], true);
    assert_eq!(info(&good)["srk_name_hex"], pin);

    let mut v = KeyVault::new();
    let put = |v: &mut KeyVault, slot: &str, j: &serde_json::Value| -> String {
        let mut j = j.clone();
        j["slot"] = slot.into();
        let p = dir.file(&format!("{slot}.btpm"), j.to_string().as_bytes());
        v.configure_slot(slot, &sw.slot_uri(&p)).unwrap();
        p
    };

    // A same-shaped but different Name: refused with EACCES before any session is started.
    let mut forged = j.clone();
    let mut bytes = unhex(&pin);
    bytes[10] ^= 0x01;
    forged["srk_name_hex"] = hex(&bytes).into();
    let forged_path = put(&mut v, "forged", &forged);
    test_hooks::start_tap();
    let r = v.key_open(1, KEY_ALG_ML_KEM_1024, "forged");
    let frames = test_hooks::take_tap();
    assert_eq!(r.map(|p| p.len()), Err(13), "pin mismatch must be EACCES");
    assert!(
        !frames
            .iter()
            .any(|f| f.cmd[6..10] == CC_START_AUTH_SESSION.to_be_bytes()),
        "no salt may be sent to an unpinned SRK"
    );
    sw.assert_no_handles("forged pin");

    // attest reports it too (and the CLI exits non-zero).
    let o = Command::new(bin())
        .args(["key", "attest", &forged_path, "--backend", &sw.uri()])
        .output()
        .unwrap();
    assert!(!o.status.success());
    let rep: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(rep["status"], "srk-mismatch", "{rep}");
    assert_eq!(rep["srk_pinned"], true);

    // The genuine blob attests with the session cipher reported.
    let o = Command::new(bin())
        .args(["key", "attest", &good, "--backend", &sw.uri()])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    let rep: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(rep["status"], "ok");
    assert_eq!(rep["srk_pinned"], true);
    assert_eq!(rep["srk_name_matches"], true);
    assert_eq!(rep["param_encryption"]["cipher"], "aes-256-cfb");
    assert_eq!(rep["param_encryption"]["salt"], "ecdh-p384+kdfe");

    // A schema 1 blob (no pin) still opens, and says it is unpinned.
    let mut v1 = j.clone();
    v1["schema_version"] = 1.into();
    v1.as_object_mut().unwrap().remove("srk_name_hex");
    v1.as_object_mut().unwrap().remove("auth_required");
    let v1_path = put(&mut v, "legacy", &v1);
    assert_eq!(info(&v1_path)["srk_pinned"], false);
    assert_eq!(
        v.key_open(2, KEY_ALG_ML_KEM_1024, "legacy")
            .map(|p| p.len()),
        Ok(1568)
    );
    v.release_key(2, KEY_ALG_ML_KEM_1024).unwrap();
    let o = Command::new(bin())
        .args(["key", "attest", &v1_path, "--backend", &sw.uri()])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    let rep: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(rep["srk_pinned"], false);
    assert_eq!(rep["status"], "ok");
    sw.assert_no_handles("pin");
}

#[test]
#[ignore = "needs BINARIC_TPM2_TEST_DEVICE (a real TPM resource manager)"]
fn live_tpm2() {
    let Ok(device) = std::env::var("BINARIC_TPM2_TEST_DEVICE") else {
        eprintln!("SKIP live_tpm2: BINARIC_TPM2_TEST_DEVICE is not set");
        return;
    };
    let dir = TempDir::new("live");
    let backend = format!("tpm2://{device}");
    let tpm = Tpm::connect(Endpoint::Device(device.clone()), false).expect("open the TPM device");
    let caps = tpm.caps().expect("GetCapability").clone();
    eprintln!(
        "live: family 0x{:08x}, sha256 {}, sha384 {}, sha512 {}, ecc P-384 {}, input_buffer {}, max_digest {}, pcr banks {:?}",
        caps.family,
        caps.has_alg(ALG_SHA256),
        caps.has_alg(ALG_SHA384),
        caps.has_alg(ALG_SHA512),
        caps.curves.contains(&4),
        caps.input_buffer,
        caps.max_digest,
        caps.pcr_banks.keys().collect::<Vec<_>>(),
    );
    assert_eq!(caps.family, 0x322E_3000, "TPM 2.0 family");
    // Hard safety rule of this test: no wrong or missing authorization ever reaches this TPM.
    // The dictionary-attack failed-tries counter must be identical at the end.
    let da_before = tpm.lockout_counter().expect("TPM_PT_LOCKOUT_COUNTER");
    eprintln!("live: TPM_PT_LOCKOUT_COUNTER before = {da_before}");
    let before = (
        tpm.list_handles(HR_TRANSIENT).unwrap(),
        tpm.list_handles(HR_LOADED_SESSION).unwrap(),
        tpm.list_handles(HR_SAVED_SESSION).unwrap(),
    );

    let mk = |slot: &str, alg: &str, pcrs: Vec<u8>| {
        let blob = tpm2::create_blob(&CreateRequest {
            slot,
            alg,
            backend: &backend,
            pcrs,
            import: None,
            auth: None,
        })
        .unwrap_or_else(|e| panic!("create {alg}: {e}"));
        let path = dir.p(&format!("{slot}.btpm"));
        tpm2::write_blob(&path, &blob).unwrap();
        eprintln!(
            "live: created {alg}: tier {}, srk {}, bank {:?}",
            blob.tier, blob.srk_profile, blob.pcr_bank
        );
        (blob, path)
    };
    let (h384, h384_path) = mk("live-h384", "hmac_sha384", vec![]);
    let (h256, h256_path) = mk("live-h256", "hmac_sha256", vec![]);
    let (kem, kem_path) = mk("live-kem", "ml_kem_1024", vec![7]);
    let (dsa, dsa_path) = mk("live-dsa", "ml_dsa_87", vec![]);

    // The tier follows exactly what GetCapability says.
    let want384 = if caps.hmac_native(ALG_SHA384) {
        "hw-native"
    } else {
        "hw-sealed"
    };
    assert_eq!(h384.tier, want384, "hmac_sha384 tier vs capability");
    let want256 = if caps.hmac_native(ALG_SHA256) {
        "hw-native"
    } else {
        "hw-sealed"
    };
    assert_eq!(h256.tier, want256);
    assert_eq!(kem.tier, "hw-sealed");
    assert_eq!(dsa.tier, "hw-sealed");
    assert_eq!(kem.pcr_selection, vec![7]);
    assert!(tpm2::SRK_PROFILES.contains(&kem.srk_profile.as_str()));

    // Slots are bound under the names the blobs carry.
    let bind = || {
        let mut nv = KeyVault::new();
        for (blob, path) in [
            (&h384, &h384_path),
            (&h256, &h256_path),
            (&kem, &kem_path),
            (&dsa, &dsa_path),
        ] {
            nv.configure_slot(&blob.slot, &format!("{backend}?blob={path}"))
                .unwrap();
        }
        nv
    };
    let mut v = bind();
    let base_live = tpm2::live_handle_count();

    // attest on every blob.
    for blob in [&h384, &h256, &kem, &dsa] {
        let rep = tpm2::attest(blob, Some(&backend), None).expect("attest");
        eprintln!(
            "live: attest {} -> {} (srk_pinned {}, param_encryption {})",
            blob.slot, rep["status"], rep["srk_pinned"], rep["param_encryption"]
        );
        assert_eq!(rep["status"], "ok", "{rep}");
        assert_eq!(rep["srk_pinned"], true, "{rep}");
        assert_eq!(rep["srk_name_matches"], true, "{rep}");
        assert!(
            ["aes-256-cfb", "aes-128-cfb"]
                .contains(&rep["param_encryption"]["cipher"].as_str().unwrap_or("")),
            "no salted encryption session: {rep}"
        );
    }

    // HMAC: sign + verify, multi-chunk (3000 B), forged tag rejected.
    for (slot, code, tier) in [
        ("live-h384", KEY_ALG_HMAC_SHA384, &h384.tier),
        ("live-h256", KEY_ALG_HMAC_SHA256, &h256.tier),
    ] {
        v.key_open(1, code, slot).unwrap();
        let big: Vec<u8> = (0..3000).map(|i| (i % 253) as u8).collect();
        let (tag, ok) = if code == KEY_ALG_HMAC_SHA384 {
            let t = v.hmac_sha384_sign(1, &big).unwrap();
            let ok = v.hmac_sha384_verify(1, &big, &t) && !v.hmac_sha384_verify(1, b"x", &t);
            (t, ok)
        } else {
            let t = v.hmac_sha256_sign(1, &big).unwrap();
            let ok = v.hmac_sha256_verify(1, &big, &t) && !v.hmac_sha256_verify(1, b"x", &t);
            (t, ok)
        };
        assert!(ok, "{slot}: sign/verify");
        eprintln!("live: {slot} ({tier}) tag {} bytes", tag.len());
        // A native key keeps exactly its own object loaded; a sealed one holds nothing. (The
        // kernel resource manager context-saves objects, so count client-side: GetCapability
        // does not list them.)
        let held = if tier == "hw-native" { 1 } else { 0 };
        assert_eq!(tpm2::live_handle_count(), base_live + held, "{slot}");
        v.release_key(1, code).unwrap();
    }

    // --min-key-tier hw-native: native opens, a sealed fallback is refused (13).
    v.set_min_tier(KeyAssuranceTier::HardwareNative);
    let r384 = v.key_open(2, KEY_ALG_HMAC_SHA384, "live-h384");
    if h384.tier == "hw-native" {
        assert!(r384.is_ok());
        v.release_key(2, KEY_ALG_HMAC_SHA384).unwrap();
    } else {
        assert_eq!(
            r384,
            Err(13),
            "sealed hmac_sha384 fallback under hw-native floor"
        );
        eprintln!(
            "live: hmac_sha384 is sealed on this chip and the hw-native floor refused it (13)"
        );
    }
    assert_eq!(v.key_open(3, KEY_ALG_ML_KEM_1024, "live-kem"), Err(13));
    let mut v = bind(); // fresh vault without the floor

    // ML-DSA-87 sign + verify against the opened public key.
    let pk = v.key_open(4, KEY_ALG_ML_DSA_87, "live-dsa").unwrap();
    assert_eq!(hex(&pk), dsa.pubkey_hex.clone().unwrap());
    let sig = v.sign_mldsa87(4, b"live message").unwrap();
    assert!(v.verify_mldsa87(&pk, b"live message", &sig));
    v.release_key(4, KEY_ALG_ML_DSA_87).unwrap();

    // v0.20a ECDSA P-384: hw-native only if the chip has P-384 + ECDSA + SHA-384, else sealed.
    {
        let (ec, ec_path) = mk("live-ec", "ecdsa_p384", vec![]);
        let want = if caps.ecdsa_p384_native() {
            "hw-native"
        } else {
            "hw-sealed"
        };
        assert_eq!(ec.tier, want, "ecdsa_p384 tier vs capability");
        eprintln!("live: ecdsa_p384 tier {} (capability says {want})", ec.tier);
        v.configure_slot("live-ec", &format!("{backend}?blob={ec_path}"))
            .unwrap();
        let pk = v.key_open(9, 8, "live-ec").unwrap();
        assert_eq!(pk.len(), 97);
        assert_eq!(hex(&pk), ec.pubkey_hex.clone().unwrap());
        let sig = v.sign_ecdsa_p384(9, b"live ecdsa").unwrap();
        assert_eq!(sig.len(), 96);
        assert!(v.verify_ecdsa_p384(&pk, b"live ecdsa", &sig));
        assert!(!v.verify_ecdsa_p384(&pk, b"live ecdsb", &sig));
        v.release_key(9, 8).unwrap();
    }

    // ML-KEM-1024 (PCR 7 policy): encap, decap, HKDF, AEAD round trip.
    let ek = v.key_open(5, KEY_ALG_ML_KEM_1024, "live-kem").unwrap();
    let ct = v.mlkem1024_encap(6, &ek).unwrap();
    v.mlkem1024_decap(5, 7, &ct).unwrap();
    v.hkdf_sha384_derive_aes256gcm(6, 8, b"salt", b"info")
        .unwrap();
    v.hkdf_sha384_derive_aes256gcm(7, 9, b"salt", b"info")
        .unwrap();
    let sealed = v.aead_seal(8, 100, b"aad", b"live payload").unwrap();
    assert_eq!(v.aead_open(9, b"aad", &sealed).unwrap(), b"live payload");
    for t in [8u64, 9] {
        v.destroy_key_total(t, KEY_ALG_AES_256_GCM).unwrap();
    }
    for t in [6u64, 7] {
        v.destroy_key_total(t, KEY_ALG_KDF_SECRET).unwrap();
    }
    v.release_key(5, KEY_ALG_ML_KEM_1024).unwrap();

    // 10x open/release, native and sealed.
    for i in 0..10u64 {
        v.key_open(200 + i, KEY_ALG_ML_KEM_1024, "live-kem")
            .unwrap();
        v.release_key(200 + i, KEY_ALG_ML_KEM_1024).unwrap();
        v.key_open(300 + i, KEY_ALG_HMAC_SHA384, "live-h384")
            .unwrap();
        v.hmac_sha384_sign(300 + i, b"loop").unwrap();
        v.release_key(300 + i, KEY_ALG_HMAC_SHA384).unwrap();
    }
    assert_eq!(v.key_count(), 0);
    drop(v);

    // v0.19e: one sealed key WITH an authValue and one without, opened with the CORRECT
    // passphrase only (a wrong or missing one would be a counted try on this machine's TPM).
    {
        let pass_file = dir.file("live.pass", b"live passphrase for the authValue test\n");
        let src = tpm2::AuthSource::File(pass_file.clone());
        let mk_auth = |slot: &str, alg: &str, auth: Option<tpm2::AuthSource>| {
            let blob = tpm2::create_blob(&CreateRequest {
                slot,
                alg,
                backend: &backend,
                pcrs: vec![],
                import: None,
                auth,
            })
            .unwrap_or_else(|e| panic!("create {alg}: {e}"));
            let path = dir.p(&format!("{slot}.btpm"));
            tpm2::write_blob(&path, &blob).unwrap();
            eprintln!(
                "live: created {alg} slot {slot}: schema {}, auth_required {:?}, tier {}",
                blob.schema_version, blob.auth_required, blob.tier
            );
            (blob, path)
        };
        let (with_auth, with_path) = mk_auth("live-auth", "ml_dsa_87", Some(src.clone()));
        let (no_auth, no_path) = mk_auth("live-plain", "aes_256_gcm", None);
        assert_eq!(with_auth.auth_required, Some(true));
        assert_eq!(no_auth.auth_required, Some(false));
        let mut va = KeyVault::new();
        va.configure_slot(
            "live-auth",
            &format!("{backend}?blob={with_path}&auth=file:{pass_file}"),
        )
        .unwrap();
        va.configure_slot("live-plain", &format!("{backend}?blob={no_path}"))
            .unwrap();
        for blob in [&with_auth, &no_auth] {
            let rep = tpm2::attest(
                blob,
                Some(&backend),
                if blob.auth_needed() { Some(&src) } else { None },
            )
            .expect("attest");
            eprintln!(
                "live: attest {} -> {} (auth_required {}, param_encryption {})",
                blob.slot, rep["status"], rep["auth_required"], rep["param_encryption"]
            );
            assert_eq!(rep["status"], "ok", "{rep}");
        }
        let pk = va.key_open(400, KEY_ALG_ML_DSA_87, "live-auth").unwrap();
        assert_eq!(hex(&pk), with_auth.pubkey_hex.clone().unwrap());
        let sig = va.sign_mldsa87(400, b"authenticated live message").unwrap();
        assert!(va.verify_mldsa87(&pk, b"authenticated live message", &sig));
        va.release_key(400, KEY_ALG_ML_DSA_87).unwrap();
        va.key_open(401, KEY_ALG_AES_256_GCM, "live-plain").unwrap();
        va.release_key(401, KEY_ALG_AES_256_GCM).unwrap();
        for i in 0..3u64 {
            va.key_open(410 + i, KEY_ALG_ML_DSA_87, "live-auth")
                .unwrap();
            va.release_key(410 + i, KEY_ALG_ML_DSA_87).unwrap();
        }
        assert_eq!(va.key_count(), 0);
        eprintln!("live: authValue key opened, signed, released with the correct passphrase");
    }
    let da_after = tpm.lockout_counter().expect("TPM_PT_LOCKOUT_COUNTER");
    eprintln!("live: TPM_PT_LOCKOUT_COUNTER after = {da_after}");
    assert_eq!(
        da_after, da_before,
        "the live run must not touch the DA counter"
    );

    // Nothing may be left behind.
    let after = (
        tpm.list_handles(HR_TRANSIENT).unwrap(),
        tpm.list_handles(HR_LOADED_SESSION).unwrap(),
        tpm.list_handles(HR_SAVED_SESSION).unwrap(),
    );
    eprintln!("live: handles before {before:?} after {after:?}");
    assert_eq!(
        after, before,
        "transient objects / sessions leaked on the real TPM"
    );
    assert!(after.0.is_empty() && after.1.is_empty() && after.2.is_empty());
    assert_eq!(
        tpm2::live_handle_count(),
        base_live,
        "client-side handle count"
    );
    eprintln!(
        "live: client live_handle_count {} (baseline {base_live}), flush_failure_count {}",
        tpm2::live_handle_count(),
        tpm2::flush_failure_count()
    );
    assert_eq!(
        tpm2::flush_failure_count(),
        0,
        "every FlushContext found its handle"
    );
}

// ---------------------------------------------------------------------------------------------
// v0.19e: authValue-protected objects (key create --auth, &auth= slots, require_auth)
// ---------------------------------------------------------------------------------------------

const PASS: &[u8] = b"correct horse battery staple";
const WRONG: &[u8] = b"incorrect horse battery staple";
const CC_HMAC_START: u32 = 0x15B;
const CC_CREATE: u32 = 0x153;
const RS_PW: u32 = 0x4000_0009;

struct Pass {
    right: String,
    wrong: String,
}

fn pass_files(dir: &TempDir) -> Pass {
    Pass {
        right: dir.file("pw.right", &[PASS, b"\n"].concat()),
        wrong: dir.file("pw.wrong", WRONG),
    }
}

fn auth_uri(sw: &Swtpm, blob: &str, passfile: &str) -> String {
    format!("{}?blob={blob}&auth=file:{passfile}", sw.uri())
}

fn da_counter(sw: &Swtpm) -> u32 {
    sw.tpm.lockout_counter().expect("TPM_PT_LOCKOUT_COUNTER")
}

/// The authValue of `PASS` (what the blob's object carries inside the TPM).
fn pass_auth_value() -> Vec<u8> {
    tpm2::derive_auth_value(ALG_SHA256, PASS).to_vec()
}

fn auth_vault(slot: &str, uri: &str) -> KeyVault {
    let mut v = KeyVault::new();
    v.configure_slot(slot, uri).unwrap();
    v
}

/// One use of a freshly opened key (a tag for HMAC keys), then release.
fn use_and_release(v: &mut KeyVault, id: u64, code: u16, slot: &str) -> Result<(), i64> {
    v.key_open(id, code, slot)?;
    if code == KEY_ALG_HMAC_SHA256 {
        let t = v.hmac_sha256_sign(id, b"authenticated message").unwrap();
        assert_eq!(t.len(), 32);
    }
    v.release_key(id, code).unwrap();
    Ok(())
}

/// The shared matrix: create with `--auth`, open with the right passphrase on every engine,
/// refuse without one (no TPM contact) and with a wrong one (counted by the TPM, nothing
/// leaked), 20 open/release cycles, and, for PCR-bound blobs, refusal after a PCR change
/// without any authorization attempt.
fn auth_matrix(label: &str, alg: &str, code: u16, pcrs: &[&str]) {
    let Some(sw) = Swtpm::start(label) else {
        return;
    };
    let dir = TempDir::new(label);
    let pw = pass_files(&dir);
    let slot = label;
    let mut extra: Vec<String> = vec!["--auth".into(), format!("file:{}", pw.right)];
    extra.extend(pcrs.iter().map(|s| s.to_string()));
    let extra_ref: Vec<&str> = extra.iter().map(String::as_str).collect();
    let blob = sw.create(&dir, slot, alg, &extra_ref);

    // The blob: schema 3, auth_required, lockout-protected, no trace of the secret.
    let b = Btpm::read(&blob).unwrap();
    assert_eq!(b.schema_version, 3);
    assert_eq!(b.auth_required, Some(true));
    assert!(b.auth_needed());
    let raw = std::fs::read(&blob).unwrap();
    assert_no_secret(&raw, PASS);
    assert_no_secret(&raw, &pass_auth_value());
    let info = Command::new(bin())
        .args(["key", "info", &blob])
        .output()
        .unwrap();
    let info: serde_json::Value = serde_json::from_slice(&info.stdout).unwrap();
    assert_eq!(info["auth_required"], true);
    sw.assert_no_handles("after create");
    let c0 = da_counter(&sw);

    // Right passphrase: every engine (interpreter, OsHost, BIRC VM, native ELF) agrees.
    let uri_ok = auth_uri(&sw, &blob, &pw.right);
    let f = flags(&[(slot, &uri_ok)], None);
    match alg {
        "ml_dsa_87" => {
            let r = engines(
                &dir,
                "dsa",
                &sign_verify_program(slot),
                &[ks_arg(), HostArg::Bytes(b"abc".to_vec())],
                &f,
            );
            assert_eq!(i64_of(&r[1]), 0);
            assert_eq!(bytes_of(&r[2]), unhex(b.pubkey_hex.as_deref().unwrap()));
            assert!(bool_of(&r[3]) && bool_of(&r[4]) && bool_of(&r[5]));
        }
        "aes_256_gcm" => {
            let r = engines(
                &dir,
                "aes",
                &aes_program(slot),
                &[ks_arg(), HostArg::Cap(ResourceId::NonceCounter)],
                &f,
            );
            let tail: Vec<&HostResult> = r.iter().rev().take(3).collect();
            assert_eq!(i64_of(tail[2]), 0);
            assert!(bool_of(tail[1]) && bool_of(tail[0]));
        }
        "hmac_sha256" => {
            let r = engines(
                &dir,
                "hmac",
                &hmac_program(slot, alg),
                &[ks_arg(), msg_arg(100)],
                &f,
            );
            assert_eq!(i64_of(&r[1]), 0);
            assert!(
                bool_of(&r[2]) && bool_of(&r[4]) && !bool_of(&r[5]) && bool_of(&r[6]),
                "{r:?}"
            );
        }
        "ml_kem_1024" => {
            let kem_args = [
                ks_arg(),
                HostArg::Cap(ResourceId::KeyRng),
                HostArg::Cap(ResourceId::NonceCounter),
            ];
            let r = interp_only("kem", &kem_program(slot), &kem_args, &f);
            let tail: Vec<&HostResult> = r.iter().rev().take(4).collect();
            assert_eq!(i64_of(tail[3]), 0);
            assert!(bool_of(tail[1]) && bool_of(tail[0]));
            let elf = dir.path.join("kem_elf");
            compile_to_native(&commit(&kem_program(slot)), &EmptyResolver, &elf).unwrap();
            let out = run_elf(&elf, &kem_args, &f);
            assert!(out.status.success(), "{}", stderr(&out));
            assert_eq!(
                stdout(&out).lines().collect::<Vec<_>>(),
                ["0", "1568", "true", "true"]
            );
        }
        _ => unreachable!(),
    }
    sw.assert_no_handles("right auth, every engine");
    assert_eq!(da_counter(&sw), c0, "a correct passphrase never counts");

    // No auth source configured: EACCES, and the TPM is never contacted (no frame at all).
    let mut v = auth_vault(slot, &sw.slot_uri(&blob));
    test_hooks::start_tap();
    assert_eq!(v.key_open(1, code, slot).map(|p| p.len()), Err(13));
    let frames = test_hooks::take_tap();
    assert!(frames.is_empty(), "no TPM traffic without a passphrase");
    assert_eq!(da_counter(&sw), c0, "missing auth must not count");
    // An auth source that cannot be read is refused the same way (env var not set).
    let mut v2 = auth_vault(
        slot,
        &format!(
            "{}?blob={blob}&auth=env:BINARIC_TEST_PW_NOT_SET_XYZ",
            sw.uri()
        ),
    );
    assert_eq!(v2.key_open(1, code, slot).map(|p| p.len()), Err(13));
    assert_eq!(da_counter(&sw), c0);
    sw.assert_no_handles("missing auth");

    // Wrong passphrase: EACCES, the TPM counts exactly one failed try, nothing leaks.
    let mut vw = auth_vault(slot, &auth_uri(&sw, &blob, &pw.wrong));
    assert_eq!(vw.key_open(1, code, slot).map(|p| p.len()), Err(13));
    assert_eq!(da_counter(&sw), c0 + 1, "one wrong try, one count");
    assert_eq!(vw.key_count(), 0);
    sw.assert_no_handles("wrong auth");

    // The right one still works afterwards; 20 open/release cycles leak nothing.
    let mut vr = auth_vault(slot, &uri_ok);
    for i in 0..20u64 {
        use_and_release(&mut vr, 100 + i, code, slot).unwrap();
    }
    assert_eq!(vr.key_count(), 0);
    sw.assert_no_handles("20 cycles");
    assert_eq!(da_counter(&sw), c0 + 1);

    if !pcrs.is_empty() {
        // Native keys keep a salted policy session open: it must refuse after a PCR change too.
        let mut held = auth_vault(slot, &uri_ok);
        let held_open = code == KEY_ALG_HMAC_SHA256;
        if held_open {
            held.key_open(7, code, slot).unwrap();
            assert!(held.hmac_sha256_sign(7, b"before").is_ok());
        }
        sw.pcr_extend(7);
        let before = da_counter(&sw);
        assert_eq!(
            vr.key_open(8, code, slot).map(|p| p.len()),
            Err(13),
            "PCR moved"
        );
        assert_eq!(
            da_counter(&sw),
            before,
            "a PCR mismatch is caught before any authorization"
        );
        if held_open {
            assert!(
                held.hmac_sha256_sign(7, b"after").is_err(),
                "the open key's policy session must stop working after the PCR change"
            );
            held.release_key(7, code).unwrap();
        }
        let o = Command::new(bin())
            .args(["key", "attest", &blob, "--backend"])
            .arg(sw.uri())
            .args(["--auth", &format!("file:{}", pw.right)])
            .output()
            .unwrap();
        let rep: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(rep["status"], "pcr-mismatch", "{rep}");
        assert_eq!(da_counter(&sw), before);
        sw.assert_no_handles("PCR change");
    }
}

#[test]
fn auth_sealed_ml_dsa_87_open_refuse_and_count() {
    auth_matrix("a_dsa", "ml_dsa_87", KEY_ALG_ML_DSA_87, &[]);
}

#[test]
fn auth_sealed_aes_256_gcm_open_refuse_and_count() {
    auth_matrix("a_aes", "aes_256_gcm", KEY_ALG_AES_256_GCM, &[]);
}

#[test]
fn auth_native_hmac_sha256_open_refuse_and_count() {
    auth_matrix("a_hmac", "hmac_sha256", KEY_ALG_HMAC_SHA256, &[]);
}

#[test]
fn auth_pcr_bound_ml_kem_1024_open_refuse_and_count() {
    auth_matrix("a_kem", "ml_kem_1024", KEY_ALG_ML_KEM_1024, &["--pcr", "7"]);
}

#[test]
fn auth_pcr_bound_native_hmac_policy_session_open_refuse_and_count() {
    auth_matrix(
        "a_phmac",
        "hmac_sha256",
        KEY_ALG_HMAC_SHA256,
        &["--pcr", "7"],
    );
}

#[test]
fn wire_tap_passphrase_and_auth_value_never_cross_the_interface() {
    let Some(sw) = Swtpm::start("atap") else {
        return;
    };
    let dir = TempDir::new("atap_w");
    let pw = pass_files(&dir);
    let secrets: Vec<Vec<u8>> = vec![PASS.to_vec(), pass_auth_value()];
    let cases = [
        ("t_dsa", "ml_dsa_87", KEY_ALG_ML_DSA_87, vec![]),
        ("t_hmac", "hmac_sha256", KEY_ALG_HMAC_SHA256, vec![]),
        ("t_kem", "ml_kem_1024", KEY_ALG_ML_KEM_1024, vec![7u8]),
        ("t_phmac", "hmac_sha256", KEY_ALG_HMAC_SHA256, vec![7u8]),
    ];
    for (slot, alg, code, pcrs) in cases {
        // Create (in-process, tapped).
        test_hooks::start_tap();
        let blob = tpm2::create_blob(&CreateRequest {
            slot,
            alg,
            backend: &sw.uri(),
            pcrs,
            import: None,
            auth: Some(tpm2::AuthSource::File(pw.right.clone())),
        })
        .expect("create with auth");
        let created = test_hooks::take_tap();
        assert_eq!(blob.auth_required, Some(true));
        // The authValue travels inside the decrypt session: one Create, with a session that
        // is not the password session for the object, and no secret anywhere.
        assert!(created
            .iter()
            .any(|f| f.cmd[6..10] == CC_CREATE.to_be_bytes()));
        for s in &secrets {
            assert!(
                !frames_leak(&created, s),
                "{slot}: secret on the wire at create"
            );
        }
        // The same frames DO leak when the cipher is off: the detector works.
        test_hooks::set_encryption_disabled(true);
        let r = tpm2::create_blob(&CreateRequest {
            slot: "t_off",
            alg,
            backend: &sw.uri(),
            pcrs: vec![],
            import: None,
            auth: Some(tpm2::AuthSource::File(pw.right.clone())),
        });
        test_hooks::set_encryption_disabled(false);
        assert!(
            r.is_err(),
            "with parameter encryption off an authValue is refused, never sent in clear"
        );

        // Open (tapped): sealed seeds and authValue both stay off the wire, and the object is
        // never authorized by the password session.
        let path = dir.p(&format!("{slot}.btpm"));
        tpm2::write_blob(&path, &blob).unwrap();
        let mut v = auth_vault(slot, &auth_uri(&sw, &path, &pw.right));
        test_hooks::start_tap();
        let r = v.key_open(1, code, slot);
        let mut opened = test_hooks::take_tap();
        assert!(r.is_ok(), "{slot}: open failed {r:?}");
        if code == KEY_ALG_HMAC_SHA256 {
            test_hooks::start_tap();
            v.hmac_sha256_sign(1, b"m").unwrap();
            opened.extend(test_hooks::take_tap());
        }
        v.release_key(1, code).unwrap();
        for s in &secrets {
            assert!(
                !frames_leak(&opened, s),
                "{slot}: secret on the wire at open"
            );
        }
        let used: Vec<_> = opened
            .iter()
            .filter(|f| {
                let cc = u32::from_be_bytes([f.cmd[6], f.cmd[7], f.cmd[8], f.cmd[9]]);
                cc == CC_UNSEAL || cc == CC_HMAC_START
            })
            .collect();
        assert!(!used.is_empty(), "{slot}: no authorized command observed");
        for f in used {
            let first_auth = u32::from_be_bytes([f.cmd[18], f.cmd[19], f.cmd[20], f.cmd[21]]);
            assert_ne!(
                first_auth, RS_PW,
                "{slot}: password session used for an authValue"
            );
            assert!(
                matches!(first_auth >> 24, 0x02 | 0x03),
                "{slot}: an HMAC / policy session expected"
            );
        }

        // Attest (in-process, tapped).
        test_hooks::start_tap();
        let rep = tpm2::attest(
            &blob,
            Some(&sw.uri()),
            Some(&tpm2::AuthSource::File(pw.right.clone())),
        )
        .unwrap();
        let attested = test_hooks::take_tap();
        assert_eq!(rep["status"], "ok", "{rep}");
        for s in &secrets {
            assert!(
                !frames_leak(&attested, s),
                "{slot}: secret on the wire at attest"
            );
        }
        sw.assert_no_handles(slot);
    }
    // The detector itself.
    let fake = [test_hooks::Frame {
        cmd: [&b"xx"[..], PASS].concat(),
        resp: vec![],
    }];
    assert!(frames_leak(&fake, PASS));
    assert!(frames_leak(
        &[test_hooks::Frame {
            cmd: pass_auth_value(),
            resp: vec![]
        }],
        &pass_auth_value()
    ));
}

#[test]
fn cli_auth_sources_attest_statuses_and_literal_rejection() {
    let Some(sw) = Swtpm::start("acli") else {
        return;
    };
    let dir = TempDir::new("acli_w");
    let pw = pass_files(&dir);
    let make = |slot: &str, auth: &str, stdin_data: Option<&[u8]>, env: Option<(&str, &[u8])>| {
        let out = dir.p(&format!("{slot}.btpm"));
        let mut cmd = Command::new(bin());
        cmd.args([
            "key",
            "create",
            "--slot",
            slot,
            "--alg",
            "aes_256_gcm",
            "--backend",
        ])
        .arg(sw.uri())
        .args(["--out", &out, "--auth", auth]);
        if let Some((k, v)) = env {
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStrExt;
                cmd.env(k, std::ffi::OsStr::from_bytes(v));
            }
            #[cfg(not(unix))]
            {
                cmd.env(k, std::str::from_utf8(v).unwrap());
            }
        }
        let o = if let Some(data) = stdin_data {
            use std::io::Write;
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut ch = cmd.spawn().unwrap();
            ch.stdin.take().unwrap().write_all(data).unwrap();
            ch.wait_with_output().unwrap()
        } else {
            cmd.output().unwrap()
        };
        (o, out)
    };
    // env:, file: and stdin all produce the same authValue for the same passphrase.
    let (o, env_blob) = make(
        "c_env",
        "env:BINARIC_TEST_PW",
        None,
        Some(("BINARIC_TEST_PW", PASS)),
    );
    assert!(o.status.success(), "{}", stderr(&o));
    let j: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(j["auth_required"], true);
    let (o, stdin_blob) = make("c_stdin", "-", Some(&[PASS, b"\n"].concat()), None);
    assert!(o.status.success(), "{}", stderr(&o));
    let (o, _) = make("c_file", &format!("file:{}", pw.right), None, None);
    assert!(o.status.success(), "{}", stderr(&o));
    // A literal passphrase, a bad env name, an empty passphrase and a missing variable are refused.
    for bad in ["hunter2", "env:", "env:A=B", "file:", "pass:hunter2"] {
        let (o, _) = make("c_bad", bad, None, None);
        assert!(!o.status.success(), "--auth {bad} must be refused");
    }
    let (o, _) = make("c_empty", "-", Some(b"\n"), None);
    assert!(!o.status.success(), "empty passphrase refused");
    let (o, _) = make("c_unset", "env:BINARIC_TEST_PW_UNSET_QQ", None, None);
    assert!(!o.status.success(), "unset variable refused");
    assert!(stderr(&o).contains("not set"));
    assert_eq!(da_counter(&sw), 0);

    // attest: env, stdin and file all open all three blobs (same passphrase).
    let attest =
        |blob: &str, auth: Option<&str>, stdin_data: Option<&[u8]>, env: Option<(&str, &[u8])>| {
            use std::io::Write;
            let mut cmd = Command::new(bin());
            cmd.args(["key", "attest", blob, "--backend"]).arg(sw.uri());
            if let Some(a) = auth {
                cmd.args(["--auth", a]);
            }
            if let Some((k, v)) = env {
                #[cfg(unix)]
                {
                    use std::os::unix::ffi::OsStrExt;
                    cmd.env(k, std::ffi::OsStr::from_bytes(v));
                }
                #[cfg(not(unix))]
                {
                    cmd.env(k, std::str::from_utf8(v).unwrap());
                }
            }
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut ch = cmd.spawn().unwrap();
            let mut si = ch.stdin.take().unwrap();
            si.write_all(stdin_data.unwrap_or(b"")).ok();
            drop(si);
            let o = ch.wait_with_output().unwrap();
            let rep: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap_or_default();
            (o.status.success(), rep)
        };
    let (ok, rep) = attest(
        &env_blob,
        Some("env:BINARIC_TEST_PW"),
        None,
        Some(("BINARIC_TEST_PW", PASS)),
    );
    assert!(
        ok && rep["status"] == "ok" && rep["auth_required"] == true,
        "{rep}"
    );
    let (ok, rep) = attest(&stdin_blob, Some("-"), Some(PASS), None);
    assert!(ok && rep["status"] == "ok", "{rep}");
    assert_eq!(da_counter(&sw), 0);
    // No auth: reported, TPM auth untouched.
    let (ok, rep) = attest(&env_blob, None, None, None);
    assert!(!ok && rep["status"] == "auth-required", "{rep}");
    assert_eq!(da_counter(&sw), 0);
    // Wrong auth: reported, exactly one counted try.
    let (ok, rep) = attest(&env_blob, Some(&format!("file:{}", pw.wrong)), None, None);
    assert!(!ok && rep["status"] == "auth-fail", "{rep}");
    assert_eq!(da_counter(&sw), 1);
    sw.assert_no_handles("cli");

    // A native ELF reads its passphrase from the environment of the process that runs it.
    let nat = {
        let out = dir.p("c_nat.btpm");
        let o = Command::new(bin())
            .args([
                "key",
                "create",
                "--slot",
                "c_nat",
                "--alg",
                "hmac_sha256",
                "--backend",
            ])
            .arg(sw.uri())
            .args(["--out", &out, "--auth", "env:BINARIC_TEST_PW"])
            .env(
                "BINARIC_TEST_PW",
                std::ffi::OsStr::new(std::str::from_utf8(PASS).unwrap()),
            )
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", stderr(&o));
        out
    };
    let uri = format!("{}?blob={nat}&auth=env:BINARIC_TEST_PW", sw.uri());
    let f = flags(&[("c_nat", &uri)], None);
    let elf = dir.path.join("c_nat_elf");
    compile_to_native(
        &commit(&hmac_program("c_nat", "hmac_sha256")),
        &EmptyResolver,
        &elf,
    )
    .unwrap();
    let args = [ks_arg(), msg_arg(33)];
    let mut cmd = Command::new(&elf);
    for a in flag_args(&f) {
        cmd.arg(a);
    }
    for a in &args {
        if let Some(x) = cli_arg(a) {
            cmd.arg(x);
        }
    }
    let good = cmd
        .env(
            "BINARIC_TEST_PW",
            std::ffi::OsStr::new(std::str::from_utf8(PASS).unwrap()),
        )
        .output()
        .unwrap();
    assert!(good.status.success(), "{}", stderr(&good));
    assert_eq!(
        stdout(&good).lines().next(),
        Some("0"),
        "ELF opened with env auth"
    );
    // Without the variable: EACCES (13) from the ELF, with a message, and no counted try.
    let c = da_counter(&sw);
    let mut cmd = Command::new(&elf);
    for a in flag_args(&f) {
        cmd.arg(a);
    }
    for a in &args {
        if let Some(x) = cli_arg(a) {
            cmd.arg(x);
        }
    }
    let missing = cmd.env_remove("BINARIC_TEST_PW").output().unwrap();
    assert_eq!(
        stdout(&missing).lines().next(),
        Some("13"),
        "{}",
        stderr(&missing)
    );
    assert!(stderr(&missing).contains("not set"), "{}", stderr(&missing));
    assert_eq!(da_counter(&sw), c);
    sw.assert_no_handles("cli native");
}

#[test]
fn dictionary_attack_lockout_is_eacces_with_a_clear_message_and_da_lockout_status() {
    let Some(sw) = Swtpm::start("alock") else {
        return;
    };
    let dir = TempDir::new("alock_w");
    let pw = pass_files(&dir);
    let blob = sw.create(
        &dir,
        "lk",
        "hmac_sha256",
        &["--auth", &format!("file:{}", pw.right)],
    );
    let mut vw = auth_vault("lk", &auth_uri(&sw, &blob, &pw.wrong));
    let mut tries = 0;
    while !sw.tpm.in_lockout().unwrap() {
        tries += 1;
        assert!(tries <= 40, "the TPM never locked out");
        assert_eq!(
            vw.key_open(1, KEY_ALG_HMAC_SHA256, "lk").map(|p| p.len()),
            Err(13)
        );
    }
    eprintln!(
        "lockout after {tries} wrong tries, counter {}",
        da_counter(&sw)
    );
    let counter = da_counter(&sw);
    // Now even the right passphrase is refused (13), without an authorization being sent.
    let mut vr = auth_vault("lk", &auth_uri(&sw, &blob, &pw.right));
    test_hooks::start_tap();
    assert_eq!(
        vr.key_open(2, KEY_ALG_HMAC_SHA256, "lk").map(|p| p.len()),
        Err(13)
    );
    let frames = test_hooks::take_tap();
    assert!(
        !frames.iter().any(|f| {
            let cc = u32::from_be_bytes([f.cmd[6], f.cmd[7], f.cmd[8], f.cmd[9]]);
            cc == CC_HMAC_START || cc == CC_UNSEAL
        }),
        "no authorization may be sent during lockout"
    );
    assert_eq!(da_counter(&sw), counter, "lockout refusals are not counted");
    sw.assert_no_handles("lockout");
    // The native ELF prints the distinct message.
    let f = flags(&[("lk", &auth_uri(&sw, &blob, &pw.right))], None);
    let elf = dir.path.join("lk_elf");
    compile_to_native(
        &commit(&hmac_program("lk", "hmac_sha256")),
        &EmptyResolver,
        &elf,
    )
    .unwrap();
    let out = run_elf(&elf, &[ks_arg(), msg_arg(8)], &f);
    assert_eq!(stdout(&out).lines().next(), Some("13"));
    assert!(
        stderr(&out).contains("dictionary-attack lockout"),
        "message: {}",
        stderr(&out)
    );
    // attest reports it.
    let o = Command::new(bin())
        .args(["key", "attest", &blob, "--backend"])
        .arg(sw.uri())
        .args(["--auth", &format!("file:{}", pw.right)])
        .output()
        .unwrap();
    assert!(!o.status.success());
    let rep: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(rep["status"], "da-lockout", "{rep}");
    assert_eq!(da_counter(&sw), counter);
    sw.assert_no_handles("lockout attest");
}

#[test]
fn require_auth_policy_floor_and_legacy_schemas() {
    let Some(sw) = Swtpm::start("areq") else {
        return;
    };
    let dir = TempDir::new("areq_w");
    let pw = pass_files(&dir);
    let plain = sw.create(&dir, "vault", "ml_dsa_87", &[]);
    let authed_dir = TempDir::new("areq_a");
    let authed = sw.create(
        &authed_dir,
        "vault",
        "ml_dsa_87",
        &["--auth", &format!("file:{}", pw.right)],
    );
    let policy = |blob: &str, uri_auth: bool| {
        let uri = if uri_auth {
            auth_uri(&sw, blob, &pw.right)
        } else {
            sw.slot_uri(blob)
        };
        serde_json::json!({"slots": [{
            "name": "vault", "uri": uri, "alg": "ml_dsa_87", "require_auth": true
        }]})
        .to_string()
    };
    let load = |body: &str| -> (KeyVault, String) {
        let p = dir.file("policy.json", body.as_bytes());
        let mut v = KeyVault::new();
        v.load_policy_file(&p)
            .map(|_| ())
            .unwrap_or_else(|e| panic!("{e}"));
        (v, p)
    };
    // A no-auth blob swapped into a require_auth slot: EACCES, TPM untouched.
    let (mut v, _) = load(&policy(&plain, false));
    test_hooks::start_tap();
    assert_eq!(
        v.key_open(1, KEY_ALG_ML_DSA_87, "vault").map(|p| p.len()),
        Err(13)
    );
    assert!(test_hooks::take_tap().is_empty());
    // Even with an auth source configured (it is ignored by a no-auth blob).
    let (mut v, _) = load(&policy(&plain, true));
    assert_eq!(
        v.key_open(1, KEY_ALG_ML_DSA_87, "vault").map(|p| p.len()),
        Err(13)
    );
    // The protected blob opens.
    let (mut v, _) = load(&policy(&authed, true));
    assert_eq!(
        v.key_open(1, KEY_ALG_ML_DSA_87, "vault").map(|p| p.len()),
        Ok(2592)
    );
    v.release_key(1, KEY_ALG_ML_DSA_87).unwrap();
    // Without the flag a no-auth blob opens as before.
    let mut v = auth_vault("vault", &sw.slot_uri(&plain));
    assert!(v.key_open(1, KEY_ALG_ML_DSA_87, "vault").is_ok());
    v.release_key(1, KEY_ALG_ML_DSA_87).unwrap();
    // require_auth on a backend that has no auth is a configuration error.
    let mut v = KeyVault::new();
    let p = dir.file(
        "bad_policy.json",
        br#"{"slots":[{"name":"f","uri":"software://ephemeral/x","alg":"aes_256_gcm","require_auth":true}]}"#,
    );
    assert!(v.load_policy_file(&p).is_err());
    sw.assert_no_handles("require_auth");

    // Legacy schema 2 (no auth_required) still opens and says auth_required=false.
    let j: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&plain).unwrap()).unwrap();
    assert_eq!(j["schema_version"], 3);
    assert_eq!(j["auth_required"], false);
    let mut v2 = j.clone();
    v2["schema_version"] = 2.into();
    v2.as_object_mut().unwrap().remove("auth_required");
    let v2p = dir.file("v2.btpm", v2.to_string().as_bytes());
    let b = Btpm::read(&v2p).unwrap();
    assert!(!b.auth_needed());
    let info = Command::new(bin())
        .args(["key", "info", &v2p])
        .output()
        .unwrap();
    let info: serde_json::Value = serde_json::from_slice(&info.stdout).unwrap();
    assert_eq!(info["auth_required"], false);
    assert_eq!(info["schema_version"], 2);
    let mut v = auth_vault("vault", &sw.slot_uri(&v2p));
    assert!(v.key_open(1, KEY_ALG_ML_DSA_87, "vault").is_ok());
    v.release_key(1, KEY_ALG_ML_DSA_87).unwrap();

    // Strict schema 3 validator.
    let ja: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&authed).unwrap()).unwrap();
    assert!(Btpm::parse(ja.to_string().as_bytes()).is_ok());
    assert!(Btpm::parse(j.to_string().as_bytes()).is_ok());
    let case = |name: &str, mut b: serde_json::Value, f: &dyn Fn(&mut serde_json::Value)| {
        f(&mut b);
        let e = Btpm::parse(b.to_string().as_bytes()).expect_err(name);
        assert_eq!(e.errno, 22, "{name}: {e}");
    };
    case("v3 without auth_required", ja.clone(), &|b| {
        b.as_object_mut().unwrap().remove("auth_required");
    });
    case("auth_required not a bool", ja.clone(), &|b| {
        b["auth_required"] = "yes".into()
    });
    case("v2 with auth_required", j.clone(), &|b| {
        b["schema_version"] = 2.into()
    });
    case("v1 with auth_required", j.clone(), &|b| {
        b["schema_version"] = 1.into();
        b.as_object_mut().unwrap().remove("srk_name_hex");
    });
    case("auth object flagged false", ja.clone(), &|b| {
        b["auth_required"] = false.into()
    });
    case("noDA object flagged true", j.clone(), &|b| {
        b["auth_required"] = true.into()
    });
    case("unknown field", ja.clone(), &|b| {
        b["passphrase"] = "x".into()
    });
}

#[test]
fn auth_session_unit_vectors_and_uri_forms() {
    use tpm2::AuthSource;
    assert_eq!(
        AuthSource::parse("env:X", false),
        Ok(AuthSource::Env("X".into()))
    );
    assert_eq!(
        AuthSource::parse("file:/p", false),
        Ok(AuthSource::File("/p".into()))
    );
    assert_eq!(
        AuthSource::parse("file:///p", false),
        Ok(AuthSource::File("/p".into()))
    );
    assert_eq!(AuthSource::parse("-", true), Ok(AuthSource::Stdin));
    for bad in ["-", "hunter2", "env:", "env:A=B", "file:", ""] {
        assert!(AuthSource::parse(bad, false).is_err(), "{bad}");
    }
    let u = tpm2::parse_backend("tpm2+swtpm:///run/s?blob=/a.btpm&auth=env:PW").unwrap();
    assert_eq!(u.auth, Some(AuthSource::Env("PW".into())));
    assert_eq!(u.blob.as_deref(), Some("/a.btpm"));
    for bad in [
        "tpm2:///dev/tpmrm0?blob=/a&auth=hunter2",
        "tpm2:///dev/tpmrm0?blob=/a&auth=-",
        "tpm2:///dev/tpmrm0?blob=/a&auth=env:A&auth=env:B",
    ] {
        assert!(tpm2::parse_backend(bad).is_err(), "{bad}");
    }
    // authValue = SHA-256(passphrase), the nameAlg digest size.
    let av = tpm2::derive_auth_value(ALG_SHA256, b"abc");
    assert_eq!(
        hex(&av),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}
