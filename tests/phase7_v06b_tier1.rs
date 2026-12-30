use binaric::bytecode::{compile_to_bytecode, vm_exec};
use binaric::check::{check_commit, CheckError};
use binaric::hash::{canonicalize_and_hash, CommittedProgram};
use binaric::interp::{
    exec_with_resolver, HostArg, HostEnv, HostResult, InterpError, RecordingHost, SubgraphResolver,
    TraceRecord,
};
use binaric::ir::{
    BedrockId, ResourceId, SubgraphHash, FS_O_CREATE, FS_O_READ, FS_O_TRUNC, FS_O_WRITE,
};
use binaric::llvm::{compile_to_native, emit_c_runtime_shim, emit_llvm_module};
use binaric::os_host::OsHost;
use binaric::sexpr::{parse_program, print_program};
use binaric_embed::{
    vm_exec as embed_vm_exec, EmbedHost, HostArg as EmbedHostArg, ResourceId as EmbedResourceId,
    SliceResolver, VmScratch, XipImage, EFFECT_CLOCK, EFFECT_FS, EFFECT_HTTP, EFFECT_IO, EFFECT_KV,
    EFFECT_NET, EFFECT_PURE, EFFECT_SECRET,
};
use std::collections::{BTreeMap, BTreeSet};
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

const ALL_EFFECTS: u64 = EFFECT_PURE
    | EFFECT_IO
    | EFFECT_KV
    | EFFECT_SECRET
    | EFFECT_CLOCK
    | EFFECT_HTTP
    | EFFECT_FS
    | EFFECT_NET;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_binaric")
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("binaric_p7b_{label}_{}_{id}", std::process::id()));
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
        self.map
            .get(&hash)
            .cloned()
            .ok_or_else(|| InterpError::RuntimeError(format!("missing subgraph {}", hash.to_hex())))
    }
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
            binaric::ir::KeyAlg::MlDsa87 => binaric_embed::KeyAlg::MlDsa87,
            binaric::ir::KeyAlg::Ed25519 => binaric_embed::KeyAlg::Ed25519,
            binaric::ir::KeyAlg::Aes256Gcm => binaric_embed::KeyAlg::Aes256Gcm,
            binaric::ir::KeyAlg::HmacSha256 => binaric_embed::KeyAlg::HmacSha256,
            binaric::ir::KeyAlg::HmacSha384 => binaric_embed::KeyAlg::HmacSha384,
            binaric::ir::KeyAlg::HmacSha512 => binaric_embed::KeyAlg::HmacSha512,
            binaric::ir::KeyAlg::MlKem1024 => binaric_embed::KeyAlg::MlKem1024,
            binaric::ir::KeyAlg::KdfSecret => binaric_embed::KeyAlg::KdfSecret,
            binaric::ir::KeyAlg::EcdsaP384 => binaric_embed::KeyAlg::EcdsaP384,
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

fn from_embed_res(r: EmbedResourceId) -> ResourceId {
    match r {
        EmbedResourceId::Stdout => ResourceId::Stdout,
        EmbedResourceId::Kv => ResourceId::Kv,
        EmbedResourceId::Secret => ResourceId::Secret,
        EmbedResourceId::Clock => ResourceId::Clock,
        EmbedResourceId::Http => ResourceId::Http,
        EmbedResourceId::Mono => ResourceId::Mono,
        EmbedResourceId::Stdin => ResourceId::Stdin,
        EmbedResourceId::Stderr => ResourceId::Stderr,
        EmbedResourceId::Log => ResourceId::Log,
        EmbedResourceId::FsRoot => ResourceId::FsRoot,
        EmbedResourceId::File => ResourceId::File,
        EmbedResourceId::Dns => ResourceId::Dns,
        EmbedResourceId::Net => ResourceId::Net,
        EmbedResourceId::NetScoped => ResourceId::NetScoped,
        EmbedResourceId::Conn => ResourceId::Conn,
        EmbedResourceId::Listener => ResourceId::Listener,
        EmbedResourceId::PublicRng => ResourceId::PublicRng,
        EmbedResourceId::KeyRng => ResourceId::KeyRng,
        EmbedResourceId::NonceCounter => ResourceId::NonceCounter,
        EmbedResourceId::Ota => ResourceId::Ota,
        EmbedResourceId::Tls => ResourceId::Tls,
        EmbedResourceId::Sched => ResourceId::Sched,
        EmbedResourceId::Tx => ResourceId::Tx,
        EmbedResourceId::Rx => ResourceId::Rx,
        EmbedResourceId::Env => ResourceId::Env,
        EmbedResourceId::Proc => ResourceId::Proc,
        EmbedResourceId::Child => ResourceId::Child,
        EmbedResourceId::Args => ResourceId::Args,
        EmbedResourceId::KeyStore => ResourceId::KeyStore,
        EmbedResourceId::Window => ResourceId::Window,
        EmbedResourceId::Clipboard => ResourceId::Clipboard,
        EmbedResourceId::Trust => ResourceId::Trust,
        EmbedResourceId::Exit => ResourceId::Exit,
        EmbedResourceId::TxOf(c) => ResourceId::TxOf(binaric::ir::Carry::ALL[c as usize]),
        EmbedResourceId::RxOf(c) => ResourceId::RxOf(binaric::ir::Carry::ALL[c as usize]),
        EmbedResourceId::Key(alg) => ResourceId::Key(match alg {
            binaric_embed::KeyAlg::MlDsa87 => binaric::ir::KeyAlg::MlDsa87,
            binaric_embed::KeyAlg::Ed25519 => binaric::ir::KeyAlg::Ed25519,
            binaric_embed::KeyAlg::Aes256Gcm => binaric::ir::KeyAlg::Aes256Gcm,
            binaric_embed::KeyAlg::HmacSha256 => binaric::ir::KeyAlg::HmacSha256,
            binaric_embed::KeyAlg::HmacSha384 => binaric::ir::KeyAlg::HmacSha384,
            binaric_embed::KeyAlg::HmacSha512 => binaric::ir::KeyAlg::HmacSha512,
            binaric_embed::KeyAlg::MlKem1024 => binaric::ir::KeyAlg::MlKem1024,
            binaric_embed::KeyAlg::KdfSecret => binaric::ir::KeyAlg::KdfSecret,
            binaric_embed::KeyAlg::EcdsaP384 => binaric::ir::KeyAlg::EcdsaP384,
        }),
        EmbedResourceId::Pin(n) => ResourceId::Pin(u16::from(n)),
        EmbedResourceId::Pwm(n) => ResourceId::Pwm(u16::from(n)),
        EmbedResourceId::I2c(n) => ResourceId::I2c(u16::from(n)),
        EmbedResourceId::Spi(n) => ResourceId::Spi(u16::from(n)),
        EmbedResourceId::Audio(n) => ResourceId::Audio(u16::from(n)),
        EmbedResourceId::Led(n) => ResourceId::Led(u16::from(n)),
        EmbedResourceId::Touch(n) => ResourceId::Touch(u16::from(n)),
        EmbedResourceId::Display(n) => ResourceId::Display(u16::from(n)),
        EmbedResourceId::Dir(n) => ResourceId::Dir(u16::from(n)),
        EmbedResourceId::TxT(_) | EmbedResourceId::RxT(_) => {
            unreachable!("typed channel ends cannot be converted without an XipImage")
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
        HostArg::Sum { .. } => panic!("sum args not used as root args in test"),
    }
}

#[derive(Default)]
struct RecordingEmbedBridge {
    inner: RecordingHost,
}

fn copy_out_slice(src: &[u8], dst: &mut [u8]) -> usize {
    let n = src.len().min(dst.len());
    dst[..n].copy_from_slice(&src[..n]);
    n
}

impl EmbedHost for RecordingEmbedBridge {
    fn stdout_write(&mut self, msg: &str) {
        self.inner.stdout_write(msg);
    }

    fn kv_get(&mut self, key: &str) -> i64 {
        self.inner.kv_get(key)
    }

    fn kv_put(&mut self, key: &str, val: i64) {
        self.inner.kv_put(key, val);
    }

    fn clock_now_ms(&mut self) -> i64 {
        self.inner.clock_ms
    }

    fn secret_get(&mut self, key: &str, out: &mut [u8]) -> usize {
        let val = self.inner.secret_get(key);
        copy_out_slice(val.as_bytes(), out)
    }

    fn http_respond(&mut self, status: i64, body: &str) {
        self.inner.http_respond(status, body);
    }

    fn kv_lookup(&mut self, key: &str) -> (bool, i64) {
        self.inner.kv_lookup(key)
    }

    fn secret_eq(&mut self, name: &[u8], provided: &[u8]) -> bool {
        self.inner.secret_eq(name, provided)
    }

    fn mono_now_ns(&mut self) -> i64 {
        self.inner.mono_now_ns()
    }

    fn sleep_ms(&mut self, ms: i64) {
        self.inner.sleep_ms(ms);
    }

    fn stream_write(&mut self, data: &[u8]) -> (bool, i64) {
        self.inner.stream_write(data)
    }

    fn stderr_write(&mut self, data: &[u8]) -> (bool, i64) {
        self.inner.stderr_write(data)
    }

    fn stream_read(&mut self, max_len: i64, out: &mut [u8]) -> (bool, usize, i64) {
        let (ok, data, err) = self.inner.stream_read(max_len);
        let n = copy_out_slice(&data, out);
        (ok, n, err)
    }

    fn on_root_cap_minted(&mut self, resource: EmbedResourceId, token_id: u64) {
        self.inner
            .on_root_cap_minted(from_embed_res(resource), token_id);
    }

    fn trace_emit(&mut self, subgraph: &[u8; 32], region: u32, node: u32, level: i64, msg: &[u8]) {
        self.inner.trace_emit(TraceRecord {
            subgraph: SubgraphHash(*subgraph),
            region,
            node,
            level,
            msg: msg.to_vec(),
        });
    }

    fn cap_close(&mut self, resource: EmbedResourceId, token_id: u64) -> (bool, i64) {
        self.inner.cap_close(from_embed_res(resource), token_id)
    }

    fn fs_open(&mut self, root_tok: u64, path: &[u8], flags: i64, new_tok: u64) -> (bool, i64) {
        self.inner.fs_open(root_tok, path, flags, new_tok)
    }

    fn fs_subdir(&mut self, root_tok: u64, path: &[u8], new_tok: u64) -> (bool, i64) {
        self.inner.fs_subdir(root_tok, path, new_tok)
    }

    fn fs_read(&mut self, file_tok: u64, max_len: i64, out: &mut [u8]) -> (bool, usize, i64) {
        let (ok, data, err) = self.inner.fs_read(file_tok, max_len);
        let n = copy_out_slice(&data, out);
        (ok, n, err)
    }

    fn fs_write(&mut self, file_tok: u64, data: &[u8]) -> (bool, i64) {
        self.inner.fs_write(file_tok, data)
    }

    fn fs_sync(&mut self, file_tok: u64) -> (bool, i64) {
        self.inner.fs_sync(file_tok)
    }

    fn fs_stat(&mut self, root_tok: u64, path: &[u8]) -> (bool, i64, i64, i64) {
        self.inner.fs_stat(root_tok, path)
    }

    fn fs_list(&mut self, root_tok: u64, path: &[u8], out: &mut [u8]) -> (bool, usize, i64) {
        let (ok, data, err) = self.inner.fs_list(root_tok, path);
        let n = copy_out_slice(&data, out);
        (ok, n, err)
    }

    fn fs_remove(&mut self, root_tok: u64, path: &[u8]) -> (bool, i64) {
        self.inner.fs_remove(root_tok, path)
    }

    fn fs_rename(&mut self, root_tok: u64, from: &[u8], to: &[u8]) -> (bool, i64) {
        self.inner.fs_rename(root_tok, from, to)
    }

    fn fs_mkdir(&mut self, root_tok: u64, path: &[u8]) -> (bool, i64) {
        self.inner.fs_mkdir(root_tok, path)
    }

    fn net_resolve(&mut self, dns_tok: u64, name: &[u8], out: &mut [u8]) -> (bool, usize, i64) {
        let (ok, data, err) = self.inner.net_resolve(dns_tok, name);
        let n = copy_out_slice(&data, out);
        (ok, n, err)
    }

    fn net_connect(&mut self, net_tok: u64, host: &[u8], port: i64, new_tok: u64) -> (bool, i64) {
        self.inner.net_connect(net_tok, host, port, new_tok)
    }

    fn net_listen(
        &mut self,
        net_tok: u64,
        host: &[u8],
        port: i64,
        new_tok: u64,
    ) -> (bool, i64, i64) {
        self.inner.net_listen(net_tok, host, port, new_tok)
    }

    fn net_accept(&mut self, listener_tok: u64, new_tok: u64) -> (bool, i64) {
        self.inner.net_accept(listener_tok, new_tok)
    }

    fn net_restrict(&mut self, net_tok: u64, policy: &[u8], new_tok: u64) -> (bool, i64) {
        self.inner.net_restrict(net_tok, policy, new_tok)
    }

    fn net_scoped_connect(
        &mut self,
        scoped_tok: u64,
        host: &[u8],
        port: i64,
        new_tok: u64,
    ) -> (bool, i64) {
        self.inner
            .net_scoped_connect(scoped_tok, host, port, new_tok)
    }

    fn conn_read(&mut self, conn_tok: u64, max_len: i64, out: &mut [u8]) -> (bool, usize, i64) {
        let (ok, data, err) = self.inner.conn_read(conn_tok, max_len);
        let n = copy_out_slice(&data, out);
        (ok, n, err)
    }

    fn conn_write(&mut self, conn_tok: u64, data: &[u8]) -> (bool, i64) {
        self.inner.conn_write(conn_tok, data)
    }

    fn udp_send(&mut self, net_tok: u64, host: &[u8], port: i64, data: &[u8]) -> (bool, i64) {
        self.inner.udp_send(net_tok, host, port, data)
    }

    fn udp_recv(
        &mut self,
        net_tok: u64,
        bind_host: &[u8],
        bind_port: i64,
        max_len: i64,
        timeout_ms: i64,
        data_out: &mut [u8],
        peer_out: &mut [u8],
    ) -> (bool, usize, usize, i64, i64) {
        let (ok, data, peer, port, err) = self
            .inner
            .udp_recv(net_tok, bind_host, bind_port, max_len, timeout_ms);
        let dn = copy_out_slice(&data, data_out);
        let pn = copy_out_slice(&peer, peer_out);
        (ok, dn, pn, port, err)
    }
}

fn format_cli_arg(arg: &HostArg) -> String {
    match arg {
        HostArg::I64(v) => v.to_string(),
        HostArg::Bool(b) => b.to_string(),
        HostArg::Str(s) => s.clone(),
        HostArg::Bytes(b) => format_bytes_hex(b),
        HostArg::Cap(r) => format!("cap:{}", r.name()),
        HostArg::Sum { .. } => panic!("sum CLI args unsupported"),
    }
}

fn format_bytes_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::from("#x\"");
    for &b in bytes {
        let _ = write!(&mut s, "{b:02x}");
    }
    s.push('"');
    s
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn decode_framed_entries(raw: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 4 <= raw.len() {
        let len = u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]) as usize;
        off += 4;
        assert!(off + len <= raw.len(), "truncated framed entry");
        out.push(raw[off..off + len].to_vec());
        off += len;
    }
    assert_eq!(off, raw.len(), "trailing bytes in framed entries");
    out
}

fn format_sum_like_c(r: &HostResult) -> String {
    match r {
        HostResult::I64(v) => v.to_string(),
        HostResult::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        HostResult::Str(s) => format!("{s:?}"),
        HostResult::Bytes(b) => format_bytes_hex(b),
        HostResult::Cap(res) => format!("(cap {})", res.name()),
        HostResult::Sum { tag, fields, .. } => {
            if fields.is_empty() {
                format!("(sum {tag})")
            } else {
                let fs: Vec<String> = fields.iter().map(format_sum_like_c).collect();
                format!("(sum {tag} {})", fs.join(" "))
            }
        }
    }
}

fn expected_cli_lines(results: &[HostResult]) -> Vec<String> {
    let mut out = Vec::new();
    for r in results {
        match r {
            HostResult::I64(v) => out.push(v.to_string()),
            HostResult::Bool(b) => out.push(if *b { "true" } else { "false" }.to_string()),
            HostResult::Str(s) => out.push(s.clone()),
            HostResult::Bytes(b) => out.push(format_bytes_hex(b)),
            HostResult::Cap(_) => {}
            HostResult::Sum { .. } => out.push(format_sum_like_c(r)),
        }
    }
    out
}

fn assert_llvm_invariants(
    dir: &TempDir,
    name: &str,
    committed: &CommittedProgram,
    resolver: &MapResolver,
) -> PathBuf {
    let module = emit_llvm_module(committed, resolver).expect("emit_llvm_module");
    let fn_prefix = "define ";
    let mut pos = 0usize;
    while let Some(rel) = module.ir_text[pos..].find(fn_prefix) {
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
        pos = start + fn_prefix.len();
    }

    let c_src = emit_c_runtime_shim(committed);
    let c_path = dir.path.join(format!("{name}_shim.c"));
    let obj_path = dir.path.join(format!("{name}_shim.o"));
    std::fs::write(&c_path, c_src).unwrap();
    let clang_out = Command::new("clang")
        .args(["-c", "-O2", "-std=c99", "-Wall", "-Wextra", "-Werror"])
        .arg(&c_path)
        .arg("-o")
        .arg(&obj_path)
        .output()
        .expect("invoke clang on C99 shim");
    assert!(
        clang_out.status.success(),
        "{name} C99 shim compile failed:\n{}",
        String::from_utf8_lossy(&clang_out.stderr)
    );
    assert!(
        clang_out.stderr.is_empty(),
        "{name} C99 shim emitted warnings:\n{}",
        String::from_utf8_lossy(&clang_out.stderr)
    );

    let elf_path = dir.path.join(format!("{name}_elf"));
    compile_to_native(committed, resolver, &elf_path).expect("compile_to_native");
    elf_path
}

fn compile_src(src: &str) -> CommittedProgram {
    let prog = parse_program(src).unwrap_or_else(|e| panic!("parse failed: {e}\nsrc:\n{src}"));
    canonicalize_and_hash(&prog).unwrap_or_else(|e| panic!("hash/check failed: {e}\nsrc:\n{src}"))
}

fn parse_trace_jsonl(raw: &str) -> Vec<(String, u32, u32, i64, String)> {
    raw.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|line| {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            (
                v["subgraph"].as_str().unwrap().to_string(),
                v["region"].as_u64().unwrap() as u32,
                v["node"].as_u64().unwrap() as u32,
                v["level"].as_i64().unwrap(),
                v["msg_hex"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

fn run_elf(elf: &Path, args: &[HostArg], envs: &[(&str, &str)]) -> (Vec<String>, Vec<u8>) {
    let mut cmd = Command::new(elf);
    for a in args {
        if !matches!(a, HostArg::Cap(_)) {
            cmd.arg(format_cli_arg(a));
        }
    }
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("run native elf");
    assert!(
        out.status.success(),
        "elf exited with {:?}\nstdout: {}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let lines: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(ToString::to_string)
        .collect();
    (lines, out.stderr)
}

#[test]
fn v06b_cap_law_soundness_and_policy_audit() {
    // 1. Exhaustive BedrockId CapLaw verification.
    for &bid in BedrockId::ALL {
        bid.verify_cap_law();
    }

    // 2. Reject dropped derived capability in MintDerived Ok arm.
    let drop_derived_src = r#"(program [fs] ((%root (cap fs_root))) -> ((cap fs_root) i64)
  (%p (const bytes #x"61"))
  (%fl (const i64 1))
  ((%root1 %res) (bedrock fs_open %root %p %fl))
  (%zero (const i64 0))
  (%errv
    (match %res
      (arm 0 (%f)
        (results %zero))
      (arm 1 (%e)
        (results %e))))
  (results %root1 %errv))"#;
    let err_drop = check_commit(&parse_program(drop_derived_src).unwrap()).unwrap_err();
    assert!(
        matches!(err_drop, CheckError::UnconsumedLinear { .. }),
        "expected UnconsumedLinear for dropped derived File, got {err_drop:?}"
    );

    // 3. Reject dropped cap in Destroy error arm (Err((Cap, I64)) leaves Cap live if dropped).
    let drop_err_cap_src = r#"(program [io] ((%out (cap stdout))) -> (i64)
  (%res (bedrock stream_close %out))
  (%code
    (match %res
      (arm 0 ()
        (%z (const i64 0))
        (results %z))
      (arm 1 (%_c %e)
        (results %e))))
  (results %code))"#;
    let err_close = check_commit(&parse_program(drop_err_cap_src).unwrap()).unwrap_err();
    assert!(
        matches!(err_close, CheckError::UnconsumedLinear { .. }),
        "expected UnconsumedLinear for dropped Err close cap, got {err_close:?}"
    );

    // 4. Reject duplicated derived capability (use-after-move on derived File).
    let dup_src = r#"(program [fs] ((%root (cap fs_root))) -> ((cap fs_root) (sum ((cap file) (cap file)) (i64)))
  (%p (const bytes #x"61"))
  (%fl (const i64 1))
  ((%root1 %res) (bedrock fs_open %root %p %fl))
  (%dup
    (match %res
      (arm 0 (%f)
        (%d (inject (sum ((cap file) (cap file)) (i64)) 0 %f %f))
        (results %d))
      (arm 1 (%e)
        (%er (inject (sum ((cap file) (cap file)) (i64)) 1 %e))
        (results %er))))
  (results %root1 %dup))"#;
    let err_dup = check_commit(&parse_program(dup_src).unwrap()).unwrap_err();
    assert!(
        matches!(err_dup, CheckError::UseAfterMove { .. }),
        "expected UseAfterMove on duplicated derived File, got {err_dup:?}"
    );

    // 5. Missing [fs] / [net] effect mask errors.
    let missing_fs_eff = r#"(program [io] ((%root (cap fs_root))) -> ((cap fs_root) bool i64)
  (%p (const bytes #x"61"))
  ((%root1 %ok %err) (bedrock fs_mkdir %root %p))
  (results %root1 %ok %err))"#;
    assert!(matches!(
        check_commit(&parse_program(missing_fs_eff).unwrap()),
        Err(CheckError::EffectViolation { .. })
    ));

    let missing_net_eff = r#"(program [fs] ((%dns (cap dns))) -> ((cap dns) bool bytes i64)
  (%h (const bytes #x"3132372e302e302e31"))
  ((%dns1 %ok %addrs %err) (bedrock net_resolve %dns %h))
  (results %dns1 %ok %addrs %err))"#;
    assert!(matches!(
        check_commit(&parse_program(missing_net_eff).unwrap()),
        Err(CheckError::EffectViolation { .. })
    ));

    // 6. S-expr round-trip for new resources + CBOM CLI --deny fs / --deny net.
    let fs_prog = compile_src(
        r#"(program [fs] ((%root (cap fs_root))) -> ((cap fs_root) bool i64)
  (%dir (const bytes #x"737562"))
  ((%root1 %ok %err) (bedrock fs_mkdir %root %dir))
  (results %root1 %ok %err))"#,
    );
    let printed_fs = print_program(&fs_prog.program);
    assert_eq!(compile_src(&printed_fs).hash, fs_prog.hash);

    let net_prog = compile_src(
        r#"(program [net] ((%net (cap net))) -> ((cap net) (sum () ((cap listener) i64)) i64)
  (%h (const bytes #x"3132372e302e302e31"))
  (%p (const i64 0))
  ((%net1 %lsum) (bedrock net_listen %net %h %p))
  ((%cls %bport)
    (match %lsum
      (arm 0 (%l %bp)
        (%csum (bedrock listener_close %l))
        (results %csum %bp))
      (arm 1 (%eb)
        (%ok_empty (inject (sum () ((cap listener) i64)) 0))
        (results %ok_empty %eb))))
  (results %net1 %cls %bport))"#,
    );
    let printed_net = print_program(&net_prog.program);
    assert_eq!(compile_src(&printed_net).hash, net_prog.hash);

    let dir = TempDir::new("cbom");
    let store_dir = dir.path.join("store");
    let fs_sexpr = dir.path.join("fs_prog.binaric");
    let net_sexpr = dir.path.join("net_prog.binaric");
    std::fs::write(&fs_sexpr, &printed_fs).unwrap();
    std::fs::write(&net_sexpr, &printed_net).unwrap();

    for (name, file) in [("fs_tool", &fs_sexpr), ("net_tool", &net_sexpr)] {
        let put = Command::new(bin_path())
            .args([
                "store",
                "put",
                file.to_str().unwrap(),
                "--name",
                name,
                "--store",
                store_dir.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            put.status.success(),
            "store put {name} failed: {}",
            String::from_utf8_lossy(&put.stderr)
        );
    }

    let deny_fs = Command::new(bin_path())
        .args([
            "cloud",
            "audit",
            "fs_tool",
            "--store",
            store_dir.to_str().unwrap(),
            "--deny",
            "fs",
        ])
        .output()
        .unwrap();
    assert!(!deny_fs.status.success());
    assert!(String::from_utf8_lossy(&deny_fs.stderr).contains("CBOM policy violation"));

    let deny_net = Command::new(bin_path())
        .args([
            "cloud",
            "audit",
            "net_tool",
            "--store",
            store_dir.to_str().unwrap(),
            "--deny",
            "net",
        ])
        .output()
        .unwrap();
    assert!(!deny_net.status.success());
    assert!(String::from_utf8_lossy(&deny_net.stderr).contains("CBOM policy violation"));

    let allow_fs_deny_net = Command::new(bin_path())
        .args([
            "cloud",
            "audit",
            "fs_tool",
            "--store",
            store_dir.to_str().unwrap(),
            "--deny",
            "net",
        ])
        .output()
        .unwrap();
    assert!(
        allow_fs_deny_net.status.success(),
        "unexpected audit failure: {}",
        String::from_utf8_lossy(&allow_fs_deny_net.stderr)
    );
}

#[test]
fn v06b_trace_emit_and_stream_close_four_way() {
    let dir = TempDir::new("trace_close");

    // Callee emits trace_emit with its own callee subgraph hash, region, node!
    let callee = compile_src(
        r#"(program [io] ((%log (cap log))) -> ((cap log))
  (%lvl (const i64 2))
  (%msg (const bytes #x"63616c6c6565"))
  (%log1 (bedrock trace_emit %log %lvl %msg))
  (results %log1))"#,
    );
    let callee_hex = callee.hash_hex();
    let root_src = format!(
        r#"(program [io] ((%log (cap log))) -> ((cap log))
  (%lvl (const i64 1))
  (%msg (const bytes #x"726f6f74"))
  (%log1 (bedrock trace_emit %log %lvl %msg))
  (%log2 (call #{callee_hex} [io] ((cap log)) -> ((cap log)) %log1))
  (results %log2))"#
    );
    let root = compile_src(&root_src);
    let root_hex = root.hash_hex();

    let mut resolver = MapResolver::default();
    resolver.insert(&callee);
    resolver.insert(&root);

    let mut h_interp = RecordingHost::default();
    let r_interp = exec_with_resolver(
        &root,
        vec![HostArg::Cap(ResourceId::Log)],
        &mut h_interp,
        &resolver,
        10_000,
    )
    .unwrap();
    assert_eq!(r_interp, vec![HostResult::Cap(ResourceId::Log)]);

    let root_img = compile_to_bytecode(&root);
    let callee_img = compile_to_bytecode(&callee);
    let mut h_birc = RecordingHost::default();
    let r_birc = vm_exec(
        &root_img,
        vec![HostArg::Cap(ResourceId::Log)],
        &mut h_birc,
        &resolver,
        10_000,
    )
    .unwrap();
    assert_eq!(r_birc, r_interp);
    assert_eq!(h_interp.traces, h_birc.traces);

    let root_exec = root_img.to_exec_bytes();
    let callee_exec = callee_img.to_exec_bytes();
    let root_xip = XipImage::validate(&root_exec, ALL_EFFECTS).unwrap();
    let callee_xip = XipImage::validate(&callee_exec, ALL_EFFECTS).unwrap();
    let slice_res = SliceResolver(&[callee_xip]);
    let mut scratch: VmScratch<128, 2048> = VmScratch::new();
    let mut h_embed = RecordingEmbedBridge::default();
    let embed_outs = embed_vm_exec(
        &root_xip,
        &[EmbedHostArg::Cap(EmbedResourceId::Log)],
        &mut h_embed,
        &slice_res,
        &mut scratch,
        50_000,
    )
    .unwrap();
    assert_eq!(embed_outs.as_slice().len(), 1);
    assert_eq!(h_interp.traces, h_embed.inner.traces);

    assert_eq!(h_interp.traces.len(), 2);
    assert_eq!(h_interp.traces[0].subgraph.to_hex(), root_hex);
    assert_eq!(h_interp.traces[0].level, 1);
    assert_eq!(h_interp.traces[0].msg, b"root");
    assert_eq!(h_interp.traces[1].subgraph.to_hex(), callee_hex);
    assert_eq!(h_interp.traces[1].level, 2);
    assert_eq!(h_interp.traces[1].msg, b"callee");

    let elf_trace = assert_llvm_invariants(&dir, "trace_emit", &root, &resolver);
    let trace_out_path = dir.path.join("traces.jsonl");
    let (lines, _) = run_elf(
        &elf_trace,
        &[HostArg::Cap(ResourceId::Log)],
        &[("BINARIC_TRACE_OUT", trace_out_path.to_str().unwrap())],
    );
    assert!(lines.is_empty());
    let llvm_traces = parse_trace_jsonl(&std::fs::read_to_string(&trace_out_path).unwrap());
    let expected_traces: Vec<_> = h_interp
        .traces
        .iter()
        .map(|t| {
            (
                t.subgraph.to_hex(),
                t.region,
                t.node,
                t.level,
                hex_encode(&t.msg),
            )
        })
        .collect();
    assert_eq!(llvm_traces, expected_traces);

    // Check stream_close / stdin_close / stderr_close both on success and forced failure!
    for (res, res_name, bedrock) in [
        (ResourceId::Stdout, "stdout", "stream_close"),
        (ResourceId::Stdin, "stdin", "stdin_close"),
        (ResourceId::Stderr, "stderr", "stderr_close"),
    ] {
        let src = format!(
            r#"(program [io] ((%c (cap {res_name}))) -> ((sum () ((cap {res_name}) i64)))
  (%res (bedrock {bedrock} %c))
  (results %res))"#
        );
        let prog = compile_src(&src);
        let img = compile_to_bytecode(&prog);
        let exec_b = img.to_exec_bytes();
        let xip = XipImage::validate(&exec_b, ALL_EFFECTS).unwrap();
        let mut r = MapResolver::default();
        r.insert(&prog);
        let elf = assert_llvm_invariants(&dir, bedrock, &prog, &r);

        for fail_mode in [false, true] {
            let mut fail_set = BTreeSet::new();
            if fail_mode {
                fail_set.insert(res.clone());
            }

            let mut hi = RecordingHost {
                fail_close_resources: fail_set.clone(),
                ..Default::default()
            };
            let ri =
                exec_with_resolver(&prog, vec![HostArg::Cap(res.clone())], &mut hi, &r, 10_000)
                    .unwrap();

            let mut hb = RecordingHost {
                fail_close_resources: fail_set.clone(),
                ..Default::default()
            };
            let rb = vm_exec(&img, vec![HostArg::Cap(res.clone())], &mut hb, &r, 10_000).unwrap();
            assert_eq!(ri, rb);

            let mut he = RecordingEmbedBridge::default();
            he.inner.fail_close_resources = fail_set;
            let mut scr: VmScratch<128, 2048> = VmScratch::new();
            let eo = embed_vm_exec(
                &xip,
                &[EmbedHostArg::Cap(to_embed_res(res.clone()))],
                &mut he,
                &SliceResolver(&[]),
                &mut scr,
                50_000,
            )
            .unwrap();
            let re = binaric::embed_demo::embed_outputs_to_host(&xip, &eo).unwrap();
            assert_eq!(ri, re);

            let (lines, _) = if fail_mode {
                run_elf(
                    &elf,
                    &[HostArg::Cap(res.clone())],
                    &[("BINARIC_FAIL_CLOSE", res_name)],
                )
            } else {
                run_elf(
                    &elf,
                    &[HostArg::Cap(res.clone())],
                    &[("BINARIC_FAIL_CLOSE", "")],
                )
            };
            assert_eq!(lines, expected_cli_lines(&ri));
        }
    }
}

#[test]
fn v06b_rooted_fs_openat2_containment_and_four_way() {
    let dir = TempDir::new("rooted_fs");
    let root_dir = dir.path.join("sandbox_root");
    let outside_dir = dir.path.join("outside_secret");
    std::fs::create_dir_all(&root_dir).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();
    std::fs::write(outside_dir.join("secret.txt"), b"top-secret").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink("../outside_secret/secret.txt", root_dir.join("link_file")).unwrap();
        symlink("../outside_secret", root_dir.join("link_dir")).unwrap();
    }

    // 1. Full rooted FS workflow across OsHost (Interp + BIRC), LLVM ELF, and virtual 4-way:
    //    mkdir "sub" -> open "sub/hi.txt" (W|C|T) -> write "hello-fs" -> sync -> close
    //    -> stat "sub/hi.txt" -> rename "sub/hi.txt" -> "sub/mv.txt"
    //    -> subdir "sub" -> list "" -> open "mv.txt" (R) -> read -> close -> root_close
    //    -> remove "sub/mv.txt" -> remove "sub"
    let fs_workflow_src = format!(
        r#"(program [fs] ((%r (cap fs_root))) -> ((cap fs_root) bool i64 i64 i64 bytes bytes (sum () ((cap file) i64)) (sum () ((cap file) i64)) (sum () ((cap fs_root) i64)))
  (%d_sub (const bytes #x"737562"))
  ((%r1 %ok_mk %_e_mk) (bedrock fs_mkdir %r %d_sub))
  (%p_hi (const bytes #x"7375622f68692e747874"))
  (%fl_w (const i64 {wct}))
  (%fl_r (const i64 {ro}))
  ((%r2 %open_w) (bedrock fs_open %r1 %p_hi %fl_w))
  ((%r3 %w_ok %w_n %s_ok %fc_w)
    (match %open_w
      (arm 0 (%f)
        (%msg (const bytes #x"68656c6c6f2d6673"))
        ((%f1 %wok %wn) (bedrock fs_write %f %msg))
        ((%f2 %sok %_serr) (bedrock fs_sync %f1))
        (%cs (bedrock fs_close %f2))
        (results %r2 %wok %wn %sok %cs))
      (arm 1 (%e)
        (%ff (const bool false))
        (%noks (inject (sum () ((cap file) i64)) 0))
        (results %r2 %ff %e %ff %noks))))
  ((%r4 %st_ok %st_sz %st_kind %_st_e) (bedrock fs_stat %r3 %p_hi))
  (%p_mv (const bytes #x"7375622f6d762e747874"))
  ((%r5 %ren_ok %_ren_e) (bedrock fs_rename %r4 %p_hi %p_mv))
  ((%r6 %sub_sum) (bedrock fs_subdir %r5 %d_sub))
  ((%r7 %list_b %rd_b %fc_r %sub_rc)
    (match %sub_sum
      (arm 0 (%sr)
        (%empty (const bytes #x""))
        ((%sr1 %_lok %lb %_le) (bedrock fs_list %sr %empty))
        (%p_in (const bytes #x"6d762e747874"))
        ((%sr2 %open_r) (bedrock fs_open %sr1 %p_in %fl_r))
        ((%rb %rfc)
          (match %open_r
            (arm 0 (%rf)
              (%m32 (const i64 32))
              ((%rf1 %_rok %got %_re) (bedrock fs_read %rf %m32))
              (%cs2 (bedrock fs_close %rf1))
              (results %got %cs2))
            (arm 1 (%_oe)
              (%noks2 (inject (sum () ((cap file) i64)) 0))
              (results %empty %noks2))))
        (%scs (bedrock fs_root_close %sr2))
        (results %r6 %lb %rb %rfc %scs))
      (arm 1 (%_se)
        (%emp (const bytes #x""))
        (%nok_f (inject (sum () ((cap file) i64)) 0))
        (%nok_r (inject (sum () ((cap fs_root) i64)) 0))
        (results %r6 %emp %emp %nok_f %nok_r))))
  ((%r8 %rm1_ok %_rm1_e) (bedrock fs_remove %r7 %p_mv))
  ((%r9 %rm2_ok %_rm2_e) (bedrock fs_remove %r8 %d_sub))
  (%all_ok0 (prim and %ok_mk %w_ok))
  (%all_ok1 (prim and %all_ok0 %s_ok))
  (%all_ok2 (prim and %all_ok1 %st_ok))
  (%all_ok3 (prim and %all_ok2 %ren_ok))
  (%all_ok4 (prim and %all_ok3 %rm1_ok))
  (%all_ok (prim and %all_ok4 %rm2_ok))
  (results %r9 %all_ok %w_n %st_sz %st_kind %list_b %rd_b %fc_w %fc_r %sub_rc))"#,
        wct = FS_O_WRITE | FS_O_CREATE | FS_O_TRUNC,
        ro = FS_O_READ,
    );
    let wf_prog = compile_src(&fs_workflow_src);
    let wf_img = compile_to_bytecode(&wf_prog);
    let wf_exec = wf_img.to_exec_bytes();
    let wf_xip = XipImage::validate(&wf_exec, ALL_EFFECTS).unwrap();
    let mut r = MapResolver::default();
    r.insert(&wf_prog);
    let wf_elf = assert_llvm_invariants(&dir, "fs_workflow", &wf_prog, &r);

    // 4-way virtual FS equivalence:
    let mut hi = RecordingHost::default();
    let ri = exec_with_resolver(
        &wf_prog,
        vec![HostArg::Cap(ResourceId::FsRoot)],
        &mut hi,
        &r,
        20_000,
    )
    .unwrap();
    let mut hb = RecordingHost::default();
    let rb = vm_exec(
        &wf_img,
        vec![HostArg::Cap(ResourceId::FsRoot)],
        &mut hb,
        &r,
        20_000,
    )
    .unwrap();
    assert_eq!(ri, rb);
    let mut he = RecordingEmbedBridge::default();
    let mut scr: VmScratch<128, 4096> = VmScratch::new();
    let eo = embed_vm_exec(
        &wf_xip,
        &[EmbedHostArg::Cap(EmbedResourceId::FsRoot)],
        &mut he,
        &SliceResolver(&[]),
        &mut scr,
        50_000,
    )
    .unwrap();
    let re = binaric::embed_demo::embed_outputs_to_host(&wf_xip, &eo).unwrap();
    assert_eq!(ri, re);

    // Real Linux OsHost (Interp + BIRC) and native LLVM ELF under BINARIC_FS_ROOT:
    let mut hos_i = OsHost::with_fs_root(&root_dir);
    let roi = exec_with_resolver(
        &wf_prog,
        vec![HostArg::Cap(ResourceId::FsRoot)],
        &mut hos_i,
        &r,
        20_000,
    )
    .unwrap();
    let mut hos_b = OsHost::with_fs_root(&root_dir);
    let rob = vm_exec(
        &wf_img,
        vec![HostArg::Cap(ResourceId::FsRoot)],
        &mut hos_b,
        &r,
        20_000,
    )
    .unwrap();
    let (elf_lines, _) = run_elf(
        &wf_elf,
        &[HostArg::Cap(ResourceId::FsRoot)],
        &[("BINARIC_FS_ROOT", root_dir.to_str().unwrap())],
    );
    assert_eq!(roi, ri);
    assert_eq!(rob, ri);
    assert_eq!(elf_lines, expected_cli_lines(&ri));

    // Validate actual output values
    assert_eq!(ri[1], HostResult::Bool(true));
    assert_eq!(ri[2], HostResult::I64(8)); // "hello-fs".len()
    assert_eq!(ri[3], HostResult::I64(8));
    assert_eq!(ri[4], HostResult::I64(1)); // kind = regular file
    let HostResult::Bytes(ref list_raw) = ri[5] else {
        panic!("expected bytes list");
    };
    assert_eq!(decode_framed_entries(list_raw), vec![b"mv.txt".to_vec()]);
    assert_eq!(ri[6], HostResult::Bytes(b"hello-fs".to_vec()));
    assert!(matches!(ri[7], HostResult::Sum { tag: 0, ref fields, .. } if fields.is_empty()));
    assert!(matches!(ri[8], HostResult::Sum { tag: 0, ref fields, .. } if fields.is_empty()));
    assert!(matches!(ri[9], HostResult::Sum { tag: 0, ref fields, .. } if fields.is_empty()));

    // 2. Adversarial escape & invalid-flag checks across OsHost + LLVM + RecordingHost
    let adv_src = r#"(program [fs] ((%r (cap fs_root)) (%path bytes) (%flags i64)) -> ((cap fs_root) bool i64 (sum () ((cap file) i64)))
  ((%r1 %sum) (bedrock fs_open %r %path %flags))
  ((%ok %code %fcs)
    (match %sum
      (arm 0 (%f)
        (%cs (bedrock fs_close %f))
        (%bt (const bool true))
        (%z (const i64 0))
        (results %bt %z %cs))
      (arm 1 (%err)
        (%ff (const bool false))
        (%noks (inject (sum () ((cap file) i64)) 0))
        (results %ff %err %noks))))
  (results %r1 %ok %code %fcs))"#;
    let adv_prog = compile_src(adv_src);
    let adv_img = compile_to_bytecode(&adv_prog);
    let adv_exec = adv_img.to_exec_bytes();
    let adv_xip = XipImage::validate(&adv_exec, ALL_EFFECTS).unwrap();
    let mut ra = MapResolver::default();
    ra.insert(&adv_prog);
    let adv_elf = assert_llvm_invariants(&dir, "fs_adversarial", &adv_prog, &ra);

    let escapes: Vec<(&[u8], i64)> = vec![
        (b"../outside_secret/secret.txt", FS_O_READ),
        (b"/etc/passwd", FS_O_READ),
        (b"link_file", FS_O_READ),
        (b"link_dir/secret.txt", FS_O_READ),
        (b"bad\0name", FS_O_READ),
        (b"nope.txt", 0),
        (b"nope.txt", 64),
    ];
    for (p, fl) in &escapes {
        let args = vec![
            HostArg::Cap(ResourceId::FsRoot),
            HostArg::Bytes(p.to_vec()),
            HostArg::I64(*fl),
        ];

        let mut h_oi = OsHost::with_fs_root(&root_dir);
        let r_oi = exec_with_resolver(&adv_prog, args.clone(), &mut h_oi, &ra, 10_000).unwrap();
        let mut h_ob = OsHost::with_fs_root(&root_dir);
        let r_ob = vm_exec(&adv_img, args.clone(), &mut h_ob, &ra, 10_000).unwrap();
        let (elf_out, _) = run_elf(
            &adv_elf,
            &args,
            &[("BINARIC_FS_ROOT", root_dir.to_str().unwrap())],
        );
        assert_eq!(
            r_oi[1],
            HostResult::Bool(false),
            "escape succeeded for {p:?}"
        );
        assert_ne!(r_oi[2], HostResult::I64(0));
        assert_eq!(r_ob, r_oi);
        assert_eq!(elf_out, expected_cli_lines(&r_oi));

        // Virtual host also blocks escapes cleanly across Interp/BIRC/Embed!
        let mut h_vi = RecordingHost::default();
        h_vi.vfs_symlinks.insert("link_file".to_string());
        h_vi.vfs_symlinks.insert("link_dir".to_string());
        let r_vi = exec_with_resolver(&adv_prog, args.clone(), &mut h_vi, &ra, 10_000).unwrap();
        let mut h_ve = RecordingEmbedBridge::default();
        h_ve.inner.vfs_symlinks.insert("link_file".to_string());
        h_ve.inner.vfs_symlinks.insert("link_dir".to_string());
        let e_args: Vec<_> = args.iter().map(to_embed_arg).collect();
        let mut scr: VmScratch<128, 2048> = VmScratch::new();
        let eo = embed_vm_exec(
            &adv_xip,
            &e_args,
            &mut h_ve,
            &SliceResolver(&[]),
            &mut scr,
            50_000,
        )
        .unwrap();
        let r_ve = binaric::embed_demo::embed_outputs_to_host(&adv_xip, &eo).unwrap();
        assert_eq!(r_vi[1], HostResult::Bool(false));
        assert_eq!(r_vi, r_ve);
    }

    assert_eq!(
        std::fs::read(outside_dir.join("secret.txt")).unwrap(),
        b"top-secret"
    );
}

#[test]
fn v06b_net_tcp_udp_dns_and_attenuation_four_way() {
    let dir = TempDir::new("net_tier1");

    // 1. Real DNS resolve ("127.0.0.1") + Virtual 4-way
    let dns_src = r#"(program [net] ((%d (cap dns)) (%name bytes)) -> ((cap dns) bool bytes i64)
  ((%d1 %ok %addrs %err) (bedrock net_resolve %d %name))
  (results %d1 %ok %addrs %err))"#;
    let dns_prog = compile_src(dns_src);
    let dns_img = compile_to_bytecode(&dns_prog);
    let dns_exec = dns_img.to_exec_bytes();
    let dns_xip = XipImage::validate(&dns_exec, ALL_EFFECTS).unwrap();
    let mut rd = MapResolver::default();
    rd.insert(&dns_prog);
    let dns_elf = assert_llvm_invariants(&dir, "net_resolve", &dns_prog, &rd);

    let dns_args = vec![
        HostArg::Cap(ResourceId::Dns),
        HostArg::Bytes(b"127.0.0.1".to_vec()),
    ];
    let mut hos_di = OsHost::new();
    let r_di = exec_with_resolver(&dns_prog, dns_args.clone(), &mut hos_di, &rd, 10_000).unwrap();
    let mut hos_db = OsHost::new();
    let r_db = vm_exec(&dns_img, dns_args.clone(), &mut hos_db, &rd, 10_000).unwrap();
    let (dns_lines, _) = run_elf(&dns_elf, &dns_args, &[]);
    assert_eq!(r_di, r_db);
    assert_eq!(dns_lines, expected_cli_lines(&r_di));
    assert_eq!(r_di[1], HostResult::Bool(true));
    let HostResult::Bytes(ref addrs_raw) = r_di[2] else {
        panic!("expected bytes");
    };
    assert_eq!(
        decode_framed_entries(addrs_raw),
        vec![b"127.0.0.1".to_vec()]
    );

    let mut hv_di = RecordingHost::default();
    hv_di
        .dns_records
        .insert("127.0.0.1".to_string(), vec!["127.0.0.1".to_string()]);
    let rv_di = exec_with_resolver(&dns_prog, dns_args.clone(), &mut hv_di, &rd, 10_000).unwrap();
    let mut hv_de = RecordingEmbedBridge::default();
    hv_de
        .inner
        .dns_records
        .insert("127.0.0.1".to_string(), vec!["127.0.0.1".to_string()]);
    let mut scr: VmScratch<128, 2048> = VmScratch::new();
    let e_args: Vec<_> = dns_args.iter().map(to_embed_arg).collect();
    let eo = embed_vm_exec(
        &dns_xip,
        &e_args,
        &mut hv_de,
        &SliceResolver(&[]),
        &mut scr,
        50_000,
    )
    .unwrap();
    let rv_de = binaric::embed_demo::embed_outputs_to_host(&dns_xip, &eo).unwrap();
    assert_eq!(rv_di, r_di);
    assert_eq!(rv_de, r_di);

    // 2a. TCP attenuation: net_listen -> net_restrict(port:1) -> denied net_scoped_connect (EACCES=13)
    let tcp_atten_src = r#"(program [net] ((%n (cap net))) -> ((cap net) i64 (sum () ((cap conn) i64)) (sum () ((cap net_scoped) i64)) (sum () ((cap listener) i64)))
  (%host (const bytes #x"3132372e302e302e31"))
  (%p0 (const i64 0))
  ((%n1 %lsum) (bedrock net_listen %n %host %p0))
  ((%n2 %d_err %csu %csb %csl)
    (match %lsum
      (arm 0 (%listener %bport)
        (%bad_pol (const bytes #x"686f73743a3132372e302e302e313b706f72743a31"))
        ((%n3 %r_bad) (bedrock net_restrict %n1 %bad_pol))
        ((%ce %c_unexp_sum %scs)
          (match %r_bad
            (arm 0 (%s_bad)
              ((%s_bad1 %c_bad) (bedrock net_scoped_connect %s_bad %host %bport))
              ((%ce0 %c_unexp)
                (match %c_bad
                  (arm 0 (%c_unexpected)
                    (%csu0 (bedrock conn_close %c_unexpected))
                    (%neg (const i64 -1))
                    (results %neg %csu0))
                  (arm 1 (%err13)
                    (%nok_c (inject (sum () ((cap conn) i64)) 0))
                    (results %err13 %nok_c))))
              (%scs0 (bedrock net_scoped_close %s_bad1))
              (results %ce0 %c_unexp %scs0))
            (arm 1 (%pe)
              (%nok_c (inject (sum () ((cap conn) i64)) 0))
              (%nok_s (inject (sum () ((cap net_scoped) i64)) 0))
              (results %pe %nok_c %nok_s))))
        (%lc (bedrock listener_close %listener))
        (results %n3 %ce %c_unexp_sum %scs %lc))
      (arm 1 (%le)
        (%nok_c (inject (sum () ((cap conn) i64)) 0))
        (%nok_s (inject (sum () ((cap net_scoped) i64)) 0))
        (%nok_l (inject (sum () ((cap listener) i64)) 0))
        (results %n1 %le %nok_c %nok_s %nok_l))))
  (results %n2 %d_err %csu %csb %csl))"#;
    let atten_prog = compile_src(tcp_atten_src);
    let atten_img = compile_to_bytecode(&atten_prog);
    let atten_exec = atten_img.to_exec_bytes();
    let atten_xip = XipImage::validate(&atten_exec, ALL_EFFECTS).unwrap();
    let mut r_at = MapResolver::default();
    r_at.insert(&atten_prog);
    let atten_elf = assert_llvm_invariants(&dir, "net_tcp_attenuation", &atten_prog, &r_at);

    let mut hv_ai = RecordingHost::default();
    let rv_ai = exec_with_resolver(
        &atten_prog,
        vec![HostArg::Cap(ResourceId::Net)],
        &mut hv_ai,
        &r_at,
        20_000,
    )
    .unwrap();
    let mut hv_ae = RecordingEmbedBridge::default();
    let mut scr_a: VmScratch<128, 2048> = VmScratch::new();
    let eo_a = embed_vm_exec(
        &atten_xip,
        &[EmbedHostArg::Cap(EmbedResourceId::Net)],
        &mut hv_ae,
        &SliceResolver(&[]),
        &mut scr_a,
        50_000,
    )
    .unwrap();
    assert_eq!(
        binaric::embed_demo::embed_outputs_to_host(&atten_xip, &eo_a).unwrap(),
        rv_ai
    );
    let mut hos_ai = OsHost::new();
    let ro_ai = exec_with_resolver(
        &atten_prog,
        vec![HostArg::Cap(ResourceId::Net)],
        &mut hos_ai,
        &r_at,
        20_000,
    )
    .unwrap();
    let mut hos_ab = OsHost::new();
    let ro_ab = vm_exec(
        &atten_img,
        vec![HostArg::Cap(ResourceId::Net)],
        &mut hos_ab,
        &r_at,
        20_000,
    )
    .unwrap();
    let (atten_lines, _) = run_elf(&atten_elf, &[HostArg::Cap(ResourceId::Net)], &[]);
    assert_eq!(ro_ai, rv_ai);
    assert_eq!(ro_ab, rv_ai);
    assert_eq!(atten_lines, expected_cli_lines(&ro_ai));
    assert_eq!(ro_ai[1], HostResult::I64(13)); // EACCES!

    // 2b. TCP scoped loopback echo: net_listen -> net_restrict(bound_port) -> net_scoped_connect -> net_accept -> write/read ping/pong -> close all
    let tcp_src = r#"(program [net] ((%n (cap net))) -> ((cap net) bool bytes bytes (sum () ((cap conn) i64)) (sum (i64) ((cap conn) i64)) (sum () ((cap listener) i64)) (sum () ((cap net_scoped) i64)))
  (%host (const bytes #x"3132372e302e302e31"))
  (%p0 (const i64 0))
  ((%n1 %lsum) (bedrock net_listen %n %host %p0))
  ((%n2 %ok_all %got_ping %got_pong %cs_cli %cs_srv %cs_lis %cs_s)
    (match %lsum
      (arm 0 (%listener %bport)
        (%p_s (prim i64_to_str %bport))
        (%pref (const str "host:127.0.0.1;port:"))
        (%pol_str (prim str_concat %pref %p_s))
        (%good_pol (prim str_as_bytes %pol_str))
        ((%n4 %r_good) (bedrock net_restrict %n1 %good_pol))
        ((%c_sum %css2)
          (match %r_good
            (arm 0 (%s_ok)
              ((%s_ok1 %c_sum0) (bedrock net_scoped_connect %s_ok %host %bport))
              (%scs2 (bedrock net_scoped_close %s_ok1))
              (results %c_sum0 %scs2))
            (arm 1 (%ge)
              (%err_c (inject (sum ((cap conn)) (i64)) 1 %ge))
              (%nok_s4 (inject (sum () ((cap net_scoped) i64)) 0))
              (results %err_c %nok_s4))))
        ((%l2 %ok_io %sping %spong %csc %css)
          (match %c_sum
            (arm 0 (%cli)
              ((%la %acc_sum) (bedrock net_accept %listener))
              ((%ok_rw %pi %po %ac1 %ac2)
                (match %acc_sum
                  (arm 0 (%srv)
                    (%bping (const bytes #x"70696e67"))
                    (%bpong (const bytes #x"706f6e67"))
                    ((%cli1 %w1 %_wn1) (bedrock conn_write %cli %bping))
                    (%m16 (const i64 16))
                    ((%cli_end %srv_end %ok_rw %got1 %got2)
                      (if %w1
                        (then
                          ((%srv1 %r1 %g1 %_re1) (bedrock conn_read %srv %m16))
                          ((%srv2 %w2 %_wn2) (bedrock conn_write %srv1 %bpong))
                          ((%cli2 %ok_c %g2)
                            (if %w2
                              (then
                                ((%cli_r %r2 %g2_in %_re2) (bedrock conn_read %cli1 %m16))
                                (%a_in (prim and %r1 %r2))
                                (results %cli_r %a_in %g2_in))
                              (else
                                (%ff_in (const bool false))
                                (%emp_in (const bytes #x""))
                                (results %cli1 %ff_in %emp_in))))
                          (results %cli2 %srv2 %ok_c %g1 %g2))
                        (else
                          (%ff_o (const bool false))
                          (%emp_o (const bytes #x""))
                          (results %cli1 %srv %ff_o %emp_o %emp_o))))
                    (%cc1 (bedrock conn_close %cli_end))
                    (%cc2_raw (bedrock conn_close %srv_end))
                    (%cc2
                      (match %cc2_raw
                        (arm 0 ()
                          (%ok2 (inject (sum (i64) ((cap conn) i64)) 0 %p0))
                          (results %ok2))
                        (arm 1 (%c_e %e_c)
                          (%er2 (inject (sum (i64) ((cap conn) i64)) 1 %c_e %e_c))
                          (results %er2))))
                    (results %ok_rw %got1 %got2 %cc1 %cc2))
                  (arm 1 (%_ae)
                    (%cc3 (bedrock conn_close %cli))
                    (%nok_c2 (inject (sum (i64) ((cap conn) i64)) 0 %p0))
                    (%ff (const bool false))
                    (%emp (const bytes #x""))
                    (results %ff %emp %emp %cc3 %nok_c2))))
              (results %la %ok_rw %pi %po %ac1 %ac2))
            (arm 1 (%_ce)
              (%nok_c3a (inject (sum () ((cap conn) i64)) 0))
              (%nok_c3b (inject (sum (i64) ((cap conn) i64)) 0 %p0))
              (%ff (const bool false))
              (%emp (const bytes #x""))
              (results %listener %ff %emp %emp %nok_c3a %nok_c3b))))
        (%csl (bedrock listener_close %l2))
        (results %n4 %ok_io %sping %spong %csc %css %csl %css2))
      (arm 1 (%_le)
        (%ff (const bool false))
        (%emp (const bytes #x""))
        (%nok_c5a (inject (sum () ((cap conn) i64)) 0))
        (%nok_c5b (inject (sum (i64) ((cap conn) i64)) 0 %p0))
        (%nok_l5 (inject (sum () ((cap listener) i64)) 0))
        (%nok_s5 (inject (sum () ((cap net_scoped) i64)) 0))
        (results %n1 %ff %emp %emp %nok_c5a %nok_c5b %nok_l5 %nok_s5))))
  (results %n2 %ok_all %got_ping %got_pong %cs_cli %cs_srv %cs_lis %cs_s))"#;
    let tcp_prog = compile_src(tcp_src);
    let tcp_img = compile_to_bytecode(&tcp_prog);
    let tcp_exec = tcp_img.to_exec_bytes();
    let tcp_xip = XipImage::validate(&tcp_exec, ALL_EFFECTS).unwrap();
    let mut rt = MapResolver::default();
    rt.insert(&tcp_prog);
    let tcp_elf = assert_llvm_invariants(&dir, "net_tcp_echo", &tcp_prog, &rt);

    // 4-way virtual TCP
    let mut h_vi = RecordingHost::default();
    let rv_ti = exec_with_resolver(
        &tcp_prog,
        vec![HostArg::Cap(ResourceId::Net)],
        &mut h_vi,
        &rt,
        50_000,
    )
    .unwrap();
    let mut h_vb = RecordingHost::default();
    let rv_tb = vm_exec(
        &tcp_img,
        vec![HostArg::Cap(ResourceId::Net)],
        &mut h_vb,
        &rt,
        50_000,
    )
    .unwrap();
    assert_eq!(rv_ti, rv_tb);
    let mut h_ve = RecordingEmbedBridge::default();
    let mut scr_tcp: VmScratch<128, 4096> = VmScratch::new();
    let e_tcp = embed_vm_exec(
        &tcp_xip,
        &[EmbedHostArg::Cap(EmbedResourceId::Net)],
        &mut h_ve,
        &SliceResolver(&[]),
        &mut scr_tcp,
        50_000,
    )
    .unwrap();
    let rv_te = binaric::embed_demo::embed_outputs_to_host(&tcp_xip, &e_tcp).unwrap();
    assert_eq!(rv_ti, rv_te);

    // Real OS loopback TCP (OsHost Interp + BIRC + Native LLVM)
    let mut hos_ti = OsHost::new();
    let ro_ti = exec_with_resolver(
        &tcp_prog,
        vec![HostArg::Cap(ResourceId::Net)],
        &mut hos_ti,
        &rt,
        50_000,
    )
    .unwrap();
    let mut hos_tb = OsHost::new();
    let ro_tb = vm_exec(
        &tcp_img,
        vec![HostArg::Cap(ResourceId::Net)],
        &mut hos_tb,
        &rt,
        50_000,
    )
    .unwrap();
    let (tcp_lines, _) = run_elf(&tcp_elf, &[HostArg::Cap(ResourceId::Net)], &[]);
    assert_eq!(ro_ti, rv_ti);
    assert_eq!(ro_tb, rv_ti);
    assert_eq!(tcp_lines, expected_cli_lines(&ro_ti));
    assert_eq!(ro_ti[0], HostResult::Cap(ResourceId::Net));
    assert_eq!(ro_ti[1], HostResult::Bool(true));
    assert_eq!(ro_ti[2], HostResult::Bytes(b"ping".to_vec()));
    assert_eq!(ro_ti[3], HostResult::Bytes(b"pong".to_vec()));
    assert!(matches!(ro_ti[4], HostResult::Sum { tag: 0, ref fields, .. } if fields.is_empty()));
    assert!(
        matches!(ro_ti[5], HostResult::Sum { tag: 0, ref fields, .. } if fields == &vec![HostResult::I64(0)])
    );
    assert!(matches!(ro_ti[6], HostResult::Sum { tag: 0, ref fields, .. } if fields.is_empty()));
    assert!(matches!(ro_ti[7], HostResult::Sum { tag: 0, ref fields, .. } if fields.is_empty()));

    // 3. Real OS Loopback UDP + 4-way Virtual UDP
    let udp_src = r#"(program [net] ((%n (cap net)) (%port i64)) -> ((cap net) bool i64 bytes bytes i64 i64)
  (%h (const bytes #x"3132372e302e302e31"))
  (%msg (const bytes #x"68692d756470"))
  ((%n1 %sok %sn) (bedrock udp_send %n %h %port %msg))
  (%bp (const i64 0))
  (%ml (const i64 64))
  (%tmo (const i64 2000))
  ((%n2 %rok %data %peer %pport %rerr) (bedrock udp_recv %n1 %h %bp %ml %tmo))
  (%ok (prim and %sok %rok))
  (results %n2 %ok %sn %data %peer %pport %rerr))"#;
    let udp_prog = compile_src(udp_src);
    let udp_img = compile_to_bytecode(&udp_prog);
    let udp_exec = udp_img.to_exec_bytes();
    let udp_xip = XipImage::validate(&udp_exec, ALL_EFFECTS).unwrap();
    let mut ru = MapResolver::default();
    ru.insert(&udp_prog);
    let udp_elf = assert_llvm_invariants(&dir, "net_udp_echo", &udp_prog, &ru);

    // Virtual 4-way UDP
    let mut h_ui = RecordingHost {
        udp_loopback: true,
        ..Default::default()
    };
    h_ui.udp_inbox
        .push_back((b"hi-udp".to_vec(), "127.0.0.1".to_string(), 4444));
    let rv_ui = exec_with_resolver(
        &udp_prog,
        vec![HostArg::Cap(ResourceId::Net), HostArg::I64(4444)],
        &mut h_ui,
        &ru,
        10_000,
    )
    .unwrap();
    let mut h_ub = RecordingHost {
        udp_loopback: true,
        ..Default::default()
    };
    h_ub.udp_inbox
        .push_back((b"hi-udp".to_vec(), "127.0.0.1".to_string(), 4444));
    let rv_ub = vm_exec(
        &udp_img,
        vec![HostArg::Cap(ResourceId::Net), HostArg::I64(4444)],
        &mut h_ub,
        &ru,
        10_000,
    )
    .unwrap();
    let mut h_ue = RecordingEmbedBridge::default();
    h_ue.inner.udp_loopback = true;
    h_ue.inner
        .udp_inbox
        .push_back((b"hi-udp".to_vec(), "127.0.0.1".to_string(), 4444));
    let mut scr_u: VmScratch<128, 2048> = VmScratch::new();
    let eo_u = embed_vm_exec(
        &udp_xip,
        &[
            EmbedHostArg::Cap(EmbedResourceId::Net),
            EmbedHostArg::I64(4444),
        ],
        &mut h_ue,
        &SliceResolver(&[]),
        &mut scr_u,
        50_000,
    )
    .unwrap();
    let rv_ue = binaric::embed_demo::embed_outputs_to_host(&udp_xip, &eo_u).unwrap();
    assert_eq!(rv_ui, rv_ub);
    assert_eq!(rv_ui, rv_ue);
    assert_eq!(
        h_ui.udp_sent,
        vec![("127.0.0.1".to_string(), 4444, b"hi-udp".to_vec())]
    );
    assert_eq!(
        rv_ui,
        vec![
            HostResult::Cap(ResourceId::Net),
            HostResult::Bool(true),
            HostResult::I64(6),
            HostResult::Bytes(b"hi-udp".to_vec()),
            HostResult::Bytes(b"127.0.0.1".to_vec()),
            HostResult::I64(4444),
            HostResult::I64(0),
        ]
    );

    // Real OS UDP echo server for OsHost (Interp + BIRC) and LLVM ELF
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let echo_port = sock.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        let mut buf = [0u8; 256];
        for _ in 0..3 {
            let (n, peer) = sock.recv_from(&mut buf).unwrap();
            let mut reply = b"echo:".to_vec();
            reply.extend_from_slice(&buf[..n]);
            sock.send_to(&reply, peer).unwrap();
        }
    });

    let udp_args = vec![
        HostArg::Cap(ResourceId::Net),
        HostArg::I64(i64::from(echo_port)),
    ];
    let mut hos_ui = OsHost::new();
    let ro_ui = exec_with_resolver(&udp_prog, udp_args.clone(), &mut hos_ui, &ru, 10_000).unwrap();
    let mut hos_ub = OsHost::new();
    let ro_ub = vm_exec(&udp_img, udp_args.clone(), &mut hos_ub, &ru, 10_000).unwrap();
    let (udp_lines, _) = run_elf(&udp_elf, &udp_args, &[]);
    handle.join().unwrap();

    let expected_udp = vec![
        HostResult::Cap(ResourceId::Net),
        HostResult::Bool(true),
        HostResult::I64(6),
        HostResult::Bytes(b"echo:hi-udp".to_vec()),
        HostResult::Bytes(b"127.0.0.1".to_vec()),
        HostResult::I64(i64::from(echo_port)),
        HostResult::I64(0),
    ];
    assert_eq!(ro_ui, expected_udp);
    assert_eq!(ro_ub, expected_udp);
    assert_eq!(udp_lines, expected_cli_lines(&ro_ui));
}
