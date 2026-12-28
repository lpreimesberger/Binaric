// Copyright (c) 2026 Creative Artistic Technology Camp

//! v0.18: per-iteration `theta` arena reclamation in the native LLVM backend (Decision 12).
//! Allocating `theta` loops run in constant memory instead of leaking into `g_main_arena` or a
//! worker thread's arena across iterations. These tests pin three things:
//!
//! 1. the emitted C shim stays strict-C99 warning-free (`clang -c -O2 -std=c99 -Wall -Wextra
//!    -Werror`) for allocating scalar-state, pointer-state and nested `theta` loops, with and
//!    without crypto;
//! 2. correctness parity across interp, BIRC and native ELF for `theta` loops carrying
//!    `Bytes`/`Str`/`Buf`/`Sum` state (including nested loops and a loop inside a `spawn`ed
//!    worker);
//! 3. a bounded-memory proof: a native ELF whose `theta` runs 200,000 iterations allocating
//!    at least 1 KiB per iteration (at least 200 MiB if unleaked) stays well under 32 MiB
//!    peak RSS, for both the scalar fast path and the pointer-state ping-pong path.

use binaric::bytecode::{compile_to_bytecode, vm_exec};
use binaric::hash::{canonicalize_and_hash, CommittedProgram};
use binaric::interp::{
    exec_with_resolver, EmptyResolver, HostArg, HostEnv, HostResult, RecordingHost,
    SubgraphResolver,
};
use binaric::ir::{ResourceId, SubgraphHash};
use binaric::llvm::{compile_to_native, emit_c_runtime_shim, emit_c_runtime_shim_with_crypto};
use binaric::sexpr::parse_program;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

const FUEL: u64 = 1_000_000;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("binaric_p33_{label}_{}_{id}", std::process::id()));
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
    fn insert(&mut self, prog: &CommittedProgram) -> SubgraphHash {
        let h = SubgraphHash(prog.hash);
        self.map.insert(h, prog.clone());
        h
    }
}

impl SubgraphResolver for MapResolver {
    fn resolve(
        &self,
        hash: SubgraphHash,
    ) -> Result<CommittedProgram, binaric::interp::InterpError> {
        self.map.get(&hash).cloned().ok_or_else(|| {
            binaric::interp::InterpError::RuntimeError(format!("unresolved #{}", hash.to_hex()))
        })
    }
}

fn commit(src: &str) -> CommittedProgram {
    let prog = parse_program(src).unwrap_or_else(|e| panic!("parse failed: {e}\n{src}"));
    canonicalize_and_hash(&prog).unwrap_or_else(|e| panic!("check failed: {e}\n{src}"))
}

fn check_shim_c99(dir: &TempDir, name: &str, prog: &CommittedProgram, with_crypto: bool) {
    let c_path = dir.path.join(format!("{name}.c"));
    let o_path = dir.path.join(format!("{name}.o"));
    let c_src = if with_crypto {
        emit_c_runtime_shim_with_crypto(prog, true)
    } else {
        emit_c_runtime_shim(prog)
    };
    std::fs::write(&c_path, c_src).unwrap();
    let mut cmd = Command::new("clang");
    cmd.args(["-c", "-O2", "-std=c99", "-Wall", "-Wextra", "-Werror"]);
    cmd.arg(&c_path).arg("-o").arg(&o_path);
    let out = cmd.output().expect("invoke clang");
    assert!(
        out.status.success() && out.stderr.is_empty(),
        "{name} (crypto={with_crypto}): C99 shim warning/error:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

struct Pure;

impl HostEnv for Pure {
    fn stdout_write(&mut self, _msg: &str) {}
}

fn recording() -> Box<dyn HostEnv> {
    Box::new(RecordingHost::default())
}

/// Runs `prog` on interp, BIRC and native ELF; asserts all three agree (and that the native
/// CLI prints exactly the interp results) and returns the interpreter's results.
fn three_way(
    dir: &TempDir,
    label: &str,
    prog: &CommittedProgram,
    resolver: &dyn SubgraphResolver,
    args: &[HostArg],
    native_args: &[&str],
    make_host: &dyn Fn() -> Box<dyn HostEnv>,
) -> Vec<HostResult> {
    let r_interp = exec_with_resolver(prog, args.to_vec(), &mut *make_host(), resolver, FUEL)
        .unwrap_or_else(|e| panic!("{label} interp failed: {e}"));

    let image = compile_to_bytecode(prog);
    let r_birc = vm_exec(&image, args.to_vec(), &mut *make_host(), resolver, FUEL)
        .unwrap_or_else(|e| panic!("{label} birc failed: {e}"));
    assert_eq!(r_interp, r_birc, "{label}: interp != birc");

    let bin = dir.path.join(label);
    compile_to_native(prog, resolver, &bin)
        .unwrap_or_else(|e| panic!("{label} compile_to_native failed: {e}"));
    let out = Command::new(&bin)
        .args(native_args)
        .output()
        .unwrap_or_else(|e| panic!("{label} run native failed: {e}"));
    assert!(
        out.status.success(),
        "{label} native exited non-zero:\nstderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lines: Vec<&str> = std::str::from_utf8(&out.stdout).unwrap().lines().collect();
    let expected = expected_cli_stdout_lines(&[], &r_interp);
    assert_eq!(lines, expected, "{label}: native stdout mismatch");

    r_interp
}

fn res_cli_name(r: ResourceId) -> String {
    r.name().into_owned()
}

fn format_bytes_hex(bytes: &[u8]) -> String {
    let mut s = String::from("#x\"");
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s.push('"');
    s
}

fn format_sum_field_like_c_shim(r: &HostResult) -> String {
    match r {
        HostResult::I64(v) => v.to_string(),
        HostResult::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        HostResult::Str(s) => format!("{s:?}"),
        HostResult::Bytes(b) => format_bytes_hex(b),
        HostResult::Cap(res) => format!("(cap {})", res_cli_name(res.clone())),
        HostResult::Sum { tag, fields, .. } => {
            if fields.is_empty() {
                format!("(sum {tag})")
            } else {
                let fs: Vec<String> = fields.iter().map(format_sum_field_like_c_shim).collect();
                format!("(sum {tag} {})", fs.join(" "))
            }
        }
    }
}

fn expected_cli_stdout_lines(stdout_lines: &[String], results: &[HostResult]) -> Vec<String> {
    let mut out = stdout_lines.to_vec();
    for r in results {
        match r {
            HostResult::I64(v) => out.push(v.to_string()),
            HostResult::Bool(b) => out.push(if *b { "true" } else { "false" }.to_string()),
            HostResult::Str(s) => out.push(s.clone()),
            HostResult::Bytes(b) => out.push(format_bytes_hex(b)),
            HostResult::Cap(_) => {}
            HostResult::Sum { .. } => out.push(format_sum_field_like_c_shim(r)),
        }
    }
    out
}

/// Reads `(VmHWM_bytes, is_zombie)` for `pid` from `/proc/<pid>/status`. `VmHWM` (peak
/// resident set) is only present while the process is *alive*; once it exits and becomes a
/// zombie the kernel drops the memory accounting fields, so we must sample before reaping.
#[cfg(not(windows))]
fn read_proc_status(pid: u32) -> Option<(Option<u64>, bool)> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let mut vmhwm = None;
    let mut is_zombie = false;
    for line in status.lines() {
        if line.starts_with("State:") {
            is_zombie = line.contains('Z');
        } else if let Some(rest) = line.strip_prefix("VmHWM:") {
            if let Ok(kb) = rest.trim().trim_end_matches(" kB").trim().parse::<u64>() {
                vmhwm = Some(kb * 1024);
            }
        }
    }
    Some((vmhwm, is_zombie))
}

/// Peak working set of `child`. Windows keeps it until the process handle is closed.
#[cfg(windows)]
fn peak_working_set(child: &std::process::Child) -> u64 {
    use std::os::windows::io::AsRawHandle;
    #[repr(C)]
    struct Counters {
        cb: u32,
        page_faults: u32,
        peak_working_set: usize,
        rest: [usize; 7],
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn K32GetProcessMemoryInfo(h: *mut std::ffi::c_void, out: *mut Counters, cb: u32) -> i32;
    }
    let cb = std::mem::size_of::<Counters>() as u32;
    let mut c = Counters {
        cb,
        page_faults: 0,
        peak_working_set: 0,
        rest: [0; 7],
    };
    // SAFETY: `child` owns the handle, and `c` is as large as `cb` says.
    let ok = unsafe { K32GetProcessMemoryInfo(child.as_raw_handle().cast(), &mut c, cb) };
    assert_ne!(ok, 0, "{}", std::io::Error::last_os_error());
    c.peak_working_set as u64
}

fn big_bytes(len: usize) -> String {
    let mut s = String::with_capacity(len * 2);
    for i in 0..len {
        s.push_str(if i % 2 == 0 { "ab" } else { "cd" });
    }
    s
}

/// Runs the compiled native ELF to completion while polling `/proc/<pid>/status` in a tight
/// loop, recording the peak `VmHWM` (which is only present while the process is *alive* — it
/// vanishes once the child becomes a zombie), then reads the pipes and reaps it. Returns
/// `(peak_bytes, stdout, stderr)`. The child's stdout/stderr are tiny (<64 KiB) so the pipe
/// buffers never fill and we won't deadlock polling here.
fn run_and_peak_rss(bin: &Path, args: &[&str]) -> (u64, Vec<u8>, Vec<u8>) {
    let mut child = Command::new(bin)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn native ELF");
    #[cfg_attr(windows, allow(unused_mut))]
    let mut peak: u64 = 0;
    #[cfg(not(windows))]
    while let Some((vmhwm, is_zombie)) = read_proc_status(child.id()) {
        if let Some(v) = vmhwm {
            peak = peak.max(v);
        }
        if is_zombie {
            break;
        }
        std::hint::spin_loop();
    }
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    {
        let mut so = child.stdout.take().unwrap();
        let mut se = child.stderr.take().unwrap();
        so.read_to_end(&mut stdout).expect("read native stdout");
        se.read_to_end(&mut stderr).expect("read native stderr");
    }
    let status = child.wait().expect("reap native ELF");
    #[cfg(windows)]
    let peak = peak.max(peak_working_set(&child));
    assert!(
        status.success(),
        "native ELF exited non-zero:\nstderr: {}",
        String::from_utf8_lossy(&stderr)
    );
    (peak, stdout, stderr)
}

// ---------------------------------------------------------------------------------------------
// 1. strict C99 shim emission
// ---------------------------------------------------------------------------------------------

#[test]
fn allocating_theta_shims_are_strict_c99_warning_free() {
    let dir = TempDir::new("c99");

    // Scalar-state allocating theta (fast path).
    let scalar = commit(
        r#"(program [] ((%n i64)) -> (i64 i64)
  (%z (const i64 0))
  (%one (const i64 1))
  (%big (const bytes #x"6162"))
  ((%acc_f %i_f %_lim_f)
    (theta ((%acc i64 %z) (%i i64 %z) (%lim i64 %n))
      (%tmp (prim bytes_concat %big %big))
      (%l (prim bytes_len %tmp))
      (%na (prim add %acc %l))
      (%ni (prim add %i %one))
      (%cont (prim lt %ni %lim))
      (results %cont %na %ni %lim)))
  (results %acc_f %i_f))"#,
    );

    // Pointer-state allocating theta (ping-pong path).
    let pointer = commit(
        r#"(program [] () -> (bytes str)
  (%z (const i64 0))
  (%seed (const bytes #x"6162"))
  (%s0 (const str "n0"))
  ((%b_f %s_f %_i_f)
    (theta ((%b bytes %seed) (%s str %s0) (%i i64 %z))
      (%one (const i64 1))
      (%lim (const i64 5))
      (%tmp (prim bytes_concat %b %b))
      ((%ok %sliced) (prim bytes_slice %tmp %z %one))
      (%num (prim i64_to_str %i))
      (%ni (prim add %i %one))
      (%cont (prim lt %ni %lim))
      (results %cont %sliced %num %ni)))
  (results %b_f %s_f))"#,
    );

    // Nested allocating thetas.
    let nested = commit(
        r#"(program [] () -> (bytes i64)
  (%z (const i64 0))
  (%seed (const bytes #x""))
  ((%ob_f %oi_f)
    (theta ((%ob bytes %seed) (%oi i64 %z))
      (%one (const i64 1))
      (%lim (const i64 3))
      (%unit (const bytes #x"61"))
      (%empty2 (const bytes #x""))
      (%z2 (const i64 0))
      ((%ib_f %_ii_f)
        (theta ((%ib bytes %empty2) (%ii i64 %z2))
          (%one2 (const i64 1))
          (%lim2 (const i64 3))
          (%unit2 (const bytes #x"61"))
          (%ib2 (prim bytes_concat %ib %unit2))
          (%ii2 (prim add %ii %one2))
          (%icont (prim lt %ii2 %lim2))
          (results %icont %ib2 %ii2)))
      (%ob2 (prim bytes_concat %ob %ib_f))
      (%oi2 (prim add %oi %one))
      (%ocont (prim lt %oi2 %lim))
      (results %ocont %ob2 %oi2)))
  (results %ob_f %oi_f))"#,
    );

    for with_crypto in [false, true] {
        check_shim_c99(&dir, "scalar_alloc", &scalar, with_crypto);
        check_shim_c99(&dir, "pointer_alloc", &pointer, with_crypto);
        check_shim_c99(&dir, "nested_alloc", &nested, with_crypto);
    }
}

// ---------------------------------------------------------------------------------------------
// 2. correctness parity
// ---------------------------------------------------------------------------------------------

#[test]
fn bytes_and_str_state_theta_matches_all_backends() {
    let dir = TempDir::new("bytes_str");
    let prog = commit(
        r#"(program [] () -> (bytes str)
  (%z (const i64 0))
  (%seed (const bytes #x"6162"))
  (%s0 (const str "n0"))
  ((%b_f %s_f %_i_f)
    (theta ((%b bytes %seed) (%s str %s0) (%i i64 %z))
      (%one (const i64 1))
      (%lim (const i64 5))
      (%tmp (prim bytes_concat %b %b))
      ((%ok %sliced) (prim bytes_slice %tmp %z %one))
      (%num (prim i64_to_str %i))
      (%ni (prim add %i %one))
      (%cont (prim lt %ni %lim))
      (results %cont %sliced %num %ni)))
  (results %b_f %s_f))"#,
    );
    let res = three_way(&dir, "bytes_str", &prog, &EmptyResolver, &[], &[], &|| {
        Box::new(Pure)
    });
    assert_eq!(
        res,
        vec![
            HostResult::Bytes(b"a".to_vec()),
            HostResult::Str("4".into())
        ]
    );
}

#[test]
fn outer_buf_mutated_in_place_while_allocating_temps_matches_all_backends() {
    let dir = TempDir::new("buf_in_place");
    let prog = commit(
        r#"(program [] () -> (bytes i64 i64)
  (%z (const i64 0))
  (%data (const bytes #x"00010203"))
  (%b0 (prim buf_of_bytes %data))
  ((%b_f %i_f %acc_f)
    (theta ((%b buf %b0) (%i i64 %z) (%acc i64 %z))
      (%one (const i64 1))
      (%k3 (const i64 3))
      (%k255 (const i64 255))
      (%tseed (const bytes #x"6162"))
      (%tmp (prim bytes_concat %tseed %tseed))
      (%l (prim bytes_len %tmp))
      (%na (prim add %acc %l))
      ((%b_g %ok %x) (prim buf_get %b %i))
      (%x3 (prim mul %x %k3))
      (%x3m (prim bitand %x3 %k255))
      ((%b_s %ok2) (prim buf_set %b_g %i %x3m))
      (%ni (prim add %i %one))
      (%n (prim bytes_len %data))
      (%cont (prim lt %ni %n))
      (results %cont %b_s %ni %na)))
  (%out (prim buf_freeze %b_f))
  (results %out %i_f %acc_f))"#,
    );
    let res = three_way(
        &dir,
        "buf_in_place",
        &prog,
        &EmptyResolver,
        &[],
        &[],
        &|| Box::new(Pure),
    );
    assert_eq!(
        res,
        vec![
            HostResult::Bytes(vec![0x00, 0x03, 0x06, 0x09]),
            HostResult::I64(4),
            HostResult::I64(16),
        ]
    );
}

#[test]
fn copy_only_sum_state_theta_matches_all_backends() {
    let dir = TempDir::new("sum_copy");
    let prog = commit(
        r#"(program [] () -> ((sum (i64) (i64)) i64)
  (%z (const i64 0))
  (%s0 (inject (sum (i64) (i64)) 0 %z))
  ((%s_f %i_f)
    (theta ((%s (sum (i64) (i64)) %s0) (%i i64 %z))
      (%one (const i64 1))
      (%lim (const i64 5))
      (%s2 (inject (sum (i64) (i64)) 0 %i))
      (%ni (prim add %i %one))
      (%cont (prim lt %ni %lim))
      (results %cont %s2 %ni)))
  (results %s_f %i_f))"#,
    );
    let res = three_way(&dir, "sum_copy", &prog, &EmptyResolver, &[], &[], &|| {
        Box::new(Pure)
    });
    assert_eq!(res[1], HostResult::I64(5));
    match &res[0] {
        HostResult::Sum { tag, fields, .. } => {
            assert_eq!(*tag, 0);
            assert_eq!(fields, &[HostResult::I64(4)]);
        }
        other => panic!("expected sum, got {other:?}"),
    }
}

#[test]
fn sum_holding_bytes_and_cap_state_theta_matches_all_backends() {
    let dir = TempDir::new("sum_bytes_cap");
    let prog = commit(
        r#"(program [io] ((%out (cap stdout))) -> ((sum ((cap stdout) bytes) (bytes)) i64)
  (%z (const i64 0))
  (%empty (const bytes #x""))
  (%s0 (inject (sum ((cap stdout) bytes) (bytes)) 0 %out %empty))
  ((%s_f %i_f)
    (theta ((%s (sum ((cap stdout) bytes) (bytes)) %s0) (%i i64 %z))
      (%one (const i64 1))
      (%lim (const i64 4))
      (%big (const bytes #x"6162"))
      (%tmp (prim bytes_concat %big %big))
      (%s2
        (match %s
          (arm 0 (%c %_b)
            (%sr (inject (sum ((cap stdout) bytes) (bytes)) 0 %c %tmp))
            (results %sr))
          (arm 1 (%b2)
            (%sq (inject (sum ((cap stdout) bytes) (bytes)) 1 %b2))
            (results %sq))))
      (%ni (prim add %i %one))
      (%cont (prim lt %ni %lim))
      (results %cont %s2 %ni)))
  (results %s_f %i_f))"#,
    );
    let res = three_way(
        &dir,
        "sum_bytes_cap",
        &prog,
        &EmptyResolver,
        &[HostArg::Cap(ResourceId::Stdout)],
        &[],
        &|| Box::new(Pure),
    );
    assert_eq!(res[1], HostResult::I64(4));
    match &res[0] {
        HostResult::Sum { tag, fields, .. } => {
            assert_eq!(*tag, 0);
            assert_eq!(
                fields,
                &[
                    HostResult::Cap(ResourceId::Stdout),
                    HostResult::Bytes(b"abab".to_vec()),
                ]
            );
        }
        other => panic!("expected sum, got {other:?}"),
    }
}

#[test]
fn nested_theta_promotes_inner_results_outward_matches_all_backends() {
    let dir = TempDir::new("nested");
    let prog = commit(
        r#"(program [] () -> (bytes i64)
  (%z (const i64 0))
  (%seed (const bytes #x""))
  ((%ob_f %oi_f)
    (theta ((%ob bytes %seed) (%oi i64 %z))
      (%one (const i64 1))
      (%lim (const i64 3))
      (%unit (const bytes #x"61"))
      (%empty2 (const bytes #x""))
      (%z2 (const i64 0))
      ((%ib_f %_ii_f)
        (theta ((%ib bytes %empty2) (%ii i64 %z2))
          (%one2 (const i64 1))
          (%lim2 (const i64 3))
          (%unit2 (const bytes #x"61"))
          (%ib2 (prim bytes_concat %ib %unit2))
          (%ii2 (prim add %ii %one2))
          (%icont (prim lt %ii2 %lim2))
          (results %icont %ib2 %ii2)))
      (%ob2 (prim bytes_concat %ob %ib_f))
      (%oi2 (prim add %oi %one))
      (%ocont (prim lt %oi2 %lim))
      (results %ocont %ob2 %oi2)))
  (results %ob_f %oi_f))"#,
    );
    let res = three_way(&dir, "nested", &prog, &EmptyResolver, &[], &[], &|| {
        Box::new(Pure)
    });
    assert_eq!(
        res,
        vec![HostResult::Bytes(b"aaaaaaaaa".to_vec()), HostResult::I64(3)]
    );
}

#[test]
fn theta_inside_spawned_worker_matches_all_backends() {
    let dir = TempDir::new("spawn_worker");
    let mut resolver = MapResolver::default();

    // Worker: a loop that accumulates `Bytes` into loop state (pointer path), then sends the
    // final value over its channel.
    let worker_src = r#"(program [sched] ((%tx (cap tx)) (%iters i64)) -> ((cap tx))
  (%z (const i64 0))
  (%seed (const bytes #x""))
  ((%tx_f %_i_f %acc_bytes %_lim_f)
    (theta ((%t (cap tx) %tx) (%i i64 %z) (%acc bytes %seed) (%lim i64 %iters))
      (%one (const i64 1))
      (%big (const bytes #x"6162"))
      (%tmp (prim bytes_concat %acc %big))
      (%ni (prim add %i %one))
      (%cont (prim lt %ni %lim))
      (results %cont %t %ni %tmp %lim)))
  ((%tx1 %_sok %_se) (bedrock chan_send %tx_f %acc_bytes))
  (results %tx1))"#;
    let worker = commit(worker_src);
    let worker_h = resolver.insert(&worker);

    let root_src = format!(
        r#"(program [sched] ((%s (cap sched)) (%iters i64)) -> ((cap sched) bytes)
  ((%s1 %ch) (bedrock chan_new %s))
  ((%s_out %got)
    (match %ch
      (arm 0 (%tx %rx)
        ((%s2 %sp) (spawn #{worker_h} [sched] ((cap tx) i64) %s1 %tx %iters))
        ((%s3 %data)
          (match %sp
            (arm 0 ()
              ((%rx1 %_rok %d %_re) (bedrock chan_recv %rx))
              ((%_rc %_rce) (bedrock rx_close/2 %rx1))
              (results %s2 %d))
            (arm 1 (%tx_back %_iters_back %_e)
              ((%_tc %_tce) (bedrock tx_close/2 %tx_back))
              ((%_rc %_rce) (bedrock rx_close/2 %rx))
              (%empty (const bytes #x""))
              (results %s2 %empty))))
        (results %s3 %data))
      (arm 1 (%_e)
        (%empty (const bytes #x""))
        (results %s1 %empty))))
  (results %s_out %got))"#,
        worker_h = worker_h.to_hex()
    );
    let root = commit(&root_src);

    let res = three_way(
        &dir,
        "spawn_worker",
        &root,
        &resolver,
        &[HostArg::Cap(ResourceId::Sched), HostArg::I64(3)],
        &["3"],
        &recording,
    );
    assert_eq!(
        res,
        vec![
            HostResult::Cap(ResourceId::Sched),
            HostResult::Bytes(b"ababab".to_vec()),
        ]
    );
}

// ---------------------------------------------------------------------------------------------
// 3. bounded-memory proof
// ---------------------------------------------------------------------------------------------

const ITERS: &str = "200000";
const EXPECTED_ACC: &str = "409600000"; // 200000 * 2048 bytes
const PEAK_LIMIT: u64 = 32 * 1024 * 1024; // 32 MiB

#[test]
fn scalar_state_theta_runs_in_bounded_memory() {
    let dir = TempDir::new("bounded_scalar");
    let big = big_bytes(1024);
    let src = format!(
        r#"(program [] ((%iters i64)) -> (i64 i64)
  (%z (const i64 0))
  (%one (const i64 1))
  (%big (const bytes #x"{big}"))
  ((%acc_f %i_f %_lim_f)
    (theta ((%acc i64 %z) (%i i64 %z) (%lim i64 %iters))
      (%tmp (prim bytes_concat %big %big))
      (%l (prim bytes_len %tmp))
      (%na (prim add %acc %l))
      (%ni (prim add %i %one))
      (%cont (prim lt %ni %lim))
      (results %cont %na %ni %lim)))
  (results %acc_f %i_f))"#
    );
    let prog = commit(&src);

    // Correctness at a small count (interp/BIRC/native agree on the arithmetic).
    let small = three_way(
        &dir,
        "bounded_scalar_small",
        &prog,
        &EmptyResolver,
        &[HostArg::I64(5)],
        &["5"],
        &|| Box::new(Pure),
    );
    // 5 iterations * 2048 bytes per `bytes_concat(%big, %big)`.
    assert_eq!(small, vec![HostResult::I64(10240), HostResult::I64(5)]);

    let bin = dir.path.join("bounded_scalar");
    compile_to_native(&prog, &EmptyResolver, &bin).expect("compile bounded_scalar");
    let (peak, stdout, _stderr) = run_and_peak_rss(&bin, &[ITERS]);
    let lines: Vec<&str> = std::str::from_utf8(&stdout).unwrap().lines().collect();
    assert_eq!(lines[0], EXPECTED_ACC, "loop ran but produced wrong total");
    assert!(
        peak > 0,
        "failed to sample VmHWM before child became a zombie (peak = 0)"
    );
    assert!(
        peak < PEAK_LIMIT,
        "scalar-state theta leaked: peak RSS {peak} bytes >= {PEAK_LIMIT}"
    );
}

#[test]
fn pointer_state_theta_runs_in_bounded_memory() {
    let dir = TempDir::new("bounded_pointer");
    let big = big_bytes(1024);
    let src = format!(
        r#"(program [] ((%iters i64)) -> (i64 i64 bytes (sum (i64) (bytes)))
  (%z (const i64 0))
  (%one (const i64 1))
  (%k8 (const i64 8))
  (%big (const bytes #x"{big}"))
  (%empty (const bytes #x""))
  (%s0 (inject (sum (i64) (bytes)) 0 %z))
  ((%acc_f %i_f %small_f %sum_f %_lim_f)
    (theta ((%acc i64 %z) (%i i64 %z) (%small bytes %empty) (%s (sum (i64) (bytes)) %s0) (%lim i64 %iters))
      (%tmp (prim bytes_concat %big %big))
      (%l (prim bytes_len %tmp))
      (%na (prim add %acc %l))
      ((%ok %small2) (prim bytes_slice %tmp %z %k8))
      (%s2 (inject (sum (i64) (bytes)) 0 %i))
      (%ni (prim add %i %one))
      (%cont (prim lt %ni %lim))
      (results %cont %na %ni %small2 %s2 %lim)))
  (results %acc_f %i_f %small_f %sum_f))"#
    );
    let prog = commit(&src);

    // Correctness at a small count.
    let small = three_way(
        &dir,
        "bounded_pointer_small",
        &prog,
        &EmptyResolver,
        &[HostArg::I64(5)],
        &["5"],
        &|| Box::new(Pure),
    );
    // 5 iterations * 2048 bytes per `bytes_concat(%big, %big)`.
    assert_eq!(small[0], HostResult::I64(10240));
    assert_eq!(small[1], HostResult::I64(5));
    assert_eq!(
        small[2],
        HostResult::Bytes(vec![0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd])
    );
    match &small[3] {
        HostResult::Sum { tag, fields, .. } => {
            assert_eq!(*tag, 0);
            assert_eq!(fields, &[HostResult::I64(4)]);
        }
        other => panic!("expected sum, got {other:?}"),
    }

    let bin = dir.path.join("bounded_pointer");
    compile_to_native(&prog, &EmptyResolver, &bin).expect("compile bounded_pointer");
    let (peak, stdout, _stderr) = run_and_peak_rss(&bin, &[ITERS]);
    let lines: Vec<&str> = std::str::from_utf8(&stdout).unwrap().lines().collect();
    assert_eq!(lines[0], EXPECTED_ACC, "loop ran but produced wrong total");
    assert!(
        peak > 0,
        "failed to sample VmHWM before child became a zombie (peak = 0)"
    );
    assert!(
        peak < PEAK_LIMIT,
        "pointer-state theta leaked: peak RSS {peak} bytes >= {PEAK_LIMIT}"
    );
}
