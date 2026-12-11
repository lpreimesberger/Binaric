use binaric::bytecode::{compile_to_bytecode, format_provenance, vm_exec, BytecodeImage, VmError};
use binaric::edit::Editor;
use binaric::hash::canonicalize_and_hash;
use binaric::hello_loop_trace;
use binaric::interp::{exec_with_resolver, EmptyResolver, HostArg, HostResult, RecordingHost};
use binaric::ir::{NodeId, NodeKind, RegionId, ResourceId, SubgraphHash};
use binaric::llvm::compile_to_native;
use binaric::sexpr::parse_program;
use binaric::store::Store;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("binaric_p2c_{name}_{}_{id}", std::process::id()));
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

fn format_phase2c_result(r: &HostResult) -> String {
    match r {
        HostResult::I64(v) => v.to_string(),
        HostResult::Bool(b) => b.to_string(),
        HostResult::Str(s) => s.clone(),
        HostResult::Bytes(b) => {
            use std::fmt::Write as _;
            let mut hex = String::from("#x\"");
            for &byte in b {
                let _ = write!(&mut hex, "{byte:02x}");
            }
            hex.push('"');
            hex
        }
        HostResult::Cap(r) => format!("(cap {r:?})"),
        HostResult::Sum { tag, fields, .. } => {
            if fields.is_empty() {
                format!("(sum {tag})")
            } else {
                let parts: Vec<String> = fields.iter().map(format_phase2c_result).collect();
                format!("(sum {tag} {})", parts.join(" "))
            }
        }
    }
}

fn render_results(stdout: &[String], results: &[HostResult]) -> String {
    let mut lines = stdout.to_vec();
    for r in results {
        match r {
            HostResult::Cap(_) => {}
            other => lines.push(format_phase2c_result(other)),
        }
    }
    lines.join("\n")
}

#[test]
fn test_three_way_differential_equivalence() {
    let tmp = TempDir::new("diff3");
    let store = Store::open(&tmp.path).unwrap();

    // 1. hello_loop (0, 3, -2)
    let (_ed, hello_prog) = Editor::replay_trace(&hello_loop_trace()).unwrap();
    let hello_bc = compile_to_bytecode(&hello_prog);
    let hello_elf = tmp.path.join("hello_loop");
    compile_to_native(&hello_prog, &EmptyResolver, &hello_elf).unwrap();

    for n in [0i64, 3, -2] {
        let args = vec![HostArg::I64(n), HostArg::Cap(ResourceId::Stdout)];
        let mut h_i = RecordingHost::default();
        let r_i = exec_with_resolver(&hello_prog, args.clone(), &mut h_i, &EmptyResolver, 10_000)
            .unwrap();
        let mut h_v = RecordingHost::default();
        let r_v = vm_exec(&hello_bc, args, &mut h_v, &EmptyResolver, 10_000).unwrap();
        let nat = Command::new(&hello_elf)
            .arg(n.to_string())
            .output()
            .unwrap();
        assert!(nat.status.success());
        let out_n = String::from_utf8_lossy(&nat.stdout)
            .trim_end_matches('\n')
            .to_string();

        assert_eq!(r_i, r_v);
        assert_eq!(
            render_results(&h_i.lines, &r_i),
            render_results(&h_v.lines, &r_v)
        );
        assert_eq!(render_results(&h_i.lines, &r_i), out_n);
    }

    // 2. sum_to_n (0, 3, 10)
    let sum_src = r#"(program [] ((%n i64)) -> (i64)
  (%zero (const i64 0))
  (%pos (prim lt %zero %n))
  (%res
    (gamma %pos ((%g_n i64 %n)) -> (i64)
      (branch false ((%f_n i64)) -> (i64)
        (%z (const i64 0))
        (results %z))
      (branch true ((%t_n i64)) -> (i64)
        (%acc0 (const i64 0))
        ((%out_n %out_acc)
          (theta ((%l_n i64 %t_n) (%l_acc i64 %acc0))
            (%z0 (const i64 0))
            (%one (const i64 1))
            (%next_n (prim sub %l_n %one))
            (%cont (prim lt %z0 %next_n))
            (%next_acc (prim add %l_acc %l_n))
            (results %cont %next_n %next_acc)))
        (results %out_acc))))
  (results %res))"#;
    let sum_prog = canonicalize_and_hash(&parse_program(sum_src).unwrap()).unwrap();
    let sum_bc = compile_to_bytecode(&sum_prog);
    let sum_elf = tmp.path.join("sum_to_n");
    compile_to_native(&sum_prog, &EmptyResolver, &sum_elf).unwrap();

    for (n, expected) in [(0i64, "0"), (3, "6"), (10, "55")] {
        let mut h_i = RecordingHost::default();
        let r_i = exec_with_resolver(
            &sum_prog,
            vec![HostArg::I64(n)],
            &mut h_i,
            &EmptyResolver,
            10_000,
        )
        .unwrap();
        let mut h_v = RecordingHost::default();
        let r_v = vm_exec(
            &sum_bc,
            vec![HostArg::I64(n)],
            &mut h_v,
            &EmptyResolver,
            10_000,
        )
        .unwrap();
        let nat = Command::new(&sum_elf).arg(n.to_string()).output().unwrap();
        assert!(nat.status.success());
        let out_n = String::from_utf8_lossy(&nat.stdout)
            .trim_end_matches('\n')
            .to_string();

        assert_eq!(render_results(&h_i.lines, &r_i), expected);
        assert_eq!(render_results(&h_v.lines, &r_v), expected);
        assert_eq!(out_n, expected);
    }

    // 3. Multi-subgraph handle_request + bump_counter
    let bump_src = r#"(program [kv] ((%kv (cap kv)) (%key str)) -> ((cap kv) i64)
  ((%kv1 %cur) (bedrock kv_get %kv %key))
  (%one (const i64 1))
  (%next (prim add %cur %one))
  (%kv2 (bedrock kv_put %kv1 %key %next))
  (results %kv2 %next))"#;
    let bump_prog = canonicalize_and_hash(&parse_program(bump_src).unwrap()).unwrap();
    let bump_hash = store.put(&bump_prog).unwrap();

    let req_src = format!(
        r#"(program [io kv] ((%out (cap stdout)) (%kv (cap kv)) (%key str)) -> ((cap stdout) (cap kv) i64)
  ((%kv1 %cnt) (call #{} [kv] ((cap kv) str) -> ((cap kv) i64) %kv %key))
  (%one (const i64 1))
  (%is_repeat (prim lt %one %cnt))
  (%out1
    (gamma %is_repeat ((%g_out (cap stdout) %out)) -> ((cap stdout))
      (branch false ((%f_out (cap stdout))) -> ((cap stdout))
        (%m0 (const str "first"))
        (%w0 (bedrock stdout_write %f_out %m0))
        (results %w0))
      (branch true ((%t_out (cap stdout))) -> ((cap stdout))
        (%m1 (const str "repeat"))
        (%w1 (bedrock stdout_write %t_out %m1))
        (results %w1))))
  (results %out1 %kv1 %cnt))"#,
        bump_hash.to_hex()
    );
    let req_prog = canonicalize_and_hash(&parse_program(&req_src).unwrap()).unwrap();
    store.put(&req_prog).unwrap();

    let req_bc = compile_to_bytecode(&req_prog);
    let req_elf = tmp.path.join("handle_request");
    compile_to_native(&req_prog, &store, &req_elf).unwrap();

    let args = vec![
        HostArg::Cap(ResourceId::Stdout),
        HostArg::Cap(ResourceId::Kv),
        HostArg::Str("hits".to_string()),
    ];
    let mut h_i = RecordingHost::default();
    let r_i = exec_with_resolver(&req_prog, args.clone(), &mut h_i, &store, 10_000).unwrap();
    let mut h_v = RecordingHost::default();
    let r_v = vm_exec(&req_bc, args, &mut h_v, &store, 10_000).unwrap();
    let nat = Command::new(&req_elf).arg("hits").output().unwrap();
    assert!(nat.status.success());
    let out_n = String::from_utf8_lossy(&nat.stdout)
        .trim_end_matches('\n')
        .to_string();

    assert_eq!(render_results(&h_i.lines, &r_i), "first\n1");
    assert_eq!(render_results(&h_v.lines, &r_v), "first\n1");
    assert_eq!(out_n, "first\n1");
}

#[test]
fn test_bytecode_ota_compactness_and_birc_roundtrip() {
    let (_ed, hello_prog) = Editor::replay_trace(&hello_loop_trace()).unwrap();
    let image = compile_to_bytecode(&hello_prog);
    let exec_bytes = image.to_exec_bytes();
    assert!(
        exec_bytes.len() < 512,
        "expected compact OTA payload < 512 bytes, got {}",
        exec_bytes.len()
    );

    let decoded_exec = BytecodeImage::from_bytes(&exec_bytes).unwrap();
    assert!(decoded_exec.source_map.is_empty());

    let full_bytes = image.to_bytes();
    let decoded_full = BytecodeImage::from_bytes(&full_bytes).unwrap();
    assert_eq!(decoded_full, image);

    let mut host = RecordingHost::default();
    let res = vm_exec(
        &decoded_exec,
        vec![HostArg::I64(3), HostArg::Cap(ResourceId::Stdout)],
        &mut host,
        &EmptyResolver,
        10_000,
    )
    .unwrap();
    assert_eq!(res, vec![HostResult::Cap(ResourceId::Stdout)]);
    assert_eq!(host.lines, vec!["hello", "world", "hello"]);
}

#[test]
fn test_bytecode_3am_crash_provenance() {
    let inf_src = r#"(program [] ((%x i64)) -> (i64)
  (%res
    (theta ((%t i64 %x))
      (%always (const bool true))
      (results %always %t)))
  (results %res))"#;
    let inf_prog = canonicalize_and_hash(&parse_program(inf_src).unwrap()).unwrap();
    let image = compile_to_bytecode(&inf_prog);

    let (theta_nid, theta_reg) = inf_prog
        .program
        .nodes
        .iter()
        .find_map(|(&nid, n)| matches!(n.kind, NodeKind::Theta { .. }).then_some((nid, n.region)))
        .unwrap();

    let mut host = RecordingHost::default();
    let err = vm_exec(&image, vec![HostArg::I64(7)], &mut host, &EmptyResolver, 12).unwrap_err();
    match err {
        VmError::OutOfFuel(Some(prov)) => {
            assert_eq!(prov.subgraph_hash, SubgraphHash(inf_prog.hash));
            assert_eq!(prov.region, theta_reg);
            assert_eq!(prov.node, Some(theta_nid));
            let formatted = format_provenance(&prov, &inf_prog.program);
            assert!(formatted.contains(&SubgraphHash(inf_prog.hash).to_hex()));
            assert!(formatted.contains(&format!("{theta_nid:?}")));
            assert!(formatted.contains(&format!("{theta_reg:?}")));
            let _ = (NodeId(0), RegionId(0));
        }
        other => panic!("expected OutOfFuel(Some(prov)), got {other:?}"),
    }
}

#[test]
fn test_cli_compile_native_and_bench_backends() {
    let tmp = TempDir::new("cli_compile");
    let out_bin = tmp.path.join("hello_cli");
    let bin = env!("CARGO_BIN_EXE_binaric");

    let comp = Command::new(bin)
        .args(["compile", "demo", "-o", out_bin.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        comp.status.success(),
        "compile stderr: {}",
        String::from_utf8_lossy(&comp.stderr)
    );

    let run_out = Command::new(&out_bin).arg("3").output().unwrap();
    assert!(run_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&run_out.stdout),
        "hello\nworld\nhello\n"
    );

    let bench_out = Command::new(bin).arg("bench-backends").output().unwrap();
    assert!(
        bench_out.status.success(),
        "bench-backends stderr: {}",
        String::from_utf8_lossy(&bench_out.stderr)
    );
    let bench_stdout = String::from_utf8_lossy(&bench_out.stdout);
    assert!(bench_stdout.contains("hello_loop"));
    assert!(bench_stdout.contains("sum_to_n"));
    assert!(bench_stdout.contains("handle_request"));
    assert!(bench_stdout.contains("PASS"));
}
