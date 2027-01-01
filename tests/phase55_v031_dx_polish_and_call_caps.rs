//! v0.31: a `call` may consume the caps it is given (#76), and the CLI polish of #72 and #76:
//! the default store of `compile`, `--strip`, `project test --fuel/--jobs`,
//! `expect_bytes_utf8`, `import-dir --recursive` and the `pkg record` signature errors.

use binaric::bytecode::{compile_to_bytecode, vm_exec};
use binaric::embed_demo::embed_outputs_to_host;
use binaric::hash::{canonicalize_and_hash, CommittedProgram, HASH_FORMAT_VERSION};
use binaric::interp::{
    exec_with_resolver, HostArg, HostEnv, HostResult, InterpError, RecordingHost, SubgraphResolver,
};
use binaric::ir::{ResourceId, SubgraphHash};
use binaric::llvm::compile_to_native;
use binaric::os_host::OsHost;
use binaric::sexpr::{
    parse_program_with_resolver, print_program, CallTargetResolver, ResolvedCallTarget,
};
use binaric_embed::{
    vm_exec as embed_vm_exec, EmbedHost, HostArg as EArg, ResourceId as ERes, SliceResolver,
    VmScratch, XipImage,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const FUEL: u64 = 1_000_000;

// ---- plumbing --------------------------------------------------------------------------------

/// A temp directory, and the working directory of every CLI run in the test.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("binaric_p55_{}_{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }

    fn write(&self, name: &str, text: &str) {
        let path = self.0.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn cli(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_binaric"))
            .args(args)
            .current_dir(&self.0)
            .output()
            .expect("run binaric")
    }

    /// Stdout of a run that must succeed.
    fn ok(&self, args: &[&str]) -> String {
        let out = self.cli(args);
        assert!(out.status.success(), "{args:?}: {}", stderr(&out));
        String::from_utf8(out.stdout).unwrap()
    }

    /// Stderr of a run that must fail.
    fn err(&self, args: &[&str]) -> String {
        let out = self.cli(args);
        assert!(!out.status.success(), "{args:?} succeeded");
        stderr(&out)
    }

    fn put(&self, name: &str, src: &str) {
        let file = format!("{name}.sexpr");
        self.write(&file, src);
        self.ok(&["store", "put", &file, "--name", name]);
    }

    fn manifest(&self, targets: &Value, tests: &Value) {
        let text = json!({
            "schema_version": 1,
            "name": "p55",
            "roots": {"main": "main"},
            "targets": targets,
            "tests": tests,
        });
        self.write("binaric.json", &text.to_string());
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Runs a native executable and returns its stdout lines.
fn run(exe: &Path, args: &[&str]) -> Vec<String> {
    let out = Command::new(exe).args(args).output().expect("run exe");
    assert!(out.status.success(), "{out:?}");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_string)
        .collect()
}

fn exe(name: &str) -> String {
    format!("{name}{}", std::env::consts::EXE_SUFFIX)
}

/// Committed cells by name.
#[derive(Default)]
struct Cells(BTreeMap<String, CommittedProgram>);

impl Cells {
    fn commit(&self, src: &str) -> CommittedProgram {
        let prog = parse_program_with_resolver(src, Some(self)).expect("parse");
        canonicalize_and_hash(&prog).unwrap_or_else(|e| panic!("check failed: {e}\n{src}"))
    }

    fn one(name: &str, src: &str) -> Cells {
        let mut cells = Cells::default();
        let cell = cells.commit(src);
        cells.0.insert(name.to_string(), cell);
        cells
    }
}

impl CallTargetResolver for Cells {
    fn resolve_call_target(&self, spec: &str) -> Result<ResolvedCallTarget, String> {
        let cell = self.0.get(spec).ok_or_else(|| format!("no @{spec}"))?;
        let body = &cell.program.regions[&cell.program.body];
        Ok(ResolvedCallTarget {
            hash: SubgraphHash(cell.hash),
            effects: cell.program.declared_effects,
            arg_types: body.args.clone(),
            result_types: body.results.clone(),
        })
    }
}

impl SubgraphResolver for Cells {
    fn resolve(&self, hash: SubgraphHash) -> Result<CommittedProgram, InterpError> {
        let found = self.0.values().find(|c| c.hash == hash.0).cloned();
        found.ok_or_else(|| InterpError::RuntimeError(format!("no {}", hash.to_hex())))
    }
}

fn on_std(
    vm: bool,
    prog: &CommittedProgram,
    cells: &Cells,
    args: &[HostArg],
    host: &mut dyn HostEnv,
) -> Vec<HostResult> {
    if vm {
        vm_exec(&compile_to_bytecode(prog), args.to_vec(), host, cells, FUEL).expect("vm")
    } else {
        exec_with_resolver(prog, args.to_vec(), host, cells, FUEL).expect("interp")
    }
}

/// Counts what the program closed.
#[derive(Default)]
struct Closes(Vec<ERes>);

impl EmbedHost for Closes {
    fn stdout_write(&mut self, _msg: &str) {}
    fn kv_get(&mut self, _key: &str) -> i64 {
        0
    }
    fn kv_put(&mut self, _key: &str, _val: i64) {}
    fn clock_now_ms(&mut self) -> i64 {
        0
    }
    fn cap_close_total(&mut self, resource: ERes, _token_id: u64) -> (bool, i64) {
        self.0.push(resource);
        (true, 0)
    }
}

// ---- 76.1: a call may consume caps -----------------------------------------------------------

const FINISH_FILE: &str = "(program [fs] ((%f (cap file))) -> (bool i64)
  ((%ok %e) (bedrock fs_close/2 %f))
  (results %ok %e))";

const CLOSE_CONN: &str = "(program [net] ((%c (cap conn))) -> (bool i64)
  ((%ok %e) (bedrock conn_close/2 %c))
  (results %ok %e))";

/// The closed cap is an argument, so a host that cannot open one can run it.
#[test]
fn a_helper_closes_a_passed_in_cap_on_interp_birc_and_embed() {
    for (effect, cap, src, arg, earg) in [
        ("fs", "file", FINISH_FILE, ResourceId::File, ERes::File),
        ("net", "conn", CLOSE_CONN, ResourceId::Conn, ERes::Conn),
    ] {
        let cells = Cells::one("close", src);
        let prog = cells.commit(&format!(
            "(program [{effect}] ((%c (cap {cap}))) -> (bool i64)
  ((%ok %e) (call @close %c))
  (results %ok %e))"
        ));
        // The printed form still names the callee by hash and parses back to the same program.
        let back = cells.commit(&print_program(&prog.program));
        assert_eq!(back.hash, prog.hash);

        let image = compile_to_bytecode(&prog).to_exec_bytes();
        let callee = compile_to_bytecode(&cells.0["close"]).to_exec_bytes();
        let callees = [XipImage::validate(&callee, u64::MAX).unwrap()];
        let xip = XipImage::validate(&image, u64::MAX).unwrap();
        let mut host = Closes::default();
        let mut scratch: VmScratch<128, 2048> = VmScratch::new();
        let out = embed_vm_exec(
            &xip,
            &[EArg::Cap(earg)],
            &mut host,
            &SliceResolver(&callees),
            &mut scratch,
            FUEL,
        )
        .expect("embed");
        let embed = embed_outputs_to_host(&xip, &out).unwrap();
        assert_eq!(embed, [HostResult::Bool(true), HostResult::I64(0)], "{cap}");
        assert_eq!(host.0, [earg], "closed exactly once");

        let args = [HostArg::Cap(arg)];
        let interp = on_std(false, &prog, &cells, &args, &mut RecordingHost::default());
        let birc = on_std(true, &prog, &cells, &args, &mut RecordingHost::default());
        assert_eq!(interp, birc, "{cap}");
        assert!(matches!(
            interp[..],
            [HostResult::Bool(_), HostResult::I64(_)]
        ));
    }
}

/// Opens, writes, and closes through the helper, on a real file.
#[test]
fn a_helper_closes_a_real_file_on_interp_birc_and_native() {
    let dir = Dir::new("file");
    let cells = Cells::one("finish", FINISH_FILE);
    let prog = cells.commit(
        r#"(program [fs] ((%r (cap fs_root)) (%p bytes)) -> ((cap fs_root) bool i64)
  ((%r1 %o) (bedrock fs_open %r %p 14))
  ((%ok %err)
    (match %o
      (arm 0 (%f)
        ((%f1 %wok %we) (bedrock fs_write %f %p))
        ((%cok %ce) (call @finish %f1))
        (results (prim and %wok %cok) %ce))
      (arm 1 (%e) (results false %e))))
  (results %r1 %ok %err))"#,
    );
    let elf = dir.0.join(exe("close"));
    compile_to_native(&prog, &cells, &elf).unwrap();
    for name in ["interp", "birc", "native"] {
        let ok = if name == "native" {
            let root = dir.0.to_str().unwrap();
            run(&elf, &["--fs-root", root, name]) == ["true", "0"]
        } else {
            let args = [
                HostArg::Cap(ResourceId::FsRoot),
                HostArg::Bytes(name.into()),
            ];
            let mut host = OsHost::with_fs_root(&dir.0);
            on_std(name == "birc", &prog, &cells, &args, &mut host)[1..]
                == [HostResult::Bool(true), HostResult::I64(0)]
        };
        assert!(ok, "{name}");
        assert_eq!(std::fs::read(dir.0.join(name)).unwrap(), name.as_bytes());
    }

    let mut host = RecordingHost::default();
    let args = [
        HostArg::Cap(ResourceId::FsRoot),
        HostArg::Bytes(b"a".into()),
    ];
    on_std(false, &prog, &cells, &args, &mut host);
    assert!(host.vfs_open_files.is_empty(), "the helper released it");
}

#[test]
fn a_helper_closes_a_real_connection_in_a_native_binary() {
    let dir = Dir::new("conn");
    let cells = Cells::one("close", CLOSE_CONN);
    let prog = cells.commit(
        r#"(program [net] ((%n (cap net)) (%port i64)) -> ((cap net) bool i64)
  ((%n1 %s) (bedrock net_connect %n #x"3132372e302e302e31" %port))
  ((%ok %err)
    (match %s
      (arm 0 (%c)
        ((%cok %ce) (call @close %c))
        (results %cok %ce))
      (arm 1 (%e) (results false %e))))
  (results %n1 %ok %err))"#,
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let elf = dir.0.join(exe("conn"));
    compile_to_native(&prog, &cells, &elf).unwrap();
    assert_eq!(run(&elf, &[&port]), ["true", "0"]);
}

/// The Stage 2 checker gives the same verdicts: `call_conservation` in `bootstrap_stage2`.
#[test]
fn a_call_still_cannot_mint_a_flat_cap() {
    let target = format!("#{}", "07".repeat(32));
    let parse = |args: &str, call: &str, results: &str| {
        // Callee annotations come from the resolver, so a lying one stands in for a bad callee.
        struct Liar(Vec<binaric::ir::Type>, Vec<binaric::ir::Type>);
        impl CallTargetResolver for Liar {
            fn resolve_call_target(&self, _spec: &str) -> Result<ResolvedCallTarget, String> {
                Ok(ResolvedCallTarget {
                    hash: SubgraphHash([7; 32]),
                    effects: binaric::ir::EffectMask::PURE,
                    arg_types: self.0.clone(),
                    result_types: self.1.clone(),
                })
            }
        }
        let cap = |r: &str| match r {
            "stdout" => binaric::ir::Type::Cap(ResourceId::Stdout),
            "kv" => binaric::ir::Type::Cap(ResourceId::Kv),
            other => panic!("{other}"),
        };
        let types = |list: &str| list.split_whitespace().map(cap).collect::<Vec<_>>();
        let surface = |list: &str| {
            list.split_whitespace()
                .map(|r| format!("(cap {r})"))
                .collect::<Vec<_>>()
        };
        let params: Vec<String> = surface(args).iter().map(|t| format!("(%a {t})")).collect();
        let src = format!(
            "(program [] ({}) -> ({})\n  {call}",
            params.join(" "),
            surface(results).join(" ")
        );
        parse_program_with_resolver(&src, Some(&Liar(types(args), types(results))))
            .map_err(|e| e.to_string())
            .and_then(|p| canonicalize_and_hash(&p).map_err(|e| e.to_string()))
    };
    let from_nothing = format!("(%x (call {target}))\n  (results %x))");
    let twice = format!("((%x %y) (call {target} %a))\n  (results %x %y))");
    let same = format!("(%x (call {target} %a))\n  (results %x))");
    assert!(parse("kv", &same, "kv").is_ok());
    for (args, call, results) in [
        ("", &from_nothing, "stdout"),
        ("kv", &twice, "kv kv"),
        ("kv", &same, "stdout"),
    ] {
        let err = parse(args, call, results).unwrap_err();
        assert!(err.contains("cannot mint new capabilities"), "{err}");
        assert!(err.contains("/2 destructors"), "{err}");
    }
    assert_eq!(HASH_FORMAT_VERSION, 3);
}

// ---- 72.1, 72.3: compile ---------------------------------------------------------------------

const INC: &str = "(program [] ((%x i64)) -> (i64)\n  (results (prim add %x 1)))";
const CALL_INC: &str = "(program [] ((%x i64)) -> (i64)\n  (results (call @inc %x)))";

#[test]
fn compile_and_emit_ll_use_the_local_store_by_default() {
    let dir = Dir::new("store");
    dir.write("main.sexpr", CALL_INC);
    let out = exe("app");
    let compile = ["compile", "main.sexpr", "-o", out.as_str()];
    assert!(dir.err(&compile).contains("inc"));
    assert!(!dir.0.join(".binaric").exists(), "a lookup makes no store");

    dir.put("inc", INC);
    dir.ok(&compile);
    assert_eq!(run(&dir.0.join(&out), &["41"]), ["42"]);
    assert!(dir.ok(&["emit-ll", "main.sexpr"]).contains("define"));
    assert!(dir.ok(&["bytecode", "main.sexpr"]).contains("hash"));

    // A store name works the same way, and an explicit store still wins.
    dir.ok(&["store", "put", "main.sexpr", "--name", "main"]);
    dir.ok(&["compile", "main", "-o", "by_name"]);
    assert_eq!(run(&dir.0.join(exe("by_name")), &["1"]), ["2"]);
    std::fs::create_dir(dir.0.join("empty")).unwrap();
    let other = [&compile[..], &["--store", "empty"]].concat();
    assert!(dir.err(&other).contains("inc"));

    // A bundle carries its callees: no store is opened, and naming one is refused.
    dir.ok(&["store", "export", "main", "-o", "main.bnr"]);
    std::fs::remove_dir_all(dir.0.join(".binaric")).unwrap();
    std::fs::create_dir(dir.0.join(".binaric")).unwrap();
    dir.ok(&["compile", "main.bnr", "-o", "bundled"]);
    assert_eq!(run(&dir.0.join(exe("bundled")), &["2"]), ["3"]);
    let entries = std::fs::read_dir(dir.0.join(".binaric")).unwrap().count();
    assert_eq!(entries, 0, "the bundle did not touch the store");
    let err = dir.err(&["compile", "main.bnr", "-o", "x", "--store", ".binaric"]);
    assert!(err.contains("self-contained"), "{err}");
}

#[test]
fn strip_makes_a_smaller_working_binary() {
    let dir = Dir::new("strip");
    dir.write("inc.sexpr", INC);
    let size = |name: &str| std::fs::metadata(dir.0.join(exe(name))).unwrap().len();
    dir.ok(&["compile", "inc.sexpr", "-o", "full"]);
    dir.ok(&["compile", "inc.sexpr", "-o", "small", "--strip"]);
    assert_eq!(run(&dir.0.join(exe("small")), &["1"]), ["2"]);
    if cfg!(target_os = "linux") {
        assert!(size("small") < size("full"));
    }
    for cmd in ["emit-ll", "bytecode"] {
        let err = dir.err(&[cmd, "inc.sexpr", "--strip"]);
        assert!(err.contains("unknown option '--strip'"), "{err}");
    }

    dir.put("main", INC);
    let elf = |strip: bool| json!({"app": {"kind": "elf", "root": "main", "out": exe("app"), "strip": strip}});
    dir.manifest(&elf(false), &json!([]));
    dir.ok(&["project", "build", "app"]);
    let full = size("app");
    dir.manifest(&elf(true), &json!([]));
    dir.ok(&["project", "check"]);
    dir.ok(&["project", "build", "app"]);
    assert_eq!(run(&dir.0.join(exe("app")), &["1"]), ["2"]);
    if cfg!(target_os = "linux") {
        assert!(size("app") < full);
    }

    for target in [
        json!({"kind": "bundle", "roots": ["main"], "out": "out.bin", "strip": true}),
        json!({"kind": "birc", "root": "main", "out": "out.bin", "strip": true}),
    ] {
        dir.manifest(&json!({"t": target}), &json!([]));
        let check = dir.cli(&["project", "check"]);
        assert!(!check.status.success());
        let report = String::from_utf8_lossy(&check.stdout).into_owned();
        for text in [report, dir.err(&["project", "build", "t"])] {
            assert!(text.contains("applies only to"), "{text}");
            assert!(text.contains("strip"), "{text}");
        }
        assert!(!dir.0.join("out.bin").exists());
    }
}

// ---- 72.2, 76.2: project test ----------------------------------------------------------------

/// Counts to `%n`, several steps per turn.
const COUNT: &str = "(program [] ((%n i64)) -> (i64)
  (%r (theta ((%i i64 0))
    (%i2 (prim add %i 1))
    (results (prim lt %i2 %n) %i2)))
  (results %r))";

#[test]
fn project_test_takes_fuel() {
    let dir = Dir::new("fuel");
    dir.put("main", COUNT);
    let test = json!([{"name": "long", "root": "main", "args": [20000], "expect_i64": 20000}]);
    dir.manifest(&json!({}), &test);
    let fuel_error = |args: &[&str]| {
        let out = dir.cli(args);
        assert!(!out.status.success(), "{args:?}");
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        let detail = report["tests"][0]["detail"].as_str().unwrap();
        assert!(detail.to_lowercase().contains("fuel"), "{detail}");
    };
    fuel_error(&["project", "test"]);
    fuel_error(&["project", "test", "--fuel", "100"]);
    dir.ok(&["project", "test", "--fuel", "unlimited"]);
    dir.ok(&[
        "project",
        "test",
        "--path",
        "binaric.json",
        "--fuel",
        "1000000",
    ]);
    dir.ok(&["project", "test", "binaric.json", "--fuel", "1000000"]);
    assert!(dir
        .err(&["project", "test", "--fuel", "0"])
        .contains("invalid --fuel"));
    assert!(dir
        .err(&["project", "test", "--fuel"])
        .contains("--fuel requires"));
}

#[test]
fn project_test_reports_in_manifest_order_whatever_the_job_count() {
    let dir = Dir::new("jobs");
    dir.put("main", COUNT);
    // The slow tests come first, and every fifth one fails.
    let tests: Vec<Value> = (0..40)
        .map(|i| {
            let n = 4000 - 100 * i;
            let want = if i % 5 == 0 { -1 } else { n };
            json!({"name": format!("t{i}"), "root": "main", "args": [n], "expect_i64": want})
        })
        .collect();
    dir.manifest(&json!({}), &json!(tests));
    let base = ["project", "test", "--fuel", "unlimited"];
    let report = |jobs: &[&str]| {
        let out = dir.cli(&[&base[..], jobs].concat());
        assert!(!out.status.success());
        assert!(stderr(&out).contains("8 test(s)"), "{}", stderr(&out));
        out.stdout
    };
    let serial = report(&["--jobs", "1"]);
    for jobs in [&["--jobs", "4"][..], &["-j", "100"], &[]] {
        assert_eq!(report(jobs), serial, "{jobs:?}");
    }
    let serial: Value = serde_json::from_slice(&serial).unwrap();
    let results = serial["tests"].as_array().unwrap();
    assert_eq!(results.len(), 40);
    for (i, r) in results.iter().enumerate() {
        assert_eq!(r["name"], format!("t{i}"));
        assert_eq!(r["status"], if i % 5 == 0 { "FAIL" } else { "PASS" });
    }

    for bad in ["0", "-1", "many"] {
        let err = dir.err(&["project", "test", "--jobs", bad]);
        assert!(err.contains("expected a positive integer"), "{err}");
    }
    dir.manifest(&json!({}), &json!([]));
    dir.ok(&["project", "test", "--jobs", "4"]);
}

#[test]
fn project_test_expects_bytes_as_text_or_hex() {
    let dir = Dir::new("utf8");
    dir.put(
        "main",
        "(program [] ((%b bytes)) -> (bytes)\n  (results (prim bytes_concat %b #x\"21\")))",
    );
    let run = |field: &str, want: &str| {
        let mut test = json!({"name": "t", "root": "main", "args": ["h\u{e9}"]});
        test[field] = json!(want);
        dir.manifest(&json!({}), &json!([test]));
        dir.cli(&["project", "test"])
    };
    for (field, want) in [
        ("expect_bytes_utf8", "h\u{e9}!"),
        ("expect_bytes", "68c3a921"),
        ("expect_bytes", "0x68c3a921"),
        ("expect_bytes", "#x\"68c3a921\""),
    ] {
        let out = run(field, want);
        assert!(out.status.success(), "{field} {want}: {}", stderr(&out));
    }
    // Text is never read as hex, nor hex as text.
    for (field, want) in [
        ("expect_bytes_utf8", "h\u{e9}"),
        ("expect_bytes_utf8", "68c3a921"),
        ("expect_bytes", "h\u{e9}!"),
    ] {
        assert!(!run(field, want).status.success(), "{field} {want}");
    }

    let both = json!([{"name": "t", "root": "main", "args": ["a"],
        "expect_bytes": "6121", "expect_bytes_utf8": "a!"}]);
    dir.manifest(&json!({}), &both);
    let err = dir.err(&["project", "test"]);
    assert!(err.contains("'t' sets both"), "{err}");
}

// ---- 72.4: import-dir ------------------------------------------------------------------------

#[test]
fn import_dir_warns_about_subdirectories_or_imports_them() {
    let dir = Dir::new("import");
    dir.write("src/two.sexpr", INC);
    dir.write("src/a/main.sexpr", CALL_INC);
    dir.write("src/a/b/inc.sexpr", INC);
    dir.write("src/.hidden/broken.sexpr", "(");
    let sub = Path::new("src").join("a");

    let flat = dir.cli(&["project", "import-dir", "src"]);
    assert!(flat.status.success(), "{}", stderr(&flat));
    let want = format!(
        "warning: skipped subdirectory '{}' (pass --recursive to import subdirectories)",
        sub.display()
    );
    assert_eq!(stderr(&flat).trim(), want, "one warning, none for .hidden");
    let count = |out: &[u8]| serde_json::from_slice::<Value>(out).unwrap()["imported"].clone();
    assert_eq!(count(&flat.stdout), 1);

    for flag in ["--recursive", "-r"] {
        let out = dir.cli(&["project", "import-dir", "src", flag, "--store", "deep"]);
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(stderr(&out), "");
        assert_eq!(count(&out.stdout), 3);
    }
    let ran = dir.ok(&["store", "run", "main", "--store", "deep", "1"]);
    assert!(ran.contains('2'), "{ran}");

    dir.write("src/c/inc.sexpr", INC);
    let err = dir.err(&["project", "import-dir", "src", "-r", "--store", "dup"]);
    assert!(err.contains("duplicate cell name 'inc'"), "{err}");
    for path in [
        sub.join("b").join("inc.sexpr"),
        Path::new("src").join("c").join("inc.sexpr"),
    ] {
        assert!(err.contains(&path.display().to_string()), "{err}");
    }
    let names = dir.ok(&["store", "list", "--store", "dup"]);
    assert!(!names.contains("main"), "nothing was imported: {names}");
}

#[cfg(unix)]
#[test]
fn import_dir_does_not_follow_directory_symlinks() {
    let dir = Dir::new("links");
    dir.write("src/a/inc.sexpr", INC);
    std::os::unix::fs::symlink("..", dir.0.join("src/a/loop")).unwrap();
    let out = dir.cli(&["project", "import-dir", "src", "--recursive"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stderr(&out).contains("src/a/loop"), "{}", stderr(&out));
    assert!(stderr(&out).contains("not followed"), "{}", stderr(&out));
}

// ---- 76.3: pkg record ------------------------------------------------------------------------

#[test]
fn pkg_record_says_which_key_must_sign_the_bundle() {
    let dir = Dir::new("record");
    dir.put("inc", INC);
    dir.ok(&["store", "export", "inc", "-o", "b.bnr"]);
    for key in ["author", "other"] {
        dir.ok(&["bundle", "keygen", "--alg", "ed25519", "-o", key]);
    }
    let record = [
        "pkg",
        "record",
        "b.bnr",
        "--key",
        "author.bkey.json",
        "--name",
        "p",
        "--seq",
        "1",
        "--license",
        "MIT",
        "--copyright",
        "c",
        "-o",
        "r.json",
    ];
    let advice = "binaric bundle sign b.bnr --key author.bkey.json";

    let err = dir.err(&record);
    for part in [
        "unsigned",
        "record signing key",
        advice,
        "--allow-unsigned-bundle",
    ] {
        assert!(err.contains(part), "{part}: {err}");
    }

    dir.ok(&["bundle", "sign", "b.bnr", "--key", "other.bkey.json"]);
    let err = dir.err(&record);
    for part in ["record signing key", advice, "did not match any trusted"] {
        assert!(err.contains(part), "{part}: {err}");
    }
    assert!(!err.contains("--allow-unsigned-bundle"), "{err}");
    assert!(!dir.0.join("r.json").exists());

    // The advice works.
    dir.ok(&["bundle", "sign", "b.bnr", "--key", "author.bkey.json"]);
    dir.ok(&record);
}
