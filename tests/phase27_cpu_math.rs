//! CPU-math primops: `div_s`, `rem_s`, `div_u`, `rem_u`, `lt_u`, `rotl`, `rotr`,
//! `clz`, `ctz`, `popcnt`. Each is checked across the interpreter, the BIRC
//! bytecode VM, the `#![no_std]` embed VM and the LLVM ELF lowering, with the
//! interpreter's semantics pinned against a small Rust oracle. Edge cases cover
//! `i64::MIN / -1`, division by zero, negative dividends, shift counts of 64 and
//! 0/-1 bitcounts.

use binaric::bytecode::{compile_to_bytecode, vm_exec as birc_exec};
use binaric::hash::canonicalize_and_hash;
use binaric::interp::{exec_with_resolver, EmptyResolver, HostArg, HostEnv, HostResult};
use binaric::ir::Type;
use binaric::llvm::compile_to_native;
use binaric::sexpr::{parse_program, print_program};
use binaric_embed::{
    vm_exec as embed_exec, EmbedHost, HostArg as EArg, HostResult as ERes, SliceResolver,
    VmScratch, XipImage, EFFECT_PURE,
};
use std::path::PathBuf;
use std::process::Command;

struct Pure;

impl HostEnv for Pure {
    fn stdout_write(&mut self, _msg: &str) {}
}

impl EmbedHost for Pure {
    fn stdout_write(&mut self, _msg: &str) {}
    fn kv_get(&mut self, _key: &str) -> i64 {
        0
    }
    fn kv_put(&mut self, _key: &str, _val: i64) {}
    fn clock_now_ms(&mut self) -> i64 {
        0
    }
}

fn clang_available() -> bool {
    Command::new("clang").arg("--version").output().is_ok()
}

fn cli_arg(a: &HostArg) -> String {
    match a {
        HostArg::I64(v) => v.to_string(),
        HostArg::Bool(b) => b.to_string(),
        HostArg::Bytes(b) => format!("#x\"{}\"", hex(b)),
        other => panic!("unsupported arg {other:?}"),
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn parse_out(stdout: &str, tys: &[Type]) -> Vec<HostResult> {
    let lines: Vec<&str> = stdout.split_terminator('\n').collect();
    assert_eq!(lines.len(), tys.len(), "stdout {stdout:?}");
    tys.iter()
        .zip(lines)
        .map(|(t, l)| match t {
            Type::I64 => HostResult::I64(l.parse().unwrap()),
            Type::Bool => HostResult::Bool(l == "true"),
            other => panic!("unsupported result type {other:?}"),
        })
        .collect()
}

/// Runs `src` on interp, BIRC and the no_std VM; asserts all three agree and
/// returns the interpreter's results.
fn three_way(src: &str, args: &[HostArg]) -> Vec<HostResult> {
    let committed = canonicalize_and_hash(&parse_program(src).unwrap()).unwrap();
    let reprinted = print_program(&committed.program);
    let again = canonicalize_and_hash(&parse_program(&reprinted).unwrap()).unwrap();
    assert_eq!(again.hash, committed.hash, "sexpr round trip");

    let r1 = exec_with_resolver(
        &committed,
        args.to_vec(),
        &mut Pure,
        &EmptyResolver,
        100_000,
    )
    .expect("interp");
    let image = compile_to_bytecode(&committed);
    let r2 = birc_exec(&image, args.to_vec(), &mut Pure, &EmptyResolver, 100_000).expect("birc");
    assert_eq!(r1, r2, "interp != BIRC");

    let exec_bytes = image.to_exec_bytes();
    let xip = XipImage::validate(&exec_bytes, EFFECT_PURE).expect("validate");
    let eargs: Vec<EArg<'_>> = args
        .iter()
        .map(|a| match a {
            HostArg::I64(v) => EArg::I64(*v),
            HostArg::Bool(v) => EArg::Bool(*v),
            HostArg::Bytes(b) => EArg::Bytes(b),
            other => panic!("unsupported test arg {other:?}"),
        })
        .collect();
    let mut scratch: VmScratch<160, 1024> = VmScratch::new();
    let out = embed_exec(
        &xip,
        &eargs,
        &mut Pure,
        &SliceResolver(&[]),
        &mut scratch,
        100_000,
    )
    .expect("embed");
    let r3: Vec<HostResult> = out
        .as_slice()
        .iter()
        .map(|r| match r {
            ERes::I64(v) => HostResult::I64(*v),
            ERes::Bool(v) => HostResult::Bool(*v),
            ERes::Bytes(b) => HostResult::Bytes(b.to_vec()),
            other => panic!("unexpected embed result {other:?}"),
        })
        .collect();
    assert_eq!(r1, r3, "interp != no_std VM");
    r1
}

/// Compiles `src` natively once, then checks every case against the interpreter.
fn differential(tag: &str, src: &str, cases: &[Vec<HostArg>]) -> Vec<Vec<HostResult>> {
    let prog = canonicalize_and_hash(&parse_program(src).expect(tag)).expect(tag);
    if !clang_available() {
        eprintln!("skipping {tag}: clang not found");
        return vec![];
    }
    let dir: PathBuf =
        std::env::temp_dir().join(format!("binaric_p27_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let elf = dir.join(tag);
    compile_to_native(&prog, &EmptyResolver, &elf).unwrap_or_else(|e| panic!("{tag}: {e}"));
    let tys = prog.program.regions[&prog.program.body].results.clone();
    let mut all = vec![];
    for (i, args) in cases.iter().enumerate() {
        let want = exec_with_resolver(&prog, args.clone(), &mut Pure, &EmptyResolver, 10_000_000)
            .unwrap_or_else(|e| panic!("{tag}[{i}] interp: {e}"));
        let cli: Vec<String> = args.iter().map(cli_arg).collect();
        let out = Command::new(&elf).args(&cli).output().unwrap();
        assert!(
            out.status.success(),
            "{tag}[{i}] stderr {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let got = parse_out(&String::from_utf8_lossy(&out.stdout), &tys);
        assert_eq!(want, got, "{tag}[{i}] interp != native for {args:?}");
        all.push(want);
    }
    let _ = std::fs::remove_dir_all(&dir);
    all
}

fn i(v: i64) -> HostArg {
    HostArg::I64(v)
}

/// Rust oracle mirroring the primop semantics exactly. The interpreter is the
/// source of truth; this pins it so a future semantic drift fails loudly.
fn expected(a: i64, b: i64) -> Vec<HostResult> {
    let signed_guard = b == 0 || (a == i64::MIN && b == -1);
    let (ds_ok, ds) = if signed_guard {
        (false, 0)
    } else {
        (true, a / b)
    };
    let (rs_ok, rs) = if signed_guard {
        (false, 0)
    } else {
        (true, a % b)
    };
    let (du_ok, du) = if b == 0 {
        (false, 0)
    } else {
        (true, ((a as u64) / (b as u64)) as i64)
    };
    let (ru_ok, ru) = if b == 0 {
        (false, 0)
    } else {
        (true, ((a as u64) % (b as u64)) as i64)
    };
    let ltu = (a as u64) < (b as u64);
    let sh = (b & 63) as u32;
    let rl = (a as u64).rotate_left(sh) as i64;
    let rr = (a as u64).rotate_right(sh) as i64;
    let clz = (a as u64).leading_zeros() as i64;
    let ctz = (a as u64).trailing_zeros() as i64;
    let pc = (a as u64).count_ones() as i64;
    vec![
        HostResult::Bool(ds_ok),
        HostResult::I64(ds),
        HostResult::Bool(rs_ok),
        HostResult::I64(rs),
        HostResult::Bool(du_ok),
        HostResult::I64(du),
        HostResult::Bool(ru_ok),
        HostResult::I64(ru),
        HostResult::Bool(ltu),
        HostResult::I64(rl),
        HostResult::I64(rr),
        HostResult::I64(clz),
        HostResult::I64(ctz),
        HostResult::I64(pc),
    ]
}

const PROG: &str = r#"(program [] ((%a i64) (%b i64)) -> (bool i64 bool i64 bool i64 bool i64 bool i64 i64 i64 i64 i64)
  ((%ds_ok %ds) (prim div_s %a %b))
  ((%rs_ok %rs) (prim rem_s %a %b))
  ((%du_ok %du) (prim div_u %a %b))
  ((%ru_ok %ru) (prim rem_u %a %b))
  (%ltu (prim lt_u %a %b))
  (%rl (prim rotl %a %b))
  (%rr (prim rotr %a %b))
  (%clz (prim clz %a))
  (%ctz (prim ctz %a))
  (%pc (prim popcnt %a))
  (results %ds_ok %ds %rs_ok %rs %du_ok %du %ru_ok %ru %ltu %rl %rr %clz %ctz %pc))"#;

#[test]
fn cpu_math_primops_agree_across_engines() {
    let cases: Vec<(i64, i64)> = vec![
        (7, 2),
        (7, -2),
        (-7, 2),
        (-7, -2),
        (7, 0),
        (0, 5),
        (0, 0),
        (0, -1),
        (1, 0),
        (-1, 0),
        (i64::MIN, -1),
        (i64::MIN, 1),
        (i64::MIN, 0),
        (i64::MAX, -1),
        (i64::MAX, 1),
        (i64::MAX, i64::MAX),
        (-1, 2),
        (-1, -1),
        (1, 1),
        (1, 64),  // rotate shift 64 == 0
        (1, -64), // rotate shift -64 & 63 == 0
        (0b101, 64),
        (0b101, 63),
        (0b101, -1), // & 63 == 63
        (i64::MIN, 63),
        (i64::MAX, 63),
    ];
    for (a, b) in cases.iter().copied() {
        let got = three_way(PROG, &[HostArg::I64(a), HostArg::I64(b)]);
        assert_eq!(got, expected(a, b), "oracle mismatch for a={a} b={b}");
    }

    let arg_cases: Vec<Vec<HostArg>> = cases.iter().map(|&(a, b)| vec![i(a), i(b)]).collect();
    differential("cpumath", PROG, &arg_cases);
}

#[test]
fn bitcount_zero_and_all_ones() {
    // Explicit pins for the two bitcount edges: 0 -> (64, 64, 0) and
    // -1 (all ones) -> (0, 0, 64).
    assert_eq!(
        three_way(PROG, &[i(0), i(1)]),
        expected(0, 1),
        "zero bitcounts"
    );
    assert_eq!(
        three_way(PROG, &[i(-1), i(1)]),
        expected(-1, 1),
        "all-ones bitcounts"
    );
}
