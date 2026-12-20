//! Native (LLVM) lowering of the `Buf` primops. Every program is compiled to an ELF
//! and its output must equal the interpreter's (the source of truth) on edge cases:
//! out-of-range get/set/read/write, zero length, bad `buf_new` lengths, writes that do
//! not fit, freeze then bytes ops, plus a small strings library (upper, reverse, join).

use binaric::hash::canonicalize_and_hash;
use binaric::interp::{exec_with_resolver, EmptyResolver, HostArg, HostEnv, HostResult};
use binaric::ir::Type;
use binaric::llvm::{compile_to_native, LlvmError};
use binaric::sexpr::parse_program;
use std::path::PathBuf;
use std::process::Command;

struct Pure;
impl HostEnv for Pure {
    fn stdout_write(&mut self, _msg: &str) {}
}

fn clang_available() -> bool {
    Command::new("clang").arg("--version").output().is_ok()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn cli_arg(a: &HostArg) -> String {
    match a {
        HostArg::I64(v) => v.to_string(),
        HostArg::Bool(b) => b.to_string(),
        HostArg::Bytes(b) => format!("#x\"{}\"", hex(b)),
        other => panic!("unsupported arg {other:?}"),
    }
}

fn parse_out(stdout: &str, tys: &[Type]) -> Vec<HostResult> {
    let lines: Vec<&str> = stdout.split_terminator('\n').collect();
    assert_eq!(lines.len(), tys.len(), "stdout {stdout:?}");
    tys.iter()
        .zip(lines)
        .map(|(t, l)| match t {
            Type::I64 => HostResult::I64(l.parse().unwrap()),
            Type::Bool => HostResult::Bool(l == "true"),
            Type::Bytes => {
                let h = l.strip_prefix("#x\"").unwrap().strip_suffix('"').unwrap();
                HostResult::Bytes(
                    (0..h.len() / 2)
                        .map(|i| u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap())
                        .collect(),
                )
            }
            other => panic!("unsupported result type {other:?}"),
        })
        .collect()
}

/// Compiles `src` natively once, then checks every case against the interpreter.
fn differential(tag: &str, src: &str, cases: &[Vec<HostArg>]) -> Vec<Vec<HostResult>> {
    let prog = canonicalize_and_hash(&parse_program(src).expect(tag)).expect(tag);
    if !clang_available() {
        eprintln!("skipping {tag}: clang not found");
        return vec![];
    }
    let dir: PathBuf =
        std::env::temp_dir().join(format!("binaric_p26_{tag}_{}", std::process::id()));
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
fn by(v: &[u8]) -> HostArg {
    HostArg::Bytes(v.to_vec())
}

const ALL_OPS: &str = r#"(program [] ((%n i64) (%i i64) (%v i64) (%data bytes)) -> (bool bool bool bool i64 bool bytes bool i64 bytes)
  (%k7 (const i64 7))
  (%k0 (const i64 0))
  (%k1 (const i64 1))
  (%k2 (const i64 2))
  (%k99 (const i64 99))
  ((%ok_new %b0) (prim buf_new %n %k7))
  ((%b1 %ok_set) (prim buf_set %b0 %i %v))
  ((%b2 %ok_wr) (prim buf_write %b1 %k1 %data))
  ((%b3 %ok_get %byte) (prim buf_get %b2 %i))
  ((%b4 %ok_rd %rd) (prim buf_read %b3 %k0 %k2))
  ((%b5 %ok_last) (prim buf_set %b4 %k0 %k99))
  ((%b6 %len) (prim buf_len %b5))
  (%frozen (prim buf_freeze %b6))
  (results %ok_new %ok_set %ok_wr %ok_get %byte %ok_rd %rd %ok_last %len %frozen))"#;

const TRIPLE: &str = r#"(program [] ((%in bytes)) -> (bytes)
  (%n (prim bytes_len %in))
  (%k0 (const i64 0))
  (%b0 (prim buf_of_bytes %in))
  (%has (prim lt %k0 %n))
  (%res
    (gamma %has ((%g_b buf %b0) (%g_in bytes %in) (%g_n i64 %n)) -> (bytes)
      (branch false ((%f_b buf) (%f_in bytes) (%f_n i64)) -> (bytes)
        (%f_out (prim buf_freeze %f_b))
        (results %f_out))
      (branch true ((%t_b buf) (%t_in bytes) (%t_n i64)) -> (bytes)
        (%z (const i64 0))
        ((%l_b %l_in %l_n %l_i)
          (theta ((%b buf %t_b) (%in_v bytes %t_in) (%n_v i64 %t_n) (%i_v i64 %z))
            (%k1 (const i64 1))
            (%k3 (const i64 3))
            (%k255 (const i64 255))
            ((%b_g %ok %x) (prim buf_get %b %i_v))
            (%x3 (prim mul %x %k3))
            (%x3m (prim bitand %x3 %k255))
            ((%b_s %ok2) (prim buf_set %b_g %i_v %x3m))
            (%next (prim add %i_v %k1))
            (%cont (prim lt %next %n_v))
            (results %cont %b_s %in_v %n_v %next)))
        (%t_out (prim buf_freeze %l_b))
        (results %t_out))))
  (results %res))"#;

/// ASCII upper-case via `buf_of_bytes` + `buf_set` in a loop.
const UPPER: &str = r#"(program [] ((%in bytes)) -> (bytes)
  (%n (prim bytes_len %in))
  (%k0 (const i64 0))
  (%b0 (prim buf_of_bytes %in))
  (%has (prim lt %k0 %n))
  (%res
    (gamma %has ((%g_b buf %b0) (%g_in bytes %in) (%g_n i64 %n)) -> (bytes)
      (branch false ((%f_b buf) (%f_in bytes) (%f_n i64)) -> (bytes)
        (%f_out (prim buf_freeze %f_b))
        (results %f_out))
      (branch true ((%t_b buf) (%t_in bytes) (%t_n i64)) -> (bytes)
        (%z (const i64 0))
        ((%l_b %l_in %l_n %l_i)
          (theta ((%b buf %t_b) (%in_v bytes %t_in) (%n_v i64 %t_n) (%i_v i64 %z))
            (%k1 (const i64 1))
            (%k32 (const i64 32))
            (%k96 (const i64 96))
            (%k123 (const i64 123))
            ((%b_g %ok %x) (prim buf_get %b %i_v))
            (%gt (prim lt %k96 %x))
            (%lt (prim lt %x %k123))
            (%is (prim and %gt %lt))
            (%y
              (if %is
                (then (%u (prim sub %x %k32)) (results %u))
                (else (results %x))))
            ((%b_s %ok2) (prim buf_set %b_g %i_v %y))
            (%next (prim add %i_v %k1))
            (%cont (prim lt %next %n_v))
            (results %cont %b_s %in_v %n_v %next)))
        (%t_out (prim buf_freeze %l_b))
        (results %t_out))))
  (results %res))"#;

/// Reverse: `buf_new n`, then `bytes_at in (n-1-i)` -> `buf_set out i`.
const REVERSE: &str = r#"(program [] ((%in bytes)) -> (bool bytes)
  (%n (prim bytes_len %in))
  (%k0 (const i64 0))
  (%k1 (const i64 1))
  ((%okn %b0) (prim buf_new %n %k0))
  (%has (prim lt %k0 %n))
  (%res
    (gamma %has ((%g_b buf %b0) (%g_in bytes %in) (%g_n i64 %n)) -> (bytes)
      (branch false ((%f_b buf) (%f_in bytes) (%f_n i64)) -> (bytes)
        (%f_out (prim buf_freeze %f_b))
        (results %f_out))
      (branch true ((%t_b buf) (%t_in bytes) (%t_n i64)) -> (bytes)
        (%z (const i64 0))
        ((%l_b %l_in %l_n %l_i)
          (theta ((%b buf %t_b) (%in_v bytes %t_in) (%n_v i64 %t_n) (%i_v i64 %z))
            (%k1 (const i64 1))
            (%m1 (prim sub %n_v %k1))
            (%src (prim sub %m1 %i_v))
            ((%okb %x) (prim bytes_at %in_v %src))
            ((%b_s %ok2) (prim buf_set %b %i_v %x))
            (%next (prim add %i_v %k1))
            (%cont (prim lt %next %n_v))
            (results %cont %b_s %in_v %n_v %next)))
        (%t_out (prim buf_freeze %l_b))
        (results %t_out))))
  (results %okn %res))"#;

/// join(a, sep, b) into `buf_new cap`; a small `cap` makes the writes fail.
const JOIN: &str = r#"(program [] ((%cap i64) (%a bytes) (%sep i64) (%b bytes)) -> (bool bool bool bool i64 bytes bytes)
  (%k0 (const i64 0))
  (%k1 (const i64 1))
  (%la (prim bytes_len %a))
  (%lb (prim bytes_len %b))
  ((%okn %b0) (prim buf_new %cap %k0))
  ((%b1 %ok1) (prim buf_write %b0 %k0 %a))
  ((%b2 %ok2) (prim buf_set %b1 %la %sep))
  (%off (prim add %la %k1))
  ((%b3 %ok3) (prim buf_write %b2 %off %b))
  ((%b4 %len) (prim buf_len %b3))
  ((%b5 %okr %tail) (prim buf_read %b4 %off %lb))
  (%joined (prim buf_freeze %b5))
  (%again (prim bytes_concat %joined %tail))
  (results %okn %ok1 %ok2 %ok3 %len %joined %again))"#;

#[test]
fn every_primop_matches_interp_natively() {
    let mut cases = vec![];
    for (n, ix, v, d) in [
        (4, 0, 5, &b"ab"[..]),
        (4, 4, 5, b"ab"),
        (4, 3, 255, b""),
        (4, 1, 256, b""),
        (4, -1, 5, b""),
        (3, 0, 1, b"xyz"),
        (3, 0, 1, b"xy"),
        (3, 1, 1, b"xyz"),
        (0, 0, 1, b""),
        (-1, 0, 1, b"a"),
        (65_535, 65_534, 9, b"q"),
        (65_536, 0, 9, b"q"),
        (i64::MAX, i64::MAX, 1, b"a"),
        (4, i64::MIN, 1, b"a"),
    ] {
        cases.push(vec![i(n), i(ix), i(v), by(d)]);
    }
    differential("allops", ALL_OPS, &cases);
}

#[test]
fn fill_byte_masking_and_reads() {
    let src = r#"(program [] ((%n i64) (%fill i64) (%off i64) (%len i64)) -> (bool bool bytes i64)
  ((%okn %b0) (prim buf_new %n %fill))
  ((%b1 %okr %rd) (prim buf_read %b0 %off %len))
  ((%b2 %l) (prim buf_len %b1))
  (%fz (prim buf_freeze %b2))
  (%z2 (prim bytes_concat %fz %rd))
  (results %okn %okr %z2 %l))"#;
    let mut cases = vec![];
    for (n, f, o, l) in [
        (5, 0x1ff, 0, 5),
        (5, -1, 1, 3),
        (5, 7, 5, 0),
        (5, 7, 6, 0),
        (5, 7, 0, 6),
        (5, 7, -1, 2),
        (5, 7, 2, -1),
        (5, 7, i64::MAX, 2),
        (5, 7, 2, i64::MAX),
        (0, 7, 0, 0),
        (-4, 7, 0, 0),
    ] {
        cases.push(vec![i(n), i(f), i(o), i(l)]);
    }
    differential("fillread", src, &cases);
}

#[test]
fn freeze_then_bytes_ops_and_empty() {
    let src = r#"(program [] ((%in bytes) (%s i64) (%l i64)) -> (bytes bool bytes i64 bool i64 bool bool)
  (%b0 (prim buf_of_bytes %in))
  (%fz (prim buf_freeze %b0))
  ((%oks %sl) (prim bytes_slice %fz %s %l))
  (%cat (prim bytes_concat %fz %sl))
  (%len (prim bytes_len %cat))
  ((%oka %at) (prim bytes_at %cat %s))
  (%eq (prim bytes_eq %fz %in))
  ((%okf %fs) (prim str_from_bytes %fz))
  (results %cat %oks %sl %len %oka %at %eq %okf))"#;
    let mut cases = vec![];
    for d in [&b""[..], b"hello", b"h\xffi", b"\0\0"] {
        for (s, l) in [(0, 0), (1, 2), (9, 1), (-1, 0)] {
            cases.push(vec![by(d), i(s), i(l)]);
        }
    }
    differential("freeze", src, &cases);
}

#[test]
fn strings_library_upper_reverse_join() {
    let inputs: [&[u8]; 6] = [
        b"",
        b"a",
        b"Hello, World! xyz {|}`@",
        b"\xe9a\xff",
        &[0, 1, 2],
        b"zZaA",
    ];
    let cases: Vec<Vec<HostArg>> = inputs.iter().map(|d| vec![by(d)]).collect();
    let up = differential("upper", UPPER, &cases);
    if !up.is_empty() {
        assert_eq!(
            up[2],
            vec![HostResult::Bytes(b"HELLO, WORLD! XYZ {|}`@".to_vec())]
        );
    }
    let rev = differential("reverse", REVERSE, &cases);
    if !rev.is_empty() {
        assert_eq!(
            rev[1],
            vec![HostResult::Bool(true), HostResult::Bytes(b"a".to_vec())]
        );
        assert_eq!(
            rev[4],
            vec![HostResult::Bool(true), HostResult::Bytes(vec![2, 1, 0])]
        );
    }
    let mut big = vec![];
    for cap in [11, 12, 4, 0, -1, 65_535, 65_536] {
        big.push(vec![i(cap), by(b"foo"), i(44), by(b"barbaz")]);
        big.push(vec![i(cap), by(b""), i(44), by(b"")]);
    }
    let join = differential("join", JOIN, &big);
    if !join.is_empty() {
        assert_eq!(join[0][5], HostResult::Bytes(b"foo,barbaz\0".to_vec()));
    }
}

#[test]
fn triple_loop_in_place() {
    let d: Vec<u8> = (0u8..=255).collect();
    differential(
        "triple",
        TRIPLE,
        &[vec![by(&d)], vec![by(b"")], vec![by(b"a")]],
    );
}

#[test]
fn buf_at_the_program_boundary_is_refused_cleanly() {
    let out = r#"(program [] () -> (buf)
  (%k4 (const i64 4))
  (%k0 (const i64 0))
  ((%ok %a) (prim buf_new %k4 %k0))
  (results %a))"#;
    let committed = canonicalize_and_hash(&parse_program(out).unwrap()).unwrap();
    match binaric::llvm::emit_llvm_module(&committed, &EmptyResolver) {
        Err(LlvmError::Unsupported(msg)) => assert!(msg.contains("Buf"), "{msg}"),
        other => panic!("expected Unsupported, got {other:?}"),
    }
}

#[test]
fn dead_buf_freeze_discard_matches_interp_natively() {
    let src = r#"(program [] ((%n i64)) -> (bool bytes)
  (%zero (const i64 0))
  ((%ok %b) (prim buf_new %n %zero))
  ((%res_ok %res_bytes)
    (if %ok
      (then
        (%data (prim buf_freeze %b))
        (%t (const bool true))
        (results %t %data))
      (else
        (%_drop (prim buf_freeze %b))
        (%f (const bool false))
        (%empty (const bytes #x""))
        (results %f %empty))))
  (results %res_ok %res_bytes))"#;
    let out = differential(
        "dead_buf_freeze",
        src,
        &[vec![i(4)], vec![i(0)], vec![i(-1)], vec![i(70_000)]],
    );
    if !out.is_empty() {
        assert_eq!(
            out[0],
            vec![HostResult::Bool(true), HostResult::Bytes(vec![0, 0, 0, 0])]
        );
        assert_eq!(
            out[1],
            vec![HostResult::Bool(true), HostResult::Bytes(vec![])]
        );
        assert_eq!(
            out[2],
            vec![HostResult::Bool(false), HostResult::Bytes(vec![])]
        );
        assert_eq!(
            out[3],
            vec![HostResult::Bool(false), HostResult::Bytes(vec![])]
        );
    }
}
