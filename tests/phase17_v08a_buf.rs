//! v0.8a `Buf`: the linear mutable byte buffer. These tests pin it across
//! the interpreter, BIRC and the `#![no_std]` VM: every primop's results and
//! edge cases, in-place mutation inside a `theta` loop, `buf_read` returning a copy,
//! CSE keeping two equal `buf_new` apart, the linearity rules, the
//! program-boundary refusal, the sum-field ban and LLVM's refusal.

use binaric::bytecode::{compile_to_bytecode, vm_exec as birc_exec};
use binaric::hash::canonicalize_and_hash;
use binaric::interp::{exec_with_resolver, EmptyResolver, HostArg, HostEnv, HostResult};
use binaric::llvm::{emit_llvm_module, LlvmError};
use binaric::sexpr::{parse_program, print_program};
use binaric_embed::{
    vm_exec as embed_exec, EmbedHost, HostArg as EArg, HostResult as ERes, SliceResolver,
    VmScratch, XipImage, EFFECT_PURE,
};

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

/// Runs `src` on interp, BIRC and the no_std VM; asserts that all three agree and
/// returns the interpreter's results.
fn three_way(src: &str, args: &[HostArg]) -> Vec<HostResult> {
    let committed = canonicalize_and_hash(&parse_program(src).unwrap()).unwrap();
    // The printed form parses back to the same program.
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

/// Every primop once. `buf_read` runs before a later `buf_set` on the same index:
/// a copy keeps the old byte, a view would not.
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

fn all_ops(n: i64, i: i64, v: i64, data: &[u8]) -> Vec<HostResult> {
    three_way(
        ALL_OPS,
        &[
            HostArg::I64(n),
            HostArg::I64(i),
            HostArg::I64(v),
            HostArg::Bytes(data.to_vec()),
        ],
    )
}

fn r_b(v: bool) -> HostResult {
    HostResult::Bool(v)
}
fn r_i(v: i64) -> HostResult {
    HostResult::I64(v)
}
fn r_bytes(v: &[u8]) -> HostResult {
    HostResult::Bytes(v.to_vec())
}

#[test]
fn every_primop_agrees_on_every_engine() {
    // In range: set [0]=5, write "ab" at 1, get [0], read [0..2], then set [0]=99.
    assert_eq!(
        all_ops(4, 0, 5, b"ab"),
        vec![
            r_b(true),
            r_b(true),
            r_b(true),
            r_b(true),
            r_i(5),
            r_b(true),
            r_bytes(&[5, b'a']), // the copy, taken before [0] became 99
            r_b(true),
            r_i(4),
            r_bytes(&[99, b'a', b'b', 7]),
        ]
    );
    // Index out of range: set and get fail, the buffer is unchanged.
    assert_eq!(
        all_ops(4, 4, 5, b"ab"),
        vec![
            r_b(true),
            r_b(false),
            r_b(true),
            r_b(false),
            r_i(0),
            r_b(true),
            r_bytes(&[7, b'a']),
            r_b(true),
            r_i(4),
            r_bytes(&[99, b'a', b'b', 7]),
        ]
    );
    // A byte above 255 is refused; a negative index is out of range.
    for (i, v) in [(1, 256), (-1, 5)] {
        let r = all_ops(4, i, v, b"");
        assert_eq!(r[1], r_b(false), "i={i} v={v}");
        assert_eq!(r[9], r_bytes(&[99, 7, 7, 7]), "i={i} v={v}");
    }
    // A write that does not fit copies nothing.
    let r = all_ops(3, 0, 1, b"xyz");
    assert_eq!(r[2], r_b(false));
    assert_eq!(r[9], r_bytes(&[99, 7, 7]));
    // A bad length gives an empty buffer and every later op fails softly.
    for n in [-1, 65_536] {
        let r = all_ops(n, 0, 1, b"a");
        assert_eq!(
            r,
            vec![
                r_b(false),
                r_b(false),
                r_b(false),
                r_b(false),
                r_i(0),
                r_b(false),
                r_bytes(&[]),
                r_b(false),
                r_i(0),
                r_bytes(&[]),
            ],
            "n={n}"
        );
    }
}

/// `out[i] = in[i] * 3 & 0xff`: `buf_of_bytes`, then `buf_set` in place in a `theta` loop.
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

#[test]
fn buf_threads_through_a_loop_in_place() {
    let input: Vec<u8> = (0u8..200).collect();
    let want: Vec<u8> = input.iter().map(|x| x.wrapping_mul(3)).collect();
    assert_eq!(
        three_way(TRIPLE, &[HostArg::Bytes(input)]),
        vec![HostResult::Bytes(want)]
    );
    assert_eq!(
        three_way(TRIPLE, &[HostArg::Bytes(Vec::new())]),
        vec![HostResult::Bytes(Vec::new())]
    );
}

#[test]
fn cse_keeps_two_equal_buffers_apart() {
    let src = r#"(program [] () -> (bytes bytes)
  (%k4 (const i64 4))
  (%k0 (const i64 0))
  (%k9 (const i64 9))
  ((%ok1 %a) (prim buf_new %k4 %k0))
  ((%ok2 %b) (prim buf_new %k4 %k0))
  ((%a1 %oks) (prim buf_set %a %k0 %k9))
  (%fa (prim buf_freeze %a1))
  (%fb (prim buf_freeze %b))
  (results %fa %fb))"#;
    assert_eq!(
        three_way(src, &[]),
        vec![r_bytes(&[9, 0, 0, 0]), r_bytes(&[0, 0, 0, 0])]
    );
}

#[test]
fn linearity_is_enforced() {
    let twice = r#"(program [] () -> (bytes bytes)
  (%k4 (const i64 4))
  (%k0 (const i64 0))
  ((%ok %a) (prim buf_new %k4 %k0))
  (%x (prim buf_freeze %a))
  (%y (prim buf_freeze %a))
  (results %x %y))"#;
    let err = canonicalize_and_hash(&parse_program(twice).unwrap()).unwrap_err();
    assert!(format!("{err}").contains("used 2 times"), "{err}");

    let dropped = r#"(program [] () -> (bool)
  (%k4 (const i64 4))
  (%k0 (const i64 0))
  ((%ok %a) (prim buf_new %k4 %k0))
  (results %ok))"#;
    let err = canonicalize_and_hash(&parse_program(dropped).unwrap()).unwrap_err();
    assert!(format!("{err}").contains("unconsumed"), "{err}");
}

#[test]
fn buf_never_crosses_the_program_boundary() {
    // A Buf result: every engine refuses at the boundary.
    let out = r#"(program [] () -> (buf)
  (%k4 (const i64 4))
  (%k0 (const i64 0))
  ((%ok %a) (prim buf_new %k4 %k0))
  (results %a))"#;
    let committed = canonicalize_and_hash(&parse_program(out).unwrap()).unwrap();
    assert!(exec_with_resolver(&committed, vec![], &mut Pure, &EmptyResolver, 1_000).is_err());
    let image = compile_to_bytecode(&committed);
    assert!(birc_exec(&image, vec![], &mut Pure, &EmptyResolver, 1_000).is_err());
    let exec_bytes = image.to_exec_bytes();
    let xip = XipImage::validate(&exec_bytes, EFFECT_PURE).unwrap();
    let mut scratch: VmScratch<32, 64> = VmScratch::new();
    assert!(embed_exec(
        &xip,
        &[],
        &mut Pure,
        &SliceResolver(&[]),
        &mut scratch,
        1_000
    )
    .is_err());

    // A Buf argument: there is no host value that can be one.
    let arg = r#"(program [] ((%b buf)) -> (bytes)
  (%x (prim buf_freeze %b))
  (results %x))"#;
    let committed = canonicalize_and_hash(&parse_program(arg).unwrap()).unwrap();
    assert!(exec_with_resolver(
        &committed,
        vec![HostArg::Bytes(vec![1])],
        &mut Pure,
        &EmptyResolver,
        1_000
    )
    .is_err());
}

#[test]
fn buf_cannot_be_a_sum_field() {
    let src = r#"(program [] ((%b buf)) -> ((sum (buf) ()))
  (%s (inject (sum (buf) ()) 0 %b))
  (results %s))"#;
    assert!(parse_program(src)
        .map_err(|e| e.to_string())
        .and_then(|p| canonicalize_and_hash(&p).map_err(|e| e.to_string()))
        .is_err());
}

#[test]
fn llvm_refuses_buf() {
    let committed = canonicalize_and_hash(&parse_program(TRIPLE).unwrap()).unwrap();
    match emit_llvm_module(&committed, &EmptyResolver) {
        Err(LlvmError::Unsupported(msg)) => assert!(msg.contains("Buf"), "{msg}"),
        other => panic!("expected Unsupported, got {other:?}"),
    }
}
