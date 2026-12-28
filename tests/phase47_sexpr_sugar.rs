//! phase47: nested pure `call` / `if`, `cond`, `define` and named theta state updates. All of it
//! is parser desugaring, so every sugared program must hash bit-identically to its flat form.

use binaric::hash::canonicalize_and_hash;
use binaric::interp::{exec_with_resolver, EmptyResolver, HostArg, HostEnv, HostResult};
use binaric::ir::{EffectMask, ResourceId, SubgraphHash, Type};
use binaric::sexpr::{
    parse_program_with_resolver, print_program, CallTargetResolver, ResolvedCallTarget,
};
use binaric::store::Store;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

struct Quiet;
impl HostEnv for Quiet {
    fn stdout_write(&mut self, _msg: &str) {}
}

/// A temp store holding the pure callee `@dbl`, removed on drop.
struct DblStore {
    path: PathBuf,
    store: Store,
}

impl DblStore {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "binaric_p47_{}_{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let store = Store::open(&path).unwrap();
        let dbl = r#"(program [] ((%x i64)) -> (i64)
  (%r (prim add %x %x))
  (results %r))"#;
        let committed =
            canonicalize_and_hash(&parse_program_with_resolver(dbl, None).unwrap()).unwrap();
        let hash = store.put(&committed).unwrap();
        store.bind_name("dbl", hash).unwrap();
        Self { path, store }
    }
}

impl Drop for DblStore {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Signature-only callees for the refusal cases.
struct Signatures;
impl CallTargetResolver for Signatures {
    fn resolve_call_target(&self, spec: &str) -> Result<ResolvedCallTarget, String> {
        let (effects, arg_types, result_types) = match spec {
            "eff" => (EffectMask::IO, vec![Type::I64], vec![Type::I64]),
            "two" => (
                EffectMask::PURE,
                vec![Type::I64],
                vec![Type::I64, Type::I64],
            ),
            "none" => (EffectMask::PURE, vec![Type::I64], vec![]),
            "takes_buf" => (EffectMask::PURE, vec![Type::Buf], vec![Type::I64]),
            "takes_cap" => (
                EffectMask::PURE,
                vec![Type::Cap(ResourceId::Stdout)],
                vec![Type::I64],
            ),
            "makes_buf" => (EffectMask::PURE, vec![Type::I64], vec![Type::Buf]),
            other => return Err(format!("unknown {other}")),
        };
        Ok(ResolvedCallTarget {
            hash: SubgraphHash([7; 32]),
            effects,
            arg_types,
            result_types,
        })
    }
}

fn hash_with(src: &str, resolver: Option<&dyn CallTargetResolver>) -> String {
    let prog = parse_program_with_resolver(src, resolver)
        .unwrap_or_else(|e| panic!("parse failed: {e}\n{src}"));
    canonicalize_and_hash(&prog)
        .unwrap_or_else(|e| panic!("check failed: {e:?}\n{src}"))
        .hash_hex()
}

fn assert_same_with(sugar: &str, flat: &str, resolver: Option<&dyn CallTargetResolver>) {
    assert_eq!(
        hash_with(sugar, resolver),
        hash_with(flat, resolver),
        "hash differs\n{sugar}\nvs\n{flat}"
    );
}

fn assert_same(sugar: &str, flat: &str) {
    assert_same_with(sugar, flat, None);
    // Sugar prints as the flat form, which reparses to the same hash.
    let printed = print_program(&parse_program_with_resolver(sugar, None).unwrap());
    assert_eq!(
        hash_with(&printed, None),
        hash_with(flat, None),
        "{printed}"
    );
}

fn run(src: &str, args: Vec<HostArg>) -> Vec<HostResult> {
    let prog = parse_program_with_resolver(src, None).unwrap();
    let committed = canonicalize_and_hash(&prog).unwrap();
    exec_with_resolver(&committed, args, &mut Quiet, &EmptyResolver, 100_000).expect("run")
}

fn parse_err(src: &str) -> String {
    parse_program_with_resolver(src, Some(&Signatures))
        .expect_err("should be rejected")
        .to_string()
}

fn check_err(src: &str) -> String {
    let prog = parse_program_with_resolver(src, None).expect("parses");
    format!(
        "{:?}",
        canonicalize_and_hash(&prog).expect_err("should fail the check")
    )
}

#[test]
fn nested_pure_call_matches_flat() {
    let s = DblStore::new();
    let sugar = r#"(program [] ((%x i64)) -> (i64)
  (results (prim add (call @dbl (call @dbl %x)) 1)))"#;
    let flat = r#"(program [] ((%x i64)) -> (i64)
  (%first (call @dbl %x))
  (%second (call @dbl %first))
  (%one (const i64 1))
  (%sum (prim add %second %one))
  (results %sum))"#;
    assert_same_with(sugar, flat, Some(&s.store));
}

#[test]
fn nested_pure_call_inside_theta_captures_like_flat() {
    let s = DblStore::new();
    let sugar = r#"(program [] ((%step i64) (%lim i64)) -> (i64)
  (%out
    (theta ((%i i64 0))
      (%ni (prim add %i (call @dbl %step)))
      (results (prim lt %ni %lim) %ni)))
  (results %out))"#;
    let flat = r#"(program [] ((%step i64) (%lim i64)) -> (i64)
  (%zero (const i64 0))
  (%out
    (theta ((%i i64 %zero))
      (%d (call @dbl %step))
      (%ni (prim add %i %d))
      (%c (prim lt %ni %lim))
      (results %c %ni)))
  (results %out))"#;
    assert_same_with(sugar, flat, Some(&s.store));
}

#[test]
fn nested_pure_if_matches_flat() {
    let sugar = r#"(program [] ((%x i64) (%lim i64)) -> (i64)
  (results (prim add (if (prim lt %x %lim) (then (results %x)) (else (results %lim))) 1)))"#;
    let flat = r#"(program [] ((%x i64) (%lim i64)) -> (i64)
  (%c (prim lt %x %lim))
  (%m (if %c (then (results %x)) (else (results %lim))))
  (%one (const i64 1))
  (%r (prim add %m %one))
  (results %r))"#;
    assert_same(sugar, flat);
    assert_eq!(
        run(sugar, vec![HostArg::I64(3), HostArg::I64(9)]),
        vec![HostResult::I64(4)]
    );
    assert_eq!(
        run(sugar, vec![HostArg::I64(30), HostArg::I64(9)]),
        vec![HostResult::I64(10)]
    );
}

const COND_FLAT: &str = r#"(program [] ((%x i64) (%a i64) (%b i64) (%c i64)) -> (i64)
  (%c0 (prim lt %x 0))
  (%r
    (if %c0
      (then (results %a))
      (else
        (%c1 (prim eq %x 0))
        (%inner
          (if %c1
            (then (results %b))
            (else
              (%c2 (prim lt %x 10))
              (%inner2
                (if %c2
                  (then (%s (prim add %c %x)) (results %s))
                  (else (results %c))))
              (results %inner2))))
        (results %inner))))
  (results %r))"#;

#[test]
fn multi_branch_cond_matches_nested_ifs() {
    let bound = r#"(program [] ((%x i64) (%a i64) (%b i64) (%c i64)) -> (i64)
  (%r
    (cond
      ((prim lt %x 0) (results %a))
      ((prim eq %x 0) (results %b))
      ((prim lt %x 10) (%s (prim add %c %x)) (results %s))
      (else (results %c))))
  (results %r))"#;
    let nested = r#"(program [] ((%x i64) (%a i64) (%b i64) (%c i64)) -> (i64)
  (results
    (cond
      ((prim lt %x 0) (results %a))
      ((prim eq %x 0) (results %b))
      ((prim lt %x 10) (results (prim add %c %x)))
      (else (results %c)))))"#;
    assert_same(bound, COND_FLAT);
    assert_same(nested, COND_FLAT);
    for (x, want) in [(-1, 100), (0, 200), (5, 305), (50, 300)] {
        let args = vec![
            HostArg::I64(x),
            HostArg::I64(100),
            HostArg::I64(200),
            HostArg::I64(300),
        ];
        assert_eq!(run(bound, args), vec![HostResult::I64(want)], "x={x}");
    }
}

#[test]
fn bound_cond_allows_multiple_and_linear_outputs() {
    let sugar = r#"(program [io] ((%x i64) (%o (cap stdout))) -> (i64 (cap stdout))
  ((%r %o2)
    (cond
      ((prim lt %x 0)
        (%o3 (bedrock stdout_write %o "neg"))
        (results 0 %o3))
      ((prim eq %x 0) (results 1 %o))
      (else (results %x %o))))
  (results %r %o2))"#;
    let flat = r#"(program [io] ((%x i64) (%o (cap stdout))) -> (i64 (cap stdout))
  (%c0 (prim lt %x 0))
  ((%r %o2)
    (if %c0
      (then
        (%o3 (bedrock stdout_write %o "neg"))
        (results 0 %o3))
      (else
        (%c1 (prim eq %x 0))
        ((%r1 %o4)
          (if %c1
            (then (results 1 %o))
            (else (results %x %o))))
        (results %r1 %o4))))
  (results %r %o2))"#;
    assert_same(sugar, flat);
}

#[test]
fn defines_of_every_literal_type_match_literals() {
    let sugar = r##"(program [] ((%x i64) (%s str) (%y bytes)) -> (i64 i64 i64 bool str bool)
  (define N 42)
  (define FLAG true)
  (define GREETING "hi")
  (define MAGIC #x"cafe")
  (%bare N)
  (%typed (const i64 N))
  (%a (prim add %x N))
  (%f (prim not FLAG))
  (%g (prim str_concat %s GREETING))
  (%m (prim bytes_eq %y MAGIC))
  (results %bare %typed %a %f %g %m))"##;
    let flat = r##"(program [] ((%x i64) (%s str) (%y bytes)) -> (i64 i64 i64 bool str bool)
  (%bare 42)
  (%typed (const i64 42))
  (%a (prim add %x 42))
  (%f (prim not true))
  (%g (prim str_concat %s "hi"))
  (%m (prim bytes_eq %y #x"cafe"))
  (results %bare %typed %a %f %g %m))"##;
    assert_same(sugar, flat);
}

#[test]
fn defines_are_visible_in_theta_and_branches() {
    let sugar = r#"(program [] () -> (i64)
  (define LIMIT 5)
  (define STEP 2)
  (%out
    (theta ((%i i64 0))
      (%ni (prim add %i (if (prim lt %i LIMIT) (then (results STEP)) (else (results 1)))))
      (results (prim lt %ni LIMIT) %ni)))
  (results %out))"#;
    let flat = r#"(program [] () -> (i64)
  (%out
    (theta ((%i i64 0))
      (%ni (prim add %i (if (prim lt %i 5) (then (results 2)) (else (results 1)))))
      (results (prim lt %ni 5) %ni)))
  (results %out))"#;
    assert_same(sugar, flat);
    assert_eq!(run(sugar, vec![]), vec![HostResult::I64(6)]);
}

#[test]
fn bad_defines_are_rejected() {
    let dup = parse_err("(program [] () -> (i64) (define N 1) (define N 2) (results N))");
    assert!(dup.contains("duplicate define 'N'"), "{dup}");
    for name in ["add", "i64", "true", "if", "io", "gt"] {
        let e = parse_err(&format!(
            "(program [] () -> (i64) (define {name} 1) (results 0))"
        ));
        assert!(e.contains("clashes with a reserved word"), "{name}: {e}");
    }
    let e = parse_err("(program [] () -> (i64) (define %n 1) (results 0))");
    assert!(e.contains("invalid constant name"), "{e}");
    let e = parse_err("(program [] ((%x i64)) -> (i64) (define N %x) (results N))");
    assert!(e.contains("expects a literal"), "{e}");
    let e = parse_err("(program [] () -> (i64) (%a 1) (define N 1) (results %a))");
    assert!(e.contains("only allowed between"), "{e}");
    let e = parse_err("(program [] () -> (str) (define N 1) (%s (const str N)) (results %s))");
    assert!(e.contains("has type i64, expected str"), "{e}");
}

#[test]
fn named_theta_update_matches_flat_for_pure_loop() {
    let sugar = r#"(program [] ((%k i64) (%m i64) (%lim i64)) -> (i64 i64 i64)
  ((%i2 %acc2 %bound)
    (theta ((%i i64 0) (%acc i64 0) (%n i64 %lim))
      (%ni (prim add %i 1))
      (next (prim lt %ni %n)
        (acc (prim add %acc %m))
        (i (prim add %ni (prim mul %k 0))))))
  (results %i2 %acc2 %bound))"#;
    let flat = r#"(program [] ((%k i64) (%m i64) (%lim i64)) -> (i64 i64 i64)
  ((%i2 %acc2 %bound)
    (theta ((%i i64 0) (%acc i64 0) (%n i64 %lim))
      (%ni (prim add %i 1))
      (results (prim lt %ni %n) (prim add %ni (prim mul %k 0)) (prim add %acc %m) %n)))
  (results %i2 %acc2 %bound))"#;
    assert_same(sugar, flat);
    let args = vec![HostArg::I64(9), HostArg::I64(10), HostArg::I64(3)];
    assert_eq!(
        run(sugar, args),
        vec![HostResult::I64(3), HostResult::I64(30), HostResult::I64(3)]
    );
}

#[test]
fn named_theta_update_matches_flat_with_linear_state() {
    let program = |tail: &str| {
        format!(
            r#"(program [io] ((%o (cap stdout)) (%b buf)) -> ((cap stdout) buf i64)
  ((%o2 %b2 %n)
    (theta ((%out (cap stdout) %o) (%data buf %b) (%i i64 0))
      (%w (bedrock stdout_write %out "tick"))
      (%ni (prim add %i 1))
      (%c (prim lt %ni 3))
      {tail}))
  (results %o2 %b2 %n))"#
        )
    };
    // `data` is a linear field the body never touches, so it is carried forward.
    assert_same(
        &program("(next %c (i %ni) (out %w))"),
        &program("(results %c %w %data %ni)"),
    );
}

#[test]
fn omitting_a_consumed_linear_field_fails_the_linearity_check() {
    let cap = r#"(program [io] ((%o (cap stdout))) -> ((cap stdout))
  ((%o2 %n)
    (theta ((%out (cap stdout) %o) (%i i64 0))
      (%w (bedrock stdout_write %out "tick"))
      (%ni (prim add %i 1))
      (next (prim lt %ni 3) (i %ni))))
  (results %o2))"#;
    let err = check_err(cap);
    assert!(
        err.contains("UseAfterMove") || err.contains("UnconsumedLinear"),
        "{err}"
    );

    let buf = r#"(program [] ((%b buf)) -> (buf)
  ((%b2 %n)
    (theta ((%data buf %b) (%i i64 0))
      (%frozen (prim buf_freeze %data))
      (%ni (prim add %i (prim bytes_len %frozen)))
      (next (prim lt %ni 3) (i %ni))))
  (results %b2))"#;
    let err = check_err(buf);
    assert!(
        err.contains("UseAfterMove") || err.contains("UnconsumedLinear"),
        "{err}"
    );
}

#[test]
fn bad_next_forms_are_rejected() {
    let theta = |next: &str| {
        format!("(program [] () -> (i64) (%r (theta ((%i i64 0)) {next})) (results %r))")
    };
    for (next, want) in [
        ("(next false (j 1))", "unknown theta state field 'j'"),
        ("(next false (%i 1))", "without '%'"),
        ("(next false (i 1) (i 2))", "duplicate theta state field"),
        ("(next false (i true))", "theta state field 'i' expects I64"),
        ("(next false (i))", "missing its value"),
        ("(next 1)", "continue-loop bool expects Bool"),
    ] {
        let e = parse_err(&theta(next));
        assert!(e.contains(want), "{next}: {e}");
    }
    let e = parse_err("(program [] () -> (i64) (next false))");
    assert!(e.contains("only valid as the terminator"), "{e}");
}

#[test]
fn nested_call_refusals_name_the_failed_condition() {
    for (callee, ty, want) in [
        ("eff", "i64", "it is effectful (effects [io])"),
        ("two", "i64", "it has 2 outputs"),
        ("none", "i64", "it has 0 outputs"),
        (
            "takes_buf",
            "buf",
            "it consumes a linear value (type 'buf')",
        ),
        (
            "takes_cap",
            "(cap stdout)",
            "it consumes a linear value (type '(cap stdout)')",
        ),
        (
            "makes_buf",
            "i64",
            "it produces a linear value (type 'buf')",
        ),
    ] {
        let e = parse_err(&format!(
            "(program [io] ((%a {ty})) -> (i64) (results (prim add (call @{callee} %a) 1)))"
        ));
        assert!(e.contains("`call` cannot be nested"), "{callee}: {e}");
        assert!(e.contains(want), "{callee}: {e}");
    }
}

#[test]
fn nested_if_and_cond_refusals_name_the_failed_condition() {
    for (args, body, want) in [
        (
            "(%o (cap stdout))",
            r#"(then (%w (bedrock stdout_write %o "x")) (results 1)) (else (results 2))"#,
            "it is effectful",
        ),
        (
            "(%b buf)",
            "(then (%f (prim buf_freeze %b)) (results 1)) (else (%g (prim buf_freeze %b)) (results 2))",
            "it consumes a linear value",
        ),
        (
            "(%x i64)",
            "(then ((%ok %n) (prim buf_new 4 0)) (results %n)) (else ((%ok2 %m) (prim buf_new 4 0)) (results %m))",
            "it produces a linear value",
        ),
        (
            "(%x i64)",
            "(then (results 1 2)) (else (results 3 4))",
            "it has 2 outputs",
        ),
    ] {
        let src = format!(
            "(program [io] ((%c bool) {args}) -> (i64) (results (prim add (if %c {body}) 1)))"
        );
        let e = parse_err(&src);
        assert!(e.contains("`if` cannot be nested"), "{e}");
        assert!(e.contains(want), "{want}: {e}");
    }
    let e = parse_err(
        "(program [] ((%c bool)) -> (i64) (results (prim add (cond (%c (results 1 2)) (else (results 3 4))) 1)))",
    );
    assert!(e.contains("`cond` cannot be nested"), "{e}");
    assert!(e.contains("it has 2 outputs"), "{e}");
}

#[test]
fn malformed_cond_is_rejected() {
    let cond =
        |body: &str| format!("(program [] ((%c bool)) -> (i64) (%r (cond {body})) (results %r))");
    for body in ["", "(else (results 1))", "(%c (results 1))"] {
        let e = parse_err(&cond(body));
        assert!(e.contains("cond requires at least one"), "{body}: {e}");
    }
    let e = parse_err(&cond("(1 (results 1)) (else (results 2))"));
    assert!(e.contains("cond condition expects Bool"), "{e}");
    let e = parse_err(&cond(
        "(%c (results 1)) (%c (results true)) (else (results false))",
    ));
    assert!(e.contains("cond clause results type mismatch"), "{e}");
}
