//! perf02: pure surface expression sugar (inline literals, nested pure single-output
//! expressions, variadic concat, `((%x) expr)`). Everything desugars in the parser into the same
//! flat SSA graph, so canonical hashes and printed form must match the hand-flattened programs.

use binaric::bytecode::{compile_to_bytecode, vm_exec as birc_exec};
use binaric::hash::canonicalize_and_hash;
use binaric::interp::{exec_with_resolver, EmptyResolver, HostArg, HostEnv, HostResult};
use binaric::sexpr::{parse_program, print_program};

struct Pure;
impl HostEnv for Pure {
    fn stdout_write(&mut self, _msg: &str) {}
}

fn hash(src: &str) -> String {
    let prog = parse_program(src).unwrap_or_else(|e| panic!("parse failed: {e}\n{src}"));
    canonicalize_and_hash(&prog)
        .unwrap_or_else(|e| panic!("check failed: {e:?}\n{src}"))
        .hash_hex()
}

fn parse_err(src: &str) -> String {
    parse_program(src)
        .expect_err("should be rejected")
        .to_string()
}

/// Runs on interp and BIRC, asserts agreement, returns the results.
fn run(src: &str, args: Vec<HostArg>) -> Vec<HostResult> {
    let committed = canonicalize_and_hash(&parse_program(src).unwrap()).unwrap();
    let a = exec_with_resolver(&committed, args.clone(), &mut Pure, &EmptyResolver, 100_000)
        .expect("interp run");
    let image = compile_to_bytecode(&committed);
    let b = birc_exec(&image, args, &mut Pure, &EmptyResolver, 100_000).expect("birc run");
    assert_eq!(a, b, "interp and BIRC disagree");
    a
}

fn assert_same(sugar: &str, flat: &str) {
    assert_eq!(hash(sugar), hash(flat), "hash differs\n{sugar}\nvs\n{flat}");
    assert_eq!(
        print_program(&parse_program(sugar).unwrap()),
        print_program(&parse_program(flat).unwrap()),
        "printed form differs"
    );
}

#[test]
fn nested_prims_and_literals_match_flat_ssa() {
    let sugar = r#"(program [] ((%x i64)) -> (bool)
  (%r (prim eq (prim add %x 1) 5))
  (results %r))"#;
    let flat = r#"(program [] ((%x i64)) -> (bool)
  (%one (const i64 1))
  (%s (prim add %x %one))
  (%five (const i64 5))
  (%r (prim eq %s %five))
  (results %r))"#;
    assert_same(sugar, flat);
    assert_eq!(
        run(sugar, vec![HostArg::I64(4)]),
        vec![HostResult::Bool(true)]
    );
    assert_eq!(
        run(sugar, vec![HostArg::I64(5)]),
        vec![HostResult::Bool(false)]
    );
}

#[test]
fn const_form_and_select_nest() {
    let sugar = r#"(program [] ((%x i64)) -> (i64)
  (%r (prim add (const i64 7) (select (prim lt %x 0) 1 2)))
  (results %r))"#;
    let flat = r#"(program [] ((%x i64)) -> (i64)
  (%seven (const i64 7))
  (%zero (const i64 0))
  (%c (prim lt %x %zero))
  (%one (const i64 1))
  (%two (const i64 2))
  (%s (select %c %one %two))
  (%r (prim add %seven %s))
  (results %r))"#;
    assert_same(sugar, flat);
    assert_eq!(run(sugar, vec![HostArg::I64(-3)]), vec![HostResult::I64(8)]);
    assert_eq!(run(sugar, vec![HostArg::I64(3)]), vec![HostResult::I64(9)]);
}

#[test]
fn variadic_str_concat_left_folds() {
    let sugar = r#"(program [] ((%k str) (%n i64)) -> (str)
  (%r (prim str_concat "{\"k\":\"" %k "\",\"n\":" (prim i64_to_str %n) "}"))
  (results %r))"#;
    let flat = r#"(program [] ((%k str) (%n i64)) -> (str)
  (%a (const str "{\"k\":\""))
  (%b (const str "\",\"n\":"))
  (%ns (prim i64_to_str %n))
  (%c (const str "}"))
  (%t1 (prim str_concat %a %k))
  (%t2 (prim str_concat %t1 %b))
  (%t3 (prim str_concat %t2 %ns))
  (%r (prim str_concat %t3 %c))
  (results %r))"#;
    assert_same(sugar, flat);
    assert_eq!(
        run(sugar, vec![HostArg::Str("a".into()), HostArg::I64(5)]),
        vec![HostResult::Str("{\"k\":\"a\",\"n\":5}".into())]
    );
}

#[test]
fn variadic_bytes_concat_and_arity_errors() {
    let sugar = r#"(program [] ((%b bytes)) -> (bytes)
  (%r (prim bytes_concat %b #x"0102" %b))
  (results %r))"#;
    let flat = r#"(program [] ((%b bytes)) -> (bytes)
  (%k (const bytes #x"0102"))
  (%t (prim bytes_concat %b %k))
  (%r (prim bytes_concat %t %b))
  (results %r))"#;
    assert_same(sugar, flat);
    assert_eq!(
        run(sugar, vec![HostArg::Bytes(vec![9])]),
        vec![HostResult::Bytes(vec![9, 1, 2, 9])]
    );

    // 2 operands: unchanged.
    let two = r#"(program [] ((%a str) (%b str)) -> (str)
  (%r (prim str_concat %a %b))
  (results %r))"#;
    assert!(parse_program(two).is_ok());

    for (op, ty) in [("str_concat", "str"), ("bytes_concat", "bytes")] {
        for operands in ["", "%a"] {
            let src = format!(
                "(program [] ((%a {ty})) -> ({ty})\n  (%r (prim {op} {operands}))\n  (results %r))"
            );
            let err = parse_err(&src);
            assert!(
                err.contains("at least 2 operands"),
                "{op} [{operands}]: {err}"
            );
        }
    }
}

#[test]
fn single_output_destructuring_form() {
    let paren = r#"(program [] ((%a i64)) -> (i64)
  ((%x) (prim add %a 1))
  (results %x))"#;
    let bare = r#"(program [] ((%a i64)) -> (i64)
  (%x (prim add %a 1))
  (results %x))"#;
    assert_same(paren, bare);
    assert_eq!(run(paren, vec![HostArg::I64(1)]), vec![HostResult::I64(2)]);
}

#[test]
fn nested_exprs_capture_outer_vars_in_if_match_theta_par() {
    // if
    let sugar = r#"(program [] ((%x i64)) -> (i64)
  (%c (prim lt %x 0))
  (%r (if %c
    (then (results (prim sub 0 %x)))
    (else (results (prim add %x 100)))))
  (results %r))"#;
    let flat = r#"(program [] ((%x i64)) -> (i64)
  (%z (const i64 0))
  (%c (prim lt %x %z))
  (%r (if %c
    (then (%z2 (const i64 0)) (%n (prim sub %z2 %x)) (results %n))
    (else (%h (const i64 100)) (%s (prim add %x %h)) (results %s))))
  (results %r))"#;
    assert_same(sugar, flat);
    assert_eq!(run(sugar, vec![HostArg::I64(-4)]), vec![HostResult::I64(4)]);
    assert_eq!(
        run(sugar, vec![HostArg::I64(4)]),
        vec![HostResult::I64(104)]
    );

    // match (sugar form with auto-capture of %base)
    let sugar = r#"(program [] ((%base i64) (%s (sum (i64) ()))) -> (i64)
  (%r (match %s
    (arm 0 (%v) (results (prim add %v (prim mul %base 2))))
    (arm 1 () (results (prim add %base 1)))))
  (results %r))"#;
    let flat = r#"(program [] ((%base i64) (%s (sum (i64) ()))) -> (i64)
  (%r (match %s
    (arm 0 (%v)
      (%two (const i64 2))
      (%m (prim mul %base %two))
      (%a (prim add %v %m))
      (results %a))
    (arm 1 ()
      (%one (const i64 1))
      (%a (prim add %base %one))
      (results %a))))
  (results %r))"#;
    assert_same(sugar, flat);
    let sum0 = HostArg::Sum {
        variants: vec![vec![binaric::ir::Type::I64], vec![]],
        tag: 0,
        fields: vec![HostArg::I64(5)],
    };
    let sum1 = HostArg::Sum {
        variants: vec![vec![binaric::ir::Type::I64], vec![]],
        tag: 1,
        fields: vec![],
    };
    assert_eq!(
        run(sugar, vec![HostArg::I64(10), sum0]),
        vec![HostResult::I64(25)]
    );
    assert_eq!(
        run(sugar, vec![HostArg::I64(10), sum1]),
        vec![HostResult::I64(11)]
    );

    // theta: sum 0..n with a captured outer step; literals live in the loop body.
    let sugar = r#"(program [] ((%n i64) (%step i64)) -> (i64)
  ((%i %acc) (theta ((%i i64 0) (%acc i64 0))
    (results (prim lt (prim add %i 1) %n)
             (prim add %i 1)
             (prim add %acc (prim mul %i %step)))))
  (results %acc))"#;
    let flat = r#"(program [] ((%n i64) (%step i64)) -> (i64)
  (%z (const i64 0))
  (%z2 (const i64 0))
  ((%i %acc) (theta ((%i i64 %z) (%acc i64 %z2))
    (%one (const i64 1))
    (%i1 (prim add %i %one))
    (%c (prim lt %i1 %n))
    (%m (prim mul %i %step))
    (%a (prim add %acc %m))
    (results %c %i1 %a)))
  (results %acc))"#;
    // Repeated `(prim add %i 1)` / `1` stay duplicated in the raw parse (canonical CSE merges
    // them), so only the hash is compared here.
    assert_eq!(hash(sugar), hash(flat));
    // n=4, step=3: acc = 3*(0+1+2+3) = 18
    assert_eq!(
        run(sugar, vec![HostArg::I64(4), HostArg::I64(3)]),
        vec![HostResult::I64(18)]
    );

    // par: branch sees outer %x through a nested expression.
    let sugar = r#"(program [] ((%x i64)) -> (i64 i64)
  ((%a %b) (par
    (branch (results (prim add %x 1)))
    (branch (results (prim mul %x 2)))))
  (results %a %b))"#;
    let flat = r#"(program [] ((%x i64)) -> (i64 i64)
  ((%a %b) (par
    (branch (%one (const i64 1)) (%s (prim add %x %one)) (results %s))
    (branch (%two (const i64 2)) (%m (prim mul %x %two)) (results %m))))
  (results %a %b))"#;
    assert_same(sugar, flat);
    assert_eq!(
        run(sugar, vec![HostArg::I64(6)]),
        vec![HostResult::I64(7), HostResult::I64(12)]
    );
}

#[test]
fn inline_literal_results_and_if_without_bindings() {
    let sugar = r#"(program [] () -> (bool i64 str)
  (results true 0 "ok"))"#;
    let flat = r#"(program [] () -> (bool i64 str)
  (%t (const bool true))
  (%z (const i64 0))
  (%s (const str "ok"))
  (results %t %z %s))"#;
    assert_same(sugar, flat);
    assert_eq!(
        run(sugar, vec![]),
        vec![
            HostResult::Bool(true),
            HostResult::I64(0),
            HostResult::Str("ok".into())
        ]
    );

    let sugar = r#"(program [] ((%x i64)) -> (str)
  (%r (if (prim lt %x 0) (then (results "neg")) (else (results "pos"))))
  (results %r))"#;
    let flat = r#"(program [] ((%x i64)) -> (str)
  (%z (const i64 0))
  (%c (prim lt %x %z))
  (%r (if %c
    (then (%n (const str "neg")) (results %n))
    (else (%p (const str "pos")) (results %p))))
  (results %r))"#;
    assert_same(sugar, flat);
    assert_eq!(
        run(sugar, vec![HostArg::I64(-1)]),
        vec![HostResult::Str("neg".into())]
    );
    assert_eq!(
        run(sugar, vec![HostArg::I64(1)]),
        vec![HostResult::Str("pos".into())]
    );
}

#[test]
fn nested_effectful_linear_or_multi_output_forms_are_rejected() {
    let rule = "cannot be nested in a value position";
    let cases: &[(&str, &str, &str)] = &[
        (
            "bedrock",
            "(program [io] ((%o (cap stdout))) -> (i64)\n  (%r (prim add 1 (bedrock stdout_write %o \"a\")))\n  (results %r))",
            "`bedrock`",
        ),
        (
            "call",
            // Pure single-output calls may nest (#28); an effectful one still may not.
            "(program [io] ((%x i64)) -> (i64)\n  (%r (prim add 1 (call #0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef [io] (i64) -> (i64) %x)))\n  (results %r))",
            "`call`",
        ),
        (
            "if",
            // A pure single-output `if` may nest (#28); one with two outputs still may not.
            "(program [] ((%c bool)) -> (i64)\n  (%r (prim add 1 (if %c (then (results 1 2)) (else (results 3 4)))))\n  (results %r))",
            "`if`",
        ),
        (
            "theta",
            "(program [] () -> (i64)\n  (%r (prim add 1 (theta ((%i i64 0)) (results false %i))))\n  (results %r))",
            "`theta`",
        ),
        (
            "buf_freeze",
            "(program [] ((%b buf)) -> (bytes)\n  (%r (prim bytes_concat (prim buf_freeze %b) #x\"00\"))\n  (results %r))",
            "`prim buf_freeze`",
        ),
        (
            "buf_new",
            "(program [] () -> (bool)\n  (%r (prim not (prim buf_new 4 0)))\n  (results %r))",
            "`prim buf_new`",
        ),
        (
            "bytes_at",
            "(program [] ((%b bytes)) -> (bool)\n  (%r (prim not (prim bytes_at %b 0)))\n  (results %r))",
            "`prim bytes_at`",
        ),
        (
            "div_s",
            "(program [] ((%x i64)) -> (i64)\n  (%r (prim add 1 (prim div_s %x 2)))\n  (results %r))",
            "`prim div_s`",
        ),
    ];
    for (name, src, needle) in cases {
        let err = parse_err(src);
        assert!(err.contains(rule), "{name}: {err}");
        assert!(err.contains(needle), "{name}: {err}");
        assert!(err.contains("must be bound first"), "{name}: {err}");
    }
}
