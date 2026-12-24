// Edge cases for the byte and string reads that now borrow their operands.
// Each program runs on the tree interpreter and the BIRC VM; both must agree
// with the expected values.

use binaric::bytecode::{compile_to_bytecode, vm_exec};
use binaric::hash::{canonicalize_and_hash, CommittedProgram};
use binaric::interp::{
    exec_with_resolver, EmptyResolver, HostArg, HostResult, InterpError, RecordingHost,
    SubgraphResolver, Value,
};
use binaric::ir::SubgraphHash;
use binaric::sexpr::{
    parse_program, parse_program_with_resolver, CallTargetResolver, ResolvedCallTarget,
};
use std::collections::BTreeMap;

fn run_both(tag: &str, src: &str, args: Vec<HostArg>) -> Vec<HostResult> {
    let parsed = parse_program(src).expect(tag);
    let prog = canonicalize_and_hash(&parsed).expect(tag);
    let bc = compile_to_bytecode(&prog);
    let mut h1 = RecordingHost::default();
    let r1 = exec_with_resolver(&prog, args.clone(), &mut h1, &EmptyResolver, 1_000)
        .unwrap_or_else(|e| panic!("{tag} interp failed: {e}"));
    let mut h2 = RecordingHost::default();
    let r2 = vm_exec(&bc, args, &mut h2, &EmptyResolver, 1_000)
        .unwrap_or_else(|e| panic!("{tag} VM failed: {e}"));
    assert_eq!(r1, r2, "{tag}: interp != VM");
    r1
}

const BYTES_CHAIN: &str = r#"(program [] ((%a bytes) (%i i64)) -> (i64 bool i64 bool i64)
  (%cat (prim bytes_concat %a %a))
  (%len (prim bytes_len %cat))
  ((%ok0 %b0) (prim bytes_at %cat %i))
  ((%ok1 %b1) (prim bytes_at %a %i))
  (results %len %ok0 %b0 %ok1 %b1))"#;

#[test]
fn bytes_at_and_len_on_node_outputs_and_args() {
    let a = || HostArg::Bytes(vec![0x10, 0x20]);
    // Index 3 is in the doubled value (10 20 10 20) but past the end of `a`.
    assert_eq!(
        run_both("chain_mid", BYTES_CHAIN, vec![a(), HostArg::I64(3)]),
        vec![
            HostResult::I64(4),
            HostResult::Bool(true),
            HostResult::I64(0x20),
            HostResult::Bool(false),
            HostResult::I64(0),
        ]
    );
    // First byte, and the last byte of the doubled value.
    assert_eq!(
        run_both("chain_first", BYTES_CHAIN, vec![a(), HostArg::I64(0)]),
        vec![
            HostResult::I64(4),
            HostResult::Bool(true),
            HostResult::I64(0x10),
            HostResult::Bool(true),
            HostResult::I64(0x10),
        ]
    );
    // (idx, doubled ok, doubled byte, arg ok, arg byte). `a` has length 2,
    // the doubled value has length 4.
    let cases: [(i64, bool, i64); 5] = [
        (-1, false, 0),
        (2, true, 0x10),
        (3, true, 0x20),
        (4, false, 0),
        (i64::MAX, false, 0),
    ];
    for (idx, ok0, b0) in cases {
        assert_eq!(
            run_both("chain_idx", BYTES_CHAIN, vec![a(), HostArg::I64(idx)]),
            vec![
                HostResult::I64(4),
                HostResult::Bool(ok0),
                HostResult::I64(b0),
                HostResult::Bool(idx == 0 || idx == 1),
                HostResult::I64(if idx == 0 || idx == 1 {
                    0x10 + 0x10 * idx
                } else {
                    0
                }),
            ],
            "idx {idx}"
        );
    }
}

#[test]
fn bytes_at_and_len_on_empty_bytes() {
    assert_eq!(
        run_both(
            "chain_empty",
            BYTES_CHAIN,
            vec![HostArg::Bytes(vec![]), HostArg::I64(0)]
        ),
        vec![
            HostResult::I64(0),
            HostResult::Bool(false),
            HostResult::I64(0),
            HostResult::Bool(false),
            HostResult::I64(0),
        ]
    );
}

#[test]
fn bytes_len_of_direct_argument() {
    let src = r#"(program [] ((%a bytes)) -> (i64)
  (%n (prim bytes_len %a))
  (results %n))"#;
    assert_eq!(
        run_both("len_arg", src, vec![HostArg::Bytes(vec![1, 2, 3])]),
        vec![HostResult::I64(3)]
    );
    assert_eq!(
        run_both("len_arg_empty", src, vec![HostArg::Bytes(vec![])]),
        vec![HostResult::I64(0)]
    );
}

#[test]
fn str_ops_borrow_and_keep_utf8_behavior() {
    let src = r#"(program [] ((%s str) (%b bytes)) -> (bool str bytes bool str)
  (%eq (prim str_eq %s %s))
  (%cat (prim str_concat %s %s))
  (%sb (prim str_as_bytes %s))
  ((%ok %sv) (prim str_from_bytes %b))
  (results %eq %cat %sb %ok %sv))"#;
    // Valid UTF-8 round trip with a multi-byte character.
    assert_eq!(
        run_both(
            "str_utf8",
            src,
            vec![
                HostArg::Str("h\u{e9}".to_string()),
                HostArg::Bytes(vec![0x68, 0xc3, 0xa9]),
            ],
        ),
        vec![
            HostResult::Bool(true),
            HostResult::Str("h\u{e9}h\u{e9}".to_string()),
            HostResult::Bytes(vec![0x68, 0xc3, 0xa9]),
            HostResult::Bool(true),
            HostResult::Str("h\u{e9}".to_string()),
        ]
    );
    // Invalid UTF-8 gives (false, "") and the empty string compares equal.
    assert_eq!(
        run_both(
            "str_invalid",
            src,
            vec![HostArg::Str(String::new()), HostArg::Bytes(vec![0xff])],
        ),
        vec![
            HostResult::Bool(true),
            HostResult::Str(String::new()),
            HostResult::Bytes(vec![]),
            HostResult::Bool(false),
            HostResult::Str(String::new()),
        ]
    );
}

#[test]
fn shared_bytes_and_str_debug_matches_vec_and_string() {
    assert_eq!(
        format!("{:?}", Value::Bytes(vec![1, 2, 255].into())),
        "Bytes([1, 2, 255])"
    );
    assert_eq!(
        format!("{:?}", Value::Bytes(Vec::new().into())),
        "Bytes([])"
    );
    assert_eq!(
        format!("{:?}", Value::Str("a\"b\n".to_string().into())),
        r#"Str("a\"b\n")"#
    );
    assert_eq!(
        format!("{:?}", Value::Str(String::new().into())),
        r#"Str("")"#
    );
}

const BYTE_AT: &str = r#"(program [] ((%b bytes) (%i i64)) -> (bool i64)
  ((%ok %v) (prim bytes_at %b %i))
  (results %ok %v))"#;

const SUM_CALL: &str = r#"(program [] ((%b bytes)) -> (i64)
  (%zero (const i64 0))
  (%one (const i64 1))
  (%len (prim bytes_len %b))
  ((%sum %idx)
    (theta ((%l_s i64 %zero) (%l_i i64 %zero))
      ((%hit %byte) (call @byte_at %b %l_i))
      (%s2 (prim add %l_s %byte))
      (%i2 (prim add %l_i %one))
      (%cont (prim lt %i2 %len))
      (results %cont %s2 %i2)))
  (results %sum))"#;

#[derive(Default)]
struct Named {
    by_name: BTreeMap<String, CommittedProgram>,
}

impl CallTargetResolver for Named {
    fn resolve_call_target(&self, spec: &str) -> Result<ResolvedCallTarget, String> {
        let c = self
            .by_name
            .get(spec)
            .ok_or_else(|| format!("unknown callee @{spec}"))?;
        let body = &c.program.regions[&c.program.body];
        Ok(ResolvedCallTarget {
            hash: SubgraphHash(c.hash),
            effects: c.program.declared_effects,
            arg_types: body.args.clone(),
            result_types: body.results.clone(),
        })
    }
}

impl SubgraphResolver for Named {
    fn resolve(&self, hash: SubgraphHash) -> Result<CommittedProgram, InterpError> {
        self.by_name
            .values()
            .find(|c| c.hash == hash.0)
            .cloned()
            .ok_or_else(|| InterpError::RuntimeError(format!("unresolved #{}", hash.to_hex())))
    }
}

fn interp_at(
    prog: &CommittedProgram,
    named: &Named,
    bytes: &[u8],
    fuel: u64,
) -> Option<Vec<HostResult>> {
    let mut h = RecordingHost::default();
    exec_with_resolver(
        prog,
        vec![HostArg::Bytes(bytes.to_vec())],
        &mut h,
        named,
        fuel,
    )
    .ok()
}

#[test]
fn theta_with_callee_same_result_and_fuel_on_both_engines() {
    let mut named = Named::default();
    named.by_name.insert(
        "byte_at".to_string(),
        canonicalize_and_hash(&parse_program(BYTE_AT).unwrap()).unwrap(),
    );
    let prog = canonicalize_and_hash(&parse_program_with_resolver(SUM_CALL, Some(&named)).unwrap())
        .unwrap();
    let bc = compile_to_bytecode(&prog);
    let bytes: Vec<u8> = (0u8..20).collect();
    let want = vec![HostResult::I64(190)];

    assert_eq!(interp_at(&prog, &named, &bytes, 100_000).unwrap(), want);
    let mut h = RecordingHost::default();
    let vm = vm_exec(
        &bc,
        vec![HostArg::Bytes(bytes.clone())],
        &mut h,
        &named,
        100_000,
    )
    .unwrap();
    assert_eq!(vm, want);

    // Smallest budget that completes on each engine must match.
    let min_interp = (1..=100_000u64)
        .find(|&f| interp_at(&prog, &named, &bytes, f).is_some())
        .unwrap();
    let min_vm = (1..=100_000u64)
        .find(|&f| {
            let mut h = RecordingHost::default();
            vm_exec(&bc, vec![HostArg::Bytes(bytes.clone())], &mut h, &named, f).is_ok()
        })
        .unwrap();
    assert_eq!(min_interp, min_vm, "fuel budget differs between engines");
}
