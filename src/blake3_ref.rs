// Copyright (c) 2026 Creative Artistic Technology Camp

use crate::bundle::{Bundle, BundleError};
use crate::hash::{canonicalize_and_hash, CommittedProgram};
use crate::interp::{InterpError, SubgraphResolver};
use crate::ir::SubgraphHash;
use crate::sexpr::{parse_program_with_resolver, CallTargetResolver, ResolvedCallTarget};
use crate::store::{Store, StoreError};
use std::collections::BTreeMap;
use std::sync::OnceLock;

const IV0: u64 = 0x6A09_E667;
const IV1: u64 = 0xBB67_AE85;
const IV2: u64 = 0x3C6E_F372;
const IV3: u64 = 0xA54F_F53A;
const IV4: u64 = 0x510E_527F;
const IV5: u64 = 0x9B05_688C;
const IV6: u64 = 0x1F83_D9AB;
const IV7: u64 = 0x5BE0_CD19;

const IV01: i64 = ((IV1 << 32) | IV0) as i64;
const IV23: i64 = ((IV3 << 32) | IV2) as i64;
const IV45: i64 = ((IV5 << 32) | IV4) as i64;
const IV67: i64 = ((IV7 << 32) | IV6) as i64;
const MASK32: i64 = 0xFFFF_FFFF;

pub const BLAKE3_SUBGRAPH_NAMES: [&str; 10] = [
    "blake3_load_u32_le",
    "blake3_load_block_half",
    "blake3_g",
    "blake3_compress",
    "blake3_u32_to_le_bytes",
    "blake3_cv_to_bytes",
    "blake3_chunk",
    "blake3_parent",
    "blake3_push_cv",
    "blake3_hash",
];

#[derive(Debug, Clone)]
pub struct Blake3RefGraph {
    pub root: CommittedProgram,
    pub root_hash: SubgraphHash,
    pub closure: BTreeMap<SubgraphHash, CommittedProgram>,
    pub named: BTreeMap<String, SubgraphHash>,
}

impl SubgraphResolver for Blake3RefGraph {
    fn resolve(&self, hash: SubgraphHash) -> Result<CommittedProgram, InterpError> {
        self.closure.get(&hash).cloned().ok_or_else(|| {
            InterpError::RuntimeError(format!(
                "missing subgraph #{} in BLAKE3 reference graph",
                hash.to_hex()
            ))
        })
    }
}

struct NamedResolver<'a> {
    by_name: &'a BTreeMap<String, SubgraphHash>,
    by_hash: &'a BTreeMap<SubgraphHash, CommittedProgram>,
}

impl CallTargetResolver for NamedResolver<'_> {
    fn resolve_call_target(&self, spec: &str) -> Result<ResolvedCallTarget, String> {
        let hash = self
            .by_name
            .get(spec)
            .copied()
            .ok_or_else(|| format!("unknown BLAKE3 helper subgraph '@{spec}'"))?;
        let committed = self
            .by_hash
            .get(&hash)
            .ok_or_else(|| format!("missing committed subgraph '#{}'", hash.to_hex()))?;
        let body = committed
            .program
            .regions
            .get(&committed.program.body)
            .ok_or_else(|| "missing body region".to_string())?;
        Ok(ResolvedCallTarget {
            hash,
            effects: committed.program.declared_effects,
            arg_types: body.args.clone(),
            result_types: body.results.clone(),
        })
    }
}

fn compile_subgraph(
    name: &str,
    src: &str,
    by_name: &mut BTreeMap<String, SubgraphHash>,
    by_hash: &mut BTreeMap<SubgraphHash, CommittedProgram>,
) -> CommittedProgram {
    let resolver = NamedResolver { by_name, by_hash };
    let prog = parse_program_with_resolver(src, Some(&resolver))
        .unwrap_or_else(|e| panic!("failed to parse BLAKE3 subgraph '{name}': {e}"));
    let committed = canonicalize_and_hash(&prog)
        .unwrap_or_else(|e| panic!("failed to canonicalize BLAKE3 subgraph '{name}': {e}"));
    let hash = SubgraphHash(committed.hash);
    by_name.insert(name.to_string(), hash);
    by_hash.insert(hash, committed.clone());
    committed
}

fn build_blake3_ref_graph() -> Blake3RefGraph {
    let mut by_name = BTreeMap::new();
    let mut by_hash = BTreeMap::new();

    // 1. blake3_load_u32_le: ((%b bytes) (%off i64)) -> (i64)
    let src_load_u32 = r#"(program [] ((%b bytes) (%off i64)) -> (i64)
  (%c1 (const i64 1))
  (%c2 (const i64 2))
  (%c3 (const i64 3))
  (%s8 (const i64 8))
  (%s16 (const i64 16))
  (%s24 (const i64 24))
  (%o1 (prim add %off %c1))
  (%o2 (prim add %off %c2))
  (%o3 (prim add %off %c3))
  ((%ok0 %b0) (prim bytes_at %b %off))
  ((%ok1 %b1) (prim bytes_at %b %o1))
  ((%ok2 %b2) (prim bytes_at %b %o2))
  ((%ok3 %b3) (prim bytes_at %b %o3))
  (%w1 (prim shl %b1 %s8))
  (%w2 (prim shl %b2 %s16))
  (%w3 (prim shl %b3 %s24))
  (%a01 (prim bitor %b0 %w1))
  (%a012 (prim bitor %a01 %w2))
  (%res (prim bitor %a012 %w3))
  (results %res))"#;
    compile_subgraph(
        "blake3_load_u32_le",
        src_load_u32,
        &mut by_name,
        &mut by_hash,
    );

    // 2. blake3_load_block_half: ((%b bytes) (%base i64)) -> (i64 x 8)
    let src_load_half = r#"(program [] ((%b bytes) (%base i64)) -> (i64 i64 i64 i64 i64 i64 i64 i64)
  (%c4 (const i64 4))
  (%c8 (const i64 8))
  (%c12 (const i64 12))
  (%c16 (const i64 16))
  (%c20 (const i64 20))
  (%c24 (const i64 24))
  (%c28 (const i64 28))
  (%o1 (prim add %base %c4))
  (%o2 (prim add %base %c8))
  (%o3 (prim add %base %c12))
  (%o4 (prim add %base %c16))
  (%o5 (prim add %base %c20))
  (%o6 (prim add %base %c24))
  (%o7 (prim add %base %c28))
  (%m0 (call @blake3_load_u32_le %b %base))
  (%m1 (call @blake3_load_u32_le %b %o1))
  (%m2 (call @blake3_load_u32_le %b %o2))
  (%m3 (call @blake3_load_u32_le %b %o3))
  (%m4 (call @blake3_load_u32_le %b %o4))
  (%m5 (call @blake3_load_u32_le %b %o5))
  (%m6 (call @blake3_load_u32_le %b %o6))
  (%m7 (call @blake3_load_u32_le %b %o7))
  (results %m0 %m1 %m2 %m3 %m4 %m5 %m6 %m7))"#;
    compile_subgraph(
        "blake3_load_block_half",
        src_load_half,
        &mut by_name,
        &mut by_hash,
    );

    // 3. blake3_g: quarter round ((%a %b %c %d %mx %my)) -> (%a' %b' %c' %d')
    let src_g = format!(
        r#"(program [] ((%a i64) (%b i64) (%c i64) (%d i64) (%mx i64) (%my i64)) -> (i64 i64 i64 i64)
  (%mask (const i64 {MASK32}))
  (%r16 (const i64 16))
  (%r12 (const i64 12))
  (%l20 (const i64 20))
  (%r8 (const i64 8))
  (%l24 (const i64 24))
  (%r7 (const i64 7))
  (%l25 (const i64 25))
  (%ab (prim add %a %b))
  (%abm (prim add %ab %mx))
  (%a1 (prim bitand %abm %mask))
  (%x1 (prim bitxor %d %a1))
  (%x1r (prim shr_u %x1 %r16))
  (%x1l (prim shl %x1 %r16))
  (%x1lm (prim bitand %x1l %mask))
  (%d1 (prim bitor %x1r %x1lm))
  (%cd1 (prim add %c %d1))
  (%c1 (prim bitand %cd1 %mask))
  (%x2 (prim bitxor %b %c1))
  (%x2r (prim shr_u %x2 %r12))
  (%x2l (prim shl %x2 %l20))
  (%x2lm (prim bitand %x2l %mask))
  (%b1 (prim bitor %x2r %x2lm))
  (%a1b1 (prim add %a1 %b1))
  (%a1b1m (prim add %a1b1 %my))
  (%a2 (prim bitand %a1b1m %mask))
  (%x3 (prim bitxor %d1 %a2))
  (%x3r (prim shr_u %x3 %r8))
  (%x3l (prim shl %x3 %l24))
  (%x3lm (prim bitand %x3l %mask))
  (%d2 (prim bitor %x3r %x3lm))
  (%c1d2 (prim add %c1 %d2))
  (%c2 (prim bitand %c1d2 %mask))
  (%x4 (prim bitxor %b1 %c2))
  (%x4r (prim shr_u %x4 %r7))
  (%x4l (prim shl %x4 %l25))
  (%x4lm (prim bitand %x4l %mask))
  (%b2 (prim bitor %x4r %x4lm))
  (results %a2 %b2 %c2 %d2))"#
    );
    compile_subgraph("blake3_g", &src_g, &mut by_name, &mut by_hash);

    // 4. blake3_compress: ((%cv01..%cv67) (%block bytes) (%counter i64) (%block_len i64) (%flags i64)) -> (i64 x 4)
    let src_compress = format!(
        r#"(program [] ((%cv01 i64) (%cv23 i64) (%cv45 i64) (%cv67 i64) (%block bytes) (%counter i64) (%block_len i64) (%flags i64)) -> (i64 i64 i64 i64)
  (%mask (const i64 {MASK32}))
  (%s32 (const i64 32))
  (%c0 (const i64 0))
  (%v0 (prim bitand %cv01 %mask))
  (%v1 (prim shr_u %cv01 %s32))
  (%v2 (prim bitand %cv23 %mask))
  (%v3 (prim shr_u %cv23 %s32))
  (%v4 (prim bitand %cv45 %mask))
  (%v5 (prim shr_u %cv45 %s32))
  (%v6 (prim bitand %cv67 %mask))
  (%v7 (prim shr_u %cv67 %s32))
  (%v8 (const i64 {IV0}))
  (%v9 (const i64 {IV1}))
  (%v10 (const i64 {IV2}))
  (%v11 (const i64 {IV3}))
  (%v12 (prim bitand %counter %mask))
  (%v13 (prim shr_u %counter %s32))
  (%v14 (prim bitand %block_len %mask))
  (%v15 (prim bitand %flags %mask))
  ((%m0 %m1 %m2 %m3 %m4 %m5 %m6 %m7) (call @blake3_load_block_half %block %c0))
  ((%m8 %m9 %m10 %m11 %m12 %m13 %m14 %m15) (call @blake3_load_block_half %block %s32))
  ((%fr %fv0 %fv1 %fv2 %fv3 %fv4 %fv5 %fv6 %fv7 %fv8 %fv9 %fv10 %fv11 %fv12 %fv13 %fv14 %fv15 %fm0 %fm1 %fm2 %fm3 %fm4 %fm5 %fm6 %fm7 %fm8 %fm9 %fm10 %fm11 %fm12 %fm13 %fm14 %fm15)
    (theta ((%r i64 %c0) (%tv0 i64 %v0) (%tv1 i64 %v1) (%tv2 i64 %v2) (%tv3 i64 %v3) (%tv4 i64 %v4) (%tv5 i64 %v5) (%tv6 i64 %v6) (%tv7 i64 %v7) (%tv8 i64 %v8) (%tv9 i64 %v9) (%tv10 i64 %v10) (%tv11 i64 %v11) (%tv12 i64 %v12) (%tv13 i64 %v13) (%tv14 i64 %v14) (%tv15 i64 %v15) (%tm0 i64 %m0) (%tm1 i64 %m1) (%tm2 i64 %m2) (%tm3 i64 %m3) (%tm4 i64 %m4) (%tm5 i64 %m5) (%tm6 i64 %m6) (%tm7 i64 %m7) (%tm8 i64 %m8) (%tm9 i64 %m9) (%tm10 i64 %m10) (%tm11 i64 %m11) (%tm12 i64 %m12) (%tm13 i64 %m13) (%tm14 i64 %m14) (%tm15 i64 %m15))
      ((%a0 %a4 %a8 %a12) (call @blake3_g %tv0 %tv4 %tv8 %tv12 %tm0 %tm1))
      ((%a1 %a5 %a9 %a13) (call @blake3_g %tv1 %tv5 %tv9 %tv13 %tm2 %tm3))
      ((%a2 %a6 %a10 %a14) (call @blake3_g %tv2 %tv6 %tv10 %tv14 %tm4 %tm5))
      ((%a3 %a7 %a11 %a15) (call @blake3_g %tv3 %tv7 %tv11 %tv15 %tm6 %tm7))
      ((%b0 %b5 %b10 %b15) (call @blake3_g %a0 %a5 %a10 %a15 %tm8 %tm9))
      ((%b1 %b6 %b11 %b12) (call @blake3_g %a1 %a6 %a11 %a12 %tm10 %tm11))
      ((%b2 %b7 %b8 %b13) (call @blake3_g %a2 %a7 %a8 %a13 %tm12 %tm13))
      ((%b3 %b4 %b9 %b14) (call @blake3_g %a3 %a4 %a9 %a14 %tm14 %tm15))
      (%one (const i64 1))
      (%seven (const i64 7))
      (%r_next (prim add %r %one))
      (%cont (prim lt %r_next %seven))
      (results %cont %r_next %b0 %b1 %b2 %b3 %b4 %b5 %b6 %b7 %b8 %b9 %b10 %b11 %b12 %b13 %b14 %b15 %tm2 %tm6 %tm3 %tm10 %tm7 %tm0 %tm4 %tm13 %tm1 %tm11 %tm12 %tm5 %tm9 %tm14 %tm15 %tm8)))
  (%o0 (prim bitxor %fv0 %fv8))
  (%o1 (prim bitxor %fv1 %fv9))
  (%o2 (prim bitxor %fv2 %fv10))
  (%o3 (prim bitxor %fv3 %fv11))
  (%o4 (prim bitxor %fv4 %fv12))
  (%o5 (prim bitxor %fv5 %fv13))
  (%o6 (prim bitxor %fv6 %fv14))
  (%o7 (prim bitxor %fv7 %fv15))
  (%o1s (prim shl %o1 %s32))
  (%o3s (prim shl %o3 %s32))
  (%o5s (prim shl %o5 %s32))
  (%o7s (prim shl %o7 %s32))
  (%p01 (prim bitor %o0 %o1s))
  (%p23 (prim bitor %o2 %o3s))
  (%p45 (prim bitor %o4 %o5s))
  (%p67 (prim bitor %o6 %o7s))
  (results %p01 %p23 %p45 %p67))"#
    );
    compile_subgraph("blake3_compress", &src_compress, &mut by_name, &mut by_hash);

    // 5. blake3_u32_to_le_bytes: ((%w i64)) -> (bytes)
    let src_u32_le = r#"(program [] ((%w i64)) -> (bytes)
  (%m (const i64 255))
  (%s8 (const i64 8))
  (%s16 (const i64 16))
  (%s24 (const i64 24))
  (%w1 (prim shr_u %w %s8))
  (%w2 (prim shr_u %w %s16))
  (%w3 (prim shr_u %w %s24))
  (%b0 (prim bitand %w %m))
  (%b1 (prim bitand %w1 %m))
  (%b2 (prim bitand %w2 %m))
  (%b3 (prim bitand %w3 %m))
  (%y0 (prim bytes_of_u8 %b0))
  (%y1 (prim bytes_of_u8 %b1))
  (%y2 (prim bytes_of_u8 %b2))
  (%y3 (prim bytes_of_u8 %b3))
  (%y01 (prim bytes_concat %y0 %y1))
  (%y23 (prim bytes_concat %y2 %y3))
  (%res (prim bytes_concat %y01 %y23))
  (results %res))"#;
    compile_subgraph(
        "blake3_u32_to_le_bytes",
        src_u32_le,
        &mut by_name,
        &mut by_hash,
    );

    // 6. blake3_cv_to_bytes: ((%cv01..%cv67)) -> (bytes)
    let src_cv_bytes = format!(
        r#"(program [] ((%cv01 i64) (%cv23 i64) (%cv45 i64) (%cv67 i64)) -> (bytes)
  (%mask (const i64 {MASK32}))
  (%s32 (const i64 32))
  (%w0 (prim bitand %cv01 %mask))
  (%w1 (prim shr_u %cv01 %s32))
  (%w2 (prim bitand %cv23 %mask))
  (%w3 (prim shr_u %cv23 %s32))
  (%w4 (prim bitand %cv45 %mask))
  (%w5 (prim shr_u %cv45 %s32))
  (%w6 (prim bitand %cv67 %mask))
  (%w7 (prim shr_u %cv67 %s32))
  (%y0 (call @blake3_u32_to_le_bytes %w0))
  (%y1 (call @blake3_u32_to_le_bytes %w1))
  (%y2 (call @blake3_u32_to_le_bytes %w2))
  (%y3 (call @blake3_u32_to_le_bytes %w3))
  (%y4 (call @blake3_u32_to_le_bytes %w4))
  (%y5 (call @blake3_u32_to_le_bytes %w5))
  (%y6 (call @blake3_u32_to_le_bytes %w6))
  (%y7 (call @blake3_u32_to_le_bytes %w7))
  (%y01 (prim bytes_concat %y0 %y1))
  (%y23 (prim bytes_concat %y2 %y3))
  (%y45 (prim bytes_concat %y4 %y5))
  (%y67 (prim bytes_concat %y6 %y7))
  (%y03 (prim bytes_concat %y01 %y23))
  (%y47 (prim bytes_concat %y45 %y67))
  (%res (prim bytes_concat %y03 %y47))
  (results %res))"#
    );
    compile_subgraph(
        "blake3_cv_to_bytes",
        &src_cv_bytes,
        &mut by_name,
        &mut by_hash,
    );

    // 7. blake3_chunk: ((%chunk bytes) (%counter i64) (%is_root bool)) -> (i64 x 4)
    let src_chunk = format!(
        r#"(program [] ((%chunk bytes) (%counter i64) (%is_root bool)) -> (i64 i64 i64 i64)
  (%len (prim bytes_len %chunk))
  (%c0 (const i64 0))
  (%iv01 (const i64 {IV01}))
  (%iv23 (const i64 {IV23}))
  (%iv45 (const i64 {IV45}))
  (%iv67 (const i64 {IV67}))
  ((%fc %fl %fctr %froot %foff %r01 %r23 %r45 %r67)
    (theta ((%tc bytes %chunk) (%tl i64 %len) (%tctr i64 %counter) (%troot bool %is_root) (%off i64 %c0) (%cv01 i64 %iv01) (%cv23 i64 %iv23) (%cv45 i64 %iv45) (%cv67 i64 %iv67))
      (%k0 (const i64 0))
      (%k64 (const i64 64))
      (%rem (prim sub %tl %off))
      (%more (prim lt %k64 %rem))
      (%is_last (prim not %more))
      (%blen
        (if %more
          (then (%r64 (const i64 64)) (results %r64))
          (else (results %rem))))
      ((%sok %block) (prim bytes_slice %tc %off %blen))
      (%is_start (prim eq %off %k0))
      (%f_start
        (if %is_start
          (then (%k1 (const i64 1)) (results %k1))
          (else (%z0 (const i64 0)) (results %z0))))
      (%f_end
        (if %is_last
          (then (%k2 (const i64 2)) (results %k2))
          (else (%z1 (const i64 0)) (results %z1))))
      (%last_and_root (prim and %is_last %troot))
      (%f_root
        (if %last_and_root
          (then (%k8 (const i64 8)) (results %k8))
          (else (%z2 (const i64 0)) (results %z2))))
      (%f01 (prim bitor %f_start %f_end))
      (%flags (prim bitor %f01 %f_root))
      ((%ncv01 %ncv23 %ncv45 %ncv67) (call @blake3_compress %cv01 %cv23 %cv45 %cv67 %block %tctr %blen %flags))
      (%off_next (prim add %off %k64))
      (results %more %tc %tl %tctr %troot %off_next %ncv01 %ncv23 %ncv45 %ncv67)))
  (results %r01 %r23 %r45 %r67))"#
    );
    compile_subgraph("blake3_chunk", &src_chunk, &mut by_name, &mut by_hash);

    // 8. blake3_parent: ((%left bytes) (%right bytes) (%is_root bool)) -> (i64 x 4)
    let src_parent = format!(
        r#"(program [] ((%left bytes) (%right bytes) (%is_root bool)) -> (i64 i64 i64 i64)
  (%iv01 (const i64 {IV01}))
  (%iv23 (const i64 {IV23}))
  (%iv45 (const i64 {IV45}))
  (%iv67 (const i64 {IV67}))
  (%c0 (const i64 0))
  (%c64 (const i64 64))
  (%block (prim bytes_concat %left %right))
  (%flags
    (if %is_root
      (then (%f12 (const i64 12)) (results %f12))
      (else (%f4 (const i64 4)) (results %f4))))
  ((%r01 %r23 %r45 %r67) (call @blake3_compress %iv01 %iv23 %iv45 %iv67 %block %c0 %c64 %flags))
  (results %r01 %r23 %r45 %r67))"#
    );
    compile_subgraph("blake3_parent", &src_parent, &mut by_name, &mut by_hash);

    // 9. blake3_push_cv: ((%stack bytes) (%cv bytes) (%total_chunks i64)) -> (bytes)
    let src_push_cv = r#"(program [] ((%stack bytes) (%cv bytes) (%total_chunks i64)) -> (bytes)
  (%c1 (const i64 1))
  (%c0 (const i64 0))
  (%lsb (prim bitand %total_chunks %c1))
  (%even (prim eq %lsb %c0))
  (%res
    (if %even
      (then
        ((%fst %fcv %ftc)
          (theta ((%st bytes %stack) (%cur bytes %cv) (%tc i64 %total_chunks))
            (%k0 (const i64 0))
            (%k1 (const i64 1))
            (%k32 (const i64 32))
            (%z (const bool false))
            (%st_len (prim bytes_len %st))
            (%new_len (prim sub %st_len %k32))
            ((%ok1 %left) (prim bytes_slice %st %new_len %k32))
            ((%ok2 %st_pop) (prim bytes_slice %st %k0 %new_len))
            ((%p01 %p23 %p45 %p67) (call @blake3_parent %left %cur %z))
            (%next_cv (call @blake3_cv_to_bytes %p01 %p23 %p45 %p67))
            (%next_tc (prim shr_u %tc %k1))
            (%nlsb (prim bitand %next_tc %k1))
            (%cont (prim eq %nlsb %k0))
            (results %cont %st_pop %next_cv %next_tc)))
        (%joined (prim bytes_concat %fst %fcv))
        (results %joined))
      (else
        (%app (prim bytes_concat %stack %cv))
        (results %app))))
  (results %res))"#;
    compile_subgraph("blake3_push_cv", src_push_cv, &mut by_name, &mut by_hash);

    // 10. blake3_hash: ((%input bytes)) -> (bytes)
    let src_hash = r##"(program [] ((%input bytes)) -> (bytes)
  (%len (prim bytes_len %input))
  (%c1024 (const i64 1024))
  (%is_multi (prim lt %c1024 %len))
  (%digest
    (if %is_multi
      (then
        (%c0 (const i64 0))
        (%empty (const bytes #x""))
        ((%fin_in %fin_len %fin_off %fin_idx %fin_stack)
          (theta ((%ti bytes %input) (%tl i64 %len) (%off i64 %c0) (%idx i64 %c0) (%stack bytes %empty))
            (%k1 (const i64 1))
            (%k1024 (const i64 1024))
            (%zf (const bool false))
            ((%sok %ch) (prim bytes_slice %ti %off %k1024))
            ((%c01 %c23 %c45 %c67) (call @blake3_chunk %ch %idx %zf))
            (%cv_b (call @blake3_cv_to_bytes %c01 %c23 %c45 %c67))
            (%next_idx (prim add %idx %k1))
            (%next_stack (call @blake3_push_cv %stack %cv_b %next_idx))
            (%next_off (prim add %off %k1024))
            (%rem (prim sub %tl %next_off))
            (%more (prim lt %k1024 %rem))
            (results %more %ti %tl %next_off %next_idx %next_stack)))
        (%last_len (prim sub %fin_len %fin_off))
        ((%lok %last_ch) (prim bytes_slice %fin_in %fin_off %last_len))
        (%zf2 (const bool false))
        ((%l01 %l23 %l45 %l67) (call @blake3_chunk %last_ch %fin_idx %zf2))
        (%last_cv (call @blake3_cv_to_bytes %l01 %l23 %l45 %l67))
        ((%popped_st %root_cv)
          (theta ((%st bytes %fin_stack) (%cur bytes %last_cv))
            (%k0 (const i64 0))
            (%k32 (const i64 32))
            (%st_len (prim bytes_len %st))
            (%new_len (prim sub %st_len %k32))
            (%is_root (prim eq %new_len %k0))
            ((%ok1 %left) (prim bytes_slice %st %new_len %k32))
            ((%ok2 %st_pop) (prim bytes_slice %st %k0 %new_len))
            ((%p01 %p23 %p45 %p67) (call @blake3_parent %left %cur %is_root))
            (%next_cv (call @blake3_cv_to_bytes %p01 %p23 %p45 %p67))
            (%cont (prim not %is_root))
            (results %cont %st_pop %next_cv)))
        (results %root_cv))
      (else
        (%c0s (const i64 0))
        (%zt (const bool true))
        ((%s01 %s23 %s45 %s67) (call @blake3_chunk %input %c0s %zt))
        (%single_cv (call @blake3_cv_to_bytes %s01 %s23 %s45 %s67))
        (results %single_cv))))
  (results %digest))"##;
    let root = compile_subgraph("blake3_hash", src_hash, &mut by_name, &mut by_hash);
    let root_hash = SubgraphHash(root.hash);

    Blake3RefGraph {
        root,
        root_hash,
        closure: by_hash,
        named: by_name,
    }
}

pub fn blake3_ref_graph() -> &'static Blake3RefGraph {
    static GRAPH: OnceLock<Blake3RefGraph> = OnceLock::new();
    GRAPH.get_or_init(build_blake3_ref_graph)
}

pub fn blake3_hash_digest() -> SubgraphHash {
    blake3_ref_graph().root_hash
}

pub fn install_blake3_ref_into_store(
    store: &Store,
) -> Result<BTreeMap<String, SubgraphHash>, StoreError> {
    let graph = blake3_ref_graph();
    for name in BLAKE3_SUBGRAPH_NAMES {
        let hash = graph.named[name];
        store.put(&graph.closure[&hash])?;
        store.bind_name(name, hash)?;
    }
    Ok(graph.named.clone())
}

pub fn export_blake3_ref_bundle() -> Result<(Vec<u8>, Bundle), BundleError> {
    let graph = blake3_ref_graph();
    let roots = vec![("blake3_hash".to_string(), graph.root_hash)];
    let names: Vec<(String, SubgraphHash)> = graph
        .named
        .iter()
        .filter(|(n, _)| n.as_str() != "blake3_hash")
        .map(|(n, &h)| (n.clone(), h))
        .collect();
    let raw = Bundle::serialize(
        &roots,
        &graph.closure,
        Some(&names),
        Some("blake3_ref: pure white-box RFC BLAKE3-256 (10-subgraph closure)"),
    )?;
    let parsed = Bundle::from_bytes(&raw)?;
    Ok((raw, parsed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bytecode::{compile_to_bytecode, vm_exec};
    use crate::interp::{exec_with_resolver, HostArg, HostResult, RecordingHost};

    #[test]
    fn blake3_ref_builds_and_matches_official_vectors() {
        let g = blake3_ref_graph();
        assert_eq!(g.closure.len(), 10);
        assert_eq!(g.named.len(), 10);
        for name in BLAKE3_SUBGRAPH_NAMES {
            let h = g.named[name];
            let image = compile_to_bytecode(&g.closure[&h]);
            assert!(
                image.code.len() <= 256,
                "{name} exceeded MAX_INSTRS=256: {}",
                image.code.len()
            );
        }

        let image = compile_to_bytecode(&g.root);
        for len in [0usize, 1, 3, 63, 64, 65, 1024, 1025, 2048, 4097] {
            let input: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let expected = blake3::hash(&input).as_bytes().to_vec();

            let mut h1 = RecordingHost::default();
            let r1 = exec_with_resolver(
                &g.root,
                vec![HostArg::Bytes(input.clone())],
                &mut h1,
                g,
                500_000,
            )
            .unwrap_or_else(|e| panic!("interp failed at len={len}: {e}"));
            assert_eq!(
                r1,
                vec![HostResult::Bytes(expected.clone())],
                "interp len={len}"
            );

            let mut h2 = RecordingHost::default();
            let r2 = vm_exec(&image, vec![HostArg::Bytes(input)], &mut h2, g, 500_000)
                .unwrap_or_else(|e| panic!("vm failed at len={len}: {e}"));
            assert_eq!(r2, vec![HostResult::Bytes(expected)], "vm len={len}");
        }
    }
}
