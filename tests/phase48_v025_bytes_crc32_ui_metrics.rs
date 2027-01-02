//! v0.25 additive (Issues #29, #27, #26, #34):
//! - Byte search & little-endian integer prims across interp, BIRC, native ELF, and binaric-embed
//! - Pure IEEE 802.3 CRC-32 (`crc32`, wire op 208) with O(N) fuel and release 1 MiB timing check
//! - BUI1 `DrawTextFx` (`0x0A`), `ui_measure_text_fx` (209), `ui_text_advances` (210), and
//!   `ui_font_line_metrics` (211) on RecordingHost, binaric-embed, and native lowering refusal

use binaric::bui::{decode, draw_text_font_ids, BuiWriter, Cmd, MAX_FONT_SIZE_FX};
use binaric::bytecode::{compile_to_bytecode, vm_exec, BedrockExtOp, VmError};
use binaric::hash::{canonicalize_and_hash, CommittedProgram, HASH_FORMAT_VERSION};
use binaric::interp::{
    exec_with_resolver, EmptyResolver, HostArg, HostResult, InterpError, RecordingHost,
};
use binaric::ir::{BedrockId, CapLaw, EffectMask, PrimOp, ResourceId, Type, V025_BEDROCKS};
use binaric::llvm::{compile_to_native, emit_llvm_module, LlvmError};
use binaric::sexpr::{parse_program, print_program};
use binaric::ui::{EFBIG, EINVAL, ENOENT, ENOSYS, MAX_TEXT_ADVANCES_CHARS};
use binaric_embed::{
    bui_frame_errno as embed_bui_frame_errno, bytes_find_fuel, crc32_ieee_nostd,
    vm_exec as embed_vm_exec, EmbedError, EmbedHost, HostArg as EmbedHostArg, SliceResolver,
    VmScratch, XipImage,
};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

const FUEL: u64 = 1_000_000;
const SANS: &[u8] = include_bytes!("../crates/binaric-ui/fonts/sans.ttf");

fn commit(src: &str) -> CommittedProgram {
    let prog = parse_program(src).unwrap_or_else(|e| panic!("parse failed: {e}\n{src}"));
    canonicalize_and_hash(&prog).unwrap_or_else(|e| panic!("check failed: {e}\n{src}"))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_arg(bytes: &[u8]) -> String {
    format!("#x\"{}\"", hex(bytes))
}

struct NoHost;
impl EmbedHost for NoHost {
    fn stdout_write(&mut self, _msg: &str) {}
    fn kv_get(&mut self, _key: &str) -> i64 {
        0
    }
    fn kv_put(&mut self, _key: &str, _val: i64) {}
    fn clock_now_ms(&mut self) -> i64 {
        0
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "binaric-phase48-{label}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run_interp_birc(p: &CommittedProgram, args: &[HostArg]) -> Vec<HostResult> {
    let mut h1 = RecordingHost::default();
    let mut h2 = RecordingHost::default();
    let r1 = exec_with_resolver(p, args.to_vec(), &mut h1, &EmptyResolver, FUEL).expect("interp");
    let img = compile_to_bytecode(p);
    let r2 = vm_exec(&img, args.to_vec(), &mut h2, &EmptyResolver, FUEL).expect("BIRC");
    assert_eq!(r1, r2, "interp != BIRC");
    r1
}

fn run_embed(p: &CommittedProgram, args: &[EmbedHostArg<'_>]) -> Vec<HostResult> {
    let img = compile_to_bytecode(p).to_exec_bytes();
    let xip = XipImage::validate(&img, u64::MAX).expect("valid image");
    let mut scratch: VmScratch<256, 16384> = VmScratch::new();
    let outs = embed_vm_exec(
        &xip,
        args,
        &mut NoHost,
        &SliceResolver(&[]),
        &mut scratch,
        FUEL,
    )
    .expect("embed");
    binaric::embed_demo::embed_outputs_to_host(&xip, &outs).expect("outputs")
}

fn run_embed_with_fuel(
    p: &CommittedProgram,
    args: &[EmbedHostArg<'_>],
    fuel: u64,
) -> Result<Vec<HostResult>, EmbedError> {
    let img = compile_to_bytecode(p).to_exec_bytes();
    let xip = XipImage::validate(&img, u64::MAX).expect("valid image");
    let mut scratch: VmScratch<256, 16384> = VmScratch::new();
    let outs = embed_vm_exec(
        &xip,
        args,
        &mut NoHost,
        &SliceResolver(&[]),
        &mut scratch,
        fuel,
    )?;
    Ok(binaric::embed_demo::embed_outputs_to_host(&xip, &outs).expect("outputs"))
}

fn run_native(elf: &Path, args: &[String]) -> String {
    let out = Command::new(elf).args(args).output().expect("run elf");
    assert!(out.status.success(), "native failed: {out:?}");
    String::from_utf8(out.stdout).unwrap()
}

fn all_four_bytes_search(
    src: &str,
    elf: &Path,
    data: &[u8],
    start: i64,
    pat: &[u8],
    want: (bool, i64),
) {
    let p = commit(src);
    let hargs = [
        HostArg::Bytes(data.to_vec()),
        HostArg::I64(start),
        HostArg::Bytes(pat.to_vec()),
    ];
    let eargs = [
        EmbedHostArg::Bytes(data),
        EmbedHostArg::I64(start),
        EmbedHostArg::Bytes(pat),
    ];
    let exp = vec![HostResult::Bool(want.0), HostResult::I64(want.1)];
    assert_eq!(
        run_interp_birc(&p, &hargs),
        exp,
        "data={data:?} start={start} pat={pat:?}"
    );
    assert_eq!(
        run_embed(&p, &eargs),
        exp,
        "embed data={data:?} start={start} pat={pat:?}"
    );
    let got_native = run_native(elf, &[hex_arg(data), start.to_string(), hex_arg(pat)]);
    let exp_native = format!("{}\n{}\n", want.0, want.1);
    assert_eq!(
        got_native, exp_native,
        "native data={data:?} start={start} pat={pat:?}"
    );
}

// ---- Registry & additive invariants -----------------------------------------

#[test]
fn v025_registry_and_additive_invariants() {
    assert_eq!(HASH_FORMAT_VERSION, 3);
    let new_prims = [
        (PrimOp::BytesFind, "bytes_find", 44),
        (PrimOp::BytesFindAny, "bytes_find_any", 45),
        (PrimOp::BytesU16Le, "bytes_u16_le", 46),
        (PrimOp::BytesU32Le, "bytes_u32_le", 47),
        (PrimOp::BytesU64Le, "bytes_u64_le", 48),
        (PrimOp::BytesOfU16Le, "bytes_of_u16_le", 49),
        (PrimOp::BytesOfU32Le, "bytes_of_u32_le", 50),
        (PrimOp::BytesOfU64Le, "bytes_of_u64_le", 51),
        (PrimOp::BufSetU16Le, "buf_set_u16_le", 52),
        (PrimOp::BufSetU32Le, "buf_set_u32_le", 53),
        (PrimOp::BufSetU64Le, "buf_set_u64_le", 54),
    ];
    for (op, name, code) in new_prims {
        assert_eq!(op.name(), name);
        assert_eq!(op.wire_code(), code);
        assert_eq!(PrimOp::from_wire_code(code), Some(op));
        assert!(PrimOp::ALL.contains(&op));
    }

    assert_eq!(V025_BEDROCKS.len(), 4);
    assert_eq!(
        &BedrockId::ALL[BedrockId::ALL.len() - 17..BedrockId::ALL.len() - 13],
        &V025_BEDROCKS
    );
    assert_eq!(BedrockExtOp::from_u8(225), None);

    let w = || Type::Cap(ResourceId::Window);
    let rows = [
        (
            208u8,
            "crc32",
            "binaric.compress.crc32/1",
            EffectMask::PURE,
            vec![Type::Bytes],
            vec![Type::I64],
        ),
        (
            209,
            "ui_measure_text_fx",
            "binaric.ui.measure_text_fx/1",
            EffectMask::UI,
            vec![w(), Type::I64, Type::I64, Type::I64, Type::Str],
            vec![w(), Type::I64, Type::I64],
        ),
        (
            210,
            "ui_text_advances",
            "binaric.ui.text_advances/1",
            EffectMask::UI,
            vec![w(), Type::I64, Type::I64, Type::Str],
            vec![w(), Type::Bool, Type::Bytes, Type::I64],
        ),
        (
            211,
            "ui_font_line_metrics",
            "binaric.ui.font_line_metrics/1",
            EffectMask::UI,
            vec![w(), Type::I64, Type::I64],
            vec![
                w(),
                Type::Bool,
                Type::I64,
                Type::I64,
                Type::I64,
                Type::I64,
                Type::I64,
            ],
        ),
    ];
    for (id, (op, name, contract, effect, inputs, outputs)) in V025_BEDROCKS.into_iter().zip(rows) {
        assert_eq!(id.name(), name);
        assert_eq!(id.contract_id(), contract);
        assert_eq!(id.effect(), effect);
        assert_eq!(id.cap_law(), CapLaw::Preserve);
        assert_eq!(id.input_types(), inputs);
        assert_eq!(id.output_types(), outputs);
        assert!(!id.cnsa2_rejects());
        id.verify_cap_law();
        assert_eq!(BedrockExtOp::from_bedrock_id(id).map(|o| o as u8), Some(op));
        assert_eq!(
            BedrockExtOp::from_u8(op).map(|o| o.to_bedrock_id()),
            Some(id)
        );
    }

    for src in [
        BYTES_FIND,
        BYTES_FIND_ANY,
        BYTES_U16_LE,
        BYTES_U32_LE,
        BYTES_U64_LE,
        BYTES_OF_LE_NESTED,
        BUF_SET_LE,
        CRC32_PROG,
        MEASURE_FX_PROG,
        TEXT_ADVANCES_PROG,
        LINE_METRICS_PROG,
    ] {
        let p = commit(src);
        assert_eq!(commit(&print_program(&p.program)).hash, p.hash);
    }
}

// ---- Issue #29: byte search & LE integer prims ------------------------------

const BYTES_FIND: &str = r#"(program [] ((%d bytes) (%s i64) (%p bytes)) -> (bool i64)
  ((%ok %idx) (prim bytes_find %d %s %p))
  (results %ok %idx))"#;

const BYTES_FIND_ANY: &str = r#"(program [] ((%d bytes) (%s i64) (%n bytes)) -> (bool i64)
  ((%ok %idx) (prim bytes_find_any %d %s %n))
  (results %ok %idx))"#;

const BYTES_U16_LE: &str = r#"(program [] ((%d bytes) (%o i64)) -> (bool i64)
  ((%ok %v) (prim bytes_u16_le %d %o))
  (results %ok %v))"#;

const BYTES_U32_LE: &str = r#"(program [] ((%d bytes) (%o i64)) -> (bool i64)
  ((%ok %v) (prim bytes_u32_le %d %o))
  (results %ok %v))"#;

const BYTES_U64_LE: &str = r#"(program [] ((%d bytes) (%o i64)) -> (bool i64)
  ((%ok %v) (prim bytes_u64_le %d %o))
  (results %ok %v))"#;

const BYTES_OF_LE_NESTED: &str = r#"(program [] ((%a i64) (%b i64) (%c i64)) -> (bytes)
  (%out (prim bytes_concat
    (prim bytes_of_u16_le %a)
    (prim bytes_of_u32_le %b)
    (prim bytes_of_u64_le %c)))
  (results %out))"#;

const BUF_SET_LE: &str = r#"(program [] ((%init bytes) (%o i64) (%v16 i64) (%v32 i64) (%v64 i64)) -> (bool bool bool bytes)
  (%b0 (prim buf_of_bytes %init))
  ((%b1 %ok1) (prim buf_set_u16_le %b0 %o %v16))
  ((%b2 %ok2) (prim buf_set_u32_le %b1 %o %v32))
  ((%b3 %ok3) (prim buf_set_u64_le %b2 %o %v64))
  (%out (prim buf_freeze %b3))
  (results %ok1 %ok2 %ok3 %out))"#;

#[test]
fn bytes_find_and_find_any_cross_engine_and_adversarial() {
    let dir = TempDir::new("find");
    let find_elf = dir.0.join("find");
    let any_elf = dir.0.join("find_any");
    compile_to_native(&commit(BYTES_FIND), &EmptyResolver, &find_elf).expect("native find");
    compile_to_native(&commit(BYTES_FIND_ANY), &EmptyResolver, &any_elf).expect("native find_any");

    type SearchCase<'a> = (&'a [u8], i64, &'a [u8], (bool, i64));
    let find_cases: Vec<SearchCase<'_>> = vec![
        (b"", 0, b"", (true, 0)),
        (b"", 0, b"a", (false, 0)),
        (b"abc", 3, b"", (true, 3)),
        (b"abc", 4, b"", (false, 0)),
        (b"abc", -1, b"a", (false, 0)),
        (b"abc", i64::MAX, b"a", (false, 0)),
        (b"abc", 1, b"b", (true, 1)),
        (b"abc", 2, b"b", (false, 0)),
        // Tricky periodic / ell == n / 2 cases for Crochemore-Perrin Two-Way:
        (b"bbaba", 0, b"aba", (true, 2)),
        (b"xabaabaa", 0, b"aabaa", (true, 3)),
        (b"dbdddbddb", 0, b"dbddb", (true, 4)),
        (b"ababaababab", 0, b"ababab", (true, 5)),
        (b"aabaaabaabaaab", 1, b"aabaaab", (true, 7)),
        (b"aabaabaababa", 0, b"aababa", (true, 6)),
        (b"abababababaa", 0, b"ababaa", (true, 6)),
        (&[0x00, 0x80, 0xff, 0x00, 0x80], 1, &[0x00, 0x80], (true, 3)),
    ];
    for (data, start, pat, want) in find_cases {
        all_four_bytes_search(BYTES_FIND, &find_elf, data, start, pat, want);
    }

    let any_cases: Vec<SearchCase<'_>> = vec![
        (b"", 0, b"a", (false, 0)),
        (b"abc", 0, b"", (false, 0)),
        (b"abc", 3, b"abc", (false, 0)),
        (b"abc", -1, b"a", (false, 0)),
        (b"abc", i64::MAX, b"a", (false, 0)),
        (b"abcdef", 0, b"fe", (true, 4)),
        (b"abcdef", 5, b"de", (false, 0)),
        (&[0x01, 0x02, 0x80, 0xff], 0, &[0xff, 0x80], (true, 2)),
    ];
    for (data, start, needles, want) in any_cases {
        all_four_bytes_search(BYTES_FIND_ANY, &any_elf, data, start, needles, want);
    }
}

#[test]
fn bytes_find_two_way_exhaustive_binary() {
    for nlen in 1..=5 {
        let ncount = 1usize << nlen;
        for hlen in 0..=9 {
            let hcount = 1usize << hlen;
            let mut hay = vec![0u8; hlen];
            let mut pat = vec![0u8; nlen];
            for hmask in 0..hcount {
                for (i, slot) in hay.iter_mut().enumerate() {
                    *slot = b'a' + ((hmask >> i) & 1) as u8;
                }
                for nmask in 0..ncount {
                    for (i, slot) in pat.iter_mut().enumerate() {
                        *slot = b'a' + ((nmask >> i) & 1) as u8;
                    }
                    let exp = hay
                        .windows(nlen)
                        .position(|w| w == pat.as_slice())
                        .map_or((false, 0), |i| (true, i as i64));
                    let mut fuel = u64::MAX / 4;
                    let got = bytes_find_fuel(&hay, 0, &pat, &mut fuel).expect("fuel");
                    assert_eq!(got, exp, "hay={hay:?} pat={pat:?}");
                }
            }
        }
    }
}

#[test]
fn bytes_find_and_find_any_charge_fuel() {
    let mut hay = vec![b'a'; 4096];
    let pat = b"xyz";
    let mut early = vec![b'a'; 4096];
    early[10..13].copy_from_slice(pat);
    hay[4093..4096].copy_from_slice(pat);

    for (src, needle) in [(BYTES_FIND, &pat[..]), (BYTES_FIND_ANY, b"z")] {
        let p = commit(src);
        let img = compile_to_bytecode(&p);
        let late_args = vec![
            HostArg::Bytes(hay.clone()),
            HostArg::I64(0),
            HostArg::Bytes(needle.to_vec()),
        ];
        let early_args = vec![
            HostArg::Bytes(early.clone()),
            HostArg::I64(0),
            HostArg::Bytes(needle.to_vec()),
        ];
        let late_eargs = [
            EmbedHostArg::Bytes(&hay),
            EmbedHostArg::I64(0),
            EmbedHostArg::Bytes(needle),
        ];
        let early_eargs = [
            EmbedHostArg::Bytes(&early),
            EmbedHostArg::I64(0),
            EmbedHostArg::Bytes(needle),
        ];

        assert_eq!(
            exec_with_resolver(
                &p,
                late_args.clone(),
                &mut RecordingHost::default(),
                &EmptyResolver,
                5
            ),
            Err(InterpError::OutOfFuel)
        );
        assert!(matches!(
            vm_exec(
                &img,
                late_args.clone(),
                &mut RecordingHost::default(),
                &EmptyResolver,
                5
            ),
            Err(VmError::OutOfFuel(_))
        ));
        assert!(matches!(
            run_embed_with_fuel(&p, &late_eargs, 5),
            Err(EmbedError::OutOfFuel { .. })
        ));

        // Early match succeeds with the same tiny fuel budget.
        let exp_early = if src == BYTES_FIND { 10 } else { 12 };
        assert_eq!(
            exec_with_resolver(
                &p,
                early_args.clone(),
                &mut RecordingHost::default(),
                &EmptyResolver,
                5
            )
            .unwrap(),
            vec![HostResult::Bool(true), HostResult::I64(exp_early)]
        );
        assert_eq!(
            vm_exec(
                &img,
                early_args,
                &mut RecordingHost::default(),
                &EmptyResolver,
                5
            )
            .unwrap(),
            vec![HostResult::Bool(true), HostResult::I64(exp_early)]
        );
        assert_eq!(
            run_embed_with_fuel(&p, &early_eargs, 5).unwrap(),
            vec![HostResult::Bool(true), HostResult::I64(exp_early)]
        );

        // Adequate fuel finds the match at the tail.
        let exp_late = if src == BYTES_FIND { 4093 } else { 4095 };
        assert_eq!(
            exec_with_resolver(
                &p,
                late_args.clone(),
                &mut RecordingHost::default(),
                &EmptyResolver,
                64
            )
            .unwrap(),
            vec![HostResult::Bool(true), HostResult::I64(exp_late)]
        );
        assert_eq!(
            vm_exec(
                &img,
                late_args,
                &mut RecordingHost::default(),
                &EmptyResolver,
                64
            )
            .unwrap(),
            vec![HostResult::Bool(true), HostResult::I64(exp_late)]
        );
        assert_eq!(
            run_embed_with_fuel(&p, &late_eargs, 64).unwrap(),
            vec![HostResult::Bool(true), HostResult::I64(exp_late)]
        );
    }
}

#[test]
fn le_integer_prims_agree_across_all_four_engines() {
    let dir = TempDir::new("le");
    let data: Vec<u8> = vec![
        0x01, 0x80, 0x00, 0x80, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    ];

    for (src, name, cases) in [
        (
            BYTES_U16_LE,
            "u16",
            vec![
                (0i64, (true, 0x8001i64)),
                (10, (true, 0xffff)),
                (11, (false, 0)),
                (-1, (false, 0)),
                (i64::MAX, (false, 0)),
            ],
        ),
        (
            BYTES_U32_LE,
            "u32",
            vec![
                (0, (true, 0x8000_8001)),
                (8, (true, 0xffff_ffff)),
                (9, (false, 0)),
                (-1, (false, 0)),
                (i64::MAX, (false, 0)),
            ],
        ),
        (
            BYTES_U64_LE,
            "u64",
            vec![
                (
                    0,
                    (true, i64::from_le_bytes(data[0..8].try_into().unwrap())),
                ),
                (4, (true, -1)),
                (5, (false, 0)),
                (-1, (false, 0)),
                (i64::MAX, (false, 0)),
            ],
        ),
    ] {
        let p = commit(src);
        let elf = dir.0.join(name);
        compile_to_native(&p, &EmptyResolver, &elf).expect("native");
        for (off, want) in cases {
            let exp = vec![HostResult::Bool(want.0), HostResult::I64(want.1)];
            assert_eq!(
                run_interp_birc(&p, &[HostArg::Bytes(data.clone()), HostArg::I64(off)]),
                exp,
                "{name} off={off}"
            );
            assert_eq!(
                run_embed(&p, &[EmbedHostArg::Bytes(&data), EmbedHostArg::I64(off)]),
                exp,
                "embed {name} off={off}"
            );
            assert_eq!(
                run_native(&elf, &[hex_arg(&data), off.to_string()]),
                format!("{}\n{}\n", want.0, want.1),
                "native {name} off={off}"
            );
        }
    }

    // Nested `bytes_of_u*_le` with truncation and negative `i64`.
    let p_of = commit(BYTES_OF_LE_NESTED);
    let elf_of = dir.0.join("of_le");
    compile_to_native(&p_of, &EmptyResolver, &elf_of).expect("native of_le");
    let (a, b, c) = (0x1234_5678i64, -2i64, -1i64);
    let mut exp_bytes = Vec::new();
    exp_bytes.extend_from_slice(&(a as u16).to_le_bytes());
    exp_bytes.extend_from_slice(&(b as u32).to_le_bytes());
    exp_bytes.extend_from_slice(&c.to_le_bytes());
    assert_eq!(
        run_interp_birc(&p_of, &[HostArg::I64(a), HostArg::I64(b), HostArg::I64(c)]),
        vec![HostResult::Bytes(exp_bytes.clone())]
    );
    assert_eq!(
        run_embed(
            &p_of,
            &[
                EmbedHostArg::I64(a),
                EmbedHostArg::I64(b),
                EmbedHostArg::I64(c)
            ]
        ),
        vec![HostResult::Bytes(exp_bytes.clone())]
    );
    assert_eq!(
        run_native(&elf_of, &[a.to_string(), b.to_string(), c.to_string()]),
        format!("{}\n", hex_arg(&exp_bytes))
    );

    // `buf_set_u*_le` in-bounds roundtrip and out-of-range non-mutation.
    let p_set = commit(BUF_SET_LE);
    let elf_set = dir.0.join("buf_set_le");
    compile_to_native(&p_set, &EmptyResolver, &elf_set).expect("native buf_set_le");
    let init = vec![0xaa; 10];
    let (v16, v32, v64) = (0x1122i64, 0x3344_5566i64, 0x0102_0304_0506_0708i64);
    for (off, ok1, ok2, ok3, mut want) in [
        (1i64, true, true, true, init.clone()),
        (6, true, true, false, init.clone()),
        (8, true, false, false, init.clone()),
        (-1, false, false, false, init.clone()),
        (i64::MAX, false, false, false, init.clone()),
    ] {
        if ok1 {
            want[off as usize..off as usize + 2].copy_from_slice(&(v16 as u16).to_le_bytes());
        }
        if ok2 {
            want[off as usize..off as usize + 4].copy_from_slice(&(v32 as u32).to_le_bytes());
        }
        if ok3 {
            want[off as usize..off as usize + 8].copy_from_slice(&v64.to_le_bytes());
        }
        let exp = vec![
            HostResult::Bool(ok1),
            HostResult::Bool(ok2),
            HostResult::Bool(ok3),
            HostResult::Bytes(want.clone()),
        ];
        assert_eq!(
            run_interp_birc(
                &p_set,
                &[
                    HostArg::Bytes(init.clone()),
                    HostArg::I64(off),
                    HostArg::I64(v16),
                    HostArg::I64(v32),
                    HostArg::I64(v64),
                ]
            ),
            exp,
            "off={off}"
        );
        assert_eq!(
            run_embed(
                &p_set,
                &[
                    EmbedHostArg::Bytes(&init),
                    EmbedHostArg::I64(off),
                    EmbedHostArg::I64(v16),
                    EmbedHostArg::I64(v32),
                    EmbedHostArg::I64(v64),
                ]
            ),
            exp,
            "embed off={off}"
        );
        assert_eq!(
            run_native(
                &elf_set,
                &[
                    hex_arg(&init),
                    off.to_string(),
                    v16.to_string(),
                    v32.to_string(),
                    v64.to_string(),
                ]
            ),
            format!("{ok1}\n{ok2}\n{ok3}\n{}\n", hex_arg(&want)),
            "native off={off}"
        );
    }
}

// ---- Issue #27: pure IEEE CRC-32 --------------------------------------------

const CRC32_PROG: &str = r#"(program [] ((%d bytes)) -> (i64)
  (%sum (bedrock crc32 %d))
  (results %sum))"#;

#[test]
fn crc32_agrees_across_all_four_engines_and_charges_fuel() {
    let p = commit(CRC32_PROG);
    let dir = TempDir::new("crc32");
    let elf = dir.0.join("crc32");
    compile_to_native(&p, &EmptyResolver, &elf).expect("native crc32");

    let all_bytes: Vec<u8> = (0u8..=255).collect();
    for (data, want) in [
        (&b""[..], 0u32),
        (&b"123456789"[..], 0xCBF4_3926u32),
        (&all_bytes[..], crc32_ieee_nostd(&all_bytes)),
    ] {
        let exp = vec![HostResult::I64(i64::from(want))];
        assert_eq!(run_interp_birc(&p, &[HostArg::Bytes(data.to_vec())]), exp);
        assert_eq!(run_embed(&p, &[EmbedHostArg::Bytes(data)]), exp);
        assert_eq!(run_native(&elf, &[hex_arg(data)]), format!("{want}\n"));
    }

    // 8192 B costs 32 fuel (8192 / 256).
    let big = vec![0x5au8; 8192];
    let img = compile_to_bytecode(&p);
    assert_eq!(
        exec_with_resolver(
            &p,
            vec![HostArg::Bytes(big.clone())],
            &mut RecordingHost::default(),
            &EmptyResolver,
            10
        ),
        Err(InterpError::OutOfFuel)
    );
    assert!(matches!(
        vm_exec(
            &img,
            vec![HostArg::Bytes(big.clone())],
            &mut RecordingHost::default(),
            &EmptyResolver,
            10
        ),
        Err(VmError::OutOfFuel(_))
    ));
    assert!(matches!(
        run_embed_with_fuel(&p, &[EmbedHostArg::Bytes(&big)], 10),
        Err(EmbedError::OutOfFuel { .. })
    ));
}

#[test]
fn crc32_1mib() {
    let p = commit(CRC32_PROG);
    let img = compile_to_bytecode(&p);
    let data: Vec<u8> = (0..(1 << 20)).map(|i| (i * 31 + 7) as u8).collect();
    let want = i64::from(crc32_ieee_nostd(&data));
    let start = Instant::now();
    let got = vm_exec(
        &img,
        vec![HostArg::Bytes(data)],
        &mut RecordingHost::default(),
        &EmptyResolver,
        FUEL,
    )
    .expect("birc crc32 1 MiB");
    let elapsed = start.elapsed();
    eprintln!(
        "crc32_1mib BIRC elapsed: {:.2} ms",
        elapsed.as_secs_f64() * 1000.0
    );
    assert_eq!(got, vec![HostResult::I64(want)]);
    #[cfg(not(debug_assertions))]
    assert!(
        elapsed < std::time::Duration::from_millis(100),
        "release BIRC 1 MiB crc32 took {elapsed:?} (limit 100 ms)"
    );
}

// ---- Issues #26 & #34: BUI1 DrawTextFx, validation, embed, native refusal ---

const MEASURE_FX_PROG: &str = r#"(program [ui] ((%w (cap window)) (%f i64) (%s i64) (%m i64) (%t str)) -> ((cap window) i64 i64)
  ((%w1 %ww %hh) (bedrock ui_measure_text_fx %w %f %s %m %t))
  (results %w1 %ww %hh))"#;

const TEXT_ADVANCES_PROG: &str = r#"(program [ui] ((%w (cap window)) (%f i64) (%s i64) (%t str)) -> ((cap window) bool bytes i64)
  ((%w1 %ok %adv %err) (bedrock ui_text_advances %w %f %s %t))
  (results %w1 %ok %adv %err))"#;

const LINE_METRICS_PROG: &str = r#"(program [ui] ((%w (cap window)) (%f i64) (%s i64)) -> ((cap window) bool i64 i64 i64 i64 i64)
  ((%w1 %ok %a %d %g %u %err) (bedrock ui_font_line_metrics %w %f %s))
  (results %w1 %ok %a %d %g %u %err))"#;

const FONT_LOAD_PROG: &str = r#"(program [ui] ((%w (cap window)) (%d bytes) (%i i64)) -> ((cap window) i64 i64)
  ((%w1 %id %err) (bedrock ui_font_load %w %d %i))
  (results %w1 %id %err))"#;

fn host_bui_errno(frame: &[u8]) -> i64 {
    decode(frame).map_or_else(|e| e.errno(), |_| 0)
}

#[test]
fn bui_draw_text_fx_roundtrips_and_matches_embed_check() {
    let cmd = Cmd::DrawTextFx {
        x_64: -32,
        y_64: 96,
        max_w_64: 6400,
        font_id: 7,
        size_64: 1451,
        rgba: 0x1122_33ff,
        text: "héllo".to_string(),
    };
    let mut w = BuiWriter::new();
    w.push(&cmd);
    let bytes = w.finish();
    let cmds = decode(&bytes).expect("decode");
    assert_eq!(cmds, vec![cmd]);
    assert_eq!(draw_text_font_ids(&cmds).collect::<Vec<_>>(), vec![7]);
    assert_eq!(host_bui_errno(&bytes), 0);
    assert_eq!(embed_bui_frame_errno(&bytes), 0);

    for size in [1u16, MAX_FONT_SIZE_FX] {
        let mut bw = BuiWriter::new();
        bw.draw_text_fx(0, 0, 0, 0, size, 0xffff_ffff, "ok");
        let f = bw.finish();
        assert_eq!(host_bui_errno(&f), 0);
        assert_eq!(embed_bui_frame_errno(&f), 0);
    }
    for bad_size in [0u16, MAX_FONT_SIZE_FX + 1] {
        let mut bw = BuiWriter::new();
        bw.draw_text_fx(0, 0, 0, 0, bad_size, 0xffff_ffff, "bad");
        let f = bw.finish();
        assert_eq!(host_bui_errno(&f), EINVAL);
        assert_eq!(embed_bui_frame_errno(&f), EINVAL);
    }
}

#[test]
fn ui_v025_validation_recording_embed_and_native_refusal() {
    let pm = commit(MEASURE_FX_PROG);
    let pa = commit(TEXT_ADVANCES_PROG);
    let pl = commit(LINE_METRICS_PROG);
    let pload = commit(FONT_LOAD_PROG);

    // Load font 3 on RecordingHost so we can test live vs missing font ids.
    let mut host = RecordingHost::default();
    let loaded = exec_with_resolver(
        &pload,
        vec![
            HostArg::Cap(ResourceId::Window),
            HostArg::Bytes(SANS.to_vec()),
            HostArg::I64(0),
        ],
        &mut host,
        &EmptyResolver,
        FUEL,
    )
    .expect("load font");
    assert_eq!(loaded[1], HostResult::I64(3));
    assert_eq!(loaded[2], HostResult::I64(0));

    // RecordingHost: valid & invalid requests.
    let m_ok = exec_with_resolver(
        &pm,
        vec![
            HostArg::Cap(ResourceId::Window),
            HostArg::I64(0),
            HostArg::I64(1451),
            HostArg::I64(0),
            HostArg::Str("hello".into()),
        ],
        &mut host.clone(),
        &EmptyResolver,
        FUEL,
    )
    .expect("measure ok");
    let w_ok = match m_ok[1] {
        HostResult::I64(v) => v,
        _ => panic!(),
    };
    assert!(w_ok > 0);
    for (font, size) in [(99i64, 1451i64), (0, 0), (0, -1), (0, 32769)] {
        let r = exec_with_resolver(
            &pm,
            vec![
                HostArg::Cap(ResourceId::Window),
                HostArg::I64(font),
                HostArg::I64(size),
                HostArg::I64(0),
                HostArg::Str("hello".into()),
            ],
            &mut host.clone(),
            &EmptyResolver,
            FUEL,
        )
        .expect("measure bad");
        assert_eq!(&r[1..], &[HostResult::I64(0), HostResult::I64(0)]);
    }

    let adv_ok = exec_with_resolver(
        &pa,
        vec![
            HostArg::Cap(ResourceId::Window),
            HostArg::I64(3),
            HostArg::I64(1451),
            HostArg::Str("hello".into()),
        ],
        &mut host.clone(),
        &EmptyResolver,
        FUEL,
    )
    .expect("adv ok");
    assert_eq!(adv_ok[1], HostResult::Bool(true));
    assert_eq!(adv_ok[3], HostResult::I64(0));
    let HostResult::Bytes(ref adv_bytes) = adv_ok[2] else {
        panic!("expected bytes");
    };
    assert_eq!(adv_bytes.len(), 5 * 4);
    let sum: i64 = adv_bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| i64::from(i32::from_le_bytes(*c)))
        .sum();
    assert_eq!(sum, w_ok);

    // Oversize advances string (> 65536 chars -> EFBIG).
    let huge = "a".repeat(MAX_TEXT_ADVANCES_CHARS + 1);
    let adv_big = exec_with_resolver(
        &pa,
        vec![
            HostArg::Cap(ResourceId::Window),
            HostArg::I64(0),
            HostArg::I64(1024),
            HostArg::Str(huge.clone()),
        ],
        &mut host.clone(),
        &EmptyResolver,
        FUEL,
    )
    .expect("adv big");
    assert_eq!(adv_big[1], HostResult::Bool(false));
    assert_eq!(adv_big[3], HostResult::I64(EFBIG));

    for (font, size, want_err) in [
        (99i64, 1024i64, ENOENT),
        (0, 0, EINVAL),
        (0, -1, EINVAL),
        (0, 32769, EINVAL),
    ] {
        let ra = exec_with_resolver(
            &pa,
            vec![
                HostArg::Cap(ResourceId::Window),
                HostArg::I64(font),
                HostArg::I64(size),
                HostArg::Str("hi".into()),
            ],
            &mut host.clone(),
            &EmptyResolver,
            FUEL,
        )
        .expect("adv err");
        assert_eq!(ra[1], HostResult::Bool(false));
        assert_eq!(ra[3], HostResult::I64(want_err));

        let rl = exec_with_resolver(
            &pl,
            vec![
                HostArg::Cap(ResourceId::Window),
                HostArg::I64(font),
                HostArg::I64(size),
            ],
            &mut host.clone(),
            &EmptyResolver,
            FUEL,
        )
        .expect("line metrics err");
        assert_eq!(rl[1], HostResult::Bool(false));
        assert_eq!(rl[6], HostResult::I64(want_err));
    }

    // binaric-embed hostless validation (validates before ENOSYS).
    let em = run_embed(
        &pm,
        &[
            EmbedHostArg::Cap(binaric_embed::ResourceId::Window),
            EmbedHostArg::I64(0),
            EmbedHostArg::I64(1451),
            EmbedHostArg::I64(0),
            EmbedHostArg::Str("hi"),
        ],
    );
    assert_eq!(&em[1..], &[HostResult::I64(0), HostResult::I64(0)]);
    let ea_bad = run_embed(
        &pa,
        &[
            EmbedHostArg::Cap(binaric_embed::ResourceId::Window),
            EmbedHostArg::I64(0),
            EmbedHostArg::I64(0),
            EmbedHostArg::Str("hi"),
        ],
    );
    assert_eq!(ea_bad[3], HostResult::I64(EINVAL));
    let ea_enosys = run_embed(
        &pa,
        &[
            EmbedHostArg::Cap(binaric_embed::ResourceId::Window),
            EmbedHostArg::I64(0),
            EmbedHostArg::I64(1024),
            EmbedHostArg::Str("hi"),
        ],
    );
    assert_eq!(ea_enosys[3], HostResult::I64(ENOSYS));
    let el_bad = run_embed(
        &pl,
        &[
            EmbedHostArg::Cap(binaric_embed::ResourceId::Window),
            EmbedHostArg::I64(0),
            EmbedHostArg::I64(32769),
        ],
    );
    assert_eq!(el_bad[6], HostResult::I64(EINVAL));
    let el_enosys = run_embed(
        &pl,
        &[
            EmbedHostArg::Cap(binaric_embed::ResourceId::Window),
            EmbedHostArg::I64(0),
            EmbedHostArg::I64(1024),
        ],
    );
    assert_eq!(el_enosys[6], HostResult::I64(ENOSYS));

    // Native lowering refuses UI ops 209..=211.
    for (name, p) in [
        ("ui_measure_text_fx", pm),
        ("ui_text_advances", pa),
        ("ui_font_line_metrics", pl),
    ] {
        let err = emit_llvm_module(&p, &EmptyResolver).unwrap_err();
        assert!(
            matches!(err, LlvmError::Unsupported(ref s) if s.contains("no native lowering") && (s.contains(name) || s.contains("window UI"))),
            "{name}: {err:?}"
        );
    }
}
