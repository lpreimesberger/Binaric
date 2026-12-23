//! Adversarial bounds for the `no_std` embed VM: nested type decoding, signed-OTA
//! check order, linearity, and cross-image structural type identity.

use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use binaric::bytecode::{vm_exec as desktop_exec, BytecodeImage, VmError};
use binaric::interp::{EmptyResolver, RecordingHost};

use binaric_embed::{
    bota_header, bota_key_id, bota_target, vm_exec, EmbedError, EmbedHost, HostArg, HostResult,
    OtaSlotManager, OtaTrust, ResourceId, SliceResolver, TrustedKey, TypeIdx, ValType, VmScratch,
    XipImage, EFFECT_HW, EFFECT_SCHED, FLAG_PARAM_CAPS, FLAG_SUM_TYPES, OP_CHAN_TYPED, OP_SPAWN,
    SIG_ALG_ED25519,
};

struct Host {
    failures: Vec<EmbedError>,
}

impl EmbedHost for Host {
    fn stdout_write(&mut self, _msg: &str) {}
    fn kv_get(&mut self, _key: &str) -> i64 {
        0
    }
    fn kv_put(&mut self, _key: &str, _val: i64) {}
    fn clock_now_ms(&mut self) -> i64 {
        0
    }
    fn task_failed(&mut self, _seq: u32, err: EmbedError) {
        self.failures.push(err);
    }
}

fn u16le(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn u32le(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn u64le(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn ty_sum(out: &mut Vec<u8>, idx: u16) {
    out.push(5);
    u16le(out, idx);
}
fn ty_pin(out: &mut Vec<u8>, pin: u16) {
    out.push(6);
    out.push(2);
    u16le(out, pin);
}
fn ty_sched(out: &mut Vec<u8>) {
    out.push(3);
    out.push(21);
}
fn ty_txt(out: &mut Vec<u8>, payload: impl FnOnce(&mut Vec<u8>)) {
    out.push(8);
    out.push(13);
    payload(out);
}
fn ty_rxt(out: &mut Vec<u8>, payload: impl FnOnce(&mut Vec<u8>)) {
    out.push(8);
    out.push(14);
    payload(out);
}

fn nested_txt(depth: usize) -> Vec<u8> {
    let mut t = Vec::new();
    for _ in 0..depth {
        t.push(8);
        t.push(13);
    }
    t.push(0);
    t
}

/// Minimal image: optional arg/result types, then `code`.
struct Img {
    hash: [u8; 32],
    flags: u8,
    effects: u64,
    regs: u16,
    sums: Vec<Vec<u8>>,
    args: Vec<Vec<u8>>,
    results: Vec<Vec<u8>>,
    calls: Vec<Call>,
    code: Vec<u8>,
    instrs: u32,
}

struct Call {
    target: [u8; 32],
    args: Vec<Vec<u8>>,
    results: Vec<Vec<u8>>,
    effects: u64,
}

impl Img {
    fn new(hash_byte: u8) -> Self {
        Self {
            hash: [hash_byte; 32],
            flags: 0,
            effects: 0,
            regs: 4,
            sums: Vec::new(),
            args: Vec::new(),
            results: Vec::new(),
            calls: Vec::new(),
            code: Vec::new(),
            instrs: 0,
        }
    }

    fn finish(self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"BIRC");
        out.push(1);
        out.push(self.flags);
        out.extend_from_slice(&self.hash);
        u64le(&mut out, self.effects);
        u16le(&mut out, self.regs);
        if self.flags & FLAG_SUM_TYPES != 0 {
            u16le(&mut out, self.sums.len() as u16);
            for sum in &self.sums {
                out.extend_from_slice(sum);
            }
        }
        u16le(&mut out, self.args.len() as u16);
        for t in &self.args {
            out.extend_from_slice(t);
        }
        u16le(&mut out, self.results.len() as u16);
        for t in &self.results {
            out.extend_from_slice(t);
        }
        u16le(&mut out, 0); // strings
        u16le(&mut out, self.calls.len() as u16);
        for c in &self.calls {
            out.extend_from_slice(&c.target);
            u16le(&mut out, c.args.len() as u16);
            for t in &c.args {
                out.extend_from_slice(t);
            }
            u16le(&mut out, c.results.len() as u16);
            for t in &c.results {
                out.extend_from_slice(t);
            }
            u64le(&mut out, c.effects);
        }
        u32le(&mut out, self.instrs);
        out.extend_from_slice(&self.code);
        out
    }
}

fn sum_def(variants: &[Vec<Vec<u8>>]) -> Vec<u8> {
    let mut out = Vec::new();
    u16le(&mut out, variants.len() as u16);
    for fields in variants {
        u16le(&mut out, fields.len() as u16);
        for f in fields {
            out.extend_from_slice(f);
        }
    }
    out
}

fn i64_ty() -> Vec<u8> {
    vec![0]
}
fn sum_ty(idx: u16) -> Vec<u8> {
    let mut t = Vec::new();
    ty_sum(&mut t, idx);
    t
}
fn pin_ty() -> Vec<u8> {
    let mut t = Vec::new();
    ty_pin(&mut t, 0);
    t
}

/// `sum i` has four variants. Variant 0 is the skinny runtime shape; the other three
/// each hold four copies of the previous level, which is what made a structural walk
/// expand as 16^15.
fn chain_sums(levels: usize, linear_leaf: bool) -> Vec<Vec<u8>> {
    chain_sums_at(0, levels, linear_leaf)
}

fn chain_sums_at(base: u16, levels: usize, linear_leaf: bool) -> Vec<Vec<u8>> {
    let mut sums = Vec::new();
    let leaf = if linear_leaf { pin_ty() } else { i64_ty() };
    sums.push(sum_def(&[
        vec![leaf.clone()],
        vec![i64_ty(), i64_ty(), i64_ty(), leaf],
        vec![i64_ty(), i64_ty(), i64_ty(), i64_ty()],
        vec![i64_ty(), i64_ty(), i64_ty(), i64_ty()],
    ]));
    for prev in 0..levels - 1 {
        let p = sum_ty(base + prev as u16);
        sums.push(sum_def(&[
            vec![p.clone()],
            vec![p.clone(), p.clone(), p.clone(), p.clone()],
            vec![p.clone(), p.clone(), p.clone(), p.clone()],
            vec![p.clone(), p.clone(), p.clone(), p],
        ]));
    }
    sums
}

fn user_chain(linear_leaf: bool) -> Vec<Vec<u8>> {
    let mut sums = Vec::new();
    let leaf = if linear_leaf { pin_ty() } else { i64_ty() };
    let row = vec![i64_ty(), i64_ty(), i64_ty(), leaf];
    sums.push(sum_def(&[row.clone(), row.clone(), row.clone(), row]));
    for prev in 0..15 {
        let p = sum_ty(prev);
        let row = vec![p.clone(), p.clone(), p.clone(), p];
        sums.push(sum_def(&[row.clone(), row.clone(), row.clone(), row]));
    }
    sums
}

fn const_i64(code: &mut Vec<u8>, reg: u16, v: i64) {
    code.push(0);
    u16le(code, reg);
    code.extend_from_slice(&v.to_le_bytes());
}
fn prim(code: &mut Vec<u8>, tag: u8, dst: u16, lhs: u16, rhs: u16) {
    code.push(4);
    code.push(tag);
    u16le(code, dst);
    u16le(code, lhs);
    u16le(code, rhs);
}
fn jump_if_true(code: &mut Vec<u8>, cond: u16, target: u32) {
    code.push(10);
    u16le(code, cond);
    u32le(code, target);
}
fn ret(code: &mut Vec<u8>, regs: &[u16]) {
    code.push(12);
    u16le(code, regs.len() as u16);
    for r in regs {
        u16le(code, *r);
    }
}
fn inject(code: &mut Vec<u8>, dst: u16, sum: u16, fields: &[u16]) {
    code.push(28);
    u16le(code, dst);
    u16le(code, sum);
    u16le(code, 0);
    u16le(code, fields.len() as u16);
    for f in fields {
        u16le(code, *f);
    }
}
fn call(code: &mut Vec<u8>, target: u16, args: &[u16], dsts: &[u16]) {
    code.push(8);
    u16le(code, target);
    u16le(code, args.len() as u16);
    for a in args {
        u16le(code, *a);
    }
    u16le(code, dsts.len() as u16);
    for d in dsts {
        u16le(code, *d);
    }
}

fn emit_skinny_chain(code: &mut Vec<u8>, levels: usize, leaf_reg: u16, dst: u16) {
    // regs: leaf in `leaf_reg`, running sum in `dst`.
    inject(code, dst, 0, &[leaf_reg]);
    for level in 1..levels {
        inject(code, dst, level as u16, &[dst]);
    }
}

fn tiny_image() -> Vec<u8> {
    let mut img = Img::new(1);
    img.regs = 1;
    img.results.push(i64_ty());
    const_i64(&mut img.code, 0, 7);
    ret(&mut img.code, &[0]);
    img.instrs = 2;
    img.finish()
}

fn image_with_arg_type(ty: Vec<u8>) -> Vec<u8> {
    let mut img = Img::new(2);
    img.flags = FLAG_PARAM_CAPS;
    img.regs = 1;
    img.args.push(ty);
    img.results.push(i64_ty());
    const_i64(&mut img.code, 0, 0);
    ret(&mut img.code, &[0]);
    img.instrs = 2;
    img.finish()
}

#[test]
fn nested_typed_caps_stay_within_the_type_arena() {
    let handle = thread::Builder::new()
        .stack_size(128 * 1024)
        .spawn(|| {
            let ok = image_with_arg_type(nested_txt(32));
            let img = XipImage::validate(&ok, u64::MAX).expect("TxT^32(I64) fits the arena");
            assert!(img.type_node(TypeIdx(31)).is_ok());
            assert_eq!(
                img.type_node(TypeIdx(32)),
                Err(EmbedError::TypeIdxOutOfBounds)
            );

            let deep = image_with_arg_type(nested_txt(33));
            assert_eq!(
                XipImage::validate(&deep, u64::MAX),
                Err(EmbedError::CapacityExceeded("type_depth"))
            );

            let bomb = image_with_arg_type(nested_txt(16_000));
            assert!(bomb.len() > 30_000);
            assert_eq!(
                XipImage::validate(&bomb, u64::MAX),
                Err(EmbedError::CapacityExceeded("type_depth"))
            );

            let mut bad = Vec::new();
            bad.extend_from_slice(b"BIRC");
            bad.push(1);
            bad.push(FLAG_PARAM_CAPS);
            bad.extend_from_slice(&[4u8; 32]);
            u64le(&mut bad, 0);
            u16le(&mut bad, 1);
            u16le(&mut bad, 1);
            bad.push(8);
            bad.push(12); // RxOf, not a typed-channel family
            for _ in 0..2_000 {
                bad.push(8);
                bad.push(13);
            }
            bad.push(0);
            assert_eq!(
                XipImage::validate(&bad, u64::MAX),
                Err(EmbedError::BadParamResource(12, 0))
            );
        })
        .unwrap();
    handle
        .join()
        .expect("nested decode must not overflow a 128 KiB stack");
}

#[test]
fn signed_ota_checks_the_signature_before_the_image() {
    let pk = [9u8; 32];
    let keys: &'static [TrustedKey] = Box::leak(
        vec![TrustedKey {
            alg: SIG_ALG_ED25519,
            public_key: Box::leak(pk.to_vec().into_boxed_slice()),
        }]
        .into_boxed_slice(),
    );
    let mut mgr = OtaSlotManager::<2048>::new(EFFECT_HW).with_trust(OtaTrust {
        target: bota_target("board"),
        keys,
        last_seq: 0,
    });
    mgr.install_initial(&tiny_image()).unwrap();

    let mut nested = Vec::new();
    nested.extend_from_slice(b"BIRC");
    nested.push(1);
    nested.push(FLAG_PARAM_CAPS);
    nested.extend_from_slice(&[5u8; 32]);
    u64le(&mut nested, 0);
    u16le(&mut nested, 1);
    u16le(&mut nested, 1);
    for _ in 0..400 {
        nested.push(8);
        nested.push(13);
    }
    nested.push(0);
    assert!(nested.len() <= 2048);

    let mut bota = bota_header(
        SIG_ALG_ED25519,
        bota_key_id(&pk),
        1,
        nested.len() as u32,
        bota_target("board"),
    )
    .to_vec();
    bota.extend_from_slice(&nested);
    bota.extend_from_slice(&[0u8; 64]);
    assert_eq!(mgr.apply_ota_signed(&bota), Err(EmbedError::BadSignature));
}

fn validate_chain(linear: bool) -> Duration {
    let mut img = Img::new(if linear { 6 } else { 7 });
    img.flags = FLAG_SUM_TYPES | FLAG_PARAM_CAPS;
    img.sums = user_chain(linear);
    img.results.push(i64_ty());
    // ChanTyped chan_new_t over Sum(15): sched in, sched + sum out. Validation is the
    // linearity check; the result sum is not required until the op runs.
    img.effects = EFFECT_SCHED;
    img.regs = 3;
    img.args.push({
        let mut t = Vec::new();
        ty_sched(&mut t);
        t
    });
    img.results = vec![{
        let mut t = Vec::new();
        ty_sched(&mut t);
        t
    }];
    img.code.push(OP_CHAN_TYPED);
    img.code.push(0);
    ty_sum(&mut img.code, 15);
    u16le(&mut img.code, 1);
    u16le(&mut img.code, 0);
    u16le(&mut img.code, 2);
    u16le(&mut img.code, 0);
    u16le(&mut img.code, 1);
    ret(&mut img.code, &[0]);
    img.instrs = 2;
    let bytes = img.finish();
    let start = Instant::now();
    let parsed = XipImage::validate(&bytes, u64::MAX).expect("chain validates");
    let elapsed = start.elapsed();
    assert_eq!(parsed.val_type_is_linear(ValType::Sum(15)).unwrap(), linear);
    elapsed
}

#[test]
fn sixteen_level_sum_validates_in_constant_time() {
    let copy = validate_chain(false);
    let linear = validate_chain(true);
    assert!(copy < Duration::from_millis(50), "copy chain took {copy:?}");
    assert!(
        linear < Duration::from_millis(50),
        "linear chain took {linear:?}"
    );
}

fn identity_callee(hash: u8, sums: Vec<Vec<u8>>, arg: Vec<u8>) -> Vec<u8> {
    let mut img = Img::new(hash);
    img.flags = FLAG_SUM_TYPES | FLAG_PARAM_CAPS;
    img.sums = sums;
    img.regs = 2;
    img.args.push(arg);
    img.results.push(i64_ty());
    const_i64(&mut img.code, 1, 1);
    ret(&mut img.code, &[1]);
    img.instrs = 2;
    img.finish()
}

fn calling_root(callee_hash: [u8; 32], sums: Vec<Vec<u8>>, arg: Vec<u8>, rounds: i64) -> Vec<u8> {
    let mut img = Img::new(20);
    img.flags = FLAG_SUM_TYPES | FLAG_PARAM_CAPS;
    img.sums = sums;
    img.regs = 8;
    img.results.push(i64_ty());
    img.calls.push(Call {
        target: callee_hash,
        args: vec![arg],
        results: vec![{
            // filled by caller below — placeholder replaced after
            i64_ty()
        }],
        effects: 0,
    });
    // The call result type must match the callee. Rebuild the call entry properly.
    let top = img.sums.len() as u16 - 1;
    img.calls[0].results = vec![i64_ty()];
    img.calls[0].args = vec![sum_ty(top)];
    const_i64(&mut img.code, 0, 1);
    let mut instrs = 1u32;
    emit_skinny_chain(&mut img.code, top as usize + 1, 0, 1);
    instrs += top as u32 + 1;
    const_i64(&mut img.code, 2, 0); // counter
    instrs += 1;
    const_i64(&mut img.code, 3, rounds);
    instrs += 1;
    const_i64(&mut img.code, 4, 1);
    instrs += 1;
    let loop_pc = instrs;
    call(&mut img.code, 0, &[1], &[6]);
    instrs += 1;
    prim(&mut img.code, 0, 2, 2, 4);
    instrs += 1;
    prim(&mut img.code, 5, 5, 2, 3);
    instrs += 1;
    jump_if_true(&mut img.code, 5, loop_pc);
    instrs += 1;
    ret(&mut img.code, &[6]);
    instrs += 1;
    img.instrs = instrs;
    img.finish()
}

fn run_pair(root: &[u8], callee: &[u8], fuel: u64) -> Result<(), EmbedError> {
    let root_img = XipImage::validate(root, u64::MAX)?;
    let callee_img = XipImage::validate(callee, u64::MAX)?;
    let images = [callee_img];
    let mut host = Host {
        failures: Vec::new(),
    };
    let mut scratch = VmScratch::<64, 256>::new();
    vm_exec(
        &root_img,
        &[],
        &mut host,
        &SliceResolver(&images),
        &mut scratch,
        fuel,
    )
    .map(|_| ())
}

#[test]
fn deep_sum_calls_are_fast_and_reject_a_spoofed_signature() {
    let sums = chain_sums(16, false);
    let callee = identity_callee(21, sums.clone(), sum_ty(15));
    let callee_hash = [21u8; 32];
    let root = calling_root(callee_hash, sums, sum_ty(15), 50_000);
    let start = Instant::now();
    run_pair(&root, &callee, 20_000_000).expect("50k calls");
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(1),
        "50k deep calls took {elapsed:?}"
    );

    // Same structure, different sum indices: callee parks a dummy sum at index 0.
    let mut shifted = vec![sum_def(&[vec![vec![1]]])]; // bool dummy sum
    shifted.extend(chain_sums_at(1, 15, false));
    let callee_shift = identity_callee(22, shifted, sum_ty(15));
    let root_shift = calling_root([22u8; 32], chain_sums(15, false), sum_ty(14), 8);
    run_pair(&root_shift, &callee_shift, 100_000).expect("shifted indices still match");

    // Caller claims the callee takes (sum (i64)); the callee takes (sum ((cap pin:0))).
    let i64_sum = vec![sum_def(&[vec![i64_ty()]])];
    let pin_sum = vec![sum_def(&[vec![pin_ty()]])];
    let pin_callee = identity_callee(23, pin_sum, sum_ty(0));
    let spoof_root = calling_root([23u8; 32], i64_sum, sum_ty(0), 1);
    assert_eq!(
        run_pair(&spoof_root, &pin_callee, 10_000),
        Err(EmbedError::SignatureMismatch)
    );
}

#[test]
fn spawn_of_a_deep_sum_returns_promptly() {
    let sums = chain_sums(15, false);
    let mut callee = Img::new(31);
    callee.flags = FLAG_SUM_TYPES | FLAG_PARAM_CAPS;
    callee.sums = sums.clone();
    callee.regs = 1;
    callee.args.push(sum_ty(14));
    ret(&mut callee.code, &[]);
    callee.instrs = 1;
    let callee_bytes = callee.finish();

    let mut root = Img::new(30);
    root.flags = FLAG_SUM_TYPES | FLAG_PARAM_CAPS;
    root.effects = EFFECT_SCHED;
    root.sums = sums;
    // Spawn result: () | (sum, errno)
    root.sums
        .push(sum_def(&[vec![], vec![sum_ty(14), i64_ty()]]));
    root.regs = 6;
    root.args.push({
        let mut t = Vec::new();
        ty_sched(&mut t);
        t
    });
    root.results.push({
        let mut t = Vec::new();
        ty_sched(&mut t);
        t
    });
    root.calls.push(Call {
        target: [31u8; 32],
        args: vec![sum_ty(14)],
        results: vec![],
        effects: 0,
    });
    const_i64(&mut root.code, 1, 1);
    emit_skinny_chain(&mut root.code, 15, 1, 2);
    root.code.push(OP_SPAWN);
    u16le(&mut root.code, 0);
    u16le(&mut root.code, 15);
    u16le(&mut root.code, 2);
    u16le(&mut root.code, 0);
    u16le(&mut root.code, 2);
    u16le(&mut root.code, 3);
    u16le(&mut root.code, 4);
    ret(&mut root.code, &[3]);
    root.instrs = 1 + 15 + 1 + 1;

    let start = Instant::now();
    let root_bytes = root.finish();
    let root_img = XipImage::validate(&root_bytes, u64::MAX).unwrap();
    let callee_img = XipImage::validate(&callee_bytes, u64::MAX).unwrap();
    let images = [callee_img];
    let mut host = Host {
        failures: Vec::new(),
    };
    let mut scratch = VmScratch::<64, 256>::new();
    let outs = vm_exec(
        &root_img,
        &[HostArg::Cap(ResourceId::Sched)],
        &mut host,
        &SliceResolver(&images),
        &mut scratch,
        100_000,
    )
    .expect("spawn runs");
    assert!(matches!(
        outs.as_slice()[0],
        HostResult::Cap(ResourceId::Sched)
    ));
    assert!(host.failures.is_empty(), "{:?}", host.failures);
    assert!(start.elapsed() < Duration::from_secs(1));
}

#[test]
fn typed_channel_over_a_deep_sum_runs_promptly() {
    // 15 chain levels leave one sum slot for the chan_new result.
    let mut sums = chain_sums(15, false);
    let mut tx = Vec::new();
    ty_txt(&mut tx, |o| ty_sum(o, 14));
    let mut rx = Vec::new();
    ty_rxt(&mut rx, |o| ty_sum(o, 14));
    sums.push(sum_def(&[vec![tx, rx], vec![i64_ty()]]));

    let mut img = Img::new(40);
    img.flags = FLAG_SUM_TYPES | FLAG_PARAM_CAPS;
    img.effects = EFFECT_SCHED;
    img.sums = sums;
    img.regs = 10;
    img.args.push({
        let mut t = Vec::new();
        ty_sched(&mut t);
        t
    });
    img.results.push({
        let mut t = Vec::new();
        ty_sched(&mut t);
        t
    });

    // chan_new_t
    img.code.push(OP_CHAN_TYPED);
    img.code.push(0);
    ty_sum(&mut img.code, 14);
    u16le(&mut img.code, 1);
    u16le(&mut img.code, 0);
    u16le(&mut img.code, 2);
    u16le(&mut img.code, 1);
    u16le(&mut img.code, 2);
    // unpack success arm
    img.code.push(30);
    u16le(&mut img.code, 2);
    u16le(&mut img.code, 0);
    u16le(&mut img.code, 2);
    u16le(&mut img.code, 3);
    u16le(&mut img.code, 4);
    // build a skinny message
    const_i64(&mut img.code, 5, 3);
    emit_skinny_chain(&mut img.code, 15, 5, 6);
    // chan_send_t (copy): tx, msg -> tx, ok, err
    img.code.push(OP_CHAN_TYPED);
    img.code.push(3);
    ty_sum(&mut img.code, 14);
    u16le(&mut img.code, 2);
    u16le(&mut img.code, 3);
    u16le(&mut img.code, 6);
    u16le(&mut img.code, 3);
    u16le(&mut img.code, 3);
    u16le(&mut img.code, 7);
    u16le(&mut img.code, 8);
    // chan_recv_t (copy): rx -> rx, ok, msg, err
    img.code.push(OP_CHAN_TYPED);
    img.code.push(4);
    ty_sum(&mut img.code, 14);
    u16le(&mut img.code, 1);
    u16le(&mut img.code, 4);
    u16le(&mut img.code, 4);
    u16le(&mut img.code, 4);
    u16le(&mut img.code, 7);
    u16le(&mut img.code, 6);
    u16le(&mut img.code, 8);
    // Total close drops each end without a result sum, so the 16 sum slots stay free
    // for the chain and the chan_new result.
    img.code.push(OP_CHAN_TYPED);
    img.code.push(11);
    ty_sum(&mut img.code, 14);
    u16le(&mut img.code, 1);
    u16le(&mut img.code, 3);
    u16le(&mut img.code, 2);
    u16le(&mut img.code, 7);
    u16le(&mut img.code, 8);
    img.code.push(OP_CHAN_TYPED);
    img.code.push(12);
    ty_sum(&mut img.code, 14);
    u16le(&mut img.code, 1);
    u16le(&mut img.code, 4);
    u16le(&mut img.code, 2);
    u16le(&mut img.code, 7);
    u16le(&mut img.code, 8);
    ret(&mut img.code, &[1]);
    img.instrs = 1 + 1 + 1 + 15 + 1 + 1 + 1 + 1 + 1;

    let bytes = img.finish();
    let start = Instant::now();
    let parsed = XipImage::validate(&bytes, u64::MAX).expect("typed image");
    let mut host = Host {
        failures: Vec::new(),
    };
    let mut scratch = VmScratch::<64, 512>::new();
    vm_exec(
        &parsed,
        &[HostArg::Cap(ResourceId::Sched)],
        &mut host,
        &SliceResolver(&[]),
        &mut scratch,
        100_000,
    )
    .expect("typed channel runs");
    assert!(start.elapsed() < Duration::from_secs(1));
}

#[test]
fn refused_spawn_reclaims_a_shared_sum_dag_without_hanging() {
    let mut sums = user_chain(false);
    sums.pop(); // 15 chain levels; the last slot is the spawn result.
    sums.push(sum_def(&[vec![], vec![sum_ty(14), i64_ty()]]));
    let mut img = Img::new(50);
    img.flags = FLAG_SUM_TYPES | FLAG_PARAM_CAPS;
    img.effects = EFFECT_SCHED;
    img.sums = sums;
    img.regs = 8;
    img.args.push({
        let mut t = Vec::new();
        ty_sched(&mut t);
        t
    });
    img.results.push({
        let mut t = Vec::new();
        ty_sched(&mut t);
        t
    });
    img.calls.push(Call {
        target: [0xEE; 32],
        args: vec![sum_ty(14)],
        results: vec![],
        effects: 0,
    });
    const_i64(&mut img.code, 1, 1);
    // 16 injects, each writing four shared fields, fill the 64-slot pool.
    inject(&mut img.code, 2, 0, &[1, 1, 1, 1]);
    let mut instrs = 2u32;
    for level in 1..14 {
        inject(&mut img.code, 2, level, &[2, 2, 2, 2]);
        instrs += 1;
    }
    // Keep the level-13 value, then build level 14 twice so the pool holds 64 fields.
    img.code.push(3);
    u16le(&mut img.code, 6);
    u16le(&mut img.code, 2);
    instrs += 1;
    inject(&mut img.code, 2, 14, &[6, 6, 6, 6]);
    instrs += 1;
    inject(&mut img.code, 3, 14, &[6, 6, 6, 6]);
    instrs += 1;
    img.code.push(OP_SPAWN);
    u16le(&mut img.code, 0);
    u16le(&mut img.code, 15);
    u16le(&mut img.code, 2);
    u16le(&mut img.code, 0);
    u16le(&mut img.code, 3);
    u16le(&mut img.code, 4);
    u16le(&mut img.code, 5);
    instrs += 1;
    ret(&mut img.code, &[4]);
    instrs += 1;
    img.instrs = instrs;

    let bytes = img.finish();
    let parsed = XipImage::validate(&bytes, u64::MAX).expect("dag image");
    let start = Instant::now();
    let mut host = Host {
        failures: Vec::new(),
    };
    let mut scratch = VmScratch::<64, 256>::new();
    vm_exec(
        &parsed,
        &[HostArg::Cap(ResourceId::Sched)],
        &mut host,
        &SliceResolver(&[]),
        &mut scratch,
        10_000,
    )
    .expect("refused spawn still returns");
    assert_eq!(host.failures, vec![EmbedError::CalleeNotFound]);
    assert!(
        start.elapsed() < Duration::from_millis(200),
        "DAG reclaim took {:?}",
        start.elapsed()
    );
}

/// Runs both VMs on `bytes` with `fuel`, under a watchdog: a branch that charges nothing
/// loops forever, and must fail the test instead of hanging it.
fn both_vms(bytes: Vec<u8>, fuel: u64) -> (Result<(), EmbedError>, Result<(), VmError>) {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let img = XipImage::validate(&bytes, u64::MAX).expect("embed loads the image");
        let mut host = Host {
            failures: Vec::new(),
        };
        let mut scratch = VmScratch::<64, 256>::new();
        let embed = vm_exec(
            &img,
            &[],
            &mut host,
            &SliceResolver(&[]),
            &mut scratch,
            fuel,
        )
        .map(|_| ());

        let img = BytecodeImage::from_bytes(&bytes).expect("desktop loads the image");
        let mut host = RecordingHost::default();
        let desktop = desktop_exec(&img, vec![], &mut host, &EmptyResolver, fuel).map(|_| ());
        let _ = tx.send((embed, desktop));
    });
    rx.recv_timeout(Duration::from_secs(20))
        .expect("a VM did not stop on a bounded fuel budget")
}

fn const_bool(code: &mut Vec<u8>, reg: u16, v: bool) {
    code.push(1);
    u16le(code, reg);
    code.push(u8::from(v));
}

/// Every one of these branches to itself forever.
fn assert_runs_out_of_fuel(img: Img) {
    let (embed, desktop) = both_vms(img.finish(), 1_000);
    assert_eq!(embed, Err(EmbedError::OutOfFuel { pc: 1 }));
    assert!(
        matches!(desktop, Err(VmError::OutOfFuel(_))),
        "desktop: {desktop:?}"
    );
}

fn loop_image(emit: impl FnOnce(&mut Vec<u8>)) -> Img {
    let mut img = Img::new(60);
    img.regs = 1;
    emit(&mut img.code);
    ret(&mut img.code, &[]);
    img.instrs = 3;
    img
}

#[test]
fn backward_jump_charges_fuel() {
    assert_runs_out_of_fuel(loop_image(|code| {
        const_bool(code, 0, true);
        code.push(11);
        u32le(code, 1);
    }));
}

#[test]
fn backward_jump_if_false_charges_fuel() {
    assert_runs_out_of_fuel(loop_image(|code| {
        const_bool(code, 0, false);
        code.push(9);
        u16le(code, 0);
        u32le(code, 1);
    }));
}

#[test]
fn backward_jump_if_true_charges_fuel() {
    assert_runs_out_of_fuel(loop_image(|code| {
        const_bool(code, 0, true);
        jump_if_true(code, 0, 1);
    }));
}

#[test]
fn backward_switch_tag_charges_fuel() {
    let mut img = loop_image(|code| {
        inject(code, 0, 0, &[]);
        code.push(29);
        u16le(code, 0);
        u16le(code, 1);
        u32le(code, 1);
    });
    img.flags = FLAG_SUM_TYPES;
    img.sums = vec![sum_def(&[vec![]])];
    assert_runs_out_of_fuel(img);
}

#[test]
fn both_vms_charge_one_fuel_per_taken_backward_branch() {
    // r0 counts up; `limit < r0` stays false for three laps, so the branch is taken 3 times.
    let build = || {
        let mut img = Img::new(61);
        img.regs = 4;
        img.results.push(i64_ty());
        const_i64(&mut img.code, 0, 0);
        const_i64(&mut img.code, 1, 3);
        const_i64(&mut img.code, 2, 1);
        prim(&mut img.code, 0, 0, 0, 2);
        prim(&mut img.code, 5, 3, 1, 0);
        img.code.push(9);
        u16le(&mut img.code, 3);
        u32le(&mut img.code, 3);
        ret(&mut img.code, &[0]);
        img.instrs = 7;
        img.finish()
    };
    let (embed, desktop) = both_vms(build(), 3);
    assert_eq!(embed, Ok(()));
    assert_eq!(desktop, Ok(()));
    let (embed, desktop) = both_vms(build(), 2);
    assert_eq!(embed, Err(EmbedError::OutOfFuel { pc: 5 }));
    assert!(
        matches!(desktop, Err(VmError::OutOfFuel(_))),
        "desktop: {desktop:?}"
    );
}

#[test]
fn returning_a_shared_sum_dag_does_not_walk_it_as_a_tree() {
    let mut img = Img::new(62);
    img.flags = FLAG_SUM_TYPES;
    img.sums = user_chain(false);
    img.regs = 4;
    img.results.push(sum_ty(15));
    const_i64(&mut img.code, 1, 1);
    inject(&mut img.code, 2, 0, &[1, 1, 1, 1]);
    for level in 1..16 {
        inject(&mut img.code, 2, level, &[2, 2, 2, 2]);
    }
    ret(&mut img.code, &[2]);
    img.instrs = 18;
    let bytes = img.finish();

    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let img = XipImage::validate(&bytes, u64::MAX).expect("dag image");
        let mut host = Host {
            failures: Vec::new(),
        };
        let mut scratch = VmScratch::<64, 256>::new();
        let out = vm_exec(&img, &[], &mut host, &SliceResolver(&[]), &mut scratch, 100).map(|_| ());
        let _ = tx.send(out);
    });
    // 4^16 tree nodes do not fit the output pool; saying so must not take 4^16 steps.
    let out = rx
        .recv_timeout(Duration::from_secs(20))
        .expect("return check walked the DAG as a tree");
    assert_eq!(out, Err(EmbedError::SumPoolOverflow { pc: 0 }));
}
