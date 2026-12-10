#![no_std]
#![no_main]

use binaric_embed::{
    vm_exec, EmbedError, EmbedHost, HostArg, HostResult, OtaApplyOutcome, OtaSlotManager,
    SliceResolver, SummaryVal, VmScratch, XipImage, EFFECT_CLOCK, EFFECT_IO, EFFECT_KV,
    EFFECT_PURE,
};
use core::arch::global_asm;
use core::cell::UnsafeCell;
use core::panic::PanicInfo;

global_asm!(
    r#"
    .section .text.init, "ax"
    .global _start
_start:
    la sp, __stack_top

    la t0, __bss_start
    la t1, __bss_end
1:
    bgeu t0, t1, 2f
    sw zero, 0(t0)
    addi t0, t0, 4
    j 1b
2:
    la t0, __stack_bottom
    la t1, __stack_top
    li t2, 0xA5A5A5A5
3:
    bgeu t0, t1, 4f
    sw t2, 0(t0)
    addi t0, t0, 4
    j 3b
4:
    call rust_main
5:
    j 5b
"#
);

const UART0_TX: *mut u8 = 0x1000_0000 as *mut u8;
const SIFIVE_TEST: *mut u32 = 0x0010_0000 as *mut u32;
const FINISHER_FAIL: u32 = 0x3333;
const FINISHER_PASS: u32 = 0x5555;
const CLINT_MTIME_LO: *const u32 = 0x0200_BFF8 as *const u32;
const CLINT_MTIME_HI: *const u32 = 0x0200_BFFC as *const u32;

const FUEL: u64 = 50_000;

static DUTY_V1_BIRC: &[u8] = include_bytes!("../fixtures/compute_duty_v1.birc");
static DUTY_V2_BIRC: &[u8] = include_bytes!("../fixtures/compute_duty_v2.birc");
static CTRL_V1_BIRC: &[u8] = include_bytes!("../fixtures/control_tick_v1.birc");
static CTRL_V2_BIRC: &[u8] = include_bytes!("../fixtures/control_tick_v2.birc");
static FILTER_BIRC: &[u8] = include_bytes!("../fixtures/sensor_filter.birc");
static ROGUE_BIRC: &[u8] = include_bytes!("../fixtures/rogue_exfil.birc");

struct StaticCell<T>(UnsafeCell<T>);
unsafe impl<T> Sync for StaticCell<T> {}

static SCRATCH_CELL: StaticCell<VmScratch<128, 512>> = StaticCell(UnsafeCell::new(VmScratch::new()));
static PURE_OTA_CELL: StaticCell<OtaSlotManager<1024>> =
    StaticCell(UnsafeCell::new(OtaSlotManager::new(EFFECT_PURE)));
static CTRL_OTA_CELL: StaticCell<OtaSlotManager<1024>> = StaticCell(UnsafeCell::new(
    OtaSlotManager::new(EFFECT_IO | EFFECT_KV | EFFECT_CLOCK),
));

#[inline(never)]
fn uart_putc(b: u8) {
    unsafe {
        core::ptr::write_volatile(UART0_TX, b);
    }
}

fn uart_puts(s: &str) {
    for &b in s.as_bytes() {
        uart_putc(b);
    }
}

fn uart_u64(mut v: u64) {
    let mut buf = [0u8; 24];
    let mut idx = buf.len();
    if v == 0 {
        uart_putc(b'0');
        return;
    }
    while v > 0 {
        idx -= 1;
        buf[idx] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    for &b in &buf[idx..] {
        uart_putc(b);
    }
}

#[inline(never)]
fn read_mtime() -> u64 {
    loop {
        let hi1 = unsafe { core::ptr::read_volatile(CLINT_MTIME_HI) };
        let lo = unsafe { core::ptr::read_volatile(CLINT_MTIME_LO) };
        let hi2 = unsafe { core::ptr::read_volatile(CLINT_MTIME_HI) };
        if hi1 == hi2 {
            return ((hi1 as u64) << 32) | (lo as u64);
        }
    }
}

#[inline(never)]
fn read_minstret() -> u64 {
    loop {
        let hi1: u32;
        let lo: u32;
        let hi2: u32;
        unsafe {
            core::arch::asm!("csrr {}, minstreth", out(reg) hi1, options(nomem, nostack));
            core::arch::asm!("csrr {}, minstret", out(reg) lo, options(nomem, nostack));
            core::arch::asm!("csrr {}, minstreth", out(reg) hi2, options(nomem, nostack));
        }
        if hi1 == hi2 {
            return ((hi1 as u64) << 32) | (lo as u64);
        }
    }
}

fn qemu_exit(ok: bool) -> ! {
    unsafe {
        let code = if ok { FINISHER_PASS } else { (1 << 16) | FINISHER_FAIL };
        core::ptr::write_volatile(SIFIVE_TEST, code);
    }
    loop {
        unsafe {
            core::arch::asm!("wfi");
        }
    }
}

fn fail(msg: &str) -> ! {
    uart_puts("FAIL: ");
    uart_puts(msg);
    uart_puts("\n");
    qemu_exit(false);
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    uart_puts("PANIC\n");
    qemu_exit(false);
}

fn measure_stack_peak_bytes() -> u32 {
    extern "C" {
        static __stack_bottom: u32;
        static __stack_top: u32;
    }
    unsafe {
        let bot = core::ptr::addr_of!(__stack_bottom) as usize;
        let top = core::ptr::addr_of!(__stack_top) as usize;
        let mut cur = bot;
        while cur < top {
            let val = core::ptr::read_volatile(cur as *const u32);
            if val != 0xA5A5_A5A5 {
                return (top - cur) as u32;
            }
            cur += 4;
        }
        0
    }
}

struct McuHost {
    kv: [(&'static str, i64); 8],
    kv_len: usize,
    logs: u32,
    echo_uart: bool,
}

impl McuHost {
    const fn new(echo_uart: bool) -> Self {
        Self {
            kv: [("", 0); 8],
            kv_len: 0,
            logs: 0,
            echo_uart,
        }
    }

    fn kv_get_opt(&self, key: &str) -> Option<i64> {
        self.kv[..self.kv_len]
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| *v)
    }
}

impl EmbedHost for McuHost {
    fn stdout_write(&mut self, msg: &str) {
        self.logs += 1;
        if self.echo_uart {
            uart_puts("[MCU] ");
            uart_puts(msg);
            uart_puts("\n");
        }
    }

    fn kv_get(&mut self, key: &str) -> i64 {
        for (k, v) in &self.kv[..self.kv_len] {
            if *k == key {
                return *v;
            }
        }
        0
    }

    fn kv_put(&mut self, key: &str, val: i64) {
        for (k, v) in &mut self.kv[..self.kv_len] {
            if *k == key {
                *v = val;
                return;
            }
        }
        let static_key: &'static str = match key {
            "adc_temp" => "adc_temp",
            "cfg_setpoint" => "cfg_setpoint",
            "pwm_fan" => "pwm_fan",
            "last_ts" => "last_ts",
            "peak_temp" => "peak_temp",
            _ => "other",
        };
        if self.kv_len < self.kv.len() {
            self.kv[self.kv_len] = (static_key, val);
            self.kv_len += 1;
        }
    }

    fn clock_now_ms(&mut self) -> i64 {
        (read_mtime() / 10_000) as i64
    }
}

#[no_mangle]
pub extern "C" fn rust_main() -> ! {
    let scratch = unsafe { &mut *SCRATCH_CELL.0.get() };
    let pure_mgr = unsafe { &mut *PURE_OTA_CELL.0.get() };
    let ctrl_mgr = unsafe { &mut *CTRL_OTA_CELL.0.get() };

    let d1_img = match XipImage::validate(DUTY_V1_BIRC, EFFECT_PURE) {
        Ok(i) => i,
        Err(_) => fail("validate d1"),
    };
    let d2_img = match XipImage::validate(DUTY_V2_BIRC, EFFECT_PURE) {
        Ok(i) => i,
        Err(_) => fail("validate d2"),
    };
    let sf_img = match XipImage::validate(FILTER_BIRC, EFFECT_PURE) {
        Ok(i) => i,
        Err(_) => fail("validate sensor_filter"),
    };
    let callees = [d1_img, d2_img];
    let resolver = SliceResolver(&callees);

    // 1. Golden equivalence + pure OTA hot-swap (compute_duty_v1 -> v2)
    if pure_mgr.install_initial(DUTY_V1_BIRC).is_err() {
        fail("install duty_v1");
    }
    let mut host = McuHost::new(false);
    let eval_duty = |mgr: &OtaSlotManager<1024>,
                     h: &mut McuHost,
                     sc: &mut VmScratch<128, 512>,
                     t: i64|
     -> i64 {
        let img = mgr.active_image().unwrap_or_else(|_| fail("active duty"));
        let res = vm_exec(
            &img,
            &[HostArg::I64(t), HostArg::I64(25)],
            h,
            &resolver,
            sc,
            FUEL,
        )
        .unwrap_or_else(|_| fail("exec duty"));
        match res.as_slice()[0] {
            HostResult::I64(v) => v,
            _ => fail("duty non-i64"),
        }
    };

    if eval_duty(pure_mgr, &mut host, scratch, 20) != 0
        || eval_duty(pure_mgr, &mut host, scratch, 26) != 10
        || eval_duty(pure_mgr, &mut host, scratch, 30) != 50
        || eval_duty(pure_mgr, &mut host, scratch, 85) != 100
    {
        fail("golden duty_v1 mismatch");
    }

    let t_p0 = read_mtime();
    let i_p0 = read_minstret();
    let pure_ota_res = pure_mgr.apply_ota(DUTY_V2_BIRC);
    let i_p1 = read_minstret();
    let t_p1 = read_mtime();
    if !matches!(pure_ota_res, Ok(OtaApplyOutcome::SwappedImmediately(_))) {
        fail("pure ota outcome");
    }
    let pure_ota_ticks = t_p1.saturating_sub(t_p0);
    let pure_ota_insts = i_p1.saturating_sub(i_p0);

    if eval_duty(pure_mgr, &mut host, scratch, 20) != 0
        || eval_duty(pure_mgr, &mut host, scratch, 26) != 0
        || eval_duty(pure_mgr, &mut host, scratch, 30) != 60
        || eval_duty(pure_mgr, &mut host, scratch, 85) != 100
    {
        fail("golden duty_v2 mismatch");
    }

    // 2. Stateful quiescent-boundary mid-frame OTA hot-swap (control_tick_v1 -> v2)
    if ctrl_mgr.install_initial(CTRL_V1_BIRC).is_err() {
        fail("install ctrl_v1");
    }
    host.kv_put("adc_temp", 30);
    host.kv_put("cfg_setpoint", 25);

    let tick_args = [
        HostArg::Cap(binaric_embed::ResourceId::Kv),
        HostArg::Cap(binaric_embed::ResourceId::Clock),
        HostArg::Cap(binaric_embed::ResourceId::Stdout),
    ];

    let t_s0 = read_mtime();
    let i_s0 = read_minstret();
    let mid_rep = ctrl_mgr
        .exec_frame_with_midframe_ota(
            &tick_args,
            &mut host,
            &resolver,
            scratch,
            FUEL,
            Some(CTRL_V2_BIRC),
        )
        .unwrap_or_else(|_| fail("midframe exec"));
    let i_s1 = read_minstret();
    let t_s1 = read_mtime();
    let stateful_frame_plus_ota_ticks = t_s1.saturating_sub(t_s0);
    let stateful_frame_plus_ota_insts = i_s1.saturating_sub(i_s0);

    if !matches!(
        mid_rep.midframe_ota,
        Some(Ok(OtaApplyOutcome::DeferredUntilQuiescent(_)))
    ) || !mid_rep.swapped_at_boundary
        || mid_rep.outputs.as_slice()[3] != SummaryVal::I64(50)
    {
        fail("quiescent hot-swap contract failed");
    }

    // Confirm HotSwapBusy if committed mid-flight
    if ctrl_mgr.begin_frame().is_err() {
        fail("begin_frame");
    }
    if ctrl_mgr.apply_ota(CTRL_V1_BIRC).is_err() {
        fail("stage v1");
    }
    if ctrl_mgr.try_commit_staged() != Err(EmbedError::HotSwapBusy) {
        fail("expected HotSwapBusy");
    }
    // Clear back cleanly by finishing quiescent swap then swapping right back to v2
    let _ = ctrl_mgr.end_frame_quiescent();
    if !matches!(
        ctrl_mgr.apply_ota(CTRL_V2_BIRC),
        Ok(OtaApplyOutcome::SwappedImmediately(_))
    ) {
        fail("restore v2");
    }

    // 3. Adversarial OTA rejections
    let mut guards_rejected = 0u32;
    if matches!(
        ctrl_mgr.apply_ota(ROGUE_BIRC),
        Err(EmbedError::EffectPolicyDenied { .. })
    ) {
        guards_rejected += 1;
    }
    if ctrl_mgr.apply_ota(DUTY_V1_BIRC) == Err(EmbedError::SignatureMismatch) {
        guards_rejected += 1;
    }
    if ctrl_mgr.apply_ota(b"BAD_MAGIC_BYTES") == Err(EmbedError::InvalidMagic) {
        guards_rejected += 1;
    }
    if guards_rejected != 3 {
        fail("adversarial ota guards");
    }

    // Run control_tick_v2 once at 85C to verify peak_temp=85 and alert log
    host.kv_put("adc_temp", 85);
    let ctrl_v2_img = ctrl_mgr.active_image().unwrap_or_else(|_| fail("active ctrl_v2"));
    let alert_out = vm_exec(&ctrl_v2_img, &tick_args, &mut host, &resolver, scratch, FUEL)
        .unwrap_or_else(|_| fail("ctrl_v2 85C"));
    if alert_out.as_slice()[3] != HostResult::I64(100)
        || host.kv_get_opt("peak_temp") != Some(85)
        || host.logs != 1
    {
        fail("ctrl_v2 alert verification");
    }

    // 4. Performance benchmarks:
    // (a) 1,000 iterations of control_tick_v2 at temp=30 (silent, no UART stall)
    host.kv_put("adc_temp", 30);
    scratch.reset_stats();
    let t_c0 = read_mtime();
    let i_c0 = read_minstret();
    let mut tick_acc: i64 = 0;
    let mut iter = 0;
    while iter < 1000 {
        let out = vm_exec(&ctrl_v2_img, &tick_args, &mut host, &resolver, scratch, FUEL)
            .unwrap_or_else(|_| fail("ctrl bench tick"));
        if let HostResult::I64(v) = out.as_slice()[3] {
            tick_acc = tick_acc.wrapping_add(v);
        }
        iter += 1;
    }
    let i_c1 = read_minstret();
    let t_c1 = read_mtime();
    let ctrl_1000_ticks = t_c1.saturating_sub(t_c0);
    let ctrl_1000_insts = i_c1.saturating_sub(i_c0);
    let ctrl_vm_instrs = scratch.instrs_executed;
    let peak_regs = scratch.peak_regs_used;
    let peak_str_bytes = scratch.peak_str_used;

    if tick_acc != 60_000 {
        fail("ctrl_1000 checksum mismatch");
    }

    // (b) sensor_filter(42, 1000) tight Theta loop
    scratch.reset_stats();
    let t_f0 = read_mtime();
    let i_f0 = read_minstret();
    let sf_out = vm_exec(
        &sf_img,
        &[HostArg::I64(42), HostArg::I64(1000)],
        &mut host,
        &resolver,
        scratch,
        FUEL,
    )
    .unwrap_or_else(|_| fail("sensor_filter bench"));
    let i_f1 = read_minstret();
    let t_f1 = read_mtime();
    let sf_val = match sf_out.as_slice()[0] {
        HostResult::I64(v) => v,
        _ => fail("sensor_filter type"),
    };
    let filter_ticks = t_f1.saturating_sub(t_f0);
    let filter_insts = i_f1.saturating_sub(i_f0);
    let filter_vm_instrs = scratch.instrs_executed;
    if sf_val != 36468 {
        fail("sensor_filter golden mismatch");
    }

    let peak_stack_bytes = measure_stack_peak_bytes();

    uart_puts("BENCH_JSON:{\"target\":\"binaric-embed-rv32imac\",\"status\":\"PASS\"");
    uart_puts(",\"duty_v1_bytes\":");
    uart_u64(DUTY_V1_BIRC.len() as u64);
    uart_puts(",\"duty_v2_bytes\":");
    uart_u64(DUTY_V2_BIRC.len() as u64);
    uart_puts(",\"ctrl_v1_bytes\":");
    uart_u64(CTRL_V1_BIRC.len() as u64);
    uart_puts(",\"ctrl_v2_bytes\":");
    uart_u64(CTRL_V2_BIRC.len() as u64);
    uart_puts(",\"filter_bytes\":");
    uart_u64(FILTER_BIRC.len() as u64);
    uart_puts(",\"pure_ota_mtime_ticks\":");
    uart_u64(pure_ota_ticks);
    uart_puts(",\"pure_ota_minstret\":");
    uart_u64(pure_ota_insts);
    uart_puts(",\"stateful_midframe_plus_ota_mtime_ticks\":");
    uart_u64(stateful_frame_plus_ota_ticks);
    uart_puts(",\"stateful_midframe_plus_ota_minstret\":");
    uart_u64(stateful_frame_plus_ota_insts);
    uart_puts(",\"guards_rejected\":");
    uart_u64(guards_rejected as u64);
    uart_puts(",\"ctrl_1000_mtime_ticks\":");
    uart_u64(ctrl_1000_ticks);
    uart_puts(",\"ctrl_1000_minstret\":");
    uart_u64(ctrl_1000_insts);
    uart_puts(",\"ctrl_1000_vm_instrs\":");
    uart_u64(ctrl_vm_instrs);
    uart_puts(",\"filter_mtime_ticks\":");
    uart_u64(filter_ticks);
    uart_puts(",\"filter_minstret\":");
    uart_u64(filter_insts);
    uart_puts(",\"filter_vm_instrs\":");
    uart_u64(filter_vm_instrs);
    uart_puts(",\"filter_result\":");
    uart_u64(sf_val as u64);
    uart_puts(",\"peak_regs\":");
    uart_u64(peak_regs as u64);
    uart_puts(",\"peak_str_bytes\":");
    uart_u64(peak_str_bytes as u64);
    uart_puts(",\"peak_stack_bytes\":");
    uart_u64(peak_stack_bytes as u64);
    uart_puts("}\n");

    qemu_exit(true);
}
