//! Binaric on a real ESP32-S3: the `#![no_std]` XIP BIRC VM driving the LCD backlight through
//! the LEDC PWM peripheral (esp-hal), with the breathing curve computed by the Binaric app.
//!
//! What this firmware demonstrates, in order:
//! 1. The device policy is compiled in: effect `HW`, capability `pwm:0`, and no pins. The HAL
//!    only builds the LEDC channel that `pwm:0` names, so nothing else has a driver at all.
//! 2. `blink_tick` (yesterday's app, `Cap<Pin(45)>`) is now rejected: the policy grants the
//!    backlight as a PWM channel, not as a raw pin (`PinDenied(45)`).
//! 3. `rogue_pin` (`Cap<Pin(6)>`) is rejected the same way, before it ever runs.
//! 4. `breathe_tick` (v1) installs; each tick it computes a triangle wave squared
//!    (perceptually even fade) and calls `pwm_set(pwm:0, 5000 Hz, duty_bp)`.
//! 5. After ~10 s `breathe_tick_v2` (twice the breathing rate) is applied as an OTA at a
//!    quiescent boundary; the fade continues without a reset.
//!
//! Target board: Freenove FNK0104 (ESP32-S3, 2.8" ILI9341). PWM channel 0 drives GPIO45, the
//! LCD backlight. (GPIO45 is a strapping pin, sampled only at reset; driving it afterwards is
//! what the board's own firmware does.)
#![no_std]
#![no_main]
#![deny(
    clippy::mem_forget,
    reason = "mem::forget is generally not safe to do with esp_hal types, especially those \
    holding buffers for the duration of a data transfer."
)]
#![deny(clippy::large_stack_frames)]

use binaric_embed::{
    vm_exec, EmbedError, EmbedHost, HostArg, HostResult, HwGrants, OtaApplyOutcome,
    OtaSlotManager, PinSet, ResourceId, SliceResolver, VmScratch, EFFECT_HW,
};
use esp_backtrace as _;
use esp_hal::{
    clock::CpuClock,
    delay::Delay,
    gpio::DriveMode,
    ledc::{
        channel::{self, ChannelHW, ChannelIFace},
        timer::{self, TimerIFace},
        LSGlobalClkSource, Ledc, LowSpeed,
    },
    main,
    time::{Instant, Rate},
};
use esp_println::println;

esp_bootloader_esp_idf::esp_app_desc!();

static BREATHE_V1: &[u8] = include_bytes!("../../apps/breathe_tick.birc");
static BREATHE_V2: &[u8] = include_bytes!("../../apps/breathe_tick_v2.birc");
static BLINK_PIN45: &[u8] = include_bytes!("../../apps/blink_tick.birc");
static ROGUE_PIN: &[u8] = include_bytes!("../../apps/rogue_pin.birc");

/// The compiled-in device policy (mirror of `devices/policies/fnk0104-backlight.policy.json`).
const BACKLIGHT_PWM: u8 = 0;
const ALLOWED_EFFECTS: u64 = EFFECT_HW;
const GRANTS: HwGrants = HwGrants {
    pins: PinSet::NONE,
    pwm: 1 << BACKLIGHT_PWM,
    i2c: 0,
    spi: 0,
};

/// LEDC timer 0 runs at a fixed frequency; `pwm_set` with any other frequency is `EINVAL`.
const PWM_FREQ_HZ: i64 = 5_000;
const PWM_MAX_DUTY: u32 = (1 << 10) - 1; // Duty10Bit
const ERRNO_ENXIO: i64 = 6;
const ERRNO_EINVAL: i64 = 22;

const FUEL: u64 = 10_000;
const TICK_MS: u32 = 30;
const OTA_AT_TICK: i64 = 320;
const LOG_EVERY: i64 = 32;

/// esp-hal backed host: one LEDC channel, which is all the policy grants.
struct Esp32S3Host<'d> {
    backlight: channel::Channel<'d, LowSpeed>,
    last_duty_bp: i64,
    pwm_calls: u32,
}

impl EmbedHost for Esp32S3Host<'_> {
    fn stdout_write(&mut self, msg: &str) {
        println!("[app] {msg}");
    }
    fn kv_get(&mut self, _key: &str) -> i64 {
        0
    }
    fn kv_put(&mut self, _key: &str, _val: i64) {}
    fn clock_now_ms(&mut self) -> i64 {
        Instant::now().duration_since_epoch().as_millis() as i64
    }
    fn mono_now_ns(&mut self) -> i64 {
        Instant::now().duration_since_epoch().as_micros() as i64 * 1_000
    }
    fn pwm_set(&mut self, ch: u16, freq_hz: i64, duty_bp: i64) -> (bool, i64) {
        if ch != BACKLIGHT_PWM as u16 {
            return (false, ERRNO_ENXIO);
        }
        if freq_hz != PWM_FREQ_HZ || !(0..=10_000).contains(&duty_bp) {
            return (false, ERRNO_EINVAL);
        }
        let hw = (duty_bp as u32 * PWM_MAX_DUTY + 5_000) / 10_000;
        self.backlight.set_duty_hw(hw);
        self.last_duty_bp = duty_bp;
        self.pwm_calls += 1;
        (true, 0)
    }
}

#[allow(
    clippy::large_stack_frames,
    reason = "XipImage is a ~2 KB by-value view; the VM's peak stack is measured (~27 KB on RV32)"
)]
fn run_tick(
    mgr: &mut OtaSlotManager<512>,
    host: &mut Esp32S3Host<'_>,
    scratch: &mut VmScratch<32, 64>,
    tick: i64,
) -> Result<(bool, i64), EmbedError> {
    mgr.begin_frame()?;
    let img = mgr.active_image()?;
    let out = vm_exec(
        &img,
        &[HostArg::Cap(ResourceId::Pwm(BACKLIGHT_PWM)), HostArg::I64(tick)],
        host,
        &SliceResolver(&[]),
        scratch,
        FUEL,
    );
    let res = match out {
        Ok(o) => match o.as_slice() {
            [HostResult::Cap(ResourceId::Pwm(c)), HostResult::Bool(ok), HostResult::I64(err)]
                if *c == BACKLIGHT_PWM =>
            {
                Ok((*ok, *err))
            }
            _ => Err(EmbedError::ArgMismatch),
        },
        Err(e) => Err(e),
    };
    mgr.end_frame_quiescent();
    res
}

#[allow(
    clippy::large_stack_frames,
    reason = "the OTA slots and VM scratch live in main's frame on purpose (no allocator)"
)]
#[main]
fn main() -> ! {
    println!("binaric-esp32s3: boot");
    let config = esp_hal::Config::default().with_cpu_clock(CpuClock::max());
    let peripherals = esp_hal::init(config);
    let delay = Delay::new();

    // Only the granted PWM channel gets a driver: LEDC timer 0 + channel 0 on GPIO45.
    let mut ledc = Ledc::new(peripherals.LEDC);
    ledc.set_global_slow_clock(LSGlobalClkSource::APBClk);
    let mut lstimer0 = ledc.timer::<LowSpeed>(timer::Number::Timer0);
    if lstimer0
        .configure(timer::config::Config {
            duty: timer::config::Duty::Duty10Bit,
            clock_source: timer::LSClockSource::APBClk,
            frequency: Rate::from_hz(PWM_FREQ_HZ as u32),
        })
        .is_err()
    {
        halt("ledc timer", EmbedError::ArgMismatch);
    }
    let mut backlight = ledc.channel(channel::Number::Channel0, peripherals.GPIO45);
    if backlight
        .configure(channel::config::Config {
            timer: &lstimer0,
            duty_pct: 0,
            drive_mode: DriveMode::PushPull,
        })
        .is_err()
    {
        halt("ledc channel", EmbedError::ArgMismatch);
    }
    let mut host = Esp32S3Host {
        backlight,
        last_duty_bp: 0,
        pwm_calls: 0,
    };

    println!("binaric-esp32s3: policy effects=HW caps=[pwm:{BACKLIGHT_PWM}] pins=[] (pwm:0 = GPIO45 backlight @ {PWM_FREQ_HZ} Hz)");

    let mut mgr: OtaSlotManager<512> = OtaSlotManager::new(ALLOWED_EFFECTS).with_hw(GRANTS);
    let mut scratch: VmScratch<32, 64> = VmScratch::new();

    match mgr.install_initial(BLINK_PIN45) {
        Err(e) => println!("install blink_tick (wants raw pin 45): REJECTED {e:?}"),
        Ok(_) => halt("blink_tick was accepted", EmbedError::ArgMismatch),
    }
    match mgr.install_initial(BREATHE_V1) {
        Ok(_) => println!("install breathe_tick v1: OK ({} B)", BREATHE_V1.len()),
        Err(e) => halt("install breathe_tick v1", e),
    }
    match mgr.apply_ota(ROGUE_PIN) {
        Err(e) => println!("ota rogue_pin (wants pin 6): REJECTED {e:?}"),
        Ok(_) => halt("rogue_pin was accepted", EmbedError::ArgMismatch),
    }

    let mut tick: i64 = 0;
    loop {
        if tick == OTA_AT_TICK {
            match mgr.apply_ota(BREATHE_V2) {
                Ok(OtaApplyOutcome::SwappedImmediately(_)) => println!(
                    "ota breathe_tick v2 at tick {tick}: SWAPPED (swap_count={})",
                    mgr.swap_count
                ),
                Ok(OtaApplyOutcome::DeferredUntilQuiescent(_)) => {
                    println!("ota breathe_tick v2 at tick {tick}: DEFERRED")
                }
                Err(e) => println!("ota breathe_tick v2: REJECTED {e:?}"),
            }
        }
        match run_tick(&mut mgr, &mut host, &mut scratch, tick) {
            Ok((true, _)) => {
                if tick % LOG_EVERY == 0 || tick % LOG_EVERY == LOG_EVERY / 2 {
                    println!(
                        "tick {tick:>5}: pwm:0 duty={:>5} bp calls={}",
                        host.last_duty_bp, host.pwm_calls
                    );
                }
            }
            Ok((false, err)) => println!("tick {tick}: pwm_set failed errno={err}"),
            Err(e) => println!("tick {tick}: exec error {e:?}"),
        }
        tick += 1;
        delay.delay_millis(TICK_MS);
    }
}

fn halt(what: &str, e: EmbedError) -> ! {
    println!("FATAL {what}: {e:?}");
    loop {
        Delay::new().delay_millis(1000);
    }
}
