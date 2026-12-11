//! Binaric on a real ESP32-S3: the `#![no_std]` XIP BIRC VM driving GPIO through esp-hal.
//!
//! What this firmware demonstrates, in order:
//! 1. The device policy is compiled in: effects `HW` only, pin 45 only. The HAL itself only
//!    configures the granted pins, so an ungranted pin has no driver at all (default-deny twice).
//! 2. `blink_tick` (v1) installs into the ping-pong OTA slots and toggles GPIO45 every tick,
//!    reading the level back through the input buffer.
//! 3. `rogue_pin` asks for `Cap<Pin(6)>`. It is a perfectly well-formed image, and it is
//!    rejected before it ever runs (`PinDenied(6)`).
//! 4. After a few ticks `blink_tick_v2` (half the blink rate) is applied as an OTA at a
//!    quiescent boundary; the pin keeps going without a reset.
//!
//! Target board: Freenove FNK0104 (ESP32-S3, 2.8" ILI9341). GPIO45 is the LCD backlight, so the
//! whole screen blinks; the serial log shows the readback either way. (GPIO45 is a strapping pin,
//! sampled only at reset; driving it afterwards is what the board's own firmware does.)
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
    gpio::{Flex, InputConfig, Level, OutputConfig},
    main,
    time::Instant,
};
use esp_println::println;

esp_bootloader_esp_idf::esp_app_desc!();

static BLINK_V1: &[u8] = include_bytes!("../../apps/blink_tick.birc");
static BLINK_V2: &[u8] = include_bytes!("../../apps/blink_tick_v2.birc");
static ROGUE_PIN: &[u8] = include_bytes!("../../apps/rogue_pin.birc");

/// The compiled-in device policy (mirror of a `binaric-device-policy/1` file).
const LED_PIN: u8 = 45;
const ALLOWED_EFFECTS: u64 = EFFECT_HW;
const GRANTS: HwGrants = HwGrants {
    pins: PinSet::NONE.with(LED_PIN),
    pwm: 0,
    i2c: 0,
    spi: 0,
};

const FUEL: u64 = 10_000;
const TICK_MS: u32 = 250;
const OTA_AT_TICK: i64 = 16;

/// esp-hal backed host. Only pins handed in at construction exist; everything else is a no-op
/// that reads low (and the VM never gets that far, because the grants reject the image).
struct Esp32S3Host<'d> {
    led: Flex<'d>,
    writes: u32,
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
    fn gpio_set(&mut self, pin: u16, level: bool) {
        if pin == LED_PIN as u16 {
            self.led.set_level(if level { Level::High } else { Level::Low });
            self.writes += 1;
        }
    }
    fn gpio_get(&mut self, pin: u16) -> bool {
        pin == LED_PIN as u16 && self.led.is_high()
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
) -> Result<bool, EmbedError> {
    mgr.begin_frame()?;
    let img = mgr.active_image()?;
    let out = vm_exec(
        &img,
        &[HostArg::Cap(ResourceId::Pin(LED_PIN)), HostArg::I64(tick)],
        host,
        &SliceResolver(&[]),
        scratch,
        FUEL,
    );
    let level = match out {
        Ok(o) => match o.as_slice() {
            [HostResult::Cap(ResourceId::Pin(p)), HostResult::Bool(b)] if *p == LED_PIN => Ok(*b),
            _ => Err(EmbedError::ArgMismatch),
        },
        Err(e) => Err(e),
    };
    mgr.end_frame_quiescent();
    level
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

    // Only the granted pin gets a driver.
    let mut led = Flex::new(peripherals.GPIO45);
    led.apply_output_config(&OutputConfig::default());
    led.apply_input_config(&InputConfig::default());
    led.set_input_enable(true);
    led.set_output_enable(true);
    led.set_level(Level::Low);
    let mut host = Esp32S3Host { led, writes: 0 };

    println!("binaric-esp32s3: policy effects=HW pins=[{LED_PIN}]");

    let mut mgr: OtaSlotManager<512> = OtaSlotManager::new(ALLOWED_EFFECTS).with_hw(GRANTS);
    let mut scratch: VmScratch<32, 64> = VmScratch::new();

    match mgr.install_initial(BLINK_V1) {
        Ok(_) => println!("install blink_tick v1: OK ({} B)", BLINK_V1.len()),
        Err(e) => halt("install blink_tick v1", e),
    }

    match mgr.apply_ota(ROGUE_PIN) {
        Err(e) => println!("ota rogue_pin (wants pin 6): REJECTED {e:?}"),
        Ok(_) => halt("rogue_pin was accepted", EmbedError::ArgMismatch),
    }

    let mut tick: i64 = 0;
    loop {
        if tick == OTA_AT_TICK {
            match mgr.apply_ota(BLINK_V2) {
                Ok(OtaApplyOutcome::SwappedImmediately(_)) => {
                    println!("ota blink_tick v2 at tick {tick}: SWAPPED (swap_count={})", mgr.swap_count)
                }
                Ok(OtaApplyOutcome::DeferredUntilQuiescent(_)) => {
                    println!("ota blink_tick v2 at tick {tick}: DEFERRED")
                }
                Err(e) => println!("ota blink_tick v2: REJECTED {e:?}"),
            }
        }
        match run_tick(&mut mgr, &mut host, &mut scratch, tick) {
            Ok(level) => println!(
                "tick {tick:>4}: gpio{LED_PIN} readback={} writes={}",
                if level { "HIGH" } else { "low " },
                host.writes
            ),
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
