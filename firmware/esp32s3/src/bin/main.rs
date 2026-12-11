//! Binaric on a real ESP32-S3: the `#![no_std]` XIP BIRC VM playing music through the board's
//! ES8311 codec (I2S + DMA via esp-hal). The Binaric app sequences the notes; the host owns
//! the codec, the sample rate and the DMA ring, and synthesizes each `tone_play`.
//!
//! What this firmware demonstrates, in order:
//! 1. The device policy is compiled in: effect `HW`, capability `audio:0`, nothing else. The
//!    host builds only the audio path (I2S0 + codec + amp enable).
//! 2. `breathe_tick` (wants `pwm:0`) and `rogue_pin` (wants pin 6) are rejected at load.
//! 3. `ode_tick` (v1) installs; each tick plays one note of a 32-step song table held in the
//!    image (`tone_play(audio:0, freq, ms, volume)`, then a short rest).
//! 4. After one pass, `ode_tick_v2` (an octave up) is applied as an OTA at a quiescent
//!    boundary; the music continues without a reset.
//!
//! Target board: Freenove FNK0104 (ESP32-S3, 2.8" ILI9341). Audio: ES8311 at I2C 0x18 on
//! SDA 16 / SCL 15; I2S MCLK 4, BCLK 5, WS 7, DOUT 8; amplifier enable GPIO1 (active low).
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
    dma::DmaTxStreamBuf,
    dma_tx_stream_buffer,
    gpio::{Level, Output, OutputConfig},
    i2c::master::{Config as I2cConfig, I2c},
    i2s::master::{Channels, DataFormat, I2s, I2sTxDmaTransfer, TdmConfig},
    main,
    time::{Instant, Rate},
    Blocking,
};
use esp_println::println;

esp_bootloader_esp_idf::esp_app_desc!();

static ODE_V1: &[u8] = include_bytes!("../../apps/ode_tick.birc");
static ODE_V2: &[u8] = include_bytes!("../../apps/ode_tick_v2.birc");
static BREATHE: &[u8] = include_bytes!("../../apps/breathe_tick.birc");
static ROGUE_PIN: &[u8] = include_bytes!("../../apps/rogue_pin.birc");

/// The compiled-in device policy (mirror of `devices/policies/fnk0104-speaker.policy.json`).
const SPEAKER: u8 = 0;
const ALLOWED_EFFECTS: u64 = EFFECT_HW;
const GRANTS: HwGrants = HwGrants {
    pins: PinSet::NONE,
    pwm: 0,
    i2c: 0,
    spi: 0,
    audio: 1 << SPEAKER,
};

const SAMPLE_RATE: u32 = 16_000;
const ES8311_ADDR: u8 = 0x18;
const ERRNO_EIO: i64 = 5;
const ERRNO_ENXIO: i64 = 6;
const ERRNO_EINVAL: i64 = 22;

const FUEL: u64 = 10_000;
const SONG_STEPS: i64 = 32;

/// One period of a sine, 64 steps, full scale.
const SINE: [i16; 64] = [
    0, 3212, 6393, 9512, 12539, 15446, 18204, 20787,
    23170, 25329, 27245, 28898, 30273, 31356, 32137, 32609,
    32767, 32609, 32137, 31356, 30273, 28898, 27245, 25329,
    23170, 20787, 18204, 15446, 12539, 9512, 6393, 3212,
    0, -3212, -6393, -9512, -12539, -15446, -18204, -20787,
    -23170, -25329, -27245, -28898, -30273, -31356, -32137, -32609,
    -32767, -32609, -32137, -31356, -30273, -28898, -27245, -25329,
    -23170, -20787, -18204, -15446, -12539, -9512, -6393, -3212,
];

type TxTransfer<'d> = I2sTxDmaTransfer<'d, Blocking, DmaTxStreamBuf>;

/// esp-hal backed host: one audio output, which is all the policy grants.
struct Esp32S3Host<'d> {
    tx: TxTransfer<'d>,
    /// DDS phase accumulator (top 6 bits index `SINE`); continuous across notes, so note
    /// boundaries do not click.
    phase: u32,
    notes: u32,
    underruns: u32,
}

impl Esp32S3Host<'_> {
    /// Queue `frames` stereo frames of a sine at `freq_hz`, amplitude `volume_bp` / 10000.
    fn synth(&mut self, freq_hz: u32, frames: u32, volume_bp: i32) -> Result<(), ()> {
        let step = ((u64::from(freq_hz) << 32) / u64::from(SAMPLE_RATE)) as u32;
        let mut left = frames as usize;
        while left > 0 {
            if self.tx.available_bytes() < 4 {
                if self.tx.is_done() {
                    // The DMA ran dry and stopped: the stream would need a restart.
                    self.underruns += 1;
                    return Err(());
                }
                continue;
            }
            let phase = &mut self.phase;
            let pushed = self.tx.push_with(|buf| {
                let n = core::cmp::min(buf.len() / 4, left);
                for frame in buf[..n * 4].as_chunks_mut::<4>().0 {
                    let s = if step == 0 {
                        0
                    } else {
                        (i32::from(SINE[(*phase >> 26) as usize]) * volume_bp / 10_000) as i16
                    };
                    *phase = phase.wrapping_add(step);
                    let b = s.to_le_bytes();
                    *frame = [b[0], b[1], b[0], b[1]];
                }
                n * 4
            });
            left -= pushed / 4;
        }
        Ok(())
    }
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
    fn tone_play(&mut self, out: u16, freq_hz: i64, duration_ms: i64, volume_bp: i64) -> (bool, i64) {
        if out != u16::from(SPEAKER) {
            return (false, ERRNO_ENXIO);
        }
        if !(0..=20_000).contains(&freq_hz)
            || !(0..=10_000).contains(&duration_ms)
            || !(0..=10_000).contains(&volume_bp)
        {
            return (false, ERRNO_EINVAL);
        }
        // Above Nyquist is silence, not aliasing.
        let freq = if freq_hz as u32 >= SAMPLE_RATE / 2 { 0 } else { freq_hz as u32 };
        let frames = (duration_ms as u32) * SAMPLE_RATE / 1000;
        match self.synth(freq, frames, volume_bp as i32) {
            Ok(()) => {
                self.notes += 1;
                (true, 0)
            }
            Err(()) => (false, ERRNO_EIO),
        }
    }
}

/// ES8311 bring-up as slave, MCLK = 256 * fs from the MCLK pin, 16-bit I2S in/out, DAC on.
/// Register sequence after Espressif's es8311 driver (as used by Freenove's FNK0104 sketch);
/// read-modify-write steps keep the reset defaults of the bits they do not own.
fn es8311_init(i2c: &mut I2c<'_, Blocking>, delay: &Delay) -> Result<(), esp_hal::i2c::master::Error> {
    let rd = |i2c: &mut I2c<'_, Blocking>, reg: u8| -> Result<u8, esp_hal::i2c::master::Error> {
        let mut b = [0u8];
        i2c.write_read(ES8311_ADDR, &[reg], &mut b)?;
        Ok(b[0])
    };
    let wr = |i2c: &mut I2c<'_, Blocking>, reg: u8, val: u8| i2c.write(ES8311_ADDR, &[reg, val]);

    let id1 = rd(i2c, 0xFD)?;
    let id2 = rd(i2c, 0xFE)?;
    println!("es8311: chip id {id1:02x}{id2:02x}");

    wr(i2c, 0x00, 0x1F)?; // reset
    delay.delay_millis(20);
    wr(i2c, 0x00, 0x00)?;
    wr(i2c, 0x00, 0x80)?; // power on
    wr(i2c, 0x01, 0x3F)?; // all clocks on, MCLK from pin
    let r06 = rd(i2c, 0x06)? & 0xDF; // BCLK not inverted
    wr(i2c, 0x06, r06)?;
    // Coefficients for MCLK = 256 * fs: pre_div 1, pre_multi x1, adc/dac div 1,
    // single-speed, LRCK div 256 (0x00ff), BCLK div 4, OSR 0x10.
    let r02 = rd(i2c, 0x02)? & 0x07;
    wr(i2c, 0x02, r02)?;
    wr(i2c, 0x03, 0x10)?;
    wr(i2c, 0x04, 0x10)?;
    wr(i2c, 0x05, 0x00)?;
    let r06 = (rd(i2c, 0x06)? & 0xE0) | 0x03;
    wr(i2c, 0x06, r06)?;
    let r07 = rd(i2c, 0x07)? & 0xC0;
    wr(i2c, 0x07, r07)?;
    wr(i2c, 0x08, 0xFF)?;
    let r00 = rd(i2c, 0x00)? & 0xBF; // slave mode
    wr(i2c, 0x00, r00)?;
    wr(i2c, 0x09, 0x0C)?; // SDP in: I2S, 16-bit
    wr(i2c, 0x0A, 0x0C)?; // SDP out: I2S, 16-bit
    wr(i2c, 0x0D, 0x01)?; // analog power up
    wr(i2c, 0x0E, 0x02)?;
    wr(i2c, 0x12, 0x00)?; // DAC power up
    wr(i2c, 0x13, 0x10)?; // output to HP drive
    wr(i2c, 0x1C, 0x6A)?;
    wr(i2c, 0x37, 0x08)?; // DAC ramp
    wr(i2c, 0x32, 0xBF)?; // DAC volume 0 dB
    let r31 = rd(i2c, 0x31)? & 0x9F; // unmute
    wr(i2c, 0x31, r31)?;
    Ok(())
}

#[allow(
    clippy::large_stack_frames,
    reason = "XipImage is a ~2 KB by-value view; the VM's peak stack is measured (~27 KB on RV32)"
)]
fn run_tick(
    mgr: &mut OtaSlotManager<1024>,
    host: &mut Esp32S3Host<'_>,
    scratch: &mut VmScratch<64, 64>,
    tick: i64,
) -> Result<(bool, i64), EmbedError> {
    mgr.begin_frame()?;
    let img = mgr.active_image()?;
    let out = vm_exec(
        &img,
        &[HostArg::Cap(ResourceId::Audio(SPEAKER)), HostArg::I64(tick)],
        host,
        &SliceResolver(&[]),
        scratch,
        FUEL,
    );
    let res = match out {
        Ok(o) => match o.as_slice() {
            [HostResult::Cap(ResourceId::Audio(c)), HostResult::Bool(ok), HostResult::I64(err)]
                if *c == SPEAKER =>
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

    // Amplifier off while the codec comes up (GPIO1, active low).
    let mut amp = Output::new(peripherals.GPIO1, Level::High, OutputConfig::default());

    // I2S0 master: 16 kHz, 16-bit stereo Philips, MCLK = 256 * fs on GPIO4.
    let i2s = match I2s::new(
        peripherals.I2S0,
        peripherals.DMA_CH0,
        TdmConfig::new_tdm_philips()
            .with_sample_rate(Rate::from_hz(SAMPLE_RATE))
            .with_data_format(DataFormat::Data16Channel16)
            .with_channels(Channels::STEREO),
    ) {
        Ok(i) => i.with_mclk(peripherals.GPIO4),
        Err(_) => halt("i2s config", EmbedError::ArgMismatch),
    };
    let i2s_tx = i2s
        .i2s_tx
        .with_bclk(peripherals.GPIO5)
        .with_ws(peripherals.GPIO7)
        .with_dout(peripherals.GPIO8)
        .build();
    // ~0.5 s ring, pre-filled with silence, so slow logging can't starve the DMA.
    let mut ring = dma_tx_stream_buffer!(32_000, 4_000);
    while ring.push(&[0u8; 400]) > 0 {}
    let tx = match i2s_tx.write(ring) {
        Ok(t) => t,
        Err(_) => halt("i2s start", EmbedError::ArgMismatch),
    };

    // ES8311 over I2C0 (shared with the touch controller on this board).
    let mut i2c = match I2c::new(
        peripherals.I2C0,
        I2cConfig::default().with_frequency(Rate::from_khz(400)),
    ) {
        Ok(i) => i.with_sda(peripherals.GPIO16).with_scl(peripherals.GPIO15),
        Err(_) => halt("i2c config", EmbedError::ArgMismatch),
    };
    match es8311_init(&mut i2c, &delay) {
        Ok(()) => println!("es8311: ready (16 kHz, 16-bit, DAC 0 dB)"),
        Err(e) => {
            println!("es8311: init failed: {e:?}");
            halt("codec", EmbedError::ArgMismatch);
        }
    }
    amp.set_low();

    let mut host = Esp32S3Host {
        tx,
        phase: 0,
        notes: 0,
        underruns: 0,
    };

    println!("binaric-esp32s3: policy effects=HW caps=[audio:{SPEAKER}] pins=[] (audio:0 = ES8311 speaker)");

    let mut mgr: OtaSlotManager<1024> = OtaSlotManager::new(ALLOWED_EFFECTS).with_hw(GRANTS);
    let mut scratch: VmScratch<64, 64> = VmScratch::new();

    match mgr.install_initial(BREATHE) {
        Err(e) => println!("install breathe_tick (wants pwm:0): REJECTED {e:?}"),
        Ok(_) => halt("breathe_tick was accepted", EmbedError::ArgMismatch),
    }
    match mgr.install_initial(ODE_V1) {
        Ok(_) => println!("install ode_tick v1: OK ({} B)", ODE_V1.len()),
        Err(e) => halt("install ode_tick v1", e),
    }
    match mgr.apply_ota(ROGUE_PIN) {
        Err(e) => println!("ota rogue_pin (wants pin 6): REJECTED {e:?}"),
        Ok(_) => halt("rogue_pin was accepted", EmbedError::ArgMismatch),
    }

    let mut tick: i64 = 0;
    loop {
        if tick == SONG_STEPS {
            match mgr.apply_ota(ODE_V2) {
                Ok(OtaApplyOutcome::SwappedImmediately(_)) => println!(
                    "ota ode_tick v2 (octave up) at tick {tick}: SWAPPED (swap_count={})",
                    mgr.swap_count
                ),
                Ok(OtaApplyOutcome::DeferredUntilQuiescent(_)) => {
                    println!("ota ode_tick v2 at tick {tick}: DEFERRED")
                }
                Err(e) => println!("ota ode_tick v2: REJECTED {e:?}"),
            }
        }
        match run_tick(&mut mgr, &mut host, &mut scratch, tick) {
            Ok((true, _)) => {
                if tick % 8 == 0 {
                    println!("tick {tick:>4}: notes={} underruns={}", host.notes, host.underruns);
                }
            }
            Ok((false, err)) => {
                println!("tick {tick}: tone_play failed errno={err}");
                if err == ERRNO_EIO {
                    halt("audio DMA underrun", EmbedError::ArgMismatch);
                }
            }
            Err(e) => println!("tick {tick}: exec error {e:?}"),
        }
        tick += 1;
    }
}

fn halt(what: &str, e: EmbedError) -> ! {
    println!("FATAL {what}: {e:?}");
    loop {
        Delay::new().delay_millis(1000);
    }
}
