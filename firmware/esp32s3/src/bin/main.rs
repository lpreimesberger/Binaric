//! Binaric on a real ESP32-S3: a touch piano. The `#![no_std]` XIP BIRC VM reads the board's
//! FT6336G touch panel, lights its WS2812 RGB LED (RMT) and plays notes through its ES8311
//! codec (I2S + DMA via esp-hal). The Binaric app maps touches to keys, colours and pitches; the
//! host owns the touch controller, the codec, the sample rate, the DMA ring and the LED timing.
//!
//! What this firmware demonstrates, in order:
//! 1. The device policy is compiled in: effect `HW`, capabilities `touch:0`, `audio:0` and
//!    `led:0`, nothing else. The host builds only those three paths.
//! 2. `disco_tick` (audio + LED, a subset) installs fine; `breathe_tick` (wants `pwm:0`) and
//!    `rogue_pin` (wants pin 6) are rejected at load.
//! 3. `piano_tick` (v1) runs: the long axis of the screen is five keys (C D E G A); each tick
//!    samples the panel, shows the key's colour and plays 40 ms of its note (silence and a dark
//!    LED when untouched), so a held key sounds continuously.
//! 4. A two-finger tap applies the other version as an OTA at a quiescent boundary:
//!    `piano_tick_v2` (C minor pentatonic an octave down, violet-to-lime), and back.
//!
//! Target board: Freenove FNK0104 (ESP32-S3, 2.8" ILI9341). Touch: FT6336G at I2C 0x38, RST 18.
//! Audio: ES8311 at I2C 0x18; both on SDA 16 / SCL 15. I2S MCLK 4, BCLK 5, WS 7, DOUT 8;
//! amplifier enable GPIO1 (active low). RGB LED: one WS2812 on GPIO42 (GRB, RMT channel 0).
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
    rmt::{Channel, PulseCode, Rmt, Tx, TxChannelConfig, TxChannelCreator},
    time::{Instant, Rate},
    Blocking,
};
use esp_println::println;

esp_bootloader_esp_idf::esp_app_desc!();

static DISCO_V1: &[u8] = include_bytes!("../../apps/disco_tick.birc");
static PIANO_V1: &[u8] = include_bytes!("../../apps/piano_tick.birc");
static PIANO_V2: &[u8] = include_bytes!("../../apps/piano_tick_v2.birc");
static BREATHE: &[u8] = include_bytes!("../../apps/breathe_tick.birc");
static ROGUE_PIN: &[u8] = include_bytes!("../../apps/rogue_pin.birc");

/// The compiled-in device policy (mirror of `devices/policies/fnk0104-piano.policy.json`).
const TOUCH: u8 = 0;
const SPEAKER: u8 = 0;
const RGB_LED: u8 = 0;
const ALLOWED_EFFECTS: u64 = EFFECT_HW;
const GRANTS: HwGrants = HwGrants {
    pins: PinSet::NONE,
    pwm: 0,
    i2c: 0,
    spi: 0,
    audio: 1 << SPEAKER,
    led: 1 << RGB_LED,
    touch: 1 << TOUCH,
};

const SAMPLE_RATE: u32 = 16_000;
/// DMA ring: ~0.5 s of 16-bit stereo, so slow logging can't starve the I2S.
const RING_BYTES: usize = 32_000;
/// DMA descriptor size: 5 ms of audio. `available_bytes` only counts whole descriptors, so
/// this is the granularity of "how much audio is still queued".
const RING_CHUNK: usize = (SAMPLE_RATE as usize / 200) * 4;
/// `led_write` latches once the queued audio is down to ~25 ms (5 descriptors), so the colour
/// changes when the sound does (not ~0.5 s early) without letting the DMA run dry.
const LED_SYNC_BYTES: usize = 5 * RING_CHUNK;
/// One WS2812 pixel on this board.
const LED_PIXELS: usize = 1;
static SILENCE: [u8; 400] = [0; 400];
const ES8311_ADDR: u8 = 0x18;
const FT6336_ADDR: u8 = 0x38;
const ERRNO_EIO: i64 = 5;
const ERRNO_ENXIO: i64 = 6;
const ERRNO_EINVAL: i64 = 22;

const FUEL: u64 = 10_000;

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

/// WS2812 bit timings at 80 MHz RMT ticks (12.5 ns): 0 = 0.4/0.85 us, 1 = 0.8/0.45 us.
const WS_BIT0: PulseCode = PulseCode::new(Level::High, 32, Level::Low, 68);
const WS_BIT1: PulseCode = PulseCode::new(Level::High, 64, Level::Low, 36);

/// esp-hal backed host: one touch panel, one audio output and one LED strip, which is all the
/// policy grants.
struct Esp32S3Host<'d> {
    /// I2C0, shared by the codec (configured once at boot) and the touch controller.
    i2c: I2c<'d, Blocking>,
    /// Last touch count reported, to log presses and releases (not every sample).
    last_touch: i64,
    touch_errors: u32,
    /// Always `Some` outside `restart_audio`.
    tx: Option<TxTransfer<'d>>,
    led: Option<Channel<'d, Blocking, Tx>>,
    led_writes: u32,
    /// DDS phase accumulator (top 6 bits index `SINE`); continuous across notes, so note
    /// boundaries do not click.
    phase: u32,
    notes: u32,
    underruns: u32,
}

impl<'d> Esp32S3Host<'d> {
    fn tx(&mut self) -> &mut TxTransfer<'d> {
        self.tx.as_mut().expect("audio stream is only taken inside restart_audio")
    }

    /// The DMA ran dry and stopped: take the stream back, refill it with silence, restart.
    fn restart_audio(&mut self) -> Result<(), ()> {
        self.underruns += 1;
        let (i2s_tx, mut ring) = self.tx.take().ok_or(())?.stop();
        while ring.push(&SILENCE) > 0 {}
        self.tx = Some(i2s_tx.write(ring).map_err(|_| ())?);
        Ok(())
    }

    /// Bytes of audio queued but not yet played.
    fn queued_bytes(&mut self) -> usize {
        RING_BYTES.saturating_sub(self.tx().available_bytes())
    }

    /// Queue `frames` stereo frames of a sine at `freq_hz`, amplitude `volume_bp` / 10000.
    fn synth(&mut self, freq_hz: u32, frames: u32, volume_bp: i32) -> Result<(), ()> {
        let step = ((u64::from(freq_hz) << 32) / u64::from(SAMPLE_RATE)) as u32;
        let mut left = frames as usize;
        while left > 0 {
            if self.tx().available_bytes() < 4 {
                if self.tx().is_done() {
                    self.restart_audio()?;
                }
                continue;
            }
            let phase = &mut self.phase;
            let tx = self.tx.as_mut().ok_or(())?;
            let pushed = tx.push_with(|buf| {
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
    fn touch_read(&mut self, panel: u16) -> (bool, i64, i64, i64, i64) {
        if panel != u16::from(TOUCH) {
            return (false, 0, 0, 0, ERRNO_ENXIO);
        }
        // TD_STATUS, P1_XH, P1_XL, P1_YH, P1_YL: one burst from register 0x02.
        let mut b = [0u8; 5];
        if self.i2c.write_read(FT6336_ADDR, &[0x02], &mut b).is_err() {
            self.touch_errors += 1;
            return (false, 0, 0, 0, ERRNO_EIO);
        }
        let count = i64::from(b[0] & 0x0F);
        // The FT6336G tracks at most two points; anything else is a glitch, read as untouched.
        let (count, x, y) = if (1..=2).contains(&count) {
            (
                count,
                i64::from(b[1] & 0x0F) << 8 | i64::from(b[2]),
                i64::from(b[3] & 0x0F) << 8 | i64::from(b[4]),
            )
        } else {
            (0, 0, 0)
        };
        if count != self.last_touch {
            println!("touch: count {count} at ({x}, {y})");
            self.last_touch = count;
        }
        (true, count, x, y, 0)
    }
    fn led_write(&mut self, strip: u16, rgb: &[u8]) -> (bool, i64) {
        if strip != u16::from(RGB_LED) {
            return (false, ERRNO_ENXIO);
        }
        if !rgb.len().is_multiple_of(3) || rgb.len() / 3 > LED_PIXELS {
            return (false, ERRNO_EINVAL);
        }
        let Some(px) = rgb.get(..3) else {
            return (true, 0); // zero pixels: nothing to latch
        };
        // Line the colour up with the audio: wait for the queued sound to drain.
        while self.queued_bytes() > LED_SYNC_BYTES && !self.tx().is_done() {}
        let mut codes = [PulseCode::end_marker(); 25];
        for (i, byte) in [px[1], px[0], px[2]].into_iter().enumerate() {
            for bit in 0..8 {
                codes[i * 8 + bit] = if byte & (0x80 >> bit) != 0 { WS_BIT1 } else { WS_BIT0 };
            }
        }
        let Some(ch) = self.led.take() else {
            return (false, ERRNO_EIO);
        };
        let (ch, ok) = match ch.transmit(&codes) {
            Ok(txn) => match txn.wait() {
                Ok(ch) => (ch, true),
                Err((_, ch)) => (ch, false),
            },
            Err((_, ch)) => (ch, false),
        };
        self.led = Some(ch);
        if ok {
            self.led_writes += 1;
            (true, 0)
        } else {
            (false, ERRNO_EIO)
        }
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
        &[
            HostArg::Cap(ResourceId::Touch(TOUCH)),
            HostArg::Cap(ResourceId::Audio(SPEAKER)),
            HostArg::Cap(ResourceId::Led(RGB_LED)),
            HostArg::I64(tick),
        ],
        host,
        &SliceResolver(&[]),
        scratch,
        FUEL,
    );
    let res = match out {
        Ok(o) => match o.as_slice() {
            [
                HostResult::Cap(ResourceId::Touch(p)),
                HostResult::Cap(ResourceId::Audio(a)),
                HostResult::Cap(ResourceId::Led(l)),
                HostResult::Bool(ok),
                HostResult::I64(err),
            ] if *p == TOUCH && *a == SPEAKER && *l == RGB_LED => Ok((*ok, *err)),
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
    let mut ring = dma_tx_stream_buffer!(RING_BYTES, RING_CHUNK);
    while ring.push(&SILENCE) > 0 {}
    let tx = match i2s_tx.write(ring) {
        Ok(t) => t,
        Err(_) => halt("i2s start", EmbedError::ArgMismatch),
    };

    // FT6336G reset (GPIO18, active low); it needs ~300 ms before it answers on I2C.
    let mut touch_rst = Output::new(peripherals.GPIO18, Level::Low, OutputConfig::default());
    delay.delay_millis(10);
    touch_rst.set_high();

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
    delay.delay_millis(300);
    let mut id = [0u8; 1];
    match i2c.write_read(FT6336_ADDR, &[0xA8], &mut id) {
        Ok(()) => println!("ft6336g: ready (vendor id {:#04x})", id[0]),
        Err(e) => println!("ft6336g: not answering: {e:?} (touch_read will report EIO)"),
    }

    // WS2812 on GPIO42 via RMT channel 0 (80 MHz, no divider), dark at boot.
    let led = match Rmt::new(peripherals.RMT, Rate::from_mhz(80)) {
        Ok(rmt) => match rmt.channel0.configure_tx(
            &TxChannelConfig::default()
                .with_clk_divider(1)
                .with_idle_output_level(Level::Low)
                .with_idle_output(true),
        ) {
            Ok(ch) => ch.with_pin(peripherals.GPIO42),
            Err(_) => halt("rmt channel", EmbedError::ArgMismatch),
        },
        Err(_) => halt("rmt", EmbedError::ArgMismatch),
    };

    let mut host = Esp32S3Host {
        i2c,
        last_touch: 0,
        touch_errors: 0,
        tx: Some(tx),
        led: Some(led),
        led_writes: 0,
        phase: 0,
        notes: 0,
        underruns: 0,
    };

    let _ = host.led_write(u16::from(RGB_LED), &[0, 0, 0]);
    println!(
        "binaric-esp32s3: policy effects=HW caps=[touch:{TOUCH}, audio:{SPEAKER}, led:{RGB_LED}] \
         pins=[] (touch:0 = FT6336G, audio:0 = ES8311 speaker, led:0 = WS2812 on GPIO42)"
    );

    let mut mgr: OtaSlotManager<1024> = OtaSlotManager::new(ALLOWED_EFFECTS).with_hw(GRANTS);
    let mut scratch: VmScratch<64, 64> = VmScratch::new();

    match mgr.install_initial(BREATHE) {
        Err(e) => println!("install breathe_tick (wants pwm:0): REJECTED {e:?}"),
        Ok(_) => halt("breathe_tick was accepted", EmbedError::ArgMismatch),
    }
    // Audio + LED is within policy (a subset of the grants), so the disco app still loads...
    match mgr.install_initial(DISCO_V1) {
        Ok(_) => println!("install disco_tick (audio + led): OK ({} B)", DISCO_V1.len()),
        Err(e) => halt("install disco_tick", e),
    }
    match mgr.apply_ota(ROGUE_PIN) {
        Err(e) => println!("ota rogue_pin (wants pin 6): REJECTED {e:?}"),
        Ok(_) => halt("rogue_pin was accepted", EmbedError::ArgMismatch),
    }
    // ...but its signature differs from the piano's, so this unit starts fresh with the piano.
    let mut mgr: OtaSlotManager<1024> = OtaSlotManager::new(ALLOWED_EFFECTS).with_hw(GRANTS);
    match mgr.install_initial(PIANO_V1) {
        Ok(_) => println!("install piano_tick v1: OK ({} B) - touch the screen", PIANO_V1.len()),
        Err(e) => halt("install piano_tick v1", e),
    }

    let mut tick: i64 = 0;
    let mut on_v2 = false;
    let mut prev_touch = 0;
    loop {
        match run_tick(&mut mgr, &mut host, &mut scratch, tick) {
            Ok((true, _)) => {}
            Ok((false, err)) => {
                println!("tick {tick}: piano step failed errno={err}");
                if err == ERRNO_EIO && host.touch_errors == 0 {
                    halt("audio/LED I/O error", EmbedError::ArgMismatch);
                }
            }
            Err(e) => println!("tick {tick}: exec error {e:?}"),
        }
        // A two-finger tap swaps the app between v1 and v2 (the host decides when; the app
        // just keeps playing whichever version is active).
        if host.last_touch == 2 && prev_touch != 2 {
            let (next, name) = if on_v2 { (PIANO_V1, "v1") } else { (PIANO_V2, "v2") };
            match mgr.apply_ota(next) {
                Ok(OtaApplyOutcome::SwappedImmediately(_)) => {
                    on_v2 = !on_v2;
                    println!(
                        "ota piano_tick {name} at tick {tick}: SWAPPED (swap_count={}, notes={}, \
                         underruns={}, touch_errors={})",
                        mgr.swap_count, host.notes, host.underruns, host.touch_errors
                    );
                }
                Ok(OtaApplyOutcome::DeferredUntilQuiescent(_)) => {
                    println!("ota piano_tick {name} at tick {tick}: DEFERRED")
                }
                Err(e) => println!("ota piano_tick {name}: REJECTED {e:?}"),
            }
        }
        prev_touch = host.last_touch;
        tick += 1;
    }
}

fn halt(what: &str, e: EmbedError) -> ! {
    println!("FATAL {what}: {e:?}");
    loop {
        Delay::new().delay_millis(1000);
    }
}
