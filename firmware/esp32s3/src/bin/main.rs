//! Binaric on a real ESP32-S3: a touch piano with a screen. The `#![no_std]` XIP BIRC VM reads
//! the board's FT6336G touch panel, draws on its ILI9341 display (SPI), lights its WS2812 RGB
//! LED (RMT) and plays notes through its ES8311 codec (I2S + DMA via esp-hal). The Binaric app
//! draws the keys, maps touches to keys, colours and pitches; the host owns the controllers, the
//! panel geometry, the sample rate, the DMA ring and the LED timing.
//!
//! What this firmware demonstrates, in order:
//! 1. The device policy is compiled in: effect `HW`, capabilities `touch:0`, `audio:0`, `led:0`
//!    and `display:0`, nothing else. The host builds only those four paths.
//! 2. `piano_tick` (touch + audio + LED, a subset) installs fine; `breathe_tick` (wants
//!    `pwm:0`) and `rogue_pin` (wants pin 6) are rejected at load.
//! 3. The microSD card's `BINARIC` folder is `dir:0`. `jukebox_tick` plays one pass of
//!    `SONG.BIN` from it (writing its built-in tune there first if the file is missing), LED in
//!    time. Put your own `SONG.BIN` on the card (`apps/gen_song.py`) to change the tune.
//! 4. `keys_tick` (v1) runs: on its first tick it draws five dim keys across the long axis
//!    (C D E G A); each tick it samples the panel, lights the pressed key on screen and on the
//!    LED, and plays 40 ms of its note. The pressed key is state the app returns and the host
//!    passes back in, so the app redraws only when it changes.
//! 5. A two-finger tap applies the other version as an OTA at a quiescent boundary:
//!    `keys_tick_v2` (C minor pentatonic an octave down, magenta to lime), and back. The host
//!    restarts the tick count on a swap so the new version draws its own keys.
//!
//! Target board: Freenove FNK0104 (ESP32-S3, 2.8" ILI9341 240x320 on SPI2: SCK 12, MOSI 11,
//! MISO 13, CS 10, DC 46, backlight 45). Touch: FT6336G at I2C 0x38, RST 18. Audio: ES8311 at
//! I2C 0x18; both on SDA 16 / SCL 15. microSD: SDMMC 4-bit, CLK 38, CMD 40, D0-D3 39 41 48 47. I2S MCLK 4, BCLK 5, WS 7, DOUT 8; amplifier enable GPIO1
//! (active low). RGB LED: one WS2812 on GPIO42 (GRB, RMT channel 0).
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![deny(
    clippy::mem_forget,
    reason = "mem::forget is generally not safe to do with esp_hal types, especially those \
    holding buffers for the duration of a data transfer."
)]
#![deny(clippy::large_stack_frames)]

#[path = "../sd.rs"]
mod sd;

use binaric_embed::{
    DeviceEvent, EFFECT_CLOCK, EFFECT_HW, EFFECT_IO, EFFECT_SCHED, EmbedError, EmbedHost, HostArg,
    HostResult, HwGrants, OtaApplyOutcome, OtaSlotManager, OtaTrust, PinSet, ResourceId,
    SIG_ALG_ED25519, SIG_ALG_MLDSA87, STDIN_EVENT_BYTES, SliceResolver, TEXT_MAX_BYTES, TextStyle,
    TrustedKey, VmScratch, bota_target, text_runs, vm_exec,
};
use core::cell::RefCell;
use core::sync::atomic::{AtomicBool, Ordering};
use critical_section::Mutex;
use embedded_sdmmc::{Mode, RawDirectory, VolumeIdx, VolumeManager};
use esp_backtrace as _;
use esp_hal::{
    Blocking,
    clock::CpuClock,
    delay::Delay,
    dma::DmaTxStreamBuf,
    dma_tx_stream_buffer,
    gpio::{Event, Input, InputConfig, Io, Level, Output, OutputConfig, Pull},
    i2c::master::{Config as I2cConfig, I2c},
    i2s::master::{Channels, DataFormat, I2s, I2sTxDmaTransfer, TdmConfig},
    main,
    rmt::{Channel, PulseCode, Rmt, Tx, TxChannelConfig, TxChannelCreator},
    sdmmc::{Config as SdConfig, SdHostController, SlotConfig},
    spi::{
        Mode as SpiMode,
        master::{Config as SpiConfig, Spi},
    },
    time::{Duration, Instant, Rate},
    timer::{OneShotTimer, systimer::SystemTimer},
    usb::usb_serial_jtag::{UsbSerialJtag, UsbSerialJtagRx},
};
use esp_println::println;

esp_bootloader_esp_idf::esp_app_desc!();

static PIANO_V1: &[u8] = include_bytes!("../../apps/piano_tick.birc");
static KEYS_V1: &[u8] = include_bytes!("../../apps/keys_tick.birc");
static KEYS_V2: &[u8] = include_bytes!("../../apps/keys_tick_v2.birc");
static JUKEBOX: &[u8] = include_bytes!("../../apps/jukebox_tick.birc");
static SKETCH: &[u8] = include_bytes!("../../apps/sketch_tick.birc");
static ECHO: &[u8] = include_bytes!("../../apps/echo_tick.birc");
static CANVAS: &[u8] = include_bytes!("../../apps/canvas_tick.birc");
static EVENTS: &[u8] = include_bytes!("../../apps/events_loop.birc");

// Signed updates (BOTA) for the boot self-test: canvas v2 (cyan ink), signed by the board's two
// trusted dev keys and by a stranger (`apps/sign_updates.sh`), plus v2 as bare BIRC.
static CANVAS_V2: &[u8] = include_bytes!("../../apps/canvas_tick_v2.birc");
static CANVAS_V2_MLDSA: &[u8] = include_bytes!("../../apps/canvas_v2.bota");
static CANVAS_V2_ED25519: &[u8] = include_bytes!("../../apps/canvas_v2_ed.bota");
static CANVAS_V2_STRANGER: &[u8] = include_bytes!("../../apps/canvas_v2_stranger.bota");

/// The keys this board trusts for updates (public halves; the secrets are not in the repo).
static TRUSTED_KEYS: [TrustedKey; 2] = [
    TrustedKey {
        alg: SIG_ALG_MLDSA87,
        public_key: include_bytes!("../../../../devices/keys/fnk0104-mldsa87.pub"),
    },
    TrustedKey {
        alg: SIG_ALG_ED25519,
        public_key: include_bytes!("../../../../devices/keys/fnk0104-ed25519.pub"),
    },
];
const BOARD_ID: [u8; 8] = bota_target("fnk0104");

/// The update channel on the card (`/BINARIC`): a new update arrives as `UPDATE.BOT`; the one
/// running is kept as `ACTIVE.BOT` and re-verified at every boot; `OTASEQ.BIN` holds the last
/// accepted sequence number (4 bytes, LE). A card is not tamper-proof storage for that counter;
/// a product would keep it in eFuse or encrypted flash.
const UPDATE_FILE: &str = "UPDATE.BOT";
const ACTIVE_FILE: &str = "ACTIVE.BOT";
const SEQ_FILE: &str = "OTASEQ.BIN";
/// Largest BOTA a 2 KB slot can take: header + image + ML-DSA-87 signature.
const BOTA_MAX: usize = 32 + 2048 + 4627;
/// Demo: on a card that has never taken an update, write `canvas_v2.bota` as `UPDATE.BOT`, as if
/// it had just been downloaded, so the channel can be exercised without moving the card.
const SEED_UPDATE: bool = true;

/// What the board runs after the boot checks.
#[allow(
    dead_code,
    reason = "one mode is compiled in; the others stay buildable"
)]
#[derive(PartialEq, Eq)]
enum BootApp {
    /// The boot jukebox, then the keys piano with the two-finger OTA swap.
    Piano,
    /// Quiet mode: the silent `sketch_tick` (touch + display only), for when someone nearby
    /// would rather not hear the board.
    Sketch,
    /// `echo_tick`, a repeat-the-sequence memory game (touch, speaker, LED, display).
    Echo,
    /// `canvas_tick`, a silent pixel canvas that keeps its drawing in `/BINARIC/SKETCH.BIN`.
    Canvas,
    /// `events_loop`, the silent v0.14 typed-watcher demo: the BOOT button, the touch panel
    /// and serial input as events on one channel, until a timeout; then it runs again. Not a
    /// tick app: each run is a full scheduled `vm_exec`. Its policy is wider than the others
    /// (see `ALLOWED_EFFECTS` and `GRANTS`), mirrored in `devices/policies/fnk0104-events.policy.json`.
    Events,
}
const BOOT_APP: BootApp = BootApp::Events;
const IS_EVENTS: bool = matches!(BOOT_APP, BootApp::Events);
static BREATHE: &[u8] = include_bytes!("../../apps/breathe_tick.birc");
static ROGUE_PIN: &[u8] = include_bytes!("../../apps/rogue_pin.birc");

/// The compiled-in device policy (mirror of `devices/policies/fnk0104-sd.policy.json`).
const TOUCH: u8 = 0;
const DISPLAY: u8 = 0;
/// `dir:0` = the `BINARIC` folder on the microSD card.
const SONGS: u8 = 0;
const SONGS_FOLDER: &str = "BINARIC";
/// One pass of a 32-note song.
const SONG_TICKS: i64 = 32;
const SPEAKER: u8 = 0;
const RGB_LED: u8 = 0;
const ALLOWED_EFFECTS: u64 = if IS_EVENTS {
    EFFECT_HW | EFFECT_SCHED | EFFECT_CLOCK | EFFECT_IO
} else {
    EFFECT_HW
};
const GRANTS: HwGrants = HwGrants {
    // Events mode grants pin 0 (the BOOT button) for `gpio_watch_t`; every other mode no pins.
    pins: if IS_EVENTS {
        PinSet::NONE.with(BOOT_BUTTON_PIN as u8)
    } else {
        PinSet::NONE
    },
    pwm: 0,
    i2c: 0,
    spi: 0,
    audio: 1 << SPEAKER,
    led: 1 << RGB_LED,
    touch: 1 << TOUCH,
    display: 1 << DISPLAY,
    dir: 1 << SONGS,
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
const LCD_W: i64 = 240;
const LCD_H: i64 = 320;
/// ILI9341 MADCTL: BGR panel, portrait, columns mirrored (MX) so text reads left to right.
/// Rows were verified against the touch panel by the keys app; columns only showed up once
/// there was text. The touch controller already reports in that orientation (verified: dots
/// land under the finger), so apps see one coordinate space with (0, 0) at the top-left as
/// you read the screen.
const LCD_MADCTL: u8 = 0x48;
/// "No key" for the keys app's state (its table entry 7 is silent and drawn off-panel).
const NO_KEY: i64 = 7;
const ERRNO_EIO: i64 = 5;
const ERRNO_ENXIO: i64 = 6;
const ERRNO_EINVAL: i64 = 22;
const ERRNO_ENOSYS: i64 = 38;
const ERRNO_ENOENT: i64 = 2;

const FUEL: u64 = 10_000;
/// Events mode: one run waits up to this long for its timeout (the app's `timeout_ms`).
const EVENTS_TIMEOUT_MS: i64 = 60_000;
/// One counter for the whole run and every task; waiting, polling and delivery cost nothing, so
/// this bounds what the program does with its events, not how long it runs.
const EVENTS_FUEL: u64 = 5_000_000;

/// One period of a sine, 64 steps, full scale.
const SINE: [i16; 64] = [
    0, 3212, 6393, 9512, 12539, 15446, 18204, 20787, 23170, 25329, 27245, 28898, 30273, 31356,
    32137, 32609, 32767, 32609, 32137, 31356, 30273, 28898, 27245, 25329, 23170, 20787, 18204,
    15446, 12539, 9512, 6393, 3212, 0, -3212, -6393, -9512, -12539, -15446, -18204, -20787, -23170,
    -25329, -27245, -28898, -30273, -31356, -32137, -32609, -32767, -32609, -32137, -31356, -30273,
    -28898, -27245, -25329, -23170, -20787, -18204, -15446, -12539, -9512, -6393, -3212,
];

type TxTransfer<'d> = I2sTxDmaTransfer<'d, Blocking, DmaTxStreamBuf>;

/// WS2812 bit timings at 80 MHz RMT ticks (12.5 ns): 0 = 0.4/0.85 us, 1 = 0.8/0.45 us.
const WS_BIT0: PulseCode = PulseCode::new(Level::High, 32, Level::Low, 68);
const WS_BIT1: PulseCode = PulseCode::new(Level::High, 64, Level::Low, 36);

/// ILI9341 on SPI2, write-only (MISO is wired but unused).
struct Lcd<'d> {
    spi: Spi<'d, Blocking>,
    dc: Output<'d>,
    cs: Output<'d>,
}

impl Lcd<'_> {
    fn cmd(&mut self, cmd: u8, data: &[u8]) -> Result<(), esp_hal::spi::Error> {
        self.cs.set_low();
        self.dc.set_low();
        let r = self.spi.write(&[cmd]).and_then(|()| {
            self.dc.set_high();
            if data.is_empty() {
                Ok(())
            } else {
                self.spi.write(data)
            }
        });
        self.cs.set_high();
        r
    }

    fn init(&mut self, delay: &Delay) -> Result<(), esp_hal::spi::Error> {
        self.cmd(0x01, &[])?; // software reset
        delay.delay_millis(150);
        self.cmd(0x11, &[])?; // sleep out
        delay.delay_millis(120);
        self.cmd(0x3A, &[0x55])?; // 16 bits per pixel
        self.cmd(0x36, &[LCD_MADCTL])?;
        self.cmd(0x29, &[])?; // display on
        delay.delay_millis(20);
        Ok(())
    }

    /// Fills the already-clipped, non-empty rectangle `[x0, x1) x [y0, y1)`.
    fn fill(
        &mut self,
        x0: u16,
        y0: u16,
        x1: u16,
        y1: u16,
        rgb565: u16,
    ) -> Result<(), esp_hal::spi::Error> {
        let (xe, ye) = (x1 - 1, y1 - 1);
        self.cmd(
            0x2A,
            &[(x0 >> 8) as u8, x0 as u8, (xe >> 8) as u8, xe as u8],
        )?;
        self.cmd(
            0x2B,
            &[(y0 >> 8) as u8, y0 as u8, (ye >> 8) as u8, ye as u8],
        )?;
        let mut line = [0u8; 480];
        for px in line.as_chunks_mut::<2>().0 {
            *px = rgb565.to_be_bytes();
        }
        let mut left = usize::from(x1 - x0) * usize::from(y1 - y0) * 2;
        self.cs.set_low();
        self.dc.set_low();
        let mut r = self.spi.write(&[0x2C]); // memory write
        self.dc.set_high();
        while r.is_ok() && left > 0 {
            let n = core::cmp::min(left, line.len());
            r = self.spi.write(&line[..n]);
            left -= n;
        }
        self.cs.set_high();
        r
    }
}

/// Clips `[x, x + w) x [y, y + h)` to the panel and fills what is left (nothing is fine).
fn clip_fill(
    lcd: &mut Lcd<'_>,
    x: i64,
    y: i64,
    w: i64,
    h: i64,
    rgb565: u16,
) -> Result<bool, esp_hal::spi::Error> {
    let (x0, x1) = (x.clamp(0, LCD_W), x.saturating_add(w).clamp(0, LCD_W));
    let (y0, y1) = (y.clamp(0, LCD_H), y.saturating_add(h).clamp(0, LCD_H));
    if x0 == x1 || y0 == y1 {
        return Ok(false);
    }
    lcd.fill(x0 as u16, y0 as u16, x1 as u16, y1 as u16, rgb565)?;
    Ok(true)
}

type Volumes<'d> = VolumeManager<sd::SdCard<'d>, sd::FixedClock, 4, 4, 1>;

/// The FAT volume on the card and the folder `dir:0` maps to, kept open.
struct Fs<'d> {
    volumes: Volumes<'d>,
    dir: RawDirectory,
}

impl Fs<'_> {
    fn read(
        &self,
        name: &str,
        offset: i64,
        out: &mut [u8],
    ) -> Result<usize, embedded_sdmmc::Error<sd::SdError>> {
        let f = self
            .volumes
            .open_file_in_dir(self.dir, name, Mode::ReadOnly)?;
        let res = (|| {
            let len = self.volumes.file_length(f)?;
            let Ok(offset) = u32::try_from(offset) else {
                return Ok(0);
            };
            if offset >= len {
                return Ok(0);
            }
            self.volumes.file_seek_from_start(f, offset)?;
            let mut n = 0;
            while n < out.len() && !self.volumes.file_eof(f)? {
                n += self.volumes.read(f, &mut out[n..])?;
            }
            Ok(n)
        })();
        self.volumes.close_file(f)?;
        res
    }

    fn write(&self, name: &str, data: &[u8]) -> Result<(), embedded_sdmmc::Error<sd::SdError>> {
        let f = self
            .volumes
            .open_file_in_dir(self.dir, name, Mode::ReadWriteCreateOrTruncate)?;
        let res = self.volumes.write(f, data);
        self.volumes.close_file(f)?;
        res
    }

    fn remove(&self, name: &str) -> Result<(), embedded_sdmmc::Error<sd::SdError>> {
        self.volumes.delete_entry_in_dir(self.dir, name)
    }
}

/// esp-hal backed host: one touch panel, one audio output and one LED strip, which is all the
/// policy grants.
struct Esp32S3Host<'d, 's> {
    lcd: Lcd<'d>,
    texts: u32,
    /// `None` without a usable card: the file contracts then report `EIO`.
    fs: Option<Fs<'s>>,
    file_ops: u32,
    rects: u32,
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
    /// v0.14 phase 3 event sources (`gpio_watch_t`, `touch_watch_t`, `stdin_watch_t`); GPIO and
    /// serial arrive by interrupt, touch is polled; see `Events`.
    ev: Events,
}

/// How many events wait for the VM between polls. When it is full the oldest goes (the latest
/// level or position is the one that counts).
const EVENT_RING: usize = 16;
/// The touch controller is sampled this often while a touch watcher is live (about the
/// FT6336G's own report rate, and a small I2C burst each time).
const TOUCH_POLL_US: i64 = 10_000;
/// The one GPIO the board lets a program watch: the BOOT button (active low, pulled up).
/// Other pins are refused with `ENOSYS`, "this host has no such source". Granting the pin to
/// a program is the device policy's job (`pins=[]` today); this only makes it possible.
const BOOT_BUTTON_PIN: u16 = 0;

/// State shared between thread context and the interrupt handlers, behind `critical_section`.
/// The handlers only record: they push into the ring, clear their source and return.
struct Shared {
    /// A GPIO watcher is live: the GPIO handler queues edges (otherwise it only clears).
    gpio_live: bool,
    /// Last level queued (or sampled at `watch_gpio`), so a bounce to the same level is silent.
    gpio_last: bool,
    /// A stdin watcher is live: the RX handler queues chunks (otherwise it discards them).
    stdin_live: bool,
    /// High-water mark of the timer, in us. Every VM-facing time, including the stamp the GPIO
    /// handler puts on an edge, goes through `now_us`, so stamps never step back.
    mono_hw_us: i64,
    ring: [DeviceEvent; EVENT_RING],
    head: usize,
    len: usize,
}

impl Shared {
    #[allow(
        clippy::large_stack_frames,
        reason = "const-evaluated into a static; never runs"
    )]
    const fn new() -> Self {
        Self {
            gpio_live: false,
            gpio_last: true,
            stdin_live: false,
            mono_hw_us: 0,
            ring: [DeviceEvent::Stdin {
                len: 0,
                data: [0; STDIN_EVENT_BYTES],
            }; EVENT_RING],
            head: 0,
            len: 0,
        }
    }

    /// Never goes backwards: the raw timer read can, very rarely, step back (seen on the board).
    fn now_us(&mut self) -> i64 {
        let raw = Instant::now().duration_since_epoch().as_micros() as i64;
        self.mono_hw_us = self.mono_hw_us.max(raw);
        self.mono_hw_us
    }

    fn push(&mut self, ev: DeviceEvent) {
        if self.len == EVENT_RING {
            // Full: the oldest goes.
            self.head = (self.head + 1) % EVENT_RING;
            self.len -= 1;
        }
        self.ring[(self.head + self.len) % EVENT_RING] = ev;
        self.len += 1;
    }

    fn pop(&mut self) -> Option<DeviceEvent> {
        if self.len == 0 {
            return None;
        }
        let ev = self.ring[self.head];
        self.head = (self.head + 1) % EVENT_RING;
        self.len -= 1;
        Some(ev)
    }
}

static SHARED: Mutex<RefCell<Shared>> = Mutex::new(RefCell::new(Shared::new()));
static BUTTON: Mutex<RefCell<Option<Input<'static>>>> = Mutex::new(RefCell::new(None));
/// FT6336G INT (GPIO17, active-low ~2 ms pulse per new report in trigger mode, only while
/// touched). Listened to only while a touch watcher is live.
static TOUCH_INT: Mutex<RefCell<Option<Input<'static>>>> = Mutex::new(RefCell::new(None));
/// Set by the GPIO handler on a touch INT edge; `sample_events` takes it and reads over I2C.
static TOUCH_PENDING: AtomicBool = AtomicBool::new(false);
static USB_RX: Mutex<RefCell<Option<UsbSerialJtagRx<'static, Blocking>>>> =
    Mutex::new(RefCell::new(None));
static ALARM: Mutex<RefCell<Option<OneShotTimer<'static, Blocking>>>> =
    Mutex::new(RefCell::new(None));
/// Set once per boot if arming the SYSTIMER alarm fails; `idle_until` then spins to the
/// deadline instead of halting, and logs this the first time it happens.
static ALARM_SCHED_FAILED: AtomicBool = AtomicBool::new(false);

/// Shared GPIO handler. BOOT button edge: records `Gpio { level, mono_ns }` while a watcher is
/// live. Touch INT edge: only sets `TOUCH_PENDING` (no I2C here). Both sources are cleared.
#[esp_hal::handler]
fn gpio_isr() {
    critical_section::with(|cs| {
        if let Some(t) = TOUCH_INT.borrow_ref_mut(cs).as_mut()
            && t.is_interrupt_set()
        {
            t.clear_interrupt();
            TOUCH_PENDING.store(true, Ordering::Release);
        }
        let mut button = BUTTON.borrow_ref_mut(cs);
        let Some(button) = button.as_mut() else {
            return;
        };
        if !button.is_interrupt_set() {
            return;
        }
        button.clear_interrupt();
        let level = button.is_high();
        let mut sh = SHARED.borrow_ref_mut(cs);
        if sh.gpio_live && level != sh.gpio_last {
            sh.gpio_last = level;
            let mono_ns = sh.now_us() * 1_000;
            sh.push(DeviceEvent::Gpio {
                pin: BOOT_BUTTON_PIN,
                level,
                mono_ns,
            });
        }
    });
}

/// USB-Serial-JTAG RX packet: drains the FIFO into `Stdin` chunks (or drops the bytes when no
/// stdin watcher is live), then clears the interrupt.
#[esp_hal::handler]
fn usb_isr() {
    critical_section::with(|cs| {
        let mut rx = USB_RX.borrow_ref_mut(cs);
        let Some(rx) = rx.as_mut() else { return };
        let mut sh = SHARED.borrow_ref_mut(cs);
        let mut data = [0u8; STDIN_EVENT_BYTES];
        loop {
            let n = rx.drain_rx_fifo(&mut data);
            if n == 0 {
                break;
            }
            if sh.stdin_live {
                sh.push(DeviceEvent::Stdin { len: n as u8, data });
            }
            data = [0u8; STDIN_EVENT_BYTES];
        }
        rx.reset_rx_packet_recv_interrupt();
    });
}

/// SYSTIMER alarm0: its only job is to end `waiti`. The deadline is re-checked against the clock.
#[esp_hal::handler]
fn alarm_isr() {
    critical_section::with(|cs| {
        if let Some(t) = ALARM.borrow_ref_mut(cs).as_mut() {
            t.clear_interrupt();
        }
    });
}

/// Longest single alarm; `idle_until` re-arms until the real deadline.
const ALARM_MAX_US: i64 = 10_000_000;

/// Event sources in thread context. GPIO and serial input arrive by interrupt into `SHARED`;
/// the touch panel is read in thread context (I2C stays out of handlers) after an INT edge, and
/// polled while a finger is down.
struct Events {
    gpio: bool,
    touch: bool,
    stdin: bool,
    /// Touch count last reported, and when the controller was last read.
    touch_last: i64,
    touch_at_us: i64,
    /// Per-run idle counters (`reset_idle_counters` / `idle_counters`).
    halts: u32,
    wakes: u32,
    polls: u32,
}

/// Mask all interrupts and return the old `PS`.
#[inline(always)]
fn irq_mask_all() -> u32 {
    let ps: u32;
    // SAFETY: raises PS.INTLEVEL to 15; restored by `irq_restore`.
    unsafe { core::arch::asm!("rsil {0}, 15", out(reg) ps) };
    ps
}

#[inline(always)]
fn irq_restore(ps: u32) {
    // SAFETY: writes back a PS value read by `irq_mask_all`.
    unsafe { core::arch::asm!("wsr.ps {0}", "rsync", in(reg) ps) };
}

impl<'d> Esp32S3Host<'d, '_> {
    /// One FT6336G read: `(count, x, y)`, with anything but one or two points taken as
    /// untouched (the controller tracks at most two; the rest is a glitch).
    fn read_touch_raw(&mut self) -> Result<(i64, i64, i64), ()> {
        // TD_STATUS, P1_XH, P1_XL, P1_YH, P1_YL: one burst from register 0x02.
        let mut b = [0u8; 5];
        self.i2c
            .write_read(FT6336_ADDR, &[0x02], &mut b)
            .map_err(|_| ())?;
        let count = i64::from(b[0] & 0x0F);
        Ok(if (1..=2).contains(&count) {
            (
                count,
                i64::from(b[1] & 0x0F) << 8 | i64::from(b[2]),
                i64::from(b[3] & 0x0F) << 8 | i64::from(b[4]),
            )
        } else {
            (0, 0, 0)
        })
    }

    /// Samples the touch panel if a watcher is live and a sample is due. Never blocks and never
    /// prints (the board stays silent). GPIO and serial are already in the ring.
    fn sample_events(&mut self) {
        if !self.ev.touch {
            return;
        }
        let now_us = (self.mono_now_ns() / 1_000).max(0);
        let pending = TOUCH_PENDING.swap(false, Ordering::AcqRel);
        let down_due = self.ev.touch_last > 0 && now_us - self.ev.touch_at_us >= TOUCH_POLL_US;
        if pending || down_due {
            self.ev.touch_at_us = now_us;
            // A failed read is just a missed sample.
            if let Ok((count, x, y)) = self.read_touch_raw()
                && count != self.ev.touch_last
            {
                self.ev.touch_last = count;
                critical_section::with(|cs| {
                    SHARED.borrow_ref_mut(cs).push(DeviceEvent::Touch {
                        panel: u16::from(TOUCH),
                        count,
                        x,
                        y,
                    });
                });
            }
        }
    }

    /// Zeroes the per-run idle counters.
    fn reset_idle_counters(&mut self) {
        self.ev.halts = 0;
        self.ev.wakes = 0;
        self.ev.polls = 0;
    }

    fn ring_len() -> usize {
        critical_section::with(|cs| SHARED.borrow_ref(cs).len)
    }

    fn tx(&mut self) -> &mut TxTransfer<'d> {
        self.tx
            .as_mut()
            .expect("audio stream is only taken inside restart_audio")
    }

    /// The DMA ran dry and stopped: take the stream back, refill it with silence, restart.
    fn restart_audio(&mut self) -> Result<(), ()> {
        self.underruns += 1;
        self.restart_stream()
    }

    /// Boot (codec, display, touch and card bring-up) can outlast the pre-filled silence, so
    /// the stream is re-armed once before the first app runs; that is not an underrun.
    fn rearm_audio(&mut self) -> Result<(), ()> {
        if self.tx().is_done() {
            self.restart_stream()
        } else {
            Ok(())
        }
    }

    fn restart_stream(&mut self) -> Result<(), ()> {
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

impl EmbedHost for Esp32S3Host<'_, '_> {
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
    /// Never goes backwards (see `Shared::now_us`).
    fn mono_now_ns(&mut self) -> i64 {
        critical_section::with(|cs| SHARED.borrow_ref_mut(cs).now_us()) * 1_000
    }
    /// The VM has nothing runnable and a timer or an event watcher pending. The core halts
    /// (`waiti`) until an interrupt: the BOOT edge, a serial packet, or the SYSTIMER alarm set
    /// to `min(deadline, next touch sample)`. Light sleep is deliberately not used: the console
    /// is USB-Serial-JTAG, which disconnects when the chip light-sleeps. Not `Delay`: it
    /// subtracts raw `Instant`s and panics if the timer read steps back (seen on the board).
    /// Not charged to the VM's fuel.
    ///
    /// No lost wakeup: `rsil 15` masks interrupts, the ring and the clock are re-checked, and
    /// `waiti 0` lowers the level and halts in one step, so an interrupt that arrived after the
    /// check fires at once. Returns as soon as an event is queued or the deadline has passed
    /// (`i64::MAX` waits for an event).
    fn idle_until(&mut self, deadline_ns: i64) {
        loop {
            self.ev.polls = self.ev.polls.wrapping_add(1);
            self.sample_events();
            if Self::ring_len() > 0 {
                return;
            }
            let now = self.mono_now_ns();
            if deadline_ns <= now {
                return;
            }
            // Next time something must be looked at, in us.
            let mut target_us = (now / 1_000).saturating_add(ALARM_MAX_US);
            target_us = target_us.min(deadline_ns / 1_000 + 1);
            // Finger up: no touch poll, the INT edge wakes us. Finger down: poll for the release.
            if self.ev.touch && self.ev.touch_last > 0 {
                target_us = target_us.min(self.ev.touch_at_us.saturating_add(TOUCH_POLL_US));
            }
            let wait_us = target_us - now / 1_000;
            if wait_us <= 0 {
                continue;
            }
            let mut armed = true;
            critical_section::with(|cs| {
                if let Some(t) = ALARM.borrow_ref_mut(cs).as_mut() {
                    if t.schedule(Duration::from_micros(wait_us as u64)).is_err() {
                        armed = false;
                    }
                }
            });
            if !armed && !ALARM_SCHED_FAILED.swap(true, Ordering::Relaxed) {
                println!("idle_until: alarm schedule failed; spinning to the deadline");
            }
            loop {
                let ps = irq_mask_all();
                let ready = Self::ring_len() > 0
                    || TOUCH_PENDING.load(Ordering::Acquire)
                    || self.mono_now_ns() / 1_000 >= target_us;
                if !ready && armed {
                    self.ev.halts = self.ev.halts.wrapping_add(1);
                    // SAFETY: `waiti 0` atomically lowers PS.INTLEVEL to 0 and halts until an
                    // interrupt; PS is restored right after.
                    unsafe { core::arch::asm!("waiti 0") };
                    self.ev.wakes = self.ev.wakes.wrapping_add(1);
                }
                // If the alarm failed to arm, halting could overshoot the deadline, so spin
                // instead: `target_us` is at most `ALARM_MAX_US` ahead, so the spin is bounded.
                irq_restore(ps);
                if ready {
                    break;
                }
            }
        }
    }
    fn watch_gpio(&mut self, pin: u16, _edge: u8) -> Result<(), i64> {
        if pin != BOOT_BUTTON_PIN {
            return Err(ERRNO_ENOSYS);
        }
        // The VM filters edges per watcher; the host reports every change.
        if !self.ev.gpio {
            critical_section::with(|cs| {
                if let Some(b) = BUTTON.borrow_ref_mut(cs).as_mut() {
                    let mut sh = SHARED.borrow_ref_mut(cs);
                    sh.gpio_last = b.is_high();
                    sh.gpio_live = true;
                    b.clear_interrupt();
                    b.listen(Event::AnyEdge);
                }
            });
            self.ev.gpio = true;
        }
        Ok(())
    }
    fn unwatch_gpio(&mut self, _pin: u16) {
        critical_section::with(|cs| {
            if let Some(b) = BUTTON.borrow_ref_mut(cs).as_mut() {
                b.unlisten();
                b.clear_interrupt();
            }
            SHARED.borrow_ref_mut(cs).gpio_live = false;
        });
        self.ev.gpio = false;
    }
    fn watch_touch(&mut self, panel: u16) -> Result<(), i64> {
        if panel != u16::from(TOUCH) {
            return Err(ERRNO_ENOSYS);
        }
        self.ev.touch = true;
        self.ev.touch_last = 0;
        self.ev.touch_at_us = i64::MIN / 2;
        critical_section::with(|cs| {
            if let Some(t) = TOUCH_INT.borrow_ref_mut(cs).as_mut() {
                t.clear_interrupt();
                t.listen(Event::FallingEdge);
            }
        });
        // One initial read reports a finger already down.
        TOUCH_PENDING.store(true, Ordering::Release);
        Ok(())
    }
    fn unwatch_touch(&mut self, _panel: u16) {
        critical_section::with(|cs| {
            if let Some(t) = TOUCH_INT.borrow_ref_mut(cs).as_mut() {
                t.unlisten();
                t.clear_interrupt();
            }
        });
        TOUCH_PENDING.store(false, Ordering::Release);
        self.ev.touch = false;
    }
    fn watch_stdin(&mut self) -> Result<(), i64> {
        // Input typed before the program asked for it is not its business.
        critical_section::with(|cs| {
            if let Some(rx) = USB_RX.borrow_ref_mut(cs).as_mut() {
                let mut junk = [0u8; STDIN_EVENT_BYTES];
                while rx.drain_rx_fifo(&mut junk) > 0 {}
            }
            SHARED.borrow_ref_mut(cs).stdin_live = true;
        });
        self.ev.stdin = true;
        Ok(())
    }
    fn unwatch_stdin(&mut self) {
        critical_section::with(|cs| SHARED.borrow_ref_mut(cs).stdin_live = false);
        self.ev.stdin = false;
    }
    fn poll_event(&mut self) -> Option<DeviceEvent> {
        self.sample_events();
        let ev = critical_section::with(|cs| SHARED.borrow_ref_mut(cs).pop())?;
        // One short line per event handed to the VM, so the serial log shows what arrived.
        match ev {
            DeviceEvent::Gpio { pin, level, .. } => {
                println!("event gpio pin={pin} level={}", u8::from(level));
            }
            DeviceEvent::Touch { panel, count, x, y } => {
                println!("event touch panel={panel} count={count} x={x} y={y}");
            }
            DeviceEvent::Stdin { len, data } => {
                let text = core::str::from_utf8(&data[..usize::from(len)]).unwrap_or("<non-utf8>");
                println!("event stdin len={len} {text:?}");
            }
        }
        Some(ev)
    }
    fn file_read(
        &mut self,
        dir: u16,
        name: &str,
        offset: i64,
        out: &mut [u8],
    ) -> (bool, usize, i64) {
        if dir != u16::from(SONGS) {
            return (false, 0, ERRNO_ENXIO);
        }
        let Some(fs) = &self.fs else {
            return (false, 0, ERRNO_EIO);
        };
        self.file_ops += 1;
        match fs.read(name, offset, out) {
            Ok(n) => (true, n, 0),
            Err(embedded_sdmmc::Error::NotFound) => (false, 0, ERRNO_ENOENT),
            Err(e) => {
                println!("sd: read {name} failed: {e:?}");
                (false, 0, ERRNO_EIO)
            }
        }
    }
    fn file_write(&mut self, dir: u16, name: &str, data: &[u8]) -> (bool, i64) {
        if dir != u16::from(SONGS) {
            return (false, ERRNO_ENXIO);
        }
        let Some(fs) = &self.fs else {
            return (false, ERRNO_EIO);
        };
        self.file_ops += 1;
        match fs.write(name, data) {
            Ok(()) => {
                println!("sd: wrote {SONGS_FOLDER}/{name} ({} B)", data.len());
                (true, 0)
            }
            Err(e) => {
                println!("sd: write {name} failed: {e:?}");
                (false, ERRNO_EIO)
            }
        }
    }
    fn fill_rect(
        &mut self,
        display: u16,
        x: i64,
        y: i64,
        w: i64,
        h: i64,
        rgb565: i64,
    ) -> (bool, i64) {
        if display != u16::from(DISPLAY) {
            return (false, ERRNO_ENXIO);
        }
        if w < 0 || h < 0 || !(0..=0xFFFF).contains(&rgb565) {
            return (false, ERRNO_EINVAL);
        }
        match clip_fill(&mut self.lcd, x, y, w, h, rgb565 as u16) {
            Ok(drawn) => {
                self.rects += u32::from(drawn);
                (true, 0)
            }
            Err(_) => (false, ERRNO_EIO),
        }
    }
    fn draw_text(
        &mut self,
        display: u16,
        x: i64,
        y: i64,
        text: &str,
        style: TextStyle,
    ) -> (bool, i64) {
        if display != u16::from(DISPLAY) {
            return (false, ERRNO_ENXIO);
        }
        if !style.is_valid() || text.len() > TEXT_MAX_BYTES {
            return (false, ERRNO_EINVAL);
        }
        // The shared rasterizer, so the panel matches the simulator pixel for pixel.
        let lcd = &mut self.lcd;
        let mut failed = false;
        text_runs(text, x, y, style, |rx, ry, rw, rh, c| {
            if !failed {
                failed = clip_fill(lcd, rx, ry, rw, rh, c).is_err();
            }
        });
        if failed {
            return (false, ERRNO_EIO);
        }
        self.texts += 1;
        (true, 0)
    }
    fn touch_read(&mut self, panel: u16) -> (bool, i64, i64, i64, i64) {
        if panel != u16::from(TOUCH) {
            return (false, 0, 0, 0, ERRNO_ENXIO);
        }
        let Ok((count, x, y)) = self.read_touch_raw() else {
            self.touch_errors += 1;
            return (false, 0, 0, 0, ERRNO_EIO);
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
                codes[i * 8 + bit] = if byte & (0x80 >> bit) != 0 {
                    WS_BIT1
                } else {
                    WS_BIT0
                };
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
    fn tone_play(
        &mut self,
        out: u16,
        freq_hz: i64,
        duration_ms: i64,
        volume_bp: i64,
    ) -> (bool, i64) {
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
        let freq = if freq_hz as u32 >= SAMPLE_RATE / 2 {
            0
        } else {
            freq_hz as u32
        };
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
fn es8311_init(
    i2c: &mut I2c<'_, Blocking>,
    delay: &Delay,
) -> Result<(), esp_hal::i2c::master::Error> {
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
fn run_jukebox(
    mgr: &mut OtaSlotManager<2048>,
    host: &mut Esp32S3Host<'_, '_>,
    scratch: &mut VmScratch<160, 1024>,
    tick: i64,
) -> Result<(bool, i64), EmbedError> {
    mgr.begin_frame()?;
    let img = mgr.active_image()?;
    let out = vm_exec(
        &img,
        &[
            HostArg::Cap(ResourceId::Audio(SPEAKER)),
            HostArg::Cap(ResourceId::Led(RGB_LED)),
            HostArg::Cap(ResourceId::Dir(SONGS)),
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
                HostResult::Cap(ResourceId::Audio(a)),
                HostResult::Cap(ResourceId::Led(l)),
                HostResult::Cap(ResourceId::Dir(d)),
                HostResult::Bool(ok),
                HostResult::I64(err),
            ] if *a == SPEAKER && *l == RGB_LED && *d == SONGS => Ok((*ok, *err)),
            _ => Err(EmbedError::ArgMismatch),
        },
        Err(e) => Err(e),
    };
    mgr.end_frame_quiescent();
    res
}

#[allow(
    clippy::large_stack_frames,
    reason = "XipImage is a ~2 KB by-value view; the VM's peak stack is measured (~27 KB on RV32)"
)]
fn run_tick(
    mgr: &mut OtaSlotManager<2048>,
    host: &mut Esp32S3Host<'_, '_>,
    scratch: &mut VmScratch<160, 1024>,
    tick: i64,
    key: i64,
) -> Result<(bool, i64, i64), EmbedError> {
    mgr.begin_frame()?;
    let img = mgr.active_image()?;
    let out = vm_exec(
        &img,
        &[
            HostArg::Cap(ResourceId::Touch(TOUCH)),
            HostArg::Cap(ResourceId::Audio(SPEAKER)),
            HostArg::Cap(ResourceId::Led(RGB_LED)),
            HostArg::Cap(ResourceId::Display(DISPLAY)),
            HostArg::I64(tick),
            HostArg::I64(key),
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
                HostResult::Cap(ResourceId::Display(d)),
                HostResult::Bool(ok),
                HostResult::I64(err),
                HostResult::I64(key),
            ] if *p == TOUCH && *a == SPEAKER && *l == RGB_LED && *d == DISPLAY => {
                Ok((*ok, *err, *key))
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

    // v0.14.1 interrupt wakeup sources (see `idle_until`): the BOOT button (GPIO0, listened to
    // only while watched), USB-Serial-JTAG RX, and SYSTIMER alarm0 (unit 0 is left alone, so
    // `Instant::now` keeps working). Handlers only record; see `gpio_isr`, `usb_isr`, `alarm_isr`.
    let mut io = Io::new(peripherals.IO_MUX);
    io.set_interrupt_handler(gpio_isr);
    let button = Input::new(
        peripherals.GPIO0,
        InputConfig::default().with_pull(Pull::Up),
    );
    let touch_int = Input::new(
        peripherals.GPIO17,
        InputConfig::default().with_pull(Pull::Up),
    );
    let mut usb = UsbSerialJtag::new(peripherals.USB_DEVICE);
    usb.set_interrupt_handler(usb_isr);
    let (mut usb_rx, _usb_tx) = usb.split();
    if IS_EVENTS {
        usb_rx.listen_rx_packet_recv_interrupt();
    }
    let systimer = SystemTimer::new(peripherals.SYSTIMER);
    let mut alarm = OneShotTimer::new(systimer.alarm0);
    alarm.set_interrupt_handler(alarm_isr);
    alarm.listen();
    critical_section::with(|cs| {
        BUTTON.borrow_ref_mut(cs).replace(button);
        TOUCH_INT.borrow_ref_mut(cs).replace(touch_int);
        USB_RX.borrow_ref_mut(cs).replace(usb_rx);
        ALARM.borrow_ref_mut(cs).replace(alarm);
    });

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

    // ILI9341 on SPI2 at 40 MHz; backlight (GPIO45) on once the panel is initialised.
    let spi = match Spi::new(
        peripherals.SPI2,
        SpiConfig::default()
            .with_frequency(Rate::from_mhz(40))
            .with_mode(SpiMode::_0),
    ) {
        Ok(s) => s
            .with_sck(peripherals.GPIO12)
            .with_mosi(peripherals.GPIO11)
            .with_miso(peripherals.GPIO13),
        Err(_) => halt("spi config", EmbedError::ArgMismatch),
    };
    let mut lcd = Lcd {
        spi,
        dc: Output::new(peripherals.GPIO46, Level::High, OutputConfig::default()),
        cs: Output::new(peripherals.GPIO10, Level::High, OutputConfig::default()),
    };
    match lcd.init(&delay) {
        Ok(()) => println!("ili9341: ready (240x320, RGB565, MADCTL {LCD_MADCTL:#04x})"),
        Err(e) => {
            println!("ili9341: init failed: {e:?}");
            halt("display", EmbedError::ArgMismatch);
        }
    }
    let _backlight = Output::new(peripherals.GPIO45, Level::High, OutputConfig::default());

    // microSD on the SDMMC host, slot 0, 4-bit. No card (or no FAT volume) is not fatal: the
    // file contracts report EIO and everything else runs.
    let sdhost = match SdHostController::new(peripherals.SDHOST, SdConfig::default()) {
        Ok(h) => h,
        Err(_) => halt("sdmmc host", EmbedError::ArgMismatch),
    };
    let fs = match sdhost.slot::<0>(SlotConfig::default()) {
        Ok(slot) => {
            let slot = slot
                .with_clk(peripherals.GPIO38)
                .with_cmd(peripherals.GPIO40)
                .with_data0(peripherals.GPIO39)
                .with_data1(peripherals.GPIO41)
                .with_data2(peripherals.GPIO48)
                .with_data3(peripherals.GPIO47);
            mount_songs(slot, &delay)
        }
        Err(_) => None,
    };

    let mut host = Esp32S3Host {
        lcd,
        texts: 0,
        fs,
        file_ops: 0,
        rects: 0,
        i2c,
        last_touch: 0,
        touch_errors: 0,
        tx: Some(tx),
        led: Some(led),
        led_writes: 0,
        phase: 0,
        notes: 0,
        underruns: 0,
        ev: Events {
            gpio: false,
            touch: false,
            stdin: false,
            touch_last: 0,
            touch_at_us: 0,
            halts: 0,
            wakes: 0,
            polls: 0,
        },
    };

    let _ = host.led_write(u16::from(RGB_LED), &[0, 0, 0]);
    if IS_EVENTS {
        // `run_events` prints the wider Events policy (effects and caps) once it installs.
        println!("binaric-esp32s3: policy pins=[{BOOT_BUTTON_PIN}] (Events mode)");
    } else {
        println!(
            "binaric-esp32s3: policy effects=HW caps=[touch:{TOUCH}, audio:{SPEAKER}, led:{RGB_LED}, \
             display:{DISPLAY}, dir:{SONGS}] pins=[] (FT6336G, ES8311 speaker, WS2812 on GPIO42, ILI9341, \
             microSD /{SONGS_FOLDER})"
        );
    }

    let mut mgr: OtaSlotManager<2048> = OtaSlotManager::new(ALLOWED_EFFECTS).with_hw(GRANTS);
    let mut scratch: VmScratch<160, 1024> = VmScratch::new();

    match mgr.install_initial(BREATHE) {
        Err(e) => println!("install breathe_tick (wants pwm:0): REJECTED {e:?}"),
        Ok(_) => halt("breathe_tick was accepted", EmbedError::ArgMismatch),
    }
    // Touch + audio + LED is within policy (a subset of the grants), so the plain piano loads...
    match mgr.install_initial(PIANO_V1) {
        Ok(_) => println!(
            "install piano_tick (touch + audio + led): OK ({} B)",
            PIANO_V1.len()
        ),
        Err(e) => halt("install piano_tick", e),
    }
    match mgr.apply_ota(ROGUE_PIN) {
        Err(e) => println!("ota rogue_pin (wants pin 6): REJECTED {e:?}"),
        Ok(_) => halt("rogue_pin was accepted", EmbedError::ArgMismatch),
    }
    if host.rearm_audio().is_err() {
        halt("audio re-arm", EmbedError::ArgMismatch);
    }
    match BOOT_APP {
        BootApp::Sketch => run_sketch(&mut host, &mut scratch),
        BootApp::Echo => run_echo(&mut host, &mut scratch),
        BootApp::Events => run_events(&mut host, &mut scratch),
        BootApp::Canvas => {
            ota_self_test(&mut host);
            let mut canvas = canvas_from_card(&mut host);
            run_canvas(&mut host, &mut scratch, &mut canvas)
        }
        BootApp::Piano => {}
    }
    // The jukebox: one pass of SONG.BIN from the card (its own unit: a different signature).
    let mut juke: OtaSlotManager<2048> = OtaSlotManager::new(ALLOWED_EFFECTS).with_hw(GRANTS);
    match juke.install_initial(JUKEBOX) {
        Ok(_) => println!(
            "install jukebox_tick: OK ({} B) - playing {SONGS_FOLDER}/SONG.BIN",
            JUKEBOX.len()
        ),
        Err(e) => halt("install jukebox_tick", e),
    }
    for t in 0..SONG_TICKS {
        match run_jukebox(&mut juke, &mut host, &mut scratch, t) {
            Ok((true, _)) => {}
            Ok((false, err)) => {
                println!("jukebox tick {t}: errno={err}");
                if err == ERRNO_EIO && host.fs.is_none() {
                    println!("jukebox: no card, skipping the song");
                    break;
                }
            }
            Err(e) => println!("jukebox tick {t}: exec error {e:?}"),
        }
    }
    println!(
        "jukebox: done (file_ops={}, notes={}, underruns={})",
        host.file_ops, host.notes, host.underruns
    );

    // ...but its signature differs from the keys app's, so this unit starts fresh with that.
    let mut mgr: OtaSlotManager<2048> = OtaSlotManager::new(ALLOWED_EFFECTS).with_hw(GRANTS);
    match mgr.install_initial(KEYS_V1) {
        Ok(_) => println!(
            "install keys_tick v1: OK ({} B) - touch the keys",
            KEYS_V1.len()
        ),
        Err(e) => halt("install keys_tick v1", e),
    }

    // `tick` counts from the active version's install: tick 0 is its first frame.
    let mut tick: i64 = 0;
    let mut key = NO_KEY;
    let mut on_v2 = false;
    let mut prev_touch = 0;
    loop {
        match run_tick(&mut mgr, &mut host, &mut scratch, tick, key) {
            Ok((true, _, k)) => key = k,
            Ok((false, err, k)) => {
                key = k;
                println!("tick {tick}: keys step failed errno={err}");
                if err == ERRNO_EIO && host.touch_errors == 0 {
                    halt("audio/LED/display I/O error", EmbedError::ArgMismatch);
                }
            }
            Err(e) => println!("tick {tick}: exec error {e:?}"),
        }
        tick += 1;
        // A two-finger tap swaps the app between v1 and v2 (the host decides when; the app
        // draws and plays whichever version is active).
        if host.last_touch == 2 && prev_touch != 2 {
            let (next, name) = if on_v2 {
                (KEYS_V1, "v1")
            } else {
                (KEYS_V2, "v2")
            };
            match mgr.apply_ota(next) {
                Ok(OtaApplyOutcome::SwappedImmediately(_)) => {
                    on_v2 = !on_v2;
                    println!(
                        "ota keys_tick {name}: SWAPPED (swap_count={}, notes={}, rects={}, \
                         underruns={}, touch_errors={})",
                        mgr.swap_count, host.notes, host.rects, host.underruns, host.touch_errors
                    );
                    tick = 0;
                    key = NO_KEY;
                }
                Ok(OtaApplyOutcome::DeferredUntilQuiescent(_)) => {
                    println!("ota keys_tick {name}: DEFERRED")
                }
                Err(e) => println!("ota keys_tick {name}: REJECTED {e:?}"),
            }
        }
        prev_touch = host.last_touch;
    }
}

/// Quiet mode: the silent sketch app forever (touch + display; it clears itself on two fingers).
#[allow(
    clippy::large_stack_frames,
    reason = "XipImage is a ~2 KB by-value view; the VM's peak stack is measured (~27 KB on RV32)"
)]
fn run_sketch(host: &mut Esp32S3Host<'_, '_>, scratch: &mut VmScratch<160, 1024>) -> ! {
    let mut mgr: OtaSlotManager<2048> = OtaSlotManager::new(ALLOWED_EFFECTS).with_hw(GRANTS);
    match mgr.install_initial(SKETCH) {
        Ok(_) => println!(
            "install sketch_tick: OK ({} B) - quiet mode, draw on the screen",
            SKETCH.len()
        ),
        Err(e) => halt("install sketch_tick", e),
    }
    let delay = Delay::new();
    let mut tick: i64 = 0;
    loop {
        let ok = match mgr.begin_frame().and_then(|()| mgr.active_image()) {
            Ok(img) => match vm_exec(
                &img,
                &[
                    HostArg::Cap(ResourceId::Touch(TOUCH)),
                    HostArg::Cap(ResourceId::Display(DISPLAY)),
                    HostArg::I64(tick),
                ],
                host,
                &SliceResolver(&[]),
                scratch,
                FUEL,
            ) {
                Ok(o) => matches!(
                    o.as_slice(),
                    [_, _, HostResult::Bool(true), HostResult::I64(0)]
                ),
                Err(e) => {
                    println!("tick {tick}: exec error {e:?}");
                    false
                }
            },
            Err(e) => {
                println!("tick {tick}: frame error {e:?}");
                false
            }
        };
        mgr.end_frame_quiescent();
        if !ok {
            println!("tick {tick}: sketch step failed");
        }
        if tick % 500 == 0 {
            println!(
                "tick {tick:>5}: texts={} rects={} touch_errors={}",
                host.texts, host.rects, host.touch_errors
            );
        }
        tick += 1;
        delay.delay_millis(10);
    }
}

/// Signed-update self-test: installs canvas v1, then offers it updates that must be refused
/// (unsigned, tampered, a stranger's key, wrong board) and two that must be accepted (ML-DSA-87
/// and Ed25519), timing each signature check, then a replay. Shows the results on the panel.
/// Its sequence numbers live only in memory, so it runs the same on every boot.
#[allow(
    clippy::large_stack_frames,
    reason = "the slot manager and a copy of one update live here; ML-DSA-87 verify needs its own stack too"
)]
fn ota_self_test(host: &mut Esp32S3Host<'_, '_>) {
    let trust = OtaTrust {
        target: BOARD_ID,
        keys: &TRUSTED_KEYS,
        last_seq: 0,
    };
    let mut mgr: OtaSlotManager<2048> = OtaSlotManager::new(ALLOWED_EFFECTS)
        .with_hw(GRANTS)
        .with_trust(trust);
    if let Err(e) = mgr.install_initial(CANVAS) {
        halt("install canvas_tick", e);
    }
    // A copy of the ML-DSA update with one bit of its signature flipped, and one re-targeted.
    let mut tampered = [0u8; 6668];
    let mut retarget = [0u8; 6668];
    let n = CANVAS_V2_MLDSA.len().min(tampered.len());
    tampered[..n].copy_from_slice(&CANVAS_V2_MLDSA[..n]);
    tampered[n - 1] ^= 0x40;
    retarget[..n].copy_from_slice(&CANVAS_V2_MLDSA[..n]);
    retarget[24..32].copy_from_slice(&bota_target("esp32c3"));

    let white = TextStyle {
        scale: 2,
        fg: 0xFFFF,
        bg: 0,
    };
    let _ = host.fill_rect(u16::from(DISPLAY), 0, 0, 240, 320, 0);
    let _ = host.draw_text(u16::from(DISPLAY), 4, 6, "signed updates", white);
    let cases: [(&str, &[u8], bool, bool); 7] = [
        ("unsigned", CANVAS_V2, false, false),
        ("tampered", &tampered[..n], true, false),
        ("stranger", CANVAS_V2_STRANGER, true, false),
        ("other bd", &retarget[..n], true, false),
        ("ML-DSA87", CANVAS_V2_MLDSA, true, true),
        ("Ed25519", CANVAS_V2_ED25519, true, true),
        ("replay", CANVAS_V2_MLDSA, true, false),
    ];
    let mut all_ok = true;
    for (i, (name, bytes, signed, want_ok)) in cases.into_iter().enumerate() {
        let start = Instant::now();
        let res = if signed {
            mgr.apply_ota_signed(bytes)
        } else {
            mgr.apply_ota(bytes)
        };
        let us = start.elapsed().as_micros();
        let ok = res.is_ok();
        all_ok &= ok == want_ok;
        println!(
            "ota {name:>9}: {res:?} in {us} us (last_seq {:?})",
            mgr.last_seq()
        );
        let mut line = [b' '; 20];
        let verdict = match (&res, want_ok == ok) {
            (Ok(_), true) => "OK",
            (Err(_), true) => "refused",
            _ => "WRONG",
        };
        let mut w = 0;
        for part in [name.as_bytes(), b" ", verdict.as_bytes()] {
            for &c in part {
                if w < line.len() {
                    line[w] = c;
                    w += 1;
                }
            }
        }
        // Accepted updates show the time their signature check took.
        if ok {
            let ms = (us + 500) / 1000;
            let mut digits = [0u8; 6];
            let mut k = digits.len();
            let mut v = ms;
            loop {
                k -= 1;
                digits[k] = b'0' + (v % 10) as u8;
                v /= 10;
                if v == 0 || k == 0 {
                    break;
                }
            }
            for &c in b" ".iter().chain(&digits[k..]).chain(b"ms") {
                if w < line.len() {
                    line[w] = c;
                    w += 1;
                }
            }
        }
        let text = core::str::from_utf8(&line[..w]).unwrap_or("?");
        let fg = if verdict == "WRONG" {
            0xF800
        } else if ok {
            0x07E0
        } else {
            0xFD20
        };
        let _ = host.draw_text(
            u16::from(DISPLAY),
            4,
            40 + 28 * i as i64,
            text,
            TextStyle {
                scale: 2,
                fg,
                bg: 0,
            },
        );
    }
    println!(
        "ota self-test: {} (swaps={} rejected={} last_seq={:?})",
        if all_ok { "PASS" } else { "FAIL" },
        mgr.swap_count,
        mgr.rejected_count,
        mgr.last_seq()
    );
    Delay::new().delay_millis(4000);
}

/// Reads a whole small file from the card into `buf`; `None` if it is missing or too big.
fn card_file<'b>(
    host: &mut Esp32S3Host<'_, '_>,
    name: &str,
    buf: &'b mut [u8],
) -> Option<&'b [u8]> {
    let (ok, n, _) = host.file_read(u16::from(SONGS), name, 0, buf);
    // A file that fills the buffer may be longer than it: treat it as too big.
    (ok && n < buf.len()).then(|| &buf[..n])
}

/// The canvas the card says to run: v1 from flash, then the update in `ACTIVE.BOT` (signature
/// checked again), then a new `UPDATE.BOT` if one arrived. An accepted update becomes
/// `ACTIVE.BOT` and its sequence number is written to `OTASEQ.BIN`; a refused one is deleted.
#[allow(
    clippy::large_stack_frames,
    reason = "the slot manager and one update buffer live here; ML-DSA-87 verify needs its own stack too"
)]
fn canvas_from_card(host: &mut Esp32S3Host<'_, '_>) -> OtaSlotManager<2048> {
    let mut buf = [0u8; BOTA_MAX + 1];
    let stored = card_file(host, SEQ_FILE, &mut buf)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map_or(0, u32::from_le_bytes);
    let has_active = card_file(host, ACTIVE_FILE, &mut buf).is_some();
    if SEED_UPDATE && stored == 0 && !has_active && card_file(host, UPDATE_FILE, &mut buf).is_none()
    {
        let (ok, _) = host.file_write(u16::from(SONGS), UPDATE_FILE, CANVAS_V2_MLDSA);
        println!("ota channel: seeded {UPDATE_FILE} with canvas v2 (ok={ok})");
    }
    // ACTIVE.BOT carries the stored sequence number itself, so trust starts one below it.
    let start = if has_active {
        stored.saturating_sub(1)
    } else {
        stored
    };
    let trust = OtaTrust {
        target: BOARD_ID,
        keys: &TRUSTED_KEYS,
        last_seq: start,
    };
    let mut mgr: OtaSlotManager<2048> = OtaSlotManager::new(ALLOWED_EFFECTS)
        .with_hw(GRANTS)
        .with_trust(trust);
    match mgr.install_initial(CANVAS) {
        Ok(_) => println!(
            "install canvas_tick: OK ({} B) - quiet mode, draws to {SONGS_FOLDER}/SKETCH.BIN",
            CANVAS.len()
        ),
        Err(e) => halt("install canvas_tick", e),
    }
    println!("ota channel: last accepted seq {stored}");
    if let Some(active) = has_active
        .then(|| card_file(host, ACTIVE_FILE, &mut buf))
        .flatten()
    {
        let t = Instant::now();
        match mgr.apply_ota_signed(active) {
            Ok(_) => println!(
                "ota channel: {ACTIVE_FILE} re-verified in {} ms, running seq {stored}",
                t.elapsed().as_millis()
            ),
            Err(e) => {
                println!("ota channel: {ACTIVE_FILE} REFUSED ({e:?}); running the built-in canvas")
            }
        }
    }
    if let Some(update) = card_file(host, UPDATE_FILE, &mut buf) {
        let t = Instant::now();
        let res = mgr.apply_ota_signed(update);
        let ms = t.elapsed().as_millis();
        match res {
            Ok(_) => {
                let seq = mgr.last_seq().unwrap_or(0);
                let saved = host.file_write(u16::from(SONGS), ACTIVE_FILE, update).0
                    && host
                        .file_write(u16::from(SONGS), SEQ_FILE, &seq.to_le_bytes())
                        .0;
                let removed = host
                    .fs
                    .as_ref()
                    .is_some_and(|fs| fs.remove(UPDATE_FILE).is_ok());
                println!(
                    "ota channel: {UPDATE_FILE} accepted in {ms} ms: seq {seq} (saved={saved}, removed={removed})"
                );
            }
            Err(e) => {
                // A refused update is discarded like a bad download; the log says why.
                let removed = host
                    .fs
                    .as_ref()
                    .is_some_and(|fs| fs.remove(UPDATE_FILE).is_ok());
                println!(
                    "ota channel: {UPDATE_FILE} REFUSED in {ms} ms ({e:?}); removed={removed}"
                );
            }
        }
    }
    mgr
}

/// Canvas: the drawing is a 139-byte bitmap the app returns and the host passes back (state in,
/// state out). The app reads it from the card on tick 0 and writes it when a finger lifts.
/// Tick 0's redraw loop visits every cell, so it gets more fuel than an ordinary tick.
#[allow(
    clippy::large_stack_frames,
    reason = "XipImage is a ~2 KB by-value view; the VM's peak stack is measured (~27 KB on RV32)"
)]
fn run_canvas(
    host: &mut Esp32S3Host<'_, '_>,
    scratch: &mut VmScratch<160, 1024>,
    mgr: &mut OtaSlotManager<2048>,
) -> ! {
    const BITMAP: usize = 139;
    let delay = Delay::new();
    let (mut tick, mut state): (i64, i64) = (0, 0);
    let mut bitmap = [0u8; BITMAP];
    loop {
        let start = Instant::now();
        let ok = match mgr.begin_frame().and_then(|()| mgr.active_image()) {
            Ok(img) => match vm_exec(
                &img,
                &[
                    HostArg::Cap(ResourceId::Touch(TOUCH)),
                    HostArg::Cap(ResourceId::Display(DISPLAY)),
                    HostArg::Cap(ResourceId::Dir(SONGS)),
                    HostArg::I64(tick),
                    HostArg::Bytes(&bitmap),
                    HostArg::I64(state),
                ],
                host,
                &SliceResolver(&[]),
                scratch,
                FUEL * 10,
            ) {
                Ok(o) => match o.as_slice() {
                    [
                        ..,
                        HostResult::Bool(ok),
                        HostResult::I64(err),
                        HostResult::Bytes(bm),
                        HostResult::I64(s),
                    ] if bm.len() == BITMAP => {
                        bitmap.copy_from_slice(bm);
                        state = *s;
                        if !ok {
                            println!("tick {tick}: canvas step failed (errno {err})");
                        }
                        *ok
                    }
                    _ => false,
                },
                Err(e) => {
                    println!("tick {tick}: exec error {e:?}");
                    false
                }
            },
            Err(e) => {
                println!("tick {tick}: frame error {e:?}");
                false
            }
        };
        mgr.end_frame_quiescent();
        if tick == 0 {
            let cells: u32 = bitmap.iter().map(|b| b.count_ones()).sum();
            println!(
                "tick 0: {cells} cells from the card in {} ms ({} instrs)",
                start.elapsed().as_millis(),
                scratch.instrs_executed
            );
        }
        if !ok || tick % 1000 == 0 {
            println!(
                "tick {tick:>5}: ok={ok} file_ops={} rects={} texts={} touch_errors={} str_peak={}",
                host.file_ops, host.rects, host.texts, host.touch_errors, scratch.peak_str_used
            );
        }
        tick += 1;
        delay.delay_millis(10);
    }
}

/// Echo: state in, state out. The app returns (seed, packed state); the host passes both back.
/// Its tick paces itself on the audio queue (every tick plays at least a 20 ms rest), so there
/// is no delay here. Its 3 KB image needs a bigger slot than the other apps.
#[allow(
    clippy::large_stack_frames,
    reason = "XipImage is a ~4 KB by-value view; the VM's peak stack is measured (~27 KB on RV32)"
)]
fn run_echo(host: &mut Esp32S3Host<'_, '_>, scratch: &mut VmScratch<160, 1024>) -> ! {
    let mut mgr: OtaSlotManager<4096> = OtaSlotManager::new(ALLOWED_EFFECTS).with_hw(GRANTS);
    match mgr.install_initial(ECHO) {
        Ok(_) => println!(
            "install echo_tick: OK ({} B) - tap a pad to start",
            ECHO.len()
        ),
        Err(e) => halt("install echo_tick", e),
    }
    let (mut tick, mut seed, mut state): (i64, i64, i64) = (0, 0, 0);
    loop {
        let next = match mgr.begin_frame().and_then(|()| mgr.active_image()) {
            Ok(img) => match vm_exec(
                &img,
                &[
                    HostArg::Cap(ResourceId::Touch(TOUCH)),
                    HostArg::Cap(ResourceId::Audio(SPEAKER)),
                    HostArg::Cap(ResourceId::Led(RGB_LED)),
                    HostArg::Cap(ResourceId::Display(DISPLAY)),
                    HostArg::Cap(ResourceId::Dir(SONGS)),
                    HostArg::I64(tick),
                    HostArg::I64(seed),
                    HostArg::I64(state),
                ],
                host,
                &SliceResolver(&[]),
                scratch,
                FUEL,
            ) {
                Ok(o) => match o.as_slice() {
                    [
                        ..,
                        HostResult::Bool(ok),
                        HostResult::I64(err),
                        HostResult::I64(s0),
                        HostResult::I64(s1),
                    ] => {
                        if !ok {
                            println!("tick {tick}: echo step failed (errno {err})");
                        }
                        Some((*s0, *s1))
                    }
                    _ => None,
                },
                Err(e) => {
                    println!("tick {tick}: exec error {e:?}");
                    None
                }
            },
            Err(e) => {
                println!("tick {tick}: frame error {e:?}");
                None
            }
        };
        mgr.end_frame_quiescent();
        if let Some((s0, s1)) = next {
            let (was, now, len) = (state & 15, s1 & 15, (s1 >> 4) & 255);
            if was != now {
                match now {
                    1 if was == 0 => println!("tick {tick}: new game (seed {s0:#x})"),
                    1 => println!("tick {tick}: round {len}"),
                    3 => {
                        println!(
                            "tick {tick}: miss - score {} (best {})",
                            len - 1,
                            (s1 >> 24) & 255
                        );
                    }
                    _ => {}
                }
            }
            (seed, state) = (s0, s1);
        }
        if tick % 1000 == 0 {
            println!(
                "tick {tick:>6}: notes={} rects={} texts={} underruns={} touch_errors={} regs={}",
                host.notes,
                host.rects,
                host.texts,
                host.underruns,
                host.touch_errors,
                scratch.peak_regs_used
            );
        }
        tick += 1;
    }
}

/// Events mode forever: `events_loop` is one scheduled run (typed watchers on the BOOT button,
/// the touch panel and serial input; a timeout ends it), and then it runs again, which
/// re-draws the screen. Unlike the tick apps this is a full `vm_exec` that idles inside
/// `EmbedHost::idle_until` between events. Silent: no audio contract is granted or used.
#[allow(
    clippy::large_stack_frames,
    reason = "XipImage is a ~4 KB by-value view; the VM's peak stack is measured (~27 KB on RV32)"
)]
fn run_events(host: &mut Esp32S3Host<'_, '_>, scratch: &mut VmScratch<160, 1024>) -> ! {
    // The image is 3.9 KB: a 4 KB slot.
    let mut mgr: OtaSlotManager<4096> = OtaSlotManager::new(ALLOWED_EFFECTS).with_hw(GRANTS);
    match mgr.install_initial(EVENTS) {
        Ok(_) => println!(
            "install events_loop: OK ({} B) - press BOOT, touch, or type; {EVENTS_TIMEOUT_MS} ms per run",
            EVENTS.len()
        ),
        Err(e) => halt("install events_loop", e),
    }
    println!(
        "events policy: effects=HW|SCHED|CLOCK|IO caps=[touch:{TOUCH}, display:{DISPLAY}, sched, mono, stdin] pins=[{BOOT_BUTTON_PIN}]"
    );
    let mut run: u32 = 0;
    loop {
        run += 1;
        host.reset_idle_counters();
        // `(gpio, touch, stdin, timeouts, errno)`, or what went wrong.
        let out: Result<Option<[i64; 5]>, EmbedError> =
            match mgr.begin_frame().and_then(|()| mgr.active_image()) {
                Ok(img) => vm_exec(
                    &img,
                    &[
                        HostArg::Cap(ResourceId::Sched),
                        HostArg::Cap(ResourceId::Pin(BOOT_BUTTON_PIN as u8)),
                        HostArg::Cap(ResourceId::Touch(TOUCH)),
                        HostArg::Cap(ResourceId::Display(DISPLAY)),
                        HostArg::Cap(ResourceId::Mono),
                        HostArg::Cap(ResourceId::Stdin),
                        HostArg::I64(EVENTS_TIMEOUT_MS),
                    ],
                    host,
                    &SliceResolver(&[]),
                    scratch,
                    EVENTS_FUEL,
                )
                .map(|o| match o.as_slice() {
                    [
                        _,
                        _,
                        _,
                        _,
                        _,
                        _,
                        HostResult::I64(g),
                        HostResult::I64(t),
                        HostResult::I64(s),
                        HostResult::I64(o),
                        HostResult::I64(err),
                        ..,
                    ] => Some([*g, *t, *s, *o, *err]),
                    _ => None,
                }),
                Err(e) => Err(e),
            };
        match out {
            Ok(Some([g, t, s, o, err])) => {
                println!(
                    "events run {run}: gpio={g} touch={t} stdin={s} timeouts={o} errno={err} halts={} wakes={} polls={}",
                    host.ev.halts, host.ev.wakes, host.ev.polls
                );
            }
            Ok(None) => println!("events run {run}: unexpected results"),
            Err(e) => println!("events run {run}: exec error {e:?}"),
        }
        mgr.end_frame_quiescent();
    }
}

/// Brings the card up and opens (or creates) the songs folder on its first FAT volume.
#[allow(
    clippy::large_stack_frames,
    reason = "runs once at boot; the volume manager moves into main's frame"
)]
fn mount_songs<'d>(
    slot: esp_hal::sdmmc::Slot<'d, 0, esp_hal::Blocking>,
    delay: &Delay,
) -> Option<Fs<'d>> {
    let card = match sd::SdCard::init(slot, delay) {
        Ok(c) => c,
        Err(e) => {
            println!("sd: no card ({e:?}); dir:0 will report EIO");
            return None;
        }
    };
    println!(
        "sd: card ready ({} MB, {})",
        card.megabytes(),
        if card.high_capacity() {
            "SDHC/SDXC"
        } else {
            "SDSC"
        }
    );
    let volumes: Volumes<'d> = VolumeManager::new_with_limits(card, sd::FixedClock, 0);
    let opened = (|| {
        let vol = volumes.open_raw_volume(VolumeIdx(0))?;
        let root = volumes.open_root_dir(vol)?;
        let dir = match volumes.open_dir(root, SONGS_FOLDER) {
            Ok(d) => d,
            Err(embedded_sdmmc::Error::NotFound) => {
                volumes.make_dir_in_dir(root, SONGS_FOLDER)?;
                println!("sd: created /{SONGS_FOLDER}");
                volumes.open_dir(root, SONGS_FOLDER)?
            }
            Err(e) => return Err(e),
        };
        volumes.close_dir(root)?;
        Ok(dir)
    })();
    match opened {
        Ok(dir) => {
            println!("sd: dir:0 = /{SONGS_FOLDER}");
            Some(Fs { volumes, dir })
        }
        Err(e) => {
            println!("sd: no usable FAT volume ({e:?}); dir:0 will report EIO");
            None
        }
    }
}

fn halt(what: &str, e: EmbedError) -> ! {
    println!("FATAL {what}: {e:?}");
    loop {
        Delay::new().delay_millis(1000);
    }
}
