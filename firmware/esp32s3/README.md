# binaric-esp32s3

The `#![no_std]` Binaric XIP VM (`crates/binaric-embed`) on a real ESP32-S3, as a **touch
piano**: it reads the board's FT6336G touch panel, lights its WS2812 RGB LED (RMT) and plays
notes through its ES8311 codec (I2S + DMA), via esp-hal 1.2. No allocator, no RTOS.

Target board: **Freenove FNK0104** (ESP32-S3, 2.8" ILI9341 display; see
`devices/boards/freenove-fnk0104.board.json`). The compiled-in device policy grants effect `HW`
and capabilities `touch:0` (the touch panel), `audio:0` (the speaker) and `led:0` (the RGB LED),
nothing else. `devices/policies/fnk0104-piano.policy.json` is the same policy for
`binaric device check`.

The host owns the hardware. At boot it:
- starts I2S0 (16 kHz, 16-bit stereo Philips, MCLK = 256 × fs on GPIO4, BCLK 5, WS 7, DOUT 8)
  from a ~0.5 s DMA ring of 5 ms descriptors, pre-filled with silence;
- resets the FT6336G (GPIO18, active low);
- brings up the ES8311 at I2C 0x18 (SDA 16 / SCL 15) as a slave with DAC volume 0 dB;
- enables the amplifier (GPIO1, active low);
- checks the FT6336G answers at I2C 0x38 on the same bus (vendor id 0x11);
- sets up RMT channel 0 on GPIO42 for the WS2812 (GRB, 80 MHz ticks).

The three contracts on the board:
- `touch_read(touch:0)` reads TD_STATUS and the first point (registers 0x02..0x06) in one
  burst; a count outside 1..=2 is read as untouched. Presses and releases are logged with raw
  coordinates.
- `tone_play(audio:0, freq_hz, duration_ms, volume_bp)` synthesizes a phase-continuous sine
  (64-step table) into the ring and returns once the note is queued.
- `led_write(led:0, rgb)` waits until the queued audio is down to ~25 ms, then latches the
  colour, so the light changes when the sound does. This also paces the piano loop at about
  one tick per 40 ms note.

Errors: out-of-range arguments are `EINVAL`, another instance is `ENXIO`, and an I2C or RMT
failure is `EIO`. If the DMA ever runs dry, the stream is restarted and counted as an underrun.

Boot sequence (serial log):

1. `es8311: chip id 8311`, `es8311: ready`, `ft6336g: ready (vendor id 0x11)`.
2. `install breathe_tick (wants pwm:0): REJECTED HwDenied { family: 3, instance: 0 }`.
3. `install disco_tick (audio + led): OK`: a subset of the grants is fine.
4. `ota rogue_pin (wants pin 6): REJECTED PinDenied(6)`.
5. `install piano_tick v1: OK (540 B)`. The panel's long axis is five keys (`y >> 6`):
   C D E G A, red to blue. Raw y grows toward the USB-C end, so the high notes are on the USB
   side (verified on the board: y 2..319 reach all five keys). Each tick runs touch -> LED -> 40 ms of the note, in that order
   (data flow; see "Ordering across devices" in BEDROCK_CONTRACTS.md). Untouched is silence
   and a dark LED.
6. A two-finger tap hot-swaps `piano_tick_v2` (C minor pentatonic an octave down,
   violet-to-lime) at a quiescent boundary; another goes back to v1 (verified on the board).

Earlier revisions (kept as apps and in `phase14`):
- `blink_tick*` toggled GPIO45 (the backlight) as `Cap<Pin(45)>`.
- `breathe_tick*` drove the backlight as `pwm:0` via LEDC.
- `ode_tick*` played a song on `audio:0` alone.
- `disco_tick*` lit the LED in time with the song (`audio:0` + `led:0`); v2 swapped in at tick 32.

## Build / flash

```sh
source ~/export-esp.sh            # espup toolchain (channel "esp", Xtensa)
cargo build --release
cargo run --release               # espflash flash --monitor --chip esp32s3
```

If the board doesn't enumerate (`lsusb` should show `303a:1001`), hold BOOT, tap RESET, then
release BOOT to force download mode.

## Apps

`apps/*.sexpr` are the sources; the committed `apps/*.birc` are their exec-only images:

```sh
binaric bytecode firmware/esp32s3/apps/disco_tick.sexpr --emit firmware/esp32s3/apps/disco_tick.birc
```

`tests/phase14_v07b_esp32s3_apps.rs` fails if a `.birc` is stale. It also replays the policy
and OTA sequence on the host with the same VM.

## Status

- **Hardware-verified** on an ESP32-S3 (rev v0.2, 16 MB flash) over the built-in USB-Serial-JTAG:
  first the GPIO blink revision (readback alternating, v2 swap at tick 16), then the PWM
  breathing revision (duty 0 / 2560 / 9610 / 2250 bp per quarter breath, v2 swap at tick 320),
  then the speaker revision (codec ID 8311, 0 underruns, ~0.3 s per step, v2 swap at tick 32),
  then the disco revision (LED and note per step, 0 underruns, v2 swap at tick 32). All of them
  match `phase14` value for value.
- **`patches/xtensa-lx-rt`**: esp-hal 1.2.3 pins xtensa-lx-rt 0.23.0, which splits `Reset`
  across three `global_asm!` blocks. rustc 1.100 (esp) emits them out of order, so `Reset` ran
  off its end into the exception vector, and even the stock esp-generate template never reaches
  `main`. The vendored copy merges the blocks; drop it once esp-hal moves to a fixed xtensa-lx-rt.
- Audio is `tone_play` only (host-synthesized sine). Raw PCM from the app (`audio_write`) would
  be the next audio contract.
- I2C / SPI: the contracts exist on all four backends, but apps can't reach them on this
  firmware (it uses I2C0 itself for the codec, which also carries the touch controller).
- Espressif QEMU (`-machine esp32s3`, esp_develop 9.2.2) now reaches `main` but stalls inside
  `esp_hal::init` (clock setup), so use real silicon.
