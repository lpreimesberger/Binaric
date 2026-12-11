# binaric-esp32s3

The `#![no_std]` Binaric XIP VM (`crates/binaric-embed`) on a real ESP32-S3, playing music
through the board's ES8311 codec (I2S + DMA via esp-hal 1.2). No allocator, no RTOS.

Target board: **Freenove FNK0104** (ESP32-S3, 2.8" ILI9341 display; see
`devices/boards/freenove-fnk0104.board.json`). The compiled-in device policy grants effect `HW`
and capability `audio:0` (the speaker), nothing else.
`devices/policies/fnk0104-speaker.policy.json` is the same policy for `binaric device check`.

The host owns the audio path. At boot it:
- starts I2S0 (16 kHz, 16-bit stereo Philips, MCLK = 256 × fs on GPIO4, BCLK 5, WS 7, DOUT 8)
  from a ~0.5 s DMA ring pre-filled with silence;
- brings up the ES8311 at I2C 0x18 (SDA 16 / SCL 15) as a slave with DAC volume 0 dB;
- enables the amplifier (GPIO1, active low).

`tone_play(audio:0, freq_hz, duration_ms, volume_bp)` synthesizes a phase-continuous sine
(64-step table) into the ring and returns once the note is queued, so back-to-back notes don't
underrun. On the board, ranges outside 0..=20000 Hz / 0..=10000 ms / 0..=10000 bp are `EINVAL`,
another output is `ENXIO`, and a stopped DMA is `EIO`.

Boot sequence (serial log):

1. `es8311: chip id 8311`, `es8311: ready`.
2. `install breathe_tick (wants pwm:0): REJECTED HwDenied { family: 3, instance: 0 }`, then
   `ota rogue_pin (wants pin 6): REJECTED PinDenied(6)`.
3. `install ode_tick v1: OK (522 B)`: each tick plays one step of a 32-step song table held in
   the image as bytes (freq, duration, volume per note; volume 8% after the first listen), then a 30 ms rest.
4. After one pass (tick 32), `ode_tick_v2` (same song an octave up) is hot-swapped at a
   quiescent boundary, with no reset.

Earlier revisions (kept as apps and in `phase14`): `blink_tick*` toggled GPIO45 (the
backlight) as `Cap<Pin(45)>`, and `breathe_tick*` drove it as `pwm:0` via LEDC
(`devices/policies/fnk0104-backlight.policy.json`).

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
binaric bytecode firmware/esp32s3/apps/ode_tick.sexpr --emit firmware/esp32s3/apps/ode_tick.birc
```

`tests/phase14_v07b_esp32s3_apps.rs` fails if a `.birc` is stale. It also replays the policy
and OTA sequence on the host with the same VM.

## Status

- **Hardware-verified** on an ESP32-S3 (rev v0.2, 16 MB flash) over the built-in USB-Serial-JTAG:
  first the GPIO blink revision (readback alternating, v2 swap at tick 16), then the PWM
  breathing revision (duty 0 / 2560 / 9610 / 2250 bp per quarter breath, v2 swap at tick 320),
  then the speaker revision (codec ID 8311, 0 underruns, ~0.3 s per step, v2 swap at tick 32).
  All three match `phase14` value for value.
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
