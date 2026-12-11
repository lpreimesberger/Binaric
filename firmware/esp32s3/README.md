# binaric-esp32s3

The `#![no_std]` Binaric XIP VM (`crates/binaric-embed`) on a real ESP32-S3, driving the LCD
backlight through the LEDC PWM peripheral (esp-hal 1.2). No allocator, no RTOS.

Target board: **Freenove FNK0104** (ESP32-S3, 2.8" ILI9341 display; see
`devices/boards/freenove-fnk0104.board.json`). The compiled-in device policy grants effect `HW`
and capability `pwm:0` (LEDC channel 0 on GPIO45, the backlight, fixed 5 kHz), and no raw pins.
`devices/policies/fnk0104-backlight.policy.json` is the same policy for `binaric device check`.
Only that LEDC channel is configured at the HAL level.

Boot sequence (serial log):

1. `install blink_tick (wants raw pin 45): REJECTED PinDenied(45)`: the backlight is granted as
   a PWM channel, not as a pin, so the GPIO blink app no longer loads.
2. `install breathe_tick v1: OK (249 B)`: every 30 ms tick the app computes a squared triangle
   wave and calls `pwm_set(pwm:0, 5000, duty_bp)`. The screen breathes (about 1.9 s per breath).
3. `ota rogue_pin (wants pin 6): REJECTED PinDenied(6)`.
4. At tick 320 (~10 s) `breathe_tick_v2` (twice the rate) is hot-swapped at a quiescent
   boundary, with no reset.

`pwm_set` on the board returns `EINVAL` for any frequency other than 5000 Hz (one LEDC timer,
fixed at boot) or a duty outside 0..=10000 bp, and `ENXIO` for any other channel.

The GPIO blink apps (`blink_tick*.sexpr`, `Cap<Pin(45)>`) are the previous revision and are kept
as the "wrong grant" example. On another ESP32-S3 board, change the GPIO passed to
`ledc.channel(...)` in `src/bin/main.rs`.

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
binaric bytecode firmware/esp32s3/apps/breathe_tick.sexpr --emit firmware/esp32s3/apps/breathe_tick.birc
```

`tests/phase14_v07b_esp32s3_apps.rs` fails if a `.birc` is stale. It also replays the policy
and OTA sequence on the host with the same VM.

## Status

- **Hardware-verified** on an ESP32-S3 (rev v0.2, 16 MB flash) over the built-in USB-Serial-JTAG:
  first the GPIO blink revision (readback alternating, v2 swap at tick 16), then the PWM
  breathing revision (duty 0 / 2560 / 9610 / 2250 bp per quarter breath, v2 swap at tick 320).
  Both match `phase14` value for value.
- **`patches/xtensa-lx-rt`**: esp-hal 1.2.3 pins xtensa-lx-rt 0.23.0, which splits `Reset`
  across three `global_asm!` blocks. rustc 1.100 (esp) emits them out of order, so `Reset` ran
  off its end into the exception vector, and even the stock esp-generate template never reaches
  `main`. The vendored copy merges the blocks; drop it once esp-hal moves to a fixed xtensa-lx-rt.
- Audio: the FNK0104 speaker sits behind an ES8311 codec (I2C config on 16/15, I2S on 4/5/7/8,
  amp enable on GPIO1), so it needs an I2S output contract, not a GPIO/PWM tone.
- PWM is wired to LEDC (channel 0, GPIO45). I2C / SPI: the contracts exist on all four
  backends, but this firmware doesn't wire them to hardware yet, so they return `ENOSYS`.
- Espressif QEMU (`-machine esp32s3`, esp_develop 9.2.2) now reaches `main` but stalls inside
  `esp_hal::init` (clock setup), so use real silicon.
