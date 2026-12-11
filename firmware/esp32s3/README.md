# binaric-esp32s3

The `#![no_std]` Binaric XIP VM (`crates/binaric-embed`) on a real ESP32-S3, driving GPIO
through esp-hal 1.2. No allocator, no RTOS.

Target board: **Freenove FNK0104** (ESP32-S3, 2.8" ILI9341 display; see
`devices/boards/freenove-fnk0104.board.json`). The compiled-in device policy grants effect `HW`
and pin 45 (the LCD backlight), nothing else; `devices/policies/fnk0104-backlight.policy.json`
is the same policy for `binaric device check`. Only GPIO45 is configured at the HAL level. A pin the policy doesn't grant has no driver, and any image
that names it is rejected before it runs.

Boot sequence (serial log):

1. `install blink_tick v1: OK`: toggles the backlight (GPIO45) each 250 ms tick, so the screen
   blinks, and reads the level back.
2. `ota rogue_pin (wants pin 6): REJECTED PinDenied(6)`: a well-formed app asking for an
   ungranted pin is rejected.
3. At tick 16 `blink_tick_v2` (half rate) is hot-swapped at a quiescent boundary, with no reset.

On another ESP32-S3 board, change `LED_PIN` and the `pin:45` in `apps/*.sexpr` (then re-emit).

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
binaric bytecode firmware/esp32s3/apps/blink_tick.sexpr --emit firmware/esp32s3/apps/blink_tick.birc
```

`tests/phase14_v07b_esp32s3_apps.rs` fails if a `.birc` is stale. It also replays the policy
and OTA sequence on the host with the same VM.

## Status

- **Hardware-verified** on an ESP32-S3 (rev v0.2, 16 MB flash) over the built-in USB-Serial-JTAG:
  `install blink_tick v1: OK (132 B)`, `ota rogue_pin (wants pin 6): REJECTED PinDenied(6)`,
  GPIO readback alternating, then `ota blink_tick v2 at tick 16: SWAPPED` and the
  half-rate pattern. It matches `phase14` tick for tick.
- **`patches/xtensa-lx-rt`**: esp-hal 1.2.3 pins xtensa-lx-rt 0.23.0, which splits `Reset`
  across three `global_asm!` blocks. rustc 1.100 (esp) emits them out of order, so `Reset` ran
  off its end into the exception vector, and even the stock esp-generate template never reaches
  `main`. The vendored copy merges the blocks; drop it once esp-hal moves to a fixed xtensa-lx-rt.
- Audio: the FNK0104 speaker sits behind an ES8311 codec (I2C config on 16/15, I2S on 4/5/7/8,
  amp enable on GPIO1), so it needs an I2S output contract, not a GPIO/PWM tone.
- PWM / I2C / SPI: the contracts exist on all four backends. This firmware doesn't wire them
  to LEDC / I2C / SPI yet, so they return the default `ENOSYS`.
- Espressif QEMU (`-machine esp32s3`, esp_develop 9.2.2) now reaches `main` but stalls inside
  `esp_hal::init` (clock setup), so use real silicon.
