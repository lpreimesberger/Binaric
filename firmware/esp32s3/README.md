# binaric-esp32s3

The `#![no_std]` Binaric XIP VM (`crates/binaric-embed`) on a real ESP32-S3, driving GPIO
through esp-hal 1.2. No allocator, no RTOS.

The compiled-in device policy grants effect `HW` and pin 5, nothing else. Only GPIO5 is
configured at the HAL level. A pin the policy doesn't grant has no driver, and any image
that names it is rejected before it runs.

Boot sequence (serial log):

1. `install blink_tick v1: OK`: toggles GPIO5 each 250 ms tick and reads the level back.
2. `ota rogue_pin (wants pin 6): REJECTED PinDenied(6)`: a well-formed app asking for an
   ungranted pin is rejected.
3. At tick 16 `blink_tick_v2` (half rate) is hot-swapped at a quiescent boundary, with no reset.

Wire an LED and resistor from GPIO5 to GND to see it.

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

- Hardware-verified: not yet; waiting on a board that enumerates.
- PWM / I2C / SPI: the contracts exist on all four backends. This firmware doesn't wire them
  to LEDC / I2C / SPI yet, so they return the default `ENOSYS`.
- Espressif QEMU (`-machine esp32s3`, esp_develop 9.2.2) faults in esp-hal's Xtensa reset path
  before `main`, so there is no emulator run for this target.
