# binaric-esp32s3

The `#![no_std]` Binaric XIP VM (`crates/binaric-embed`) on a real ESP32-S3, as a **jukebox and
touch piano with a screen**: it plays a song from the microSD card, reads the board's FT6336G
touch panel, draws keys on its ILI9341 display (SPI), lights its WS2812 RGB LED (RMT) and plays
notes through its ES8311 codec (I2S + DMA), via esp-hal 1.2. No allocator, no RTOS.

Target board: **Freenove FNK0104** (ESP32-S3, 2.8" ILI9341 display; see
`devices/boards/freenove-fnk0104.board.json`). The compiled-in device policy grants effect `HW`
and capabilities `touch:0`, `audio:0`, `led:0`, `display:0` and `dir:0` (the `BINARIC` folder on
the microSD card), nothing else. `devices/policies/fnk0104-sd.policy.json` is the same policy
for `binaric device check`.

The host owns the hardware. At boot it:
- starts I2S0 (16 kHz, 16-bit stereo Philips, MCLK = 256 × fs on GPIO4, BCLK 5, WS 7, DOUT 8)
  from a ~0.5 s DMA ring of 5 ms descriptors, pre-filled with silence;
- resets the FT6336G (GPIO18, active low);
- brings up the ES8311 at I2C 0x18 (SDA 16 / SCL 15) as a slave with DAC volume 0 dB;
- enables the amplifier (GPIO1, active low);
- checks the FT6336G answers at I2C 0x38 on the same bus (vendor id 0x11);
- sets up RMT channel 0 on GPIO42 for the WS2812 (GRB, 80 MHz ticks);
- initialises the ILI9341 on SPI2 at 40 MHz (SCK 12, MOSI 11, MISO 13, CS 10, DC 46; RGB565,
  MADCTL 0x48: portrait, columns mirrored so text reads left to right) and turns on the backlight (GPIO45);
- brings up the microSD card on the SDMMC host (4-bit, 20 MHz; CLK 38, CMD 40, D0-D3
  39/41/48/47; `src/sd.rs`: SD init on esp-hal's raw host, single-block DMA through a bounce
  buffer), mounts its first FAT volume with `embedded-sdmmc`, and opens `/BINARIC` (created
  if missing) as `dir:0`. No card is not fatal: the file contracts then return `EIO`;
- re-arms the audio stream (boot outlasts the pre-filled silence; that is not an underrun).

The contracts on the board:
- `file_read(dir:0, name, offset, len)` / `file_write(dir:0, name, data)` on `/BINARIC`, 8.3
  names only (checked before the host sees them). Missing files are `ENOENT`.
- `touch_read(touch:0)` reads TD_STATUS and the first point (registers 0x02..0x06) in one
  burst; a count outside 1..=2 is read as untouched. y grows toward the USB-C end, and (0, 0)
  is the top-left as you read the screen, the same as the panel.
- `draw_text(display:0, x, y, text, scale, fg, bg)` paints `binaric_embed::text_runs` (the
  same rasterizer the simulator uses) through the clipping fill.
- `fill_rect(display:0, x, y, w, h, rgb565)` clips to 240x320 and streams the colour with
  CASET / PASET / RAMWR. Panel pixels use the touch panel's coordinates.
- `tone_play(audio:0, freq_hz, duration_ms, volume_bp)` synthesizes a phase-continuous sine
  (64-step table) into the ring and returns once the note is queued.
- `led_write(led:0, rgb)` waits until the queued audio is down to ~25 ms, then latches the
  colour, so the light changes when the sound does. This also paces the loop at about one
  tick per 40 ms note.

Errors: out-of-range arguments are `EINVAL`, another instance is `ENXIO`, and an I2C, SPI or RMT
failure is `EIO`. If the DMA ever runs dry, the stream is restarted and counted as an underrun.

Boot sequence (serial log; steps 5-7 are with `BOOT_APP = BootApp::Piano`, see below):

1. `es8311: ready`, `ft6336g: ready (vendor id 0x11)`, `ili9341: ready (..., MADCTL 0x48)`.
2. `install breathe_tick (wants pwm:0): REJECTED HwDenied { family: 3, instance: 0 }`.
3. `install piano_tick (touch + audio + led): OK`: a subset of the grants is fine.
4. `ota rogue_pin (wants pin 6): REJECTED PinDenied(6)`.
5. `install jukebox_tick: OK (950 B)`: one pass of `/BINARIC/SONG.BIN`, LED in the note's
   colour. On a fresh card it logs `sd: created /BINARIC` and `sd: wrote BINARIC/SONG.BIN
   (256 B)` (the built-in Ode to Joy) first. Verified on the board with a 2 GB SDSC card:
   `jukebox: done (file_ops=32, notes=64, underruns=0)` (one read per tick).
6. `install keys_tick v1: OK (1327 B)`. Tick 0 clears the panel and draws five dim keys
   (C D E G A, 62 px bands with 2 px gaps; high notes at the USB end). Each tick runs
   touch -> draw -> LED -> 40 ms of the note, with a `seq` at each hand-off between devices
   (`apps/gen_keys.py` generates both versions). The pressed key is state: the app returns it
   (7 = none) and the host passes it back, so the app redraws only when it changes (the old
   key dim, the new one bright). Verified on the board: colours right, and the lit key is the
   one under the finger. Text later showed the panel's columns were mirrored: MADCTL is now 0x48
   (MX). The touch controller was already right; verified on the board: text reads left to
   right and dots land under the finger.
7. A two-finger tap hot-swaps `keys_tick_v2` (C minor pentatonic an octave down, magenta to
   lime) at a quiescent boundary; the host restarts the tick count so v2 draws its own keys.
   Another tap goes back to v1.

Earlier revisions (kept as apps and in `phase14`):
- `blink_tick*` toggled GPIO45 (the backlight) as `Cap<Pin(45)>`.
- `breathe_tick*` drove the backlight as `pwm:0` via LEDC.
- `ode_tick*` played a song on `audio:0` alone.
- `disco_tick*` lit the LED in time with the song (`audio:0` + `led:0`).
- `piano_tick*` was the touch piano without the screen (`touch:0` + `audio:0` + `led:0`;
  orientation and the v2 swap verified on the board).

## Boot app

`BOOT_APP` in `src/bin/main.rs` picks what runs after the boot checks (steps 1-4):

- `BootApp::Canvas` (quiet mode, the default): `canvas_tick`, below. No sound at all.
- `BootApp::Echo`: `echo_tick`, below.
- `BootApp::Sketch`: the earlier quiet app, `sketch_tick`. It draws "Binaric / on ESP32-S3" and
  two hint lines in the built-in font, a yellow dot wherever a finger is, and a live
  `x=... y=...` readout at the bottom. Two fingers clear the canvas (the app redraws its first
  frame while `count == 2`). Text and one-off rectangles are skipped on other ticks by drawing
  them off-panel, where they clip to nothing. Nothing is saved.
- `BootApp::Piano`: the jukebox and the keys piano (steps 5-7).

## Canvas

`canvas_tick` (`apps/gen_canvas.py`; touch + display + dir) is a pixel canvas that survives a
reboot. Below a 24 px status bar is a grid of 30 x 37 cells, 8 px each.

- One finger paints the cell under it.
- Two fingers clear the canvas.
- Lifting the finger after a change saves the drawing to `/BINARIC/SKETCH.BIN`, and the bar
  says `saved SKETCH.BIN`.
- On boot the app reads the file back and redraws it. A missing or short file is an empty
  canvas.

The drawing is a 139-byte bitmap (bit `i` is cell `i`, row-major). It is state in, state out:
the app returns it and the host keeps it in a buffer and passes it back next tick. A second
state word holds "touched last tick" and "changed since the last save".

Tick 0 redraws the saved cells in a `theta` loop over all 1110 cells: about 47k instructions
and 121 ms on the board. That loop needs more fuel than an ordinary tick, so the host gives
canvas 10x `FUEL`. Updating the bitmap uses `bytes_slice` and `bytes_concat`, so the VM's
string/bytes arena is now 1 KB (`VmScratch<160, 1024>`; peak 314 B).

`phase14` (`esp32s3_canvas_saves_to_the_card`) draws, saves, "reboots" with the same card,
clears and saves again on interp and BIRC, then runs the `no_std` VM against a card.

## Signed updates

In Canvas mode the board first runs a signed-update self-test, shows the results on the panel
for four seconds, and then runs the canvas it accepted. Updates are `BOTA` files (see
BEDROCK_CONTRACTS.md, "Signed device images"): a BIRC image for one board, with a sequence
number, signed with ML-DSA-87 or Ed25519.

- **Trusted keys:** the board trusts `devices/keys/fnk0104-mldsa87.pub` and
  `fnk0104-ed25519.pub`, compiled in. Their secret halves are not in the repository. Ours live in
  `~/.config/binaric/keys`, made with `binaric bundle keygen`.
- **The updates:** `apps/sign_updates.sh [keys-dir]` signs `canvas_tick_v2` (the canvas in cyan
  ink) three times: ML-DSA-87 as seq 1, Ed25519 as seq 2, and a key the board does not trust.
  `phase16` fails if those files no longer carry the committed `canvas_tick_v2.birc`.
- **The self-test,** in order:

  | Offer | Result on the board | Time |
  |---|---|---|
  | canvas v2 as bare BIRC | refused, `Unsigned` | 0.06 ms |
  | ML-DSA update with one signature bit flipped | refused, `BadSignature` | 9.5 ms |
  | signed by a stranger | refused, `UnknownKey` | 0.02 ms |
  | re-targeted to another board | refused, `TargetMismatch` | 0.01 ms |
  | ML-DSA-87, seq 1 | **accepted** | **54 ms** |
  | Ed25519, seq 2 | **accepted** | **126 ms** |
  | the ML-DSA update again | refused, `Rollback { seq: 1, last: 2 }` | 0.1 ms |

  Times include parsing, validation and policy. On this chip the post-quantum check is more
  than twice as fast as Ed25519: ML-DSA verification is mostly SHAKE hashing and small-integer
  arithmetic, which suits the Xtensa core, while Ed25519 runs `curve25519-dalek`'s portable
  32-bit backend.
- **Sequence numbers** in the self-test live in memory, so it runs the same on every boot.

### The update channel on the card

After the self-test the board takes its canvas from the card, in `/BINARIC`:

1. It reads `OTASEQ.BIN`, the last accepted sequence number (missing means 0), and installs
   canvas v1 from flash.
2. If `ACTIVE.BOT` exists, the update applied earlier, it checks that file's signature again
   and runs it. The slots are RAM, so this is how an update survives a reboot, and a file
   edited on the card is refused.
3. If `UPDATE.BOT` exists, it applies it like any update: newer sequence numbers only. If the
   update is accepted, the board saves it as `ACTIVE.BOT`, writes its sequence number to
   `OTASEQ.BIN` and deletes `UPDATE.BOT`. If it is refused, the board deletes it and logs why.

To update the board, copy a signed `.bota` to the card as `/BINARIC/UPDATE.BOT`. `SEED_UPDATE`
(on) does this for you on a card that has never taken an update, writing `canvas_v2.bota`, as if
it had just been downloaded.

Verified on the board over five boots:
- A partial `UPDATE.BOT`, left by a failed write, was refused (`BadEnvelope`) and deleted.
- The seeded ML-DSA update was accepted in 54 ms and saved.
- On the next boot `ACTIVE.BOT` was re-verified in 54 ms and canvas v2 ran.

**Limit:** the card is not tamper-proof storage for the counter. Anyone who can edit the card
can reset `OTASEQ.BIN` and replay an older signed update. A product would keep the counter in
eFuse or encrypted flash. They still cannot run anything unsigned.

Multi-block SD writes needed a fix for this. While a card programs a block it can miss a status
poll, so `wait_ready` now treats a timed-out poll as "still busy", and block writes retry.

Firmware size grew from 237 KB to 327 KB with both verifiers.

## Echo

`echo_tick` (`apps/gen_echo.py`; touch + audio + LED + display + dir) is a repeat-the-sequence memory
game. There are four pads in the screen's quadrants (teal, orange, violet, lime; G4 C5 E5 G5)
below a status bar.

1. Tap a pad to start.
2. The board plays a sequence: each pad lights with its note and the RGB LED in its colour.
3. Tap the sequence back.
4. Each round adds one pad. A wrong pad buzzes (110 Hz) and shows the score.
5. The best score is kept on the card in `/BINARIC/ECHO.BIN` (one byte). It is read on tick 0 and
   written when a game beats it, and the start screen shows `best:N`.

The whole game state is two `i64`s that the app returns and the host passes back:

- the seed, which is the tick count and position of the starting tap;
- a packed word: phase, length, position, the last pad under the finger and the best score. Holding a finger
  down counts as one press.

The sequence is never stored. Step `i` is `splitmix64(seed + (i + 1) * golden) & 3`. Every
decision is branch-free arithmetic.

Every tick does the same effects with computed arguments: touch, then status text, a pause, LED
on, pad bright, the note, LED off, pad dim, and a 20 ms rest. Where nothing should happen, the
rects are zero-size and the tones are silent. The loop paces itself on the audio queue.

Echo compiles to 3473 B and 79 registers (343 before the compiler's register allocation). Its
image needs a bigger slot than the other apps (`OtaSlotManager<4096>`); its registers fit the
shared `VmScratch<160, 256>`. The game is replayed on interp, BIRC and the
`no_std` VM by `phase14` (`esp32s3_echo_plays_a_game`). On the board it runs about 20 ticks a
second with 0 underruns.

## Events (v0.14)

`BootApp::Events` (the default) (`BOOT_APP` in `src/bin/main.rs`) runs `events_loop` (`apps/gen_events.py`), a silent demo of the v0.14 typed watchers. It is not a tick app: each run is one scheduled `vm_exec`, and the VM idles in `EmbedHost::idle_until` between events. One typed channel carries a 4-arm `Sum`; `tx_dup_t` copies go to `gpio_watch_t` (the BOOT button, pin 0, both edges), `touch_watch_t` (panel 0), `stdin_watch_t` (the USB-Serial-JTAG input) and `chan_send_after_t` (the timeout). The screen shows "v0.14 events" and three hint lines, then "BOOT down"/"BOOT up" with a press count, a touch count with a dot under the finger, and the last serial chunk as text (`rx: ...`). After 60 s the timeout arm ends the run and the firmware runs the app again (which re-draws).

The serial log has one line per event handed to the VM (`event gpio pin=0 level=0`, `event touch panel=0 count=1 x=.. y=..`, `event stdin len=2 "hi"`) and one per run (`events run N: gpio=.. touch=.. stdin=.. timeouts=1 errno=0`). No audio contract is granted or used.

The compiled-in policy is wider in this mode only: effects `HW|SCHED|CLOCK|IO`, `pin:0` (so the board file no longer reserves GPIO0, the BOOT key, which is sampled only at reset), `touch:0`, `display:0`, and the `sched`, `mono` and `stdin` caps. `devices/policies/fnk0104-events.policy.json` mirrors it. `tests/phase25_v014_board_events_app.rs` runs the app with scripted events on the std engine and on the `no_std` VM, and checks the image is fresh and the policy admits it. The image is about 3.9 KB (a 4 KB slot), 38 registers, `VmScratch<160, 1024>`.

Verified on the board (2026-12-13), over a 4-minute soak: three full runs, BOOT presses, 76
touch events and a serial line every 3 s from the host. Every event the firmware logged
reached the app (`events run 1: gpio=6 touch=52 stdin=18 timeouts=1 errno=0`, and so on). The
USB-Serial-JTAG receiver and esp-println share the port without trouble, and GPIO0 reads
cleanly through its pull-up. There is no debounce, but the BOOT button showed no bounce.

Interrupt wakeup (v0.14.1): `idle_until` no longer spins. The BOOT button (GPIO0, `AnyEdge`, listened to only while a `gpio_watch_t` is live), the USB-Serial-JTAG RX packet and a SYSTIMER `alarm0` one-shot each have a handler that only records into a ring in a `critical_section` static (GPIO edges are stamped in the handler through the same monotonic high-water clock) and clears its source. The idle loop masks interrupts (`rsil 15`), re-checks the ring and the clock, and only then halts with `waiti 0`, so a wakeup cannot be lost. The FT6336G INT is GPIO17 (found with a probe: G_MODE 0x01, trigger mode, a ~2 ms active-low pulse per new report, only while touched). It is a falling-edge interrupt, listened to only while a `touch_watch_t` is live; the shared GPIO handler only sets a `touch_pending` flag, and `idle_until` reads the panel over I2C (never in a handler) when the flag is set, or every 10 ms while the last reported count is above 0 so a release is caught without a release pulse. With the finger up there is no touch poll: the alarm is just the deadline (capped at 10 s), and the no-lost-wakeup check also covers `touch_pending`. Each run's log line ends with `halts=H wakes=W polls=P` (`waiti` entries, returns from it, idle-loop passes); expect about one wake per event, per touch sample and per deadline instead of millions of polls. Light sleep is not used (it would drop the USB-Serial-JTAG console).

On the board (2026-12-13), 4 runs over about 4.5 minutes: every run timed out on schedule
with about 5,980 halts and the same number of wakes per 60 s, one per 10 ms touch sample.
The old spin would have run millions of poll passes. All 64 serial pings arrived through
the RX interrupt. In a later run, 10 BOOT presses and 10 taps came through as
`gpio=20 touch=20` (`halts=5973`). Every press was a clean down/up pair from the edge
interrupt, with no bounce duplicates. Touch was still sampled every 10 ms in those runs.

With the touch INT on GPIO17 (same day), an untouched 60 s run is `halts=6 wakes=6`: one
wake per 10 s alarm cap. A run with 18 touch events was `halts=216`, the extra wakes being
the 10 ms samples while a finger was down.

The first try panicked after about 28 s inside esp-hal's `Delay` (`Sub failed! Other is not
before self`): `Delay` subtracts raw `Instant`s, and the timer read stepped back. `idle_until`
now waits on `mono_now_ns` (see the interrupt wakeup above), which keeps a high-water mark and so never goes backwards.

If the app's receive ever fails, the loop runs the gpio arm once more before it stops, because
the receive result is not checked (this keeps the image under the VM's 512-instruction limit).
That cannot happen while the timeout timer is pending.

## Your own song

A song is up to 32 notes of 8 bytes (frequency, length, volume, LED colour). Make one with
note names (`R` is a rest; the number after `:` is beats of 150 ms):

```sh
python3 apps/gen_song.py "C5:2 E5:2 G5:2 C6:4 R:2" -o SONG.BIN
```

and copy it to `BINARIC/SONG.BIN` on the card. The next boot plays it.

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
