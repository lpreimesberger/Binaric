# Binaric v0.21a: capability-safe display-list UI

A Binaric program draws and reads input through one linear capability, `(cap window)`, and five
contracts. It describes each frame as data (a BUI1 display list); the host validates the data and
draws it. Sections 1 to 7 are the language, engines and host interface; section 8 is the window
shell, `crates/binaric-ui`. Section 9 is `v0.21b`: retained window images, BUI1 `DrawImage`, and
the opt-in `--fs-root` grant. Section 10 is `v0.21c`: the separate `(cap clipboard)`.
Section 12 is `v0.24`: loaded fonts, font metrics, more keys and fullscreen.

## 1. Capability guarantees

* The shell mints `(cap window)` at entry. It is linear: threaded through every call, returned in
  `results`, never copied or dropped. No contract destroys it or mints another, so a program
  cannot open a second window.
* The UI contracts grant no filesystem, network, clipboard, process or environment access. A
  program gets those only through their own caps, which the shell decides whether to supply.
* Every frame is validated by the host before the backend sees it. An invalid frame draws
  nothing.
* The window shows only what the program presents; the title is program-controlled text, so the
  shell must keep its own capability banner outside the program's drawing area (section 8).
* Effect `ui` (bit 13) must be declared by the program and every caller.

## 2. Contracts

All five are `CapLaw::Preserve` on `Cap<Window>` with effect `ui`. `HASH_FORMAT_VERSION` stays 3.

| op | name | contract | in | out |
| --- | --- | --- | --- | --- |
| 186 | `ui_size` | `binaric.ui.size/1` | window | window, `i64` w, `i64` h, `i64` scale_x1000 |
| 187 | `ui_set_title` | `binaric.ui.set_title/1` | window, `str` | window, `bool` ok, `i64` err |
| 188 | `ui_measure_text` | `binaric.ui.measure_text/1` | window, `i64` font_id, `i64` size_px, `i64` max_w_px, `str` text | window, `i64` w_px, `i64` h_px |
| 189 | `ui_present` | `binaric.ui.present/1` | window, `bytes` (BUI1) | window, `bool` ok, `i64` err |
| 190 | `ui_poll_event` | `binaric.ui.poll_event/1` | window, `i64` timeout_ms | window, `i64` kind, `i64` a, `i64` b, `i64` c, `str` text |

* Sizes and coordinates are logical pixels. `scale_x1000` is the display scale factor times 1000.
* `font_id`: `0` sans, `1` mono, `2` bold, or a font loaded with `ui_font_load` (section 12). `size_px`: `1..=512`. `max_w_px <= 0` does not wrap.
  `ui_measure_text` has no errno: a font that is not live, a size out of range or text over 65535 bytes
  gives `(0, 0)`.
* `timeout_ms`: negative blocks, `0` does not block, positive is capped at `60000`.

## 3. Events

| kind | event | a | b | c | text |
| --- | --- | --- | --- | --- | --- |
| 0 | none (timeout) | 0 | 0 | 0 | |
| 1 | close requested | 0 | 0 | 0 | |
| 2 | resized | w | h | scale_x1000 | |
| 3 | pointer move | x | y | held-button mask: 1 left, 2 right, 4 middle | |
| 4 | pointer down | x | y | button: 1 left, 2 right, 3 middle | |
| 5 | pointer up | x | y | button | |
| 6 | scroll | dx_x10 | dy_x10 | modifiers | |
| 7 | key down | key_code | modifiers | repeat (0/1) | key name or character |
| 8 | key up | key_code | modifiers | 0 | key name or character |
| 9 | text input | 0 | modifiers | 0 | the typed text |
| 10 | redraw requested | w | h | 0 | |
| 11 | fullscreen changed | 1 fullscreen, 0 windowed | 0 | 0 | |

Modifier bits: `1` Shift, `2` Ctrl, `4` Alt, `8` Super. Scroll deltas are tenths of a logical
pixel; positive `dy` scrolls down, positive `dx` right. A program should exit its loop on kind 1;
once the window is gone every poll returns it.

### Key codes

| key | key_code | text |
| --- | --- | --- |
| printable character | its Unicode scalar, as typed (Shift applied); space is 32 | the character |
| Backspace | 8 | `Backspace` |
| Tab | 9 | `Tab` |
| Enter | 13 | `Enter` |
| Escape | 27 | `Escape` |
| ArrowUp | 1114112 (`0x110000`) | `ArrowUp` |
| ArrowDown | 1114113 | `ArrowDown` |
| ArrowLeft | 1114114 | `ArrowLeft` |
| ArrowRight | 1114115 | `ArrowRight` |
| PageUp, PageDown | 1114116 (`0x110004`), 1114117 | `PageUp`, `PageDown` |
| Home, End | 1114118, 1114119 | `Home`, `End` |
| Insert, Delete | 1114120, 1114121 | `Insert`, `Delete` |
| F1 to F12 | 1114122 (`0x11000A`) to 1114133 (`0x110015`) | `F1` to `F12` |

The keys from PageUp on are new in v0.24. Later versions may deliver more, so a program must ignore
key codes it does not know. Other keys (F13 and up, bare modifiers, ...) are not delivered. A typed character arrives both
as a key down (for shortcuts) and as text input (for text entry): use one of the two for editing.

## 4. BUI1 display list

`b"BUI1"`, then zero or more commands, little-endian, no padding. Colors are `u32` `0xRRGGBBAA`
(so the bytes on the wire are `AA BB GG RR`). Coordinates are `i32`.

| opcode | command | bytes after the opcode |
| --- | --- | --- |
| `0x01` | Clear | rgba `u32` |
| `0x02` | FillRect | x, y, w, h `i32`; radius `u16`; rgba `u32` |
| `0x03` | StrokeRect | x, y, w, h `i32`; radius `u16`; stroke_px `u16`; rgba `u32` |
| `0x04` | Line | x0, y0, x1, y1 `i32`; stroke_px `u16`; rgba `u32` |
| `0x05` | DrawText | x, y, max_w `i32`; font_id `u16`; size_px `u16`; rgba `u32`; len `u16`; `len` bytes of UTF-8 |
| `0x06` | ClipPush | x, y, w, h `i32` |
| `0x07` | ClipPop | none |
| `0x08` | BlitRgba | x, y `i32`; w, h `u16`; len `u32`; `len` bytes, `len == w*h*4`, row-major non-premultiplied R, G, B, A |
| `0x09` | DrawImage | x, y, w, h `i32`; image_id `u32` (21 bytes with the opcode) |

Limits, all fail-closed:

* at most 262144 bytes (magic included) and 4096 commands;
* `w` and `h` of FillRect, StrokeRect and ClipPush are non-negative;
* clip depth at most 16; a ClipPop with nothing pushed is invalid; clips still open at the end of
  the frame end with it;
* DrawText: size `1..=512`, valid UTF-8. Any `u16` font_id is well formed; the window then refuses
  the whole frame with `2` `ENOENT` if any font in it is not live (since v0.24; before, a font over
  2 was malformed);
* unknown opcodes, truncated commands and a wrong magic are invalid;
* `DrawImage`: `w` and `h` are non-negative and `image_id` is not `0`.

Renderer notes: `(x, y)` of DrawText is the top-left of the text box, `max_w <= 0` does not wrap;
a ClipPush intersects the current clip; radius may exceed half the rect (clamp it); `stroke_px`
0 draws nothing; coordinates span all of `i32`, so clip with saturating arithmetic.

## 5. Errors (`i64` err)

| errno | where | meaning |
| --- | --- | --- |
| 22 `EINVAL` | `ui_present` | malformed frame or a limit other than size exceeded |
| 2 `ENOENT` | `ui_present` | the frame names a font or image that is not live |
| 27 `EFBIG` | `ui_present` | frame over 262144 bytes |
| 38 `ENOSYS` | `ui_present`, `ui_set_title` | this host has no window (embedded VM, `OsHost` without a backend) |
| other | `ui_present`, `ui_set_title` | backend-defined; `32` `EPIPE` is the recommended code once the window is gone |

Frame validation happens first, so a malformed frame is `22` even on a host with no window.

## 6. Engines and hosts

| engine / host | behaviour |
| --- | --- |
| interpreter, BIRC VM | share `interp::eval_ui_bedrock` (validation, clamping) and call `HostEnv::ui_*` |
| `RecordingHost` | scripted window `host.ui`: `size` (default 800x600, scale 1000), `events` (a queue; **when empty every poll is close requested**), `frames` (raw bytes of accepted frames), `titles`, `polls` (clamped timeouts) |
| `OsHost::with_ui(backend)` | forwards to the backend; the backend moves with the window cap into a `par` branch or spawned task |
| `OsHost` without a backend | ENOSYS shapes; size and measure are zeros; every poll is close requested |
| `binaric run` | `RecordingHost`, so a UI program runs headless and sees close requested at once; with `--fs-root` (an `OsHost`) it is refused at entry |
| `binaric bundle run`, `binaric-runtime` | refused at entry: no flag grants `window` |
| `binaric-embed` | validates ops 186..=196 and 204..=207 and their frames; ENOSYS, zeros, close requested |
| native (LLVM) | refused at compile: UI apps run as `.bnr` bundles inside binaric-ui |

`--profile cnsa-2.0` is unaffected: the UI contracts are not cryptography.

`RecordingHost` text metrics (deterministic, all fonts alike): a line of `n` characters (Unicode
scalars) is `n * size_px * 6 / 10` wide and `size_px * 12 / 10` tall, in integer arithmetic. Lines
break at `\n`, and when wrapping also after `max(1, max_w_px * 10 / (size_px * 6))` characters.
The result is the longest line's width and the summed line heights.

## 7. The `UiHost` trait and threading

`binaric::ui`:

```rust
pub trait UiHost {
    fn size(&mut self) -> (i64, i64, i64);
    fn set_title(&mut self, title: &str) -> Result<(), i64>;
    fn measure_text(&mut self, font_id: u16, size_px: u16, max_w_px: Option<u32>, text: &str)
        -> (i64, i64);
    fn present(&mut self, frame: Vec<Cmd>) -> Result<(), i64>;
    fn poll_event(&mut self, timeout_ms: i64) -> UiEvent;
    // Defaults answer ENOSYS: the image ops (section 9), and the v0.24 ops (section 12)
    // font_load, font_free, font_metrics and set_fullscreen.
}
```

Attach it with `OsHost::with_ui(Box<dyn UiHost + Send>)`. `Cmd`, `decode` and `BuiWriter`
are in `binaric::bui`; `UiEvent`, `Key` and the constants are in `binaric::ui`.

The trait is called on the thread running the VM and is allowed to block: `poll_event(-1)` waits
for the next event. `frame` is owned so it can be sent to another thread as is. `timeout_ms` is
already `-1`, `0` or `1..=60000`, and `size_px` is already in range.

## 8. The host shell: `crates/binaric-ui`

```
binaric-ui run <app.bnr|app.sexpr> [--root <name>] [--store <dir>]
  [--title <str>] [--width 960] [--height 640]
  [--engine birc|interp] [--fuel <n|unlimited>]
  [--trust <file.bpub.json>]... [--require-signed]
  [--screenshot <out.png>] [--events <events.json>]
  [--trace <out.json>] [--frames <dir>]
  [--fs-root <dir>]
  [--allow-clipboard] [--clipboard <text>]
  [--allow-trust] [--trust-dir <dir>]
  [--allow-mono] [--allow-args]
  [--allow-net <policy|any>] [--allow-dns] [--allow-sched]
  [--fullscreen | --allow-fullscreen]
  [--expect-blake3 <hex>]
  [-- <app args>...]
```

`--width` and `--height` are logical pixels, `1..=8192`. `--fuel` defaults to unlimited for a
window and to 10000000 with `--screenshot`. When the app returns, the process
exits with the status it set with `exit_set` (`0..=125`), or 0 if it set none, for a window and
with `--screenshot` alike. Any refusal or error exits 1.

### Loading and grants

* A `.bnr` is verified by the `binaric` library as `binaric bundle run` verifies it: an invalid
  signature is always refused, and `--trust` / `--require-signed` require a verified one
  (`Bundle::enforce_trust`). A `.sexpr` is parsed and checked; `--store` (default `./.binaric`
  if present) resolves its calls. `--trust` and `--require-signed` are refused for a `.sexpr`,
  which carries no signature.
* The shell grants `(cap window)` and nothing else unless `--fs-root <dir>`,
  `--allow-clipboard`, `--allow-trust` / `--trust-dir`, `--allow-mono` (`(cap mono)`, the
  monotonic clock), `--allow-args` (`(cap args)`: the arguments after `--`; without the flag
  arguments after `--` are refused) or a network or scheduler flag (below) is passed. Before
  anything runs it
  refuses, by name, any other entry capability. Effect `crypto` is allowed when the entry
  declares no crypto capability (`key_rng`, `keystore`, or `key:*`): the reachable ops are
  keyless hashes and public-key verifiers. Crypto capabilities stay refused. Effects other
  than `ui`, keyless `crypto`, and `fs` / `clipboard` / `trust` / `clock` (with
  `--allow-mono`) / `io` (with `--allow-args` or an entry
  that takes `(cap exit)`) / `net` (with `--allow-net` or `--allow-dns`) /
  `sched` (with `--allow-sched`) when that grant is present are refused. The entry may take any
  subset of the granted caps, in any order, and no value arguments.
* `(cap exit)` needs no flag: the entry may take at most one. It only sets the process exit
  status. It allows effect `io`, but the entry still gets no `(cap stdin)`, `(cap stdout)`,
  `(cap stderr)` or (without `--allow-args`) `(cap args)`.
* **Network and scheduler**, for `run` and `pack`, all denied by default:
  * `--allow-net <policy|any>` grants `(cap net)` and effect `net`. A policy limits what the app
    reaches, in the runtime's network policy grammar (`host:<name>;ports:<lo>-<hi>`,
    `cidr:<ip>/<prefix>` or `lan`, the last two with an optional `;ports:...`); `any` does not
    limit it. The text may hold only ASCII letters, digits and `. - _ : ; / , *`, at most 128
    characters, with no spaces; any other text, or one that does not parse, is an error.
  * `--allow-dns` grants `(cap dns)` and effect `net`, never `(cap net)`.
  * `--allow-sched` grants `(cap sched)` and effect `sched`: `spawn` and channels. Spawned
    tasks inherit the network policy; the window stays with whoever holds `(cap window)`. The
    app returns only when its tasks have finished, so a task still busy 5 seconds after the
    window closes ends the process with an error.
* **Capability banner.** Built from the verified effects and entry capabilities and printed to
  stderr before the window opens:

  ```
  [binaric-ui] effects=[ui] caps=[window] (no fs, no net, no env, no proc)
  ```

  While the app runs, the title bar, which frames cannot paint, starts with
  `[binaric-ui caps=window]`. A program title follows it, without control characters and cut to
  200 characters.

  With a network or scheduler grant both name it, after `window` in the order `net`, `dns`,
  `sched`, then the others. A limited network grant shows the policy as it was given, an
  unlimited one plain `net`:

  ```
  [binaric-ui] effects=[net sched ui] caps=[window net(lan) sched] (no fs, no env, no proc)
  [binaric-ui caps=window net(lan) sched mono] IP Scanner
  ```

### The launcher

```
binaric-ui open [app.bnr] [--screenshot <out.png>] [--width 680] [--height 640]
binaric-launcher [app.bnr]        # the same, with no console window on Windows
```

What a double-clicked `.bnr` opens. It shows the bundle and runs nothing until the user presses
Run. It has no grants of its own and makes no network requests.

* **Checks.** The signature against the user's trust ring (trusted, unknown signer, unsigned or
  invalid), and the bundle and this version of `binaric-ui` against the advisories already
  cached by `binaric advisory sync`. Without a cache the sheet says they were not checked; it
  also counts cached messages it had to leave out. An invalid signature never runs. A blocking
  advisory, or a cache that cannot be read, has to be acknowledged each time.
* **An entry with `(cap window)`** gets one control per capability it asks for. All start off,
  and Run stays disabled until each is given, since an entry cannot run without a capability it
  takes. The network choices are none, `lan`, one host or range (`example.com`, `10.0.0.0/8`,
  either with `:port`, or a policy as for `--allow-net`) and `any`. An entry that asks for
  nothing beyond its window needs one click.
* **Run** starts `binaric-ui run` in a new process with exactly the flags chosen, and
  `--expect-blake3 <hex>`, which refuses the file if its bytes are no longer those shown. The
  launcher exits with the app's status. If the app is refused or crashes, the sheet returns with
  the reason.
* **Remember** keeps the choices in `<config>/launcher/<core_hash>.json` (or
  `$BINARIC_LAUNCHER_DIR`). They fill in the controls the next time, for exactly that program;
  Run still needs a click.
* **Other entries.** One with capabilities or effects but no window is a command-line app: the
  sheet shows its signature and effects, the `binaric run` command to copy, and, where a
  terminal and `binaric` are found, a button that runs it in one with nothing granted, which
  stays open until Enter. A pure entry is a library function. With several entries the sheet
  opens on the only window app if there is one, and otherwise lists them.

The MSIX package associates `.bnr` with `binaric-launcher.exe`. The `.deb` and `.rpm` packages
install a desktop entry and the MIME type `application/x-binaric-bundle` (`*.bnr`, or the eight
bytes `BINARIC\0` at the start of a file).

### Threads

* winit's event loop owns the main thread and the window. The VM runs on a worker thread with
  `OsHost::with_ui`. They share only:
  * an event queue (mutex and condition variable), main to worker. `poll_event` blocks on it
    for `-1`, does not for `0`, and otherwise waits up to the timeout, then reports
    `NoEvent`. Consecutive pointer moves with the same buttons, resizes and redraw requests
    are merged; beyond 1024 queued events the oldest is dropped.
  * a mailbox holding the newest frame and title, worker to main, with an `EventLoopProxy`
    wake-up. A frame not yet taken is replaced, so a program cannot queue frames.
  * the logical size and scale, updated before `Resized` is queued.
* `measure_text` runs on the worker with its own cosmic-text font system over the same font
  database as the renderer.
* The main thread keeps the last frame and redraws it on expose and resize without involving
  the program.
* **Events.** The program first sees a redraw request; each size or scale change sends
  `Resized` then `RedrawRequested`. Wheel lines are 40 logical pixels. Text input comes from
  key presses (not with Ctrl or Super held, though Ctrl+Alt counts as AltGr) and IME commits.
* **Shutdown.** Closing the window drops it, queues `CloseRequested` and keeps answering it;
  `ui_present` and `ui_set_title` then report `32` `EPIPE`. A program that has not returned 5
  seconds later is killed with its process and exit status 1.

### Rendering

tiny-skia draws into an opaque RGBA8 buffer of the window's device size, shown through
softbuffer. Text is shaped and laid out by cosmic-text in logical pixels and rasterized at the
scale factor, so measurements match the drawing at every scale. A line of text is
`ceil(size_px * 1.2)` tall; wrapping breaks at words, and inside a word too long for the line.
`StrokeRect` strokes inside its rect. `Line` has butt caps, and with an odd `stroke_px` its
coordinates name pixel centers. `Clear` fills the current clip.

Kerning reaches across word edges: each line is shaped as whole runs as well as word by word,
and the glyphs at the edges of words and spaces take their advances from the whole-run
shaping, so `AV AT` measures as HarfBuzz shapes the whole string. Not applied across word
edges: substitutions such as ligatures, kerning across a change of direction or a tab, and,
after a line wraps, the two edge glyphs keep the kerning of their old neighbours.

`DrawImage` scales with bilinear filtering. Below half size on either axis the image is first
reduced by 2x2 area averaging, per axis, until the remaining scale is at least one half, so
fine detail averages instead of aliasing; at half size and above drawing is unchanged. The
reduced copy is cached per image and size, counts toward the 64 MiB image limit, is dropped
when the image changes or is freed, and is never kept at the cost of a load.

**Fonts.** `sans`, `mono` and `bold` are always the embedded DejaVu subsets (see the crate
README), so Latin, Greek and Cyrillic text renders the same everywhere, including in containers
with no fonts. Installed fonts only supply characters those lack.

### Headless screenshots

`--screenshot <out.png>` creates no winit event loop and needs no display. The window is
`--width` x `--height` at scale 1; the last presented frame is written when the app returns.
An app that fails, runs out of fuel or presents nothing is an error and writes no file.

`--events <file.json>` is an array of events, delivered one per poll, whatever the timeout.
Every poll after the last reports close requested. Without `--events` the script is
`redraw_requested`, then `close_requested`.

**Time is scripted.** `(cap mono)` (`--allow-mono`) reads a clock that starts at `0` and moves
only when an event is delivered: by the event's optional `delay_ms`, or, for a `none` event
without one, by the poll's timeout (a wait that timed out; nothing for `-1`). Runs are
therefore repeatable. Effects on different caps are not ordered, so read the clock in a way
that depends on the event (in the next loop iteration, or inside a `gamma` on its kind).

```json
[
  {"kind": "pointer_down", "x": 10, "y": 20, "button": 1},
  {"kind": "key_down", "key": "r"}
]
```

| kind | fields (optional ones with their default) |
| --- | --- |
| `none`, `close_requested` | |
| `resized` | `w`, `h`, `scale_x1000` = 1000; also resizes the screenshot |
| `pointer_move` | `x`, `y`, `buttons` = 0 |
| `pointer_down`, `pointer_up` | `x`, `y`, `button` = 1 |
| `scroll` | `dx_x10` = 0, `dy_x10` = 0, `modifiers` = 0 |
| `key_down` | `key`, `modifiers` = 0, `repeat` = false |
| `key_up` | `key`, `modifiers` = 0 |
| `text_input` | `text`, `modifiers` = 0 |
| `redraw_requested` | `w`, `h` (default: the window size) |
| `fullscreen_changed` | `fullscreen` = false; as if the window system or exit chord switched |

Any event may also have `delay_ms` (a non-negative integer; see above).

**Trace and frames.** With `--screenshot`, `--trace <out.json>` writes a JSON array of what
happened, in order, one object per step, keyed by `op`:

| `op` | fields |
| --- | --- |
| `poll` | `timeout_ms`, `t_ms` (the scripted clock) |
| `event` | the delivered event in script form (`kind` and its fields), `t_ms` |
| `present` | `frame` (1, 2, ...), `w`, `h`, `blake3` of the rendered RGBA pixels; or `errno` |
| `title` | `title` |
| `fullscreen_request` | `enabled`, `errno` if refused |
| `fullscreen_changed` | `fullscreen` |
| `mono` | `t_ms` read |
| `image_load`, `image_create`, `image_free`, `font_load`, `font_free` | sizes, ids, results |

The trace contains no wall-clock time or paths, so the same app, script and flags give the same
bytes. `--frames <dir>` writes every presented frame as `frame_0001.png`, `frame_0002.png`, ...
(the last equals the screenshot). Both are errors without `--screenshot`.
`key` is `Enter`, `Escape`, `Backspace`, `Tab`, `ArrowUp`, `ArrowDown`, `ArrowLeft`,
`ArrowRight`, `PageUp`, `PageDown`, `Home`, `End`, `Insert`, `Delete`, `F1` to `F12`, or a single printable character (`" "` is space). `modifiers` is the bit mask of
section 3. Unknown kinds and fields are errors.

## 9. v0.21b: retained window images

Six contracts, appended after the v0.21a ops. All are `CapLaw::Preserve` on `Cap<Window>` with
effect `ui`. `HASH_FORMAT_VERSION` stays 3.

| op | name | contract | in | out |
| --- | --- | --- | --- | --- |
| 191 | `ui_image_stat` | `binaric.ui.image_stat/1` | window, `bytes` | window, `bool` ok, `i64` w, `i64` h, `i64` format, `i64` color_kind, `i64` err |
| 192 | `ui_image_load` | `binaric.ui.image_load/1` | window, `bytes`, `i64` max_w, `i64` max_h | window, `i64` img_id, `i64` w, `i64` h, `i64` err |
| 193 | `ui_image_create` | `binaric.ui.image_create/1` | window, `i64` w, `i64` h, `i64` rgba | window, `i64` img_id, `i64` err |
| 194 | `ui_image_encode_png` | `binaric.ui.image_encode_png/1` | window, `i64` img_id | window, `bool` ok, `bytes` png, `i64` err |
| 195 | `ui_image_free` | `binaric.ui.image_free/1` | window, `i64` img_id | window, `bool` ok, `i64` err |
| 196 | `ui_image_render` | `binaric.ui.image_render/1` | window, `i64` img_id, `bytes` bui1 | window, `bool` ok, `i64` err |

Image ids are positive and belong to the window. They are not capabilities: any op that holds
the window may name any live id of that window. Ids are not reused after `ui_image_free`.

### Probe and pixels

`ui_image_stat` reads headers only and does not decode pixels. Input longer than 32 MiB is
`EFBIG` (27). An unknown or invalid header returns `(false, 0, 0, 0, 0, 22)`.

| `format` | meaning |
| --- | --- |
| 1 | PNG |
| 2 | JPEG |
| 3 | WebP |
| 0 | error |

| `color_kind` | meaning |
| --- | --- |
| 1 | Gray8 |
| 2 | GrayAlpha8 |
| 3 | Rgb8 |
| 4 | Rgba8 |
| 5 | Indexed / palette |
| 6 | High bit depth (more than 8 bits per channel) |
| 0 | error |

`ui_image_load` decodes PNG, JPEG or WebP. The same 32 MiB input cap applies (`EFBIG`). Before
any pixel buffer is allocated the source is refused with `EFBIG` when either side exceeds 16384
or the product of the sides exceeds 64_000_000. A corrupt image is `EINVAL` (22).

If `max_w > 0` or `max_h > 0`, the image is downscaled proportionally to fit every positive
bound. It is never upscaled. A bound that is not positive is ignored. The stored size is also
fitted inside 4096×4096. Below half size on either axis the shell averages every source pixel
(colors weighted by alpha, so transparent pixels add none); at half size and above it uses a
triangle (bilinear-like) filter. The retained pixmap is premultiplied RGBA8 on the window shell.

`ui_image_create` allocates `w`×`h` with `1 <= w <= 4096` and `1 <= h <= 4096`, filled with
`rgba` (`0xRRGGBBAA`, the low 32 bits). Out-of-range sizes return `(0, 22)`.

### Store caps

A window holds at most 128 live images and at most 64 MiB of retained pixel bytes
(`width * height * 4`, summed). Exceeding the image count returns `img_id = 0` and `ENOMEM`
(12). Exceeding the byte budget returns `img_id = 0` and `ENOBUFS` (105). `ui_image_free`
releases the slot and the bytes immediately. An unknown or already freed id is `(false, 2)`.

### Draw and render

`DrawImage` draws retained image `image_id` into the logical rect `(x, y, w, h)`, scaled to that
rect. `ui_present` and `ui_image_render` both decode the frame first. Then they check every
`DrawImage` id against the window's image table before drawing anything. An unknown id rejects
the whole frame with `(false, 2)` and draws nothing.

`ui_image_render` draws the frame onto image `img_id` at scale 1, using the same renderer as the
window, and keeps the image's existing pixels except where the frame paints. An unknown
`img_id` is `ENOENT` (2). A malformed frame is `EINVAL` (22) or `EFBIG` (27). A `DrawImage`
whose `image_id` equals the image being rendered into is `EINVAL` (22).

`ui_image_encode_png` returns the image as an 8-bit RGBA PNG. An unknown id is
`(false, empty bytes, 2)`.

A host with no window answers the v0.21a `ENOSYS` shapes: image ops return their failure values
and errno 38. Frame validation still happens first, so a malformed `bui1` is 22 or 27 even then.

`RecordingHost` probes all three formats and decodes 8-bit non-interlaced PNG. The window shell
decodes PNG, JPEG and WebP.

### `--fs-root`

`binaric-ui run` stays deny-all beyond `(cap window)` by default. `--fs-root <dir>` is the only
extra grant. The directory must exist. The shell then passes a rooted `FsRoot` to `OsHost`
(`openat2` confinement) and supplies `HostArg::Cap(fs_root)` in the entry parameter slot that
asks for it, beside `(cap window)`. The entry may take `(cap window)` and `(cap fs_root)` in
either order, and may declare effect `fs`. Any other cap, effect or value argument is still
refused.

With the flag the banner names the grant, for example:

```
[binaric-ui] effects=[ui fs] caps=[window fs_root] (no net, no env, no proc)
```

and the title bar starts with `[binaric-ui caps=window fs_root]`. Without the flag the banner
and title are unchanged, and an app that asks for `(cap fs_root)` is refused.

## 10. v0.21c: capability-safe clipboard

Clipboard access is its own linear capability, `(cap clipboard)` (wire 30), and its own effect,
`clipboard` (bit 14). It is not part of `(cap window)`: reading the clipboard can expose secrets.
`HASH_FORMAT_VERSION` stays 3. Both contracts are `CapLaw::Preserve`.

| op | name | contract | in | out |
| --- | --- | --- | --- | --- |
| 197 | `clipboard_get` | `binaric.ui.clipboard_get/1` | clipboard | clipboard, `bool` ok, `str` text, `i64` err |
| 198 | `clipboard_set` | `binaric.ui.clipboard_set/1` | clipboard, `str` | clipboard, `bool` ok, `i64` err |

Text is UTF-8 plain text, at most 1 MiB (`MAX_CLIPBOARD_BYTES` = 1048576).

* `clipboard_set` checks the length before calling the host. Text longer than 1 MiB returns
  `(false, 27)` even when the host has no clipboard.
* `clipboard_get` fails closed with `(false, "", 27)` if the host returns more than 1 MiB.
* An empty clipboard, or one that holds something other than text, returns `(false, "", 2)`.
* A host with no clipboard (`OsHost` without a backend, `binaric-embed`, `binaric-runtime`,
  `binaric run --fs-root`) returns `ENOSYS` (38): get is `(false, "", 38)` and set is
  `(false, 38)`, after the set length check.

`RecordingHost.clipboard` is `None` by default (`ENOENT`). `clipboard_set` stores the text.
`OsHost::with_clipboard` moves the backend with the clipboard cap into a `par` branch,
independently of `Cap<Window>`. The interpreter and the BIRC VM share `eval_clipboard_bedrock`.
`binaric-embed` validates ops 197..=198 and answers `ENOSYS`, with `EFBIG` checked first on set.
Native compilation refuses these ops the same way it refuses window UI. `--profile cnsa-2.0`
does not apply: clipboard is not cryptography.

`binaric-ui run` stays deny-all beyond `(cap window)` unless `--allow-clipboard` is passed.
With the flag the banner and the title name `clipboard`, for example
`[binaric-ui caps=window clipboard]`. The live shell keeps one clipboard handle for the life of
the process. `--screenshot --allow-clipboard` uses an in-memory clipboard, empty (`ENOENT`)
unless `--clipboard <text>` seeds it. Backend `ContentNotAvailable` is `ENOENT` (2); other
backend failures are `EIO` (5).

## 11. Keyless crypto and the read-only trust keyring (v0.22)

A UI app may declare effect `crypto` and call `sha256`, `sha384`, `sha512`, `verify_mldsa87`,
`verify_mldsa87_ctx`, `verify_ed25519`, or `verify_ecdsa_p384` with no extra flag. The banner
lists `crypto`, for example `[binaric-ui] effects=[ui crypto] caps=[window] ...`. An app that
asks for `(cap key_rng)` or `(cap keystore)` is still refused.

`--allow-trust` grants `(cap trust)` loaded from the default user trust directory. A missing
default directory is an empty ring, not an error. `--trust-dir <dir>` implies `--allow-trust`
and fails if `<dir>` does not exist. `--trust <file.bpub.json>` keys are merged into that ring
when trust is granted. The banner and the title name `trust`, for example
`[binaric-ui caps=window trust]`. `--screenshot` accepts the same flags. The ring is read-only:
the app can count, look up, and walk keys, and cannot add or remove one.

## 12. v0.24: loaded fonts, metrics, more keys, fullscreen

Four contracts, all `CapLaw::Preserve` on `Cap<Window>` with effect `ui`. `HASH_FORMAT_VERSION`
stays 3. The key codes added in v0.24 are in section 3. Op 203, the pure `inflate_raw`, is in
`BEDROCK_CONTRACTS.md`.

| op | name | contract | in | out |
| --- | --- | --- | --- | --- |
| 204 | `ui_font_load` | `binaric.ui.font_load/1` | window, `bytes` font, `i64` face_index | window, `i64` font_id, `i64` err |
| 205 | `ui_font_free` | `binaric.ui.font_free/1` | window, `i64` font_id | window, `bool` ok, `i64` err |
| 206 | `ui_font_metrics` | `binaric.ui.font_metrics/1` | window, `i64` font_id, `i64` size_px | window, `bool` ok, `i64` ascent, `i64` descent, `i64` line_height, `i64` underline_y, `i64` underline_px (all times 1000), `i64` err |
| 207 | `ui_set_fullscreen` | `binaric.ui.set_fullscreen/1` | window, `bool` enabled | window, `bool` ok, `i64` err |

### Loaded fonts

`ui_font_load` retains one face of a TrueType, OpenType or collection file. `face_index` picks the
face of a collection and is `0` otherwise. The id works wherever a built-in one does:
`ui_measure_text`, `ui_font_metrics` and `DrawText`.

| errno | when |
| --- | --- |
| 27 `EFBIG` | the file is over 8 MiB |
| 22 `EINVAL` | not a font, a corrupt font, no outlines, or no such face |
| 12 `ENOMEM` | 64 loaded fonts are live, or the ids have run out |
| 105 `ENOBUFS` | the live files would exceed 32 MiB together |

* Ids start at 3, rise to 65535 and are never reused. `ui_font_free` releases the font and its
  bytes at once; `0..=2` is `22`, an id that is not live is `2`.
* **A frame is all or nothing.** `ui_present` and `ui_image_render` check every font (and image) in
  the frame first. One that is not live gives `(false, 2)` and nothing is drawn. A frame already
  accepted keeps its fonts, so freeing one does not change what is on screen.
* **Names mean nothing.** The names inside a file are never read, so a font cannot replace a
  built-in one, or another loaded one, by calling itself `Binaric UI Sans`.
* Characters a loaded font lacks come from the embedded fonts, then installed ones. A loaded font
  never supplies characters to any other font.
* **Italic, bold italic, mono bold** and other styles are not flags on a font: load each face and
  use its id. A variable font is drawn as its default instance, so ship one static instance per
  style.
* Loaded fonts are drawn as plain outlines in the text color. Color and bitmap glyphs are ignored,
  and a font with only those is `22`.
* A file that passes the load checks but breaks while text is laid out is drawn and measured as
  sans. Outlines reaching absurdly far from their origin are not drawn.

### Font metrics

Lengths are thousandths of a logical pixel and never negative. `size_px` outside `1..=512` is
`22`; a font that is not live is `2`; failures return zeros.

* `ascent`: from the DrawText `y` down to the baseline, exactly as drawn. It is always a whole
  number of pixels. To put runs of any font and size on one baseline `b`, draw each at
  `y = b - ascent / 1000`.
* `line_height`: `ceil(size_px * 1.2) * 1000`, the height `ui_measure_text` reports per line.
  `descent` is `line_height - ascent`, so it includes the line's leading.
* `underline_y`: from the DrawText `y` down to the top edge of the underline. `underline_px`: its
  thickness, at least 1000. Fonts without usable values get a tenth of `size_px` below the baseline
  and a twentieth thick.

The metrics are those of the font itself. A line that needs characters from a fallback font may
have its baseline elsewhere.

`RecordingHost` metrics are the same for every font: ascent `size_px * 1000`, line height as above,
the underline `max(1000, size_px * 100)` below the baseline and `max(1000, size_px * 50)` thick. It
checks only a font file's header.

### Fullscreen

An app cannot take over the screen unless the user started it with one of:

* `--fullscreen`: starts borderless fullscreen; the app may switch. Refused with `--screenshot`.
* `--allow-fullscreen`: starts in a window; the app may switch. With `--screenshot` the switch
  succeeds, the size stays, and the app sees the events below.

Without a grant `ui_set_fullscreen(true)` is `13` `EACCES`. `ui_set_fullscreen(false)` always
succeeds. Every change of state, whoever caused it (the app, the exit chord below, or the window
system), sends event `11` fullscreen changed (`a` = 1 fullscreen, 0 windowed), followed by the
usual `Resized` and `RedrawRequested`; `--fullscreen` sends it before the first frame. Headless,
`ui_set_fullscreen` sends the same three events and a scripted `fullscreen_changed` stands for
a change the app did not ask for.

With a grant the banner's and the title's caps list `fullscreen`, and because fullscreen hides the
title bar, the banner gets a second line:

```
[binaric-ui] effects=[ui] caps=[window fullscreen] (no fs, no net, no env, no proc)
[binaric-ui] fullscreen: Alt+F11 or Super+Escape always returns to the window
```

The shell handles those chords itself while fullscreen; the app never sees them. After one,
`ui_set_fullscreen(true)` is `13` until the user next presses a key or button in the window, so an
app cannot jump straight back.

### Hosts without a window

Requests are checked first, as frames are: `22` and `27` for a file over 8 MiB, a negative
`face_index`, freeing a built-in font, or a bad `size_px`; everything else is `38` `ENOSYS`. This
holds for `OsHost` without a backend and `binaric-embed`. Native compilation refuses ops 204..=207 and 209..=211.

## 13. Fractional text and natural font line metrics (v0.25)

Ops `209..=211` and BUI1 opcode `0x0A` are additive; `OP_DRAW_TEXT` (`0x05`) and `ui_font_metrics` (`/1`) are unchanged.

* **BUI1 `0x0A` `DrawTextFx`:** little-endian `x_64: i32`, `y_64: i32`, `max_w_64: i32` (`<= 0` no wrap), `font_id: u16`, `size_64: u16` (`1..=32768`, i.e. `1/64 px` to `512.0 px`, else `22`), `rgba: u32`, `len: u16`, `utf8[len]`. Whole-pixel `size_64` multiples of 64 keep `ceil(size_px * 1.2)` line height; fractional sizes use `size_px * 1.2`. Baselines are not snapped to whole logical pixels. Unloaded or freed `font_id` fails the whole frame with `2`.
* **`ui_measure_text_fx(cap window, font_id, size_64, max_w_64, text str)`** -> `(cap window, width_x1000, height_x1000)`: unrounded layout bounds in thousandths of a logical pixel; bad `font_id`, `size_64` outside `1..=32768`, or text over `65535` bytes returns `(0, 0)`.
* **`ui_text_advances(cap window, font_id, size_64, text str)`** -> `(cap window, ok, bytes, err)`: packed little-endian `i32` advances in thousandths of a logical pixel, one per Unicode scalar, laid out single-line with word-edge kerning. Cumulative rounding matches `ui_measure_text_fx` width on a single line. `size_64` outside `1..=32768` is `22`, more than `65536` scalars is `27`, a font that is not live is `2`.
* **`ui_font_line_metrics(cap window, font_id, size_64)`** -> `(cap window, ok, ascent_x1000, descent_x1000, line_gap_x1000, units_per_em, err)`: reads the face's own OpenType tables scaled to `size_64 / 64` px in thousandths of a logical pixel, using OpenType precedence: (1) `OS/2` typo metrics (`sTypoAscender`, `-sTypoDescender`, `sTypoLineGap`) when `fsSelection & 0x0080` (`USE_TYPO_METRICS`) is set, (2) else non-zero `hhea` (`ascender`, `-descender`, `lineGap`), (3) else non-zero `OS/2` typo metrics, (4) else `OS/2` `usWinAscent` / `usWinDescent` with `line_gap = 0`. Bad `size_64` is `22`; a font that is not live is `2`.
