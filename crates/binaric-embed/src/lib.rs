#![no_std]

#[cfg(any(test, feature = "gzip"))]
extern crate std;

use core::fmt;
use core::str;

pub const BIRC_MAGIC: [u8; 4] = *b"BIRC";
pub const BIRC_VERSION: u8 = 1;
pub const FLAG_SOURCE_MAP: u8 = 1;
pub const FLAG_BYTES_POOL: u8 = 1 << 1;
pub const FLAG_SUM_TYPES: u8 = 1 << 2;
pub const FLAG_PARAM_CAPS: u8 = 1 << 3;

pub const EFFECT_PURE: u64 = 0;
pub const EFFECT_IO: u64 = 1 << 0;
pub const EFFECT_KV: u64 = 1 << 1;
pub const EFFECT_SECRET: u64 = 1 << 2;
pub const EFFECT_CLOCK: u64 = 1 << 3;
pub const EFFECT_HTTP: u64 = 1 << 4;
pub const EFFECT_FS: u64 = 1 << 5;
pub const EFFECT_NET: u64 = 1 << 6;
pub const EFFECT_CRYPTO: u64 = 1 << 7;
/// Bounded peripherals (GPIO, PWM, I2C, ...).
pub const EFFECT_HW: u64 = 1 << 8;
/// Raw hardware (MMIO, port I/O, DMA). Reserved; device policies should deny it.
pub const EFFECT_RAW: u64 = 1 << 9;
/// Channels and tasks (v0.9b).
pub const EFFECT_SCHED: u64 = 1 << 10;
/// Processes (v0.10). This VM validates the ops; its default host returns `ENOSYS`.
pub const EFFECT_PROC: u64 = 1 << 11;
/// Environment (v0.10). This VM validates the op; its default host finds nothing.
pub const EFFECT_ENV: u64 = 1 << 12;
/// Window UI (v0.21a). This VM validates the ops; it has no window.
pub const EFFECT_UI: u64 = 1 << 13;
/// Clipboard (v0.21c). This VM validates the ops; it has no clipboard.
pub const EFFECT_CLIPBOARD: u64 = 1 << 14;
/// Trust keyring (v0.22). This VM validates the ops; it has no trust ring.
pub const EFFECT_TRUST: u64 = 1 << 15;

/// BIRC opcode for v0.7b hardware contracts: `op u8, param u16, in-regs, out-regs`.
pub const OP_PERIPH: u8 = 32;
/// BIRC opcode for v0.9a `par` (structured fork-join); encoding at `validate_par`.
pub const OP_PAR: u8 = 33;
/// BIRC opcode for v0.9b `spawn` (detached task). This VM runs the task inline, to
/// completion, before `spawn` returns (the sequential schedule); see `exec_spawn`.
pub const OP_SPAWN: u8 = 34;
/// BIRC opcode for v0.13 typed channels (`chan_new_t`/`tx_dup_t`/`rx_dup_t`/`chan_send_t`/
/// `chan_recv_t`/`tx_close_t`/`rx_close_t`): `op u8, msg_ty, in-regs, out-regs`. This VM
/// validates the op and answers `ENOSYS` (its default host has no scheduler).
pub const OP_CHAN_TYPED: u8 = 35;
/// Most branches one `par` may have.
pub const PAR_MAX_BRANCHES: usize = 64;
pub const PERIPH_GPIO_SET: u8 = 0;
pub const PERIPH_GPIO_GET: u8 = 1;
pub const PERIPH_PWM_SET: u8 = 2;
pub const PERIPH_I2C_XFER: u8 = 3;
pub const PERIPH_SPI_XFER: u8 = 4;
pub const PERIPH_TONE_PLAY: u8 = 5;
pub const PERIPH_LED_WRITE: u8 = 6;
pub const PERIPH_TOUCH_READ: u8 = 7;
pub const PERIPH_FILL_RECT: u8 = 8;
pub const PERIPH_FILE_READ: u8 = 9;
pub const PERIPH_FILE_WRITE: u8 = 10;
pub const PERIPH_DRAW_TEXT: u8 = 11;
pub const PERIPH_DRAW_TEXT2: u8 = 12;

mod bui_check;
pub use bui_check::bui_frame_errno;
mod font5x7;
pub use font5x7::{glyph, FONT_5X7, GLYPH_ADVANCE, GLYPH_H, GLYPH_W};
mod font_mono;
mod text_px;
pub use text_px::{blend565, text_spans, FontStyle};

/// Longest text `draw_text` accepts, in bytes.
pub const TEXT_MAX_BYTES: usize = 255;
/// Text cell height at scale 1: the 7-row glyph plus one row of spacing.
pub const TEXT_CELL_H: i64 = 8;

/// How `draw_text` paints: `scale` 1..=8 (pixels per font pixel), RGB565 `fg`, and `bg` as
/// RGB565 or `-1` for transparent (only the glyphs' pixels are drawn).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TextStyle {
    pub scale: i64,
    pub fg: i64,
    pub bg: i64,
}

impl TextStyle {
    pub fn is_valid(&self) -> bool {
        (1..=8).contains(&self.scale)
            && (0..=0xFFFF).contains(&self.fg)
            && (-1..=0xFFFF).contains(&self.bg)
    }
}

/// Rasterizes `text` at `(x, y)` into horizontal runs `paint(x, y, w, h, colour)`, left to
/// right, top to bottom. Each character is a `GLYPH_ADVANCE` x `TEXT_CELL_H` cell (scaled):
/// the 5x7 glyph, then one column and one row of background. Characters outside printable
/// ASCII draw as `?`. Every engine and host paints with this, so pixels agree everywhere.
pub fn text_runs(
    text: &str,
    x: i64,
    y: i64,
    style: TextStyle,
    mut paint: impl FnMut(i64, i64, i64, i64, u16),
) {
    let s = style.scale;
    let fg = style.fg as u16;
    let bg = (style.bg >= 0).then_some(style.bg as u16);
    for (i, ch) in text.chars().enumerate() {
        let g = glyph(if ch.is_ascii() { ch as u8 } else { b'?' });
        let cx = x.saturating_add((i as i64).saturating_mul(GLYPH_ADVANCE * s));
        for row in 0..TEXT_CELL_H {
            let bits = if row < GLYPH_H { g[row as usize] } else { 0 };
            let mut col = 0;
            while col < GLYPH_ADVANCE {
                let on = col < GLYPH_W && bits & (0x10 >> col) != 0;
                let start = col;
                while col < GLYPH_ADVANCE && (col < GLYPH_W && bits & (0x10 >> col) != 0) == on {
                    col += 1;
                }
                let colour = if on { Some(fg) } else { bg };
                if let Some(c) = colour {
                    paint(
                        cx + start * s,
                        y.saturating_add(row * s),
                        (col - start) * s,
                        s,
                        c,
                    );
                }
            }
        }
    }
}
/// `errno` returned when a request is malformed (e.g. negative read length).
pub const ERRNO_EINVAL: i64 = 22;
pub const ERRNO_ENOENT: i64 = 2;
pub const ERRNO_EIO: i64 = 5;
pub const ERRNO_EFBIG: i64 = 27;
pub const ERRNO_ENOSPC: i64 = 28;

/// File names inside a `Cap<Dir(n)>`: FAT 8.3 short names (1-8 chars, optional `.` and 1-3
/// chars; `A-Z`, `0-9`, `_`, `-`, either case). No separators, so a name can never leave the
/// granted directory. Every engine checks this before calling the host.
pub fn is_short_name(name: &str) -> bool {
    let ok = |part: &str, max: usize| {
        !part.is_empty()
            && part.len() <= max
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    };
    match name.split_once('.') {
        Some((base, ext)) => ok(base, 8) && ok(ext, 3),
        None => ok(name, 8),
    }
}

pub const MAX_INSTRS: usize = 512;
pub const MAX_STRS: usize = 32;
pub const MAX_BYTES: usize = 32;
/// Call targets one image may name. The `wide-calls` feature doubles this and the next two: UI
/// toolkits pass a buffer, a clip rect, a box and colours to every cell. It makes an `XipImage`
/// about 2 KB larger.
pub const MAX_CALLS: usize = if cfg!(feature = "wide-calls") { 16 } else { 8 };
pub const MAX_ARGS: usize = 16;
pub const MAX_CALL_ARGS: usize = if cfg!(feature = "wide-calls") { 16 } else { 8 };
pub const MAX_CALL_DEPTH: usize = if cfg!(feature = "wide-calls") { 16 } else { 8 };
pub const MAX_SUMS: usize = 16;
pub const MAX_SUM_VARIANTS: usize = 4;
pub const MAX_SUM_FIELDS: usize = 4;
pub const MAX_SUM_POOL: usize = 64;
pub const MAX_OUTPUT_SUM_POOL: usize = 16;
/// Live capability tokens one run may hold at once (the token ledger's size).
pub const MAX_LIVE_TOKENS: usize = MAX_ARGS * 2;
/// v0.14 tasks the VM holds at once, the root included. `Spawn` past it answers `EAGAIN`.
pub const MAX_TASKS: usize = 8;
/// v0.14 `Bytes` channels open at once (a channel lives until both its ends are all closed).
pub const MAX_CHANNELS: usize = 8;
/// v0.14 queued messages, all channels together. A send past it answers `ENOBUFS`.
pub const MAX_QUEUED_MSGS: usize = 16;
/// v0.14 queued-bytes budget, all channels together. A send past it answers `ENOBUFS`.
pub const CHAN_QUEUE_BYTES: usize = 512;
/// v0.14 pending `chan_send_after` timers (the due-time heap's size).
pub const MAX_TIMERS: usize = 8;
/// v0.14 phase 3: most live event watchers (`gpio_watch_t`, `touch_watch_t`, `stdin_watch_t`)
/// at once. A pending `chan_send_after_t` timer takes a `MAX_TIMERS` slot instead.
pub const MAX_WATCHERS: usize = 8;
/// Longest chunk of input one [`DeviceEvent::Stdin`] carries; a longer read arrives as several
/// events, in order. 32 keeps the event a small `Copy` value and a message well under the
/// queue budget.
pub const STDIN_EVENT_BYTES: usize = 32;
/// Events one drain of `EmbedHost::poll_event` takes before the scheduler goes on (a host that
/// always has one more cannot starve the tasks).
const MAX_EVENTS_PER_POLL: usize = 64;

/// One event a device host reports through [`EmbedHost::poll_event`] (v0.14 phase 3). The VM
/// routes it to every watcher of its source as one arm-`k` typed message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceEvent {
    /// `pin` changed to `level` (true = high) at `mono_ns` on the host's monotonic clock.
    Gpio { pin: u16, level: bool, mono_ns: i64 },
    /// A touch event on `panel`: `count` points down, the first at `(x, y)`.
    Touch {
        panel: u16,
        count: i64,
        x: i64,
        y: i64,
    },
    /// `len` (at most [`STDIN_EVENT_BYTES`]) bytes of console input in `data[..len]`.
    Stdin {
        len: u8,
        data: [u8; STDIN_EVENT_BYTES],
    },
}

/// v0.14 longest message a timer can hold; `chan_send_after` with more answers `ENOBUFS`.
pub const TIMER_MSG_BYTES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlg {
    MlDsa87,
    Ed25519,
    Aes256Gcm,
    HmacSha256,
    /// v0.19a.
    HmacSha384,
    /// v0.19a.
    HmacSha512,
    /// v0.19a.
    MlKem1024,
    /// v0.19a.
    KdfSecret,
    /// v0.20a.
    EcdsaP384,
}

/// v0.11: the kind of cap a carrying channel moves; the discriminant is its index in wire
/// order (BIRC ops 67-102 are `67 + 6 * kind + op`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Carry {
    Conn,
    Listener,
    File,
    Child,
    Tx,
    Rx,
}

impl Carry {
    pub const ALL: [Carry; 6] = [
        Carry::Conn,
        Carry::Listener,
        Carry::File,
        Carry::Child,
        Carry::Tx,
        Carry::Rx,
    ];

    /// From the carried cap's simple wire code (the family 11/12 `param`).
    pub const fn from_wire_code(code: u16) -> Option<Self> {
        match code {
            14 => Some(Carry::Conn),
            15 => Some(Carry::Listener),
            10 => Some(Carry::File),
            26 => Some(Carry::Child),
            22 => Some(Carry::Tx),
            23 => Some(Carry::Rx),
            _ => None,
        }
    }

    /// The carried cap.
    pub const fn resource(self) -> ResourceId {
        match self {
            Carry::Conn => ResourceId::Conn,
            Carry::Listener => ResourceId::Listener,
            Carry::File => ResourceId::File,
            Carry::Child => ResourceId::Child,
            Carry::Tx => ResourceId::Tx,
            Carry::Rx => ResourceId::Rx,
        }
    }
}

/// BIRC bedrock op of v0.11 `chan_send_after`.
pub const OP_CHAN_SEND_AFTER: u8 = 66;
/// First v0.11 carrying op: `67 + 6 * kind + op`, ops `chan_new`, `tx_dup`, `chan_send`,
/// `chan_recv`, `tx_close`, `rx_close`. This VM validates them; they answer `ENOSYS`.
pub const OP_CHAN_CARRY_BASE: u8 = 67;
/// v0.12 `rx_dup`: the receiver-side mirror of `tx_dup`, minting a second receiver on a queue.
pub const OP_RX_DUP: u8 = 103;
/// v0.12 carrying `rx_dup_F` ops: `104 + kind` in `Carry::ALL` order.
pub const OP_RX_DUP_CARRY_BASE: u8 = 104;
/// Last v0.12 carrying `rx_dup_F` op (inclusive).
pub const OP_RX_DUP_CARRY_LAST: u8 = 109;
/// v0.15 total destructors (`*_close/2`, `key_destroy_*/2`): `110 + index`, 27 ops. Each is
/// `(Cap<C>) -> (Bool ok, I64 err)`; the cap is gone on every path.
pub const OP_TOTAL_CLOSE_BASE: u8 = 110;
/// Last v0.15 total destructor op (inclusive).
pub const OP_TOTAL_CLOSE_LAST: u8 = 136;
/// v0.16 `fs_stat/2`: `(Cap<FsRoot>, Bytes) -> (Cap<FsRoot>, Bool, I64 size, I64 kind, I64
/// mtime_ms, I64 err)`.
pub const OP_FS_STAT_V2: u8 = 137;
/// v0.16 `conn_peer_addr`: `(Cap<Conn>) -> (Cap<Conn>, Bool, Bytes ip, I64 port, I64 err)`.
pub const OP_CONN_PEER_ADDR: u8 = 138;
/// v0.16 pure `gzip_compress`: `(Bytes, I64 level) -> (Bool, Bytes, I64 err)`.
pub const OP_GZIP_COMPRESS: u8 = 139;
/// v0.16 pure `gzip_decompress`: `(Bytes, I64 max_out) -> (Bool, Bytes, I64 err)`. Ops
/// 137-140 always decode; without the `gzip` feature the two gzip ops answer `ENOSYS` (38).
pub const OP_GZIP_DECOMPRESS: u8 = 140;
/// v0.17 `conn_set_timeouts`: `(Cap<Conn>, I64 read_ms, I64 write_ms) -> (Cap<Conn>, Bool, I64 err)`.
pub const OP_CONN_SET_TIMEOUTS: u8 = 141;
/// v0.18 `args_count`: `(Cap<Args>) -> (Cap<Args>, I64 count)`.
pub const OP_ARGS_COUNT: u8 = 142;
/// v0.18 `args_get`: `(Cap<Args>, I64 idx) -> (Cap<Args>, Bool found, Bytes value)`.
pub const OP_ARGS_GET: u8 = 143;
/// v0.19a CNSA 2.0 primitives, ops `144..=162` (`sha384` .. `hkdf_sha384_derive_kdf_secret`).
/// This VM validates them all (arity, effect, sum shapes). `sha384`/`sha512` go to the host
/// (default: unsupported); every keyed op answers `ENOSYS` (38) with the right output shape and
/// never holds key material.
pub const OP_V019A_FIRST: u8 = 144;
/// Last v0.19a op (inclusive).
pub const OP_V019A_LAST: u8 = 162;
/// v0.19b `key_open_<alg>` (`163..=170`, `KeyAlg` order) and `key_release_<alg>/2`
/// (`171..=178`). This VM validates them (arity, effect, sum shapes); `key_open_*` answers
/// `ENOSYS` (38) with the cap handed back and `key_release_*` frees the cap and returns
/// `(false, ENOSYS)`. It never holds key material.
pub const OP_V019B_FIRST: u8 = 163;
/// Last v0.19b op (inclusive).
pub const OP_V019B_LAST: u8 = 178;
/// v0.20a ECDSA P-384 and sealed-key TLS, ops `179..=185` (`keygen_ecdsa_p384`,
/// `sign_ecdsa_p384`, `verify_ecdsa_p384`, `key_destroy_ecdsa_p384/2`, `key_open_ecdsa_p384`,
/// `key_release_ecdsa_p384/2`, `tls_accept_with_key`). This VM validates them (arity, effect,
/// sum shapes) and answers `ENOSYS` (38) with the right output shape at run time; it never
/// holds key material and never signs.
pub const OP_V020A_FIRST: u8 = 179;
/// Last v0.20a op (inclusive).
pub const OP_V020A_LAST: u8 = 185;
/// v0.21a window UI, ops `186..=190` (`ui_size`, `ui_set_title`, `ui_measure_text`,
/// `ui_present`, `ui_poll_event`). This VM has no window: it validates them (arity, effect,
/// input types, and the frame itself in `ui_present`) and answers `ENOSYS` (38) where the contract has an errno, zeros where it does
/// not, and `CloseRequested` to every poll. The window cap is always handed back.
pub const OP_UI_SIZE: u8 = 186;
pub const OP_UI_SET_TITLE: u8 = 187;
pub const OP_UI_MEASURE_TEXT: u8 = 188;
pub const OP_UI_PRESENT: u8 = 189;
pub const OP_UI_POLL_EVENT: u8 = 190;
/// v0.21b retained images, ops `191..=196`. This VM has no window: it validates them and
/// answers `ENOSYS` (38) with the contract's failure shape. The window cap is handed back.
pub const OP_UI_IMAGE_STAT: u8 = 191;
pub const OP_UI_IMAGE_LOAD: u8 = 192;
pub const OP_UI_IMAGE_CREATE: u8 = 193;
pub const OP_UI_IMAGE_ENCODE_PNG: u8 = 194;
pub const OP_UI_IMAGE_FREE: u8 = 195;
pub const OP_UI_IMAGE_RENDER: u8 = 196;
/// v0.21c clipboard, ops `197..=198`. This VM has no clipboard: it validates them and answers
/// `ENOSYS` (38). `clipboard_set` checks the 1 MiB limit first and answers `EFBIG` (27).
pub const OP_CLIPBOARD_GET: u8 = 197;
pub const OP_CLIPBOARD_SET: u8 = 198;
/// v0.22 ML-DSA-87 verify with a caller context. Without `ota-mldsa87` this answers `false`.
pub const OP_VERIFY_MLDSA87_CTX: u8 = 199;
/// v0.22 read-only trust keyring. This VM has no ring: count is 0 and lookups answer `ENOSYS`,
/// except `trust_lookup` checks the 32-byte digest first and answers `EINVAL`.
pub const OP_TRUST_COUNT: u8 = 200;
pub const OP_TRUST_LOOKUP: u8 = 201;
pub const OP_TRUST_AT: u8 = 202;
/// v0.24 pure `inflate_raw`: `(Bytes, I64 max_out) -> (Bool, Bytes, I64 err)`. As the gzip ops,
/// it always decodes and answers `ENOSYS` (38) without the `gzip` feature.
pub const OP_INFLATE_RAW: u8 = 203;
/// v0.24 window fonts and fullscreen, ops `204..=207`. This VM has no window: it validates them,
/// then answers `ENOSYS` (38) with the contract's failure shape. Errors that need no window come
/// first, as on every host: `EINVAL` for a negative face index, a built-in font in
/// `ui_font_free` or a size outside `1..=512`, and `EFBIG` for a font file over 8 MiB.
pub const OP_UI_FONT_LOAD: u8 = 204;
pub const OP_UI_FONT_FREE: u8 = 205;
pub const OP_UI_FONT_METRICS: u8 = 206;
pub const OP_UI_SET_FULLSCREEN: u8 = 207;
/// v0.25 pure IEEE 802.3 CRC-32: `(Bytes) -> (I64)`.
pub const OP_CRC32: u8 = 208;
/// v0.25 fractional UI text and natural font line metrics, ops `209..=211` (hostless: validate
/// first, then answer `ENOSYS` / `(0, 0)`).
pub const OP_UI_MEASURE_TEXT_FX: u8 = 209;
pub const OP_UI_TEXT_ADVANCES: u8 = 210;
pub const OP_UI_FONT_LINE_METRICS: u8 = 211;
/// v0.26 `conn_set_deadline`: `(Cap<Conn>, I64 ms) -> (Cap<Conn>, Bool, I64 err)`.
pub const OP_CONN_SET_DEADLINE: u8 = 212;
/// v0.26 `net_connect_timeout`: `(Cap<Net>, Bytes host, I64 port, I64 timeout_ms) ->
/// (Cap<Net>, Sum[(Cap<Conn>), (I64)])`. This VM checks the arguments and answers `ENOSYS`.
pub const OP_NET_CONNECT_TIMEOUT: u8 = 213;
/// v0.26 `net_scoped_connect_timeout`: the same from a `Cap<NetScoped>`.
pub const OP_NET_SCOPED_CONNECT_TIMEOUT: u8 = 214;
/// v0.27 `chan_try_recv`: `(Cap<Rx>) -> (Cap<Rx>, Bool, Bytes, I64 err)`. Never parks the task:
/// an empty queue with a live sender is `EAGAIN`. Tasks here are cooperative, so a loop of
/// these does not let another task run; only a waiting `chan_recv` does.
pub const OP_CHAN_TRY_RECV: u8 = 215;
/// v0.27 `exit_set`: `(Cap<Exit>, I64 code) -> (Cap<Exit>, Bool, I64 err)`.
pub const OP_EXIT_SET: u8 = 216;
/// v0.30 `blake3`: `(Bytes) -> (Bytes)`, the 32-byte unkeyed digest. Pure.
pub const OP_BLAKE3: u8 = 217;
/// v0.30 `sign_mldsa87_ctx`: `(Cap<Key>, Bytes msg, Bytes ctx) -> (Cap<Key>, Bool, Bytes sig,
/// I64 err)`. This VM and the three ops below check their arguments, then answer `ENOSYS`.
pub const OP_SIGN_MLDSA87_CTX: u8 = 218;
/// v0.30 `fs_lock`: `(Cap<File>, I64 mode) -> (Cap<File>, Bool, I64 err)`.
pub const OP_FS_LOCK: u8 = 219;
/// v0.30 `fs_sync_dir`: `(Cap<FsRoot>, Bytes path) -> (Cap<FsRoot>, Bool, I64 err)`.
pub const OP_FS_SYNC_DIR: u8 = 220;
/// v0.30 `conn_shutdown`: `(Cap<Conn>, I64 how) -> (Cap<Conn>, Bool, I64 err)`.
pub const OP_CONN_SHUTDOWN: u8 = 221;
/// v0.34 `chan_send_wait`: `(Cap<Tx>, Bytes msg) -> (Cap<Tx>, Bool, I64 err)`.
pub const OP_CHAN_SEND_WAIT: u8 = 222;
/// v0.34 `net_ping`: `(Cap<Net>, Bytes host, I64 timeout_ms) -> (Cap<Net>, Bool, I64 rtt_us, I64 err)`.
/// This VM checks the arguments and answers `ENOSYS`.
pub const OP_NET_PING: u8 = 223;
/// v0.34 `net_scoped_ping`: the same from a `Cap<NetScoped>`.
pub const OP_NET_SCOPED_PING: u8 = 224;
/// Largest status `exit_set` accepts.
pub const MAX_EXIT_CODE: i64 = 125;
/// Largest `DrawTextFx` / `ui_measure_text_fx` font size in 1/64 px (`512.0 px`).
pub const MAX_FONT_SIZE_FX: i64 = 512 * 64;
/// Most Unicode scalars accepted by `ui_text_advances`.
pub const MAX_TEXT_ADVANCES_CHARS: usize = 65_536;
/// Largest font file `ui_font_load` accepts, in bytes.
pub const MAX_FONT_INPUT: usize = 8 * 1024 * 1024;
/// Longest clipboard text accepted by `clipboard_set`, in bytes.
pub const MAX_CLIPBOARD_BYTES: usize = 1_048_576;
/// v0.13 typed channel sending end `Cap<Tx:T>`; the payload is a full message `Type`.
pub const CAP_FAMILY_TX_T: u8 = 13;
/// v0.13 typed channel receiving end `Cap<Rx:T>`; the payload is a full message `Type`.
pub const CAP_FAMILY_RX_T: u8 = 14;
const ERRNO_EBADF: i64 = 9;
const ERRNO_ENOSYS: i64 = 38;
const ERRNO_EAGAIN: i64 = 11;
const ERRNO_EBUSY: i64 = 16;
const ERRNO_EPIPE: i64 = 32;
const ERRNO_EDEADLK: i64 = 35;
const ERRNO_ENOBUFS: i64 = 105;

/// Number of distinct message types a validated image may intern in its type arena (v0.13).
/// The compiler interns every typed-cap payload (and the message type of each typed-channel
/// op) into a bounded, topologically-ordered table so `no_std` can name them by index.
pub const MAX_TYPES: usize = 32;

/// Index of a message `Type` inside an image's [`TypeArena`]. v0.13 typed channel ends
/// (`Cap<Tx:T>` / `Cap<Rx:T>`) name their payload by this index instead of inlining the type,
/// which keeps `ResourceId` small on `no_std` (still 2 bytes: the existing `TxOf`/`RxOf`
/// carrying ends already use a `Carry` index the same way).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypeIdx(pub u8);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceId {
    Stdout,
    Kv,
    Secret,
    Clock,
    Http,
    Mono,
    Stdin,
    Stderr,
    Log,
    FsRoot,
    File,
    Dns,
    Net,
    NetScoped,
    Conn,
    Listener,
    PublicRng,
    KeyRng,
    NonceCounter,
    /// May submit updates to `ota_apply` (HW tier).
    Ota,
    /// A TLS session layered over a `Conn` (v0.8b; simple wire code 20).
    Tls,
    /// Authority to create channels and spawn tasks (v0.9b; simple wire code 21).
    Sched,
    /// Sending end of a channel (v0.9b; simple wire code 22).
    Tx,
    /// Receiving end of a channel (v0.9b; simple wire code 23).
    Rx,
    /// Read-only environment snapshot (v0.10; simple wire code 24).
    Env,
    /// Authority to start processes (v0.10; simple wire code 25).
    Proc,
    /// One running child process (v0.10; simple wire code 26).
    Child,
    /// Read-only program arguments (v0.18; simple wire code 27).
    Args,
    /// Host-configured named key slots (v0.19b; simple wire code 28).
    KeyStore,
    /// The host's one window (v0.21a; simple wire code 29). This VM has none.
    Window,
    /// Host clipboard plain text (v0.21c; simple wire code 30). This VM has none.
    Clipboard,
    /// Read-only trust keyring (v0.22; simple wire code 31). This VM has none.
    Trust,
    /// The program's exit status (v0.27; simple wire code 32).
    Exit,
    Key(KeyAlg),
    /// One GPIO pin (HW tier). `u8` on purpose: it keeps `ResourceId` at 2 bytes and
    /// `ValType` small, which is most of the VM's RV32 stack. The wire `param` is `u16`;
    /// images naming a pin >= 256 are rejected (no target MCU has that many GPIOs).
    Pin(u8),
    /// One PWM channel (HW tier).
    Pwm(u8),
    /// One I2C bus (HW tier).
    I2c(u8),
    /// One SPI device slot (HW tier).
    Spi(u8),
    /// One audio output (HW tier).
    Audio(u8),
    /// One addressable-LED strip (HW tier).
    Led(u8),
    /// One touch controller (HW tier, input).
    Touch(u8),
    /// One display panel (HW tier, output).
    Display(u8),
    /// One directory of host storage (e.g. a folder on an SD card), files by 8.3 name.
    Dir(u8),
    /// Sending end of a carrying channel (v0.11; family 11, `param` = carried simple code).
    TxOf(Carry),
    /// Receiving end of a carrying channel (v0.11; family 12).
    RxOf(Carry),
    /// Sending end of a typed channel (v0.13; family 13, payload is a full message `Type`).
    TxT(TypeIdx),
    /// Receiving end of a typed channel (v0.13; family 14).
    RxT(TypeIdx),
}

impl ResourceId {
    pub const fn from_simple_wire(code: u8) -> Result<Self, EmbedError> {
        match code {
            0 => Ok(Self::Stdout),
            1 => Ok(Self::Kv),
            2 => Ok(Self::Secret),
            3 => Ok(Self::Clock),
            4 => Ok(Self::Http),
            5 => Ok(Self::Mono),
            6 => Ok(Self::Stdin),
            7 => Ok(Self::Stderr),
            8 => Ok(Self::Log),
            9 => Ok(Self::FsRoot),
            10 => Ok(Self::File),
            11 => Ok(Self::Dns),
            12 => Ok(Self::Net),
            13 => Ok(Self::NetScoped),
            14 => Ok(Self::Conn),
            15 => Ok(Self::Listener),
            16 => Ok(Self::PublicRng),
            17 => Ok(Self::KeyRng),
            18 => Ok(Self::NonceCounter),
            19 => Ok(Self::Ota),
            20 => Ok(Self::Tls),
            21 => Ok(Self::Sched),
            22 => Ok(Self::Tx),
            23 => Ok(Self::Rx),
            24 => Ok(Self::Env),
            25 => Ok(Self::Proc),
            26 => Ok(Self::Child),
            27 => Ok(Self::Args),
            28 => Ok(Self::KeyStore),
            29 => Ok(Self::Window),
            30 => Ok(Self::Clipboard),
            31 => Ok(Self::Trust),
            32 => Ok(Self::Exit),
            r => Err(EmbedError::BadResourceId(r)),
        }
    }

    pub const fn from_param_wire(family: u8, param: u16) -> Result<Self, EmbedError> {
        match (family, param) {
            (1, 0) => Ok(Self::Key(KeyAlg::MlDsa87)),
            (1, 1) => Ok(Self::Key(KeyAlg::Ed25519)),
            (1, 2) => Ok(Self::Key(KeyAlg::Aes256Gcm)),
            (1, 3) => Ok(Self::Key(KeyAlg::HmacSha256)),
            (1, 4) => Ok(Self::Key(KeyAlg::HmacSha384)),
            (1, 5) => Ok(Self::Key(KeyAlg::HmacSha512)),
            (1, 6) => Ok(Self::Key(KeyAlg::MlKem1024)),
            (1, 7) => Ok(Self::Key(KeyAlg::KdfSecret)),
            (1, 8) => Ok(Self::Key(KeyAlg::EcdsaP384)),
            (2, n) if n <= u8::MAX as u16 => Ok(Self::Pin(n as u8)),
            (3, n) if n <= u8::MAX as u16 => Ok(Self::Pwm(n as u8)),
            (4, n) if n <= u8::MAX as u16 => Ok(Self::I2c(n as u8)),
            (5, n) if n <= u8::MAX as u16 => Ok(Self::Spi(n as u8)),
            (6, n) if n <= u8::MAX as u16 => Ok(Self::Audio(n as u8)),
            (7, n) if n <= u8::MAX as u16 => Ok(Self::Led(n as u8)),
            (8, n) if n <= u8::MAX as u16 => Ok(Self::Touch(n as u8)),
            (9, n) if n <= u8::MAX as u16 => Ok(Self::Display(n as u8)),
            (10, n) if n <= u8::MAX as u16 => Ok(Self::Dir(n as u8)),
            (11 | 12, n) => match Carry::from_wire_code(n) {
                Some(c) if family == 11 => Ok(Self::TxOf(c)),
                Some(c) => Ok(Self::RxOf(c)),
                None => Err(EmbedError::BadParamResource(family, param)),
            },
            _ => Err(EmbedError::BadParamResource(family, param)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValType {
    I64,
    Bool,
    Str,
    Cap(ResourceId),
    Bytes,
    Sum(u8),
    /// Linear mutable byte buffer (v0.8a); lives in the arena, mutated in place.
    Buf,
}

/// Largest `Buf`; `buf_new` refuses anything longer (same as the host engines).
pub const BUF_MAX_LEN: i64 = 65535;

/// Bounded, deduplicated table of message types (v0.13). Typed-cap payloads are interned in
/// topological order (a typed cap's payload always precedes the cap itself, because the wire
/// encoding nests the payload *inside* the cap), so a typed-cap index always points strictly
/// backwards and structural recursion terminates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypeArena {
    nodes: [ValType; MAX_TYPES],
    len: u8,
}

impl TypeArena {
    pub const fn new() -> Self {
        Self {
            nodes: [ValType::I64; MAX_TYPES],
            len: 0,
        }
    }

    pub const fn len(&self) -> u8 {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn get(&self, idx: TypeIdx) -> Option<ValType> {
        if (idx.0 as usize) < self.len as usize {
            Some(self.nodes[idx.0 as usize])
        } else {
            None
        }
    }

    /// First index whose node is structurally equal to `ty` (same arena). Typed caps are
    /// compared by resolving their payload indices, so two caps over structurally-equal
    /// payloads dedup to one entry.
    pub fn find(&self, ty: ValType) -> Option<TypeIdx> {
        for i in 0..self.len {
            let idx = TypeIdx(i);
            if val_type_eq_same(self, ty, self.nodes[i as usize]) {
                return Some(idx);
            }
        }
        None
    }

    /// Interns `ty`, returning its existing index if an equal node is already present.
    pub fn intern(&mut self, ty: ValType) -> Result<TypeIdx, EmbedError> {
        if let Some(idx) = self.find(ty) {
            return Ok(idx);
        }
        if self.len as usize >= MAX_TYPES {
            return Err(EmbedError::CapacityExceeded("type_arena"));
        }
        let idx = TypeIdx(self.len);
        self.nodes[self.len as usize] = ty;
        self.len += 1;
        Ok(idx)
    }
}

impl Default for TypeArena {
    fn default() -> Self {
        Self::new()
    }
}

/// Structural equality of two types within the same arena: typed caps (`TxT`/`RxT`) are
/// compared by resolving their payload indices and recursing, rather than by index equality.
fn val_type_eq_same(arena: &TypeArena, a: ValType, b: ValType) -> bool {
    match (a, b) {
        (ValType::I64, ValType::I64)
        | (ValType::Bool, ValType::Bool)
        | (ValType::Str, ValType::Str)
        | (ValType::Bytes, ValType::Bytes)
        | (ValType::Buf, ValType::Buf) => true,
        (ValType::Cap(ra), ValType::Cap(rb)) => resource_eq_same(arena, ra, rb),
        (ValType::Sum(ia), ValType::Sum(ib)) => ia == ib,
        _ => false,
    }
}

fn resource_eq_same(arena: &TypeArena, a: ResourceId, b: ResourceId) -> bool {
    match (a, b) {
        (ResourceId::TxT(x), ResourceId::TxT(y)) => type_idx_eq_same(arena, x, y),
        (ResourceId::RxT(x), ResourceId::RxT(y)) => type_idx_eq_same(arena, x, y),
        _ => a == b,
    }
}

fn type_idx_eq_same(arena: &TypeArena, x: TypeIdx, y: TypeIdx) -> bool {
    if x == y {
        return true;
    }
    match (arena.get(x), arena.get(y)) {
        (Some(a), Some(b)) => val_type_eq_same(arena, a, b),
        _ => false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PrimOpTag {
    Add = 0,
    Sub = 1,
    Mul = 2,
    BitAnd = 3,
    Eq = 4,
    Lt = 5,
    StrEq = 6,
    StrConcat = 7,
    I64ToStr = 8,
    Not = 9,
    And = 10,
    Or = 11,
    BytesLen = 12,
    BytesEq = 13,
    BytesConcat = 14,
    BytesAt = 15,
    BytesSlice = 16,
    BytesOfU8 = 17,
    StrAsBytes = 18,
    StrFromBytes = 19,
    BitOr = 20,
    BitXor = 21,
    BitNot = 22,
    Shl = 23,
    ShrU = 24,
    ShrS = 25,
    BufNew = 26,
    BufOfBytes = 27,
    BufLen = 28,
    BufGet = 29,
    BufSet = 30,
    BufWrite = 31,
    BufRead = 32,
    BufFreeze = 33,
    DivS = 34,
    RemS = 35,
    DivU = 36,
    RemU = 37,
    LtU = 38,
    Rotl = 39,
    Rotr = 40,
    Clz = 41,
    Ctz = 42,
    Popcnt = 43,
    BytesFind = 44,
    BytesFindAny = 45,
    BytesU16Le = 46,
    BytesU32Le = 47,
    BytesU64Le = 48,
    BytesOfU16Le = 49,
    BytesOfU32Le = 50,
    BytesOfU64Le = 51,
    BufSetU16Le = 52,
    BufSetU32Le = 53,
    BufSetU64Le = 54,
}

impl PrimOpTag {
    fn from_u8(b: u8) -> Result<Self, EmbedError> {
        match b {
            0 => Ok(Self::Add),
            1 => Ok(Self::Sub),
            2 => Ok(Self::Mul),
            3 => Ok(Self::BitAnd),
            4 => Ok(Self::Eq),
            5 => Ok(Self::Lt),
            6 => Ok(Self::StrEq),
            7 => Ok(Self::StrConcat),
            8 => Ok(Self::I64ToStr),
            9 => Ok(Self::Not),
            10 => Ok(Self::And),
            11 => Ok(Self::Or),
            12 => Ok(Self::BytesLen),
            13 => Ok(Self::BytesEq),
            14 => Ok(Self::BytesConcat),
            15 => Ok(Self::BytesAt),
            16 => Ok(Self::BytesSlice),
            17 => Ok(Self::BytesOfU8),
            18 => Ok(Self::StrAsBytes),
            19 => Ok(Self::StrFromBytes),
            20 => Ok(Self::BitOr),
            21 => Ok(Self::BitXor),
            22 => Ok(Self::BitNot),
            23 => Ok(Self::Shl),
            24 => Ok(Self::ShrU),
            25 => Ok(Self::ShrS),
            26 => Ok(Self::BufNew),
            27 => Ok(Self::BufOfBytes),
            28 => Ok(Self::BufLen),
            29 => Ok(Self::BufGet),
            30 => Ok(Self::BufSet),
            31 => Ok(Self::BufWrite),
            32 => Ok(Self::BufRead),
            33 => Ok(Self::BufFreeze),
            34 => Ok(Self::DivS),
            35 => Ok(Self::RemS),
            36 => Ok(Self::DivU),
            37 => Ok(Self::RemU),
            38 => Ok(Self::LtU),
            39 => Ok(Self::Rotl),
            40 => Ok(Self::Rotr),
            41 => Ok(Self::Clz),
            42 => Ok(Self::Ctz),
            43 => Ok(Self::Popcnt),
            44 => Ok(Self::BytesFind),
            45 => Ok(Self::BytesFindAny),
            46 => Ok(Self::BytesU16Le),
            47 => Ok(Self::BytesU32Le),
            48 => Ok(Self::BytesU64Le),
            49 => Ok(Self::BytesOfU16Le),
            50 => Ok(Self::BytesOfU32Le),
            51 => Ok(Self::BytesOfU64Le),
            52 => Ok(Self::BufSetU16Le),
            53 => Ok(Self::BufSetU32Le),
            54 => Ok(Self::BufSetU64Le),
            other => Err(EmbedError::BadPrimOp(other)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmbedError {
    InvalidMagic,
    UnsupportedVersion(u8),
    UnsupportedFlags(u8),
    Truncated,
    BadTypeTag(u8),
    BadResourceId(u8),
    BadParamResource(u8, u16),
    BadBool(u8),
    BadOpcode(u8),
    BadPrimOp(u8),
    RegOutOfBounds,
    StrIdxOutOfBounds,
    BytesIdxOutOfBounds,
    CallIdxOutOfBounds,
    JumpOutOfBounds,
    SumIdxOutOfBounds,
    TypeIdxOutOfBounds,
    BadSumTag,
    InvalidUtf8,
    TrailingBytes,
    CapacityExceeded(&'static str),
    EffectPolicyDenied {
        declared: u64,
        allowed: u64,
    },
    /// The image asks for a GPIO the device policy does not grant.
    PinDenied(u8),
    /// The image asks for a PWM channel / I2C bus / SPI slot the policy does not grant
    /// (`family` is the cap family: 3 PWM, 4 I2C, 5 SPI).
    HwDenied {
        family: u8,
        instance: u8,
    },
    SignatureMismatch,
    HashMismatch,
    CalleeNotFound,
    OutOfFuel {
        pc: u32,
    },
    TokenConservationViolation,
    ArgMismatch,
    TypeMismatch {
        pc: u32,
    },
    UninitializedReg {
        pc: u32,
    },
    StringArenaOverflow {
        pc: u32,
    },
    SumPoolOverflow {
        pc: u32,
    },
    CallDepthExceeded {
        pc: u32,
    },
    HotSwapBusy,
    NoActiveImage,
    /// Trust roots are configured, so a bare BIRC update (no `BOTA` envelope) is refused.
    Unsigned,
    /// The `BOTA` envelope is malformed (magic, format, lengths, signature size).
    BadEnvelope,
    /// The update was signed for another board.
    TargetMismatch,
    /// No trusted key matches the envelope's algorithm and key id.
    UnknownKey,
    /// The update's sequence number is not newer than the last one accepted.
    Rollback {
        seq: u32,
        last: u32,
    },
    /// This build cannot verify that signature algorithm (feature not enabled).
    SigAlgUnsupported(u8),
    /// The signature does not verify.
    BadSignature,
}

impl fmt::Display for EmbedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SumVariantMeta {
    pub fields: [ValType; MAX_SUM_FIELDS],
    pub len: u8,
}

impl SumVariantMeta {
    pub const EMPTY: Self = Self {
        fields: [ValType::I64; MAX_SUM_FIELDS],
        len: 0,
    };

    pub fn fields_slice(&self) -> &[ValType] {
        &self.fields[..self.len as usize]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SumDefMeta {
    pub variants: [SumVariantMeta; MAX_SUM_VARIANTS],
    pub variant_len: u8,
}

impl SumDefMeta {
    pub const EMPTY: Self = Self {
        variants: [SumVariantMeta::EMPTY; MAX_SUM_VARIANTS],
        variant_len: 0,
    };

    pub fn variant_slice(&self) -> &[SumVariantMeta] {
        &self.variants[..self.variant_len as usize]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallTargetMeta {
    pub target: [u8; 32],
    pub effects: u64,
    pub arg_types: [ValType; MAX_CALL_ARGS],
    pub arg_len: u8,
    pub result_types: [ValType; MAX_CALL_ARGS],
    pub result_len: u8,
}

impl CallTargetMeta {
    const EMPTY: Self = Self {
        target: [0u8; 32],
        effects: 0,
        arg_types: [ValType::I64; MAX_CALL_ARGS],
        arg_len: 0,
        result_types: [ValType::I64; MAX_CALL_ARGS],
        result_len: 0,
    };

    pub fn arg_slice(&self) -> &[ValType] {
        &self.arg_types[..self.arg_len as usize]
    }

    pub fn result_slice(&self) -> &[ValType] {
        &self.result_types[..self.result_len as usize]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotSignature {
    pub arg_types: [ValType; MAX_ARGS],
    pub arg_len: u8,
    pub result_types: [ValType; MAX_ARGS],
    pub result_len: u8,
    pub effects_subset_mask: Option<u64>,
}

impl SlotSignature {
    pub fn from_image(img: &XipImage<'_>) -> Self {
        Self {
            arg_types: img.arg_types,
            arg_len: img.arg_len,
            result_types: img.result_types,
            result_len: img.result_len,
            effects_subset_mask: None,
        }
    }

    pub fn matches(&self, img: &XipImage<'_>) -> bool {
        if self.arg_len != img.arg_len || self.result_len != img.result_len {
            return false;
        }
        if self.arg_types[..self.arg_len as usize] != img.arg_types[..img.arg_len as usize] {
            return false;
        }
        if self.result_types[..self.result_len as usize]
            != img.result_types[..img.result_len as usize]
        {
            return false;
        }
        if let Some(mask) = self.effects_subset_mask {
            if (img.declared_effects & !mask) != 0 {
                return false;
            }
        }
        true
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn read_exact(&mut self, n: usize) -> Result<&'a [u8], EmbedError> {
        let end = self.pos.checked_add(n).ok_or(EmbedError::Truncated)?;
        if end > self.bytes.len() {
            return Err(EmbedError::Truncated);
        }
        let s = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn read_u8(&mut self) -> Result<u8, EmbedError> {
        Ok(self.read_exact(1)?[0])
    }

    fn read_bool(&mut self) -> Result<bool, EmbedError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            b => Err(EmbedError::BadBool(b)),
        }
    }

    fn read_u16(&mut self) -> Result<u16, EmbedError> {
        let s = self.read_exact(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, EmbedError> {
        let s = self.read_exact(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, EmbedError> {
        let s = self.read_exact(8)?;
        Ok(u64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn read_i64(&mut self) -> Result<i64, EmbedError> {
        let s = self.read_exact(8)?;
        Ok(i64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn read_hash(&mut self) -> Result<[u8; 32], EmbedError> {
        let s = self.read_exact(32)?;
        let mut h = [0u8; 32];
        h.copy_from_slice(s);
        Ok(h)
    }

    fn read_type(
        &mut self,
        arena: &mut TypeArena,
        max_sum_idx: usize,
        allow_param_caps: bool,
        intern: bool,
    ) -> Result<ValType, EmbedError> {
        self.read_type_depth(arena, max_sum_idx, allow_param_caps, intern, 0)
    }

    fn read_type_depth(
        &mut self,
        arena: &mut TypeArena,
        max_sum_idx: usize,
        allow_param_caps: bool,
        intern: bool,
        depth: usize,
    ) -> Result<ValType, EmbedError> {
        match self.read_u8()? {
            0 => Ok(ValType::I64),
            1 => Ok(ValType::Bool),
            2 => Ok(ValType::Str),
            3 => ResourceId::from_simple_wire(self.read_u8()?).map(ValType::Cap),
            4 => Ok(ValType::Bytes),
            7 => Ok(ValType::Buf),
            5 => {
                let sidx = self.read_u16()?;
                if (sidx as usize) >= max_sum_idx || sidx > u8::MAX as u16 {
                    return Err(EmbedError::SumIdxOutOfBounds);
                }
                Ok(ValType::Sum(sidx as u8))
            }
            6 => {
                if !allow_param_caps {
                    return Err(EmbedError::BadTypeTag(6));
                }
                let family = self.read_u8()?;
                let param = self.read_u16()?;
                Ok(ValType::Cap(ResourceId::from_param_wire(family, param)?))
            }
            8 => {
                if !allow_param_caps {
                    return Err(EmbedError::BadTypeTag(8));
                }
                let family = self.read_u8()?;
                // Family and depth are checked before the payload is read, so a bad family or
                // a nest deeper than the type arena cannot recurse.
                if family != CAP_FAMILY_TX_T && family != CAP_FAMILY_RX_T {
                    return Err(EmbedError::BadParamResource(family, 0));
                }
                if depth >= MAX_TYPES {
                    return Err(EmbedError::CapacityExceeded("type_depth"));
                }
                // The payload is nested *inside* the cap on the wire, so it is decoded (and
                // interned) before the cap itself: typed-cap indices strictly decrease, which
                // is what keeps structural equality and linearity recursion terminating.
                let nested =
                    self.read_type_depth(arena, max_sum_idx, allow_param_caps, intern, depth + 1)?;
                let payload_idx = if intern {
                    arena.intern(nested)?
                } else {
                    arena.find(nested).ok_or(EmbedError::TypeIdxOutOfBounds)?
                };
                let res = match family {
                    CAP_FAMILY_TX_T => ResourceId::TxT(payload_idx),
                    CAP_FAMILY_RX_T => ResourceId::RxT(payload_idx),
                    _ => return Err(EmbedError::BadParamResource(family, 0)),
                };
                Ok(ValType::Cap(res))
            }
            t => Err(EmbedError::BadTypeTag(t)),
        }
    }

    fn read_type_list_into<const N: usize>(
        &mut self,
        dst: &mut [ValType; N],
        cap_name: &'static str,
        arena: &mut TypeArena,
        max_sum_idx: usize,
        allow_param_caps: bool,
        intern: bool,
    ) -> Result<u8, EmbedError> {
        let len = self.read_u16()? as usize;
        if len > N {
            return Err(EmbedError::CapacityExceeded(cap_name));
        }
        for slot in dst.iter_mut().take(len) {
            *slot = self.read_type(arena, max_sum_idx, allow_param_caps, intern)?;
        }
        Ok(len as u8)
    }

    fn read_reg(&mut self, num_regs: u16) -> Result<u16, EmbedError> {
        let r = self.read_u16()?;
        if r >= num_regs {
            return Err(EmbedError::RegOutOfBounds);
        }
        Ok(r)
    }

    fn read_reg_list_into<const N: usize>(
        &mut self,
        dst: &mut [u16; N],
        num_regs: u16,
        cap_name: &'static str,
    ) -> Result<usize, EmbedError> {
        let len = self.read_u16()? as usize;
        if len > N {
            return Err(EmbedError::CapacityExceeded(cap_name));
        }
        for slot in dst.iter_mut().take(len) {
            *slot = self.read_reg(num_regs)?;
        }
        Ok(len)
    }

    fn skip_reg_list(&mut self, num_regs: u16) -> Result<(), EmbedError> {
        let len = self.read_u16()? as usize;
        for _ in 0..len {
            let _ = self.read_reg(num_regs)?;
        }
        Ok(())
    }
}

fn decode_sum_def_at(
    bytes: &[u8],
    off: u16,
    max_sum_idx: usize,
    allow_param_caps: bool,
    arena: &mut TypeArena,
    intern: bool,
) -> Result<SumDefMeta, EmbedError> {
    let mut r = Reader {
        bytes,
        pos: off as usize,
    };
    let vcount = r.read_u16()? as usize;
    if vcount == 0 {
        return Err(EmbedError::BadSumTag);
    }
    if vcount > MAX_SUM_VARIANTS {
        return Err(EmbedError::CapacityExceeded("sum_variants"));
    }
    let mut def = SumDefMeta::EMPTY;
    def.variant_len = vcount as u8;
    for v in def.variants.iter_mut().take(vcount) {
        v.len = r.read_type_list_into(
            &mut v.fields,
            "sum_variant_fields",
            arena,
            max_sum_idx,
            allow_param_caps,
            intern,
        )?;
    }
    Ok(def)
}

/// 256-bit GPIO allowlist: the pin half of a device policy (`no_std`, 32 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PinSet([u32; 8]);

impl PinSet {
    /// Grants no pins (default-deny).
    pub const NONE: Self = Self([0; 8]);

    pub const fn with(mut self, pin: u8) -> Self {
        self.0[(pin / 32) as usize] |= 1 << (pin % 32);
        self
    }

    pub const fn contains(&self, pin: u8) -> bool {
        self.0[(pin / 32) as usize] & (1 << (pin % 32)) != 0
    }
}

/// Hardware grants for a device policy (`no_std`): pins plus 32-bit masks for PWM channels,
/// I2C buses and SPI slots (instances >= 32 are never granted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HwGrants {
    pub pins: PinSet,
    pub pwm: u32,
    pub i2c: u32,
    pub spi: u32,
    /// Audio outputs (bit n = `audio:n`).
    pub audio: u32,
    /// Addressable-LED strips (bit n = `led:n`).
    pub led: u32,
    /// Touch controllers (bit n = `touch:n`).
    pub touch: u32,
    /// Display panels (bit n = `display:n`).
    pub display: u32,
    /// Storage directories (bit n = `dir:n`).
    pub dir: u32,
}

impl HwGrants {
    pub const NONE: Self = Self {
        pins: PinSet::NONE,
        pwm: 0,
        i2c: 0,
        spi: 0,
        audio: 0,
        led: 0,
        touch: 0,
        display: 0,
        dir: 0,
    };

    const fn mask_has(mask: u32, n: u8) -> bool {
        n < 32 && mask & (1 << n) != 0
    }

    fn check(&self, res: ResourceId) -> Result<(), EmbedError> {
        let (family, n, ok) = match res {
            ResourceId::Pin(p) => {
                return if self.pins.contains(p) {
                    Ok(())
                } else {
                    Err(EmbedError::PinDenied(p))
                }
            }
            ResourceId::Pwm(n) => (3, n, Self::mask_has(self.pwm, n)),
            ResourceId::I2c(n) => (4, n, Self::mask_has(self.i2c, n)),
            ResourceId::Spi(n) => (5, n, Self::mask_has(self.spi, n)),
            ResourceId::Audio(n) => (6, n, Self::mask_has(self.audio, n)),
            ResourceId::Led(n) => (7, n, Self::mask_has(self.led, n)),
            ResourceId::Touch(n) => (8, n, Self::mask_has(self.touch, n)),
            ResourceId::Display(n) => (9, n, Self::mask_has(self.display, n)),
            ResourceId::Dir(n) => (10, n, Self::mask_has(self.dir, n)),
            _ => return Ok(()),
        };
        if ok {
            Ok(())
        } else {
            Err(EmbedError::HwDenied {
                family,
                instance: n,
            })
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XipImage<'a> {
    pub bytes: &'a [u8],
    pub core_hash: [u8; 32],
    pub declared_effects: u64,
    pub num_regs: u16,
    allow_param_caps: bool,
    sum_def_offsets: [u16; MAX_SUMS],
    sum_len: u8,
    /// Bit `i` is set when sum `i` has a linear field. Filled in definition order.
    sum_linear_mask: u16,
    /// Structural SHA-256 of each sum definition, filled in definition order.
    sum_hashes: [[u8; 32]; MAX_SUMS],
    /// Structural SHA-256 of `arg_types[..arg_len]`.
    args_hash: [u8; 32],
    /// Structural SHA-256 of `result_types[..result_len]`.
    results_hash: [u8; 32],
    /// Per call target: structural hashes of its argument and result type lists.
    call_sig_hashes: [([u8; 32], [u8; 32]); MAX_CALLS],
    type_arena: TypeArena,
    pub arg_types: [ValType; MAX_ARGS],
    pub arg_len: u8,
    pub result_types: [ValType; MAX_ARGS],
    pub result_len: u8,
    str_slices: [(u16, u16); MAX_STRS],
    str_len: u16,
    byte_slices: [(u16, u16); MAX_BYTES],
    bytes_len: u16,
    call_targets: [CallTargetMeta; MAX_CALLS],
    call_len: u8,
    code_offsets: [u16; MAX_INSTRS],
    code_len: u16,
}

impl<'a> XipImage<'a> {
    /// Checks every `Cap<Pin(n)>` the image can receive against `allowed`. Pins are only ever
    /// host-minted entry arguments (possibly inside sums), and every GPIO instruction needs a
    /// live cap for its exact pin, so checking the signature covers the whole image.
    pub fn check_grants(&self, allowed: &HwGrants) -> Result<(), EmbedError> {
        let check = |t: &ValType| match t {
            ValType::Cap(res) => allowed.check(*res),
            _ => Ok(()),
        };
        for t in self.arg_types[..self.arg_len as usize]
            .iter()
            .chain(self.result_types[..self.result_len as usize].iter())
        {
            check(t)?;
        }
        for idx in 0..u16::from(self.sum_len) {
            let def = self.sum_def(idx)?;
            for v in def.variant_slice() {
                for t in v.fields_slice() {
                    check(t)?;
                }
            }
        }
        Ok(())
    }

    pub fn sum_def(&self, idx: u16) -> Result<SumDefMeta, EmbedError> {
        if (idx as usize) >= (self.sum_len as usize) {
            return Err(EmbedError::SumIdxOutOfBounds);
        }
        // Lookup mode: the type arena is already populated by `validate`, so typed-cap
        // payloads are resolved by index, never interned here.
        let mut arena = self.type_arena;
        decode_sum_def_at(
            self.bytes,
            self.sum_def_offsets[idx as usize],
            idx as usize,
            self.allow_param_caps,
            &mut arena,
            false,
        )
    }

    /// Resolves a v0.13 type-arena index to the message `ValType` it names.
    pub fn type_node(&self, idx: TypeIdx) -> Result<ValType, EmbedError> {
        self.type_arena
            .get(idx)
            .ok_or(EmbedError::TypeIdxOutOfBounds)
    }

    /// Whether a `ValType` is linear (a cap, a `Buf`, or a sum with any linear field).
    pub fn val_type_is_linear(&self, ty: ValType) -> Result<bool, EmbedError> {
        val_type_is_linear_mask(self.sum_linear_mask, self.sum_len, ty)
    }

    pub fn arg_slice(&self) -> &[ValType] {
        &self.arg_types[..self.arg_len as usize]
    }

    pub fn result_slice(&self) -> &[ValType] {
        &self.result_types[..self.result_len as usize]
    }

    pub fn call_targets_slice(&self) -> &[CallTargetMeta] {
        &self.call_targets[..self.call_len as usize]
    }

    pub fn code_len(&self) -> u16 {
        self.code_len
    }

    pub fn str_at(&self, idx: u16) -> Result<&'a str, EmbedError> {
        if idx >= self.str_len {
            return Err(EmbedError::StrIdxOutOfBounds);
        }
        let (off, len) = self.str_slices[idx as usize];
        let start = off as usize;
        let end = start + len as usize;
        str::from_utf8(&self.bytes[start..end]).map_err(|_| EmbedError::InvalidUtf8)
    }

    pub fn bytes_at(&self, idx: u16) -> Result<&'a [u8], EmbedError> {
        if idx >= self.bytes_len {
            return Err(EmbedError::BytesIdxOutOfBounds);
        }
        let (off, len) = self.byte_slices[idx as usize];
        let start = off as usize;
        let end = start + len as usize;
        Ok(&self.bytes[start..end])
    }

    /// Validates a `BIRC` binary slice in place (Flash/ROM XIP) and enforces `allowed_effects`.
    pub fn validate(bytes: &'a [u8], allowed_effects: u64) -> Result<Self, EmbedError> {
        if bytes.len() > u16::MAX as usize {
            return Err(EmbedError::CapacityExceeded("image exceeds 64 KiB"));
        }
        if bytes.len() < 4 {
            if !bytes.is_empty() && !BIRC_MAGIC.starts_with(bytes) {
                return Err(EmbedError::InvalidMagic);
            }
            return Err(EmbedError::Truncated);
        }
        if bytes[..4] != BIRC_MAGIC {
            return Err(EmbedError::InvalidMagic);
        }

        let mut r = Reader::new(bytes);
        r.pos = 4;

        let version = r.read_u8()?;
        if version != BIRC_VERSION {
            return Err(EmbedError::UnsupportedVersion(version));
        }

        let flags = r.read_u8()?;
        if flags & !(FLAG_SOURCE_MAP | FLAG_BYTES_POOL | FLAG_SUM_TYPES | FLAG_PARAM_CAPS) != 0 {
            return Err(EmbedError::UnsupportedFlags(flags));
        }
        let allow_param_caps = (flags & FLAG_PARAM_CAPS) != 0;

        let core_hash = r.read_hash()?;
        let declared_effects = r.read_u64()?;
        if (declared_effects & !allowed_effects) != 0 {
            return Err(EmbedError::EffectPolicyDenied {
                declared: declared_effects,
                allowed: allowed_effects,
            });
        }

        let num_regs = r.read_u16()?;

        let mut type_arena = TypeArena::new();
        let mut sum_def_offsets = [0u16; MAX_SUMS];
        let mut sum_linear_mask = 0u16;
        let sum_count = if (flags & FLAG_SUM_TYPES) != 0 {
            let count = r.read_u16()? as usize;
            if count > MAX_SUMS {
                return Err(EmbedError::CapacityExceeded("sum_defs"));
            }
            for (sidx, off_slot) in sum_def_offsets.iter_mut().take(count).enumerate() {
                if r.pos > u16::MAX as usize {
                    return Err(EmbedError::CapacityExceeded("sum_def_offset"));
                }
                *off_slot = r.pos as u16;
                let vcount = r.read_u16()? as usize;
                if vcount == 0 {
                    return Err(EmbedError::BadSumTag);
                }
                if vcount > MAX_SUM_VARIANTS {
                    return Err(EmbedError::CapacityExceeded("sum_variants"));
                }
                let mut linear = false;
                for _ in 0..vcount {
                    let flen = r.read_u16()? as usize;
                    if flen > MAX_SUM_FIELDS {
                        return Err(EmbedError::CapacityExceeded("sum_variant_fields"));
                    }
                    for _ in 0..flen {
                        let ft = r.read_type(&mut type_arena, sidx, allow_param_caps, true)?;
                        // Buf cannot be a sum field (v0.8a).
                        if ft == ValType::Buf {
                            return Err(EmbedError::BadTypeTag(7));
                        }
                        // Sums only name earlier sums, so the mask bits below `sidx` are final.
                        if val_type_is_linear_mask(sum_linear_mask, sidx as u8, ft)? {
                            linear = true;
                        }
                    }
                }
                if linear {
                    sum_linear_mask |= 1u16 << sidx;
                }
            }
            count
        } else {
            0
        };

        let mut arg_types = [ValType::I64; MAX_ARGS];
        let arg_len = r.read_type_list_into(
            &mut arg_types,
            "arg_types",
            &mut type_arena,
            sum_count,
            allow_param_caps,
            true,
        )?;

        let mut result_types = [ValType::I64; MAX_ARGS];
        let result_len = r.read_type_list_into(
            &mut result_types,
            "result_types",
            &mut type_arena,
            sum_count,
            allow_param_caps,
            true,
        )?;

        if (arg_len as usize) > (num_regs as usize) {
            return Err(EmbedError::RegOutOfBounds);
        }

        let str_count = r.read_u16()? as usize;
        if str_count > MAX_STRS {
            return Err(EmbedError::CapacityExceeded("const_strs"));
        }
        let mut str_slices = [(0u16, 0u16); MAX_STRS];
        for slot in str_slices.iter_mut().take(str_count) {
            let slen = r.read_u32()? as usize;
            let start = r.pos;
            let raw = r.read_exact(slen)?;
            let _ = str::from_utf8(raw).map_err(|_| EmbedError::InvalidUtf8)?;
            *slot = (start as u16, slen as u16);
        }

        let mut byte_slices = [(0u16, 0u16); MAX_BYTES];
        let bytes_count = if (flags & FLAG_BYTES_POOL) != 0 {
            let count = r.read_u16()? as usize;
            if count > MAX_BYTES {
                return Err(EmbedError::CapacityExceeded("const_bytes"));
            }
            for slot in byte_slices.iter_mut().take(count) {
                let blen = r.read_u32()? as usize;
                let start = r.pos;
                let _ = r.read_exact(blen)?;
                *slot = (start as u16, blen as u16);
            }
            count
        } else {
            0
        };

        let call_count = r.read_u16()? as usize;
        if call_count > MAX_CALLS {
            return Err(EmbedError::CapacityExceeded("call_targets"));
        }
        let mut call_targets = [CallTargetMeta::EMPTY; MAX_CALLS];
        for slot in call_targets.iter_mut().take(call_count) {
            let target = r.read_hash()?;
            let mut ct_args = [ValType::I64; MAX_CALL_ARGS];
            let ct_arg_len = r.read_type_list_into(
                &mut ct_args,
                "call_arg_types",
                &mut type_arena,
                sum_count,
                allow_param_caps,
                true,
            )?;
            let mut ct_results = [ValType::I64; MAX_CALL_ARGS];
            let ct_result_len = r.read_type_list_into(
                &mut ct_results,
                "call_result_types",
                &mut type_arena,
                sum_count,
                allow_param_caps,
                true,
            )?;
            let effects = r.read_u64()?;
            if (effects & !allowed_effects) != 0 {
                return Err(EmbedError::EffectPolicyDenied {
                    declared: effects,
                    allowed: allowed_effects,
                });
            }
            *slot = CallTargetMeta {
                target,
                effects,
                arg_types: ct_args,
                arg_len: ct_arg_len,
                result_types: ct_results,
                result_len: ct_result_len,
            };
        }

        let code_count = r.read_u32()? as usize;
        if code_count > MAX_INSTRS {
            return Err(EmbedError::CapacityExceeded("code instructions"));
        }
        let mut code_offsets = [0u16; MAX_INSTRS];
        for slot in code_offsets.iter_mut().take(code_count) {
            *slot = r.pos as u16;
            let op = r.read_u8()?;
            match op {
                0 => {
                    let _ = r.read_reg(num_regs)?;
                    let _ = r.read_i64()?;
                }
                1 => {
                    let _ = r.read_reg(num_regs)?;
                    let _ = r.read_bool()?;
                }
                2 => {
                    let _ = r.read_reg(num_regs)?;
                    let idx = r.read_u16()? as usize;
                    if idx >= str_count {
                        return Err(EmbedError::StrIdxOutOfBounds);
                    }
                }
                3 => {
                    let _ = r.read_reg(num_regs)?;
                    let _ = r.read_reg(num_regs)?;
                }
                4 => {
                    let _ = PrimOpTag::from_u8(r.read_u8()?)?;
                    let _ = r.read_reg(num_regs)?;
                    let _ = r.read_reg(num_regs)?;
                    let _ = r.read_reg(num_regs)?;
                }
                5 => {
                    let _ = r.read_reg(num_regs)?;
                    let _ = r.read_reg(num_regs)?;
                    let _ = r.read_reg(num_regs)?;
                }
                6 => {
                    let _ = r.read_reg(num_regs)?;
                    let _ = r.read_reg(num_regs)?;
                    let _ = r.read_reg(num_regs)?;
                    let _ = r.read_reg(num_regs)?;
                }
                7 => {
                    let _ = r.read_reg(num_regs)?;
                    let _ = r.read_reg(num_regs)?;
                    let _ = r.read_reg(num_regs)?;
                    let _ = r.read_reg(num_regs)?;
                }
                8 => {
                    let tidx = r.read_u16()? as usize;
                    if tidx >= call_count {
                        return Err(EmbedError::CallIdxOutOfBounds);
                    }
                    r.skip_reg_list(num_regs)?;
                    r.skip_reg_list(num_regs)?;
                }
                9 | 10 => {
                    let _ = r.read_reg(num_regs)?;
                    let target_pc = r.read_u32()? as usize;
                    if target_pc >= code_count {
                        return Err(EmbedError::JumpOutOfBounds);
                    }
                }
                11 => {
                    let target_pc = r.read_u32()? as usize;
                    if target_pc >= code_count {
                        return Err(EmbedError::JumpOutOfBounds);
                    }
                }
                12 => {
                    r.skip_reg_list(num_regs)?;
                }
                13 => {
                    let _ = r.read_reg(num_regs)?;
                    let _ = r.read_reg(num_regs)?;
                }
                14 => {
                    let _ = r.read_reg(num_regs)?;
                    let _ = r.read_reg(num_regs)?;
                    let _ = r.read_reg(num_regs)?;
                    let _ = r.read_reg(num_regs)?;
                }
                15 => {
                    let _ = r.read_reg(num_regs)?;
                    let _ = r.read_reg(num_regs)?;
                    let _ = r.read_reg(num_regs)?;
                }
                16 => {
                    let _ = r.read_reg(num_regs)?;
                    let _ = r.read_reg(num_regs)?;
                    let _ = r.read_reg(num_regs)?;
                    let _ = r.read_reg(num_regs)?;
                }
                17 => {
                    let _ = r.read_reg(num_regs)?;
                    let _ = r.read_reg(num_regs)?;
                }
                18 => {
                    let _ = r.read_reg(num_regs)?;
                    let idx = r.read_u16()? as usize;
                    if idx >= bytes_count {
                        return Err(EmbedError::BytesIdxOutOfBounds);
                    }
                }
                19 => {
                    let _ = PrimOpTag::from_u8(r.read_u8()?)?;
                    let _ = r.read_reg(num_regs)?;
                    let _ = r.read_reg(num_regs)?;
                }
                20 => {
                    let _ = PrimOpTag::from_u8(r.read_u8()?)?;
                    let mut tmp = [0u16; MAX_CALL_ARGS];
                    let _ = r.read_reg_list_into(&mut tmp, num_regs, "PrimMulti.args")?;
                    let _ = r.read_reg_list_into(&mut tmp, num_regs, "PrimMulti.dsts")?;
                }
                21 | 22 | 25 | 26 => {
                    for _ in 0..5 {
                        let _ = r.read_reg(num_regs)?;
                    }
                }
                23 | 24 => {
                    for _ in 0..3 {
                        let _ = r.read_reg(num_regs)?;
                    }
                }
                27 => {
                    for _ in 0..6 {
                        let _ = r.read_reg(num_regs)?;
                    }
                }
                28 => {
                    let _ = r.read_reg(num_regs)?;
                    let sidx = r.read_u16()? as usize;
                    if sidx >= sum_count {
                        return Err(EmbedError::SumIdxOutOfBounds);
                    }
                    let tag = r.read_u16()? as usize;
                    let sdef = decode_sum_def_at(
                        bytes,
                        sum_def_offsets[sidx],
                        sidx,
                        allow_param_caps,
                        &mut type_arena,
                        false,
                    )?;
                    if tag >= sdef.variant_len as usize {
                        return Err(EmbedError::BadSumTag);
                    }
                    let mut tmp = [0u16; MAX_SUM_FIELDS];
                    let argc = r.read_reg_list_into(&mut tmp, num_regs, "Inject.args")?;
                    if argc != sdef.variants[tag].len as usize {
                        return Err(EmbedError::ArgMismatch);
                    }
                }
                29 => {
                    let _ = r.read_reg(num_regs)?;
                    let len = r.read_u16()? as usize;
                    if len == 0 {
                        return Err(EmbedError::BadSumTag);
                    }
                    if len > MAX_SUM_VARIANTS {
                        return Err(EmbedError::CapacityExceeded("SwitchTag.targets"));
                    }
                    for _ in 0..len {
                        let target_pc = r.read_u32()? as usize;
                        if target_pc >= code_count {
                            return Err(EmbedError::JumpOutOfBounds);
                        }
                    }
                }
                30 => {
                    let _ = r.read_reg(num_regs)?;
                    let _expected_tag = r.read_u16()?;
                    let mut tmp = [0u16; MAX_SUM_FIELDS];
                    let _ = r.read_reg_list_into(&mut tmp, num_regs, "UnpackSum.dsts")?;
                }
                31 => {
                    validate_bedrock_ext(
                        &mut r,
                        bytes,
                        &sum_def_offsets[..sum_count],
                        num_regs,
                        declared_effects,
                        allow_param_caps,
                        &mut type_arena,
                    )?;
                }
                OP_PERIPH => {
                    validate_periph(&mut r, num_regs, declared_effects)?;
                }
                OP_PAR => {
                    validate_par(&mut r, num_regs, code_count)?;
                }
                OP_SPAWN => {
                    let tidx = r.read_u16()? as usize;
                    if tidx >= call_count {
                        return Err(EmbedError::CallIdxOutOfBounds);
                    }
                    let sidx = r.read_u16()? as usize;
                    if sidx >= sum_count {
                        return Err(EmbedError::SumIdxOutOfBounds);
                    }
                    // The target's results are not checked: a task may return anything.
                    let argc = call_targets[tidx].arg_len as usize;
                    let sdef = decode_sum_def_at(
                        bytes,
                        sum_def_offsets[sidx],
                        sidx,
                        allow_param_caps,
                        &mut type_arena,
                        false,
                    )?;
                    if sdef.variant_len != 2
                        || sdef.variants[0].len != 0
                        || sdef.variants[1].len as usize != argc + 1
                        || r.read_u16()? as usize != argc + 1
                    {
                        return Err(EmbedError::ArgMismatch);
                    }
                    // The sched cap and the args, then sched_dst and sum_dst.
                    for _ in 0..argc + 3 {
                        let _ = r.read_reg(num_regs)?;
                    }
                }
                OP_CHAN_TYPED => {
                    validate_chan_typed(
                        &mut r,
                        &mut type_arena,
                        sum_count,
                        sum_linear_mask,
                        num_regs,
                        allow_param_caps,
                    )?;
                }
                other => return Err(EmbedError::BadOpcode(other)),
            }
        }

        if (flags & FLAG_SOURCE_MAP) != 0 {
            let sm_count = r.read_u32()? as usize;
            for _ in 0..sm_count {
                let pc = r.read_u32()? as usize;
                if code_count > 0 && pc >= code_count {
                    return Err(EmbedError::JumpOutOfBounds);
                }
                let _ = r.read_u32()?; // byte_offset
                let _ = r.read_hash()?;
                let _ = r.read_u32()?; // region
                match r.read_u8()? {
                    0 => {}
                    1 => {
                        let _ = r.read_u32()?;
                    }
                    b => return Err(EmbedError::BadBool(b)),
                }
            }
        }

        if r.pos != bytes.len() {
            return Err(EmbedError::TrailingBytes);
        }

        let mut sum_hashes = [[0u8; 32]; MAX_SUMS];
        for sidx in 0..sum_count {
            let mut arena = type_arena;
            let def = decode_sum_def_at(
                bytes,
                sum_def_offsets[sidx],
                sidx,
                allow_param_caps,
                &mut arena,
                false,
            )?;
            sum_hashes[sidx] = hash_sum_def(&type_arena, &sum_hashes, &def)?;
        }
        let args_hash = hash_sig(&type_arena, &sum_hashes, &arg_types[..arg_len as usize])?;
        let results_hash = hash_sig(
            &type_arena,
            &sum_hashes,
            &result_types[..result_len as usize],
        )?;
        let mut call_sig_hashes = [([0u8; 32], [0u8; 32]); MAX_CALLS];
        for (i, meta) in call_targets.iter().take(call_count).enumerate() {
            call_sig_hashes[i] = (
                hash_sig(&type_arena, &sum_hashes, meta.arg_slice())?,
                hash_sig(&type_arena, &sum_hashes, meta.result_slice())?,
            );
        }

        Ok(Self {
            bytes,
            core_hash,
            declared_effects,
            num_regs,
            allow_param_caps,
            sum_def_offsets,
            sum_len: sum_count as u8,
            sum_linear_mask,
            sum_hashes,
            args_hash,
            results_hash,
            call_sig_hashes,
            type_arena,
            arg_types,
            arg_len,
            result_types,
            result_len,
            str_slices,
            str_len: str_count as u16,
            byte_slices,
            bytes_len: bytes_count as u16,
            call_targets,
            call_len: call_count as u8,
            code_offsets,
            code_len: code_count as u16,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SlotVal {
    Empty,
    I64(i64),
    Bool(bool),
    /// Index into the current frame's `XipImage` constant string table (zero-copy).
    ConstStr(u16),
    /// Slice inside `VmScratch::str_arena` (for formatted/concat/cross-frame strings).
    ArenaStr {
        off: u16,
        len: u16,
    },
    /// Slice inside the current frame's `XipImage` Flash buffer (zero-copy).
    ConstBytes {
        off: u16,
        len: u16,
    },
    /// Slice inside `VmScratch::str_arena` (for allocated/concat/host byte slices).
    ArenaBytes {
        off: u16,
        len: u16,
    },
    /// A `Buf`: owned slice of `VmScratch::str_arena`, mutated in place. Sound
    /// because `Buf` is linear: no other live slot can observe the old bytes.
    ArenaBuf {
        off: u16,
        len: u16,
    },
    Cap {
        resource: ResourceId,
        token_id: u64,
    },
    Sum {
        sum_idx: u16,
        tag: u16,
        field_off: u16,
        field_len: u8,
    },
}

impl SlotVal {
    fn ty(&self) -> Option<ValType> {
        match self {
            Self::Empty => None,
            Self::I64(_) => Some(ValType::I64),
            Self::Bool(_) => Some(ValType::Bool),
            Self::ConstStr(_) | Self::ArenaStr { .. } => Some(ValType::Str),
            Self::ConstBytes { .. } | Self::ArenaBytes { .. } => Some(ValType::Bytes),
            Self::ArenaBuf { .. } => Some(ValType::Buf),
            Self::Cap { resource, .. } => Some(ValType::Cap(*resource)),
            Self::Sum { sum_idx, .. } => {
                Some(ValType::Sum(u8::try_from(*sum_idx).unwrap_or(u8::MAX)))
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostArg<'a> {
    I64(i64),
    Bool(bool),
    Str(&'a str),
    Bytes(&'a [u8]),
    Cap(ResourceId),
    Sum {
        sum_idx: u16,
        tag: u16,
        fields: &'a [HostArg<'a>],
    },
}

impl<'a> HostArg<'a> {
    pub fn ty(&self) -> ValType {
        match self {
            Self::I64(_) => ValType::I64,
            Self::Bool(_) => ValType::Bool,
            Self::Str(_) => ValType::Str,
            Self::Bytes(_) => ValType::Bytes,
            Self::Cap(r) => ValType::Cap(*r),
            Self::Sum { sum_idx, .. } => ValType::Sum(u8::try_from(*sum_idx).unwrap_or(u8::MAX)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostResult<'a> {
    I64(i64),
    Bool(bool),
    Str(&'a str),
    Bytes(&'a [u8]),
    Cap(ResourceId),
    Sum {
        sum_idx: u16,
        tag: u16,
        field_off: u8,
        field_len: u8,
    },
}

pub struct ExecOutputs<'a> {
    vals: [HostResult<'a>; MAX_ARGS],
    len: usize,
    sum_pool: [HostResult<'a>; MAX_OUTPUT_SUM_POOL],
    sum_len: usize,
}

impl<'a> ExecOutputs<'a> {
    pub fn as_slice(&self) -> &[HostResult<'a>] {
        &self.vals[..self.len]
    }

    pub fn sum_fields(&self, off: u8, len: u8) -> &[HostResult<'a>] {
        let start = off as usize;
        let end = (start + len as usize).min(self.sum_len);
        &self.sum_pool[start..end]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SummaryVal {
    I64(i64),
    Bool(bool),
    Cap(ResourceId),
    StrLen(usize),
    BytesLen(usize),
    SumTag(u16),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecSummary {
    pub vals: [SummaryVal; MAX_ARGS],
    pub len: usize,
}

impl ExecSummary {
    pub fn as_slice(&self) -> &[SummaryVal] {
        &self.vals[..self.len]
    }
}

/// One `Bytes` channel slot of the `ChanTable`: the refcounts of the v0.12 rule (`live_tx`
/// counts every sender, a pending timer included; `live_rx` every receiver). The queue is
/// shared by all channels (see `ChanTable`).
#[derive(Clone, Copy)]
struct Chan {
    in_use: bool,
    live_tx: u16,
    live_rx: u16,
    /// What the channel carries, fixed at creation; every op checks it (`EBADF` on mismatch,
    /// as std does for an end of another family): `FAMILY_BYTES`, `1 + carry kind`, or
    /// `FAMILY_TYPED | fingerprint of the message type`.
    family: u32,
}

/// `Bytes` channel (v0.9b).
const FAMILY_BYTES: u32 = 0;
/// A typed channel's family is this bit plus a 31-bit structural fingerprint of its message
/// type, so two images (a task is another image) agree on `T` without sharing a type arena.
const FAMILY_TYPED: u32 = 0x8000_0000;

/// The family of a carrying channel (v0.11).
const fn carry_family(c: Carry) -> u32 {
    1 + c as u32
}

/// A live `Cap<Tx>` / `Cap<Rx>` token and the channel it is an end of (`tok == 0`: free slot).
#[derive(Clone, Copy)]
struct End {
    tok: u64,
    chan: u8,
    is_tx: bool,
}

/// A queued message: its bytes are in `ChanTable::data`, at the sum of the lengths of the
/// messages before it.
#[derive(Clone, Copy)]
struct Msg {
    chan: u8,
    len: u16,
    /// Carrying channels: the token of the one cap in flight with the bytes (0: none). A typed
    /// message holds its cap tokens inside its encoded bytes instead.
    cap: u64,
}

/// A pending `chan_send_after`: after `due` (mono ns) `msg` goes to `chan` and the `Tx` the
/// timer holds (still counted in `live_tx`) is closed. `seq` keeps equal due times in order.
#[derive(Clone, Copy)]
struct Timer {
    due: i64,
    seq: u32,
    chan: u8,
    len: u8,
    msg: [u8; TIMER_MSG_BYTES],
}

/// What a [`Watcher`] watches.
#[derive(Clone, Copy, PartialEq, Eq)]
enum WatchKind {
    Gpio,
    Touch,
    Stdin,
}

/// A live `gpio_watch_t` / `touch_watch_t` / `stdin_watch_t` (v0.14 phase 3): the host reports
/// events for `kind`/`id`, and each one is queued on `chan` as arm `arm` of its `T`. The
/// watcher owns the `Tx<T>` the program gave up: the end is gone from `ends` and its token
/// from the ledger (as for a timer), and the sender count it held stays in the channel's
/// `live_tx` until the watcher is dropped.
#[derive(Clone, Copy)]
struct Watcher {
    kind: WatchKind,
    chan: u8,
    arm: u8,
    /// gpio: 1 rising, 2 falling, 3 both.
    edge: u8,
    /// gpio pin or touch panel.
    id: u16,
}

const NO_WATCHER: Watcher = Watcher {
    kind: WatchKind::Gpio,
    chan: 0,
    arm: 0,
    edge: 0,
    id: 0,
};

const NO_END: End = End {
    tok: 0,
    chan: 0,
    is_tx: false,
};

const NO_TIMER: Timer = Timer {
    due: 0,
    seq: 0,
    chan: 0,
    len: 0,
    msg: [0; TIMER_MSG_BYTES],
};

/// v0.14 `Bytes` channels, receivers waiting on them, and timers, all in fixed arrays.
///
/// Queue layout: one FIFO of messages in arrival order (`msgs`) over one byte heap (`data`)
/// where message bytes sit back to back in the same order. A channel's queue is the subsequence
/// of its messages, so FIFO per channel and unicast delivery fall out. Removing a message
/// closes the gap in `data` (a `copy_within`; the heap is at most `CHAN_QUEUE_BYTES`), so
/// there is no fragmentation and the byte budget is exact. `MAX_QUEUED_MSGS` and
/// `CHAN_QUEUE_BYTES` bound all channels together.
///
/// Waiting: a receiver that finds nothing registers `(task, chan)` in `waiting` (arrival order)
/// and the task parks. A send wakes the first waiter of its channel, end of stream (the last
/// sender gone) wakes all of them; the woken task ids go to `wakes`, which the scheduler moves
/// to its ready queue, so wake order is event order. A woken receiver runs its `chan_recv`
/// again from the top, so nothing is handed over in flight.
struct ChanTable {
    chans: [Chan; MAX_CHANNELS],
    ends: [End; MAX_LIVE_TOKENS],
    msgs: [Msg; MAX_QUEUED_MSGS],
    n_msgs: usize,
    data: [u8; CHAN_QUEUE_BYTES],
    data_len: usize,
    waiting: [(u8, u8); MAX_TASKS],
    n_waiting: usize,
    wakes: [u8; MAX_TASKS],
    n_wakes: usize,
    /// Binary min-heap on `(due, seq)`.
    timers: [Timer; MAX_TIMERS],
    n_timers: usize,
    timer_seq: u32,
    /// Live event watchers in install order (events reach them in that order).
    watchers: [Watcher; MAX_WATCHERS],
    n_watchers: usize,
    /// Channels (bit per slot) whose queue was dropped or run ended: caps still in flight in
    /// them are reclaimed by the next `TokenLedger::sweep`.
    dead: u8,
}

impl ChanTable {
    const fn new() -> Self {
        Self {
            chans: [Chan {
                in_use: false,
                live_tx: 0,
                live_rx: 0,
                family: 0,
            }; MAX_CHANNELS],
            ends: [NO_END; MAX_LIVE_TOKENS],
            msgs: [Msg {
                chan: 0,
                len: 0,
                cap: 0,
            }; MAX_QUEUED_MSGS],
            n_msgs: 0,
            data: [0; CHAN_QUEUE_BYTES],
            data_len: 0,
            waiting: [(0, 0); MAX_TASKS],
            n_waiting: 0,
            wakes: [0; MAX_TASKS],
            n_wakes: 0,
            timers: [NO_TIMER; MAX_TIMERS],
            n_timers: 0,
            timer_seq: 0,
            watchers: [NO_WATCHER; MAX_WATCHERS],
            n_watchers: 0,
            dead: 0,
        }
    }

    /// Back to an empty table for a new run. Queue bytes, messages and timer slots need no
    /// clearing: only the counts say what is live.
    fn reset(&mut self) {
        for c in &mut self.chans {
            c.in_use = false;
        }
        for e in &mut self.ends {
            e.tok = 0;
        }
        self.n_msgs = 0;
        self.data_len = 0;
        self.n_waiting = 0;
        self.n_wakes = 0;
        self.n_timers = 0;
        self.n_watchers = 0;
        self.timer_seq = 0;
        self.dead = 0;
    }

    fn end(&self, tok: u64) -> Option<(usize, End)> {
        if tok == 0 {
            return None;
        }
        let i = self.ends.iter().position(|e| e.tok == tok)?;
        Some((i, self.ends[i]))
    }

    /// The end `tok` if it is a sender (`want_tx`) or receiver of a channel of `family`.
    fn end_in(&self, tok: u64, family: u32, want_tx: bool) -> Option<(usize, End)> {
        self.end(tok)
            .filter(|(_, e)| e.is_tx == want_tx && self.chans[e.chan as usize].family == family)
    }

    fn free_end(&self) -> Option<usize> {
        self.ends.iter().position(|e| e.tok == 0)
    }

    /// `chan_new`: a channel with one sender and one receiver. `EAGAIN` (the host refuses, as std's may) when
    /// `MAX_CHANNELS` are open.
    fn new_pair(&mut self, family: u32, tx_tok: u64, rx_tok: u64) -> Result<(), i64> {
        let c = self
            .chans
            .iter()
            .position(|c| !c.in_use)
            .ok_or(ERRNO_EAGAIN)?;
        let a = self.free_end().ok_or(ERRNO_EAGAIN)?;
        self.ends[a] = End {
            tok: tx_tok,
            chan: c as u8,
            is_tx: true,
        };
        let Some(b) = self.free_end() else {
            self.ends[a] = NO_END;
            return Err(ERRNO_EAGAIN);
        };
        self.ends[b] = End {
            tok: rx_tok,
            chan: c as u8,
            is_tx: false,
        };
        self.chans[c] = Chan {
            in_use: true,
            live_tx: 1,
            live_rx: 1,
            family,
        };
        Ok(())
    }

    /// `tx_dup` / `rx_dup`: another end of the same channel as `tok` (which must be a `want_tx`
    /// end). `EBADF` for an unknown end, `EAGAIN` if there is no room for another end.
    fn dup(&mut self, family: u32, tok: u64, new_tok: u64, want_tx: bool) -> Result<(), i64> {
        let (_, e) = self.end_in(tok, family, want_tx).ok_or(ERRNO_EBADF)?;
        let slot = self.free_end().ok_or(ERRNO_EAGAIN)?;
        self.ends[slot] = End {
            tok: new_tok,
            chan: e.chan,
            is_tx: want_tx,
        };
        let c = &mut self.chans[e.chan as usize];
        if want_tx {
            c.live_tx += 1;
        } else {
            c.live_rx += 1;
        }
        Ok(())
    }

    /// First queued message of `chan`: `(index in msgs, offset in data, length)`.
    fn first_msg(&self, chan: u8) -> Option<(usize, usize, usize)> {
        let mut off = 0usize;
        for (i, m) in self.msgs[..self.n_msgs].iter().enumerate() {
            if m.chan == chan {
                return Some((i, off, m.len as usize));
            }
            off += m.len as usize;
        }
        None
    }

    fn remove_msg(&mut self, idx: usize, off: usize, len: usize) {
        self.data.copy_within(off + len..self.data_len, off);
        self.data_len -= len;
        self.msgs.copy_within(idx + 1..self.n_msgs, idx);
        self.n_msgs -= 1;
        // Queue limits are shared, so any pop can unblock a sender on another channel.
        self.wake_senders();
    }

    /// Wake every task parked in `chan_send_wait` / `chan_send_wait_t`.
    fn wake_senders(&mut self) {
        let mut i = 0;
        while i < self.n_waiting {
            if self.waiting[i].1 & 0x80 != 0 {
                self.wakes[self.n_wakes] = self.waiting[i].0;
                self.n_wakes += 1;
                self.waiting.copy_within(i + 1..self.n_waiting, i);
                self.n_waiting -= 1;
            } else {
                i += 1;
            }
        }
    }

    fn wait_send(&mut self, task: u8, chan: u8) {
        self.waiting[self.n_waiting] = (task, chan | 0x80);
        self.n_waiting += 1;
    }

    /// End of run: every open channel's queue is dropped.
    fn drop_all(&mut self) {
        for (i, c) in self.chans.iter().enumerate() {
            if c.in_use {
                self.dead |= 1 << i;
            }
        }
    }

    fn drop_queue(&mut self, chan: u8) {
        self.dead |= 1 << chan;
        while let Some((i, off, len)) = self.first_msg(chan) {
            self.remove_msg(i, off, len);
        }
    }

    fn has_room(&self, len: usize) -> bool {
        self.n_msgs < MAX_QUEUED_MSGS && self.data_len + len <= CHAN_QUEUE_BYTES
    }

    fn push_msg(&mut self, chan: u8, msg: &[u8], cap: u64) {
        self.data[self.data_len..self.data_len + msg.len()].copy_from_slice(msg);
        self.commit_msg(chan, msg.len(), cap);
    }

    /// Queues the `len` bytes already written at `data[data_len..]` (a typed message is
    /// encoded in place).
    fn commit_msg(&mut self, chan: u8, len: usize, cap: u64) {
        self.data_len += len;
        self.msgs[self.n_msgs] = Msg {
            chan,
            len: len as u16,
            cap,
        };
        self.n_msgs += 1;
    }

    /// `chan_send` through the sender end `tok`. Never blocks. `EBADF` for an unknown end,
    /// `EPIPE` once every receiver is gone, `ENOBUFS` past the message or byte budget.
    fn send(&mut self, family: u32, tok: u64, msg: &[u8], cap: u64) -> Result<(), i64> {
        let chan = self.send_check(family, tok, msg.len())?;
        self.push_msg(chan, msg, cap);
        self.wake_one(chan);
        Ok(())
    }

    /// The checks of a send of `len` bytes through `tok`, in std's order: the end, then
    /// receivers (`EPIPE`), then room (`ENOBUFS`). Returns the channel.
    fn send_check(&mut self, family: u32, tok: u64, len: usize) -> Result<u8, i64> {
        let (_, e) = self.end_in(tok, family, true).ok_or(ERRNO_EBADF)?;
        if self.chans[e.chan as usize].live_rx == 0 {
            return Err(ERRNO_EPIPE);
        }
        if !self.has_room(len) {
            return Err(ERRNO_ENOBUFS);
        }
        Ok(e.chan)
    }

    fn maybe_free(&mut self, chan: u8) {
        let c = &mut self.chans[chan as usize];
        if c.live_tx == 0 && c.live_rx == 0 {
            c.in_use = false;
        }
    }

    /// One sender of `chan` is gone; the last one ends the stream for every waiting receiver.
    fn drop_sender(&mut self, chan: u8) {
        let c = &mut self.chans[chan as usize];
        c.live_tx = c.live_tx.saturating_sub(1);
        if c.live_tx == 0 {
            self.wake_all(chan);
        }
        self.maybe_free(chan);
    }

    /// `tx_close` / `rx_close` (and a reclaimed end). `false` if `tok` is not an end. The last
    /// receiver closing drops the queue.
    fn close_end(&mut self, tok: u64) -> bool {
        let Some((i, e)) = self.end(tok) else {
            return false;
        };
        self.ends[i] = NO_END;
        if e.is_tx {
            self.drop_sender(e.chan);
        } else {
            let c = &mut self.chans[e.chan as usize];
            c.live_rx = c.live_rx.saturating_sub(1);
            if c.live_rx == 0 {
                self.drop_queue(e.chan);
                self.wake_senders();
            }
            self.maybe_free(e.chan);
        }
        true
    }

    fn wait(&mut self, task: u8, chan: u8) {
        self.waiting[self.n_waiting] = (task, chan);
        self.n_waiting += 1;
    }

    fn wake_one(&mut self, chan: u8) {
        let Some(i) = self.waiting[..self.n_waiting]
            .iter()
            .position(|w| w.1 == chan)
        else {
            return;
        };
        self.wakes[self.n_wakes] = self.waiting[i].0;
        self.n_wakes += 1;
        self.waiting.copy_within(i + 1..self.n_waiting, i);
        self.n_waiting -= 1;
    }

    fn wake_all(&mut self, chan: u8) {
        while self.waiting[..self.n_waiting].iter().any(|w| w.1 == chan) {
            self.wake_one(chan);
        }
    }

    /// Another watcher of the same source, optionally excluding index `skip`.
    fn watchers_of(&self, kind: WatchKind, id: u16, skip: usize) -> impl Iterator<Item = &Watcher> {
        self.watchers[..self.n_watchers]
            .iter()
            .enumerate()
            .filter(move |(i, w)| {
                *i != skip && w.kind == kind && (kind == WatchKind::Stdin || w.id == id)
            })
            .map(|(_, w)| w)
    }

    // Kept out of line so the hot VM loop's frame does not grow (RV32 peak stack).
    #[inline(never)]
    fn stdin_watched(&self) -> bool {
        self.watchers_of(WatchKind::Stdin, 0, usize::MAX)
            .next()
            .is_some()
    }

    /// Drops watcher `i`: the sender it held is closed, and the host stops reporting its source
    /// if no other watcher still wants it.
    fn drop_watcher(&mut self, i: usize, host: &mut dyn EmbedHost) {
        let w = self.watchers[i];
        self.watchers.copy_within(i + 1..self.n_watchers, i);
        self.n_watchers -= 1;
        let mut union = 0u8;
        let mut others = false;
        for o in self.watchers_of(w.kind, w.id, usize::MAX) {
            others = true;
            union |= o.edge;
        }
        match (w.kind, others) {
            (WatchKind::Gpio, false) => host.unwatch_gpio(w.id),
            (WatchKind::Touch, false) => host.unwatch_touch(w.id),
            (WatchKind::Stdin, false) => host.unwatch_stdin(),
            // Fewer edges wanted now: tell the host (a refusal changes nothing it reported).
            (WatchKind::Gpio, true) => {
                let _ = host.watch_gpio(w.id, union);
            }
            _ => {}
        }
        self.drop_sender(w.chan);
    }

    /// The channel's last receiver is gone: its next send would be `EPIPE`, so its watchers
    /// stop and close their senders now (a deadlock check must not count them as live).
    fn drop_watchers_of(&mut self, chan: u8, host: &mut dyn EmbedHost) {
        let mut i = 0;
        while i < self.n_watchers {
            if self.watchers[i].chan == chan {
                self.drop_watcher(i, host);
            } else {
                i += 1;
            }
        }
    }

    /// End of run: every watcher goes.
    fn drop_all_watchers(&mut self, host: &mut dyn EmbedHost) {
        while self.n_watchers > 0 {
            self.drop_watcher(self.n_watchers - 1, host);
        }
    }

    /// Queues `msg` for watcher `i`'s channel. A full queue (or heap) drops this event, the
    /// newest, and keeps what is already queued: a receiver that is behind reads the older
    /// reports first, then the stream resumes with the next event. The channel having no
    /// receiver left is `EPIPE`: the watcher stops.
    fn deliver(&mut self, i: usize, msg: &[u8], host: &mut dyn EmbedHost) {
        let chan = self.watchers[i].chan;
        if self.chans[chan as usize].live_rx == 0 {
            self.drop_watcher(i, host);
        } else if self.has_room(msg.len()) {
            self.push_msg(chan, msg, 0);
            self.wake_one(chan);
        }
    }

    /// Routes one event to every matching watcher, as arm `k` of its `T`: `Gpio` is
    /// `(Bool level, I64 mono_ns)`, `Touch` `(I64 count, I64 x, I64 y)`, `Stdin` `(Bytes)`.
    fn route_event(&mut self, ev: DeviceEvent, host: &mut dyn EmbedHost) {
        let mut i = 0;
        while i < self.n_watchers {
            let w = self.watchers[i];
            let mut buf = [0u8; 4 + STDIN_EVENT_BYTES];
            buf[0] = w.arm;
            let len = match (ev, w.kind) {
                (
                    DeviceEvent::Gpio {
                        pin,
                        level,
                        mono_ns,
                    },
                    WatchKind::Gpio,
                ) if pin == w.id && ((w.edge & 1 != 0 && level) || (w.edge & 2 != 0 && !level)) => {
                    buf[1] = u8::from(level);
                    buf[2..10].copy_from_slice(&mono_ns.to_le_bytes());
                    10
                }
                (DeviceEvent::Touch { panel, count, x, y }, WatchKind::Touch) if panel == w.id => {
                    buf[1..9].copy_from_slice(&count.to_le_bytes());
                    buf[9..17].copy_from_slice(&x.to_le_bytes());
                    buf[17..25].copy_from_slice(&y.to_le_bytes());
                    25
                }
                (DeviceEvent::Stdin { len, data }, WatchKind::Stdin) => {
                    let n = usize::from(len).min(STDIN_EVENT_BYTES);
                    buf[1..3].copy_from_slice(&(n as u16).to_le_bytes());
                    buf[3..3 + n].copy_from_slice(&data[..n]);
                    3 + n
                }
                _ => {
                    i += 1;
                    continue;
                }
            };
            let before = self.n_watchers;
            self.deliver(i, &buf[..len], host);
            if self.n_watchers == before {
                i += 1;
            }
        }
    }

    /// Queues the events and timers that are ready now. A receive that never waits calls it, as
    /// the scheduler (which otherwise does this) may not run between two of them.
    fn poll_sources(&mut self, host: &mut dyn EmbedHost) {
        if self.n_watchers > 0 {
            self.pump_events(host);
        }
        if self.n_timers > 0 {
            let now = host.mono_now_ns();
            self.fire_due(now);
        }
    }

    /// Takes what the host has reported so far (at most `MAX_EVENTS_PER_POLL`).
    fn pump_events(&mut self, host: &mut dyn EmbedHost) {
        for _ in 0..MAX_EVENTS_PER_POLL {
            let Some(ev) = host.poll_event() else {
                break;
            };
            self.route_event(ev, host);
        }
    }

    fn timer_before(a: &Timer, b: &Timer) -> bool {
        (a.due, a.seq) < (b.due, b.seq)
    }

    /// `chan_send_after`, once the caller has handed over a `Tx` end: the timer keeps the
    /// sender count the end held. `ENOBUFS` if the message or the heap does not fit.
    fn add_timer(&mut self, due: i64, chan: u8, msg: &[u8]) -> Result<(), i64> {
        if msg.len() > TIMER_MSG_BYTES || self.n_timers >= MAX_TIMERS {
            return Err(ERRNO_ENOBUFS);
        }
        let mut t = NO_TIMER;
        t.due = due;
        t.seq = self.timer_seq;
        t.chan = chan;
        t.len = msg.len() as u8;
        t.msg[..msg.len()].copy_from_slice(msg);
        self.timer_seq = self.timer_seq.wrapping_add(1);
        let mut i = self.n_timers;
        self.timers[i] = t;
        self.n_timers += 1;
        while i > 0 {
            let parent = (i - 1) / 2;
            if !Self::timer_before(&self.timers[i], &self.timers[parent]) {
                break;
            }
            self.timers.swap(i, parent);
            i = parent;
        }
        Ok(())
    }

    fn pop_timer(&mut self) -> Timer {
        let top = self.timers[0];
        self.n_timers -= 1;
        self.timers[0] = self.timers[self.n_timers];
        let mut i = 0;
        loop {
            let (l, r) = (2 * i + 1, 2 * i + 2);
            let mut m = i;
            if l < self.n_timers && Self::timer_before(&self.timers[l], &self.timers[m]) {
                m = l;
            }
            if r < self.n_timers && Self::timer_before(&self.timers[r], &self.timers[m]) {
                m = r;
            }
            if m == i {
                break;
            }
            self.timers.swap(i, m);
            i = m;
        }
        top
    }

    /// Fires every timer due at `now`: its message is queued (silently dropped if every
    /// receiver is gone or the queue is full) and the sender it held is closed.
    fn fire_due(&mut self, now: i64) {
        while self.n_timers > 0 && self.timers[0].due <= now {
            let t = self.pop_timer();
            let len = t.len as usize;
            if self.chans[t.chan as usize].live_rx > 0 && self.has_room(len) {
                self.push_msg(t.chan, &t.msg[..len], 0);
                self.wake_one(t.chan);
            }
            self.drop_sender(t.chan);
        }
    }
}

pub struct VmScratch<const REGS: usize = 128, const STR_BUF: usize = 1024> {
    regs: [SlotVal; REGS],
    str_arena: [u8; STR_BUF],
    str_used: usize,
    sum_fields: [SlotVal; MAX_SUM_POOL],
    sum_used: usize,
    /// The running task's slices of `str_arena` and `sum_fields` (v0.14): it allocates from
    /// `*_used` up to `*_limit`. A single task (no `spawn`) sees the whole of both, as before.
    str_limit: usize,
    sum_limit: usize,
    str_base: usize,
    sum_base: usize,
    chans: ChanTable,
    /// The running task (0 is the root); `chan_recv` registers it as a waiter.
    cur_task: u8,
    /// Set by the running task's `chan_recv` that found nothing: the loop parks the task.
    blocked: bool,
    /// The scheduler released the running task from its `chan_recv` with `EDEADLK`.
    released: bool,
    pub peak_regs_used: usize,
    pub peak_str_used: usize,
    pub instrs_executed: u64,
    pub calls_executed: u64,
    /// v0.9b: tasks spawned in the current run (the next task's `seq`).
    tasks_spawned: u32,
}

impl<const REGS: usize, const STR_BUF: usize> Default for VmScratch<REGS, STR_BUF> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const REGS: usize, const STR_BUF: usize> VmScratch<REGS, STR_BUF> {
    pub const fn new() -> Self {
        Self {
            regs: [SlotVal::Empty; REGS],
            str_arena: [0u8; STR_BUF],
            str_used: 0,
            sum_fields: [SlotVal::Empty; MAX_SUM_POOL],
            sum_used: 0,
            str_limit: STR_BUF,
            sum_limit: MAX_SUM_POOL,
            str_base: 0,
            sum_base: 0,
            chans: ChanTable::new(),
            cur_task: 0,
            blocked: false,
            released: false,
            peak_regs_used: 0,
            peak_str_used: 0,
            instrs_executed: 0,
            calls_executed: 0,
            tasks_spawned: 0,
        }
    }

    pub fn reset_frame(&mut self) {
        self.str_used = 0;
        self.sum_used = 0;
        self.str_limit = STR_BUF;
        self.sum_limit = MAX_SUM_POOL;
        self.str_base = 0;
        self.sum_base = 0;
        self.tasks_spawned = 0;
        self.chans.reset();
        self.cur_task = 0;
        self.blocked = false;
        self.released = false;
    }

    pub fn reset_stats(&mut self) {
        self.peak_regs_used = 0;
        self.peak_str_used = 0;
        self.instrs_executed = 0;
        self.calls_executed = 0;
    }

    fn alloc_sum_fields(&mut self, fields: &[SlotVal], pc: u32) -> Result<u16, EmbedError> {
        let off = self.sum_used;
        let end = off
            .checked_add(fields.len())
            .ok_or(EmbedError::SumPoolOverflow { pc })?;
        if end > self.sum_limit || end > u16::MAX as usize {
            return Err(EmbedError::SumPoolOverflow { pc });
        }
        self.sum_fields[off..end].copy_from_slice(fields);
        self.sum_used = end;
        Ok(off as u16)
    }

    fn alloc_str_bytes(&mut self, bytes: &[u8], pc: u32) -> Result<(u16, u16), EmbedError> {
        let off = self.str_used;
        let end = off
            .checked_add(bytes.len())
            .ok_or(EmbedError::StringArenaOverflow { pc })?;
        if end > self.str_limit || end > u16::MAX as usize {
            return Err(EmbedError::StringArenaOverflow { pc });
        }
        self.str_arena[off..end].copy_from_slice(bytes);
        self.str_used = end;
        if end > self.peak_str_used {
            self.peak_str_used = end;
        }
        Ok((off as u16, bytes.len() as u16))
    }

    /// Copies `len` arena bytes from `src` (anywhere in the arena: another task's slice) to
    /// the running task's slice.
    fn alloc_str_copy(&mut self, src: u16, len: u16, pc: u32) -> Result<(u16, u16), EmbedError> {
        let (src, len) = (src as usize, len as usize);
        if src + len > STR_BUF {
            return Err(EmbedError::StringArenaOverflow { pc });
        }
        let off = self.str_used;
        let end = off
            .checked_add(len)
            .ok_or(EmbedError::StringArenaOverflow { pc })?;
        if end > self.str_limit || end > u16::MAX as usize {
            return Err(EmbedError::StringArenaOverflow { pc });
        }
        self.str_arena.copy_within(src..src + len, off);
        self.str_used = end;
        if end > self.peak_str_used {
            self.peak_str_used = end;
        }
        Ok((off as u16, len as u16))
    }

    fn push_concat(
        &mut self,
        image: &XipImage<'_>,
        lhs: SlotVal,
        rhs: SlotVal,
        pc: u32,
    ) -> Result<SlotVal, EmbedError> {
        let (l_off, l_len, l_const) = match lhs {
            SlotVal::ConstStr(idx) => (0, 0, Some(image.str_at(idx)?)),
            SlotVal::ArenaStr { off, len } => (off as usize, len as usize, None),
            _ => return Err(EmbedError::TypeMismatch { pc }),
        };
        let (r_off, r_len, r_const) = match rhs {
            SlotVal::ConstStr(idx) => (0, 0, Some(image.str_at(idx)?)),
            SlotVal::ArenaStr { off, len } => (off as usize, len as usize, None),
            _ => return Err(EmbedError::TypeMismatch { pc }),
        };
        let total_l = l_const.map_or(l_len, str::len);
        let total_r = r_const.map_or(r_len, str::len);
        let total = total_l
            .checked_add(total_r)
            .ok_or(EmbedError::StringArenaOverflow { pc })?;
        let off = self.str_used;
        let end = off
            .checked_add(total)
            .ok_or(EmbedError::StringArenaOverflow { pc })?;
        if end > self.str_limit || end > u16::MAX as usize {
            return Err(EmbedError::StringArenaOverflow { pc });
        }
        if let Some(s) = l_const {
            self.str_arena[off..off + total_l].copy_from_slice(s.as_bytes());
        } else {
            self.str_arena.copy_within(l_off..l_off + l_len, off);
        }
        if let Some(s) = r_const {
            self.str_arena[off + total_l..end].copy_from_slice(s.as_bytes());
        } else {
            self.str_arena
                .copy_within(r_off..r_off + r_len, off + total_l);
        }
        self.str_used = end;
        if end > self.peak_str_used {
            self.peak_str_used = end;
        }
        Ok(SlotVal::ArenaStr {
            off: off as u16,
            len: total as u16,
        })
    }

    fn push_bytes_concat(
        &mut self,
        image: &XipImage<'_>,
        lhs: SlotVal,
        rhs: SlotVal,
        pc: u32,
    ) -> Result<SlotVal, EmbedError> {
        let (l_start, l_len, l_from_img) = match lhs {
            SlotVal::ConstBytes { off, len } => (off as usize, len as usize, true),
            SlotVal::ArenaBytes { off, len } => (off as usize, len as usize, false),
            _ => return Err(EmbedError::TypeMismatch { pc }),
        };
        let (r_start, r_len, r_from_img) = match rhs {
            SlotVal::ConstBytes { off, len } => (off as usize, len as usize, true),
            SlotVal::ArenaBytes { off, len } => (off as usize, len as usize, false),
            _ => return Err(EmbedError::TypeMismatch { pc }),
        };
        let total = l_len
            .checked_add(r_len)
            .ok_or(EmbedError::StringArenaOverflow { pc })?;
        let off = self.str_used;
        let end = off
            .checked_add(total)
            .ok_or(EmbedError::StringArenaOverflow { pc })?;
        if end > self.str_limit || end > u16::MAX as usize {
            return Err(EmbedError::StringArenaOverflow { pc });
        }
        if l_from_img {
            self.str_arena[off..off + l_len]
                .copy_from_slice(&image.bytes[l_start..l_start + l_len]);
        } else {
            self.str_arena.copy_within(l_start..l_start + l_len, off);
        }
        if r_from_img {
            self.str_arena[off + l_len..end]
                .copy_from_slice(&image.bytes[r_start..r_start + r_len]);
        } else {
            self.str_arena
                .copy_within(r_start..r_start + r_len, off + l_len);
        }
        self.str_used = end;
        if end > self.peak_str_used {
            self.peak_str_used = end;
        }
        Ok(SlotVal::ArenaBytes {
            off: off as u16,
            len: total as u16,
        })
    }

    fn push_i64_decimal(&mut self, val: i64, pc: u32) -> Result<SlotVal, EmbedError> {
        let mut buf = [0u8; 24];
        let mut idx = buf.len();
        let neg = val < 0;
        let mut mag = val.unsigned_abs();
        if mag == 0 {
            idx -= 1;
            buf[idx] = b'0';
        } else {
            while mag > 0 {
                idx -= 1;
                buf[idx] = b'0' + (mag % 10) as u8;
                mag /= 10;
            }
            if neg {
                idx -= 1;
                buf[idx] = b'-';
            }
        }
        let (off, len) = self.alloc_str_bytes(&buf[idx..], pc)?;
        Ok(SlotVal::ArenaStr { off, len })
    }
}

pub trait EmbedHost {
    fn stdout_write(&mut self, msg: &str);
    fn kv_get(&mut self, key: &str) -> i64;
    fn kv_put(&mut self, key: &str, val: i64);
    fn clock_now_ms(&mut self) -> i64;
    fn secret_get(&mut self, _key: &str, _out: &mut [u8]) -> usize {
        0
    }
    fn http_respond(&mut self, _status: i64, _body: &str) {}
    fn kv_lookup(&mut self, _key: &str) -> (bool, i64) {
        (false, 0)
    }
    fn secret_eq(&mut self, _name: &[u8], _provided: &[u8]) -> bool {
        false
    }
    fn mono_now_ns(&mut self) -> i64 {
        0
    }
    fn sleep_ms(&mut self, _ms: i64) {}
    /// v0.14: every task is blocked and the earliest pending `chan_send_after` timer is due at
    /// `deadline_ns` on the `mono_now_ns` clock. Wait until then and return; the VM fires the
    /// timers due by `deadline_ns` afterwards. With no watcher live a host must not return
    /// before the deadline. While a watcher is live it **may return early**, whenever
    /// `poll_event` may have something (or the deadline passed): the VM re-reads
    /// `mono_now_ns`, fires what is due and polls. The deadline is `i64::MAX` when only
    /// watchers are live, "until an event": the host must keep checking its sources, never
    /// block with nothing able to wake it.
    ///
    /// This charges **no fuel**: fuel bounds instructions, not wall time. The VM never calls
    /// it while any task is ready, so a program that is only waiting is where the chip can
    /// rest; a device host overrides this to sleep or delay.
    ///
    /// Default: spin on `mono_now_ns` until the deadline. A host whose clock never moves
    /// (the default `mono_now_ns` returns 0) would spin forever, so the spin gives up when
    /// the clock has not changed over a long run of reads: such a host's timers fire at once.
    fn idle_until(&mut self, deadline_ns: i64) {
        let mut last = self.mono_now_ns();
        let mut still = 0u32;
        while last < deadline_ns && still < (1 << 22) {
            let now = self.mono_now_ns();
            if now == last {
                still += 1;
            } else {
                still = 0;
                last = now;
            }
            core::hint::spin_loop();
        }
    }
    /// v0.14 phase 3 event sources. A watcher op (`gpio_watch_t`, `touch_watch_t`,
    /// `stdin_watch_t`) asks the host to start reporting the source through `poll_event`.
    /// `Err(errno)` refuses it and the program gets its `Tx<T>` back with that errno; the
    /// default is `ENOSYS`, "this host has no such source". For a pin, `edge` is 1 rising, 2
    /// falling, 3 both, already checked; with several watchers on one pin it is the union of
    /// their edges, and this is called again whenever it changes.
    fn watch_gpio(&mut self, _pin: u16, _edge: u8) -> Result<(), i64> {
        Err(ERRNO_ENOSYS)
    }
    /// Starts reporting touch events of `panel` (called once per panel, by its first watcher).
    fn watch_touch(&mut self, _panel: u16) -> Result<(), i64> {
        Err(ERRNO_ENOSYS)
    }
    /// Starts reporting console input (stdin is exclusive: only one watcher exists at a time,
    /// and `stream_read` on it is `EBUSY` while it does).
    fn watch_stdin(&mut self) -> Result<(), i64> {
        Err(ERRNO_ENOSYS)
    }
    /// The last watcher of `pin` / `panel` / stdin is gone (its channel's receivers closed or
    /// the run ended): stop reporting it. Defaults do nothing.
    fn unwatch_gpio(&mut self, _pin: u16) {}
    fn unwatch_touch(&mut self, _panel: u16) {}
    fn unwatch_stdin(&mut self) {}
    /// The next event the host has queued, if any; never blocks, never allocates. The VM calls
    /// it only while a watcher is live: at every task switch, and in a loop while idle.
    /// Events are delivered in the order returned; one with no watcher is dropped. The host
    /// owns its own ring: if it overflows, dropping the oldest is the contract (the latest
    /// level or position is the one that counts).
    fn poll_event(&mut self) -> Option<DeviceEvent> {
        None
    }
    /// Drives GPIO `pin`. The VM has already checked the caller holds a live `Cap<Pin(pin)>`.
    fn gpio_set(&mut self, _pin: u16, _level: bool) {}
    /// Samples GPIO `pin`.
    fn gpio_get(&mut self, _pin: u16) -> bool {
        false
    }
    /// Sets PWM channel `ch` to `freq_hz` at `duty_bp` basis points. `(ok, errno)`.
    fn pwm_set(&mut self, _ch: u16, _freq_hz: i64, _duty_bp: i64) -> (bool, i64) {
        (false, 38)
    }
    /// Plays a sine tone on audio output `out` (`freq_hz == 0` is a rest); returns once it is
    /// queued. `(ok, errno)`.
    fn tone_play(
        &mut self,
        _out: u16,
        _freq_hz: i64,
        _duration_ms: i64,
        _volume_bp: i64,
    ) -> (bool, i64) {
        (false, 38)
    }
    /// Reads up to `out.len()` bytes of file `name` (a valid 8.3 name) in directory `dir`,
    /// from byte `offset`: `(ok, bytes_written_to_out, errno)`. Short at end of file;
    /// `ENOENT` if the file does not exist.
    fn file_read(
        &mut self,
        _dir: u16,
        _name: &str,
        _offset: i64,
        _out: &mut [u8],
    ) -> (bool, usize, i64) {
        (false, 0, 38)
    }
    /// Creates or replaces file `name` in directory `dir` with `data`: `(ok, errno)`.
    fn file_write(&mut self, _dir: u16, _name: &str, _data: &[u8]) -> (bool, i64) {
        (false, 38)
    }
    /// Draws `text` at `(x, y)` on display `display` (a valid style and at most
    /// `TEXT_MAX_BYTES`; the engines check), clipped; see `text_runs`. `(ok, errno)`.
    fn draw_text(
        &mut self,
        _display: u16,
        _x: i64,
        _y: i64,
        _text: &str,
        _style: TextStyle,
    ) -> (bool, i64) {
        (false, 38)
    }
    /// Draws `text` at `(x, y)` on display `display` in a smoothed font at its real pixel size
    /// (`draw_text/2`; a valid style and at most `TEXT_MAX_BYTES`; the engines check). `(ok, errno)`.
    fn draw_text_px(
        &mut self,
        _display: u16,
        _x: i64,
        _y: i64,
        _text: &str,
        _style: FontStyle,
    ) -> (bool, i64) {
        (false, 38)
    }
    /// Fills a rectangle on display `display` with an RGB565 colour, clipped: `(ok, errno)`.
    fn fill_rect(
        &mut self,
        _display: u16,
        _x: i64,
        _y: i64,
        _w: i64,
        _h: i64,
        _rgb565: i64,
    ) -> (bool, i64) {
        (false, 38)
    }
    /// Samples touch panel `panel`: `(ok, count, x, y, errno)`; `count == 0` is untouched.
    fn touch_read(&mut self, _panel: u16) -> (bool, i64, i64, i64, i64) {
        (false, 0, 0, 0, 38)
    }
    /// Latches `rgb.len() / 3` pixels (R, G, B each) on LED strip `strip`. `(ok, errno)`.
    fn led_write(&mut self, _strip: u16, _rgb: &[u8]) -> (bool, i64) {
        (false, 38)
    }
    /// I2C write-then-read; fill all of `out` (its length is the requested read length).
    /// `(ok, bytes_written_to_out, errno)`.
    fn i2c_xfer(
        &mut self,
        _bus: u16,
        _addr: i64,
        _write: &[u8],
        _out: &mut [u8],
    ) -> (bool, usize, i64) {
        (false, 0, 38)
    }
    /// Full-duplex SPI; `rx.len() == tx.len()`. `(ok, bytes_written_to_rx, errno)`.
    fn spi_xfer(&mut self, _dev: u16, _tx: &[u8], _rx: &mut [u8]) -> (bool, usize, i64) {
        (false, 0, 38)
    }
    /// Offers an update (BIRC image bytes on-device). The firmware checks it against its
    /// policy (e.g. `OtaSlotManager` effects + pins) and stages it at the next quiescent
    /// boundary. Returns `(accepted, code)`; default-deny with code 5 (no policy).
    fn ota_apply(&mut self, _payload: &[u8]) -> (bool, i64) {
        (false, 5)
    }
    fn stream_write(&mut self, data: &[u8]) -> (bool, i64) {
        (true, data.len() as i64)
    }
    fn stderr_write(&mut self, data: &[u8]) -> (bool, i64) {
        (true, data.len() as i64)
    }
    fn stream_read(&mut self, _max_len: i64, _out: &mut [u8]) -> (bool, usize, i64) {
        (true, 0, 0)
    }
    fn on_root_cap_minted(&mut self, _resource: ResourceId, _token_id: u64) {}
    fn trace_emit(
        &mut self,
        _subgraph: &[u8; 32],
        _region: u32,
        _node: u32,
        _level: i64,
        _msg: &[u8],
    ) {
    }
    fn cap_close(&mut self, _resource: ResourceId, _token_id: u64) -> (bool, i64) {
        (true, 0)
    }
    /// v0.15 `*_close/2`: release on every path, then report. The VM drops the cap whatever
    /// this returns. The default forwards to [`EmbedHost::cap_close`].
    fn cap_close_total(&mut self, resource: ResourceId, token_id: u64) -> (bool, i64) {
        self.cap_close(resource, token_id)
    }
    fn fs_open(&mut self, _root_tok: u64, _path: &[u8], _flags: i64, _new_tok: u64) -> (bool, i64) {
        (false, 38)
    }
    fn fs_subdir(&mut self, _root_tok: u64, _path: &[u8], _new_tok: u64) -> (bool, i64) {
        (false, 38)
    }
    fn fs_read(&mut self, _file_tok: u64, _max_len: i64, _out: &mut [u8]) -> (bool, usize, i64) {
        (false, 0, 38)
    }
    fn fs_write(&mut self, _file_tok: u64, _data: &[u8]) -> (bool, i64) {
        (false, 38)
    }
    fn fs_sync(&mut self, _file_tok: u64) -> (bool, i64) {
        (false, 38)
    }
    fn fs_stat(&mut self, _root_tok: u64, _path: &[u8]) -> (bool, i64, i64, i64) {
        (false, 0, 0, 38)
    }
    /// v0.16 `fs_stat/2`: `(ok, size, kind, mtime_ms, err)`.
    fn fs_stat_v2(&mut self, _root_tok: u64, _path: &[u8]) -> (bool, i64, i64, i64, i64) {
        (false, 0, 0, 0, 38)
    }
    /// v0.16 `conn_peer_addr`: writes the textual IP into `out`; `(ok, written, port, err)`.
    fn conn_peer_addr(&mut self, _conn_tok: u64, _out: &mut [u8]) -> (bool, usize, i64, i64) {
        (false, 0, 0, 38)
    }
    /// v0.17 `conn_set_timeouts`: sets per-socket read/write timeouts; `(ok, err)`.
    fn conn_set_timeouts(&mut self, _conn_tok: u64, _read_ms: i64, _write_ms: i64) -> (bool, i64) {
        (false, 38)
    }
    /// v0.26 `conn_set_deadline`: fails every later operation on the connection with 110 once
    /// `ms` have passed from now (`0` clears); `(ok, err)`.
    fn conn_set_deadline(&mut self, _conn_tok: u64, _ms: i64) -> (bool, i64) {
        (false, 38)
    }
    fn fs_list(&mut self, _root_tok: u64, _path: &[u8], _out: &mut [u8]) -> (bool, usize, i64) {
        (false, 0, 38)
    }
    fn fs_remove(&mut self, _root_tok: u64, _path: &[u8]) -> (bool, i64) {
        (false, 38)
    }
    fn fs_rename(&mut self, _root_tok: u64, _from: &[u8], _to: &[u8]) -> (bool, i64) {
        (false, 38)
    }
    fn fs_mkdir(&mut self, _root_tok: u64, _path: &[u8]) -> (bool, i64) {
        (false, 38)
    }
    fn net_resolve(&mut self, _dns_tok: u64, _name: &[u8], _out: &mut [u8]) -> (bool, usize, i64) {
        (false, 0, 38)
    }
    fn net_connect(
        &mut self,
        _net_tok: u64,
        _host: &[u8],
        _port: i64,
        _new_tok: u64,
    ) -> (bool, i64) {
        (false, 38)
    }
    fn net_listen(
        &mut self,
        _net_tok: u64,
        _host: &[u8],
        _port: i64,
        _new_tok: u64,
    ) -> (bool, i64, i64) {
        (false, 0, 38)
    }
    fn net_accept(&mut self, _listener_tok: u64, _new_tok: u64) -> (bool, i64) {
        (false, 38)
    }
    fn net_restrict(&mut self, _net_tok: u64, _policy: &[u8], _new_tok: u64) -> (bool, i64) {
        (false, 38)
    }
    fn net_scoped_connect(
        &mut self,
        _scoped_tok: u64,
        _host: &[u8],
        _port: i64,
        _new_tok: u64,
    ) -> (bool, i64) {
        (false, 38)
    }
    fn conn_read(&mut self, _conn_tok: u64, _max_len: i64, _out: &mut [u8]) -> (bool, usize, i64) {
        (false, 0, 38)
    }
    fn conn_write(&mut self, _conn_tok: u64, _data: &[u8]) -> (bool, i64) {
        (false, 38)
    }
    fn tls_connect(&mut self, _conn_tok: u64, _server_name: &[u8], _new_tok: u64) -> (bool, i64) {
        (false, 38)
    }
    fn tls_accept(&mut self, _conn_tok: u64, _new_tok: u64) -> (bool, i64) {
        (false, 38)
    }
    fn tls_read(&mut self, _tls_tok: u64, _max_len: i64, _out: &mut [u8]) -> (bool, usize, i64) {
        (false, 0, 38)
    }
    fn tls_write(&mut self, _tls_tok: u64, _data: &[u8]) -> (bool, i64) {
        (false, 38)
    }
    /// v0.9b: a finished task held this cap (among its results, or still live when it
    /// failed); nobody receives it, so the host drops its state. Default: no-op.
    fn reclaim(&mut self, _resource: ResourceId, _token_id: u64) {}
    /// v0.9b: task `seq` (spawn number, 0-based per run) failed with `err`. The program's
    /// results are unaffected. Default: no-op.
    fn task_failed(&mut self, _seq: u32, _err: EmbedError) {}
    /// v0.18 `args_count`: number of program arguments excluding `argv[0]`. Default: `0`.
    fn args_count(&mut self, _args_tok: u64) -> i64 {
        0
    }
    /// v0.18 `args_get`: copy program argument `idx` into `out` and return its length;
    /// `None` when out of range or longer than `out`. Default: `None`.
    fn args_get(&mut self, _args_tok: u64, _idx: i64, _out: &mut [u8]) -> Option<usize> {
        None
    }
    /// v0.27 `exit_set`: record the program's exit status, already checked to be in
    /// `0..=`[`MAX_EXIT_CODE`]. The program keeps running. Default: accepted and ignored.
    fn exit_set(&mut self, _exit_tok: u64, _code: i64) -> Result<(), i64> {
        Ok(())
    }
    /// v0.10 `env_get`: copy the allowlisted variable `name` into `out` and return its
    /// length; `None` when unset, not allowlisted or longer than `out`. Default: `None`.
    fn env_get(&mut self, _env_tok: u64, _name: &[u8], _out: &mut [u8]) -> Option<usize> {
        None
    }
    /// v0.10 `proc_spawn`: bind a child to the engine-minted `child_tok`. Default: `ENOSYS`.
    fn proc_spawn(
        &mut self,
        _proc_tok: u64,
        _child_tok: u64,
        _exe: &[u8],
        _argv: &[u8],
        _env: &[u8],
    ) -> Result<(), i64> {
        Err(38)
    }
    /// v0.10 `child_write`: `Ok(bytes_written)`. Default: `ENOSYS`.
    fn child_write(&mut self, _child_tok: u64, _data: &[u8]) -> Result<i64, i64> {
        Err(38)
    }
    /// v0.10 `child_close_stdin`. Default: `ENOSYS`.
    fn child_close_stdin(&mut self, _child_tok: u64) -> Result<(), i64> {
        Err(38)
    }
    /// v0.10 `child_read`: up to `out.len()` bytes of stdout; `Ok(0)` at EOF.
    /// Default: `ENOSYS`.
    fn child_read(&mut self, _child_tok: u64, _out: &mut [u8]) -> Result<usize, i64> {
        Err(38)
    }
    /// v0.10 `child_kill`. Default: `ENOSYS`.
    fn child_kill(&mut self, _child_tok: u64) -> Result<(), i64> {
        Err(38)
    }
    /// v0.10 `child_wait`: `Ok(status)` reaps the child (the VM destroys the cap).
    /// Default: `ENOSYS`.
    fn child_wait(&mut self, _child_tok: u64) -> Result<i64, i64> {
        Err(38)
    }
    fn udp_send(&mut self, _net_tok: u64, _host: &[u8], _port: i64, _data: &[u8]) -> (bool, i64) {
        (false, 38)
    }
    #[allow(clippy::too_many_arguments)]
    fn udp_recv(
        &mut self,
        _net_tok: u64,
        _bind_host: &[u8],
        _bind_port: i64,
        _max_len: i64,
        _timeout_ms: i64,
        _data_out: &mut [u8],
        _peer_out: &mut [u8],
    ) -> (bool, usize, usize, i64, i64) {
        (false, 0, 0, 0, 38)
    }
    fn crypto_random_bytes(
        &mut self,
        _rng_tok: u64,
        _len: i64,
        _out: &mut [u8],
    ) -> (bool, usize, i64) {
        (false, 0, 38)
    }
    fn crypto_sha256(&mut self, _data: &[u8], _out: &mut [u8]) -> (bool, usize) {
        (false, 0)
    }
    fn crypto_sha384(&mut self, _data: &[u8], _out: &mut [u8]) -> (bool, usize) {
        (false, 0)
    }
    fn crypto_sha512(&mut self, _data: &[u8], _out: &mut [u8]) -> (bool, usize) {
        (false, 0)
    }
    fn crypto_keygen_mldsa87(
        &mut self,
        _rng_tok: u64,
        _new_tok: u64,
        _pk_out: &mut [u8],
    ) -> (bool, usize, i64) {
        (false, 0, 38)
    }
    fn crypto_sign_mldsa87(
        &mut self,
        _key_tok: u64,
        _msg: &[u8],
        _sig_out: &mut [u8],
    ) -> (bool, usize, i64) {
        (false, 0, 38)
    }
    fn crypto_verify_mldsa87(&mut self, _pk: &[u8], _msg: &[u8], _sig: &[u8]) -> bool {
        false
    }
    fn crypto_keygen_ed25519(
        &mut self,
        _rng_tok: u64,
        _new_tok: u64,
        _pk_out: &mut [u8],
    ) -> (bool, usize, i64) {
        (false, 0, 38)
    }
    fn crypto_sign_ed25519(
        &mut self,
        _key_tok: u64,
        _msg: &[u8],
        _sig_out: &mut [u8],
    ) -> (bool, usize, i64) {
        (false, 0, 38)
    }
    fn crypto_verify_ed25519(&mut self, _pk: &[u8], _msg: &[u8], _sig: &[u8]) -> bool {
        false
    }
    fn crypto_keygen_aes256gcm(&mut self, _rng_tok: u64, _new_tok: u64) -> (bool, i64) {
        (false, 38)
    }
    fn crypto_aead_seal(
        &mut self,
        _key_tok: u64,
        _nonce_tok: u64,
        _aad: &[u8],
        _pt: &[u8],
        _out: &mut [u8],
    ) -> (bool, usize, i64) {
        (false, 0, 38)
    }
    fn crypto_aead_open(
        &mut self,
        _key_tok: u64,
        _aad: &[u8],
        _sealed: &[u8],
        _out: &mut [u8],
    ) -> (bool, usize, i64) {
        (false, 0, 38)
    }
    fn crypto_keygen_hmac_sha256(&mut self, _rng_tok: u64, _new_tok: u64) -> (bool, i64) {
        (false, 38)
    }
    fn crypto_hmac_sha256_sign(
        &mut self,
        _key_tok: u64,
        _msg: &[u8],
        _out: &mut [u8],
    ) -> (bool, usize, i64) {
        (false, 0, 38)
    }
    fn crypto_hmac_sha256_verify(&mut self, _key_tok: u64, _msg: &[u8], _tag: &[u8]) -> bool {
        false
    }
}

pub trait EmbedResolver {
    fn resolve(&self, hash: &[u8; 32]) -> Option<&XipImage<'_>>;
}

pub struct NoResolver;

impl EmbedResolver for NoResolver {
    fn resolve(&self, _hash: &[u8; 32]) -> Option<&XipImage<'_>> {
        None
    }
}

pub struct SliceResolver<'a, 'b>(pub &'b [XipImage<'a>]);

impl<'a, 'b> EmbedResolver for SliceResolver<'a, 'b> {
    fn resolve(&self, hash: &[u8; 32]) -> Option<&XipImage<'_>> {
        self.0.iter().find(|img| &img.core_hash == hash)
    }
}

fn read_slot<const REGS: usize, const STR_BUF: usize>(
    scratch: &VmScratch<REGS, STR_BUF>,
    reg_base: usize,
    num_regs: u16,
    idx: u16,
    pc: u32,
) -> Result<SlotVal, EmbedError> {
    if idx >= num_regs {
        return Err(EmbedError::RegOutOfBounds);
    }
    let slot = scratch
        .regs
        .get(reg_base + idx as usize)
        .copied()
        .ok_or(EmbedError::RegOutOfBounds)?;
    if matches!(slot, SlotVal::Empty) {
        return Err(EmbedError::UninitializedReg { pc });
    }
    Ok(slot)
}

fn write_slot<const REGS: usize, const STR_BUF: usize>(
    scratch: &mut VmScratch<REGS, STR_BUF>,
    reg_base: usize,
    num_regs: u16,
    idx: u16,
    val: SlotVal,
) -> Result<(), EmbedError> {
    if idx >= num_regs {
        return Err(EmbedError::RegOutOfBounds);
    }
    let abs = reg_base + idx as usize;
    let slot = scratch
        .regs
        .get_mut(abs)
        .ok_or(EmbedError::RegOutOfBounds)?;
    *slot = val;
    Ok(())
}

fn read_i64_slot<const REGS: usize, const STR_BUF: usize>(
    scratch: &VmScratch<REGS, STR_BUF>,
    reg_base: usize,
    num_regs: u16,
    idx: u16,
    pc: u32,
) -> Result<i64, EmbedError> {
    match read_slot(scratch, reg_base, num_regs, idx, pc)? {
        SlotVal::I64(v) => Ok(v),
        _ => Err(EmbedError::TypeMismatch { pc }),
    }
}

fn read_bool_slot<const REGS: usize, const STR_BUF: usize>(
    scratch: &VmScratch<REGS, STR_BUF>,
    reg_base: usize,
    num_regs: u16,
    idx: u16,
    pc: u32,
) -> Result<bool, EmbedError> {
    match read_slot(scratch, reg_base, num_regs, idx, pc)? {
        SlotVal::Bool(v) => Ok(v),
        _ => Err(EmbedError::TypeMismatch { pc }),
    }
}

fn read_cap_slot<const REGS: usize, const STR_BUF: usize>(
    scratch: &VmScratch<REGS, STR_BUF>,
    reg_base: usize,
    num_regs: u16,
    idx: u16,
    expected: ResourceId,
    pc: u32,
) -> Result<u64, EmbedError> {
    match read_slot(scratch, reg_base, num_regs, idx, pc)? {
        SlotVal::Cap { resource, token_id } if resource == expected => Ok(token_id),
        _ => Err(EmbedError::TypeMismatch { pc }),
    }
}

fn resolve_str_ref<'x, const REGS: usize, const STR_BUF: usize>(
    slot: SlotVal,
    image: &'x XipImage<'_>,
    scratch: &'x VmScratch<REGS, STR_BUF>,
    pc: u32,
) -> Result<&'x str, EmbedError> {
    match slot {
        SlotVal::ConstStr(idx) => image.str_at(idx),
        SlotVal::ArenaStr { off, len } => {
            let start = off as usize;
            let end = start + len as usize;
            str::from_utf8(&scratch.str_arena[start..end]).map_err(|_| EmbedError::InvalidUtf8)
        }
        _ => Err(EmbedError::TypeMismatch { pc }),
    }
}

fn resolve_bytes_ref<'x, const REGS: usize, const STR_BUF: usize>(
    slot: SlotVal,
    image: &'x XipImage<'_>,
    scratch: &'x VmScratch<REGS, STR_BUF>,
    pc: u32,
) -> Result<&'x [u8], EmbedError> {
    match slot {
        SlotVal::ConstBytes { off, len } => {
            let start = off as usize;
            let end = start + len as usize;
            Ok(&image.bytes[start..end])
        }
        SlotVal::ArenaBytes { off, len } => {
            let start = off as usize;
            let end = start + len as usize;
            Ok(&scratch.str_arena[start..end])
        }
        _ => Err(EmbedError::TypeMismatch { pc }),
    }
}

#[derive(Clone, Copy)]
struct ReturnedVals {
    vals: [SlotVal; MAX_ARGS],
    len: usize,
}

/// O(1) linearity: caps and `Buf`s are linear; a sum is linear when its precomputed bit is set.
fn val_type_is_linear_mask(
    sum_linear_mask: u16,
    sum_len: u8,
    ty: ValType,
) -> Result<bool, EmbedError> {
    match ty {
        ValType::Cap(_) | ValType::Buf => Ok(true),
        ValType::Sum(idx) => {
            if idx >= sum_len || (idx as usize) >= MAX_SUMS {
                return Err(EmbedError::SumIdxOutOfBounds);
            }
            Ok((sum_linear_mask & (1u16 << idx)) != 0)
        }
        ValType::I64 | ValType::Bool | ValType::Str | ValType::Bytes => Ok(false),
    }
}

/// FIPS 180-4 SHA-256. Used only for structural type identity across images.
struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    bit_len: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0; 64],
            buf_len: 0,
            bit_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.bit_len = self
            .bit_len
            .wrapping_add((data.len() as u64).wrapping_mul(8));
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                sha256_compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            sha256_compress(&mut self.state, &block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.bit_len;
        self.update_pad(&[0x80]);
        while self.buf_len != 56 {
            self.update_pad(&[0]);
        }
        self.update_pad(&bit_len.to_be_bytes());
        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    /// Padding bytes are not counted in `bit_len`.
    fn update_pad(&mut self, data: &[u8]) {
        let saved = self.bit_len;
        self.update(data);
        self.bit_len = saved;
    }
}

#[inline(never)]
fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut e = state[4];
    let mut f = state[5];
    let mut g = state[6];
    let mut h = state[7];
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

fn key_alg_tag(alg: KeyAlg) -> u8 {
    match alg {
        KeyAlg::MlDsa87 => 0,
        KeyAlg::Ed25519 => 1,
        KeyAlg::Aes256Gcm => 2,
        KeyAlg::HmacSha256 => 3,
        KeyAlg::HmacSha384 => 4,
        KeyAlg::HmacSha512 => 5,
        KeyAlg::MlKem1024 => 6,
        KeyAlg::KdfSecret => 7,
        KeyAlg::EcdsaP384 => 8,
    }
}

fn carry_tag(c: Carry) -> u8 {
    match c {
        Carry::Conn => 0,
        Carry::Listener => 1,
        Carry::File => 2,
        Carry::Child => 3,
        Carry::Tx => 4,
        Carry::Rx => 5,
    }
}

/// Prefix-free structural encoding of one type. `Sum` stops at the precomputed sum hash.
/// Typed-cap payloads are walked iteratively, at most `MAX_TYPES + 1` steps.
fn hash_val_type_into(
    h: &mut Sha256,
    arena: &TypeArena,
    sum_hashes: &[[u8; 32]; MAX_SUMS],
    mut ty: ValType,
) -> Result<(), EmbedError> {
    for _ in 0..=MAX_TYPES {
        match ty {
            ValType::I64 => {
                h.update(&[0]);
                return Ok(());
            }
            ValType::Bool => {
                h.update(&[1]);
                return Ok(());
            }
            ValType::Str => {
                h.update(&[2]);
                return Ok(());
            }
            ValType::Bytes => {
                h.update(&[3]);
                return Ok(());
            }
            ValType::Buf => {
                h.update(&[4]);
                return Ok(());
            }
            ValType::Sum(idx) => {
                let Some(digest) = sum_hashes.get(idx as usize) else {
                    return Err(EmbedError::SumIdxOutOfBounds);
                };
                h.update(&[5]);
                h.update(digest);
                return Ok(());
            }
            ValType::Cap(ResourceId::TxT(i)) => {
                h.update(&[6, 0xFE]);
                ty = arena.get(i).ok_or(EmbedError::TypeIdxOutOfBounds)?;
            }
            ValType::Cap(ResourceId::RxT(i)) => {
                h.update(&[6, 0xFF]);
                ty = arena.get(i).ok_or(EmbedError::TypeIdxOutOfBounds)?;
            }
            ValType::Cap(res) => {
                h.update(&[6]);
                hash_resource_into(h, res)?;
                return Ok(());
            }
        }
    }
    Err(EmbedError::CapacityExceeded("type_depth"))
}

fn hash_resource_into(h: &mut Sha256, res: ResourceId) -> Result<(), EmbedError> {
    match res {
        ResourceId::Stdout => h.update(&[0]),
        ResourceId::Kv => h.update(&[1]),
        ResourceId::Secret => h.update(&[2]),
        ResourceId::Clock => h.update(&[3]),
        ResourceId::Http => h.update(&[4]),
        ResourceId::Mono => h.update(&[5]),
        ResourceId::Stdin => h.update(&[6]),
        ResourceId::Stderr => h.update(&[7]),
        ResourceId::Log => h.update(&[8]),
        ResourceId::FsRoot => h.update(&[9]),
        ResourceId::File => h.update(&[10]),
        ResourceId::Dns => h.update(&[11]),
        ResourceId::Net => h.update(&[12]),
        ResourceId::NetScoped => h.update(&[13]),
        ResourceId::Conn => h.update(&[14]),
        ResourceId::Listener => h.update(&[15]),
        ResourceId::PublicRng => h.update(&[16]),
        ResourceId::KeyRng => h.update(&[17]),
        ResourceId::NonceCounter => h.update(&[18]),
        ResourceId::Ota => h.update(&[19]),
        ResourceId::Tls => h.update(&[20]),
        ResourceId::Sched => h.update(&[21]),
        ResourceId::Tx => h.update(&[22]),
        ResourceId::Rx => h.update(&[23]),
        ResourceId::Env => h.update(&[24]),
        ResourceId::Proc => h.update(&[25]),
        ResourceId::Child => h.update(&[26]),
        ResourceId::Args => h.update(&[27]),
        ResourceId::KeyStore => h.update(&[28]),
        ResourceId::Window => h.update(&[29]),
        ResourceId::Clipboard => h.update(&[30]),
        ResourceId::Trust => h.update(&[31]),
        ResourceId::Exit => h.update(&[32]),
        ResourceId::Key(alg) => h.update(&[40, key_alg_tag(alg)]),
        ResourceId::Pin(n) => h.update(&[41, n]),
        ResourceId::Pwm(n) => h.update(&[42, n]),
        ResourceId::I2c(n) => h.update(&[43, n]),
        ResourceId::Spi(n) => h.update(&[44, n]),
        ResourceId::Audio(n) => h.update(&[45, n]),
        ResourceId::Led(n) => h.update(&[46, n]),
        ResourceId::Touch(n) => h.update(&[47, n]),
        ResourceId::Display(n) => h.update(&[48, n]),
        ResourceId::Dir(n) => h.update(&[49, n]),
        ResourceId::TxOf(c) => h.update(&[50, carry_tag(c)]),
        ResourceId::RxOf(c) => h.update(&[51, carry_tag(c)]),
        ResourceId::TxT(_) | ResourceId::RxT(_) => {
            return Err(EmbedError::TypeIdxOutOfBounds);
        }
    }
    Ok(())
}

fn hash_sum_parts(
    arena: &TypeArena,
    sum_hashes: &[[u8; 32]; MAX_SUMS],
    variants: &[SumVariantMeta],
    variant_len: u8,
) -> Result<[u8; 32], EmbedError> {
    let mut h = Sha256::new();
    h.update(b"BIRC-SUM-V1");
    h.update(&[variant_len]);
    for v in variants.iter().take(variant_len as usize) {
        h.update(&[v.len]);
        for f in v.fields_slice() {
            hash_val_type_into(&mut h, arena, sum_hashes, *f)?;
        }
    }
    Ok(h.finalize())
}

fn hash_sum_def(
    arena: &TypeArena,
    sum_hashes: &[[u8; 32]; MAX_SUMS],
    def: &SumDefMeta,
) -> Result<[u8; 32], EmbedError> {
    hash_sum_parts(arena, sum_hashes, &def.variants, def.variant_len)
}

fn hash_sig(
    arena: &TypeArena,
    sum_hashes: &[[u8; 32]; MAX_SUMS],
    tys: &[ValType],
) -> Result<[u8; 32], EmbedError> {
    let mut h = Sha256::new();
    h.update(b"BIRC-SIG-V1");
    h.update(&[tys.len() as u8]);
    for ty in tys {
        hash_val_type_into(&mut h, arena, sum_hashes, *ty)?;
    }
    Ok(h.finalize())
}

fn find_matching_sum_idx(
    src_img: &XipImage<'_>,
    src_idx: u16,
    dst_img: &XipImage<'_>,
) -> Result<u16, EmbedError> {
    if (src_idx as usize) >= (src_img.sum_len as usize) || src_idx > u8::MAX as u16 {
        return Err(EmbedError::SumIdxOutOfBounds);
    }
    let want = src_img.sum_hashes[src_idx as usize];
    for dst_idx in 0..dst_img.sum_len as u16 {
        if dst_idx <= u8::MAX as u16 && dst_img.sum_hashes[dst_idx as usize] == want {
            return Ok(dst_idx);
        }
    }
    Err(EmbedError::SignatureMismatch)
}

fn promote_for_parent<const REGS: usize, const STR_BUF: usize>(
    slot: SlotVal,
    src_img: &XipImage<'_>,
    dst_img: Option<&XipImage<'_>>,
    scratch: &mut VmScratch<REGS, STR_BUF>,
    pc: u32,
) -> Result<SlotVal, EmbedError> {
    match slot {
        SlotVal::ConstStr(idx) => {
            let s = src_img.str_at(idx)?;
            let (off, len) = scratch.alloc_str_bytes(s.as_bytes(), pc)?;
            Ok(SlotVal::ArenaStr { off, len })
        }
        SlotVal::ConstBytes { off, len } => {
            let start = off as usize;
            let end = start + len as usize;
            let (new_off, new_len) = scratch.alloc_str_bytes(&src_img.bytes[start..end], pc)?;
            Ok(SlotVal::ArenaBytes {
                off: new_off,
                len: new_len,
            })
        }
        SlotVal::Sum {
            sum_idx,
            tag,
            field_off,
            field_len,
        } => {
            let n = field_len as usize;
            if n > MAX_SUM_FIELDS || (field_off as usize) + n > scratch.sum_used {
                return Err(EmbedError::TypeMismatch { pc });
            }
            let mut tmp = [SlotVal::Empty; MAX_SUM_FIELDS];
            tmp[..n]
                .copy_from_slice(&scratch.sum_fields[field_off as usize..field_off as usize + n]);
            for field in tmp.iter_mut().take(n) {
                *field = promote_for_parent(*field, src_img, dst_img, scratch, pc)?;
            }
            let new_sum_idx = match dst_img {
                Some(dst) => find_matching_sum_idx(src_img, sum_idx, dst)?,
                None => sum_idx,
            };
            let new_off = scratch.alloc_sum_fields(&tmp[..n], pc)?;
            Ok(SlotVal::Sum {
                sum_idx: new_sum_idx,
                tag,
                field_off: new_off,
                field_len,
            })
        }
        other => Ok(other),
    }
}

fn remap_sum_for_target<const REGS: usize, const STR_BUF: usize>(
    slot: SlotVal,
    src_img: &XipImage<'_>,
    dst_img: &XipImage<'_>,
    scratch: &mut VmScratch<REGS, STR_BUF>,
    pc: u32,
) -> Result<SlotVal, EmbedError> {
    match slot {
        SlotVal::Sum {
            sum_idx,
            tag,
            field_off,
            field_len,
        } => {
            let n = field_len as usize;
            if n > MAX_SUM_FIELDS || (field_off as usize) + n > scratch.sum_used {
                return Err(EmbedError::TypeMismatch { pc });
            }
            let mut tmp = [SlotVal::Empty; MAX_SUM_FIELDS];
            tmp[..n]
                .copy_from_slice(&scratch.sum_fields[field_off as usize..field_off as usize + n]);
            for field in tmp.iter_mut().take(n) {
                *field = remap_sum_for_target(*field, src_img, dst_img, scratch, pc)?;
            }
            let new_sum_idx = find_matching_sum_idx(src_img, sum_idx, dst_img)?;
            let new_off = scratch.alloc_sum_fields(&tmp[..n], pc)?;
            Ok(SlotVal::Sum {
                sum_idx: new_sum_idx,
                tag,
                field_off: new_off,
                field_len,
            })
        }
        other => Ok(other),
    }
}

/// `off..off+len` inside a buffer of `cap` bytes, or `None`.
fn buf_range(off: i64, len: i64, cap: usize) -> Option<(usize, usize)> {
    if off < 0 || len < 0 {
        return None;
    }
    let end = off.checked_add(len)?;
    if end as u64 > cap as u64 {
        return None;
    }
    Some((off as usize, end as usize))
}

/// The `Buf` primops (v0.8a). Same results as the host engines; the bytes are
/// mutated in place in the arena. Failures are values and leave the buffer unchanged.
fn eval_buf_prim<const REGS: usize, const STR_BUF: usize>(
    ptag: PrimOpTag,
    arg_regs: &[u16],
    dst_regs: &[u16],
    image: &XipImage<'_>,
    scratch: &mut VmScratch<REGS, STR_BUF>,
    fw: FrameWindow,
) -> Result<(), EmbedError> {
    let FrameWindow {
        reg_base,
        nregs,
        pc_u32,
    } = fw;
    let (n_in, n_out) = match ptag {
        PrimOpTag::BufNew => (2, 2),
        PrimOpTag::BufOfBytes | PrimOpTag::BufFreeze => (1, 1),
        PrimOpTag::BufLen => (1, 2),
        PrimOpTag::BufGet => (2, 3),
        PrimOpTag::BufSet | PrimOpTag::BufWrite => (3, 2),
        PrimOpTag::BufSetU16Le | PrimOpTag::BufSetU32Le | PrimOpTag::BufSetU64Le => (3, 2),
        PrimOpTag::BufRead => (3, 3),
        _ => return Err(EmbedError::BadPrimOp(ptag as u8)),
    };
    if arg_regs.len() != n_in || dst_regs.len() != n_out {
        return Err(EmbedError::ArgMismatch);
    }
    let read_buf = |scratch: &VmScratch<REGS, STR_BUF>| -> Result<(u16, u16), EmbedError> {
        match read_slot(scratch, reg_base, nregs, arg_regs[0], pc_u32)? {
            SlotVal::ArenaBuf { off, len } => Ok((off, len)),
            _ => Err(EmbedError::TypeMismatch { pc: pc_u32 }),
        }
    };
    let put = |scratch: &mut VmScratch<REGS, STR_BUF>, i: usize, v: SlotVal| {
        write_slot(scratch, reg_base, nregs, dst_regs[i], v)
    };
    match ptag {
        PrimOpTag::BufNew => {
            let len = read_i64_slot(scratch, reg_base, nregs, arg_regs[0], pc_u32)?;
            let fill = read_i64_slot(scratch, reg_base, nregs, arg_regs[1], pc_u32)?;
            if (0..=BUF_MAX_LEN).contains(&len) {
                let off = scratch.str_used;
                let end = off
                    .checked_add(len as usize)
                    .ok_or(EmbedError::StringArenaOverflow { pc: pc_u32 })?;
                if end > scratch.str_limit || end > u16::MAX as usize {
                    return Err(EmbedError::StringArenaOverflow { pc: pc_u32 });
                }
                scratch.str_arena[off..end].fill((fill & 0xff) as u8);
                scratch.str_used = end;
                if end > scratch.peak_str_used {
                    scratch.peak_str_used = end;
                }
                put(scratch, 0, SlotVal::Bool(true))?;
                put(
                    scratch,
                    1,
                    SlotVal::ArenaBuf {
                        off: off as u16,
                        len: len as u16,
                    },
                )?;
            } else {
                put(scratch, 0, SlotVal::Bool(false))?;
                put(scratch, 1, SlotVal::ArenaBuf { off: 0, len: 0 })?;
            }
        }
        PrimOpTag::BufOfBytes => {
            let b_slot = read_slot(scratch, reg_base, nregs, arg_regs[0], pc_u32)?;
            let (src_off, len, from_img) = match b_slot {
                SlotVal::ConstBytes { off, len } => (off as usize, len as usize, true),
                SlotVal::ArenaBytes { off, len } => (off as usize, len as usize, false),
                _ => return Err(EmbedError::TypeMismatch { pc: pc_u32 }),
            };
            let off = scratch.str_used;
            let end = off
                .checked_add(len)
                .ok_or(EmbedError::StringArenaOverflow { pc: pc_u32 })?;
            if end > scratch.str_limit || end > u16::MAX as usize {
                return Err(EmbedError::StringArenaOverflow { pc: pc_u32 });
            }
            if from_img {
                scratch.str_arena[off..end].copy_from_slice(&image.bytes[src_off..src_off + len]);
            } else {
                scratch.str_arena.copy_within(src_off..src_off + len, off);
            }
            scratch.str_used = end;
            if end > scratch.peak_str_used {
                scratch.peak_str_used = end;
            }
            put(
                scratch,
                0,
                SlotVal::ArenaBuf {
                    off: off as u16,
                    len: len as u16,
                },
            )?;
        }
        PrimOpTag::BufLen => {
            let (off, len) = read_buf(scratch)?;
            put(scratch, 0, SlotVal::ArenaBuf { off, len })?;
            put(scratch, 1, SlotVal::I64(len as i64))?;
        }
        PrimOpTag::BufGet => {
            let (off, len) = read_buf(scratch)?;
            let i = read_i64_slot(scratch, reg_base, nregs, arg_regs[1], pc_u32)?;
            let (ok, byte) = match buf_range(i, 1, len as usize) {
                Some((s, _)) => (true, scratch.str_arena[off as usize + s] as i64),
                None => (false, 0),
            };
            put(scratch, 0, SlotVal::ArenaBuf { off, len })?;
            put(scratch, 1, SlotVal::Bool(ok))?;
            put(scratch, 2, SlotVal::I64(byte))?;
        }
        PrimOpTag::BufSet => {
            let (off, len) = read_buf(scratch)?;
            let i = read_i64_slot(scratch, reg_base, nregs, arg_regs[1], pc_u32)?;
            let byte = read_i64_slot(scratch, reg_base, nregs, arg_regs[2], pc_u32)?;
            let ok = match buf_range(i, 1, len as usize) {
                Some((s, _)) if (0..=255).contains(&byte) => {
                    scratch.str_arena[off as usize + s] = byte as u8;
                    true
                }
                _ => false,
            };
            put(scratch, 0, SlotVal::ArenaBuf { off, len })?;
            put(scratch, 1, SlotVal::Bool(ok))?;
        }
        PrimOpTag::BufSetU16Le | PrimOpTag::BufSetU32Le | PrimOpTag::BufSetU64Le => {
            let (off, len) = read_buf(scratch)?;
            let i = read_i64_slot(scratch, reg_base, nregs, arg_regs[1], pc_u32)?;
            let val = read_i64_slot(scratch, reg_base, nregs, arg_regs[2], pc_u32)?;
            let width = match ptag {
                PrimOpTag::BufSetU16Le => 2,
                PrimOpTag::BufSetU32Le => 4,
                PrimOpTag::BufSetU64Le => 8,
                _ => unreachable!(),
            };
            let ok = match buf_range(i, width as i64, len as usize) {
                Some((s, e)) => {
                    let le = val.to_le_bytes();
                    scratch.str_arena[off as usize + s..off as usize + e]
                        .copy_from_slice(&le[..width]);
                    true
                }
                None => false,
            };
            put(scratch, 0, SlotVal::ArenaBuf { off, len })?;
            put(scratch, 1, SlotVal::Bool(ok))?;
        }
        PrimOpTag::BufWrite => {
            let (off, len) = read_buf(scratch)?;
            let at = read_i64_slot(scratch, reg_base, nregs, arg_regs[1], pc_u32)?;
            let d_slot = read_slot(scratch, reg_base, nregs, arg_regs[2], pc_u32)?;
            let (src_off, dlen, from_img) = match d_slot {
                SlotVal::ConstBytes { off, len } => (off as usize, len as usize, true),
                SlotVal::ArenaBytes { off, len } => (off as usize, len as usize, false),
                _ => return Err(EmbedError::TypeMismatch { pc: pc_u32 }),
            };
            let ok = match buf_range(at, dlen as i64, len as usize) {
                Some((s, e)) => {
                    let dst = off as usize + s..off as usize + e;
                    if from_img {
                        scratch.str_arena[dst]
                            .copy_from_slice(&image.bytes[src_off..src_off + dlen]);
                    } else {
                        scratch
                            .str_arena
                            .copy_within(src_off..src_off + dlen, dst.start);
                    }
                    true
                }
                None => false,
            };
            put(scratch, 0, SlotVal::ArenaBuf { off, len })?;
            put(scratch, 1, SlotVal::Bool(ok))?;
        }
        PrimOpTag::BufRead => {
            let (off, len) = read_buf(scratch)?;
            let at = read_i64_slot(scratch, reg_base, nregs, arg_regs[1], pc_u32)?;
            let rlen = read_i64_slot(scratch, reg_base, nregs, arg_regs[2], pc_u32)?;
            let (ok, out) = match buf_range(at, rlen, len as usize) {
                Some((s, e)) => {
                    // A copy: a view would change under a later buf_set.
                    let n = e - s;
                    let dst = scratch.str_used;
                    let end = dst
                        .checked_add(n)
                        .ok_or(EmbedError::StringArenaOverflow { pc: pc_u32 })?;
                    if end > scratch.str_limit || end > u16::MAX as usize {
                        return Err(EmbedError::StringArenaOverflow { pc: pc_u32 });
                    }
                    scratch
                        .str_arena
                        .copy_within(off as usize + s..off as usize + e, dst);
                    scratch.str_used = end;
                    if end > scratch.peak_str_used {
                        scratch.peak_str_used = end;
                    }
                    (
                        true,
                        SlotVal::ArenaBytes {
                            off: dst as u16,
                            len: n as u16,
                        },
                    )
                }
                None => (false, SlotVal::ArenaBytes { off: 0, len: 0 }),
            };
            put(scratch, 0, SlotVal::ArenaBuf { off, len })?;
            put(scratch, 1, SlotVal::Bool(ok))?;
            put(scratch, 2, out)?;
        }
        PrimOpTag::BufFreeze => {
            let (off, len) = read_buf(scratch)?;
            // Free: the buffer is consumed, so its bytes can never change again.
            put(scratch, 0, SlotVal::ArenaBytes { off, len })?;
        }
        _ => unreachable!(),
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct FrameWindow {
    reg_base: usize,
    nregs: u16,
    pc_u32: u32,
}

/// `const` IEEE 802.3 / ZIP / PNG / GZIP CRC-32 lookup table (`0xEDB88320`).
const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut j = 0;
        while j < 8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            j += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

/// Pure `#![no_std]` IEEE 802.3 CRC-32 (`""` -> `0`, `"123456789"` -> `0xCBF43926`).
pub fn crc32_ieee_nostd(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc = CRC32_TABLE[((crc ^ u32::from(b)) & 0xff) as usize] ^ (crc >> 8);
    }
    !crc
}

const BLAKE3_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];
const BLAKE3_CHUNK_START: u32 = 1;
const BLAKE3_CHUNK_END: u32 = 2;
const BLAKE3_PARENT: u32 = 4;
const BLAKE3_ROOT: u32 = 8;
const BLAKE3_CHUNK_LEN: usize = 1024;

/// The BLAKE3 compression function, truncated to the 8-word chaining value.
fn blake3_compress(
    cv: &[u32; 8],
    block: &[u32; 16],
    counter: u64,
    len: u32,
    flags: u32,
) -> [u32; 8] {
    const PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
    const MIX: [[usize; 4]; 8] = [
        [0, 4, 8, 12],
        [1, 5, 9, 13],
        [2, 6, 10, 14],
        [3, 7, 11, 15],
        [0, 5, 10, 15],
        [1, 6, 11, 12],
        [2, 7, 8, 13],
        [3, 4, 9, 14],
    ];
    let mut s = [0u32; 16];
    s[..8].copy_from_slice(cv);
    s[8..12].copy_from_slice(&BLAKE3_IV[..4]);
    s[12] = counter as u32;
    s[13] = (counter >> 32) as u32;
    s[14] = len;
    s[15] = flags;
    let mut m = *block;
    for _ in 0..7 {
        for (i, [a, b, c, d]) in MIX.into_iter().enumerate() {
            s[a] = s[a].wrapping_add(s[b]).wrapping_add(m[2 * i]);
            s[d] = (s[d] ^ s[a]).rotate_right(16);
            s[c] = s[c].wrapping_add(s[d]);
            s[b] = (s[b] ^ s[c]).rotate_right(12);
            s[a] = s[a].wrapping_add(s[b]).wrapping_add(m[2 * i + 1]);
            s[d] = (s[d] ^ s[a]).rotate_right(8);
            s[c] = s[c].wrapping_add(s[d]);
            s[b] = (s[b] ^ s[c]).rotate_right(7);
        }
        m = PERM.map(|i| m[i]);
    }
    core::array::from_fn(|i| s[i] ^ s[i + 8])
}

/// Chaining value of one chunk of at most 1024 bytes.
fn blake3_chunk(chunk: &[u8], counter: u64, root: u32) -> [u32; 8] {
    let mut cv = BLAKE3_IV;
    let blocks = chunk.len().div_ceil(64).max(1);
    for i in 0..blocks {
        let bytes = &chunk[i * 64..chunk.len().min((i + 1) * 64)];
        let mut words = [0u32; 16];
        for (j, &b) in bytes.iter().enumerate() {
            words[j / 4] |= u32::from(b) << (8 * (j % 4));
        }
        let mut flags = 0;
        if i == 0 {
            flags |= BLAKE3_CHUNK_START;
        }
        if i + 1 == blocks {
            flags |= BLAKE3_CHUNK_END | root;
        }
        cv = blake3_compress(&cv, &words, counter, bytes.len() as u32, flags);
    }
    cv
}

fn blake3_parent(left: &[u32; 8], right: &[u32; 8], root: u32) -> [u32; 8] {
    let mut words = [0u32; 16];
    words[..8].copy_from_slice(left);
    words[8..].copy_from_slice(right);
    blake3_compress(&BLAKE3_IV, &words, 0, 64, BLAKE3_PARENT | root)
}

/// Unkeyed 32-byte BLAKE3 digest of any length, without a heap. The stack holds the chaining
/// values of the complete subtrees to the left: one per level, so 54 covers `u64` lengths.
/// Never inlined: its 1.7 KiB stack must not widen the frame of the VM loop on a device.
#[inline(never)]
pub fn blake3_nostd(data: &[u8]) -> [u8; 32] {
    let mut stack = [[0u32; 8]; 54];
    let mut depth = 0usize;
    let mut rest = data;
    let mut counter = 0u64;
    while rest.len() > BLAKE3_CHUNK_LEN {
        let (chunk, tail) = rest.split_at(BLAKE3_CHUNK_LEN);
        let mut cv = blake3_chunk(chunk, counter, 0);
        rest = tail;
        counter += 1;
        // Each trailing zero bit of the chunk count completes one more subtree.
        for _ in 0..counter.trailing_zeros() {
            depth -= 1;
            cv = blake3_parent(&stack[depth], &cv, 0);
        }
        stack[depth] = cv;
        depth += 1;
    }
    let mut cv = blake3_chunk(rest, counter, if depth == 0 { BLAKE3_ROOT } else { 0 });
    while depth > 0 {
        depth -= 1;
        let root = if depth == 0 { BLAKE3_ROOT } else { 0 };
        cv = blake3_parent(&stack[depth], &cv, root);
    }
    let mut out = [0u8; 32];
    for (i, w) in cv.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// Maximal suffix for Crochemore-Perrin Two-Way substring search (`rev = false` for `>`, `true`
/// for `<`). Returns `(split, period)`.
fn two_way_max_suffix(needle: &[u8], rev: bool) -> (usize, usize) {
    let n = needle.len();
    let mut ms = 0usize;
    let mut j = 1usize;
    let mut k = 0usize;
    let mut p = 1usize;
    while j + k < n {
        let a = needle[j + k];
        let b = needle[ms + k];
        if a == b {
            if k + 1 == p {
                j += p;
                k = 0;
            } else {
                k += 1;
            }
        } else if (a > b) ^ rev {
            ms = j;
            j = ms + 1;
            k = 0;
            p = 1;
        } else {
            j += k + 1;
            k = 0;
            p = j - ms;
        }
    }
    (ms, p)
}

/// O(n + m) time, O(1) space `#![no_std]` substring search (Crochemore-Perrin Two-Way).
fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    let n = needle.len();
    if n == 0 {
        return Some(0);
    }
    if n > hay.len() {
        return None;
    }
    if n == 1 {
        let b = needle[0];
        return hay.iter().position(|&x| x == b);
    }
    let (ms1, p1) = two_way_max_suffix(needle, false);
    let (ms2, p2) = two_way_max_suffix(needle, true);
    let (ell, mut p) = if ms1 >= ms2 { (ms1, p1) } else { (ms2, p2) };
    let periodic = ell <= p && p + ell <= n && needle[..ell] == needle[p..p + ell];
    if !periodic {
        p = ell.max(n - ell) + 1;
    }
    let mut pos = 0usize;
    let mut memory = 0usize;
    let limit = hay.len() - n;
    while pos <= limit {
        let mut i = ell.max(memory);
        while i < n && needle[i] == hay[pos + i] {
            i += 1;
        }
        if i < n {
            pos += i - ell + 1;
            memory = 0;
            continue;
        }
        let mut j = ell;
        while j > memory && needle[j - 1] == hay[pos + j - 1] {
            j -= 1;
        }
        if j <= memory {
            return Some(pos);
        }
        pos += p;
        memory = if periodic { n - p } else { 0 };
    }
    None
}

/// Fuel-checked substring search shared across `interp`, `bytecode`, and `binaric-embed`.
/// Charges `scanned / 256` fuel; returns `Err(())` when fuel runs out before finishing the scan.
#[allow(clippy::result_unit_err)]
pub fn bytes_find_fuel(
    data: &[u8],
    start: i64,
    pat: &[u8],
    fuel: &mut u64,
) -> Result<(bool, i64), ()> {
    if start < 0 {
        return Ok((false, 0));
    }
    let Ok(s) = usize::try_from(start) else {
        return Ok((false, 0));
    };
    if s > data.len() {
        return Ok((false, 0));
    }
    if pat.is_empty() {
        return Ok((true, start));
    }
    let rem = data.len() - s;
    if pat.len() > rem {
        return Ok((false, 0));
    }
    let max_scanned =
        usize::try_from((*fuel).saturating_mul(256).saturating_add(255)).unwrap_or(usize::MAX);
    let window = rem.min(max_scanned);
    match find_subslice(&data[s..s + window], pat) {
        Some(pos) => {
            let cost = ((pos + pat.len()) as u64) / 256;
            *fuel = fuel.checked_sub(cost).ok_or(())?;
            Ok((true, (s + pos) as i64))
        }
        None if rem > max_scanned => Err(()),
        None => {
            let cost = (rem as u64) / 256;
            *fuel = fuel.checked_sub(cost).ok_or(())?;
            Ok((false, 0))
        }
    }
}

/// Fuel-checked single-byte set search shared across `interp`, `bytecode`, and `binaric-embed`.
/// Charges `scanned / 256` fuel; returns `Err(())` when fuel runs out before finishing the scan.
#[allow(clippy::result_unit_err)]
pub fn bytes_find_any_fuel(
    data: &[u8],
    start: i64,
    needles: &[u8],
    fuel: &mut u64,
) -> Result<(bool, i64), ()> {
    if start < 0 || needles.is_empty() {
        return Ok((false, 0));
    }
    let Ok(s) = usize::try_from(start) else {
        return Ok((false, 0));
    };
    if s >= data.len() {
        return Ok((false, 0));
    }
    let mut table = [0u64; 4];
    for &b in needles {
        table[usize::from(b >> 6)] |= 1u64 << (b & 63);
    }
    let rem = data.len() - s;
    let max_scanned =
        usize::try_from((*fuel).saturating_mul(256).saturating_add(255)).unwrap_or(usize::MAX);
    let window = rem.min(max_scanned);
    for (pos, &b) in data[s..s + window].iter().enumerate() {
        if (table[usize::from(b >> 6)] & (1u64 << (b & 63))) != 0 {
            let cost = ((pos + 1) as u64) / 256;
            *fuel = fuel.checked_sub(cost).ok_or(())?;
            return Ok((true, (s + pos) as i64));
        }
    }
    if rem > max_scanned {
        return Err(());
    }
    let cost = (rem as u64) / 256;
    *fuel = fuel.checked_sub(cost).ok_or(())?;
    Ok((false, 0))
}

fn eval_embed_prim<const REGS: usize, const STR_BUF: usize>(
    ptag: PrimOpTag,
    arg_regs: &[u16],
    dst_regs: &[u16],
    image: &XipImage<'_>,
    scratch: &mut VmScratch<REGS, STR_BUF>,
    fw: FrameWindow,
    fuel: &mut u64,
) -> Result<(), EmbedError> {
    let FrameWindow {
        reg_base,
        nregs,
        pc_u32,
    } = fw;
    match ptag {
        PrimOpTag::BufNew
        | PrimOpTag::BufOfBytes
        | PrimOpTag::BufLen
        | PrimOpTag::BufGet
        | PrimOpTag::BufSet
        | PrimOpTag::BufSetU16Le
        | PrimOpTag::BufSetU32Le
        | PrimOpTag::BufSetU64Le
        | PrimOpTag::BufWrite
        | PrimOpTag::BufRead
        | PrimOpTag::BufFreeze => {
            eval_buf_prim(ptag, arg_regs, dst_regs, image, scratch, fw)?;
        }
        PrimOpTag::Add
        | PrimOpTag::Sub
        | PrimOpTag::Mul
        | PrimOpTag::BitAnd
        | PrimOpTag::Eq
        | PrimOpTag::Lt
        | PrimOpTag::BitOr
        | PrimOpTag::BitXor
        | PrimOpTag::Shl
        | PrimOpTag::ShrU
        | PrimOpTag::ShrS
        | PrimOpTag::LtU
        | PrimOpTag::Rotl
        | PrimOpTag::Rotr => {
            if arg_regs.len() != 2 || dst_regs.len() != 1 {
                return Err(EmbedError::ArgMismatch);
            }
            let a = read_i64_slot(scratch, reg_base, nregs, arg_regs[0], pc_u32)?;
            let b = read_i64_slot(scratch, reg_base, nregs, arg_regs[1], pc_u32)?;
            let sh = (b & 63) as u32;
            let out = match ptag {
                PrimOpTag::Add => SlotVal::I64(a.wrapping_add(b)),
                PrimOpTag::Sub => SlotVal::I64(a.wrapping_sub(b)),
                PrimOpTag::Mul => SlotVal::I64(a.wrapping_mul(b)),
                PrimOpTag::BitAnd => SlotVal::I64(a & b),
                PrimOpTag::Eq => SlotVal::Bool(a == b),
                PrimOpTag::Lt => SlotVal::Bool(a < b),
                PrimOpTag::BitOr => SlotVal::I64(a | b),
                PrimOpTag::BitXor => SlotVal::I64(a ^ b),
                PrimOpTag::Shl => SlotVal::I64(a.wrapping_shl(sh)),
                PrimOpTag::ShrU => SlotVal::I64(((a as u64).wrapping_shr(sh)) as i64),
                PrimOpTag::ShrS => SlotVal::I64(a.wrapping_shr(sh)),
                PrimOpTag::LtU => SlotVal::Bool((a as u64) < (b as u64)),
                PrimOpTag::Rotl => SlotVal::I64((a as u64).rotate_left(sh) as i64),
                PrimOpTag::Rotr => SlotVal::I64((a as u64).rotate_right(sh) as i64),
                _ => unreachable!(),
            };
            write_slot(scratch, reg_base, nregs, dst_regs[0], out)?;
        }
        PrimOpTag::BitNot | PrimOpTag::Clz | PrimOpTag::Ctz | PrimOpTag::Popcnt => {
            if arg_regs.len() != 1 || dst_regs.len() != 1 {
                return Err(EmbedError::ArgMismatch);
            }
            let a = read_i64_slot(scratch, reg_base, nregs, arg_regs[0], pc_u32)?;
            let out = match ptag {
                PrimOpTag::BitNot => SlotVal::I64(!a),
                PrimOpTag::Clz => SlotVal::I64((a as u64).leading_zeros() as i64),
                PrimOpTag::Ctz => SlotVal::I64((a as u64).trailing_zeros() as i64),
                PrimOpTag::Popcnt => SlotVal::I64((a as u64).count_ones() as i64),
                _ => unreachable!(),
            };
            write_slot(scratch, reg_base, nregs, dst_regs[0], out)?;
        }
        PrimOpTag::DivS | PrimOpTag::RemS | PrimOpTag::DivU | PrimOpTag::RemU => {
            if arg_regs.len() != 2 || dst_regs.len() != 2 {
                return Err(EmbedError::ArgMismatch);
            }
            let a = read_i64_slot(scratch, reg_base, nregs, arg_regs[0], pc_u32)?;
            let b = read_i64_slot(scratch, reg_base, nregs, arg_regs[1], pc_u32)?;
            let ok = match ptag {
                PrimOpTag::DivS | PrimOpTag::RemS => !(b == 0 || (a == i64::MIN && b == -1)),
                PrimOpTag::DivU | PrimOpTag::RemU => b != 0,
                _ => unreachable!(),
            };
            if !ok {
                write_slot(scratch, reg_base, nregs, dst_regs[0], SlotVal::Bool(false))?;
                write_slot(scratch, reg_base, nregs, dst_regs[1], SlotVal::I64(0))?;
                return Ok(());
            }
            let out = match ptag {
                PrimOpTag::DivS => a / b,
                PrimOpTag::RemS => a % b,
                PrimOpTag::DivU => (a as u64 / b as u64) as i64,
                PrimOpTag::RemU => (a as u64 % b as u64) as i64,
                _ => unreachable!(),
            };
            write_slot(scratch, reg_base, nregs, dst_regs[0], SlotVal::Bool(true))?;
            write_slot(scratch, reg_base, nregs, dst_regs[1], SlotVal::I64(out))?;
        }
        PrimOpTag::StrEq => {
            if arg_regs.len() != 2 || dst_regs.len() != 1 {
                return Err(EmbedError::ArgMismatch);
            }
            let sa_slot = read_slot(scratch, reg_base, nregs, arg_regs[0], pc_u32)?;
            let sb_slot = read_slot(scratch, reg_base, nregs, arg_regs[1], pc_u32)?;
            let a = resolve_str_ref(sa_slot, image, scratch, pc_u32)?;
            let b = resolve_str_ref(sb_slot, image, scratch, pc_u32)?;
            write_slot(scratch, reg_base, nregs, dst_regs[0], SlotVal::Bool(a == b))?;
        }
        PrimOpTag::StrConcat => {
            if arg_regs.len() != 2 || dst_regs.len() != 1 {
                return Err(EmbedError::ArgMismatch);
            }
            let sa_slot = read_slot(scratch, reg_base, nregs, arg_regs[0], pc_u32)?;
            let sb_slot = read_slot(scratch, reg_base, nregs, arg_regs[1], pc_u32)?;
            let out = scratch.push_concat(image, sa_slot, sb_slot, pc_u32)?;
            write_slot(scratch, reg_base, nregs, dst_regs[0], out)?;
        }
        PrimOpTag::I64ToStr => {
            if arg_regs.is_empty() || dst_regs.len() != 1 {
                return Err(EmbedError::ArgMismatch);
            }
            let a = read_i64_slot(scratch, reg_base, nregs, arg_regs[0], pc_u32)?;
            let out = scratch.push_i64_decimal(a, pc_u32)?;
            write_slot(scratch, reg_base, nregs, dst_regs[0], out)?;
        }
        PrimOpTag::Not => {
            if arg_regs.is_empty() || dst_regs.len() != 1 {
                return Err(EmbedError::ArgMismatch);
            }
            let a = read_bool_slot(scratch, reg_base, nregs, arg_regs[0], pc_u32)?;
            write_slot(scratch, reg_base, nregs, dst_regs[0], SlotVal::Bool(!a))?;
        }
        PrimOpTag::And | PrimOpTag::Or => {
            if arg_regs.len() != 2 || dst_regs.len() != 1 {
                return Err(EmbedError::ArgMismatch);
            }
            let a = read_bool_slot(scratch, reg_base, nregs, arg_regs[0], pc_u32)?;
            let b = read_bool_slot(scratch, reg_base, nregs, arg_regs[1], pc_u32)?;
            let out = if matches!(ptag, PrimOpTag::And) {
                a && b
            } else {
                a || b
            };
            write_slot(scratch, reg_base, nregs, dst_regs[0], SlotVal::Bool(out))?;
        }
        PrimOpTag::BytesLen => {
            if arg_regs.len() != 1 || dst_regs.len() != 1 {
                return Err(EmbedError::ArgMismatch);
            }
            let slot = read_slot(scratch, reg_base, nregs, arg_regs[0], pc_u32)?;
            let len = resolve_bytes_ref(slot, image, scratch, pc_u32)?.len();
            write_slot(
                scratch,
                reg_base,
                nregs,
                dst_regs[0],
                SlotVal::I64(len as i64),
            )?;
        }
        PrimOpTag::BytesEq => {
            if arg_regs.len() != 2 || dst_regs.len() != 1 {
                return Err(EmbedError::ArgMismatch);
            }
            let sa = read_slot(scratch, reg_base, nregs, arg_regs[0], pc_u32)?;
            let sb = read_slot(scratch, reg_base, nregs, arg_regs[1], pc_u32)?;
            let a = resolve_bytes_ref(sa, image, scratch, pc_u32)?;
            let b = resolve_bytes_ref(sb, image, scratch, pc_u32)?;
            write_slot(scratch, reg_base, nregs, dst_regs[0], SlotVal::Bool(a == b))?;
        }
        PrimOpTag::BytesConcat => {
            if arg_regs.len() != 2 || dst_regs.len() != 1 {
                return Err(EmbedError::ArgMismatch);
            }
            let sa = read_slot(scratch, reg_base, nregs, arg_regs[0], pc_u32)?;
            let sb = read_slot(scratch, reg_base, nregs, arg_regs[1], pc_u32)?;
            let out = scratch.push_bytes_concat(image, sa, sb, pc_u32)?;
            write_slot(scratch, reg_base, nregs, dst_regs[0], out)?;
        }
        PrimOpTag::BytesAt => {
            if arg_regs.len() != 2 || dst_regs.len() != 2 {
                return Err(EmbedError::ArgMismatch);
            }
            let b_slot = read_slot(scratch, reg_base, nregs, arg_regs[0], pc_u32)?;
            let idx = read_i64_slot(scratch, reg_base, nregs, arg_regs[1], pc_u32)?;
            let bytes = resolve_bytes_ref(b_slot, image, scratch, pc_u32)?;
            let (ok, val) = if idx >= 0 {
                if let Ok(iu) = usize::try_from(idx) {
                    if let Some(&byte) = bytes.get(iu) {
                        (true, byte as i64)
                    } else {
                        (false, 0)
                    }
                } else {
                    (false, 0)
                }
            } else {
                (false, 0)
            };
            write_slot(scratch, reg_base, nregs, dst_regs[0], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, dst_regs[1], SlotVal::I64(val))?;
        }
        PrimOpTag::BytesSlice => {
            if arg_regs.len() != 3 || dst_regs.len() != 2 {
                return Err(EmbedError::ArgMismatch);
            }
            let b_slot = read_slot(scratch, reg_base, nregs, arg_regs[0], pc_u32)?;
            let start = read_i64_slot(scratch, reg_base, nregs, arg_regs[1], pc_u32)?;
            let len = read_i64_slot(scratch, reg_base, nregs, arg_regs[2], pc_u32)?;
            let empty = SlotVal::ArenaBytes { off: 0, len: 0 };
            let (blen, is_const, base_off) = match b_slot {
                SlotVal::ConstBytes { off, len: l } => (l as usize, true, off),
                SlotVal::ArenaBytes { off, len: l } => (l as usize, false, off),
                _ => return Err(EmbedError::TypeMismatch { pc: pc_u32 }),
            };
            let (ok, slice_slot) = if start >= 0 && len >= 0 {
                if let (Ok(su), Ok(lu)) = (usize::try_from(start), usize::try_from(len)) {
                    if let Some(end) = su.checked_add(lu) {
                        if end <= blen {
                            let out = if is_const {
                                SlotVal::ConstBytes {
                                    off: base_off + su as u16,
                                    len: lu as u16,
                                }
                            } else {
                                SlotVal::ArenaBytes {
                                    off: base_off + su as u16,
                                    len: lu as u16,
                                }
                            };
                            (true, out)
                        } else {
                            (false, empty)
                        }
                    } else {
                        (false, empty)
                    }
                } else {
                    (false, empty)
                }
            } else {
                (false, empty)
            };
            write_slot(scratch, reg_base, nregs, dst_regs[0], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, dst_regs[1], slice_slot)?;
        }
        PrimOpTag::BytesOfU8 => {
            if arg_regs.len() != 1 || dst_regs.len() != 1 {
                return Err(EmbedError::ArgMismatch);
            }
            let v = read_i64_slot(scratch, reg_base, nregs, arg_regs[0], pc_u32)?;
            let byte = [(v & 0xff) as u8];
            let (off, len) = scratch.alloc_str_bytes(&byte, pc_u32)?;
            write_slot(
                scratch,
                reg_base,
                nregs,
                dst_regs[0],
                SlotVal::ArenaBytes { off, len },
            )?;
        }
        PrimOpTag::BytesOfU16Le | PrimOpTag::BytesOfU32Le | PrimOpTag::BytesOfU64Le => {
            if arg_regs.len() != 1 || dst_regs.len() != 1 {
                return Err(EmbedError::ArgMismatch);
            }
            let v = read_i64_slot(scratch, reg_base, nregs, arg_regs[0], pc_u32)?;
            let le = v.to_le_bytes();
            let width = match ptag {
                PrimOpTag::BytesOfU16Le => 2,
                PrimOpTag::BytesOfU32Le => 4,
                PrimOpTag::BytesOfU64Le => 8,
                _ => unreachable!(),
            };
            let (off, len) = scratch.alloc_str_bytes(&le[..width], pc_u32)?;
            write_slot(
                scratch,
                reg_base,
                nregs,
                dst_regs[0],
                SlotVal::ArenaBytes { off, len },
            )?;
        }
        PrimOpTag::BytesU16Le | PrimOpTag::BytesU32Le | PrimOpTag::BytesU64Le => {
            if arg_regs.len() != 2 || dst_regs.len() != 2 {
                return Err(EmbedError::ArgMismatch);
            }
            let b_slot = read_slot(scratch, reg_base, nregs, arg_regs[0], pc_u32)?;
            let idx = read_i64_slot(scratch, reg_base, nregs, arg_regs[1], pc_u32)?;
            let bytes = resolve_bytes_ref(b_slot, image, scratch, pc_u32)?;
            let width = match ptag {
                PrimOpTag::BytesU16Le => 2,
                PrimOpTag::BytesU32Le => 4,
                PrimOpTag::BytesU64Le => 8,
                _ => unreachable!(),
            };
            let (ok, val) = match (usize::try_from(idx), width) {
                (Ok(s), _) => match s.checked_add(width).and_then(|e| bytes.get(s..e)) {
                    Some(slice) => {
                        let mut buf = [0u8; 8];
                        buf[..width].copy_from_slice(slice);
                        (true, i64::from_le_bytes(buf))
                    }
                    None => (false, 0),
                },
                _ => (false, 0),
            };
            write_slot(scratch, reg_base, nregs, dst_regs[0], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, dst_regs[1], SlotVal::I64(val))?;
        }
        PrimOpTag::BytesFind | PrimOpTag::BytesFindAny => {
            if arg_regs.len() != 3 || dst_regs.len() != 2 {
                return Err(EmbedError::ArgMismatch);
            }
            let d_slot = read_slot(scratch, reg_base, nregs, arg_regs[0], pc_u32)?;
            let start = read_i64_slot(scratch, reg_base, nregs, arg_regs[1], pc_u32)?;
            let p_slot = read_slot(scratch, reg_base, nregs, arg_regs[2], pc_u32)?;
            let data = resolve_bytes_ref(d_slot, image, scratch, pc_u32)?;
            let pat = resolve_bytes_ref(p_slot, image, scratch, pc_u32)?;
            let res = if ptag == PrimOpTag::BytesFind {
                bytes_find_fuel(data, start, pat, fuel)
            } else {
                bytes_find_any_fuel(data, start, pat, fuel)
            };
            let (found, index) = res.map_err(|()| EmbedError::OutOfFuel { pc: pc_u32 })?;
            write_slot(scratch, reg_base, nregs, dst_regs[0], SlotVal::Bool(found))?;
            write_slot(scratch, reg_base, nregs, dst_regs[1], SlotVal::I64(index))?;
        }
        PrimOpTag::StrAsBytes => {
            if arg_regs.len() != 1 || dst_regs.len() != 1 {
                return Err(EmbedError::ArgMismatch);
            }
            let s_slot = read_slot(scratch, reg_base, nregs, arg_regs[0], pc_u32)?;
            let out = match s_slot {
                SlotVal::ConstStr(idx) => {
                    let _ = image.str_at(idx)?;
                    let (off, len) = image.str_slices[idx as usize];
                    SlotVal::ConstBytes { off, len }
                }
                SlotVal::ArenaStr { off, len } => SlotVal::ArenaBytes { off, len },
                _ => return Err(EmbedError::TypeMismatch { pc: pc_u32 }),
            };
            write_slot(scratch, reg_base, nregs, dst_regs[0], out)?;
        }
        PrimOpTag::StrFromBytes => {
            if arg_regs.len() != 1 || dst_regs.len() != 2 {
                return Err(EmbedError::ArgMismatch);
            }
            let b_slot = read_slot(scratch, reg_base, nregs, arg_regs[0], pc_u32)?;
            let (ok, str_slot) = match b_slot {
                SlotVal::ConstBytes { off, len } => {
                    let start = off as usize;
                    let end = start + len as usize;
                    if str::from_utf8(&image.bytes[start..end]).is_ok() {
                        let (aoff, alen) =
                            scratch.alloc_str_bytes(&image.bytes[start..end], pc_u32)?;
                        (
                            true,
                            SlotVal::ArenaStr {
                                off: aoff,
                                len: alen,
                            },
                        )
                    } else {
                        (false, SlotVal::ArenaStr { off: 0, len: 0 })
                    }
                }
                SlotVal::ArenaBytes { off, len } => {
                    let start = off as usize;
                    let end = start + len as usize;
                    if str::from_utf8(&scratch.str_arena[start..end]).is_ok() {
                        (true, SlotVal::ArenaStr { off, len })
                    } else {
                        (false, SlotVal::ArenaStr { off: 0, len: 0 })
                    }
                }
                _ => return Err(EmbedError::TypeMismatch { pc: pc_u32 }),
            };
            write_slot(scratch, reg_base, nregs, dst_regs[0], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, dst_regs[1], str_slot)?;
        }
    }
    Ok(())
}

/// Where a frame's `Return` values go, and what it takes to finish the frame's owner.
///
/// v0.14 phase 1: the VM no longer recurses in Rust for `Call` and `Par`. Every frame lives in
/// a `FrameStack` and everything a suspended frame needs to resume sits in its `Frame` (or is
/// re-read from its bytecode), never in a Rust local between instructions, so a frame stack is
/// a self-contained thing that can be parked and resumed. Phase 2 gives each task its own.
#[derive(Clone, Copy)]
enum Link {
    /// A task's base frame (the image's entry frame, for the root): its `Return` ends the task.
    Root,
    /// A `Call` callee: results are remapped into the caller's image and land in the
    /// destination registers its `Call` instruction names (re-read from the caller's bytecode
    /// at the caller's `pc`, so a frame stays small: there are eight tasks' worth of them).
    Call,
    /// A `Par` branch of the parent's image. `pos` is the byte offset in that image of this
    /// branch's `dstc` list (right after its args); `left` is how many branches follow.
    Par { pos: u32, left: u16 },
}

#[derive(Clone, Copy)]
struct Frame<'f> {
    image: &'f XipImage<'f>,
    /// The next instruction; for a suspended frame, the `Call`/`Par`/`Spawn` it waits in, or
    /// the `chan_recv` it is parked on (it runs again when the task wakes).
    pc: usize,
    reg_base: usize,
    nregs: u16,
    link: Link,
}

/// The frames of one task: its base frame plus at most `MAX_CALL_DEPTH` nested ones, the last
/// entry being the running frame. Register windows are stacked inside the task's own slice
/// `[base, limit)` of the register file: a child's starts where its parent's ends.
struct FrameStack<'f> {
    frames: [Frame<'f>; MAX_CALL_DEPTH + 1],
    len: usize,
    base: usize,
    limit: usize,
}

impl<'f> FrameStack<'f> {
    fn new(filler: &'f XipImage<'f>) -> Self {
        Self {
            frames: [Frame {
                image: filler,
                pc: 0,
                reg_base: 0,
                nregs: 0,
                link: Link::Root,
            }; MAX_CALL_DEPTH + 1],
            len: 0,
            base: 0,
            limit: 0,
        }
    }

    fn top(&self) -> &Frame<'f> {
        &self.frames[self.len - 1]
    }

    fn top_mut(&mut self) -> &mut Frame<'f> {
        &mut self.frames[self.len - 1]
    }

    fn pop(&mut self) -> Option<Frame<'f>> {
        self.len = self.len.checked_sub(1)?;
        Some(self.frames[self.len])
    }

    /// Where the register windows of this task end right now (the base before any frame).
    fn reg_end(&self) -> usize {
        match self.len {
            0 => self.base,
            n => self.frames[n - 1].reg_base + self.frames[n - 1].nregs as usize,
        }
    }

    /// Pushes a frame running `image` from `entry_pc` on `nregs` registers just past the
    /// running frame's window. The first `preloaded` registers are already filled (a `Par`
    /// branch's args); `args` then fill registers `0..`, and the rest start empty.
    #[allow(clippy::too_many_arguments)]
    fn enter<const REGS: usize, const STR_BUF: usize>(
        &mut self,
        image: &'f XipImage<'f>,
        args: &[SlotVal],
        preloaded: u16,
        entry_pc: u32,
        nregs: u16,
        link: Link,
        scratch: &mut VmScratch<REGS, STR_BUF>,
    ) -> Result<(), EmbedError> {
        if self.len > MAX_CALL_DEPTH {
            return Err(EmbedError::CallDepthExceeded { pc: 0 });
        }
        let reg_base = self.reg_end();
        let needed_end = reg_base + nregs as usize;
        if needed_end > self.limit {
            return Err(EmbedError::CapacityExceeded("VmScratch register file"));
        }
        // The peak is the largest window one task has used (a task's slice sits elsewhere).
        if needed_end - self.base > scratch.peak_regs_used {
            scratch.peak_regs_used = needed_end - self.base;
        }
        if args.len() > nregs as usize || preloaded > nregs {
            return Err(EmbedError::ArgMismatch);
        }
        for r in &mut scratch.regs[reg_base + preloaded as usize..needed_end] {
            *r = SlotVal::Empty;
        }
        for (i, &val) in args.iter().enumerate() {
            scratch.regs[reg_base + i] = val;
        }
        self.frames[self.len] = Frame {
            image,
            pc: entry_pc as usize,
            reg_base,
            nregs,
            link,
        };
        self.len += 1;
        Ok(())
    }
}

/// Why `run_loop` handed control back to the scheduler.
enum Flow {
    /// The task's base frame returned (its values are in `out`).
    Done,
    /// The task's `chan_recv` found an empty queue and registered as a waiter; its frame's `pc`
    /// is still on the `chan_recv`, so the task runs it again when woken.
    Blocked,
    /// The task is at a `Spawn`; the scheduler performs it and resumes the task after it.
    Spawn,
}

/// Runs one task: its top frame, and whatever frames it pushes, until its base frame returns,
/// it parks in `chan_recv`, it reaches a `Spawn`, or an error leaves the loop. The scheduler
/// calls it again to resume the task.
fn run_loop<'f, const REGS: usize, const STR_BUF: usize>(
    st: &mut FrameStack<'f>,
    out: &mut ReturnedVals,
    host: &mut dyn EmbedHost,
    resolver: &'f dyn EmbedResolver,
    scratch: &mut VmScratch<REGS, STR_BUF>,
    fuel: &mut u64,
    ledger: &mut TokenLedger<'_>,
) -> Result<Flow, EmbedError> {
    let (mut image, mut pc, mut reg_base, mut nregs) = {
        let t = st.top();
        (t.image, t.pc, t.reg_base, t.nregs)
    };
    // Loads the running frame (after a push or a pop) into the loop's locals.
    macro_rules! reload {
        () => {{
            let t = st.top();
            image = t.image;
            pc = t.pc;
            reg_base = t.reg_base;
            nregs = t.nregs;
        }};
    }

    loop {
        if pc >= image.code_len as usize {
            return Err(EmbedError::JumpOutOfBounds);
        }
        scratch.instrs_executed += 1;
        let pc_u32 = pc as u32;
        let mut r = Reader::new(image.bytes);
        r.pos = image.code_offsets[pc] as usize;
        let op = r.read_u8()?;

        match op {
            0 => {
                // ConstI64
                let dst = r.read_u16()?;
                let val = r.read_i64()?;
                write_slot(scratch, reg_base, nregs, dst, SlotVal::I64(val))?;
                pc += 1;
            }
            1 => {
                // ConstBool
                let dst = r.read_u16()?;
                let val = r.read_bool()?;
                write_slot(scratch, reg_base, nregs, dst, SlotVal::Bool(val))?;
                pc += 1;
            }
            2 => {
                // ConstStr (zero-copy handle into XIP image)
                let dst = r.read_u16()?;
                let str_idx = r.read_u16()?;
                write_slot(scratch, reg_base, nregs, dst, SlotVal::ConstStr(str_idx))?;
                pc += 1;
            }
            3 => {
                // Move
                let dst = r.read_u16()?;
                let src = r.read_u16()?;
                let val = read_slot(scratch, reg_base, nregs, src, pc_u32)?;
                write_slot(scratch, reg_base, nregs, dst, val)?;
                pc += 1;
            }
            4 => {
                // PrimOp
                let ptag = PrimOpTag::from_u8(r.read_u8()?)?;
                let dst = r.read_u16()?;
                let lhs = r.read_u16()?;
                let rhs = r.read_u16()?;
                eval_embed_prim(
                    ptag,
                    &[lhs, rhs],
                    &[dst],
                    image,
                    scratch,
                    FrameWindow {
                        reg_base,
                        nregs,
                        pc_u32,
                    },
                    fuel,
                )?;
                pc += 1;
            }
            5 => {
                // StdoutWrite
                let cap_dst = r.read_u16()?;
                let cap_src = r.read_u16()?;
                let msg = r.read_u16()?;
                let token_id = read_cap_slot(
                    scratch,
                    reg_base,
                    nregs,
                    cap_src,
                    ResourceId::Stdout,
                    pc_u32,
                )?;
                let msg_slot = read_slot(scratch, reg_base, nregs, msg, pc_u32)?;
                let s = resolve_str_ref(msg_slot, image, scratch, pc_u32)?;
                host.stdout_write(s);
                write_slot(
                    scratch,
                    reg_base,
                    nregs,
                    cap_dst,
                    SlotVal::Cap {
                        resource: ResourceId::Stdout,
                        token_id,
                    },
                )?;
                pc += 1;
            }
            6 => {
                // KvGet
                let cap_dst = r.read_u16()?;
                let val_dst = r.read_u16()?;
                let cap_src = r.read_u16()?;
                let key = r.read_u16()?;
                let token_id =
                    read_cap_slot(scratch, reg_base, nregs, cap_src, ResourceId::Kv, pc_u32)?;
                let key_slot = read_slot(scratch, reg_base, nregs, key, pc_u32)?;
                let k = resolve_str_ref(key_slot, image, scratch, pc_u32)?;
                let v = host.kv_get(k);
                write_slot(
                    scratch,
                    reg_base,
                    nregs,
                    cap_dst,
                    SlotVal::Cap {
                        resource: ResourceId::Kv,
                        token_id,
                    },
                )?;
                write_slot(scratch, reg_base, nregs, val_dst, SlotVal::I64(v))?;
                pc += 1;
            }
            7 => {
                // KvPut
                let cap_dst = r.read_u16()?;
                let cap_src = r.read_u16()?;
                let key = r.read_u16()?;
                let val = r.read_u16()?;
                let token_id =
                    read_cap_slot(scratch, reg_base, nregs, cap_src, ResourceId::Kv, pc_u32)?;
                let key_slot = read_slot(scratch, reg_base, nregs, key, pc_u32)?;
                let k = resolve_str_ref(key_slot, image, scratch, pc_u32)?;
                let v = read_i64_slot(scratch, reg_base, nregs, val, pc_u32)?;
                host.kv_put(k, v);
                write_slot(
                    scratch,
                    reg_base,
                    nregs,
                    cap_dst,
                    SlotVal::Cap {
                        resource: ResourceId::Kv,
                        token_id,
                    },
                )?;
                pc += 1;
            }
            8 => {
                // Call
                if collect_due(scratch) {
                    collect(scratch, st);
                }
                if *fuel == 0 {
                    return Err(EmbedError::OutOfFuel { pc: pc_u32 });
                }
                *fuel -= 1;
                scratch.calls_executed += 1;

                let target_idx = r.read_u16()? as usize;
                if target_idx >= image.call_len as usize {
                    return Err(EmbedError::CallIdxOutOfBounds);
                }
                let meta = &image.call_targets[target_idx];

                let argc = r.read_u16()? as usize;
                if argc != meta.arg_len as usize {
                    return Err(EmbedError::ArgMismatch);
                }
                let mut call_args = [SlotVal::Empty; MAX_CALL_ARGS];
                let mut raw_call_args = [SlotVal::Empty; MAX_CALL_ARGS];
                for (i, slot) in raw_call_args.iter_mut().take(argc).enumerate() {
                    let arg_reg = r.read_u16()?;
                    let val = read_slot(scratch, reg_base, nregs, arg_reg, pc_u32)?;
                    if val.ty() != Some(meta.arg_types[i]) {
                        return Err(EmbedError::TypeMismatch { pc: pc_u32 });
                    }
                    *slot = val;
                }

                let dstc = r.read_u16()? as usize;
                if dstc != meta.result_len as usize || dstc > MAX_CALL_ARGS {
                    return Err(EmbedError::ArgMismatch);
                }

                let callee = resolver
                    .resolve(&meta.target)
                    .ok_or(EmbedError::CalleeNotFound)?;
                if callee.core_hash != meta.target {
                    return Err(EmbedError::HashMismatch);
                }
                let (call_args_hash, call_res_hash) = image.call_sig_hashes[target_idx];
                if callee.declared_effects != meta.effects
                    || callee.args_hash != call_args_hash
                    || callee.results_hash != call_res_hash
                {
                    return Err(EmbedError::SignatureMismatch);
                }

                for i in 0..argc {
                    // Promote ConstStr/ConstBytes and remap caller sum_idx -> callee sum_idx.
                    call_args[i] =
                        promote_for_parent(raw_call_args[i], image, Some(callee), scratch, pc_u32)?;
                }

                // The callee's frame runs on the loop's next turn; its `Return` lands in
                // the registers the `Call` names (see `complete`) and resumes this frame after the `Call`.
                st.top_mut().pc = pc;
                st.enter(
                    callee,
                    &call_args[..argc],
                    0,
                    0,
                    callee.num_regs,
                    Link::Call,
                    scratch,
                )?;
                reload!();
                continue;
            }
            9 => {
                // JumpIfFalse
                let cond = r.read_u16()?;
                let target_pc = r.read_u32()? as usize;
                let b = read_bool_slot(scratch, reg_base, nregs, cond, pc_u32)?;
                if !b {
                    charge_backward_branch(fuel, target_pc, pc, pc_u32)?;
                    pc = target_pc;
                } else {
                    pc += 1;
                }
            }
            10 => {
                // JumpIfTrue
                let cond = r.read_u16()?;
                let target_pc = r.read_u32()? as usize;
                // Charged whether or not the branch is taken.
                charge_backward_branch(fuel, target_pc, pc, pc_u32)?;
                let b = read_bool_slot(scratch, reg_base, nregs, cond, pc_u32)?;
                if b {
                    if target_pc <= pc && collect_due(scratch) {
                        collect(scratch, st);
                    }
                    pc = target_pc;
                } else {
                    pc += 1;
                }
            }
            11 => {
                // Jump
                let target_pc = r.read_u32()? as usize;
                charge_backward_branch(fuel, target_pc, pc, pc_u32)?;
                if target_pc <= pc && collect_due(scratch) {
                    collect(scratch, st);
                }
                pc = target_pc;
            }
            12 => {
                // Return
                let len = r.read_u16()? as usize;
                if len > MAX_ARGS {
                    return Err(EmbedError::CapacityExceeded("Return srcs"));
                }
                // A `Call` callee's constant-string handles are promoted into the caller's
                // arena; every other frame hands its values on as they are.
                let keep = !matches!(st.top().link, Link::Call);
                for out_val in out.vals.iter_mut().take(len) {
                    let src = r.read_u16()?;
                    let raw = read_slot(scratch, reg_base, nregs, src, pc_u32)?;
                    *out_val = if keep {
                        raw
                    } else {
                        promote_for_parent(raw, image, None, scratch, pc_u32)?
                    };
                }
                out.len = len;
                if complete(st, out, scratch)? {
                    return Ok(Flow::Done);
                }
                reload!();
                continue;
            }
            13 => {
                // I64ToStr
                let dst = r.read_u16()?;
                let src = r.read_u16()?;
                let v = read_i64_slot(scratch, reg_base, nregs, src, pc_u32)?;
                let out = scratch.push_i64_decimal(v, pc_u32)?;
                write_slot(scratch, reg_base, nregs, dst, out)?;
                pc += 1;
            }
            14 => {
                // SecretGet
                let cap_dst = r.read_u16()?;
                let val_dst = r.read_u16()?;
                let cap_src = r.read_u16()?;
                let key = r.read_u16()?;
                let token_id = read_cap_slot(
                    scratch,
                    reg_base,
                    nregs,
                    cap_src,
                    ResourceId::Secret,
                    pc_u32,
                )?;
                let key_slot = read_slot(scratch, reg_base, nregs, key, pc_u32)?;
                let k = resolve_str_ref(key_slot, image, scratch, pc_u32)?;
                let off = scratch.str_used;
                let max_avail = scratch.str_limit.saturating_sub(off);
                let mut key_copy = [0u8; 64];
                if k.len() > key_copy.len() {
                    return Err(EmbedError::CapacityExceeded("secret key len"));
                }
                key_copy[..k.len()].copy_from_slice(k.as_bytes());
                let key_str =
                    str::from_utf8(&key_copy[..k.len()]).map_err(|_| EmbedError::InvalidUtf8)?;
                let written =
                    host.secret_get(key_str, &mut scratch.str_arena[off..off + max_avail]);
                if written > max_avail {
                    return Err(EmbedError::StringArenaOverflow { pc: pc_u32 });
                }
                if str::from_utf8(&scratch.str_arena[off..off + written]).is_err() {
                    return Err(EmbedError::InvalidUtf8);
                }
                scratch.str_used = off + written;
                if scratch.str_used > scratch.peak_str_used {
                    scratch.peak_str_used = scratch.str_used;
                }
                write_slot(
                    scratch,
                    reg_base,
                    nregs,
                    cap_dst,
                    SlotVal::Cap {
                        resource: ResourceId::Secret,
                        token_id,
                    },
                )?;
                write_slot(
                    scratch,
                    reg_base,
                    nregs,
                    val_dst,
                    SlotVal::ArenaStr {
                        off: off as u16,
                        len: written as u16,
                    },
                )?;
                pc += 1;
            }
            15 => {
                // ClockNowMs
                let cap_dst = r.read_u16()?;
                let ts_dst = r.read_u16()?;
                let cap_src = r.read_u16()?;
                let token_id =
                    read_cap_slot(scratch, reg_base, nregs, cap_src, ResourceId::Clock, pc_u32)?;
                let ms = host.clock_now_ms();
                write_slot(
                    scratch,
                    reg_base,
                    nregs,
                    cap_dst,
                    SlotVal::Cap {
                        resource: ResourceId::Clock,
                        token_id,
                    },
                )?;
                write_slot(scratch, reg_base, nregs, ts_dst, SlotVal::I64(ms))?;
                pc += 1;
            }
            16 => {
                // HttpRespond
                let cap_dst = r.read_u16()?;
                let cap_src = r.read_u16()?;
                let status = r.read_u16()?;
                let body = r.read_u16()?;
                let token_id =
                    read_cap_slot(scratch, reg_base, nregs, cap_src, ResourceId::Http, pc_u32)?;
                let st = read_i64_slot(scratch, reg_base, nregs, status, pc_u32)?;
                let b_slot = read_slot(scratch, reg_base, nregs, body, pc_u32)?;
                let b = resolve_str_ref(b_slot, image, scratch, pc_u32)?;
                host.http_respond(st, b);
                write_slot(
                    scratch,
                    reg_base,
                    nregs,
                    cap_dst,
                    SlotVal::Cap {
                        resource: ResourceId::Http,
                        token_id,
                    },
                )?;
                pc += 1;
            }
            17 => {
                // Not
                let dst = r.read_u16()?;
                let src = r.read_u16()?;
                let v = read_bool_slot(scratch, reg_base, nregs, src, pc_u32)?;
                write_slot(scratch, reg_base, nregs, dst, SlotVal::Bool(!v))?;
                pc += 1;
            }
            18 => {
                // ConstBytes (zero-copy slice into XIP image)
                let dst = r.read_u16()?;
                let bytes_idx = r.read_u16()?;
                if bytes_idx >= image.bytes_len {
                    return Err(EmbedError::BytesIdxOutOfBounds);
                }
                let (off, len) = image.byte_slices[bytes_idx as usize];
                write_slot(
                    scratch,
                    reg_base,
                    nregs,
                    dst,
                    SlotVal::ConstBytes { off, len },
                )?;
                pc += 1;
            }
            19 => {
                // PrimUnary
                let ptag = PrimOpTag::from_u8(r.read_u8()?)?;
                let dst = r.read_u16()?;
                let src = r.read_u16()?;
                eval_embed_prim(
                    ptag,
                    &[src],
                    &[dst],
                    image,
                    scratch,
                    FrameWindow {
                        reg_base,
                        nregs,
                        pc_u32,
                    },
                    fuel,
                )?;
                pc += 1;
            }
            20 => {
                // PrimMulti
                let ptag = PrimOpTag::from_u8(r.read_u8()?)?;
                let mut arg_regs = [0u16; MAX_CALL_ARGS];
                let argc = r.read_reg_list_into(&mut arg_regs, nregs, "PrimMulti.args")?;
                let mut dst_regs = [0u16; MAX_CALL_ARGS];
                let dstc = r.read_reg_list_into(&mut dst_regs, nregs, "PrimMulti.dsts")?;
                eval_embed_prim(
                    ptag,
                    &arg_regs[..argc],
                    &dst_regs[..dstc],
                    image,
                    scratch,
                    FrameWindow {
                        reg_base,
                        nregs,
                        pc_u32,
                    },
                    fuel,
                )?;
                pc += 1;
            }
            21 => {
                // KvLookup
                let cap_dst = r.read_u16()?;
                let hit_dst = r.read_u16()?;
                let val_dst = r.read_u16()?;
                let cap_src = r.read_u16()?;
                let key = r.read_u16()?;
                let token_id =
                    read_cap_slot(scratch, reg_base, nregs, cap_src, ResourceId::Kv, pc_u32)?;
                let key_slot = read_slot(scratch, reg_base, nregs, key, pc_u32)?;
                let k = resolve_str_ref(key_slot, image, scratch, pc_u32)?;
                let (hit, v) = host.kv_lookup(k);
                write_slot(
                    scratch,
                    reg_base,
                    nregs,
                    cap_dst,
                    SlotVal::Cap {
                        resource: ResourceId::Kv,
                        token_id,
                    },
                )?;
                write_slot(scratch, reg_base, nregs, hit_dst, SlotVal::Bool(hit))?;
                write_slot(scratch, reg_base, nregs, val_dst, SlotVal::I64(v))?;
                pc += 1;
            }
            22 => {
                // SecretEq
                let cap_dst = r.read_u16()?;
                let eq_dst = r.read_u16()?;
                let cap_src = r.read_u16()?;
                let name = r.read_u16()?;
                let provided = r.read_u16()?;
                let token_id = read_cap_slot(
                    scratch,
                    reg_base,
                    nregs,
                    cap_src,
                    ResourceId::Secret,
                    pc_u32,
                )?;
                let name_slot = read_slot(scratch, reg_base, nregs, name, pc_u32)?;
                let prov_slot = read_slot(scratch, reg_base, nregs, provided, pc_u32)?;
                let nm = resolve_bytes_ref(name_slot, image, scratch, pc_u32)?;
                let prov = resolve_bytes_ref(prov_slot, image, scratch, pc_u32)?;
                let eq = host.secret_eq(nm, prov);
                write_slot(
                    scratch,
                    reg_base,
                    nregs,
                    cap_dst,
                    SlotVal::Cap {
                        resource: ResourceId::Secret,
                        token_id,
                    },
                )?;
                write_slot(scratch, reg_base, nregs, eq_dst, SlotVal::Bool(eq))?;
                pc += 1;
            }
            23 => {
                // MonoNowNs
                let cap_dst = r.read_u16()?;
                let ns_dst = r.read_u16()?;
                let cap_src = r.read_u16()?;
                let token_id =
                    read_cap_slot(scratch, reg_base, nregs, cap_src, ResourceId::Mono, pc_u32)?;
                let ns = host.mono_now_ns();
                write_slot(
                    scratch,
                    reg_base,
                    nregs,
                    cap_dst,
                    SlotVal::Cap {
                        resource: ResourceId::Mono,
                        token_id,
                    },
                )?;
                write_slot(scratch, reg_base, nregs, ns_dst, SlotVal::I64(ns))?;
                pc += 1;
            }
            24 => {
                // SleepMs
                let cap_dst = r.read_u16()?;
                let cap_src = r.read_u16()?;
                let ms = r.read_u16()?;
                let token_id =
                    read_cap_slot(scratch, reg_base, nregs, cap_src, ResourceId::Mono, pc_u32)?;
                let ms_v = read_i64_slot(scratch, reg_base, nregs, ms, pc_u32)?;
                host.sleep_ms(ms_v);
                write_slot(
                    scratch,
                    reg_base,
                    nregs,
                    cap_dst,
                    SlotVal::Cap {
                        resource: ResourceId::Mono,
                        token_id,
                    },
                )?;
                pc += 1;
            }
            25 => {
                // StreamWrite
                let cap_dst = r.read_u16()?;
                let ok_dst = r.read_u16()?;
                let n_dst = r.read_u16()?;
                let cap_src = r.read_u16()?;
                let data = r.read_u16()?;
                let token_id = read_cap_slot(
                    scratch,
                    reg_base,
                    nregs,
                    cap_src,
                    ResourceId::Stdout,
                    pc_u32,
                )?;
                let data_slot = read_slot(scratch, reg_base, nregs, data, pc_u32)?;
                let d = resolve_bytes_ref(data_slot, image, scratch, pc_u32)?;
                let (ok, n) = host.stream_write(d);
                write_slot(
                    scratch,
                    reg_base,
                    nregs,
                    cap_dst,
                    SlotVal::Cap {
                        resource: ResourceId::Stdout,
                        token_id,
                    },
                )?;
                write_slot(scratch, reg_base, nregs, ok_dst, SlotVal::Bool(ok))?;
                write_slot(scratch, reg_base, nregs, n_dst, SlotVal::I64(n))?;
                pc += 1;
            }
            26 => {
                // StderrWrite
                let cap_dst = r.read_u16()?;
                let ok_dst = r.read_u16()?;
                let n_dst = r.read_u16()?;
                let cap_src = r.read_u16()?;
                let data = r.read_u16()?;
                let token_id = read_cap_slot(
                    scratch,
                    reg_base,
                    nregs,
                    cap_src,
                    ResourceId::Stderr,
                    pc_u32,
                )?;
                let data_slot = read_slot(scratch, reg_base, nregs, data, pc_u32)?;
                let d = resolve_bytes_ref(data_slot, image, scratch, pc_u32)?;
                let (ok, n) = host.stderr_write(d);
                write_slot(
                    scratch,
                    reg_base,
                    nregs,
                    cap_dst,
                    SlotVal::Cap {
                        resource: ResourceId::Stderr,
                        token_id,
                    },
                )?;
                write_slot(scratch, reg_base, nregs, ok_dst, SlotVal::Bool(ok))?;
                write_slot(scratch, reg_base, nregs, n_dst, SlotVal::I64(n))?;
                pc += 1;
            }
            27 => {
                // StreamRead
                let cap_dst = r.read_u16()?;
                let ok_dst = r.read_u16()?;
                let data_dst = r.read_u16()?;
                let err_dst = r.read_u16()?;
                let cap_src = r.read_u16()?;
                let max_len = r.read_u16()?;
                let token_id =
                    read_cap_slot(scratch, reg_base, nregs, cap_src, ResourceId::Stdin, pc_u32)?;
                let max_l = read_i64_slot(scratch, reg_base, nregs, max_len, pc_u32)?;
                let off = scratch.str_used;
                let max_avail = scratch.str_limit.saturating_sub(off);
                let req_cap = if max_l <= 0 {
                    0
                } else {
                    usize::try_from(max_l).unwrap_or(max_avail).min(max_avail)
                };
                let (ok, written, err_code) =
                    stream_read_guarded(scratch, host, max_l, off, req_cap);
                if written > req_cap {
                    return Err(EmbedError::StringArenaOverflow { pc: pc_u32 });
                }
                let data_slot = if ok {
                    scratch.str_used = off + written;
                    if scratch.str_used > scratch.peak_str_used {
                        scratch.peak_str_used = scratch.str_used;
                    }
                    SlotVal::ArenaBytes {
                        off: off as u16,
                        len: written as u16,
                    }
                } else {
                    SlotVal::ArenaBytes { off: 0, len: 0 }
                };
                write_slot(
                    scratch,
                    reg_base,
                    nregs,
                    cap_dst,
                    SlotVal::Cap {
                        resource: ResourceId::Stdin,
                        token_id,
                    },
                )?;
                write_slot(scratch, reg_base, nregs, ok_dst, SlotVal::Bool(ok))?;
                write_slot(scratch, reg_base, nregs, data_dst, data_slot)?;
                write_slot(scratch, reg_base, nregs, err_dst, SlotVal::I64(err_code))?;
                pc += 1;
            }
            28 => {
                // Inject
                let dst = r.read_u16()?;
                let sum_idx = r.read_u16()?;
                let tag = r.read_u16()?;
                let mut arg_regs = [0u16; MAX_SUM_FIELDS];
                let argc = r.read_reg_list_into(&mut arg_regs, nregs, "Inject.args")?;
                let sdef = image.sum_def(sum_idx)?;
                if (tag as usize) >= (sdef.variant_len as usize) {
                    return Err(EmbedError::BadSumTag);
                }
                let variant = sdef.variants[tag as usize];
                if argc != variant.len as usize {
                    return Err(EmbedError::ArgMismatch);
                }
                let mut field_vals = [SlotVal::Empty; MAX_SUM_FIELDS];
                for i in 0..argc {
                    let val = read_slot(scratch, reg_base, nregs, arg_regs[i], pc_u32)?;
                    if val.ty() != Some(variant.fields[i]) {
                        return Err(EmbedError::TypeMismatch { pc: pc_u32 });
                    }
                    field_vals[i] = val;
                }
                let field_off = scratch.alloc_sum_fields(&field_vals[..argc], pc_u32)?;
                write_slot(
                    scratch,
                    reg_base,
                    nregs,
                    dst,
                    SlotVal::Sum {
                        sum_idx,
                        tag,
                        field_off,
                        field_len: argc as u8,
                    },
                )?;
                pc += 1;
            }
            29 => {
                // SwitchTag
                let scrutinee = r.read_u16()?;
                let len = r.read_u16()? as usize;
                if len == 0 || len > MAX_SUM_VARIANTS {
                    return Err(EmbedError::BadSumTag);
                }
                let mut targets = [0u32; MAX_SUM_VARIANTS];
                for slot in targets.iter_mut().take(len) {
                    *slot = r.read_u32()?;
                }
                let tag = match read_slot(scratch, reg_base, nregs, scrutinee, pc_u32)? {
                    SlotVal::Sum { tag, .. } => tag as usize,
                    _ => return Err(EmbedError::TypeMismatch { pc: pc_u32 }),
                };
                if tag >= len {
                    return Err(EmbedError::BadSumTag);
                }
                let target_pc = targets[tag] as usize;
                charge_backward_branch(fuel, target_pc, pc, pc_u32)?;
                pc = target_pc;
            }
            30 => {
                // UnpackSum
                let scrutinee = r.read_u16()?;
                let expected_tag = r.read_u16()?;
                let mut dst_regs = [0u16; MAX_SUM_FIELDS];
                let dstc = r.read_reg_list_into(&mut dst_regs, nregs, "UnpackSum.dsts")?;
                let (tag, field_off, field_len) =
                    match read_slot(scratch, reg_base, nregs, scrutinee, pc_u32)? {
                        SlotVal::Sum {
                            tag,
                            field_off,
                            field_len,
                            ..
                        } => (tag, field_off, field_len),
                        _ => return Err(EmbedError::TypeMismatch { pc: pc_u32 }),
                    };
                if tag != expected_tag {
                    return Err(EmbedError::BadSumTag);
                }
                let n = field_len as usize;
                if dstc != n || n > MAX_SUM_FIELDS || (field_off as usize) + n > scratch.sum_used {
                    return Err(EmbedError::ArgMismatch);
                }
                let mut tmp = [SlotVal::Empty; MAX_SUM_FIELDS];
                tmp[..n].copy_from_slice(
                    &scratch.sum_fields[field_off as usize..field_off as usize + n],
                );
                for i in 0..n {
                    write_slot(scratch, reg_base, nregs, dst_regs[i], tmp[i])?;
                }
                pc += 1;
            }
            31 => {
                exec_bedrock_ext(
                    &mut r,
                    image,
                    scratch,
                    FrameWindow {
                        reg_base,
                        nregs,
                        pc_u32,
                    },
                    host,
                    ledger,
                    fuel,
                )?;
                if scratch.chans.dead != 0 {
                    ledger.sweep(host, &mut scratch.chans);
                }
                if scratch.blocked {
                    // `chan_recv` found nothing: park here and run it again when woken. It
                    // did nothing else, so it counts as one instruction once it completes.
                    scratch.blocked = false;
                    scratch.instrs_executed -= 1;
                    st.top_mut().pc = pc;
                    return Ok(Flow::Blocked);
                }
                pc += 1;
            }
            OP_PERIPH => {
                exec_periph(
                    &mut r,
                    image,
                    scratch,
                    FrameWindow {
                        reg_base,
                        nregs,
                        pc_u32,
                    },
                    host,
                    ledger,
                )?;
                pc += 1;
            }
            OP_PAR => {
                st.top_mut().pc = pc;
                let branches = r.read_u16()?;
                if par_branch(st, scratch, r.pos, branches)? {
                    reload!();
                    continue;
                }
                pc += 1;
            }
            OP_SPAWN => {
                // The scheduler owns the task table: it does the spawn and resumes this task
                // at the next instruction.
                st.top_mut().pc = pc;
                return Ok(Flow::Spawn);
            }
            OP_CHAN_TYPED => {
                exec_chan_typed(
                    &mut r,
                    image,
                    scratch,
                    FrameWindow {
                        reg_base,
                        nregs,
                        pc_u32,
                    },
                    host,
                    ledger,
                )?;
                if scratch.chans.dead != 0 {
                    ledger.sweep(host, &mut scratch.chans);
                }
                if scratch.blocked {
                    scratch.blocked = false;
                    scratch.instrs_executed -= 1;
                    st.top_mut().pc = pc;
                    return Ok(Flow::Blocked);
                }
                pc += 1;
            }
            other => return Err(EmbedError::BadOpcode(other)),
        }
    }
}

/// Ledger owner of a cap in flight on channel slot `c` is `OWNER_INFLIGHT | c` (tasks are
/// `0..MAX_TASKS`).
const OWNER_INFLIGHT: u8 = 0x80;

struct TokenLedger<'a> {
    entries: &'a mut [(ResourceId, u64, bool)],
    /// The task that holds each entry's cap (parallel to `entries`): who reclaims it if that
    /// task ends or fails, and who a minted token belongs to. 0 is the root.
    owners: &'a mut [u8],
    /// The running task: the owner of what it mints.
    cur: u8,
    count: &'a mut usize,
    next_token_id: &'a mut u64,
}

impl<'a> TokenLedger<'a> {
    fn alloc_id(&mut self) -> u64 {
        let id = *self.next_token_id;
        *self.next_token_id += 1;
        id
    }

    fn require_live(&self, resource: ResourceId, token_id: u64) -> Result<(), EmbedError> {
        if token_id != 0
            && self.entries[..*self.count]
                .iter()
                .any(|e| e.0 == resource && e.1 == token_id)
        {
            Ok(())
        } else {
            Err(EmbedError::TokenConservationViolation)
        }
    }

    fn mint_live(&mut self, resource: ResourceId, token_id: u64) -> Result<(), EmbedError> {
        for (i, e) in self.entries[..*self.count].iter_mut().enumerate() {
            if e.1 == 0 {
                *e = (resource, token_id, false);
                self.owners[i] = self.cur;
                return Ok(());
            }
        }
        if *self.count >= self.entries.len() {
            return Err(EmbedError::CapacityExceeded("live capability tokens"));
        }
        self.entries[*self.count] = (resource, token_id, false);
        self.owners[*self.count] = self.cur;
        *self.count += 1;
        Ok(())
    }

    /// Entries a `mint_live` can still take.
    fn free_slots(&self) -> usize {
        self.entries.len() - *self.count
            + self.entries[..*self.count]
                .iter()
                .filter(|e| e.1 == 0)
                .count()
    }

    /// Hands a cap in flight on a channel to the running task, but only if that channel holds
    /// it: a received token that isn't in flight there is never taken from anyone else.
    fn claim_inflight(&mut self, resource: ResourceId, token_id: u64, from: u8) -> bool {
        for (i, e) in self.entries[..*self.count].iter().enumerate() {
            if e.0 == resource && e.1 == token_id && e.1 != 0 && self.owners[i] == from {
                self.owners[i] = self.cur;
                return true;
            }
        }
        false
    }

    fn set_owner(&mut self, resource: ResourceId, token_id: u64, owner: u8) {
        for (i, e) in self.entries[..*self.count].iter().enumerate() {
            if e.0 == resource && e.1 == token_id {
                self.owners[i] = owner;
            }
        }
    }

    /// Takes every live cap `owner` holds off the ledger and hands it to its holder, then
    /// reclaims whatever the channels it closed were holding in flight.
    fn reclaim_owned_by(&mut self, owner: u8, host: &mut dyn EmbedHost, chans: &mut ChanTable) {
        for i in 0..*self.count {
            let e = self.entries[i];
            if e.1 != 0 && self.owners[i] == owner {
                self.entries[i].1 = 0;
                reclaim_cap(e.0, e.1, host, chans);
            }
        }
        self.sweep(host, chans);
    }

    /// A cap sent on a channel stays on the ledger under the channel's name until a receive
    /// hands it to the receiver (`set_owner`), so it is held in exactly one place. If the
    /// queue is dropped first (the last receiver closed or was reclaimed, or the run ended)
    /// it is reclaimed like any cap whose holder is gone: a queued `Tx`/`Rx` counts as closed,
    /// anything else goes to `EmbedHost::reclaim`. Reclaiming a queued end can drop another
    /// queue, so this runs until none is left.
    fn sweep(&mut self, host: &mut dyn EmbedHost, chans: &mut ChanTable) {
        while chans.dead != 0 {
            let c = chans.dead.trailing_zeros() as u8;
            chans.dead &= chans.dead - 1;
            let owner = OWNER_INFLIGHT | c;
            chans.drop_watchers_of(c, host);
            for i in 0..*self.count {
                let e = self.entries[i];
                if e.1 != 0 && self.owners[i] == owner {
                    self.entries[i].1 = 0;
                    reclaim_cap(e.0, e.1, host, chans);
                }
            }
        }
    }

    fn destroy_live(&mut self, resource: ResourceId, token_id: u64) -> Result<(), EmbedError> {
        for e in self.entries[..*self.count].iter_mut() {
            if e.0 == resource && e.1 == token_id {
                e.1 = 0;
                e.2 = false;
                return Ok(());
            }
        }
        Err(EmbedError::TokenConservationViolation)
    }
}

enum ExtSumSpec {
    None,
    Close(ResourceId),
    Open(ResourceId),
    OpenWithBytes(ResourceId),
    Listen,
    /// v0.9b `chan_new`: `Sum[(Cap<Tx>, Cap<Rx>), (I64)]`.
    Chan,
    /// v0.10 `child_wait`: `Sum[(I64), (Cap<Child>, I64)]`.
    Wait,
    /// v0.11 `chan_new_F`: `Sum[(Cap<Tx:F>, Cap<Rx:F>), (I64)]`.
    ChanOf(Carry),
    /// v0.11 `chan_recv_F`: `Sum[(Bytes, Cap<F>), (I64)]`.
    Recv(ResourceId),
}

struct BedrockExtSpec {
    in_len: usize,
    out_len: usize,
    effect: u64,
    sum: ExtSumSpec,
}

fn bedrock_ext_spec(op_byte: u8) -> Result<BedrockExtSpec, EmbedError> {
    let spec = match op_byte {
        0 => BedrockExtSpec {
            in_len: 3,
            out_len: 1,
            effect: EFFECT_IO,
            sum: ExtSumSpec::None,
        },
        1 => BedrockExtSpec {
            in_len: 1,
            out_len: 1,
            effect: EFFECT_IO,
            sum: ExtSumSpec::Close(ResourceId::Stdout),
        },
        2 => BedrockExtSpec {
            in_len: 1,
            out_len: 1,
            effect: EFFECT_IO,
            sum: ExtSumSpec::Close(ResourceId::Stdin),
        },
        3 => BedrockExtSpec {
            in_len: 1,
            out_len: 1,
            effect: EFFECT_IO,
            sum: ExtSumSpec::Close(ResourceId::Stderr),
        },
        4 => BedrockExtSpec {
            in_len: 3,
            out_len: 2,
            effect: EFFECT_FS,
            sum: ExtSumSpec::Open(ResourceId::File),
        },
        5 => BedrockExtSpec {
            in_len: 2,
            out_len: 2,
            effect: EFFECT_FS,
            sum: ExtSumSpec::Open(ResourceId::FsRoot),
        },
        6 => BedrockExtSpec {
            in_len: 1,
            out_len: 1,
            effect: EFFECT_FS,
            sum: ExtSumSpec::Close(ResourceId::FsRoot),
        },
        7 => BedrockExtSpec {
            in_len: 2,
            out_len: 4,
            effect: EFFECT_FS,
            sum: ExtSumSpec::None,
        },
        8 => BedrockExtSpec {
            in_len: 2,
            out_len: 3,
            effect: EFFECT_FS,
            sum: ExtSumSpec::None,
        },
        9 => BedrockExtSpec {
            in_len: 1,
            out_len: 3,
            effect: EFFECT_FS,
            sum: ExtSumSpec::None,
        },
        10 => BedrockExtSpec {
            in_len: 1,
            out_len: 1,
            effect: EFFECT_FS,
            sum: ExtSumSpec::Close(ResourceId::File),
        },
        11 => BedrockExtSpec {
            in_len: 2,
            out_len: 5,
            effect: EFFECT_FS,
            sum: ExtSumSpec::None,
        },
        12 => BedrockExtSpec {
            in_len: 2,
            out_len: 4,
            effect: EFFECT_FS,
            sum: ExtSumSpec::None,
        },
        13 => BedrockExtSpec {
            in_len: 2,
            out_len: 3,
            effect: EFFECT_FS,
            sum: ExtSumSpec::None,
        },
        14 => BedrockExtSpec {
            in_len: 3,
            out_len: 3,
            effect: EFFECT_FS,
            sum: ExtSumSpec::None,
        },
        15 => BedrockExtSpec {
            in_len: 2,
            out_len: 3,
            effect: EFFECT_FS,
            sum: ExtSumSpec::None,
        },
        16 => BedrockExtSpec {
            in_len: 2,
            out_len: 4,
            effect: EFFECT_NET,
            sum: ExtSumSpec::None,
        },
        17 => BedrockExtSpec {
            in_len: 3,
            out_len: 2,
            effect: EFFECT_NET,
            sum: ExtSumSpec::Open(ResourceId::Conn),
        },
        18 => BedrockExtSpec {
            in_len: 3,
            out_len: 2,
            effect: EFFECT_NET,
            sum: ExtSumSpec::Listen,
        },
        19 => BedrockExtSpec {
            in_len: 1,
            out_len: 2,
            effect: EFFECT_NET,
            sum: ExtSumSpec::Open(ResourceId::Conn),
        },
        20 => BedrockExtSpec {
            in_len: 2,
            out_len: 2,
            effect: EFFECT_NET,
            sum: ExtSumSpec::Open(ResourceId::NetScoped),
        },
        21 => BedrockExtSpec {
            in_len: 3,
            out_len: 2,
            effect: EFFECT_NET,
            sum: ExtSumSpec::Open(ResourceId::Conn),
        },
        22 => BedrockExtSpec {
            in_len: 1,
            out_len: 1,
            effect: EFFECT_NET,
            sum: ExtSumSpec::Close(ResourceId::NetScoped),
        },
        23 => BedrockExtSpec {
            in_len: 2,
            out_len: 4,
            effect: EFFECT_NET,
            sum: ExtSumSpec::None,
        },
        24 => BedrockExtSpec {
            in_len: 2,
            out_len: 3,
            effect: EFFECT_NET,
            sum: ExtSumSpec::None,
        },
        25 => BedrockExtSpec {
            in_len: 1,
            out_len: 1,
            effect: EFFECT_NET,
            sum: ExtSumSpec::Close(ResourceId::Conn),
        },
        26 => BedrockExtSpec {
            in_len: 1,
            out_len: 1,
            effect: EFFECT_NET,
            sum: ExtSumSpec::Close(ResourceId::Listener),
        },
        27 => BedrockExtSpec {
            in_len: 4,
            out_len: 3,
            effect: EFFECT_NET,
            sum: ExtSumSpec::None,
        },
        28 => BedrockExtSpec {
            in_len: 5,
            out_len: 6,
            effect: EFFECT_NET,
            sum: ExtSumSpec::None,
        },
        29 => BedrockExtSpec {
            in_len: 2,
            out_len: 4,
            effect: EFFECT_CRYPTO,
            sum: ExtSumSpec::None,
        },
        30 => BedrockExtSpec {
            in_len: 1,
            out_len: 1,
            effect: EFFECT_PURE,
            sum: ExtSumSpec::None,
        },
        31 => BedrockExtSpec {
            in_len: 1,
            out_len: 2,
            effect: EFFECT_CRYPTO,
            sum: ExtSumSpec::OpenWithBytes(ResourceId::Key(KeyAlg::MlDsa87)),
        },
        32 => BedrockExtSpec {
            in_len: 2,
            out_len: 4,
            effect: EFFECT_CRYPTO,
            sum: ExtSumSpec::None,
        },
        33 => BedrockExtSpec {
            in_len: 3,
            out_len: 1,
            effect: EFFECT_PURE,
            sum: ExtSumSpec::None,
        },
        34 => BedrockExtSpec {
            in_len: 1,
            out_len: 1,
            effect: EFFECT_CRYPTO,
            sum: ExtSumSpec::Close(ResourceId::Key(KeyAlg::MlDsa87)),
        },
        35 => BedrockExtSpec {
            in_len: 1,
            out_len: 2,
            effect: EFFECT_CRYPTO,
            sum: ExtSumSpec::OpenWithBytes(ResourceId::Key(KeyAlg::Ed25519)),
        },
        36 => BedrockExtSpec {
            in_len: 2,
            out_len: 4,
            effect: EFFECT_CRYPTO,
            sum: ExtSumSpec::None,
        },
        37 => BedrockExtSpec {
            in_len: 3,
            out_len: 1,
            effect: EFFECT_PURE,
            sum: ExtSumSpec::None,
        },
        38 => BedrockExtSpec {
            in_len: 1,
            out_len: 1,
            effect: EFFECT_CRYPTO,
            sum: ExtSumSpec::Close(ResourceId::Key(KeyAlg::Ed25519)),
        },
        39 => BedrockExtSpec {
            in_len: 1,
            out_len: 2,
            effect: EFFECT_CRYPTO,
            sum: ExtSumSpec::Open(ResourceId::Key(KeyAlg::Aes256Gcm)),
        },
        40 => BedrockExtSpec {
            in_len: 4,
            out_len: 5,
            effect: EFFECT_CRYPTO,
            sum: ExtSumSpec::None,
        },
        41 => BedrockExtSpec {
            in_len: 3,
            out_len: 4,
            effect: EFFECT_CRYPTO,
            sum: ExtSumSpec::None,
        },
        42 => BedrockExtSpec {
            in_len: 1,
            out_len: 1,
            effect: EFFECT_CRYPTO,
            sum: ExtSumSpec::Close(ResourceId::Key(KeyAlg::Aes256Gcm)),
        },
        43 => BedrockExtSpec {
            in_len: 1,
            out_len: 2,
            effect: EFFECT_CRYPTO,
            sum: ExtSumSpec::Open(ResourceId::Key(KeyAlg::HmacSha256)),
        },
        44 => BedrockExtSpec {
            in_len: 2,
            out_len: 4,
            effect: EFFECT_CRYPTO,
            sum: ExtSumSpec::None,
        },
        45 => BedrockExtSpec {
            in_len: 3,
            out_len: 2,
            effect: EFFECT_CRYPTO,
            sum: ExtSumSpec::None,
        },
        46 => BedrockExtSpec {
            in_len: 1,
            out_len: 1,
            effect: EFFECT_CRYPTO,
            sum: ExtSumSpec::Close(ResourceId::Key(KeyAlg::HmacSha256)),
        },
        47 => BedrockExtSpec {
            in_len: 2,
            out_len: 3,
            effect: EFFECT_HW,
            sum: ExtSumSpec::None,
        },
        48 => BedrockExtSpec {
            in_len: 2,
            out_len: 2,
            effect: EFFECT_NET | EFFECT_CRYPTO,
            sum: ExtSumSpec::Open(ResourceId::Tls),
        },
        49 => BedrockExtSpec {
            in_len: 1,
            out_len: 2,
            effect: EFFECT_NET | EFFECT_CRYPTO,
            sum: ExtSumSpec::Open(ResourceId::Tls),
        },
        50 => BedrockExtSpec {
            in_len: 2,
            out_len: 4,
            effect: EFFECT_NET | EFFECT_CRYPTO,
            sum: ExtSumSpec::None,
        },
        51 => BedrockExtSpec {
            in_len: 2,
            out_len: 3,
            effect: EFFECT_NET | EFFECT_CRYPTO,
            sum: ExtSumSpec::None,
        },
        52 => BedrockExtSpec {
            in_len: 1,
            out_len: 1,
            effect: EFFECT_NET | EFFECT_CRYPTO,
            sum: ExtSumSpec::Close(ResourceId::Tls),
        },
        53 => BedrockExtSpec {
            in_len: 1,
            out_len: 2,
            effect: EFFECT_SCHED,
            sum: ExtSumSpec::Chan,
        },
        54 => BedrockExtSpec {
            in_len: 1,
            out_len: 2,
            effect: EFFECT_SCHED,
            sum: ExtSumSpec::Open(ResourceId::Tx),
        },
        55 => BedrockExtSpec {
            in_len: 2,
            out_len: 3,
            effect: EFFECT_SCHED,
            sum: ExtSumSpec::None,
        },
        56 | OP_CHAN_TRY_RECV => BedrockExtSpec {
            in_len: 1,
            out_len: 4,
            effect: EFFECT_SCHED,
            sum: ExtSumSpec::None,
        },
        57 => BedrockExtSpec {
            in_len: 1,
            out_len: 1,
            effect: EFFECT_SCHED,
            sum: ExtSumSpec::Close(ResourceId::Tx),
        },
        58 => BedrockExtSpec {
            in_len: 1,
            out_len: 1,
            effect: EFFECT_SCHED,
            sum: ExtSumSpec::Close(ResourceId::Rx),
        },
        // v0.10 environment and processes.
        59 => BedrockExtSpec {
            in_len: 2,
            out_len: 3,
            effect: EFFECT_ENV,
            sum: ExtSumSpec::None,
        },
        60 => BedrockExtSpec {
            in_len: 4,
            out_len: 2,
            effect: EFFECT_PROC,
            sum: ExtSumSpec::Open(ResourceId::Child),
        },
        61 | 63 => BedrockExtSpec {
            in_len: 2,
            out_len: if op_byte == 61 { 3 } else { 4 },
            effect: EFFECT_PROC,
            sum: ExtSumSpec::None,
        },
        62 | 64 => BedrockExtSpec {
            in_len: 1,
            out_len: 3,
            effect: EFFECT_PROC,
            sum: ExtSumSpec::None,
        },
        65 => BedrockExtSpec {
            in_len: 1,
            out_len: 1,
            effect: EFFECT_PROC,
            sum: ExtSumSpec::Wait,
        },
        // v0.11 `chan_send_after` is `Hand`: its sum has the shape of a close.
        OP_CHAN_SEND_AFTER => BedrockExtSpec {
            in_len: 4,
            out_len: 2,
            effect: EFFECT_SCHED | EFFECT_CLOCK,
            sum: ExtSumSpec::Close(ResourceId::Tx),
        },
        OP_CHAN_CARRY_BASE..=102 => {
            let (c, op) = carry_op(op_byte);
            let (tx, rx) = (ResourceId::TxOf(c), ResourceId::RxOf(c));
            let (in_len, out_len, sum) = match op {
                0 => (1, 2, ExtSumSpec::ChanOf(c)),
                1 => (1, 2, ExtSumSpec::Open(tx)),
                2 => (3, 2, ExtSumSpec::Close(c.resource())),
                3 => (1, 2, ExtSumSpec::Recv(c.resource())),
                4 => (1, 1, ExtSumSpec::Close(tx)),
                _ => (1, 1, ExtSumSpec::Close(rx)),
            };
            BedrockExtSpec {
                in_len,
                out_len,
                effect: EFFECT_SCHED,
                sum,
            }
        }
        // v0.12 `rx_dup`: mint a second receiver. Minting op, so its sum is `Open(Rx)`.
        OP_RX_DUP => BedrockExtSpec {
            in_len: 1,
            out_len: 2,
            effect: EFFECT_SCHED,
            sum: ExtSumSpec::Open(ResourceId::Rx),
        },
        OP_RX_DUP_CARRY_BASE..=OP_RX_DUP_CARRY_LAST => {
            let c = Carry::ALL[(op_byte - OP_RX_DUP_CARRY_BASE) as usize];
            BedrockExtSpec {
                in_len: 1,
                out_len: 2,
                effect: EFFECT_SCHED,
                sum: ExtSumSpec::Open(ResourceId::RxOf(c)),
            }
        }
        OP_TOTAL_CLOSE_BASE..=OP_TOTAL_CLOSE_LAST => BedrockExtSpec {
            in_len: 1,
            out_len: 2,
            effect: total_close_effect(op_byte - OP_TOTAL_CLOSE_BASE),
            sum: ExtSumSpec::None,
        },
        OP_FS_STAT_V2 => BedrockExtSpec {
            in_len: 2,
            out_len: 6,
            effect: EFFECT_FS,
            sum: ExtSumSpec::None,
        },
        OP_CONN_PEER_ADDR => BedrockExtSpec {
            in_len: 1,
            out_len: 5,
            effect: EFFECT_NET,
            sum: ExtSumSpec::None,
        },
        OP_GZIP_COMPRESS | OP_GZIP_DECOMPRESS | OP_INFLATE_RAW => BedrockExtSpec {
            in_len: 2,
            out_len: 3,
            effect: EFFECT_PURE,
            sum: ExtSumSpec::None,
        },
        OP_CRC32 | OP_BLAKE3 => BedrockExtSpec {
            in_len: 1,
            out_len: 1,
            effect: EFFECT_PURE,
            sum: ExtSumSpec::None,
        },
        OP_CONN_SET_TIMEOUTS => BedrockExtSpec {
            in_len: 3,
            out_len: 3,
            effect: EFFECT_NET,
            sum: ExtSumSpec::None,
        },
        OP_NET_CONNECT_TIMEOUT | OP_NET_SCOPED_CONNECT_TIMEOUT => BedrockExtSpec {
            in_len: 4,
            out_len: 2,
            effect: EFFECT_NET,
            sum: ExtSumSpec::Open(ResourceId::Conn),
        },
        OP_CONN_SET_DEADLINE => BedrockExtSpec {
            in_len: 2,
            out_len: 3,
            effect: EFFECT_NET,
            sum: ExtSumSpec::None,
        },
        OP_SIGN_MLDSA87_CTX => BedrockExtSpec {
            in_len: 3,
            out_len: 4,
            effect: EFFECT_CRYPTO,
            sum: ExtSumSpec::None,
        },
        OP_FS_LOCK | OP_FS_SYNC_DIR => BedrockExtSpec {
            in_len: 2,
            out_len: 3,
            effect: EFFECT_FS,
            sum: ExtSumSpec::None,
        },
        OP_CHAN_SEND_WAIT => BedrockExtSpec {
            in_len: 2,
            out_len: 3,
            effect: EFFECT_SCHED,
            sum: ExtSumSpec::None,
        },
        OP_NET_PING | OP_NET_SCOPED_PING => BedrockExtSpec {
            in_len: 3,
            out_len: 4,
            effect: EFFECT_NET,
            sum: ExtSumSpec::None,
        },
        OP_CONN_SHUTDOWN => BedrockExtSpec {
            in_len: 2,
            out_len: 3,
            effect: EFFECT_NET,
            sum: ExtSumSpec::None,
        },
        OP_EXIT_SET => BedrockExtSpec {
            in_len: 2,
            out_len: 3,
            effect: EFFECT_IO,
            sum: ExtSumSpec::None,
        },
        OP_ARGS_COUNT => BedrockExtSpec {
            in_len: 1,
            out_len: 2,
            effect: EFFECT_IO,
            sum: ExtSumSpec::None,
        },
        OP_ARGS_GET => BedrockExtSpec {
            in_len: 2,
            out_len: 3,
            effect: EFFECT_IO,
            sum: ExtSumSpec::None,
        },
        144 | 145 => BedrockExtSpec {
            in_len: 1,
            out_len: 1,
            effect: EFFECT_CRYPTO,
            sum: ExtSumSpec::None,
        },
        // keygen_hmac_sha{384,512}: `(Cap<KeyRng>) -> (Cap<KeyRng>, Sum[(Cap<Key>), (I64)])`.
        146 | 150 => BedrockExtSpec {
            in_len: 1,
            out_len: 2,
            effect: EFFECT_CRYPTO,
            sum: ExtSumSpec::Open(v019a_key(op_byte)),
        },
        // hmac_*_sign.
        147 | 151 => BedrockExtSpec {
            in_len: 2,
            out_len: 4,
            effect: EFFECT_CRYPTO,
            sum: ExtSumSpec::None,
        },
        // hmac_*_verify.
        148 | 152 => BedrockExtSpec {
            in_len: 3,
            out_len: 2,
            effect: EFFECT_CRYPTO,
            sum: ExtSumSpec::None,
        },
        // key_destroy_*/2: `(Cap<Key>) -> (Bool, I64)`.
        149 | 153 | 157 | 158 => BedrockExtSpec {
            in_len: 1,
            out_len: 2,
            effect: EFFECT_CRYPTO,
            sum: ExtSumSpec::None,
        },
        154 => BedrockExtSpec {
            in_len: 1,
            out_len: 2,
            effect: EFFECT_CRYPTO,
            sum: ExtSumSpec::OpenWithBytes(ResourceId::Key(KeyAlg::MlKem1024)),
        },
        // ml_kem_1024_encap: `Sum[(Bytes ct, Cap<Key<KdfSecret>>), (I64)]`.
        155 => BedrockExtSpec {
            in_len: 2,
            out_len: 2,
            effect: EFFECT_CRYPTO,
            sum: ExtSumSpec::Recv(ResourceId::Key(KeyAlg::KdfSecret)),
        },
        156 => BedrockExtSpec {
            in_len: 2,
            out_len: 2,
            effect: EFFECT_CRYPTO,
            sum: ExtSumSpec::Open(ResourceId::Key(KeyAlg::KdfSecret)),
        },
        // hkdf_*: `(Cap<KdfSecret>, Bytes, Bytes) -> (Cap<KdfSecret>, Sum[(Cap<Key>), (I64)])`.
        159..=162 => BedrockExtSpec {
            in_len: 3,
            out_len: 2,
            effect: EFFECT_CRYPTO,
            sum: ExtSumSpec::Open(v019a_key(op_byte)),
        },
        // key_open_<alg>: `(Cap<KeyStore>, Str) -> (Cap<KeyStore>, Sum[(Cap<Key> [, Bytes]), (I64)])`.
        OP_V019B_FIRST..=170 => BedrockExtSpec {
            in_len: 2,
            out_len: 2,
            effect: EFFECT_CRYPTO,
            sum: if matches!(op_byte, 163 | 164 | 169) {
                ExtSumSpec::OpenWithBytes(v019b_key(op_byte))
            } else {
                ExtSumSpec::Open(v019b_key(op_byte))
            },
        },
        // key_release_<alg>/2: `(Cap<Key>) -> (Bool, I64)`.
        171..=OP_V019B_LAST => BedrockExtSpec {
            in_len: 1,
            out_len: 2,
            effect: EFFECT_CRYPTO,
            sum: ExtSumSpec::None,
        },
        // v0.20a keygen_ecdsa_p384 / key_open_ecdsa_p384: `-> (Cap, Sum[(Cap<Key>, Bytes), (I64)])`.
        179 | 183 => BedrockExtSpec {
            in_len: if op_byte == 179 { 1 } else { 2 },
            out_len: 2,
            effect: EFFECT_CRYPTO,
            sum: ExtSumSpec::OpenWithBytes(ResourceId::Key(KeyAlg::EcdsaP384)),
        },
        // sign_ecdsa_p384: `(Cap<Key>, Bytes) -> (Cap<Key>, Bool, Bytes, I64)`.
        180 => BedrockExtSpec {
            in_len: 2,
            out_len: 4,
            effect: EFFECT_CRYPTO,
            sum: ExtSumSpec::None,
        },
        // verify_ecdsa_p384: `(Bytes, Bytes, Bytes) -> (Bool)`.
        181 => BedrockExtSpec {
            in_len: 3,
            out_len: 1,
            effect: EFFECT_CRYPTO,
            sum: ExtSumSpec::None,
        },
        // key_destroy_ecdsa_p384/2, key_release_ecdsa_p384/2: `(Cap<Key>) -> (Bool, I64)`.
        182 | 184 => BedrockExtSpec {
            in_len: 1,
            out_len: 2,
            effect: EFFECT_CRYPTO,
            sum: ExtSumSpec::None,
        },
        // tls_accept_with_key: `(Cap<Conn>, Cap<Key>, Bytes) -> (Cap<Conn>, Cap<Key>, Sum[(Cap<Tls>), (I64)])`.
        185 => BedrockExtSpec {
            in_len: 3,
            out_len: 3,
            effect: EFFECT_NET | EFFECT_CRYPTO,
            sum: ExtSumSpec::Open(ResourceId::Tls),
        },
        // v0.21a window UI: `(Cap<Window>, args..) -> (Cap<Window>, results..)`.
        OP_UI_SIZE..=OP_UI_IMAGE_RENDER
        | OP_UI_FONT_LOAD..=OP_UI_SET_FULLSCREEN
        | OP_UI_MEASURE_TEXT_FX..=OP_UI_FONT_LINE_METRICS => {
            let (in_len, out_len) = match op_byte {
                OP_UI_SIZE => (1, 4),
                OP_UI_SET_TITLE | OP_UI_PRESENT => (2, 3),
                OP_UI_MEASURE_TEXT | OP_UI_MEASURE_TEXT_FX => (5, 3),
                OP_UI_POLL_EVENT => (2, 6),
                OP_UI_IMAGE_STAT => (2, 7),
                OP_UI_IMAGE_LOAD => (4, 5),
                OP_UI_IMAGE_CREATE => (4, 3),
                OP_UI_IMAGE_ENCODE_PNG => (2, 4),
                OP_UI_IMAGE_FREE => (2, 3),
                OP_UI_IMAGE_RENDER | OP_UI_FONT_LOAD => (3, 3),
                OP_UI_FONT_FREE | OP_UI_SET_FULLSCREEN => (2, 3),
                OP_UI_FONT_METRICS => (3, 8),
                OP_UI_TEXT_ADVANCES => (4, 4),
                OP_UI_FONT_LINE_METRICS => (3, 7),
                _ => return Err(EmbedError::BadOpcode(op_byte)),
            };
            BedrockExtSpec {
                in_len,
                out_len,
                effect: EFFECT_UI,
                sum: ExtSumSpec::None,
            }
        }
        // v0.21c clipboard: `(Cap<Clipboard>, args..) -> (Cap<Clipboard>, results..)`.
        OP_CLIPBOARD_GET => BedrockExtSpec {
            in_len: 1,
            out_len: 4,
            effect: EFFECT_CLIPBOARD,
            sum: ExtSumSpec::None,
        },
        OP_CLIPBOARD_SET => BedrockExtSpec {
            in_len: 2,
            out_len: 3,
            effect: EFFECT_CLIPBOARD,
            sum: ExtSumSpec::None,
        },
        OP_VERIFY_MLDSA87_CTX => BedrockExtSpec {
            in_len: 4,
            out_len: 1,
            effect: EFFECT_CRYPTO,
            sum: ExtSumSpec::None,
        },
        OP_TRUST_COUNT => BedrockExtSpec {
            in_len: 1,
            out_len: 2,
            effect: EFFECT_TRUST,
            sum: ExtSumSpec::None,
        },
        OP_TRUST_LOOKUP => BedrockExtSpec {
            in_len: 2,
            out_len: 7,
            effect: EFFECT_TRUST,
            sum: ExtSumSpec::None,
        },
        OP_TRUST_AT => BedrockExtSpec {
            in_len: 2,
            out_len: 8,
            effect: EFFECT_TRUST,
            sum: ExtSumSpec::None,
        },
        other => return Err(EmbedError::BadOpcode(other)),
    };
    Ok(spec)
}

/// The key resource a v0.19b op opens or releases (`KeyAlg` order, repeated for release).
const fn v019b_key(op_byte: u8) -> ResourceId {
    ResourceId::Key(match (op_byte - OP_V019B_FIRST) % 8 {
        0 => KeyAlg::MlDsa87,
        1 => KeyAlg::Ed25519,
        2 => KeyAlg::Aes256Gcm,
        3 => KeyAlg::HmacSha256,
        4 => KeyAlg::HmacSha384,
        5 => KeyAlg::HmacSha512,
        6 => KeyAlg::MlKem1024,
        _ => KeyAlg::KdfSecret,
    })
}

/// The key resource a v0.19a op mints (keygen / hkdf) or operates on (sign / verify / destroy).
const fn v019a_key(op_byte: u8) -> ResourceId {
    ResourceId::Key(match op_byte {
        146..=149 | 160 => KeyAlg::HmacSha384,
        150..=153 | 161 => KeyAlg::HmacSha512,
        154 | 156 | 157 => KeyAlg::MlKem1024,
        159 => KeyAlg::Aes256Gcm,
        _ => KeyAlg::KdfSecret,
    })
}

/// Resource of the first input cap of a v0.19a op.
const fn v019a_in_cap(op_byte: u8) -> ResourceId {
    match op_byte {
        146 | 150 | 154 | 155 => ResourceId::KeyRng,
        147..=149 => ResourceId::Key(KeyAlg::HmacSha384),
        151..=153 => ResourceId::Key(KeyAlg::HmacSha512),
        156 | 157 => ResourceId::Key(KeyAlg::MlKem1024),
        _ => ResourceId::Key(KeyAlg::KdfSecret),
    }
}

/// Effect of a v0.15 total destructor (`index` is `op - OP_TOTAL_CLOSE_BASE`), the effect of
/// its `/1` contract.
const fn total_close_effect(index: u8) -> u64 {
    match index {
        0..=2 => EFFECT_IO,
        3 | 4 => EFFECT_FS,
        5..=7 => EFFECT_NET,
        8 => EFFECT_NET | EFFECT_CRYPTO,
        9..=22 => EFFECT_SCHED,
        _ => EFFECT_CRYPTO,
    }
}

/// The resource a v0.15 total destructor consumes (`index` is `op - OP_TOTAL_CLOSE_BASE`).
fn total_close_target(index: u8) -> ResourceId {
    match index {
        0 => ResourceId::Stdout,
        1 => ResourceId::Stdin,
        2 => ResourceId::Stderr,
        3 => ResourceId::FsRoot,
        4 => ResourceId::File,
        5 => ResourceId::NetScoped,
        6 => ResourceId::Conn,
        7 => ResourceId::Listener,
        8 => ResourceId::Tls,
        9 => ResourceId::Tx,
        10 => ResourceId::Rx,
        11..=22 => {
            let c = Carry::ALL[((index - 11) / 2) as usize];
            if (index - 11).is_multiple_of(2) {
                ResourceId::TxOf(c)
            } else {
                ResourceId::RxOf(c)
            }
        }
        23 => ResourceId::Key(KeyAlg::MlDsa87),
        24 => ResourceId::Key(KeyAlg::Ed25519),
        25 => ResourceId::Key(KeyAlg::Aes256Gcm),
        _ => ResourceId::Key(KeyAlg::HmacSha256),
    }
}

/// `(kind, op index)` of a v0.11 carrying op byte (67..=102).
const fn carry_op(op_byte: u8) -> (Carry, u8) {
    let i = op_byte - OP_CHAN_CARRY_BASE;
    (Carry::ALL[(i / 6) as usize], i % 6)
}

#[inline(never)]
/// `(in_len, out_len)` for a periph op, or `BadOpcode` for an unknown op.
const fn periph_arity(op: u8) -> Result<(usize, usize), EmbedError> {
    match op {
        PERIPH_GPIO_SET => Ok((2, 1)),
        PERIPH_GPIO_GET => Ok((1, 2)),
        PERIPH_PWM_SET => Ok((3, 3)),
        PERIPH_I2C_XFER => Ok((4, 4)),
        PERIPH_SPI_XFER => Ok((2, 4)),
        PERIPH_TONE_PLAY => Ok((4, 3)),
        PERIPH_LED_WRITE => Ok((2, 3)),
        PERIPH_TOUCH_READ => Ok((1, 6)),
        PERIPH_FILL_RECT => Ok((6, 3)),
        PERIPH_FILE_READ => Ok((4, 4)),
        PERIPH_FILE_WRITE => Ok((3, 3)),
        PERIPH_DRAW_TEXT => Ok((7, 3)),
        PERIPH_DRAW_TEXT2 => Ok((8, 3)),
        other => Err(EmbedError::BadOpcode(other)),
    }
}

/// Validates a v0.9a `Par` (the bytes after the opcode):
///
/// ```text
/// u16 branch_count                      1..=PAR_MAX_BRANCHES
/// per branch:
///   u32 entry_pc                        < code len
///   u16 nregs                           <= num_regs
///   u16 argc  (<= nregs),   argc x u16  parent registers -> frame registers 0..argc
///   u16 dstc  (<= MAX_ARGS), dstc x u16 parent registers <- the frame's `Return`
/// ```
///
/// A branch is a frame of this image: it starts at `entry_pc` and runs on `nregs` registers
/// until a `Return`. As for any frame, registers inside it are checked against `nregs`, and
/// the `Return` arity against `dstc`, when it runs.
///
/// Not checked: a dst that is also an arg of a later branch of the same `Par`. The std VM
/// reads every arg before any branch runs; this VM writes each branch's dsts as soon as it
/// returns, so such an image would see the new value. The compiler never emits one (its
/// register allocator makes an instruction's dsts interfere with all of its args), it is
/// memory-safe either way, and the check would cost ~0.5 KiB of flash.
fn validate_par(r: &mut Reader<'_>, num_regs: u16, code_count: usize) -> Result<(), EmbedError> {
    let n = r.read_u16()? as usize;
    if n == 0 || n > PAR_MAX_BRANCHES {
        return Err(EmbedError::CapacityExceeded("Par branches"));
    }
    for _ in 0..n {
        if r.read_u32()? as usize >= code_count {
            return Err(EmbedError::JumpOutOfBounds);
        }
        let nregs = r.read_u16()?;
        if nregs > num_regs {
            return Err(EmbedError::RegOutOfBounds);
        }
        let argc = r.read_u16()?;
        if argc > nregs {
            return Err(EmbedError::ArgMismatch);
        }
        for _ in 0..argc {
            r.read_reg(num_regs)?;
        }
        let dstc = r.read_u16()?;
        if dstc as usize > MAX_ARGS {
            return Err(EmbedError::CapacityExceeded("Par results"));
        }
        for _ in 0..dstc {
            r.read_reg(num_regs)?;
        }
    }
    Ok(())
}

/// Starts the next v0.9a `Par` branch, if `left` is nonzero, as a frame on top of the stack.
/// `pos` is the byte offset in the running frame's image of the branch's encoding (after the
/// branch count, or after the previous branch's `dstc` list). Returns whether a frame was
/// pushed; if not, every branch has run and the `Par` is over.
///
/// The branches run on a sequential schedule: one after another in index order (no threads,
/// no host forking; the design allows either schedule because no two branches share a
/// capability). A branch is entered like a `Call`, but into a frame of this same image: its
/// register window starts just past the parent's, frame registers `0..argc` are copied
/// straight from the parent's arg registers (no temporary), it runs from `entry_pc`, and its
/// `Return` values land in the parent's dsts (`complete`). Same image and same scratch, so
/// strings, bytes, `Buf`s and sums need no promotion or remap; caps move as plain slots, and
/// the one token ledger is shared, which on a sequential schedule is exactly the std VM's
/// split-then-rejoin of the live set. A branch is one level of `MAX_CALL_DEPTH`.
///
/// Fuel: the branches share the parent's counter. The std VM gives each branch the fuel left
/// at the `Par` and then charges the sum, failing if it exceeds what was left. Branch usage
/// does not depend on the fuel available until it runs out, so both succeed exactly when the
/// sum fits, and leave the same fuel. Errors: the first failing branch stops the `Par` and
/// its error is returned; that is the lowest-index failure, which std also returns. Std runs
/// the later branches first (their host effects happen) and, when the fuel sum is exceeded,
/// prefers a later branch's own error to `OutOfFuel`; here a device gets the tighter bound:
/// a failing `par` never does more work than the fuel given.
// Kept out of line so the hot VM loop's frame does not grow (RV32 peak stack).
#[inline(never)]
fn par_branch<'f, const REGS: usize, const STR_BUF: usize>(
    st: &mut FrameStack<'f>,
    scratch: &mut VmScratch<REGS, STR_BUF>,
    pos: usize,
    left: u16,
) -> Result<bool, EmbedError> {
    if left == 0 {
        return Ok(false);
    }
    let parent = *st.top();
    let mut r = Reader::new(parent.image.bytes);
    r.pos = pos;
    let child_base = parent.reg_base + parent.nregs as usize;
    let entry_pc = r.read_u32()?;
    let nregs = r.read_u16()?;
    let argc = r.read_u16()?;
    if argc > nregs || child_base + nregs as usize > st.limit {
        return Err(EmbedError::CapacityExceeded("VmScratch register file"));
    }
    for i in 0..argc as usize {
        let src = r.read_u16()?;
        scratch.regs[child_base + i] = read_slot(
            scratch,
            parent.reg_base,
            parent.nregs,
            src,
            parent.pc as u32,
        )?;
    }
    st.enter(
        parent.image,
        &[],
        argc,
        entry_pc,
        nregs,
        Link::Par {
            pos: r.pos as u32,
            left: left - 1,
        },
        scratch,
    )?;
    Ok(true)
}

/// One task of the run: its own frame stack (and so its own register slice), its parked
/// allocation cursors, and where it stands. Slot 0 is the root.
struct Task<'f> {
    st: FrameStack<'f>,
    state: TaskState,
    /// Released from its `chan_recv` by the deadlock rule: its next `chan_recv` answers
    /// `EDEADLK` whatever the queue holds.
    released: bool,
    /// The spawn number `task_failed` reports.
    seq: u32,
    /// The task's arena and sum-pool cursors while it is not the running task.
    str_used: usize,
    sum_used: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TaskState {
    Free,
    /// Running, or in the ready queue.
    Ready,
    /// Parked in `chan_recv` (it is in `ChanTable::waiting`).
    Blocked,
}

/// The run's tasks and its ready queue (v0.14 phase 2).
///
/// Scheduling is run until block: the running task goes on until it parks in `chan_recv`,
/// ends or fails, and then the head of the ready queue runs. There is no preemption, so the
/// schedule depends only on the program and on when the host's timers come due.
///
/// Memory: each of the three scratch areas the tasks write to (the register file, the byte
/// arena and the sum pool) is cut into `MAX_TASKS` equal slices. Task `t >= 1` owns the
/// `t`-th slice from the top of each, for as long as it lives, and allocates inside it
/// exactly as a lone task does (bump, never released: a task's slice is dropped whole when it
/// ends, and the next task to take the slot starts it afresh). The root owns everything below
/// the lowest live slice, so a program that never spawns sees the whole of each area. A fixed
/// slice per task is what keeps interleaving safe: no task's allocation can land inside
/// another's data, and running out is the same error a lone task gets (`StringArenaOverflow`,
/// `SumPoolOverflow`, `CapacityExceeded`), never a stray write. `Spawn` checks that the root
/// has not already grown into the slice it would need and that the target's frame fits the
/// slice, and answers `EAGAIN` if not. Values a task is given are copied into its slice
/// (`promote_into_task`), so no task points into another's.
struct Sched<'f> {
    /// Slot 0 (the root) is set up at the start; the others when a `spawn` takes them, so a run
    /// that never spawns pays for one frame stack, not eight.
    tasks: [Option<Task<'f>>; MAX_TASKS],
    queue: [u8; MAX_TASKS],
    q_head: usize,
    q_len: usize,
    root_done: bool,
    /// `peak_str_used` as it stood when the running task was activated.
    root_peak: usize,
}

/// The `t`-th slice from the top of an area of `total` entries: `[start, end)`.
fn slice_bounds(total: usize, t: usize) -> (usize, usize) {
    let sz = total / MAX_TASKS;
    (total - t * sz, total - (t - 1) * sz)
}

/// What is left of an area of `total` entries for the root with slices `1..=max_live` taken.
fn root_limit(total: usize, max_live: usize) -> usize {
    total - max_live * (total / MAX_TASKS)
}

impl<'f> Task<'f> {
    fn new(filler: &'f XipImage<'f>) -> Self {
        Self {
            st: FrameStack::new(filler),
            state: TaskState::Free,
            released: false,
            seq: 0,
            str_used: 0,
            sum_used: 0,
        }
    }
}

impl<'f> Sched<'f> {
    fn task(&mut self, t: usize) -> &mut Task<'f> {
        self.tasks[t].as_mut().expect("a task that was set up")
    }

    fn state(&self, t: usize) -> TaskState {
        self.tasks[t].as_ref().map_or(TaskState::Free, |x| x.state)
    }

    /// The highest slot in use; 0 if only the root is.
    fn max_live(&self) -> usize {
        (1..MAX_TASKS)
            .rev()
            .find(|&t| self.state(t) != TaskState::Free)
            .unwrap_or(0)
    }

    fn live_tasks(&self) -> bool {
        self.max_live() != 0
    }

    fn push_ready(&mut self, t: usize) {
        self.queue[(self.q_head + self.q_len) % MAX_TASKS] = t as u8;
        self.q_len += 1;
    }

    fn pop_ready(&mut self) -> Option<usize> {
        if self.q_len == 0 {
            return None;
        }
        let t = self.queue[self.q_head] as usize;
        self.q_head = (self.q_head + 1) % MAX_TASKS;
        self.q_len -= 1;
        Some(t)
    }

    /// Moves the tasks the channel table woke, in event order, to the ready queue.
    fn drain_wakes<const REGS: usize, const STR_BUF: usize>(
        &mut self,
        scratch: &mut VmScratch<REGS, STR_BUF>,
    ) {
        for &t in scratch.chans.wakes.iter().take(scratch.chans.n_wakes) {
            let t = t as usize;
            self.task(t).state = TaskState::Ready;
            self.push_ready(t);
        }
        scratch.chans.n_wakes = 0;
    }

    /// Nothing is ready or due, so nothing can ever send: every parked receiver is released
    /// with `EDEADLK` (in the order they parked).
    fn release_deadlocked<const REGS: usize, const STR_BUF: usize>(
        &mut self,
        scratch: &mut VmScratch<REGS, STR_BUF>,
    ) {
        for i in 0..scratch.chans.n_waiting {
            let t = scratch.chans.waiting[i].0;
            self.task(t as usize).released = true;
            let n = scratch.chans.n_wakes;
            scratch.chans.wakes[n] = t;
            scratch.chans.n_wakes += 1;
        }
        scratch.chans.n_waiting = 0;
        self.drain_wakes(scratch);
    }

    /// Sets the area limits the running task `t` allocates under: its own slice, or for the
    /// root what is below the lowest live slice (which a `Spawn` or a task's end changes).
    fn apply_limits<const REGS: usize, const STR_BUF: usize>(
        &mut self,
        t: usize,
        scratch: &mut VmScratch<REGS, STR_BUF>,
    ) {
        let ml = self.max_live();
        self.task(0).st.limit = root_limit(REGS, ml);
        if t == 0 {
            scratch.str_limit = root_limit(STR_BUF, ml);
            scratch.sum_limit = root_limit(MAX_SUM_POOL, ml);
            scratch.str_base = 0;
            scratch.sum_base = 0;
        } else {
            (scratch.str_base, scratch.str_limit) = slice_bounds(STR_BUF, t);
            (scratch.sum_base, scratch.sum_limit) = slice_bounds(MAX_SUM_POOL, t);
        }
    }

    /// Makes `t` the running task: its allocation cursors, limits, ledger owner and
    /// deadlock-release flag go live.
    fn activate<const REGS: usize, const STR_BUF: usize>(
        &mut self,
        t: usize,
        scratch: &mut VmScratch<REGS, STR_BUF>,
        ledger: &mut TokenLedger<'_>,
    ) {
        self.apply_limits(t, scratch);
        // `peak_str_used` is the most arena one task has used: while a task runs in a slice
        // it counts from the slice's start (`save` puts the maximum back).
        self.root_peak = scratch.peak_str_used;
        if t != 0 {
            scratch.peak_str_used = slice_bounds(STR_BUF, t).0;
        }
        scratch.str_used = self.task(t).str_used;
        scratch.sum_used = self.task(t).sum_used;
        scratch.cur_task = t as u8;
        scratch.released = core::mem::take(&mut self.task(t).released);
        ledger.cur = t as u8;
    }

    fn save<const REGS: usize, const STR_BUF: usize>(
        &mut self,
        t: usize,
        scratch: &mut VmScratch<REGS, STR_BUF>,
    ) {
        self.task(t).str_used = scratch.str_used;
        self.task(t).sum_used = scratch.sum_used;
        if t != 0 {
            let used = scratch.peak_str_used - slice_bounds(STR_BUF, t).0;
            scratch.peak_str_used = self.root_peak.max(used);
        }
    }

    /// A spawned task ended (`res` is how). Every cap it still holds, the arguments it was
    /// given and what it minted, leaves the ledger and goes to the host, so the ledger stays
    /// exact for the root's conservation check; a reclaimed channel end counts as closed.
    /// A failure is reported to the host and does not stop anyone else.
    fn finish_task(
        &mut self,
        t: usize,
        res: Result<(), EmbedError>,
        host: &mut dyn EmbedHost,
        chans: &mut ChanTable,
        ledger: &mut TokenLedger<'_>,
    ) {
        ledger.reclaim_owned_by(t as u8, host, chans);
        let task = self.task(t);
        task.state = TaskState::Free;
        task.st.len = 0;
        if let Err(err) = res {
            host.task_failed(task.seq, err);
        }
    }

    /// The root failed, so the run fails: every task still alive is dropped and its caps
    /// go to the host.
    fn abort(
        &mut self,
        host: &mut dyn EmbedHost,
        chans: &mut ChanTable,
        ledger: &mut TokenLedger<'_>,
    ) {
        for t in 1..MAX_TASKS {
            if self.state(t) != TaskState::Free {
                ledger.reclaim_owned_by(t as u8, host, chans);
                self.task(t).state = TaskState::Free;
            }
        }
    }
}

/// Hands a cap that is leaving the VM's books to whoever holds its state: a channel end is the
/// VM's own and counts as closed, anything else goes to `host.reclaim`.
fn reclaim_cap(
    resource: ResourceId,
    token_id: u64,
    host: &mut dyn EmbedHost,
    chans: &mut ChanTable,
) {
    match resource {
        ResourceId::Tx
        | ResourceId::Rx
        | ResourceId::TxOf(_)
        | ResourceId::RxOf(_)
        | ResourceId::TxT(_)
        | ResourceId::RxT(_) => {
            chans.close_end(token_id);
        }
        _ => host.reclaim(resource, token_id),
    }
}

/// `Spawn`, performed by the scheduler for the running task `cur`, which sits at the
/// instruction (`cur`'s top frame `pc`). The new task is made ready; `cur` carries on.
///
/// - Costs 1 fuel (the one counter of the run: the task is charged for what it runs).
/// - `EAGAIN` through the failure arm, which hands every argument back, when `MAX_TASKS`
///   are live or the task would not fit a slice (see `Sched`). Nothing is created then.
/// - The target is resolved and checked like a `Call` callee, except its results. Failing
///   that is a task failure, not the spawner's: `task_failed` is told at once, the
///   arguments' caps are reclaimed, and the spawner sees success (the task "ran" and failed).
/// - A task's arguments are copied into its slice and its caps change owner in the ledger,
///   so the spawner's registers are not read again: the task's end needs nothing from them.
///
/// Kept out of line so the hot VM loop's frame does not grow (RV32 peak stack).
#[inline(never)]
fn do_spawn<'f, const REGS: usize, const STR_BUF: usize>(
    sched: &mut Sched<'f>,
    cur: usize,
    host: &mut dyn EmbedHost,
    resolver: &'f dyn EmbedResolver,
    scratch: &mut VmScratch<REGS, STR_BUF>,
    fuel: &mut u64,
    ledger: &mut TokenLedger<'_>,
) -> Result<(), EmbedError> {
    let parent = *sched.task(cur).st.top();
    let image = parent.image;
    let pc = parent.pc as u32;
    if *fuel == 0 {
        return Err(EmbedError::OutOfFuel { pc });
    }
    *fuel -= 1;
    let mut r = Reader::new(image.bytes);
    r.pos = image.code_offsets[parent.pc] as usize;
    let _op = r.read_u8()?;
    let target_idx = r.read_u16()? as usize;
    let meta = image
        .call_targets
        .get(target_idx)
        .ok_or(EmbedError::CallIdxOutOfBounds)?;
    let sum_idx = r.read_u16()?;
    let argc = meta.arg_len as usize;
    // Slot 0 is the sched cap, then the task's arguments.
    let mut raw = [SlotVal::Empty; MAX_CALL_ARGS + 1];
    if r.read_u16()? as usize != argc + 1 {
        return Err(EmbedError::ArgMismatch);
    }
    for (i, slot) in raw.iter_mut().take(argc + 1).enumerate() {
        let val = read_slot(scratch, parent.reg_base, parent.nregs, r.read_u16()?, pc)?;
        let want = if i == 0 {
            ValType::Cap(ResourceId::Sched)
        } else {
            meta.arg_types[i - 1]
        };
        if val.ty() != Some(want) {
            return Err(EmbedError::TypeMismatch { pc });
        }
        *slot = val;
    }
    if let SlotVal::Cap { resource, token_id } = raw[0] {
        ledger.require_live(resource, token_id)?;
    }
    let sched_val = raw[0];
    let sched_dst = r.read_u16()?;
    let sum_dst = r.read_u16()?;
    let task_args = &raw[1..=argc];

    // `EAGAIN`: the failure arm gives every argument back.
    macro_rules! refuse {
        () => {{
            let mut fields = [SlotVal::Empty; MAX_SUM_FIELDS];
            fields[..argc].copy_from_slice(task_args);
            fields[argc] = SlotVal::I64(ERRNO_EAGAIN);
            let off = scratch.alloc_sum_fields(&fields[..argc + 1], pc)?;
            write_slot(scratch, parent.reg_base, parent.nregs, sched_dst, sched_val)?;
            return write_slot(
                scratch,
                parent.reg_base,
                parent.nregs,
                sum_dst,
                SlotVal::Sum {
                    sum_idx,
                    tag: 1,
                    field_off: off,
                    field_len: (argc + 1) as u8,
                },
            );
        }};
    }

    let Some(t) = (1..MAX_TASKS).find(|&t| sched.state(t) == TaskState::Free) else {
        refuse!()
    };

    let resolved = (|| {
        let callee = resolver
            .resolve(&meta.target)
            .ok_or(EmbedError::CalleeNotFound)?;
        if callee.core_hash != meta.target {
            return Err(EmbedError::HashMismatch);
        }
        let call_args_hash = image.call_sig_hashes[target_idx].0;
        if callee.declared_effects != meta.effects || callee.args_hash != call_args_hash {
            return Err(EmbedError::SignatureMismatch);
        }
        Ok(callee)
    })();
    let seq = scratch.tasks_spawned;
    let callee = match resolved {
        Ok(c) => c,
        Err(err) => {
            scratch.tasks_spawned = seq.wrapping_add(1);
            for &a in task_args {
                reclaim_slot(a, scratch, ledger, host);
            }
            host.task_failed(seq, err);
            write_slot(scratch, parent.reg_base, parent.nregs, sched_dst, sched_val)?;
            return write_slot(
                scratch,
                parent.reg_base,
                parent.nregs,
                sum_dst,
                SlotVal::Sum {
                    sum_idx,
                    tag: 0,
                    field_off: 0,
                    field_len: 0,
                },
            );
        }
    };

    // Room: the target's frame fits the slice, and the root has not grown into the slices
    // that the new highest slot would take from it.
    let new_max = sched.max_live().max(t);
    let (reg_lo, reg_hi) = slice_bounds(REGS, t);
    let (root_str, root_sum) = if cur == 0 {
        (scratch.str_used, scratch.sum_used)
    } else {
        (sched.task(0).str_used, sched.task(0).sum_used)
    };
    if callee.num_regs as usize > reg_hi - reg_lo
        || sched.task(0).st.reg_end() > root_limit(REGS, new_max)
        || root_str > root_limit(STR_BUF, new_max)
        || root_sum > root_limit(MAX_SUM_POOL, new_max)
    {
        refuse!()
    }

    // Copy the arguments into the task's slices (the allocators work on the running task's
    // cursors, so point them at the new task's for the copy).
    let saved = (
        scratch.str_used,
        scratch.sum_used,
        scratch.str_limit,
        scratch.sum_limit,
    );
    let (str_lo, str_hi) = slice_bounds(STR_BUF, t);
    let (sum_lo, sum_hi) = slice_bounds(MAX_SUM_POOL, t);
    let peak_before = scratch.peak_str_used;
    scratch.peak_str_used = str_lo;
    (scratch.str_used, scratch.str_limit) = (str_lo, str_hi);
    (scratch.sum_used, scratch.sum_limit) = (sum_lo, sum_hi);
    let mut args = [SlotVal::Empty; MAX_CALL_ARGS];
    let mut copied = Ok(());
    for i in 0..argc {
        match promote_into_task(task_args[i], image, callee, scratch, pc) {
            Ok(v) => args[i] = v,
            Err(e) => {
                copied = Err(e);
                break;
            }
        }
    }
    let (task_str, task_sum) = (scratch.str_used, scratch.sum_used);
    (
        scratch.str_used,
        scratch.sum_used,
        scratch.str_limit,
        scratch.sum_limit,
    ) = saved;
    // The copy counts toward the arena peak like any task's use of its slice.
    let copy_peak = scratch.peak_str_used - str_lo;
    scratch.peak_str_used = peak_before;
    if cur == 0 {
        scratch.peak_str_used = peak_before.max(copy_peak);
    } else {
        sched.root_peak = sched.root_peak.max(copy_peak);
    }
    if copied.is_err() {
        refuse!()
    }
    let task = sched.tasks[t].insert(Task::new(image));
    task.st.len = 0;
    task.st.base = reg_lo;
    task.st.limit = reg_hi;
    if task
        .st
        .enter(
            callee,
            &args[..argc],
            0,
            0,
            callee.num_regs,
            Link::Root,
            scratch,
        )
        .is_err()
    {
        refuse!()
    }
    scratch.tasks_spawned = seq.wrapping_add(1);
    task.seq = seq;
    task.str_used = task_str;
    task.sum_used = task_sum;
    task.released = false;
    task.state = TaskState::Ready;
    for &a in task_args {
        give_caps(a, t as u8, scratch, ledger);
    }
    // Wakes the spawner's earlier sends caused come first: ready order is event order.
    sched.drain_wakes(scratch);
    sched.push_ready(t);
    sched.apply_limits(cur, scratch);

    write_slot(scratch, parent.reg_base, parent.nregs, sched_dst, sched_val)?;
    write_slot(
        scratch,
        parent.reg_base,
        parent.nregs,
        sum_dst,
        SlotVal::Sum {
            sum_idx,
            tag: 0,
            field_off: 0,
            field_len: 0,
        },
    )
}

/// Copies a value a task is given into the running task's slices (which `do_spawn` has
/// pointed at the new task's): constant handles and the spawner's arena bytes are copied into
/// the task's arena, and sums are rebuilt in its pool with the target image's sum index.
/// Nothing the task holds points into the spawner's slices.
fn promote_into_task<const REGS: usize, const STR_BUF: usize>(
    slot: SlotVal,
    src_img: &XipImage<'_>,
    dst_img: &XipImage<'_>,
    scratch: &mut VmScratch<REGS, STR_BUF>,
    pc: u32,
) -> Result<SlotVal, EmbedError> {
    match slot {
        SlotVal::ConstStr(idx) => {
            let (off, len) = scratch.alloc_str_bytes(src_img.str_at(idx)?.as_bytes(), pc)?;
            Ok(SlotVal::ArenaStr { off, len })
        }
        SlotVal::ConstBytes { off, len } => {
            let start = off as usize;
            let end = start + len as usize;
            let (off, len) = scratch.alloc_str_bytes(&src_img.bytes[start..end], pc)?;
            Ok(SlotVal::ArenaBytes { off, len })
        }
        SlotVal::ArenaStr { off, len } => {
            let (off, len) = scratch.alloc_str_copy(off, len, pc)?;
            Ok(SlotVal::ArenaStr { off, len })
        }
        SlotVal::ArenaBytes { off, len } => {
            let (off, len) = scratch.alloc_str_copy(off, len, pc)?;
            Ok(SlotVal::ArenaBytes { off, len })
        }
        SlotVal::ArenaBuf { off, len } => {
            let (off, len) = scratch.alloc_str_copy(off, len, pc)?;
            Ok(SlotVal::ArenaBuf { off, len })
        }
        SlotVal::Sum {
            sum_idx,
            tag,
            field_off,
            field_len,
        } => {
            let n = field_len as usize;
            if n > MAX_SUM_FIELDS || (field_off as usize) + n > MAX_SUM_POOL {
                return Err(EmbedError::TypeMismatch { pc });
            }
            let mut tmp = [SlotVal::Empty; MAX_SUM_FIELDS];
            tmp[..n]
                .copy_from_slice(&scratch.sum_fields[field_off as usize..field_off as usize + n]);
            for field in tmp.iter_mut().take(n) {
                *field = promote_into_task(*field, src_img, dst_img, scratch, pc)?;
            }
            let new_sum_idx = find_matching_sum_idx(src_img, sum_idx, dst_img)?;
            let new_off = scratch.alloc_sum_fields(&tmp[..n], pc)?;
            Ok(SlotVal::Sum {
                sum_idx: new_sum_idx,
                tag,
                field_off: new_off,
                field_len,
            })
        }
        other => Ok(other),
    }
}

/// Makes task `t` the ledger owner of every cap inside `slot` (a task argument).
fn give_caps<const REGS: usize, const STR_BUF: usize>(
    slot: SlotVal,
    t: u8,
    scratch: &VmScratch<REGS, STR_BUF>,
    ledger: &mut TokenLedger<'_>,
) {
    match slot {
        SlotVal::Cap { resource, token_id } => ledger.set_owner(resource, token_id, t),
        SlotVal::Sum {
            field_off,
            field_len,
            ..
        } => {
            let start = field_off as usize;
            for i in start..start + field_len as usize {
                give_caps(scratch.sum_fields[i], t, scratch, ledger);
            }
        }
        _ => {}
    }
}

/// A frame executed `Return` with the values in `out`: pops it and hands them to its owner,
/// which resumes after the instruction it was waiting in (a `Par` first starts its next
/// branch). `true` means the task's base frame returned: `out` is the task's result.
// Kept out of line so the hot VM loop's frame does not grow (RV32 peak stack).
#[inline(never)]
fn complete<const REGS: usize, const STR_BUF: usize>(
    st: &mut FrameStack<'_>,
    out: &ReturnedVals,
    scratch: &mut VmScratch<REGS, STR_BUF>,
) -> Result<bool, EmbedError> {
    let done = st.pop().ok_or(EmbedError::JumpOutOfBounds)?;
    if st.len == 0 {
        return Ok(true);
    }
    let parent = *st.top();
    let pc = parent.pc as u32;
    let n = out.len;
    match done.link {
        Link::Root => return Ok(true),
        Link::Call => {
            // The caller is parked at its `Call`: target, args, then the destinations.
            let mut r = Reader::new(parent.image.bytes);
            r.pos = parent.image.code_offsets[parent.pc] as usize;
            let _op = r.read_u8()?;
            let _target = r.read_u16()?;
            let argc = r.read_u16()? as usize;
            for _ in 0..argc {
                r.read_u16()?;
            }
            let dstc = r.read_u16()? as usize;
            if n != dstc {
                return Err(EmbedError::ArgMismatch);
            }
            for &val in out.vals.iter().take(n) {
                let dst = r.read_u16()?;
                let mapped = remap_sum_for_target(val, done.image, parent.image, scratch, pc)?;
                write_slot(scratch, parent.reg_base, parent.nregs, dst, mapped)?;
            }
        }
        Link::Par { pos, left } => {
            let mut r = Reader::new(parent.image.bytes);
            r.pos = pos as usize;
            if r.read_u16()? as usize != n {
                return Err(EmbedError::ArgMismatch);
            }
            for &val in out.vals.iter().take(n) {
                let dst = r.read_u16()?;
                write_slot(scratch, parent.reg_base, parent.nregs, dst, val)?;
            }
            if par_branch(st, scratch, r.pos, left)? {
                return Ok(false);
            }
        }
    }
    st.top_mut().pc += 1;
    Ok(false)
}

/// One fuel for a branch to `target_pc` at or before the branching instruction `pc`. Every
/// branch opcode goes through here, so no loop is free.
fn charge_backward_branch(
    fuel: &mut u64,
    target_pc: usize,
    pc: usize,
    pc_u32: u32,
) -> Result<(), EmbedError> {
    if target_pc <= pc {
        if *fuel == 0 {
            return Err(EmbedError::OutOfFuel { pc: pc_u32 });
        }
        *fuel -= 1;
    }
    Ok(())
}

/// The running task's arena and sum pool allocate by bumping and never free, so a loop that
/// builds a value per iteration would run its slice dry. The loop's back-edges and calls are
/// the safe points (no arena slice is borrowed there): once less than half the slice is free,
/// `collect` compacts what the task can still reach and the loop goes on in bounded memory,
/// as long as one iteration's live data fits.
fn collect_due<const REGS: usize, const STR_BUF: usize>(
    scratch: &VmScratch<REGS, STR_BUF>,
) -> bool {
    (scratch.str_limit - scratch.str_used) * 2 < scratch.str_limit - scratch.str_base
        || (scratch.sum_limit - scratch.sum_used) * 2 < scratch.sum_limit - scratch.sum_base
}

/// Calls `f` on every arena reference `(off, len)` held in the live register windows of `st`
/// and in the sum pool `[sum_base, sum_used)`: each slot once.
fn each_arena_ref(
    regs: &mut [SlotVal],
    pool: &mut [SlotVal],
    st: &FrameStack<'_>,
    f: &mut dyn FnMut(&mut u16, u16),
) {
    let mut visit = |v: &mut SlotVal| match v {
        SlotVal::ArenaStr { off, len }
        | SlotVal::ArenaBytes { off, len }
        | SlotVal::ArenaBuf { off, len } => f(off, *len),
        _ => {}
    };
    for fr in &st.frames[..st.len] {
        for v in &mut regs[fr.reg_base..fr.reg_base + fr.nregs as usize] {
            visit(v);
        }
    }
    for v in pool {
        visit(v);
    }
}

/// Marks the sum-pool fields of the block `(off, len)` live (blocks outside the task's pool
/// are not ours and stay as they are).
fn mark_block(live: &mut [bool; MAX_SUM_POOL], lo: usize, hi: usize, off: u16, len: u8) {
    let (a, b) = (off as usize, off as usize + len as usize);
    if a >= lo && b <= hi {
        for l in &mut live[a..b] {
            *l = true;
        }
    }
}

/// Garbage-collects the running task: sum-pool blocks first (mark from the live registers,
/// then slide the live fields down in order), then arena bytes (slide the live ranges down,
/// merging overlapping ones), fixing every reference as it moves. Order is kept, so all of it
/// is one pass of memmoves; no allocation and nothing outside the task's slices is touched.
#[inline(never)]
fn collect<const REGS: usize, const STR_BUF: usize>(
    scratch: &mut VmScratch<REGS, STR_BUF>,
    st: &FrameStack<'_>,
) {
    let (sb, su) = (scratch.sum_base, scratch.sum_used);
    let mut live = [false; MAX_SUM_POOL];
    let mut scanned = [false; MAX_SUM_POOL];
    for fr in &st.frames[..st.len] {
        for v in &scratch.regs[fr.reg_base..fr.reg_base + fr.nregs as usize] {
            if let SlotVal::Sum {
                field_off,
                field_len,
                ..
            } = *v
            {
                mark_block(&mut live, sb, su, field_off, field_len);
            }
        }
    }
    loop {
        let mut progress = false;
        for j in sb..su {
            if live[j] && !scanned[j] {
                scanned[j] = true;
                progress = true;
                if let SlotVal::Sum {
                    field_off,
                    field_len,
                    ..
                } = scratch.sum_fields[j]
                {
                    mark_block(&mut live, sb, su, field_off, field_len);
                }
            }
        }
        if !progress {
            break;
        }
    }
    // Where a block at `off` lands: the live fields below it.
    let moved = |live: &[bool; MAX_SUM_POOL], off: u16| -> u16 {
        let o = off as usize;
        if o < sb || o > su {
            return off;
        }
        (sb + live[sb..o].iter().filter(|l| **l).count()) as u16
    };
    let fix = |v: &mut SlotVal, live: &[bool; MAX_SUM_POOL]| {
        if let SlotVal::Sum { field_off, .. } = v {
            *field_off = moved(live, *field_off);
        }
    };
    for fr in &st.frames[..st.len] {
        for v in &mut scratch.regs[fr.reg_base..fr.reg_base + fr.nregs as usize] {
            fix(v, &live);
        }
    }
    let mut dst = sb;
    for j in sb..su {
        if live[j] {
            let mut v = scratch.sum_fields[j];
            fix(&mut v, &live);
            scratch.sum_fields[dst] = v;
            dst += 1;
        }
    }
    scratch.sum_used = dst;

    let (ab, au) = (scratch.str_base, scratch.str_used);
    let VmScratch {
        regs,
        sum_fields,
        str_arena,
        ..
    } = scratch;
    let pool = &mut sum_fields[sb..dst];
    let (mut cursor, mut out) = (ab, ab);
    loop {
        // The lowest live range at or above the cursor, grown over every reference that
        // overlaps or touches it.
        let mut lo = usize::MAX;
        each_arena_ref(regs, pool, st, &mut |off, len| {
            let o = *off as usize;
            if len > 0 && o >= cursor && o + len as usize <= au && o < lo {
                lo = o;
            }
        });
        if lo == usize::MAX {
            break;
        }
        let mut end = lo;
        loop {
            let before = end;
            each_arena_ref(regs, pool, st, &mut |off, len| {
                let o = *off as usize;
                if len > 0 && o >= lo && o <= end && o + len as usize <= au {
                    end = end.max(o + len as usize);
                }
            });
            if end == before {
                break;
            }
        }
        str_arena.copy_within(lo..end, out);
        each_arena_ref(regs, pool, st, &mut |off, len| {
            let o = *off as usize;
            if len > 0 && o >= lo && o < end && o + len as usize <= au {
                *off = (o - lo + out) as u16;
            }
        });
        out += end - lo;
        cursor = end;
    }
    // Empty values name no bytes: park them at the start.
    each_arena_ref(regs, pool, st, &mut |off, len| {
        if len == 0 {
            *off = ab as u16;
        }
    });
    scratch.str_used = out;
}

/// Hands every cap inside a value that is going away (a refused task's argument) to whoever
/// holds its state, and takes it off the ledger. Nested sums are marked iteratively so a
/// shared field block is visited once.
fn reclaim_slot<const REGS: usize, const STR_BUF: usize>(
    slot: SlotVal,
    scratch: &mut VmScratch<REGS, STR_BUF>,
    ledger: &mut TokenLedger<'_>,
    host: &mut dyn EmbedHost,
) {
    match slot {
        SlotVal::Cap { resource, token_id } => {
            if ledger.destroy_live(resource, token_id).is_ok() {
                reclaim_cap(resource, token_id, host, &mut scratch.chans);
            }
        }
        SlotVal::Sum {
            field_off,
            field_len,
            ..
        } => {
            let mut live = [false; MAX_SUM_POOL];
            let mut scanned = [false; MAX_SUM_POOL];
            mark_block(&mut live, 0, MAX_SUM_POOL, field_off, field_len);
            loop {
                let mut progress = false;
                for j in 0..MAX_SUM_POOL {
                    if live[j] && !scanned[j] {
                        scanned[j] = true;
                        progress = true;
                        if let SlotVal::Sum {
                            field_off,
                            field_len,
                            ..
                        } = scratch.sum_fields[j]
                        {
                            mark_block(&mut live, 0, MAX_SUM_POOL, field_off, field_len);
                        }
                    }
                }
                if !progress {
                    break;
                }
            }
            for j in 0..MAX_SUM_POOL {
                if !live[j] {
                    continue;
                }
                if let SlotVal::Cap { resource, token_id } = scratch.sum_fields[j] {
                    if ledger.destroy_live(resource, token_id).is_ok() {
                        reclaim_cap(resource, token_id, host, &mut scratch.chans);
                    }
                }
            }
        }
        _ => {}
    }
}

/// Runs `image` as the root task, and every task it spawns, to completion.
///
/// The root and each task are separate frame stacks. The running one goes on until it parks,
/// ends or fails; then timers that came due fire, the tasks they and the last task's sends
/// woke join the ready queue, and the head of the queue runs. With nothing ready: a pending
/// timer or a live watcher means idle (`EmbedHost::idle_until`, which charges no fuel) and fire
/// or poll; neither, but parked receivers means nothing can ever send, so they are all released with `EDEADLK`;
/// with neither the run is over. It ends, as `exec` does on std, only when the root and every
/// task have finished; timers still pending then are dropped.
///
/// An error in the root fails the run at once (tasks still alive are dropped, their caps
/// reclaimed). An error in a task is reported through `task_failed` and ends that task only,
/// including `OutOfFuel`: the fuel counter is one for the whole run.
#[inline(never)]
fn run_frame<'f, const REGS: usize, const STR_BUF: usize>(
    image: &'f XipImage<'f>,
    args: &[SlotVal],
    host: &mut dyn EmbedHost,
    resolver: &'f dyn EmbedResolver,
    scratch: &mut VmScratch<REGS, STR_BUF>,
    fuel: &mut u64,
    ledger: &mut TokenLedger<'_>,
) -> Result<ReturnedVals, EmbedError> {
    // The root runs on its own until it parks or spawns: a program that does neither (most of
    // them) never builds the task table, which is several KB of stack and setup.
    let mut out = ReturnedVals {
        vals: [SlotVal::Empty; MAX_ARGS],
        len: 0,
    };
    let mut root = Task::new(image);
    root.st.base = 0;
    root.st.limit = REGS;
    root.st
        .enter(image, args, 0, 0, image.num_regs, Link::Root, scratch)?;
    let flow = run_loop(
        &mut root.st,
        &mut out,
        host,
        resolver,
        scratch,
        fuel,
        ledger,
    );
    match flow {
        Ok(Flow::Done) => Ok(out),
        Err(e) => {
            // Watchers never outlive the run, however it ended: the host stops reporting.
            // (On success `drop_all` and the sweep in `vm_exec` drop them with their channels.)
            scratch.chans.drop_all_watchers(host);
            Err(e)
        }
        Ok(Flow::Blocked | Flow::Spawn) => {
            match run_sched(root, flow, out, host, resolver, scratch, fuel, ledger) {
                Ok(out) => Ok(out),
                Err(e) => {
                    scratch.chans.drop_all_watchers(host);
                    Err(e)
                }
            }
        }
    }
}

/// The scheduler, entered when the root first parks or spawns (`first` is how it stopped).
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn run_sched<'f, const REGS: usize, const STR_BUF: usize>(
    root: Task<'f>,
    first: Result<Flow, EmbedError>,
    mut out: ReturnedVals,
    host: &mut dyn EmbedHost,
    resolver: &'f dyn EmbedResolver,
    scratch: &mut VmScratch<REGS, STR_BUF>,
    fuel: &mut u64,
    ledger: &mut TokenLedger<'_>,
) -> Result<ReturnedVals, EmbedError> {
    // Built here, not by a constructor: a `Sched` is several KB, and returning one by value
    // is a byte-wise `memcpy` of all of it.
    let mut sched = Sched {
        tasks: [const { None }; MAX_TASKS],
        queue: [0; MAX_TASKS],
        q_head: 0,
        q_len: 0,
        root_done: false,
        root_peak: 0,
    };
    sched.tasks[0] = Some(root);
    // The root's results, set aside only if a task is still alive to overwrite `out`.
    let mut root_out: Option<ReturnedVals> = None;
    {
        let root = sched.task(0);
        root.state = TaskState::Ready;
        // Where the root's allocation cursors stand now.
        root.str_used = scratch.str_used;
        root.sum_used = scratch.sum_used;
    }
    let mut first = Some(first);
    let mut cur = 0usize;
    loop {
        let mut flow = match first.take() {
            Some(flow) => flow,
            None => {
                sched.activate(cur, scratch, ledger);
                run_loop(
                    &mut sched.task(cur).st,
                    &mut out,
                    host,
                    resolver,
                    scratch,
                    fuel,
                    ledger,
                )
            }
        };
        while let Ok(Flow::Spawn) = flow {
            flow = match do_spawn(&mut sched, cur, host, resolver, scratch, fuel, ledger) {
                Ok(()) => {
                    sched.task(cur).st.top_mut().pc += 1;
                    run_loop(
                        &mut sched.task(cur).st,
                        &mut out,
                        host,
                        resolver,
                        scratch,
                        fuel,
                        ledger,
                    )
                }
                Err(e) => Err(e),
            };
        }
        sched.save(cur, scratch);
        match flow {
            Ok(Flow::Done) if cur == 0 => {
                if sched.live_tasks() {
                    root_out = Some(out);
                }
                sched.root_done = true;
                sched.task(0).state = TaskState::Free;
            }
            Ok(Flow::Done) => {
                sched.finish_task(cur, Ok(()), host, &mut scratch.chans, ledger);
            }
            Ok(Flow::Blocked) => sched.task(cur).state = TaskState::Blocked,
            Ok(Flow::Spawn) => return Err(EmbedError::BadOpcode(OP_SPAWN)),
            Err(e) if cur == 0 => {
                sched.abort(host, &mut scratch.chans, ledger);
                return Err(e);
            }
            Err(e) => sched.finish_task(cur, Err(e), host, &mut scratch.chans, ledger),
        }

        // The next task to run.
        cur = loop {
            // Hardware events first (at every task switch, so a program that is always busy
            // still sees them), then the timers that came due. Neither charges fuel.
            scratch.chans.poll_sources(host);
            sched.drain_wakes(scratch);
            if let Some(t) = sched.pop_ready() {
                break t;
            }
            if sched.root_done && !sched.live_tasks() {
                // The root's results sit in its slices: put its cursors back for the checks.
                scratch.str_used = sched.task(0).str_used;
                scratch.sum_used = sched.task(0).sum_used;
                return Ok(root_out.unwrap_or(out));
            }
            if scratch.chans.n_watchers > 0 {
                // A live watcher is a live sender: the world may wake someone. Rest until the
                // earliest timer, or until an event when there is none; the host may return
                // early, and the next pass reads the clock and polls.
                let deadline = if scratch.chans.n_timers > 0 {
                    scratch.chans.timers[0].due
                } else {
                    i64::MAX
                };
                host.idle_until(deadline);
                continue;
            }
            if scratch.chans.n_timers > 0 {
                let deadline = scratch.chans.timers[0].due;
                host.idle_until(deadline);
                // `idle_until` returns at the deadline: everything due by it fires.
                scratch.chans.fire_due(deadline);
                continue;
            }
            if scratch.chans.n_waiting > 0 {
                sched.release_deadlocked(scratch);
                continue;
            }
            // Unreachable: a live task is ready, parked, or the one that just ended.
            sched.abort(host, &mut scratch.chans, ledger);
            return Err(EmbedError::CapacityExceeded("scheduler: nothing to run"));
        };
    }
}

// Kept out of line so the hot VM loop's frame does not grow (RV32 peak stack).
#[inline(never)]
fn validate_periph(
    r: &mut Reader<'_>,
    num_regs: u16,
    declared_effects: u64,
) -> Result<(), EmbedError> {
    let op = r.read_u8()?;
    let (in_len, out_len) = periph_arity(op)?;
    let param = r.read_u16()?;
    if param > u16::from(u8::MAX) {
        return Err(EmbedError::BadParamResource(2, param));
    }
    // Every v0.7b periph op is HW; an image that did not declare HW is refused at load.
    if (EFFECT_HW & !declared_effects) != 0 {
        return Err(EmbedError::EffectPolicyDenied {
            declared: EFFECT_HW,
            allowed: declared_effects,
        });
    }
    let mut tmp = [0u16; MAX_CALL_ARGS];
    let argc = r.read_reg_list_into(&mut tmp, num_regs, "Periph.in")?;
    let outc = r.read_reg_list_into(&mut tmp, num_regs, "Periph.out")?;
    if argc != in_len || outc != out_len {
        return Err(EmbedError::ArgMismatch);
    }
    Ok(())
}

// Kept out of line so the hot VM loop's frame does not grow (RV32 peak stack).
#[inline(never)]
fn exec_periph<const REGS: usize, const STR_BUF: usize>(
    r: &mut Reader<'_>,
    image: &XipImage<'_>,
    scratch: &mut VmScratch<REGS, STR_BUF>,
    fw: FrameWindow,
    host: &mut dyn EmbedHost,
    ledger: &mut TokenLedger<'_>,
) -> Result<(), EmbedError> {
    let FrameWindow {
        reg_base,
        nregs,
        pc_u32,
    } = fw;
    let op = r.read_u8()?;
    let (in_len, out_len) = periph_arity(op)?;
    let param = u8::try_from(r.read_u16()?).map_err(|_| EmbedError::BadOpcode(op))?;
    let mut in_regs = [0u16; MAX_CALL_ARGS];
    let mut out_regs = [0u16; MAX_CALL_ARGS];
    let argc = r.read_reg_list_into(&mut in_regs, nregs, "Periph.in")?;
    let outc = r.read_reg_list_into(&mut out_regs, nregs, "Periph.out")?;
    if argc != in_len || outc != out_len {
        return Err(EmbedError::ArgMismatch);
    }
    let res = match op {
        PERIPH_PWM_SET => ResourceId::Pwm(param),
        PERIPH_I2C_XFER => ResourceId::I2c(param),
        PERIPH_SPI_XFER => ResourceId::Spi(param),
        PERIPH_TONE_PLAY => ResourceId::Audio(param),
        PERIPH_LED_WRITE => ResourceId::Led(param),
        PERIPH_TOUCH_READ => ResourceId::Touch(param),
        PERIPH_FILL_RECT | PERIPH_DRAW_TEXT | PERIPH_DRAW_TEXT2 => ResourceId::Display(param),
        PERIPH_FILE_READ | PERIPH_FILE_WRITE => ResourceId::Dir(param),
        _ => ResourceId::Pin(param),
    };
    let inst = u16::from(param);
    let tok = read_cap_slot(scratch, reg_base, nregs, in_regs[0], res, pc_u32)?;
    ledger.require_live(res, tok)?;
    let cap = SlotVal::Cap {
        resource: res,
        token_id: tok,
    };
    match op {
        PERIPH_GPIO_SET => {
            let level = read_bool_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            host.gpio_set(u16::from(param), level);
            write_slot(scratch, reg_base, nregs, out_regs[0], cap)?;
        }
        PERIPH_GPIO_GET => {
            let level = host.gpio_get(inst);
            write_slot(scratch, reg_base, nregs, out_regs[0], cap)?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(level))?;
        }
        PERIPH_PWM_SET => {
            let freq = read_i64_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let duty = read_i64_slot(scratch, reg_base, nregs, in_regs[2], pc_u32)?;
            let (ok, err) = host.pwm_set(inst, freq, duty);
            write_slot(scratch, reg_base, nregs, out_regs[0], cap)?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, out_regs[2], SlotVal::I64(err))?;
        }
        PERIPH_TONE_PLAY => {
            let freq = read_i64_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let dur = read_i64_slot(scratch, reg_base, nregs, in_regs[2], pc_u32)?;
            let vol = read_i64_slot(scratch, reg_base, nregs, in_regs[3], pc_u32)?;
            let (ok, err) = host.tone_play(inst, freq, dur, vol);
            write_slot(scratch, reg_base, nregs, out_regs[0], cap)?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, out_regs[2], SlotVal::I64(err))?;
        }
        PERIPH_DRAW_TEXT => {
            let x = read_i64_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let y = read_i64_slot(scratch, reg_base, nregs, in_regs[2], pc_u32)?;
            let text_slot = read_slot(scratch, reg_base, nregs, in_regs[3], pc_u32)?;
            let style = TextStyle {
                scale: read_i64_slot(scratch, reg_base, nregs, in_regs[4], pc_u32)?,
                fg: read_i64_slot(scratch, reg_base, nregs, in_regs[5], pc_u32)?,
                bg: read_i64_slot(scratch, reg_base, nregs, in_regs[6], pc_u32)?,
            };
            let text = resolve_str_ref(text_slot, image, scratch, pc_u32)?;
            let (ok, err) = if style.is_valid() && text.len() <= TEXT_MAX_BYTES {
                host.draw_text(inst, x, y, text, style)
            } else {
                (false, ERRNO_EINVAL)
            };
            write_slot(scratch, reg_base, nregs, out_regs[0], cap)?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, out_regs[2], SlotVal::I64(err))?;
        }
        PERIPH_DRAW_TEXT2 => {
            let x = read_i64_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let y = read_i64_slot(scratch, reg_base, nregs, in_regs[2], pc_u32)?;
            let text_slot = read_slot(scratch, reg_base, nregs, in_regs[3], pc_u32)?;
            let style = FontStyle {
                font: read_i64_slot(scratch, reg_base, nregs, in_regs[4], pc_u32)?,
                size_px: read_i64_slot(scratch, reg_base, nregs, in_regs[5], pc_u32)?,
                fg: read_i64_slot(scratch, reg_base, nregs, in_regs[6], pc_u32)?,
                bg: read_i64_slot(scratch, reg_base, nregs, in_regs[7], pc_u32)?,
            };
            let text = resolve_str_ref(text_slot, image, scratch, pc_u32)?;
            let (ok, err) = if style.is_valid() && text.len() <= TEXT_MAX_BYTES {
                host.draw_text_px(inst, x, y, text, style)
            } else {
                (false, ERRNO_EINVAL)
            };
            write_slot(scratch, reg_base, nregs, out_regs[0], cap)?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, out_regs[2], SlotVal::I64(err))?;
        }
        PERIPH_FILE_WRITE => {
            let name_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let data_slot = read_slot(scratch, reg_base, nregs, in_regs[2], pc_u32)?;
            let name = resolve_str_ref(name_slot, image, scratch, pc_u32)?;
            let data = resolve_bytes_ref(data_slot, image, scratch, pc_u32)?;
            let (ok, err) = if is_short_name(name) {
                host.file_write(inst, name, data)
            } else {
                (false, ERRNO_EINVAL)
            };
            write_slot(scratch, reg_base, nregs, out_regs[0], cap)?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, out_regs[2], SlotVal::I64(err))?;
        }
        PERIPH_FILE_READ => {
            // The name is copied out first (8.3 is at most 12 bytes), so the file data can be
            // written into the free arena without overlapping any borrow.
            let name_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let offset = read_i64_slot(scratch, reg_base, nregs, in_regs[2], pc_u32)?;
            let len = read_i64_slot(scratch, reg_base, nregs, in_regs[3], pc_u32)?;
            let mut name_buf = [0u8; 12];
            let name_len = {
                let name = resolve_str_ref(name_slot, image, scratch, pc_u32)?;
                if is_short_name(name) {
                    name_buf[..name.len()].copy_from_slice(name.as_bytes());
                    name.len()
                } else {
                    0
                }
            };
            let off = scratch.str_used;
            let avail = scratch.str_limit.saturating_sub(off);
            let (ok, written, err) = if name_len == 0 || offset < 0 || len < 0 {
                (false, 0, ERRNO_EINVAL)
            } else {
                let len = usize::try_from(len).unwrap_or(usize::MAX);
                if len > avail {
                    return Err(EmbedError::StringArenaOverflow { pc: pc_u32 });
                }
                let name =
                    str::from_utf8(&name_buf[..name_len]).map_err(|_| EmbedError::InvalidUtf8)?;
                let (_, free) = scratch.str_arena.split_at_mut(off);
                let (ok, n, err) = host.file_read(inst, name, offset, &mut free[..len]);
                if n > len {
                    return Err(EmbedError::StringArenaOverflow { pc: pc_u32 });
                }
                (ok, n, err)
            };
            let data = finish_arena_bytes(scratch, off, ok, written);
            write_slot(scratch, reg_base, nregs, out_regs[0], cap)?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, out_regs[2], data)?;
            write_slot(scratch, reg_base, nregs, out_regs[3], SlotVal::I64(err))?;
        }
        PERIPH_FILL_RECT => {
            let x = read_i64_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let y = read_i64_slot(scratch, reg_base, nregs, in_regs[2], pc_u32)?;
            let w = read_i64_slot(scratch, reg_base, nregs, in_regs[3], pc_u32)?;
            let h = read_i64_slot(scratch, reg_base, nregs, in_regs[4], pc_u32)?;
            let c = read_i64_slot(scratch, reg_base, nregs, in_regs[5], pc_u32)?;
            let (ok, err) = host.fill_rect(inst, x, y, w, h, c);
            write_slot(scratch, reg_base, nregs, out_regs[0], cap)?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, out_regs[2], SlotVal::I64(err))?;
        }
        PERIPH_TOUCH_READ => {
            let (ok, count, x, y, err) = host.touch_read(inst);
            write_slot(scratch, reg_base, nregs, out_regs[0], cap)?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, out_regs[2], SlotVal::I64(count))?;
            write_slot(scratch, reg_base, nregs, out_regs[3], SlotVal::I64(x))?;
            write_slot(scratch, reg_base, nregs, out_regs[4], SlotVal::I64(y))?;
            write_slot(scratch, reg_base, nregs, out_regs[5], SlotVal::I64(err))?;
        }
        PERIPH_LED_WRITE => {
            let rgb_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let off = scratch.str_used;
            let (used, _) = scratch.str_arena.split_at_mut(off);
            let rgb = resolve_bytes_split(rgb_slot, image, used, pc_u32)?;
            let (ok, err) = host.led_write(inst, rgb);
            write_slot(scratch, reg_base, nregs, out_regs[0], cap)?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, out_regs[2], SlotVal::I64(err))?;
        }
        _ => {
            // I2C / SPI: input bytes come from consts or the used arena; the reply is written
            // into the free arena, so the two borrows never overlap.
            let off = scratch.str_used;
            let avail = scratch.str_limit.saturating_sub(off);
            let (ok, written, err) = if op == PERIPH_I2C_XFER {
                let addr = read_i64_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
                let wr_slot = read_slot(scratch, reg_base, nregs, in_regs[2], pc_u32)?;
                let rd = read_i64_slot(scratch, reg_base, nregs, in_regs[3], pc_u32)?;
                if rd < 0 {
                    (false, 0, ERRNO_EINVAL)
                } else {
                    let rd = usize::try_from(rd).unwrap_or(usize::MAX);
                    if rd > avail {
                        return Err(EmbedError::StringArenaOverflow { pc: pc_u32 });
                    }
                    let (used, free) = scratch.str_arena.split_at_mut(off);
                    let wr = resolve_bytes_split(wr_slot, image, used, pc_u32)?;
                    let (ok, n, err) = host.i2c_xfer(inst, addr, wr, &mut free[..rd]);
                    if n > rd {
                        return Err(EmbedError::StringArenaOverflow { pc: pc_u32 });
                    }
                    (ok, n, err)
                }
            } else {
                let tx_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
                let (used, free) = scratch.str_arena.split_at_mut(off);
                let tx = resolve_bytes_split(tx_slot, image, used, pc_u32)?;
                if tx.len() > avail {
                    return Err(EmbedError::StringArenaOverflow { pc: pc_u32 });
                }
                let (ok, n, err) = host.spi_xfer(inst, tx, &mut free[..tx.len()]);
                if n > tx.len() {
                    return Err(EmbedError::StringArenaOverflow { pc: pc_u32 });
                }
                (ok, n, err)
            };
            let data = finish_arena_bytes(scratch, off, ok, written);
            write_slot(scratch, reg_base, nregs, out_regs[0], cap)?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, out_regs[2], data)?;
            write_slot(scratch, reg_base, nregs, out_regs[3], SlotVal::I64(err))?;
        }
    }
    Ok(())
}

fn validate_bedrock_ext(
    r: &mut Reader<'_>,
    bytes: &[u8],
    sum_def_offsets: &[u16],
    num_regs: u16,
    declared_effects: u64,
    allow_param_caps: bool,
    type_arena: &mut TypeArena,
) -> Result<(), EmbedError> {
    let op_byte = r.read_u8()?;
    let spec = bedrock_ext_spec(op_byte)?;
    if (spec.effect & !declared_effects) != 0 {
        return Err(EmbedError::EffectPolicyDenied {
            declared: spec.effect,
            allowed: declared_effects,
        });
    }
    let mut tmp = [0u16; MAX_CALL_ARGS];
    let argc = r.read_reg_list_into(&mut tmp, num_regs, "BedrockExt.in")?;
    let outc = r.read_reg_list_into(&mut tmp, num_regs, "BedrockExt.out")?;
    let meta_a = r.read_u32()?;
    let _meta_b = r.read_u32()?;
    if argc != spec.in_len || outc != spec.out_len {
        return Err(EmbedError::ArgMismatch);
    }
    if !matches!(spec.sum, ExtSumSpec::None) {
        let sidx = meta_a as usize;
        let off = *sum_def_offsets
            .get(sidx)
            .ok_or(EmbedError::SumIdxOutOfBounds)?;
        let sdef = decode_sum_def_at(bytes, off, sidx, allow_param_caps, type_arena, false)?;
        let vs = sdef.variant_slice();
        if vs.len() != 2 {
            return Err(EmbedError::SignatureMismatch);
        }
        let shape_ok = match spec.sum {
            ExtSumSpec::None => true,
            ExtSumSpec::Close(res) => {
                vs[0].fields_slice().is_empty()
                    && vs[1].fields_slice() == [ValType::Cap(res), ValType::I64]
            }
            ExtSumSpec::Open(res) => {
                vs[0].fields_slice() == [ValType::Cap(res)]
                    && vs[1].fields_slice() == [ValType::I64]
            }
            ExtSumSpec::OpenWithBytes(res) => {
                vs[0].fields_slice() == [ValType::Cap(res), ValType::Bytes]
                    && vs[1].fields_slice() == [ValType::I64]
            }
            ExtSumSpec::Listen => {
                vs[0].fields_slice() == [ValType::Cap(ResourceId::Listener), ValType::I64]
                    && vs[1].fields_slice() == [ValType::I64]
            }
            ExtSumSpec::Chan => {
                vs[0].fields_slice() == [ValType::Cap(ResourceId::Tx), ValType::Cap(ResourceId::Rx)]
                    && vs[1].fields_slice() == [ValType::I64]
            }
            ExtSumSpec::Wait => {
                vs[0].fields_slice() == [ValType::I64]
                    && vs[1].fields_slice() == [ValType::Cap(ResourceId::Child), ValType::I64]
            }
            ExtSumSpec::ChanOf(c) => {
                vs[0].fields_slice()
                    == [
                        ValType::Cap(ResourceId::TxOf(c)),
                        ValType::Cap(ResourceId::RxOf(c)),
                    ]
                    && vs[1].fields_slice() == [ValType::I64]
            }
            ExtSumSpec::Recv(res) => {
                vs[0].fields_slice() == [ValType::Bytes, ValType::Cap(res)]
                    && vs[1].fields_slice() == [ValType::I64]
            }
        };
        if !shape_ok {
            return Err(EmbedError::SignatureMismatch);
        }
    }
    Ok(())
}

fn resolve_bytes_split<'x>(
    slot: SlotVal,
    image: &'x XipImage<'_>,
    used_arena: &'x [u8],
    pc: u32,
) -> Result<&'x [u8], EmbedError> {
    match slot {
        SlotVal::ConstBytes { off, len } => {
            let start = off as usize;
            let end = start + len as usize;
            Ok(&image.bytes[start..end])
        }
        SlotVal::ArenaBytes { off, len } => {
            let start = off as usize;
            let end = start + len as usize;
            Ok(&used_arena[start..end])
        }
        _ => Err(EmbedError::TypeMismatch { pc }),
    }
}

/// What a VM with no window answers to `frame`: its own error if it is malformed.
fn frame_errno(frame: &[u8]) -> i64 {
    match bui_frame_errno(frame) {
        0 => ERRNO_ENOSYS,
        err => err,
    }
}

/// v0.16 gzip and v0.24 raw DEFLATE over the shared `binaric-crypto-rt` implementation, so the VM produces the same
/// bytes as the interpreter, the BIRC VM and native code. Output that does not fit the string
/// arena is `ENOMEM` (12). Returns `(ok, written, err)`.
#[cfg(feature = "gzip")]
fn gzip_exec(op_byte: u8, data: &[u8], param: i64, out: &mut [u8]) -> (bool, usize, i64) {
    let (ok, bytes, err) = match op_byte {
        OP_GZIP_COMPRESS => binaric_crypto_rt::gzip_compress(data, param),
        OP_INFLATE_RAW => binaric_crypto_rt::inflate_raw(data, param),
        _ => binaric_crypto_rt::gzip_decompress(data, param),
    };
    if !ok {
        return (false, 0, err);
    }
    if bytes.len() > out.len() || bytes.len() > usize::from(u16::MAX) {
        return (false, 0, 12);
    }
    out[..bytes.len()].copy_from_slice(&bytes);
    (true, bytes.len(), 0)
}

/// Without the `gzip` feature (the `no_std`, no-allocator MCU build) the gzip ops decode but
/// answer `ENOSYS`.
#[cfg(not(feature = "gzip"))]
fn gzip_exec(_op_byte: u8, _data: &[u8], _param: i64, _out: &mut [u8]) -> (bool, usize, i64) {
    (false, 0, ERRNO_ENOSYS)
}

fn finish_arena_bytes<const REGS: usize, const STR_BUF: usize>(
    scratch: &mut VmScratch<REGS, STR_BUF>,
    off: usize,
    ok: bool,
    written: usize,
) -> SlotVal {
    if ok {
        scratch.str_used = off + written;
        if scratch.str_used > scratch.peak_str_used {
            scratch.peak_str_used = scratch.str_used;
        }
        SlotVal::ArenaBytes {
            off: off as u16,
            len: written as u16,
        }
    } else {
        SlotVal::ArenaBytes { off: 0, len: 0 }
    }
}

struct MintSumInfo {
    sum_idx: u16,
    child_res: ResourceId,
    ok: bool,
    child_tok: u64,
    extra_i64: Option<i64>,
    err: i64,
}

fn make_ext_mint_sum<const REGS: usize, const STR_BUF: usize>(
    scratch: &mut VmScratch<REGS, STR_BUF>,
    info: MintSumInfo,
    pc: u32,
) -> Result<SlotVal, EmbedError> {
    if info.ok {
        let fields = [
            SlotVal::Cap {
                resource: info.child_res,
                token_id: info.child_tok,
            },
            SlotVal::I64(info.extra_i64.unwrap_or(0)),
        ];
        let count = if info.extra_i64.is_some() { 2 } else { 1 };
        let field_off = scratch.alloc_sum_fields(&fields[..count], pc)?;
        Ok(SlotVal::Sum {
            sum_idx: info.sum_idx,
            tag: 0,
            field_off,
            field_len: count as u8,
        })
    } else {
        let field_off = scratch.alloc_sum_fields(&[SlotVal::I64(info.err)], pc)?;
        Ok(SlotVal::Sum {
            sum_idx: info.sum_idx,
            tag: 1,
            field_off,
            field_len: 1,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn make_ext_mint_pk_sum<const REGS: usize, const STR_BUF: usize>(
    scratch: &mut VmScratch<REGS, STR_BUF>,
    sum_idx: u16,
    child_res: ResourceId,
    ok: bool,
    child_tok: u64,
    pk_slot: SlotVal,
    err: i64,
    pc: u32,
) -> Result<SlotVal, EmbedError> {
    if ok {
        let fields = [
            SlotVal::Cap {
                resource: child_res,
                token_id: child_tok,
            },
            pk_slot,
        ];
        let field_off = scratch.alloc_sum_fields(&fields, pc)?;
        Ok(SlotVal::Sum {
            sum_idx,
            tag: 0,
            field_off,
            field_len: 2,
        })
    } else {
        let field_off = scratch.alloc_sum_fields(&[SlotVal::I64(err)], pc)?;
        Ok(SlotVal::Sum {
            sum_idx,
            tag: 1,
            field_off,
            field_len: 1,
        })
    }
}

/// v0.13 typed-channel op arity, chosen by whether the message type is linear.
fn chan_typed_arity(op_byte: u8, linear: bool) -> (usize, usize) {
    match op_byte {
        0 => (1, 2), // chan_new_t
        1 => (1, 2), // tx_dup_t
        2 => (1, 2), // rx_dup_t
        3 | 14 => {
            if linear {
                (2, 2)
            } else {
                (2, 3)
            }
        } // chan_send_t, chan_send_wait_t
        4 | 13 => {
            if linear {
                (1, 2)
            } else {
                (1, 4)
            }
        } // chan_recv_t, chan_try_recv_t
        5 => (1, 1), // tx_close_t
        11 | 12 => (1, 2), // v0.15 tx_close_t/2, rx_close_t/2: (Bool ok, I64 err)
        // v0.14 phase 3 event sources: (source cap, [copy args], Tx<T>) -> (kept cap, Hand sum).
        7 | 8 => (3, 2),  // chan_send_after_t, gpio_watch_t
        9 | 10 => (2, 2), // touch_watch_t, stdin_watch_t
        _ => (1, 1),      // rx_close_t
    }
}

/// Reads the static data of a v0.14 event source (`op_byte` 7-10): the arm, then the pin or
/// panel for `gpio_watch_t` (8) and `touch_watch_t` (9). Returns `(arm, instance)`. A pin or
/// panel past 255 is refused, as for a granted `Pin` (`ResourceId` keeps the instance in a
/// `u8`); no target MCU has that many.
fn read_event_source_static(r: &mut Reader<'_>, op_byte: u8) -> Result<(u16, u8), EmbedError> {
    let arm = r.read_u16()?;
    let mut instance = 0u8;
    if op_byte == 8 || op_byte == 9 {
        let n = r.read_u16()?;
        instance = u8::try_from(n).map_err(|_| EmbedError::BadParamResource(op_byte, n))?;
    }
    Ok((arm, instance))
}

/// Finds the sum-definition index of the two-variant sum `[v0, v1]` inside `image`. The
/// compiler interns every typed-channel output sum, so a well-formed image always has it.
fn find_sum2(image: &XipImage<'_>, v0: &[ValType], v1: &[ValType]) -> Result<u16, EmbedError> {
    let mut variants = [SumVariantMeta::EMPTY; MAX_SUM_VARIANTS];
    for (slot, fields) in variants.iter_mut().zip([v0, v1]) {
        if fields.len() > MAX_SUM_FIELDS {
            return Err(EmbedError::CapacityExceeded("sum_variant_fields"));
        }
        slot.len = fields.len() as u8;
        slot.fields[..fields.len()].copy_from_slice(fields);
    }
    let want = hash_sum_parts(&image.type_arena, &image.sum_hashes, &variants, 2)?;
    for idx in 0..image.sum_len as u16 {
        if image.sum_hashes[idx as usize] == want {
            return Ok(idx);
        }
    }
    Err(EmbedError::SignatureMismatch)
}

/// Placeholder value of type `ty` for the `ok = false` arm of a copy-message `chan_recv_t`.
/// Copy types never contain caps or `Buf`s, so every leaf is scalar and a `Sum` picks tag 0.
fn default_slot<const REGS: usize, const STR_BUF: usize>(
    scratch: &mut VmScratch<REGS, STR_BUF>,
    image: &XipImage<'_>,
    ty: ValType,
    pc: u32,
) -> Result<SlotVal, EmbedError> {
    match ty {
        ValType::I64 => Ok(SlotVal::I64(0)),
        ValType::Bool => Ok(SlotVal::Bool(false)),
        ValType::Str => Ok(SlotVal::ArenaStr { off: 0, len: 0 }),
        ValType::Bytes => Ok(SlotVal::ArenaBytes { off: 0, len: 0 }),
        ValType::Buf => Ok(SlotVal::ArenaBuf { off: 0, len: 0 }),
        ValType::Sum(idx) => {
            let def = image.sum_def(idx as u16)?;
            let v0 = &def.variants[0];
            let mut fields = [SlotVal::Empty; MAX_SUM_FIELDS];
            for (i, ft) in v0.fields_slice().iter().enumerate() {
                fields[i] = default_slot(scratch, image, *ft, pc)?;
            }
            let field_off = scratch.alloc_sum_fields(&fields[..v0.len as usize], pc)?;
            Ok(SlotVal::Sum {
                sum_idx: idx as u16,
                tag: 0,
                field_off,
                field_len: v0.len,
            })
        }
        ValType::Cap(_) => Err(EmbedError::TypeMismatch { pc }),
    }
}

/// Validates a v0.13 `ChanTyped` instruction during image load. The message type is interned
/// into the type arena so the exec side can name `Tx<T>`/`Rx<T>` by index.
fn validate_chan_typed(
    r: &mut Reader<'_>,
    type_arena: &mut TypeArena,
    sum_count: usize,
    sum_linear_mask: u16,
    num_regs: u16,
    allow_param_caps: bool,
) -> Result<(), EmbedError> {
    let op_byte = r.read_u8()?;
    if op_byte > 14 {
        return Err(EmbedError::BadOpcode(op_byte));
    }
    if (7..=10).contains(&op_byte) {
        // v0.14 event sources are decoded and validated here; running them is phase 3b.
        read_event_source_static(r, op_byte)?;
    }
    let msg_ty = r.read_type(type_arena, sum_count, allow_param_caps, true)?;
    type_arena.intern(msg_ty)?;
    let mut tmp = [0u16; MAX_CALL_ARGS];
    let argc = r.read_reg_list_into(&mut tmp, num_regs, "ChanTyped.in")?;
    let outc = r.read_reg_list_into(&mut tmp, num_regs, "ChanTyped.out")?;
    let linear = val_type_is_linear_mask(sum_linear_mask, sum_count as u8, msg_ty)?;
    let (exp_in, exp_out) = chan_typed_arity(op_byte, linear);
    if argc != exp_in || outc != exp_out {
        return Err(EmbedError::ArgMismatch);
    }
    Ok(())
}

/// v0.11 `chan_send_after(mono, ms, bytes, tx)`: hands the `Tx` to a timer. After `ms` the
/// timer queues `bytes` on the channel (dropped silently if nobody can receive) and closes
/// the sender it holds. Until then it is a live sender for end of stream, and it counts as
/// runnable for the deadlock rule (the scheduler idles for it instead of releasing receivers).
/// Failure hands the `Tx` back: `EINVAL` for negative `ms`, `EBADF` for an unknown end,
/// `ENOBUFS` if the heap is full or `bytes` is longer than `TIMER_MSG_BYTES`.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn exec_chan_send_after<const REGS: usize, const STR_BUF: usize>(
    image: &XipImage<'_>,
    scratch: &mut VmScratch<REGS, STR_BUF>,
    fw: FrameWindow,
    host: &mut dyn EmbedHost,
    ledger: &mut TokenLedger<'_>,
    in_regs: &[u16],
    out_regs: &[u16],
    meta_a: u32,
) -> Result<(), EmbedError> {
    let FrameWindow {
        reg_base,
        nregs,
        pc_u32,
    } = fw;
    let mtok = read_cap_slot(
        scratch,
        reg_base,
        nregs,
        in_regs[0],
        ResourceId::Mono,
        pc_u32,
    )?;
    ledger.require_live(ResourceId::Mono, mtok)?;
    let ms = read_i64_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
    let data_slot = read_slot(scratch, reg_base, nregs, in_regs[2], pc_u32)?;
    let ttok = read_cap_slot(scratch, reg_base, nregs, in_regs[3], ResourceId::Tx, pc_u32)?;
    ledger.require_live(ResourceId::Tx, ttok)?;
    let res = if ms < 0 {
        Err(ERRNO_EINVAL)
    } else {
        match scratch.chans.end_in(ttok, FAMILY_BYTES, true) {
            None => Err(ERRNO_EBADF),
            Some((i, e)) => {
                let due = host
                    .mono_now_ns()
                    .saturating_add(ms.saturating_mul(1_000_000));
                let VmScratch {
                    str_arena, chans, ..
                } = &mut *scratch;
                let data = resolve_bytes_split(data_slot, image, &str_arena[..], pc_u32)?;
                let added = chans.add_timer(due, e.chan, data);
                if added.is_ok() {
                    // The timer holds the end's sender count; the end itself is gone.
                    chans.ends[i] = NO_END;
                }
                added
            }
        }
    };
    let sum_idx = meta_a as u16;
    let sum_slot = match res {
        Ok(()) => {
            ledger.destroy_live(ResourceId::Tx, ttok)?;
            SlotVal::Sum {
                sum_idx,
                tag: 0,
                field_off: 0,
                field_len: 0,
            }
        }
        Err(err) => {
            let field_off = scratch.alloc_sum_fields(
                &[
                    SlotVal::Cap {
                        resource: ResourceId::Tx,
                        token_id: ttok,
                    },
                    SlotVal::I64(err),
                ],
                pc_u32,
            )?;
            SlotVal::Sum {
                sum_idx,
                tag: 1,
                field_off,
                field_len: 2,
            }
        }
    };
    write_slot(
        scratch,
        reg_base,
        nregs,
        out_regs[0],
        SlotVal::Cap {
            resource: ResourceId::Mono,
            token_id: mtok,
        },
    )?;
    write_slot(scratch, reg_base, nregs, out_regs[1], sum_slot)
}

/// `chan_new` for any family: mints the two ends of a fresh channel from the `Sched` cap.
/// `EAGAIN` (a host's policy refusal, as std documents for `Cap<Sched>`) when `MAX_CHANNELS`
/// are open or the ledger has no room for both ends. `fam` is `(family, Tx res, Rx res)`.
fn chan_new_op<const REGS: usize, const STR_BUF: usize>(
    scratch: &mut VmScratch<REGS, STR_BUF>,
    ledger: &mut TokenLedger<'_>,
    fw: FrameWindow,
    fam: (u32, ResourceId, ResourceId),
    sum_idx: u16,
    in_regs: &[u16],
    out_regs: &[u16],
) -> Result<(), EmbedError> {
    let FrameWindow {
        reg_base,
        nregs,
        pc_u32,
    } = fw;
    let (family, tx_res, rx_res) = fam;
    let stok = read_cap_slot(
        scratch,
        reg_base,
        nregs,
        in_regs[0],
        ResourceId::Sched,
        pc_u32,
    )?;
    ledger.require_live(ResourceId::Sched, stok)?;
    let tx_tok = ledger.alloc_id();
    let rx_tok = ledger.alloc_id();
    let made = if ledger.free_slots() < 2 {
        Err(ERRNO_EAGAIN)
    } else {
        scratch.chans.new_pair(family, tx_tok, rx_tok)
    };
    let sum_slot = match made {
        Ok(()) => {
            ledger.mint_live(tx_res, tx_tok)?;
            ledger.mint_live(rx_res, rx_tok)?;
            let field_off = scratch.alloc_sum_fields(
                &[
                    SlotVal::Cap {
                        resource: tx_res,
                        token_id: tx_tok,
                    },
                    SlotVal::Cap {
                        resource: rx_res,
                        token_id: rx_tok,
                    },
                ],
                pc_u32,
            )?;
            SlotVal::Sum {
                sum_idx,
                tag: 0,
                field_off,
                field_len: 2,
            }
        }
        Err(err) => {
            let field_off = scratch.alloc_sum_fields(&[SlotVal::I64(err)], pc_u32)?;
            SlotVal::Sum {
                sum_idx,
                tag: 1,
                field_off,
                field_len: 1,
            }
        }
    };
    write_slot(
        scratch,
        reg_base,
        nregs,
        out_regs[0],
        SlotVal::Cap {
            resource: ResourceId::Sched,
            token_id: stok,
        },
    )?;
    write_slot(scratch, reg_base, nregs, out_regs[1], sum_slot)
}

/// `tx_dup` / `rx_dup` for any family: another end of the same channel; the queue is shared.
/// `fam` is `(family, end res)`.
fn chan_dup_op<const REGS: usize, const STR_BUF: usize>(
    scratch: &mut VmScratch<REGS, STR_BUF>,
    ledger: &mut TokenLedger<'_>,
    fw: FrameWindow,
    fam: (u32, ResourceId),
    sum_idx: u16,
    in_regs: &[u16],
    out_regs: &[u16],
) -> Result<(), EmbedError> {
    let FrameWindow {
        reg_base,
        nregs,
        pc_u32,
    } = fw;
    let (family, res) = fam;
    let want_tx = is_tx_res(res);
    let ttok = read_cap_slot(scratch, reg_base, nregs, in_regs[0], res, pc_u32)?;
    ledger.require_live(res, ttok)?;
    let new_tok = ledger.alloc_id();
    let made = if ledger.free_slots() == 0 {
        Err(ERRNO_EAGAIN)
    } else {
        scratch.chans.dup(family, ttok, new_tok, want_tx)
    };
    let (ok, err) = match made {
        Ok(()) => (true, 0),
        Err(e) => (false, e),
    };
    if ok {
        ledger.mint_live(res, new_tok)?;
    }
    let sum_slot = make_ext_mint_sum(
        scratch,
        MintSumInfo {
            sum_idx,
            child_res: res,
            ok,
            child_tok: new_tok,
            extra_i64: None,
            err,
        },
        pc_u32,
    )?;
    write_slot(
        scratch,
        reg_base,
        nregs,
        out_regs[0],
        SlotVal::Cap {
            resource: res,
            token_id: ttok,
        },
    )?;
    write_slot(scratch, reg_base, nregs, out_regs[1], sum_slot)
}

fn is_tx_res(res: ResourceId) -> bool {
    matches!(
        res,
        ResourceId::Tx | ResourceId::TxOf(_) | ResourceId::TxT(_)
    )
}

/// `tx_close` / `rx_close` for any family: drops a sender or receiver; the last receiver
/// closing drops the queue (and what is in flight in it, at the next sweep).
fn chan_close_op<const REGS: usize, const STR_BUF: usize>(
    scratch: &mut VmScratch<REGS, STR_BUF>,
    ledger: &mut TokenLedger<'_>,
    fw: FrameWindow,
    res: ResourceId,
    sum_idx: u16,
    in_regs: &[u16],
    out_regs: &[u16],
) -> Result<(), EmbedError> {
    let FrameWindow {
        reg_base,
        nregs,
        pc_u32,
    } = fw;
    let tok = read_cap_slot(scratch, reg_base, nregs, in_regs[0], res, pc_u32)?;
    ledger.require_live(res, tok)?;
    let sum_slot = if scratch.chans.close_end(tok) {
        ledger.destroy_live(res, tok)?;
        SlotVal::Sum {
            sum_idx,
            tag: 0,
            field_off: 0,
            field_len: 0,
        }
    } else {
        let field_off = scratch.alloc_sum_fields(
            &[
                SlotVal::Cap {
                    resource: res,
                    token_id: tok,
                },
                SlotVal::I64(ERRNO_EBADF),
            ],
            pc_u32,
        )?;
        SlotVal::Sum {
            sum_idx,
            tag: 1,
            field_off,
            field_len: 2,
        }
    };
    write_slot(scratch, reg_base, nregs, out_regs[0], sum_slot)
}

/// A `Sum` slot with `fields` in the pool (tag 1 is the failure arm of every channel op).
fn sum_arm<const REGS: usize, const STR_BUF: usize>(
    scratch: &mut VmScratch<REGS, STR_BUF>,
    sum_idx: u16,
    tag: u16,
    fields: &[SlotVal],
    pc: u32,
) -> Result<SlotVal, EmbedError> {
    let field_off = if fields.is_empty() {
        0
    } else {
        scratch.alloc_sum_fields(fields, pc)?
    };
    Ok(SlotVal::Sum {
        sum_idx,
        tag,
        field_off,
        field_len: fields.len() as u8,
    })
}

/// How a `chan_recv` found its queue.
enum Taken {
    /// A message is at `msgs[i]` (data at `off`, `len` bytes).
    Msg(usize, usize, usize),
    /// Answer now with this errno (`EBADF`, `EPIPE`, `EDEADLK`).
    Err(i64),
    /// Nothing queued and a sender is alive: the task parked.
    Parked,
}

/// The shared front of a `chan_recv`: the end's family check, the deadlock release, a queued
/// message, end of stream, or parking the task (which re-runs the receive when woken). With
/// `wait` false (`chan_try_recv*`) it answers `EAGAIN` instead of parking.
fn take_msg<const REGS: usize, const STR_BUF: usize>(
    scratch: &mut VmScratch<REGS, STR_BUF>,
    family: u32,
    rtok: u64,
    wait: bool,
) -> Taken {
    match scratch.chans.end_in(rtok, family, false) {
        None => Taken::Err(ERRNO_EBADF),
        Some(_) if wait && scratch.released => {
            scratch.released = false;
            Taken::Err(ERRNO_EDEADLK)
        }
        Some((_, e)) => match scratch.chans.first_msg(e.chan) {
            Some((i, off, len)) => Taken::Msg(i, off, len),
            None if scratch.chans.chans[e.chan as usize].live_tx == 0 => Taken::Err(ERRNO_EPIPE),
            None if !wait => Taken::Err(ERRNO_EAGAIN),
            None => {
                scratch.chans.wait(scratch.cur_task, e.chan);
                scratch.blocked = true;
                Taken::Parked
            }
        },
    }
}

/// The carrying `Tx:F` / `Rx:F` channel ops (v0.11, ops 67-102) and `rx_dup_F` (104-109).
///
/// A message is `(Bytes, Cap<F>)`. The device has one host, so the cap keeps its token: a send
/// moves its ledger owner from the sending task to the channel (`OWNER_INFLIGHT | slot`),
/// a receive moves it on to the receiving task and returns the same token. (std mints a
/// fresh token in the receiver's host; tokens are unobservable, so this is not a visible
/// difference.) A cap is therefore in exactly one place: a task's registers, or a queue.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn exec_chan_carry<const REGS: usize, const STR_BUF: usize>(
    image: &XipImage<'_>,
    scratch: &mut VmScratch<REGS, STR_BUF>,
    fw: FrameWindow,
    ledger: &mut TokenLedger<'_>,
    op_byte: u8,
    in_regs: &[u16],
    out_regs: &[u16],
    meta_a: u32,
) -> Result<(), EmbedError> {
    let FrameWindow {
        reg_base,
        nregs,
        pc_u32,
    } = fw;
    let sum_idx = meta_a as u16;
    if op_byte >= OP_RX_DUP_CARRY_BASE {
        let c = Carry::ALL[(op_byte - OP_RX_DUP_CARRY_BASE) as usize];
        return chan_dup_op(
            scratch,
            ledger,
            fw,
            (carry_family(c), ResourceId::RxOf(c)),
            sum_idx,
            in_regs,
            out_regs,
        );
    }
    let (c, op) = carry_op(op_byte);
    let (tx, rx, family, held) = (
        ResourceId::TxOf(c),
        ResourceId::RxOf(c),
        carry_family(c),
        c.resource(),
    );
    match op {
        0 => chan_new_op(
            scratch,
            ledger,
            fw,
            (family, tx, rx),
            sum_idx,
            in_regs,
            out_regs,
        ),
        1 => chan_dup_op(
            scratch,
            ledger,
            fw,
            (family, tx),
            sum_idx,
            in_regs,
            out_regs,
        ),
        4 => chan_close_op(scratch, ledger, fw, tx, sum_idx, in_regs, out_regs),
        5 => chan_close_op(scratch, ledger, fw, rx, sum_idx, in_regs, out_regs),
        2 => {
            // chan_send_F: `Hand { keep Tx:F, give F }`. Never blocks.
            let ttok = read_cap_slot(scratch, reg_base, nregs, in_regs[0], tx, pc_u32)?;
            ledger.require_live(tx, ttok)?;
            let data_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let gtok = read_cap_slot(scratch, reg_base, nregs, in_regs[2], held, pc_u32)?;
            ledger.require_live(held, gtok)?;
            let sent = {
                let VmScratch {
                    str_arena, chans, ..
                } = &mut *scratch;
                let data = resolve_bytes_split(data_slot, image, &str_arena[..], pc_u32)?;
                let checked = chans.send_check(family, ttok, data.len());
                if let Ok(chan) = checked {
                    chans.push_msg(chan, data, gtok);
                    chans.wake_one(chan);
                }
                checked
            };
            let arm = match sent {
                Ok(chan) => {
                    ledger.set_owner(held, gtok, OWNER_INFLIGHT | chan);
                    sum_arm(scratch, sum_idx, 0, &[], pc_u32)?
                }
                Err(err) => {
                    let give = SlotVal::Cap {
                        resource: held,
                        token_id: gtok,
                    };
                    sum_arm(scratch, sum_idx, 1, &[give, SlotVal::I64(err)], pc_u32)?
                }
            };
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: tx,
                    token_id: ttok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], arm)
        }
        _ => {
            // chan_recv_F: `MintDerived { Rx:F -> F }`, the success arm also holds the bytes.
            let rtok = read_cap_slot(scratch, reg_base, nregs, in_regs[0], rx, pc_u32)?;
            ledger.require_live(rx, rtok)?;
            let arm = match take_msg(scratch, family, rtok, true) {
                Taken::Parked => return Ok(()),
                Taken::Err(err) => sum_arm(scratch, sum_idx, 1, &[SlotVal::I64(err)], pc_u32)?,
                Taken::Msg(i, off, len) => {
                    let at = scratch.str_used;
                    if len > scratch.str_limit.saturating_sub(at) {
                        return Err(EmbedError::StringArenaOverflow { pc: pc_u32 });
                    }
                    scratch.str_arena[at..at + len]
                        .copy_from_slice(&scratch.chans.data[off..off + len]);
                    let gtok = scratch.chans.msgs[i].cap;
                    scratch.chans.remove_msg(i, off, len);
                    scratch.str_used = at + len;
                    scratch.peak_str_used = scratch.peak_str_used.max(scratch.str_used);
                    ledger.set_owner(held, gtok, ledger.cur);
                    let fields = [
                        SlotVal::ArenaBytes {
                            off: at as u16,
                            len: len as u16,
                        },
                        SlotVal::Cap {
                            resource: held,
                            token_id: gtok,
                        },
                    ];
                    sum_arm(scratch, sum_idx, 0, &fields, pc_u32)?
                }
            };
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: rx,
                    token_id: rtok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], arm)
        }
    }
}

/// The family of a typed channel over `msg_ty` (v0.13). The digest is structural, so two
/// images that name the same `T` with different arena and sum indices get the same family.
fn typed_family(image: &XipImage<'_>, msg_ty: ValType) -> Result<u32, EmbedError> {
    let mut h = Sha256::new();
    h.update(b"BIRC-TYP-V1");
    hash_val_type_into(&mut h, &image.type_arena, &image.sum_hashes, msg_ty)?;
    let d = h.finalize();
    Ok(FAMILY_TYPED | (u32::from_le_bytes([d[0], d[1], d[2], d[3]]) & !FAMILY_TYPED))
}

/// Why a message could not be encoded.
enum MsgErr {
    /// Past the queue's byte budget: `ENOBUFS` through the op's failure arm.
    NoBufs,
    /// A value that does not match its declared type (or a `Buf`, which a message cannot
    /// hold): the program is wrong.
    Vm(EmbedError),
}

impl From<EmbedError> for MsgErr {
    fn from(e: EmbedError) -> Self {
        MsgErr::Vm(e)
    }
}

/// A message being encoded straight into the queue heap, and the caps inside it.
struct Enc<'a> {
    buf: &'a mut [u8],
    len: usize,
    caps: [(ResourceId, u64); MAX_MSG_CAPS],
    n_caps: usize,
}

/// Most caps one typed message may hold.
const MAX_MSG_CAPS: usize = 8;

impl Enc<'_> {
    fn put(&mut self, bytes: &[u8]) -> Result<(), MsgErr> {
        let end = self.len + bytes.len();
        if end > self.buf.len() {
            return Err(MsgErr::NoBufs);
        }
        self.buf[self.len..end].copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }
}

/// Encodes `v` (of type `ty` in `image`) as: `I64` 8 bytes LE, `Bool` 1, `Str`/`Bytes` a `u16`
/// length and the bytes, `Cap` its 8-byte token, `Sum` its tag byte then the fields of that
/// one arm. Nothing about the sender's image is in it, so any image with the same `T` can
/// decode it.
fn encode_val(
    enc: &mut Enc<'_>,
    image: &XipImage<'_>,
    arena: &[u8],
    pool: &[SlotVal],
    v: SlotVal,
    ty: ValType,
    pc: u32,
) -> Result<(), MsgErr> {
    let bad = || MsgErr::Vm(EmbedError::TypeMismatch { pc });
    match (ty, v) {
        (ValType::I64, SlotVal::I64(x)) => enc.put(&x.to_le_bytes()),
        (ValType::Bool, SlotVal::Bool(b)) => enc.put(&[u8::from(b)]),
        (ValType::Str, SlotVal::ConstStr(i)) => {
            let b = image.str_at(i)?.as_bytes();
            enc.put(&(b.len() as u16).to_le_bytes())?;
            enc.put(b)
        }
        (ValType::Str, SlotVal::ArenaStr { off, len }) => {
            enc.put(&len.to_le_bytes())?;
            enc.put(&arena[off as usize..off as usize + len as usize])
        }
        (ValType::Bytes, v @ (SlotVal::ConstBytes { .. } | SlotVal::ArenaBytes { .. })) => {
            let b = resolve_bytes_split(v, image, arena, pc)?;
            enc.put(&(b.len() as u16).to_le_bytes())?;
            enc.put(b)
        }
        (ValType::Cap(res), SlotVal::Cap { resource, token_id }) if resource == res => {
            if enc.n_caps == MAX_MSG_CAPS {
                return Err(MsgErr::NoBufs);
            }
            enc.caps[enc.n_caps] = (res, token_id);
            enc.n_caps += 1;
            enc.put(&token_id.to_le_bytes())
        }
        (
            ValType::Sum(idx),
            SlotVal::Sum {
                tag,
                field_off,
                field_len,
                ..
            },
        ) => {
            let def = image.sum_def(idx as u16)?;
            let variant = def.variant_slice().get(tag as usize).ok_or_else(bad)?;
            if variant.len != field_len {
                return Err(bad());
            }
            enc.put(&[tag as u8])?;
            for (i, ft) in variant.fields_slice().iter().enumerate() {
                let fv = *pool.get(field_off as usize + i).ok_or_else(bad)?;
                encode_val(enc, image, arena, pool, fv, *ft, pc)?;
            }
            Ok(())
        }
        _ => Err(bad()),
    }
}

/// The inverse of `encode_val`, into the running task's arena and sum pool (so the collector
/// sees a received message like any other value). Caps in it change owner from the channel to
/// the task: the token is the one that was sent.
#[allow(clippy::too_many_arguments)]
fn decode_val<const REGS: usize, const STR_BUF: usize>(
    buf: &[u8],
    pos: &mut usize,
    image: &XipImage<'_>,
    scratch: &mut VmScratch<REGS, STR_BUF>,
    ledger: &mut TokenLedger<'_>,
    inflight_on: u8,
    ty: ValType,
    pc: u32,
) -> Result<SlotVal, EmbedError> {
    fn take<'b>(buf: &'b [u8], pos: &mut usize, n: usize, pc: u32) -> Result<&'b [u8], EmbedError> {
        let s = buf
            .get(*pos..*pos + n)
            .ok_or(EmbedError::TypeMismatch { pc })?;
        *pos += n;
        Ok(s)
    }
    match ty {
        ValType::I64 => {
            let mut b = [0u8; 8];
            b.copy_from_slice(take(buf, pos, 8, pc)?);
            Ok(SlotVal::I64(i64::from_le_bytes(b)))
        }
        ValType::Bool => Ok(SlotVal::Bool(take(buf, pos, 1, pc)?[0] != 0)),
        ValType::Str | ValType::Bytes => {
            let n = take(buf, pos, 2, pc)?;
            let n = u16::from_le_bytes([n[0], n[1]]) as usize;
            let (off, len) = scratch.alloc_str_bytes(take(buf, pos, n, pc)?, pc)?;
            Ok(if ty == ValType::Str {
                SlotVal::ArenaStr { off, len }
            } else {
                SlotVal::ArenaBytes { off, len }
            })
        }
        ValType::Cap(resource) => {
            let mut b = [0u8; 8];
            b.copy_from_slice(take(buf, pos, 8, pc)?);
            let token_id = u64::from_le_bytes(b);
            // Static typing makes a mismatch unreachable, and the channel family check is a
            // fingerprint; this keeps a forged token from ever becoming a cap.
            if !ledger.claim_inflight(resource, token_id, inflight_on) {
                return Err(EmbedError::TypeMismatch { pc });
            }
            Ok(SlotVal::Cap { resource, token_id })
        }
        ValType::Sum(idx) => {
            let tag = take(buf, pos, 1, pc)?[0] as usize;
            let def = image.sum_def(idx as u16)?;
            let variant = def
                .variant_slice()
                .get(tag)
                .ok_or(EmbedError::TypeMismatch { pc })?;
            let mut fields = [SlotVal::Empty; MAX_SUM_FIELDS];
            for (i, ft) in variant.fields_slice().iter().enumerate() {
                fields[i] = decode_val(buf, pos, image, scratch, ledger, inflight_on, *ft, pc)?;
            }
            let n = variant.len as usize;
            let field_off = scratch.alloc_sum_fields(&fields[..n], pc)?;
            Ok(SlotVal::Sum {
                sum_idx: idx as u16,
                tag: tag as u16,
                field_off,
                field_len: n as u8,
            })
        }
        ValType::Buf => Err(EmbedError::TypeMismatch { pc }),
    }
}

/// v0.13 typed channels, on the same queue as the others: a message is one value of `T`
/// encoded into the heap (`encode_val`), and on receive decoded into the receiver's slice.
/// Caps inside a message travel as in `exec_chan_carry`. `T` is a copy type (the `Preserve`
/// shapes: `ok`/`err` scalars) or linear (`Hand` on send, `MintDerived` on receive).
#[inline(never)]
fn exec_chan_typed<const REGS: usize, const STR_BUF: usize>(
    r: &mut Reader<'_>,
    image: &XipImage<'_>,
    scratch: &mut VmScratch<REGS, STR_BUF>,
    fw: FrameWindow,
    host: &mut dyn EmbedHost,
    ledger: &mut TokenLedger<'_>,
) -> Result<(), EmbedError> {
    let FrameWindow {
        reg_base,
        nregs,
        pc_u32,
    } = fw;
    let op_byte = r.read_u8()?;
    if op_byte > 14 {
        return Err(EmbedError::BadOpcode(op_byte));
    }
    let (arm, instance) = if (7..=10).contains(&op_byte) {
        read_event_source_static(r, op_byte)?
    } else {
        (0, 0)
    };
    let mut arena = image.type_arena;
    let msg_ty = r.read_type(
        &mut arena,
        image.sum_len as usize,
        image.allow_param_caps,
        false,
    )?;
    let msg_idx = arena.find(msg_ty).ok_or(EmbedError::TypeIdxOutOfBounds)?;
    let tx_res = ResourceId::TxT(msg_idx);
    let rx_res = ResourceId::RxT(msg_idx);
    let linear = image.val_type_is_linear(msg_ty)?;
    let mut in_regs = [0u16; MAX_CALL_ARGS];
    let mut out_regs = [0u16; MAX_CALL_ARGS];
    let argc = r.read_reg_list_into(&mut in_regs, nregs, "ChanTyped.in")?;
    let outc = r.read_reg_list_into(&mut out_regs, nregs, "ChanTyped.out")?;
    let (exp_in, exp_out) = chan_typed_arity(op_byte, linear);
    if argc != exp_in || outc != exp_out {
        return Err(EmbedError::ArgMismatch);
    }
    let family = typed_family(image, msg_ty)?;
    let cap = |res| ValType::Cap(res);
    match op_byte {
        0 => {
            let sum_idx = find_sum2(image, &[cap(tx_res), cap(rx_res)], &[ValType::I64])?;
            chan_new_op(
                scratch,
                ledger,
                fw,
                (family, tx_res, rx_res),
                sum_idx,
                &in_regs,
                &out_regs,
            )
        }
        1 | 2 => {
            let res = if op_byte == 1 { tx_res } else { rx_res };
            let sum_idx = find_sum2(image, &[cap(res)], &[ValType::I64])?;
            chan_dup_op(
                scratch,
                ledger,
                fw,
                (family, res),
                sum_idx,
                &in_regs,
                &out_regs,
            )
        }
        5 | 6 => {
            let res = if op_byte == 5 { tx_res } else { rx_res };
            let sum_idx = find_sum2(image, &[], &[cap(res), ValType::I64])?;
            chan_close_op(scratch, ledger, fw, res, sum_idx, &in_regs, &out_regs)
        }
        11 | 12 => {
            // v0.15 total close: the end is dropped and the cap is dead on every path.
            let res = if op_byte == 11 { tx_res } else { rx_res };
            let tok = read_cap_slot(scratch, reg_base, nregs, in_regs[0], res, pc_u32)?;
            ledger.require_live(res, tok)?;
            let ok = scratch.chans.close_end(tok);
            ledger.destroy_live(res, tok)?;
            write_slot(scratch, reg_base, nregs, out_regs[0], SlotVal::Bool(ok))?;
            let err = if ok { 0 } else { ERRNO_EBADF };
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::I64(err))
        }
        7..=10 => {
            // v0.14 event sources: `Hand { keep <source cap>, give Tx<T> }`. On success the
            // host-side table (a timer or a watcher) owns the sender; on failure the `Tx<T>`
            // comes back with the errno.
            let kept = match op_byte {
                7 => ResourceId::Mono,
                8 => ResourceId::Pin(instance),
                9 => ResourceId::Touch(instance),
                _ => ResourceId::Stdin,
            };
            let tx_idx = if op_byte <= 8 { 2 } else { 1 };
            let ktok = read_cap_slot(scratch, reg_base, nregs, in_regs[0], kept, pc_u32)?;
            ledger.require_live(kept, ktok)?;
            let ttok = read_cap_slot(scratch, reg_base, nregs, in_regs[tx_idx], tx_res, pc_u32)?;
            ledger.require_live(tx_res, ttok)?;
            // The arm's payload must be the source's (the checker enforces it; an image may
            // not): `()`, `(Bool, I64)`, `(I64, I64, I64)`, `(Bytes)`.
            let shape: &[ValType] = match op_byte {
                7 => &[],
                8 => &[ValType::Bool, ValType::I64],
                9 => &[ValType::I64, ValType::I64, ValType::I64],
                _ => &[ValType::Bytes],
            };
            let ValType::Sum(sum_def) = msg_ty else {
                return Err(EmbedError::TypeMismatch { pc: pc_u32 });
            };
            let arm = u8::try_from(arm).map_err(|_| EmbedError::BadSumTag)?;
            let def = image.sum_def(u16::from(sum_def))?;
            let variant = def
                .variant_slice()
                .get(usize::from(arm))
                .ok_or(EmbedError::BadSumTag)?;
            if variant.fields_slice() != shape {
                return Err(EmbedError::TypeMismatch { pc: pc_u32 });
            }
            let edge = if op_byte == 8 {
                read_i64_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?
            } else {
                0
            };
            let ms = if op_byte == 7 {
                read_i64_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?
            } else {
                0
            };
            let res = install_event_source(
                scratch,
                host,
                family,
                op_byte,
                (arm, instance, edge, ms),
                ttok,
            );
            let sum_idx = find_sum2(image, &[], &[cap(tx_res), ValType::I64])?;
            let sum_slot = match res {
                Ok(()) => {
                    ledger.destroy_live(tx_res, ttok)?;
                    sum_arm(scratch, sum_idx, 0, &[], pc_u32)?
                }
                Err(err) => sum_arm(
                    scratch,
                    sum_idx,
                    1,
                    &[
                        SlotVal::Cap {
                            resource: tx_res,
                            token_id: ttok,
                        },
                        SlotVal::I64(err),
                    ],
                    pc_u32,
                )?,
            };
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: kept,
                    token_id: ktok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], sum_slot)
        }
        3 | 14 => {
            // chan_send_t never blocks. chan_send_wait_t parks while the queue is full.
            let tok = read_cap_slot(scratch, reg_base, nregs, in_regs[0], tx_res, pc_u32)?;
            ledger.require_live(tx_res, tok)?;
            let msg_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            if op_byte == 14 && scratch.released {
                scratch.released = false;
                let err = ERRNO_EDEADLK;
                write_slot(
                    scratch,
                    reg_base,
                    nregs,
                    out_regs[0],
                    SlotVal::Cap {
                        resource: tx_res,
                        token_id: tok,
                    },
                )?;
                if linear {
                    let sum_idx = find_sum2(image, &[], &[msg_ty, ValType::I64])?;
                    let arm = sum_arm(scratch, sum_idx, 1, &[msg_slot, SlotVal::I64(err)], pc_u32)?;
                    return write_slot(scratch, reg_base, nregs, out_regs[1], arm);
                }
                write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(false))?;
                return write_slot(scratch, reg_base, nregs, out_regs[2], SlotVal::I64(err));
            }
            let mut park = false;
            let sent = send_typed(
                scratch,
                image,
                family,
                tok,
                msg_slot,
                msg_ty,
                pc_u32,
                op_byte == 14,
                &mut park,
            )?;
            if park {
                if let Some((_, e)) = scratch.chans.end_in(tok, family, true) {
                    scratch.chans.wait_send(scratch.cur_task, e.chan);
                }
                scratch.blocked = true;
                return Ok(());
            }
            if let Ok((chan, caps, n)) = &sent {
                // The caps inside are now in flight on the channel, not in this task.
                for (res, t) in &caps[..*n] {
                    ledger.set_owner(*res, *t, OWNER_INFLIGHT | *chan);
                }
            }
            let err = sent.as_ref().err().copied().unwrap_or(0);
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: tx_res,
                    token_id: tok,
                },
            )?;
            if linear {
                let sum_idx = find_sum2(image, &[], &[msg_ty, ValType::I64])?;
                let arm = if sent.is_ok() {
                    sum_arm(scratch, sum_idx, 0, &[], pc_u32)?
                } else {
                    // `Hand`: a failed send gives the message back, caps and all.
                    sum_arm(scratch, sum_idx, 1, &[msg_slot, SlotVal::I64(err)], pc_u32)?
                };
                write_slot(scratch, reg_base, nregs, out_regs[1], arm)
            } else {
                write_slot(
                    scratch,
                    reg_base,
                    nregs,
                    out_regs[1],
                    SlotVal::Bool(sent.is_ok()),
                )?;
                write_slot(scratch, reg_base, nregs, out_regs[2], SlotVal::I64(err))
            }
        }
        _ => {
            // chan_recv_t (4), chan_try_recv_t (13).
            let rtok = read_cap_slot(scratch, reg_base, nregs, in_regs[0], rx_res, pc_u32)?;
            ledger.require_live(rx_res, rtok)?;
            let wait = op_byte != 13;
            if !wait {
                scratch.chans.poll_sources(host);
            }
            let got = match take_msg(scratch, family, rtok, wait) {
                Taken::Parked => return Ok(()),
                Taken::Err(err) => Err(err),
                Taken::Msg(i, off, len) => {
                    let mut buf = [0u8; CHAN_QUEUE_BYTES];
                    buf[..len].copy_from_slice(&scratch.chans.data[off..off + len]);
                    let mut pos = 0;
                    let inflight_on = OWNER_INFLIGHT | scratch.chans.msgs[i].chan;
                    let v = decode_val(
                        &buf[..len],
                        &mut pos,
                        image,
                        scratch,
                        ledger,
                        inflight_on,
                        msg_ty,
                        pc_u32,
                    )?;
                    scratch.chans.remove_msg(i, off, len);
                    Ok(v)
                }
            };
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: rx_res,
                    token_id: rtok,
                },
            )?;
            if linear {
                let sum_idx = find_sum2(image, &[msg_ty], &[ValType::I64])?;
                let arm = match got {
                    Ok(v) => sum_arm(scratch, sum_idx, 0, &[v], pc_u32)?,
                    Err(e) => sum_arm(scratch, sum_idx, 1, &[SlotVal::I64(e)], pc_u32)?,
                };
                write_slot(scratch, reg_base, nregs, out_regs[1], arm)
            } else {
                let (ok, v, err) = match got {
                    Ok(v) => (true, v, 0),
                    Err(e) => (false, default_slot(scratch, image, msg_ty, pc_u32)?, e),
                };
                write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
                write_slot(scratch, reg_base, nregs, out_regs[2], v)?;
                write_slot(scratch, reg_base, nregs, out_regs[3], SlotVal::I64(err))
            }
        }
    }
}

/// `stream_read` on stdin, unless a `stdin_watch_t` watcher owns the stream (as `OsHost`'s
/// reader thread does): then `EBUSY` and the host is not asked. Out of line to keep the hot
/// VM loop's frame as it was.
#[inline(never)]
fn stream_read_guarded<const REGS: usize, const STR_BUF: usize>(
    scratch: &mut VmScratch<REGS, STR_BUF>,
    host: &mut dyn EmbedHost,
    max_l: i64,
    off: usize,
    req_cap: usize,
) -> (bool, usize, i64) {
    if scratch.chans.stdin_watched() {
        (false, 0, ERRNO_EBUSY)
    } else {
        host.stream_read(max_l, &mut scratch.str_arena[off..off + req_cap])
    }
}

/// Hands the `Tx<T>` `ttok` to a timer (`chan_send_after_t`, op 7) or a watcher (8-10), after
/// the checks `RecordingHost` makes: `EINVAL` for a negative `ms` or an edge outside 1..=3,
/// `EBADF` if the end is not a sender of this `T`, `EBUSY` for a second stdin watcher,
/// `ENOBUFS` with no timer or watcher slot left, and the host's own refusal (`ENOSYS` by
/// default). `(arm, instance, edge, ms)` are the op's static and dynamic arguments. On `Ok`
/// the end is removed and the table keeps its sender count; on `Err` nothing changed.
fn install_event_source<const REGS: usize, const STR_BUF: usize>(
    scratch: &mut VmScratch<REGS, STR_BUF>,
    host: &mut dyn EmbedHost,
    family: u32,
    op_byte: u8,
    (arm, instance, edge, ms): (u8, u8, i64, i64),
    ttok: u64,
) -> Result<(), i64> {
    if op_byte == 7 && ms < 0 || op_byte == 8 && !(1..=3).contains(&edge) {
        return Err(ERRNO_EINVAL);
    }
    let chans = &mut scratch.chans;
    let (end_idx, end) = chans.end_in(ttok, family, true).ok_or(ERRNO_EBADF)?;
    let id = u16::from(instance);
    if op_byte == 7 {
        let due = host
            .mono_now_ns()
            .saturating_add(ms.saturating_mul(1_000_000));
        // An empty arm is just its tag.
        chans.add_timer(due, end.chan, &[arm])?;
        chans.ends[end_idx] = NO_END;
        return Ok(());
    }
    if chans.n_watchers >= MAX_WATCHERS {
        return Err(ERRNO_ENOBUFS);
    }
    let (kind, edge) = match op_byte {
        8 => (WatchKind::Gpio, edge as u8),
        9 => (WatchKind::Touch, 0),
        _ => (WatchKind::Stdin, 0),
    };
    match kind {
        WatchKind::Gpio => {
            let union = chans
                .watchers_of(kind, id, usize::MAX)
                .fold(edge, |u, w| u | w.edge);
            host.watch_gpio(id, union)?;
        }
        WatchKind::Touch => {
            if chans.watchers_of(kind, id, usize::MAX).next().is_none() {
                host.watch_touch(id)?;
            }
        }
        WatchKind::Stdin => {
            if chans.stdin_watched() {
                return Err(ERRNO_EBUSY);
            }
            host.watch_stdin()?;
        }
    }
    chans.watchers[chans.n_watchers] = Watcher {
        kind,
        chan: end.chan,
        arm,
        edge,
        id,
    };
    chans.n_watchers += 1;
    chans.ends[end_idx] = NO_END;
    Ok(())
}

/// The caps a sent message took with it: `(channel, caps, how many)`.
type Sent = (u8, [(ResourceId, u64); MAX_MSG_CAPS], usize);

/// Encodes `msg` onto the queue of the channel `tok` sends into and wakes a receiver.
/// `Ok(Err(errno))` is a refused send (the message stays with the sender).
#[allow(clippy::too_many_arguments)]
fn send_typed<const REGS: usize, const STR_BUF: usize>(
    scratch: &mut VmScratch<REGS, STR_BUF>,
    image: &XipImage<'_>,
    family: u32,
    tok: u64,
    msg: SlotVal,
    msg_ty: ValType,
    pc: u32,
    wait: bool,
    park: &mut bool,
) -> Result<Result<Sent, i64>, EmbedError> {
    *park = false;
    let chan = match scratch.chans.send_check(family, tok, 0) {
        Ok(c) => c,
        Err(ERRNO_ENOBUFS) if wait => {
            // The queue is full, but a later receive may free room. The encoded
            // length is checked after the message is measured.
            match scratch.chans.end_in(tok, family, true) {
                Some((_, e)) if scratch.chans.chans[e.chan as usize].live_rx > 0 => e.chan,
                Some(_) => return Ok(Err(ERRNO_EPIPE)),
                None => return Ok(Err(ERRNO_EBADF)),
            }
        }
        Err(e) => return Ok(Err(e)),
    };
    let VmScratch {
        str_arena,
        sum_fields,
        chans,
        ..
    } = &mut *scratch;
    let start = chans.data_len;
    let mut enc = Enc {
        buf: &mut chans.data[start..],
        len: 0,
        caps: [(ResourceId::Tx, 0); MAX_MSG_CAPS],
        n_caps: 0,
    };
    match encode_val(
        &mut enc,
        image,
        &str_arena[..],
        &sum_fields[..],
        msg,
        msg_ty,
        pc,
    ) {
        Ok(()) => {}
        Err(MsgErr::NoBufs) => {
            if wait {
                let mut tmp = [0u8; CHAN_QUEUE_BYTES];
                let mut probe = Enc {
                    buf: &mut tmp,
                    len: 0,
                    caps: [(ResourceId::Tx, 0); MAX_MSG_CAPS],
                    n_caps: 0,
                };
                if encode_val(
                    &mut probe,
                    image,
                    &str_arena[..],
                    &sum_fields[..],
                    msg,
                    msg_ty,
                    pc,
                )
                .is_ok()
                {
                    *park = true;
                }
            }
            return Ok(Err(ERRNO_ENOBUFS));
        }
        Err(MsgErr::Vm(e)) => return Err(e),
    }
    let (len, caps, n) = (enc.len, enc.caps, enc.n_caps);
    if wait && !chans.has_room(len) {
        if len <= CHAN_QUEUE_BYTES
            && MAX_QUEUED_MSGS > 0
            && !(chans.n_msgs == 0 && chans.data_len == 0)
        {
            *park = true;
        }
        return Ok(Err(ERRNO_ENOBUFS));
    }
    if !chans.has_room(len) {
        return Ok(Err(ERRNO_ENOBUFS));
    }
    chans.commit_msg(chan, len, 0);
    chans.wake_one(chan);
    Ok(Ok((chan, caps, n)))
}

#[inline(never)]
fn exec_bedrock_ext<const REGS: usize, const STR_BUF: usize>(
    r: &mut Reader<'_>,
    image: &XipImage<'_>,
    scratch: &mut VmScratch<REGS, STR_BUF>,
    fw: FrameWindow,
    host: &mut dyn EmbedHost,
    ledger: &mut TokenLedger<'_>,
    fuel: &mut u64,
) -> Result<(), EmbedError> {
    let FrameWindow {
        reg_base,
        nregs,
        pc_u32,
    } = fw;
    let op_byte = r.read_u8()?;
    let spec = bedrock_ext_spec(op_byte)?;
    let mut in_regs = [0u16; MAX_CALL_ARGS];
    let mut out_regs = [0u16; MAX_CALL_ARGS];
    let argc = r.read_reg_list_into(&mut in_regs, nregs, "BedrockExt.in")?;
    let outc = r.read_reg_list_into(&mut out_regs, nregs, "BedrockExt.out")?;
    let meta_a = r.read_u32()?;
    let meta_b = r.read_u32()?;
    if argc != spec.in_len || outc != spec.out_len {
        return Err(EmbedError::ArgMismatch);
    }

    match op_byte {
        OP_CHAN_SEND_AFTER => {
            return exec_chan_send_after(
                image, scratch, fw, host, ledger, &in_regs, &out_regs, meta_a,
            );
        }
        // The carrying channels (`Tx:F`, ops 67-102 and 104-109).
        OP_CHAN_CARRY_BASE..=OP_RX_DUP_CARRY_LAST if op_byte != OP_RX_DUP => {
            return exec_chan_carry(
                image, scratch, fw, ledger, op_byte, &in_regs, &out_regs, meta_a,
            );
        }
        OP_TOTAL_CLOSE_BASE..=OP_TOTAL_CLOSE_LAST => {
            let target = total_close_target(op_byte - OP_TOTAL_CLOSE_BASE);
            let tok = read_cap_slot(scratch, reg_base, nregs, in_regs[0], target, pc_u32)?;
            ledger.require_live(target, tok)?;
            let (ok, err) = if matches!(
                target,
                ResourceId::Tx | ResourceId::Rx | ResourceId::TxOf(_) | ResourceId::RxOf(_)
            ) {
                // A channel end is the VM's own: drop it as `tx_close` does.
                if scratch.chans.close_end(tok) {
                    (true, 0)
                } else {
                    (false, ERRNO_EBADF)
                }
            } else {
                host.cap_close_total(target, tok)
            };
            // Total: the cap is dead whatever the host said.
            ledger.destroy_live(target, tok)?;
            write_slot(scratch, reg_base, nregs, out_regs[0], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::I64(err))?;
        }
        144 | 145 => {
            // Sha384 / Sha512 through the host, as Sha256.
            let data_slot = read_slot(scratch, reg_base, nregs, in_regs[0], pc_u32)?;
            let off = scratch.str_used;
            let free_len = scratch.str_limit.saturating_sub(off);
            let (ok, written) = {
                let (used, free) = scratch.str_arena.split_at_mut(off);
                let data = resolve_bytes_split(data_slot, image, used, pc_u32)?;
                if op_byte == 144 {
                    host.crypto_sha384(data, free)
                } else {
                    host.crypto_sha512(data, free)
                }
            };
            if written > free_len {
                return Err(EmbedError::StringArenaOverflow { pc: pc_u32 });
            }
            if !ok {
                return Err(EmbedError::BadOpcode(op_byte));
            }
            let digest_slot = finish_arena_bytes(scratch, off, true, written);
            write_slot(scratch, reg_base, nregs, out_regs[0], digest_slot)?;
        }
        OP_V019A_FIRST..=OP_V019A_LAST => {
            // Keyed v0.19a ops: the VM holds no key material, so every one answers `ENOSYS`
            // with the contract's output shape (caps handed back, destroys release the cap).
            let in_res = v019a_in_cap(op_byte);
            let tok = read_cap_slot(scratch, reg_base, nregs, in_regs[0], in_res, pc_u32)?;
            ledger.require_live(in_res, tok)?;
            let cap = SlotVal::Cap {
                resource: in_res,
                token_id: tok,
            };
            match op_byte {
                149 | 153 | 157 | 158 => {
                    ledger.destroy_live(in_res, tok)?;
                    write_slot(scratch, reg_base, nregs, out_regs[0], SlotVal::Bool(false))?;
                    write_slot(
                        scratch,
                        reg_base,
                        nregs,
                        out_regs[1],
                        SlotVal::I64(ERRNO_ENOSYS),
                    )?;
                }
                147 | 151 => {
                    write_slot(scratch, reg_base, nregs, out_regs[0], cap)?;
                    write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(false))?;
                    write_slot(
                        scratch,
                        reg_base,
                        nregs,
                        out_regs[2],
                        SlotVal::ArenaBytes { off: 0, len: 0 },
                    )?;
                    write_slot(
                        scratch,
                        reg_base,
                        nregs,
                        out_regs[3],
                        SlotVal::I64(ERRNO_ENOSYS),
                    )?;
                }
                148 | 152 => {
                    write_slot(scratch, reg_base, nregs, out_regs[0], cap)?;
                    write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(false))?;
                }
                _ => {
                    // keygen / encap / decap / hkdf: the cap comes back, the sum is `Err(ENOSYS)`.
                    let field_off =
                        scratch.alloc_sum_fields(&[SlotVal::I64(ERRNO_ENOSYS)], pc_u32)?;
                    write_slot(scratch, reg_base, nregs, out_regs[0], cap)?;
                    write_slot(
                        scratch,
                        reg_base,
                        nregs,
                        out_regs[1],
                        SlotVal::Sum {
                            sum_idx: meta_a as u16,
                            tag: 1,
                            field_off,
                            field_len: 1,
                        },
                    )?;
                }
            }
        }
        OP_V019B_FIRST..=OP_V019B_LAST => {
            // The VM holds no key material: `key_open_*` answers `ENOSYS` with the store cap
            // handed back; `key_release_*` frees the key cap and reports `ENOSYS`.
            if op_byte <= 170 {
                let tok = read_cap_slot(
                    scratch,
                    reg_base,
                    nregs,
                    in_regs[0],
                    ResourceId::KeyStore,
                    pc_u32,
                )?;
                ledger.require_live(ResourceId::KeyStore, tok)?;
                let field_off = scratch.alloc_sum_fields(&[SlotVal::I64(ERRNO_ENOSYS)], pc_u32)?;
                write_slot(
                    scratch,
                    reg_base,
                    nregs,
                    out_regs[0],
                    SlotVal::Cap {
                        resource: ResourceId::KeyStore,
                        token_id: tok,
                    },
                )?;
                write_slot(
                    scratch,
                    reg_base,
                    nregs,
                    out_regs[1],
                    SlotVal::Sum {
                        sum_idx: meta_a as u16,
                        tag: 1,
                        field_off,
                        field_len: 1,
                    },
                )?;
            } else {
                let res = v019b_key(op_byte);
                let tok = read_cap_slot(scratch, reg_base, nregs, in_regs[0], res, pc_u32)?;
                ledger.require_live(res, tok)?;
                ledger.destroy_live(res, tok)?;
                write_slot(scratch, reg_base, nregs, out_regs[0], SlotVal::Bool(false))?;
                write_slot(
                    scratch,
                    reg_base,
                    nregs,
                    out_regs[1],
                    SlotVal::I64(ERRNO_ENOSYS),
                )?;
            }
        }
        OP_V020A_FIRST..=OP_V020A_LAST => {
            // The VM holds no key material and no TLS: every v0.20a op answers `ENOSYS` with
            // the contract's output shape (caps handed back; destroy / release free the cap).
            let key_res = ResourceId::Key(KeyAlg::EcdsaP384);
            match op_byte {
                179 | 183 => {
                    let in_res = if op_byte == 179 {
                        ResourceId::KeyRng
                    } else {
                        ResourceId::KeyStore
                    };
                    let tok = read_cap_slot(scratch, reg_base, nregs, in_regs[0], in_res, pc_u32)?;
                    ledger.require_live(in_res, tok)?;
                    let field_off =
                        scratch.alloc_sum_fields(&[SlotVal::I64(ERRNO_ENOSYS)], pc_u32)?;
                    let sum = SlotVal::Sum {
                        sum_idx: meta_a as u16,
                        tag: 1,
                        field_off,
                        field_len: 1,
                    };
                    write_slot(
                        scratch,
                        reg_base,
                        nregs,
                        out_regs[0],
                        SlotVal::Cap {
                            resource: in_res,
                            token_id: tok,
                        },
                    )?;
                    write_slot(scratch, reg_base, nregs, out_regs[1], sum)?;
                }
                180 => {
                    let tok = read_cap_slot(scratch, reg_base, nregs, in_regs[0], key_res, pc_u32)?;
                    ledger.require_live(key_res, tok)?;
                    write_slot(
                        scratch,
                        reg_base,
                        nregs,
                        out_regs[0],
                        SlotVal::Cap {
                            resource: key_res,
                            token_id: tok,
                        },
                    )?;
                    write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(false))?;
                    write_slot(
                        scratch,
                        reg_base,
                        nregs,
                        out_regs[2],
                        SlotVal::ArenaBytes { off: 0, len: 0 },
                    )?;
                    write_slot(
                        scratch,
                        reg_base,
                        nregs,
                        out_regs[3],
                        SlotVal::I64(ERRNO_ENOSYS),
                    )?;
                }
                181 => {
                    write_slot(scratch, reg_base, nregs, out_regs[0], SlotVal::Bool(false))?;
                }
                182 | 184 => {
                    let tok = read_cap_slot(scratch, reg_base, nregs, in_regs[0], key_res, pc_u32)?;
                    ledger.require_live(key_res, tok)?;
                    ledger.destroy_live(key_res, tok)?;
                    write_slot(scratch, reg_base, nregs, out_regs[0], SlotVal::Bool(false))?;
                    write_slot(
                        scratch,
                        reg_base,
                        nregs,
                        out_regs[1],
                        SlotVal::I64(ERRNO_ENOSYS),
                    )?;
                }
                _ => {
                    // 185 tls_accept_with_key: Conn and Key come back, the sum is `Err(ENOSYS)`.
                    let ctok = read_cap_slot(
                        scratch,
                        reg_base,
                        nregs,
                        in_regs[0],
                        ResourceId::Conn,
                        pc_u32,
                    )?;
                    ledger.require_live(ResourceId::Conn, ctok)?;
                    let ktok =
                        read_cap_slot(scratch, reg_base, nregs, in_regs[1], key_res, pc_u32)?;
                    ledger.require_live(key_res, ktok)?;
                    let field_off =
                        scratch.alloc_sum_fields(&[SlotVal::I64(ERRNO_ENOSYS)], pc_u32)?;
                    let sum = SlotVal::Sum {
                        sum_idx: meta_a as u16,
                        tag: 1,
                        field_off,
                        field_len: 1,
                    };
                    write_slot(
                        scratch,
                        reg_base,
                        nregs,
                        out_regs[0],
                        SlotVal::Cap {
                            resource: ResourceId::Conn,
                            token_id: ctok,
                        },
                    )?;
                    write_slot(
                        scratch,
                        reg_base,
                        nregs,
                        out_regs[1],
                        SlotVal::Cap {
                            resource: key_res,
                            token_id: ktok,
                        },
                    )?;
                    write_slot(scratch, reg_base, nregs, out_regs[2], sum)?;
                }
            }
        }
        OP_FS_STAT_V2 => {
            let rtok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::FsRoot,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::FsRoot, rtok)?;
            let path_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let path = resolve_bytes_ref(path_slot, image, scratch, pc_u32)?;
            let (ok, sz, kind, mtime_ms, err) = host.fs_stat_v2(rtok, path);
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::FsRoot,
                    token_id: rtok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, out_regs[2], SlotVal::I64(sz))?;
            write_slot(scratch, reg_base, nregs, out_regs[3], SlotVal::I64(kind))?;
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[4],
                SlotVal::I64(mtime_ms),
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[5], SlotVal::I64(err))?;
        }
        OP_CONN_PEER_ADDR => {
            let ctok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::Conn,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::Conn, ctok)?;
            let off = scratch.str_used;
            let free_len = scratch.str_limit.saturating_sub(off);
            let (ok, written, port, err) =
                host.conn_peer_addr(ctok, &mut scratch.str_arena[off..off + free_len]);
            if written > free_len {
                return Err(EmbedError::StringArenaOverflow { pc: pc_u32 });
            }
            let ip_slot = finish_arena_bytes(scratch, off, ok, written);
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::Conn,
                    token_id: ctok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, out_regs[2], ip_slot)?;
            write_slot(scratch, reg_base, nregs, out_regs[3], SlotVal::I64(port))?;
            write_slot(scratch, reg_base, nregs, out_regs[4], SlotVal::I64(err))?;
        }
        OP_CONN_SET_TIMEOUTS => {
            let ctok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::Conn,
                pc_u32,
            )?;
            let read_ms = read_i64_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let write_ms = read_i64_slot(scratch, reg_base, nregs, in_regs[2], pc_u32)?;
            ledger.require_live(ResourceId::Conn, ctok)?;
            let (ok, err) = host.conn_set_timeouts(ctok, read_ms, write_ms);
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::Conn,
                    token_id: ctok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, out_regs[2], SlotVal::I64(err))?;
        }
        OP_NET_CONNECT_TIMEOUT | OP_NET_SCOPED_CONNECT_TIMEOUT => {
            let res = if op_byte == OP_NET_CONNECT_TIMEOUT {
                ResourceId::Net
            } else {
                ResourceId::NetScoped
            };
            let tok = read_cap_slot(scratch, reg_base, nregs, in_regs[0], res, pc_u32)?;
            ledger.require_live(res, tok)?;
            let host_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let h = resolve_bytes_ref(host_slot, image, scratch, pc_u32)?;
            let host_ok = !h.is_empty() && !h.contains(&0) && core::str::from_utf8(h).is_ok();
            let port = read_i64_slot(scratch, reg_base, nregs, in_regs[2], pc_u32)?;
            let ms = read_i64_slot(scratch, reg_base, nregs, in_regs[3], pc_u32)?;
            let valid = host_ok && (1..=65_535).contains(&port) && (1..=60_000).contains(&ms);
            let sum_slot = make_ext_mint_sum(
                scratch,
                MintSumInfo {
                    sum_idx: meta_a as u16,
                    child_res: ResourceId::Conn,
                    ok: false,
                    child_tok: 0,
                    extra_i64: None,
                    err: if valid { ERRNO_ENOSYS } else { 22 },
                },
                pc_u32,
            )?;
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: res,
                    token_id: tok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], sum_slot)?;
        }
        OP_CONN_SET_DEADLINE => {
            let ctok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::Conn,
                pc_u32,
            )?;
            let ms = read_i64_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            ledger.require_live(ResourceId::Conn, ctok)?;
            let (ok, err) = host.conn_set_deadline(ctok, ms);
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::Conn,
                    token_id: ctok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, out_regs[2], SlotVal::I64(err))?;
        }
        OP_UI_SIZE..=OP_UI_IMAGE_RENDER
        | OP_UI_FONT_LOAD..=OP_UI_SET_FULLSCREEN
        | OP_UI_MEASURE_TEXT_FX..=OP_UI_FONT_LINE_METRICS => {
            let tok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::Window,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::Window, tok)?;
            // Inputs are still type-checked, so a bad image traps here as it does elsewhere, and
            // the errors that need no window take precedence over `ENOSYS`.
            let mut err = ERRNO_ENOSYS;
            match op_byte {
                OP_UI_SET_TITLE => {
                    let title = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
                    if !matches!(title, SlotVal::ConstStr(_) | SlotVal::ArenaStr { .. }) {
                        return Err(EmbedError::TypeMismatch { pc: pc_u32 });
                    }
                }
                OP_UI_MEASURE_TEXT | OP_UI_MEASURE_TEXT_FX => {
                    for &reg in &in_regs[1..4] {
                        read_i64_slot(scratch, reg_base, nregs, reg, pc_u32)?;
                    }
                    let text = read_slot(scratch, reg_base, nregs, in_regs[4], pc_u32)?;
                    if !matches!(text, SlotVal::ConstStr(_) | SlotVal::ArenaStr { .. }) {
                        return Err(EmbedError::TypeMismatch { pc: pc_u32 });
                    }
                }
                OP_UI_TEXT_ADVANCES => {
                    read_i64_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
                    let size_64 = read_i64_slot(scratch, reg_base, nregs, in_regs[2], pc_u32)?;
                    let text_slot = read_slot(scratch, reg_base, nregs, in_regs[3], pc_u32)?;
                    let text = resolve_str_ref(text_slot, image, scratch, pc_u32)?;
                    if !(1..=MAX_FONT_SIZE_FX).contains(&size_64) {
                        err = ERRNO_EINVAL;
                    } else if text.chars().count() > MAX_TEXT_ADVANCES_CHARS {
                        err = ERRNO_EFBIG;
                    }
                }
                OP_UI_FONT_LINE_METRICS => {
                    read_i64_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
                    let size_64 = read_i64_slot(scratch, reg_base, nregs, in_regs[2], pc_u32)?;
                    if !(1..=MAX_FONT_SIZE_FX).contains(&size_64) {
                        err = ERRNO_EINVAL;
                    }
                }
                OP_UI_PRESENT => {
                    let frame = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
                    let frame = resolve_bytes_split(frame, image, &scratch.str_arena, pc_u32)?;
                    err = frame_errno(frame);
                }
                OP_UI_FONT_LOAD => {
                    let data = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
                    let len = resolve_bytes_split(data, image, &scratch.str_arena, pc_u32)?.len();
                    let index = read_i64_slot(scratch, reg_base, nregs, in_regs[2], pc_u32)?;
                    if len > MAX_FONT_INPUT {
                        err = ERRNO_EFBIG;
                    } else if u32::try_from(index).is_err() {
                        err = ERRNO_EINVAL;
                    }
                }
                OP_UI_FONT_FREE => {
                    let font_id = read_i64_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
                    if (0..=2).contains(&font_id) {
                        err = ERRNO_EINVAL;
                    }
                }
                OP_UI_FONT_METRICS => {
                    read_i64_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
                    let size_px = read_i64_slot(scratch, reg_base, nregs, in_regs[2], pc_u32)?;
                    if !(1..=512).contains(&size_px) {
                        err = ERRNO_EINVAL;
                    }
                }
                OP_UI_SET_FULLSCREEN => {
                    read_bool_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
                }
                OP_UI_POLL_EVENT | OP_UI_IMAGE_ENCODE_PNG | OP_UI_IMAGE_FREE => {
                    read_i64_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
                }
                OP_UI_IMAGE_STAT => {
                    let data = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
                    if !matches!(
                        data,
                        SlotVal::ConstBytes { .. } | SlotVal::ArenaBytes { .. }
                    ) {
                        return Err(EmbedError::TypeMismatch { pc: pc_u32 });
                    }
                }
                OP_UI_IMAGE_LOAD => {
                    let data = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
                    if !matches!(
                        data,
                        SlotVal::ConstBytes { .. } | SlotVal::ArenaBytes { .. }
                    ) {
                        return Err(EmbedError::TypeMismatch { pc: pc_u32 });
                    }
                    read_i64_slot(scratch, reg_base, nregs, in_regs[2], pc_u32)?;
                    read_i64_slot(scratch, reg_base, nregs, in_regs[3], pc_u32)?;
                }
                OP_UI_IMAGE_CREATE => {
                    for &reg in &in_regs[1..4] {
                        read_i64_slot(scratch, reg_base, nregs, reg, pc_u32)?;
                    }
                }
                OP_UI_IMAGE_RENDER => {
                    read_i64_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
                    let frame = read_slot(scratch, reg_base, nregs, in_regs[2], pc_u32)?;
                    let frame = resolve_bytes_split(frame, image, &scratch.str_arena, pc_u32)?;
                    err = frame_errno(frame);
                }
                _ => {}
            }
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::Window,
                    token_id: tok,
                },
            )?;
            let zero = SlotVal::I64(0);
            let no_text = SlotVal::ArenaStr { off: 0, len: 0 };
            let failed = [SlotVal::Bool(false), SlotVal::I64(err)];
            // `CloseRequested` (kind 1), so an event loop terminates.
            let closed = [SlotVal::I64(1), zero, zero, zero, no_text];
            let empty = SlotVal::ArenaBytes { off: 0, len: 0 };
            let stat = [
                SlotVal::Bool(false),
                zero,
                zero,
                zero,
                zero,
                SlotVal::I64(ERRNO_ENOSYS),
            ];
            let load = [zero, zero, zero, SlotVal::I64(ERRNO_ENOSYS)];
            let create = [zero, SlotVal::I64(err)];
            let metrics = [
                SlotVal::Bool(false),
                zero,
                zero,
                zero,
                zero,
                zero,
                SlotVal::I64(err),
            ];
            let line_metrics = [
                SlotVal::Bool(false),
                zero,
                zero,
                zero,
                zero,
                SlotVal::I64(err),
            ];
            let encode = [SlotVal::Bool(false), empty, SlotVal::I64(ERRNO_ENOSYS)];
            let advances = [SlotVal::Bool(false), empty, SlotVal::I64(err)];
            let rest: &[SlotVal] = match op_byte {
                OP_UI_SIZE => &[zero, zero, zero],
                OP_UI_SET_TITLE | OP_UI_PRESENT | OP_UI_IMAGE_FREE | OP_UI_IMAGE_RENDER
                | OP_UI_FONT_FREE | OP_UI_SET_FULLSCREEN => &failed,
                OP_UI_MEASURE_TEXT | OP_UI_MEASURE_TEXT_FX => &[zero, zero],
                OP_UI_POLL_EVENT => &closed,
                OP_UI_IMAGE_STAT => &stat,
                OP_UI_IMAGE_LOAD => &load,
                OP_UI_IMAGE_CREATE | OP_UI_FONT_LOAD => &create,
                OP_UI_FONT_METRICS => &metrics,
                OP_UI_FONT_LINE_METRICS => &line_metrics,
                OP_UI_TEXT_ADVANCES => &advances,
                OP_UI_IMAGE_ENCODE_PNG => &encode,
                _ => &closed,
            };
            for (&reg, &val) in out_regs[1..].iter().zip(rest) {
                write_slot(scratch, reg_base, nregs, reg, val)?;
            }
        }
        OP_CLIPBOARD_GET | OP_CLIPBOARD_SET => {
            let tok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::Clipboard,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::Clipboard, tok)?;
            let mut set_err = ERRNO_ENOSYS;
            if op_byte == OP_CLIPBOARD_SET {
                let text = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
                let len = match text {
                    SlotVal::ConstStr(idx) => image.str_at(idx)?.len(),
                    SlotVal::ArenaStr { len, .. } => len as usize,
                    _ => return Err(EmbedError::TypeMismatch { pc: pc_u32 }),
                };
                if len > MAX_CLIPBOARD_BYTES {
                    set_err = ERRNO_EFBIG;
                }
            }
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::Clipboard,
                    token_id: tok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(false))?;
            if op_byte == OP_CLIPBOARD_GET {
                write_slot(
                    scratch,
                    reg_base,
                    nregs,
                    out_regs[2],
                    SlotVal::ArenaStr { off: 0, len: 0 },
                )?;
                write_slot(
                    scratch,
                    reg_base,
                    nregs,
                    out_regs[3],
                    SlotVal::I64(ERRNO_ENOSYS),
                )?;
            } else {
                write_slot(scratch, reg_base, nregs, out_regs[2], SlotVal::I64(set_err))?;
            }
        }
        OP_VERIFY_MLDSA87_CTX => {
            let pk_slot = read_slot(scratch, reg_base, nregs, in_regs[0], pc_u32)?;
            let msg_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let ctx_slot = read_slot(scratch, reg_base, nregs, in_regs[2], pc_u32)?;
            let sig_slot = read_slot(scratch, reg_base, nregs, in_regs[3], pc_u32)?;
            let pk = resolve_bytes_ref(pk_slot, image, scratch, pc_u32)?;
            let msg = resolve_bytes_ref(msg_slot, image, scratch, pc_u32)?;
            let ctx = resolve_bytes_ref(ctx_slot, image, scratch, pc_u32)?;
            let sig = resolve_bytes_ref(sig_slot, image, scratch, pc_u32)?;
            let valid = embed_verify_mldsa87_ctx(pk, msg, ctx, sig);
            write_slot(scratch, reg_base, nregs, out_regs[0], SlotVal::Bool(valid))?;
        }
        OP_TRUST_COUNT | OP_TRUST_LOOKUP | OP_TRUST_AT => {
            let tok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::Trust,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::Trust, tok)?;
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::Trust,
                    token_id: tok,
                },
            )?;
            let empty = SlotVal::ArenaBytes { off: 0, len: 0 };
            let empty_str = SlotVal::ArenaStr { off: 0, len: 0 };
            if op_byte == OP_TRUST_COUNT {
                write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::I64(0))?;
            } else if op_byte == OP_TRUST_LOOKUP {
                let digest = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
                let bytes = resolve_bytes_ref(digest, image, scratch, pc_u32)?;
                let err = if bytes.len() != 32 {
                    ERRNO_EINVAL
                } else {
                    ERRNO_ENOSYS
                };
                write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(false))?;
                write_slot(scratch, reg_base, nregs, out_regs[2], SlotVal::I64(0))?;
                write_slot(scratch, reg_base, nregs, out_regs[3], empty)?;
                write_slot(scratch, reg_base, nregs, out_regs[4], empty_str)?;
                write_slot(scratch, reg_base, nregs, out_regs[5], empty_str)?;
                write_slot(scratch, reg_base, nregs, out_regs[6], SlotVal::I64(err))?;
            } else {
                let _ = read_i64_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
                write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(false))?;
                write_slot(scratch, reg_base, nregs, out_regs[2], SlotVal::I64(0))?;
                write_slot(scratch, reg_base, nregs, out_regs[3], empty)?;
                write_slot(scratch, reg_base, nregs, out_regs[4], empty)?;
                write_slot(scratch, reg_base, nregs, out_regs[5], empty_str)?;
                write_slot(scratch, reg_base, nregs, out_regs[6], empty_str)?;
                write_slot(
                    scratch,
                    reg_base,
                    nregs,
                    out_regs[7],
                    SlotVal::I64(ERRNO_ENOSYS),
                )?;
            }
        }
        OP_EXIT_SET => {
            let tok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::Exit,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::Exit, tok)?;
            let code = read_i64_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let err = if (0..=MAX_EXIT_CODE).contains(&code) {
                host.exit_set(tok, code).err().unwrap_or(0)
            } else {
                ERRNO_EINVAL
            };
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::Exit,
                    token_id: tok,
                },
            )?;
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[1],
                SlotVal::Bool(err == 0),
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[2], SlotVal::I64(err))?;
        }
        OP_ARGS_COUNT => {
            let atok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::Args,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::Args, atok)?;
            let n = host.args_count(atok);
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::Args,
                    token_id: atok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::I64(n))?;
        }
        OP_ARGS_GET => {
            let atok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::Args,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::Args, atok)?;
            let idx = read_i64_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let off = scratch.str_used;
            let found = {
                let (_used, free) = scratch.str_arena.split_at_mut(off);
                host.args_get(atok, idx, free)
            };
            let written = found.unwrap_or(0);
            if written > scratch.str_limit.saturating_sub(off) {
                return Err(EmbedError::StringArenaOverflow { pc: pc_u32 });
            }
            let data_slot = finish_arena_bytes(scratch, off, found.is_some(), written);
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::Args,
                    token_id: atok,
                },
            )?;
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[1],
                SlotVal::Bool(found.is_some()),
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[2], data_slot)?;
        }
        OP_GZIP_COMPRESS | OP_GZIP_DECOMPRESS | OP_INFLATE_RAW => {
            let data_slot = read_slot(scratch, reg_base, nregs, in_regs[0], pc_u32)?;
            let param = read_i64_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let off = scratch.str_used;
            let free_len = scratch.str_limit.saturating_sub(off);
            let (ok, written, err) = {
                let (used, free) = scratch.str_arena.split_at_mut(off);
                let data = resolve_bytes_split(data_slot, image, used, pc_u32)?;
                gzip_exec(op_byte, data, param, &mut free[..free_len])
            };
            let out_slot = finish_arena_bytes(scratch, off, ok, written);
            write_slot(scratch, reg_base, nregs, out_regs[0], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, out_regs[1], out_slot)?;
            write_slot(scratch, reg_base, nregs, out_regs[2], SlotVal::I64(err))?;
        }
        OP_CRC32 => {
            let data_slot = read_slot(scratch, reg_base, nregs, in_regs[0], pc_u32)?;
            let data = resolve_bytes_ref(data_slot, image, scratch, pc_u32)?;
            let cost = (data.len() as u64) / 256;
            *fuel = fuel
                .checked_sub(cost)
                .ok_or(EmbedError::OutOfFuel { pc: pc_u32 })?;
            let sum = crc32_ieee_nostd(data);
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::I64(sum as i64),
            )?;
        }
        OP_BLAKE3 => {
            let data_slot = read_slot(scratch, reg_base, nregs, in_regs[0], pc_u32)?;
            let data = resolve_bytes_ref(data_slot, image, scratch, pc_u32)?;
            let cost = (data.len() as u64) / 64;
            *fuel = fuel
                .checked_sub(cost)
                .ok_or(EmbedError::OutOfFuel { pc: pc_u32 })?;
            let digest = blake3_nostd(data);
            let off = scratch.str_used;
            if scratch.str_limit.saturating_sub(off) < digest.len() {
                return Err(EmbedError::StringArenaOverflow { pc: pc_u32 });
            }
            scratch.str_arena[off..off + digest.len()].copy_from_slice(&digest);
            let digest_slot = finish_arena_bytes(scratch, off, true, digest.len());
            write_slot(scratch, reg_base, nregs, out_regs[0], digest_slot)?;
        }
        OP_SIGN_MLDSA87_CTX => {
            let res = ResourceId::Key(KeyAlg::MlDsa87);
            let tok = read_cap_slot(scratch, reg_base, nregs, in_regs[0], res, pc_u32)?;
            ledger.require_live(res, tok)?;
            let msg_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            resolve_bytes_ref(msg_slot, image, scratch, pc_u32)?;
            let ctx_slot = read_slot(scratch, reg_base, nregs, in_regs[2], pc_u32)?;
            let ctx = resolve_bytes_ref(ctx_slot, image, scratch, pc_u32)?;
            let err = if ctx.len() > 255 {
                ERRNO_EINVAL
            } else {
                ERRNO_ENOSYS
            };
            let cap = SlotVal::Cap {
                resource: res,
                token_id: tok,
            };
            let empty = SlotVal::ArenaBytes { off: 0, len: 0 };
            write_slot(scratch, reg_base, nregs, out_regs[0], cap)?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(false))?;
            write_slot(scratch, reg_base, nregs, out_regs[2], empty)?;
            write_slot(scratch, reg_base, nregs, out_regs[3], SlotVal::I64(err))?;
        }
        OP_FS_LOCK | OP_FS_SYNC_DIR | OP_CONN_SHUTDOWN => {
            let res = match op_byte {
                OP_FS_LOCK => ResourceId::File,
                OP_FS_SYNC_DIR => ResourceId::FsRoot,
                _ => ResourceId::Conn,
            };
            let tok = read_cap_slot(scratch, reg_base, nregs, in_regs[0], res, pc_u32)?;
            ledger.require_live(res, tok)?;
            let valid = if op_byte == OP_FS_SYNC_DIR {
                let path_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
                resolve_bytes_ref(path_slot, image, scratch, pc_u32)?;
                true
            } else {
                let arg = read_i64_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
                if op_byte == OP_FS_LOCK {
                    matches!(arg, 0 | 1 | 2 | 5 | 6)
                } else {
                    (0..=2).contains(&arg)
                }
            };
            let err = if valid { ERRNO_ENOSYS } else { ERRNO_EINVAL };
            let cap = SlotVal::Cap {
                resource: res,
                token_id: tok,
            };
            write_slot(scratch, reg_base, nregs, out_regs[0], cap)?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(false))?;
            write_slot(scratch, reg_base, nregs, out_regs[2], SlotVal::I64(err))?;
        }
        0 => {
            // TraceEmit
            let tok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::Log,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::Log, tok)?;
            let level = read_i64_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let msg_slot = read_slot(scratch, reg_base, nregs, in_regs[2], pc_u32)?;
            let msg = resolve_bytes_ref(msg_slot, image, scratch, pc_u32)?;
            host.trace_emit(&image.core_hash, meta_a, meta_b, level, msg);
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::Log,
                    token_id: tok,
                },
            )?;
        }
        1 | 2 | 3 | 6 | 10 | 22 | 25 | 26 | 34 | 38 | 42 | 46 | 52 | 57 | 58 => {
            let ExtSumSpec::Close(target) = spec.sum else {
                return Err(EmbedError::BadOpcode(op_byte));
            };
            if matches!(target, ResourceId::Tx | ResourceId::Rx) {
                // v0.9b channel ends are the VM's own: closing one drops a sender or receiver.
                return chan_close_op(
                    scratch,
                    ledger,
                    fw,
                    target,
                    meta_a as u16,
                    &in_regs,
                    &out_regs,
                );
            }
            let tok = read_cap_slot(scratch, reg_base, nregs, in_regs[0], target, pc_u32)?;
            ledger.require_live(target, tok)?;
            let sum_idx = meta_a as u16;
            let (ok, err) = host.cap_close(target, tok);
            let sum_slot = if ok {
                ledger.destroy_live(target, tok)?;
                SlotVal::Sum {
                    sum_idx,
                    tag: 0,
                    field_off: 0,
                    field_len: 0,
                }
            } else {
                let field_off = scratch.alloc_sum_fields(
                    &[
                        SlotVal::Cap {
                            resource: target,
                            token_id: tok,
                        },
                        SlotVal::I64(err),
                    ],
                    pc_u32,
                )?;
                SlotVal::Sum {
                    sum_idx,
                    tag: 1,
                    field_off,
                    field_len: 2,
                }
            };
            write_slot(scratch, reg_base, nregs, out_regs[0], sum_slot)?;
        }
        4 => {
            // FsOpen
            let rtok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::FsRoot,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::FsRoot, rtok)?;
            let path_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let path = resolve_bytes_ref(path_slot, image, scratch, pc_u32)?;
            let flags = read_i64_slot(scratch, reg_base, nregs, in_regs[2], pc_u32)?;
            let ftok = ledger.alloc_id();
            let (ok, err) = host.fs_open(rtok, path, flags, ftok);
            if ok {
                ledger.mint_live(ResourceId::File, ftok)?;
            }
            let sum_slot = make_ext_mint_sum(
                scratch,
                MintSumInfo {
                    sum_idx: meta_a as u16,
                    child_res: ResourceId::File,
                    ok,
                    child_tok: ftok,
                    extra_i64: None,
                    err,
                },
                pc_u32,
            )?;
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::FsRoot,
                    token_id: rtok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], sum_slot)?;
        }
        5 => {
            // FsSubdir
            let rtok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::FsRoot,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::FsRoot, rtok)?;
            let path_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let path = resolve_bytes_ref(path_slot, image, scratch, pc_u32)?;
            let ntok = ledger.alloc_id();
            let (ok, err) = host.fs_subdir(rtok, path, ntok);
            if ok {
                ledger.mint_live(ResourceId::FsRoot, ntok)?;
            }
            let sum_slot = make_ext_mint_sum(
                scratch,
                MintSumInfo {
                    sum_idx: meta_a as u16,
                    child_res: ResourceId::FsRoot,
                    ok,
                    child_tok: ntok,
                    extra_i64: None,
                    err,
                },
                pc_u32,
            )?;
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::FsRoot,
                    token_id: rtok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], sum_slot)?;
        }
        7 => {
            // FsRead
            let ftok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::File,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::File, ftok)?;
            let max_l = read_i64_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let off = scratch.str_used;
            let max_avail = scratch.str_limit.saturating_sub(off);
            let req_cap = if max_l <= 0 {
                0
            } else {
                usize::try_from(max_l).unwrap_or(max_avail).min(max_avail)
            };
            let (ok, written, err) =
                host.fs_read(ftok, max_l, &mut scratch.str_arena[off..off + req_cap]);
            if written > req_cap {
                return Err(EmbedError::StringArenaOverflow { pc: pc_u32 });
            }
            let data_slot = finish_arena_bytes(scratch, off, ok, written);
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::File,
                    token_id: ftok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, out_regs[2], data_slot)?;
            write_slot(scratch, reg_base, nregs, out_regs[3], SlotVal::I64(err))?;
        }
        8 => {
            // FsWrite
            let ftok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::File,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::File, ftok)?;
            let data_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let data = resolve_bytes_ref(data_slot, image, scratch, pc_u32)?;
            let (ok, n_or_err) = host.fs_write(ftok, data);
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::File,
                    token_id: ftok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[2],
                SlotVal::I64(n_or_err),
            )?;
        }
        9 => {
            // FsSync
            let ftok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::File,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::File, ftok)?;
            let (ok, err) = host.fs_sync(ftok);
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::File,
                    token_id: ftok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, out_regs[2], SlotVal::I64(err))?;
        }
        11 => {
            // FsStat
            let rtok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::FsRoot,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::FsRoot, rtok)?;
            let path_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let path = resolve_bytes_ref(path_slot, image, scratch, pc_u32)?;
            let (ok, sz, kind, err) = host.fs_stat(rtok, path);
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::FsRoot,
                    token_id: rtok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, out_regs[2], SlotVal::I64(sz))?;
            write_slot(scratch, reg_base, nregs, out_regs[3], SlotVal::I64(kind))?;
            write_slot(scratch, reg_base, nregs, out_regs[4], SlotVal::I64(err))?;
        }
        12 => {
            // FsList
            let rtok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::FsRoot,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::FsRoot, rtok)?;
            let path_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let off = scratch.str_used;
            let (ok, written, err) = {
                let (used, free) = scratch.str_arena.split_at_mut(off);
                let path = resolve_bytes_split(path_slot, image, used, pc_u32)?;
                host.fs_list(rtok, path, free)
            };
            if written > scratch.str_limit.saturating_sub(off) {
                return Err(EmbedError::StringArenaOverflow { pc: pc_u32 });
            }
            let data_slot = finish_arena_bytes(scratch, off, ok, written);
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::FsRoot,
                    token_id: rtok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, out_regs[2], data_slot)?;
            write_slot(scratch, reg_base, nregs, out_regs[3], SlotVal::I64(err))?;
        }
        13 => {
            // FsRemove
            let rtok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::FsRoot,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::FsRoot, rtok)?;
            let path_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let path = resolve_bytes_ref(path_slot, image, scratch, pc_u32)?;
            let (ok, err) = host.fs_remove(rtok, path);
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::FsRoot,
                    token_id: rtok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, out_regs[2], SlotVal::I64(err))?;
        }
        14 => {
            // FsRename
            let rtok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::FsRoot,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::FsRoot, rtok)?;
            let from_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let to_slot = read_slot(scratch, reg_base, nregs, in_regs[2], pc_u32)?;
            let from = resolve_bytes_ref(from_slot, image, scratch, pc_u32)?;
            let to = resolve_bytes_ref(to_slot, image, scratch, pc_u32)?;
            let (ok, err) = host.fs_rename(rtok, from, to);
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::FsRoot,
                    token_id: rtok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, out_regs[2], SlotVal::I64(err))?;
        }
        15 => {
            // FsMkdir
            let rtok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::FsRoot,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::FsRoot, rtok)?;
            let path_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let path = resolve_bytes_ref(path_slot, image, scratch, pc_u32)?;
            let (ok, err) = host.fs_mkdir(rtok, path);
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::FsRoot,
                    token_id: rtok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, out_regs[2], SlotVal::I64(err))?;
        }
        16 => {
            // NetResolve
            let dtok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::Dns,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::Dns, dtok)?;
            let name_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let off = scratch.str_used;
            let (ok, written, err) = {
                let (used, free) = scratch.str_arena.split_at_mut(off);
                let name = resolve_bytes_split(name_slot, image, used, pc_u32)?;
                host.net_resolve(dtok, name, free)
            };
            if written > scratch.str_limit.saturating_sub(off) {
                return Err(EmbedError::StringArenaOverflow { pc: pc_u32 });
            }
            let addrs_slot = finish_arena_bytes(scratch, off, ok, written);
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::Dns,
                    token_id: dtok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, out_regs[2], addrs_slot)?;
            write_slot(scratch, reg_base, nregs, out_regs[3], SlotVal::I64(err))?;
        }
        17 => {
            // NetConnect
            let ntok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::Net,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::Net, ntok)?;
            let host_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let h = resolve_bytes_ref(host_slot, image, scratch, pc_u32)?;
            let p = read_i64_slot(scratch, reg_base, nregs, in_regs[2], pc_u32)?;
            let ctok = ledger.alloc_id();
            let (ok, err) = host.net_connect(ntok, h, p, ctok);
            if ok {
                ledger.mint_live(ResourceId::Conn, ctok)?;
            }
            let sum_slot = make_ext_mint_sum(
                scratch,
                MintSumInfo {
                    sum_idx: meta_a as u16,
                    child_res: ResourceId::Conn,
                    ok,
                    child_tok: ctok,
                    extra_i64: None,
                    err,
                },
                pc_u32,
            )?;
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::Net,
                    token_id: ntok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], sum_slot)?;
        }
        18 => {
            // NetListen
            let ntok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::Net,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::Net, ntok)?;
            let host_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let h = resolve_bytes_ref(host_slot, image, scratch, pc_u32)?;
            let p = read_i64_slot(scratch, reg_base, nregs, in_regs[2], pc_u32)?;
            let ltok = ledger.alloc_id();
            let (ok, bound_port, err) = host.net_listen(ntok, h, p, ltok);
            if ok {
                ledger.mint_live(ResourceId::Listener, ltok)?;
            }
            let sum_slot = make_ext_mint_sum(
                scratch,
                MintSumInfo {
                    sum_idx: meta_a as u16,
                    child_res: ResourceId::Listener,
                    ok,
                    child_tok: ltok,
                    extra_i64: Some(bound_port),
                    err,
                },
                pc_u32,
            )?;
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::Net,
                    token_id: ntok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], sum_slot)?;
        }
        19 => {
            // NetAccept
            let ltok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::Listener,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::Listener, ltok)?;
            let ctok = ledger.alloc_id();
            let (ok, err) = host.net_accept(ltok, ctok);
            if ok {
                ledger.mint_live(ResourceId::Conn, ctok)?;
            }
            let sum_slot = make_ext_mint_sum(
                scratch,
                MintSumInfo {
                    sum_idx: meta_a as u16,
                    child_res: ResourceId::Conn,
                    ok,
                    child_tok: ctok,
                    extra_i64: None,
                    err,
                },
                pc_u32,
            )?;
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::Listener,
                    token_id: ltok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], sum_slot)?;
        }
        20 => {
            // NetRestrict
            let ntok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::Net,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::Net, ntok)?;
            let pol_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let pol = resolve_bytes_ref(pol_slot, image, scratch, pc_u32)?;
            let stok = ledger.alloc_id();
            let (ok, err) = host.net_restrict(ntok, pol, stok);
            if ok {
                ledger.mint_live(ResourceId::NetScoped, stok)?;
            }
            let sum_slot = make_ext_mint_sum(
                scratch,
                MintSumInfo {
                    sum_idx: meta_a as u16,
                    child_res: ResourceId::NetScoped,
                    ok,
                    child_tok: stok,
                    extra_i64: None,
                    err,
                },
                pc_u32,
            )?;
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::Net,
                    token_id: ntok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], sum_slot)?;
        }
        21 => {
            // NetScopedConnect
            let stok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::NetScoped,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::NetScoped, stok)?;
            let host_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let h = resolve_bytes_ref(host_slot, image, scratch, pc_u32)?;
            let p = read_i64_slot(scratch, reg_base, nregs, in_regs[2], pc_u32)?;
            let ctok = ledger.alloc_id();
            let (ok, err) = host.net_scoped_connect(stok, h, p, ctok);
            if ok {
                ledger.mint_live(ResourceId::Conn, ctok)?;
            }
            let sum_slot = make_ext_mint_sum(
                scratch,
                MintSumInfo {
                    sum_idx: meta_a as u16,
                    child_res: ResourceId::Conn,
                    ok,
                    child_tok: ctok,
                    extra_i64: None,
                    err,
                },
                pc_u32,
            )?;
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::NetScoped,
                    token_id: stok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], sum_slot)?;
        }
        23 => {
            // ConnRead
            let ctok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::Conn,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::Conn, ctok)?;
            let max_l = read_i64_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let off = scratch.str_used;
            let max_avail = scratch.str_limit.saturating_sub(off);
            let req_cap = if max_l <= 0 {
                0
            } else {
                usize::try_from(max_l).unwrap_or(max_avail).min(max_avail)
            };
            let (ok, written, err) =
                host.conn_read(ctok, max_l, &mut scratch.str_arena[off..off + req_cap]);
            if written > req_cap {
                return Err(EmbedError::StringArenaOverflow { pc: pc_u32 });
            }
            let data_slot = finish_arena_bytes(scratch, off, ok, written);
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::Conn,
                    token_id: ctok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, out_regs[2], data_slot)?;
            write_slot(scratch, reg_base, nregs, out_regs[3], SlotVal::I64(err))?;
        }
        24 => {
            // ConnWrite
            let ctok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::Conn,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::Conn, ctok)?;
            let data_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let data = resolve_bytes_ref(data_slot, image, scratch, pc_u32)?;
            let (ok, n_or_err) = host.conn_write(ctok, data);
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::Conn,
                    token_id: ctok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[2],
                SlotVal::I64(n_or_err),
            )?;
        }
        27 => {
            // UdpSend
            let ntok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::Net,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::Net, ntok)?;
            let host_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let h = resolve_bytes_ref(host_slot, image, scratch, pc_u32)?;
            let p = read_i64_slot(scratch, reg_base, nregs, in_regs[2], pc_u32)?;
            let data_slot = read_slot(scratch, reg_base, nregs, in_regs[3], pc_u32)?;
            let d = resolve_bytes_ref(data_slot, image, scratch, pc_u32)?;
            let (ok, n_or_err) = host.udp_send(ntok, h, p, d);
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::Net,
                    token_id: ntok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[2],
                SlotVal::I64(n_or_err),
            )?;
        }
        28 => {
            // UdpRecv
            let ntok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::Net,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::Net, ntok)?;
            let bh_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let bp = read_i64_slot(scratch, reg_base, nregs, in_regs[2], pc_u32)?;
            let ml = read_i64_slot(scratch, reg_base, nregs, in_regs[3], pc_u32)?;
            let tmo = read_i64_slot(scratch, reg_base, nregs, in_regs[4], pc_u32)?;
            let off = scratch.str_used;
            let max_avail = scratch.str_limit.saturating_sub(off);
            let req_cap = if ml <= 0 {
                0
            } else {
                usize::try_from(ml).unwrap_or(max_avail).min(max_avail)
            };
            let mut peer_buf = [0u8; 64];
            let (ok, data_written, peer_written, peer_port, err) = {
                let (used, free) = scratch.str_arena.split_at_mut(off);
                let bh = resolve_bytes_split(bh_slot, image, used, pc_u32)?;
                host.udp_recv(ntok, bh, bp, ml, tmo, &mut free[..req_cap], &mut peer_buf)
            };
            if data_written > req_cap || peer_written > peer_buf.len() {
                return Err(EmbedError::StringArenaOverflow { pc: pc_u32 });
            }
            let data_slot = finish_arena_bytes(scratch, off, ok, data_written);
            let peer_slot = if ok {
                let (poff, plen) = scratch.alloc_str_bytes(&peer_buf[..peer_written], pc_u32)?;
                SlotVal::ArenaBytes {
                    off: poff,
                    len: plen,
                }
            } else {
                SlotVal::ArenaBytes { off: 0, len: 0 }
            };
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::Net,
                    token_id: ntok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, out_regs[2], data_slot)?;
            write_slot(scratch, reg_base, nregs, out_regs[3], peer_slot)?;
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[4],
                SlotVal::I64(peer_port),
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[5], SlotVal::I64(err))?;
        }
        29 => {
            // RandomBytes
            let rtok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::PublicRng,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::PublicRng, rtok)?;
            let len = read_i64_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let off = scratch.str_used;
            let free_len = scratch.str_limit.saturating_sub(off);
            let (ok, written, err) =
                host.crypto_random_bytes(rtok, len, &mut scratch.str_arena[off..]);
            if written > free_len {
                return Err(EmbedError::StringArenaOverflow { pc: pc_u32 });
            }
            let data_slot = finish_arena_bytes(scratch, off, ok, written);
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::PublicRng,
                    token_id: rtok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, out_regs[2], data_slot)?;
            write_slot(scratch, reg_base, nregs, out_regs[3], SlotVal::I64(err))?;
        }
        30 => {
            // Sha256
            let data_slot = read_slot(scratch, reg_base, nregs, in_regs[0], pc_u32)?;
            let off = scratch.str_used;
            let free_len = scratch.str_limit.saturating_sub(off);
            let (ok, written) = {
                let (used, free) = scratch.str_arena.split_at_mut(off);
                let data = resolve_bytes_split(data_slot, image, used, pc_u32)?;
                host.crypto_sha256(data, free)
            };
            if written > free_len {
                return Err(EmbedError::StringArenaOverflow { pc: pc_u32 });
            }
            if !ok {
                return Err(EmbedError::BadOpcode(op_byte));
            }
            let digest_slot = finish_arena_bytes(scratch, off, true, written);
            write_slot(scratch, reg_base, nregs, out_regs[0], digest_slot)?;
        }
        31 | 35 => {
            // KeygenMlDsa87 / KeygenEd25519
            let rtok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::KeyRng,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::KeyRng, rtok)?;
            let child_res = if op_byte == 31 {
                ResourceId::Key(KeyAlg::MlDsa87)
            } else {
                ResourceId::Key(KeyAlg::Ed25519)
            };
            let ktok = ledger.alloc_id();
            let off = scratch.str_used;
            let free_len = scratch.str_limit.saturating_sub(off);
            let (ok, written, err) = if op_byte == 31 {
                host.crypto_keygen_mldsa87(rtok, ktok, &mut scratch.str_arena[off..])
            } else {
                host.crypto_keygen_ed25519(rtok, ktok, &mut scratch.str_arena[off..])
            };
            if written > free_len {
                return Err(EmbedError::StringArenaOverflow { pc: pc_u32 });
            }
            let pk_slot = finish_arena_bytes(scratch, off, ok, written);
            if ok {
                ledger.mint_live(child_res, ktok)?;
            }
            let sum_slot = make_ext_mint_pk_sum(
                scratch,
                meta_a as u16,
                child_res,
                ok,
                ktok,
                pk_slot,
                err,
                pc_u32,
            )?;
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::KeyRng,
                    token_id: rtok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], sum_slot)?;
        }
        32 | 36 => {
            // SignMlDsa87 / SignEd25519
            let key_res = if op_byte == 32 {
                ResourceId::Key(KeyAlg::MlDsa87)
            } else {
                ResourceId::Key(KeyAlg::Ed25519)
            };
            let ktok = read_cap_slot(scratch, reg_base, nregs, in_regs[0], key_res, pc_u32)?;
            ledger.require_live(key_res, ktok)?;
            let msg_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let off = scratch.str_used;
            let free_len = scratch.str_limit.saturating_sub(off);
            let (ok, written, err) = {
                let (used, free) = scratch.str_arena.split_at_mut(off);
                let msg = resolve_bytes_split(msg_slot, image, used, pc_u32)?;
                if op_byte == 32 {
                    host.crypto_sign_mldsa87(ktok, msg, free)
                } else {
                    host.crypto_sign_ed25519(ktok, msg, free)
                }
            };
            if written > free_len {
                return Err(EmbedError::StringArenaOverflow { pc: pc_u32 });
            }
            let sig_slot = finish_arena_bytes(scratch, off, ok, written);
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: key_res,
                    token_id: ktok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, out_regs[2], sig_slot)?;
            write_slot(scratch, reg_base, nregs, out_regs[3], SlotVal::I64(err))?;
        }
        33 | 37 => {
            // VerifyMlDsa87 / VerifyEd25519
            let pk_slot = read_slot(scratch, reg_base, nregs, in_regs[0], pc_u32)?;
            let msg_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let sig_slot = read_slot(scratch, reg_base, nregs, in_regs[2], pc_u32)?;
            let pk = resolve_bytes_ref(pk_slot, image, scratch, pc_u32)?;
            let msg = resolve_bytes_ref(msg_slot, image, scratch, pc_u32)?;
            let sig = resolve_bytes_ref(sig_slot, image, scratch, pc_u32)?;
            let valid = if op_byte == 33 {
                host.crypto_verify_mldsa87(pk, msg, sig)
            } else {
                host.crypto_verify_ed25519(pk, msg, sig)
            };
            write_slot(scratch, reg_base, nregs, out_regs[0], SlotVal::Bool(valid))?;
        }
        39 | 43 => {
            // KeygenAes256Gcm / KeygenHmacSha256
            let rtok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::KeyRng,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::KeyRng, rtok)?;
            let child_res = if op_byte == 39 {
                ResourceId::Key(KeyAlg::Aes256Gcm)
            } else {
                ResourceId::Key(KeyAlg::HmacSha256)
            };
            let ktok = ledger.alloc_id();
            let (ok, err) = if op_byte == 39 {
                host.crypto_keygen_aes256gcm(rtok, ktok)
            } else {
                host.crypto_keygen_hmac_sha256(rtok, ktok)
            };
            if ok {
                ledger.mint_live(child_res, ktok)?;
            }
            let sum_slot = make_ext_mint_sum(
                scratch,
                MintSumInfo {
                    sum_idx: meta_a as u16,
                    child_res,
                    ok,
                    child_tok: ktok,
                    extra_i64: None,
                    err,
                },
                pc_u32,
            )?;
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::KeyRng,
                    token_id: rtok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], sum_slot)?;
        }
        40 => {
            // AeadSealAes256Gcm
            let key_res = ResourceId::Key(KeyAlg::Aes256Gcm);
            let ktok = read_cap_slot(scratch, reg_base, nregs, in_regs[0], key_res, pc_u32)?;
            ledger.require_live(key_res, ktok)?;
            let ntok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[1],
                ResourceId::NonceCounter,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::NonceCounter, ntok)?;
            let aad_slot = read_slot(scratch, reg_base, nregs, in_regs[2], pc_u32)?;
            let pt_slot = read_slot(scratch, reg_base, nregs, in_regs[3], pc_u32)?;
            let off = scratch.str_used;
            let free_len = scratch.str_limit.saturating_sub(off);
            let (ok, written, err) = {
                let (used, free) = scratch.str_arena.split_at_mut(off);
                let aad = resolve_bytes_split(aad_slot, image, used, pc_u32)?;
                let pt = resolve_bytes_split(pt_slot, image, used, pc_u32)?;
                host.crypto_aead_seal(ktok, ntok, aad, pt, free)
            };
            if written > free_len {
                return Err(EmbedError::StringArenaOverflow { pc: pc_u32 });
            }
            let sealed_slot = finish_arena_bytes(scratch, off, ok, written);
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: key_res,
                    token_id: ktok,
                },
            )?;
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[1],
                SlotVal::Cap {
                    resource: ResourceId::NonceCounter,
                    token_id: ntok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[2], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, out_regs[3], sealed_slot)?;
            write_slot(scratch, reg_base, nregs, out_regs[4], SlotVal::I64(err))?;
        }
        41 => {
            // AeadOpenAes256Gcm
            let key_res = ResourceId::Key(KeyAlg::Aes256Gcm);
            let ktok = read_cap_slot(scratch, reg_base, nregs, in_regs[0], key_res, pc_u32)?;
            ledger.require_live(key_res, ktok)?;
            let aad_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let sealed_slot = read_slot(scratch, reg_base, nregs, in_regs[2], pc_u32)?;
            let off = scratch.str_used;
            let free_len = scratch.str_limit.saturating_sub(off);
            let (ok, written, err) = {
                let (used, free) = scratch.str_arena.split_at_mut(off);
                let aad = resolve_bytes_split(aad_slot, image, used, pc_u32)?;
                let sealed = resolve_bytes_split(sealed_slot, image, used, pc_u32)?;
                host.crypto_aead_open(ktok, aad, sealed, free)
            };
            if written > free_len {
                return Err(EmbedError::StringArenaOverflow { pc: pc_u32 });
            }
            let pt_slot = finish_arena_bytes(scratch, off, ok, written);
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: key_res,
                    token_id: ktok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, out_regs[2], pt_slot)?;
            write_slot(scratch, reg_base, nregs, out_regs[3], SlotVal::I64(err))?;
        }
        44 => {
            // HmacSha256Sign
            let key_res = ResourceId::Key(KeyAlg::HmacSha256);
            let ktok = read_cap_slot(scratch, reg_base, nregs, in_regs[0], key_res, pc_u32)?;
            ledger.require_live(key_res, ktok)?;
            let msg_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let off = scratch.str_used;
            let free_len = scratch.str_limit.saturating_sub(off);
            let (ok, written, err) = {
                let (used, free) = scratch.str_arena.split_at_mut(off);
                let msg = resolve_bytes_split(msg_slot, image, used, pc_u32)?;
                host.crypto_hmac_sha256_sign(ktok, msg, free)
            };
            if written > free_len {
                return Err(EmbedError::StringArenaOverflow { pc: pc_u32 });
            }
            let tag_slot = finish_arena_bytes(scratch, off, ok, written);
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: key_res,
                    token_id: ktok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, out_regs[2], tag_slot)?;
            write_slot(scratch, reg_base, nregs, out_regs[3], SlotVal::I64(err))?;
        }
        45 => {
            // HmacSha256Verify
            let key_res = ResourceId::Key(KeyAlg::HmacSha256);
            let ktok = read_cap_slot(scratch, reg_base, nregs, in_regs[0], key_res, pc_u32)?;
            ledger.require_live(key_res, ktok)?;
            let msg_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let tag_slot = read_slot(scratch, reg_base, nregs, in_regs[2], pc_u32)?;
            let msg = resolve_bytes_ref(msg_slot, image, scratch, pc_u32)?;
            let tag = resolve_bytes_ref(tag_slot, image, scratch, pc_u32)?;
            let valid = host.crypto_hmac_sha256_verify(ktok, msg, tag);
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: key_res,
                    token_id: ktok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(valid))?;
        }
        47 => {
            // OtaApply
            let otok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::Ota,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::Ota, otok)?;
            let payload_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let payload = resolve_bytes_ref(payload_slot, image, scratch, pc_u32)?;
            let (ok, code) = host.ota_apply(payload);
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::Ota,
                    token_id: otok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, out_regs[2], SlotVal::I64(code))?;
        }
        48 | 49 => {
            // TlsConnect / TlsAccept
            let ctok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::Conn,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::Conn, ctok)?;
            let name_slot = if op_byte == 48 {
                Some(read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?)
            } else {
                None
            };
            let ttok = ledger.alloc_id();
            let (ok, err) = match name_slot {
                Some(slot) => {
                    let name = resolve_bytes_ref(slot, image, scratch, pc_u32)?;
                    host.tls_connect(ctok, name, ttok)
                }
                None => host.tls_accept(ctok, ttok),
            };
            if ok {
                ledger.mint_live(ResourceId::Tls, ttok)?;
            }
            let sum_slot = make_ext_mint_sum(
                scratch,
                MintSumInfo {
                    sum_idx: meta_a as u16,
                    child_res: ResourceId::Tls,
                    ok,
                    child_tok: ttok,
                    extra_i64: None,
                    err,
                },
                pc_u32,
            )?;
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::Conn,
                    token_id: ctok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], sum_slot)?;
        }
        50 => {
            // TlsRead
            let ttok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::Tls,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::Tls, ttok)?;
            let max_l = read_i64_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let off = scratch.str_used;
            let max_avail = scratch.str_limit.saturating_sub(off);
            let req_cap = if max_l <= 0 {
                0
            } else {
                usize::try_from(max_l).unwrap_or(max_avail).min(max_avail)
            };
            let (ok, written, err) =
                host.tls_read(ttok, max_l, &mut scratch.str_arena[off..off + req_cap]);
            if written > req_cap {
                return Err(EmbedError::StringArenaOverflow { pc: pc_u32 });
            }
            let data_slot = finish_arena_bytes(scratch, off, ok, written);
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::Tls,
                    token_id: ttok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, out_regs[2], data_slot)?;
            write_slot(scratch, reg_base, nregs, out_regs[3], SlotVal::I64(err))?;
        }
        51 => {
            // TlsWrite
            let ttok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::Tls,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::Tls, ttok)?;
            let data_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let data = resolve_bytes_ref(data_slot, image, scratch, pc_u32)?;
            let (ok, n_or_err) = host.tls_write(ttok, data);
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::Tls,
                    token_id: ttok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[2],
                SlotVal::I64(n_or_err),
            )?;
        }
        53 => {
            return chan_new_op(
                scratch,
                ledger,
                fw,
                (FAMILY_BYTES, ResourceId::Tx, ResourceId::Rx),
                meta_a as u16,
                &in_regs,
                &out_regs,
            );
        }
        54 | OP_RX_DUP => {
            let res = if op_byte == 54 {
                ResourceId::Tx
            } else {
                ResourceId::Rx
            };
            return chan_dup_op(
                scratch,
                ledger,
                fw,
                (FAMILY_BYTES, res),
                meta_a as u16,
                &in_regs,
                &out_regs,
            );
        }
        55 => {
            // ChanSend: never blocks.
            let ttok = read_cap_slot(scratch, reg_base, nregs, in_regs[0], ResourceId::Tx, pc_u32)?;
            ledger.require_live(ResourceId::Tx, ttok)?;
            let data_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let sent = {
                let VmScratch {
                    str_arena, chans, ..
                } = &mut *scratch;
                let data = resolve_bytes_split(data_slot, image, &str_arena[..], pc_u32)?;
                chans.send(FAMILY_BYTES, ttok, data, 0)
            };
            let (ok, err) = match sent {
                Ok(()) => (true, 0),
                Err(e) => (false, e),
            };
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::Tx,
                    token_id: ttok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, out_regs[2], SlotVal::I64(err))?;
        }
        OP_CHAN_SEND_WAIT => {
            let ttok = read_cap_slot(scratch, reg_base, nregs, in_regs[0], ResourceId::Tx, pc_u32)?;
            ledger.require_live(ResourceId::Tx, ttok)?;
            if scratch.released {
                scratch.released = false;
                write_slot(
                    scratch,
                    reg_base,
                    nregs,
                    out_regs[0],
                    SlotVal::Cap {
                        resource: ResourceId::Tx,
                        token_id: ttok,
                    },
                )?;
                write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(false))?;
                return write_slot(
                    scratch,
                    reg_base,
                    nregs,
                    out_regs[2],
                    SlotVal::I64(ERRNO_EDEADLK),
                );
            }
            let data_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let mut park_chan = None;
            let sent = {
                let VmScratch {
                    str_arena, chans, ..
                } = &mut *scratch;
                let data = resolve_bytes_split(data_slot, image, &str_arena[..], pc_u32)?;
                if data.len() > CHAN_QUEUE_BYTES {
                    Err(ERRNO_ENOBUFS)
                } else {
                    match chans.end_in(ttok, FAMILY_BYTES, true) {
                        None => Err(ERRNO_EBADF),
                        Some((_, e)) if chans.chans[e.chan as usize].live_rx == 0 => {
                            Err(ERRNO_EPIPE)
                        }
                        Some((_, e)) if !chans.has_room(data.len()) => {
                            park_chan = Some(e.chan);
                            Err(ERRNO_ENOBUFS)
                        }
                        Some(_) => chans.send(FAMILY_BYTES, ttok, data, 0),
                    }
                }
            };
            if let Some(chan) = park_chan {
                scratch.chans.wait_send(scratch.cur_task, chan);
                scratch.blocked = true;
                return Ok(());
            }
            let (ok, err) = match sent {
                Ok(()) => (true, 0),
                Err(e) => (false, e),
            };
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::Tx,
                    token_id: ttok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, out_regs[2], SlotVal::I64(err))?;
        }
        OP_NET_PING | OP_NET_SCOPED_PING => {
            let res = if op_byte == OP_NET_PING {
                ResourceId::Net
            } else {
                ResourceId::NetScoped
            };
            let tok = read_cap_slot(scratch, reg_base, nregs, in_regs[0], res, pc_u32)?;
            ledger.require_live(res, tok)?;
            let host_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let h = resolve_bytes_ref(host_slot, image, scratch, pc_u32)?;
            let ms = read_i64_slot(scratch, reg_base, nregs, in_regs[2], pc_u32)?;
            let host_ok = !h.is_empty() && !h.contains(&0) && core::str::from_utf8(h).is_ok();
            let valid = host_ok && (1..=60_000).contains(&ms);
            let err = if valid { ERRNO_ENOSYS } else { ERRNO_EINVAL };
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: res,
                    token_id: tok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(false))?;
            write_slot(scratch, reg_base, nregs, out_regs[2], SlotVal::I64(0))?;
            write_slot(scratch, reg_base, nregs, out_regs[3], SlotVal::I64(err))?;
        }
        56 | OP_CHAN_TRY_RECV => {
            // ChanRecv. An empty queue with a live sender parks the task (`scratch.blocked`;
            // the loop leaves its `pc` here, so this runs again when it wakes). Everything
            // else answers at once: a message; end of stream (`EPIPE`, every sender gone and
            // the queue drained); or `EDEADLK` if the scheduler released the task because
            // nothing could ever send (whatever the queue holds, so the outcome never
            // depends on timing).
            // ChanTryRecv answers `EAGAIN` where ChanRecv would park, so it is never released.
            let wait = op_byte == 56;
            if !wait {
                scratch.chans.poll_sources(host);
            }
            let rtok = read_cap_slot(scratch, reg_base, nregs, in_regs[0], ResourceId::Rx, pc_u32)?;
            ledger.require_live(ResourceId::Rx, rtok)?;
            let none = SlotVal::ArenaBytes { off: 0, len: 0 };
            let (ok, data_slot, err) = match scratch.chans.end_in(rtok, FAMILY_BYTES, false) {
                None => (false, none, ERRNO_EBADF),
                Some(_) if wait && scratch.released => {
                    scratch.released = false;
                    (false, none, ERRNO_EDEADLK)
                }
                Some((_, e)) => match scratch.chans.first_msg(e.chan) {
                    Some((i, off, len)) => {
                        let at = scratch.str_used;
                        if len > scratch.str_limit.saturating_sub(at) {
                            return Err(EmbedError::StringArenaOverflow { pc: pc_u32 });
                        }
                        scratch.str_arena[at..at + len]
                            .copy_from_slice(&scratch.chans.data[off..off + len]);
                        scratch.chans.remove_msg(i, off, len);
                        scratch.str_used = at + len;
                        if scratch.str_used > scratch.peak_str_used {
                            scratch.peak_str_used = scratch.str_used;
                        }
                        (
                            true,
                            SlotVal::ArenaBytes {
                                off: at as u16,
                                len: len as u16,
                            },
                            0,
                        )
                    }
                    None if scratch.chans.chans[e.chan as usize].live_tx == 0 => {
                        (false, none, ERRNO_EPIPE)
                    }
                    None if !wait => (false, none, ERRNO_EAGAIN),
                    None => {
                        scratch.chans.wait(scratch.cur_task, e.chan);
                        scratch.blocked = true;
                        return Ok(());
                    }
                },
            };
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::Rx,
                    token_id: rtok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(scratch, reg_base, nregs, out_regs[2], data_slot)?;
            write_slot(scratch, reg_base, nregs, out_regs[3], SlotVal::I64(err))?;
        }
        59 => {
            // EnvGet
            let etok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::Env,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::Env, etok)?;
            let name_slot = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
            let off = scratch.str_used;
            let found = {
                let (used, free) = scratch.str_arena.split_at_mut(off);
                let name = resolve_bytes_split(name_slot, image, used, pc_u32)?;
                host.env_get(etok, name, free)
            };
            let written = found.unwrap_or(0);
            if written > scratch.str_limit.saturating_sub(off) {
                return Err(EmbedError::StringArenaOverflow { pc: pc_u32 });
            }
            let data_slot = finish_arena_bytes(scratch, off, found.is_some(), written);
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::Env,
                    token_id: etok,
                },
            )?;
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[1],
                SlotVal::Bool(found.is_some()),
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[2], data_slot)?;
        }
        60 => {
            // ProcSpawn: mints a Child from the Proc cap.
            let ptok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::Proc,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::Proc, ptok)?;
            let ctok = ledger.alloc_id();
            let r = {
                let mut b: [&[u8]; 3] = [&[]; 3];
                for (i, slot) in b.iter_mut().enumerate() {
                    let v = read_slot(scratch, reg_base, nregs, in_regs[i + 1], pc_u32)?;
                    *slot = resolve_bytes_ref(v, image, scratch, pc_u32)?;
                }
                host.proc_spawn(ptok, ctok, b[0], b[1], b[2])
            };
            let (ok, err) = match r {
                Ok(()) => (true, 0),
                Err(e) => (false, e),
            };
            if ok {
                ledger.mint_live(ResourceId::Child, ctok)?;
            }
            let sum_slot = make_ext_mint_sum(
                scratch,
                MintSumInfo {
                    sum_idx: meta_a as u16,
                    child_res: ResourceId::Child,
                    ok,
                    child_tok: ctok,
                    extra_i64: None,
                    err,
                },
                pc_u32,
            )?;
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[0],
                SlotVal::Cap {
                    resource: ResourceId::Proc,
                    token_id: ptok,
                },
            )?;
            write_slot(scratch, reg_base, nregs, out_regs[1], sum_slot)?;
        }
        61..=65 => {
            // Child ops: write (61), close_stdin (62), read (63), kill (64), wait (65).
            let ctok = read_cap_slot(
                scratch,
                reg_base,
                nregs,
                in_regs[0],
                ResourceId::Child,
                pc_u32,
            )?;
            ledger.require_live(ResourceId::Child, ctok)?;
            let cap = SlotVal::Cap {
                resource: ResourceId::Child,
                token_id: ctok,
            };
            if op_byte == 65 {
                let sum_idx = meta_a as u16;
                let sum_slot = match host.child_wait(ctok) {
                    Ok(status) => {
                        ledger.destroy_live(ResourceId::Child, ctok)?;
                        let field_off =
                            scratch.alloc_sum_fields(&[SlotVal::I64(status)], pc_u32)?;
                        SlotVal::Sum {
                            sum_idx,
                            tag: 0,
                            field_off,
                            field_len: 1,
                        }
                    }
                    Err(e) => {
                        let field_off =
                            scratch.alloc_sum_fields(&[cap, SlotVal::I64(e)], pc_u32)?;
                        SlotVal::Sum {
                            sum_idx,
                            tag: 1,
                            field_off,
                            field_len: 2,
                        }
                    }
                };
                write_slot(scratch, reg_base, nregs, out_regs[0], sum_slot)?;
                return Ok(());
            }
            write_slot(scratch, reg_base, nregs, out_regs[0], cap)?;
            if op_byte == 63 {
                let max_l = read_i64_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
                let off = scratch.str_used;
                let max_avail = scratch.str_limit.saturating_sub(off);
                let req_cap = usize::try_from(max_l).unwrap_or(0).min(max_avail);
                let (ok, written, err) =
                    match host.child_read(ctok, &mut scratch.str_arena[off..off + req_cap]) {
                        Ok(n) => (true, n, 0),
                        Err(e) => (false, 0, e),
                    };
                if written > req_cap {
                    return Err(EmbedError::StringArenaOverflow { pc: pc_u32 });
                }
                let data_slot = finish_arena_bytes(scratch, off, ok, written);
                write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
                write_slot(scratch, reg_base, nregs, out_regs[2], data_slot)?;
                write_slot(scratch, reg_base, nregs, out_regs[3], SlotVal::I64(err))?;
                return Ok(());
            }
            let r = match op_byte {
                61 => {
                    let v = read_slot(scratch, reg_base, nregs, in_regs[1], pc_u32)?;
                    host.child_write(ctok, resolve_bytes_ref(v, image, scratch, pc_u32)?)
                }
                62 => host.child_close_stdin(ctok).map(|()| 0),
                _ => host.child_kill(ctok).map(|()| 0),
            };
            let (ok, n_or_err) = match r {
                Ok(n) => (true, n),
                Err(e) => (false, e),
            };
            write_slot(scratch, reg_base, nregs, out_regs[1], SlotVal::Bool(ok))?;
            write_slot(
                scratch,
                reg_base,
                nregs,
                out_regs[2],
                SlotVal::I64(n_or_err),
            )?;
        }
        other => return Err(EmbedError::BadOpcode(other)),
    }
    Ok(())
}

fn mint_embed_arg<const REGS: usize, const STR_BUF: usize>(
    arg: &HostArg<'_>,
    expected_ty: ValType,
    image: &XipImage<'_>,
    scratch: &mut VmScratch<REGS, STR_BUF>,
    host: &mut dyn EmbedHost,
    ledger: &mut TokenLedger<'_>,
) -> Result<SlotVal, EmbedError> {
    if let HostArg::Sum { sum_idx, .. } = *arg {
        if (sum_idx as usize) >= (image.sum_len as usize) {
            return Err(EmbedError::SumIdxOutOfBounds);
        }
    }
    if arg.ty() != expected_ty {
        return Err(EmbedError::ArgMismatch);
    }
    match *arg {
        HostArg::I64(v) => Ok(SlotVal::I64(v)),
        HostArg::Bool(v) => Ok(SlotVal::Bool(v)),
        HostArg::Str(s) => {
            let (off, len) = scratch.alloc_str_bytes(s.as_bytes(), 0)?;
            Ok(SlotVal::ArenaStr { off, len })
        }
        HostArg::Bytes(b) => {
            let (off, len) = scratch.alloc_str_bytes(b, 0)?;
            Ok(SlotVal::ArenaBytes { off, len })
        }
        HostArg::Cap(resource) => {
            let token_id = ledger.alloc_id();
            ledger.mint_live(resource, token_id)?;
            host.on_root_cap_minted(resource, token_id);
            Ok(SlotVal::Cap { resource, token_id })
        }
        HostArg::Sum {
            sum_idx,
            tag,
            fields,
        } => {
            let sdef = image.sum_def(sum_idx)?;
            if (tag as usize) >= (sdef.variant_len as usize) {
                return Err(EmbedError::BadSumTag);
            }
            let variant = sdef.variants[tag as usize];
            if fields.len() != variant.len as usize {
                return Err(EmbedError::ArgMismatch);
            }
            let mut field_vals = [SlotVal::Empty; MAX_SUM_FIELDS];
            for i in 0..fields.len() {
                field_vals[i] =
                    mint_embed_arg(&fields[i], variant.fields[i], image, scratch, host, ledger)?;
            }
            let field_off = scratch.alloc_sum_fields(&field_vals[..fields.len()], 0)?;
            Ok(SlotVal::Sum {
                sum_idx,
                tag,
                field_off,
                field_len: fields.len() as u8,
            })
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_return_slot<const REGS: usize, const STR_BUF: usize>(
    slot: SlotVal,
    expected_ty: ValType,
    image: &XipImage<'_>,
    scratch: &VmScratch<REGS, STR_BUF>,
    expected_tokens: &mut [(ResourceId, u64, bool)],
    expected_count: usize,
    returned_cap_count: &mut usize,
    cap_free: &mut u64,
) -> Result<(), EmbedError> {
    if slot.ty() != Some(expected_ty) {
        return Err(EmbedError::TypeMismatch { pc: 0 });
    }
    match slot {
        SlotVal::Cap { resource, token_id } => {
            *returned_cap_count += 1;
            let mut matched = false;
            for entry in expected_tokens.iter_mut().take(expected_count) {
                if !entry.2 && entry.1 != 0 && entry.0 == resource && entry.1 == token_id {
                    entry.2 = true;
                    matched = true;
                    break;
                }
            }
            if !matched {
                return Err(EmbedError::TokenConservationViolation);
            }
        }
        SlotVal::Sum {
            sum_idx,
            tag,
            field_off,
            field_len,
        } => {
            let sdef = image.sum_def(sum_idx)?;
            if (tag as usize) >= (sdef.variant_len as usize) {
                return Err(EmbedError::BadSumTag);
            }
            let variant = &sdef.variants[tag as usize];
            let n = field_len as usize;
            if n != variant.len as usize || (field_off as usize) + n > scratch.sum_used {
                return Err(EmbedError::TypeMismatch { pc: 0 });
            }
            // Shared blocks make the tree exponential in the nesting depth. A block that
            // already verified and held no caps cannot change the count, so it is skipped;
            // one with caps is walked again and fails conservation.
            let block = if n == 0 { 0 } else { 1u64 << field_off };
            if *cap_free & block != 0 {
                return Ok(());
            }
            let caps_before = *returned_cap_count;
            for i in 0..n {
                let child = scratch.sum_fields[field_off as usize + i];
                verify_return_slot(
                    child,
                    variant.fields[i],
                    image,
                    scratch,
                    expected_tokens,
                    expected_count,
                    returned_cap_count,
                    cap_free,
                )?;
            }
            if *returned_cap_count == caps_before {
                *cap_free |= block;
            }
        }
        _ => {}
    }
    Ok(())
}

fn slot_to_host_result<'img, 'out, const REGS: usize, const STR_BUF: usize>(
    slot: SlotVal,
    image: &'out XipImage<'img>,
    scratch: &'out VmScratch<REGS, STR_BUF>,
    sum_pool: &mut [HostResult<'out>; MAX_OUTPUT_SUM_POOL],
    sum_len: &mut usize,
) -> Result<HostResult<'out>, EmbedError> {
    match slot {
        SlotVal::I64(v) => Ok(HostResult::I64(v)),
        SlotVal::Bool(v) => Ok(HostResult::Bool(v)),
        SlotVal::ConstStr(idx) => Ok(HostResult::Str(image.str_at(idx)?)),
        SlotVal::ArenaStr { off, len } => {
            let start = off as usize;
            let end = start + len as usize;
            let s = str::from_utf8(&scratch.str_arena[start..end])
                .map_err(|_| EmbedError::InvalidUtf8)?;
            Ok(HostResult::Str(s))
        }
        SlotVal::ConstBytes { off, len } => {
            let start = off as usize;
            let end = start + len as usize;
            Ok(HostResult::Bytes(&image.bytes[start..end]))
        }
        SlotVal::ArenaBytes { off, len } => {
            let start = off as usize;
            let end = start + len as usize;
            Ok(HostResult::Bytes(&scratch.str_arena[start..end]))
        }
        // Buf never crosses the program boundary (freeze it first).
        SlotVal::ArenaBuf { .. } => Err(EmbedError::TypeMismatch { pc: 0 }),
        SlotVal::Cap { resource, .. } => Ok(HostResult::Cap(resource)),
        SlotVal::Sum {
            sum_idx,
            tag,
            field_off,
            field_len,
        } => {
            let n = field_len as usize;
            if n > MAX_SUM_FIELDS || (field_off as usize) + n > scratch.sum_used {
                return Err(EmbedError::SumPoolOverflow { pc: 0 });
            }
            let mut converted = [HostResult::I64(0); MAX_SUM_FIELDS];
            for (i, dst) in converted.iter_mut().take(n).enumerate() {
                let child = scratch.sum_fields[field_off as usize + i];
                *dst = slot_to_host_result(child, image, scratch, sum_pool, sum_len)?;
            }
            let off = *sum_len;
            let end = off + n;
            if end > MAX_OUTPUT_SUM_POOL || off > u8::MAX as usize {
                return Err(EmbedError::SumPoolOverflow { pc: 0 });
            }
            sum_pool[off..end].copy_from_slice(&converted[..n]);
            *sum_len = end;
            Ok(HostResult::Sum {
                sum_idx,
                tag,
                field_off: off as u8,
                field_len,
            })
        }
        SlotVal::Empty => Err(EmbedError::UninitializedReg { pc: 0 }),
    }
}

/// Executes a pre-validated XIP `BIRC` image without heap allocation.
pub fn vm_exec<'img, 'out, const REGS: usize, const STR_BUF: usize>(
    image: &'out XipImage<'img>,
    args: &[HostArg<'_>],
    host: &mut dyn EmbedHost,
    resolver: &dyn EmbedResolver,
    scratch: &'out mut VmScratch<REGS, STR_BUF>,
    mut fuel: u64,
) -> Result<ExecOutputs<'out>, EmbedError> {
    if args.len() != image.arg_len as usize {
        return Err(EmbedError::ArgMismatch);
    }

    scratch.reset_frame();

    let mut next_token_id: u64 = 1;
    let mut expected_tokens: [(ResourceId, u64, bool); MAX_LIVE_TOKENS] =
        [(ResourceId::Stdout, 0, false); MAX_LIVE_TOKENS];
    let mut expected_count: usize = 0;
    let mut owners = [0u8; MAX_LIVE_TOKENS];

    let raw = {
        let mut ledger = TokenLedger {
            entries: &mut expected_tokens,
            owners: &mut owners,
            cur: 0,
            count: &mut expected_count,
            next_token_id: &mut next_token_id,
        };
        let mut init_slots = [SlotVal::Empty; MAX_ARGS];
        for (idx, arg) in args.iter().enumerate() {
            init_slots[idx] =
                mint_embed_arg(arg, image.arg_types[idx], image, scratch, host, &mut ledger)?;
        }

        let out = run_frame(
            image,
            &init_slots[..args.len()],
            host,
            resolver,
            scratch,
            &mut fuel,
            &mut ledger,
        )?;
        // The run is over: whatever is still queued with caps inside is dropped, and every
        // cap in flight is reclaimed so the ledger below is exact.
        scratch.chans.drop_all();
        ledger.sweep(host, &mut scratch.chans);
        out
    };

    if raw.len != image.result_len as usize {
        return Err(EmbedError::ArgMismatch);
    }

    // Verify exact linear capability token conservation (bijection).
    let mut returned_cap_count = 0usize;
    let mut cap_free = 0u64;
    const _: () = assert!(MAX_SUM_POOL <= 64);
    for i in 0..raw.len {
        verify_return_slot(
            raw.vals[i],
            image.result_types[i],
            image,
            scratch,
            &mut expected_tokens,
            expected_count,
            &mut returned_cap_count,
            &mut cap_free,
        )?;
    }
    let expected_live = expected_tokens[..expected_count]
        .iter()
        .filter(|e| e.1 != 0)
        .count();
    if returned_cap_count != expected_live {
        return Err(EmbedError::TokenConservationViolation);
    }

    let mut outputs = ExecOutputs {
        vals: [HostResult::I64(0); MAX_ARGS],
        len: raw.len,
        sum_pool: [HostResult::I64(0); MAX_OUTPUT_SUM_POOL],
        sum_len: 0,
    };
    for (i, &raw_val) in raw.vals.iter().take(raw.len).enumerate() {
        outputs.vals[i] = slot_to_host_result(
            raw_val,
            image,
            scratch,
            &mut outputs.sum_pool,
            &mut outputs.sum_len,
        )?;
    }

    Ok(outputs)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtaMeta {
    pub core_hash: [u8; 32],
    pub declared_effects: u64,
    pub bytes_len: usize,
    pub instrs_len: u16,
    pub num_regs: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtaApplyOutcome {
    SwappedImmediately(OtaMeta),
    DeferredUntilQuiescent(OtaMeta),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MidframeExecReport {
    pub outputs: ExecSummary,
    pub swapped_at_boundary: bool,
    pub midframe_ota: Option<Result<OtaApplyOutcome, EmbedError>>,
}

// ---------------------------------------------------------------------------------------------
// Signed OTA images (`BOTA`, see BEDROCK_CONTRACTS.md "Signed device images").
// ---------------------------------------------------------------------------------------------

pub const BOTA_MAGIC: &[u8; 4] = b"BOTA";
pub const BOTA_FORMAT: u8 = 1;
pub const BOTA_HEADER_LEN: usize = 32;
/// FIPS 204 context string for ML-DSA-87 `BOTA` signatures.
pub const BOTA_CTX: &[u8] = b"binaric-ota/1";
pub const SIG_ALG_ED25519: u8 = 1;
pub const SIG_ALG_MLDSA87: u8 = 2;
pub const ED25519_PK_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;
pub const MLDSA87_PK_LEN: usize = 2592;
pub const MLDSA87_SIG_LEN: usize = 4627;

/// The public key and signature sizes of a `BOTA` algorithm.
pub const fn sig_alg_sizes(alg: u8) -> Option<(usize, usize)> {
    match alg {
        SIG_ALG_ED25519 => Some((ED25519_PK_LEN, ED25519_SIG_LEN)),
        SIG_ALG_MLDSA87 => Some((MLDSA87_PK_LEN, MLDSA87_SIG_LEN)),
        _ => None,
    }
}

/// A board id as it appears in a `BOTA` header: ASCII, zero-padded to 8 bytes (longer ids are
/// cut at 8).
pub const fn bota_target(id: &str) -> [u8; 8] {
    let b = id.as_bytes();
    let mut out = [0u8; 8];
    let mut i = 0;
    while i < 8 && i < b.len() {
        out[i] = b[i];
        i += 1;
    }
    out
}

/// The key id a `BOTA` header carries: the first 8 bytes of the public key.
pub fn bota_key_id(public_key: &[u8]) -> [u8; 8] {
    let mut id = [0u8; 8];
    let n = public_key.len().min(8);
    id[..n].copy_from_slice(&public_key[..n]);
    id
}

/// The 32-byte `BOTA` header. The signature covers this header and the image after it.
pub fn bota_header(
    alg: u8,
    key_id: [u8; 8],
    seq: u32,
    birc_len: u32,
    target: [u8; 8],
) -> [u8; BOTA_HEADER_LEN] {
    let sig_len = sig_alg_sizes(alg).map_or(0, |(_, s)| s) as u16;
    let mut h = [0u8; BOTA_HEADER_LEN];
    h[..4].copy_from_slice(BOTA_MAGIC);
    h[4] = BOTA_FORMAT;
    h[5] = alg;
    h[6..8].copy_from_slice(&sig_len.to_le_bytes());
    h[8..16].copy_from_slice(&key_id);
    h[16..20].copy_from_slice(&seq.to_le_bytes());
    h[20..24].copy_from_slice(&birc_len.to_le_bytes());
    h[24..32].copy_from_slice(&target);
    h
}

/// A parsed `BOTA` envelope, borrowing the file it came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bota<'a> {
    pub alg: u8,
    pub key_id: [u8; 8],
    pub seq: u32,
    pub target: [u8; 8],
    /// The BIRC image.
    pub birc: &'a [u8],
    /// Everything the signature covers: the header and the image.
    pub signed: &'a [u8],
    pub signature: &'a [u8],
}

/// Parses a `BOTA` envelope. Lengths must add up exactly; the signature size must be the
/// algorithm's. Unknown algorithms parse (they are rejected later as unsupported or unknown).
pub fn parse_bota(bytes: &[u8]) -> Result<Bota<'_>, EmbedError> {
    let h = bytes
        .get(..BOTA_HEADER_LEN)
        .ok_or(EmbedError::BadEnvelope)?;
    if &h[..4] != BOTA_MAGIC || h[4] != BOTA_FORMAT {
        return Err(EmbedError::BadEnvelope);
    }
    let alg = h[5];
    let sig_len = u16::from_le_bytes([h[6], h[7]]) as usize;
    if let Some((_, expected)) = sig_alg_sizes(alg) {
        if sig_len != expected {
            return Err(EmbedError::BadEnvelope);
        }
    }
    let mut key_id = [0u8; 8];
    key_id.copy_from_slice(&h[8..16]);
    let seq = u32::from_le_bytes([h[16], h[17], h[18], h[19]]);
    let birc_len = u32::from_le_bytes([h[20], h[21], h[22], h[23]]) as usize;
    let mut target = [0u8; 8];
    target.copy_from_slice(&h[24..32]);
    let signed_len = BOTA_HEADER_LEN
        .checked_add(birc_len)
        .ok_or(EmbedError::BadEnvelope)?;
    if signed_len.checked_add(sig_len) != Some(bytes.len()) {
        return Err(EmbedError::BadEnvelope);
    }
    Ok(Bota {
        alg,
        key_id,
        seq,
        target,
        birc: &bytes[BOTA_HEADER_LEN..signed_len],
        signed: &bytes[..signed_len],
        signature: &bytes[signed_len..],
    })
}

/// Guest `verify_mldsa87_ctx`. `false` when `ctx` is longer than 255 bytes, the key or
/// signature is malformed, or this build has no ML-DSA-87 verifier.
fn embed_verify_mldsa87_ctx(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    if ctx.len() > 255 {
        return false;
    }
    #[cfg(feature = "ota-mldsa87")]
    {
        use fips204::traits::{SerDes, Verifier};
        let Ok(pk) = <[u8; MLDSA87_PK_LEN]>::try_from(pk) else {
            return false;
        };
        let Ok(sig) = <&[u8; MLDSA87_SIG_LEN]>::try_from(sig) else {
            return false;
        };
        let Ok(key) = fips204::ml_dsa_87::PublicKey::try_from_bytes(pk) else {
            return false;
        };
        key.verify(msg, sig, ctx)
    }
    #[cfg(not(feature = "ota-mldsa87"))]
    {
        let _ = (pk, msg, sig);
        false
    }
}

/// Verifies a `BOTA` signature over `signed` with `public_key`.
pub fn verify_bota_signature(
    alg: u8,
    public_key: &[u8],
    signed: &[u8],
    signature: &[u8],
) -> Result<(), EmbedError> {
    let _ = (public_key, signed, signature);
    match alg {
        #[cfg(feature = "ota-ed25519")]
        SIG_ALG_ED25519 => {
            let pk: &[u8; ED25519_PK_LEN] =
                public_key.try_into().map_err(|_| EmbedError::UnknownKey)?;
            let sig: &[u8; ED25519_SIG_LEN] =
                signature.try_into().map_err(|_| EmbedError::BadEnvelope)?;
            let key =
                ed25519_dalek::VerifyingKey::from_bytes(pk).map_err(|_| EmbedError::UnknownKey)?;
            key.verify_strict(signed, &ed25519_dalek::Signature::from_bytes(sig))
                .map_err(|_| EmbedError::BadSignature)
        }
        #[cfg(feature = "ota-mldsa87")]
        SIG_ALG_MLDSA87 => {
            use fips204::traits::{SerDes, Verifier};
            let pk: [u8; MLDSA87_PK_LEN] =
                public_key.try_into().map_err(|_| EmbedError::UnknownKey)?;
            let sig: &[u8; MLDSA87_SIG_LEN] =
                signature.try_into().map_err(|_| EmbedError::BadEnvelope)?;
            let key = fips204::ml_dsa_87::PublicKey::try_from_bytes(pk)
                .map_err(|_| EmbedError::UnknownKey)?;
            if key.verify(signed, sig, BOTA_CTX) {
                Ok(())
            } else {
                Err(EmbedError::BadSignature)
            }
        }
        other => Err(EmbedError::SigAlgUnsupported(other)),
    }
}

/// A public key the device trusts for `BOTA` updates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedKey {
    pub alg: u8,
    pub public_key: &'static [u8],
}

/// The device's update trust: its board id, its trusted keys, and the last sequence number it
/// accepted (persisted by the host; 0 on a fresh device).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtaTrust {
    pub target: [u8; 8],
    pub keys: &'static [TrustedKey],
    pub last_seq: u32,
}

/// Ping-pong Flash/SRAM OTA slot manager enforcing capability policies, ABI signatures,
/// unrestricted pure subgraph hot-swaps, and quiescent-boundary swaps for stateful subgraphs.
pub struct OtaSlotManager<const SLOT_BYTES: usize = 2048> {
    slots: [[u8; SLOT_BYTES]; 2],
    slot_lens: [usize; 2],
    active_idx: usize,
    active_valid: bool,
    staged_valid: bool,
    allowed_effects: u64,
    allowed_hw: HwGrants,
    expected_sig: Option<SlotSignature>,
    trust: Option<OtaTrust>,
    in_flight: bool,
    pub swap_count: u32,
    pub rejected_count: u32,
}

impl<const SLOT_BYTES: usize> OtaSlotManager<SLOT_BYTES> {
    pub const fn new(allowed_effects: u64) -> Self {
        Self {
            slots: [[0u8; SLOT_BYTES]; 2],
            slot_lens: [0, 0],
            active_idx: 0,
            active_valid: false,
            staged_valid: false,
            allowed_effects,
            allowed_hw: HwGrants::NONE,
            expected_sig: None,
            trust: None,
            in_flight: false,
            swap_count: 0,
            rejected_count: 0,
        }
    }

    /// Trust roots for updates. From now on `apply_ota` refuses bare BIRC, and updates must
    /// come through `apply_ota_signed`. `install_initial` (firmware-embedded images) is
    /// unaffected.
    pub const fn with_trust(mut self, trust: OtaTrust) -> Self {
        self.trust = Some(trust);
        self
    }

    /// The last update sequence number accepted (the host persists it), if trust is configured.
    pub fn last_seq(&self) -> Option<u32> {
        self.trust.map(|t| t.last_seq)
    }

    fn reject<T>(&mut self, e: EmbedError) -> Result<T, EmbedError> {
        self.rejected_count += 1;
        Err(e)
    }

    /// Applies a signed update (`BOTA`). Checks, before the image parser sees the bytes:
    /// trust, envelope, target, trusted key, sequence, slot length, then the signature.
    /// Only a verified image is validated and checked against policy. On success the image
    /// is applied like `apply_ota` and its sequence number becomes `last_seq`.
    pub fn apply_ota_signed(&mut self, bota: &[u8]) -> Result<OtaApplyOutcome, EmbedError> {
        let Some(trust) = self.trust else {
            return self.reject(EmbedError::UnknownKey);
        };
        let env = match parse_bota(bota) {
            Ok(env) => env,
            Err(e) => return self.reject(e),
        };
        if env.target != trust.target {
            return self.reject(EmbedError::TargetMismatch);
        }
        // The key id only narrows the search: every trusted key that matches it is tried, so a
        // key sharing those 8 bytes cannot shadow the real one, whatever the list order.
        let matches = |k: &&TrustedKey| k.alg == env.alg && bota_key_id(k.public_key) == env.key_id;
        if !trust.keys.iter().any(|k| matches(&k)) {
            return self.reject(EmbedError::UnknownKey);
        }
        if env.seq <= trust.last_seq {
            return self.reject(EmbedError::Rollback {
                seq: env.seq,
                last: trust.last_seq,
            });
        }
        if env.birc.len() > SLOT_BYTES {
            return self.reject(EmbedError::CapacityExceeded("OTA slot"));
        }
        let mut verdict = Err(EmbedError::UnknownKey);
        for key in trust.keys.iter().filter(matches) {
            verdict = verify_bota_signature(env.alg, key.public_key, env.signed, env.signature);
            if verdict.is_ok() {
                break;
            }
        }
        if let Err(e) = verdict {
            return self.reject(e);
        }
        if let Err(e) = self.precheck(env.birc) {
            return self.reject(e);
        }
        let outcome = self.apply_checked(env.birc)?;
        if let Some(t) = &mut self.trust {
            t.last_seq = env.seq;
        }
        Ok(outcome)
    }

    /// Load-time validation and policy for a candidate image, without staging it.
    fn precheck(&self, birc: &[u8]) -> Result<(), EmbedError> {
        if birc.len() > SLOT_BYTES {
            return Err(EmbedError::CapacityExceeded("OTA slot"));
        }
        let img = XipImage::validate(birc, self.allowed_effects)?;
        img.check_grants(&self.allowed_hw)?;
        if let Some(sig) = &self.expected_sig {
            if !sig.matches(&img) {
                return Err(EmbedError::SignatureMismatch);
            }
        }
        Ok(())
    }

    pub fn is_in_flight(&self) -> bool {
        self.in_flight
    }

    pub fn has_staged(&self) -> bool {
        self.staged_valid
    }

    pub fn allowed_effects(&self) -> u64 {
        self.allowed_effects
    }

    /// Device policy pin half: images whose signature names any other pin are rejected.
    /// Without this, no pin is granted.
    pub const fn with_pins(mut self, pins: PinSet) -> Self {
        self.allowed_hw.pins = pins;
        self
    }

    /// Full hardware grants (pins, PWM channels, I2C buses, SPI slots).
    pub const fn with_hw(mut self, grants: HwGrants) -> Self {
        self.allowed_hw = grants;
        self
    }

    fn meta_of(img: &XipImage<'_>, bytes_len: usize) -> OtaMeta {
        OtaMeta {
            core_hash: img.core_hash,
            declared_effects: img.declared_effects,
            bytes_len,
            instrs_len: img.code_len,
            num_regs: img.num_regs,
        }
    }

    pub fn install_initial(&mut self, birc: &[u8]) -> Result<OtaMeta, EmbedError> {
        if birc.len() > SLOT_BYTES {
            self.rejected_count += 1;
            return Err(EmbedError::CapacityExceeded("OTA slot"));
        }
        let meta = match XipImage::validate(birc, self.allowed_effects) {
            Ok(img) => {
                // Checked in place: chaining through `and_then` moved the ~2 KB image
                // through a closure and cost an extra copy of it on the RV32 stack.
                if let Err(e) = img.check_grants(&self.allowed_hw) {
                    self.rejected_count += 1;
                    return Err(e);
                }
                if let Some(sig) = &self.expected_sig {
                    if !sig.matches(&img) {
                        self.rejected_count += 1;
                        return Err(EmbedError::SignatureMismatch);
                    }
                } else {
                    self.expected_sig = Some(SlotSignature::from_image(&img));
                }
                Self::meta_of(&img, birc.len())
            }
            Err(e) => {
                self.rejected_count += 1;
                return Err(e);
            }
        };

        self.slots[0][..birc.len()].copy_from_slice(birc);
        self.slot_lens[0] = birc.len();
        self.active_idx = 0;
        self.active_valid = true;
        self.staged_valid = false;
        self.in_flight = false;
        Ok(meta)
    }

    pub fn active_bytes(&self) -> Result<&[u8], EmbedError> {
        if !self.active_valid {
            return Err(EmbedError::NoActiveImage);
        }
        let len = self.slot_lens[self.active_idx];
        Ok(&self.slots[self.active_idx][..len])
    }

    pub fn active_image(&self) -> Result<XipImage<'_>, EmbedError> {
        let bytes = self.active_bytes()?;
        XipImage::validate(bytes, self.allowed_effects)
    }

    pub fn begin_frame(&mut self) -> Result<(), EmbedError> {
        if !self.active_valid {
            return Err(EmbedError::NoActiveImage);
        }
        self.in_flight = true;
        Ok(())
    }

    /// Ends an active frame at a quiescent capability boundary and commits any staged OTA.
    pub fn end_frame_quiescent(&mut self) -> bool {
        self.in_flight = false;
        if self.staged_valid {
            self.active_idx = 1 - self.active_idx;
            self.staged_valid = false;
            self.swap_count += 1;
            true
        } else {
            false
        }
    }

    pub fn try_commit_staged(&mut self) -> Result<bool, EmbedError> {
        if self.in_flight {
            return Err(EmbedError::HotSwapBusy);
        }
        if self.staged_valid {
            self.active_idx = 1 - self.active_idx;
            self.staged_valid = false;
            self.swap_count += 1;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Applies a bare BIRC update. Refused (`Unsigned`) once trust roots are configured.
    pub fn apply_ota(&mut self, birc: &[u8]) -> Result<OtaApplyOutcome, EmbedError> {
        if self.trust.is_some() {
            return self.reject(EmbedError::Unsigned);
        }
        self.apply_checked(birc)
    }

    fn apply_checked(&mut self, birc: &[u8]) -> Result<OtaApplyOutcome, EmbedError> {
        if !self.active_valid {
            let meta = self.install_initial(birc)?;
            return Ok(OtaApplyOutcome::SwappedImmediately(meta));
        }
        if birc.len() > SLOT_BYTES {
            self.rejected_count += 1;
            return Err(EmbedError::CapacityExceeded("OTA slot"));
        }

        let new_img = match XipImage::validate(birc, self.allowed_effects) {
            Ok(img) => img,
            Err(e) => {
                self.rejected_count += 1;
                return Err(e);
            }
        };
        if let Err(e) = new_img.check_grants(&self.allowed_hw) {
            self.rejected_count += 1;
            return Err(e);
        }

        if let Some(sig) = &self.expected_sig {
            if !sig.matches(&new_img) {
                self.rejected_count += 1;
                return Err(EmbedError::SignatureMismatch);
            }
        }
        let meta = Self::meta_of(&new_img, birc.len());

        let active_is_pure = {
            let active_img = self.active_image()?;
            active_img.declared_effects == EFFECT_PURE
        };

        let staging_idx = 1 - self.active_idx;
        self.slots[staging_idx][..birc.len()].copy_from_slice(birc);
        self.slot_lens[staging_idx] = birc.len();

        let immediate =
            !self.in_flight || (active_is_pure && new_img.declared_effects == EFFECT_PURE);
        if immediate {
            self.active_idx = staging_idx;
            self.staged_valid = false;
            self.swap_count += 1;
            Ok(OtaApplyOutcome::SwappedImmediately(meta))
        } else {
            self.staged_valid = true;
            Ok(OtaApplyOutcome::DeferredUntilQuiescent(meta))
        }
    }

    /// Runs a single active frame while allowing an explicit mid-frame OTA test hook to stage
    /// into the inactive slot without violating aliasing or interrupting capability tokens.
    pub fn exec_frame_with_midframe_ota<const REGS: usize, const STR_BUF: usize>(
        &mut self,
        args: &[HostArg<'_>],
        host: &mut dyn EmbedHost,
        resolver: &dyn EmbedResolver,
        scratch: &mut VmScratch<REGS, STR_BUF>,
        fuel: u64,
        midframe_ota: Option<&[u8]>,
    ) -> Result<MidframeExecReport, EmbedError> {
        self.begin_frame()?;

        let mut midframe_result = None;
        if let Some(candidate) = midframe_ota {
            midframe_result = Some(self.apply_ota(candidate));
        }

        let summary = {
            let active_bytes = &self.slots[self.active_idx][..self.slot_lens[self.active_idx]];
            let img = XipImage::validate(active_bytes, self.allowed_effects)?;
            let exec_res = vm_exec(&img, args, host, resolver, scratch, fuel);
            match exec_res {
                Ok(outs) => {
                    let mut vals = [SummaryVal::I64(0); MAX_ARGS];
                    let slice = outs.as_slice();
                    for (dst, &res) in vals.iter_mut().zip(slice.iter()) {
                        *dst = match res {
                            HostResult::I64(v) => SummaryVal::I64(v),
                            HostResult::Bool(b) => SummaryVal::Bool(b),
                            HostResult::Cap(r) => SummaryVal::Cap(r),
                            HostResult::Str(s) => SummaryVal::StrLen(s.len()),
                            HostResult::Bytes(b) => SummaryVal::BytesLen(b.len()),
                            HostResult::Sum { tag, .. } => SummaryVal::SumTag(tag),
                        };
                    }
                    ExecSummary {
                        vals,
                        len: slice.len(),
                    }
                }
                Err(e) => {
                    self.in_flight = false;
                    return Err(e);
                }
            }
        };

        let committed_at_boundary = self.end_frame_quiescent();
        Ok(MidframeExecReport {
            outputs: summary,
            swapped_at_boundary: committed_at_boundary,
            midframe_ota: midframe_result,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_received_token_is_claimed_only_from_its_channel() {
        let mut entries = [(ResourceId::Stdout, 0u64, false); 4];
        let mut owners = [0u8; 4];
        let mut count = 3usize;
        let mut next = 10u64;
        entries[0] = (ResourceId::Stdout, 5, false); // held by task 2
        entries[1] = (ResourceId::Stdout, 6, false); // in flight on channel 1
        entries[2] = (ResourceId::Stdout, 7, false); // in flight on channel 3
        owners[0] = 2;
        owners[1] = OWNER_INFLIGHT | 1;
        owners[2] = OWNER_INFLIGHT | 3;
        let mut ledger = TokenLedger {
            entries: &mut entries,
            owners: &mut owners,
            cur: 4,
            count: &mut count,
            next_token_id: &mut next,
        };
        let ch1 = OWNER_INFLIGHT | 1;
        assert!(
            !ledger.claim_inflight(ResourceId::Stdout, 5, ch1),
            "another task's cap"
        );
        assert!(
            !ledger.claim_inflight(ResourceId::Stdout, 7, ch1),
            "another channel's cap"
        );
        assert!(
            !ledger.claim_inflight(ResourceId::Stdout, 99, ch1),
            "an unknown token"
        );
        assert!(
            !ledger.claim_inflight(ResourceId::Stdin, 6, ch1),
            "the wrong resource"
        );
        assert!(ledger.claim_inflight(ResourceId::Stdout, 6, ch1));
        assert!(
            !ledger.claim_inflight(ResourceId::Stdout, 6, ch1),
            "claimed once only"
        );
        assert_eq!(owners, [2, 4, OWNER_INFLIGHT | 3, 0]);
    }

    #[test]
    fn reject_invalid_magic_and_truncated() {
        assert_eq!(XipImage::validate(&[], 0), Err(EmbedError::Truncated));
        assert_eq!(XipImage::validate(b"BI", 0), Err(EmbedError::Truncated));
        assert_eq!(
            XipImage::validate(b"NOPE1234", 0),
            Err(EmbedError::InvalidMagic)
        );
    }

    #[test]
    fn channel_slots_run_out_at_max_channels_and_come_back_when_both_ends_close() {
        let mut t = ChanTable::new();
        for i in 0..MAX_CHANNELS as u64 {
            t.new_pair(FAMILY_BYTES, 2 * i + 1, 2 * i + 2).unwrap();
        }
        assert_eq!(
            t.new_pair(FAMILY_BYTES, 1000, 1001),
            Err(ERRNO_EAGAIN),
            "every channel slot is taken"
        );
        // Closing only one end keeps the channel alive; closing both frees the slot.
        t.close_end(1);
        assert_eq!(t.new_pair(FAMILY_BYTES, 1000, 1001), Err(ERRNO_EAGAIN));
        t.close_end(2);
        t.new_pair(FAMILY_BYTES, 1000, 1001).unwrap();
    }

    #[test]
    fn an_end_of_another_family_is_ebadf_for_every_channel_op() {
        let mut t = ChanTable::new();
        let carry = 1 + Carry::File as u32;
        let typed = FAMILY_TYPED | 7;
        t.new_pair(carry, 1, 2).unwrap();
        // Right family works; any other family is `EBADF`, whatever the op.
        assert!(t.end_in(1, carry, true).is_some());
        for wrong in [FAMILY_BYTES, 1 + Carry::Conn as u32, typed] {
            assert!(t.end_in(1, wrong, true).is_none());
            assert!(t.end_in(2, wrong, false).is_none());
            assert_eq!(t.send_check(wrong, 1, 1), Err(ERRNO_EBADF));
            assert_eq!(t.dup(wrong, 1, 9, true), Err(ERRNO_EBADF));
            assert_eq!(t.dup(wrong, 2, 9, false), Err(ERRNO_EBADF));
        }
        // And a Tx is not an Rx.
        assert!(t.end_in(1, carry, false).is_none());
        assert_eq!(t.send_check(carry, 2, 1), Err(ERRNO_EBADF));
    }

    #[test]
    fn dropping_a_queue_marks_it_for_the_ledger_sweep_and_frees_its_bytes() {
        let mut t = ChanTable::new();
        t.new_pair(1 + Carry::File as u32, 1, 2).unwrap();
        t.send(1 + Carry::File as u32, 1, b"ab", 77).unwrap();
        assert_eq!(t.n_msgs, 1);
        assert_eq!(t.dead, 0);
        t.close_end(2);
        assert_eq!((t.n_msgs, t.data_len), (0, 0), "the queue is gone");
        assert_eq!(t.dead, 1, "chan 0 awaits its sweep");
        // The end of a run drops every channel still open.
        let mut t = ChanTable::new();
        t.new_pair(FAMILY_BYTES, 1, 2).unwrap();
        t.new_pair(FAMILY_BYTES, 3, 4).unwrap();
        t.drop_all();
        assert_eq!(t.dead, 0b11);
    }

    #[test]
    fn timers_fire_in_due_order_with_arrival_order_breaking_ties() {
        let mut t = ChanTable::new();
        t.new_pair(FAMILY_BYTES, 1, 2).unwrap();
        // Each timer holds a sender: give the channel enough of them.
        t.chans[0].live_tx = 8;
        for (due, tag) in [(30, b'c'), (10, b'a'), (20, b'b'), (10, b'A'), (40, b'd')] {
            t.add_timer(due, 0, &[tag]).unwrap();
        }
        t.fire_due(25);
        assert_eq!(
            &t.data[..t.data_len],
            b"aAb",
            "due order, then the order they were armed in"
        );
        assert_eq!(t.n_timers, 2);
        assert_eq!(t.timers[0].due, 30);
    }

    #[test]
    fn a_timer_heap_holds_max_timers_and_refuses_one_more() {
        let mut t = ChanTable::new();
        t.new_pair(FAMILY_BYTES, 1, 2).unwrap();
        for i in 0..MAX_TIMERS {
            t.add_timer(i as i64, 0, b"x").unwrap();
        }
        assert_eq!(t.add_timer(0, 0, b"x"), Err(ERRNO_ENOBUFS));
        assert_eq!(
            t.add_timer(0, 0, &[0; TIMER_MSG_BYTES + 1]),
            Err(ERRNO_ENOBUFS)
        );
    }

    #[test]
    fn a_send_wakes_one_waiter_and_end_of_stream_wakes_all() {
        let mut t = ChanTable::new();
        t.new_pair(FAMILY_BYTES, 1, 2).unwrap();
        t.dup(FAMILY_BYTES, 2, 3, false).unwrap();
        t.wait(1, 0);
        t.wait(2, 0);
        t.send(FAMILY_BYTES, 1, b"m", 0).unwrap();
        assert_eq!(&t.wakes[..t.n_wakes], &[1], "first in, first woken");
        t.n_wakes = 0;
        t.close_end(1);
        assert_eq!(&t.wakes[..t.n_wakes], &[2], "the one still waiting");
        // With the last Tx gone, every waiter is woken to see end of stream.
        let mut t = ChanTable::new();
        t.new_pair(FAMILY_BYTES, 1, 2).unwrap();
        t.wait(1, 0);
        t.wait(2, 0);
        t.close_end(1);
        assert_eq!(&t.wakes[..t.n_wakes], &[1, 2]);
    }

    #[test]
    fn sha256_matches_nist_vectors() {
        let digest = |msg: &[u8]| {
            let mut h = Sha256::new();
            h.update(msg);
            h.finalize()
        };
        assert_eq!(
            digest(b""),
            [
                0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
                0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
                0x78, 0x52, 0xb8, 0x55,
            ]
        );
        assert_eq!(
            digest(b"abc"),
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad,
            ]
        );
        // 56-byte message: the padding spills into a second block.
        assert_eq!(
            digest(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            [
                0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8, 0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e,
                0x60, 0x39, 0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67, 0xf6, 0xec, 0xed, 0xd4,
                0x19, 0xdb, 0x06, 0xc1,
            ]
        );
    }
}
