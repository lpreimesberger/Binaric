use crate::bui::Cmd;
use crate::interp::{
    check_exit_code, check_ping_args, check_timed_connect, decode_typed_value,
    encode_framed_entries, HostEnv, NetPolicy, ParHost, TraceRecord, Value,
};
use crate::ir::{
    fs_lock_mode_ok, Carry, ResourceId, Type, CONN_SHUT_RD, CONN_SHUT_RDWR, CONN_SHUT_WR,
    FS_LOCK_NONBLOCK, FS_LOCK_SHARED, FS_LOCK_UNLOCK, FS_O_APPEND, FS_O_CREATE, FS_O_EXCL,
    FS_O_READ, FS_O_TRUNC, FS_O_WRITE, MAX_CONN_TIMEOUT_MS,
};
use crate::trust::TrustRing;
use crate::ui::{ClipboardHost, FontLineMetrics, FontMetrics, UiEvent, UiHost};
use binaric_crypto_rt::deadline::DeadlineStream;
use binaric_crypto_rt::tls::{TlsConfig, TlsSession};
use binaric_crypto_rt::KeyVault;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{File, TryLockError};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// Synthesized sandbox error codes. These are Binaric policy codes (treated as
// Linux errno values on every platform). Real OS failures flow through `errno_of`, which
// translates Windows codes to the same numbering.
const ENOENT: i64 = 2;
const EEXIST: i64 = 17;
const EXDEV: i64 = 18;
const ENOTDIR: i64 = 20;
const EISDIR: i64 = 21;
const EINVAL: i64 = 22;
const ELOOP: i64 = 40;
const ETIMEDOUT: i64 = 110;

/// On blocking TCP sockets, `SO_RCVTIMEO`/`SO_SNDTIMEO` surface as `EAGAIN`/`EWOULDBLOCK`
/// (`ErrorKind::WouldBlock`) on Linux; normalize both timeout kinds to `ETIMEDOUT` (110).
fn conn_io_errno(err: &std::io::Error) -> i64 {
    match err.kind() {
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => ETIMEDOUT,
        _ => errno_of(err),
    }
}

/// Modification time as signed Unix epoch milliseconds (0 when the platform has none).
fn mtime_epoch_ms(m: &std::fs::Metadata) -> i64 {
    use std::time::UNIX_EPOCH;
    match m.modified() {
        Ok(t) => match t.duration_since(UNIX_EPOCH) {
            Ok(d) => i64::try_from(d.as_millis()).unwrap_or(i64::MAX),
            Err(e) => i64::try_from(e.duration().as_millis()).map_or(i64::MIN, |v| -v),
        },
        Err(_) => 0,
    }
}

fn errno_of(err: &std::io::Error) -> i64 {
    binaric_crypto_rt::os_errno::os_errno(err).unwrap_or(EINVAL)
}

fn path_str(raw: &[u8]) -> Result<&str, i64> {
    if raw.contains(&0) {
        return Err(EINVAL);
    }
    std::str::from_utf8(raw).map_err(|_| EINVAL)
}

/// Validate a relative sandbox path: no NUL, non-empty, no absolute paths, no
/// `..`, no root/prefix components, no empty components. Uses `Path::components`
/// so Windows treats `\` as a separator too (closing a backslash escape).
fn validate_rel(raw: &[u8]) -> Result<String, i64> {
    let s = path_str(raw)?;
    if s.is_empty() {
        return Err(EINVAL);
    }
    let p = Path::new(s);
    if p.is_absolute() {
        return Err(EXDEV);
    }
    for comp in p.components() {
        match comp {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return Err(EXDEV),
            Component::CurDir | Component::Normal(_) => {}
        }
    }
    // Callers split on `/` alone and push each piece. A later piece holding `\` or `:` would
    // be read by Windows as a separator, drive, or alternate data stream: `./C:\x` replaces
    // the root and `link\x` hides a junction from the symlink check.
    if cfg!(windows) && s.contains(['\\', ':']) {
        return Err(EXDEV);
    }
    for part in s.split('/') {
        if part.is_empty() {
            return Err(EINVAL);
        }
    }
    Ok(s.to_string())
}

/// Resolve `rel` against `root`, rejecting symlinks at every component. This is
/// a path-based sandbox (component-by-component `symlink_metadata` walk); unlike
/// the Linux `openat2` it replaces, it has a small TOCTOU window on macOS/Windows
/// but is race-free enough for the default-deny grant model.
fn resolve_no_symlinks(root: &Path, rel: &str) -> Result<PathBuf, i64> {
    let mut current = root.to_path_buf();
    let parts: Vec<&str> = rel.split('/').collect();
    let last = parts.len() - 1;
    for (i, comp) in parts.iter().enumerate() {
        if *comp == "." || comp.is_empty() {
            continue;
        }
        current.push(comp);
        match std::fs::symlink_metadata(&current) {
            Ok(md) => {
                if md.file_type().is_symlink() {
                    return Err(ELOOP);
                }
                if i < last && !md.is_dir() {
                    return Err(ENOTDIR);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if i < last {
                    return Err(ENOENT);
                }
            }
            Err(e) => return Err(errno_of(&e)),
        }
    }
    Ok(current)
}

/// `fs_lock` with a valid mode. Windows would wait for ever on a lock this same handle holds, so
/// there the old lock goes first; `flock` converts it.
fn lock_file(file: &File, mode: i64) -> Result<(), i64> {
    let want = mode & !FS_LOCK_NONBLOCK;
    let shared = want == FS_LOCK_SHARED;
    if cfg!(windows) || want == FS_LOCK_UNLOCK {
        match file.unlock() {
            // Windows: ERROR_NOT_LOCKED, which `flock` does not count as an error.
            Err(e) if cfg!(windows) && e.raw_os_error() == Some(158) => {}
            other => other.map_err(|e| errno_of(&e))?,
        }
    }
    if want == FS_LOCK_UNLOCK {
        return Ok(());
    }
    if (mode & FS_LOCK_NONBLOCK) != 0 {
        let res = if shared {
            file.try_lock_shared()
        } else {
            file.try_lock()
        };
        return res.map_err(|e| match e {
            TryLockError::WouldBlock => EAGAIN,
            TryLockError::Error(e) => errno_of(&e),
        });
    }
    loop {
        let res = if shared {
            file.lock_shared()
        } else {
            file.lock()
        };
        match res {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            other => return other.map_err(|e| errno_of(&e)),
        }
    }
}

/// Flushes a directory's entries. Windows has no such call, so there it only checks the path.
fn sync_dir(dir: &Path) -> Result<(), i64> {
    let md = std::fs::metadata(dir).map_err(|e| errno_of(&e))?;
    if !md.is_dir() {
        return Err(ENOTDIR);
    }
    if cfg!(windows) {
        return Ok(());
    }
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| errno_of(&e))
}

fn split_parent_base(raw: &[u8]) -> Result<(String, String), i64> {
    let rel = validate_rel(raw)?;
    match rel.rsplit_once('/') {
        Some((parent, base)) => {
            if base.is_empty() || base == "." || base == ".." {
                return Err(EINVAL);
            }
            Ok((parent.to_string(), base.to_string()))
        }
        None => Ok((".".to_string(), rel)),
    }
}

#[cfg(unix)]
fn entry_name_bytes(name: &std::ffi::OsStr) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt as _;
    name.as_bytes().to_vec()
}

#[cfg(not(unix))]
fn entry_name_bytes(name: &std::ffi::OsStr) -> Vec<u8> {
    name.to_string_lossy().into_owned().into_bytes()
}

fn canonical_root(path: &Path) -> Result<PathBuf, i64> {
    let canon = std::fs::canonicalize(path).map_err(|e| errno_of(&e))?;
    match std::fs::metadata(&canon) {
        Ok(md) if md.is_dir() => Ok(canon),
        Ok(_) => Err(ENOTDIR),
        Err(e) => Err(errno_of(&e)),
    }
}

// ---- v0.9b channels and the scheduler registry ---------------------------------------
//
// Lock ordering: a channel's `Chan::state` lock may be held while taking the registry
// (`Sched::state`) lock, never the reverse, and no thread ever holds two channel locks.
// Code that must wake receivers on other channels after a deadlock (`SchedState::declare`)
// collects them under the registry lock, releases every lock, then locks each channel in
// turn to notify it. The v0.11 timer queue's lock (`Timers::st`) is a leaf: nothing else is
// locked while it is held.

const EBADF: i64 = 9;
const EAGAIN: i64 = 11;
const EBUSY: i64 = 16;
const EPIPE: i64 = 32;
const EDEADLK: i64 = 35;
const ENOBUFS: i64 = 105;
const EIO: i64 = 5;

/// Default `OsHost` channel limits (BEDROCK_CONTRACTS §6): queued messages and bytes.
pub const CHAN_MAX_MSGS: usize = 4096;
pub const CHAN_MAX_BYTES: usize = 64 << 20;
/// Default `OsHost` limit on live tasks.
pub const TASK_LIMIT: usize = 1024;
/// v0.11: `chan_send_after` delays are clamped to this (about ten years), so the due time
/// never overflows `Instant`. Unobservable: no run lasts that long.
const TIMER_MAX_MS: u64 = 10 * 365 * 24 * 3600 * 1000;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// v0.11: the host state behind a cap in flight on a carrying channel. It was removed from
/// the sender's tables exactly as `par_fork` moves it into a child, and is installed into
/// the receiver's under the engine's new token, so the cap lives in exactly one place.
/// A connection with its `conn_set_deadline`, which so follows it through `par`, `spawn` and
/// carrying channels.
struct NetConn {
    stream: TcpStream,
    deadline: Option<Instant>,
}

impl NetConn {
    fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            deadline: None,
        }
    }

    fn io(&mut self) -> DeadlineStream<'_> {
        DeadlineStream::new(&mut self.stream, self.deadline)
    }
}

enum Carried {
    Conn(NetConn),
    Listener(TcpListener),
    File(File),
    /// The process with its stdin pipe and stdout drain thread.
    Child(ChildProc),
    /// A `Bytes`-channel end. A queued `Tx` still counts as a live sender of its channel.
    Tx(Arc<Chan>),
    Rx(Arc<Chan>),
}

impl Carried {
    /// Dropped with its queue, as if reclaimed: sockets close, a child is killed and reaped,
    /// a `Tx` counts as closed (so its channel can reach end of stream).
    fn reclaim(self, sched: &Sched) {
        match self {
            Carried::Conn(s) => {
                let _ = s.stream.shutdown(std::net::Shutdown::Both);
            }
            Carried::Listener(_) | Carried::File(_) => {}
            Carried::Child(c) => c.kill_and_reap(),
            Carried::Tx(c) => c.close_tx(sched),
            Carried::Rx(c) => c.close_rx(sched),
        }
    }
}

/// One queued message. A `Bytes` channel message is `Plain(msg, None)`; a carrying channel
/// message is `Plain(msg, Some(cap))`; a typed channel message is `Typed(msg, caps)` with one
/// entry per cap in field order (each tagged with its resource so the receiver can install
/// it under a fresh token of the right family).
enum Msg {
    Plain(Vec<u8>, Option<Carried>),
    Typed(Vec<u8>, Vec<(ResourceId, Carried)>),
}

impl Msg {
    fn len(&self) -> usize {
        match self {
            Msg::Plain(bytes, _) | Msg::Typed(bytes, _) => bytes.len(),
        }
    }
}

/// What each message on a channel carries: nothing (`Bytes`), one cap of a fixed kind
/// (v0.11 carrying), or a typed value's caps (v0.13).
#[derive(Debug, Clone, PartialEq, Eq)]
enum ChanKind {
    Bytes,
    Carry(Carry),
    Typed(Type),
}

/// One channel: the queue every host holding an end of it shares.
struct Chan {
    /// Unique within its registry: the key of `SchedState::blocked`.
    id: u64,
    /// What each message carries. An end used with the wrong family's contract is `EBADF`.
    kind: ChanKind,
    max_msgs: usize,
    max_bytes: usize,
    state: Mutex<ChanState>,
    /// Receivers wait here.
    cv: Condvar,
    /// Senders blocked in `chan_send_wait` wait here. Separate from `cv` so a receiver
    /// wake credit cannot be taken by a sender, or the reverse.
    send_cv: Condvar,
}

fn recv_key(id: u64) -> u64 {
    id << 1
}

fn send_key(id: u64) -> u64 {
    (id << 1) | 1
}

#[derive(Default)]
struct ChanState {
    queue: VecDeque<Msg>,
    bytes: usize,
    live_tx: usize,
    /// Receiving ends still open. A send is `EPIPE` once this reaches zero, and the queue
    /// is reclaimed only when the last receiving end closes.
    live_rx: usize,
    /// Receivers asleep in `cv.wait`: blocked (non-runnable, in `SchedState::blocked`),
    /// woken (runnable, in `SchedState::woken`), or released (in `SchedState::released`).
    /// A sender holds the channel lock while it transfers a blocked receiver to runnable,
    /// so a receiver it sees in `waiting` is genuinely asleep and the wake cannot be lost.
    waiting: usize,
    /// Senders asleep in `send_cv.wait`.
    send_waiting: usize,
}

impl Chan {
    /// Count one blocked receiver of this channel runnable and credit it, then wake it (a
    /// single message arrived). Called with this channel's lock held: a receiver registers
    /// in `SchedState::blocked` and sleeps without ever releasing that lock, so a receiver
    /// the sender sees in `waiting` is genuinely asleep and the transfer cannot be lost.
    /// The transfer happens at send time, before any sender can `sched_done`, so a queued
    /// message is never mistaken for a deadlock.
    fn wake_one(&self, sched: &Sched, waiting: usize) {
        if waiting == 0 {
            return;
        }
        let mut s = lock(&sched.state);
        let key = recv_key(self.id);
        if let Some(b) = s.blocked.get_mut(&key) {
            b.count -= 1;
            if b.count == 0 {
                s.blocked.remove(&key);
            }
            s.runnable += 1;
            *s.woken.entry(key).or_insert(0) += 1;
        }
        drop(s);
        self.cv.notify_one();
    }

    /// Count every blocked receiver of this channel runnable and credit each, then wake
    /// them all (the last `Tx` closed, so each must observe end-of-stream). Same locking
    /// contract and send-time-transfer rationale as `wake_one`.
    fn wake_all(&self, sched: &Sched, waiting: usize) {
        if waiting == 0 {
            return;
        }
        let mut s = lock(&sched.state);
        let key = recv_key(self.id);
        if let Some(b) = s.blocked.remove(&key) {
            s.runnable += b.count;
            *s.woken.entry(key).or_insert(0) += b.count;
        }
        drop(s);
        self.cv.notify_all();
    }

    /// Queues a `Bytes`/carrying message unless the receiver is gone (`EPIPE`) or a limit is
    /// reached (`ENOBUFS`; a carried cap counts as one message). `carried` runs only once
    /// both checks pass, under this channel's lock, so a failure leaves the cap with the
    /// sender.
    fn send(
        &self,
        sched: &Sched,
        msg: &[u8],
        carried: impl FnOnce() -> Result<Option<Carried>, i64>,
    ) -> Result<(), i64> {
        let mut st = lock(&self.state);
        if st.live_rx == 0 {
            return Err(EPIPE);
        }
        if st.queue.len() >= self.max_msgs || st.bytes.saturating_add(msg.len()) > self.max_bytes {
            return Err(ENOBUFS);
        }
        let carried = carried()?;
        st.queue.push_back(Msg::Plain(msg.to_vec(), carried));
        st.bytes += msg.len();
        self.wake_one(sched, st.waiting);
        Ok(())
    }

    /// Queues a typed message (`bytes` + one cap entry per carried cap). Same admission
    /// checks and atomicity contract as `send`; the whole cap list is moved at once.
    fn send_typed(
        &self,
        sched: &Sched,
        msg: &[u8],
        carried: impl FnOnce() -> Result<Vec<(ResourceId, Carried)>, i64>,
    ) -> Result<(), i64> {
        let mut st = lock(&self.state);
        if st.live_rx == 0 {
            return Err(EPIPE);
        }
        if st.queue.len() >= self.max_msgs || st.bytes.saturating_add(msg.len()) > self.max_bytes {
            return Err(ENOBUFS);
        }
        let carried = carried()?;
        st.queue.push_back(Msg::Typed(msg.to_vec(), carried));
        st.bytes += msg.len();
        self.wake_one(sched, st.waiting);
        Ok(())
    }

    /// `chan_send_wait`: park while the queue is full, unless the message can never fit.
    /// `build` runs only once there is room, so a linear message's caps stay with the
    /// sender until the message is actually enqueued.
    fn send_wait(
        chan: &Arc<Self>,
        sched: &Sched,
        msg: &[u8],
        carried: impl FnOnce() -> Result<Option<Carried>, i64>,
    ) -> Result<(), i64> {
        Chan::send_wait_with(chan, sched, msg.len(), || {
            let carried = carried()?;
            Ok(Msg::Plain(msg.to_vec(), carried))
        })
    }

    fn send_wait_typed(
        chan: &Arc<Self>,
        sched: &Sched,
        msg: &[u8],
        carried: impl FnOnce() -> Result<Vec<(ResourceId, Carried)>, i64>,
    ) -> Result<(), i64> {
        Chan::send_wait_with(chan, sched, msg.len(), || {
            let carried = carried()?;
            Ok(Msg::Typed(msg.to_vec(), carried))
        })
    }

    fn send_wait_with(
        self_arc: &Arc<Self>,
        sched: &Sched,
        msg_len: usize,
        build: impl FnOnce() -> Result<Msg, i64>,
    ) -> Result<(), i64> {
        let this = self_arc.as_ref();
        let key = send_key(this.id);
        let mut st = lock(&this.state);
        loop {
            if st.live_rx == 0 {
                return Err(EPIPE);
            }
            if this.never_fits(msg_len) {
                return Err(ENOBUFS);
            }
            if this.fits(&st, msg_len) {
                let msg = build()?;
                st.bytes += msg.len();
                st.queue.push_back(msg);
                this.wake_one(sched, st.waiting);
                return Ok(());
            }
            let mut s = lock(&sched.state);
            s.runnable = s.runnable.saturating_sub(1);
            s.blocked
                .entry(key)
                .or_insert_with(|| Blocked {
                    chan: Arc::clone(self_arc),
                    count: 0,
                })
                .count += 1;
            let woken = s.declare();
            if !woken.is_empty() {
                s.consume_released(&key);
            }
            drop(s);
            if !woken.is_empty() {
                drop(st);
                notify_released(woken);
                return Err(EDEADLK);
            }
            st.send_waiting += 1;
            loop {
                st = this.send_cv.wait(st).unwrap_or_else(|e| e.into_inner());
                st.send_waiting -= 1;
                let mut s = lock(&sched.state);
                if s.consume_released(&key) {
                    drop(s);
                    return Err(EDEADLK);
                }
                let credited = match s.woken.get_mut(&key) {
                    Some(n) => {
                        *n -= 1;
                        if *n == 0 {
                            s.woken.remove(&key);
                        }
                        true
                    }
                    None => false,
                };
                drop(s);
                if credited {
                    break;
                }
                st.send_waiting += 1;
            }
        }
    }

    /// The oldest queued message, or at once `EAGAIN` with a sender alive and `EPIPE` without
    /// one. The caller stays runnable throughout, so the scheduler registry is not involved.
    fn try_recv(&self, sched: &Sched) -> Result<Msg, i64> {
        let mut st = lock(&self.state);
        match st.queue.pop_front() {
            Some(m) => {
                st.bytes -= m.len();
                let waiting = st.send_waiting;
                drop(st);
                self.wake_senders(sched, waiting);
                Ok(m)
            }
            None if st.live_tx == 0 => Err(EPIPE),
            None => Err(EAGAIN),
        }
    }

    /// Count every blocked sender of this channel runnable and wake them. Called after a
    /// message leaves the queue, or when the last receiver closes.
    fn wake_senders(&self, sched: &Sched, waiting: usize) {
        if waiting == 0 {
            return;
        }
        let key = send_key(self.id);
        let mut s = lock(&sched.state);
        if let Some(b) = s.blocked.remove(&key) {
            s.runnable += b.count;
            *s.woken.entry(key).or_insert(0) += b.count;
        }
        drop(s);
        self.send_cv.notify_all();
    }

    fn fits(&self, st: &ChanState, msg_len: usize) -> bool {
        st.queue.len() < self.max_msgs && st.bytes.saturating_add(msg_len) <= self.max_bytes
    }

    fn never_fits(&self, msg_len: usize) -> bool {
        self.max_msgs == 0 || msg_len > self.max_bytes
    }

    fn close_tx(&self, sched: &Sched) {
        let mut st = lock(&self.state);
        st.live_tx = st.live_tx.saturating_sub(1);
        if st.live_tx == 0 {
            self.wake_all(sched, st.waiting);
        }
    }

    /// One receiving end is gone; only once the last one closes are later sends `EPIPE` and
    /// every cap still queued reclaimed. Reclaiming happens after this lock is released,
    /// because reclaiming a `Bytes` end locks its own channel (never two channel locks at
    /// once).
    fn close_rx(&self, sched: &Sched) {
        let mut st = lock(&self.state);
        st.live_rx = st.live_rx.saturating_sub(1);
        if st.live_rx > 0 {
            return;
        }
        st.bytes = 0;
        let queue = std::mem::take(&mut st.queue);
        let send_waiting = st.send_waiting;
        drop(st);
        self.wake_senders(sched, send_waiting);
        for msg in queue {
            match msg {
                Msg::Plain(_, carried) => {
                    if let Some(c) = carried {
                        c.reclaim(sched);
                    }
                }
                Msg::Typed(_, caps) => {
                    for (_, c) in caps {
                        c.reclaim(sched);
                    }
                }
            }
        }
    }
}

impl Drop for Chan {
    /// Safety net only: every path that drops a receiving end empties the queue first
    /// (`close_rx`). Should a queue still hold caps, no child it holds outlives the host.
    /// Sockets and files close on drop by themselves.
    fn drop(&mut self) {
        let st = self.state.get_mut().unwrap_or_else(|e| e.into_inner());
        for msg in std::mem::take(&mut st.queue) {
            match msg {
                Msg::Plain(_, carried) => {
                    if let Some(Carried::Child(c)) = carried {
                        c.kill_and_reap();
                    }
                }
                Msg::Typed(_, caps) => {
                    for (_, carried) in caps {
                        if let Carried::Child(c) = carried {
                            c.kill_and_reap();
                        }
                    }
                }
            }
        }
    }
}

/// The program's scheduler registry, shared by the root `OsHost` and every child forked
/// from it (`par` branches and tasks). It counts runnable threads for deadlock detection.
struct Sched {
    state: Mutex<SchedState>,
    /// v0.11 `chan_send_after` timers, served by one thread per registry.
    timers: Arc<Timers>,
    /// Set when the run is over (`end_of_run`): a `stdin_watch_t` reader stops after the read
    /// it is blocked in, and sends nothing more.
    stopped: std::sync::atomic::AtomicBool,
}

/// Receivers of one channel blocked in `chan_recv` (one entry per channel, whatever the
/// count). A receiver holds its channel lock while it registers here, so a sender cannot
/// observe the channel between the receiver registering and actually sleeping.
struct Blocked {
    chan: Arc<Chan>,
    count: usize,
}

#[derive(Default)]
struct SchedState {
    /// Threads that can make progress: the root, every forked child that has not finished,
    /// minus receivers blocked in `chan_recv` and parents waiting at a `par` join.
    runnable: usize,
    /// v0.11: `chan_send_after` timers not yet fired or dropped. Each counts as runnable for
    /// the deadlock rule (the clock will wake it), but none is a thread: when no thread is
    /// runnable or blocked the run is over and they are dropped (`Sched::end_of_run`).
    timers_pending: usize,
    /// v0.14: `stdin_watch_t` reader threads still open. Like a pending timer, each is a
    /// live sender the world can wake (input may arrive), so none of them lets a deadlock be
    /// declared; unlike a timer it is a thread, blocked in `read`, that cannot be dropped.
    readers_pending: usize,
    /// Receivers blocked in `chan_recv`, by channel id, each with how many receivers.
    blocked: BTreeMap<u64, Blocked>,
    /// Receivers a sender or the last `tx_close` already counted runnable but that have
    /// not yet woken from `cv.wait`, by channel id. Each holds a "credit" a woken receiver
    /// consumes to tell a real wake from a spurious one. Every woken receiver is runnable,
    /// so `woken` is empty whenever `declare` can fire (it requires `runnable == 0`).
    woken: BTreeMap<u64, usize>,
    /// `par` join groups by id: a parent's concurrently forked branches.
    groups: BTreeMap<u64, JoinGroup>,
    next_id: u64,
    /// Forked task children (and admitted spawns not yet forked) that have not finished.
    live_tasks: usize,
    /// Every `task_failed`, from any host; the root drains it into `OsHost::task_failures`.
    task_failures: Vec<(u64, String)>,
    /// Deadlocks declared so far (diagnostics).
    deadlocks: u64,
    /// Receivers released by a deadlock declaration that have not yet returned `EDEADLK`,
    /// by channel id, each with how many receivers to release. A released receiver returns
    /// `EDEADLK` even if a message arrives before it wakes (another released thread may
    /// send first), so the outcome never depends on timing.
    released: BTreeMap<u64, usize>,
}

#[derive(Default)]
struct JoinGroup {
    /// Children forked into the group that have not finished.
    members: usize,
    /// The parent called `sched_wait` and is not runnable until `members` reaches zero.
    waiting: bool,
}

impl SchedState {
    fn fresh_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    /// If no thread is runnable and no timer is pending while receivers are blocked, nothing
    /// can ever send: every blocked receiver is released (counted runnable again, as it will
    /// return `EDEADLK`). The caller notifies the returned channels after dropping every lock.
    #[must_use]
    fn declare(&mut self) -> Vec<Arc<Chan>> {
        if self.runnable != 0
            || self.timers_pending != 0
            || self.readers_pending != 0
            || self.blocked.is_empty()
        {
            return Vec::new();
        }
        let blocked = std::mem::take(&mut self.blocked);
        let mut total = 0usize;
        let mut woken = Vec::with_capacity(blocked.len());
        for (id, b) in blocked {
            total += b.count;
            *self.released.entry(id).or_insert(0) += b.count;
            woken.push(b.chan);
        }
        self.runnable += total;
        self.deadlocks += 1;
        woken
    }

    /// Consumes one release marker for `chan`, if any: this receiver returns `EDEADLK`, its
    /// runnable count having already been transferred by `declare`.
    fn consume_released(&mut self, chan: &u64) -> bool {
        if let Some(n) = self.released.get_mut(chan) {
            *n -= 1;
            if *n == 0 {
                self.released.remove(chan);
            }
            true
        } else {
            false
        }
    }

    /// Every thread of the run has finished (none runnable, none blocked) while timers are
    /// still pending: they will be dropped.
    fn run_over_with_timers(&self) -> bool {
        self.runnable == 0
            && self.blocked.is_empty()
            && (self.timers_pending != 0 || self.readers_pending != 0)
    }
}

/// Wakes receivers released by `SchedState::declare`. Must be called with no lock held;
/// taking each channel's lock orders this after a receiver's registration-to-wait window.
fn notify_released(chans: Vec<Arc<Chan>>) {
    for c in chans {
        let _g = lock(&c.state);
        c.cv.notify_all();
        c.send_cv.notify_all();
    }
}

impl Sched {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(SchedState {
                runnable: 1, // the root
                ..SchedState::default()
            }),
            timers: Arc::new(Timers::default()),
            stopped: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Arms a timer: at `due`, send `msg` on `chan` (whose `Tx` the timer now holds), then
    /// close that `Tx`. Counted pending first, so the deadlock rule never sees a gap.
    fn add_timer(
        self: &Arc<Self>,
        due: Instant,
        msg: Vec<u8>,
        chan: Arc<Chan>,
        typed: bool,
    ) -> Result<(), (i64, Arc<Chan>)> {
        lock(&self.state).timers_pending += 1;
        let mut t = lock(&self.timers.st);
        t.seq += 1;
        let key = (due, t.seq);
        t.pending.insert(key, (msg, chan, typed));
        if t.running {
            drop(t);
            self.timers.cv.notify_all();
            return Ok(());
        }
        let timers = Arc::clone(&self.timers);
        let weak = Arc::downgrade(self);
        let started = std::thread::Builder::new()
            .name("binaric-timers".to_string())
            .spawn(move || timer_thread(timers, weak));
        match started {
            Ok(_) => {
                t.running = true;
                Ok(())
            }
            Err(_) => {
                let (_, chan, _) = t.pending.remove(&key).expect("inserted above");
                drop(t);
                self.timers_done(1);
                Err((EAGAIN, chan))
            }
        }
    }

    /// A due timer fires: its message is sent if the channel takes it (a closed or full
    /// channel drops it, as nobody is left to tell), then its `Tx` closes. The receiver it
    /// wakes is counted runnable before the timer stops counting, so a deadlock is never
    /// declared in between.
    fn fire_timer(&self, msg: &[u8], chan: Arc<Chan>, typed: bool) {
        // A typed timer (`chan_send_after_t`) queues a `Typed` message: its receiver is
        // `chan_recv_t`, which refuses a `Plain` one.
        let _ = if typed {
            chan.send_typed(self, msg, || Ok(Vec::new()))
        } else {
            chan.send(self, msg, || Ok(None))
        };
        chan.close_tx(self);
        self.timers_done(1);
    }

    /// `n` timers stopped pending (fired or dropped): re-apply the deadlock rule.
    fn timers_done(&self, n: usize) {
        let mut s = lock(&self.state);
        s.timers_pending = s.timers_pending.saturating_sub(n);
        let woken = s.declare();
        drop(s);
        notify_released(woken);
    }

    /// A `stdin_watch_t` reader thread ended (input closed, receiver gone, or run over): it
    /// stops counting as a live sender, and the deadlock rule is re-applied. Its `Tx` is
    /// closed first, as for a fired timer, so a woken receiver is counted runnable before
    /// the reader stops counting.
    fn reader_done(&self) {
        let mut s = lock(&self.state);
        s.readers_pending = s.readers_pending.saturating_sub(1);
        let woken = s.declare();
        drop(s);
        notify_released(woken);
    }

    /// The root and every task have finished: timers still pending are dropped, their `Tx`s
    /// closed. (A timer the thread is firing right now is not in the queue and finishes.)
    fn end_of_run(&self) {
        self.stopped
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let dropped = std::mem::take(&mut lock(&self.timers.st).pending);
        self.timers.cv.notify_all();
        let n = dropped.len();
        for (_, (_, chan, _)) in dropped {
            chan.close_tx(self);
        }
        if n > 0 {
            self.timers_done(n);
        }
    }
}

impl Drop for Sched {
    /// The last host of the program is gone: the timer thread stops and pending timers are
    /// dropped (nobody holds a receiving end any more, so their channels need no closing).
    fn drop(&mut self) {
        let dropped = {
            let mut t = lock(&self.timers.st);
            t.shutdown = true;
            std::mem::take(&mut t.pending)
        };
        self.timers.cv.notify_all();
        drop(dropped);
    }
}

/// v0.11: pending `chan_send_after` timers of one registry, in due order. One thread
/// (`timer_thread`) serves them all; it starts with the first timer and exits when none is
/// left, so an idle program holds no extra thread and none outlives its timers.
#[derive(Default)]
struct Timers {
    st: Mutex<TimerState>,
    cv: Condvar,
}

/// A pending timer's `(message, channel whose Tx it holds, typed)`.
type PendingTimer = (Vec<u8>, Arc<Chan>, bool);

#[derive(Default)]
struct TimerState {
    /// `(due, seq)` -> `(message, channel whose Tx the timer holds, typed)`. `seq` breaks ties
    /// in arming order. `typed` marks a v0.14 `chan_send_after_t` timer (a `Typed` message).
    pending: BTreeMap<(Instant, u64), PendingTimer>,
    seq: u64,
    /// A `timer_thread` is serving the queue.
    running: bool,
    /// The registry was dropped: stop.
    shutdown: bool,
}

/// Fires due timers until the queue is empty or the registry is dropped. Holds the registry
/// only weakly (and the timer lock never while firing), so it never keeps a finished
/// program's state alive.
fn timer_thread(timers: Arc<Timers>, sched: Weak<Sched>) {
    let mut st = lock(&timers.st);
    loop {
        if st.shutdown {
            st.running = false;
            let dropped = std::mem::take(&mut st.pending);
            drop(st);
            drop(dropped);
            return;
        }
        let Some(&(due, seq)) = st.pending.keys().next() else {
            st.running = false;
            return;
        };
        let now = Instant::now();
        if due > now {
            st = timers
                .cv
                .wait_timeout(st, due - now)
                .unwrap_or_else(|e| e.into_inner())
                .0;
            continue;
        }
        let (msg, chan, typed) = st.pending.remove(&(due, seq)).expect("first key");
        drop(st);
        if let Some(sched) = sched.upgrade() {
            sched.fire_timer(&msg, chan, typed);
        }
        st = lock(&timers.st);
    }
}

/// The queued bytes of arm `arm` of the sum `ty` with `fields` (v0.14 event sources). `EINVAL`
/// if `ty` is not a sum or has no such arm: the checker rejects that, an image may not.
fn event_msg(ty: &Type, arm: u16, fields: Vec<Value>) -> Result<Vec<u8>, i64> {
    let Type::Sum(variants) = ty else {
        return Err(EINVAL);
    };
    if usize::from(arm) >= variants.len() {
        return Err(EINVAL);
    }
    let val = Value::Sum {
        variants: variants.clone(),
        tag: arm,
        fields,
    };
    crate::interp::encode_typed_value(ty, &val)
        .map(|(bytes, _)| bytes)
        .map_err(|_| EINVAL)
}

/// Bytes read from stdin per message.
const STDIN_CHUNK: usize = 4096;

/// The `stdin_watch_t` reader: sends `first` (input buffered before the watch), then what
/// `src` yields, a chunk per message, until EOF, an unrecoverable read error, the receiver
/// going away, or the run ending. Then it closes its `Tx` and stops counting as a live
/// sender. Holds the registry only weakly, so it never keeps a finished program alive.
fn stdin_reader_thread(
    sched: Weak<Sched>,
    chan: Arc<Chan>,
    ty: Type,
    arm: u16,
    first: Vec<u8>,
    mut src: Box<dyn Read + Send>,
) {
    // `false` once nothing more can be delivered.
    let deliver = |chunk: &[u8]| -> bool {
        let Some(sched) = sched.upgrade() else {
            return false;
        };
        let Ok(msg) = event_msg(&ty, arm, vec![Value::Bytes(chunk.to_vec().into())]) else {
            return false;
        };
        loop {
            if sched.stopped.load(std::sync::atomic::Ordering::SeqCst) {
                return false;
            }
            match chan.send_typed(&sched, &msg, || Ok(Vec::new())) {
                Ok(()) => return true,
                // Queue full: input is not dropped, so wait for the receiver to drain it.
                Err(ENOBUFS) => std::thread::sleep(Duration::from_millis(1)),
                Err(_) => return false, // EPIPE: the last receiver closed
            }
        }
    };
    let mut open = first.chunks(STDIN_CHUNK).all(&deliver);
    let mut buf = vec![0u8; STDIN_CHUNK];
    while open {
        match src.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => open = deliver(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    if let Some(sched) = sched.upgrade() {
        chan.close_tx(&sched);
        sched.reader_done();
    }
}

// ---- v0.10 environment and processes -------------------------------------------------
//
// `env_get` reads a start-time snapshot of allowlisted names only. `proc_spawn` runs an
// allowlisted absolute path (no shell, no `PATH`) with a cleared environment, piped stdin
// and stdout and inherited stderr. Each child's stdout is drained by a background thread
// into a bounded buffer (`CHILD_STDOUT_MAX`), so a child that prints a lot before reading
// its input never deadlocks the natural write-close-read program.

const EACCES: i64 = 13;

/// v0.10: most stdout bytes buffered per child before the drain thread stops reading (the
/// child then blocks on a full pipe until `child_read` frees space).
pub const CHILD_STDOUT_MAX: usize = 64 << 20;
/// Bytes the drain thread reads from a child's stdout per `read`.
const CHILD_DRAIN_CHUNK: usize = 64 * 1024;
/// Most bytes one `child_read` returns (as `conn_read`).
const CHILD_READ_MAX: usize = 16 * 1024 * 1024;

/// One `--allow-exec` entry: the path as given and, if it existed when the host was
/// built, its canonical form. Only canonical forms authorize a spawn; the literal form
/// only turns a missing allowlisted program into `ENOENT` instead of `EACCES`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ExecAllow {
    literal: PathBuf,
    canonical: Option<PathBuf>,
}

#[derive(Default)]
struct DrainState {
    buf: VecDeque<u8>,
    /// The child's stdout reached end of file (or failed; see `err`).
    eof: bool,
    /// A read error on the pipe, reported by `child_read` once the buffer is empty.
    err: Option<i64>,
    /// The host gave up on this child (waited, reclaimed or dropped): stop reading.
    abandoned: bool,
    /// `child_wait` is waiting: keep reading but throw the bytes away, so a child still
    /// printing can finish (neither blocked on a full buffer nor killed by `SIGPIPE`).
    discard: bool,
}

/// The buffer a child's stdout is drained into, shared by the drain thread and the host.
#[derive(Default)]
struct Drain {
    st: Mutex<DrainState>,
    cv: Condvar,
}

impl Drain {
    fn discard(&self) {
        let mut st = lock(&self.st);
        st.discard = true;
        st.buf = VecDeque::new();
        drop(st);
        self.cv.notify_all();
    }

    fn abandon(&self) {
        lock(&self.st).abandoned = true;
        self.cv.notify_all();
    }
}

/// Body of a child's stdout drain thread.
fn drain_stdout(mut out: std::process::ChildStdout, drain: Arc<Drain>) {
    let mut chunk = vec![0u8; CHILD_DRAIN_CHUNK];
    loop {
        match out.read(&mut chunk) {
            Ok(0) => {
                lock(&drain.st).eof = true;
                drain.cv.notify_all();
                return;
            }
            Ok(n) => {
                let mut st = lock(&drain.st);
                if st.discard {
                    continue;
                }
                while !st.abandoned && !st.discard && st.buf.len() + n > CHILD_STDOUT_MAX {
                    st = drain.cv.wait(st).unwrap_or_else(|e| e.into_inner());
                }
                if st.abandoned {
                    // Dropping the read end lets a still-writing child see EPIPE.
                    return;
                }
                if st.discard {
                    continue;
                }
                st.buf.extend(&chunk[..n]);
                drop(st);
                drain.cv.notify_all();
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => {
                let mut st = lock(&drain.st);
                st.err = Some(errno_of(&e));
                st.eof = true;
                drop(st);
                drain.cv.notify_all();
                return;
            }
        }
    }
}

/// One running child behind a `Cap<Child>` token.
struct ChildProc {
    child: std::process::Child,
    stdin: Option<std::process::ChildStdin>,
    drain: Arc<Drain>,
}

impl ChildProc {
    /// Kill (if still running) and reap; the drain thread is told to stop. Used for
    /// children nobody waited for (reclaimed caps, a dropped host): no zombie outlives the
    /// host. The drain thread is detached, not joined: a grandchild may still hold the
    /// stdout pipe open, and the host must not block on it.
    fn kill_and_reap(mut self) {
        self.stdin = None;
        let _ = kill_child(&mut self.child);
        let _ = self.child.wait();
        self.drain.abandon();
    }
}

/// Ends `child` at once. Windows has no signals, so there the exit code is set to what
/// `child_wait` reports for `SIGKILL`.
fn kill_child(child: &mut std::process::Child) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        #[link(name = "kernel32")]
        extern "system" {
            fn TerminateProcess(process: *mut std::ffi::c_void, code: u32) -> i32;
        }
        // SAFETY: `child` owns the process handle for the whole call.
        if child.try_wait()?.is_some()
            || unsafe { TerminateProcess(child.as_raw_handle().cast(), 128 + 9) } != 0
        {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        // It may have exited on its own in between.
        if child.try_wait()?.is_some() {
            return Ok(());
        }
        Err(err)
    }
    #[cfg(not(windows))]
    child.kill()
}

/// `UdpSocket::bind`, without Windows' habit of failing the next receive because an earlier
/// datagram went to a closed port.
fn bind_udp(addr: impl ToSocketAddrs) -> std::io::Result<UdpSocket> {
    let sock = UdpSocket::bind(addr)?;
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use std::os::windows::io::AsRawSocket;
        const SIO_UDP_CONNRESET: u32 = 0x9800_000C;
        #[link(name = "ws2_32")]
        extern "system" {
            fn WSAIoctl(
                s: usize,
                code: u32,
                input: *const c_void,
                input_len: u32,
                output: *mut c_void,
                output_len: u32,
                returned: *mut u32,
                overlapped: *mut c_void,
                completion: *mut c_void,
            ) -> i32;
        }
        let (off, mut returned) = (0u32, 0u32);
        // SAFETY: the in and out buffers outlive this synchronous call. Failure is harmless.
        unsafe {
            WSAIoctl(
                sock.as_raw_socket() as usize,
                SIO_UDP_CONNRESET,
                (&raw const off).cast(),
                4,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
        }
    }
    Ok(sock)
}

/// `status` for `child_wait`: the exit code, or `128 + signal` if a signal ended the child.
fn exit_status_code(st: std::process::ExitStatus) -> i64 {
    if let Some(c) = st.code() {
        return i64::from(c);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = st.signal() {
            return 128 + i64::from(sig);
        }
    }
    -1
}

#[cfg(unix)]
fn os_from_bytes(raw: &[u8]) -> Result<std::ffi::OsString, i64> {
    use std::os::unix::ffi::OsStrExt;
    Ok(std::ffi::OsStr::from_bytes(raw).to_os_string())
}

#[cfg(not(unix))]
fn os_from_bytes(raw: &[u8]) -> Result<std::ffi::OsString, i64> {
    std::str::from_utf8(raw)
        .map(std::ffi::OsString::from)
        .map_err(|_| EINVAL)
}

#[cfg(unix)]
fn os_to_bytes(s: &std::ffi::OsStr) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    s.as_bytes().to_vec()
}

#[cfg(not(unix))]
fn os_to_bytes(s: &std::ffi::OsStr) -> Vec<u8> {
    s.to_string_lossy().into_owned().into_bytes()
}

/// Where this host sits in the scheduler registry.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum SchedRole {
    /// The root host (or any host not forked from another).
    #[default]
    Root,
    /// A concurrent `par` branch in join group `.0`.
    Branch(u64),
    /// A detached task.
    Task,
}

/// Largest single real-stdin read behind one `stream_read` call.
const STDIN_READ_CAP: usize = 1 << 20;

pub struct OsHost {
    /// Simulated GPIO levels. A desktop has no pins: `gpio_set` logs to stderr instead.
    pub gpio_levels: BTreeMap<u16, bool>,
    /// Simulated PWM / I2C / SPI bank; every call is also logged to stderr.
    pub periph: crate::interp::PeriphSim,
    /// The device policy `ota_apply` enforces; `None` rejects every update.
    pub ota_policy: Option<crate::device::DevicePolicy>,
    /// Where an accepted update is written (the next boot's image).
    pub ota_stage_path: Option<PathBuf>,
    pub fs_root_path: Option<PathBuf>,
    pub trace_out_path: Option<PathBuf>,
    pub lines: Vec<String>,
    pub kv: BTreeMap<String, i64>,
    pub secrets: BTreeMap<String, String>,
    pub stdin_buf: Vec<u8>,
    pub stdin_pos: usize,
    /// Where a `stdin_watch_t` reads input after `stdin_buf`'s unread bytes. `None` (the
    /// default) is this process's real stdin; an embedder or test can supply any reader.
    /// The watcher takes it, so it is read by one thread only.
    pub stdin_reader: Option<Box<dyn Read + Send>>,
    /// `stream_read` falls through to this process's real stdin once `stdin_buf` is drained
    /// (#42). Off by default so tests and embedders never block on the runner's stdin;
    /// `binaric run` turns it on with [`OsHost::with_inherited_stdin`].
    inherit_stdin: bool,
    /// The real stdin (or `stdin_reader`) has reported end of input.
    stdin_eof: bool,
    /// A `stdin_watch_t` owns stdin (v0.14): `stream_read` on `Cap<Stdin>` is `EBUSY`, so the
    /// watcher and a reader never split the input between them.
    stdin_watched: bool,
    pub traces: Vec<TraceRecord>,
    pub fail_close_resources: BTreeSet<ResourceId>,
    pub http_response: Option<(i64, String)>,
    pub fixed_clock_ms: Option<i64>,
    /// Origin of `mono_now_ns`. Shared with `par`/`spawn` children so the clock stays
    /// monotonic across threads of one run.
    mono_base: std::time::Instant,
    pub root_net_policy: Option<NetPolicy>,
    fs_roots: BTreeMap<u64, PathBuf>,
    open_files: BTreeMap<u64, File>,
    listeners: BTreeMap<u64, TcpListener>,
    conns: BTreeMap<u64, NetConn>,
    /// v0.21a: the window backend behind `Cap<Window>` (`with_ui`). `None`: no window, every
    /// `ui_*` answers as the `HostEnv` default does. Moves to whichever `par`/`spawn` child
    /// holds the window cap.
    ui: Option<Box<dyn UiHost + Send>>,
    /// v0.21c: the clipboard backend behind `Cap<Clipboard>` (`with_clipboard`). Independent of
    /// the window: it moves with the clipboard cap into a `par` branch or spawned task.
    clipboard: Option<Box<dyn ClipboardHost>>,
    /// v0.22: immutable trust ring behind `Cap<Trust>`. Cloned into a `par`/`spawn` child
    /// that receives the trust cap. `None`: no ring, trust ops answer `ENOSYS`.
    trust: Option<TrustRing>,
    /// Read-only TLS policy, shared with `par` children.
    tls_cfg: Arc<TlsConfig>,
    /// tls tok -> (underlying conn tok, session)
    tls_sessions: BTreeMap<u64, (u64, TlsSession)>,
    /// Conns owned by a live TLS session (plaintext access is EBUSY).
    tls_busy: BTreeSet<u64>,
    /// `Tls` handles whose conn `conn_close/2` closed under them; they answer `EPIPE` until
    /// `tls_close` consumes them.
    tls_dead: BTreeSet<u64>,
    udp_socks: BTreeMap<u64, UdpSocket>,
    scoped_policies: BTreeMap<u64, NetPolicy>,
    root_open_err: Option<i64>,
    pub crypto_vault: KeyVault,
    /// `par`: conns whose stream rides with a TLS session held by another host (a `par`
    /// child, or the parent while this child runs). They answer `EBUSY`, as a busy conn does.
    busy_elsewhere: BTreeSet<u64>,
    /// `par` (child): conns that came from the parent with their TLS session. The parent
    /// marked them `busy_elsewhere` and clears that at the join.
    par_session_conns: BTreeSet<u64>,
    /// `par`: singleton families currently lent to a live child.
    par_lent: ParFamilies,
    /// `par`: singleton families this (child) host owns and returns at the join.
    par_owned: ParFamilies,
    /// v0.9b: queued-message limit for channels created on this host (`ENOBUFS` past it).
    pub chan_max_msgs: usize,
    /// v0.9b: queued-byte limit for channels created on this host (`ENOBUFS` past it).
    pub chan_max_bytes: usize,
    /// v0.9b: live-task limit (`spawn_allowed` answers `EAGAIN` past it).
    pub task_limit: usize,
    /// v0.9b: every `task_failed` `(seq, message)` seen so far. Filled on the root host (the
    /// one not forked from another): children forward through the shared registry and the
    /// root collects at `task_failed` and `par_join`.
    pub task_failures: Vec<(u64, String)>,
    /// v0.9b: sending ends by token; the channel is shared with whoever holds other ends.
    txs: BTreeMap<u64, Arc<Chan>>,
    /// v0.9b: receiving ends by token.
    rxs: BTreeMap<u64, Arc<Chan>>,
    /// v0.9b: the scheduler registry, shared with every host forked from this one.
    sched: Arc<Sched>,
    sched_role: SchedRole,
    /// This host's thread is currently counted in `SchedState::runnable` (or, while it
    /// waits at a `par` join, is owed its count back by its group).
    sched_counted: bool,
    /// The join group `par_fork` is filling; `sched_wait` closes it.
    open_group: Option<u64>,
    /// `spawn_allowed` admitted a task (and reserved a `live_tasks` slot): the next
    /// `par_fork` on this host forks that task.
    next_fork_is_task: bool,
    /// v0.10: the environment snapshot `env_get` reads (allowlisted names that were set
    /// when `with_env_allow` ran). Read-only config, shared with `par` children.
    env_snapshot: Arc<BTreeMap<Vec<u8>, Vec<u8>>>,
    /// v0.18: read-only program argument snapshot (`with_args`). Shared with `par` children.
    args_snapshot: Arc<Vec<Vec<u8>>>,
    /// v0.27: the last valid `exit_set` status. Shared with every forked host, so a task that
    /// was handed the `Cap<Exit>` sets the status of the whole run.
    exit_code: Arc<AtomicU8>,
    /// v0.10: the exec allowlist (`with_exec_allow`). Read-only config, shared.
    exec_allow: Arc<Vec<ExecAllow>>,
    /// v0.10: children's working directory (`with_exec_cwd`); `None` is the host's cwd.
    exec_cwd: Option<PathBuf>,
    /// v0.10: running children by `Cap<Child>` token.
    children: BTreeMap<u64, ChildProc>,
}

/// Host state that is one object behind every cap of its family, so it cannot be split per
/// token: it moves whole to the one child handed a cap of the family.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct ParFamilies {
    /// `kv` behind `Cap<Kv>`.
    kv: bool,
    /// `stdin_buf`/`stdin_pos` behind `Cap<Stdin>`.
    stdin: bool,
    /// `periph` (PWM, I2C, SPI, audio, LEDs, touch, displays, dirs): one simulator with a
    /// shared framebuffer and logs.
    periph: bool,
    /// The window backend behind `Cap<Window>`.
    ui: bool,
    /// The clipboard backend behind `Cap<Clipboard>`.
    clipboard: bool,
    /// The trust ring behind `Cap<Trust>`.
    trust: bool,
}

impl ParFamilies {
    fn of(caps: &[(ResourceId, u64)]) -> Self {
        let mut f = Self::default();
        for (res, _) in caps {
            match res {
                ResourceId::Kv => f.kv = true,
                ResourceId::Stdin => f.stdin = true,
                ResourceId::Window => f.ui = true,
                ResourceId::Clipboard => f.clipboard = true,
                ResourceId::Trust => f.trust = true,
                ResourceId::Pwm(_)
                | ResourceId::I2c(_)
                | ResourceId::Spi(_)
                | ResourceId::Audio(_)
                | ResourceId::Led(_)
                | ResourceId::Touch(_)
                | ResourceId::Display(_)
                | ResourceId::Dir(_) => f.periph = true,
                _ => {}
            }
        }
        f
    }

    fn overlaps(self, other: Self) -> bool {
        (self.kv && other.kv)
            || (self.stdin && other.stdin)
            || (self.periph && other.periph)
            || (self.ui && other.ui)
            || (self.clipboard && other.clipboard)
            || (self.trust && other.trust)
    }
}

impl Default for OsHost {
    fn default() -> Self {
        Self::new()
    }
}

/// Sizes of an [`OsHost`]'s handle tables (see [`OsHost::live_handles`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LiveHandles {
    pub files: usize,
    pub fs_roots: usize,
    pub scoped: usize,
    pub conns: usize,
    pub listeners: usize,
    pub tls_sessions: usize,
    /// `Tls` handles killed by `conn_close/2` and not yet consumed.
    pub tls_dead: usize,
    pub keys: usize,
    pub tx_ends: usize,
    pub rx_ends: usize,
}

impl OsHost {
    pub fn new() -> Self {
        Self {
            gpio_levels: BTreeMap::new(),
            periph: crate::interp::PeriphSim::default(),
            ota_policy: None,
            ota_stage_path: None,
            fs_root_path: None,
            trace_out_path: None,
            lines: Vec::new(),
            kv: BTreeMap::new(),
            secrets: BTreeMap::new(),
            stdin_buf: Vec::new(),
            stdin_pos: 0,
            stdin_reader: None,
            inherit_stdin: false,
            stdin_eof: false,
            stdin_watched: false,
            traces: Vec::new(),
            fail_close_resources: BTreeSet::new(),
            http_response: None,
            fixed_clock_ms: None,
            mono_base: std::time::Instant::now(),
            root_net_policy: None,
            ui: None,
            clipboard: None,
            trust: None,
            fs_roots: BTreeMap::new(),
            open_files: BTreeMap::new(),
            listeners: BTreeMap::new(),
            conns: BTreeMap::new(),
            tls_cfg: Arc::new(TlsConfig::new()),
            tls_sessions: BTreeMap::new(),
            tls_busy: BTreeSet::new(),
            tls_dead: BTreeSet::new(),
            udp_socks: BTreeMap::new(),
            scoped_policies: BTreeMap::new(),
            root_open_err: None,
            crypto_vault: KeyVault::new(),
            busy_elsewhere: BTreeSet::new(),
            par_session_conns: BTreeSet::new(),
            par_lent: ParFamilies::default(),
            par_owned: ParFamilies::default(),
            chan_max_msgs: CHAN_MAX_MSGS,
            chan_max_bytes: CHAN_MAX_BYTES,
            task_limit: TASK_LIMIT,
            task_failures: Vec::new(),
            txs: BTreeMap::new(),
            rxs: BTreeMap::new(),
            sched: Sched::new(),
            sched_role: SchedRole::Root,
            sched_counted: true,
            open_group: None,
            next_fork_is_task: false,
            env_snapshot: Arc::new(BTreeMap::new()),
            args_snapshot: Arc::new(Vec::new()),
            exit_code: Arc::new(AtomicU8::new(0)),
            exec_allow: Arc::new(Vec::new()),
            exec_cwd: None,
            children: BTreeMap::new(),
        }
    }

    /// v0.21a: attach the window backend behind `Cap<Window>`. The window itself belongs to
    /// the caller: the program can draw to it and read its events, never open another.
    /// Let `stream_read` read this process's stdin (or `stdin_reader`, when set) after
    /// `stdin_buf` is used up, as natively compiled programs do.
    pub fn with_inherited_stdin(mut self, on: bool) -> Self {
        self.inherit_stdin = on;
        self
    }

    pub fn with_ui(mut self, ui: Box<dyn UiHost + Send>) -> Self {
        self.ui = Some(ui);
        self
    }

    /// v0.21c: attach the clipboard backend behind `Cap<Clipboard>`. Moves with that cap,
    /// not with `Cap<Window>`.
    pub fn with_clipboard(mut self, clipboard: Box<dyn ClipboardHost>) -> Self {
        self.clipboard = Some(clipboard);
        self
    }

    /// v0.22: attach the read-only trust ring behind `Cap<Trust>`.
    pub fn with_trust(mut self, trust: TrustRing) -> Self {
        self.trust = Some(trust);
        self
    }

    /// v0.18: set the read-only program arguments exposed through `Cap<Args>`.
    pub fn with_args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<Vec<u8>>,
    {
        self.args_snapshot = Arc::new(args.into_iter().map(Into::into).collect());
        self
    }

    /// v0.10: let `env_get` see `names`. Each listed name is read from this process's
    /// environment now, once; later changes are not seen. A listed name that is unset
    /// reads as not found, like an unlisted one. Repeated calls add names. No wildcard.
    pub fn with_env_allow<I, S>(mut self, names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        let snap = Arc::make_mut(&mut self.env_snapshot);
        for name in names {
            let name = name.as_ref();
            if let Some(v) = std::env::var_os(name) {
                snap.insert(os_to_bytes(name), os_to_bytes(&v));
            }
        }
        self
    }

    /// v0.10: let `proc_spawn` start the programs at `paths` (absolute; a relative entry
    /// is an error). Each is canonicalized now: a symlink on the list authorizes its
    /// target, never itself, and a program reached through any path that canonicalizes
    /// to a listed target is allowed. An entry that does not exist yet authorizes nothing;
    /// spawning it by its literal path is `ENOENT` rather than `EACCES`. Repeated calls add.
    pub fn with_exec_allow<I, P>(mut self, paths: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = P>,
        P: Into<PathBuf>,
    {
        let list = Arc::make_mut(&mut self.exec_allow);
        for p in paths {
            let literal: PathBuf = p.into();
            if !literal.is_absolute() {
                return Err(format!(
                    "exec allowlist entry '{}' must be an absolute path",
                    literal.display()
                ));
            }
            let canonical = std::fs::canonicalize(&literal).ok();
            list.push(ExecAllow { literal, canonical });
        }
        Ok(self)
    }

    /// v0.10: the working directory every child starts in (default: the host's cwd).
    pub fn with_exec_cwd(mut self, dir: impl Into<PathBuf>) -> Self {
        self.exec_cwd = Some(dir.into());
        self
    }

    /// v0.10 diagnostics: process ids of the children this host still holds (spawned,
    /// not yet waited or reclaimed), in token order.
    pub fn child_pids(&self) -> Vec<u32> {
        self.children.values().map(|c| c.child.id()).collect()
    }

    /// v0.10: where `exe` may be started from, or the errno refusing it. `exe` must be
    /// absolute (`EINVAL`); its canonical form must equal a listed entry's canonical form
    /// (`EACCES`). If `exe` cannot be canonicalized, it is `ENOENT` (or the OS errno) only
    /// when `exe` itself is literally on the list; otherwise `EACCES`, so a program cannot
    /// probe the filesystem outside its allowlist.
    fn exec_resolve(&self, exe: &[u8]) -> Result<PathBuf, i64> {
        if exe.contains(&0) {
            return Err(EINVAL);
        }
        let path = PathBuf::from(os_from_bytes(exe)?);
        if !path.is_absolute() {
            return Err(EINVAL);
        }
        match std::fs::canonicalize(&path) {
            Ok(canon) => {
                if self
                    .exec_allow
                    .iter()
                    .any(|a| a.canonical.as_deref() == Some(canon.as_path()))
                {
                    Ok(canon)
                } else {
                    Err(EACCES)
                }
            }
            Err(e) => {
                if self.exec_allow.iter().any(|a| a.literal == path) {
                    Err(errno_of(&e))
                } else {
                    Err(EACCES)
                }
            }
        }
    }

    fn kill_children(&mut self) {
        for (_, c) in std::mem::take(&mut self.children) {
            c.kill_and_reap();
        }
    }

    /// v0.9b diagnostics: the registry's runnable-thread count.
    pub fn sched_runnable(&self) -> usize {
        lock(&self.sched.state).runnable
    }

    /// v0.9b diagnostics: deadlocks declared so far in this program's registry.
    pub fn sched_deadlocks(&self) -> u64 {
        lock(&self.sched.state).deadlocks
    }

    /// A host whose thread was reported finished (`sched_done`) is running again (the root
    /// reused for another run): count it as runnable once more, as a root.
    fn sched_resume(&mut self) {
        if !self.sched_counted {
            lock(&self.sched.state).runnable += 1;
            self.sched_counted = true;
            self.sched_role = SchedRole::Root;
        }
    }

    /// This host's thread finished: it stops being runnable. A `par` branch hands the
    /// count to its waiting parent if it was the group's last (one critical section, so
    /// the count never passes through zero); a task frees its `live_tasks` slot.
    fn sched_finish(&mut self) {
        if !self.sched_counted {
            return;
        }
        self.sched_counted = false;
        let mut s = lock(&self.sched.state);
        s.runnable = s.runnable.saturating_sub(1);
        match self.sched_role {
            SchedRole::Root => {}
            SchedRole::Task => s.live_tasks = s.live_tasks.saturating_sub(1),
            SchedRole::Branch(gid) => {
                if let Some(g) = s.groups.get_mut(&gid) {
                    g.members = g.members.saturating_sub(1);
                    if g.members == 0 {
                        let waiting = g.waiting;
                        s.groups.remove(&gid);
                        if waiting {
                            s.runnable += 1;
                        }
                    }
                }
            }
        }
        let woken = s.declare();
        let run_over = s.run_over_with_timers();
        drop(s);
        notify_released(woken);
        if run_over {
            self.sched.end_of_run();
        }
    }

    /// v0.11 diagnostics: `chan_send_after` timers armed and not yet fired or dropped.
    pub fn pending_timers(&self) -> usize {
        lock(&self.sched.state).timers_pending
    }

    /// The channel behind end `tok` in `ends`, if it is a `Bytes` channel; otherwise `EBADF`
    /// (unknown token or another family).
    fn chan_end_bytes(ends: &BTreeMap<u64, Arc<Chan>>, tok: u64) -> Result<Arc<Chan>, i64> {
        match ends.get(&tok) {
            Some(c) if c.kind == ChanKind::Bytes => Ok(Arc::clone(c)),
            _ => Err(EBADF),
        }
    }

    /// As `chan_end_bytes`, for a v0.11 carrying channel of kind `carry`.
    fn chan_end_carry(
        ends: &BTreeMap<u64, Arc<Chan>>,
        tok: u64,
        carry: Carry,
    ) -> Result<Arc<Chan>, i64> {
        match ends.get(&tok) {
            Some(c) if c.kind == ChanKind::Carry(carry) => Ok(Arc::clone(c)),
            _ => Err(EBADF),
        }
    }

    /// As `chan_end_bytes`, for a v0.13 typed channel over message type `ty`.
    fn chan_end_typed(
        ends: &BTreeMap<u64, Arc<Chan>>,
        tok: u64,
        ty: &Type,
    ) -> Result<Arc<Chan>, i64> {
        match ends.get(&tok) {
            Some(c) if c.kind == ChanKind::Typed(ty.clone()) => Ok(Arc::clone(c)),
            _ => Err(EBADF),
        }
    }

    fn new_chan(&mut self, kind: ChanKind, tx_tok: u64, rx_tok: u64) {
        let id = lock(&self.sched.state).fresh_id();
        let chan = Arc::new(Chan {
            id,
            kind,
            max_msgs: self.chan_max_msgs,
            max_bytes: self.chan_max_bytes,
            state: Mutex::new(ChanState {
                live_tx: 1,
                live_rx: 1,
                ..ChanState::default()
            }),
            cv: Condvar::new(),
            send_cv: Condvar::new(),
        });
        self.txs.insert(tx_tok, Arc::clone(&chan));
        self.rxs.insert(rx_tok, chan);
    }

    /// v0.11: removes the state behind `tok` so it can travel on a `carry` channel: the same
    /// per-token move as `par_fork`. `EBADF` if this host holds no such cap; `EBUSY` for a
    /// `Conn` a live TLS session is using (here, or a busy placeholder for one elsewhere).
    /// On `Err` nothing moved.
    fn take_carried(&mut self, carry: Carry, tok: u64) -> Result<Carried, i64> {
        let bytes_end = |ends: &mut BTreeMap<u64, Arc<Chan>>| match ends.get(&tok) {
            Some(c) if c.kind == ChanKind::Bytes => ends.remove(&tok),
            _ => None,
        };
        let taken = match carry {
            Carry::Conn => {
                if self.conn_busy(tok) {
                    return Err(EBUSY);
                }
                self.conns.remove(&tok).map(Carried::Conn)
            }
            Carry::Listener => self.listeners.remove(&tok).map(Carried::Listener),
            Carry::File => self.open_files.remove(&tok).map(Carried::File),
            Carry::Child => self.children.remove(&tok).map(Carried::Child),
            Carry::Tx => bytes_end(&mut self.txs).map(Carried::Tx),
            Carry::Rx => bytes_end(&mut self.rxs).map(Carried::Rx),
        };
        taken.ok_or(EBADF)
    }

    /// v0.11: a received cap's state, installed under the receiver's new token.
    fn install_carried(&mut self, new_tok: u64, carried: Carried) {
        match carried {
            Carried::Conn(s) => {
                self.conns.insert(new_tok, s);
            }
            Carried::Listener(l) => {
                self.listeners.insert(new_tok, l);
            }
            Carried::File(f) => {
                self.open_files.insert(new_tok, f);
            }
            Carried::Child(c) => {
                self.children.insert(new_tok, c);
            }
            Carried::Tx(c) => {
                self.txs.insert(new_tok, c);
            }
            Carried::Rx(c) => {
                self.rxs.insert(new_tok, c);
            }
        }
    }

    /// v0.13: moves the state behind every cap in `caps` (in field order) so it can travel
    /// on a typed channel. `EINVAL` for a cap not among the six carrying kinds; `EBADF` if
    /// this host holds no such cap. On `Err` nothing moved.
    fn take_typed_caps(
        &mut self,
        caps: &[(ResourceId, u64)],
    ) -> Result<Vec<(ResourceId, Carried)>, i64> {
        let mut out = Vec::with_capacity(caps.len());
        for (res, tok) in caps {
            let carry = res.as_carry().ok_or(EINVAL)?;
            let carried = self.take_carried(carry, *tok)?;
            out.push((res.clone(), carried));
        }
        Ok(out)
    }

    /// v0.13: installs a received typed message's caps under fresh engine tokens, in field
    /// order.
    fn install_typed_caps(
        &mut self,
        carried: Vec<(ResourceId, Carried)>,
        fresh_tok: &mut dyn FnMut() -> u64,
    ) -> Vec<(ResourceId, u64)> {
        let mut out = Vec::with_capacity(carried.len());
        for (res, c) in carried {
            let tok = fresh_tok();
            self.install_carried(tok, c);
            out.push((res, tok));
        }
        out
    }

    /// The value of a received typed message, its caps installed on this host.
    #[allow(clippy::type_complexity)]
    fn open_typed_msg(
        &mut self,
        ty: &Type,
        msg: Msg,
        fresh_tok: &mut dyn FnMut() -> u64,
    ) -> Result<(Value, Vec<(ResourceId, u64)>), i64> {
        let Msg::Typed(msg, carried) = msg else {
            return Err(EBADF);
        };
        let caps = self.install_typed_caps(carried, fresh_tok);
        let val = decode_typed_value(ty, &msg, &caps).map_err(|_| EIO)?;
        Ok((val, caps))
    }

    /// Blocks until a message, end of stream (`EPIPE`) or deadlock (`EDEADLK`). While it
    /// waits this thread is not runnable. A sender (or the last `tx_close`) counts this
    /// receiver runnable before it can `sched_done`, so a queued message or a closed `Tx`
    /// is never mistaken for a deadlock: on waking the receiver consumes a `woken` credit
    /// (a real wake) or re-sleeps unchanged (a spurious wake), and a deadlock declaration
    /// releases it with `EDEADLK` via a `released` marker instead. With a timer pending no
    /// deadlock is declared, so a receiver whose only sender is a timer sleeps until it
    /// fires.
    fn recv_msg(&mut self, chan: Arc<Chan>) -> Result<Msg, i64> {
        self.sched_resume();
        let mut st = lock(&chan.state);
        loop {
            if let Some(m) = st.queue.pop_front() {
                st.bytes -= m.len();
                let waiting = st.send_waiting;
                drop(st);
                chan.wake_senders(&self.sched, waiting);
                return Ok(m);
            }
            if st.live_tx == 0 {
                return Err(EPIPE);
            }
            // About to block: stop being runnable and register (channel -> registry lock
            // order). The channel lock stays held until `cv.wait`, so a sender cannot
            // notify before this receiver is actually asleep.
            let mut s = lock(&self.sched.state);
            s.runnable = s.runnable.saturating_sub(1);
            let key = recv_key(chan.id);
            s.blocked
                .entry(key)
                .or_insert_with(|| Blocked {
                    chan: Arc::clone(&chan),
                    count: 0,
                })
                .count += 1;
            let woken = s.declare();
            if !woken.is_empty() {
                // We declared the deadlock and are among the released: consume our marker.
                s.consume_released(&key);
            }
            drop(s);
            if !woken.is_empty() {
                // Released with everyone else (and counted runnable by `declare`).
                drop(st);
                notify_released(woken);
                return Err(EDEADLK);
            }
            // Sleep. On waking, a release marker means `EDEADLK` (already counted runnable
            // by `declare`); a `woken` credit means a sender or the last close woke us and
            // already counted us runnable (re-check queue/live_tx); neither means a
            // spurious wake (still blocked: sleep again unchanged).
            st.waiting += 1;
            loop {
                st = chan.cv.wait(st).unwrap_or_else(|e| e.into_inner());
                st.waiting -= 1;
                let mut s = lock(&self.sched.state);
                let key = recv_key(chan.id);
                if s.consume_released(&key) {
                    drop(s);
                    return Err(EDEADLK);
                }
                let credited = match s.woken.get_mut(&key) {
                    Some(n) => {
                        *n -= 1;
                        if *n == 0 {
                            s.woken.remove(&key);
                        }
                        true
                    }
                    None => false,
                };
                drop(s);
                if credited {
                    break; // re-check queue / live_tx (we are runnable again)
                }
                // Spurious wake: still blocked and non-runnable, so sleep again with no
                // runnable/blocked change.
                st.waiting += 1;
            }
        }
    }

    /// The root drains failures reported on any host of the program.
    fn collect_task_failures(&mut self) {
        if self.sched_role == SchedRole::Root {
            let mut s = lock(&self.sched.state);
            self.task_failures.append(&mut s.task_failures);
        }
    }

    fn close_chan_ends(&mut self) {
        for (_, c) in std::mem::take(&mut self.txs) {
            c.close_tx(&self.sched);
        }
        for (_, c) in std::mem::take(&mut self.rxs) {
            c.close_rx(&self.sched);
        }
    }

    pub fn with_fs_root(root: impl Into<PathBuf>) -> Self {
        let mut h = Self::new();
        h.fs_root_path = Some(root.into());
        h
    }

    /// Trust an extra CA (PEM file) for `tls_connect`, on top of the Mozilla roots.
    pub fn with_tls_ca_pem(mut self, path: &str) -> Result<Self, String> {
        Arc::make_mut(&mut self.tls_cfg).add_ca_pem_file(path)?;
        Ok(self)
    }

    pub fn with_tls_ca_pem_bytes(mut self, pem: &[u8]) -> Result<Self, String> {
        Arc::make_mut(&mut self.tls_cfg).add_ca_pem(pem)?;
        Ok(self)
    }

    pub fn with_tls_ca_der(mut self, der: Vec<u8>) -> Self {
        Arc::make_mut(&mut self.tls_cfg).add_ca_der(der);
        self
    }

    /// Server identity (chain + key) for `tls_accept`, from PEM files.
    pub fn with_tls_identity_pem(
        mut self,
        cert_path: &str,
        key_path: &str,
    ) -> Result<Self, String> {
        Arc::make_mut(&mut self.tls_cfg).set_identity_pem_files(cert_path, key_path)?;
        Ok(self)
    }

    pub fn with_tls_identity_pem_bytes(mut self, cert: &[u8], key: &[u8]) -> Result<Self, String> {
        Arc::make_mut(&mut self.tls_cfg).set_identity_pem(cert, key)?;
        Ok(self)
    }

    pub fn with_tls_identity_der(mut self, chain: Vec<Vec<u8>>, key_pkcs8: Vec<u8>) -> Self {
        Arc::make_mut(&mut self.tls_cfg).set_identity_der(chain, key_pkcs8);
        self
    }

    fn tls_start(
        &mut self,
        conn_tok: u64,
        new_tok: u64,
        make: impl FnOnce(&TlsConfig) -> Result<TlsSession, i64>,
    ) -> (bool, i64) {
        if !self.conns.contains_key(&conn_tok) {
            return (false, 9);
        }
        if self.conn_busy(conn_tok) {
            return (false, 16);
        }
        let mut sess = match make(&self.tls_cfg) {
            Ok(s) => s,
            Err(e) => return (false, e),
        };
        let conn = self.conns.get_mut(&conn_tok).expect("checked above");
        let shaken = sess.handshake(&mut conn.io());
        match shaken {
            Ok(()) => {
                self.tls_sessions.insert(new_tok, (conn_tok, sess));
                self.tls_busy.insert(conn_tok);
                (true, 0)
            }
            Err(e) => {
                let _ = conn.stream.shutdown(std::net::Shutdown::Both);
                (false, e)
            }
        }
    }

    /// Connects within `scope` and the host's own policy, giving up `timeout_ms` from now however
    /// many addresses `host` has. `port` is already checked. A name lookup counts toward the time
    /// but cannot be cut short.
    fn connect_timed(
        &mut self,
        scope: Option<&NetPolicy>,
        host: &str,
        port: i64,
        timeout_ms: i64,
        new_tok: u64,
    ) -> (bool, i64) {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms as u64);
        let policies = || scope.into_iter().chain(self.root_net_policy.as_ref());
        if !policies().all(|p| p.allows(host, port)) {
            return (false, 13);
        }
        let addrs = match (host, port as u16).to_socket_addrs() {
            Ok(a) => a,
            Err(e) => {
                let errno = binaric_crypto_rt::os_errno::os_errno(&e).unwrap_or(ENOENT);
                return (false, errno);
            }
        };
        let mut err = ENOENT;
        for addr in addrs {
            if !policies().all(|p| p.allows_ip(addr.ip())) {
                err = 13;
                continue;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return (false, ETIMEDOUT);
            }
            match TcpStream::connect_timeout(&addr, left) {
                Ok(stream) => {
                    let _ = stream.set_nodelay(true);
                    self.conns.insert(new_tok, NetConn::new(stream));
                    return (true, 0);
                }
                Err(e) => err = conn_io_errno(&e),
            }
        }
        (false, err)
    }

    /// Shared body of `cap_close` and `cap_close_total`. A `/1` close that fails keeps the
    /// handle (the cap goes back to the caller); a total close always releases it, then
    /// reports. With a live `Tls` on the conn, `conn_close/2` tears the session down without
    /// `close_notify`, answers `EBUSY`, and leaves the `Tls` handle dead: later `tls_read` and
    /// `tls_write` on it answer `EPIPE`, and `tls_close` still consumes it.
    fn close_cap(&mut self, resource: ResourceId, token_id: u64, total: bool) -> (bool, i64) {
        let hooked = self.fail_close_resources.contains(&resource);
        if hooked && !total {
            return (false, 5);
        }
        let mut err = if hooked { 5 } else { 0 };
        match resource {
            ResourceId::FsRoot => {
                self.fs_roots.remove(&token_id);
            }
            ResourceId::File => {
                self.open_files.remove(&token_id);
            }
            ResourceId::NetScoped => {
                self.scoped_policies.remove(&token_id);
            }
            ResourceId::Tls => {
                if let Some((conn_tok, mut sess)) = self.tls_sessions.remove(&token_id) {
                    if let Some(conn) = self.conns.get_mut(&conn_tok) {
                        sess.close(&mut conn.io());
                    }
                    self.tls_busy.remove(&conn_tok);
                } else if self.tls_dead.remove(&token_id) {
                    // The conn was closed under it: nothing is left to notify.
                } else {
                    return (false, 9);
                }
            }
            ResourceId::Conn => {
                if self.conn_busy(token_id) {
                    if !total {
                        return (false, 16);
                    }
                    let dead: Vec<u64> = self
                        .tls_sessions
                        .iter()
                        .filter(|(_, (c, _))| *c == token_id)
                        .map(|(t, _)| *t)
                        .collect();
                    for t in dead {
                        // Dropping the session tears it down with no `close_notify`.
                        self.tls_sessions.remove(&t);
                        self.tls_dead.insert(t);
                    }
                    self.tls_busy.remove(&token_id);
                    if err == 0 {
                        err = 16;
                    }
                }
                self.conns.remove(&token_id);
            }
            ResourceId::Listener => {
                self.listeners.remove(&token_id);
            }
            ResourceId::Child => {
                if let Some(c) = self.children.remove(&token_id) {
                    c.kill_and_reap();
                }
            }
            ResourceId::Key(alg) => {
                let r = if total {
                    self.crypto_vault
                        .destroy_key_total(token_id, alg.wire_param())
                } else {
                    self.crypto_vault.destroy_key(token_id, alg.wire_param())
                };
                if let Err(e) = r {
                    if !total {
                        return (false, e);
                    }
                    if err == 0 {
                        err = e;
                    }
                }
            }
            _ => {}
        }
        (err == 0, err)
    }

    /// Counts of every host-side handle table, so tests can prove a close released its handle.
    pub fn live_handles(&self) -> LiveHandles {
        LiveHandles {
            files: self.open_files.len(),
            fs_roots: self.fs_roots.len(),
            scoped: self.scoped_policies.len(),
            conns: self.conns.len(),
            listeners: self.listeners.len(),
            tls_sessions: self.tls_sessions.len(),
            tls_dead: self.tls_dead.len(),
            keys: self.crypto_vault.key_count(),
            tx_ends: self.txs.len(),
            rx_ends: self.rxs.len(),
        }
    }

    /// The conn is owned by a live TLS session, here or on another host (`par`).
    fn conn_busy(&self, conn_tok: u64) -> bool {
        self.tls_busy.contains(&conn_tok) || self.busy_elsewhere.contains(&conn_tok)
    }

    fn root_path(&self, tok: u64) -> Result<&Path, i64> {
        if let Some(p) = self.fs_roots.get(&tok) {
            Ok(p.as_path())
        } else if let Some(err) = self.root_open_err {
            Err(err)
        } else {
            Err(ENOENT)
        }
    }
}

impl Drop for OsHost {
    fn drop(&mut self) {
        // Ends nobody joined back count as closed, and a thread that never reported its
        // finish stops counting as runnable.
        self.close_chan_ends();
        self.sched_finish();
        self.open_files.clear();
        self.fs_roots.clear();
        self.listeners.clear();
        self.tls_sessions.clear();
        self.conns.clear();
        self.udp_socks.clear();
        self.scoped_policies.clear();
        self.crypto_vault.clear();
        self.kill_children();
    }
}

fn hex_encode_bytes(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// A backend result as `(ok, errno)`; no backend is `ENOSYS`.
fn ui_status(result: Option<Result<(), i64>>) -> (bool, i64) {
    match result {
        Some(Ok(())) => (true, 0),
        Some(Err(e)) => (false, e),
        None => (false, 38),
    }
}

impl OsHost {
    fn ping_allowed_impl(
        &self,
        scope: Option<&NetPolicy>,
        host: &str,
        timeout_ms: i64,
    ) -> (bool, i64, i64) {
        let policies = || scope.into_iter().chain(self.root_net_policy.as_ref());
        if !policies().all(|p| p.allows_host(host)) {
            return (false, 0, 13);
        }
        crate::icmp_ping::ping(host, timeout_ms, |ip| policies().all(|p| p.allows_ip(ip)))
    }
}

impl HostEnv for OsHost {
    fn stdout_write(&mut self, msg: &str) {
        self.lines.push(msg.to_string());
    }

    fn ui_size(&mut self) -> (i64, i64, i64) {
        self.ui.as_mut().map_or((0, 0, 0), |ui| ui.size())
    }

    fn ui_set_title(&mut self, title: &str) -> (bool, i64) {
        ui_status(self.ui.as_mut().map(|ui| ui.set_title(title)))
    }

    fn ui_measure_text(
        &mut self,
        font_id: u16,
        size_px: u16,
        max_w_px: Option<u32>,
        text: &str,
    ) -> (i64, i64) {
        self.ui.as_mut().map_or((0, 0), |ui| {
            ui.measure_text(font_id, size_px, max_w_px, text)
        })
    }

    fn ui_present(&mut self, _frame: &[u8], cmds: Vec<Cmd>) -> (bool, i64) {
        ui_status(self.ui.as_mut().map(|ui| ui.present(cmds)))
    }

    fn ui_poll_event(&mut self, timeout_ms: i64) -> UiEvent {
        self.ui
            .as_mut()
            .map_or(UiEvent::CloseRequested, |ui| ui.poll_event(timeout_ms))
    }

    fn ui_image_stat(&mut self, data: &[u8]) -> crate::ui::ImageStat {
        self.ui
            .as_mut()
            .map_or(crate::ui::stat_fail(38), |ui| ui.image_stat(data))
    }

    fn ui_image_load(&mut self, data: &[u8], max_w: i64, max_h: i64) -> crate::ui::ImageLoad {
        self.ui
            .as_mut()
            .map_or((0, 0, 0, 38), |ui| ui.image_load(data, max_w, max_h))
    }

    fn ui_image_create(&mut self, w: i64, h: i64, rgba: i64) -> crate::ui::ImageCreate {
        self.ui
            .as_mut()
            .map_or((0, 38), |ui| ui.image_create(w, h, rgba))
    }

    fn ui_image_encode_png(&mut self, img_id: i64) -> crate::ui::ImageEncode {
        self.ui
            .as_mut()
            .map_or((false, Vec::new(), 38), |ui| ui.image_encode_png(img_id))
    }

    fn ui_image_free(&mut self, img_id: i64) -> (bool, i64) {
        self.ui
            .as_mut()
            .map_or((false, 38), |ui| ui.image_free(img_id))
    }

    fn ui_image_render(&mut self, img_id: i64, frame: &[u8], cmds: Vec<Cmd>) -> (bool, i64) {
        ui_status(
            self.ui
                .as_mut()
                .map(|ui| ui.image_render(img_id, frame, cmds)),
        )
    }

    fn ui_image_live(&mut self, img_id: u32) -> bool {
        self.ui.as_mut().is_some_and(|ui| ui.image_live(img_id))
    }

    fn ui_font_load(&mut self, data: &[u8], face_index: u32) -> (i64, i64) {
        match self.ui.as_mut().map(|ui| ui.font_load(data, face_index)) {
            Some(Ok(id)) => (i64::from(id), 0),
            Some(Err(err)) => (0, err),
            None => (0, 38),
        }
    }

    fn ui_font_free(&mut self, font_id: i64) -> (bool, i64) {
        ui_status(self.ui.as_mut().map(|ui| ui.font_free(font_id)))
    }

    fn ui_font_metrics(&mut self, font_id: i64, size_px: u16) -> Result<FontMetrics, i64> {
        self.ui
            .as_mut()
            .map_or(Err(38), |ui| ui.font_metrics(font_id, size_px))
    }

    fn ui_measure_text_fx(
        &mut self,
        font_id: u16,
        size_64: u16,
        max_w_px: Option<f32>,
        text: &str,
    ) -> (i64, i64) {
        self.ui.as_mut().map_or((0, 0), |ui| {
            ui.measure_text_fx(font_id, size_64, max_w_px, text)
        })
    }

    fn ui_text_advances(&mut self, font_id: i64, size_64: u16, text: &str) -> Result<Vec<u8>, i64> {
        self.ui
            .as_mut()
            .map_or(Err(38), |ui| ui.text_advances(font_id, size_64, text))
    }

    fn ui_font_line_metrics(&mut self, font_id: i64, size_64: u16) -> Result<FontLineMetrics, i64> {
        self.ui
            .as_mut()
            .map_or(Err(38), |ui| ui.font_line_metrics(font_id, size_64))
    }

    fn ui_set_fullscreen(&mut self, enabled: bool) -> (bool, i64) {
        ui_status(self.ui.as_mut().map(|ui| ui.set_fullscreen(enabled)))
    }

    fn clipboard_get(&mut self) -> (bool, String, i64) {
        match self.clipboard.as_mut() {
            None => (false, String::new(), 38),
            Some(clip) => match clip.get_text() {
                Ok(text) if !text.is_empty() => (true, text, 0),
                Ok(_) => (false, String::new(), 2),
                Err(err) => (false, String::new(), err),
            },
        }
    }

    fn clipboard_set(&mut self, text: &str) -> (bool, i64) {
        match self.clipboard.as_mut() {
            None => (false, 38),
            Some(clip) => match clip.set_text(text) {
                Ok(()) => (true, 0),
                Err(err) => (false, err),
            },
        }
    }

    fn trust_count(&mut self) -> i64 {
        self.trust.as_ref().map(|r| r.len() as i64).unwrap_or(0)
    }

    fn trust_lookup(
        &mut self,
        pubkey_sha256: &[u8; 32],
    ) -> (bool, i64, Vec<u8>, String, String, i64) {
        let Some(ring) = &self.trust else {
            return (false, 0, Vec::new(), String::new(), String::new(), 38);
        };
        match ring.lookup(pubkey_sha256) {
            Some(e) => (
                true,
                i64::from(e.alg),
                e.pubkey.clone(),
                e.label.clone(),
                e.roles_csv(),
                0,
            ),
            None => (false, 0, Vec::new(), String::new(), String::new(), 2),
        }
    }

    fn trust_at(&mut self, index: i64) -> (bool, i64, Vec<u8>, [u8; 32], String, String, i64) {
        let Some(ring) = &self.trust else {
            return (
                false,
                0,
                Vec::new(),
                [0u8; 32],
                String::new(),
                String::new(),
                38,
            );
        };
        match ring.at(index) {
            Some(e) => (
                true,
                i64::from(e.alg),
                e.pubkey.clone(),
                e.pubkey_sha256,
                e.label.clone(),
                e.roles_csv(),
                0,
            ),
            None => (
                false,
                0,
                Vec::new(),
                [0u8; 32],
                String::new(),
                String::new(),
                2,
            ),
        }
    }

    fn gpio_set(&mut self, pin: u16, level: bool) {
        eprintln!(
            "[gpio sim] pin {pin} <- {}",
            if level { "high" } else { "low" }
        );
        self.gpio_levels.insert(pin, level);
    }

    fn gpio_get(&mut self, pin: u16) -> bool {
        self.gpio_levels.get(&pin).copied().unwrap_or(false)
    }

    fn pwm_set(&mut self, ch: u16, freq_hz: i64, duty_bp: i64) -> (bool, i64) {
        let r = self.periph.pwm_set(ch, freq_hz, duty_bp);
        eprintln!("[pwm sim] ch {ch} <- {freq_hz} Hz @ {duty_bp} bp -> {r:?}");
        r
    }

    fn tone_play(
        &mut self,
        out: u16,
        freq_hz: i64,
        duration_ms: i64,
        volume_bp: i64,
    ) -> (bool, i64) {
        let r = self.periph.tone_play(out, freq_hz, duration_ms, volume_bp);
        eprintln!(
            "[audio sim] out {out} <- {freq_hz} Hz for {duration_ms} ms @ {volume_bp} bp -> {r:?}"
        );
        r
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
        let r = self.periph.fill_rect(display, x, y, w, h, rgb565);
        eprintln!("[display sim] panel {display} <- {w}x{h} at ({x}, {y}) #{rgb565:04x} -> {r:?}");
        r
    }

    fn draw_text(
        &mut self,
        display: u16,
        x: i64,
        y: i64,
        text: &str,
        style: binaric_embed::TextStyle,
    ) -> (bool, i64) {
        let r = self.periph.draw_text(display, x, y, text, style);
        eprintln!(
            "[display sim] panel {display} <- text {text:?} at ({x}, {y}) x{} -> {r:?}",
            style.scale
        );
        r
    }

    fn draw_text_px(
        &mut self,
        display: u16,
        x: i64,
        y: i64,
        text: &str,
        style: binaric_embed::FontStyle,
    ) -> (bool, i64) {
        let r = self.periph.draw_text_px(display, x, y, text, style);
        eprintln!(
            "[display sim] panel {display} <- text/2 {text:?} at ({x}, {y}) {}px -> {r:?}",
            style.size_px
        );
        r
    }

    fn file_read(&mut self, dir: u16, name: &str, offset: i64, len: i64) -> (bool, Vec<u8>, i64) {
        let r = self.periph.file_read(dir, name, offset, len);
        eprintln!(
            "[dir sim] dir {dir} read {name} @{offset} len {len} -> ({}, {} B, {})",
            r.0,
            r.1.len(),
            r.2
        );
        r
    }

    fn file_write(&mut self, dir: u16, name: &str, data: &[u8]) -> (bool, i64) {
        let r = self.periph.file_write(dir, name, data);
        eprintln!(
            "[dir sim] dir {dir} write {name} ({} B) -> {r:?}",
            data.len()
        );
        r
    }

    fn touch_read(&mut self, panel: u16) -> (bool, i64, i64, i64, i64) {
        let r = self.periph.touch_read(panel);
        eprintln!(
            "[touch sim] panel {panel} -> count {} at ({}, {})",
            r.1, r.2, r.3
        );
        r
    }

    fn led_write(&mut self, strip: u16, rgb: &[u8]) -> (bool, i64) {
        let r = self.periph.led_write(strip, rgb);
        let hex: String = rgb.iter().map(|b| format!("{b:02x}")).collect();
        eprintln!(
            "[led sim] strip {strip} <- #{hex} ({} px) -> {r:?}",
            rgb.len() / 3
        );
        r
    }

    fn i2c_xfer(
        &mut self,
        bus: u16,
        addr: i64,
        write: &[u8],
        read_len: i64,
    ) -> (bool, Vec<u8>, i64) {
        let r = self.periph.i2c_xfer(bus, addr, write, read_len);
        eprintln!(
            "[i2c sim] bus {bus} addr {addr:#04x} write {} B read {read_len} B -> ok={} err={}",
            write.len(),
            r.0,
            r.2
        );
        r
    }

    fn spi_xfer(&mut self, dev: u16, tx: &[u8]) -> (bool, Vec<u8>, i64) {
        eprintln!("[spi sim] dev {dev} loopback {} B", tx.len());
        self.periph.spi_xfer(dev, tx)
    }

    fn ota_apply(&mut self, payload: &[u8]) -> (bool, i64) {
        let Some(policy) = &self.ota_policy else {
            eprintln!("[ota] REJECT: no device policy configured");
            return (false, crate::device::OTA_ERR_NO_POLICY);
        };
        let report = policy.check_bytes(payload);
        eprintln!(
            "[ota] {}",
            serde_json::to_string(&report).unwrap_or_else(|_| report.status.clone())
        );
        if !report.accepted() {
            return (false, report.code());
        }
        if let Some(path) = &self.ota_stage_path {
            if let Err(e) = std::fs::write(path, payload) {
                eprintln!("[ota] staging to '{}' failed: {e}", path.display());
                return (false, crate::device::OTA_ERR_MALFORMED);
            }
        }
        (true, 0)
    }

    fn kv_get(&mut self, key: &str) -> i64 {
        self.kv.get(key).copied().unwrap_or(0)
    }

    fn kv_put(&mut self, key: &str, val: i64) {
        self.kv.insert(key.to_string(), val);
    }

    fn secret_get(&mut self, key: &str) -> String {
        self.secrets.get(key).cloned().unwrap_or_default()
    }

    fn clock_now_ms(&mut self) -> i64 {
        if let Some(ms) = self.fixed_clock_ms {
            ms
        } else {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        }
    }

    fn mono_now_ns(&mut self) -> i64 {
        // A scripted window (binaric-ui --screenshot) supplies a repeatable clock.
        if let Some(ns) = self.ui.as_mut().and_then(|ui| ui.mono_now_ns()) {
            return ns;
        }
        i64::try_from(self.mono_base.elapsed().as_nanos()).unwrap_or(i64::MAX)
    }

    /// A sleeping thread stays runnable for the deadlock rule: the clock will wake it.
    fn sleep_ms(&mut self, ms: i64) {
        if ms > 0 {
            std::thread::sleep(std::time::Duration::from_millis(ms as u64));
        }
    }

    fn http_respond(&mut self, status: i64, body: &str) {
        self.http_response = Some((status, body.to_string()));
    }

    fn kv_lookup(&mut self, key: &str) -> (bool, i64) {
        match self.kv.get(key).copied() {
            Some(v) => (true, v),
            None => (false, 0),
        }
    }

    fn secret_eq(&mut self, name: &[u8], provided: &[u8]) -> bool {
        let Ok(name_str) = std::str::from_utf8(name) else {
            return false;
        };
        let Some(exp_str) = self.secrets.get(name_str) else {
            return false;
        };
        let exp = exp_str.as_bytes();
        let len = exp.len().max(provided.len());
        let mut diff = (exp.len() != provided.len()) as u8;
        for i in 0..len {
            let a = exp.get(i).copied().unwrap_or(0);
            let b = provided.get(i).copied().unwrap_or(0);
            diff |= a ^ b;
        }
        std::hint::black_box(diff) == 0
    }

    fn stream_write(&mut self, data: &[u8]) -> (bool, i64) {
        let mut out = std::io::stdout().lock();
        match out.write(data) {
            Ok(n) => {
                let _ = out.flush();
                (true, n as i64)
            }
            Err(e) => (false, errno_of(&e)),
        }
    }

    fn stderr_write(&mut self, data: &[u8]) -> (bool, i64) {
        let mut err = std::io::stderr().lock();
        match err.write(data) {
            Ok(n) => {
                let _ = err.flush();
                (true, n as i64)
            }
            Err(e) => (false, errno_of(&e)),
        }
    }

    fn stream_read(&mut self, max_len: i64) -> (bool, Vec<u8>, i64) {
        if max_len < 0 {
            return (false, Vec::new(), 22);
        }
        if self.stdin_watched {
            // A `stdin_watch_t` owns stdin: reading here would steal its input.
            return (false, Vec::new(), EBUSY);
        }
        let avail = self.stdin_buf.len().saturating_sub(self.stdin_pos);
        if avail > 0 || max_len == 0 || !self.inherit_stdin || self.stdin_eof {
            let n = avail.min(max_len as usize);
            let chunk = self.stdin_buf[self.stdin_pos..self.stdin_pos + n].to_vec();
            self.stdin_pos += n;
            return (true, chunk, 0);
        }
        // One read(2)-style call: up to `max_len` (capped) bytes, possibly fewer; an empty
        // successful read is end of input, as with the native `fread` path.
        let mut buf = vec![0u8; (max_len as usize).min(STDIN_READ_CAP)];
        loop {
            let got = match self.stdin_reader.as_mut() {
                Some(r) => r.read(&mut buf),
                None => std::io::stdin().lock().read(&mut buf),
            };
            match got {
                Ok(0) => {
                    self.stdin_eof = true;
                    return (true, Vec::new(), 0);
                }
                Ok(n) => {
                    buf.truncate(n);
                    return (true, buf, 0);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return (false, Vec::new(), errno_of(&e)),
            }
        }
    }

    fn on_root_cap_minted(&mut self, resource: ResourceId, token_id: u64) {
        if resource == ResourceId::FsRoot {
            if let Some(path) = &self.fs_root_path {
                match canonical_root(path) {
                    Ok(canon) => {
                        self.fs_roots.insert(token_id, canon);
                    }
                    Err(e) => {
                        self.root_open_err = Some(e);
                    }
                }
            }
        }
    }

    fn trace_emit(&mut self, rec: TraceRecord) {
        if let Some(path) = &self.trace_out_path {
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
            {
                // One `write_all` per record, so concurrent `par` children appending to the
                // same file interleave whole lines.
                let line = format!(
                    "{{\"subgraph\":\"{}\",\"region\":{},\"node\":{},\"level\":{},\"msg_hex\":\"{}\"}}\n",
                    rec.subgraph.to_hex(),
                    rec.region,
                    rec.node,
                    rec.level,
                    hex_encode_bytes(&rec.msg)
                );
                let _ = f.write_all(line.as_bytes());
            }
        }
        self.traces.push(rec);
    }

    fn cap_close(&mut self, resource: ResourceId, token_id: u64) -> (bool, i64) {
        self.close_cap(resource, token_id, false)
    }

    /// v0.15 `*_close/2`: the handle is released before any error is reported.
    fn cap_close_total(&mut self, resource: ResourceId, token_id: u64) -> (bool, i64) {
        self.close_cap(resource, token_id, true)
    }

    fn fs_open(&mut self, root_tok: u64, path: &[u8], flags: i64, new_tok: u64) -> (bool, i64) {
        let root = match self.root_path(root_tok) {
            Ok(p) => p.to_path_buf(),
            Err(e) => return (false, e),
        };
        if path.is_empty() || path == b"." {
            return (false, EINVAL);
        }
        if (flags & !63) != 0 || (flags & 3) == 0 {
            return (false, EINVAL);
        }
        let can_read = (flags & FS_O_READ) != 0;
        let can_write = (flags & FS_O_WRITE) != 0;
        let excl = (flags & FS_O_EXCL) != 0;
        if excl && !(can_write && (flags & FS_O_CREATE) != 0) {
            return (false, EINVAL);
        }
        let rel = match validate_rel(path) {
            Ok(v) => v,
            Err(e) => return (false, e),
        };
        let target = match resolve_no_symlinks(&root, &rel) {
            Ok(p) => p,
            Err(e) => return (false, e),
        };
        let mut opts = std::fs::OpenOptions::new();
        opts.read(can_read).write(can_write);
        if (flags & FS_O_CREATE) != 0 {
            opts.create(true);
        }
        if (flags & FS_O_TRUNC) != 0 {
            opts.truncate(true);
        }
        if can_write && (flags & FS_O_APPEND) != 0 {
            opts.append(true);
        }
        if excl {
            opts.create_new(true);
        }
        let file = match opts.open(&target) {
            Ok(f) => f,
            // Windows refuses to open a directory at all, with "access denied".
            Err(_) if cfg!(windows) && target.is_dir() => {
                return (false, if excl { EEXIST } else { EISDIR });
            }
            Err(e) => return (false, errno_of(&e)),
        };
        if file.metadata().map(|m| m.is_dir()).unwrap_or(false) {
            return (false, EISDIR);
        }
        self.open_files.insert(new_tok, file);
        (true, 0)
    }

    fn fs_subdir(&mut self, root_tok: u64, path: &[u8], new_tok: u64) -> (bool, i64) {
        let root = match self.root_path(root_tok) {
            Ok(p) => p.to_path_buf(),
            Err(e) => return (false, e),
        };
        let rel = if path.is_empty() {
            ".".to_string()
        } else {
            match validate_rel(path) {
                Ok(v) => v,
                Err(e) => return (false, e),
            }
        };
        let target = match resolve_no_symlinks(&root, &rel) {
            Ok(p) => p,
            Err(e) => return (false, e),
        };
        match std::fs::metadata(&target) {
            Ok(md) if md.is_dir() => {
                self.fs_roots.insert(new_tok, target);
                (true, 0)
            }
            Ok(_) => (false, ENOTDIR),
            Err(e) => (false, errno_of(&e)),
        }
    }

    fn fs_read(&mut self, file_tok: u64, max_len: i64) -> (bool, Vec<u8>, i64) {
        if max_len < 0 {
            return (false, Vec::new(), 22);
        }
        let Some(file) = self.open_files.get_mut(&file_tok) else {
            return (false, Vec::new(), 9);
        };
        let cap = (max_len as usize).min(16 * 1024 * 1024);
        let mut buf = vec![0u8; cap];
        match file.read(&mut buf) {
            Ok(n) => {
                buf.truncate(n);
                (true, buf, 0)
            }
            Err(e) => (false, Vec::new(), errno_of(&e)),
        }
    }

    fn fs_write(&mut self, file_tok: u64, data: &[u8]) -> (bool, i64) {
        let Some(file) = self.open_files.get_mut(&file_tok) else {
            return (false, 9);
        };
        match file.write(data) {
            Ok(n) => (true, n as i64),
            Err(e) => (false, errno_of(&e)),
        }
    }

    fn fs_sync(&mut self, file_tok: u64) -> (bool, i64) {
        let Some(file) = self.open_files.get(&file_tok) else {
            return (false, 9);
        };
        match file.sync_all() {
            Ok(()) => (true, 0),
            Err(e) => (false, errno_of(&e)),
        }
    }

    fn fs_stat(&mut self, root_tok: u64, path: &[u8]) -> (bool, i64, i64, i64) {
        let root = match self.root_path(root_tok) {
            Ok(p) => p.to_path_buf(),
            Err(e) => return (false, 0, 0, e),
        };
        let rel = if path.is_empty() {
            ".".to_string()
        } else {
            match validate_rel(path) {
                Ok(v) => v,
                Err(e) => return (false, 0, 0, e),
            }
        };
        let target = match resolve_no_symlinks(&root, &rel) {
            Ok(p) => p,
            Err(e) => return (false, 0, 0, e),
        };
        match std::fs::metadata(&target) {
            Ok(m) => {
                if m.is_file() {
                    (true, m.len() as i64, 1, 0)
                } else if m.is_dir() {
                    (true, 0, 2, 0)
                } else {
                    (true, 0, 3, 0)
                }
            }
            Err(e) => (false, 0, 0, errno_of(&e)),
        }
    }

    fn fs_stat_v2(&mut self, root_tok: u64, path: &[u8]) -> (bool, i64, i64, i64, i64) {
        let root = match self.root_path(root_tok) {
            Ok(p) => p.to_path_buf(),
            Err(e) => return (false, 0, 0, 0, e),
        };
        let rel = if path.is_empty() {
            ".".to_string()
        } else {
            match validate_rel(path) {
                Ok(v) => v,
                Err(e) => return (false, 0, 0, 0, e),
            }
        };
        let target = match resolve_no_symlinks(&root, &rel) {
            Ok(p) => p,
            Err(e) => return (false, 0, 0, 0, e),
        };
        match std::fs::metadata(&target) {
            Ok(m) => {
                let (size, kind) = if m.is_file() {
                    (m.len() as i64, 1)
                } else if m.is_dir() {
                    (0, 2)
                } else {
                    (0, 3)
                };
                (true, size, kind, mtime_epoch_ms(&m), 0)
            }
            Err(e) => (false, 0, 0, 0, errno_of(&e)),
        }
    }

    fn fs_list(&mut self, root_tok: u64, path: &[u8]) -> (bool, Vec<u8>, i64) {
        let root = match self.root_path(root_tok) {
            Ok(p) => p.to_path_buf(),
            Err(e) => return (false, Vec::new(), e),
        };
        let rel = if path.is_empty() {
            ".".to_string()
        } else {
            match validate_rel(path) {
                Ok(v) => v,
                Err(e) => return (false, Vec::new(), e),
            }
        };
        let target = match resolve_no_symlinks(&root, &rel) {
            Ok(p) => p,
            Err(e) => return (false, Vec::new(), e),
        };
        let mut entries: Vec<Vec<u8>> = Vec::new();
        let rd = match std::fs::read_dir(&target) {
            Ok(rd) => rd,
            Err(e) => return (false, Vec::new(), errno_of(&e)),
        };
        for ent in rd {
            match ent {
                Ok(e) => entries.push(entry_name_bytes(&e.file_name())),
                Err(e) => return (false, Vec::new(), errno_of(&e)),
            }
        }
        (true, encode_framed_entries(&entries), 0)
    }

    fn fs_remove(&mut self, root_tok: u64, path: &[u8]) -> (bool, i64) {
        let root = match self.root_path(root_tok) {
            Ok(p) => p.to_path_buf(),
            Err(e) => return (false, e),
        };
        let (parent_rel, base) = match split_parent_base(path) {
            Ok(v) => v,
            Err(e) => return (false, e),
        };
        let parent = match resolve_no_symlinks(&root, &parent_rel) {
            Ok(p) => p,
            Err(e) => return (false, e),
        };
        let target = parent.join(base.as_str());
        let md = match std::fs::symlink_metadata(&target) {
            Ok(md) => md,
            Err(e) => return (false, errno_of(&e)),
        };
        if md.file_type().is_symlink() {
            return (false, ELOOP);
        }
        let res = if md.is_dir() {
            std::fs::remove_dir(&target)
        } else {
            std::fs::remove_file(&target)
        };
        match res {
            Ok(()) => (true, 0),
            Err(e) => (false, errno_of(&e)),
        }
    }

    fn fs_lock(&mut self, file_tok: u64, mode: i64) -> (bool, i64) {
        if !fs_lock_mode_ok(mode) {
            return (false, EINVAL);
        }
        let Some(file) = self.open_files.get(&file_tok) else {
            return (false, EBADF);
        };
        match lock_file(file, mode) {
            Ok(()) => (true, 0),
            Err(e) => (false, e),
        }
    }

    fn fs_sync_dir(&mut self, root_tok: u64, path: &[u8]) -> (bool, i64) {
        let root = match self.root_path(root_tok) {
            Ok(p) => p.to_path_buf(),
            Err(e) => return (false, e),
        };
        let rel = if path.is_empty() {
            ".".to_string()
        } else {
            match validate_rel(path) {
                Ok(v) => v,
                Err(e) => return (false, e),
            }
        };
        let target = match resolve_no_symlinks(&root, &rel) {
            Ok(p) => p,
            Err(e) => return (false, e),
        };
        match sync_dir(&target) {
            Ok(()) => (true, 0),
            Err(e) => (false, e),
        }
    }

    fn fs_rename(&mut self, root_tok: u64, from: &[u8], to: &[u8]) -> (bool, i64) {
        let root = match self.root_path(root_tok) {
            Ok(p) => p.to_path_buf(),
            Err(e) => return (false, e),
        };
        let (p_from, b_from) = match split_parent_base(from) {
            Ok(v) => v,
            Err(e) => return (false, e),
        };
        let (p_to, b_to) = match split_parent_base(to) {
            Ok(v) => v,
            Err(e) => return (false, e),
        };
        let from_parent = match resolve_no_symlinks(&root, &p_from) {
            Ok(p) => p,
            Err(e) => return (false, e),
        };
        let to_parent = match resolve_no_symlinks(&root, &p_to) {
            Ok(p) => p,
            Err(e) => return (false, e),
        };
        let from_path = from_parent.join(b_from.as_str());
        let to_path = to_parent.join(b_to.as_str());
        match std::fs::symlink_metadata(&from_path) {
            Ok(md) => {
                if md.file_type().is_symlink() {
                    return (false, ELOOP);
                }
            }
            Err(e) => return (false, errno_of(&e)),
        }
        if let Ok(md) = std::fs::symlink_metadata(&to_path) {
            if md.file_type().is_symlink() {
                return (false, ELOOP);
            }
        }
        match std::fs::rename(&from_path, &to_path) {
            Ok(()) => (true, 0),
            Err(e) => (false, errno_of(&e)),
        }
    }

    fn fs_mkdir(&mut self, root_tok: u64, path: &[u8]) -> (bool, i64) {
        let root = match self.root_path(root_tok) {
            Ok(p) => p.to_path_buf(),
            Err(e) => return (false, e),
        };
        let (parent_rel, base) = match split_parent_base(path) {
            Ok(v) => v,
            Err(e) => return (false, e),
        };
        let parent = match resolve_no_symlinks(&root, &parent_rel) {
            Ok(p) => p,
            Err(e) => return (false, e),
        };
        match std::fs::create_dir(parent.join(base.as_str())) {
            Ok(()) => (true, 0),
            Err(e) => (false, errno_of(&e)),
        }
    }

    fn net_resolve(&mut self, _dns_tok: u64, name: &[u8]) -> (bool, Vec<u8>, i64) {
        if name.contains(&0) {
            return (false, Vec::new(), 22);
        }
        let Ok(host) = std::str::from_utf8(name) else {
            return (false, Vec::new(), 22);
        };
        if host.is_empty() {
            return (false, Vec::new(), 22);
        }
        match (host, 0u16).to_socket_addrs() {
            Ok(addrs) => {
                let mut unique = BTreeSet::new();
                for addr in addrs {
                    unique.insert(addr.ip().to_string().into_bytes());
                }
                let entries: Vec<Vec<u8>> = unique.into_iter().collect();
                (true, encode_framed_entries(&entries), 0)
            }
            Err(e) => (false, Vec::new(), errno_of(&e)),
        }
    }

    fn net_connect(&mut self, _net_tok: u64, host: &[u8], port: i64, new_tok: u64) -> (bool, i64) {
        if host.contains(&0) || port < 1 || port > i64::from(u16::MAX) {
            return (false, 22);
        }
        let Ok(host_str) = std::str::from_utf8(host) else {
            return (false, 22);
        };
        if let Some(ref pol) = self.root_net_policy {
            if !pol.allows(host_str, port) {
                return (false, 13);
            }
        }
        match TcpStream::connect((host_str, port as u16)) {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                self.conns.insert(new_tok, NetConn::new(stream));
                (true, 0)
            }
            Err(e) => (false, errno_of(&e)),
        }
    }

    fn net_listen(
        &mut self,
        _net_tok: u64,
        host: &[u8],
        port: i64,
        new_tok: u64,
    ) -> (bool, i64, i64) {
        if host.contains(&0) || port < 0 || port > i64::from(u16::MAX) {
            return (false, 0, 22);
        }
        let Ok(host_str) = std::str::from_utf8(host) else {
            return (false, 0, 22);
        };
        match TcpListener::bind((host_str, port as u16)) {
            Ok(listener) => {
                let bound = listener.local_addr().map_or(port, |a| i64::from(a.port()));
                self.listeners.insert(new_tok, listener);
                (true, bound, 0)
            }
            Err(e) => (false, 0, errno_of(&e)),
        }
    }

    fn net_accept(&mut self, listener_tok: u64, new_tok: u64) -> (bool, i64) {
        let Some(listener) = self.listeners.get(&listener_tok) else {
            return (false, 9);
        };
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nodelay(true);
                self.conns.insert(new_tok, NetConn::new(stream));
                (true, 0)
            }
            Err(e) => (false, errno_of(&e)),
        }
    }

    fn net_restrict(&mut self, _net_tok: u64, policy: &[u8], new_tok: u64) -> (bool, i64) {
        match NetPolicy::parse(policy) {
            Ok(parsed) => {
                self.scoped_policies.insert(new_tok, parsed);
                (true, 0)
            }
            Err(e) => (false, e),
        }
    }

    fn net_scoped_connect(
        &mut self,
        scoped_tok: u64,
        host: &[u8],
        port: i64,
        new_tok: u64,
    ) -> (bool, i64) {
        if host.contains(&0) {
            return (false, 22);
        }
        let Ok(host_str) = std::str::from_utf8(host) else {
            return (false, 22);
        };
        let Some(pol) = self.scoped_policies.get(&scoped_tok) else {
            return (false, 9);
        };
        if !pol.allows(host_str, port) {
            return (false, 13);
        }
        self.net_connect(0, host, port, new_tok)
    }

    fn net_connect_timeout(
        &mut self,
        _net_tok: u64,
        host: &[u8],
        port: i64,
        timeout_ms: i64,
        new_tok: u64,
    ) -> (bool, i64) {
        match check_timed_connect(host, port, timeout_ms) {
            Ok(h) => self.connect_timed(None, h, port, timeout_ms, new_tok),
            Err(e) => (false, e),
        }
    }

    fn net_scoped_connect_timeout(
        &mut self,
        scoped_tok: u64,
        host: &[u8],
        port: i64,
        timeout_ms: i64,
        new_tok: u64,
    ) -> (bool, i64) {
        let h = match check_timed_connect(host, port, timeout_ms) {
            Ok(h) => h,
            Err(e) => return (false, e),
        };
        let Some(scope) = self.scoped_policies.get(&scoped_tok).cloned() else {
            return (false, 9);
        };
        self.connect_timed(Some(&scope), h, port, timeout_ms, new_tok)
    }

    fn net_ping(&mut self, _net_tok: u64, host: &[u8], timeout_ms: i64) -> (bool, i64, i64) {
        match check_ping_args(host, timeout_ms) {
            Ok(h) => self.ping_allowed_impl(None, h, timeout_ms),
            Err(e) => (false, 0, e),
        }
    }

    fn net_scoped_ping(
        &mut self,
        scoped_tok: u64,
        host: &[u8],
        timeout_ms: i64,
    ) -> (bool, i64, i64) {
        let h = match check_ping_args(host, timeout_ms) {
            Ok(h) => h,
            Err(e) => return (false, 0, e),
        };
        let Some(scope) = self.scoped_policies.get(&scoped_tok).cloned() else {
            return (false, 0, 9);
        };
        self.ping_allowed_impl(Some(&scope), h, timeout_ms)
    }

    fn conn_read(&mut self, conn_tok: u64, max_len: i64) -> (bool, Vec<u8>, i64) {
        if max_len < 0 {
            return (false, Vec::new(), 22);
        }
        if self.conn_busy(conn_tok) {
            return (false, Vec::new(), 16);
        }
        let Some(conn) = self.conns.get_mut(&conn_tok) else {
            return (false, Vec::new(), 9);
        };
        let cap = (max_len as usize).min(16 * 1024 * 1024);
        let mut buf = vec![0u8; cap];
        match conn.io().read(&mut buf) {
            Ok(n) => {
                buf.truncate(n);
                (true, buf, 0)
            }
            Err(e) => (false, Vec::new(), conn_io_errno(&e)),
        }
    }

    fn conn_peer_addr(&mut self, conn_tok: u64) -> (bool, Vec<u8>, i64, i64) {
        let Some(conn) = self.conns.get(&conn_tok) else {
            return (false, Vec::new(), 0, 9);
        };
        match conn.stream.peer_addr() {
            Ok(a) => (
                true,
                a.ip().to_string().into_bytes(),
                i64::from(a.port()),
                0,
            ),
            Err(e) => (false, Vec::new(), 0, errno_of(&e)),
        }
    }

    /// Allowed while a TLS session is live on `conn_tok` so callers can adjust idle/request
    /// timeouts mid-session. Validates both bounds atomically before mutating socket options.
    fn conn_set_timeouts(&mut self, conn_tok: u64, read_ms: i64, write_ms: i64) -> (bool, i64) {
        if !(0..=MAX_CONN_TIMEOUT_MS).contains(&read_ms)
            || !(0..=MAX_CONN_TIMEOUT_MS).contains(&write_ms)
        {
            return (false, EINVAL);
        }
        let Some(NetConn { stream, .. }) = self.conns.get(&conn_tok) else {
            return (false, 9);
        };
        let to_dur = |ms: i64| {
            if ms == 0 {
                None
            } else {
                Some(Duration::from_millis(ms as u64))
            }
        };
        let prev_read = stream.read_timeout().ok().flatten();
        if let Err(e) = stream.set_read_timeout(to_dur(read_ms)) {
            return (false, errno_of(&e));
        }
        if let Err(e) = stream.set_write_timeout(to_dur(write_ms)) {
            let _ = stream.set_read_timeout(prev_read);
            return (false, errno_of(&e));
        }
        (true, 0)
    }

    /// Allowed while a TLS session is live on `conn_tok`, like `conn_set_timeouts`.
    fn conn_set_deadline(&mut self, conn_tok: u64, ms: i64) -> (bool, i64) {
        if !(0..=MAX_CONN_TIMEOUT_MS).contains(&ms) {
            return (false, EINVAL);
        }
        let Some(conn) = self.conns.get_mut(&conn_tok) else {
            return (false, 9);
        };
        conn.deadline = (ms != 0).then(|| Instant::now() + Duration::from_millis(ms as u64));
        (true, 0)
    }

    fn conn_shutdown(&mut self, conn_tok: u64, how: i64) -> (bool, i64) {
        let how = match how {
            CONN_SHUT_RD => Shutdown::Read,
            CONN_SHUT_WR => Shutdown::Write,
            CONN_SHUT_RDWR => Shutdown::Both,
            _ => return (false, EINVAL),
        };
        if self.conn_busy(conn_tok) {
            return (false, EBUSY);
        }
        let Some(conn) = self.conns.get(&conn_tok) else {
            return (false, EBADF);
        };
        match conn.stream.shutdown(how) {
            Ok(()) => (true, 0),
            Err(e) => (false, errno_of(&e)),
        }
    }

    fn conn_write(&mut self, conn_tok: u64, data: &[u8]) -> (bool, i64) {
        if self.conn_busy(conn_tok) {
            return (false, 16);
        }
        let Some(conn) = self.conns.get_mut(&conn_tok) else {
            return (false, 9);
        };
        let mut io = conn.io();
        match io.write(data) {
            // The kernel took part of it before the deadline cut the call off.
            Ok(n) if n < data.len() && io.expired() => (false, ETIMEDOUT),
            Ok(n) => (true, n as i64),
            Err(e) => (false, conn_io_errno(&e)),
        }
    }

    fn tls_connect(&mut self, conn_tok: u64, server_name: &[u8], new_tok: u64) -> (bool, i64) {
        self.tls_start(conn_tok, new_tok, |cfg| {
            let cc = cfg.client_config().map_err(|_| 71)?;
            TlsSession::client(&cc, server_name)
        })
    }

    fn tls_accept(&mut self, conn_tok: u64, new_tok: u64) -> (bool, i64) {
        if !self.tls_cfg.has_identity() {
            return (false, 2);
        }
        self.tls_start(conn_tok, new_tok, |cfg| {
            let sc = cfg.server_config().map_err(|_| 71)?;
            TlsSession::server(&sc)
        })
    }

    fn tls_accept_with_key(
        &mut self,
        conn_tok: u64,
        key_tok: u64,
        chain_pem: &[u8],
        new_tok: u64,
    ) -> (bool, i64) {
        // A Conn error (EBADF / EBUSY) wins over key and PEM errors, as for `tls_accept`.
        if !self.conns.contains_key(&conn_tok) {
            return (false, 9);
        }
        if self.conn_busy(conn_tok) {
            return (false, 16);
        }
        let signer = match self.crypto_vault.ecdsa_p384_signer(key_tok) {
            Ok((_, s)) => s,
            Err(e) => return (false, e),
        };
        let ident = match binaric_crypto_rt::tls::SealedP384Identity::new(chain_pem, signer) {
            Ok(i) => i,
            Err(e) => return (false, e),
        };
        // The signing handle is revoked as soon as the handshake ends, success or not: the
        // session then keeps no reference that could outlive the key (TLS 1.3 servers sign
        // only `CertificateVerify`).
        let r = self.tls_start(conn_tok, new_tok, |_| TlsSession::server(ident.config()));
        ident.revoke();
        r
    }

    fn tls_read(&mut self, tls_tok: u64, max_len: i64) -> (bool, Vec<u8>, i64) {
        if max_len < 0 {
            return (false, Vec::new(), 22);
        }
        if self.tls_dead.contains(&tls_tok) {
            return (false, Vec::new(), 32);
        }
        let Some((conn_tok, sess)) = self.tls_sessions.get_mut(&tls_tok) else {
            return (false, Vec::new(), 9);
        };
        let Some(conn) = self.conns.get_mut(conn_tok) else {
            return (false, Vec::new(), 9);
        };
        let cap = (max_len as usize).min(16 * 1024 * 1024);
        match sess.read_by(&mut conn.stream, conn.deadline, cap) {
            Ok(b) => (true, b, 0),
            Err(e) => (false, Vec::new(), e),
        }
    }

    fn tls_write(&mut self, tls_tok: u64, data: &[u8]) -> (bool, i64) {
        if self.tls_dead.contains(&tls_tok) {
            return (false, 32);
        }
        let Some((conn_tok, sess)) = self.tls_sessions.get_mut(&tls_tok) else {
            return (false, 9);
        };
        let Some(conn) = self.conns.get_mut(conn_tok) else {
            return (false, 9);
        };
        match sess.write_by(&mut conn.stream, conn.deadline, data) {
            Ok(n) => (true, n as i64),
            Err(e) => (false, e),
        }
    }

    fn udp_send(&mut self, net_tok: u64, host: &[u8], port: i64, data: &[u8]) -> (bool, i64) {
        if host.contains(&0) || port < 1 || port > i64::from(u16::MAX) {
            return (false, 22);
        }
        let Ok(host_str) = std::str::from_utf8(host) else {
            return (false, 22);
        };
        if let Some(ref pol) = self.root_net_policy {
            if !pol.allows(host_str, port) {
                return (false, 13);
            }
        }
        if let std::collections::btree_map::Entry::Vacant(e) = self.udp_socks.entry(net_tok) {
            let bind_addr = if host_str.contains(':') {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            match bind_udp(bind_addr) {
                Ok(s) => {
                    e.insert(s);
                }
                Err(e) => return (false, errno_of(&e)),
            }
        }
        let sock = &self.udp_socks[&net_tok];
        match sock.send_to(data, (host_str, port as u16)) {
            Ok(n) => (true, n as i64),
            Err(e) => (false, errno_of(&e)),
        }
    }

    fn udp_recv(
        &mut self,
        net_tok: u64,
        bind_host: &[u8],
        bind_port: i64,
        max_len: i64,
        timeout_ms: i64,
    ) -> (bool, Vec<u8>, Vec<u8>, i64, i64) {
        if bind_host.contains(&0) || bind_port < 0 || bind_port > i64::from(u16::MAX) || max_len < 0
        {
            return (false, Vec::new(), Vec::new(), 0, 22);
        }
        let Ok(host_str) = std::str::from_utf8(bind_host) else {
            return (false, Vec::new(), Vec::new(), 0, 22);
        };
        let owned_sock;
        let sock = if bind_port == 0 {
            if let Some(existing) = self.udp_socks.get(&net_tok) {
                existing
            } else {
                match bind_udp((host_str, 0u16)) {
                    Ok(s) => {
                        self.udp_socks.insert(net_tok, s);
                        &self.udp_socks[&net_tok]
                    }
                    Err(e) => return (false, Vec::new(), Vec::new(), 0, errno_of(&e)),
                }
            }
        } else {
            match bind_udp((host_str, bind_port as u16)) {
                Ok(s) => {
                    owned_sock = s;
                    &owned_sock
                }
                Err(e) => return (false, Vec::new(), Vec::new(), 0, errno_of(&e)),
            }
        };
        if timeout_ms == 0 {
            let _ = sock.set_nonblocking(true);
        } else {
            let _ = sock.set_nonblocking(false);
            if timeout_ms > 0 {
                let _ = sock.set_read_timeout(Some(Duration::from_millis(timeout_ms as u64)));
            } else {
                let _ = sock.set_read_timeout(None);
            }
        }
        let cap = (max_len as usize).min(65536);
        // Windows fails a receive into a short buffer instead of cutting the datagram.
        let mut buf = vec![0u8; if cfg!(windows) { 65536 } else { cap }];
        match sock.recv_from(&mut buf) {
            Ok((n, peer)) => {
                buf.truncate(n.min(cap));
                (
                    true,
                    buf,
                    peer.ip().to_string().into_bytes(),
                    i64::from(peer.port()),
                    0,
                )
            }
            Err(e) if cfg!(windows) && e.kind() == std::io::ErrorKind::TimedOut => {
                (false, Vec::new(), Vec::new(), 0, EAGAIN)
            }
            Err(e) => (false, Vec::new(), Vec::new(), 0, errno_of(&e)),
        }
    }

    fn crypto_random_bytes(&mut self, _rng_tok: u64, len: i64) -> (bool, Vec<u8>, i64) {
        match self.crypto_vault.random_bytes(len) {
            Ok(b) => (true, b, 0),
            Err(e) => (false, Vec::new(), e),
        }
    }

    fn crypto_sha256(&mut self, data: &[u8]) -> Vec<u8> {
        self.crypto_vault.sha256(data)
    }

    fn crypto_keygen_mldsa87(&mut self, _rng_tok: u64, new_tok: u64) -> (bool, Vec<u8>, i64) {
        match self.crypto_vault.keygen_mldsa87(new_tok) {
            Ok(pk) => (true, pk, 0),
            Err(e) => (false, Vec::new(), e),
        }
    }

    fn crypto_sign_mldsa87(&mut self, key_tok: u64, msg: &[u8]) -> (bool, Vec<u8>, i64) {
        match self.crypto_vault.sign_mldsa87(key_tok, msg) {
            Ok(sig) => (true, sig, 0),
            Err(e) => (false, Vec::new(), e),
        }
    }

    fn crypto_sign_mldsa87_ctx(
        &mut self,
        key_tok: u64,
        msg: &[u8],
        ctx: &[u8],
    ) -> (bool, Vec<u8>, i64) {
        match self.crypto_vault.sign_mldsa87_ctx(key_tok, msg, ctx) {
            Ok(sig) => (true, sig, 0),
            Err(e) => (false, Vec::new(), e),
        }
    }

    fn crypto_verify_mldsa87(&mut self, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        self.crypto_vault.verify_mldsa87(pk, msg, sig)
    }

    fn crypto_keygen_ed25519(&mut self, _rng_tok: u64, new_tok: u64) -> (bool, Vec<u8>, i64) {
        match self.crypto_vault.keygen_ed25519(new_tok) {
            Ok(pk) => (true, pk, 0),
            Err(e) => (false, Vec::new(), e),
        }
    }

    fn crypto_sign_ed25519(&mut self, key_tok: u64, msg: &[u8]) -> (bool, Vec<u8>, i64) {
        match self.crypto_vault.sign_ed25519(key_tok, msg) {
            Ok(sig) => (true, sig, 0),
            Err(e) => (false, Vec::new(), e),
        }
    }

    fn crypto_verify_ed25519(&mut self, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        self.crypto_vault.verify_ed25519(pk, msg, sig)
    }

    fn crypto_keygen_aes256gcm(&mut self, _rng_tok: u64, new_tok: u64) -> (bool, i64) {
        match self.crypto_vault.keygen_aes256gcm(new_tok) {
            Ok(()) => (true, 0),
            Err(e) => (false, e),
        }
    }

    fn crypto_aead_seal(
        &mut self,
        key_tok: u64,
        nonce_tok: u64,
        aad: &[u8],
        pt: &[u8],
    ) -> (bool, Vec<u8>, i64) {
        match self.crypto_vault.aead_seal(key_tok, nonce_tok, aad, pt) {
            Ok(ct) => (true, ct, 0),
            Err(e) => (false, Vec::new(), e),
        }
    }

    fn crypto_aead_open(
        &mut self,
        key_tok: u64,
        aad: &[u8],
        sealed: &[u8],
    ) -> (bool, Vec<u8>, i64) {
        match self.crypto_vault.aead_open(key_tok, aad, sealed) {
            Ok(pt) => (true, pt, 0),
            Err(e) => (false, Vec::new(), e),
        }
    }

    fn crypto_keygen_hmac_sha256(&mut self, _rng_tok: u64, new_tok: u64) -> (bool, i64) {
        match self.crypto_vault.keygen_hmac_sha256(new_tok) {
            Ok(()) => (true, 0),
            Err(e) => (false, e),
        }
    }

    fn crypto_hmac_sha256_sign(&mut self, key_tok: u64, msg: &[u8]) -> (bool, Vec<u8>, i64) {
        match self.crypto_vault.hmac_sha256_sign(key_tok, msg) {
            Ok(tag) => (true, tag, 0),
            Err(e) => (false, Vec::new(), e),
        }
    }

    fn crypto_hmac_sha256_verify(&mut self, key_tok: u64, msg: &[u8], tag: &[u8]) -> bool {
        self.crypto_vault.hmac_sha256_verify(key_tok, msg, tag)
    }

    fn crypto_sha384(&mut self, data: &[u8]) -> Vec<u8> {
        self.crypto_vault.sha384(data)
    }

    fn crypto_sha512(&mut self, data: &[u8]) -> Vec<u8> {
        self.crypto_vault.sha512(data)
    }

    fn crypto_keygen_hmac_sha384(&mut self, _rng_tok: u64, new_tok: u64) -> (bool, i64) {
        crate::interp::host_unit(self.crypto_vault.keygen_hmac_sha384(new_tok))
    }

    fn crypto_hmac_sha384_sign(&mut self, key_tok: u64, msg: &[u8]) -> (bool, Vec<u8>, i64) {
        match self.crypto_vault.hmac_sha384_sign(key_tok, msg) {
            Ok(tag) => (true, tag, 0),
            Err(e) => (false, Vec::new(), e),
        }
    }

    fn crypto_hmac_sha384_verify(&mut self, key_tok: u64, msg: &[u8], tag: &[u8]) -> bool {
        self.crypto_vault.hmac_sha384_verify(key_tok, msg, tag)
    }

    fn crypto_keygen_hmac_sha512(&mut self, _rng_tok: u64, new_tok: u64) -> (bool, i64) {
        crate::interp::host_unit(self.crypto_vault.keygen_hmac_sha512(new_tok))
    }

    fn crypto_hmac_sha512_sign(&mut self, key_tok: u64, msg: &[u8]) -> (bool, Vec<u8>, i64) {
        match self.crypto_vault.hmac_sha512_sign(key_tok, msg) {
            Ok(tag) => (true, tag, 0),
            Err(e) => (false, Vec::new(), e),
        }
    }

    fn crypto_hmac_sha512_verify(&mut self, key_tok: u64, msg: &[u8], tag: &[u8]) -> bool {
        self.crypto_vault.hmac_sha512_verify(key_tok, msg, tag)
    }

    fn crypto_keygen_mlkem1024(&mut self, _rng_tok: u64, new_tok: u64) -> (bool, Vec<u8>, i64) {
        match self.crypto_vault.keygen_mlkem1024(new_tok) {
            Ok(ek) => (true, ek, 0),
            Err(e) => (false, Vec::new(), e),
        }
    }

    fn crypto_mlkem1024_encap(
        &mut self,
        _rng_tok: u64,
        new_tok: u64,
        ek: &[u8],
    ) -> (bool, Vec<u8>, i64) {
        match self.crypto_vault.mlkem1024_encap(new_tok, ek) {
            Ok(ct) => (true, ct, 0),
            Err(e) => (false, Vec::new(), e),
        }
    }

    fn crypto_mlkem1024_decap(&mut self, key_tok: u64, new_tok: u64, ct: &[u8]) -> (bool, i64) {
        crate::interp::host_unit(self.crypto_vault.mlkem1024_decap(key_tok, new_tok, ct))
    }

    fn crypto_hkdf_derive(
        &mut self,
        kind: u8,
        src_tok: u64,
        new_tok: u64,
        salt: &[u8],
        info: &[u8],
    ) -> (bool, i64) {
        use crate::interp::{
            HKDF_SHA384_AES256GCM, HKDF_SHA384_HMAC_SHA384, HKDF_SHA384_KDF_SECRET,
            HKDF_SHA512_HMAC_SHA512,
        };
        let v = &mut self.crypto_vault;
        crate::interp::host_unit(match kind {
            HKDF_SHA384_AES256GCM => v.hkdf_sha384_derive_aes256gcm(src_tok, new_tok, salt, info),
            HKDF_SHA384_HMAC_SHA384 => {
                v.hkdf_sha384_derive_hmac_sha384(src_tok, new_tok, salt, info)
            }
            HKDF_SHA512_HMAC_SHA512 => {
                v.hkdf_sha512_derive_hmac_sha512(src_tok, new_tok, salt, info)
            }
            HKDF_SHA384_KDF_SECRET => v.hkdf_sha384_derive_kdf_secret(src_tok, new_tok, salt, info),
            _ => Err(22),
        })
    }

    fn crypto_keygen_ecdsa_p384(&mut self, _rng_tok: u64, new_tok: u64) -> (bool, Vec<u8>, i64) {
        match self.crypto_vault.keygen_ecdsa_p384(new_tok) {
            Ok(pk) => (true, pk, 0),
            Err(e) => (false, Vec::new(), e),
        }
    }

    fn crypto_sign_ecdsa_p384(&mut self, key_tok: u64, msg: &[u8]) -> (bool, Vec<u8>, i64) {
        match self.crypto_vault.sign_ecdsa_p384(key_tok, msg) {
            Ok(sig) => (true, sig, 0),
            Err(e) => (false, Vec::new(), e),
        }
    }

    fn crypto_key_open(
        &mut self,
        _store_tok: u64,
        new_tok: u64,
        alg: crate::ir::KeyAlg,
        slot: &str,
    ) -> (bool, Vec<u8>, i64) {
        match self.crypto_vault.key_open(new_tok, alg.wire_param(), slot) {
            Ok(pk) => (true, pk, 0),
            Err(e) => (false, Vec::new(), e),
        }
    }

    fn crypto_key_release(&mut self, alg: crate::ir::KeyAlg, tok: u64) -> (bool, i64) {
        crate::interp::host_unit(self.crypto_vault.release_key(tok, alg.wire_param()))
    }

    // ---- v0.9b channels and tasks ---------------------------------------------------

    fn chan_new(&mut self, _sched_tok: u64, tx_tok: u64, rx_tok: u64) -> Result<(), i64> {
        self.new_chan(ChanKind::Bytes, tx_tok, rx_tok);
        Ok(())
    }

    fn tx_dup(&mut self, tx_tok: u64, new_tok: u64) -> Result<(), i64> {
        let chan = Self::chan_end_bytes(&self.txs, tx_tok)?;
        lock(&chan.state).live_tx += 1;
        self.txs.insert(new_tok, chan);
        Ok(())
    }

    fn rx_dup(&mut self, rx_tok: u64, new_tok: u64) -> Result<(), i64> {
        let chan = Self::chan_end_bytes(&self.rxs, rx_tok)?;
        lock(&chan.state).live_rx += 1;
        self.rxs.insert(new_tok, chan);
        Ok(())
    }

    fn chan_send(&mut self, tx_tok: u64, msg: &[u8]) -> Result<(), i64> {
        let chan = Self::chan_end_bytes(&self.txs, tx_tok)?;
        chan.send(&self.sched, msg, || Ok(None))
    }

    fn chan_send_wait(&mut self, tx_tok: u64, msg: &[u8]) -> Result<(), i64> {
        self.sched_resume();
        let chan = Self::chan_end_bytes(&self.txs, tx_tok)?;
        Chan::send_wait(&chan, &self.sched, msg, || Ok(None))
    }

    fn chan_recv(&mut self, rx_tok: u64) -> Result<Vec<u8>, i64> {
        let chan = Self::chan_end_bytes(&self.rxs, rx_tok)?;
        match self.recv_msg(chan)? {
            Msg::Plain(msg, None) => Ok(msg),
            _ => Err(EBADF),
        }
    }

    fn chan_try_recv(&mut self, rx_tok: u64) -> Result<Vec<u8>, i64> {
        match Self::chan_end_bytes(&self.rxs, rx_tok)?.try_recv(&self.sched)? {
            Msg::Plain(msg, None) => Ok(msg),
            _ => Err(EBADF),
        }
    }

    fn tx_close(&mut self, tx_tok: u64) -> Result<(), i64> {
        Self::chan_end_bytes(&self.txs, tx_tok)?;
        let chan = self.txs.remove(&tx_tok).expect("checked above");
        chan.close_tx(&self.sched);
        Ok(())
    }

    fn rx_close(&mut self, rx_tok: u64) -> Result<(), i64> {
        Self::chan_end_bytes(&self.rxs, rx_tok)?;
        let chan = self.rxs.remove(&rx_tok).expect("checked above");
        chan.close_rx(&self.sched);
        Ok(())
    }

    /// Admits a task under `task_limit` and reserves its slot. The engine calls this
    /// immediately before the task's `par_fork` on the same host, which consumes the
    /// admission and marks the child a task. A `par_fork` that refuses (`None`) releases
    /// the slot; admitting again before the fork reuses the same reservation.
    fn spawn_allowed(&mut self) -> Result<(), i64> {
        if self.next_fork_is_task {
            return Ok(());
        }
        let mut s = lock(&self.sched.state);
        if s.live_tasks >= self.task_limit {
            return Err(EAGAIN);
        }
        s.live_tasks += 1;
        self.next_fork_is_task = true;
        Ok(())
    }

    /// Closes the join group `par_fork` has been filling. If any of its branches is still
    /// running this thread stops being runnable until the last one's `sched_done`.
    fn sched_wait(&mut self, forked: usize) {
        self.sched_resume();
        let Some(gid) = self.open_group.take() else {
            return;
        };
        let mut s = lock(&self.sched.state);
        match s.groups.get_mut(&gid) {
            Some(g) if forked > 0 && g.members > 0 => {
                g.waiting = true;
                s.runnable = s.runnable.saturating_sub(1);
            }
            _ => {
                s.groups.remove(&gid);
                return;
            }
        }
        let woken = s.declare();
        drop(s);
        notify_released(woken);
    }

    fn sched_done(&mut self) {
        self.sched_finish();
    }

    fn task_failed(&mut self, seq: u64, message: &str) {
        eprintln!("binaric: task {seq} failed: {message}");
        lock(&self.sched.state)
            .task_failures
            .push((seq, message.to_string()));
        self.collect_task_failures();
    }

    // v0.18 program arguments.

    /// Root cap: like `env_get`, the `Args` token is not checked beyond liveness; authority
    /// is the read-only snapshot the host was built with.
    fn args_count(&mut self, _args_tok: u64) -> i64 {
        i64::try_from(self.args_snapshot.len()).unwrap_or(i64::MAX)
    }

    fn args_get(&mut self, _args_tok: u64, idx: i64) -> Option<Vec<u8>> {
        if idx < 0 {
            return None;
        }
        self.args_snapshot.get(idx as usize).cloned()
    }

    fn exit_set(&mut self, _exit_tok: u64, code: i64) -> Result<(), i64> {
        self.exit_code
            .store(check_exit_code(code)?, Ordering::SeqCst);
        Ok(())
    }

    fn exit_code(&self) -> u8 {
        self.exit_code.load(Ordering::SeqCst)
    }

    // v0.10 environment and processes.

    /// Root cap: like `net_connect`, the `Env` token is not checked; authority is the
    /// allowlist the host was built with.
    fn env_get(&mut self, _env_tok: u64, name: &[u8]) -> Option<Vec<u8>> {
        self.env_snapshot.get(name).cloned()
    }

    fn proc_spawn(
        &mut self,
        _proc_tok: u64,
        child_tok: u64,
        exe: &[u8],
        argv: &[u8],
        env: &[u8],
    ) -> Result<(), i64> {
        let (argv, env) = crate::interp::parse_spawn_args(argv, env)?;
        let exe_path = self.exec_resolve(exe)?;
        let mut cmd = std::process::Command::new(&exe_path);
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // argv[0] is `exe` as the program wrote it, not its canonical form.
            cmd.arg0(os_from_bytes(exe)?);
        }
        for a in &argv {
            cmd.arg(os_from_bytes(a)?);
        }
        cmd.env_clear();
        for e in &env {
            let eq = e.iter().position(|&b| b == b'=').ok_or(EINVAL)?;
            cmd.env(os_from_bytes(&e[..eq])?, os_from_bytes(&e[eq + 1..])?);
        }
        // Without it Winsock and the system crypto fail to load in the child. It names a fixed
        // system folder, so it carries nothing the program could not already know.
        #[cfg(windows)]
        if !env
            .iter()
            .any(|e| e.len() > 10 && e[..11].eq_ignore_ascii_case(b"SystemRoot="))
        {
            if let Some(root) = std::env::var_os("SystemRoot") {
                cmd.env("SystemRoot", root);
            }
        }
        if let Some(dir) = &self.exec_cwd {
            cmd.current_dir(dir);
        }
        cmd.stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::inherit());
        let mut child = cmd.spawn().map_err(|e| errno_of(&e))?;
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().expect("stdout is piped");
        let drain = Arc::new(Drain::default());
        let d2 = Arc::clone(&drain);
        let spawned = std::thread::Builder::new()
            .name("binaric-child-stdout".to_string())
            .spawn(move || drain_stdout(stdout, d2));
        if let Err(e) = spawned {
            let err = errno_of(&e);
            let _ = child.kill();
            let _ = child.wait();
            return Err(if err == EINVAL { EAGAIN } else { err });
        }
        self.children.insert(
            child_tok,
            ChildProc {
                child,
                stdin,
                drain,
            },
        );
        Ok(())
    }

    fn child_write(&mut self, child_tok: u64, data: &[u8]) -> Result<i64, i64> {
        let c = self.children.get_mut(&child_tok).ok_or(EBADF)?;
        let Some(stdin) = c.stdin.as_mut() else {
            return Err(EPIPE);
        };
        // A pipe `write` may return fewer bytes than asked (a signal can interrupt it after
        // partial progress); keep going until everything is written, so a short write is
        // never reported as the full count.
        let mut written = 0usize;
        while written < data.len() {
            match stdin.write(&data[written..]) {
                Ok(0) => return Err(EPIPE),
                Ok(n) => written += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(errno_of(&e)),
            }
        }
        Ok(written as i64)
    }

    /// Closing an already-closed stdin is a no-op success.
    fn child_close_stdin(&mut self, child_tok: u64) -> Result<(), i64> {
        let c = self.children.get_mut(&child_tok).ok_or(EBADF)?;
        c.stdin = None;
        Ok(())
    }

    /// As `conn_read`: `max < 0` is `EINVAL`, `max == 0` returns empty at once, and at
    /// most 16 MiB come back per call.
    fn child_read(&mut self, child_tok: u64, max_len: i64) -> Result<Vec<u8>, i64> {
        let c = self.children.get(&child_tok).ok_or(EBADF)?;
        if max_len < 0 {
            return Err(EINVAL);
        }
        if max_len == 0 {
            return Ok(Vec::new());
        }
        let max = (max_len as usize).min(CHILD_READ_MAX);
        let drain = Arc::clone(&c.drain);
        let mut st = lock(&drain.st);
        while st.buf.is_empty() && !st.eof {
            st = drain.cv.wait(st).unwrap_or_else(|e| e.into_inner());
        }
        if st.buf.is_empty() {
            return match st.err {
                Some(e) => Err(e),
                None => Ok(Vec::new()),
            };
        }
        let n = st.buf.len().min(max);
        let out: Vec<u8> = st.buf.drain(..n).collect();
        drop(st);
        // The drain thread may be waiting for room.
        drain.cv.notify_all();
        Ok(out)
    }

    /// `SIGKILL`; a child that already exited (not yet waited) is `Ok`.
    fn child_kill(&mut self, child_tok: u64) -> Result<(), i64> {
        let c = self.children.get_mut(&child_tok).ok_or(EBADF)?;
        match kill_child(&mut c.child) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => Ok(()),
            Err(e) => Err(errno_of(&e)),
        }
    }

    /// Closes stdin (a child waiting on input would never exit otherwise), waits, and
    /// drops the token. Unread stdout is discarded, and output the child still prints
    /// while being waited for is drained and dropped, so it cannot block on a full pipe.
    /// The drain thread is detached, since a grandchild may keep the pipe open past the
    /// child's exit.
    fn child_wait(&mut self, child_tok: u64) -> Result<i64, i64> {
        let c = self.children.get_mut(&child_tok).ok_or(EBADF)?;
        c.stdin = None;
        c.drain.discard();
        let status = loop {
            match c.child.wait() {
                Ok(st) => break st,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(errno_of(&e)),
            }
        };
        let c = self.children.remove(&child_tok).expect("present above");
        c.drain.abandon();
        Ok(exit_status_code(status))
    }

    // ---- v0.11 carrying channels and timers --------------------------------------------
    //
    // A carrying channel is a `Chan` with `carry` set; its ends live in `txs`/`rxs` beside
    // the `Bytes` ones (so `par_fork`, `par_join`, `reclaim` and drop move and close them the
    // same way), and every contract checks the end's kind (`EBADF` otherwise).

    fn chan_new_carry(
        &mut self,
        carry: Carry,
        _sched_tok: u64,
        tx_tok: u64,
        rx_tok: u64,
    ) -> Result<(), i64> {
        self.new_chan(ChanKind::Carry(carry), tx_tok, rx_tok);
        Ok(())
    }

    fn tx_dup_carry(&mut self, carry: Carry, tx_tok: u64, new_tok: u64) -> Result<(), i64> {
        let chan = Self::chan_end_carry(&self.txs, tx_tok, carry)?;
        lock(&chan.state).live_tx += 1;
        self.txs.insert(new_tok, chan);
        Ok(())
    }

    fn rx_dup_carry(&mut self, carry: Carry, rx_tok: u64, new_tok: u64) -> Result<(), i64> {
        let chan = Self::chan_end_carry(&self.rxs, rx_tok, carry)?;
        lock(&chan.state).live_rx += 1;
        self.rxs.insert(new_tok, chan);
        Ok(())
    }

    /// The cap's state leaves this host only once the channel has accepted the message;
    /// on any error it stays here under `cap_tok`.
    fn chan_send_carry(
        &mut self,
        carry: Carry,
        tx_tok: u64,
        msg: &[u8],
        cap_tok: u64,
    ) -> Result<(), i64> {
        let chan = Self::chan_end_carry(&self.txs, tx_tok, carry)?;
        let sched = Arc::clone(&self.sched);
        chan.send(&sched, msg, || self.take_carried(carry, cap_tok).map(Some))
    }

    fn chan_recv_carry(&mut self, carry: Carry, rx_tok: u64, new_tok: u64) -> Result<Vec<u8>, i64> {
        let chan = Self::chan_end_carry(&self.rxs, rx_tok, carry)?;
        let (msg, carried) = match self.recv_msg(chan)? {
            Msg::Plain(msg, Some(carried)) => (msg, carried),
            _ => return Err(EBADF),
        };
        self.install_carried(new_tok, carried);
        Ok(msg)
    }

    fn tx_close_carry(&mut self, carry: Carry, tx_tok: u64) -> Result<(), i64> {
        Self::chan_end_carry(&self.txs, tx_tok, carry)?;
        let chan = self.txs.remove(&tx_tok).expect("checked above");
        chan.close_tx(&self.sched);
        Ok(())
    }

    /// Caps still queued are dropped as if reclaimed (`Chan::close_rx`).
    fn rx_close_carry(&mut self, carry: Carry, rx_tok: u64) -> Result<(), i64> {
        Self::chan_end_carry(&self.rxs, rx_tok, carry)?;
        let chan = self.rxs.remove(&rx_tok).expect("checked above");
        chan.close_rx(&self.sched);
        Ok(())
    }

    /// The timer takes the `Bytes`-channel `Tx` (still a live sender while pending). Real
    /// time: `fixed_clock_ms` fixes only the wall clock, which a timer does not read. A zero
    /// delay sends and closes at once, without the timer thread.
    fn chan_send_after(
        &mut self,
        _mono_tok: u64,
        ms: i64,
        msg: &[u8],
        tx_tok: u64,
    ) -> Result<(), i64> {
        if ms < 0 {
            return Err(EINVAL);
        }
        Self::chan_end_bytes(&self.txs, tx_tok)?;
        let chan = self.txs.remove(&tx_tok).expect("checked above");
        if ms == 0 {
            let _ = chan.send(&self.sched, msg, || Ok(None));
            chan.close_tx(&self.sched);
            return Ok(());
        }
        let delay = Duration::from_millis((ms as u64).min(TIMER_MAX_MS));
        match self
            .sched
            .add_timer(Instant::now() + delay, msg.to_vec(), chan, false)
        {
            Ok(()) => Ok(()),
            Err((err, chan)) => {
                self.txs.insert(tx_tok, chan);
                Err(err)
            }
        }
    }

    // ---- v0.13 typed channels ----------------------------------------------------------

    fn chan_new_t(
        &mut self,
        ty: &Type,
        _sched_tok: u64,
        tx_tok: u64,
        rx_tok: u64,
    ) -> Result<(), i64> {
        self.new_chan(ChanKind::Typed(ty.clone()), tx_tok, rx_tok);
        Ok(())
    }

    fn tx_dup_t(&mut self, ty: &Type, tx_tok: u64, new_tok: u64) -> Result<(), i64> {
        let chan = Self::chan_end_typed(&self.txs, tx_tok, ty)?;
        lock(&chan.state).live_tx += 1;
        self.txs.insert(new_tok, chan);
        Ok(())
    }

    fn rx_dup_t(&mut self, ty: &Type, rx_tok: u64, new_tok: u64) -> Result<(), i64> {
        let chan = Self::chan_end_typed(&self.rxs, rx_tok, ty)?;
        lock(&chan.state).live_rx += 1;
        self.rxs.insert(new_tok, chan);
        Ok(())
    }

    fn chan_send_t(
        &mut self,
        ty: &Type,
        tx_tok: u64,
        msg: &[u8],
        caps: &[(ResourceId, u64)],
    ) -> Result<(), i64> {
        let chan = Self::chan_end_typed(&self.txs, tx_tok, ty)?;
        let sched = Arc::clone(&self.sched);
        chan.send_typed(&sched, msg, || self.take_typed_caps(caps))
    }

    fn chan_send_wait_t(
        &mut self,
        ty: &Type,
        tx_tok: u64,
        msg: &[u8],
        caps: &[(ResourceId, u64)],
    ) -> Result<(), i64> {
        self.sched_resume();
        let chan = Self::chan_end_typed(&self.txs, tx_tok, ty)?;
        let sched = Arc::clone(&self.sched);
        Chan::send_wait_typed(&chan, &sched, msg, || self.take_typed_caps(caps))
    }

    fn chan_recv_t(
        &mut self,
        ty: &Type,
        rx_tok: u64,
        fresh_tok: &mut dyn FnMut() -> u64,
    ) -> Result<(Value, Vec<(ResourceId, u64)>), i64> {
        let chan = Self::chan_end_typed(&self.rxs, rx_tok, ty)?;
        let msg = self.recv_msg(chan)?;
        self.open_typed_msg(ty, msg, fresh_tok)
    }

    fn chan_try_recv_t(
        &mut self,
        ty: &Type,
        rx_tok: u64,
        fresh_tok: &mut dyn FnMut() -> u64,
    ) -> Result<(Value, Vec<(ResourceId, u64)>), i64> {
        let msg = Self::chan_end_typed(&self.rxs, rx_tok, ty)?.try_recv(&self.sched)?;
        self.open_typed_msg(ty, msg, fresh_tok)
    }

    fn tx_close_t(&mut self, ty: &Type, tx_tok: u64) -> Result<(), i64> {
        Self::chan_end_typed(&self.txs, tx_tok, ty)?;
        let chan = self.txs.remove(&tx_tok).expect("checked above");
        chan.close_tx(&self.sched);
        Ok(())
    }

    fn rx_close_t(&mut self, ty: &Type, rx_tok: u64) -> Result<(), i64> {
        Self::chan_end_typed(&self.rxs, rx_tok, ty)?;
        let chan = self.rxs.remove(&rx_tok).expect("checked above");
        chan.close_rx(&self.sched);
        Ok(())
    }

    /// v0.14: after `ms` the timer sends the empty arm `arm` of `T` and closes the `Tx`, on the
    /// same timer thread and under the same deadlock and end-of-run rules as `chan_send_after`
    /// (it takes the `Tx`, a live sender while pending). A zero delay sends at once.
    fn chan_send_after_t(
        &mut self,
        ty: &Type,
        _mono_tok: u64,
        ms: i64,
        tx_tok: u64,
        arm: u16,
    ) -> Result<(), i64> {
        if ms < 0 {
            return Err(EINVAL);
        }
        Self::chan_end_typed(&self.txs, tx_tok, ty)?;
        let msg = event_msg(ty, arm, Vec::new())?;
        let chan = self.txs.remove(&tx_tok).expect("checked above");
        if ms == 0 {
            let _ = chan.send_typed(&self.sched, &msg, || Ok(Vec::new()));
            chan.close_tx(&self.sched);
            return Ok(());
        }
        let delay = Duration::from_millis((ms as u64).min(TIMER_MAX_MS));
        match self
            .sched
            .add_timer(Instant::now() + delay, msg, chan, true)
        {
            Ok(()) => Ok(()),
            Err((err, chan)) => {
                self.txs.insert(tx_tok, chan);
                Err(err)
            }
        }
    }

    /// v0.14: a reader thread sends each chunk of input as arm `arm` `(Bytes)` and closes the
    /// `Tx` at end of input. Input is `stdin_buf`'s unread bytes first, then `stdin_reader`
    /// (or this process's real stdin) until EOF. The watcher takes stdin exclusively: a
    /// second watcher, and every later `stream_read`, is `EBUSY`. The reader is a live
    /// sender while open (no `EDEADLK` for a receiver waiting on it) and stops, dropping its
    /// `Tx`, when the last receiver is gone (`EPIPE`) or the run ends; a thread blocked in
    /// `read` on the real stdin cannot be interrupted and is left to process exit.
    fn stdin_watch_t(
        &mut self,
        ty: &Type,
        _stdin_tok: u64,
        tx_tok: u64,
        arm: u16,
    ) -> Result<(), i64> {
        if self.stdin_watched {
            return Err(EBUSY);
        }
        Self::chan_end_typed(&self.txs, tx_tok, ty)?;
        // Validate the arm up front; the reader encodes one message per chunk later.
        event_msg(ty, arm, vec![Value::Bytes(Vec::new().into())])?;
        let chan = Arc::clone(&self.txs[&tx_tok]);
        let first = self.stdin_buf[self.stdin_pos.min(self.stdin_buf.len())..].to_vec();
        let src: Box<dyn Read + Send> = match self.stdin_reader.take() {
            Some(r) => r,
            None => Box::new(std::io::stdin()),
        };
        lock(&self.sched.state).readers_pending += 1;
        let weak = Arc::downgrade(&self.sched);
        let ty2 = ty.clone();
        let thread_chan = Arc::clone(&chan);
        let started = std::thread::Builder::new()
            .name("binaric-stdin".to_string())
            .spawn(move || stdin_reader_thread(weak, thread_chan, ty2, arm, first, src));
        if started.is_err() {
            let mut s = lock(&self.sched.state);
            s.readers_pending = s.readers_pending.saturating_sub(1);
            return Err(EAGAIN);
        }
        // The reader holds the `Tx` from here on (still counted in `live_tx`).
        self.txs.remove(&tx_tok);
        self.stdin_pos = self.stdin_buf.len();
        self.stdin_watched = true;
        Ok(())
    }

    /// Drops the state behind a finished task's returned caps: sessions are closed, sockets
    /// shut down, files and keys dropped, channel ends closed (a `Tx` counts toward end of
    /// stream). Singleton families (`kv`, stdin, peripherals) stay with the host.
    fn reclaim(&mut self, caps: &[(ResourceId, u64)]) {
        for (res, tok) in caps.iter().cloned() {
            if res == ResourceId::Tls {
                if let Some((conn_tok, mut sess)) = self.tls_sessions.remove(&tok) {
                    if let Some(conn) = self.conns.get_mut(&conn_tok) {
                        sess.close(&mut conn.io());
                    }
                    self.tls_busy.remove(&conn_tok);
                }
            }
        }
        let mut key_toks = Vec::new();
        let mut nonce_toks = Vec::new();
        for (res, tok) in caps.iter().cloned() {
            match res {
                ResourceId::Conn => {
                    if self.conn_busy(tok) {
                        // Its session lives on (here or elsewhere); it closes with it.
                        continue;
                    }
                    if let Some(s) = self.conns.remove(&tok) {
                        let _ = s.stream.shutdown(std::net::Shutdown::Both);
                    }
                }
                ResourceId::Listener => {
                    self.listeners.remove(&tok);
                }
                ResourceId::File => {
                    self.open_files.remove(&tok);
                }
                ResourceId::FsRoot => {
                    self.fs_roots.remove(&tok);
                }
                ResourceId::Net => {
                    self.udp_socks.remove(&tok);
                }
                ResourceId::NetScoped => {
                    self.scoped_policies.remove(&tok);
                }
                ResourceId::Key(_) => key_toks.push(tok),
                ResourceId::NonceCounter => nonce_toks.push(tok),
                // A carrying `Rx` drops its queue: the caps in it are reclaimed too.
                ResourceId::Tx | ResourceId::TxOf(_) => {
                    if let Some(c) = self.txs.remove(&tok) {
                        c.close_tx(&self.sched);
                    }
                }
                ResourceId::Rx | ResourceId::RxOf(_) => {
                    if let Some(c) = self.rxs.remove(&tok) {
                        c.close_rx(&self.sched);
                    }
                }
                ResourceId::TxT(ty) => {
                    let _ = self.tx_close_t(&ty, tok);
                }
                ResourceId::RxT(ty) => {
                    let _ = self.rx_close_t(&ty, tok);
                }
                ResourceId::Child => {
                    if let Some(c) = self.children.remove(&tok) {
                        c.kill_and_reap();
                    }
                }
                _ => {}
            }
        }
        if !key_toks.is_empty() || !nonce_toks.is_empty() {
            drop(self.crypto_vault.split_off(&key_toks, &nonce_toks));
        }
    }

    /// `par` fork (v0.9a). The child is an `OsHost` that owns exactly what `caps` reach:
    ///
    /// - Per-token tables (`fs_roots`, `open_files`, `listeners`, `conns`, `udp_socks` (keyed
    ///   by the `Net` token), `scoped_policies`, the vault's keys and nonce counters,
    ///   `gpio_levels` by pin): the entries move to the child.
    /// - A `Tls` session moves together with its underlying conn stream and busy mark. A
    ///   `Conn` whose session is elsewhere (here or another child) goes to its child as a
    ///   busy placeholder: `conn_*` and `cap_close` answer `EBUSY` there, as they would here.
    ///   The parent keeps the same placeholder until the stream comes back at a join.
    /// - Append-only output (`lines` behind `Stdout`, `traces`, `http_response`): the child
    ///   starts empty; the join appends in join (branch) order. `stream_write`/`stderr_write`
    ///   and the trace file go to the real process/file live, as without `par`.
    /// - `kv`, `stdin_buf`/`stdin_pos` and `periph` are one object per family (see
    ///   `ParFamilies`) and move whole. If a second child asks for a family already lent
    ///   (aliased root caps, e.g. two `Cap<Kv>` arguments), this returns `None` without
    ///   moving anything, and the engine falls back to sequential.
    /// - Read-only config is shared or cloned: `tls_cfg` (an `Arc`), policies, paths, fixed
    ///   clock, `fail_close_resources`; `secrets` only when a `Secret` cap is handed over.
    ///
    /// - v0.9b: `Tx`/`Rx` ends (and v0.11 carrying ends, `Tx:F`/`Rx:F`) move like other
    ///   per-token state; the channel behind them is an `Arc` shared with whoever holds its
    ///   other ends, and so is its queue with any caps in flight on it. The scheduler registry is shared
    ///   with the child, which starts counted as runnable. After `spawn_allowed` the child
    ///   is a task; otherwise it joins this host's open join group, which `sched_wait`
    ///   closes. Limits (`chan_max_*`, `task_limit`) are inherited.
    ///
    /// Token ids come from the engine's shared counter; this host never allocates one, so
    /// tables from different children merge without collisions.
    fn par_fork(&mut self, caps: &[(ResourceId, u64)]) -> Option<Box<dyn ParHost>> {
        let is_task = std::mem::take(&mut self.next_fork_is_task);
        let fams = ParFamilies::of(caps);
        if fams.overlaps(self.par_lent) {
            if is_task {
                let mut s = lock(&self.sched.state);
                s.live_tasks = s.live_tasks.saturating_sub(1);
            }
            return None;
        }
        self.sched_resume();
        let mut c = OsHost::new();
        c.sched = Arc::clone(&self.sched);
        c.chan_max_msgs = self.chan_max_msgs;
        c.chan_max_bytes = self.chan_max_bytes;
        c.task_limit = self.task_limit;
        {
            let mut s = lock(&self.sched.state);
            s.runnable += 1;
            c.sched_role = if is_task {
                SchedRole::Task
            } else {
                let gid = match self.open_group {
                    Some(g) => g,
                    None => {
                        let g = s.fresh_id();
                        self.open_group = Some(g);
                        g
                    }
                };
                s.groups.entry(gid).or_default().members += 1;
                SchedRole::Branch(gid)
            };
        }
        c.ota_policy = self.ota_policy.clone();
        c.ota_stage_path = self.ota_stage_path.clone();
        c.fs_root_path = self.fs_root_path.clone();
        c.trace_out_path = self.trace_out_path.clone();
        c.fail_close_resources = self.fail_close_resources.clone();
        c.fixed_clock_ms = self.fixed_clock_ms;
        c.mono_base = self.mono_base;
        c.root_net_policy = self.root_net_policy.clone();
        c.tls_cfg = Arc::clone(&self.tls_cfg);
        c.root_open_err = self.root_open_err;
        c.env_snapshot = Arc::clone(&self.env_snapshot);
        c.args_snapshot = Arc::clone(&self.args_snapshot);
        c.exit_code = Arc::clone(&self.exit_code);
        c.exec_allow = Arc::clone(&self.exec_allow);
        c.exec_cwd = self.exec_cwd.clone();

        // Sessions first, so a Conn handed over with its own session is already in place.
        for (res, tok) in caps.iter().cloned() {
            if res == ResourceId::Tls {
                if let Some((conn_tok, sess)) = self.tls_sessions.remove(&tok) {
                    if let Some(stream) = self.conns.remove(&conn_tok) {
                        c.conns.insert(conn_tok, stream);
                    }
                    self.tls_busy.remove(&conn_tok);
                    self.busy_elsewhere.insert(conn_tok);
                    c.tls_busy.insert(conn_tok);
                    c.par_session_conns.insert(conn_tok);
                    c.tls_sessions.insert(tok, (conn_tok, sess));
                }
            }
        }
        let mut key_toks = Vec::new();
        let mut nonce_toks = Vec::new();
        for (res, tok) in caps.iter().cloned() {
            match res {
                ResourceId::FsRoot => {
                    if let Some(p) = self.fs_roots.remove(&tok) {
                        c.fs_roots.insert(tok, p);
                    }
                }
                ResourceId::File => {
                    if let Some(f) = self.open_files.remove(&tok) {
                        c.open_files.insert(tok, f);
                    }
                }
                ResourceId::Listener => {
                    if let Some(l) = self.listeners.remove(&tok) {
                        c.listeners.insert(tok, l);
                    }
                }
                ResourceId::Conn => {
                    // Already in place if it came along with its session above.
                    if let std::collections::btree_map::Entry::Vacant(slot) = c.conns.entry(tok) {
                        if self.conn_busy(tok) {
                            c.busy_elsewhere.insert(tok);
                        } else if let Some(s) = self.conns.remove(&tok) {
                            slot.insert(s);
                        }
                    }
                }
                ResourceId::Net => {
                    if let Some(u) = self.udp_socks.remove(&tok) {
                        c.udp_socks.insert(tok, u);
                    }
                }
                ResourceId::NetScoped => {
                    if let Some(p) = self.scoped_policies.remove(&tok) {
                        c.scoped_policies.insert(tok, p);
                    }
                }
                ResourceId::Key(_) => key_toks.push(tok),
                ResourceId::NonceCounter => nonce_toks.push(tok),
                ResourceId::Tx | ResourceId::TxOf(_) | ResourceId::TxT(_) => {
                    if let Some(ch) = self.txs.remove(&tok) {
                        c.txs.insert(tok, ch);
                    }
                }
                ResourceId::Rx | ResourceId::RxOf(_) | ResourceId::RxT(_) => {
                    if let Some(ch) = self.rxs.remove(&tok) {
                        c.rxs.insert(tok, ch);
                    }
                }
                ResourceId::Child => {
                    if let Some(ch) = self.children.remove(&tok) {
                        c.children.insert(tok, ch);
                    }
                }
                ResourceId::Pin(pin) => {
                    if let Some(level) = self.gpio_levels.remove(&pin) {
                        c.gpio_levels.insert(pin, level);
                    }
                }
                ResourceId::Secret if c.secrets.is_empty() => {
                    c.secrets = self.secrets.clone();
                }
                _ => {}
            }
        }
        c.crypto_vault = self.crypto_vault.split_off(&key_toks, &nonce_toks);
        if fams.kv {
            c.kv = std::mem::take(&mut self.kv);
        }
        if fams.stdin {
            c.stdin_buf = std::mem::take(&mut self.stdin_buf);
            c.stdin_pos = std::mem::take(&mut self.stdin_pos);
            c.stdin_reader = self.stdin_reader.take();
            c.inherit_stdin = self.inherit_stdin;
            c.stdin_eof = self.stdin_eof;
            c.stdin_watched = self.stdin_watched;
        }
        if fams.periph {
            c.periph = std::mem::take(&mut self.periph);
        }
        if fams.ui {
            c.ui = self.ui.take();
        }
        if fams.clipboard {
            c.clipboard = self.clipboard.take();
        }
        if fams.trust {
            c.trust = self.trust.clone();
        }
        self.par_lent.kv |= fams.kv;
        self.par_lent.stdin |= fams.stdin;
        self.par_lent.periph |= fams.periph;
        self.par_lent.ui |= fams.ui;
        self.par_lent.clipboard |= fams.clipboard;
        self.par_lent.trust |= fams.trust;
        c.par_owned = fams;
        Some(Box::new(c))
    }

    /// `par` join: everything the child holds comes back (surviving and minted caps'
    /// state, owned families), and its buffered output is appended. A child that is not an
    /// `OsHost` was not forked here and is dropped.
    fn par_join(&mut self, child: Box<dyn ParHost>) {
        let Ok(mut c) = child.into_any().downcast::<OsHost>() else {
            debug_assert!(false, "OsHost::par_join: foreign child host");
            return;
        };
        // A child joined without reporting its finish (the engine fell back to sequential
        // before running it) stops counting now.
        c.sched_finish();
        self.txs.append(&mut c.txs);
        self.rxs.append(&mut c.rxs);
        self.children.append(&mut c.children);
        self.collect_task_failures();
        self.lines.append(&mut c.lines);
        self.traces.append(&mut c.traces);
        if c.http_response.is_some() {
            self.http_response = c.http_response.take();
        }
        if c.par_owned.kv {
            self.kv = std::mem::take(&mut c.kv);
            self.par_lent.kv = false;
        }
        if c.par_owned.stdin {
            self.stdin_buf = std::mem::take(&mut c.stdin_buf);
            self.stdin_pos = c.stdin_pos;
            self.stdin_reader = c.stdin_reader.take();
            self.stdin_eof = c.stdin_eof;
            self.stdin_watched = c.stdin_watched;
            self.par_lent.stdin = false;
        }
        if c.par_owned.periph {
            self.periph = std::mem::take(&mut c.periph);
            self.par_lent.periph = false;
        }
        if c.par_owned.ui {
            self.ui = c.ui.take();
            self.par_lent.ui = false;
        }
        if c.par_owned.clipboard {
            self.clipboard = c.clipboard.take();
            self.par_lent.clipboard = false;
        }
        if c.par_owned.trust {
            self.par_lent.trust = false;
        }
        self.gpio_levels.append(&mut c.gpio_levels);
        self.fs_roots.append(&mut c.fs_roots);
        self.open_files.append(&mut c.open_files);
        self.listeners.append(&mut c.listeners);
        self.conns.append(&mut c.conns);
        self.tls_sessions.append(&mut c.tls_sessions);
        self.tls_busy.append(&mut c.tls_busy);
        self.udp_socks.append(&mut c.udp_socks);
        self.scoped_policies.append(&mut c.scoped_policies);
        self.crypto_vault
            .absorb(std::mem::take(&mut c.crypto_vault));
        // A placeholder resolves once its stream is back here (with its session, open or
        // closed); until then it stays busy.
        for t in &c.par_session_conns {
            self.busy_elsewhere.remove(t);
        }
        self.busy_elsewhere.append(&mut c.busy_elsewhere);
        let conns = &self.conns;
        self.busy_elsewhere.retain(|t| !conns.contains_key(t));
    }
}

impl ParHost for OsHost {
    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any + Send> {
        self
    }
}

#[cfg(test)]
mod stdin_tests {
    use super::*;

    #[test]
    fn stream_read_without_inherit_never_touches_stdin() {
        let mut host = OsHost::new();
        host.stdin_reader = Some(Box::new(std::io::Cursor::new(b"unused".to_vec())));
        assert_eq!(host.stream_read(10), (true, Vec::new(), 0));
    }

    #[test]
    fn stream_read_drains_buffer_then_reader_then_eof() {
        let mut host = OsHost::new().with_inherited_stdin(true);
        host.stdin_buf = b"ab".to_vec();
        host.stdin_reader = Some(Box::new(std::io::Cursor::new(b"cdefg".to_vec())));
        assert_eq!(host.stream_read(10), (true, b"ab".to_vec(), 0));
        assert_eq!(host.stream_read(3), (true, b"cde".to_vec(), 0));
        assert_eq!(host.stream_read(0), (true, Vec::new(), 0));
        assert_eq!(host.stream_read(10), (true, b"fg".to_vec(), 0));
        assert_eq!(host.stream_read(10), (true, Vec::new(), 0));
        assert_eq!(host.stream_read(10), (true, Vec::new(), 0));
        assert_eq!(host.stream_read(-1), (false, Vec::new(), 22));
    }
}
