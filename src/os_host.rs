use crate::interp::{encode_framed_entries, HostEnv, NetPolicy, TraceRecord};
use crate::ir::{ResourceId, FS_O_APPEND, FS_O_CREATE, FS_O_READ, FS_O_TRUNC, FS_O_WRITE};
use binaric_crypto_rt::KeyVault;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

const SYS_OPENAT2: i64 = 437;
#[cfg(target_arch = "x86_64")]
const SYS_GETDENTS64: i64 = 217;
#[cfg(not(target_arch = "x86_64"))]
const SYS_GETDENTS64: i64 = 61;

const O_RDONLY: u64 = 0;
const O_WRONLY: u64 = 1;
const O_RDWR: u64 = 2;
const O_CREAT: u64 = 0o100;
const O_TRUNC: u64 = 0o1000;
const O_APPEND: u64 = 0o2000;
const O_DIRECTORY: u64 = 0o200000;
const O_NOFOLLOW: u64 = 0o400000;
const O_CLOEXEC: u64 = 0o2000000;
const O_PATH: u64 = 0o10000000;

const AT_REMOVEDIR: i32 = 0x200;

const RESOLVE_NO_SYMLINKS: u64 = 0x4;
const RESOLVE_BENEATH: u64 = 0x8;

extern "C" {
    fn syscall(num: i64, ...) -> i64;
    fn mkdirat(dirfd: i32, pathname: *const core::ffi::c_char, mode: u32) -> i32;
    fn unlinkat(dirfd: i32, pathname: *const core::ffi::c_char, flags: i32) -> i32;
    fn renameat(
        olddirfd: i32,
        oldpath: *const core::ffi::c_char,
        newdirfd: i32,
        newpath: *const core::ffi::c_char,
    ) -> i32;
}

fn last_errno() -> i64 {
    std::io::Error::last_os_error()
        .raw_os_error()
        .map_or(5, i64::from)
}

fn io_errno(err: &std::io::Error) -> i64 {
    err.raw_os_error().map_or(5, i64::from)
}

fn cstr_from_bytes(raw: &[u8]) -> Result<CString, i64> {
    if raw.contains(&0) {
        return Err(22);
    }
    let s = std::str::from_utf8(raw).map_err(|_| 22i64)?;
    CString::new(s).map_err(|_| 22i64)
}

fn open_beneath(dirfd: RawFd, path: &[u8], flags: u64, mode: u64) -> Result<OwnedFd, i64> {
    let c_path = cstr_from_bytes(path)?;
    let how = OpenHow {
        flags: flags | O_CLOEXEC,
        mode: if (flags & O_CREAT) != 0 { mode } else { 0 },
        resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS,
    };
    let rc = unsafe {
        syscall(
            SYS_OPENAT2,
            dirfd as i64,
            c_path.as_ptr(),
            (&how as *const OpenHow) as usize,
            core::mem::size_of::<OpenHow>(),
        )
    };
    if rc < 0 {
        Err(last_errno())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(rc as RawFd) })
    }
}

fn split_rel_parent_base(raw: &[u8]) -> Result<(Vec<u8>, Vec<u8>), i64> {
    if raw.is_empty() || raw.contains(&0) {
        return Err(22);
    }
    let s = std::str::from_utf8(raw).map_err(|_| 22i64)?;
    if s.starts_with('/') {
        return Err(18);
    }
    let trimmed = s.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return Err(22);
    }
    for comp in trimmed.split('/') {
        if comp.is_empty() {
            return Err(22);
        }
        if comp == ".." {
            return Err(18);
        }
    }
    match trimmed.rsplit_once('/') {
        Some((parent, base)) => {
            if base == "." || base == ".." || base.is_empty() {
                return Err(22);
            }
            Ok((parent.as_bytes().to_vec(), base.as_bytes().to_vec()))
        }
        None => Ok((b".".to_vec(), trimmed.as_bytes().to_vec())),
    }
}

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
    pub traces: Vec<TraceRecord>,
    pub fail_close_resources: BTreeSet<ResourceId>,
    pub http_response: Option<(i64, String)>,
    pub fixed_clock_ms: Option<i64>,
    pub root_net_policy: Option<NetPolicy>,
    fs_roots: BTreeMap<u64, OwnedFd>,
    open_files: BTreeMap<u64, File>,
    listeners: BTreeMap<u64, TcpListener>,
    conns: BTreeMap<u64, TcpStream>,
    udp_socks: BTreeMap<u64, UdpSocket>,
    scoped_policies: BTreeMap<u64, NetPolicy>,
    root_open_err: Option<i64>,
    pub crypto_vault: KeyVault,
}

impl Default for OsHost {
    fn default() -> Self {
        Self::new()
    }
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
            traces: Vec::new(),
            fail_close_resources: BTreeSet::new(),
            http_response: None,
            fixed_clock_ms: None,
            root_net_policy: None,
            fs_roots: BTreeMap::new(),
            open_files: BTreeMap::new(),
            listeners: BTreeMap::new(),
            conns: BTreeMap::new(),
            udp_socks: BTreeMap::new(),
            scoped_policies: BTreeMap::new(),
            root_open_err: None,
            crypto_vault: KeyVault::new(),
        }
    }

    pub fn with_fs_root(root: impl Into<PathBuf>) -> Self {
        let mut h = Self::new();
        h.fs_root_path = Some(root.into());
        h
    }

    fn root_fd(&self, tok: u64) -> Result<RawFd, i64> {
        if let Some(fd) = self.fs_roots.get(&tok) {
            Ok(fd.as_raw_fd())
        } else if let Some(err) = self.root_open_err {
            Err(err)
        } else {
            Err(2)
        }
    }
}

impl Drop for OsHost {
    fn drop(&mut self) {
        self.open_files.clear();
        self.fs_roots.clear();
        self.listeners.clear();
        self.conns.clear();
        self.udp_socks.clear();
        self.scoped_policies.clear();
        self.crypto_vault.clear();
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

impl HostEnv for OsHost {
    fn stdout_write(&mut self, msg: &str) {
        self.lines.push(msg.to_string());
    }

    fn gpio_set(&mut self, pin: u16, level: bool) {
        eprintln!("[gpio sim] pin {pin} <- {}", if level { "high" } else { "low" });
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

    fn i2c_xfer(&mut self, bus: u16, addr: i64, write: &[u8], read_len: i64) -> (bool, Vec<u8>, i64) {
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
            Err(e) => (false, io_errno(&e)),
        }
    }

    fn stderr_write(&mut self, data: &[u8]) -> (bool, i64) {
        let mut err = std::io::stderr().lock();
        match err.write(data) {
            Ok(n) => {
                let _ = err.flush();
                (true, n as i64)
            }
            Err(e) => (false, io_errno(&e)),
        }
    }

    fn stream_read(&mut self, max_len: i64) -> (bool, Vec<u8>, i64) {
        if max_len < 0 {
            return (false, Vec::new(), 22);
        }
        let avail = self.stdin_buf.len().saturating_sub(self.stdin_pos);
        let n = avail.min(max_len as usize);
        let chunk = self.stdin_buf[self.stdin_pos..self.stdin_pos + n].to_vec();
        self.stdin_pos += n;
        (true, chunk, 0)
    }

    fn on_root_cap_minted(&mut self, resource: ResourceId, token_id: u64) {
        if resource == ResourceId::FsRoot {
            if let Some(path) = &self.fs_root_path {
                match std::fs::OpenOptions::new().read(true).open(path) {
                    Ok(f) => {
                        let fd = OwnedFd::from(f);
                        self.fs_roots.insert(token_id, fd);
                    }
                    Err(e) => {
                        self.root_open_err = Some(io_errno(&e));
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
                let _ = writeln!(
                    f,
                    "{{\"subgraph\":\"{}\",\"region\":{},\"node\":{},\"level\":{},\"msg_hex\":\"{}\"}}",
                    rec.subgraph.to_hex(),
                    rec.region,
                    rec.node,
                    rec.level,
                    hex_encode_bytes(&rec.msg)
                );
            }
        }
        self.traces.push(rec);
    }

    fn cap_close(&mut self, resource: ResourceId, token_id: u64) -> (bool, i64) {
        if self.fail_close_resources.contains(&resource) {
            return (false, 5);
        }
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
            ResourceId::Conn => {
                self.conns.remove(&token_id);
            }
            ResourceId::Listener => {
                self.listeners.remove(&token_id);
            }
            ResourceId::Key(alg) => {
                if let Err(err) = self.crypto_vault.destroy_key(token_id, alg.wire_param()) {
                    return (false, err);
                }
            }
            _ => {}
        }
        (true, 0)
    }

    fn fs_open(&mut self, root_tok: u64, path: &[u8], flags: i64, new_tok: u64) -> (bool, i64) {
        let dirfd = match self.root_fd(root_tok) {
            Ok(fd) => fd,
            Err(e) => return (false, e),
        };
        if path.is_empty() || path == b"." {
            return (false, 22);
        }
        if (flags & !31) != 0 || (flags & 3) == 0 {
            return (false, 22); // EINVAL
        }
        let can_read = (flags & FS_O_READ) != 0;
        let can_write = (flags & FS_O_WRITE) != 0;
        let mut o_flags = if can_read && can_write {
            O_RDWR
        } else if can_write {
            O_WRONLY
        } else {
            O_RDONLY
        };
        if (flags & FS_O_CREATE) != 0 {
            o_flags |= O_CREAT;
        }
        if (flags & FS_O_TRUNC) != 0 {
            o_flags |= O_TRUNC;
        }
        if (flags & FS_O_APPEND) != 0 {
            o_flags |= O_APPEND;
        }
        o_flags |= O_NOFOLLOW;
        let owned = match open_beneath(dirfd, path, o_flags, 0o644) {
            Ok(fd) => fd,
            Err(e) => return (false, e),
        };
        let file = File::from(owned);
        if file.metadata().map(|m| m.is_dir()).unwrap_or(false) {
            return (false, 21);
        }
        self.open_files.insert(new_tok, file);
        (true, 0)
    }

    fn fs_subdir(&mut self, root_tok: u64, path: &[u8], new_tok: u64) -> (bool, i64) {
        let dirfd = match self.root_fd(root_tok) {
            Ok(fd) => fd,
            Err(e) => return (false, e),
        };
        let rel = if path.is_empty() { b"." as &[u8] } else { path };
        match open_beneath(dirfd, rel, O_RDONLY | O_DIRECTORY | O_NOFOLLOW, 0) {
            Ok(fd) => {
                self.fs_roots.insert(new_tok, fd);
                (true, 0)
            }
            Err(e) => (false, e),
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
            Err(e) => (false, Vec::new(), io_errno(&e)),
        }
    }

    fn fs_write(&mut self, file_tok: u64, data: &[u8]) -> (bool, i64) {
        let Some(file) = self.open_files.get_mut(&file_tok) else {
            return (false, 9);
        };
        match file.write(data) {
            Ok(n) => (true, n as i64),
            Err(e) => (false, io_errno(&e)),
        }
    }

    fn fs_sync(&mut self, file_tok: u64) -> (bool, i64) {
        let Some(file) = self.open_files.get(&file_tok) else {
            return (false, 9);
        };
        match file.sync_all() {
            Ok(()) => (true, 0),
            Err(e) => (false, io_errno(&e)),
        }
    }

    fn fs_stat(&mut self, root_tok: u64, path: &[u8]) -> (bool, i64, i64, i64) {
        let dirfd = match self.root_fd(root_tok) {
            Ok(fd) => fd,
            Err(e) => return (false, 0, 0, e),
        };
        let rel = if path.is_empty() { b"." as &[u8] } else { path };
        let owned = match open_beneath(dirfd, rel, O_PATH | O_NOFOLLOW, 0) {
            Ok(fd) => fd,
            Err(e) => return (false, 0, 0, e),
        };
        let file = File::from(owned);
        match file.metadata() {
            Ok(m) => {
                if m.is_file() {
                    (true, m.len() as i64, 1, 0)
                } else if m.is_dir() {
                    (true, 0, 2, 0)
                } else {
                    (true, 0, 3, 0)
                }
            }
            Err(e) => (false, 0, 0, io_errno(&e)),
        }
    }

    fn fs_list(&mut self, root_tok: u64, path: &[u8]) -> (bool, Vec<u8>, i64) {
        let dirfd = match self.root_fd(root_tok) {
            Ok(fd) => fd,
            Err(e) => return (false, Vec::new(), e),
        };
        let rel = if path.is_empty() { b"." as &[u8] } else { path };
        let owned = match open_beneath(dirfd, rel, O_RDONLY | O_DIRECTORY | O_NOFOLLOW, 0) {
            Ok(fd) => fd,
            Err(e) => return (false, Vec::new(), e),
        };
        let mut entries: Vec<Vec<u8>> = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let nread = unsafe {
                syscall(
                    SYS_GETDENTS64,
                    owned.as_raw_fd() as i64,
                    buf.as_mut_ptr(),
                    buf.len(),
                )
            };
            if nread < 0 {
                return (false, Vec::new(), last_errno());
            }
            if nread == 0 {
                break;
            }
            let mut off = 0usize;
            while off < nread as usize {
                let reclen = u16::from_ne_bytes([buf[off + 16], buf[off + 17]]) as usize;
                let name_ptr = unsafe { buf.as_ptr().add(off + 19) as *const core::ffi::c_char };
                let name = unsafe { CStr::from_ptr(name_ptr) }.to_bytes();
                if name != b"." && name != b".." {
                    entries.push(name.to_vec());
                }
                off += reclen;
            }
        }
        (true, encode_framed_entries(&entries), 0)
    }

    fn fs_remove(&mut self, root_tok: u64, path: &[u8]) -> (bool, i64) {
        let dirfd = match self.root_fd(root_tok) {
            Ok(fd) => fd,
            Err(e) => return (false, e),
        };
        let (parent_rel, base) = match split_rel_parent_base(path) {
            Ok(v) => v,
            Err(e) => return (false, e),
        };
        let parent_fd = match open_beneath(dirfd, &parent_rel, O_PATH | O_DIRECTORY | O_NOFOLLOW, 0) {
            Ok(fd) => fd,
            Err(e) => return (false, e),
        };
        let target_fd = match open_beneath(parent_fd.as_raw_fd(), &base, O_PATH | O_NOFOLLOW, 0) {
            Ok(fd) => fd,
            Err(e) => return (false, e),
        };
        let is_dir = File::from(target_fd)
            .metadata()
            .map(|m| m.is_dir())
            .unwrap_or(false);
        let c_base = match cstr_from_bytes(&base) {
            Ok(s) => s,
            Err(e) => return (false, e),
        };
        let rc = unsafe {
            unlinkat(
                parent_fd.as_raw_fd(),
                c_base.as_ptr(),
                if is_dir { AT_REMOVEDIR } else { 0 },
            )
        };
        if rc == 0 {
            (true, 0)
        } else {
            (false, last_errno())
        }
    }

    fn fs_rename(&mut self, root_tok: u64, from: &[u8], to: &[u8]) -> (bool, i64) {
        let dirfd = match self.root_fd(root_tok) {
            Ok(fd) => fd,
            Err(e) => return (false, e),
        };
        let (p_from, b_from) = match split_rel_parent_base(from) {
            Ok(v) => v,
            Err(e) => return (false, e),
        };
        let (p_to, b_to) = match split_rel_parent_base(to) {
            Ok(v) => v,
            Err(e) => return (false, e),
        };
        let from_pfd = match open_beneath(dirfd, &p_from, O_PATH | O_DIRECTORY | O_NOFOLLOW, 0) {
            Ok(fd) => fd,
            Err(e) => return (false, e),
        };
        let to_pfd = match open_beneath(dirfd, &p_to, O_PATH | O_DIRECTORY | O_NOFOLLOW, 0) {
            Ok(fd) => fd,
            Err(e) => return (false, e),
        };
        if let Err(e) = open_beneath(from_pfd.as_raw_fd(), &b_from, O_PATH | O_NOFOLLOW, 0) {
            return (false, e);
        }
        if let Err(e) = open_beneath(to_pfd.as_raw_fd(), &b_to, O_PATH | O_NOFOLLOW, 0) {
            if e != 2 {
                return (false, e);
            }
        }
        let c_from = match cstr_from_bytes(&b_from) {
            Ok(s) => s,
            Err(e) => return (false, e),
        };
        let c_to = match cstr_from_bytes(&b_to) {
            Ok(s) => s,
            Err(e) => return (false, e),
        };
        let rc = unsafe {
            renameat(
                from_pfd.as_raw_fd(),
                c_from.as_ptr(),
                to_pfd.as_raw_fd(),
                c_to.as_ptr(),
            )
        };
        if rc == 0 {
            (true, 0)
        } else {
            (false, last_errno())
        }
    }

    fn fs_mkdir(&mut self, root_tok: u64, path: &[u8]) -> (bool, i64) {
        let dirfd = match self.root_fd(root_tok) {
            Ok(fd) => fd,
            Err(e) => return (false, e),
        };
        let (parent_rel, base) = match split_rel_parent_base(path) {
            Ok(v) => v,
            Err(e) => return (false, e),
        };
        let parent_fd = match open_beneath(dirfd, &parent_rel, O_PATH | O_DIRECTORY | O_NOFOLLOW, 0) {
            Ok(fd) => fd,
            Err(e) => return (false, e),
        };
        let c_base = match cstr_from_bytes(&base) {
            Ok(s) => s,
            Err(e) => return (false, e),
        };
        let rc = unsafe { mkdirat(parent_fd.as_raw_fd(), c_base.as_ptr(), 0o755) };
        if rc == 0 {
            (true, 0)
        } else {
            (false, last_errno())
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
            Err(e) => (false, Vec::new(), io_errno(&e)),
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
                self.conns.insert(new_tok, stream);
                (true, 0)
            }
            Err(e) => (false, io_errno(&e)),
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
            Err(e) => (false, 0, io_errno(&e)),
        }
    }

    fn net_accept(&mut self, listener_tok: u64, new_tok: u64) -> (bool, i64) {
        let Some(listener) = self.listeners.get(&listener_tok) else {
            return (false, 9);
        };
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nodelay(true);
                self.conns.insert(new_tok, stream);
                (true, 0)
            }
            Err(e) => (false, io_errno(&e)),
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

    fn conn_read(&mut self, conn_tok: u64, max_len: i64) -> (bool, Vec<u8>, i64) {
        if max_len < 0 {
            return (false, Vec::new(), 22);
        }
        let Some(stream) = self.conns.get_mut(&conn_tok) else {
            return (false, Vec::new(), 9);
        };
        let cap = (max_len as usize).min(16 * 1024 * 1024);
        let mut buf = vec![0u8; cap];
        match stream.read(&mut buf) {
            Ok(n) => {
                buf.truncate(n);
                (true, buf, 0)
            }
            Err(e) => (false, Vec::new(), io_errno(&e)),
        }
    }

    fn conn_write(&mut self, conn_tok: u64, data: &[u8]) -> (bool, i64) {
        let Some(stream) = self.conns.get_mut(&conn_tok) else {
            return (false, 9);
        };
        match stream.write(data) {
            Ok(n) => (true, n as i64),
            Err(e) => (false, io_errno(&e)),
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
            match UdpSocket::bind(bind_addr) {
                Ok(s) => {
                    e.insert(s);
                }
                Err(e) => return (false, io_errno(&e)),
            }
        }
        let sock = &self.udp_socks[&net_tok];
        match sock.send_to(data, (host_str, port as u16)) {
            Ok(n) => (true, n as i64),
            Err(e) => (false, io_errno(&e)),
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
                match UdpSocket::bind((host_str, 0u16)) {
                    Ok(s) => {
                        self.udp_socks.insert(net_tok, s);
                        &self.udp_socks[&net_tok]
                    }
                    Err(e) => return (false, Vec::new(), Vec::new(), 0, io_errno(&e)),
                }
            }
        } else {
            match UdpSocket::bind((host_str, bind_port as u16)) {
                Ok(s) => {
                    owned_sock = s;
                    &owned_sock
                }
                Err(e) => return (false, Vec::new(), Vec::new(), 0, io_errno(&e)),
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
        let mut buf = vec![0u8; cap];
        match sock.recv_from(&mut buf) {
            Ok((n, peer)) => {
                buf.truncate(n);
                (
                    true,
                    buf,
                    peer.ip().to_string().into_bytes(),
                    i64::from(peer.port()),
                    0,
                )
            }
            Err(e) => (false, Vec::new(), Vec::new(), 0, io_errno(&e)),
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
}
