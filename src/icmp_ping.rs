//! Unprivileged echo-only ICMP ping. No `SOCK_RAW`.

use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const EINVAL: i64 = 22;
const EACCES: i64 = 13;
const ETIMEDOUT: i64 = 110;
const ENOENT: i64 = 2;

static SEQ: AtomicU64 = AtomicU64::new(1);

/// Resolve `host`, apply `allow_ip` to each candidate, and send one echo request.
/// Returns `(ok, rtt_us, err)`.
pub fn ping(
    host: &str,
    timeout_ms: i64,
    mut allow_ip: impl FnMut(IpAddr) -> bool,
) -> (bool, i64, i64) {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms as u64);
    let addrs = match (host, 0u16).to_socket_addrs() {
        Ok(a) => a,
        Err(e) => {
            let errno = binaric_crypto_rt::os_errno::os_errno(&e).unwrap_or(ENOENT);
            return (false, 0, errno);
        }
    };
    let mut err = ENOENT;
    let mut any = false;
    for addr in addrs {
        any = true;
        if !allow_ip(addr.ip()) {
            err = EACCES;
            continue;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return (false, 0, ETIMEDOUT);
        }
        match ping_one(addr, left) {
            Ok(rtt) => return (true, rtt, 0),
            Err(e) => err = e,
        }
    }
    if !any {
        err = ENOENT;
    }
    (false, 0, err)
}

fn next_token() -> (u16, [u8; 8]) {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let seq = (n & 0xffff) as u16;
    let mut tok = [0u8; 8];
    tok[..8].copy_from_slice(&n.to_le_bytes());
    // Mix in the process id so concurrent programs do not share tokens.
    let pid = std::process::id() as u64;
    let mixed = n ^ pid.rotate_left(17);
    tok.copy_from_slice(&mixed.to_le_bytes());
    (seq, tok)
}

fn rtt_us(start: Instant) -> i64 {
    start.elapsed().as_micros().min(i64::MAX as u128) as i64
}

#[cfg(unix)]
fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let (chunks, rest) = data.as_chunks::<2>();
    for c in chunks {
        sum += u16::from_be_bytes(*c) as u32;
    }
    if let Some(&b) = rest.first() {
        sum += (b as u32) << 8;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(unix)]
fn ping_one(addr: SocketAddr, left: Duration) -> Result<i64, i64> {
    unix::ping_one(addr, left)
}

#[cfg(windows)]
fn ping_one(addr: SocketAddr, left: Duration) -> Result<i64, i64> {
    windows::ping_one(addr, left)
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::ffi::CString;
    use std::mem::{size_of, zeroed};
    use std::os::raw::{c_char, c_int, c_void};

    const AF_INET: c_int = 2;
    #[cfg(target_os = "linux")]
    const AF_INET6: c_int = 10;
    #[cfg(not(target_os = "linux"))]
    const AF_INET6: c_int = 30;
    const SOCK_DGRAM: c_int = 2;
    const IPPROTO_ICMP: c_int = 1;
    const IPPROTO_ICMPV6: c_int = 58;
    const POLLIN: i16 = 0x0001;

    #[repr(C)]
    struct PollFd {
        fd: c_int,
        events: i16,
        revents: i16,
    }

    #[repr(C)]
    struct SockAddrIn {
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        sin_len: u8,
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        sin_family: u8,
        #[cfg(not(any(target_os = "macos", target_os = "ios")))]
        sin_family: u16,
        sin_port: u16,
        sin_addr: u32,
        sin_zero: [u8; 8],
    }

    #[repr(C)]
    struct SockAddrIn6 {
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        sin6_len: u8,
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        sin6_family: u8,
        #[cfg(not(any(target_os = "macos", target_os = "ios")))]
        sin6_family: u16,
        sin6_port: u16,
        sin6_flowinfo: u32,
        sin6_addr: [u8; 16],
        sin6_scope_id: u32,
    }

    extern "C" {
        fn socket(domain: c_int, ty: c_int, proto: c_int) -> c_int;
        fn close(fd: c_int) -> c_int;
        fn sendto(
            fd: c_int,
            buf: *const c_void,
            len: usize,
            flags: c_int,
            addr: *const c_void,
            addrlen: u32,
        ) -> isize;
        fn recvfrom(
            fd: c_int,
            buf: *mut c_void,
            len: usize,
            flags: c_int,
            addr: *mut c_void,
            addrlen: *mut u32,
        ) -> isize;
        fn poll(fds: *mut PollFd, nfds: usize, timeout: c_int) -> c_int;
        fn getpid() -> c_int;
    }

    fn errno_now() -> i64 {
        std::io::Error::last_os_error()
            .raw_os_error()
            .map(|e| e as i64)
            .unwrap_or(5)
    }

    fn map_sock_err(e: i64) -> i64 {
        // ping_group_range and similar refusals: apps fall back to TCP.
        if e == 1 || e == 13 {
            EACCES
        } else {
            e
        }
    }

    pub fn ping_one(addr: SocketAddr, left: Duration) -> Result<i64, i64> {
        let (seq, token) = next_token();
        let v6 = addr.is_ipv6();
        let (family, proto) = if v6 {
            (AF_INET6, IPPROTO_ICMPV6)
        } else {
            (AF_INET, IPPROTO_ICMP)
        };
        let fd = unsafe { socket(family, SOCK_DGRAM, proto) };
        if fd < 0 {
            return Err(map_sock_err(errno_now()));
        }
        let result = ping_fd(fd, addr, seq, &token, left, v6);
        unsafe {
            close(fd);
        }
        result
    }

    fn ping_fd(
        fd: c_int,
        addr: SocketAddr,
        seq: u16,
        token: &[u8; 8],
        left: Duration,
        v6: bool,
    ) -> Result<i64, i64> {
        let mut pkt = [0u8; 16];
        pkt[0] = if v6 { 128 } else { 8 };
        pkt[1] = 0;
        // id is overwritten by the kernel on Linux SOCK_DGRAM; still filled.
        let id = unsafe { getpid() } as u16;
        pkt[4..6].copy_from_slice(&id.to_be_bytes());
        pkt[6..8].copy_from_slice(&seq.to_be_bytes());
        pkt[8..16].copy_from_slice(token);
        if !v6 {
            let c = checksum(&pkt);
            pkt[2..4].copy_from_slice(&c.to_be_bytes());
        }

        let start = Instant::now();
        let sent = unsafe {
            match addr {
                SocketAddr::V4(v4) => {
                    let mut sa: SockAddrIn = zeroed();
                    #[cfg(any(target_os = "macos", target_os = "ios"))]
                    {
                        sa.sin_len = size_of::<SockAddrIn>() as u8;
                        sa.sin_family = AF_INET as u8;
                    }
                    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
                    {
                        sa.sin_family = AF_INET as u16;
                    }
                    sa.sin_addr = u32::from_ne_bytes(v4.ip().octets());
                    sendto(
                        fd,
                        pkt.as_ptr() as *const c_void,
                        pkt.len(),
                        0,
                        &sa as *const _ as *const c_void,
                        size_of::<SockAddrIn>() as u32,
                    )
                }
                SocketAddr::V6(v6a) => {
                    let mut sa: SockAddrIn6 = zeroed();
                    #[cfg(any(target_os = "macos", target_os = "ios"))]
                    {
                        sa.sin6_len = size_of::<SockAddrIn6>() as u8;
                        sa.sin6_family = AF_INET6 as u8;
                    }
                    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
                    {
                        sa.sin6_family = AF_INET6 as u16;
                    }
                    sa.sin6_addr = v6a.ip().octets();
                    sa.sin6_scope_id = v6a.scope_id();
                    sendto(
                        fd,
                        pkt.as_ptr() as *const c_void,
                        pkt.len(),
                        0,
                        &sa as *const _ as *const c_void,
                        size_of::<SockAddrIn6>() as u32,
                    )
                }
            }
        };
        if sent < 0 {
            return Err(map_sock_err(errno_now()));
        }

        let deadline = Instant::now() + left;
        let mut buf = [0u8; 1500];
        loop {
            let remain = deadline.saturating_duration_since(Instant::now());
            if remain.is_zero() {
                return Err(ETIMEDOUT);
            }
            let mut pfd = PollFd {
                fd,
                events: POLLIN,
                revents: 0,
            };
            let ms = remain.as_millis().min(i32::MAX as u128) as c_int;
            let ready = unsafe { poll(&mut pfd, 1, ms.max(1)) };
            if ready < 0 {
                let e = errno_now();
                if e == 4 {
                    continue; // EINTR
                }
                return Err(e);
            }
            if ready == 0 {
                return Err(ETIMEDOUT);
            }
            let n = unsafe {
                recvfrom(
                    fd,
                    buf.as_mut_ptr() as *mut c_void,
                    buf.len(),
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if n < 0 {
                let e = errno_now();
                if e == 4 {
                    continue;
                }
                return Err(e);
            }
            let n = n as usize;
            let off = {
                #[cfg(any(target_os = "macos", target_os = "ios"))]
                {
                    if !v6 {
                        if n < 20 {
                            continue;
                        }
                        let ihl = (buf[0] & 0x0f) as usize * 4;
                        if ihl < 20 || ihl > n {
                            continue;
                        }
                        ihl
                    } else {
                        0
                    }
                }
                #[cfg(not(any(target_os = "macos", target_os = "ios")))]
                {
                    0
                }
            };
            if n < off + 16 {
                continue;
            }
            let icmp = &buf[off..n];
            let want_ty = if v6 { 129 } else { 0 };
            if icmp[0] != want_ty || icmp[1] != 0 {
                continue;
            }
            let got_seq = u16::from_be_bytes([icmp[6], icmp[7]]);
            if got_seq != seq {
                continue;
            }
            if &icmp[8..16] != token {
                continue;
            }
            return Ok(rtt_us(start));
        }
    }

    // Silence unused import on platforms that need CString for nothing.
    #[allow(dead_code)]
    fn _keep() {
        let _ = CString::new("x");
        let _ = std::ptr::null::<c_char>();
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::os::raw::c_void;

    type HANDLE = *mut c_void;

    #[repr(C)]
    struct IpOptionInformation {
        ttl: u8,
        tos: u8,
        flags: u8,
        options_size: u8,
        options_data: *mut u8,
    }

    #[repr(C)]
    struct IcmpEchoReply {
        address: u32,
        status: u32,
        round_trip_time: u32,
        data_size: u16,
        reserved: u16,
        data: *mut c_void,
        options: IpOptionInformation,
    }

    #[repr(C)]
    struct SockAddrIn6 {
        sin6_family: u16,
        sin6_port: u16,
        sin6_flowinfo: u32,
        sin6_addr: [u8; 16],
        sin6_scope_id: u32,
    }

    #[repr(C)]
    struct Icmp6EchoReply {
        address: SockAddrIn6,
        status: u32,
        round_trip_time: u32,
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn IcmpCreateFile() -> HANDLE;
        fn Icmp6CreateFile() -> HANDLE;
        fn IcmpCloseHandle(h: HANDLE) -> i32;
        fn IcmpSendEcho(
            h: HANDLE,
            dest: u32,
            req: *const c_void,
            req_size: u16,
            opts: *const IpOptionInformation,
            reply: *mut c_void,
            reply_size: u32,
            timeout: u32,
        ) -> u32;
        fn Icmp6SendEcho2(
            h: HANDLE,
            event: HANDLE,
            apc: *const c_void,
            apc_ctx: *mut c_void,
            src: *const SockAddrIn6,
            dest: *const SockAddrIn6,
            req: *const c_void,
            req_size: u16,
            opts: *const IpOptionInformation,
            reply: *mut c_void,
            reply_size: u32,
            timeout: u32,
        ) -> u32;
    }

    const INVALID: HANDLE = -1isize as HANDLE;

    fn map_status(status: u32) -> i64 {
        match status {
            0 => 0,
            11002 => 101, // IP_DEST_NET_UNREACHABLE
            11003 => 113, // IP_DEST_HOST_UNREACHABLE
            11010 => ETIMEDOUT,
            11013 => 113, // IP_TTL_EXPIRED_TRANSIT
            _ => 110,
        }
    }

    pub fn ping_one(addr: SocketAddr, left: Duration) -> Result<i64, i64> {
        let timeout = left.as_millis().min(u32::MAX as u128) as u32;
        let (_seq, token) = next_token();
        let start = Instant::now();
        match addr {
            SocketAddr::V4(v4) => {
                let h = unsafe { IcmpCreateFile() };
                if h.is_null() || h == INVALID {
                    return Err(EACCES);
                }
                let mut reply = vec![0u8; size_reply_v4()];
                let dest = u32::from_ne_bytes(v4.ip().octets());
                let n = unsafe {
                    IcmpSendEcho(
                        h,
                        dest,
                        token.as_ptr() as *const c_void,
                        token.len() as u16,
                        std::ptr::null(),
                        reply.as_mut_ptr() as *mut c_void,
                        reply.len() as u32,
                        timeout.max(1),
                    )
                };
                unsafe {
                    IcmpCloseHandle(h);
                }
                if n == 0 {
                    let code = std::io::Error::last_os_error()
                        .raw_os_error()
                        .unwrap_or(11010) as u32;
                    return Err(map_status(code));
                }
                let status = unsafe { (*(reply.as_ptr() as *const IcmpEchoReply)).status };
                if status != 0 {
                    return Err(map_status(status));
                }
                Ok(rtt_us(start))
            }
            SocketAddr::V6(v6) => {
                let h = unsafe { Icmp6CreateFile() };
                if h.is_null() || h == INVALID {
                    return Err(EACCES);
                }
                let src = SockAddrIn6 {
                    sin6_family: 23,
                    sin6_port: 0,
                    sin6_flowinfo: 0,
                    sin6_addr: [0; 16],
                    sin6_scope_id: 0,
                };
                let dest = SockAddrIn6 {
                    sin6_family: 23,
                    sin6_port: 0,
                    sin6_flowinfo: 0,
                    sin6_addr: v6.ip().octets(),
                    sin6_scope_id: v6.scope_id(),
                };
                let mut reply = vec![0u8; 256];
                let n = unsafe {
                    Icmp6SendEcho2(
                        h,
                        std::ptr::null_mut(),
                        std::ptr::null(),
                        std::ptr::null_mut(),
                        &src,
                        &dest,
                        token.as_ptr() as *const c_void,
                        token.len() as u16,
                        std::ptr::null(),
                        reply.as_mut_ptr() as *mut c_void,
                        reply.len() as u32,
                        timeout.max(1),
                    )
                };
                unsafe {
                    IcmpCloseHandle(h);
                }
                if n == 0 {
                    let code = std::io::Error::last_os_error()
                        .raw_os_error()
                        .unwrap_or(11010) as u32;
                    return Err(map_status(code));
                }
                let status = unsafe { (*(reply.as_ptr() as *const Icmp6EchoReply)).status };
                if status != 0 {
                    return Err(map_status(status));
                }
                Ok(rtt_us(start))
            }
        }
    }

    fn size_reply_v4() -> usize {
        std::mem::size_of::<IcmpEchoReply>() + 8 + 16
    }
}

// Referenced so the compiler keeps the constants used by argument checks nearby.
#[allow(dead_code)]
const _EINVAL: i64 = EINVAL;
