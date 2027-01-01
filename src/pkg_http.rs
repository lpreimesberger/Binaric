// Copyright (c) 2026 Creative Artistic Technology Camp

//! Minimal HTTPS mirror transport (§7 of `PACKAGE_FORMAT_v0.1.md`).
//!
//! `fetch_bytes` fetches a relative path from a host-only origin over a plain filesystem
//! path, `file://`, `https://`, or loopback-only `http://`. It uses `std::net::TcpStream`
//! wrapped in `binaric_crypto_rt::tls::{TlsConfig, TlsSession}` for TLS, with connect and
//! read/write timeouts, strict path/redirect hygiene, and a hard `max_bytes` ceiling over
//! headers and body. Zero new crate dependencies.

use binaric_crypto_rt::tls::{TlsConfig, TlsSession};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::Duration;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_REDIRECTS: usize = 3;

#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    #[error("invalid origin '{0}': {1}")]
    BadOrigin(String, String),
    #[error("invalid relative path '{0}': {1}")]
    BadPath(String, String),
    #[error("plaintext http:// to non-loopback host is refused")]
    InsecureHttp,
    #[error("https:// to http:// redirect downgrade refused")]
    RedirectDowngrade,
    #[error("too many redirects (max {MAX_REDIRECTS})")]
    TooManyRedirects,
    #[error("unsupported redirect location '{0}'")]
    BadRedirect(String),
    #[error("TLS error: {0}")]
    Tls(String),
    #[error("HTTP protocol error: {0}")]
    Http(String),
    #[error("response exceeds {0} bytes")]
    TooLarge(usize),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

fn errno_to_io(e: i64) -> io::Error {
    if cfg!(windows) {
        // `e` is a Linux number, which Windows would describe as something else.
        return match e {
            110 => io::Error::new(io::ErrorKind::TimedOut, "connection timed out"),
            104 => io::Error::new(io::ErrorKind::ConnectionReset, "connection reset by peer"),
            _ => io::Error::other(format!("errno {e}")),
        };
    }
    io::Error::from_raw_os_error(e as i32)
}

/// A byte budget over the whole response (headers + body). Every byte pulled off the wire is
/// charged against `remaining`; exceeding it is a hard `TooLarge` error.
struct Limit {
    max: usize,
    remaining: usize,
}

impl Limit {
    fn new(max: usize) -> Self {
        Limit {
            max,
            remaining: max,
        }
    }

    fn consume(&mut self, n: usize) -> Result<(), FetchError> {
        if n > self.remaining {
            return Err(FetchError::TooLarge(self.max));
        }
        self.remaining -= n;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Origin parsing.
// ---------------------------------------------------------------------------

enum Origin {
    File(PathBuf),
    Http {
        host: String,
        port: u16,
        prefix: String,
        tls: bool,
    },
}

/// Reject any `rel_path` that could escape the mirror root or smuggle query/fragment/control
/// bytes. Per §7: no leading `/`, no `..` components, no `?`, `#`, or `\`.
fn validate_rel_path(rel: &str) -> Result<(), FetchError> {
    let bad = |m: &str| FetchError::BadPath(rel.to_string(), m.to_string());
    if rel.is_empty() {
        return Err(bad("empty path"));
    }
    if rel.starts_with('/') {
        return Err(bad("must be relative (no leading '/')"));
    }
    if rel.contains('?') || rel.contains('#') || rel.contains('\\') {
        return Err(bad("must not contain '?', '#', or '\\'"));
    }
    for comp in rel.split('/') {
        if comp == ".." || comp == "." {
            return Err(bad("must not contain '.' or '..' components"));
        }
    }
    Ok(())
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim_matches(['[', ']']).to_ascii_lowercase();
    h == "localhost" || h == "127.0.0.1" || h == "::1" || h == "0:0:0:0:0:0:0:1"
}

/// Split `host[:port]` (or `[v6]:port`) into host name and optional port.
fn parse_authority(auth: &str) -> Result<(String, Option<u16>), FetchError> {
    if auth.is_empty() {
        return Err(FetchError::BadOrigin(
            auth.to_string(),
            "empty authority".to_string(),
        ));
    }
    if auth.contains('@') {
        return Err(FetchError::BadOrigin(
            auth.to_string(),
            "userinfo not supported".to_string(),
        ));
    }
    if let Some(rest) = auth.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| FetchError::BadOrigin(auth.to_string(), "unclosed '['".to_string()))?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        if after.is_empty() {
            return Ok((host.to_string(), None));
        }
        if let Some(port) = after.strip_prefix(':') {
            let port: u16 = port
                .parse()
                .map_err(|_| FetchError::BadOrigin(auth.to_string(), "bad port".to_string()))?;
            return Ok((host.to_string(), Some(port)));
        }
        return Err(FetchError::BadOrigin(
            auth.to_string(),
            "bad authority suffix".to_string(),
        ));
    }
    match auth.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => {
            let port: u16 = port
                .parse()
                .map_err(|_| FetchError::BadOrigin(auth.to_string(), "bad port".to_string()))?;
            Ok((host.to_string(), Some(port)))
        }
        _ => Ok((auth.to_string(), None)),
    }
}

/// True if `s` contains any ASCII control char (incl. CR, LF, NUL, DEL), space, or backslash.
fn has_bad_url_byte(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_ascii_control() || c == ' ' || c == '\\' || c.is_control())
}

fn parse_http_origin(rest: &str, tls: bool) -> Result<Origin, FetchError> {
    if has_bad_url_byte(rest) {
        return Err(FetchError::BadOrigin(
            rest.escape_debug().to_string(),
            "control characters, spaces or backslashes are not allowed".to_string(),
        ));
    }
    let (authority, prefix) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = parse_authority(authority)?;
    if !tls && !is_loopback_host(&host) {
        return Err(FetchError::InsecureHttp);
    }
    let port = port.unwrap_or(if tls { 443 } else { 80 });
    Ok(Origin::Http {
        host,
        port,
        prefix: prefix.to_string(),
        tls,
    })
}

fn parse_origin(origin: &str) -> Result<Origin, FetchError> {
    if let Some(rest) = origin.strip_prefix("file://") {
        if rest.is_empty() {
            return Err(FetchError::BadOrigin(
                origin.to_string(),
                "empty file path".to_string(),
            ));
        }
        // `file:///C:/dir` on Windows: the slash is the URL's, not the path's.
        let rest = match rest.strip_prefix('/') {
            Some(drive) if cfg!(windows) && drive.as_bytes().get(1) == Some(&b':') => drive,
            _ => rest,
        };
        return Ok(Origin::File(PathBuf::from(rest)));
    }
    if let Some(rest) = origin.strip_prefix("https://") {
        return parse_http_origin(rest, true);
    }
    if let Some(rest) = origin.strip_prefix("http://") {
        return parse_http_origin(rest, false);
    }
    if origin.contains("://") {
        return Err(FetchError::BadOrigin(
            origin.to_string(),
            "unsupported scheme".to_string(),
        ));
    }
    // Plain filesystem path.
    Ok(Origin::File(PathBuf::from(origin)))
}

fn scheme_of(origin: &str) -> &str {
    if origin.starts_with("https://") {
        "https"
    } else if origin.starts_with("http://") {
        "http"
    } else {
        "other"
    }
}

/// Resolve a redirect `Location` against the current origin string. Only absolute
/// `http://` / `https://` URLs and absolute-path (`/...`) locations are accepted, and only
/// when `current` is itself http(s). `file://`, `data:`, relative, protocol-relative and any
/// location containing control characters / spaces are rejected, as is an `https://` ->
/// `http://` downgrade.
fn resolve_redirect(current: &str, location: &str) -> Result<String, FetchError> {
    let bad = || FetchError::BadRedirect(location.escape_debug().to_string());
    if has_bad_url_byte(location) {
        return Err(bad());
    }
    let cur = scheme_of(current);
    if cur == "other" {
        return Err(bad());
    }
    let next = if location.starts_with("https://") || location.starts_with("http://") {
        location.to_string()
    } else if location.starts_with('/') && !location.starts_with("//") {
        let rest = current.split_once("://").map(|(_, r)| r).ok_or_else(bad)?;
        let authority = rest.split('/').next().unwrap_or("");
        format!("{cur}://{authority}{location}")
    } else {
        return Err(bad());
    };
    if cur == "https" && scheme_of(&next) == "http" {
        return Err(FetchError::RedirectDowngrade);
    }
    Ok(next)
}

// ---------------------------------------------------------------------------
// Plain / TLS socket wrapper.
// ---------------------------------------------------------------------------

enum Io {
    Plain(TcpStream),
    Tls {
        stream: TcpStream,
        session: Box<TlsSession>,
    },
}

impl Read for Io {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Io::Plain(s) => s.read(buf),
            Io::Tls { stream, session } => {
                if buf.is_empty() {
                    return Ok(0);
                }
                let out = session.read(stream, buf.len()).map_err(errno_to_io)?;
                let n = out.len().min(buf.len());
                buf[..n].copy_from_slice(&out[..n]);
                Ok(n)
            }
        }
    }
}

impl Write for Io {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Io::Plain(s) => s.write(buf),
            Io::Tls { stream, session } => session.write(stream, buf).map_err(errno_to_io),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Io::Plain(s) => s.flush(),
            Io::Tls { stream, .. } => stream.flush(),
        }
    }
}

// ---------------------------------------------------------------------------
// Bounded read helpers.
// ---------------------------------------------------------------------------

fn read_bounded<R: Read>(r: &mut R, lim: &mut Limit, buf: &mut [u8]) -> Result<usize, FetchError> {
    if buf.is_empty() {
        return Ok(0);
    }
    let max = buf.len().min(lim.remaining);
    if max == 0 {
        return Err(FetchError::TooLarge(lim.max));
    }
    let n = r.read(&mut buf[..max])?;
    lim.consume(n)?;
    Ok(n)
}

fn read_exact_bounded<R: Read>(
    r: &mut R,
    lim: &mut Limit,
    n: usize,
) -> Result<Vec<u8>, FetchError> {
    if n > lim.remaining {
        return Err(FetchError::TooLarge(lim.max));
    }
    let mut out = vec![0u8; n];
    let mut filled = 0;
    while filled < n {
        let k = read_bounded(r, lim, &mut out[filled..])?;
        if k == 0 {
            return Err(FetchError::Http("unexpected EOF".to_string()));
        }
        filled += k;
    }
    Ok(out)
}

fn read_line_bounded<R: Read>(r: &mut R, lim: &mut Limit) -> Result<Vec<u8>, FetchError> {
    let mut line = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        let n = read_bounded(r, lim, &mut byte)?;
        if n == 0 {
            return Err(FetchError::Http("unexpected EOF in headers".to_string()));
        }
        if byte[0] == b'\n' {
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Ok(line);
        }
        if line.len() >= 8192 {
            return Err(FetchError::Http("header line too long".to_string()));
        }
        line.push(byte[0]);
    }
}

fn read_to_end_bounded<R: Read>(r: &mut R, lim: &mut Limit) -> Result<Vec<u8>, FetchError> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 8192];
    loop {
        if lim.remaining == 0 {
            // Peek one byte (not charged) to distinguish clean EOF from an over-limit body.
            let mut one = [0u8; 1];
            match r.read(&mut one) {
                Ok(0) => return Ok(out),
                Ok(_) => return Err(FetchError::TooLarge(lim.max)),
                Err(e) => return Err(e.into()),
            }
        }
        let max = tmp.len().min(lim.remaining);
        let n = r.read(&mut tmp[..max])?;
        if n == 0 {
            return Ok(out);
        }
        lim.consume(n)?;
        out.extend_from_slice(&tmp[..n]);
    }
}

// ---------------------------------------------------------------------------
// HTTP/1.1 request/response.
// ---------------------------------------------------------------------------

/// Options for [`fetch_url_with_options`].
#[derive(Debug, Clone)]
pub struct FetchOptions<'a> {
    pub headers: &'a [(&'a str, &'a str)],
    pub connect_timeout: Duration,
    pub io_timeout: Duration,
}

impl Default for FetchOptions<'_> {
    fn default() -> Self {
        Self {
            headers: &[],
            connect_timeout: CONNECT_TIMEOUT,
            io_timeout: IO_TIMEOUT,
        }
    }
}

/// Outcome of a conditional GET via [`fetch_url_with_options`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchOutcome {
    Modified { body: Vec<u8>, etag: Option<String> },
    NotModified,
}

/// Outcome of a GET via [`fetch_conditional_with_gone`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GoneOutcome {
    Fetched(FetchOutcome),
    /// `410 Gone`. The body is whatever the server sent: nothing about it has been checked.
    Gone {
        body: Vec<u8>,
        etag: Option<String>,
    },
}

/// The answer to a POST, whatever its status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpReply {
    pub status: u16,
    pub body: Vec<u8>,
}

fn validate_extra_headers(headers: &[(&str, &str)]) -> Result<(), FetchError> {
    for &(name, value) in headers {
        if name.is_empty()
            || name.contains(['\r', '\n', '\0', ':'])
            || value.contains(['\r', '\n', '\0'])
        {
            return Err(FetchError::Http(format!("invalid request header '{name}'")));
        }
    }
    Ok(())
}

/// True if `s` contains any ASCII control char (incl. CR, LF, NUL, DEL), space, backslash, or
/// fragment `#`. Used for full URLs where `?query` is permitted.
fn has_bad_full_url_byte(s: &str) -> bool {
    has_bad_url_byte(s) || s.contains('#')
}

fn parse_full_url_origin(url: &str) -> Result<Origin, FetchError> {
    if let Some(rest) = url.strip_prefix("file://") {
        if rest.is_empty() {
            return Err(FetchError::BadOrigin(
                url.to_string(),
                "empty file path".to_string(),
            ));
        }
        let rest = match rest.strip_prefix('/') {
            Some(drive) if cfg!(windows) && drive.as_bytes().get(1) == Some(&b':') => drive,
            _ => rest,
        };
        return Ok(Origin::File(PathBuf::from(rest)));
    }
    let (rest, tls) = if let Some(rest) = url.strip_prefix("https://") {
        (rest, true)
    } else if let Some(rest) = url.strip_prefix("http://") {
        (rest, false)
    } else {
        return Err(FetchError::BadOrigin(
            url.to_string(),
            "unsupported scheme".to_string(),
        ));
    };
    if has_bad_full_url_byte(rest) {
        return Err(FetchError::BadOrigin(
            rest.escape_debug().to_string(),
            "control characters, spaces, backslashes or fragments are not allowed".to_string(),
        ));
    }
    let (authority, path_and_query) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = parse_authority(authority)?;
    if !tls && !is_loopback_host(&host) {
        return Err(FetchError::InsecureHttp);
    }
    let port = port.unwrap_or(if tls { 443 } else { 80 });
    Ok(Origin::Http {
        host,
        port,
        prefix: path_and_query.to_string(),
        tls,
    })
}

fn connect(
    host: &str,
    port: u16,
    connect_timeout: Duration,
    io_timeout: Duration,
) -> Result<TcpStream, FetchError> {
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(FetchError::Io)?
        .collect();
    let mut last = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, connect_timeout) {
            Ok(s) => {
                s.set_read_timeout(Some(io_timeout))?;
                s.set_write_timeout(Some(io_timeout))?;
                s.set_nodelay(true)?;
                return Ok(s);
            }
            Err(e) => last = Some(e),
        }
    }
    Err(FetchError::Io(last.unwrap_or_else(|| {
        io::Error::other("no addresses for host")
    })))
}

fn host_header(host: &str, port: u16, tls: bool) -> String {
    let default = if tls { 443 } else { 80 };
    let bracketed = host.contains(':');
    let h = if bracketed {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if port == default {
        h
    } else {
        format!("{h}:{port}")
    }
}

fn is_redirect(status: u16) -> bool {
    matches!(status, 301 | 302 | 307 | 308)
}

struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

/// Where one request goes.
struct Endpoint<'a> {
    host: &'a str,
    port: u16,
    target: &'a str,
    tls: bool,
}

/// Sends a GET, or a POST when `post` holds a body, and reads the whole response.
fn http_request(
    to: &Endpoint<'_>,
    post: Option<&[u8]>,
    tls_cfg: Option<&TlsConfig>,
    max_bytes: usize,
    opts: &FetchOptions<'_>,
) -> Result<HttpResponse, FetchError> {
    validate_extra_headers(opts.headers)?;
    let &Endpoint {
        host,
        port,
        target,
        tls,
    } = to;
    let mut stream = connect(host, port, opts.connect_timeout, opts.io_timeout)?;
    let mut io = if tls {
        let client_cfg = match tls_cfg {
            Some(c) => c.client_config().map_err(FetchError::Tls)?,
            None => TlsConfig::new().client_config().map_err(FetchError::Tls)?,
        };
        let mut session = TlsSession::client(&client_cfg, host.as_bytes()).map_err(errno_to_io)?;
        session.handshake(&mut stream).map_err(errno_to_io)?;
        Io::Tls {
            stream,
            session: Box::new(session),
        }
    } else {
        Io::Plain(stream)
    };

    let method = if post.is_some() { "POST" } else { "GET" };
    let mut request = format!(
        "{method} {target} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept-Encoding: identity\r\n",
        host_header(host, port, tls)
    );
    for &(name, value) in opts.headers {
        request.push_str(name);
        request.push_str(": ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    if let Some(body) = post {
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    request.push_str("\r\n");
    io.write_all(request.as_bytes())?;
    // A server may refuse a body it has not read (413, 429) and close. The write then fails
    // although an answer is waiting, so the write error counts only when there is none.
    let unsent = post.and_then(|body| io.write_all(body).err());

    let mut lim = Limit::new(max_bytes);

    let status_line = match (read_line_bounded(&mut io, &mut lim), unsent) {
        (Err(_), Some(e)) => return Err(e.into()),
        (line, _) => line?,
    };
    let status = parse_status_line(&status_line)?;

    let mut headers = Vec::new();
    loop {
        let line = read_line_bounded(&mut io, &mut lim)?;
        if line.is_empty() {
            break;
        }
        headers.push(parse_header(&line)?);
    }

    let body = if status == 304 {
        Vec::new()
    } else if header_value(&headers, "transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        read_chunked(&mut io, &mut lim)?
    } else if let Some(cl) = header_value(&headers, "content-length") {
        let n: usize = cl
            .trim()
            .parse()
            .map_err(|_| FetchError::Http(format!("bad Content-Length '{cl}'")))?;
        read_exact_bounded(&mut io, &mut lim, n)?
    } else {
        read_to_end_bounded(&mut io, &mut lim)?
    };

    if tls {
        if let Io::Tls { stream, session } = &mut io {
            session.close(stream);
        }
    }

    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

fn parse_status_line(line: &[u8]) -> Result<u16, FetchError> {
    let s = std::str::from_utf8(line)
        .map_err(|_| FetchError::Http("non-UTF8 status line".to_string()))?;
    let mut parts = s.split_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| FetchError::Http("empty status line".to_string()))?;
    if !version.starts_with("HTTP/1.") {
        return Err(FetchError::Http(format!("bad HTTP version '{version}'")));
    }
    let code: u16 = parts
        .next()
        .ok_or_else(|| FetchError::Http("missing status code".to_string()))?
        .parse()
        .map_err(|_| FetchError::Http("bad status code".to_string()))?;
    Ok(code)
}

fn parse_header(line: &[u8]) -> Result<(String, String), FetchError> {
    let s =
        std::str::from_utf8(line).map_err(|_| FetchError::Http("non-UTF8 header".to_string()))?;
    let (name, value) = s
        .split_once(':')
        .ok_or_else(|| FetchError::Http("malformed header line".to_string()))?;
    Ok((name.trim().to_ascii_lowercase(), value.trim().to_string()))
}

fn read_chunked<R: Read>(r: &mut R, lim: &mut Limit) -> Result<Vec<u8>, FetchError> {
    let mut out = Vec::new();
    loop {
        let line = read_line_bounded(r, lim)?;
        let size_str = line.split(|b| *b == b';').next().unwrap_or_default();
        let size_str = std::str::from_utf8(size_str)
            .map_err(|_| FetchError::Http("non-UTF8 chunk size".to_string()))?
            .trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| FetchError::Http(format!("bad chunk size '{size_str}'")))?;
        if size == 0 {
            // Drain trailers up to the terminating blank line.
            loop {
                let l = read_line_bounded(r, lim)?;
                if l.is_empty() {
                    break;
                }
            }
            return Ok(out);
        }
        let chunk = read_exact_bounded(r, lim, size)?;
        out.extend_from_slice(&chunk);
        // Chunk data is followed by CRLF.
        let crlf = read_exact_bounded(r, lim, 2)?;
        if crlf != *b"\r\n" {
            return Err(FetchError::Http("bad chunk terminator".to_string()));
        }
    }
}

// ---------------------------------------------------------------------------
// Public entry point.
// ---------------------------------------------------------------------------

/// Fetch `rel_path` from a host-only `origin`, returning the raw bytes.
///
/// `origin` may be a plain filesystem directory, `file://<abs>`, `https://host[:port][/prefix]`,
/// or loopback-only `http://host[:port][/prefix]`. `tls_cfg` supplies extra trust roots (tests,
/// private CAs); `None` uses the system Mozilla roots. `max_bytes` is a hard ceiling over the
/// entire response (headers + body).
pub fn fetch_bytes(
    origin: &str,
    rel_path: &str,
    max_bytes: usize,
    tls_cfg: Option<&TlsConfig>,
) -> Result<Vec<u8>, FetchError> {
    validate_rel_path(rel_path)?;

    let mut current = origin.to_string();
    let mut redirected = false;
    for _ in 0..=MAX_REDIRECTS {
        let parsed = parse_origin(&current)?;
        match parsed {
            Origin::File(_) if redirected => {
                // Defense in depth: a redirect may never land on the local filesystem.
                return Err(FetchError::BadRedirect(current));
            }
            Origin::File(base) => {
                let path = base.join(rel_path);
                return read_file(&path, max_bytes);
            }
            Origin::Http {
                host,
                port,
                prefix,
                tls,
            } => {
                let target = if redirected {
                    // Redirect target is a full URL: fetch its path as-is.
                    prefix
                } else if prefix.ends_with('/') {
                    format!("{prefix}{rel_path}")
                } else {
                    format!("{prefix}/{rel_path}")
                };
                let to = Endpoint {
                    host: &host,
                    port,
                    target: &target,
                    tls,
                };
                let resp = http_request(&to, None, tls_cfg, max_bytes, &FetchOptions::default())?;
                if is_redirect(resp.status) {
                    let location = header_value(&resp.headers, "location")
                        .ok_or_else(|| FetchError::Http("redirect without Location".to_string()))?;
                    let next = resolve_redirect(&current, location)?;
                    current = next;
                    redirected = true;
                    continue;
                }
                if resp.status != 200 {
                    return Err(FetchError::Http(format!("HTTP status {}", resp.status)));
                }
                return Ok(resp.body);
            }
        }
    }
    Err(FetchError::TooManyRedirects)
}

/// Conditional GET used by the Canon cache. Sends `If-None-Match` when `etag` is set.
pub fn fetch_conditional(
    url: &str,
    etag: Option<&str>,
    max_bytes: usize,
    tls_cfg: Option<&TlsConfig>,
) -> Result<FetchOutcome, FetchError> {
    match fetch_conditional_with_gone(url, etag, max_bytes, tls_cfg)? {
        GoneOutcome::Fetched(outcome) => Ok(outcome),
        GoneOutcome::Gone { .. } => Err(FetchError::Http("HTTP status 410".to_string())),
    }
}

/// [`fetch_conditional`] that hands back the body of a `410 Gone`, under the same size limit.
pub fn fetch_conditional_with_gone(
    url: &str,
    etag: Option<&str>,
    max_bytes: usize,
    tls_cfg: Option<&TlsConfig>,
) -> Result<GoneOutcome, FetchError> {
    let ua = format!("binaric/{}", crate::VERSION);
    let mut headers: Vec<(&str, &str)> = vec![("User-Agent", ua.as_str())];
    if let Some(tag) = etag {
        headers.push(("If-None-Match", tag));
    }
    let opts = FetchOptions {
        headers: &headers,
        connect_timeout: CONNECT_TIMEOUT,
        io_timeout: IO_TIMEOUT,
    };
    get_url(url, max_bytes, tls_cfg, &opts)
}

/// POSTs `body` to a full `https://` or loopback-only `http://` URL with default timeouts.
pub fn post_url_bytes(
    url: &str,
    content_type: &str,
    body: &[u8],
    max_response_bytes: usize,
    tls_cfg: Option<&TlsConfig>,
) -> Result<HttpReply, FetchError> {
    let ua = format!("binaric/{}", crate::VERSION);
    let opts = FetchOptions {
        headers: &[("User-Agent", ua.as_str()), ("Content-Type", content_type)],
        ..FetchOptions::default()
    };
    post_url_with_options(url, body, max_response_bytes, tls_cfg, &opts)
}

/// POSTs `body` with an explicit `Content-Length` and returns any response, redirects included:
/// a body is never sent on to another URL. The caller names the `Content-Type` in `opts`.
pub fn post_url_with_options(
    url: &str,
    body: &[u8],
    max_response_bytes: usize,
    tls_cfg: Option<&TlsConfig>,
    opts: &FetchOptions<'_>,
) -> Result<HttpReply, FetchError> {
    let Origin::Http {
        host,
        port,
        prefix,
        tls,
    } = parse_full_url_origin(url)?
    else {
        return Err(FetchError::BadOrigin(
            url.to_string(),
            "POST needs an https:// URL".to_string(),
        ));
    };
    let to = Endpoint {
        host: &host,
        port,
        target: &prefix,
        tls,
    };
    let resp = http_request(&to, Some(body), tls_cfg, max_response_bytes, opts)?;
    Ok(HttpReply {
        status: resp.status,
        body: resp.body,
    })
}

/// Fetch a full `https://`, loopback-only `http://`, or `file://` URL with custom headers,
/// configurable timeouts, and HTTP `304 Not Modified` support. Query strings (`?per_page=100`)
/// are allowed; control characters, spaces, backslashes, and `#` fragments are rejected.
pub fn fetch_url_with_options(
    url: &str,
    max_bytes: usize,
    tls_cfg: Option<&TlsConfig>,
    opts: &FetchOptions<'_>,
) -> Result<FetchOutcome, FetchError> {
    match get_url(url, max_bytes, tls_cfg, opts)? {
        GoneOutcome::Fetched(outcome) => Ok(outcome),
        GoneOutcome::Gone { .. } => Err(FetchError::Http("HTTP status 410".to_string())),
    }
}

fn get_url(
    url: &str,
    max_bytes: usize,
    tls_cfg: Option<&TlsConfig>,
    opts: &FetchOptions<'_>,
) -> Result<GoneOutcome, FetchError> {
    validate_extra_headers(opts.headers)?;
    let mut current = url.to_string();
    let mut redirected = false;
    for _ in 0..=MAX_REDIRECTS {
        let parsed = parse_full_url_origin(&current)?;
        match parsed {
            Origin::File(_) if redirected => {
                return Err(FetchError::BadRedirect(current));
            }
            Origin::File(path) => {
                let body = read_file(&path, max_bytes)?;
                return Ok(GoneOutcome::Fetched(FetchOutcome::Modified {
                    body,
                    etag: None,
                }));
            }
            Origin::Http {
                host,
                port,
                prefix,
                tls,
            } => {
                let to = Endpoint {
                    host: &host,
                    port,
                    target: &prefix,
                    tls,
                };
                let resp = http_request(&to, None, tls_cfg, max_bytes, opts)?;
                if is_redirect(resp.status) {
                    let location = header_value(&resp.headers, "location")
                        .ok_or_else(|| FetchError::Http("redirect without Location".to_string()))?;
                    let next = resolve_redirect(&current, location)?;
                    current = next;
                    redirected = true;
                    continue;
                }
                if resp.status == 304 {
                    return Ok(GoneOutcome::Fetched(FetchOutcome::NotModified));
                }
                let etag = header_value(&resp.headers, "etag").map(str::to_string);
                if resp.status == 410 {
                    return Ok(GoneOutcome::Gone {
                        body: resp.body,
                        etag,
                    });
                }
                if resp.status != 200 {
                    return Err(FetchError::Http(format!("HTTP status {}", resp.status)));
                }
                return Ok(GoneOutcome::Fetched(FetchOutcome::Modified {
                    body: resp.body,
                    etag,
                }));
            }
        }
    }
    Err(FetchError::TooManyRedirects)
}

fn read_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>, FetchError> {
    let meta = std::fs::metadata(path).map_err(FetchError::Io)?;
    if meta.len() > max_bytes as u64 {
        return Err(FetchError::TooLarge(max_bytes));
    }
    std::fs::read(path).map_err(FetchError::Io)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    struct Pki {
        ca_pem: String,
        cert_pem: String,
        key_pem: String,
    }

    fn pki(name: &str) -> Pki {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "test ca");
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::new(ca_params, ca_key);
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(vec![name.to_string()])
            .unwrap()
            .signed_by(&leaf_key, &issuer)
            .unwrap();
        Pki {
            ca_pem: ca.pem(),
            cert_pem: leaf.pem(),
            key_pem: leaf_key.serialize_pem(),
        }
    }

    fn client_cfg(p: &Pki) -> TlsConfig {
        let mut c = TlsConfig::new();
        c.add_ca_pem(p.ca_pem.as_bytes()).unwrap();
        c
    }

    /// Spawn a loopback HTTPS server that handshakes one client, drains its request headers,
    /// and replies with `status`, `extra_headers`, and `body`. Returns the bound port.
    fn spawn_https_server(
        p: &Pki,
        status: u16,
        extra_headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> (u16, thread::JoinHandle<()>) {
        let mut sc = TlsConfig::new();
        sc.set_identity_pem(p.cert_pem.as_bytes(), p.key_pem.as_bytes())
            .unwrap();
        let cfg = sc.server_config().unwrap();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let extra = extra_headers
            .iter()
            .map(|(k, v)| format!("{k}: {v}\r\n"))
            .collect::<String>();
        let reason = match status {
            200 => "OK",
            302 => "Found",
            _ => "OK",
        };
        let h = thread::spawn(move || {
            let (mut s, _) = match l.accept() {
                Ok(x) => x,
                Err(_) => return,
            };
            let mut sess = match TlsSession::server(&cfg) {
                Ok(x) => x,
                Err(_) => return,
            };
            if sess.handshake(&mut s).is_err() {
                return;
            }
            let mut req = Vec::new();
            loop {
                match sess.read(&mut s, 4096) {
                    Ok(data) => {
                        if data.is_empty() {
                            break;
                        }
                        req.extend_from_slice(&data);
                        if req.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    Err(_) => return,
                }
            }
            let head = format!(
                "HTTP/1.1 {status} {reason}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sess.write(&mut s, head.as_bytes());
            let _ = sess.write(&mut s, &body);
            sess.close(&mut s);
        });
        (port, h)
    }

    #[test]
    fn http_origin_allows_loopback_only() {
        assert!(matches!(
            parse_origin("http://example.com/mirror"),
            Err(FetchError::InsecureHttp)
        ));
        assert!(matches!(
            parse_origin("http://evil.example:8080/"),
            Err(FetchError::InsecureHttp)
        ));

        match parse_origin("http://127.0.0.1:8080/mirror").unwrap() {
            Origin::Http {
                host,
                port,
                prefix,
                tls,
            } => {
                assert_eq!(host, "127.0.0.1");
                assert_eq!(port, 8080);
                assert_eq!(prefix, "/mirror");
                assert!(!tls);
            }
            Origin::File(_) => panic!("expected http origin"),
        }

        match parse_origin("http://localhost").unwrap() {
            Origin::Http { host, tls, .. } => {
                assert_eq!(host, "localhost");
                assert!(!tls);
            }
            Origin::File(_) => panic!("expected http origin"),
        }
    }

    #[test]
    fn https_fetch_loopback_with_custom_ca() {
        let p = pki("localhost");
        let body = b"hello pkg mirror".to_vec();
        let (port, h) = spawn_https_server(&p, 200, &[], body.clone());
        let cfg = client_cfg(&p);
        let origin = format!("https://localhost:{port}");
        let got = fetch_bytes(&origin, "bundles/abc.bnr", 1 << 20, Some(&cfg)).unwrap();
        assert_eq!(got, body);
        h.join().unwrap();
    }

    #[test]
    fn max_bytes_cap_is_enforced() {
        let p = pki("localhost");
        let body = vec![0x5au8; 4096];
        let (port, h) = spawn_https_server(&p, 200, &[], body);
        let cfg = client_cfg(&p);
        let origin = format!("https://localhost:{port}");
        let err = fetch_bytes(&origin, "bundles/big.bnr", 512, Some(&cfg)).unwrap_err();
        assert!(matches!(err, FetchError::TooLarge(_)));
        h.join().unwrap();
    }

    #[test]
    fn https_to_http_redirect_is_refused() {
        let p = pki("localhost");
        let (port, h) =
            spawn_https_server(&p, 302, &[("location", "http://127.0.0.1:9/")], Vec::new());
        let cfg = client_cfg(&p);
        let origin = format!("https://localhost:{port}");
        let err = fetch_bytes(&origin, "bundles/x.bnr", 1 << 20, Some(&cfg)).unwrap_err();
        assert!(matches!(err, FetchError::RedirectDowngrade));
        h.join().unwrap();
    }

    /// Plain-HTTP loopback server answering each connection from `routes`
    /// (request path -> (status, location, body)); records request lines.
    fn spawn_plain_server(
        routes: Vec<(&'static str, u16, Option<String>, Vec<u8>)>,
        conns: usize,
    ) -> (u16, thread::JoinHandle<Vec<String>>) {
        use std::io::{Read as _, Write as _};
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let h = thread::spawn(move || {
            let mut seen = Vec::new();
            for _ in 0..conns {
                let (mut s, _) = l.accept().unwrap();
                let mut req = Vec::new();
                let mut b = [0u8; 1024];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = s.read(&mut b).unwrap();
                    if n == 0 {
                        break;
                    }
                    req.extend_from_slice(&b[..n]);
                }
                let line = String::from_utf8_lossy(&req)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let path = line.split(' ').nth(1).unwrap_or("").to_string();
                seen.push(path.clone());
                let (st, loc, body) = routes
                    .iter()
                    .find(|r| r.0 == path)
                    .map(|r| (r.1, r.2.clone(), r.3.clone()))
                    .unwrap_or((404, None, Vec::new()));
                let loc = loc
                    .map(|l| format!("Location: {l}\r\n"))
                    .unwrap_or_default();
                let head = format!(
                    "HTTP/1.1 {st} X\r\n{loc}Content-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(head.as_bytes());
                let _ = s.write_all(&body);
            }
            seen
        });
        (port, h)
    }

    #[test]
    fn gone_body_is_returned_only_by_the_dedicated_helper() {
        let routes = vec![("/x", 410, None, b"receipt".to_vec())];
        let (port, h) = spawn_plain_server(routes, 3);
        let url = format!("http://127.0.0.1:{port}/x");
        assert_eq!(
            fetch_conditional_with_gone(&url, None, 1024, None).unwrap(),
            GoneOutcome::Gone {
                body: b"receipt".to_vec(),
                etag: None
            }
        );
        let err = fetch_conditional(&url, None, 1024, None).unwrap_err();
        assert!(matches!(err, FetchError::Http(m) if m == "HTTP status 410"));
        let err = fetch_conditional_with_gone(&url, None, 32, None).unwrap_err();
        assert!(matches!(err, FetchError::TooLarge(32)));
        h.join().unwrap();
    }

    #[test]
    fn post_refuses_plaintext_files_and_redirects() {
        let post = |url: &str| post_url_bytes(url, "application/json", b"{}", 1024, None);
        assert!(matches!(
            post("http://example.com/v1"),
            Err(FetchError::InsecureHttp)
        ));
        assert!(matches!(
            post("file:///tmp/x"),
            Err(FetchError::BadOrigin(..))
        ));
        assert!(matches!(
            post_url_bytes("http://127.0.0.1:1/", "a\r\nX: y", b"", 10, None),
            Err(FetchError::Http(_))
        ));
        let (port, h) =
            spawn_plain_server(vec![("/a", 307, Some("/b".to_string()), Vec::new())], 1);
        assert_eq!(
            post(&format!("http://127.0.0.1:{port}/a")).unwrap().status,
            307
        );
        assert_eq!(h.join().unwrap(), ["/a"]);
    }

    /// The server answers after the headers alone, as it does for an oversized body.
    #[test]
    fn post_reads_an_answer_sent_before_the_body_was_read() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let h = thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let (mut req, mut b) = (Vec::new(), [0u8; 1]);
            while !req.ends_with(b"\r\n\r\n") {
                assert_eq!(s.read(&mut b).unwrap(), 1);
                req.push(b[0]);
            }
            s.write_all(b"HTTP/1.1 413 X\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbig")
                .unwrap();
            s.shutdown(std::net::Shutdown::Write).unwrap();
            // Drains a little and then drops the socket with most of the body unread.
            let mut some = [0u8; 4096];
            let _ = s.read(&mut some);
            thread::sleep(Duration::from_millis(200));
            String::from_utf8(req).unwrap()
        });
        let body = vec![7u8; 32 << 20];
        let url = format!("http://127.0.0.1:{port}/v1/submit/bundle");
        let reply = post_url_bytes(&url, "application/octet-stream", &body, 1024, None).unwrap();
        assert_eq!((reply.status, reply.body), (413, b"big".to_vec()));
        let req = h.join().unwrap();
        assert!(req.starts_with("POST /v1/submit/bundle HTTP/1.1\r\n"));
        assert!(req.contains("Content-Type: application/octet-stream\r\n"));
        assert!(req.contains(&format!("Content-Length: {}\r\n", body.len())));
    }

    #[test]
    fn redirect_to_file_scheme_is_refused() {
        for loc in [
            "file:///etc/passwd",
            "FILE:///etc/passwd",
            "data:text/plain,hi",
            "relative/path",
            "//evil.example/x",
            "ftp://x/y",
        ] {
            assert!(
                resolve_redirect("https://localhost:1/m", loc).is_err(),
                "{loc}"
            );
            assert!(
                resolve_redirect("http://127.0.0.1:1/m", loc).is_err(),
                "{loc}"
            );
        }
        assert!(resolve_redirect("/some/dir", "/x").is_err());
        assert!(resolve_redirect("file:///some/dir", "https://a/b").is_err());

        let (port, h) = spawn_plain_server(
            vec![(
                "/m/bundles/x.bnr",
                302,
                Some("file:///etc/passwd".to_string()),
                Vec::new(),
            )],
            1,
        );
        let origin = format!("http://127.0.0.1:{port}/m");
        let err = fetch_bytes(&origin, "bundles/x.bnr", 1 << 20, None).unwrap_err();
        assert!(matches!(err, FetchError::BadRedirect(_)), "{err:?}");
        h.join().unwrap();
    }

    #[test]
    fn redirect_target_is_fetched_as_is() {
        let (port, h) = spawn_plain_server(
            vec![
                (
                    "/bundles/x.bnr",
                    302,
                    Some("/other/x.bnr".to_string()),
                    vec![],
                ),
                ("/other/x.bnr", 200, None, b"payload".to_vec()),
            ],
            2,
        );
        let origin = format!("http://127.0.0.1:{port}");
        let got = fetch_bytes(&origin, "bundles/x.bnr", 1 << 20, None).unwrap();
        assert_eq!(got, b"payload");
        assert_eq!(h.join().unwrap(), vec!["/bundles/x.bnr", "/other/x.bnr"]);
    }

    #[test]
    fn redirect_loop_is_capped() {
        let (port, h) = spawn_plain_server(
            vec![("/a/x", 302, Some("/a/x".to_string()), vec![])],
            MAX_REDIRECTS + 1,
        );
        let origin = format!("http://127.0.0.1:{port}/a");
        let err = fetch_bytes(&origin, "x", 1 << 20, None).unwrap_err();
        assert!(matches!(err, FetchError::TooManyRedirects), "{err:?}");
        h.join().unwrap();
    }

    #[test]
    fn crlf_and_control_chars_are_rejected() {
        for o in [
            "https://host\r\nX-Evil: 1/",
            "https://host:44\n3/",
            "https://host/pre\r\nfix",
            "https://host/pre fix",
            "https://ho\0st/",
            "http://127.0.0.1/a\nb",
            "https://host\x7f/",
        ] {
            assert!(parse_origin(o).is_err(), "{o:?}");
        }
        for loc in [
            "/a\r\nX: y",
            "https://h/a\nb",
            "/a b",
            "https://h\0/",
            "/a\x7f",
        ] {
            assert!(resolve_redirect("https://h/m", loc).is_err(), "{loc:?}");
        }
        assert!(matches!(
            fetch_bytes("https://host\r\nX: 1/", "a", 10, None),
            Err(FetchError::BadOrigin(..))
        ));
        assert!(parse_origin("https://example.com:8443/mirror/v1").is_ok());
    }

    #[test]
    fn fetch_url_supports_etag_304_headers_query_and_rejects_crlf() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let mut seen = Vec::new();
            for i in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                seen.push(req);
                if i == 0 {
                    stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nContent-Length: 2\r\n\r\n[]",
                        )
                        .unwrap();
                } else {
                    stream
                        .write_all(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 0\r\n\r\n")
                        .unwrap();
                }
            }
            seen
        });

        let url = format!("http://127.0.0.1:{port}/repos/o/r/security-advisories?per_page=100");
        let opts1 = FetchOptions {
            headers: &[
                ("User-Agent", "binaric/test"),
                ("Accept", "application/vnd.github+json"),
            ],
            connect_timeout: Duration::from_secs(2),
            io_timeout: Duration::from_secs(2),
        };
        assert_eq!(
            fetch_url_with_options(&url, 1024, None, &opts1).unwrap(),
            FetchOutcome::Modified {
                body: b"[]".to_vec(),
                etag: Some("\"v1\"".to_string()),
            }
        );

        let opts2 = FetchOptions {
            headers: &[("User-Agent", "binaric/test"), ("If-None-Match", "\"v1\"")],
            connect_timeout: Duration::from_secs(2),
            io_timeout: Duration::from_secs(2),
        };
        assert_eq!(
            fetch_url_with_options(&url, 1024, None, &opts2).unwrap(),
            FetchOutcome::NotModified
        );

        let seen = handle.join().unwrap();
        assert!(seen[0].starts_with("GET /repos/o/r/security-advisories?per_page=100 HTTP/1.1\r\n"));
        assert!(seen[0].contains("User-Agent: binaric/test\r\n"));
        assert!(seen[0].contains("Accept: application/vnd.github+json\r\n"));
        assert!(seen[1].contains("If-None-Match: \"v1\"\r\n"));

        let bad_opts = FetchOptions {
            headers: &[("X-Bad", "ok\r\nInjected: 1")],
            ..FetchOptions::default()
        };
        assert!(matches!(
            fetch_url_with_options(&url, 1024, None, &bad_opts),
            Err(FetchError::Http(_))
        ));
        assert!(matches!(
            fetch_url_with_options(
                "https://example.com/a#frag",
                1024,
                None,
                &FetchOptions::default()
            ),
            Err(FetchError::BadOrigin(..))
        ));
    }
}
