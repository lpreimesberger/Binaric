//! `conn_set_deadline`: one absolute time limit over any number of socket calls.
//!
//! `SO_RCVTIMEO` / `SO_SNDTIMEO` restart on every call, so a peer that trickles bytes can hold a
//! multi-call operation (a TLS handshake, a large write) open for ever. [`DeadlineStream`] caps
//! each call at the time left, so the operation as a whole ends at the deadline.

use std::io::{self, IoSlice, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

/// One direction's socket timeout while a [`DeadlineStream`] is overriding it.
#[derive(Default)]
struct Slot {
    /// The timeout as the socket reports it after our last override.
    armed: Option<Option<Duration>>,
    /// The program's own `conn_set_timeouts` value, still honoured and put back on drop.
    configured: Option<Duration>,
}

#[derive(Clone, Copy)]
enum Dir {
    Read,
    Write,
}

/// A blocking `TcpStream` whose every read and write fails with `TimedOut` once `deadline` has
/// passed. With no deadline it adds nothing to the plain stream.
pub struct DeadlineStream<'a> {
    stream: &'a mut TcpStream,
    deadline: Option<Instant>,
    read: Slot,
    write: Slot,
}

impl<'a> DeadlineStream<'a> {
    pub fn new(stream: &'a mut TcpStream, deadline: Option<Instant>) -> Self {
        Self {
            stream,
            deadline,
            read: Slot::default(),
            write: Slot::default(),
        }
    }

    /// The deadline has passed.
    pub fn expired(&self) -> bool {
        self.deadline.is_some_and(|d| Instant::now() >= d)
    }

    fn timeout(&self, dir: Dir) -> io::Result<Option<Duration>> {
        match dir {
            Dir::Read => self.stream.read_timeout(),
            Dir::Write => self.stream.write_timeout(),
        }
    }

    fn set_timeout(&self, dir: Dir, t: Option<Duration>) -> io::Result<()> {
        match dir {
            Dir::Read => self.stream.set_read_timeout(t),
            Dir::Write => self.stream.set_write_timeout(t),
        }
    }

    /// Limits the next call in `dir` to the time left, or to the program's own timeout if that
    /// is shorter.
    fn arm(&mut self, dir: Dir) -> io::Result<()> {
        let Some(deadline) = self.deadline else {
            return Ok(());
        };
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let current = self.timeout(dir)?;
        let slot = match dir {
            Dir::Read => &mut self.read,
            Dir::Write => &mut self.write,
        };
        // Anything but our own override was set by the program, possibly from another thread
        // holding the `conn` cap while this one holds its `tls`.
        if slot.armed != Some(current) {
            slot.configured = current;
        }
        let limit = slot.configured.map_or(left, |c| c.min(left));
        self.set_timeout(dir, Some(limit))?;
        let armed = Some(self.timeout(dir)?);
        match dir {
            Dir::Read => self.read.armed = armed,
            Dir::Write => self.write.armed = armed,
        }
        Ok(())
    }

    fn io<R>(
        &mut self,
        dir: Dir,
        mut op: impl FnMut(&mut TcpStream) -> io::Result<R>,
    ) -> io::Result<R> {
        loop {
            self.arm(dir)?;
            match op(self.stream) {
                // Socket timeouts turn off SA_RESTART, so retry with the time that is left.
                Err(e) if self.deadline.is_some() && e.kind() == io::ErrorKind::Interrupted => {}
                r => return r,
            }
        }
    }
}

impl Drop for DeadlineStream<'_> {
    fn drop(&mut self) {
        for (dir, slot) in [(Dir::Read, &self.read), (Dir::Write, &self.write)] {
            if slot.armed.is_some() && self.timeout(dir).ok() == slot.armed {
                let _ = self.set_timeout(dir, slot.configured);
            }
        }
    }
}

impl Read for DeadlineStream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.io(Dir::Read, |s| s.read(buf))
    }
}

impl Write for DeadlineStream<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.io(Dir::Write, |s| s.write(buf))
    }

    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        self.io(Dir::Write, |s| s.write_vectored(bufs))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        (a, l.accept().unwrap().0)
    }

    fn in_ms(ms: u64) -> Option<Instant> {
        Some(Instant::now() + Duration::from_millis(ms))
    }

    #[test]
    fn deadline_spans_calls_and_restores_the_configured_timeouts() {
        let (mut a, mut b) = pair();
        a.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let peer = std::thread::spawn(move || {
            while b.write_all(b"x").is_ok() {
                std::thread::sleep(Duration::from_millis(30));
            }
        });
        let t0 = Instant::now();
        let mut s = DeadlineStream::new(&mut a, in_ms(300));
        let mut got = 0;
        let err = loop {
            match s.read(&mut [0u8; 1]) {
                Ok(n) => got += n,
                Err(e) => break e,
            }
        };
        assert!(matches!(
            err.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
        assert!(got > 1, "the peer was trickling");
        let took = t0.elapsed();
        assert!(took >= Duration::from_millis(290) && took < Duration::from_secs(2));
        drop(s);
        assert_eq!(a.read_timeout().unwrap(), Some(Duration::from_secs(5)));
        assert_eq!(a.write_timeout().unwrap(), None);
        drop(a);
        peer.join().unwrap();
    }

    #[test]
    fn a_shorter_configured_timeout_still_applies() {
        let (mut a, _b) = pair();
        a.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        let t0 = Instant::now();
        let mut s = DeadlineStream::new(&mut a, in_ms(10_000));
        assert!(s.read(&mut [0u8; 1]).is_err());
        assert!(!s.expired());
        assert!(t0.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_timeout_changed_mid_operation_is_kept() {
        let (mut a, mut b) = pair();
        let other = a.try_clone().unwrap();
        b.write_all(b"xy").unwrap();
        let mut s = DeadlineStream::new(&mut a, in_ms(5_000));
        s.read_exact(&mut [0u8; 1]).unwrap();
        other
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        s.read_exact(&mut [0u8; 1]).unwrap();
        drop(s);
        assert_eq!(a.read_timeout().unwrap(), Some(Duration::from_secs(2)));
    }
}
