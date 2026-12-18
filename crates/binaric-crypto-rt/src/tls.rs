// Copyright (c) 2026 Creative Artistic Technology Camp

//! Sealed TLS (v0.8b): rustls + aws-lc-rs, IO-agnostic. The caller owns the socket and passes it
//! to each call, so one `TlsSession` can sit on any `Read + Write` (a `TcpStream` in the host).

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, Connection, RootCertStore, ServerConfig};
use std::io::{self, Read, Write};
use std::sync::Arc;

pub const EIO: i64 = 5;
pub const EINVAL: i64 = 22;
pub const EPROTO: i64 = 71;
pub const ECONNRESET: i64 = 104;
pub const ETIMEDOUT: i64 = 110;

/// Host TLS policy: extra trust roots (on top of Mozilla's) and an optional server identity.
#[derive(Default)]
pub struct TlsConfig {
    extra_roots: Vec<CertificateDer<'static>>,
    server_identity: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
}

impl Clone for TlsConfig {
    fn clone(&self) -> Self {
        Self {
            extra_roots: self.extra_roots.clone(),
            server_identity: self
                .server_identity
                .as_ref()
                .map(|(c, k)| (c.clone(), k.clone_key())),
        }
    }
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

impl TlsConfig {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add every certificate in a PEM file as a trusted root.
    pub fn add_ca_pem_file(&mut self, path: &str) -> Result<(), String> {
        let certs = CertificateDer::pem_file_iter(path)
            .map_err(|e| format!("cannot read CA '{path}': {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("invalid CA PEM '{path}': {e}"))?;
        if certs.is_empty() {
            return Err(format!("no certificates in '{path}'"));
        }
        self.extra_roots.extend(certs);
        Ok(())
    }

    pub fn add_ca_pem(&mut self, pem: &[u8]) -> Result<(), String> {
        let certs = CertificateDer::pem_slice_iter(pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("invalid CA PEM: {e}"))?;
        if certs.is_empty() {
            return Err("no certificates in CA PEM".into());
        }
        self.extra_roots.extend(certs);
        Ok(())
    }

    pub fn add_ca_der(&mut self, der: Vec<u8>) {
        self.extra_roots.push(CertificateDer::from(der));
    }

    /// Server chain and private key from PEM files.
    pub fn set_identity_pem_files(&mut self, cert: &str, key: &str) -> Result<(), String> {
        let chain = CertificateDer::pem_file_iter(cert)
            .map_err(|e| format!("cannot read cert '{cert}': {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("invalid cert PEM '{cert}': {e}"))?;
        if chain.is_empty() {
            return Err(format!("no certificates in '{cert}'"));
        }
        let k = PrivateKeyDer::from_pem_file(key)
            .map_err(|e| format!("cannot read key '{key}': {e}"))?;
        self.server_identity = Some((chain, k));
        Ok(())
    }

    pub fn set_identity_pem(&mut self, cert_pem: &[u8], key_pem: &[u8]) -> Result<(), String> {
        let chain = CertificateDer::pem_slice_iter(cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("invalid cert PEM: {e}"))?;
        if chain.is_empty() {
            return Err("no certificates in cert PEM".into());
        }
        let k =
            PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| format!("invalid key PEM: {e}"))?;
        self.server_identity = Some((chain, k));
        Ok(())
    }

    pub fn set_identity_der(&mut self, chain: Vec<Vec<u8>>, key_pkcs8: Vec<u8>) {
        let chain = chain.into_iter().map(CertificateDer::from).collect();
        let k = PrivateKeyDer::Pkcs8(key_pkcs8.into());
        self.server_identity = Some((chain, k));
    }

    pub fn has_identity(&self) -> bool {
        self.server_identity.is_some()
    }

    pub fn client_config(&self) -> Result<Arc<ClientConfig>, String> {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for c in &self.extra_roots {
            roots.add(c.clone()).map_err(|e| format!("bad root: {e}"))?;
        }
        let cfg = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Arc::new(cfg))
    }

    pub fn server_config(&self) -> Result<Arc<ServerConfig>, String> {
        let (chain, key) = self
            .server_identity
            .as_ref()
            .ok_or_else(|| "no server identity".to_string())?;
        let cfg = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_no_client_auth()
            .with_single_cert(chain.clone(), key.clone_key())
            .map_err(|e| e.to_string())?;
        Ok(Arc::new(cfg))
    }
}

/// Map an IO-layer error produced while driving rustls to the contract errno.
fn errno_of(e: &io::Error) -> i64 {
    match e.kind() {
        io::ErrorKind::UnexpectedEof => ECONNRESET,
        io::ErrorKind::InvalidData => EPROTO,
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => ETIMEDOUT,
        _ => {
            if e.get_ref().is_some_and(|i| i.is::<rustls::Error>()) {
                EPROTO
            } else {
                e.raw_os_error().map_or(EIO, i64::from)
            }
        }
    }
}

pub struct TlsSession {
    conn: Connection,
}

impl TlsSession {
    /// `Err(EINVAL)` if `server_name` is not a valid DNS name or IP literal.
    pub fn client(cfg: &Arc<ClientConfig>, server_name: &[u8]) -> Result<Self, i64> {
        let s = std::str::from_utf8(server_name).map_err(|_| EINVAL)?;
        let name = ServerName::try_from(s.to_string()).map_err(|_| EINVAL)?;
        let c = rustls::ClientConnection::new(cfg.clone(), name).map_err(|_| EPROTO)?;
        Ok(Self { conn: c.into() })
    }

    pub fn server(cfg: &Arc<ServerConfig>) -> Result<Self, i64> {
        let c = rustls::ServerConnection::new(cfg.clone()).map_err(|_| EPROTO)?;
        Ok(Self { conn: c.into() })
    }

    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    /// Drive the handshake to completion (blocking IO).
    pub fn handshake<T: Read + Write>(&mut self, io: &mut T) -> Result<(), i64> {
        while self.conn.is_handshaking() {
            self.conn.complete_io(io).map_err(|e| errno_of(&e))?;
        }
        // Flush the final flight (TLS 1.3 client Finished, server tickets).
        self.flush(io)
    }

    fn flush<T: Read + Write>(&mut self, io: &mut T) -> Result<(), i64> {
        while self.conn.wants_write() {
            self.conn.write_tls(io).map_err(|e| errno_of(&e))?;
        }
        Ok(())
    }

    /// Up to `max` plaintext bytes; blocks for at least one. `Ok(empty)` on clean `close_notify`
    /// (or `max == 0`). A peer that closes the socket without `close_notify` is `ECONNRESET`.
    pub fn read<T: Read + Write>(&mut self, io: &mut T, max: usize) -> Result<Vec<u8>, i64> {
        if max == 0 {
            return Ok(Vec::new());
        }
        let mut buf = vec![0u8; max];
        loop {
            match self.conn.reader().read(&mut buf) {
                Ok(n) => {
                    buf.truncate(n);
                    return Ok(buf);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.conn.complete_io(io).map_err(|e| errno_of(&e))?;
                }
                Err(e) => return Err(errno_of(&e)),
            }
        }
    }

    /// Encrypt and send all of `data`; returns `data.len()`.
    pub fn write<T: Read + Write>(&mut self, io: &mut T, data: &[u8]) -> Result<usize, i64> {
        self.conn
            .writer()
            .write_all(data)
            .map_err(|e| errno_of(&e))?;
        self.flush(io)?;
        io.flush().map_err(|e| errno_of(&e))?;
        Ok(data.len())
    }

    /// Best-effort `close_notify`.
    pub fn close<T: Read + Write>(&mut self, io: &mut T) {
        self.conn.send_close_notify();
        let _ = self.flush(io);
        let _ = io.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};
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

    fn server_cfg(p: &Pki) -> Arc<ServerConfig> {
        let mut c = TlsConfig::new();
        c.set_identity_pem(p.cert_pem.as_bytes(), p.key_pem.as_bytes())
            .unwrap();
        c.server_config().unwrap()
    }

    fn client_cfg(p: Option<&Pki>) -> Arc<ClientConfig> {
        let mut c = TlsConfig::new();
        if let Some(p) = p {
            c.add_ca_pem(p.ca_pem.as_bytes()).unwrap();
        }
        c.client_config().unwrap()
    }

    /// Spawn a server running `f` on the first accepted (handshaken) session.
    fn spawn_server<F>(p: &Pki, f: F) -> (u16, thread::JoinHandle<()>)
    where
        F: FnOnce(TlsSession, TcpStream) + Send + 'static,
    {
        let cfg = server_cfg(p);
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let h = thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut sess = TlsSession::server(&cfg).unwrap();
            if sess.handshake(&mut s).is_ok() {
                f(sess, s);
            }
        });
        (port, h)
    }

    #[test]
    fn ping_pong_and_kx_group() {
        let p = pki("localhost");
        let (port, h) = spawn_server(&p, |mut sess, mut s| {
            let got = sess.read(&mut s, 16).unwrap();
            assert_eq!(got, b"ping");
            assert_eq!(sess.write(&mut s, b"pong").unwrap(), 4);
            sess.close(&mut s);
        });
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let mut c = TlsSession::client(&client_cfg(Some(&p)), b"localhost").unwrap();
        c.handshake(&mut s).unwrap();
        let kx = c.connection().negotiated_key_exchange_group().unwrap();
        eprintln!("negotiated kx group: {:?}", kx.name());
        assert_eq!(kx.name(), rustls::NamedGroup::X25519MLKEM768);
        c.write(&mut s, b"ping").unwrap();
        assert_eq!(c.read(&mut s, 16).unwrap(), b"pong");
        // clean close_notify -> empty
        assert_eq!(c.read(&mut s, 16).unwrap(), b"");
        h.join().unwrap();
    }

    #[test]
    fn wrong_name_is_eproto() {
        let p = pki("localhost");
        let (port, h) = spawn_server(&p, |_, _| {});
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let mut c = TlsSession::client(&client_cfg(Some(&p)), b"example.com").unwrap();
        assert_eq!(c.handshake(&mut s), Err(EPROTO));
        h.join().unwrap();
    }

    #[test]
    fn untrusted_ca_is_eproto() {
        let p = pki("localhost");
        let (port, h) = spawn_server(&p, |_, _| {});
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let mut c = TlsSession::client(&client_cfg(None), b"localhost").unwrap();
        assert_eq!(c.handshake(&mut s), Err(EPROTO));
        h.join().unwrap();
    }

    #[test]
    fn invalid_server_name_is_einval() {
        let cfg = client_cfg(None);
        assert_eq!(TlsSession::client(&cfg, b"not a name!").err(), Some(EINVAL));
        assert_eq!(TlsSession::client(&cfg, &[0xff, 0xfe]).err(), Some(EINVAL));
    }

    #[test]
    fn close_without_notify_is_econnreset() {
        let p = pki("localhost");
        let (port, h) = spawn_server(&p, |_sess, s| drop(s));
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let mut c = TlsSession::client(&client_cfg(Some(&p)), b"localhost").unwrap();
        c.handshake(&mut s).unwrap();
        h.join().unwrap();
        assert_eq!(c.read(&mut s, 16), Err(ECONNRESET));
    }
}
