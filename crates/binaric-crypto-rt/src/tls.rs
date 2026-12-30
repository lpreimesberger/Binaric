// Copyright (c) 2026 Creative Artistic Technology Camp

//! Sealed TLS (v0.8b): rustls + aws-lc-rs, IO-agnostic. The caller owns the socket and passes it
//! to each call, so one `TlsSession` can sit on any `Read + Write` (a `TcpStream` in the host).

use crate::deadline::DeadlineStream;
use crate::keystore::P384Signer;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{
    ClientConfig, Connection, RootCertStore, ServerConfig, SignatureAlgorithm, SignatureScheme,
};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::Instant;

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

// ---- v0.20a sealed-key TLS server identity (ECDSA P-384 / ES384) --------------------------------

/// DER `SEQUENCE { INTEGER r, INTEGER s }` of a 96-byte raw `r || s` (RFC 3279 / X9.62
/// `ECDSA-Sig-Value`), as TLS `CertificateVerify` carries it. Each integer is the big-endian
/// value with leading zero bytes stripped (at least one byte kept), plus one `0x00` pad byte
/// when the high bit is set. Lengths stay under 128, so every length is one byte.
pub fn ecdsa_p384_raw_to_der(raw: &[u8; 96]) -> Vec<u8> {
    fn int(out: &mut Vec<u8>, be: &[u8]) {
        let first = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
        let be = &be[first..];
        let pad = be[0] & 0x80 != 0;
        out.push(0x02);
        out.push((be.len() + usize::from(pad)) as u8);
        if pad {
            out.push(0);
        }
        out.extend_from_slice(be);
    }
    let mut body = Vec::with_capacity(102);
    int(&mut body, &raw[..48]);
    int(&mut body, &raw[48..]);
    let mut out = Vec::with_capacity(body.len() + 2);
    out.push(0x30);
    out.push(body.len() as u8);
    out.extend_from_slice(&body);
    out
}

/// DER `SubjectPublicKeyInfo` of a 97-byte uncompressed P-384 point (id-ecPublicKey, secp384r1).
pub fn p384_spki_der(pubkey: &[u8]) -> Vec<u8> {
    const PREFIX: [u8; 23] = [
        0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05,
        0x2b, 0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
    ];
    let mut out = PREFIX.to_vec();
    out.extend_from_slice(pubkey);
    out
}

/// One DER TLV at the start of `d`: `(tag, content, rest)`.
fn der_tlv(d: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *d.first()?;
    let l0 = *d.get(1)?;
    let (len, hdr) = if l0 < 0x80 {
        (usize::from(l0), 2)
    } else {
        let n = usize::from(l0 & 0x7f);
        if n == 0 || n > 3 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | usize::from(*d.get(2 + i)?);
        }
        (len, 2 + n)
    };
    let end = hdr.checked_add(len)?;
    Some((tag, d.get(hdr..end)?, d.get(end..)?))
}

/// The full DER `SubjectPublicKeyInfo` TLV of an X.509 certificate.
fn cert_spki(cert: &[u8]) -> Option<&[u8]> {
    let (_, cert_body, _) = der_tlv(cert)?;
    let (_, mut tbs, _) = der_tlv(cert_body)?;
    // [0] version (optional), serial, signature alg, issuer, validity, subject, then SPKI.
    let (t, _, rest) = der_tlv(tbs)?;
    tbs = if t == 0xa0 { rest } else { tbs };
    for _ in 0..5 {
        let (_, _, rest) = der_tlv(tbs)?;
        tbs = rest;
    }
    let (_, _, after) = der_tlv(tbs)?;
    tbs.get(..tbs.len() - after.len())
}

type SignerSlot = Arc<Mutex<Option<Arc<dyn P384Signer>>>>;

/// rustls signing key whose private half lives behind a [`P384Signer`] (vault or TPM). The
/// handle is held in a revocable slot: the handshake signs once (TLS 1.3 `CertificateVerify`);
/// afterwards [`SealedP384Identity::revoke`] drops it, so a live `Cap<Tls>` (which keeps the
/// `ServerConfig` alive through rustls) holds no reference that could outlive the key.
struct P384SigningKey {
    slot: SignerSlot,
    spki: Vec<u8>,
}

impl std::fmt::Debug for P384SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("P384SigningKey")
    }
}

struct P384TlsSigner {
    slot: SignerSlot,
}

impl std::fmt::Debug for P384TlsSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("P384TlsSigner")
    }
}

impl SigningKey for P384SigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ECDSA_NISTP384_SHA384)
            .then(|| {
                Box::new(P384TlsSigner {
                    slot: Arc::clone(&self.slot),
                }) as Box<dyn Signer>
            })
    }

    fn public_key(&self) -> Option<rustls::pki_types::SubjectPublicKeyInfoDer<'_>> {
        Some(rustls::pki_types::SubjectPublicKeyInfoDer::from(
            self.spki.as_slice(),
        ))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

impl Signer for P384TlsSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let signer = self
            .slot
            .lock()
            .map_err(|_| rustls::Error::General("key slot poisoned".into()))?
            .clone()
            .ok_or_else(|| rustls::Error::General("sealed key revoked".into()))?;
        let digest = crate::sha384_digest(message);
        let raw = signer
            .sign_digest(&digest)
            .map_err(|e| rustls::Error::General(format!("sealed key sign failed ({e})")))?;
        let raw: [u8; 96] = raw
            .try_into()
            .map_err(|_| rustls::Error::General("bad signature length".into()))?;
        Ok(ecdsa_p384_raw_to_der(&raw))
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP384_SHA384
    }
}

#[derive(Debug)]
struct FixedCertResolver(Arc<CertifiedKey>);

impl ResolvesServerCert for FixedCertResolver {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

/// A server identity whose key is a sealed ECDSA P-384 key. Revoked on drop and by
/// [`Self::revoke`].
pub struct SealedP384Identity {
    config: Arc<ServerConfig>,
    slot: SignerSlot,
}

impl SealedP384Identity {
    /// Builds the identity. `Err(EINVAL)` for an empty / invalid `chain_pem` or when the leaf
    /// certificate's public key is not `signer`'s public key (a misconfiguration guard: the
    /// handshake could otherwise only fail at the peer).
    pub fn new(chain_pem: &[u8], signer: Arc<dyn P384Signer>) -> Result<Self, i64> {
        let chain = CertificateDer::pem_slice_iter(chain_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| EINVAL)?;
        let Some(leaf) = chain.first() else {
            return Err(EINVAL);
        };
        let spki = p384_spki_der(&signer.public_key());
        if cert_spki(leaf.as_ref()) != Some(spki.as_slice()) {
            return Err(EINVAL);
        }
        let slot: SignerSlot = Arc::new(Mutex::new(Some(signer)));
        let key = P384SigningKey {
            slot: Arc::clone(&slot),
            spki,
        };
        let certified = Arc::new(CertifiedKey::new(chain, Arc::new(key)));
        let config = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(|_| EPROTO)?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(FixedCertResolver(certified)));
        Ok(Self {
            config: Arc::new(config),
            slot,
        })
    }

    pub fn config(&self) -> &Arc<ServerConfig> {
        &self.config
    }

    /// Drops the signing handle. TLS 1.3 servers sign only the handshake `CertificateVerify`
    /// (key updates and tickets never sign), so a finished session never needs the key again;
    /// any later signing attempt fails closed.
    pub fn revoke(&self) {
        if let Ok(mut g) = self.slot.lock() {
            *g = None;
        }
    }
}

impl Drop for SealedP384Identity {
    fn drop(&mut self) {
        self.revoke();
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
                crate::os_errno::os_errno(e).unwrap_or(EIO)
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
        // rustls queues a bounded amount (64 KiB), so send as it fills.
        let mut rest = data;
        while !rest.is_empty() {
            let n = self.conn.writer().write(rest).map_err(|e| errno_of(&e))?;
            rest = &rest[n..];
            let sent = self.conn.wants_write();
            self.flush(io)?;
            if n == 0 && !sent {
                return Err(EIO);
            }
        }
        self.flush(io)?;
        io.flush().map_err(|e| errno_of(&e))?;
        Ok(data.len())
    }

    /// [`Self::read`] under a `conn_set_deadline`. Once it has passed this is `ETIMEDOUT`, even
    /// with decrypted data waiting.
    pub fn read_by(
        &mut self,
        stream: &mut TcpStream,
        deadline: Option<Instant>,
        max: usize,
    ) -> Result<Vec<u8>, i64> {
        let mut io = DeadlineStream::new(stream, deadline);
        if io.expired() {
            return Err(ETIMEDOUT);
        }
        self.read(&mut io, max)
    }

    /// [`Self::write`] under a `conn_set_deadline`. Nothing is queued once it has passed.
    pub fn write_by(
        &mut self,
        stream: &mut TcpStream,
        deadline: Option<Instant>,
        data: &[u8],
    ) -> Result<usize, i64> {
        let mut io = DeadlineStream::new(stream, deadline);
        if io.expired() {
            return Err(ETIMEDOUT);
        }
        self.write(&mut io, data)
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
    fn p384_der_signature_edge_cases() {
        // r = 0x00..01 (leading zeros stripped), s = 0xff..ff (high bit: pad).
        let mut raw = [0u8; 96];
        raw[47] = 1;
        raw[48..].fill(0xff);
        let der = ecdsa_p384_raw_to_der(&raw);
        let mut want = vec![0x30, 3 + 2 + 49, 0x02, 0x01, 0x01, 0x02, 0x31, 0x00];
        want.extend_from_slice(&[0xff; 48]);
        assert_eq!(der, want);
        // r = 0 (kept as one zero byte), s = 0x80 followed by zeros after stripped zeros.
        let mut raw = [0u8; 96];
        raw[48 + 10] = 0x80;
        let der = ecdsa_p384_raw_to_der(&raw);
        let mut want = vec![0x30, 44, 0x02, 0x01, 0x00, 0x02, 0x27, 0x00, 0x80];
        want.extend_from_slice(&[0u8; 37]);
        assert_eq!(der, want);
        // High bit clear, no leading zero: unchanged width.
        let mut raw = [0x7fu8; 96];
        raw[0] = 0x01;
        let der = ecdsa_p384_raw_to_der(&raw);
        assert_eq!(&der[..4], &[0x30, 100, 0x02, 48]);
        assert_eq!(der.len(), 102);
        // Maximum: both pad bytes.
        let der = ecdsa_p384_raw_to_der(&[0xffu8; 96]);
        assert_eq!(&der[..5], &[0x30, 102, 0x02, 49, 0x00]);
        assert_eq!(der.len(), 104);
        // Round trip against the p384 DER parser for many real signatures.
        for i in 0..64u8 {
            let (pk, sk) = crate::ecdsa_p384_keygen().unwrap();
            let sig = crate::ecdsa_p384_sign(&sk, &[i]).unwrap();
            let der = ecdsa_p384_raw_to_der(sig.as_slice().try_into().unwrap());
            let parsed = p384::ecdsa::Signature::from_der(&der).unwrap();
            assert_eq!(parsed.to_bytes().as_slice(), sig.as_slice());
            assert!(crate::ecdsa_p384_verify(&pk, &[i], &sig));
        }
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
