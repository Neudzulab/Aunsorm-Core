#![forbid(unsafe_code)]
//! Opt-in blocking TLS transport. No listener, credentials, or fallback are
//! installed automatically. This path is not an Aunsorm session packet codec.

use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, ServerName},
    RootCertStore,
};
use std::{
    error::Error,
    io::{self, Read, Write},
};

mod bound;
#[cfg(feature = "calibration-v2")]
pub mod calibrated;
#[cfg(test)]
mod fixture;

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const ALPN: &[u8] = b"aunsorm-pq-rustls/3";

/// TLS identity supplied by the caller. The private key is not exposed by this API.
pub struct Identity {
    pub certificate: CertificateDer<'static>,
    pub private_key: PrivateKeyDer<'static>,
}

/// The only transport exposed to callers after successful mutual authentication
/// and application context confirmation. There is no raw socket or key accessor.
pub struct VerifiedTransport<I>(bound::BoundSession<I>);

/// Authenticate the server's configured name and role-specific certificate pin.
/// Supply a blocking stream with enforced handshake and I/O deadlines.
pub fn connect<I: Read + Write>(
    stream: I,
    identity: Identity,
    roots: RootCertStore,
    server_name: ServerName<'static>,
    expected_server: &CertificateDer<'_>,
    context: &[u8; 32],
) -> Result<VerifiedTransport<I>> {
    let pending = bound::PendingSession::client(
        (identity.certificate, identity.private_key),
        roots,
        server_name,
    )?;
    Ok(VerifiedTransport(pending.connect(
        stream,
        expected_server,
        context,
    )?))
}

/// Authenticate a client with a trusted certificate and exact role-specific pin.
/// Supply a blocking stream with enforced handshake and I/O deadlines.
pub fn accept<I: Read + Write>(
    stream: I,
    identity: Identity,
    roots: RootCertStore,
    expected_client: &CertificateDer<'_>,
    context: &[u8; 32],
) -> Result<VerifiedTransport<I>> {
    let pending =
        bound::PendingSession::server((identity.certificate, identity.private_key), roots)?;
    Ok(VerifiedTransport(pending.connect(
        stream,
        expected_client,
        context,
    )?))
}

impl<I: Read + Write> Read for VerifiedTransport<I> {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        self.0.read(data)
    }
}

impl<I: Read + Write> Write for VerifiedTransport<I> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.write(data)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}
