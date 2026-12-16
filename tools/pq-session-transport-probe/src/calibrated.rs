//! Opt-in transport binding to locally constructed Calibration V2 inputs.
//! This matches contexts between authenticated TLS peers; it does not grant
//! tenant access or verify an issuer assertion.

use crate::{Identity, Result, VerifiedTransport};
use rustls::{
    pki_types::{CertificateDer, ServerName},
    RootCertStore,
};
use std::io::{Read, Write};

pub mod tcp;

pub use aunsorm_core::calibration_v2::CalibrationContextV2;

/// Require the server to confirm the same V2 context before returning TLS I/O.
/// The caller must supply a locally trusted context and authorize the peer for
/// that tenant. Never construct the expected context from peer-supplied data.
pub fn connect<I: Read + Write>(
    stream: I,
    identity: Identity,
    roots: RootCertStore,
    server_name: ServerName<'static>,
    expected_server: &CertificateDer<'_>,
    local_context: &CalibrationContextV2,
) -> Result<VerifiedTransport<I>> {
    crate::connect(
        stream,
        identity,
        roots,
        server_name,
        expected_server,
        local_context.commitment(),
    )
}

/// Require the client to confirm the same V2 context before returning TLS I/O.
/// The caller must supply a locally trusted context and authorize the peer for
/// that tenant. Never construct the expected context from peer-supplied data.
pub fn accept<I: Read + Write>(
    stream: I,
    identity: Identity,
    roots: RootCertStore,
    expected_client: &CertificateDer<'_>,
    local_context: &CalibrationContextV2,
) -> Result<VerifiedTransport<I>> {
    crate::accept(
        stream,
        identity,
        roots,
        expected_client,
        local_context.commitment(),
    )
}

/// One server identity allowed for one local Calibration V2 context.
///
/// Construct this policy from trusted deployment configuration, never from
/// a request, a certificate presented by the peer, or a received commitment.
pub struct ClientTenantPolicy {
    context: CalibrationContextV2,
    server_name: ServerName<'static>,
    server_pin: CertificateDer<'static>,
}

impl ClientTenantPolicy {
    /// Bind an approved server name and exact leaf to this context.
    #[must_use]
    pub fn new(
        context: CalibrationContextV2,
        server_name: ServerName<'static>,
        server_pin: CertificateDer<'static>,
    ) -> Self {
        Self {
            context,
            server_name,
            server_pin,
        }
    }

    /// Open a channel only to the server authorized by this local policy.
    /// The caller supplies a blocking stream with enforced I/O deadlines.
    pub fn connect<I: Read + Write>(
        &self,
        stream: I,
        identity: Identity,
        roots: RootCertStore,
    ) -> Result<AuthorizedTransport<I>> {
        connect(
            stream,
            identity,
            roots,
            self.server_name.clone(),
            &self.server_pin,
            &self.context,
        )
        .map(AuthorizedTransport)
    }
}

/// One client identity allowed for one local Calibration V2 context.
///
/// Select the policy using trusted local configuration. The peer cannot
/// supply or replace its allowed certificate at connection time.
pub struct ServerTenantPolicy {
    context: CalibrationContextV2,
    client_pin: CertificateDer<'static>,
}

impl ServerTenantPolicy {
    /// Bind an approved client leaf to this context.
    #[must_use]
    pub fn new(context: CalibrationContextV2, client_pin: CertificateDer<'static>) -> Self {
        Self {
            context,
            client_pin,
        }
    }

    /// Open a channel only to the client authorized by this local policy.
    /// The caller supplies a blocking stream with enforced I/O deadlines.
    pub fn accept<I: Read + Write>(
        &self,
        stream: I,
        identity: Identity,
        roots: RootCertStore,
    ) -> Result<AuthorizedTransport<I>> {
        accept(stream, identity, roots, &self.client_pin, &self.context).map(AuthorizedTransport)
    }
}

/// TLS I/O after both the locally configured peer rule and context check.
/// This is not a bearer credential or a grant of application permissions.
pub struct AuthorizedTransport<I>(VerifiedTransport<I>);

impl<I: Read + Write> Read for AuthorizedTransport<I> {
    fn read(&mut self, data: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(data)
    }
}

impl<I: Read + Write> Write for AuthorizedTransport<I> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.0.write(data)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}
