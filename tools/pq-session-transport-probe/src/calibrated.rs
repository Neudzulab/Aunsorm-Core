//! Opt-in transport binding to locally constructed Calibration V2 inputs.
//! This matches contexts between authenticated TLS peers; it does not grant
//! tenant access or verify an issuer assertion.

use crate::{Identity, Result, VerifiedTransport};
use rustls::{
    pki_types::{CertificateDer, ServerName},
    RootCertStore,
};
use std::io::{Read, Write};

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
