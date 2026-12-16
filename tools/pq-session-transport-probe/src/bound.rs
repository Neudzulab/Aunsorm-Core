//! A test-only adapter from a fully authenticated transport to two ratchets.
#[cfg(test)]
mod record;
#[cfg(test)]
pub(super) use record::ProtectedSession;

use std::{
    io::{self, Read, Write},
    sync::Arc,
};

#[cfg(test)]
use aunsorm_core::SessionRatchet;
use rustls::{
    client::Resumption,
    crypto::{aws_lc_rs, CryptoProvider, WebPkiSupportedAlgorithms},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName},
    server::WebPkiClientVerifier,
    ClientConfig, ClientConnection, Connection, HandshakeKind, NamedGroup, ProtocolVersion,
    RootCertStore, ServerConfig, ServerConnection, SignatureScheme, SupportedProtocolVersion,
};
#[cfg(test)]
use zeroize::Zeroizing;

#[cfg(test)]
use crate::fixture::{certificate, key, roots};
use crate::{Result, ALPN};

type Credential = (CertificateDer<'static>, PrivateKeyDer<'static>);

const VERSIONS: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];

fn provider(strict_group: bool) -> Result<Arc<CryptoProvider>> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![if strict_group {
        aws_lc_rs::kx_group::X25519MLKEM768
    } else {
        aws_lc_rs::kx_group::X25519
    }];
    let entry = provider
        .signature_verification_algorithms
        .mapping
        .iter()
        .find(|(scheme, _)| *scheme == SignatureScheme::ML_DSA_65)
        .ok_or("provider lacks ML-DSA-65")?;
    provider.signature_verification_algorithms = WebPkiSupportedAlgorithms {
        all: entry.1,
        mapping: std::slice::from_ref(entry),
    };
    Ok(Arc::new(provider))
}

pub(super) struct PendingSession(Connection);

impl PendingSession {
    pub(super) fn client(
        credential: Credential,
        roots: RootCertStore,
        expected_name: ServerName<'static>,
    ) -> Result<Self> {
        Ok(Self(configure_client(
            Some(credential),
            roots,
            true,
            ALPN,
            expected_name,
        )?))
    }

    pub(super) fn server(credential: Credential, roots: RootCertStore) -> Result<Self> {
        Ok(Self(configure_server(credential, roots)?))
    }

    pub(super) fn connect<I: Read + Write>(
        self,
        mut io: I,
        expected_peer: &CertificateDer<'_>,
        context: &[u8; 32],
    ) -> Result<BoundSession<I>> {
        let mut conn = self.0;
        conn.complete_io(&mut io)?;
        BoundSession::confirm_and_bind(conn, io, expected_peer, context)
    }
}

// Raw constructors for failure cases never produce a PendingSession.
#[cfg(test)]
pub(super) fn fixture_client(name: Option<&str>, group: bool, alpn: &[u8]) -> Result<Connection> {
    let credential = name
        .map(|name| -> Result<_> { Ok((certificate(name)?, key(name)?)) })
        .transpose()?;
    configure_client(
        credential,
        roots()?,
        group,
        alpn,
        ServerName::try_from("server.example")?,
    )
}

#[cfg(test)]
pub(super) fn fixture_server(name: &str) -> Result<Connection> {
    configure_server((certificate(name)?, key(name)?), roots()?)
}

pub(super) struct BoundSession<I> {
    conn: Connection,
    io: I,
    #[cfg(test)]
    pub(super) outbound: SessionRatchet,
    #[cfg(test)]
    pub(super) inbound: SessionRatchet,
}

pub(super) fn verify_peer(conn: &Connection, expected_peer: &CertificateDer<'_>) -> Result<()> {
    if conn.is_handshaking()
        || conn.handshake_kind() != Some(HandshakeKind::Full)
        || conn.protocol_version() != Some(ProtocolVersion::TLSv1_3)
        || conn.alpn_protocol() != Some(ALPN)
        || conn.negotiated_key_exchange_group().map(|g| g.name())
            != Some(NamedGroup::X25519MLKEM768)
        || conn.peer_certificates().and_then(|chain| chain.first()) != Some(expected_peer)
    {
        return Err("unexpected channel or unpinned certificate".into());
    }

    Ok(())
}

impl<I: Read + Write> BoundSession<I> {
    // Consume this authenticated connection. Both roles must confirm that
    // their locally expected public context matches before deriving ratchets.
    fn confirm_and_bind(
        mut conn: Connection,
        mut io: I,
        expected_peer: &CertificateDer<'_>,
        context: &[u8; 32],
    ) -> Result<Self> {
        verify_peer(&conn, expected_peer)?;
        match &mut conn {
            Connection::Client(c) => confirm(&mut rustls::Stream::new(c, &mut io), context, true)?,
            Connection::Server(s) => confirm(&mut rustls::Stream::new(s, &mut io), context, false)?,
        }
        #[cfg(test)]
        let client_to_server = Direction::ClientToServer.ratchet(&conn, context)?;
        #[cfg(test)]
        let server_to_client = Direction::ServerToClient.ratchet(&conn, context)?;
        #[cfg(test)]
        let (outbound, inbound) = match conn {
            Connection::Client(_) => (client_to_server, server_to_client),
            Connection::Server(_) => (server_to_client, client_to_server),
        };
        Ok(Self {
            conn,
            io,
            #[cfg(test)]
            outbound,
            #[cfg(test)]
            inbound,
        })
    }
}

impl<I: Read + Write> Read for BoundSession<I> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match &mut self.conn {
            Connection::Client(c) => rustls::Stream::new(c, &mut self.io).read(buf),
            Connection::Server(s) => rustls::Stream::new(s, &mut self.io).read(buf),
        }
    }
}

impl<I: Read + Write> Write for BoundSession<I> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match &mut self.conn {
            Connection::Client(c) => rustls::Stream::new(c, &mut self.io).write(buf),
            Connection::Server(s) => rustls::Stream::new(s, &mut self.io).write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match &mut self.conn {
            Connection::Client(c) => rustls::Stream::new(c, &mut self.io).flush(),
            Connection::Server(s) => rustls::Stream::new(s, &mut self.io).flush(),
        }
    }
}

fn confirm(channel: &mut (impl Read + Write), context: &[u8; 32], send_first: bool) -> Result<()> {
    let mut presented = [0; 32];
    if send_first {
        channel.write_all(context)?;
        channel.flush()?;
    }
    channel.read_exact(&mut presented)?;
    if presented != *context {
        return Err("authenticated application context mismatch".into());
    }
    if !send_first {
        channel.write_all(context)?;
        channel.flush()?;
    }
    Ok(())
}

#[cfg(test)]
enum Direction {
    ClientToServer,
    ServerToClient,
}

#[cfg(test)]
impl Direction {
    fn ratchet(&self, conn: &Connection, context: &[u8; 32]) -> Result<SessionRatchet> {
        let (root_label, id_label): (&[u8], &[u8]) = match self {
            Self::ClientToServer => (
                b"EXPORTER-Aunsorm-rustls-pq-reference-c2s-root-v3",
                b"EXPORTER-Aunsorm-rustls-pq-reference-c2s-id-v3",
            ),
            Self::ServerToClient => (
                b"EXPORTER-Aunsorm-rustls-pq-reference-s2c-root-v3",
                b"EXPORTER-Aunsorm-rustls-pq-reference-s2c-id-v3",
            ),
        };
        let mut root = Zeroizing::new([0; 32]);
        conn.export_keying_material(root.as_mut_slice(), root_label, Some(context))?;
        let id = conn.export_keying_material([0; 16], id_label, Some(context))?;
        Ok(SessionRatchet::new(*root, id, true))
    }
}
fn configure_client(
    credential: Option<Credential>,
    roots: RootCertStore,
    group: bool,
    alpn: &[u8],
    expected_name: ServerName<'static>,
) -> Result<Connection> {
    let builder = ClientConfig::builder_with_provider(provider(group)?)
        .with_protocol_versions(VERSIONS)?
        .with_root_certificates(roots);
    let mut config = match credential {
        Some((cert, key)) => builder.with_client_auth_cert(vec![cert], key)?,
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![alpn.to_vec()];
    config.enable_early_data = false;
    config.resumption = Resumption::disabled();
    Ok(Connection::Client(ClientConnection::new(
        Arc::new(config),
        expected_name,
    )?))
}

fn configure_server((cert, key): Credential, roots: RootCertStore) -> Result<Connection> {
    let provider = provider(true)?;
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build()?;
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(VERSIONS)?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![cert], key)?;
    config.alpn_protocols = vec![ALPN.to_vec()];
    config.max_early_data_size = 0;
    config.send_tls13_tickets = 0;
    Ok(Connection::Server(ServerConnection::new(Arc::new(config))?))
}
