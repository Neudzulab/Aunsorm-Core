//! A test-only adapter from a fully authenticated transport to two ratchets.

use std::io::{Read, Write};

use aunsorm_core::SessionRatchet;
use rustls::{pki_types::CertificateDer, Connection, HandshakeKind, NamedGroup, ProtocolVersion};
use zeroize::Zeroizing;

use crate::{Result, ALPN};

pub(super) struct BoundSession {
    pub(super) outbound: SessionRatchet,
    pub(super) inbound: SessionRatchet,
}

impl BoundSession {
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

    // Consume this authenticated connection. Both roles must confirm that
    // their locally expected public context matches before deriving ratchets.
    pub(super) fn confirm_and_bind(
        mut conn: Connection,
        mut io: impl Read + Write,
        expected_peer: &CertificateDer<'_>,
        context: &[u8; 32],
    ) -> Result<Self> {
        Self::verify_peer(&conn, expected_peer)?;
        match &mut conn {
            Connection::Client(c) => confirm(&mut rustls::Stream::new(c, &mut io), context, true)?,
            Connection::Server(s) => confirm(&mut rustls::Stream::new(s, &mut io), context, false)?,
        }
        let client_to_server = Direction::ClientToServer.ratchet(&conn, context)?;
        let server_to_client = Direction::ServerToClient.ratchet(&conn, context)?;
        let (outbound, inbound) = match conn {
            Connection::Client(_) => (client_to_server, server_to_client),
            Connection::Server(_) => (server_to_client, client_to_server),
        };
        Ok(Self { outbound, inbound })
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

enum Direction {
    ClientToServer,
    ServerToClient,
}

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
