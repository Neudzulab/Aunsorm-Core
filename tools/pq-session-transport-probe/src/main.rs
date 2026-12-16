#![forbid(unsafe_code)]

use std::{error::Error, fs, io::Cursor, sync::Arc};

use aunsorm_core::SessionRatchet;
use rustls::{
    client::Resumption,
    crypto::{aws_lc_rs, CryptoProvider, WebPkiSupportedAlgorithms},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName},
    server::WebPkiClientVerifier,
    ClientConfig, ClientConnection, Connection, HandshakeKind, NamedGroup, ProtocolVersion,
    RootCertStore, ServerConfig, ServerConnection, SignatureScheme, SupportedProtocolVersion,
};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const ALPN: &[u8] = b"aunsorm-pq-rustls/1";
const LABEL: &[u8] = b"EXPORTER-Aunsorm-rustls-pq-reference-v1";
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

fn certificate(name: &str) -> Result<CertificateDer<'static>> {
    Ok(CertificateDer::from(fs::read(format!("{name}.der"))?))
}

fn key(name: &str) -> Result<PrivateKeyDer<'static>> {
    Ok(PrivateKeyDer::try_from(fs::read(format!(
        "{name}.key.der"
    ))?)?)
}

fn roots() -> Result<RootCertStore> {
    let mut store = RootCertStore::empty();
    store.add(certificate("ca")?)?;
    Ok(store)
}

fn client(name: Option<&str>, group: bool, alpn: &[u8]) -> Result<Connection> {
    let builder = ClientConfig::builder_with_provider(provider(group)?)
        .with_protocol_versions(VERSIONS)?
        .with_root_certificates(roots()?);
    let mut config = match name {
        Some(name) => builder.with_client_auth_cert(vec![certificate(name)?], key(name)?)?,
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![alpn.to_vec()];
    config.enable_early_data = false;
    config.resumption = Resumption::disabled();
    Ok(Connection::Client(ClientConnection::new(
        Arc::new(config),
        ServerName::try_from("server.example")?,
    )?))
}

fn server(name: &str) -> Result<Connection> {
    let provider = provider(true)?;
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots()?), provider.clone())
            .build()?;
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(VERSIONS)?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![certificate(name)?], key(name)?)?;
    config.alpn_protocols = vec![ALPN.to_vec()];
    config.max_early_data_size = 0;
    config.send_tls13_tickets = 0;
    Ok(Connection::Server(ServerConnection::new(Arc::new(config))?))
}

fn pump(from: &mut Connection, to: &mut Connection) -> Result<()> {
    let mut bytes = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut bytes)?;
    }
    let mut input = Cursor::new(bytes.as_slice());
    while input.position() < bytes.len() as u64 {
        if to.read_tls(&mut input)? == 0 {
            return Err("TLS made no read progress".into());
        }
        to.process_new_packets()?;
    }
    Ok(())
}

fn handshake(client: &mut Connection, server: &mut Connection) -> Result<()> {
    for _ in 0..32 {
        pump(client, server)?;
        pump(server, client)?;
        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(());
        }
    }
    Err("TLS did not complete".into())
}

fn authorized_export(
    conn: &Connection,
    peer: &CertificateDer<'_>,
    context: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    if conn.is_handshaking()
        || conn.handshake_kind() != Some(HandshakeKind::Full)
        || conn.protocol_version() != Some(ProtocolVersion::TLSv1_3)
        || conn.alpn_protocol() != Some(ALPN)
        || conn.negotiated_key_exchange_group().map(|g| g.name())
            != Some(NamedGroup::X25519MLKEM768)
        || conn.peer_certificates().and_then(|chain| chain.first()) != Some(peer)
    {
        return Err("unexpected channel or unpinned certificate".into());
    }
    let mut out = Zeroizing::new([0; 32]);
    conn.export_keying_material(out.as_mut_slice(), LABEL, Some(context))?;
    Ok(out)
}

fn derive_ratchet(
    conn: &Connection,
    peer: &CertificateDer<'_>,
    context: &[u8],
) -> Result<SessionRatchet> {
    let root = authorized_export(conn, peer, context)?;
    let session_id = conn.export_keying_material(
        [0; 16],
        b"EXPORTER-Aunsorm-rustls-pq-reference-session-id-v1",
        Some(context),
    )?;
    Ok(SessionRatchet::new(*root, session_id, true))
}

fn positive() -> Result<Zeroizing<[u8; 32]>> {
    let (mut c, mut s) = (client(Some("client"), true, ALPN)?, server("server")?);
    handshake(&mut c, &mut s)?;
    let mut client_ratchet = derive_ratchet(&c, &certificate("server")?, b"context-A")?;
    let mut server_ratchet = derive_ratchet(&s, &certificate("client")?, b"context-A")?;
    let mut other_context = derive_ratchet(&s, &certificate("client")?, b"context-B")?;
    assert_eq!(client_ratchet.session_id(), server_ratchet.session_id());
    assert_ne!(client_ratchet.session_id(), other_context.session_id());
    for _ in 0..2 {
        let client_step = client_ratchet.next_step()?;
        let server_step = server_ratchet.next_step()?;
        let other_step = other_context.next_step()?;
        assert!(client_step.message_secret() == server_step.message_secret());
        assert!(client_step.message_secret() != other_step.message_secret());
    }
    let key = authorized_export(&c, &certificate("server")?, b"context-A")?;
    assert!(
        key.as_slice() == authorized_export(&s, &certificate("client")?, b"context-A")?.as_slice()
    );
    assert!(
        key.as_slice() != authorized_export(&s, &certificate("client")?, b"context-B")?.as_slice()
    );
    Ok(key)
}

fn main() -> Result<()> {
    // Test-only keys and an isolated CA produced in a temporary directory.
    assert!(positive()?.as_slice() != positive()?.as_slice());
    let mut unpinned = client(Some("other-client"), true, ALPN)?;
    let mut srv = server("server")?;
    handshake(&mut unpinned, &mut srv)?;
    assert!(authorized_export(&srv, &certificate("client")?, b"context-A").is_err());
    let mut cli = client(Some("client"), true, ALPN)?;
    let mut wrong_server = server("other-server")?;
    handshake(&mut cli, &mut wrong_server)?;
    assert!(authorized_export(&cli, &certificate("server")?, b"context-A").is_err());
    assert!(handshake(&mut client(None, true, ALPN)?, &mut server("server")?).is_err());
    assert!(handshake(
        &mut client(Some("client"), false, ALPN)?,
        &mut server("server")?
    )
    .is_err());
    assert!(handshake(
        &mut client(Some("client"), true, b"other")?,
        &mut server("server")?
    )
    .is_err());
    assert!(handshake(
        &mut client(Some("ed-client"), true, ALPN)?,
        &mut server("server")?
    )
    .is_err());
    assert!(handshake(
        &mut client(Some("client"), true, ALPN)?,
        &mut server("ed-server")?
    )
    .is_err());
    println!(
        "Rustls mutual ML-DSA-65, hybrid group and contextual exporter and Core ratchet steps: OK"
    );
    Ok(())
}
