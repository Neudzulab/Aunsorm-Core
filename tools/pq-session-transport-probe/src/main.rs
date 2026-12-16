#![forbid(unsafe_code)]

use std::{
    error::Error,
    fs,
    io::Cursor,
    net::{TcpListener, TcpStream},
    sync::Arc,
    time::Duration,
};

use rustls::{
    client::Resumption,
    crypto::{aws_lc_rs, CryptoProvider, WebPkiSupportedAlgorithms},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName},
    server::WebPkiClientVerifier,
    ClientConfig, ClientConnection, Connection, RootCertStore, ServerConfig, ServerConnection,
    SignatureScheme, SupportedProtocolVersion,
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const ALPN: &[u8] = b"aunsorm-pq-rustls/3";
mod bound;
use bound::BoundSession;

const CONTEXT_A: [u8; 32] = [1; 32];
const CONTEXT_B: [u8; 32] = [2; 32];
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

fn loopback(
    client_context: &[u8; 32],
    server_context: &[u8; 32],
) -> Result<(Result<BoundSession>, Result<BoundSession>)> {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    let mut client_socket =
        TcpStream::connect_timeout(&listener.local_addr()?, Duration::from_secs(3))?;
    let (mut server_socket, _) = listener.accept()?;
    let timeout = Some(Duration::from_secs(3));
    for socket in [&client_socket, &server_socket] {
        socket.set_read_timeout(timeout)?;
        socket.set_write_timeout(timeout)?;
    }
    let (mut c, mut s) = (client(Some("client"), true, ALPN)?, server("server")?);
    let server_result = std::thread::scope(|scope| {
        let peer = scope.spawn(|| s.complete_io(&mut server_socket));
        let client_result = c.complete_io(&mut client_socket);
        (client_result, peer.join())
    });
    server_result.0?;
    server_result
        .1
        .map_err(|_| "loopback server thread failed")??;
    let client_peer = certificate("server")?;
    let server_peer = certificate("client")?;
    std::thread::scope(|scope| {
        let peer = scope.spawn(move || {
            BoundSession::confirm_and_bind(s, server_socket, &server_peer, server_context)
                .map_err(|e| e.to_string())
        });
        let client = BoundSession::confirm_and_bind(c, client_socket, &client_peer, client_context);
        let server = peer.join().map_err(|_| "loopback server thread failed")?;
        Ok((client, server.map_err(Into::into)))
    })
}

fn positive() -> Result<[u8; 16]> {
    let (c, s) = loopback(&CONTEXT_A, &CONTEXT_A)?;
    let (mut c, mut s) = (c?, s?);
    assert_eq!(c.outbound.session_id(), s.inbound.session_id());
    assert_eq!(s.outbound.session_id(), c.inbound.session_id());
    assert_ne!(c.outbound.session_id(), c.inbound.session_id());
    for _ in 0..2 {
        let sent_by_client = c.outbound.next_step()?;
        let received_by_server = s.inbound.next_step()?;
        let sent_by_server = s.outbound.next_step()?;
        let received_by_client = c.inbound.next_step()?;
        assert!(sent_by_client.message_secret() == received_by_server.message_secret());
        assert!(sent_by_server.message_secret() == received_by_client.message_secret());
        assert!(sent_by_client.message_secret() != sent_by_server.message_secret());
    }
    Ok(c.outbound.session_id())
}

fn main() -> Result<()> {
    // Test-only keys and an isolated CA produced in a temporary directory.
    assert_ne!(positive()?, positive()?);
    let (c, s) = loopback(&CONTEXT_A, &CONTEXT_B)?;
    assert!(c.is_err());
    assert!(matches!(s, Err(e) if e.to_string() == "authenticated application context mismatch"));
    let mut unpinned = client(Some("other-client"), true, ALPN)?;
    let mut srv = server("server")?;
    handshake(&mut unpinned, &mut srv)?;
    assert!(BoundSession::verify_peer(&srv, &certificate("client")?).is_err());
    let mut cli = client(Some("client"), true, ALPN)?;
    let mut wrong_server = server("other-server")?;
    handshake(&mut cli, &mut wrong_server)?;
    assert!(BoundSession::verify_peer(&cli, &certificate("server")?).is_err());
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
        "Rustls mutual ML-DSA-65, hybrid group and context confirmation and two directional Core ratchets over loopback: OK"
    );
    Ok(())
}
