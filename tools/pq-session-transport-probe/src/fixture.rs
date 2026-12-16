use std::{
    fs,
    io::{Cursor, Read, Write},
    net::{TcpListener, TcpStream},
    time::Duration,
};

use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer},
    Connection, RootCertStore,
};

use crate::{
    bound::{
        self, fixture_client as client, fixture_server as server, BoundSession, PendingSession,
    },
    Result, ALPN,
};

const CONTEXT_A: [u8; 32] = [1; 32];
const CONTEXT_B: [u8; 32] = [2; 32];
fn fixture_path(name: &str, suffix: &str) -> Result<std::path::PathBuf> {
    let dir =
        std::env::var_os("AUNSORM_PQ_FIXTURE_DIR").ok_or("run the isolated fixture script")?;
    Ok(std::path::PathBuf::from(dir).join(format!("{name}{suffix}")))
}

pub(super) fn certificate(name: &str) -> Result<CertificateDer<'static>> {
    Ok(CertificateDer::from(fs::read(fixture_path(name, ".der")?)?))
}

pub(super) fn key(name: &str) -> Result<PrivateKeyDer<'static>> {
    Ok(PrivateKeyDer::try_from(fs::read(fixture_path(
        name, ".key.der",
    )?)?)?)
}

pub(super) fn roots() -> Result<RootCertStore> {
    let mut store = RootCertStore::empty();
    store.add(certificate("ca")?)?;
    Ok(store)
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

type LoopbackOutcome = Result<BoundSession<TcpStream>>;

fn loopback(
    client_context: &[u8; 32],
    server_context: &[u8; 32],
) -> Result<(LoopbackOutcome, LoopbackOutcome)> {
    loopback_with_pins(client_context, server_context, "server", "client")
}

fn loopback_with_pins(
    client_context: &[u8; 32],
    server_context: &[u8; 32],
    expected_server: &str,
    expected_client: &str,
) -> Result<(LoopbackOutcome, LoopbackOutcome)> {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    let client_socket =
        TcpStream::connect_timeout(&listener.local_addr()?, Duration::from_secs(3))?;
    let (server_socket, _) = listener.accept()?;
    let timeout = Some(Duration::from_secs(3));
    for socket in [&client_socket, &server_socket] {
        socket.set_read_timeout(timeout)?;
        socket.set_write_timeout(timeout)?;
    }
    let c = PendingSession::client(
        (certificate("client")?, key("client")?),
        roots()?,
        rustls::pki_types::ServerName::try_from("server.example")?,
    )?;
    let s = PendingSession::server((certificate("server")?, key("server")?), roots()?)?;
    let client_peer = certificate(expected_server)?;
    let server_peer = certificate(expected_client)?;
    std::thread::scope(|scope| {
        let peer = scope.spawn(move || {
            s.connect(server_socket, &server_peer, server_context)
                .map_err(|e| e.to_string())
        });
        let client = c.connect(client_socket, &client_peer, client_context);
        let server = peer.join().map_err(|_| "loopback server thread failed")?;
        Ok((client, server.map_err(Into::into)))
    })
}

fn positive() -> Result<[u8; 16]> {
    let (c, s) = loopback(&CONTEXT_A, &CONTEXT_A)?;
    let (mut c, mut s) = (c?, s?);
    const REQUEST: &[u8] = b"fixture request";
    const RESPONSE: &[u8] = b"fixture response";
    c.write_all(REQUEST)?;
    c.flush()?;
    let mut request = [0; REQUEST.len()];
    s.read_exact(&mut request)?;
    assert_eq!(request, REQUEST);
    s.write_all(RESPONSE)?;
    s.flush()?;
    let mut response = [0; RESPONSE.len()];
    c.read_exact(&mut response)?;
    assert_eq!(response, RESPONSE);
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

fn protected_application_records() -> Result<()> {
    let (c, s) = loopback(&CONTEXT_A, &CONTEXT_A)?;
    let (mut client, mut server) = (
        bound::ProtectedSession::from(c?),
        bound::ProtectedSession::from(s?),
    );
    assert!(client.send(&vec![0; 16 * 1024 + 1]).is_err());
    for request in [&b"fixture request A"[..], &b"fixture request B"[..]] {
        client.send(request)?;
        assert_eq!(server.receive()?.as_slice(), request);
        server.send(b"fixture response")?;
        assert_eq!(client.receive()?.as_slice(), b"fixture response");
    }
    // The receiver rejects an unauthenticated synthetic record without data.
    let (c, s) = loopback(&CONTEXT_A, &CONTEXT_A)?;
    let mut raw = c?;
    let mut server = bound::ProtectedSession::from(s?);
    raw.write_all(&[0, 16])?;
    raw.write_all(&[0; 16])?;
    raw.flush()?;
    assert!(matches!(server.receive(), Err(e) if e.to_string() == "record authentication failed"));
    assert!(matches!(server.receive(), Err(e) if e.to_string() == "record channel closed"));
    Ok(())
}

#[test]
fn verified_pq_transport() -> Result<()> {
    // Test-only keys and an isolated CA produced in a temporary directory.
    assert_ne!(positive()?, positive()?);
    protected_application_records()?;
    let (c, s) = loopback(&CONTEXT_A, &CONTEXT_B)?;
    assert!(c.is_err());
    assert!(matches!(s, Err(e) if e.to_string() == "authenticated application context mismatch"));
    for (expected_server, expected_client) in
        [("other-server", "client"), ("server", "other-client")]
    {
        let (c, s) = loopback_with_pins(&CONTEXT_A, &CONTEXT_A, expected_server, expected_client)?;
        assert!(c.is_err() && s.is_err());
    }
    let mut unpinned = client(Some("other-client"), true, ALPN)?;
    let mut srv = server("server")?;
    handshake(&mut unpinned, &mut srv)?;
    assert!(bound::verify_peer(&srv, &certificate("client")?).is_err());
    let mut cli = client(Some("client"), true, ALPN)?;
    let mut wrong_server = server("other-server")?;
    handshake(&mut cli, &mut wrong_server)?;
    assert!(bound::verify_peer(&cli, &certificate("server")?).is_err());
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
        "Rustls mutual ML-DSA-65, hybrid group and context confirmation and two directional Core ratchets over loopback: OK");
    println!("Bound TLS channel sent and received application bytes: OK");
    println!("Bound Core ratchets authenticated bidirectional fixture records: OK");
    Ok(())
}
