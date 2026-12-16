use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer},
    RootCertStore,
};
use std::{
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    time::Duration,
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const CONTEXT_A: [u8; 32] = [1; 32];
fn fixture_path(name: &str, suffix: &str) -> Result<std::path::PathBuf> {
    let dir =
        std::env::var_os("AUNSORM_PQ_FIXTURE_DIR").ok_or("run the isolated fixture script")?;
    Ok(std::path::PathBuf::from(dir).join(format!("{name}{suffix}")))
}

fn certificate(name: &str) -> Result<CertificateDer<'static>> {
    Ok(CertificateDer::from(fs::read(fixture_path(name, ".der")?)?))
}

fn key(name: &str) -> Result<PrivateKeyDer<'static>> {
    Ok(PrivateKeyDer::try_from(fs::read(fixture_path(
        name, ".key.der",
    )?)?)?)
}

fn roots() -> Result<RootCertStore> {
    let mut store = RootCertStore::empty();
    store.add(certificate("ca")?)?;
    Ok(store)
}

#[test]
fn caller_supplied_identity_transport() -> Result<()> {
    use aunsorm_pq_transport_check::{accept, connect, Identity};
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    let client_socket =
        TcpStream::connect_timeout(&listener.local_addr()?, Duration::from_secs(3))?;
    let (server_socket, _) = listener.accept()?;
    let timeout = Some(Duration::from_secs(3));
    for socket in [&client_socket, &server_socket] {
        socket.set_read_timeout(timeout)?;
        socket.set_write_timeout(timeout)?;
    }
    let client_identity = Identity {
        certificate: certificate("client")?,
        private_key: key("client")?,
    };
    let server_identity = Identity {
        certificate: certificate("server")?,
        private_key: key("server")?,
    };
    let client_roots = roots()?;
    let server_roots = roots()?;
    let client_pin = certificate("client")?;
    let server_pin = certificate("server")?;
    std::thread::scope(|scope| -> Result<()> {
        let worker = scope.spawn(move || {
            (|| -> Result<()> {
                let mut server = accept(
                    server_socket,
                    server_identity,
                    server_roots,
                    &client_pin,
                    &CONTEXT_A,
                )?;
                let mut request = [0; 4];
                server.read_exact(&mut request)?;
                assert_eq!(&request, b"ping");
                server.write_all(b"pong")?;
                server.flush()?;
                Ok(())
            })()
            .map_err(|error| error.to_string())
        });
        let mut client = connect(
            client_socket,
            client_identity,
            client_roots,
            rustls::pki_types::ServerName::try_from("server.example")?,
            &server_pin,
            &CONTEXT_A,
        )?;
        client.write_all(b"ping")?;
        client.flush()?;
        let mut response = [0; 4];
        client.read_exact(&mut response)?;
        assert_eq!(&response, b"pong");
        worker
            .join()
            .map_err(|_| "configured TLS server thread failed")??;
        Ok(())
    })?;
    println!("Opt-in client and server API with caller-supplied identities transported data: OK");
    Ok(())
}

#[cfg(feature = "calibration-v2")]
#[test]
fn independent_calibration_inputs_gate_application_io() -> Result<()> {
    use aunsorm_pq_transport_check::{
        calibrated::{self, CalibrationContextV2},
        Identity,
    };

    let cases: &[(&[u8], &[u8], &str, bool)] = &[
        (
            b"tenant-a",
            b"fixture-org",
            "  Cafe\u{301}   calibration  ",
            true,
        ),
        (b"tenant-b", b"fixture-org", "Café calibration", false),
        (b"tenant-a", b"changed-org", "Café calibration", false),
        (b"tenant-a", b"fixture-org", "Separate calibration", false),
    ];
    for &(tenant, salt, note, should_match) in cases {
        let server_context =
            CalibrationContextV2::new(b"tenant-a", b"fixture-org", "Café calibration")?;
        let client_context = CalibrationContextV2::new(tenant, salt, note)?;
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        let client_socket =
            TcpStream::connect_timeout(&listener.local_addr()?, Duration::from_secs(3))?;
        let (server_socket, _) = listener.accept()?;
        let timeout = Some(Duration::from_secs(3));
        for socket in [&client_socket, &server_socket] {
            socket.set_read_timeout(timeout)?;
            socket.set_write_timeout(timeout)?;
        }

        let server_identity = Identity {
            certificate: certificate("server")?,
            private_key: key("server")?,
        };
        let server_roots = roots()?;
        let client_pin = certificate("client")?;
        let client_identity = Identity {
            certificate: certificate("client")?,
            private_key: key("client")?,
        };
        let client_roots = roots()?;
        let server_pin = certificate("server")?;
        std::thread::scope(|scope| -> Result<()> {
            let worker = scope.spawn(move || (|| -> Result<()> {
                let bound = calibrated::accept(server_socket, server_identity, server_roots, &client_pin, &server_context);
                if !should_match {
                    assert!(matches!(bound, Err(err) if err.to_string() == "authenticated application context mismatch"));
                    return Ok(());
                }
                let mut server = bound?;
                let mut request = [0; 4];
                server.read_exact(&mut request)?;
                assert_eq!(&request, b"ping");
                server.write_all(b"pong")?;
                server.flush()?;
                Ok(())
            })().map_err(|e| e.to_string()));
            let bound = calibrated::connect(
                client_socket,
                client_identity,
                client_roots,
                rustls::pki_types::ServerName::try_from("server.example")?,
                &server_pin,
                &client_context,
            );
            if should_match {
                let mut client = bound?;
                client.write_all(b"ping")?;
                client.flush()?;
                let mut response = [0; 4];
                client.read_exact(&mut response)?;
                assert_eq!(&response, b"pong");
            } else {
                assert!(bound.is_err());
            }
            worker
                .join()
                .map_err(|_| "calibrated TLS server thread failed")??;
            Ok(())
        })?;
    }
    println!("Independent Core V2 contexts admitted matching PQ TLS I/O and denied mismatches: OK");
    Ok(())
}

#[cfg(feature = "calibration-v2")]
#[test]
fn per_tenant_certificate_policy_admits_only_approved_peers() -> Result<()> {
    use aunsorm_pq_transport_check::{
        calibrated::{CalibrationContextV2, ClientTenantPolicy, ServerTenantPolicy},
        Identity,
    };
    for (client_leaf, server_leaf) in [
        ("client", "server"),
        ("other-client", "server"),
        ("client", "other-server"),
    ] {
        let success = client_leaf == "client" && server_leaf == "server";
        let context = || CalibrationContextV2::new(b"tenant-a", b"fixture-org", "Café calibration");
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        let client = TcpStream::connect_timeout(&listener.local_addr()?, Duration::from_secs(3))?;
        let (server, _) = listener.accept()?;
        for socket in [&client, &server] {
            let timeout = Some(Duration::from_secs(3));
            socket.set_read_timeout(timeout)?;
            socket.set_write_timeout(timeout)?;
        }
        let server_policy = ServerTenantPolicy::new(context()?, certificate("client")?);
        let client_policy = ClientTenantPolicy::new(
            context()?,
            rustls::pki_types::ServerName::try_from("server.example")?,
            certificate("server")?,
        );
        let server_identity = Identity {
            certificate: certificate(server_leaf)?,
            private_key: key(server_leaf)?,
        };
        let client_identity = Identity {
            certificate: certificate(client_leaf)?,
            private_key: key(client_leaf)?,
        };
        let server_roots = roots()?;
        let client_roots = roots()?;
        std::thread::scope(|scope| -> Result<()> {
            let worker = scope.spawn(move || (|| -> Result<()> {
                let channel = server_policy.accept(server, server_identity, server_roots);
                if success {
                    let mut io = channel?;
                    let mut request = [0; 4];
                    io.read_exact(&mut request)?;
                    assert_eq!(&request, b"ping");
                    io.write_all(b"pong")?;
                    io.flush()?;
                } else if client_leaf == "other-client" {
                    assert!(matches!(channel, Err(e) if e.to_string() == "unexpected channel or unpinned certificate"));
                } else {
                    assert!(channel.is_err());
                }
                Ok(())
            })().map_err(|e| e.to_string()));
            let channel = client_policy.connect(client, client_identity, client_roots);
            if success {
                let mut io = channel?;
                io.write_all(b"ping")?;
                io.flush()?;
                let mut response = [0; 4];
                io.read_exact(&mut response)?;
                assert_eq!(&response, b"pong");
            } else if server_leaf == "other-server" {
                assert!(
                    matches!(channel, Err(e) if e.to_string() == "unexpected channel or unpinned certificate")
                );
            } else {
                assert!(channel.is_err());
            }
            worker
                .join()
                .map_err(|_| "tenant-policy TLS server thread failed")??;
            Ok(())
        })?;
    }
    println!(
        "Local V2 tenant policy admitted approved TLS peers and refused other CA-valid leaves: OK"
    );
    Ok(())
}
