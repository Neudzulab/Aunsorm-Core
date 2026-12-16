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
