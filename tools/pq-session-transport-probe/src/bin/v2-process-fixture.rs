#![forbid(unsafe_code)]
//! Disposable application process used by the isolated transport test.

use aunsorm_pq_transport_check::{
    calibrated::{tcp, CalibrationContextV2, ClientTenantPolicy, ServerTenantPolicy},
    Identity,
};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer},
    RootCertStore,
};
use std::{
    error::Error,
    fs,
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener},
    path::PathBuf,
    time::{Duration, Instant},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const DEADLINE: Duration = Duration::from_secs(5);

fn fixture(name: &str, suffix: &str) -> Result<Vec<u8>> {
    let dir = std::env::var_os("AUNSORM_PQ_FIXTURE_DIR").ok_or("missing fixture directory")?;
    Ok(fs::read(
        PathBuf::from(dir).join(format!("{name}{suffix}")),
    )?)
}

fn cert(name: &str) -> Result<CertificateDer<'static>> {
    Ok(fixture(name, ".der")?.into())
}

fn identity(name: &str) -> Result<Identity> {
    Ok(Identity {
        certificate: cert(name)?,
        private_key: PrivateKeyDer::try_from(fixture(name, ".key.der")?)?,
    })
}

fn roots() -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    roots.add(cert("ca")?)?;
    Ok(roots)
}

fn serve() -> Result<()> {
    let context = CalibrationContextV2::new(b"tenant-a", b"synthetic-org", "process round trip")?;
    let policy = ServerTenantPolicy::new(context, cert("client")?);
    let identity = identity("server")?;
    let roots = roots()?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let deadline = Instant::now() + DEADLINE;
    listener.set_nonblocking(true)?;
    println!("{}", listener.local_addr()?);
    std::io::stdout().flush()?;
    let socket = loop {
        match listener.accept() {
            Ok((socket, _)) => break socket,
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(err) => return Err(err.into()),
        }
    };

    let mut stream = tcp::authorize_accepted(socket, deadline, &policy, identity, roots)?;
    let mut request = [0; 4];
    stream.read_exact(&mut request)?;
    if &request != b"ping" {
        return Err("unexpected fixture request".into());
    }
    stream.write_all(b"pong")?;
    stream.flush()?;
    println!("authorized request handled");
    Ok(())
}

fn dial(address: SocketAddr, tenant: &[u8]) -> Result<()> {
    if address.ip() != Ipv4Addr::LOCALHOST {
        return Err("only IPv4 loopback is supported by this fixture".into());
    }
    let context = CalibrationContextV2::new(tenant, b"synthetic-org", "process round trip")?;
    let policy = ClientTenantPolicy::new(context, "server.example".try_into()?, cert("server")?);
    let mut stream = tcp::connect(
        address,
        Instant::now() + DEADLINE,
        &policy,
        identity("client")?,
        roots()?,
    )?;
    stream.write_all(b"ping")?;
    stream.flush()?;
    let mut reply = [0; 4];
    stream.read_exact(&mut reply)?;
    if &reply != b"pong" {
        return Err("unexpected fixture reply".into());
    }
    println!("authenticated response received");
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [mode] if mode == "serve" => serve(),
        [mode, address, tenant] if mode == "dial" => dial(address.parse()?, tenant.as_bytes()),
        _ => Err("invalid fixture arguments".into()),
    }
}
