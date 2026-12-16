//! A deadline-bounded TCP entry point for statically authorized V2 transport.

use super::{AuthorizedTransport, ClientTenantPolicy, ServerTenantPolicy};
use crate::{Identity, Result};
use rustls::RootCertStore;
use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream},
    time::{Duration, Instant},
};

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|time| !time.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "V2 TCP deadline expired"))
}

struct DeadlineTcp {
    stream: TcpStream,
    deadline: Instant,
}

impl Read for DeadlineTcp {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.stream
            .set_read_timeout(Some(remaining(self.deadline)?))?;
        self.stream.read(bytes)
    }
}

impl Write for DeadlineTcp {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream
            .set_write_timeout(Some(remaining(self.deadline)?))?;
        self.stream.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        remaining(self.deadline)?;
        self.stream.flush()
    }
}

/// TLS I/O for one short-lived, statically authorized V2 connection.
/// Dropping this value closes the owned TCP stream.
pub struct AuthorizedTcp {
    transport: AuthorizedTransport<DeadlineTcp>,
    deadline: Instant,
}

/// Dial a numeric address, then authenticate the configured server and V2 context.
/// The same absolute deadline covers dialing, authorization and application I/O.
/// The TLS name is still the name in the trusted policy, not the TCP address.
///
/// # Errors
///
/// Returns an error on timeout, TCP/TLS failure or authorization failure.
pub fn connect(
    address: SocketAddr,
    deadline: Instant,
    policy: &ClientTenantPolicy,
    identity: Identity,
    roots: RootCertStore,
) -> Result<AuthorizedTcp> {
    let stream = TcpStream::connect_timeout(&address, remaining(deadline)?)?;
    let transport = policy.connect(DeadlineTcp { stream, deadline }, identity, roots)?;
    remaining(deadline)?;
    Ok(AuthorizedTcp {
        transport,
        deadline,
    })
}

/// Authenticate a client on a caller-accepted socket. Nothing reads from the
/// application until approval of its leaf and matching V2 context. The
/// deadline covers authorization and application I/O, not the listener's accept.
///
/// # Errors
///
/// Returns an error on timeout, TCP/TLS failure or authorization failure.
pub fn authorize_accepted(
    stream: TcpStream,
    deadline: Instant,
    policy: &ServerTenantPolicy,
    identity: Identity,
    roots: RootCertStore,
) -> Result<AuthorizedTcp> {
    remaining(deadline)?;
    stream.set_nonblocking(false)?;
    let transport = policy.accept(DeadlineTcp { stream, deadline }, identity, roots)?;
    remaining(deadline)?;
    Ok(AuthorizedTcp {
        transport,
        deadline,
    })
}

impl Read for AuthorizedTcp {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        remaining(self.deadline)?;
        self.transport.read(bytes)
    }
}

impl Write for AuthorizedTcp {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        remaining(self.deadline)?;
        self.transport.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        remaining(self.deadline)?;
        self.transport.flush()
    }
}
