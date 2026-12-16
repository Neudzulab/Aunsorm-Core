#![cfg(feature = "calibration-v2")]

use std::{
    error::Error,
    io::{BufRead, BufReader, Read},
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::Duration,
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const BIN: &str = env!("CARGO_BIN_EXE_v2-process-fixture");

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn round_trip(tenant: &str, allowed: bool) -> Result<()> {
    let mut server = Server(
        Command::new(BIN)
            .arg("serve")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?,
    );
    let mut reader = BufReader::new(server.0.stdout.take().ok_or("missing server stdout")?);
    let (signal, ready) = mpsc::sync_channel(1);
    let worker = std::thread::spawn(move || {
        let mut address = String::new();
        reader.read_line(&mut address)?;
        let _ = signal.send(address);
        let mut transcript = String::new();
        reader.read_to_string(&mut transcript)?;
        Ok::<_, std::io::Error>(transcript)
    });
    let address = ready.recv_timeout(Duration::from_secs(5))?;
    let result = Command::new(BIN)
        .args(["dial", address.trim(), tenant])
        .output()?;
    let server_status = server.0.wait()?;
    let mut server_error = String::new();
    server
        .0
        .stderr
        .take()
        .ok_or("missing server stderr")?
        .read_to_string(&mut server_error)?;
    let server_output = worker
        .join()
        .map_err(|_| "server stdout reader panicked")??;
    assert_eq!(result.status.success(), allowed, "{:?}", result.stderr);
    assert_eq!(server_status.success(), allowed, "{server_error}");
    if allowed {
        assert_eq!(result.stdout, b"authenticated response received\n");
        assert_eq!(server_output, "authorized request handled\n");
    } else {
        assert!(result.stdout.is_empty());
        assert!(server_output.is_empty());
        assert!(
            server_error.contains("authenticated application context mismatch"),
            "{server_error}"
        );
    }
    Ok(())
}

#[test]
fn separate_processes_gate_application_round_trip_on_matching_tenant() -> Result<()> {
    round_trip("tenant-a", true)?;
    round_trip("tenant-b", false)?;
    println!("Two independent V2 TCP processes exchanged application data only for a matching tenant: OK");
    Ok(())
}
