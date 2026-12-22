//! Test collector of the laboratory SIEM (plan M3, line 12): an RFC 5425
//! syslog over TLS listener that appends every message it receives, as an
//! octet-counted frame, to one file. Not part of the product: it stands
//! for the customer's SIEM in the laboratory and in the CI, and its file
//! is what `ostena audit verify-siem` checks.
//!
//! TLS through `ostena-crypto`, on the profile of the core's export (TLS
//! 1.3, `SecP256r1MLKEM768`, ECDSA P-256), so that it accepts exactly what
//! the core sends. Server authentication only.
//!
//! ```text
//! siem_collector --listen 0.0.0.0:6514 --certificate siem.pem \
//!     --key siem.key --out /var/lib/siem/received.syslog
//! ```
//!
//! Each connection has its own thread; a frame is written whole, under a
//! lock, and flushed. A malformed frame closes the connection (the stream
//! cannot be resynchronised), logged on standard error.

#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "a laboratory tool: its log is its standard output"
)]

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use ostena_audit::siem::{FrameDecoder, frame};
use ostena_common::secret::SecretBytes;
use ostena_crypto::tls::{ClientAuth, Identity, ServerConfig, ServerConnection, server_config};

struct Args {
    listen: String,
    certificate: PathBuf,
    key: PathBuf,
    out: PathBuf,
}

fn args() -> Result<Args, String> {
    let mut listen = "0.0.0.0:6514".to_owned();
    let (mut certificate, mut key, mut out) = (None, None, None);
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        let value = it
            .next()
            .ok_or_else(|| format!("{arg} : valeur attendue"))?;
        match arg.as_str() {
            "--listen" => listen = value,
            "--certificate" => certificate = Some(PathBuf::from(value)),
            "--key" => key = Some(PathBuf::from(value)),
            "--out" => out = Some(PathBuf::from(value)),
            _ => return Err(format!("option inconnue : {arg}")),
        }
    }
    Ok(Args {
        listen,
        certificate: certificate.ok_or("--certificate attendu")?,
        key: key.ok_or("--key attendu")?,
        out: out.ok_or("--out attendu")?,
    })
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("siem-collector : {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let args = args()?;
    let chain = std::fs::read(&args.certificate)
        .map_err(|e| format!("{} : {e}", args.certificate.display()))?;
    let key = SecretBytes::from(
        std::fs::read(&args.key).map_err(|e| format!("{} : {e}", args.key.display()))?,
    );
    let identity = Identity::from_pem(&chain, &key).map_err(|e| e.to_string())?;
    let config = server_config(&identity, ClientAuth::None, &[]).map_err(|e| e.to_string())?;
    let out = open_out(&args.out).map_err(|e| format!("{} : {e}", args.out.display()))?;
    let out = Arc::new(Mutex::new(out));
    let listener = TcpListener::bind(&args.listen).map_err(|e| format!("{} : {e}", args.listen))?;
    println!(
        "siem-collector : écoute sur {} (RFC 5425), copie dans {}",
        args.listen,
        args.out.display()
    );
    for tcp in listener.incoming() {
        let Ok(tcp) = tcp else { continue };
        let (config, out) = (config.clone(), out.clone());
        std::thread::spawn(move || {
            let peer = tcp
                .peer_addr()
                .map_or_else(|_| "?".into(), |a| a.to_string());
            match serve(tcp, config, &out) {
                Ok(n) => println!("siem-collector : {peer} : {n} message(s), connexion close"),
                Err((n, e)) => {
                    eprintln!("siem-collector : {peer} : {n} message(s), connexion coupée : {e}");
                }
            }
        });
    }
    Ok(())
}

/// The copy, in append mode; readable by the group (the verification).
fn open_out(path: &std::path::Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o640);
    }
    options.open(path)
}

/// Reads one connection until it closes; the number of messages written.
fn serve(
    mut tcp: TcpStream,
    config: Arc<ServerConfig>,
    out: &Mutex<File>,
) -> Result<u64, (u64, String)> {
    let mut count = 0u64;
    let mut conn = ServerConnection::new(config).map_err(|e| (0, e.to_string()))?;
    let mut decoder = FrameDecoder::new();
    let mut buffer = vec![0u8; 16 * 1024];
    loop {
        while conn.wants_write() {
            conn.write_tls(&mut tcp)
                .map_err(|e| (count, e.to_string()))?;
        }
        if conn
            .read_tls(&mut tcp)
            .map_err(|e| (count, e.to_string()))?
            == 0
        {
            return Ok(count);
        }
        conn.process_new_packets()
            .map_err(|e| (count, format!("TLS : {e}")))?;
        // Everything decrypted so far, even when the peer closed after it.
        let mut closed = false;
        loop {
            match conn.reader().read(&mut buffer) {
                Ok(0) => {
                    closed = true;
                    break;
                }
                Ok(n) => decoder.push(&buffer[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err((count, e.to_string())),
            }
        }
        while let Some(message) = decoder.next_message().map_err(|e| (count, e.to_string()))? {
            let mut file = out.lock().map_err(|_| (count, "verrou".to_owned()))?;
            file.write_all(&frame(&message))
                .and_then(|()| file.flush())
                .map_err(|e| (count, e.to_string()))?;
            count += 1;
        }
        if closed {
            return Ok(count);
        }
    }
}
