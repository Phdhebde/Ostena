//! The scripted RDP target of the benches as a process of its own, for the
//! desktops of the portal through the Windows agent (`cargo xtask bench
//! rdp`, docs/bancs.md): NLA with NTLM, then a 1280×720 desktop in H.264
//! where each key pressed is answered by one picture ([`Script::Echo`]).
//! Never part of the product.
//!
//! `bench_target <address:port>`: prints `listening on <address>
//! sha256=<certificate> user=<account> password=<password>` once it accepts
//! connections, any number of them at once, until it is killed.

#![allow(clippy::unwrap_used, reason = "tool of the benches")]
#![allow(clippy::print_stdout, clippy::print_stderr, reason = "its output")]

use std::fmt::Write as _;
use std::net::TcpListener;
use std::sync::Arc;

use ostena_crypto::tls::target::testing::{KeyKind, self_signed};

#[path = "../tests/support/mod.rs"]
mod support;

use support::{Options, PASSWORD, Script, Seen, USER, serve_connection};

fn main() {
    let Some(address) = std::env::args().nth(1) else {
        eprintln!("usage: bench_target <address:port>");
        std::process::exit(2);
    };
    let listener = TcpListener::bind(&address).unwrap();
    let identity = Arc::new(self_signed(KeyKind::Rsa2048, "target.example.test").unwrap());
    let sha256 = identity
        .fingerprint()
        .iter()
        .fold(String::new(), |mut text, byte| {
            write!(text, "{byte:02x}").unwrap();
            text
        });
    println!(
        "listening on {} sha256={sha256} user={USER} password={PASSWORD}",
        listener.local_addr().unwrap()
    );
    let options = Options {
        script: Script::Echo,
        first_picture: true,
        ..Options::default()
    };
    for tcp in listener.incoming() {
        let Ok(tcp) = tcp else { continue };
        let identity = Arc::clone(&identity);
        std::thread::spawn(move || {
            let seen = serve_connection(tcp, options, &identity, Seen::default());
            if let Some(error) = seen.error {
                eprintln!("session: {error}");
            }
        });
    }
}
