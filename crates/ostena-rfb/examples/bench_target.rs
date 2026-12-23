//! The scripted VNC target of the benches as a process of its own, for the
//! bench of the portal (tests/portal/e2e.sh, docs/bancs.md): never part of
//! the product.
//!
//! `bench_target <ip:port>`

#![allow(
    clippy::expect_used,
    clippy::print_stdout,
    reason = "bench tool: stops at the first error"
)]

#[path = "../benches/support/target.rs"]
mod target;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let addr = std::env::args().nth(1).expect("bench_target <ip:port>");
    let listener = tokio::net::TcpListener::bind(&addr).await.expect("listen");
    println!("listening on {addr}");
    target::serve(listener, target::Paint::Counter).await;
}
