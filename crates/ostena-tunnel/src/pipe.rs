//! A session channel as a byte stream (`AsyncRead` + `AsyncWrite`), for the
//! libraries that speak over one: the HTTP/1.1 of the web applications
//! (ADR-0030) on both sides of the tunnel.
//!
//! Two copy tasks join the channel to one end of a bounded in-memory duplex:
//! the memory per channel is `buffer` in each direction, and the flow
//! control of the stream applies end to end (a side that stops reading
//! stops the writer at the other end). When the local end is shut down for
//! writing, the stream is finished; when the peer finishes its half, the
//! local end reads the end of file.

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
use tokio::task::JoinHandle;

use crate::tunnel::Channel;

/// Size of one read from the channel or the local end.
const CHUNK: usize = 16 * 1024;

/// What the copies moved, once both ended.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Moved {
    /// Bytes received from the peer.
    pub received: u64,
    /// Bytes sent to the peer.
    pub sent: u64,
}

/// The local end of `channel`, and the task of the two copies.
pub fn duplex(channel: Channel, buffer: usize) -> (DuplexStream, JoinHandle<Moved>) {
    let Channel {
        mut send, mut recv, ..
    } = channel;
    let (local, inner) = tokio::io::duplex(buffer.max(CHUNK));
    let (mut inner_read, mut inner_write) = tokio::io::split(inner);
    let task = tokio::spawn(async move {
        let inbound = async {
            let mut buf = vec![0u8; CHUNK];
            let mut received = 0u64;
            while let Ok(Some(n)) = recv.read(&mut buf).await {
                if inner_write.write_all(&buf[..n]).await.is_err() {
                    let _ = recv.stop(crate::tunnel::CLOSE_ERROR);
                    break;
                }
                received += n as u64;
            }
            let _ = inner_write.shutdown().await;
            received
        };
        let outbound = async {
            let mut buf = vec![0u8; CHUNK];
            let mut sent = 0u64;
            loop {
                match inner_read.read(&mut buf).await {
                    Ok(0) => {
                        let _ = send.finish();
                        break;
                    }
                    Err(_) => {
                        let _ = send.reset(crate::tunnel::CLOSE_ERROR);
                        break;
                    }
                    Ok(n) => {
                        if send.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                        sent += n as u64;
                    }
                }
            }
            sent
        };
        let (received, sent) = tokio::join!(inbound, outbound);
        Moved { received, sent }
    });
    (local, task)
}
