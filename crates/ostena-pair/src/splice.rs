//! Two streams joined, with fixed buffers: a side that does not read stops
//! the one that writes (backpressure), nothing piles up here.

use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::time::Instant;

/// Buffer of one direction of one connection.
const BUFFER: usize = 32 * 1024;

/// Bytes relayed, and how it ended.
#[derive(Debug)]
pub(crate) struct Spliced {
    /// From the first stream to the second.
    pub(crate) forward: u64,
    /// From the second to the first.
    pub(crate) backward: u64,
    /// Why it ended, unless both sides closed in good order.
    pub(crate) error: Option<io::Error>,
}

impl Spliced {
    /// Whether [`Waits::answer`], or another wait, ended it.
    pub(crate) fn unanswered(&self) -> bool {
        self.error
            .as_ref()
            .is_some_and(|e| e.kind() == io::ErrorKind::TimedOut)
    }
}

#[derive(Default)]
struct Progress {
    moved: AtomicU64,
    closing: AtomicBool,
    closed: tokio::sync::Notify,
    /// Since when the first stream has been waiting for an answer.
    asked: Mutex<Option<Instant>>,
}

impl Progress {
    fn asked(&self) -> MutexGuard<'_, Option<Instant>> {
        self.asked.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns once a question has been waiting for `limit`.
    async fn unanswered(&self, limit: Option<Duration>) {
        let Some(limit) = limit else {
            return std::future::pending().await;
        };
        loop {
            let left = self
                .asked()
                .map_or(limit, |at| limit.saturating_sub(at.elapsed()));
            if left.is_zero() {
                return;
            }
            tokio::time::sleep(left).await;
        }
    }
}

/// What a relayed connection may wait for.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Waits {
    /// Nothing moves, in either direction.
    pub(crate) idle: Duration,
    /// The same, once one side has closed.
    pub(crate) drain: Duration,
    /// The first stream sent something, and nothing came back: for a
    /// protocol of short questions. The link may be cut, which the end of
    /// the relay near the first stream hides from it.
    pub(crate) answer: Option<Duration>,
}

async fn pump(
    mut from: impl AsyncRead + Unpin,
    mut to: impl AsyncWrite + Unpin,
    moved: &AtomicU64,
    progress: &Progress,
    asks: bool,
) -> io::Result<()> {
    let mut buffer = vec![0u8; BUFFER];
    loop {
        let read = from.read(&mut buffer).await?;
        if read == 0 {
            progress.closing.store(true, Ordering::Relaxed);
            progress.closed.notify_one();
            return to.shutdown().await;
        }
        if asks {
            progress.asked().get_or_insert_with(Instant::now);
        } else {
            *progress.asked() = None;
        }
        to.write_all(&buffer[..read]).await?;
        to.flush().await?;
        let read = read as u64;
        moved.fetch_add(read, Ordering::Relaxed);
        progress.moved.fetch_add(read, Ordering::Relaxed);
    }
}

/// Relays between `first` and `second` until both have closed, one fails,
/// or one of the `waits` is over. The idle limit only frees what a vanished peer left behind:
/// PostgreSQL notices a lost link sooner, by its own timeouts.
pub(crate) async fn splice(
    first: impl AsyncRead + AsyncWrite + Unpin,
    second: impl AsyncRead + AsyncWrite + Unpin,
    waits: Waits,
) -> Spliced {
    let Waits {
        idle,
        drain,
        answer,
    } = waits;
    let (first_read, first_write) = tokio::io::split(first);
    let (second_read, second_write) = tokio::io::split(second);
    let (forward, backward) = (AtomicU64::new(0), AtomicU64::new(0));
    let progress = Progress::default();
    let error = {
        let both = async {
            tokio::try_join!(
                pump(first_read, second_write, &forward, &progress, true),
                pump(second_read, first_write, &backward, &progress, false),
            )
        };
        tokio::pin!(both);
        loop {
            let before = progress.moved.load(Ordering::Relaxed);
            let closing = progress.closing.load(Ordering::Relaxed);
            tokio::select! {
                result = &mut both => break result.err(),
                () = progress.closed.notified() => {}
                () = progress.unanswered(answer) => break Some(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "question sans réponse dans le délai",
                )),
                () = tokio::time::sleep(if closing { drain } else { idle }) => {
                    if progress.moved.load(Ordering::Relaxed) == before {
                        break Some(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "aucun octet échangé dans le délai",
                        ));
                    }
                }
            }
        }
    };
    Spliced {
        forward: forward.into_inner(),
        backward: backward.into_inner(),
        error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    const LONG: Duration = Duration::from_secs(60);

    fn waits(idle: Duration, drain: Duration) -> Waits {
        Waits {
            idle,
            drain,
            answer: None,
        }
    }

    #[tokio::test]
    async fn both_directions_then_a_clean_end() {
        let (mut client, first) = duplex(1024);
        let (second, mut server) = duplex(1024);
        let relay = tokio::spawn(splice(first, second, waits(LONG, LONG)));
        client.write_all(b"question").await.unwrap();
        client.shutdown().await.unwrap();
        let mut got = Vec::new();
        server.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"question");
        // The other direction is still open.
        server.write_all(b"answer").await.unwrap();
        server.shutdown().await.unwrap();
        got.clear();
        client.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"answer");
        let end = relay.await.unwrap();
        assert!(end.error.is_none());
        assert_eq!((end.forward, end.backward), (8, 6));
    }

    /// A reader that does not read stops the writer: at most the buffers of
    /// the relay and of the two pipes are taken.
    #[tokio::test]
    async fn a_slow_reader_holds_the_writer_back() {
        let (mut client, first) = duplex(1024);
        let (second, server) = duplex(1024);
        let relay = tokio::spawn(splice(first, second, waits(LONG, LONG)));
        let mut sent = 0usize;
        let chunk = [7u8; 1024];
        while let Ok(result) =
            tokio::time::timeout(Duration::from_millis(200), client.write(&chunk)).await
        {
            sent += result.unwrap();
        }
        assert!(sent <= BUFFER + 4 * 1024, "{sent} bytes taken");
        drop(server);
        assert!(relay.await.unwrap().error.is_some());
    }

    #[tokio::test]
    async fn a_silent_connection_is_released() {
        let short = Duration::from_millis(100);
        let (_client, first) = duplex(64);
        let (second, _server) = duplex(64);
        let end = splice(first, second, waits(short, LONG)).await;
        assert_eq!(end.error.unwrap().kind(), io::ErrorKind::TimedOut);

        // One side closed, the other never does.
        let (client, first) = duplex(64);
        let (second, _server) = duplex(64);
        drop(client);
        let start = Instant::now();
        let end = splice(first, second, waits(LONG, short)).await;
        assert!(end.error.is_some());
        assert!(start.elapsed() < Duration::from_secs(10));
    }

    #[tokio::test]
    async fn a_question_without_an_answer_ends_the_connection() {
        let relay = |first, second| {
            tokio::spawn(splice(
                first,
                second,
                Waits {
                    answer: Some(Duration::from_millis(300)),
                    ..waits(LONG, LONG)
                },
            ))
        };
        let (mut client, first) = duplex(64);
        let (second, mut server) = duplex(64);
        let relayed = relay(first, second);
        let mut byte = [0u8; 1];
        // Answered, then silent for longer than the limit: nobody waits.
        client.write_all(b"?").await.unwrap();
        server.read_exact(&mut byte).await.unwrap();
        server.write_all(b"!").await.unwrap();
        client.read_exact(&mut byte).await.unwrap();
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert!(!relayed.is_finished());
        client.write_all(b"?").await.unwrap();
        let end = relayed.await.unwrap();
        assert_eq!(end.error.unwrap().kind(), io::ErrorKind::TimedOut);
        // The server alone speaks: no question.
        let (_client, first) = duplex(64);
        let (second, mut server) = duplex(64);
        let relayed = relay(first, second);
        server.write_all(b"!").await.unwrap();
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert!(!relayed.is_finished());
        relayed.abort();
    }
}
