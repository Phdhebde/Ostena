//! Messages on the wire: a 4-byte big-endian length, then that many bytes,
//! at most [`MAX_MESSAGE`]. The length is checked before anything is
//! allocated.

use std::io;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

/// Largest message, in either direction: the longest secret with the most
/// destinations, the longest ones.
pub const MAX_MESSAGE: usize = 32 * 1024;

/// Why a message cannot be read.
#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    /// The length is zero or above [`MAX_MESSAGE`].
    #[error("message de {0} octets, de 1 à {MAX_MESSAGE} admis")]
    Length(u32),
    /// Nothing came, or not all of it, in time.
    #[error("délai dépassé")]
    Timeout,
    /// The connection failed or was cut inside a message.
    #[error("{0}")]
    Io(#[from] io::Error),
}

/// Reads one message: its first byte within `idle`, the rest within `body`.
/// `None` if the other side closed the connection between two messages.
///
/// # Errors
///
/// [`FrameError`]: the connection is of no more use.
pub async fn read<R: AsyncRead + Unpin>(
    from: &mut R,
    idle: Duration,
    body: Duration,
) -> Result<Option<Vec<u8>>, FrameError> {
    let mut len = [0u8; 4];
    let first = timeout(idle, from.read(&mut len[..1]))
        .await
        .map_err(|_| FrameError::Timeout)??;
    if first == 0 {
        return Ok(None);
    }
    timeout(body, async {
        from.read_exact(&mut len[1..]).await?;
        let len = u32::from_be_bytes(len);
        let size = usize::try_from(len)
            .ok()
            .filter(|n| (1..=MAX_MESSAGE).contains(n))
            .ok_or(FrameError::Length(len))?;
        let mut message = vec![0u8; size];
        from.read_exact(&mut message).await?;
        Ok(Some(message))
    })
    .await
    .map_err(|_| FrameError::Timeout)?
}

/// Writes one message within `limit`.
///
/// # Errors
///
/// [`FrameError`]: the connection is of no more use.
pub async fn write<W: AsyncWrite + Unpin>(
    to: &mut W,
    message: &[u8],
    limit: Duration,
) -> Result<(), FrameError> {
    let len = u32::try_from(message.len()).unwrap_or(u32::MAX);
    if message.is_empty() || message.len() > MAX_MESSAGE {
        return Err(FrameError::Length(len));
    }
    let mut frame = Vec::with_capacity(4 + message.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(message);
    timeout(limit, async {
        to.write_all(&frame).await?;
        to.flush().await
    })
    .await
    .map_err(|_| FrameError::Timeout)?
    .map_err(FrameError::Io)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHORT: Duration = Duration::from_millis(50);

    fn block_on<T>(f: impl Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(f)
    }

    #[test]
    fn a_message_round_trips_and_a_clean_end_is_not_an_error() {
        block_on(async {
            let (mut a, mut b) = tokio::io::duplex(64 * 1024);
            write(&mut a, &vec![7; MAX_MESSAGE], SHORT).await.unwrap();
            drop(a);
            let read_one = read(&mut b, SHORT, SHORT).await.unwrap();
            assert_eq!(read_one.unwrap(), vec![7; MAX_MESSAGE]);
            assert!(read(&mut b, SHORT, SHORT).await.unwrap().is_none());
        });
    }

    #[test]
    fn a_wrong_length_is_refused_before_the_body() {
        block_on(async {
            for len in [0u32, 32 * 1024 + 1, u32::MAX] {
                let (mut a, mut b) = tokio::io::duplex(64);
                a.write_all(&len.to_be_bytes()).await.unwrap();
                let e = read(&mut b, SHORT, SHORT).await.unwrap_err();
                assert!(matches!(e, FrameError::Length(n) if n == len), "{e}");
            }
            let (mut a, _b) = tokio::io::duplex(64);
            for bad in [vec![], vec![0; MAX_MESSAGE + 1]] {
                assert!(write(&mut a, &bad, SHORT).await.is_err());
            }
        });
    }

    #[test]
    fn a_slow_or_cut_message_is_refused() {
        block_on(async {
            let (mut a, mut b) = tokio::io::duplex(64);
            let e = read(&mut b, SHORT, SHORT).await.unwrap_err();
            assert!(matches!(e, FrameError::Timeout));
            a.write_all(&[0, 0, 0, 9, 1]).await.unwrap();
            let e = read(&mut b, SHORT, SHORT).await.unwrap_err();
            assert!(matches!(e, FrameError::Timeout));
            a.write_all(&[0, 0]).await.unwrap();
            drop(a);
            let e = read(&mut b, SHORT, SHORT).await.unwrap_err();
            assert!(matches!(e, FrameError::Io(_)));
        });
    }
}
