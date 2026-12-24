//! Resuming a session on another connection (ADR-0041, section 9): what one
//! end keeps until the other acknowledged it, and when to acknowledge.
//!
//! The two ends, the agent and the browser, use the same rules:
//!
//! - every frame but [`FrameType::Resume`] has its number, given once; the
//!   sender keeps it in a [`Window`] until an `Ack` or a `Resume` covers it;
//! - on a new connection, the first frame of each direction is a `Resume`:
//!   the highest number received so far. Its own number is always 0, outside
//!   the sequence;
//! - then each end sends again, as they were, the frames the other missed,
//!   from the one after that number: the receiver goes on with the same
//!   strict sequence, so nothing is applied twice nor lost.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::codec::{decode_message, encode};
use crate::error::{Code, FrameError};
use crate::header::{Direction, Flags, FrameType, HEADER_LEN};
use crate::payload::Payload;

/// Frames received before an `Ack` is due at once.
pub const ACK_FRAMES: u32 = 32;

/// Bytes received before an `Ack` is due at once: well below the smallest
/// window of a sender.
pub const ACK_BYTES: usize = 32 * 1024;

/// What the browser keeps unacknowledged at most: past it, it holds back
/// what the user types. The agent has room for all of it.
pub const BROWSER_WINDOW: usize = 128 * 1024;

fn sequence(reason: &'static str) -> FrameError {
    FrameError::new(Code::Sequence, reason)
}

/// Writes `number` as the sequence number of an encoded frame.
pub fn renumber(frame: &mut [u8], number: u64) {
    if let Some(field) = frame.get_mut(8..HEADER_LEN) {
        field.copy_from_slice(&number.to_be_bytes());
    }
}

/// The `Resume` frame that opens a new connection: `highest` is the last
/// number received.
///
/// # Errors
///
/// `FRM-E003` without a negotiated version.
pub fn resume_frame(
    direction: Direction,
    version: u8,
    highest: u64,
) -> Result<Vec<u8>, FrameError> {
    let mut out = Vec::with_capacity(HEADER_LEN + 8);
    let payload = Payload::Resume { sequence: highest };
    encode(&payload, direction, version, 0, Flags::NONE, 0, &mut out)?;
    Ok(out)
}

/// Reads the first frame of a new connection: its version, and the highest
/// number the other end received.
///
/// # Errors
///
/// A malformed frame, or `FRM-E010` for anything but a `Resume` numbered 0.
pub fn read_resume(frame: &[u8], direction: Direction) -> Result<(u8, u64), FrameError> {
    let frame = decode_message(frame, direction)?;
    match frame.payload {
        Payload::Resume { sequence } if frame.header.sequence == 0 => {
            Ok((frame.header.version, sequence))
        }
        _ => Err(sequence("reprise attendue")),
    }
}

/// The frames sent and not acknowledged, then those not sent yet, in order.
/// The bound is the business of the caller ([`Window::bytes`]).
#[derive(Debug, Clone, Default)]
pub struct Window {
    frames: VecDeque<Vec<u8>>,
    /// Number of the first frame kept.
    base: u64,
    /// Frames of the front already written on the current connection.
    sent: usize,
    bytes: usize,
    unsent: usize,
}

impl Window {
    /// The number of the next frame.
    pub fn next(&self) -> u64 {
        self.base.saturating_add(self.frames.len() as u64)
    }

    /// Bytes kept.
    pub const fn bytes(&self) -> usize {
        self.bytes
    }

    /// Bytes kept and not written yet on the current connection.
    pub const fn unsent(&self) -> usize {
        self.unsent
    }

    /// Whether everything was acknowledged.
    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    /// Keeps an encoded frame, whose number becomes [`Window::next`].
    pub fn push(&mut self, mut frame: Vec<u8>) {
        renumber(&mut frame, self.next());
        self.bytes += frame.len();
        self.unsent += frame.len();
        self.frames.push_back(frame);
    }

    /// The next frame to write on the current connection.
    pub fn pop(&mut self) -> Option<&[u8]> {
        let frame = self.frames.get(self.sent)?;
        self.sent += 1;
        self.unsent -= frame.len();
        Some(frame)
    }

    fn release(&mut self, highest: u64) {
        while self.base <= highest {
            let Some(frame) = self.frames.pop_front() else {
                return;
            };
            self.base += 1;
            self.bytes -= frame.len();
            if self.sent > 0 {
                self.sent -= 1;
            } else {
                self.unsent -= frame.len();
            }
        }
    }

    /// The other end received everything up to `highest`.
    ///
    /// # Errors
    ///
    /// `FRM-E010` for a frame not sent on this connection.
    pub fn acknowledge(&mut self, highest: u64) -> Result<(), FrameError> {
        if highest >= self.base.saturating_add(self.sent as u64) {
            return Err(sequence("acquittement d'une trame non envoyée"));
        }
        self.release(highest);
        Ok(())
    }

    /// A new connection, whose other end received everything up to
    /// `highest`: the rest is to be sent again, unchanged.
    ///
    /// # Errors
    ///
    /// `FRM-E010` for a frame never given a number, or for one already
    /// acknowledged and no longer kept: the two ends do not match.
    pub fn resume(&mut self, highest: u64) -> Result<(), FrameError> {
        if highest >= self.next() || highest.saturating_add(1) < self.base {
            return Err(sequence("reprise à un numéro impossible"));
        }
        self.release(highest);
        self.sent = 0;
        self.unsent = self.bytes;
        Ok(())
    }
}

/// When to acknowledge what is received.
#[derive(Debug, Clone, Copy, Default)]
pub struct Acks {
    frames: u32,
    bytes: usize,
    pending: bool,
}

impl Acks {
    /// A frame was received (or consumed): `true` if an `Ack` is due at
    /// once. An `Ack` alone never calls for another one.
    pub fn received(&mut self, frame_type: FrameType, len: usize) -> bool {
        self.frames = self.frames.saturating_add(1);
        self.bytes = self.bytes.saturating_add(len);
        self.pending |= frame_type != FrameType::Ack;
        self.frames >= ACK_FRAMES || self.bytes >= ACK_BYTES
    }

    /// Whether an `Ack` is due within a moment (the caller's timer).
    pub const fn pending(&self) -> bool {
        self.pending
    }

    /// An `Ack` was sent.
    pub fn sent(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::vec;

    fn ping(token: u64) -> Vec<u8> {
        let mut out = Vec::new();
        encode(
            &Payload::Ping { token },
            Direction::ToBrowser,
            2,
            0,
            Flags::NONE,
            77,
            &mut out,
        )
        .unwrap();
        out
    }

    fn number(frame: &[u8]) -> u64 {
        decode_message(frame, Direction::ToBrowser)
            .unwrap()
            .header
            .sequence
    }

    #[test]
    fn frames_are_kept_until_acknowledged() {
        let mut w = Window::default();
        assert!(w.acknowledge(0).is_err() && w.resume(0).is_err());
        for token in 0..4 {
            w.push(ping(token));
        }
        assert_eq!((w.next(), w.bytes(), w.unsent()), (4, 96, 96));
        assert_eq!(number(w.pop().unwrap()), 0);
        assert_eq!(number(w.pop().unwrap()), 1);
        assert!(w.acknowledge(2).is_err(), "not sent yet");
        w.acknowledge(0).unwrap();
        w.acknowledge(0).unwrap();
        assert_eq!((w.bytes(), w.unsent()), (72, 48));
        // Lost: the other end had 1; 2 and 3 only are sent (again).
        w.resume(1).unwrap();
        assert_eq!((w.bytes(), w.unsent()), (48, 48));
        assert_eq!(number(w.pop().unwrap()), 2);
        assert_eq!(number(w.pop().unwrap()), 3);
        assert!(w.pop().is_none());
        assert!(w.resume(0).is_err(), "no longer kept");
        assert!(w.resume(4).is_err(), "never numbered");
        w.resume(3).unwrap();
        assert!(w.is_empty() && w.bytes() == 0 && w.unsent() == 0);
        assert_eq!(w.next(), 4);
    }

    #[test]
    fn a_resume_is_the_first_frame_and_numbered_zero() {
        let frame = resume_frame(Direction::ToGateway, 3, 41).unwrap();
        assert_eq!(read_resume(&frame, Direction::ToGateway), Ok((3, 41)));
        let mut other = frame.clone();
        renumber(&mut other, 1);
        assert!(read_resume(&other, Direction::ToGateway).is_err());
        assert!(read_resume(&ping(0), Direction::ToBrowser).is_err());
        assert!(read_resume(&frame[..20], Direction::ToGateway).is_err());
        assert!(resume_frame(Direction::ToGateway, 0, 1).is_err());
    }

    #[test]
    fn acks_do_not_answer_acks() {
        let mut a = Acks::default();
        assert!(!a.received(FrameType::Ack, 24));
        assert!(!a.pending());
        assert!(!a.received(FrameType::Key, 24));
        assert!(a.pending());
        assert!(a.received(FrameType::DisplayUpdate, ACK_BYTES));
        a.sent();
        assert!(!a.pending());
        let due = (0..ACK_FRAMES).filter(|_| a.received(FrameType::Ack, 24));
        assert_eq!(due.count(), 1);
    }

    proptest! {
        /// Whatever the losses, the receiver gets every frame once and in
        /// order, with a strict sequence.
        #[test]
        fn nothing_is_lost_nor_applied_twice(
            steps in proptest::collection::vec((0u8..4, 0usize..6), 1..200),
        ) {
            let mut w = Window::default();
            let mut got: Vec<u64> = vec![];
            let mut wire: VecDeque<Vec<u8>> = VecDeque::new();
            let mut token = 0u64;
            let deliver = |f: Vec<u8>, got: &mut Vec<u64>| {
                assert_eq!(number(&f), got.len() as u64);
                match decode_message(&f, Direction::ToBrowser).unwrap().payload {
                    Payload::Ping { token } => got.push(token),
                    _ => unreachable!(),
                }
            };
            for (kind, n) in steps {
                match kind {
                    0 => for _ in 0..n { w.push(ping(token)); token += 1; },
                    1 => for _ in 0..n {
                        if let Some(f) = w.pop() { wire.push_back(f.to_vec()); }
                    },
                    2 => for _ in 0..n {
                        if let Some(f) = wire.pop_front() { deliver(f, &mut got); }
                    },
                    // Lost with what is in flight (nothing to resume before
                    // the first frame).
                    _ if !got.is_empty() => {
                        wire.clear();
                        w.resume(got.len() as u64 - 1).unwrap();
                    }
                    _ => {}
                }
                if n == 5 && !got.is_empty() && got.len() as u64 > w.base {
                    w.acknowledge(got.len() as u64 - 1).unwrap();
                }
            }
            while let Some(f) = w.pop() { wire.push_back(f.to_vec()); }
            for f in wire { deliver(f, &mut got); }
            prop_assert_eq!(got, (0..token).collect::<Vec<_>>());
        }
    }
}
