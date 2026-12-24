//! Where an asciicast stands between two frames: what another writer needs
//! to go on with it (ADR-0041, section 8). A recording that another core
//! takes over continues in a new file; the clear text of both files, end to
//! end, is that of a recording that was never interrupted.
//!
//! The other formats need nothing of the kind: their file holds the bytes of
//! the agent as they came, so that reading it again gives the same state.
//!
//! [`CastState::encode`] holds up to three bytes of the output of the
//! session: it is stored and sent encrypted, like the recording.

/// Length of an encoded state.
pub const STATE_LEN: usize = 38;

const VERSION: u8 = 1;
/// Longest start of a UTF-8 sequence that waits for its end.
const MAX_CARRY: usize = 3;

/// The state of a transcript after a whole frame, between its start and its
/// end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CastState {
    pub(crate) last_at: u64,
    pub(crate) output: u64,
    pub(crate) events: u64,
    pub(crate) invalid_utf8: u64,
    pub(crate) exited: bool,
    pub(crate) carry: Vec<u8>,
}

/// Whether `bytes` is the start of a sequence, whole so far.
fn waits(bytes: &[u8]) -> bool {
    bytes.is_empty()
        || std::str::from_utf8(bytes)
            .is_err_and(|e| e.valid_up_to() == 0 && e.error_len().is_none())
}

impl CastState {
    /// Bytes of output received so far.
    pub fn output_bytes(&self) -> u64 {
        self.output
    }

    /// Lines written so far after the header.
    pub fn events(&self) -> u64 {
        self.events
    }

    /// Invalid UTF-8 sequences replaced so far.
    pub fn invalid_utf8(&self) -> u64 {
        self.invalid_utf8
    }

    /// The state, in a fixed form.
    pub fn encode(&self) -> [u8; STATE_LEN] {
        let mut out = [0u8; STATE_LEN];
        out[0] = VERSION;
        out[1] = u8::from(self.exited);
        // At most MAX_CARRY bytes: the writer keeps nothing longer.
        let carried = self.carry.len().min(MAX_CARRY);
        out[2] = u8::try_from(carried).unwrap_or(0);
        out[3..3 + carried].copy_from_slice(&self.carry[..carried]);
        let numbers = [self.last_at, self.output, self.events, self.invalid_utf8];
        for (to, number) in out[6..].as_chunks_mut::<8>().0.iter_mut().zip(numbers) {
            *to = number.to_be_bytes();
        }
        out
    }

    /// Reads an encoded state; `None` unless it encodes to the same bytes.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; STATE_LEN] = bytes.try_into().ok()?;
        let number = |i: usize| {
            let mut n = [0u8; 8];
            n.copy_from_slice(&bytes[6 + 8 * i..14 + 8 * i]);
            u64::from_be_bytes(n)
        };
        let carried = usize::from(bytes[2]);
        if carried > MAX_CARRY {
            return None;
        }
        let state = Self {
            last_at: number(0),
            output: number(1),
            events: number(2),
            invalid_utf8: number(3),
            exited: bytes[1] == 1,
            carry: bytes[3..3 + carried].to_vec(),
        };
        (waits(&state.carry) && state.encode() == *bytes).then_some(state)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::{CastWriter, Decoder, EndReason, Event, Exit, Frame, Limits, NoteKind, encode};

    const SESSION: [u8; 16] = [5; 16];

    fn event() -> impl Strategy<Value = Event> {
        prop_oneof![
            // Sequences cut anywhere, and invalid ones.
            6 => proptest::collection::vec(
                prop_oneof![
                    Just(0xf0), Just(0x9f), Just(0x98), Just(0x80), Just(0xc3), Just(0xa9),
                    Just(b'a'), Just(b'\n'), any::<u8>(),
                ],
                1..12,
            )
            .prop_map(Event::Output),
            1 => (1u16..500, 1u16..500).prop_map(|(cols, rows)| Event::Resize { cols, rows }),
            1 => Just(Event::Note { kind: NoteKind::Transfer, text: b"sftp".to_vec() }),
        ]
    }

    fn stream(events: Vec<Event>, exit: Option<usize>) -> Vec<u8> {
        let mut output = 0;
        let mut all = vec![Event::Start {
            cols: 80,
            rows: 24,
            started_ms: 1_700_000_000_000,
            term: "xterm".into(),
            command: None,
        }];
        all.extend(events);
        if let Some(at) = exit {
            all.insert(1 + at % all.len(), Event::Exit(Exit::Status(3)));
        }
        let mut bytes = Vec::new();
        for (i, event) in all.into_iter().enumerate() {
            if let Event::Output(data) = &event {
                output += data.len() as u64;
            }
            let at_us = i as u64 * 1000;
            encode(&Frame { at_us, event }, &mut bytes).unwrap();
        }
        let end = Event::End {
            reason: EndReason::Closed,
            output_bytes: output,
        };
        encode(
            &Frame {
                at_us: u64::from(u32::MAX),
                event: end,
            },
            &mut bytes,
        )
        .unwrap();
        bytes
    }

    proptest! {
        /// Handed over after any frame, the clear text and the counts are
        /// those of a transcript never interrupted.
        #[test]
        fn a_transcript_handed_over_anywhere_is_the_same(
            events in proptest::collection::vec(event(), 0..20),
            exit in proptest::option::of(0usize..20),
            cuts in proptest::collection::vec(0usize..24, 0..4),
        ) {
            let bytes = stream(events, exit);
            let whole = {
                let mut decoder = Decoder::new(Limits::default());
                let mut writer = CastWriter::new(Vec::new(), SESSION);
                decoder.feed(&bytes);
                while let Some(frame) = decoder.next_frame().unwrap() {
                    writer.push(&frame).unwrap();
                }
                writer.finish().unwrap()
            };

            let mut clear = Vec::new();
            let mut decoder = Decoder::new(Limits::default());
            let mut writer = CastWriter::new(Vec::new(), SESSION);
            decoder.feed(&bytes);
            let mut frames = 0;
            while let Some(frame) = decoder.next_frame().unwrap() {
                writer.push(&frame).unwrap();
                frames += 1;
                let Some(state) = writer.state() else { continue };
                if cuts.contains(&frames) {
                    let state = CastState::decode(&state.encode()).unwrap();
                    // The first writer stops there, nothing more written.
                    clear.extend(writer.get_ref());
                    let at = bytes.len() - decoder.pending();
                    decoder = Decoder::resume(Limits::default(), &state);
                    decoder.feed(&bytes[at..]);
                    writer = CastWriter::resume(Vec::new(), SESSION, &state);
                }
            }
            prop_assert!(decoder.finish().is_ok() && writer.state().is_none());
            let (sealed, last) = writer.finish().unwrap();
            clear.extend(last);
            prop_assert_eq!(clear, whole.1);
            prop_assert_eq!(
                (sealed.events, sealed.invalid_utf8),
                (whole.0.events, whole.0.invalid_utf8)
            );
        }

        /// What is accepted has one encoding.
        #[test]
        fn the_decoder_is_strict(bytes in proptest::collection::vec(any::<u8>(), STATE_LEN)) {
            let mut bytes = bytes;
            bytes[0] = 1;
            bytes[1] &= 3;
            bytes[2] &= 3;
            if let Some(state) = CastState::decode(&bytes) {
                prop_assert_eq!(&state.encode()[..], &bytes[..]);
            }
        }
    }

    #[test]
    fn a_state_out_of_place_is_refused() {
        let mut writer = CastWriter::new(Vec::new(), SESSION);
        assert!(writer.state().is_none(), "before the start");
        let start = Event::Start {
            cols: 80,
            rows: 24,
            started_ms: 0,
            term: "xterm".into(),
            command: None,
        };
        writer
            .push(&Frame {
                at_us: 0,
                event: start.clone(),
            })
            .unwrap();
        let good = writer.state().unwrap().encode();
        assert!(CastState::decode(&good).is_some());
        for (at, byte) in [(0, 2), (1, 2), (2, 1), (2, 4), (3, 1)] {
            let mut bad = good;
            bad[at] = byte;
            assert!(CastState::decode(&bad).is_none(), "{at} {byte}");
        }
        assert!(CastState::decode(&good[1..]).is_none());
        // A second start, or a time that goes back.
        let state = writer.state().unwrap();
        let mut decoder = Decoder::resume(Limits::default(), &state);
        let mut bytes = Vec::new();
        encode(
            &Frame {
                at_us: 0,
                event: start,
            },
            &mut bytes,
        )
        .unwrap();
        decoder.feed(&bytes);
        assert!(decoder.next_frame().is_err());
    }
}
