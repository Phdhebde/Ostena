//! Entry points shared by the cargo-fuzz targets (`fuzz/`) and the stable
//! tests that replay their corpora. Not part of the API.

#[cfg(feature = "seal")]
use crate::cast::CastWriter;
use crate::error::RecorderError;
use crate::event::Frame;
use crate::wire::{Decoder, Limits, encode};

/// Decodes `stream` fed in chunks of `chunk` bytes (at least 1): the frames
/// taken, then the outcome.
fn decode_chunked(
    stream: &[u8],
    chunk: usize,
    limits: Limits,
) -> (Vec<Frame>, Result<(), RecorderError>) {
    let mut decoder = Decoder::new(limits);
    let mut frames = Vec::new();
    for piece in stream.chunks(chunk.max(1)) {
        decoder.feed(piece);
        loop {
            match decoder.next_frame() {
                Ok(Some(frame)) => frames.push(frame),
                Ok(None) => break,
                Err(e) => return (frames, Err(e)),
            }
        }
    }
    let end = decoder.finish();
    (frames, end)
}

/// Small limits, so that the fuzzer reaches them.
fn fuzz_limits() -> Limits {
    Limits {
        max_output_bytes: 4096,
        max_duration_us: 60_000_000,
    }
}

/// The decoder on untrusted input: the first byte sets the chunk size, the
/// rest is the stream. Must never panic; the outcome must not depend on
/// the chunking, and every frame taken re-encodes to the bytes it came from.
pub fn decode(data: &[u8]) {
    let Some((&chunk, stream)) = data.split_first() else {
        return;
    };
    let (frames, end) = decode_chunked(stream, usize::from(chunk), fuzz_limits());
    let (whole, whole_end) = decode_chunked(stream, stream.len(), fuzz_limits());
    assert_eq!(frames, whole, "frames independent of the chunking");
    assert_eq!(
        end.as_ref().map_err(RecorderError::code),
        whole_end.as_ref().map_err(RecorderError::code),
        "outcome independent of the chunking"
    );
    let mut encoded = Vec::new();
    for frame in &frames {
        assert!(encode(frame, &mut encoded).is_ok(), "decoded frames encode");
    }
    assert_eq!(
        &stream[..encoded.len()],
        encoded.as_slice(),
        "canonical frames"
    );
    if end.is_ok() {
        assert_eq!(
            encoded.len(),
            stream.len(),
            "a complete stream is all frames"
        );
    }
}

#[cfg(feature = "seal")]
/// The decoder, then the asciicast writer, on untrusted input. Must never
/// panic; the file must be UTF-8 lines without any control character, and
/// its seal must hash what was written.
pub fn cast(data: &[u8]) {
    let (frames, _) = decode_chunked(data, data.len(), fuzz_limits());
    let mut writer = CastWriter::new(Vec::new(), [0x5a; 16]);
    for frame in &frames {
        if writer.push(frame).is_err() {
            return;
        }
    }
    let Ok((sealed, file)) = writer.finish() else {
        return;
    };
    assert_eq!(sealed.size, file.len() as u64);
    assert_eq!(sealed.sha256, ostena_crypto::sha256::digest(&file));
    let text = std::str::from_utf8(&file);
    assert!(text.is_ok(), "the file is UTF-8");
    let text = text.unwrap_or_default();
    assert!(
        !text
            .chars()
            .any(|c| (c.is_control() && c != '\n') || crate::cast::is_bidi_format(c)),
        "no control or bidirectional format character in the file"
    );
    assert!(file.is_empty() || file.ends_with(b"\n"));
    for (i, line) in text.lines().enumerate() {
        let first = if i == 0 { '{' } else { '[' };
        assert!(line.starts_with(first), "line {i} starts with {first}");
    }
}

/// Small limits for the recording reader, so that the fuzzer reaches them.
fn graphics_limits() -> crate::graphics::Limits {
    crate::graphics::Limits {
        max_bytes: 1 << 20,
        max_duration_ms: 60_000,
    }
}

/// Reads `stream` fed in chunks of `chunk` bytes: the units, then the
/// outcome.
fn read_graphics_chunked(
    stream: &[u8],
    chunk: usize,
) -> (Vec<crate::graphics::Unit>, Result<(), RecorderError>) {
    let mut reader = crate::graphics::GraphicsReader::new(graphics_limits());
    let mut units = Vec::new();
    for piece in stream.chunks(chunk.max(1)) {
        reader.feed(piece);
        loop {
            match reader.next_unit() {
                Ok(Some(unit)) => units.push(unit),
                Ok(None) => break,
                Err(e) => return (units, Err(e)),
            }
        }
    }
    let end = reader.finish();
    (units, end)
}

/// The reader of an RDP or VNC recording (ADR-0023, ADR-0029) on untrusted input: the first
/// byte sets the chunk size, the rest is the stream. Must never panic; the
/// outcome must not depend on the chunking; the units are the bytes read,
/// in order; a message rebuilt from a spliced PDU keeps its own length.
pub fn graphics(data: &[u8]) {
    use crate::graphics::{Content, Message};
    let Some((&chunk, stream)) = data.split_first() else {
        return;
    };
    let (units, end) = read_graphics_chunked(stream, usize::from(chunk));
    let (whole, whole_end) = read_graphics_chunked(stream, stream.len());
    assert_eq!(units, whole, "units independent of the chunking");
    assert_eq!(
        end.as_ref().map_err(RecorderError::code),
        whole_end.as_ref().map_err(RecorderError::code),
        "outcome independent of the chunking"
    );
    let raw: Vec<u8> = units.iter().flat_map(|u| u.raw.iter().copied()).collect();
    assert_eq!(&stream[..raw.len()], raw.as_slice(), "units are the stream");
    if end.is_ok() {
        assert_eq!(raw.len(), stream.len(), "a complete stream is all units");
    }
    for unit in &units {
        if let Content::Message {
            message: Message::Egfx(pdu),
            ..
        } = &unit.content
        {
            let len = u32::from_le_bytes([pdu[4], pdu[5], pdu[6], pdu[7]]) as usize;
            assert_eq!(len, pdu.len(), "a PDU of its own length");
        }
        if let Content::Message {
            message:
                Message::Screen {
                    width,
                    height,
                    h264,
                },
            video_bytes,
            ..
        } = &unit.content
        {
            assert!(*width > 0 && *height > 0, "a screen of a size");
            assert_eq!(
                *video_bytes,
                h264.len() as u64,
                "the picture on the video track"
            );
        }
    }
}

/// Reads a web journal fed in chunks of `chunk` bytes: the lines, then the
/// outcome.
fn read_web_chunked(
    stream: &[u8],
    chunk: usize,
) -> (Vec<crate::web::Line>, Result<(), RecorderError>) {
    let mut reader = crate::web::JournalReader::new(crate::web::Limits { max_bytes: 1 << 20 }, "s");
    let mut lines = Vec::new();
    for piece in stream.chunks(chunk.max(1)) {
        reader.feed(piece);
        loop {
            match reader.next_line() {
                Ok(Some(line)) => lines.push(line),
                Ok(None) => break,
                Err(e) => return (lines, Err(e)),
            }
        }
    }
    let end = reader.finish();
    (lines, end)
}

/// The reader of a web journal (`web-jsonl-v1`, ADR-0030) on untrusted
/// input: the first byte sets the chunk size, the rest is the stream. Must
/// never panic; the outcome must not depend on the chunking; the lines are
/// the stream, each ended by its newline.
pub fn web(data: &[u8]) {
    let Some((&chunk, stream)) = data.split_first() else {
        return;
    };
    let (lines, end) = read_web_chunked(stream, usize::from(chunk));
    let (whole, whole_end) = read_web_chunked(stream, stream.len());
    assert_eq!(lines, whole, "lines independent of the chunking");
    assert_eq!(
        end.as_ref().map_err(RecorderError::code),
        whole_end.as_ref().map_err(RecorderError::code),
        "outcome independent of the chunking"
    );
    let raw: Vec<u8> = lines.iter().flat_map(|l| l.raw.iter().copied()).collect();
    assert_eq!(&stream[..raw.len()], raw.as_slice(), "lines are the stream");
    assert!(lines.iter().all(|l| l.raw.ends_with(b"\n")));
    if end.is_ok() {
        assert_eq!(raw.len(), stream.len(), "a complete stream is all lines");
    }
}

/// The text of a recording (ADR-0046) on untrusted input: the first byte
/// sets the format and the chunk size, the rest is the plaintext. Must never
/// panic; the passages must not depend on the chunking, each must be read
/// again alone from its start, and a query made of a line must find it.
pub fn search(data: &[u8]) {
    use crate::search::{MAX_QUERY, Passage, Query, Reader, Source, normalise, words};
    let Some((&first, file)) = data.split_first() else {
        return;
    };
    let source = match first & 3 {
        0 | 2 => Source::Terminal,
        1 => Source::Web,
        _ => Source::WebScreen,
    };
    let read = |file: &[u8], chunk: usize| {
        let mut reader = Reader::at(source);
        let mut passages: Vec<Passage> = Vec::new();
        for piece in file.chunks(chunk.max(1)) {
            passages.extend(reader.feed(piece));
        }
        passages.extend(reader.finish());
        passages
    };
    let whole = read(file, file.len());
    assert_eq!(
        read(file, usize::from(first >> 2)),
        whole,
        "passages independent of the chunking"
    );
    for passage in &whole {
        assert!(!passage.lines.is_empty(), "a passage has lines");
        let from = usize::try_from(passage.start).unwrap_or(usize::MAX);
        let again = read(&file[from..], file.len());
        assert_eq!(
            again.first().map(|p| &p.lines),
            Some(&passage.lines),
            "a passage depends on nothing before it"
        );
    }
    let Some(line) = whole.first().and_then(|p| p.lines.first()) else {
        return;
    };
    assert!(
        !line
            .text
            .chars()
            .any(|c| c.is_control() || crate::search::is_unseen(c))
    );
    let quoted: String = line
        .text
        .chars()
        .filter(|c| *c != '"')
        .take(MAX_QUERY)
        .collect();
    let Ok(query) = Query::parse(&quoted) else {
        return;
    };
    let text = normalise(&line.text);
    let mut known = std::collections::HashSet::new();
    words(&text, |w| {
        known.insert(w);
    });
    if query.find(std::slice::from_ref(line)).is_some() {
        query.words(|w| assert!(known.contains(w), "the index has the words of a match"));
    }
}
