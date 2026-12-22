use std::io::{Error, ErrorKind};
use std::io::{Read, Write};

use proptest::prelude::*;

use super::*;

const REC: [u8; 16] = [9; 16];

fn master() -> MasterKey {
    MasterKey::new(&SecretBytes::from((1..=32).collect::<Vec<u8>>())).unwrap()
}

fn fixed_key() -> DataKey {
    DataKey::from_bytes(&SecretBytes::from(vec![3u8; 32])).unwrap()
}

/// Encrypts `plain`, flushing after each of `cuts`.
fn encrypt_with(key: DataKey, plain: &[u8], cuts: &[usize]) -> Vec<u8> {
    let mut writer = EncryptWriter::new(Vec::new(), key, REC, Content::Asciicast).unwrap();
    let mut rest = plain;
    for &cut in cuts {
        let (piece, tail) = rest.split_at(cut.min(rest.len()));
        writer.write_all(piece).unwrap();
        writer.flush().unwrap();
        rest = tail;
    }
    writer.write_all(rest).unwrap();
    let (file, written) = writer.finish().unwrap();
    assert_eq!(written.size, file.len() as u64);
    assert_eq!(written.sha256, crate::sha256::digest(&file));
    file
}

fn open_with(key: DataKey, file: &[u8], piece: usize) -> (Vec<u8>, Result<(), OpenError>) {
    let mut opener = Opener::new(key, REC, Content::Asciicast);
    let mut out = Vec::new();
    for p in file.chunks(piece.max(1)) {
        if let Err(e) = opener.feed(p, &mut out) {
            return (out, Err(e));
        }
    }
    let end = opener.finish();
    (out, end)
}

/// Offsets of the chunks of a well-formed file.
fn chunk_offsets(file: &[u8]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut at = HEADER_LEN;
    while at < file.len() {
        let word = u32::from_be_bytes(file[at..at + 4].try_into().unwrap());
        let len = (word & !FINAL) as usize + CHUNK_OVERHEAD;
        out.push((at, at + len));
        at += len;
    }
    out
}

#[test]
fn round_trip_sizes() {
    for size in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 17] {
        let plain: Vec<u8> = (0..size).map(|i| u8::try_from(i % 251).unwrap()).collect();
        let file = encrypt_with(fixed_key(), &plain, &[]);
        let chunks = size / CHUNK + 1;
        assert_eq!(
            file.len(),
            HEADER_LEN + size + chunks * CHUNK_OVERHEAD,
            "size {size}"
        );
        let (out, end) = open_with(fixed_key(), &file, file.len());
        assert_eq!(end, Ok(()));
        assert_eq!(out, plain);
        assert_eq!(identify(&file), Some((REC, Content::Asciicast)));
    }
}

#[test]
fn deterministic_under_one_key() {
    let a = encrypt_with(fixed_key(), b"hello world", &[5]);
    let b = encrypt_with(fixed_key(), b"hello world", &[5]);
    assert_eq!(a, b);
    // Flush points are chunk boundaries.
    assert_eq!(chunk_offsets(&a).len(), 2);
    assert_ne!(a, encrypt_with(fixed_key(), b"hello world", &[]));
    // Empty flushes add nothing.
    assert_eq!(a, encrypt_with(fixed_key(), b"hello world", &[5, 0, 0]));
}

#[test]
fn truncation_is_detected_everywhere() {
    let plain: Vec<u8> = (0..(CHUNK + 300))
        .map(|i| u8::try_from(i % 256).unwrap())
        .collect();
    let file = encrypt_with(fixed_key(), &plain, &[100, 200]);
    for cut in 0..file.len() {
        let (out, end) = open_with(fixed_key(), &file[..cut], 4096);
        assert_eq!(end, Err(OpenError::Truncated), "cut {cut}");
        assert!(plain.starts_with(&out));
    }
    // Dropping the final chunk, even exactly at a boundary.
    let chunks = chunk_offsets(&file);
    let (last_start, _) = *chunks.last().unwrap();
    let (out, end) = open_with(fixed_key(), &file[..last_start], 7);
    assert_eq!(end, Err(OpenError::Truncated));
    assert_eq!(out, plain);
}

#[test]
fn final_bit_cannot_be_forged() {
    let file = encrypt_with(fixed_key(), b"abcdefgh", &[4]);
    let chunks = chunk_offsets(&file);
    // Set the final bit on the first chunk and drop the rest.
    let mut forged = file[..chunks[0].1].to_vec();
    forged[chunks[0].0] |= 0x80;
    assert_eq!(
        open_with(fixed_key(), &forged, 64).1,
        Err(OpenError::Decrypt)
    );
}

#[test]
fn chunks_cannot_move() {
    let file = encrypt_with(fixed_key(), b"0123456789", &[2, 2, 2]);
    let chunks = chunk_offsets(&file);
    assert_eq!(chunks.len(), 4);
    // Swap two non-final chunks of the same length.
    let mut swapped = file[..HEADER_LEN].to_vec();
    swapped.extend_from_slice(&file[chunks[1].0..chunks[1].1]);
    swapped.extend_from_slice(&file[chunks[0].0..chunks[0].1]);
    swapped.extend_from_slice(&file[chunks[2].0..]);
    assert_eq!(
        open_with(fixed_key(), &swapped, 64).1,
        Err(OpenError::Decrypt)
    );
    // Drop a middle chunk.
    let mut dropped = file[..chunks[1].0].to_vec();
    dropped.extend_from_slice(&file[chunks[2].0..]);
    assert_eq!(
        open_with(fixed_key(), &dropped, 64).1,
        Err(OpenError::Decrypt)
    );
    // Repeat one.
    let mut repeated = file[..chunks[1].1].to_vec();
    repeated.extend_from_slice(&file[chunks[1].0..]);
    assert_eq!(
        open_with(fixed_key(), &repeated, 64).1,
        Err(OpenError::Decrypt)
    );
}

#[test]
fn bound_to_recording_content_and_key() {
    let file = encrypt_with(fixed_key(), b"secret screen", &[]);
    let open = |rec, content, key| {
        let mut opener = Opener::new(key, rec, content);
        let mut out = Vec::new();
        opener.feed(&file, &mut out).and_then(|()| opener.finish())
    };
    assert_eq!(open(REC, Content::Asciicast, fixed_key()), Ok(()));
    assert_eq!(
        open([8; 16], Content::Asciicast, fixed_key()),
        Err(OpenError::Format)
    );
    assert_eq!(
        open(REC, Content::Matroska, fixed_key()),
        Err(OpenError::Format)
    );
    assert_eq!(
        open(REC, Content::Asciicast, DataKey::generate().unwrap()),
        Err(OpenError::Decrypt)
    );
    // A header rewritten for another recording does not open its chunks.
    let mut moved = file.clone();
    moved[12..HEADER_LEN].copy_from_slice(&[8; 16]);
    let mut opener = Opener::new(fixed_key(), [8; 16], Content::Asciicast);
    assert_eq!(
        opener.feed(&moved, &mut Vec::new()),
        Err(OpenError::Decrypt)
    );
}

#[test]
fn malformed_words_and_trailing_data() {
    let file = encrypt_with(fixed_key(), b"x", &[]);
    // Data after the final chunk.
    let mut longer = file.clone();
    longer.push(0);
    assert_eq!(open_with(fixed_key(), &longer, 3).1, Err(OpenError::Format));
    // An empty non-final chunk, a length above CHUNK, reserved bits.
    for word in [0u32, u32::try_from(CHUNK).unwrap() + 1, 1 << 20] {
        let mut bad = file[..HEADER_LEN].to_vec();
        bad.extend_from_slice(&word.to_be_bytes());
        bad.extend_from_slice(&[0; 64]);
        assert_eq!(
            open_with(fixed_key(), &bad, 5).1,
            Err(OpenError::Format),
            "{word:#x}"
        );
    }
    // Errors stick.
    let mut opener = Opener::new(fixed_key(), REC, Content::Asciicast);
    assert_eq!(opener.feed(b"NOTMAGIC", &mut Vec::new()), Ok(()));
    assert_eq!(
        opener.feed(&[0; 32], &mut Vec::new()),
        Err(OpenError::Format)
    );
    assert_eq!(opener.feed(&file, &mut Vec::new()), Err(OpenError::Format));
    assert_eq!(opener.finish(), Err(OpenError::Format));
    assert!(!opener.is_complete());
}

#[test]
fn identify_headers() {
    let file = encrypt_with(fixed_key(), b"", &[]);
    assert_eq!(identify(&file), Some((REC, Content::Asciicast)));
    assert_eq!(identify(&file[..HEADER_LEN - 1]), None);
    assert_eq!(identify(b"{\"version\": 2, \"width\": 80}"), None);
    let mut other = file.clone();
    other[9] = 4;
    assert_eq!(identify(&other), None);
    let mut reserved = file.clone();
    reserved[10] = 1;
    assert_eq!(identify(&reserved), None);
}

#[test]
fn wrapped_keys() {
    let master = master();
    assert_eq!(master.kid().len(), 16);
    assert_eq!(master.kid(), self::master().kid());
    let other = MasterKey::new(&SecretBytes::from(
        vec![5; 31].into_iter().chain([6]).collect::<Vec<_>>(),
    ))
    .unwrap();
    assert_ne!(master.kid(), other.kid());

    let (key, wrapped) = master.new_data_key(REC, Content::Matroska).unwrap();
    assert_eq!(wrapped.len(), WRAPPED_LEN);
    let mut writer = EncryptWriter::new(Vec::new(), key, REC, Content::Matroska).unwrap();
    writer.write_all(b"frames").unwrap();
    let (file, _) = writer.finish().unwrap();

    let key = master
        .open_data_key(&wrapped, REC, Content::Matroska)
        .unwrap();
    let mut plain = Vec::new();
    DecryptReader::new(&file[..], key, REC, Content::Matroska)
        .read_to_end(&mut plain)
        .unwrap();
    assert_eq!(plain, b"frames");

    // Another master key, recording, content; altered or cut: refused.
    assert!(
        other
            .open_data_key(&wrapped, REC, Content::Matroska)
            .is_err()
    );
    assert!(
        master
            .open_data_key(&wrapped, [1; 16], Content::Matroska)
            .is_err()
    );
    assert!(
        master
            .open_data_key(&wrapped, REC, Content::Asciicast)
            .is_err()
    );
    for i in 0..wrapped.len() {
        let mut altered = wrapped.clone();
        altered[i] ^= 1;
        assert!(
            master
                .open_data_key(&altered, REC, Content::Matroska)
                .is_err()
        );
    }
    assert!(
        master
            .open_data_key(&wrapped[..WRAPPED_LEN - 1], REC, Content::Matroska)
            .is_err()
    );
    // Two recordings never share a data key.
    let (_, again) = master.new_data_key(REC, Content::Matroska).unwrap();
    assert_ne!(again, wrapped);
}

#[test]
fn degenerate_master_keys() {
    assert!(MasterKey::new(&SecretBytes::from(vec![0; 32])).is_err());
    assert!(MasterKey::new(&SecretBytes::from(vec![7; 32])).is_err());
    assert!(MasterKey::new(&SecretBytes::from(vec![1; 16])).is_err());
    assert!(DataKey::from_bytes(&SecretBytes::from(vec![1; 31])).is_err());
}

#[test]
fn reader_errors_and_digest() {
    let plain: Vec<u8> = (0..(2 * CHUNK))
        .map(|i| u8::try_from((i * 7) % 256).unwrap())
        .collect();
    let file = encrypt_with(fixed_key(), &plain, &[]);
    let mut reader = DecryptReader::new(&file[..], fixed_key(), REC, Content::Asciicast);
    let mut out = Vec::new();
    reader.read_to_end(&mut out).unwrap();
    assert_eq!(out, plain);
    let so_far = reader.read_so_far();
    assert_eq!(so_far.size, file.len() as u64);
    assert_eq!(so_far.sha256, crate::sha256::digest(&file));

    let cut = &file[..file.len() - 1];
    let mut out = Vec::new();
    let e = DecryptReader::new(cut, fixed_key(), REC, Content::Asciicast)
        .read_to_end(&mut out)
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::UnexpectedEof);
    // The authentic chunks before came out (the two full ones: only the
    // empty final chunk is cut).
    assert_eq!(out, plain);
    let cut = &file[..HEADER_LEN + CHUNK_OVERHEAD + CHUNK + 5];
    let mut out = Vec::new();
    let e = DecryptReader::new(cut, fixed_key(), REC, Content::Asciicast)
        .read_to_end(&mut out)
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::UnexpectedEof);
    assert_eq!(out, plain[..CHUNK]);

    let mut altered = file.clone();
    altered[HEADER_LEN + 10] ^= 1;
    let e = DecryptReader::new(&altered[..], fixed_key(), REC, Content::Asciicast)
        .read_to_end(&mut Vec::new())
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidData);
}

/// A sink that fails after `left` bytes.
struct Failing {
    left: usize,
}

impl Write for Failing {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.left == 0 {
            return Err(Error::other("disk full"));
        }
        let n = data.len().min(self.left);
        self.left -= n;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn writer_errors_stick() {
    assert!(EncryptWriter::new(Failing { left: 3 }, fixed_key(), REC, Content::Asciicast).is_err());
    let mut writer = EncryptWriter::new(
        Failing {
            left: HEADER_LEN + 10,
        },
        fixed_key(),
        REC,
        Content::Asciicast,
    )
    .unwrap();
    writer.write_all(b"0123456789abcdef").unwrap();
    assert!(writer.flush().is_err());
    assert!(writer.write(b"x").is_err());
    assert!(writer.flush().is_err());
    assert!(writer.finish().is_err());
}

/// Reads `file` window after window, each from the position the previous
/// one gave, as the core serves the player.
fn read_windows(file: &[u8], want: usize) -> (Vec<u8>, Result<(), OpenError>) {
    let key = fixed_key();
    let mut out = Vec::new();
    let (mut offset, mut index) = (0u64, 0u64);
    loop {
        let mut at = &file[usize::try_from(offset).unwrap()..];
        let w = read_window(
            &mut at,
            &key,
            (REC, Content::Asciicast),
            (offset == 0, index),
            want,
        )
        .unwrap();
        out.extend_from_slice(&w.plain);
        if let Some(end) = w.end {
            return (out, end);
        }
        assert!(w.consumed > 0);
        offset += w.consumed;
        index = w.next_index;
    }
}

#[test]
fn windows_refuse_a_wrong_position() {
    let plain: Vec<u8> = (0..(3 * CHUNK))
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let file = encrypt_with(fixed_key(), &plain, &[]);
    let key = fixed_key();
    let first = read_window(
        &mut &file[..],
        &key,
        (REC, Content::Asciicast),
        (true, 0),
        1,
    )
    .unwrap();
    assert_eq!(first.plain, plain[..CHUNK]);
    assert_eq!(first.end, None);
    let next = usize::try_from(first.consumed).unwrap();
    // The right position, the wrong number; a position off the boundary;
    // the header expected where a chunk is; another recording.
    for (start, index, header) in [(next, 0, false), (next + 1, 1, false), (next, 1, true)] {
        let w = read_window(
            &mut &file[start..],
            &key,
            (REC, Content::Asciicast),
            (header, index),
            10,
        )
        .unwrap();
        assert_eq!(w.plain, Vec::<u8>::new());
        assert!(matches!(w.end, Some(Err(_))), "{start} {index} {header}");
    }
    let w = read_window(
        &mut &file[next..],
        &key,
        ([1; 16], Content::Asciicast),
        (false, 1),
        10,
    )
    .unwrap();
    assert_eq!(w.end, Some(Err(OpenError::Decrypt)));
    let w = read_window(
        &mut &file[next..],
        &key,
        (REC, Content::Asciicast),
        (false, 1),
        10,
    )
    .unwrap();
    assert_eq!(w.plain, plain[CHUNK..2 * CHUNK]);
    // Data after the final chunk.
    let mut longer = file.clone();
    longer.push(0);
    let (out, end) = read_windows(&longer, usize::MAX);
    assert_eq!(out, plain);
    assert_eq!(end, Err(OpenError::Format));
    // Empty file, short header.
    assert_eq!(read_windows(&[], 10).1, Err(OpenError::Truncated));
    assert_eq!(read_windows(&file[..5], 10).1, Err(OpenError::Truncated));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Any plaintext, any flush points, any feeding: the plaintext back.
    #[test]
    fn round_trip(
        plain in proptest::collection::vec(any::<u8>(), 0..(3 * CHUNK)),
        cuts in proptest::collection::vec(0usize..(CHUNK + 10), 0..6),
        piece in 1usize..70_000,
    ) {
        let file = encrypt_with(fixed_key(), &plain, &cuts);
        let (out, end) = open_with(fixed_key(), &file, piece);
        prop_assert_eq!(end, Ok(()));
        prop_assert_eq!(out, plain);
    }

    /// Any change of one byte, or a cut, never opens as complete, and only
    /// ever yields a prefix of the plaintext.
    #[test]
    fn tampering(
        plain in proptest::collection::vec(any::<u8>(), 0..2000),
        cuts in proptest::collection::vec(0usize..500, 0..4),
        at in any::<proptest::sample::Index>(),
        flip in 1u8..=255,
        cut in any::<proptest::sample::Index>(),
    ) {
        let file = encrypt_with(fixed_key(), &plain, &cuts);
        let mut altered = file.clone();
        altered[at.index(file.len())] ^= flip;
        let (out, end) = open_with(fixed_key(), &altered, 13);
        prop_assert!(end.is_err());
        prop_assert!(plain.starts_with(&out));
        let (out, end) = open_with(fixed_key(), &file[..cut.index(file.len())], 13);
        prop_assert_eq!(end, Err(OpenError::Truncated));
        prop_assert!(plain.starts_with(&out));
    }

    /// Read by windows of any size, from the start then from each next
    /// position: the plaintext back, complete, as the opener gives it.
    #[test]
    fn windows_round_trip(
        plain in proptest::collection::vec(any::<u8>(), 0..(3 * CHUNK)),
        cuts in proptest::collection::vec(0usize..(CHUNK + 10), 0..6),
        want in 1usize..(2 * CHUNK),
    ) {
        let file = encrypt_with(fixed_key(), &plain, &cuts);
        let (out, end) = read_windows(&file, want);
        prop_assert_eq!(end, Ok(()));
        prop_assert_eq!(out, plain);
    }

    /// A tampered or cut file read by windows only ever yields a prefix
    /// of the plaintext, and never ends as complete.
    #[test]
    fn windows_tampering(
        plain in proptest::collection::vec(any::<u8>(), 0..2000),
        cuts in proptest::collection::vec(0usize..500, 0..4),
        at in any::<proptest::sample::Index>(),
        flip in 1u8..=255,
        cut in any::<proptest::sample::Index>(),
    ) {
        let file = encrypt_with(fixed_key(), &plain, &cuts);
        let mut altered = file.clone();
        altered[at.index(file.len())] ^= flip;
        let (out, end) = read_windows(&altered, 100);
        prop_assert!(end.is_err());
        prop_assert!(plain.starts_with(&out));
        let (out, end) = read_windows(&file[..cut.index(file.len())], 100);
        prop_assert_eq!(end, Err(OpenError::Truncated));
        prop_assert!(plain.starts_with(&out));
    }

    /// The fuzz entry point never panics.
    #[test]
    fn fuzz_entry(data in proptest::collection::vec(any::<u8>(), 0..600)) {
        fuzz::open(&data);
    }
}

fn corpus_dir() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/recording_open")
}

/// Replays the cargo-fuzz corpus `fuzz/corpus/recording_open` on the
/// stable toolchain.
#[test]
fn replay_corpus() {
    let mut count = 0;
    for entry in std::fs::read_dir(corpus_dir()).unwrap() {
        fuzz::open(&std::fs::read(entry.unwrap().path()).unwrap());
        count += 1;
    }
    assert!(count > 0, "empty corpus");
}

/// Writes the seeds again: `OSTENA_WRITE_SEEDS=1 cargo test -p
/// ostena-crypto --lib recording::tests::write_seeds`.
#[test]
fn write_seeds() {
    if std::env::var_os("OSTENA_WRITE_SEEDS").is_none() {
        return;
    }
    let dir = corpus_dir();
    std::fs::create_dir_all(&dir).unwrap();
    let mut seeds: Vec<(&str, Vec<u8>)> = Vec::new();
    for (name, plain, cuts) in [
        ("empty", &b""[..], &[][..]),
        ("short", &b"[0.5, \"o\", \"$ ls\\r\\n\"]\n"[..], &[][..]),
        (
            "chunks",
            &b"0123456789abcdefghij"[..],
            &[3usize, 5, 0, 7][..],
        ),
    ] {
        let mut data = vec![16u8];
        data.extend(fuzz::encrypt(plain, cuts));
        seeds.push((name, data));
    }
    // Script mode (odd first byte): plaintext encrypted then opened.
    seeds.push((
        "script",
        [&[3u8][..], b"\x02\x05hello encrypted world"].concat(),
    ));
    for (name, data) in seeds {
        std::fs::write(dir.join(format!("seed-{name}.bin")), data).unwrap();
    }
}
