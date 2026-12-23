//! Cost of the recording encryption (ADR-0035): throughput of the writer
//! and of the reader, and time of a short chunk (an interactive line,
//! flushed at once, as the core does when its queue is empty). Printed,
//! not a gate.
//!
//! `cargo bench -p ostena-crypto --bench recording`

#![allow(
    clippy::unwrap_used,
    clippy::print_stdout,
    clippy::cast_precision_loss,
    reason = "benchmark binary: prints its results, fixed inputs"
)]

use std::hint::black_box;
use std::io::{Read, Write};
use std::time::Instant;

use ostena_common::secret::SecretBytes;
use ostena_crypto::recording::{Content, DataKey, DecryptReader, EncryptWriter};

const REC: [u8; 16] = [4; 16];
const TOTAL: usize = 256 * 1024 * 1024;

fn key() -> DataKey {
    DataKey::from_bytes(&SecretBytes::from(vec![1u8; 32])).unwrap()
}

struct Sink;

impl Write for Sink {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        black_box(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn mib_per_s(bytes: usize, secs: f64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0) / secs
}

fn main() {
    let block = vec![0x5au8; 64 * 1024];

    // SHA-256 alone: what the seal of a plaintext file already costs.
    let start = Instant::now();
    let mut hasher = ostena_crypto::sha256::Hasher::new();
    for _ in 0..TOTAL / block.len() {
        hasher.update(&block);
    }
    black_box(hasher.finish());
    let reference = start.elapsed().as_secs_f64();
    println!(
        "SHA-256 alone (today)     {:>8.0} Mio/s",
        mib_per_s(TOTAL, reference)
    );

    // Writer, 64 KiB writes (graphical recordings, large outputs).
    let start = Instant::now();
    let mut writer = EncryptWriter::new(Sink, key(), REC, Content::Matroska).unwrap();
    for _ in 0..TOTAL / block.len() {
        writer.write_all(&block).unwrap();
    }
    writer.finish().unwrap();
    let secs = start.elapsed().as_secs_f64();
    println!(
        "encrypt, 64 KiB writes    {:>8.0} Mio/s ({:.2} µs per 64 KiB chunk)",
        mib_per_s(TOTAL, secs),
        secs * 1e6 / (TOTAL / block.len()) as f64
    );

    // Interactive lines: 40 bytes then a flush, each a chunk.
    let lines = 1_000_000;
    let line = [b'a'; 40];
    let mut samples = Vec::with_capacity(lines);
    let mut writer = EncryptWriter::new(Sink, key(), REC, Content::Asciicast).unwrap();
    for _ in 0..lines {
        let start = Instant::now();
        writer.write_all(&line).unwrap();
        writer.flush().unwrap();
        samples.push(start.elapsed().as_nanos());
    }
    writer.finish().unwrap();
    samples.sort_unstable();
    println!(
        "40-byte line + flush      p50 {} ns, p99 {} ns, max {} ns",
        samples[lines / 2],
        samples[lines * 99 / 100],
        samples[lines - 1]
    );

    // Reader.
    let mut file = Vec::with_capacity(64 * 1024 * 1024 + 64 * 1024);
    let mut writer = EncryptWriter::new(&mut file, key(), REC, Content::Matroska).unwrap();
    for _ in 0..1024 {
        writer.write_all(&block).unwrap();
    }
    writer.finish().unwrap();
    let mut out = vec![0u8; 64 * 1024];
    let start = Instant::now();
    let mut total = 0;
    for _ in 0..4 {
        let mut reader = DecryptReader::new(&file[..], key(), REC, Content::Matroska);
        loop {
            let n = reader.read(&mut out).unwrap();
            if n == 0 {
                break;
            }
            total += n;
        }
    }
    let secs = start.elapsed().as_secs_f64();
    println!(
        "decrypt and hash          {:>8.0} Mio/s",
        mib_per_s(total, secs)
    );
}
