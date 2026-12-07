//! Heap of the recording encryption (ADR-0035), measured with dhat: what a
//! recording being written, or a replay, costs in memory. Alone in its
//! file: dhat counts every allocation of the process.

#![allow(
    clippy::unwrap_used,
    clippy::print_stdout,
    reason = "test: fixed inputs, prints its measures"
)]

use std::io::{Read, Write};

use ostena_common::secret::SecretBytes;
use ostena_crypto::recording::{
    CHUNK, CHUNK_OVERHEAD, Content, DataKey, DecryptReader, EncryptWriter, READ_SIZE,
};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

const REC: [u8; 16] = [4; 16];

fn key() -> DataKey {
    DataKey::from_bytes(&SecretBytes::from(vec![1u8; 32])).unwrap()
}

/// A sink that keeps nothing: only the writer's own heap is measured.
struct Sink;

impl Write for Sink {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn heap_of_writer_and_reader() {
    let _profiler = dhat::Profiler::builder().testing().build();
    let line = [b'x'; 100];

    // Writer: 8 MiB in lines of 100 bytes, a flush every 10 lines.
    let before = dhat::HeapStats::get();
    let mut writer = EncryptWriter::new(Sink, key(), REC, Content::Asciicast).unwrap();
    for i in 0..(8 * 1024 * 1024 / line.len()) {
        writer.write_all(&line).unwrap();
        if i % 10 == 0 {
            writer.flush().unwrap();
        }
    }
    let after_writes = dhat::HeapStats::get();
    writer.finish().unwrap();
    let writer_peak = after_writes.max_bytes - before.curr_bytes;
    println!("writer: peak heap {writer_peak} bytes");
    // One chunk buffer, allocated once; no allocation per write or flush.
    assert!(
        writer_peak <= CHUNK + CHUNK_OVERHEAD + 1024,
        "{writer_peak}"
    );
    assert!(after_writes.total_blocks - before.total_blocks <= 4);

    // Reader: a 1 MiB recording in full chunks, replayed.
    let mut file = Vec::new();
    let mut writer = EncryptWriter::new(&mut file, key(), REC, Content::Asciicast).unwrap();
    writer.write_all(&vec![7u8; 1024 * 1024]).unwrap();
    writer.finish().unwrap();
    let mut out = [0u8; 8192];
    let before = dhat::HeapStats::get();
    let mut reader = DecryptReader::new(&file[..], key(), REC, Content::Asciicast);
    // The process peak is behind (the file built above): the reader's
    // heap is sampled after each read, its buffers being kept between
    // reads.
    let mut reader_peak = 0;
    while reader.read(&mut out).unwrap() > 0 {
        reader_peak = reader_peak.max(dhat::HeapStats::get().curr_bytes - before.curr_bytes);
    }
    println!("reader: peak heap {reader_peak} bytes");
    // The pending chunk, the plaintext of one read and the read buffer.
    assert!(
        reader_peak <= (CHUNK + CHUNK_OVERHEAD) + (CHUNK + READ_SIZE) + READ_SIZE + 1024,
        "{reader_peak}"
    );
}
