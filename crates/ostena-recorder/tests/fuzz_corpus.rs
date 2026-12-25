//! Replays the cargo-fuzz corpora (`fuzz/corpus/recorder_decode`,
//! `fuzz/corpus/recorder_cast`, `fuzz/corpus/recorder_graphics`,
//! `fuzz/corpus/recorder_web` and `fuzz/corpus/recorder_search`) on the
//! stable toolchain, so that every input the fuzzer kept is a regression
//! test.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers outside #[test] functions"
)]

use std::path::PathBuf;

use ostena_recorder::{EndReason, Event, Frame, NoteKind, encode};

fn corpus_dir(target: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("../../fuzz/corpus/{target}"))
}

fn replay(target: &str, run: fn(&[u8])) {
    let mut count = 0;
    for entry in std::fs::read_dir(corpus_dir(target)).expect("corpus directory must exist") {
        let path = entry.expect("readable entry").path();
        let data = std::fs::read(&path).expect("readable corpus file");
        run(&data);
        count += 1;
    }
    assert!(count > 0, "empty corpus {target}");
}

#[test]
fn replay_decode_corpus() {
    replay("recorder_decode", ostena_recorder::fuzz::decode);
}

#[test]
fn replay_cast_corpus() {
    replay("recorder_cast", ostena_recorder::fuzz::cast);
}

#[test]
fn replay_web_corpus() {
    replay("recorder_web", ostena_recorder::fuzz::web);
}

#[test]
fn replay_search_corpus() {
    replay("recorder_search", ostena_recorder::fuzz::search);
}

#[test]
fn replay_graphics_corpus() {
    replay("recorder_graphics", ostena_recorder::fuzz::graphics);
}

/// An RDP recording, then a VNC one. RDP: a frame with an H.264 stream on the video track, a
/// solid fill, a bitmap update, the end; and the same cut short.
fn graphics_seeds() -> Vec<(&'static str, Vec<u8>)> {
    use ostena_recorder::graphics::{GraphicsWriter, Header};
    fn pdu(cmd: u16, body: &[u8]) -> Vec<u8> {
        let mut p = cmd.to_le_bytes().to_vec();
        p.extend_from_slice(&[0, 0]);
        p.extend_from_slice(&u32::try_from(body.len() + 8).unwrap().to_le_bytes());
        p.extend_from_slice(body);
        p
    }
    let mut out = Vec::new();
    let mut w = GraphicsWriter::new(
        &Header {
            profile: ostena_recorder::graphics::Profile::Rdp,
            session: [3; 16],
            started_ms: 1_800_000_000_000,
            width: 64,
            height: 64,
        },
        &mut out,
    );
    w.pdu(0, &pdu(0x000b, &[0; 8]), &mut out);
    let mut wire = vec![0u8; 21];
    wire.extend_from_slice(&[0, 0, 0, 1, 0x67, 0x42, 0, 0, 1, 0x65, 0x88, 0x84]);
    let wire = pdu(0x0001, &wire);
    let start = 8 + 21;
    w.spliced(1, &wire, start..wire.len(), &mut out);
    w.pdu(2, &pdu(0x000c, &[0; 4]), &mut out);
    w.pdu(6_000, &pdu(0x0004, &[0; 16]), &mut out);
    w.bitmap(6_001, &[1, 0, 1, 0, 9, 9], &mut out);
    w.end(6_002, EndReason::Closed, &mut out);
    let vnc = vnc_seed();
    vec![
        ("seed-session.bin", out.clone()),
        ("seed-truncated.bin", out[..out.len() - 5].to_vec()),
        ("seed-vnc.bin", vnc),
    ]
}

/// A VNC recording: a key picture, a changed area, a new size, the end.
fn vnc_seed() -> Vec<u8> {
    use ostena_recorder::graphics::{GraphicsWriter, Header, Profile};
    use ostena_recorder::h264::Encoder;
    let mut out = Vec::new();
    let mut w = GraphicsWriter::new(
        &Header {
            profile: Profile::Vnc,
            session: [5; 16],
            started_ms: 1_800_000_000_000,
            width: 32,
            height: 16,
        },
        &mut out,
    );
    let mut screen = vec![0x0010_2030u32; 32 * 16];
    let mut encoder = Encoder::new(32, 16, 1 << 16).unwrap();
    let mut au = Vec::new();
    encoder.encode(&screen, &mut au).unwrap().unwrap();
    w.screen(0, (32, 16), &au, &mut out);
    screen[3] = 0x00ff_ffff;
    encoder.mark(3, 0, 1, 1);
    au.clear();
    encoder.encode(&screen, &mut au).unwrap().unwrap();
    w.screen(200, (32, 16), &au, &mut out);
    let mut encoder = Encoder::new(16, 16, 1 << 16).unwrap();
    au.clear();
    encoder
        .encode(&[0x0080_8080; 256], &mut au)
        .unwrap()
        .unwrap();
    w.screen(400, (16, 16), &au, &mut out);
    w.end(401, EndReason::Closed, &mut out);
    out
}

#[test]
fn complete_graphics_seeds_read_to_the_end() {
    for (name, data) in graphics_seeds() {
        if name.contains("truncated") {
            continue;
        }
        let mut r = ostena_recorder::graphics::GraphicsReader::new(
            ostena_recorder::graphics::Limits::default(),
        );
        r.feed(&data);
        while r.next_unit().unwrap().is_some() {}
        assert!(r.finish().is_ok(), "{name}");
    }
}

fn stream(frames: &[Frame]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in frames {
        encode(f, &mut out).unwrap();
    }
    out
}

/// A shell session with a terminal, UTF-8 split across outputs, an invalid
/// byte and an escape sequence; and an exec without terminal.
fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    let shell = stream(&[
        Frame {
            at_us: 0,
            event: Event::Start {
                cols: 80,
                rows: 24,
                started_ms: 1_800_000_000_000,
                term: "xterm".into(),
                command: None,
            },
        },
        Frame {
            at_us: 10,
            event: Event::Output(b"\x1b[1m\xe2\x82".to_vec()),
        },
        Frame {
            at_us: 20,
            event: Event::Output(b"\xac \xff ok\r\n".to_vec()),
        },
        Frame {
            at_us: 30,
            event: Event::Resize {
                cols: 100,
                rows: 40,
            },
        },
        Frame {
            at_us: 40,
            event: Event::End {
                reason: EndReason::Closed,
                output_bytes: 14,
            },
        },
    ]);
    let exec = stream(&[
        Frame {
            at_us: 0,
            event: Event::Start {
                cols: 0,
                rows: 0,
                started_ms: 1,
                term: String::new(),
                command: Some(b"uname -a".to_vec()),
            },
        },
        Frame {
            at_us: 4,
            event: Event::Exit(ostena_recorder::Exit::Signal {
                name: "TERM".into(),
                core_dumped: false,
            }),
        },
        Frame {
            at_us: 5,
            event: Event::End {
                reason: EndReason::Expired,
                output_bytes: 0,
            },
        },
    ]);
    let transfer = stream(&[
        Frame {
            at_us: 0,
            event: Event::Start {
                cols: 0,
                rows: 0,
                started_ms: 2,
                term: String::new(),
                command: None,
            },
        },
        Frame {
            at_us: 1,
            event: Event::Note {
                kind: NoteKind::Transfer,
                text: b"sftp".to_vec(),
            },
        },
        Frame {
            at_us: 2,
            event: Event::Note {
                kind: NoteKind::Rename,
                text: b"/tmp/a\0/tmp/\xe2\x82".to_vec(),
            },
        },
        Frame {
            at_us: 3,
            event: Event::End {
                reason: EndReason::Closed,
                output_bytes: 0,
            },
        },
    ]);
    vec![
        ("seed-shell.bin", shell.clone()),
        ("seed-exec.bin", exec),
        ("seed-transfer.bin", transfer),
        ("seed-truncated.bin", shell[..shell.len() - 3].to_vec()),
        ("seed-empty.bin", Vec::new()),
    ]
}

/// Regenerates the seed inputs:
/// `cargo test -p ostena-recorder --test fuzz_corpus -- --ignored`. The
/// decode target reads a chunk size first.
#[test]
#[ignore = "writes files; run on demand"]
fn write_seed_corpus() {
    for (target, chunked) in [("recorder_decode", true), ("recorder_cast", false)] {
        let dir = corpus_dir(target);
        std::fs::create_dir_all(&dir).unwrap();
        for (name, data) in seeds() {
            let mut file = if chunked { vec![7u8] } else { Vec::new() };
            file.extend_from_slice(&data);
            std::fs::write(dir.join(name), file).unwrap();
        }
    }
    let dir = corpus_dir("recorder_graphics");
    std::fs::create_dir_all(&dir).unwrap();
    for (name, data) in graphics_seeds() {
        let mut file = vec![11u8];
        file.extend_from_slice(&data);
        std::fs::write(dir.join(name), file).unwrap();
    }
}

/// The complete seeds decode to the end, otherwise the fuzzer never reaches
/// the writer.
#[test]
fn complete_seeds_decode_to_the_end() {
    for (name, data) in seeds().into_iter().take(3) {
        let mut d = ostena_recorder::Decoder::new(ostena_recorder::Limits::default());
        d.feed(&data);
        while d.next_frame().unwrap().is_some() {}
        assert!(d.finish().is_ok(), "{name}");
    }
}
