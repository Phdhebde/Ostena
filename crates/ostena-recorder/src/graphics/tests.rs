use proptest::prelude::*;

use super::*;

const HEADER: Header = Header {
    profile: Profile::Rdp,
    session: [0x11; 16],
    started_ms: 1_764_000_000_123,
    width: 1280,
    height: 720,
};

/// An EGFX PDU of `cmd` with `body`.
fn pdu(cmd: u16, body: &[u8]) -> Vec<u8> {
    let mut p = cmd.to_le_bytes().to_vec();
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(&u32::try_from(body.len() + 8).unwrap().to_le_bytes());
    p.extend_from_slice(body);
    p
}

/// A `WireToSurface1` PDU around an H.264 stream, and the stream's range.
fn wire(h264: &[u8]) -> (Vec<u8>, Range<usize>) {
    let mut body = vec![0u8; 17];
    body.extend_from_slice(&[0, 0, 0, 0]);
    body.extend_from_slice(h264);
    let p = pdu(0x0001, &body);
    let start = p.len() - h264.len();
    let end = p.len();
    (p, start..end)
}

const IDR: &[u8] = &[0, 0, 0, 1, 0x67, 1, 2, 0, 0, 1, 0x65, 9, 9, 9];
const P_SLICE: &[u8] = &[0, 0, 1, 0x41, 7, 7];

fn sample() -> (Vec<u8>, Vec<Content>) {
    let mut out = Vec::new();
    let mut w = GraphicsWriter::new(&HEADER, &mut out);
    let mut expected = vec![Content::Header(HEADER)];
    let start = pdu(0x000b, &[0, 0, 0, 0, 1, 0, 0, 0]);
    w.pdu(0, &start, &mut out);
    expected.push(Content::Message {
        time_ms: 0,
        message: Message::Egfx(start),
        video_bytes: 0,
    });
    for (t, h) in [(10, IDR), (40, P_SLICE), (6_000, P_SLICE), (6_001, IDR)] {
        let (p, range) = wire(h);
        w.spliced(t, &p, range, &mut out);
        expected.push(Content::Message {
            time_ms: t,
            message: Message::Egfx(p),
            video_bytes: h.len() as u64,
        });
    }
    w.bitmap(6_002, b"bitmap", &mut out);
    expected.push(Content::Message {
        time_ms: 6_002,
        message: Message::Bitmap(b"bitmap".to_vec()),
        video_bytes: 0,
    });
    // Time never goes back.
    w.end(5, EndReason::Closed, &mut out);
    expected.push(Content::End {
        time_ms: 6_002,
        reason: EndReason::Closed,
    });
    (out, expected)
}

fn read_all(stream: &[u8], chunk: usize) -> (Vec<Unit>, Result<(), RecorderError>) {
    let mut r = GraphicsReader::new(Limits::default());
    let mut units = Vec::new();
    for piece in stream.chunks(chunk.max(1)) {
        r.feed(piece);
        loop {
            match r.next_unit() {
                Ok(Some(u)) => units.push(u),
                Ok(None) => break,
                Err(e) => return (units, Err(e)),
            }
        }
    }
    let end = r.finish();
    (units, end)
}

#[test]
fn a_recording_reads_back_as_written() {
    let (file, expected) = sample();
    for chunk in [1, 7, 64, file.len()] {
        let (units, end) = read_all(&file, chunk);
        assert_eq!(end, Ok(()));
        let contents: Vec<Content> = units.iter().map(|u| u.content.clone()).collect();
        assert_eq!(contents, expected);
        let raw: Vec<u8> = units.iter().flat_map(|u| u.raw.clone()).collect();
        assert_eq!(raw, file, "the units are the file");
    }
    // Two clusters: at 0 and at 6 000 ms.
    let clusters = file
        .windows(4)
        .filter(|w| *w == [0x1F, 0x43, 0xB6, 0x75])
        .count();
    assert_eq!(clusters, 2);
    // Each H.264 stream once only.
    let idr = file.windows(IDR.len()).filter(|w| *w == IDR).count();
    assert_eq!(idr, 2);
}

#[test]
fn an_unfinished_recording_is_incomplete() {
    let (file, _) = sample();
    let mut r = GraphicsReader::new(Limits::default());
    r.feed(&file[..file.len() - 3]);
    while let Ok(Some(_)) = r.next_unit() {}
    assert_eq!(r.finish().map_err(|e| e.code()), Err("REC-E005"));
    let (_, end) = read_all(&file[..60], 60);
    assert_eq!(end.map_err(|e| e.code()), Err("REC-E005"));
}

#[test]
fn alterations_are_refused() {
    let (file, _) = sample();
    // Each byte changed in turn: refused, or read as another valid
    // recording that re-encodes to itself (payload bytes).
    for i in 0..file.len() {
        let mut altered = file.clone();
        altered[i] ^= 0x40;
        let (units, end) = read_all(&altered, altered.len());
        if end.is_ok() {
            let raw: Vec<u8> = units.iter().flat_map(|u| u.raw.clone()).collect();
            assert_eq!(raw, altered);
        }
    }
    // Bytes after the end.
    let mut longer = file.clone();
    longer.push(0);
    assert_eq!(
        read_all(&longer, 1).1.map_err(|e| e.code()),
        Err("REC-E001")
    );
}

#[test]
fn limits_are_enforced() {
    let (file, _) = sample();
    let mut r = GraphicsReader::new(Limits {
        max_bytes: 1 << 20,
        max_duration_ms: 1_000,
    });
    r.feed(&file);
    let error = loop {
        match r.next_unit() {
            Ok(Some(_)) => {}
            Ok(None) => panic!("not refused"),
            Err(e) => break e,
        }
    };
    assert_eq!(error.code(), "REC-E003");
    let mut r = GraphicsReader::new(Limits {
        max_bytes: 100,
        max_duration_ms: 1_000,
    });
    r.feed(&file);
    assert_eq!(r.next_unit().map_err(|e| e.code()), Err("REC-E003"));
}

#[test]
fn a_bad_splice_writes_the_pdu_whole() {
    let mut out = Vec::new();
    let mut w = GraphicsWriter::new(&HEADER, &mut out);
    let (p, _) = wire(IDR);
    let header_len = out.len();
    w.spliced(0, &p, 2..9, &mut out);
    w.spliced(0, &p, 30..30, &mut out);
    w.end(0, EndReason::Error, &mut out);
    let (units, end) = read_all(&out, out.len());
    assert_eq!(end, Ok(()));
    assert_eq!(units.len(), 4);
    assert!(
        !out[header_len..]
            .windows(4)
            .any(|w| w == [0xA3, 0x8F, 0x82, 0])
    );
}

const VNC: Header = Header {
    profile: Profile::Vnc,
    ..HEADER
};

#[test]
fn a_vnc_recording_reads_back_as_written() {
    let mut out = Vec::new();
    let mut w = GraphicsWriter::new(&VNC, &mut out);
    w.screen(0, (1280, 720), IDR, &mut out);
    w.screen(200, (1280, 720), P_SLICE, &mut out);
    w.screen(6_400, (800, 600), IDR, &mut out);
    w.end(6_401, EndReason::Revoked, &mut out);
    for chunk in [1, 7, out.len()] {
        let (units, end) = read_all(&out, chunk);
        end.unwrap();
        let contents: Vec<Content> = units.into_iter().map(|u| u.content).collect();
        assert_eq!(contents[0], Content::Header(VNC));
        assert_eq!(
            contents[2],
            Content::Message {
                time_ms: 200,
                message: Message::Screen {
                    width: 1280,
                    height: 720,
                    h264: P_SLICE.to_vec()
                },
                video_bytes: P_SLICE.len() as u64,
            }
        );
        assert_eq!(contents.len(), 5);
    }
}

#[test]
fn a_vnc_recording_is_read_strictly() {
    let read = |calls: &dyn Fn(&mut GraphicsWriter, &mut Vec<u8>), header: &Header| {
        let mut out = Vec::new();
        let mut w = GraphicsWriter::new(header, &mut out);
        calls(&mut w, &mut out);
        w.end(10_000, EndReason::Closed, &mut out);
        read_all(&out, out.len()).1
    };
    // The first picture, and the first of a new size, are key pictures.
    assert!(read(&|w, o| w.screen(0, (64, 64), P_SLICE, o), &VNC).is_err());
    assert!(
        read(
            &|w, o| {
                w.screen(0, (64, 64), IDR, o);
                w.screen(1, (32, 64), P_SLICE, o);
            },
            &VNC
        )
        .is_err()
    );
    assert!(read(&|w, o| w.screen(0, (0, 64), IDR, o), &VNC).is_err());
    // Each profile its own kinds.
    assert!(read(&|w, o| w.bitmap(0, b"x", o), &VNC).is_err());
    assert!(read(&|w, o| w.screen(0, (64, 64), IDR, o), &HEADER).is_err());
    assert!(read(&|w, o| w.screen(0, (64, 64), IDR, o), &VNC).is_ok());
}

proptest! {
    #[test]
    fn prop_any_writer_calls_read_back(
        calls in proptest::collection::vec((0u64..20_000, 0u8..3, proptest::collection::vec(any::<u8>(), 1..64)), 0..24),
    ) {
        let mut out = Vec::new();
        let mut w = GraphicsWriter::new(&HEADER, &mut out);
        let mut t = 0;
        let mut messages = 0;
        for (dt, k, bytes) in &calls {
            t += dt;
            match k {
                0 => w.pdu(t, &pdu(0x0004, bytes), &mut out),
                1 => {
                    let (p, r) = wire(bytes);
                    w.spliced(t, &p, r, &mut out);
                }
                _ => w.bitmap(t, bytes, &mut out),
            }
            messages += 1;
        }
        w.end(t, EndReason::Expired, &mut out);
        let (units, end) = read_all(&out, 13);
        prop_assert_eq!(end, Ok(()));
        prop_assert_eq!(units.len(), messages + 2);
        let raw: Vec<u8> = units.iter().flat_map(|u| u.raw.clone()).collect();
        prop_assert_eq!(raw, out);
    }

    #[test]
    fn prop_the_reader_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let (file, _) = sample();
        let mut stream = file[..file.len().min(300)].to_vec();
        stream.extend_from_slice(&bytes);
        let _ = read_all(&stream, 5);
        let _ = read_all(&bytes, 3);
    }
}

const WEB: Header = Header {
    profile: Profile::Web,
    ..HEADER
};

/// A JPEG up to its frame header, of 640 × 480.
const JPEG: &[u8] = &[
    0xff, 0xd8, 0xff, 0xc0, 0, 11, 8, 1, 0xe0, 2, 0x80, 1, 1, 0x11, 0, 7, 7,
];

fn line(session: &str) -> String {
    format!(
        "{{\"v\":\"web-jsonl-v1\",\"ts_ms\":1,\"session\":\"{session}\",\"kind\":\"request\",\
         \"origin\":\"https://a.example\",\"method\":\"GET\",\"path\":\"/\",\"status\":200,\
         \"bytes_in\":0,\"bytes_out\":0,\"duration_ms\":1}}"
    )
}

fn web(write: impl FnOnce(&mut GraphicsWriter, &mut Vec<u8>)) -> Vec<u8> {
    let mut out = Vec::new();
    let mut w = GraphicsWriter::new(&WEB, &mut out);
    write(&mut w, &mut out);
    w.end(9_000, EndReason::Closed, &mut out);
    out
}

fn read_web(bytes: &[u8]) -> Result<Vec<Content>, RecorderError> {
    let mut reader = GraphicsReader::new(Limits::default());
    let mut all = Vec::new();
    let mut raw = Vec::new();
    // In small pieces: a unit is given once whole.
    for piece in bytes.chunks(7) {
        reader.feed(piece);
        while let Some(unit) = reader.next_unit()? {
            raw.extend_from_slice(&unit.raw);
            all.push(unit.content);
        }
    }
    reader.finish()?;
    assert_eq!(raw, bytes);
    Ok(all)
}

#[test]
fn a_web_recording_holds_images_and_requests() {
    let line = line(&uuid_text(&WEB.session));
    let file = web(|w, out| {
        w.request(5, line.as_bytes(), out);
        w.image(10, (640, 480), JPEG, out);
        w.request(6_000, line.as_bytes(), out);
    });
    let request = |time_ms| Content::Message {
        time_ms,
        message: Message::Request(line.clone().into_bytes()),
        video_bytes: 0,
    };
    assert_eq!(
        read_web(&file).unwrap(),
        [
            Content::Header(WEB),
            request(5),
            Content::Message {
                time_ms: 10,
                message: Message::Image {
                    width: 640,
                    height: 480,
                    jpeg: JPEG.to_vec(),
                },
                video_bytes: JPEG.len() as u64,
            },
            request(6_000),
            Content::End {
                time_ms: 9_000,
                reason: EndReason::Closed,
            },
        ]
    );
}

#[test]
fn a_web_recording_is_read_strictly() {
    let session = uuid_text(&WEB.session);
    let mut long = line(&session);
    long.insert_str(1, &format!("\"x\":\"{}\",", "y".repeat(web::MAX_LINE)));
    let end = format!(
        "{{\"v\":\"web-jsonl-v1\",\"ts_ms\":1,\"session\":\"{session}\",\"kind\":\"end\",\"reason\":\"closed\"}}"
    );
    for wrong in [
        web(|w, out| w.image(1, (640, 481), JPEG, out)),
        web(|w, out| w.image(1, (640, 480), b"GIF89a", out)),
        web(|w, out| w.image(1, (640, 480), b"", out)),
        web(|w, out| w.request(1, line("another").as_bytes(), out)),
        web(|w, out| w.request(1, format!("{}\n", line(&session)).as_bytes(), out)),
        web(|w, out| w.request(1, long.as_bytes(), out)),
        web(|w, out| w.request(1, end.as_bytes(), out)),
        web(|w, out| w.bitmap(1, b"bitmap", out)),
        web(|w, out| w.screen(1, (640, 480), IDR, out)),
    ] {
        assert!(matches!(read_web(&wrong), Err(RecorderError::Malformed(_))));
    }
    // Nor its kinds in the recording of a desktop.
    for profile in [Profile::Rdp, Profile::Vnc] {
        let mut out = Vec::new();
        let mut w = GraphicsWriter::new(&Header { profile, ..WEB }, &mut out);
        w.request(1, line(&session).as_bytes(), &mut out);
        w.end(2, EndReason::Closed, &mut out);
        assert!(read_web(&out).is_err());
    }
}
