use std::io::Write as _;
use std::path::PathBuf;

use ostena_common::config::WormSetting;
use ostena_crypto::hmac::HmacKey;
use ostena_recorder::graphics::{GraphicsWriter, Header, Profile};
use ostena_recorder::{EndReason, Event, Frame, encode};
use proptest::prelude::*;
use tokio::sync::watch;

use super::super::tests::recording_key;
use super::super::{Progress, RecordingKeys, WindowRead, write_file};
use super::*;

const SESSION: Uuid = Uuid::from_bytes([0x5a; 16]);
const FORMATS: [Format; 4] = Format::ALL;

/// What an agent sends for a session with these outputs.
fn stream(format: Format, outputs: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    match format {
        Format::Asciicast => {
            let mut at_us = 0;
            let mut push = |event| {
                encode(&Frame { at_us, event }, &mut out).unwrap();
                at_us += 1000;
            };
            push(Event::Start {
                cols: 80,
                rows: 24,
                started_ms: 1_700_000_000_000,
                term: "xterm".into(),
                command: None,
            });
            for output in outputs {
                push(Event::Output(output.clone()));
            }
            push(Event::End {
                reason: EndReason::Closed,
                output_bytes: outputs.iter().map(|o| o.len() as u64).sum(),
            });
        }
        Format::Mkv => {
            let header = Header {
                profile: Profile::Vnc,
                session: SESSION.to_bytes(),
                started_ms: 1_700_000_000_000,
                width: 640,
                height: 480,
            };
            let mut writer = GraphicsWriter::new(&header, &mut out);
            for (i, output) in (0u64..).zip(outputs) {
                let mut h264 = vec![0, 0, 0, 1, 0x65];
                h264.extend(output);
                writer.screen(i * 900, (640, 480), &h264, &mut out);
            }
            writer.end(outputs.len() as u64 * 900, EndReason::Closed, &mut out);
        }
        Format::MkvWeb => {
            let header = Header {
                profile: Profile::Web,
                session: SESSION.to_bytes(),
                started_ms: 1_700_000_000_000,
                width: 640,
                height: 480,
            };
            let mut writer = GraphicsWriter::new(&header, &mut out);
            for (i, output) in (0u64..).zip(outputs) {
                // The header of a JPEG of 640 × 480.
                let mut jpeg = vec![0xff, 0xd8, 0xff, 0xc0, 0, 11, 8, 1, 0xe0, 2, 0x80, 1];
                jpeg.extend([1, 0x11, 0]);
                jpeg.extend(output);
                writer.image(i * 900, (640, 480), &jpeg, &mut out);
                let line = format!(
                    "{{\"v\":\"web-jsonl-v1\",\"ts_ms\":1,\"session\":\"{SESSION}\",\
                     \"kind\":\"request\",\"origin\":\"https://bmc.lan.example\",\
                     \"method\":\"GET\",\"path\":\"/\",\"status\":200,\"bytes_in\":0,\
                     \"bytes_out\":0,\"duration_ms\":4}}"
                );
                writer.request(i * 900, line.as_bytes(), &mut out);
            }
            writer.end(outputs.len() as u64 * 900, EndReason::Closed, &mut out);
        }
        Format::WebJsonl => {
            let line = |extra: &str| {
                format!(
                    "{{\"v\":\"web-jsonl-v1\",\"ts_ms\":1796000000123,\"session\":\"{SESSION}\",\
                     {extra}}}\n"
                )
            };
            for output in outputs {
                let extra = format!(
                    "\"kind\":\"request\",\"origin\":\"https://bmc.lan.example\",\
                     \"method\":\"GET\",\"path\":\"/{}\",\"status\":200,\"bytes_in\":0,\
                     \"bytes_out\":{},\"duration_ms\":4",
                    "x".repeat(output.len() % 60),
                    output.len()
                );
                out.extend(line(&extra).into_bytes());
            }
            out.extend(line("\"kind\":\"end\",\"reason\":\"closed\"").into_bytes());
        }
    }
    out
}

fn dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ostena-takeover-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn store(dir: &std::path::Path) -> Transcripts {
    let mac = HmacKey::new(&HmacKey::generate().unwrap()).unwrap();
    Transcripts::open(dir, mac, WormSetting::Disabled)
        .unwrap()
        .with_recording_keys(RecordingKeys::new(recording_key(1), Vec::new()))
}

/// What the disk has at some moment: the last file, its states, and how
/// much of the stream the agent may have forgotten.
struct Moment {
    file: Vec<u8>,
    states: Vec<u8>,
    acked: u64,
}

struct Segments {
    store: Transcripts,
    format: Format,
    parts: BTreeMap<u16, Part>,
    segment: u16,
}

impl Segments {
    fn new(dir: &std::path::Path, format: Format) -> Self {
        Self {
            store: store(dir),
            format,
            parts: BTreeMap::new(),
            segment: 0,
        }
    }

    /// Records `bytes` in the next file as the core does, `step` bytes at
    /// once; gives what the disk had after each piece, and the seal.
    fn record(&mut self, start: Start, bytes: &[u8], step: usize) -> (Vec<Moment>, Sealed) {
        self.segment += 1;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let (session, format, segment) = (SESSION.to_bytes(), self.format, self.segment);
        let keys = self.store.keys.as_ref().unwrap();
        let (key, wrapped) = keys
            .current
            .master
            .new_data_key(session, format.content())
            .unwrap();
        let kid = keys.current.kid().to_owned();
        let part = Part {
            wrapped: wrapped.clone(),
            kid,
            seal: None,
        };
        self.parts.insert(segment, part);
        let path = self.store.segment_path(SESSION, segment, format);
        let states = self.store.state_path(SESSION, segment);
        runtime.block_on(async {
            let created = create_file(
                &self.store,
                (SESSION, segment, format),
                Some((key, wrapped)),
            )
            .await
            .unwrap();
            let Start {
                mut reader,
                mut received,
                mut out,
                before,
            } = start;
            let (items, queued) = mpsc::channel(4);
            let (written, mut progress) = watch::channel(Progress::default());
            let writing = tokio::spawn(write_file(
                created,
                before,
                (false, format),
                SESSION,
                queued,
                written,
            ));
            let look = |acked| Moment {
                file: std::fs::read(&path).unwrap(),
                states: std::fs::read(&states).unwrap_or_default(),
                acked,
            };
            let mut moments = Vec::new();
            let mut told = received;
            for piece in bytes.chunks(step) {
                received += piece.len() as u64;
                reader.feed(piece);
                loop {
                    let item = match &mut reader {
                        StreamReader::Cast(d) => d.next_frame().unwrap().map(Item::Frame),
                        reader => reader.next_unit(&mut out).unwrap(),
                    };
                    let Some(item) = item else { break };
                    assert!(items.send(item).await.is_ok());
                }
                // Between the frames and their mark, the writer idle.
                if moments.len() % 16 == 1 {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                    moments.push(look(told));
                }
                let mark = received - reader.pending() as u64;
                told = mark;
                assert!(items.send(Item::Mark(mark)).await.is_ok());
                progress.wait_for(|p| p.mark >= mark).await.unwrap();
                moments.push(look(mark));
            }
            drop(items);
            let sealed = writing.await.unwrap().unwrap();
            // Then before its row says that it is sealed.
            moments.push(look(received));
            (moments, sealed)
        })
    }

    /// Puts the disk back as it was at `moment`, `more` being what the
    /// kernel had of what followed.
    fn crash(&self, moment: &Moment, more: &[u8]) {
        let path = self.store.segment_path(SESSION, self.segment, self.format);
        files::discard(&path).unwrap();
        std::fs::write(&path, [&moment.file, more].concat()).unwrap();
        if self.format == Format::Asciicast {
            let path = self.store.state_path(SESSION, self.segment);
            std::fs::write(path, &moment.states).unwrap();
        }
    }

    fn standing(&self) -> Result<Standing, Reason> {
        match self.format {
            Format::Asciicast => standing_cast(&self.store, SESSION, self.segment, &self.parts),
            format => standing_raw(&self.store, (SESSION, self.segment, format), &self.parts),
        }
    }

    /// Closes the last file as a takeover does.
    fn close(&mut self, standing: &Standing) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let path = self.store.segment_path(SESSION, self.segment, self.format);
        runtime.block_on(keep(&path, standing.len, false)).unwrap();
        let on_disk = measure(&path).unwrap();
        let seal = (standing.len > 0).then_some((standing.sha256, standing.len));
        assert_eq!(on_disk.map(|(size, sha256)| (sha256, size)), seal);
        self.parts.get_mut(&self.segment).unwrap().seal = seal;
    }

    /// The clear text of every file, end to end.
    fn clear(&self) -> Vec<u8> {
        let mut clear = Vec::new();
        for (&rank, part) in &self.parts {
            let path = self.store.segment_path(SESSION, rank, self.format);
            let Ok(meta) = std::fs::metadata(&path) else {
                continue;
            };
            let window = self
                .store
                .read_window(
                    (SESSION, rank),
                    self.format,
                    (meta.len(), rank == self.segment),
                    Some((&part.wrapped, &part.kid)),
                    super::super::Cursor::START,
                    usize::MAX,
                )
                .unwrap();
            let WindowRead::Bytes { plain, next: None } = window else {
                panic!("{window:?}")
            };
            clear.extend(plain);
        }
        clear
    }
}

fn outputs() -> impl Strategy<Value = Vec<Vec<u8>>> {
    // Sequences of several bytes, cut anywhere, and more than a chunk.
    let small = proptest::collection::vec(
        prop_oneof![
            Just(0xf0),
            Just(0x9f),
            Just(0x98),
            Just(0x80),
            Just(b'a'),
            any::<u8>()
        ],
        1..40,
    );
    let large = (1usize..30_000).prop_map(|n| vec![b'z'; n]);
    proptest::collection::vec(prop_oneof![4 => small, 1 => large], 1..12)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    /// Whenever the core stops, and as often as it does, nothing that the
    /// agent forgot is missing, and what is recorded in the end is what an
    /// uninterrupted core would have recorded.
    #[test]
    fn a_recording_taken_over_anywhere_is_whole(
        format in proptest::sample::select(&FORMATS[..]),
        outputs in outputs(),
        step in prop_oneof![1usize..200, 1000usize..50_000],
        crashes in proptest::collection::vec(
            (any::<prop::sample::Index>(), any::<prop::sample::Index>(), any::<bool>()), 0..4),
    ) {
        // Pieces of one byte make as many moments: enough of them.
        let sent = stream(format, &outputs);
        let step = step.max(sent.len() / 200);
        let root = dir("whole");
        let whole = {
            let mut segments = Segments::new(&root.join("whole"), format);
            let start = Start::fresh(&segments.store, SESSION, format);
            let (_, sealed) = segments.record(start, &sent, step);
            (segments.clear(), sealed.events, sealed.invalid_utf8)
        };
        if format != Format::Asciicast {
            prop_assert_eq!(&whole.0, &sent);
        }

        let mut segments = Segments::new(&root.join("cut"), format);
        let mut start = Start::fresh(&segments.store, SESSION, format);
        let mut from = 0;
        let mut counts_at_end = None;
        for (when, more, garbage) in crashes {
            let (moments, _) = segments.record(start, &sent[from..], step);
            let when = when.index(moments.len());
            let moment = &moments[when];
            let mut following = moments
                .get(when + 1)
                .map_or(Vec::new(), |next| next.file[moment.file.len()..].to_vec());
            following.truncate(more.index(following.len() + 1));
            if garbage {
                following.extend([0xa5; 9]);
            }
            segments.crash(moment, &following);
            let standing = segments.standing().unwrap();
            prop_assert!(standing.start.received >= moment.acked);
            segments.close(&standing);
            if standing.whole {
                prop_assert!(when + 2 >= moments.len());
                counts_at_end = Some(counts(&standing.start.before));
                start = standing.start;
                break;
            }
            from = usize::try_from(standing.start.received).unwrap();
            start = standing.start;
        }
        let (events, invalid) = if let Some(counts) = counts_at_end {
            counts
        } else {
            let (_, sealed) = segments.record(start, &sent[from..], step);
            (sealed.events, sealed.invalid_utf8)
        };
        prop_assert_eq!(segments.clear(), whole.0);
        prop_assert_eq!((events, invalid), (whole.1, whole.2));
        let _ = std::fs::remove_dir_all(&root);
    }
}

/// A crash between the row of the next file and its first state: the state
/// of the file before is the one to go on from.
#[test]
fn a_file_without_a_state_goes_on_from_the_one_before() {
    for format in FORMATS {
        let root = dir("before");
        let sent = stream(format, &[b"ab\xf0\x9f".to_vec(), b"\x98\x80cd".to_vec()]);
        let mut segments = Segments::new(&root, format);
        let start = Start::fresh(&segments.store, SESSION, format);
        let (moments, _) = segments.record(start, &sent, 20);
        segments.crash(&moments[moments.len() / 2], &[]);
        let first = segments.standing().unwrap();
        segments.close(&first);
        let received = first.start.received;
        // The next one, as created: nothing, or its header.
        for header in [false, true] {
            let mut next = Segments::new(&root, format);
            next.parts = segments.parts.clone();
            next.segment = 2;
            let keys = next.store.keys.as_ref().unwrap();
            let (key, wrapped) = keys
                .current
                .master
                .new_data_key(SESSION.to_bytes(), format.content())
                .unwrap();
            let part = Part {
                wrapped,
                kid: keys.current.kid().to_owned(),
                seal: None,
            };
            next.parts.insert(2, part);
            let path = next.store.segment_path(SESSION, 2, format);
            if header {
                let mut file = std::fs::File::create(&path).unwrap();
                let writer = ostena_crypto::recording::EncryptWriter::new(
                    Vec::new(),
                    key,
                    SESSION.to_bytes(),
                    format.content(),
                )
                .unwrap();
                assert_eq!(writer.written().size, HEADER_LEN as u64);
                let mut bytes = b"OSTRECE1".to_vec();
                bytes.resize(HEADER_LEN, 0);
                // Not even authentic: nothing is kept of it.
                file.write_all(&bytes).unwrap();
            }
            let standing = next.standing().unwrap();
            assert_eq!((standing.len, standing.start.received), (0, received));
            assert!(!standing.whole);
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}

/// What a crash may not have done is refused, never guessed.
#[test]
fn an_altered_recording_is_not_taken_over() {
    let sent_of = |format| stream(format, &[vec![b'a'; 3000], vec![b'b'; 3000]]);
    // Acknowledged, then gone from the disk.
    let root = dir("altered");
    let mut segments = Segments::new(&root.join("cast"), Format::Asciicast);
    let start = Start::fresh(&segments.store, SESSION, Format::Asciicast);
    let sent = sent_of(Format::Asciicast);
    let (moments, _) = segments.record(start, &sent, 500);
    let last = &moments[moments.len() - 2];
    let cut = Moment {
        file: last.file[..last.file.len() - 40].to_vec(),
        states: last.states.clone(),
        acked: 0,
    };
    segments.crash(&cut, &[]);
    assert!(segments.standing().is_err());
    // Its states gone: what the file holds is not cut.
    segments.crash(
        &Moment {
            states: Vec::new(),
            file: last.file.clone(),
            acked: 0,
        },
        &[],
    );
    assert!(segments.standing().is_err());

    // A closed file altered since.
    let mut segments = Segments::new(&root.join("mkv"), Format::Mkv);
    let start = Start::fresh(&segments.store, SESSION, Format::Mkv);
    let sent = sent_of(Format::Mkv);
    let (moments, _) = segments.record(start, &sent, 500);
    segments.crash(&moments[4], &[]);
    let standing = segments.standing().unwrap();
    segments.close(&standing);
    let from = usize::try_from(standing.start.received).unwrap();
    let (moments, _) = segments.record(standing.start, &sent[from..], 500);
    segments.crash(&moments[1], &[]);
    assert!(segments.standing().is_ok());
    let path = segments.store.segment_path(SESSION, 1, Format::Mkv);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[100] ^= 1;
    files::discard(&path).unwrap();
    std::fs::write(&path, bytes).unwrap();
    assert!(segments.standing().is_err());
    let _ = std::fs::remove_dir_all(&root);
}

/// The core knows from the grant whose recording it takes: the one of a
/// desktop is not taken for an isolated browser, nor the other way round.
#[test]
fn a_recording_of_another_kind_of_session_is_refused() {
    let root = dir("kind");
    let segments = Segments::new(&root, Format::Mkv);
    for (sent, format, taken) in [
        (Format::Mkv, Format::Mkv, true),
        (Format::MkvWeb, Format::MkvWeb, true),
        (Format::Mkv, Format::MkvWeb, false),
        (Format::MkvWeb, Format::Mkv, false),
    ] {
        let mut reader = StreamReader::new(format, &segments.store, SESSION);
        reader.feed(&stream(sent, &[vec![7; 40]]));
        let first = reader.next_unit(&mut Received::default());
        assert_eq!(first.is_ok(), taken, "{sent:?} {format:?}");
    }
    let _ = std::fs::remove_dir_all(&root);
}
