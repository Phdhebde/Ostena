use ostena_recorder::graphics::{Content, GraphicsReader, Limits as ReadLimits, Message};

use super::*;
use crate::framebuffer::Limits;

fn options(budget: usize) -> Options {
    Options {
        session: [9; 16],
        started_ms: 1_800_000_000_000,
        budget,
    }
}

fn drain(feed: &mut Feed) -> Vec<u8> {
    let mut out = Vec::new();
    while let Ok(piece) = feed.queue.try_recv() {
        feed.queued.fetch_sub(piece.len(), Ordering::AcqRel);
        out.extend_from_slice(&piece);
    }
    out
}

/// The size of a picture and whether it is a key picture.
type Picture = ((u16, u16), bool);

/// The header, then the size and key flag of each picture, then the end.
fn read(bytes: &[u8]) -> (Header, Vec<Picture>, EndReason) {
    let mut reader = GraphicsReader::new(ReadLimits::default());
    reader.feed(bytes);
    let (mut header, mut pictures, mut end) = (None, Vec::new(), None);
    while let Some(unit) = reader.next_unit().unwrap() {
        match unit.content {
            Content::Header(h) => header = Some(h),
            Content::Message {
                message:
                    Message::Screen {
                        width,
                        height,
                        h264,
                    },
                ..
            } => pictures.push(((width, height), ostena_recorder::graphics::is_key(&h264))),
            Content::Message { .. } => panic!("message d'un autre profil"),
            Content::End { reason, .. } => end = Some(reason),
        }
    }
    reader.finish().unwrap();
    (header.unwrap(), pictures, end.unwrap())
}

fn screen(width: u16, height: u16) -> Framebuffer {
    Framebuffer::new(width, height, &Limits::default()).unwrap()
}

#[test]
fn pictures_follow_the_screen_at_a_low_rate() {
    let (recording, mut feed) = ScreenRecording::start(options(BUDGET));
    assert!(drain(&mut feed).is_empty(), "the header waits for the size");
    let mut fb = screen(64, 48);
    assert!(recording.picture(&fb));
    let rect = Rect {
        x: 4,
        y: 4,
        width: 8,
        height: 8,
    };
    fb.fill(&rect, 0x00ff_0000).unwrap();
    recording.region(&rect);
    // Too early: the change waits, then the session is asked for an
    // update once.
    assert!(recording.picture(&fb));
    assert!(!recording.due());
    std::thread::sleep(INTERVAL + Duration::from_millis(20));
    assert!(recording.due());
    assert!(!recording.due(), "asked once per interval");
    assert!(recording.picture(&fb));
    assert!(!recording.due(), "nothing left");
    // A new size: a key picture.
    recording.resized(32, 32);
    fb.resize(32, 32, &Limits::default()).unwrap();
    std::thread::sleep(INTERVAL + Duration::from_millis(20));
    assert!(recording.picture(&fb));
    recording.finish(EndReason::Closed);
    assert!(recording.picture(&fb), "ignored after the end");
    let (header, pictures, end) = read(&drain(&mut feed));
    assert_eq!(header.profile, Profile::Vnc);
    assert_eq!((header.width, header.height), (64, 48));
    assert_eq!(
        pictures,
        [((64, 48), true), ((64, 48), false), ((32, 32), true)]
    );
    assert_eq!(end, EndReason::Closed);
    let counters = recording.counters();
    assert_eq!((counters.pictures, counters.key_pictures), (3, 2));
}

#[test]
fn a_session_that_never_reached_its_target_has_an_empty_recording() {
    let (recording, mut feed) = ScreenRecording::start(options(BUDGET));
    recording.finish(EndReason::Error);
    let (header, pictures, end) = read(&drain(&mut feed));
    assert_eq!((header.width, header.height), (0, 0));
    assert_eq!(pictures, []);
    assert_eq!(end, EndReason::Error);
}

#[test]
fn the_recording_fails_closed() {
    // Over the budget.
    let (recording, _feed) = ScreenRecording::start(options(16));
    assert!(!recording.picture(&screen(64, 48)));
    assert!(recording.failed());
    assert!(!recording.picture(&screen(64, 48)));
    // The pump gone.
    let (recording, feed) = ScreenRecording::start(options(BUDGET));
    drop(feed);
    assert!(!recording.picture(&screen(64, 48)));
}

#[tokio::test]
async fn the_feed_moves_every_piece() {
    let (recording, feed) = ScreenRecording::start(options(BUDGET));
    let (tx, mut rx) = mpsc::channel(4);
    let forward = tokio::spawn(feed.forward(tx));
    assert!(recording.picture(&screen(16, 16)));
    recording.finish(EndReason::Closed);
    drop(recording);
    let mut bytes = Vec::new();
    while let Some(piece) = rx.recv().await {
        bytes.extend(piece);
    }
    assert!(forward.await.unwrap());
    let (_, pictures, _) = read(&bytes);
    assert_eq!(pictures, [((16, 16), true)]);
}
