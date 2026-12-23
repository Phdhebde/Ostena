//! The limit on the size of the files: what goes through, what is answered
//! in place of the other side.

use proptest::prelude::*;

use super::super::sftp::*;
use super::super::*;
use super::{message, open, request, s};

const LIMIT: u64 = 100;
const WRITING: u32 = 0x02 | 0x08 | 0x10;

fn u64s(v: u64) -> Vec<u8> {
    v.to_be_bytes().to_vec()
}

fn write(id: u32, handle: &[u8], offset: u64, data: &[u8]) -> Vec<u8> {
    request(WRITE, id, &[s(handle), u64s(offset), s(data)])
}

fn read(id: u32, handle: &[u8], offset: u64) -> Vec<u8> {
    request(
        READ,
        id,
        &[s(handle), u64s(offset), 32_768u32.to_be_bytes().to_vec()],
    )
}

fn sized(size: u64) -> Vec<u8> {
    [&1u32.to_be_bytes()[..], &size.to_be_bytes()].concat()
}

/// The messages of `stream`: type and body. Panics on a cut one.
fn messages(mut stream: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    while !stream.is_empty() {
        let n = u32::from_be_bytes(stream[..4].try_into().unwrap()) as usize;
        out.push((stream[4], stream[5..4 + n].to_vec()));
        stream = &stream[4 + n..];
    }
    out
}

fn id_of(body: &[u8]) -> u32 {
    u32::from_be_bytes(body[..4].try_into().unwrap())
}

struct Sides {
    transfer: Transfer,
    to_target: Vec<u8>,
    to_user: Vec<u8>,
    seen: Vec<Seen>,
}

impl Sides {
    fn new(protocol: Protocol, command: &[u8]) -> Self {
        Self {
            transfer: Transfer::new(protocol, Some(command), Some(LIMIT)).unwrap(),
            to_target: Vec::new(),
            to_user: Vec::new(),
            seen: Vec::new(),
        }
    }

    fn sftp() -> Self {
        Self::new(Protocol::Sftp, b"")
    }

    fn drain(&mut self) {
        self.to_user.extend(self.transfer.for_user());
        self.to_target.extend(self.transfer.for_target());
        let _ = self.transfer.notices();
    }

    fn user(&mut self, data: &[u8]) -> Result<(), TransferError> {
        let pass = self.transfer.from_user(data, &mut self.seen)?.unwrap();
        self.to_target.extend(pass);
        self.drain();
        Ok(())
    }

    fn target(&mut self, data: &[u8]) -> Result<(), TransferError> {
        let pass = self.transfer.from_target(data, &mut self.seen)?.unwrap();
        self.to_user.extend(pass);
        self.drain();
        Ok(())
    }

    /// Opens `path` as `handle`.
    fn opened(&mut self, path: &[u8], flags: u32, handle: &[u8]) {
        self.user(&open(path, flags)).unwrap();
        self.target(&request(HANDLE, 100 + flags, &[s(handle)]))
            .unwrap();
        self.to_target.clear();
        self.to_user.clear();
    }

    /// Whether `request` is answered by the agent, without reaching the
    /// target.
    fn refuses(&mut self, request: &[u8]) -> bool {
        self.to_target.clear();
        self.to_user.clear();
        self.user(request).unwrap();
        if self.to_target == request {
            assert_eq!(self.to_user, b"");
            return false;
        }
        assert!(self.to_target.is_empty(), "partly relayed");
        let answers = messages(&self.to_user);
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[0].0, STATUS);
        assert_eq!(id_of(&answers[0].1), id_of(&request[5..]));
        true
    }

    fn refusals(&self) -> Vec<(Direction, String)> {
        self.seen
            .iter()
            .filter_map(|s| match s {
                Seen::Refused(r) => Some((r.direction, r.logged_path())),
                _ => None,
            })
            .collect()
    }
}

#[test]
fn a_write_stops_at_the_limit() {
    let mut t = Sides::sftp();
    t.opened(b"/f", WRITING, b"h");
    assert!(!t.refuses(&write(1, b"h", 0, &[1; 60])));
    assert!(
        !t.refuses(&write(2, b"h", 60, &[1; 40])),
        "exactly the limit"
    );
    assert!(t.refuses(&write(3, b"h", 100, &[1; 1])));
    assert!(t.refuses(&write(4, b"h", 99, &[1; 2])), "across the limit");
    // Told once for the file, answered each time; the session goes on.
    assert_eq!(t.refusals(), [(Direction::Upload, "/f".to_owned())]);
    assert!(!t.refuses(&write(5, b"h", 0, &[2; 10])));
    for id in [1, 2, 5] {
        t.target(&request(STATUS, id, &[vec![0; 12]])).unwrap();
    }
    t.user(&request(CLOSE, 6, &[s(b"h")])).unwrap();
    t.target(&request(STATUS, 6, &[vec![0; 12]])).unwrap();
    let digest = t.seen.iter().find_map(|s| match s {
        Seen::File(f) => Some(f.partial),
        _ => None,
    });
    assert_eq!(digest, Some(Some(Partial::SizeLimit)), "not said complete");
}

#[test]
fn every_way_around_is_refused() {
    let mut t = Sides::sftp();
    t.opened(b"/f", WRITING, b"h");
    // A large offset, and one that overflows.
    assert!(t.refuses(&write(1, b"h", 1 << 40, b"x")));
    assert!(t.refuses(&write(2, b"h", u64::MAX, b"x")));
    // The same file opened again, or a handle never seen.
    t.opened(b"/f", 0x02, b"other");
    assert!(t.refuses(&write(3, b"other", 100, b"x")));
    assert!(t.refuses(&write(4, b"unknown", 100, b"x")));
    // After a rename or through a link: the offset still decides.
    assert!(!t.refuses(&request(RENAME, 5, &[s(b"/f"), s(b"/g")])));
    assert!(!t.refuses(&request(SYMLINK, 6, &[s(b"/l"), s(b"/g")])));
    assert!(t.refuses(&write(7, b"h", 100, b"x")));
    // Appending gives no position.
    for flags in [0x02 | 0x04, 0x04, 0x02 | 0x04 | 0x08] {
        assert!(t.refuses(&open(b"/f", flags)), "{flags:#x}");
    }
    // A size set: by path, by handle, on a link, at the opening.
    for (size, refused) in [(100, false), (101, true), (u64::MAX, true)] {
        let id = u32::try_from(size % 1000).unwrap() * 10;
        assert_eq!(
            t.refuses(&request(FSETSTAT, id, &[s(b"h"), sized(size)])),
            refused
        );
        assert_eq!(
            t.refuses(&request(SETSTAT, id + 1, &[s(b"/f"), sized(size)])),
            refused
        );
        let link = [s(b"lsetstat@openssh.com"), s(b"/f"), sized(size)];
        assert_eq!(t.refuses(&request(EXTENDED, id + 2, &link)), refused);
        let creation = [s(b"/n"), WRITING.to_be_bytes().to_vec(), sized(size)];
        assert_eq!(t.refuses(&request(OPEN, id + 3, &creation)), refused);
    }
    // A copy made by the target, an extension or a message not known.
    let copy = [
        s(b"copy-data"),
        s(b"h"),
        u64s(0),
        u64s(0),
        s(b"other"),
        u64s(90),
    ];
    assert!(t.refuses(&request(EXTENDED, 50, &copy)));
    assert!(t.refuses(&request(EXTENDED, 51, &[s(b"write-more@example.com")])));
    assert!(t.refuses(&request(99, 52, &[])));
    // Attributes that cannot be read.
    assert!(t.refuses(&request(SETSTAT, 53, &[s(b"/f"), vec![0, 0]])));
    assert!(t.refuses(&request(FSETSTAT, 54, &[s(b"h"), vec![0, 0, 0, 1, 9]])));
    // What moves nothing goes through.
    for name in [&b"posix-rename@openssh.com"[..], b"limits@openssh.com"] {
        assert!(!t.refuses(&request(EXTENDED, 60 + u32::from(name[0]), &[s(name)])));
    }
}

#[test]
fn a_read_stops_at_the_limit() {
    let mut t = Sides::sftp();
    t.opened(b"/f", 0x01, b"h");
    let answer = |t: &mut Sides, id, offset, data: &[u8]| {
        assert!(!t.refuses(&read(id, b"h", offset)));
        t.to_user.clear();
        t.target(&request(DATA, id, &[s(data)])).unwrap();
        messages(&t.to_user).remove(0)
    };
    assert_eq!(answer(&mut t, 1, 0, &[7; 60]).0, DATA);
    assert_eq!(answer(&mut t, 2, 60, &[7; 40]).0, DATA, "exactly the limit");
    let (kind, body) = answer(&mut t, 3, 99, &[7; 2]);
    assert_eq!((kind, id_of(&body)), (STATUS, 3));
    assert!(!body.windows(2).any(|w| w == [7, 7]), "no byte of the file");
    // More data than the length says is counted.
    assert!(!t.refuses(&read(4, b"h", 90)));
    t.to_user.clear();
    let longer = request(DATA, 4, &[s(&[7; 5]), vec![7; 50]]);
    t.target(&longer).unwrap();
    assert_eq!(messages(&t.to_user)[0].0, STATUS);
    assert_eq!(t.refusals(), [(Direction::Download, "/f".to_owned())]);
    // The end of a file of exactly the limit is still told.
    assert!(!t.refuses(&read(5, b"h", 100)));
    t.target(&request(STATUS, 5, &[vec![0, 0, 0, 1]])).unwrap();
    assert_eq!(messages(&t.to_user).len(), 1);
    // Data nobody asked for: the session is cut.
    assert!(t.target(&request(DATA, 77, &[s(b"x")])).is_err());
}

#[test]
fn an_answer_of_the_agent_never_cuts_a_message_of_the_target() {
    let mut t = Sides::sftp();
    t.opened(b"/f", 0x01, b"h");
    t.user(&read(1, b"h", 0)).unwrap();
    let data = request(DATA, 1, &[s(&[7; 80])]);
    t.target(&data[..50]).unwrap();
    t.user(&write(2, b"h", 200, b"x")).unwrap();
    assert!(messages_whole(&t.to_user).is_none(), "nothing inserted yet");
    t.target(&data[50..]).unwrap();
    let kinds: Vec<u8> = messages(&t.to_user).iter().map(|m| m.0).collect();
    assert_eq!(kinds, [DATA, STATUS]);
}

/// [`messages`], or `None` when the last one is cut.
fn messages_whole(stream: &[u8]) -> Option<usize> {
    let mut rest = stream;
    let mut n = 0;
    while !rest.is_empty() {
        let length = u32::from_be_bytes(rest.get(..4)?.try_into().ok()?) as usize;
        rest = rest.get(4 + length..)?;
        n += 1;
    }
    Some(n)
}

#[test]
fn the_user_reads_why_without_control_characters() {
    let mut t = Transfer::new(Protocol::Sftp, None, Some(5 << 20)).unwrap();
    let mut seen = Vec::new();
    t.from_user(&open(b"/a\x1b[2J\n\xe2\x80\xaeb", 0x06), &mut seen)
        .unwrap();
    assert!(t.waits());
    let notice = t.notices();
    assert!(
        notice.contains("/a?[2J??b") && notice.contains("5 Mio"),
        "{notice}"
    );
    let (kind, text) = seen[0].note();
    assert_eq!(kind, NoteKind::Refused);
    assert_eq!(text, b"max-file-size upload /a?[2J??b");
}

#[test]
fn scp_refuses_the_line_of_a_large_file_and_goes_on() {
    // Upload: the user sends.
    let mut t = Sides::new(Protocol::Scp, b"scp -t /d");
    t.target(&[0]).unwrap();
    t.to_user.clear();
    // The line comes in two parts: nothing of it leaves before its end.
    t.user(b"C0644 10").unwrap();
    assert_eq!(t.to_target, b"");
    t.user(b"1 big\n").unwrap();
    assert_eq!(t.to_target, b"");
    assert_eq!(t.to_user[0], 1);
    assert!(t.to_user.ends_with(b"\n") && t.to_user.len() > 20);
    t.to_user.clear();
    t.user(b"C0644 100 fits\n").unwrap();
    assert_eq!(t.to_target, b"C0644 100 fits\n");
    t.target(&[0]).unwrap();
    t.user(&[9; 100]).unwrap();
    t.user(&[0]).unwrap();
    assert_eq!(t.to_target.len(), 15 + 101);
    // Not one byte more than announced: what follows is not a line.
    t.target(&[0]).unwrap();
    assert!(t.user(&[0xff; MAX_LINE_AND_MORE]).is_err());
    assert_eq!(t.refusals(), [(Direction::Upload, "big".to_owned())]);
}

const MAX_LINE_AND_MORE: usize = scp::MAX_LINE + 1;

#[test]
fn scp_does_not_relay_the_data_of_a_refused_file() {
    let mut t = Sides::new(Protocol::Scp, b"scp -t /d");
    t.target(&[0]).unwrap();
    // A sender that does not wait for the answer.
    let mut stream = b"C0644 4000 big\n".to_vec();
    stream.extend([b'x'; 4000]);
    let _ = t.user(&stream);
    let _ = t.user(b"\n");
    assert_eq!(t.to_target, b"");
}

#[test]
fn scp_stops_a_large_file_of_the_target_both_ways() {
    // Download: the target sends.
    let mut t = Sides::new(Protocol::Scp, b"scp -f /d");
    t.user(&[0]).unwrap();
    t.to_target.clear();
    t.target(b"C0644 101 big\n").unwrap();
    for side in [&t.to_target, &t.to_user] {
        assert_eq!(side[0], 1);
        assert!(!side.starts_with(b"C") && side.ends_with(b"\n"));
    }
    t.to_target.clear();
    t.to_user.clear();
    t.target(b"C0644 3 ok\n").unwrap();
    t.user(&[0]).unwrap();
    t.target(b"abc\0").unwrap();
    assert_eq!(t.to_user, b"C0644 3 ok\nabc\0");
    assert_eq!(t.refusals(), [(Direction::Download, "big".to_owned())]);
}

/// Found by fuzzing: an answer ahead would stand for the refusal.
#[test]
fn scp_refuses_an_answer_given_before_a_large_file() {
    let mut t = Sides::new(Protocol::Scp, b"scp -f /d");
    t.user(&[0, 0]).unwrap();
    assert!(t.target(b"C0644 101 big\n").is_err());
}

#[test]
fn rsync_cannot_be_kept_within_a_limit() {
    assert!(Transfer::new(Protocol::Rsync, None, Some(LIMIT)).is_none());
}

#[derive(Debug, Clone)]
enum Ask {
    Open(u32, Option<u64>),
    Write(u8, u64, usize),
    Read(u8, u64),
    Size(bool, u64),
    Copy(u64),
    Close(u8),
}

fn ask() -> impl Strategy<Value = Ask> {
    let around = || prop_oneof![0u64..150, Just(u64::MAX), Just(1u64 << 40)];
    prop_oneof![
        2 => (0u32..64, prop::option::of(around())).prop_map(|(f, s)| Ask::Open(f, s)),
        6 => (0u8..3, around(), 0usize..80).prop_map(|(h, o, n)| Ask::Write(h, o, n)),
        4 => (0u8..3, around()).prop_map(|(h, o)| Ask::Read(h, o)),
        1 => (any::<bool>(), around()).prop_map(|(p, s)| Ask::Size(p, s)),
        1 => around().prop_map(Ask::Copy),
        1 => (0u8..3).prop_map(Ask::Close),
    ]
}

proptest! {
    /// Whatever the requests and the cuts of the stream, a target that does
    /// all it is asked never holds a file past the limit, and the user never
    /// gets a byte past it; each request is answered once, in whole
    /// messages.
    #[test]
    fn prop_nothing_passes_the_limit(
        asks in proptest::collection::vec(ask(), 1..40),
        cut in 1usize..90,
        answer in 0usize..120,
    ) {
        let mut t = Sides::sftp();
        let mut asked = 0;
        for (id, ask) in (1u32..).zip(&asks) {
            let handle = |h: u8| s(&[b'h', h]);
            let request = match *ask {
                Ask::Open(flags, size) => {
                    let attributes = size.map_or(vec![0; 4], sized);
                    request(OPEN, id, &[s(b"/f"), flags.to_be_bytes().to_vec(), attributes])
                }
                Ask::Write(h, offset, n) => {
                    request(WRITE, id, &[handle(h), u64s(offset), s(&vec![1; n])])
                }
                Ask::Read(h, offset) => read(id, &[b'h', h], offset),
                Ask::Size(true, size) => request(SETSTAT, id, &[s(b"/f"), sized(size)]),
                Ask::Size(false, size) => request(FSETSTAT, id, &[handle(0), sized(size)]),
                Ask::Copy(at) => request(EXTENDED, id, &[
                    s(b"copy-data"), handle(0), u64s(0), u64s(0), handle(1), u64s(at),
                ]),
                Ask::Close(h) => request(CLOSE, id, &[handle(h)]),
            };
            asked += 1;
            t.to_target.clear();
            for part in request.chunks(cut) {
                t.user(part).unwrap();
            }
            // The target does what reached it.
            for (kind, body) in messages(&t.to_target.clone()) {
                let mut f = Fields(&body[4..]);
                let reply = match kind {
                    OPEN => {
                        let (_, rest) = string(f.0).unwrap();
                        let flags = Fields(rest).u32().unwrap();
                        prop_assert_eq!(flags & FLAG_APPEND, 0);
                        super::request(HANDLE, id, &[handle(u8::try_from(id % 3).unwrap())])
                    }
                    WRITE => {
                        f.handle().unwrap();
                        let end = f.u64().unwrap() + u64::from(f.u32().unwrap());
                        prop_assert!(end <= LIMIT);
                        super::request(STATUS, id, &[vec![0; 12]])
                    }
                    READ => super::request(DATA, id, &[s(&vec![1; answer])]),
                    FSETSTAT => {
                        f.handle().unwrap();
                        f.u32().unwrap();
                        prop_assert!(f.u64().unwrap() <= LIMIT);
                        super::request(STATUS, id, &[vec![0; 12]])
                    }
                    EXTENDED => return Err(TestCaseError::fail("copied by the target")),
                    _ => super::request(STATUS, id, &[vec![0; 12]]),
                };
                for part in reply.chunks(cut) {
                    t.target(part).unwrap();
                }
                if kind == READ {
                    let Ask::Read(_, offset) = *ask else { unreachable!() };
                    let last = messages(&t.to_user).pop().unwrap();
                    let fits = offset.checked_add(answer as u64).is_some_and(|e| e <= LIMIT);
                    prop_assert_eq!(last.0 == DATA, fits);
                }
            }
            let answers = messages(&t.to_user);
            prop_assert_eq!(answers.len(), asked);
            prop_assert_eq!(id_of(&answers[asked - 1].1), id);
        }
    }

    /// Without a file above it, a limit changes nothing to a stream.
    #[test]
    fn prop_a_stream_within_the_limit_is_unchanged(cut in 1usize..200) {
        let (stream, _) = super::session();
        let mut t = Transfer::new(Protocol::Sftp, None, Some(1 << 20)).unwrap();
        let mut passed = Vec::new();
        for part in stream.chunks(cut) {
            passed.extend(t.from_user(part, &mut Vec::new()).unwrap().unwrap());
        }
        prop_assert!(passed == stream);
        prop_assert!(!t.waits());
    }
}

#[test]
fn an_empty_message_is_refused() {
    let mut t = Sides::sftp();
    assert!(t.user(&message(WRITE, &[])).is_err());
}
