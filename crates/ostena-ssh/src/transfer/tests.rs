use proptest::prelude::*;

use super::sftp::*;
use super::*;
use ostena_crypto::sha256;

mod limits;

fn s(text: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(text.len()).unwrap().to_be_bytes().to_vec();
    out.extend_from_slice(text);
    out
}

fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(body.len() + 1)
        .unwrap()
        .to_be_bytes()
        .to_vec();
    out.push(kind);
    out.extend_from_slice(body);
    out
}

fn request(kind: u8, id: u32, fields: &[Vec<u8>]) -> Vec<u8> {
    let mut body = id.to_be_bytes().to_vec();
    for f in fields {
        body.extend_from_slice(f);
    }
    message(kind, &body)
}

/// Opens `path`; the identifier is that of the flags.
fn open(path: &[u8], flags: u32) -> Vec<u8> {
    request(
        OPEN,
        100 + flags,
        &[s(path), flags.to_be_bytes().to_vec(), vec![0; 4]],
    )
}

/// A session as `sftp` sends it: init, a download, an upload with its
/// data, a rename and removals, extensions, and requests that are not
/// noted.
fn session() -> (Vec<u8>, Vec<Observed>) {
    let note = |kind, text: &[u8]| Observed {
        kind,
        text: text.to_vec(),
    };
    let mut stream = message(1, &3u32.to_be_bytes());
    stream.extend(request(16, 2, &[s(b".")]));
    stream.extend(open(b"/etc/hosts", 0x01));
    stream.extend(request(
        5,
        4,
        &[
            s(b"h1"),
            0u64.to_be_bytes().to_vec(),
            32768u32.to_be_bytes().to_vec(),
        ],
    ));
    stream.extend(open(b"/tmp/up", 0x02 | 0x08 | 0x10));
    stream.extend(request(
        6,
        5,
        &[
            s(b"h2"),
            0u64.to_be_bytes().to_vec(),
            s(&vec![0xab; 40_000]),
        ],
    ));
    stream.extend(request(4, 6, &[s(b"h2")]));
    stream.extend(request(SETSTAT, 7, &[s(b"/tmp/up"), vec![0; 4]]));
    stream.extend(request(RENAME, 8, &[s(b"/tmp/up"), s(b"/tmp/final")]));
    stream.extend(request(SYMLINK, 9, &[s(b"/tmp/l"), s(b"/tmp/final")]));
    stream.extend(request(REMOVE, 10, &[s(b"/tmp/old")]));
    stream.extend(request(MKDIR, 11, &[s(b"/tmp/d"), vec![0; 4]]));
    stream.extend(request(RMDIR, 12, &[s(b"/tmp/d")]));
    stream.extend(request(
        EXTENDED,
        13,
        &[s(b"posix-rename@openssh.com"), s(b"/a"), s(b"/b")],
    ));
    stream.extend(request(
        EXTENDED,
        14,
        &[s(b"hardlink@openssh.com"), s(b"/c"), s(b"/d")],
    ));
    stream.extend(request(
        EXTENDED,
        15,
        &[s(b"lsetstat@openssh.com"), s(b"/e"), vec![0; 4]],
    ));
    stream.extend(request(EXTENDED, 16, &[s(b"limits@openssh.com")]));
    stream.extend(request(EXTENDED, 17, &[s(b"statvfs@openssh.com"), s(b"/")]));
    let expected = vec![
        note(NoteKind::Read, b"/etc/hosts"),
        note(NoteKind::Write, b"/tmp/up"),
        note(NoteKind::Setstat, b"/tmp/up"),
        note(NoteKind::Rename, b"/tmp/up\0/tmp/final"),
        note(NoteKind::Link, b"/tmp/l\0/tmp/final"),
        note(NoteKind::Remove, b"/tmp/old"),
        note(NoteKind::Mkdir, b"/tmp/d"),
        note(NoteKind::Rmdir, b"/tmp/d"),
        note(NoteKind::Rename, b"/a\0/b"),
        note(NoteKind::Link, b"/c\0/d"),
        note(NoteKind::Setstat, b"/e"),
    ];
    (stream, expected)
}

fn operations(seen: Vec<Seen>) -> Vec<Observed> {
    seen.into_iter()
        .filter_map(|s| match s {
            Seen::Operation(o) => Some(o),
            Seen::File(_) | Seen::Refused(_) => None,
        })
        .collect()
}

fn files(seen: Vec<Seen>) -> Vec<FileReport> {
    seen.into_iter()
        .filter_map(|s| match s {
            Seen::Operation(_) | Seen::Refused(_) => None,
            Seen::File(f) => Some(f),
        })
        .collect()
}

fn observe(stream: &[u8], chunk: usize) -> Result<Vec<Observed>, TransferError> {
    let mut follower = SftpFollower::new();
    let mut out = Vec::new();
    for part in stream.chunks(chunk.max(1)) {
        follower.from_user(part, &mut out)?;
    }
    Ok(operations(out))
}

fn valid(seen: &Seen) -> bool {
    let (kind, text) = seen.note();
    ostena_recorder::Event::Note { kind, text }.check().is_ok()
}

#[test]
fn a_session_shows_its_file_operations() {
    let (stream, expected) = session();
    assert_eq!(observe(&stream, stream.len()).unwrap(), expected);
    assert_eq!(observe(&stream, 1).unwrap(), expected);
    // Each note is a valid transcript note.
    assert!(expected.into_iter().all(|o| valid(&Seen::Operation(o))));
}

#[test]
fn a_request_is_noted_once_complete() {
    let stream = open(b"/etc/shadow", 0x01);
    let mut follower = SftpFollower::new();
    let mut out = Vec::new();
    let (start, end) = stream.split_at(stream.len() - 1);
    follower.from_user(start, &mut out).unwrap();
    assert_eq!(out, []);
    follower.from_user(end, &mut out).unwrap();
    assert_eq!(out.len(), 1);
}

#[test]
fn messages_out_of_bounds_end_the_observation() {
    let mut out = Vec::new();
    let too_long = [&(MAX_MESSAGE + 1).to_be_bytes()[..], &[OPEN]].concat();
    let mut follower = SftpFollower::new();
    assert!(follower.from_user(&too_long, &mut out).is_err());
    assert!(
        follower.from_user(&open(b"/x", 1), &mut out).is_err()
            && follower
                .from_target(&message(2, &[0; 4]), &mut out)
                .is_err(),
        "stays failed, both ways"
    );
    let write = |handle: &[u8], length: u32| {
        request(
            WRITE,
            1,
            &[
                s(handle),
                vec![0; 8],
                length.to_be_bytes().to_vec(),
                vec![0; 3],
            ],
        )
    };
    let twice = [open(b"/x", 1), open(b"/y", 1)].concat();
    let many: Vec<u8> = (0..=u32::try_from(MAX_PENDING).unwrap())
        .flat_map(|id| request(16, id, &[s(b".")]))
        .collect();
    for (what, stream) in [
        ("empty message", vec![0, 0, 0, 0, 1]),
        ("no identifier", message(READ, &[0; 3])),
        ("data past the message", write(b"h", 4)),
        ("handle too long", write(&[0; 257], 3)),
        ("identifier twice", twice),
        ("too many requests", many),
    ] {
        let mut follower = SftpFollower::new();
        assert!(follower.from_user(&stream, &mut out).is_err(), "{what}");
    }
    // The longest message passes.
    let mut follower = SftpFollower::new();
    let mut longest = MAX_MESSAGE.to_be_bytes().to_vec();
    longest.push(WRITE);
    longest.resize(4 + MAX_MESSAGE as usize, 0);
    let mut out = Vec::new();
    follower.from_user(&longest, &mut out).unwrap();
    assert_eq!(out, []);
}

#[test]
fn names_are_bounded_and_never_empty() {
    let long = vec![b'a'; MAX_PATH + 100];
    let out = observe(&open(&long, 0x02), 7).unwrap();
    assert_eq!(out[0].text.len(), MAX_PATH);
    let out = observe(&open(b"", 0x01), 3).unwrap();
    assert_eq!(out[0].text, b"?");
    let out = observe(&open(b"a\0b", 0x01), 3).unwrap();
    assert_eq!(out[0].text, b"a?b");
    // A truncated request (string longer than its message) still notes
    // what is present.
    let mut body = 1u32.to_be_bytes().to_vec();
    body.extend_from_slice(&100u32.to_be_bytes());
    body.extend_from_slice(b"/short");
    let out = observe(&message(REMOVE, &body), 2).unwrap();
    assert_eq!(out[0].text, b"/short");
    // A rename whose first path fills the kept prefix: the second is `?`.
    let out = observe(&request(RENAME, 1, &[s(&long), s(b"/b")]), 4096).unwrap();
    assert_eq!(out[0].kind, NoteKind::Rename);
    assert!(valid(&Seen::Operation(out[0].clone())));
}

const CREATE: u32 = 0x02 | 0x08 | 0x10;

/// A conversation: what the user (`U`) and the target (`T`) say, in turn.
enum Turn {
    U(Vec<u8>),
    T(Vec<u8>),
}
use Turn::{T, U};

fn sftp(turns: &[Turn]) -> Vec<FileReport> {
    let follow = |chunk: usize| {
        let mut follower = SftpFollower::new();
        let mut out = Vec::new();
        for turn in turns {
            match turn {
                U(d) => d
                    .chunks(chunk)
                    .for_each(|c| follower.from_user(c, &mut out).unwrap()),
                T(d) => d
                    .chunks(chunk)
                    .for_each(|c| follower.from_target(c, &mut out).unwrap()),
            }
        }
        follower.finish(&mut out);
        assert_eq!(follower.held(), 0);
        assert!(out.iter().all(valid));
        files(out)
    };
    let whole = follow(usize::MAX);
    assert_eq!(whole, follow(1), "whatever the cut");
    whole
}

fn opening(id: u32, path: &[u8], flags: u32) -> Turn {
    U(request(
        OPEN,
        id,
        &[s(path), flags.to_be_bytes().to_vec(), vec![0; 4]],
    ))
}
fn handle(id: u32, handle: &[u8]) -> Turn {
    T(request(HANDLE, id, &[s(handle)]))
}
fn write(id: u32, handle: &[u8], offset: u64, data: &[u8]) -> Turn {
    U(request(
        WRITE,
        id,
        &[s(handle), offset.to_be_bytes().to_vec(), s(data)],
    ))
}
fn read(id: u32, handle: &[u8], offset: u64) -> Turn {
    U(request(
        READ,
        id,
        &[s(handle), offset.to_be_bytes().to_vec(), vec![0, 0, 128, 0]],
    ))
}
fn data(id: u32, data: &[u8]) -> Turn {
    T(request(DATA, id, &[s(data)]))
}
fn status(id: u32, code: u32) -> Turn {
    T(request(
        STATUS,
        id,
        &[code.to_be_bytes().to_vec(), s(b"x"), s(b"")],
    ))
}
fn close(id: u32, handle: &[u8]) -> Turn {
    U(request(CLOSE, id, &[s(handle)]))
}
fn resize(id: u32, handle: &[u8], size: u64) -> Turn {
    U(request(
        FSETSTAT,
        id,
        &[s(handle), vec![0, 0, 0, 1], size.to_be_bytes().to_vec()],
    ))
}

fn reported(
    direction: Direction,
    bytes: u64,
    partial: Option<Partial>,
    hashed: Option<&[u8]>,
) -> Vec<FileReport> {
    vec![FileReport {
        direction,
        path: b"/f".to_vec(),
        bytes,
        partial,
        digest: hashed.map(|h| (h.len() as u64, sha256::digest(h))),
    }]
}

/// An upload of `/f` opened with `flags`, whose requests between the
/// opening and the closing are `turns`, closed with `code`.
fn upload(flags: u32, turns: Vec<Turn>, code: u32) -> Vec<FileReport> {
    let mut all = vec![opening(1, b"/f", flags), handle(1, b"h")];
    all.extend(turns);
    all.extend([close(90, b"h"), status(90, code)]);
    sftp(&all)
}

#[test]
fn an_upload_is_complete_only_when_all_of_it_is_known() {
    use Direction::Upload;
    let done = |turns| upload(CREATE, turns, 0);
    // In order, then ahead of its turn, the answers in any order.
    let whole = reported(Upload, 6, None, Some(b"abcdef"));
    assert_eq!(
        done(vec![
            write(2, b"h", 0, b"abc"),
            write(3, b"h", 3, b"def"),
            status(3, 0),
            status(2, 0),
        ]),
        whole
    );
    assert_eq!(
        done(vec![
            write(2, b"h", 3, b"def"),
            write(3, b"h", 0, b"abc"),
            status(2, 0),
            status(3, 0),
        ]),
        whole
    );
    // An empty file.
    assert_eq!(done(vec![]), reported(Upload, 0, None, Some(b"")));
    // As scp does: not truncated at the opening, cut at the end.
    let scp = |size| {
        upload(
            0x02 | 0x08,
            vec![
                write(2, b"h", 0, b"abcdef"),
                status(2, 0),
                resize(3, b"h", size),
                status(3, 0),
            ],
            0,
        )
    };
    assert_eq!(scp(6), whole);
    let partial = |bytes, why, hashed: &'static [u8]| {
        reported(
            Upload,
            bytes,
            Some(why),
            Some(hashed).filter(|h| !h.is_empty()),
        )
    };
    assert_eq!(scp(5), partial(6, Partial::Resized, b"abcdef"));
    assert_eq!(scp(7), partial(6, Partial::Gap, b"abcdef"));
    let one = |offset| vec![write(2, b"h", offset, b"abc"), status(2, 0)];
    assert_eq!(
        upload(0x02 | 0x08, one(0), 0),
        partial(3, Partial::NotTruncated, b"abc")
    );
    assert_eq!(done(one(3)), partial(3, Partial::Resumed, b""));
    assert_eq!(
        upload(CREATE | 0x04, one(0), 0),
        partial(3, Partial::Append, b"")
    );
    assert_eq!(
        upload(CREATE, one(0), 4),
        partial(3, Partial::Error, b"abc")
    );
}

#[test]
fn what_the_agent_did_not_see_written_makes_an_upload_partial() {
    use Direction::Upload;
    let done = |turns| upload(CREATE, turns, 0);
    let partial =
        |bytes, why, hashed: &'static [u8]| reported(Upload, bytes, Some(why), Some(hashed));
    // A write the target refused does not count, and what was hashed may
    // not be there: no digest.
    assert_eq!(
        done(vec![
            write(2, b"h", 0, b"abc"),
            write(3, b"h", 3, b"def"),
            status(2, 0),
            status(3, 4),
        ]),
        reported(Upload, 3, Some(Partial::WriteRefused), None)
    );
    assert_eq!(
        done(vec![write(2, b"h", 0, b"abc")]),
        reported(Upload, 0, Some(Partial::Unconfirmed), None)
    );
    assert_eq!(
        done(vec![
            write(2, b"h", 0, b"abc"),
            status(2, 0),
            write(3, b"h", 0, b"x"),
            status(3, 0),
        ]),
        partial(4, Partial::Rewritten, b"abc")
    );
    // The target copies by itself, or the size is set by the path.
    let copy = U(request(
        EXTENDED,
        3,
        &[s(b"copy-data"), s(b"o"), vec![0; 16], s(b"h"), vec![0; 8]],
    ));
    assert_eq!(
        done(vec![
            write(2, b"h", 0, b"abc"),
            status(2, 0),
            copy,
            status(3, 0)
        ]),
        partial(3, Partial::TargetCopy, b"abc")
    );
    let by_path = U(request(
        SETSTAT,
        3,
        &[s(b"/f"), vec![0, 0, 0, 1], vec![0; 8]],
    ));
    assert_eq!(
        done(vec![
            write(2, b"h", 0, b"abc"),
            status(2, 0),
            by_path,
            status(3, 0)
        ]),
        partial(3, Partial::Resized, b"abc")
    );
}

#[test]
fn a_download_is_complete_only_up_to_the_end_the_target_said() {
    use Direction::Download;
    let get = |turns: Vec<Turn>| {
        let mut all = vec![opening(1, b"/f", 1), handle(1, b"h")];
        all.extend(turns);
        all.extend([close(90, b"h"), status(90, 0)]);
        sftp(&all)
    };
    let two = || vec![read(2, b"h", 0), read(3, b"h", 3), read(4, b"h", 6)];
    let with = |more: Vec<Turn>| two().into_iter().chain(more).collect::<Vec<_>>();
    // The answers in any order.
    assert_eq!(
        get(with(vec![status(4, 1), data(3, b"def"), data(2, b"abc")])),
        reported(Download, 6, None, Some(b"abcdef"))
    );
    assert_eq!(
        get(vec![read(2, b"h", 0), status(2, 1)]),
        reported(Download, 0, None, Some(b""))
    );
    let partial = |bytes, why, hashed: &'static [u8]| {
        reported(
            Download,
            bytes,
            Some(why),
            Some(hashed).filter(|h| !h.is_empty()),
        )
    };
    assert_eq!(
        get(with(vec![data(2, b"abc"), data(3, b"def"), status(4, 4)])),
        partial(6, Partial::ReadRefused, b"abcdef")
    );
    assert_eq!(
        get(vec![read(2, b"h", 0), data(2, b"abc")]),
        partial(3, Partial::EndNotRead, b"abc")
    );
    assert_eq!(
        get(with(vec![data(2, b"abc"), data(3, b"d"), status(4, 1)])),
        partial(4, Partial::Gap, b"abcd")
    );
    assert_eq!(
        get(vec![
            read(3, b"h", 3),
            data(3, b"def"),
            read(4, b"h", 6),
            status(4, 1)
        ]),
        partial(3, Partial::Resumed, b"")
    );
}

#[test]
fn files_left_open_or_opened_twice_are_partial() {
    let left = sftp(&[
        opening(1, b"/f", CREATE),
        handle(1, b"h"),
        write(2, b"h", 0, b"abc"),
        status(2, 0),
    ]);
    assert_eq!(
        left,
        reported(
            Direction::Upload,
            3,
            Some(Partial::Interrupted),
            Some(b"abc")
        )
    );
    let twice = sftp(&[
        opening(1, b"/f", CREATE),
        handle(1, b"h"),
        opening(2, b"/f", 0x02),
        handle(2, b"i"),
        write(3, b"h", 0, b"abc"),
        write(4, b"i", 0, b"x"),
        status(3, 0),
        status(4, 0),
        close(5, b"h"),
        status(5, 0),
        close(6, b"i"),
        status(6, 0),
    ]);
    assert_eq!(twice.len(), 2);
    assert!(
        twice
            .iter()
            .all(|r| r.partial == Some(Partial::SeveralOpens) && r.digest.is_none())
    );
    // More files than followed: said at once.
    let mut turns = Vec::new();
    for i in 0..=u32::try_from(MAX_FILES).unwrap() {
        turns.extend([
            opening(i, &i.to_be_bytes().map(|b| b'0' + b % 10), CREATE),
            handle(i, &i.to_be_bytes()),
        ]);
    }
    let reports = sftp(&turns);
    assert_eq!(reports.len(), MAX_FILES + 1);
    assert_eq!(reports[0].partial, Some(Partial::TooManyFiles));
}

fn scp(direction: Direction, turns: &[(bool, &[u8])]) -> Result<Vec<Seen>, TransferError> {
    let follow = |chunk: usize| {
        let mut follower = ScpFollower::new(direction);
        let mut out = Vec::new();
        for (sender, bytes) in turns {
            for c in bytes.chunks(chunk) {
                if *sender == (direction == Direction::Upload) {
                    follower.from_user(c, &mut out)?;
                } else {
                    follower.from_target(c, &mut out)?;
                }
            }
        }
        follower.finish(&mut out);
        assert!(out.iter().all(valid));
        Ok(out)
    };
    let whole = follow(usize::MAX);
    assert_eq!(whole, follow(1), "whatever the cut");
    whole
}

#[test]
fn a_legacy_scp_tree_shows_its_files() {
    const S: bool = true;
    const R: bool = false;
    let ok: &[u8] = &[0];
    for direction in [Direction::Upload, Direction::Download] {
        let seen = scp(
            direction,
            &[
                (R, ok),
                (S, b"T1 0 1 0\n"),
                (R, ok),
                (S, b"D0755 0 dir\n"),
                (R, ok),
                (S, b"C0644 3 a b\n"),
                (R, ok),
                (S, b"abc\0"),
                (R, ok),
                // Refused by the other side: its data does not follow.
                (S, b"C0644 9 refused\n"),
                (R, b"\x01scp: no\n"),
                // A directory refused is not entered.
                (S, b"D0755 0 no\n"),
                (R, b"\x01scp: no\n"),
                (S, b"C0644 0 empty\n"),
                (R, ok),
                (S, b"\0"),
                (R, ok),
                (S, b"E\n"),
                (R, ok),
                // The sender cannot read a file, then another to its end.
                (S, b"\x01scp: x: No such file\n"),
                (S, b"C0600 2 short\n"),
                (R, ok),
                (S, b"zz\x01scp: read error\n"),
                (R, ok),
                // The other side cannot write it.
                (S, b"C0600 2 full\n"),
                (R, ok),
                (S, b"zz\0"),
                (R, b"\x01scp: disk full\n"),
                (S, b"C0600 5 cut\n"),
                (R, ok),
                (S, b"zz"),
            ],
        )
        .unwrap();
        let names: Vec<Vec<u8>> = operations(seen.clone())
            .into_iter()
            .map(|o| o.text)
            .collect();
        assert_eq!(
            names,
            [
                &b"dir/a b"[..],
                b"dir/refused",
                b"dir/empty",
                b"short",
                b"full",
                b"cut"
            ]
        );
        let up = direction == Direction::Upload;
        let sum = |d: &[u8]| (d.len() as u64, sha256::digest(d));
        let expected = [
            (&b"dir/a b"[..], 3, None, Some(sum(b"abc"))),
            (b"dir/empty", 0, None, Some(sum(b""))),
            (b"short", 2, Some(Partial::Error), Some(sum(b"zz"))),
            (b"full", 2, Some(Partial::Error), Some(sum(b"zz"))),
            (b"cut", 2, Some(Partial::Interrupted), Some(sum(b"zz"))),
        ]
        .map(|(path, bytes, partial, digest)| FileReport {
            direction,
            path: path.to_vec(),
            // What the target did not confirm does not count.
            bytes: if up && partial.is_some() { 0 } else { bytes },
            partial,
            digest: digest.filter(|_| !up || partial.is_none()),
        });
        assert_eq!(files(seen), expected);
    }
}

#[test]
fn a_legacy_scp_stream_out_of_turn_is_refused() {
    for turns in [
        // Before the first answer, before the answer to a file.
        &[(true, &b"C0644 3 a\n"[..])][..],
        &[(false, b"\0"), (true, b"C0644 3 a\nabc")],
        &[(false, b"\0"), (true, b"X\n")],
        &[(false, b"\0"), (true, b"\n")],
        &[(false, b"\0"), (true, b"C0644 -1 a\n")],
        &[(false, b"\0"), (true, b"C0644 99999999999999999999 a\n")],
        &[
            (false, b"\0"),
            (true, b"C0644 1 a\n"),
            (false, b"\0"),
            (true, b"ab"),
        ],
        &[(false, b"garbage\n")],
        &[(false, b"\x02scp: gone\n"), (true, b"E\n")],
        &[(false, &[0; 18])],
        &[(false, b"\0"), (true, &[b'C'; scp::MAX_LINE + 1])],
    ] {
        assert!(scp(Direction::Upload, turns).is_err(), "{turns:?}");
    }
}

#[test]
fn the_direction_of_scp_is_that_of_its_options() {
    for (command, expected) in [
        (&b"scp -t /tmp"[..], Direction::Upload),
        (b"scp -v -p -f -- -t", Direction::Download),
        (b"scp -pf /x", Direction::Download),
        (b"scp -r -t -- -f", Direction::Upload),
    ] {
        assert_eq!(scp_direction(command), expected);
    }
}

#[test]
fn commands_are_classified() {
    use Command::{Mentions, Ordinary, Transfer};
    for (command, expected) in [
        (&b"scp -t /tmp"[..], Transfer(Protocol::Scp)),
        (b"scp -v -r -p -t -- '/tmp/a dir'", Transfer(Protocol::Scp)),
        (b"/usr/bin/scp -f /etc/hosts", Transfer(Protocol::Scp)),
        (b"scp -pf -- /etc/hosts", Transfer(Protocol::Scp)),
        (
            b"rsync --server -vlogDtpre.iLsfxC . /tmp/x",
            Transfer(Protocol::Rsync),
        ),
        (
            b"rsync --server --sender -vlogDtpre.iLsfxC . /etc",
            Transfer(Protocol::Rsync),
        ),
        (b"/usr/lib/openssh/sftp-server", Transfer(Protocol::Sftp)),
        (b"uname -a", Ordinary),
        (b"ls -la /tmp | wc -l", Ordinary),
        (b"echo scpx rsyncd", Ordinary),
        (b"scp host:/a /b", Mentions("scp")),
        (b"scp -t /tmp; cat /etc/shadow", Mentions("scp")),
        (b"rsync --server . /x && id", Mentions("rsync")),
        (b"sh -c 'scp -f /etc/shadow'", Mentions("scp")),
        (b"cd /;rsync -a x y", Mentions("rsync")),
        (b"sftp host", Mentions("sftp")),
        (b"scp -t '/tmp/a", Mentions("scp")),
        (b"scp -t /tmp/$(id)", Mentions("scp")),
        (b"scp -t \n/tmp", Mentions("scp")),
    ] {
        assert_eq!(
            classify(command),
            expected,
            "{}",
            String::from_utf8_lossy(command)
        );
    }
}

/// What a random client does with two paths of a small target.
#[derive(Debug, Clone)]
enum Act {
    Open {
        path: u8,
        flags: u32,
    },
    /// Writes at the end of what was written, or anywhere.
    Write {
        file: prop::sample::Index,
        at: Option<u8>,
        data: Vec<u8>,
        refused: bool,
    },
    Resize {
        file: prop::sample::Index,
        size: Option<u8>,
    },
    Copy {
        from: prop::sample::Index,
        to: prop::sample::Index,
    },
    Read {
        file: prop::sample::Index,
        at: Option<u8>,
    },
    Close(prop::sample::Index),
}

fn act() -> impl Strategy<Value = Act> {
    let file = any::<prop::sample::Index>;
    prop_oneof![
        3 => (0u8..2, prop::sample::select(vec![1, 2, 3, CREATE, CREATE | 1, 0x0a, 0x2a, 0x06]))
            .prop_map(|(path, flags)| Act::Open { path, flags }),
        8 => (
            file(),
            prop::option::weighted(0.2, 0u8..40),
            proptest::collection::vec(any::<u8>(), 0..20),
            prop::bool::weighted(0.05),
        )
            .prop_map(|(file, at, data, refused)| Act::Write { file, at, data, refused }),
        2 => (file(), prop::option::weighted(0.3, 0u8..60))
            .prop_map(|(file, size)| Act::Resize { file, size }),
        1 => (file(), file()).prop_map(|(from, to)| Act::Copy { from, to }),
        6 => (file(), prop::option::weighted(0.2, 0u8..40))
            .prop_map(|(file, at)| Act::Read { file, at }),
        3 => file().prop_map(Act::Close),
    ]
}

/// An open file of the small target: its number, its path, its flags, what
/// was written and read in order, what it gave.
struct Open {
    id: u32,
    path: usize,
    flags: u32,
    written: u64,
    read: u64,
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    /// Against a small target that keeps its files: a complete digest is
    /// that of the file the target holds.
    #[test]
    fn prop_a_complete_digest_is_that_of_the_target(
        start in proptest::collection::vec(any::<u8>(), 0..30),
        acts in proptest::collection::vec(act(), 1..40),
        chunk in 1usize..50,
    ) {
        let mut disk = [start.clone(), start];
        let mut open: Vec<Open> = Vec::new();
        let mut follower = SftpFollower::new();
        let mut id = 0u32;
        for act in acts {
            id += 1;
            let which = |i: &prop::sample::Index| (!open.is_empty()).then(|| i.index(open.len()));
            let h = |o: &Open| s(&o.id.to_be_bytes());
            // What is asked, what is answered.
            let ok = |good: bool| request(STATUS, id, &[u32::from(!good).wrapping_mul(4).to_be_bytes().to_vec()]);
            let mut closed = None;
            let (ask, tell) = match act {
                Act::Open { path, flags } => {
                    let file = usize::from(path);
                    if flags & 0x10 != 0 { disk[file].clear(); }
                    let name = [b'/', b'a' + path];
                    let asked = request(OPEN, id, &[s(&name), flags.to_be_bytes().to_vec(), vec![0; 4]]);
                    // Exclusive: it exists.
                    let told = if flags & 0x20 != 0 { ok(false) } else {
                        open.push(Open { id, path: file, flags, written: 0, read: 0 });
                        request(HANDLE, id, &[s(&id.to_be_bytes())])
                    };
                    (asked, told)
                }
                Act::Write { file, at, data, refused } => {
                    let Some(i) = which(&file) else { continue };
                    let o = &mut open[i];
                    let offset = at.map_or(o.written, u64::from);
                    let good = !refused && o.flags & 2 != 0;
                    if good && !data.is_empty() {
                        let content = &mut disk[o.path];
                        let from = if o.flags & 4 != 0 { content.len() } else { usize::try_from(offset).unwrap() };
                        content.resize(content.len().max(from + data.len()), 0);
                        content[from..from + data.len()].copy_from_slice(&data);
                    }
                    o.written = offset + data.len() as u64;
                    (request(WRITE, id, &[h(o), offset.to_be_bytes().to_vec(), s(&data)]), ok(good))
                }
                Act::Resize { file, size } => {
                    let Some(i) = which(&file) else { continue };
                    let size = size.map_or(open[i].written, u64::from);
                    let good = open[i].flags & 2 != 0;
                    if good { disk[open[i].path].resize(usize::try_from(size).unwrap(), 0); }
                    (request(FSETSTAT, id, &[h(&open[i]), vec![0, 0, 0, 1], size.to_be_bytes().to_vec()]), ok(good))
                }
                Act::Copy { from, to } => {
                    let (Some(a), Some(b)) = (which(&from), which(&to)) else { continue };
                    let good = open[a].flags & 1 != 0 && open[b].flags & 2 != 0 && open[a].path != open[b].path;
                    if good { disk[open[b].path] = disk[open[a].path].clone(); }
                    (request(EXTENDED, id, &[s(b"copy-data"), h(&open[a]), vec![0; 16], h(&open[b]), vec![0; 8]]), ok(good))
                }
                Act::Read { file, at } => {
                    let Some(i) = which(&file) else { continue };
                    let o = &mut open[i];
                    let offset = at.map_or(o.read, u64::from);
                    let from = usize::try_from(offset).unwrap();
                    let told = if o.flags & 1 == 0 { ok(false) } else if from >= disk[o.path].len() {
                        request(STATUS, id, &[1u32.to_be_bytes().to_vec()])
                    } else {
                        let part = &disk[o.path][from..disk[o.path].len().min(from + 7)];
                        o.read = offset + part.len() as u64;
                        request(DATA, id, &[s(part)])
                    };
                    (request(READ, id, &[h(o), offset.to_be_bytes().to_vec(), vec![0, 0, 0, 7]]), told)
                }
                Act::Close(file) => {
                    let Some(i) = which(&file) else { continue };
                    let o = open.remove(i);
                    let asked = request(CLOSE, id, &[h(&o)]);
                    closed = Some(o.path);
                    (asked, ok(true))
                }
            };
            let mut seen = Vec::new();
            for c in ask.chunks(chunk) { follower.from_user(c, &mut seen).unwrap(); }
            for c in tell.chunks(chunk) { follower.from_target(c, &mut seen).unwrap(); }
            prop_assert!(seen.iter().all(valid));
            for r in files(seen) {
                let content = &disk[closed.unwrap()];
                if r.partial.is_none() && r.direction == Direction::Upload {
                    prop_assert_eq!(r.digest, Some((content.len() as u64, sha256::digest(content))));
                }
            }
        }
        let mut seen = Vec::new();
        follower.finish(&mut seen);
        prop_assert!(files(seen).iter().all(|r| r.direction == Direction::Download || r.partial.is_some()));
        prop_assert_eq!(follower.held(), 0);
    }

    #[test]
    fn prop_observation_does_not_depend_on_chunking(chunk in 1usize..5000) {
        let (stream, expected) = session();
        prop_assert_eq!(observe(&stream, chunk).unwrap(), expected);
    }

    /// As the fuzz target: arbitrary conversations never panic, and what is
    /// seen does not depend on the cut.
    #[test]
    fn prop_never_panics_and_notes_are_valid(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
        crate::fuzz::transfer(&data);
    }

    #[test]
    fn prop_classify_never_panics(command in proptest::collection::vec(any::<u8>(), 0..256)) {
        let _ = classify(&command);
    }
}
