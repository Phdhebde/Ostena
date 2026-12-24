//! Entry points for `cargo fuzz` (the `fuzz/` workspace) and for the stable
//! tests that replay their corpora.

use crate::cert;
use crate::login::parse_login;
use crate::precheck::{Role, inspect};

/// The pre-check on arbitrary peer bytes, in both roles: never panics.
pub fn precheck(data: &[u8]) {
    let _ = inspect(data, Role::Server);
    let _ = inspect(data, Role::Client);
}

/// The certificate codec on arbitrary bytes: never panics, and whatever
/// parses is canonical (written back byte for byte) and goes through the
/// policies without panicking.
///
/// # Panics
///
/// If a parsed certificate does not encode back to its input: a bug.
pub fn certificate(data: &[u8]) {
    let Ok(parsed) = cert::parse(data) else {
        return;
    };
    assert_eq!(parsed.encode(), data, "non-canonical certificate accepted");
    let authority = parsed.authority;
    let _ = parsed.verify(&[authority]);
    let _ = parsed.verify(&[]);
    for now in [0, parsed.valid_after, parsed.valid_before, u64::MAX] {
        let _ = cert::check_user(&parsed, now);
        let _ = cert::check_host(&parsed, &parsed.public, now);
        let session = crate::target_cert::Session {
            key: &parsed.public,
            account: parsed.principals.first().copied().unwrap_or_default(),
            jti: cert::parse_uuid(parsed.key_id).unwrap_or_default(),
            rights: ostena_grant::Rights::NONE,
            now,
        };
        let _ = crate::target_cert::check(data, &session);
    }
}

/// The `account@resource` parser on arbitrary bytes: never panics, and what
/// it accepts rebuilds the input.
///
/// # Panics
///
/// If an accepted name does not rebuild the input: a bug.
pub fn login(data: &[u8]) {
    let Ok(user) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(login) = parse_login(user) {
        assert_eq!(format!("{}@{}", login.account, login.resource), user);
    }
}

/// The followers of the transfers and the command classifier on arbitrary
/// bytes, taken as a conversation: the first byte says how the parts are
/// cut and which protocol speaks, then each part is a length on two bytes,
/// whose high bit is the side, and its bytes. Never panics, what is seen
/// does not depend on the cut, and each is a valid transcript note.
///
/// # Panics
///
/// If the cut changes what is seen, or a note is invalid: a bug.
pub fn transfer(data: &[u8]) {
    use crate::transfer::{Follower, Protocol, classify};
    let _ = classify(data);
    let Some((&first, stream)) = data.split_first() else {
        return;
    };
    let (protocol, command) = match first >> 6 {
        0 | 1 => (Protocol::Sftp, None),
        2 => (Protocol::Scp, Some(&b"scp -t x"[..])),
        _ => (Protocol::Scp, Some(&b"scp -f x"[..])),
    };
    let follow = |chunk: usize| {
        let mut seen = Vec::new();
        let Some(mut follower) = Follower::new(protocol, command) else {
            return (true, seen);
        };
        let mut rest = stream;
        let mut result = Ok(());
        while let Some((head, body)) = rest.split_at_checked(2) {
            let head = u16::from_be_bytes([head[0], head[1]]);
            let (part, after) = body.split_at(usize::from(head & 0x7fff).min(body.len()));
            rest = after;
            result = part.chunks(chunk.max(1)).try_for_each(|c| {
                if head & 0x8000 == 0 {
                    follower.from_user(c, &mut seen)
                } else {
                    follower.from_target(c, &mut seen)
                }
            });
            if result.is_err() {
                break;
            }
        }
        follower.finish(&mut seen);
        (result.is_ok(), seen)
    };
    let whole = follow(usize::MAX);
    assert_eq!(
        whole,
        follow(usize::from(first & 0x3f)),
        "what is seen depends on the cut"
    );
    for seen in whole.1 {
        let (kind, text) = seen.note();
        assert!(
            ostena_recorder::Event::Note { kind, text }.check().is_ok(),
            "invalid note"
        );
    }
    limited(protocol, command, first, stream);
}

/// The same conversation under a limit on the size of the files: never
/// panics, what reaches the target does not depend on the cut, and each
/// refusal is a valid note.
fn limited(protocol: crate::transfer::Protocol, command: Option<&[u8]>, first: u8, stream: &[u8]) {
    let relay = |chunk: usize| {
        let mut seen = Vec::new();
        let mut to_target = Vec::new();
        let Some(mut transfer) =
            crate::transfer::Transfer::new(protocol, command, Some(LIMIT_OF_FILES))
        else {
            return (to_target, seen);
        };
        let mut rest = stream;
        'stream: while let Some((head, body)) = rest.split_at_checked(2) {
            let head = u16::from_be_bytes([head[0], head[1]]);
            let (part, after) = body.split_at(usize::from(head & 0x7fff).min(body.len()));
            rest = after;
            for c in part.chunks(chunk.max(1)) {
                let relayed = if head & 0x8000 == 0 {
                    transfer.from_user(c, &mut seen)
                } else {
                    transfer.from_target(c, &mut seen)
                };
                let Ok(Some(relayed)) = relayed else {
                    break 'stream;
                };
                if head & 0x8000 == 0 {
                    to_target.extend(relayed);
                }
                let _ = (transfer.for_user(), transfer.notices());
                to_target.extend(transfer.for_target());
            }
        }
        (to_target, seen)
    };
    let (whole, seen) = relay(usize::MAX);
    let (cut, _) = relay(usize::from(first & 0x3f));
    // Cut finer, more may have left before an error; never something else.
    assert!(
        cut.starts_with(&whole),
        "what is relayed depends on the cut"
    );
    for seen in seen {
        let (kind, text) = seen.note();
        assert!(
            ostena_recorder::Event::Note { kind, text }.check().is_ok(),
            "invalid note"
        );
    }
}

/// The limit of [`limited`]: small, to be reached.
const LIMIT_OF_FILES: u64 = 64;
