use proptest::prelude::*;

use super::*;
use crate::event::ChainTip;
use crate::record::{Outcome, ZERO_DIGEST};

const USER: [u8; 16] = [7; 16];
const USER_TEXT: &str = "07070707-0707-0707-0707-070707070707";
const OTHER: [u8; 16] = [8; 16];

fn event(kind: EventKind, actor_kind: ActorKind, actor: &str) -> Event {
    Event::new(kind, Outcome::Success, actor_kind, actor)
}

fn record(event: Event) -> Record {
    event
        .into_record(ChainId::from_bytes([1; 16]), 1, ZERO_DIGEST, 1)
        .unwrap()
}

fn personal(subject: Option<[u8; 16]>, text: &str) -> Personal {
    Personal {
        subject,
        text: text.into(),
    }
}

/// The fields that never hold a text (numbers, identifiers, hashes).
const NOT_TEXT: &[&str] = &[
    field::ACCESS_REQUEST,
    field::ACCESS_SESSION,
    field::ACCOUNT_GROUP_ID,
    field::ACCOUNT_ID,
    field::AGENT_ID,
    field::ALTERED,
    field::APPROVALS,
    field::APPROVALS_REQUIRED,
    field::AT,
    field::AUTHENTICATOR_ID,
    field::BACKUP_ID,
    field::BACKUP_TIME,
    field::BURNED,
    field::BYTES_FROM_TARGET,
    field::BYTES_TO_TARGET,
    field::CAMPAIGN_ID,
    field::CERTIFICATE_SHA256,
    field::CHECKOUT,
    field::CLEAN,
    field::CLIENT_PORT,
    field::CLOSED_TUNNELS,
    field::COMMAND_HMAC,
    field::QUERY_HMAC,
    field::PASSAGES,
    field::COMPILE_MICROS,
    field::COMPLETE,
    field::CONFIRMED,
    field::CRYPTO_ERASED,
    field::DEADLINE_AT,
    field::DEPARTURES,
    field::DEPARTURES_LIMIT,
    field::DEVICE_REQUEST,
    field::DURATION_MS,
    field::DURATION_SECS,
    field::EMERGENCY_ACCESS,
    field::EMERGENCY_SECS,
    field::ENCRYPTED,
    field::ENROLLMENT_ID,
    field::ENVELOPE_SHA256,
    field::EPOCH,
    field::EVENTS,
    field::FINAL,
    field::SEGMENT,
    field::EXPIRED,
    field::EXPIRES_AT,
    field::FAILURES,
    field::FEDERATION_CLIENT,
    field::FIRST_MS,
    field::FIRST_SEQ,
    field::GRANT_SET_SHA256,
    field::GRANT_SET_VERSION,
    field::GROUP_ID,
    field::HEAD_COUNT,
    field::HEAD_HASH,
    field::HEAD_NO,
    field::HEARTBEAT_SECS,
    field::IMMUTABLE,
    field::INVALID_UTF8,
    field::JTI,
    field::KEEP_UNANSWERED,
    field::KEPT,
    field::LAST_MS,
    field::LAST_SEQ,
    field::LENGTH,
    field::LOCKED_UNTIL,
    field::LOGIN_SESSION,
    field::LOST_COUNT,
    field::MAX_FILE_MIB,
    field::MAX_SESSION_SECS,
    field::NAMES,
    field::NAME_HMAC,
    field::NETWORK_ID,
    field::NEXT_VERSION,
    field::NOTICES,
    field::NOTIFIED_AGENTS,
    field::NOT_AFTER,
    field::OUTPUT_BYTES,
    field::P256_PUBLIC,
    field::HYBRID_PUBLIC[0],
    field::HYBRID_PUBLIC[1],
    field::HYBRID_PUBLIC[2],
    field::HYBRID_PUBLIC[3],
    field::HYBRID_PUBLIC[4],
    field::HYBRID_PUBLIC[5],
    field::HYBRID_PUBLIC[6],
    field::HYBRID_PUBLIC[7],
    field::PDP_VERSION,
    field::PEER_ID,
    field::PKCE_REQUIRED,
    field::PEER_PORT,
    field::POLICY_VERSION,
    field::PORT,
    field::PREVIOUS_VERSION,
    field::PURGED_ACCESS_REQUESTS,
    field::PURGED_BEFORE,
    field::PURGED_EMERGENCIES,
    field::PURGED_GRANTS,
    field::PURGED_HISTORY,
    field::PURGED_LOGIN_SESSIONS,
    field::PURGED_REVIEWS,
    field::PURGED_SESSIONS,
    field::RDP_PORT,
    field::REASON_HMAC,
    field::REDIRECTED_TO_DECLARED,
    field::REFUSED,
    field::RELEASED,
    field::RESOURCE_ID,
    field::RESTART,
    field::RESTRICTED_BY,
    field::RESULTS,
    field::RETENTION_DAYS,
    field::REVIEWED_RIGHTS,
    field::REVIEW_DUE_AT,
    field::REVOKED_SESSIONS,
    field::RIGHTS,
    field::RIGHT_ID,
    field::RULES,
    field::RULE_ID,
    field::SCHEDULE_ID,
    field::SCHEMA_VERSION,
    field::SHA256,
    field::SHARES,
    field::SHARES_GIVEN,
    field::SHEETS,
    field::SHEET_ID,
    field::SHEET_VERSION,
    field::SIZE,
    field::SPARED,
    field::SSH_HOST_SHA256,
    field::STAMPED_AT,
    field::SUPERVISED,
    field::TARGET_ENDS_SESSIONS,
    field::ISOLATED,
    field::ON_REQUEST,
    field::TARGET_ZONE,
    field::TERM,
    field::THRESHOLD,
    field::TICKET_HMAC,
    field::TICKET_LENGTH,
    field::TICKET_REQUIRED,
    field::TIMELINE,
    field::TTL_SECS,
    field::UNDECIDED,
    field::USERS_CREATED,
    field::USERS_DISABLED,
    field::USERS_SEEN,
    field::USERS_UPDATED,
    field::USER_GROUP_ID,
    field::USER_ID,
    field::VALID_FROM,
    field::VALID_UNTIL,
    field::VAULT_ID,
    field::VERSIONS,
    field::VNC_CERTIFICATE_SHA256,
    field::VNC_PORT,
    field::WAS_OPEN,
    field::WEB_TLS12,
    field::WHEN_IDLE,
    field::WINDOW_UNTIL,
    field::WITHDRAWN,
];

/// Every field of the crate is either harmless, or known as personal: a
/// new one fails here until someone decided.
#[test]
fn every_field_has_a_class() {
    let lists = [PLAIN, PERSONAL, ADDRESSES, NOT_TEXT];
    let undecided: Vec<&str> = field::ALL
        .iter()
        .copied()
        .filter(|name| lists.iter().filter(|l| l.contains(name)).count() != 1)
        .collect();
    assert!(
        undecided.is_empty(),
        "say in names.rs whether these fields identify a person (ADR-0036): {undecided:?}"
    );
    for (_, name) in HARMLESS {
        assert!(!PLAIN.contains(name), "{name} is harmless everywhere");
    }
}

/// Whatever the event, whoever writes it, with whatever text in whatever
/// field: no record holds a personal text, and nothing else is hidden.
#[test]
fn no_event_can_hold_a_name() {
    const NAME: &str = "corp/jean.dupont";
    let chain = ChainId::from_bytes([1; 16]);
    let mut names = Memory::default();
    let unknown = ["a_field_of_tomorrow"];
    for kind in EventKind::ALL {
        for actor in ActorKind::ALL {
            for name in field::ALL.iter().chain(&unknown) {
                let clear = event(*kind, actor, NAME).text(name, NAME);
                let mut tip = ChainTip::empty(chain);
                let written = tip.append(clear.clone(), 1);
                let plain = class(kind.name(), name) == Class::Plain;
                assert_eq!(
                    written.is_ok(),
                    plain && !hides_actor(actor),
                    "{} {name} {actor:?}",
                    kind.name()
                );
                let hidden = names.hide(clear).unwrap();
                let body = tip.append(hidden, 1);
                let body = match body {
                    Ok(appended) => appended.body,
                    Err(_) => {
                        tip.append(names.hide(event(*kind, actor, NAME)).unwrap(), 1)
                            .unwrap()
                            .body
                    }
                };
                let record = Record::decode(&body).unwrap();
                for f in &record.fields {
                    let clear = f.value == Value::Text(NAME.into());
                    assert_eq!(clear, plain, "{} {name}", kind.name());
                }
                if hides_actor(actor) {
                    assert!(actor_reference(&record.actor).is_some());
                }
            }
        }
    }
}

#[test]
fn a_reference_is_bound_to_its_text_its_person_and_its_salt() {
    let open = |salt: u8, p: Personal| Opening::new([salt; 32], p);
    let mut salt = [3; 32];
    salt[0] = 4;
    let of = |p| Opening::new(salt, p).unwrap().reference().unwrap();
    let base = of(personal(Some(USER), "alice"));
    assert_eq!(base, of(personal(Some(USER), "alice")));
    assert_ne!(base, of(personal(Some(OTHER), "alice")));
    assert_ne!(base, of(personal(None, "alice")));
    assert_ne!(base, of(personal(Some(USER), "alicf")));
    // No person is not the person of UUID zero.
    assert_ne!(of(personal(None, "a")), of(personal(Some([0; 16]), "a")));
    salt[1] = 9;
    let other = Opening::new(salt, personal(Some(USER), "alice")).unwrap();
    assert_ne!(base, other.reference().unwrap());
    // A salt of identical bytes was never drawn.
    assert!(open(0, personal(None, "a")).unwrap().reference().is_err());
    assert!(open(1, personal(None, "a\nb")).is_err());
    assert!(open(1, personal(None, &"a".repeat(MAX_TEXT_LEN + 1))).is_err());
    assert!(!format!("{other:?}").contains("alice"));
}

#[test]
fn a_text_goes_with_its_person() {
    let subject = |e: Event, text: &str| {
        e.personal_texts()
            .into_iter()
            .find(|p| p.text == text)
            .unwrap()
            .subject
    };
    // Said of the person by an administrator, who is nobody of the core.
    let e = event(EventKind::UserDisabled, ActorKind::Admin, "peer:root")
        .uuid(field::USER_ID, USER)
        .text(field::NAME, "alice")
        .text(field::REASON, "départ");
    assert_eq!(subject(e.clone(), "alice"), Some(USER));
    assert_eq!(subject(e.clone(), "départ"), Some(USER));
    assert_eq!(subject(e, "peer:root"), None);
    // Done by a person to another: their address stays theirs.
    let e = event(EventKind::LoginSessionRevoked, ActorKind::User, USER_TEXT)
        .uuid(field::USER_ID, OTHER)
        .text(field::REASON, "motif")
        .text(field::CLIENT_ADDR, "192.0.2.7:4242");
    assert_eq!(subject(e.clone(), "motif"), Some(OTHER));
    assert_eq!(subject(e, "192.0.2.7"), Some(USER));
    // Someone who knocks at an account.
    let e = event(EventKind::LoginRefused, ActorKind::Peer, "192.0.2.9").uuid(field::USER_ID, USER);
    assert_eq!(subject(e, "192.0.2.9"), Some(USER));
}

#[test]
fn a_directory_is_read_strictly_and_loses_a_line_alone() {
    let mut names = Memory::default();
    let chain = ChainId::from_bytes([1; 16]);
    let of = |id, name: &str| {
        event(EventKind::UserCreated, ActorKind::Core, "core")
            .uuid(field::USER_ID, id)
            .text(field::NAME, name)
    };
    let alice = record(names.hide(of(USER, "alice de la tour")).unwrap());
    let bob = record(names.hide(of(OTHER, "bob")).unwrap());
    let mut file = Vec::new();
    names.write(&mut file, chain).unwrap();
    let text = String::from_utf8(file).unwrap();
    let directory = Directory::read(text.as_bytes()).unwrap();
    assert_eq!((directory.chain(), directory.len()), (chain, 2));
    let name = |r: &Record, d: &Directory| {
        resolved(r, &|x| d.text(x))
            .field(field::NAME)
            .cloned()
            .unwrap()
    };
    assert_eq!(
        name(&alice, &directory),
        Value::Text("alice de la tour".into())
    );
    // What `grep -v <uuid>` leaves: the other names, still proved.
    let erased: String = text
        .lines()
        .filter(|l| !l.contains(USER_TEXT))
        .flat_map(|l| [l, "\n"])
        .collect();
    let directory = Directory::read(erased.as_bytes()).unwrap();
    assert!(matches!(name(&alice, &directory), Value::Bytes(_)));
    assert_eq!(name(&bob, &directory), Value::Text("bob".into()));
    // A name changed by hand opens nothing.
    let forged = Directory::read(text.replace("bob", "eve").as_bytes()).unwrap();
    assert!(matches!(name(&bob, &forged), Value::Bytes(_)));

    let salt = "0a".repeat(32);
    let head = format!("{DIRECTORY_HEADER} {chain}\n");
    let refused = |text: String, line| {
        let e = Directory::read(text.as_bytes()).unwrap_err();
        assert!(
            matches!(e, AuditError::MalformedNames { line: l, .. } if l == line),
            "{e}"
        );
        assert_eq!(e.code(), "AUD-E028");
    };
    refused(String::new(), 1);
    refused("ostena-audit-names-v2 x\n".into(), 1);
    refused(format!("{head}{salt} - sans fin"), 2);
    refused(format!("{head}{salt} -\n"), 2);
    refused(format!("{head}{salt} {USER_TEXT}0 a\n"), 2);
    refused(format!("{head}{} - a\n", "0A".repeat(32)), 2);
    refused(format!("{head}{salt} - a\u{7}\n"), 2);
    refused(format!("{head}{salt} - {}\n", "a".repeat(2000)), 2);
}

fn texts() -> impl Strategy<Value = String> {
    prop_oneof![
        "[^\\p{Cc}]{0,40}",
        any::<SocketAddr>().prop_map(|a| a.to_string()),
        any::<std::net::IpAddr>().prop_map(|a| a.to_string()),
    ]
}

fn events() -> impl Strategy<Value = Event> {
    (
        prop::sample::select(EventKind::ALL.to_vec()),
        prop::sample::select(ActorKind::ALL.to_vec()),
        prop_oneof!["[^\\p{Cc}]{0,20}", Just(USER_TEXT.to_owned())],
        prop::option::of(any::<[u8; 16]>()),
        prop::collection::btree_map(
            prop::sample::select(
                [PLAIN, PERSONAL, ADDRESSES]
                    .concat()
                    .into_iter()
                    .collect::<Vec<_>>(),
            ),
            texts(),
            0..8,
        ),
    )
        .prop_map(|(kind, actor_kind, actor, user, fields)| {
            let mut e = event(kind, actor_kind, &actor);
            if let Some(user) = user {
                e = e.uuid(field::USER_ID, user);
            }
            fields
                .into_iter()
                .fold(e, |e, (name, text)| e.text(name, text))
        })
}

proptest! {
    /// Hidden, written, read, then opened with the directory: the event is
    /// back. Without it, the record says nothing and changes nothing.
    #[test]
    fn a_record_resolves_to_its_event(e in events()) {
        let mut names = Memory::default();
        let clear = record(e.clone());
        let hidden = names.hide(e).unwrap();
        prop_assert!(!hidden.is_clear());
        let written = Record::decode(&record(hidden).encode().unwrap()).unwrap();
        let mut file = Vec::new();
        names.write(&mut file, written.chain_id).unwrap();
        let directory = Directory::read(&file[..]).unwrap();
        prop_assert_eq!(resolved(&written, &|d| directory.text(d)), clear);
        prop_assert_eq!(resolved(&written, &|_| None), written);
    }

    /// The same text about the same person keeps its reference; another
    /// person, or another draw, does not.
    #[test]
    fn references_correlate_and_do_not_leak(text in "[^\\p{Cc}]{1,40}") {
        let mut names = Memory::default();
        let mut of = |id| {
            let e = event(EventKind::UserCreated, ActorKind::Core, "core")
                .uuid(field::USER_ID, id)
                .text(field::NAME, text.clone());
            record(names.hide(e).unwrap()).field(field::NAME).cloned()
        };
        let first = of(USER);
        prop_assert_eq!(&of(USER), &first);
        prop_assert_ne!(&of(OTHER), &first);
        names = Memory::default();
        let e = event(EventKind::UserCreated, ActorKind::Core, "core")
            .uuid(field::USER_ID, USER)
            .text(field::NAME, text.clone());
        prop_assert_ne!(&record(names.hide(e).unwrap()).field(field::NAME).cloned(), &first);
    }

    #[test]
    fn a_directory_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..300)) {
        crate::fuzz::names(&bytes);
    }
}

/// Who administers from the portal is an identifier already: it stays in
/// the chain, and their texts go with them.
#[test]
fn an_administrator_of_the_portal_is_an_identifier() {
    let id = "0a0b0c0d-0000-4000-8000-000000000001";
    let event = Event::new(
        EventKind::UserErased,
        Outcome::Success,
        ActorKind::Admin,
        format!("user:{id}"),
    );
    assert!(!event.is_clear());
    let texts = event
        .clone()
        .text(field::REASON, "because")
        .personal_texts();
    assert_eq!(texts.first().unwrap().subject, parse_uuid(id));
    for actor in ["user:root", "peer:root", "uid:0"] {
        let event = Event::new(
            EventKind::UserErased,
            Outcome::Success,
            ActorKind::Admin,
            actor,
        );
        assert!(event.is_clear(), "{actor}");
    }
}

/// Who holds an export and every name of the site, but not the salts, ties
/// no reference to a name; who forges a directory opens none (test grid of
/// M4, D9).
#[test]
fn a_known_list_of_names_opens_nothing_and_a_forged_directory_neither() {
    let of = |id, name: &str| {
        event(EventKind::UserCreated, ActorKind::Core, "core")
            .uuid(field::USER_ID, id)
            .text(field::NAME, name)
    };
    let chain = ChainId::from_bytes([1; 16]);
    let write = |names: &Memory| {
        let mut file = Vec::new();
        names.write(&mut file, chain).unwrap();
        String::from_utf8(file).unwrap()
    };
    let mut names = Memory::default();
    let alice = record(names.hide(of(USER, "alice")).unwrap());
    let bob = record(names.hide(of(OTHER, "bob")).unwrap());
    let opened = |directory: &str| {
        let directory = Directory::read(directory.as_bytes()).unwrap();
        [&alice, &bob]
            .iter()
            .flat_map(|r| named(r, &|x| directory.text(x)))
            .filter(|n| n.text.is_some())
            .count()
    };
    let text = write(&names);
    assert_eq!(opened(&text), 2);
    // The right names of the right people, drawn again: other salts.
    for _ in 0..100 {
        let mut guess = Memory::default();
        guess.hide(of(USER, "alice")).unwrap();
        guess.hide(of(OTHER, "bob")).unwrap();
        assert_eq!(opened(&write(&guess)), 0);
    }
    // The two names exchanged, then the two people: nobody becomes the
    // other.
    let exchange = |a: &str, b: &str| text.replace(a, "\0").replace(b, a).replace('\0', b);
    assert_eq!(opened(&exchange(" alice\n", " bob\n")), 0);
    let (user, other) = (
        ChainId::from_bytes(USER).to_string(),
        ChainId::from_bytes(OTHER).to_string(),
    );
    assert_eq!(opened(&exchange(&user, &other)), 0);
}
