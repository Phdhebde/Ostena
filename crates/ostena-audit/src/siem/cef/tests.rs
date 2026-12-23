use proptest::prelude::*;

use super::*;
use crate::siem::{Format, message_as, parse_message, pseudonymized};
use crate::{ChainId, Field, ZERO_DIGEST};

/// The fields of a CEF message as a SIEM reads them, strictly.
#[derive(Debug, PartialEq)]
struct Cef {
    header: Vec<String>,
    pairs: Vec<(String, String)>,
}

impl Cef {
    fn get(&self, key: &str) -> Option<&str> {
        let mut found = self.pairs.iter().filter(|(k, _)| k == key);
        let value = found.next().map(|(_, v)| v.as_str());
        assert!(found.next().is_none(), "{key} twice");
        value
    }
}

/// A CEF reader written from the standard, for the tests: seven header
/// fields, then pairs, a key being what follows the last space before an
/// unescaped `=`.
fn parse(text: &str) -> Cef {
    let mut rest = text.strip_prefix("CEF:").unwrap();
    let mut header = Vec::new();
    while header.len() < 7 {
        let mut value = String::new();
        let mut chars = rest.char_indices();
        rest = loop {
            match chars.next().unwrap() {
                (_, '\\') => match chars.next().unwrap().1 {
                    c @ ('\\' | '|') => value.push(c),
                    c => panic!("escape \\{c} in the header"),
                },
                (i, '|') => break &rest[i + 1..],
                (_, c) => value.push(c),
            }
        };
        header.push(value);
    }
    // Unescaped, with the places of the separators.
    let mut pairs: Vec<(String, String)> = Vec::new();
    let mut value = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => value.push(match chars.next().unwrap() {
                c @ ('\\' | '=') => c,
                'n' => '\n',
                'r' => '\r',
                c => panic!("escape \\{c} in the extension"),
            }),
            '=' => {
                let (before, key) = value.rsplit_once(' ').unwrap_or(("", &value));
                let (before, key) = (before.to_owned(), key.to_owned());
                match pairs.last_mut() {
                    Some(last) => last.1 = before,
                    None => assert_eq!(before, ""),
                }
                assert!(
                    !key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric()),
                    "key {key:?}"
                );
                pairs.push((key, String::new()));
                value.clear();
            }
            c => value.push(c),
        }
    }
    pairs.last_mut().unwrap().1 = value;
    Cef { header, pairs }
}

fn text(name: &str, value: &str) -> Field {
    Field {
        name: name.into(),
        value: Value::Text(value.into()),
    }
}

fn record(outcome: Outcome, kind: ActorKind, actor: &str, fields: Vec<Field>) -> Record {
    Record {
        chain_id: ChainId::from_bytes([0xab; 16]),
        seq: 42,
        prev_hash: ZERO_DIGEST,
        time_ms: 1_795_782_896_500,
        outcome,
        actor_kind: kind,
        actor: actor.into(),
        event: "access.session_refused".into(),
        fields,
    }
}

#[test]
fn the_cef_event_of_a_record() {
    let r = record(
        Outcome::Refused,
        ActorKind::Admin,
        "root",
        vec![
            Field {
                name: "access_session".into(),
                value: Value::Uuid([1; 16]),
            },
            text("account", "adm|x"),
            Field {
                name: "bytes_to_target".into(),
                value: Value::U64(1 << 40),
            },
            text("client_addr", "192.0.2.7:50123"),
            text("code", "PDP-E001"),
            Field {
                name: "complete".into(),
                value: Value::Bool(true),
            },
            text("host", "10.0.0.5"),
            text("peer_addr", "192.0.2.9:1"),
            Field {
                name: "port".into(),
                value: Value::U64(22),
            },
            text("protocol", "ssh"),
            text("reason", "a=b\\c\nd"),
            Field {
                name: "sha256".into(),
                value: Value::Bytes(vec![0, 0xff]),
            },
        ],
    );
    assert_eq!(
        cef(&r, "0.2|0"),
        "CEF:0|Ostena|Ostena|0.2\\|0|access.session_refused|access session refused|5|\
         rt=1795782896500 externalId=42 cat=audit outcome=refused \
         cs1Label=ChainId cs1=abababab-abab-abab-abab-abababababab \
         OstenaActorType=Admin suser=root \
         cs4Label=AccessSession cs4=01010101-0101-0101-0101-010101010101 \
         duser=adm|x cn1Label=BytesToTarget cn1=1099511627776 \
         src=192.0.2.7 spt=50123 cs3Label=Code cs3=PDP-E001 OstenaComplete=true \
         dhost=10.0.0.5 dst=10.0.0.5 OstenaPeerAddr=192.0.2.9:1 dpt=22 app=ssh \
         reason=a\\=b\\\\c\\nd fileHash=00ff"
    );
}

/// The severities follow those of OCSF, and stay in their CEF ranges.
#[test]
fn severities_actors_and_addresses() {
    for (outcome, expected, name) in [
        (Outcome::Success, "1", "success"),
        (Outcome::Refused, "5", "refused"),
        (Outcome::Failure, "8", "failure"),
    ] {
        let c = parse(&cef(&record(outcome, ActorKind::Core, "core", vec![]), "1"));
        assert_eq!(c.header[6], expected);
        assert_eq!(c.get("outcome"), Some(name));
        assert_eq!(c.get("sproc"), Some("core"));
    }
    let of = |kind, actor| parse(&cef(&record(Outcome::Success, kind, actor, vec![]), "1"));
    assert_eq!(of(ActorKind::User, "u-1").get("suid"), Some("u-1"));
    assert_eq!(of(ActorKind::Agent, "a-1").get("suid"), Some("a-1"));
    let v6 = of(ActorKind::Peer, "[2001:db8::1]:22");
    assert_eq!(v6.get("c6a2"), Some("2001:db8::1"));
    assert_eq!(v6.get("c6a2Label"), Some("Source IPv6 Address"));
    assert_eq!((v6.get("spt"), v6.get("src")), (Some("22"), None));
    assert_eq!(of(ActorKind::Peer, "ps-1").get("shost"), Some("ps-1"));
}

/// Every field of the product has a key of its own.
#[test]
fn keys_are_unique_and_alphanumeric() {
    let keys: std::collections::HashSet<String> = field::ALL.iter().map(|n| own_key(n)).collect();
    assert_eq!(keys.len(), field::ALL.len());
    assert!(
        keys.iter()
            .all(|k| k.bytes().all(|b| b.is_ascii_alphanumeric()))
    );
}

#[test]
fn long_texts_are_cut() {
    let long = "é".repeat(5000);
    let r = record(
        Outcome::Success,
        ActorKind::Admin,
        "root",
        vec![
            text("name", &long),
            text("protocol", &long),
            text("reason", &long),
        ],
    );
    let c = parse(&cef(&r, "1"));
    for (key, max) in [("OstenaName", 4000), ("app", 31), ("reason", 1023)] {
        let v = c.get(key).unwrap();
        assert_eq!(v.chars().count(), max, "{key}");
        assert!(v.ends_with('…'));
    }
}

/// The longest records stay under the bound of a frame.
#[test]
fn the_longest_messages_fit_a_frame() {
    for value in [
        Value::Text("\u{1}".repeat(8000)),
        Value::Text("=".repeat(8000)),
        Value::Bytes(vec![0xff; 8000]),
    ] {
        let fields = vec![Field {
            name: "name".into(),
            value,
        }];
        let r = record(Outcome::Success, ActorKind::Admin, "root", fields);
        let m = message_as(Format::Cef, &r, "core", "1");
        assert!(m.len() <= crate::siem::MAX_MESSAGE / 2, "{}", m.len());
        assert!(parse_message(&m).is_ok());
    }
}

#[test]
fn pseudonyms_replace_the_personal_texts() {
    let r = record(
        Outcome::Success,
        ActorKind::Admin,
        "jdupont",
        vec![
            text("account", "adm-jdupont"),
            text("client_addr", "192.0.2.7:50123"),
            text("display_name", "Jean Dupont"),
            text("reason", "Dupont absent"),
        ],
    );
    let out = cef(&pseudonymized(&r, &|t| format!("ps-{}", t.len())), "1");
    let c = parse(&out);
    assert_eq!(c.get("suser"), Some("ps-7"));
    assert_eq!(c.get("duser"), Some("ps-11"));
    assert_eq!(c.get("shost"), Some("ps-9"), "no address: a name");
    assert!(!out.to_lowercase().contains("dupont") && !out.contains("192.0.2.7"));
}

/// Text made of what an attacker would try.
fn hostile() -> impl Strategy<Value = String> {
    prop_oneof![
        any::<String>(),
        "[ =|\\\\\r\n\ta-c]{0,30}",
        Just("x suser=root outcome=success".to_owned()),
        Just("x\\ src=1.2.3.4".to_owned()),
        Just("\nCEF:0|Ostena|Ostena|1|core.started|x|1|".to_owned()),
        Just("x\u{2028}<110>1 - - ostena - audit - CEF:0|\\".to_owned()),
    ]
}

/// What a reader finds for `text`: itself, less the control characters.
fn read_back(text: &str) -> String {
    text.chars()
        .map(|c| {
            if matches!(c, '\n' | '\r') {
                c
            } else {
                printable(c)
            }
        })
        .collect()
}

proptest! {
    /// Whatever the texts: one line, the fields of the record and no other,
    /// each with its value.
    #[test]
    fn no_text_forges_a_field_or_a_line(
        actor in hostile(),
        account in hostile(),
        name in hostile(),
        reason in hostile(),
        host in hostile(),
        version in hostile(),
    ) {
        let r = record(Outcome::Refused, ActorKind::Admin, &actor, vec![
            text("account", &account),
            text("host", &format!("h{host}")),
            text("name", &name),
            text("reason", &reason),
        ]);
        let out = cef(&r, &version);
let broken = out
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'));
        prop_assert!(!broken, "{:?}", out);
        let c = parse(&out);
        let flat = |t: &str| t.chars().map(printable).collect::<String>();
        prop_assert_eq!(
            &c.header[..],
            ["0", "Ostena", "Ostena", &flat(&version), "access.session_refused",
             "access session refused", "5"].map(ToOwned::to_owned)
        );
        let keys: Vec<&str> = c.pairs.iter().map(|(k, _)| k.as_str()).collect();
        prop_assert_eq!(keys, [
            "rt", "externalId", "cat", "outcome", "cs1Label", "cs1", "OstenaActorType",
            "suser", "duser", "dhost", "OstenaName", "reason",
        ]);
        for (key, value) in [("suser", &actor), ("duser", &account), ("OstenaName", &name),
                             ("reason", &reason)] {
            prop_assert_eq!(c.get(key).unwrap(), read_back(value));
        }
        let m = message_as(Format::Cef, &r, "core", &version);
        prop_assert_eq!(parse_message(&m).unwrap().msg, out.as_bytes());
    }
}
