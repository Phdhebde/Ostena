//! `ostena audit verify` with the real binary, on exports generated here
//! and signed with a key generated through ostena-crypto.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers outside #[test] functions"
)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use ostena_audit::names::Memory;
use ostena_audit::{
    ActorKind, ChainId, ChainTip, Event, EventKind, ExportWriter, Head, Outcome, UnsignedHead,
    field,
};
use ostena_common::secret::SecretBytes;
use ostena_crypto::hybrid::key_file;
use ostena_crypto::p256::SigningKey;
use ostena_crypto::pki;

const T0: u64 = 1_800_000_000_000;

fn ostena(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ostena"))
        .args(args)
        .output()
        .unwrap()
}

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ostena-audit-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

enum Item {
    Record(Vec<u8>),
    Head(Head),
}

/// A chain of `n` records with a head after each record in `heads_after`;
/// writes the public key file and returns the items, the key file and the
/// heads.
struct Fixture {
    dir: PathBuf,
    chain_id: ChainId,
    items: Vec<Item>,
    heads: Vec<Head>,
    key_file: PathBuf,
}

impl Fixture {
    fn new(name: &str, n: u64, heads_after: &[u64]) -> Self {
        let dir = temp(name);
        let key = SigningKey::generate().unwrap().0;
        let key_file = dir.join("audit.pub");
        std::fs::write(&key_file, pki::encode_public_key(&key.verifying_key())).unwrap();
        let chain_id = ChainId::random().unwrap();
        let mut tip = ChainTip::empty(chain_id);
        let mut items = Vec::new();
        let mut heads: Vec<Head> = Vec::new();
        for seq in 1..=n {
            let event = Event::new(
                EventKind::AgentRevoked,
                Outcome::Success,
                ActorKind::Admin,
                "alice",
            )
            .uuid(field::AGENT_ID, [7; 16])
            .text(field::REASON, "poste perdu");
            let appended = tip.append_clear(event, T0 + seq * 1000).unwrap();
            items.push(Item::Record(appended.body));
            if heads_after.contains(&seq) {
                let head = UnsignedHead::after(
                    heads.last(),
                    chain_id,
                    tip.seq,
                    tip.hash,
                    T0 + seq * 1000 + 1,
                    3600,
                )
                .sign(&key)
                .unwrap();
                heads.push(head.clone());
                items.push(Item::Head(head));
            }
        }
        Self {
            dir,
            chain_id,
            items,
            heads,
            key_file,
        }
    }

    /// Writes the items, minus those at `skip`, as an export file.
    fn export(&self, name: &str, skip: &[usize]) -> PathBuf {
        let path = self.dir.join(name);
        let mut writer = ExportWriter::new(Vec::new(), self.chain_id, T0 + 3_600_000, 1).unwrap();
        for (i, item) in self.items.iter().enumerate() {
            if skip.contains(&i) {
                continue;
            }
            match item {
                Item::Record(body) => writer.record(body).unwrap(),
                Item::Head(head) => writer.head(head).unwrap(),
            }
        }
        std::fs::write(&path, writer.finish().unwrap()).unwrap();
        path
    }
}

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

/// `--transcripts` (ADR-0016): the transcript sealed in the export is
/// checked against the file; an altered file exits 1 with its code.
#[test]
fn transcripts_are_checked_against_their_seals() {
    let dir = temp("transcripts");
    let key = SigningKey::generate().unwrap().0;
    let key_file = dir.join("audit.pub");
    std::fs::write(&key_file, pki::encode_public_key(&key.verifying_key())).unwrap();
    let content = b"{\"version\":2}\n";
    let chain_id = ChainId::random().unwrap();
    let mut tip = ChainTip::empty(chain_id);
    let event = Event::new(
        EventKind::TranscriptSealed,
        Outcome::Success,
        ActorKind::Agent,
        "a",
    )
    .uuid(field::ACCESS_SESSION, [9; 16])
    .bytes(field::SHA256, ostena_crypto::sha256::digest(content))
    .u64(field::SIZE, content.len() as u64)
    .bool(field::COMPLETE, true);
    let appended = tip.append_clear(event, T0 + 1000).unwrap();
    let head = UnsignedHead::after(None, chain_id, tip.seq, tip.hash, T0 + 1001, 3600)
        .sign(&key)
        .unwrap();
    let mut writer = ExportWriter::new(Vec::new(), chain_id, T0 + 2000, 1).unwrap();
    writer.record(&appended.body).unwrap();
    writer.head(&head).unwrap();
    let export = dir.join("export.bin");
    std::fs::write(&export, writer.finish().unwrap()).unwrap();
    let transcripts = dir.join("transcripts");
    std::fs::create_dir_all(&transcripts).unwrap();
    let file = transcripts.join("09090909-0909-0909-0909-090909090909.cast");
    std::fs::write(&file, content).unwrap();
    let args = |t: &Path| {
        ostena(&[
            "audit",
            "verify",
            s(&export),
            "--key",
            s(&key_file),
            "--transcripts",
            s(t),
        ])
    };
    let out = args(&transcripts);
    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    assert!(
        stdout(&out).contains("Transcripts scellés : 1"),
        "{}",
        stdout(&out)
    );
    std::fs::write(&file, b"{\"version\":3}\n").unwrap();
    let out = args(&transcripts);
    assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
    assert!(stdout(&out).contains("[AUD-E018]"), "{}", stdout(&out));
    std::fs::remove_file(&file).unwrap();
    let out = args(&transcripts);
    assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
    assert!(stdout(&out).contains("[AUD-E017]"), "{}", stdout(&out));
    // Without the option, the transcripts are not looked at.
    let out = ostena(&["audit", "verify", s(&export), "--key", s(&key_file)]);
    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn intact_export_exits_0() {
    let f = Fixture::new("intact", 4, &[2, 4]);
    let export = f.export("export.bin", &[]);
    let out = ostena(&["audit", "verify", s(&export), "--key", s(&f.key_file)]);
    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    let text = stdout(&out);
    assert!(
        text.contains("Enregistrements : 4 (premier : n° 1, dernier : n° 4)"),
        "{text}"
    );
    assert!(text.contains("chaîne intacte et couverte"), "{text}");
}

#[test]
fn deleted_record_exits_1_with_its_code() {
    let f = Fixture::new("deleted", 4, &[4]);
    let export = f.export("export.bin", &[1]);
    let out = ostena(&["audit", "verify", s(&export), "--key", s(&f.key_file)]);
    assert_eq!(out.status.code(), Some(1));
    let text = stdout(&out);
    assert!(text.contains("[AUD-E006]"), "{text}");
    assert!(text.contains("CHAÎNE NON INTÈGRE"), "{text}");
}

#[test]
fn uncovered_tail_exits_2() {
    let f = Fixture::new("tail", 4, &[2]);
    let export = f.export("export.bin", &[]);
    let out = ostena(&["audit", "verify", s(&export), "--key", s(&f.key_file)]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stdout(&out).contains("[AUD-W001] 2 enregistrement(s)"));
}

#[test]
fn json_report() {
    let f = Fixture::new("json", 3, &[3]);
    let export = f.export("export.bin", &[1]);
    let out = ostena(&[
        "audit",
        "verify",
        s(&export),
        "--key",
        s(&f.key_file),
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(report["exit_code"], 1);
    assert_eq!(report["records"], 2);
    assert_eq!(report["findings"][0]["code"], "AUD-E006");
    assert_eq!(report["findings"][0]["severity"], "error");
}

#[test]
fn external_head_reveals_truncation() {
    let f = Fixture::new("external", 4, &[2, 4]);
    // Records 3 and 4 and the second head dropped: internally consistent.
    let export = f.export("export.bin", &[3, 4, 5]);
    let base = ["audit", "verify", s(&export), "--key", s(&f.key_file)];
    assert_eq!(ostena(&base).status.code(), Some(0));

    let text = f.heads[1].to_text();
    let mut args = base.to_vec();
    args.extend_from_slice(&["--head", &text]);
    let out = ostena(&args);
    assert_eq!(out.status.code(), Some(1));
    assert!(stdout(&out).contains("[AUD-E013]"), "{}", stdout(&out));

    // The same head from a file, with a trailing newline.
    let head_file = f.dir.join("head.txt");
    std::fs::write(&head_file, format!("{text}\n")).unwrap();
    let mut args = base.to_vec();
    args.extend_from_slice(&["--head", s(&head_file)]);
    assert_eq!(ostena(&args).status.code(), Some(1));
}

#[test]
fn untrusted_key_exits_1() {
    let f = Fixture::new("untrusted", 2, &[2]);
    let other = Fixture::new("untrusted-other", 1, &[]);
    let export = f.export("export.bin", &[]);
    let out = ostena(&["audit", "verify", s(&export), "--key", s(&other.key_file)]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stdout(&out).contains("[AUD-E009]"));
}

#[test]
fn usage_and_input_errors_exit_3() {
    let f = Fixture::new("usage", 1, &[1]);
    let export = f.export("export.bin", &[]);
    let missing = f.dir.join("missing.bin");
    let not_a_key = f.dir.join("not-a-key.pub");
    std::fs::write(&not_a_key, "hello").unwrap();
    for args in [
        vec!["audit", "verify", s(&export)],
        vec!["audit", "verify", "--key", s(&f.key_file)],
        vec![
            "audit",
            "verify",
            s(&export),
            "--key",
            s(&f.key_file),
            "--nope",
        ],
        vec!["audit", "verify", s(&missing), "--key", s(&f.key_file)],
        vec!["audit", "verify", s(&export), "--key", s(&missing)],
        vec!["audit", "verify", s(&export), "--key", s(&not_a_key)],
        vec![
            "audit",
            "verify",
            s(&export),
            "--key",
            s(&f.key_file),
            "--head",
            "ostena-audit-head-v1:00",
        ],
        vec![
            "audit",
            "verify",
            s(&export),
            "--key",
            s(&f.key_file),
            "--head",
            s(&missing),
        ],
    ] {
        let out = ostena(&args);
        assert_eq!(
            out.status.code(),
            Some(3),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    // Help is not an error.
    assert_eq!(
        ostena(&["audit", "verify", "--help"]).status.code(),
        Some(0)
    );
    // Elsewhere, usage errors keep clap's code.
    assert_eq!(ostena(&["ca", "--nope"]).status.code(), Some(2));
}

#[test]
fn file_that_is_not_an_export_exits_1() {
    let f = Fixture::new("not-export", 1, &[1]);
    let path = f.dir.join("random.bin");
    std::fs::write(&path, b"definitely not an export").unwrap();
    let out = ostena(&["audit", "verify", s(&path), "--key", s(&f.key_file)]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stdout(&out).contains("[AUD-E004]"));
}

/// Two epochs (ADR-0034): the export of the first one, closed, and the
/// export of the rest, anchored on its closing head.
fn two_epochs(name: &str) -> (PathBuf, PathBuf, PathBuf, Head) {
    let dir = temp(name);
    let key = SigningKey::generate().unwrap().0;
    let key_file = dir.join("audit.pub");
    std::fs::write(&key_file, pki::encode_public_key(&key.verifying_key())).unwrap();
    let chain_id = ChainId::random().unwrap();
    let mut tip = ChainTip::empty(chain_id);
    let mut last: Option<Head> = None;
    let mut time = T0;
    let mut first = ExportWriter::new(Vec::new(), chain_id, T0 + 60_000, 1).unwrap();
    let mut append = |tip: &mut ChainTip, event: Event| {
        time += 1000;
        tip.append_clear(event, time).unwrap()
    };
    let core = |kind| Event::new(kind, Outcome::Success, ActorKind::Core, "core");
    let r1 = append(&mut tip, core(EventKind::AuditChainStarted));
    first.record(&r1.body).unwrap();
    let closed = append(
        &mut tip,
        core(EventKind::AuditEpochClosed)
            .u64(field::EPOCH, 1)
            .u64(field::FIRST_SEQ, 1),
    );
    first.record(&closed.body).unwrap();
    let head = UnsignedHead::after(
        last.as_ref(),
        chain_id,
        closed.seq,
        closed.hash,
        T0 + 5000,
        60,
    )
    .sign(&key)
    .unwrap();
    first.head(&head).unwrap();
    last = Some(head.clone());
    let started = append(
        &mut tip,
        core(EventKind::AuditEpochStarted)
            .u64(field::EPOCH, 2)
            .u64(field::HEAD_NO, head.head_no())
            .bytes(field::HEAD_HASH, head.hash()),
    );
    let mut second = ExportWriter::new(Vec::new(), chain_id, T0 + 60_000, started.seq).unwrap();
    second.head(&head).unwrap();
    second.record(&started.body).unwrap();
    let next = UnsignedHead::after(
        last.as_ref(),
        chain_id,
        started.seq,
        started.hash,
        T0 + 6000,
        60,
    )
    .sign(&key)
    .unwrap();
    second.head(&next).unwrap();
    let (one, two) = (dir.join("epoch-1.ostaud"), dir.join("rest.ostaud"));
    std::fs::write(&one, first.finish().unwrap()).unwrap();
    std::fs::write(&two, second.finish().unwrap()).unwrap();
    (key_file, one, two, head)
}

#[test]
fn consecutive_epochs_are_verified_with_their_link() {
    let (key, one, two, head) = two_epochs("epochs");
    let out = ostena(&["audit", "verify", s(&one), s(&two), "--key", s(&key)]);
    let text = stdout(&out);
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(text.contains("Se termine par l'époque n° 1"), "{text}");
    assert!(text.contains("Commence l'époque n° 2"), "{text}");
    assert!(text.contains("2 export(s) qui se suivent"), "{text}");
    // Out of order: each verifies, the link does not.
    let out = ostena(&["audit", "verify", s(&two), s(&one), "--key", s(&key)]);
    let text = stdout(&out);
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(text.contains("AUD-E023"), "{text}");
    // An external head of the first epoch is checked against the first
    // export, and the JSON lists the link findings.
    let out = ostena(&[
        "audit",
        "verify",
        s(&one),
        s(&two),
        "--key",
        s(&key),
        "--head",
        &head.to_text(),
        "--json",
    ]);
    let value: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(out.status.code(), Some(0), "{value}");
    assert_eq!(value["exports"].as_array().unwrap().len(), 2);
    assert_eq!(value["exports"][0]["ends_closed"], true);
    assert_eq!(value["links"].as_array().unwrap().len(), 0);
    // The rest alone verifies too: anchored on a trusted closing head.
    let out = ostena(&["audit", "verify", s(&two), "--key", s(&key)]);
    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
}

/// The switch to the double signature (ADR-0044), with the keys written by
/// `ostena ca key new`: both public files verify the chain, and either one
/// alone does not.
#[test]
fn a_hybrid_key_takes_over_and_its_public_file_verifies() {
    let dir = temp("hybrid");
    let (key_out, public_out) = (dir.join("audit.key"), dir.join("audit-hybrid.pub"));
    let new = [
        "ca",
        "key",
        "new",
        "--hybrid",
        "--key-out",
        s(&key_out),
        "--public-out",
        s(&public_out),
    ];
    let out = ostena(&new);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&key_out).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // Never overwritten.
    let written = std::fs::read(&key_out).unwrap();
    assert!(!ostena(&new).status.success());
    assert_eq!(std::fs::read(&key_out).unwrap(), written);
    let hybrid = key_file::decode_private(&SecretBytes::from(written)).unwrap();

    let old = SigningKey::generate().unwrap().0;
    let old_public = dir.join("audit.pub");
    std::fs::write(&old_public, pki::encode_public_key(&old.verifying_key())).unwrap();
    let chain = ChainId::random().unwrap();
    let mut tip = ChainTip::empty(chain);
    let mut writer = ExportWriter::new(Vec::new(), chain, T0 + 60_000, 1).unwrap();
    let mut last: Option<Head> = None;
    for n in 1..=2_u64 {
        let event = Event::new(
            EventKind::CoreStarted,
            Outcome::Success,
            ActorKind::Core,
            "core",
        );
        let appended = tip.append_clear(event, T0 + n * 1000).unwrap();
        writer.record(&appended.body).unwrap();
        let head =
            UnsignedHead::after(last.as_ref(), chain, tip.seq, tip.hash, T0 + n * 1000, 3600);
        let head = if n == 1 {
            head.sign(&old).unwrap()
        } else {
            head.sign_hybrid(&hybrid).unwrap()
        };
        writer.head(&head).unwrap();
        last = Some(head);
    }
    let export = dir.join("audit.ostaud");
    std::fs::write(&export, writer.finish().unwrap()).unwrap();

    let verify = ["audit", "verify", s(&export)];
    let external = last.unwrap().to_text();
    let mut both = verify.to_vec();
    both.extend(["--key", s(&old_public), "--key", s(&public_out)]);
    both.extend(["--head", &external]);
    let out = ostena(&both);
    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    for alone in [&old_public, &public_out] {
        let mut one = verify.to_vec();
        one.extend(["--key", s(alone)]);
        let out = ostena(&one);
        assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A chain of the core or of the vault with its references, its export, its
/// directory of names and its key, for the commands that read them offline.
struct Named {
    export: PathBuf,
    names: PathBuf,
    key: PathBuf,
}

fn named(dir: &Path, name: &str, events: Vec<Event>) -> Named {
    let key = SigningKey::generate().unwrap().0;
    let chain = ChainId::random().unwrap();
    let (mut tip, mut memory) = (ChainTip::empty(chain), Memory::default());
    let mut writer = ExportWriter::new(Vec::new(), chain, T0 + 7_200_000, 1).unwrap();
    for (i, event) in events.into_iter().enumerate() {
        let event = memory.hide(event).unwrap();
        let appended = tip.append(event, T0 + 3_600_000 + i as u64).unwrap();
        writer.record(&appended.body).unwrap();
    }
    let head = UnsignedHead::after(None, chain, tip.seq, tip.hash, T0 + 7_200_000, 86_400);
    writer.head(&head.sign(&key).unwrap()).unwrap();
    let file = |what: &str, bytes: &[u8]| {
        let path = dir.join(format!("{name}.{what}"));
        std::fs::write(&path, bytes).unwrap();
        path
    };
    let mut names = Vec::new();
    memory.write(&mut names, chain).unwrap();
    Named {
        export: file("audit", &writer.finish().unwrap()),
        names: file("names", &names),
        key: file(
            "pub",
            pki::encode_public_key(&key.verifying_key()).as_bytes(),
        ),
    }
}

const PERSON: &str = "0a0b0c0d-0000-4000-8000-000000000001";

#[test]
fn an_export_is_read_offline_with_its_names() {
    let dir = temp("read");
    let event = |reason: &str| {
        Event::new(
            EventKind::RecordingViewed,
            Outcome::Success,
            ActorKind::User,
            PERSON,
        )
        .text(field::REASON, reason)
        .text(field::CLIENT_ADDR, "[2001:db8::7]:50123")
    };
    let f = named(
        &dir,
        "core",
        vec![event("vu avec \"Alice\""), event("seul")],
    );
    let read = |args: &[&str]| ostena(&[&["audit", "read", s(&f.export)], args].concat());

    let bare = read(&[]);
    assert_eq!(bare.status.code(), Some(0));
    let text = stdout(&bare);
    assert_eq!(text.lines().count(), 2);
    assert!(text.contains(&format!("utilisateur:{PERSON:?}")), "{text}");
    assert!(text.contains("reason=ref:") && text.contains("client_port=50123"));
    assert!(!text.contains("Alice") && !text.contains("2001:db8"));

    let text = stdout(&read(&["--names", s(&f.names)]));
    assert!(text.contains(r#"reason="vu avec \"Alice\"""#), "{text}");
    assert!(text.contains("[2001:db8::7]:50123"), "{text}");
    let json = stdout(&read(&["--names", s(&f.names), "--json"]));
    for line in json.lines() {
        serde_json::from_str::<serde_json::Value>(line).unwrap();
    }
    assert!(json.contains("Alice"));

    // One line destroyed, then the whole file: the rest reads as before.
    let all = std::fs::read_to_string(&f.names).unwrap();
    let kept: String = all
        .lines()
        .filter(|l| !l.contains("Alice"))
        .flat_map(|l| [l, "\n"])
        .collect();
    std::fs::write(&f.names, kept).unwrap();
    let text = stdout(&read(&["--names", s(&f.names)]));
    assert!(
        !text.contains("Alice") && text.contains("\"seul\""),
        "{text}"
    );
    let verified = ostena(&["audit", "verify", s(&f.export), "--key", s(&f.key)]);
    assert_eq!(verified.status.code(), Some(0), "{}", stdout(&verified));

    // Names of another chain, or no directory at all.
    let other = named(&dir, "other", vec![event("autre")]);
    for wrong in [&other.names, &f.key, &dir.join("absent")] {
        let out = read(&["--names", s(wrong)]);
        assert_eq!(out.status.code(), Some(3));
        assert_eq!(stdout(&out), "");
    }
}

/// The two journals draw their own references: the accounts are compared
/// with both directories, and said not to be compared without them.
#[test]
fn the_journals_are_reconciled_with_their_names() {
    let session = |kind, account: &str| {
        Event::new(kind, Outcome::Success, ActorKind::Agent, PERSON)
            .uuid(field::JTI, [7; 16])
            .uuid(field::AGENT_ID, [1; 16])
            .uuid(field::LOGIN_SESSION, [2; 16])
            .uuid(field::RESOURCE_ID, [3; 16])
            .text(field::PROTOCOL, "rdp")
            .text(field::ACCOUNT, account)
    };
    let journals = |name: &str, theirs: &str| {
        let dir = temp(name);
        let opened = session(EventKind::AccessSessionOpened, "adm-alice")
            .text(field::HOST, "srv1.corp")
            .u64(field::PORT, 3389)
            .text(field::CUSTODY, "vault");
        let released =
            session(EventKind::SecretReleased, theirs).text(field::DESTINATIONS, "srv1.corp:3389");
        (
            named(&dir, "core", vec![opened]),
            named(&dir, "vault", vec![released]),
        )
    };
    let reconcile = |(core, vault): &(Named, Named), names: bool| {
        let mut args = vec!["audit", "reconcile", s(&core.export), s(&vault.export)];
        args.extend(["--core-key", s(&core.key), "--vault-key", s(&vault.key)]);
        if names {
            args.extend(["--core-names", s(&core.names)]);
            args.extend(["--vault-names", s(&vault.names)]);
        }
        let out = ostena(&args);
        (out.status.code(), stdout(&out))
    };
    let same = journals("reconcile-same", "adm-alice");
    let (code, text) = reconcile(&same, true);
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("--vault-names) : 0"), "{text}");
    let (code, text) = reconcile(&same, false);
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("--vault-names) : 1"), "{text}");
    let other = journals("reconcile-other", "root");
    let (code, text) = reconcile(&other, true);
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("other_binding"), "{text}");
}
