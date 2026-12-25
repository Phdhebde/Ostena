use std::collections::BTreeSet;
use std::fmt::Write as _;

use proptest::prelude::*;

use super::*;

fn cast(events: &[&str]) -> String {
    let mut file = String::from("{\"version\":2,\"width\":80,\"height\":24,\"timestamp\":1}\n");
    for (i, text) in events.iter().enumerate() {
        let text = serde_json::to_string(text).unwrap();
        writeln!(file, "[{i}.500000,\"o\",{text}]").unwrap();
    }
    file
}

fn shown(events: &[&str]) -> Vec<String> {
    passages(Source::Terminal, cast(events).as_bytes())
        .into_iter()
        .flat_map(|p| p.lines)
        .map(|l| l.text)
        .collect()
}

fn passages(source: Source, file: &[u8]) -> Vec<Passage> {
    let mut reader = Reader::at(source);
    let mut all = reader.feed(file);
    all.extend(reader.finish());
    all
}

fn words_of(text: &str) -> BTreeSet<String> {
    let text = normalise(text);
    let mut out = BTreeSet::new();
    words(&text, |w| {
        out.insert(w.to_owned());
    });
    out
}

fn query_words(query: &Query) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    query.words(|w| {
        out.insert(w.to_owned());
    });
    out
}

fn lines(texts: &[&str]) -> Vec<Line> {
    texts
        .iter()
        .map(|t| Line {
            at_us: 0,
            text: (*t).to_owned(),
        })
        .collect()
}

#[test]
fn a_command_typed_letter_by_letter_is_one_line() {
    let events = [
        "\u{1b}]0;root@fw: ~\u{7}\u{1b}[01;32mroot@fw\u{1b}[00m:~# ",
        "i",
        "p",
        "t",
        "b",
        "\u{8} \u{8}",
        "a",
        "b",
        "l",
        "e",
        "s",
        " ",
        "-",
        "F",
        "\r\n",
        "done\r\n",
    ];
    assert_eq!(shown(&events), ["root@fw:~# iptables -F", "done"]);
}

#[test]
fn corrections_within_the_line_are_followed() {
    // Left twice, a character inserted, one deleted, the end erased.
    assert_eq!(shown(&["abcd\u{1b}[2D\u{1b}[1@X\r\n"]), ["abXcd"]);
    assert_eq!(shown(&["abcd\u{1b}[3D\u{1b}[2P\r\n"]), ["ad"]);
    assert_eq!(shown(&["abcd\u{1b}[2D\u{1b}[K\r\n"]), ["ab"]);
    assert_eq!(shown(&["ab\r\u{1b}[2Ccd\r\n"]), ["abcd"]);
    assert_eq!(shown(&["abcd\u{1b}[3G\u{1b}[1X\r\n"]), ["ab d"]);
}

#[test]
fn what_was_shown_then_hidden_is_kept() {
    assert_eq!(
        shown(&["10 %\r", "20 %\r", "rm -rf /\r        \r\n"]),
        ["10 %", "20 %", "rm -rf /"]
    );
    assert_eq!(shown(&["secret\r\u{1b}[Kok\r\n"]), ["secret", "ok"]);
    assert_eq!(shown(&["one\u{1b}[2J\u{1b}[Htwo"]), ["one", "two"]);
}

#[test]
fn a_line_reads_as_it_was_written() {
    // Reordering marks, and marks of no width that would split a word.
    assert_eq!(
        shown(&["rm \u{202e}txt.elif\u{202c} pass\u{200b}wd\u{2066}\r\n"]),
        ["rm txt.elif passwd"]
    );
    let note = "{\"version\":2,\"width\":80,\"height\":24,\"timestamp\":1}\n\
                [1.000001,\"m\",\"file-write /tmp/\\u202egpj.sh\"]\n";
    let all = passages(Source::Terminal, note.as_bytes());
    assert_eq!(all[0].lines[0].text, "file-write /tmp/gpj.sh");
}

#[test]
fn a_control_string_without_end_does_not_hide_the_rest() {
    let filler = "x".repeat(5000);
    let text = shown(&["\u{1b}]0;", &filler, "\r\nvisible\r\n"]).join("\n");
    assert!(text.ends_with("visible"));
    // Its content is not shown while it lasts.
    assert_eq!(shown(&["\u{1b}Pabc\u{1b}\\seen\r\n"]), ["seen"]);
}

#[test]
fn the_command_of_an_exec_and_the_notes_are_read() {
    let file = "{\"version\":2,\"width\":80,\"height\":24,\"timestamp\":1,\
                \"command\":\"cat /etc/shadow\",\"title\":\"ostena x\",\"env\":{\"TERM\":\"a\"}}\n\
                [1.000001,\"m\",\"file-write /tmp/x\"]\n\
                [2.000000,\"r\",\"80x25\"]\n";
    let all = passages(Source::Terminal, file.as_bytes());
    assert_eq!(all.len(), 1);
    assert_eq!(
        all[0].lines,
        [
            Line {
                at_us: 0,
                text: "cat /etc/shadow".into()
            },
            Line {
                at_us: 1_000_001,
                text: "file-write /tmp/x".into()
            },
        ]
    );
}

#[test]
fn a_web_journal_gives_its_requests() {
    let file = "{\"v\":\"web-jsonl-v1\",\"ts_ms\":1796000000123,\"session\":\"s\",\"kind\":\"request\",\
                \"origin\":\"https://bmc.lan.example\",\"method\":\"GET\",\"path\":\"/ui/power\",\
                \"status\":200,\"bytes_in\":0,\"bytes_out\":1,\"duration_ms\":4}\n\
                {\"v\":\"web-jsonl-v1\",\"ts_ms\":1796000900000,\"session\":\"s\",\"kind\":\"end\",\
                \"reason\":\"closed\"}\n";
    let all = passages(Source::Web, file.as_bytes());
    assert_eq!(
        all[0].lines,
        [Line {
            at_us: 1_796_000_000_123_000,
            text: "GET https://bmc.lan.example/ui/power".into(),
        }]
    );
}

#[test]
fn a_web_recording_gives_its_requests_from_any_passage() {
    use crate::event::EndReason;
    use crate::graphics::{GraphicsWriter, Header, Profile};

    let mut file = Vec::new();
    let header = Header {
        profile: Profile::Web,
        session: [1; 16],
        started_ms: 1_796_000_000_000,
        width: 800,
        height: 600,
    };
    let mut writer = GraphicsWriter::new(&header, &mut file);
    for i in 0..100u64 {
        let line = format!(
            "{{\"v\":\"web-jsonl-v1\",\"ts_ms\":{i},\"kind\":\"request\",\
             \"origin\":\"https://a\",\"method\":\"GET\",\"path\":\"/{i}\"}}"
        );
        writer.request(i * 100, line.as_bytes(), &mut file);
        // An image holds anything, the bytes of a request included.
        let image = line.repeat(300);
        writer.image(i * 100, (800, 600), image.as_bytes(), &mut file);
    }
    writer.end(20_000, EndReason::Closed, &mut file);

    let read = |bytes: &[u8], chunk: usize| {
        let mut reader = Reader::at(Source::WebScreen);
        let mut all = Vec::new();
        for piece in bytes.chunks(chunk) {
            all.extend(reader.feed(piece));
        }
        all.extend(reader.finish());
        all
    };
    let whole = read(&file, file.len());
    let texts: Vec<_> = whole.iter().flat_map(|p| &p.lines).collect();
    assert_eq!(texts.len(), 100);
    assert_eq!(texts[42].text, "GET https://a/42");
    assert_eq!(texts[42].at_us, 42_000);
    assert_eq!(whole.len(), 4);
    for chunk in [1, 13, 4096] {
        assert_eq!(read(&file, chunk), whole);
    }
    for passage in &whole {
        let from = usize::try_from(passage.start).unwrap();
        assert_eq!(read(&file[from..], 1000)[0].lines, passage.lines);
    }
    // What is not a recording gives nothing.
    assert_eq!(read(b"\0\0\0nonsense", 3).len(), 0);
}

#[test]
fn unreadable_lines_are_skipped() {
    let long = "a".repeat(MAX_FILE_LINE);
    let file = format!(
        "nonsense\n[x,\"o\",\"a\"]\n[1.0,\"o\",\"a\"]\n{long}\n[1.000000,\"o\",\"seen\\n\"]\n"
    );
    let mut bytes = b"\xff\xfe\n".to_vec();
    bytes.extend_from_slice(file.as_bytes());
    let all = passages(Source::Terminal, &bytes);
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].lines.len(), 1);
    assert_eq!(all[0].lines[0].text, "seen");
}

#[test]
fn the_words_of_a_text() {
    assert_eq!(
        words_of("  Édité /etc/ssh/sshd_config, 10.0.0.12 --force ... "),
        [
            "0",
            "0.0",
            "0.12",
            "10",
            "10.0",
            "12",
            "edite",
            "etc",
            "etc/ssh",
            "force",
            "ssh",
            "ssh/sshd_config",
            "sshd_config",
        ]
        .map(str::to_owned)
        .into()
    );
    assert_eq!(
        normalise("E\u{301}te\u{301} \t Œuvre Straße"),
        "ete oeuvre strasse"
    );
    assert!(words_of(&"a".repeat(MAX_WORD + 1)).is_empty());
}

#[test]
fn a_query_finds_words_paths_and_phrases() {
    let text = lines(&[
        "root@fw:~# iptables -F",
        "/etc/ssh/sshd_config écrit",
        "from 10.0.0.121",
    ]);
    let find = |q: &str| Query::parse(q).unwrap().find(&text);
    assert_eq!(find("IPTABLES"), Some(0));
    assert_eq!(find("iptables -f"), Some(0));
    assert_eq!(find("\"iptables -F\""), Some(0));
    assert_eq!(find("\"-F iptables\""), None);
    assert_eq!(find("/etc/ssh"), Some(1));
    assert_eq!(find("ecrit ssh"), Some(1));
    // Never inside a longer word.
    assert_eq!(find("iptable"), None);
    assert_eq!(find("10.0.0.12"), None);
    assert_eq!(find("10.0.0.121"), Some(2));
    // All the terms.
    assert_eq!(find("iptables 10.0.0.121"), Some(0));
    assert_eq!(find("iptables absent"), None);
}

#[test]
fn queries_refused() {
    assert_eq!(Query::parse(" -- \"\" "), Err(QueryError::Empty));
    assert_eq!(Query::parse(&"a ".repeat(200)), Err(QueryError::TooLong));
    assert_eq!(Query::parse(&"a".repeat(129)), Err(QueryError::TooLong));
    let many: Vec<String> = (0..17).map(|i| format!("m{i}")).collect();
    assert_eq!(Query::parse(&many.join(" ")), Err(QueryError::TooLong));
    // An open quote goes to the end.
    assert_eq!(Query::parse("a \"b c"), Query::parse("\"b c\" a"));
}

proptest! {
    /// The same passages however the file is fed, and each one again, alone,
    /// from its start.
    #[test]
    fn a_passage_depends_on_nothing_before(
        events in proptest::collection::vec("([a-c /.\u{1b}\\[0-9;KHD]|\r|\n|\r\n){0,60}", 0..80),
        chunk in 1usize..200,
    ) {
        let events: Vec<&str> = events.iter().map(String::as_str).collect();
        let file = cast(&events);
        let whole = passages(Source::Terminal, file.as_bytes());
        let mut reader = Reader::at(Source::Terminal);
        let mut fed: Vec<Passage> = Vec::new();
        for piece in file.as_bytes().chunks(chunk) {
            fed.extend(reader.feed(piece));
        }
        fed.extend(reader.finish());
        prop_assert_eq!(&fed, &whole);
        for passage in &whole {
            let from = usize::try_from(passage.start).unwrap();
            let again = passages(Source::Terminal, &file.as_bytes()[from..]);
            prop_assert_eq!(&again[0].lines, &passage.lines);
        }
    }

    /// The index never misses what the check would accept.
    #[test]
    fn a_match_has_every_word_of_the_query(
        text in "[aAé_1 ./:-]{0,40}",
        query in "[aAé_1 ./:\"-]{1,8}",
    ) {
        if let Ok(query) = Query::parse(&query)
            && query.find(&lines(&[&text])).is_some()
        {
            prop_assert!(query_words(&query).is_subset(&words_of(&text)), "{query:?}");
        }
    }
}
