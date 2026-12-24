//! The system journal names nobody (ADR-0036): a line about a person has
//! their UUID, and neither their name nor the address they came from, which
//! are in the audit chain, by reference. Read in the sources, so that a new
//! line cannot forget it.

#![allow(clippy::unwrap_used, reason = "test helpers")]

use std::path::{Path, PathBuf};

/// Every Rust source under `dir`.
fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The arguments of the macro call that starts `text`, split at their
/// commas, the strings emptied.
fn arguments(text: &str) -> Vec<String> {
    let (mut out, mut depth, mut quoted) = (vec![String::new()], 0u32, false);
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if quoted {
            match c {
                '\\' => {
                    chars.next();
                }
                '"' => quoted = false,
                _ => {}
            }
            continue;
        }
        match c {
            '"' => quoted = true,
            ')' | ']' | '}' if depth == 0 => break,
            ')' | ']' | '}' => depth -= 1,
            '(' | '[' | '{' => depth += 1,
            ',' if depth == 0 => {
                out.push(String::new());
                continue;
            }
            _ => {}
        }
        out.last_mut().unwrap().push(c);
    }
    out.iter().map(|a| a.trim().to_owned()).collect()
}

/// The arguments of `line` that name someone, or say where from.
fn telling(line: &[String]) -> Vec<&String> {
    let key = |a: &str| a.split('=').next().unwrap_or("").trim().to_owned();
    let about = |k: &str| line.iter().any(|a| key(a) == k);
    line.iter()
        .filter(|a| match key(a).trim_start_matches(['%', '?']) {
            "display_name" | "principal" | "kerberos" | "dn" | "login" | "email" => {
                // `login` is also a listener, never of a person.
                !(key(a) == "login" && about("tunnel"))
            }
            // Of a thing, unless the line is about a person.
            "name" | "account_name" => about("user"),
            // Known to be someone: the address of a stranger stays, to tell
            // who is throttled.
            "client_addr" => (about("user") || about("login_session")) && !a.contains("is_none()"),
            _ => false,
        })
        .collect()
}

#[test]
fn no_line_names_a_person() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    for dir in ["src", "../ostena-cli/src", "../ostena-vault/src"] {
        sources(&root.join(dir), &mut files);
    }
    let mut lines = 0;
    let mut found = Vec::new();
    for file in &files {
        let text = std::fs::read_to_string(file).unwrap();
        for level in ["trace", "debug", "info", "warn", "error"] {
            for (at, start) in text.match_indices(&format!("tracing::{level}!(")) {
                lines += 1;
                let line = arguments(&text[at + start.len()..]);
                for argument in telling(&line) {
                    let number = text[..at].matches('\n').count() + 1;
                    found.push(format!("{}:{number}: {argument}", file.display()));
                }
            }
        }
    }
    assert!(lines > 300, "only {lines} lines read");
    assert!(found.is_empty(), "{found:#?}");
}

#[test]
fn a_name_is_found() {
    let told = |text: &str| telling(&arguments(text)).len();
    assert_eq!(told(r#"event = "a", user = %id, name, "x, name");"#), 1);
    assert_eq!(
        told(r#"event = "a", user = %id, "nom ({}), dn", f(a, b));"#),
        0
    );
    assert_eq!(
        told(r#"event = "a", login_session = %s, client_addr = %p)"#),
        1
    );
    assert_eq!(told(r#"event = "a", client_addr = %p)"#), 0);
    assert_eq!(told(r#"event = "a", resource = %id, name)"#), 0);
    assert_eq!(told(r"dn = %entry.dn)"), 1);
}
