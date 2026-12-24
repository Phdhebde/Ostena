//! Formats of the ticket numbers of the access requests (ADR-0039):
//! `core.approval.ticket_formats`.
//!
//! A format is written by the administrator; the numbers it checks are typed
//! by users. The language is closed and small, on purpose: no alternation
//! (several formats are listed instead), no group, no unbounded repetition.
//!
//! | Written | Stands for |
//! |---|---|
//! | `#` | one digit |
//! | `@` | one ASCII letter |
//! | `*` | one ASCII letter or digit |
//! | `#{4}`, `#{1,8}` | the same, four times, one to eight times |
//! | a letter, a digit, `-`, `_`, `.`, `:`, `/` | itself |
//!
//! `INC#{7}` accepts `INC0012345`; `CHG-#{1,8}` accepts `CHG-42`. The whole
//! number must match, letters keep their case.
//!
//! The check follows every reading of the format at once, one bit per
//! position (at most [`MAX_TICKET`] of them): its cost is bounded by the
//! length of the number times that of the format, whatever they hold. There
//! is no backtracking to exploit.

use serde::Deserialize;

/// Longest ticket number, and the most characters a format may accept.
pub const MAX_TICKET: usize = 64;
/// Longest format as written, bytes.
pub const MAX_FORMAT_TEXT: usize = 64;
/// Most formats of a configuration.
pub const MAX_FORMATS: usize = 8;

/// Why a format is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FormatError {
    /// Empty, or beyond [`MAX_FORMAT_TEXT`].
    #[error("de 1 à 64 octets attendus")]
    Length,
    /// A character with no meaning.
    #[error("caractère inattendu (lettres, chiffres, « - _ . : / », « # @ * », « {{n}} »)")]
    Character,
    /// A repetition that is not `{n}` or `{m,n}`, with 1 ≤ m ≤ n ≤ 64, right
    /// after `#`, `@` or `*`.
    #[error("répétition « {{n}} » ou « {{m,n}} » attendue après « # », « @ » ou « * », de 1 à 64")]
    Repetition,
    /// It accepts numbers longer than [`MAX_TICKET`].
    #[error("numéros de plus de 64 caractères")]
    TooLong,
    /// Without `#`, `@` nor `*`: the same number for every request.
    #[error("un « # », « @ » ou « * » au moins : sinon un seul numéro convient")]
    Constant,
}

/// What one character may be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    Literal(u8),
    Digit,
    Letter,
    LetterOrDigit,
}

impl Class {
    const fn accepts(self, b: u8) -> bool {
        match self {
            Self::Literal(l) => l == b,
            Self::Digit => b.is_ascii_digit(),
            Self::Letter => b.is_ascii_alphabetic(),
            Self::LetterOrDigit => b.is_ascii_alphanumeric(),
        }
    }
}

/// A checked format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TicketFormat {
    text: String,
    /// One entry per character, at most [`MAX_TICKET`]: what it may be, and
    /// whether it may be missing.
    steps: Vec<(Class, bool)>,
}

/// Whether `b` may be part of a ticket number.
const fn is_ticket_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'/')
}

/// The shape of any ticket number, whatever the formats: 1 to
/// [`MAX_TICKET`] ASCII letters, digits and `- _ . : /`.
pub fn is_ticket(s: &str) -> bool {
    (1..=MAX_TICKET).contains(&s.len()) && s.bytes().all(is_ticket_byte)
}

/// A bound of a repetition: one or two digits, 1 to 64.
fn bound(text: &str) -> Option<usize> {
    if !(1..=2).contains(&text.len()) || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok().filter(|n| (1..=MAX_TICKET).contains(n))
}

/// The repetition at the start of `rest`, after its `{`: its bounds and
/// what follows its `}`.
fn repetition(rest: &str) -> Option<(usize, usize, &str)> {
    let (inside, after) = rest.split_once('}')?;
    let (min, max) = match inside.split_once(',') {
        Some((min, max)) => (bound(min)?, bound(max)?),
        None => (bound(inside)?, bound(inside)?),
    };
    (min <= max).then_some((min, max, after))
}

impl TicketFormat {
    /// Checks the format `text`.
    ///
    /// # Errors
    ///
    /// [`FormatError`].
    pub fn parse(text: &str) -> Result<Self, FormatError> {
        if text.is_empty() || text.len() > MAX_FORMAT_TEXT {
            return Err(FormatError::Length);
        }
        let mut steps = Vec::new();
        let mut varies = false;
        let mut rest = text;
        while let Some(c) = rest.chars().next() {
            rest = &rest[c.len_utf8()..];
            let class = match c {
                '#' => Class::Digit,
                '@' => Class::Letter,
                '*' => Class::LetterOrDigit,
                '{' | '}' => return Err(FormatError::Repetition),
                _ => match u8::try_from(c) {
                    Ok(b) if is_ticket_byte(b) => Class::Literal(b),
                    _ => return Err(FormatError::Character),
                },
            };
            let (mut min, mut max) = (1, 1);
            if !matches!(class, Class::Literal(_)) {
                varies = true;
                if let Some(inside) = rest.strip_prefix('{') {
                    (min, max, rest) = repetition(inside).ok_or(FormatError::Repetition)?;
                }
            }
            if steps.len() + max > MAX_TICKET {
                return Err(FormatError::TooLong);
            }
            steps.extend((0..max).map(|i| (class, i >= min)));
        }
        if !varies {
            return Err(FormatError::Constant);
        }
        Ok(Self {
            text: text.to_owned(),
            steps,
        })
    }

    /// The format as written.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The positions reachable from `at` by leaving out what may be missing.
    fn skip(&self, mut at: u128) -> u128 {
        for (i, (_, optional)) in self.steps.iter().enumerate() {
            if *optional && at & (1 << i) != 0 {
                at |= 1 << (i + 1);
            }
        }
        at
    }

    /// Whether the whole of `ticket` follows the format.
    pub fn accepts(&self, ticket: &str) -> bool {
        if !is_ticket(ticket) {
            return false;
        }
        // Bit i: the characters read so far may be the first i steps.
        let mut at = self.skip(1);
        for b in ticket.bytes() {
            let mut next = 0;
            for (i, (class, _)) in self.steps.iter().enumerate() {
                if at & (1 << i) != 0 && class.accepts(b) {
                    next |= 1 << (i + 1);
                }
            }
            if next == 0 {
                return false;
            }
            at = self.skip(next);
        }
        at & (1 << self.steps.len()) != 0
    }
}

/// Checks the formats of a configuration, [`MAX_FORMATS`] at most (checked
/// by its bounds).
///
/// # Errors
///
/// The first format refused, and why.
pub fn parse_all(texts: &[String]) -> Result<Vec<TicketFormat>, (String, FormatError)> {
    texts
        .iter()
        .map(|t| TicketFormat::parse(t).map_err(|e| (t.clone(), e)))
        .collect()
}

/// Largest answer of a ticket system, bytes.
pub const MAX_ANSWER: usize = 4 * 1024;

/// The answer as received.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    id: String,
    valid: bool,
}

/// Reads the answer to the question `id`: `{"id":"…","valid":true|false}`,
/// nothing else, of [`MAX_ANSWER`] bytes at most. `None` for anything else,
/// an answer to another question included.
pub fn parse_answer(body: &[u8], id: &str) -> Option<bool> {
    // An object: serde would also read the fields from an array.
    if body.len() > MAX_ANSWER || body.trim_ascii_start().first() != Some(&b'{') {
        return None;
    }
    let answer: Answer = serde_json::from_slice(body).ok()?;
    (answer.id == id).then_some(answer.valid)
}

/// Fuzz target of the answer: only the two exact answers are read, whatever
/// surrounds them.
///
/// # Panics
///
/// When the parser breaks this: what the fuzzer looks for.
pub fn fuzz_answer(data: &[u8]) {
    let id = "0b8f4c1e-7a52-4d0e-9f3b-2c6d1a9e8f70";
    if let Some(valid) = parse_answer(data, id) {
        assert!(data.len() <= MAX_ANSWER);
        let read: serde_json::Value = serde_json::from_slice(data).unwrap_or_default();
        assert_eq!(read, serde_json::json!({ "id": id, "valid": valid }));
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn accepts(format: &str, ticket: &str) -> bool {
        TicketFormat::parse(format).unwrap().accepts(ticket)
    }

    #[test]
    fn numbers_follow_their_format() {
        for (format, good, bad) in [
            (
                "INC#{7}",
                &["INC0012345"][..],
                &[
                    "INC001234",
                    "INC00123456",
                    "inc0012345",
                    "INC001234A",
                    " INC0012345",
                    "INC0012345\n",
                    "INC٠٠١٢٣٤٥",
                    "",
                ][..],
            ),
            (
                "CHG-#{1,3}",
                &["CHG-1", "CHG-42", "CHG-999"],
                &["CHG-", "CHG-1234", "CHG1", "XCHG-1", "CHG-1-"],
            ),
            ("@@#", &["ab1", "ZZ9"], &["a11", "é91", "ab"]),
            ("*{2,3}", &["a1", "1a1"], &["a", "a-1", "a1b2"]),
            (
                "@{1,4}/#{1,3}/#",
                &["OPS/12/3", "a/1/2"],
                &["OPS/12", "OPS//3", "OPSOP/1/2"],
            ),
            // Several readings of the same number.
            ("#{1,3}#{2}#", &["1234", "123456"], &["123", "1234567"]),
            ("*{1,3}A*", &["AAA", "xAAA9", "1A2"], &["AA", "xyzB1"]),
        ] {
            for t in good {
                assert!(accepts(format, t), "{format} {t}");
            }
            for t in bad {
                assert!(!accepts(format, t), "{format} {t}");
            }
        }
    }

    #[test]
    fn bad_formats_are_refused() {
        for (format, error) in [
            ("", FormatError::Length),
            (&"#".repeat(65), FormatError::Length),
            ("INC ###", FormatError::Character),
            ("INC(#)", FormatError::Character),
            ("INC#+", FormatError::Character),
            ("INC|#", FormatError::Character),
            ("INC\\#", FormatError::Character),
            ("INCé#", FormatError::Character),
            ("INC\n#", FormatError::Character),
            ("INC{3}#", FormatError::Repetition),
            ("#{0}", FormatError::Repetition),
            ("#{0,3}", FormatError::Repetition),
            ("#{3,2}", FormatError::Repetition),
            ("#{65}", FormatError::Repetition),
            ("#{1,}", FormatError::Repetition),
            ("#{,3}", FormatError::Repetition),
            ("#{}", FormatError::Repetition),
            ("#{+1}", FormatError::Repetition),
            ("#{001}", FormatError::Repetition),
            ("#{1,2,3}", FormatError::Repetition),
            ("#{2", FormatError::Repetition),
            ("#2}", FormatError::Repetition),
            ("#{2}{3}", FormatError::Repetition),
            ("#{64}#", FormatError::TooLong),
            ("A#{1,64}", FormatError::TooLong),
            ("INC0001", FormatError::Constant),
        ] {
            assert_eq!(TicketFormat::parse(format), Err(error), "{format:?}");
        }
        assert!(TicketFormat::parse(&"#".repeat(64)).is_ok());
        assert_eq!(
            parse_all(&["#".into(), "x".into()]),
            Err(("x".into(), FormatError::Constant))
        );
    }

    /// The worst case of a backtracking engine: many ways to read a number
    /// that fails at its end. Here, a fixed number of steps.
    #[test]
    fn an_ambiguous_format_costs_no_more() {
        let format = TicketFormat::parse(&"*{1,8}".repeat(8)).unwrap();
        assert_eq!(format.steps.len(), 64);
        let start = std::time::Instant::now();
        for _ in 0..1_000 {
            assert!(!format.accepts(&format!("{}-", "a".repeat(63))));
        }
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
    }

    /// The meaning written as a search, for short numbers.
    fn naive(steps: &[(Class, bool)], s: &[u8]) -> bool {
        match (steps.split_first(), s.split_first()) {
            (None, None) => true,
            (None, Some(_)) => false,
            (Some(((_, optional), more)), None) => *optional && naive(more, s),
            (Some(((class, optional), more)), Some((b, rest))) => {
                (class.accepts(*b) && naive(more, rest)) || (*optional && naive(more, s))
            }
        }
    }

    proptest! {
        #[test]
        fn agrees_with_the_search(
            format in "([A1-]|[#@*](\\{[1-3]\\}|\\{1,[1-3]\\})?){1,5}",
            ticket in "[A1b-]{0,8}",
        ) {
            if let Ok(f) = TicketFormat::parse(&format) {
                let expected = !ticket.is_empty() && naive(&f.steps, ticket.as_bytes());
                prop_assert_eq!(f.accepts(&ticket), expected);
            }
        }

        #[test]
        fn never_panics_and_only_accepts_tickets(format in "\\PC{0,70}", ticket in "\\PC{0,80}") {
            if let Ok(f) = TicketFormat::parse(&format)
                && f.accepts(&ticket)
            {
                prop_assert!(is_ticket(&ticket));
            }
        }

        #[test]
        fn dense_formats_never_panic(format in "[#@*A{},0-9]{1,64}", ticket in "[A-Za-z0-9-]{1,64}") {
            if let Ok(f) = TicketFormat::parse(&format) {
                prop_assert!((1..=MAX_TICKET).contains(&f.steps.len()));
                f.accepts(&ticket);
            }
        }
    }
}

#[cfg(test)]
mod answer_tests {
    use proptest::prelude::*;

    use super::*;

    const ID: &str = "0b8f4c1e-7a52-4d0e-9f3b-2c6d1a9e8f70";

    #[test]
    fn only_the_exact_answer_is_read() {
        let ok = format!(r#"{{"id":"{ID}","valid":true}}"#);
        assert_eq!(parse_answer(ok.as_bytes(), ID), Some(true));
        assert_eq!(
            parse_answer(ok.replace("true", "false").as_bytes(), ID),
            Some(false)
        );
        for bad in [
            // The answer to another question.
            ok.replace("0b8f", "0b8e"),
            ok.replace("true", "\"true\""),
            ok.replace("true", "1"),
            ok.replace("true", "null"),
            ok.replace('}', ",\"note\":\"x\"}"),
            ok.replace('}', ",\"valid\":true}"),
            format!("{ok}{ok}"),
            r#"{"valid":true}"#.to_owned(),
            format!(r#"["{ID}",true] "#),
            "true".to_owned(),
            String::new(),
            format!("{ok}{}", " ".repeat(MAX_ANSWER)),
        ] {
            assert_eq!(parse_answer(bad.as_bytes(), ID), None, "{bad}");
        }
    }

    proptest! {
        #[test]
        fn answers_never_panic(data in proptest::collection::vec(any::<u8>(), 0..512)) {
            fuzz_answer(&data);
            prop_assert_eq!(parse_answer(&data, ID), None);
        }

        #[test]
        fn near_answers_are_read_only_when_exact(
            id in prop_oneof![Just(ID.to_owned()), "[0-9a-f-]{0,40}"],
            valid in prop_oneof![Just("true"), Just("false"), Just("null"), Just("\"true\"")],
            extra in prop_oneof![Just(""), Just(",\"x\":1"), Just(" ")],
        ) {
            let body = format!("{{\"id\":\"{id}\",\"valid\":{valid}{extra}}}");
            fuzz_answer(body.as_bytes());
            let expected = (id == ID && extra != ",\"x\":1")
                .then(|| valid.parse::<bool>().ok())
                .flatten();
            prop_assert_eq!(parse_answer(body.as_bytes(), ID), expected);
        }
    }
}
