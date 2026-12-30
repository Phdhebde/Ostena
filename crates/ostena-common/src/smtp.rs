//! The answers of a mail server (RFC 5321, section 4.2), read strictly: the
//! core speaks to one to send its alerts (ADR-0066). No I/O here.

/// Longest line of an answer, its end included (RFC 5321 says 512).
pub const MAX_LINE: usize = 1024;
/// Most lines of an answer.
pub const MAX_LINES: usize = 64;

/// An answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    /// Its code, 200 to 599.
    pub code: u16,
    /// The text of its lines, bytes out of printable ASCII replaced.
    pub lines: Vec<String>,
}

impl Reply {
    /// Whether a line announces `keyword`, whatever its case, as an answer
    /// to `EHLO` does.
    pub fn offers(&self, keyword: &str) -> bool {
        self.parameters(keyword).is_some()
    }

    /// What follows `keyword` on its line.
    pub fn parameters(&self, keyword: &str) -> Option<&str> {
        // The first line is the greeting.
        self.lines.iter().skip(1).find_map(|line| {
            let (word, rest) = line.split_once([' ', '=']).unwrap_or((line, ""));
            word.eq_ignore_ascii_case(keyword).then_some(rest)
        })
    }
}

/// Why an answer is not one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("réponse SMTP invalide")]
pub struct BadReply;

/// The answer at the start of `data` and its length; `None` while it is not
/// complete.
///
/// # Errors
///
/// [`BadReply`]: a line too long or malformed, too many lines, codes that
/// differ.
pub fn parse_reply(data: &[u8]) -> Result<Option<(Reply, usize)>, BadReply> {
    let (mut at, mut code, mut lines) = (0, None, Vec::new());
    loop {
        let rest = data.get(at..).unwrap_or_default();
        let Some(end) = rest.iter().take(MAX_LINE).position(|b| *b == b'\n') else {
            return if rest.len() >= MAX_LINE {
                Err(BadReply)
            } else {
                Ok(None)
            };
        };
        let line = rest.get(..end).unwrap_or_default();
        let line = line.strip_suffix(b"\r").ok_or(BadReply)?;
        let (digits, text) = line.split_at_checked(3).ok_or(BadReply)?;
        let read = std::str::from_utf8(digits)
            .ok()
            .filter(|d| d.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|d| d.parse::<u16>().ok())
            .filter(|c| (200..600).contains(c))
            .ok_or(BadReply)?;
        if *code.get_or_insert(read) != read || lines.len() == MAX_LINES {
            return Err(BadReply);
        }
        let (last, text) = match text.split_first() {
            None => (true, &[][..]),
            Some((b' ', text)) => (true, text),
            Some((b'-', text)) => (false, text),
            Some(_) => return Err(BadReply),
        };
        lines.push(
            text.iter()
                .map(|b| {
                    if (b' '..=b'~').contains(b) {
                        char::from(*b)
                    } else {
                        '?'
                    }
                })
                .collect(),
        );
        at += end + 1;
        if last {
            return Ok(Some((Reply { code: read, lines }, at)));
        }
    }
}

/// Fuzz entry point (`smtp_reply`).
///
/// # Panics
///
/// When an answer is read past the data, or differently once more bytes
/// follow: a finding.
pub fn fuzz(data: &[u8]) {
    if let Ok(Some((reply, used))) = parse_reply(data) {
        assert!(used <= data.len() && reply.lines.len() <= MAX_LINES);
        let mut more = data.to_vec();
        more.extend(b"250 x\r\n");
        assert_eq!(parse_reply(&more), Ok(Some((reply, used))));
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn answers() {
        let ehlo = b"250-smtp.test\r\n250-STARTTLS\r\n250 AUTH PLAIN LOGIN\r\nrest";
        let (reply, used) = parse_reply(ehlo).unwrap().unwrap();
        assert_eq!((reply.code, &ehlo[used..]), (250, &b"rest"[..]));
        assert!(reply.offers("starttls") && !reply.offers("smtp.test"));
        assert_eq!(reply.parameters("AUTH"), Some("PLAIN LOGIN"));
        assert_eq!(parse_reply(b"220\r\n").unwrap().unwrap().0.lines, [""]);
        for partial in [&b""[..], b"220", b"220 a", b"250-a\r\n", b"250-a\r\n25"] {
            assert_eq!(parse_reply(partial), Ok(None));
        }
        for bad in [
            &b"220 a\n"[..],
            b"22\r\n",
            b"abc d\r\n",
            b"199 a\r\n",
            b"600 a\r\n",
            b"250-a\r\n251 b\r\n",
            b"250_a\r\n",
        ] {
            assert_eq!(parse_reply(bad), Err(BadReply));
        }
        assert_eq!(parse_reply(&[b'2'; MAX_LINE]), Err(BadReply));
        assert_eq!(
            parse_reply(&b"250-a\r\n".repeat(MAX_LINES + 1)),
            Err(BadReply)
        );
    }

    proptest! {
        #[test]
        fn never_panics(data in proptest::collection::vec(any::<u8>(), 0..200)) {
            fuzz(&data);
        }

        #[test]
        fn lines_come_back(code in 200u16..600, lines in proptest::collection::vec("[ -~]{0,40}", 1..8)) {
            let last = lines.len() - 1;
            let mut sent = String::new();
            for (i, line) in lines.iter().enumerate() {
                let mark = if i == last { ' ' } else { '-' };
                sent.extend([&code.to_string(), &mark.to_string(), line, "\r\n"]);
            }
            let read = parse_reply(sent.as_bytes()).unwrap().unwrap();
            prop_assert_eq!(read, (Reply { code, lines }, sent.len()));
        }
    }
}
