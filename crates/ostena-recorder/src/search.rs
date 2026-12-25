//! What a recording lets one search for (ADR-0046): the text a session
//! showed, cut into **passages**, and the words of a passage.
//!
//! - [`Reader`] takes the plaintext of a sealed recording (asciicast v2,
//!   `web-jsonl-v1`, or the Matroska of an isolated browser) and gives its
//!   passages. The escape sequences of a
//!   terminal are followed as far as one line goes ([`screen`]), then
//!   dropped.
//! - A passage starts at a line, or an element, of the file and depends on nothing before
//!   it: a reader started there ([`Reader::at`]) gives the same passage
//!   first. A search opens a passage again to check it.
//! - [`words`] gives the words of a text, those of a query included: lower
//!   case, without accents, and the pairs of neighbours joined by
//!   punctuation (`etc/ssh`), which make an address or a path selective.
//! - [`Query`] is what a person asks for. Its words select candidate
//!   passages; [`Query::find`] says whether one really matches.
//!
//! The recording comes from an agent and its text from a target: nothing
//! here fails on it. A line of the file that cannot be read is skipped, for
//! the seal and the strict readers have already judged the file.

mod screen;

use crate::graphics::{TRACK_GRAPHICS, kind};
use crate::mkv;
use crate::web::{MAX_LINE, flat_strings};
use screen::Screen;

/// Lines after which a passage ends, as soon as the terminal is between two
/// lines.
pub const PASSAGE_LINES: usize = 32;
/// Lines, or bytes of text, after which it ends whatever the terminal does.
const FORCED_LINES: usize = 64;
const FORCED_BYTES: usize = 8 * 1024;
/// Longest line of the file read: an output event is far smaller.
const MAX_FILE_LINE: usize = 1024 * 1024;
/// Longest word indexed, or searched for.
pub const MAX_WORD: usize = 128;
/// Longest query, in characters.
pub const MAX_QUERY: usize = 256;
/// Most terms of a query.
pub const MAX_TERMS: usize = 16;

/// What the plaintext is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// Asciicast v2 (ADR-0016): the output of the terminal, the command of
    /// an `exec`, the notes on the transfers.
    Terminal,
    /// `web-jsonl-v1` (ADR-0030): method, origin and path.
    Web,
    /// A web recording (`ostena_recorder::graphics`, ADR-0013): the same, in
    /// the blocks of its requests.
    WebScreen,
}

/// A line shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// When, in microseconds: from the start of the session for a terminal,
    /// from the Unix epoch for a web journal.
    pub at_us: u64,
    /// Its text, without control characters.
    pub text: String,
}

/// Some lines that follow each other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Passage {
    /// Where it starts, in bytes of plaintext from where the reader started.
    pub start: u64,
    /// Its lines, never none.
    pub lines: Vec<Line>,
}

/// Cuts the plaintext of a recording into passages.
#[derive(Debug)]
pub struct Reader {
    source: Source,
    /// The start of a line of the file, waiting for its end.
    partial: Vec<u8>,
    /// The line being read is too long: skipped up to its end.
    skipping: bool,
    /// Bytes of an element of Matroska still to skip.
    skip: u64,
    /// Plaintext bytes of the lines of the file already read.
    read: u64,
    start: u64,
    screen: Screen,
    lines: Vec<Line>,
    text: usize,
    /// Time of the last line of the file that had one.
    last_at: u64,
}

impl Reader {
    /// A reader from the start of a file, or from the start of a passage.
    pub fn at(source: Source) -> Self {
        Self {
            source,
            partial: Vec::new(),
            skipping: false,
            skip: 0,
            read: 0,
            start: 0,
            screen: Screen::default(),
            lines: Vec::new(),
            text: 0,
            last_at: 0,
        }
    }

    /// Reads `bytes`; the passages they end.
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<Passage> {
        if self.source == Source::WebScreen {
            return self.elements(bytes);
        }
        let mut passages = Vec::new();
        for piece in bytes.split_inclusive(|b| *b == b'\n') {
            self.read += piece.len() as u64;
            let ended = piece.last() == Some(&b'\n');
            if !self.skipping {
                if self.partial.len() + piece.len() > MAX_FILE_LINE {
                    self.skipping = true;
                    self.partial = Vec::new();
                } else {
                    self.partial.extend_from_slice(piece);
                }
            }
            if !ended {
                continue;
            }
            if !std::mem::take(&mut self.skipping) {
                let line = std::mem::take(&mut self.partial);
                self.file_line(&line[..line.len() - 1]);
                self.partial = line;
                self.partial.clear();
            }
            passages.extend(self.cut());
        }
        passages
    }

    /// Reads the elements of a web recording, whose images are skipped as
    /// they come. One that cannot be read ends the reading.
    fn elements(&mut self, bytes: &[u8]) -> Vec<Passage> {
        let mut passages = Vec::new();
        if self.skipping {
            return passages;
        }
        let skipped = usize::try_from(self.skip).map_or(bytes.len(), |n| n.min(bytes.len()));
        self.skip -= skipped as u64;
        self.read += skipped as u64;
        let mut buf = std::mem::take(&mut self.partial);
        buf.extend_from_slice(&bytes[skipped..]);
        let mut at = 0;
        loop {
            let rest = &buf[at..];
            let used = match element(rest) {
                Element::Unfinished => {
                    self.partial = rest.to_vec();
                    return passages;
                }
                Element::Wrong => {
                    self.skipping = true;
                    return passages;
                }
                Element::Skipped(len) => {
                    let here = usize::try_from(len).map_or(rest.len(), |n| n.min(rest.len()));
                    self.skip = len - here as u64;
                    here
                }
                Element::Request(line) => {
                    let end = line.end;
                    if let Ok(line) = std::str::from_utf8(&rest[line]) {
                        self.web_line(line);
                    }
                    end
                }
            };
            at += used;
            self.read += used as u64;
            passages.extend(self.cut());
        }
    }

    /// The last passage, at the end of the file.
    pub fn finish(mut self) -> Option<Passage> {
        self.end_line();
        (!self.lines.is_empty()).then_some(Passage {
            start: self.start,
            lines: self.lines,
        })
    }

    fn cut(&mut self) -> Option<Passage> {
        let full = self.lines.len() >= PASSAGE_LINES && self.screen.is_idle();
        if !full && self.lines.len() < FORCED_LINES && self.text < FORCED_BYTES {
            return None;
        }
        // What follows depends on nothing before.
        self.end_line();
        let passage = Passage {
            start: self.start,
            lines: std::mem::take(&mut self.lines),
        };
        self.text = 0;
        self.start = self.read;
        Some(passage)
    }

    fn end_line(&mut self) {
        let at_us = self.last_at;
        if let Some(text) = std::mem::take(&mut self.screen).finish() {
            self.push(at_us, text);
        }
    }

    fn push(&mut self, at_us: u64, text: String) {
        self.text += text.len();
        self.lines.push(Line { at_us, text });
    }

    fn file_line(&mut self, line: &[u8]) {
        let Ok(line) = std::str::from_utf8(line) else {
            return;
        };
        match self.source {
            Source::Terminal => self.cast_line(line),
            Source::Web | Source::WebScreen => self.web_line(line),
        }
    }

    fn cast_line(&mut self, line: &str) {
        if line.starts_with('{') {
            // The header: the command of an `exec`.
            let command = flat_strings(line, &["command"]).map(|[command]| command);
            if let Some(Some(command)) = command {
                let text = printable(&command);
                if !text.is_empty() {
                    self.push(0, text);
                }
            }
            return;
        }
        let Some((at_us, kind, text)) = cast_event(line) else {
            return;
        };
        self.last_at = at_us;
        match kind.as_str() {
            "o" => {
                let mut shown = Vec::new();
                self.screen.show(&text, &mut shown);
                for text in shown {
                    self.push(at_us, text);
                }
            }
            // The transfers and what was refused.
            "m" => self.push(at_us, printable(&text)),
            _ => {}
        }
    }

    fn web_line(&mut self, line: &str) {
        let Some([method, origin, path, at]) =
            flat_strings(line, &["method", "origin", "path", "ts_ms"])
        else {
            return;
        };
        let (Some(method), Some(origin), Some(path)) = (method, origin, path) else {
            // The end of the journal.
            return;
        };
        let at_ms: u64 = at.and_then(|at| at.parse().ok()).unwrap_or(0);
        self.push(
            at_ms.saturating_mul(1000),
            printable(&format!("{method} {origin}{path}")),
        );
    }
}

/// The element of Matroska that starts here.
enum Element {
    /// Its end, or that of its header, is further.
    Unfinished,
    /// Not one of a recording.
    Wrong,
    /// Nothing to read in these bytes: a whole element, or the header of one
    /// that holds the next ones.
    Skipped(u64),
    /// The line of a request.
    Request(std::ops::Range<usize>),
}

fn element(bytes: &[u8]) -> Element {
    let header = match mkv::read_header(bytes, true) {
        Ok(Some(header)) => header,
        Ok(None) => return Element::Unfinished,
        Err(_) => return Element::Wrong,
    };
    let start = header.len;
    let Some(size) = header.size else {
        return Element::Skipped(start as u64);
    };
    let whole = Element::Skipped(size.saturating_add(start as u64));
    if header.id != mkv::SIMPLE_BLOCK {
        return whole;
    }
    // Track, time, flags, kind.
    match bytes.get(start..start + 5) {
        Some(&[track, _, _, _, kind::REQUEST]) if track == 0x80 | TRACK_GRAPHICS => {}
        Some(_) => return whole,
        None if size < 5 => return whole,
        None => return Element::Unfinished,
    }
    let Some(end) = usize::try_from(size)
        .ok()
        .filter(|size| *size <= MAX_LINE + 5)
        .map(|size| start + size)
    else {
        return whole;
    };
    if bytes.len() < end {
        return Element::Unfinished;
    }
    Element::Request(start + 5..end)
}

/// A character that a screen shows as nothing, or that reorders what is
/// around it.
pub(crate) const fn is_unseen(c: char) -> bool {
    matches!(
        c,
        '\u{061c}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{feff}'
    )
}

/// `text` without its control characters, on one line, nor anything that
/// would make it read differently from what it says.
fn printable(text: &str) -> String {
    text.chars()
        .filter(|c| !is_unseen(*c))
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// `[seconds, "kind", "text"]`.
fn cast_event(line: &str) -> Option<(u64, String, String)> {
    let (at, rest) = line.strip_prefix('[')?.split_once(',')?;
    let (secs, micros) = at.trim().split_once('.')?;
    if micros.len() != 6 {
        return None;
    }
    let at_us = secs
        .parse::<u64>()
        .ok()?
        .checked_mul(1_000_000)?
        .checked_add(micros.parse().ok()?)?;
    let [kind, text] = crate::web::two_strings(rest.strip_suffix(']')?)?;
    Some((at_us, kind, text))
}

/// Whether a character belongs to a word.
fn in_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Appends `c` in lower case, without its accents.
fn fold(c: char, out: &mut String) {
    if c.is_ascii() {
        out.push(c.to_ascii_lowercase());
        return;
    }
    for c in c.to_lowercase() {
        let plain = match c {
            // Combining accents, written apart from their letter.
            '\u{300}'..='\u{36f}' => continue,
            'à'..='å' | 'ā' | 'ă' | 'ą' => 'a',
            'æ' => {
                out.push('a');
                'e'
            }
            'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => 'c',
            'ď' | 'đ' => 'd',
            'è'..='ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' => 'e',
            'ĝ' | 'ğ' | 'ġ' | 'ģ' => 'g',
            'ĥ' | 'ħ' => 'h',
            'ì'..='ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' => 'i',
            'ĵ' => 'j',
            'ķ' => 'k',
            'ĺ' | 'ļ' | 'ľ' | 'ŀ' | 'ł' => 'l',
            'ñ' | 'ń' | 'ņ' | 'ň' => 'n',
            'ò'..='ö' | 'ø' | 'ō' | 'ŏ' | 'ő' => 'o',
            'œ' => {
                out.push('o');
                'e'
            }
            'ŕ' | 'ŗ' | 'ř' => 'r',
            'ś' | 'ŝ' | 'ş' | 'š' | 'ș' => 's',
            'ß' => {
                out.push('s');
                's'
            }
            'ţ' | 'ť' | 'ŧ' | 'ț' => 't',
            'ù'..='ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' => 'u',
            'ŵ' => 'w',
            'ý' | 'ÿ' | 'ŷ' => 'y',
            'ź' | 'ż' | 'ž' => 'z',
            c => c,
        };
        out.push(plain);
    }
}

/// `text` as it is compared: lower case, without accents, each run of white
/// space as one space.
pub fn normalise(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for word in text.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        for c in word.chars() {
            fold(c, &mut out);
        }
    }
    out
}

/// Calls `each` with the words of a normalised text, and with each pair of
/// neighbours that only punctuation separates, as written. The same word may
/// come several times; those longer than [`MAX_WORD`] do not come.
pub fn words<'a>(normalised: &'a str, mut each: impl FnMut(&'a str)) {
    let mut give = |word: &'a str| {
        if word.len() <= MAX_WORD {
            each(word);
        }
    };
    for chunk in normalised.split_whitespace() {
        // The word before, and the one being read: where they start.
        let mut before: Option<usize> = None;
        let mut current: Option<usize> = None;
        for (at, c) in chunk
            .char_indices()
            .chain(std::iter::once((chunk.len(), ' ')))
        {
            match (in_word(c), current) {
                (true, None) => current = Some(at),
                (false, Some(start)) => {
                    give(&chunk[start..at]);
                    if let Some(before) = before {
                        give(&chunk[before..at]);
                    }
                    before = Some(start);
                    current = None;
                }
                _ => {}
            }
        }
    }
}

/// Why a query cannot be asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum QueryError {
    /// No letter nor digit.
    #[error("la recherche ne contient aucun mot")]
    Empty,
    /// Beyond [`MAX_QUERY`], [`MAX_TERMS`] or [`MAX_WORD`].
    #[error("recherche trop longue")]
    TooLong,
}

/// What a person searches for: terms separated by white space, all to be
/// found; between double quotes, a text to be found as it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    terms: Vec<String>,
}

impl Query {
    /// Reads a query.
    ///
    /// # Errors
    ///
    /// [`QueryError`].
    pub fn parse(text: &str) -> Result<Self, QueryError> {
        if text.chars().count() > MAX_QUERY {
            return Err(QueryError::TooLong);
        }
        let mut terms: Vec<String> = Vec::new();
        for (i, part) in text.split('"').enumerate() {
            let part = normalise(part);
            if i % 2 == 1 {
                terms.push(part);
            } else {
                terms.extend(part.split(' ').map(str::to_owned));
            }
        }
        // Punctuation alone selects nothing.
        terms.retain(|t| t.chars().any(in_word));
        terms.sort_unstable();
        terms.dedup();
        if terms.is_empty() {
            return Err(QueryError::Empty);
        }
        let long = |t: &String| t.split(|c| !in_word(c)).any(|w| w.len() > MAX_WORD);
        if terms.len() > MAX_TERMS || terms.iter().any(long) {
            return Err(QueryError::TooLong);
        }
        Ok(Self { terms })
    }

    /// Calls `each` with the words that every matching passage has.
    pub fn words<'a>(&'a self, mut each: impl FnMut(&'a str)) {
        for term in &self.terms {
            words(term, &mut each);
        }
    }

    /// The line of `lines` that has the most terms, if they are all there.
    pub fn find(&self, lines: &[Line]) -> Option<usize> {
        let lines: Vec<String> = lines.iter().map(|l| normalise(&l.text)).collect();
        let has = |line: &String, term: &String| contains(line, term);
        if !self.terms.iter().all(|t| lines.iter().any(|l| has(l, t))) {
            return None;
        }
        let score = |line: &String| self.terms.iter().filter(|t| has(line, t)).count();
        let mut best = (0, 0);
        for (i, line) in lines.iter().enumerate() {
            let score = score(line);
            if score > best.1 {
                best = (i, score);
            }
        }
        Some(best.0)
    }
}

/// Whether `term` is in `line`, never inside a longer word.
fn contains(line: &str, term: &str) -> bool {
    let (first, last) = (term.chars().next(), term.chars().next_back());
    line.match_indices(term).any(|(at, _)| {
        let before = line[..at].chars().next_back();
        let after = line[at + term.len()..].chars().next();
        let inside = |edge: Option<char>, next: Option<char>| {
            edge.is_some_and(in_word) && next.is_some_and(in_word)
        };
        !inside(first, before) && !inside(last, after)
    })
}

#[cfg(test)]
mod tests;
