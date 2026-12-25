//! The lines a terminal showed, for the search only: one line is followed
//! with its corrections (backspace, moves and erasures within the line);
//! any other move ends it. A line written over is given before it goes.

use super::is_unseen;

/// Longest line kept, in characters: beyond, it is cut in two.
const MAX_LINE: usize = 1024;
/// Most characters of a control string (title, device string) skipped: one
/// that never ends must not hide what follows.
const MAX_STRING: usize = 4096;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum State {
    #[default]
    Ground,
    /// After ESC.
    Escape,
    /// After ESC and an intermediate character: one character follows.
    Charset,
    /// In a control sequence: its first parameter, and whether that one is
    /// over.
    Csi(Option<u16>, bool),
    /// In a control string, that long so far.
    Text(usize),
}

/// The line being written.
#[derive(Debug, Default)]
pub(super) struct Screen {
    line: Vec<char>,
    column: usize,
    /// After a carriage return: what is written next hides the line.
    returned: bool,
    state: State,
}

impl Screen {
    /// Between two lines, with nothing pending.
    pub(super) fn is_idle(&self) -> bool {
        self.line.is_empty() && self.state == State::Ground
    }

    /// What is left at the end.
    pub(super) fn finish(mut self) -> Option<String> {
        let mut out = Vec::new();
        self.end(&mut out);
        out.pop()
    }

    /// Shows `text`; the lines it ends are added to `out`.
    pub(super) fn show(&mut self, text: &str, out: &mut Vec<String>) {
        for c in text.chars() {
            self.state = match self.state {
                State::Ground => self.ground(c, out),
                State::Escape => self.escape(c, out),
                State::Charset => State::Ground,
                State::Csi(first, over) => self.csi(c, first, over, out),
                State::Text(length) => match c {
                    '\u{7}' | '\u{9c}' => State::Ground,
                    '\u{1b}' => State::Escape,
                    _ if length >= MAX_STRING => State::Ground,
                    _ => State::Text(length + 1),
                },
            };
        }
    }

    fn ground(&mut self, c: char, out: &mut Vec<String>) -> State {
        match c {
            '\u{1b}' => return State::Escape,
            '\u{9b}' => return State::Csi(None, false),
            '\u{90}' | '\u{98}' | '\u{9d}'..='\u{9f}' => return State::Text(0),
            '\n' | '\u{b}' | '\u{c}' | '\u{84}' | '\u{85}' => self.end(out),
            '\r' => {
                self.column = 0;
                self.returned = true;
            }
            '\u{8}' => self.column = self.column.saturating_sub(1),
            '\t' => self.put(' ', out),
            c if c.is_control() || is_unseen(c) => {}
            c => self.put(c, out),
        }
        State::Ground
    }

    fn escape(&mut self, c: char, out: &mut Vec<String>) -> State {
        match c {
            '\u{1b}' => return State::Escape,
            '[' => return State::Csi(None, false),
            ']' | 'P' | 'X' | '^' | '_' => return State::Text(0),
            ' '..='/' => return State::Charset,
            // Index, next line, reverse index, restored cursor, reset.
            'D' | 'E' | 'M' | '8' | 'c' => self.end(out),
            _ => {}
        }
        State::Ground
    }

    fn csi(&mut self, c: char, first: Option<u16>, over: bool, out: &mut Vec<String>) -> State {
        match c {
            '0'..='9' if !over => {
                let digit = u16::try_from(c.to_digit(10).unwrap_or(0)).unwrap_or(0);
                let value = first.unwrap_or(0).saturating_mul(10).saturating_add(digit);
                return State::Csi(Some(value), false);
            }
            // Other parameters, private markers, intermediate characters.
            ' '..='?' => return State::Csi(first, true),
            '\u{1b}' => return State::Escape,
            '@'..='~' => {}
            // Not a sequence after all.
            c => return self.ground(c, out),
        }
        let count = usize::from(first.unwrap_or(1).max(1));
        let length = self.line.len();
        match c {
            'C' => self.column = (self.column + count).min(MAX_LINE),
            'D' => self.column = self.column.saturating_sub(count),
            'G' | '`' => self.column = (count - 1).min(MAX_LINE),
            // To the end of the line, or of the screen.
            'K' | 'J' if first.unwrap_or(0) == 0 => {
                self.uncover(out);
                self.line.truncate(self.column);
            }
            'K' => self.end(out),
            'P' if self.column < length => {
                self.line
                    .drain(self.column..(self.column + count).min(length));
            }
            'X' if self.column < length => {
                let end = (self.column + count).min(length);
                self.line[self.column..end].fill(' ');
            }
            '@' if self.column < length => {
                let room = count.min(MAX_LINE.saturating_sub(length));
                self.line
                    .splice(self.column..self.column, std::iter::repeat_n(' ', room));
            }
            // The cursor goes elsewhere, or the screen changes.
            'A' | 'B' | 'E' | 'F' | 'H' | 'J' | 'L' | 'M' | 'S' | 'T' | 'd' | 'f' | 'u' => {
                self.end(out);
            }
            _ => {}
        }
        State::Ground
    }

    /// Writing over the start of a line after a carriage return: the line
    /// was shown.
    fn uncover(&mut self, out: &mut Vec<String>) {
        if self.returned && self.column == 0 && !self.line.is_empty() {
            self.end(out);
        }
        self.returned = false;
    }

    fn put(&mut self, c: char, out: &mut Vec<String>) {
        self.uncover(out);
        if self.column >= MAX_LINE {
            self.end(out);
        }
        if self.column >= self.line.len() {
            self.line.resize(self.column, ' ');
            self.line.push(c);
        } else {
            self.line[self.column] = c;
        }
        self.column += 1;
    }

    fn end(&mut self, out: &mut Vec<String>) {
        let line: String = self.line.drain(..).collect();
        self.column = 0;
        self.returned = false;
        let line = line.trim();
        if !line.is_empty() {
            out.push(line.to_owned());
        }
    }
}
