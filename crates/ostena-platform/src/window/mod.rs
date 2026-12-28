//! One small native window (ADR-0061), for the assistant of the Windows
//! agent: a page of text, steps and rows, and a few buttons.
//!
//! Behind the feature `window`, which `ostena.exe` never enables: the agent
//! loads no graphical library (ADR-0009). The caller describes a [`Page`]
//! and gets the presses of its buttons; everything about Win32 stays here.
//! Real controls carry the text and the buttons, so that a screen reader
//! and the keyboard reach them; high contrast colours are followed.

use std::path::PathBuf;

#[cfg(windows)]
mod win32;

/// What a text or a notice says besides its words. Never the only sign: the
/// words say it too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    /// Nothing in particular.
    Plain,
    /// It works.
    Good,
    /// It is being done, or deserves a look.
    Wait,
    /// It failed.
    Bad,
}

/// Where a step is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    /// Not started.
    Todo,
    /// Being done.
    Now,
    /// Done.
    Done,
    /// Failed.
    Failed,
}

/// One element of a page, from top to bottom.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    /// A paragraph.
    Text(String),
    /// A framed paragraph.
    Notice(Tone, String),
    /// A name and its value.
    Row(String, String),
    /// A step of a work in progress.
    Step(Mark, String),
    /// A text to read or copy as it is, that may be long.
    Details(String),
}

/// A button. One page has at most one primary button: `Enter` presses it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Button {
    /// Given back when it is pressed.
    pub id: u16,
    /// Its text.
    pub text: String,
    /// The expected action.
    pub primary: bool,
}

/// What the window shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    /// The title.
    pub title: String,
    /// The sentence under it.
    pub lead: String,
    /// The content.
    pub items: Vec<Item>,
    /// The buttons, from left to right.
    pub buttons: Vec<Button>,
}

/// What a page may ask of its window.
pub trait Shell {
    /// Has the person choose a file whose name ends with `.extension`.
    fn pick_file(&self, title: &str, kind: &str, extension: &str) -> Option<PathBuf>;
    /// Closes the window.
    fn close(&self);
}

/// The program behind the window. It is called on the thread of the window
/// and must not block it.
pub trait App {
    /// The page to show now.
    fn page(&self) -> Page;
    /// A button was pressed.
    fn press(&mut self, id: u16, shell: &dyn Shell);
    /// Called several times per second.
    fn tick(&mut self);
}

/// Shows a window until it is closed.
///
/// # Errors
///
/// The window cannot be created, or this system is not Windows.
pub fn run(caption: &str, app: Box<dyn App>) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        win32::run(caption, app)
    }
    #[cfg(not(windows))]
    {
        let _ = (caption, app);
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

/// Whether this process has the rights of an administrator in full (UAC).
/// True elsewhere than on Windows, and when Windows does not say.
pub fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        crate::private_file::imp::elevated().unwrap_or(true)
    }
    #[cfg(not(windows))]
    {
        true
    }
}

/// Starts this program again as an administrator, with this command line:
/// Windows asks the person.
///
/// # Errors
///
/// The person refused, or this system is not Windows.
pub fn restart_as_administrator(arguments: &str) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        win32::restart_as_administrator(arguments)
    }
    #[cfg(not(windows))]
    {
        let _ = arguments;
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

/// The date (`28/12/2026`) and the time (`10:32`) of `unix` seconds, in the
/// time zone of this machine; UTC elsewhere than on Windows.
pub fn local_time(unix: u64) -> (String, String) {
    #[cfg(windows)]
    let (y, m, d, h, min) = win32::local_time(unix).unwrap_or_else(|| utc(unix));
    #[cfg(not(windows))]
    let (y, m, d, h, min) = utc(unix);
    (format!("{d:02}/{m:02}/{y}"), format!("{h:02}:{min:02}"))
}

/// Year, month, day, hour, minute.
type Moment = (u64, u64, u64, u64, u64);

/// Civil date of a day count (Howard Hinnant's algorithm, dates after 1970).
fn utc(unix: u64) -> Moment {
    let z = unix / 86_400 + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    (
        year,
        month,
        doy - (153 * mp + 2) / 5 + 1,
        unix % 86_400 / 3600,
        unix % 3600 / 60,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_dates() {
        assert_eq!(utc(0), (1970, 1, 1, 0, 0));
        assert_eq!(utc(951_782_400), (2000, 2, 29, 0, 0));
        assert_eq!(utc(1_798_453_920), (2026, 12, 28, 10, 32));
    }

    #[cfg(windows)]
    #[test]
    fn local_time_is_within_a_day_of_utc() {
        let (y, m, _, _, min) = win32::local_time(1_798_453_920).unwrap();
        assert_eq!((y, m), (2026, 12));
        assert_eq!(min % 15, 32 % 15);
    }
}
