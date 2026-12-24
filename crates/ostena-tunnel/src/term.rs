//! The highest term of a core the agent has seen (ADR-0041, section 4),
//! kept on its disk like the version of the key set: a core of a lower
//! term, a former active node started again or a database that went back,
//! is refused (`TUN-E031`), after a restart of the agent too.
//!
//! The file, `core.term`, holds the number alone. It is no secret; it is
//! private because whoever writes it decides which core the agent accepts.

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::TunnelError;
use crate::gateway::write_floor;
use crate::link::KeyWriter;

/// Name of the file, in the state directory of the agent.
pub const FILE_NAME: &str = "core.term";

/// Longest file: the largest number and its end of line.
const MAX_LEN: u64 = 21;

/// The highest term seen, and its file.
#[derive(Debug)]
pub struct KnownTerm {
    path: PathBuf,
    write: KeyWriter,
    /// 0: none.
    value: AtomicU64,
}

/// Parses the content of the file: a number from 1, in its only form.
fn parse(text: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(text).ok()?;
    let digits = text.strip_suffix('\n').unwrap_or(text);
    let term: u64 = digits.parse().ok()?;
    (term > 0 && term.to_string() == digits).then_some(term)
}

/// Reads the term kept in `path`; `None` if there is none.
///
/// # Errors
///
/// [`TunnelError::Config`] if the file exists but cannot be read.
pub fn read(path: &Path) -> Result<Option<u64>, TunnelError> {
    let failed = |e: std::io::Error| TunnelError::Config(format!("{} : {e}", path.display()));
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(failed(e)),
    };
    let mut text = Vec::new();
    file.take(MAX_LEN + 1)
        .read_to_end(&mut text)
        .map_err(failed)?;
    parse(&text).map(Some).ok_or_else(|| {
        TunnelError::Config(format!(
            "{} : mandat du core illisible ; un ancien core ne pourrait plus être refusé. Reprise, \
             agent arrêté : `ostena agent core-term reset`",
            path.display()
        ))
    })
}

impl KnownTerm {
    /// Reads the term kept in `path`; `write` creates its replacement with
    /// its final rights.
    ///
    /// # Errors
    ///
    /// [`TunnelError::Config`] if the file exists but cannot be read: the
    /// agent must not start.
    pub fn open(path: PathBuf, write: KeyWriter) -> Result<Self, TunnelError> {
        let value = AtomicU64::new(read(&path)?.unwrap_or(0));
        Ok(Self { path, write, value })
    }

    /// The highest term seen, 0 for none.
    pub fn get(&self) -> u64 {
        self.value.load(Ordering::SeqCst)
    }

    /// Checks the term a core announced (`None`: it announced none) and
    /// keeps it, on the disk first, if it is higher.
    ///
    /// # Errors
    ///
    /// [`TunnelError::StaleTerm`] for a lower term, or none once one is
    /// known; [`TunnelError::Io`] if a higher one cannot be written: the
    /// connection is not used.
    pub fn accept(&self, announced: Option<u64>) -> Result<(), TunnelError> {
        let known = self.get();
        let own = announced.unwrap_or(0);
        if own < known {
            return Err(TunnelError::StaleTerm { own, known });
        }
        if own > known {
            write_floor(&self.path, own, self.write)
                .map_err(|e| TunnelError::Io(format!("{} : {e}", self.path.display())))?;
            self.value.store(own, Ordering::SeqCst);
            tracing::info!(event = "agent.core_term_kept", term = own, previous = known);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("ostena-term-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn file(&self) -> PathBuf {
            self.0.join(FILE_NAME)
        }

        fn open(&self) -> Result<KnownTerm, TunnelError> {
            KnownTerm::open(self.file(), |path, bytes| std::fs::write(path, bytes))
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn the_highest_term_survives_a_restart() {
        let dir = Dir::new("restart");
        let term = dir.open().unwrap();
        assert_eq!(term.get(), 0);
        term.accept(None).unwrap();
        assert!(!dir.file().exists());
        term.accept(Some(5)).unwrap();
        term.accept(Some(5)).unwrap();
        term.accept(Some(u64::MAX)).unwrap();
        let again = dir.open().unwrap();
        for lower in [None, Some(5), Some(u64::MAX - 1)] {
            assert_eq!(
                again.accept(lower),
                Err(TunnelError::StaleTerm {
                    own: lower.unwrap_or(0),
                    known: u64::MAX
                })
            );
        }
        assert_eq!(dir.open().unwrap().get(), u64::MAX);
    }

    #[test]
    fn a_term_that_cannot_be_kept_is_not_accepted() {
        let dir = Dir::new("full");
        let term = KnownTerm::open(dir.file(), |_, _| {
            Err(std::io::Error::from(std::io::ErrorKind::StorageFull))
        })
        .unwrap();
        assert_eq!(term.accept(Some(3)).unwrap_err().code(), "TUN-E014");
        assert_eq!(term.get(), 0);
    }

    #[test]
    fn an_unreadable_file_refuses_the_start() {
        let dir = Dir::new("damaged");
        let long = "1".repeat(4096);
        for text in ["", "0\n", "-1", "+1", "01", "1\n\n", " 1", "x", &long] {
            std::fs::write(dir.file(), text).unwrap();
            let error = dir.open().unwrap_err();
            assert_eq!(error.code(), "TUN-E015", "{text}");
            assert!(error.to_string().contains("core-term reset"));
        }
    }

    proptest! {
        #[test]
        fn a_number_has_one_form(term in 1u64.., noise in proptest::collection::vec(any::<u8>(), 0..24)) {
            prop_assert_eq!(parse(format!("{term}\n").as_bytes()), Some(term));
            if let Some(read) = parse(&noise) {
                let text = String::from_utf8(noise).unwrap();
                prop_assert_eq!(text.trim_end_matches('\n'), read.to_string());
            }
        }
    }
}
