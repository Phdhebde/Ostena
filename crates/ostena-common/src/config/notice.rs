//! `[core.notice]`: the information notice for the persons whose sessions
//! are recorded (GDPR art. 13). It is shown on the login page of the
//! portal and sent as the banner of the native SSH access
//! (`SSH_MSG_USERAUTH_BANNER`, RFC 4252 section 5.4) and as the consent
//! message of the RD Gateway ([MS-TSGU] section 2.2.10.21).
//!
//! The notice is not a secret: it may be written in the configuration
//! (`fr`, `en`) or in a file (`fr_file`, `en_file`). Without the section,
//! the template of the repository is used; its blanks (`[[…]]`) tell the
//! core to warn at every start in production (`CFG-W001`).

use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::agent::path_rule;
use super::validation::{Code, Violation};

/// Largest notice in one language, in bytes of UTF-8 (after the line
/// endings are normalised).
pub const NOTICE_MAX_BYTES: usize = 4096;

/// Largest banner: both languages and the blank line between them.
pub const BANNER_MAX_BYTES: usize = 2 * NOTICE_MAX_BYTES + 2;

/// What marks a blank of the template, still to be filled in.
pub const BLANK_MARK: &str = "[[";

/// The French template, shipped in `crates/ostena-common/notice/`.
pub const TEMPLATE_FR: &str = include_str!("../../notice/information.fr.txt");
/// The English template.
pub const TEMPLATE_EN: &str = include_str!("../../notice/information.en.txt");

/// `[core.notice]`: the notice in French (required once the section is
/// written) and in English (optional: the French text is used instead).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoreNoticeConfig {
    /// The French text.
    #[serde(default)]
    pub fr: Option<String>,
    /// Or the file that holds it (UTF-8).
    #[serde(default)]
    pub fr_file: Option<PathBuf>,
    /// The English text.
    #[serde(default)]
    pub en: Option<String>,
    /// Or the file that holds it (UTF-8).
    #[serde(default)]
    pub en_file: Option<PathBuf>,
}

/// A Unicode bidirectional control or invisible mark: it could make the
/// text (a notice, the name of a file) read differently from what it says.
pub const fn is_disguising(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

/// Checks and normalises a notice text: CRLF becomes LF, the white space
/// at both ends is dropped; the result is not empty, holds at most
/// [`NOTICE_MAX_BYTES`] bytes, and no control character but the line feed
/// (a terminal would run an escape sequence) nor any bidirectional or
/// invisible mark.
///
/// # Errors
///
/// Why the text is refused, in French.
pub fn normalize(text: &str) -> Result<String, String> {
    let text = text.replace("\r\n", "\n");
    let text = text.trim();
    if text.is_empty() {
        return Err("texte vide".into());
    }
    if text.len() > NOTICE_MAX_BYTES {
        return Err(format!("{} octets, {NOTICE_MAX_BYTES} au plus", text.len()));
    }
    if let Some(c) = text
        .chars()
        .find(|&c| (c.is_control() && c != '\n') || is_disguising(c))
    {
        return Err(format!(
            "caractère interdit U+{:04X} (contrôle autre que la fin de ligne, ou marque \
             bidirectionnelle ou invisible)",
            u32::from(c)
        ));
    }
    Ok(text.to_owned())
}

/// Whether `banner` could be a banner sent by the core: at most
/// [`BANNER_MAX_BYTES`] bytes, not empty, and the characters of
/// [`normalize`].
pub fn is_banner(banner: &str) -> bool {
    !banner.is_empty()
        && banner.len() <= BANNER_MAX_BYTES
        && !banner
            .chars()
            .any(|c| (c.is_control() && c != '\n') || is_disguising(c))
}

fn notice_violation(out: &mut Vec<Violation>, message: String) {
    out.push(Violation::new(Code::CoreNotice, message));
}

/// One language: at most one of its text and its file (`required`: exactly
/// one), the text valid, the path absolute.
fn language_rules(
    out: &mut Vec<Violation>,
    lang: &str,
    text: Option<&String>,
    file: Option<&PathBuf>,
    required: bool,
) {
    match (text, file) {
        (Some(_), Some(_)) => notice_violation(
            out,
            format!(
                "core.notice.{lang} et core.notice.{lang}_file : l'un ou l'autre, pas les deux."
            ),
        ),
        (None, None) if required => notice_violation(
            out,
            format!(
                "[core.notice] exige core.notice.{lang} ou core.notice.{lang}_file (le texte en \
                 français est obligatoire, l'anglais le reprend s'il manque)."
            ),
        ),
        (Some(text), None) => {
            if let Err(reason) = normalize(text) {
                notice_violation(out, format!("core.notice.{lang} : {reason}."));
            }
        }
        (None, Some(path)) => path_rule(out, &format!("core.notice.{lang}_file"), path),
        (None, None) => {}
    }
}

/// Rules of `[core.notice]` (`CFG-V023`; a relative or empty file path
/// gives `CFG-V008` or `CFG-V003`). The files are read at the start of the
/// core ([`Notice::load`]).
pub(crate) fn rules(notice: &CoreNoticeConfig, out: &mut Vec<Violation>) {
    language_rules(out, "fr", notice.fr.as_ref(), notice.fr_file.as_ref(), true);
    language_rules(
        out,
        "en",
        notice.en.as_ref(),
        notice.en_file.as_ref(),
        false,
    );
}

/// The notice in effect, checked and normalised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    /// Written in `[core.notice]`: false for the template shown without it.
    pub configured: bool,
    /// In French.
    pub fr: String,
    /// In English (the French text when none is configured).
    pub en: String,
}

impl Default for Notice {
    fn default() -> Self {
        Self::template()
    }
}

fn read(lang: &str, path: &Path) -> Result<String, Violation> {
    let text = std::fs::read_to_string(path).map_err(|e| {
        Violation::new(
            Code::CoreNotice,
            format!("core.notice.{lang}_file {} : {e}.", path.display()),
        )
    })?;
    normalize(&text).map_err(|reason| {
        Violation::new(
            Code::CoreNotice,
            format!("core.notice.{lang}_file {} : {reason}.", path.display()),
        )
    })
}

fn language(
    lang: &str,
    text: Option<&String>,
    file: Option<&PathBuf>,
) -> Result<Option<String>, Violation> {
    match (text, file) {
        (Some(text), _) => normalize(text).map(Some).map_err(|reason| {
            Violation::new(Code::CoreNotice, format!("core.notice.{lang} : {reason}."))
        }),
        (None, Some(path)) => read(lang, path).map(Some),
        (None, None) => Ok(None),
    }
}

impl Notice {
    /// The template of the repository, with its blanks.
    pub fn template() -> Self {
        // The templates are checked by a test: never refused here.
        Self {
            configured: false,
            fr: normalize(TEMPLATE_FR).unwrap_or_default(),
            en: normalize(TEMPLATE_EN).unwrap_or_default(),
        }
    }

    /// The notice of `config`, its files read now; the template without
    /// `[core.notice]`.
    ///
    /// # Errors
    ///
    /// `CFG-V023`: a file that cannot be read, a text refused by
    /// [`normalize`], no French text.
    pub fn load(config: Option<&CoreNoticeConfig>) -> Result<Self, Violation> {
        let Some(config) = config else {
            return Ok(Self::template());
        };
        let fr = language("fr", config.fr.as_ref(), config.fr_file.as_ref())?.ok_or_else(|| {
            Violation::new(
                Code::CoreNotice,
                "[core.notice] exige core.notice.fr ou core.notice.fr_file.",
            )
        })?;
        let en = language("en", config.en.as_ref(), config.en_file.as_ref())?
            .unwrap_or_else(|| fr.clone());
        Ok(Self {
            configured: true,
            fr,
            en,
        })
    }

    /// Whether a blank of the template (`[[…]]`) is left in either
    /// language.
    pub fn has_blanks(&self) -> bool {
        self.fr.contains(BLANK_MARK) || self.en.contains(BLANK_MARK)
    }

    /// The warning of a start in production with blanks left (`CFG-W001`).
    pub fn blanks_warning(&self) -> Option<Violation> {
        self.has_blanks().then(|| {
            Violation::new(
                Code::NoticeBlanks,
                "mention d'information des personnes enregistrées non personnalisée : le texte \
                 modèle ou un texte avec des blancs « [[…]] » est affiché sur la page de \
                 connexion, en bannière SSH et par la RD Gateway ([core.notice], responsable du traitement, \
                 durées de conservation, contact du DPO).",
            )
        })
    }

    /// The SSH banner: the French text, then the English one if it
    /// differs, separated by a blank line; LF line endings (the agent
    /// writes CRLF).
    pub fn banner(&self) -> String {
        if self.en == self.fr {
            self.fr.clone()
        } else {
            format!("{}\n\n{}", self.fr, self.en)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn templates_are_valid_and_have_blanks() {
        for text in [TEMPLATE_FR, TEMPLATE_EN] {
            let normalized = normalize(text).unwrap();
            assert!(normalized.contains(BLANK_MARK));
        }
        let template = Notice::template();
        assert!(!template.fr.is_empty() && !template.en.is_empty());
        assert!(template.has_blanks());
        assert_eq!(
            template.blanks_warning().map(|w| w.code.as_str()),
            Some("CFG-W001")
        );
        assert!(is_banner(&template.banner()));
        assert_eq!(Notice::load(None).unwrap(), template);
    }

    #[test]
    fn normalize_refuses_controls_and_disguises() {
        assert_eq!(normalize(" a\r\nb \n").unwrap(), "a\nb");
        for bad in [
            "",
            "  \n ",
            "a\u{1b}[2Jb",
            "a\tb",
            "a\rb",
            "a\u{202E}b",
            "a\u{200B}b",
            "\u{85}",
        ] {
            assert!(normalize(bad).is_err(), "{bad:?}");
        }
        assert!(normalize(&"é".repeat(NOTICE_MAX_BYTES / 2)).is_ok());
        assert!(normalize(&"é".repeat(NOTICE_MAX_BYTES / 2 + 1)).is_err());
    }

    #[test]
    fn load_inline_and_files() {
        let dir = std::env::temp_dir().join(format!("ostena-notice-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let fr_file = dir.join("fr.txt");
        std::fs::write(&fr_file, "Texte\r\npersonnalisé\r\n").unwrap();
        let config = CoreNoticeConfig {
            fr_file: Some(fr_file.clone()),
            en: Some("Custom text".into()),
            ..CoreNoticeConfig::default()
        };
        let notice = Notice::load(Some(&config)).unwrap();
        assert!(notice.configured && !Notice::template().configured);
        assert_eq!(notice.fr, "Texte\npersonnalisé");
        assert_eq!(notice.en, "Custom text");
        assert!(!notice.has_blanks() && notice.blanks_warning().is_none());
        assert_eq!(notice.banner(), "Texte\npersonnalisé\n\nCustom text");

        // English falls back to French: the banner is not doubled.
        let fr_only = CoreNoticeConfig {
            fr: Some("Seul [[blanc]]".into()),
            ..CoreNoticeConfig::default()
        };
        let notice = Notice::load(Some(&fr_only)).unwrap();
        assert_eq!(notice.en, notice.fr);
        assert_eq!(notice.banner(), "Seul [[blanc]]");
        assert!(notice.has_blanks());

        // Unreadable file, refused content: CFG-V023.
        std::fs::write(&fr_file, "a\u{1b}b").unwrap();
        for config in [
            CoreNoticeConfig {
                fr_file: Some(dir.join("absent.txt")),
                ..CoreNoticeConfig::default()
            },
            config,
            CoreNoticeConfig::default(),
        ] {
            assert_eq!(
                Notice::load(Some(&config)).unwrap_err().code,
                Code::CoreNotice
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    proptest! {
        #[test]
        fn normalized_text_is_a_banner(text in "\\PC{0,300}", other in "\\PC{0,300}") {
            if let (Ok(fr), Ok(en)) = (normalize(&text), normalize(&other)) {
                prop_assert!(fr.len() <= NOTICE_MAX_BYTES);
                prop_assert!(!fr.chars().any(|c| c.is_control() && c != '\n'));
                let banner = Notice {
                    configured: true,
                    fr,
                    en,
                }
                .banner();
                prop_assert!(is_banner(&banner));
            }
        }

        #[test]
        fn normalize_is_idempotent(text in "[a-zé\\n\\r\\t \u{202E}\u{1b}]{0,64}") {
            if let Ok(once) = normalize(&text) {
                prop_assert_eq!(normalize(&once), Ok(once.clone()));
            }
        }
    }
}
