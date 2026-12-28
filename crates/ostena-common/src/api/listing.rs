//! What every long list of the administration shares (ADR-0058): a search,
//! where the page starts, how much it holds. The core searches and cuts;
//! the browser never holds the whole list.

use super::portal::percent_decode;
use super::web::{WireError, is_clean_text};

/// Most entries in one page.
pub const MAX_PART: u32 = 200;
/// The furthest a page starts.
pub const MAX_OFFSET: u32 = 1_000_000;
/// Longest text to search for, in characters.
pub const MAX_SEARCH: usize = 64;

/// A page of a list: `q`, `offset` and `limit` of a query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    /// What to search for, without case nor accents, word by word.
    pub search: Option<String>,
    /// Entries to pass over, at most [`MAX_OFFSET`].
    pub offset: u32,
    /// Entries to list, 1 to [`MAX_PART`], which is the default.
    pub limit: u32,
}

impl Default for Part {
    fn default() -> Self {
        Self {
            search: None,
            offset: 0,
            limit: MAX_PART,
        }
    }
}

impl Part {
    /// Reads `q` (1 to [`MAX_SEARCH`] characters), `offset`, `limit` and the
    /// parameters `others`, whose values come back in the same order: each
    /// at most once, and nothing else.
    ///
    /// # Errors
    ///
    /// [`WireError::Field`].
    pub fn parse<const N: usize>(
        query: Option<&str>,
        others: [&'static str; N],
    ) -> Result<(Self, [Option<String>; N]), WireError> {
        let mut found: [Option<String>; N] = [const { None }; N];
        let (mut search, mut offset, mut limit) = (None, None, None);
        for pair in query.unwrap_or_default().split('&') {
            if pair.is_empty() {
                continue;
            }
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            let again = || WireError::Field("q", "un paramètre inconnu, ou donné deux fois");
            if let Some(i) = others.iter().position(|o| *o == name) {
                let value = percent_decode(value)
                    .ok_or(WireError::Field(others[i], "encodage invalide"))?;
                if found[i].replace(value).is_some() {
                    return Err(again());
                }
                continue;
            }
            match name {
                "q" if search.is_none() => {
                    let text =
                        percent_decode(value).ok_or(WireError::Field("q", "encodage invalide"))?;
                    if !text.is_empty() && !is_clean_text(&text, MAX_SEARCH) {
                        return Err(WireError::Field(
                            "q",
                            "1 à 64 caractères, sans caractère de contrôle",
                        ));
                    }
                    search = Some(text);
                }
                "offset" if offset.is_none() => {
                    offset = Some(number_in(value, 0, MAX_OFFSET).ok_or(WireError::Field(
                        "offset",
                        "nombre de 0 à 1 000 000 attendu",
                    ))?);
                }
                "limit" if limit.is_none() => {
                    limit = Some(
                        number_in(value, 1, MAX_PART)
                            .ok_or(WireError::Field("limit", "nombre de 1 à 200 attendu"))?,
                    );
                }
                _ => return Err(again()),
            }
        }
        let part = Self {
            search: search.filter(|s| !s.is_empty()),
            offset: offset.unwrap_or(0),
            limit: limit.unwrap_or(MAX_PART),
        };
        Ok((part, found))
    }

    /// The words of the search, plain, each as a pattern of `LIKE` that
    /// finds it anywhere: a text matches when it matches them all.
    #[must_use]
    pub fn patterns(&self) -> Vec<String> {
        plain(self.search.as_deref().unwrap_or_default())
            .split_whitespace()
            .map(|word| {
                let mut out = String::with_capacity(word.len() + 2);
                out.push('%');
                for c in word.chars() {
                    if matches!(c, '%' | '_' | '\\') {
                        out.push('\\');
                    }
                    out.push(c);
                }
                out.push('%');
                out
            })
            .collect()
    }

    /// Whether entries follow a page of `shown` among `total`.
    #[must_use]
    pub fn goes_on(&self, shown: usize, total: u64) -> bool {
        shown > 0 && u64::from(self.offset) + (shown as u64) < total
    }
}

/// `text` without case nor the usual accents, as the function `plain_text`
/// of the database (migration 65) writes it.
#[must_use]
pub fn plain(text: &str) -> String {
    text.chars()
        .flat_map(char::to_lowercase)
        .map(|c| match c {
            'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' => 'a',
            'ç' => 'c',
            'è' | 'é' | 'ê' | 'ë' => 'e',
            'ì' | 'í' | 'î' | 'ï' => 'i',
            'ñ' => 'n',
            'ò' | 'ó' | 'ô' | 'õ' | 'ö' => 'o',
            'ù' | 'ú' | 'û' | 'ü' => 'u',
            'ý' | 'ÿ' => 'y',
            c => c,
        })
        .collect()
}

/// A decimal number from `least` to `most`: digits only, no sign.
fn number_in(value: &str, least: u32, most: u32) -> Option<u32> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok().filter(|n| (least..=most).contains(n))
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use proptest::prelude::*;

    use super::*;

    proptest! {
        #[test]
        fn a_search_comes_back_as_typed(text in "[^\\p{Cc}]{1,64}") {
            let encoded = text.bytes().fold(String::new(), |mut out, b| {
                write!(out, "%{b:02x}").unwrap();
                out
            });
            prop_assert_eq!(
                Part::parse(Some(&format!("q={encoded}&x={encoded}")), ["x"]),
                Ok((
                    Part { search: Some(text.clone()), ..Part::default() },
                    [Some(text)]
                ))
            );
        }
    }

    #[test]
    fn the_query_is_strict() {
        let parse = |q: &str| Part::parse(Some(q), ["state", "id"]);
        assert_eq!(
            Part::parse(None, ["state"]),
            Ok((Part::default(), [None])),
            "nothing asked"
        );
        assert_eq!(parse("q="), Ok((Part::default(), [None, None])));
        assert_eq!(
            parse("q=l%C3%A9a%20m&id=7&offset=50&limit=25"),
            Ok((
                Part {
                    search: Some("léa m".into()),
                    offset: 50,
                    limit: 25,
                },
                [None, Some("7".into())]
            ))
        );
        for bad in [
            "q=a&q=b",
            "state=a&state=a",
            "x=1",
            "id=%zz",
            "limit=0",
            "limit=201",
            "limit=",
            "limit=5&limit=5",
            "offset=+1",
            "offset=-1",
            "offset=1000001",
            "offset=99999999999999999999",
            "q=%0a",
            "q=%zz",
            &format!("q={}", "a".repeat(MAX_SEARCH + 1)),
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_search_is_plain_words() {
        let patterns = |text: &str| {
            Part {
                search: Some(text.into()),
                ..Part::default()
            }
            .patterns()
        };
        assert_eq!(patterns("  Léa  MÜLLER "), ["%lea%", "%muller%"]);
        assert_eq!(patterns(r"50%_\"), [r"%50\%\_\\%"]);
        assert_eq!(Part::default().patterns(), [""; 0]);
    }

    #[test]
    fn a_page_knows_whether_others_follow() {
        let part = Part {
            offset: 10,
            limit: 5,
            ..Part::default()
        };
        assert!(part.goes_on(5, 16));
        assert!(!part.goes_on(5, 15));
        assert!(!part.goes_on(0, 3));
    }
}
