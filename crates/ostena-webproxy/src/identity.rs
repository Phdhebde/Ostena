//! The applications that trust Ostena as their identity provider
//! (ADR-0047, section 5): the agent stops the request that one makes to
//! Ostena, has the core answer it, and takes the answer to the application
//! itself. In the proxy, the assertion never reaches the browser of the
//! person; in the isolated browser, it never leaves the bastion.

use std::fmt;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use crate::error::{Code, Denial};
use crate::site::Mapping;
use crate::url::{UrlRef, classify};

/// Delay for the core to answer.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);

/// The answer of the core, for the application.
#[derive(Clone, PartialEq, Eq)]
pub struct Assertion {
    /// The address of the application that takes it.
    pub url: String,
    /// The form to post there (SAML 2.0); `None`: the address is asked as
    /// it is.
    pub form: Option<String>,
}

impl fmt::Debug for Assertion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Assertion")
    }
}

/// An answer on its way: why there is none is a sentence for the person.
pub type Asking<'a> = Pin<Box<dyn Future<Output = Result<Assertion, String>> + Send + 'a>>;

/// Who answers the applications: the core, behind its tunnel.
pub trait Provider: Send + Sync {
    /// Asks with the `parameters` of the application, its query or, by
    /// `post`, its form.
    fn ask(&self, post: bool, parameters: String) -> Asking<'_>;
}

/// The identity provider of a session.
#[derive(Clone)]
pub struct Identity {
    /// Where the application sends its browser.
    pub url: String,
    /// Who answers.
    pub provider: Arc<dyn Provider>,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Identity").field(&self.url).finish()
    }
}

impl Identity {
    /// The query of `url` when it is that of the identity provider.
    pub(crate) fn query<'a>(&self, url: &'a str) -> Option<&'a str> {
        let url = url.split('#').next().unwrap_or_default();
        match url.strip_prefix(self.url.as_str())? {
            "" => Some(""),
            rest => rest.strip_prefix('?'),
        }
    }

    pub(crate) async fn ask(&self, post: bool, parameters: String) -> Result<Assertion, Denial> {
        tokio::time::timeout(ANSWER_TIMEOUT, self.provider.ask(post, parameters))
            .await
            .unwrap_or_else(|_| Err("Ostena n'a pas répondu à temps".into()))
            .map_err(|reason| Denial::new(Code::Assertion, reason))
    }
}

/// The origin of the session that takes `assertion`, by its index, and the
/// path there.
pub(crate) fn taken_by(
    assertion: &Assertion,
    mapping: &Mapping,
) -> Result<(usize, String), Denial> {
    let Ok(UrlRef::Https { host, port, rest }) = classify(&assertion.url) else {
        return Err(Denial::new(Code::Assertion, "adresse de retour illisible"));
    };
    let index = mapping.index_of_upstream(&host, port).ok_or_else(|| {
        Denial::new(
            Code::Assertion,
            "adresse de retour hors des origines de l'application",
        )
    })?;
    let path = rest.split('#').next().unwrap_or_default();
    let slash = if path.starts_with('/') { "" } else { "/" };
    Ok((index, format!("{slash}{path}")))
}

/// The page that posts `assertion` from the isolated browser.
pub(crate) fn posting_page(url: &str, form: &str) -> String {
    let mut fields = String::new();
    for pair in form.split('&') {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        for part in [
            "<input type=\"hidden\" name=\"",
            &escape(&decode(name)),
            "\" value=\"",
            &escape(&decode(value)),
            "\">",
        ] {
            fields.push_str(part);
        }
    }
    format!(
        "<!doctype html>\n<html lang=\"fr\"><head><meta charset=\"utf-8\">\
         <title>Ostena</title></head><body>\
         <form method=\"post\" action=\"{}\">{fields}</form>\
         <script>document.forms[0].submit()</script></body></html>\n",
        escape(url)
    )
}

/// A field of `application/x-www-form-urlencoded`.
fn decode(text: &str) -> String {
    let hex = |b: Option<&u8>| b.and_then(|b| char::from(*b).to_digit(16));
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(b) = bytes.get(at) {
        at += 1;
        match (b, hex(bytes.get(at)), hex(bytes.get(at + 1))) {
            (b'%', Some(high), Some(low)) => {
                out.push(u8::try_from(high * 16 + low).unwrap_or_default());
                at += 2;
            }
            (b'+', ..) => out.push(b' '),
            _ => out.push(*b),
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Nobody;

    impl Provider for Nobody {
        fn ask(&self, _: bool, _: String) -> Asking<'_> {
            Box::pin(std::future::ready(Err("personne".into())))
        }
    }

    #[test]
    fn only_the_address_of_ostena_is_its_own() {
        let identity = Identity {
            url: "https://bastion.example/sso".into(),
            provider: Arc::new(Nobody),
        };
        for (url, query) in [
            ("https://bastion.example/sso?a=b&c#d", Some("a=b&c")),
            ("https://bastion.example/sso", Some("")),
            ("https://bastion.example/ssox?a", None),
            ("https://bastion.example/sso/x?a", None),
            ("https://bastion.example.evil/sso?a", None),
            ("https://bastion.example/#/sso?a", None),
        ] {
            assert_eq!(identity.query(url), query, "{url}");
        }
    }

    #[test]
    fn what_the_page_posts_stays_a_value() {
        let page = posting_page(
            "https://app.example/acs?a&b",
            "SAMLResponse=PHg%2BPA%3D%3D&RelayState=%22%3E%3Cscript%3E+%C3%A9%",
        );
        assert!(page.contains(r#"action="https://app.example/acs?a&amp;b""#));
        assert!(page.contains(r#"name="SAMLResponse" value="PHg+PA==""#));
        assert!(
            page.contains(r#"value="&quot;&gt;&lt;script&gt; é%""#),
            "{page}"
        );
        assert_eq!(page.matches("<script>").count(), 1);
    }
}
