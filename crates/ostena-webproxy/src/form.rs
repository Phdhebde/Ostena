//! The login form read in the page of the application (ADR-0030,
//! amendment of 2026-12-23): some applications add to their form hidden
//! fields whose name and value change at every display (anti-forgery
//! token). The agent asks for the page itself, takes those fields, and
//! posts them with the account and the secret; nothing of it reaches the
//! browser.
//!
//! The page comes from an equipment that may be compromised: hostile
//! input, fuzzed (`webproxy_form`). What protects the secret is not this
//! reader but the destination, which the page never chooses: the pinned
//! entry origin and the path of the inventory. The reader then refuses
//! rather than guesses: a form sent elsewhere, two forms that ask for the
//! same fields, a nested form, a control attached from outside, and so on.
//!
//! It is a flat reader of tags (WHATWG HTML, § 13.2.5, for what counts
//! here), not a browser: no script is run, no tree is built. It works in
//! one pass over at most [`MAX_PAGE`] bytes; the raw text of `script`,
//! `style`, `textarea`, `title`… and the content of `template` are skipped.

use crate::url::{AppOrigin, UrlRef, classify};

/// Largest login page read.
pub const MAX_PAGE: usize = 256 * 1024;
/// Most hidden fields taken from the form.
pub const MAX_FIELDS: usize = 32;
/// Longest name of a hidden field, once decoded.
pub const MAX_FIELD_NAME: usize = 256;
/// Longest value of a hidden field, once decoded.
pub const MAX_FIELD_VALUE: usize = 16 * 1024;
/// Most bytes of all the hidden fields together.
pub const MAX_FIELDS_BYTES: usize = 64 * 1024;
/// Most attributes of one tag.
const MAX_ATTRIBUTES: usize = 64;
/// Deepest nesting of `template`.
const MAX_DEPTH: usize = 16;

/// Why the login page cannot be used. The texts never quote the page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FormError {
    /// No form has both fields.
    #[error("aucun formulaire ne porte les deux champs configurés")]
    Missing,
    /// Several forms have both fields.
    #[error("plusieurs formulaires portent les champs configurés")]
    Several,
    /// A form inside the form.
    #[error("formulaires imbriqués")]
    Nested,
    /// The form does not end within the page.
    #[error("formulaire non terminé")]
    Unterminated,
    /// `method` is not `post`: the secret would go into the URL.
    #[error("méthode autre que POST")]
    Method,
    /// `enctype` is not `application/x-www-form-urlencoded`.
    #[error("encodage autre que application/x-www-form-urlencoded")]
    Enctype,
    /// `action` names another origin or another path.
    #[error("action vers une autre origine ou un autre chemin que celui configuré")]
    Action,
    /// A control changes where or how the form is sent.
    #[error("bouton qui change la destination (formaction, formmethod, formenctype)")]
    Override,
    /// A control attached with the `form` attribute.
    #[error("champ rattaché par l'attribut form")]
    Attached,
    /// A configured field is repeated, or is not a usable input.
    #[error("champ configuré en double, désactivé ou d'un type inattendu")]
    Field,
    /// A bound is exceeded.
    #[error("page trop complexe (bornes dépassées)")]
    Bounds,
    /// A hidden field that cannot be read safely.
    #[error("champ caché illisible")]
    Value,
}

/// What the form adds to the account and the secret.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct PageFields {
    /// The hidden fields, in the order of the page.
    pub hidden: Vec<(String, String)>,
    /// The name and value of the default submit button, if it has a name.
    pub button: Option<(String, String)>,
}

impl std::fmt::Debug for PageFields {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Anti-forgery tokens: never shown.
        f.debug_struct("PageFields")
            .field("hidden", &self.hidden.len())
            .field("button", &self.button.is_some())
            .finish()
    }
}

/// One tag. The attributes are raw (character references not decoded).
enum Tag<'a> {
    Start(Vec<u8>, Vec<(Vec<u8>, &'a [u8])>),
    End(Vec<u8>),
}

/// The first attribute `name` (a repeated one is ignored, as browsers do).
fn attribute<'a>(attributes: &[(Vec<u8>, &'a [u8])], name: &[u8]) -> Option<&'a [u8]> {
    attributes.iter().find(|(n, _)| n == name).map(|(_, v)| *v)
}

const fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0c)
}

/// Elements whose content is text, up to their end tag. `noscript` is one
/// for a browser that runs scripts, the only one a user has here.
const RAW_TEXT: [&[u8]; 9] = [
    b"script",
    b"style",
    b"textarea",
    b"title",
    b"xmp",
    b"iframe",
    b"noembed",
    b"noframes",
    b"noscript",
];

/// Reads the tags of a page, in one pass.
struct Tags<'a> {
    page: &'a [u8],
    at: usize,
}

impl<'a> Tags<'a> {
    fn new(page: &'a [u8]) -> Self {
        Self { page, at: 0 }
    }

    fn byte(&self) -> Option<u8> {
        self.page.get(self.at).copied()
    }

    /// Moves after the next `end`, or to the end of the page.
    fn skip_past(&mut self, end: &[u8]) {
        let rest = self.page.get(self.at..).unwrap_or_default();
        self.at = rest
            .windows(end.len())
            .position(|w| w == end)
            .map_or(self.page.len(), |i| self.at + i + end.len());
    }

    /// Moves to the end tag of the raw text element `name`.
    fn skip_raw(&mut self, name: &[u8]) {
        while self.at < self.page.len() {
            let rest = &self.page[self.at..];
            let Some(i) = rest.windows(2).position(|w| w == b"</") else {
                break;
            };
            let after = &rest[i + 2..];
            if after
                .get(..name.len())
                .is_some_and(|n| n.eq_ignore_ascii_case(name))
                && after
                    .get(name.len())
                    .is_none_or(|b| is_space(*b) || matches!(b, b'/' | b'>'))
            {
                self.at += i;
                return;
            }
            self.at += i + 2;
        }
        self.at = self.page.len();
    }

    /// A comment, `self.at` after `<!--`.
    fn skip_comment(&mut self) {
        let rest = self.page.get(self.at..).unwrap_or_default();
        if rest.starts_with(b">") {
            self.at += 1;
        } else if rest.starts_with(b"->") {
            self.at += 2;
        } else {
            // One scan: a page may hold thousands of comments.
            let end = rest.windows(3).enumerate().find_map(|(i, w)| match w {
                b"-->" => Some(i + 3),
                b"--!" if rest.get(i + 3) == Some(&b'>') => Some(i + 4),
                _ => None,
            });
            self.at = end.map_or(self.page.len(), |i| self.at + i);
        }
    }

    /// The next tag, `None` at the end of the page (an unfinished tag is
    /// not one).
    fn next(&mut self) -> Result<Option<Tag<'a>>, FormError> {
        loop {
            self.skip_past(b"<");
            let Some(b) = self.byte() else {
                return Ok(None);
            };
            match b {
                b'!' => {
                    self.at += 1;
                    if self.page[self.at..].starts_with(b"--") {
                        self.at += 2;
                        self.skip_comment();
                    } else {
                        self.skip_past(b">");
                    }
                }
                b'?' => self.skip_past(b">"),
                b'/' => {
                    self.at += 1;
                    match self.byte() {
                        Some(b) if b.is_ascii_alphabetic() => {
                            let name = self.name();
                            return Ok(self.attributes()?.map(|_| Tag::End(name)));
                        }
                        Some(_) => self.skip_past(b">"),
                        None => return Ok(None),
                    }
                }
                b if b.is_ascii_alphabetic() => {
                    let name = self.name();
                    let Some(attributes) = self.attributes()? else {
                        return Ok(None);
                    };
                    if RAW_TEXT.contains(&name.as_slice()) {
                        self.skip_raw(&name);
                    } else if name == b"plaintext" {
                        self.at = self.page.len();
                    }
                    return Ok(Some(Tag::Start(name, attributes)));
                }
                // Text.
                _ => {}
            }
        }
    }

    fn name(&mut self) -> Vec<u8> {
        let start = self.at;
        while self
            .byte()
            .is_some_and(|b| !is_space(b) && b != b'/' && b != b'>')
        {
            self.at += 1;
        }
        self.page[start..self.at].to_ascii_lowercase()
    }

    /// The attributes up to `>`; `None` if the page ends before.
    #[allow(clippy::type_complexity)]
    fn attributes(&mut self) -> Result<Option<Vec<(Vec<u8>, &'a [u8])>>, FormError> {
        let mut out = Vec::new();
        loop {
            while self.byte().is_some_and(|b| is_space(b) || b == b'/') {
                self.at += 1;
            }
            match self.byte() {
                None => return Ok(None),
                Some(b'>') => {
                    self.at += 1;
                    return Ok(Some(out));
                }
                Some(_) => {}
            }
            if out.len() == MAX_ATTRIBUTES {
                return Err(FormError::Bounds);
            }
            let start = self.at;
            // A leading `=` belongs to the name.
            self.at += 1;
            while self
                .byte()
                .is_some_and(|b| !is_space(b) && !matches!(b, b'/' | b'>' | b'='))
            {
                self.at += 1;
            }
            let name = self.page[start..self.at].to_ascii_lowercase();
            while self.byte().is_some_and(is_space) {
                self.at += 1;
            }
            let mut value: &[u8] = b"";
            if self.byte() == Some(b'=') {
                self.at += 1;
                while self.byte().is_some_and(is_space) {
                    self.at += 1;
                }
                let quote = self.byte().filter(|b| matches!(b, b'"' | b'\''));
                if quote.is_some() {
                    self.at += 1;
                }
                let start = self.at;
                while self
                    .byte()
                    .is_some_and(|b| quote.map_or(!is_space(b) && b != b'>', |q| b != q))
                {
                    self.at += 1;
                }
                value = &self.page[start..self.at];
                if quote.is_some() {
                    if self.byte().is_none() {
                        return Ok(None);
                    }
                    self.at += 1;
                }
            }
            out.push((name, value));
        }
    }
}

/// An attribute value, its character references decoded: numeric ones,
/// `&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;` and `&nbsp;`. Another named
/// reference is refused; a `&` that starts none is itself.
fn decode(raw: &[u8], max: usize) -> Result<String, FormError> {
    let text = std::str::from_utf8(raw).map_err(|_| FormError::Value)?;
    let mut out = String::with_capacity(text.len().min(max));
    let mut rest = text;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i + 1..];
        let name_len = rest
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'#')
            .count();
        let name = &rest[..name_len];
        if name.is_empty() || !rest[name_len..].starts_with(';') {
            // `&#38` without its semicolon is a reference for a browser.
            if name.starts_with('#') {
                return Err(FormError::Value);
            }
            out.push('&');
            continue;
        }
        out.push(match name {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            "nbsp" => '\u{a0}',
            _ => numeric(name).ok_or(FormError::Value)?,
        });
        rest = &rest[name_len + 1..];
    }
    out.push_str(rest);
    if out.len() > max {
        return Err(FormError::Bounds);
    }
    Ok(out)
}

/// `#38` or `#x26`; the code points HTML replaces are refused.
fn numeric(name: &str) -> Option<char> {
    let digits = name.strip_prefix('#')?;
    let code = match digits.strip_prefix(['x', 'X']) {
        Some(hex) if hex.bytes().all(|b| b.is_ascii_hexdigit()) => u32::from_str_radix(hex, 16),
        None if digits.bytes().all(|b| b.is_ascii_digit()) => digits.parse::<u32>(),
        _ => return None,
    }
    .ok()?;
    char::from_u32(code).filter(|c| *c != '\0' && !(0x80..0xa0).contains(&u32::from(*c)))
}

/// A form being read.
#[derive(Default)]
struct Open {
    attributes: FormAttributes,
    fields: PageFields,
    bytes: usize,
    has_button: bool,
    users: usize,
    passwords: usize,
    /// The first reason to refuse the form, if it is the one chosen.
    refusal: Option<FormError>,
}

/// The attributes of the form that count, raw.
#[derive(Default)]
struct FormAttributes {
    id: Option<Vec<u8>>,
    method: Vec<u8>,
    enctype: Vec<u8>,
    action: Vec<u8>,
}

impl Open {
    fn new(attributes: &[(Vec<u8>, &[u8])]) -> Self {
        let get = |n: &[u8]| attribute(attributes, n).unwrap_or_default().to_vec();
        Self {
            attributes: FormAttributes {
                id: attribute(attributes, b"id").map(<[u8]>::to_vec),
                method: get(b"method"),
                enctype: get(b"enctype"),
                action: get(b"action"),
            },
            ..Self::default()
        }
    }

    fn refuse(&mut self, why: FormError) {
        self.refusal.get_or_insert(why);
    }

    /// Adds a control of the form.
    fn control(
        &mut self,
        element: &[u8],
        attributes: &[(Vec<u8>, &[u8])],
        user_field: &str,
        password_field: &str,
    ) {
        if attributes.iter().any(|(n, _)| {
            matches!(
                n.as_slice(),
                b"formaction" | b"formmethod" | b"formenctype" | b"formtarget"
            )
        }) {
            self.refuse(FormError::Override);
        }
        if attribute(attributes, b"form").is_some() {
            self.refuse(FormError::Attached);
        }
        let name = match decode(
            attribute(attributes, b"name").unwrap_or_default(),
            MAX_FIELD_NAME,
        ) {
            Ok(name) => name,
            Err(e) => return self.refuse(e),
        };
        let disabled = attribute(attributes, b"disabled").is_some();
        let kind = attribute(attributes, b"type")
            .unwrap_or_default()
            .to_ascii_lowercase();
        let input = element == b"input";
        let (user, password) = (name == user_field, name == password_field);
        if user || password {
            // Unknown types are texts, for a browser.
            let usable = input
                && !disabled
                && if password {
                    kind == b"password"
                } else {
                    !matches!(
                        kind.as_slice(),
                        b"hidden"
                            | b"password"
                            | b"checkbox"
                            | b"radio"
                            | b"file"
                            | b"submit"
                            | b"image"
                            | b"reset"
                            | b"button"
                    )
                };
            self.users += usize::from(user);
            self.passwords += usize::from(password);
            if !usable || self.users > 1 || self.passwords > 1 {
                self.refuse(FormError::Field);
            }
            return;
        }
        if disabled {
            return;
        }
        let button = if input {
            kind == b"submit"
        } else {
            element == b"button" && !matches!(kind.as_slice(), b"reset" | b"button")
        };
        let hidden = input && kind == b"hidden";
        if !hidden && (!button || self.has_button) {
            return;
        }
        // The first submit button is the default one: a user who presses
        // Enter sends its name and value.
        self.has_button |= button;
        if name.is_empty() {
            return;
        }
        let value = match decode(
            attribute(attributes, b"value").unwrap_or_default(),
            MAX_FIELD_VALUE,
        ) {
            Ok(value) => value,
            Err(e) => return self.refuse(e),
        };
        self.bytes += name.len() + value.len();
        if self.bytes > MAX_FIELDS_BYTES || (hidden && self.fields.hidden.len() == MAX_FIELDS) {
            return self.refuse(FormError::Bounds);
        }
        if hidden {
            self.fields.hidden.push((name, value));
        } else {
            self.fields.button = Some((name, value));
        }
    }
}

/// The controls a form may have.
fn is_control(name: &[u8]) -> bool {
    matches!(name, b"input" | b"button" | b"select" | b"textarea")
}

/// Finds in `page` the only form that has the fields `user_field` and
/// `password_field`, and what it sends besides them. `path` is the path the
/// inventory gives (page and destination), on `origin`.
///
/// # Errors
///
/// [`FormError`]: the secret must then not be sent.
pub fn login_form(
    page: &[u8],
    origin: &AppOrigin,
    path: &str,
    user_field: &str,
    password_field: &str,
) -> Result<PageFields, FormError> {
    if page.len() > MAX_PAGE {
        return Err(FormError::Bounds);
    }
    let mut tags = Tags::new(page);
    let mut open: Option<Open> = None;
    let mut chosen: Option<Open> = None;
    // `form` attributes of controls outside any form.
    let mut attached: Vec<Vec<u8>> = Vec::new();
    let mut base = false;
    let mut depth = 0usize;
    while let Some(tag) = tags.next()? {
        match tag {
            Tag::Start(name, _) if name == b"template" => {
                depth += 1;
                if depth > MAX_DEPTH {
                    return Err(FormError::Bounds);
                }
            }
            Tag::End(name) if name == b"template" => depth = depth.saturating_sub(1),
            _ if depth > 0 => {}
            Tag::Start(name, attributes) => match name.as_slice() {
                b"form" => match &mut open {
                    Some(form) => form.refuse(FormError::Nested),
                    None => open = Some(Open::new(&attributes)),
                },
                b"base" => base |= attribute(&attributes, b"href").is_some(),
                name if is_control(name) => match &mut open {
                    Some(form) => form.control(name, &attributes, user_field, password_field),
                    None => {
                        if let Some(id) = attribute(&attributes, b"form") {
                            if attached.len() == MAX_ATTRIBUTES {
                                return Err(FormError::Bounds);
                            }
                            attached.push(id.to_vec());
                        }
                    }
                },
                _ => {}
            },
            Tag::End(name) if name == b"form" => {
                if let Some(form) = open.take()
                    && form.users > 0
                    && form.passwords > 0
                    && chosen.replace(form).is_some()
                {
                    return Err(FormError::Several);
                }
            }
            Tag::End(_) => {}
        }
    }
    if open.is_some_and(|f| f.users > 0 && f.passwords > 0) || depth > 0 {
        return Err(FormError::Unterminated);
    }
    let form = chosen.ok_or(FormError::Missing)?;
    if let Some(why) = form.refusal {
        return Err(why);
    }
    let attributes = form.attributes;
    if attributes.id.is_some_and(|id| attached.contains(&id)) {
        return Err(FormError::Attached);
    }
    if !attributes.method.eq_ignore_ascii_case(b"post") {
        return Err(FormError::Method);
    }
    if !attributes.enctype.is_empty()
        && !attributes
            .enctype
            .eq_ignore_ascii_case(b"application/x-www-form-urlencoded")
    {
        return Err(FormError::Enctype);
    }
    if !action_allowed(&attributes.action, base, origin, path) {
        return Err(FormError::Action);
    }
    Ok(form.fields)
}

/// Whether `action`, read in the page at `path` of `origin`, designates
/// that same path: absent or empty, relative or absolute. A query, if it
/// has one, must be the configured one.
fn action_allowed(raw: &[u8], base: bool, origin: &AppOrigin, path: &str) -> bool {
    let Ok(action) = decode(raw, crate::url::MAX_URL) else {
        return false;
    };
    // The address of the page, whatever `base` says.
    if action.is_empty() {
        return true;
    }
    let Some(target) = resolve(&action, origin, path) else {
        return false;
    };
    // `base` would move a relative action.
    if base && !action.contains("//") {
        return false;
    }
    let (wanted, wanted_query) = split_query(path);
    let (got, got_query) = split_query(&target);
    got == wanted && (got_query.is_none() || got_query == wanted_query)
}

fn split_query(path: &str) -> (&str, Option<&str>) {
    path.split_once('?')
        .map_or((path, None), |(p, q)| (p, Some(q)))
}

/// The path (and query) on `origin` that `url` designates from the
/// document at `path`; `None` for another origin or for a form this
/// reader does not follow (dot segments included).
pub(crate) fn resolve(url: &str, origin: &AppOrigin, path: &str) -> Option<String> {
    let rest = match classify(url).ok()? {
        UrlRef::Https { host, port, rest } => {
            if !origin.matches(&host, port) {
                return None;
            }
            if rest.starts_with('/') {
                rest.to_owned()
            } else {
                format!("/{rest}")
            }
        }
        UrlRef::Relative => {
            let document = split_query(path).0;
            match url.bytes().next()? {
                b'/' => url.to_owned(),
                b'?' | b'#' => format!("{document}{url}"),
                _ => {
                    let directory = &document[..=document.rfind('/')?];
                    format!("{directory}{}", url.strip_prefix("./").unwrap_or(url))
                }
            }
        }
    };
    let target = rest.split('#').next().unwrap_or_default().to_owned();
    let path = split_query(&target).0.to_ascii_lowercase();
    let dots = path
        .split('/')
        .any(|s| matches!(s.replace("%2e", ".").as_str(), "." | ".."));
    (!dots && !path.contains("//") && !path.contains('\\')).then_some(target)
}

/// Whether `page` (the first bytes of it are enough) still asks for the
/// secret: an `input` of type `password` named `password_field`. An
/// application that refuses an account shows its login page again, often
/// with status 200.
pub fn asks_for_password(page: &[u8], password_field: &str) -> bool {
    let mut tags = Tags::new(&page[..page.len().min(MAX_PAGE)]);
    loop {
        match tags.next() {
            Ok(Some(Tag::Start(name, attributes))) => {
                if name == b"input"
                    && attribute(&attributes, b"type")
                        .is_some_and(|t| t.eq_ignore_ascii_case(b"password"))
                    && attribute(&attributes, b"name").is_some_and(|n| {
                        decode(n, MAX_FIELD_NAME).is_ok_and(|n| n == password_field)
                    })
                {
                    return true;
                }
            }
            Ok(Some(Tag::End(_))) => {}
            // The bounds only protect this reader: it cannot tell.
            Ok(None) | Err(_) => return false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// The login page of `OPNsense` 26.7 (`authgui.inc`, `csrf.inc`), reduced:
    /// the hidden field is written right after the tag of the form.
    fn opnsense(key: &str, token: &str) -> String {
        format!(
            r#"<!doctype html>
<html lang="en" class="no-js"><head><meta charset="UTF-8" />
<script src="/ui/js/jquery-3.5.1.min.js"></script>
<script>
  $( document ).ready(function() {{ if (1 < 2) {{ $.ajaxSetup({{ 'beforeSend': function(xhr) {{
    xhr.setRequestHeader("X-CSRFToken", "{token}" ); }} }}); }} }});
</script></head>
<body class="page-login"><div class="container"><main class="login-modal-container">
<div id="inputerrors" class="text-danger">&nbsp;</div><br />
<form class="clearfix" id="iform" name="iform" method="post" autocomplete="off"><input type="hidden" name="{key}" value="{token}" autocomplete="new-password" />
<label for="usernamefld">Username:</label>
<input id="usernamefld" type="text" name="usernamefld" class="form-control user" tabindex="1" autofocus="autofocus" />
<input id="passwordfld" type="password" name="passwordfld" class="form-control pwd" tabindex="2" />
<button type="submit" name="login" value="1" class="btn btn-primary pull-right">Login</button>
</form></main></div></body></html>"#
        )
    }

    fn origin() -> AppOrigin {
        AppOrigin::parse("https://192.168.1.1").unwrap()
    }

    fn read(page: &str) -> Result<PageFields, FormError> {
        login_form(page.as_bytes(), &origin(), "/login", "u", "p")
    }

    const INPUTS: &str = r"<input name=u><input type=password name=p>";

    #[test]
    fn the_token_of_opnsense_is_read() {
        let page = opnsense("Xk-_1", "tok_-en");
        let fields = login_form(
            page.as_bytes(),
            &origin(),
            "/",
            "usernamefld",
            "passwordfld",
        )
        .unwrap();
        assert_eq!(fields.hidden, [("Xk-_1".to_owned(), "tok_-en".to_owned())]);
        assert_eq!(fields.button, Some(("login".to_owned(), "1".to_owned())));
        assert!(!format!("{fields:?}").contains("tok"));
        assert!(asks_for_password(page.as_bytes(), "passwordfld"));
        assert!(!asks_for_password(page.as_bytes(), "usernamefld"));
        assert!(!asks_for_password(b"<h1>Dashboard</h1>", "passwordfld"));
    }

    #[test]
    fn what_sends_the_secret_elsewhere_is_refused() {
        let form = |attributes: &str, more: &str| {
            format!("<form method=post {attributes}>{INPUTS}{more}</form>")
        };
        for (page, why) in [
            (
                form("action='https://evil.example/login'", ""),
                FormError::Action,
            ),
            (form("action='//evil.example/login'", ""), FormError::Action),
            (
                form("action='http://192.168.1.1/login'", ""),
                FormError::Action,
            ),
            (
                form("action='https://192.168.1.1:8443/login'", ""),
                FormError::Action,
            ),
            (
                form("action='https://192.168.1.1@evil.example/login'", ""),
                FormError::Action,
            ),
            (form("action='/other'", ""), FormError::Action),
            (form("action='/login?to=evil'", ""), FormError::Action),
            (form("action='/x/../login'", ""), FormError::Action),
            (
                form("action='&#47;&#x2f;evil.example/login'", ""),
                FormError::Action,
            ),
            (
                form("action='\\\\evil.example/login'", ""),
                FormError::Action,
            ),
            (form("action='java&#9;script:1'", ""), FormError::Action),
            (
                form("", "<button formaction='https://evil.example/'>ok</button>"),
                FormError::Override,
            ),
            (
                form("", "<input type=image FORMACTION=//evil.example>"),
                FormError::Override,
            ),
            (
                form("", "<button formmethod=get>ok</button>"),
                FormError::Override,
            ),
            (form("enctype=text/plain", ""), FormError::Enctype),
            (format!("<form>{INPUTS}</form>"), FormError::Method),
            (
                format!("<form method=get>{INPUTS}</form>"),
                FormError::Method,
            ),
            (
                format!("<form method=dialog>{INPUTS}</form>"),
                FormError::Method,
            ),
            (
                format!(
                    "<base href='https://evil.example/'>{}",
                    form("action=login", "")
                ),
                FormError::Action,
            ),
        ] {
            assert_eq!(read(&page), Err(why), "{page}");
        }
    }

    #[test]
    fn what_is_ambiguous_is_refused() {
        let one = format!("<form method=post id=f>{INPUTS}</form>");
        for (page, why) in [
            (String::new(), FormError::Missing),
            (
                "<form method=post><input name=u></form>".into(),
                FormError::Missing,
            ),
            (format!("{one}{one}"), FormError::Several),
            (
                format!("<form method=post><form action=//evil.example>{INPUTS}</form>"),
                FormError::Nested,
            ),
            (
                format!("<form method=post>{INPUTS}"),
                FormError::Unterminated,
            ),
            (
                format!("<form method=post>{INPUTS}<input name=p type=password></form>"),
                FormError::Field,
            ),
            (
                format!("<form method=post>{INPUTS}<input name=u type=hidden value=root></form>"),
                FormError::Field,
            ),
            (
                format!("<form method=post>{INPUTS}<select name=u></select></form>"),
                FormError::Field,
            ),
            (
                "<form method=post><input name=u><input name=p></form>".into(),
                FormError::Field,
            ),
            (
                "<form method=post><input name=u><input name=p type=password disabled></form>"
                    .into(),
                FormError::Field,
            ),
            (
                format!("{one}<input form=f name=x type=hidden>"),
                FormError::Attached,
            ),
            (
                format!("<form method=post>{INPUTS}<input form=g name=x></form>"),
                FormError::Attached,
            ),
            (
                format!(
                    "<form method=post>{INPUTS}<input type=hidden name=a value='&bogus;'></form>"
                ),
                FormError::Value,
            ),
            (
                format!(
                    "<form method=post>{INPUTS}{}</form>",
                    "<input type=hidden name=a>".repeat(MAX_FIELDS + 1)
                ),
                FormError::Bounds,
            ),
            ("<template>".repeat(MAX_DEPTH + 1), FormError::Bounds),
            (
                format!("<p {}>", "a ".repeat(MAX_ATTRIBUTES + 1)),
                FormError::Bounds,
            ),
            (" ".repeat(MAX_PAGE + 1), FormError::Bounds),
        ] {
            assert_eq!(read(&page), Err(why), "{}", &page[..page.len().min(200)]);
        }
        let latin1 = [
            b"<form method=post><input name=u><input type=password name=p><input type=hidden name=t value='".as_slice(),
            &[0xe9],
            b"'></form>",
        ]
        .concat();
        assert_eq!(
            login_form(&latin1, &origin(), "/login", "u", "p"),
            Err(FormError::Value)
        );
    }

    #[test]
    fn what_a_browser_does_not_see_is_ignored() {
        let decoy = format!("<form method=post action=//evil.example>{INPUTS}</form>");
        let page = format!(
            "<!-- {decoy} --!><script>{decoy}</script ><textarea>{decoy}</TEXTAREA>\
             <template>{decoy}<template></template></template><noscript>{decoy}</noscript>\
             <form><input name=q></form>\
             <FORM METHOD='POST' ACTION='https://192.168.1.1/login#top'>{INPUTS}\
             <input type=HIDDEN name='a&amp;b' value=\"1&quot;&#x3e;&2=&copy=\">\
             <input type=hidden value=unnamed><input type=hidden name=off disabled>\
             <button type=button name=eye></button><input type=submit name=go value=Go>\
             <input type=submit name=cancel></form>"
        );
        let fields = read(&page).unwrap();
        assert_eq!(
            fields.hidden,
            [("a&b".to_owned(), "1\">&2=&copy=".to_owned())]
        );
        assert_eq!(fields.button, Some(("go".to_owned(), "Go".to_owned())));
    }

    #[test]
    fn actions_that_name_the_configured_path() {
        let ok = |action: &str, base: bool, path: &str| {
            action_allowed(action.as_bytes(), base, &origin(), path)
        };
        assert!(ok("", true, "/a/login"));
        assert!(ok("login", false, "/a/login"));
        assert!(ok("./login", false, "/a/login"));
        assert!(!ok("login", true, "/a/login"));
        assert!(ok("/a/login", false, "/a/login?x=1"));
        assert!(ok("?x=1", false, "/a/login?x=1"));
        assert!(!ok("?x=2", false, "/a/login?x=1"));
        assert!(!ok("/a/%2e%2e/a/login", false, "/a/login"));
        assert!(ok("https://192.168.1.1", false, "/"));
    }

    /// The largest pages made of what costs the most to skip.
    #[test]
    fn the_reader_is_linear() {
        for unit in [
            "<!--a-->",
            "<!--",
            "<script></",
            "</",
            "<a b=",
            "<",
            "<textarea></textarea>",
        ] {
            let page = unit.repeat(MAX_PAGE / unit.len());
            let started = std::time::Instant::now();
            assert!(read(&page).is_err());
            assert!(started.elapsed().as_secs() < 5, "{unit}");
        }
    }

    proptest! {
        /// Whatever the token, it is read back exactly; the bytes a browser
        /// would write are escaped by the page.
        #[test]
        fn a_hidden_field_round_trips(name in "[ -~é]{1,20}", value in "\\PC{0,60}") {
            prop_assume!(!["u", "p"].contains(&name.as_str()));
            let escape = |s: &str| s.replace('&', "&amp;").replace('"', "&quot;");
            let page = format!(
                "<form method=post><input type=hidden name=\"{}\" value=\"{}\">{INPUTS}</form>",
                escape(&name), escape(&value)
            );
            prop_assert_eq!(read(&page).unwrap().hidden, vec![(name, value)]);
        }

        /// Whatever is around the form, an action accepted resolves to the
        /// configured path of the pinned origin.
        #[test]
        fn an_accepted_action_is_the_configured_path(action in "[a-z:/?#.@%&;\\\\2e]{0,24}") {
            if action_allowed(action.as_bytes(), false, &origin(), "/a") && !action.is_empty() {
                let decoded = decode(action.as_bytes(), 8192).unwrap();
                let target = resolve(&decoded, &origin(), "/a").unwrap();
                prop_assert_eq!(target.trim_end_matches('?'), "/a");
            }
        }

        /// No input makes the reader panic; its bounds hold.
        #[test]
        fn any_page_is_read_within_its_bounds(page in "(<|>|form|input|/| |=|'|\"|name|u|p|type|hidden|password|method|post|<!--|-->|template|script|&|;|#){0,80}") {
            crate::fuzz::form(page.as_bytes());
        }
    }
}
