//! A minimal XML parser for the SAML messages, and the exclusive
//! canonicalization of a subtree (`xml-exc-c14n#`, without comments).
//!
//! What a SAML message needs and nothing more: elements, attributes,
//! namespaces, text, comments (dropped), the XML declaration. Refused: any
//! DTD (`<!DOCTYPE`), hence any entity but the five predefined ones and the
//! numeric references; `CDATA` sections; processing instructions; names
//! outside ASCII; a duplicated attribute; more than [`MAX_DEPTH`] levels,
//! [`MAX_ELEMENTS`] elements or [`MAX_XML`] bytes. Line ends are normalized
//! and attribute values normalized as XML 1.0 says, so that the text read
//! is the text canonicalized; adjacent text is one node (a comment does
//! not split a value).

use std::fmt::Write as _;
use std::sync::Arc;

/// Largest document.
pub const MAX_XML: usize = 256 * 1024;
/// Deepest nesting.
pub const MAX_DEPTH: usize = 48;
/// Most elements in a document.
pub const MAX_ELEMENTS: usize = 4096;
/// Most attributes on one element.
pub const MAX_ATTRIBUTES: usize = 64;

/// The namespace of the `xml:` prefix, always bound.
pub const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";

/// Why a document is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum XmlError {
    /// Larger than [`MAX_XML`], deeper than [`MAX_DEPTH`] or with more than
    /// [`MAX_ELEMENTS`] elements.
    #[error("document XML trop grand ou trop profond")]
    TooLarge,
    /// A DTD, an entity, a `CDATA` section or a processing instruction.
    #[error("construction XML refusée (DTD, entité, CDATA, instruction)")]
    Refused,
    /// Not well formed, or an unbound prefix.
    #[error("document XML mal formé")]
    Malformed,
}

/// An attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    /// The prefix, empty for none.
    pub prefix: String,
    /// The local name.
    pub local: String,
    /// The namespace, empty for none.
    pub ns: String,
    /// The normalized value.
    pub value: String,
}

/// A child of an element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Node {
    /// An element.
    Element(Element),
    /// Text (adjacent text merged).
    Text(String),
}

/// An element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Element {
    /// The prefix, empty for none.
    pub prefix: String,
    /// The local name.
    pub local: String,
    /// The namespace, empty for none.
    pub ns: String,
    /// The attributes, namespace declarations excluded.
    pub attributes: Vec<Attribute>,
    /// The children.
    pub children: Vec<Node>,
    /// The namespaces in scope: (prefix, URI), the default one under "".
    scope: Arc<Vec<(String, String)>>,
}

impl Element {
    /// Whether the element is `local` in `ns`.
    pub fn is(&self, ns: &str, local: &str) -> bool {
        self.ns == ns && self.local == local
    }

    /// The value of the attribute `local` without namespace.
    pub fn attribute(&self, local: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|a| a.ns.is_empty() && a.local == local)
            .map(|a| a.value.as_str())
    }

    /// The child elements.
    pub fn elements(&self) -> impl Iterator<Item = &Element> {
        self.children.iter().filter_map(|c| match c {
            Node::Element(e) => Some(e),
            Node::Text(_) => None,
        })
    }

    /// The child elements `local` in `ns`.
    pub fn children_named<'a, 'n>(
        &'a self,
        ns: &'n str,
        local: &'n str,
    ) -> impl Iterator<Item = &'a Element> + use<'a, 'n> {
        self.elements().filter(move |e| e.is(ns, local))
    }

    /// The only child element `local` in `ns`; `None` if there is none or
    /// several.
    pub fn only(&self, ns: &str, local: &str) -> Option<&Element> {
        let mut found = self.children_named(ns, local);
        match (found.next(), found.next()) {
            (Some(e), None) => Some(e),
            _ => None,
        }
    }

    /// The text of the element: its text children, concatenated; `None` if
    /// it has a child element.
    pub fn text(&self) -> Option<String> {
        let mut out = String::new();
        for child in &self.children {
            match child {
                Node::Text(t) => out.push_str(t),
                Node::Element(_) => return None,
            }
        }
        Some(out)
    }

    /// The namespace bound to `prefix` here ("" for the default one).
    pub fn lookup(&self, prefix: &str) -> Option<&str> {
        if prefix == "xml" {
            return Some(XML_NS);
        }
        self.scope
            .iter()
            .rev()
            .find(|(p, _)| p == prefix)
            .map(|(_, u)| u.as_str())
    }

    /// Every element of the subtree, this one first.
    pub fn descendants(&self) -> Vec<&Element> {
        let mut out = vec![self];
        let mut i = 0;
        while let Some(e) = out.get(i).copied() {
            out.extend(e.elements());
            i += 1;
        }
        out
    }
}

/// Parses `bytes` as one XML document: its root element.
///
/// # Errors
///
/// [`XmlError`].
pub fn parse(bytes: &[u8]) -> Result<Element, XmlError> {
    if bytes.len() > MAX_XML {
        return Err(XmlError::TooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| XmlError::Malformed)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if text.chars().any(|c| {
        (c < ' ' && !matches!(c, '\t' | '\n' | '\r')) || c == '\u{fffe}' || c == '\u{ffff}'
    }) {
        return Err(XmlError::Malformed);
    }
    // Line ends (XML 1.0 § 2.11).
    let text = text.replace("\r\n", "\n").replace('\r', "\n");
    let mut p = Parser {
        s: text.as_bytes(),
        i: 0,
        elements: 0,
    };
    if p.starts("<?xml") && p.s.get(5).is_some_and(u8::is_ascii_whitespace) {
        let end = p.find("?>").ok_or(XmlError::Malformed)?;
        p.i = end + 2;
    }
    p.misc()?;
    if !p.starts("<") {
        return Err(XmlError::Malformed);
    }
    let root_scope = Arc::new(Vec::new());
    let root = p.element(&root_scope, 1)?;
    p.misc()?;
    if p.i != p.s.len() {
        return Err(XmlError::Malformed);
    }
    Ok(root)
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
    elements: usize,
}

fn is_name_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_name(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

impl Parser<'_> {
    fn starts(&self, what: &str) -> bool {
        self.s[self.i..].starts_with(what.as_bytes())
    }

    fn find(&self, what: &str) -> Option<usize> {
        self.s[self.i..]
            .windows(what.len())
            .position(|w| w == what.as_bytes())
            .map(|p| p + self.i)
    }

    fn spaces(&mut self) {
        while self.s.get(self.i).is_some_and(u8::is_ascii_whitespace) {
            self.i += 1;
        }
    }

    /// Whitespace and comments; anything else that starts with `<!` or
    /// `<?` is refused.
    fn misc(&mut self) -> Result<(), XmlError> {
        loop {
            self.spaces();
            if self.starts("<!--") {
                self.comment()?;
            } else if self.starts("<!") || self.starts("<?") {
                return Err(XmlError::Refused);
            } else {
                return Ok(());
            }
        }
    }

    fn comment(&mut self) -> Result<(), XmlError> {
        self.i += 4;
        let end = self.find("--").ok_or(XmlError::Malformed)?;
        if self.s.get(end + 2) != Some(&b'>') {
            return Err(XmlError::Malformed);
        }
        self.i = end + 3;
        Ok(())
    }

    /// A name: `prefix:local` or `local`.
    fn qname(&mut self) -> Result<(String, String), XmlError> {
        let start = self.i;
        let mut colon = None;
        if !self.s.get(self.i).copied().is_some_and(is_name_start) {
            return Err(XmlError::Malformed);
        }
        while let Some(&b) = self.s.get(self.i) {
            if b == b':' && colon.is_none() {
                colon = Some(self.i);
                self.i += 1;
                if !self.s.get(self.i).copied().is_some_and(is_name_start) {
                    return Err(XmlError::Malformed);
                }
            } else if is_name(b) {
                self.i += 1;
            } else {
                break;
            }
        }
        let name = std::str::from_utf8(&self.s[start..self.i]).map_err(|_| XmlError::Malformed)?;
        Ok(match colon {
            Some(c) => (
                name[..c - start].to_owned(),
                name[c - start + 1..].to_owned(),
            ),
            None => (String::new(), name.to_owned()),
        })
    }

    /// Text up to `stop` (exclusive), references decoded; in an attribute
    /// value, whitespace characters become spaces.
    fn chars(&mut self, stop: u8, attribute: bool) -> Result<String, XmlError> {
        let mut out = String::new();
        let start = self.i;
        let end = self.s[start..]
            .iter()
            .position(|&b| b == stop)
            .map(|p| p + start)
            .ok_or(XmlError::Malformed)?;
        let raw = std::str::from_utf8(&self.s[start..end]).map_err(|_| XmlError::Malformed)?;
        let mut rest = raw;
        while let Some(amp) = rest.find('&') {
            push_literal(&mut out, &rest[..amp], attribute)?;
            let after = &rest[amp + 1..];
            let semi = after.find(';').ok_or(XmlError::Malformed)?;
            out.push(reference(&after[..semi])?);
            rest = &after[semi + 1..];
        }
        push_literal(&mut out, rest, attribute)?;
        self.i = end;
        Ok(out)
    }

    /// The attributes of a start tag, up to its end: the attributes, the
    /// namespace declarations, and whether the element is empty (`/>`).
    #[expect(clippy::type_complexity)]
    fn attributes(
        &mut self,
    ) -> Result<(Vec<(String, String, String)>, Vec<(String, String)>, bool), XmlError> {
        let mut raw: Vec<(String, String, String)> = Vec::new();
        let mut declared: Vec<(String, String)> = Vec::new();
        let empty = loop {
            let before = self.i;
            self.spaces();
            if self.starts("/>") {
                self.i += 2;
                break true;
            }
            if self.starts(">") {
                self.i += 1;
                break false;
            }
            if self.i == before {
                return Err(XmlError::Malformed);
            }
            let (ap, al) = self.qname()?;
            self.spaces();
            if self.s.get(self.i) != Some(&b'=') {
                return Err(XmlError::Malformed);
            }
            self.i += 1;
            self.spaces();
            let quote = *self.s.get(self.i).ok_or(XmlError::Malformed)?;
            if quote != b'"' && quote != b'\'' {
                return Err(XmlError::Malformed);
            }
            self.i += 1;
            let value = self.chars(quote, true)?;
            self.i += 1;
            let ns_prefix = match (ap.as_str(), al.as_str()) {
                ("", "xmlns") => Some(String::new()),
                ("xmlns", p) => Some(p.to_owned()),
                _ => None,
            };
            if let Some(p) = ns_prefix {
                if p == "xmlns"
                    || (p == "xml") != (value == XML_NS)
                    || (!p.is_empty() && value.is_empty())
                    || declared.iter().any(|(d, _)| *d == p)
                {
                    return Err(XmlError::Malformed);
                }
                declared.push((p, value));
            } else {
                if raw.iter().any(|(p, l, _)| *p == ap && *l == al) {
                    return Err(XmlError::Malformed);
                }
                raw.push((ap, al, value));
            }
            if raw.len() + declared.len() > MAX_ATTRIBUTES {
                return Err(XmlError::TooLarge);
            }
        };
        Ok((raw, declared, empty))
    }

    fn element(
        &mut self,
        parent_scope: &Arc<Vec<(String, String)>>,
        depth: usize,
    ) -> Result<Element, XmlError> {
        self.elements += 1;
        if depth > MAX_DEPTH || self.elements > MAX_ELEMENTS {
            return Err(XmlError::TooLarge);
        }
        self.i += 1; // '<'
        let (prefix, local) = self.qname()?;
        let (raw, declared, empty) = self.attributes()?;
        let scope = if declared.iter().all(|(p, _)| p == "xml") {
            parent_scope.clone()
        } else {
            let mut s = (**parent_scope).clone();
            s.extend(declared.into_iter().filter(|(p, _)| p != "xml"));
            Arc::new(s)
        };
        let resolve = |p: &str| -> Result<String, XmlError> {
            if p == "xml" {
                return Ok(XML_NS.to_owned());
            }
            scope
                .iter()
                .rev()
                .find(|(d, _)| d == p)
                .map(|(_, u)| u.clone())
                .ok_or(XmlError::Malformed)
        };
        let ns = if prefix.is_empty() {
            resolve("").unwrap_or_default()
        } else {
            resolve(&prefix)?
        };
        let mut attributes = Vec::with_capacity(raw.len());
        for (ap, al, value) in raw {
            let ans = if ap.is_empty() {
                String::new()
            } else {
                resolve(&ap)?
            };
            if attributes
                .iter()
                .any(|a: &Attribute| !ans.is_empty() && a.ns == ans && a.local == al)
            {
                return Err(XmlError::Malformed);
            }
            attributes.push(Attribute {
                prefix: ap,
                local: al,
                ns: ans,
                value,
            });
        }
        let mut element = Element {
            prefix,
            local,
            ns,
            attributes,
            children: Vec::new(),
            scope,
        };
        if empty {
            return Ok(element);
        }
        loop {
            if self.starts("</") {
                self.i += 2;
                let (p, l) = self.qname()?;
                self.spaces();
                if p != element.prefix || l != element.local || self.s.get(self.i) != Some(&b'>') {
                    return Err(XmlError::Malformed);
                }
                self.i += 1;
                return Ok(element);
            }
            if self.starts("<!--") {
                self.comment()?;
            } else if self.starts("<!") || self.starts("<?") {
                return Err(XmlError::Refused);
            } else if self.starts("<") {
                let child = self.element(&element.scope, depth + 1)?;
                element.children.push(Node::Element(child));
            } else if self.i < self.s.len() {
                let text = self.chars(b'<', false)?;
                if let Some(Node::Text(previous)) = element.children.last_mut() {
                    previous.push_str(&text);
                } else {
                    element.children.push(Node::Text(text));
                }
            } else {
                return Err(XmlError::Malformed);
            }
        }
    }
}

fn push_literal(out: &mut String, text: &str, attribute: bool) -> Result<(), XmlError> {
    // A literal `<` is refused in a value (a reference may give one);
    // `]]>` in text.
    if (attribute && text.contains('<')) || (!attribute && text.contains("]]>")) {
        return Err(XmlError::Malformed);
    }
    if attribute {
        out.extend(
            text.chars()
                .map(|c| if matches!(c, '\t' | '\n') { ' ' } else { c }),
        );
    } else {
        out.push_str(text);
    }
    Ok(())
}

/// A reference: the five predefined entities and the numeric references.
fn reference(name: &str) -> Result<char, XmlError> {
    let code = match name {
        "lt" => return Ok('<'),
        "gt" => return Ok('>'),
        "amp" => return Ok('&'),
        "apos" => return Ok('\''),
        "quot" => return Ok('"'),
        n if n.starts_with("#x") => u32::from_str_radix(&n[2..], 16),
        n if n.starts_with('#') => n[1..].parse::<u32>(),
        // Any other entity needs a DTD.
        _ => return Err(XmlError::Refused),
    }
    .map_err(|_| XmlError::Malformed)?;
    let c = char::from_u32(code).ok_or(XmlError::Malformed)?;
    if (c < ' ' && !matches!(c, '\t' | '\n' | '\r')) || c == '\u{fffe}' || c == '\u{ffff}' {
        return Err(XmlError::Malformed);
    }
    Ok(c)
}

/// The exclusive canonical form (`http://www.w3.org/2001/10/xml-exc-c14n#`,
/// comments removed) of the subtree of `apex`, without the element
/// `omit` (the enveloped signature), with the prefixes of `inclusive`
/// (`InclusiveNamespaces`, `#default` for the default namespace) treated as
/// in the inclusive form.
pub fn canonicalize(apex: &Element, omit: Option<&Element>, inclusive: &[&str]) -> Vec<u8> {
    let mut out = String::new();
    render(apex, omit, inclusive, &[], &mut out);
    out.into_bytes()
}

fn render(
    e: &Element,
    omit: Option<&Element>,
    inclusive: &[&str],
    rendered: &[(String, String)],
    out: &mut String,
) {
    let lookup_rendered = |p: &str| {
        rendered
            .iter()
            .rev()
            .find(|(d, _)| d == p)
            .map(|(_, u)| u.as_str())
    };
    // The prefixes this element needs: its own, those of its attributes,
    // and the inclusive ones in scope.
    let mut needed: Vec<&str> = vec![e.prefix.as_str()];
    needed.extend(
        e.attributes
            .iter()
            .filter(|a| !a.prefix.is_empty())
            .map(|a| a.prefix.as_str()),
    );
    for p in inclusive {
        let p = if *p == "#default" { "" } else { p };
        if e.scope.iter().any(|(d, _)| d == p) {
            needed.push(p);
        }
    }
    needed.sort_unstable();
    needed.dedup();
    let mut declarations: Vec<(String, String)> = Vec::new();
    for p in needed {
        if p == "xml" {
            continue;
        }
        let uri = e.lookup(p).unwrap_or("");
        let shown = lookup_rendered(p).unwrap_or("");
        if uri != shown {
            declarations.push((p.to_owned(), uri.to_owned()));
        }
    }
    out.push('<');
    push_qname(out, &e.prefix, &e.local);
    for (p, uri) in &declarations {
        if p.is_empty() {
            out.push_str(" xmlns=\"");
        } else {
            let _ = write!(out, " xmlns:{p}=\"");
        }
        escape_attribute(out, uri);
        out.push('"');
    }
    let mut attributes: Vec<&Attribute> = e.attributes.iter().collect();
    attributes.sort_by(|a, b| (&a.ns, &a.local).cmp(&(&b.ns, &b.local)));
    for a in attributes {
        out.push(' ');
        push_qname(out, &a.prefix, &a.local);
        out.push_str("=\"");
        escape_attribute(out, &a.value);
        out.push('"');
    }
    out.push('>');
    let mut scope: Vec<(String, String)>;
    let rendered = if declarations.is_empty() {
        rendered
    } else {
        scope = rendered.to_vec();
        scope.extend(declarations);
        &scope
    };
    for child in &e.children {
        match child {
            Node::Text(t) => escape_text(out, t),
            Node::Element(c) => {
                if omit.is_some_and(|o| std::ptr::eq(o, c)) {
                    continue;
                }
                render(c, omit, inclusive, rendered, out);
            }
        }
    }
    out.push_str("</");
    push_qname(out, &e.prefix, &e.local);
    out.push('>');
}

fn push_qname(out: &mut String, prefix: &str, local: &str) {
    if !prefix.is_empty() {
        out.push_str(prefix);
        out.push(':');
    }
    out.push_str(local);
}

fn escape_text(out: &mut String, text: &str) {
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
    }
}

fn escape_attribute(out: &mut String, text: &str) {
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c14n(xml: &str) -> String {
        String::from_utf8(canonicalize(&parse(xml.as_bytes()).unwrap(), None, &[])).unwrap()
    }

    #[test]
    fn documents_are_parsed_strictly() {
        let root = parse(
            br#"<?xml version="1.0" encoding="UTF-8"?>
<!-- before --><a:r xmlns:a="urn:a" x='1 &amp; &#x41;'><a:c>t<!-- in -->u</a:c><d/></a:r>"#,
        )
        .unwrap();
        assert!(root.is("urn:a", "r"));
        assert_eq!(root.attribute("x"), Some("1 & A"));
        let c = root.only("urn:a", "c").unwrap();
        assert_eq!(c.text().as_deref(), Some("tu"));
        assert_eq!(root.descendants().len(), 3);
        for bad in [
            &b"<!DOCTYPE r [<!ENTITY e \"x\">]><r>&e;</r>"[..],
            b"<r>&e;</r>",
            b"<r><![CDATA[x]]></r>",
            b"<r><?pi x?></r>",
            b"<?pi x?><r/>",
        ] {
            assert_eq!(parse(bad), Err(XmlError::Refused), "{bad:?}");
        }
        for bad in [
            &b"<r>"[..],
            b"<r></s>",
            b"<r a='1' a='2'/>",
            b"<r xmlns:p='urn:x' xmlns:q='urn:x' p:a='1' q:a='2'/>",
            b"<p:r/>",
            b"<r/><r/>",
            b"<r>\x01</r>",
            b"<r a='<'/>",
            b"<r>&#0;</r>",
            b"<r xmlns:p=''/>",
            b"",
            b"text",
        ] {
            assert_eq!(parse(bad), Err(XmlError::Malformed), "{bad:?}");
        }
        let deep = "<a>".repeat(MAX_DEPTH + 1) + &"</a>".repeat(MAX_DEPTH + 1);
        assert_eq!(parse(deep.as_bytes()), Err(XmlError::TooLarge));
    }

    #[test]
    fn exclusive_canonicalization() {
        // Examples in the spirit of the W3C recommendations: attribute
        // order, empty elements, unused namespaces dropped, escaping.
        assert_eq!(
            c14n(r#"<r xmlns="urn:d" xmlns:u="urn:unused" b="2" a="1"><e/></r>"#),
            r#"<r xmlns="urn:d" a="1" b="2"><e></e></r>"#
        );
        assert_eq!(
            c14n("<r xmlns:p=\"urn:p\" p:z=\"&#9;\r\n\" a=\"&lt;&quot;\">&gt;&#xD;</r>"),
            "<r xmlns:p=\"urn:p\" a=\"&lt;&quot;\" p:z=\"&#x9; \">&gt;&#xD;</r>"
        );
        // A prefix declared above but used only below is declared where used.
        assert_eq!(
            c14n(r#"<a:r xmlns:a="urn:a" xmlns:b="urn:b"><b:c><b:d/></b:c></a:r>"#),
            r#"<a:r xmlns:a="urn:a"><b:c xmlns:b="urn:b"><b:d></b:d></b:c></a:r>"#
        );
        // Default namespace undeclared below a declared one.
        assert_eq!(
            c14n(r#"<r xmlns="urn:d"><c xmlns=""/></r>"#),
            r#"<r xmlns="urn:d"><c xmlns=""></c></r>"#
        );
        // A subtree carries the declarations it uses from its ancestors.
        let root =
            parse(br#"<a:r xmlns:a="urn:a" xmlns:x="urn:x"><a:c x:t="1">v</a:c></a:r>"#).unwrap();
        let c = root.only("urn:a", "c").unwrap();
        assert_eq!(
            String::from_utf8(canonicalize(c, None, &[])).unwrap(),
            r#"<a:c xmlns:a="urn:a" xmlns:x="urn:x" x:t="1">v</a:c>"#
        );
        // Inclusive prefixes are kept even unused; an omitted child is gone.
        let root = parse(br#"<r xmlns:xs="urn:xs"><s/><k>v</k></r>"#).unwrap();
        let s = root.elements().next().unwrap();
        assert_eq!(
            String::from_utf8(canonicalize(&root, Some(s), &["xs"])).unwrap(),
            r#"<r xmlns:xs="urn:xs"><k>v</k></r>"#
        );
    }
}
