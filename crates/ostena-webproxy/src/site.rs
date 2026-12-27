//! The session: its public origins and the allowed origins of the
//! application (ADR-0030, sections 3 and 5).

use std::time::Duration;

use ostena_crypto::tls::webapp::{WebTls, WebTrust};
use ostena_scope::{Host, parse_host};

use crate::error::SpecError;
use crate::url::{AppOrigin, UrlRef, classify};

/// Most allowed origins per application.
pub const MAX_ORIGINS: usize = 16;

/// The public side of a session: `https://<token>.<apps_domain>` for the
/// first origin, `https://<token>-<n>.<apps_domain>` for the n-th.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicSite {
    token: String,
    apps_domain: String,
    port: u16,
}

impl PublicSite {
    /// A public site.
    ///
    /// # Errors
    ///
    /// [`SpecError`] if the token is not 26 to 64 characters of `[a-z0-9]`
    /// (128 bits at least in base32), or the domain is not a host name
    /// with a dot.
    pub fn new(token: &str, apps_domain: &str, port: u16) -> Result<Self, SpecError> {
        if !(26..=64).contains(&token.len())
            || !token
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        {
            return Err(SpecError(
                "jeton de session : 26 à 64 caractères [a-z0-9]".into(),
            ));
        }
        // Only the browser goes there: `*.localhost`, which it takes for its
        // own machine, is no target of the agent and suits a trial.
        let (name, local) = match apps_domain.strip_suffix(".localhost") {
            // `parse_host` takes a final dot off.
            Some(name) if !name.ends_with('.') => (name, true),
            _ => (apps_domain, false),
        };
        let domain = match parse_host(name) {
            Ok(Host::Name(name)) if local => format!("{}.localhost", name.as_str()),
            Ok(Host::Name(name)) if !name.is_short() => name.as_str().to_owned(),
            _ => return Err(SpecError("domaine des applications invalide".into())),
        };
        if port == 0 {
            return Err(SpecError("port public nul".into()));
        }
        Ok(Self {
            token: token.to_owned(),
            apps_domain: domain,
            port,
        })
    }

    /// The public host of origin `index`.
    pub fn host(&self, index: usize) -> String {
        if index == 0 {
            format!("{}.{}", self.token, self.apps_domain)
        } else {
            format!("{}-{index}.{}", self.token, self.apps_domain)
        }
    }

    /// The public origin of origin `index`, as the browser serialises it.
    pub fn origin(&self, index: usize) -> String {
        if self.port == 443 {
            format!("https://{}", self.host(index))
        } else {
            format!("https://{}:{}", self.host(index), self.port)
        }
    }

    /// The index of a public host (no port), if it belongs to the session
    /// and `index < count`.
    pub fn index_of_host(&self, host: &str, count: usize) -> Option<usize> {
        let host = host.to_ascii_lowercase();
        let label = host.strip_suffix(&self.apps_domain)?.strip_suffix('.')?;
        if label == self.token {
            return Some(0);
        }
        let n = label.strip_prefix(&self.token)?.strip_prefix('-')?;
        if n.is_empty() || n.starts_with('0') || !n.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        n.parse::<usize>().ok().filter(|n| *n > 0 && *n < count)
    }

    /// The index named by a `Host` header (`host` or `host:port`, the port
    /// being the public one).
    pub fn index_of_authority(&self, authority: &str, count: usize) -> Option<usize> {
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) => (h, p.parse::<u16>().ok()?),
            None => (authority, 443),
        };
        (port == self.port)
            .then(|| self.index_of_host(host, count))
            .flatten()
    }

    /// The index of a public origin as sent by the browser in `Origin`, or
    /// of the origin of a public URL (`Referer`), with the rest of the URL.
    pub fn index_of_url<'a>(&self, url: &'a str, count: usize) -> Option<(usize, &'a str)> {
        let rest = url.strip_prefix("https://")?;
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(end);
        if authority.bytes().any(|b| matches!(b, b'@' | b'%' | b'\\')) {
            return None;
        }
        self.index_of_authority(authority, count).map(|i| (i, tail))
    }
}

/// One allowed origin of the application and how its certificate is
/// trusted.
#[derive(Debug, Clone)]
pub struct OriginSpec {
    /// The origin.
    pub origin: AppOrigin,
    /// Pin or PKI; never nothing.
    pub trust: WebTrust,
    /// TLS 1.3 only, or TLS 1.2 admitted for this application (ADR-0030,
    /// section 6).
    pub tls: WebTls,
}

/// Bounds of a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// TCP connection to one address, then TLS handshake.
    pub connect_timeout: Duration,
    /// From the request sent to the response headers received.
    pub response_timeout: Duration,
    /// Idle connections kept per origin.
    pub max_idle_per_origin: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(5),
            response_timeout: Duration::from_secs(60),
            max_idle_per_origin: 4,
        }
    }
}

/// What the agent gives the engine for one web session.
#[derive(Debug, Clone)]
pub struct SessionSpec {
    /// Session identifier (journal).
    pub session_id: String,
    /// The public side.
    pub site: PublicSite,
    /// The allowed origins, the first one being the entry point.
    pub origins: Vec<OriginSpec>,
    /// Only `GET`, `HEAD` and `OPTIONS`; no WebSocket.
    pub read_only: bool,
    /// Allowed path prefixes of the application; empty allows every path
    /// ([`crate::rights::path_allowed`]).
    pub paths: Vec<String>,
    /// Request bodies `multipart/form-data` or `application/octet-stream`
    /// are relayed.
    pub upload: bool,
    /// Responses `Content-Disposition: attachment` are relayed.
    pub download: bool,
    /// The largest file sent or fetched, in bytes ([`crate::limit`]).
    pub max_file_bytes: Option<u64>,
    /// Bounds.
    pub limits: Limits,
    /// How the agent authenticates to the application (PR 7b2).
    pub auth: crate::auth::AppAuth,
    /// The application trusts Ostena as its identity provider (ADR-0047).
    pub identity: Option<crate::identity::Identity>,
}

impl SessionSpec {
    pub(crate) fn validate(&self) -> Result<(), SpecError> {
        if self.origins.is_empty() || self.origins.len() > MAX_ORIGINS {
            return Err(SpecError(format!(
                "de 1 à {MAX_ORIGINS} origines autorisées"
            )));
        }
        for (i, a) in self.origins.iter().enumerate() {
            if self.origins[..i].iter().any(|b| b.origin == a.origin) {
                return Err(SpecError(format!("origine en double : {}", a.origin)));
            }
        }
        if self.session_id.is_empty()
            || self.session_id.len() > 64
            || !self
                .session_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(SpecError("identifiant de session invalide".into()));
        }
        crate::rights::check_prefixes(&self.paths)?;
        self.auth.validate()?;
        if self.limits.max_idle_per_origin > 64 {
            return Err(SpecError("trop de connexions inactives par origine".into()));
        }
        Ok(())
    }
}

/// The allowed origins and their public names: the translation tables of
/// the rewriting.
#[derive(Debug, Clone)]
pub struct Mapping {
    pub(crate) site: PublicSite,
    pub(crate) origins: Vec<AppOrigin>,
}

impl Mapping {
    /// Builds the tables.
    pub fn new(site: PublicSite, origins: Vec<AppOrigin>) -> Self {
        Self { site, origins }
    }

    /// Number of origins.
    pub fn len(&self) -> usize {
        self.origins.len()
    }

    /// Never true for a valid session.
    pub fn is_empty(&self) -> bool {
        self.origins.is_empty()
    }

    /// The allowed origin at `index`.
    pub fn origin(&self, index: usize) -> Option<&AppOrigin> {
        self.origins.get(index)
    }

    /// The index of the allowed origin `host:port`.
    pub fn index_of_upstream(&self, host: &Host, port: u16) -> Option<usize> {
        self.origins.iter().position(|o| o.matches(host, port))
    }

    /// A URL of the application, translated for the browser: relative
    /// values are kept, absolute ones must name an allowed origin.
    ///
    /// # Errors
    ///
    /// A French reason if the value is malformed or names another origin.
    pub fn to_public(&self, value: &str) -> Result<String, String> {
        match classify(value).map_err(|e| e.to_string())? {
            UrlRef::Relative => Ok(value.to_owned()),
            UrlRef::Https { host, port, rest } => self
                .index_of_upstream(&host, port)
                .map(|i| format!("{}{rest}", self.site.origin(i)))
                .ok_or_else(|| format!("origine hors de la liste : {host}:{port}")),
        }
    }

    /// A public URL or origin from the browser, translated for the
    /// application; `None` if it is not one of the session.
    pub fn to_upstream(&self, value: &str) -> Option<String> {
        let (i, rest) = self.site.index_of_url(value, self.len())?;
        if !value.bytes().all(|b| (0x21..0x7f).contains(&b)) {
            return None;
        }
        Some(format!("{}{rest}", self.origins[i]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "abcdefghijklmnopqrstuvwxyz";

    fn mapping() -> Mapping {
        Mapping::new(
            PublicSite::new(TOKEN, "apps.example", 443).unwrap(),
            vec![
                AppOrigin::parse("https://bmc.lan.example").unwrap(),
                AppOrigin::parse("https://bmc.lan.example:8443").unwrap(),
            ],
        )
    }

    #[test]
    fn public_hosts() {
        let s = PublicSite::new(TOKEN, "Apps.Example.", 443).unwrap();
        assert_eq!(s.host(0), format!("{TOKEN}.apps.example"));
        assert_eq!(s.host(2), format!("{TOKEN}-2.apps.example"));
        assert_eq!(s.index_of_host(&s.host(0).to_uppercase(), 3), Some(0));
        assert_eq!(s.index_of_host(&s.host(2), 3), Some(2));
        assert_eq!(s.index_of_host(&s.host(3), 3), None);
        assert_eq!(s.index_of_host(&format!("{TOKEN}-0.apps.example"), 3), None);
        assert_eq!(
            s.index_of_host(&format!("{TOKEN}-01.apps.example"), 3),
            None
        );
        assert_eq!(s.index_of_host(&format!("x{TOKEN}.apps.example"), 3), None);
        assert_eq!(
            s.index_of_host(&format!("{TOKEN}.apps.example.evil"), 3),
            None
        );
        assert_eq!(s.index_of_host(&format!("{TOKEN}.xapps.example"), 3), None);
        assert_eq!(
            s.index_of_authority(&format!("{}:443", s.host(1)), 3),
            Some(1)
        );
        assert_eq!(s.index_of_authority(&format!("{}:444", s.host(1)), 3), None);
        assert!(PublicSite::new("short", "apps.example", 443).is_err());
        assert!(PublicSite::new(&TOKEN.to_uppercase(), "apps.example", 443).is_err());
        assert!(PublicSite::new(TOKEN, "apps", 443).is_err());
        assert!(PublicSite::new(TOKEN, "10.0.0.1", 443).is_err());
        let s = PublicSite::new(TOKEN, "apps.localhost", 443).unwrap();
        assert_eq!(s.host(1), format!("{TOKEN}-1.apps.localhost"));
        for bad in [
            "localhost",
            ".localhost",
            "a..localhost",
            "127.0.0.1.localhost",
        ] {
            assert!(PublicSite::new(TOKEN, bad, 443).is_err(), "{bad}");
        }
        let s = PublicSite::new(TOKEN, "apps.example", 8443).unwrap();
        assert_eq!(s.origin(0), format!("https://{TOKEN}.apps.example:8443"));
        assert_eq!(s.index_of_authority(&s.host(0), 1), None);
    }

    #[test]
    fn translations() {
        let m = mapping();
        let p0 = m.site.origin(0);
        let p1 = m.site.origin(1);
        assert_eq!(m.to_public("/x").unwrap(), "/x");
        assert_eq!(
            m.to_public("https://bmc.lan.example/login?a=1").unwrap(),
            format!("{p0}/login?a=1")
        );
        assert_eq!(m.to_public("//bmc.lan.example:8443").unwrap(), p1);
        assert!(m.to_public("https://bmc.lan.example:9443/").is_err());
        assert!(m.to_public("https://127.0.0.1/").is_err());
        assert!(m.to_public("http://bmc.lan.example/").is_err());
        assert_eq!(
            m.to_upstream(&format!("{p1}/a")).unwrap(),
            "https://bmc.lan.example:8443/a"
        );
        assert_eq!(m.to_upstream(&p0).unwrap(), "https://bmc.lan.example");
        assert_eq!(m.to_upstream("https://portal.example/"), None);
        assert_eq!(m.to_upstream("null"), None);
    }
}
