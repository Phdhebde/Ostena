//! The signed file of an agent update (ADR-0063): the release manifest and
//! its signature (ADR-0017), a description, then the packages as they are.
//!
//! ```text
//! ostena-agents-file-v1 <manifest> <signature> <description>     lengths
//! <manifest><signature><description><package>…       in the order described
//! ```
//!
//! The manifest lists the description, under the name [`DESCRIPTION`], and
//! each package, nothing else: the one of another deliverable is refused.
//! The decoders accept only the canonical encoding.

use std::fmt::Write as _;

use crate::hybrid::signature::VerifyingKey;
use crate::release::{
    self, Entry, MAX_MANIFEST_LEN, MAX_NAME_LEN, MAX_SIGNATURE_LEN, Manifest, ReleaseError,
};
use crate::release_key::{ReleaseKey, ReleaseKeyError};

/// Name of the description in the manifest.
pub const DESCRIPTION: &str = "ostena-agents";
/// First line of a description.
const HEADER: &str = "ostena-agents-v1";
/// First word of the file.
const MAGIC: &str = "ostena-agents-file-v1";
/// Largest description, in bytes.
pub const MAX_DESCRIPTION_LEN: usize = 2048;
/// Longest version, in bytes.
pub const MAX_VERSION_LEN: usize = 64;
/// Largest package, in bytes.
pub const MAX_PACKAGE_LEN: u64 = 256 * 1024 * 1024;
/// Longest first line of the file, `\n` included.
const MAX_LINE_LEN: usize = 64;
/// Most bytes before the first package.
pub const MAX_HEAD_LEN: usize =
    MAX_LINE_LEN + MAX_MANIFEST_LEN + MAX_SIGNATURE_LEN + MAX_DESCRIPTION_LEN;

/// The keys that every agent trusts, delivered in the binary.
const PUBLISHED: &str = include_str!("release/published.keys");

/// Why the file is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AgentReleaseError {
    /// Not in the canonical encoding.
    #[error("fichier de mise à jour mal formé : {0}")]
    Malformed(&'static str),
    /// The description is refused.
    #[error("description refusée : {0}")]
    Description(&'static str),
    /// The manifest lists something else than what is described.
    #[error("le manifeste ne correspond pas à la description : {0}")]
    Manifest(String),
    /// The manifest or its signature is refused.
    #[error(transparent)]
    Release(#[from] ReleaseError),
}

/// A system the agent is packaged for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Platform {
    /// Debian 12 and later, x86-64: the packages `ostena` and
    /// `ostena-agent`.
    DebianAmd64,
    /// Windows Server 2016 and later, x86-64: the MSI.
    WindowsX64,
}

impl Platform {
    /// Every platform, in the order of the description.
    pub const ALL: [Self; 2] = [Self::DebianAmd64, Self::WindowsX64];

    /// The one of this binary, if agents are packaged for it.
    pub const fn own() -> Option<Self> {
        if cfg!(all(windows, target_arch = "x86_64")) {
            Some(Self::WindowsX64)
        } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            Some(Self::DebianAmd64)
        } else {
            None
        }
    }

    /// Its name in the description.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DebianAmd64 => "debian-amd64",
            Self::WindowsX64 => "windows-x64",
        }
    }

    /// The platform of that name.
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.as_str() == text)
    }

    /// The one a package is for, from its file name.
    #[expect(
        clippy::case_sensitive_file_extension_comparisons,
        reason = "the names our own build writes"
    )]
    pub fn of_package(name: &str) -> Option<Self> {
        if name.starts_with("ostena-agent-") && name.ends_with(".msi") {
            Some(Self::WindowsX64)
        } else if (name.starts_with("ostena_") || name.starts_with("ostena-agent_"))
            && name.ends_with("_amd64.deb")
        {
            Some(Self::DebianAmd64)
        } else {
            None
        }
    }
}

/// One package of the file.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Package {
    /// The system it is for.
    pub platform: Platform,
    /// Its file name.
    pub name: String,
    /// Its size, in bytes.
    pub size: u64,
}

/// What the file holds: `encode(decode(b)) == b`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Description {
    version: String,
    serial: u64,
    packages: Vec<Package>,
}

/// A Debian version, without what a shell or a terminal would interpret.
pub fn is_version(text: &str) -> bool {
    text.len() <= MAX_VERSION_LEN
        && text.starts_with(|c: char| c.is_ascii_digit())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".+~-".contains(&b))
}

/// A number in its only decimal form.
fn number(text: &str) -> Option<u64> {
    let value: u64 = text.parse().ok()?;
    (value.to_string() == text).then_some(value)
}

impl Description {
    /// Describes `packages`, sorted here.
    ///
    /// # Errors
    ///
    /// [`AgentReleaseError::Description`].
    pub fn new(
        version: &str,
        serial: u64,
        mut packages: Vec<Package>,
    ) -> Result<Self, AgentReleaseError> {
        let refused = AgentReleaseError::Description;
        if !is_version(version) {
            return Err(refused("version illisible"));
        }
        // Kept as a signed integer by the database.
        if serial == 0 || i64::try_from(serial).is_err() {
            return Err(refused("série illisible"));
        }
        packages.sort();
        for package in &packages {
            if release::check_name(&package.name).is_err()
                || Platform::of_package(&package.name) != Some(package.platform)
            {
                return Err(refused("nom de paquet inattendu"));
            }
            if package.size == 0 || package.size > MAX_PACKAGE_LEN {
                return Err(refused("taille de paquet hors limites"));
            }
        }
        let names = |platform| {
            packages
                .iter()
                .filter(move |p| p.platform == platform)
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>()
        };
        let (debian, windows) = (names(Platform::DebianAmd64), names(Platform::WindowsX64));
        let debian_is_whole = match debian.as_slice() {
            [] => true,
            [agent, binary] => agent.starts_with("ostena-agent_") && binary.starts_with("ostena_"),
            _ => false,
        };
        if !debian_is_whole {
            return Err(refused(
                "Debian : ostena et ostena-agent attendus, une fois",
            ));
        }
        if windows.len() > 1 {
            return Err(refused("Windows : un seul MSI attendu"));
        }
        if packages.is_empty() {
            return Err(refused("aucun paquet"));
        }
        Ok(Self {
            version: version.to_owned(),
            serial,
            packages,
        })
    }

    /// The version of the packages.
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Time of the commit they are built from: it only grows.
    pub const fn serial(&self) -> u64 {
        self.serial
    }

    /// The packages, by platform then by name.
    pub fn packages(&self) -> &[Package] {
        &self.packages
    }

    /// Those of `platform`.
    pub fn packages_for(&self, platform: Platform) -> impl Iterator<Item = &Package> {
        self.packages.iter().filter(move |p| p.platform == platform)
    }

    /// Its canonical encoding.
    pub fn encode(&self) -> String {
        let mut out = format!(
            "{HEADER}\nversion: {}\nserial: {}\n",
            self.version, self.serial
        );
        for p in &self.packages {
            let _ = writeln!(out, "{} {} {}", p.platform.as_str(), p.size, p.name);
        }
        out
    }

    /// Reads a description.
    ///
    /// # Errors
    ///
    /// [`AgentReleaseError::Description`].
    pub fn decode(bytes: &[u8]) -> Result<Self, AgentReleaseError> {
        let refused = AgentReleaseError::Description;
        if bytes.len() > MAX_DESCRIPTION_LEN {
            return Err(refused("trop longue"));
        }
        let text = std::str::from_utf8(bytes).map_err(|_| refused("UTF-8 invalide"))?;
        let mut lines = text
            .strip_suffix('\n')
            .ok_or(refused("fin de ligne absente"))?
            .split('\n');
        if lines.next() != Some(HEADER) {
            return Err(refused("format inconnu"));
        }
        let mut field = |name| lines.next().and_then(|l| l.strip_prefix(name));
        let version = field("version: ").ok_or(refused("version attendue"))?;
        let serial = field("serial: ")
            .and_then(number)
            .ok_or(refused("série attendue"))?;
        let packages = lines
            .map(|line| {
                let mut words = line.splitn(3, ' ');
                Some(Package {
                    platform: Platform::parse(words.next()?)?,
                    size: number(words.next()?)?,
                    name: words.next()?.to_owned(),
                })
            })
            .collect::<Option<Vec<_>>>()
            .ok_or(refused("ligne de paquet illisible"))?;
        let read = Self::new(version, serial, packages)?;
        // Sorted, in particular.
        if read.encode().as_bytes() != bytes {
            return Err(refused("encodage non canonique"));
        }
        Ok(read)
    }
}

/// What precedes the packages, as it was read: nothing is verified yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    /// The release manifest.
    pub manifest: Vec<u8>,
    /// Its signature line.
    pub signature: String,
    /// The description.
    pub description: Vec<u8>,
}

/// A description and the digest of each of its packages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    description: Description,
    /// In the order of the packages.
    digests: Vec<[u8; 32]>,
}

impl Release {
    /// What it holds.
    pub const fn description(&self) -> &Description {
        &self.description
    }

    /// Each package, its digest, and where it starts after the head.
    pub fn located(&self) -> impl Iterator<Item = (&Package, &[u8; 32], u64)> {
        let mut next = 0;
        self.description
            .packages
            .iter()
            .zip(&self.digests)
            .map(move |(package, digest)| {
                let start = next;
                next += package.size;
                (package, digest, start)
            })
    }

    /// Bytes of all the packages.
    pub fn packages_len(&self) -> u64 {
        self.description.packages.iter().map(|p| p.size).sum()
    }

    fn matching(manifest: &Manifest, description: &[u8]) -> Result<Self, AgentReleaseError> {
        let find = |name: &str| {
            manifest
                .entries()
                .iter()
                .find(|e| e.name() == name)
                .map(|e| *e.digest())
                .ok_or_else(|| AgentReleaseError::Manifest(format!("{name} absent")))
        };
        if find(DESCRIPTION)? != crate::sha256::digest(description) {
            return Err(AgentReleaseError::Manifest(format!(
                "{DESCRIPTION} modifié"
            )));
        }
        let description = Description::decode(description)?;
        let digests = description
            .packages
            .iter()
            .map(|p| find(&p.name))
            .collect::<Result<Vec<_>, _>>()?;
        if manifest.entries().len() != digests.len() + 1 {
            return Err(AgentReleaseError::Manifest("fichier en trop".into()));
        }
        Ok(Self {
            description,
            digests,
        })
    }
}

impl Head {
    /// Signs `description` and its packages, whose `digests` are in the
    /// same order.
    ///
    /// # Errors
    ///
    /// [`AgentReleaseError::Release`].
    pub fn sign(
        description: &Description,
        digests: &[[u8; 32]],
        key: &crate::hybrid::signature::SigningKey,
    ) -> Result<Self, AgentReleaseError> {
        let encoded = description.encode().into_bytes();
        let mut entries = vec![Entry::new(DESCRIPTION, crate::sha256::digest(&encoded))?];
        for (package, digest) in description.packages.iter().zip(digests) {
            entries.push(Entry::new(&package.name, *digest)?);
        }
        let manifest = Manifest::new(entries)?;
        let signature = release::sign(&manifest, key)?.to_text();
        Ok(Self {
            manifest: manifest.encode().into_bytes(),
            signature,
            description: encoded,
        })
    }

    /// Its encoding, at the start of the file.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = format!(
            "{MAGIC} {} {} {}\n",
            self.manifest.len(),
            self.signature.len(),
            self.description.len()
        )
        .into_bytes();
        out.extend_from_slice(&self.manifest);
        out.extend_from_slice(self.signature.as_bytes());
        out.extend_from_slice(&self.description);
        out
    }

    /// Reads the start of a file, whose first [`MAX_HEAD_LEN`] bytes are
    /// enough; also gives where the first package starts.
    ///
    /// # Errors
    ///
    /// [`AgentReleaseError::Malformed`].
    pub fn decode(start: &[u8]) -> Result<(Self, usize), AgentReleaseError> {
        let refused = AgentReleaseError::Malformed;
        let line = start
            .iter()
            .take(MAX_LINE_LEN)
            .position(|&b| b == b'\n')
            .and_then(|end| std::str::from_utf8(&start[..end]).ok())
            .ok_or(refused("ce n'est pas un fichier de mise à jour des agents"))?;
        let mut words = line.split(' ');
        if words.next() != Some(MAGIC) {
            return Err(refused("ce n'est pas un fichier de mise à jour des agents"));
        }
        let mut at = line.len() + 1;
        let mut part = |max: usize| {
            let len = words
                .next()
                .and_then(number)
                .and_then(|n| usize::try_from(n).ok())
                .filter(|n| *n <= max)
                .ok_or(refused("longueur illisible"))?;
            let bytes = start.get(at..at + len).ok_or(refused("tronqué"))?;
            at += len;
            Ok::<_, AgentReleaseError>(bytes.to_vec())
        };
        let manifest = part(MAX_MANIFEST_LEN)?;
        let signature = part(MAX_SIGNATURE_LEN)?;
        let description = part(MAX_DESCRIPTION_LEN)?;
        if words.next().is_some() {
            return Err(refused("première ligne trop longue"));
        }
        let signature =
            String::from_utf8(signature).map_err(|_| refused("signature : UTF-8 invalide"))?;
        Ok((
            Self {
                manifest,
                signature,
                description,
            },
            at,
        ))
    }

    /// What it announces, **without looking at the signature**: enough to
    /// notice a damaged file, never to install it.
    ///
    /// # Errors
    ///
    /// [`AgentReleaseError`].
    pub fn unverified(&self) -> Result<Release, AgentReleaseError> {
        Release::matching(&Manifest::decode(&self.manifest)?, &self.description)
    }

    /// Checks the signature by one of the `trusted` keys, then the rest.
    ///
    /// # Errors
    ///
    /// [`AgentReleaseError`].
    pub fn verify(&self, trusted: &[VerifyingKey]) -> Result<Release, AgentReleaseError> {
        let manifest = release::verify(&self.manifest, &self.signature, trusted)?;
        Release::matching(&manifest, &self.description)
    }
}

/// The keys delivered in the binary.
///
/// # Errors
///
/// [`ReleaseKeyError`] for a line that is not a key: the tests refuse such a
/// binary.
pub fn published_keys() -> Result<Vec<ReleaseKey>, ReleaseKeyError> {
    PUBLISHED
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|line| ReleaseKey::from_text(&format!("{line}\n")))
        .collect()
}

// A name fits in a line of the description, whatever its size.
const _: () = assert!(MAX_DESCRIPTION_LEN > 3 * (MAX_NAME_LEN + 40) + MAX_VERSION_LEN + 80);

#[cfg(test)]
mod tests;
