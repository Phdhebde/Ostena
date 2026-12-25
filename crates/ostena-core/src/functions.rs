//! Functions of a right beyond the terminal, the commands, the desktop and
//! the reading of a web application (ADR-0010, ADR-0019, ADR-0030): none by default, each
//! granted explicitly, carried by the grant as its rights bits (ADR-0004)
//! and enforced by the agent.

use ostena_grant::Rights;

use crate::error::CoreError;

/// One function of a right.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Function {
    /// File transfers: the `sftp` subsystem, `scp` and `rsync`, both ways.
    Transfer,
    /// Port forwarding: local (`-L`, `-W`, `ProxyJump`) and remote (`-R`).
    PortForwarding,
    /// Agent forwarding (`-A`).
    AgentForwarding,
    /// X11 forwarding (`-X`).
    X11Forwarding,
    /// Web application: files sent to the application (ADR-0030).
    Upload,
    /// Web application: files saved from the application (ADR-0030).
    Download,
    /// Web application: methods that change state and WebSocket; without
    /// it, the session is read-only (ADR-0030).
    Write,
    /// RDP and VNC: text copied on the workstation, pasted on the target.
    ClipboardToTarget,
    /// RDP and VNC: text copied on the target, pasted on the workstation.
    ClipboardFromTarget,
    /// Native RDP: the drives of the workstation, whose files `transfer`,
    /// `upload` or `download` then opens (ADR-0028).
    DriveRedirection,
}

impl Function {
    /// Every function, in the order they are listed.
    pub const ALL: [Self; 10] = [
        Self::Transfer,
        Self::PortForwarding,
        Self::AgentForwarding,
        Self::X11Forwarding,
        Self::Upload,
        Self::Download,
        Self::Write,
        Self::ClipboardToTarget,
        Self::ClipboardFromTarget,
        Self::DriveRedirection,
    ];

    /// Its name, as stored and typed (`right grant --allow`).
    pub const fn name(self) -> &'static str {
        match self {
            Self::Transfer => "transfer",
            Self::PortForwarding => "port-forwarding",
            Self::AgentForwarding => "agent-forwarding",
            Self::X11Forwarding => "x11-forwarding",
            Self::Upload => "upload",
            Self::Download => "download",
            Self::Write => "write",
            Self::ClipboardToTarget => "clipboard-to-target",
            Self::ClipboardFromTarget => "clipboard-from-target",
            Self::DriveRedirection => "drive-redirection",
        }
    }

    /// The function of `name`.
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.name() == name)
    }

    /// The rights bits it puts in a grant: a transfer allows both ways.
    pub const fn rights(self) -> Rights {
        match self {
            Self::Transfer => Rights::FILE_UPLOAD.with(Rights::FILE_DOWNLOAD),
            Self::PortForwarding => Rights::SSH_PORT_FORWARDING,
            Self::AgentForwarding => Rights::SSH_AGENT_FORWARDING,
            Self::X11Forwarding => Rights::SSH_X11_FORWARDING,
            Self::Upload => Rights::FILE_UPLOAD,
            Self::Download => Rights::FILE_DOWNLOAD,
            Self::Write => Rights::WEB_WRITE,
            Self::ClipboardToTarget => Rights::CLIPBOARD_TO_TARGET,
            Self::ClipboardFromTarget => Rights::CLIPBOARD_FROM_TARGET,
            Self::DriveRedirection => Rights::DRIVE_REDIRECTION,
        }
    }
}

/// The name of both ways of the clipboard, when typed; never stored.
const CLIPBOARD: &str = "clipboard";

/// A set of functions, as stored (`access_right.functions`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Functions(u16);

impl Functions {
    /// No function: terminal and commands only.
    pub const NONE: Self = Self(0);

    /// The clipboard both ways, as the name [`CLIPBOARD`].
    const CLIPBOARD: Self = Self::NONE
        .with(Function::ClipboardToTarget)
        .with(Function::ClipboardFromTarget);

    const fn bit(function: Function) -> u16 {
        1 << function as u8
    }

    /// The set with `function`.
    #[must_use]
    pub const fn with(self, function: Function) -> Self {
        Self(self.0 | Self::bit(function))
    }

    /// Whether `function` is in the set.
    pub const fn contains(self, function: Function) -> bool {
        self.0 & Self::bit(function) != 0
    }

    /// The functions of the set, in [`Function::ALL`] order.
    pub fn iter(self) -> impl Iterator<Item = Function> {
        Function::ALL.into_iter().filter(move |f| self.contains(*f))
    }

    /// Their names, as stored.
    pub fn names(self) -> Vec<String> {
        self.iter().map(|f| f.name().to_owned()).collect()
    }

    /// Their names, comma separated (`-` for none), for the audit records
    /// and the listings.
    pub fn label(self) -> String {
        if self == Self::NONE {
            "-".to_owned()
        } else {
            self.iter()
                .map(Function::name)
                .collect::<Vec<_>>()
                .join(",")
        }
    }

    /// The set of `names`, where `clipboard` stands for both ways of it; a
    /// name repeated counts once.
    ///
    /// # Errors
    ///
    /// [`CoreError::Invalid`] for an unknown name.
    pub fn parse<S: AsRef<str>>(names: &[S]) -> Result<Self, CoreError> {
        names.iter().try_fold(Self::NONE, |set, name| {
            if name.as_ref() == CLIPBOARD {
                return Ok(Self(set.0 | Self::CLIPBOARD.0));
            }
            Function::parse(name.as_ref())
                .map(|f| set.with(f))
                .ok_or_else(|| {
                    CoreError::Invalid(format!(
                        "fonction inconnue : {} (attendu : {}, {CLIPBOARD})",
                        crate::store::truncate(name.as_ref()),
                        Function::ALL.map(Function::name).join(", ")
                    ))
                })
        })
    }

    /// The set read from the database: an unknown name (which the `CHECK`
    /// constraint forbids) is dropped, never widened into something else.
    pub fn from_stored(names: &[String]) -> Self {
        names
            .iter()
            .filter_map(|n| Function::parse(n))
            .fold(Self::NONE, Self::with)
    }

    /// The rights bits of the grant.
    pub fn rights(self) -> Rights {
        self.iter()
            .fold(Rights::NONE, |rights, f| rights.with(f.rights()))
    }
}

/// The rights of a grant, as stored in `access_grant.rights`; a value the
/// core cannot have written gives none.
pub fn stored_rights(rights: i32) -> Rights {
    u32::try_from(rights)
        .ok()
        .and_then(Rights::from_bits)
        .unwrap_or(Rights::NONE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip_and_map_to_rights() {
        for f in Function::ALL {
            assert_eq!(Function::parse(f.name()), Some(f));
        }
        assert_eq!(Function::parse("Transfer"), None);
        let set = Functions::parse(&["x11-forwarding", "transfer", "transfer"]).unwrap();
        assert_eq!(set.names(), ["transfer", "x11-forwarding"]);
        assert_eq!(set.label(), "transfer,x11-forwarding");
        assert_eq!(Functions::NONE.label(), "-");
        assert_eq!(
            set.rights(),
            Rights::FILE_UPLOAD
                .with(Rights::FILE_DOWNLOAD)
                .with(Rights::SSH_X11_FORWARDING)
        );
        assert_eq!(Functions::NONE.rights(), Rights::NONE);
        assert!(Functions::parse(&["shell"]).is_err());
        let web = Functions::parse(&["write", "download"]).unwrap();
        assert_eq!(web.rights(), Rights::WEB_WRITE.with(Rights::FILE_DOWNLOAD));
        let desktop = Functions::parse(&["clipboard", "drive-redirection"]).unwrap();
        assert_eq!(
            desktop.names(),
            [
                "clipboard-to-target",
                "clipboard-from-target",
                "drive-redirection"
            ]
        );
        assert_eq!(
            desktop.rights(),
            Rights::CLIPBOARD_TO_TARGET
                .with(Rights::CLIPBOARD_FROM_TARGET)
                .with(Rights::DRIVE_REDIRECTION)
        );
        assert_eq!(
            Functions::from_stored(&["agent-forwarding".into(), "bogus".into()]),
            Functions::NONE.with(Function::AgentForwarding)
        );
    }
}
