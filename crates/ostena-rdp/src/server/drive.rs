//! The drive redirection of a native client under the functions of the
//! grant (ADR-0028 section 4, [MS-RDPEFS]): the agent sits between the
//! client, which holds the drives of the workstation, and the target,
//! which reads and writes them.
//!
//! - **Refused by default**: the `rdpdr` channel is joined, with the client
//!   and with the target, only when the grant carries the drive redirection
//!   function (bit 4).
//! - **Devices**: only file systems are announced to the target; printers,
//!   ports, smart cards and any other device are answered by the agent
//!   (`STATUS_NOT_SUPPORTED`) and logged (`rdp.device_refused`,
//!   `RDP-E033`). Printer component messages are dropped.
//! - **Reads** of a file of the workstation (the file goes to the target)
//!   only with `file-upload` (bit 2); **writes** and every change of the
//!   workstation (creation, overwrite, deletion, rename, attributes) only
//!   with `file-download` (bit 3). Device controls and volume changes are
//!   always refused. A refused request is answered by the agent with a
//!   complete error response, never forwarded.
//! - **Size of the files**: when the grant limits it, no byte past the
//!   limit is written to the workstation nor given to the target, whatever
//!   the handle, and no size past it is set. A write at the end of the
//!   file, wherever it is, cannot be measured: a file opened only to
//!   append is refused. Refusals carry `STATUS_FILE_TOO_LARGE`.
//! - **Responses** of the client: forwarded when they answer a request
//!   the agent forwarded; an error response is rebuilt with every field of
//!   its shape (`REG-RDP-05`); a success response must be well formed.
//! - **Journal**: each file whose data crossed the agent gives
//!   `rdp.drive_file` at its close (path bounded and sanitised, bytes read
//!   and written, SHA-256 of the bytes read or written as one sequence from
//!   the start of the file). File contents are never logged.
//!
//! The module has no I/O; a malformed message ends the session
//! (`RDP-E024`), like the other channels.

use std::collections::HashMap;

use ostena_crypto::sha256::Hasher;
use ostena_grant::Rights;

use crate::error::RdpError;
use crate::rdpdr::{
    self, Body, COMPONENT_CORE, COMPONENT_PRINTER, Device, Request, Shape, device_type,
    information, packet, status,
};

/// Requests forwarded and not answered yet, at most.
pub const MAX_PENDING: usize = 1024;
/// Files open on the workstation, at most.
pub const MAX_OPEN: usize = 256;
/// Drives announced, at most.
pub const MAX_DRIVES: usize = 32;
/// Longest path kept for the journal, in characters.
pub const MAX_LOGGED_PATH: usize = 260;
/// Refusals logged one by one per session; beyond, only counted.
pub const MAX_LOGGED_REFUSALS: u64 = 64;

/// `FILE_OPEN`, the only disposition that changes nothing.
const FILE_OPEN: u32 = 1;
/// `FILE_DELETE_ON_CLOSE`.
const FILE_DELETE_ON_CLOSE: u32 = 0x0000_1000;
/// Access bits that change a file or its metadata: `FILE_WRITE_DATA`,
/// `FILE_APPEND_DATA`, `FILE_WRITE_EA`, `FILE_DELETE_CHILD`,
/// `FILE_WRITE_ATTRIBUTES`, `DELETE`, `WRITE_DAC`, `WRITE_OWNER`,
/// `MAXIMUM_ALLOWED`, `GENERIC_ALL`, `GENERIC_WRITE`.
const WRITE_ACCESS: u32 = 0x0000_0002
    | 0x0000_0004
    | 0x0000_0010
    | 0x0000_0040
    | 0x0000_0100
    | 0x0001_0000
    | 0x0004_0000
    | 0x0008_0000
    | 0x0200_0000
    | 0x1000_0000
    | 0x4000_0000;

/// `FILE_APPEND_DATA`.
const APPEND: u32 = 0x0000_0004;
/// `FILE_WRITE_DATA`, `GENERIC_ALL`, `GENERIC_WRITE`: with one of them, a
/// write goes to its offset.
const WRITE_AT: u32 = 0x0000_0002 | 0x1000_0000 | 0x4000_0000;
const TOO_LARGE: &str = "fichier au-delà de la taille maximale du droit";

/// What the functions of the grant allow on the drives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrivePolicy {
    /// Read the files of the workstation (`file-upload`, bit 2).
    pub read: bool,
    /// Write and change the workstation (`file-download`, bit 3).
    pub write: bool,
    /// The largest file read or written, in bytes.
    pub max_file_bytes: Option<u64>,
}

impl DrivePolicy {
    /// The policy of a grant whose files are at most `max_file_bytes`;
    /// `None` without the drive redirection
    /// function: the channel is not joined.
    pub fn new(rights: Rights, max_file_bytes: Option<u64>) -> Option<Self> {
        rights.contains(Rights::DRIVE_REDIRECTION).then(|| Self {
            read: rights.contains(Rights::FILE_UPLOAD),
            write: rights.contains(Rights::FILE_DOWNLOAD),
            max_file_bytes,
        })
    }

    /// Whether `length` bytes at `offset` go past the limit.
    fn past(&self, offset: u64, length: u64) -> bool {
        self.max_file_bytes
            .is_some_and(|max| offset.checked_add(length).is_none_or(|end| end > max))
    }

    /// Why `request` would leave a file past the limit, if so.
    fn too_large(&self, request: &Request) -> Option<&'static str> {
        self.max_file_bytes?;
        let over = match request {
            // The answer tells how much there is: checked again then.
            Request::Read { offset, .. } => self.past(*offset, 0),
            Request::Write { offset, length } => self.past(*offset, u64::from(*length)),
            Request::Create {
                access, allocation, ..
            } => {
                if access & APPEND != 0 && access & WRITE_AT == 0 {
                    return Some("ouverture en ajout seul sous une taille maximale");
                }
                self.past(*allocation, 0)
            }
            Request::SetInformation { class, size } => match *class {
                information::BASIC | information::RENAME | information::DISPOSITION => false,
                information::ALLOCATION | information::END_OF_FILE => {
                    size.is_none_or(|size| self.past(size, 0))
                }
                _ => return Some("modification inconnue sous une taille maximale"),
            },
            _ => false,
        };
        over.then_some(TOO_LARGE)
    }
}

/// What the drives counted, for the end of the session.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DriveCounters {
    /// Drives announced to the target.
    pub drives: u64,
    /// Requests forwarded to the client.
    pub forwarded: u64,
    /// Requests and devices refused.
    pub refused: u64,
    /// Bytes read from the workstation.
    pub bytes_read: u64,
    /// Bytes written to the workstation.
    pub bytes_written: u64,
    /// Error responses of the client rebuilt complete.
    pub completed: u64,
    /// Messages dropped (printer component, answers to nothing).
    pub dropped: u64,
}

/// What one message gave.
#[derive(Debug, Default)]
pub struct DriveOut {
    /// RDPDR messages for the client.
    pub to_client: Vec<Vec<u8>>,
    /// RDPDR messages for the target.
    pub to_target: Vec<Vec<u8>>,
}

/// A request forwarded, waiting for the response of the client.
#[derive(Debug)]
struct Pending {
    device: u32,
    file: u32,
    shape: Shape,
    request: Request,
}

/// One direction of the data of a file.
#[derive(Default)]
struct Stream {
    bytes: u64,
    /// Running while the data comes as one sequence from offset 0.
    hasher: Option<Hasher>,
    next: u64,
    broken: bool,
}

impl std::fmt::Debug for Stream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Stream")
            .field("bytes", &self.bytes)
            .field("next", &self.next)
            .field("broken", &self.broken)
            .finish_non_exhaustive()
    }
}

impl Stream {
    fn record(&mut self, offset: u64, data: &[u8]) {
        let len = data.len() as u64;
        self.bytes = self.bytes.saturating_add(len);
        if self.broken || offset != self.next {
            self.broken = true;
            self.hasher = None;
            return;
        }
        self.hasher.get_or_insert_with(Hasher::new).update(data);
        self.next = self.next.saturating_add(len);
    }

    fn digest(&self) -> Option<String> {
        if self.broken || self.bytes == 0 {
            return None;
        }
        self.hasher.as_ref().map(|h| hex(&h.digest()))
    }
}

/// A file open on the workstation.
#[derive(Debug)]
struct OpenFile {
    path: String,
    read: Stream,
    written: Stream,
    /// Stopped at the limit on the size of the files.
    limited: bool,
}

/// The drive redirection of one native session.
#[derive(Debug)]
pub struct DriveFilter {
    policy: DrivePolicy,
    label: String,
    drives: Vec<u32>,
    pending: HashMap<u32, Pending>,
    files: HashMap<(u32, u32), OpenFile>,
    counters: DriveCounters,
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The path of a file for the journal: control characters replaced,
/// bounded.
pub fn logged_path(path: &str) -> String {
    let mut out: String = path
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .take(MAX_LOGGED_PATH)
        .collect();
    if path.chars().count() > MAX_LOGGED_PATH {
        out.push('…');
    }
    out
}

/// The name of a device type in the events.
fn device_name(kind: u32) -> &'static str {
    match kind {
        device_type::SERIAL => "serial",
        device_type::PARALLEL => "parallel",
        device_type::PRINT => "printer",
        device_type::FILESYSTEM => "filesystem",
        device_type::SMARTCARD => "smartcard",
        _ => "unknown",
    }
}

impl DriveFilter {
    /// The filter of a session whose target is named `label` in the
    /// events.
    pub fn new(policy: DrivePolicy, label: impl Into<String>) -> Self {
        Self {
            policy,
            label: label.into(),
            drives: Vec::new(),
            pending: HashMap::new(),
            files: HashMap::new(),
            counters: DriveCounters::default(),
        }
    }

    /// What was counted.
    pub fn counters(&self) -> DriveCounters {
        self.counters
    }

    /// The drives announced to the target.
    pub fn drives(&self) -> &[u32] {
        &self.drives
    }

    fn refused(&mut self, what: &str, reason: &str) {
        self.counters.refused += 1;
        if self.counters.refused > MAX_LOGGED_REFUSALS {
            return;
        }
        let error = RdpError::DeviceRefused(format!("{what} : {reason}"));
        tracing::info!(
            event = error.event(),
            code = error.code(),
            target = self.label,
            what,
            reason,
            "redirection refusée"
        );
    }

    /// A request refused for the size of `file`: logged once per file open.
    fn stopped(&mut self, file: (u32, u32), what: &str, reason: &str) {
        let path = match self.files.get_mut(&file) {
            Some(file) if file.limited => {
                self.counters.refused += 1;
                return;
            }
            Some(file) => {
                file.limited = true;
                file.path.clone()
            }
            None => String::new(),
        };
        self.refused(&format!("{what} {path}"), reason);
    }

    /// Handles one complete message of the client.
    ///
    /// # Errors
    ///
    /// `RDP-E024` for a malformed message: the session ends.
    pub fn from_client(&mut self, message: &[u8], out: &mut DriveOut) -> Result<(), RdpError> {
        let (header, r) = rdpdr::header(message)?;
        if header.component == COMPONENT_PRINTER {
            self.counters.dropped += 1;
            return Ok(());
        }
        if header.component != COMPONENT_CORE {
            return Err(RdpError::Channel("rdpdr : composant inconnu".into()));
        }
        match header.packet {
            packet::CLIENTID_CONFIRM | packet::CLIENT_NAME | packet::CLIENT_CAPABILITY => {
                out.to_target.push(message.to_vec());
            }
            packet::DEVICELIST_ANNOUNCE => self.announced(rdpdr::devices(r)?, out),
            packet::DEVICELIST_REMOVE => {
                let ids: Vec<u32> = rdpdr::removed(r)?
                    .into_iter()
                    .filter(|id| self.drives.contains(id))
                    .collect();
                if !ids.is_empty() {
                    self.drives.retain(|d| !ids.contains(d));
                    out.to_target.push(rdpdr::encode_removed(&ids));
                }
            }
            packet::DEVICE_IOCOMPLETION => self.completed(message, out)?,
            _ => self.counters.dropped += 1,
        }
        Ok(())
    }

    /// The devices the client announces: the file systems for the target,
    /// the others answered by the agent.
    fn announced(&mut self, devices: Vec<Device<'_>>, out: &mut DriveOut) {
        let mut kept = Vec::new();
        for device in devices {
            let duplicate = self.drives.contains(&device.id);
            if device.kind == device_type::FILESYSTEM
                && !duplicate
                && self.drives.len() < MAX_DRIVES
            {
                self.drives.push(device.id);
                self.counters.drives += 1;
                tracing::info!(
                    event = "rdp.drive_announced",
                    target = self.label,
                    drive = device.dos_name,
                    read = self.policy.read,
                    write = self.policy.write,
                    "lecteur du poste redirigé"
                );
                kept.push(device);
            } else {
                let reason = if device.kind != device_type::FILESYSTEM {
                    "type de périphérique non admis"
                } else if duplicate {
                    "identifiant déjà annoncé"
                } else {
                    "trop de lecteurs"
                };
                self.refused(device_name(device.kind), reason);
                if !duplicate {
                    out.to_client
                        .push(rdpdr::encode_device_reply(device.id, status::NOT_SUPPORTED));
                }
            }
        }
        if !kept.is_empty() {
            out.to_target.push(rdpdr::encode_devices(&kept));
        }
    }

    /// A Device I/O Response of the client.
    fn completed(&mut self, message: &[u8], out: &mut DriveOut) -> Result<(), RdpError> {
        let (response, r) = rdpdr::io_response(message)?;
        let Some(pending) = self
            .pending
            .remove(&response.completion)
            .filter(|p| p.device == response.device)
        else {
            self.counters.dropped += 1;
            return Ok(());
        };
        if response.io_status != status::SUCCESS {
            // Rebuilt with every field of its shape (REG-RDP-05).
            self.counters.completed += 1;
            out.to_target.push(rdpdr::encode_error(
                response.device,
                response.completion,
                response.io_status,
                pending.shape,
            ));
            if let Some(file) = self.files.get_mut(&(pending.device, pending.file)) {
                match pending.request {
                    Request::Read { .. } => file.read.broken = true,
                    Request::Write { .. } => file.written.broken = true,
                    _ => {}
                }
            }
            return Ok(());
        }
        match (rdpdr::success_body(pending.shape, r)?, &pending.request) {
            (Body::Created { file }, Request::Create { path, .. }) => {
                if self.files.len() >= MAX_OPEN {
                    // Reserved at the request: never reached.
                    return Err(RdpError::Channel("rdpdr : trop de fichiers ouverts".into()));
                }
                self.files.insert(
                    (pending.device, file),
                    OpenFile {
                        path: logged_path(path),
                        read: Stream::default(),
                        written: Stream::default(),
                        limited: false,
                    },
                );
            }
            (Body::Read(data), Request::Read { length, offset }) => {
                if data.len() > usize::try_from(*length).unwrap_or(usize::MAX) {
                    return Err(RdpError::Channel(
                        "rdpdr : lecture plus longue que demandée".into(),
                    ));
                }
                if self.policy.past(*offset, data.len() as u64) {
                    // None of it is given to the target.
                    let file = (pending.device, pending.file);
                    self.stopped(file, "read", TOO_LARGE);
                    out.to_target.push(rdpdr::encode_error(
                        response.device,
                        response.completion,
                        status::FILE_TOO_LARGE,
                        pending.shape,
                    ));
                    return Ok(());
                }
                self.counters.bytes_read =
                    self.counters.bytes_read.saturating_add(data.len() as u64);
                if let Some(file) = self.files.get_mut(&(pending.device, pending.file)) {
                    file.read.record(*offset, data);
                }
            }
            (Body::Written(n), Request::Write { length, .. }) => {
                if n > *length {
                    return Err(RdpError::Channel(
                        "rdpdr : écriture plus longue que demandée".into(),
                    ));
                }
                self.counters.bytes_written = self.counters.bytes_written.saturating_add(n.into());
            }
            _ => {}
        }
        out.to_target.push(message.to_vec());
        Ok(())
    }

    /// Handles one complete message of the target.
    ///
    /// # Errors
    ///
    /// `RDP-E024` for a malformed message: the session ends.
    pub fn from_target(&mut self, message: &[u8], out: &mut DriveOut) -> Result<(), RdpError> {
        let (header, r) = rdpdr::header(message)?;
        if header.component == COMPONENT_PRINTER {
            self.counters.dropped += 1;
            return Ok(());
        }
        if header.component != COMPONENT_CORE {
            return Err(RdpError::Channel("rdpdr : composant inconnu".into()));
        }
        match header.packet {
            packet::SERVER_ANNOUNCE
            | packet::SERVER_CAPABILITY
            | packet::CLIENTID_CONFIRM
            | packet::USER_LOGGEDON => out.to_client.push(message.to_vec()),
            packet::DEVICE_REPLY => {
                if self.drives.contains(&rdpdr::device_reply(r)?) {
                    out.to_client.push(message.to_vec());
                } else {
                    self.counters.dropped += 1;
                }
            }
            packet::DEVICE_IOREQUEST => self.requested(message, out)?,
            _ => self.counters.dropped += 1,
        }
        Ok(())
    }

    /// Why a request may not be served, if so.
    fn verdict(&self, request: &rdpdr::IoRequest) -> Option<(u32, &'static str)> {
        let reason = match &request.request {
            Request::Read { .. } if !self.policy.read => {
                "lecture sur le poste sans la fonction file-upload"
            }
            Request::Write { .. } if !self.policy.write => {
                "écriture sur le poste sans la fonction file-download"
            }
            Request::SetInformation { .. } if !self.policy.write => {
                "modification sur le poste sans la fonction file-download"
            }
            Request::Create {
                access,
                disposition,
                options,
                ..
            } if !self.policy.write
                && (*disposition != FILE_OPEN
                    || access & WRITE_ACCESS != 0
                    || options & FILE_DELETE_ON_CLOSE != 0) =>
            {
                "création ou ouverture en écriture sans la fonction file-download"
            }
            Request::Create { .. }
                if self.files.len()
                    + self
                        .pending
                        .values()
                        .filter(|p| p.shape == Shape::Create)
                        .count()
                    >= MAX_OPEN =>
            {
                return Some((status::INSUFFICIENT_RESOURCES, "trop de fichiers ouverts"));
            }
            Request::SetVolume => "modification du volume",
            Request::DeviceControl => "contrôle de périphérique",
            Request::Other { .. } => {
                return Some((status::NOT_SUPPORTED, "fonction inconnue"));
            }
            _ => return None,
        };
        Some((status::ACCESS_DENIED, reason))
    }

    /// A Device I/O Request of the target: forwarded, or answered by the
    /// agent.
    fn requested(&mut self, message: &[u8], out: &mut DriveOut) -> Result<(), RdpError> {
        let request = rdpdr::io_request(message)?;
        let shape = request.request.shape();
        let answer =
            |status: u32| rdpdr::encode_error(request.device, request.completion, status, shape);
        if self.pending.contains_key(&request.completion) {
            return Err(RdpError::Channel(
                "rdpdr : identifiant de requête déjà en attente".into(),
            ));
        }
        if !self.drives.contains(&request.device) {
            self.refused(request.request.name(), "lecteur non annoncé");
            out.to_target.push(answer(status::ACCESS_DENIED));
            return Ok(());
        }
        if self.pending.len() >= MAX_PENDING {
            self.refused(request.request.name(), "trop de requêtes en attente");
            out.to_target.push(answer(status::INSUFFICIENT_RESOURCES));
            return Ok(());
        }
        if let Some((status, reason)) = self.verdict(&request) {
            self.refused(request.request.name(), reason);
            out.to_target.push(answer(status));
            return Ok(());
        }
        if let Some(reason) = self.policy.too_large(&request.request) {
            if let Request::Create { path, .. } = &request.request {
                self.refused(&format!("create {}", logged_path(path)), reason);
            } else {
                let file = (request.device, request.file);
                self.stopped(file, request.request.name(), reason);
            }
            out.to_target.push(answer(status::FILE_TOO_LARGE));
            return Ok(());
        }
        match &request.request {
            Request::Write { offset, .. } => {
                let data = message.get(request.data_at..).unwrap_or_default();
                if let Some(file) = self.files.get_mut(&(request.device, request.file)) {
                    file.written.record(*offset, data);
                }
            }
            Request::Close => {
                if let Some(file) = self.files.remove(&(request.device, request.file)) {
                    self.closed(&file);
                }
            }
            _ => {}
        }
        self.counters.forwarded += 1;
        self.pending.insert(
            request.completion,
            Pending {
                device: request.device,
                file: request.file,
                shape,
                request: request.request,
            },
        );
        out.to_client.push(message.to_vec());
        Ok(())
    }

    fn closed(&self, file: &OpenFile) {
        if file.read.bytes == 0 && file.written.bytes == 0 && !file.limited {
            return;
        }
        tracing::info!(
            event = "rdp.drive_file",
            target = self.label,
            path = file.path,
            bytes_read = file.read.bytes,
            bytes_written = file.written.bytes,
            sha256_read = file.read.digest(),
            sha256_written = file.written.digest(),
            limit_reached = file.limited,
            "fichier du poste lu ou écrit"
        );
    }

    /// The end of the session: the files still open are journaled.
    pub fn finish(&mut self) {
        for (_, file) in std::mem::take(&mut self.files) {
            self.closed(&file);
        }
        self.pending.clear();
    }
}

/// What the filter reads, on arbitrary input (fuzz target
/// `rdp_server_rdpdr`): messages prefixed by their length on two bytes, the
/// low bit of the first byte of each choosing the side.
#[doc(hidden)]
pub fn fuzz_drive(data: &[u8]) {
    let mut filter = DriveFilter::new(
        DrivePolicy {
            read: true,
            write: data.first().is_some_and(|b| b & 0x80 != 0),
            max_file_bytes: data
                .first()
                .is_some_and(|b| b & 0x40 != 0)
                .then_some(1 << 12),
        },
        "fuzz",
    );
    // One drive announced, so that requests reach the policy.
    let mut drive = Vec::new();
    drive.extend_from_slice(&COMPONENT_CORE.to_le_bytes());
    drive.extend_from_slice(&packet::DEVICELIST_ANNOUNCE.to_le_bytes());
    drive.extend_from_slice(&1u32.to_le_bytes());
    drive.extend_from_slice(&device_type::FILESYSTEM.to_le_bytes());
    drive.extend_from_slice(&1u32.to_le_bytes());
    drive.extend_from_slice(b"C\0\0\0\0\0\0\0");
    drive.extend_from_slice(&0u32.to_le_bytes());
    let mut out = DriveOut::default();
    let _ = filter.from_client(&drive, &mut out);
    let mut rest = data;
    while rest.len() >= 2 {
        let len = usize::from(u16::from_le_bytes([rest[0], rest[1]]));
        let Some(message) = rest.get(2..2 + len) else {
            break;
        };
        rest = &rest[2 + len..];
        let Some((&side, body)) = message.split_first() else {
            continue;
        };
        let mut out = DriveOut::default();
        let _ = if side & 1 == 0 {
            filter.from_target(body, &mut out)
        } else {
            filter.from_client(body, &mut out)
        };
    }
    filter.finish();
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::rdpdr::major;

    fn core(packet_id: u16, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&COMPONENT_CORE.to_le_bytes());
        out.extend_from_slice(&packet_id.to_le_bytes());
        out.extend_from_slice(body);
        out
    }

    fn device(kind: u32, id: u32, name: [u8; 8]) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend_from_slice(&kind.to_le_bytes());
        d.extend_from_slice(&id.to_le_bytes());
        d.extend_from_slice(&name);
        d.extend_from_slice(&0u32.to_le_bytes());
        d
    }

    fn announce(devices: &[Vec<u8>]) -> Vec<u8> {
        let mut body = u32::try_from(devices.len()).unwrap().to_le_bytes().to_vec();
        for d in devices {
            body.extend_from_slice(d);
        }
        core(packet::DEVICELIST_ANNOUNCE, &body)
    }

    fn request(completion: u32, file: u32, major_fn: u32, minor: u32, body: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        for v in [1u32, file, completion, major_fn, minor] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(body);
        core(packet::DEVICE_IOREQUEST, &b)
    }

    fn create(completion: u32, access: u32, disposition: u32, path: &str) -> Vec<u8> {
        let path: Vec<u8> = path
            .encode_utf16()
            .chain(std::iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect();
        let mut body = Vec::new();
        body.extend_from_slice(&access.to_le_bytes());
        body.extend_from_slice(&0u64.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&7u32.to_le_bytes());
        body.extend_from_slice(&disposition.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&u32::try_from(path.len()).unwrap().to_le_bytes());
        body.extend_from_slice(&path);
        request(completion, 0, major::CREATE, 0, &body)
    }

    fn read(completion: u32, file: u32, length: u32, offset: u64) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&length.to_le_bytes());
        body.extend_from_slice(&offset.to_le_bytes());
        body.extend_from_slice(&[0; 20]);
        request(completion, file, major::READ, 0, &body)
    }

    fn write(completion: u32, file: u32, offset: u64, data: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
        body.extend_from_slice(&offset.to_le_bytes());
        body.extend_from_slice(&[0; 20]);
        body.extend_from_slice(data);
        request(completion, file, major::WRITE, 0, &body)
    }

    fn response(completion: u32, io_status: u32, tail: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        for v in [1u32, completion, io_status] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(tail);
        core(packet::DEVICE_IOCOMPLETION, &b)
    }

    fn status_of(message: &[u8]) -> u32 {
        rdpdr::io_response(message).unwrap().0.io_status
    }

    fn rights(read: bool, write: bool) -> Rights {
        let mut r = Rights::DRIVE_REDIRECTION;
        if read {
            r = r.with(Rights::FILE_UPLOAD);
        }
        if write {
            r = r.with(Rights::FILE_DOWNLOAD);
        }
        r
    }

    /// A filter with drive 1 announced.
    fn filter(read: bool, write: bool) -> DriveFilter {
        let mut f = DriveFilter::new(
            DrivePolicy::new(rights(read, write), None).unwrap(),
            "admin@srv",
        );
        let mut out = DriveOut::default();
        f.from_client(
            &announce(&[device(device_type::FILESYSTEM, 1, *b"C\0\0\0\0\0\0\0")]),
            &mut out,
        )
        .unwrap();
        assert_eq!(out.to_target.len(), 1);
        f
    }

    /// Opens `path` as file `file` through the filter.
    fn open(f: &mut DriveFilter, completion: u32, file: u32, path: &str) {
        let mut out = DriveOut::default();
        f.from_target(&create(completion, 0x8000_0000, FILE_OPEN, path), &mut out)
            .unwrap();
        assert_eq!(out.to_client.len(), 1, "create forwarded");
        let mut tail = file.to_le_bytes().to_vec();
        tail.push(0);
        let mut out = DriveOut::default();
        f.from_client(&response(completion, 0, &tail), &mut out)
            .unwrap();
        assert_eq!(out.to_target.len(), 1);
    }

    #[test]
    fn no_drive_function_no_policy() {
        assert!(DrivePolicy::new(Rights::FILE_UPLOAD.with(Rights::FILE_DOWNLOAD), None).is_none());
        assert_eq!(
            DrivePolicy::new(rights(true, false), None),
            Some(DrivePolicy {
                read: true,
                write: false,
                max_file_bytes: None,
            })
        );
    }

    #[test]
    fn only_file_systems_reach_the_target() {
        let mut f = DriveFilter::new(DrivePolicy::new(rights(true, true), None).unwrap(), "t");
        let mut out = DriveOut::default();
        f.from_client(
            &announce(&[
                device(device_type::PRINT, 7, *b"PRN1\0\0\0\0"),
                device(device_type::FILESYSTEM, 1, *b"C\0\0\0\0\0\0\0"),
                device(device_type::SMARTCARD, 8, *b"SCARD\0\0\0"),
                device(device_type::SERIAL, 9, *b"COM1\0\0\0\0"),
            ]),
            &mut out,
        )
        .unwrap();
        // The target sees the drive only.
        let (_, r) = rdpdr::header(&out.to_target[0]).unwrap();
        let seen = rdpdr::devices(r).unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].id, 1);
        // The client is answered for the three others.
        assert_eq!(out.to_client.len(), 3);
        assert_eq!(f.counters().refused, 3);
        // A reply of the target for a refused device is dropped.
        let mut out = DriveOut::default();
        let mut body = 7u32.to_le_bytes().to_vec();
        body.extend_from_slice(&0u32.to_le_bytes());
        f.from_target(&core(packet::DEVICE_REPLY, &body), &mut out)
            .unwrap();
        assert_eq!(out.to_client.len(), 0);
        // Printer component messages are dropped both ways.
        let printer = [0x52, 0x50, 0x43, 0x50, 0, 0, 0, 0];
        f.from_client(&printer, &mut out).unwrap();
        f.from_target(&printer, &mut out).unwrap();
        assert!(out.to_client.is_empty() && out.to_target.is_empty());
    }

    #[test]
    fn a_read_needs_file_upload() {
        let mut f = filter(false, true);
        open(&mut f, 1, 5, "\\a.txt");
        let mut out = DriveOut::default();
        f.from_target(&read(2, 5, 4096, 0), &mut out).unwrap();
        assert_eq!(out.to_client.len(), 0);
        assert_eq!(out.to_target.len(), 1);
        let reply = &out.to_target[0];
        assert_eq!(status_of(reply), status::ACCESS_DENIED);
        // Complete: Length present.
        assert_eq!(reply.len(), 20);
    }

    #[test]
    fn a_change_needs_file_download() {
        let mut f = filter(true, false);
        for message in [
            create(1, 0x8000_0000, 2, "\\new.txt"),       // FILE_CREATE
            create(2, 0x4000_0000, FILE_OPEN, "\\a.txt"), // GENERIC_WRITE
            create(3, 0x0001_0000, FILE_OPEN, "\\a.txt"), // DELETE
            write(4, 5, 0, b"x"),
            request(5, 5, major::SET_INFORMATION, 0, &[0; 32]),
            request(6, 5, major::DEVICE_CONTROL, 0, &[0; 32]),
            request(7, 5, major::SET_VOLUME_INFORMATION, 0, &[0; 32]),
        ] {
            let mut out = DriveOut::default();
            f.from_target(&message, &mut out).unwrap();
            assert_eq!(out.to_client.len(), 0);
            assert_eq!(status_of(&out.to_target[0]), status::ACCESS_DENIED);
        }
        // A plain open for reading goes through.
        open(&mut f, 8, 5, "\\a.txt");
    }

    #[test]
    fn requests_on_an_unknown_drive_are_refused() {
        let mut f = DriveFilter::new(DrivePolicy::new(rights(true, true), None).unwrap(), "t");
        let mut out = DriveOut::default();
        f.from_target(&read(1, 5, 10, 0), &mut out).unwrap();
        assert_eq!(out.to_client.len(), 0);
        assert_eq!(status_of(&out.to_target[0]), status::ACCESS_DENIED);
    }

    /// REG-RDP-05: an error response of the client, truncated, reaches the
    /// target with every field.
    #[test]
    fn reg_rdp_05_error_responses_are_completed() {
        let mut f = filter(true, true);
        open(&mut f, 1, 5, "\\dir");
        for (completion, message, shape_len) in [
            (2, read(2, 5, 10, 0), 20),
            (3, request(3, 5, major::QUERY_INFORMATION, 0, &[0; 32]), 20),
            (4, request(4, 5, major::DIRECTORY_CONTROL, 1, &[0; 32]), 21),
            (5, create(5, 0x8000_0000, FILE_OPEN, "\\locked"), 21),
            (6, request(6, 5, major::SET_INFORMATION, 0, &[0; 32]), 21),
        ] {
            let mut out = DriveOut::default();
            f.from_target(&message, &mut out).unwrap();
            assert_eq!(out.to_client.len(), 1);
            let mut out = DriveOut::default();
            // The client answers with the fixed part only.
            f.from_client(&response(completion, status::ACCESS_DENIED, &[]), &mut out)
                .unwrap();
            assert_eq!(out.to_target[0].len(), shape_len);
            assert_eq!(status_of(&out.to_target[0]), status::ACCESS_DENIED);
        }
        assert_eq!(f.counters().completed, 5);
        // An answer to nothing is dropped.
        let mut out = DriveOut::default();
        f.from_client(&response(99, 0, &[0; 5]), &mut out).unwrap();
        assert_eq!(out.to_target.len(), 0);
    }

    #[test]
    fn a_read_longer_than_asked_ends_the_session() {
        let mut f = filter(true, false);
        open(&mut f, 1, 5, "\\a");
        let mut out = DriveOut::default();
        f.from_target(&read(2, 5, 2, 0), &mut out).unwrap();
        let mut tail = 3u32.to_le_bytes().to_vec();
        tail.extend_from_slice(b"abc");
        assert!(f.from_client(&response(2, 0, &tail), &mut out).is_err());
    }

    #[test]
    fn a_repeated_completion_id_ends_the_session() {
        let mut f = filter(true, false);
        open(&mut f, 1, 5, "\\a");
        let mut out = DriveOut::default();
        f.from_target(&read(2, 5, 2, 0), &mut out).unwrap();
        assert!(f.from_target(&read(2, 5, 2, 0), &mut out).is_err());
    }

    #[test]
    fn written_data_is_hashed_in_sequence() {
        let mut f = filter(false, true);
        open(&mut f, 1, 5, "\\out.bin");
        for (i, chunk) in [b"hello ".as_slice(), b"world"].iter().enumerate() {
            let offset = if i == 0 { 0 } else { 6 };
            let completion = 10 + u32::try_from(i).unwrap();
            let mut out = DriveOut::default();
            f.from_target(&write(completion, 5, offset, chunk), &mut out)
                .unwrap();
            assert_eq!(out.to_client.len(), 1);
            let mut tail = u32::try_from(chunk.len()).unwrap().to_le_bytes().to_vec();
            tail.push(0);
            f.from_client(&response(completion, 0, &tail), &mut out)
                .unwrap();
        }
        let file = f.files.get(&(1, 5)).unwrap();
        assert_eq!(
            file.written.digest().unwrap(),
            hex(&ostena_crypto::sha256::digest(b"hello world"))
        );
        assert_eq!(f.counters().bytes_written, 11);
        // A seek breaks the sequence: no digest.
        let mut out = DriveOut::default();
        f.from_target(&write(20, 5, 100, b"x"), &mut out).unwrap();
        assert!(f.files.get(&(1, 5)).unwrap().written.digest().is_none());
        // Closed: forgotten.
        f.from_target(&request(21, 5, major::CLOSE, 0, &[0; 32]), &mut out)
            .unwrap();
        assert_eq!(f.files.len(), 0);
    }

    /// REG-RDP-01: a copy of 5 GB from the workstation to the target, in
    /// reads of 64 KiB, goes through the filter without error, counted and
    /// hashed end to end.
    #[test]
    fn reg_rdp_01_a_copy_of_5_gb_goes_through() {
        const CHUNK: u32 = 64 * 1024;
        const TOTAL: u64 = 5 * 1024 * 1024 * 1024;
        let mut f = filter(true, false);
        open(&mut f, 1, 5, "\\big.iso");
        let mut data = vec![0u8; CHUNK as usize];
        let mut expected = Hasher::new();
        let mut offset = 0u64;
        let mut completion = 2u32;
        let mut tail = Vec::with_capacity(CHUNK as usize + 4);
        while offset < TOTAL {
            data[..8].copy_from_slice(&offset.to_le_bytes());
            expected.update(&data);
            let mut out = DriveOut::default();
            f.from_target(&read(completion, 5, CHUNK, offset), &mut out)
                .unwrap();
            assert_eq!(out.to_client.len(), 1);
            tail.clear();
            tail.extend_from_slice(&CHUNK.to_le_bytes());
            tail.extend_from_slice(&data);
            let mut out = DriveOut::default();
            f.from_client(&response(completion, 0, &tail), &mut out)
                .unwrap();
            assert_eq!(out.to_target.len(), 1);
            offset += u64::from(CHUNK);
            completion = completion.wrapping_add(1);
        }
        assert_eq!(f.counters().bytes_read, TOTAL);
        assert_eq!(f.pending.len(), 0);
        let file = f.files.get(&(1, 5)).unwrap();
        assert_eq!(file.read.digest().unwrap(), hex(&expected.digest()));
    }

    /// A filter with drive 1 announced and files of `max` bytes at most.
    fn limited(max: u64) -> DriveFilter {
        let mut f = filter(true, true);
        f.policy.max_file_bytes = Some(max);
        f
    }

    /// The status the agent answers to `message`; `None` if forwarded.
    fn refusal(f: &mut DriveFilter, message: &[u8]) -> Option<u32> {
        let mut out = DriveOut::default();
        f.from_target(message, &mut out).unwrap();
        assert_eq!(out.to_client.len() + out.to_target.len(), 1);
        out.to_target.first().map(|m| status_of(m))
    }

    fn set(completion: u32, class: u32, value: u64) -> Vec<u8> {
        let mut body = class.to_le_bytes().to_vec();
        body.extend_from_slice(&8u32.to_le_bytes());
        body.extend_from_slice(&[0; 24]);
        body.extend_from_slice(&value.to_le_bytes());
        request(completion, 5, major::SET_INFORMATION, 0, &body)
    }

    #[test]
    fn a_file_written_stops_at_the_limit() {
        const TOO: Option<u32> = Some(status::FILE_TOO_LARGE);
        let mut f = limited(100);
        open(&mut f, 1, 5, "\\out.bin");
        assert_eq!(refusal(&mut f, &write(2, 5, 0, &[1; 60])), None);
        assert_eq!(refusal(&mut f, &write(3, 5, 60, &[1; 40])), None);
        // The next byte, a write across the limit, a hole then a byte, the
        // end of the file wherever it is (offset -1).
        assert_eq!(refusal(&mut f, &write(4, 5, 100, &[1])), TOO);
        assert_eq!(refusal(&mut f, &write(5, 5, 99, &[1; 2])), TOO);
        assert_eq!(refusal(&mut f, &write(6, 5, 1 << 40, &[1])), TOO);
        assert_eq!(refusal(&mut f, &write(7, 5, u64::MAX, &[1])), TOO);
        // Opened again: the limit is that of the file, not of the handle.
        open(&mut f, 8, 6, "\\out.bin");
        assert_eq!(refusal(&mut f, &write(9, 6, 100, &[1])), TOO);
        // Sizes set without a write.
        assert_eq!(
            refusal(&mut f, &set(10, information::END_OF_FILE, 100)),
            None
        );
        assert_eq!(
            refusal(&mut f, &set(11, information::END_OF_FILE, 101)),
            TOO
        );
        assert_eq!(refusal(&mut f, &set(12, information::ALLOCATION, 101)), TOO);
        assert_eq!(refusal(&mut f, &set(13, 39, 1)), TOO);
        let cut = request(14, 5, major::SET_INFORMATION, 0, &20u32.to_le_bytes());
        assert_eq!(refusal(&mut f, &cut), TOO);
        assert_eq!(
            refusal(&mut f, &set(15, information::RENAME, 1 << 40)),
            None
        );
        // Open to append only: each write goes to the end, unmeasured.
        assert_eq!(refusal(&mut f, &create(16, APPEND, FILE_OPEN, "\\a")), TOO);
        assert_eq!(
            refusal(&mut f, &create(17, APPEND | 2, FILE_OPEN, "\\a")),
            None
        );
        // Refused, the file is journaled as stopped, with what passed.
        let file = &f.files[&(1, 5)];
        assert!(file.limited);
        assert_eq!(file.written.bytes, 100);
        // The session goes on.
        assert_eq!(refusal(&mut f, &write(18, 5, 0, &[1; 100])), None);
    }

    #[test]
    fn a_file_read_stops_at_the_limit() {
        let mut f = limited(100);
        open(&mut f, 1, 5, "\\in.bin");
        let mut answered = |completion: u32, offset: u64, n: usize| {
            assert_eq!(refusal(&mut f, &read(completion, 5, 4096, offset)), None);
            let mut tail = u32::try_from(n).unwrap().to_le_bytes().to_vec();
            tail.extend(vec![7; n]);
            let mut out = DriveOut::default();
            f.from_client(&response(completion, 0, &tail), &mut out)
                .unwrap();
            assert_eq!(out.to_target.len(), 1);
            (status_of(&out.to_target[0]), out.to_target[0].len())
        };
        // Blocks longer than what is left of a file that fits.
        assert_eq!(answered(2, 0, 100).0, status::SUCCESS);
        assert_eq!(answered(3, 100, 0).0, status::SUCCESS);
        // A larger one: not a byte of the answer that crosses the limit.
        assert_eq!(answered(4, 0, 101), (status::FILE_TOO_LARGE, 20));
        assert_eq!(answered(5, 100, 1), (status::FILE_TOO_LARGE, 20));
        assert_eq!(
            refusal(&mut f, &read(6, 5, 1, 101)),
            Some(status::FILE_TOO_LARGE)
        );
        assert_eq!(f.files[&(1, 5)].read.bytes, 100);
        assert_eq!(f.counters().bytes_read, 100);
    }

    #[test]
    fn paths_are_bounded_and_sanitised() {
        assert_eq!(logged_path("a\nb"), "a?b");
        let long = "x".repeat(1000);
        assert_eq!(logged_path(&long).chars().count(), MAX_LOGGED_PATH + 1);
    }

    proptest! {
        /// Whatever the target asks, nothing it may not do reaches the
        /// client: no read without file-upload, no write, change or
        /// creation without file-download.
        #[test]
        fn nothing_outside_the_functions_reaches_the_client(
            read_right in any::<bool>(),
            write_right in any::<bool>(),
            asks in proptest::collection::vec((0u32..0x14, 0u32..3, any::<u32>(), 0u32..6), 1..40),
        ) {
            let mut f = filter(read_right, write_right);
            for (i, (major_fn, minor, access, disposition)) in asks.into_iter().enumerate() {
                let completion = u32::try_from(i).unwrap() + 100;
                let message = match major_fn {
                    major::CREATE => create(completion, access, disposition, "\\p"),
                    major::READ => read(completion, 0, 10, 0),
                    major::WRITE => write(completion, 0, 0, b"abc"),
                    m => request(completion, 0, m, minor, &[0; 40]),
                };
                let mut out = DriveOut::default();
                if f.from_target(&message, &mut out).is_err() {
                    continue;
                }
                for sent in &out.to_client {
                    let r = rdpdr::io_request(sent).unwrap();
                    match r.request {
                        Request::Read { .. } => prop_assert!(read_right),
                        Request::Write { .. } | Request::SetInformation { .. } => prop_assert!(write_right),
                        Request::Create { access, disposition, options, .. } => prop_assert!(
                            write_right
                                || (disposition == FILE_OPEN
                                    && access & WRITE_ACCESS == 0
                                    && options & FILE_DELETE_ON_CLOSE == 0)
                        ),
                        Request::DeviceControl | Request::SetVolume | Request::Other { .. } => {
                            prop_assert!(false, "never forwarded");
                        }
                        _ => {}
                    }
                }
                // Every request is answered or forwarded, once.
                prop_assert_eq!(out.to_client.len() + out.to_target.len(), 1);
            }
        }

        /// Under a limit, whatever is asked: no byte and no size past it is
        /// forwarded.
        #[test]
        fn nothing_past_the_limit_is_forwarded(
            asks in proptest::collection::vec(
                (0u32..4, 0u64..300, 0usize..300, any::<bool>()), 1..60),
        ) {
            const MAX: u64 = 200;
            let mut f = limited(MAX);
            open(&mut f, 1, 5, "\\p");
            for (i, (kind, offset, n, far)) in asks.into_iter().enumerate() {
                let completion = u32::try_from(i).unwrap() + 100;
                let offset = if far { u64::MAX - offset } else { offset };
                let message = match kind {
                    0 => write(completion, 5, offset, &vec![0; n]),
                    1 => set(completion, information::END_OF_FILE, offset),
                    2 => set(completion, information::ALLOCATION, offset),
                    _ => read(completion, 5, 4096, offset),
                };
                let mut out = DriveOut::default();
                f.from_target(&message, &mut out).unwrap();
                for sent in &out.to_client {
                    match rdpdr::io_request(sent).unwrap().request {
                        Request::Write { offset, length } => {
                            prop_assert!(offset + u64::from(length) <= MAX);
                        }
                        Request::SetInformation { size, .. } => prop_assert!(size.unwrap() <= MAX),
                        Request::Read { offset, .. } => {
                            let mut tail = u32::try_from(n).unwrap().to_le_bytes().to_vec();
                            tail.extend(vec![0; n]);
                            let mut given = DriveOut::default();
                            f.from_client(&response(completion, 0, &tail), &mut given).unwrap();
                            let ok = status_of(&given.to_target[0]) == status::SUCCESS;
                            prop_assert_eq!(ok, offset + n as u64 <= MAX);
                            if !ok {
                                prop_assert_eq!(given.to_target[0].len(), 20);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        #[test]
        fn the_filter_never_panics(data in proptest::collection::vec(any::<u8>(), 0..1024)) {
            fuzz_drive(&data);
        }
    }
}
