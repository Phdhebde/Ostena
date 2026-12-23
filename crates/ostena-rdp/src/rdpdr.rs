//! The part of the device redirection channel ([MS-RDPEFS]) the native
//! server reads and writes (ADR-0028 section 4): the header of every PDU,
//! the device announcements of the client, the I/O requests of the target
//! and the I/O responses of the client, and the complete error responses
//! the agent sends in place of the client.
//!
//! The module has no I/O and no policy (see [`crate::server::drive`]): it
//! decodes what the filter needs and encodes what it sends. Every length
//! is checked against the message; nothing is allocated from a length the
//! peer announced before the bytes are there.

use crate::error::RdpError;

/// Name of the device redirection static channel.
pub const CHANNEL: &str = "rdpdr";

/// `RDPDR_CTYP_CORE`.
pub const COMPONENT_CORE: u16 = 0x4472;
/// `RDPDR_CTYP_PRN`.
pub const COMPONENT_PRINTER: u16 = 0x5052;

/// Packet identifiers of the core component ([MS-RDPEFS] 2.2.1.1).
pub mod packet {
    /// `PAKID_CORE_SERVER_ANNOUNCE`.
    pub const SERVER_ANNOUNCE: u16 = 0x496E;
    /// `PAKID_CORE_CLIENTID_CONFIRM` (both directions).
    pub const CLIENTID_CONFIRM: u16 = 0x4343;
    /// `PAKID_CORE_CLIENT_NAME`.
    pub const CLIENT_NAME: u16 = 0x434E;
    /// `PAKID_CORE_DEVICELIST_ANNOUNCE`.
    pub const DEVICELIST_ANNOUNCE: u16 = 0x4441;
    /// `PAKID_CORE_DEVICE_REPLY`.
    pub const DEVICE_REPLY: u16 = 0x6472;
    /// `PAKID_CORE_DEVICE_IOREQUEST`.
    pub const DEVICE_IOREQUEST: u16 = 0x4952;
    /// `PAKID_CORE_DEVICE_IOCOMPLETION`.
    pub const DEVICE_IOCOMPLETION: u16 = 0x4943;
    /// `PAKID_CORE_SERVER_CAPABILITY`.
    pub const SERVER_CAPABILITY: u16 = 0x5350;
    /// `PAKID_CORE_CLIENT_CAPABILITY`.
    pub const CLIENT_CAPABILITY: u16 = 0x4350;
    /// `PAKID_CORE_DEVICELIST_REMOVE`.
    pub const DEVICELIST_REMOVE: u16 = 0x444D;
    /// `PAKID_CORE_USER_LOGGEDON`.
    pub const USER_LOGGEDON: u16 = 0x554C;
}

/// Device types ([MS-RDPEFS] 2.2.1.3).
pub mod device_type {
    /// `RDPDR_DTYP_SERIAL`.
    pub const SERIAL: u32 = 0x01;
    /// `RDPDR_DTYP_PARALLEL`.
    pub const PARALLEL: u32 = 0x02;
    /// `RDPDR_DTYP_PRINT`.
    pub const PRINT: u32 = 0x04;
    /// `RDPDR_DTYP_FILESYSTEM`.
    pub const FILESYSTEM: u32 = 0x08;
    /// `RDPDR_DTYP_SMARTCARD`.
    pub const SMARTCARD: u32 = 0x20;
}

/// Major functions of an I/O request ([MS-RDPEFS] 2.2.1.4).
pub mod major {
    /// `IRP_MJ_CREATE`.
    pub const CREATE: u32 = 0x00;
    /// `IRP_MJ_CLOSE`.
    pub const CLOSE: u32 = 0x02;
    /// `IRP_MJ_READ`.
    pub const READ: u32 = 0x03;
    /// `IRP_MJ_WRITE`.
    pub const WRITE: u32 = 0x04;
    /// `IRP_MJ_QUERY_INFORMATION`.
    pub const QUERY_INFORMATION: u32 = 0x05;
    /// `IRP_MJ_SET_INFORMATION`.
    pub const SET_INFORMATION: u32 = 0x06;
    /// `IRP_MJ_QUERY_VOLUME_INFORMATION`.
    pub const QUERY_VOLUME_INFORMATION: u32 = 0x0A;
    /// `IRP_MJ_SET_VOLUME_INFORMATION`.
    pub const SET_VOLUME_INFORMATION: u32 = 0x0B;
    /// `IRP_MJ_DIRECTORY_CONTROL`.
    pub const DIRECTORY_CONTROL: u32 = 0x0C;
    /// `IRP_MJ_DEVICE_CONTROL`.
    pub const DEVICE_CONTROL: u32 = 0x0E;
    /// `IRP_MJ_LOCK_CONTROL`.
    pub const LOCK_CONTROL: u32 = 0x11;
}

/// `IRP_MN_QUERY_DIRECTORY`.
pub const MINOR_QUERY_DIRECTORY: u32 = 0x01;
/// `IRP_MN_NOTIFY_CHANGE_DIRECTORY`.
pub const MINOR_NOTIFY_CHANGE_DIRECTORY: u32 = 0x02;

/// NTSTATUS values the agent sends.
pub mod status {
    /// `STATUS_SUCCESS`.
    pub const SUCCESS: u32 = 0x0000_0000;
    /// `STATUS_UNSUCCESSFUL`.
    pub const UNSUCCESSFUL: u32 = 0xC000_0001;
    /// `STATUS_ACCESS_DENIED`.
    pub const ACCESS_DENIED: u32 = 0xC000_0022;
    /// `STATUS_INSUFFICIENT_RESOURCES`.
    pub const INSUFFICIENT_RESOURCES: u32 = 0xC000_009A;
    /// `STATUS_NOT_SUPPORTED`.
    pub const NOT_SUPPORTED: u32 = 0xC000_00BB;
    /// `STATUS_FILE_TOO_LARGE`.
    pub const FILE_TOO_LARGE: u32 = 0xC000_0904;
}

fn malformed(what: &str) -> RdpError {
    RdpError::Channel(format!("rdpdr : {what}"))
}

/// A little-endian reader over a message, every read checked.
#[derive(Debug, Clone, Copy)]
pub struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    /// A reader over `data`.
    pub fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    /// The bytes not read yet.
    pub fn rest(&self) -> &'a [u8] {
        self.data
    }

    /// The next `n` bytes.
    ///
    /// # Errors
    ///
    /// `RDP-E024` past the end.
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], RdpError> {
        if self.data.len() < n {
            return Err(malformed("PDU tronquée"));
        }
        let (head, tail) = self.data.split_at(n);
        self.data = tail;
        Ok(head)
    }

    /// One byte.
    ///
    /// # Errors
    ///
    /// `RDP-E024` past the end.
    pub fn u8(&mut self) -> Result<u8, RdpError> {
        Ok(self.take(1)?[0])
    }

    /// A `u16`.
    ///
    /// # Errors
    ///
    /// `RDP-E024` past the end.
    pub fn u16(&mut self) -> Result<u16, RdpError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    /// A `u32`.
    ///
    /// # Errors
    ///
    /// `RDP-E024` past the end.
    pub fn u32(&mut self) -> Result<u32, RdpError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// A `u64`.
    ///
    /// # Errors
    ///
    /// `RDP-E024` past the end.
    pub fn u64(&mut self) -> Result<u64, RdpError> {
        let lo = u64::from(self.u32()?);
        let hi = u64::from(self.u32()?);
        Ok(lo | (hi << 32))
    }

    /// `n` bytes given by a length field of the peer.
    ///
    /// # Errors
    ///
    /// `RDP-E024` past the end.
    pub fn take_u32(&mut self, n: u32) -> Result<&'a [u8], RdpError> {
        self.take(usize::try_from(n).map_err(|_| malformed("longueur"))?)
    }
}

/// The header of every PDU (`RDPDR_HEADER`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// `Component`.
    pub component: u16,
    /// `PacketId`.
    pub packet: u16,
}

/// Reads the header of `message`; the reader is left after it.
///
/// # Errors
///
/// `RDP-E024` for a message shorter than the header.
pub fn header(message: &[u8]) -> Result<(Header, Reader<'_>), RdpError> {
    let mut r = Reader::new(message);
    let component = r.u16()?;
    let packet = r.u16()?;
    Ok((Header { component, packet }, r))
}

fn put_header(out: &mut Vec<u8>, packet: u16) {
    out.extend_from_slice(&COMPONENT_CORE.to_le_bytes());
    out.extend_from_slice(&packet.to_le_bytes());
}

/// One device of a Client Device List Announce (`DEVICE_ANNOUNCE`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device<'a> {
    /// `DeviceType`.
    pub kind: u32,
    /// `DeviceId`.
    pub id: u32,
    /// `PreferredDosName`, up to its first NUL, ASCII only.
    pub dos_name: String,
    /// The whole announcement, as the client sent it.
    pub raw: &'a [u8],
}

/// Largest number of devices read from one announcement.
pub const MAX_DEVICES: usize = 64;

/// The devices of a Client Device List Announce (after the header) or of
/// the list of a Device List Remove when `remove` (identifiers only).
///
/// # Errors
///
/// `RDP-E024` for a truncated list, or more than [`MAX_DEVICES`].
pub fn devices(mut r: Reader<'_>) -> Result<Vec<Device<'_>>, RdpError> {
    let count = r.u32()?;
    if usize::try_from(count).map_or(true, |c| c > MAX_DEVICES) {
        return Err(malformed("trop de périphériques annoncés"));
    }
    let mut out = Vec::new();
    for _ in 0..count {
        let start = r.rest();
        let kind = r.u32()?;
        let id = r.u32()?;
        let dos = r.take(8)?;
        let data_len = r.u32()?;
        r.take_u32(data_len)?;
        let used = start.len() - r.rest().len();
        let dos_name = dos
            .iter()
            .take_while(|b| **b != 0)
            .map(|b| {
                if b.is_ascii_graphic() {
                    char::from(*b)
                } else {
                    '?'
                }
            })
            .collect();
        out.push(Device {
            kind,
            id,
            dos_name,
            raw: &start[..used],
        });
    }
    if !r.rest().is_empty() {
        return Err(malformed("octets après la liste des périphériques"));
    }
    Ok(out)
}

/// The identifiers of a Device List Remove (after the header).
///
/// # Errors
///
/// `RDP-E024` for a truncated list, or more than [`MAX_DEVICES`].
pub fn removed(mut r: Reader<'_>) -> Result<Vec<u32>, RdpError> {
    let count = r.u32()?;
    if usize::try_from(count).map_or(true, |c| c > MAX_DEVICES) {
        return Err(malformed("trop de périphériques retirés"));
    }
    (0..count).map(|_| r.u32()).collect()
}

/// A Client Device List Announce with `devices`.
pub fn encode_devices(devices: &[Device<'_>]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + devices.iter().map(|d| d.raw.len()).sum::<usize>());
    put_header(&mut out, packet::DEVICELIST_ANNOUNCE);
    out.extend_from_slice(&u32::try_from(devices.len()).unwrap_or(0).to_le_bytes());
    for d in devices {
        out.extend_from_slice(d.raw);
    }
    out
}

/// A Device List Remove with `ids`.
pub fn encode_removed(ids: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + 4 * ids.len());
    put_header(&mut out, packet::DEVICELIST_REMOVE);
    out.extend_from_slice(&u32::try_from(ids.len()).unwrap_or(0).to_le_bytes());
    for id in ids {
        out.extend_from_slice(&id.to_le_bytes());
    }
    out
}

/// A Server Device Announce Response for `device`.
pub fn encode_device_reply(device: u32, result: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    put_header(&mut out, packet::DEVICE_REPLY);
    out.extend_from_slice(&device.to_le_bytes());
    out.extend_from_slice(&result.to_le_bytes());
    out
}

/// The identifier of the device a Server Device Announce Response is for.
///
/// # Errors
///
/// `RDP-E024` when truncated.
pub fn device_reply(mut r: Reader<'_>) -> Result<u32, RdpError> {
    let device = r.u32()?;
    r.u32()?;
    Ok(device)
}

/// What an I/O request asks, as far as the filter reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// `IRP_MJ_CREATE`.
    Create {
        /// `DesiredAccess`.
        access: u32,
        /// `AllocationSize`.
        allocation: u64,
        /// `CreateDisposition`.
        disposition: u32,
        /// `CreateOptions`.
        options: u32,
        /// `Path`, decoded (lossy), without its NUL.
        path: String,
    },
    /// `IRP_MJ_CLOSE`.
    Close,
    /// `IRP_MJ_READ`.
    Read {
        /// `Length`.
        length: u32,
        /// `Offset`.
        offset: u64,
    },
    /// `IRP_MJ_WRITE`, its data in the message after [`IoRequest::data_at`].
    Write {
        /// `Length`.
        length: u32,
        /// `Offset`.
        offset: u64,
    },
    /// `IRP_MJ_QUERY_INFORMATION`.
    QueryInformation,
    /// `IRP_MJ_SET_INFORMATION`.
    SetInformation {
        /// `FsInformationClass`, 0 if absent.
        class: u32,
        /// The first 8 bytes of the buffer: the size, for the classes of
        /// the end and of the allocation of a file.
        size: Option<u64>,
    },
    /// `IRP_MJ_QUERY_VOLUME_INFORMATION`.
    QueryVolume,
    /// `IRP_MJ_SET_VOLUME_INFORMATION`.
    SetVolume,
    /// `IRP_MJ_DIRECTORY_CONTROL`, `IRP_MN_QUERY_DIRECTORY`.
    QueryDirectory,
    /// `IRP_MJ_DIRECTORY_CONTROL`, `IRP_MN_NOTIFY_CHANGE_DIRECTORY`.
    NotifyChange,
    /// `IRP_MJ_DEVICE_CONTROL`.
    DeviceControl,
    /// `IRP_MJ_LOCK_CONTROL`.
    Lock,
    /// Any other function.
    Other {
        /// `MajorFunction`.
        major: u32,
        /// `MinorFunction`.
        minor: u32,
    },
}

/// A Device I/O Request (`DR_DEVICE_IOREQUEST` and what follows).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoRequest {
    /// `DeviceId`.
    pub device: u32,
    /// `FileId`.
    pub file: u32,
    /// `CompletionId`.
    pub completion: u32,
    /// What it asks.
    pub request: Request,
    /// Offset of the data of a write in the message.
    pub data_at: usize,
}

/// Longest path read, in UTF-16 units (beyond: refused).
pub const MAX_PATH_UNITS: usize = 32 * 1024;

/// Decodes a NUL-terminated UTF-16LE path, lossy, without its NUL.
fn utf16_path(bytes: &[u8]) -> Result<String, RdpError> {
    if !bytes.len().is_multiple_of(2) || bytes.len() / 2 > MAX_PATH_UNITS {
        return Err(malformed("chemin UTF-16 invalide"));
    }
    let units = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|&u| u != 0);
    Ok(char::decode_utf16(units)
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect())
}

/// The classes of set information that the client side of a drive serves
/// ([MS-RDPEFS] 2.2.3.3.9).
pub mod information {
    /// `FileBasicInformation`.
    pub const BASIC: u32 = 4;
    /// `FileRenameInformation`.
    pub const RENAME: u32 = 10;
    /// `FileDispositionInformation`.
    pub const DISPOSITION: u32 = 13;
    /// `FileAllocationInformation`.
    pub const ALLOCATION: u32 = 19;
    /// `FileEndOfFileInformation`.
    pub const END_OF_FILE: u32 = 20;
}

/// `FsInformationClass`, `Length`, 24 bytes of padding, buffer. A shorter
/// message is for the client to refuse.
fn set_information(mut r: Reader<'_>) -> Request {
    let class = r.u32().unwrap_or(0);
    let mut size = || {
        r.take(28).ok()?;
        r.u64().ok()
    };
    Request::SetInformation {
        class,
        size: size(),
    }
}

/// Reads a Device I/O Request (after the header).
///
/// # Errors
///
/// `RDP-E024` for a truncated or inconsistent request.
pub fn io_request(message: &[u8]) -> Result<IoRequest, RdpError> {
    let (_, mut r) = header(message)?;
    let device = r.u32()?;
    let file = r.u32()?;
    let completion = r.u32()?;
    let major_fn = r.u32()?;
    let minor_fn = r.u32()?;
    let mut data_at = 0;
    let request = match major_fn {
        major::CREATE => {
            let access = r.u32()?;
            let allocation = r.u64()?;
            r.u32()?; // FileAttributes
            r.u32()?; // SharedAccess
            let disposition = r.u32()?;
            let options = r.u32()?;
            let len = r.u32()?;
            let path = utf16_path(r.take_u32(len)?)?;
            Request::Create {
                access,
                allocation,
                disposition,
                options,
                path,
            }
        }
        major::CLOSE => Request::Close,
        major::READ | major::WRITE => {
            let length = r.u32()?;
            let offset = r.u64()?;
            r.take(20)?;
            if major_fn == major::READ {
                Request::Read { length, offset }
            } else {
                data_at = message.len() - r.rest().len();
                r.take_u32(length)?;
                Request::Write { length, offset }
            }
        }
        major::QUERY_INFORMATION => Request::QueryInformation,
        major::SET_INFORMATION => set_information(r),
        major::QUERY_VOLUME_INFORMATION => Request::QueryVolume,
        major::SET_VOLUME_INFORMATION => Request::SetVolume,
        major::DIRECTORY_CONTROL => match minor_fn {
            MINOR_QUERY_DIRECTORY => Request::QueryDirectory,
            MINOR_NOTIFY_CHANGE_DIRECTORY => Request::NotifyChange,
            minor => Request::Other {
                major: major_fn,
                minor,
            },
        },
        major::DEVICE_CONTROL => Request::DeviceControl,
        major::LOCK_CONTROL => Request::Lock,
        major => Request::Other {
            major,
            minor: minor_fn,
        },
    };
    Ok(IoRequest {
        device,
        file,
        completion,
        request,
        data_at,
    })
}

/// The shape of the response to a request: the fields a complete response
/// carries after `IoStatus` ([MS-RDPEFS] 2.2.1.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    /// `DR_CREATE_RSP`: `FileId`, `Information`.
    Create,
    /// `DR_CLOSE_RSP`: 4 bytes of padding.
    Close,
    /// `DR_READ_RSP`: `Length`, data.
    Read,
    /// `DR_WRITE_RSP`: `Length`, 1 byte of padding.
    Write,
    /// `DR_CONTROL_RSP`: `OutputBufferLength`, buffer.
    DeviceControl,
    /// `Length`, buffer (query information, volume, directory change).
    LengthBuffer,
    /// `Length`, buffer, 1 byte of padding (query directory).
    LengthBufferPadded,
    /// `Length` (set volume information).
    Length,
    /// `Length`, 1 byte of padding (set information).
    LengthPadded,
    /// `DR_LOCK_RSP`: 5 bytes of padding.
    Lock,
    /// Nothing after `IoStatus` (unknown function).
    Bare,
}

impl Request {
    /// The shape of its response.
    pub fn shape(&self) -> Shape {
        match self {
            Self::Create { .. } => Shape::Create,
            Self::Close => Shape::Close,
            Self::Read { .. } => Shape::Read,
            Self::Write { .. } => Shape::Write,
            Self::DeviceControl => Shape::DeviceControl,
            Self::QueryInformation | Self::QueryVolume | Self::NotifyChange => Shape::LengthBuffer,
            Self::QueryDirectory => Shape::LengthBufferPadded,
            Self::SetVolume => Shape::Length,
            Self::SetInformation { .. } => Shape::LengthPadded,
            Self::Lock => Shape::Lock,
            Self::Other { .. } => Shape::Bare,
        }
    }

    /// Its name in the events.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Create { .. } => "create",
            Self::Close => "close",
            Self::Read { .. } => "read",
            Self::Write { .. } => "write",
            Self::QueryInformation => "query_information",
            Self::SetInformation { .. } => "set_information",
            Self::QueryVolume => "query_volume",
            Self::SetVolume => "set_volume",
            Self::QueryDirectory => "query_directory",
            Self::NotifyChange => "notify_change",
            Self::DeviceControl => "device_control",
            Self::Lock => "lock",
            Self::Other { .. } => "other",
        }
    }
}

/// A complete error response to a request of shape `shape`: every field
/// present, lengths zero (`REG-RDP-05`).
pub fn encode_error(device: u32, completion: u32, io_status: u32, shape: Shape) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    put_header(&mut out, packet::DEVICE_IOCOMPLETION);
    out.extend_from_slice(&device.to_le_bytes());
    out.extend_from_slice(&completion.to_le_bytes());
    out.extend_from_slice(&io_status.to_le_bytes());
    let tail: &[u8] = match shape {
        // Create: FileId 0, Information 0; Write and set information:
        // Length 0 and padding; query directory: Length 0 and padding; Lock:
        // padding.
        Shape::Create
        | Shape::Write
        | Shape::LengthBufferPadded
        | Shape::LengthPadded
        | Shape::Lock => &[0; 5],
        // Close: padding; the others: Length (or OutputBufferLength) 0.
        Shape::Close | Shape::Read | Shape::DeviceControl | Shape::LengthBuffer | Shape::Length => {
            &[0; 4]
        }
        Shape::Bare => &[],
    };
    out.extend_from_slice(tail);
    out
}

/// The fixed part of a Device I/O Response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoResponse {
    /// `DeviceId`.
    pub device: u32,
    /// `CompletionId`.
    pub completion: u32,
    /// `IoStatus`.
    pub io_status: u32,
}

/// Reads the fixed part of a Device I/O Response (after the header); the
/// reader is left on what follows.
///
/// # Errors
///
/// `RDP-E024` when truncated.
pub fn io_response(message: &[u8]) -> Result<(IoResponse, Reader<'_>), RdpError> {
    let (_, mut r) = header(message)?;
    let device = r.u32()?;
    let completion = r.u32()?;
    let io_status = r.u32()?;
    Ok((
        IoResponse {
            device,
            completion,
            io_status,
        },
        r,
    ))
}

/// What a successful response carries, checked against its shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Body<'a> {
    /// A Create response: the file opened.
    Created {
        /// `FileId`.
        file: u32,
    },
    /// A Read response: the data read.
    Read(&'a [u8]),
    /// A Write response: the bytes written.
    Written(u32),
    /// Any other response, well formed.
    Other,
}

/// Checks the body of a successful response of shape `shape`.
///
/// # Errors
///
/// `RDP-E024` when a field is missing or a length goes past the message.
pub fn success_body(shape: Shape, mut r: Reader<'_>) -> Result<Body<'_>, RdpError> {
    Ok(match shape {
        Shape::Create => {
            let file = r.u32()?;
            Body::Created { file }
        }
        Shape::Read => {
            let len = r.u32()?;
            Body::Read(r.take_u32(len)?)
        }
        Shape::Write => Body::Written(r.u32()?),
        Shape::DeviceControl | Shape::LengthBuffer | Shape::LengthBufferPadded => {
            let len = r.u32()?;
            r.take_u32(len)?;
            Body::Other
        }
        Shape::Length | Shape::LengthPadded => {
            r.u32()?;
            Body::Other
        }
        Shape::Close | Shape::Lock | Shape::Bare => Body::Other,
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn utf16z(s: &str) -> Vec<u8> {
        s.encode_utf16()
            .chain(std::iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    /// A Device I/O Request as a target sends it.
    fn request(
        device: u32,
        file: u32,
        completion: u32,
        major: u32,
        minor: u32,
        body: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        put_header(&mut out, packet::DEVICE_IOREQUEST);
        for v in [device, file, completion, major, minor] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn a_create_request_is_read() {
        let path = utf16z("\\docs\\a.txt");
        let mut body = Vec::new();
        body.extend_from_slice(&0x8000_0000u32.to_le_bytes()); // GENERIC_READ
        body.extend_from_slice(&0u64.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&7u32.to_le_bytes());
        body.extend_from_slice(&1u32.to_le_bytes());
        body.extend_from_slice(&0x40u32.to_le_bytes());
        body.extend_from_slice(&u32::try_from(path.len()).unwrap().to_le_bytes());
        body.extend_from_slice(&path);
        let r = io_request(&request(1, 0, 9, major::CREATE, 0, &body)).unwrap();
        assert_eq!(r.completion, 9);
        assert_eq!(
            r.request,
            Request::Create {
                access: 0x8000_0000,
                allocation: 0,
                disposition: 1,
                options: 0x40,
                path: "\\docs\\a.txt".into()
            }
        );
        // Path length past the end.
        let mut short = body.clone();
        short.truncate(body.len() - 2);
        assert!(io_request(&request(1, 0, 9, major::CREATE, 0, &short)).is_err());
    }

    #[test]
    fn a_write_request_locates_its_data() {
        let mut body = Vec::new();
        body.extend_from_slice(&3u32.to_le_bytes());
        body.extend_from_slice(&10u64.to_le_bytes());
        body.extend_from_slice(&[0; 20]);
        body.extend_from_slice(b"abc");
        let message = request(1, 4, 2, major::WRITE, 0, &body);
        let r = io_request(&message).unwrap();
        assert_eq!(
            r.request,
            Request::Write {
                length: 3,
                offset: 10
            }
        );
        assert_eq!(&message[r.data_at..], b"abc");
        // Length past the data.
        let mut long = body.clone();
        long[0] = 4;
        assert!(io_request(&request(1, 4, 2, major::WRITE, 0, &long)).is_err());
    }

    /// Every error response carries every field of its shape.
    #[test]
    fn error_responses_are_complete() {
        for (shape, tail) in [
            (Shape::Create, 5),
            (Shape::Close, 4),
            (Shape::Read, 4),
            (Shape::Write, 5),
            (Shape::DeviceControl, 4),
            (Shape::LengthBuffer, 4),
            (Shape::LengthBufferPadded, 5),
            (Shape::Length, 4),
            (Shape::LengthPadded, 5),
            (Shape::Lock, 5),
            (Shape::Bare, 0),
        ] {
            let e = encode_error(1, 2, status::ACCESS_DENIED, shape);
            assert_eq!(e.len(), 16 + tail, "{shape:?}");
            let (fixed, r) = io_response(&e).unwrap();
            assert_eq!(fixed.io_status, status::ACCESS_DENIED);
            // Read as a success, the body is well formed, lengths zero.
            match success_body(shape, r).unwrap() {
                Body::Read(d) => assert_eq!(d, [0u8; 0]),
                Body::Written(n) => assert_eq!(n, 0),
                Body::Created { file } => assert_eq!(file, 0),
                Body::Other => {}
            }
        }
    }

    #[test]
    fn device_lists_round_trip() {
        let mut raw = Vec::new();
        for (kind, id, name) in [
            (device_type::FILESYSTEM, 1u32, b"C\0\0\0\0\0\0\0"),
            (device_type::PRINT, 2, b"PRN1\0\0\0\0"),
        ] {
            raw.extend_from_slice(&kind.to_le_bytes());
            raw.extend_from_slice(&id.to_le_bytes());
            raw.extend_from_slice(name);
            raw.extend_from_slice(&2u32.to_le_bytes());
            raw.extend_from_slice(b"C\0");
        }
        let mut message = Vec::new();
        put_header(&mut message, packet::DEVICELIST_ANNOUNCE);
        message.extend_from_slice(&2u32.to_le_bytes());
        message.extend_from_slice(&raw);
        let (h, r) = header(&message).unwrap();
        assert_eq!(h.packet, packet::DEVICELIST_ANNOUNCE);
        let list = devices(r).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].dos_name, "C");
        assert_eq!(list[1].kind, device_type::PRINT);
        assert_eq!(encode_devices(&list), message);
        // Trailing bytes, and too many devices, are refused.
        let mut trailing = message.clone();
        trailing.push(0);
        assert!(devices(header(&trailing).unwrap().1).is_err());
        let mut many = Vec::new();
        put_header(&mut many, packet::DEVICELIST_ANNOUNCE);
        many.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(devices(header(&many).unwrap().1).is_err());
        let rm = encode_removed(&[1, 2]);
        assert_eq!(removed(header(&rm).unwrap().1).unwrap(), vec![1, 2]);
    }

    proptest! {
        /// No input makes the decoders panic.
        #[test]
        fn decoders_never_panic(data in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = io_request(&data);
            if let Ok((_, r)) = io_response(&data) {
                for shape in [Shape::Create, Shape::Read, Shape::Write, Shape::LengthBuffer] {
                    let _ = success_body(shape, r);
                }
            }
            if let Ok((_, r)) = header(&data) {
                let _ = devices(r);
                let _ = removed(r);
                let _ = device_reply(r);
            }
        }
    }
}
