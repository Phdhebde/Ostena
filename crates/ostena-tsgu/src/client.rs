//! The client side of the RD Gateway, written from [MS-TSGU] (sections
//! 2.2.10 and 3.3.5.1 for the HTTP transport, and the WebSocket upgrade),
//! for the tests of the gateway and the seeds of the fuzz targets only
//! (feature `client`). Never in the binary.

use crate::packet::{self, ChannelCreate, Cookie, Packet, PacketReader, TunnelCreate};

/// The default `Sec-WebSocket-Key` of the tests (RFC 6455, § 1.3).
pub const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
/// A connection identifier.
pub const CONNECTION_ID: &str = "{0F2C5E1A-3B4D-4E5F-8A9B-0C1D2E3F4A5B}";

fn request(method: &str, extra: &[(&str, &str)]) -> Vec<u8> {
    let mut out = format!(
        "{method} /remoteDesktopGateway/ HTTP/1.1\r\nHost: gw1.corp.example\r\n\
         Cache-Control: no-cache\r\nPragma: no-cache\r\nAccept: */*\r\n\
         User-Agent: MS-RDGateway/1.0\r\n"
    );
    for (name, value) in extra {
        out.push_str(name);
        out.push_str(": ");
        out.push_str(value);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    out.into_bytes()
}

/// The upgrade request of the WebSocket transport (`RDG_OUT_DATA` with
/// `Upgrade: websocket`), with optional extra headers.
pub fn websocket_request(extra: &[(&str, &str)]) -> Vec<u8> {
    let mut headers = vec![
        ("Connection", "Upgrade"),
        ("Upgrade", "websocket"),
        ("Sec-WebSocket-Version", "13"),
        ("Sec-WebSocket-Key", KEY),
        ("RDG-Connection-Id", CONNECTION_ID),
    ];
    headers.extend_from_slice(extra);
    request(crate::http::OUT_DATA, &headers)
}

/// The OUT request of the HTTP transport.
pub fn out_request(id: &str, extra: &[(&str, &str)]) -> Vec<u8> {
    let mut headers = vec![("Connection", "Keep-Alive"), ("RDG-Connection-Id", id)];
    headers.extend_from_slice(extra);
    request(crate::http::OUT_DATA, &headers)
}

/// The IN request of the HTTP transport, with a chunked body.
pub fn in_request(id: &str, extra: &[(&str, &str)]) -> Vec<u8> {
    let mut headers = vec![
        ("Connection", "Keep-Alive"),
        ("Transfer-Encoding", "chunked"),
        ("RDG-Connection-Id", id),
    ];
    headers.extend_from_slice(extra);
    request(crate::http::IN_DATA, &headers)
}

/// The value of `Authorization` for Basic.
pub fn basic(user: &str, password: &str) -> String {
    use base64::Engine;
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
    )
}

/// One chunk of a chunked body.
pub fn chunk(data: &[u8]) -> Vec<u8> {
    let mut out = format!("{:x}\r\n", data.len()).into_bytes();
    out.extend_from_slice(data);
    out.extend_from_slice(b"\r\n");
    out
}

/// A masked binary WebSocket frame.
pub fn ws_frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    ostena_ws::client::encode(
        ostena_ws::Opcode::Binary,
        true,
        payload,
        [3, 1, 4, 1],
        &mut out,
    );
    out
}

fn encode(packet: &Packet<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    // The packets of the tests fit their encodings.
    packet.encode(&mut out).unwrap_or_default();
    out
}

/// The handshake request with the extended authentication `ext`.
pub fn handshake(ext: u16) -> Vec<u8> {
    encode(&Packet::HandshakeRequest {
        ver_major: 1,
        ver_minor: 0,
        client_version: 0,
        extended_auth: ext,
    })
}

/// The tunnel creation, with the cookie in UTF-16LE and its terminating
/// zero (the form of the string properties of the clients).
pub fn tunnel_create(cookie: Option<&str>) -> Vec<u8> {
    tunnel_create_with(packet::caps::QUAR_SOH, cookie)
}

/// The tunnel creation of a client that announces `caps`.
pub fn tunnel_create_with(caps: u32, cookie: Option<&str>) -> Vec<u8> {
    let cookie = cookie.map(|c| {
        let mut raw = Vec::new();
        for unit in c.encode_utf16().chain([0]) {
            raw.extend_from_slice(&unit.to_le_bytes());
        }
        Cookie::new(raw)
    });
    encode(&Packet::TunnelCreate(TunnelCreate {
        caps,
        reauth: None,
        cookie,
    }))
}

/// The tunnel authentication.
pub fn tunnel_auth(client_name: &str) -> Vec<u8> {
    encode(&Packet::TunnelAuth {
        client_name: client_name.into(),
        soh: None,
    })
}

/// The channel creation for `resource`.
pub fn channel_create(resource: &str, port: u16) -> Vec<u8> {
    encode(&Packet::ChannelCreate(ChannelCreate {
        resources: vec![resource.into()],
        alt_resources: vec![],
        port,
        protocol: packet::PROTOCOL_RDP,
    }))
}

/// A data packet.
pub fn data(bytes: &[u8]) -> Vec<u8> {
    encode(&Packet::Data(bytes))
}

/// A keepalive.
pub fn keepalive() -> Vec<u8> {
    encode(&Packet::Keepalive)
}

/// The close of the channel.
pub fn close_channel() -> Vec<u8> {
    encode(&Packet::CloseChannel(0))
}

/// What the gateway sent: the status of its HTTP response, then packets.
#[derive(Debug)]
pub struct FromGateway {
    ws: bool,
    head: Option<u16>,
    raw: Vec<u8>,
    packets: PacketReader,
    /// WebSocket frames other than binary: (opcode, payload).
    pub control: Vec<(u8, Vec<u8>)>,
}

impl FromGateway {
    /// A reader; `ws` if the transport is WebSocket (after the head).
    pub fn new(ws: bool) -> Self {
        Self {
            ws,
            head: None,
            raw: Vec::new(),
            packets: PacketReader::new(),
            control: Vec::new(),
        }
    }

    /// For the IN channel: no response head is expected.
    #[must_use]
    pub fn without_head(mut self) -> Self {
        self.head = Some(0);
        self
    }

    /// The status of the response, once read.
    pub fn status(&self) -> Option<u16> {
        self.head
    }

    /// Feeds bytes from the gateway.
    pub fn feed(&mut self, bytes: &[u8]) {
        self.raw.extend_from_slice(bytes);
        if self.head.is_none() {
            let Some(end) = self.raw.windows(4).position(|w| w == b"\r\n\r\n") else {
                return;
            };
            let status = self
                .raw
                .get(9..12)
                .and_then(|s| std::str::from_utf8(s).ok())
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            self.head = Some(status);
            self.raw.drain(..end + 4);
        }
        if self.ws {
            let mut at = 0;
            while let Some((n, frame)) = ostena_ws::client::decode(&self.raw[at..]) {
                if frame.opcode == 2 {
                    let _ = self.packets.push(frame.payload);
                } else {
                    self.control.push((frame.opcode, frame.payload.to_vec()));
                }
                at += n;
            }
            self.raw.drain(..at);
        } else {
            let _ = self.packets.push(&self.raw);
            self.raw.clear();
        }
    }

    /// The bytes of the next whole packet, to [`packet::decode`].
    pub fn next_raw(&mut self) -> Option<Vec<u8>> {
        let packet = self.packets.next_packet().ok()??;
        let mut out = Vec::new();
        packet.encode(&mut out).ok()?;
        Some(out)
    }
}
