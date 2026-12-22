//! The tunnel of [MS-TSGU] seen from the gateway, without I/O: handshake,
//! tunnel creation (the PAA cookie, or the HTTP Basic password, is the
//! grant), tunnel authentication, channel creation, then data
//! (ADR-0028, section 2, door 3).
//!
//! The caller feeds each packet of the client to [`Tunnel::on_packet`] and
//! acts on the [`Step`] it gets: send a reply, verify a grant then call
//! [`Tunnel::authorized`], decide a channel then call
//! [`Tunnel::channel_opened`], relay data. On an error, it sends
//! [`Tunnel::refusal`] (if any) and closes.
//!
//! The information notice of the recorded persons goes in the tunnel
//! response as the consent message (section 2.2.10.21): the client shows
//! it and goes on once the user accepts it. Only to a client that
//! announces the capability; the others go on without it
//! ([`NoticeDelivery`]).
//!
//! Refused: any version other than 1.0; smart card and SSPI NTLM extended
//! authentication; reauthentication; the UDP transport (never announced);
//! an extended authentication message; a second channel; data before the
//! channel; any packet out of its place.

use ostena_common::secret::SecretString;

use crate::TsgError;
use crate::packet::{self, ChannelCreate, PROTOCOL_RDP, Packet, auth, caps, hresult};

/// How the tunnel is authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Door {
    /// The PAA cookie of the tunnel creation.
    Paa,
    /// The HTTP Basic password of the request (`basic = true`).
    Basic,
}

impl Door {
    /// Its name in the events.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Paa => "paa",
            Self::Basic => "basic",
        }
    }
}

/// What became of the information notice of a tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeDelivery {
    /// Sent as the consent message.
    Sent,
    /// The client does not announce the consent message
    /// (`HTTP_CAPABILITY_MESSAGING_CONSENT_SIGN`).
    Unsupported,
    /// No notice to send.
    Absent,
}

impl NoticeDelivery {
    /// Its name in the events.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sent => "sent",
            Self::Unsupported => "unsupported",
            Self::Absent => "absent",
        }
    }
}

/// A credential to verify: the grant and how it came.
pub struct Credential {
    /// How it came.
    pub door: Door,
    /// The grant.
    pub grant: SecretString,
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credential")
            .field("door", &self.door)
            .field("grant", &self.grant.redacted())
            .finish()
    }
}

/// What the caller does with a packet.
#[derive(Debug)]
pub enum Step<'a> {
    /// Send this packet to the client.
    Reply(Packet<'static>),
    /// Verify this credential, then call [`Tunnel::authorized`] (or send
    /// [`Tunnel::refusal`] and close).
    Authenticate(Credential),
    /// Decide this channel, then call [`Tunnel::channel_opened`] (or send
    /// [`Tunnel::refusal`] and close).
    OpenChannel(ChannelCreate),
    /// Relay these bytes to the RDP server.
    Data(&'a [u8]),
    /// Nothing to do (keepalive, response to our close).
    Nothing,
    /// The client closes the channel: send this reply, then end.
    Close(Packet<'static>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Start,
    Handshaken(Door),
    Authenticating,
    Created,
    Authorized,
    Opening,
    Open,
    Closing,
    Closed,
}

/// The state of one tunnel.
#[allow(clippy::struct_field_names, reason = "the names of the protocol")]
pub struct Tunnel {
    state: State,
    basic: Option<SecretString>,
    tunnel_id: u32,
    channel_id: u32,
    redirect: u32,
    client_caps: u32,
    client_name: Option<String>,
}

impl std::fmt::Debug for Tunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tunnel")
            .field("state", &self.state)
            .field("tunnel_id", &self.tunnel_id)
            .field("client_name", &self.client_name)
            .finish_non_exhaustive()
    }
}

impl Tunnel {
    /// A tunnel; `basic` is the HTTP Basic password of the request, if
    /// any (already admitted by [`crate::http::classify`]). `tunnel_id`
    /// and `channel_id` are the identifiers sent to the client.
    pub fn new(basic: Option<SecretString>, tunnel_id: u32, channel_id: u32) -> Self {
        Self {
            state: State::Start,
            basic,
            tunnel_id,
            channel_id,
            redirect: packet::redirect::DISABLE_ALL,
            client_caps: 0,
            client_name: None,
        }
    }

    /// Whether the channel is open: data flows.
    pub fn is_open(&self) -> bool {
        self.state == State::Open
    }

    /// Whether the tunnel ended.
    pub fn is_closed(&self) -> bool {
        self.state == State::Closed
    }

    /// The client name of the tunnel authentication.
    pub fn client_name(&self) -> Option<&str> {
        self.client_name.as_deref()
    }

    /// Handles one packet of the client.
    ///
    /// # Errors
    ///
    /// - `TSG-E002`: extended authentication refused;
    /// - `TSG-E003`: packet out of sequence, version, reauthentication;
    /// - `TSG-E004`: no cookie (PAA), cookie unreadable;
    /// - `TSG-E005`: channel protocol other than RDP.
    #[allow(clippy::too_many_lines, reason = "one arm per step of the sequence")]
    pub fn on_packet<'a>(&mut self, packet: Packet<'a>) -> Result<Step<'a>, TsgError> {
        let state = self.state;
        match (state, packet) {
            (State::Closed, _) => Err(TsgError::packet("paquet après la fin du tunnel")),
            (
                State::Start,
                Packet::HandshakeRequest {
                    ver_major,
                    ver_minor,
                    extended_auth,
                    ..
                },
            ) => {
                if (ver_major, ver_minor) != (1, 0) {
                    return Err(TsgError::packet(format!(
                        "version {ver_major}.{ver_minor} du protocole"
                    )));
                }
                let door = if extended_auth & auth::PAA != 0 {
                    Door::Paa
                } else if extended_auth & (auth::SC | auth::SSPI_NTLM) != 0 {
                    return Err(TsgError::Refused(format!(
                        "authentification étendue {extended_auth:#x} (carte à puce ou NTLM)"
                    )));
                } else if self.basic.is_some() {
                    Door::Basic
                } else {
                    return Err(TsgError::Grant {
                        code: "TSG-E004".into(),
                        why: "ni cookie PAA ni mot de passe Basic".into(),
                    });
                };
                self.state = State::Handshaken(door);
                Ok(Step::Reply(Packet::HandshakeResponse {
                    error: hresult::S_OK,
                    ver_major: 1,
                    ver_minor: 0,
                    server_version: 0,
                    extended_auth: if door == Door::Paa {
                        auth::PAA
                    } else {
                        auth::NONE
                    },
                }))
            }
            (State::Handshaken(door), Packet::TunnelCreate(create)) => {
                if create.reauth.is_some() {
                    return Err(TsgError::packet("réauthentification non prise en charge"));
                }
                let grant = match door {
                    Door::Paa => create
                        .cookie
                        .as_ref()
                        .ok_or_else(|| TsgError::Grant {
                            code: "TSG-E004".into(),
                            why: "création du tunnel sans cookie PAA".into(),
                        })?
                        .grant()?,
                    Door::Basic => self.basic.take().ok_or_else(|| TsgError::Grant {
                        code: "TSG-E004".into(),
                        why: "mot de passe Basic absent".into(),
                    })?,
                };
                self.client_caps = create.caps;
                self.state = State::Authenticating;
                Ok(Step::Authenticate(Credential { door, grant }))
            }
            (State::Created, Packet::TunnelAuth { client_name, .. }) => {
                self.client_name = Some(client_name);
                self.state = State::Authorized;
                Ok(Step::Reply(Packet::TunnelAuthResponse {
                    error: hresult::S_OK,
                    redirect: Some(self.redirect),
                    idle_timeout: None,
                }))
            }
            (State::Authorized, Packet::ChannelCreate(channel)) => {
                if channel.protocol != PROTOCOL_RDP {
                    return Err(TsgError::Resource(format!(
                        "protocole {} autre que RDP",
                        channel.protocol
                    )));
                }
                self.state = State::Opening;
                Ok(Step::OpenChannel(channel))
            }
            (State::Open, Packet::Data(data)) => Ok(Step::Data(data)),
            (State::Open, Packet::CloseChannel(_)) => {
                self.state = State::Closed;
                Ok(Step::Close(Packet::CloseChannelResponse(hresult::S_OK)))
            }
            (State::Closing, Packet::CloseChannelResponse(_)) => {
                self.state = State::Closed;
                Ok(Step::Nothing)
            }
            (State::Start, Packet::Keepalive) => Err(TsgError::packet(
                "maintien de connexion avant la poignée de main",
            )),
            // Keepalives, and data still in flight when the gateway closed.
            (_, Packet::Keepalive) | (State::Closing, Packet::Data(_)) => Ok(Step::Nothing),
            (_, Packet::ExtendedAuth(_)) => Err(TsgError::Refused(
                "message d'authentification étendue".into(),
            )),
            (_, other) => Err(TsgError::packet(format!(
                "paquet de type {:#x} hors séquence",
                other.kind()
            ))),
        }
    }

    /// The grant is verified: the tunnel response to send. `redirect` are
    /// the redirection flags announced to the client ([`packet::redirect`]);
    /// `notice` is the information notice (LF line endings), sent as the
    /// consent message when the client can show it.
    ///
    /// # Errors
    ///
    /// `TSG-E003` if no credential was being verified.
    pub fn authorized(
        &mut self,
        redirect: u32,
        notice: Option<&str>,
    ) -> Result<(Packet<'static>, NoticeDelivery), TsgError> {
        if self.state != State::Authenticating {
            return Err(TsgError::packet("aucune authentification en cours"));
        }
        self.redirect = redirect;
        self.state = State::Created;
        let shown = self.client_caps & caps::MESSAGING_CONSENT_SIGN != 0;
        let (consent, delivery) = match notice {
            None => (None, NoticeDelivery::Absent),
            Some(_) if !shown => (None, NoticeDelivery::Unsupported),
            Some(text) => (Some(text.replace('\n', "\r\n")), NoticeDelivery::Sent),
        };
        let response = Packet::TunnelResponse {
            server_version: 0,
            status: hresult::S_OK,
            tunnel_id: Some(self.tunnel_id),
            caps: Some(if consent.is_some() {
                caps::MESSAGING_CONSENT_SIGN
            } else {
                0
            }),
            consent,
        };
        Ok((response, delivery))
    }

    /// The channel is admitted and its connection open: the channel
    /// response to send.
    ///
    /// # Errors
    ///
    /// `TSG-E003` if no channel was being opened.
    pub fn channel_opened(&mut self) -> Result<Packet<'static>, TsgError> {
        if self.state != State::Opening {
            return Err(TsgError::packet("aucun canal en cours d'ouverture"));
        }
        self.state = State::Open;
        Ok(Packet::ChannelResponse {
            error: hresult::S_OK,
            channel_id: Some(self.channel_id),
        })
    }

    /// The gateway closes the open channel (the RDP server ended): the
    /// packet to send, `None` if the channel is not open.
    pub fn close(&mut self) -> Option<Packet<'static>> {
        if self.state != State::Open {
            return None;
        }
        self.state = State::Closing;
        Some(Packet::CloseChannel(hresult::S_OK))
    }

    /// The packet that tells the client why the step it asked for is
    /// refused, if the step has one; the tunnel is then closed.
    pub fn refusal(&mut self, error: &TsgError) -> Option<Packet<'static>> {
        let code = error.hresult();
        let state = std::mem::replace(&mut self.state, State::Closed);
        match state {
            State::Start => Some(Packet::HandshakeResponse {
                error: code,
                ver_major: 1,
                ver_minor: 0,
                server_version: 0,
                extended_auth: auth::NONE,
            }),
            State::Handshaken(_) | State::Authenticating => Some(Packet::TunnelResponse {
                server_version: 0,
                status: code,
                tunnel_id: None,
                caps: None,
                consent: None,
            }),
            State::Created => Some(Packet::TunnelAuthResponse {
                error: code,
                redirect: None,
                idle_timeout: None,
            }),
            State::Authorized | State::Opening => Some(Packet::ChannelResponse {
                error: code,
                channel_id: None,
            }),
            State::Open => Some(Packet::CloseChannel(code)),
            State::Closing | State::Closed => None,
        }
    }
}

#[cfg(test)]
mod tests;
