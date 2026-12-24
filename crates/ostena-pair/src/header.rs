//! The header of a relayed connection: one byte from the side that connects,
//! one byte in answer. Everything after them belongs to the destination.
//!
//! The destination is chosen in a fixed list, never by an address: this is
//! no port forwarding.

/// Where a connection goes on the other node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Destination {
    /// The Unix socket of its PostgreSQL, for the streaming replication.
    Replication,
    /// The core of the other node, passive, that receives the recordings
    /// ([`crate::recordings`]).
    Recordings,
    /// The relay itself: the node that connects goes on alone. Eight more
    /// bytes, the number of the passage, big endian ([`crate::mark`]).
    LeftBehind,
    /// The PostgreSQL of the witness, for the two nodes only.
    Witness,
    /// The PostgreSQL of a node over its loopback, for the witness only: it
    /// sees whether it accepts a connection. Never the Unix socket, where
    /// the relay may ask for the replication.
    Health,
}

/// Why a header is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderError {
    /// Not in the list.
    Unknown(u8),
}

const REPLICATION: u8 = 0x01;
const WITNESS: u8 = 0x02;
const RECORDINGS: u8 = 0x03;
const LEFT_BEHIND: u8 = 0x04;
const HEALTH: u8 = 0x05;

impl Destination {
    /// The header byte.
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Replication => REPLICATION,
            Self::Recordings => RECORDINGS,
            Self::LeftBehind => LEFT_BEHIND,
            Self::Witness => WITNESS,
            Self::Health => HEALTH,
        }
    }

    /// Reads a header byte.
    ///
    /// # Errors
    ///
    /// [`HeaderError`].
    pub const fn from_byte(byte: u8) -> Result<Self, HeaderError> {
        match byte {
            REPLICATION => Ok(Self::Replication),
            RECORDINGS => Ok(Self::Recordings),
            LEFT_BEHIND => Ok(Self::LeftBehind),
            WITNESS => Ok(Self::Witness),
            HEALTH => Ok(Self::Health),
            _ => Err(HeaderError::Unknown(byte)),
        }
    }
}

/// The answer to a header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// The destination is connected: what follows is its own.
    Accepted,
    /// The destination does not exist in this version, or is not for the
    /// machine that asks.
    Refused,
    /// The destination is known, but does not accept connections
    /// (PostgreSQL stopped, no passive core).
    Unavailable,
    /// Too many connections are relayed already.
    Busy,
}

impl Answer {
    /// The answer byte.
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Accepted => 0x00,
            Self::Refused => 0x01,
            Self::Unavailable => 0x02,
            Self::Busy => 0x03,
        }
    }

    /// Reads an answer byte; `None` if it is none.
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0x00 => Some(Self::Accepted),
            0x01 => Some(Self::Refused),
            0x02 => Some(Self::Unavailable),
            0x03 => Some(Self::Busy),
            _ => None,
        }
    }
}

/// Fuzzing entry point: the two decoders accept only what they write.
///
/// # Panics
///
/// On a broken invariant.
pub fn fuzz(data: &[u8]) {
    for &byte in data {
        if let Ok(destination) = Destination::from_byte(byte) {
            assert_eq!(destination.to_byte(), byte);
        }
        if let Some(answer) = Answer::from_byte(byte) {
            assert_eq!(answer.to_byte(), byte);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list_is_closed() {
        for byte in 0..=u8::MAX {
            let expected = match byte {
                1 => Ok(Destination::Replication),
                2 => Ok(Destination::Witness),
                3 => Ok(Destination::Recordings),
                4 => Ok(Destination::LeftBehind),
                5 => Ok(Destination::Health),
                _ => Err(HeaderError::Unknown(byte)),
            };
            assert_eq!(Destination::from_byte(byte), expected);
        }
        fuzz(&(0..=u8::MAX).collect::<Vec<_>>());
    }
}
