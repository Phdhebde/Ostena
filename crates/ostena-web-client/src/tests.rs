#![allow(clippy::unwrap_used, reason = "test")]

use ostena_frame::payload::Opaque;
use ostena_frame::{
    CURRENT_VERSION, Code, Direction, Flags, Outgoing, Payload, Sender, decode_message,
};
use proptest::prelude::*;

use super::*;

/// The gateway end, with the same crate.
struct Gateway {
    sender: Sender,
    receiver: Receiver,
}

impl Gateway {
    fn new() -> Self {
        Self {
            sender: Sender::new(Direction::ToBrowser),
            receiver: Receiver::new(),
        }
    }

    fn take(&mut self, message: &[u8]) -> Payload<'static> {
        let frame = decode_message(message, Direction::ToGateway).unwrap();
        self.receiver.accept(&frame).unwrap();
        match frame.payload {
            Payload::Hello { versions, .. } => Payload::Hello {
                versions,
                capabilities: 0,
            },
            Payload::Ping { token } => Payload::Ping { token },
            Payload::TerminalSize(size) => Payload::TerminalSize(size),
            Payload::Close { reason } => Payload::Close { reason },
            other => panic!("unexpected {other:?}"),
        }
    }

    fn send(&mut self, payload: &Payload<'_>) -> Vec<u8> {
        let frame = Outgoing::new(payload, Direction::ToBrowser, 0, Flags::NONE).unwrap();
        let mut out = Vec::new();
        self.sender.encode(&frame, &mut out).unwrap();
        out
    }
}

#[test]
fn negotiates_then_pings() {
    let mut client = Session::new();
    let mut gateway = Gateway::new();
    // Nothing but the Hello can leave before the negotiation.
    assert_eq!(client.ping(1).unwrap_err().code, Code::NotNegotiated);
    client.hello().unwrap();
    assert_eq!(client.version(), 0);
    let hello = client.next_frame().unwrap().unwrap();
    let Payload::Hello { versions, .. } = gateway.take(&hello) else {
        unreachable!()
    };
    assert_eq!(versions, SUPPORTED_VERSIONS);
    let ack = gateway.send(&Payload::HelloAck {
        version: CURRENT_VERSION,
        capabilities: 0,
    });
    gateway.sender.set_version(CURRENT_VERSION);
    gateway.receiver.set_version(CURRENT_VERSION);
    let received = client.receive(&ack).unwrap();
    assert_eq!(received.frame_type, FrameType::HelloAck as u8);
    assert_eq!(client.version(), CURRENT_VERSION);
    client.ping(1).unwrap();
    let ping_frame = client.next_frame().unwrap().unwrap();
    assert_eq!(gateway.take(&ping_frame), Payload::Ping { token: 1 });
    assert_eq!(client.next_frame().unwrap(), None);
    let pong = gateway.send(&Payload::Pong { token: 1 });
    assert_eq!(
        client.receive(&pong).unwrap(),
        Received {
            frame_type: pong_type(),
            token: 1,
            ..Received::default()
        }
    );
    // A frame seen twice breaks the sequence.
    assert_eq!(client.receive(&pong).unwrap_err().code, Code::Sequence);
}

#[test]
fn refuses_what_the_gateway_must_not_send() {
    let mut gateway = Gateway::new();
    // A Pong before the negotiation.
    let mut early = Gateway::new();
    early.sender.set_version(CURRENT_VERSION);
    let pong = early.send(&Payload::Pong { token: 7 });
    assert_eq!(
        Session::new().receive(&pong).unwrap_err().code,
        Code::NotNegotiated
    );
    // A frame of the browser direction.
    let mut client = Session::new();
    client.hello().unwrap();
    let hello = client.next_frame().unwrap().unwrap();
    assert!(Session::new().receive(&hello).is_err());
    // Truncated.
    let ack = gateway.send(&Payload::HelloAck {
        version: CURRENT_VERSION,
        capabilities: 0,
    });
    assert!(Session::new().receive(&ack[..ack.len() - 1]).is_err());
    assert_eq!(frame_version(), CURRENT_VERSION);
}

/// A client and its gateway after the negotiation of `version`.
fn negotiated(version: u8) -> (Session, Gateway) {
    let mut client = Session::new();
    let mut gateway = Gateway::new();
    client.hello().unwrap();
    let hello = client.next_frame().unwrap().unwrap();
    gateway.take(&hello);
    let ack = gateway.send(&Payload::HelloAck {
        version,
        capabilities: 0,
    });
    gateway.sender.set_version(version);
    gateway.receiver.set_version(version);
    client.receive(&ack).unwrap();
    (client, gateway)
}

#[test]
fn terminal_inputs_sizes_and_outputs() {
    let (mut client, mut gateway) = negotiated(2);
    // A paste of 2500 bytes: three fragments, in order, MORE on the first two.
    let paste: Vec<u8> = (0..2500u32).map(|i| b'a' + (i % 26) as u8).collect();
    client.input(&paste).unwrap();
    client.resize(80, 24).unwrap();
    client.resize(132, 43).unwrap();
    client.input(b"").unwrap();
    let mut typed = Vec::new();
    let mut sizes = Vec::new();
    while let Some(frame) = client.next_frame().unwrap() {
        let decoded = decode_message(&frame, Direction::ToGateway).unwrap();
        gateway.receiver.accept(&decoded).unwrap();
        match decoded.payload {
            Payload::TerminalInput(data) => {
                assert!(data.len() <= MAX_TERMINAL_INPUT);
                assert_eq!(decoded.header.flags.more(), typed.len() + data.len() < 2500);
                typed.extend_from_slice(data.as_bytes());
            }
            Payload::TerminalSize(size) => sizes.push((size.cols, size.rows)),
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(typed, paste);
    // The latest size only.
    assert_eq!(sizes, [(132, 43)]);
    // The output of the target.
    let out = gateway.send(&Payload::TerminalOutput(Opaque::new(
        b"\x1b[1mok\x1b[0m\r\n",
    )));
    let received = client.receive(&out).unwrap();
    assert_eq!(received.frame_type, FrameType::TerminalOutput as u8);
    assert_eq!(received.data, b"\x1b[1mok\x1b[0m\r\n");
    // A close, with its reason.
    let close = gateway.send(&Payload::Close { reason: 2 });
    assert_eq!(client.receive(&close).unwrap().code, 2);
    // Bounds.
    assert_eq!(
        client.input(&vec![0; MAX_INPUT + 1]).unwrap_err().code,
        Code::Length
    );
    assert_eq!(client.resize(0, 24).unwrap_err().code, Code::InvalidField);
}

#[test]
fn no_terminal_before_v2() {
    assert_eq!(
        Session::new().input(b"x").unwrap_err().code,
        Code::NotNegotiated
    );
    let (mut client, _) = negotiated(1);
    assert_eq!(client.input(b"x").unwrap_err().code, Code::Version);
    assert_eq!(client.resize(80, 24).unwrap_err().code, Code::Version);
}

#[test]
fn the_binding_hands_over_outputs_once() {
    let mut client = Client::new();
    client.hello().unwrap();
    let mut gateway = Gateway::new();
    gateway.take(&client.next_frame().unwrap().unwrap());
    let ack = gateway.send(&Payload::HelloAck {
        version: 2,
        capabilities: 0,
    });
    gateway.sender.set_version(2);
    assert_eq!(client.receive(&ack).unwrap(), hello_ack_type());
    let out = gateway.send(&Payload::TerminalOutput(Opaque::new(b"$ ")));
    assert_eq!(client.receive(&out).unwrap(), terminal_output_type());
    assert_eq!(client.take_data(), b"$ ");
    assert_eq!(client.take_data(), b"");
    let error = gateway.send(&Payload::Error {
        code: 4,
        detail: 0x40,
    });
    assert_eq!(client.receive(&error).unwrap(), error_type());
    assert_eq!(client.last_code(), 4);
    let close = gateway.send(&Payload::Close { reason: 1 });
    assert_eq!(client.receive(&close).unwrap(), close_type());
    assert_eq!(client.last_code(), 1);
}

proptest! {
    /// Whatever is typed, the gateway gets the same bytes back, in order,
    /// in fragments within the bound.
    #[test]
    fn inputs_arrive_whole_and_in_order(
        inputs in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..3000), 1..6)
    ) {
        let (mut client, mut gateway) = negotiated(2);
        for input in &inputs {
            client.input(input).unwrap();
        }
        let mut typed = Vec::new();
        while let Some(frame) = client.next_frame().unwrap() {
            let decoded = decode_message(&frame, Direction::ToGateway).unwrap();
            gateway.receiver.accept(&decoded).unwrap();
            let Payload::TerminalInput(data) = decoded.payload else {
                panic!("unexpected frame")
            };
            prop_assert!(data.len() <= MAX_TERMINAL_INPUT);
            typed.extend_from_slice(data.as_bytes());
        }
        prop_assert_eq!(typed, inputs.concat());
    }
}

proptest! {
    #[test]
    fn any_message_is_refused_or_accepted_without_panic(
        messages in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..64), 0..8)
    ) {
        let mut client = Session::new();
        for m in &messages {
            let _ = client.receive(m);
        }
        prop_assert!(client.version() <= CURRENT_VERSION);
    }
}
