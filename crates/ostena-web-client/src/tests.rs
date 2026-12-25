#![allow(clippy::unwrap_used, reason = "test")]

use ostena_frame::payload::{NoticeText, Opaque, SignInText};
use ostena_frame::{
    CURRENT_VERSION, Code, Direction, Flags, Outgoing, Payload, Sender, SessionFunctions,
    decode_message,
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
            Payload::KeyboardLayout { layout } => Payload::KeyboardLayout { layout },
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

#[test]
fn a_message_of_a_supervisor_is_given_whole() {
    let (mut client, mut gateway) = negotiated(CURRENT_VERSION);
    let text = "Coupure à 18 h.";
    let notice = gateway.send(&Payload::Notice(NoticeText::new(text).unwrap()));
    let received = client.receive(&notice).unwrap();
    assert_eq!(received.frame_type, FrameType::Notice as u8);
    assert_eq!(received.data, text.as_bytes());
    let presence = gateway.send(&Payload::ObserverPresence {
        observers: 2,
        recording: true,
    });
    let received = client.receive(&presence).unwrap();
    assert_eq!(received.frame_type, FrameType::ObserverPresence as u8);
    assert_eq!(received.code, 2);
}

#[test]
fn a_sign_in_is_shown_and_its_answer_sent_back() {
    let (mut client, mut gateway) = negotiated(CURRENT_VERSION);
    let address = "https://login.example/authorize?state=s";
    let asked = gateway.send(&Payload::SignIn(SignInText::address(address).unwrap()));
    let received = client.receive(&asked).unwrap();
    assert_eq!(received.frame_type, FrameType::SignIn as u8);
    assert_eq!(received.data, address.as_bytes());
    client.sign_in_answer("code=c&state=s").unwrap();
    let frame = client.next_frame().unwrap().unwrap();
    let answer = Payload::SignInAnswer(SignInText::answer("code=c&state=s").unwrap());
    let sent = decode_message(&frame, Direction::ToGateway).unwrap();
    assert_eq!(sent.payload, answer);
    assert!(client.sign_in_answer(&"a".repeat(9000)).is_err());
    assert!(Session::new().sign_in_answer("code=c").is_err());
}

/// A client and its gateway after the negotiation of `version`.
fn negotiated(version: u8) -> (Session, Gateway) {
    negotiated_with(version, SessionFunctions::NONE)
}

/// The same, the gateway announcing `functions`.
fn negotiated_with(version: u8, functions: SessionFunctions) -> (Session, Gateway) {
    let mut client = Session::new();
    let mut gateway = Gateway::new();
    client.hello().unwrap();
    let hello = client.next_frame().unwrap().unwrap();
    gateway.take(&hello);
    let ack = gateway.send(&Payload::HelloAck {
        version,
        capabilities: functions.bits(),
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

/// The text the gateway gets from the client's queue.
fn pasted(client: &mut Session, gateway: &mut Gateway) -> Vec<u8> {
    let mut text = Vec::new();
    while let Some(frame) = client.next_frame().unwrap() {
        let decoded = decode_message(&frame, Direction::ToGateway).unwrap();
        gateway.receiver.accept(&decoded).unwrap();
        let Payload::ClipboardText(data) = decoded.payload else {
            panic!("unexpected frame")
        };
        assert!(data.len() <= MAX_FRAGMENT);
        assert_eq!(
            decoded.header.flags.more(),
            !client.scheduler.is_empty(),
            "MORE on every fragment but the last"
        );
        text.extend_from_slice(data.as_bytes());
    }
    text
}

/// Sends `text` from the gateway, in fragments.
fn copied(gateway: &mut Gateway, text: &[u8]) -> Vec<Vec<u8>> {
    Outgoing::fragments(
        &Payload::ClipboardText(Opaque::new(text)),
        Direction::ToBrowser,
        0,
        MAX_FRAGMENT,
    )
    .unwrap()
    .into_iter()
    .map(|frame| {
        let mut out = Vec::new();
        gateway.sender.encode(&frame, &mut out).unwrap();
        out
    })
    .collect()
}

#[test]
fn clipboard_text_both_ways_when_announced() {
    let both = SessionFunctions::CLIPBOARD_TO_TARGET.union(SessionFunctions::CLIPBOARD_FROM_TARGET);
    let (mut client, mut gateway) = negotiated_with(2, both);
    assert_eq!(client.functions(), both);
    // A paste of 40 000 bytes: three fragments.
    let paste = "é".repeat(20_000);
    client.clipboard_text(&paste).unwrap();
    client.clipboard_text("").unwrap();
    assert_eq!(pasted(&mut client, &mut gateway), paste.as_bytes());
    // A copy on the target, joined from fragments.
    let copy = "Get-Service ✓ ".repeat(3000);
    let frames = copied(&mut gateway, copy.as_bytes());
    assert!(frames.len() > 1);
    for frame in &frames {
        assert_eq!(client.take_clipboard(), None);
        let received = client.receive(frame).unwrap();
        assert_eq!(received.frame_type, clipboard_text_type());
    }
    assert_eq!(client.take_clipboard().as_deref(), Some(copy.as_str()));
    assert_eq!(client.take_clipboard(), None);
    // Bound.
    assert_eq!(
        client
            .clipboard_text(&"x".repeat(MAX_CLIPBOARD + 1))
            .unwrap_err()
            .code,
        Code::Length
    );
}

#[test]
fn clipboard_only_in_the_announced_directions() {
    assert_eq!(
        Session::new().clipboard_text("x").unwrap_err().code,
        Code::NotNegotiated
    );
    let (mut v1, _) = negotiated(1);
    assert_eq!(v1.clipboard_text("x").unwrap_err().code, Code::Version);
    // From the target only: no paste towards it.
    let (mut client, mut gateway) = negotiated_with(2, SessionFunctions::CLIPBOARD_FROM_TARGET);
    assert_eq!(
        client.clipboard_text("x").unwrap_err().code,
        Code::InvalidField
    );
    assert_eq!(client.next_frame().unwrap(), None);
    let frames = copied(&mut gateway, b"ok");
    client.receive(&frames[0]).unwrap();
    assert_eq!(client.take_clipboard().as_deref(), Some("ok"));
    // Towards the target only: a copy from it closes the session.
    let (mut client, mut gateway) = negotiated_with(2, SessionFunctions::CLIPBOARD_TO_TARGET);
    client.clipboard_text("x").unwrap();
    let frames = copied(&mut gateway, b"ok");
    assert_eq!(
        client.receive(&frames[0]).unwrap_err().code,
        Code::InvalidField
    );
    assert_eq!(client.take_clipboard(), None);
    // No function: neither.
    let (mut client, mut gateway) = negotiated(2);
    assert_eq!(client.functions(), SessionFunctions::NONE);
    assert!(client.clipboard_text("x").is_err());
    let frames = copied(&mut gateway, b"ok");
    assert!(client.receive(&frames[0]).is_err());
}

#[test]
fn a_copy_from_the_target_is_bounded_and_utf8() {
    let from = SessionFunctions::CLIPBOARD_FROM_TARGET;
    let (mut client, mut gateway) = negotiated_with(2, from);
    let frames = copied(&mut gateway, &vec![b'a'; MAX_CLIPBOARD + 1]);
    let refused = frames.iter().find_map(|f| client.receive(f).err());
    assert_eq!(refused.unwrap().code, Code::Length);
    let (mut client, mut gateway) = negotiated_with(2, from);
    let frames = copied(&mut gateway, &[0xff, 0xfe]);
    assert_eq!(
        client.receive(&frames[0]).unwrap_err().code,
        Code::InvalidField
    );
}

#[test]
fn the_binding_hands_over_the_clipboard() {
    let mut client = Client::new();
    client.hello().unwrap();
    let mut gateway = Gateway::new();
    gateway.take(&client.next_frame().unwrap().unwrap());
    let ack = gateway.send(&Payload::HelloAck {
        version: 2,
        capabilities: clipboard_to_target() | clipboard_from_target(),
    });
    gateway.sender.set_version(2);
    client.receive(&ack).unwrap();
    assert_eq!(client.functions(), 3);
    client.clipboard_text("dir").unwrap();
    assert!(client.is_pasting());
    assert!(client.next_frame().unwrap().is_some());
    assert!(!client.is_pasting());
    let frames = copied(&mut gateway, "copié".as_bytes());
    assert_eq!(client.receive(&frames[0]).unwrap(), clipboard_text_type());
    assert_eq!(client.take_clipboard().as_deref(), Some("copié"));
    assert_eq!(client.take_clipboard(), None);
}

#[test]
fn files_go_both_ways() {
    let mut client = Client::new();
    client.hello().unwrap();
    assert!(client.answer_files(1, 0).is_err(), "not negotiated");
    let mut gateway = Gateway::new();
    gateway.take(&client.next_frame().unwrap().unwrap());
    let ack = gateway.send(&Payload::HelloAck {
        version: 4,
        capabilities: 0,
    });
    gateway.sender.set_version(4);
    client.receive(&ack).unwrap();

    let mut told = |payload: &Payload<'_>| {
        let kind = client.receive(&gateway.send(payload))?;
        let data = client.take_data();
        Ok::<_, String>((kind, client.last_transfer(), client.last_code(), data))
    };
    let asked = Payload::FileRequest {
        request: 5,
        multiple: true,
    };
    assert_eq!(told(&asked), Ok((file_request_type(), 5, 1, vec![])));
    let offer = |transfer, size| Payload::FileOffer {
        transfer,
        size,
        name: FileName::new("é.txt").unwrap(),
    };
    let chunk = |transfer, offset, data| Payload::FileChunk {
        transfer,
        offset,
        data: Opaque::new(data),
    };
    let name = "é.txt".as_bytes().to_vec();
    assert_eq!(told(&offer(6, 3)), Ok((file_offer_type(), 6, 0, name)));
    for (offset, data) in [(0, b"ab".as_slice()), (2, b"c")] {
        let arrived = told(&chunk(6, offset, data));
        assert_eq!(arrived, Ok((file_chunk_type(), 6, 0, data.to_vec())));
    }
    let digest = [7; 32];
    let end = Payload::FileEnd {
        transfer: 6,
        digest,
    };
    assert_eq!(told(&end), Ok((file_end_type(), 6, 0, vec![7; 32])));
    let cancel = Payload::FileCancel {
        transfer: 6,
        reason: 2,
    };
    assert_eq!(told(&cancel), Ok((file_cancel_type(), 6, 2, vec![])));
    // A second end, or bytes that leave a hole.
    assert_eq!(told(&end), Err("FRM-E008".into()));
    told(&offer(7, UNKNOWN_SIZE)).unwrap();
    assert_eq!(told(&chunk(7, 1, b"x")), Err("FRM-E008".into()));
    client.receive(&gateway.send(&offer(8, 3))).unwrap();
    assert_eq!(client.last_length(), Some(3.0));
    client
        .receive(&gateway.send(&offer(9, UNKNOWN_SIZE)))
        .unwrap();
    assert_eq!(client.last_length(), None);

    client.answer_files(5, 1).unwrap();
    let bytes: Vec<u8> = (0..40_000_u32).map(|i| i.to_le_bytes()[0]).collect();
    assert!(client.offer_file(1, 40_000, "a/b").is_err());
    client.offer_file(1, 40_000, "b.bin").unwrap();
    client.file_bytes(1, 0, &bytes).unwrap();
    assert!(client.end_file(1, &[0; 31]).is_err());
    client.end_file(1, &digest).unwrap();
    client.cancel_file(2, 1).unwrap();
    assert!(client.is_sending_files() && !client.is_pasting());
    let (mut sent, mut types) = (Vec::<u8>::new(), Vec::new());
    while let Some(message) = client.next_frame().unwrap() {
        let frame = decode_message(&message, Direction::ToGateway).unwrap();
        types.push(frame.header.frame_type);
        if let Payload::FileChunk { offset, data, .. } = frame.payload {
            assert_eq!(offset, sent.len() as u64);
            sent.extend(data.as_bytes());
        }
    }
    assert!(sent == bytes && !client.is_sending_files());
    types.dedup();
    let order = [
        FrameType::FileAnswer,
        FrameType::FileOffer,
        FrameType::FileChunk,
        FrameType::FileEnd,
        FrameType::FileCancel,
    ];
    assert_eq!(types, order);
}

proptest! {
    /// Whatever is pasted, the gateway gets the same text, in fragments
    /// within the bound.
    #[test]
    fn pastes_arrive_whole(text in "\\PC{0,9000}") {
        let (mut client, mut gateway) =
            negotiated_with(2, SessionFunctions::CLIPBOARD_TO_TARGET);
        client.clipboard_text(&text).unwrap();
        prop_assert_eq!(pasted(&mut client, &mut gateway), text.as_bytes());
    }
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

/// The keyboard layout leaves first after the negotiation of v3; an older
/// gateway, which would refuse the frame, is sent nothing.
#[test]
fn the_keyboard_layout_goes_to_a_gateway_that_knows_it() {
    let mut early = Session::new();
    assert_eq!(
        early.keyboard_layout(0x040c).unwrap_err().code,
        Code::NotNegotiated
    );
    let (mut client, mut gateway) = negotiated(3);
    client.key(0x1E, true).unwrap();
    client.keyboard_layout(0x040c).unwrap();
    assert_eq!(
        gateway.take(&client.next_frame().unwrap().unwrap()),
        Payload::KeyboardLayout { layout: 0x040c }
    );
    let (mut client, _) = negotiated(2);
    client.keyboard_layout(0x040c).unwrap();
    assert_eq!(client.next_frame().unwrap(), None);
}

#[test]
fn keys_and_pointer_of_an_rdp_session() {
    let mut early = Session::new();
    assert_eq!(early.key(0x1E, true).unwrap_err().code, Code::NotNegotiated);
    assert_eq!(
        early.pointer(0, 0, 0, 0, 0).unwrap_err().code,
        Code::NotNegotiated
    );
    let (mut client, mut gateway) = negotiated(2);
    client.key(0x1E, true).unwrap();
    client.key(0xE04B, false).unwrap();
    client.pointer(640, 360, 0b101, 0, -120).unwrap();
    assert_eq!(
        client.pointer(0, 0, 1 << 5, 0, 0).unwrap_err().code,
        Code::InvalidField
    );
    let mut keys = Vec::new();
    let mut pointers = Vec::new();
    while let Some(frame) = client.next_frame().unwrap() {
        let decoded = decode_message(&frame, Direction::ToGateway).unwrap();
        gateway.receiver.accept(&decoded).unwrap();
        match decoded.payload {
            Payload::Key(k) => {
                assert_eq!(k.kind, ostena_frame::payload::KeyKind::Scancode);
                keys.push((k.code, k.pressed));
            }
            Payload::Pointer(p) => {
                pointers.push((p.x, p.y, p.buttons, p.wheel_x, p.wheel_y));
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(keys, [(0x1E, true), (0xE04B, false)]);
    assert_eq!(pointers, [(640, 360, 0b101, 0, -120)]);
}

#[test]
fn keysyms_and_screen_size_of_a_vnc_session() {
    let mut early = Session::new();
    assert_eq!(
        early.keysym(0x61, true).unwrap_err().code,
        Code::NotNegotiated
    );
    let (mut client, mut gateway) = negotiated(2);
    client.keysym(0x61, true).unwrap();
    client.keysym(0xff0d, false).unwrap();
    assert_eq!(
        client.keysym(1 << 29, true).unwrap_err().code,
        Code::InvalidField
    );
    let mut keys = Vec::new();
    while let Some(frame) = client.next_frame().unwrap() {
        let decoded = decode_message(&frame, Direction::ToGateway).unwrap();
        gateway.receiver.accept(&decoded).unwrap();
        match decoded.payload {
            Payload::Key(k) => {
                assert_eq!(k.kind, ostena_frame::payload::KeyKind::Keysym);
                keys.push((k.code, k.pressed));
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(keys, [(0x61, true), (0xff0d, false)]);
    // The screen of the target, announced by the gateway.
    let size = gateway.send(&Payload::DisplaySize(Size {
        width: 1280,
        height: 800,
        scale_percent: 100,
    }));
    let received = client.receive(&size).unwrap();
    assert_eq!(received.frame_type, display_size_type());
    assert_eq!(received.size, (1280, 800));
}

/// The isolated browser of a web application: the page asks for a size, and
/// receives whole images.
#[test]
fn an_isolated_browser_sends_whole_images() {
    use ostena_frame::payload::{Codec, Opaque, Rect};
    let (mut client, mut gateway) = negotiated(CURRENT_VERSION);
    client.display_size(1200, 700).unwrap();
    let frame = client.next_frame().unwrap().unwrap();
    let decoded = decode_message(&frame, Direction::ToGateway).unwrap();
    let Payload::ResizeRequest(size) = decoded.payload else {
        panic!("unexpected {:?}", decoded.payload);
    };
    assert_eq!((size.width, size.height), (1200, 700));
    let image = |codec, data: &'static [u8]| Payload::DisplayUpdate {
        codec,
        rect: Rect {
            x: 0,
            y: 0,
            width: 1200,
            height: 700,
        },
        data: Opaque::new(data),
    };
    let received = gateway.send(&image(Codec::Jpeg, b"\xff\xd8"));
    client.receive(&received).unwrap();
    assert_eq!(client.take_graphics(), Some((3, b"\xff\xd8".to_vec())));
    // Another codec is not for this page.
    let received = gateway.send(&image(Codec::Png, b"png"));
    client.receive(&received).unwrap();
    assert_eq!(client.take_graphics(), None);
}

/// The agent end of a session held: what it received, in order.
struct Held {
    gateway: Gateway,
    sent: Vec<Vec<u8>>,
    next: u64,
}

impl Held {
    fn send(&mut self, payload: &Payload<'_>) -> Vec<u8> {
        let frame = self.gateway.send(payload);
        self.sent.push(frame.clone());
        frame
    }

    /// Takes everything the client sends; the terminal inputs.
    fn take(&mut self, client: &mut Session) -> Vec<u8> {
        let mut inputs = Vec::new();
        while let Some(frame) = client.next_frame().unwrap() {
            self.accept(&frame, &mut inputs);
        }
        inputs
    }

    fn accept(&mut self, frame: &[u8], inputs: &mut Vec<u8>) {
        let frame = decode_message(frame, Direction::ToGateway).unwrap();
        assert_eq!(frame.header.sequence, self.next, "strict sequence");
        self.next += 1;
        if let Payload::TerminalInput(data) = frame.payload {
            inputs.extend_from_slice(data.as_bytes());
        }
    }

    /// The `Resume` of the agent on a new connection.
    fn resume(&self) -> Vec<u8> {
        resume::resume_frame(Direction::ToBrowser, CURRENT_VERSION, self.next - 1).unwrap()
    }
}

fn held() -> (Session, Held) {
    let (mut client, gateway) = negotiated(CURRENT_VERSION);
    assert!(!client.resumable());
    let mut held = Held {
        gateway,
        sent: Vec::new(),
        next: 1,
    };
    let ack = held.send(&Payload::Ack { sequence: 0 });
    client.receive(&ack).unwrap();
    assert!(client.resumable());
    (client, held)
}

#[test]
fn a_session_goes_on_over_a_new_connection() {
    let (mut client, mut agent) = held();
    client.input(b"one ").unwrap();
    assert_eq!(agent.take(&mut client), b"one ");
    // Written on the connection that dies: the agent never sees them.
    client.input(b"two ").unwrap();
    let lost = client.next_frame().unwrap().unwrap();
    let seen = agent.send(&Payload::TerminalOutput(Opaque::new(b"seen")));
    let missed = agent.send(&Payload::TerminalOutput(Opaque::new(b"missed")));
    assert_eq!(client.receive(&seen).unwrap().data, b"seen");
    client.input(b"three").unwrap();

    let first = client.resume().unwrap();
    // The Ack and the first output.
    assert_eq!(
        resume::read_resume(&first, Direction::ToGateway).unwrap().1,
        2
    );
    assert_eq!(client.next_frame().unwrap(), None, "the agent first");
    assert_eq!(
        client.receive(&agent.resume()).unwrap().frame_type,
        resume_type()
    );
    let mut inputs = Vec::new();
    let again = client.next_frame().unwrap().unwrap();
    assert_eq!(again, lost, "as it was");
    agent.accept(&again, &mut inputs);
    inputs.extend(agent.take(&mut client));
    assert_eq!(inputs, b"two three");
    assert_eq!(client.receive(&missed).unwrap().data, b"missed");

    // A connection lost before the answer of the agent changes nothing.
    client.resume().unwrap();
    client.resume().unwrap();
    client.receive(&agent.resume()).unwrap();
    assert_eq!(agent.take(&mut client), b"");
}

#[test]
fn a_resumption_that_does_not_match_is_refused() {
    let (mut client, mut agent) = held();
    client.input(b"x").unwrap();
    agent.take(&mut client);
    let resume = agent.resume();
    assert!(client.receive(&resume).is_err(), "not on a new connection");

    let (mut client, mut agent) = held();
    client.resume().unwrap();
    let output = agent.send(&Payload::TerminalOutput(Opaque::new(b"x")));
    assert!(client.receive(&output).is_err(), "Resume first");
    let (mut client, mut agent) = held();
    client.resume().unwrap();
    agent.next = 9;
    assert!(client.receive(&agent.resume()).is_err(), "never sent");
}

#[test]
fn an_agent_that_holds_nothing_is_not_resumed() {
    let (mut client, mut gateway) = negotiated(CURRENT_VERSION);
    let output = gateway.send(&Payload::TerminalOutput(Opaque::new(b"x")));
    client.receive(&output).unwrap();
    assert!(!client.resumable());
    assert!(client.resume().is_err());
    client.acknowledge().unwrap();
    assert_eq!(client.next_frame().unwrap(), None);
}

#[test]
fn the_browser_keeps_a_bounded_window_and_acknowledges() {
    let (mut client, mut agent) = held();
    client.input(&vec![b'a'; MAX_INPUT]).unwrap();
    client.input(&vec![b'b'; MAX_INPUT]).unwrap();
    client.input(&vec![b'c'; MAX_INPUT]).unwrap();
    let taken = agent.take(&mut client).len();
    assert!((BROWSER_WINDOW - 8 * 1024..=BROWSER_WINDOW).contains(&taken));
    assert!(client.window.bytes() < BROWSER_WINDOW + MAX_TERMINAL_INPUT + 64);
    // An Ack still leaves: the agent may be waiting for it.
    let output = agent.send(&Payload::TerminalOutput(Opaque::new(b"x")));
    client.receive(&output).unwrap();
    client.acknowledge().unwrap();
    let ack = client.next_frame().unwrap().unwrap();
    assert!(matches!(
        decode_message(&ack, Direction::ToGateway).unwrap().payload,
        Payload::Ack { sequence: 2 }
    ));
    agent.accept(&ack, &mut Vec::new());
    client.acknowledge().unwrap();
    assert_eq!(client.next_frame().unwrap(), None);
    // Acknowledged: the rest leaves.
    let ack = agent.send(&Payload::Ack {
        sequence: agent.next - 1,
    });
    client.receive(&ack).unwrap();
    assert_eq!(taken + agent.take(&mut client).len(), 3 * MAX_INPUT);
    // Many frames: an Ack without waiting for the timer.
    for _ in 0..resume::ACK_FRAMES {
        let output = agent.send(&Payload::TerminalOutput(Opaque::new(b"y")));
        client.receive(&output).unwrap();
    }
    assert!(client.next_frame().unwrap().is_some());
}
