use proptest::prelude::*;

use super::*;
use crate::client;
use crate::packet::{decode, redirect};

fn step<'a>(t: &mut Tunnel, raw: &'a [u8]) -> Result<Step<'a>, TsgError> {
    t.on_packet(decode(raw).unwrap())
}

fn grant_of(c: &Credential) -> String {
    // SECRET-EXPOSURE: test checks the credential handed to the backend.
    #[expect(clippy::disallowed_methods)]
    let text = c.grant.expose_secret().to_owned();
    text
}

#[test]
fn the_whole_sequence_with_a_cookie() {
    let mut t = Tunnel::new(None, 7, 9);
    let hs = client::handshake(auth::PAA | auth::SSPI_NTLM);
    let Step::Reply(Packet::HandshakeResponse {
        error: 0,
        extended_auth: auth::PAA,
        ..
    }) = step(&mut t, &hs).unwrap()
    else {
        panic!("handshake response expected");
    };
    let tc = client::tunnel_create(Some("the.grant.sig"));
    let Step::Authenticate(c) = step(&mut t, &tc).unwrap() else {
        panic!("authentication expected");
    };
    assert_eq!(
        (c.door, grant_of(&c).as_str()),
        (Door::Paa, "the.grant.sig")
    );
    assert!(!format!("{c:?}").contains("grant.sig"));
    let ka = client::keepalive();
    assert!(matches!(step(&mut t, &ka).unwrap(), Step::Nothing));
    assert!(matches!(
        t.authorized(redirect::DISABLE_PRINTER, None).unwrap(),
        (
            Packet::TunnelResponse {
                status: 0,
                tunnel_id: Some(7),
                caps: Some(0),
                consent: None,
                ..
            },
            NoticeDelivery::Absent
        )
    ));
    let ta = client::tunnel_auth("POSTE-01");
    let Step::Reply(Packet::TunnelAuthResponse {
        error: 0,
        redirect: Some(redirect::DISABLE_PRINTER),
        ..
    }) = step(&mut t, &ta).unwrap()
    else {
        panic!("tunnel authentication response expected");
    };
    assert_eq!(t.client_name(), Some("POSTE-01"));
    let cc = client::channel_create("srv01", 3389);
    let Step::OpenChannel(channel) = step(&mut t, &cc).unwrap() else {
        panic!("channel expected");
    };
    assert_eq!(channel.resources, ["srv01"]);
    assert!(!t.is_open());
    assert!(matches!(
        t.channel_opened().unwrap(),
        Packet::ChannelResponse {
            error: 0,
            channel_id: Some(9)
        }
    ));
    assert!(t.is_open());
    let data = client::data(b"rdp");
    assert!(matches!(step(&mut t, &data).unwrap(), Step::Data(b"rdp")));
    let close = client::close_channel();
    assert!(matches!(
        step(&mut t, &close).unwrap(),
        Step::Close(Packet::CloseChannelResponse(0))
    ));
    assert!(t.is_closed());
    assert!(step(&mut t, &data).is_err());
}

/// The notice is the consent message of a client that can show it, with
/// the line endings of Windows; the others go on without it.
#[test]
fn the_notice_goes_to_the_clients_that_show_it() {
    for (client_caps, delivery, announced, text) in [
        (
            caps::QUAR_SOH | caps::MESSAGING_CONSENT_SIGN,
            NoticeDelivery::Sent,
            caps::MESSAGING_CONSENT_SIGN,
            Some("Mention\r\n\r\nNotice"),
        ),
        (caps::QUAR_SOH, NoticeDelivery::Unsupported, 0, None),
    ] {
        let mut t = Tunnel::new(None, 1, 2);
        step(&mut t, &client::handshake(auth::PAA)).unwrap();
        step(&mut t, &client::tunnel_create_with(client_caps, Some("g"))).unwrap();
        let (packet, delivered) = t.authorized(0, Some("Mention\n\nNotice")).unwrap();
        assert_eq!(delivered, delivery);
        let Packet::TunnelResponse { caps, consent, .. } = packet else {
            panic!("tunnel response expected");
        };
        assert_eq!((caps, consent.as_deref()), (Some(announced), text));
    }
}

#[test]
fn basic_password_as_grant() {
    let mut t = Tunnel::new(Some(SecretString::from("basic.grant".to_owned())), 1, 2);
    let hs = client::handshake(auth::NONE);
    assert!(matches!(
        step(&mut t, &hs).unwrap(),
        Step::Reply(Packet::HandshakeResponse {
            extended_auth: auth::NONE,
            ..
        })
    ));
    // A cookie, if any, is ignored: the handshake chose Basic.
    let tc = client::tunnel_create(Some("other"));
    let Step::Authenticate(c) = step(&mut t, &tc).unwrap() else {
        panic!("authentication expected");
    };
    assert_eq!(
        (c.door, grant_of(&c).as_str()),
        (Door::Basic, "basic.grant")
    );
}

#[test]
fn refusals_and_their_packets() {
    // No credential at all.
    let mut t = Tunnel::new(None, 1, 2);
    let e = step(&mut t, &client::handshake(auth::NONE)).unwrap_err();
    assert_eq!(e.code(), "TSG-E004");
    assert!(matches!(
        t.refusal(&e),
        Some(Packet::HandshakeResponse { error, .. }) if error == e.hresult()
    ));
    assert!(t.is_closed());
    // Smart card or NTLM only.
    for ext in [auth::SC, auth::SSPI_NTLM] {
        let mut t = Tunnel::new(Some(SecretString::from("g".to_owned())), 1, 2);
        assert_eq!(
            step(&mut t, &client::handshake(ext)).unwrap_err().code(),
            "TSG-E002"
        );
    }
    // Another version.
    let mut t = Tunnel::new(None, 1, 2);
    let mut v2 = client::handshake(auth::PAA);
    v2[8] = 2;
    assert_eq!(step(&mut t, &v2).unwrap_err().code(), "TSG-E003");
    // PAA without a cookie: refused in the tunnel response.
    let mut t = Tunnel::new(None, 1, 2);
    step(&mut t, &client::handshake(auth::PAA)).unwrap();
    let e = step(&mut t, &client::tunnel_create(None)).unwrap_err();
    assert_eq!(e.code(), "TSG-E004");
    assert!(matches!(
        t.refusal(&e),
        Some(Packet::TunnelResponse { status, tunnel_id: None, .. }) if status == e.hresult()
    ));
    // Out of sequence: data, channel or keepalive before their time.
    for (before, raw) in [
        (0, client::keepalive()),
        (1, client::channel_create("srv01", 3389)),
        (1, client::data(b"x")),
        (1, client::tunnel_auth("x")),
        (0, client::tunnel_create(Some("g"))),
    ] {
        let mut t = Tunnel::new(None, 1, 2);
        if before == 1 {
            step(&mut t, &client::handshake(auth::PAA)).unwrap();
        }
        assert_eq!(step(&mut t, &raw).unwrap_err().code(), "TSG-E003");
    }
    // A protocol other than RDP.
    let mut t = open_until_channel();
    let mut cc = client::channel_create("srv01", 22);
    cc[12] = 4;
    let e = step(&mut t, &cc).unwrap_err();
    assert_eq!(e.code(), "TSG-E005");
    assert!(matches!(
        t.refusal(&e),
        Some(Packet::ChannelResponse {
            channel_id: None,
            ..
        })
    ));
    // A second channel.
    let mut t = open_until_channel();
    let cc = client::channel_create("srv01", 3389);
    step(&mut t, &cc).unwrap();
    t.channel_opened().unwrap();
    assert_eq!(step(&mut t, &cc).unwrap_err().code(), "TSG-E003");
    // The steps the caller calls out of their place.
    assert!(t.authorized(0, None).is_err());
    assert!(t.channel_opened().is_err());
}

fn open_until_channel() -> Tunnel {
    let mut t = Tunnel::new(None, 1, 2);
    step(&mut t, &client::handshake(auth::PAA)).unwrap();
    step(&mut t, &client::tunnel_create(Some("g"))).unwrap();
    t.authorized(0, None).unwrap();
    step(&mut t, &client::tunnel_auth("p")).unwrap();
    t
}

#[test]
fn the_gateway_closes() {
    let mut t = open_until_channel();
    assert!(t.close().is_none());
    step(&mut t, &client::channel_create("srv01", 3389)).unwrap();
    t.channel_opened().unwrap();
    assert!(matches!(t.close(), Some(Packet::CloseChannel(0))));
    // Data in flight, then the response.
    assert!(matches!(
        step(&mut t, &client::data(b"x")).unwrap(),
        Step::Nothing
    ));
    let resp = {
        let mut out = Vec::new();
        Packet::CloseChannelResponse(0).encode(&mut out).unwrap();
        out
    };
    assert!(matches!(step(&mut t, &resp).unwrap(), Step::Nothing));
    assert!(t.is_closed());
}

proptest! {
    /// Whatever the packets, data never flows before the channel is open
    /// and a refusal always closes the tunnel.
    #[test]
    fn no_data_before_the_channel(order in proptest::collection::vec(0usize..7, 0..12)) {
        let packets = [
            client::handshake(auth::PAA),
            client::tunnel_create(Some("g")),
            client::tunnel_auth("p"),
            client::channel_create("srv01", 3389),
            client::data(b"x"),
            client::keepalive(),
            client::close_channel(),
        ];
        let mut t = Tunnel::new(None, 1, 2);
        for i in order {
            let open = t.is_open();
            match step(&mut t, &packets[i]) {
                Ok(Step::Authenticate(_)) => { t.authorized(0, None).unwrap(); }
                Ok(Step::OpenChannel(_)) => { t.channel_opened().unwrap(); }
                Ok(Step::Data(_)) => prop_assert!(open),
                Ok(_) => {}
                Err(e) => {
                    let _ = t.refusal(&e);
                    prop_assert!(t.is_closed());
                    break;
                }
            }
        }
    }
}
