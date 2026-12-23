use rustls::{ClientConnection, NamedGroup, ProtocolVersion, ServerConnection};

use super::*;
use crate::pki::Validity;
use crate::pki::testing::{TestPki, valid};
use crate::tls::testing::{Offer, foreign_client_config};
use crate::tls::{HandshakeFailure, classify};

struct Node {
    root: TrustAnchor,
    identity: Identity,
}

impl Node {
    fn pin(&self) -> [u8; 32] {
        fingerprint(self.identity.certificate())
    }

    fn connector(&self, pin: [u8; 32]) -> Arc<ClientConfig> {
        let pins = PeerPins::new(vec![pin], &self.identity).unwrap();
        connector_config(&self.root, &self.identity, &pins).unwrap()
    }

    fn listener(&self, pin: [u8; 32]) -> Arc<ServerConfig> {
        let pins = PeerPins::new(vec![pin], &self.identity).unwrap();
        listener_config(&self.root, &self.identity, &pins).unwrap()
    }
}

fn nodes(pki: &TestPki) -> (Node, Node) {
    ["a", "b"]
        .map(|name| Node {
            root: pki.root_anchor(),
            identity: pki.pair(name, valid()).unwrap(),
        })
        .into()
}

/// Runs the handshake to its end: what each side thinks of it.
fn handshake(
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
    node: &str,
) -> (
    Result<ClientConnection, rustls::Error>,
    Result<ServerConnection, rustls::Error>,
) {
    let mut c = ClientConnection::new(client, server_name(node).unwrap()).unwrap();
    let mut s = ServerConnection::new(server).unwrap();
    let (mut cr, mut sr) = (Ok(()), Ok(()));
    for _ in 0..8 {
        let mut buf = Vec::new();
        while c.wants_write() {
            c.write_tls(&mut buf).unwrap();
        }
        let mut input = buf.as_slice();
        while !input.is_empty() && sr.is_ok() {
            s.read_tls(&mut input).unwrap();
            sr = s.process_new_packets().map(|_| ());
        }
        let mut buf = Vec::new();
        while s.wants_write() {
            s.write_tls(&mut buf).unwrap();
        }
        let mut input = buf.as_slice();
        while !input.is_empty() && cr.is_ok() {
            c.read_tls(&mut input).unwrap();
            cr = c.process_new_packets().map(|_| ());
        }
    }
    (cr.map(|()| c), sr.map(|()| s))
}

#[test]
fn two_nodes_agree_on_the_frozen_profile() {
    let pki = TestPki::new("t").unwrap();
    let (a, b) = nodes(&pki);
    let (c, s) = handshake(a.connector(b.pin()), b.listener(a.pin()), "b");
    let (c, s) = (c.unwrap(), s.unwrap());
    assert!(!c.is_handshaking() && !s.is_handshaking());
    assert_eq!(c.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(
        c.negotiated_key_exchange_group().unwrap().name(),
        NamedGroup::secp256r1MLKEM768
    );
    assert_eq!(s.alpn_protocol(), Some(ALPN));
    assert_eq!(s.peer_certificates().unwrap()[0], *a.identity.certificate());
}

#[test]
fn a_certificate_of_the_root_that_is_not_pinned_opens_nothing() {
    let pki = TestPki::new("t").unwrap();
    let (a, b) = nodes(&pki);
    let other = Node {
        root: pki.root_anchor(),
        // The right name, but another key.
        identity: pki.pair("a", valid()).unwrap(),
    };
    let (_, s) = handshake(other.connector(b.pin()), b.listener(a.pin()), "b");
    assert_eq!(
        classify(&s.unwrap_err()),
        HandshakeFailure::UnknownClient,
        "client not pinned"
    );
    let impostor = Node {
        root: pki.root_anchor(),
        identity: pki.pair("b", valid()).unwrap(),
    };
    let (c, _) = handshake(a.connector(b.pin()), impostor.listener(a.pin()), "b");
    assert_eq!(classify(&c.unwrap_err()), HandshakeFailure::UnknownClient);
}

#[test]
fn a_pin_does_not_replace_the_root_the_name_and_the_dates() {
    let pki = TestPki::new("t").unwrap();
    let (a, b) = nodes(&pki);
    // Another root, its certificates pinned by mistake.
    let foreign = TestPki::new("t").unwrap();
    let stranger = Node {
        root: pki.root_anchor(),
        identity: foreign.pair("b", valid()).unwrap(),
    };
    let (c, _) = handshake(a.connector(stranger.pin()), stranger.listener(a.pin()), "b");
    assert_eq!(classify(&c.unwrap_err()), HandshakeFailure::UnknownIssuer);
    let (_, s) = handshake(stranger.connector(b.pin()), b.listener(stranger.pin()), "b");
    assert_eq!(classify(&s.unwrap_err()), HandshakeFailure::UnknownIssuer);
    // Another node name.
    let (c, _) = handshake(a.connector(b.pin()), b.listener(a.pin()), "c");
    assert_eq!(classify(&c.unwrap_err()), HandshakeFailure::NameMismatch);
    // The server certificate of a core, for its lack of the client usage.
    let core = Node {
        root: pki.root_anchor(),
        identity: pki.server(&["a.pair.ostena.invalid"]).unwrap(),
    };
    let (_, s) = handshake(core.connector(b.pin()), b.listener(core.pin()), "b");
    assert!(s.is_err());
    // Expired.
    let old = Node {
        root: pki.root_anchor(),
        identity: pki
            .pair(
                "b",
                Validity {
                    not_before: 1_000_000_000,
                    not_after: 1_100_000_000,
                },
            )
            .unwrap(),
    };
    let (c, _) = handshake(a.connector(old.pin()), old.listener(a.pin()), "b");
    assert_eq!(classify(&c.unwrap_err()), HandshakeFailure::Expired);
}

#[test]
fn no_client_certificate_no_classical_exchange() {
    let pki = TestPki::new("t").unwrap();
    let (a, b) = nodes(&pki);
    let anonymous = crate::tls::client_config(&a.root, None, &[ALPN]).unwrap();
    let (_, s) = handshake(anonymous, b.listener(a.pin()), "b");
    assert_eq!(
        classify(&s.unwrap_err()),
        HandshakeFailure::NoClientCertificate
    );
    for offer in [Offer::X25519, Offer::Secp256r1, Offer::X25519MlKem768] {
        let foreign = foreign_client_config(offer, &a.root, &a.identity, &[ALPN]).unwrap();
        let (_, s) = handshake(foreign, b.listener(a.pin()), "b");
        assert_eq!(
            classify(&s.unwrap_err()),
            HandshakeFailure::NoCommonGroup,
            "{offer:?}"
        );
    }
    // The tunnel of an agent is another protocol.
    let tunnel =
        crate::tls::client_config(&a.root, Some(&a.identity), &[b"ostena-tunnel/1"]).unwrap();
    let (_, s) = handshake(tunnel, b.listener(a.pin()), "b");
    assert_eq!(
        classify(&s.unwrap_err()),
        HandshakeFailure::NoApplicationProtocol
    );
}

#[test]
fn pins_exclude_this_node_and_are_never_empty() {
    let pki = TestPki::new("t").unwrap();
    let (a, b) = nodes(&pki);
    assert!(PeerPins::new(Vec::new(), &a.identity).is_err());
    assert!(PeerPins::new(vec![b.pin(), a.pin()], &a.identity).is_err());
}
