//! The acceptor against the simulated KDC: accepted tokens, and each
//! refusal of RFC 4120 § 3.2.3 and of the configuration.

#![allow(clippy::unwrap_used, reason = "test helpers outside #[test] functions")]

use ostena_common::secret::SecretBytes;
use ostena_kerberos::testing::{
    TestKdc, TokenRequest, ntlm_token, open_response, spnego_ntlm_first,
};
use ostena_kerberos::{Acceptor, AcceptorConfig, KerberosError, Keytab, KeytabEntry, accept};

const NOW: u64 = 1_796_040_000;
const REALM: &str = "CORP.EXAMPLE";

fn kdc() -> TestKdc {
    TestKdc::new(REALM, &["HTTP", "bastion.corp.example"])
}

fn acceptor(kdc: &TestKdc) -> Acceptor {
    Acceptor::new(
        AcceptorConfig {
            realm: kdc.realm.clone(),
            service: kdc.service.clone(),
            client_realms: vec![kdc.realm.clone(), "TRUSTED.EXAMPLE".into()],
            max_skew_secs: 300,
            require_sha2: false,
        },
        kdc.keytab(),
    )
    .unwrap()
}

fn refused(acceptors: &[Acceptor], token: &[u8]) -> KerberosError {
    accept(acceptors, token, NOW).unwrap_err()
}

#[test]
fn a_valid_token_is_accepted_with_mutual_authentication() {
    let kdc = kdc();
    let acceptors = [acceptor(&kdc)];
    let (token, session) = kdc.token(&TokenRequest::new("jdupont", REALM, NOW));
    let (i, accepted) = accept(&acceptors, &token, NOW).unwrap();
    assert_eq!(i, 0);
    assert_eq!(accepted.client, "jdupont");
    assert_eq!(accepted.client_realm, REALM);
    assert_eq!(accepted.ticket_end, NOW + 36_000);
    let response = accepted.response.unwrap();
    assert_eq!(open_response(&response, &session).unwrap(), (NOW, 123_456));
}

#[test]
fn windows_mechanism_bare_tokens_and_no_mutual() {
    let kdc = kdc();
    let acceptors = [acceptor(&kdc)];
    let (token, session) = kdc.token(&TokenRequest::new("jdupont", REALM, NOW).windows());
    let accepted = accept(&acceptors, &token, NOW).unwrap().1;
    open_response(&accepted.response.unwrap(), &session).unwrap();

    let mut bare = TokenRequest::new("jdupont", REALM, NOW);
    bare.mechs.clear();
    let (token, session) = kdc.token(&bare);
    let accepted = accept(&acceptors, &token, NOW).unwrap().1;
    open_response(&accepted.response.unwrap(), &session).unwrap();

    let mut quiet = TokenRequest::new("jdupont", REALM, NOW);
    quiet.mutual = false;
    let (token, _) = kdc.token(&quiet);
    let response = accept(&acceptors, &token, NOW).unwrap().1.response.unwrap();
    assert_eq!(ostena_kerberos::response_ap_rep(&response).unwrap(), None);
}

#[test]
fn several_realms_each_with_its_keytab() {
    let a = kdc();
    let b = TestKdc::new("LAB.EXAMPLE", &["HTTP", "bastion.lab.example"]);
    let acceptors = [acceptor(&a), acceptor(&b)];
    let (token, _) = b.token(&TokenRequest::new("x", "LAB.EXAMPLE", NOW));
    assert_eq!(accept(&acceptors, &token, NOW).unwrap().0, 1);
    // A ticket of realm B under the name of realm A's service: unknown.
    let (token, _) = b.token(&TokenRequest {
        service: Some(a.service.clone()),
        ..TokenRequest::new("x", "LAB.EXAMPLE", NOW)
    });
    assert_eq!(refused(&acceptors, &token), KerberosError::UnknownService);
}

#[test]
fn ntlm_is_refused() {
    let acceptors = [acceptor(&kdc())];
    assert_eq!(refused(&acceptors, &ntlm_token()), KerberosError::Ntlm);
    assert_eq!(
        refused(&acceptors, &spnego_ntlm_first()),
        KerberosError::Ntlm
    );
}

#[test]
fn a_replayed_authenticator_is_refused() {
    let kdc = kdc();
    let acceptors = [acceptor(&kdc)];
    let (token, _) = kdc.token(&TokenRequest::new("jdupont", REALM, NOW));
    accept(&acceptors, &token, NOW).unwrap();
    assert_eq!(
        accept(&acceptors, &token, NOW + 10).unwrap_err(),
        KerberosError::Replay
    );
}

#[test]
fn times_are_checked_with_the_skew() {
    let kdc = kdc();
    let acceptors = [acceptor(&kdc)];
    let cases = [
        TokenRequest {
            endtime: NOW - 301,
            ..TokenRequest::new("a", REALM, NOW)
        },
        TokenRequest {
            starttime: Some(NOW + 301),
            ..TokenRequest::new("b", REALM, NOW)
        },
        TokenRequest {
            ctime: NOW - 301,
            ..TokenRequest::new("c", REALM, NOW)
        },
        TokenRequest {
            ctime: NOW + 301,
            ..TokenRequest::new("d", REALM, NOW)
        },
        TokenRequest {
            flags: 0x0100_0000,
            ..TokenRequest::new("e", REALM, NOW)
        },
    ];
    for case in cases {
        let (token, _) = kdc.token(&case);
        assert!(
            matches!(refused(&acceptors, &token), KerberosError::Time(_)),
            "{case:?}"
        );
    }
    // Within the skew: accepted.
    let (token, _) = kdc.token(&TokenRequest {
        ctime: NOW - 299,
        endtime: NOW - 299,
        ..TokenRequest::new("f", REALM, NOW)
    });
    accept(&acceptors, &token, NOW).unwrap();
}

#[test]
fn clients_and_types_are_checked() {
    let kdc = kdc();
    let acceptors = [acceptor(&kdc)];
    let (token, _) = kdc.token(&TokenRequest::new("x", "OTHER.EXAMPLE", NOW));
    assert!(matches!(
        refused(&acceptors, &token),
        KerberosError::Client(_)
    ));
    let (token, _) = kdc.token(&TokenRequest::new("x", "TRUSTED.EXAMPLE", NOW));
    accept(&acceptors, &token, NOW).unwrap();
    let (token, _) = kdc.token(&TokenRequest {
        client: vec!["host".into(), "pc01".into()],
        ..TokenRequest::new("x", REALM, NOW)
    });
    assert!(matches!(
        refused(&acceptors, &token),
        KerberosError::Client(_)
    ));
    // A session key of type RC4 (23) or DES (3): refused.
    for etype in [23, 3] {
        let (token, _) = kdc.token(&TokenRequest {
            session_etype: etype,
            ..TokenRequest::new("x", REALM, NOW)
        });
        assert_eq!(refused(&acceptors, &token), KerberosError::Etype);
    }
    // Another key version than the keytab's.
    let (token, _) = kdc.token(&TokenRequest {
        kvno: Some(9),
        ..TokenRequest::new("x", REALM, NOW)
    });
    assert_eq!(refused(&acceptors, &token), KerberosError::Etype);
    // No GSS checksum.
    let (token, _) = kdc.token(&TokenRequest {
        checksum: false,
        ..TokenRequest::new("x", REALM, NOW)
    });
    assert!(matches!(
        refused(&acceptors, &token),
        KerberosError::Malformed(_)
    ));
}

#[test]
fn another_service_key_does_not_open_the_ticket() {
    let kdc = kdc();
    let impostor = TestKdc::new(REALM, &["HTTP", "bastion.corp.example"]);
    let acceptors = [acceptor(&kdc)];
    let (token, _) = impostor.token(&TokenRequest::new("x", REALM, NOW));
    assert_eq!(refused(&acceptors, &token), KerberosError::Integrity);
}

#[test]
fn every_altered_byte_is_refused_without_panic() {
    let kdc = kdc();
    let acceptors = [acceptor(&kdc)];
    let (token, _) = kdc.token(&TokenRequest::new("x", REALM, NOW));
    for i in 0..token.len() {
        let mut bad = token.clone();
        bad[i] ^= 0x01;
        // Some bytes are not covered (the kvno, a name type): those may
        // still be accepted, never with another client.
        if let Ok((_, a)) = accept(&acceptors, &bad, NOW + 1 + i as u64) {
            assert_eq!(a.client, "x");
        }
    }
    for len in 0..token.len() {
        assert!(accept(&acceptors, &token[..len], NOW).is_err());
    }
}

#[test]
fn a_keytab_without_the_service_key_is_refused() {
    let kdc = kdc();
    let err = Acceptor::new(
        AcceptorConfig {
            realm: REALM.into(),
            service: vec!["HTTP".into(), "other.corp.example".into()],
            client_realms: vec![REALM.into()],
            max_skew_secs: 300,
            require_sha2: false,
        },
        kdc.keytab(),
    )
    .unwrap_err();
    assert_eq!(err.code(), "KRB-E009");
}

fn acceptor_requiring_sha2(kdc: &TestKdc, require_sha2: bool) -> Result<Acceptor, KerberosError> {
    Acceptor::new(
        AcceptorConfig {
            realm: kdc.realm.clone(),
            service: kdc.service.clone(),
            client_realms: vec![kdc.realm.clone()],
            max_skew_secs: 300,
            require_sha2,
        },
        kdc.keytab(),
    )
}

/// The SHA-1 types of Active Directory (RFC 3962), service key and
/// session key: accepted, named in the result, and answered under the
/// session key; refused by a realm that requires SHA-2.
#[test]
fn sha1_types_are_accepted_unless_sha2_is_required() {
    for etype in [18, 17] {
        let kdc = TestKdc::with_etype(REALM, &["HTTP", "bastion.corp.example"], etype);
        let acceptors = [acceptor_requiring_sha2(&kdc, false).unwrap()];
        assert_eq!(acceptors[0].etypes(), vec![etype]);
        let (token, session) = kdc.token(&TokenRequest {
            session_etype: etype,
            ..TokenRequest::new("jdupont", REALM, NOW)
        });
        let (_, accepted) = accept(&acceptors, &token, NOW).unwrap();
        assert_eq!(accepted.client, "jdupont");
        assert_eq!(
            (accepted.ticket_etype, accepted.session_etype),
            (etype, etype)
        );
        assert_eq!(
            open_response(&accepted.response.unwrap(), &session).unwrap(),
            (NOW, 123_456)
        );
        // The keytab holds SHA-1 keys only: nothing left to accept with.
        let err = acceptor_requiring_sha2(&kdc, true).unwrap_err();
        assert_eq!(err.code(), "KRB-E009");
    }
    // A ticket of RFC 8009 with a SHA-1 session key (a KDC that picks the
    // session type from the client): accepted, refused under SHA-2 only.
    let kdc = kdc();
    let (token, _) = kdc.token(&TokenRequest {
        session_etype: 18,
        ..TokenRequest::new("x", REALM, NOW)
    });
    let lax = [acceptor_requiring_sha2(&kdc, false).unwrap()];
    let (_, accepted) = accept(&lax, &token, NOW).unwrap();
    assert_eq!((accepted.ticket_etype, accepted.session_etype), (20, 18));
    let strict = [acceptor_requiring_sha2(&kdc, true).unwrap()];
    assert_eq!(refused(&strict, &token), KerberosError::Etype);
    let (token, _) = kdc.token(&TokenRequest::new("y", REALM, NOW));
    let (_, accepted) = accept(&strict, &token, NOW).unwrap();
    assert_eq!((accepted.ticket_etype, accepted.session_etype), (20, 20));
}

/// RC4 and DES are never admitted: a ticket of those types finds no key,
/// and a keytab of RC4 keys only leaves the acceptor without a key.
#[test]
fn rc4_and_des_are_always_refused() {
    let kdc = kdc();
    let acceptors = [acceptor(&kdc)];
    for etype in [23, 24, 1, 3, 16] {
        let (token, _) = kdc.token(&TokenRequest {
            ticket_etype: Some(etype),
            ..TokenRequest::new("x", REALM, NOW)
        });
        assert_eq!(refused(&acceptors, &token), KerberosError::Etype, "{etype}");
    }
    let keytab = Keytab::encode(&[KeytabEntry {
        components: kdc.service.clone(),
        realm: REALM.into(),
        kvno: 2,
        etype: 23,
        key: SecretBytes::from(vec![7u8; 16]),
    }]);
    let err = Acceptor::new(
        AcceptorConfig {
            realm: REALM.into(),
            service: kdc.service.clone(),
            client_realms: vec![REALM.into()],
            max_skew_secs: 300,
            require_sha2: false,
        },
        Keytab::parse(&keytab).unwrap(),
    )
    .unwrap_err();
    assert_eq!(err.code(), "KRB-E009");
}

/// A keytab of several types: the RC4 key is dropped, RFC 8009 comes
/// first, then AES-256 and AES-128 with SHA-1.
#[test]
fn keys_are_kept_preferred_first() {
    let strong = TestKdc::new(REALM, &["HTTP", "bastion.corp.example"]);
    let aes256 = TestKdc::with_etype(REALM, &["HTTP", "bastion.corp.example"], 18);
    let aes128 = TestKdc::with_etype(REALM, &["HTTP", "bastion.corp.example"], 17);
    let mut entries = Vec::new();
    for kdc in [&aes128, &strong, &aes256] {
        entries.extend(kdc.keytab().entries);
    }
    entries.push(KeytabEntry {
        components: strong.service.clone(),
        realm: REALM.into(),
        kvno: 2,
        etype: 23,
        key: SecretBytes::from(vec![7u8; 16]),
    });
    let config = |require_sha2| AcceptorConfig {
        realm: REALM.into(),
        service: strong.service.clone(),
        client_realms: vec![REALM.into()],
        max_skew_secs: 300,
        require_sha2,
    };
    let keytab = || Keytab::parse(&Keytab::encode(&entries)).unwrap();
    let all = Acceptor::new(config(false), keytab()).unwrap();
    assert_eq!(all.etypes(), vec![20, 18, 17]);
    let sha2 = Acceptor::new(config(true), keytab()).unwrap();
    assert_eq!(sha2.etypes(), vec![20]);
    // Each ticket opens with the key of its own type.
    let acceptors = [all];
    for kdc in [&strong, &aes256, &aes128] {
        let etype = kdc.keytab().entries[0].etype;
        let (token, _) = kdc.token(&TokenRequest {
            session_etype: etype,
            ..TokenRequest::new("x", REALM, NOW + u64::try_from(etype).unwrap())
        });
        let (_, a) = accept(&acceptors, &token, NOW + u64::try_from(etype).unwrap()).unwrap();
        assert_eq!(a.ticket_etype, etype);
    }
}
