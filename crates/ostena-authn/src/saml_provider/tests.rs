use ostena_crypto::assertion::testing::IssuerKey;
use ostena_crypto::p256::SigningKey;
use ostena_crypto::pki::Validity;
use proptest::prelude::*;

use super::*;
use crate::saml::{self, Rules, authn_request, deflate_stored, signed_redirect_url};

const NOW: u64 = 1_800_000_000;
const IDP: &str = "https://b.test/api/v1/federation/saml/metadata";
const SSO: &str = "https://b.test/api/v1/federation/saml/sso";
const SP: &str = "https://app.test/metadata";
const ACS: &str = "https://app.test/acs";

fn asked(force: bool) -> String {
    authn_request("_r1", NOW, SP, ACS, SSO, force)
}

fn query(xml: &str) -> String {
    let field = STANDARD.encode(deflate_stored(xml.as_bytes()));
    form::body(&[("SAMLRequest", &field), ("RelayState", "a b&c")])
}

fn post(xml: &str) -> Received {
    let field = STANDARD.encode(xml);
    Received::post(&form::body(&[("SAMLRequest", &field)])).unwrap()
}

fn read(xml: &str) -> Result<AuthnRequest, SamlError> {
    post(xml).request(SSO, ACS, NOW)
}

#[test]
fn a_request_is_read_from_both_bindings() {
    let received = Received::redirect(&query(&asked(true))).unwrap();
    assert_eq!(received.issuer().unwrap(), SP);
    assert_eq!(received.relay_state(), Some("a b&c"));
    let expected = AuthnRequest {
        id: "_r1".into(),
        force_authn: true,
        outcome: Ok(Context::PasswordProtected),
    };
    assert_eq!(received.request(SSO, ACS, NOW).unwrap(), expected);
    assert_eq!(read(&asked(true)).unwrap(), expected);
}

#[test]
fn a_request_that_does_not_fit_gets_nothing() {
    let good = asked(false);
    for (from, to) in [
        (SSO, "https://other.test/sso"),
        (ACS, "https://evil.test/acs"),
        ("HTTP-POST", "HTTP-Artifact"),
        ("ID=\"_r1\"", "ID=\"a b\""),
        ("ID=\"_r1\" ", ""),
        ("Version=\"2.0\"", "Version=\"2.0\" IsPassive=\"yes\""),
        (
            "</saml:Issuer>",
            "</saml:Issuer><saml:Subject><saml:NameID>root</saml:NameID></saml:Subject>",
        ),
    ] {
        assert!(good.contains(from), "{from}");
        assert!(read(&good.replace(from, to)).is_err(), "{to}");
    }
    let received = post(&good);
    assert!(received.request(SSO, ACS, NOW + 659).is_ok());
    assert!(received.request(SSO, ACS, NOW + 660).is_err());
    assert!(received.request(SSO, ACS, NOW - 60).is_ok());
    assert!(received.request(SSO, ACS, NOW - 61).is_err());
}

#[test]
fn what_ostena_cannot_answer_has_its_status() {
    let good = asked(false);
    let context = |class: &str, comparison: &str| {
        let asked = format!(
            r#"<samlp:RequestedAuthnContext Comparison="{comparison}"><saml:AuthnContextClassRef>{class}</saml:AuthnContextClassRef></samlp:RequestedAuthnContext></samlp:AuthnRequest>"#
        );
        good.replace("</samlp:AuthnRequest>", &asked)
    };
    let mail = good.replace(
        "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
        "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
    );
    let passive = good.replace("Version=\"2.0\"", "Version=\"2.0\" IsPassive=\"true\"");
    for (xml, outcome) in [
        (passive, Err(Status::NoPassive)),
        (mail, Err(Status::InvalidNameIdPolicy)),
        (
            context(PASSWORD_PROTECTED, "exact"),
            Ok(Context::PasswordProtected),
        ),
        (
            context(CONTEXT_UNSPECIFIED, "minimum"),
            Ok(Context::Unspecified),
        ),
        (
            context(PASSWORD_PROTECTED, "better"),
            Err(Status::NoAuthnContext),
        ),
        (
            context("urn:oasis:names:tc:SAML:2.0:ac:classes:Smartcard", "exact"),
            Err(Status::NoAuthnContext),
        ),
    ] {
        assert_eq!(read(&xml).unwrap().outcome, outcome, "{xml}");
    }
}

#[test]
fn a_signed_request_is_checked_with_the_declared_key_only() {
    let (key, _) = SigningKey::generate().unwrap();
    let public = PublicKey::p256_point(&key.verifying_key().to_bytes()).unwrap();
    let (other, _) = SigningKey::generate().unwrap();
    let other = PublicKey::p256_point(&other.verifying_key().to_bytes()).unwrap();
    let url = signed_redirect_url(SSO, "SAMLRequest", &asked(false), Some("x y"), &key).unwrap();
    let signed = url.split_once('?').unwrap().1;
    let received = Received::redirect(signed).unwrap();
    received.verify(&public).unwrap();
    assert!(received.verify(&other).is_err());
    let changed = signed.replace("RelayState=x%20y", "RelayState=x%20z");
    assert_ne!(changed, signed);
    let changed = Received::redirect(&changed).unwrap();
    assert!(changed.verify(&public).is_err());
    // Without signature, or half of one.
    let unsigned = Received::redirect(&query(&asked(false))).unwrap();
    assert!(unsigned.verify(&public).is_err());
    let half = signed.split_once("&Signature=").unwrap().0;
    assert!(Received::redirect(half).is_err());

    // In the document (HTTP-POST).
    for algorithm in [Algorithm::Es256, Algorithm::Rs256] {
        let key = match algorithm {
            Algorithm::Es256 => IssuerKey::p256(),
            _ => IssuerKey::rsa(),
        };
        let xml = saml::testing::sign(&asked(false), "_r1", &key, algorithm);
        post(&xml).verify(&key.public()).unwrap();
        assert!(post(&xml).verify(&other).is_err());
        let forced = xml.replace("Version=\"2.0\"", "Version=\"2.0\" ForceAuthn=\"true\"");
        assert!(post(&forced).verify(&key.public()).is_err());
    }
}

#[test]
fn a_request_is_bounded_once_inflated() {
    // 1 MiB of zeros in 1 KiB.
    let bomb = miniz_oxide::deflate::compress_to_vec(&vec![0; 1 << 20], 9);
    assert!(bomb.len() < 4096);
    let query = form::body(&[("SAMLRequest", &STANDARD.encode(bomb))]);
    assert_eq!(
        Received::redirect(&query).unwrap_err(),
        malformed("demande trop longue")
    );
}

fn signer() -> (AssertionSigner, Vec<u8>) {
    let (key, _) = SigningKey::generate().unwrap();
    let signer = AssertionSigner::from_p256(key).unwrap();
    let validity = Validity {
        not_before: NOW,
        not_after: NOW + 86_400,
    };
    let certificate = signer.certificate("Ostena", validity).unwrap();
    (signer, certificate)
}

const ANSWER: Answer<'_> = Answer {
    idp: IDP,
    sp: SP,
    acs_url: ACS,
    request: "_r1",
    id: "_p1",
    now: NOW,
};

fn rules(keys: &[PublicKey]) -> Rules<'_> {
    Rules {
        idp_entity_id: IDP,
        sp_entity_id: SP,
        acs_url: ACS,
        slo_url: "https://app.test/slo",
        keys,
        algorithms: &[Algorithm::Es256],
        skew_secs: 0,
        username_attribute: None,
        display_attribute: Some("name"),
        groups_attribute: Some("groups"),
    }
}

/// What Ostena asks of its own identity providers, it gives.
#[test]
fn the_response_passes_the_checks_of_an_application() {
    let (signer, certificate) = signer();
    let by = Signing {
        signer: &signer,
        certificate: &certificate,
    };
    let attributes = [
        ("groups".to_owned(), "a<b".to_owned()),
        ("name".to_owned(), "L'« été » & \"co\"".to_owned()),
        ("groups".to_owned(), "c".to_owned()),
    ];
    let who = Entering {
        id: "_a1",
        account: "admin&co",
        session_index: "s-1",
        authenticated_at: NOW - 30,
        ends_at: NOW + 3600,
        context: Context::PasswordProtected,
        attributes: &attributes,
    };
    let xml = assertion_response(&ANSWER, &who, by).unwrap();
    let keys = [signer.public().clone()];
    let rules = rules(&keys);
    let read = saml::validate_response(xml.as_bytes(), &rules, NOW).unwrap();
    assert_eq!(read.name_id, "admin&co");
    assert_eq!(read.groups, ["a<b", "c"]);
    assert_eq!(read.display_name.as_deref(), Some("L'« été » & \"co\""));
    assert_eq!(read.session_index.as_deref(), Some("s-1"));
    assert_eq!(read.in_response_to.as_deref(), Some("_r1"));
    assert_eq!(read.expires_at, NOW + ASSERTION_SECS);
    assert!(saml::validate_response(xml.as_bytes(), &rules, NOW + ASSERTION_SECS).is_err());
    // Both are signed, each on its own.
    let root = xml::parse(xml.as_bytes()).unwrap();
    let inner = root.only(ASSERTION_NS, "Assertion").unwrap();
    for element in [&root, inner] {
        assert_eq!(
            verify_enveloped(element, &keys, &[Algorithm::Es256]).unwrap(),
            Some(Algorithm::Es256)
        );
    }
    let forged = xml.replace("admin&amp;co", "root");
    assert!(saml::validate_response(forged.as_bytes(), &rules, NOW).is_err());
}

#[test]
fn a_refusal_is_signed_and_lets_nobody_in() {
    let (signer, certificate) = signer();
    let by = Signing {
        signer: &signer,
        certificate: &certificate,
    };
    let keys = [signer.public().clone()];
    for status in [
        Status::NoPassive,
        Status::InvalidNameIdPolicy,
        Status::NoAuthnContext,
        Status::RequestDenied,
    ] {
        let xml = status_response(&ANSWER, status, by).unwrap();
        let root = xml::parse(xml.as_bytes()).unwrap();
        assert!(
            verify_enveloped(&root, &keys, &[Algorithm::Es256])
                .unwrap()
                .is_some()
        );
        assert!(matches!(
            saml::validate_response(xml.as_bytes(), &rules(&keys), NOW),
            Err(SamlError::Status(_))
        ));
    }
}

#[test]
fn the_metadata_names_the_keys_and_the_address() {
    let xml = metadata(IDP, SSO, &[b"one", b"two"]);
    let root = xml::parse(xml.as_bytes()).unwrap();
    assert_eq!(root.attribute("entityID"), Some(IDP));
    let role = root.only(METADATA_NS, "IDPSSODescriptor").unwrap();
    assert_eq!(role.children_named(METADATA_NS, "KeyDescriptor").count(), 2);
    let places: Vec<_> = role
        .children_named(METADATA_NS, "SingleSignOnService")
        .map(|s| s.attribute("Location"))
        .collect();
    assert_eq!(places, [Some(SSO), Some(SSO)]);
}

proptest! {
    /// Whatever the values, the document is well formed and says them.
    #[test]
    fn any_value_is_written_as_it_is(account in "[^\\p{C}]{1,60}", value in "[^\\p{C}]{1,60}") {
        let (signer, certificate) = signer();
        let by = Signing { signer: &signer, certificate: &certificate };
        let attributes = [("groups".to_owned(), value.clone())];
        let who = Entering {
            id: "_a1", account: &account, session_index: "s", authenticated_at: NOW,
            ends_at: NOW + 60, context: Context::Unspecified, attributes: &attributes,
        };
        let xml = assertion_response(&ANSWER, &who, by).unwrap();
        let root = xml::parse(xml.as_bytes()).unwrap();
        let said = root.descendants().into_iter()
            .find(|e| e.is(ASSERTION_NS, "NameID")).and_then(Element::text);
        prop_assert_eq!(said, Some(account));
        let said = root.descendants().into_iter()
            .find(|e| e.is(ASSERTION_NS, "AttributeValue")).and_then(Element::text);
        prop_assert_eq!(said, Some(value));
    }

    #[test]
    fn a_request_never_panics(data in proptest::collection::vec(any::<u8>(), 0..400)) {
        crate::fuzz::saml_provider(&data);
    }
}
