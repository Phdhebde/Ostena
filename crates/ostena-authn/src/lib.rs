//! Identity assertions of the federated identity sources (ADR-0021):
//! parsing and checks, without network nor database.
//!
//! - [`jose`]: compact JWS and JWK sets (RFC 7515, RFC 7517), the
//!   algorithms of [`ostena_crypto::assertion`] only;
//! - [`oidc`]: the ID tokens and back-channel logout tokens of `OpenID`
//!   Connect, the token response, PKCE (RFC 7636);
//! - [`provider`]: the other side of `OpenID` Connect, for the applications
//!   that trust Ostena (ADR-0047);
//! - [`form`]: the URL encoding of the redirections and of the form bodies;
//! - [`xml`]: a minimal XML parser (no DTD, no entity but the five
//!   predefined ones) and exclusive canonicalization (exc-c14n);
//! - [`saml`]: the responses, assertions and logout messages of SAML 2.0,
//!   with their enveloped XML signature;
//! - [`cbor`]: a minimal CBOR decoder (definite lengths, no tag, no float);
//! - [`webauthn`]: the registrations and assertions of WebAuthn, with their
//!   COSE keys.
//!
//! Every parser here reads data from the network: bounded, strict (a
//! duplicated JSON member is refused), and fuzzed (`fuzz/fuzz_targets/`).
//! The crate depends neither on the database nor on the API (CLAUDE.md:
//! protocol crates are testable and fuzzable alone).

#![forbid(unsafe_code)]

pub mod cbor;
pub mod form;
pub mod jose;
mod json;
pub mod oidc;
pub mod provider;
pub mod saml;
pub mod webauthn;
pub mod xml;

/// Entry points of the fuzz targets (`fuzz/fuzz_targets/`), also replayed
/// on the corpora by the tests.
pub mod fuzz {
    use crate::{Algorithm, cbor, form, jose, oidc, provider, saml, webauthn, xml};

    /// A compact JWS: parsed, then checked as an ID token and as a logout
    /// token against an empty key set; and as a form body.
    pub fn jws(data: &[u8]) {
        let Ok(text) = std::str::from_utf8(data) else {
            return;
        };
        let _ = form::parse(text, 64 * 1024);
        let Ok(jws) = jose::Jws::parse(text) else {
            return;
        };
        let keys = jose::JwkSet::default();
        let _ = jws.verify(&keys, &Algorithm::ALL);
        let rules = oidc::Rules {
            issuer: "https://idp.test",
            client_id: "ostena",
            algorithms: &Algorithm::ALL,
            skew_secs: 60,
            max_age_secs: Some(300),
            username_claim: "preferred_username",
            groups_claim: Some("groups"),
        };
        let _ = oidc::validate_id_token(text, &keys, &rules, "nonce", 1_800_000_000);
        let _ = oidc::validate_logout_token(text, &keys, &rules, 1_800_000_000);
    }

    /// A JWK set document, and a token response.
    pub fn jwks(data: &[u8]) {
        let _ = jose::JwkSet::parse(data);
        let _ = oidc::id_token_of_response(data);
        let _ = oidc::token_error(data);
    }

    /// What an application sends to its provider: an authorization request,
    /// a token request with its first line as `Authorization`, and a client
    /// assertion.
    pub fn provider(data: &[u8]) {
        const POINT: [u8; 65] = [
            0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63,
            0xa4, 0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39,
            0x45, 0xd8, 0x98, 0xc2, 0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e,
            0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e,
            0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
        ];
        let Ok(text) = std::str::from_utf8(data) else {
            return;
        };
        if let Ok(head) = provider::Head::parse(text) {
            let _ = head.state();
            for pkce in [false, true] {
                let _ = head.request(pkce);
            }
        }
        let (header, body) = match text.split_once('\n') {
            Some((header, body)) => (Some(header), body),
            None => (None, text),
        };
        if let Ok(request) = provider::TokenRequest::parse(body, header) {
            let _ = provider::verifier_fits(None, request.verifier.as_deref());
        }
        let key = ostena_crypto::assertion::PublicKey::P256(POINT);
        let _ = provider::check_client_assertion(text, &key, "app", &["https://b"], 1_800_000_000);
    }

    /// A SAML message: parsed and canonicalized, checked as a response
    /// and as a logout request (the digests are computed, no key is
    /// trusted); and as a base64 form field.
    pub fn saml(data: &[u8]) {
        if let Ok(text) = std::str::from_utf8(data) {
            let _ = saml::decode_field(text);
            let _ = saml::parse_instant(text);
        }
        if let Ok(root) = xml::parse(data) {
            let _ = xml::canonicalize(&root, root.elements().next(), &["#default", "saml"]);
        }
        let rules = saml::Rules {
            idp_entity_id: "https://idp.test/saml",
            sp_entity_id: "https://core.test/api/v1/sso/saml/metadata",
            acs_url: "https://core.test/api/v1/sso/saml/acs",
            slo_url: "https://core.test/api/v1/sso/saml/slo",
            keys: &[],
            algorithms: &[Algorithm::Es256, Algorithm::Rs256],
            skew_secs: 60,
            username_attribute: Some("uid"),
            display_attribute: Some("displayName"),
            groups_attribute: Some("groups"),
        };
        let _ = saml::validate_response(data, &rules, 1_800_000_000);
        let _ = saml::validate_logout_request(data, &rules, 1_800_000_000);
        let _ = saml::peek(data);
    }

    /// WebAuthn data, the first byte picking how the rest is read: a CBOR
    /// item read as a COSE key (0), an attestation object (1), or a
    /// signature length (2 bytes), a signature and authenticator data, checked as an
    /// assertion against a fixed key (2).
    pub fn webauthn(data: &[u8]) {
        const ES256_KEY: [u8; 77] = [
            0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20, 0x6b, 0x17, 0xd1, 0xf2,
            0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2, 0x77, 0x03,
            0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
            0x22, 0x58, 0x20, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb,
            0x4a, 0x7c, 0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb,
            0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
        ];
        let rp = webauthn::RelyingParty {
            id: "bastion.test",
            origin: "https://bastion.test",
            algorithms: &[Algorithm::Es256, Algorithm::Rs256],
        };
        let challenge = [7u8; 32];
        let client = br#"{"type":"webauthn.get","challenge":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc","origin":"https://bastion.test"}"#;
        let Some((first, rest)) = data.split_first() else {
            return;
        };
        match first % 3 {
            0 => {
                if let Ok(value) = cbor::parse(rest) {
                    let _ = webauthn::cose_key(&value, rp.algorithms);
                }
            }
            1 => {
                let create = br#"{"type":"webauthn.create","challenge":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc","origin":"https://bastion.test"}"#;
                let _ = webauthn::verify_registration(create, rest, &challenge, &rp);
            }
            _ => {
                let stored = webauthn::Stored {
                    public_key: &ES256_KEY,
                    algorithm: Algorithm::Es256,
                    sign_count: 0,
                };
                // A length (2 bytes), the signature, then the authenticator
                // data.
                let Some((len, rest)) = rest.split_first_chunk::<2>() else {
                    return;
                };
                let len = usize::from(u16::from_be_bytes(*len));
                let Some((signature, auth)) = rest.split_at_checked(len) else {
                    return;
                };
                let _ =
                    webauthn::verify_assertion(client, auth, signature, &challenge, &rp, &stored);
            }
        }
    }
}

pub use ostena_crypto::assertion::Algorithm;
