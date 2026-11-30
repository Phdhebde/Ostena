//! Identity assertions of the federated identity sources (ADR-0021):
//! parsing and checks, without network nor database.
//!
//! - [`jose`]: compact JWS and JWK sets (RFC 7515, RFC 7517), the
//!   algorithms of [`ostena_crypto::assertion`] only;
//! - [`oidc`]: the ID tokens and back-channel logout tokens of `OpenID`
//!   Connect, the token response, PKCE (RFC 7636);
//! - [`form`]: the URL encoding of the redirections and of the form bodies;
//! - [`xml`]: a minimal XML parser (no DTD, no entity but the five
//!   predefined ones) and exclusive canonicalization (exc-c14n);
//! - [`saml`]: the responses, assertions and logout messages of SAML 2.0,
//!   with their enveloped XML signature.
//!
//! Every parser here reads data from the network: bounded, strict (a
//! duplicated JSON member is refused), and fuzzed (`fuzz/fuzz_targets/`).
//! The crate depends neither on the database nor on the API (CLAUDE.md:
//! protocol crates are testable and fuzzable alone).

#![forbid(unsafe_code)]

pub mod form;
pub mod jose;
mod json;
pub mod oidc;
pub mod saml;
pub mod xml;

/// Entry points of the fuzz targets (`fuzz/fuzz_targets/`), also replayed
/// on the corpora by the tests.
pub mod fuzz {
    use crate::{form, jose, oidc, saml, xml};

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
        let _ = jws.verify(&keys, &crate::Algorithm::ALL);
        let rules = oidc::Rules {
            issuer: "https://idp.test",
            client_id: "ostena",
            algorithms: &crate::Algorithm::ALL,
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
            keys: &[],
            algorithms: &[crate::Algorithm::Es256, crate::Algorithm::Rs256],
            skew_secs: 60,
            username_attribute: Some("uid"),
            display_attribute: Some("displayName"),
            groups_attribute: Some("groups"),
        };
        let _ = saml::validate_response(data, &rules, 1_800_000_000);
        let _ = saml::validate_logout_request(data, &rules, 1_800_000_000);
        let _ = saml::peek(data);
    }
}

pub use ostena_crypto::assertion::Algorithm;
