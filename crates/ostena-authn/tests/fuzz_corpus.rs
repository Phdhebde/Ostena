//! Replays the cargo-fuzz corpora (`fuzz/corpus/oidc_*`, `saml_xml`,
//! `webauthn_cbor`) on the stable
//! toolchain: every seed goes through the fuzzing entry point, and the
//! seeds of real documents must parse.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers outside #[test] functions"
)]

use std::path::PathBuf;

fn corpus(name: &str) -> Vec<(String, Vec<u8>)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/corpus")
        .join(name);
    std::fs::read_dir(dir)
        .expect("corpus directory must exist")
        .map(|e| {
            let path = e.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            (name, std::fs::read(&path).unwrap())
        })
        .collect()
}

#[test]
fn replay_oidc_jws_corpus() {
    let seeds = corpus("oidc_jws");
    assert!(seeds.len() >= 4);
    for (name, data) in seeds {
        ostena_authn::fuzz::jws(&data);
        if name.contains("token") {
            let text = std::str::from_utf8(&data).unwrap();
            assert!(ostena_authn::jose::Jws::parse(text).is_ok(), "{name}");
        }
    }
}

#[test]
fn replay_oidc_jwks_corpus() {
    let seeds = corpus("oidc_jwks");
    assert!(seeds.len() >= 2);
    for (name, data) in seeds {
        ostena_authn::fuzz::jwks(&data);
        if name == "seed-jwks" {
            assert_eq!(
                ostena_authn::jose::JwkSet::parse(&data)
                    .unwrap()
                    .keys()
                    .len(),
                2
            );
        }
        if name == "seed-token-response" {
            assert!(ostena_authn::oidc::id_token_of_response(&data).is_ok());
        }
    }
}

#[test]
fn replay_saml_xml_corpus() {
    use ostena_authn::saml::{self, SamlError};
    let seeds = corpus("saml_xml");
    assert!(seeds.len() >= 4);
    let rules = saml::Rules {
        idp_entity_id: "https://idp.test/saml",
        sp_entity_id: "https://core.test/api/v1/sso/saml/metadata",
        acs_url: "https://core.test/api/v1/sso/saml/acs",
        slo_url: "https://core.test/api/v1/sso/saml/slo",
        keys: &[],
        algorithms: &[
            ostena_authn::Algorithm::Es256,
            ostena_authn::Algorithm::Rs256,
        ],
        skew_secs: 60,
        username_attribute: None,
        display_attribute: None,
        groups_attribute: None,
    };
    for (name, data) in seeds {
        ostena_authn::fuzz::saml(&data);
        if name.starts_with("seed-") {
            assert!(ostena_authn::xml::parse(&data).is_ok(), "{name}");
        }
        // The signed seeds go through every structural check and the
        // digest: only the key, unknown here, is missing.
        let unknown_key = Some(SamlError::Signature("signature invalide ou clé inconnue"));
        if name.starts_with("seed-response") {
            let refused = saml::validate_response(&data, &rules, 1_800_000_000).err();
            assert_eq!(refused, unknown_key, "{name}");
        }
        if name == "seed-logout-request" {
            let refused = saml::validate_logout_request(&data, &rules, 1_800_000_000).err();
            assert_eq!(refused, unknown_key, "{name}");
        }
    }
}

#[test]
fn replay_webauthn_cbor_corpus() {
    let seeds = corpus("webauthn_cbor");
    assert!(seeds.len() >= 6);
    for (name, data) in seeds {
        ostena_authn::fuzz::webauthn(&data);
        // The seeds of real structures decode.
        if name.starts_with("seed-cose") || name.starts_with("seed-attestation") {
            assert!(ostena_authn::cbor::parse(&data[1..]).is_ok(), "{name}");
        }
    }
}

#[test]
fn replay_oidc_provider_corpus() {
    use ostena_authn::provider::{Head, TokenRequest};

    let seeds = corpus("oidc_provider");
    assert!(seeds.len() >= 4);
    for (name, data) in seeds {
        ostena_authn::fuzz::provider(&data);
        let text = std::str::from_utf8(&data).unwrap();
        match name.as_str() {
            "authorize" => assert!(Head::parse(text).unwrap().request(true).is_ok()),
            "token_basic" => {
                let (header, body) = text.split_once('\n').unwrap();
                assert!(TokenRequest::parse(body, Some(header)).is_ok());
            }
            "token_jwt" => assert_eq!(TokenRequest::parse(text, None).unwrap().client_id, "app"),
            _ => {}
        }
    }
}

#[test]
fn replay_saml_provider_corpus() {
    use ostena_authn::saml_provider::Received;

    let seeds = corpus("saml_provider");
    assert!(seeds.len() >= 4);
    for (name, data) in seeds {
        ostena_authn::fuzz::saml_provider(&data);
        let text = std::str::from_utf8(&data).unwrap();
        let received = match name.as_str() {
            "redirect" | "redirect_signed" => Received::redirect(text),
            "post" => Received::post(text),
            _ => continue,
        };
        let request = received
            .unwrap()
            .request("https://b/sso", "https://a/acs", 1_800_000_000);
        assert_eq!(request.unwrap().id, "_a1", "{name}");
    }
}
