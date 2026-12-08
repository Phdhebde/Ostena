use base64::Engine as _;
use ostena_crypto::pki::testing::TestPki;
use ostena_crypto::rdp_file::{Algorithm, Publisher};
use proptest::prelude::*;

use super::*;

const DIRECT: Mode<'static> = Mode::Direct {
    host: "gw.corp.example",
    port: 3389,
};

const GATEWAY: Mode<'static> = Mode::Gateway {
    host: "gw.corp.example",
    port: 443,
};

const GRANT: &str = "AAAAgrantinitstextform";

fn signed() -> RdpFiles {
    let pki = TestPki::new("files").unwrap();
    let (chain, key) = pki.rdp_publisher().unwrap();
    RdpFiles {
        publisher: Some(Publisher::from_pem(chain.as_bytes(), &key, Algorithm::EcdsaP256).unwrap()),
        ttl_secs: 60,
        direct_port: 3389,
        gateway_port: None,
    }
}

fn unsigned() -> RdpFiles {
    RdpFiles {
        publisher: None,
        ttl_secs: 60,
        direct_port: 3389,
        gateway_port: None,
    }
}

fn value<'a>(file: &'a str, name: &str) -> Option<&'a str> {
    file.split("\r\n")
        .find_map(|l| l.strip_prefix(name).and_then(|r| r.strip_prefix(':')))
}

#[test]
fn a_direct_file_names_the_account_and_the_door_without_secret() {
    let file = file(
        &unsigned(),
        r"CORP\adm",
        "win-01",
        Rights::NONE,
        DIRECT,
        GRANT,
    )
    .unwrap();
    assert!(file.ends_with("\r\n"));
    assert_eq!(value(&file, "full address"), Some("s:gw.corp.example:3389"));
    assert_eq!(value(&file, "username"), Some(r"s:CORP\adm#win-01"));
    assert_eq!(value(&file, "enablecredsspsupport"), Some("i:1"));
    assert_eq!(value(&file, "authentication level"), Some("i:1"));
    assert_eq!(value(&file, "redirectclipboard"), Some("i:0"));
    assert_eq!(value(&file, "drivestoredirect"), Some("s:"));
    assert_eq!(value(&file, "redirectprinters"), Some("i:0"));
    assert_eq!(value(&file, "autoreconnection enabled"), Some("i:0"));
    assert!(value(&file, "signature").is_none());
    assert!(!file.contains("password"));
}

#[test]
fn redirections_follow_the_functions_of_the_grant() {
    let rights = Rights::CLIPBOARD_FROM_TARGET.with(Rights::DRIVE_REDIRECTION);
    let file = file(&unsigned(), "adm", "win-01", rights, DIRECT, GRANT).unwrap();
    assert_eq!(value(&file, "redirectclipboard"), Some("i:1"));
    assert_eq!(value(&file, "drivestoredirect"), Some("s:*"));
    // Never the printers or the audio, whatever the bits.
    let all = Rights::from_bits(0x7f).unwrap();
    let file = super::file(&unsigned(), "adm", "win-01", all, DIRECT, GRANT).unwrap();
    assert_eq!(value(&file, "redirectprinters"), Some("i:0"));
    assert_eq!(value(&file, "audiomode"), Some("i:2"));
}

#[test]
fn a_signed_file_scopes_every_property() {
    let file = file(&signed(), "adm", "win-01", Rights::NONE, DIRECT, GRANT).unwrap();
    let lines: Vec<&str> = file.trim_end().split("\r\n").collect();
    let scope = value(&file, "signscope")
        .unwrap()
        .strip_prefix("s:")
        .unwrap();
    // Every property but the two of the signature is in the scope.
    assert_eq!(scope.split(',').count(), lines.len() - 2);
    assert!(scope.starts_with("Full Address,Username,"));
    let signature = value(&file, "signature")
        .unwrap()
        .strip_prefix("s:")
        .unwrap();
    let blob = base64::engine::general_purpose::STANDARD
        .decode(signature)
        .unwrap();
    assert_eq!(&blob[..8], &[1, 0, 1, 0, 1, 0, 0, 0]);
    assert_eq!(lines[lines.len() - 1], format!("signature:s:{signature}"));
}

#[test]
fn a_control_character_in_a_value_is_refused() {
    assert!(
        file(
            &unsigned(),
            "adm\r\nalternate shell:s:x",
            "win-01",
            Rights::NONE,
            DIRECT,
            GRANT
        )
        .is_err()
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Any account without control character gives a file of one line per
    /// property, whose `username` is `account#resource`.
    #[test]
    fn prop_one_line_per_property(account in "[ -~]{1,64}", resource in "[a-z0-9][a-z0-9.-]{0,20}") {
        let file = file(&unsigned(), &account, &resource, Rights::NONE, DIRECT, GRANT).unwrap();
        let expected = format!("s:{account}#{resource}");
        prop_assert_eq!(value(&file, "username"), Some(expected.as_str()));
        prop_assert!(file.split("\r\n").all(|l| !l.contains('\n') && !l.contains('\r')));
    }
}

#[test]
fn a_direct_file_never_carries_the_grant() {
    let file = file(&signed(), "adm", "win-01", Rights::NONE, DIRECT, GRANT).unwrap();
    assert!(!file.contains(GRANT));
    assert!(!file.contains("gatewayaccesstoken"));
    assert_eq!(value(&file, "gatewayusagemethod"), Some("i:0"));
}

#[test]
fn a_gateway_file_carries_the_grant_as_cookie() {
    let file = file(
        &signed(),
        r"CORP\adm",
        "win-01",
        Rights::NONE,
        GATEWAY,
        GRANT,
    )
    .unwrap();
    assert_eq!(value(&file, "full address"), Some("s:gw.corp.example"));
    assert_eq!(
        value(&file, "gatewayhostname"),
        Some("s:gw.corp.example:443")
    );
    assert_eq!(value(&file, "gatewayusagemethod"), Some("i:1"));
    assert_eq!(value(&file, "gatewayprofileusagemethod"), Some("i:1"));
    assert_eq!(value(&file, "gatewaycredentialssource"), Some("i:5"));
    assert_eq!(
        value(&file, "gatewayaccesstoken"),
        Some(format!("s:{GRANT}").as_str())
    );
    // TLS alone inside: nothing to type, no account#resource.
    assert_eq!(value(&file, "enablecredsspsupport"), Some("i:0"));
    assert_eq!(value(&file, "prompt for credentials"), Some("i:0"));
    assert!(value(&file, "username").is_none());
    let scope = value(&file, "signscope").unwrap();
    assert!(scope.contains("GatewayHostname,") && scope.contains("GatewayAccessToken,"));
    assert_eq!(GATEWAY.as_str(), "gateway");
}

#[test]
fn the_settings_choose_the_door() {
    let mut files = unsigned();
    assert_eq!(
        files.mode("gw"),
        Mode::Direct {
            host: "gw",
            port: 3389
        }
    );
    assert!(files.direct());
    files.gateway_port = Some(8443);
    assert_eq!(
        files.mode("gw"),
        Mode::Gateway {
            host: "gw",
            port: 8443
        }
    );
    assert!(!files.direct());
}
