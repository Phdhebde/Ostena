//! A token issued by a real KDC (MIT Kerberos with RFC 8009 or AES-SHA1
//! keys, or the domain controller of the laboratory), accepted with the keytab
//! that KDC exported. Opt-in: the test runs when `OSTENA_TEST_KRB_KEYTAB`
//! (keytab file), `OSTENA_TEST_KRB_TOKEN` (file holding the base64 of the
//! `Negotiate` token, as `curl --negotiate` sends it),
//! `OSTENA_TEST_KRB_SERVICE` (`HTTP/host@REALM`) and
//! `OSTENA_TEST_KRB_CLIENT` (expected `name@REALM`) are set. The token must
//! be fresh (within the 5 minute skew). Procedure: `docs/exploitation/kerberos.md`.

use base64::Engine;
use ostena_common::secret::SecretBytes;
use ostena_kerberos::{Acceptor, AcceptorConfig, Keytab, accept};

#[test]
fn a_token_of_a_real_kdc_is_accepted() {
    let vars = [
        "OSTENA_TEST_KRB_KEYTAB",
        "OSTENA_TEST_KRB_TOKEN",
        "OSTENA_TEST_KRB_SERVICE",
        "OSTENA_TEST_KRB_CLIENT",
    ]
    .map(std::env::var);
    let [Ok(keytab), Ok(token), Ok(service), Ok(client)] = vars else {
        eprintln!("real KDC test skipped (OSTENA_TEST_KRB_* not set)");
        return;
    };
    let (principal, realm) = service.split_once('@').unwrap();
    let (client, client_realm) = client.split_once('@').unwrap();
    let keytab = Keytab::parse(&SecretBytes::from(std::fs::read(keytab).unwrap())).unwrap();
    let acceptor = Acceptor::new(
        AcceptorConfig {
            realm: realm.into(),
            service: principal.split('/').map(str::to_owned).collect(),
            client_realms: vec![client_realm.into()],
            max_skew_secs: 300,
            require_sha2: false,
        },
        keytab,
    )
    .unwrap();
    let text = std::fs::read_to_string(token).unwrap();
    let token = base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let (_, accepted) = accept(&[acceptor], &token, now).unwrap();
    assert_eq!(accepted.client, client);
    assert_eq!(accepted.client_realm, client_realm);
    assert!(accepted.response.is_some());
}
