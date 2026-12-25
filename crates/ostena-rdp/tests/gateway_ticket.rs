//! The ticket of the agent for an RD Gateway of the customer (ADR-0049,
//! section 2), from a real KDC: `tests/kerberos/gateway-ticket.sh` starts
//! one, runs this test, then gives the header to an independent acceptor.

use ostena_common::secret::SecretString;
use ostena_rdp::credssp::Kdcs;
use ostena_rdp::upstream::{GatewayAccount, kerberos_authorization};

mod support;

#[tokio::test]
#[ignore = "needs a KDC: tests/kerberos/gateway-ticket.sh"]
async fn writes_the_authorization_for_the_gateway() {
    let env = |name: &str| std::env::var(name).unwrap();
    let kdc = support::loopback(env("OSTENA_TEST_KDC_PORT").parse().unwrap()).await;
    let kdcs = Kdcs {
        realm: "CORP.EXAMPLE.TEST".into(),
        servers: vec![("kdc.corp.example.test".into(), kdc)],
    };
    let account = GatewayAccount {
        username: "agent@corp.example.test",
        password: SecretString::from(env("OSTENA_TEST_PASSWORD")),
        workstation: "OSTENA",
    };
    let value = kerberos_authorization(
        account,
        "rdgw.corp.example.test",
        &kdcs,
        env("OSTENA_TEST_BINDING").as_bytes(),
    )
    .await
    .unwrap();
    // SECRET-EXPOSURE: a ticket of a KDC that lives as long as the test.
    #[expect(clippy::disallowed_methods)]
    std::fs::write(env("OSTENA_TEST_HEADER"), value.expose_secret()).unwrap();
}
