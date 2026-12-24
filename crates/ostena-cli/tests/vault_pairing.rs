//! The core and an agent paired with the vault (ADR-0038, sections 3 and
//! 4), with the real binary in the three roles (`vault_site`).

#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers outside #[test] functions"
)]

mod vault_site;

use std::time::{Duration, Instant};

use ostena_core::testing::block_on;
use vault_site::{
    Extra, GROUP, Site, WAIT, enrol_with_the_core, open_the_vault, tcp_port, unseal,
    verified_chain, word_after,
};

/// The core pairs, an administrator of the vault reads the fingerprint and
/// validates it. Returns the identifier of the core and the spent token.
fn pair_the_core(site: &Site) -> (String, String) {
    let pair = ["core", "vault", "pair", "--stdin"];
    // Refused before the vault is asked: not a token.
    site.refused(&pair, "ostena-vault-pair-v1.nothing", "VLT-E011");
    let token = site.token(None);
    let printed = site.ok(&pair, &token);
    let id = word_after(&printed, "ostena vault peer confirm ");
    let fingerprint = word_after(&printed, "--fingerprint ");
    // Already paired: the token would be spent for nothing.
    site.refused(&pair, &token, "VLT-E030");

    assert!(
        site.ok(&["core", "vault", "status"], "")
            .contains("à valider sur le coffre")
    );
    assert_eq!(site.peers("core")[0]["state"], "unconfirmed");
    let wrong = "0".repeat(64);
    let confirm = ["vault", "peer", "confirm", &id, "--fingerprint"];
    site.refused(&[&confirm[..], &[&wrong]].concat(), "", "VLT-E021");
    site.ok(&[&confirm[..], &[&fingerprint]].concat(), "");
    let status = site.ok(&["core", "vault", "status"], "");
    assert!(status.contains(&format!("{id}, validé")), "{status}");
    assert!(!status.contains("en a d'autres"), "{status}");
    assert_eq!(site.peers("core")[0]["state"], "active");
    (id, token)
}

/// The agent enrols with the vault; returns its spent token.
fn enrol_with_the_vault(site: &Site, agent: &str) -> String {
    let enroll = ["agent", "vault-enroll", "--stdin"];
    // Made for another agent: refused.
    let other = site.token(Some("99999999-9999-4999-8999-999999999999"));
    site.refused(&enroll, &other, "VLT-E011");
    let token = site.token(Some(agent));
    let printed = site.ok(&enroll, &token);
    let envelope = word_after(&printed, "clé d'enveloppe : ");
    let peers = site.peers("agent");
    let peer = peers.iter().find(|p| p["id"] == agent).unwrap();
    assert_eq!(peer["state"], "active");
    assert_eq!(peer["group"], GROUP);
    // The vault holds the key the agent printed, not one from the core.
    assert_eq!(peer["envelope_sha256"], envelope.as_str());
    site.refused(&enroll, &token, "existe déjà");
    // The spent token, with the identity set aside: refused by the vault.
    site.refused(
        &["agent", "vault-enroll", "--stdin", "--replace"],
        &token,
        "VLT-E011",
    );
    token
}

#[test]
fn a_core_and_an_agent_are_paired_with_the_vault_then_cut_off() {
    let name = "a_core_and_an_agent_are_paired_with_the_vault_then_cut_off";
    let Some(core_db) = block_on(ostena_core::testing::TestDb::create(name)) else {
        return;
    };
    let vault_db = block_on(ostena_vault::testing::TestDb::create(name)).unwrap();
    let site = Site::new("pairing");
    let port = tcp_port();
    site.vault_config(&vault_db, port);
    let vault = site.start_the_vault();
    let shares = open_the_vault(&site);
    let status = site.vault_status().unwrap();
    let authority = status["authority"].as_str().unwrap();
    let link = |fingerprint: &str| {
        format!("address = \"127.0.0.1:{port}\"\nauthority_fingerprint = \"{fingerprint}\"\n")
    };
    site.bastion_config(&core_db, &link(authority), &Extra::default());
    site.ok(&["core", "migrate"], "");
    let core = site.start("core");
    core.wait_for("core.started");

    let (core_id, core_token) = pair_the_core(&site);
    let agent_id = enrol_with_the_core(&site, &core);
    let agent_token = enrol_with_the_vault(&site, &agent_id);

    // Another authority behind the address: nothing is said to it.
    let config = site.dir.join("agent/ostena.toml");
    let good = std::fs::read_to_string(&config).unwrap();
    std::fs::write(&config, good.replace(authority, &"0a".repeat(32))).unwrap();
    let token = site.token(Some(&agent_id));
    let again = ["agent", "vault-enroll", "--stdin", "--replace"];
    site.refused(&again, &token, "VLT-E012");
    std::fs::write(&config, good).unwrap();

    // Sealed: nobody is served, and the tokens are gone with the seal.
    site.ok(&["vault", "seal"], "");
    site.refused(&["core", "vault", "status"], "", "VLT-E001");
    site.refused(&again, &token, "VLT-E001");
    unseal(&site, &shares);
    site.ok(&["core", "vault", "status"], "");

    // Revoked on the core, the agent is revoked on the vault by the core.
    site.ok(&["core", "agent", "revoke", &agent_id], "");
    let start = Instant::now();
    while site
        .peers("agent")
        .iter()
        .any(|p| p["id"] == agent_id.as_str() && p["state"] != "revoked")
    {
        assert!(start.elapsed() < 4 * WAIT, "{}", core.seen());
        std::thread::sleep(Duration::from_millis(500));
    }
    site.ok(&["vault", "peer", "revoke", &core_id], "");
    site.refused(&["core", "vault", "status"], "", "VLT-E002");

    let public = site.path("vault/vault.pub");
    std::fs::write(&public, site.ok(&["vault", "audit", "public-key"], "")).unwrap();
    let journal = verified_chain(&site, "vault", &public);
    for class in [
        "vault.authority_created",
        "vault.server_certified",
        "vault.peer_invited",
        "vault.peer_enrolled",
        "vault.peer_confirmed",
        "vault.peer_refused",
        "vault.peer_revoked",
    ] {
        assert!(journal.contains(class), "{class}");
    }
    let chain = verified_chain(&site, "core", &site.path("core/audit.pub"));
    assert!(chain.contains("core.vault_paired"));
    for text in [&vault.seen(), &core.seen(), &journal, &chain] {
        for token in [&core_token, &agent_token, &token] {
            let secret = token.rsplit('.').next().unwrap();
            assert!(!text.contains(secret), "a token in a log");
        }
    }
    drop((vault, core, site));
    block_on(vault_db.drop_database());
    block_on(core_db.drop_database());
}
