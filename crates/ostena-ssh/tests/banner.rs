//! The information notice pushed by the core is sent by the agent SSH
//! server as its authentication banner (`SSH_MSG_USERAUTH_BANNER`, RFC 4252
//! section 5.4), before any authentication, with CRLF line endings, the
//! last line included.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers outside #[test] functions"
)]

mod common;

use std::sync::{Arc, Mutex};

use ostena_ssh::config;
use ostena_ssh::precheck::Role;
use ostena_ssh::precheck::stream::Prechecked;
use russh::keys::PublicKeyOrCertificate;
use tokio::net::TcpStream;

/// A client that records the banner; the server key is not what is tested.
struct BannerClient(Arc<Mutex<Option<String>>>);

#[allow(
    clippy::unused_async_trait_impl,
    reason = "the SSH handler methods are async by trait"
)]
impl russh::client::Handler for BannerClient {
    type Error = russh::Error;

    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }

    async fn auth_banner(
        &mut self,
        banner: &str,
        _: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        *self.0.lock().unwrap() = Some(banner.to_owned());
        Ok(())
    }
}

/// The banner received by a client that tries to authenticate, without a
/// certificate (refused).
async fn banner_of(banner: Option<&str>) -> Option<String> {
    let host = ostena_ssh::keys::generate("host").unwrap();
    let agent_key = ostena_ssh::keys::generate("agent").unwrap();
    let agent = common::agent_with_banner(
        ostena_ssh::keys::load(&host.private).unwrap(),
        ostena_ssh::keys::load(&agent_key.private).unwrap(),
        ostena_ssh::server::ServerSettings::default(),
        banner,
    )
    .await;
    let seen = Arc::new(Mutex::new(None));
    let tcp = TcpStream::connect(agent.addr).await.unwrap();
    let stream = Prechecked::new(tcp, Role::Client, "banner", common::TIMEOUT);
    let mut handle =
        russh::client::connect_stream(config::client(), stream, BannerClient(seen.clone()))
            .await
            .unwrap();
    let auth = handle.authenticate_none("alice").await.unwrap();
    assert!(!auth.success());
    seen.lock().unwrap().take()
}

#[test]
fn the_notice_is_sent_before_the_authentication() {
    let runtime = common::runtime();
    runtime.block_on(async {
        assert_eq!(
            banner_of(Some("Mention\nd'information\n\nNotice")).await,
            Some("Mention\r\nd'information\r\n\r\nNotice\r\n".to_owned())
        );
        // Already ended: not doubled.
        assert_eq!(
            banner_of(Some("Notice\n")).await,
            Some("Notice\r\n".to_owned())
        );
        assert_eq!(banner_of(None).await, None);
    });
}
