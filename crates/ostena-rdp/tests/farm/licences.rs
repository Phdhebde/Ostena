//! The RDS licence of a farm (ADR-0042, section 8): kept, presented at the
//! next connection, replaced, dropped when refused. The licence server is a
//! simulation: nothing here proves what a Windows one answers.

use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::atomic::AtomicU32;

use ostena_rdp::license::{LicenseFiles, StoredLicense};
use support::licensing::{LicenseServer, Presented};

use super::*;

const ONE: &[u8] = b"LICENCE-ONE";
const TWO: &[u8] = b"LICENCE-TWO";

/// The state directory of an agent.
struct State(PathBuf);

impl State {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        Self(std::env::temp_dir().join(format!(
            "ostena-rdp-farm-license-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )))
    }

    /// Opened again at each use, as after a restart of the agent.
    fn files(&self, setup: &Setup) -> Arc<LicenseFiles> {
        Arc::new(LicenseFiles::new(
            self.0.clone(),
            HmacKey::new(&setup.key).unwrap(),
        ))
    }

    /// Waits for the kept licence to be `expected`: the files are written
    /// aside.
    async fn becomes(&self, setup: &Setup, expected: Option<&[u8]>) {
        let expected = expected.map(stored);
        for _ in 0..200 {
            if self.files(setup).load(BROKER) == expected {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(self.files(setup).load(BROKER), expected);
    }
}

impl Drop for State {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The licence the simulated server issues with `blob`.
fn stored(blob: &[u8]) -> StoredLicense {
    StoredLicense::from_issued(&ironrdp_pdu::rdp::server_license::LicenseInformation {
        version: 0x000a_0000,
        scope: "microsoft.com".into(),
        company_name: "Microsoft Corporation".into(),
        product_id: "A02".into(),
        license_info: blob.to_vec(),
    })
    .unwrap()
}

fn licensing(presented: Presented, issues: Option<&'static [u8]>) -> Options {
    Options {
        licensing: Some(LicenseServer { presented, issues }),
        ..serving(Script::WaitClient)
    }
}

/// One session, through `setup`, closed at once: its report. What it does
/// to the files, aside, is over on return: two instances on one directory
/// do not wait for each other.
async fn session(
    setup: &Setup,
    state: &State,
    farm: Option<Farm>,
) -> Result<ostena_rdp::connect::ConnectReport, RdpError> {
    let files = state.files(setup);
    let driver = setup.driver().with_license_files(files.clone());
    let connection = setup.connect_by(driver, farm, None).await?;
    let report = connection.report().clone();
    connection.close().await;
    for _ in 0..500 {
        if Arc::strong_count(&files) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(Arc::strong_count(&files), 1, "files still in use");
    Ok(report)
}

/// The licence each connection showed.
fn shown(seen: &[Seen]) -> Vec<Option<&[u8]>> {
    let asked = seen.iter().map(|s| s.license.as_ref().unwrap());
    asked.map(|a| a.license.as_deref()).collect()
}

/// Issued by a host of the farm, presented to another one by the next
/// session, by the same device; kept while it is valid.
#[tokio::test]
async fn the_licence_of_a_host_serves_the_whole_farm() {
    let setup = Setup::new(
        vec![redirecting(vec![to(A, 0)]), redirecting(vec![to(B, 0)])],
        vec![licensing(Presented::Accept, Some(ONE))],
        vec![licensing(Presented::Accept, Some(TWO))],
    );
    let state = State::new();
    let farm = Some(setup.farm(&[A, B]));
    let first = session(&setup, &state, farm.clone()).await.unwrap();
    assert!(first.license_issued && !first.license_presented);
    state.becomes(&setup, Some(ONE)).await;
    let second = session(&setup, &state, farm).await.unwrap();
    assert!(second.license_presented && !second.license_issued);
    assert_eq!(second.redirected_to, [B]);
    state.becomes(&setup, Some(ONE)).await;
    let [_, a, b] = setup.join();
    assert_eq!(shown(&a), [None]);
    assert_eq!(shown(&b), [Some(ONE)]);
    let device = |s: &Seen| s.license.as_ref().unwrap().hardware_id.clone();
    assert_eq!(device(&a[0]), device(&b[0]));
    assert_eq!(a[0].client_name, b[0].client_name);
}

/// Issued by the point of entry before its redirection: presented to the
/// member in the same session.
#[tokio::test]
async fn a_licence_of_the_broker_is_presented_to_the_member() {
    let broker = Options {
        licensing: Some(LicenseServer {
            presented: Presented::Accept,
            issues: Some(ONE),
        }),
        ..redirecting(vec![to(A, 0)])
    };
    let setup = Setup::new(
        vec![broker],
        vec![licensing(Presented::Accept, None)],
        idle(),
    );
    let state = State::new();
    let report = session(&setup, &state, Some(setup.farm(&[A])))
        .await
        .unwrap();
    assert!(report.license_presented && report.license_issued);
    state.becomes(&setup, Some(ONE)).await;
    let [_, a, _] = setup.join();
    assert_eq!(shown(&a), [Some(ONE)]);
}

#[tokio::test]
async fn a_renewed_licence_replaces_the_previous_one() {
    let setup = Setup::new(vec![licensing(Presented::Renew, Some(TWO))], idle(), idle());
    let state = State::new();
    state.files(&setup).save(BROKER, &stored(ONE)).unwrap();
    let report = session(&setup, &state, None).await.unwrap();
    assert!(report.license_presented && report.license_issued);
    state.becomes(&setup, Some(TWO)).await;
    let [broker, ..] = setup.join();
    assert_eq!(shown(&broker), [Some(ONE)]);
}

/// Refused by an error, by a closed connection or by silence: one
/// connection more, without licence, and the session opens; the licence of
/// that connection is kept.
#[tokio::test]
async fn a_refused_licence_does_not_prevent_the_session() {
    for presented in [Presented::Refuse, Presented::Close, Presented::Hang] {
        let setup = Setup::new(vec![licensing(presented, Some(TWO))], idle(), idle());
        let state = State::new();
        state.files(&setup).save(BROKER, &stored(ONE)).unwrap();
        let report = session(&setup, &state, None).await.unwrap();
        assert!(report.license_presented && report.license_issued);
        assert!(report.phases.iter().any(|p| p.phase == "license_retry"));
        state.becomes(&setup, Some(TWO)).await;
        let [broker, ..] = setup.join();
        assert_eq!(shown(&broker), [Some(ONE), None], "{presented:?}");
    }
}

/// Refused, and no other one to be had: one retry, then the error. The
/// licence the server refused is dropped, the one it left without an answer
/// is not: the network may be the cause.
#[tokio::test]
async fn a_refusal_is_retried_once() {
    for (presented, left) in [(Presented::Refuse, None), (Presented::Close, Some(ONE))] {
        let setup = Setup::new(vec![licensing(presented, None)], idle(), idle());
        let state = State::new();
        state.files(&setup).save(BROKER, &stored(ONE)).unwrap();
        let error = session(&setup, &state, None).await.unwrap_err();
        assert_eq!(error.code(), "RDP-E010");
        state.becomes(&setup, left).await;
        let [broker, ..] = setup.join();
        assert_eq!(shown(&broker), [Some(ONE), None]);
    }
}

/// A refusal of the only licence request there is: no retry.
#[tokio::test]
async fn without_a_kept_licence_a_refusal_is_final() {
    let setup = Setup::new(vec![licensing(Presented::Accept, None)], idle(), idle());
    let error = session(&setup, &State::new(), None).await.unwrap_err();
    assert_eq!(error.code(), "RDP-E010");
    let [broker, ..] = setup.join();
    assert_eq!(shown(&broker), [None]);
}

/// A malformed licence panics in `ironrdp-pdu`: contained to the session,
/// nothing is kept.
#[tokio::test]
async fn a_malformed_licence_costs_only_its_session() {
    let malformed = licensing(Presented::Accept, Some(b""));
    let good = licensing(Presented::Accept, Some(ONE));
    let setup = Setup::new(vec![malformed, good], idle(), idle());
    let state = State::new();
    let error = session(&setup, &state, None).await.unwrap_err();
    assert_eq!(error, RdpError::Internal);
    assert!(session(&setup, &state, None).await.unwrap().license_issued);
    state.becomes(&setup, Some(ONE)).await;
    drop(setup.join());
}

/// A directory that cannot be used, a file altered: the session opens.
#[tokio::test]
async fn unusable_files_do_not_prevent_the_session() {
    let setup = Setup::new(
        vec![licensing(Presented::Accept, Some(TWO))],
        idle(),
        idle(),
    );
    let state = State::new();
    std::fs::write(&state.0, b"not a directory").unwrap();
    let report = session(&setup, &state, None).await.unwrap();
    assert!(report.license_issued && !report.license_presented);
    std::fs::remove_file(&state.0).unwrap();

    state.files(&setup).save(BROKER, &stored(ONE)).unwrap();
    let file = std::fs::read_dir(&state.0)
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    std::fs::write(file.path(), b"OSTRDSL").unwrap();
    let report = session(&setup, &state, None).await.unwrap();
    assert!(report.license_issued && !report.license_presented);
    state.becomes(&setup, Some(TWO)).await;
    let [broker, ..] = setup.join();
    assert_eq!(shown(&broker), [None, None]);
}

/// Every event and span of this thread, as text, at every level.
#[derive(Clone, Default)]
struct Journal(Arc<Mutex<String>>);

struct Fields<'a>(&'a mut String);

impl tracing::field::Visit for Fields<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        let _ = write!(self.0, " {field}={value:?}");
    }
}

impl tracing::Subscriber for Journal {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        span.record(&mut Fields(&mut self.0.lock().unwrap()));
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, values: &tracing::span::Record<'_>) {
        values.record(&mut Fields(&mut self.0.lock().unwrap()));
    }
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        event.record(&mut Fields(&mut self.0.lock().unwrap()));
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// The connector traces the licensing PDUs, with the licence and the keys
/// that protect it: none of it reaches the journal, at any level.
#[tokio::test]
async fn the_licence_is_never_logged() {
    let journal = Journal::default();
    // With a single subscriber, `tracing` disables for good an event first
    // met by a thread that has none (the other tests): a second one.
    let _second = tracing::Dispatch::new(journal.clone());
    let _guard = tracing::subscriber::set_default(journal.clone());
    let setup = Setup::new(vec![licensing(Presented::Renew, Some(TWO))], idle(), idle());
    let state = State::new();
    state.files(&setup).save(BROKER, &stored(ONE)).unwrap();
    session(&setup, &state, None).await.unwrap();
    drop(setup.join());
    let text = journal.0.lock().unwrap().clone();
    assert!(text.contains("rdp.connect_phases"), "journal not captured");
    // As text, and as the bytes of a `Debug`.
    for unwanted in [
        "LICENCE-",
        "76, 73, 67, 69",
        "premaster",
        "license_key",
        "mac_data",
    ] {
        assert!(!text.contains(unwanted), "{unwanted}");
    }
}
