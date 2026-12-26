//! The test of a destination by the gateways of its group (ADR-0054,
//! section 3): the core asks, each connected machine tries and answers what
//! it saw. No session is opened.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ostena_audit::{EventKind, field};
use ostena_common::api::destinations::{DestinationTest, MachineTest, TestReport, TestStep};
use ostena_common::api::portal::Protocol;
use ostena_crypto::p256::VerifyingKey;
use ostena_ssh::keys;
use ostena_tunnel::control::{
    CoreMessage, PROBES_SINCE, Probe, ProbeReport, ProbeStep, SessionProtocol,
};
use ostena_tunnel::{CoreTunnel, Uuid};
use sqlx::PgPool;
use tokio::sync::oneshot;

use super::DestinationError;
use crate::error::CoreError;
use crate::inventory::{Admin, commit_granting, group_id, parse_host_key};
use crate::store::truncate;

/// How long the gateways have to answer: three connections of 8 s at most
/// for the longest test, less the usual.
const WAIT: Duration = Duration::from_secs(20);

type Waiting = HashMap<(Uuid, u64), oneshot::Sender<ProbeReport>>;

/// The tests whose answer is expected: asked by the portal, answered on the
/// tunnels.
#[derive(Debug, Default)]
pub struct Probes {
    next: AtomicU64,
    waiting: Mutex<Waiting>,
}

/// Forgets a question when its answer comes, or nobody waits any more.
struct Question<'a> {
    probes: &'a Probes,
    key: (Uuid, u64),
    answer: oneshot::Receiver<ProbeReport>,
}

impl Drop for Question<'_> {
    fn drop(&mut self) {
        if let Ok(mut waiting) = self.probes.waiting.lock() {
            waiting.remove(&self.key);
        }
    }
}

impl Probes {
    /// Hands the answer of `agent` to who asked; one nobody expects is
    /// dropped.
    pub(crate) fn answered(&self, agent: Uuid, request: u64, report: ProbeReport) {
        let asked = (self.waiting.lock().ok()).and_then(|mut w| w.remove(&(agent, request)));
        if let Some(asked) = asked {
            let _ = asked.send(report);
        }
    }

    fn ask(&self, agent: Uuid) -> Question<'_> {
        let key = (agent, self.next.fetch_add(1, Ordering::Relaxed));
        let (answer, receiver) = oneshot::channel();
        if let Ok(mut waiting) = self.waiting.lock() {
            waiting.insert(key, answer);
        }
        Question {
            probes: self,
            key,
            answer: receiver,
        }
    }

    /// Has each of `machines` try `probe`, all at once.
    async fn run(
        &self,
        machines: Vec<(Uuid, Arc<CoreTunnel>)>,
        probe: &Probe,
    ) -> Vec<(Uuid, Result<ProbeReport, TestStep>)> {
        let mut asked = Vec::with_capacity(machines.len());
        for (agent, tunnel) in machines {
            if tunnel.peer_messages() < PROBES_SINCE {
                asked.push((agent, Err(TestStep::Outdated)));
                continue;
            }
            let question = self.ask(agent);
            let message = CoreMessage::TargetProbe {
                request_id: question.key.1,
                probe: probe.clone(),
            };
            asked.push((
                agent,
                match tunnel.send(&message).await {
                    Ok(()) => Ok(question),
                    Err(e) => {
                        tracing::warn!(event = "resource.test_unsent", agent = %agent, "{e}");
                        Err(TestStep::Silent)
                    }
                },
            ));
        }
        let deadline = tokio::time::Instant::now() + WAIT;
        let mut reports = Vec::with_capacity(asked.len());
        for (agent, question) in asked {
            let report = match question {
                Err(step) => Err(step),
                Ok(mut q) => match tokio::time::timeout_at(deadline, &mut q.answer).await {
                    Ok(Ok(report)) => Ok(report),
                    _ => Err(TestStep::Silent),
                },
            };
            reports.push((agent, report));
        }
        reports
    }

    /// Has the connected machines of a group try what `asked` says, and
    /// tells what each saw. `tunnels` gives those of a group.
    ///
    /// # Errors
    ///
    /// [`DestinationError`]; nothing is tried then.
    pub async fn test(
        &self,
        pool: &PgPool,
        by: Admin,
        asked: &DestinationTest,
        tunnels: impl FnOnce(Uuid) -> Vec<(Uuid, Arc<CoreTunnel>)>,
    ) -> Result<TestReport, DestinationError> {
        let probe = probe_of(asked)?;
        let mut tx = pool.begin().await?;
        let group = group_id(&mut tx, &asked.group).await.map_err(|e| match e {
            CoreError::NotFound(message) => DestinationError::Field("group", message),
            e => e.into(),
        })?;
        // Written before anything is tried, or nothing is.
        let actor = by.actor(&mut tx).await?;
        let event = by
            .event(EventKind::ResourceTested, actor)
            .uuid(field::GROUP_ID, group.to_bytes())
            .text(field::PROTOCOL, asked.protocol.as_str())
            .text(field::HOST, truncate(&asked.host))
            .u64(field::PORT, u64::from(asked.port));
        commit_granting(tx, event).await?;
        // Of two tunnels of one machine, the last is the good one.
        let mut machines: Vec<(Uuid, Arc<CoreTunnel>)> = Vec::new();
        for (agent, tunnel) in tunnels(group) {
            match machines.iter_mut().find(|(known, _)| *known == agent) {
                Some(entry) => entry.1 = tunnel,
                None => machines.push((agent, tunnel)),
            }
        }
        let reports = self.run(machines, &probe).await;
        let mut report = TestReport {
            machines: Vec::with_capacity(reports.len()),
        };
        for (agent, seen) in reports {
            let name = sqlx::query_scalar!(
                "SELECT display_name FROM agent WHERE id = $1::text::uuid",
                agent.to_string(),
            )
            .fetch_optional(pool)
            .await?
            .flatten();
            report.machines.push(machine(agent, name, seen));
        }
        Ok(report)
    }
}

/// What the gateways are asked for `asked`.
fn probe_of(asked: &DestinationTest) -> Result<Probe, DestinationError> {
    ostena_scope::parse_host(&asked.host)
        .map_err(|e| DestinationError::Field("host", e.to_string()))?;
    let expected = match (asked.protocol, &asked.expected) {
        (Protocol::Ssh, Some(line)) => Some(point(
            &parse_host_key(line).map_err(super::about("expected"))?,
        )),
        (_, other) => other.clone(),
    };
    Ok(Probe {
        protocol: match asked.protocol {
            Protocol::Ssh => SessionProtocol::Ssh,
            Protocol::Rdp => SessionProtocol::Rdp,
            Protocol::Vnc => SessionProtocol::Vnc,
            Protocol::Web => SessionProtocol::Web,
        },
        host: asked.host.clone(),
        port: asked.port,
        tls_name: asked.tls_name.clone(),
        expected,
        account: asked.account.clone(),
        tls12: asked.tls12,
        vencrypt: asked.vencrypt,
    })
}

fn point(key: &VerifyingKey) -> String {
    URL_SAFE_NO_PAD.encode(key.to_bytes())
}

/// The key of a point as the control messages carry it.
fn key_of(point: &str) -> Option<VerifyingKey> {
    let bytes = URL_SAFE_NO_PAD.decode(point).ok()?;
    VerifyingKey::from_bytes(&bytes.try_into().ok()?).ok()
}

const fn step_of(step: ProbeStep) -> TestStep {
    match step {
        ProbeStep::Busy => TestStep::Busy,
        ProbeStep::Served => TestStep::Served,
        ProbeStep::Name => TestStep::Name,
        ProbeStep::Scope => TestStep::Scope,
        ProbeStep::Connect => TestStep::Connect,
        ProbeStep::Protocol => TestStep::Protocol,
        ProbeStep::Identity => TestStep::Identity,
        ProbeStep::Account => TestStep::Account,
        ProbeStep::Done => TestStep::Done,
    }
}

/// What `agent` saw, as the portal shows it.
fn machine(agent: Uuid, name: Option<String>, seen: Result<ProbeReport, TestStep>) -> MachineTest {
    let mut test = MachineTest {
        id: agent.to_string(),
        name,
        step: TestStep::Silent,
        detail: String::new(),
        presented: None,
        fingerprint: None,
        agent_key: None,
    };
    match seen {
        Err(step) => test.step = step,
        Ok(report) => {
            test.step = step_of(report.step);
            test.detail = report.detail;
            match report.presented.as_deref().and_then(key_of) {
                Some(key) => {
                    test.presented = Some(keys::public_line(&key, ""));
                    test.fingerprint = Some(keys::fingerprint(&key));
                }
                None => test.presented = report.presented,
            }
            test.agent_key = (report.agent_key.as_deref())
                .and_then(key_of)
                .map(|key| keys::public_line(&key, "ostena"));
        }
    }
    test
}

#[cfg(test)]
mod tests {
    use ostena_crypto::p256::SigningKey;

    use super::*;

    #[test]
    fn what_a_gateway_saw_is_told_as_a_person_reads_it() {
        let key = SigningKey::generate().unwrap().0.verifying_key();
        let agent = Uuid::from_bytes([7; 16]);
        let report = ProbeReport {
            presented: Some(point(&key)),
            agent_key: Some(point(&key)),
            ..ProbeReport::stopped(ProbeStep::Account, "refusé")
        };
        let test = machine(agent, None, Ok(report));
        assert_eq!(test.step, TestStep::Account);
        let line = test.presented.unwrap();
        assert_eq!(
            parse_host_key(&line).unwrap().to_bytes(),
            key.to_bytes(),
            "{line}"
        );
        assert!(test.fingerprint.unwrap().starts_with("SHA256:"));
        assert!(test.agent_key.unwrap().ends_with(" ostena"));
        let hash = ProbeReport {
            presented: Some("ab".repeat(32)),
            ..ProbeReport::stopped(ProbeStep::Identity, "")
        };
        let test = machine(agent, None, Ok(hash));
        assert_eq!(test.presented.unwrap(), "ab".repeat(32));
        assert_eq!(test.fingerprint, None);
        assert_eq!(
            machine(agent, None, Err(TestStep::Outdated)).step,
            TestStep::Outdated
        );
    }

    #[test]
    fn an_answer_goes_to_who_asked_and_to_nobody_else() {
        let probes = Probes::default();
        let (one, two) = (Uuid::from_bytes([1; 16]), Uuid::from_bytes([2; 16]));
        let done = || ProbeReport::stopped(ProbeStep::Done, "");
        let mut question = probes.ask(one);
        let request = question.key.1;
        // Another agent does not answer in its place.
        probes.answered(two, request, done());
        assert!(question.answer.try_recv().is_err());
        probes.answered(one, request, done());
        assert_eq!(question.answer.try_recv().unwrap(), done());
        drop(question);
        // Late, or twice: dropped.
        probes.answered(one, request, done());
        drop(probes.ask(two));
        assert!(probes.waiting.lock().unwrap().is_empty());
    }
}
