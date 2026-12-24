//! A target in memory, with one account and one password: it answers,
//! refuses, loses an answer or receives a request late.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard};

use ostena_common::secret::SecretString;
use ostena_ssh::{cert, keys};
use ostena_vault::Id;
use ostena_vault::rotation::{Access, Job, Means, Step, TargetError, Targets};
use ostena_vault::sheet::{Destination, Method, Rotation};
use ostena_vault::ssh::replacement::{Access as SshAccess, Probe};
use tokio::sync::Notify;

/// What happens to one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fate {
    /// Done, and answered.
    Done,
    /// The server is not joined.
    Unreachable,
    /// Refused, nothing changed.
    Refused,
    /// Done, the answer is lost.
    AnswerLost,
    /// Lost on its way.
    Lost,
    /// Believed lost, done at the next request.
    Late,
}

#[derive(Default)]
pub struct State {
    pub password: String,
    /// Fate of the next requests that change the password; then `Done`.
    pub fates: VecDeque<Fate>,
    /// The next tries that get no answer.
    pub mute: usize,
    late: Option<String>,
    /// Every password sent, in order.
    pub sent: Vec<String>,
    /// Passwords refused in a row.
    pub wrong: usize,
    pub tried: usize,
    pub means: Vec<String>,
    /// Each change waits for this.
    pub gate: Option<Arc<Notify>>,
    /// Fingerprints of the SSH authorities that each machine trusts; a
    /// machine not here is not joined.
    pub trusts: Vec<(SshAccess, Vec<String>)>,
}

#[derive(Clone, Default)]
pub struct Fake(Arc<Mutex<State>>);

fn text(password: &SecretString) -> String {
    // SECRET-EXPOSURE: throwaway test value.
    #[expect(clippy::disallowed_methods)]
    let text = password.expose_secret().to_owned();
    text
}

fn error(code: &str) -> TargetError {
    TargetError {
        code: code.into(),
        text: "cible de test".into(),
    }
}

impl Fake {
    pub fn new(password: &str) -> Self {
        let fake = Self::default();
        fake.state().password = password.into();
        fake
    }

    pub fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap()
    }

    pub fn fates(&self, fates: &[Fate]) {
        self.state().fates.extend(fates);
    }

    fn arrive(&self) {
        let mut state = self.state();
        if let Some(late) = state.late.take() {
            state.password = late;
        }
    }
}

impl Targets for Fake {
    fn open<'a>(&'a self, job: &'a Job) -> Step<'a, Box<dyn Access + 'a>> {
        Box::pin(async move {
            self.arrive();
            tokio::task::yield_now().await;
            let mut state = self.state();
            state.means.push(match &job.means {
                Means::ActiveDirectory {
                    server,
                    dn,
                    bind,
                    password,
                } => {
                    format!(
                        "{}:{} {dn} by {bind} {}",
                        server.host,
                        server.port,
                        text(password)
                    )
                }
                Means::Linux {
                    server,
                    user,
                    certificate,
                    ..
                } => {
                    assert_ne!(certificate.len(), 0);
                    format!("{}:{} {} by {user}", server.host, server.port, job.account)
                }
            });
            if state.fates.front() == Some(&Fate::Unreachable) {
                state.fates.pop_front();
                return Err(error("TST-OPEN"));
            }
            Ok(Box::new(self.clone()) as Box<dyn Access>)
        })
    }

    fn verify<'a>(&'a self, _: &'a Job, password: &'a SecretString) -> Step<'a, bool> {
        Box::pin(async move {
            tokio::task::yield_now().await;
            let mut state = self.state();
            state.tried += 1;
            if state.mute > 0 {
                state.mute -= 1;
                return Err(error("TST-MUTE"));
            }
            let accepted = state.password == text(password);
            state.wrong = if accepted { 0 } else { state.wrong + 1 };
            Ok(accepted)
        })
    }

    fn admits<'a>(&'a self, probe: &'a Probe) -> Step<'a, bool> {
        Box::pin(async move {
            let read = cert::parse(&probe.certificate).unwrap();
            assert_eq!(read.principals, [probe.access.account.as_str()]);
            assert_eq!(read.critical_options[0].0, "force-command");
            assert_eq!(read.extensions, []);
            let authority = keys::fingerprint(&read.authority);
            let state = self.state();
            let machine = state.trusts.iter().find(|(a, _)| *a == probe.access);
            let (_, trusted) = machine.ok_or_else(|| error("TST-OPEN"))?;
            Ok(trusted.contains(&authority))
        })
    }
}

impl Access for Fake {
    fn set<'a>(&'a mut self, password: &'a SecretString) -> Step<'a, ()> {
        Box::pin(async move {
            let gate = self.state().gate.clone();
            if let Some(gate) = gate {
                gate.notified().await;
            }
            let password = text(password);
            let fate = {
                let mut state = self.state();
                state.sent.push(password.clone());
                let fate = state.fates.pop_front().unwrap_or(Fate::Done);
                match fate {
                    Fate::Done | Fate::AnswerLost => state.password = password,
                    Fate::Late => state.late = Some(password),
                    _ => {}
                }
                fate
            };
            tokio::task::yield_now().await;
            match fate {
                Fate::Done => Ok(()),
                Fate::Refused => Err(error("TST-REFUSED")),
                _ => Err(error("TST-LOST")),
            }
        })
    }
}

/// A rotation of a Linux account, only when ordered.
pub fn linux() -> Rotation {
    let server = format!(
        "srv1.corp.example:22,ssh-host-key=SHA256:{}",
        "A".repeat(43)
    );
    Rotation {
        method: Method::Linux {
            server: Destination::parse(&server).unwrap(),
            user: "ostena-rotation".into(),
        },
        every_days: None,
        after_session: false,
        length: 24,
        alphanumeric: false,
    }
}

/// A rotation through the sheet `credential`.
pub fn directory(credential: Id) -> Rotation {
    Rotation {
        method: Method::ActiveDirectory {
            credential,
            dn: "CN=svc,OU=Comptes,DC=corp,DC=example".into(),
        },
        ..linux()
    }
}
