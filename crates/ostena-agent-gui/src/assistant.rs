//! The pages of the window: choose the invitation, check it, watch the
//! machine join, then the state of the agent.

use std::path::PathBuf;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Duration, Instant};

use ostena_platform::window::{App, Button, Item, Mark, Page, Shell, Tone, local_time};
use serde::Deserialize;

use crate::agent::{Agent, News, Task};
use crate::status::{Health, Status, explain};

/// Between two looks at the agent.
const LOOK: Duration = Duration::from_secs(2);
/// How long the link is waited for as a step of the installation; after
/// that, the page of the state says what it is waiting for.
const FIRST_LINK: Duration = Duration::from_secs(45);

const CHOOSE: u16 = 1;
const JOIN: u16 = 2;
const CLOSE: u16 = 3;
const LOG: u16 = 4;
const START: u16 = 5;

/// What an invitation says (`ostena agent invitation`): never its token.
#[derive(Debug, Clone, Deserialize)]
struct Invitation {
    gateway: String,
    core_address: String,
    serve: Vec<String>,
    reach: Vec<String>,
    own_host: bool,
    root_fingerprint: String,
    expires_at: u64,
}

/// The steps of `ostena agent setup`, as its messages tell them.
const STEPS: [&str; 4] = [
    "Vérifier l'invitation",
    "Inscrire la machine auprès d'Ostena",
    "Installer le service et le démarrer",
    "Se relier à Ostena",
];

enum State {
    /// The first look at this machine.
    Looking,
    /// Not joined yet, with what went wrong before.
    Welcome(Option<String>),
    Reading(PathBuf),
    Review(PathBuf, Invitation),
    /// The step being done.
    Joining(PathBuf, usize),
    Failed {
        file: PathBuf,
        step: usize,
        error: String,
    },
    /// Installed: waiting for the first link.
    Linking(Instant),
    /// The state of the agent, and whether this window has just joined it.
    Known(Status, bool),
    /// Starting the service.
    Starting(Status),
    /// `ostena.exe` cannot be run.
    Broken(String),
}

pub(crate) struct Assistant {
    agent: Box<dyn Agent>,
    state: State,
    /// The task being run, and when the agent was last looked at.
    running: Option<Receiver<News>>,
    looking: Option<Receiver<News>>,
    looked: Option<Instant>,
    /// Given on the command line.
    given: Option<PathBuf>,
}

fn button(id: u16, text: &str, primary: bool) -> Button {
    Button {
        id,
        text: text.to_owned(),
        primary,
    }
}

fn steps(at: usize, failed: bool) -> impl Iterator<Item = Item> {
    STEPS.iter().enumerate().map(move |(i, text)| {
        let mark = match i.cmp(&at) {
            std::cmp::Ordering::Less => Mark::Done,
            std::cmp::Ordering::Equal if failed => Mark::Failed,
            std::cmp::Ordering::Equal => Mark::Now,
            std::cmp::Ordering::Greater => Mark::Todo,
        };
        Item::Step(mark, (*text).to_owned())
    })
}

/// What a protocol opens, as the portal says it.
fn opens(protocol: &str) -> &str {
    match protocol {
        "ssh" => "SSH",
        "rdp" => "bureaux Windows (RDP)",
        "vnc" => "bureaux VNC",
        "web" => "applications web",
        other => other,
    }
}

fn list(items: &[String], none: &str) -> String {
    if items.is_empty() {
        none.to_owned()
    } else {
        items.join(", ")
    }
}

/// Groups of eight, to compare with the eyes.
fn grouped(fingerprint: &str) -> String {
    let digits: Vec<char> = fingerprint.chars().collect();
    let groups: Vec<String> = digits.chunks(8).map(|g| g.iter().collect()).collect();
    groups.join(" ")
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl Invitation {
    fn items(&self) -> Vec<Item> {
        let mut items = Vec::new();
        let (date, time) = local_time(self.expires_at);
        if self.expires_at <= now() {
            // Said, not refused: the clock of this machine may be wrong, and
            // Ostena decides.
            items.push(Item::Notice(
                Tone::Wait,
                format!(
                    "D'après l'horloge de cette machine, l'invitation a expiré le {date} à {time}. \
                     Enregistrez-en une nouvelle depuis le portail."
                ),
            ));
        }
        let serve: Vec<String> = self.serve.iter().map(|p| opens(p).to_owned()).collect();
        let mut row = |name: &str, value: String| items.push(Item::Row(name.into(), value));
        row("Passerelle", self.gateway.clone());
        row("Adresse d'Ostena", self.core_address.clone());
        row("Ouvrira", list(&serve, "rien pour l'instant"));
        row("Réseaux joignables", list(&self.reach, "aucun"));
        if self.own_host {
            row(
                "Cette machine",
                "pourra aussi être ouverte depuis Ostena".into(),
            );
        }
        if self.expires_at > now() {
            row("Valable jusqu'à", format!("{time}, une seule fois"));
        }
        row("Empreinte d'Ostena", grouped(&self.root_fingerprint));
        items
    }
}

impl Assistant {
    pub(crate) fn new(agent: Box<dyn Agent>, given: Option<PathBuf>) -> Self {
        let mut me = Self {
            agent,
            state: State::Looking,
            running: None,
            looking: None,
            looked: None,
            given,
        };
        me.look();
        me
    }

    fn look(&mut self) {
        self.looking = Some(self.agent.run(Task::Status));
        self.looked = Some(Instant::now());
    }

    fn read(&mut self, file: PathBuf) {
        self.running = Some(self.agent.run(Task::Read(file.clone())));
        self.state = State::Reading(file);
    }

    /// The result of a look at the agent.
    fn seen(&mut self, result: Result<String, String>) {
        let status = result.and_then(|text| Status::parse(&text));
        match (&self.state, status) {
            (State::Looking, Err(e)) => self.state = State::Broken(e),
            (State::Looking, Ok(status)) => {
                let given = self.given.take();
                if status.joined() {
                    // Already joined: the state answers, whatever is given.
                    self.state = State::Known(status, false);
                } else if let Some(file) = given {
                    self.read(file);
                } else {
                    self.state = State::Welcome(None);
                }
            }
            (State::Linking(since), Ok(status)) => {
                if status.health() == Health::Linked {
                    self.state = State::Known(status, true);
                } else if since.elapsed() > FIRST_LINK {
                    self.state = State::Known(status, false);
                }
            }
            (State::Known(_, new), Ok(status)) => {
                self.state = if status.joined() {
                    State::Known(status, *new)
                } else {
                    State::Welcome(None)
                };
            }
            // One failed look says nothing: the next one will.
            _ => {}
        }
    }

    /// A line of `ostena agent setup`.
    fn said(&mut self, line: &str) {
        if let State::Joining(_, step) = &mut self.state {
            if line.starts_with("Inscription") {
                *step = 1;
            } else if line.starts_with("Agent enrôlé") || line.starts_with("Agent déjà enrôlé")
            {
                *step = 2;
            }
        }
    }

    /// The end of the task being run.
    fn ended(&mut self, result: Result<String, String>) {
        let state = std::mem::replace(&mut self.state, State::Looking);
        self.state = match (state, result) {
            (State::Reading(file), Ok(text)) => match serde_json::from_str(&text) {
                Ok(invitation) => State::Review(file, invitation),
                Err(_) => State::Welcome(Some(explain("[AGT-E020]"))),
            },
            (State::Reading(_), Err(e)) => State::Welcome(Some(e.replace("[AGT-E020] ", ""))),
            (State::Joining(..), Ok(_)) => {
                self.looked = None;
                State::Linking(Instant::now())
            }
            (State::Joining(file, step), Err(error)) => State::Failed { file, step, error },
            (State::Starting(status), Ok(_)) => {
                self.looked = None;
                State::Known(status, false)
            }
            (State::Starting(mut status), Err(error)) => {
                status.error = Some(error);
                State::Known(status, false)
            }
            (state, _) => state,
        };
    }

    /// The buttons and the title of the state of the agent.
    fn known(status: &Status, new: bool) -> Page {
        let health = status.health();
        let (title, lead) = match health {
            Health::Linked if new => (
                "C'est fait, la machine est reliée",
                "Elle apparaît dans le portail. Donnez-lui un nom, puis ajoutez vos destinations. \
                 Le fichier d'invitation ne sert plus : vous pouvez le supprimer.",
            ),
            Health::Linked => (
                "Tout va bien",
                "Cette machine ouvre les sessions d'Ostena. Elle travaille même quand cette fenêtre \
                 est fermée.",
            ),
            Health::Unlinked => (
                "La machine cherche Ostena",
                "Elle réessaie seule, sans rien redémarrer.",
            ),
            Health::Stopped => (
                "La passerelle est arrêtée",
                "Démarrez son service pour qu'elle se relie à Ostena.",
            ),
        };
        let mut buttons = vec![button(LOG, "Ouvrir le journal", false)];
        if health == Health::Stopped {
            buttons.push(button(CLOSE, "Fermer", false));
            buttons.push(button(START, "Démarrer le service", true));
        } else {
            buttons.push(button(CLOSE, "Fermer", true));
        }
        Page {
            title: title.into(),
            lead: lead.into(),
            items: status.items(),
            buttons,
        }
    }
}

impl App for Assistant {
    fn page(&self) -> Page {
        let page = |title: &str, lead: &str, items: Vec<Item>, buttons: Vec<Button>| Page {
            title: title.into(),
            lead: lead.into(),
            items,
            buttons,
        };
        let close = || button(CLOSE, "Fermer", false);
        match &self.state {
            State::Looking => page(
                "Ostena",
                "Lecture de l'état de cette machine…",
                vec![],
                vec![close()],
            ),
            State::Broken(error) => page(
                "L'agent ne répond pas",
                "Réinstallez-le avec son installateur, puis rouvrez cette fenêtre.",
                vec![Item::Details(error.clone())],
                vec![close()],
            ),
            State::Welcome(problem) => {
                let mut items: Vec<Item> = problem
                    .iter()
                    .map(|p| Item::Notice(Tone::Bad, p.clone()))
                    .collect();
                items.extend(
                    [
                        "Dans le portail d'Ostena : Administration, Passerelles, puis Ajouter une machine.",
                        "Choisissez Windows et enregistrez le fichier d'invitation.",
                        "Revenez ici et ouvrez ce fichier.",
                    ]
                    .iter()
                    .zip(1..)
                    .map(|(text, n)| Item::Row(format!("Étape {n}"), (*text).to_owned())),
                );
                page(
                    "Relier cette machine à Ostena",
                    "Un seul fichier suffit : l'invitation, que donne le portail.",
                    items,
                    vec![close(), button(CHOOSE, "Ouvrir l'invitation…", true)],
                )
            }
            State::Reading(_) => page(
                "Relier cette machine à Ostena",
                "Lecture de l'invitation…",
                vec![],
                vec![close()],
            ),
            State::Review(_, invitation) => page(
                "Relier cette machine ?",
                "Voici ce que dit l'invitation. L'installation prend moins d'une minute.",
                invitation.items(),
                vec![
                    button(CHOOSE, "Autre fichier…", false),
                    button(JOIN, "Relier la machine", true),
                ],
            ),
            // No button: nothing to stop halfway.
            State::Joining(_, step) => page(
                "Installation en cours",
                "Gardez cette fenêtre ouverte.",
                steps(*step, false).collect(),
                vec![],
            ),
            State::Linking(_) => page(
                "Installation en cours",
                "Le service est installé. Il se relie à Ostena.",
                steps(3, false).collect(),
                vec![close()],
            ),
            State::Failed { step, error, .. } => {
                let mut items = vec![Item::Notice(Tone::Bad, explain(error))];
                items.extend(steps(*step, true));
                items.push(Item::Details(error.clone()));
                page(
                    "La machine n'est pas reliée",
                    "Vous pouvez réessayer sans rien nettoyer.",
                    items,
                    vec![
                        close(),
                        button(CHOOSE, "Autre fichier…", false),
                        button(JOIN, "Réessayer", true),
                    ],
                )
            }
            State::Starting(status) => {
                let mut page = Self::known(status, false);
                page.lead = "Démarrage du service…".into();
                page.buttons = vec![close()];
                page
            }
            State::Known(status, new) => Self::known(status, *new),
        }
    }

    fn press(&mut self, id: u16, shell: &dyn Shell) {
        match (id, &self.state) {
            (CLOSE, _) => shell.close(),
            (LOG, _) => self.agent.open_log(),
            (CHOOSE, State::Welcome(_) | State::Review(..) | State::Failed { .. }) => {
                let chosen = shell.pick_file(
                    "Ouvrir l'invitation d'Ostena",
                    "Invitation d'Ostena (*.ostena)",
                    "ostena",
                );
                if let Some(file) = chosen {
                    self.read(file);
                }
            }
            (JOIN, State::Review(file, _) | State::Failed { file, .. }) => {
                let file = file.clone();
                self.running = Some(self.agent.run(Task::Join(file.clone())));
                self.state = State::Joining(file, 0);
            }
            (START, State::Known(status, _)) => {
                let status = status.clone();
                self.running = Some(self.agent.run(Task::Start));
                self.state = State::Starting(status);
            }
            _ => {}
        }
    }

    fn tick(&mut self) {
        while let Some(news) = self.running.as_ref().map(Receiver::try_recv) {
            match news {
                Ok(News::Line(line)) => self.said(&line),
                Ok(News::End(result)) => {
                    self.running = None;
                    self.ended(result);
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    self.running = None;
                    self.ended(Err("commande interrompue".into()));
                }
            }
        }
        while let Some(news) = self.looking.as_ref().map(Receiver::try_recv) {
            match news {
                Ok(News::Line(_)) => {}
                Ok(News::End(result)) => {
                    self.looking = None;
                    self.seen(result);
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => self.looking = None,
            }
        }
        let watching = matches!(self.state, State::Known(..) | State::Linking(_));
        if watching && self.looking.is_none() && self.looked.is_none_or(|t| t.elapsed() >= LOOK) {
            self.look();
        }
    }
}

#[cfg(test)]
mod tests;
