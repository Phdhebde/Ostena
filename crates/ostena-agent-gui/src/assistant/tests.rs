#![allow(clippy::unwrap_used, reason = "tests")]

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::mpsc;

use super::*;

/// An agent that answers what the test prepared.
#[derive(Default)]
struct Script {
    asked: RefCell<Vec<Task>>,
    answers: RefCell<VecDeque<Vec<News>>>,
    /// Commands that have not ended.
    alive: RefCell<Vec<mpsc::Sender<News>>>,
}

struct Fake(Rc<Script>);

impl Agent for Fake {
    fn run(&self, task: Task) -> Receiver<News> {
        self.0.asked.borrow_mut().push(task);
        let (sender, receiver) = mpsc::channel();
        for news in self.0.answers.borrow_mut().pop_front().unwrap_or_default() {
            sender.send(news).unwrap();
        }
        self.0.alive.borrow_mut().push(sender);
        receiver
    }
    fn open_log(&self) {}
}

#[derive(Default)]
struct Desk {
    file: Option<PathBuf>,
    closed: Cell<bool>,
}

impl Shell for Desk {
    fn pick_file(&self, _: &str, _: &str, extension: &str) -> Option<PathBuf> {
        assert_eq!(extension, "ostena");
        self.file.clone()
    }
    fn close(&self) {
        self.closed.set(true);
    }
}

fn ok(text: &str) -> Vec<News> {
    vec![News::End(Ok(text.into()))]
}

const ABSENT: &str = r#"{"service":"not_installed","enrolled":false}"#;
const LINKED: &str = r#"{"service":"running","enrolled":true,"agent":{"version":"1.2.3","sessions":2,
  "core_link":{"state":"connected","since":1798453920,"transport":"quic","core_address":"o:8443",
  "rtt_micros":2300,"certificate_not_after":1801045920,"renewal_overdue":false}}}"#;
const SEARCHING: &str = r#"{"service":"running","enrolled":true,"agent":{"version":"1.2.3","sessions":0,
  "core_link":{"state":"reconnecting","retry_at":1,"code":"TUN-E013","error":"[TUN-E013] connexion perdue"}}}"#;
const INVITATION: &str = r#"{"gateway":"Lyon","core_address":"o:8443","serve":["rdp","ssh"],
  "reach":["10.0.0.0/8"],"own_host":true,"root_fingerprint":"abcdef0123456789","expires_at":4000000000}"#;

fn assistant(answers: Vec<Vec<News>>, given: Option<&str>) -> (Assistant, Rc<Script>) {
    let script = Rc::new(Script::default());
    script.answers.borrow_mut().extend(answers);
    let mut app = Assistant::new(Box::new(Fake(Rc::clone(&script))), given.map(PathBuf::from));
    app.tick();
    (app, script)
}

fn text(app: &Assistant) -> String {
    format!("{:?}", app.page())
}

fn primary(app: &Assistant) -> Option<u16> {
    app.page().buttons.iter().find(|b| b.primary).map(|b| b.id)
}

#[test]
fn from_the_invitation_to_the_link() {
    let line = |l: &str| News::Line(l.into());
    let (mut app, script) = assistant(
        vec![
            ok(ABSENT),
            ok(INVITATION),
            vec![
                line("Configuration écrite"),
                line("Inscription auprès d'Ostena…"),
            ],
        ],
        None,
    );
    let desk = Desk {
        file: Some("lyon.ostena".into()),
        ..Desk::default()
    };
    assert_eq!(primary(&app), Some(CHOOSE));
    app.press(CHOOSE, &desk);
    app.tick();
    let review = text(&app);
    for expected in [
        "Lyon",
        "bureaux Windows (RDP), SSH",
        "10.0.0.0/8",
        "abcdef01 23456789",
    ] {
        assert!(review.contains(expected), "{review}");
    }
    app.press(JOIN, &desk);
    app.tick();
    let marks: Vec<Mark> = app
        .page()
        .items
        .iter()
        .filter_map(|i| match i {
            Item::Step(mark, _) => Some(*mark),
            _ => None,
        })
        .collect();
    assert_eq!(marks, [Mark::Done, Mark::Now, Mark::Todo, Mark::Todo]);
    // Nothing to press halfway: neither twice, nor something else.
    assert_eq!(app.page().buttons, []);
    app.press(JOIN, &desk);
    app.press(CHOOSE, &desk);
    assert_eq!(script.asked.borrow().len(), 3);

    app.said("Agent enrôlé : identifiant x");
    assert!(matches!(app.state, State::Joining(_, 2)));
    script.answers.borrow_mut().push_back(ok(LINKED));
    app.running = None;
    app.ended(Ok(String::new()));
    app.tick();
    app.tick();
    assert!(
        text(&app).contains("la machine est reliée"),
        "{}",
        text(&app)
    );
    assert!(text(&app).contains("QUIC, aller et retour en 3 ms"));
    app.press(CLOSE, &desk);
    assert!(desk.closed.get());
    assert_eq!(
        script.asked.borrow()[..3],
        [
            Task::Status,
            Task::Read("lyon.ostena".into()),
            Task::Join("lyon.ostena".into())
        ]
    );
}

#[test]
fn a_failure_says_what_to_do_and_can_be_tried_again() {
    let refused = "[TUN-E020] jeton d'enrôlement déjà utilisé";
    let (mut app, script) = assistant(
        vec![
            ok(ABSENT),
            ok(INVITATION),
            vec![News::End(Err(refused.into()))],
        ],
        Some("lyon.ostena"),
    );
    // Given by a double-click: read at once.
    app.tick();
    let desk = Desk::default();
    app.press(JOIN, &desk);
    app.tick();
    let page = text(&app);
    assert!(
        page.contains("Enregistrez-en une nouvelle") && page.contains(refused),
        "{page}"
    );
    assert!(page.contains("Failed"));
    // The file dialog closed without a choice changes nothing.
    app.press(CHOOSE, &desk);
    assert!(matches!(app.state, State::Failed { .. }));
    app.press(JOIN, &desk);
    assert_eq!(
        script.asked.borrow().last(),
        Some(&Task::Join("lyon.ostena".into()))
    );
}

#[test]
fn a_wrong_file_comes_back_to_the_start() {
    let error =
        "[AGT-E020] a.txt : ce fichier n'est pas une invitation d'Ostena (ligne 1, colonne 1)";
    let (mut app, _) = assistant(
        vec![ok(ABSENT), vec![News::End(Err(error.into()))]],
        Some("a.txt"),
    );
    app.tick();
    assert!(text(&app).contains("a.txt : ce fichier n'est pas"));
    assert_eq!(primary(&app), Some(CHOOSE));
}

#[test]
fn a_joined_machine_shows_its_state() {
    let (app, _) = assistant(vec![ok(LINKED)], Some("again.ostena"));
    assert!(text(&app).contains("Tout va bien"));

    let (app, _) = assistant(vec![ok(SEARCHING)], None);
    let page = text(&app);
    assert!(
        page.contains("n'arrive pas à joindre Ostena") && page.contains("connexion perdue"),
        "{page}"
    );

    let stopped = r#"{"service":"stopped","enrolled":true}"#;
    let (mut app, script) = assistant(
        vec![ok(stopped), vec![News::End(Err("refusé (5)".into()))]],
        None,
    );
    assert_eq!(primary(&app), Some(START));
    app.press(START, &Desk::default());
    app.tick();
    assert_eq!(script.asked.borrow()[1], Task::Start);
    assert!(text(&app).contains("refusé (5)"));

    // Installed without a token: still to be joined.
    let (app, _) = assistant(vec![ok(r#"{"service":"stopped","enrolled":false}"#)], None);
    assert_eq!(primary(&app), Some(CHOOSE));
    let (app, _) = assistant(vec![vec![News::End(Err("introuvable".into()))]], None);
    assert!(text(&app).contains("ne répond pas"));
}

#[test]
fn an_expired_invitation_is_said_and_not_blocked() {
    let old = INVITATION.replace("4000000000", "1000");
    let (mut app, _) = assistant(vec![ok(ABSENT), ok(&old)], Some("x"));
    app.tick();
    assert!(text(&app).contains("a expiré le"));
    assert_eq!(primary(&app), Some(JOIN));
}
