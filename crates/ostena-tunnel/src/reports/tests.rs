use proptest::prelude::*;

use super::*;

fn write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, bytes)
}

fn dir() -> tempdir::Dir {
    tempdir::Dir::new()
}

/// A temporary directory removed on drop (no dependency).
mod tempdir {
    pub(super) struct Dir(pub(super) std::path::PathBuf);

    impl Dir {
        pub(super) fn new() -> Self {
            let n: [u8; 8] = ostena_crypto::rand::array().unwrap();
            let path =
                std::env::temp_dir().join(format!("ostena-reports-{}", u64::from_be_bytes(n)));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

fn flush(queue: &ReportQueue) {
    let _one = queue.writing.blocking_lock();
    queue.write_changes();
}

/// As the task that runs the queue: written, then sent.
fn due(queue: &ReportQueue, now: Instant) -> Vec<AgentMessage> {
    flush(queue);
    queue.due(now)
}

fn session(n: u8) -> Uuid {
    Uuid::from_bytes([n; 16])
}

fn ids(queue: &ReportQueue) -> Vec<u64> {
    queue
        .state
        .lock()
        .unwrap()
        .stored
        .reports
        .iter()
        .map(|r| r.id)
        .collect()
}

#[test]
fn reports_survive_a_restart_encrypted_until_acknowledged() {
    let d = dir();
    let queue = ReportQueue::open(&d.0, write).unwrap();
    assert_eq!(
        queue.push(session(1), "fin normale", 10, 20, None),
        Pushed::Queued
    );
    assert_eq!(
        queue.push(session(2), "coupée\u{7}", 0, 0, None),
        Pushed::Queued
    );
    // Nothing leaves before it is in the file.
    assert_eq!(queue.due(Instant::now()).len(), 0);
    flush(&queue);
    let key = std::fs::read(d.0.join(KEY_FILE)).unwrap();
    assert_eq!(key.len(), 32);
    let file = std::fs::read(d.0.join(QUEUE_FILE)).unwrap();
    let text = String::from_utf8_lossy(&file);
    assert!(!text.contains(&session(1).to_string()) && !text.contains("fin normale"));
    drop(queue);

    let queue = ReportQueue::open(&d.0, write).unwrap();
    assert_eq!(queue.pending(), 2);
    let messages = due(&queue, Instant::now());
    assert_eq!(messages.len(), 2);
    let AgentMessage::SessionClosed {
        report_id,
        session_id,
        reason,
        bytes_to_target,
        bytes_from_target,
        closed_at,
        redirected_to: None,
    } = &messages[0]
    else {
        panic!("{messages:?}");
    };
    assert_eq!(
        (
            session_id.as_str(),
            reason.as_str(),
            *bytes_to_target,
            *bytes_from_target
        ),
        (session(1).to_string().as_str(), "fin normale", 10, 20)
    );
    assert!(*closed_at > 1_700_000_000);
    messages[1].validate().unwrap();
    // Not sent again before RESEND, then sent again.
    assert_eq!(due(&queue, Instant::now()).len(), 0);
    assert_eq!(due(&queue, Instant::now() + RESEND).len(), 2);
    queue.ack(*report_id);
    queue.ack(*report_id);
    drop(queue);
    let queue = ReportQueue::open(&d.0, write).unwrap();
    assert_eq!(queue.pending(), 1);
    let AgentMessage::SessionClosed { reason, .. } = &due(&queue, Instant::now())[0] else {
        panic!();
    };
    assert_eq!(reason, "coupée");
}

/// Every session of a gateway ends at once: nothing is lost, and the file
/// is that of the last change whatever the order of the writers.
#[test]
fn thousands_of_sessions_end_at_once() {
    // As the private files of the agent: never over an existing one.
    fn write_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
        use std::io::Write;
        std::fs::File::create_new(path)?.write_all(bytes)
    }
    let d = dir();
    let queue = ReportQueue::open(&d.0, write_new).unwrap();
    std::thread::scope(|s| {
        for n in 0..8u16 {
            let queue = &queue;
            s.spawn(move || {
                for i in 0..640u16 {
                    let mut id = [0; 16];
                    id[..2].copy_from_slice(&(n * 640 + i).to_be_bytes());
                    let pushed = queue.push(Uuid::from_bytes(id), "fermée", 1, 2, None);
                    assert_eq!(pushed, Pushed::Queued);
                    if i % 16 == 0 {
                        flush(queue);
                        let on_disk = std::fs::read(&queue.path).unwrap();
                        assert!(queue.decode(&on_disk).is_some());
                    }
                }
            });
        }
    });
    assert_eq!(due(&queue, Instant::now()).len(), 5_120);
    for id in ids(&queue).into_iter().skip(20) {
        queue.ack(id);
    }
    drop(queue);
    assert_eq!(ReportQueue::open(&d.0, write).unwrap().pending(), 20);
}

/// The end of a session waits for its report to be in the file; those that
/// end meanwhile share the next writing.
#[tokio::test]
async fn a_saved_report_is_in_the_file() {
    static WRITTEN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    fn slow(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
        std::thread::sleep(Duration::from_millis(20));
        WRITTEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        std::fs::write(path, bytes)
    }
    let d = dir();
    let queue = Arc::new(ReportQueue::open(&d.0, slow).unwrap());
    let before = WRITTEN.load(std::sync::atomic::Ordering::SeqCst);
    let mut ending = tokio::task::JoinSet::new();
    for n in 0..200 {
        let queue = queue.clone();
        ending.spawn(async move {
            queue.push(session(n), "x", 0, 0, None);
            queue.saved().await;
            let on_disk = queue.decode(&std::fs::read(&queue.path).unwrap()).unwrap();
            let id = session(n).to_string();
            assert!(on_disk.reports.iter().any(|r| r.session_id == id));
        });
    }
    while let Some(ended) = ending.join_next().await {
        ended.unwrap();
    }
    let writes = WRITTEN.load(std::sync::atomic::Ordering::SeqCst) - before;
    assert!(writes < 20, "{writes} écritures");
}

#[test]
fn a_full_queue_counts_and_reports_what_it_drops() {
    let d = dir();
    let queue = ReportQueue::open_bounded(&d.0, write, 2).unwrap();
    for n in 0..2 {
        assert_eq!(queue.push(session(n), "x", 0, 0, None), Pushed::Queued);
    }
    assert_eq!(queue.push(session(3), "x", 0, 0, None), Pushed::Dropped);
    assert_eq!(queue.push(session(4), "x", 0, 0, None), Pushed::Dropped);
    let lost = queue.lost().unwrap();
    assert_eq!((lost.count, lost.unreadable), (2, false));
    // The notice goes first, then the reports.
    let messages = due(&queue, Instant::now());
    assert!(matches!(
        messages[0],
        AgentMessage::ReportsLost {
            count: 2,
            unreadable: false,
            ..
        }
    ));
    messages[0].validate().unwrap();
    // A drop while the notice is on its way stays, in a new notice.
    assert_eq!(queue.push(session(5), "x", 0, 0, None), Pushed::Dropped);
    queue.ack(lost.id);
    let next = queue.lost().unwrap();
    assert_ne!(next.id, lost.id);
    assert_eq!(next.count, 1);
    drop(queue);
    // Kept across a restart.
    let queue = ReportQueue::open_bounded(&d.0, write, 2).unwrap();
    assert_eq!(queue.lost(), Some(next));
    queue.ack(next.id);
    assert_eq!(queue.lost(), None);
    let first = ids(&queue)[0];
    queue.ack(first);
    assert_eq!(queue.push(session(6), "x", 0, 0, None), Pushed::Queued);
}

#[test]
fn an_unreadable_queue_is_set_aside_and_reported() {
    let d = dir();
    let queue = ReportQueue::open(&d.0, write).unwrap();
    queue.push(session(1), "x", 0, 0, None);
    drop(queue);
    let path = d.0.join(QUEUE_FILE);
    let mut bytes = std::fs::read(&path).unwrap();
    let end = bytes.len() - 1;
    bytes[end] ^= 1;
    std::fs::write(&path, bytes).unwrap();
    let queue = ReportQueue::open(&d.0, write).unwrap();
    assert_eq!(queue.pending(), 0);
    let lost = queue.lost().unwrap();
    assert_eq!((lost.count, lost.unreadable), (0, true));
    let aside = std::fs::read_dir(&d.0)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("reports.queue.corrupt-")
        })
        .count();
    assert_eq!(aside, 1);
    // Another key: unreadable too.
    drop(queue);
    std::fs::remove_file(d.0.join(KEY_FILE)).unwrap();
    let queue = ReportQueue::open(&d.0, write).unwrap();
    assert!(queue.lost().unwrap().unreadable);
    // A key of another length refuses to start.
    std::fs::write(d.0.join(KEY_FILE), [0u8; 16]).unwrap();
    assert!(ReportQueue::open(&d.0, write).is_err());
}

#[test]
fn a_long_accented_reason_is_cut_to_what_the_core_accepts() {
    let d = dir();
    let queue = ReportQueue::open(&d.0, write).unwrap();
    // 128 characters, more than 128 bytes: what the RDP driver may report.
    let reason = format!(
        "[RDP-E022] Kerberos impossible sur le canal de gestion des sessions, NTLM refusé : {}",
        "é".repeat(60)
    );
    assert!(reason.chars().count() > 100 && reason.len() > MAX_REASON);
    queue.push(session(1), &reason, 0, 24, None);
    let messages = due(&queue, Instant::now());
    let AgentMessage::SessionClosed { reason: sent, .. } = &messages[0] else {
        panic!("{messages:?}");
    };
    assert!(sent.len() <= MAX_REASON, "{} octets", sent.len());
    assert!(reason.starts_with(sent.as_str()));
    messages[0].validate().unwrap();
}

#[test]
fn a_report_queued_too_long_by_an_older_agent_is_sent_valid() {
    let d = dir();
    let queue = ReportQueue::open(&d.0, write).unwrap();
    queue.push(session(1), "x", 0, 0, None);
    queue.state.lock().unwrap().stored.reports[0].reason = "é".repeat(128);
    let messages = due(&queue, Instant::now());
    messages[0].validate().unwrap();
}

/// Seals `json` as the queue file of `dir`, under the key already there.
fn seal_file(queue: &ReportQueue, json: String) {
    let sealed = queue
        .key
        .seal(&SecretBytes::from(json.into_bytes()), AAD)
        .unwrap();
    write(&queue.path, &sealed).unwrap();
}

/// A queue left by the agent of before the farms (ADR-0042) is read back
/// whole, and a report without redirection is written as that agent wrote
/// it: an update, or a return to the previous version, loses no report.
#[test]
fn the_queue_of_an_older_agent_is_read_and_written_the_same() {
    let d = dir();
    let queue = ReportQueue::open(&d.0, write).unwrap();
    let older = format!(
        r#"{{"reports":[{{"id":7,"session_id":"{}","reason":"fin normale","bytes_to_target":10,"bytes_from_target":20,"closed_at":1800000000}}],"lost":null}}"#,
        session(1)
    );
    seal_file(&queue, older.clone());
    drop(queue);
    let queue = ReportQueue::open(&d.0, write).unwrap();
    assert_eq!((queue.pending(), queue.lost()), (1, None));
    let messages = due(&queue, Instant::now());
    let AgentMessage::SessionClosed {
        report_id,
        redirected_to,
        ..
    } = &messages[0]
    else {
        panic!("{messages:?}");
    };
    assert_eq!((*report_id, redirected_to), (7, &None));
    let stored = queue.state.lock().unwrap().stored.clone();
    assert_eq!(serde_json::to_string(&stored).unwrap(), older);

    // A field of a later version: set aside and reported lost, not read
    // halfway.
    seal_file(&queue, older.replace(r#""id":7"#, r#""id":7,"later":1"#));
    drop(queue);
    let queue = ReportQueue::open(&d.0, write).unwrap();
    assert_eq!(queue.pending(), 0);
    assert!(queue.lost().unwrap().unreadable);
}

/// The host of the farm survives a restart; one the core would refuse, and
/// close the tunnel for at every resend, is left out of the report.
#[test]
fn the_final_host_is_kept_and_an_invalid_one_left_out() {
    let d = dir();
    let queue = ReportQueue::open(&d.0, write).unwrap();
    let long = format!("{}.example", "a".repeat(64));
    let hosts = [
        (Some("rdsh1.corp.example"), Some("rdsh1.corp.example")),
        (None, None),
        (Some(""), None),
        (Some("rdsh1\n.example"), None),
        (Some("rdsh1..example"), None),
        (Some(long.as_str()), None),
    ];
    for (n, (host, _)) in (0u8..).zip(hosts) {
        queue.push(session(n), "fin", 0, 0, host);
    }
    drop(queue);
    let queue = ReportQueue::open(&d.0, write).unwrap();
    let messages = due(&queue, Instant::now());
    assert_eq!(messages.len(), hosts.len());
    for (message, (host, kept)) in messages.iter().zip(hosts) {
        message.validate().unwrap();
        let AgentMessage::SessionClosed { redirected_to, .. } = message else {
            panic!("{message:?}");
        };
        assert_eq!(redirected_to.as_deref(), kept, "{host:?}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    /// Whatever the host, the report sent passes the checks of the core.
    #[test]
    fn prop_any_host_is_sent_valid(host in "([a-zA-Z0-9.-]{0,300}|.{0,20})") {
        let message = AgentMessage::SessionClosed {
            report_id: 1,
            session_id: session(1).to_string(),
            reason: "fin".into(),
            bytes_to_target: 0,
            bytes_from_target: 0,
            closed_at: 1_800_000_000,
            redirected_to: fit_host(&host),
        };
        prop_assert!(message.validate().is_ok());
    }

    /// Whatever the reason, the report sent passes the checks of the core.
    #[test]
    fn prop_any_reason_is_sent_valid(reason in ".{0,300}") {
        prop_assert!(fit_reason(&reason).len() <= MAX_REASON);
        let message = AgentMessage::SessionClosed {
            report_id: 1,
            session_id: session(1).to_string(),
            reason: fit_reason(&reason),
            bytes_to_target: 0,
            bytes_from_target: 0,
            closed_at: 1_800_000_000,
            redirected_to: None,
        };
        prop_assert!(message.validate().is_ok());
    }

    /// Whatever is pushed and acknowledged, the queue stays bounded, every
    /// drop is counted, and a restart reads back the same queue.
    #[test]
    fn prop_bounded_counted_and_durable(ops in prop::collection::vec(any::<Option<u8>>(), 0..40)) {
        let d = dir();
        let queue = ReportQueue::open_bounded(&d.0, write, 5).unwrap();
        let (mut queued, mut dropped) = (0u64, 0u64);
        for op in ops {
            match op {
                Some(n) => match queue.push(session(n), "x", 0, 0, None) {
                    Pushed::Queued => queued += 1,
                    Pushed::Dropped => dropped += 1,
                },
                None => {
                    if let Some(&id) = ids(&queue).first() {
                        queue.ack(id);
                        queued -= 1;
                    }
                }
            }
            prop_assert!(queue.pending() <= 5);
            prop_assert_eq!(queue.pending() as u64, queued);
            prop_assert_eq!(queue.lost().map_or(0, |l| l.count), dropped);
        }
        let reports = queue.state.lock().unwrap().stored.clone();
        drop(queue);
        let again = ReportQueue::open_bounded(&d.0, write, 5).unwrap();
        prop_assert_eq!(&again.state.lock().unwrap().stored, &reports);
    }
}
