//! Metrics in the text format of Prometheus (ADR-0051).
//!
//! Every named event of the technical log and of the audit chain is counted
//! by its name, whatever code emits it: nothing to instrument, and nothing
//! to forget. A name that is not one of a program (`access.session_opened`)
//! is counted as `other`, so that no value typed by a person ever becomes a
//! label.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context;

/// Type of the answer to a scrape.
pub const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Longest name of an event.
const MAX_NAME: usize = 64;
/// Most names counted apart, over the few hundred of the program.
const MAX_NAMES: usize = 2000;
const OTHER: &str = "other";

/// Counts by name and by level.
#[derive(Debug, Default)]
struct Counts(Mutex<BTreeMap<String, [u64; 5]>>);

impl Counts {
    fn add(&self, name: &str, level: usize) {
        let mut counts = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let name = if is_name(name) && (counts.contains_key(name) || counts.len() < MAX_NAMES) {
            name
        } else {
            OTHER
        };
        if let Some(count) = counts.get_mut(name).and_then(|c| c.get_mut(level)) {
            *count = count.saturating_add(1);
        } else {
            let mut first = [0; 5];
            if let Some(count) = first.get_mut(level) {
                *count = 1;
            }
            counts.insert(name.to_owned(), first);
        }
    }

    fn all(&self) -> BTreeMap<String, [u64; 5]> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

static LOGGED: LazyLock<Counts> = LazyLock::new(Counts::default);
static AUDITED: LazyLock<Counts> = LazyLock::new(Counts::default);

/// Whether `name` is written like an event of the program.
fn is_name(name: &str) -> bool {
    name.len() <= MAX_NAME
        && name.contains('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.'))
}

/// Counts a record added to the audit chain.
pub fn audited(event: &str) {
    AUDITED.add(event, 0);
}

const LEVELS: [&str; 5] = ["error", "warn", "info", "debug", "trace"];

/// Counts the named events of the technical log.
#[derive(Debug, Default, Clone, Copy)]
pub struct EventCounter;

impl<S: Subscriber> Layer<S> for EventCounter {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        struct Name(usize);
        impl Visit for Name {
            fn record_str(&mut self, field: &Field, value: &str) {
                if field.name() == "event" {
                    LOGGED.add(value, self.0);
                }
            }

            fn record_debug(&mut self, _: &Field, _: &dyn std::fmt::Debug) {}
        }
        let level = match *event.metadata().level() {
            tracing::Level::ERROR => 0,
            tracing::Level::WARN => 1,
            tracing::Level::INFO => 2,
            tracing::Level::DEBUG => 3,
            tracing::Level::TRACE => 4,
        };
        event.record(&mut Name(level));
    }
}

/// Durations, in the buckets of [`BOUNDS_MS`].
#[derive(Debug)]
pub struct Durations {
    /// One per bound, then the longer ones.
    counts: [AtomicU64; BOUNDS_MS.len() + 1],
    total_us: AtomicU64,
}

/// Bounds of the buckets: 5 s is the longest opening that Ostena allows
/// itself.
const BOUNDS_MS: [u64; 8] = [50, 100, 250, 500, 1000, 2500, 5000, 10_000];

impl Durations {
    /// None yet.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            counts: [const { AtomicU64::new(0) }; BOUNDS_MS.len() + 1],
            total_us: AtomicU64::new(0),
        }
    }

    /// Adds one.
    pub fn observe(&self, took: Duration) {
        let bucket = BOUNDS_MS
            .iter()
            .position(|bound| took <= Duration::from_millis(*bound))
            .unwrap_or(BOUNDS_MS.len());
        if let Some(count) = self.counts.get(bucket) {
            count.fetch_add(1, Ordering::Relaxed);
        }
        let us = u64::try_from(took.as_micros()).unwrap_or(u64::MAX);
        self.total_us.fetch_add(us, Ordering::Relaxed);
    }
}

impl Default for Durations {
    fn default() -> Self {
        Self::new()
    }
}

/// What a family measures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Only grows, until the program starts again.
    Counter,
    /// Goes up and down.
    Gauge,
}

/// The text of a scrape.
#[derive(Debug, Default)]
pub struct Text(String);

impl Text {
    /// What every role says: the program, its events and its process.
    #[must_use]
    pub fn of(role: &str) -> Self {
        let mut text = Self::default();
        text.family(
            "ostena_build_info",
            Kind::Gauge,
            "Version et rôle du programme.",
        );
        text.sample(
            "ostena_build_info",
            &[("version", crate::VERSION), ("role", role)],
            1,
        );
        let name = "ostena_log_events_total";
        text.family(
            name,
            Kind::Counter,
            "Événements du journal technique, par nom et niveau.",
        );
        for (event, counts) in LOGGED.all() {
            for (level, count) in LEVELS.iter().zip(counts).filter(|(_, count)| *count > 0) {
                text.sample(name, &[("event", &event), ("level", level)], count);
            }
        }
        text.process();
        text
    }

    /// The records added to the audit chain by this process.
    pub fn audit(&mut self) {
        let name = "ostena_audit_events_total";
        self.family(
            name,
            Kind::Counter,
            "Enregistrements ajoutés à la chaîne d'audit, par événement.",
        );
        for (event, counts) in AUDITED.all() {
            self.sample(name, &[("event", &event)], counts[0]);
        }
    }

    /// Opens a family: its samples follow.
    pub fn family(&mut self, name: &str, kind: Kind, help: &str) {
        let kind = match kind {
            Kind::Counter => "counter",
            Kind::Gauge => "gauge",
        };
        self.head(name, kind, help);
    }

    fn head(&mut self, name: &str, kind: &str, help: &str) {
        let _ = writeln!(self.0, "# HELP {name} {help}\n# TYPE {name} {kind}");
    }

    /// One value of the family.
    pub fn sample(&mut self, name: &str, labels: &[(&str, &str)], value: impl std::fmt::Display) {
        self.0.push_str(name);
        for (i, (label, content)) in labels.iter().enumerate() {
            let _ = write!(self.0, "{}{label}=\"", if i == 0 { '{' } else { ',' });
            for c in content.chars() {
                match c {
                    '"' => self.0.push_str("\\\""),
                    '\\' => self.0.push_str("\\\\"),
                    '\n' => self.0.push_str("\\n"),
                    c => self.0.push(c),
                }
            }
            self.0.push('"');
        }
        if !labels.is_empty() {
            self.0.push('}');
        }
        let _ = writeln!(self.0, " {value}");
    }

    /// A family of one value.
    pub fn single(&mut self, name: &str, kind: Kind, help: &str, value: impl std::fmt::Display) {
        self.family(name, kind, help);
        self.sample(name, &[], value);
    }

    /// A family of durations, in seconds.
    pub fn durations(&mut self, name: &str, help: &str, durations: &Durations) {
        self.head(name, "histogram", help);
        let mut seen = 0_u64;
        for (i, count) in durations.counts.iter().enumerate() {
            seen = seen.saturating_add(count.load(Ordering::Relaxed));
            let bound = BOUNDS_MS
                .get(i)
                .map_or_else(|| "+Inf".to_owned(), |ms| seconds(ms * 1000));
            self.sample(&format!("{name}_bucket"), &[("le", &bound)], seen);
        }
        let total = seconds(durations.total_us.load(Ordering::Relaxed));
        self.sample(&format!("{name}_sum"), &[], total);
        self.sample(&format!("{name}_count"), &[], seen);
    }

    /// The process, under the names that dashboards already know.
    fn process(&mut self) {
        static STARTED: LazyLock<u64> = LazyLock::new(|| {
            let now = SystemTime::now().duration_since(UNIX_EPOCH);
            let up = std::fs::read_to_string("/proc/uptime").ok();
            let up = up
                .as_deref()
                .and_then(|up| up.split('.').next()?.parse().ok());
            let since = stat_field(19).map(|ticks| ticks / TICKS);
            let age = up
                .zip(since)
                .map_or(0, |(up, since): (u64, u64)| up.saturating_sub(since));
            now.map_or(0, |now| now.as_secs()).saturating_sub(age)
        });
        if let (Some(user), Some(system)) = (stat_field(11), stat_field(12)) {
            self.single(
                "process_cpu_seconds_total",
                Kind::Counter,
                "Temps de processeur consommé, en secondes.",
                seconds((user + system) * (1_000_000 / TICKS)),
            );
        }
        if let Ok(files) = std::fs::read_dir("/proc/self/fd") {
            self.single(
                "process_open_fds",
                Kind::Gauge,
                "Descripteurs de fichiers ouverts.",
                files.count(),
            );
        }
        self.single(
            "process_start_time_seconds",
            Kind::Gauge,
            "Démarrage du programme, en secondes Unix.",
            *STARTED,
        );
    }

    /// The answer to a scrape.
    #[must_use]
    pub fn finish(self) -> String {
        self.0
    }
}

/// Clock ticks of `/proc` in a second: 100 for every program, whatever the
/// kernel counts with.
const TICKS: u64 = 100;

/// Field `n` of `/proc/self/stat` after the name of the program, which may
/// hold spaces: 0 is the state.
fn stat_field(n: usize) -> Option<u64> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    stat.rsplit_once(") ")?
        .1
        .split(' ')
        .nth(n)?
        .trim()
        .parse()
        .ok()
}

/// Microseconds, written in seconds.
#[must_use]
pub fn seconds(us: u64) -> String {
    let text = format!("{}.{:06}", us / 1_000_000, us % 1_000_000);
    text.trim_end_matches('0').trim_end_matches('.').to_owned()
}

#[cfg(test)]
mod tests {
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::registry::Registry;

    use super::*;

    #[test]
    fn events_are_counted_by_name_and_never_by_value() {
        let subscriber = Registry::default().with(EventCounter);
        tracing::subscriber::with_default(subscriber, || {
            for _ in 0..3 {
                tracing::info!(event = "metrics_test.seen", user = "alice", "bonjour alice");
            }
            tracing::error!(event = "metrics_test.seen");
            tracing::warn!(event = "Alice Martin");
            tracing::warn!("sans nom");
        });
        audited("metrics_test.opened");
        let mut text = Text::of("core");
        text.audit();
        let text = text.finish();
        for line in [
            "ostena_log_events_total{event=\"metrics_test.seen\",level=\"info\"} 3",
            "ostena_log_events_total{event=\"metrics_test.seen\",level=\"error\"} 1",
            "ostena_log_events_total{event=\"other\",level=\"warn\"} 1",
            "ostena_audit_events_total{event=\"metrics_test.opened\"} 1",
        ] {
            assert!(text.lines().any(|l| l == line), "{line}\n{text}");
        }
        assert!(!text.to_lowercase().contains("alice"), "{text}");
    }

    #[test]
    fn names_are_bounded() {
        for (name, good) in [
            ("access.session_opened", true),
            ("web.tls12_admitted", true),
            ("sansdomaine", false),
            ("a.b c", false),
            ("a.É", false),
            ("", false),
        ] {
            assert_eq!(is_name(name), good, "{name}");
        }
        assert!(!is_name(&format!("a.{}", "b".repeat(63))));
        let counts = Counts::default();
        for i in 0..MAX_NAMES + 50 {
            counts.add(&format!("a.n{i}"), 2);
        }
        counts.add("a.n1", 2);
        let all = counts.all();
        assert_eq!(all.len(), MAX_NAMES + 1);
        assert_eq!(all[OTHER][2], 50);
        assert_eq!(all["a.n1"][2], 2);
    }

    #[test]
    fn labels_are_escaped() {
        let mut text = Text::default();
        text.sample("x", &[("a", "\"\\\n"), ("b", "é")], 1);
        assert_eq!(text.finish(), "x{a=\"\\\"\\\\\\n\",b=\"é\"} 1\n");
    }

    #[test]
    fn durations_are_cumulated() {
        let durations = Durations::new();
        for ms in [10, 50, 51, 4_000, 60_000] {
            durations.observe(Duration::from_millis(ms));
        }
        let mut text = Text::default();
        text.durations("d_seconds", "Durée.", &durations);
        let expected = "# HELP d_seconds Durée.\n# TYPE d_seconds histogram\n\
            d_seconds_bucket{le=\"0.05\"} 2\nd_seconds_bucket{le=\"0.1\"} 3\n\
            d_seconds_bucket{le=\"0.25\"} 3\nd_seconds_bucket{le=\"0.5\"} 3\n\
            d_seconds_bucket{le=\"1\"} 3\nd_seconds_bucket{le=\"2.5\"} 3\n\
            d_seconds_bucket{le=\"5\"} 4\nd_seconds_bucket{le=\"10\"} 4\n\
            d_seconds_bucket{le=\"+Inf\"} 5\nd_seconds_sum 64.111\nd_seconds_count 5\n";
        assert_eq!(text.finish(), expected);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn the_process_is_measured() {
        let text = Text::of("core").finish();
        let value = |name: &str| -> f64 {
            let line = text.lines().find(|l| l.starts_with(name)).unwrap();
            line.rsplit(' ').next().unwrap().parse().unwrap()
        };
        assert!(value("process_open_fds ") >= 3.0);
        assert!(value("process_cpu_seconds_total ") >= 0.0);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let age = now.as_secs_f64() - value("process_start_time_seconds ");
        assert!((-2.0..3600.0).contains(&age), "{age}");
    }
}
