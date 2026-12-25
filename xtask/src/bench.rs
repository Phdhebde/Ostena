//! `cargo xtask bench`: runs the access benches, computes the percentiles
//! of their raw samples and compares them with the objectives NF-01 (added
//! latency) and NF-02 (session setup). An objective missed, or not
//! measured, fails the task. The method is in docs/bancs.md:
//!
//! - every sample through Ostena has its direct counterpart, taken in the
//!   same process at the same moment;
//! - **added latency**: p99 through Ostena minus p99 direct, computed for
//!   each repetition; the value is the median of the repetitions, and their
//!   extremes its confidence interval (for 7 independent repetitions, they
//!   hold the median with a probability of 1 − 2⁻⁶, 98 %). A disturbance of
//!   the runner has to spoil most of the repetitions to move the median;
//! - **setup**: p95 of all the setups through Ostena, in absolute terms.

use std::fmt::Write as _;

use crate::json;

/// Fewest repetitions, and samples per repetition, behind a p99.
const MIN_REPETITIONS: usize = 5;
const MIN_PAIRS: usize = 500;
/// Fewest setups behind a p95.
const MIN_SETUPS: usize = 40;

/// What is demanded of a case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Goal {
    /// At most this added at p99, in milliseconds.
    Added(u32),
    /// The same, shown without failing the task.
    Indicative(u32),
    /// A session in less than this at p95, in milliseconds.
    Setup(u32),
}

/// The suite a case belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Suite {
    /// The benches of the crates, on the loopback.
    Native,
    /// The portal end to end, one session at a time (tests/portal/e2e.sh).
    Portal,
    /// The same with up to 64 sessions at once.
    Load,
    /// 50 mixed sessions for hours, on the machine of an all-in-one node.
    /// Judged by the bench itself, not on latency (docs/bancs.md).
    Endurance,
    /// The RDP desktop of the portal through the Windows agent, in the
    /// laboratory (lab/bench-rdp.sh).
    Rdp,
}

/// One objective, tied to the samples of a bench.
#[derive(Debug)]
pub(crate) struct Criterion {
    pub(crate) suite: Suite,
    pub(crate) bench: &'static str,
    pub(crate) case: &'static str,
    pub(crate) label: &'static str,
    pub(crate) goal: Goal,
}

const fn criterion(
    suite: Suite,
    (bench, case): (&'static str, &'static str),
    label: &'static str,
    goal: Goal,
) -> Criterion {
    Criterion {
        suite,
        bench,
        case,
        label,
        goal,
    }
}

/// Every objective. A case absent from the results fails the task.
pub(crate) const CRITERIA: [Criterion; 33] = [
    criterion(
        Suite::Native,
        ("ssh", "round_trip"),
        "SSH natif : aller-retour de 64 octets",
        Goal::Added(3),
    ),
    criterion(
        Suite::Native,
        ("rdp", "key"),
        "RDP passthrough : frappe → trame d'un caractère",
        Goal::Added(5),
    ),
    criterion(
        Suite::Native,
        ("rdp", "row"),
        "RDP passthrough : frappe → trame de 31 Ko",
        Goal::Added(5),
    ),
    criterion(
        Suite::Native,
        ("vnc", "key"),
        "VNC natif : frappe → rectangle",
        Goal::Added(8),
    ),
    criterion(
        Suite::Native,
        ("rdp-browser", "key"),
        "RDP navigateur, part de l'agent : frappe → trame",
        Goal::Added(10),
    ),
    criterion(
        Suite::Native,
        ("vnc-browser", "key"),
        "VNC navigateur, part de l'agent : frappe → rectangle",
        Goal::Added(8),
    ),
    criterion(
        Suite::Native,
        ("tunnel", "quic"),
        "Tunnel agent-core (QUIC) : 64 octets",
        Goal::Indicative(1),
    ),
    criterion(
        Suite::Native,
        ("tunnel", "tcp"),
        "Tunnel agent-core (repli TCP) : 64 octets",
        Goal::Indicative(1),
    ),
    criterion(
        Suite::Native,
        ("ssh", "setup"),
        "SSH natif, sans le core : connexion → shell",
        Goal::Setup(5_000),
    ),
    criterion(
        Suite::Native,
        ("rdp", "setup"),
        "RDP passthrough, sans le core : connexion → canal graphique",
        Goal::Setup(5_000),
    ),
    criterion(
        Suite::Native,
        ("vnc", "setup"),
        "VNC natif, sans le core : connexion → premier écran",
        Goal::Setup(5_000),
    ),
    criterion(
        Suite::Portal,
        ("portal", "key"),
        "Navigateur (terminal SSH), dans la page : frappe → écho",
        Goal::Added(10),
    ),
    criterion(
        Suite::Portal,
        ("portal", "setup"),
        "Navigateur (terminal SSH) : clic → première sortie",
        Goal::Setup(5_000),
    ),
    criterion(
        Suite::Portal,
        ("portal-vnc", "key"),
        "Navigateur (bureau VNC), dans la page : frappe → image dessinée",
        Goal::Added(8),
    ),
    criterion(
        Suite::Portal,
        ("portal-vnc", "key-received"),
        "Navigateur (bureau VNC), dans la page : frappe → image reçue",
        Goal::Indicative(8),
    ),
    criterion(
        Suite::Portal,
        ("portal-vnc", "setup"),
        "Navigateur (bureau VNC) : clic → première image dessinée",
        Goal::Setup(5_000),
    ),
    // One session, then half of what an agent accepts by default, then all
    // of it: the last only shown, one machine being too small for it.
    criterion(
        Suite::Load,
        ("load-1", "terminal"),
        "1 session : terminal SSH du portail",
        Goal::Added(10),
    ),
    criterion(
        Suite::Load,
        ("load-1", "vnc"),
        "1 session : bureau VNC du portail, dessiné",
        Goal::Added(8),
    ),
    criterion(
        Suite::Load,
        ("load-1", "vnc-received"),
        "1 session : bureau VNC du portail, reçu",
        Goal::Indicative(8),
    ),
    criterion(
        Suite::Load,
        ("load-1", "native"),
        "1 session : SSH natif (OpenSSH)",
        Goal::Added(3),
    ),
    criterion(
        Suite::Load,
        ("load-32", "terminal"),
        "32 sessions : terminal SSH du portail",
        Goal::Added(10),
    ),
    criterion(
        Suite::Load,
        ("load-32", "vnc"),
        "32 sessions : bureau VNC du portail, dessiné",
        Goal::Added(8),
    ),
    criterion(
        Suite::Load,
        ("load-32", "vnc-received"),
        "32 sessions : bureau VNC du portail, reçu",
        Goal::Indicative(8),
    ),
    criterion(
        Suite::Load,
        ("load-32", "native"),
        "32 sessions : SSH natif (OpenSSH)",
        Goal::Added(3),
    ),
    criterion(
        Suite::Load,
        ("load-64", "terminal"),
        "64 sessions : terminal SSH du portail",
        Goal::Indicative(10),
    ),
    criterion(
        Suite::Load,
        ("load-64", "vnc"),
        "64 sessions : bureau VNC du portail, dessiné",
        Goal::Indicative(8),
    ),
    criterion(
        Suite::Load,
        ("load-64", "vnc-received"),
        "64 sessions : bureau VNC du portail, reçu",
        Goal::Indicative(8),
    ),
    criterion(
        Suite::Load,
        ("load-64", "native"),
        "64 sessions : SSH natif (OpenSSH)",
        Goal::Indicative(3),
    ),
    criterion(
        Suite::Rdp,
        ("portal-rdp", "key"),
        "Navigateur (bureau RDP), agent Windows : frappe → image dessinée",
        Goal::Added(10),
    ),
    criterion(
        Suite::Rdp,
        ("portal-rdp", "key-received"),
        "Navigateur (bureau RDP), agent Windows : frappe → image reçue",
        Goal::Indicative(10),
    ),
    criterion(
        Suite::Rdp,
        ("portal-rdp", "setup"),
        "Navigateur (bureau RDP), agent Windows : clic → première image dessinée",
        Goal::Setup(5_000),
    ),
    criterion(
        Suite::Rdp,
        ("load-rdp-16", "key"),
        "16 bureaux RDP à la fois : frappe → image dessinée",
        Goal::Added(10),
    ),
    criterion(
        Suite::Rdp,
        ("load-rdp-32", "key"),
        "32 bureaux RDP à la fois : frappe → image dessinée",
        Goal::Indicative(10),
    ),
];

/// The samples of one repetition, in nanoseconds, by order of measure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Repetition {
    pub(crate) bench: String,
    pub(crate) case: String,
    pub(crate) direct: Vec<u64>,
    pub(crate) through: Vec<u64>,
}

/// CPU and memory of a process during a bench, or of the whole machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Usage {
    pub(crate) bench: String,
    pub(crate) process: String,
    pub(crate) sessions: u64,
    /// Thousandths of one processor.
    pub(crate) cpu_milli: u64,
    pub(crate) rss_kib: u64,
}

/// What the load of a bench saw, for one kind of session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Load {
    pub(crate) bench: String,
    pub(crate) kind: String,
    pub(crate) sessions: u64,
    pub(crate) keys: u64,
    pub(crate) p50_us: u64,
    pub(crate) p99_us: u64,
    /// p99 of the delay of the event loop of the load itself.
    pub(crate) lag_p99_us: u64,
}

/// What the benches wrote.
#[derive(Debug, Default)]
pub(crate) struct Results {
    pub(crate) repetitions: Vec<Repetition>,
    pub(crate) usages: Vec<Usage>,
    pub(crate) loads: Vec<Load>,
}

/// Reads every line the benches of a run wrote.
pub(crate) fn read(lines: &str) -> Result<Results, String> {
    let mut results = Results::default();
    for line in lines.lines() {
        let value = json::parse(line)?;
        let number = |key: &str| {
            value
                .get(key)
                .and_then(json::Value::as_u64)
                .ok_or_else(|| format!("bench line without number `{key}`"))
        };
        if value.get("usage").is_some() {
            results.usages.push(Usage {
                bench: text(&value, "usage")?,
                process: text(&value, "process")?,
                sessions: number("sessions")?,
                cpu_milli: number("cpu_milli")?,
                rss_kib: number("rss_kib")?,
            });
        } else if value.get("load").is_some() {
            results.loads.push(Load {
                bench: text(&value, "load")?,
                kind: text(&value, "kind")?,
                sessions: number("sessions")?,
                keys: number("keys")?,
                p50_us: number("p50_us")?,
                p99_us: number("p99_us")?,
                lag_p99_us: number("lag_p99_us")?,
            });
        } else {
            results.repetitions.push(samples_of(&value)?);
        }
    }
    Ok(results)
}

fn text(value: &json::Value, key: &str) -> Result<String, String> {
    value
        .get(key)
        .and_then(json::Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| format!("bench line without `{key}`"))
}

/// The samples of one line.
fn samples_of(value: &json::Value) -> Result<Repetition, String> {
    let samples = |key: &str| {
        value
            .get(key)
            .and_then(json::Value::as_array)
            .and_then(|items| {
                items
                    .iter()
                    .map(json::Value::as_u64)
                    .collect::<Option<Vec<_>>>()
            })
            .ok_or_else(|| format!("bench line without samples `{key}`"))
    };
    Ok(Repetition {
        bench: text(value, "bench")?,
        case: text(value, "case")?,
        direct: samples("direct_ns")?,
        through: samples("through_ns")?,
    })
}

/// Nearest-rank percentile of `samples`; 0 without samples.
fn percentile(samples: &[u64], percent: usize) -> u64 {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let rank = (sorted.len() * percent).div_ceil(100).max(1);
    sorted.get(rank - 1).copied().unwrap_or(0)
}

/// `a - b`, in nanoseconds.
fn minus(a: u64, b: u64) -> i64 {
    i64::try_from(a)
        .unwrap_or(i64::MAX)
        .saturating_sub(i64::try_from(b).unwrap_or(i64::MAX))
}

/// Median and extremes over the repetitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Spread {
    pub(crate) median: i64,
    pub(crate) low: i64,
    pub(crate) high: i64,
}

impl Spread {
    fn of(mut values: Vec<i64>) -> Option<Self> {
        values.sort_unstable();
        // Of an even number, the higher of the two in the middle.
        Some(Self {
            median: *values.get(values.len() / 2)?,
            low: *values.first()?,
            high: *values.last()?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    Met,
    Exceeded,
    /// Nothing measured, or too little to say.
    NotMeasured,
}

/// A criterion and what was measured for it.
#[derive(Debug)]
pub(crate) struct Outcome {
    pub(crate) criterion: &'static Criterion,
    pub(crate) state: State,
    samples: String,
    direct: String,
    through: String,
    value: String,
}

fn ms(ns: i64) -> String {
    let us = ns / 1_000;
    format!(
        "{}{},{:03}",
        if us < 0 { "-" } else { "" },
        us.abs() / 1_000,
        us.abs() % 1_000
    )
}

fn unsigned_ms(ns: u64) -> String {
    ms(minus(ns, 0))
}

fn quantiles(samples: &[u64], high: usize) -> String {
    if samples.is_empty() {
        return "—".to_owned();
    }
    format!(
        "{} / {} / {}",
        unsigned_ms(percentile(samples, 50)),
        unsigned_ms(percentile(samples, high)),
        unsigned_ms(percentile(samples, 100)),
    )
}

/// The outcome of `criterion` over all the repetitions read.
pub(crate) fn evaluate(criterion: &'static Criterion, all: &[Repetition]) -> Outcome {
    let mine: Vec<&Repetition> = all
        .iter()
        .filter(|r| r.bench == criterion.bench && r.case == criterion.case)
        .collect();
    let pooled = |side: fn(&Repetition) -> &Vec<u64>| -> Vec<u64> {
        mine.iter().flat_map(|r| side(r).iter().copied()).collect()
    };
    let (direct, through) = (pooled(|r| &r.direct), pooled(|r| &r.through));
    let mut outcome = Outcome {
        criterion,
        state: State::NotMeasured,
        samples: format!("{} × {}", mine.len(), through.len() / mine.len().max(1)),
        direct: String::new(),
        through: String::new(),
        value: "—".to_owned(),
    };
    let within = |value: i64, bound_ms: u32| {
        if value <= i64::from(bound_ms) * 1_000_000 {
            State::Met
        } else {
            State::Exceeded
        }
    };
    match criterion.goal {
        Goal::Added(bound) | Goal::Indicative(bound) => {
            outcome.direct = quantiles(&direct, 99);
            outcome.through = quantiles(&through, 99);
            let enough = mine.len() >= MIN_REPETITIONS
                && mine
                    .iter()
                    .all(|r| r.through.len() >= MIN_PAIRS && r.direct.len() == r.through.len());
            let added = Spread::of(
                mine.iter()
                    .map(|r| minus(percentile(&r.through, 99), percentile(&r.direct, 99)))
                    .collect(),
            );
            if let Some(added) = added {
                outcome.value = format!(
                    "**{}** [{} ; {}]",
                    ms(added.median),
                    ms(added.low),
                    ms(added.high)
                );
                if enough {
                    outcome.state = within(added.median, bound);
                }
            }
        }
        Goal::Setup(bound) => {
            outcome.direct = quantiles(&direct, 95);
            outcome.through = quantiles(&through, 95);
            let p95 = percentile(&through, 95);
            if !through.is_empty() {
                outcome.value = format!("**{}**", unsigned_ms(p95));
            }
            if through.len() >= MIN_SETUPS {
                outcome.state = within(minus(p95, 0), bound);
            }
        }
    }
    outcome
}

/// The outcomes of a suite over what the benches wrote.
pub(crate) fn outcomes(suite: Suite, results: &Results) -> Vec<Outcome> {
    CRITERIA
        .iter()
        .filter(|c| c.suite == suite)
        .map(|c| evaluate(c, &results.repetitions))
        .collect()
}

/// `milli` thousandths, as « 1,23 ».
fn hundredths(milli: u64) -> String {
    let rounded = (milli + 5) / 10;
    format!("{},{:02}", rounded / 100, rounded % 100)
}

/// The Markdown tables of the resources used, and of what the load saw.
pub(crate) fn resources(results: &Results) -> String {
    let mut out = String::new();
    if !results.usages.is_empty() {
        out.push_str(
            "\n### Ressources pendant la mesure\n\n\
             | Banc | Sessions | Processus | Processeur (cœurs) | Mémoire résidente (Mio) |\n\
             |---|---|---|---|---|\n",
        );
        for u in &results.usages {
            let memory = if u.rss_kib == 0 {
                "—".to_owned()
            } else {
                (u.rss_kib / 1024).to_string()
            };
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {memory} |",
                u.bench,
                u.sessions,
                u.process,
                hundredths(u.cpu_milli),
            );
        }
    }
    if !results.loads.is_empty() {
        out.push_str(
            "\n### Vu par la charge (aller-retour complet, cible et générateur compris)\n\n\
             | Banc | Sessions | Frappes | p50 / p99 (ms) | Retard propre du générateur, p99 (ms) |\n\
             |---|---|---|---|---|\n",
        );
        for l in &results.loads {
            let _ = writeln!(
                out,
                "| {} | {} {} | {} | {} / {} | {} |",
                l.bench,
                l.sessions,
                l.kind,
                l.keys,
                unsigned_ms(l.p50_us * 1_000),
                unsigned_ms(l.p99_us * 1_000),
                unsigned_ms(l.lag_p99_us * 1_000),
            );
        }
    }
    out
}

/// The objectives missed or not measured, one message each.
pub(crate) fn failures(outcomes: &[Outcome]) -> Vec<String> {
    outcomes
        .iter()
        .filter(|o| !matches!(o.criterion.goal, Goal::Indicative(_)))
        .filter_map(|o| match o.state {
            State::Met => None,
            State::Exceeded => Some(format!(
                "{} : seuil dépassé, {}",
                o.criterion.label, o.value
            )),
            State::NotMeasured => Some(format!(
                "{} : non mesuré ({} échantillons)",
                o.criterion.label, o.samples
            )),
        })
        .collect()
}

/// The outcomes as an annotation of the run: read from the API of GitHub,
/// without opening the job.
pub(crate) fn annotation(outcomes: &[Outcome], results: &Results, machine: &str) -> String {
    let mut out = format!("::notice title=Bancs d'accès::{machine}");
    for o in outcomes {
        let _ = write!(
            out,
            "%0A{} : {} ms ({} ; direct {} ; via Ostena {})",
            o.criterion.label, o.value, o.samples, o.direct, o.through
        );
    }
    for line in resources(results).lines().filter(|l| l.starts_with("| ")) {
        let _ = write!(out, "%0A{line}");
    }
    out
}

/// The Markdown tables of the outcomes.
pub(crate) fn markdown(outcomes: &[Outcome], machine: &str) -> String {
    let mut out = format!("## Bancs d'accès (NF-01, NF-02)\n\nMachine : {machine}.\n");
    let state = |o: &Outcome| match (o.state, o.criterion.goal) {
        (State::Met, _) => "tenu",
        (State::Exceeded, Goal::Indicative(_)) => "dépassé (indicatif)",
        (State::Exceeded, _) => "**dépassé**",
        (State::NotMeasured, _) => "**non mesuré**",
    };
    let mut table = |title: &str, columns: &str, setup: bool| {
        let rows: Vec<&Outcome> = outcomes
            .iter()
            .filter(|o| matches!(o.criterion.goal, Goal::Setup(_)) == setup)
            .collect();
        if rows.is_empty() {
            return;
        }
        let _ = write!(
            out,
            "\n### {title}\n\n{columns}\n|---|---|---|---|---|---|---|\n"
        );
        for o in rows {
            let goal = match o.criterion.goal {
                Goal::Added(bound) => format!("≤ {bound} ms"),
                Goal::Indicative(bound) => format!("≤ {bound} ms (indicatif)"),
                Goal::Setup(bound) => format!("< {} s", bound / 1_000),
            };
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} | {goal} | {} |",
                o.criterion.label,
                o.samples,
                o.direct,
                o.through,
                o.value,
                state(o),
            );
        }
    };
    table(
        "Latence ajoutée",
        "| Mesure | Répétitions × paires | Direct p50 / p99 / max (ms) | \
         Par Ostena p50 / p99 / max (ms) | Ajout au p99, médiane [extrêmes] (ms) | Objectif | État |",
        false,
    );
    table(
        "Établissement",
        "| Mesure | Répétitions × sessions | Direct p50 / p95 / max (ms) | \
         Par Ostena p50 / p95 / max (ms) | p95 par Ostena (ms) | Objectif | État |",
        true,
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: u64 = 1_000_000;

    fn of(bench: &str, case: &str) -> &'static Criterion {
        CRITERIA
            .iter()
            .find(|c| c.bench == bench && c.case == case)
            .unwrap()
    }

    /// `pairs` pairs: `direct` ms and `added` ms more through Ostena.
    fn repetition(bench: &str, case: &str, pairs: usize, direct: u64, added: u64) -> Repetition {
        Repetition {
            bench: bench.into(),
            case: case.into(),
            direct: vec![direct * MS; pairs],
            through: vec![(direct + added) * MS; pairs],
        }
    }

    #[test]
    fn a_line_is_read_and_a_broken_one_refused() {
        let mut all = read(
            r#"{"bench":"ssh","case":"round_trip","repetition":0,"direct_ns":[1,2],"through_ns":[3,4]}"#,
        )
        .unwrap();
        let r = all.repetitions.remove(0);
        assert_eq!((r.bench.as_str(), r.case.as_str()), ("ssh", "round_trip"));
        assert_eq!((r.direct, r.through), (vec![1, 2], vec![3, 4]));
        assert!(read(r#"{"bench":"ssh","case":"x","direct_ns":[1]}"#).is_err());
        assert!(read(r#"{"bench":"ssh","case":"x","direct_ns":[-1],"through_ns":[]}"#).is_err());
        assert!(read("not json").is_err());
        assert!(read(r#"{"usage":"load-32","process":"core","sessions":32}"#).is_err());
    }

    #[test]
    fn the_resources_and_the_load_are_shown_and_never_judged() {
        let results = read(concat!(
            r#"{"usage":"load-32","process":"core","sessions":32,"cpu_milli":1234,"rss_kib":51200}"#,
            "\n",
            r#"{"usage":"load-32","process":"machine","sessions":32,"cpu_milli":3999,"rss_kib":0}"#,
            "\n",
            r#"{"load":"load-32","kind":"vnc","sessions":8,"keys":900,"p50_us":1500,"p99_us":9000,"lag_p99_us":1100}"#,
        ))
        .unwrap();
        let text = resources(&results);
        assert!(
            text.contains("| load-32 | 32 | core | 1,23 | 50 |"),
            "{text}"
        );
        assert!(
            text.contains("| load-32 | 32 | machine | 4,00 | — |"),
            "{text}"
        );
        assert!(
            text.contains("| load-32 | 8 vnc | 900 | 1,500 / 9,000 | 1,100 |"),
            "{text}"
        );
        assert_eq!(resources(&Results::default()), "");
        // Nothing measured for the load: its objectives are missed.
        let missed = failures(&outcomes(Suite::Load, &results));
        assert_eq!(missed.len(), 6, "{missed:?}");
    }

    #[test]
    fn the_largest_load_is_shown_without_being_judged() {
        let all: Vec<_> = (0..7)
            .map(|_| repetition("load-64", "native", 500, 1, 9))
            .collect();
        let outcome = evaluate(of("load-64", "native"), &all);
        assert_eq!(outcome.state, State::Exceeded);
        assert_eq!(failures(&[outcome]), Vec::<String>::new());
        let all: Vec<_> = (0..7)
            .map(|_| repetition("load-32", "native", 500, 1, 9))
            .collect();
        assert_eq!(
            failures(&[evaluate(of("load-32", "native"), &all)]).len(),
            1
        );
    }

    #[test]
    fn percentiles_are_nearest_rank() {
        let samples: Vec<u64> = (1..=200).rev().collect();
        assert_eq!(percentile(&samples, 50), 100);
        assert_eq!(percentile(&samples, 99), 198);
        assert_eq!(percentile(&samples, 100), 200);
        assert_eq!(percentile(&[], 99), 0);
        assert_eq!(percentile(&[7], 1), 7);
    }

    #[test]
    fn the_added_latency_is_what_is_judged_not_the_absolute_one() {
        let slow: Vec<_> = (0..7)
            .map(|_| repetition("ssh", "round_trip", 500, 40, 2))
            .collect();
        assert_eq!(evaluate(of("ssh", "round_trip"), &slow).state, State::Met);
        let over: Vec<_> = (0..7)
            .map(|_| repetition("ssh", "round_trip", 500, 1, 4))
            .collect();
        let outcome = evaluate(of("ssh", "round_trip"), &over);
        assert_eq!(outcome.state, State::Exceeded);
        assert_eq!(outcome.value, "**4,000** [4,000 ; 4,000]");
    }

    #[test]
    fn a_disturbed_minority_does_not_move_the_verdict_a_majority_does() {
        let run = |disturbed: usize| {
            let all: Vec<_> = (0..7)
                .map(|i| {
                    repetition(
                        "ssh",
                        "round_trip",
                        500,
                        1,
                        if i < disturbed { 50 } else { 1 },
                    )
                })
                .collect();
            evaluate(of("ssh", "round_trip"), &all)
        };
        let outcome = run(3);
        assert_eq!(outcome.state, State::Met);
        // Seen all the same.
        assert_eq!(outcome.value, "**1,000** [1,000 ; 50,000]");
        assert_eq!(run(4).state, State::Exceeded);
    }

    #[test]
    fn two_percent_of_slow_round_trips_are_seen() {
        let all: Vec<_> = (0..7)
            .map(|_| {
                let mut r = repetition("rdp", "key", 1_000, 1, 0);
                for sample in r.through.iter_mut().step_by(50) {
                    *sample += 20 * MS;
                }
                r
            })
            .collect();
        assert_eq!(evaluate(of("rdp", "key"), &all).state, State::Exceeded);
    }

    #[test]
    fn too_few_samples_are_not_a_success() {
        let c = of("ssh", "round_trip");
        assert_eq!(evaluate(c, &[]).state, State::NotMeasured);
        let few: Vec<_> = (0..4)
            .map(|_| repetition("ssh", "round_trip", 500, 1, 0))
            .collect();
        assert_eq!(evaluate(c, &few).state, State::NotMeasured);
        let short: Vec<_> = (0..7)
            .map(|_| repetition("ssh", "round_trip", 499, 1, 0))
            .collect();
        assert_eq!(evaluate(c, &short).state, State::NotMeasured);
        let setups = [repetition("ssh", "setup", 39, 1, 1)];
        assert_eq!(
            evaluate(of("ssh", "setup"), &setups).state,
            State::NotMeasured
        );
    }

    #[test]
    fn setups_are_judged_at_p95() {
        let mut r = repetition("rdp", "setup", 100, 100, 400);
        for sample in r.through.iter_mut().take(5) {
            *sample = 9_000 * MS;
        }
        assert_eq!(
            evaluate(of("rdp", "setup"), std::slice::from_ref(&r)).state,
            State::Met
        );
        r.through[5] = 9_000 * MS;
        assert_eq!(evaluate(of("rdp", "setup"), &[r]).state, State::Exceeded);
    }

    #[test]
    fn a_missing_case_fails_and_an_indicative_one_does_not() {
        let mut lines = String::new();
        for c in CRITERIA.iter().filter(|c| c.suite == Suite::Native) {
            if c.bench == "vnc" && c.case == "key" {
                continue;
            }
            // 2 ms added: over the indicative objective of the tunnel only.
            let samples = |ns: u64| vec![ns.to_string(); 500].join(",");
            for _ in 0..7 {
                let _ = writeln!(
                    lines,
                    r#"{{"bench":"{}","case":"{}","direct_ns":[{}],"through_ns":[{}]}}"#,
                    c.bench,
                    c.case,
                    samples(MS),
                    samples(3 * MS)
                );
            }
        }
        let outcomes = outcomes(Suite::Native, &read(&lines).unwrap());
        let failures = failures(&outcomes);
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(failures[0].contains("VNC natif : frappe → rectangle : non mesuré"));
        let text = markdown(&outcomes, "banc");
        assert!(
            text.contains("| ≤ 1 ms (indicatif) | dépassé (indicatif) |"),
            "{text}"
        );
        assert!(text.contains("| ≤ 8 ms | **non mesuré** |"), "{text}");
        assert!(text.contains("| **3,000** | < 5 s | tenu |"), "{text}");
    }

    #[test]
    fn negative_additions_keep_their_sign() {
        assert_eq!(ms(-1_234_567), "-1,234");
        assert_eq!(ms(-500_000), "-0,500");
        assert_eq!(ms(12_345_678), "12,345");
    }
}
