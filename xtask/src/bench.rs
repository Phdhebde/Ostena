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
    /// The portal end to end (tests/portal/e2e.sh).
    Portal,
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
pub(crate) const CRITERIA: [Criterion; 13] = [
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
];

/// The samples of one repetition, in nanoseconds, by order of measure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Repetition {
    pub(crate) bench: String,
    pub(crate) case: String,
    pub(crate) direct: Vec<u64>,
    pub(crate) through: Vec<u64>,
}

/// Reads one line written by a bench.
pub(crate) fn parse_line(line: &str) -> Result<Repetition, String> {
    let value = json::parse(line)?;
    let text = |key: &str| {
        value
            .get(key)
            .and_then(json::Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| format!("bench line without `{key}`"))
    };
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
        bench: text("bench")?,
        case: text("case")?,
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

/// The outcomes of a suite over the lines the benches wrote.
pub(crate) fn outcomes(suite: Suite, lines: &str) -> Result<Vec<Outcome>, String> {
    let all = lines
        .lines()
        .map(parse_line)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(CRITERIA
        .iter()
        .filter(|c| c.suite == suite)
        .map(|c| evaluate(c, &all))
        .collect())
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
pub(crate) fn annotation(outcomes: &[Outcome], machine: &str) -> String {
    let mut out = format!("::notice title=Bancs d'accès::{machine}");
    for o in outcomes {
        let _ = write!(
            out,
            "%0A{} : {} ms ({} ; direct {} ; via Ostena {})",
            o.criterion.label, o.value, o.samples, o.direct, o.through
        );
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
        let r = parse_line(
            r#"{"bench":"ssh","case":"round_trip","repetition":0,"direct_ns":[1,2],"through_ns":[3,4]}"#,
        )
        .unwrap();
        assert_eq!((r.bench.as_str(), r.case.as_str()), ("ssh", "round_trip"));
        assert_eq!((r.direct, r.through), (vec![1, 2], vec![3, 4]));
        assert!(parse_line(r#"{"bench":"ssh","case":"x","direct_ns":[1]}"#).is_err());
        assert!(
            parse_line(r#"{"bench":"ssh","case":"x","direct_ns":[-1],"through_ns":[]}"#).is_err()
        );
        assert!(parse_line("").is_err());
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
        let outcomes = outcomes(Suite::Native, &lines).unwrap();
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
