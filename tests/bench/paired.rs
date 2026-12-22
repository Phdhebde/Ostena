//! Paired latency samples, shared by the access benches (included with
//! `#[path]`; docs/bancs.md gives the method).
//!
//! A bench gives two operations, one straight to the target and one through
//! Ostena. They run in turn, in the same process and at the same moment
//! (direct then through, through then direct, and so on): what a shared
//! runner does to one, it does to the other. The whole is repeated
//! [`Plan::repetitions`] times. Every sample is written, raw, to
//! `$OSTENA_BENCH_OUT` (JSON Lines); `cargo xtask bench` computes the
//! percentiles and compares them with the objectives, so that no bench has
//! statistics of its own.

#![allow(
    dead_code,
    unreachable_pub,
    clippy::expect_used,
    clippy::print_stdout,
    reason = "benchmark helper: each bench uses a part of it and prints its results"
)]

use std::fmt::Write as _;
use std::time::Duration;

/// How many samples.
#[derive(Debug, Clone, Copy)]
pub struct Plan {
    /// Repetitions of the whole measure.
    pub repetitions: usize,
    /// Pairs of samples per repetition.
    pub pairs: usize,
    /// Pairs run and dropped before the first repetition.
    pub warm_up: usize,
}

impl Plan {
    /// Round trips: 7 × 2 000 pairs.
    pub const ROUND_TRIP: Self = Self {
        repetitions: 7,
        pairs: 2_000,
        warm_up: 300,
    };
    /// Session setups: 5 × 40 pairs.
    pub const SETUP: Self = Self {
        repetitions: 5,
        pairs: 40,
        warm_up: 1,
    };
}

/// Runs `direct` and `through` in turn as `plan` says, and writes what they
/// measured under `bench` and `case`.
pub async fn paired(
    (bench, case): (&str, &str),
    plan: Plan,
    mut direct: impl AsyncFnMut() -> Duration,
    mut through: impl AsyncFnMut() -> Duration,
) {
    for _ in 0..plan.warm_up {
        direct().await;
        through().await;
    }
    for repetition in 0..plan.repetitions {
        let (mut d, mut t) = (
            Vec::with_capacity(plan.pairs),
            Vec::with_capacity(plan.pairs),
        );
        for pair in 0..plan.pairs {
            if pair % 2 == 0 {
                d.push(direct().await);
                t.push(through().await);
            } else {
                t.push(through().await);
                d.push(direct().await);
            }
        }
        write_repetition(bench, case, repetition, &d, &t);
    }
}

fn list(samples: &[Duration]) -> String {
    let mut out = String::with_capacity(samples.len() * 7);
    for (i, s) in samples.iter().enumerate() {
        let _ = write!(out, "{}{}", if i == 0 { "" } else { "," }, s.as_nanos());
    }
    out
}

fn p99(samples: &[Duration]) -> Duration {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let rank = (sorted.len() * 99).div_ceil(100).max(1);
    sorted.get(rank - 1).copied().unwrap_or_default()
}

fn write_repetition(
    bench: &str,
    case: &str,
    repetition: usize,
    direct: &[Duration],
    through: &[Duration],
) {
    println!(
        "{bench} {case} #{repetition}: {} pairs, p99 direct {:?}, through Ostena {:?}",
        direct.len(),
        p99(direct),
        p99(through),
    );
    let Some(path) = std::env::var_os("OSTENA_BENCH_OUT") else {
        return;
    };
    let line = format!(
        "{{\"bench\":\"{bench}\",\"case\":\"{case}\",\"repetition\":{repetition},\
         \"direct_ns\":[{}],\"through_ns\":[{}]}}\n",
        list(direct),
        list(through),
    );
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .and_then(|mut f| std::io::Write::write_all(&mut f, line.as_bytes()))
        .expect("OSTENA_BENCH_OUT");
}
