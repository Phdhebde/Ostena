//! Cost of one PDP decision (ADR-0022): 10 000 rules and 50 000 resources
//! (two accounts each), 5 000 users in 500 groups, 1 000 groups of
//! accounts. Times each decision through [`Pdp::decide`] (lock and policy
//! clone included) and prints p50, p99 and the maximum, the compilation
//! time, and the heap held by the compiled policy (dhat). The criterion is
//! p99 < 1 ms; not a gate in CI (ADR-0005). Then times the catalogue of the
//! portal (every account and protocol a user may open) for 1 000 users.
//!
//! Windows (ADR-0031): one allowing rule in four has one of three windows
//! (office hours in Paris; evenings in the zone of the target, else New
//! York; nights across midnight in Tokyo), and one account in ten has a
//! zone of its own. The decisions are spread over a week, so that the
//! windows are open or closed.
//!
//! `cargo bench -p ostena-policy --bench decision`.

#![allow(
    clippy::expect_used,
    clippy::print_stdout,
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    reason = "benchmark binary: prints its results, fixed inputs"
)]

use std::hint::black_box;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ostena_policy::{
    AccountGroupId, AccountId, CompiledPolicy, Effect, Function, Functions, NetworkId, Origin, Pdp,
    Prefix, Protocol, Protocols, Request, Rule, RuleId, Schedule, ScheduleId, Slot, Snapshot,
    SourceNetwork, Subject, Target, UserGroupId, UserId, Weekday, Weekdays,
};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

const RESOURCES: u64 = 50_000;
const ACCOUNTS_PER_RESOURCE: u64 = 2;
const ACCOUNTS: u64 = RESOURCES * ACCOUNTS_PER_RESOURCE;
const USERS: u64 = 5_000;
const USER_GROUPS: u64 = 500;
const GROUPS_PER_USER: u64 = 10;
const ACCOUNT_GROUPS: u64 = 1_000;
const RULES: u64 = 10_000;
const DECISIONS: usize = 200_000;
const NOW: u64 = 1_800_000_000;

/// `SplitMix64`: deterministic inputs without a dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn snapshot(rng: &mut Rng) -> Snapshot {
    let mut user_groups = Vec::new();
    for u in 0..USERS {
        for _ in 0..GROUPS_PER_USER {
            user_groups.push((UserGroupId(rng.below(USER_GROUPS).into()), UserId(u.into())));
        }
    }
    // Each account in one group, one in four in a second one.
    let mut account_groups = Vec::new();
    for a in 0..ACCOUNTS {
        account_groups.push((
            AccountGroupId((a % ACCOUNT_GROUPS).into()),
            AccountId(a.into()),
        ));
        if a % 4 == 0 {
            account_groups.push((
                AccountGroupId(rng.below(ACCOUNT_GROUPS).into()),
                AccountId(a.into()),
            ));
        }
    }
    let allow = |functions: Functions| Effect::Allow {
        functions,
        max_session_secs: 3_600,
        max_file_mib: None,
    };
    let mut rules = Vec::new();
    for i in 0..RULES {
        let (subject, target, effect) = match i % 20 {
            // 80 %: group of users on a group of accounts.
            0..=15 => (
                Subject::Group(UserGroupId(rng.below(USER_GROUPS).into())),
                Target::AccountGroup(AccountGroupId(rng.below(ACCOUNT_GROUPS).into())),
                allow(Functions::TRANSFER.with(Function::PortForwarding)),
            ),
            // 10 %: one user on one account (the rights of ADR-0014).
            16 | 17 => (
                Subject::User(UserId(rng.below(USERS).into())),
                Target::Account(AccountId(rng.below(ACCOUNTS).into())),
                allow(Functions::NONE),
            ),
            // 5 %: refusals, 5 %: refusals of functions.
            18 => (
                Subject::Group(UserGroupId(rng.below(USER_GROUPS).into())),
                Target::Account(AccountId(rng.below(ACCOUNTS).into())),
                Effect::Deny,
            ),
            _ => (
                Subject::Group(UserGroupId(rng.below(USER_GROUPS).into())),
                Target::AccountGroup(AccountGroupId(rng.below(ACCOUNT_GROUPS).into())),
                Effect::DenyFunctions(Functions::NONE.with(Function::PortForwarding)),
            ),
        };
        let schedule = (matches!(effect, Effect::Allow { .. }) && i % 4 == 0)
            .then(|| ScheduleId(u128::from(i / 4 % 3)));
        rules.push(Rule {
            id: RuleId(i.into()),
            schedule,
            // One allowing rule in five is bound to a network (ADR-0064).
            network: (matches!(effect, Effect::Allow { .. }) && i % 5 == 0).then_some(NetworkId(0)),
            subject,
            target,
            protocols: Protocols::NONE.with(Protocol::Ssh).with(Protocol::Rdp),
            effect,
            valid_from: NOW - 86_400,
            valid_until: if matches!(effect, Effect::Allow { .. }) {
                NOW + 86_400 * 30
            } else {
                u64::MAX
            },
        });
    }
    let (schedules, account_zones) = windows();
    Snapshot {
        version: 1,
        user_groups,
        account_groups,
        rules,
        schedules,
        networks: vec![SourceNetwork {
            id: NetworkId(0),
            prefixes: (0..8u8)
                .filter_map(|i| Prefix::new([10, i, 0, 0].into(), 16))
                .collect(),
        }],
        account_zones,
        // Rights withdrawn from one user each (ADR-0040, section 10).
        suspended: (0..5_000u128).map(|i| (RuleId(i * 2), UserId(i))).collect(),
    }
}

/// The three windows of the rules and the zones of one account in ten.
fn windows() -> (Vec<Schedule>, Vec<(AccountId, String)>) {
    let schedule = |id: u128, zone: &str, target_zone: bool, slots: Vec<Slot>| Schedule {
        id: ScheduleId(id),
        time_zone: zone.to_owned(),
        target_zone,
        slots,
    };
    let schedules = vec![
        schedule(
            0,
            "Europe/Paris",
            false,
            vec![Slot {
                days: Weekday::WORKING_DAYS.into_iter().collect(),
                start: 8 * 60,
                end: 18 * 60,
            }],
        ),
        schedule(
            1,
            "America/New_York",
            true,
            vec![
                Slot {
                    days: Weekdays::ALL,
                    start: 18 * 60,
                    end: 22 * 60,
                },
                Slot {
                    days: Weekdays::NONE.with(Weekday::Saturday),
                    start: 9 * 60,
                    end: 12 * 60,
                },
            ],
        ),
        schedule(
            2,
            "Asia/Tokyo",
            false,
            vec![Slot {
                days: Weekdays::ALL,
                start: 22 * 60,
                end: 6 * 60,
            }],
        ),
    ];
    let zones = [
        "Europe/Berlin",
        "America/Chicago",
        "Australia/Sydney",
        "Asia/Kolkata",
    ];
    let account_zones = (0..ACCOUNTS)
        .step_by(10)
        .map(|a| (AccountId(a.into()), zones[(a / 10 % 4) as usize].to_owned()))
        .collect();
    (schedules, account_zones)
}

fn percentile(sorted: &[Duration], per_mille: usize) -> Duration {
    sorted[(sorted.len() - 1) * per_mille / 1000]
}

fn micros(d: Duration) -> f64 {
    d.as_secs_f64() * 1e6
}

fn main() {
    let _profiler = dhat::Profiler::builder().testing().build();
    let mut rng = Rng(0x0057_e4a0_0022);
    let snapshot = snapshot(&mut rng);
    let rules = snapshot.rules.len();
    let before = dhat::HeapStats::get();
    let start = Instant::now();
    let policy = CompiledPolicy::compile(&snapshot).expect("valid policy");
    let compile = start.elapsed();
    let after = dhat::HeapStats::get();
    let held = after.curr_bytes - before.curr_bytes;
    let peak = after.max_bytes.saturating_sub(before.curr_bytes);
    let stats = policy.stats();
    drop(snapshot);

    let pdp = Pdp::new();
    pdp.install(Arc::new(policy)).expect("first version");

    let requests: Vec<Request> = (0..DECISIONS)
        .map(|_| Request {
            user: UserId(rng.below(USERS).into()),
            account: AccountId(rng.below(ACCOUNTS).into()),
            protocol: if rng.below(2) == 0 {
                Protocol::Ssh
            } else {
                Protocol::Rdp
            },
            wanted: Functions::NONE,
            wanted_file_mib: 0,
            origin: Origin::Address([10, 7, 0, 1].into()),
            now: NOW + rng.below(7 * 86_400),
        })
        .collect();
    for r in requests.iter().take(10_000) {
        black_box(pdp.decide(black_box(r)));
    }
    let mut samples = Vec::with_capacity(DECISIONS);
    let mut allowed = 0usize;
    let allocations = dhat::HeapStats::get().total_blocks;
    for r in &requests {
        let start = Instant::now();
        let decision = pdp.decide(black_box(r));
        samples.push(start.elapsed());
        allowed += usize::from(black_box(decision).is_allowed());
    }
    let allocated = dhat::HeapStats::get().total_blocks - allocations;
    samples.sort_unstable();

    println!(
        "policy: {rules} rules, {} users in {} groups, {} accounts on {RESOURCES} resources in {} groups, {} windows, {} time zones",
        stats.users,
        stats.user_groups,
        stats.accounts,
        stats.account_groups,
        stats.schedules,
        stats.zones
    );
    println!("compilation: {compile:?}");
    println!(
        "heap held by the compiled policy: {:.1} MiB (peak during compilation: {:.1} MiB)",
        held as f64 / 1_048_576.0,
        peak as f64 / 1_048_576.0
    );
    println!(
        "decisions: {DECISIONS}, allowed {:.1} %, allocations {allocated}",
        allowed as f64 * 100.0 / DECISIONS as f64
    );
    println!(
        "pdp decision: p50 {:.2} µs, p99 {:.2} µs, max {:.2} µs",
        micros(percentile(&samples, 500)),
        micros(percentile(&samples, 990)),
        micros(samples[samples.len() - 1])
    );

    // The catalogue of the portal (ADR-0020, PR 16).
    let mut catalog = Vec::with_capacity(1_000);
    let mut entries = 0usize;
    for _ in 0..1_000 {
        let user = UserId(rng.below(USERS).into());
        let start = Instant::now();
        let found = pdp
            .catalog(black_box(user), Origin::Any, NOW)
            .map_or(0, |(_, e)| e.len());
        catalog.push(start.elapsed());
        entries += found;
    }
    catalog.sort_unstable();
    println!(
        "catalogue: {} entries on average, p50 {:.0} µs, p99 {:.0} µs, max {:.0} µs",
        entries / 1_000,
        micros(percentile(&catalog, 500)),
        micros(percentile(&catalog, 990)),
        micros(catalog[catalog.len() - 1])
    );
}
