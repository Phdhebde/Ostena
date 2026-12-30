//! Proves that a decision does not allocate (dhat), through the PDP and on
//! the compiled policy. Alone in its file: dhat counts every allocation of
//! the process.
//! Without the test harness, whose own thread would allocate at times.

#![allow(clippy::unwrap_used, reason = "test setup")]

use std::hint::black_box;
use std::sync::Arc;

use ostena_policy::{
    AccountGroupId, AccountId, CompiledPolicy, Effect, Function, Functions, NetworkId, Origin, Pdp,
    Prefix, Protocol, Protocols, Request, Rule, RuleId, Schedule, ScheduleId, Slot, Snapshot,
    SourceNetwork, Subject, Target, UserGroupId, UserId, Weekdays,
};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

fn main() {
    let rules = (0..200u128)
        .map(|i| Rule {
            id: RuleId(i),
            subject: if i % 3 == 0 {
                Subject::User(UserId(i % 7))
            } else {
                Subject::Group(UserGroupId(i % 5))
            },
            target: if i % 2 == 0 {
                Target::Account(AccountId(i % 11))
            } else {
                Target::AccountGroup(AccountGroupId(i % 4))
            },
            protocols: Protocols::ALL,
            effect: match i % 10 {
                0 => Effect::Deny,
                1 => Effect::DenyFunctions(Functions::NONE.with(Function::PortForwarding)),
                _ => Effect::Allow {
                    functions: Functions::TRANSFER.with(Function::PortForwarding),
                    max_session_secs: 3_600,
                    max_file_mib: None,
                },
            },
            valid_from: 0,
            valid_until: 1_000_000,
            // One allowing rule in three has a window (ADR-0031).
            schedule: (i % 10 > 1 && i % 3 == 0).then_some(ScheduleId(u128::from(i % 2 == 0))),
            // One in four is bound to a network (ADR-0064).
            network: (i % 10 > 1 && i % 4 == 0).then_some(NetworkId(0)),
        })
        .collect();
    let snapshot = Snapshot {
        version: 1,
        user_groups: (0..20u128)
            .map(|u| (UserGroupId(u % 5), UserId(u % 7)))
            .collect(),
        account_groups: (0..30u128)
            .map(|a| (AccountGroupId(a % 4), AccountId(a % 11)))
            .collect(),
        rules,
        schedules: vec![
            Schedule {
                id: ScheduleId(0),
                time_zone: "Europe/Paris".to_owned(),
                target_zone: true,
                slots: vec![Slot {
                    days: Weekdays::ALL,
                    start: 0,
                    end: 600,
                }],
            },
            Schedule {
                id: ScheduleId(1),
                time_zone: "America/New_York".to_owned(),
                target_zone: false,
                slots: vec![Slot {
                    days: Weekdays::ALL,
                    start: 1_200,
                    end: 300,
                }],
            },
        ],
        networks: vec![SourceNetwork {
            id: NetworkId(0),
            prefixes: vec![
                Prefix::parse("2001:db8::/32").unwrap(),
                Prefix::parse("10.0.0.0/27").unwrap(),
            ],
        }],
        account_zones: vec![(AccountId(3), "Asia/Tokyo".to_owned())],
        suspended: (0..20u128)
            .map(|i| (RuleId(i * 3), UserId(i % 7)))
            .collect(),
    };
    let policy = Arc::new(CompiledPolicy::compile(&snapshot).unwrap());
    let pdp = Pdp::new();
    pdp.install(policy.clone()).unwrap();
    let requests: Vec<Request> = (0..64u128)
        .map(|i| Request {
            user: UserId(i % 8),
            account: AccountId(i % 12),
            protocol: Protocol::ALL[(i % 4) as usize],
            wanted: Functions::TRANSFER,
            wanted_file_mib: 0,
            origin: Origin::Address([10, 0, 0, u8::try_from(i).unwrap()].into()),
            now: 400_000 + u64::try_from(i).unwrap() * 7_919,
        })
        .collect();
    let mut allowed = 0;
    let _profiler = dhat::Profiler::builder().testing().build();
    for r in &requests {
        allowed += usize::from(pdp.decide(black_box(r)).is_allowed());
        allowed += usize::from(policy.decide(black_box(r)).is_allowed());
    }
    let stats = dhat::HeapStats::get();
    dhat::assert_eq!(stats.total_blocks, 0);
    assert!(allowed > 0);
}
