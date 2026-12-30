//! Properties of the PDP (ADR-0022): the compiled decision equals a naive
//! reading of the rules, refusals win, and the result does not depend on
//! the order of the snapshot. The windows of the rules (ADR-0031) are drawn
//! in zones at a fixed offset, so that the oracle reads them with plain
//! arithmetic, minute by minute.

#![allow(
    clippy::unwrap_used,
    reason = "test generators and oracle outside #[test] functions"
)]

use std::cmp::Reverse;
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU16;

use ostena_policy::{
    AccountGroupId, AccountId, CatalogEntry, Code, CompiledPolicy, Decision, Effect, Function,
    Functions, MAX_SESSION_SECS, NamedDecision, NetworkId, Origin, Prefix, Protocol, Protocols,
    Request, Rule, RuleId, Schedule, ScheduleId, Slot, Snapshot, SourceNetwork, Subject, Target,
    UserGroupId, UserId, Weekdays,
};
use proptest::prelude::*;

const NOW: u64 = 10_000;

fn functions() -> impl Strategy<Value = Functions> {
    (0u32..1024).prop_map(|b| Functions::from_bits(b).unwrap())
}

/// Few values, so that rules tie on everything else.
fn limit() -> impl Strategy<Value = Option<NonZeroU16>> {
    prop::option::of((1u16..4).prop_map(|m| NonZeroU16::new(m).unwrap()))
}

fn protocol() -> impl Strategy<Value = Protocol> {
    prop::sample::select(Protocol::ALL.to_vec())
}

fn rule() -> impl Strategy<Value = Rule> {
    let subject = prop_oneof![
        (0u128..6).prop_map(|u| Subject::User(UserId(u))),
        (0u128..4).prop_map(|g| Subject::Group(UserGroupId(g))),
    ];
    let target = prop_oneof![
        (0u128..8).prop_map(|a| Target::Account(AccountId(a))),
        (0u128..4).prop_map(|g| Target::AccountGroup(AccountGroupId(g))),
    ];
    let effect = prop_oneof![
        6 => (functions(), 60u32..=43_200, limit()).prop_map(
            |(functions, max_session_secs, max_file_mib)| Effect::Allow {
                functions,
                max_session_secs,
                max_file_mib,
            },
        ),
        1 => Just(Effect::Deny),
        1 => functions()
            .prop_filter("some function", |f| !f.is_empty())
            .prop_map(Effect::DenyFunctions),
    ];
    let protocols =
        prop::collection::vec(protocol(), 1..4).prop_map(|v| v.into_iter().collect::<Protocols>());
    (
        0u128..40,
        subject,
        target,
        protocols,
        effect,
        NOW - 3_000..NOW + 3_000,
        1u64..6_000,
        prop::option::weighted(0.5, 0u128..SCHEDULES),
        prop::option::weighted(0.3, 0u128..2),
    )
        .prop_map(
            |(id, subject, target, protocols, effect, valid_from, length, schedule, network)| {
                Rule {
                    id: RuleId(id),
                    subject,
                    target,
                    protocols,
                    effect,
                    valid_from,
                    valid_until: valid_from + length,
                    schedule: schedule
                        .filter(|_| matches!(effect, Effect::Allow { .. }))
                        .map(ScheduleId),
                    network: network
                        .filter(|_| matches!(effect, Effect::Allow { .. }))
                        .map(NetworkId),
                }
            },
        )
}

/// Networks 0 and 1 exist in every snapshot: every other address, and the
/// lower half of them.
fn networks() -> Vec<SourceNetwork> {
    let odd = (0..8u8).map(|i| Prefix::new(IpAddr::from([10, 0, 0, 2 * i + 1]), 32).unwrap());
    vec![
        SourceNetwork {
            id: NetworkId(0),
            prefixes: odd.collect(),
        },
        SourceNetwork {
            id: NetworkId(1),
            prefixes: vec![Prefix::parse("10.0.0.0/29").unwrap()],
        },
    ]
}

/// Whether `rule` may be used from `origin`, by arithmetic on the last byte.
fn reaches(rule: &Rule, origin: Origin) -> bool {
    let last = match origin {
        Origin::Any => return true,
        Origin::Unknown => None,
        Origin::Address(IpAddr::V4(a)) => Some(a.octets()[3]),
        Origin::Address(IpAddr::V6(a)) => Some(a.octets()[15]),
    };
    match (rule.network, last) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(NetworkId(0)), Some(last)) => last % 2 == 1,
        (Some(_), Some(last)) => last < 8,
    }
}

fn origin() -> impl Strategy<Value = Origin> {
    prop_oneof![
        1 => Just(Origin::Any),
        1 => Just(Origin::Unknown),
        4 => (0u8..16).prop_map(|i| Origin::Address(IpAddr::from([10, 0, 0, i]))),
        1 => (0u8..16).prop_map(|i| Origin::Address(
            Ipv4Addr::new(10, 0, 0, i).to_ipv6_mapped().into())),
    ]
}

/// Windows 0 to `SCHEDULES - 1` exist in every snapshot.
const SCHEDULES: u128 = 3;

/// Zones at a fixed offset, and the offset in seconds.
const ZONES: [(&str, i64); 3] = [("UTC", 0), ("Etc/GMT-2", 7_200), ("Etc/GMT+5", -18_000)];

fn offset_of(name: &str) -> i64 {
    ZONES.iter().find(|(n, _)| *n == name).unwrap().1
}

fn slot() -> impl Strategy<Value = Slot> {
    (1u8..128, 0u16..1_440, 1u16..=1_440)
        .prop_filter("start other than end", |(_, s, e)| s != e)
        .prop_map(|(days, start, end)| Slot {
            days: Weekdays::from_bits(days).unwrap(),
            start,
            end,
        })
}

fn schedule(id: u128) -> impl Strategy<Value = Schedule> {
    (
        prop::sample::select(ZONES.to_vec()),
        any::<bool>(),
        prop::collection::vec(slot(), 1..4),
    )
        .prop_map(move |((zone, _), target_zone, slots)| Schedule {
            id: ScheduleId(id),
            time_zone: zone.to_owned(),
            target_zone,
            slots,
        })
}

/// Whether one of `slots` is open at `t`, in a zone `offset` seconds east
/// of UTC: the local day of the week and minute, read by arithmetic
/// (1 January 1970 was a Thursday).
fn open_at(slots: &[Slot], offset: i64, t: u64) -> bool {
    let local = i64::try_from(t).unwrap() + offset;
    let day = local.div_euclid(86_400);
    let minute = u16::try_from(local.rem_euclid(86_400) / 60).unwrap();
    let weekday = |d: i64| {
        let i = usize::try_from((d + 3).rem_euclid(7)).unwrap();
        ostena_policy::Weekday::ALL[i]
    };
    slots.iter().any(|s| {
        if s.end > s.start {
            s.days.contains(weekday(day)) && s.start <= minute && minute < s.end
        } else {
            (s.days.contains(weekday(day)) && minute >= s.start)
                || (s.days.contains(weekday(day - 1)) && minute < s.end)
        }
    })
}

/// The window of `rule` for `account` at `now`: `None` without window;
/// `Some(None)` closed; `Some(Some(until))` open until then, at most
/// `horizon`, found minute by minute (the offsets are whole hours, so the
/// window changes only on whole minutes).
#[allow(clippy::option_option, reason = "oracle: no window, closed, open")]
fn window_of(
    s: &Snapshot,
    rule: &Rule,
    account: AccountId,
    now: u64,
    horizon: u64,
) -> Option<Option<u64>> {
    let id = rule.schedule?;
    let schedule = s.schedules.iter().find(|x| x.id == id).unwrap();
    let zone = if schedule.target_zone {
        s.account_zones
            .iter()
            .find(|(a, _)| *a == account)
            .map_or(schedule.time_zone.as_str(), |(_, z)| z.as_str())
    } else {
        schedule.time_zone.as_str()
    };
    let offset = offset_of(zone);
    if !open_at(&schedule.slots, offset, now) {
        return Some(None);
    }
    let mut t = (now / 60 + 1) * 60;
    while t < horizon && open_at(&schedule.slots, offset, t) {
        t += 60;
    }
    Some(Some(t.min(horizon)))
}

fn snapshot() -> impl Strategy<Value = Snapshot> {
    (
        prop::collection::vec((0u128..4, 0u128..6), 0..16),
        prop::collection::vec((0u128..4, 0u128..8), 0..16),
        prop::collection::vec(rule(), 0..24),
        (schedule(0), schedule(1), schedule(2)),
        prop::collection::vec((0u128..9, prop::sample::select(ZONES.to_vec())), 0..4),
        prop::collection::vec((any::<prop::sample::Index>(), 0u128..7), 0..12),
    )
        .prop_map(|(ug, ag, mut rules, (s0, s1, s2), zones, suspended)| {
            rules.sort_by_key(|r| r.id);
            rules.dedup_by_key(|r| r.id);
            // Existing rules, any effect, and one the policy does not know.
            let mut suspended: Vec<_> = suspended
                .into_iter()
                .filter(|_| !rules.is_empty())
                .map(|(i, u)| (i.get(&rules).id, UserId(u)))
                .collect();
            suspended.push((RuleId(u128::MAX), UserId(0)));
            Snapshot {
                version: 1,
                user_groups: ug
                    .into_iter()
                    .map(|(g, u)| (UserGroupId(g), UserId(u)))
                    .collect(),
                account_groups: ag
                    .into_iter()
                    .map(|(g, a)| (AccountGroupId(g), AccountId(a)))
                    .collect(),
                rules,
                schedules: vec![s0, s1, s2],
                networks: networks(),
                account_zones: zones
                    .into_iter()
                    .map(|(a, (z, _))| (AccountId(a), z.to_owned()))
                    .collect(),
                suspended,
            }
        })
}

fn request() -> impl Strategy<Value = Request> {
    (
        0u128..7,
        0u128..9,
        protocol(),
        functions(),
        prop::sample::select(vec![0u32, 1, 2, 3, 1 << 16]),
        origin(),
        NOW - 3_500..NOW + 6_500,
    )
        .prop_map(
            |(u, a, protocol, wanted, wanted_file_mib, origin, now)| Request {
                user: UserId(u),
                account: AccountId(a),
                protocol,
                wanted,
                wanted_file_mib,
                origin,
                now,
            },
        )
}

/// Whether `rule` concerns the request, whatever its effect.
fn applies(s: &Snapshot, r: &Request, rule: &Rule) -> bool {
    rule.protocols.contains(r.protocol)
        && rule.valid_from <= r.now
        && r.now < rule.valid_until
        && match rule.subject {
            Subject::User(u) => u == r.user,
            Subject::Group(g) => s.user_groups.contains(&(g, r.user)),
        }
        && match rule.target {
            Target::Account(a) => a == r.account,
            Target::AccountGroup(g) => s.account_groups.contains(&(g, r.account)),
        }
}

/// The rules read one by one, without index.
fn naive(s: &Snapshot, r: &Request) -> Decision {
    let rules: Vec<&Rule> = s.rules.iter().filter(|rule| applies(s, r, rule)).collect();
    if let Some(d) = rules
        .iter()
        .filter(|r| r.effect == Effect::Deny)
        .map(|r| r.id)
        .min()
    {
        return Decision::Deny(ostena_policy::Denied {
            version: Some(1),
            code: Code::DeniedByRule,
            rule: Some(d),
        });
    }
    let taken = rules.iter().fold(Functions::NONE, |t, r| match r.effect {
        Effect::DenyFunctions(f) => t.union(f),
        _ => t,
    });
    let restricted_by = rules
        .iter()
        .filter(|r| matches!(r.effect, Effect::DenyFunctions(_)))
        .map(|r| r.id)
        .min();
    let wanted = r.wanted.for_protocol(r.protocol);
    let mut closed = None;
    let mut elsewhere = None;
    let mut suspended = None;
    let best = rules
        .iter()
        .filter_map(|rule| match rule.effect {
            Effect::Allow {
                functions,
                max_session_secs,
                max_file_mib,
            } => {
                if s.suspended.contains(&(rule.id, r.user)) {
                    suspended = suspended.min(Some(rule.id)).or(Some(rule.id));
                    return None;
                }
                if !reaches(rule, r.origin) {
                    elsewhere = elsewhere.min(Some(rule.id)).or(Some(rule.id));
                    return None;
                }
                let horizon = rule.valid_until.min(r.now + u64::from(MAX_SESSION_SECS));
                let window = window_of(s, rule, r.account, r.now, horizon);
                if window == Some(None) {
                    closed = closed.min(Some(rule.id)).or(Some(rule.id));
                    return None;
                }
                let window = window.flatten();
                Some((
                    rule,
                    functions.for_protocol(r.protocol),
                    (max_session_secs, max_file_mib),
                    window.unwrap_or(rule.valid_until),
                    window,
                ))
            }
            _ => None,
        })
        .max_by_key(|(rule, f, (m, file), until, _)| {
            // The strictest limit first; no limit is the least strict.
            let file = file.map_or(u32::from(u16::MAX) + 1, |m| m.get().into());
            (
                f.contains(wanted),
                file >= r.wanted_file_mib,
                *until,
                *m,
                Reverse(file),
                Reverse(rule.id),
            )
        });
    let Some((rule, functions, (max, max_file), until, window_until)) = best else {
        return Decision::Deny(ostena_policy::Denied {
            version: Some(1),
            code: if closed.is_some() {
                Code::OutsideWindow
            } else if elsewhere.is_some() {
                Code::OutsideNetwork
            } else {
                Code::NoRule
            },
            rule: closed.or(elsewhere).or(suspended),
        });
    };
    let granted = functions.difference(taken).for_protocol(r.protocol);
    Decision::Allow(ostena_policy::Allowed {
        version: 1,
        rule: rule.id,
        functions: granted,
        missing: wanted.difference(granted),
        restricted_by: (granted != functions).then_some(restricted_by).flatten(),
        max_session_secs: max.min(u32::try_from(until - r.now).unwrap()),
        max_file_mib: if granted.has(Function::Upload) || granted.has(Function::Download) {
            max_file
        } else {
            None
        },
        valid_until: rule.valid_until,
        window_until,
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn compiled_equals_naive(s in snapshot(), requests in prop::collection::vec(request(), 1..16)) {
        let policy = CompiledPolicy::compile(&s).unwrap();
        for r in &requests {
            prop_assert_eq!(policy.decide(r), naive(&s, r), "{:?}", r);
        }
    }

    #[test]
    fn the_catalogue_is_every_allowed_or_closed_access(s in snapshot(), user in 0u128..7, origin in origin(), now in NOW - 3_500..NOW + 6_500) {
        let policy = CompiledPolicy::compile(&s).unwrap();
        let mut expected = Vec::new();
        for account in 0u128..9 {
            for protocol in Protocol::ALL {
                let r = Request {
                    user: UserId(user),
                    account: AccountId(account),
                    protocol,
                    wanted: Functions::NONE,
                    wanted_file_mib: 0,
                    origin,
                    now,
                };
                match naive(&s, &r) {
                    Decision::Allow(a) => expected.push(CatalogEntry {
                        account: AccountId(account),
                        protocol,
                        max_session_secs: a.max_session_secs,
                        valid_until: a.valid_until,
                        window_closed: false,
                        elsewhere: false,
                    }),
                    // Out of its window: listed for an approval (ADR-0031).
                    // From elsewhere: listed, to say so (ADR-0064).
                    Decision::Deny(d) if matches!(d.code, Code::OutsideWindow | Code::OutsideNetwork) => {
                        let rule = s.rules.iter().find(|x| Some(x.id) == d.rule).unwrap();
                        expected.push(CatalogEntry {
                            account: AccountId(account),
                            protocol,
                            max_session_secs: 0,
                            valid_until: rule.valid_until,
                            window_closed: d.code == Code::OutsideWindow,
                            elsewhere: d.code == Code::OutsideNetwork,
                        });
                    }
                    Decision::Deny(_) => {}
                }
            }
        }
        prop_assert_eq!(policy.catalog(UserId(user), origin, now), expected);
    }

    /// The history (ADR-0040): both views give every decision that names a
    /// rule, and nothing else.
    #[test]
    fn the_views_of_a_user_and_of_an_account_give_every_named_decision(
        s in snapshot(),
        now in NOW - 3_500..NOW + 6_500,
    ) {
        let policy = CompiledPolicy::compile(&s).unwrap();
        let (mut by_user, mut by_account) = (Vec::new(), Vec::new());
        for user in (0u128..8).map(UserId) {
            by_user.extend(policy.decisions_of_user(user, now));
        }
        for account in (0u128..10).map(AccountId) {
            by_account.extend(policy.decisions_on_account(account, now));
        }
        by_account.sort_by_key(|d| (d.user, d.account, d.protocol));
        let mut expected = Vec::new();
        for user in (0u128..8).map(UserId) {
            for account in (0u128..10).map(AccountId) {
                for protocol in Protocol::ALL {
                    let decision = naive(&s, &Request {
                        user,
                        account,
                        protocol,
                        wanted: Functions::NONE,
                        wanted_file_mib: 0,
                        origin: Origin::Any,
                        now,
                    });
                    if !matches!(decision, Decision::Deny(d) if d.rule.is_none()) {
                        expected.push(NamedDecision { user, account, protocol, decision });
                    }
                }
            }
        }
        prop_assert_eq!(&by_user, &expected);
        prop_assert_eq!(by_account, expected);
    }

    #[test]
    fn order_of_the_snapshot_does_not_matter(s in snapshot(), r in request()) {
        let mut reversed = s.clone();
        reversed.rules.reverse();
        reversed.user_groups.reverse();
        reversed.account_groups.reverse();
        let a = CompiledPolicy::compile(&s).unwrap().decide(&r);
        let b = CompiledPolicy::compile(&reversed).unwrap().decide(&r);
        prop_assert_eq!(a, b);
    }

    #[test]
    fn a_refusal_always_wins(s in snapshot(), r in request()) {
        let mut with_deny = s.clone();
        with_deny.rules.push(Rule {
            id: RuleId(1_000),
            subject: Subject::User(r.user),
            target: Target::Account(r.account),
            protocols: Protocols::ALL,
            effect: Effect::Deny,
            valid_from: 0,
            valid_until: u64::MAX,
            schedule: None,
            network: None,
        });
        let decision = CompiledPolicy::compile(&with_deny).unwrap().decide(&r);
        let Decision::Deny(d) = decision else {
            return Err(TestCaseError::fail("allowed despite a refusal"));
        };
        prop_assert_eq!(d.code, Code::DeniedByRule);
    }

    /// A suspension takes the rule from its user, and changes nothing for
    /// anyone else (ADR-0040, section 10).
    #[test]
    fn a_suspension_concerns_one_user(
        s in snapshot(),
        r in request(),
        rule in any::<prop::sample::Index>(),
        user in 0u128..7,
    ) {
        prop_assume!(!s.rules.is_empty());
        let rule = rule.get(&s.rules).id;
        let mut with = s.clone();
        with.suspended.push((rule, UserId(user)));
        let before = CompiledPolicy::compile(&s).unwrap().decide(&r);
        let after = CompiledPolicy::compile(&with).unwrap().decide(&r);
        if r.user != UserId(user) {
            prop_assert_eq!(before, after);
        } else if let Decision::Allow(a) = after {
            prop_assert!(before.is_allowed());
            prop_assert_ne!(a.rule, rule);
        }
    }

    #[test]
    fn granted_functions_never_exceed_the_rule_or_the_protocol(s in snapshot(), r in request()) {
        if let Decision::Allow(a) = CompiledPolicy::compile(&s).unwrap().decide(&r) {
            let rule = s.rules.iter().find(|x| x.id == a.rule).unwrap();
            let Effect::Allow { functions, max_session_secs, max_file_mib } = rule.effect else {
                return Err(TestCaseError::fail("retained a refusal"));
            };
            prop_assert!(functions.contains(a.functions));
            prop_assert!(r.protocol.functions().contains(a.functions));
            prop_assert!(a.max_session_secs <= max_session_secs);
            // The limit on the files: that of the rule as soon as a transfer
            // is granted, never lifted nor taken from another rule.
            if a.functions.intersection(Functions::TRANSFER).is_empty() {
                prop_assert_eq!(a.max_file_mib, None);
            } else {
                prop_assert_eq!(a.max_file_mib, max_file_mib);
            }
            prop_assert!(r.now + u64::from(a.max_session_secs) <= rule.valid_until);
            if let Some(until) = a.window_until {
                // The session never outlives the window open when it starts.
                prop_assert!(r.now + u64::from(a.max_session_secs) <= until);
                prop_assert!(rule.schedule.is_some());
            }
        }
    }

    #[test]
    fn a_closed_window_or_another_network_never_allows(s in snapshot(), r in request()) {
        if let Decision::Allow(a) = CompiledPolicy::compile(&s).unwrap().decide(&r) {
            let rule = s.rules.iter().find(|x| x.id == a.rule).unwrap();
            let window = window_of(&s, rule, r.account, r.now, u64::MAX);
            prop_assert_ne!(window, Some(None));
            prop_assert!(reaches(rule, r.origin));
        }
    }
}
