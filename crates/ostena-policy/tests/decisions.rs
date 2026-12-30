//! Decisions of the PDP on small policies (ADR-0022).

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helpers outside #[test] functions"
)]

use std::sync::Arc;

use ostena_policy::{
    AccountGroupId, AccountId, Code, CompiledPolicy, Decision, Effect, Function, Functions, NO_END,
    NetworkId, Origin, Pdp, PolicyError, Prefix, Protocol, Protocols, Request, Rule, RuleId,
    Schedule, ScheduleId, Snapshot, SourceNetwork, Subject, Target, UserGroupId, UserId,
};

const NOW: u64 = 1_800_000_000;
const DAY: u64 = 86_400;

const ALICE: UserId = UserId(1);
const BOB: UserId = UserId(2);
const ADMINS: UserGroupId = UserGroupId(10);
const OPS: UserGroupId = UserGroupId(11);
const ROOT_WEB1: AccountId = AccountId(100);
const ROOT_WEB2: AccountId = AccountId(101);
const ADMIN_DC1: AccountId = AccountId(102);
const LINUX: AccountGroupId = AccountGroupId(200);

fn ssh() -> Protocols {
    Protocols::NONE.with(Protocol::Ssh)
}

fn allow(id: u128, subject: Subject, target: Target, functions: Functions) -> Rule {
    Rule {
        id: RuleId(id),
        subject,
        target,
        protocols: ssh(),
        effect: Effect::Allow {
            functions,
            max_session_secs: 3_600,
            max_file_mib: None,
        },
        valid_from: NOW - DAY,
        valid_until: NOW + 30 * DAY,
        schedule: None,
        network: None,
    }
}

fn deny(id: u128, subject: Subject, target: Target, effect: Effect) -> Rule {
    Rule {
        id: RuleId(id),
        subject,
        target,
        protocols: ssh(),
        effect,
        valid_from: 0,
        valid_until: u64::MAX,
        schedule: None,
        network: None,
    }
}

fn snapshot(rules: Vec<Rule>) -> Snapshot {
    Snapshot {
        version: 7,
        user_groups: vec![(ADMINS, ALICE), (OPS, ALICE), (OPS, BOB)],
        account_groups: vec![(LINUX, ROOT_WEB1), (LINUX, ROOT_WEB2)],
        rules,
        ..Snapshot::default()
    }
}

fn request(user: UserId, account: AccountId) -> Request {
    Request {
        user,
        account,
        protocol: Protocol::Ssh,
        wanted: Functions::NONE,
        wanted_file_mib: 0,
        origin: Origin::Unknown,
        now: NOW,
    }
}

fn decide(rules: Vec<Rule>, request: &Request) -> Decision {
    CompiledPolicy::compile(&snapshot(rules))
        .unwrap()
        .decide(request)
}

fn code(decision: Decision) -> Code {
    match decision {
        Decision::Deny(d) => d.code,
        Decision::Allow(a) => panic!("allowed: {a:?}"),
    }
}

#[test]
fn refused_by_default() {
    assert_eq!(
        code(decide(vec![], &request(ALICE, ROOT_WEB1))),
        Code::NoRule
    );
    // Unknown user, unknown account.
    let rules = vec![allow(
        1,
        Subject::Group(OPS),
        Target::AccountGroup(LINUX),
        Functions::NONE,
    )];
    assert_eq!(
        code(decide(rules.clone(), &request(UserId(9), ROOT_WEB1))),
        Code::NoRule
    );
    assert_eq!(
        code(decide(rules.clone(), &request(ALICE, AccountId(9)))),
        Code::NoRule
    );
    // Account outside the group.
    assert_eq!(
        code(decide(rules, &request(ALICE, ADMIN_DC1))),
        Code::NoRule
    );
}

#[test]
fn group_on_group_of_accounts() {
    let rules = vec![allow(
        1,
        Subject::Group(OPS),
        Target::AccountGroup(LINUX),
        Functions::TRANSFER,
    )];
    let Decision::Allow(a) = decide(rules.clone(), &request(BOB, ROOT_WEB2)) else {
        panic!("refused")
    };
    assert_eq!(a.version, 7);
    assert_eq!(a.rule, RuleId(1));
    assert_eq!(a.functions, Functions::TRANSFER);
    assert_eq!(a.max_session_secs, 3_600);
    assert_eq!(a.valid_until, NOW + 30 * DAY);
    // Another protocol.
    let mut rdp = request(BOB, ROOT_WEB2);
    rdp.protocol = Protocol::Rdp;
    assert_eq!(code(decide(rules, &rdp)), Code::NoRule);
}

#[test]
fn window_is_half_open_and_bounds_the_session() {
    let mut rule = allow(
        1,
        Subject::User(ALICE),
        Target::Account(ADMIN_DC1),
        Functions::NONE,
    );
    rule.valid_until = NOW + 600;
    let Decision::Allow(a) = decide(vec![rule], &request(ALICE, ADMIN_DC1)) else {
        panic!("refused")
    };
    assert_eq!(a.max_session_secs, 600);
    let mut at_end = request(ALICE, ADMIN_DC1);
    at_end.now = NOW + 600;
    assert_eq!(code(decide(vec![rule], &at_end)), Code::NoRule);
    rule.valid_from = NOW + 1;
    assert_eq!(
        code(decide(vec![rule], &request(ALICE, ADMIN_DC1))),
        Code::NoRule
    );
}

#[test]
fn deny_wins_and_names_the_smallest_rule() {
    let rules = vec![
        allow(
            1,
            Subject::User(ALICE),
            Target::Account(ROOT_WEB1),
            Functions::NONE,
        ),
        allow(
            2,
            Subject::Group(OPS),
            Target::AccountGroup(LINUX),
            Functions::NONE,
        ),
        deny(
            9,
            Subject::Group(ADMINS),
            Target::AccountGroup(LINUX),
            Effect::Deny,
        ),
        deny(
            5,
            Subject::User(ALICE),
            Target::Account(ROOT_WEB1),
            Effect::Deny,
        ),
    ];
    let Decision::Deny(d) = decide(rules.clone(), &request(ALICE, ROOT_WEB1)) else {
        panic!("allowed")
    };
    assert_eq!(
        (d.code, d.rule, d.version),
        (Code::DeniedByRule, Some(RuleId(5)), Some(7))
    );
    // Bob is in OPS only: allowed.
    assert!(decide(rules, &request(BOB, ROOT_WEB1)).is_allowed());
}

#[test]
fn refused_functions_are_taken_away() {
    let all = Functions::TRANSFER
        .with(Function::PortForwarding)
        .with(Function::AgentForwarding);
    let rules = vec![
        allow(1, Subject::Group(OPS), Target::AccountGroup(LINUX), all),
        deny(
            3,
            Subject::Group(ADMINS),
            Target::Account(ROOT_WEB1),
            Effect::DenyFunctions(Functions::NONE.with(Function::PortForwarding)),
        ),
        // Takes one direction of a transfer: SSH then loses both.
        deny(
            4,
            Subject::User(ALICE),
            Target::AccountGroup(LINUX),
            Effect::DenyFunctions(Functions::NONE.with(Function::Upload)),
        ),
    ];
    let mut req = request(ALICE, ROOT_WEB1);
    req.wanted = Functions::TRANSFER;
    let Decision::Allow(a) = decide(rules.clone(), &req) else {
        panic!("refused")
    };
    assert_eq!(a.functions, Functions::NONE.with(Function::AgentForwarding));
    assert_eq!(a.missing, Functions::TRANSFER);
    assert_eq!(a.restricted_by, Some(RuleId(3)));
    let Decision::Allow(b) = decide(rules, &request(BOB, ROOT_WEB1)) else {
        panic!("refused")
    };
    assert_eq!(b.functions, all);
    assert_eq!(b.restricted_by, None);
}

#[test]
fn functions_do_not_add_up_the_wanted_ones_come_first() {
    let long = allow(
        1,
        Subject::Group(OPS),
        Target::AccountGroup(LINUX),
        Functions::NONE,
    );
    let mut short = allow(
        2,
        Subject::User(BOB),
        Target::Account(ROOT_WEB1),
        Functions::TRANSFER,
    );
    short.valid_until = NOW + DAY;
    let rules = vec![long, short];
    // Nothing wanted: the longest rule, without its functions.
    let Decision::Allow(a) = decide(rules.clone(), &request(BOB, ROOT_WEB1)) else {
        panic!("refused")
    };
    assert_eq!((a.rule, a.functions), (RuleId(1), Functions::NONE));
    // Transfer wanted: the rule that has it, though shorter.
    let mut req = request(BOB, ROOT_WEB1);
    req.wanted = Functions::TRANSFER;
    let Decision::Allow(b) = decide(rules, &req) else {
        panic!("refused")
    };
    assert_eq!(
        (b.rule, b.functions, b.missing),
        (RuleId(2), Functions::TRANSFER, Functions::NONE)
    );
}

#[test]
fn functions_are_limited_to_the_protocol() {
    let mut rule = allow(
        1,
        Subject::User(ALICE),
        Target::Account(ADMIN_DC1),
        Functions::CLIPBOARD
            .union(Functions::TRANSFER)
            .with(Function::DriveRedirection)
            .with(Function::PortForwarding),
    );
    rule.protocols = Protocols::ALL;
    let decided = |protocol| {
        let mut req = request(ALICE, ADMIN_DC1);
        req.protocol = protocol;
        match decide(vec![rule], &req) {
            Decision::Allow(a) => a.functions,
            Decision::Deny(d) => panic!("{d:?}"),
        }
    };
    assert_eq!(
        decided(Protocol::Ssh),
        Functions::TRANSFER.with(Function::PortForwarding)
    );
    assert_eq!(
        decided(Protocol::Rdp),
        Functions::CLIPBOARD
            .union(Functions::TRANSFER)
            .with(Function::DriveRedirection)
    );
    assert_eq!(decided(Protocol::Vnc), Functions::CLIPBOARD);
    // The clipboard is that of the isolated browser: the core takes it out
    // of the grant of an application behind the proxy.
    assert_eq!(
        decided(Protocol::Web),
        Functions::CLIPBOARD.union(Functions::TRANSFER)
    );
    let write = Functions::NONE.with(Function::Write);
    assert_eq!(write.for_protocol(Protocol::Web), write);
    assert_eq!(write.for_protocol(Protocol::Ssh), Functions::NONE);
    assert_eq!(write.for_protocol(Protocol::Rdp), Functions::NONE);
    // A one-way transfer is never granted over SSH.
    let one_way = Functions::NONE.with(Function::Download);
    assert_eq!(one_way.for_protocol(Protocol::Ssh), Functions::NONE);
    assert_eq!(one_way.for_protocol(Protocol::Rdp), one_way);
}

#[test]
fn invalid_policies_are_refused_whole() {
    let ok = allow(
        1,
        Subject::User(ALICE),
        Target::Account(ADMIN_DC1),
        Functions::NONE,
    );
    let compile = |rule: Rule| CompiledPolicy::compile(&snapshot(vec![ok, rule])).unwrap_err();
    let mut dup = ok;
    dup.subject = Subject::User(BOB);
    assert_eq!(compile(dup), PolicyError::DuplicateRule(RuleId(1)));
    let mut r = allow(
        2,
        Subject::User(ALICE),
        Target::Account(ADMIN_DC1),
        Functions::NONE,
    );
    r.protocols = Protocols::NONE;
    assert_eq!(compile(r), PolicyError::NoProtocol(RuleId(2)));
    let mut r = allow(
        2,
        Subject::User(ALICE),
        Target::Account(ADMIN_DC1),
        Functions::NONE,
    );
    r.valid_until = r.valid_from;
    assert_eq!(compile(r), PolicyError::Window(RuleId(2)));
    let mut r = allow(
        2,
        Subject::User(ALICE),
        Target::Account(ADMIN_DC1),
        Functions::NONE,
    );
    r.valid_until = r.valid_from + 366 * DAY + 1;
    assert_eq!(compile(r), PolicyError::AllowTooLong(RuleId(2)));
    for secs in [59, 12 * 3_600 + 1] {
        let mut r = allow(
            2,
            Subject::User(ALICE),
            Target::Account(ADMIN_DC1),
            Functions::NONE,
        );
        r.effect = Effect::Allow {
            functions: Functions::NONE,
            max_session_secs: secs,
            max_file_mib: None,
        };
        assert_eq!(compile(r), PolicyError::SessionLength(RuleId(2)));
    }
    let r = deny(
        2,
        Subject::User(ALICE),
        Target::Account(ADMIN_DC1),
        Effect::DenyFunctions(Functions::NONE),
    );
    let err = compile(r);
    assert_eq!(err, PolicyError::NoFunction(RuleId(2)));
    assert_eq!(err.code().as_str(), "POL-E004");
    assert!(err.to_string().starts_with("POL-E004"));
    // A refusal may last forever; an allowance of exactly 366 days is fine.
    let mut r = allow(
        2,
        Subject::User(ALICE),
        Target::Account(ADMIN_DC1),
        Functions::NONE,
    );
    r.valid_until = r.valid_from + 366 * DAY;
    assert!(CompiledPolicy::compile(&snapshot(vec![ok, r])).is_ok());
}

/// A rule on request opens nothing by itself: it answers as a closed
/// window, so that the user can ask, and any other rule that allows wins.
#[test]
fn a_rule_on_request_never_opens() {
    let mut ask = allow(
        1,
        Subject::User(ALICE),
        Target::Account(ROOT_WEB1),
        Functions::NONE,
    );
    ask.schedule = Some(ScheduleId::ON_REQUEST);
    ask.valid_until = NO_END;
    let policy = CompiledPolicy::compile(&snapshot(vec![ask])).unwrap();
    for now in [NOW, NOW + 3_000 * DAY] {
        let mut request = request(ALICE, ROOT_WEB1);
        request.now = now;
        let Decision::Deny(denied) = policy.decide(&request) else {
            panic!("allowed")
        };
        assert_eq!(
            (denied.code, denied.rule),
            (Code::OutsideWindow, Some(RuleId(1)))
        );
        let catalog = policy.catalog(ALICE, Origin::Any, now);
        assert_eq!(catalog.len(), 1);
        assert!(catalog[0].window_closed);
        assert_eq!(catalog[0].valid_until, NO_END);
    }
    // The rule an approval creates.
    let approved = allow(
        2,
        Subject::User(ALICE),
        Target::Account(ROOT_WEB1),
        Functions::NONE,
    );
    assert!(decide(vec![ask, approved], &request(ALICE, ROOT_WEB1)).is_allowed());
    // No window may take the reserved identifier, and be open.
    let mut s = snapshot(vec![ask]);
    s.schedules = vec![Schedule {
        id: ScheduleId::ON_REQUEST,
        time_zone: "UTC".into(),
        target_zone: false,
        slots: vec![],
    }];
    assert_eq!(
        CompiledPolicy::compile(&s).unwrap_err(),
        PolicyError::DuplicateSchedule(ScheduleId::ON_REQUEST)
    );
}

/// A rule bound to a network allows from there only; from an address that
/// is not known, not at all (ADR-0064).
#[test]
fn a_rule_bound_to_a_network_allows_from_there_only() {
    const SITE: NetworkId = NetworkId(5);
    let mut bound = allow(
        3,
        Subject::User(ALICE),
        Target::Account(ROOT_WEB1),
        Functions::NONE,
    );
    bound.network = Some(SITE);
    let mut s = snapshot(vec![bound]);
    s.networks = vec![SourceNetwork {
        id: SITE,
        prefixes: vec![
            Prefix::parse("10.20.0.0/16").unwrap(),
            Prefix::parse("2001:db8::/32").unwrap(),
        ],
    }];
    let from = |s: &Snapshot, origin| {
        CompiledPolicy::compile(s).unwrap().decide(&Request {
            origin,
            ..request(ALICE, ROOT_WEB1)
        })
    };
    let at = |a: &str| Origin::Address(a.parse().unwrap());
    for inside in [
        Origin::Any,
        at("10.20.3.4"),
        at("::ffff:10.20.3.4"),
        at("2001:db8::9"),
    ] {
        assert!(from(&s, inside).is_allowed(), "{inside:?}");
    }
    for outside in [Origin::Unknown, at("10.21.0.1"), at("2001:db9::9")] {
        let Decision::Deny(denied) = from(&s, outside) else {
            panic!("allowed from {outside:?}")
        };
        assert_eq!(
            (denied.code, denied.rule),
            (Code::OutsideNetwork, Some(RuleId(3)))
        );
        let catalog = CompiledPolicy::compile(&s)
            .unwrap()
            .catalog(ALICE, outside, NOW);
        assert_eq!(catalog.len(), 1);
        assert!(catalog[0].elsewhere && !catalog[0].window_closed);
    }
    // A closed window says so first: an approval opens that one.
    let mut ask = allow(
        9,
        Subject::User(ALICE),
        Target::Account(ROOT_WEB1),
        Functions::NONE,
    );
    ask.schedule = Some(ScheduleId::ON_REQUEST);
    s.rules.push(ask);
    assert_eq!(code(from(&s, Origin::Unknown)), Code::OutsideWindow);
    assert!(from(&s, at("10.20.3.4")).is_allowed());
}

#[test]
fn malformed_networks_are_refused() {
    let network = |id, count: u8| SourceNetwork {
        id: NetworkId(id),
        prefixes: (0..count)
            .map(|i| Prefix::new([10, 0, 0, i].into(), 32).unwrap())
            .collect(),
    };
    let mut rule = allow(
        1,
        Subject::User(ALICE),
        Target::Account(ROOT_WEB1),
        Functions::NONE,
    );
    rule.network = Some(NetworkId(1));
    let mut refusal = deny(
        1,
        Subject::User(ALICE),
        Target::Account(ROOT_WEB1),
        Effect::Deny,
    );
    refusal.network = Some(NetworkId(1));
    for (rule, networks, error) in [
        (
            rule,
            vec![network(1, 1), network(1, 1)],
            PolicyError::DuplicateNetwork(NetworkId(1)),
        ),
        (
            rule,
            vec![network(1, 0)],
            PolicyError::Prefixes(NetworkId(1)),
        ),
        (
            rule,
            vec![network(1, 33)],
            PolicyError::Prefixes(NetworkId(1)),
        ),
        (rule, vec![], PolicyError::UnknownNetwork(RuleId(1))),
        (
            refusal,
            vec![network(1, 1)],
            PolicyError::NetworkOnRefusal(RuleId(1)),
        ),
    ] {
        let mut s = snapshot(vec![rule]);
        s.networks = networks;
        assert_eq!(CompiledPolicy::compile(&s).unwrap_err(), error);
    }
}

/// Without end: only the reserved instant, nothing just before it.
#[test]
fn an_allowance_without_end_has_the_reserved_end() {
    let mut rule = allow(
        1,
        Subject::User(ALICE),
        Target::Account(ROOT_WEB1),
        Functions::NONE,
    );
    rule.valid_until = NO_END;
    let mut later = request(ALICE, ROOT_WEB1);
    later.now = NOW + 20 * 366 * DAY;
    let Decision::Allow(allowed) = decide(vec![rule], &later) else {
        panic!("refused")
    };
    assert_eq!(
        (allowed.max_session_secs, allowed.valid_until),
        (3_600, NO_END)
    );
    rule.valid_until = NO_END - 1;
    assert_eq!(
        CompiledPolicy::compile(&snapshot(vec![rule])).unwrap_err(),
        PolicyError::AllowTooLong(RuleId(1))
    );
}

#[test]
fn pdp_installs_forward_and_refuses_when_invalidated() {
    let pdp = Pdp::new();
    let req = request(ALICE, ADMIN_DC1);
    let Decision::Deny(d) = pdp.decide(&req) else {
        panic!("allowed")
    };
    assert_eq!((d.code, d.version), (Code::Unavailable, None));

    let rule = allow(
        1,
        Subject::User(ALICE),
        Target::Account(ADMIN_DC1),
        Functions::NONE,
    );
    let v7 = Arc::new(CompiledPolicy::compile(&snapshot(vec![rule])).unwrap());
    let installed = pdp.install(v7.clone()).unwrap();
    assert_eq!((installed.version, installed.previous), (7, None));
    assert_eq!(pdp.decide(&req).version(), Some(7));
    assert!(pdp.decide(&req).is_allowed());

    // Version 8 removes the rule.
    let mut empty = snapshot(vec![]);
    empty.version = 8;
    let v8 = Arc::new(CompiledPolicy::compile(&empty).unwrap());
    assert_eq!(pdp.install(v8.clone()).unwrap().previous, Some(7));
    assert_eq!(code(pdp.decide(&req)), Code::NoRule);

    // Version 7 again: refused, version 8 stays.
    let err = pdp.install(v7).unwrap_err();
    assert_eq!(
        err,
        PolicyError::Stale {
            installed: 8,
            offered: 7
        }
    );
    assert_eq!(err.code().as_str(), "POL-E005");
    assert_eq!(pdp.current().unwrap().version(), 8);

    // Invalidated: everything refused, and an older version is still refused.
    assert_eq!(pdp.invalidate(), Some(8));
    assert_eq!(pdp.invalidate(), None);
    assert_eq!(code(pdp.decide(&req)), Code::Unavailable);
    // The same version reloaded is accepted.
    assert_eq!(pdp.install(v8).unwrap().previous, None);
    assert_eq!(code(pdp.decide(&req)), Code::NoRule);
}

#[test]
fn names_and_bits() {
    assert_eq!(
        Functions::parse(&["transfer", "x11-forwarding", "clipboard", "transfer"]).unwrap(),
        Functions::TRANSFER
            .union(Functions::CLIPBOARD)
            .with(Function::X11Forwarding)
    );
    assert_eq!(Functions::parse(&["Transfer"]).unwrap_err(), "Transfer");
    for f in Function::ALL {
        let one = Functions::NONE.with(f);
        assert_eq!(Functions::parse(&[f.name()]).unwrap(), one);
        assert_eq!(one.bits(), 1 << (f as u32));
        assert_eq!(Functions::from_bits(one.bits()), Some(one));
    }
    assert_eq!(Functions::from_bits(1 << 11), None);
    assert_eq!(Functions::TRANSFER.to_string(), "upload,download");
    assert_eq!(Functions::NONE.to_string(), "-");
    for p in Protocol::ALL {
        assert_eq!(Protocol::parse(p.name()), Some(p));
        assert!(Protocols::ALL.contains(p));
        assert!(!Protocols::NONE.contains(p));
    }
    assert_eq!(
        Protocol::ALL.into_iter().collect::<Protocols>(),
        Protocols::ALL
    );
    assert_eq!(UserId(0xab).to_string(), "000000000000000000000000000000ab");
}

/// ADR-0040, section 10: a rule suspended for one user keeps allowing the
/// others, another rule still allows the user, and the refusal names the
/// suspended rule.
#[test]
fn a_suspended_rule_allows_the_others() {
    let group = allow(
        4,
        Subject::Group(OPS),
        Target::AccountGroup(LINUX),
        Functions::NONE,
    );
    let mut s = snapshot(vec![group]);
    s.suspended = vec![(RuleId(4), ALICE)];
    let policy = CompiledPolicy::compile(&s).unwrap();
    let Decision::Deny(d) = policy.decide(&request(ALICE, ROOT_WEB1)) else {
        panic!("allowed");
    };
    assert_eq!((d.code, d.rule), (Code::NoRule, Some(RuleId(4))));
    assert!(policy.decide(&request(BOB, ROOT_WEB1)).is_allowed());
    assert_eq!(policy.catalog(ALICE, Origin::Any, NOW), vec![]);
    // Named by the history, among the refused accesses.
    assert_eq!(policy.decisions_of_user(ALICE, NOW).len(), 2);

    s.rules.push(allow(
        5,
        Subject::User(ALICE),
        Target::Account(ROOT_WEB1),
        Functions::NONE,
    ));
    let policy = CompiledPolicy::compile(&s).unwrap();
    assert!(policy.decide(&request(ALICE, ROOT_WEB1)).is_allowed());
    assert!(!policy.decide(&request(ALICE, ROOT_WEB2)).is_allowed());
}
