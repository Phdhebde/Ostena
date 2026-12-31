//! The compiled policy and its decision (ADR-0022).
//!
//! Every identifier is mapped once to a dense index; memberships and the
//! rules of each account and of each group of accounts are kept as sorted
//! arrays (one offset table and one data table per relation). A decision
//! reads the rules of the account and of its groups only, checks the
//! subject by a binary search in the groups of the user, and allocates
//! nothing.

use std::collections::HashMap;
use std::hash::Hash;
use std::num::NonZeroU16;

use jiff::tz::TimeZone;

use crate::decision::{Allowed, Decision, Denied, Request};
use crate::error::{Code, PolicyError};
use crate::model::{
    AccountGroupId, AccountId, Effect, Functions, NetworkId, Protocol, Protocols, Rule, RuleId,
    Schedule, ScheduleId, Slot, Snapshot, SourceNetwork, Subject, Target, UserGroupId, UserId,
};
use crate::network::{MAX_PREFIXES, Origin, Prefix};
use crate::schedule::{self, MAX_SLOTS};

/// Longest validity of an allowing rule: 366 days, as a right (ADR-0014).
pub const MAX_ALLOW_SECS: u64 = 366 * 86_400;
/// The end of an allowing rule without end (ADR-0052): 9999-12-31T23:59:59Z.
/// An instant rather than an absence: every comparison of an end holds.
pub const NO_END: u64 = 253_402_300_799;
/// Shortest session an allowing rule may set, seconds.
pub const MIN_SESSION_SECS: u32 = 60;
/// Longest session an allowing rule may set: 12 h.
pub const MAX_SESSION_SECS: u32 = 12 * 3_600;
/// Bound of each list of a snapshot (rules, memberships of users, of
/// accounts): the indexes are 32 bits wide, and the bound keeps a hostile
/// or broken database from taking the memory of the core.
pub const MAX_ITEMS: usize = 1 << 24;

/// A relation from dense indexes to sorted dense indexes.
#[derive(Debug, Default)]
struct Relation {
    /// `offsets[i]..offsets[i + 1]` is the slice of `data` of key `i`.
    offsets: Box<[u32]>,
    data: Box<[u32]>,
}

impl Relation {
    /// Builds the relation of `keys` keys from `pairs` (sorted and deduplicated
    /// here). Every key and value fits in `u32` ([`MAX_ITEMS`]).
    fn build(keys: usize, mut pairs: Vec<(u32, u32)>) -> Self {
        pairs.sort_unstable();
        pairs.dedup();
        let mut offsets = vec![0u32; keys + 1];
        for &(k, _) in &pairs {
            offsets[k as usize + 1] += 1;
        }
        for i in 0..keys {
            offsets[i + 1] += offsets[i];
        }
        Self {
            offsets: offsets.into_boxed_slice(),
            data: pairs.into_iter().map(|(_, v)| v).collect(),
        }
    }

    fn get(&self, key: u32) -> &[u32] {
        let k = key as usize;
        match (self.offsets.get(k), self.offsets.get(k + 1)) {
            (Some(&start), Some(&end)) => {
                self.data.get(start as usize..end as usize).unwrap_or(&[])
            }
            _ => &[],
        }
    }
}

/// Dense indexes of one kind of identifier.
struct Interner<K> {
    map: HashMap<K, u32>,
}

impl<K: Copy + Eq + Hash> Interner<K> {
    fn new() -> Self {
        Self {
            map: HashMap::new(),
        }
    }

    /// The index of `key`, given now if new. Never more than [`MAX_ITEMS`]
    /// times three keys of a kind, which fits in `u32`.
    fn intern(&mut self, key: K) -> u32 {
        let next = u32::try_from(self.map.len()).unwrap_or(u32::MAX);
        *self.map.entry(key).or_insert(next)
    }

    fn finish(mut self) -> HashMap<K, u32> {
        self.map.shrink_to_fit();
        self.map
    }
}

#[derive(Debug, Clone, Copy)]
enum CompiledSubject {
    User(u32),
    Group(u32),
}

#[derive(Debug, Clone, Copy)]
enum CompiledTarget {
    Account(u32),
    Group(u32),
}

#[derive(Debug, Clone, Copy)]
struct CompiledRule {
    id: RuleId,
    subject: CompiledSubject,
    target: CompiledTarget,
    protocols: Protocols,
    effect: Effect,
    valid_from: u64,
    valid_until: u64,
    /// Index in [`CompiledPolicy::schedules`], or [`NO_SCHEDULE`].
    schedule: u32,
    /// Index in [`CompiledPolicy::networks`], or [`NO_NETWORK`].
    network: u32,
}

/// [`CompiledRule::network`] of a rule used from anywhere.
const NO_NETWORK: u32 = u32::MAX;

/// [`CompiledRule::schedule`] of a rule without window.
const NO_SCHEDULE: u32 = u32::MAX;

/// [`CompiledRule::schedule`] of a rule on request ([`ScheduleId::ON_REQUEST`]):
/// never open. Above every index, [`MAX_ITEMS`] being far below.
const ON_REQUEST: u32 = u32::MAX - 1;

/// A window, its zone resolved (ADR-0031).
#[derive(Debug)]
struct CompiledSchedule {
    /// Index in [`CompiledPolicy::zones`].
    zone: u16,
    /// The zone of the target, when it has one, replaces `zone`.
    target_zone: bool,
    slots: Box<[Slot]>,
}

/// What a compiled policy holds, for the logs and the audit record of its
/// installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    /// Rules.
    pub rules: usize,
    /// Users named by a membership or a rule.
    pub users: usize,
    /// Groups of users.
    pub user_groups: usize,
    /// Accounts named by a membership or a rule.
    pub accounts: usize,
    /// Groups of accounts.
    pub account_groups: usize,
    /// Windows (ADR-0031).
    pub schedules: usize,
    /// Time zones in use.
    pub zones: usize,
    /// Networks of origin (ADR-0064).
    pub networks: usize,
}

/// One version of the policy, compiled; immutable. [`crate::Pdp`] holds the
/// current one.
pub struct CompiledPolicy {
    version: u64,
    users: HashMap<UserId, u32>,
    user_group_count: usize,
    account_group_count: usize,
    /// Sorted by identifier: the index order is the identifier order.
    rules: Box<[CompiledRule]>,
    /// User → its groups.
    groups_of_user: Relation,
    /// Account → its groups.
    groups_of_account: Relation,
    /// Account → the rules that name it.
    rules_of_account: Relation,
    /// Group of accounts → the rules that name it.
    rules_of_account_group: Relation,
    /// The accounts, sorted: the index of an account is its position, so
    /// the catalogue reads the account of an index without a second table.
    account_ids: Box<[AccountId]>,
    /// Group of accounts → its accounts.
    accounts_of_group: Relation,
    /// User → the rules that name them.
    rules_of_user: Relation,
    /// Group of users → the rules that name it.
    rules_of_user_group: Relation,
    /// The windows of the rules (ADR-0031).
    schedules: Box<[CompiledSchedule]>,
    /// The networks of the rules (ADR-0064).
    networks: Box<[Box<[Prefix]>]>,
    /// The time zones the windows and the accounts use, each once.
    zones: Box<[TimeZone]>,
    /// Accounts whose resource has a time zone: (account index, zone
    /// index), sorted by account.
    account_zones: Box<[(u32, u16)]>,
    /// (rule index, user index) of the rules suspended for one user, sorted
    /// (ADR-0040, section 10).
    suspended: Box<[(u32, u32)]>,
}

impl std::fmt::Debug for CompiledPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledPolicy")
            .field("version", &self.version)
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

fn bounded(what: &'static str, count: usize) -> Result<(), PolicyError> {
    if count > MAX_ITEMS {
        return Err(PolicyError::TooMany {
            what,
            count,
            max: MAX_ITEMS,
        });
    }
    Ok(())
}

/// Every list of `snapshot` within [`MAX_ITEMS`].
fn bounded_lists(snapshot: &Snapshot) -> Result<(), PolicyError> {
    bounded("règles", snapshot.rules.len())?;
    bounded(
        "membres des groupes d'utilisateurs",
        snapshot.user_groups.len(),
    )?;
    bounded(
        "membres des groupes de comptes",
        snapshot.account_groups.len(),
    )?;
    bounded("fenêtres", snapshot.schedules.len())?;
    bounded("réseaux", snapshot.networks.len())?;
    bounded("fuseaux des comptes", snapshot.account_zones.len())?;
    bounded("droits suspendus", snapshot.suspended.len())
}

fn validate(rule: &Rule) -> Result<(), PolicyError> {
    if rule.protocols.is_empty() {
        return Err(PolicyError::NoProtocol(rule.id));
    }
    if rule.valid_until <= rule.valid_from {
        return Err(PolicyError::Window(rule.id));
    }
    match rule.effect {
        Effect::Allow {
            max_session_secs, ..
        } => {
            if rule.valid_until != NO_END && rule.valid_until - rule.valid_from > MAX_ALLOW_SECS {
                return Err(PolicyError::AllowTooLong(rule.id));
            }
            if !(MIN_SESSION_SECS..=MAX_SESSION_SECS).contains(&max_session_secs) {
                return Err(PolicyError::SessionLength(rule.id));
            }
        }
        Effect::DenyFunctions(functions) if functions.is_empty() => {
            return Err(PolicyError::NoFunction(rule.id));
        }
        Effect::Deny | Effect::DenyFunctions(_) => {}
    }
    if rule.schedule.is_some() && !matches!(rule.effect, Effect::Allow { .. }) {
        return Err(PolicyError::ScheduleOnRefusal(rule.id));
    }
    if rule.network.is_some() && !matches!(rule.effect, Effect::Allow { .. }) {
        return Err(PolicyError::NetworkOnRefusal(rule.id));
    }
    Ok(())
}

/// The time zones named by the windows and the accounts, each resolved
/// once in the embedded database.
#[derive(Default)]
struct Zones {
    names: HashMap<String, u16>,
    zones: Vec<TimeZone>,
}

impl Zones {
    fn intern(&mut self, name: &str) -> Result<u16, PolicyError> {
        if let Some(&index) = self.names.get(name) {
            return Ok(index);
        }
        let zone =
            schedule::time_zone(name).ok_or_else(|| PolicyError::UnknownZone(name.into()))?;
        // u16::MAX zones cannot be named: the database has about 600.
        let index =
            u16::try_from(self.zones.len()).map_err(|_| PolicyError::UnknownZone(name.into()))?;
        self.zones.push(zone);
        self.names.insert(name.to_owned(), index);
        Ok(index)
    }
}

/// The zones of the accounts the policy knows, by account index, sorted;
/// the other accounts never matter, a decision for them is refused.
fn compiled_account_zones(
    named: &[(AccountId, String)],
    account_ids: &[AccountId],
    zones: &mut Zones,
) -> Result<Vec<(u32, u16)>, PolicyError> {
    let mut account_zones = Vec::new();
    for (account, name) in named {
        if let Ok(i) = account_ids.binary_search(account) {
            let i = u32::try_from(i).unwrap_or(u32::MAX);
            account_zones.push((i, zones.intern(name)?));
        }
    }
    account_zones.sort_unstable_by_key(|&(a, _)| a);
    account_zones.dedup_by_key(|&mut (a, _)| a);
    Ok(account_zones)
}

/// The suspensions of the rules (sorted by identifier) and users the policy
/// knows, by index; the others change no decision.
fn compiled_suspensions(
    named: &[(RuleId, UserId)],
    rules: &[CompiledRule],
    users: &HashMap<UserId, u32>,
) -> Box<[(u32, u32)]> {
    let mut suspended: Vec<(u32, u32)> = named
        .iter()
        .filter_map(|(rule, user)| {
            let rule = rules.binary_search_by_key(rule, |r| r.id).ok()?;
            Some((u32::try_from(rule).ok()?, *users.get(user)?))
        })
        .collect();
    suspended.sort_unstable();
    suspended.dedup();
    suspended.into_boxed_slice()
}

/// The windows of `snapshot`, checked, and the index of each identifier.
fn compiled_schedules(
    schedules: &[Schedule],
    zones: &mut Zones,
) -> Result<(Vec<CompiledSchedule>, HashMap<ScheduleId, u32>), PolicyError> {
    let mut sorted: Vec<&Schedule> = schedules.iter().collect();
    sorted.sort_unstable_by_key(|s| s.id);
    let mut index = HashMap::with_capacity(sorted.len());
    // A window with this identifier is one in double.
    index.insert(ScheduleId::ON_REQUEST, ON_REQUEST);
    let mut compiled = Vec::with_capacity(sorted.len());
    for (i, s) in sorted.into_iter().enumerate() {
        // At most MAX_ITEMS schedules: the index fits.
        let i = u32::try_from(i).unwrap_or(u32::MAX);
        if index.insert(s.id, i).is_some() {
            return Err(PolicyError::DuplicateSchedule(s.id));
        }
        if s.slots.is_empty()
            || s.slots.len() > MAX_SLOTS
            || !s.slots.iter().all(schedule::is_valid_slot)
        {
            return Err(PolicyError::Slots(s.id));
        }
        compiled.push(CompiledSchedule {
            zone: zones.intern(&s.time_zone)?,
            target_zone: s.target_zone,
            slots: s.slots.clone().into_boxed_slice(),
        });
    }
    Ok((compiled, index))
}

/// The prefixes of the networks of a policy, and the index of each.
type CompiledNetworks = (Vec<Box<[Prefix]>>, HashMap<NetworkId, u32>);

/// The networks of `snapshot`, checked, and the index of each identifier.
fn compiled_networks(networks: &[SourceNetwork]) -> Result<CompiledNetworks, PolicyError> {
    let mut index = HashMap::with_capacity(networks.len());
    let mut compiled = Vec::with_capacity(networks.len());
    for (i, n) in networks.iter().enumerate() {
        // At most MAX_ITEMS networks: the index fits.
        let i = u32::try_from(i).unwrap_or(u32::MAX);
        if index.insert(n.id, i).is_some() {
            return Err(PolicyError::DuplicateNetwork(n.id));
        }
        if n.prefixes.is_empty() || n.prefixes.len() > MAX_PREFIXES {
            return Err(PolicyError::Prefixes(n.id));
        }
        compiled.push(n.prefixes.clone().into_boxed_slice());
    }
    Ok((compiled, index))
}

/// The indexes of the window and of the network of `rule`.
fn conditions(
    rule: &Rule,
    schedules: &HashMap<ScheduleId, u32>,
    networks: &HashMap<NetworkId, u32>,
) -> Result<(u32, u32), PolicyError> {
    let schedule = match rule.schedule {
        None => NO_SCHEDULE,
        Some(id) => *schedules
            .get(&id)
            .ok_or(PolicyError::UnknownSchedule(rule.id))?,
    };
    let network = match rule.network {
        None => NO_NETWORK,
        Some(id) => *networks
            .get(&id)
            .ok_or(PolicyError::UnknownNetwork(rule.id))?,
    };
    Ok((schedule, network))
}

impl CompiledPolicy {
    /// Compiles `snapshot`.
    ///
    /// # Errors
    ///
    /// [`PolicyError`] (`POL-E004`): a rule in double, without protocol,
    /// with an empty window, an allowing rule longer than 366 days (but
    /// without end, [`NO_END`]) or with
    /// a session out of `[60 s, 12 h]`, a refusal of no function, or a list
    /// longer than [`MAX_ITEMS`]. Nothing is partly compiled.
    pub fn compile(snapshot: &Snapshot) -> Result<Self, PolicyError> {
        bounded_lists(snapshot)?;

        let rules = sorted_rules(snapshot)?;
        let mut zones = Zones::default();
        let (schedules, schedule_index) = compiled_schedules(&snapshot.schedules, &mut zones)?;
        let (networks, network_index) = compiled_networks(&snapshot.networks)?;

        let mut users = Interner::<UserId>::new();
        let mut user_groups = Interner::<UserGroupId>::new();
        let mut accounts = Interner::<AccountId>::new();
        let mut account_groups = Interner::<AccountGroupId>::new();

        let user_pairs: Vec<(u32, u32)> = snapshot
            .user_groups
            .iter()
            .map(|&(g, u)| (users.intern(u), user_groups.intern(g)))
            .collect();
        let account_pairs: Vec<(u32, u32)> = snapshot
            .account_groups
            .iter()
            .map(|&(g, a)| (accounts.intern(a), account_groups.intern(g)))
            .collect();

        let mut by_account = Vec::new();
        let mut by_account_group = Vec::new();
        let mut by_user = Vec::new();
        let mut by_user_group = Vec::new();
        let mut compiled = Vec::with_capacity(rules.len());
        for (index, rule) in rules.iter().enumerate() {
            // At most MAX_ITEMS rules: the index fits.
            let index = u32::try_from(index).unwrap_or(u32::MAX);
            let subject = match rule.subject {
                Subject::User(u) => {
                    let u = users.intern(u);
                    by_user.push((u, index));
                    CompiledSubject::User(u)
                }
                Subject::Group(g) => {
                    let g = user_groups.intern(g);
                    by_user_group.push((g, index));
                    CompiledSubject::Group(g)
                }
            };
            let target = match rule.target {
                Target::Account(a) => {
                    let a = accounts.intern(a);
                    by_account.push((a, index));
                    CompiledTarget::Account(a)
                }
                Target::AccountGroup(g) => {
                    let g = account_groups.intern(g);
                    by_account_group.push((g, index));
                    CompiledTarget::Group(g)
                }
            };
            let (schedule, network) = conditions(rule, &schedule_index, &network_index)?;
            compiled.push(CompiledRule {
                id: rule.id,
                subject,
                target,
                protocols: rule.protocols,
                effect: rule.effect,
                valid_from: rule.valid_from,
                valid_until: rule.valid_until,
                schedule,
                network,
            });
        }

        let users = users.finish();
        let user_group_count = user_groups.finish().len();
        let account_group_count = account_groups.finish().len();
        // The accounts are renumbered in identifier order.
        let (account_ids, renumber) = sorted_accounts(accounts.finish());
        let account_pairs = renumbered(account_pairs, &renumber);
        let by_account = renumbered(by_account, &renumber);
        for rule in &mut compiled {
            if let CompiledTarget::Account(a) = &mut rule.target {
                *a = renumber.get(*a as usize).copied().unwrap_or(u32::MAX);
            }
        }
        let members: Vec<(u32, u32)> = account_pairs.iter().map(|&(a, g)| (g, a)).collect();
        let account_zones =
            compiled_account_zones(&snapshot.account_zones, &account_ids, &mut zones)?;
        let suspended = compiled_suspensions(&snapshot.suspended, &compiled, &users);
        Ok(Self {
            version: snapshot.version,
            groups_of_user: Relation::build(users.len(), user_pairs),
            groups_of_account: Relation::build(account_ids.len(), account_pairs),
            rules_of_account: Relation::build(account_ids.len(), by_account),
            rules_of_account_group: Relation::build(account_group_count, by_account_group),
            accounts_of_group: Relation::build(account_group_count, members),
            rules_of_user: Relation::build(users.len(), by_user),
            rules_of_user_group: Relation::build(user_group_count, by_user_group),
            account_ids,
            users,
            user_group_count,
            account_group_count,
            rules: compiled.into_boxed_slice(),
            schedules: schedules.into_boxed_slice(),
            networks: networks.into_boxed_slice(),
            zones: zones.zones.into_boxed_slice(),
            account_zones: account_zones.into_boxed_slice(),
            suspended,
        })
    }

    /// Its version.
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// What it holds.
    pub fn stats(&self) -> Stats {
        Stats {
            rules: self.rules.len(),
            users: self.users.len(),
            user_groups: self.user_group_count,
            accounts: self.account_ids.len(),
            account_groups: self.account_group_count,
            schedules: self.schedules.len(),
            zones: self.zones.len(),
            networks: self.networks.len(),
        }
    }

    /// The allowing `rule`, with `functions` and sessions of
    /// `max_session_secs`, as a candidate for `request` on the account of
    /// index `account`; `None` when its window is closed. A window is
    /// looked at most one longest session ahead: beyond, it changes nothing
    /// to the session.
    fn candidate<'a>(
        &self,
        rule: &'a CompiledRule,
        (functions, max_session_secs, max_file_mib): (Functions, u32, Option<NonZeroU16>),
        account: u32,
        request: &Request,
    ) -> Option<Candidate<'a>> {
        let horizon = rule
            .valid_until
            .min(request.now.saturating_add(u64::from(MAX_SESSION_SECS)));
        let window_until = self.window(rule, account, request.now, horizon).ok()?;
        Some(Candidate {
            rule,
            functions: functions.for_protocol(request.protocol),
            max_session_secs,
            max_file_mib,
            until: window_until.unwrap_or(rule.valid_until),
            window_until,
        })
    }

    /// When `rule` has a window: the end of the window open at `now` for
    /// the account of index `account`, at most `horizon`; `Err(())` when it
    /// is closed. `Ok(None)`: no window.
    fn window(
        &self,
        rule: &CompiledRule,
        account: u32,
        now: u64,
        horizon: u64,
    ) -> Result<Option<u64>, ()> {
        if rule.schedule == NO_SCHEDULE {
            return Ok(None);
        }
        let Some(schedule) = self.schedules.get(rule.schedule as usize) else {
            return Err(());
        };
        let zone = if schedule.target_zone {
            self.account_zones
                .binary_search_by_key(&account, |&(a, _)| a)
                .ok()
                .and_then(|i| self.account_zones.get(i))
                .map_or(schedule.zone, |&(_, z)| z)
        } else {
            schedule.zone
        };
        let Some(tz) = self.zones.get(usize::from(zone)) else {
            return Err(());
        };
        schedule::open_until(tz, &schedule.slots, now, horizon)
            .map(Some)
            .ok_or(())
    }

    /// Whether `rule` may be used from `origin` (ADR-0064).
    fn reaches(&self, rule: &CompiledRule, origin: Origin) -> bool {
        if rule.network == NO_NETWORK {
            return true;
        }
        match origin {
            Origin::Any => true,
            Origin::Unknown => false,
            Origin::Address(address) => self
                .networks
                .get(rule.network as usize)
                .is_some_and(|prefixes| prefixes.iter().any(|p| p.contains(address))),
        }
    }

    /// The index of `account`: its position among the sorted accounts.
    fn account_index(&self, account: AccountId) -> Option<u32> {
        let index = self.account_ids.binary_search(&account).ok()?;
        u32::try_from(index).ok()
    }

    fn denied(&self, code: Code, rule: Option<RuleId>) -> Decision {
        Decision::Deny(Denied {
            version: Some(self.version),
            code,
            rule,
        })
    }

    /// The refusal when no rule allows, from the rules that nearly did: out
    /// of its window, bound to another network, suspended. The window comes
    /// first: an approval opens that one.
    fn nothing_allows(
        &self,
        closed: Option<RuleId>,
        elsewhere: Option<RuleId>,
        suspended: Option<RuleId>,
    ) -> Decision {
        match (closed, elsewhere) {
            (Some(_), _) => self.denied(Code::OutsideWindow, closed),
            (None, Some(_)) => self.denied(Code::OutsideNetwork, elsewhere),
            (None, None) => self.denied(Code::NoRule, suspended),
        }
    }

    /// Decides `request`. Refused by default; a valid refusing rule wins
    /// over any allowing rule. Among the allowing rules, the one that has
    /// every function wanted (for the protocol) comes first, then files as
    /// large as wanted, then the one that ends last, then the longest
    /// session, then the smallest limit on the files, then the smallest
    /// identifier: the functions of several rules never add up. A rule
    /// suspended for the user allows nothing; when no other does, the
    /// default refusal names it. A rule bound to a network allows nothing
    /// from elsewhere (ADR-0064). The
    /// refused functions are then taken away. Does not allocate.
    pub fn decide(&self, request: &Request) -> Decision {
        let (Some(&user), Some(account)) = (
            self.users.get(&request.user),
            self.account_index(request.account),
        ) else {
            return self.denied(Code::NoRule, None);
        };
        let groups = self.groups_of_user.get(user);
        let wanted = request.wanted.for_protocol(request.protocol);

        let mut deny: Option<RuleId> = None;
        let mut taken = Functions::NONE;
        let mut restricted_by: Option<RuleId> = None;
        let mut closed: Option<RuleId> = None;
        let mut elsewhere: Option<RuleId> = None;
        let mut suspended: Option<RuleId> = None;
        let mut best: Option<Candidate<'_>> = None;

        let direct = self.rules_of_account.get(account);
        let via_groups = self
            .groups_of_account
            .get(account)
            .iter()
            .flat_map(|&g| self.rules_of_account_group.get(g));
        for &index in direct.iter().chain(via_groups) {
            let Some(rule) = self.rules.get(index as usize) else {
                continue;
            };
            if !rule.protocols.contains(request.protocol)
                || request.now < rule.valid_from
                || request.now >= rule.valid_until
            {
                continue;
            }
            if !names(rule.subject, user, groups) {
                continue;
            }
            match rule.effect {
                Effect::Deny => lowest(&mut deny, rule.id),
                Effect::DenyFunctions(functions) => {
                    taken = taken.union(functions);
                    lowest(&mut restricted_by, rule.id);
                }
                Effect::Allow { .. } if self.suspended.binary_search(&(index, user)).is_ok() => {
                    lowest(&mut suspended, rule.id);
                }
                Effect::Allow { .. } if !self.reaches(rule, request.origin) => {
                    lowest(&mut elsewhere, rule.id);
                }
                Effect::Allow {
                    functions,
                    max_session_secs,
                    max_file_mib,
                } => match self.candidate(
                    rule,
                    (functions, max_session_secs, max_file_mib),
                    account,
                    request,
                ) {
                    Some(candidate) => {
                        let mib = request.wanted_file_mib;
                        if best.is_none_or(|b| better(&candidate, &b, wanted, mib)) {
                            best = Some(candidate);
                        }
                    }
                    None => lowest(&mut closed, rule.id),
                },
            }
        }

        if deny.is_some() {
            return self.denied(Code::DeniedByRule, deny);
        }
        let Some(Candidate {
            rule,
            functions,
            max_session_secs,
            max_file_mib,
            until,
            window_until,
        }) = best
        else {
            return self.nothing_allows(closed, elsewhere, suspended);
        };
        // Taking functions away may leave a one-way SSH transfer: dropped too.
        let granted = functions.difference(taken).for_protocol(request.protocol);
        let remaining = until.saturating_sub(request.now);
        Decision::Allow(Allowed {
            version: self.version,
            rule: rule.id,
            functions: granted,
            missing: wanted.difference(granted),
            restricted_by: if granted == functions {
                None
            } else {
                restricted_by
            },
            max_session_secs: u32::try_from(remaining)
                .map_or(max_session_secs, |r| r.min(max_session_secs)),
            max_file_mib: max_file_mib
                .filter(|_| !granted.intersection(Functions::TRANSFER).is_empty()),
            valid_until: rule.valid_until,
            window_until,
        })
    }

    /// The catalogue of `user` at `now`, from `origin`: every account and protocol the
    /// user may open, each decided as [`Self::decide`] decides it (no
    /// function wanted), so a refusing rule takes an entry away. Sorted by
    /// account, then protocol. The candidates are the accounts named by the
    /// allowing rules of the user and of their groups, valid at `now`;
    /// their number bounds the work.
    pub fn catalog(&self, user: UserId, origin: Origin, now: u64) -> Vec<CatalogEntry> {
        let mut entries = Vec::new();
        self.each_decision(user, origin, now, false, |account, protocol, decision| {
            match decision {
                Decision::Allow(allowed) => entries.push(CatalogEntry {
                    account,
                    protocol,
                    max_session_secs: allowed.max_session_secs,
                    valid_until: allowed.valid_until,
                    window_closed: false,
                    elsewhere: false,
                }),
                // Listed, so that the user can ask for an approval
                // (ADR-0031, § 8) or knows to come from the right network
                // (ADR-0064); nothing opens under it.
                Decision::Deny(Denied {
                    code: code @ (Code::OutsideWindow | Code::OutsideNetwork),
                    rule: Some(rule),
                    ..
                }) => entries.push(CatalogEntry {
                    account,
                    protocol,
                    max_session_secs: 0,
                    valid_until: self.valid_until_of(rule),
                    window_closed: code == Code::OutsideWindow,
                    elsewhere: code == Code::OutsideNetwork,
                }),
                Decision::Deny(_) => {}
            }
        });
        entries
    }

    /// Every decision about `user` at `now` that names a rule: allowed,
    /// refused by a rule, or out of the window of a rule. The others are
    /// refused by default. Sorted by account, then protocol (ADR-0040).
    pub fn decisions_of_user(&self, user: UserId, now: u64) -> Vec<NamedDecision> {
        let mut decisions = Vec::new();
        self.each_decision(
            user,
            Origin::Any,
            now,
            true,
            |account, protocol, decision| {
                if names_a_rule(&decision) {
                    decisions.push(NamedDecision {
                        user,
                        account,
                        protocol,
                        decision,
                    });
                }
            },
        );
        decisions
    }

    /// Every decision about `account` at `now` that names a rule, for every
    /// user the policy knows: who has access to it, and who is refused by a
    /// rule or out of its window. Sorted by user, then protocol (ADR-0040).
    pub fn decisions_on_account(&self, account: AccountId, now: u64) -> Vec<NamedDecision> {
        let Some(index) = self.account_index(account) else {
            return Vec::new();
        };
        let direct = self.rules_of_account.get(index).iter();
        let via_groups = self
            .groups_of_account
            .get(index)
            .iter()
            .flat_map(|&g| self.rules_of_account_group.get(g));
        let protocols = direct
            .chain(via_groups)
            .filter_map(|&i| self.rules.get(i as usize))
            .filter(|r| r.decides(now))
            .fold(Protocols::NONE, |all, r| all.union(r.protocols));
        if protocols.is_empty() {
            return Vec::new();
        }
        let mut decisions = Vec::new();
        for &user in self.users.keys() {
            for protocol in Protocol::ALL {
                if !protocols.contains(protocol) {
                    continue;
                }
                let decision =
                    self.decide(&plain_request(user, account, protocol, Origin::Any, now));
                if names_a_rule(&decision) {
                    decisions.push(NamedDecision {
                        user,
                        account,
                        protocol,
                        decision,
                    });
                }
            }
        }
        decisions.sort_unstable_by_key(|d| (d.user, d.protocol));
        decisions
    }

    /// Calls `each` with the decision on every account and protocol named
    /// by the allowing rules of `user` and of their groups valid at `now`
    /// (`refusals`: by the refusing ones too), in the order of the accounts
    /// then of the protocols.
    fn each_decision(
        &self,
        user: UserId,
        origin: Origin,
        now: u64,
        refusals: bool,
        mut each: impl FnMut(AccountId, Protocol, Decision),
    ) {
        let Some(&u) = self.users.get(&user) else {
            return;
        };
        let direct = self.rules_of_user.get(u).iter();
        let via_groups = self
            .groups_of_user
            .get(u)
            .iter()
            .flat_map(|&g| self.rules_of_user_group.get(g));
        let mut candidates: Vec<(u32, Protocols)> = Vec::new();
        for &index in direct.chain(via_groups) {
            let Some(rule) = self.rules.get(index as usize) else {
                continue;
            };
            if !rule.decides(now) || !(refusals || matches!(rule.effect, Effect::Allow { .. })) {
                continue;
            }
            match rule.target {
                CompiledTarget::Account(a) => candidates.push((a, rule.protocols)),
                CompiledTarget::Group(g) => candidates.extend(
                    self.accounts_of_group
                        .get(g)
                        .iter()
                        .map(|&a| (a, rule.protocols)),
                ),
            }
        }
        // The accounts are sorted by identifier: so are their indexes.
        candidates.sort_unstable_by_key(|&(a, _)| a);
        for same in candidates.chunk_by(|a, b| a.0 == b.0) {
            let protocols = same
                .iter()
                .fold(Protocols::NONE, |all, &(_, p)| all.union(p));
            let Some(&id) = same
                .first()
                .and_then(|&(account, _)| self.account_ids.get(account as usize))
            else {
                continue;
            };
            for protocol in Protocol::ALL {
                if protocols.contains(protocol) {
                    let decision = self.decide(&plain_request(user, id, protocol, origin, now));
                    each(id, protocol, decision);
                }
            }
        }
    }
}

/// The request for the access itself, without function wanted.
const fn plain_request(
    user: UserId,
    account: AccountId,
    protocol: Protocol,
    origin: Origin,
    now: u64,
) -> Request {
    Request {
        user,
        account,
        protocol,
        wanted: Functions::NONE,
        wanted_file_mib: 0,
        origin,
        now,
    }
}

/// Whether a rule made `decision`, rather than the default refusal.
const fn names_a_rule(decision: &Decision) -> bool {
    match decision {
        Decision::Allow(_) => true,
        Decision::Deny(d) => d.rule.is_some(),
    }
}

impl CompiledRule {
    /// Whether the rule, at `now`, may allow or refuse an access (not only
    /// take functions away).
    const fn decides(&self, now: u64) -> bool {
        now >= self.valid_from
            && now < self.valid_until
            && !matches!(self.effect, Effect::DenyFunctions(_))
    }
}

/// One entry of [`CompiledPolicy::decisions_of_user`] and
/// [`CompiledPolicy::decisions_on_account`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NamedDecision {
    /// The user.
    pub user: UserId,
    /// The account.
    pub account: AccountId,
    /// The protocol.
    pub protocol: Protocol,
    /// The decision: allowed, or refused by a named rule.
    pub decision: Decision,
}

impl CompiledPolicy {
    /// The end of validity of the rule `id` (rules are sorted by
    /// identifier); 0 if it is unknown.
    fn valid_until_of(&self, id: RuleId) -> u64 {
        self.rules
            .binary_search_by_key(&id, |r| r.id)
            .ok()
            .and_then(|i| self.rules.get(i))
            .map_or(0, |r| r.valid_until)
    }
}

/// One entry of [`CompiledPolicy::catalog`]: an account and a protocol the
/// user may open now, or that a rule would allow but for its window or its
/// network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CatalogEntry {
    /// The account.
    pub account: AccountId,
    /// The protocol.
    pub protocol: Protocol,
    /// Longest session now, as the decision gives it.
    pub max_session_secs: u32,
    /// End of validity of the allowing rule retained.
    pub valid_until: u64,
    /// An allowing rule applies, out of its window now (`POL-E007`):
    /// `max_session_secs` is 0 and nothing opens; the user may ask for an
    /// approval (ADR-0031, § 8).
    pub window_closed: bool,
    /// An allowing rule applies, from another network (`POL-E008`):
    /// `max_session_secs` is 0 and nothing opens from here (ADR-0064).
    pub elsewhere: bool,
}

/// The rules of `snapshot` by identifier, each checked.
fn sorted_rules(snapshot: &Snapshot) -> Result<Vec<&Rule>, PolicyError> {
    let mut rules: Vec<&Rule> = snapshot.rules.iter().collect();
    rules.sort_unstable_by_key(|r| r.id);
    for pair in rules.windows(2) {
        if pair[0].id == pair[1].id {
            return Err(PolicyError::DuplicateRule(pair[0].id));
        }
    }
    for rule in &rules {
        validate(rule)?;
    }
    Ok(rules)
}

/// The accounts sorted by identifier, and the new index of each old one.
fn sorted_accounts(accounts: HashMap<AccountId, u32>) -> (Box<[AccountId]>, Vec<u32>) {
    let mut sorted: Vec<(AccountId, u32)> = accounts.into_iter().collect();
    sorted.sort_unstable();
    let mut renumber = vec![0u32; sorted.len()];
    for (new, &(_, old)) in sorted.iter().enumerate() {
        // At most MAX_ITEMS * 2 accounts: the index fits.
        if let Some(slot) = renumber.get_mut(old as usize) {
            *slot = u32::try_from(new).unwrap_or(u32::MAX);
        }
    }
    (sorted.into_iter().map(|(id, _)| id).collect(), renumber)
}

/// `pairs` with their first index renumbered.
fn renumbered(pairs: Vec<(u32, u32)>, renumber: &[u32]) -> Vec<(u32, u32)> {
    pairs
        .into_iter()
        .map(|(a, v)| (renumber.get(a as usize).copied().unwrap_or(u32::MAX), v))
        .collect()
}

/// An allowing rule that applies now.
#[derive(Clone, Copy)]
struct Candidate<'a> {
    rule: &'a CompiledRule,
    /// Its functions, for the protocol.
    functions: Functions,
    max_session_secs: u32,
    max_file_mib: Option<NonZeroU16>,
    /// When it stops allowing: the end of its window open now, else the
    /// end of its validity.
    until: u64,
    /// The end of its window open now, if it has one.
    window_until: Option<u64>,
}

/// Keeps in `kept` the smallest identifier seen.
fn lowest(kept: &mut Option<RuleId>, id: RuleId) {
    if kept.is_none_or(|k| id < k) {
        *kept = Some(id);
    }
}

/// Whether `subject` is `user` or one of their `groups`, sorted.
fn names(subject: CompiledSubject, user: u32, groups: &[u32]) -> bool {
    match subject {
        CompiledSubject::User(u) => u == user,
        CompiledSubject::Group(g) => groups.binary_search(&g).is_ok(),
    }
}

/// The largest file `limit` lets through, in MiB, as a number that orders
/// the limits: no limit is above every limit.
pub fn file_reach(limit: Option<NonZeroU16>) -> u32 {
    limit.map_or(1 << 16, |m| m.get().into())
}

/// Whether `candidate` beats the current best allowing rule: every
/// function wanted, then files as large as wanted, then the latest end (of
/// the window open now, or of the validity), then the longest session, then
/// the smallest limit on the files transferred, then the smallest
/// identifier.
fn better(
    candidate: &Candidate<'_>,
    best: &Candidate<'_>,
    wanted: Functions,
    wanted_file_mib: u32,
) -> bool {
    let key = |c: &Candidate<'_>| {
        (
            c.functions.contains(wanted),
            file_reach(c.max_file_mib) >= wanted_file_mib,
            c.until,
            c.max_session_secs,
            std::cmp::Reverse(file_reach(c.max_file_mib)),
            std::cmp::Reverse(c.rule.id),
        )
    };
    key(candidate) > key(best)
}
