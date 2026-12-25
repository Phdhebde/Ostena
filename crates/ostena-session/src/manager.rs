//! The session manager (ADR-0018).
//!
//! Every slot, reserved or open, lives in one table behind one mutex: the
//! check of the three quotas and the taking of the slot are a single step,
//! so that concurrent openings can never exceed a bound (`REG-SEC-06`).
//! The lock is held for a few hash map operations, never across an await
//! nor an observer call; it is not on the data path (the relay only
//! touches an atomic flag, [`Activity::touch`]).

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::{Notify, mpsc, watch};
use tokio::time::Instant;

use crate::error::SessionError;

/// The protocol of a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    /// Native SSH (ADR-0010).
    Ssh,
    /// RDP, native or through the browser.
    Rdp,
    /// VNC.
    Vnc,
    /// A web application.
    Web,
}

impl Protocol {
    /// Name in events.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Rdp => "rdp",
            Self::Vnc => "vnc",
            Self::Web => "web",
        }
    }
}

/// Bounds and delays of the sessions of an agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Sessions of the agent at once, reserved or open, all protocols.
    pub max_sessions: usize,
    /// Sessions of one user at once; `None`: only the agent bound.
    pub max_per_user: Option<usize>,
    /// Sessions towards one target at once; `None`: only the agent bound.
    pub max_per_target: Option<usize>,
    /// A session without traffic for this long is cut; `None`: never.
    pub idle_timeout: Option<Duration>,
    /// Ceiling of the length of a session, whatever the core allows;
    /// `None`: the core's length only.
    pub max_duration: Option<Duration>,
    /// How long before a known end the user is warned
    /// ([`SessionEvent::Warning`]), at most [`MAX_END_WARNING`]; zero: never
    /// (ADR-0031). A revocation leaves at most
    /// [`Limits::revocation_warning`] before the cut.
    pub end_warning: Duration,
}

/// Longest warning before a known end (ADR-0031): five minutes.
pub const MAX_END_WARNING: Duration = Duration::from_secs(300);

/// Longest delay between a revocation and the cut (ADR-0031): the core
/// repeats its notice every 5 s, the cut comes within 30 s of the
/// revocation.
pub const MAX_REVOCATION_WARNING: Duration = Duration::from_secs(25);

/// Most messages of a supervisor waiting for the driver of one session
/// (ADR-0045).
pub const MAX_MESSAGES: usize = 4;

impl Limits {
    /// `max_sessions` at once, no other bound.
    pub fn new(max_sessions: usize) -> Self {
        Self {
            max_sessions,
            max_per_user: None,
            max_per_target: None,
            idle_timeout: None,
            max_duration: None,
            end_warning: Duration::ZERO,
        }
    }

    /// The delay a revoked session is given before it is cut, for its
    /// warning: [`Limits::end_warning`], at most [`MAX_REVOCATION_WARNING`].
    pub fn revocation_warning(&self) -> Duration {
        self.end_warning.min(MAX_REVOCATION_WARNING)
    }
}

/// Who asks for a session, towards what: the keys of the quotas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    /// Protocol.
    pub protocol: Protocol,
    /// The user (identifier given by the core).
    pub subject: [u8; 16],
    /// Their login session, cut on its revocation.
    pub login_session: [u8; 16],
    /// The target, as named in the request (resource name).
    pub target: Arc<str>,
}

/// A slot, reserved or open, as observers and cut predicates see it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    /// The claim.
    pub claim: Claim,
    /// The identifier given by the core, once open.
    pub session_id: Option<[u8; 16]>,
}

/// Why a session ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EndReason {
    /// The user or the target closed it.
    Closed,
    /// Its login session or its right was revoked.
    Revoked,
    /// A supervisor cut it (ADR-0045).
    Cut,
    /// Its maximum length was reached.
    Expired,
    /// No traffic for the idle delay.
    Idle,
    /// The agent stopped.
    Shutdown,
    /// The relay, the target or the recording failed.
    Error,
}

impl EndReason {
    /// Name in events.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Revoked => "revoked",
            Self::Cut => "cut",
            Self::Expired => "expired",
            Self::Idle => "idle",
            Self::Shutdown => "shutdown",
            Self::Error => "error",
        }
    }
}

/// When an open session must end, and why: its maximum length
/// ([`EndReason::Expired`]) or a deadline set by the core after a
/// revocation ([`EndReason::Revoked`]). Only ever brought forward.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deadline {
    /// The instant.
    pub at: Instant,
    /// The reason of the end then.
    pub reason: EndReason,
}

/// What [`SessionManager::shorten`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shortened {
    /// The deadline was brought forward.
    Shortened,
    /// The deadline in place was already earlier or the same: kept.
    Kept,
    /// No open session has this identifier.
    Unknown,
}

/// What [`Session::next`] tells.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    /// The session will end soon: tell the user. Given once per deadline,
    /// [`Limits::end_warning`] before it (at once when the deadline is
    /// nearer).
    Warning(Warning),
    /// A supervisor writes to the user ([`SessionManager::tell`]): show
    /// this text.
    Message(Arc<str>),
    /// This many supervisors now watch the session
    /// ([`SessionManager::observed`]): tell the user. Given at each change.
    Observed(u16),
    /// The session must end, for this reason.
    Ended(EndReason),
}

/// A warning before the end of a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Warning {
    /// Time left before the cut.
    pub remaining: Duration,
    /// The reason of the end to come.
    pub reason: EndReason,
}

/// What a driver that relays in a task of its own must show its user, in
/// the order of the queue ([`Session::follow`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Word {
    /// A message of a supervisor.
    Message(Arc<str>),
    /// This many supervisors now watch the session.
    Observed(u16),
    /// The session ends now, for this reason: say it, then stop.
    End(EndReason),
}

/// How a session ended, for observers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ending {
    /// Why.
    pub reason: EndReason,
    /// How long it was open.
    pub duration: Duration,
}

/// Told of the life of the sessions, for the audit and the recording.
/// Called outside the lock of the manager, on the task that opens or ends
/// the session: an observer must not block.
pub trait Observer: Send + Sync + 'static {
    /// A session opened (identifier given).
    fn opened(&self, _session: &SessionInfo) {}
    /// A slot or an identifier was refused.
    fn refused(&self, _claim: &Claim, _error: SessionError) {}
    /// An open session ended (its slot is released right after).
    fn closed(&self, _session: &SessionInfo, _ending: Ending) {}
}

/// What a slot shares with its holder.
struct SlotShared {
    /// The first cause of the end; `None` while the session may run.
    cut: watch::Sender<Option<EndReason>>,
    /// The deadline, once open; only ever brought forward.
    deadline: watch::Sender<Option<Deadline>>,
    /// Traffic since the last idle check.
    active: AtomicBool,
    /// The messages of a supervisor not yet given to the driver, oldest
    /// first, at most [`MAX_MESSAGES`].
    messages: watch::Sender<VecDeque<Arc<str>>>,
    /// Supervisors who watch the session (ADR-0045).
    observers: watch::Sender<u16>,
    /// Nothing typed reaches the target while nobody watches (ADR-0045,
    /// section 7).
    supervised: AtomicBool,
}

impl SlotShared {
    /// Records `reason` unless a cause is already recorded; whether it was.
    fn cut(&self, reason: EndReason) -> bool {
        self.cut.send_if_modified(|current| {
            if current.is_none() {
                *current = Some(reason);
                true
            } else {
                false
            }
        })
    }
}

struct Slot {
    info: SessionInfo,
    shared: Arc<SlotShared>,
}

#[derive(Default)]
struct State {
    stopping: bool,
    next: u64,
    slots: HashMap<u64, Slot>,
    ids: HashSet<[u8; 16]>,
    users: HashMap<[u8; 16], usize>,
    targets: HashMap<Arc<str>, usize>,
}

struct Inner {
    limits: Limits,
    state: Mutex<State>,
    observers: Vec<Arc<dyn Observer>>,
    drained: Notify,
}

impl Inner {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn refused(&self, claim: &Claim, error: SessionError) {
        for observer in &self.observers {
            observer.refused(claim, error);
        }
    }
}

/// The sessions of an agent. Cheap to clone: one table shared by every
/// protocol.
#[derive(Clone)]
pub struct SessionManager {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for SessionManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionManager")
            .field("limits", &self.inner.limits)
            .field("slots", &self.len())
            .finish_non_exhaustive()
    }
}

impl SessionManager {
    /// A manager within `limits`, telling `observers`.
    pub fn new(limits: Limits, observers: Vec<Arc<dyn Observer>>) -> Self {
        Self {
            inner: Arc::new(Inner {
                limits,
                state: Mutex::new(State::default()),
                observers,
                drained: Notify::new(),
            }),
        }
    }

    /// The bounds and delays.
    pub fn limits(&self) -> Limits {
        self.inner.limits
    }

    /// Reserves a slot for `claim`, within the three quotas, in one step.
    /// Released when the [`Reservation`] (or the [`Session`] it becomes) is
    /// dropped.
    ///
    /// # Errors
    ///
    /// `SES-E001` to `SES-E003` (a quota), `SES-E005` (stopping).
    pub fn reserve(&self, claim: Claim) -> Result<Reservation, SessionError> {
        let limits = self.inner.limits;
        let taken = {
            let mut state = self.inner.state();
            let user = state.users.get(&claim.subject).copied().unwrap_or(0);
            let target = state.targets.get(&claim.target).copied().unwrap_or(0);
            if state.stopping {
                Err(SessionError::ShuttingDown)
            } else if state.slots.len() >= limits.max_sessions {
                Err(SessionError::AgentLimit(limits.max_sessions))
            } else if let Some(max) = limits.max_per_user.filter(|m| user >= *m) {
                Err(SessionError::UserLimit(max))
            } else if let Some(max) = limits.max_per_target.filter(|m| target >= *m) {
                Err(SessionError::TargetLimit(max))
            } else {
                let (cut, _) = watch::channel(None);
                let (deadline, _) = watch::channel(None);
                let shared = Arc::new(SlotShared {
                    cut,
                    deadline,
                    active: AtomicBool::new(false),
                    messages: watch::channel(VecDeque::new()).0,
                    observers: watch::channel(0).0,
                    supervised: AtomicBool::new(false),
                });
                let key = state.next;
                state.next += 1;
                *state.users.entry(claim.subject).or_insert(0) += 1;
                *state.targets.entry(claim.target.clone()).or_insert(0) += 1;
                state.slots.insert(
                    key,
                    Slot {
                        info: SessionInfo {
                            claim: claim.clone(),
                            session_id: None,
                        },
                        shared: shared.clone(),
                    },
                );
                Ok((key, shared))
            }
        };
        match taken {
            Ok((key, shared)) => Ok(Reservation {
                guard: SlotGuard {
                    inner: self.inner.clone(),
                    key,
                },
                shared,
                claim,
            }),
            Err(error) => {
                self.inner.refused(&claim, error);
                Err(error)
            }
        }
    }

    /// [`reserve`](Self::reserve) then [`Reservation::activate`].
    ///
    /// # Errors
    ///
    /// `SES-E001` to `SES-E005`.
    pub fn open(
        &self,
        claim: Claim,
        session_id: [u8; 16],
        max_duration: Duration,
    ) -> Result<Session, SessionError> {
        self.reserve(claim)?.activate(session_id, max_duration)
    }

    /// Cuts every slot, reserved or open, that `select` designates, for
    /// `reason` (unless it is already ending for another one); returns how
    /// many were designated. A reserved slot ends as soon as it is open.
    pub fn cut_where(
        &self,
        mut select: impl FnMut(&SessionInfo) -> bool,
        reason: EndReason,
    ) -> usize {
        let state = self.inner.state();
        let mut count = 0;
        for slot in state.slots.values().filter(|s| select(&s.info)) {
            slot.shared.cut(reason);
            count += 1;
        }
        count
    }

    /// Brings the deadline of the open session `session_id` forward to
    /// `deadline` (ADR-0031): never later than the one in place, which is
    /// kept otherwise. The session ends then for `deadline.reason`, after
    /// its warning ([`SessionEvent::Warning`]).
    pub fn shorten(&self, session_id: [u8; 16], deadline: Deadline) -> Shortened {
        let state = self.inner.state();
        let Some(slot) = state
            .slots
            .values()
            .find(|s| s.info.session_id == Some(session_id))
        else {
            return Shortened::Unknown;
        };
        let mut outcome = Shortened::Kept;
        slot.shared
            .deadline
            .send_if_modified(|current| match current {
                Some(current) if deadline.at < current.at => {
                    *current = deadline;
                    outcome = Shortened::Shortened;
                    true
                }
                _ => false,
            });
        outcome
    }

    /// Applies a deadline set by the core for the open session `session_id`
    /// (ADR-0031), received at `received`: `Some(after)`, the end is brought
    /// forward to `received + after` ([`EndReason::Expired`]); `None`, the
    /// access is refused, the session ends after the revocation warning
    /// ([`Limits::revocation_warning`], [`EndReason::Revoked`]). Never
    /// later than the deadline in place.
    pub fn apply_core_deadline(
        &self,
        session_id: [u8; 16],
        after: Option<Duration>,
        received: Instant,
    ) -> Shortened {
        let deadline = match after {
            Some(after) => Deadline {
                at: received.checked_add(after).unwrap_or_else(far_future),
                reason: EndReason::Expired,
            },
            None => Deadline {
                at: received + self.inner.limits.revocation_warning(),
                reason: EndReason::Revoked,
            },
        };
        self.shorten(session_id, deadline)
    }

    /// Gives `text`, written by a supervisor, to the driver of the open
    /// session `session_id` ([`SessionEvent::Message`]); `false` if there is
    /// none, or if [`MAX_MESSAGES`] already wait: the text is dropped.
    pub fn tell(&self, session_id: [u8; 16], text: Arc<str>) -> bool {
        let state = self.inner.state();
        let Some(slot) = state
            .slots
            .values()
            .find(|s| s.info.session_id == Some(session_id))
        else {
            return false;
        };
        slot.shared.messages.send_if_modified(|waiting| {
            let room = waiting.len() < MAX_MESSAGES;
            if room {
                waiting.push_back(text);
            }
            room
        })
    }

    /// Slots, reserved or open, that `select` designates.
    pub fn count(&self, mut select: impl FnMut(&SessionInfo) -> bool) -> usize {
        self.inner
            .state()
            .slots
            .values()
            .filter(|s| select(&s.info))
            .count()
    }

    /// Says how many supervisors watch the session `session_id`
    /// ([`SessionEvent::Observed`]); `None` if there is none, otherwise
    /// whether the number changed.
    pub fn observed(&self, session_id: [u8; 16], observers: u16) -> Option<bool> {
        let state = self.inner.state();
        let slot = state
            .slots
            .values()
            .find(|s| s.info.session_id == Some(session_id))?;
        Some(slot.shared.observers.send_if_modified(|current| {
            let changed = *current != observers;
            *current = observers;
            changed
        }))
    }

    /// Whether the open session `session_id` must be watched to be used
    /// ([`Session::supervise`]).
    pub fn is_supervised(&self, session_id: [u8; 16]) -> bool {
        let state = self.inner.state();
        state
            .slots
            .values()
            .find(|s| s.info.session_id == Some(session_id))
            .is_some_and(|s| s.shared.supervised.load(Ordering::Acquire))
    }

    /// Slots, reserved or open.
    pub fn len(&self) -> usize {
        self.inner.state().slots.len()
    }

    /// No slot.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Refuses new slots (`SES-E005`) and cuts every slot for
    /// [`EndReason::Shutdown`]; returns how many.
    pub fn shutdown(&self) -> usize {
        self.inner.state().stopping = true;
        self.cut_where(|_| true, EndReason::Shutdown)
    }

    /// Waits until no slot is left.
    pub async fn drained(&self) {
        loop {
            let notified = self.inner.drained.notified();
            let mut notified = std::pin::pin!(notified);
            notified.as_mut().enable();
            if self.is_empty() {
                return;
            }
            notified.await;
        }
    }
}

/// Releases a slot when dropped.
struct SlotGuard {
    inner: Arc<Inner>,
    key: u64,
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        let empty = {
            let mut state = self.inner.state();
            if let Some(slot) = state.slots.remove(&self.key) {
                if let Some(id) = slot.info.session_id {
                    state.ids.remove(&id);
                }
                decrement(&mut state.users, &slot.info.claim.subject);
                decrement(&mut state.targets, &slot.info.claim.target);
            }
            state.slots.is_empty()
        };
        if empty {
            self.inner.drained.notify_waiters();
        }
    }
}

fn decrement<K: Eq + std::hash::Hash + ?Sized, Q: std::borrow::Borrow<K> + Eq + std::hash::Hash>(
    counts: &mut HashMap<Q, usize>,
    key: &K,
) {
    if let Some(count) = counts.get_mut(key) {
        *count -= 1;
        if *count == 0 {
            counts.remove(key);
        }
    }
}

/// A slot taken before the core decides; released when dropped.
pub struct Reservation {
    guard: SlotGuard,
    shared: Arc<SlotShared>,
    claim: Claim,
}

impl std::fmt::Debug for Reservation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reservation")
            .field("claim", &self.claim)
            .finish_non_exhaustive()
    }
}

impl Reservation {
    /// The claim.
    pub fn claim(&self) -> &Claim {
        &self.claim
    }

    /// Whether the slot was cut meanwhile (revocation, stop).
    pub fn is_cut(&self) -> bool {
        self.shared.cut.borrow().is_some()
    }

    /// Opens the session `session_id` (given by the core) on this slot, for
    /// at most `max_duration` (and the agent ceiling). A cut that arrived
    /// while reserved is kept: [`Session::ended`] returns it at once.
    ///
    /// # Errors
    ///
    /// `SES-E004`: a session with this identifier is already open; the slot
    /// is released.
    pub fn activate(
        self,
        session_id: [u8; 16],
        max_duration: Duration,
    ) -> Result<Session, SessionError> {
        let inner = self.guard.inner.clone();
        let limits = inner.limits;
        let length = limits
            .max_duration
            .map_or(max_duration, |ceiling| ceiling.min(max_duration));
        let now = Instant::now();
        let info = {
            let mut state = inner.state();
            // The slot lives as long as its guard, held here.
            if state.ids.contains(&session_id) || !state.slots.contains_key(&self.guard.key) {
                None
            } else {
                state.ids.insert(session_id);
                // Under the lock, with the identifier: a deadline set by
                // `shorten` from now on applies to this one.
                self.shared.deadline.send_replace(Some(Deadline {
                    at: now.checked_add(length).unwrap_or_else(far_future),
                    reason: EndReason::Expired,
                }));
                state.slots.get_mut(&self.guard.key).map(|slot| {
                    slot.info.session_id = Some(session_id);
                    slot.info.clone()
                })
            }
        };
        let Some(info) = info else {
            inner.refused(&self.claim, SessionError::DuplicateId);
            return Err(SessionError::DuplicateId);
        };
        for observer in &inner.observers {
            observer.opened(&info);
        }
        let cut = self.shared.cut.subscribe();
        let deadline = self.shared.deadline.subscribe();
        let messages = self.shared.messages.subscribe();
        let observers = self.shared.observers.subscribe();
        Ok(Session {
            guard: self.guard,
            shared: self.shared,
            cut,
            deadline,
            messages,
            observers,
            shown: 0,
            info,
            opened: now,
            idle: limits.idle_timeout,
            warning: limits.end_warning.min(MAX_END_WARNING),
            warned: None,
            last_active: now,
            reason: None,
        })
    }
}

/// Waits until one of the receivers sees a change.
async fn any_changed<A, B, C, D>(
    a: &mut watch::Receiver<A>,
    b: &mut watch::Receiver<B>,
    c: &mut watch::Receiver<C>,
    d: &mut watch::Receiver<D>,
) {
    use std::future::Future as _;
    let mut a = std::pin::pin!(a.changed());
    let mut b = std::pin::pin!(b.changed());
    let mut c = std::pin::pin!(c.changed());
    let mut d = std::pin::pin!(d.changed());
    std::future::poll_fn(|cx| {
        if a.as_mut().poll(cx).is_ready()
            || b.as_mut().poll(cx).is_ready()
            || c.as_mut().poll(cx).is_ready()
            || d.as_mut().poll(cx).is_ready()
        {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await;
}

/// About thirty years from now: a length that overflows the clock.
fn far_future() -> Instant {
    Instant::now() + Duration::from_hours(24 * 365 * 30)
}

/// Marks the traffic of a session, for its idle delay. Cheap to clone and
/// to call on every packet: one relaxed atomic store.
#[derive(Clone)]
pub struct Activity(Arc<SlotShared>);

impl std::fmt::Debug for Activity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Activity")
    }
}

impl Activity {
    /// Traffic now.
    pub fn touch(&self) {
        self.0.active.store(true, Ordering::Relaxed);
    }
}

/// Whether what the user types may reach the target: always, except in a
/// supervised session that nobody watches ([`Session::supervise`]). Cheap to
/// clone, and to ask on every input: two loads.
#[derive(Clone)]
pub struct Gate(Option<Arc<SlotShared>>);

impl std::fmt::Debug for Gate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Gate").field(&self.is_open()).finish()
    }
}

impl Gate {
    /// A gate that never closes, without a session.
    pub const OPEN: Self = Self(None);

    /// Whether an input may go to the target now.
    pub fn is_open(&self) -> bool {
        self.0.as_ref().is_none_or(|shared| {
            !shared.supervised.load(Ordering::Acquire) || *shared.observers.borrow() > 0
        })
    }
}

/// An open session. Dropping it tells the observers that it ended and
/// releases its slot.
pub struct Session {
    guard: SlotGuard,
    shared: Arc<SlotShared>,
    cut: watch::Receiver<Option<EndReason>>,
    deadline: watch::Receiver<Option<Deadline>>,
    messages: watch::Receiver<VecDeque<Arc<str>>>,
    observers: watch::Receiver<u16>,
    /// The number of observers last given to the driver.
    shown: u16,
    info: SessionInfo,
    opened: Instant,
    idle: Option<Duration>,
    /// How long before its deadline the session warns; zero: never.
    warning: Duration,
    /// The deadline already warned of.
    warned: Option<Instant>,
    last_active: Instant,
    reason: Option<EndReason>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("info", &self.info)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// What observers see of it.
    pub fn info(&self) -> &SessionInfo {
        &self.info
    }

    /// When and why it ends at the latest: its maximum length, or an
    /// earlier deadline set by [`SessionManager::shorten`].
    pub fn deadline(&self) -> Deadline {
        self.deadline.borrow().unwrap_or_else(|| Deadline {
            at: far_future(),
            reason: EndReason::Expired,
        })
    }

    /// The handle the relay marks the traffic with.
    pub fn activity(&self) -> Activity {
        Activity(self.shared.clone())
    }

    /// From now on, and until its end, nothing typed may reach the target
    /// while no supervisor watches the session (ADR-0045, section 7).
    pub fn supervise(&self) {
        self.shared.supervised.store(true, Ordering::Release);
    }

    /// What the relay asks before it passes an input on.
    pub fn gate(&self) -> Gate {
        Gate(Some(self.shared.clone()))
    }

    /// Asks the session to end for `reason` (unless it is already ending
    /// for another one).
    pub fn cut(&self, reason: EndReason) {
        self.shared.cut(reason);
    }

    /// Waits until the session must end, and tells why: a cut (revocation,
    /// stop, lost recording), its deadline, or its idle delay. The first
    /// cause wins and is kept. Warnings and messages are skipped: a driver that can tell
    /// the user uses [`Session::next`]. Cancel safe.
    pub async fn ended(&mut self) -> EndReason {
        loop {
            if let SessionEvent::Ended(reason) = self.next().await {
                return reason;
            }
        }
    }

    /// As [`Session::ended`], passing to `words` what the user must be
    /// told meanwhile, then the end itself. A full or closed queue loses a
    /// message, never delays the end; the number of observers waits for
    /// room. Cancel safe.
    pub async fn follow(&mut self, words: &mpsc::Sender<Word>) -> EndReason {
        let mut observed = None;
        loop {
            let event = tokio::select! {
                biased;
                Ok(room) = words.reserve(), if observed.is_some() => {
                    if let Some(observers) = observed.take() {
                        room.send(Word::Observed(observers));
                    }
                    continue;
                }
                event = self.next() => event,
            };
            match event {
                SessionEvent::Observed(observers) => observed = Some(observers),
                SessionEvent::Message(text) => {
                    let _ = words.try_send(Word::Message(text));
                }
                SessionEvent::Warning(_) => {}
                SessionEvent::Ended(reason) => {
                    let _ = words.try_send(Word::End(reason));
                    return reason;
                }
            }
        }
    }

    /// Waits for the next event of the session: a warning before its
    /// deadline ([`Limits::end_warning`] before it, once per deadline), a
    /// message of a supervisor, a change of the number of observers, or its
    /// end, as [`Session::ended`]. Cancel safe.
    pub async fn next(&mut self) -> SessionEvent {
        let period = self
            .idle
            .map(|idle| (idle / 8).max(Duration::from_millis(50)));
        loop {
            if let Some(reason) = *self.cut.borrow_and_update() {
                self.reason = Some(reason);
                return SessionEvent::Ended(reason);
            }
            let deadline = self.deadline();
            self.deadline.borrow_and_update();
            let now = Instant::now();
            if now >= deadline.at {
                self.end(deadline.reason);
                continue;
            }
            let mut wake = deadline.at;
            if !self.warning.is_zero() && self.warned != Some(deadline.at) {
                let warn_at = deadline.at.checked_sub(self.warning).unwrap_or(now);
                if now >= warn_at {
                    self.warned = Some(deadline.at);
                    return SessionEvent::Warning(Warning {
                        remaining: deadline.at.saturating_duration_since(now),
                        reason: deadline.reason,
                    });
                }
                wake = wake.min(warn_at);
            }
            if let (Some(idle), Some(period)) = (self.idle, period) {
                if self.shared.active.swap(false, Ordering::Relaxed) {
                    self.last_active = now;
                }
                if now.saturating_duration_since(self.last_active) >= idle {
                    self.end(EndReason::Idle);
                    continue;
                }
                wake = wake.min(now + period);
            }
            if let Some(text) = self.message() {
                return SessionEvent::Message(text);
            }
            let observers = *self.observers.borrow_and_update();
            if observers != self.shown {
                self.shown = observers;
                return SessionEvent::Observed(observers);
            }
            // The senders live in `shared`, held here: `changed` fails never.
            let changed = any_changed(
                &mut self.cut,
                &mut self.deadline,
                &mut self.messages,
                &mut self.observers,
            );
            let _ = tokio::time::timeout_at(wake, changed).await;
        }
    }

    /// The oldest message waiting, taken.
    fn message(&mut self) -> Option<Arc<str>> {
        if self.messages.borrow_and_update().is_empty() {
            return None;
        }
        let mut oldest = None;
        self.shared.messages.send_if_modified(|waiting| {
            oldest = waiting.pop_front();
            // Only the driver, here, waits for a change.
            false
        });
        oldest
    }

    fn end(&self, reason: EndReason) {
        self.shared.cut(reason);
    }

    /// Ends the session for `reason`, unless a cause was already recorded
    /// (the first one is kept), then releases it.
    pub fn finish(mut self, reason: EndReason) {
        self.shared.cut(reason);
        self.reason = *self.cut.borrow();
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let reason = self
            .reason
            .or(*self.cut.borrow())
            .unwrap_or(EndReason::Closed);
        let ending = Ending {
            reason,
            duration: self.opened.elapsed(),
        };
        for observer in &self.guard.inner.observers {
            observer.closed(&self.info, ending);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex as StdMutex;

    use super::*;

    fn claim(user: u8, target: &str) -> Claim {
        Claim {
            protocol: Protocol::Ssh,
            subject: [user; 16],
            login_session: [user; 16],
            target: Arc::from(target),
        }
    }

    fn id(n: u8) -> [u8; 16] {
        [n; 16]
    }

    const HOUR: Duration = Duration::from_secs(3600);

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
    }

    #[derive(Default)]
    struct Recorder(StdMutex<Vec<String>>);

    impl Observer for Recorder {
        fn opened(&self, s: &SessionInfo) {
            self.0
                .lock()
                .unwrap()
                .push(format!("opened {}", s.session_id.unwrap()[0]));
        }
        fn refused(&self, _: &Claim, e: SessionError) {
            self.0.lock().unwrap().push(format!("refused {}", e.code()));
        }
        fn closed(&self, s: &SessionInfo, e: Ending) {
            self.0.lock().unwrap().push(format!(
                "closed {} {}",
                s.session_id.unwrap()[0],
                e.reason.as_str()
            ));
        }
    }

    #[test]
    fn quotas_of_the_agent_the_user_and_the_target() {
        let limits = Limits {
            max_per_user: Some(2),
            max_per_target: Some(3),
            ..Limits::new(4)
        };
        let m = SessionManager::new(limits, Vec::new());
        let a1 = m.reserve(claim(1, "a")).unwrap();
        let a2 = m.reserve(claim(1, "b")).unwrap();
        assert_eq!(
            m.reserve(claim(1, "c")).unwrap_err(),
            SessionError::UserLimit(2)
        );
        let b1 = m.reserve(claim(2, "a")).unwrap();
        let c1 = m.reserve(claim(3, "a")).unwrap();
        assert_eq!(
            m.reserve(claim(4, "z")).unwrap_err(),
            SessionError::AgentLimit(4)
        );
        drop(a2);
        assert_eq!(
            m.reserve(claim(4, "a")).unwrap_err(),
            SessionError::TargetLimit(3)
        );
        let d1 = m.reserve(claim(4, "b")).unwrap();
        assert_eq!(m.len(), 4);
        drop((a1, b1, c1, d1));
        assert!(m.is_empty());
        let state = m.inner.state();
        assert!(state.users.is_empty() && state.targets.is_empty() && state.ids.is_empty());
    }

    #[test]
    fn duplicate_identifiers_are_refused_and_their_slot_released() {
        let recorder = Arc::new(Recorder::default());
        let m = SessionManager::new(Limits::new(8), vec![recorder.clone()]);
        let first = m.open(claim(1, "a"), id(7), HOUR).unwrap();
        assert_eq!(
            m.open(claim(2, "b"), id(7), HOUR).unwrap_err(),
            SessionError::DuplicateId
        );
        assert_eq!(m.len(), 1);
        drop(first);
        // Released with its session: the identifier is free again.
        let again = m.open(claim(2, "b"), id(7), HOUR).unwrap();
        again.finish(EndReason::Revoked);
        assert_eq!(
            *recorder.0.lock().unwrap(),
            [
                "opened 7",
                "refused SES-E004",
                "closed 7 closed",
                "opened 7",
                "closed 7 revoked"
            ]
        );
    }

    #[test]
    fn a_supervised_session_is_shut_while_nobody_watches() {
        let m = SessionManager::new(Limits::new(8), Vec::new());
        let free = m.open(claim(1, "a"), id(1), HOUR).unwrap();
        let held = m.open(claim(1, "a"), id(2), HOUR).unwrap();
        let (open, gate) = (free.gate(), held.gate());
        assert!(open.is_open() && gate.is_open() && Gate::OPEN.is_open());
        held.supervise();
        assert!(m.is_supervised(id(2)) && !m.is_supervised(id(1)) && !m.is_supervised(id(3)));
        assert!(open.is_open() && !gate.is_open());
        assert_eq!(m.observed(id(2), 1), Some(true));
        assert!(gate.is_open());
        assert_eq!(m.observed(id(2), 2), Some(true));
        assert!(gate.is_open());
        assert_eq!(m.observed(id(2), 0), Some(true));
        assert!(!gate.is_open());
        // A handle that outlives its session does not open.
        drop(held);
        assert!(!gate.is_open());
    }

    #[test]
    fn a_cut_while_reserved_is_seen_once_open() {
        runtime().block_on(async {
            let m = SessionManager::new(Limits::new(8), Vec::new());
            let r = m.reserve(claim(1, "a")).unwrap();
            let other = m.reserve(claim(2, "a")).unwrap();
            let cut = m.cut_where(|s| s.claim.login_session == [1; 16], EndReason::Revoked);
            assert_eq!(cut, 1);
            assert!(r.is_cut() && !other.is_cut());
            let mut s = r.activate(id(1), HOUR).unwrap();
            assert_eq!(s.ended().await, EndReason::Revoked);
            // The first cause is kept.
            s.cut(EndReason::Shutdown);
            assert_eq!(s.ended().await, EndReason::Revoked);
        });
    }

    #[test]
    fn maximum_length_and_agent_ceiling() {
        runtime().block_on(async {
            let limits = Limits {
                max_duration: Some(Duration::from_millis(60)),
                ..Limits::new(8)
            };
            let m = SessionManager::new(limits, Vec::new());
            let mut s = m.open(claim(1, "a"), id(1), HOUR).unwrap();
            let start = std::time::Instant::now();
            assert_eq!(s.ended().await, EndReason::Expired);
            assert!(start.elapsed() >= Duration::from_millis(60));
            assert!(start.elapsed() < Duration::from_secs(5));
            let mut s = m
                .open(claim(1, "a"), id(2), Duration::from_millis(20))
                .unwrap();
            assert_eq!(s.ended().await, EndReason::Expired);
        });
    }

    #[test]
    fn idle_delay_is_pushed_back_by_traffic() {
        runtime().block_on(async {
            let limits = Limits {
                idle_timeout: Some(Duration::from_millis(400)),
                ..Limits::new(8)
            };
            let m = SessionManager::new(limits, Vec::new());
            let mut s = m.open(claim(1, "a"), id(1), HOUR).unwrap();
            let activity = s.activity();
            let start = std::time::Instant::now();
            tokio::spawn(async move {
                for _ in 0..8 {
                    activity.touch();
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            });
            let reason = s.ended().await;
            assert_eq!(reason, EndReason::Idle);
            // Traffic for 800 ms, then 400 ms of silence (+ one check).
            let elapsed = start.elapsed();
            assert!(elapsed >= Duration::from_millis(1100), "{elapsed:?}");
            assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
        });
    }

    #[test]
    fn shutdown_cuts_refuses_and_drains() {
        runtime().block_on(async {
            let m = SessionManager::new(Limits::new(8), Vec::new());
            let mut s = m.open(claim(1, "a"), id(1), HOUR).unwrap();
            let r = m.reserve(claim(2, "a")).unwrap();
            assert_eq!(m.shutdown(), 2);
            assert_eq!(
                m.reserve(claim(3, "a")).unwrap_err(),
                SessionError::ShuttingDown
            );
            assert_eq!(s.ended().await, EndReason::Shutdown);
            let waiter = m.clone();
            let drained = tokio::spawn(async move { waiter.drained().await });
            tokio::task::yield_now().await;
            assert!(!drained.is_finished());
            drop(s);
            drop(r);
            tokio::time::timeout(Duration::from_secs(5), drained)
                .await
                .unwrap()
                .unwrap();
        });
    }

    fn paused() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap()
    }

    const SECOND: Duration = Duration::from_secs(1);

    #[test]
    fn a_deadline_is_brought_forward_never_pushed_back() {
        paused().block_on(async {
            let m = SessionManager::new(Limits::new(8), Vec::new());
            let mut s = m.open(claim(1, "a"), id(1), HOUR).unwrap();
            let start = Instant::now();
            assert_eq!(s.deadline().at, start + HOUR);
            let later = Deadline {
                at: start + 2 * HOUR,
                reason: EndReason::Revoked,
            };
            assert_eq!(m.shorten(id(1), later), Shortened::Kept);
            assert_eq!(s.deadline().at, start + HOUR);
            assert_eq!(s.deadline().reason, EndReason::Expired);
            let sooner = Deadline {
                at: start + 20 * SECOND,
                reason: EndReason::Revoked,
            };
            assert_eq!(m.shorten(id(1), sooner), Shortened::Shortened);
            assert_eq!(m.shorten(id(1), sooner), Shortened::Kept);
            assert_eq!(m.shorten(id(2), sooner), Shortened::Unknown);
            // A reserved slot has no identifier yet.
            let _r = m.reserve(claim(2, "a")).unwrap();
            assert_eq!(m.shorten(id(2), sooner), Shortened::Unknown);
            assert_eq!(s.ended().await, EndReason::Revoked);
            assert_eq!(Instant::now(), start + 20 * SECOND);
        });
    }

    #[test]
    fn a_waiting_session_sees_its_deadline_brought_forward() {
        paused().block_on(async {
            let m = SessionManager::new(Limits::new(8), Vec::new());
            let mut s = m.open(claim(1, "a"), id(1), HOUR).unwrap();
            let start = Instant::now();
            let manager = m.clone();
            tokio::spawn(async move {
                tokio::time::sleep(10 * SECOND).await;
                manager.shorten(
                    id(1),
                    Deadline {
                        at: Instant::now() + 15 * SECOND,
                        reason: EndReason::Expired,
                    },
                );
            });
            assert_eq!(s.ended().await, EndReason::Expired);
            assert_eq!(Instant::now(), start + 25 * SECOND);
        });
    }

    #[test]
    fn warnings_come_before_each_deadline_once() {
        paused().block_on(async {
            let limits = Limits {
                end_warning: 15 * SECOND,
                ..Limits::new(8)
            };
            assert_eq!(limits.revocation_warning(), 15 * SECOND);
            let m = SessionManager::new(limits, Vec::new());
            let mut s = m.open(claim(1, "a"), id(1), 60 * SECOND).unwrap();
            let start = Instant::now();
            assert_eq!(
                s.next().await,
                SessionEvent::Warning(Warning {
                    remaining: 15 * SECOND,
                    reason: EndReason::Expired
                })
            );
            assert_eq!(Instant::now(), start + 45 * SECOND);
            // A revocation now: the new deadline is nearer than the
            // warning, which is given at once.
            m.shorten(
                id(1),
                Deadline {
                    at: Instant::now() + 5 * SECOND,
                    reason: EndReason::Revoked,
                },
            );
            assert_eq!(
                s.next().await,
                SessionEvent::Warning(Warning {
                    remaining: 5 * SECOND,
                    reason: EndReason::Revoked
                })
            );
            assert_eq!(Instant::now(), start + 45 * SECOND);
            assert_eq!(s.next().await, SessionEvent::Ended(EndReason::Revoked));
            assert_eq!(Instant::now(), start + 50 * SECOND);
            // The first cause is kept.
            assert_eq!(s.next().await, SessionEvent::Ended(EndReason::Revoked));
        });
    }

    #[test]
    fn core_deadlines_revoke_after_the_warning_or_shorten() {
        paused().block_on(async {
            let limits = Limits {
                end_warning: 15 * SECOND,
                ..Limits::new(8)
            };
            let m = SessionManager::new(limits, Vec::new());
            let mut s = m.open(claim(1, "a"), id(1), HOUR).unwrap();
            let start = Instant::now();
            assert_eq!(
                m.apply_core_deadline(id(1), Some(600 * SECOND), start),
                Shortened::Shortened
            );
            assert_eq!(
                s.deadline(),
                Deadline {
                    at: start + 600 * SECOND,
                    reason: EndReason::Expired
                }
            );
            // Refused, received 3 s ago: cut 15 s after the reception.
            tokio::time::advance(3 * SECOND).await;
            assert_eq!(
                m.apply_core_deadline(id(1), None, start),
                Shortened::Shortened
            );
            // The same notice again, later: not pushed back.
            assert_eq!(
                m.apply_core_deadline(id(1), None, Instant::now()),
                Shortened::Kept
            );
            assert_eq!(
                s.next().await,
                SessionEvent::Warning(Warning {
                    remaining: 12 * SECOND,
                    reason: EndReason::Revoked
                })
            );
            assert_eq!(s.ended().await, EndReason::Revoked);
            assert_eq!(Instant::now(), start + 15 * SECOND);
        });
    }

    #[test]
    fn messages_reach_the_driver_in_order_and_are_bounded() {
        paused().block_on(async {
            let m = SessionManager::new(Limits::new(8), Vec::new());
            let mut s = m.open(claim(1, "a"), id(1), HOUR).unwrap();
            assert!(!m.tell(id(2), "inconnue".into()));
            for n in 0..MAX_MESSAGES {
                assert!(m.tell(id(1), n.to_string().into()));
            }
            assert!(!m.tell(id(1), "de trop".into()));
            for n in 0..MAX_MESSAGES {
                assert_eq!(
                    s.next().await,
                    SessionEvent::Message(n.to_string().as_str().into())
                );
            }
            // One that arrives while the driver waits wakes it at once.
            let start = Instant::now();
            let teller = m.clone();
            let told = tokio::spawn(async move {
                tokio::time::sleep(SECOND).await;
                teller.tell(id(1), "plus tard".into())
            });
            assert_eq!(s.next().await, SessionEvent::Message("plus tard".into()));
            assert_eq!(Instant::now(), start + SECOND);
            assert!(told.await.unwrap());
            // A driver that shows nothing skips them; the cut comes first.
            assert!(m.tell(id(1), "ignoré".into()));
            assert_eq!(
                m.cut_where(|i| i.session_id == Some(id(1)), EndReason::Cut),
                1
            );
            assert_eq!(s.next().await, SessionEvent::Ended(EndReason::Cut));
            assert_eq!(s.ended().await, EndReason::Cut);
            assert_eq!(Instant::now(), start + SECOND);
        });
    }

    #[test]
    fn the_driver_is_told_each_change_of_the_observers() {
        paused().block_on(async {
            let m = SessionManager::new(Limits::new(8), Vec::new());
            let mut s = m.open(claim(1, "a"), id(1), 60 * SECOND).unwrap();
            assert_eq!(m.observed(id(2), 1), None);
            assert_eq!(m.observed(id(1), 0), Some(false));
            assert_eq!(m.observed(id(1), 1), Some(true));
            // Repeated by the core.
            assert_eq!(m.observed(id(1), 1), Some(false));
            assert_eq!(s.next().await, SessionEvent::Observed(1));
            // Only the last number counts.
            m.observed(id(1), 2);
            m.observed(id(1), 0);
            assert_eq!(s.next().await, SessionEvent::Observed(0));
            // A full queue delays the number, it does not lose it.
            let (words, mut heard) = mpsc::channel(1);
            m.tell(id(1), "un".into());
            m.observed(id(1), 3);
            let hearing = tokio::spawn(async move {
                tokio::time::sleep(SECOND).await;
                [heard.recv().await, heard.recv().await]
            });
            assert_eq!(s.follow(&words).await, EndReason::Expired);
            assert_eq!(
                hearing.await.unwrap(),
                [Some(Word::Message("un".into())), Some(Word::Observed(3))]
            );
        });
    }

    #[test]
    fn a_driver_in_a_task_is_told_the_words_then_the_end() {
        paused().block_on(async {
            let limits = Limits {
                end_warning: 15 * SECOND,
                ..Limits::new(8)
            };
            let m = SessionManager::new(limits, Vec::new());
            let mut s = m.open(claim(1, "a"), id(1), 60 * SECOND).unwrap();
            let (words, mut heard) = mpsc::channel(MAX_MESSAGES);
            assert!(m.tell(id(1), "un".into()));
            assert_eq!(s.follow(&words).await, EndReason::Expired);
            assert_eq!(heard.recv().await, Some(Word::Message("un".into())));
            assert_eq!(heard.recv().await, Some(Word::End(EndReason::Expired)));
            // Nobody listens: the end comes all the same.
            drop(heard);
            assert_eq!(s.follow(&words).await, EndReason::Expired);
        });
    }

    #[test]
    fn warnings_are_bounded() {
        let limits = Limits {
            end_warning: HOUR,
            ..Limits::new(8)
        };
        assert_eq!(limits.revocation_warning(), MAX_REVOCATION_WARNING);
        paused().block_on(async {
            let m = SessionManager::new(limits, Vec::new());
            let mut s = m.open(claim(1, "a"), id(1), HOUR).unwrap();
            let start = Instant::now();
            assert!(matches!(s.next().await, SessionEvent::Warning(_)));
            assert_eq!(Instant::now(), start + HOUR - MAX_END_WARNING);
            // Without a warning, none is given.
            let m = SessionManager::new(Limits::new(8), Vec::new());
            let mut s = m.open(claim(1, "a"), id(2), 30 * SECOND).unwrap();
            assert_eq!(s.next().await, SessionEvent::Ended(EndReason::Expired));
        });
    }

    #[test]
    fn count_by_protocol_and_state() {
        let m = SessionManager::new(Limits::new(8), Vec::new());
        let _open = m.open(claim(1, "a"), id(1), HOUR).unwrap();
        let mut rdp = claim(2, "a");
        rdp.protocol = Protocol::Rdp;
        let _reserved = m.reserve(rdp).unwrap();
        assert_eq!(m.count(|s| s.claim.protocol == Protocol::Ssh), 1);
        assert_eq!(m.count(|s| s.session_id.is_some()), 1);
        assert_eq!(m.len(), 2);
    }
}
