//! The order in which the addresses of the core are tried (ADR-0041,
//! section 7): the preferred one first, then all the others in parallel,
//! once it failed or did not answer within [`OTHERS_AFTER`]. The passive
//! node of a pair does not listen, so at most one of them answers.
//!
//! The same way for the IP addresses of one name: a core that listens on
//! IPv4 only is reached by a name that also has an IPv6 address.

use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use crate::error::TunnelError;

/// How long the preferred address is tried alone.
pub const OTHERS_AFTER: Duration = Duration::from_secs(1);

/// Most IP addresses tried for one name.
const MAX_RESOLVED: usize = 4;

/// `host:port`: the host, which the certificate must name, and its IP
/// addresses in the order of the system, each once.
///
/// # Errors
///
/// [`TunnelError::ConnectionLost`] if it does not resolve.
pub async fn resolve(address: &str) -> Result<(String, Vec<SocketAddr>), TunnelError> {
    let host = address
        .rsplit_once(':')
        .map_or(address, |(h, _)| h)
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let found = tokio::net::lookup_host(address)
        .await
        .map_err(|e| TunnelError::ConnectionLost(format!("{address} : {e}")))?;
    let mut resolved = Vec::new();
    for one in found {
        if resolved.len() < MAX_RESOLVED && !resolved.contains(&one) {
            resolved.push(one);
        }
    }
    if resolved.is_empty() {
        return Err(TunnelError::ConnectionLost(format!(
            "{address} : aucune adresse"
        )));
    }
    Ok((host, resolved))
}

/// An attempt under way, with the index of its address.
type Attempt<'a, T> = (
    usize,
    Pin<Box<dyn Future<Output = Result<T, TunnelError>> + Send + 'a>>,
);

/// The next attempt to end, taken out of `running`; pending while all of
/// them run, and when there is none.
fn poll_any<T>(
    running: &mut Vec<Attempt<'_, T>>,
    cx: &mut Context<'_>,
) -> Poll<(usize, Result<T, TunnelError>)> {
    for i in 0..running.len() {
        if let Poll::Ready(result) = running[i].1.as_mut().poll(cx) {
            let (address, _) = running.swap_remove(i);
            return Poll::Ready((address, result));
        }
    }
    Poll::Pending
}

/// The failure to report: a refusal by a core says more than an address
/// that does not answer; otherwise the first one.
fn telling(kept: Option<TunnelError>, new: TunnelError) -> TunnelError {
    match kept {
        Some(kept) if !kept.is_path_failure() || new.is_path_failure() => kept,
        _ => new,
    }
}

/// Tries `count` addresses with `dial` (given an index), `preferred` first;
/// returns the first success with its index, and drops the other attempts.
///
/// `last` says that a failure of the preferred address is an answer to
/// respect: the others are then not tried.
///
/// # Errors
///
/// Once every attempt failed: the refusal of a core if there is one, else
/// the first failure.
pub async fn first_up<'a, T, F>(
    count: usize,
    preferred: usize,
    last: fn(&TunnelError) -> bool,
    mut dial: impl FnMut(usize) -> F,
) -> Result<(usize, T), TunnelError>
where
    F: Future<Output = Result<T, TunnelError>> + Send + 'a,
{
    let preferred = if preferred < count { preferred } else { 0 };
    let mut running: Vec<Attempt<'a, T>> = Vec::with_capacity(count);
    running.push((preferred, Box::pin(dial(preferred))));
    let mut others = count > 1;
    let mut failure = None;
    let alone = tokio::time::sleep(OTHERS_AFTER);
    tokio::pin!(alone);
    loop {
        tokio::select! {
            biased;
            (address, result) = poll_fn(|cx| poll_any(&mut running, cx)) => match result {
                Ok(up) => return Ok((address, up)),
                Err(e) => {
                    if others && last(&e) {
                        return Err(e);
                    }
                    failure = Some(telling(failure, e));
                    if !others && running.is_empty() {
                        break;
                    }
                }
            },
            () = &mut alone, if others => {}
        }
        if others {
            others = false;
            for i in (0..count).filter(|i| *i != preferred) {
                running.push((i, Box::pin(dial(i))));
            }
        }
    }
    Err(failure.unwrap_or_else(|| TunnelError::Config("aucune adresse de core".into())))
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use proptest::prelude::*;
    use tokio::time::Instant;

    use super::*;

    #[tokio::test]
    async fn an_address_names_its_host_once() {
        for (address, host) in [("127.0.0.1:8443", "127.0.0.1"), ("[::1]:8443", "::1")] {
            let (name, resolved) = resolve(address).await.unwrap();
            assert_eq!(name, host);
            assert_eq!(resolved, [address.parse().unwrap()]);
        }
        assert!(resolve("sans-port").await.is_err());
    }

    /// What an address does: answers after a delay, or fails after it.
    #[derive(Debug, Clone, Copy)]
    enum Does {
        Up(u64),
        Lost(u64),
        Refuses(u64),
    }

    struct Seen {
        result: Result<(usize, usize), TunnelError>,
        /// Which address was dialled, and when (milliseconds).
        dialled: Vec<(usize, u64)>,
        took: u64,
    }

    /// Runs in simulated time: every delay is exact.
    fn attempt(does: &[Does], preferred: usize, last: fn(&TunnelError) -> bool) -> Seen {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(async {
            let start = Instant::now();
            let ms = || u64::try_from(start.elapsed().as_millis()).unwrap();
            let dialled = Mutex::new(Vec::new());
            let result = first_up(does.len(), preferred, last, |i| {
                dialled.lock().unwrap().push((i, ms()));
                let does = does[i];
                async move {
                    let (Does::Up(after) | Does::Lost(after) | Does::Refuses(after)) = does;
                    tokio::time::sleep(Duration::from_millis(after)).await;
                    match does {
                        Does::Up(_) => Ok(i),
                        Does::Lost(_) => Err(TunnelError::ConnectionLost(i.to_string())),
                        Does::Refuses(_) => Err(TunnelError::Revoked),
                    }
                }
            })
            .await;
            Seen {
                result,
                took: ms(),
                dialled: dialled.into_inner().unwrap(),
            }
        })
    }

    fn never(_: &TunnelError) -> bool {
        false
    }

    #[test]
    fn the_preferred_address_is_tried_alone_first() {
        let seen = attempt(&[Does::Up(1), Does::Up(999), Does::Up(1)], 1, never);
        assert_eq!(seen.result, Ok((1, 1)));
        assert_eq!((seen.dialled, seen.took), (vec![(1, 0)], 999));
    }

    #[test]
    fn a_silent_address_costs_one_second_and_a_refusal_nothing() {
        let seen = attempt(&[Does::Lost(10_000), Does::Up(5), Does::Up(9)], 0, never);
        assert_eq!(seen.result, Ok((1, 1)));
        assert_eq!(seen.dialled, [(0, 0), (1, 1_000), (2, 1_000)]);
        assert_eq!(seen.took, 1_005);

        let seen = attempt(&[Does::Up(5), Does::Lost(3)], 1, never);
        assert_eq!((seen.result, seen.took), (Ok((0, 0)), 8));
    }

    /// Slow, but first: the others were tried for nothing.
    #[test]
    fn the_preferred_address_may_still_win() {
        let seen = attempt(&[Does::Up(1_500), Does::Lost(10)], 0, never);
        assert_eq!((seen.result, seen.took), (Ok((0, 0)), 1_500));
    }

    #[test]
    fn the_refusal_of_a_core_is_reported_first() {
        for order in [
            [Does::Lost(5), Does::Refuses(9), Does::Lost(20)],
            [Does::Refuses(5), Does::Lost(9), Does::Lost(20)],
        ] {
            let seen = attempt(&order, 0, never);
            assert_eq!(seen.result, Err(TunnelError::Revoked));
        }
        let seen = attempt(&[Does::Lost(9), Does::Lost(1)], 0, never);
        assert_eq!(seen.result, Err(TunnelError::ConnectionLost("0".into())));
    }

    /// An answer to respect is never asked again elsewhere.
    #[test]
    fn a_last_answer_stops_there() {
        let last = |e: &TunnelError| *e == TunnelError::Revoked;
        let seen = attempt(&[Does::Refuses(5), Does::Up(1)], 0, last);
        assert_eq!(seen.result, Err(TunnelError::Revoked));
        assert_eq!(seen.dialled, [(0, 0)]);
        // Given once the others are under way: they are awaited.
        let seen = attempt(&[Does::Refuses(1_010), Does::Up(500)], 0, last);
        assert_eq!(seen.result, Ok((1, 1)));
    }

    #[test]
    fn one_address_or_an_index_out_of_range() {
        let seen = attempt(&[Does::Lost(5_000)], 7, never);
        assert_eq!((seen.dialled, seen.took), (vec![(0, 0)], 5_000));
        assert!(seen.result.is_err());
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// Every address is dialled at most once, all within one second;
        /// one that answers is always found.
        #[test]
        fn an_address_that_answers_is_found(
            does in proptest::collection::vec(
                prop_oneof![
                    (0u64..5_000).prop_map(Does::Up),
                    (0u64..5_000).prop_map(Does::Lost),
                    (0u64..5_000).prop_map(Does::Refuses),
                ],
                1..=4,
            ),
            preferred in 0usize..4,
        ) {
            let seen = attempt(&does, preferred, never);
            let up = does.iter().any(|d| matches!(d, Does::Up(_)));
            prop_assert_eq!(seen.result.is_ok(), up);
            let mut addresses: Vec<_> = seen.dialled.iter().map(|d| d.0).collect();
            addresses.sort_unstable();
            addresses.dedup();
            prop_assert_eq!(addresses.len(), seen.dialled.len());
            prop_assert!(seen.dialled.iter().all(|d| d.1 <= 1_000));
        }
    }
}
