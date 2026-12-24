//! A connection to the vault kept open for the next request: a session
//! then waits for one round trip, not for a TLS handshake.
//!
//! One connection waits at most. Requests at the same time open their own,
//! and none waits for another. Nothing is kept of the answers.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::time::timeout;

use crate::client::{Endpoint, Session};
use crate::error::LinkError;
use crate::message::{Answer, PeerRequest};
use crate::store::{IdentityStore, Stored};

/// Time given to one attempt, connection included. There are two at most:
/// the user waits less than the five seconds of a session.
const ATTEMPT: Duration = Duration::from_secs(2);
/// A connection unused for longer is not tried: the vault closes it after
/// fifteen minutes, and a firewall forgets it sooner.
const KEPT: Duration = Duration::from_mins(5);

struct Kept {
    session: Session,
    identity: Arc<Stored>,
    used: Instant,
}

/// The way to one vault, for one client.
pub struct Line {
    endpoint: Endpoint,
    store: IdentityStore,
    kept: Mutex<Option<Kept>>,
}

impl Line {
    /// Connects at the first request only.
    pub fn new(endpoint: Endpoint, store: IdentityStore) -> Self {
        Self {
            endpoint,
            store,
            kept: Mutex::new(None),
        }
    }

    fn take(&self) -> Option<Kept> {
        self.kept
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .filter(|kept| kept.used.elapsed() < KEPT)
    }

    async fn open(&self) -> Result<Kept, LinkError> {
        // Read again each time: a renewal replaces it.
        let identity = Arc::new(self.store.load()?);
        Ok(Kept {
            session: Session::open(&self.endpoint, &identity.identity).await?,
            identity,
            used: Instant::now(),
        })
    }

    /// Sends the request that `make` builds with the identity in use, and
    /// gives the answer, a refusal of the vault included, with what `make`
    /// kept and that identity.
    ///
    /// A connection already open that fails, or whose certificate was
    /// replaced since, is opened again once and the request made again. A
    /// grant is not spent twice so: the vault refuses the second one
    /// (`VLT-E007`) if it had served the first.
    ///
    /// # Errors
    ///
    /// [`LinkError`]: nothing was answered.
    pub async fn ask<T>(
        &self,
        make: impl Fn(&Stored) -> Result<(PeerRequest, T), LinkError>,
    ) -> Result<(Answer, T, Arc<Stored>), LinkError> {
        if let Some(kept) = self.take() {
            match self.attempt(async { Ok(kept) }, &make).await {
                Ok((Answer::Refused { code, .. }, ..)) if code == "VLT-E002" => {}
                Err(LinkError::Unreachable(_) | LinkError::UnknownPeer) => {}
                other => return other,
            }
        }
        self.attempt(self.open(), &make).await
    }

    async fn attempt<T>(
        &self,
        connection: impl Future<Output = Result<Kept, LinkError>>,
        make: &impl Fn(&Stored) -> Result<(PeerRequest, T), LinkError>,
    ) -> Result<(Answer, T, Arc<Stored>), LinkError> {
        timeout(ATTEMPT, async {
            let mut kept = connection.await?;
            let (request, context) = make(&kept.identity)?;
            let answer = kept.session.ask(&request).await?;
            let identity = Arc::clone(&kept.identity);
            kept.used = Instant::now();
            // Only after a whole answer: a request given up never leaves
            // its answer to the next one.
            *self.kept.lock().unwrap_or_else(PoisonError::into_inner) = Some(kept);
            Ok((answer, context, identity))
        })
        .await
        .unwrap_or_else(|_| Err(LinkError::Unreachable("délai dépassé".into())))
    }
}
