//! No copy of the recordings outside Linux, where no pair exists
//! (ADR-0041): there is never a value of these types.

use std::path::PathBuf;
use std::sync::Arc;

use ostena_tunnel::Uuid;
use tokio::sync::watch;

use crate::transcripts::{Format, Progress};

/// The active side of the copy.
#[derive(Debug)]
pub enum Copies {}

/// The copy of a recording in progress.
pub(crate) enum Following {}

/// A file to copy.
#[expect(dead_code, reason = "a pair")]
pub(crate) struct Source {
    pub(crate) id: (),
    pub(crate) path: PathBuf,
    pub(crate) wrapped: Vec<u8>,
    pub(crate) kid: String,
}

pub(crate) fn file_id(_: Uuid, _: u16, _: Format) {}

pub(crate) fn seal_of(_: &ostena_recorder::Sealed) {}

impl Copies {
    pub(crate) fn follow(
        self: &Arc<Self>,
        _: Source,
        _: watch::Receiver<Progress>,
        _: watch::Sender<Progress>,
    ) -> Following {
        match **self {}
    }

    pub(crate) fn left_behind(&self) {
        match *self {}
    }

    #[expect(clippy::unused_async, reason = "as on Linux")]
    pub(crate) async fn remove(&self, _: Uuid, _: Format) -> bool {
        match *self {}
    }
}

impl Following {
    #[expect(clippy::unused_async, reason = "as on Linux")]
    pub(crate) async fn finish(self, (): ()) -> Option<[u8; 16]> {
        match self {}
    }
}
