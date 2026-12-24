//! No copy of the recordings outside Linux, where no pair exists
//! (ADR-0041): there is never a value of these types.

use std::future::Ready;
use std::path::PathBuf;
use std::sync::Arc;

use ostena_tunnel::Uuid;
use tokio::sync::watch;

use crate::transcripts::state::SealedState;
use crate::transcripts::{Format, Progress, Transcripts};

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

/// The seal of a file.
pub(crate) struct Seal;

pub(crate) fn seal_of(_: &ostena_recorder::Sealed) -> Seal {
    Seal
}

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

    pub(crate) fn remove(&self, _: Uuid, _: Format) -> Ready<bool> {
        match *self {}
    }

    pub(crate) fn complete(&self, _: &Arc<Transcripts>, _: &Source, _: Format) -> Ready<()> {
        match *self {}
    }

    pub(crate) fn copy_closed(
        &self,
        _: &Source,
        _: (u64, [u8; 32]),
        _: Option<SealedState>,
    ) -> Ready<Option<[u8; 16]>> {
        match *self {}
    }
}

impl Following {
    pub(crate) fn finish(self, _: Seal) -> Ready<Option<[u8; 16]>> {
        match self {}
    }
}
