//! The sealed files of a recording, read end to end: for the replay
//! ([`crate::web`]) and for the search ([`crate::search`]).

use ostena_tunnel::Uuid;
use sqlx::PgPool;

use crate::error::CoreError;
use crate::transcripts::{Cursor, Format, Transcripts, Unreadable, WindowRead};

/// The files of a recording closed by a takeover, by rank; those of which
/// nothing was kept left out.
pub(crate) async fn closed_files(pool: &PgPool, id: Uuid) -> Result<Vec<StoredFile>, CoreError> {
    let rows = sqlx::query!(
        "SELECT segment, sha256, size, wrapped_key, key_kid FROM transcript_segment
             WHERE session_id = $1::text::uuid ORDER BY segment",
        id.to_string(),
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|r| {
            StoredFile::of(
                r.segment,
                (r.sha256, r.size),
                (r.wrapped_key, Some(r.key_kid)),
                false,
            )
        })
        .collect())
}

/// A sealed file of a recording. Several follow one another when another
/// core went on with it (ADR-0041, section 8): their clear texts, end to
/// end, are the recording.
pub(crate) struct StoredFile {
    pub(crate) segment: u16,
    pub(crate) sha256: [u8; 32],
    pub(crate) size: u64,
    /// Its key, wrapped, and the identifier of the master key.
    key: Option<(Vec<u8>, String)>,
    /// Sealed complete: with its final chunk.
    complete: bool,
    /// Being written, the last one: its digest and its size mean nothing.
    growing: bool,
}

impl StoredFile {
    /// `None` without a file, or for a row out of its bounds.
    pub(crate) fn of(
        segment: i32,
        (sha256, size): (Option<Vec<u8>>, Option<i64>),
        key: (Option<Vec<u8>>, Option<String>),
        complete: bool,
    ) -> Option<Self> {
        Some(Self {
            segment: u16::try_from(segment).ok()?,
            sha256: sha256?.try_into().ok()?,
            size: u64::try_from(size?).ok()?,
            key: key.0.zip(key.1),
            complete,
            growing: false,
        })
    }

    /// The file being written.
    pub(crate) fn growing(segment: i32, key: (Option<Vec<u8>>, Option<String>)) -> Option<Self> {
        Some(Self {
            growing: true,
            ..Self::of(segment, (Some(vec![0; 32]), Some(0)), key, false)?
        })
    }
}

/// Reads `files` end to end from `from`: a window of about `want` bytes, or all of them without
/// it. The offset of a cursor counts the bytes of the files before; its
/// index is the one of the chunk in its file.
pub(crate) fn read_files(
    transcripts: &Transcripts,
    (id, format): (Uuid, Format),
    files: &[StoredFile],
    from: Option<Cursor>,
    want: usize,
) -> Result<WindowRead, Unreadable> {
    let mut at = from.unwrap_or(Cursor::START);
    let mut read = Vec::new();
    loop {
        let mut base = 0;
        let mut found = None;
        for file in files {
            if base <= at.offset {
                found = Some((file, base));
            }
            base += file.size;
        }
        let Some((file, base)) = found else {
            return Ok(WindowRead::BadCursor);
        };
        let key = file.key.as_ref().map(|(w, k)| (w.as_slice(), k.as_str()));
        let part = (id, file.segment);
        let cursor = Cursor {
            offset: at.offset - base,
            index: at.index,
        };
        let window = if file.growing {
            transcripts.read_growing(part, format, key, cursor, want)?
        } else {
            let stored = (file.size, file.complete);
            transcripts.read_window(part, format, stored, key, cursor, want)?
        };
        let WindowRead::Bytes { plain, next } = window else {
            return Ok(window);
        };
        if read.is_empty() {
            read = plain;
        } else {
            read.extend_from_slice(&plain);
        }
        let next = match next {
            Some(next) => Some(Cursor {
                offset: base + next.offset,
                index: next.index,
            }),
            None => files
                .iter()
                .any(|f| f.segment > file.segment)
                .then_some(Cursor {
                    offset: base + file.size,
                    index: 0,
                }),
        };
        match next {
            // A window is never empty, but the last one, or where the file
            // being written stands.
            Some(next) if !file.growing && (from.is_none() || read.is_empty()) => at = next,
            next => return Ok(WindowRead::Bytes { plain: read, next }),
        }
    }
}
