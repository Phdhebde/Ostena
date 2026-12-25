//! The clipboard and the files of an isolated browser: what the person
//! brings to the application, and what they take from it.
//!
//! - **Rights**: each way has its function ([`Functions`]); without it the
//!   browser of the person never sends nor receives anything of the kind.
//! - **Nothing beside the browser**: a file goes from the application to
//!   the portal, or back, through the memory of the sandbox. Neither the
//!   agent nor the sandbox writes it anywhere.
//! - **Trace**: each file has its line in the recording (`file`: way, name,
//!   size, SHA-256), even one that did not end; each text its event, with
//!   its size and digest, never what it says.
//! - **From the application**: a page that is a file, one that a page made
//!   (`blob:`, `data:`), one that it asks to save, and what it prints, as a
//!   PDF. One at a time, read as the portal takes it.
//! - **To the application**: what a field of a page asks for, chosen by the
//!   person in the portal.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ostena_crypto::sha256;
use ostena_frame::SessionFunctions;
use ostena_frame::payload::{FileName, UNKNOWN_SIZE};

use super::*;
use crate::error::Code;
use crate::isolated::control::Taken;
use crate::isolated::files::{FIND_MADE, MAX_CLIPBOARD, MAX_FILE};
use crate::journal::{Kind, WebEvent, now_ms};

/// Files that wait at once for the ones before them.
pub(super) const MAX_JOBS: usize = 8;
/// Bytes asked to the browser, or given to it, at once.
const PIECE: usize = 256 * 1024;
/// Most files of one deposit.
const MAX_FILES: u16 = 100;

/// Reasons of a `FileCancel`.
const NOT_ALLOWED: u16 = 1;
const TOO_LARGE: u16 = 2;
const FAILED: u16 = 3;

pub(super) const NO_DOWNLOAD: &str =
    "Téléchargement refusé : votre accès ne permet pas de récupérer des fichiers.";

/// The clipboard and the files that the right allows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[expect(clippy::struct_excessive_bools, reason = "one function each")]
pub struct Functions {
    /// The text of the person reaches the application.
    pub clipboard_to_target: bool,
    /// The text of the application reaches the person.
    pub clipboard_from_target: bool,
    /// Files of the person reach the application.
    pub upload: bool,
    /// Files of the application reach the person.
    pub download: bool,
    /// Largest file of the right.
    pub max_file_bytes: Option<u64>,
}

impl Functions {
    /// What the `HelloAck` announces.
    pub(super) fn announced(self) -> SessionFunctions {
        let mut out = SessionFunctions::NONE;
        for (allowed, function) in [
            (
                self.clipboard_to_target,
                SessionFunctions::CLIPBOARD_TO_TARGET,
            ),
            (
                self.clipboard_from_target,
                SessionFunctions::CLIPBOARD_FROM_TARGET,
            ),
        ] {
            if allowed {
                out = out.union(function);
            }
        }
        out
    }

    fn largest(self) -> u64 {
        self.max_file_bytes
            .map_or(MAX_FILE, |max| max.min(MAX_FILE))
    }
}

/// A file on its way: its line in the recording is written whatever
/// happens.
struct Passage<'a> {
    journal: &'a dyn Journal,
    session: &'a str,
    method: &'static str,
    name: String,
    started: tokio::time::Instant,
    hash: sha256::Hasher,
    /// Why it did not pass: cut, until it is told otherwise.
    code: Option<Code>,
}

impl<'a> Passage<'a> {
    fn new<W, C>(shared: &'a Shared<W, C>, method: &'static str, name: &str) -> Self {
        Self {
            journal: shared.journal.as_ref(),
            session: &shared.session,
            method,
            name: name.to_owned(),
            started: tokio::time::Instant::now(),
            hash: sha256::Hasher::new(),
            code: Some(Code::FileCut),
        }
    }

    fn end(mut self, code: Option<Code>) {
        self.code = code;
    }
}

impl Drop for Passage<'_> {
    fn drop(&mut self) {
        let bytes = self.hash.len();
        let sha256 = self.hash.digest();
        let (bytes_in, bytes_out) = if self.method == "UPLOAD" {
            (bytes, 0)
        } else {
            (0, bytes)
        };
        let code = self.code;
        self.journal.record(&WebEvent {
            ts_ms: now_ms(),
            session: self.session.to_owned(),
            kind: if code.is_some() {
                Kind::Denied
            } else {
                Kind::File
            },
            origin: String::new(),
            method: self.method.into(),
            path: self.name.clone(),
            status: code.map_or(200, |code| code.status().as_u16()),
            bytes_in,
            bytes_out,
            duration_ms: u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
            code: code.map(Code::as_str),
            scope_code: None,
            sha256: code.is_none().then_some(sha256),
        });
        tracing::info!(
            event = "web.file",
            session = %self.session,
            method = self.method,
            name = %self.name,
            bytes,
            sha256 = code.is_none().then(|| hex(&sha256)),
            code = code.map(Code::as_str),
        );
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

fn clipboard_event(session: &str, direction: &str, text: &[u8]) {
    tracing::info!(
        event = "web.clipboard_transfer",
        session,
        direction,
        bytes = text.len(),
        sha256 = %hex(&sha256::digest(text)),
    );
}

/// A file that the application gives.
#[derive(Debug)]
pub(super) enum Job {
    /// The answer to a stopped request.
    Response {
        session: Option<String>,
        taken: Taken,
    },
    /// What a page offers to save.
    Made {
        session: Option<String>,
        frame: String,
        url: String,
        name: String,
        /// Its address may be asked, if it is one of the application.
        allowed: bool,
    },
    /// What a page prints.
    Print { session: String },
}

impl Job {
    fn method(&self) -> &'static str {
        match self {
            Self::Print { .. } => "PRINT",
            _ => "DOWNLOAD",
        }
    }
}

/// Asks for a file: refused at once without the function, or when too many
/// wait.
pub(super) async fn ask<W: AsyncWrite + Unpin, C: AsyncWrite + Unpin>(
    shared: &Shared<W, C>,
    job: Job,
) -> io::Result<()> {
    let (job, said, code) = if shared.functions.download {
        match shared.jobs.try_send(job) {
            Ok(()) => return Ok(()),
            Err(e) => (
                e.into_inner(),
                "Trop de téléchargements à la fois : attendez la fin des premiers.",
                Code::FileCut,
            ),
        }
    } else {
        (job, NO_DOWNLOAD, Code::DownloadDenied)
    };
    let name = match &job {
        Job::Response { taken, .. } => taken.name.as_str(),
        Job::Made { name, .. } => name,
        Job::Print { .. } => "impression.pdf",
    };
    Passage::new(shared, job.method(), name).end(Some(code));
    shared.out.lock().await.say(said).await?;
    give_up(shared, &job).await
}

/// Lets the browser go on without the page that was a file.
async fn give_up<W: AsyncWrite + Unpin, C: AsyncWrite + Unpin>(
    shared: &Shared<W, C>,
    job: &Job,
) -> io::Result<()> {
    match job {
        Job::Response { session, taken } => {
            let stop = json!({ "requestId": taken.request, "errorReason": "Aborted" });
            shared
                .command(session.as_deref(), "Fetch.failRequest", stop)
                .await?;
            close_unused(shared, &taken.frame).await
        }
        Job::Made { frame, .. } => close_unused(shared, frame).await,
        Job::Print { .. } => Ok(()),
    }
}

/// Closes the tab of `frame` if it was opened for a file only.
pub(super) async fn close_unused<W: AsyncWrite + Unpin, C: AsyncWrite + Unpin>(
    shared: &Shared<W, C>,
    frame: &str,
) -> io::Result<()> {
    let unused = {
        let state = shared.state();
        state.tabs.len() > 1 && state.tabs.iter().any(|t| t.target == frame && !t.used)
    };
    if unused {
        let close = json!({ "targetId": frame });
        shared.command(None, "Target.closeTarget", close).await?;
    }
    Ok(())
}

/// Why a file did not pass.
enum Failure {
    /// The portal is gone.
    Portal,
    Browser,
    /// Told to the person, and in the recording.
    File(Code, u16, String),
}

impl Failure {
    fn read() -> Self {
        let said = "Téléchargement impossible : le fichier n'a pas pu être lu.";
        Self::File(Code::FileCut, FAILED, said.into())
    }
}

/// Where the bytes of a file are.
enum Source {
    /// A stream of the browser, seen from this page.
    Stream(Option<String>, String),
    Bytes(Vec<u8>),
}

/// Brings the files to the portal.
pub(super) struct Transfers {
    asked: mpsc::Receiver<Job>,
    /// Number of the last one.
    last: u32,
}

impl Transfers {
    pub(super) fn new(asked: mpsc::Receiver<Job>) -> Self {
        Self { asked, last: 0 }
    }

    pub(super) async fn run<W: AsyncWrite + Unpin, C: AsyncWrite + Unpin>(
        mut self,
        shared: &Shared<W, C>,
    ) -> Cause {
        while let Some(job) = self.asked.recv().await {
            self.last = self.last.wrapping_add(1);
            let done = match bring(shared, self.last, &job).await {
                Err(Failure::Portal) => return Cause::PortalLost,
                Err(Failure::Browser) => return Cause::BrowserStopped,
                Ok(()) => Ok(()),
                Err(Failure::File(_, reason, said)) => {
                    let mut out = shared.out.lock().await;
                    let cancel = Payload::FileCancel {
                        transfer: self.last,
                        reason,
                    };
                    match out.write(&cancel).await {
                        Ok(()) => out.say(&said).await,
                        Err(e) => Err(e),
                    }
                }
            };
            if done.is_err() {
                return Cause::PortalLost;
            }
            if give_up(shared, &job).await.is_err() {
                return Cause::BrowserStopped;
            }
        }
        std::future::pending().await
    }
}

/// The name of a printed page.
async fn title<W: AsyncWrite + Unpin, C: AsyncWrite + Unpin>(
    shared: &Shared<W, C>,
    session: &str,
) -> Result<String, Failure> {
    let title = json!({ "expression": "document.title", "returnByValue": true });
    let title = shared
        .call(Some(session), "Runtime.evaluate", title)
        .await
        .map_err(|_| Failure::Browser)?;
    let title = text(&title["result"]["value"]);
    Ok(files::clean_name(&format!("{title}.pdf"), "impression.pdf"))
}

/// Finds the bytes of a file, its name and its size if it is known.
async fn open<W: AsyncWrite + Unpin, C: AsyncWrite + Unpin>(
    shared: &Shared<W, C>,
    job: &Job,
) -> Result<(Source, u64), Failure> {
    let call = async |session: Option<&str>, method: &str, params: Value| {
        shared
            .call(session, method, params)
            .await
            .map_err(|_| Failure::Browser)
    };
    let stream = |session: Option<&str>, stream: &Value| match stream.as_str() {
        Some(stream) => Ok(Source::Stream(
            session.map(ToOwned::to_owned),
            stream.to_owned(),
        )),
        None => Err(Failure::read()),
    };
    match job {
        Job::Response { session, taken } => {
            let session = session.as_deref();
            let take = json!({ "requestId": taken.request });
            let taking = call(session, "Fetch.takeResponseBodyAsStream", take).await?;
            Ok((stream(session, &taking["stream"])?, taken.size))
        }
        Job::Print { session } => {
            let session = Some(session.as_str());
            let how = json!({
                "transferMode": "ReturnAsStream", "printBackground": true,
                "preferCSSPageSize": true,
            });
            let printed = call(session, "Page.printToPDF", how).await?;
            Ok((stream(session, &printed["stream"])?, UNKNOWN_SIZE))
        }
        Job::Made {
            session,
            frame,
            url,
            allowed,
            ..
        } => {
            let session = session.as_deref();
            if url.starts_with("data:") {
                let bytes = files::data_url(url).ok_or_else(Failure::read)?;
                let size = bytes.len() as u64;
                return Ok((Source::Bytes(bytes), size));
            }
            if url.starts_with("blob:") {
                let find = json!({ "expression": format!("{FIND_MADE}({})", json!(url)) });
                let found = call(session, "Runtime.evaluate", find).await?;
                let object = json!({ "objectId": found["result"]["objectId"] });
                let blob = call(session, "IO.resolveBlob", object).await?;
                let uuid = blob["uuid"].as_str().ok_or_else(Failure::read)?;
                let handle = format!("blob:{uuid}").into();
                return Ok((stream(session, &handle)?, UNKNOWN_SIZE));
            }
            if !allowed {
                let said = "Téléchargement refusé : adresse hors de l'application.";
                return Err(Failure::File(Code::ForeignOrigin, NOT_ALLOWED, said.into()));
            }
            let fetch = json!({
                "frameId": frame, "url": url,
                "options": { "disableCache": false, "includeCredentials": true },
            });
            let got = call(session, "Network.loadNetworkResource", fetch).await?;
            let resource = &got["resource"];
            if !(200..300).contains(&resource["httpStatusCode"].as_u64().unwrap_or(0)) {
                return Err(Failure::read());
            }
            Ok((stream(session, &resource["stream"])?, UNKNOWN_SIZE))
        }
    }
}

/// Brings one file to the portal.
async fn bring<W: AsyncWrite + Unpin, C: AsyncWrite + Unpin>(
    shared: &Shared<W, C>,
    transfer: u32,
    job: &Job,
) -> Result<(), Failure> {
    let name = match job {
        Job::Response { taken, .. } => taken.name.clone(),
        Job::Made { name, .. } => name.clone(),
        Job::Print { session } => title(shared, session).await?,
    };
    let mut passage = Passage::new(shared, job.method(), &name);
    let (source, size) = match open(shared, job).await {
        Ok(opened) => opened,
        Err(failure) => {
            if let Failure::File(code, ..) = &failure {
                passage.end(Some(*code));
            }
            return Err(failure);
        }
    };
    let sent = send(shared, transfer, &mut passage, (&source, size)).await;
    if let Source::Stream(session, handle) = &source {
        let close = json!({ "handle": handle });
        shared
            .command(session.as_deref(), "IO.close", close)
            .await
            .map_err(|_| Failure::Browser)?;
    }
    match &sent {
        Ok(()) => passage.end(None),
        Err(Failure::File(code, ..)) => passage.end(Some(*code)),
        Err(_) => {}
    }
    sent
}

async fn send<W: AsyncWrite + Unpin, C: AsyncWrite + Unpin>(
    shared: &Shared<W, C>,
    transfer: u32,
    passage: &mut Passage<'_>,
    (source, size): (&Source, u64),
) -> Result<(), Failure> {
    let largest = shared.functions.largest();
    let too_large = || {
        let said = format!(
            "Téléchargement refusé : fichier au-delà de {} Mio.",
            largest / (1024 * 1024)
        );
        Failure::File(Code::FileTooLarge, TOO_LARGE, said)
    };
    if size != UNKNOWN_SIZE && size > largest {
        return Err(too_large());
    }
    let name = FileName::new(&passage.name).map_err(|_| Failure::read())?;
    let offer = Payload::FileOffer {
        transfer,
        size,
        name,
    };
    let write = async |payload: &Payload<'_>| {
        shared
            .out
            .lock()
            .await
            .write(payload)
            .await
            .map_err(|_| Failure::Portal)
    };
    write(&offer).await?;
    loop {
        // What is not recorded does not leave.
        shared.room().await;
        let (bytes, last) = match source {
            Source::Bytes(bytes) => (bytes.clone(), true),
            Source::Stream(session, handle) => {
                let read = json!({ "handle": handle, "size": PIECE });
                let read = shared
                    .call(session.as_deref(), "IO.read", read)
                    .await
                    .map_err(|_| Failure::Browser)?;
                files::piece(&read).ok_or_else(Failure::read)?
            }
        };
        for data in bytes.chunks(MAX_FRAGMENT) {
            let offset = passage.hash.len();
            if offset + data.len() as u64 > largest {
                return Err(too_large());
            }
            passage.hash.update(data);
            let data = Opaque::new(data);
            write(&Payload::FileChunk {
                transfer,
                offset,
                data,
            })
            .await?;
        }
        if last {
            break;
        }
    }
    let digest = passage.hash.digest();
    write(&Payload::FileEnd { transfer, digest }).await
}

/// Gives the person what a page copied.
pub(super) async fn copy<W: AsyncWrite + Unpin, C>(
    shared: &Shared<W, C>,
    text: String,
) -> io::Result<()> {
    if !shared.functions.clipboard_from_target || !shared.gate.is_open() {
        return Ok(());
    }
    clipboard_event(&shared.session, "from_target", text.as_bytes());
    let mut out = shared.out.lock().await;
    out.write(&Payload::ClipboardText(Opaque::new(text.as_bytes())))
        .await
}

/// A piece of the clipboard of the person; once whole, the browser has it,
/// and the key that pastes comes next.
pub(super) async fn paste<W: AsyncWrite + Unpin, C: AsyncWrite + Unpin>(
    shared: &Shared<W, C>,
    pasted: &mut Vec<u8>,
    data: Vec<u8>,
    last: bool,
) -> io::Result<()> {
    if shared.functions.clipboard_to_target && pasted.len() <= MAX_CLIPBOARD {
        pasted.extend(data);
    }
    if !last {
        return Ok(());
    }
    let whole = std::mem::take(pasted);
    let refused = if !shared.functions.clipboard_to_target {
        Some("fonction clipboard-to-target absente du droit")
    } else if !shared.gate.is_open() {
        Some("aucun superviseur présent")
    } else if whole.len() > MAX_CLIPBOARD {
        Some("texte au-delà de la taille maximale")
    } else {
        None
    };
    let (None, Ok(text), Some(tab)) = (refused, String::from_utf8(whole), shared.displayed())
    else {
        tracing::info!(
            event = "web.clipboard_refused",
            session = %shared.session,
            reason = refused.unwrap_or("texte non UTF-8"),
        );
        return Ok(());
    };
    clipboard_event(&shared.session, "to_target", text.as_bytes());
    // In a world of its own, where the page changed nothing.
    let session = Some(tab.session.as_str());
    let world = json!({ "frameId": tab.target, "worldName": "ostena" });
    let world = shared
        .call(session, "Page.createIsolatedWorld", world)
        .await?;
    let write = json!({
        "expression": format!("navigator.clipboard.writeText({})", json!(text)),
        "contextId": world["executionContextId"], "userGesture": true, "awaitPromise": true,
        "returnByValue": true,
    });
    shared.call(session, "Runtime.evaluate", write).await?;
    Ok(())
}

/// A field of a page asks for files.
pub(super) async fn choose<W: AsyncWrite + Unpin, C>(
    shared: &Shared<W, C>,
    chooser: Chooser,
    multiple: bool,
) -> io::Result<()> {
    let mut out = shared.out.lock().await;
    if !shared.functions.upload {
        let said = "Envoi refusé : votre accès ne permet pas de déposer des fichiers.";
        return out.say(said).await;
    }
    let request = chooser.request;
    shared.state().chooser = Some(chooser);
    out.write(&Payload::FileRequest { request, multiple }).await
}

/// What the portal sends of the clipboard and of the files.
pub(super) enum FromPortal {
    Text {
        data: Vec<u8>,
        last: bool,
    },
    Answer {
        request: u32,
        count: u16,
    },
    Offer {
        transfer: u32,
        size: u64,
        name: String,
    },
    Chunk {
        transfer: u32,
        offset: u64,
        data: Vec<u8>,
    },
    End {
        transfer: u32,
        digest: [u8; 32],
    },
    Cancel {
        transfer: u32,
    },
}

impl FromPortal {
    pub(super) fn of(payload: Payload<'_>, more: bool) -> Option<Self> {
        Some(match payload {
            Payload::ClipboardText(data) => Self::Text {
                data: data.as_bytes().to_vec(),
                last: !more,
            },
            Payload::FileAnswer { request, count } => Self::Answer { request, count },
            Payload::FileOffer {
                transfer,
                size,
                name,
            } => Self::Offer {
                transfer,
                size,
                name: name.as_str().to_owned(),
            },
            Payload::FileChunk {
                transfer,
                offset,
                data,
            } => Self::Chunk {
                transfer,
                offset,
                data: data.as_bytes().to_vec(),
            },
            Payload::FileEnd { transfer, digest } => Self::End { transfer, digest },
            Payload::FileCancel { transfer, .. } => Self::Cancel { transfer },
            _ => return None,
        })
    }
}

/// The file that comes.
struct Coming {
    transfer: u32,
    size: u64,
    name: String,
    started: tokio::time::Instant,
    hash: sha256::Hasher,
    waiting: Vec<u8>,
}

/// The files that the person chose, on their way to the field that asked.
#[derive(Default)]
pub(super) struct Deposit {
    /// The page of the field, the field, and what the page has of them.
    to: Option<(Option<String>, Value, Value)>,
    left: u16,
    coming: Option<Coming>,
}

impl Deposit {
    /// Ends a file that did not pass, and forgets the others.
    async fn refuse<W: AsyncWrite + Unpin, C>(
        &mut self,
        shared: &Shared<W, C>,
        (code, reason): (Code, u16),
        said: &str,
    ) -> io::Result<()> {
        self.to = None;
        self.left = 0;
        let Some(coming) = self.coming.take() else {
            return Ok(());
        };
        let transfer = coming.transfer;
        coming.end(shared, Some(code));
        let mut out = shared.out.lock().await;
        out.write(&Payload::FileCancel { transfer, reason }).await?;
        out.say(said).await
    }

    /// What nothing asked for is dropped: the rest of a deposit refused.
    pub(super) async fn take<W: AsyncWrite + Unpin, C: AsyncWrite + Unpin>(
        &mut self,
        shared: &Shared<W, C>,
        from: FromPortal,
    ) -> io::Result<()> {
        match from {
            FromPortal::Text { .. } => Ok(()),
            FromPortal::Answer { request, count } => self.answer(shared, request, count).await,
            FromPortal::Offer {
                transfer,
                size,
                name,
            } => {
                if self.to.is_none() || self.left == 0 || self.coming.is_some() {
                    return Ok(());
                }
                self.coming = Some(Coming {
                    transfer,
                    size,
                    name,
                    started: tokio::time::Instant::now(),
                    hash: sha256::Hasher::new(),
                    waiting: Vec::new(),
                });
                let largest = shared.functions.largest();
                if size > largest {
                    let said = format!(
                        "Envoi refusé : fichier au-delà de {} Mio.",
                        largest / (1024 * 1024)
                    );
                    return self
                        .refuse(shared, (Code::FileTooLarge, TOO_LARGE), &said)
                        .await;
                }
                Ok(())
            }
            FromPortal::Chunk {
                transfer,
                offset,
                data,
            } => {
                let Some(coming) = self.coming.as_mut().filter(|c| c.transfer == transfer) else {
                    return Ok(());
                };
                if offset != coming.hash.len() || offset + data.len() as u64 > coming.size {
                    return self.broken(shared).await;
                }
                coming.hash.update(&data);
                coming.waiting.extend(data);
                if coming.waiting.len() >= PIECE && !self.pour(shared).await? {
                    return self.broken(shared).await;
                }
                Ok(())
            }
            FromPortal::End { transfer, digest } => {
                let Some(coming) = self.coming.as_ref().filter(|c| c.transfer == transfer) else {
                    return Ok(());
                };
                let whole = coming.hash.len() == coming.size && coming.hash.digest() == digest;
                if !whole || !self.pour(shared).await? {
                    return self.broken(shared).await;
                }
                self.arrived(shared).await
            }
            FromPortal::Cancel { transfer } => {
                if self.coming.as_ref().is_some_and(|c| c.transfer == transfer)
                    && let Some(coming) = self.coming.take()
                {
                    coming.end(shared, Some(Code::FileCut));
                }
                self.to = None;
                Ok(())
            }
        }
    }

    async fn broken<W: AsyncWrite + Unpin, C>(&mut self, shared: &Shared<W, C>) -> io::Result<()> {
        let said = "Envoi interrompu : le fichier n'est pas arrivé entier.";
        self.refuse(shared, (Code::FileCut, FAILED), said).await
    }

    async fn answer<W: AsyncWrite + Unpin, C: AsyncWrite + Unpin>(
        &mut self,
        shared: &Shared<W, C>,
        request: u32,
        count: u16,
    ) -> io::Result<()> {
        *self = Self::default();
        let chooser = {
            let mut state = shared.state();
            state.chooser.take_if(|c| c.request == request)
        };
        let Some(chooser) = chooser else {
            return Ok(());
        };
        if count == 0 || !shared.functions.upload || !shared.gate.is_open() {
            return Ok(());
        }
        let session = chooser.session.as_deref();
        let field = json!({ "backendNodeId": chooser.node });
        let field = shared.call(session, "DOM.resolveNode", field).await?;
        let field = field["object"]["objectId"].clone();
        let list = json!({
            "objectId": field,
            "functionDeclaration": "function () { return { files: [], parts: [] }; }",
        });
        let made = shared.call(session, "Runtime.callFunctionOn", list).await?;
        let made = made["result"]["objectId"].clone();
        if made.is_string() {
            self.left = count.min(MAX_FILES);
            self.to = Some((chooser.session, field, made));
        }
        Ok(())
    }

    /// Calls a function on what the page has of the files; `false` if the
    /// page is gone.
    async fn on_page<W: AsyncWrite + Unpin, C: AsyncWrite + Unpin>(
        &self,
        shared: &Shared<W, C>,
        on_field: bool,
        function: &str,
        arguments: Value,
    ) -> io::Result<bool> {
        let Some((session, field, made)) = &self.to else {
            return Ok(false);
        };
        let call = json!({
            "objectId": if on_field { field } else { made },
            "functionDeclaration": function, "arguments": arguments,
            "returnByValue": true, "userGesture": true,
        });
        let done = shared
            .call(session.as_deref(), "Runtime.callFunctionOn", call)
            .await?;
        Ok(done["result"].is_object() && done["exceptionDetails"].is_null())
    }

    /// Gives the page the bytes that wait.
    async fn pour<W: AsyncWrite + Unpin, C: AsyncWrite + Unpin>(
        &mut self,
        shared: &Shared<W, C>,
    ) -> io::Result<bool> {
        let waiting = self.coming.as_mut().map(|c| std::mem::take(&mut c.waiting));
        let Some(bytes) = waiting.filter(|bytes| !bytes.is_empty()) else {
            return Ok(true);
        };
        let function = "function (data) { \
            this.parts.push(new Blob([Uint8Array.fromBase64(data)])); }";
        let data = json!([{ "value": STANDARD.encode(bytes) }]);
        self.on_page(shared, false, function, data).await
    }

    /// One file is whole; after the last one, the field has them all.
    async fn arrived<W: AsyncWrite + Unpin, C: AsyncWrite + Unpin>(
        &mut self,
        shared: &Shared<W, C>,
    ) -> io::Result<()> {
        let Some(name) = self.coming.as_ref().map(|c| c.name.clone()) else {
            return Ok(());
        };
        let function = "function (name, type) { \
            this.files.push(new File(this.parts, name, { type })); this.parts = []; }";
        let named = json!([{ "value": name }, { "value": files::type_of(&name) }]);
        if !self.on_page(shared, false, function, named).await? {
            return self.broken(shared).await;
        }
        if let Some(coming) = self.coming.take() {
            coming.end(shared, None);
        }
        self.left -= 1;
        if self.left > 0 {
            return Ok(());
        }
        let function = "function (made) { \
            const all = new DataTransfer(); \
            for (const file of made.files) all.items.add(file); \
            this.files = all.files; \
            for (const name of ['input', 'change']) \
                this.dispatchEvent(new Event(name, { bubbles: true })); }";
        let made = self.to.as_ref().map(|(.., made)| made.clone());
        let given = self
            .on_page(shared, true, function, json!([{ "objectId": made }]))
            .await?;
        self.to = None;
        if !given {
            let said = "Envoi sans effet : la page a changé entre-temps.";
            return shared.out.lock().await.say(said).await;
        }
        Ok(())
    }
}

impl Coming {
    fn end<W, C>(self, shared: &Shared<W, C>, code: Option<Code>) {
        let mut passage = Passage::new(shared, "UPLOAD", &self.name);
        passage.started = self.started;
        passage.hash = self.hash;
        passage.end(code);
    }
}
