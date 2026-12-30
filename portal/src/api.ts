// Calls of the REST API of the core (ADR-0020, § 3). Same origin only; the
// session is the HttpOnly cookie, never seen by this code. The portal shows
// stable codes, never a free text from the server.
import type { ShownPassword } from "./envelope";
import type { Block, Entry } from "./help";
import * as webauthn from "./webauthn";
import { toBase64url } from "./webauthn";
import type { WebAuthnAssertion } from "./webauthn";

/** The current session, as `GET /api/v1/session` returns it. */
export interface SessionInfo {
  login_session: string;
  user: string;
  username: string;
  display_name: string;
  roles: AdminRole[];
  /** What the person may do in the administration (ADR-0057). */
  permissions: Permission[];
  /** Those that hold on a group only, and the names of these groups. */
  limited?: Permission[];
  scopes?: string[];
  authenticated_at: number;
  expires_at: number;
  idle_expires_at: number;
  /** Opened by an identity provider, the second factor still due. */
  second_factor_pending: boolean;
  /** The identity provider that opened the session, or `null`. */
  identity_source: string | null;
}

/** An identity provider of the login page. */
export interface Provider {
  source: string;
  label: string;
  kind: "oidc" | "saml";
}

/** A refusal: the stable code of the core, or a local one. */
export class ApiError extends Error {
  readonly code: string;
  /** The field of the request it is about, when the core names one. */
  readonly field: string | null;
  constructor(code: string, field: string | null = null) {
    super(code);
    this.code = code;
    this.field = field;
  }
}

/** Local code: the core could not be reached or answered something else. */
export const UNREACHABLE = "PORTAL-E001";

const CODE = /^[A-Z]{2,5}-E[0-9]{3}$/;
const FIELD = /^[a-z][a-z0-9_.]{0,63}$/;

async function refusal(response: Response): Promise<ApiError> {
  try {
    const body: unknown = await response.json();
    if (typeof body === "object" && body !== null && "code" in body) {
      const code = (body as { code: unknown }).code;
      if (typeof code === "string" && CODE.test(code)) {
        const field = "field" in body ? body.field : null;
        return new ApiError(code, typeof field === "string" && FIELD.test(field) ? field : null);
      }
    }
  } catch {
    // Not JSON: reported as unreachable below.
  }
  return new ApiError(UNREACHABLE);
}

async function call(
  method: string,
  path: string,
  body?: unknown,
  background = false,
): Promise<Response> {
  const headers: Record<string, string> = { Accept: "application/json" };
  // Every method that changes state declares JSON, body or not: the core
  // refuses it otherwise (CSRF, WEB-E003), and the browser preflights it.
  if (method !== "GET") {
    headers["Content-Type"] = "application/json";
  }
  if (background) {
    headers["X-Ostena-Background"] = "1";
  }
  const init: RequestInit = {
    method,
    headers,
    credentials: "same-origin",
    cache: "no-store",
    redirect: "error",
  };
  if (body !== undefined) {
    init.body = JSON.stringify(body);
  }
  try {
    return await fetch(path, init);
  } catch {
    throw new ApiError(UNREACHABLE);
  }
}

/** The open session, or `null` without one. */
export async function currentSession(): Promise<SessionInfo | null> {
  const response = await call("GET", "/api/v1/session", undefined, true);
  if (response.status === 401) {
    return null;
  }
  if (!response.ok) {
    throw await refusal(response);
  }
  return (await response.json()) as SessionInfo;
}

/** The second factor: a TOTP code, or the assertion of a security key. */
export type SecondProof = { totp: string } | { webauthn: WebAuthnAssertion };

/** Asks the security key of the user for a second factor: a challenge of
 *  the core (bound to this browser by a cookie), then the key. */
export async function keyProof(): Promise<SecondProof> {
  if (!webauthn.supported()) {
    throw new ApiError(webauthn.NO_WEBAUTHN);
  }
  const response = await call("POST", "/api/v1/webauthn/challenge");
  if (!response.ok) {
    throw await refusal(response);
  }
  return { webauthn: await webauthn.assert((await response.json()) as webauthn.WebAuthnChallenge) };
}

/** Opens a session with the two factors, in one request. */
export async function login(
  username: string,
  password: string,
  proof: SecondProof,
): Promise<SessionInfo> {
  const response = await call("POST", "/api/v1/session", {
    username,
    password,
    ...proof,
  });
  if (!response.ok) {
    throw await refusal(response);
  }
  return (await response.json()) as SessionInfo;
}

/** The identity providers offered on the login page. */
export async function providers(): Promise<Provider[]> {
  const response = await call("GET", "/api/v1/sso/providers", undefined, true);
  if (!response.ok) {
    throw await refusal(response);
  }
  const body = (await response.json()) as { providers: Provider[] };
  return body.providers;
}

/** The information notice of the persons whose sessions are recorded
 *  (`[core.notice]`), in both languages: plain text, LF line endings. */
export interface Notice {
  /** False for the text model of the product, shown without
   *  `[core.notice]`. */
  configured: boolean;
  fr: string;
  en: string;
}

/** The information notice shown on the login page, and before a grant for
 *  a native client that cannot show it. */
export async function notice(): Promise<Notice> {
  const response = await call("GET", "/api/v1/notice", undefined, true);
  if (!response.ok) {
    throw await refusal(response);
  }
  return (await response.json()) as Notice;
}

/** Where the browser starts a login at `provider`: a navigation, not a
 * call (the core answers with a redirection to the provider). */
export function providerStart(provider: Provider): string {
  return `/api/v1/sso/${provider.kind}/start?source=${encodeURIComponent(provider.source)}`;
}

/** The second factor of a session opened by an identity provider. */
export async function secondFactor(proof: SecondProof): Promise<SessionInfo> {
  const response = await call("POST", "/api/v1/session/second-factor", proof);
  if (!response.ok) {
    throw await refusal(response);
  }
  return (await response.json()) as SessionInfo;
}

/** Closes the session; for a session of an identity provider that has a
 * logout endpoint, the URL where the browser goes next. */
export async function logout(): Promise<string | null> {
  const response = await call("DELETE", "/api/v1/session");
  if (response.status === 200) {
    const body = (await response.json()) as { logout_url: string };
    return body.logout_url.startsWith("https://") ? body.logout_url : null;
  }
  if (!response.ok && response.status !== 401) {
    throw await refusal(response);
  }
  return null;
}

/** A grant for the gateway, as `POST /api/v1/access` returns it. */
export interface AccessGrant {
  grant: string;
  resource: string;
  account: string;
  protocol: AccessProtocol;
  expires_at: number;
  max_session_secs: number;
  /** For a web application: the launch URL of its public host, to open
   *  once within 60 s (ADR-0030). */
  launch?: string;
  /** Channel `rdp-file` (ADR-0028): the signed `.rdp` file. */
  rdp_file?: string;
  /** Nothing the user types reaches the target while nobody watches. */
  supervised?: boolean;
  /** Web in an isolated browser: no `launch`, the page presents the grant
   *  (ADR-0013). */
  isolated?: boolean;
}

/** The protocols the portal opens in the browser. */
export type AccessProtocol = "ssh" | "rdp" | "vnc" | "web";

/** The size of an RDP desktop, in pixels (200 to 8192 per side). */
export interface Desktop {
  width: number;
  height: number;
}

/** Asks for an access: a terminal (SSH), a desktop of `desktop` (RDP),
 *  the desktop a VNC target imposes (VNC), or a web application (its
 *  launch URL in `launch`). */
export async function requestAccess(
  resource: string,
  account: string,
  protocol: AccessProtocol = "ssh",
  desktop: Desktop | null = null,
): Promise<AccessGrant> {
  const response = await call("POST", "/api/v1/access", {
    resource,
    account,
    protocol,
    desktop,
  });
  if (!response.ok) {
    throw await refusal(response);
  }
  return (await response.json()) as AccessGrant;
}

/** The doors of the native RDP server of the agents (ADR-0028): the
 *  direct door (`account#resource`, the grant as password) and a signed
 *  single-use `.rdp` file. */
export type NativeRdpChannel = "rdp-direct" | "rdp-file";

/** Asks a grant for the native RDP client: no desktop, the client
 *  chooses its own. */
export async function requestNativeRdp(
  resource: string,
  account: string,
  channel: NativeRdpChannel,
): Promise<AccessGrant> {
  const response = await call("POST", "/api/v1/access", {
    resource,
    account,
    protocol: "rdp",
    desktop: null,
    channel,
  });
  if (!response.ok) {
    throw await refusal(response);
  }
  return (await response.json()) as AccessGrant;
}

/** Saves `text` as the file `name`: nothing is kept in the page once
 *  saved. */
export const saveRdpFile = (name: string, text: string): void => saveFile(name, text, "application/x-rdp");

export function saveFile(name: string, text: string, type: string): void {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.rel = "noopener";
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

/** A pending device authorization of `ostena login --device` (RFC 8628). */
export interface DeviceInfo {
  user_code: string;
  client_addr: string;
  requested_at: number;
  expires_at: number;
  /** As `ssh-keygen -l` and `ostena login --device` show it. */
  key_fingerprint: string;
}

/** The workstation waiting with `userCode`, to be checked before a
 * decision. */
export async function deviceLookup(userCode: string): Promise<DeviceInfo> {
  const response = await call("POST", "/api/v1/device/lookup", { user_code: userCode });
  if (!response.ok) {
    throw await refusal(response);
  }
  return (await response.json()) as DeviceInfo;
}

/** Approves or denies the workstation waiting with `userCode`. */
export async function deviceDecide(userCode: string, approve: boolean): Promise<DeviceInfo> {
  const response = await call("POST", "/api/v1/device/decision", {
    user_code: userCode,
    approve,
  });
  if (!response.ok) {
    throw await refusal(response);
  }
  return (await response.json()) as DeviceInfo;
}

/** A protocol of an access, as the access rules name it. */
export type Protocol = "ssh" | "rdp" | "vnc" | "web";

/** One protocol of a catalogue entry. */
export interface CatalogAccess {
  protocol: Protocol;
  /** The portal can open it in the browser now. */
  browser: boolean;
  max_session_secs: number;
  valid_until: number;
  /** Granted by a rule whose window is closed now: no session (0 s), an
   *  access request instead (ADR-0031). */
  window_closed?: boolean;
  /** Granted, but not from the network of this page (ADR-0064): nothing
   *  opens from here. */
  elsewhere?: boolean;
  /** Out of its window, the user may open it at once as an emergency
   *  access, for this long at most (ADR-0039). */
  emergency_secs?: number;
  /** Web: displayed here from an isolated browser of the agent, not opened
   *  in a tab (ADR-0013). */
  isolated?: boolean;
  /** RDP: a machine joined to Entra ID, in the portal only (ADR-0049). */
  entra?: boolean;
}

/** One account of the catalogue. */
export interface CatalogItem {
  resource: string;
  account: string;
  accesses: CatalogAccess[];
  /** A supervisor must watch its sessions: in the browser only (ADR-0045). */
  supervised?: boolean;
  /** What the portal shows in place of the name (ADR-0037). */
  display_name?: string;
  /** An application that trusts Ostena: where it starts (ADR-0047). */
  start_url?: string;
}

/** What an application that trusts Ostena asks (ADR-0047). */
export interface PendingFederation {
  resource: string;
  display_name?: string;
  /** The accounts the user may enter with now. */
  accounts: { account: string }[];
  /** The application wants a new authentication first. */
  reauthenticate: boolean;
}

const federationPath = (id: string) => `/api/v1/federation/requests/${encodeURIComponent(id)}`;

/** The request `id`, brought by the browser. */
export async function federationRequest(id: string): Promise<PendingFederation> {
  const response = await call("GET", federationPath(id));
  if (!response.ok) {
    throw await refusal(response);
  }
  return (await response.json()) as PendingFederation;
}

/** The address of the application the core answers with. */
async function backTo(response: Response): Promise<string> {
  if (!response.ok) {
    throw await refusal(response);
  }
  const { redirect_url } = (await response.json()) as { redirect_url: string };
  if (!redirect_url.startsWith("https://")) {
    throw new ApiError(UNREACHABLE);
  }
  return redirect_url;
}

/** Enters with `account`: where the browser goes. */
export async function answerFederation(id: string, account: string): Promise<string> {
  return backTo(await call("POST", federationPath(id), { account }));
}

/** Gives the request up: the application is told. */
export async function declineFederation(id: string): Promise<string> {
  return backTo(await call("DELETE", federationPath(id)));
}

/** `GET /api/v1/catalog`. */
export interface Catalog {
  items: CatalogItem[];
  truncated: boolean;
  policy_version: number;
}

/** The accounts the user may open now, narrowed by `filter`. */
export async function catalog(filter = ""): Promise<Catalog> {
  const query = filter === "" ? "" : `?q=${encodeURIComponent(filter)}`;
  const response = await call("GET", `/api/v1/catalog${query}`);
  if (!response.ok) {
    throw await refusal(response);
  }
  return (await response.json()) as Catalog;
}

/** Why a session ended. */
export type SessionEnd = "closed" | "expired" | "idle" | "revoked" | "cut" | "shutdown" | "error" | "other";

/** One session of the user. */
export interface AccessSession {
  id: string;
  resource: string;
  account: string;
  protocol: Protocol;
  channel: "cli" | "web" | "federation";
  opened_at: number;
  closed_at: number | null;
  end: SessionEnd | null;
  recording: "recording" | "sealed" | "incomplete" | null;
  /** The user of the session: in the list of the audit role only. */
  user?: string;
  display_name?: string;
  /** Opened under an emergency access, without approver (ADR-0039). */
  emergency?: boolean;
  /** Web in an isolated browser: its screen is recorded (ADR-0013). */
  isolated?: boolean;
}

/** The sessions of the user, most recent first. */
export async function accessSessions(): Promise<AccessSession[]> {
  const response = await call("GET", "/api/v1/access-sessions");
  if (!response.ok) {
    throw await refusal(response);
  }
  const body = (await response.json()) as { sessions: AccessSession[] };
  return body.sessions;
}

/** The sessions of every user, for the audit role (plan M3, R8), most
 *  recent first; `filter` is looked for in the user name and in
 *  `account@resource`. */
export async function auditSessions(filter: string): Promise<AccessSession[]> {
  const query = filter === "" ? "" : `?${new URLSearchParams({ q: filter }).toString()}`;
  const response = await call("GET", `/api/v1/audit/access-sessions${query}`);
  if (!response.ok) {
    throw await refusal(response);
  }
  const body = (await response.json()) as { sessions: AccessSession[] };
  return body.sessions;
}

/** What to look for in the history (ADR-0046). */
export interface SearchRequest {
  query: string;
  everyone?: boolean;
  reason?: string;
  filter?: string;
  /** Unix seconds, `until` excluded. */
  from?: number;
  until?: number;
}

/** Some lines that a session showed. */
export interface SearchHit {
  session: AccessSession;
  /** When the line that matches was shown, Unix seconds, and the same in
   *  the recording, ms. */
  at: number;
  offset_ms: number;
  lines: string[];
  /** Which of them matches. */
  line: number;
}

export interface SearchAnswer {
  hits: SearchHit[];
  more: boolean;
  /** Finished recordings not indexed yet. */
  pending: number;
}

/** Searches in what the finished sessions showed: a `POST`, so that the
 *  words stay out of the addresses. */
export async function searchHistory(request: SearchRequest): Promise<SearchAnswer> {
  const response = await call("POST", "/api/v1/search", request);
  if (!response.ok) {
    throw await refusal(response);
  }
  return (await response.json()) as SearchAnswer;
}

/** One session in progress, as the role supervisor sees it (ADR-0045). */
export interface LiveSession {
  id: string;
  user: string;
  resource: string;
  display_name?: string;
  account: string;
  protocol: Protocol;
  channel: "cli" | "web" | "federation";
  opened_at: number;
  /** When it ends at the latest, if the core knows it. */
  ends_at: number | null;
  emergency?: boolean;
  /** A supervisor must watch it (ADR-0045, section 7). */
  supervised?: boolean;
  /** Nobody does: its user can do nothing. */
  waiting?: boolean;
  /** Its user can be shown a message. */
  messages: boolean;
  /** Already cut, its end not reported yet. */
  cut: boolean;
  /** Web in an isolated browser (ADR-0013). */
  isolated?: boolean;
}

/** Bounds of a message to a user and of the reason of a cut, as the core
 *  checks them: characters, and bytes of UTF-8. */
export const SUPERVISION_TEXT_MAX = 200;
export const SUPERVISION_TEXT_BYTES = 256;

const LIVE = "/api/v1/supervision/sessions";

/** The supervision of the sessions in progress (role supervisor). */
export const supervision = {
  live: (filter: string, background = false) =>
    read<{ sessions: LiveSession[]; truncated: boolean }>(
      filter === "" ? LIVE : `${LIVE}?${new URLSearchParams({ q: filter }).toString()}`,
      background,
    ),
  /** Cuts a session at once; `delivered` false: its agent is away, the
   *  order waits for it. */
  cut: async (id: string, reason: string): Promise<{ delivered: boolean }> => {
    const response = await call("POST", `${LIVE}/${encodeURIComponent(id)}/cut`, { reason });
    if (!response.ok) {
      throw await refusal(response);
    }
    return (await response.json()) as { delivered: boolean };
  },
  tell: (id: string, text: string) => change("POST", `${LIVE}/${encodeURIComponent(id)}/message`, { text }),
  /** Starts to observe a session: recorded with the reason, and its user
   *  told. It lasts as long as the windows are asked for. */
  watch: (id: string, reason: string) => change("POST", `${LIVE}/${encodeURIComponent(id)}/watch`, { reason }),
  /** The next window of an observed session: waits for something new, for
   *  a few seconds, then comes back empty. `background`: the supervisor did
   *  nothing since the last one, their own session may expire. */
  watchWindow: async (id: string, from: string, background: boolean): Promise<RecordingWindow> => {
    const params = new URLSearchParams({ from });
    return windowOf(
      await call("GET", `${LIVE}/${encodeURIComponent(id)}/watch?${params.toString()}`, undefined, background),
    );
  },
  unwatch: (id: string) => change("DELETE", `${LIVE}/${encodeURIComponent(id)}/watch`, undefined),
};

/** A window of a recording (plan M3, PR 14b): its bytes, and the
 *  position of the next one (`null` after the last). */
export interface RecordingWindow {
  bytes: Uint8Array;
  next: string | null;
}

/** Position of the first window of a recording. */
export const FIRST_WINDOW = "0.0";

const POSITION = /^(0|[1-9][0-9]{0,19})\.(0|[1-9][0-9]{0,19})$/;

async function windowOf(response: Response): Promise<RecordingWindow> {
  if (!response.ok) {
    throw await refusal(response);
  }
  const next = response.headers.get("Ostena-Recording-Next");
  if (next !== null && !POSITION.test(next)) {
    throw new ApiError(UNREACHABLE);
  }
  return { bytes: new Uint8Array(await response.arrayBuffer()), next };
}

/** One window of the sealed recording of session `id`, from `from` (4 MiB
 *  at most): the player reads a recording of any size in bounded memory.
 *  The first window opens the replay (seal checked, `recording.viewed`
 *  written by the core). The session of another user, for the audit role,
 *  needs a `reason` (10 to 256 characters, `WEB-E013` without it), written
 *  in `recording.viewed`. */
export async function recordingWindow(
  id: string,
  from: string,
  reason?: string,
): Promise<RecordingWindow> {
  const params = new URLSearchParams();
  if (reason !== undefined) {
    params.set("reason", reason);
  }
  params.set("from", from);
  return windowOf(
    await call("GET", `/api/v1/access-sessions/${encodeURIComponent(id)}/recording?${params.toString()}`),
  );
}

/** The whole sealed recording of session `id`, read window after window:
 *  for the journal of a web application only, which is read at once. */
export async function recording(id: string, reason?: string): Promise<Uint8Array> {
  const windows: Uint8Array[] = [];
  let from: string | null = FIRST_WINDOW;
  while (from !== null) {
    const window: RecordingWindow = await recordingWindow(id, from, reason);
    windows.push(window.bytes);
    from = window.next;
  }
  const whole = new Uint8Array(windows.reduce((size, w) => size + w.length, 0));
  let at = 0;
  for (const w of windows) {
    whole.set(w, at);
    at += w.length;
  }
  return whole;
}

/** Whether the session of the portal ended (expired, revoked, logged out
 *  elsewhere): the portal goes back to its login page. */
export function sessionEnded(e: unknown): boolean {
  return e instanceof ApiError && e.code === "WEB-E001";
}

/** Asks the two factors again: an action that grants needs an
 *  authentication of less than five minutes (WEB-E007). A session of an
 *  identity provider has no password: its second factor alone, through
 *  `secondFactor`, or its provider, through `providerReauthenticate`. */
export async function reauthenticate(password: string, proof: SecondProof): Promise<SessionInfo> {
  const response = await call("POST", "/api/v1/session/reauthenticate", { password, ...proof });
  if (!response.ok) {
    throw await refusal(response);
  }
  return (await response.json()) as SessionInfo;
}

/** Where the browser authenticates again at the provider of its session
 *  (`prompt=login`, `ForceAuthn`); it comes back on `/?sso=ok`. */
export async function providerReauthenticate(): Promise<string> {
  const response = await call("POST", "/api/v1/sso/reauthenticate");
  if (!response.ok) {
    throw await refusal(response);
  }
  const body = (await response.json()) as { redirect_url: string };
  if (!body.redirect_url.startsWith("https://")) {
    throw new ApiError(UNREACHABLE);
  }
  return body.redirect_url;
}

/** A security key of the user. */
export interface KeyItem {
  id: string;
  name: string;
  algorithm: "ES256" | "RS256";
  created_at: number;
  last_used_at: number | null;
}

/** The active security keys of the user, oldest first. */
export async function keys(): Promise<KeyItem[]> {
  const response = await call("GET", "/api/v1/webauthn/credentials");
  if (!response.ok) {
    throw await refusal(response);
  }
  return ((await response.json()) as { credentials: KeyItem[] }).credentials;
}

/** Registers a new security key named `name` (a recent authentication,
 *  WEB-E007). */
export async function addKey(name: string): Promise<void> {
  if (!webauthn.supported()) {
    throw new ApiError(webauthn.NO_WEBAUTHN);
  }
  const options = await call("POST", "/api/v1/webauthn/credentials/challenge");
  if (!options.ok) {
    throw await refusal(options);
  }
  const registration = await webauthn.create((await options.json()) as webauthn.WebAuthnCreation, name);
  const response = await call("POST", "/api/v1/webauthn/credentials", registration);
  if (!response.ok) {
    throw await refusal(response);
  }
}

/** Removes a security key (a recent authentication, WEB-E007). */
export async function removeKey(id: string): Promise<void> {
  const response = await call("DELETE", `/api/v1/webauthn/credentials/${encodeURIComponent(id)}`);
  if (!response.ok) {
    throw await refusal(response);
  }
}

/** Whether `e` asks for a recent authentication (WEB-E007, or WEB-E011 for
 *  a session of an identity provider). */
export function needsFreshAuthentication(e: unknown): boolean {
  return e instanceof ApiError && (e.code === "WEB-E007" || e.code === "WEB-E011");
}

/** One account, by its resource and its name. */
export interface AccountRef {
  resource: string;
  account: string;
}

/** One resource of the inventory and its accounts. */
export interface ResourceItem {
  name: string;
  host: string;
  port: number;
  group: string;
  host_key_pinned: boolean;
  accounts: string[];
  /** RDP settings, null for a target without RDP. */
  rdp: ResourceRdp | null;
  /** Web application and VNC settings, null without them. */
  web: object | null;
  vnc: object | null;
  display_name?: string;
}

/** A group of accounts. */
export interface AccountGroup {
  id: string;
  name: string;
  members: number;
}

/** What a page of a long list asks (ADR-0058): the core searches and cuts. */
export interface Part {
  search?: string;
  offset?: number;
  /** 200 at most. */
  limit?: number;
}

/** `path` with its page, and whatever else is asked. */
function paged(path: string, part: Part = {}, more: Readonly<Record<string, string | undefined>> = {}): string {
  const query = new URLSearchParams();
  const search = part.search?.trim() ?? "";
  if (search !== "") {
    query.set("q", search);
  }
  for (const [name, value] of Object.entries({ ...more, offset: part.offset, limit: part.limit })) {
    if (value !== undefined) {
      query.set(name, String(value));
    }
  }
  // The core reads %20, not the + of a form.
  const text = query.toString().replaceAll("+", "%20");
  return text === "" ? path : `${path}?${text}`;
}

/** A resource to add, with the pinned SSH host key of the target. */
export interface NewResource {
  name: string;
  host: string;
  port: number;
  group: string;
  /** null for a target without SSH. */
  ssh_host_key: string | null;
  /** null for a target without RDP. */
  rdp: ResourceRdp | null;
}

/** The RDP settings of a resource (ADR-0019). */
export interface ResourceRdp {
  port: number;
  target_name: string | null;
  certificate_sha256: string | null;
  mode: "delegation" | "restricted_admin" | "entra";
}

/** An account added to, or removed from, a group of accounts. */
export interface AccountGroupMember extends AccountRef {
  group: string;
}

async function change(method: string, path: string, body: unknown): Promise<void> {
  const response = await call(method, path, body);
  if (!response.ok) {
    throw await refusal(response);
  }
}

/** The changes of the inventory: each one is audited by the core. */
export const admin = {
  accountGroups: (part?: Part) =>
    read<{ groups: AccountGroup[]; total: number }>(paged("/api/v1/admin/account-groups", part)),
  accountGroup: (id: string, part?: Part) =>
    read<{ group: AccountGroup; members: (AccountRef & { display_name?: string })[]; total: number }>(
      paged(`/api/v1/admin/account-groups/${encodeURIComponent(id)}`, part),
    ),
  addResource: (r: NewResource) => change("POST", "/api/v1/admin/resources", r),
  setDisplayName: (resource: string, display_name: string | null) =>
    change("POST", "/api/v1/admin/resource-display-names", { resource, display_name }),
  addAccount: (a: AccountRef) => change("POST", "/api/v1/admin/accounts", a),
  addAccountGroup: (name: string) => change("POST", "/api/v1/admin/account-groups", { name }),
  addMember: (m: AccountGroupMember) => change("POST", "/api/v1/admin/account-group-members", m),
  removeMember: (m: AccountGroupMember) =>
    change("DELETE", "/api/v1/admin/account-group-members", m),
};

/** An administration role. */
export type AdminRole = "admin" | "policy" | "audit" | "supervisor";

/** One kind of action of the administration (ADR-0057). */
export type Permission =
  | "people.view"
  | "people.invite"
  | "people.unlock"
  | "people.disable"
  | "groups.change"
  | "roles.give"
  | "machines.view"
  | "machines.change"
  | "machines.accounts"
  | "gateways.manage"
  | "requirements.manage"
  | "alerts.manage"
  | "vault.view"
  | "reviews.launch"
  | "accesses.view"
  | "accesses.give"
  | "accesses.withdraw"
  | "requests.answer"
  | "passwords.approve"
  | "emergency.review"
  | "reviews.answer"
  | "journal.read"
  | "sessions.replay"
  | "sessions.view"
  | "sessions.observe"
  | "sessions.message"
  | "sessions.cut";

/** A role held whole, or in part. */
export interface AdminGrant {
  role: AdminRole;
  /** Absent: the whole role. */
  permissions?: Permission[];
  /** Unix seconds; absent: no end. */
  valid_until?: number;
  /** The group it is limited to, and its name (read only). */
  scope?: string;
  scope_name?: string;
}

/** The groups that may limit a grant, by name. */
export interface ScopeChoices {
  people: { id: string; name: string }[];
  machines: { id: string; name: string }[];
}

export type PeopleFilter = "all" | "roles" | "invited" | "expired" | "inactive" | "disabled";

/** One person of the list (ADR-0052). Dates in Unix seconds. */
export interface PersonItem {
  id: string;
  name: string;
  display_name: string;
  /** Their identity source; absent for an account created in Ostena. */
  source?: string;
  state: "active" | "disabled";
  /** Absent for who administers nothing. */
  administration?: AdminGrant[];
  groups: string[];
  destinations: number;
  ready: boolean;
  invited_until?: number;
  last_login_at?: number;
}

export interface PersonList {
  people: PersonItem[];
  total: number;
  truncated: boolean;
}

export interface PersonGroup {
  id: string;
  display_name: string;
  /** The source that put the person there; absent if Ostena did. */
  source?: string;
}

/** A destination a person may open, or ask for. */
export interface PersonAccess {
  resource: string;
  display_name?: string;
  account: string;
  protocols: Protocol[];
  valid_until: number;
  on_request: boolean;
}

export interface PersonDetail {
  person: PersonItem;
  groups: PersonGroup[];
  sign_in: { password_set_at?: number; totp: boolean; security_keys: number; locked_until?: number };
  open_logins: number;
  last_admin: boolean;
  own: boolean;
  disabled_at?: number;
  disabled_reason?: string;
}

export interface NewPerson {
  name: string;
  display_name: string;
  groups: string[];
  administration: AdminGrant[];
}

/** A link to hand to a person, given once. */
export interface InvitationLink {
  id: string;
  link: string;
  expires_at: number;
}

export interface UserGroupItem {
  id: string;
  name: string;
  display_name: string;
  /** Created here; otherwise its members come from a source. */
  local: boolean;
  members: number;
  accesses: number;
}

export interface UserGroupMember {
  id: string;
  name: string;
  display_name: string;
  state: "active" | "disabled";
  source?: string;
}

export interface UserGroupDetail {
  group: UserGroupItem;
  members: UserGroupMember[];
  /** Those the search finds, on every page. */
  total: number;
}

async function create<T>(path: string, body: unknown): Promise<T> {
  const response = await call("POST", path, body);
  if (!response.ok) {
    throw await refusal(response);
  }
  return (await response.json()) as T;
}

const USERS = "/api/v1/admin/users";
const USER_GROUPS = "/api/v1/admin/user-groups";
/** The person was told, and goes on. */
const gone = (despite: boolean) => (despite ? { despite_advice: true } : {});

/** The people, what they administer and their groups (ADR-0052, ADR-0057): each
 *  change is audited by the core. */
export const people = {
  /** `limit` people (200 at most) after `offset`, and how many match. */
  list: (search: string, state: PeopleFilter, offset = 0, limit = 200) =>
    read<PersonList>(paged(USERS, { search, offset, limit }, { state: state === "all" ? undefined : state })),
  page: (id: string) => read<PersonDetail>(`${USERS}/${encodeURIComponent(id)}`),
  /** Where they may go. */
  accesses: (id: string, part?: Part) =>
    read<{ accesses: PersonAccess[]; total: number }>(paged(`${USERS}/${encodeURIComponent(id)}/accesses`, part)),
  invite: (person: NewPerson, despite: boolean) => create<InvitationLink>(USERS, { ...person, ...gone(despite) }),
  renew: (id: string) => create<InvitationLink>(`${USERS}/${encodeURIComponent(id)}/invitation`, {}),
  disable: (id: string, reason: string, despite: boolean) =>
    change("POST", `${USERS}/${encodeURIComponent(id)}/disable`, {
      ...(reason === "" ? {} : { reason }),
      ...gone(despite),
    }),
  /** Back, with a link to choose new factors. */
  enable: (id: string) => create<InvitationLink>(`${USERS}/${encodeURIComponent(id)}/enable`, {}),
  /** All that the person may administer from now on. */
  administer: (id: string, administration: AdminGrant[], despite: boolean) =>
    change("POST", `${USERS}/${encodeURIComponent(id)}/administration`, { administration, ...gone(despite) }),
  /** What may limit it. */
  scopes: () => read<ScopeChoices>("/api/v1/admin/scopes"),
  /** All of them, or those created here only. */
  groups: (part?: Part, local = false) =>
    read<{ groups: UserGroupItem[]; total: number }>(paged(USER_GROUPS, part, { state: local ? "local" : undefined })),
  group: (id: string, part?: Part) => read<UserGroupDetail>(paged(`${USER_GROUPS}/${encodeURIComponent(id)}`, part)),
  addGroup: (display_name: string) => create<{ id: string }>(USER_GROUPS, { display_name }),
  addMember: (group: string, user: string) =>
    change("POST", `${USER_GROUPS}/${encodeURIComponent(group)}/members`, { user }),
  removeMember: (group: string, user: string) =>
    change("POST", `${USER_GROUPS}/${encodeURIComponent(group)}/members/remove`, { user }),
};

export type AccessVerdict = "allowed" | "on_request" | "outside_window" | "denied" | "suspended" | "none";

/** One right of the list (ADR-0052, section 5). Dates in Unix seconds. */
export interface RightItem {
  id: string;
  subject: { kind: "user" | "group"; id: string; name: string; display_name: string };
  target: { kind: "account" | "group"; id: string; name: string; display_name?: string; account?: string };
  protocols: Protocol[];
  effect: "allow" | "deny" | "deny_functions";
  functions: string[];
  /** Its hours, by name; absent: at any time. */
  schedule?: string;
  /** The network it opens from, by name; absent: from anywhere. */
  network?: string;
  /** Someone agrees each time. */
  on_request: boolean;
  /** Absent: no end. */
  valid_until?: number;
  max_session_secs?: number;
  last_used_at?: number;
}

export interface NamedChoice {
  id: string;
  name: string;
  display_name: string;
}

export interface AccountChoice {
  id: string;
  resource: string;
  display_name?: string;
  account: string;
  protocols: Protocol[];
  /** An approval each time is advised (ADV-E002). */
  privileged: boolean;
}

/** What a right may be made of. */
export interface RightChoices {
  people: NamedChoice[];
  groups: NamedChoice[];
  accounts: AccountChoice[];
  account_groups: { id: string; name: string; privileged: boolean }[];
  schedules: string[];
  networks: string[];
  truncated: boolean;
}

/** A right to give, or to put in the place of `replaces`. */
export interface NewRight {
  user?: string;
  user_group?: string;
  account?: string;
  account_group?: string;
  protocols: Protocol[];
  effect: "allow" | "deny";
  functions?: string[];
  schedule?: string;
  network?: string;
  on_request?: boolean;
  valid_until?: number;
  max_session_secs?: number;
  replaces?: string;
}

export interface CheckedAccess {
  account: string;
  protocol: Protocol;
  verdict: AccessVerdict;
  /** The right that decides. */
  right?: RightItem;
}

export interface AccessAnswer {
  active: boolean;
  gateway: boolean;
  accesses: CheckedAccess[];
}

/** Hours of access (ADR-0031): its ranges as `mon-fri/08:00-18:00`. */
export interface ScheduleItem {
  name: string;
  time_zone: string;
  target_zone: boolean;
  slots: string[];
}

/** A network that accesses may be limited to (ADR-0064). */
export interface NetworkItem {
  name: string;
  /** As `10.2.0.0/16`. */
  prefixes: string[];
}

const RIGHTS = "/api/v1/admin/rights";
const NETWORKS = "/api/v1/admin/networks";
const SCHEDULES = "/api/v1/admin/schedules";

export type RightsFilter = "all" | "soon" | "single" | "unused" | "powerful";

/** Which rights: what the list and the map have in common. */
export interface RightsAsked {
  filter?: RightsFilter;
  /** This one only. */
  id?: string;
  /** A person or a group of people. */
  from?: string;
  /** An account, a group of accounts or a group of gateways. */
  to?: string;
}
const askedOf = ({ filter, ...ends }: RightsAsked) => ({ ...ends, state: filter === "all" ? undefined : filter });

export interface RightList {
  rights: RightItem[];
  /** Those the search finds, on every page. */
  total: number;
  truncated: boolean;
}

/** A row of the map of many rights. */
export interface MapNode {
  kind: "people" | "user_group" | "gateway" | "account_group" | "others";
  id?: string;
  name: string;
  /** How many people, accounts, or rows without a place. */
  count: number;
  rights: number;
}
export interface GroupedMap {
  from: MapNode[];
  to: MapNode[];
  links: { from: number; to: number; rights: number }[];
  total: number;
}

/** The rights (role policy): each change is audited by the core. */
export const rights = {
  list: (part?: Part, asked: RightsAsked = {}) => read<RightList>(paged(RIGHTS, part, askedOf(asked))),
  /** The same ones, gathered. */
  map: (search: string, asked: RightsAsked = {}) => read<GroupedMap>(paged(`${RIGHTS}/map`, { search }, askedOf(asked))),
  /** Those already given from some of these to some of those. */
  between: (from: string[], to: string[]) => create<RightList>(`${RIGHTS}/in-place`, { from, to }),
  choices: (of: "who" | "where", part?: Part, id?: string) => read<RightChoices>(paged(`${RIGHTS}/choices`, part, { of, id })),
  give: (right: NewRight) => create<{ id: string }>(RIGHTS, right),
  takeBack: (id: string) => change("POST", `${RIGHTS}/${encodeURIComponent(id)}/revoke`, {}),
  check: (user: string, resource: string, at?: number) =>
    create<AccessAnswer>(`${RIGHTS}/check`, { user, resource, ...(at === undefined ? {} : { at }) }),
  schedules: async () => (await read<{ schedules: ScheduleItem[] }>(SCHEDULES)).schedules,
  addSchedule: (schedule: ScheduleItem) => change("POST", SCHEDULES, schedule),
  networks: async () => (await read<{ networks: NetworkItem[] }>(NETWORKS)).networks,
  addNetwork: (network: NetworkItem) => change("POST", NETWORKS, network),
};

/** Networks a gateway may reach, or never reaches. */
export interface AllowedNetworks {
  label?: string;
  networks: string[];
  ports: string[];
}
export interface RefusedNetworks {
  label?: string;
  networks: string[];
}

/** One machine of a gateway (ADR-0053). Dates in Unix seconds. */
export interface GatewayMachine {
  id: string;
  display_name?: string;
  enrolled_at: number;
  version?: string;
  address?: string;
  last_seen_at?: number;
  /** Absent: not connected now. */
  link?: { transport: "quic" | "tcp"; rtt_ms: number; channels: number };
  update: MachineUpdate;
}

/** What the update of a machine is at (ADR-0063). */
export interface UpdateOrder {
  version: string;
  state: "waiting" | "sent" | "installing" | "done" | "failed" | "cancelled";
  /** Why it failed: AGU-E…. */
  code?: string;
  detail?: string;
  when_idle: boolean;
  ordered_at: number;
  finished_at?: number;
}
export interface MachineUpdate {
  readiness: "ready" | "current" | "refused" | "no_package" | "too_old" | "no_release";
  code?: string;
  detail?: string;
  /** The sessions its update would cut. */
  sessions: number;
  order?: UpdateOrder;
}
/** The update file the core holds. */
export interface AgentRelease {
  version: string;
  serial: number;
  platforms: string[];
  size: number;
  added_at: number;
  /** Whether the core itself knows the key that signed it. */
  signature_checked: boolean;
}
export interface GatewayList {
  version: string;
  groups: GatewayGroup[];
  release?: AgentRelease;
}

/** One gateway: a group of machines that reach the same networks. */
export interface GatewayGroup {
  id: string;
  name: string;
  ssh_names: string[];
  scope_version?: number;
  allow: AllowedNetworks[];
  deny: RefusedNetworks[];
  /** Whether its own machines can be destinations (ADR-0062). */
  own_host: boolean;
  destinations: number;
  machines: GatewayMachine[];
}

/** What the command of a new machine is made of: nothing secret. */
export interface GatewaySetup {
  version: string;
  root_certificate: string;
  root_fingerprint: string;
  names: string[];
  core_port: number;
  enrollment_port: number;
}

const GATEWAYS = "/api/v1/admin/gateways";
const MACHINES = "/api/v1/admin/gateway-machines";
const RELEASE = "/api/v1/admin/agent-release";
const UPDATES = "/api/v1/admin/gateway-updates";
/** The most the head of an update file takes, and one of its pieces. */
const RELEASE_HEAD = 24 * 1024;
const RELEASE_PIECE = 1024 * 1024;
const gateway = (id: string) => `${GATEWAYS}/${encodeURIComponent(id)}`;

/** The gateways (role admin): each change is audited by the core. */
export const gateways = {
  list: (background = false) => read<GatewayList>(GATEWAYS, background),
  setup: () => read<GatewaySetup>(`${GATEWAYS}/setup`),
  add: (name: string, allow: AllowedNetworks[], own_host: boolean) =>
    create<{ id: string }>(GATEWAYS, { name, allow, own_host }),
  rename: (id: string, name: string, ssh_names: string[]) => change("POST", `${gateway(id)}/names`, { name, ssh_names }),
  setScope: (g: GatewayGroup, allow: AllowedNetworks[], deny: RefusedNetworks[], own_host: boolean) =>
    change("POST", `${gateway(g.id)}/scope`, {
      ...(g.scope_version === undefined ? {} : { from_version: g.scope_version }),
      allow,
      deny,
      own_host,
    }),
  /** The secret of one new machine, given once. */
  token: (id: string, minutes: number) =>
    create<{ token: string; expires_at: number }>(`${gateway(id)}/tokens`, { minutes }),
  nameMachine: (id: string, name: string) =>
    change("POST", `${MACHINES}/${encodeURIComponent(id)}/name`, name === "" ? {} : { display_name: name }),
  revokeMachine: (id: string) => change("POST", `${MACHINES}/${encodeURIComponent(id)}/revoke`, {}),
  /** Sends an update file, by pieces: `sent` hears the bytes received. The
   *  core offers it only once whole (ADR-0063). */
  async addRelease(file: File, sent: (bytes: number) => void): Promise<void> {
    const read = async (from: number, length: number) => toBase64url(await file.slice(from, from + length).arrayBuffer());
    const { id, start } = await create<{ id: string; start: number; size: number }>(RELEASE, {
      head: await read(0, RELEASE_HEAD),
    });
    const deposit = `${RELEASE}/${encodeURIComponent(id)}`;
    for (let offset = 0; start + offset < file.size; offset += RELEASE_PIECE) {
      await change("POST", `${deposit}/pieces`, { offset, data: await read(start + offset, RELEASE_PIECE) });
      sent(Math.min(file.size, start + offset + RELEASE_PIECE));
    }
    await change("POST", `${deposit}/complete`, {});
  },
  update: (serial: number, machines: string[], when_idle: boolean) =>
    change("POST", UPDATES, { serial, machines, when_idle }),
  cancelUpdates: (machines: string[]) => change("POST", `${UPDATES}/cancel`, { machines }),
};

export type AlertKind = "email" | "teams" | "webhook";
export type AlertTopic = "requests" | "emergencies" | "gateways" | "expiring" | "accounts" | "health";
export type AlertLanguage = "fr" | "en";
/** What an administrator chooses of a destination of the alerts (ADR-0066). */
export interface AlertSettings {
  name: string;
  topics: AlertTopic[];
  with_names: boolean;
  language: AlertLanguage;
  classic_tls: boolean;
  enabled: boolean;
  mail?: { security: "tls" | "starttls"; sender: string; recipients: string[]; login?: string };
}
export interface AlertDestination {
  id: string;
  kind: AlertKind;
  server: string;
  settings: AlertSettings;
  has_secret: boolean;
  has_authority: boolean;
  sent_at?: number;
  failing_since?: number;
  error?: string;
}
/** What is absent is kept; an empty secret or authority is removed. */
export interface AlertChange {
  settings: AlertSettings;
  address?: string;
  secret?: string;
  authority?: string;
}

const ALERTS = "/api/v1/admin/alerts";
const alert = (id: string, what = "") => `${ALERTS}/${encodeURIComponent(id)}${what}`;
/** The alerts outside the portal: each change is audited by the core. */
export const alerts = {
  list: () => read<{ destinations: AlertDestination[]; system_authorities: boolean }>(ALERTS),
  add: (kind: AlertKind, destination: AlertChange) => create<{ id: string }>(ALERTS, { kind, destination }),
  set: (id: string, to: AlertChange) => change("POST", alert(id), to),
  test: (id: string) => create<{ sent: boolean; error?: string }>(alert(id, "/test"), {}),
  remove: (id: string) => change("POST", alert(id, "/delete"), {}),
};

/** A web application of a destination (ADR-0030). */
export type WebAuth =
  | { kind: "none" | "basic" }
  | { kind: "header"; name: string; prefix: string }
  | { kind: "form"; path: string; username_field: string; password_field: string; hidden_fields?: boolean };
export interface ResourceWeb {
  /** `https://host[:port]`, the first being the entry. */
  origins: string[];
  spki_sha256: string[];
  mode: "proxy" | "isolated";
  tls12: boolean;
  paths: string[];
  auth: WebAuth;
}

export type VncLegacy = "ard" | "vnc_auth" | "none" | "plain";
/** The VNC settings of a destination (ADR-0029). */
export interface ResourceVnc {
  port: number;
  security: "vencrypt" | "legacy";
  target_name: string | null;
  certificate_sha256: string | null;
  legacy: VncLegacy[];
  credentials: "none" | "password" | "account";
}

/** What a destination is, whole: a change replaces all of it (ADR-0054). */
export interface DestinationSettings {
  display_name?: string;
  host: string;
  port: number;
  group: string;
  ssh_host_key?: string;
  rdp?: ResourceRdp;
  vnc?: ResourceVnc;
  web?: ResourceWeb;
  remote_app?: { program: string; arguments?: string };
  target_ends_sessions?: boolean;
  time_zone?: string;
}

export interface DestinationAccount {
  name: string;
  /** Who keeps its password. */
  custody: "local" | "vault" | "laps";
  disabled?: boolean;
}

export interface Destination {
  id: string;
  name: string;
  disabled_at?: number;
  settings: DestinationSettings;
  accounts: DestinationAccount[];
  farm_hosts?: number;
  federated?: boolean;
}

export interface DestinationList {
  groups: string[];
  destinations: Destination[];
  /** Those the search finds, on every page. */
  total: number;
}

/** In service, disabled, in service without an account, or with one whose
 *  password the vault keeps. */
export type DestinationsFilter = "all" | "on" | "off" | "bare" | "vault";

export interface DestinationDetail {
  destination: Destination;
  /** The names of the gateway groups. */
  groups: string[];
  /** The groups of accounts that hold some of its accounts. */
  memberships: { id: string; name: string; accounts: string[] }[];
}

/** What the gateways of a group are asked to try. */
export interface DestinationTest {
  group: string;
  protocol: Protocol;
  host: string;
  port: number;
  tls_name?: string;
  expected?: string;
  account?: string;
  tls12?: boolean;
  vencrypt?: boolean;
}

/** Where a test stopped. */
export type TestStep =
  | "outdated"
  | "silent"
  | "busy"
  | "served"
  | "name"
  | "scope"
  | "connect"
  | "protocol"
  | "identity"
  | "account"
  | "done";

/** A host of an RDS farm (ADR-0068). */
export interface FarmMember {
  name: string;
  certificate_sha256?: string;
}
export interface Farm {
  members: FarmMember[];
  load_balance_info?: string;
}

/** What one machine saw. */
export interface MachineTest {
  id: string;
  name?: string;
  step: TestStep;
  detail?: string;
  presented?: string;
  fingerprint?: string;
  agent_key?: string;
}

const DESTINATIONS = "/api/v1/admin/destinations";
const destination = (id: string, action = "") => `${DESTINATIONS}/${encodeURIComponent(id)}${action}`;

/** The destinations (role admin): each change is audited by the core. */
export const destinations = {
  list: (part?: Part, filter: DestinationsFilter = "all") =>
    read<DestinationList>(paged(DESTINATIONS, part, { state: filter === "all" ? undefined : filter })),
  page: (id: string) => read<DestinationDetail>(destination(id)),
  /** Those of `names` that are taken; 500 at most. */
  known: async (names: string[]) => (await create<{ names: string[] }>(`${DESTINATIONS}/known`, { names })).names,
  add: (name: string, settings: DestinationSettings, accounts: string[]) =>
    create<{ id: string }>(DESTINATIONS, { name, settings, accounts }),
  change: (id: string, settings: DestinationSettings) => change("POST", destination(id), settings),
  disable: (id: string) => change("POST", destination(id, "/disable"), {}),
  enable: (id: string) => change("POST", destination(id, "/enable"), {}),
  remove: (id: string) => change("POST", destination(id, "/delete"), {}),
  setAccount: (id: string, account: string, enabled: boolean) =>
    change("POST", destination(id, "/accounts/state"), { account, enabled }),
  setCustody: (id: string, account: string, custody: DestinationAccount["custody"]) =>
    change("POST", destination(id, "/accounts/custody"), { account, custody }),
  farm: (id: string) => read<Farm>(destination(id, "/farm")),
  setFarmInfo: (id: string, load_balance_info: string) => change("POST", destination(id, "/farm"), { load_balance_info }),
  setFarmMember: (id: string, member: FarmMember, replace: boolean) =>
    change("POST", destination(id, "/farm/members"), { ...member, replace }),
  removeFarmMember: (id: string, name: string) => change("POST", destination(id, "/farm/members/delete"), { name }),
  test: async (asked: DestinationTest) =>
    (await create<{ machines: MachineTest[] }>(`${DESTINATIONS}/test`, asked)).machines,
};

/** What the requests and the sessions require (ADR-0068). */
export interface Required {
  approvals: number;
  ticket: boolean;
  supervised: boolean;
}
/** Neither a destination nor a group: everything. */
export interface Requirement extends Required {
  resource?: { id: string; display_name: string };
  account_group?: { id: string; display_name: string };
}
const REQUIREMENTS = "/api/v1/admin/requirements";
export const requirements = {
  list: (part?: Part) => read<{ requirements: Requirement[]; total: number }>(paged(REQUIREMENTS, part)),
  set: (on: { resource?: string; account_group?: string }, required: Required) =>
    change("POST", REQUIREMENTS, { ...on, approvals: required.approvals, ticket: required.ticket, supervised: required.supervised }),
};

export type MachineKind = "server" | "workstation" | "controller" | "other";
/** A machine of a directory (ADR-0067). */
export interface DiscoveredMachine {
  name: string;
  host: string;
  kind: MachineKind;
  system?: string;
  place: string;
  seen_at?: number;
  /** The destination that leads to it already. */
  destination?: string;
}
/** An account that administers a directory. */
export interface DiscoveredAccount {
  account: string;
  display_name: string;
  groups: string[];
  seen_at?: number;
  password_changed_at?: number;
  never_expires: boolean;
  destinations: number;
}
export interface DiscoverySource {
  name: string;
  /** Not those of an OpenLDAP. */
  readable: boolean;
  /** Kept half an hour by the core. */
  reading?: { read_at: number; machines: number; known: number; skipped: number; accounts: DiscoveredAccount[] };
}
export interface MachinesAsked {
  source: string;
  kind?: MachineKind | undefined;
  known?: "yes" | "no" | undefined;
}
const DISCOVERY = "/api/v1/admin/discovery";
/** The machines of the directories: read on demand, never written. */
export const discovery = {
  sources: async () => (await read<{ sources: DiscoverySource[] }>(DISCOVERY)).sources,
  read: async (source: string) => (await create<{ sources: DiscoverySource[] }>(DISCOVERY, { source })).sources,
  machines: (part: Part, { source, kind, known }: MachinesAsked) =>
    read<{ machines: DiscoveredMachine[]; total: number }>(paged(`${DISCOVERY}/machines`, part, { source, kind, known })),
};

/** What an event is about (ADR-0055). */
export type JournalTopic =
  | "people"
  | "rights"
  | "destinations"
  | "gateways"
  | "vault"
  | "system"
  | "logins"
  | "sessions"
  | "reads";

/** What the journal is filtered and counted by. */
export type JournalFacet = "topic" | "event" | "outcome" | "actor" | "target" | "source";
export type JournalOutcome = "success" | "refused" | "failure";

/** Keeps a value, or excludes it. */
export interface JournalFilter {
  on: JournalFacet;
  value: string;
  not?: boolean;
}

/** What is looked for in the journal. */
export interface JournalRequest {
  filters?: JournalFilter[];
  query?: string;
  from?: number;
  until?: number;
  before?: number;
  /** Only what came since this record: the `tip` of an answer. */
  after?: number;
  /** Also what happens by itself again and again. */
  background?: boolean;
  summary?: boolean;
}

/** One thing an entry says: its value, or the name of what `id` is; absent
 *  if the name was erased. */
export interface JournalField {
  name: string;
  value?: string;
  id?: string;
}

/** One record of the audit chain, to read. */
export interface JournalEntry {
  seq: number;
  at: number;
  event: string;
  topic: JournalTopic;
  outcome: JournalOutcome;
  actor: { kind: "core" | "admin" | "agent" | "peer" | "user"; name?: string; id?: string };
  /** The destination it names. */
  target?: string;
  /** The address it came from. */
  source?: string;
  fields: JournalField[];
}

/** The entries of a while. */
export interface JournalBucket {
  at: number;
  success: number;
  refused: number;
  failure: number;
}

export interface JournalCount {
  value: string;
  label?: string;
  count: number;
}

export interface JournalCounts {
  on: JournalFacet;
  values: JournalCount[];
  /** How many other values there are. */
  others?: number;
}

export interface JournalSummary {
  total: number;
  /** Whether the whole period was counted, or only from `reached` on. */
  complete: boolean;
  start: number;
  end: number;
  width: number;
  /** Those that hold something. */
  buckets: JournalBucket[];
  facets: JournalCounts[];
}

export interface JournalAnswer {
  entries: JournalEntry[];
  /** Where to go on; absent at the end. */
  next?: number;
  /** How far back it looked. */
  reached?: number;
  /** The last record, to follow from there. */
  tip: number;
  summary?: JournalSummary;
}

/** The journal, for the role audit: each reading is audited by the core. */
export const readJournal = (asked: JournalRequest) => create<JournalAnswer>("/api/v1/audit/journal", asked);

/** What the holder of a link reads: who it is for, and the secret of the
 *  application to pair. */
export interface InvitationView {
  name: string;
  display_name: string;
  expires_at: number;
  min_password: number;
  totp_secret: string;
  totp_uri: string;
}

export const invitation = (token: string) => create<InvitationView>("/api/v1/invitation", { token });

/** Chooses the factors, and opens the session. */
export const acceptInvitation = (token: string, password: string, totp: string) =>
  create<SessionInfo>("/api/v1/invitation/accept", { token, password, totp });

/** Bounds of an access request (ADR-0031, § 8): the core refuses beyond. */
export const REASON_MIN = 10;
export const REASON_MAX = 500;
export const DURATION_MIN = 900;
export const DURATION_MAX = 43_200;

/** Why an access was requested: a closed window, or no rule at all. */
export type RequestBasis = "outside_window" | "no_rule";

/** The state of an access request. */
export type RequestState = "pending" | "approved" | "denied" | "expired" | "cancelled";

/** An access request, as `POST /api/v1/access-requests` takes it. */
export interface NewAccessRequest {
  resource: string;
  account: string;
  protocol: Protocol;
  /** Unix time of the start; absent, from the approval. */
  starts_at?: number;
  duration_secs: number;
  reason: string;
  /** Functions beyond the bare access, those of the protocol. */
  functions?: string[];
  /** The number of its ticket, under a format of the core. */
  ticket?: string;
}

/** One approval of a request (ADR-0039). */
export interface RequestApproval {
  approver: string;
  approved_at: number;
  reason: string | null;
}

/** An access request and its decision. */
export interface AccessRequestItem {
  id: string;
  requester: string;
  resource: string;
  display_name?: string;
  account: string;
  protocol: Protocol;
  functions: string[];
  starts_at: number | null;
  duration_secs: number;
  reason: string;
  basis: RequestBasis;
  state: RequestState;
  created_at: number;
  expires_at: number;
  decided_by: string | null;
  decided_at: number | null;
  decision_reason: string | null;
  valid_from: number | null;
  valid_until: number | null;
  /** Approvals by different people it needs: 1 or 2. */
  approvals_required: number;
  /** Those given; while it is pending, those that still count. */
  approvals: RequestApproval[];
  ticket?: string;
}

interface RequestList {
  requests: AccessRequestItem[];
  ticket_formats?: string[];
}

async function requestList(path: string, background: boolean): Promise<RequestList> {
  const response = await call("GET", path, undefined, background);
  if (!response.ok) {
    throw await refusal(response);
  }
  return (await response.json()) as RequestList;
}

/** The requests of the user, most recent first. `background` for the
 *  polling of the notifications, which is not an activity. */
export async function accessRequests(background = false): Promise<AccessRequestItem[]> {
  return (await requestList("/api/v1/access-requests", background)).requests;
}

/** The formats of the ticket numbers; none, no request takes a ticket. */
export async function ticketFormats(): Promise<string[]> {
  return (await requestList("/api/v1/access-requests", true)).ticket_formats ?? [];
}

/** The pending requests that wait for the user (role policy): neither its
 *  own nor those it approved. */
export async function approvals(background = false): Promise<AccessRequestItem[]> {
  return (await requestList("/api/v1/approvals", background)).requests;
}

/** Asks for an access; its identifier. */
export async function createAccessRequest(request: NewAccessRequest): Promise<string> {
  const response = await call("POST", "/api/v1/access-requests", request);
  if (!response.ok) {
    throw await refusal(response);
  }
  return ((await response.json()) as { id: string }).id;
}

/** Cancels a pending request of the user. */
export function cancelAccessRequest(id: string): Promise<void> {
  return change("POST", `/api/v1/access-requests/${encodeURIComponent(id)}/cancel`, undefined);
}

/** Approves a request (a recent authentication, WEB-E007): with the last
 *  approval it needs, the core adds a temporary rule. */
export function approveRequest(id: string, reason: string | null): Promise<void> {
  return change(
    "POST",
    `/api/v1/approvals/${encodeURIComponent(id)}/approve`,
    reason === null ? {} : { reason },
  );
}

/** Denies a request, with a reason. */
export function denyRequest(id: string, reason: string): Promise<void> {
  return change("POST", `/api/v1/approvals/${encodeURIComponent(id)}/deny`, { reason });
}

/** A campaign of review of the rights (ADR-0040, section 10). */
export interface ReviewItem {
  id: string;
  schedule: string | null;
  account_group: string | null;
  user_group: string | null;
  state: "open" | "expiring" | "closed" | "cancelled";
  opened_at: number;
  /** What is not confirmed then is suspended. */
  deadline_at: number;
  postponed: boolean;
  closed_at: number | null;
  /** Empty: every holder of the role policy. */
  reviewers: string[];
  rights: number;
  /** For a reviewer, without their own rights. */
  undecided: number;
  confirmed: number;
  withdrawn: number;
  expired: number;
  /** The only reviewer also reviews their own rights. */
  self_review?: boolean;
  /** At the deadline, what nobody answered about is kept. */
  keep_unanswered?: boolean;
  /** Unanswered at the deadline, and kept. */
  kept: number;
}

/** A right and its holder, as the core names them. */
export interface RightRef {
  user_id: string;
  right: string;
}

/** A right, for whoever decides on it. */
export interface ReviewedRight extends RightRef {
  user: string;
  display_name: string;
  /** The group of users that gives it; null: given to the person. */
  user_group: string | null;
  target: string;
  target_group: boolean;
  protocols: Protocol[];
  functions: string[];
  schedule: string | null;
  network: string | null;
  valid_until: number;
  /** The start of the day of its last use, if any is known. */
  last_used_at: number | null;
  dormant: boolean;
}

/** One page of the rights to decide on. */
export interface ReviewedRights {
  rights: ReviewedRight[];
  next: string | null;
}

/** A right suspended for its holder. */
export interface SuspendedRight {
  right: ReviewedRight;
  origin: "review" | "expiry" | "dormant";
  review: string | null;
  suspended_at: number;
}

/** A right flagged: unused for long. */
export interface DormantRight {
  right: ReviewedRight;
  flagged_at: number;
  /** When it is suspended; null: never by itself. */
  suspended_from: number | null;
}

export interface SuspendedRights {
  suspended: SuspendedRight[];
  suspended_total: number;
  dormant: DormantRight[];
  dormant_total: number;
}

/** A campaign to open; neither group: every right. */
export interface NewReview {
  duration_days: number;
  account_group?: string;
  user_group?: string;
  reviewers?: string[];
  /** At the deadline, keep what nobody answered about. */
  keep_unanswered?: boolean;
  /** The only reviewer also reviews their own rights (RVW-E005). */
  despite_advice?: boolean;
}

/** Bounds of the core. */
export const REVIEW_DAYS_MIN = 7;
export const REVIEW_DAYS_MAX = 90;
export const REVIEW_RIGHTS_MAX = 200;

async function read<T>(path: string, background = false): Promise<T> {
  const response = await call("GET", path, undefined, background);
  if (!response.ok) {
    throw await refusal(response);
  }
  return (await response.json()) as T;
}

/** The open campaigns the user decides on (role policy). */
export async function reviews(background = false): Promise<ReviewItem[]> {
  return (await read<{ reviews: ReviewItem[] }>("/api/v1/reviews", background)).reviews;
}

/** One page of what the user may still decide on, after `after`. */
export function rightsToReview(id: string, after: string | null = null): Promise<ReviewedRights> {
  const query = after === null ? "" : `?after=${encodeURIComponent(after)}`;
  return read(`/api/v1/reviews/${encodeURIComponent(id)}/rights${query}`);
}

/** Confirms rights (a recent authentication, WEB-E007), or withdraws them:
 *  all of them, or none. */
export function decideRights(id: string, decision: "confirm" | "withdraw", rights: readonly RightRef[]): Promise<void> {
  return change("POST", `/api/v1/reviews/${encodeURIComponent(id)}/${decision}`, { rights });
}

/** The campaigns and the suspended rights, for the role admin. */
export const adminReviews = {
  list: async () => (await read<{ reviews: ReviewItem[] }>("/api/v1/admin/reviews")).reviews,
  open: (review: NewReview) => change("POST", "/api/v1/admin/reviews", review),
  extend: (id: string, days: number) =>
    change("POST", `/api/v1/admin/reviews/${encodeURIComponent(id)}/extend`, { days }),
  cancel: (id: string) => change("POST", `/api/v1/admin/reviews/${encodeURIComponent(id)}/cancel`, {}),
  suspended: () => read<SuspendedRights>("/api/v1/admin/suspended-rights"),
  restore: (right: RightRef) => change("POST", "/api/v1/admin/suspended-rights/restore", right),
};

/** What the ticket system said of the ticket at the opening. */
export type TicketCheck = "none" | "unchecked" | "valid" | "refused" | "unavailable";
export type Verdict = "justified" | "not_justified";

/** An access to open at once: the rule decides how long and what. */
export interface NewEmergency {
  resource: string;
  account: string;
  protocol: Protocol;
  reason: string;
  ticket?: string;
}

/** An emergency access (ADR-0039, section 11). */
export interface EmergencyItem {
  id: string;
  user: string;
  resource: string;
  display_name?: string;
  account: string;
  protocol: Protocol;
  reason: string;
  ticket?: string;
  ticket_check: TicketCheck;
  state: "active" | "to_review" | "reviewed";
  opened_at: number;
  until: number;
  ended_by?: string;
  sessions: number;
  review_due_at: number;
  overdue: boolean;
  review?: { by: string; at: number; verdict: Verdict; note: string };
}

/** The emergency accesses of the user, those to review first. */
export async function emergencies(background = false): Promise<EmergencyItem[]> {
  return (await read<{ accesses: EmergencyItem[] }>("/api/v1/emergency-accesses", background)).accesses;
}

/** Those of the others, for the role policy. */
export async function emergencyReviews(background = false): Promise<EmergencyItem[]> {
  return (await read<{ accesses: EmergencyItem[] }>("/api/v1/emergency-reviews", background)).accesses;
}

/** Opens an access at once, without approver: an authentication of less
 *  than two minutes for a local account (WEB-E007). */
export function openEmergency(request: NewEmergency): Promise<void> {
  return change("POST", "/api/v1/emergency-accesses", request);
}

/** Ends an emergency access before its time, with its sessions. */
export function endEmergency(id: string): Promise<void> {
  return change("POST", `/api/v1/emergency-accesses/${encodeURIComponent(id)}/end`, {});
}

/** Reviews an ended emergency access (a recent authentication). */
export function reviewEmergency(id: string, verdict: Verdict, note: string): Promise<void> {
  return change("POST", `/api/v1/emergency-reviews/${encodeURIComponent(id)}`, { verdict, note });
}

/** Where a request to see a password stands (ADR-0038, section 13). */
export type CheckoutState = "pending" | "approved" | "denied" | "cancelled" | "expired" | "shown";

/** A request to see a password of the vault. */
export interface CheckoutItem {
  id: string;
  requester: string;
  resource: string;
  display_name?: string;
  account: string;
  reason: string;
  ticket?: string;
  state: CheckoutState;
  created_at: number;
  /** To be decided before, then, once approved, to be shown before. */
  expires_at: number;
  approvals_required: number;
  approvals: { approver: string; approved_at: number; reason: string | null }[];
  denied_by?: string;
  denial_reason?: string;
  shown_at?: number;
  /** When the vault changes the password shown. */
  rotates_at?: number;
}

/** `enabled`: passwords can be shown on this core. */
export interface CheckoutList {
  enabled: boolean;
  checkouts: CheckoutItem[];
}

/** An account whose password the user may ask to see. */
export interface RequestableAccount {
  resource: string;
  display_name?: string;
  account: string;
  approvals_required: number;
  ticket_required: boolean;
  shown_for_mins: number;
}

export interface RequestableList {
  /** The vault answered. */
  available: boolean;
  accounts: RequestableAccount[];
  ticket_formats?: string[];
}

/** What the vault says of an account: never anything of its value. */
export interface VaultAccountState {
  status: "absent" | "altered" | "ready" | "rotating" | "incident";
  certificate: boolean;
  rotation: boolean;
  changed_at?: number;
  every_days?: number;
  failures: number;
  shown_for_mins?: number;
  rotates_at?: number;
}

export interface VaultAccount {
  id: string;
  resource: string;
  display_name?: string;
  account: string;
  state?: VaultAccountState;
}

export interface VaultAccountList {
  configured: boolean;
  /** Why the vault did not answer. */
  unavailable?: string;
  accounts: VaultAccount[];
  total: number;
  truncated: boolean;
}

/** `attention`: needs someone; `seen`: until it changes; `manual`: the vault
 *  does not change it by itself. */
export type VaultFilter = "all" | "attention" | "seen" | "manual";

export interface VaultSummary {
  configured: boolean;
  unavailable?: string;
  total: number;
  /** How many of them the numbers below are about. */
  counted: number;
  attention: number;
  changing: number;
  seen: number;
  manual: number;
}

export interface SeenPassword {
  person: string;
  approvers: string[];
  shown_at: number;
  rotates_at?: number;
}

export interface VaultAccountDetail {
  account: VaultAccount;
  unavailable?: string;
  /** The last ones who saw it. */
  seen: SeenPassword[];
}

export type ChangeOutcome = "ordered" | "underway" | "no_rotation" | "absent" | "blocked";

export interface ChangeReport {
  results: { id: string; outcome: ChangeOutcome }[];
}

const checkout = (id: string, action: string) => `/api/v1/vault/checkouts/${encodeURIComponent(id)}/${action}`;

/** The vault in the portal (ADR-0038, section 13). */
export const vault = {
  /** The accounts kept there and where they stand (role admin). */
  accounts: (part?: Part, filter: VaultFilter = "all") =>
    read<VaultAccountList>(paged("/api/v1/vault/accounts", part, { state: filter === "all" ? undefined : filter })),
  summary: () => read<VaultSummary>("/api/v1/vault/summary"),
  account: (id: string) => read<VaultAccountDetail>(`/api/v1/vault/accounts/${encodeURIComponent(id)}`),
  /** Changed as soon as no session uses them; 100 at once at most (a recent
   *  authentication, WEB-E007). */
  change: (accounts: string[]) => create<ChangeReport>("/api/v1/vault/accounts/change", { accounts }),
  requestable: () => read<RequestableList>("/api/v1/vault/requestable"),
  /** The requests of the user. */
  mine: (background = false) => read<CheckoutList>("/api/v1/vault/checkouts", background),
  /** Those of the others to decide (role policy). */
  toApprove: (background = false) => read<CheckoutList>("/api/v1/vault/checkout-approvals", background),
  /** Asks (a recent authentication, WEB-E007). */
  ask: (request: { resource: string; account: string; reason: string; ticket?: string }) =>
    change("POST", "/api/v1/vault/checkouts", request),
  cancel: (id: string) => change("POST", checkout(id, "cancel"), {}),
  decide: (id: string, decision: "approve" | "deny", reason: string | null) =>
    change("POST", `/api/v1/vault/checkout-approvals/${encodeURIComponent(id)}/${decision}`, { reason }),
};

/** Shows the password of an approved request, once: a key made for this
 *  display, the envelope of the vault, opened here. An authentication of
 *  less than two minutes for a local account (WEB-E007). */
export async function showPassword(id: string): Promise<{ password: string; rotates_at: number }> {
  const { newPageKey, openEnvelope } = await import("./envelope");
  const key = await newPageKey();
  const response = await call("POST", checkout(id, "show"), { public_key: key.publicKey });
  if (!response.ok) {
    throw await refusal(response);
  }
  const shown = (await response.json()) as ShownPassword;
  try {
    return { password: await openEnvelope(key, id, shown), rotates_at: shown.rotates_at };
  } catch {
    throw new ApiError("PORTAL-E008");
  }
}

/** A file of the documentation, served with the portal (scripts/docs.mjs). */
async function guide<T>(name: string): Promise<T> {
  const response = await fetch(`/docs/${name}.json`, { credentials: "same-origin" }).catch(() => null);
  if (response === null || !response.ok) {
    throw new ApiError(UNREACHABLE);
  }
  return (await response.json()) as T;
}

export const guides = () => guide<Entry[]>("summary");
export const guidePage = (name: string) => guide<Block[]>(name);

/** How things stand, in numbers that name nobody (ADR-0060). */
export interface SecurityState {
  at: number;
  administrators: { full: number; total: number };
  people: { active: number; inactive: number };
  accesses: { total: number; unused: number; powerful: number };
  reviews: { waiting: number; last_closed_at?: number };
  emergencies: { opened: number; waiting: number };
  sessions: { ended: number; recorded: number };
  vault: { configured: boolean; answered: boolean; total: number; attention: number };
  journal: { signed_at?: number; timestamped_at?: number; unsigned: number; incidents: number };
}
/** A person or a destination, the disabled ones too. */
export interface PastChoice {
  id: string;
  name: string;
  display_name: string;
  disabled: boolean;
}
export type StateAt = "absent" | "active" | "disabled";
export interface PastEntry {
  person: string;
  person_name: string;
  place: string;
  place_name?: string;
  account: string;
  protocols: Protocol[];
  /** The group it came from; absent: given to the person. */
  group?: string;
  until?: number;
  taken_back_at?: number;
  approvers: string[];
  emergency: boolean;
}
export interface PastAccess {
  known_since: number;
  /** The core knows nothing before `known_since`. */
  known: boolean;
  erased_since?: number;
  person?: StateAt;
  place?: StateAt;
  entries: PastEntry[];
  truncated: boolean;
}
const SECURITY = "/api/v1/security";
export type PastSide = "people" | "places";
/** For who may read the journal; a question about the past is audited. */
export const security = {
  state: () => read<SecurityState>(SECURITY),
  choices: (of: PastSide, part?: Part) => read<{ choices: PastChoice[]; truncated: boolean }>(paged(`${SECURITY}/choices`, part, { of })),
  past: (at: number, ends: { person?: string; place?: string }) => create<PastAccess>(`${SECURITY}/access-at`, { at, ...ends }),
};
