<script lang="ts">
  import { onDestroy, onMount, tick } from "svelte";
  import {
    ApiError,
    UNREACHABLE,
    accessRequests,
    approvals,
    currentSession,
    emergencyReviews,
    logout,
    notice as loadNotice,
    providers,
    requestAccess,
    reviews,
    sessionEnded,
    supervision,
    vault,
  } from "./api";
  import type { AccessGrant, CatalogAccess, CatalogItem, Desktop, Notice, Protocol, Provider, RequestState, SessionInfo } from "./api";
  import AccountView from "./AccountView.svelte";
  import ApprovalsView from "./ApprovalsView.svelte";
  import DeviceView from "./DeviceView.svelte";
  import EmergenciesView from "./EmergenciesView.svelte";
  import EmergencyDialog from "./EmergencyDialog.svelte";
  import type { Urgent } from "./EmergencyDialog.svelte";
  import ErrorNote from "./ErrorNote.svelte";
  import FederationView from "./FederationView.svelte";
  import { asked as askedBy } from "./federation";
  import type { Asked } from "./federation";
  import Gate from "./Gate.svelte";
  import HomeView from "./HomeView.svelte";
  import Icon from "./Icon.svelte";
  import { noticeGate } from "./native-notice";
  import { invitationOf } from "./people";
  import PasswordsView from "./PasswordsView.svelte";
  import Passage from "./Passage.svelte";
  import RequestForm from "./RequestForm.svelte";
  import RequestsView from "./RequestsView.svelte";
  import ReviewsView from "./ReviewsView.svelte";
  import Ring from "./Ring.svelte";
  import SessionView from "./SessionView.svelte";
  import type { Ending } from "./gateway";
  import HelpView from "./HelpView.svelte";
  import SearchView from "./SearchView.svelte";
  import SessionsView from "./SessionsView.svelte";
  import SupervisionView from "./SupervisionView.svelte";
  import { openOnes } from "./checkouts";
  import { toReview } from "./emergencies";
  import { endingMessage, refusalMessage, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { remaining } from "./reviews";
  import { desktopSize, inTab, nameOf } from "./targets";
  import type { Point, Target } from "./targets";

  const VIEWS = [
    "home",
    "requests",
    "request",
    "approvals",
    "reviews",
    "emergencies",
    "passwords",
    "sessions",
    "search",
    "live",
    "audit",
    "account",
    "device",
    "federation",
    "overview",
    "journal",
    "people",
    "teams",
    "rights",
    "admin",
    "gateways",
    "groups",
    "campaigns",
    "suspended",
    "vault",
    "help",
  ] as const;
  type View = (typeof VIEWS)[number];
  /** Addresses of the portal before ADR-0037, kept for the bookmarks. */
  const ALIASES: Record<string, View> = { catalog: "home", keys: "account" };

  let session = $state<SessionInfo | null>(null);
  /** The application that sent the browser here (ADR-0047). */
  let application = $state<Asked | null>(null);
  /** Returns to the home page, which reads its catalogue again. */
  let visits = $state(0);
  let ready = $state(false);
  let error = $state<string | null>(null);
  let sources = $state<Provider[]>([]);
  // The information notice of the login page, loaded once (`[core.notice]`).
  let notice = $state<Notice | null>(null);
  // The same notice, read before a grant for a native client.
  const nativeNotice = noticeGate(loadNotice);
  // A session waiting for its second factor is not open yet.
  let open = $derived(session !== null && !session.second_factor_pending);
  let view = $state<View>(viewOfHash());
  /** What follows the view in the address: a person, a group. */
  let page = $state(pageOfHash());
  /** The link of an invitation (ADR-0052), before any session. */
  let invited = $state<string | null>(invitationOf(window.location.hash));

  // The views of a role only: the core refuses them anyway (WEB-E004,
  // APR-E011).
  const has = (role: string) => session?.roles.includes(role) ?? false;
  function allowed(v: View): boolean {
    switch (v) {
      case "overview":
      case "people":
      case "teams":
      case "admin":
      case "gateways":
      case "groups":
      case "campaigns":
      case "suspended":
      case "vault":
        return has("admin");
      // An administrator without the role is told how to take it.
      case "rights":
        return has("admin") || has("policy");
      case "approvals":
      case "reviews":
      case "emergencies":
        return has("policy");
      case "live":
        return has("supervisor");
      case "audit":
      case "journal":
        return has("audit");
      default:
        return true;
    }
  }
  let shown = $derived<View>(allowed(view) ? view : "home");
  /** The pages of the administration, loaded with the first one shown. */
  let Administration = $state.raw<typeof import("./Administration.svelte").default | null>(null);
  $effect(() => {
    if (open && inAdmin(shown)) {
      void loadAdministration();
    }
  });
  async function loadAdministration() {
    if (Administration !== null) {
      return;
    }
    try {
      Administration = (await import("./Administration.svelte")).default;
    } catch {
      flash = { text: t("refusal.PORTAL-E009"), alert: true };
    }
  }
  /** The rights to review that wait for the user. */
  let reviewing = $state(0);
  /** The emergency accesses of the others still to review. */
  let urgent = $state(0);
  /** The sessions of the others that wait for a supervisor (ADR-0045). */
  let unwatched = $state(0);
  /** The passwords of the vault can be shown on this core, and the requests
   *  of the others that wait for the user (ADR-0038, section 13). */
  let passwords = $state(false);
  let asked = $state(0);
  // A review is an occasion, not a habit: its entry comes with one.
  let nav = $derived<View[]>([
    "home",
    "requests",
    "sessions",
    ...(has("supervisor") ? (["live"] as const) : []),
    ...(has("policy") ? (["approvals"] as const) : []),
    ...(has("policy") && (reviewing > 0 || shown === "reviews") ? (["reviews"] as const) : []),
    ...(has("policy") && (urgent > 0 || shown === "emergencies") ? (["emergencies"] as const) : []),
    ...(passwords || shown === "passwords" ? (["passwords"] as const) : []),
    ...(has("admin")
      ? (["admin"] as const)
      : [...(has("policy") ? (["rights"] as const) : []), ...(has("audit") ? (["journal"] as const) : [])]),
  ]);
  const inAdmin = (v: View) => v === "overview" || v === "journal" || v === "people" || v === "teams" || v === "rights" || v === "admin" || v === "gateways" || v === "groups" || v === "campaigns" || v === "suspended" || v === "vault";
  /** The pages of the administration this person may open. */
  const band = $derived((["overview", "people", "rights", "campaigns", "admin", "gateways", "vault", "journal"] as const).filter(allowed));
  /** The entry of the administration a view belongs to. */
  const bandOf = (v: View): View => (v === "teams" ? "people" : v === "groups" ? "admin" : v === "suspended" ? "rights" : v);
  /** The entry of the navigation a view belongs to. */
  let section = $derived<View>(
    shown === "request" ? "requests" : shown === "search" ? "sessions" : shown,
  );

  /** The account asked for from the home page, for the request form. */
  let draft = $state<{ resource: string; account: string; protocol: Protocol } | null>(null);

  /** The access to open at once, in an emergency (ADR-0039). */
  let emergency = $state<Urgent | null>(null);

  // The notifications (ADR-0031, § 8): light polling, every 30 s, of the
  // requests of the user and of the pending approvals.
  interface Flash {
    text: string;
    link?: { href: string; label: string; /** Valid for one minute, once. */ once: boolean };
    again?: Target;
    alert?: boolean;
  }
  let waiting = $state(0);
  let flash = $state<Flash | null>(null);
  let known: Map<string, RequestState> | null = null;
  /** The requests of the user to see a password that can be used. */
  let usable: Set<string> | null = null;
  /** Counts the decisions seen: the page of the requests reads them again. */
  let decisions = $state(0);
  let watch: number | undefined;

  // The sessions open in this page: at most one in front, the others go on
  // behind the portal ("elsewhere without leaving").
  interface Live {
    id: number;
    target: Target;
    grant: AccessGrant;
    desktop: Desktop | null;
    open: boolean;
  }
  let live = $state<Live[]>([]);
  let front = $state<number | null>(null);
  let nextId = 1;
  let passage = $state<{
    id: number;
    target: Target;
    from: Point;
    failure: { code: string | null; reason: number } | null;
  } | null>(null);
  let waitingLive = $derived(live.filter((l) => l.open && l.id !== front));

  // The title of the page follows what it shows.
  $effect(() => {
    const at = live.find((l) => l.id === front)?.target.name ?? (open ? t(`title.${shown}` as Key) : null);
    document.title = at === null ? "Ostena" : `${at} · Ostena`;
  });

  function codeOf(e: unknown): string {
    return e instanceof ApiError ? e.code : UNREACHABLE;
  }

  function viewOfHash(): View {
    const federated = askedBy(window.location.hash);
    if (federated !== null) {
      application = federated;
      return "federation";
    }
    // What follows a bar belongs to the view (a page of the help).
    const wanted = window.location.hash.replace(/^#/, "").replace(/\/.*$/, "");
    return ALIASES[wanted] ?? VIEWS.find((v) => v === wanted && v !== "federation") ?? "home";
  }

  function pageOfHash(): string {
    const wanted = /^#[a-z]+\/([^/]*)$/.exec(window.location.hash)?.[1] ?? "";
    try {
      return decodeURIComponent(wanted);
    } catch {
      return "";
    }
  }

  // A hint that a session may be open (never the session itself, which is
  // an HttpOnly cookie): without it, a first visit does not ask the core and
  // gets no 401. The logout clears it (Clear-Site-Data clears it too).
  const HINT = "ostena.session";
  function hint(on: boolean) {
    try {
      if (on) {
        window.sessionStorage.setItem(HINT, "1");
      } else {
        window.sessionStorage.removeItem(HINT);
      }
    } catch {
      // Storage refused: the portal works without the hint.
    }
  }
  function hinted(): boolean {
    try {
      return window.sessionStorage.getItem(HINT) === "1";
    } catch {
      return false;
    }
  }

  /** The session of the portal ended (expired, revoked): back to the login
   *  page, which says why. */
  async function ended() {
    hint(false);
    sources = await providers().catch(() => []);
    error = "WEB-E001";
    forget();
    session = null;
  }

  /** Every refusal of a view: the end of the session, or its own code. */
  function failed(e: unknown): string | null {
    if (sessionEnded(e)) {
      void ended();
      return null;
    }
    return codeOf(e);
  }

  // The session can end without the user doing anything (expiry,
  // revocation by an administrator): checked every 30 s without counting
  // as an activity, and when the tab comes back.
  async function check() {
    if (!open) {
      return;
    }
    try {
      if ((await currentSession()) === null && open) {
        await ended();
      }
    } catch {
      // Unreachable: the next action will say it.
    }
  }
  function visible() {
    if (document.visibilityState === "visible" && front === null) {
      void check();
    }
  }

  /** The requests of the user and the approvals: a notice when a request
   *  of the user was decided, or when more requests wait for a decision.
   *  Background calls: not an activity of the session. */
  async function poll() {
    if (!open || front !== null) {
      return;
    }
    try {
      const mine = await accessRequests(true);
      const previous = known;
      known = new Map(mine.map((r) => [r.id, r.state]));
      const r = previous === null ? undefined : mine.find((m) => previous.get(m.id) === "pending" && m.state !== "pending");
      let message = r === undefined ? null : t(`notice.${r.state}` as Key, { target: nameOf(r) });
      if (r !== undefined) {
        decisions += 1;
      }
      if (has("policy")) {
        const count = (await approvals(true)).length;
        if (count > waiting && previous !== null && message === null) {
          message = t("notice.waiting", { count });
        }
        waiting = count;
        const rights = remaining(await reviews(true));
        if (rights > 0 && reviewing === 0 && message === null && shown !== "reviews") {
          message = t("notice.reviewing", { count: rights });
        }
        reviewing = rights;
        const opened = toReview(await emergencyReviews(true)).length;
        if (opened > urgent && shown !== "emergencies") {
          // Before any other notice: someone went in without approver.
          message = t("notice.emergency", { count: opened });
        }
        urgent = opened;
      }
      message = (await pollPasswords()) ?? message;
      if (has("supervisor")) {
        const count = (await supervision.live("", true)).sessions.filter(
          (s) => s.waiting === true && !s.cut && s.user !== session?.username,
        ).length;
        if (count > unwatched && shown !== "live") {
          message = t("notice.unwatched", { count });
        }
        unwatched = count;
      }
      if (message !== null) {
        flash = { text: message };
      }
    } catch (e) {
      if (sessionEnded(e)) {
        await ended();
      }
      // Otherwise silent: the next action will say it.
    }
  }

  /** The passwords asked for: a notice when one can be seen, or when
   *  someone else asks. */
  async function pollPasswords(): Promise<string | null> {
    const own = await vault.mine(true);
    passwords = own.enabled;
    if (!own.enabled) {
      return null;
    }
    let message: string | null = null;
    const before = usable;
    const now = openOnes(own.checkouts).filter((c) => c.state === "approved");
    usable = new Set(now.map((c) => c.id));
    const fresh = before === null ? undefined : now.find((c) => !before.has(c.id));
    if (fresh !== undefined) {
      message = t("notice.password", { target: nameOf(fresh) });
      decisions += 1;
    }
    if (has("policy")) {
      const count = (await vault.toApprove(true)).checkouts.length;
      if (count > asked && shown !== "passwords") {
        message = t("notice.passwordAsked", { count });
      }
      asked = count;
    }
    return message;
  }

  /** Nothing of a closed session is kept for the next one: its remote
   *  sessions are closed with their views. */
  function forget() {
    known = null;
    waiting = 0;
    reviewing = 0;
    urgent = 0;
    passwords = false;
    asked = 0;
    usable = null;
    flash = null;
    draft = null;
    emergency = null;
    live = [];
    front = null;
    passage = null;
    nativeNotice.forget();
  }

  function askFor(resource: string, account: string, protocol: Protocol) {
    draft = { resource, account, protocol };
    window.location.hash = "#request";
  }

  function askEmergency(item: CatalogItem, access: CatalogAccess) {
    emergency = {
      resource: item.resource,
      account: item.account,
      protocol: access.protocol,
      name: nameOf(item),
      seconds: access.emergency_secs ?? 0,
      browser: access.browser,
      isolated: access.isolated === true,
    };
  }

  /** The emergency access is open: straight to it, or back home for a
   *  native client. */
  async function emergencyOpened(target: Urgent) {
    emergency = null;
    await home({ text: t("emergency.done", { name: target.name }) });
    if (target.browser) {
      await go(target, centre());
    }
  }

  async function navigate(next: View) {
    if (next !== "request") {
      draft = null;
    }
    if (open && inAdmin(next) && allowed(next)) {
      // Its title takes the focus below.
      await loadAdministration();
    }
    view = next;
    page = pageOfHash();
    await tick();
    window.scrollTo(0, 0);
    document.getElementById(`titre-${shown}`)?.focus();
  }
  function hashChanged() {
    invited = invitationOf(window.location.hash);
    if (open && front === null) {
      void navigate(viewOfHash());
    }
  }

  // The return of an identity provider: `?sso=ok` (a session may be open)
  // or `?sso_error=<code>`. The query is removed from the address at once.
  const SSO_CODE = /^[A-Z]{2,5}-E[0-9]{3}$/;
  function keepReturn(hash: string | null) {
    try {
      if (hash === null) {
        window.sessionStorage.removeItem("ostena.return");
      } else {
        window.sessionStorage.setItem("ostena.return", hash);
      }
    } catch {
      // Storage refused: back on the home page.
    }
  }
  function ssoReturn(): { back: boolean; code: string | null } {
    const query = new URLSearchParams(window.location.search);
    const code = query.get("sso_error");
    const back = query.get("sso") === "ok";
    if (code !== null || back) {
      // The view left for the provider (a re-authentication), if any.
      let hash = "";
      try {
        hash = window.sessionStorage.getItem("ostena.return") ?? "";
        window.sessionStorage.removeItem("ostena.return");
      } catch {
        hash = "";
      }
      window.history.replaceState(null, "", /^#[a-z]+$/.test(hash) || askedBy(hash) !== null ? `/${hash}` : "/");
    }
    return { back, code: code !== null && SSO_CODE.test(code) ? code : null };
  }

  onMount(async () => {
    const returned = ssoReturn();
    error = returned.code;
    view = viewOfHash();
    window.addEventListener("hashchange", hashChanged);
    document.addEventListener("visibilitychange", visible);
    watch = window.setInterval(() => {
      if (front === null) {
        void check().then(poll);
      }
    }, 30_000);
    // Shown on the login page; without it, the page still works.
    loadNotice()
      .then((n) => {
        notice = n;
      })
      .catch(() => {});
    try {
      const current = hinted() || returned.back || view === "federation" ? await currentSession() : null;
      if (current === null) {
        sources = await providers();
        if (view === "federation") {
          // Through an identity provider, the page is left and comes back.
          keepReturn(window.location.hash);
        }
      }
      session = current;
      hint(session !== null);
      void poll();
    } catch (e) {
      error = codeOf(e);
    } finally {
      ready = true;
    }
  });

  onDestroy(() => {
    window.removeEventListener("hashchange", hashChanged);
    document.removeEventListener("visibilitychange", visible);
    window.clearInterval(watch);
  });

  async function opened(next: SessionInfo) {
    if (session !== null && session.user !== next.user) {
      forget();
    }
    session = next;
    error = null;
    hint(true);
    keepReturn(null);
    if (open) {
      void poll();
      await navigate(viewOfHash());
    }
  }

  async function signOut() {
    error = null;
    try {
      const next = await logout();
      hint(false);
      if (next !== null) {
        // The provider ends its own session too.
        window.location.assign(next);
        return;
      }
      sources = await providers().catch(() => []);
      forget();
      session = null;
    } catch (e) {
      error = codeOf(e);
    }
  }

  /** Opens a destination: a web application in a tab of its own, under its
   *  own origin (ADR-0030); a terminal or a desktop through the passage. */
  async function go(target: Target, from: Point) {
    if (passage !== null && passage.failure === null) {
      return;
    }
    flash = null;
    if (inTab(target)) {
      await goWeb(target);
      return;
    }
    const same = live.find(
      (l) =>
        l.open &&
        l.target.resource === target.resource &&
        l.target.account === target.account &&
        l.target.protocol === target.protocol,
    );
    if (same !== undefined) {
      front = same.id;
      return;
    }
    const id = nextId;
    nextId += 1;
    passage = { id, target, from, failure: null };
    try {
      // The client first: the grant lasts one minute.
      await import("./client").then((m) => m.loadClient()).catch(() => {
        throw new ApiError("PORTAL-E002");
      });
      const desktop = target.protocol === "rdp" ? desktopSize() : null;
      const grant = await requestAccess(target.resource, target.account, target.protocol, desktop);
      if (target.protocol === "web" && grant.isolated !== true) {
        // Changed since the catalogue was read.
        throw new ApiError(UNREACHABLE);
      }
      if (passage?.id === id) {
        live.push({ id, target, grant, desktop, open: false });
      }
    } catch (e) {
      const code = failed(e);
      if (code !== null && passage?.id === id) {
        passage.failure = { code, reason: 0 };
      }
    }
  }

  async function goWeb(target: Target) {
    if (target.startUrl !== undefined) {
      if (target.startUrl.startsWith("https://")) {
        // The application asks Ostena who comes: nothing is granted here.
        openTab(target.startUrl, target.name, false);
      }
      return;
    }
    try {
      const { launch } = await requestAccess(target.resource, target.account, "web");
      if (launch === undefined || !launch.startsWith("https://")) {
        throw new ApiError(UNREACHABLE);
      }
      openTab(launch, target.name, true);
    } catch (e) {
      const code = failed(e);
      if (code !== null) {
        flash = { text: `${refusalMessage(code)} (${code})`, alert: true };
      }
    }
  }

  /** Another origin, no link back to the portal (noopener) and no
   *  referrer: the application cannot reach this window. */
  function openTab(href: string, name: string, once: boolean) {
    window.open(href, "_blank", "noopener,noreferrer");
    flash = {
      text: t("web.opened", { name }),
      link: { href, label: t("web.link"), once },
    };
  }

  function sessionOpened(id: number) {
    const l = live.find((x) => x.id === id);
    if (l === undefined) {
      return;
    }
    l.open = true;
    front = id;
    // The session is over the passage already: this one goes once hidden.
    window.setTimeout(() => {
      if (passage?.id === id) {
        passage = null;
      }
    }, 800);
  }

  function sessionClosed(id: number, ending: Ending, left: boolean) {
    const l = live.find((x) => x.id === id);
    if (l === undefined) {
      return;
    }
    if (!l.open) {
      drop(id);
      if (passage?.id === id) {
        passage.failure = ending;
      }
    } else if (left) {
      drop(id);
      void home({ text: t("session.quitDone", { name: l.target.name }), again: l.target });
    } else if (front !== id) {
      drop(id);
      flash = { text: `${l.target.name}. ${endingMessage(ending.reason)}`, again: l.target };
    }
    // The session of the portal may have ended with it (revocation).
    void check();
  }

  function drop(id: number) {
    live = live.filter((l) => l.id !== id);
    if (front === id) {
      front = null;
    }
  }

  /** Back to the home page, whatever the address was. */
  async function home(message: Flash | null = null) {
    front = null;
    flash = message;
    visits += 1;
    if (viewOfHash() !== "home") {
      window.history.replaceState(null, "", "/");
    }
    await navigate("home");
  }

  /** The user gives the opening up: its session, if any, is closed. */
  async function giveUp() {
    if (passage !== null) {
      drop(passage.id);
      passage = null;
    }
    await tick();
    document.getElementById(`titre-${shown}`)?.focus();
  }

  const centre = (): Point => ({ x: Math.round(window.innerWidth / 2), y: Math.round(window.innerHeight / 2) });
  const firstName = $derived(session?.display_name.split(/\s+/)[0] ?? "");
  const initials = $derived(
    (session?.display_name ?? "")
      .split(/\s+/)
      .slice(0, 2)
      .map((w) => w.charAt(0).toUpperCase())
      .join(""),
  );
</script>

<a class="skip" href="#contenu" onclick={(e) => {
  // Not a view of the portal: the address stays as it is.
  e.preventDefault();
  document.getElementById("contenu")?.focus();
}}>{t("app.skip")}</a>

{#if !ready}
  <p class="visually-hidden" role="status">{t("app.loading")}</p>
{:else if invited !== null}
  {#await import("./WelcomeView.svelte")}
    <p class="visually-hidden" role="status">{t("app.loading")}</p>
  {:then { default: WelcomeView }}
    {#key invited}
      <WelcomeView
        token={invited}
        current={session}
        onSession={(s) => {
          invited = null;
          void opened(s);
        }}
      />
    {/key}
  {:catch}
    <main id="contenu" tabindex="-1"><ErrorNote code="PORTAL-E009" /></main>
  {/await}
{:else if session === null || session.second_factor_pending}
  <Gate
    pending={session}
    {sources}
    {notice}
    reason={error}
    onSession={(s) => void opened(s)}
    onCancel={() => void signOut()}
  />
{:else}
  <div class="shell" inert={passage !== null || front !== null} hidden={front !== null && passage === null}>
    {#if inAdmin(shown)}
      <header class="admin-band">
        <Ring /><span class="admin-title">{t("title.admin")}</span>
        <nav aria-label={t("title.admin")}>
          {#each band as v (v)}
            <a href={`#${v}`} aria-current={bandOf(shown) === v ? "page" : undefined}
              >{t(v === "admin" ? "admin.resources" : (`title.${v}` as Key))}</a
            >
          {/each}
        </nav>
        <a class="leave" href="#home"><Icon name="back" />{t("admin.leave")}</a>
      </header>
    {:else}
      <header class="top">
        <a class="brand" href="#home" aria-label={t("app.home")}><Ring /><span class="name">ostena</span></a>
        <nav class="main-nav" aria-label={t("app.nav")}>
          {#each nav as v (v)}
            <a href={v === "admin" ? "#overview" : `#${v}`} aria-current={section === v ? "page" : undefined}>
              {t(`title.${v}` as Key)}{#if v === "approvals" && waiting > 0}
                <span class="badge">{waiting}<span class="visually-hidden">&nbsp;{t("nav.waiting")}</span></span>
              {:else if v === "reviews" && reviewing > 0}
                <span class="badge">{reviewing}<span class="visually-hidden">&nbsp;{t("nav.reviewing")}</span></span>
              {:else if v === "passwords" && asked > 0}
                <span class="badge">{asked}<span class="visually-hidden">&nbsp;{t("nav.waiting")}</span></span>
              {:else if v === "live" && unwatched > 0}
                <span class="badge">{unwatched}<span class="visually-hidden">&nbsp;{t("nav.unwatched")}</span></span>
              {:else if v === "emergencies" && urgent > 0}
                <span class="badge">{urgent}<span class="visually-hidden">&nbsp;{t("nav.reviewing")}</span></span>
              {/if}
            </a>
          {/each}
        </nav>
        <a class="round help" href="#help" aria-label={t("title.help")} aria-current={shown === "help" ? "page" : undefined}>
          <Icon name="help" />
        </a>
        <a class="avatar" href="#account">
          <span aria-hidden="true">{initials}</span>
          <span class="visually-hidden">{t("app.account", { name: session.display_name })}</span>
        </a>
      </header>
    {/if}
    <main id="contenu" class={`view-${shown}`} tabindex="-1">
      {#if flash}
        <div class={`flash ${flash.alert ? "bad" : ""}`} role={flash.alert ? "alert" : "status"}>
          <p>
            {flash.text}
            {#if flash.link}
              {t(flash.link.once ? "web.nothing" : "web.nothing.start")}
              <a href={flash.link.href} target="_blank" rel="noopener noreferrer">{flash.link.label}</a>
            {/if}
          </p>
          {#if flash.again}
            {@const again = flash.again}
            <button type="button" class="secondary" onclick={() => void go(again, centre())}>{t("session.again")}</button>
          {/if}
          <button type="button" class="round" aria-label={t("notice.dismiss")} onclick={() => (flash = null)}>
            <Icon name="close" />
          </button>
        </div>
      {/if}
      {#each waitingLive as l (l.id)}
        <button type="button" class="now" onclick={() => (front = l.id)}>
          <span class="now-text">
            <span class="recorded">{t("sessions.now")}</span>
            <span class="now-name">{l.target.name}</span>
          </span>
          <span class="tile-call">{t("session.again")}</span>
        </button>
      {/each}
      {#if shown === "home"}
        <HomeView
          {firstName}
          {visits}
          {nativeNotice}
          onOpen={(target, from) => void go(target, from)}
          onRequest={askFor}
          onEmergency={askEmergency}
          onFailure={failed}
        />
      {:else if shown === "requests"}
        <RequestsView {decisions} onFailure={failed} onChange={() => void poll()} />
      {:else if shown === "request"}
        {#key draft}
          <RequestForm
            {draft}
            onFailure={failed}
            onEmergency={askEmergency}
            onSent={() => {
              flash = { text: t("requests.sent") };
              void poll();
              window.location.hash = "#requests";
            }}
          />
        {/key}
      {:else if shown === "approvals"}
        <ApprovalsView {session} onFailure={failed} onChange={() => void poll()} />
      {:else if shown === "reviews"}
        <ReviewsView {session} onFailure={failed} onChange={() => void poll()} />
      {:else if shown === "emergencies"}
        <EmergenciesView {session} onFailure={failed} onChange={() => void poll()} />
      {:else if shown === "passwords"}
        <PasswordsView {session} {decisions} onFailure={failed} onChange={() => void poll()} />
      {:else if shown === "sessions"}
        <SessionsView onFailure={failed} />
      {:else if shown === "search"}
        <SearchView audit={has("audit")} me={session.username} onFailure={failed} />
      {:else if shown === "live"}
        <SupervisionView onFailure={failed} />
      {:else if shown === "audit"}
        {#key page}<SessionsView audit about={page} me={session.username} onFailure={failed} />{/key}
      {:else if shown === "help"}
        <HelpView onFailure={failed} />
      {:else if shown === "device"}
        <DeviceView onFailure={failed} />
      {:else if shown === "federation" && application !== null}
        {#key application}
          <FederationView
            asked={application}
            {session}
            onRequest={(resource) => askFor(resource, "", "web")}
            onFailure={failed}
          />
        {/key}
      {:else if shown === "account"}
        <AccountView {session} admin={has("admin")} audit={has("audit")} onSignOut={signOut} onFailure={failed} />
      {:else if Administration !== null}
        <Administration {shown} {page} {session} onSession={(s) => (session = s)} onFailure={failed} />
      {/if}
      {#if error}
        <ErrorNote code={error} />
      {/if}
    </main>
  </div>

  {#if emergency !== null}
    {@const target = emergency}
    <EmergencyDialog
      {target}
      {session}
      onOpened={() => void emergencyOpened(target)}
      onClose={() => (emergency = null)}
      onFailure={failed}
    />
  {/if}
  {#if passage !== null}
    {@const p = passage}
    <Passage
      target={p.target}
      from={p.from}
      failure={p.failure}
      onRetry={() => void go(p.target, p.from)}
      onRequest={() => {
        passage = null;
        askFor(p.target.resource, p.target.account, p.target.protocol);
      }}
      onLeave={() => void giveUp()}
    />
  {/if}
  {#each live as l (l.id)}
    <SessionView
      target={l.target}
      grant={l.grant}
      desktop={l.desktop}
      front={!l.open || front === l.id}
      onOpen={() => sessionOpened(l.id)}
      onEnd={(ending, left) => sessionClosed(l.id, ending, left)}
      onAside={() => void home()}
      onAgain={() => {
        const target = l.target;
        drop(l.id);
        void go(target, centre());
      }}
      onLeave={() => {
        drop(l.id);
        void home();
      }}
    />
  {/each}
{/if}
