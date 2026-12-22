<script lang="ts">
  import { onDestroy, onMount, tick } from "svelte";
  import {
    ApiError,
    UNREACHABLE,
    accessRequests,
    approvals,
    currentSession,
    keyProof,
    login,
    logout,
    notice as loadNotice,
    providerStart,
    providers,
    secondFactor,
    sessionEnded,
  } from "./api";
  import type { AccessGrant, Desktop, Notice, Protocol, Provider, RequestState, SecondProof, SessionInfo } from "./api";
  import { LANGS, lang, refusalMessage, setLang, t } from "./i18n.svelte";
  import type { Key, Lang } from "./i18n.svelte";
  import { setTheme, theme } from "./prefs.svelte";
  import type { Theme } from "./prefs.svelte";
  import CatalogView from "./CatalogView.svelte";
  import DeviceView from "./DeviceView.svelte";
  import SessionsView from "./SessionsView.svelte";
  import AdminView from "./AdminView.svelte";
  import ApprovalsView from "./ApprovalsView.svelte";
  import RequestsView from "./RequestsView.svelte";
  import KeysView from "./KeysView.svelte";
  import RdpView from "./RdpView.svelte";
  import VncView from "./VncView.svelte";
  import { supported as keysSupported } from "./webauthn";
  import TerminalView from "./TerminalView.svelte";

  type View = "catalog" | "requests" | "approvals" | "sessions" | "audit" | "device" | "keys" | "admin";
  const VIEWS: readonly View[] = ["catalog", "requests", "approvals", "sessions", "audit", "device", "keys", "admin"];

  let session = $state<SessionInfo | null>(null);
  let ready = $state(false);
  let busy = $state(false);
  let error = $state<string | null>(null);
  let username = $state("");
  let password = $state("");
  let totp = $state("");
  let factor = $state("");
  // A security key in place of the code, where the browser has WebAuthn.
  const keys = keysSupported();
  let passwordField = $state<HTMLInputElement | null>(null);
  let usernameField = $state<HTMLInputElement | null>(null);
  let sources = $state<Provider[]>([]);
  // The information notice of the login page, loaded once (`[core.notice]`).
  let notice = $state<Notice | null>(null);
  let noticeText = $derived(notice === null ? null : lang() === "fr" ? notice.fr : notice.en);
  let clientVersion = $state<number | null>(null);
  // A session waiting for its second factor is not open yet.
  let open = $derived(session !== null && !session.second_factor_pending);
  let clientError = $state(false);
  let access = $state<AccessGrant | null>(null);
  /** The desktop of an RDP access, null for a terminal. */
  let desktop = $state<Desktop | null>(null);
  let screenReader = $state(false);
  let isAdmin = $derived(session?.roles.includes("admin") ?? false);
  // The views of the session: the administration for the role admin only
  // (the core refuses it anyway, WEB-E004).
  // The approvals for the role policy only (APR-E011 otherwise).
  let isPolicy = $derived(session?.roles.includes("policy") ?? false);
  // The sessions of every user for the role audit only (WEB-E004 otherwise).
  let isAudit = $derived(session?.roles.includes("audit") ?? false);
  let views = $derived(
    VIEWS.filter(
      (v) => (v !== "admin" || isAdmin) && (v !== "approvals" || isPolicy) && (v !== "audit" || isAudit),
    ),
  );
  /** The account asked for from the catalogue, for the request form. */
  let draft = $state<{ resource: string; account: string; protocol: Protocol } | null>(null);
  // The notifications (ADR-0031, § 8): light polling, every 30 s, of the
  // requests of the user and of the pending approvals.
  let waiting = $state(0);
  let flash = $state<string | null>(null);
  let known: Map<string, RequestState> | null = null;
  let view = $state<View>(viewOfHash());
  let shown = $derived<View>(views.includes(view) ? view : "catalog");
  let watch: number | undefined;

  // The WebAssembly client, loaded once a session is open.
  $effect(() => {
    if (open && clientVersion === null && !clientError) {
      import("./client")
        .then((m) => m.loadClient())
        .then((v) => {
          clientVersion = v;
        })
        .catch(() => {
          clientError = true;
        });
    }
  });

  function codeOf(e: unknown): string {
    return e instanceof ApiError ? e.code : UNREACHABLE;
  }

  function viewOfHash(): View {
    const wanted = window.location.hash.replace(/^#/, "");
    return (VIEWS as readonly string[]).includes(wanted) ? (wanted as View) : "catalog";
  }

  // A hint that a session may be open (never the session itself, which is
  // an HttpOnly cookie): without it, a first visit does not ask the core and
  // gets no 401. The logout clears it (Clear-Site-Data clears it too).
  const HINT = "ostena.session";
  function hint(open: boolean) {
    try {
      if (open) {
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

  // The screen reader mode of the terminal: a local preference.
  const READER = "ostena.screen-reader";
  function setReader(on: boolean) {
    screenReader = on;
    try {
      window.localStorage.setItem(READER, on ? "1" : "0");
    } catch {
      // Storage refused: the choice holds for this page only.
    }
  }

  /** The session of the portal ended (expired, revoked): back to the login
   *  page, which says why. */
  async function ended() {
    hint(false);
    session = null;
    access = null;
    forget();
    error = "WEB-E001";
    sources = await providers().catch(() => []);
    await tick();
    document.getElementById("username")?.focus();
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
    if (!open || access !== null) {
      return;
    }
    try {
      if ((await currentSession()) === null) {
        await ended();
      }
    } catch {
      // Unreachable: the next action will say it.
    }
  }
  function visible() {
    if (document.visibilityState === "visible") {
      void check();
    }
  }

  /** The requests of the user and the approvals: a notice when a request
   *  of the user was decided, or when more requests wait for a decision.
   *  Background calls: not an activity of the session. */
  async function poll() {
    if (!open || access !== null) {
      return;
    }
    try {
      const mine = await accessRequests(true);
      const previous = known;
      known = new Map(mine.map((r) => [r.id, r.state]));
      const decided = previous === null ? [] : mine.filter((r) => previous.get(r.id) === "pending" && r.state !== "pending");
      let message: string | null = null;
      const r = decided[0];
      if (r !== undefined) {
        message = t(`notice.${r.state}` as Key, { target: `${r.account}@${r.resource}` });
      }
      if (isPolicy) {
        const count = (await approvals(true)).length;
        if (count > waiting && previous !== null && message === null) {
          message = t("notice.waiting", { count });
        }
        waiting = count;
      }
      if (message !== null) {
        flash = message;
      }
    } catch (e) {
      if (sessionEnded(e)) {
        await ended();
      }
      // Otherwise silent: the next action will say it.
    }
  }

  /** Nothing of a closed session is kept for the next one. */
  function forget() {
    known = null;
    waiting = 0;
    flash = null;
    draft = null;
  }

  function requestFromCatalog(resource: string, account: string, protocol: Protocol) {
    draft = { resource, account, protocol };
    window.location.hash = "#requests";
  }

  async function navigate(next: View) {
    view = next;
    await tick();
    document.getElementById(`titre-${shown}`)?.focus();
  }
  function hashChanged() {
    if (open && access === null) {
      void navigate(viewOfHash());
    }
  }

  // The return of an identity provider: `?sso=ok` (a session may be open)
  // or `?sso_error=<code>`. The query is removed from the address at once.
  const SSO_CODE = /^[A-Z]{2,5}-E[0-9]{3}$/;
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
      window.history.replaceState(null, "", /^#[a-z]+$/.test(hash) ? `/${hash}` : "/");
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
      void check().then(poll);
    }, 30_000);
    // Shown on the login page; without it, the page still works.
    loadNotice()
      .then((n) => {
        notice = n;
      })
      .catch(() => {});
    try {
      screenReader = window.localStorage.getItem(READER) === "1";
    } catch {
      screenReader = false;
    }
    try {
      session = hinted() || returned.back ? await currentSession() : null;
      hint(session !== null);
      void poll();
      if (session === null) {
        sources = await providers();
      }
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

  async function submitFactor(event: SubmitEvent) {
    event.preventDefault();
    const code = factor.trim();
    await lift(async () => ({ totp: code }));
  }

  async function lift(proof: () => Promise<SecondProof>) {
    if (busy) {
      return;
    }
    busy = true;
    error = null;
    try {
      session = await secondFactor(await proof());
      void poll();
    } catch (e) {
      error = codeOf(e);
    } finally {
      factor = "";
      busy = false;
    }
  }

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    const code = totp.trim();
    await signIn(async () => ({ totp: code }));
  }

  /** The password and a security key: the code is not needed. */
  async function signInWithKey() {
    if (!(usernameField?.reportValidity() ?? false) || !(passwordField?.reportValidity() ?? false)) {
      return;
    }
    await signIn(keyProof);
  }

  async function signIn(second: () => Promise<SecondProof>) {
    if (busy) {
      return;
    }
    busy = true;
    error = null;
    try {
      session = await login(username.trim(), password, await second());
      hint(true);
      view = viewOfHash();
      void poll();
    } catch (e) {
      error = codeOf(e);
    } finally {
      // The factors never outlive the attempt.
      password = "";
      totp = "";
      busy = false;
    }
  }

  async function signOut() {
    busy = true;
    error = null;
    try {
      const next = await logout();
      hint(false);
      session = null;
      access = null;
      forget();
      if (next !== null) {
        // The provider ends its own session too.
        window.location.assign(next);
        return;
      }
      sources = await providers().catch(() => []);
    } catch (e) {
      error = codeOf(e);
    } finally {
      busy = false;
    }
  }

  async function leaveTerminal() {
    access = null;
    // The session may have ended with the terminal (revocation).
    await check();
    if (open) {
      await navigate(view);
    }
  }
</script>

<a class="skip" href="#contenu">{t("app.skip")}</a>
<header class="banner">
  <div class="brand">
    <svg class="symbol" viewBox="0 0 128 128" aria-hidden="true" focusable="false">
      <path class="arc" d="M83.08 90.53 A36 36 0 1 0 44.92 90.53" />
      <rect class="bar" x="59" y="70" width="10" height="38" rx="5" />
    </svg>
    <span class="name">ostena</span>
  </div>
  {#if ready && open && session && access === null}
    <nav aria-label={t("app.nav")}>
      <ul>
        {#each views as v (v)}
          <li>
            <a href={`#${v}`} aria-current={shown === v ? "page" : undefined}>
              {t(`nav.${v}`)}{#if v === "approvals" && waiting > 0}
                <span class="badge">{t("nav.waiting", { count: waiting })}</span>
              {/if}
            </a>
          </li>
        {/each}
      </ul>
    </nav>
  {/if}
  <div class="tools">
    <div class="prefs" role="group" aria-label={t("app.preferences")}>
      <label>
        <span>{t("app.language")}</span>
        <select value={lang()} onchange={(e) => setLang(e.currentTarget.value as Lang)}>
          {#each LANGS as l (l)}
            <option value={l} lang={l}>{l === "fr" ? "Français" : "English"}</option>
          {/each}
        </select>
      </label>
      <label>
        <span>{t("app.theme")}</span>
        <select value={theme()} onchange={(e) => setTheme(e.currentTarget.value as Theme)}>
          <option value="system">{t("app.theme.system")}</option>
          <option value="light">{t("app.theme.light")}</option>
          <option value="dark">{t("app.theme.dark")}</option>
        </select>
      </label>
    </div>
    {#if ready && open && session}
      <p class="who">
        {t("app.signedInAs", { name: session.display_name, username: session.username })}
      </p>
      <button type="button" class="secondary small" onclick={signOut} disabled={busy}>
        {t("app.signOut")}
      </button>
    {/if}
  </div>
</header>

<main id="contenu" tabindex="-1">
  {#if !ready}
    <p class="status" role="status">{t("app.loading")}</p>
  {:else if session && session.second_factor_pending}
    <section class="card" aria-labelledby="titre-facteur">
      <h1 id="titre-facteur">{t("factor.title")}</h1>
      <p>{t("factor.intro", { name: session.display_name, username: session.username })}</p>
      <form onsubmit={submitFactor}>
        <div class="field">
          <label for="factor">{t("login.totp")}</label>
          <input
            id="factor"
            name="factor"
            autocomplete="one-time-code"
            inputmode="numeric"
            pattern="[0-9]{'{'}6{'}'}"
            required
            maxlength="6"
            bind:value={factor}
            aria-describedby={error ? "erreur facteur-aide" : "facteur-aide"}
          />
          <p id="facteur-aide" class="hint">{t("login.totpHint")}</p>
        </div>
        {#if error}
          <p id="erreur" class="error" role="alert">
            {refusalMessage(error)} <span class="code">({error})</span>
          </p>
        {/if}
        <button type="submit" disabled={busy}>{t("factor.submit")}</button>
        {#if keys}
          <button type="button" class="secondary" onclick={() => lift(keyProof)} disabled={busy}>
            {t("factor.key")}
          </button>
        {/if}
        <button type="button" class="secondary" onclick={signOut} disabled={busy}>
          {t("factor.cancel")}
        </button>
      </form>
    </section>
  {:else if open && access && access.protocol === "vnc"}
    <VncView {access} onLeave={leaveTerminal} />
  {:else if open && access && desktop}
    <RdpView {access} {desktop} onLeave={leaveTerminal} />
  {:else if open && access}
    <TerminalView {access} {screenReader} onLeave={leaveTerminal} />
  {:else if open && session}
    {#if flash}
      <div class="flash" role="status">
        <p>{flash}</p>
        <button type="button" class="secondary small" onclick={() => (flash = null)}>{t("notice.dismiss")}</button>
      </div>
    {/if}
    {#if shown === "catalog"}
      <CatalogView
        {clientVersion}
        {clientError}
        {screenReader}
        {setReader}
        onOpen={(grant, size) => {
          access = grant;
          desktop = size;
        }}
        onFailure={failed}
        onRequest={requestFromCatalog}
      />
    {:else if shown === "requests"}
      {#key draft}
        <RequestsView {draft} onFailure={failed} onChange={() => void poll()} />
      {/key}
    {:else if shown === "approvals"}
      <ApprovalsView {session} onFailure={failed} onChange={() => void poll()} />
    {:else if shown === "sessions"}
      <SessionsView {screenReader} onFailure={failed} />
    {:else if shown === "audit"}
      <SessionsView audit me={session.username} {screenReader} onFailure={failed} />
    {:else if shown === "device"}
      <DeviceView onFailure={failed} />
    {:else if shown === "keys"}
      <KeysView {session} onFailure={failed} />
    {:else}
      <AdminView {session} onFailure={failed} />
    {/if}
  {:else}
    <section class="card" aria-labelledby="titre-connexion">
      <h1 id="titre-connexion">{t("login.title")}</h1>
      <form onsubmit={submit} novalidate={false}>
        <div class="field">
          <label for="username">{t("login.username")}</label>
          <input
            id="username"
            name="username"
            autocomplete="username"
            autocapitalize="none"
            spellcheck="false"
            required
            maxlength="64"
            bind:this={usernameField}
            bind:value={username}
            aria-describedby={error ? "erreur" : undefined}
          />
        </div>
        <div class="field">
          <label for="password">{t("login.password")}</label>
          <input
            id="password"
            name="password"
            type="password"
            autocomplete="current-password"
            required
            maxlength="1024"
            bind:this={passwordField}
            bind:value={password}
            aria-describedby={error ? "erreur" : undefined}
          />
        </div>
        <div class="field">
          <label for="totp">{t("login.totp")}</label>
          <input
            id="totp"
            name="totp"
            autocomplete="one-time-code"
            inputmode="numeric"
            pattern="[0-9]{'{'}6{'}'}"
            required
            maxlength="6"
            bind:value={totp}
            aria-describedby={error ? "erreur totp-aide" : "totp-aide"}
          />
          <p id="totp-aide" class="hint">{t("login.totpHint")}</p>
        </div>
        {#if error}
          <p id="erreur" class="error" role="alert">
            {refusalMessage(error)} <span class="code">({error})</span>
          </p>
        {/if}
        <button type="submit" disabled={busy}>{t("login.submit")}</button>
        {#if keys}
          <button type="button" class="secondary" onclick={signInWithKey} disabled={busy}>
            {t("login.key")}
          </button>
        {/if}
      </form>
      {#if sources.length > 0}
        <div class="providers" role="group" aria-label={t("login.providers")}>
          <p class="hint">{t("login.providersHint")}</p>
          {#each sources as provider (provider.source)}
            <a class="button secondary" href={providerStart(provider)}>{provider.label}</a>
          {/each}
        </div>
      {/if}
    </section>
    {#if noticeText}
      <section class="card notice" aria-labelledby="titre-mention">
        <h2 id="titre-mention">{t("login.notice")}</h2>
        <p class="notice-text">{noticeText}</p>
      </section>
    {/if}
  {/if}
  {#if ready && open && error}
    <p class="error" role="alert">
      {refusalMessage(error)} <span class="code">({error})</span>
    </p>
  {/if}
</main>
