<script lang="ts">
  import { onMount } from "svelte";
  import {
    ApiError,
    UNREACHABLE,
    currentSession,
    deviceDecide,
    deviceLookup,
    login,
    logout,
    providerStart,
    providers,
    requestAccess,
    secondFactor,
  } from "./api";
  import type { AccessGrant, DeviceInfo, Provider, SessionInfo } from "./api";
  import { refusalMessage } from "./messages";
  import TerminalView from "./TerminalView.svelte";

  let session = $state<SessionInfo | null>(null);
  let ready = $state(false);
  let busy = $state(false);
  let error = $state<string | null>(null);
  let username = $state("");
  let password = $state("");
  let totp = $state("");
  let factor = $state("");
  let sources = $state<Provider[]>([]);
  let clientVersion = $state<number | null>(null);
  // A session waiting for its second factor is not open yet.
  let open = $derived(session !== null && !session.second_factor_pending);
  let clientError = $state(false);
  // `ostena login --device`: the code typed, the workstation it names, and
  // the last decision taken.
  let deviceCode = $state("");
  let device = $state<DeviceInfo | null>(null);
  let decided = $state<"approved" | "denied" | null>(null);
  let resource = $state("");
  let account = $state("");
  let access = $state<AccessGrant | null>(null);
  let accessError = $state<string | null>(null);
  let screenReader = $state(false);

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

  async function openTerminal(event: SubmitEvent) {
    event.preventDefault();
    if (busy) {
      return;
    }
    busy = true;
    accessError = null;
    try {
      access = await requestAccess(resource.trim(), account.trim());
    } catch (e) {
      accessError = codeOf(e);
    } finally {
      busy = false;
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
      window.history.replaceState(null, "", "/");
    }
    return { back, code: code !== null && SSO_CODE.test(code) ? code : null };
  }

  onMount(async () => {
    const returned = ssoReturn();
    error = returned.code;
    try {
      screenReader = window.localStorage.getItem(READER) === "1";
    } catch {
      screenReader = false;
    }
    try {
      session = hinted() || returned.back ? await currentSession() : null;
      hint(session !== null);
      if (session === null) {
        sources = await providers();
      }
    } catch (e) {
      error = codeOf(e);
    } finally {
      ready = true;
    }
  });

  async function submitFactor(event: SubmitEvent) {
    event.preventDefault();
    if (busy) {
      return;
    }
    busy = true;
    error = null;
    try {
      session = await secondFactor(factor.trim());
    } catch (e) {
      error = codeOf(e);
    } finally {
      factor = "";
      busy = false;
    }
  }

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    if (busy) {
      return;
    }
    busy = true;
    error = null;
    try {
      session = await login(username.trim(), password, totp.trim());
      hint(true);
    } catch (e) {
      error = codeOf(e);
    } finally {
      // The factors never outlive the attempt.
      password = "";
      totp = "";
      busy = false;
    }
  }

  async function findDevice(event: SubmitEvent) {
    event.preventDefault();
    if (busy) {
      return;
    }
    busy = true;
    error = null;
    decided = null;
    try {
      device = await deviceLookup(deviceCode.trim());
    } catch (e) {
      device = null;
      error = codeOf(e);
    } finally {
      busy = false;
    }
  }

  async function decideDevice(approve: boolean) {
    if (busy || device === null) {
      return;
    }
    busy = true;
    error = null;
    try {
      await deviceDecide(device.user_code, approve);
      decided = approve ? "approved" : "denied";
      device = null;
      deviceCode = "";
    } catch (e) {
      error = codeOf(e);
    } finally {
      busy = false;
    }
  }

  function timeOf(seconds: number): string {
    return new Date(seconds * 1000).toLocaleTimeString("fr-FR");
  }

  async function signOut() {
    busy = true;
    error = null;
    try {
      const next = await logout();
      hint(false);
      session = null;
      access = null;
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
</script>

<a class="skip" href="#contenu">Aller au contenu</a>
<header class="banner">
  <svg class="symbol" viewBox="0 0 128 128" aria-hidden="true" focusable="false">
    <path class="arc" d="M83.08 90.53 A36 36 0 1 0 44.92 90.53" />
    <rect class="bar" x="59" y="70" width="10" height="38" rx="5" />
  </svg>
  <span class="name">ostena</span>
</header>

<main id="contenu" tabindex="-1">
  {#if !ready}
    <p class="status" role="status">Chargement…</p>
  {:else if session && session.second_factor_pending}
    <section class="card" aria-labelledby="titre-facteur">
      <h1 id="titre-facteur">Second facteur</h1>
      <p>
        Connecté par votre source d'identité en tant que <strong>{session.display_name}</strong>
        (<span class="mono">{session.username}</span>).
      </p>
      <form onsubmit={submitFactor}>
        <div class="field">
          <label for="factor">Code à usage unique</label>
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
          <p id="facteur-aide" class="hint">Six chiffres, affichés par votre application d'authentification.</p>
        </div>
        {#if error}
          <p id="erreur" class="error" role="alert">
            {refusalMessage(error)} <span class="code">({error})</span>
          </p>
        {/if}
        <button type="submit" disabled={busy}>Valider</button>
        <button type="button" class="secondary" onclick={signOut} disabled={busy}>Annuler</button>
      </form>
    </section>
  {:else if open && access}
    <TerminalView
      {access}
      {screenReader}
      onLeave={() => {
        access = null;
      }}
    />
  {:else if session}
    <section class="card" aria-labelledby="titre-session">
      <h1 id="titre-session">Connecté</h1>
      <p>
        Vous êtes connecté en tant que <strong>{session.display_name}</strong>
        (<span class="mono">{session.username}</span>).
      </p>
      <p class="status" role="status">
        {#if clientVersion !== null}
          Client de session prêt (protocole ostena-frame v{clientVersion}).
        {:else if clientError}
          Client de session indisponible. <span class="code">(PORTAL-E002)</span>
        {:else}
          Chargement du client de session…
        {/if}
      </p>
      <button type="button" onclick={signOut} disabled={busy}>Se déconnecter</button>
    </section>
    <section class="card" aria-labelledby="titre-terminal-ssh">
      <h2 id="titre-terminal-ssh">Terminal SSH</h2>
      <form onsubmit={openTerminal}>
        <div class="field">
          <label for="resource">Ressource</label>
          <input
            id="resource"
            name="resource"
            autocapitalize="none"
            spellcheck="false"
            required
            maxlength="63"
            pattern="[a-z0-9][a-z0-9.\-]*"
            bind:value={resource}
            aria-describedby={accessError ? "erreur-acces" : undefined}
          />
        </div>
        <div class="field">
          <label for="account">Compte</label>
          <input
            id="account"
            name="account"
            autocapitalize="none"
            spellcheck="false"
            required
            maxlength="64"
            bind:value={account}
            aria-describedby={accessError ? "erreur-acces" : undefined}
          />
        </div>
        <div class="field check">
          <input
            id="screen-reader"
            type="checkbox"
            checked={screenReader}
            onchange={(e) => setReader(e.currentTarget.checked)}
          />
          <label for="screen-reader">Mode lecteur d'écran du terminal</label>
        </div>
        {#if accessError}
          <p id="erreur-acces" class="error" role="alert">
            {refusalMessage(accessError)} <span class="code">({accessError})</span>
          </p>
        {/if}
        <button type="submit" disabled={busy || clientVersion === null}>Ouvrir le terminal</button>
      </form>
    </section>
    <section class="card" aria-labelledby="titre-poste">
      <h2 id="titre-poste">Autoriser un poste</h2>
      <p class="hint">
        Pour <span class="mono">ostena login --device</span> : saisissez le code affiché par le
        terminal.
      </p>
      {#if device === null}
        <form onsubmit={findDevice}>
          <div class="field">
            <label for="device-code">Code du poste</label>
            <input
              id="device-code"
              name="device-code"
              autocomplete="off"
              autocapitalize="characters"
              spellcheck="false"
              required
              maxlength="16"
              placeholder="BCDF-GHJK"
              bind:value={deviceCode}
            />
          </div>
          <button type="submit" class="secondary" disabled={busy}>Vérifier</button>
        </form>
        {#if decided === "approved"}
          <p class="status" role="status">Poste autorisé : le terminal ouvre la session.</p>
        {:else if decided === "denied"}
          <p class="status" role="status">Poste refusé.</p>
        {/if}
      {:else}
        <dl class="device">
          <dt>Code</dt>
          <dd class="mono">{device.user_code}</dd>
          <dt>Adresse du poste</dt>
          <dd class="mono">{device.client_addr}</dd>
          <dt>Empreinte de la clé</dt>
          <dd class="mono">{device.key_fingerprint}</dd>
          <dt>Demandé à</dt>
          <dd>{timeOf(device.requested_at)} (expire à {timeOf(device.expires_at)})</dd>
        </dl>
        <p>
          Approuvez seulement si l'empreinte est celle qu'affiche <em>votre</em> terminal : le poste
          ouvrira une session en votre nom.
        </p>
        <button type="button" onclick={() => decideDevice(true)} disabled={busy}>Approuver</button>
        <button type="button" class="secondary" onclick={() => decideDevice(false)} disabled={busy}>
          Refuser
        </button>
      {/if}
    </section>
  {:else}
    <section class="card" aria-labelledby="titre-connexion">
      <h1 id="titre-connexion">Connexion au bastion</h1>
      <form onsubmit={submit} novalidate={false}>
        <div class="field">
          <label for="username">Identifiant</label>
          <input
            id="username"
            name="username"
            autocomplete="username"
            autocapitalize="none"
            spellcheck="false"
            required
            maxlength="64"
            bind:value={username}
            aria-describedby={error ? "erreur" : undefined}
          />
        </div>
        <div class="field">
          <label for="password">Mot de passe</label>
          <input
            id="password"
            name="password"
            type="password"
            autocomplete="current-password"
            required
            maxlength="1024"
            bind:value={password}
            aria-describedby={error ? "erreur" : undefined}
          />
        </div>
        <div class="field">
          <label for="totp">Code à usage unique</label>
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
          <p id="totp-aide" class="hint">Six chiffres, affichés par votre application d'authentification.</p>
        </div>
        {#if error}
          <p id="erreur" class="error" role="alert">
            {refusalMessage(error)} <span class="code">({error})</span>
          </p>
        {/if}
        <button type="submit" disabled={busy}>Se connecter</button>
      </form>
      {#if sources.length > 0}
        <div class="providers" role="group" aria-label="Sources d'identité">
          <p class="hint">Ou connectez-vous avec :</p>
          {#each sources as provider (provider.source)}
            <a class="button secondary" href={providerStart(provider)}>{provider.label}</a>
          {/each}
        </div>
      {/if}
    </section>
  {/if}
  {#if ready && open && error}
    <p class="error" role="alert">
      {refusalMessage(error)} <span class="code">({error})</span>
    </p>
  {/if}
</main>
