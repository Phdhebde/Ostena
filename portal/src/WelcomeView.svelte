<script lang="ts">
  // What the person invited sees (ADR-0052): a password to choose, an
  // application to pair, and in. The link is in the fragment of the address,
  // which the browser sends to nobody.
  import { onMount } from "svelte";
  import { ApiError, UNREACHABLE, acceptInvitation, invitation } from "./api";
  import type { InvitationView, SessionInfo } from "./api";
  import ErrorNote from "./ErrorNote.svelte";
  import Ring from "./Ring.svelte";
  import { t } from "./i18n.svelte";
  import { spaced } from "./people";
  import { pathOf, qr } from "./qr";

  interface Props {
    /** The token of the link; empty if the address was cut. */
    token: string;
    /** Someone is signed in on this browser: the link signs them out. */
    current: SessionInfo | null;
    onSession: (session: SessionInfo) => void;
  }
  let { token, current, onSession }: Props = $props();

  const EXPIRED = "PPL-E001";
  let invited = $state.raw<InvitationView | null>(null);
  let error = $state<string | null>(null);
  let password = $state("");
  let code = $state("");
  let busy = $state(false);
  let title: HTMLElement;
  let modules = $derived(invited === null ? null : qr(invited.totp_uri));
  let dead = $derived(error === EXPIRED);
  let firstName = $derived(invited?.display_name.split(/\s+/)[0] ?? "");

  const codeOf = (e: unknown) => (e instanceof ApiError ? e.code : UNREACHABLE);

  onMount(async () => {
    if (token === "") {
      error = EXPIRED;
    } else {
      try {
        invited = await invitation(token);
      } catch (e) {
        error = codeOf(e);
      }
    }
    title.focus();
  });

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    if (busy) {
      return;
    }
    busy = true;
    error = null;
    try {
      const session = await acceptInvitation(token, password, code.trim());
      password = "";
      // The link is spent: out of the address and of the history.
      window.history.replaceState(null, "", "/");
      onSession(session);
    } catch (e) {
      error = codeOf(e);
    } finally {
      code = "";
      busy = false;
    }
  }
</script>

<main id="contenu" class="welcome" tabindex="-1">
  <header class="brand"><Ring /><span class="name">ostena</span></header>
  <h1 id="titre-bienvenue" tabindex="-1" bind:this={title}>
    {dead ? t("welcome.dead") : invited === null ? t("welcome.title") : t("welcome.hello", { name: firstName })}
  </h1>
  {#if dead}
    <p class="lead">{t("welcome.deadWhy")}</p>
    <ErrorNote code={EXPIRED} />
    <p><a class="button secondary" href="/">{t("welcome.toLogin")}</a></p>
  {:else if invited === null}
    {#if error}<ErrorNote code={error} />{:else}<p class="muted">{t("app.loading")}</p>{/if}
  {:else}
    {@const min = invited.min_password}
    <p class="lead">{t("welcome.intro")}</p>
    {#if current !== null}<p class="card soft">{t("welcome.other", { name: current.display_name })}</p>{/if}
    <form onsubmit={submit}>
      <div class="field">
        <label for="welcome-login">{t("welcome.login")}</label>
        <input id="welcome-login" class="mono" name="username" autocomplete="username" readonly value={invited.name} />
      </div>
      <h2><span class="step" aria-hidden="true">1</span>{t("welcome.password")}</h2>
      <div class="field">
        <label for="welcome-password">{t("login.password")}</label>
        <input
          id="welcome-password"
          type="password"
          autocomplete="new-password"
          required
          minlength={min}
          maxlength="1024"
          bind:value={password}
          aria-invalid={error === "PPL-E003" ? "true" : undefined}
          aria-describedby="welcome-password-aide"
        />
        <p id="welcome-password-aide" class="hint">{t("welcome.passwordHint", { min })}</p>
      </div>
      <h2><span class="step" aria-hidden="true">2</span>{t("welcome.phone")}</h2>
      <div class="pairing">
        {#if modules !== null}
          <svg
            class="qr"
            role="img"
            aria-label={t("welcome.qr")}
            viewBox={`-4 -4 ${modules.length + 8} ${modules.length + 8}`}
            shape-rendering="crispEdges"><path d={pathOf(modules)} /></svg
          >
        {/if}
        <div class="stack">
          <p>{t("welcome.scan")}</p>
          <p><a href={invited.totp_uri}>{t("welcome.samePhone")}</a></p>
          <details>
            <summary>{t("welcome.typeKey")}</summary>
            <p class="mono" translate="no">{spaced(invited.totp_secret)}</p>
          </details>
        </div>
      </div>
      <div class="field">
        <label for="welcome-totp">{t("login.totp")}</label>
        <input
          id="welcome-totp"
          class="digits"
          autocomplete="one-time-code"
          inputmode="numeric"
          pattern="[0-9]{'{'}6{'}'}"
          title={t("login.totpHint")}
          required
          maxlength="6"
          bind:value={code}
          aria-invalid={error === "PPL-E002" ? "true" : undefined}
          aria-describedby="welcome-totp-aide"
        />
        <p id="welcome-totp-aide" class="hint">{t("login.totpHint")}</p>
      </div>
      {#if error}<ErrorNote code={error} />{/if}
      <button type="submit" class="wide" disabled={busy}>{t("login.submit")}</button>
    </form>
  {/if}
</main>
