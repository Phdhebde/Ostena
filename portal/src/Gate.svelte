<script lang="ts">
  // The way in (ADR-0020, ADR-0021): the identity sources first when there
  // are some, or the password and the code in one form; then the second
  // factor of a session opened by a source. The factors never outlive the
  // attempt.
  import { onMount, tick } from "svelte";
  import { ApiError, UNREACHABLE, keyProof, login, providerStart, secondFactor } from "./api";
  import type { Notice, Provider, SecondProof, SessionInfo } from "./api";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import Ring from "./Ring.svelte";
  import { LANGS, lang, setLang, t } from "./i18n.svelte";
  import type { Lang } from "./i18n.svelte";
  import { setTheme, theme } from "./prefs.svelte";
  import type { Theme } from "./prefs.svelte";
  import { supported } from "./webauthn";

  interface Props {
    /** A session waiting for its second factor, or null. */
    pending: SessionInfo | null;
    sources: Provider[];
    notice: Notice | null;
    /** Why the user is here: an expired session, a refused source. */
    reason: string | null;
    onSession: (session: SessionInfo) => void;
    onCancel: () => void;
  }
  let { pending, sources, notice, reason, onSession, onCancel }: Props = $props();

  const keys = supported();
  let username = $state("");
  let password = $state("");
  let code = $state("");
  let busy = $state(false);
  let refused = $state<string | null>(null);
  let byPassword = $state(false);
  let usernameField = $state<HTMLInputElement | null>(null);
  let passwordField = $state<HTMLInputElement | null>(null);
  let error = $derived(refused ?? reason);
  let form = $derived(sources.length === 0 || byPassword);
  let noticeText = $derived(notice === null ? null : lang() === "fr" ? notice.fr : notice.en);

  onMount(() => {
    // Sent back here by the end of the session: ready to sign in again.
    if (reason === "WEB-E001") {
      (usernameField ?? document.getElementById("titre-connexion"))?.focus();
    }
  });

  async function attempt(action: () => Promise<SessionInfo>) {
    if (busy) {
      return;
    }
    busy = true;
    refused = null;
    try {
      onSession(await action());
    } catch (e) {
      refused = e instanceof ApiError ? e.code : UNREACHABLE;
    } finally {
      password = "";
      code = "";
      busy = false;
    }
  }

  function enter(proof: () => Promise<SecondProof>) {
    return attempt(async () =>
      pending === null ? login(username.trim(), password, await proof()) : secondFactor(await proof()),
    );
  }

  function submit(event: SubmitEvent) {
    event.preventDefault();
    const totp = code.trim();
    void enter(async () => ({ totp }));
  }

  /** A security key in place of the code. */
  function withKey() {
    if (pending === null && !(usernameField?.reportValidity() && passwordField?.reportValidity())) {
      return;
    }
    void enter(keyProof);
  }

  async function choosePassword() {
    byPassword = true;
    await tick();
    usernameField?.focus();
  }
</script>

<div class="gate">
  <Ring kind="halo" />
  <header class="brand"><Ring /><span class="name">ostena</span></header>
  <main id="contenu" tabindex="-1">
    <h1 id="titre-connexion" tabindex="-1">
      {t(pending !== null ? "factor.title" : refused === "AUTH-E001" ? "login.almost" : "login.title")}
    </h1>
    {#if pending !== null}
      <p class="lead">{t("factor.intro", { name: pending.display_name, username: pending.username })}</p>
    {/if}
    {#if error}<ErrorNote code={error} id="erreur" />{/if}
    {#if pending !== null || form}
      <form onsubmit={submit}>
        {#if pending === null}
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
        {/if}
        <div class="field">
          <label for="totp">{t("login.totp")}</label>
          <input
            id="totp"
            name="totp"
            class="digits"
            autocomplete="one-time-code"
            inputmode="numeric"
            pattern="[0-9]{'{'}6{'}'}"
            title={t("login.totpHint")}
            required
            maxlength="6"
            bind:value={code}
            aria-describedby={error ? "erreur totp-aide" : "totp-aide"}
          />
          <p id="totp-aide" class="hint">{t("login.totpHint")}</p>
        </div>
        <button type="submit" class="white wide" disabled={busy}>{t("login.submit")}</button>
      </form>
      <div class="actions centred">
        {#if keys}
          <button type="button" class="link" onclick={withKey} disabled={busy}><Icon name="key" />{t("login.key")}</button>
        {/if}
        {#if pending !== null}
          <button type="button" class="link" onclick={onCancel} disabled={busy}>{t("factor.cancel")}</button>
        {:else if sources.length > 0}
          <button type="button" class="link" onclick={() => (byPassword = false)}>{t("login.other")}</button>
        {/if}
      </div>
    {:else}
      <div class="sources" role="group" aria-label={t("login.providers")}>
        {#each sources as provider, i (provider.source)}
          <a class={`button wide ${i === 0 ? "white" : "ghost"}`} href={providerStart(provider)}>
            {t("login.with", { name: provider.label })}
          </a>
        {/each}
        <button type="button" class="link" onclick={choosePassword}>{t("login.byPassword")}</button>
      </div>
    {/if}
  </main>
  <footer>
    {#if noticeText && pending === null}
      <section aria-labelledby="titre-mention">
        <h2 id="titre-mention">{t("login.notice")}</h2>
        <p class="notice-text">{noticeText}</p>
      </section>
    {/if}
    <div class="prefs" role="group" aria-label={t("app.preferences")}>
      <label>
        <span class="visually-hidden">{t("app.language")}</span>
        <select value={lang()} onchange={(e) => setLang(e.currentTarget.value as Lang)}>
          {#each LANGS as l (l)}
            <option value={l} lang={l}>{l === "fr" ? "Français" : "English"}</option>
          {/each}
        </select>
      </label>
      <label>
        <span class="visually-hidden">{t("app.theme")}</span>
        <select value={theme()} onchange={(e) => setTheme(e.currentTarget.value as Theme)}>
          <option value="system">{t("app.theme.system")}</option>
          <option value="light">{t("app.theme.light")}</option>
          <option value="dark">{t("app.theme.dark")}</option>
        </select>
      </label>
    </div>
  </footer>
</div>
