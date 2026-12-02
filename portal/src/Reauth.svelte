<script lang="ts">
  // A recent authentication asked by the core (WEB-E007, or WEB-E011 for a
  // session of an identity provider), before an action that grants is
  // applied again (ADR-0020, ADR-0021). A local session gives its password
  // and its second factor (code or security key); a session of an identity
  // provider has no password: its second factor alone, or its provider
  // again (`prompt=login`, `ForceAuthn`), which leaves the page.
  import { onMount } from "svelte";
  import {
    ApiError,
    UNREACHABLE,
    keyProof,
    providerReauthenticate,
    reauthenticate,
    secondFactor,
  } from "./api";
  import type { SecondProof, SessionInfo } from "./api";
  import { refusalMessage, t } from "./i18n.svelte";
  import { supported } from "./webauthn";

  interface Props {
    session: SessionInfo;
    /** The authentication is recent again: the action is retried. */
    onDone: () => void | Promise<void>;
    onCancel: () => void;
    onFailure: (e: unknown) => string | null;
  }
  let { session, onDone, onCancel, onFailure }: Props = $props();

  let federated = $derived(session.identity_source !== null);
  let password = $state("");
  let totp = $state("");
  let busy = $state(false);
  let error = $state<string | null>(null);
  let passwordField = $state<HTMLInputElement | null>(null);
  const keys = supported();

  onMount(() => {
    document.getElementById(federated ? "reauth-totp" : "reauth-password")?.focus();
  });

  async function confirm(proof: () => Promise<SecondProof>) {
    if (busy) {
      return;
    }
    busy = true;
    error = null;
    try {
      const second = await proof();
      if (federated) {
        await secondFactor(second);
      } else {
        await reauthenticate(password, second);
      }
    } catch (e) {
      error = e instanceof ApiError && e.code.startsWith("PORTAL-") && e.code !== UNREACHABLE ? e.code : onFailure(e);
      busy = false;
      return;
    } finally {
      password = "";
      totp = "";
    }
    busy = false;
    await onDone();
  }

  function submit(event: SubmitEvent) {
    event.preventDefault();
    const code = totp.trim();
    void confirm(async () => ({ totp: code }));
  }

  function withKey() {
    // The password is still needed with a key, for a local session.
    if (!federated && passwordField !== null && !passwordField.reportValidity()) {
      return;
    }
    void confirm(keyProof);
  }

  async function atProvider() {
    if (busy) {
      return;
    }
    busy = true;
    error = null;
    try {
      const url = await providerReauthenticate();
      try {
        // The view to come back to: the provider returns on `/?sso=ok`.
        window.sessionStorage.setItem("ostena.return", window.location.hash);
      } catch {
        // Storage refused: back on the catalogue.
      }
      window.location.assign(url);
    } catch (e) {
      error = onFailure(e);
      busy = false;
    }
  }
</script>

<form class="card reauth" aria-labelledby="titre-reauth" onsubmit={submit}>
  <h2 id="titre-reauth">{t("reauth.title")}</h2>
  <p>{federated ? t("reauth.introSource") : t("reauth.intro")}</p>
  {#if !federated}
    <div class="field">
      <label for="reauth-password">{t("login.password")}</label>
      <input
        id="reauth-password"
        type="password"
        autocomplete="current-password"
        required
        maxlength="1024"
        bind:this={passwordField}
        bind:value={password}
      />
    </div>
  {/if}
  <div class="field">
    <label for="reauth-totp">{t("login.totp")}</label>
    <input
      id="reauth-totp"
      autocomplete="one-time-code"
      inputmode="numeric"
      pattern="[0-9]{'{'}6{'}'}"
      required
      maxlength="6"
      bind:value={totp}
      aria-describedby={error ? "reauth-erreur reauth-totp-aide" : "reauth-totp-aide"}
    />
    <p id="reauth-totp-aide" class="hint">{t("login.totpHint")}</p>
  </div>
  {#if error}
    <p id="reauth-erreur" class="error" role="alert">
      {refusalMessage(error)} <span class="code">({error})</span>
    </p>
  {/if}
  <div class="actions">
    <button type="submit" class="inline" disabled={busy}>{t("reauth.submit")}</button>
    {#if keys}
      <button type="button" class="secondary inline" onclick={withKey} disabled={busy}>
        {t("reauth.key")}
      </button>
    {/if}
    {#if federated}
      <button type="button" class="secondary inline" onclick={atProvider} disabled={busy}>
        {t("reauth.provider")}
      </button>
    {/if}
    <button type="button" class="secondary inline" onclick={onCancel} disabled={busy}>
      {t("factor.cancel")}
    </button>
  </div>
</form>
