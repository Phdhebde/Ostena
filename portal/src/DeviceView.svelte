<script lang="ts">
  // `ostena login --device` (RFC 8628, ADR-0021): the user types the code
  // the terminal shows, compares the workstation it names (address, key
  // fingerprint) and approves or denies it.
  import { tick } from "svelte";
  import { deviceDecide, deviceLookup } from "./api";
  import type { DeviceInfo } from "./api";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import { formatWhen, t } from "./i18n.svelte";

  interface Props {
    onFailure: (e: unknown) => string | null;
  }
  let { onFailure }: Props = $props();

  let code = $state("");
  let device = $state<DeviceInfo | null>(null);
  let decided = $state<"approved" | "denied" | null>(null);
  let busy = $state(false);
  let error = $state<string | null>(null);

  /** The fingerprint in groups of four, easier to compare. */
  const groups = (print: string) => print.replace(/^SHA256:/, "").match(/.{1,4}/g) ?? [];

  async function find(event: SubmitEvent) {
    event.preventDefault();
    if (busy) {
      return;
    }
    busy = true;
    error = null;
    decided = null;
    try {
      device = await deviceLookup(code.trim());
      await tick();
      document.getElementById("titre-device")?.focus();
    } catch (e) {
      device = null;
      error = onFailure(e);
    } finally {
      busy = false;
    }
  }

  async function decide(approve: boolean) {
    if (busy || device === null) {
      return;
    }
    busy = true;
    error = null;
    try {
      await deviceDecide(device.user_code, approve);
      decided = approve ? "approved" : "denied";
      device = null;
      code = "";
      await tick();
      document.getElementById("titre-device")?.focus();
    } catch (e) {
      error = onFailure(e);
    } finally {
      busy = false;
    }
  }
</script>

<a class="back" href="#account"><Icon name="back" />{t("title.account")}</a>
{#if decided !== null}
  <h1 id="titre-device" tabindex="-1">{t(decided === "approved" ? "device.approved" : "device.denied")}</h1>
  <p class="lead">{t(decided === "approved" ? "device.approvedHint" : "device.deniedHint")}</p>
  <div class="actions"><a class="button" href="#home">{t("passage.home")}</a></div>
{:else if device === null}
  <h1 id="titre-device" tabindex="-1">{t("device.title")}</h1>
  <p class="lead">{t("device.intro")} <code>ostena login --device</code></p>
  {#if error}<ErrorNote code={error} />{/if}
  <form onsubmit={find}>
    <div class="field">
      <label for="device-code">{t("device.code")}</label>
      <input
        id="device-code"
        class="huge"
        name="device-code"
        autocomplete="off"
        autocapitalize="characters"
        spellcheck="false"
        required
        maxlength="16"
        placeholder="BCDF-GHJK"
        bind:value={code}
      />
    </div>
    <button type="submit" disabled={busy}>{t("device.check")}</button>
  </form>
{:else}
  <h1 id="titre-device" tabindex="-1">{t("device.confirm")}</h1>
  <p class="lead">{t("device.compare")}</p>
  <p class="fingerprint card" role="group" aria-label={t("device.fingerprint", { value: device.key_fingerprint })}>
    <span class="muted" aria-hidden="true">SHA256</span>
    {#each groups(device.key_fingerprint) as g, i (i)}<span aria-hidden="true">{g}</span>{/each}
  </p>
  <p class="muted">
    {t("device.details", {
      code: device.user_code,
      address: device.client_addr,
      requested: formatWhen(device.requested_at),
      expires: formatWhen(device.expires_at),
    })}
  </p>
  <p>{t("device.warning")}</p>
  {#if error}<ErrorNote code={error} />{/if}
  <div class="actions">
    <button type="button" onclick={() => decide(true)} disabled={busy}>{t("device.approve")}</button>
    <button type="button" class="secondary" onclick={() => decide(false)} disabled={busy}>{t("device.deny")}</button>
  </div>
{/if}
