<script lang="ts">
  // `ostena login --device` (RFC 8628, ADR-0021): the user types the code
  // the terminal shows, compares the workstation it names (address, key
  // fingerprint) and approves or denies it.
  import { deviceDecide, deviceLookup } from "./api";
  import type { DeviceInfo } from "./api";
  import { formatDate, refusalMessage, t } from "./i18n.svelte";

  interface Props {
    onFailure: (e: unknown) => string | null;
  }
  let { onFailure }: Props = $props();

  let code = $state("");
  let device = $state<DeviceInfo | null>(null);
  let decided = $state<"approved" | "denied" | null>(null);
  let busy = $state(false);
  let error = $state<string | null>(null);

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
    } catch (e) {
      error = onFailure(e);
    } finally {
      busy = false;
    }
  }
</script>

<section class="page" aria-labelledby="titre-device">
  <h1 id="titre-device" tabindex="-1">{t("device.title")}</h1>
  <p>{t("device.intro")}</p>
  {#if error}
    <p class="error" role="alert">{refusalMessage(error)} <span class="code">({error})</span></p>
  {/if}
  {#if device === null}
    <form onsubmit={find}>
      <div class="field">
        <label for="device-code">{t("device.code")}</label>
        <input
          id="device-code"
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
      <button type="submit" class="secondary" disabled={busy}>{t("device.check")}</button>
    </form>
    {#if decided === "approved"}
      <p class="status" role="status">{t("device.approved")}</p>
    {:else if decided === "denied"}
      <p class="status" role="status">{t("device.denied")}</p>
    {/if}
  {:else}
    <dl class="device">
      <dt>{t("device.code")}</dt>
      <dd class="mono">{device.user_code}</dd>
      <dt>{t("device.address")}</dt>
      <dd class="mono">{device.client_addr}</dd>
      <dt>{t("device.fingerprint")}</dt>
      <dd class="mono">{device.key_fingerprint}</dd>
      <dt>{t("device.requested")}</dt>
      <dd>
        {t("device.when", {
          requested: formatDate(device.requested_at),
          expires: formatDate(device.expires_at),
        })}
      </dd>
    </dl>
    <p>{t("device.warning")}</p>
    <button type="button" onclick={() => decide(true)} disabled={busy}>{t("device.approve")}</button>
    <button type="button" class="secondary" onclick={() => decide(false)} disabled={busy}>
      {t("device.deny")}
    </button>
  {/if}
</section>
