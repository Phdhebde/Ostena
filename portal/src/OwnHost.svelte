<script lang="ts">
  // Whether a gateway may open its own machines (ADR-0062): refused unless
  // asked for; the risk is told, never a refusal.
  import Icon from "./Icon.svelte";
  import { t } from "./i18n.svelte";

  let { checked = $bindable() }: { checked: boolean } = $props();
</script>

<fieldset class="roles">
  <legend>{t("gateways.ownHost")}</legend>
  <label
    ><input type="checkbox" bind:checked /><span
      >{t("gateways.ownHostAllow")}<br /><span class="hint">{t("gateways.ownHostHint")}</span></span
    ></label
  >
</fieldset>
{#if checked}
  <p class="advice" role="status"><Icon name="help" /><span>{t("gateways.ownHostRisk")}</span></p>
{/if}
