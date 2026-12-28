<script lang="ts">
  // The update of one machine or of several, before it is ordered (ADR-0063):
  // what will happen, and whether open sessions are waited for.
  import { onMount } from "svelte";
  import type { AgentRelease, GatewayMachine } from "./api";
  import { counted, t } from "./i18n.svelte";

  interface Props {
    release: AgentRelease;
    machines: GatewayMachine[];
    /** How the only machine is called; null for several. */
    name: string | null;
    onOrder: (whenIdle: boolean) => void;
    onClose: () => void;
  }
  let { release, machines, name, onOrder, onClose }: Props = $props();

  let dialog: HTMLDialogElement;
  let whenIdle = $state(true);
  const sessions = $derived(machines.reduce((sum, m) => sum + m.update.sessions, 0));
  onMount(() => dialog.showModal());

  function order(event: SubmitEvent) {
    event.preventDefault();
    dialog.close();
    onOrder(whenIdle);
  }
</script>

<dialog class="confirm" bind:this={dialog} onclose={onClose} aria-labelledby="titre-mise-a-jour">
  <form onsubmit={order}>
    <h2 id="titre-mise-a-jour">
      {name === null
        ? counted("updates.askMany", machines.length, { version: release.version })
        : t("updates.askOne", { name, version: release.version })}
    </h2>
    <p>{t("updates.askHow")}</p>
    {#if name === null}<p>{t("updates.askTurns")}</p>{/if}
    <label class="switch">
      <span>{t("updates.whenIdle")}</span>
      <input type="checkbox" bind:checked={whenIdle} />
    </label>
    <p class="muted" role="status">
      {whenIdle ? t("updates.whenIdleHint") : sessions === 0 ? t("updates.nowNone") : counted("updates.nowCuts", sessions)}
    </p>
    <button type="submit" class="wide">{t("updates.order")}</button>
    <button type="button" class="link wide" onclick={() => dialog.close()}>{t("common.cancel")}</button>
  </form>
</dialog>
