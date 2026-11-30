<script lang="ts">
  // An RDP desktop of the portal (ADR-0019). The desktop module and the
  // viewer are loaded here, on demand.
  import { onDestroy, onMount } from "svelte";
  import type { AccessGrant, Desktop } from "./api";
  import { endingMessage, refusalMessage, t } from "./i18n.svelte";
  import type { DesktopHandle, Ending } from "./rdp/desktop";

  interface Props {
    access: AccessGrant;
    desktop: Desktop;
    onLeave: () => void;
  }
  let { access, desktop, onLeave }: Props = $props();

  let canvas: HTMLCanvasElement;
  let closeButton: HTMLButtonElement;
  let handle: DesktopHandle | null = null;
  let phase = $state<"opening" | "open" | "ended">("opening");
  let ending = $state<Ending | null>(null);
  let failure = $state<string | null>(null);
  let destroyed = false;

  const label = $derived(`${access.account}@${access.resource}`);

  onMount(async () => {
    try {
      const module = await import("./rdp/desktop");
      if (destroyed) {
        return;
      }
      handle = await module.openDesktop(canvas, access.grant, {
        escape: () => closeButton.focus(),
        onOpen: () => {
          phase = "open";
          handle?.focus();
        },
        onEnd: (end) => {
          ending = end;
          phase = "ended";
          closeButton?.focus();
        },
      });
      if (destroyed) {
        handle.dispose();
      }
    } catch {
      failure = "PORTAL-E004";
      phase = "ended";
    }
  });

  onDestroy(() => {
    destroyed = true;
    handle?.dispose();
  });

  function close() {
    if (phase === "ended") {
      onLeave();
    } else {
      handle?.close();
    }
  }
</script>

<section class="desktop-view" aria-labelledby="titre-desktop">
  <div class="desktop-bar">
    <h1 id="titre-desktop">{t("desktop.title")} <span class="mono">{label}</span></h1>
    <button type="button" bind:this={closeButton} onclick={close}>
      {phase === "ended" ? t("terminal.back") : t("terminal.close")}
    </button>
  </div>
  <p class="status" role="status" data-state={phase}>
    {#if phase === "opening"}
      {t("terminal.opening")}
    {:else if phase === "open"}
      {t("desktop.open")}
    {:else if failure}
      {refusalMessage(failure)} <span class="code">({failure})</span>
    {:else if ending}
      {endingMessage(ending.reason)}
      {#if ending.code}
        {refusalMessage(ending.code)} <span class="code">({ending.code})</span>
      {/if}
    {/if}
  </p>
  <div class="desktop-screen">
    <canvas
      bind:this={canvas}
      width={desktop.width}
      height={desktop.height}
      aria-label={t("desktop.label", { label })}
    ></canvas>
  </div>
</section>
