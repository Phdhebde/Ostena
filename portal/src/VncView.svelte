<script lang="ts">
  // A VNC desktop of the portal (ADR-0029, section 9). The module is loaded
  // here, on demand; the target imposes the size of its screen.
  import { onDestroy, onMount } from "svelte";
  import type { AccessGrant } from "./api";
  import { endingMessage, refusalMessage, t } from "./i18n.svelte";
  import type { Ending, VncHandle } from "./vnc/desktop";

  interface Props {
    access: AccessGrant;
    onLeave: () => void;
  }
  let { access, onLeave }: Props = $props();

  let canvas: HTMLCanvasElement;
  let closeButton: HTMLButtonElement;
  let handle: VncHandle | null = null;
  let phase = $state<"opening" | "open" | "ended">("opening");
  let ending = $state<Ending | null>(null);
  let failure = $state<string | null>(null);
  let size = $state<{ width: number; height: number } | null>(null);
  let destroyed = false;

  const label = $derived(`${access.account}@${access.resource}`);

  onMount(async () => {
    try {
      const module = await import("./vnc/desktop");
      if (destroyed) {
        return;
      }
      handle = await module.openVnc(canvas, access.grant, {
        escape: () => closeButton.focus(),
        onOpen: () => {
          phase = "open";
          handle?.focus();
        },
        onSize: (width, height) => {
          size = { width, height };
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
      failure = "PORTAL-E006";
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
    <h1 id="titre-desktop">{t("vnc.title")} <span class="mono">{label}</span></h1>
    <button type="button" bind:this={closeButton} onclick={close}>
      {phase === "ended" ? t("terminal.back") : t("terminal.close")}
    </button>
  </div>
  <p class="status" role="status" data-state={phase}>
    {#if phase === "opening"}
      {t("terminal.opening")}
    {:else if phase === "open"}
      {t("vnc.open")}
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
      width="640"
      height="480"
      data-width={size?.width}
      data-height={size?.height}
      aria-label={t("desktop.label", { label })}
    ></canvas>
  </div>
</section>
