<script lang="ts">
  // An SSH terminal session of the portal. The terminal module (xterm.js,
  // JetBrains Mono) is loaded here, on demand.
  import { onDestroy, onMount } from "svelte";
  import type { AccessGrant } from "./api";
  import { endingMessage, refusalMessage } from "./messages";
  import type { Ending, TerminalHandle } from "./terminal";

  interface Props {
    access: AccessGrant;
    screenReader: boolean;
    onLeave: () => void;
  }
  let { access, screenReader, onLeave }: Props = $props();

  let screen: HTMLElement;
  let closeButton: HTMLButtonElement;
  let handle: TerminalHandle | null = null;
  let phase = $state<"opening" | "open" | "ended">("opening");
  let ending = $state<Ending | null>(null);
  let failure = $state<string | null>(null);
  let destroyed = false;

  const label = $derived(`${access.account}@${access.resource}`);

  onMount(async () => {
    try {
      const terminal = await import("./terminal");
      if (destroyed) {
        return;
      }
      handle = await terminal.openTerminal(screen, access.grant, {
        screenReader,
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
      failure = "PORTAL-E003";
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

<section class="terminal-view" aria-labelledby="titre-terminal">
  <div class="terminal-bar">
    <h1 id="titre-terminal">Terminal SSH <span class="mono">{label}</span></h1>
    <button type="button" bind:this={closeButton} onclick={close}>
      {phase === "ended" ? "Retour" : "Fermer la session"}
    </button>
  </div>
  <p class="status" role="status" data-state={phase}>
    {#if phase === "opening"}
      Ouverture de la session…
    {:else if phase === "open"}
      Session ouverte. Elle est enregistrée. Ctrl+Alt+Maj+F12 rend le focus au portail.
    {:else if failure}
      {refusalMessage(failure)} <span class="code">({failure})</span>
    {:else if ending}
      {endingMessage(ending.reason)}
      {#if ending.code}
        {refusalMessage(ending.code)} <span class="code">({ending.code})</span>
      {/if}
    {/if}
  </p>
  <div class="terminal-screen" bind:this={screen}></div>
</section>
