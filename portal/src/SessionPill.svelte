<script lang="ts">
  // The pill of a session (ADR-0037): the name of the destination, what is
  // recorded, the time left and the way out, in a band above the desktop:
  // it never covers the target. Its panel holds the rest.
  import { onDestroy, onMount, tick } from "svelte";
  import { type Key, formatDuration, t } from "./i18n.svelte";
  import type { Target } from "./targets";
  import { techOf } from "./targets";
  import Icon from "./Icon.svelte";
  import Ring from "./Ring.svelte";

  interface Props {
    target: Target;
    /** When the session ends at the latest, in ms. */
    deadline: number;
    /** Supervisors observing the session now (ADR-0045). */
    observers: number;
    onQuit: () => void;
    /** Elsewhere in the portal, the session kept open. */
    onAside: () => void;
    /** The panel closed: the keyboard goes back to the session. */
    onResume: () => void;
  }
  let { target, deadline, observers, onQuit, onAside, onResume }: Props = $props();

  const SOON = 300;
  const recorded: Record<Target["protocol"], Key> = {
    ssh: "session.recordedTerminal",
    rdp: "session.recordedScreen",
    vnc: "session.recordedScreen",
    web: "session.recordedRequests",
  };
  let button: HTMLButtonElement;
  let panel = $state<HTMLElement | null>(null);
  let shown = $state(false);
  let now = $state(Date.now());
  let left = $derived(Math.max(0, Math.ceil((deadline - now) / 1000)));
  let soon = $derived(left < SOON);
  let leftText = $derived(
    soon ? `${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}` : formatDuration(left),
  );
  let clock: number | undefined;

  onMount(() => {
    clock = window.setInterval(() => {
      now = Date.now();
    }, 1000);
  });
  onDestroy(() => window.clearInterval(clock));

  /** Gives the keyboard to the pill (Ctrl+Alt+Shift+F12 in the session). */
  export function focus() {
    button.focus();
  }

  async function toggle() {
    shown = !shown;
    if (shown) {
      await tick();
      panel?.querySelector("button")?.focus();
    }
  }

  function key(event: KeyboardEvent) {
    if (event.key === "Escape" && shown) {
      shown = false;
      button.focus();
    }
  }

  function leaving(event: FocusEvent) {
    const next = event.relatedTarget;
    if (next instanceof Node && !(event.currentTarget as HTMLElement).contains(next)) {
      shown = false;
    }
  }

  async function full() {
    shown = false;
    try {
      if (document.fullscreenElement === null) {
        await document.documentElement.requestFullscreen();
      } else {
        await document.exitFullscreen();
      }
    } catch {
      // Refused by the browser: the session stays as it is.
    }
    onResume();
  }
</script>

<!-- svelte-ignore a11y_no_static_element_interactions -->
<div class="pill-zone" onkeydown={key} onfocusout={leaving}>
  <div class="pill">
    <button
      type="button"
      class="pill-name"
      bind:this={button}
      aria-expanded={shown}
      aria-label={t("session.menu", { name: target.name })}
      onclick={toggle}
    >
      <Ring /><span class="pill-title">{target.name}</span>
      <span class="recorded">{t("session.recorded")}</span>
    </button>
    {#if observers > 0}<span class="observed">{t("session.observed")}</span>{/if}
    <span class={`left ${soon ? "soon" : ""}`} role="timer" aria-label={t("session.left", { time: leftText })}
      >{leftText}</span
    >
    <button type="button" class="quit" aria-label={t("session.quitLabel", { name: target.name })} onclick={onQuit}
      >{t("session.quit")}</button
    >
  </div>
  <p class="visually-hidden" role="status">{soon && left > 0 ? t("session.soon") : ""}</p>
  {#if shown}
    <div class="pill-panel" role="group" aria-label={t("session.panel")} bind:this={panel}>
      <p class="big-left">{leftText}</p>
      <p>{t("session.leftHint")} {t(recorded[target.protocol])}</p>
      {#if observers > 0}<p>{t("session.observedLong")}</p>{/if}
      <p class="mono">{techOf(target)}</p>
      <button type="button" onclick={full}><Icon name="full" />{t("session.full")}</button>
      <button type="button" onclick={onAside}><Icon name="out" />{t("session.aside")}</button>
      <p class="shortcut">{t("session.keyboard")} <kbd>{t("session.shortcut")}</kbd></p>
    </div>
  {/if}
</div>
