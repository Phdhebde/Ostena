<script lang="ts">
  // The passage (ADR-0037): the cover from the click to the session. It
  // names the destination, technical name included, while the client and
  // the session get ready; it never makes the user wait for its animation.
  // When the session does not open, it says why and what to do.
  import { onMount } from "svelte";
  import { type Key, endingMessage, refusalMessage, t } from "./i18n.svelte";
  import type { Point, Target } from "./targets";
  import { techOf } from "./targets";
  import Ring from "./Ring.svelte";

  interface Props {
    target: Target;
    from: Point;
    /** Why the session did not open: a code, or the reason of its end. */
    failure: { code: string | null; reason: number } | null;
    onRetry: () => void;
    onRequest: () => void;
    onLeave: () => void;
  }
  let { target, from, failure, onRetry, onRequest, onLeave }: Props = $props();

  const passages: Record<Target["protocol"], Key> = {
    ssh: "passage.terminal",
    rdp: "passage.screen",
    vnc: "passage.screen",
    web: "passage.isolated",
  };
  let box: HTMLElement;
  let retry = $state<HTMLButtonElement | null>(null);
  onMount(() => box.focus());
  $effect(() => {
    retry?.focus();
  });

  // Refusals of the policy that a request can lift.
  let requestable = $derived(failure?.code === "POL-E001" || failure?.code === "POL-E007");
</script>

<div
  class={`passage ${failure === null ? "" : "failed"}`}
  bind:this={box}
  tabindex="-1"
  role="group"
  aria-label={target.name}
  style:--x={`${from.x}px`}
  style:--y={`${from.y}px`}
>
  <Ring kind="drawn" />
  <div class="rise" role={failure === null ? "status" : "alert"}>
    <p class="passage-name">
      {failure === null ? target.name : t("passage.failed", { name: target.name })}
    </p>
    <p class="mono">{techOf(target)}</p>
    {#if failure === null}
      <p>{t(passages[target.protocol])}</p>
    {:else}
      <p>{failure.code === null ? endingMessage(failure.reason) : refusalMessage(failure.code)}</p>
      {#if failure.code !== null}
        <p class="small">{t("passage.support")} <span class="code">({failure.code})</span></p>
      {/if}
    {/if}
  </div>
  <div class="actions centred">
    {#if failure === null}
      <button type="button" class="ghost" onclick={onLeave}>{t("common.cancel")}</button>
    {:else}
      {#if requestable}
        <button type="button" class="white" bind:this={retry} onclick={onRequest}>{t("home.request")}</button>
      {:else}
        <button type="button" class="white" bind:this={retry} onclick={onRetry}>{t("passage.retry")}</button>
      {/if}
      <button type="button" class="ghost" onclick={onLeave}>{t("passage.home")}</button>
    {/if}
  </div>
</div>
