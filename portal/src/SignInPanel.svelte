<script lang="ts">
  // The machine is joined to Entra ID: the user signs in at Microsoft before
  // it opens (ADR-0049, section 3). The window opens on a click, or the
  // browser would block it.
  import { onDestroy, onMount } from "svelte";
  import Ring from "./Ring.svelte";
  import { t } from "./i18n.svelte";
  import { awaitAnswer } from "./signin";

  interface Props {
    address: string;
    /** The machine, as the portal shows it. */
    name: string;
    /** The account to sign in with. */
    account: string;
    onAnswer: (answer: string) => void;
  }
  let { address, name, account, onAnswer }: Props = $props();

  let step = $state<"ask" | "wait" | "sent">("ask");
  let title: HTMLElement;
  let stop = () => {};

  onMount(() => {
    title.focus();
    stop = awaitAnswer(address, (answer) => {
      step = "sent";
      title.focus();
      onAnswer(answer);
    });
  });
  onDestroy(() => stop());

  function openWindow() {
    step = "wait";
    window.open(address, "_blank", "noopener,noreferrer");
  }
</script>

<div class="end sign-in">
  <Ring kind={step === "ask" ? "drawn" : undefined} />
  <h1 bind:this={title} tabindex="-1">{t(step === "sent" ? "signin.done" : "signin.title", { name })}</h1>
  {#if step === "sent"}
    <p class="lead">{t("signin.opening", { name })}</p>
  {:else}
    <p class="lead">{t("signin.why", { name })}</p>
    <p>{t("signin.with")} <span class="mono">{account}</span></p>
    <div class="actions centred">
      <button type="button" class={step === "wait" ? "secondary" : ""} onclick={openWindow}>
        {t(step === "wait" ? "signin.again" : "signin.open")}
      </button>
    </div>
    <p class="hint" role="status">{step === "wait" ? t("signin.wait") : ""}</p>
  {/if}
</div>
