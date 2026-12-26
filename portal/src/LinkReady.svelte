<script lang="ts">
  // The link to hand to a person (ADR-0052): shown once, kept nowhere.
  import { onMount } from "svelte";
  import type { InvitationLink } from "./api";
  import Icon from "./Icon.svelte";
  import Ring from "./Ring.svelte";
  import { formatWhen, t } from "./i18n.svelte";

  interface Props {
    name: string;
    invited: InvitationLink;
    onDone: () => void;
  }
  let { name, invited, onDone }: Props = $props();

  let copied = $state<boolean | null>(null);
  let title: HTMLElement;
  onMount(() => {
    window.scrollTo(0, 0);
    title.focus();
  });

  async function copy() {
    try {
      await navigator.clipboard.writeText(invited.link);
      copied = true;
    } catch {
      // Refused: it stays on the page, to select.
      copied = false;
    }
  }
</script>

<section class="narrow link-ready" aria-labelledby="titre-people">
  <Ring kind="drawn" />
  <h1 id="titre-people" tabindex="-1" bind:this={title}>{t("people.linkTitle", { name })}</h1>
  <p class="lead">{t("people.linkIntro", { when: formatWhen(invited.expires_at) })}</p>
  <div class="copy-box">
    <code id="lien-invitation" translate="no">{invited.link}</code>
    <button type="button" onclick={() => void copy()}
      ><Icon name={copied === true ? "check" : "copy"} />{t("people.copy")}</button
    >
  </div>
  <p class={copied === null ? "visually-hidden" : "muted"} role="status">
    {copied === null ? "" : t(copied ? "people.copied" : "passwords.notCopied")}
  </p>
  <p class="muted">{t("people.linkOnce")}</p>
  <div class="actions">
    <button type="button" class="secondary" onclick={onDone}>{t("people.see", { name })}</button>
    <a class="button link" href="#people">{t("title.people")}</a>
  </div>
</section>
