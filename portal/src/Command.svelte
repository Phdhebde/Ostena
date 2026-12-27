<script lang="ts">
  // A command to run on a machine, with its button to copy it.
  import Icon from "./Icon.svelte";
  import { t } from "./i18n.svelte";

  let { text }: { text: string } = $props();
  let copied = $state<boolean | null>(null);

  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      copied = true;
    } catch {
      // Refused: it stays on the page, to select.
      copied = false;
    }
  }
</script>

<div class="copy-box command">
  <pre translate="no">{text}</pre>
  <button type="button" class="secondary" onclick={() => void copy()}
    ><Icon name={copied === true ? "check" : "copy"} />{t("people.copy")}</button
  >
</div>
<p class={copied === null ? "visually-hidden" : "muted"} role="status">
  {copied === null ? "" : t(copied ? "gateways.copied" : "passwords.notCopied")}
</p>
