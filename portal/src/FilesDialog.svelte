<script lang="ts">
  // An application of the isolated browser asks for files (ADR-0013): the
  // user chooses them here, among those of the workstation, or refuses.
  import { onMount } from "svelte";
  import { t } from "./i18n.svelte";

  interface Props {
    /** The destination, as the user knows it. */
    name: string;
    multiple: boolean;
    /** The files chosen, none when refused; called once. */
    onChosen: (files: File[]) => void;
  }
  let { name, multiple, onChosen }: Props = $props();

  let dialog: HTMLDialogElement;
  let input: HTMLInputElement;
  let chosen: File[] = [];

  onMount(() => dialog.showModal());

  function choose() {
    chosen = Array.from(input.files ?? []);
    if (chosen.length > 0) {
      dialog.close();
    }
  }
</script>

<dialog class="confirm" bind:this={dialog} onclose={() => onChosen(chosen)} aria-labelledby="titre-fichiers">
  <h2 id="titre-fichiers">{t(multiple ? "files.askedMany" : "files.asked", { name })}</h2>
  <p class="muted">{t("files.hint")}</p>
  <input type="file" hidden {multiple} bind:this={input} onchange={choose} />
  <button type="button" class="wide" onclick={() => input.click()}>{t("files.choose")}</button>
  <button type="button" class="secondary wide" onclick={() => dialog.close()}>{t("files.refuse")}</button>
</dialog>
