<script lang="ts">
  // One password of the vault, on this page alone and for one minute
  // (ADR-0038, section 13). It is nowhere else: neither stored, nor in the
  // address, nor logged; it reaches the clipboard only by the button that
  // says so. It goes with the time, with this dialog, or with the page.
  import { onDestroy, onMount } from "svelte";
  import { DISPLAY_SECS } from "./checkouts";
  import Icon from "./Icon.svelte";
  import { formatTime, t } from "./i18n.svelte";

  interface Props {
    /** The destination, as the user knows it. */
    name: string;
    /** Its technical name. */
    tech: string;
    password: string;
    rotatesAt: number;
    onClose: () => void;
  }
  let { name, tech, password, rotatesAt, onClose }: Props = $props();

  /** The ring of Ostena, that closes with the time. */
  const ARC = "M44.92 90.53 A36 36 0 1 1 83.08 90.53";

  let dialog: HTMLDialogElement;
  let left = $state(DISPLAY_SECS);
  let copied = $state<boolean | null>(null);
  let timer: number | undefined;

  onMount(() => {
    dialog.showModal();
    document.getElementById("titre-mot-de-passe")?.focus();
    // By the clock: a page asleep does not keep it longer.
    const end = Date.now() + DISPLAY_SECS * 1000;
    timer = window.setInterval(() => {
      left = Math.max(0, Math.ceil((end - Date.now()) / 1000));
      if (left === 0) {
        dialog.close();
      }
    }, 250);
  });
  onDestroy(() => window.clearInterval(timer));

  async function copy() {
    try {
      await navigator.clipboard.writeText(password);
      copied = true;
    } catch {
      // Refused: it stays on the page, to select.
      copied = false;
    }
  }
</script>

<dialog class="secret-shown" bind:this={dialog} onclose={onClose} aria-labelledby="titre-mot-de-passe">
  <div class="secret-stage">
    <h2 id="titre-mot-de-passe" tabindex="-1">{t("passwords.shownTitle", { name })}</h2>
    <p class="mono secret-soft">{tech}</p>
    <div class="countdown">
      <svg viewBox="18 18 92 80" aria-hidden="true" focusable="false">
        <path class="way" d={ARC} />
        <path class="left" d={ARC} pathLength="100" stroke-dasharray={`${(left / DISPLAY_SECS) * 100} 200`} />
      </svg>
      <p id="secret-reste"><strong>{left}</strong> <span class="secret-soft">{t("passwords.seconds")}</span></p>
    </div>
    <code id="mot-de-passe" translate="no">{password}</code>
    <div class="actions">
      <button type="button" class="light" onclick={() => void copy()}
        ><Icon name={copied === true ? "check" : "copy"} />{t("passwords.copy")}</button
      >
      <button type="button" class="ghost" onclick={() => dialog.close()}>{t("passwords.hide")}</button>
    </div>
    <p class={copied === null ? "visually-hidden" : ""} role="status">
      {copied === null ? "" : t(copied ? "passwords.copied" : "passwords.notCopied")}
    </p>
    <p class="secret-soft">{t("passwords.changes", { time: formatTime(rotatesAt) })} {t("passwords.copyHint")}</p>
  </div>
</dialog>
