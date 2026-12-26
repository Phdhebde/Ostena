<script lang="ts">
  // Who keeps the password of an account (ADR-0055). The password itself is
  // typed on the vault, never here (ADR-0038): this page gives the command
  // that prepares its sheet there, then tells the core to ask the vault.
  import { onMount } from "svelte";
  import { gateways, vault } from "./api";
  import type { Destination, DestinationAccount } from "./api";
  import { sheetCommandOf } from "./destinations";
  import Icon from "./Icon.svelte";
  import Segmented from "./Segmented.svelte";
  import { t } from "./i18n.svelte";

  type Custody = DestinationAccount["custody"];
  interface Props {
    destination: Destination;
    account: DestinationAccount;
    onChoose: (custody: Custody) => void;
    onClose: () => void;
    onFailure: (e: unknown) => string | null;
  }
  let { destination, account, onChoose, onClose, onFailure }: Props = $props();

  let dialog: HTMLDialogElement;
  // svelte-ignore state_referenced_locally
  let custody = $state<Custody>(account.custody);
  let configured = $state<boolean | null>(null);
  let group = $state("");
  let copied = $state<boolean | null>(null);
  /** LAPS keeps the local accounts of Windows machines only. */
  const choices = $derived<Custody[]>(
    destination.settings.rdp === undefined && account.custody !== "laps" ? ["local", "vault"] : ["local", "vault", "laps"],
  );
  const command = $derived(group === "" ? null : sheetCommandOf(destination, account.name, group));

  onMount(() => {
    dialog.showModal();
    Promise.all([vault.accounts(), gateways.list()])
      .then(([state, list]) => {
        configured = state.configured;
        group = list.groups.find((g) => g.name === destination.settings.group)?.id ?? "";
      })
      .catch((e: unknown) => onFailure(e));
  });
  async function copy() {
    try {
      await navigator.clipboard.writeText(command ?? "");
      copied = true;
    } catch {
      copied = false;
    }
  }
</script>

<dialog class="confirm wide-confirm" bind:this={dialog} aria-labelledby="titre-gardien" onclose={onClose}>
  <form
    onsubmit={(e) => {
      e.preventDefault();
      onChoose(custody);
      dialog.close();
    }}
  >
    <h2 id="titre-gardien">{t("custody.title", { name: account.name })}</h2>
    <Segmented
      legend={t("custody.who")}
      name="custody"
      value={custody}
      options={choices.map((c) => ({ value: c, label: t(`custody.${c}`) }))}
      onChange={(c) => (custody = c)}
    />
    <p class="muted">{t(`custody.${custody}.why`)}</p>
    {#if custody === "vault" && account.custody !== "vault"}
      {#if configured === false}
        <div class="advice"><Icon name="help" /><div><p>{t("custody.noVault")}</p></div></div>
      {/if}
      <p>{t("custody.first")}</p>
      {#if command !== null}
        <div class="copy-box command">
          <pre translate="no">{command}</pre>
          <button type="button" class="secondary" onclick={() => void copy()}
            ><Icon name={copied === true ? "check" : "copy"} />{t("people.copy")}</button
          >
        </div>
        <p class={copied === null ? "visually-hidden" : "muted"} role="status">
          {copied === null ? "" : t(copied ? "gateways.copied" : "passwords.notCopied")}
        </p>
      {/if}
      <p class="muted">{t("custody.then")}</p>
    {:else if custody === "local" && account.custody !== "local"}
      <p>{t("custody.back")}</p>
    {/if}
    <button type="submit" class="wide" disabled={custody === account.custody}>{t("custody.confirm")}</button>
    <button type="button" class="link wide" onclick={() => dialog.close()}>{t("common.cancel")}</button>
  </form>
</dialog>
