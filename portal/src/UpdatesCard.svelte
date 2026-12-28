<script lang="ts">
  // The updates of every machine from one place (ADR-0063): the signed file,
  // where the machines stand, all of them told at once.
  import { tick } from "svelte";
  import { gateways } from "./api";
  import type { GatewayList, SessionInfo } from "./api";
  import ChangeNotes from "./ChangeNotes.svelte";
  import { Changes } from "./changes.svelte";
  import { updatesOf } from "./gateways";
  import { counted, formatDate, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import UpdateDialog from "./UpdateDialog.svelte";

  interface Props {
    list: GatewayList;
    session: SessionInfo;
    onFailure: (e: unknown) => string | null;
    reload: () => Promise<void>;
  }
  let { list, session, onFailure, reload }: Props = $props();
  const changes = new Changes((e) => onFailure(e));

  const stand = $derived(updatesOf(list.groups));
  const release = $derived(list.release);
  let input = $state<HTMLInputElement | null>(null);
  /** The file on its way, and how much of it is there. */
  let sending = $state.raw<{ name: string; size: number } | null>(null);
  let sent = $state(0);
  let asking = $state(false);

  async function run(change: () => Promise<void>, message: () => string) {
    await changes.run(async () => {
      await change();
      await reload();
      changes.done = message();
      await tick();
      document.getElementById("updates-result")?.focus();
    });
  }
  function deposit() {
    const file = input?.files?.[0];
    if (file === undefined) {
      return;
    }
    void run(
      async () => {
        sent = 0;
        sending = { name: file.name, size: file.size };
        try {
          await gateways.addRelease(file, (bytes) => (sent = bytes));
        } finally {
          sending = null;
        }
      },
      () => t("updates.added", { version: release?.version ?? "" }),
    );
    // The same file can be chosen again.
    if (input !== null) {
      input.value = "";
    }
  }
  function order(whenIdle: boolean) {
    const machines = stand.updatable.map((m) => m.id);
    const serial = release?.serial;
    if (serial !== undefined) {
      void run(
        () => gateways.update(serial, machines, whenIdle),
        () => counted("updates.ordered", machines.length),
      );
    }
  }
  function cancel() {
    const machines = stand.waiting.map((m) => m.id);
    void run(
      () => gateways.cancelUpdates(machines),
      () => counted("updates.cancelled", machines.length),
    );
  }
  const systems = (platforms: readonly string[]) =>
    platforms.map((p) => t(`updates.platform.${p}` as Key)).join(", ");
</script>

<section class="card" aria-labelledby="titre-mises-a-jour">
  <div>
    <h2 id="titre-mises-a-jour">{t("updates.title")}</h2>
    <p class="muted">{t(release === undefined ? "updates.introNone" : "updates.intro")}</p>
  </div>
  <p id="updates-result" class={changes.done === "" ? "visually-hidden" : "good"} role="status" tabindex="-1">{changes.done}</p>
  {#if release !== undefined}
    <p>
      <strong>{t("updates.version", { version: release.version })}</strong>
      <span class="muted">
        {t("updates.about", { systems: systems(release.platforms), date: formatDate(release.added_at) })}
      </span>
    </p>
    {#if !release.signature_checked}<p class="muted">{t("updates.keyUnknown")}</p>{/if}
    <ul class="chips" aria-label={t("updates.stand")}>
      {#if stand.current > 0}<li class="chip good">{counted("updates.countCurrent", stand.current)}</li>{/if}
      {#if stand.updatable.length > 0}<li class="chip wait">{counted("updates.countReady", stand.updatable.length)}</li>{/if}
      {#if stand.underWay.length > 0}<li class="chip">{counted("updates.countUnderWay", stand.underWay.length)}</li>{/if}
      {#if stand.blocked > 0}<li class="chip bad">{counted("updates.countBlocked", stand.blocked)}</li>{/if}
    </ul>
    {#if stand.blocked > 0}<p class="muted">{t("updates.blockedHint")}</p>{/if}
  {/if}
  {#if sending !== null}
    <div class="field">
      <label for="updates-sending">{t("updates.sending", { file: sending.name })}</label>
      <progress id="updates-sending" class="sending" value={sent} max={sending.size}></progress>
    </div>
  {/if}
  <ChangeNotes {changes} {session} {onFailure} />
  <input type="file" hidden accept=".ostena" data-testid="release-file" bind:this={input} onchange={deposit} />
  <div class="actions">
    {#if release !== undefined && stand.updatable.length > 0}
      <button type="button" disabled={changes.busy} onclick={() => (asking = true)}
        >{counted("updates.all", stand.updatable.length)}</button
      >
    {/if}
    {#if stand.waiting.length > 0}
      <button type="button" class="secondary" disabled={changes.busy} onclick={cancel}
        >{counted("updates.cancel", stand.waiting.length)}</button
      >
    {/if}
    <button type="button" class="secondary" disabled={changes.busy} onclick={() => input?.click()}
      >{t(release === undefined ? "updates.add" : "updates.replace")}</button
    >
  </div>
</section>

{#if asking && release !== undefined}
  <UpdateDialog {release} machines={stand.updatable} name={null} onOrder={order} onClose={() => (asking = false)} />
{/if}
