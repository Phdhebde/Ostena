<script lang="ts">
  // One access in place (ADR-0052, section 5): a panel over the page it was
  // asked from, which stays as it was. Its terms, line by line; what was in
  // place next to what changes; one request, and the way to take it back.
  import { onMount, tick } from "svelte";
  import { may } from "./admin-nav";
  import { rights } from "./api";
  import type { Protocol, RightItem, SessionInfo } from "./api";
  import ChangeNotes from "./ChangeNotes.svelte";
  import { Changes } from "./changes.svelte";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import TermsFields from "./TermsFields.svelte";
  import { counted, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { PROTOCOLS } from "./rights";
  import { accountOf, placeOf } from "./rights-words";
  import { Terms } from "./terms.svelte";
  import { changedLines, snapshotOf } from "./terms-words";
  import type { Snapshot } from "./terms-words";

  interface Props {
    id: string;
    session: SessionInfo;
    onClose: () => void;
    /** Changed or taken back: what to say about it. */
    onChanged: (text: string) => void;
    onFailure: (e: unknown) => string | null;
  }
  let { id, session, onClose, onChanged, onFailure }: Props = $props();
  const changes = new Changes((e) => onFailure(e));
  const terms = new Terms();

  let right = $state.raw<RightItem | null>(null);
  let offered = $state.raw<readonly Protocol[]>([]);
  let privileged = $state.raw<string[]>([]);
  let before = $state.raw<Snapshot | null>(null);
  let loaded = $state(false);
  let error = $state<string | null>(null);
  let dialog: HTMLDialogElement;
  /** What the foot asks: to save, to take back, to leave what changed. */
  let foot = $state<"save" | "take" | "leave">("save");

  const count = $derived(before === null ? 0 : changedLines(before, snapshotOf(terms, offered), terms).length);
  const ready = $derived(count > 0 && !terms.incomplete && terms.protocolsOf(offered).length > 0);

  onMount(async () => {
    dialog.showModal();
    document.getElementById("titre-acces")?.focus();
    try {
      const [list, hours, networks] = await Promise.all([rights.list({}, { id }), rights.schedules(), rights.networks()]);
      const found = list.rights[0] ?? null;
      const all = found === null ? null : await rights.choices("where", {}, found.target.id);
      terms.schedules = hours;
      terms.networks = networks;
      if (found !== null) {
        terms.fill(found);
        const account = all?.accounts[0];
        const group = all?.account_groups[0];
        // What it opens today stays there, even if nothing answers it.
        offered = PROTOCOLS.filter((p) => group !== undefined || found.protocols.includes(p) || account?.protocols.includes(p));
        privileged = account?.privileged ? [account.account] : group?.privileged ? [group.name] : [];
        before = snapshotOf(terms, offered);
      }
      right = found;
      loaded = true;
    } catch (e) {
      error = onFailure(e);
    }
  });

  function save(event: SubmitEvent) {
    event.preventDefault();
    const old = right;
    if (old === null || !ready) {
      return;
    }
    foot = "save";
    void changes.run(async () => {
      await terms.prepare();
      await rights.give({
        ...(old.subject.kind === "user" ? { user: old.subject.id } : { user_group: old.subject.id }),
        ...(old.target.kind === "account" ? { account: old.target.id } : { account_group: old.target.id }),
        ...terms.toRight(offered),
        replaces: old.id,
      });
      onChanged(t("rights.changed", { name: old.subject.display_name }));
    });
  }

  function take() {
    const old = right;
    if (old !== null) {
      void changes.run(async () => {
        await rights.takeBack(old.id);
        onChanged(t("rights.taken", { name: old.subject.display_name }));
      });
    }
  }

  async function ask(what: "take" | "leave") {
    foot = what;
    await tick();
    document.getElementById("titre-pied")?.focus();
  }
  async function goBack() {
    foot = "save";
    await tick();
    document.getElementById("titre-acces")?.focus();
  }
  /** Nothing chosen is lost without a word. */
  function leave() {
    if (count > 0 && foot !== "leave") {
      void ask("leave");
    } else {
      dialog.close();
    }
  }
</script>

<dialog
  class="sheet access-panel"
  bind:this={dialog}
  onclose={onClose}
  oncancel={(e) => {
    if (count > 0 && foot !== "leave") {
      e.preventDefault();
      void ask("leave");
    }
  }}
  aria-labelledby="titre-acces"
>
  <button type="button" class="round close" aria-label={t("common.close")} onclick={leave}><Icon name="close" /></button>
  <h2 id="titre-acces" tabindex="-1">{t("rights.editTitle")}</h2>
  {#if error}<ErrorNote code={error} />{/if}
  {#if !loaded}
    <p class="muted">{error === null ? t("app.loading") : ""}</p>
  {:else if right === null}
    <p class="lead">{t("rights.gone")}</p>
  {:else}
    {@const r = right}
    {@const fixed = r.effect === "deny_functions"}
    <div class="ends">
      <strong>{r.subject.display_name}</strong>
      <Icon name="path" />
      <span><strong>{placeOf(r)}</strong> <span class="muted">{accountOf(r)}</span></span>
    </div>
    {#if r.subject.kind === "group"}
      <p class="for-all"><Icon name="users" /><span>{t("rights.forGroup", { name: r.subject.display_name })}</span></p>
    {/if}
    <form onsubmit={save}>
      {#if fixed}
        <p>{t("rights.lessWhat", { what: r.functions.map((f) => t(`function.${f}` as Key)).join(", ") })}</p>
      {:else if before !== null}
        <TermsFields {terms} {offered} {privileged} {before} wrongEnd={changes.wrong("valid_until")} />
      {/if}
      <ChangeNotes {changes} {session} {onFailure} />
      <div class="panel-foot">
        {#if foot === "take"}
          <h3 id="titre-pied" tabindex="-1">{t("rights.takeTitle")}</h3>
          <p>{t(r.effect === "allow" ? "rights.takeIntro" : "rights.liftIntro", { name: r.subject.display_name, target: placeOf(r) })}</p>
          <div class="actions">
            <button type="button" class="danger" disabled={changes.busy} onclick={take}>{t("rights.take")}</button>
            <button type="button" class="secondary" onclick={() => void goBack()}>{t("common.cancel")}</button>
          </div>
        {:else if foot === "leave"}
          <h3 id="titre-pied" tabindex="-1">{t("rights.leaveTitle")}</h3>
          <div class="actions">
            <button type="submit" disabled={changes.busy || !ready}>{t("rights.save")}</button>
            <button type="button" class="secondary" onclick={() => dialog.close()}>{t("rights.leave")}</button>
            <button type="button" class="link" onclick={() => void goBack()}>{t("rights.stay")}</button>
          </div>
        {:else}
          {#if !fixed}
            <p role="status" class:muted={count === 0}>
              {#if count === 0}{t("rights.unchanged")}{:else}<strong>{counted("rights.changes", count)}</strong> {t("rights.saveHint")}{/if}
            </p>
          {/if}
          <div class="actions">
            {#if !fixed}<button type="submit" disabled={changes.busy || !ready}>{t("rights.save")}</button>{/if}
            {#if may(session, "accesses.withdraw")}
              <button type="button" class="secondary risky" disabled={changes.busy} onclick={() => void ask("take")}>{t("rights.take")}</button>
            {/if}
          </div>
        {/if}
      </div>
    </form>
  {/if}
</dialog>
