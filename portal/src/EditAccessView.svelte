<script lang="ts">
  // One access in place (ADR-0052, section 5): its terms, which change in
  // one request, and the way to take it back.
  import { onMount, tick } from "svelte";
  import { rights } from "./api";
  import type { Protocol, RightItem, SessionInfo } from "./api";
  import ChangeNotes from "./ChangeNotes.svelte";
  import { Changes } from "./changes.svelte";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import TermsFields from "./TermsFields.svelte";
  import { keepTitle } from "./focus";
  import { t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { PROTOCOLS } from "./rights";
  import { accountOf, placeOf } from "./rights-words";
  import { Terms } from "./terms.svelte";

  interface Props {
    id: string;
    session: SessionInfo;
    onSaid: (text: string) => void;
    onFailure: (e: unknown) => string | null;
  }
  let { id, session, onSaid, onFailure }: Props = $props();
  const changes = new Changes((e) => onFailure(e));
  const terms = new Terms();

  let right = $state.raw<RightItem | null>(null);
  let offered = $state.raw<readonly Protocol[]>([]);
  let privileged = $state.raw<string[]>([]);
  let loaded = $state(false);
  let error = $state<string | null>(null);
  let dialog = $state<HTMLDialogElement | null>(null);
  let taking = $state(false);

  onMount(async () => {
    try {
      const [list, hours, networks] = await Promise.all([rights.list({}, { id }), rights.schedules(), rights.networks()]);
      const found = list.rights[0] ?? null;
      const all = found === null ? null : await rights.choices("where", {}, found.target.id);
      await keepTitle("titre-rights", () => {
        terms.schedules = hours;
        terms.networks = networks;
        if (found !== null) {
          terms.fill(found);
          const account = all?.accounts[0];
          const group = all?.account_groups[0];
          // What it opens today stays there, even if nothing answers it.
          offered = PROTOCOLS.filter((p) => group !== undefined || found.protocols.includes(p) || account?.protocols.includes(p));
          privileged = account?.privileged ? [account.account] : group?.privileged ? [group.name] : [];
        }
        right = found;
        loaded = true;
      });
    } catch (e) {
      error = onFailure(e);
    }
  });

  function leave(text: string) {
    onSaid(text);
    window.location.hash = "#rights";
  }

  function save(event: SubmitEvent) {
    event.preventDefault();
    const old = right;
    if (old === null) {
      return;
    }
    void changes.run(async () => {
      await terms.prepare();
      await rights.give({
        ...(old.subject.kind === "user" ? { user: old.subject.id } : { user_group: old.subject.id }),
        ...(old.target.kind === "account" ? { account: old.target.id } : { account_group: old.target.id }),
        ...terms.toRight(offered),
        replaces: old.id,
      });
      leave(t("rights.changed", { name: old.subject.display_name }));
    });
  }

  async function askTake() {
    taking = true;
    await tick();
    dialog?.showModal();
  }
  function take() {
    dialog?.close();
    const old = right;
    if (old !== null) {
      void changes.run(async () => {
        await rights.takeBack(old.id);
        leave(t("rights.taken", { name: old.subject.display_name }));
      });
    }
  }
</script>

<section class="stack edit-access" aria-labelledby="titre-rights">
  <a class="back" href="#rights"><Icon name="back" />{t("title.rights")}</a>
  <h1 id="titre-rights" tabindex="-1">{t("rights.editTitle")}</h1>
  {#if error}<ErrorNote code={error} />{/if}
  {#if !loaded}
    <p class="muted">{error === null ? t("app.loading") : ""}</p>
  {:else if right === null}
    <p class="lead">{t("rights.gone")}</p>
  {:else}
    {@const r = right}
    <p class="ends">
      <strong>{r.subject.display_name}</strong>
      <Icon name="path" />
      <span><strong>{placeOf(r)}</strong> <span class="muted">{accountOf(r)}</span></span>
    </p>
    <form class="stack" onsubmit={save}>
      {#if r.effect === "deny_functions"}
        <p>{t("rights.lessWhat", { what: r.functions.map((f) => t(`function.${f}` as Key)).join(", ") })}</p>
      {:else}
        <div class="card terms"><TermsFields {terms} {offered} {privileged} wrongEnd={changes.wrong("valid_until")} /></div>
      {/if}
      <ChangeNotes {changes} {session} {onFailure} />
      <div class="actions">
        {#if r.effect !== "deny_functions"}
          <button type="submit" disabled={changes.busy || terms.incomplete || terms.protocolsOf(offered).length === 0}>{t("rights.save")}</button>
        {/if}
        <a class="button secondary" href="#rights">{t("common.cancel")}</a>
        <button type="button" class="secondary risky" disabled={changes.busy} onclick={() => void askTake()}>{t("rights.take")}</button>
      </div>
      {#if r.effect !== "deny_functions"}<p class="hint">{t("rights.saveHint")}</p>{/if}
    </form>
  {/if}
</section>

{#if taking && right !== null}
  {@const r = right}
  <dialog class="confirm" bind:this={dialog} aria-labelledby="titre-retirer" onclose={() => (taking = false)}>
    <h2 id="titre-retirer">{t("rights.takeTitle")}</h2>
    <p>{t(r.effect === "allow" ? "rights.takeIntro" : "rights.liftIntro", { name: r.subject.display_name, target: placeOf(r) })}</p>
    <button type="button" class="wide" onclick={take}>{t("rights.take")}</button>
    <button type="button" class="link wide" onclick={() => dialog?.close()}>{t("common.cancel")}</button>
  </dialog>
{/if}
