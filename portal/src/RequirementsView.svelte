<script lang="ts">
  // What the requests and the sessions require (ADR-0068): everywhere, then
  // on a destination or a group of accounts. The core keeps the strictest.
  import { onMount, tick } from "svelte";
  import { requirements } from "./api";
  import type { Required, Requirement, SessionInfo } from "./api";
  import ChangeNotes from "./ChangeNotes.svelte";
  import { Changes } from "./changes.svelte";
  import { findAccountGroups, findDestinations } from "./choices";
  import type { Choice } from "./choices";
  import ErrorNote from "./ErrorNote.svelte";
  import Finder from "./Finder.svelte";
  import Icon from "./Icon.svelte";
  import ListPages from "./ListPages.svelte";
  import Segmented from "./Segmented.svelte";
  import { t } from "./i18n.svelte";
  import { Listing } from "./listing.svelte";

  interface Props {
    session: SessionInfo;
    onFailure: (e: unknown) => string | null;
  }
  let { session, onFailure }: Props = $props();
  const changes = new Changes((e) => onFailure(e));

  const USUAL: Required = { approvals: 1, ticket: false, supervised: false };
  type Kind = "resource" | "account_group";
  /** What applies everywhere; `null` until it is read. */
  let everywhere = $state.raw<Required | null>(null);
  const list = new Listing<Requirement>(async (part) => {
    // The first one of all, when there is one, applies everywhere.
    const first = (await requirements.list({ limit: 1 })).requirements[0];
    const general = first !== undefined && first.resource === undefined && first.account_group === undefined;
    everywhere = general ? first : USUAL;
    const hidden = general && (part.search ?? "").trim() === "" ? 1 : 0;
    const found = await requirements.list({ ...part, offset: (part.offset ?? 0) + hidden });
    return { items: found.requirements, total: found.total - hidden };
  }, (e) => onFailure(e));

  /** What is being set; `on` is `null` for everywhere. */
  interface Draft {
    kind: Kind | null;
    on: Choice | null;
    /** The scope is known, only what it requires changes. */
    fixed: boolean;
    two: boolean;
    ticket: boolean;
    supervised: boolean;
  }
  let draft = $state<Draft | null>(null);
  let removing = $state.raw<Requirement | null>(null);
  let dialog = $state<HTMLDialogElement | null>(null);

  onMount(() => {
    void list.load();
    return () => list.stop();
  });

  const nameOf = (r: Requirement) => (r.resource ?? r.account_group)?.display_name ?? t("requirements.everything");
  const asksOf = (r: Required) => [
    ...(r.approvals > 1 ? [t("requirements.two")] : []),
    ...(r.ticket ? [t("requirements.ticket")] : []),
    ...(r.supervised ? [t("requirements.supervised")] : []),
  ];

  async function edit(kind: Kind | null, r: Requirement | Required | null) {
    changes.done = "";
    changes.error = null;
    const of = r !== null && kind !== null ? (r as Requirement)[kind] : undefined;
    draft = {
      kind,
      on: of === undefined ? null : { id: of.id, name: of.display_name, hint: t(`requirements.on.${kind ?? "resource"}`), icon: "server" },
      fixed: r !== null,
      two: (r?.approvals ?? 1) > 1,
      ticket: r?.ticket ?? false,
      supervised: r?.supervised ?? false,
    };
    await tick();
    document.getElementById("titre-exigence")?.focus();
  }

  async function set(on: { resource?: string; account_group?: string }, required: Required, message: string) {
    await changes.run(async () => {
      await requirements.set(on, required);
      draft = null;
      await list.load();
      changes.done = message;
      await tick();
      document.getElementById("requirements-result")?.focus();
    });
  }
  function save(event: SubmitEvent) {
    event.preventDefault();
    const d = draft;
    if (d === null || (d.kind !== null && d.on === null)) {
      return;
    }
    const required = { approvals: d.two ? 2 : 1, ticket: d.ticket, supervised: d.supervised };
    const name = d.on?.name ?? t("requirements.everything");
    const on = d.kind === null || d.on === null ? {} : { [d.kind]: d.on.id };
    void set(on, required, t("requirements.done", { name }));
  }
  async function askRemove(r: Requirement) {
    removing = r;
    await tick();
    dialog?.showModal();
  }
  function remove(event: SubmitEvent) {
    event.preventDefault();
    const r = removing;
    dialog?.close();
    if (r !== null) {
      const on = r.resource === undefined ? { account_group: r.account_group?.id ?? "" } : { resource: r.resource.id };
      void set(on, USUAL, t("requirements.removed", { name: nameOf(r) }));
    }
  }
  const nothing = $derived(draft !== null && !draft.two && !draft.ticket && !draft.supervised);
</script>

{#snippet asks(r: Required)}
  <span class="chips">{#each asksOf(r) as one (one)}<span class="chip">{one}</span>{/each}</span>
{/snippet}

<section class="stack" aria-labelledby="titre-requirements">
  <div class="heading">
    <h1 id="titre-requirements" tabindex="-1">{t("title.requirements")}</h1>
    {#if draft === null}
      <button type="button" onclick={() => void edit("resource", null)}><Icon name="plus" />{t("requirements.new")}</button>
    {/if}
  </div>
  <p class="lead">{t("requirements.intro")}</p>
  <p id="requirements-result" class={changes.done === "" ? "visually-hidden" : "outcome"} role="status" tabindex="-1">{changes.done}</p>
  {#if list.error}<ErrorNote code={list.error} />{/if}

  {#if draft !== null}
    <form class="card stack" aria-labelledby="titre-exigence" onsubmit={save}>
      <h2 id="titre-exigence" tabindex="-1">{t(draft.fixed ? "requirements.edit" : "requirements.new")}</h2>
      {#if draft.kind === null}
        <p><strong>{t("requirements.everything")}</strong> · {t("requirements.everything.why")}</p>
      {:else if draft.fixed}
        <p><strong>{draft.on?.name}</strong> · {draft.on?.hint}</p>
      {:else}
        <Segmented
          legend={t("requirements.on")}
          name="requirement-on"
          value={draft.kind}
          options={(["resource", "account_group"] as const).map((k) => ({ value: k, label: t(`requirements.on.${k}`) }))}
          onChange={(k) => {
            if (draft !== null) {
              draft.kind = k;
              draft.on = null;
            }
          }}
        />
        {#key draft.kind}
          <Finder
            label={t(draft.kind === "resource" ? "requirements.destination" : "requirements.group")}
            find={draft.kind === "resource" ? findDestinations : findAccountGroups}
            chosen={draft.on}
            onChange={(c) => {
              if (draft !== null) {
                draft.on = c;
              }
            }}
            {onFailure}
          />
        {/key}
      {/if}
      <fieldset class="roles">
        <legend>{t("requirements.asks")}</legend>
        <label
          ><input type="checkbox" bind:checked={draft.two} /><span
            >{t("requirements.two")}<br /><span class="hint">{t("requirements.two.why")}</span></span
          ></label
        >
        <label
          ><input type="checkbox" bind:checked={draft.ticket} /><span
            >{t("requirements.ticket")}<br /><span class="hint">{t("requirements.ticket.why")}</span></span
          ></label
        >
        <label
          ><input type="checkbox" bind:checked={draft.supervised} /><span
            >{t("requirements.supervised")}<br /><span class="hint">{t("requirements.supervised.why")}</span></span
          ></label
        >
      </fieldset>
      <p class="hint">{t(draft.fixed && nothing ? "requirements.usualDone" : "requirements.kept")}</p>
      <ChangeNotes {changes} {session} {onFailure} />
      <div class="actions">
        <button type="submit" disabled={changes.busy || (draft.kind !== null && draft.on === null) || (!draft.fixed && nothing)}
          >{t("requirements.save")}</button
        >
        <button type="button" class="link" onclick={() => (draft = null)}>{t("common.cancel")}</button>
      </div>
    </form>
  {:else}
    <ChangeNotes {changes} {session} {onFailure} />
    {#if everywhere === null || list.items === null}
      <p class="muted">{list.error === null ? t("app.loading") : ""}</p>
    {:else}
      {@const general = everywhere}
      <section class="card requirement" aria-labelledby="titre-partout">
        <div class="line-text">
          <h2 id="titre-partout">{t("requirements.everything")}</h2>
          {#if asksOf(general).length === 0}<p class="muted">{t("requirements.usual")}</p>{:else}{@render asks(general)}{/if}
        </div>
        <button
          type="button"
          class="secondary"
          aria-label={t("requirements.changeLabel", { name: t("requirements.everything") })}
          onclick={() => void edit(null, general)}>{t("requirements.change")}</button
        >
      </section>

      <h2 id="titre-autres">{t("requirements.others")}</h2>
      <p class="muted">{t("requirements.strictest")}</p>
      {#if list.total > 10 || list.search !== ""}
        <div class="search">
          <label class="visually-hidden" for="requirements-search">{t("requirements.search")}</label>
          <Icon name="search" />
          <input
            id="requirements-search"
            type="search"
            maxlength="64"
            placeholder={t("requirements.searchHint")}
            bind:value={list.search}
            oninput={() => list.typed()}
          />
        </div>
      {/if}
      {#if list.items.length === 0}
        <p class="card soft">{t(list.search.trim() === "" ? "requirements.none" : "admin.noMatch")}</p>
      {:else}
        <ul class="card lines" aria-labelledby="titre-autres">
          {#each list.items as r (`${r.resource?.id ?? ""}/${r.account_group?.id ?? ""}`)}
            <li class="farm-line">
              <span class="line-text">
                <strong>{nameOf(r)}</strong>
                <span class="muted small">{t(`requirements.on.${r.resource === undefined ? "account_group" : "resource"}`)}</span>
                {@render asks(r)}
              </span>
              <span class="actions">
                <button
                  type="button"
                  class="secondary"
                  aria-label={t("requirements.changeLabel", { name: nameOf(r) })}
                  onclick={() => void edit(r.resource === undefined ? "account_group" : "resource", r)}>{t("requirements.change")}</button
                >
                <button type="button" class="link" aria-label={t("requirements.removeLabel", { name: nameOf(r) })} onclick={() => void askRemove(r)}
                  >{t("requirements.remove")}</button
                >
              </span>
            </li>
          {/each}
        </ul>
        <ListPages {list} label={t("requirements.pages")} />
      {/if}
    {/if}
  {/if}
</section>

{#if removing !== null}
  <dialog class="confirm" bind:this={dialog} aria-labelledby="titre-retirer" onclose={() => (removing = null)}>
    <form onsubmit={remove}>
      <h2 id="titre-retirer">{t("requirements.removeTitle", { name: nameOf(removing) })}</h2>
      <p>{t("requirements.removeWhy")}</p>
      <button type="submit" class="wide">{t("requirements.remove")}</button>
      <button type="button" class="link wide" onclick={() => dialog?.close()}>{t("common.cancel")}</button>
    </form>
  </dialog>
{/if}
