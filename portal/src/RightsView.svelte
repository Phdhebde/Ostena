<script lang="ts">
  // Who may go where (ADR-0052, section 5), for the role policy: the list,
  // the one sentence that gives an access, and the question "may they?".
  import { onMount } from "svelte";
  import { currentSession, people, rights } from "./api";
  import type { RightItem, ScheduleItem, SessionInfo } from "./api";
  import ChangeNotes from "./ChangeNotes.svelte";
  import { Changes } from "./changes.svelte";
  import CheckView from "./CheckView.svelte";
  import ErrorNote from "./ErrorNote.svelte";
  import GiveView from "./GiveView.svelte";
  import Icon from "./Icon.svelte";
  import Segmented from "./Segmented.svelte";
  import { counted, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { FILTERS, endsSoon, pageOf, shownRights } from "./rights";
  import type { RightsFilter } from "./rights";
  import { accountOf, endOf, hoursOf, placeOf } from "./rights-words";

  interface Props {
    /** What follows the view in the address. */
    page: string;
    session: SessionInfo;
    /** What was just done, told once. */
    said: string;
    onSaid: (text: string) => void;
    onSession: (s: SessionInfo) => void;
    onFailure: (e: unknown) => string | null;
  }
  let { page, session, said, onSaid, onSession, onFailure }: Props = $props();
  const changes = new Changes((e) => onFailure(e));

  let asked = $derived(pageOf(page));
  let mayGive = $derived(session.roles.includes("policy"));
  let list = $state.raw<RightItem[] | null>(null);
  let schedules = $state.raw<ScheduleItem[]>([]);
  let truncated = $state(false);
  let error = $state<string | null>(null);
  let search = $state("");
  let filter = $state<RightsFilter>("all");
  const now = Math.floor(Date.now() / 1000);
  let shown = $derived(shownRights(list ?? [], filter, search, now));

  async function load() {
    if (!mayGive || asked.kind !== "list") {
      return;
    }
    try {
      const [answer, hours] = await Promise.all([rights.list(), rights.schedules()]);
      schedules = hours;
      truncated = answer.truncated;
      list = answer.rights;
    } catch (e) {
      error = onFailure(e);
    }
  }
  onMount(() => {
    void load();
    // Told once: gone with the list.
    return asked.kind === "list" ? () => onSaid("") : undefined;
  });

  /** An administrator gives themself the role: the advice about it, if
   *  any, is told as for anyone. */
  function takeRole() {
    void changes.run(async (despite) => {
      await people.setRole(session.user, "policy", true, despite);
      const next = await currentSession();
      if (next !== null) {
        onSession(next);
        await load();
      }
    });
  }
</script>

{#if !mayGive}
  <section class="narrow" aria-labelledby="titre-rights">
    <h1 id="titre-rights" tabindex="-1">{t("title.rights")}</h1>
    <p class="lead">{t("rights.needRole")}</p>
    <p>{t("rights.needRoleWhy")}</p>
    <ChangeNotes {changes} {session} {onFailure} />
    <div class="actions">
      <button type="button" disabled={changes.busy} onclick={takeRole}>{t("rights.takeRole")}</button>
      <a class="button secondary" href="#people">{t("rights.toPeople")}</a>
    </div>
  </section>
{:else if asked.kind === "new" || asked.kind === "edit"}
  <GiveView {asked} {session} {onSaid} {onFailure} />
{:else if asked.kind === "check"}
  <CheckView {asked} {onFailure} />
{:else}
  <section class="stack" aria-labelledby="titre-rights">
    <div class="heading">
      <h1 id="titre-rights" tabindex="-1">{t("rights.title")}</h1>
      <a class="button" href="#rights/new"><Icon name="plus" />{t("rights.give")}</a>
    </div>
    <p class={said === "" ? "visually-hidden" : "good"} role="status">{said}</p>
    <div class="heading">
      <div class="search rights-search">
        <label class="visually-hidden" for="rights-search">{t("rights.search")}</label>
        <Icon name="search" />
        <input id="rights-search" type="search" maxlength="64" placeholder={t("rights.searchHint")} bind:value={search} />
      </div>
      <div class="actions">
        {#if session.roles.includes("admin")}<a class="button link" href="#suspended">{t("title.suspended")}</a>{/if}
        <a class="button secondary" href="#rights/check">{t("rights.check")}</a>
      </div>
    </div>
    <Segmented
      legend={t("people.show")}
      name="rights-filter"
      value={filter}
      options={FILTERS.map((f) => ({ value: f, label: t(`rights.filter.${f}` as Key) }))}
      onChange={(f) => (filter = f)}
    />
    {#if error}<ErrorNote code={error} />{/if}
    <p class="visually-hidden" role="status">{list === null ? "" : counted("rights.found", shown.length)}</p>
    {#if list === null}
      <p class="muted">{error === null ? t("app.loading") : ""}</p>
    {:else if shown.length === 0}
      <p class="lead">{t(list.length === 0 ? "rights.none" : "admin.noMatch")}</p>
    {:else}
      <ul class="lines rights-list">
        {#each shown as r (r.id)}
          {@const what = { name: r.subject.display_name, target: placeOf(r) }}
          <li class="line">
            <span class="line-text"><span class="line-name">{r.subject.display_name}</span></span>
            <span class="to"><Icon name="back" /></span>
            <span class="line-text">
              <span class="line-name">{placeOf(r)}</span>
              <span class="muted">{accountOf(r)}</span>
            </span>
            <span class="line-text">
              {#if r.effect !== "allow"}
                <span><span class="chip bad"><Icon name="close" />{t(r.effect === "deny" ? "rights.denied" : "rights.less")}</span></span>
                {#if r.valid_until !== undefined}<span class="muted">{endOf(r.valid_until)}</span>{/if}
              {:else}
                {#if endsSoon(r, now)}
                  <span><span class="chip wait"><Icon name="clock" />{t("rights.soon")}</span></span>
                {/if}
                <span>{endOf(r.valid_until)}</span>
                {#if r.on_request}<span class="muted">{t("rights.onRequest")}</span>{/if}
                {#if r.schedule !== undefined}<span class="muted">{hoursOf(r.schedule, schedules)}</span>{/if}
              {/if}
            </span>
            <a class="button secondary" href={`#rights/edit:${r.id}`} aria-label={t("rights.editLabel", what)}>{t("rights.edit")}</a>
          </li>
        {/each}
      </ul>
      {#if truncated}<p class="hint">{t("rights.truncated")}</p>{/if}
    {/if}
  </section>
{/if}
