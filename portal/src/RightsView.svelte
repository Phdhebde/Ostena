<script lang="ts" module>
  const LOOKS = ["map", "list"] as const;
  /** The look last chosen; the list where the map has no room. */
  const kept: { look: (typeof LOOKS)[number] } = {
    look: window.matchMedia("(min-width: 64rem)").matches ? "map" : "list",
  };
</script>

<script lang="ts">
  // Who may go where (ADR-0052, section 5), for the role policy: the list,
  // drawn or listed, several accesses changed at once, and the pages that
  // give one, change it, or ask "may they?".
  import { onMount, tick } from "svelte";
  import { currentSession, people, rights } from "./api";
  import type { RightItem, ScheduleItem, SessionInfo } from "./api";
  import { Batch } from "./batch.svelte";
  import ChangeNotes from "./ChangeNotes.svelte";
  import { Changes } from "./changes.svelte";
  import CheckView from "./CheckView.svelte";
  import EditAccessView from "./EditAccessView.svelte";
  import ErrorNote from "./ErrorNote.svelte";
  import GiveView from "./GiveView.svelte";
  import Icon from "./Icon.svelte";
  import Paged from "./Paged.svelte";
  import ReauthDialog from "./ReauthDialog.svelte";
  import RightsMap from "./RightsMap.svelte";
  import Segmented from "./Segmented.svelte";
  import { counted, formatDate, refusalMessage, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { FILTERS, endsSoon, pageOf, shownRights, withEnd } from "./rights";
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

  const DAY = 86_400;
  let look = $state(kept.look);
  let chosen = $state.raw<ReadonlySet<string>>(new Set());
  /** Those chosen, among what is shown: nothing out of sight changes. */
  const picked = $derived(shown.filter((r) => chosen.has(r.id)));
  /** The core changes no rule that only takes functions away. */
  const lasting = $derived(picked.filter((r) => r.effect !== "deny_functions"));
  let action = $state<"take" | "end" | null>(null);
  let end = $state("90");
  let dialog = $state<HTMLDialogElement | null>(null);
  const batch = new Batch<RightItem>((e) => onFailure(e));
  let done = $state("");
  const told = $derived(done === "" ? said : done);

  function choose(some: readonly RightItem[], on: boolean) {
    const next = new Set(chosen);
    for (const r of some) {
      if (on) {
        next.add(r.id);
      } else {
        next.delete(r.id);
      }
    }
    chosen = next;
    done = "";
  }
  async function ask(what: "take" | "end") {
    action = what;
    await tick();
    dialog?.showModal();
  }
  function confirm(event: SubmitEvent) {
    event.preventDefault();
    const what = action;
    const until = end === "none" ? undefined : Math.floor(Date.now() / 1000) + Number(end) * DAY;
    dialog?.close();
    void batch.run(
      what === "take" ? picked : lasting,
      async (r) => {
        await (what === "take" ? rights.takeBack(r.id) : rights.give(withEnd(r, until)));
      },
      async () => {
        done = counted(what === "take" ? "rights.many.taken" : "rights.many.ended", batch.done.length);
        chosen = new Set(batch.refused.map(({ item }) => item.id));
        await load();
        document.getElementById("rights-result")?.focus();
      },
    );
  }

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
{:else if asked.kind === "new"}
  <GiveView {asked} {session} {onFailure} />
{:else if asked.kind === "edit"}
  <EditAccessView id={asked.id} {session} {onSaid} {onFailure} />
{:else if asked.kind === "check"}
  <CheckView {asked} {onFailure} />
{:else}
  <section class="stack" aria-labelledby="titre-rights">
    <div class="heading">
      <h1 id="titre-rights" tabindex="-1">{t("title.rights")}</h1>
      <div class="actions">
        <a class="button secondary" href="#rights/check">{t("rights.check")}</a>
        <a class="button" href="#rights/new"><Icon name="plus" />{t("give.title")}</a>
      </div>
    </div>
    <p id="rights-result" class={told === "" ? "visually-hidden" : "outcome"} role="status" tabindex="-1">{told}</p>
    {#if batch.refused.length > 0 && !batch.running}
      <ul class="error">
        {#each batch.refused as { item, code } (item.id)}
          <li>{item.subject.display_name}, {placeOf(item)} : {refusalMessage(code)} <span class="code">({code})</span></li>
        {/each}
      </ul>
    {/if}
    <div class="search">
      <label class="visually-hidden" for="rights-search">{t("rights.search")}</label>
      <Icon name="search" />
      <input id="rights-search" type="search" maxlength="64" placeholder={t("rights.searchHint")} bind:value={search} />
    </div>
    <div class="list-bar">
      {#if batch.running}
        <div class="picked" role="group" aria-label={t("rights.many.actions")}>
          <label class="picked-count" for="rights-progress">{t("people.many.running", { done: batch.tried, total: batch.total })}</label>
          <progress id="rights-progress" value={batch.tried} max={batch.total}></progress>
          <button type="button" onclick={() => batch.stop()}>{t("people.many.stop")}</button>
        </div>
      {:else if picked.length > 0 && look === "list"}
        <div class="picked" role="group" aria-label={t("rights.many.actions")}>
          <p class="picked-count" role="status">{counted("rights.many.chosen", picked.length)}</p>
          {#if picked.length < shown.length}
            <button type="button" class="picked-all" onclick={() => (chosen = new Set(shown.map((r) => r.id)))}
              >{t("people.many.all", { total: shown.length })}</button
            >
          {/if}
          <button type="button" onclick={() => void ask("end")}><Icon name="clock" />{t("rights.many.end")}</button>
          <button type="button" onclick={() => void ask("take")}><Icon name="minus" />{t("admin.remove")}</button>
          <button type="button" class="round" aria-label={t("people.many.none")} onclick={() => (chosen = new Set())}><Icon name="close" /></button>
        </div>
      {:else}
        <div class="actions">
          <Segmented
            legend={t("people.show")}
            name="rights-filter"
            value={filter}
            options={FILTERS.map((f) => ({ value: f, label: t(`rights.filter.${f}` as Key) }))}
            onChange={(f) => (filter = f)}
          />
          {#if session.roles.includes("admin")}<a href="#suspended">{t("title.suspended")}</a>{/if}
        </div>
        <Segmented
          legend={t("map.look")}
          name="rights-look"
          value={look}
          options={LOOKS.map((l) => ({ value: l, label: t(`map.look.${l}`) }))}
          onChange={(l) => {
            look = l;
            kept.look = l;
          }}
        />
      {/if}
    </div>
    {#if error}<ErrorNote code={error} />{/if}
    <p class="visually-hidden" role="status">{list === null ? "" : counted("rights.found", shown.length)}</p>
    {#if list === null}
      <p class="muted">{error === null ? t("app.loading") : ""}</p>
    {:else if shown.length === 0}
      <p class="lead">{t(list.length === 0 ? "rights.none" : "admin.noMatch")}</p>
    {:else if look === "map"}
      <RightsMap {shown} {schedules} />
    {:else}
      <Paged items={shown} label={t("rights.pages")}>
        {#snippet children(part)}
          {@const here = part.filter((r) => chosen.has(r.id)).length}
          <div class="card list-card">
            <table class="list-table">
              <thead>
                <tr>
                  <th scope="col" class="pick">
                    <label>
                      <input
                        type="checkbox"
                        aria-label={t("people.many.page")}
                        checked={here === part.length}
                        indeterminate={here > 0 && here < part.length}
                        disabled={batch.running}
                        onchange={(e) => choose(part, e.currentTarget.checked)}
                      />
                    </label>
                  </th>
                  <th scope="col">{t("rights.who")}</th>
                  <th scope="col">{t("rights.where")}</th>
                  <th scope="col" class="wide-only">{t("rights.when")}</th>
                  <th scope="col" class="wide-only">{t("rights.until")}</th>
                  <th scope="col" class="wide-only">{t("rights.lastUse")}</th>
                  <th scope="col"><span class="visually-hidden">{t("rights.edit")}</span></th>
                </tr>
              </thead>
              <tbody>
                {#each part as r (r.id)}
                  {@const what = { name: r.subject.display_name, target: placeOf(r) }}
                  <tr class:picked-row={chosen.has(r.id)}>
                    <td class="pick">
                      <label>
                        <input
                          type="checkbox"
                          aria-label={t("rights.many.choose", what)}
                          checked={chosen.has(r.id)}
                          disabled={batch.running}
                          onchange={(e) => choose([r], e.currentTarget.checked)}
                        />
                      </label>
                    </td>
                    <th scope="row">
                      <strong>{r.subject.display_name}</strong>
                      {#if r.subject.kind === "group"}<span class="muted">{t("give.group")}</span>{/if}
                    </th>
                    <td><strong>{placeOf(r)}</strong> <span class="muted">{accountOf(r)}</span></td>
                    <td class="wide-only">
                      {#if r.effect !== "allow"}
                        <span class="chip bad"><Icon name="close" />{t(r.effect === "deny" ? "rights.denied" : "rights.less")}</span>
                      {:else if r.on_request}
                        {t("rights.onRequest")}
                      {:else}
                        {r.schedule === undefined ? t("terms.anytime") : hoursOf(r.schedule, schedules)}
                      {/if}
                    </td>
                    <td class="wide-only">
                      {endOf(r.valid_until)}
                      {#if endsSoon(r, now)}<span class="chip wait"><Icon name="clock" />{t("rights.soon")}</span>{/if}
                    </td>
                    <td class="wide-only muted">{r.last_used_at === undefined ? t("people.never") : formatDate(r.last_used_at)}</td>
                    <td class="last">
                      <a class="button secondary" href={`#rights/edit:${r.id}`} aria-label={t("rights.editLabel", what)}>{t("rights.edit")}</a>
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/snippet}
      </Paged>
      {#if truncated}<p class="hint">{t("rights.truncated")}</p>{/if}
    {/if}
  </section>
{/if}

{#if batch.pending}
  <ReauthDialog {session} onDone={() => batch.confirmed()} onCancel={() => batch.stop()} {onFailure} />
{/if}

{#if action !== null}
  <dialog class="confirm" bind:this={dialog} aria-labelledby="titre-plusieurs" onclose={() => (action = null)}>
    <form onsubmit={confirm}>
      <h2 id="titre-plusieurs">{action === "take" ? counted("rights.many.take", picked.length) : counted("rights.many.endTitle", lasting.length)}</h2>
      <p>{t(action === "take" ? "rights.many.takeIntro" : "rights.many.endIntro")}</p>
      {#if action === "end"}
        <div class="field">
          <label for="many-end">{t("rights.until")}</label>
          <select id="many-end" bind:value={end}>
            {#each ["30", "90", "365"] as n (n)}
              <option value={n}>{t("rights.untilDay", { when: formatDate(now + Number(n) * DAY) })}</option>
            {/each}
            <option value="none">{t("rights.noEnd")}</option>
          </select>
        </div>
      {/if}
      <button type="submit" class="wide" disabled={action === "end" && lasting.length === 0}>{t(action === "take" ? "admin.remove" : "rights.save")}</button>
      <button type="button" class="link wide" onclick={() => dialog?.close()}>{t("common.cancel")}</button>
    </form>
  </dialog>
{/if}
