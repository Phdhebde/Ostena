<script lang="ts" module>
  import type { PeopleFilter } from "./api";

  /** What the list shows, kept while a person's page is read. */
  const kept: { search: string; filter: PeopleFilter; page: number; size: number } = {
    search: "",
    filter: "all",
    page: 1,
    size: 25,
  };
</script>

<script lang="ts">
  // The people (ADR-0052, ADR-0056), for the role admin: who they are, what
  // they may open, what they administer. By pages; several can be chosen, on
  // several pages, and changed together.
  import { onMount, tick, untrack } from "svelte";
  import { people } from "./api";
  import type { PersonItem, SessionInfo, UserGroupItem } from "./api";
  import { Batch } from "./batch.svelte";
  import type { Refused } from "./batch.svelte";
  import type { Choice } from "./choices";
  import { findTeams, personChoice, teamChoice } from "./choices";
  import Finder from "./Finder.svelte";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import Pages from "./Pages.svelte";
  import ReauthDialog from "./ReauthDialog.svelte";
  import Segmented from "./Segmented.svelte";
  import { counted, formatCount, formatDate, formatDay, daysFromToday, hasText, refusalMessage, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { pagesIn } from "./pages";
  import { may } from "./admin-nav";
  import { namesOf } from "./administration-words";
  import { initialsOf } from "./people";
  import { choosePeople } from "./rights";

  interface Props {
    /** Those whose invitation is over, as the address asks. */
    first: PeopleFilter | null;
    session: SessionInfo;
    onFailure: (e: unknown) => string | null;
  }
  let { first, session, onFailure }: Props = $props();
  const opening = untrack(() => first);
  if (opening !== null) {
    Object.assign(kept, { search: "", filter: opening, page: 1 });
  }

  const FILTERS: readonly PeopleFilter[] = ["all", "roles", "invited", "expired", "inactive", "disabled"];
  let search = $state(kept.search);
  let filter = $state<PeopleFilter>(kept.filter);
  let page = $state(kept.page);
  let size = $state(kept.size);
  let list = $state.raw<PersonItem[] | null>(null);
  let total = $state(0);
  let error = $state<string | null>(null);
  let timer: number | undefined;
  let asked = 0;

  /** Those chosen, by id: they stay chosen on the other pages. */
  let chosen = $state.raw<ReadonlyMap<string, PersonItem>>(new Map());
  let gathering = $state(false);
  let groups = $state.raw<UserGroupItem[] | null>(null);
  type Action = "join" | "leave" | "disable";
  let action = $state<Action | null>(null);
  let group = $state.raw<Choice | null>(null);
  let reason = $state("");
  let dialog = $state<HTMLDialogElement | null>(null);
  // Its functions are called later, with what the page is then.
  const batch = new Batch<PersonItem>((e) => onFailure(e));
  /** What was done, and how to undo it. */
  let result = $state.raw<{ text: string; undo: (() => void) | null } | null>(null);
  let refused = $state.raw<Refused<PersonItem>[]>([]);

  async function load() {
    asked += 1;
    const mine = asked;
    Object.assign(kept, { search, filter, page, size });
    try {
      const answer = await people.list(search.trim(), filter, (page - 1) * size, size);
      // Only the answer to what is on the page.
      if (mine !== asked) {
        return;
      }
      if (answer.people.length === 0 && page > 1) {
        // Fewer people than before: the last page there is.
        page = pagesIn(answer.total, size);
        void load();
        return;
      }
      list = answer.people;
      total = answer.total;
      error = null;
      // The chosen ones as they are now.
      if (list.some((p) => chosen.has(p.id))) {
        const now = new Map(chosen);
        for (const p of list) {
          if (now.has(p.id)) {
            now.set(p.id, p);
          }
        }
        chosen = now;
      }
    } catch (e) {
      if (mine === asked) {
        error = onFailure(e);
      }
    }
  }
  function typed() {
    window.clearTimeout(timer);
    timer = window.setTimeout(() => {
      page = 1;
      void load();
    }, 250);
  }
  async function turn(to: number) {
    page = to;
    await load();
    document.getElementById("titre-people")?.scrollIntoView({ block: "nearest" });
  }
  onMount(() => {
    void load();
    return () => window.clearTimeout(timer);
  });

  /** The day of the last login: its date once it is an old one. */
  const visitOf = (at: number) => (daysFromToday(at) > -7 ? formatDay(at) : formatDate(at));

  const here = $derived((list ?? []).filter((p) => chosen.has(p.id)).length);

  function choose(some: readonly PersonItem[], on: boolean) {
    const next = new Map(chosen);
    for (const p of some) {
      if (on) {
        next.set(p.id, p);
      } else {
        next.delete(p.id);
      }
    }
    chosen = next;
    result = null;
    refused = [];
  }

  /** Everyone the search finds, on every page. */
  async function chooseAll() {
    gathering = true;
    try {
      const all: PersonItem[] = [];
      for (let more = true; more; ) {
        const answer = await people.list(search.trim(), filter, all.length, 200);
        all.push(...answer.people);
        more = answer.truncated;
      }
      choose(all, true);
    } catch (e) {
      error = onFailure(e);
    }
    gathering = false;
  }

  const everyone = $derived([...chosen.values()]);
  /** Nobody disables their own account among others. */
  const disabling = $derived(everyone.filter((p) => p.state === "active" && p.id !== session.user));
  /** The groups of Ostena where some of them are. */
  const leaving = $derived((groups ?? []).filter((g) => everyone.some((p) => p.groups.includes(g.display_name))));

  function give() {
    choosePeople(everyone.filter((p) => p.state === "active").map(personChoice));
    window.location.hash = "#rights/new";
  }

  async function ask(what: Action) {
    group = null;
    reason = "";
    error = null;
    if (what === "leave") {
      try {
        const all: UserGroupItem[] = [];
        for (let more = true; more; ) {
          const part = await people.groups({ offset: all.length, limit: 200 }, true);
          all.push(...part.groups);
          more = part.groups.length > 0 && all.length < part.total;
        }
        groups = all;
      } catch (e) {
        error = onFailure(e);
        return;
      }
    }
    action = what;
    await tick();
    dialog?.showModal();
  }

  /** Runs a change, then tells what was done and what was not. */
  function apply(items: PersonItem[], one: (p: PersonItem) => Promise<void>, said: string, undo: (() => void) | null) {
    result = null;
    refused = [];
    void batch.run(items, one, async () => {
      refused = batch.refused;
      result = { text: counted(said, batch.done.length), undo: batch.done.length > 0 ? undo : null };
      // Those left stay chosen, to try again.
      chosen = new Map(batch.refused.map(({ item }) => [item.id, item]));
      await load();
      document.getElementById("people-result")?.focus();
    });
  }

  function confirm(event: SubmitEvent) {
    event.preventDefault();
    const what = action;
    const into = group;
    dialog?.close();
    if (what === "disable") {
      const why = reason.trim();
      apply(disabling, (p) => people.disable(p.id, why, false), "people.many.disabled", null);
    } else if (into !== null && what !== null) {
      move(what, into, everyone.filter((p) => p.groups.includes(into.name) === (what === "leave")), true);
    }
  }

  /** Into the group or out of it; the other way undoes it. */
  function move(what: "join" | "leave", into: Choice, items: PersonItem[], undoable: boolean) {
    const change = what === "join" ? people.addMember : people.removeMember;
    apply(
      items,
      (p) => change(into.id, p.id),
      what === "join" ? "people.many.joined" : "people.many.left",
      undoable ? () => move(what === "join" ? "leave" : "join", into, batch.done, false) : null,
    );
  }

  const whyNot = (code: string) => (hasText(`advice.${code}`) ? t(`advice.${code}` as Key) : refusalMessage(code));
  /** Those the choice of the dialog changes. */
  const concerned = $derived.by(() => {
    if (action === "disable") {
      return disabling.length;
    }
    const into = group;
    return into === null ? 0 : everyone.filter((p) => p.groups.includes(into.name) === (action === "leave")).length;
  });
</script>

<section class="stack" aria-labelledby="titre-people">
  <div class="heading">
    <h1 id="titre-people" tabindex="-1">{t("title.people")}</h1>
    {#if may(session, "people.invite")}<a class="button" href="#people/new"><Icon name="plus" />{t("people.invite")}</a>{/if}
  </div>
  <div class="search">
    <label class="visually-hidden" for="people-search">{t("people.search")}</label>
    <Icon name="search" />
    <input
      id="people-search"
      type="search"
      maxlength="64"
      placeholder={t("people.searchHint")}
      bind:value={search}
      oninput={typed}
    />
  </div>
  {#if error}<ErrorNote code={error} />{/if}
  <div id="people-result" class={result === null ? "visually-hidden" : "outcome"} role="status" tabindex="-1">
    {#if result !== null}
      <p>
        {#if batch.done.length > 0}<Icon name="check" />{/if}
        <span>{result.text}</span>
        {#if result.undo !== null}
          <button type="button" class="link" onclick={result.undo}>{t("people.many.undo")}</button>
        {/if}
      </p>
      {#if refused.length > 0}
        <p>{counted("people.many.refused", refused.length)}</p>
        <ul>
          {#each refused as { item, code } (item.id)}
            <li><a href={`#people/${item.id}`}>{item.display_name}</a> : {whyNot(code)} <span class="code">({code})</span></li>
          {/each}
        </ul>
      {/if}
    {/if}
  </div>

  <!-- The filters give their place to what can be done to those chosen. -->
  <div class="list-bar">
    {#if batch.running}
      <div class="picked" role="group" aria-label={t("people.many.actions")}>
        <label class="picked-count" for="people-progress">
          {t("people.many.running", { done: batch.tried, total: batch.total })}
        </label>
        <progress id="people-progress" value={batch.tried} max={batch.total}></progress>
        <button type="button" onclick={() => batch.stop()}>{t("people.many.stop")}</button>
      </div>
    {:else if chosen.size > 0}
      <div class="picked" role="group" aria-label={t("people.many.actions")}>
        <p class="picked-count" role="status">{counted("people.many.chosen", chosen.size)}</p>
        {#if chosen.size < total && here === (list ?? []).length}
          <button type="button" class="picked-all" disabled={gathering} onclick={() => void chooseAll()}
            >{t("people.many.all", { total: formatCount(total) })}</button
          >
        {/if}
        {#if may(session, "accesses.give")}
          <button type="button" onclick={give}><Icon name="path" />{t("people.many.give")}</button>
        {/if}
        {#if may(session, "groups.change")}
          <button type="button" onclick={() => void ask("join")}><Icon name="users" />{t("people.join")}</button>
          <button type="button" onclick={() => void ask("leave")}><Icon name="minus" />{t("people.many.leave")}</button>
        {/if}
        {#if may(session, "people.disable")}
          <button type="button" onclick={() => void ask("disable")}><Icon name="lock" />{t("people.disable")}</button>
        {/if}
        <button type="button" class="round" aria-label={t("people.many.none")} onclick={() => (chosen = new Map())}
          ><Icon name="close" /></button
        >
      </div>
    {:else}
      <Segmented
        legend={t("people.show")}
        name="people-filter"
        value={filter}
        options={FILTERS.map((f) => ({ value: f, label: t(`people.filter.${f}` as Key) }))}
        onChange={(f) => {
          filter = f;
          page = 1;
          void load();
        }}
      />
      <p class="muted" role="status">{list === null ? "" : counted("people.found", total)}</p>
    {/if}
  </div>

  {#if list === null}
    <p class="muted">{error === null ? t("app.loading") : ""}</p>
  {:else if list.length === 0}
    <p class="lead">{t(search.trim() === "" && filter === "all" ? "people.none" : "admin.noMatch")}</p>
  {:else}
    <div class="card list-card">
      <table class="list-table people-table">
        <thead>
          <tr>
            <th scope="col" class="pick">
              <label>
                <input
                  type="checkbox"
                  aria-label={t("people.many.page")}
                  checked={here === list.length}
                  indeterminate={here > 0 && here < list.length}
                  disabled={batch.running}
                  onchange={(e) => choose(list ?? [], e.currentTarget.checked)}
                />
              </label>
            </th>
            <th scope="col">{t("people.column.name")}</th>
            <th scope="col" class="wide-only">{t("people.column.groups")}</th>
            <th scope="col" class="wide-only">{t("people.column.access")}</th>
            <th scope="col" class="wide-only">{t("people.column.roles")}</th>
            <th scope="col">{t("people.column.visit")}</th>
          </tr>
        </thead>
        <tbody>
          {#each list as p (p.id)}
            {@const [first, ...rest] = p.groups}
            <tr class:picked-row={chosen.has(p.id)}>
              <td class="pick">
                <label>
                  <input
                    type="checkbox"
                    aria-label={t("people.many.choose", { name: p.display_name })}
                    checked={chosen.has(p.id)}
                    disabled={batch.running}
                    onchange={(e) => choose([p], e.currentTarget.checked)}
                  />
                </label>
              </td>
              <th scope="row">
                <a class="list-go" href={`#people/${p.id}`}>
                  <span class={`face small ${p.state === "disabled" ? "off" : ""}`} aria-hidden="true">{initialsOf(p.display_name)}</span>
                  <span class="list-name"><strong>{p.display_name}</strong> <span class="mono muted">{p.name}</span></span>
                </a>
              </th>
              <td class="wide-only">
                {#if first === undefined}
                  <span class="muted">{t("people.noneOf")}</span>
                {:else}
                  <span title={p.groups.join(", ")}>{first}{rest.length > 0 ? ` +${rest.length}` : ""}</span>
                {/if}
              </td>
              <td class="wide-only">
                {#if p.destinations === 0}
                  <span class="muted">{t("people.noneOf")}</span>
                {:else}
                  {counted("people.destinations", p.destinations)}
                {/if}
              </td>
              <td class="wide-only">
                {#if (p.administration ?? []).length === 0}<span class="muted">{t("people.noneOf")}</span>{:else}{namesOf(p.administration ?? [], 2)}{/if}
              </td>
              <td>
                {#if p.state === "disabled"}
                  <span class="chip">{t("people.disabled")}</span>
                {:else if p.invited_until !== undefined && !p.ready}
                  <span class="chip wait"><Icon name="clock" />{t("people.invited")}</span>
                {:else if !p.ready}
                  <span class="chip wait"><Icon name="alert" />{t("people.notReady")}</span>
                {:else if p.last_login_at === undefined}
                  <span class="muted">{t("people.never")}</span>
                {:else}
                  <span class="visit">{visitOf(p.last_login_at)}</span>
                {/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
    <Pages
      {page}
      {size}
      {total}
      label={t("people.pages")}
      onPage={(n) => void turn(n)}
      onSize={(n) => {
        size = n;
        void turn(1);
      }}
    />
  {/if}
</section>

{#if batch.pending}
  <ReauthDialog {session} onDone={() => batch.confirmed()} onCancel={() => batch.stop()} {onFailure} />
{/if}

{#if action !== null}
  {@const what = action}
  <dialog class="confirm" bind:this={dialog} aria-labelledby="titre-plusieurs" onclose={() => (action = null)}>
    <form onsubmit={confirm}>
      <h2 id="titre-plusieurs">
        {what === "disable"
          ? counted("people.many.disable", disabling.length)
          : t(what === "join" ? "people.join" : "people.many.leave")}
      </h2>
      {#if what === "disable"}
        <p>{t("people.many.disableIntro")}</p>
        <p>{t("people.many.disableKept")}</p>
        {#if chosen.has(session.user)}<p class="hint">{t("people.many.notOwn")}</p>{/if}
        <div class="field">
          <label for="many-reason">{t("people.why")}</label>
          <input id="many-reason" maxlength="256" autocomplete="off" bind:value={reason} aria-describedby="many-reason-aide" />
          <p id="many-reason-aide" class="hint">{t("people.many.whyHint")}</p>
        </div>
      {:else}
        {#if what === "join"}
          <p>{t("people.many.joinIntro")}</p>
          <Finder
            label={t("people.many.group")}
            placeholder={t("teams.search")}
            find={findTeams(true)}
            chosen={group}
            onChange={(g) => (group = g)}
            {onFailure}
          />
        {:else if leaving.length === 0}
          <p>{t("people.many.noneInGroup")}</p>
        {:else}
          <p>{t("people.many.leaveIntro")}</p>
          <div class="field">
            <label for="many-group">{t("people.many.group")}</label>
            <select
              id="many-group"
              required
              value={group?.id ?? ""}
              onchange={(e) => {
                const one = leaving.find((g) => g.id === e.currentTarget.value);
                group = one === undefined ? null : teamChoice(one);
              }}
            >
              <option value="" disabled>{t("admin.choose")}</option>
              {#each leaving as g (g.id)}<option value={g.id}>{g.display_name}</option>{/each}
            </select>
          </div>
        {/if}
        <p class="hint" role="status">{group === null ? "" : counted("people.many.concerned", concerned)}</p>
      {/if}
      <button type="submit" class="wide" disabled={concerned === 0}
        >{t(what === "disable" ? "people.disable" : what === "join" ? "people.joinAction" : "admin.remove")}</button
      >
      <button type="button" class="link wide" onclick={() => dialog?.close()}>{t("common.cancel")}</button>
    </form>
  </dialog>
{/if}
